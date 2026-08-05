// Package runner executes external tools safely: argv arrays only (no shell),
// context-based timeouts, process-group kill to avoid orphans, and full
// capture of stdout/stderr/exit code/duration.
package runner

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// Command executes argv arrays. Run is the production implementation; tests
// may substitute a fake to keep pipeline tests hermetic.
type Command interface {
	Run(ctx context.Context, opts Options, argv ...string) Result
}

// Result captures everything about a single tool execution.
type Result struct {
	Command  []string
	Stdout   string
	Stderr   string
	ExitCode int
	Start    time.Time
	End      time.Time
	Duration time.Duration
	TimedOut bool
	NotFound bool
	Err      error
	PID      int
}

// Options tunes an execution.
type Options struct {
	Timeout time.Duration
	Env     []string
	Dir     string
	// Stdout and Stderr, when non-nil, receive the child's output as it
	// streams in addition to the buffered copy captured in Result. This lets
	// callers show live output without losing evidence capture.
	Stdout io.Writer
	Stderr io.Writer
}

// Run executes argv[0] with argv[1:] and no shell. A non-zero Options.Timeout
// bounds the execution; on timeout (or parent cancellation) the entire
// process group is terminated so children do not survive.
func Run(ctx context.Context, opts Options, argv ...string) Result {
	res := Result{Command: argv}
	if len(argv) == 0 {
		res.Err = errors.New("empty command")
		res.End = time.Now()
		return res
	}

	cmd := exec.Command(argv[0], argv[1:]...)
	if cmd.Path == "" {
		cmd.Path = argv[0]
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if opts.Env != nil {
		cmd.Env = opts.Env
	}
	if opts.Dir != "" {
		cmd.Dir = opts.Dir
	}

	var stdout, stderr bytes.Buffer
	if opts.Stdout != nil {
		cmd.Stdout = io.MultiWriter(&stdout, opts.Stdout)
	} else {
		cmd.Stdout = &stdout
	}
	if opts.Stderr != nil {
		cmd.Stderr = io.MultiWriter(&stderr, opts.Stderr)
	} else {
		cmd.Stderr = &stderr
	}

	rctx := ctx
	cancel := func() {}
	if opts.Timeout > 0 {
		rctx, cancel = context.WithTimeout(ctx, opts.Timeout)
	}
	defer cancel()

	res.Start = time.Now()
	if err := cmd.Start(); err != nil {
		res.End = time.Now()
		res.Duration = res.End.Sub(res.Start)
		if errors.Is(err, exec.ErrNotFound) {
			res.NotFound = true
		}
		res.Err = err
		return res
	}
	res.PID = cmd.Process.Pid

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	select {
	case err := <-done:
		res.End = time.Now()
		res.Duration = res.End.Sub(res.Start)
		res.Stdout = stdout.String()
		res.Stderr = stderr.String()
		if err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				res.ExitCode = ee.ExitCode()
			} else {
				res.Err = err
			}
		}
	case <-rctx.Done():
		res.TimedOut = true
		killGroup(res.PID)
		<-done
		res.End = time.Now()
		res.Duration = res.End.Sub(res.Start)
		res.Stdout = stdout.String()
		res.Stderr = stderr.String()
	}
	return res
}

// killGroup terminates an entire process group (Setpgid makes the child the
// group leader) using SIGTERM then SIGKILL, preventing orphaned children.
func killGroup(pgid int) {
	if pgid <= 0 {
		return
	}
	_ = syscall.Kill(-pgid, syscall.SIGTERM)
	time.Sleep(250 * time.Millisecond)
	_ = syscall.Kill(-pgid, syscall.SIGKILL)
}

// Redact returns a copy of argv with values that follow known secret-bearing
// flags replaced, so commands can be logged safely.
func Redact(argv []string) []string {
	secretFlags := map[string]bool{
		"--password": true, "-p": true, "--pass": true,
		"--token": true, "--api-key": true, "--apikey": true,
		"--secret": true, "--key": true, "--auth": true,
	}
	out := make([]string, len(argv))
	for i, a := range argv {
		out[i] = a
	}
	for i := 0; i < len(out); i++ {
		if secretFlags[out[i]] && i+1 < len(out) {
			out[i+1] = "[redacted]"
			i++
		}
	}
	return out
}

// Format returns a human-readable command line string for logs.
func Format(argv []string) string {
	return strings.Join(argv, " ")
}

// IsCommandAvailable reports whether an executable exists on PATH.
func IsCommandAvailable(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// ProbeVersion runs `<path> <args>` with a short timeout and returns the first
// output line. Failures yield an empty string.
func ProbeVersion(ctx context.Context, path string, args []string) string {
	if len(args) == 0 {
		return ""
	}
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(pctx, path, args...).Output()
	if err != nil {
		return ""
	}
	s := string(out)
	if i := strings.IndexAny(s, "\n\r"); i >= 0 {
		return s[:i]
	}
	return s
}
