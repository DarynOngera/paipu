package runner

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestRunSuccess(t *testing.T) {
	res := Run(context.Background(), Options{}, "echo", "hello")
	if res.ExitCode != 0 {
		t.Fatalf("exit code = %d, want 0", res.ExitCode)
	}
	if res.Stdout != "hello\n" {
		t.Fatalf("stdout = %q, want %q", res.Stdout, "hello\n")
	}
	if res.Duration <= 0 {
		t.Fatalf("duration not recorded")
	}
	if res.TimedOut {
		t.Fatalf("unexpected timeout")
	}
	if res.PID <= 0 {
		t.Fatalf("PID not recorded")
	}
}

func TestRunFailure(t *testing.T) {
	res := Run(context.Background(), Options{}, "false")
	if res.ExitCode != 1 {
		t.Fatalf("exit code = %d, want 1", res.ExitCode)
	}
}

func TestRunCapturesStderr(t *testing.T) {
	res := Run(context.Background(), Options{}, "sh", "-c", "echo oops 1>&2")
	if !strings.Contains(res.Stderr, "oops") {
		t.Fatalf("stderr = %q, want oops", res.Stderr)
	}
}

func TestRunTimeout(t *testing.T) {
	start := time.Now()
	res := Run(context.Background(), Options{Timeout: 200 * time.Millisecond}, "sleep", "5")
	if !res.TimedOut {
		t.Fatalf("expected timeout, got exit=%d err=%v", res.ExitCode, res.Err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("timeout took %v, expected ~200ms", d)
	}
}

func TestRunMissingBinary(t *testing.T) {
	res := Run(context.Background(), Options{}, "no-such-tool-xyz-12345")
	if !res.NotFound {
		t.Fatalf("expected NotFound, got %+v", res)
	}
}

func TestRunMalformedArgs(t *testing.T) {
	res := Run(context.Background(), Options{}, "echo", "")
	if res.ExitCode != 0 {
		t.Fatalf("empty-string arg should be fine as an argument, exit=%d", res.ExitCode)
	}
}

func TestRunKillsChildProcesses(t *testing.T) {
	script := "import subprocess,time\nsubprocess.Popen(['sleep','300'])\ntime.sleep(300)\n"
	res := Run(context.Background(), Options{Timeout: 300 * time.Millisecond}, "python3", "-c", script)
	if !res.TimedOut {
		t.Fatalf("expected timeout, got %+v", res)
	}
	time.Sleep(300 * time.Millisecond)
	out, err := exec.Command("pgrep", "-f", "sleep 300").Output()
	if err == nil && len(strings.TrimSpace(string(out))) > 0 {
		t.Fatalf("orphaned child survived: %s", out)
	}
}

func TestRedact(t *testing.T) {
	argv := []string{"curl", "-u", "admin:secret", "--password", "hunter2", "url"}
	got := Redact(argv)
	if got[4] != "[redacted]" {
		t.Fatalf("expected redaction at index 4, got %v", got)
	}
	if got[0] != "curl" || got[1] != "-u" || got[2] != "admin:secret" || got[5] != "url" {
		t.Fatalf("unexpected mutation: %v", got)
	}
}
