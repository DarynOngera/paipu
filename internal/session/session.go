// Package session manages the assessment output directory so that raw
// evidence, normalized data and reports are written without ever overwriting
// a previous assessment.
package session

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"securitypipeline/internal/executor"
)

// Layout paths inside an assessment directory.
const (
	RawDirName        = "raw"
	NormalizedDirName = "normalized"
	ReportsDirName    = "reports"
)

// Session is a single assessment output directory.
type Session struct {
	Dir        string
	RawDir     string
	Normalized string
	Reports    string
}

// New creates a timestamped assessment directory under baseDir (default
// "assessments") for the given target. Existing directories are never reused.
func New(baseDir, target string) (*Session, error) {
	if baseDir == "" {
		baseDir = "assessments"
	}
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		return nil, err
	}
	name := time.Now().UTC().Format("2006-01-02_15-04-05.000") + "_" + sanitize(target)
	dir := filepath.Join(baseDir, name)
	dir = uniqueDir(dir)
	s := &Session{
		Dir:        dir,
		RawDir:     filepath.Join(dir, RawDirName),
		Normalized: filepath.Join(dir, NormalizedDirName),
		Reports:    filepath.Join(dir, ReportsDirName),
	}
	for _, d := range []string{s.Dir, s.RawDir, s.Normalized, s.Reports} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func sanitize(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	return b.String()
}

func uniqueDir(dir string) string {
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return dir
	}
	for i := 2; ; i++ {
		cand := fmt.Sprintf("%s-%d", dir, i)
		if _, err := os.Stat(cand); os.IsNotExist(err) {
			return cand
		}
	}
}

// uniqueRawDir returns dir when it does not exist yet, otherwise dir-2,
// dir-3, ... so consecutive results for the same tool never collide.
func uniqueRawDir(dir string) string {
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return dir
	}
	for i := 2; ; i++ {
		cand := fmt.Sprintf("%s-%d", dir, i)
		if _, err := os.Stat(cand); os.IsNotExist(err) {
			return cand
		}
	}
}

// ToolDir returns the raw evidence directory for a tool.
func (s *Session) ToolDir(tool string) string {
	return filepath.Join(s.RawDir, tool)
}

// WriteRaw persists one tool result as raw evidence and returns the relative
// reference (e.g. "raw/nmap") plus any error. A tool that runs more than once
// in an assessment (e.g. a credential tool attacking several services) writes
// to raw/<tool>, raw/<tool>-2, ... so no invocation's evidence is overwritten.
func (s *Session) WriteRaw(tr executor.ToolResult) (string, error) {
	dir := uniqueRawDir(s.ToolDir(tr.Tool))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	rel := filepath.Join(RawDirName, filepath.Base(dir))

	files := map[string]string{
		"command.txt": strings.Join(tr.Command, " "),
		"stdout.txt":  tr.Stdout,
		"stderr.txt":  tr.Stderr,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			return "", err
		}
	}

	meta := map[string]any{
		"tool":       tr.Tool,
		"status":     string(tr.Status),
		"exit_code":  tr.ExitCode,
		"timed_out":  tr.TimedOut,
		"duration":   tr.Duration.String(),
		"version":    tr.Version,
		"error":      tr.Err,
		"started_at": tr.StartedAt.Format(time.RFC3339),
	}
	if err := writeJSON(filepath.Join(dir, "run.json"), meta); err != nil {
		return "", err
	}
	return rel, nil
}

// WriteJSON writes a JSON artifact into the assessment root.
func (s *Session) WriteJSON(name string, v any) error {
	return writeJSON(filepath.Join(s.Dir, name), v)
}

// WriteNormalized writes a JSON artifact into the normalized directory.
func (s *Session) WriteNormalized(name string, v any) error {
	return writeJSON(filepath.Join(s.Normalized, name), v)
}

// WriteReport writes report content into the reports directory.
func (s *Session) WriteReport(name string, content []byte) error {
	return os.WriteFile(filepath.Join(s.Reports, name), content, 0o644)
}

// Path returns the absolute path of a report file for display.
func (s *Session) Path(name string) string {
	return filepath.Join(s.Reports, name)
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}
