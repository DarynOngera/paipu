package adapter

import (
	"bufio"
	"context"
	"fmt"
	"strings"
	"time"

	"securitypipeline/internal/finding"
	"securitypipeline/internal/registry"
	"securitypipeline/internal/runner"
)

// SQLMapAdapter detects SQL injection with sqlmap and, when a stack-based
// injection point is confirmed, attempts a single OS command (`id`) to
// demonstrate exploitability. It is intrusive and must only run against
// targets the operator owns or is explicitly authorized to test.
type SQLMapAdapter struct{}

// Name returns the registry tool name.
func (a *SQLMapAdapter) Name() string { return "sqlmap" }

// Available reports whether the binary is present.
func (a *SQLMapAdapter) Available(reg *registry.Registry) bool {
	tt := reg.Get("sqlmap")
	return tt != nil && tt.Present()
}

// Args builds the detection command. --batch answers prompts automatically,
// --flush-session ignores cached results for determinism, and --os-cmd=id
// demonstrates OS command execution when a stack-based injection exists.
func (a *SQLMapAdapter) Args(url string) []string {
	return []string{"-u", url, "--batch", "--level", "1", "--risk", "1",
		"--flush-session", "--os-cmd=id"}
}

// Run scans a single URL and returns normalized findings. A confirmed
// injection point yields an sqli finding; a successful `id` execution yields
// an OS command execution finding.
func (a *SQLMapAdapter) Run(ctx context.Context, r Runner, url string) (runner.Result, []finding.Finding, error) {
	args := append([]string{"sqlmap"}, a.Args(url)...)
	res := r.Run(ctx, runner.Options{Timeout: 30 * time.Minute}, args...)
	findings := parseSqlmap(res.Stdout, url)
	if res.NotFound {
		return res, findings, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, findings, ErrToolTimedOut
	}
	return res, findings, nil
}

// parseSqlmap extracts injection points and OS command execution evidence
// from sqlmap's verbose output.
func parseSqlmap(out, url string) []finding.Finding {
	var findings []finding.Finding
	params := injectableParams(out)
	for _, p := range params {
		f := finding.Finding{
			Title:       "SQL injection in parameter " + p,
			Severity:    finding.SeverityHigh,
			Target:      url,
			Protocol:    "tcp",
			Tool:        "sqlmap",
			Type:        "sqli",
			Description: "sqlmap confirmed the parameter is injectable.",
			Evidence:    "parameter: " + p,
			Confidence:  "high",
			Timestamp:   time.Now().UTC().Format(time.RFC3339),
		}
		f.ID = finding.MakeID("sqlmap", f.Key())
		findings = append(findings, f)
	}
	if cmd := osCommandEvidence(out); cmd != "" {
		f := finding.Finding{
			Title:       "OS command execution via SQL injection",
			Severity:    finding.SeverityCritical,
			Target:      url,
			Protocol:    "tcp",
			Tool:        "sqlmap",
			Type:        "os-command-execution",
			Description: "sqlmap executed an OS command through the injection point (evidence is the output of `id`).",
			Evidence:    cmd,
			Confidence:  "high",
			Timestamp:   time.Now().UTC().Format(time.RFC3339),
		}
		f.ID = finding.MakeID("sqlmap", f.Key())
		findings = append(findings, f)
	}
	return findings
}

// injectableParams returns the parameter names sqlmap reported as injectable,
// parsed from blocks like:
//
//	Parameter: id (GET)
//	    Type: boolean-based blind
func injectableParams(out string) []string {
	if !strings.Contains(out, "identified the following injection point") &&
		!strings.Contains(out, "is vulnerable") {
		return nil
	}
	var params []string
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "Parameter: ") {
			continue
		}
		name := strings.TrimSpace(strings.TrimPrefix(line, "Parameter: "))
		if i := strings.IndexByte(name, ' '); i > 0 {
			name = name[:i]
		}
		if name == "" {
			continue
		}
		dup := false
		for _, p := range params {
			if p == name {
				dup = true
			}
		}
		if !dup {
			params = append(params, name)
		}
	}
	return params
}

// osCommandEvidence returns the `id` output line when sqlmap executed an OS
// command, or "" when it could not.
func osCommandEvidence(out string) string {
	if !strings.Contains(out, "uid=") {
		return ""
	}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "uid=") {
			return fmt.Sprintf("id output: %s", line)
		}
	}
	return ""
}
