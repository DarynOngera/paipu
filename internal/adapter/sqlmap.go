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
	"securitypipeline/internal/tool"
)

// SQLMapAdapter detects SQL injection with sqlmap and, when a stack-based
// injection point is confirmed, attempts a single OS command (`id`) to
// demonstrate exploitability. It is intrusive and must only run against
// targets the operator owns or is explicitly authorized to test.
type SQLMapAdapter struct{}

// sqlmapArgs builds the detection command. --batch answers prompts
// automatically, --flush-session ignores cached results for determinism, and
// --os-cmd=id demonstrates OS command execution when a stack-based injection
// exists.
func sqlmapArgs(url string) []string {
	return []string{"-u", url, "--batch", "--level", "1", "--risk", "1",
		"--flush-session", "--os-cmd=id"}
}

// Run scans a single URL and returns normalized findings. A confirmed
// injection point yields an sqli finding; a successful `id` execution yields
// an OS command execution finding.
func (a *SQLMapAdapter) Run(ctx context.Context, r runner.Command, req tool.Request) (runner.Result, tool.SideEffects, error) {
	if req.URL == "" {
		return runner.Result{}, tool.SideEffects{}, nil
	}
	args := append([]string{"sqlmap"}, sqlmapArgs(req.URL)...)
	res := r.Run(ctx, runner.Options{Timeout: 30 * time.Minute}, args...)
	sfx := tool.SideEffects{Findings: parseSqlmap(res.Stdout, req.URL)}
	if res.NotFound {
		return res, sfx, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, sfx, ErrToolTimedOut
	}
	return res, sfx, nil
}

// SQLMapDefinition describes the sqlmap tool.
func SQLMapDefinition() tool.Definition {
	return tool.Definition{
		Name:        "sqlmap",
		Description: "SQL injection detection and exploitation",
		Spec: &registry.Tool{Name: "sqlmap", Binary: "sqlmap", Category: "intrusive",
			Purpose: "SQL injection detection and exploitation", Profiles: []string{registry.ProfileDeep},
			Risk: "high", Intrusive: true, Timeout: 30 * time.Minute, VersionArgs: []string{"--version"}},
		Stage: tool.StageIntrusive, Order: 1, Fanout: tool.FanoutPerURL, NeedsWeb: true,
		Intrusive: true, DependsOn: []string{"httpx"}, Run: &SQLMapAdapter{},
	}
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
