package adapter

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"securitypipeline/internal/finding"
	"securitypipeline/internal/registry"
	"securitypipeline/internal/runner"
	"securitypipeline/internal/tool"
)

// CheckovAdapter scans the local working directory for IaC misconfigurations
// with checkov. It only applies to local targets in the deep profile.
type CheckovAdapter struct{}

// checkovArgs builds the directory scan. --output json prints a JSON document
// to stdout; --quiet suppresses progress output. --soft-fail makes checkov
// exit 0 even when checks fail, since findings are reported through the JSON
// output rather than the exit code.
func checkovArgs() []string {
	return []string{"-d", ".", "--output", "json", "--quiet", "--soft-fail"}
}

// Run scans the working directory and returns misconfiguration findings.
func (a *CheckovAdapter) Run(ctx context.Context, r runner.Command, req tool.Request) (runner.Result, tool.SideEffects, error) {
	args := append([]string{"checkov"}, checkovArgs()...)
	res := r.Run(ctx, runner.Options{Timeout: 20 * time.Minute}, args...)
	sfx := tool.SideEffects{Findings: parseCheckov(res.Stdout, localTarget(req))}
	if res.NotFound {
		return res, sfx, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, sfx, ErrToolTimedOut
	}
	return res, sfx, nil
}

// CheckovDefinition describes the checkov tool. It scans local IaC
// directories, so it only applies to local targets in the deep profile.
func CheckovDefinition() tool.Definition {
	return tool.Definition{
		Name:        "checkov",
		Description: "IaC misconfiguration scanning",
		Spec: &registry.Tool{Name: "checkov", Binary: "checkov", Category: "iac",
			Purpose: "IaC misconfiguration scanning", Profiles: []string{registry.ProfileDeep},
			Risk: "low", Timeout: 20 * time.Minute, VersionArgs: []string{"--version"}},
		Stage: tool.StageIaC, Order: 1, Fanout: tool.FanoutSingle, LocalOnly: true,
		Run: &CheckovAdapter{},
	}
}

type checkovFailed struct {
	CheckID   string `json:"check_id"`
	CheckName string `json:"check_name"`
	Severity  string `json:"severity"`
	File      string `json:"file_abs_path"`
	Resource  string `json:"resource"`
}

type checkovOutput struct {
	Results struct {
		FailedChecks []checkovFailed `json:"failed_checks"`
	} `json:"results"`
}

// parseCheckov turns checkov's failed checks into normalized IaC findings.
func parseCheckov(out, target string) []finding.Finding {
	var doc checkovOutput
	if err := json.Unmarshal([]byte(extractJSONObject(out)), &doc); err != nil {
		return nil
	}
	findings := []finding.Finding{}
	for _, c := range doc.Results.FailedChecks {
		title := c.CheckName
		if title == "" {
			title = c.CheckID
		}
		if title == "" {
			continue
		}
		severity := finding.NormalizeSeverity(c.Severity)
		if severity == finding.SeverityUnknown {
			severity = finding.SeverityLow
		}
		evidence := strings.TrimSpace(c.File + " " + c.Resource)
		f := finding.Finding{
			Title:      title,
			Severity:   severity,
			Target:     target,
			Protocol:   "filesystem",
			Tool:       "checkov",
			Type:       "iac",
			Evidence:   evidence,
			Confidence: "high",
			Timestamp:  time.Now().UTC().Format(time.RFC3339),
		}
		f.ID = finding.MakeID("checkov", f.Key())
		findings = append(findings, f)
	}
	return findings
}
