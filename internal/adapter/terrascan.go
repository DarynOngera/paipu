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

// TerrascanAdapter scans the local working directory for IaC violations with
// terrascan. It only applies to local targets in the deep profile.
type TerrascanAdapter struct{}

// terrascanArgs builds the directory scan. -o json prints a JSON document to
// stdout.
func terrascanArgs() []string {
	return []string{"scan", "-d", ".", "-o", "json"}
}

// Run scans the working directory and returns violation findings. terrascan
// always exits non-zero when scanning a directory because it reports
// "type not found" scan errors for every IaC format absent from the dir, so a
// parseable results document is treated as success regardless of exit code.
func (a *TerrascanAdapter) Run(ctx context.Context, r runner.Command, req tool.Request) (runner.Result, tool.SideEffects, error) {
	args := append([]string{"terrascan"}, terrascanArgs()...)
	res := r.Run(ctx, runner.Options{Timeout: 20 * time.Minute}, args...)
	sfx := tool.SideEffects{Findings: parseTerrascan(res.Stdout, localTarget(req))}
	if res.NotFound {
		return res, sfx, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, sfx, ErrToolTimedOut
	}
	if res.ExitCode != 0 && isTerrascanJSON(res.Stdout) {
		res.ExitCode = 0
	}
	return res, sfx, nil
}

// TerrascanDefinition describes the terrascan tool. It scans local IaC
// directories, so it only applies to local targets in the deep profile.
func TerrascanDefinition() tool.Definition {
	return tool.Definition{
		Name:        "terrascan",
		Description: "IaC misconfiguration scanning",
		Spec: &registry.Tool{Name: "terrascan", Binary: "terrascan", Category: "iac",
			Purpose: "IaC misconfiguration scanning", Profiles: []string{registry.ProfileDeep},
			Risk: "low", Timeout: 20 * time.Minute, VersionArgs: []string{"version"}},
		Stage: tool.StageIaC, Order: 2, Fanout: tool.FanoutSingle, LocalOnly: true,
		Run: &TerrascanAdapter{},
	}
}

type terrascanViolation struct {
	RuleName     string `json:"rule_name"`
	RuleID       string `json:"rule_id"`
	Description  string `json:"rule_description"`
	Severity     string `json:"severity"`
	ResourceName string `json:"resource_name"`
	ResourceType string `json:"resource_type"`
	File         string `json:"file"`
}

type terrascanOutput struct {
	Results struct {
		Violations []terrascanViolation `json:"violations"`
	} `json:"results"`
}

// isTerrascanJSON reports whether stdout carries a parseable terrascan results
// document, indicating the scan genuinely ran.
func isTerrascanJSON(out string) bool {
	var doc terrascanOutput
	return json.Unmarshal([]byte(out), &doc) == nil
}

// parseTerrascan turns terrascan's violations into normalized IaC findings.
func parseTerrascan(out, target string) []finding.Finding {
	var doc terrascanOutput
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return nil
	}
	findings := []finding.Finding{}
	for _, v := range doc.Results.Violations {
		title := v.RuleName
		if title == "" {
			title = v.RuleID
		}
		if title == "" {
			continue
		}
		severity := finding.NormalizeSeverity(v.Severity)
		if severity == finding.SeverityUnknown {
			severity = finding.SeverityLow
		}
		evidence := strings.TrimSpace(v.ResourceType + " " + v.ResourceName + " " + v.File)
		f := finding.Finding{
			Title:       title,
			Severity:    severity,
			Target:      target,
			Protocol:    "filesystem",
			Tool:        "terrascan",
			Type:        "iac",
			Description: v.Description,
			Evidence:    evidence,
			Confidence:  "high",
			Timestamp:   time.Now().UTC().Format(time.RFC3339),
		}
		f.ID = finding.MakeID("terrascan", f.Key())
		findings = append(findings, f)
	}
	return findings
}
