package adapter

import (
	"context"
	"encoding/json"
	"time"

	"securitypipeline/internal/finding"
	"securitypipeline/internal/registry"
	"securitypipeline/internal/runner"
	"securitypipeline/internal/tool"
)

// TrivyAdapter scans the local filesystem for known vulnerabilities with
// trivy. It only applies to local targets in the deep profile and scans the
// pipeline's working directory.
type TrivyAdapter struct{}

// trivyArgs builds the filesystem scan. --format json prints the results
// document to stdout; --quiet suppresses the progress bar.
func trivyArgs() []string {
	return []string{"fs", "--format", "json", "--quiet", "."}
}

// Run scans the working directory and returns vulnerability findings.
func (a *TrivyAdapter) Run(ctx context.Context, r runner.Command, req tool.Request) (runner.Result, tool.SideEffects, error) {
	args := append([]string{"trivy"}, trivyArgs()...)
	res := r.Run(ctx, runner.Options{Timeout: 30 * time.Minute}, args...)
	sfx := tool.SideEffects{Findings: parseTrivy(res.Stdout, localTarget(req))}
	if res.NotFound {
		return res, sfx, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, sfx, ErrToolTimedOut
	}
	return res, sfx, nil
}

// TrivyDefinition describes the trivy tool. It scans local containers and
// filesystems, so it only applies to local targets in the deep profile.
func TrivyDefinition() tool.Definition {
	return tool.Definition{
		Name:        "trivy",
		Description: "container and filesystem vulnerability scanning",
		Spec: &registry.Tool{Name: "trivy", Binary: "trivy", Category: "container",
			Purpose: "container and filesystem vulnerability scanning", Profiles: []string{registry.ProfileDeep},
			Risk: "low", Timeout: 30 * time.Minute, VersionArgs: []string{"--version"}},
		Stage: tool.StageIaC, Order: 0, Fanout: tool.FanoutSingle, LocalOnly: true,
		Run: &TrivyAdapter{},
	}
}

// localTarget returns the finding target label for a local container/IaC
// scan.
func localTarget(req tool.Request) string {
	if req.Target != nil && req.Target.Host != "" {
		return req.Target.Host
	}
	return "local"
}

type trivyVuln struct {
	VulnerabilityID  string `json:"VulnerabilityID"`
	PkgName          string `json:"PkgName"`
	InstalledVersion string `json:"InstalledVersion"`
	FixedVersion     string `json:"FixedVersion"`
	Severity         string `json:"Severity"`
	Title            string `json:"Title"`
	Description      string `json:"Description"`
}

type trivyResult struct {
	Target          string      `json:"Target"`
	Vulnerabilities []trivyVuln `json:"Vulnerabilities"`
}

type trivyOutput struct {
	Results []trivyResult `json:"Results"`
}

// parseTrivy turns trivy's filesystem JSON document into normalized
// vulnerability findings.
func parseTrivy(out, target string) []finding.Finding {
	var doc trivyOutput
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return nil
	}
	findings := []finding.Finding{}
	for _, r := range doc.Results {
		for _, v := range r.Vulnerabilities {
			title := v.VulnerabilityID
			if title == "" {
				title = v.Title
			}
			if title == "" {
				continue
			}
			evidence := "file: " + r.Target
			if v.PkgName != "" {
				evidence += " pkg: " + v.PkgName + "@" + v.InstalledVersion
			}
			remediation := ""
			if v.FixedVersion != "" {
				remediation = "upgrade " + v.PkgName + " to " + v.FixedVersion
			}
			f := finding.Finding{
				Title:       title,
				Severity:    finding.NormalizeSeverity(v.Severity),
				Target:      target,
				Protocol:    "filesystem",
				Tool:        "trivy",
				Type:        "vulnerability",
				Description: v.Description,
				Evidence:    evidence,
				Remediation: remediation,
				Confidence:  "high",
				Timestamp:   time.Now().UTC().Format(time.RFC3339),
			}
			f.ID = finding.MakeID("trivy", f.Key())
			findings = append(findings, f)
		}
	}
	return findings
}
