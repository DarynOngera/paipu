package adapter

import (
	"bufio"
	"context"
	"encoding/json"
	"strings"
	"time"

	"securitypipeline/internal/finding"
	"securitypipeline/internal/registry"
	"securitypipeline/internal/runner"
)

// NucleiAdapter runs template-based vulnerability scanning with nuclei.
type NucleiAdapter struct {
	// Intrusive runs additional `intrusive`-tagged templates.
	Intrusive bool
}

// Name returns the registry tool name.
func (a *NucleiAdapter) Name() string { return "nuclei" }

// Available reports whether the binary is present.
func (a *NucleiAdapter) Available(reg *registry.Registry) bool {
	tt := reg.Get("nuclei")
	return tt != nil && tt.Present()
}

// Args builds the scan command. -jsonl produces one JSON object per finding.
// -duc disables the template update check so scans run offline and bounded.
func (a *NucleiAdapter) Args(urls []string) []string {
	args := []string{"-silent", "-jsonl", "-no-color", "-duc", "-stats", "-o", "-"}
	if a.Intrusive {
		args = append(args, "-tags", "intrusive")
	}
	for _, u := range urls {
		args = append(args, "-u", u)
	}
	return args
}

type nucleiJSONLine struct {
	TemplateID string `json:"template-id"`
	Type       string `json:"type"`
	Host       string `json:"host"`
	MatchedAt  string `json:"matched-at"`
	IP         string `json:"ip"`
	Port       string `json:"port"`
	Scheme     string `json:"scheme"`
	Info       struct {
		Name           string `json:"name"`
		Severity       string `json:"severity"`
		Description    string `json:"description"`
		Remediation    string `json:"remediation"`
		Classification struct {
			CVEIDs []string `json:"cve-id"`
		} `json:"classification"`
	} `json:"info"`
}

// Run scans the URLs and returns normalized findings.
func (a *NucleiAdapter) Run(ctx context.Context, r Runner, urls []string) (runner.Result, []finding.Finding, error) {
	if len(urls) == 0 {
		return runner.Result{}, nil, nil
	}
	args := append([]string{"nuclei"}, a.Args(urls)...)
	res := r.Run(ctx, runner.Options{Timeout: 30 * time.Minute}, args...)
	findings := parseNucleiJSON(res.Stdout)
	if res.NotFound {
		return res, findings, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, findings, ErrToolTimedOut
	}
	return res, findings, nil
}

func parseNucleiJSON(out string) []finding.Finding {
	findings := []finding.Finding{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var l nucleiJSONLine
		if err := json.Unmarshal([]byte(line), &l); err != nil {
			continue
		}
		fType := l.Type
		cve := ""
		if len(l.Info.Classification.CVEIDs) > 0 {
			cve = l.Info.Classification.CVEIDs[0]
			fType = "cve"
		}
		title := l.Info.Name
		if title == "" {
			title = l.TemplateID
		}
		target := l.Host
		if target == "" {
			target = l.MatchedAt
		}
		if target == "" {
			target = l.IP
		}
		port := parsePortInt(l.Port)
		f := finding.Finding{
			Title:       title,
			Severity:    finding.NormalizeSeverity(l.Info.Severity),
			Target:      target,
			Port:        port,
			Protocol:    "tcp",
			Tool:        "nuclei",
			TemplateID:  l.TemplateID,
			Type:        fType,
			Description: l.Info.Description,
			Evidence:    l.MatchedAt,
			Remediation: l.Info.Remediation,
			Confidence:  "high",
			Timestamp:   time.Now().UTC().Format(time.RFC3339),
		}
		_ = cve
		f.ID = finding.MakeID("nuclei", f.Key())
		findings = append(findings, f)
	}
	return findings
}
