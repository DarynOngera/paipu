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
	"securitypipeline/internal/tool"
)

// NucleiAdapter runs template-based vulnerability scanning with nuclei.
type NucleiAdapter struct{}

// nucleiArgs builds the scan command. -jsonl produces one JSON object per
// finding on stdout (no -o, so no stray output file is created). -duc disables
// the template update check so scans run offline and bounded. Intrusive mode
// adds `intrusive`-tagged templates.
func nucleiArgs(urls []string, intrusive bool) []string {
	args := []string{"-silent", "-jsonl", "-no-color", "-duc", "-stats"}
	if intrusive {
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
func (a *NucleiAdapter) Run(ctx context.Context, r runner.Command, req tool.Request) (runner.Result, tool.SideEffects, error) {
	if len(req.URLs) == 0 {
		return runner.Result{}, tool.SideEffects{}, nil
	}
	args := append([]string{"nuclei"}, nucleiArgs(req.URLs, req.Intrusive)...)
	res := r.Run(ctx, runner.Options{Timeout: 30 * time.Minute}, args...)
	sfx := tool.SideEffects{Findings: parseNucleiJSON(res.Stdout)}
	if res.NotFound {
		return res, sfx, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, sfx, ErrToolTimedOut
	}
	return res, sfx, nil
}

// NucleiDefinition describes the nuclei tool.
func NucleiDefinition() tool.Definition {
	return tool.Definition{
		Name:        "nuclei",
		Description: "template-based vulnerability scanning",
		Spec: &registry.Tool{Name: "nuclei", Binary: "nuclei", Category: "vuln",
			Purpose: "template-based vulnerability scanning", Profiles: []string{registry.ProfileQuick, registry.ProfileStandard, registry.ProfileDeep},
			Risk: "low", Timeout: 30 * time.Minute, VersionArgs: []string{"-version"}},
		Stage: tool.StageVuln, Order: 0, Fanout: tool.FanoutURLsBatch, NeedsWeb: true,
		DependsOn: []string{"httpx"}, Run: &NucleiAdapter{},
	}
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
		if len(l.Info.Classification.CVEIDs) > 0 {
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
		f.ID = finding.MakeID("nuclei", f.Key())
		findings = append(findings, f)
	}
	return findings
}
