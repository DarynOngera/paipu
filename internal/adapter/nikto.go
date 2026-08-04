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

// NiktoAdapter runs web-server vulnerability scanning with nikto.
type NiktoAdapter struct{}

// niktoArgs builds the scan command; JSON output is requested when supported.
func niktoArgs(url string) []string {
	return []string{"-h", url, "-Format", "json"}
}

// Run scans a single host and returns normalized findings.
func (a *NiktoAdapter) Run(ctx context.Context, r runner.Command, req tool.Request) (runner.Result, tool.SideEffects, error) {
	if req.URL == "" {
		return runner.Result{}, tool.SideEffects{}, nil
	}
	args := append([]string{"nikto"}, niktoArgs(req.URL)...)
	res := r.Run(ctx, runner.Options{Timeout: 20 * time.Minute}, args...)
	sfx := tool.SideEffects{Findings: parseNikto(res.Stdout, req.URL)}
	if res.NotFound {
		return res, sfx, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, sfx, ErrToolTimedOut
	}
	return res, sfx, nil
}

// NiktoDefinition describes the nikto tool.
func NiktoDefinition() tool.Definition {
	return tool.Definition{
		Name:        "nikto",
		Description: "web server vulnerability scanning",
		Spec: &registry.Tool{Name: "nikto", Binary: "nikto", Category: "vuln",
			Purpose: "web server vulnerability scanning", Profiles: []string{registry.ProfileStandard, registry.ProfileDeep},
			Risk: "low", Timeout: 20 * time.Minute, VersionArgs: []string{"-Version"}},
		Stage: tool.StageVuln, Order: 1, Fanout: tool.FanoutPerURL, NeedsWeb: true,
		DependsOn: []string{"httpx"}, Run: &NiktoAdapter{},
	}
}

type niktoVuln struct {
	ID     string `json:"id"`
	Method string `json:"method"`
	URL    string `json:"url"`
	Msg    string `json:"msg"`
	OSVDB  int    `json:"osvdb"`
}

type niktoJSON struct {
	Host            string      `json:"host"`
	Port            int         `json:"port"`
	Vulnerabilities []niktoVuln `json:"vulnerabilities"`
}

// parseNikto parses JSON output; if the tool fell back to plain text it
// parses "+ " finding lines instead. Findings are informational.
func parseNikto(out, host string) []finding.Finding {
	trimmed := strings.TrimSpace(out)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		return parseNiktoJSON(out, host)
	}
	return parseNiktoText(out, host)
}

func parseNiktoJSON(out, host string) []finding.Finding {
	findings := []finding.Finding{}
	var doc niktoJSON
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return findings
	}
	if doc.Host == "" {
		doc.Host = host
	}
	for _, v := range doc.Vulnerabilities {
		title := strings.TrimSpace(v.Msg)
		if title == "" {
			continue
		}
		f := finding.Finding{
			Title:      title,
			Severity:   finding.SeverityInfo,
			Target:     doc.Host,
			Port:       doc.Port,
			Protocol:   "tcp",
			Tool:       "nikto",
			TemplateID: v.ID,
			Type:       "info",
			Evidence:   v.URL,
			Confidence: "medium",
			Timestamp:  time.Now().UTC().Format(time.RFC3339),
		}
		f.ID = finding.MakeID("nikto", f.Key())
		findings = append(findings, f)
	}
	return findings
}

// parseNiktoText parses the plain-text report, e.g. "+ /admin/: Directory indexing found."
func parseNiktoText(out, host string) []finding.Finding {
	findings := []finding.Finding{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "+ ") {
			continue
		}
		msg := strings.TrimSpace(strings.TrimPrefix(line, "+ "))
		if msg == "" || strings.HasPrefix(msg, "Server:") {
			continue
		}
		f := finding.Finding{
			Title:      msg,
			Severity:   finding.SeverityInfo,
			Target:     host,
			Protocol:   "tcp",
			Tool:       "nikto",
			Type:       "info",
			Evidence:   msg,
			Confidence: "medium",
			Timestamp:  time.Now().UTC().Format(time.RFC3339),
		}
		f.ID = finding.MakeID("nikto", f.Key())
		findings = append(findings, f)
	}
	return findings
}
