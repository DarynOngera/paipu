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

// NiktoAdapter runs web-server vulnerability scanning with nikto.
type NiktoAdapter struct{}

// Name returns the registry tool name.
func (a *NiktoAdapter) Name() string { return "nikto" }

// Available reports whether the binary is present.
func (a *NiktoAdapter) Available(reg *registry.Registry) bool {
	tt := reg.Get("nikto")
	return tt != nil && tt.Present()
}

// Args builds the scan command; JSON output is requested when supported.
func (a *NiktoAdapter) Args(host string) []string {
	return []string{"-h", host, "-Format", "json"}
}

// Run scans a single host and returns normalized findings.
func (a *NiktoAdapter) Run(ctx context.Context, r Runner, host string) (runner.Result, []finding.Finding, error) {
	args := append([]string{"nikto"}, a.Args(host)...)
	res := r.Run(ctx, runner.Options{Timeout: 20 * time.Minute}, args...)
	findings := parseNikto(res.Stdout, host)
	if res.NotFound {
		return res, findings, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, findings, ErrToolTimedOut
	}
	return res, findings, nil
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
