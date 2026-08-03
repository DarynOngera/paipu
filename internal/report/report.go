// Package report turns an executor.Run into structured summaries and
// human-readable artifacts: manifest, summary.json and Markdown/HTML/JSON
// reports. It never writes files itself; callers use session.Session.
package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"sort"
	"strings"
	"time"

	"securitypipeline/internal/executor"
	"securitypipeline/internal/finding"
	"securitypipeline/internal/registry"
	"securitypipeline/internal/service"
)

// PipelineVersion is the version of security-pipeline itself, recorded in the
// manifest for provenance.
const PipelineVersion = "0.1.0"

// Assessment directory layout, kept in sync with session.Session.
const (
	rawDirName        = "raw"
	normalizedDirName = "normalized"
	reportsDirName    = "reports"
)

// ToolInfo is a tool descriptor with its local availability state.
type ToolInfo struct {
	Name      string   `json:"name"`
	Binary    string   `json:"binary"`
	Category  string   `json:"category"`
	Profiles  []string `json:"profiles"`
	State     string   `json:"state"`
	Version   string   `json:"version,omitempty"`
	Risk      string   `json:"risk"`
	Intrusive bool     `json:"intrusive,omitempty"`
	Note      string   `json:"note,omitempty"`
}

// Manifest is provenance metadata for one assessment directory.
type Manifest struct {
	Tool          string     `json:"tool"`
	Version       string     `json:"version"`
	Target        string     `json:"target"`
	Profile       string     `json:"profile"`
	Intrusive     bool       `json:"intrusive"`
	StartedAt     string     `json:"started_at"`
	FinishedAt    string     `json:"finished_at"`
	Duration      string     `json:"duration"`
	RawDir        string     `json:"raw_dir"`
	NormalizedDir string     `json:"normalized_dir"`
	ReportsDir    string     `json:"reports_dir"`
	Tools         []ToolInfo `json:"tools"`
}

// Counts is the numeric summary of an assessment.
type Counts struct {
	Services         int `json:"services"`
	OpenPorts        int `json:"open_ports"`
	HTTP             int `json:"http"`
	SSH              int `json:"ssh"`
	Postgres         int `json:"postgres"`
	WebTargets       int `json:"web_targets"`
	Subdomains       int `json:"subdomains"`
	Findings         int `json:"findings"`
	Critical         int `json:"critical"`
	High             int `json:"high"`
	Medium           int `json:"medium"`
	Low              int `json:"low"`
	Info             int `json:"info"`
	Unknown          int `json:"unknown"`
	ToolsRun         int `json:"tools_run"`
	ToolsFailed      int `json:"tools_failed"`
	ToolsTimedOut    int `json:"tools_timed_out"`
	ToolsUnavailable int `json:"tools_unavailable"`
	ToolsSkipped     int `json:"tools_skipped"`
}

// ToolStatus is one tool's execution outcome for the report.
type ToolStatus struct {
	Tool     string `json:"tool"`
	Stage    string `json:"stage"`
	Status   string `json:"status"`
	Duration string `json:"duration"`
	Version  string `json:"version,omitempty"`
	Err      string `json:"error,omitempty"`
	RawDir   string `json:"raw_dir,omitempty"`
}

// Summary is the top-level normalized output of an assessment.
type Summary struct {
	Target     string              `json:"target"`
	Profile    string              `json:"profile"`
	Intrusive  bool                `json:"intrusive"`
	StartedAt  string              `json:"started_at"`
	FinishedAt string              `json:"finished_at"`
	Duration   string              `json:"duration"`
	Inventory  *service.Inventory  `json:"inventory"`
	WebTargets []service.WebTarget `json:"web_targets"`
	Subdomains []string            `json:"subdomains,omitempty"`
	Findings   []finding.Finding   `json:"findings"`
	Counts     Counts              `json:"counts"`
	Tools      []ToolStatus        `json:"tools"`
}

// Summarize derives the normalized summary from an executor run. Findings are
// copied so their RawRef can be filled from the tool results that were written
// to disk.
func Summarize(run *executor.Run, reg *registry.Registry) *Summary {
	inv := run.Inventory
	if inv == nil {
		inv = &service.Inventory{Services: []service.Service{}}
	}
	s := &Summary{
		Target:     run.Target,
		Profile:    run.Profile,
		Intrusive:  run.Intrusive,
		StartedAt:  run.StartedAt.UTC().Format(time.RFC3339),
		FinishedAt: run.FinishedAt.UTC().Format(time.RFC3339),
		Duration:   run.Duration.Round(time.Millisecond).String(),
		Inventory:  inv,
		WebTargets: run.WebTargets,
		Subdomains: run.Subdomains,
		Findings:   findingsWithRefs(run),
		Counts: Counts{
			Services:   len(inv.Services),
			OpenPorts:  openPorts(inv.Services),
			WebTargets: len(run.WebTargets),
			Subdomains: len(run.Subdomains),
		},
	}
	for _, svc := range inv.Services {
		if service.ClassifyHTTP(svc) {
			s.Counts.HTTP++
		}
		if service.ClassifySSH(svc) {
			s.Counts.SSH++
		}
		if service.ClassifyPostgres(svc) {
			s.Counts.Postgres++
		}
	}
	for _, f := range s.Findings {
		s.Counts.Findings++
		switch f.Severity {
		case finding.SeverityCritical:
			s.Counts.Critical++
		case finding.SeverityHigh:
			s.Counts.High++
		case finding.SeverityMedium:
			s.Counts.Medium++
		case finding.SeverityLow:
			s.Counts.Low++
		case finding.SeverityInfo:
			s.Counts.Info++
		default:
			s.Counts.Unknown++
		}
	}
	for _, tr := range executor.SortedResults(run.Results) {
		s.Tools = append(s.Tools, ToolStatus{
			Tool:     tr.Tool,
			Stage:    tr.Stage,
			Status:   string(tr.Status),
			Duration: tr.Duration.Round(time.Millisecond).String(),
			Version:  tr.Version,
			Err:      tr.Err,
			RawDir:   tr.RawDir,
		})
		switch tr.Status {
		case executor.StatusSuccess:
			s.Counts.ToolsRun++
		case executor.StatusFailed:
			s.Counts.ToolsFailed++
		case executor.StatusTimedOut:
			s.Counts.ToolsTimedOut++
		case executor.StatusUnavailable:
			s.Counts.ToolsUnavailable++
		case executor.StatusSkipped:
			s.Counts.ToolsSkipped++
		}
	}
	return s
}

func openPorts(services []service.Service) int {
	n := 0
	for _, s := range services {
		if s.State == "open" || s.State == "" {
			n++
		}
	}
	return n
}

// findingsWithRefs attaches the raw evidence directory to findings whose tool
// result was written to disk.
func findingsWithRefs(run *executor.Run) []finding.Finding {
	refs := map[string]string{}
	for _, tr := range run.Results {
		if tr.RawDir != "" {
			refs[tr.Tool] = tr.RawDir
		}
	}
	out := make([]finding.Finding, 0, len(run.Findings))
	for _, f := range run.Findings {
		cp := f
		if cp.RawRef == "" {
			if ref, ok := refs[f.Tool]; ok {
				cp.RawRef = ref
			}
		}
		out = append(out, cp)
	}
	return out
}

// BuildManifest builds provenance metadata for the assessment directory.
func BuildManifest(run *executor.Run, reg *registry.Registry) *Manifest {
	m := &Manifest{
		Tool:          "security-pipeline",
		Version:       PipelineVersion,
		Target:        run.Target,
		Profile:       run.Profile,
		Intrusive:     run.Intrusive,
		StartedAt:     run.StartedAt.UTC().Format(time.RFC3339),
		FinishedAt:    run.FinishedAt.UTC().Format(time.RFC3339),
		Duration:      run.Duration.Round(time.Millisecond).String(),
		RawDir:        rawDirName,
		NormalizedDir: normalizedDirName,
		ReportsDir:    reportsDirName,
		Tools:         []ToolInfo{},
	}
	if reg == nil {
		return m
	}
	for _, t := range reg.Tools() {
		m.Tools = append(m.Tools, ToolInfo{
			Name:      t.Name,
			Binary:    t.Binary,
			Category:  t.Category,
			Profiles:  t.Profiles,
			State:     string(t.Status()),
			Version:   t.Version(),
			Risk:      t.Risk,
			Intrusive: t.Intrusive,
			Note:      t.Note(),
		})
	}
	return m
}

// SortedFindings returns findings ordered by severity (critical first) then
// target then title, for stable display.
func (s *Summary) SortedFindings() []finding.Finding { return sortFindings(s.Findings) }

// SortedServices returns services ordered by port then protocol.
func (s *Summary) SortedServices() []service.Service { return sortServices(s.Inventory.Services) }

// ExecutiveSummary is a short human-readable paragraph.
func (s *Summary) ExecutiveSummary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "This assessment of `%s` (profile `%s`) completed in %s. ", s.Target, s.Profile, s.Duration)
	fmt.Fprintf(&b, "A total of %d open port(s) across %d service(s) were identified, of which %d are HTTP-related. ",
		s.Counts.OpenPorts, s.Counts.Services, s.Counts.HTTP)
	if s.Counts.Findings > 0 {
		fmt.Fprintf(&b, "%d finding(s) were reported: %d critical, %d high, %d medium, %d low, %d info.",
			s.Counts.Findings, s.Counts.Critical, s.Counts.High, s.Counts.Medium, s.Counts.Low, s.Counts.Info)
	} else {
		fmt.Fprintf(&b, "No findings were reported by the executed tools.")
	}
	return b.String()
}

// Markdown renders the summary as a Markdown report.
func Markdown(s *Summary) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "# Security Assessment Report\n\n")
	fmt.Fprintf(&b, "**Target:** `%s`  \n", s.Target)
	fmt.Fprintf(&b, "**Profile:** %s  \n", s.Profile)
	fmt.Fprintf(&b, "**Started:** %s  \n", s.StartedAt)
	fmt.Fprintf(&b, "**Finished:** %s  \n", s.FinishedAt)
	fmt.Fprintf(&b, "**Duration:** %s\n\n", s.Duration)

	if s.Intrusive {
		fmt.Fprintf(&b, "> **Warning:** This assessment ran with `--enable-intrusive`. Exploitation and\n")
		fmt.Fprintf(&b, "> credential-attack tools (sqlmap, hydra, medusa, msfconsole) executed against\n")
		fmt.Fprintf(&b, "> the target. Only run intrusive assessments against systems you own or are\n")
		fmt.Fprintf(&b, "> explicitly authorized to test.\n\n")
	}

	fmt.Fprintf(&b, "## Executive Summary\n\n%s\n\n", s.ExecutiveSummary())

	fmt.Fprintf(&b, "## Attack Surface\n\n")
	if len(s.Inventory.Services) == 0 {
		fmt.Fprintf(&b, "No open services were discovered.\n\n")
	} else {
		fmt.Fprintf(&b, "| Port | Protocol | State | Service | Product | Version |\n")
		fmt.Fprintf(&b, "|------|----------|-------|---------|---------|---------|\n")
		for _, svc := range s.SortedServices() {
			fmt.Fprintf(&b, "| %d | %s | %s | %s | %s | %s |\n",
				svc.Port, svc.Protocol, svc.State, svc.Name, svc.Product, svc.Version)
		}
		fmt.Fprintf(&b, "\n")
	}
	fmt.Fprintf(&b, "Service mix: %d HTTP, %d SSH, %d PostgreSQL, %d total open ports.\n\n",
		s.Counts.HTTP, s.Counts.SSH, s.Counts.Postgres, s.Counts.OpenPorts)

	fmt.Fprintf(&b, "## Web Targets\n\n")
	if len(s.WebTargets) == 0 {
		fmt.Fprintf(&b, "No live web targets were confirmed.\n\n")
	} else {
		fmt.Fprintf(&b, "| URL | Status | Title | Technology |\n")
		fmt.Fprintf(&b, "|-----|--------|-------|------------|\n")
		for _, w := range s.WebTargets {
			fmt.Fprintf(&b, "| %s | %d | %s | %s |\n", w.URL, w.Status, w.Title, strings.Join(w.Tech, ", "))
		}
		fmt.Fprintf(&b, "\n")
	}

	fmt.Fprintf(&b, "## Subdomains\n\n")
	if len(s.Subdomains) == 0 {
		fmt.Fprintf(&b, "No subdomains were enumerated (or the stage was not applicable).\n\n")
	} else {
		for _, d := range s.Subdomains {
			fmt.Fprintf(&b, "- %s\n", d)
		}
		fmt.Fprintf(&b, "\n")
	}

	fmt.Fprintf(&b, "## Findings (%d)\n\n", len(s.Findings))
	if len(s.Findings) == 0 {
		fmt.Fprintf(&b, "No findings were reported by any executed tool.\n\n")
	}
	for _, f := range s.SortedFindings() {
		fmt.Fprintf(&b, "### [%s] %s\n\n", f.Severity, f.Title)
		fmt.Fprintf(&b, "- **Target:** `%s`\n", findingTarget(f))
		if f.Protocol != "" {
			fmt.Fprintf(&b, "- **Protocol:** %s\n", f.Protocol)
		}
		fmt.Fprintf(&b, "- **Tool:** %s\n", f.Tool)
		if len(f.Sources) > 1 {
			fmt.Fprintf(&b, "- **Sources:** %s\n", strings.Join(f.Sources, ", "))
		}
		if f.TemplateID != "" {
			fmt.Fprintf(&b, "- **Template:** %s\n", f.TemplateID)
		}
		if f.Type != "" {
			fmt.Fprintf(&b, "- **Type:** %s\n", f.Type)
		}
		if f.Confidence != "" {
			fmt.Fprintf(&b, "- **Confidence:** %s\n", f.Confidence)
		}
		if f.Description != "" {
			fmt.Fprintf(&b, "- **Description:** %s\n", f.Description)
		}
		if f.Evidence != "" {
			fmt.Fprintf(&b, "- **Evidence:** `%s`\n", f.Evidence)
		}
		if f.Remediation != "" {
			fmt.Fprintf(&b, "- **Remediation:** %s\n", f.Remediation)
		}
		if f.RawRef != "" {
			fmt.Fprintf(&b, "- **Raw evidence:** `%s`\n", f.RawRef)
		}
		fmt.Fprintf(&b, "\n")
	}

	fmt.Fprintf(&b, "## Tool Execution\n\n")
	if len(s.Tools) == 0 {
		fmt.Fprintf(&b, "No tools were executed.\n\n")
	} else {
		fmt.Fprintf(&b, "| Tool | Stage | Status | Duration | Version | Error |\n")
		fmt.Fprintf(&b, "|------|-------|--------|----------|---------|-------|\n")
		for _, t := range s.Tools {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n",
				t.Tool, t.Stage, t.Status, t.Duration, t.Version, t.Err)
		}
		fmt.Fprintf(&b, "\n")
	}
	return b.Bytes()
}

// JSON renders the summary as a JSON report.
func JSON(s *Summary) []byte {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return []byte{}
	}
	return append(data, '\n')
}

// HTML renders the summary as a self-contained HTML report.
func HTML(s *Summary) []byte {
	data := struct {
		*Summary
		PipelineVersion string
		Findings        []finding.Finding
		Services        []service.Service
	}{
		Summary:         s,
		PipelineVersion: PipelineVersion,
		Findings:        sortFindings(s.Findings),
		Services:        sortServices(s.Inventory.Services),
	}
	t, err := template.New("report").Funcs(template.FuncMap{
		"target": findingTarget,
	}).Parse(htmlTemplate)
	if err != nil {
		return []byte("<!-- report: template error: " + template.HTMLEscapeString(err.Error()) + " -->")
	}
	var b bytes.Buffer
	if err := t.Execute(&b, data); err != nil {
		return []byte("<!-- report: execution error: " + template.HTMLEscapeString(err.Error()) + " -->")
	}
	return b.Bytes()
}

const htmlTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Assessment Report — {{.Target}}</title>
<style>
body { font-family: -apple-system, "Segoe UI", Roboto, sans-serif; margin: 2rem auto; max-width: 60rem; padding: 0 1rem; color: #1a1a1a; }
h1, h2, h3 { border-bottom: 1px solid #eee; padding-bottom: .3rem; }
table { border-collapse: collapse; width: 100%; margin: 1rem 0; }
th, td { border: 1px solid #ddd; padding: .4rem .6rem; text-align: left; font-size: .9rem; vertical-align: top; }
th { background: #f5f5f5; }
code { background: #f4f4f4; padding: .1rem .3rem; border-radius: 3px; word-break: break-all; }
.meta { line-height: 1.7; }
.severity { display: inline-block; padding: .1rem .5rem; border-radius: 3px; color: #fff; font-size: .75rem; text-transform: uppercase; }
.critical { background: #b71c1c; }
.high { background: #e65100; }
.medium { background: #f9a825; color: #1a1a1a; }
.low { background: #2e7d32; }
.info { background: #1565c0; }
.unknown { background: #616161; }
.status-success { color: #2e7d32; font-weight: 600; }
.status-failed { color: #b71c1c; font-weight: 600; }
.status-timedout { color: #e65100; font-weight: 600; }
.status-unavailable, .status-skipped { color: #616161; }
footer { margin-top: 3rem; color: #888; font-size: .8rem; }
</style>
</head>
<body>
<h1>Security Assessment Report</h1>
<p class="meta">
<strong>Target:</strong> <code>{{.Target}}</code><br>
<strong>Profile:</strong> {{.Profile}}<br>
<strong>Started:</strong> {{.StartedAt}}<br>
<strong>Finished:</strong> {{.FinishedAt}}<br>
<strong>Duration:</strong> {{.Duration}}
</p>

{{if .Intrusive}}
<div style="border:1px solid #b71c1c; background:#fdecea; padding:.6rem .9rem; margin:1rem 0; border-radius:4px;">
<strong>Warning:</strong> This assessment ran with <code>--enable-intrusive</code>. Exploitation and
credential-attack tools (sqlmap, hydra, medusa, msfconsole) executed against the target.
Only run intrusive assessments against systems you own or are explicitly authorized to test.
</div>
{{end}}

<h2>Executive Summary</h2>
<p>{{.ExecutiveSummary}}</p>

<h2>Attack Surface</h2>
{{if .Services}}
<table>
<tr><th>Port</th><th>Protocol</th><th>State</th><th>Service</th><th>Product</th><th>Version</th></tr>
{{range .Services}}<tr><td>{{.Port}}</td><td>{{.Protocol}}</td><td>{{.State}}</td><td>{{.Name}}</td><td>{{.Product}}</td><td>{{.Version}}</td></tr>{{end}}
</table>
{{else}}<p>No open services were discovered.</p>{{end}}
<p>Service mix: {{.Counts.HTTP}} HTTP, {{.Counts.SSH}} SSH, {{.Counts.Postgres}} PostgreSQL, {{.Counts.OpenPorts}} total open ports.</p>

<h2>Web Targets</h2>
{{if .WebTargets}}
<table>
<tr><th>URL</th><th>Status</th><th>Title</th><th>Technology</th></tr>
{{range .WebTargets}}<tr><td><code>{{.URL}}</code></td><td>{{.Status}}</td><td>{{.Title}}</td><td>{{range .Tech}}{{.}} {{end}}</td></tr>{{end}}
</table>
{{else}}<p>No live web targets were confirmed.</p>{{end}}

<h2>Subdomains</h2>
{{if .Subdomains}}
<ul>{{range .Subdomains}}<li><code>{{.}}</code></li>{{end}}</ul>
{{else}}<p>No subdomains were enumerated (or the stage was not applicable).</p>{{end}}

<h2>Findings ({{len .Findings}})</h2>
{{if .Findings}}
{{range .Findings}}
<h3><span class="severity {{.Severity}}">{{.Severity}}</span> {{.Title}}</h3>
<ul>
<li><strong>Target:</strong> <code>{{target .}}</code></li>
{{if .Protocol}}<li><strong>Protocol:</strong> {{.Protocol}}</li>{{end}}
<li><strong>Tool:</strong> {{.Tool}}</li>
{{if gt (len .Sources) 1}}<li><strong>Sources:</strong> {{range .Sources}}{{.}} {{end}}</li>{{end}}
{{if .TemplateID}}<li><strong>Template:</strong> <code>{{.TemplateID}}</code></li>{{end}}
{{if .Type}}<li><strong>Type:</strong> {{.Type}}</li>{{end}}
{{if .Confidence}}<li><strong>Confidence:</strong> {{.Confidence}}</li>{{end}}
{{if .Description}}<li><strong>Description:</strong> {{.Description}}</li>{{end}}
{{if .Evidence}}<li><strong>Evidence:</strong> <code>{{.Evidence}}</code></li>{{end}}
{{if .Remediation}}<li><strong>Remediation:</strong> {{.Remediation}}</li>{{end}}
{{if .RawRef}}<li><strong>Raw evidence:</strong> <code>{{.RawRef}}</code></li>{{end}}
</ul>
{{end}}
{{else}}<p>No findings were reported by any executed tool.</p>{{end}}

<h2>Tool Execution</h2>
{{if .Tools}}
<table>
<tr><th>Tool</th><th>Stage</th><th>Status</th><th>Duration</th><th>Version</th><th>Error</th></tr>
{{range .Tools}}<tr>
<td>{{.Tool}}</td><td>{{.Stage}}</td>
<td class="status-{{.Status}}">{{.Status}}</td>
<td>{{.Duration}}</td><td>{{.Version}}</td><td>{{.Err}}</td>
</tr>{{end}}
</table>
{{else}}<p>No tools were executed.</p>{{end}}

<footer>Generated by security-pipeline {{.PipelineVersion}}.</footer>
</body>
</html>
`

// ---------- sorting helpers ----------

// findingTarget renders a finding's target without duplicating a port that is
// already part of the reported target string.
func findingTarget(f finding.Finding) string {
	if f.Port != 0 && !strings.HasSuffix(f.Target, fmt.Sprintf(":%d", f.Port)) {
		return fmt.Sprintf("%s:%d", f.Target, f.Port)
	}
	return f.Target
}

func severityRank(s string) int {
	switch s {
	case finding.SeverityCritical:
		return 0
	case finding.SeverityHigh:
		return 1
	case finding.SeverityMedium:
		return 2
	case finding.SeverityLow:
		return 3
	case finding.SeverityInfo:
		return 4
	}
	return 5
}

func sortFindings(fs []finding.Finding) []finding.Finding {
	out := make([]finding.Finding, len(fs))
	copy(out, fs)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if severityRank(a.Severity) != severityRank(b.Severity) {
			return severityRank(a.Severity) < severityRank(b.Severity)
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		return a.Title < b.Title
	})
	return out
}

func sortServices(ss []service.Service) []service.Service {
	out := make([]service.Service, len(ss))
	copy(out, ss)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Protocol < out[j].Protocol
	})
	return out
}
