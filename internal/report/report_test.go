package report

import (
	"strings"
	"testing"
	"time"

	"securitypipeline/internal/adapter"
	"securitypipeline/internal/executor"
	"securitypipeline/internal/finding"
	"securitypipeline/internal/registry"
	"securitypipeline/internal/service"
)

func sampleRun() *executor.Run {
	return &executor.Run{
		Target:     "127.0.0.1",
		Profile:    registry.ProfileStandard,
		StartedAt:  time.Date(2026, 8, 4, 10, 0, 0, 0, time.UTC),
		FinishedAt: time.Date(2026, 8, 4, 10, 0, 30, 0, time.UTC),
		Duration:   30 * time.Second,
		Inventory: &service.Inventory{
			Host: "127.0.0.1",
			Services: []service.Service{
				{Port: 22, Protocol: "tcp", State: "open", Name: "ssh"},
				{Port: 9090, Protocol: "tcp", State: "open", Name: "http"},
			},
		},
		WebTargets: []service.WebTarget{{URL: "http://127.0.0.1:9090/", Host: "127.0.0.1", Port: 9090, Status: 200, Title: "Prometheus"}},
		Findings: []finding.Finding{
			{ID: "x", Title: "Log4j RCE", Severity: finding.SeverityCritical, Target: "127.0.0.1", Port: 9090, Protocol: "tcp", Tool: "nuclei", Confidence: "high"},
		},
		Results: []executor.ToolResult{
			{Tool: "nmap", Stage: "network", Status: executor.StatusSuccess, Duration: 5 * time.Second, Version: "7.95", RawDir: "raw/nmap"},
			{Tool: "nuclei", Stage: "vuln", Status: executor.StatusSuccess, Duration: 10 * time.Second, Version: "3.6.1", RawDir: "raw/nuclei"},
			{Tool: "rustscan", Stage: "network", Status: executor.StatusUnavailable, Err: "tool not installed"},
		},
	}
}

func TestSummarizeCounts(t *testing.T) {
	s := Summarize(sampleRun(), nil)
	if s.Counts.Services != 2 || s.Counts.OpenPorts != 2 || s.Counts.HTTP != 1 || s.Counts.SSH != 1 {
		t.Fatalf("bad service counts: %+v", s.Counts)
	}
	if s.Counts.WebTargets != 1 || s.Counts.Findings != 1 || s.Counts.Critical != 1 {
		t.Fatalf("bad finding counts: %+v", s.Counts)
	}
	if s.Counts.ToolsRun != 2 || s.Counts.ToolsUnavailable != 1 {
		t.Fatalf("bad tool counts: %+v", s.Counts)
	}
}

func TestSummarizeAttachesRawRef(t *testing.T) {
	s := Summarize(sampleRun(), nil)
	if len(s.Findings) != 1 {
		t.Fatalf("findings = %+v", s.Findings)
	}
	if s.Findings[0].RawRef != "raw/nuclei" {
		t.Fatalf("expected raw/nuclei ref, got %q", s.Findings[0].RawRef)
	}
}

func TestManifestTools(t *testing.T) {
	reg := registry.New()
	for _, d := range adapter.Definitions() {
		if d.Spec == nil {
			continue
		}
		cp := *d.Spec
		cp.MarkAvailable("1.0")
		reg.Register(&cp)
	}
	reg.Get("katana").MarkMissing()
	m := BuildManifest(sampleRun(), reg)
	if m.Tool != "security-pipeline" || m.Target != "127.0.0.1" || m.Profile != registry.ProfileStandard {
		t.Fatalf("bad manifest header: %+v", m)
	}
	if len(m.Tools) != len(adapter.Definitions()) {
		t.Fatalf("expected %d tools, got %d", len(adapter.Definitions()), len(m.Tools))
	}
	for _, ti := range m.Tools {
		if ti.Name == "katana" && ti.State != string(registry.Missing) {
			t.Fatalf("katana should be missing, got %s", ti.State)
		}
	}
	if m.RawDir != "raw" || m.NormalizedDir != "normalized" || m.ReportsDir != "reports" {
		t.Fatalf("bad dir layout: %+v", m)
	}
}

func TestMarkdownSections(t *testing.T) {
	md := string(Markdown(Summarize(sampleRun(), nil)))
	for _, want := range []string{
		"# Security Assessment Report",
		"**Target:** `127.0.0.1`",
		"## Executive Summary",
		"## Attack Surface",
		"| 22 | tcp | open | ssh |",
		"## Web Targets",
		"http://127.0.0.1:9090/",
		"## Findings (1)",
		"[critical] Log4j RCE",
		"**Raw evidence:** `raw/nuclei`",
		"## Tool Execution",
		"| rustscan | network | unavailable |",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown missing %q\n%s", want, md)
		}
	}
}

func TestMarkdownEmpty(t *testing.T) {
	run := sampleRun()
	run.Inventory.Services = nil
	run.WebTargets = nil
	run.Subdomains = nil
	run.Findings = nil
	run.Results = nil
	md := string(Markdown(Summarize(run, nil)))
	for _, want := range []string{"No open services were discovered.", "No live web targets were confirmed.", "No subdomains were enumerated (or the stage was not applicable).", "No findings were reported by any executed tool.", "No tools were executed."} {
		if !strings.Contains(md, want) {
			t.Fatalf("empty markdown missing %q\n%s", want, md)
		}
	}
}

func TestMarkdownSubdomains(t *testing.T) {
	run := sampleRun()
	run.Subdomains = []string{"api.example.com", "www.example.com"}
	s := Summarize(run, nil)
	if s.Counts.Subdomains != 2 {
		t.Fatalf("subdomain count = %d, want 2", s.Counts.Subdomains)
	}
	md := string(Markdown(s))
	for _, want := range []string{"## Subdomains", "- api.example.com", "- www.example.com"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown missing %q\n%s", want, md)
		}
	}
	h := string(HTML(s))
	if !strings.Contains(h, "api.example.com") || !strings.Contains(h, "<h2>Subdomains</h2>") {
		t.Fatal("html missing subdomain section")
	}
}

func TestMarkdownSortedSeverity(t *testing.T) {
	run := sampleRun()
	run.Findings = []finding.Finding{
		{Title: "low one", Severity: finding.SeverityLow, Tool: "a", Target: "x"},
		{Title: "high one", Severity: finding.SeverityHigh, Tool: "b", Target: "x"},
		{Title: "crit one", Severity: finding.SeverityCritical, Tool: "c", Target: "x"},
	}
	s := Summarize(run, nil)
	fs := s.SortedFindings()
	if fs[0].Severity != finding.SeverityCritical || fs[1].Severity != finding.SeverityHigh || fs[2].Severity != finding.SeverityLow {
		t.Fatalf("bad severity order: %+v", fs)
	}
}

func TestHTMLEscapes(t *testing.T) {
	run := sampleRun()
	run.Findings[0].Title = `<script>alert(1)</script>`
	h := string(HTML(Summarize(run, nil)))
	if !strings.Contains(h, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatal("html output should escape finding titles")
	}
	if strings.Contains(h, "<script>alert(1)") {
		t.Fatal("html output must not contain raw script tag")
	}
	for _, want := range []string{"Security Assessment Report", "raw/nuclei", "Prometheus"} {
		if !strings.Contains(h, want) {
			t.Fatalf("html missing %q", want)
		}
	}
}

func TestJSONRoundTrip(t *testing.T) {
	s := Summarize(sampleRun(), nil)
	out := JSON(s)
	if !strings.Contains(string(out), `"findings"`) || !strings.Contains(string(out), `"critical"`) {
		t.Fatalf("bad json output: %s", out)
	}
}

func TestNoDuplicatedPortInReport(t *testing.T) {
	run := sampleRun()
	// nuclei reports Target already containing host:port while Port is also set.
	run.Findings[0].Target = "127.0.0.1:9090"
	run.Findings[0].Port = 9090
	md := string(Markdown(Summarize(run, nil)))
	if strings.Contains(md, "127.0.0.1:9090:9090") {
		t.Fatalf("report duplicated the port:\n%s", md)
	}
	if !strings.Contains(md, "`127.0.0.1:9090`") {
		t.Fatalf("report should show host:port target:\n%s", md)
	}
}
