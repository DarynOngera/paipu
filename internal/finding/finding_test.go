package finding

import "testing"

func mk(tool, target, id, title string) Finding {
	return Finding{
		Title:      title,
		Severity:   SeverityMedium,
		Target:     target,
		Port:       443,
		Protocol:   "tcp",
		Tool:       tool,
		TemplateID: id,
		Type:       "cve",
	}
}

func TestDeduplicateMergesSources(t *testing.T) {
	a := mk("nuclei", "1.2.3.4", "CVE-2021-0001", "XSS in admin")
	b := mk("nikto", "1.2.3.4", "CVE-2021-0001", "xss in admin")
	c := mk("nuclei", "1.2.3.4", "CVE-2021-9999", "Other thing")
	got := Deduplicate([]Finding{a, b, c})
	if len(got) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(got))
	}
	// Sources merged for the duplicate.
	for _, f := range got {
		if f.TemplateID == "CVE-2021-0001" {
			if len(f.Sources) != 2 {
				t.Fatalf("expected 2 sources, got %v", f.Sources)
			}
		}
	}
}

func TestDeduplicatePreservesDistinct(t *testing.T) {
	a := mk("nuclei", "1.2.3.4", "CVE-1", "Same title")
	b := mk("nuclei", "5.6.7.8", "CVE-1", "Same title")
	if len(Deduplicate([]Finding{a, b})) != 2 {
		t.Fatal("distinct targets must not merge")
	}
	c := mk("nuclei", "1.2.3.4", "CVE-1", "Same title")
	c.Port = 8080
	if len(Deduplicate([]Finding{a, c})) != 2 {
		t.Fatal("distinct ports must not merge")
	}
}

func TestNormalizeSeverity(t *testing.T) {
	cases := map[string]string{
		"CRITICAL": SeverityCritical,
		"High":     SeverityHigh,
		"moderate": SeverityMedium,
		"low":      SeverityLow,
		"info":     SeverityInfo,
		"whatever": SeverityUnknown,
	}
	for in, want := range cases {
		if got := NormalizeSeverity(in); got != want {
			t.Errorf("NormalizeSeverity(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMakeIDDeterministic(t *testing.T) {
	if MakeID("nuclei", "k") != MakeID("nuclei", "k") {
		t.Fatal("ID must be deterministic")
	}
}

func TestKeyIgnoresTool(t *testing.T) {
	a := mk("nuclei", "1.2.3.4", "CVE-1", "Title")
	b := mk("nikto", "1.2.3.4", "CVE-1", "Title")
	if a.Key() != b.Key() {
		t.Fatal("key should not depend on tool")
	}
}
