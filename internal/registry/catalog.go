package registry

import (
	"context"
	"time"
)

// Profile identifiers.
const (
	ProfileQuick    = "quick"
	ProfileStandard = "standard"
	ProfileDeep     = "deep"
)

// DefaultProfiles are the supported assessment profiles in execution order
// (display and default selection only; the stage DAG orders actual runs).
var DefaultProfiles = []string{ProfileQuick, ProfileStandard, ProfileDeep}

// DefaultTools returns the registry catalog. Tools that require --active are
// marked Active; exploitation/credential-attack tools are marked Intrusive and
// are only ever planned when --enable-intrusive is passed with --profile deep.
func DefaultTools() []*Tool {
	d := func(minutes int) time.Duration { return time.Duration(minutes) * time.Minute }

	return []*Tool{
		{Name: "nmap", Binary: "nmap", Category: "network", Purpose: "port and service discovery", Profiles: []string{ProfileQuick, ProfileStandard, ProfileDeep}, Risk: "low", Timeout: d(20), VersionArgs: []string{"--version"}},
		{Name: "rustscan", Binary: "rustscan", Category: "network", Purpose: "fast port scanning", Profiles: []string{ProfileStandard, ProfileDeep}, Risk: "low", Timeout: d(10), VersionArgs: []string{"--version"}},
		{Name: "masscan", Binary: "masscan", Category: "network", Purpose: "high-speed port scanning", Profiles: []string{ProfileDeep}, Risk: "medium", Timeout: d(20), VersionArgs: []string{"--version"}},
		{Name: "subfinder", Binary: "subfinder", Category: "network", Purpose: "passive subdomain enumeration", Profiles: []string{ProfileStandard, ProfileDeep}, Risk: "low", Timeout: d(15), VersionArgs: []string{"-version"}},
		{Name: "amass", Binary: "amass", Category: "network", Purpose: "attack surface / subdomain enumeration", Profiles: []string{ProfileDeep}, Risk: "low", Timeout: d(20), VersionArgs: []string{"-version"}},
		{Name: "httpx", Binary: "httpx", Category: "http", Purpose: "HTTP service probing", Profiles: []string{ProfileQuick, ProfileStandard, ProfileDeep}, Risk: "low", Timeout: d(10), VersionArgs: []string{"-version"}, StrictIdentity: true},
		{Name: "katana", Binary: "katana", Category: "http", Purpose: "web crawling", Profiles: []string{ProfileStandard, ProfileDeep}, Risk: "low", Timeout: d(20), VersionArgs: []string{"-version"}},
		{Name: "feroxbuster", Binary: "feroxbuster", Category: "http", Purpose: "recursive content discovery", Profiles: []string{ProfileStandard, ProfileDeep}, Risk: "medium", Active: true, Timeout: d(20), VersionArgs: []string{"--version"}},
		{Name: "gobuster", Binary: "gobuster", Category: "http", Purpose: "directory/file content discovery", Profiles: []string{ProfileStandard, ProfileDeep}, Risk: "medium", Active: true, Timeout: d(15), VersionArgs: []string{"version"}},
		{Name: "ffuf", Binary: "ffuf", Category: "http", Purpose: "fuzzing and content discovery", Profiles: []string{ProfileDeep}, Risk: "medium", Active: true, Timeout: d(20), VersionArgs: []string{"-V"}},
		{Name: "nuclei", Binary: "nuclei", Category: "vuln", Purpose: "template-based vulnerability scanning", Profiles: []string{ProfileQuick, ProfileStandard, ProfileDeep}, Risk: "low", Timeout: d(30), VersionArgs: []string{"-version"}},
		{Name: "nikto", Binary: "nikto", Category: "vuln", Purpose: "web server vulnerability scanning", Profiles: []string{ProfileStandard, ProfileDeep}, Risk: "low", Timeout: d(20), VersionArgs: []string{"-Version"}},
		{Name: "arjun", Binary: "arjun", Category: "param", Purpose: "HTTP parameter discovery", Profiles: []string{ProfileDeep}, Risk: "medium", Active: true, Timeout: d(15), VersionArgs: []string{"--version"}},
		{Name: "paramspider", Binary: "paramspider", Category: "param", Purpose: "URL parameter spidering", Profiles: []string{ProfileDeep}, Risk: "medium", Active: true, Timeout: d(15), VersionArgs: []string{"--version"}},
		{Name: "trivy", Binary: "trivy", Category: "container", Purpose: "container and filesystem vulnerability scanning", Profiles: []string{ProfileDeep}, Risk: "low", Timeout: d(30), VersionArgs: []string{"--version"}},
		{Name: "checkov", Binary: "checkov", Category: "iac", Purpose: "IaC misconfiguration scanning", Profiles: []string{ProfileDeep}, Risk: "low", Timeout: d(20), VersionArgs: []string{"--version"}},
		{Name: "terrascan", Binary: "terrascan", Category: "iac", Purpose: "IaC misconfiguration scanning", Profiles: []string{ProfileDeep}, Risk: "low", Timeout: d(20), VersionArgs: []string{"version"}},
		// Intrusive tools: gated behind --enable-intrusive + --profile deep.
		{Name: "whatweb", Binary: "whatweb", Category: "http", Purpose: "web technology fingerprinting", Profiles: []string{ProfileDeep}, Risk: "low", Intrusive: true, Timeout: d(10), VersionArgs: []string{"--version"}},
		{Name: "sqlmap", Binary: "sqlmap", Category: "intrusive", Purpose: "SQL injection detection and exploitation", Profiles: []string{ProfileDeep}, Risk: "high", Intrusive: true, Timeout: d(30), VersionArgs: []string{"--version"}},
		{Name: "hydra", Binary: "hydra", Category: "intrusive", Purpose: "online credential attack", Profiles: []string{ProfileDeep}, Risk: "high", Intrusive: true, Timeout: d(20), VersionArgs: []string{"-h"}},
		{Name: "medusa", Binary: "medusa", Category: "intrusive", Purpose: "parallel credential attack", Profiles: []string{ProfileDeep}, Risk: "high", Intrusive: true, Timeout: d(20), VersionArgs: []string{"-V"}},
		{Name: "msfconsole", Binary: "msfconsole", Category: "intrusive", Purpose: "Metasploit Framework credentialed login scan", Profiles: []string{ProfileDeep}, Risk: "high", Intrusive: true, Timeout: d(30), VersionArgs: []string{"--version"}},
	}
}

// BuildDefault creates a registry populated with the default catalog and
// probes it for local availability.
func BuildDefault(ctx context.Context) *Registry {
	r := New()
	for _, t := range DefaultTools() {
		r.Register(t)
	}
	r.Probe(ctx)
	return r
}
