// Package plan builds the deterministic execution plan for a target+profile.
package plan

import (
	"sort"

	"securitypipeline/internal/registry"
	"securitypipeline/internal/target"
)

// Stage identifies the pipeline stage a step belongs to.
type Stage string

const (
	StageNetwork   Stage = "network"
	StageProbe     Stage = "http-probe"
	StageCrawl     Stage = "crawl"
	StageContent   Stage = "content"
	StageVuln      Stage = "vuln"
	StageParam     Stage = "param"
	StageIaC       Stage = "iac"
	StageIntrusive Stage = "intrusive"
	StageInventory Stage = "inventory"
)

// Step is one planned tool execution.
type Step struct {
	Tool         string
	Stage        Stage
	DependsOn    []string
	NeedsHTTP    bool // requires HTTP services in the inventory
	NeedsWeb     bool // requires confirmed live web targets
	Active       bool // requires --active
	Intrusive    bool // requires --enable-intrusive (exploitation/credential tools)
	NeedsService bool // requires a credential-bearing service discovered at runtime
	DomainOnly   bool // requires a hostname target (subdomain enumeration)
}

// Description returns a short purpose label for display.
func (s Step) Description() string {
	switch s.Tool {
	case "nmap":
		return "network discovery"
	case "rustscan":
		return "fast port scanning"
	case "masscan":
		return "high-speed port scanning"
	case "subfinder", "amass":
		return "subdomain enumeration"
	case "httpx":
		return "HTTP probing"
	case "katana":
		return "web crawling"
	case "gobuster", "feroxbuster", "ffuf":
		return "content discovery"
	case "nuclei":
		return "vulnerability detection"
	case "nikto":
		return "web vulnerability scanning"
	case "arjun", "paramspider":
		return "parameter discovery"
	case "trivy":
		return "container / filesystem scan"
	case "checkov", "terrascan":
		return "IaC misconfiguration scan"
	case "whatweb":
		return "web technology fingerprinting"
	case "sqlmap":
		return "SQL injection detection and exploitation"
	case "hydra", "medusa":
		return "online credential attack"
	case "msfconsole":
		return "Metasploit credentialed login scan"
	}
	return "assessment"
}

// Options control plan construction.
type Options struct {
	Profile   string
	NoWeb     bool
	NoVuln    bool
	Active    bool
	Intrusive bool
	Wordlists Wordlists
}

// Wordlists are explicit credential wordlist paths (empty = auto-discovered
// small defaults). Intrusive credential tools consume these.
type Wordlists struct {
	Users     string
	Passwords string
}

// Plan is an ordered, deterministic list of steps plus its metadata.
type Plan struct {
	Profile string
	Target  string
	Steps   []Step
}

// stepMeta describes a tool's placement in the DAG.
type stepMeta struct {
	stage        Stage
	dependsOn    []string
	needsHTTP    bool
	needsWeb     bool
	active       bool
	intrusive    bool
	needsService bool
	domainOnly   bool
	order        int
}

var stepTable = map[string]stepMeta{
	"nmap":        {stage: StageNetwork, order: 0},
	"rustscan":    {stage: StageNetwork, order: 1},
	"masscan":     {stage: StageNetwork, order: 2},
	"subfinder":   {stage: StageNetwork, order: 3, domainOnly: true},
	"amass":       {stage: StageNetwork, order: 4, domainOnly: true},
	"httpx":       {stage: StageProbe, order: 0, dependsOn: []string{"nmap"}, needsHTTP: true},
	"katana":      {stage: StageCrawl, order: 0, dependsOn: []string{"httpx"}, needsWeb: true},
	"gobuster":    {stage: StageContent, order: 0, dependsOn: []string{"httpx"}, needsWeb: true, active: true},
	"feroxbuster": {stage: StageContent, order: 1, dependsOn: []string{"httpx"}, needsWeb: true, active: true},
	"ffuf":        {stage: StageContent, order: 2, dependsOn: []string{"httpx"}, needsWeb: true, active: true},
	"nuclei":      {stage: StageVuln, order: 0, dependsOn: []string{"httpx"}, needsWeb: true},
	"nikto":       {stage: StageVuln, order: 1, dependsOn: []string{"httpx"}, needsWeb: true},
	"arjun":       {stage: StageParam, order: 0, dependsOn: []string{"httpx"}, needsWeb: true, active: true},
	"paramspider": {stage: StageParam, order: 1, dependsOn: []string{"httpx"}, needsWeb: true, active: true},
	"trivy":       {stage: StageIaC, order: 0},
	"checkov":     {stage: StageIaC, order: 1},
	"terrascan":   {stage: StageIaC, order: 2},
	"whatweb":     {stage: StageIntrusive, order: 0, dependsOn: []string{"httpx"}, needsWeb: true, intrusive: true},
	"sqlmap":      {stage: StageIntrusive, order: 1, dependsOn: []string{"httpx"}, needsWeb: true, intrusive: true},
	"hydra":       {stage: StageIntrusive, order: 2, needsService: true, intrusive: true},
	"medusa":      {stage: StageIntrusive, order: 3, needsService: true, intrusive: true},
	"msfconsole":  {stage: StageIntrusive, order: 4, needsService: true, intrusive: true},
}

// Build constructs the deterministic plan for the given profile/options/target.
func Build(reg *registry.Registry, opts Options, t *target.Target) *Plan {
	domainTarget := t.Kind == target.Hostname || t.Kind == target.URL
	localTarget := t.Host == "127.0.0.1" || t.Host == "::1" || t.Host == "localhost"

	steps := []Step{}
	for _, tool := range reg.ForProfile(opts.Profile) {
		meta, ok := stepTable[tool.Name]
		if !ok {
			continue
		}
		if meta.active && !opts.Active {
			continue
		}
		if meta.intrusive && (!opts.Intrusive || opts.Profile != registry.ProfileDeep) {
			continue
		}
		if meta.domainOnly && !domainTarget {
			continue
		}
		if meta.stage == StageIaC && !(localTarget && opts.Profile == registry.ProfileDeep) {
			continue
		}
		steps = append(steps, Step{
			Tool:         tool.Name,
			Stage:        meta.stage,
			DependsOn:    meta.dependsOn,
			NeedsHTTP:    meta.needsHTTP,
			NeedsWeb:     meta.needsWeb,
			Active:       meta.active,
			Intrusive:    meta.intrusive,
			NeedsService: meta.needsService,
			DomainOnly:   meta.domainOnly,
		})
	}

	// Stable ordering by stage tier then catalog order.
	sort.SliceStable(steps, func(i, j int) bool {
		if tier(steps[i].Stage) != tier(steps[j].Stage) {
			return tier(steps[i].Stage) < tier(steps[j].Stage)
		}
		return stepTable[steps[i].Tool].order < stepTable[steps[j].Tool].order
	})

	return &Plan{Profile: opts.Profile, Target: t.Raw, Steps: steps}
}

func tier(s Stage) int {
	switch s {
	case StageNetwork, StageIaC:
		return 0
	case StageProbe:
		return 1
	case StageCrawl, StageContent, StageParam:
		return 2
	case StageVuln:
		return 3
	case StageIntrusive:
		return 4
	}
	return 9
}

// Tier returns the execution tier for a stage (network, probe, content, vuln).
func Tier(s Stage) int { return tier(s) }
