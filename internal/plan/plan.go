// Package plan builds the deterministic execution plan for a target+profile.
// All tool metadata (stage, ordering, dependency and prereq gates) lives in
// the tool definitions; this package only applies the operator's options and
// target shape to the catalog.
package plan

import (
	"sort"

	"securitypipeline/internal/registry"
	"securitypipeline/internal/target"
	"securitypipeline/internal/tool"
)

// Stage identifies the pipeline stage a step belongs to. It aliases tool.Stage
// so callers keep using plan.Stage while the definitions remain the source of
// truth.
type Stage = tool.Stage

// Stage constants mirror tool.Stage so existing plan.Stage references keep
// compiling.
const (
	StageNetwork   = tool.StageNetwork
	StageProbe     = tool.StageProbe
	StageCrawl     = tool.StageCrawl
	StageContent   = tool.StageContent
	StageVuln      = tool.StageVuln
	StageParam     = tool.StageParam
	StageIaC       = tool.StageIaC
	StageIntrusive = tool.StageIntrusive
	StageInventory = tool.StageInventory
)

// Wordlists are explicit credential wordlist paths (empty = auto-discovered
// small defaults). Intrusive credential tools consume these.
type Wordlists = tool.Wordlists

// Step is one planned tool execution.
type Step struct {
	Tool         string
	Stage        Stage
	Description  string
	Order        int
	DependsOn    []string
	NeedsHTTP    bool // requires HTTP services in the inventory
	NeedsWeb     bool // requires confirmed live web targets
	Active       bool // requires --active
	Intrusive    bool // requires --enable-intrusive (exploitation/credential tools)
	NeedsService bool // requires a credential-bearing service discovered at runtime
	DomainOnly   bool // requires a hostname target (subdomain enumeration)
	AlwaysRun    bool // runs regardless of tool availability (e.g. composite adapters)
}

// Options control plan construction.
type Options struct {
	Profile    string
	NoWeb      bool
	NoVuln     bool
	Active     bool
	Intrusive  bool
	Authorized bool // asserts explicit authorization; required for intrusive steps
	Wordlists  Wordlists
}

// Plan is an ordered, deterministic list of steps plus its metadata.
type Plan struct {
	Profile string
	Target  string
	Steps   []Step
}

// Build constructs the deterministic plan for the given profile/options/target.
// defs is the tool catalog (adapter.Definitions()); tools not registered in reg
// are skipped.
func Build(reg *registry.Registry, defs []tool.Definition, opts Options, t *target.Target) *Plan {
	idx := tool.Index(defs)
	domainTarget := t.Kind == target.Hostname || t.Kind == target.URL
	localTarget := t.Host == "127.0.0.1" || t.Host == "::1" || t.Host == "localhost"

	steps := []Step{}
	for _, tt := range reg.ForProfile(opts.Profile) {
		def, ok := idx[tt.Name]
		if !ok {
			continue
		}
		if def.Active && !opts.Active {
			continue
		}
		if def.Intrusive && (!opts.Intrusive || !opts.Authorized || opts.Profile != registry.ProfileDeep) {
			continue
		}
		if def.DomainOnly && !domainTarget {
			continue
		}
		if def.LocalOnly && !(localTarget && opts.Profile == registry.ProfileDeep) {
			continue
		}
		steps = append(steps, Step{
			Tool:         tt.Name,
			Stage:        def.Stage,
			Description:  def.Description,
			Order:        def.Order,
			DependsOn:    def.DependsOn,
			NeedsHTTP:    def.NeedsHTTP,
			NeedsWeb:     def.NeedsWeb,
			Active:       def.Active,
			Intrusive:    def.Intrusive,
			NeedsService: def.NeedsService,
			DomainOnly:   def.DomainOnly,
			AlwaysRun:    def.RunAlways,
		})
	}

	// Stable ordering by stage tier, definition order, then stage and name.
	sort.SliceStable(steps, func(i, j int) bool {
		if tier(steps[i].Stage) != tier(steps[j].Stage) {
			return tier(steps[i].Stage) < tier(steps[j].Stage)
		}
		if steps[i].Order != steps[j].Order {
			return steps[i].Order < steps[j].Order
		}
		if steps[i].Stage != steps[j].Stage {
			return steps[i].Stage < steps[j].Stage
		}
		return steps[i].Tool < steps[j].Tool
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
