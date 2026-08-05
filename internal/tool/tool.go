// Package tool defines the single source of truth for the security tools the
// pipeline can orchestrate: their catalog entry, plan metadata, fan-out shape
// and execution driver. It is the extension point — adding a tool means
// defining one tool.Definition and registering it via the adapter catalog.
package tool

import (
	"context"

	"securitypipeline/internal/finding"
	"securitypipeline/internal/registry"
	"securitypipeline/internal/runner"
	"securitypipeline/internal/service"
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

// Fanout describes how one planned step expands into executions.
type Fanout string

const (
	// FanoutSingle runs once against the target (network scanners, subdomain
	// enumeration).
	FanoutSingle Fanout = "single"
	// FanoutURLsBatch runs once over all confirmed live web URLs (crawlers,
	// batch scanners, the HTTP probe).
	FanoutURLsBatch Fanout = "urls-batch"
	// FanoutPerURL runs once per confirmed live web URL (per-URL scanners).
	FanoutPerURL Fanout = "per-url"
	// FanoutPerService runs once per eligible credential-bearing service.
	FanoutPerService Fanout = "per-service"
)

// Wordlists are explicit credential wordlist paths (empty = auto-discovered
// small defaults). Intrusive credential tools consume these.
type Wordlists struct {
	Users     string
	Passwords string
}

// Request carries everything a driver may need for one fan-out unit. Only the
// fields relevant to the tool's fan-out shape are populated.
type Request struct {
	Target    *target.Target   // FanoutSingle: network/subdomain tools
	URLs      []string         // FanoutURLsBatch
	URL       string           // FanoutPerURL
	Service   *service.Service // FanoutPerService
	Host      string           // FanoutPerService: target host
	Wordlists Wordlists        // FanoutPerService: credential wordlists
	Intrusive bool             // escalate behavior (nmap -p-, nuclei -tags intrusive, ...)
}

// SideEffects are the byproducts of a successful tool run that are merged back
// into the assessment run.
type SideEffects struct {
	Services   []service.Service
	Subdomains []string
	WebTech    map[string][]string
	WebTargets []service.WebTarget
	Findings   []finding.Finding
}

// ToolRunner executes one fan-out unit of a security tool and returns the raw
// result plus any parsed side effects. Adapters implement this interface.
type ToolRunner interface {
	Run(ctx context.Context, r runner.Command, req Request) (runner.Result, SideEffects, error)
}

// Definition fully describes one tool: its catalog entry, where it lives in
// the plan, how one planned step expands, and how to run it. Run may be nil
// for tools that are cataloged but not yet implemented; the executor records
// an honest skipped row instead of running them.
type Definition struct {
	Name           string
	Description    string
	Spec           *registry.Tool
	Stage          Stage
	Order          int
	DependsOn      []string
	NeedsHTTP      bool     // requires HTTP services in the inventory
	NeedsWeb       bool     // requires confirmed live web targets
	NeedsService   bool     // requires a credential-bearing service discovered at runtime
	NeedsWordlists bool     // requires username/password wordlists
	NeedsWordlist  bool     // requires a content-discovery wordlist file
	DomainOnly     bool     // requires a hostname target (subdomain enumeration)
	Active         bool     // requires --active
	Intrusive      bool     // requires --enable-intrusive (exploitation/credential tools)
	RunAlways      bool     // bypass the availability gate; the runner decides availability
	LocalOnly      bool     // only applies to local targets (deep profile; container/IaC scans)
	Services       []string // eligible credential-service kinds for FanoutPerService
	Fanout         Fanout
	Run            ToolRunner
	// BuildInventory turns a successful tool's stdout into the base inventory
	// (used by nmap). It is optional.
	BuildInventory func(runner.Result) (*service.Inventory, error)
}

// ServiceClassifiers maps a credential-service kind to its matcher.
var ServiceClassifiers = map[string]func(service.Service) bool{
	"ssh":      service.ClassifySSH,
	"http":     service.ClassifyHTTP,
	"postgres": service.ClassifyPostgres,
}

// Index maps tool definitions by name for lookups during planning.
func Index(defs []Definition) map[string]Definition {
	m := make(map[string]Definition, len(defs))
	for _, d := range defs {
		if d.Name != "" {
			m[d.Name] = d
		}
	}
	return m
}
