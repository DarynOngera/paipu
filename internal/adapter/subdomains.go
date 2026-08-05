package adapter

import (
	"bufio"
	"context"
	"strings"
	"time"

	"securitypipeline/internal/registry"
	"securitypipeline/internal/runner"
	"securitypipeline/internal/target"
	"securitypipeline/internal/tool"
)

// AmassAdapter performs passive subdomain enumeration with amass (deep
// profile). Passive mode does not emit names during the scan, so results are
// read back from amass's local database with `amass db -names`.
type AmassAdapter struct{}

// amassEnumArgs builds the enumeration command. -timeout bounds the scan in
// minutes.
func amassEnumArgs(t *target.Target) []string {
	return []string{"enum", "-passive", "-timeout", "5", "-d", t.Host}
}

// amassDBArgs builds the database read-back command that lists discovered names.
func amassDBArgs(t *target.Target) []string {
	return []string{"db", "-names", "-d", t.Host}
}

// Run enumerates subdomains and returns the discovered names.
func (a *AmassAdapter) Run(ctx context.Context, r runner.Command, req tool.Request) (runner.Result, tool.SideEffects, error) {
	enumArgs := append([]string{"amass"}, amassEnumArgs(req.Target)...)
	resEnum := r.Run(ctx, runner.Options{Timeout: 10 * time.Minute}, enumArgs...)
	if resEnum.NotFound {
		return resEnum, tool.SideEffects{}, ErrToolUnavailable
	}
	if resEnum.TimedOut {
		return resEnum, tool.SideEffects{}, ErrToolTimedOut
	}
	dbArgs := append([]string{"amass"}, amassDBArgs(req.Target)...)
	res := r.Run(ctx, runner.Options{Timeout: 5 * time.Minute}, dbArgs...)
	subdomains := parseSubdomains(res.Stdout)
	if res.NotFound {
		return res, tool.SideEffects{Subdomains: subdomains}, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, tool.SideEffects{Subdomains: subdomains}, ErrToolTimedOut
	}
	return res, tool.SideEffects{Subdomains: subdomains}, nil
}

// AmassDefinition describes the amass tool.
func AmassDefinition() tool.Definition {
	return tool.Definition{
		Name:        "amass",
		Description: "attack surface / subdomain enumeration",
		Spec: &registry.Tool{Name: "amass", Binary: "amass", Category: "network",
			Purpose: "attack surface / subdomain enumeration", Profiles: []string{registry.ProfileDeep},
			Risk: "low", Timeout: 20 * time.Minute, VersionArgs: []string{"-version"}},
		Stage: tool.StageNetwork, Order: 4, Fanout: tool.FanoutSingle, DomainOnly: true,
		Run: &AmassAdapter{},
	}
}

// SubfinderAdapter performs passive subdomain enumeration with subfinder
// (standard/deep profiles). -silent limits output to resolved names only.
type SubfinderAdapter struct{}

// subfinderArgs builds the enumeration command.
func subfinderArgs(t *target.Target) []string {
	return []string{"-d", t.Host, "-silent"}
}

// Run enumerates subdomains and returns the discovered names.
func (a *SubfinderAdapter) Run(ctx context.Context, r runner.Command, req tool.Request) (runner.Result, tool.SideEffects, error) {
	args := append([]string{"subfinder"}, subfinderArgs(req.Target)...)
	res := r.Run(ctx, runner.Options{Timeout: 15 * time.Minute}, args...)
	subdomains := parseSubdomains(res.Stdout)
	if res.NotFound {
		return res, tool.SideEffects{Subdomains: subdomains}, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, tool.SideEffects{Subdomains: subdomains}, ErrToolTimedOut
	}
	return res, tool.SideEffects{Subdomains: subdomains}, nil
}

// SubfinderDefinition describes the subfinder tool.
func SubfinderDefinition() tool.Definition {
	return tool.Definition{
		Name:        "subfinder",
		Description: "passive subdomain enumeration",
		Spec: &registry.Tool{Name: "subfinder", Binary: "subfinder", Category: "network",
			Purpose: "passive subdomain enumeration", Profiles: []string{registry.ProfileStandard, registry.ProfileDeep},
			Risk: "low", Timeout: 15 * time.Minute, VersionArgs: []string{"-version"}},
		Stage: tool.StageNetwork, Order: 3, Fanout: tool.FanoutSingle, DomainOnly: true,
		Run: &SubfinderAdapter{},
	}
}

// parseSubdomains extracts FQDN lines from tool output, skipping banners,
// progress logs and blank lines.
func parseSubdomains(out string) []string {
	names := []string{}
	seen := map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.ContainsAny(line, " []*#") || !strings.Contains(line, ".") {
			continue
		}
		if !seen[line] {
			seen[line] = true
			names = append(names, line)
		}
	}
	return names
}
