// Package adapter implements one adapter per security tool.
package adapter

import (
	"context"
	"os"
	"time"

	"securitypipeline/internal/registry"
	"securitypipeline/internal/runner"
	"securitypipeline/internal/service"
	"securitypipeline/internal/target"
	"securitypipeline/internal/tool"
)

// NmapAdapter executes and parses nmap.
type NmapAdapter struct{}

// nmapArgs builds the argv for a network scan. Output is emitted as XML on
// stdout. Intrusive mode escalates the scan: full port range, version +
// script + OS detection. OS detection (-O) needs root and would abort the
// whole scan for unprivileged operators, so it is only added when running as
// root.
func nmapArgs(t *target.Target, intrusive bool) []string {
	if intrusive {
		args := []string{"-p-", "-sV", "-sC", "-Pn", "-T4", "-oX", "-"}
		if os.Geteuid() == 0 {
			args = append(args, "-O")
		}
		return append(args, t.NetworkTarget())
	}
	return []string{"-sV", "-Pn", "-T4", "-oX", "-", t.NetworkTarget()}
}

// Run executes nmap against the target.
func (a *NmapAdapter) Run(ctx context.Context, r runner.Command, req tool.Request) (runner.Result, tool.SideEffects, error) {
	args := append([]string{"nmap"}, nmapArgs(req.Target, req.Intrusive)...)
	res := r.Run(ctx, runner.Options{Timeout: 20 * time.Minute}, args...)
	var sfx tool.SideEffects
	if res.NotFound {
		return res, sfx, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, sfx, ErrToolTimedOut
	}
	return res, sfx, nil
}

// NmapDefinition describes the nmap tool.
func NmapDefinition() tool.Definition {
	return tool.Definition{
		Name:        "nmap",
		Description: "network discovery",
		Spec: &registry.Tool{Name: "nmap", Binary: "nmap", Category: "network",
			Purpose: "port and service discovery", Profiles: []string{registry.ProfileQuick, registry.ProfileStandard, registry.ProfileDeep},
			Risk: "low", Timeout: 20 * time.Minute, VersionArgs: []string{"--version"}},
		Stage: tool.StageNetwork, Order: 0, Fanout: tool.FanoutSingle,
		Run:            &NmapAdapter{},
		BuildInventory: func(res runner.Result) (*service.Inventory, error) { return service.ParseNmapOutput(res.Stdout) },
	}
}
