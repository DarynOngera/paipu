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

// RustscanAdapter performs fast port scanning with rustscan.
type RustscanAdapter struct{}

// rustscanArgs builds the scan command; -g gives greppable output. Intrusive
// mode disables batch limiting so all ports are scanned at once.
func rustscanArgs(t *target.Target, intrusive bool) []string {
	if intrusive {
		return []string{"-a", t.NetworkTarget(), "-g", "-b", "65535"}
	}
	return []string{"-a", t.NetworkTarget(), "-g"}
}

// Run scans the target. Discovered ports are not merged into the inventory
// because rustscan does not fingerprint services, so no side effects are
// returned.
func (a *RustscanAdapter) Run(ctx context.Context, r runner.Command, req tool.Request) (runner.Result, tool.SideEffects, error) {
	args := append([]string{"rustscan"}, rustscanArgs(req.Target, req.Intrusive)...)
	res := r.Run(ctx, runner.Options{Timeout: 10 * time.Minute}, args...)
	if res.NotFound {
		return res, tool.SideEffects{}, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, tool.SideEffects{}, ErrToolTimedOut
	}
	return res, tool.SideEffects{}, nil
}

// RustscanDefinition describes the rustscan tool.
func RustscanDefinition() tool.Definition {
	return tool.Definition{
		Name:        "rustscan",
		Description: "fast port scanning",
		Spec: &registry.Tool{Name: "rustscan", Binary: "rustscan", Category: "network",
			Purpose: "fast port scanning", Profiles: []string{registry.ProfileStandard, registry.ProfileDeep},
			Risk: "low", Timeout: 10 * time.Minute, VersionArgs: []string{"--version"}},
		Stage: tool.StageNetwork, Order: 1, Fanout: tool.FanoutSingle,
		Run: &RustscanAdapter{},
	}
}

// parseRustscan extracts ports from greppable lines like "open 127.0.0.1:22".
func parseRustscan(out string) []string {
	ports := []string{}
	seen := map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "open ") {
			continue
		}
		hostport := strings.TrimPrefix(line, "open ")
		if i := strings.LastIndexByte(hostport, ':'); i >= 0 {
			p := hostport[i+1:]
			if !seen[p] {
				seen[p] = true
				ports = append(ports, p)
			}
		}
	}
	return ports
}
