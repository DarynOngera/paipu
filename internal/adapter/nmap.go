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
)

// NmapAdapter executes and parses nmap.
type NmapAdapter struct {
	// Intrusive escalates the scan: full port range, version + script +
	// OS detection.
	Intrusive bool
}

// Name returns the registry tool name.
func (a *NmapAdapter) Name() string { return "nmap" }

// Args builds the argv for a network scan. Output is emitted as XML on stdout.
// OS detection (-O) needs root and would abort the whole scan for unprivileged
// operators, so it is only added when running as root.
func (a *NmapAdapter) Args(t *target.Target) []string {
	if a.Intrusive {
		args := []string{"-p-", "-sV", "-sC", "-Pn", "-T4", "-oX", "-"}
		if os.Geteuid() == 0 {
			args = append(args, "-O")
		}
		return append(args, t.NetworkTarget())
	}
	return []string{"-sV", "-Pn", "-T4", "-oX", "-", t.NetworkTarget()}
}

// Available reports whether the binary is present.
func (a *NmapAdapter) Available(reg *registry.Registry) bool {
	tt := reg.Get("nmap")
	return tt != nil && tt.Present()
}

// Run executes nmap against the target and parses the service inventory.
func (a *NmapAdapter) Run(ctx context.Context, r Runner, t *target.Target) (runner.Result, *service.Inventory, error) {
	args := append([]string{"nmap"}, a.Args(t)...)
	res := r.Run(ctx, runner.Options{Timeout: 20 * time.Minute}, args...)
	inv, err := service.ParseNmapOutput(res.Stdout)
	if err != nil {
		return res, nil, err
	}
	if res.NotFound {
		return res, inv, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, inv, ErrToolTimedOut
	}
	return res, inv, nil
}
