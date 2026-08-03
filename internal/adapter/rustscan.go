package adapter

import (
	"bufio"
	"context"
	"strings"
	"time"

	"securitypipeline/internal/registry"
	"securitypipeline/internal/runner"
	"securitypipeline/internal/target"
)

// RustscanAdapter performs fast port scanning with rustscan.
type RustscanAdapter struct {
	// Intrusive disables batch limiting so all ports are scanned at once.
	Intrusive bool
}

// Name returns the registry tool name.
func (a *RustscanAdapter) Name() string { return "rustscan" }

// Available reports whether the binary is present.
func (a *RustscanAdapter) Available(reg *registry.Registry) bool {
	tt := reg.Get("rustscan")
	return tt != nil && tt.Present()
}

// Args builds the scan command; -g gives greppable output.
func (a *RustscanAdapter) Args(t *target.Target) []string {
	if a.Intrusive {
		return []string{"-a", t.NetworkTarget(), "-g", "-b", "65535"}
	}
	return []string{"-a", t.NetworkTarget(), "-g"}
}

// Run scans the target and returns the result plus discovered ports.
func (a *RustscanAdapter) Run(ctx context.Context, r Runner, t *target.Target) (runner.Result, []string, error) {
	args := append([]string{"rustscan"}, a.Args(t)...)
	res := r.Run(ctx, runner.Options{Timeout: 10 * time.Minute}, args...)
	ports := parseRustscan(res.Stdout)
	if res.NotFound {
		return res, ports, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, ports, ErrToolTimedOut
	}
	return res, ports, nil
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
