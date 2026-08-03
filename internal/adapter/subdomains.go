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

// AmassAdapter performs passive subdomain enumeration with amass (deep
// profile). Passive mode does not emit names during the scan, so results are
// read back from amass's local database with `amass db -names`.
type AmassAdapter struct{}

// Name returns the registry tool name.
func (a *AmassAdapter) Name() string { return "amass" }

// Available reports whether the binary is present.
func (a *AmassAdapter) Available(reg *registry.Registry) bool {
	tt := reg.Get("amass")
	return tt != nil && tt.Present()
}

// Args builds the enumeration command. -timeout bounds the scan in minutes.
func (a *AmassAdapter) Args(t *target.Target) []string {
	return []string{"enum", "-passive", "-timeout", "5", "-d", t.Host}
}

// DBArgs builds the database read-back command that lists discovered names.
func (a *AmassAdapter) DBArgs(t *target.Target) []string {
	return []string{"db", "-names", "-d", t.Host}
}

// Run enumerates subdomains and returns the result plus the discovered names.
func (a *AmassAdapter) Run(ctx context.Context, r Runner, t *target.Target) (runner.Result, []string, error) {
	enumArgs := append([]string{"amass"}, a.Args(t)...)
	resEnum := r.Run(ctx, runner.Options{Timeout: 10 * time.Minute}, enumArgs...)
	if resEnum.NotFound {
		return resEnum, nil, ErrToolUnavailable
	}
	if resEnum.TimedOut {
		return resEnum, nil, ErrToolTimedOut
	}
	dbArgs := append([]string{"amass"}, a.DBArgs(t)...)
	res := r.Run(ctx, runner.Options{Timeout: 5 * time.Minute}, dbArgs...)
	subdomains := parseSubdomains(res.Stdout)
	if res.NotFound {
		return res, subdomains, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, subdomains, ErrToolTimedOut
	}
	return res, subdomains, nil
}

// SubfinderAdapter performs passive subdomain enumeration with subfinder
// (standard/deep profiles). -silent limits output to resolved names only.
type SubfinderAdapter struct{}

// Name returns the registry tool name.
func (a *SubfinderAdapter) Name() string { return "subfinder" }

// Available reports whether the binary is present.
func (a *SubfinderAdapter) Available(reg *registry.Registry) bool {
	tt := reg.Get("subfinder")
	return tt != nil && tt.Present()
}

// Args builds the enumeration command.
func (a *SubfinderAdapter) Args(t *target.Target) []string {
	return []string{"-d", t.Host, "-silent"}
}

// Run enumerates subdomains and returns the result plus the discovered names.
func (a *SubfinderAdapter) Run(ctx context.Context, r Runner, t *target.Target) (runner.Result, []string, error) {
	args := append([]string{"subfinder"}, a.Args(t)...)
	res := r.Run(ctx, runner.Options{Timeout: 15 * time.Minute}, args...)
	subdomains := parseSubdomains(res.Stdout)
	if res.NotFound {
		return res, subdomains, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, subdomains, ErrToolTimedOut
	}
	return res, subdomains, nil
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
