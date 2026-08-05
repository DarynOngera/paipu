package adapter

import (
	"bufio"
	"context"
	"net/url"
	"os"
	"strings"
	"time"

	"securitypipeline/internal/registry"
	"securitypipeline/internal/runner"
	"securitypipeline/internal/tool"
)

// ParamspiderAdapter discovers URLs carrying query parameters with paramspider.
type ParamspiderAdapter struct{}

// paramspiderArgs builds the spider command for a domain. -s streams the
// discovered URLs to stdout (it also writes results/<domain>.txt in the
// working directory, which is paramspider's default behavior).
func paramspiderArgs(domain string) []string {
	return []string{"-d", domain, "-s"}
}

// Run spiders a single web target's host and streams the discovered URLs into
// the captured stdout. paramspider always writes results/<domain>.txt in its
// working directory, so the process runs in a temp dir to avoid polluting the
// pipeline's cwd.
func (a *ParamspiderAdapter) Run(ctx context.Context, r runner.Command, req tool.Request) (runner.Result, tool.SideEffects, error) {
	if req.URL == "" {
		return runner.Result{}, tool.SideEffects{}, nil
	}
	host := req.URL
	if u, err := url.Parse(req.URL); err == nil && u.Host != "" {
		host = u.Host
	}
	tmp, err := os.MkdirTemp("", "paramspider-*")
	if err != nil {
		return runner.Result{}, tool.SideEffects{}, err
	}
	defer os.RemoveAll(tmp)
	args := append([]string{"paramspider"}, paramspiderArgs(host)...)
	res := r.Run(ctx, runner.Options{Timeout: 15 * time.Minute, Dir: tmp}, args...)
	if res.NotFound {
		return res, tool.SideEffects{}, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, tool.SideEffects{}, ErrToolTimedOut
	}
	return res, tool.SideEffects{}, nil
}

// ParamspiderDefinition describes the paramspider tool.
func ParamspiderDefinition() tool.Definition {
	return tool.Definition{
		Name:        "paramspider",
		Description: "URL parameter spidering",
		Spec: &registry.Tool{Name: "paramspider", Binary: "paramspider", Category: "param",
			Purpose: "URL parameter spidering", Profiles: []string{registry.ProfileDeep},
			Risk: "medium", Active: true, Timeout: 15 * time.Minute, VersionArgs: []string{"--version"}},
		Stage: tool.StageParam, Order: 1, Fanout: tool.FanoutPerURL, NeedsWeb: true,
		Active: true, DependsOn: []string{"httpx"}, Run: &ParamspiderAdapter{},
	}
}

// parseParamspider extracts URLs that carry a query string from paramspider's
// output file.
func parseParamspider(out string) []string {
	urls := []string{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || !strings.Contains(line, "?") {
			continue
		}
		if !strings.HasPrefix(line, "http://") && !strings.HasPrefix(line, "https://") {
			continue
		}
		urls = append(urls, line)
	}
	return urls
}
