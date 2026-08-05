package adapter

import (
	"bufio"
	"context"
	"strings"
	"time"

	"securitypipeline/internal/registry"
	"securitypipeline/internal/runner"
	"securitypipeline/internal/tool"
)

// KatanaAdapter crawls web targets with katana.
type KatanaAdapter struct{}

// katanaArgs builds the crawl command. With -silent, katana prints only
// discovered URLs to stdout.
func katanaArgs(urls []string) []string {
	args := []string{"-silent", "-jc"}
	return append(args, urls...)
}

// Run crawls the given URLs. Discovered URLs are not consumed downstream, so
// no side effects are returned.
func (a *KatanaAdapter) Run(ctx context.Context, r runner.Command, req tool.Request) (runner.Result, tool.SideEffects, error) {
	if len(req.URLs) == 0 {
		return runner.Result{}, tool.SideEffects{}, nil
	}
	args := append([]string{"katana"}, katanaArgs(req.URLs)...)
	res := r.Run(ctx, runner.Options{Timeout: 20 * time.Minute}, args...)
	if res.NotFound {
		return res, tool.SideEffects{}, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, tool.SideEffects{}, ErrToolTimedOut
	}
	return res, tool.SideEffects{}, nil
}

// KatanaDefinition describes the katana tool.
func KatanaDefinition() tool.Definition {
	return tool.Definition{
		Name:        "katana",
		Description: "web crawling",
		Spec: &registry.Tool{Name: "katana", Binary: "katana", Category: "http",
			Purpose: "web crawling", Profiles: []string{registry.ProfileStandard, registry.ProfileDeep},
			Risk: "low", Timeout: 20 * time.Minute, VersionArgs: []string{"-version"}},
		Stage: tool.StageCrawl, Order: 0, Fanout: tool.FanoutURLsBatch, NeedsWeb: true,
		DependsOn: []string{"httpx"}, Run: &KatanaAdapter{},
	}
}

// parseKatana extracts one URL per line from -silent output.
func parseKatana(out string) []string {
	urls := []string{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "[") || strings.HasPrefix(line, "INF") {
			continue
		}
		if strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://") {
			urls = append(urls, line)
		}
	}
	return urls
}
