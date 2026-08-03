package adapter

import (
	"bufio"
	"context"
	"strings"
	"time"

	"securitypipeline/internal/registry"
	"securitypipeline/internal/runner"
)

// KatanaAdapter crawls web targets with katana.
type KatanaAdapter struct{}

// Name returns the registry tool name.
func (a *KatanaAdapter) Name() string { return "katana" }

// Available reports whether the binary is present.
func (a *KatanaAdapter) Available(reg *registry.Registry) bool {
	tt := reg.Get("katana")
	return tt != nil && tt.Present()
}

// Args builds the crawl command. With -silent, katana prints only discovered
// URLs to stdout.
func (a *KatanaAdapter) Args(urls []string) []string {
	args := []string{"-silent", "-jc"}
	return append(args, urls...)
}

// Run crawls the given URLs and returns the discovered URLs.
func (a *KatanaAdapter) Run(ctx context.Context, r Runner, urls []string) (runner.Result, []string, error) {
	if len(urls) == 0 {
		return runner.Result{}, nil, nil
	}
	args := append([]string{"katana"}, a.Args(urls)...)
	res := r.Run(ctx, runner.Options{Timeout: 20 * time.Minute}, args...)
	discovered := parseKatana(res.Stdout)
	if res.NotFound {
		return res, discovered, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, discovered, ErrToolTimedOut
	}
	return res, discovered, nil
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
