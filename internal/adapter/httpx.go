package adapter

import (
	"bufio"
	"context"
	"encoding/json"
	"strings"
	"time"

	"securitypipeline/internal/registry"
	"securitypipeline/internal/runner"
	"securitypipeline/internal/service"
	"securitypipeline/internal/tool"
)

// HttpxAdapter probes web endpoints with httpx and yields live WebTargets. It
// prefers the ProjectDiscovery binary and falls back to the Python HTTPX
// client when the former is missing.
type HttpxAdapter struct{}

// httpxArgs builds the probe command. JSON line output is emitted on stdout.
func httpxArgs(endpoints []string) []string {
	args := []string{"-silent", "-json", "-status-code", "-title", "-tech-detect"}
	return append(args, endpoints...)
}

type httpxLine struct {
	URL        string   `json:"url"`
	Scheme     string   `json:"scheme"`
	Host       string   `json:"host"`
	Port       string   `json:"port"`
	StatusCode int      `json:"status_code"`
	Title      string   `json:"title"`
	Tech       []string `json:"tech"`
}

// Run probes the given endpoints and returns the live targets.
func (a *HttpxAdapter) Run(ctx context.Context, r runner.Command, req tool.Request) (runner.Result, tool.SideEffects, error) {
	if len(req.URLs) == 0 {
		return runner.Result{}, tool.SideEffects{}, nil
	}
	if isPythonHttpx() {
		return (&HttpxPythonAdapter{}).Run(ctx, r, req)
	}
	args := append([]string{"httpx"}, httpxArgs(req.URLs)...)
	res := r.Run(ctx, runner.Options{Timeout: 10 * time.Minute}, args...)
	sfx := tool.SideEffects{WebTargets: parseHttpxJSON(res.Stdout)}
	if res.NotFound {
		return (&HttpxPythonAdapter{}).Run(ctx, r, req)
	}
	if res.TimedOut {
		return res, sfx, ErrToolTimedOut
	}
	return res, sfx, nil
}

// HttpxDefinition describes the httpx tool. RunAlways lets the composite
// runner decide between the ProjectDiscovery binary and the Python client, so
// the executor does not gate it on the registry probe.
func HttpxDefinition() tool.Definition {
	return tool.Definition{
		Name:        "httpx",
		Description: "HTTP probing",
		Spec: &registry.Tool{Name: "httpx", Binary: "httpx", Category: "http",
			Purpose: "HTTP service probing", Profiles: []string{registry.ProfileQuick, registry.ProfileStandard, registry.ProfileDeep},
			Risk: "low", Timeout: 10 * time.Minute, VersionArgs: []string{"-version"}, StrictIdentity: true},
		Stage: tool.StageProbe, Order: 0, Fanout: tool.FanoutURLsBatch, NeedsHTTP: true,
		DependsOn: []string{"nmap"}, RunAlways: true, Run: &HttpxAdapter{},
	}
}

func parseHttpxJSON(out string) []service.WebTarget {
	targets := []service.WebTarget{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var l httpxLine
		if err := json.Unmarshal([]byte(line), &l); err != nil {
			continue
		}
		port := 0
		if l.Port != "" {
			port = parsePortInt(l.Port)
		}
		targets = append(targets, service.WebTarget{
			URL:    l.URL,
			Scheme: l.Scheme,
			Host:   l.Host,
			Port:   port,
			Status: l.StatusCode,
			Title:  l.Title,
			Tech:   l.Tech,
			Source: "httpx",
		})
	}
	return targets
}

func parsePortInt(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0
		}
		n = n*10 + int(r-'0')
		if n > 65535 {
			return 0
		}
	}
	return n
}
