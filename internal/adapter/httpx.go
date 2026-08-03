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
)

// HttpxAdapter probes web endpoints with httpx and yields live WebTargets.
type HttpxAdapter struct{}

// Name returns the registry tool name.
func (a *HttpxAdapter) Name() string { return "httpx" }

// Available reports whether the binary is present.
func (a *HttpxAdapter) Available(reg *registry.Registry) bool {
	tt := reg.Get("httpx")
	return tt != nil && tt.Present()
}

// Args builds the probe command. JSON line output is emitted on stdout.
func (a *HttpxAdapter) Args(endpoints []string) []string {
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
func (a *HttpxAdapter) Run(ctx context.Context, r Runner, endpoints []string) (runner.Result, []service.WebTarget, error) {
	if len(endpoints) == 0 {
		return runner.Result{}, nil, nil
	}
	args := append([]string{"httpx"}, a.Args(endpoints)...)
	res := r.Run(ctx, runner.Options{Timeout: 10 * time.Minute}, args...)
	targets := parseHttpxJSON(res.Stdout)
	if res.NotFound {
		return res, targets, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, targets, ErrToolTimedOut
	}
	return res, targets, nil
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
