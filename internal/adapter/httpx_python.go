package adapter

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"securitypipeline/internal/runner"
	"securitypipeline/internal/service"
)

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>\s*(.*?)\s*</title>`)

// isPythonHttpx reports whether the `httpx` on PATH is the Python HTTPX
// client (a next-generation HTTP client) rather than ProjectDiscovery httpx.
// The registry marks the latter via a strict version probe; this checks the
// installed file directly.
func isPythonHttpx() bool {
	path, err := exec.LookPath("httpx")
	if err != nil {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if sc.Scan() {
		first := strings.TrimSpace(sc.Text())
		return strings.HasPrefix(first, "#!") && strings.Contains(first, "python")
	}
	return false
}

// HttpxPythonAdapter probes HTTP endpoints with the Python HTTPX client that
// is installed on this machine. It is used as a fallback when the
// ProjectDiscovery httpx binary is unavailable.
type HttpxPythonAdapter struct{}

// Name returns the tool name.
func (a *HttpxPythonAdapter) Name() string { return "httpx-python" }

// Available reports whether the Python HTTPX client is on PATH.
func (a *HttpxPythonAdapter) Available() bool { return isPythonHttpx() }

// probeOne requests a single URL and returns the response status code.
func probeOne(ctx context.Context, r Runner, url string) (int, string) {
	args := []string{"-m", "GET", "--follow-redirects", "--timeout", "5", url}
	res := r.Run(ctx, runner.Options{Timeout: 15 * time.Second}, append([]string{"httpx"}, args...)...)
	if res.NotFound || res.TimedOut || res.ExitCode != 0 {
		return 0, ""
	}
	code := parseStatusLine(res.Stdout)
	title := ""
	if m := titleRe.FindStringSubmatch(res.Stdout); len(m) > 1 {
		title = strings.TrimSpace(m[1])
	}
	return code, title
}

var statusLineRe = regexp.MustCompile(`HTTP/\d\.\d\s+(\d{3})\s+(.*)`)

// parseStatusLine extracts the HTTP status code from httpx stdout.
func parseStatusLine(out string) int {
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		m := statusLineRe.FindStringSubmatch(sc.Text())
		if len(m) > 1 {
			n := 0
			for _, r := range m[1] {
				n = n*10 + int(r-'0')
			}
			return n
		}
	}
	return 0
}

// Run probes the endpoints and returns live targets.
func (a *HttpxPythonAdapter) Run(ctx context.Context, r Runner, endpoints []string) ([]service.WebTarget, error) {
	if !a.Available() {
		return nil, ErrToolUnavailable
	}
	targets := []service.WebTarget{}
	for _, ep := range endpoints {
		url := fullURL(ep)
		scheme, host, port := splitEndpoint(ep)
		code, title := probeOne(ctx, r, url)
		if code == 0 {
			continue
		}
		targets = append(targets, service.WebTarget{
			URL:    url,
			Scheme: scheme,
			Host:   host,
			Port:   port,
			Status: code,
			Title:  title,
			Source: "httpx-python",
		})
	}
	return targets, nil
}

// fullURL ensures the endpoint has an http(s) scheme for the Python client.
func fullURL(ep string) string {
	if strings.Contains(ep, "://") {
		return ep
	}
	return "http://" + ep
}

// splitEndpoint splits "host" or "host:port" into scheme/host/port pieces for
// reporting. The scheme defaults to http.
func splitEndpoint(ep string) (scheme, host string, port int) {
	scheme = "http"
	h := ep
	if i := strings.Index(ep, "://"); i >= 0 {
		scheme = ep[:i]
		h = ep[i+3:]
	}
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		host = h[:i]
		port = parsePortInt(h[i+1:])
		return scheme, host, port
	}
	return scheme, h, 0
}
