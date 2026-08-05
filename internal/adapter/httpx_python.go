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
	"securitypipeline/internal/tool"
)

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>\s*(.*?)\s*</title>`)

// pythonHttpxOverride, when non-nil, forces the result of isPythonHttpx so
// tests can exercise either branch of the composite httpx adapter
// deterministically regardless of what is installed on the host.
var pythonHttpxOverride *bool

// ForcePythonHttpxDetection overrides the automatic detection of the Python
// HTTPX client; pass nil to restore automatic detection. Tests use this to
// pin the composite httpx adapter to one branch.
func ForcePythonHttpxDetection(forced *bool) { pythonHttpxOverride = forced }

// isPythonHttpx reports whether the `httpx` on PATH is the Python HTTPX
// client (a next-generation HTTP client) rather than ProjectDiscovery httpx.
// The registry marks the latter via a strict version probe; this checks the
// installed file directly.
func isPythonHttpx() bool {
	if pythonHttpxOverride != nil {
		return *pythonHttpxOverride
	}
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

// probeOne requests a single URL and returns the response status code. The
// Python HTTPX client exits non-zero for non-2xx responses, so correctness
// comes from the parsed status line rather than the exit code.
func probeOne(ctx context.Context, r runner.Command, url string) (int, string) {
	args := []string{"-m", "GET", "--follow-redirects", "--timeout", "5", url}
	res := r.Run(ctx, runner.Options{Timeout: 15 * time.Second}, append([]string{"httpx"}, args...)...)
	if res.NotFound || res.TimedOut {
		return 0, ""
	}
	code := parseStatusLine(res.Stdout)
	if code == 0 {
		return 0, ""
	}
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

// Run probes the endpoints and returns live targets. The synthesized result
// carries the confirmed URLs as stdout evidence for the raw log.
func (a *HttpxPythonAdapter) Run(ctx context.Context, r runner.Command, req tool.Request) (runner.Result, tool.SideEffects, error) {
	if !isPythonHttpx() {
		return runner.Result{Command: []string{"httpx"}, NotFound: true}, tool.SideEffects{}, ErrToolUnavailable
	}
	targets := []service.WebTarget{}
	var lines []string
	for _, ep := range req.URLs {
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
		lines = append(lines, url)
	}
	res := runner.Result{Command: []string{"httpx", "python-fallback"}, ExitCode: 0, Stdout: strings.Join(lines, "\n")}
	return res, tool.SideEffects{WebTargets: targets}, nil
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
