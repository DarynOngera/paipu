package adapter

import (
	"bufio"
	"context"
	"regexp"
	"strings"
	"time"

	"securitypipeline/internal/registry"
	"securitypipeline/internal/runner"
)

// WhatWebAdapter fingerprints web technologies with whatweb. It is an
// intrusive-gated tool only because its output is used by the intrusive
// web stage; it performs passive detection and makes no exploit attempts.
type WhatWebAdapter struct{}

// Name returns the registry tool name.
func (a *WhatWebAdapter) Name() string { return "whatweb" }

// Available reports whether the binary is present.
func (a *WhatWebAdapter) Available(reg *registry.Registry) bool {
	tt := reg.Get("whatweb")
	return tt != nil && tt.Present()
}

// Args builds the scan command. -a 1 selects a low aggression level and
// --no-errors suppresses connection errors.
func (a *WhatWebAdapter) Args(urls []string) []string {
	return append([]string{"--no-errors", "-a", "1"}, urls...)
}

// Run fingerprints each URL and returns a per-URL list of technologies.
func (a *WhatWebAdapter) Run(ctx context.Context, r Runner, urls []string) (runner.Result, map[string][]string, error) {
	if len(urls) == 0 {
		return runner.Result{}, nil, nil
	}
	args := append([]string{"whatweb"}, a.Args(urls)...)
	res := r.Run(ctx, runner.Options{Timeout: 10 * time.Minute}, args...)
	tech := parseWhatweb(res.Stdout)
	if res.NotFound {
		return res, tech, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, tech, ErrToolTimedOut
	}
	return res, tech, nil
}

// whatwebOutputPrefixes are tokens from whatweb plugin lines that are not
// technologies and should be filtered out of the fingerprint.
var whatwebNoise = map[string]bool{
	"Country": true, "IP": true, "PowerBy": true,
	"RedirectLocation": true, "x-pinterest-pinit": true, "X-Powered-By": true,
}

// ansiPattern matches ANSI escape sequences (colors, cursor moves) that
// whatweb emits even when stdout is not a terminal.
var ansiPattern = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)

// parseWhatweb parses lines like:
//
//	http://127.0.0.1:9090 [200 OK] Apache[2.4.41], PHP[7.4.3], HTTPServer[Werkzeug/2.0.1]
//
// and returns the discovered plugin names per URL. ANSI escape sequences are
// stripped first because whatweb colors its output unconditionally.
func parseWhatweb(out string) map[string][]string {
	out = ansiPattern.ReplaceAllString(out, "")
	tech := map[string][]string{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		url, rest, ok := splitWhatwebLine(line)
		if !ok {
			continue
		}
		plugins := parsePlugins(rest)
		if len(plugins) > 0 {
			tech[url] = plugins
		}
	}
	return tech
}

// splitWhatwebLine separates the leading URL from the plugin list. Whatweb
// only prints lines for targets it could reach, which is why the URL prefix
// is used to key the result.
func splitWhatwebLine(line string) (url, rest string, ok bool) {
	i := strings.Index(line, " [")
	if i <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(line[:i]), line[i:], true
}

// parsePlugins extracts plugin names from the detail portion of a whatweb
// line, e.g. " [200 OK] Country[RESERVED][ZZ], Apache[2.4.41], PHP[7.4.3]".
// Status brackets, bracket values and noise plugins are skipped.
func parsePlugins(rest string) []string {
	var names []string
	seen := map[string]bool{}
	i := 0
	for i < len(rest) {
		c := rest[i]
		switch {
		case c == '[':
			j := closingBracket(rest, i)
			if j < 0 {
				return names
			}
			i = j + 1
		case c == ',' || c == ' ' || c == '\t':
			i++
		default:
			start := i
			for i < len(rest) && rest[i] != '[' && rest[i] != ',' && rest[i] != ' ' && rest[i] != '\t' {
				i++
			}
			name := rest[start:i]
			if name != "" && !whatwebNoise[name] && !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
			for i < len(rest) && rest[i] == '[' {
				j := closingBracket(rest, i)
				if j < 0 {
					return names
				}
				i = j + 1
			}
		}
	}
	return names
}

// closingBracket returns the index of the ']' matching the '[' at start, or
// -1 when unbalanced.
func closingBracket(s string, start int) int {
	depth := 0
	for i := start; i < len(s); i++ {
		switch s[i] {
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}
