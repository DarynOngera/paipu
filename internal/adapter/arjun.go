package adapter

import (
	"context"
	"encoding/json"
	"os"
	"sort"
	"strings"
	"time"

	"securitypipeline/internal/registry"
	"securitypipeline/internal/runner"
	"securitypipeline/internal/tool"
)

// ArjunAdapter discovers HTTP parameters with arjun.
type ArjunAdapter struct{}

// arjunArgs builds the parameter-discovery command. -oJ writes the discovered
// parameters as a JSON object to the given file.
func arjunArgs(url, out string) []string {
	return []string{"-u", url, "-oJ", out}
}

// Run discovers parameters on a single URL. arjun writes its JSON result to
// the output file, which is appended to the captured stdout so it lands in
// the evidence.
func (a *ArjunAdapter) Run(ctx context.Context, r runner.Command, req tool.Request) (runner.Result, tool.SideEffects, error) {
	if req.URL == "" {
		return runner.Result{}, tool.SideEffects{}, nil
	}
	tmp, err := os.CreateTemp("", "arjun-*.json")
	if err != nil {
		return runner.Result{}, tool.SideEffects{}, err
	}
	tmpPath := tmp.Name()
	tmp.Close()
	defer os.Remove(tmpPath)

	args := append([]string{"arjun"}, arjunArgs(req.URL, tmpPath)...)
	res := r.Run(ctx, runner.Options{Timeout: 15 * time.Minute}, args...)
	if res.NotFound {
		return res, tool.SideEffects{}, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, tool.SideEffects{}, ErrToolTimedOut
	}
	if data, err := os.ReadFile(tmpPath); err == nil && len(data) > 0 {
		res.Stdout = strings.TrimRight(res.Stdout, "\n") + "\n" + string(data)
	}
	return res, tool.SideEffects{}, nil
}

// ArjunDefinition describes the arjun tool.
func ArjunDefinition() tool.Definition {
	return tool.Definition{
		Name:        "arjun",
		Description: "HTTP parameter discovery",
		Spec: &registry.Tool{Name: "arjun", Binary: "arjun", Category: "param",
			Purpose: "HTTP parameter discovery", Profiles: []string{registry.ProfileDeep},
			Risk: "medium", Active: true, Timeout: 15 * time.Minute, VersionArgs: []string{"--version"}},
		Stage: tool.StageParam, Order: 0, Fanout: tool.FanoutPerURL, NeedsWeb: true,
		Active: true, DependsOn: []string{"httpx"}, Run: &ArjunAdapter{},
	}
}

// parseArjun extracts the discovered parameter names from arjun's JSON
// output, a JSON object mapping each parameter to a candidate value.
func parseArjun(out string) []string {
	params := []string{}
	obj := extractJSONObject(out)
	if obj == "" {
		return params
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(obj), &m); err != nil {
		return params
	}
	for name := range m {
		name = strings.TrimSpace(name)
		if name != "" {
			params = append(params, name)
		}
	}
	sort.Strings(params)
	return params
}

// extractJSONObject returns the outermost {...} block of s, tolerating
// banner or log lines arjun may print before the JSON payload.
func extractJSONObject(s string) string {
	start := strings.IndexByte(s, '{')
	if start < 0 {
		return ""
	}
	end := strings.LastIndexByte(s, '}')
	if end <= start {
		return ""
	}
	return s[start : end+1]
}
