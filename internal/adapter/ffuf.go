package adapter

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	"securitypipeline/internal/registry"
	"securitypipeline/internal/runner"
	"securitypipeline/internal/tool"
)

// FfufAdapter fuzzes and performs content discovery with ffuf.
type FfufAdapter struct{}

// ffufArgs builds the fuzzing command for a single base URL: FUZZ is the
// fuzzable payload position and -json streams newline-delimited JSON records
// to stdout.
func ffufArgs(baseURL, wordlist string) []string {
	return []string{"-u", baseURL + "/FUZZ", "-w", wordlist, "-json"}
}

// Run fuzzes a single base URL.
func (a *FfufAdapter) Run(ctx context.Context, r runner.Command, req tool.Request) (runner.Result, tool.SideEffects, error) {
	if req.URL == "" {
		return runner.Result{}, tool.SideEffects{}, nil
	}
	wordlist := FindWordlist()
	if wordlist == "" {
		return runner.Result{}, tool.SideEffects{}, ErrWordlistUnavailable
	}
	args := append([]string{"ffuf"}, ffufArgs(req.URL, wordlist)...)
	res := r.Run(ctx, runner.Options{Timeout: 20 * time.Minute}, args...)
	if res.NotFound {
		return res, tool.SideEffects{}, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, tool.SideEffects{}, ErrToolTimedOut
	}
	return res, tool.SideEffects{}, nil
}

// FfufDefinition describes the ffuf tool.
func FfufDefinition() tool.Definition {
	return tool.Definition{
		Name:        "ffuf",
		Description: "fuzzing and content discovery",
		Spec: &registry.Tool{Name: "ffuf", Binary: "ffuf", Category: "http",
			Purpose: "fuzzing and content discovery", Profiles: []string{registry.ProfileDeep},
			Risk: "medium", Active: true, Timeout: 20 * time.Minute, VersionArgs: []string{"-V"}},
		Stage: tool.StageContent, Order: 2, Fanout: tool.FanoutPerURL, NeedsWeb: true,
		Active: true, NeedsWordlist: true, DependsOn: []string{"httpx"}, Run: &FfufAdapter{},
	}
}

// ffufResult is one newline-delimited JSON record from `ffuf -json`.
type ffufResult struct {
	Input  map[string]string `json:"input"`
	Status int               `json:"status"`
	Length int               `json:"length"`
}

// parseFfuf extracts the discovered path (the FUZZ payload) and status from
// ffuf's newline-delimited -json records. FUZZ input values are base64
// encoded; the final FFUFHASH summary record carries no FUZZ key and is
// skipped. Plain values are kept as-is when base64 decoding fails.
func parseFfuf(out string) []DiscoveredPath {
	paths := []DiscoveredPath{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] != '{' {
			continue
		}
		var r ffufResult
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			continue
		}
		fz, ok := r.Input["FUZZ"]
		if !ok || fz == "" {
			continue
		}
		path := fz
		if dec, err := base64.StdEncoding.DecodeString(fz); err == nil {
			path = string(dec)
		}
		paths = append(paths, DiscoveredPath{Path: path, Status: r.Status, Size: r.Length})
	}
	return paths
}
