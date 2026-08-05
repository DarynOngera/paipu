package adapter

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"strings"
	"time"

	"securitypipeline/internal/registry"
	"securitypipeline/internal/runner"
	"securitypipeline/internal/tool"
)

// FeroxbusterAdapter performs recursive content discovery with feroxbuster.
type FeroxbusterAdapter struct{}

// feroxbusterArgs builds the content-discovery command for a single base URL.
// feroxbuster cannot emit JSON to stdout, so --json -o FILE writes a JSON
// array of results to FILE which is parsed afterwards. -k ignores TLS errors.
func feroxbusterArgs(baseURL, wordlist, out string) []string {
	return []string{"-u", baseURL, "-w", wordlist, "-k", "-q", "--json", "-o", out}
}

// Run performs recursive content discovery against a single base URL.
func (a *FeroxbusterAdapter) Run(ctx context.Context, r runner.Command, req tool.Request) (runner.Result, tool.SideEffects, error) {
	if req.URL == "" {
		return runner.Result{}, tool.SideEffects{}, nil
	}
	wordlist := FindWordlist()
	if wordlist == "" {
		return runner.Result{}, tool.SideEffects{}, ErrWordlistUnavailable
	}
	tmp, err := os.CreateTemp("", "feroxbuster-*.json")
	if err != nil {
		return runner.Result{}, tool.SideEffects{}, err
	}
	tmpPath := tmp.Name()
	tmp.Close()
	defer os.Remove(tmpPath)

	args := append([]string{"feroxbuster"}, feroxbusterArgs(req.URL, wordlist, tmpPath)...)
	res := r.Run(ctx, runner.Options{Timeout: 20 * time.Minute}, args...)
	if data, err := os.ReadFile(tmpPath); err == nil && len(data) > 0 {
		res.Stdout = strings.TrimRight(res.Stdout, "\n") + "\n" + string(data)
	}
	if res.NotFound {
		return res, tool.SideEffects{}, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, tool.SideEffects{}, ErrToolTimedOut
	}
	return res, tool.SideEffects{}, nil
}

// FeroxbusterDefinition describes the feroxbuster tool.
func FeroxbusterDefinition() tool.Definition {
	return tool.Definition{
		Name:        "feroxbuster",
		Description: "recursive content discovery",
		Spec: &registry.Tool{Name: "feroxbuster", Binary: "feroxbuster", Category: "http",
			Purpose: "recursive content discovery", Profiles: []string{registry.ProfileStandard, registry.ProfileDeep},
			Risk: "medium", Active: true, Timeout: 20 * time.Minute, VersionArgs: []string{"--version"}},
		Stage: tool.StageContent, Order: 1, Fanout: tool.FanoutPerURL, NeedsWeb: true,
		Active: true, NeedsWordlist: true, DependsOn: []string{"httpx"}, Run: &FeroxbusterAdapter{},
	}
}

// feroxLine is one JSON object feroxbuster emits per discovered URL. --json
// writes a stream of newline-delimited objects: a "configuration" preamble, a
// "response" record per found URL, and a "statistics" epilogue.
type feroxLine struct {
	Type   string `json:"type"`
	URL    string `json:"url"`
	Status int    `json:"status"`
	Length int    `json:"content_length"`
}

// parseFeroxbuster parses feroxbuster's --json output (a JSON array of
// results written to a file) into discovered paths. As a fallback it also
// tolerates newline-delimited JSON objects.
func parseFeroxbuster(out string) []DiscoveredPath {
	if arr := parseFeroxbusterArray(out); arr != nil {
		return arr
	}
	paths := []DiscoveredPath{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] != '{' {
			continue
		}
		paths = append(paths, unmarshalFeroxLine(line)...)
	}
	return paths
}

// parseFeroxbusterArray decodes a top-level JSON array of result objects.
func parseFeroxbusterArray(out string) []DiscoveredPath {
	dec := json.NewDecoder(strings.NewReader(out))
	tok, err := dec.Token()
	if err != nil {
		return nil
	}
	d, ok := tok.(json.Delim)
	if !ok || d != '[' {
		return nil
	}
	paths := []DiscoveredPath{}
	for dec.More() {
		var l feroxLine
		if err := dec.Decode(&l); err != nil {
			return nil
		}
		if l.Type == "response" && l.URL != "" {
			paths = append(paths, DiscoveredPath{Path: l.URL, Status: l.Status, Size: l.Length})
		}
	}
	return paths
}

// unmarshalFeroxLine decodes one JSON object, tolerating a trailing comma.
// Only "response" records carry a discovered URL; configuration and
// statistics records are skipped.
func unmarshalFeroxLine(line string) []DiscoveredPath {
	line = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line), ","))
	var l feroxLine
	if err := json.Unmarshal([]byte(line), &l); err != nil || l.Type != "response" || l.URL == "" {
		return nil
	}
	return []DiscoveredPath{{Path: l.URL, Status: l.Status, Size: l.Length}}
}
