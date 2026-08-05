package adapter

import (
	"bufio"
	"context"
	"os"
	"strings"
	"time"

	"securitypipeline/internal/registry"
	"securitypipeline/internal/runner"
	"securitypipeline/internal/tool"
)

// Known wordlists, checked in order, for content discovery tools.
var Wordlists = []string{
	"/usr/share/wordlists/dirb/common.txt",
	"/usr/share/seclists/Discovery/Web-Content/common.txt",
	"/usr/share/wordlists/seclists/Discovery/Web-Content/common.txt",
	"/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
}

// FindWordlist returns the first existing wordlist path, or "".
func FindWordlist() string {
	for _, p := range Wordlists {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	return ""
}

// GobusterAdapter performs directory/file content discovery with gobuster.
type GobusterAdapter struct{}

// gobusterArgs builds the content-discovery command for a single base URL.
func gobusterArgs(baseURL, wordlist string) []string {
	return []string{"dir", "-u", baseURL, "-w", wordlist, "-q", "-k"}
}

// Run performs content discovery against a single base URL.
func (a *GobusterAdapter) Run(ctx context.Context, r runner.Command, req tool.Request) (runner.Result, tool.SideEffects, error) {
	if req.URL == "" {
		return runner.Result{}, tool.SideEffects{}, nil
	}
	wordlist := FindWordlist()
	if wordlist == "" {
		return runner.Result{}, tool.SideEffects{}, ErrWordlistUnavailable
	}
	args := append([]string{"gobuster"}, gobusterArgs(req.URL, wordlist)...)
	res := r.Run(ctx, runner.Options{Timeout: 15 * time.Minute}, args...)
	if res.NotFound {
		return res, tool.SideEffects{}, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, tool.SideEffects{}, ErrToolTimedOut
	}
	return res, tool.SideEffects{}, nil
}

// GobusterDefinition describes the gobuster tool.
func GobusterDefinition() tool.Definition {
	return tool.Definition{
		Name:        "gobuster",
		Description: "directory/file content discovery",
		Spec: &registry.Tool{Name: "gobuster", Binary: "gobuster", Category: "http",
			Purpose: "directory/file content discovery", Profiles: []string{registry.ProfileStandard, registry.ProfileDeep},
			Risk: "medium", Active: true, Timeout: 15 * time.Minute, VersionArgs: []string{"version"}},
		Stage: tool.StageContent, Order: 0, Fanout: tool.FanoutPerURL, NeedsWeb: true, Active: true,
		NeedsWordlist: true, DependsOn: []string{"httpx"}, Run: &GobusterAdapter{},
	}
}

type DiscoveredPath struct {
	Path   string `json:"path"`
	Status int    `json:"status"`
	Size   int    `json:"size,omitempty"`
}

// parseGobuster parses lines like:
//
//	/admin (Status: 301) [Size: 200]
//	/robots.txt (Status: 200) [Size: 50]
func parseGobuster(out string) []DiscoveredPath {
	paths := []DiscoveredPath{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.Contains(line, "Starting gobuster") ||
			strings.Contains(line, "Progress:") {
			continue
		}
		path, status, size := splitGobusterLine(line)
		if path == "" {
			continue
		}
		paths = append(paths, DiscoveredPath{Path: path, Status: status, Size: size})
	}
	return paths
}

func splitGobusterLine(line string) (path string, status, size int) {
	open := strings.Index(line, "(")
	if open < 0 {
		return "", 0, 0
	}
	path = strings.TrimSpace(line[:open])
	rest := line[open:]
	status = grepInt(rest, "Status:", ")", 0)
	size = grepInt(rest, "Size:", "]", 0)
	return path, status, size
}

func grepInt(s, prefix, suffix string, def int) int {
	i := strings.Index(s, prefix)
	if i < 0 {
		return def
	}
	rest := s[i+len(prefix):]
	j := strings.Index(rest, suffix)
	if j < 0 {
		j = len(rest)
	}
	num := strings.TrimSpace(rest[:j])
	n := 0
	for _, r := range num {
		if r < '0' || r > '9' {
			return def
		}
		n = n*10 + int(r-'0')
	}
	return n
}
