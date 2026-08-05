// Package registry describes the security tools the pipeline can orchestrate
// and probes the local machine for their availability.
package registry

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// State describes whether a tool is usable on this host.
type State string

const (
	Available State = "available"
	Missing   State = "missing"
	Disabled  State = "disabled"
)

// Tool describes a single security binary the pipeline may execute.
type Tool struct {
	Name           string
	Binary         string
	Category       string
	Purpose        string
	Profiles       []string
	Risk           string // low, medium, high
	Active         bool   // requires an explicit --active flag
	Intrusive      bool   // requires --enable-intrusive (exploitation/credential tools)
	Timeout        time.Duration
	VersionArgs    []string
	StrictIdentity bool // treat a failing version probe as "installed but not the expected tool"
	state          State
	version        string
	note           string
}

// Status returns the availability probe result for the tool.
func (t *Tool) Status() State { return t.state }

// Note returns an explanation attached by probing (e.g. identity mismatch).
func (t *Tool) Note() string { return t.note }

// Version returns the probed tool version, if obtainable.
func (t *Tool) Version() string { return t.version }

// Present reports whether the binary was found on the local machine.
func (t *Tool) Present() bool { return t.state == Available }

// MarkAvailable sets the tool's state to available with the given version.
// The real Probe() populates this at startup; tests and planners use this to
// model availability without touching real binaries.
func (t *Tool) MarkAvailable(version string) {
	t.state = Available
	t.version = version
}

// MarkMissing forces the tool's state to missing (for tests that model a
// registry where a binary is absent).
func (t *Tool) MarkMissing() {
	t.state = Missing
	t.version = ""
}

// InProfile reports whether the tool participates in the named profile.
func (t *Tool) InProfile(p string) bool {
	for _, x := range t.Profiles {
		if x == p {
			return true
		}
	}
	return false
}

// Registry holds the known tool descriptors.
type Registry struct {
	tools map[string]*Tool
}

// New returns an empty registry.
func New() *Registry {
	return &Registry{tools: make(map[string]*Tool)}
}

// Register adds a tool to the registry.
func (r *Registry) Register(t *Tool) {
	if t != nil {
		r.tools[t.Name] = t
	}
}

// Get returns a tool by name, or nil.
func (r *Registry) Get(name string) *Tool { return r.tools[name] }

// Tools returns all registered tools sorted by name.
func (r *Registry) Tools() []*Tool {
	out := make([]*Tool, 0, len(r.tools))
	for _, t := range r.tools {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ForProfile returns the tools participating in a profile, sorted by name.
func (r *Registry) ForProfile(p string) []*Tool {
	out := []*Tool{}
	for _, t := range r.Tools() {
		if t.InProfile(p) {
			out = append(out, t)
		}
	}
	return out
}

// Probe checks each registered tool binary (on PATH plus conventional
// per-user binary directories) and attempts a best-effort version probe. It
// never executes user-supplied input.
func (r *Registry) Probe(ctx context.Context) {
	for _, t := range r.tools {
		path, err := lookPath(t.Binary)
		if err != nil {
			t.state = Missing
			continue
		}
		t.state = Available
		version, ok := probeVersion(ctx, path, t.VersionArgs)
		t.version = version
		if t.StrictIdentity && !ok {
			t.state = Disabled
			t.note = "binary present but version probe failed (possibly a different tool with the same name)"
		}
	}
}

// lookPath resolves a tool binary on PATH, falling back to conventional
// per-user binary directories that are often missing from PATH when the
// pipeline runs under sudo (root's PATH rarely includes the invoking user's
// ~/.cargo/bin, ~/.local/bin or ~/go/bin).
func lookPath(binary string) (string, error) {
	if p, err := exec.LookPath(binary); err == nil {
		return p, nil
	}
	for _, dir := range extraDirs() {
		p := filepath.Join(dir, binary)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("not found on PATH or conventional directories: %s", binary)
}

// extraDirs returns conventional per-user binary directories worth probing in
// addition to PATH.
func extraDirs() []string {
	homes := []string{}
	if sudo := os.Getenv("SUDO_USER"); sudo != "" && sudo != "root" {
		homes = append(homes, "/home/"+sudo)
	}
	if cur, err := os.UserHomeDir(); err == nil && cur != "" {
		homes = append(homes, cur)
	}
	dirs := []string{"/usr/local/bin", "/usr/local/sbin"}
	for _, h := range homes {
		dirs = append(dirs,
			filepath.Join(h, ".cargo", "bin"),
			filepath.Join(h, ".local", "bin"),
			filepath.Join(h, "go", "bin"),
		)
	}
	return dirs
}

// probeVersion runs `<binary> <args>` with a short timeout and returns the
// first output line and whether the probe succeeded cleanly. Combined output
// is captured because several tools (nuclei, nikto, masscan) print their
// version to stderr. A version banner is still accepted when the probe exits
// non-zero if it looks like a version banner (e.g. `hydra -h` exits 255 while
// printing "Hydra v9.5 ..."); output that clearly is not a version banner
// (e.g. a crash like "ERROR: Required module not found: XML::Writer") is
// treated as a failed probe. The clean-exit flag drives StrictIdentity.
func probeVersion(ctx context.Context, path string, args []string) (string, bool) {
	if len(args) == 0 {
		return "", false
	}
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(pctx, path, args...).CombinedOutput()
	if len(out) == 0 {
		return "", false
	}
	line := firstLine(stripANSI(string(out)))
	if err != nil && !isVersionBanner(line) {
		return "", false
	}
	return line, err == nil
}

// versionBannerPattern matches a version-like token such as "v9.5", "0.5.5"
// or "3.6" in a probe banner.
var versionBannerPattern = regexp.MustCompile(`(?i)\bv?\d+\.\d+`)

// isVersionBanner reports whether a probe output line plausibly carries a
// version rather than an error or usage message.
func isVersionBanner(s string) bool {
	return versionBannerPattern.MatchString(s) || strings.Contains(strings.ToLower(s), "version")
}

// ansiPattern matches ANSI escape sequences (colors, cursor moves) emitted by
// tools like nuclei during version probes.
var ansiPattern = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)

func stripANSI(s string) string { return ansiPattern.ReplaceAllString(s, "") }

// firstLine returns the first non-empty line, trimming whitespace.
func firstLine(s string) string {
	cur := ""
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' || s[i] == '\r' {
			cur = trimSpace(cur)
			if cur != "" {
				return cur
			}
			cur = ""
			continue
		}
		cur += string(s[i])
	}
	return trimSpace(cur)
}

func trimSpace(s string) string {
	return strings.TrimSpace(s)
}
