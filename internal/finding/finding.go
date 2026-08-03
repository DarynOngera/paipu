// Package finding defines the normalized finding schema and deduplication.
package finding

import (
	"crypto/sha256"
	"fmt"
	"strings"
)

// Severity labels in canonical form.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityInfo     = "info"
	SeverityUnknown  = "unknown"
)

// NormalizeSeverity maps a tool-reported severity to a canonical label.
func NormalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return SeverityCritical
	case "high":
		return SeverityHigh
	case "medium", "moderate":
		return SeverityMedium
	case "low":
		return SeverityLow
	case "info", "informational":
		return SeverityInfo
	}
	return SeverityUnknown
}

// Finding is a normalized, evidence-backed result from one tool.
type Finding struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	Target      string   `json:"target"`
	Port        int      `json:"port,omitempty"`
	Protocol    string   `json:"protocol,omitempty"`
	Tool        string   `json:"tool"`
	TemplateID  string   `json:"template_id,omitempty"`
	Type        string   `json:"type,omitempty"`
	Description string   `json:"description,omitempty"`
	Evidence    string   `json:"evidence,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	RawRef      string   `json:"raw_ref,omitempty"`
	Timestamp   string   `json:"timestamp"`
	Confidence  string   `json:"confidence"`
	Sources     []string `json:"sources,omitempty"`
}

// Key returns a stable deduplication key. Findings with the same key are
// considered the same issue even when reported by different tools.
func (f *Finding) Key() string {
	normTitle := strings.ToLower(strings.TrimSpace(f.Title))
	parts := []string{
		f.Target,
		fmt.Sprintf("%d", f.Port),
		f.Protocol,
		f.Type,
		f.TemplateID,
		normTitle,
	}
	joined := strings.Join(parts, "|")
	// Avoid huge keys while retaining uniqueness.
	sum := sha256.Sum256([]byte(joined))
	return fmt.Sprintf("%x", sum[:12])
}

// MakeID derives a short deterministic ID for a finding.
func MakeID(tool string, key string) string {
	sum := sha256.Sum256([]byte(tool + "|" + key))
	return tool + "-" + fmt.Sprintf("%x", sum[:6])
}

// AddSource merges a tool name into the source list without duplicates.
func AddSource(existing []string, tool string) []string {
	for _, s := range existing {
		if s == tool {
			return existing
		}
	}
	return append(existing, tool)
}

// Deduplicate collapses findings that share a Key, preserving the first
// occurrence and merging source tools. The returned slice is deterministic
// (stable order by first-seen).
func Deduplicate(fs []Finding) []Finding {
	byKey := map[string]*Finding{}
	order := []string{}
	for i := range fs {
		f := fs[i]
		key := f.Key()
		if existing, ok := byKey[key]; ok {
			existing.Sources = AddSource(existing.Sources, f.Tool)
			continue
		}
		cp := f
		cp.Sources = []string{f.Tool}
		byKey[key] = &cp
		order = append(order, key)
	}
	out := make([]Finding, 0, len(order))
	for _, k := range order {
		out = append(out, *byKey[k])
	}
	return out
}
