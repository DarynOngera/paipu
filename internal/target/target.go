// Package target validates and normalizes assessment targets.
package target

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// Kind is the classification of a target string.
type Kind int

const (
	IPv4 Kind = iota
	IPv6
	Hostname
	URL
	CIDR
)

func (k Kind) String() string {
	switch k {
	case IPv4:
		return "ipv4"
	case IPv6:
		return "ipv6"
	case Hostname:
		return "hostname"
	case URL:
		return "url"
	case CIDR:
		return "cidr"
	}
	return "unknown"
}

// Target is a normalized assessment target.
type Target struct {
	Raw    string
	Kind   Kind
	Host   string // bare host or IP (no port/scheme)
	Scheme string // for URL kind: http or https
	Port   int    // explicit port, 0 if unspecified
}

// Parse validates raw and returns a normalized Target.
func Parse(raw string) (*Target, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("target is empty")
	}
	if len(s) > 2048 {
		return nil, fmt.Errorf("target too long")
	}

	// URLs are parsed first; their hosts are then strictly validated, so
	// shell metacharacters cannot survive into any command argument.
	if looksLikeURL(s) {
		return parseURL(s, raw)
	}

	if containsShellMeta(s) {
		return nil, fmt.Errorf("target contains disallowed characters")
	}

	if strings.Contains(s, "/") {
		// CIDR.
		if ip, _, err := net.ParseCIDR(s); err == nil {
			return &Target{Raw: raw, Kind: CIDR, Host: ip.String()}, nil
		}
		return nil, fmt.Errorf("invalid target %q", raw)
	}

	if strings.Contains(s, ":") {
		// IPv6 or host:port.
		if ip := net.ParseIP(s); ip != nil && ip.To4() == nil {
			return &Target{Raw: raw, Kind: IPv6, Host: ip.String()}, nil
		}
		return nil, fmt.Errorf("invalid target %q", raw)
	}

	if ip := net.ParseIP(s); ip != nil {
		if ip.To4() != nil {
			return &Target{Raw: raw, Kind: IPv4, Host: ip.String()}, nil
		}
		return &Target{Raw: raw, Kind: IPv6, Host: ip.String()}, nil
	}

	if looksLikeDottedQuad(s) {
		return nil, fmt.Errorf("invalid IP address %q", raw)
	}

	if validHostname(s) {
		return &Target{Raw: raw, Kind: Hostname, Host: strings.ToLower(s)}, nil
	}

	return nil, fmt.Errorf("invalid target %q", raw)
}

// looksLikeDottedQuad reports whether s resembles a dotted-quad IP address
// (e.g. 999.999.999.999) that failed IPv4 parsing.
func looksLikeDottedQuad(s string) bool {
	if strings.Count(s, ".") != 3 {
		return false
	}
	for _, lab := range strings.Split(s, ".") {
		if lab == "" {
			return false
		}
		for _, r := range lab {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}

func parseURL(s, raw string) (*Target, error) {
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("invalid URL %q: %v", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("URL %q has no host", raw)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("URL %q has no host", raw)
	}
	if !validHostname(host) && net.ParseIP(host) == nil {
		return nil, fmt.Errorf("URL %q has invalid host %q", raw, host)
	}
	port := 0
	if p := u.Port(); p != "" {
		n, perr := parsePort(p)
		if perr != nil {
			return nil, fmt.Errorf("URL %q has invalid port", raw)
		}
		port = n
	}
	return &Target{Raw: raw, Kind: URL, Host: host, Scheme: u.Scheme, Port: port}, nil
}

func looksLikeURL(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

func containsShellMeta(s string) bool {
	for _, r := range s {
		switch r {
		case ';', '&', '|', '`', '$', '<', '>', '(', ')', '{', '}', '\'', '"', '\\', '*', '?', '!', '\n', '\r', '\t', ' ':
			return true
		}
	}
	return false
}

func parsePort(s string) (int, error) {
	if s == "" {
		return 0, fmt.Errorf("empty port")
	}
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("non-numeric port")
		}
		n = n*10 + int(r-'0')
		if n > 65535 {
			return 0, fmt.Errorf("port out of range")
		}
	}
	return n, nil
}

func validHostname(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	if strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
		return false
	}
	labels := strings.Split(s, ".")
	for _, lab := range labels {
		if lab == "" || len(lab) > 63 {
			return false
		}
		for _, r := range lab {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return false
			}
		}
		if lab[0] == '-' || lab[len(lab)-1] == '-' {
			return false
		}
	}
	return true
}

// NetworkTarget returns the string to hand to network scanners (bare host/IP
// or the original CIDR).
func (t *Target) NetworkTarget() string {
	if t.Kind == CIDR {
		return t.Raw
	}
	return t.Host
}

// WebHost returns the bare hostname/IP for web tools.
func (t *Target) WebHost() string { return t.Host }

// WebTargets returns the list of candidate web targets for HTTP probing.
// For a CIDR it expands to contained hosts, capped to avoid runaway scans.
func (t *Target) WebTargets() []string {
	if t.Kind != CIDR {
		return []string{t.Host}
	}
	_, ipnet, err := net.ParseCIDR(t.Raw)
	if err != nil {
		return []string{t.Raw}
	}
	hosts, err := expandCIDR(ipnet, 4096)
	if err != nil {
		return []string{t.Raw}
	}
	return hosts
}

func expandCIDR(ipnet *net.IPNet, limit int) ([]string, error) {
	var out []string
	ones, bits := ipnet.Mask.Size()
	if bits == 0 {
		return nil, fmt.Errorf("invalid mask")
	}
	hostBits := bits - ones
	if hostBits > 20 {
		return nil, fmt.Errorf("CIDR too large")
	}
	total := int64(1) << hostBits
	if total > int64(limit) {
		return nil, fmt.Errorf("CIDR expands to %d hosts, exceeds limit %d", total, limit)
	}
	ip := ipnet.IP.To4()
	if ip == nil {
		ip = ipnet.IP.To16()
	}
	ip = ip.Mask(ipnet.Mask)
	inc := func(ip net.IP) {
		for j := len(ip) - 1; j >= 0; j-- {
			ip[j]++
			if ip[j] > 0 {
				break
			}
		}
	}
	for i := int64(0); i < total; i++ {
		cp := make(net.IP, len(ip))
		copy(cp, ip)
		out = append(out, cp.String())
		inc(ip)
	}
	return out, nil
}
