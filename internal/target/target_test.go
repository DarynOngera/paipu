package target

import (
	"strings"
	"testing"
)

func TestParseIPv4(t *testing.T) {
	tt, err := Parse("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if tt.Kind != IPv4 || tt.Host != "127.0.0.1" {
		t.Fatalf("got kind=%v host=%s", tt.Kind, tt.Host)
	}
}

func TestParseIPv6(t *testing.T) {
	tt, err := Parse("::1")
	if err != nil {
		t.Fatal(err)
	}
	if tt.Kind != IPv6 || tt.Host != "::1" {
		t.Fatalf("got kind=%v host=%s", tt.Kind, tt.Host)
	}
	tt, err = Parse("2001:db8::1")
	if err != nil {
		t.Fatal(err)
	}
	if tt.Kind != IPv6 {
		t.Fatalf("expected IPv6, got %v", tt.Kind)
	}
}

func TestParseHostname(t *testing.T) {
	for _, h := range []string{"example.com", "localhost", "sub.example.co.uk", "MY-HOST.local"} {
		tt, err := Parse(h)
		if err != nil {
			t.Fatalf("%s: %v", h, err)
		}
		if tt.Kind != Hostname {
			t.Fatalf("%s: got kind %v", h, tt.Kind)
		}
		if tt.Host != strings.ToLower(h) {
			t.Fatalf("%s: host not normalized: %s", h, tt.Host)
		}
	}
}

func TestParseURL(t *testing.T) {
	tt, err := Parse("https://example.com")
	if err != nil {
		t.Fatal(err)
	}
	if tt.Kind != URL || tt.Host != "example.com" || tt.Scheme != "https" {
		t.Fatalf("got %+v", tt)
	}

	tt, err = Parse("http://127.0.0.1:8080/path?q=1")
	if err != nil {
		t.Fatal(err)
	}
	if tt.Host != "127.0.0.1" || tt.Port != 8080 || tt.Scheme != "http" {
		t.Fatalf("got %+v", tt)
	}
}

func TestParseCIDR(t *testing.T) {
	tt, err := Parse("192.168.1.0/30")
	if err != nil {
		t.Fatal(err)
	}
	if tt.Kind != CIDR {
		t.Fatalf("got kind %v", tt.Kind)
	}
	hosts := tt.WebTargets()
	if len(hosts) != 4 {
		t.Fatalf("expected 4 hosts, got %d", len(hosts))
	}
}

func TestParseInvalid(t *testing.T) {
	for _, bad := range []string{"", "not a valid target", "http://", "ftp://example.com", "999.999.999.999", "exa mple.com", "example..com", "https://exa mple.com"} {
		if _, err := Parse(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestRejectShellMeta(t *testing.T) {
	for _, bad := range []string{"127.0.0.1;rm", "example.com$(id)", "`reboot`", "a&b", "x|y", "dir > out", "x && y"} {
		if _, err := Parse(bad); err == nil {
			t.Fatalf("expected rejection of %q", bad)
		}
	}
}

func TestNetworkTarget(t *testing.T) {
	tt, _ := Parse("192.168.1.0/24")
	if tt.NetworkTarget() != "192.168.1.0/24" {
		t.Fatalf("got %q", tt.NetworkTarget())
	}
	tt, _ = Parse("example.com")
	if tt.NetworkTarget() != "example.com" {
		t.Fatalf("got %q", tt.NetworkTarget())
	}
}

func TestHugeCIDRRejected(t *testing.T) {
	tt, err := Parse("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := func() ([]string, error) {
		return tt.WebTargets(), err
	}(); err != nil {
		// WebTargets caps at 4096 and returns the CIDR string instead.
	}
	got := tt.WebTargets()
	if len(got) != 1 || got[0] != "10.0.0.0/8" {
		t.Fatalf("expected CIDR fallback, got %v", got)
	}
}
