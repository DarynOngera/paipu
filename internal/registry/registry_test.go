package registry

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// script writes an executable shell script into a temp dir and returns its path.
func script(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatalf("write script: %v", err)
	}
	return p
}

func TestProbeVersionRejectsCrashOutput(t *testing.T) {
	ctx := context.Background()
	p := script(t, "nikto", `printf '%s\n' "ERROR: Required module not found: XML::Writer"
exit 1`)
	v, ok := probeVersion(ctx, p, []string{"-Version"})
	if v != "" {
		t.Fatalf("version = %q, want empty", v)
	}
	if ok {
		t.Fatal("ok = true, want false for non-clean crash probe")
	}
}

func TestProbeVersionAcceptsNonCleanBanner(t *testing.T) {
	ctx := context.Background()
	p := script(t, "hydra", `printf '%s\n' "Hydra v9.5 (c) 2023 by van Hauser/THC"
exit 255`)
	v, ok := probeVersion(ctx, p, []string{"-h"})
	if want := "Hydra v9.5 (c) 2023 by van Hauser/THC"; v != want {
		t.Fatalf("version = %q, want %q", v, want)
	}
	if ok {
		t.Fatal("ok = true, want false (exit was 255)")
	}
}

func TestProbeVersionCleanBanner(t *testing.T) {
	ctx := context.Background()
	p := script(t, "whatweb", `printf '%s\n' "WhatWeb version 0.5.5 ( https://example.test/ )"
exit 0`)
	v, ok := probeVersion(ctx, p, []string{"--version"})
	if want := "WhatWeb version 0.5.5 ( https://example.test/ )"; v != want {
		t.Fatalf("version = %q, want %q", v, want)
	}
	if !ok {
		t.Fatal("ok = false, want true for clean probe")
	}
}

func TestProbeVersionEmptyOutput(t *testing.T) {
	ctx := context.Background()
	p := script(t, "silent", `exit 0`)
	v, ok := probeVersion(ctx, p, []string{"--version"})
	if v != "" || ok {
		t.Fatalf("got (%q, %v), want (\"\", false)", v, ok)
	}
}

func TestProbeVersionNoArgs(t *testing.T) {
	ctx := context.Background()
	p := script(t, "noargs", `printf '%s\n' "anything"`)
	v, ok := probeVersion(ctx, p, nil)
	if v != "" || ok {
		t.Fatalf("got (%q, %v), want (\"\", false)", v, ok)
	}
}

func TestProbeVersionStripsANSI(t *testing.T) {
	ctx := context.Background()
	p := script(t, "subfinder", `printf '\033[34m[INF]\033[0m Current Version: v2.12.0\n'
exit 0`)
	v, ok := probeVersion(ctx, p, []string{"-version"})
	if want := "[INF] Current Version: v2.12.0"; v != want {
		t.Fatalf("version = %q, want %q", v, want)
	}
	if !ok {
		t.Fatal("ok = false, want true")
	}
}

func TestProbeVersionFirstLineTrim(t *testing.T) {
	ctx := context.Background()
	p := script(t, "gobuster", `printf '\n\n  gobuster 3.6  \n\n'`)
	v, ok := probeVersion(ctx, p, []string{"version"})
	if want := "gobuster 3.6"; v != want {
		t.Fatalf("version = %q, want %q", v, want)
	}
	if !ok {
		t.Fatal("ok = false, want true")
	}
}

func TestProbeStrictIdentityDisablesMismatch(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	// Python httpx style: exits 2 with a usage line, no version token.
	write("httpx", `printf '%s\n' "Usage: httpx [OPTIONS] URL"
exit 2`)
	// nikto style: crash on probe, no version token.
	write("nikto", `printf '%s\n' "ERROR: Required module not found: XML::Writer"
exit 1`)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	r := New()
	r.Register(&Tool{
		Name: "httpx", Binary: "httpx", VersionArgs: []string{"-version"}, StrictIdentity: true,
	})
	r.Register(&Tool{
		Name: "nikto", Binary: "nikto", VersionArgs: []string{"-Version"},
	})
	r.Probe(ctx)

	httpx := r.Get("httpx")
	if httpx.Status() != Disabled {
		t.Fatalf("httpx state = %q, want disabled", httpx.Status())
	}
	if httpx.Version() != "" {
		t.Fatalf("httpx version = %q, want empty", httpx.Version())
	}

	nikto := r.Get("nikto")
	if nikto.Status() != Available {
		t.Fatalf("nikto state = %q, want available", nikto.Status())
	}
	if nikto.Version() != "" {
		t.Fatalf("nikto version = %q, want empty", nikto.Version())
	}
}

func TestLookPathExtraDirs(t *testing.T) {
	// A binary that only exists under a per-user directory (not on PATH) must
	// still be found so root/sudo runs can reach the invoking user's tools.
	const name = "tool-extra-dirs-test-xyz"
	home := t.TempDir()
	binDir := filepath.Join(home, ".cargo", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	tool := filepath.Join(binDir, name)
	if err := os.WriteFile(tool, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write tool: %v", err)
	}

	// Point the current user's home at the temp dir so extraDirs derives the
	// right .cargo/bin location; the tool name is unique so it is not on PATH.
	t.Setenv("HOME", home)
	t.Setenv("SUDO_USER", "")

	if _, err := exec.LookPath(name); err == nil {
		t.Fatalf("%q unexpectedly on PATH; test cannot verify extra dirs", name)
	}

	found := false
	for _, d := range extraDirs() {
		if d == binDir {
			found = true
		}
	}
	if !found {
		t.Fatalf("extraDirs missing %s: %v", binDir, extraDirs())
	}

	if p, err := lookPath(name); err != nil || p != tool {
		t.Fatalf("lookPath = (%q, %v), want (%q, nil)", p, err, tool)
	}
}

func TestLookPathMissing(t *testing.T) {
	if _, err := lookPath("definitely-not-a-real-binary-xyz"); err == nil {
		t.Fatal("lookPath = nil error for missing binary")
	}
}

func TestIsVersionBanner(t *testing.T) {
	ok := []string{
		"Hydra v9.5 (c) 2023",
		"WhatWeb version 0.5.5",
		"gobuster 3.6",
		"Current Version: v2.12.0",
		"nuclei 3.6.1",
	}
	for _, s := range ok {
		if !isVersionBanner(s) {
			t.Errorf("isVersionBanner(%q) = false, want true", s)
		}
	}
	bad := []string{
		"ERROR: Required module not found: XML::Writer",
		"Usage: httpx [OPTIONS] URL",
		"",
		"command not found",
	}
	for _, s := range bad {
		if isVersionBanner(s) {
			t.Errorf("isVersionBanner(%q) = true, want false", s)
		}
	}
}
