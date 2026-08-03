package session

import (
	"os"
	"path/filepath"
	"testing"

	"securitypipeline/internal/executor"
)

func TestWriteRawDoesNotOverwriteSameTool(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir, "127.0.0.1")
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	one := executor.ToolResult{Tool: "hydra", Status: executor.StatusSuccess, Stdout: "first invocation"}
	two := executor.ToolResult{Tool: "hydra", Status: executor.StatusSuccess, Stdout: "second invocation"}

	ref1, err := s.WriteRaw(one)
	if err != nil {
		t.Fatalf("WriteRaw 1: %v", err)
	}
	ref2, err := s.WriteRaw(two)
	if err != nil {
		t.Fatalf("WriteRaw 2: %v", err)
	}
	if ref1 == ref2 {
		t.Fatalf("refs must differ, got %q for both", ref1)
	}

	first, err := os.ReadFile(filepath.Join(s.Dir, ref1, "stdout.txt"))
	if err != nil {
		t.Fatalf("read first stdout: %v", err)
	}
	second, err := os.ReadFile(filepath.Join(s.Dir, ref2, "stdout.txt"))
	if err != nil {
		t.Fatalf("read second stdout: %v", err)
	}
	if string(first) != "first invocation" || string(second) != "second invocation" {
		t.Fatalf("evidence overwritten: %q / %q", first, second)
	}
}
