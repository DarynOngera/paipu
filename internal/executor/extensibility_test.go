package executor

import (
	"context"
	"strings"
	"testing"

	"securitypipeline/internal/adapter"
	"securitypipeline/internal/logx"
	"securitypipeline/internal/plan"
	"securitypipeline/internal/registry"
	"securitypipeline/internal/runner"
	"securitypipeline/internal/tool"
)

// fakeDiscoveryAdapter is a stand-in for a hypothetical new tool that emits
// subdomains. It demonstrates the extension point: one definition plus one
// adapter implementing tool.ToolRunner, no executor/plan/registry changes.
type fakeDiscoveryAdapter struct{}

func (a *fakeDiscoveryAdapter) Run(ctx context.Context, r runner.Command, req tool.Request) (runner.Result, tool.SideEffects, error) {
	res := r.Run(ctx, runner.Options{}, "fakediscovery", req.Target.Raw)
	return res, tool.SideEffects{Subdomains: fakeSubdomains(res.Stdout)}, nil
}

func fakeSubdomains(out string) []string {
	names := []string{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			names = append(names, line)
		}
	}
	return names
}

func fakeDiscoveryDefinition() tool.Definition {
	return tool.Definition{
		Name:        "fakediscovery",
		Description: "fake subdomain discovery",
		Spec: &registry.Tool{Name: "fakediscovery", Binary: "fakediscovery", Category: "network",
			Purpose: "fake subdomain discovery", Profiles: []string{registry.ProfileDeep}, Risk: "low"},
		Stage: tool.StageNetwork, Order: 9, Fanout: tool.FanoutSingle,
		Run: &fakeDiscoveryAdapter{},
	}
}

// TestExtensibilityFakeTool verifies that adding a tool is purely additive: a
// new definition + adapter is picked up by planning, executed by the generic
// runner, and its side effects are merged into the run — without changes to
// the executor, plan or registry.
func TestExtensibilityFakeTool(t *testing.T) {
	fakeDef := fakeDiscoveryDefinition()

	reg := registry.New()
	spec := *fakeDef.Spec
	spec.MarkAvailable("1.0")
	reg.Register(&spec)

	fr := &fakeRunner{
		mu: map[string]func(argv []string) runner.Result{
			"fakediscovery": func(a []string) runner.Result {
				return okResult(a, "api.example.com\nwww.example.com\n")
			},
		},
	}
	e := New(reg, logx.New(nil, logx.LevelErr))
	e.Cmd = fr
	e.Defs = append(adapter.Definitions(), fakeDef)
	tg := parseTgt(t, "example.com")

	// Planning includes the new tool in the right stage.
	pl := plan.Build(reg, e.catalog(), plan.Options{Profile: registry.ProfileDeep}, tg)
	found := false
	for _, s := range pl.Steps {
		if s.Tool == "fakediscovery" {
			found = true
			if s.Stage != plan.StageNetwork {
				t.Fatalf("fake tool in stage %s, want network", s.Stage)
			}
		}
	}
	if !found {
		t.Fatal("fake tool missing from the plan")
	}

	// Execution runs it and merges its side effects into the run.
	run := e.Run(context.Background(), tg, plan.Options{Profile: registry.ProfileDeep})
	if got := run.findResult("fakediscovery"); got == nil || got.Status != StatusSuccess {
		t.Fatalf("fake tool result = %+v", got)
	}
	if len(run.Subdomains) != 2 || run.Subdomains[0] != "api.example.com" || run.Subdomains[1] != "www.example.com" {
		t.Fatalf("fake tool subdomains not merged: %+v", run.Subdomains)
	}
}

// TestExtensibilityStubSkipped verifies that a cataloged-but-unimplemented tool
// (nil Run) is honestly recorded as skipped rather than silently ignored.
func TestExtensibilityStubSkipped(t *testing.T) {
	stub := tool.Definition{
		Name:        "fakestub",
		Description: "not implemented",
		Spec:        &registry.Tool{Name: "fakestub", Binary: "fakestub", Category: "network", Profiles: []string{registry.ProfileDeep}, Risk: "low"},
		Stage:       tool.StageNetwork, Order: 10, Fanout: tool.FanoutSingle,
	}
	reg := registry.New()
	spec := *stub.Spec
	spec.MarkAvailable("1.0")
	reg.Register(&spec)

	e := New(reg, logx.New(nil, logx.LevelErr))
	e.Cmd = &fakeRunner{}
	e.Defs = append(adapter.Definitions(), stub)

	run := e.Run(context.Background(), parseTgt(t, "example.com"), plan.Options{Profile: registry.ProfileDeep})
	got := run.findResult("fakestub")
	if got == nil || got.Status != StatusSkipped {
		t.Fatalf("stub result = %+v, want skipped", got)
	}
}
