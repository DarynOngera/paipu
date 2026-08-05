package executor

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"securitypipeline/internal/adapter"
	"securitypipeline/internal/live"
	"securitypipeline/internal/logx"
	"securitypipeline/internal/plan"
	"securitypipeline/internal/registry"
	"securitypipeline/internal/runner"
	"securitypipeline/internal/target"
)

// fakeRunner returns scripted results keyed by the binary name.
type fakeRunner struct {
	mu       map[string]func(argv []string) runner.Result
	defaultR func(argv []string) runner.Result
	notFound map[string]bool
}

func (f *fakeRunner) Run(ctx context.Context, opts runner.Options, argv ...string) runner.Result {
	name := argv[0]
	var res runner.Result
	if f.notFound[name] {
		res = runner.Result{Command: argv, NotFound: true}
	} else if fn, ok := f.mu[name]; ok {
		res = fn(argv)
	} else if f.defaultR != nil {
		res = f.defaultR(argv)
	} else {
		res = runner.Result{Command: argv, ExitCode: 0}
	}
	// Mirror the real runner's streaming: when a live sink is attached, feed
	// the produced output into the stream writer.
	if opts.Stdout != nil {
		_, _ = opts.Stdout.Write([]byte(res.Stdout))
	}
	if opts.Stderr != nil {
		_, _ = opts.Stderr.Write([]byte(res.Stderr))
	}
	return res
}

func okResult(argv []string, stdout string) runner.Result {
	return runner.Result{Command: argv, ExitCode: 0, Stdout: stdout}
}

const nmapXMLWithHTTP = `<nmaprun><host>
  <address addr="127.0.0.1" addrtype="ipv4"/>
  <ports>
    <port protocol="tcp" portid="9090"><state state="open"/><service name="http"/></port>
    <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
  </ports>
</host></nmaprun>`

const nmapXMLNoHTTP = `<nmaprun><host>
  <address addr="127.0.0.1" addrtype="ipv4"/>
  <ports>
    <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
  </ports>
</host></nmaprun>`

const nucleiJSON = `{"template-id":"CVE-2021-44228","info":{"name":"Log4j RCE","severity":"critical","description":"d","classification":{"cve-id":["CVE-2021-44228"]}},"type":"http","host":"http://127.0.0.1:9090","matched-at":"http://127.0.0.1:9090/","port":"9090","matcher-status":true}
`

const niktoText = `- Nikto v2.5.0
+ /admin/: Directory indexing found.
`

const masscanXML = `<masscan>
 <host endtime="1760000000">
  <address addr="127.0.0.1" addrtype="ipv4"/>
  <ports>
   <port protocol="tcp" portid="8443"><state state="open" reason="syn-ack"/></port>
  </ports>
 </host>
</masscan>`

func newTestReg() *registry.Registry {
	// Pretend every tool is present so the plan includes them; the fake runner
	// decides what actually happens per tool.
	specs := []*registry.Tool{}
	for _, d := range adapter.Definitions() {
		if d.Spec == nil {
			continue
		}
		cp := *d.Spec
		cp.MarkAvailable("test")
		specs = append(specs, &cp)
	}
	return registry.FromSpecs(specs)
}

func newExecutor(t *testing.T, fr *fakeRunner) (*Executor, *registry.Registry) {
	t.Helper()
	// Force the composite httpx adapter onto the ProjectDiscovery binary branch
	// so the fake runner's JSON output is used regardless of what is installed
	// on the host.
	f := false
	adapter.ForcePythonHttpxDetection(&f)
	reg := newTestReg()
	e := New(reg, logx.New(nil, logx.LevelErr))
	e.Cmd = fr
	return e, reg
}

func parseTgt(t *testing.T, s string) *target.Target {
	t.Helper()
	tg, err := target.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func TestPipelineHTTPServiceDiscovered(t *testing.T) {
	fr := &fakeRunner{
		mu: map[string]func(argv []string) runner.Result{
			"nmap": func(a []string) runner.Result { return okResult(a, nmapXMLWithHTTP) },
			"httpx": func(a []string) runner.Result {
				return okResult(a, `{"url":"http://127.0.0.1:9090/","host":"127.0.0.1","port":"9090","status_code":200}`+"\n")
			},
			"nuclei": func(a []string) runner.Result {
				return okResult(a, nucleiJSON)
			},
			"nikto": func(a []string) runner.Result { return okResult(a, niktoText) },
			"gobuster": func(a []string) runner.Result {
				return okResult(a, "/admin (Status: 200) [Size: 100]\n")
			},
			"katana": func(a []string) runner.Result {
				return okResult(a, "http://127.0.0.1:9090/\n")
			},
		},
	}
	e, _ := newExecutor(t, fr)
	run := e.Run(context.Background(), parseTgt(t, "127.0.0.1"), plan.Options{Profile: registry.ProfileStandard, Active: true})

	if run.Inventory == nil || !run.Inventory.HasHTTP() {
		t.Fatal("expected HTTP service in inventory")
	}
	if len(run.WebTargets) != 1 || run.WebTargets[0].URL != "http://127.0.0.1:9090/" {
		t.Fatalf("web targets = %+v", run.WebTargets)
	}
	// Findings deduplicated with sources merged.
	if len(run.Findings) != 2 {
		t.Fatalf("expected 2 findings (nuclei + nikto), got %d: %+v", len(run.Findings), run.Findings)
	}
	if len(run.Results) < 5 {
		t.Fatalf("expected >=5 tool results, got %d", len(run.Results))
	}
}

func TestPipelineNoHTTPServices(t *testing.T) {
	fr := &fakeRunner{
		mu: map[string]func(argv []string) runner.Result{
			"nmap": func(a []string) runner.Result { return okResult(a, nmapXMLNoHTTP) },
		},
	}
	e, _ := newExecutor(t, fr)
	run := e.Run(context.Background(), parseTgt(t, "127.0.0.1"), plan.Options{Profile: registry.ProfileStandard})
	if run.Inventory.HasHTTP() {
		t.Fatal("expected no HTTP services")
	}
	if len(run.WebTargets) != 0 {
		t.Fatalf("expected no web targets, got %+v", run.WebTargets)
	}
	for _, r := range run.Results {
		if r.Tool == "nuclei" || r.Tool == "nikto" || r.Tool == "httpx" {
			t.Fatalf("web/vuln tool %s should not have run", r.Tool)
		}
	}
}

func TestPipelineMissingTools(t *testing.T) {
	fr := &fakeRunner{
		notFound: map[string]bool{"nmap": true, "rustscan": true},
	}
	e, _ := newExecutor(t, fr)
	run := e.Run(context.Background(), parseTgt(t, "127.0.0.1"), plan.Options{Profile: registry.ProfileStandard})
	if got := run.findResult("nmap"); got == nil || got.Status != StatusUnavailable {
		t.Fatalf("nmap should be unavailable, got %+v", got)
	}
	// No web stages without inventory.
	if len(run.WebTargets) != 0 {
		t.Fatal("expected no web targets")
	}
}

func TestPipelineFailedTool(t *testing.T) {
	fr := &fakeRunner{
		mu: map[string]func(argv []string) runner.Result{
			"nmap": func(a []string) runner.Result {
				return runner.Result{Command: a, ExitCode: 2, Stderr: "nmap exploded"}
			},
		},
	}
	e, _ := newExecutor(t, fr)
	run := e.Run(context.Background(), parseTgt(t, "127.0.0.1"), plan.Options{Profile: registry.ProfileQuick})
	if got := run.findResult("nmap"); got == nil || got.Status != StatusFailed {
		t.Fatalf("nmap should be failed, got %+v", got)
	}
	if run.Inventory.HasHTTP() {
		t.Fatal("inventory should be empty on nmap failure")
	}
}

func TestPipelineToolTimeout(t *testing.T) {
	fr := &fakeRunner{
		mu: map[string]func(argv []string) runner.Result{
			"nmap": func(a []string) runner.Result {
				return runner.Result{Command: a, TimedOut: true, Stderr: "timeout"}
			},
		},
	}
	e, _ := newExecutor(t, fr)
	run := e.Run(context.Background(), parseTgt(t, "127.0.0.1"), plan.Options{Profile: registry.ProfileQuick})
	if got := run.findResult("nmap"); got == nil || got.Status != StatusTimedOut {
		t.Fatalf("nmap should be timedout, got %+v", got)
	}
}

func TestPipelineDuplicateFindingsMerged(t *testing.T) {
	fr := &fakeRunner{
		mu: map[string]func(argv []string) runner.Result{
			"nmap": func(a []string) runner.Result { return okResult(a, nmapXMLWithHTTP) },
			"httpx": func(a []string) runner.Result {
				return okResult(a, `{"url":"http://127.0.0.1:9090/","host":"127.0.0.1","port":"9090","status_code":200}`+"\n")
			},
			"nuclei": func(a []string) runner.Result {
				return okResult(a, nucleiJSON+nucleiJSON) // same finding twice
			},
		},
	}
	e, _ := newExecutor(t, fr)
	run := e.Run(context.Background(), parseTgt(t, "127.0.0.1"), plan.Options{Profile: registry.ProfileQuick})
	if len(run.AllFindings) != 2 {
		t.Fatalf("expected 2 raw findings, got %d", len(run.AllFindings))
	}
	if len(run.Findings) != 1 {
		t.Fatalf("expected 1 deduplicated finding, got %d", len(run.Findings))
	}
}

func TestPlanGatingActiveTools(t *testing.T) {
	reg := newTestReg()
	tg := parseTgt(t, "example.com")
	pl := plan.Build(reg, adapter.Definitions(), plan.Options{Profile: registry.ProfileStandard}, tg)
	for _, s := range pl.Steps {
		if s.Tool == "gobuster" || s.Tool == "feroxbuster" {
			t.Fatalf("active tool %s in non-active plan", s.Tool)
		}
	}
	plActive := plan.Build(reg, adapter.Definitions(), plan.Options{Profile: registry.ProfileStandard, Active: true}, tg)
	found := false
	for _, s := range plActive.Steps {
		if s.Tool == "gobuster" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected gobuster in active plan")
	}
}

func TestPlanSkipsSubdomainToolsForIP(t *testing.T) {
	reg := newTestReg()
	tg := parseTgt(t, "127.0.0.1")
	pl := plan.Build(reg, adapter.Definitions(), plan.Options{Profile: registry.ProfileDeep}, tg)
	for _, s := range pl.Steps {
		if s.Tool == "subfinder" || s.Tool == "amass" {
			t.Fatalf("subdomain tool %s planned for IP target", s.Tool)
		}
	}
}

func TestPlanDeterministic(t *testing.T) {
	reg := newTestReg()
	tg := parseTgt(t, "example.com")
	a := plan.Build(reg, adapter.Definitions(), plan.Options{Profile: registry.ProfileStandard}, tg)
	b := plan.Build(reg, adapter.Definitions(), plan.Options{Profile: registry.ProfileStandard}, tg)
	if len(a.Steps) != len(b.Steps) {
		t.Fatal("plan length differs")
	}
	for i := range a.Steps {
		if a.Steps[i].Tool != b.Steps[i].Tool {
			t.Fatalf("plan order differs at %d: %s vs %s", i, a.Steps[i].Tool, b.Steps[i].Tool)
		}
	}
}

func TestPipelineDeepNetworkTools(t *testing.T) {
	fr := &fakeRunner{
		mu: map[string]func(argv []string) runner.Result{
			"nmap": func(a []string) runner.Result { return okResult(a, nmapXMLNoHTTP) },
			"masscan": func(a []string) runner.Result {
				return okResult(a, masscanXML) // 8443/tcp not seen by nmap
			},
			"amass": func(a []string) runner.Result {
				if a[1] == "db" { // second phase: read names from local db
					return okResult(a, "www.example.com\napi.example.com\n")
				}
				return okResult(a, "") // enum phase produces no stdout in passive mode
			},
			"subfinder": func(a []string) runner.Result {
				return okResult(a, "dev.example.com\n")
			},
		},
	}
	e, _ := newExecutor(t, fr)
	run := e.Run(context.Background(), parseTgt(t, "example.com"), plan.Options{Profile: registry.ProfileDeep, Active: true})

	merged := false
	for _, s := range run.Inventory.Services {
		if s.Port == 8443 && s.Protocol == "tcp" {
			merged = true
		}
	}
	if !merged {
		t.Fatalf("masscan port 8443 not merged into inventory: %+v", run.Inventory.Services)
	}
	if len(run.Subdomains) != 3 {
		t.Fatalf("subdomains = %+v, want 3", run.Subdomains)
	}
	if got := run.findResult("amass"); got == nil || got.Status != StatusSuccess {
		t.Fatalf("amass result = %+v", got)
	}
	if got := run.findResult("masscan"); got == nil || got.Status != StatusSuccess {
		t.Fatalf("masscan result = %+v", got)
	}
}

func TestPipelineSubdomainsDeterministic(t *testing.T) {
	fr := &fakeRunner{
		mu: map[string]func(argv []string) runner.Result{
			"nmap":  func(a []string) runner.Result { return okResult(a, nmapXMLNoHTTP) },
			"amass": func(a []string) runner.Result { return okResult(a, "z.example.com\na.example.com\n") },
		},
	}
	e, _ := newExecutor(t, fr)
	run := e.Run(context.Background(), parseTgt(t, "example.com"), plan.Options{Profile: registry.ProfileDeep})
	if len(run.Subdomains) != 2 || run.Subdomains[0] != "a.example.com" || run.Subdomains[1] != "z.example.com" {
		t.Fatalf("subdomains should be sorted: %+v", run.Subdomains)
	}
}

func TestPipelineStderrFailureClassified(t *testing.T) {
	fr := &fakeRunner{
		mu: map[string]func(argv []string) runner.Result{
			"nmap": func(a []string) runner.Result { return okResult(a, nmapXMLWithHTTP) },
			"httpx": func(a []string) runner.Result {
				return okResult(a, `{"url":"http://127.0.0.1:9090/","host":"127.0.0.1","port":"9090","status_code":200}`+"\n")
			},
			"nikto": func(a []string) runner.Result {
				// nikto exits 0 even when it cannot start (missing Perl module).
				return runner.Result{Command: a, ExitCode: 0, Stderr: "ERROR: Required module not found: XML::Writer"}
			},
		},
	}
	e, _ := newExecutor(t, fr)
	run := e.Run(context.Background(), parseTgt(t, "127.0.0.1"), plan.Options{Profile: registry.ProfileStandard})
	if got := run.findResult("nikto"); got == nil || got.Status != StatusFailed {
		t.Fatalf("nikto should be classified failed, got %+v", got)
	}
	if got := run.findResult("nikto"); got.Err == "" {
		t.Fatal("nikto error should carry the stderr line")
	}
}

func TestPipelineLiveStreamsAndStatuses(t *testing.T) {
	fr := &fakeRunner{
		mu: map[string]func(argv []string) runner.Result{
			"nmap": func(a []string) runner.Result {
				return okResult(a, "Nmap scan report for 127.0.0.1\nHost is up\n")
			},
		},
	}
	e, _ := newExecutor(t, fr)
	var buf bytes.Buffer
	sink := live.New(&buf, "test target")
	e.Live = sink
	run := e.Run(context.Background(), parseTgt(t, "127.0.0.1"), plan.Options{Profile: registry.ProfileQuick})
	sink.Finish()

	if got := sink.State("nmap"); got != live.StateOK {
		t.Fatalf("nmap state = %q, want %q", got, live.StateOK)
	}
	out := buf.String()
	for _, want := range []string{"[nmap] Nmap scan report for 127.0.0.1", "[nmap] Host is up"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing streamed line %q in %q", want, out)
		}
	}
	if run == nil || len(run.Results) == 0 {
		t.Fatal("expected results")
	}
}
