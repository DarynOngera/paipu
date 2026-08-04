package executor

import (
	"context"
	"os"
	"testing"

	"securitypipeline/internal/adapter"
	"securitypipeline/internal/plan"
	"securitypipeline/internal/registry"
	"securitypipeline/internal/runner"
)

const intrusiveNmap = `<nmaprun><host>
  <address addr="127.0.0.1" addrtype="ipv4"/>
  <ports>
    <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
    <port protocol="tcp" portid="9090"><state state="open"/><service name="http"/></port>
  </ports>
</host></nmaprun>`

const nmapXMLNoServices = `<nmaprun><host>
  <address addr="127.0.0.1" addrtype="ipv4"/>
  <ports></ports>
</host></nmaprun>`

const httpxLine = `{"url":"http://127.0.0.1:9090/","host":"127.0.0.1","port":"9090","status_code":200}` + "\n"

// intrusiveRunner scripts a deep+intrusive pipeline where every tool is
// present and produces representative output.
func intrusiveRunner() *fakeRunner {
	return &fakeRunner{
		mu: map[string]func(argv []string) runner.Result{
			"nmap": func(a []string) runner.Result { return okResult(a, intrusiveNmap) },
			"httpx": func(a []string) runner.Result {
				return okResult(a, httpxLine)
			},
			"hydra": func(a []string) runner.Result {
				return okResult(a, "[22][ssh] host: 127.0.0.1   login: root   password: toor\n")
			},
			"sqlmap": func(a []string) runner.Result {
				return okResult(a, "sqlmap identified the following injection point(s)\n---\nParameter: id (GET)\n---\n")
			},
			"whatweb": func(a []string) runner.Result {
				return okResult(a, "http://127.0.0.1:9090 [200 OK] Werkzeug[2.0.1], HTTPServer[Werkzeug]\n")
			},
		},
	}
}

func hasArg(argv []string, want string) bool {
	for _, a := range argv {
		if a == want {
			return true
		}
	}
	return false
}

func TestPlanGatingIntrusive(t *testing.T) {
	reg := newTestReg()
	tg := parseTgt(t, "127.0.0.1")

	// No intrusive tools unless deep AND --enable-intrusive AND --i-am-authorized.
	for _, opts := range []plan.Options{
		{Profile: registry.ProfileDeep},
		{Profile: registry.ProfileDeep, Active: true},
		{Profile: registry.ProfileStandard, Intrusive: true},
		{Profile: registry.ProfileDeep, Intrusive: true},
	} {
		pl := plan.Build(reg, adapter.Definitions(), opts, tg)
		for _, s := range pl.Steps {
			if s.Intrusive {
				t.Fatalf("intrusive tool %s in plan for opts %+v", s.Tool, opts)
			}
		}
	}

	pl := plan.Build(reg, adapter.Definitions(), plan.Options{Profile: registry.ProfileDeep, Intrusive: true, Authorized: true}, tg)
	want := map[string]bool{"whatweb": true, "sqlmap": true, "hydra": true, "medusa": true, "msfconsole": true}
	got := map[string]bool{}
	for _, s := range pl.Steps {
		if s.Intrusive {
			got[s.Tool] = true
		}
	}
	for name := range want {
		if !got[name] {
			t.Fatalf("intrusive tool %s missing from deep+intrusive plan: %v", name, got)
		}
	}
}

func TestIntrusiveOffInDeep(t *testing.T) {
	fr := intrusiveRunner()
	e, _ := newExecutor(t, fr)
	run := e.Run(context.Background(), parseTgt(t, "127.0.0.1"), plan.Options{Profile: registry.ProfileDeep})
	for _, name := range []string{"whatweb", "sqlmap", "hydra", "medusa", "msfconsole"} {
		if run.findResult(name) != nil {
			t.Fatalf("%s ran without --enable-intrusive", name)
		}
	}
	if run.Intrusive {
		t.Fatal("run.Intrusive should be false")
	}
}

func TestIntrusiveEscalatesNmapNucleiRustscan(t *testing.T) {
	var nmapArgv, nucleiArgv, rustArgv []string
	fr := &fakeRunner{
		mu: map[string]func(argv []string) runner.Result{
			"nmap":     func(a []string) runner.Result { nmapArgv = a; return okResult(a, intrusiveNmap) },
			"httpx":    func(a []string) runner.Result { return okResult(a, httpxLine) },
			"nuclei":   func(a []string) runner.Result { nucleiArgv = a; return okResult(a, "") },
			"rustscan": func(a []string) runner.Result { rustArgv = a; return okResult(a, "") },
		},
	}
	e, _ := newExecutor(t, fr)
	e.Run(context.Background(), parseTgt(t, "127.0.0.1"), plan.Options{Profile: registry.ProfileDeep, Intrusive: true, Authorized: true})

	if !hasArg(nmapArgv, "-p-") || !hasArg(nmapArgv, "-sC") {
		t.Fatalf("nmap not escalated: %v", nmapArgv)
	}
	if os.Geteuid() == 0 && !hasArg(nmapArgv, "-O") {
		t.Fatalf("nmap missing -O as root: %v", nmapArgv)
	}
	if os.Geteuid() != 0 && hasArg(nmapArgv, "-O") {
		t.Fatalf("nmap should not add -O for unprivileged users: %v", nmapArgv)
	}
	if !hasArg(nucleiArgv, "-tags") || !hasArg(nucleiArgv, "intrusive") {
		t.Fatalf("nuclei not escalated: %v", nucleiArgv)
	}
	if !hasArg(rustArgv, "-b") || !hasArg(rustArgv, "65535") {
		t.Fatalf("rustscan not escalated: %v", rustArgv)
	}
}

func TestIntrusiveCredentialFinding(t *testing.T) {
	var hydraArgv []string
	fr := intrusiveRunner()
	fr.mu["hydra"] = func(a []string) runner.Result {
		hydraArgv = a
		return okResult(a, "[22][ssh] host: 127.0.0.1   login: root   password: toor\n")
	}
	e, _ := newExecutor(t, fr)
	run := e.Run(context.Background(), parseTgt(t, "127.0.0.1"), plan.Options{
		Profile:    registry.ProfileDeep,
		Intrusive:  true,
		Authorized: true,
		Wordlists:  plan.Wordlists{Users: "/tmp/users.txt", Passwords: "/tmp/pass.txt"},
	})

	if got := run.findResult("hydra"); got == nil || got.Status != StatusSuccess {
		t.Fatalf("hydra result = %+v", got)
	}
	if !hasArg(hydraArgv, "-L") || !hasArg(hydraArgv, "/tmp/users.txt") ||
		!hasArg(hydraArgv, "-P") || !hasArg(hydraArgv, "/tmp/pass.txt") {
		t.Fatalf("hydra argv = %v", hydraArgv)
	}
	found := false
	for _, f := range run.Findings {
		if f.Type == "credential" && f.Tool == "hydra" && f.Severity == "critical" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no credential finding: %+v", run.Findings)
	}
}

func TestIntrusiveSqlmapAndWhatweb(t *testing.T) {
	fr := intrusiveRunner()
	e, _ := newExecutor(t, fr)
	run := e.Run(context.Background(), parseTgt(t, "127.0.0.1"), plan.Options{Profile: registry.ProfileDeep, Intrusive: true, Authorized: true})

	sqli := false
	for _, f := range run.Findings {
		if f.Type == "sqli" {
			sqli = true
		}
	}
	if !sqli {
		t.Fatalf("no sqli finding: %+v", run.Findings)
	}
	if got := run.findResult("sqlmap"); got == nil || got.Status != StatusSuccess {
		t.Fatalf("sqlmap result = %+v", got)
	}
	if got := run.findResult("whatweb"); got == nil || got.Status != StatusSuccess {
		t.Fatalf("whatweb result = %+v", got)
	}
	if len(run.WebTargets) != 1 || len(run.WebTargets[0].Tech) == 0 {
		t.Fatalf("web targets not enriched by whatweb: %+v", run.WebTargets)
	}
}

func TestIntrusiveToolsSkippedWithoutPrereqs(t *testing.T) {
	fr := &fakeRunner{
		mu: map[string]func(argv []string) runner.Result{
			"nmap": func(a []string) runner.Result { return okResult(a, nmapXMLNoServices) },
		},
	}
	e, _ := newExecutor(t, fr)
	run := e.Run(context.Background(), parseTgt(t, "127.0.0.1"), plan.Options{Profile: registry.ProfileDeep, Intrusive: true, Authorized: true})
	for _, name := range []string{"whatweb", "sqlmap", "hydra", "medusa", "msfconsole"} {
		got := run.findResult(name)
		if got == nil {
			t.Fatalf("no result recorded for %s", name)
		}
		if got.Status != StatusSkipped {
			t.Fatalf("%s status = %s, want skipped (err=%s)", name, got.Status, got.Err)
		}
	}
}
