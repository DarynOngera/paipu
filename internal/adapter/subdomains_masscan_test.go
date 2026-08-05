package adapter

import (
	"context"
	"testing"

	"securitypipeline/internal/runner"
	"securitypipeline/internal/target"
	"securitypipeline/internal/tool"
)

func TestParseMasscanXML(t *testing.T) {
	out := `<masscan>
 <host endtime="1760000000">
  <address addr="127.0.0.1" addrtype="ipv4"/>
  <ports>
   <port protocol="tcp" portid="22"><state state="open" reason="syn-ack" reason_ttl="64"/></port>
   <port protocol="tcp" portid="9090"><state state="open" reason="syn-ack" reason_ttl="64"/></port>
  </ports>
 </host>
 <host endtime="1760000000">
  <address addr="127.0.0.1" addrtype="ipv4"/>
  <ports>
   <port protocol="tcp" portid="22"><state state="open" reason="syn-ack" reason_ttl="64"/></port>
   <port protocol="tcp" portid="5432"><state state="open" reason="syn-ack" reason_ttl="64"/></port>
  </ports>
 </host>
</masscan>`
	services := parseMasscanXML([]byte(out))
	if len(services) != 3 {
		t.Fatalf("services = %d, want 3 (duplicates collapsed): %+v", len(services), services)
	}
	// Deterministic dedup: 22, 9090, 5432 all present exactly once.
	seen := map[int]bool{}
	for _, s := range services {
		if s.State != "open" {
			t.Fatalf("unexpected state %s", s.State)
		}
		if seen[s.Port] {
			t.Fatalf("duplicate port %d", s.Port)
		}
		seen[s.Port] = true
	}
	for _, want := range []int{22, 9090, 5432} {
		if !seen[want] {
			t.Fatalf("missing port %d", want)
		}
	}
}

func TestParseMasscanXMLJunk(t *testing.T) {
	if got := parseMasscanXML([]byte("not xml at all")); len(got) != 0 {
		t.Fatalf("expected no services, got %+v", got)
	}
}

func TestParseSubdomains(t *testing.T) {
	out := `www.example.com
   api.example.com
[INF] banner line with spaces
* [probe] noise line
mail.example.com
`
	names := parseSubdomains(out)
	if len(names) != 3 {
		t.Fatalf("names = %d, want 3: %+v", len(names), names)
	}
	if names[0] != "www.example.com" || names[1] != "api.example.com" || names[2] != "mail.example.com" {
		t.Fatalf("unexpected names: %+v", names)
	}
}

func TestParseSubdomainsDedup(t *testing.T) {
	out := "a.example.com\na.example.com\nb.example.com\n"
	names := parseSubdomains(out)
	if len(names) != 2 {
		t.Fatalf("names = %d, want 2 (dedup): %+v", len(names), names)
	}
}

// fakeSubdomRunner scripts amass's two-phase calls by inspecting argv.
type fakeSubdomRunner struct {
	dbNames string
}

func (f *fakeSubdomRunner) Run(ctx context.Context, opts runner.Options, argv ...string) runner.Result {
	return runner.Result{Command: argv, ExitCode: 0, Stdout: f.dbNames}
}

func TestAmassAdapterTwoPhase(t *testing.T) {
	trg, err := target.Parse("example.com")
	if err != nil {
		t.Fatal(err)
	}
	fr := &fakeSubdomRunner{dbNames: "www.example.com\napi.example.com\n"}
	a := &AmassAdapter{}
	res, sfx, err := a.Run(context.Background(), fr, tool.Request{Target: trg})
	if err != nil {
		t.Fatal(err)
	}
	if len(sfx.Subdomains) != 2 {
		t.Fatalf("names = %+v", sfx.Subdomains)
	}
	// Evidence returned is the database read-back command.
	if res.Command[1] != "db" {
		t.Fatalf("expected db read-back as evidence, got %v", res.Command)
	}
}

func TestAmassAdapterMissing(t *testing.T) {
	trg, err := target.Parse("example.com")
	if err != nil {
		t.Fatal(err)
	}
	fr := &fakeSubdomRunner{}
	fr.dbNames = ""
	a := &AmassAdapter{}
	_, _, err = a.Run(context.Background(), fr, tool.Request{Target: trg})
	if err != nil {
		t.Fatal(err)
	}
}

func TestSubfinderAdapter(t *testing.T) {
	trg, err := target.Parse("example.com")
	if err != nil {
		t.Fatal(err)
	}
	fr := &fakeSubdomRunner{dbNames: "www.example.com\n"}
	a := &SubfinderAdapter{}
	res, sfx, err := a.Run(context.Background(), fr, tool.Request{Target: trg})
	if err != nil {
		t.Fatal(err)
	}
	if len(sfx.Subdomains) != 1 || sfx.Subdomains[0] != "www.example.com" {
		t.Fatalf("names = %+v", sfx.Subdomains)
	}
	if len(res.Command) < 4 || res.Command[3] != "-silent" {
		t.Fatalf("subfinder should run silent, got %v", res.Command)
	}
}
