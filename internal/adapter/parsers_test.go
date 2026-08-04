package adapter

import (
	"context"
	"testing"

	"securitypipeline/internal/runner"
)

func TestParseHttpxJSON(t *testing.T) {
	out := `{"url":"http://127.0.0.1:9090/","scheme":"http","host":"127.0.0.1","port":"9090","status_code":200,"title":"Home","tech":["Go"]}
not-json-line
{"url":"https://example.com/","scheme":"https","host":"example.com","port":"443","status_code":200}`
	targets := parseHttpxJSON(out)
	if len(targets) != 2 {
		t.Fatalf("targets = %d, want 2", len(targets))
	}
	if targets[0].Host != "127.0.0.1" || targets[0].Port != 9090 || targets[0].Status != 200 {
		t.Fatalf("bad target: %+v", targets[0])
	}
	if targets[0].Title != "Home" || len(targets[0].Tech) != 1 {
		t.Fatalf("bad metadata: %+v", targets[0])
	}
}

func TestParseGobuster(t *testing.T) {
	out := `Starting gobuster in directory enumeration mode
===============================================================
/admin (Status: 301) [Size: 200]
/robots.txt (Status: 200) [Size: 50]
Progress: 1234 / 4614 (26.74%)
/api (Status: 403)`
	paths := parseGobuster(out)
	if len(paths) != 3 {
		t.Fatalf("paths = %d, want 3: %+v", len(paths), paths)
	}
	if paths[0].Path != "/admin" || paths[0].Status != 301 || paths[0].Size != 200 {
		t.Fatalf("bad first path: %+v", paths[0])
	}
	if paths[2].Path != "/api" || paths[2].Status != 403 {
		t.Fatalf("bad third path: %+v", paths[2])
	}
}

func TestParseKatana(t *testing.T) {
	out := `
[INF] Started standard crawl
http://example.com/
http://example.com/login
https://cdn.example.com/x.js
not a url
`
	urls := parseKatana(out)
	if len(urls) != 3 {
		t.Fatalf("urls = %d, want 3: %v", len(urls), urls)
	}
	if urls[0] != "http://example.com/" {
		t.Fatalf("bad first url: %q", urls[0])
	}
}

func TestParsePortInt(t *testing.T) {
	if parsePortInt("9090") != 9090 {
		t.Fatal("parse 9090 failed")
	}
	if parsePortInt("abc") != 0 {
		t.Fatal("expected 0 for junk")
	}
	if parsePortInt("70000") != 0 {
		t.Fatal("expected 0 for out-of-range")
	}
}

func TestParseStatusLine(t *testing.T) {
	out := `HTTP/1.1 302 Found
Content-Type: text/html
HTTP/1.1 200 OK
Content-Type: text/html`
	if parseStatusLine(out) != 302 {
		t.Fatalf("expected 302, got %d", parseStatusLine(out))
	}
	if parseStatusLine("no http here") != 0 {
		t.Fatal("expected 0 for no status line")
	}
}

func TestProbeOneNonZeroExit(t *testing.T) {
	// The Python HTTPX client exits 1 for non-2xx responses but still emits a
	// parseable status line; probeOne must not discard those probes.
	fr := &staticRunner{exit: 1, stdout: `HTTP/1.1 404 NOT FOUND
Server: Werkzeug/3.1.8 Python/3.11.15

<!doctype html><title>404 Not Found</title>`}
	code, title := probeOne(context.Background(), fr, "http://127.0.0.1:5000/")
	if code != 404 {
		t.Fatalf("code = %d, want 404", code)
	}
	if title != "404 Not Found" {
		t.Fatalf("title = %q, want %q", title, "404 Not Found")
	}
}

func TestProbeOneNoStatusLine(t *testing.T) {
	fr := &staticRunner{exit: 0, stdout: "connection refused"}
	if code, _ := probeOne(context.Background(), fr, "http://127.0.0.1:1/"); code != 0 {
		t.Fatalf("code = %d, want 0", code)
	}
}

// staticRunner returns a fixed result so probeOne can be tested hermetically.
type staticRunner struct {
	exit   int
	stdout string
}

func (s *staticRunner) Run(ctx context.Context, opts runner.Options, argv ...string) runner.Result {
	return runner.Result{Command: argv, ExitCode: s.exit, Stdout: s.stdout}
}

func TestSplitEndpoint(t *testing.T) {
	scheme, host, port := splitEndpoint("127.0.0.1:9090")
	if scheme != "http" || host != "127.0.0.1" || port != 9090 {
		t.Fatalf("got %q %q %d", scheme, host, port)
	}
	scheme, host, port = splitEndpoint("https://example.com")
	if scheme != "https" || host != "example.com" || port != 0 {
		t.Fatalf("got %q %q %d", scheme, host, port)
	}
}

func TestFullURL(t *testing.T) {
	if fullURL("example.com:8080") != "http://example.com:8080" {
		t.Fatalf("fullURL got %q", fullURL("example.com:8080"))
	}
	if fullURL("https://x.com") != "https://x.com" {
		t.Fatalf("fullURL got %q", fullURL("https://x.com"))
	}
}

func TestParseNucleiJSON(t *testing.T) {
	out := `{"template-id":"CVE-2021-44228","info":{"name":"Log4j RCE","severity":"critical","description":"desc","remediation":"patch","classification":{"cve-id":["CVE-2021-44228"]}},"type":"http","host":"http://1.2.3.4:8080","matched-at":"http://1.2.3.4:8080/","port":"8080","matcher-status":true}
not-json
{"template-id":"misconfig-1","info":{"name":"Misconfig","severity":"info"},"type":"misconfig","host":"http://1.2.3.4","matched-at":"http://1.2.3.4/"}`
	fs := parseNucleiJSON(out)
	if len(fs) != 2 {
		t.Fatalf("findings = %d, want 2", len(fs))
	}
	if fs[0].Severity != "critical" || fs[0].TemplateID != "CVE-2021-44228" || fs[0].Type != "cve" {
		t.Fatalf("bad first finding: %+v", fs[0])
	}
	if fs[0].Port != 8080 || fs[0].Confidence != "high" {
		t.Fatalf("bad metadata: %+v", fs[0])
	}
	if fs[1].Severity != "info" {
		t.Fatalf("bad second finding: %+v", fs[1])
	}
}

func TestParseNiktoJSON(t *testing.T) {
	out := `{"host":"127.0.0.1","port":80,"vulnerabilities":[{"id":"0","method":"GET","url":"/admin/","msg":"Directory indexing found."}]}`
	fs := parseNiktoJSON(out, "127.0.0.1")
	if len(fs) != 1 {
		t.Fatalf("findings = %d, want 1", len(fs))
	}
	if fs[0].Title != "Directory indexing found." || fs[0].Severity != "info" {
		t.Fatalf("bad finding: %+v", fs[0])
	}
}

func TestParseNiktoText(t *testing.T) {
	out := `- Nikto v2.5.0
+ Server: nginx
+ /admin/: Directory indexing found.
+ /cgi-bin/: CGI directory found`
	fs := parseNiktoText(out, "1.2.3.4")
	if len(fs) != 2 {
		t.Fatalf("findings = %d, want 2", len(fs))
	}
	if fs[0].Target != "1.2.3.4" {
		t.Fatalf("bad target: %+v", fs[0])
	}
}
