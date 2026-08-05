package adapter

import (
	"context"
	"testing"

	"securitypipeline/internal/runner"
	"securitypipeline/internal/tool"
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

func TestParseFeroxbuster(t *testing.T) {
	out := `{"type":"configuration","wordlist":"/tmp/w","target_url":"http://1.2.3.4:8080/"}
{"type":"response","url":"http://1.2.3.4:8080/admin","status":301,"content_length":200,"method":"GET"}
{"type":"response","url":"http://1.2.3.4:8080/robots.txt","status":200,"content_length":50}
{"type":"statistics","urls_found":2}`
	paths := parseFeroxbuster(out)
	if len(paths) != 2 {
		t.Fatalf("paths = %d, want 2: %+v", len(paths), paths)
	}
	if paths[0].Path != "http://1.2.3.4:8080/admin" || paths[0].Status != 301 || paths[0].Size != 200 {
		t.Fatalf("bad first path: %+v", paths[0])
	}
	if got := parseFeroxbuster(`[{"type":"response","url":"http://1.2.3.4:8080/x","status":200,"content_length":10}]`); len(got) != 1 {
		t.Fatalf("expected 1 from array input, got %+v", got)
	}
	if len(parseFeroxbuster("not json")) != 0 {
		t.Fatal("expected 0 for junk input")
	}
}

func TestParseFfuf(t *testing.T) {
	out := `{"input":{"FUZZ":"YWRtaW4="},"position":1,"status":301,"length":200,"url":"http://1.2.3.4:8080/admin/"}
{"input":{"FUZZ":"cm9ib3RzLnR4dA=="},"position":2,"status":200,"length":50,"url":"http://1.2.3.4:8080/robots.txt"}
{"input":{"FFUFHASH":"9a5d1f1a"},"commandline":"ffuf -w /tmp/w","time":"0.1s"}`
	paths := parseFfuf(out)
	if len(paths) != 2 {
		t.Fatalf("paths = %d, want 2: %+v", len(paths), paths)
	}
	if paths[0].Path != "admin" || paths[0].Status != 301 || paths[0].Size != 200 {
		t.Fatalf("bad first path: %+v", paths[0])
	}
	if paths[1].Path != "robots.txt" {
		t.Fatalf("bad second path: %+v", paths[1])
	}
	if len(parseFfuf("not json")) != 0 {
		t.Fatal("expected empty for junk input")
	}
	if len(parseFfuf("")) != 0 {
		t.Fatal("expected empty for empty input")
	}
}

func TestParseArjun(t *testing.T) {
	out := `banner
{"id":"1","username":"admin","password":"secret"}
tail`
	params := parseArjun(out)
	if len(params) != 3 {
		t.Fatalf("params = %d, want 3: %v", len(params), params)
	}
	if params[0] != "id" || params[1] != "password" || params[2] != "username" {
		t.Fatalf("params not sorted: %v", params)
	}
	if len(parseArjun("no json here")) != 0 {
		t.Fatal("expected empty params for junk")
	}
}

func TestParseParamspider(t *testing.T) {
	out := `[+] Extracting URLs from example.com
http://example.com/login?id=1
http://example.com/api?page=2&limit=5
http://example.com/noparam
https://example.com/search?q=x`
	urls := parseParamspider(out)
	if len(urls) != 3 {
		t.Fatalf("urls = %d, want 3: %v", len(urls), urls)
	}
	if urls[0] != "http://example.com/login?id=1" {
		t.Fatalf("bad first url: %q", urls[0])
	}
}

func TestParseTrivy(t *testing.T) {
	out := `{"SchemaVersion":2,"ArtifactName":"test","Results":[
{"Target":"requirements.txt","Class":"lang-pkgs","Type":"pip","Vulnerabilities":[
{"VulnerabilityID":"CVE-2023-1234","PkgName":"requests","InstalledVersion":"2.27.1","FixedVersion":"2.31.0","Severity":"HIGH","Title":"TLS bypass","Description":"desc"}
]},
{"Target":"go.mod","Class":"lang-pkgs","Type":"gomod","Vulnerabilities":[
{"VulnerabilityID":"CVE-2023-9999","PkgName":"golang.org/x/net","InstalledVersion":"0.10.0","FixedVersion":"","Severity":"CRITICAL","Title":"HTTP/2 race"}
]}
]}`
	fs := parseTrivy(out, "localhost")
	if len(fs) != 2 {
		t.Fatalf("findings = %d, want 2", len(fs))
	}
	if fs[0].Title != "CVE-2023-1234" || fs[0].Severity != "high" || fs[0].Type != "vulnerability" {
		t.Fatalf("bad first finding: %+v", fs[0])
	}
	if fs[0].Tool != "trivy" || fs[0].Target != "localhost" {
		t.Fatalf("bad metadata: %+v", fs[0])
	}
	if fs[1].Severity != "critical" {
		t.Fatalf("bad second finding: %+v", fs[1])
	}
}

func TestParseCheckov(t *testing.T) {
	out := `{"check_type":"terraform","results":{"passed_checks":[],"failed_checks":[
{"check_id":"CKV_AWS_17","check_name":"Ensure S3 bucket encrypted","severity":"HIGH","file_path":"/abs/main.tf","resource":"aws_s3_bucket.example"}
]}}`
	fs := parseCheckov(out, "localhost")
	if len(fs) != 1 {
		t.Fatalf("findings = %d, want 1", len(fs))
	}
	if fs[0].Title != "Ensure S3 bucket encrypted" || fs[0].Severity != "high" || fs[0].Type != "iac" {
		t.Fatalf("bad finding: %+v", fs[0])
	}
	if fs[0].Tool != "checkov" || fs[0].Confidence != "high" {
		t.Fatalf("bad metadata: %+v", fs[0])
	}
	if len(parseCheckov("no json", "localhost")) != 0 {
		t.Fatal("expected empty findings for junk")
	}
}

func TestParseTerrascan(t *testing.T) {
	out := `{"results":{"violations":[
{"rule_name":"s3-bucket-policy","rule_id":"AC_AWS_0447","rule_description":"Ensure S3 policy","severity":"MEDIUM","resource_name":"example","resource_type":"aws_s3_bucket","file":"main.tf"}
]}}`
	fs := parseTerrascan(out, "localhost")
	if len(fs) != 1 {
		t.Fatalf("findings = %d, want 1", len(fs))
	}
	if fs[0].Title != "s3-bucket-policy" || fs[0].Severity != "medium" || fs[0].Type != "iac" {
		t.Fatalf("bad finding: %+v", fs[0])
	}
	if fs[0].Tool != "terrascan" {
		t.Fatalf("bad metadata: %+v", fs[0])
	}
}

func TestTerrascanExitCodeNormalized(t *testing.T) {
	// terrascan always exits 5 on directory scans due to "type not found"
	// scan errors; a parseable results document means the scan ran.
	out := `{"results":{"violations":[
{"rule_name":"s3-bucket-policy","rule_id":"AC_AWS_0447","severity":"HIGH","resource_name":"example","resource_type":"aws_s3_bucket","file":"main.tf"}
]}}`
	fr := &staticRunner{exit: 5, stdout: out}
	res, sfx, err := (&TerrascanAdapter{}).Run(context.Background(), fr, tool.Request{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit code = %d, want 0", res.ExitCode)
	}
	if len(sfx.Findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(sfx.Findings))
	}
}

func TestTerrascanExitCodeKeptOnGarbage(t *testing.T) {
	fr := &staticRunner{exit: 5, stdout: "no output at all"}
	res, _, err := (&TerrascanAdapter{}).Run(context.Background(), fr, tool.Request{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.ExitCode != 5 {
		t.Fatalf("exit code = %d, want 5 preserved", res.ExitCode)
	}
}

func TestCheckovArgsSoftFail(t *testing.T) {
	args := checkovArgs()
	found := false
	for _, a := range args {
		if a == "--soft-fail" {
			found = true
		}
	}
	if !found {
		t.Fatalf("checkovArgs = %v, want --soft-fail", args)
	}
}
