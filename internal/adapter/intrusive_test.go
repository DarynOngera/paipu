package adapter

import (
	"testing"

	"securitypipeline/internal/service"
)

func TestParseHydra(t *testing.T) {
	out := `Hydra v9.5 (c) 2023 by van Hauser/THC
[DATA] attacking ssh://127.0.0.1:22/
[DATA] max 4 tasks per 1 server, overall 4 tasks, 4 login tries, ~1 try per task
[22][ssh] host: 127.0.0.1   login: root   password: toor
[22][ssh] host: 127.0.0.1   login: admin   password: secret123
1 of 1 target successfully completed, 2 valid passwords found
`
	fs := parseHydra(out, "127.0.0.1", 22)
	if len(fs) != 2 {
		t.Fatalf("findings = %d, want 2: %+v", len(fs), fs)
	}
	if fs[0].Severity != "critical" || fs[0].Type != "credential" || fs[0].Port != 22 {
		t.Fatalf("bad finding: %+v", fs[0])
	}
	if fs[0].Title != "Valid credentials discovered: root" || fs[0].Evidence != "login: root password: toor" {
		t.Fatalf("bad creds: %+v", fs[0])
	}
}

func TestParseMedusa(t *testing.T) {
	out := `Medusa v2.2 [http://www.foofus.net] (C) JoMo-Kun / Foofus Networks
[ssh] Host: 127.0.0.1 (22): SUCCESS
ACCOUNT FOUND: [ssh] Host: 127.0.0.1 User: root Password: toor [SUCCESS]
ACCOUNT FOUND: [ssh] Host: 127.0.0.1 User: admin Password: secret123 [SUCCESS]
`
	fs := parseMedusa(out, "127.0.0.1", 22)
	if len(fs) != 2 {
		t.Fatalf("findings = %d, want 2: %+v", len(fs), fs)
	}
	if fs[0].Evidence != "login: root password: toor" {
		t.Fatalf("bad evidence: %+v", fs[0])
	}
}

func TestParseMsfLogin(t *testing.T) {
	out := `[*] 127.0.0.1:22 - Starting ssh_login
[!] No active DB -- Credential data will not be saved!
[+] 127.0.0.1:22 - Login Successful: root:toor
[+] 127.0.0.1:22 - Login Successful: admin:secret:withcolon
[*] Scanned 1 of 1 hosts (100% complete)
`
	fs := parseMsfLogin(out, "127.0.0.1", 22)
	if len(fs) != 2 {
		t.Fatalf("findings = %d, want 2: %+v", len(fs), fs)
	}
	if fs[0].Evidence != "login: root password: toor" {
		t.Fatalf("bad evidence: %+v", fs[0])
	}
	if fs[1].Evidence != "login: admin password: secret:withcolon" {
		t.Fatalf("password with colon not preserved: %+v", fs[1])
	}
}

func TestParseSqlmap(t *testing.T) {
	out := `        ___
       __H__
 ___ ___[(]_____ ___ ___  {1.10.4#stable}
[INFO] GET parameter 'id' appears to be injectable
sqlmap identified the following injection point(s) with a total of 42 HTTP(s) requests:
---
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
---
[INFO] the back-end DBMS is MySQL
web server operating system: Linux
web application technology: PHP 7.4.3
[INFO] running OS command: id
uid=0(root) gid=0(root) groups=0(root)
`
	fs := parseSqlmap(out, "http://127.0.0.1:9090/item?id=1")
	if len(fs) != 2 {
		t.Fatalf("findings = %d, want 2 (sqli + os command): %+v", len(fs), fs)
	}
	if fs[0].Type != "sqli" || fs[0].Severity != "high" || fs[0].Title != "SQL injection in parameter id" {
		t.Fatalf("bad sqli finding: %+v", fs[0])
	}
	if fs[1].Type != "os-command-execution" || fs[1].Severity != "critical" {
		t.Fatalf("bad os finding: %+v", fs[1])
	}
	if fs[1].Evidence != "id output: uid=0(root) gid=0(root) groups=0(root)" {
		t.Fatalf("bad os evidence: %+v", fs[1])
	}
}

func TestParseSqlmapNotVulnerable(t *testing.T) {
	out := `[INFO] GET parameter 'q' is not injectable
[INFO] you can try to use option '--level' and '--risk' to increase detection
`
	fs := parseSqlmap(out, "http://127.0.0.1:9090/search?q=x")
	if len(fs) != 0 {
		t.Fatalf("findings = %d, want 0: %+v", len(fs), fs)
	}
}

func TestParseWhatweb(t *testing.T) {
	out := `http://127.0.0.1:9090 [200 OK] Country[RESERVED][ZZ], Apache[2.4.41], PHP[7.4.3], HTTPServer[Apache/2.4.41 (Ubuntu)], IP[127.0.0.1]
https://example.com [301 Moved Permanently] Nginx[1.18.0], RedirectLocation[https://www.example.com/]
`
	tech := parseWhatweb(out)
	targets := tech["http://127.0.0.1:9090"]
	if len(targets) != 3 {
		t.Fatalf("tech = %v, want 3 (Apache, PHP, HTTPServer)", targets)
	}
	found := map[string]bool{}
	for _, x := range targets {
		found[x] = true
	}
	if !found["Apache"] || !found["PHP"] || !found["HTTPServer"] {
		t.Fatalf("missing plugins: %v", targets)
	}
	if nginx := tech["https://example.com"]; len(nginx) != 1 || nginx[0] != "Nginx" {
		t.Fatalf("example.com tech = %v, want [Nginx]", nginx)
	}
}

func TestParseWhatwebANSI(t *testing.T) {
	out := "\x1b[1m\x1b[34mhttp://127.0.0.1:9090\x1b[0m [200 OK] \x1b[1mCountry\x1b[0m[\x1b[0m\x1b[22mRESERVED\x1b[0m][\x1b[1m\x1b[31mZZ\x1b[0m], \x1b[1mHTML5\x1b[0m, \x1b[1mHTTPServer\x1b[0m[\x1b[36mBaseHTTP/0.6 Python/3.14.6\x1b[0m], \x1b[1mIP\x1b[0m[\x1b[22m172.17.0.2\x1b[0m], \x1b[1mPython\x1b[0m[\x1b[32m3.14.6\x1b[0m], \x1b[1mTitle\x1b[0m[\x1b[33mthrowaway test page\x1b[0m]\n"
	tech := parseWhatweb(out)
	targets := tech["http://127.0.0.1:9090"]
	want := map[string]bool{"HTML5": true, "HTTPServer": true, "Python": true, "Title": true}
	if len(targets) != len(want) {
		t.Fatalf("tech = %v, want %v", targets, want)
	}
	for _, x := range targets {
		if !want[x] {
			t.Fatalf("unexpected plugin %q in %v", x, targets)
		}
	}
}

func TestServiceTarget(t *testing.T) {
	ssh := service.Service{Port: 2222, Protocol: "tcp", Name: "ssh"}
	if got := serviceTarget(ssh, "127.0.0.1"); got != "ssh://127.0.0.1:2222" {
		t.Fatalf("ssh target = %q", got)
	}
	pg := service.Service{Port: 5432, Protocol: "tcp", Name: "postgresql"}
	if got := serviceTarget(pg, "127.0.0.1"); got != "postgres://127.0.0.1:5432" {
		t.Fatalf("postgres target = %q", got)
	}
	http := service.Service{Port: 8080, Protocol: "tcp", Name: "http"}
	if got := serviceTarget(http, "127.0.0.1"); got != "http-get://127.0.0.1:8080/" {
		t.Fatalf("http target = %q", got)
	}
}

func TestMedusaModule(t *testing.T) {
	cases := []struct {
		svc  service.Service
		want string
	}{
		{service.Service{Port: 22, Protocol: "tcp", Name: "ssh"}, "ssh"},
		{service.Service{Port: 5432, Protocol: "tcp", Name: "postgresql"}, "postgres"},
		{service.Service{Port: 8080, Protocol: "tcp", Name: "http"}, "http"},
	}
	for _, c := range cases {
		if got := medusaModule(c.svc); got != c.want {
			t.Fatalf("medusaModule(%s) = %q, want %q", c.svc.Name, got, c.want)
		}
	}
}
