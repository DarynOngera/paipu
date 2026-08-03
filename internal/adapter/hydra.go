package adapter

import (
	"bufio"
	"context"
	"fmt"
	"strings"
	"time"

	"securitypipeline/internal/finding"
	"securitypipeline/internal/registry"
	"securitypipeline/internal/runner"
	"securitypipeline/internal/service"
)

// HydraAdapter performs online credential attacks with hydra. It is an
// intrusive tool and must only run against targets the operator owns or is
// explicitly authorized to test.
type HydraAdapter struct{}

// Name returns the registry tool name.
func (a *HydraAdapter) Name() string { return "hydra" }

// Available reports whether the binary is present.
func (a *HydraAdapter) Available(reg *registry.Registry) bool {
	tt := reg.Get("hydra")
	return tt != nil && tt.Present()
}

// Args builds the attack command. -I ignores the restore file, -f stops on
// the first confirmed credential, and -t bounds parallel tasks. The service
// is encoded as a hydra target like ssh://host:22.
func (a *HydraAdapter) Args(users, passes string, svc service.Service, host string) []string {
	return []string{"-L", users, "-P", passes, "-t", "4", "-f", "-I", serviceTarget(svc, host)}
}

// Run attacks the service and returns any confirmed credentials as critical
// findings.
func (a *HydraAdapter) Run(ctx context.Context, r Runner, users, passes string, svc service.Service, host string) (runner.Result, []finding.Finding, error) {
	args := append([]string{"hydra"}, a.Args(users, passes, svc, host)...)
	res := r.Run(ctx, runner.Options{Timeout: 20 * time.Minute}, args...)
	findings := parseHydra(res.Stdout, host, svc.Port)
	if res.NotFound {
		return res, findings, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, findings, ErrToolTimedOut
	}
	return res, findings, nil
}

// parseHydra extracts confirmed logins from lines like:
//
//	[22][ssh] host: 127.0.0.1   login: root   password: toor
func parseHydra(out, host string, port int) []finding.Finding {
	findings := []finding.Finding{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		user, pass, ok := hydraCreds(line)
		if !ok {
			continue
		}
		f := finding.Finding{
			Title:       "Valid credentials discovered: " + user,
			Severity:    finding.SeverityCritical,
			Target:      host,
			Port:        port,
			Protocol:    "tcp",
			Tool:        "hydra",
			Type:        "credential",
			Description: "hydra confirmed working credentials for the service.",
			Evidence:    fmt.Sprintf("login: %s password: %s", user, pass),
			Confidence:  "high",
			Timestamp:   time.Now().UTC().Format(time.RFC3339),
		}
		f.ID = finding.MakeID("hydra", f.Key())
		findings = append(findings, f)
	}
	return findings
}

// hydraCreds extracts login and password from a hydra success line.
func hydraCreds(line string) (user, pass string, ok bool) {
	li := strings.Index(line, "login:")
	if li < 0 {
		return "", "", false
	}
	pi := strings.Index(line, "password:")
	if pi < 0 {
		return "", "", false
	}
	user = strings.TrimSpace(line[li+len("login:") : pi])
	pass = strings.TrimSpace(line[pi+len("password:"):])
	if user == "" || pass == "" {
		return "", "", false
	}
	return user, pass, true
}

// serviceTarget renders a service as a hydra target string. Supported
// services are ssh, postgres, and http (basic auth).
func serviceTarget(svc service.Service, host string) string {
	hostport := host
	if svc.Port != 0 {
		hostport = fmt.Sprintf("%s:%d", host, svc.Port)
	}
	switch {
	case service.ClassifySSH(svc):
		return "ssh://" + hostport
	case service.ClassifyPostgres(svc):
		return "postgres://" + hostport
	default:
		return fmt.Sprintf("http-get://%s/", hostport)
	}
}
