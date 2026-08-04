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
	"securitypipeline/internal/tool"
)

// HydraAdapter performs online credential attacks with hydra. It is an
// intrusive tool and must only run against targets the operator owns or is
// explicitly authorized to test.
type HydraAdapter struct{}

// hydraArgs builds the attack command. -I ignores the restore file, -f stops
// on the first confirmed credential, and -t bounds parallel tasks. The
// service is encoded as a hydra target like ssh://host:22.
func hydraArgs(users, passes string, svc service.Service, host string) []string {
	return []string{"-L", users, "-P", passes, "-t", "4", "-f", "-I", serviceTarget(svc, host)}
}

// Run attacks the service and returns any confirmed credentials as critical
// findings.
func (a *HydraAdapter) Run(ctx context.Context, r runner.Command, req tool.Request) (runner.Result, tool.SideEffects, error) {
	args := append([]string{"hydra"}, hydraArgs(req.Wordlists.Users, req.Wordlists.Passwords, *req.Service, req.Host)...)
	res := r.Run(ctx, runner.Options{Timeout: 20 * time.Minute}, args...)
	sfx := tool.SideEffects{Findings: parseHydra(res.Stdout, req.Host, req.Service.Port)}
	if res.NotFound {
		return res, sfx, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, sfx, ErrToolTimedOut
	}
	return res, sfx, nil
}

// HydraDefinition describes the hydra tool.
func HydraDefinition() tool.Definition {
	return tool.Definition{
		Name:        "hydra",
		Description: "online credential attack",
		Spec: &registry.Tool{Name: "hydra", Binary: "hydra", Category: "intrusive",
			Purpose: "online credential attack", Profiles: []string{registry.ProfileDeep},
			Risk: "high", Intrusive: true, Timeout: 20 * time.Minute, VersionArgs: []string{"-h"}},
		Stage: tool.StageIntrusive, Order: 2, Fanout: tool.FanoutPerService,
		NeedsService: true, Intrusive: true, NeedsWordlists: true,
		Services: []string{"ssh", "http", "postgres"}, Run: &HydraAdapter{},
	}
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
