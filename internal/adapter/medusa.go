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

// MedusaAdapter performs online credential attacks with medusa. It is an
// intrusive tool and must only run against targets the operator owns or is
// explicitly authorized to test.
type MedusaAdapter struct{}

// medusaArgs builds the attack command. -U/-P select wordlists, -M the
// module, -n the target port, -t bounds parallel tasks, and -f stops on the
// first confirmed credential.
func medusaArgs(users, passes string, svc service.Service, host string) []string {
	args := []string{"-h", host}
	if svc.Port != 0 {
		args = append(args, "-n", fmt.Sprintf("%d", svc.Port))
	}
	args = append(args, "-U", users, "-P", passes, "-M", medusaModule(svc), "-t", "4", "-f")
	if service.ClassifyHTTP(svc) {
		args = append(args, "-m", "DIR:/")
	}
	return args
}

// Run attacks the service and returns any confirmed credentials as critical
// findings.
func (a *MedusaAdapter) Run(ctx context.Context, r runner.Command, req tool.Request) (runner.Result, tool.SideEffects, error) {
	args := append([]string{"medusa"}, medusaArgs(req.Wordlists.Users, req.Wordlists.Passwords, *req.Service, req.Host)...)
	res := r.Run(ctx, runner.Options{Timeout: 20 * time.Minute}, args...)
	sfx := tool.SideEffects{Findings: parseMedusa(res.Stdout, req.Host, req.Service.Port)}
	if res.NotFound {
		return res, sfx, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, sfx, ErrToolTimedOut
	}
	return res, sfx, nil
}

// MedusaDefinition describes the medusa tool.
func MedusaDefinition() tool.Definition {
	return tool.Definition{
		Name:        "medusa",
		Description: "parallel credential attack",
		Spec: &registry.Tool{Name: "medusa", Binary: "medusa", Category: "intrusive",
			Purpose: "parallel credential attack", Profiles: []string{registry.ProfileDeep},
			Risk: "high", Intrusive: true, Timeout: 20 * time.Minute, VersionArgs: []string{"-V"}},
		Stage: tool.StageIntrusive, Order: 3, Fanout: tool.FanoutPerService,
		NeedsService: true, Intrusive: true, NeedsWordlists: true,
		Services: []string{"ssh", "http", "postgres"}, Run: &MedusaAdapter{},
	}
}

// medusaModule maps a service to the medusa module name.
func medusaModule(svc service.Service) string {
	switch {
	case service.ClassifySSH(svc):
		return "ssh"
	case service.ClassifyPostgres(svc):
		return "postgres"
	default:
		return "http"
	}
}

// parseMedusa extracts confirmed logins from lines like:
//
//	ACCOUNT FOUND: [ssh] Host: 127.0.0.1 User: root Password: toor [SUCCESS]
func parseMedusa(out, host string, port int) []finding.Finding {
	findings := []finding.Finding{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		user, pass, ok := medusaCreds(line)
		if !ok {
			continue
		}
		f := finding.Finding{
			Title:       "Valid credentials discovered: " + user,
			Severity:    finding.SeverityCritical,
			Target:      host,
			Port:        port,
			Protocol:    "tcp",
			Tool:        "medusa",
			Type:        "credential",
			Description: "medusa confirmed working credentials for the service.",
			Evidence:    fmt.Sprintf("login: %s password: %s", user, pass),
			Confidence:  "high",
			Timestamp:   time.Now().UTC().Format(time.RFC3339),
		}
		f.ID = finding.MakeID("medusa", f.Key())
		findings = append(findings, f)
	}
	return findings
}

// medusaCreds extracts user and password from a medusa success line.
func medusaCreds(line string) (user, pass string, ok bool) {
	if !strings.Contains(line, "ACCOUNT FOUND") && !strings.Contains(line, "SUCCESS") {
		return "", "", false
	}
	ui := strings.Index(line, "User:")
	pi := strings.Index(line, "Password:")
	if ui < 0 || pi < 0 {
		return "", "", false
	}
	user = strings.TrimSpace(line[ui+len("User:") : pi])
	pass = strings.TrimSpace(line[pi+len("Password:"):])
	fields := strings.Fields(pass)
	if len(fields) > 0 {
		pass = fields[0]
	}
	if user == "" || pass == "" {
		return "", "", false
	}
	return user, pass, true
}
