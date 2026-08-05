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
	"securitypipeline/internal/tool"
)

// MsfAdapter drives a scripted Metasploit Framework console session to run
// the auxiliary/scanner/ssh/ssh_login module. msfconsole is intrusive and
// must only run against targets the operator owns or is explicitly authorized
// to test. The first run initializes the local msf database.
type MsfAdapter struct{}

// msfArgs builds a scripted session: load the ssh_login scanner, point it at
// the target with the wordlists, stop on the first success, then exit. The
// whole script is a single argument to -x, so no shell is involved.
func msfArgs(host string, port int, users, passes string) []string {
	script := "use auxiliary/scanner/ssh/ssh_login; " +
		"set RHOSTS " + host + "; " +
		"set RPORT " + fmt.Sprintf("%d", port) + "; " +
		"set USER_FILE " + users + "; " +
		"set PASS_FILE " + passes + "; " +
		"set STOP_ON_SUCCESS true; " +
		"run; exit -y"
	return []string{"-q", "-x", script}
}

// Run attacks the SSH service and returns any confirmed logins as critical
// findings.
func (a *MsfAdapter) Run(ctx context.Context, r runner.Command, req tool.Request) (runner.Result, tool.SideEffects, error) {
	args := append([]string{"msfconsole"}, msfArgs(req.Host, req.Service.Port, req.Wordlists.Users, req.Wordlists.Passwords)...)
	res := r.Run(ctx, runner.Options{Timeout: 30 * time.Minute}, args...)
	sfx := tool.SideEffects{Findings: parseMsfLogin(res.Stdout, req.Host, req.Service.Port)}
	if res.NotFound {
		return res, sfx, ErrToolUnavailable
	}
	if res.TimedOut {
		return res, sfx, ErrToolTimedOut
	}
	return res, sfx, nil
}

// MsfDefinition describes the msfconsole tool.
func MsfDefinition() tool.Definition {
	return tool.Definition{
		Name:        "msfconsole",
		Description: "Metasploit Framework credentialed login scan",
		Spec: &registry.Tool{Name: "msfconsole", Binary: "msfconsole", Category: "intrusive",
			Purpose: "Metasploit Framework credentialed login scan", Profiles: []string{registry.ProfileDeep},
			Risk: "high", Intrusive: true, Timeout: 30 * time.Minute, VersionArgs: []string{"--version"}},
		Stage: tool.StageIntrusive, Order: 4, Fanout: tool.FanoutPerService,
		NeedsService: true, Intrusive: true, NeedsWordlists: true,
		Services: []string{"ssh"}, Run: &MsfAdapter{},
	}
}

// parseMsfLogin extracts confirmed logins from lines like:
//
//	[+] 127.0.0.1:22 - Login Successful: root:toor
func parseMsfLogin(out, host string, port int) []finding.Finding {
	findings := []finding.Finding{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.Contains(line, "Login Successful") {
			continue
		}
		i := strings.Index(line, "Login Successful:")
		if i < 0 {
			continue
		}
		creds := strings.TrimSpace(line[i+len("Login Successful:"):])
		user, pass, ok := splitCreds(creds)
		if !ok {
			continue
		}
		f := finding.Finding{
			Title:       "Valid credentials discovered: " + user,
			Severity:    finding.SeverityCritical,
			Target:      host,
			Port:        port,
			Protocol:    "tcp",
			Tool:        "msfconsole",
			Type:        "credential",
			Description: "Metasploit ssh_login confirmed working credentials for the service.",
			Evidence:    fmt.Sprintf("login: %s password: %s", user, pass),
			Confidence:  "high",
			Timestamp:   time.Now().UTC().Format(time.RFC3339),
		}
		f.ID = finding.MakeID("msfconsole", f.Key())
		findings = append(findings, f)
	}
	return findings
}

// splitCreds splits a "user:pass" pair. The password may itself contain a
// colon, so only the first colon separates the user.
func splitCreds(s string) (user, pass string, ok bool) {
	i := strings.IndexByte(s, ':')
	if i <= 0 {
		return "", "", false
	}
	user = strings.TrimSpace(s[:i])
	pass = strings.TrimSpace(s[i+1:])
	if user == "" || pass == "" {
		return "", "", false
	}
	return user, pass, true
}
