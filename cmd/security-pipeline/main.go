// security-pipeline is the CLI for the local security assessment framework.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"securitypipeline/internal/adapter"
	"securitypipeline/internal/executor"
	"securitypipeline/internal/live"
	"securitypipeline/internal/logx"
	"securitypipeline/internal/plan"
	"securitypipeline/internal/registry"
	"securitypipeline/internal/report"
	"securitypipeline/internal/session"
	"securitypipeline/internal/target"
)

type options struct {
	output          string
	profile         string
	timeout         time.Duration
	verbose         bool
	json            bool
	html            bool
	noWeb           bool
	noVuln          bool
	active          bool
	enableIntrusive bool
	iAmAuthorized   bool
	wordlists       string
	dryRun          bool
	listTools       bool
	live            bool
}

func main() {
	os.Exit(run())
}

func run() int {
	opts, args := parseFlags(os.Args[1:])
	if opts.listTools {
		return listTools()
	}

	if err := intrusiveGate(opts.enableIntrusive, opts.iAmAuthorized); err != nil {
		logx.Error("cli", err.Error())
		return 1
	}

	if opts.enableIntrusive {
		logx.Warn("cli", "--enable-intrusive: exploitation/credential tools (whatweb, sqlmap, hydra, medusa, msfconsole) may be executed against the target")
		if opts.profile != registry.ProfileDeep {
			logx.Warn("cli", "--enable-intrusive requires --profile deep; intrusive tools will not run in this plan")
		}
	} else if opts.iAmAuthorized {
		logx.Info("cli", "--i-am-authorized has no effect without --enable-intrusive")
	}

	if len(args) < 1 {
		logx.Error("cli", "missing target argument")
		return 1
	}

	tgt, err := target.Parse(args[0])
	if err != nil {
		logx.Error("cli", fmt.Sprintf("invalid target: %v", err))
		return 1
	}

	if !validProfile(opts.profile) {
		logx.Error("cli", fmt.Sprintf("unknown profile %q (choose %v)", opts.profile, registry.DefaultProfiles))
		return 1
	}

	reg := adapter.NewRegistry(context.Background())
	if opts.dryRun {
		return dryRun(tgt, opts, reg)
	}

	ctx := context.Background()
	cancel := func() {}
	if opts.timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, opts.timeout)
	}
	defer cancel()

	e := executor.New(reg, logx.Default)
	if opts.live {
		header := fmt.Sprintf("— %s (%s)", tgt.Raw, opts.profile)
		sink := live.New(os.Stderr, header)
		defer sink.Finish()
		e.Live = sink
	}
	pOpts := plan.Options{
		Profile:    opts.profile,
		NoWeb:      opts.noWeb,
		NoVuln:     opts.noVuln,
		Active:     opts.active,
		Intrusive:  opts.enableIntrusive,
		Authorized: opts.iAmAuthorized,
		Wordlists:  parseWordlists(opts.wordlists),
	}
	run := e.Run(ctx, tgt, pOpts)
	if ctx.Err() != nil {
		logx.Warn("cli", "assessment stopped early: "+ctx.Err().Error())
	}

	sess, err := session.New(opts.output, tgt.Raw)
	if err != nil {
		logx.Error("cli", fmt.Sprintf("create output directory: %v", err))
		return 1
	}

	for i := range run.Results {
		rel, werr := sess.WriteRaw(run.Results[i])
		if werr != nil {
			logx.Warn("cli", fmt.Sprintf("write raw evidence for %s: %v", run.Results[i].Tool, werr))
			continue
		}
		run.Results[i].RawDir = rel
	}

	sum := report.Summarize(run, reg)
	artifacts := []struct {
		name string
		val  any
	}{
		{"manifest.json", report.BuildManifest(run, reg)},
		{"inventory.json", run.Inventory},
		{"findings.json", run.Findings},
		{"summary.json", sum},
	}
	for _, a := range artifacts {
		if werr := sess.WriteJSON(a.name, a.val); werr != nil {
			logx.Warn("cli", fmt.Sprintf("write %s: %v", a.name, werr))
		}
	}
	if werr := sess.WriteNormalized("services.json", run.Inventory); werr != nil {
		logx.Warn("cli", "write normalized/services.json: "+werr.Error())
	}
	if werr := sess.WriteNormalized("findings.json", run.Findings); werr != nil {
		logx.Warn("cli", "write normalized/findings.json: "+werr.Error())
	}
	if werr := sess.WriteReport("report.md", report.Markdown(sum)); werr != nil {
		logx.Warn("cli", "write reports/report.md: "+werr.Error())
	}
	if opts.json {
		if werr := sess.WriteReport("report.json", report.JSON(sum)); werr != nil {
			logx.Warn("cli", "write reports/report.json: "+werr.Error())
		}
	}
	if opts.html {
		if werr := sess.WriteReport("report.html", report.HTML(sum)); werr != nil {
			logx.Warn("cli", "write reports/report.html: "+werr.Error())
		}
	}

	logx.Info("cli", fmt.Sprintf("assessment complete in %s", run.Duration.Round(time.Millisecond)))
	logx.Info("cli", "output: "+sess.Dir)

	printConsoleSummary(sum)
	fmt.Printf("Reports: %s\n", sess.Path("report.md"))
	return 0
}

func parseFlags(args []string) (options, []string) {
	var o options
	fs := flag.NewFlagSet("security-pipeline", flag.ExitOnError)
	fs.StringVar(&o.output, "output", "", "output directory for the assessment")
	fs.StringVar(&o.profile, "profile", registry.ProfileStandard, "assessment profile: quick, standard, deep")
	fs.DurationVar(&o.timeout, "timeout", 0, "global timeout, e.g. 30m")
	fs.BoolVar(&o.verbose, "verbose", false, "enable debug logging")
	fs.BoolVar(&o.json, "json", false, "emit a JSON report")
	fs.BoolVar(&o.html, "html", false, "emit an HTML report")
	fs.BoolVar(&o.noWeb, "no-web", false, "skip web discovery stages")
	fs.BoolVar(&o.noVuln, "no-vuln", false, "skip vulnerability assessment")
	fs.BoolVar(&o.active, "active", false, "enable active but controlled tools (content discovery, parameter enumeration)")
	fs.BoolVar(&o.enableIntrusive, "enable-intrusive", false, "enable exploitation/credential tools (deep profile only; must be paired with --i-am-authorized)")
	fs.BoolVar(&o.iAmAuthorized, "i-am-authorized", false, "assert explicit authorization to test the target (required with --enable-intrusive)")
	fs.StringVar(&o.wordlists, "wordlists", "", "credential wordlists as users.txt,passwords.txt (default: small auto-discovered lists)")
	fs.BoolVar(&o.dryRun, "dry-run", false, "print the execution plan without running anything")
	fs.BoolVar(&o.listTools, "list-tools", false, "list registered tools and their availability")
	fs.BoolVar(&o.live, "live", false, "stream tool output and show a live status dashboard")
	if err := fs.Parse(reorderArgs(args)); err != nil {
		os.Exit(1)
	}
	if o.verbose {
		logx.SetLevel(logx.LevelDebug)
	}
	return o, fs.Args()
}

// intrusiveGate validates the authorization flags. --enable-intrusive must be
// paired with --i-am-authorized; passing only one is a configuration error.
func intrusiveGate(enable, authorized bool) error {
	if enable && !authorized {
		return fmt.Errorf("--enable-intrusive requires --i-am-authorized (assert explicit authorization to test the target); refusing to run intrusive tools")
	}
	return nil
}

// valueFlags are the flags that consume the following argument as their value.
var valueFlags = map[string]bool{"output": true, "profile": true, "timeout": true, "wordlists": true}

// reorderArgs moves flag tokens ahead of positional tokens so that flags may
// appear after the target on the command line. It knows which flags consume a
// following value so positional-looking values are not misclassified.
func reorderArgs(args []string) []string {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			name := flagName(a)
			if valueFlags[name] && !strings.Contains(a, "=") && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		positional = append(positional, a)
	}
	return append(flags, positional...)
}

func flagName(a string) string {
	s := strings.TrimLeft(a, "-")
	if i := strings.IndexByte(s, '='); i >= 0 {
		return s[:i]
	}
	return s
}

func validProfile(p string) bool {
	for _, x := range registry.DefaultProfiles {
		if x == p {
			return true
		}
	}
	return false
}

// parseWordlists splits the comma-separated --wordlists value into a
// username list and a password list.
func parseWordlists(v string) plan.Wordlists {
	parts := strings.Split(v, ",")
	var wl plan.Wordlists
	switch len(parts) {
	case 1:
		wl.Passwords = strings.TrimSpace(parts[0])
	case 2:
		wl.Users = strings.TrimSpace(parts[0])
		wl.Passwords = strings.TrimSpace(parts[1])
	}
	return wl
}

func listTools() int {
	r := adapter.NewRegistry(context.Background())
	fmt.Printf("%-14s %-10s %-12s %-6s %s\n", "TOOL", "STATE", "CATEGORY", "RISK", "VERSION")
	fmt.Println("------------------------------------------------------------")
	for _, t := range r.Tools() {
		state := string(t.Status())
		if t.Active {
			state += " (active)"
		}
		if t.Intrusive {
			state += " (intrusive)"
		}
		note := t.Note()
		fmt.Printf("%-14s %-*s %-12s %-6s %s%s\n", t.Name, 10, state, t.Category, t.Risk, t.Version(), noteSuffix(note))
	}
	return 0
}

func noteSuffix(n string) string {
	if n == "" {
		return ""
	}
	return " [" + n + "]"
}

func dryRun(t *target.Target, o options, reg *registry.Registry) int {
	fmt.Printf("Target:  %s\n", t.Raw)
	fmt.Printf("Profile: %s\n", o.profile)
	if o.enableIntrusive {
		fmt.Printf("Intrusive: enabled (exploitation/credential tools)\n")
	}
	fmt.Println()
	fmt.Println("Execution plan:")
	fmt.Println()
	pl := plan.Build(reg, adapter.Definitions(), plan.Options{Profile: o.profile, NoWeb: o.noWeb, NoVuln: o.noVuln, Active: o.active, Intrusive: o.enableIntrusive, Authorized: o.iAmAuthorized, Wordlists: parseWordlists(o.wordlists)}, t)
	if len(pl.Steps) == 0 {
		fmt.Println("(no tools planned for this target/profile combination)")
	}
	for i, s := range pl.Steps {
		state := "unknown"
		if tool := reg.Get(s.Tool); tool != nil {
			switch tool.Status() {
			case registry.Available:
				state = "available"
			case registry.Missing:
				state = "missing"
			case registry.Disabled:
				state = "disabled"
			}
		}
		if s.Intrusive {
			state += " (intrusive)"
		}
		if s.AlwaysRun {
			state += " (runs regardless of availability)"
		}
		fmt.Printf("[%d] %s (%s)\n", i+1, s.Tool, state)
		fmt.Printf("    └── %s\n", s.Description)
		if len(s.DependsOn) > 0 {
			fmt.Printf("    └── depends on: %s\n", strings.Join(s.DependsOn, ", "))
		}
	}
	fmt.Println()
	fmt.Println("No commands executed.")
	return 0
}

func printConsoleSummary(s *report.Summary) {
	fmt.Printf("\n=== Assessment summary ===\n")
	fmt.Printf("Target:    %s\n", s.Target)
	fmt.Printf("Profile:   %s\n", s.Profile)
	if s.Intrusive {
		fmt.Printf("Intrusive: enabled\n")
	}
	fmt.Printf("Duration:  %s\n", s.Duration)
	fmt.Printf("Ports:     %d open | %d HTTP | %d web targets | %d subdomains\n",
		s.Counts.OpenPorts, s.Counts.HTTP, s.Counts.WebTargets, s.Counts.Subdomains)
	fmt.Printf("Findings:  %d (critical=%d high=%d medium=%d low=%d info=%d)\n",
		s.Counts.Findings, s.Counts.Critical, s.Counts.High, s.Counts.Medium, s.Counts.Low, s.Counts.Info)
	fmt.Printf("Tools:     %d ran | %d failed | %d timed out | %d unavailable | %d skipped\n",
		s.Counts.ToolsRun, s.Counts.ToolsFailed, s.Counts.ToolsTimedOut, s.Counts.ToolsUnavailable, s.Counts.ToolsSkipped)
}
