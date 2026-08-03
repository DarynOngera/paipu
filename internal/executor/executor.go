// Package executor runs a plan deterministically, with bounded concurrency
// and dependency gating, and collects raw results, inventory and findings.
package executor

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"securitypipeline/internal/adapter"
	"securitypipeline/internal/finding"
	"securitypipeline/internal/logx"
	"securitypipeline/internal/plan"
	"securitypipeline/internal/registry"
	"securitypipeline/internal/runner"
	"securitypipeline/internal/service"
	"securitypipeline/internal/target"
)

// Status classifies a tool's execution outcome.
type Status string

const (
	StatusSuccess     Status = "success"
	StatusFailed      Status = "failed"
	StatusTimedOut    Status = "timedout"
	StatusUnavailable Status = "unavailable"
	StatusSkipped     Status = "skipped"
)

// ToolResult records everything about one tool execution for evidence.
type ToolResult struct {
	Tool      string        `json:"tool"`
	Stage     string        `json:"stage"`
	Status    Status        `json:"status"`
	Command   []string      `json:"command"`
	ExitCode  int           `json:"exit_code"`
	TimedOut  bool          `json:"timed_out"`
	Duration  time.Duration `json:"duration"`
	Version   string        `json:"version"`
	Stdout    string        `json:"-"`
	Stderr    string        `json:"-"`
	Err       string        `json:"error,omitempty"`
	StartedAt time.Time     `json:"started_at"`
	RawDir    string        `json:"raw_dir,omitempty"`
}

// CommandRunner executes argv arrays. runner.Run is the production
// implementation; tests may substitute a fake.
type CommandRunner interface {
	Run(ctx context.Context, opts runner.Options, argv ...string) runner.Result
}

// Executor orchestrates an assessment.
type Executor struct {
	Reg           *registry.Registry
	Log           *logx.Logger
	Cmd           CommandRunner
	MaxConcurrent int
}

// New returns an executor with sane defaults.
func New(reg *registry.Registry, log *logx.Logger) *Executor {
	if reg == nil {
		reg = registry.New()
	}
	if log == nil {
		log = logx.Default
	}
	return &Executor{Reg: reg, Log: log, Cmd: &realRunner{}, MaxConcurrent: 4}
}

type realRunner struct{}

func (r *realRunner) Run(ctx context.Context, opts runner.Options, argv ...string) runner.Result {
	return runner.Run(ctx, opts, argv...)
}

// Run is the accumulated output of an assessment.
type Run struct {
	Target      string              `json:"target"`
	Profile     string              `json:"profile"`
	Intrusive   bool                `json:"intrusive"`
	StartedAt   time.Time           `json:"started_at"`
	FinishedAt  time.Time           `json:"finished_at"`
	Duration    time.Duration       `json:"duration"`
	Inventory   *service.Inventory  `json:"inventory"`
	WebTargets  []service.WebTarget `json:"web_targets"`
	Subdomains  []string            `json:"subdomains,omitempty"`
	Results     []ToolResult        `json:"results"`
	Findings    []finding.Finding   `json:"findings"`
	AllFindings []finding.Finding   `json:"-"`
	Plan        *plan.Plan          `json:"-"`
}

func (r *Run) findResult(tool string) *ToolResult {
	for i := range r.Results {
		if r.Results[i].Tool == tool {
			return &r.Results[i]
		}
	}
	return nil
}

// Run executes the assessment for the target and options.
func (e *Executor) Run(ctx context.Context, t *target.Target, opts plan.Options) *Run {
	run := &Run{
		Target:    t.Raw,
		Profile:   opts.Profile,
		Intrusive: opts.Intrusive,
		StartedAt: time.Now().UTC(),
		Inventory: &service.Inventory{Host: t.Host, Services: []service.Service{}},
		Plan:      plan.Build(e.Reg, opts, t),
	}
	defer func() {
		run.FinishedAt = time.Now().UTC()
		run.Duration = run.FinishedAt.Sub(run.StartedAt)
		run.Findings = finding.Deduplicate(run.AllFindings)
	}()

	e.runNetworkTier(ctx, t, opts, run)
	e.runProbeTier(ctx, t, opts, run)
	if len(run.WebTargets) > 0 {
		e.runContentTier(ctx, opts, run)
		e.runVulnTier(ctx, opts, run)
	} else {
		e.Log.Info("executor", "no live web targets; skipping crawl/content/vuln stages")
	}
	e.runIntrusiveTier(ctx, opts, run)
	return run
}

// netOutcome carries one network tool's result plus any discovered services
// (masscan) or subdomains (amass/subfinder) to merge into the run.
type netOutcome struct {
	res        ToolResult
	services   []service.Service
	subdomains []string
}

// runNetworkTier runs nmap, rustscan and friends concurrently (bounded).
func (e *Executor) runNetworkTier(ctx context.Context, t *target.Target, opts plan.Options, run *Run) {
	var networkTools []string
	for _, s := range run.Plan.Steps {
		if s.Stage == plan.StageNetwork {
			networkTools = append(networkTools, s.Tool)
		}
	}
	if len(networkTools) == 0 {
		return
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, e.MaxConcurrent)
	var mu sync.Mutex
	var extra []service.Service
	var subdomains []string
	for _, name := range networkTools {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			e.Log.Info("network", fmt.Sprintf("starting %s against %s", name, t.Raw))
			out := e.execNetworkTool(ctx, t, opts, name)
			mu.Lock()
			run.Results = append(run.Results, out.res)
			extra = append(extra, out.services...)
			subdomains = append(subdomains, out.subdomains...)
			mu.Unlock()
			if out.res.Status == StatusSuccess {
				e.Log.Info("network", fmt.Sprintf("%s completed exit=%d duration=%s", name, out.res.ExitCode, out.res.Duration.Round(time.Millisecond)))
			} else {
				e.Log.Warn("network", fmt.Sprintf("%s %s: %s", name, out.res.Status, out.res.Err))
			}
		}(name)
	}
	wg.Wait()

	// Build inventory from nmap when available.
	nmapRes := run.findResult("nmap")
	if nmapRes != nil && nmapRes.Status == StatusSuccess {
		inv, err := service.ParseNmapOutput(nmapRes.Stdout)
		if err == nil {
			run.Inventory = inv
		} else {
			e.Log.Warn("network", "nmap output did not parse: "+err.Error())
		}
	}
	// Merge ports reported by other network tools (e.g. masscan) that nmap missed.
	for _, s := range extra {
		if !hasService(run.Inventory.Services, s) {
			run.Inventory.Services = append(run.Inventory.Services, s)
		}
	}
	run.Subdomains = subdomains
	sort.Strings(run.Subdomains)
	e.Log.Info("network", fmt.Sprintf("discovered %d services (%d http)", len(run.Inventory.Services), len(run.Inventory.HTTP())))
	if len(run.Subdomains) > 0 {
		e.Log.Info("network", fmt.Sprintf("discovered %d subdomains", len(run.Subdomains)))
	}
}

func (e *Executor) execNetworkTool(ctx context.Context, t *target.Target, opts plan.Options, name string) netOutcome {
	out := netOutcome{res: ToolResult{Tool: name, Stage: string(plan.StageNetwork), StartedAt: time.Now().UTC()}}
	tr := &out.res
	tool := e.Reg.Get(name)
	if tool == nil || tool.Status() == registry.Missing {
		tr.Status = StatusUnavailable
		tr.Err = "tool not installed"
		return out
	}
	if tool.Status() == registry.Disabled {
		tr.Status = StatusUnavailable
		tr.Err = "tool present but incompatible"
		return out
	}

	var res runner.Result
	switch name {
	case "nmap":
		a := &adapter.NmapAdapter{Intrusive: opts.Intrusive}
		res, _, _ = a.Run(ctx, e.Cmd, t)
	case "rustscan":
		a := &adapter.RustscanAdapter{Intrusive: opts.Intrusive}
		res, _, _ = a.Run(ctx, e.Cmd, t)
	case "masscan":
		a := &adapter.MasscanAdapter{}
		r, svcs, err := a.Run(ctx, e.Cmd, t)
		res = r
		out.services = svcs
		if err != nil {
			tr.Err = err.Error()
		}
	case "amass":
		a := &adapter.AmassAdapter{}
		r, names, err := a.Run(ctx, e.Cmd, t)
		res = r
		out.subdomains = names
		if err != nil {
			tr.Err = err.Error()
		}
	case "subfinder":
		a := &adapter.SubfinderAdapter{}
		r, names, err := a.Run(ctx, e.Cmd, t)
		res = r
		out.subdomains = names
		if err != nil {
			tr.Err = err.Error()
		}
	default:
		tr.Status = StatusSkipped
		tr.Err = "adapter not implemented"
		return out
	}
	fillResult(tr, res, tool)
	return out
}

// fillResult copies a runner result into a ToolResult and classifies its
// status, treating an exit code of zero with fatal-looking stderr as a
// failure (some tools, e.g. nikto with a missing Perl module, exit 0 on
// fatal errors).
func fillResult(tr *ToolResult, res runner.Result, tool *registry.Tool) {
	tr.Command = res.Command
	tr.Stdout = res.Stdout
	tr.Stderr = res.Stderr
	tr.ExitCode = res.ExitCode
	tr.TimedOut = res.TimedOut
	tr.Duration = res.Duration
	tr.Version = tool.Version()

	switch {
	case res.NotFound:
		tr.Status = StatusUnavailable
		tr.Err = "tool not installed"
	case res.TimedOut:
		tr.Status = StatusTimedOut
		tr.Err = "timed out"
	case res.ExitCode != 0:
		tr.Status = StatusFailed
		tr.Err = fmt.Sprintf("exit code %d", res.ExitCode)
		if s := firstNonEmptyLine(res.Stderr); s != "" {
			tr.Err = s
		}
	case stderrFailure(res) != "":
		tr.Status = StatusFailed
		tr.Err = stderrFailure(res)
	default:
		tr.Status = StatusSuccess
	}
}

// stderrFailure returns a fatal error line when a tool exited 0 but printed a
// clear fatal marker to stderr with no stdout, otherwise "".
func stderrFailure(res runner.Result) string {
	if strings.TrimSpace(res.Stdout) != "" {
		return ""
	}
	if !strings.Contains(res.Stderr, "FAIL") &&
		!strings.Contains(res.Stderr, "permission denied") &&
		!strings.Contains(res.Stderr, "Required module not found") {
		return ""
	}
	return firstNonEmptyLine(res.Stderr)
}

// runProbeTier probes HTTP services once the inventory exists.
func (e *Executor) runProbeTier(ctx context.Context, t *target.Target, opts plan.Options, run *Run) {
	if opts.NoWeb {
		e.Log.Info("http", "--no-web: skipping HTTP probing")
		return
	}
	if !hasStep(run.Plan, "httpx") {
		return
	}
	endpoints := run.Inventory.HTTPEndpoints()
	if len(endpoints) == 0 {
		e.Log.Info("http", "no HTTP services discovered; skipping web stages")
		return
	}
	e.Log.Info("http", fmt.Sprintf("probing %d HTTP services with httpx", len(endpoints)))

	tr := ToolResult{Tool: "httpx", Stage: string(plan.StageProbe), StartedAt: time.Now().UTC()}
	httpxTool := e.Reg.Get("httpx")
	if httpxTool != nil && httpxTool.Status() == registry.Available {
		a := &adapter.HttpxAdapter{}
		res, targets, _ := a.Run(ctx, e.Cmd, endpoints)
		tr.Command = res.Command
		tr.Stdout = res.Stdout
		tr.Stderr = res.Stderr
		tr.ExitCode = res.ExitCode
		tr.TimedOut = res.TimedOut
		tr.Duration = res.Duration
		tr.Version = httpxTool.Version()
		if res.NotFound {
			tr.Status = StatusUnavailable
		} else if res.TimedOut {
			tr.Status = StatusTimedOut
		} else if res.ExitCode != 0 {
			tr.Status = StatusFailed
			tr.Err = fmt.Sprintf("exit code %d", res.ExitCode)
		} else {
			tr.Status = StatusSuccess
			run.WebTargets = targets
		}
	} else if pythonProbeAvailable() {
		a := &adapter.HttpxPythonAdapter{}
		targets, err := a.Run(ctx, e.Cmd, endpoints)
		tr.Status = StatusSuccess
		tr.Version = "python httpx client"
		if err != nil {
			tr.Status = StatusFailed
			tr.Err = err.Error()
		} else {
			run.WebTargets = targets
		}
	} else {
		tr.Status = StatusUnavailable
		tr.Err = "no usable httpx binary found"
	}
	run.Results = append(run.Results, tr)
	e.Log.Info("http", fmt.Sprintf("confirmed %d live web targets", len(run.WebTargets)))
}

func pythonProbeAvailable() bool {
	a := &adapter.HttpxPythonAdapter{}
	return a.Available()
}

// runContentTier runs crawl/content discovery against live web targets.
func (e *Executor) runContentTier(ctx context.Context, opts plan.Options, run *Run) {
	var tools []string
	for _, s := range run.Plan.Steps {
		if s.Stage == plan.StageCrawl || s.Stage == plan.StageContent {
			tools = append(tools, s.Tool)
		}
	}
	if len(tools) == 0 {
		return
	}
	urls := webURLs(run.WebTargets)
	var wg sync.WaitGroup
	sem := make(chan struct{}, e.MaxConcurrent)
	var mu sync.Mutex
	for _, name := range tools {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			res := e.execContentTool(ctx, name, urls)
			mu.Lock()
			run.Results = append(run.Results, res)
			mu.Unlock()
		}(name)
	}
	wg.Wait()
}

func (e *Executor) execContentTool(ctx context.Context, name string, urls []string) ToolResult {
	tr := ToolResult{Tool: name, Stage: stageFor(name), StartedAt: time.Now().UTC()}
	tool := e.Reg.Get(name)
	if tool == nil || tool.Status() == registry.Missing {
		tr.Status = StatusUnavailable
		tr.Err = "tool not installed"
		return tr
	}
	if tool.Status() == registry.Disabled {
		tr.Status = StatusUnavailable
		tr.Err = "tool present but incompatible"
		return tr
	}

	var res runner.Result
	switch name {
	case "katana":
		a := &adapter.KatanaAdapter{}
		r, _, err := a.Run(ctx, e.Cmd, urls)
		res = r
		if err != nil {
			tr.Err = err.Error()
		}
	case "gobuster":
		wordlist := adapter.FindWordlist()
		if wordlist == "" {
			tr.Status = StatusSkipped
			tr.Err = "no wordlist available"
			return tr
		}
		a := &adapter.GobusterAdapter{}
		// Run against the first live target only; bounded fan-out.
		r, _, err := a.Run(ctx, e.Cmd, urls[0], wordlist)
		res = r
		if err != nil {
			tr.Err = err.Error()
		}
	default:
		tr.Status = StatusSkipped
		tr.Err = "adapter not implemented"
		return tr
	}
	fillResult(&tr, res, tool)
	return tr
}

// runVulnTier runs vulnerability scanners against live web targets.
func (e *Executor) runVulnTier(ctx context.Context, opts plan.Options, run *Run) {
	if opts.NoVuln {
		e.Log.Info("vuln", "--no-vuln: skipping vulnerability assessment")
		return
	}
	var tools []string
	for _, s := range run.Plan.Steps {
		if s.Stage == plan.StageVuln {
			tools = append(tools, s.Tool)
		}
	}
	if len(tools) == 0 {
		return
	}
	urls := webURLs(run.WebTargets)
	var wg sync.WaitGroup
	sem := make(chan struct{}, e.MaxConcurrent)
	var mu sync.Mutex
	for _, name := range tools {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			tr, findings := e.execVulnTool(ctx, opts, name, urls)
			mu.Lock()
			run.Results = append(run.Results, tr)
			run.AllFindings = append(run.AllFindings, findings...)
			mu.Unlock()
		}(name)
	}
	wg.Wait()
}

func (e *Executor) execVulnTool(ctx context.Context, opts plan.Options, name string, urls []string) (ToolResult, []finding.Finding) {
	tr := ToolResult{Tool: name, Stage: string(plan.StageVuln), StartedAt: time.Now().UTC()}
	tool := e.Reg.Get(name)
	if tool == nil || tool.Status() == registry.Missing {
		tr.Status = StatusUnavailable
		tr.Err = "tool not installed"
		return tr, nil
	}
	if tool.Status() == registry.Disabled {
		tr.Status = StatusUnavailable
		tr.Err = "tool present but incompatible"
		return tr, nil
	}

	var res runner.Result
	var findings []finding.Finding
	switch name {
	case "nuclei":
		a := &adapter.NucleiAdapter{Intrusive: opts.Intrusive}
		r, f, err := a.Run(ctx, e.Cmd, urls)
		res, findings = r, f
		if err != nil {
			tr.Err = err.Error()
		}
	case "nikto":
		a := &adapter.NiktoAdapter{}
		host := firstHost(urls)
		r, f, err := a.Run(ctx, e.Cmd, host)
		res, findings = r, f
		if err != nil {
			tr.Err = err.Error()
		}
	default:
		tr.Status = StatusSkipped
		return tr, nil
	}
	fillResult(&tr, res, tool)
	return tr, findings
}

// ---------- intrusive tier ----------

// runIntrusiveTier runs exploitation/credential tools. It is a no-op unless
// --enable-intrusive was passed. Every planned intrusive step produces an
// honest skipped row when its prerequisites (live web targets, eligible
// services, credential wordlists) are absent, so the report accounts for all
// planned steps.
func (e *Executor) runIntrusiveTier(ctx context.Context, opts plan.Options, run *Run) {
	if !opts.Intrusive {
		return
	}
	tools := intrusiveTools(run.Plan)
	if len(tools) == 0 {
		return
	}
	e.Log.Warn("intrusive", "intrusive tools enabled: exploitation/credential tools will run against the target")

	urls := webURLs(run.WebTargets)
	users, passes := credentialLists(opts)
	svcs := credentialServices(run.Inventory)

	var wg sync.WaitGroup
	sem := make(chan struct{}, e.MaxConcurrent)
	var mu sync.Mutex
	for _, name := range tools {
		switch name {
		case "whatweb":
			if len(urls) == 0 {
				e.recordIntrusiveSkipped(run, name, "no live web targets")
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				tr, tech := e.execWhatweb(ctx, urls)
				mu.Lock()
				run.Results = append(run.Results, tr)
				mergeWebTech(run.WebTargets, tech)
				mu.Unlock()
			}()
		case "sqlmap":
			if len(urls) == 0 {
				e.recordIntrusiveSkipped(run, name, "no live web targets")
				continue
			}
			for _, u := range urls {
				wg.Add(1)
				go func(u string) {
					defer wg.Done()
					sem <- struct{}{}
					defer func() { <-sem }()
					tr, findings := e.execSqlmap(ctx, u)
					mu.Lock()
					run.Results = append(run.Results, tr)
					run.AllFindings = append(run.AllFindings, findings...)
					mu.Unlock()
				}(u)
			}
		case "hydra", "medusa", "msfconsole":
			if users == "" || passes == "" {
				e.recordIntrusiveSkipped(run, name, "no credential wordlists available")
				continue
			}
			eligible := []service.Service{}
			for _, svc := range svcs {
				if name == "msfconsole" && !service.ClassifySSH(svc) {
					continue
				}
				eligible = append(eligible, svc)
			}
			if len(eligible) == 0 {
				e.recordIntrusiveSkipped(run, name, "no eligible credential services discovered")
				continue
			}
			for _, svc := range eligible {
				wg.Add(1)
				go func(name string, svc service.Service) {
					defer wg.Done()
					sem <- struct{}{}
					defer func() { <-sem }()
					tr, findings := e.execCredentialTool(ctx, name, svc, users, passes, run)
					mu.Lock()
					run.Results = append(run.Results, tr)
					run.AllFindings = append(run.AllFindings, findings...)
					mu.Unlock()
				}(name, svc)
			}
		}
	}
	wg.Wait()
}

// intrusiveTools returns the intrusive tools present in a plan, in plan order.
func intrusiveTools(p *plan.Plan) []string {
	out := []string{}
	if p == nil {
		return out
	}
	for _, s := range p.Steps {
		if s.Intrusive {
			out = append(out, s.Tool)
		}
	}
	return out
}

// recordIntrusiveSkipped records a skipped result for an intrusive step whose
// prerequisites were not met.
func (e *Executor) recordIntrusiveSkipped(run *Run, name, reason string) {
	run.Results = append(run.Results, ToolResult{
		Tool: name, Stage: string(plan.StageIntrusive), Status: StatusSkipped,
		StartedAt: time.Now().UTC(), Err: reason,
	})
}

// credentialLists resolves the username/password wordlists, preferring the
// operator-supplied ones and falling back to small auto-discovered defaults.
func credentialLists(opts plan.Options) (users, passes string) {
	users = opts.Wordlists.Users
	passes = opts.Wordlists.Passwords
	if users == "" {
		users = adapter.FindUserWordlist()
	}
	if passes == "" {
		passes = adapter.FindPassWordlist()
	}
	return users, passes
}

// credentialServices returns the services a credential tool may target: ssh,
// postgres, and HTTP (basic auth).
func credentialServices(inv *service.Inventory) []service.Service {
	if inv == nil {
		return nil
	}
	out := []service.Service{}
	for _, s := range inv.Services {
		if service.ClassifySSH(s) || service.ClassifyPostgres(s) || service.ClassifyHTTP(s) {
			out = append(out, s)
		}
	}
	return out
}

func (e *Executor) execWhatweb(ctx context.Context, urls []string) (ToolResult, map[string][]string) {
	tr := ToolResult{Tool: "whatweb", Stage: string(plan.StageIntrusive), StartedAt: time.Now().UTC()}
	tool := e.Reg.Get("whatweb")
	if tool == nil || tool.Status() == registry.Missing {
		tr.Status = StatusUnavailable
		tr.Err = "tool not installed"
		return tr, nil
	}
	if tool.Status() == registry.Disabled {
		tr.Status = StatusUnavailable
		tr.Err = "tool present but incompatible"
		return tr, nil
	}
	a := &adapter.WhatWebAdapter{}
	res, tech, err := a.Run(ctx, e.Cmd, urls)
	if err != nil {
		tr.Err = err.Error()
	}
	fillResult(&tr, res, tool)
	return tr, tech
}

func (e *Executor) execSqlmap(ctx context.Context, url string) (ToolResult, []finding.Finding) {
	tr := ToolResult{Tool: "sqlmap", Stage: string(plan.StageIntrusive), StartedAt: time.Now().UTC()}
	tool := e.Reg.Get("sqlmap")
	if tool == nil || tool.Status() == registry.Missing {
		tr.Status = StatusUnavailable
		tr.Err = "tool not installed"
		return tr, nil
	}
	if tool.Status() == registry.Disabled {
		tr.Status = StatusUnavailable
		tr.Err = "tool present but incompatible"
		return tr, nil
	}
	a := &adapter.SQLMapAdapter{}
	res, findings, err := a.Run(ctx, e.Cmd, url)
	if err != nil {
		tr.Err = err.Error()
	}
	fillResult(&tr, res, tool)
	return tr, findings
}

func (e *Executor) execCredentialTool(ctx context.Context, name string, svc service.Service, users, passes string, run *Run) (ToolResult, []finding.Finding) {
	tr := ToolResult{Tool: name, Stage: string(plan.StageIntrusive), StartedAt: time.Now().UTC()}
	tool := e.Reg.Get(name)
	if tool == nil || tool.Status() == registry.Missing {
		tr.Status = StatusUnavailable
		tr.Err = "tool not installed"
		return tr, nil
	}
	if tool.Status() == registry.Disabled {
		tr.Status = StatusUnavailable
		tr.Err = "tool present but incompatible"
		return tr, nil
	}
	host := run.Inventory.Host
	if host == "" {
		host = run.Target
	}
	var res runner.Result
	var findings []finding.Finding
	var err error
	switch name {
	case "hydra":
		a := &adapter.HydraAdapter{}
		res, findings, err = a.Run(ctx, e.Cmd, users, passes, svc, host)
	case "medusa":
		a := &adapter.MedusaAdapter{}
		res, findings, err = a.Run(ctx, e.Cmd, users, passes, svc, host)
	case "msfconsole":
		a := &adapter.MsfAdapter{}
		res, findings, err = a.Run(ctx, e.Cmd, host, svc.Port, users, passes)
	}
	if err != nil {
		tr.Err = err.Error()
	}
	fillResult(&tr, res, tool)
	return tr, findings
}

// mergeWebTech merges whatweb fingerprints into the run's web targets. URLs
// are matched ignoring a trailing slash, since whatweb prints bare origins.
func mergeWebTech(targets []service.WebTarget, tech map[string][]string) {
	norm := map[string][]string{}
	for url, t := range tech {
		norm[strings.TrimSuffix(url, "/")] = t
	}
	for i := range targets {
		key := strings.TrimSuffix(targets[i].URL, "/")
		for _, x := range norm[key] {
			dup := false
			for _, y := range targets[i].Tech {
				if y == x {
					dup = true
				}
			}
			if !dup {
				targets[i].Tech = append(targets[i].Tech, x)
			}
		}
	}
}

// ---------- helpers ----------

func hasStep(p *plan.Plan, tool string) bool {
	for _, s := range p.Steps {
		if s.Tool == tool {
			return true
		}
	}
	return false
}

func stageFor(name string) string {
	switch name {
	case "katana":
		return string(plan.StageCrawl)
	case "gobuster", "feroxbuster", "ffuf":
		return string(plan.StageContent)
	case "arjun", "paramspider":
		return string(plan.StageParam)
	}
	return ""
}

func webURLs(targets []service.WebTarget) []string {
	out := []string{}
	for _, t := range targets {
		out = append(out, t.URL)
	}
	return out
}

func firstHost(urls []string) string {
	if len(urls) == 0 {
		return ""
	}
	for _, u := range urls {
		if u != "" {
			return u
		}
	}
	return ""
}

// hasService reports whether a service with the same port/protocol/state is
// already present in the inventory.
func hasService(services []service.Service, s service.Service) bool {
	for _, x := range services {
		if x.Port == s.Port && x.Protocol == s.Protocol && x.State == s.State {
			return true
		}
	}
	return false
}

func firstNonEmptyLine(s string) string {
	for _, line := range splitLines(s) {
		if line != "" {
			return line
		}
	}
	return ""
}

func splitLines(s string) []string {
	var out []string
	cur := ""
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, cur)
			cur = ""
			continue
		}
		if s[i] != '\r' {
			cur += string(s[i])
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

// SortedResults returns results ordered by tool name (deterministic).
func SortedResults(rs []ToolResult) []ToolResult {
	out := make([]ToolResult, len(rs))
	copy(out, rs)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Tool < out[j].Tool })
	return out
}
