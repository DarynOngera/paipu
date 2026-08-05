// Package executor runs a plan deterministically, with bounded concurrency
// and dependency gating, and collects raw results, inventory and findings.
// It is fully driven by the tool definitions: each planned step is expanded
// according to its fan-out shape and prereq gates, and side effects are merged
// back into the run.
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
	"securitypipeline/internal/live"
	"securitypipeline/internal/logx"
	"securitypipeline/internal/plan"
	"securitypipeline/internal/registry"
	"securitypipeline/internal/runner"
	"securitypipeline/internal/service"
	"securitypipeline/internal/target"
	"securitypipeline/internal/tool"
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
	// Live, when non-nil, receives status updates and streamed tool output
	// for the real-time dashboard. Tests leave it nil.
	Live *live.Sink
	// Defs overrides the tool catalog. When nil, the built-in adapter catalog
	// is used. Tests inject custom definitions here to exercise adding new
	// tools without touching the catalog.
	Defs []tool.Definition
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

// catalog returns the tool definitions driving planning and execution.
func (e *Executor) catalog() []tool.Definition {
	if e.Defs != nil {
		return e.Defs
	}
	return adapter.Definitions()
}

// Run executes the assessment for the target and options.
func (e *Executor) Run(ctx context.Context, t *target.Target, opts plan.Options) *Run {
	defs := e.catalog()
	run := &Run{
		Target:    t.Raw,
		Profile:   opts.Profile,
		Intrusive: opts.Intrusive && opts.Authorized,
		StartedAt: time.Now().UTC(),
		Inventory: &service.Inventory{Host: t.Host, Services: []service.Service{}},
		Plan:      plan.Build(e.Reg, defs, opts, t),
	}
	defer func() {
		run.FinishedAt = time.Now().UTC()
		run.Duration = run.FinishedAt.Sub(run.StartedAt)
		run.Findings = finding.Deduplicate(run.AllFindings)
		run.Subdomains = uniqueSorted(run.Subdomains)
	}()

	if opts.Intrusive && opts.Authorized {
		e.warn("intrusive", "intrusive tools enabled: exploitation/credential tools will run against the target")
	}

	idx := tool.Index(defs)

	if e.Live != nil {
		for _, s := range run.Plan.Steps {
			e.Live.AddTool(s.Tool, string(s.Stage))
		}
	}

	e.runTier(ctx, run, t, opts, idx, plan.StageNetwork)
	e.runTier(ctx, run, t, opts, idx, plan.StageIaC)

	switch {
	case opts.NoWeb:
		e.log("http", "--no-web: skipping HTTP probing")
	case len(run.Inventory.HTTPEndpoints()) == 0:
		e.log("http", "no HTTP services discovered; skipping web stages")
	default:
		e.runTier(ctx, run, t, opts, idx, plan.StageProbe)
		if len(run.WebTargets) == 0 {
			e.log("http", "no live web targets; skipping crawl/content/vuln stages")
		} else {
			e.runTier(ctx, run, t, opts, idx, plan.StageCrawl, plan.StageContent, plan.StageParam)
			if opts.NoVuln {
				e.log("vuln", "--no-vuln: skipping vulnerability assessment")
			} else {
				e.runTier(ctx, run, t, opts, idx, plan.StageVuln)
			}
		}
	}
	e.runTier(ctx, run, t, opts, idx, plan.StageIntrusive)
	return run
}

// LiveStatus forwards a dashboard status update when live mode is active.
func (e *Executor) LiveStatus(tool, state, detail string) {
	if e.Live != nil {
		e.Live.Status(tool, state, detail)
	}
}

// liveStatusFromResults marks a tool row finished based on its first result.
func (e *Executor) liveStatusFromResults(tool string, results []ToolResult) {
	if e.Live == nil || len(results) == 0 {
		return
	}
	tr := results[0]
	detail := tr.Duration.Round(time.Second).String()
	if tr.Err != "" {
		detail = tr.Err
	}
	e.Live.Status(tool, mapLiveStatus(tr.Status), detail)
}

func mapLiveStatus(s Status) string {
	switch s {
	case StatusSuccess:
		return live.StateOK
	case StatusFailed:
		return live.StateFailed
	case StatusTimedOut:
		return live.StateTimedOut
	case StatusUnavailable:
		return live.StateUnavailable
	case StatusSkipped:
		return live.StateSkipped
	}
	return live.StateFailed
}

// log routes a stage message to the live pane when active, otherwise to the
// configured logger at info level.
func (e *Executor) log(stage, msg string) {
	if e.Live != nil {
		e.Live.Line(stage, msg)
		return
	}
	e.Log.Info(stage, msg)
}

// warn routes a warning to the live pane when active, otherwise to the
// configured logger at warn level.
func (e *Executor) warn(stage, msg string) {
	if e.Live != nil {
		e.Live.Line(stage, msg)
		return
	}
	e.Log.Warn(stage, msg)
}

// runTier executes every planned step whose stage is in stages, with bounded
// concurrency. Side effects are merged into the run after each step.
func (e *Executor) runTier(ctx context.Context, run *Run, t *target.Target, opts plan.Options, defs map[string]tool.Definition, stages ...plan.Stage) {
	steps := tierSteps(run.Plan, stages...)
	if len(steps) == 0 {
		return
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, e.MaxConcurrent)
	var mu sync.Mutex
	var extra []service.Service
	for _, s := range steps {
		def, ok := defs[s.Tool]
		if !ok {
			continue
		}
		wg.Add(1)
		go func(s plan.Step, def tool.Definition) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			e.LiveStatus(def.Name, live.StateRunning, "")
			e.log(string(def.Stage), fmt.Sprintf("starting %s", def.Name))
			results, sfx := e.execStep(ctx, run, t, opts, def)
			e.liveStatusFromResults(def.Name, results)
			mu.Lock()
			defer mu.Unlock()
			for i := range results {
				run.Results = append(run.Results, results[i])
			}
			extra = append(extra, sfx.Services...)
			run.Subdomains = append(run.Subdomains, sfx.Subdomains...)
			run.WebTargets = append(run.WebTargets, sfx.WebTargets...)
			mergeWebTech(run.WebTargets, sfx.WebTech)
			run.AllFindings = append(run.AllFindings, sfx.Findings...)
		}(s, def)
	}
	wg.Wait()

	// A BuildInventory step (nmap) seeds the base inventory from its stdout.
	for _, s := range steps {
		def, ok := defs[s.Tool]
		if !ok || def.BuildInventory == nil {
			continue
		}
		if tr := run.findResult(s.Tool); tr != nil && tr.Status == StatusSuccess {
			inv, err := def.BuildInventory(runner.Result{Stdout: tr.Stdout})
			if err == nil && inv != nil {
				run.Inventory = inv
			} else {
				e.warn("network", "nmap output did not parse: "+errText(err))
			}
		}
	}
	// Merge ports reported by other network tools (e.g. masscan) that nmap missed.
	for _, s := range extra {
		if !hasService(run.Inventory.Services, s) {
			run.Inventory.Services = append(run.Inventory.Services, s)
		}
	}

	for _, s := range stages {
		if s == plan.StageNetwork {
			e.log("network", fmt.Sprintf("discovered %d services (%d http)", len(run.Inventory.Services), len(run.Inventory.HTTP())))
			if len(run.Subdomains) > 0 {
				e.log("network", fmt.Sprintf("discovered %d subdomains", len(run.Subdomains)))
			}
		}
	}
}

// execStep runs one planned step. It expands the step according to its fan-out
// shape, honoring prereq gates, and returns one result per fan-out unit plus
// the accumulated side effects.
func (e *Executor) execStep(ctx context.Context, run *Run, t *target.Target, opts plan.Options, def tool.Definition) ([]ToolResult, tool.SideEffects) {
	stage := string(def.Stage)
	skipped := func(reason string) ([]ToolResult, tool.SideEffects) {
		return []ToolResult{{Tool: def.Name, Stage: stage, Status: StatusSkipped, StartedAt: time.Now().UTC(), Err: reason}}, tool.SideEffects{}
	}
	unavailable := func(reason string) ([]ToolResult, tool.SideEffects) {
		return []ToolResult{{Tool: def.Name, Stage: stage, Status: StatusUnavailable, StartedAt: time.Now().UTC(), Err: reason}}, tool.SideEffects{}
	}

	// Cataloged but not yet implemented: record an honest skipped row.
	if def.Run == nil {
		return skipped("not implemented")
	}

	rt := e.Reg.Get(def.Name)
	if !def.RunAlways {
		if rt == nil || rt.Status() == registry.Missing {
			return unavailable("tool not installed")
		}
		if rt.Status() == registry.Disabled {
			return unavailable("tool present but incompatible")
		}
	}

	if def.NeedsWordlist && adapter.FindWordlist() == "" {
		return skipped("no wordlist available")
	}
	users, passes := credentialLists(opts)
	if def.NeedsWordlists && (users == "" || passes == "") {
		return skipped("no credential wordlists available")
	}

	var urls []string
	if def.NeedsHTTP {
		urls = run.Inventory.HTTPEndpoints()
	} else {
		urls = webURLs(run.WebTargets)
	}
	if def.NeedsHTTP && len(urls) == 0 {
		return skipped("no HTTP services discovered")
	}
	if def.NeedsWeb && len(webURLs(run.WebTargets)) == 0 {
		return skipped("no live web targets")
	}
	svcs := eligibleServices(run.Inventory, def)
	if def.NeedsService && len(svcs) == 0 {
		return skipped("no eligible credential services discovered")
	}

	host := run.Inventory.Host
	if host == "" {
		host = run.Target
	}

	var results []ToolResult
	var sfx tool.SideEffects
	switch def.Fanout {
	case tool.FanoutURLsBatch:
		if len(urls) == 0 {
			return skipped("no live web targets")
		}
		tr, unit := e.execUnit(ctx, def, rt, tool.Request{URLs: urls, Intrusive: opts.Intrusive})
		results = append(results, tr)
		sfx = unit
	case tool.FanoutPerURL:
		if len(urls) == 0 {
			return skipped("no live web targets")
		}
		for _, u := range urls {
			tr, unit := e.execUnit(ctx, def, rt, tool.Request{URL: u, Intrusive: opts.Intrusive})
			results = append(results, tr)
			sfx = mergeSideEffects(sfx, unit)
		}
	case tool.FanoutPerService:
		for _, svc := range svcs {
			cp := svc
			tr, unit := e.execUnit(ctx, def, rt, tool.Request{
				Service: &cp, Host: host,
				Wordlists: plan.Wordlists{Users: users, Passwords: passes},
				Intrusive: opts.Intrusive,
			})
			results = append(results, tr)
			sfx = mergeSideEffects(sfx, unit)
		}
	default: // FanoutSingle
		tr, unit := e.execUnit(ctx, def, rt, tool.Request{Target: t, Intrusive: opts.Intrusive})
		results = append(results, tr)
		sfx = unit
	}
	return results, sfx
}

// execUnit runs one fan-out unit of a tool and returns its result plus side
// effects. When live mode is active, the tool's stdout/stderr stream into the
// dashboard as they are produced.
func (e *Executor) execUnit(ctx context.Context, def tool.Definition, rt *registry.Tool, req tool.Request) (ToolResult, tool.SideEffects) {
	cmd := e.Cmd
	if e.Live != nil {
		cmd = &liveRunner{inner: cmd, sink: e.Live, tool: def.Name}
	}
	tr := ToolResult{Tool: def.Name, Stage: string(def.Stage), StartedAt: time.Now().UTC()}
	res, sfx, err := def.Run.Run(ctx, cmd, req)
	fillResult(&tr, res, rt)
	if err != nil && tr.Err == "" {
		tr.Err = err.Error()
	}
	return tr, sfx
}

// liveRunner decorates a command runner so each execution streams into the
// live sink prefixed by the tool name. Evidence capture is unaffected because
// the underlying runner still buffers output into its Result.
type liveRunner struct {
	inner runner.Command
	sink  *live.Sink
	tool  string
}

func (l *liveRunner) Run(ctx context.Context, opts runner.Options, argv ...string) runner.Result {
	if l.sink != nil {
		opts.Stdout = l.sink.LineWriter(l.tool)
		opts.Stderr = l.sink.LineWriter(l.tool)
	}
	return l.inner.Run(ctx, opts, argv...)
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
	if tool != nil {
		tr.Version = tool.Version()
	}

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

// ---------- helpers ----------

// tierSteps returns the planned steps for the given stages, in plan order.
func tierSteps(p *plan.Plan, stages ...plan.Stage) []plan.Step {
	if p == nil {
		return nil
	}
	wanted := map[plan.Stage]bool{}
	for _, s := range stages {
		wanted[s] = true
	}
	out := []plan.Step{}
	for _, s := range p.Steps {
		if wanted[s.Stage] {
			out = append(out, s)
		}
	}
	return out
}

// eligibleServices returns the inventory services matching a definition's
// Service classifiers (ssh/http/postgres for credential tools).
func eligibleServices(inv *service.Inventory, def tool.Definition) []service.Service {
	if inv == nil {
		return nil
	}
	out := []service.Service{}
	for _, s := range inv.Services {
		for _, kind := range def.Services {
			if fn, ok := tool.ServiceClassifiers[kind]; ok && fn(s) {
				out = append(out, s)
				break
			}
		}
	}
	return out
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

// mergeSideEffects combines two side-effect sets.
func mergeSideEffects(a, b tool.SideEffects) tool.SideEffects {
	a.Services = append(a.Services, b.Services...)
	a.Subdomains = append(a.Subdomains, b.Subdomains...)
	a.WebTargets = append(a.WebTargets, b.WebTargets...)
	a.Findings = append(a.Findings, b.Findings...)
	if a.WebTech == nil {
		a.WebTech = map[string][]string{}
	}
	for k, v := range b.WebTech {
		a.WebTech[k] = v
	}
	return a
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

// uniqueSorted returns the input strings deduplicated and sorted.
func uniqueSorted(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func webURLs(targets []service.WebTarget) []string {
	out := []string{}
	for _, t := range targets {
		out = append(out, t.URL)
	}
	return out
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

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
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
