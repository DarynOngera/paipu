# security-pipeline

A local security assessment pipeline in Go. It orchestrates the security tools you already have installed (nmap, nuclei, gobuster, ...) directly — no LLM, no MCP, no remote services. Deterministic, evidence-based, and stdlib-only (zero third-party Go modules).

## Features

- **Runs real local binaries** via a per-tool adapter (nmap, rustscan, masscan, subfinder, amass, httpx, katana, gobuster, feroxbuster, ffuf, nuclei, nikto, arjun, paramspider, trivy, checkov, terrascan, whatweb, sqlmap, hydra, medusa, msfconsole).
- **Honest availability reporting** — missing or incompatible tools are reported, never faked (`--list-tools`, `--dry-run`).
- **Deterministic plans** — the same target + profile always produces the same execution plan.
- **Evidence-based findings** — every finding links to the tool, command, and raw output.
- **Deduplication** across tools (nuclei + nikto reporting the same issue merge).
- **Bounded concurrency** with a semaphore (default 4), context timeouts, and process-group cleanup.
- **Safe by default** — argv arrays only (no shell), no implicit sudo, strict target validation. Exploitation/credential tools are gated behind an explicit two-flag authorization step (see [Intrusive mode](#intrusive-mode)).

## Requirements

- Go 1.24+
- The recon/scan tools you want to use, installed on your `PATH` (nmap, httpx, nuclei, etc.)
- **Optional, and heavier:** `whatweb`, `sqlmap`, `hydra`, `medusa`, `msfconsole` — only needed if you plan to run [intrusive mode](#intrusive-mode). These are a separate install from the recon toolchain; a default nmap/nuclei/httpx setup will not have them.

## Build

```sh
make build      # -> bin/security-pipeline
make test       # go test ./...
make vet        # go vet ./...
make install    # copies to /usr/local/bin/security-pipeline
```

## Usage

> Full operator playbook — smoke-test setups, splitting scans across
> profiles/tiers, fan-out behavior, and the intrusive workflow — is in
> [docs/USAGE.md](docs/USAGE.md). The sections below are the reference.

```sh
security-pipeline <target> --profile <quick|standard|deep>
```

Targets: IPv4, IPv6, hostname, URL, or CIDR (expanded, capped).

Examples:

```sh
# Check which tools are installed and usable
security-pipeline --list-tools

# Preview the plan without running anything
security-pipeline example.com --profile deep --dry-run

# Standard assessment of a local host
security-pipeline 127.0.0.1 --profile standard

# Include HTML + JSON reports and content discovery
security-pipeline example.com --profile standard --active --html --json

# Cap the whole run
security-pipeline example.com --profile deep --timeout 30m

# Intrusive assessment of a VM you own (exploitation/credential tools)
security-pipeline 192.168.1.20 --profile deep --enable-intrusive --i-am-authorized

# Intrusive with your own credential wordlists (users.txt,passwords.txt)
security-pipeline 192.168.1.20 --profile deep --enable-intrusive --i-am-authorized --wordlists users.txt,passwords.txt
```

### Profiles

| Profile    | What runs (subject to availability)                                       |
|------------|------------------------------------------------------------------------------|
| `quick`    | nmap, httpx, nuclei                                                          |
| `standard` | + rustscan, subfinder, katana, gobuster*, feroxbuster*, nikto                |
| `deep`     | + masscan, amass, ffuf, arjun, paramspider, trivy, checkov, terrascan, whatweb†, sqlmap†, hydra†, medusa†, msfconsole† |

\* Active tools (`gobuster`, `feroxbuster`, `ffuf`, `arjun`, `paramspider`) require `--active`.
† Intrusive tools — require `--profile deep` **and** both `--enable-intrusive` and `--i-am-authorized`. See [Intrusive mode](#intrusive-mode).

Subdomain tools (subfinder, amass) only run for hostname/URL targets. Web/vuln stages only run when HTTP services are actually discovered.

### Options

| Flag                  | Description                                                            |
|------------------------|--------------------------------------------------------------------------|
| `--output <dir>`      | Output base directory (default `assessments`)                           |
| `--profile <name>`    | `quick`, `standard` (default), or `deep`                                |
| `--timeout <dur>`     | Global timeout, e.g. `30m`                                              |
| `--no-web`            | Skip HTTP probing and web stages                                        |
| `--no-vuln`           | Skip vulnerability scanning                                             |
| `--active`            | Enable active but controlled tools (content discovery, param discovery) |
| `--enable-intrusive`  | Enable exploitation/credential tools (deep profile only; must be paired with `--i-am-authorized`) |
| `--i-am-authorized`   | Required alongside `--enable-intrusive`; asserts you have explicit authorization to test the target |
| `--wordlists`         | Credential wordlists as `users.txt,passwords.txt` (default: small built-in lists, see [below](#intrusive-mode)) |
| `--json` / `--html`   | Also emit `reports/report.json` / `reports/report.html`                 |
| `--live`              | Stream tool output in real time and show a live status dashboard (falls back to prefixed line streaming when stderr is not a terminal) |
| `--dry-run`           | Print the execution plan, run nothing                                   |
| `--list-tools`        | List registered tools with availability and versions                    |
| `--verbose`           | Debug logging                                                           |

## Output

One run writes an assessment directory that is never overwritten:

```
assessments/<timestamp>_<target>/
├── manifest.json     # provenance: target, profile, tool availability + versions
├── inventory.json    # open services discovered (nmap + merged extras)
├── findings.json     # deduplicated, severity-normalized findings
├── summary.json      # counts, severity distribution, tool results
├── raw/              # per-tool evidence: command.txt, stdout.txt, stderr.txt, run.json
├── normalized/       # services.json, findings.json
└── reports/          # report.md (always), report.json/.html (optional)
```

## How it works

```
target → plan (profile + DAG) → network tier ──► http-probe ──► content tier ──► vuln tier ──► intrusive tier (deep + authorization)
                                  │
                                  └──► inventory / web targets / subdomains
                                                     │
                                              findings → dedup → reports
```

Each stage runs its tools with bounded concurrency. A tool is classified as `success`, `failed`, `timedout`, `unavailable`, or `skipped`, and its classification (plus raw output) is recorded for every run.

## Intrusive mode

The intrusive tier is a materially different (and materially riskier) capability than the rest of the pipeline: it fingerprints and actively exploits live services rather than passively scanning them.

- **whatweb / sqlmap** — technology fingerprinting and SQL injection *exploitation* (not just detection) against discovered web targets.
- **hydra / medusa** — credential brute-force against discovered SSH, PostgreSQL, and HTTP-basic services.
- **msfconsole** — targets SSH services only; may take a while on first run due to local database initialization.
- **Scan escalation is not limited to these tools.** With intrusive mode on, the earlier scan stages are also escalated: `nmap` runs with `-p- -sC -O`, `nuclei` adds `-tags intrusive` templates, and `rustscan` scans every port at once. This is a full-aggressiveness run, not just an extra credential-attack stage bolted on at the end.

**Authorization gate.** Because of the above, intrusive mode requires two explicit flags together: `--enable-intrusive` **and** `--i-am-authorized`. Passing only one is treated as a configuration error and the run refuses to start intrusive tools, printing which flag is missing. There is no way to trigger credential attacks or exploitation by accident from a `deep` run alone.

Use intrusive mode only against systems you own or are explicitly authorized to test. Every report generated from an intrusive run carries a visible warning banner recording that exploitation/credential tools executed.

**Wordlists.** Credential tools default to small built-in lists (a handful of common usernames/passwords) and stop on the first success per service. Larger lists such as `rockyou.txt` are used only when explicitly passed via `--wordlists users.txt,passwords.txt`. If no default lists can be located on the system, the credential tools report `skipped` rather than silently failing.

## Safety boundaries

- Commands are passed as argument arrays — never through a shell.
- `sudo` is never invoked implicitly.
- Intrusive tools and scan escalation (full-port/aggressive scanning, exploitation, credential attacks) never run unless **both** `--enable-intrusive` and `--i-am-authorized` are passed. A plain `deep` run, `--list-tools`, and `--dry-run` never touch these tools and make the gating visible.
- Credential tools default to small wordlists and stop on the first success; large lists are opt-in only.

## Adding a tool

The catalog is the extension point: adding a tool is **one adapter file plus one line in the catalog**. The registry (availability + versions), plan, executor, and reports all pick it up automatically — no switches, no special cases.

1. **Create `internal/adapter/myapp.go`** with a `MyappAdapter` that implements `tool.ToolRunner`:

   ```go
   type MyappAdapter struct{}

   func (a *MyappAdapter) Run(ctx context.Context, r runner.Command, req tool.Request) (runner.Result, tool.SideEffects, error) {
       res := r.Run(ctx, runner.Options{Timeout: 10 * time.Minute}, "myapp", "-u", req.URL)
       if res.NotFound {
           return res, tool.SideEffects{}, ErrToolUnavailable
       }
       return res, tool.SideEffects{WebTargets: parseMyapp(res.Stdout)}, nil
   }
   ```

   - **Never use a shell.** Pass argv arrays to `r.Run` (which applies timeouts and kills the whole process group on cancellation). Redact secrets via `runner.Redact`.
   - `runner.Result` is the raw evidence (`Command`, `Stdout`, `Stderr`, `ExitCode`, `TimedOut`, `NotFound`).
   - `tool.SideEffects` is what the executor merges back: `Services`, `Subdomains`, `WebTargets`, `WebTech`, `Findings`.
   - Return `ErrToolUnavailable` (or leave `res.NotFound`) when the binary is missing.

2. **Define `MyappDefinition() tool.Definition`.** The `Spec` drives availability probing and version capture in `--list-tools`; stage, ordering, fan-out, and every gate live in the definition:

   ```go
   func MyappDefinition() tool.Definition {
       return tool.Definition{
           Name:        "myapp",
           Description: "one-line description",
           Spec: &registry.Tool{Name: "myapp", Binary: "myapp", Category: "http",
               Purpose: "...", Profiles: []string{registry.ProfileDeep},
               Risk: "low", Timeout: 10 * time.Minute, VersionArgs: []string{"--version"}},
           Stage: tool.StageContent, Order: 3, Fanout: tool.FanoutPerURL,
           NeedsWeb: true, DependsOn: []string{"httpx"},
           Run: &MyappAdapter{},
       }
   }
   ```

3. **Register it** in `adapter.Definitions()` (`internal/adapter/catalog.go`).

Key fields:

- **`Stage`** — which tier the step runs in: `tool.StageNetwork`, `StageProbe`, `StageCrawl`, `StageContent`, `StageParam`, `StageVuln`, `StageIaC`, `StageIntrusive`, `StageInventory`. `Order` sequences steps within the stage.
- **`Fanout`** — how one step expands into executions: `FanoutSingle` (once per target), `FanoutURLsBatch` (once over all live web URLs), `FanoutPerURL` (once per live web URL, `req.URL`), `FanoutPerService` (once per eligible credential service, `req.Service`/`req.Host`/`req.Wordlists`).
- **Gates** — `NeedsHTTP`/`NeedsWeb` (web tiers), `NeedsService` (credential service discovered at runtime), `NeedsWordlist`/`NeedsWordlists` (content/credential wordlists), `DomainOnly` (hostname targets, e.g. subdomain enumeration), `Active` (requires `--active`), `Intrusive` (requires the authorization flags), `LocalOnly` (container/IaC scans on local hosts, deep profile).
- **`Services`** + `tool.ServiceClassifiers` — eligible credential-service kinds (`"ssh"`, `"http"`, `"postgres"`) for `FanoutPerService` tools.
- **`RunAlways`** — bypasses the availability gate so the runner itself decides (used by the composite httpx adapter, which probes with ProjectDiscovery httpx and falls back to the Python client).
- **`BuildInventory`** — optional; turns a tool's stdout into the base inventory (nmap seeds the `inventory.json` this way).

**Not implemented yet?** Keep the definition registered with a `nil` `Run` — it still shows up in `--list-tools`/`--dry-run` and the executor records an honest `skipped: not implemented` row. Write the adapter in its own file and set `Run` when ready.

## Testing

```sh
go test ./...
```

Tests are hermetic: adapters and the executor run against a fake command runner, so the full pipeline (network → probe → content → vuln, dedup, failures, timeouts, availability) is exercised without touching real binaries.

## Known limitations

- Tools you haven't installed are reported `unavailable`; the pipeline simply skips them.
- Some tools need privileges (e.g. masscan requires root/CAP_NET_RAW) and will report `failed` otherwise.
- If `httpx` on your system is the Python HTTP client rather than ProjectDiscovery's binary, the pipeline falls back to a Python-based prober.
- Deep IaC/container tools (trivy, checkov, terrascan) run only against local targets (`localhost`) in the deep profile and scan the pipeline's working directory.
- Tool binaries installed under per-user directories (`~/.cargo/bin`, `~/.local/bin`, `~/go/bin`) are discovered even when the pipeline runs under `sudo`.
- Intrusive credential tools need wordlists; they report `skipped` when none can be found.
- hydra/medusa HTTP credential checks use the `http-get` module, which treats *any* non-challenging HTTP response as a login success. Against an HTTP service that does not require authentication (no `401` challenge), the first password tried will be reported as a "valid credential" even though no credentials exist. Review HTTP credential findings against the raw evidence: if several different passwords all "succeed" on the same service, the service is unauthenticated rather than compromised. SSH/Postgres findings are not affected.
