# security-pipeline

A local security assessment pipeline in Go. It orchestrates the security tools you already have installed (nmap, nuclei, gobuster, ...) directly — no LLM, no MCP, no remote services. Deterministic, evidence-based, and stdlib-only (zero third-party Go modules).

## Features

- **Runs real local binaries** via a per-tool adapter (nmap, rustscan, masscan, subfinder, amass, httpx, katana, gobuster, feroxbuster, ffuf, nuclei, nikto, arjun, paramspider, trivy, checkov, terrascan, whatweb, sqlmap, hydra, medusa, msfconsole).
- **Honest availability reporting** — missing or incompatible tools are reported, never faked (`--list-tools`, `--dry-run`).
- **Deterministic plans** — the same target + profile always produces the same execution plan.
- **Evidence-based findings** — every finding links to the tool, command, and raw output.
- **Deduplication** across tools (nuclei + nikto reporting the same issue merge).
- **Bounded concurrency** with a semaphore (default 4), context timeouts, and process-group cleanup.
- **Safe by default** — argv arrays only (no shell), no implicit sudo, strict target validation. Intrusive/exploitation tools are gated behind `--enable-intrusive` (deep profile only).

## Requirements

- Go 1.24+
- The security tools you want to use, installed on your `PATH`

## Build

```sh
make build      # -> bin/security-pipeline
make test       # go test ./...
make vet        # go vet ./...
make install    # copies to /usr/local/bin/security-pipeline
```

## Usage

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
security-pipeline 192.168.1.20 --profile deep --enable-intrusive

# Intrusive with your own credential wordlists (users.txt,passwords.txt)
security-pipeline 192.168.1.20 --profile deep --enable-intrusive --wordlists users.txt,passwords.txt
```

### Profiles

| Profile   | What runs (subject to availability)                         |
|-----------|-------------------------------------------------------------|
| `quick`   | nmap, httpx, nuclei                                          |
| `standard`| + rustscan, subfinder, katana, gobuster*, feroxbuster*, nikto |
| `deep`    | + masscan, amass, ffuf, arjun, paramspider, trivy, checkov, terrascan |

\* Active tools (`gobuster`, `feroxbuster`, `ffuf`, `arjun`, `paramspider`) require `--active`.

Intrusive tools (`whatweb`, `sqlmap`, `hydra`, `medusa`, `msfconsole`) run only with `--profile deep` **and** `--enable-intrusive`. They are listed as `(intrusive)` in `--list-tools` and `--dry-run`.

Subdomain tools (subfinder, amass) only run for hostname/URL targets. Web/vuln stages only run when HTTP services are actually discovered.

### Options

| Flag                  | Description                                                            |
|-----------------------|------------------------------------------------------------------------|
| `--output <dir>`      | Output base directory (default `assessments`)                           |
| `--profile <name>`    | `quick`, `standard` (default), or `deep`                               |
| `--timeout <dur>`     | Global timeout, e.g. `30m`                                              |
| `--no-web`            | Skip HTTP probing and web stages                                        |
| `--no-vuln`           | Skip vulnerability scanning                                             |
| `--active`            | Enable active but controlled tools (content discovery, param discovery) |
| `--enable-intrusive`  | Enable exploitation/credential tools (deep profile only; authorized targets only) |
| `--wordlists`         | Credential wordlists as `users.txt,passwords.txt` (default: small auto-discovered lists) |
| `--json` / `--html`   | Also emit `reports/report.json` / `reports/report.html`                |
| `--dry-run`           | Print the execution plan, run nothing                                   |
| `--list-tools`        | List registered tools with availability and versions                    |
| `--verbose`           | Debug logging                                                          |
| `--enable-intrusive`  | Reserved safe no-op; no exploitation tools are implemented              |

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
target → plan (profile + DAG) → network tier ──► http-probe ──► content tier ──► vuln tier ──► intrusive tier (deep + --enable-intrusive)
                                  │
                                  └──► inventory / web targets / subdomains
                                                     │
                                              findings → dedup → reports
```

Each stage runs its tools with bounded concurrency. A tool is classified as `success`, `failed`, `timedout`, `unavailable`, or `skipped`, and its classification (plus raw output) is recorded for every run. The intrusive tier adds whatweb/sqlmap fingerprinting and exploitation against live web targets, and hydra/medusa/msfconsole credential attacks against discovered ssh/postgres/http-basic services. In intrusive mode the scan itself is escalated too: nmap gets `-p- -sC -O`, nuclei gets the `-tags intrusive` templates, and rustscan scans every port at once.

## Safety boundaries

- Commands are passed as argument arrays — never through a shell.
- `sudo` is never invoked implicitly.
- **`--enable-intrusive` opts into exploitation.** It executes credential attacks (hydra, medusa, msfconsole) and SQL injection exploitation (sqlmap) against the target, and is restricted to the deep profile. Use it **only against systems you own or are explicitly authorized to test**; the report carries a warning when it ran.
- Intrusive tools never run unless the flag is passed; a plain `deep` run and `--list-tools`/`--dry-run` make this visible.
- Credential tools default to small wordlists and stop on the first success; large lists like `rockyou.txt` are used only when passed via `--wordlists`.

## Testing

```sh
go test ./...
```

Tests are hermetic: adapters and the executor run against a fake command runner, so the full pipeline (network → probe → content → vuln, dedup, failures, timeouts, availability) is exercised without touching real binaries.

## Known limitations

- Tools you haven't installed are reported `unavailable`; the pipeline simply skips them.
- Some tools need privileges (e.g. masscan requires root/CAP_NET_RAW) and will report `failed` otherwise.
- If `httpx` on your system is the Python HTTP client rather than ProjectDiscovery's binary, the pipeline falls back to a Python-based prober.
- Deep IaC/container tools (trivy, checkov, terrascan) are registered but have no adapters yet; they report `skipped`.
- Intrusive credential tools need wordlists; they report `skipped` when none can be found. `msfconsole` targets SSH services only and may take a while on first run (local database initialization).
- hydra/medusa HTTP credential checks use the `http-get` module, which treats *any* non-challenging HTTP response as a login success. Against an HTTP service that does not require authentication (no `401` challenge), the first password tried will be reported as a "valid credential" even though no credentials exist. Review HTTP credential findings against the raw evidence: if several different passwords all "succeed" on the same service, the service is unauthenticated rather than compromised. SSH/Postgres findings are not affected.
