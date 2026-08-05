# security-pipeline usage guide

Practical walkthroughs for running the pipeline end to end: standing up local
smoke-test targets, splitting web scans across profiles and tiers, and driving
the intrusive tools. The [README](../README.md) covers features, safety
boundaries, output layout, and how to add new tools; this guide is the
operator's playbook.

## Table of contents

- [Build and sanity checks](#build-and-sanity-checks)
- [Smoke-testing against local Docker targets](#smoke-testing-against-local-docker-targets)
  - [Starting the test servers](#starting-the-test-servers)
  - [Running a web smoke test](#running-a-web-smoke-test)
  - [Running a local IaC/container smoke test](#running-a-local-iaccontainer-smoke-test)
  - [Reading the evidence](#reading-the-evidence)
- [Splitting scans: profiles, tiers, and fan-out](#splitting-scans-profiles-tiers-and-fan-out)
  - [Profiles quick / standard / deep](#profiles-quick--standard--deep)
  - [Web split: --no-web, --no-vuln, --active](#web-split---no-web---no-vuln---active)
  - [How fan-out expands one step into many runs](#how-fan-out-expands-one-step-into-many-runs)
  - [Local-only tools and the working directory](#local-only-tools-and-the-working-directory)
  - [Previewing the plan without running it](#previewing-the-plan-without-running-it)
- [Intrusive tools](#intrusive-tools)
  - [The authorization gate](#the-authorization-gate)
  - [What intrusive mode changes](#what-intrusive-mode-changes)
  - [Credential wordlists](#credential-wordlists)
  - [Interpreting intrusive findings](#interpreting-intrusive-findings)
- [Cheat sheet](#cheat-sheet)

---

## Build and sanity checks

```sh
cd /home/ongera/projects/d2A
make build          # -> bin/security-pipeline
make test           # hermetic unit/integration tests, no real binaries needed
make vet            # go vet ./...

# Which tools does the pipeline know about, and are they installed?
./bin/security-pipeline --list-tools
```

`--list-tools` is the first thing to run: it shows every registered tool, its
availability (`present`/`missing`/`disabled`), and its captured version.
Binaries installed under per-user directories (`~/.cargo/bin`, `~/.local/bin`,
`~/go/bin`) are found even when the pipeline runs under `sudo`.

---

## Smoke-testing against local Docker targets

The pipeline is best validated against small throwaway servers. The project
used for that here is a Flask backend + load-balancer compose setup at
`/home/ongera/projects/load_balancer/` (network `net1`). It provides:

- **servers** — Flask apps on port 5000 with three endpoints:
  `/home` (returns a JSON banner), `/echo` (echoes any method),
  `/heartbeat` (empty 200).
- **load_balancer** — proxies to the servers, published on host port 5000.

### Starting the test servers

```sh
cd /home/ongera/projects/load_balancer
docker compose up -d --scale server=3      # server0, server1, server2
docker ps
```

Containers are long-lived but have been observed to exit (137) on idle; check
they are up before each run and restart any that stopped:

```sh
docker start server0 load_balancer
```

Get the container addresses:

```sh
docker inspect server0 --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}'
# server0 = 172.21.0.2, load_balancer = 172.21.0.5 (host: http://127.0.0.1:5000)
```

### Running a web smoke test

A quick end-to-end check of the web tiers (network discovery → HTTP probing →
crawl → content/param discovery), skipping the slow vulnerability tier:

```sh
cd /home/ongera/projects/d2A
./bin/security-pipeline 172.21.0.2 --profile deep --active --no-vuln --output /tmp/smoke_web
```

Expected outcome on the standard test server:

```
Tools:  9 ran | 1 failed | ...   # feroxbuster, ffuf, arjun, paramspider, gobuster,
                                 # katana, httpx, nmap, rustscan all "success"
                                 # masscan may report "failed" without root/CAP_NET_RAW
```

The four content/param tools require `--active` (see
[Web split](#web-split---no-web---no-vuln---active)). They run per discovered
URL, so a scan that finds no live web targets reports them as `skipped`.

### Running a local IaC/container smoke test

`trivy`, `checkov`, and `terrascan` are `LocalOnly`: they only run against a
local target (`localhost`/`127.0.0.1`) in the **deep** profile, and they scan
the pipeline's **working directory**. To scan a specific directory, `cd` into
it first:

```sh
mkdir -p /tmp/smoke_iac
cat > /tmp/smoke_iac/main.tf <<'EOF'
resource "aws_s3_bucket" "example" {
  bucket = "my-tf-test-bucket"
  acl    = "public-read"
}
EOF
cat > /tmp/smoke_iac/requirements.txt <<'EOF'
requests==2.27.1
django==3.2.12
EOF

cd /tmp/smoke_iac
/home/ongera/projects/d2A/bin/security-pipeline localhost --profile deep --output /tmp/smoke_local --no-web
```

Expected outcome:

```
Findings:  84 (critical=7 high=36 medium=17 low=24 info=0)
Tools:     ... trivy/checkov/terrascan all "success"
```

Notes on the three tools' behavior:

- **trivy** (`trivy fs --format json --quiet .`) exits 0 and reports
  vulnerabilities from lockfiles/requirements in the cwd.
- **checkov** (`checkov -d . --output json --quiet --soft-fail`) reports
  misconfigurations in Terraform/CloudFormation/…; `--soft-fail` keeps it exit
  0 so the pipeline classifies a findings-producing run as `success`.
- **terrascan** (`terrascan scan -d . -o json`) *always* exits non-zero on a
  directory scan (it emits "type not found" scan errors for every IaC format
  absent from the dir). The adapter treats a parseable results document as
  success, so only a genuine failure (no JSON) shows up as `failed`.

### Reading the evidence

Every run writes a fresh, never-overwritten directory:

```
<output>/<timestamp>_<target>/
├── manifest.json     # provenance: target, profile, tool availability + versions
├── inventory.json    # open services discovered (nmap + merged extras)
├── findings.json     # deduplicated, severity-normalized findings
├── summary.json      # counts, severity distribution, tool results
├── raw/<tool>/       # per-tool evidence: command.txt, stdout.txt, stderr.txt, run.json
├── normalized/       # services.json, findings.json
└── reports/          # report.md (always), report.json/.html (optional)
```

Inspect a single tool's execution:

```sh
D=$(ls -td /tmp/smoke_web/*/ | head -1)
cat "$D/raw/feroxbuster/command.txt"     # exact argv used
cat "$D/raw/feroxbuster/stdout.txt"      # full captured output (JSON appended)
cat "$D/raw/feroxbuster/run.json"        # exit code, duration, status
```

---

## Splitting scans: profiles, tiers, and fan-out

### Profiles quick / standard / deep

The profile controls **which tools are planned**, subject to what's installed
(`--list-tools`):

| Profile    | Tools (subject to availability)                                                        |
|------------|----------------------------------------------------------------------------------------|
| `quick`    | nmap, httpx, nuclei                                                                    |
| `standard` | + rustscan, subfinder, katana, gobuster*, feroxbuster*, nikto                          |
| `deep`     | + masscan, amass, ffuf, arjun, paramspider, trivy, checkov, terrascan, whatweb†, sqlmap†, hydra†, medusa†, msfconsole† |

\* `gobuster`, `feroxbuster`, `ffuf`, `arjun`, `paramspider` also need `--active`.
† Intrusive tools need `--profile deep` **and** both `--enable-intrusive` and
`--i-am-authorized` (see [Intrusive tools](#intrusive-tools)).

Subdomain tools (subfinder, amass) only run for hostname/URL targets, not bare
IPs.

### Web split: `--no-web`, `--no-vuln`, `--active`

The run tiers execute in a fixed order: `network → iac → http-probe →
crawl/content/param → vuln → intrusive`. The tier logic skips whole blocks, so
you can slice a scan by capability:

- `--no-web` — stop after network + IaC tiers; no HTTP probing, no web stages.
  Useful for pure port/IaC scans.
- `--no-vuln` — run network, probe, crawl, and content/param discovery but skip
  the vulnerability tier (nuclei, nikto, whatweb). Best for validating
  discovery without waiting on 30-minute nuclei runs.
- `--active` — **required** for the controlled-but-active tools: gobuster,
  feroxbuster, ffuf, arjun, paramspider. Without it those tools are planned but
  reported `skipped`. The default `standard` profile has no such tools; add
  `--active` for content/parameter discovery.
- `--timeout 30m` — global cap for the whole run (each tool also has its own
  per-tool timeout, e.g. 20 minutes for feroxbuster/ffuf, 30 for nuclei).

Worked slices:

```sh
# Port scan only
./bin/security-pipeline 172.21.0.2 --profile standard --no-web

# Full discovery but no vuln tier (fast)
./bin/security-pipeline 172.21.0.2 --profile deep --active --no-vuln

# Everything, capped
./bin/security-pipeline example.com --profile deep --active --timeout 45m
```

### How fan-out expands one step into many runs

A *step* (tool) expands into one or more *executions* depending on its fan-out
shape, driven by the live web targets discovered by httpx probing and the
service inventory:

| Fan-out          | Runs                                  | Example tools                                  |
|------------------|---------------------------------------|------------------------------------------------|
| `FanoutSingle`   | once per target                       | nmap, masscan, trivy, checkov, terrascan       |
| `FanoutURLsBatch`| once over **all** live web URLs       | httpx, nuclei, nikto                           |
| `FanoutPerURL`   | once **per** live web URL             | katana, gobuster, feroxbuster, ffuf, arjun, paramspider |
| `FanoutPerService`| once **per** eligible credential service | hydra, medusa, msfconsole (SSH/HTTP/Postgres) |

Consequences for "splitting web scans":

- Content/param tools scale with the number of live URLs. A target with many
  discovered URLs fans out one feroxbuster/ffuf/arjun run per URL, each with
  its own timeout.
- If probing finds **no** live web target (`no HTTP services discovered`), the
  entire probe/crawl/content/vuln chain is skipped and web tools report
  `skipped: no live web targets` — not `failed`.
- A tool's `DependsOn` gates it: content tools depend on `httpx`, so they only
  run after probing has actually populated live targets.

### Local-only tools and the working directory

`trivy`, `checkov`, and `terrascan` are `LocalOnly` and deep-profile-only.
They scan whatever directory the pipeline was launched from. To target a
directory, run from inside it (see the [IaC smoke test](#running-a-local-iaccontainer-smoke-test)).
They never run against remote targets, and they do not appear at all in
`quick`/`standard` profiles.

### Previewing the plan without running it

```sh
./bin/security-pipeline example.com --profile deep --active --dry-run
```

Prints the ordered, gated execution plan (steps, stages, fan-out, and
dependencies) without launching a single binary. Combine with `--list-tools`
to confirm what would actually run.

---

## Intrusive tools

Intrusive mode is a materially different capability: it fingerprints and
actively **exploits** live services (SQL injection via sqlmap, credential
brute-force via hydra/medusa, msfconsole against SSH) and escalates the whole
scan. Use it only against systems you own or are explicitly authorized to test.

### The authorization gate

Intrusive tools require **both** flags together; passing only one is a
configuration error and the run refuses:

```sh
# Correct
./bin/security-pipeline 192.168.1.20 --profile deep --enable-intrusive --i-am-authorized

# Refused: missing --i-am-authorized
./bin/security-pipeline 192.168.1.20 --profile deep --enable-intrusive
```

There is no way to trigger intrusive tools from a plain `deep` run,
`--list-tools`, or `--dry-run`. Reports generated from an intrusive run carry a
visible warning banner recording that exploitation/credential tools executed.

### What intrusive mode changes

Beyond adding sqlmap/hydra/medusa/msfconsole, intrusive mode escalates the
earlier stages:

- **nmap** runs with `-p- -sC -O` (all ports, default scripts, OS detection).
- **nuclei** adds `-tags intrusive` templates.
- **rustscan** scans every port at once.

### Credential wordlists

Credential tools default to small built-in lists (a handful of common
usernames/passwords) and stop on the first success per service. Provide larger
lists explicitly:

```sh
./bin/security-pipeline 192.168.1.20 --profile deep \
  --enable-intrusive --i-am-authorized \
  --wordlists users.txt,passwords.txt
```

`--wordlists` takes a comma-separated pair: usernames file first, passwords
file second. If no default lists can be located, credential tools report
`skipped` rather than failing.

### Interpreting intrusive findings

- SSH/Postgres credential findings come from a real handshake and are reliable.
- **HTTP-basic findings are heuristic.** hydra/medusa use the `http-get` module,
  which treats *any* non-challenging response as a login success. Against an
  HTTP service that does not require authentication (no `401` challenge), the
  first password tried is reported as a "valid credential" even though none
  exist. Cross-check against `raw/hydra/stdout.txt` (or `raw/medusa/`): if
  several different passwords all "succeed" on the same service, the service is
  unauthenticated, not compromised.
- Every finding links to its tool, exact command, and raw output for review.

---

## Cheat sheet

```sh
# Availability + versions
./bin/security-pipeline --list-tools

# Plan preview
./bin/security-pipeline example.com --profile deep --active --dry-run

# Quick pass on a local server
./bin/security-pipeline 172.21.0.2 --profile quick

# Standard + content discovery + both report formats
./bin/security-pipeline example.com --profile standard --active --json --html

# Deep web scan, vuln tier skipped
./bin/security-pipeline 172.21.0.2 --profile deep --active --no-vuln

# IaC/container scan of the current directory
cd /path/to/infra && security-pipeline localhost --profile deep --no-web

# Intrusive with custom wordlists
./bin/security-pipeline 192.168.1.20 --profile deep \
  --enable-intrusive --i-am-authorized --wordlists users.txt,passwords.txt

# Live dashboard while a run streams
./bin/security-pipeline example.com --profile deep --active --live
```
