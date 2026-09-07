# Machine Profile

Read-only diagnostic scripts that map a machine — OS, hardware, GPUs, **AI/compute capability**,
storage, network and shares, users/groups, services, packages, containers, security posture and
health — into a single canonical `profile.json`, plus **Markdown, CSV, Excel and a self-contained
interactive HTML report** you can hand to an AI assistant or a colleague.

The whole point is **maximum context without leaking secrets**: the scripts never read sensitive
files, redact anything secret-shaped they do read, and detect services without ever connecting or
using credentials.

## Platforms

| Platform | Script | Runtime | Status |
|----------|--------|---------|--------|
| Windows  | `machine-profile.ps1` | PowerShell 5.1 / 7+ | ✅ **Available** — verified on Windows 11 |
| Linux    | `machine-profile.sh`  | Bash 4+             | ✅ **Available** — verified on Ubuntu 22.04 (dual-GPU workstation) |
| macOS    | `machine-profile-macos.sh` | Bash 3.2-safe  | 🚧 To build |

> The Windows collector is the reference implementation. The Linux and macOS collectors are built on
> the machines they target, so they can be verified against real hardware rather than shipped
> untested.
>
> **Building one?** → **[PORTING.md](PORTING.md)** is the complete build spec (the exact
> `profile.json` contract, the AI sizing math, and the verification gates).
> **[PROMPTS.md](PROMPTS.md)** has the copy-paste prompts to drive it.

Everything lives next to the script in `lib/`:

```
machine-profile.ps1
lib/
  report-template.html    the single-file HTML UI (shared by every platform)
  model-catalog.json      model families + bytes-per-parameter table
  gpu-catalog.json        GPU → memory bandwidth / architecture lookup
```

Copy the script **and** `lib/` together. Without `lib/` you still get Markdown, JSON, CSV and Excel —
the script says what it skipped rather than failing.

## Security guarantees (all platforms)

Three independent layers, so a miss in one is caught by another:

1. **Sensitive paths are existence-only — never read.** SSH keys, `.env` files, cloud credentials
   (`.aws`, gcloud, Azure), `.pgpass`, `.netrc`, kubeconfig, DPAPI master keys, Credential Manager,
   SAM/SECURITY hives, `*.pfx`/`*.pem`/`*.key`, `unattend.xml`, browser credential stores and
   keystores are reported as *present, not read*.
2. **Everything that is read is redacted.** Passwords, tokens, API keys (AWS/GitHub/Slack/OpenAI/
   GitLab), JWTs, `Bearer`/`Authorization` values, credential-bearing URLs (`user:pass@host`), PEM
   private-key blocks, and hardware serial numbers / UUIDs are masked. **The redactor runs over the
   whole profile before rendering**, so no output format can bypass it.
3. **No credentialed access, ever.** Databases and services are detected by port + process + version
   only — never connected to or queried. Environment variables are reported by **name only**.

Also: **software licence keys and product keys are deliberately not collected**, and CSV cells are
neutralised against formula injection (`=`, `+`, `-`, `@` prefixes).

> ⚠️ The report still contains hostnames, IP/MAC addresses, and a full software inventory.
> **Treat the output as sensitive — do not commit it to a public repository.** Generated reports are
> gitignored by default. Use `-MaskNet` for a shareable copy, or `-ShareAI` when handing the report
> to an AI assistant — see [Sharing modes](#sharing-modes) below.

## Sharing modes

Three ways to produce a report, chosen with a flag or in the wizard:

| Mode | Flag | Keeps | Redacts |
|------|------|-------|---------|
| Default (unmasked) | *(none)* | Everything, including hostname, all IPs and MACs | Only secrets/tokens/serials (always-on, all modes) |
| Masked | `-MaskNet` / `--mask-net` | Everything except network identifiers | Hostname, **all** IPs, **all** MACs — for sharing outside your org |
| **Share with AI Agent** | `-ShareAI` / `--share-ai` | Hostname, private/LAN IPs (RFC1918, loopback, link-local, Tailscale-style CGNAT), OS/software versions, disk/partition/mount info, Docker/Compose names and ports, general topology | **Public** IPs, MAC addresses, domain suffixes (keeps the short hostname), stray email addresses |

`-ShareAI`/`--share-ai` is a **selective** redaction, unlike `-MaskNet`: it's designed so the report
stays genuinely useful for an AI assistant troubleshooting or planning against this machine, while
stripping anything that could identify or reach it from outside your LAN. It's applied to the
structured profile itself (not a blind text scan), so it can't mistake a software version number
(e.g. `7.6.5.0`) for an IP address, and every output format (Markdown/JSON/HTML/CSV/Excel) gets the
same redaction consistently. `-MaskNet` and `-ShareAI` are mutually exclusive.

## Usage

### Windows

```powershell
.\machine-profile.ps1                          # interactive wizard
.\machine-profile.ps1 -Level deep -Output .    # everything, every format
.\machine-profile.ps1 -Help
```

Run with no parameters on a terminal and a short **wizard** asks for detail level, destination,
formats, and which [sharing mode](#sharing-modes) to use. Piped, redirected, scheduled or
`-NoWizard` runs never prompt — they just print Markdown to stdout.

```powershell
.\machine-profile.ps1 -Level standard -Output . -Format all
.\machine-profile.ps1 -Level summary -Screen              # one-pager to the terminal
.\machine-profile.ps1 -Sections gpu,ai                    # only what you need
.\machine-profile.ps1 -Skip software,processes
.\machine-profile.ps1 -MaskNet -Output .                  # shareable: mask IPs/MACs/hostname
.\machine-profile.ps1 -ShareAI -Output .                  # for an AI assistant: keep LAN IPs/hostname/versions
.\machine-profile.ps1 -Compare .\ORION_context_20260801.json -Output .
```

| Parameter | Effect |
|-----------|--------|
| `-Level summary\|standard\|deep` | detail preset (default `standard`) |
| `-Sections a,b` | collect only these sections |
| `-Skip a,b` | collect everything except these |
| `-Format md\|txt\|csv\|html\|json\|xlsx\|all` | default `all` when saving, `md` to screen |
| `-Output <dir>` / `-ToHome` / `-Screen` | destination |
| `-MaskNet` | mask IPs/MACs/hostname (shareable report) |
| `-ShareAI` | selective redaction for an AI assistant (see [Sharing modes](#sharing-modes)) |
| `-Compare <old.json>` | also report what changed since that profile |
| `-NoWizard` | use defaults without prompting |
| `-Help` | full usage |

Section names: `system, hardware, gpu, ai, storage, network, accounts, services, processes,
software, containers, security, health, environment`.

**Detail levels.** `summary` ≈ 1 page. `standard` covers every section at sensible depth (running
services, non-Microsoft scheduled tasks, registry-installed applications). `deep` adds all services,
all scheduled tasks, MSIX/Store apps, group membership, user profiles, routes, model-cache sizes,
Python ML framework versions and pending updates. All three finished in about 20–25 s on the test
machine.

Runs elevated or not. Without elevation, BitLocker status, Windows optional features and TPM detail
are unavailable — the report says so in its **Coverage** section rather than silently omitting them.

### Linux

```bash
chmod +x machine-profile.sh
./machine-profile.sh                                   # interactive wizard
sudo ./machine-profile.sh --level deep --output .       # everything, every format
./machine-profile.sh --help
```

Run with no flags on a terminal and a short **wizard** asks for detail level, destination, formats,
and which [sharing mode](#sharing-modes) to use. Piped, redirected, cron, or `--no-wizard` runs
never prompt — they just print Markdown to stdout.

```bash
./machine-profile.sh --level standard --output . --format all
./machine-profile.sh --level summary --screen           # one-pager to the terminal
./machine-profile.sh --sections gpu,ai --screen          # only what you need
./machine-profile.sh --skip software,processes --screen
./machine-profile.sh --mask-net --output .                # shareable: mask IPs/MACs/hostname
./machine-profile.sh --share-ai --output .                # for an AI assistant: keep LAN IPs/hostname/versions
./machine-profile.sh --compare ./lambda-dual_context_20260801.json --output .
```

| Flag | Effect |
|------|--------|
| `--level summary\|standard\|deep` | detail preset (default `standard`) |
| `--sections a,b` | collect only these sections |
| `--skip a,b` | collect everything except these |
| `--format md\|txt\|json\|html\|csv\|xlsx\|all` | default `all` when saving, `md` to screen |
| `--output <dir>` / `--to-home` / `--screen` | destination |
| `--mask-net` | mask IPs/MACs/hostname (shareable report) |
| `--share-ai` | selective redaction for an AI assistant (see [Sharing modes](#sharing-modes)) |
| `--compare <old.json>` | also report what changed since that profile |
| `--no-wizard` | use defaults without prompting |
| `--help` | full usage |

Section names: `system, hardware, gpu, ai, storage, network, accounts, services, processes,
software, containers, web, databases, devtools, security, boot, health, environment`.

**Detail levels.** `summary` is a genuine ~1-page digest (Summary table + AI headline + Coverage
only). `standard` covers every section at sensible depth. `deep` adds the full installed-package
inventory, pending updates, and a larger process-table window.

Runs elevated or not. Without root, `dmidecode` (hardware serials, memory slot population),
`smartctl` (SMART health), `sshd -T` (SSH server flags) and `aa-status`/AppArmor state are
unavailable — the report says so in its **Coverage** section rather than silently omitting them.

Requires `jq` (JSON assembly and the redaction/AI-sizing math) and `zip`/`python3` for the XLSX
format; everything else degrades gracefully with a note if a given probe tool is missing.

The legacy `server-audit.sh` still runs and still produces a useful Markdown report — it just
predates the `profile.json` contract, so it has no JSON, CSV, Excel or HTML output:

```bash
chmod +x server-audit.sh
sudo ./server-audit.sh --output .
./server-audit.sh --help
```

### macOS — 🚧 to build

`machine-profile-macos.sh` will use `system_profiler`, `sw_vers`, `sysctl`, `scutil`, `diskutil`,
`pmset`, `launchctl`, `dscl`, `networksetup` and the Homebrew inventory, targeting **bash 3.2** so it
runs on a stock Mac with nothing installed. Apple Silicon takes a separate AI sizing path — unified
memory, ~75 % usable working set, bandwidth shared with the CPU.

### Building either one

**[PORTING.md](PORTING.md)** — the complete build spec: the exact `profile.json` key contract, the
three security layers, per-section native tooling for both platforms, the AI capability math with
ground-truth checks, and the twelve verification gates.

**[PROMPTS.md](PROMPTS.md)** — what to paste into Claude Code on that machine, plus follow-up and
course-correction prompts.

## What you get

One run at `-Format all` writes:

| File | What it is |
|------|-----------|
| `<host>_context_<ts>.html` | **The interactive report.** Self-contained, opens from `file://`, no server. Search, collapse, sort, theme, print, copy-section, download-JSON. |
| `<host>_context_<ts>.json` | The canonical `profile.json` — the source of truth every other format is rendered from. |
| `<host>_context_<ts>.md` | Full Markdown report, summary table at both top and bottom. |
| `<host>_context_<ts>_profile.md` | A ~1 KB paste-into-a-chat summary. |
| `<host>_context_<ts>_csv/` | ~22 per-entity CSVs plus `00_summary.csv` (one row per machine — concatenate across a fleet) and `99_facts.csv` (lossless long form). |
| `<host>_context_<ts>.xlsx` | 18-sheet workbook, frozen headers and autofilters. Written by hand from the OOXML spec — **no Excel, no modules, no internet required**. |

Nothing is auto-opened; the paths are printed.

### The AI capability section

The headline feature. It reports the facts — GPUs, VRAM (and *where the number came from*, since
`Win32_VideoController.AdapterRAM` is a 32-bit field that silently caps at 4 GB), compute capability,
memory bandwidth, PCIe link width, CUDA driver **and** toolkit versions separately, installed
frameworks, model runtimes and local model caches — and then computes what the machine can actually
run:

```
required = weights + KV cache + graph activations + runtime overhead
tok/s   ≈ memory bandwidth / model size × 0.55
```

Results are a **tri-state verdict** — *Fits* (≤ 90 % of usable), *Tight*, *Partial offload*,
*Won't fit* — evaluated across a context-length slider from 2 K to 128 K, because KV cache is what
people misjudge. Every number ships with its assumptions in a "How this was calculated" block.

**Nothing is benchmarked.** No model is loaded and no work is run; `tok/s` figures are estimates
derived from memory bandwidth and are labelled as such.

## Development

See `CLAUDE.md` for contributor rules (the non-negotiable secret-safety constraints, helper
conventions, and how to add a section via the `/add-audit-section` skill).

| Doc | What it's for |
|-----|---------------|
| `CLAUDE.md` | Contributor rules and always-true constraints |
| `PORTING.md` | Full build spec for the Linux/macOS collectors — the `profile.json` contract, AI math, verification gates |
| `PROMPTS.md` | Copy-paste prompts for driving those builds |
| `.claude/rules/security.md` | The three-layer secret-safety model |
| `.claude/rules/report-structure.md` | Canonical section order + wizard/CLI behaviour |
| `.claude/rules/{windows,linux,macos}.md` | Per-platform playbooks and recorded traps |

- Lint (PowerShell): `Invoke-ScriptAnalyzer -Path machine-profile.ps1 -Severity Warning,Error`
- Lint (Bash): `shellcheck --severity=warning <script>.sh`
- The PostToolUse hook in `.claude/settings.json` lints both automatically on edit.
- Per-platform playbooks live in `.claude/rules/`; the secret-safety contract is
  `.claude/rules/security.md`.
- **Secret-safety red-team (required after any change):** plant decoy credential files and export a
  secret env var, run at `-Level deep`, then grep *every* artifact — `.md`, `.json`, `.html`, `.csv`
  and `.xlsx` — for those values. It must find nothing but `***REDACTED***` and
  `present, not read`.
