# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

Read-only diagnostic scripts that map a machine — OS, hardware, GPUs, **AI/compute capability**, storage, network and shares, users/groups, services, packages, containers, databases, security posture, health — into a canonical **`profile.json`**, then render it as Markdown, CSV, Excel and a self-contained interactive HTML report to hand an AI assistant as context about the box you're on. **One script per platform, same JSON contract, same security model.** No build system, manifest, or test suite. Everything must stay **generic** — no machine-, site-, or stack-specific values.

## Platforms

| Platform | Script | Runtime | Status |
|----------|--------|---------|--------|
| Windows | `machine-profile.ps1`       | PowerShell 5.1/7    | ✅ Available (reference implementation) |
| Linux   | `machine-profile.sh`        | Bash 4+             | ✅ Available — verified on Ubuntu 22.04; `server-audit.sh` is the legacy Markdown-only script it supersedes |
| macOS   | `machine-profile-macos.sh`  | Bash 3.2-safe / zsh | 🚧 To build |

The Linux and macOS collectors are built **on the machines they target**, so they can be verified
against real hardware. **`PORTING.md` is the build spec** — the exact `profile.json` contract, the AI
sizing math, and the verification gates. `PROMPTS.md` has the prompts that drive it.

## Architecture

Collectors only **fill** `profile.json`; renderers only **read** it. That is what lets three
platforms produce five formats without triplicating logic.

- **Never omit a key** — emit `null`/`"unknown"` plus an entry in `notes[]`. Renderers must never
  branch on platform.
- **Byte quantities are always `*_bytes` integers.** Human-readable strings are the renderer's job.
- **`notes[]` is the graceful-degradation channel** — "tool missing", "needs elevation", "value
  unreliable". It renders as the *Coverage* section so a reader can tell *absent* from *not measured*.
- Shared assets live in `lib/`: `report-template.html` (the HTML UI, used by every platform),
  `model-catalog.json` and `gpu-catalog.json` (data, never code). Scripts degrade gracefully if
  `lib/` is missing.
- Derived conclusions (the AI capability verdict) must be **labelled as derived and ship their
  assumptions**. Nothing is ever benchmarked — the tool stays strictly read-only and generates no load.

## Start here

1. These rules are **always loaded** and apply to every platform — follow them no matter what you're doing:
   - `.claude/rules/security.md` — the non-negotiable secret-safety model (the whole point).
   - `.claude/rules/report-structure.md` — the canonical section order every script must produce.
2. Then read the playbook for the platform you're working on (also auto-loads when you open that script):
   - Windows → `.claude/rules/windows.md` — **read this even for other platforms**; it records the traps found the hard way.
   - Linux → `.claude/rules/linux.md`
   - macOS → `.claude/rules/macos.md`
3. **Building a new platform variant?** Read **`PORTING.md`** first — it is the complete build spec, written after the Windows implementation was verified, so it documents what the code actually does. `machine-profile.ps1` is the reference: mirror its helper structure, the `profile.json` shape, and the three security layers, translating probes to native tooling per the platform playbook. Work through the verification gates in `PORTING.md` §10 — the secret-safety red-team is mandatory. When done, flip that row to ✅ in `README.md`, fill in its usage block, and record any new trap in the platform playbook.

## Always-true constraints (details in security.md)

- **Never leak secrets.** (1) Sensitive paths are reported existence-only, never read. (2) Everything read is piped through a redactor (passwords/tokens/keys/credential-URLs/PEM blocks/serials) — and the redactor runs over the **whole profile before rendering**, so no output format can bypass it. (3) No credentialed access — detect services by port+process+version only; environment variables by **name only**, never values.
- **Software licence keys and product keys are never collected.** Belarc prints them; we don't.
- **CSV cells are neutralised against formula injection** (`=`, `+`, `-`, `@`, TAB, CR prefixes). Cells carry attacker-influenceable strings, so this is a security control.
- 🚫 **Never enumerate `Win32_Product`** on Windows — it triggers an MSI self-repair for every installed product. Use the Uninstall registry keys.
- **Read-only.** Safe on production — no writes/installs/restarts/state changes (sole exception: writing the report file).
- **Degrade gracefully.** Guard every external tool; a missing tool prints a note, never aborts the run.
- **Keep network identifiers.** IPs, MACs, hostname are intentionally included for context (the report is sensitive — don't publish it; generated `*_context_*.md` are gitignored). A `--mask-net` mode / wizard option masks them all for a shareable report; a `--share-ai` mode is a selective alternative for handing the report to an AI assistant — it keeps hostnames, private/LAN IPs, versions and general topology, but redacts public IPs, MAC addresses and domain suffixes. See `.claude/rules/report-structure.md` for the exact rules.
- **Interactive wizard, non-blocking.** With no flags on a TTY, the script runs a wizard (destination/format/scope/mask/clipboard); piped/cron/SSH runs and `--no-wizard` must fall back to defaults without ever blocking on a prompt. Details in `report-structure.md`.

## Linting

- Bash (`*.sh`): `shellcheck --severity=warning <script>` must pass. Info/style notes (SC2016 on Markdown `printf` formats, SC2012 for names-only `ls`) are intentionally allowed. (This shellcheck build ignores `.shellcheckrc`, so the flag is explicit.)
- PowerShell (`*.ps1`): `Invoke-ScriptAnalyzer -Severity Warning,Error` must be **clean**. Note the analyzer flags `New-`/`Set-` verbs as state-changing even for pure in-memory builders — use `Get-`/`Resolve-`/`ConvertTo-` instead — and requires a BOM on files containing non-ASCII.
- The PostToolUse hook in `.claude/settings.json` lints both automatically on edit (no-ops if the linter isn't installed).

## Adding a section

Use the `/add-audit-section` skill — it covers placement, the shared helpers, the summary table, linting, and the secret-safety red-team check.
