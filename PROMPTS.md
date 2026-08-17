# What to prompt — building the Linux and macOS collectors

Copy-paste prompts for finishing this tool on the machines you can actually test on. The Windows
collector is done and verified; these produce its Linux and macOS counterparts.

**The short version:** clone the repo onto the target machine, open Claude Code in it, and paste the
Kickoff prompt for that platform. Everything the assistant needs is already in the repo —
`PORTING.md` is the full spec, and `CLAUDE.md` + `.claude/rules/*.md` load automatically.

---

## Before you start

```bash
git clone git@github.com:martybytes/get-computer-info.git
cd get-computer-info
claude
```

Two things worth doing in the first minute:

- **Have `shellcheck` installed** (`apt install shellcheck` / `brew install shellcheck`). The repo's
  PostToolUse hook lints on every edit and silently no-ops without it — you'd lose the fastest
  feedback loop in the build.
- **Copy over a Windows `profile.json`** if you have one handy. It gives the assistant a concrete
  target to diff its output against instead of working from the spec alone.

---

## 1. Linux — kickoff prompt

> Build the Linux collector for this repo: `machine-profile.sh`.
>
> Read `PORTING.md` first — it is the complete build spec, written after the Windows reference
> implementation was finished and verified. Also read `.claude/rules/security.md`,
> `.claude/rules/report-structure.md`, `.claude/rules/linux.md`, and
> `.claude/rules/windows.md` (that last one records the traps found the hard way; most of them
> generalise). Use `machine-profile.ps1` as the reference implementation — mirror its function
> structure, its `profile.json` shape, and its three security layers, translating every probe to
> native Linux tooling.
>
> The existing `server-audit.sh` predates the JSON contract and emits Markdown only. Port its probes
> forward, keep everything it already covers, and add the new depth. Fix the bug where the summary
> table is piped through `block` and renders as a code fence instead of a table.
>
> Non-negotiables: collectors only fill `profile.json`, renderers only read it, and no renderer ever
> branches on platform. Never omit a key — emit `null` plus a `notes[]` entry. All byte quantities
> are `*_bytes` integers. All three security layers must be preserved, with the redactor running over
> the whole profile before rendering. `set -uo pipefail`, never `-e`. Guard every external tool so a
> missing one produces a note and never aborts the run.
>
> Work through the verification gates in `PORTING.md` §10 and report each one honestly — I would
> much rather hear that a gate failed than have it worked around. The secret-safety red-team (gate
> 11) is mandatory before you call it done.
>
> Ask me if anything is genuinely ambiguous. Don't commit anything until I've reviewed it.

---

## 2. macOS — kickoff prompt

> Build the macOS collector for this repo: `machine-profile-macos.sh`.
>
> Read `PORTING.md` first — it is the complete build spec, written after the Windows reference
> implementation was finished and verified. Also read `.claude/rules/security.md`,
> `.claude/rules/report-structure.md`, `.claude/rules/macos.md`, and `.claude/rules/windows.md`
> (that last one records the traps found the hard way; most generalise). Use `machine-profile.ps1`
> as the reference implementation — mirror its function structure, its `profile.json` shape, and its
> three security layers, translating every probe to native macOS tooling.
>
> Target **bash 3.2-safe** syntax so it runs out of the box on a stock Mac: no `${var,,}`, no
> `declare -A`, no `mapfile`/`readarray`, no `${arr[@]: -1}`. BSD `find`/`sed`/`stat`/`date` take
> different flags from GNU — test them rather than assuming. Clipboard is `pbcopy`; wizard prompts
> read from `/dev/tty`.
>
> Pay particular attention to the AI section, because Apple Silicon is the one place the sizing math
> genuinely differs: `unified_memory: true`, usable working set is roughly 75% of physical RAM
> (`unified_memory_fraction` in `lib/gpu-catalog.json`), and memory bandwidth is shared with the CPU.
> Do not reuse the discrete-GPU code path. Report the Neural Engine and Metal support, and detect MLX
> alongside the usual runtimes.
>
> Non-negotiables: collectors only fill `profile.json`, renderers only read it, no renderer branches
> on platform, never omit a key, all three security layers preserved with the redactor running over
> the whole profile before rendering. Never touch the Keychain or
> `/var/db/dslocal/nodes/Default/users/*`.
>
> Work through the verification gates in `PORTING.md` §10 and report each one honestly. The
> secret-safety red-team (gate 11) is mandatory before you call it done.
>
> Ask me if anything is genuinely ambiguous. Don't commit anything until I've reviewed it.

---

## 3. Follow-up prompts

Use these once the first draft exists. Running them as **separate turns** is deliberate — a fresh
pass catches things the author of the code won't.

**Verify against the contract**

> Diff the `profile.json` this script produces against the contract in `PORTING.md` §3, key by key,
> including nested object and array-element shapes. List every key that is missing, extra, or the
> wrong type. Missing keys are bugs — renderers depend on them existing.

**Red-team the secrets** *(run this even if it claims it already did)*

> Run the secret-safety red-team from `PORTING.md` §10 gate 11 from scratch. Plant the decoys, run at
> `--level deep --format all`, then grep every artifact including the CSVs and the unzipped `.xlsx`.
> Show me the actual grep command and its actual output. Then delete the decoys.

**Sanity-check the AI verdict**

> Check the AI capability numbers against the ground-truth table in `PORTING.md` §6. Show the
> arithmetic: which VRAM number was used, where it came from (`vram_source`), the KV cache at 4K and
> at 128K, and the resulting fit verdict. If a 70B model is reported as fitting on a small GPU,
> find the bug rather than adjusting the threshold.

**Check the HTML report**

> Open the generated HTML from `file://` and verify: search works, sections collapse, Ctrl-F finds
> text inside a *collapsed* section, the theme toggle works in both directions, copy-section copies
> from the JSON rather than the DOM, download-JSON works, and print preview expands everything.
> Confirm zero console errors and zero external network requests.

**Wizard and non-blocking behaviour**

> Verify the wizard never blocks in a non-interactive context. Test: piped to `head`, run under
> `cron`-like conditions with no TTY, `ssh localhost 'bash -s' < machine-profile.sh`, and
> `--no-wizard`. Each must fall back to defaults and print Markdown to stdout without prompting.

**Cross-platform consistency**

> Compare the Markdown and CSV output of this script against the Windows output for the same
> sections. Section order, heading text, CSV filenames and column names must match exactly, so a
> fleet can be concatenated across platforms. Report any divergence.

**Finish up**

> Update the docs: flip this platform's row to ✅ in `README.md` with a filled-in usage block, update
> the platform playbook in `.claude/rules/` with any new trap you hit, and note anything that
> genuinely can't be collected on this OS. Then show me the diff before committing.

---

## 4. If it goes sideways

**It rewrote the renderers instead of reusing them**

> Renderers must be identical across platforms and must never branch on `tool.platform`. If you
> needed to branch, the collector failed to normalise something — fix it in the collector instead.
> Reuse `lib/report-template.html` as-is; only substitute the profile at `__PROFILE_JSON__`.

**It dropped keys it couldn't collect**

> Never omit a key. If a value can't be measured on this platform, emit `null` (or `"unknown"`) and
> push a `notes[]` entry saying why. Renderers and downstream parsers depend on the full key set
> existing. Restore every key you dropped.

**It's redacting per-probe instead of centrally**

> Layer 2 must run over the whole assembled profile immediately before rendering — one central pass,
> like `Protect-Structure` in the PowerShell version. Per-probe redaction is how the `.xlsx` ends up
> leaking what the `.md` masked. Move it to a single pass.

**It wants to install something**

> The thesis is "copy one script to a box and run it." No `pip install`, no package installs, no
> external module dependencies. Optional tools are probed for and their absence produces a note. If
> `python3` and `zip` are both missing, skip the XLSX with a clear message rather than failing.

**It's benchmarking**

> The tool is strictly read-only and must generate no load. Never load a model and never run a
> benchmark. `tok/s` figures are estimates derived from memory bandwidth and must be labelled as
> such in `assumptions`.

**It says it's done but the gates weren't run**

> Show me the actual command output for each verification gate in `PORTING.md` §10 — not a summary.
> If a gate failed, say so plainly; a failing gate is a finding, not something to route around.

---

## 5. Afterwards

Once both ports are green, worth doing from any machine:

> All three collectors are now on the JSON model. Update `CLAUDE.md` and `README.md` to reflect that,
> remove the legacy `server-audit.sh` references, and update the `/add-audit-section` skill so it
> covers adding a section across all three platforms at once.

And the useful everyday one, on any machine, once it's built:

> Run machine-profile at deep level and tell me what this box can realistically run locally, and what
> the cheapest upgrade would be to move up a model class.
