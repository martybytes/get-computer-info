---
description: Linux collector (machine-profile.sh) playbook — native tooling, Bash helpers, and the JSON contract. Read before porting to Linux.
paths:
  - "**/machine-profile.sh"
  - "**/server-audit.sh"
---

# Linux playbook — `machine-profile.sh`

**Status: available.** Verified on Ubuntu 22.04 (dual-GPU workstation, real production traffic).
`server-audit.sh` is the legacy script — it works but predates the `profile.json` contract and
emits Markdown only; `machine-profile.sh` supersedes it with the full JSON contract and all six
render formats.

**First read** `.claude/rules/security.md`, `.claude/rules/report-structure.md`, and
**`PORTING.md`** in the repo root — that is the full build spec, including the exact `profile.json`
key list, the AI sizing math, and the verification gates. Then read `.claude/rules/windows.md`: it
records the traps found the hard way during the reference implementation and most of them generalise.

`machine-profile.ps1` is the reference. Mirror its function structure, the profile shape, and the
three security layers; translate the probes to native Linux tooling.

## Runtime

- `#!/usr/bin/env bash`, **Bash 4+** is fine here (`${var,,}`, `declare -A`, `mapfile`).
  The macOS port must avoid all of those — see `macos.md`.
- `set -uo pipefail` — **never `-e`**: a failing probe must not kill the run.
- Progress messages go to **stderr** so `--screen` keeps stdout clean for piping.
- Wizard input is read from **`/dev/tty`, not stdin**, or `curl | bash` deadlocks.

## Helpers (use these — don't hand-roll)

- `h1/h2/h3 "Title"` — Markdown headings.
- `kv "Label" "value"` — fact line.
- `note "text"` — italic note. Also push a `notes[]` entry into the profile.
- `block` — stdin → fenced, **redacted** code block (`_n/a_` if empty).
- `safe_cat <file>` — read a config file: refuses denylisted paths, redacts the rest.
- `safe_ls <dir>` — list entry **names only**.
- `exists_note <path>` — `present, not read (sensitive)` / `not present`.
- `is_sensitive_path <path>` — Layer-1 denylist predicate (add new globs here).
- `redact` — Layer-2 secret filter (stdin).
- `ai_share_redact_profile` — the `--share-ai` field-aware redactor (stdin/stdout profile JSON,
  jq-based via `MP_AI_SHARE_JQ`) — see `report-structure.md`.
- `detect_service "Display" <procname> <port>` — credential-free detection.
- `have <cmd>` — `command -v` guard. **Guard every external tool.**
- `to <secs> <cmd…>` — bounded run; wrap anything hangy (network, `find`, `smartctl`, `docker`).

**Notes are the graceful-degradation channel.** Anything unavailable must produce one, so a reader
can tell *absent* from *not measured*.

## Native tooling per section

Prefer **machine-readable output** — `ip -j`, `lsblk -J`, `findmnt -J`, `smartctl -j`,
`systemctl --output=json` all emit JSON. Parsing that beats regexing human-formatted text, which
changes between distro versions and silently yields `null`.

- **System/OS:** `/etc/os-release`, `uname -a`, `hostnamectl`, `timedatectl`, `/etc/machine-id`,
  `systemd-detect-virt`, `/sys/firmware/efi` (boot mode), `mokutil --sb-state`.
  Set `os.container` when inside Docker/LXC/a devcontainer — it changes how every other number reads.
- **Hardware:** `lscpu`, `/proc/cpuinfo` (→ `cpu.ai_flags`: avx2, avx512f, avx512_vnni, amx_tile,
  amx_bf16), `/proc/meminfo`, `dmidecode -t memory|system|bios` (**mask serials**),
  `/sys/class/power_supply`. **`memory.slots` must include empty slots** — `dmidecode -t memory`
  gives them directly; if it needs root you don't have, note that the empty-slot count is unknown.
- **GPU:** `lspci -nn`, `nvidia-smi --query-gpu=…`, `rocm-smi`,
  `/sys/class/drm/card*/device/mem_info_vram_total`. Merge sources with
  **bootstrap → validate → dedupe** on bus ID; record `vram_source` and `detected_by[]`.
- **AI:** `nvidia-smi` (driver CUDA) and `nvcc --version` (toolkit CUDA) — **report them separately**;
  `rocminfo`, `vulkaninfo`, `ollama list`, `pip show torch onnxruntime`. Model caches by
  **existence + size only**.
- **Storage:** `lsblk -J`, `df -B1`, `findmnt -J`, `smartctl -j`, `mdadm --detail`, `lvs`/`vgs`/`pvs`,
  `zpool status`.
- **Network:** `ip -j addr`, `ip -j route`, `ss -tulpnH` (ports + owning process),
  `resolvectl status`, `/etc/hosts`, `nft list ruleset` / `iptables -S` / `ufw status`.
  **Shares both directions:** `exportfs -s` + `smbstatus --shares` (hosted),
  `findmnt -t nfs,nfs4,cifs -J` (mounted).
- **Users/Groups:** `/etc/passwd`, `/etc/group`, `getent`, `who`, `last`, `lastlog`.
  **Never** read `/etc/shadow`.
- **Services/Timers:** `systemctl list-units --type=service --output=json`,
  `systemctl list-timers`, `systemctl --failed`, `crontab -l`, `/etc/cron.*`, `/etc/systemd/system`.
- **Processes:** `ps -eo pid,comm,rss,time,user --sort=-rss`.
- **Packages:** `dpkg -l` / `rpm -qa` / `pacman -Q` / `apk info -v` / `zypper se -i`, plus
  `snap list`, `flatpak list`; pending updates via `apt list --upgradable` etc. Full inventory at
  **deep** level only.
- **Containers:** gate Docker on `/var/run/docker.sock` existing, then `docker version`/`ps`/`images`
  under `to`. `podman`, `kubectl version --client`, kubeconfig **existence only**, `lxc list`,
  `virsh list`.
- **Security:** `sestatus` / `aa-status`, LUKS via `lsblk -o NAME,FSTYPE`, firewall summary,
  `sshd -T` (**flags only**, never the config), `mokutil --sb-state`.
- **Health:** `journalctl -p err --since -24h | wc -l` → **counts only, never message text**;
  `systemctl --failed`; `last -x reboot`; OOM count from `dmesg`.
- **Environment:** `env` → **names only, never values**; `$PATH`, `$SHELL`, `umask`.

## Linux-specific sensitive paths (Layer 1 denylist)

`/etc/shadow`, `/etc/gshadow`, `/etc/sudoers*`, `/etc/ssl/private/*`,
`/etc/NetworkManager/system-connections/*`, `/etc/wpa_supplicant/*`, `~/.ssh/*`, `~/.aws/*`,
`~/.config/gcloud/*`, `~/.azure/*`, `~/.kube/config`, `~/.docker/config.json`, `~/.netrc`,
`~/.pgpass`, `~/.my.cnf`, `.git-credentials`, `~/.gnupg/*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`,
`*.jks`, `*.kdbx`, `.env*`, `*secret*`, `*credential*`, `*token*` — plus everything in
`security.md`.

## Known bug in the legacy script (fix during the port)

`server-audit.sh:782-796` pipes the summary Markdown table through `block`, so it renders as a code
fence instead of a table. The disk row is also missing. Fix both while porting.

## Lint & test

```bash
shellcheck --severity=warning machine-profile.sh    # must pass
```

Info/style notes (SC2016 on Markdown `printf` formats, SC2012 for deliberate names-only `ls`) are
intentionally allowed. This shellcheck build ignores `.shellcheckrc`, so the flag is explicit — the
PostToolUse hook passes it too.

Then run every gate in **`PORTING.md` §10**: root and non-root, each `--level`, `--sections`/`--skip`,
`--mask-net`, `--compare`, `--screen`, piped (must not prompt), XLSX opens with no repair prompt,
HTML from `file://`, and the **secret-safety red-team against every artifact including the `.xlsx`**.

## Traps found the hard way (bash port)

- **JSON assembly is `jq`-based**, one fragment per collector merged at the end. `jq` 1.6+ (Ubuntu
  22.04 ships it) is required — everything else degrades gracefully, but `jq` itself is load-bearing
  infrastructure, not a probe, so there is no fallback path for it.
- **`--argjson`/`awk -v` from a shell variable can blow `ARG_MAX`.** A full `--level deep` package
  inventory or a busy box's listening-port table can run to hundreds of KB; passing that as a
  command-line argument (`jq --argjson x "$huge"`, `awk -v x="$huge"`) hits "Argument list too
  long" past a few hundred KB depending on environment size. Feed large blobs through **stdin**
  (`jq '...' <<<"$huge"`) or a **temp file + `--slurpfile`** instead — never `--argjson` from a
  variable that could be large. The full-profile merge and the HTML/XLSX renderers all go through
  files/stdin for exactly this reason.
- **jq's `gsub` replacement filter only exposes NAMED captures.** `.captures[N]` works from a
  top-level `match`, but inside `gsub(regex; replacement)` the replacement's `.` only carries named
  groups (`(?<name>...)`) as top-level fields — unnamed positional captures are silently `null`.
  Every capture the redaction filter needs to reference back is a named group.
- **A literal apostrophe cannot go inside a bash single-quoted string**, and jq's Oniguruma regexes
  routinely need one (matching both `"` and `'` around a config value). Define that jq program via
  a quoted heredoc (`<<'JQEOF' ... JQEOF`) instead of `'...'` — heredocs don't need the apostrophe
  escaped at all, whereas a single-quoted string needs the `'"'"'` break-out dance.
- **`nvidia-smi` prints its own NVML init errors (e.g. "Driver/library version mismatch" after a
  driver update) to *stdout*, not stderr, and exits non-zero.** Gate on the exit code, never on
  "is stdout non-empty" — the error text will otherwise be parsed as if it were real CSV data.
  Confirmed live on this build machine (driver 580.159 vs. NVML 580.173): `nvidia-smi` fails
  entirely, and the collector must fall back to `lspci` + `gpu-catalog.json` for name/bus-id, and to
  `modinfo nvidia` for driver version.
  Every model isn't in `gpu-catalog.json` either (e.g. professional/workstation cards like the RTX
  A4000) — the fallback-to-`unknown` + note path is a real, reachable code path, not just a
  theoretical one.
- **`systemd-detect-virt` exits non-zero on bare metal** (while still printing `none` on stdout), so
  its exit status can't gate a `|| echo none` fallback — that doubles the output to `none\nnone`.
  Only the (possibly empty) stdout is trustworthy here.
- **`dmidecode -t memory`'s `Speed:` line and `Configured Memory Speed:` line both contain the
  substring `Speed: `** — an unanchored `awk` match on `/Speed: /` picks up both, and the second
  overwrites the first. Anchor to line start (`/^[ \t]*Speed: /`) to get only the DIMM's rated speed.
- **Sensitive-path classification must not depend on file existence.** A path like
  `~/.ssh/id_rsa` is a sensitive *pattern* whether or not the file is actually there; if
  `is_sensitive_path` is only consulted inside an `if [ -e "$path" ]` branch, a non-existent
  sensitive path silently reports `sensitive: false`, which is the wrong answer for anything
  auditing "did the denylist actually cover this."
- **`--sections`/`--skip` need a corresponding note in the render layer, not just in the
  collector.** A skipped section's collector correctly returns an empty/default shape, but if the
  renderer's generic "none found" text (e.g. "no display-class PCI devices found") isn't
  distinguished from "genuinely absent," a reader can't tell "you excluded this" from "this
  machine doesn't have one" — actively misleading for a report whose whole point is accurate
  machine context. Render a skip note above the section body, driven directly by the same
  `want_section` check the collector used (the renderer runs in the same shell as the collectors,
  so it's just a function call, not something that needs threading through the JSON).
- **`--level summary` must be a real early return in the renderer**, not just a narrower
  collection. Narrowing what's collected (via `want_section`) without also short-circuiting
  `render_markdown` to Summary+AI+Coverage produces a "summary" that's still 250+ lines because
  every section heading and its (mostly empty) body still print.
- **Word-boundary your kernel-log substring greps.** A bare `grep -i oom` also matches "room",
  "zoom", "bloom" in unrelated log lines; use `grep -Ei '\boom\b'`.
- **`ss -tulpnH`'s `users:(("name",pid=NNN,...))` field needs its own regex extraction** — there's
  no JSON mode for `ss` (unlike `ip -j`/`lsblk -J`/`findmnt -J`). An `awk` `match()` on
  `users:\(\("[^"]+",pid=[0-9]+` plus two follow-up `match()` calls for the quoted name and the
  `pid=` number is more reliable than trying to split on delimiters, since the field's own contents
  contain commas and parens.
