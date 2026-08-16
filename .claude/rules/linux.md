---
description: Linux collector (machine-profile.sh) playbook — native tooling, Bash helpers, and the JSON contract. Read before porting to Linux.
paths:
  - "**/machine-profile.sh"
  - "**/server-audit.sh"
---

# Linux playbook — `machine-profile.sh`

**Status: to build.** `server-audit.sh` is the legacy script — it works but predates the
`profile.json` contract and emits Markdown only. The Linux collector is a refactor of it onto the
shared model.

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
