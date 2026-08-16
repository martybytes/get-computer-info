---
description: macOS collector (machine-profile-macos.sh) playbook — bash 3.2-safe port, native tooling, Apple Silicon AI math. Read before porting to macOS.
paths:
  - "**/machine-profile-macos.sh"
  - "**/server-audit-macos.sh"
---

# macOS playbook — `machine-profile-macos.sh`

**Status: to build.**

**First read** `.claude/rules/security.md`, `.claude/rules/report-structure.md`, and **`PORTING.md`**
in the repo root — that is the full build spec, including the exact `profile.json` key list, the AI
sizing math, and the verification gates. Then read `.claude/rules/windows.md`: it records the traps
found the hard way during the reference implementation and most of them generalise.

`machine-profile.ps1` is the reference. Mirror its function structure, the profile shape, and the
three security layers; translate the probes to native macOS tooling. Reuse the same helper vocabulary
as the Linux script (`h1/h2/h3`, `kv`, `note`, `block`, `safe_cat`, `safe_ls`, `exists_note`,
`is_sensitive_path`, `redact`, `detect_service`, `have`, `to`), adjusting only what is OS-specific.

## Runtime gotcha (read this first)

macOS ships **bash 3.2** at `/bin/bash`. Target **bash 3.2-safe** syntax so the script runs out of
the box with zero install:

- `${var,,}` → `tr '[:upper:]' '[:lower:]'`
- no associative arrays (`declare -A`)
- no `mapfile` / `readarray`
- no `${arr[@]: -1}`
- `set -uo pipefail`, **never `-e`**

BSD userland differs from GNU: `find`, `sed`, `stat`, `date` take different flags — test them rather
than assuming. Clipboard is **`pbcopy`**. Wizard prompts read from **`/dev/tty`**, not stdin.
Progress messages go to **stderr** so `--screen` keeps stdout clean.

Prefer `-plist` / `-json` output where offered (`system_profiler -json`, `diskutil -plist`) over
parsing human-formatted text.

## Apple Silicon changes the AI math — don't reuse the discrete-GPU path

This is the single biggest divergence from Windows and Linux, and the easiest thing to get silently
wrong:

- `ai.unified_memory: true`, and `gpus[].vram_kind: "unified_metal_working_set"`.
- Usable GPU working set ≈ **75 % of physical RAM** (`unified_memory_fraction` in
  `lib/gpu-catalog.json`), matching `MTLDevice.recommendedMaxWorkingSetSize`. Tunable by the user via
  `iogpu.wired_limit_mb` — detect and report it if set.
- **Memory bandwidth is shared with the CPU.** The per-chip figures are in `lib/gpu-catalog.json`
  under `apple.chips`; there is no discrete VRAM to query.
- Report the **Neural Engine** core count and Metal support. Detect **MLX** alongside the usual
  runtimes (Ollama, llama.cpp, LM Studio).
- Intel Macs take the discrete/integrated path instead — branch in the *collector*, never in a
  renderer.

Sanity check: a 32 GB M-series should report roughly **24 GB usable**, not 32.

## Native tooling per section

- **System/OS:** `sw_vers`, `system_profiler SPSoftwareDataType`, `uname -a`, `sysctl -n kern.*`,
  `scutil --get ComputerName`, `systemsetup -gettimezone`. `boot_mode` is always UEFI-equivalent;
  `secure_boot` from `bputil` / Startup Security on Apple Silicon.
- **Hardware:** `system_profiler SPHardwareDataType` (**mask Serial Number and Hardware UUID**),
  `sysctl -n machdep.cpu.brand_string`, `sysctl hw.memsize hw.ncpu hw.perflevel*`,
  `sysctl hw.optional.arm.*` → `cpu.ai_flags` (neon, dotprod, i8mm, sve, bf16), `pmset -g batt`.
  Soldered RAM means `memory.slots` is a single non-upgradable entry — say so in a note.
- **GPU:** `system_profiler SPDisplaysDataType` (Apple GPU / Metal / core count).
- **AI:** Metal from `SPDisplaysDataType`; `ollama list`; MLX and `pip show torch onnxruntime`;
  model caches by **existence + size only**.
- **Storage:** `diskutil list -plist`, `diskutil apfs list`, `diskutil info -plist`, `df -k`, `mount`.
- **Network:** `ifconfig`, `networksetup -listallhardwareports`, `scutil --dns`,
  `lsof -nP -iTCP -sTCP:LISTEN` (ports + owning process), `/etc/hosts`,
  `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate`, `pfctl -s rules` (root).
  **Shares both directions:** `sharing -l` (hosted), `mount -t smbfs,nfs` (mounted).
- **Users/Groups:** `dscl . list /Users`, `dscl . list /Groups`,
  `dscl . -read /Groups/admin GroupMembership`, `id`, `who`, `last`.
  **Never** read `/var/db/dslocal/nodes/Default/users/*.plist` (password hashes).
- **Services/Scheduled:** `launchctl list`, names in `/Library/LaunchDaemons`,
  `/Library/LaunchAgents`, `~/Library/LaunchAgents`; `brew services list`; `crontab -l`;
  `/etc/periodic`.
- **Processes:** `ps aux`, `top -l 1 -n 20`.
- **Packages:** `brew list --versions`, `brew list --cask`, `mas list`, `pkgutil --pkgs`,
  `/Applications` (names + `CFBundleShortVersionString` from `Info.plist`). Full inventory at
  **deep** level only. `brew outdated` / `softwareupdate -l` for pending updates.
- **Containers:** Docker Desktop / Colima / OrbStack / Podman — gate on the socket, detect by
  process/port like Linux. `kubectl version --client`, kubeconfig **existence only**.
- **Security:** `csrutil status` (SIP → maps to the `security.uac` slot), `spctl --status`
  (Gatekeeper), `fdesetup status` (FileVault → `disk_encryption`), socketfilterfw, `sshd -T`
  (**flags only**). Secure Enclave presence → the `security.tpm` slot.
  **Never** dump the Keychain (`security` CLI, `~/Library/Keychains`).
- **Health:** `log show --last 24h --style compact` filtered to errors → **count only, never message
  text**; `pmset -g`; reboot count from `last reboot`.
- **Environment:** `env` → **names only, never values**; `$PATH`, `$SHELL`, `umask`.

## macOS-specific sensitive paths (Layer 1 denylist)

`~/Library/Keychains/*`, `/Library/Keychains/*`, `*.keychain`, `*.keychain-db`,
`/var/db/dslocal/nodes/Default/users/*`, `*.mobileprovision`, `*.p8`, `~/.ssh/*`, `~/.aws/*`,
`~/.config/gcloud/*`, `~/.kube/config`, `~/.docker/config.json`, `~/.netrc`, `~/.pgpass`,
`~/.gnupg/*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.kdbx`, `.env*`, `*secret*`, `*credential*`,
`*token*` — plus everything in `security.md`.

## Keys with no macOS equivalent

Keep the key, emit `null`, and push a note. **Never drop it** — renderers depend on the full set.
`os.servicing_branch` → `null`. `containers.wsl` → `[]`. `security.execution_policy` → `null`.
Map the near-equivalents rather than inventing new keys: SIP → `security.uac`, FileVault →
`security.disk_encryption`, Secure Enclave → `security.tpm`.

## Lint & test

```bash
shellcheck --severity=warning machine-profile-macos.sh    # must pass
```

The PostToolUse hook already covers `*.sh`. Then run every gate in **`PORTING.md` §10**: root and
non-root, each `--level`, `--sections`/`--skip`, `--mask-net`, `--compare`, `--screen`, piped (must
not prompt), XLSX opens with no repair prompt, HTML from `file://`, and the **secret-safety red-team
against every artifact including the `.xlsx`**. Confirm the bash 3.2 constraint by running under
`/bin/bash` explicitly, not a Homebrew bash.

Finally, flip the macOS row to ✅ in `README.md` and fill in its usage block.
