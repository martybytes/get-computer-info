# Porting `machine-profile` to Linux and macOS

**Read this on the machine you are porting to.** It is the complete build spec for
`machine-profile.sh` (Linux) and `machine-profile-macos.sh` (macOS), written after the Windows
reference implementation was finished and verified, so everything here describes **what the code
actually does** — not what was planned.

If you just want the prompt to paste into Claude Code, see **[PROMPTS.md](PROMPTS.md)**. This
document is the reference that prompt tells the assistant to follow.

---

## 1. The one idea

```
collector  ──fills──►  profile.json  ──read by──►  md · txt · csv · xlsx · html
 (per-OS)              (canonical)                  (identical everywhere)
```

**Collectors only fill the profile. Renderers only read it.** Nothing else. That single rule is what
lets three platforms produce six output formats without triplicating logic, and it is the thing most
likely to be violated by accident.

Concretely, this means:

- A renderer must **never** branch on `tool.platform`. If a renderer needs to know the OS to decide
  what to print, the collector failed to normalise something.
- A collector must **never** emit formatted text. `"931.5 GB"` is a renderer's job; the collector
  emits `size_bytes: 1000204886016`.
- If a probe is impossible on your platform, the key still exists with `null`, and you push a note.
  Removing a key is the one unforgivable change, because it silently breaks every renderer and every
  downstream parser.

### Your actual job

You are **not** designing a tool. You are writing a collector that fills a data structure that
already exists, plus renderers that mirror ones that already work. The design decisions are made.
When in doubt, open `machine-profile.ps1`, find the equivalent function, and do what it does.

---

## 2. Read these first, in this order

| # | File | Why |
|---|------|-----|
| 1 | `.claude/rules/security.md` | The three security layers. **Non-negotiable.** The entire point of the project. |
| 2 | `.claude/rules/report-structure.md` | Canonical section order + wizard/CLI behaviour. |
| 3 | `.claude/rules/windows.md` | **Read this even though you are on Linux/macOS.** It records every trap found the hard way; most generalise. |
| 4 | `.claude/rules/linux.md` *or* `macos.md` | Your platform's native tooling map. |
| 5 | `machine-profile.ps1` | The reference. Mirror its function structure and ordering. |
| 6 | This file | The contract and the verification gates. |

Then **generate a reference profile to diff against**. If you have a Windows box handy, run it there
and copy the JSON over. Otherwise use the schema in §3 as the source of truth.

---

## 3. The `profile.json` contract

Extracted from a real `-Level deep` run. **Every key listed here must exist in your output**, with
`null` where you cannot measure it.

### Top level

```jsonc
{
  "schema_version": "1.0",
  "generated_at":   "2026-08-16T12:27:10Z",   // ISO 8601 UTC
  "tool":     { … },  "identity": { … },  "os":       { … },
  "hardware": { … },  "gpus":     [ … ],  "ai":       { … },
  "storage":  { … },  "network":  { … },  "accounts": { … },
  "software": { … },  "services": { … },  "processes":{ … },
  "containers": { … },"security": { … },  "health":   { … },
  "environment": { … },
  "summary":  { … },   // flat scalars — drives the L1 report and the HTML hero
  "notes":    [ … ]    // the graceful-degradation channel
}
```

### `tool` / `identity` / `os`

```jsonc
"tool": { "name","version","platform","level","elevated","masked",
          "generated_at","duration_seconds","powershell" },
          // ^ rename the last one: "bash" / "shell" on the ports, and say so in a note

"identity": { "hostname","fqdn","domain","domain_joined","machine_id" },

"os": { "name","edition","version","build","arch","kernel","install_date","last_boot",
        "uptime_seconds","timezone","locale","boot_mode","secure_boot",
        "virtualization","container","servicing_branch" }
```

> `servicing_branch` is Windows-flavoured. On Linux emit the release channel
> (`"stable"` / `"lts"` / `"rolling"`) or `null`; on macOS emit `null`. **Do not drop the key.**
> `container` is the one most ports get wrong — it must be non-null when running inside Docker /
> LXC / a devcontainer, because it changes how every other number should be read.

### `hardware`

```jsonc
"hardware": {
  "system":   { "manufacturer","model","serial","chassis" },       // serial → ***REDACTED***
  "board":    { "manufacturer","product","serial" },
  "firmware": { "vendor","version","date" },
  "cpu":      { "model","vendor","sockets","cores_physical","cores_logical",
                "base_mhz","max_mhz","cache_l2_bytes","cache_l3_bytes",
                "virtualization_enabled","ai_flags":[…] },
  "memory":   { "total_bytes","available_bytes","speed_mhz","channels",
                "bandwidth_gbps","slots":[…] },   // slots MUST include empty ones
  "battery":  { "present","percent","status","health" },
  "sensors":  [ … ]
}
```

`ai_flags` is the ISA feature list that gates CPU inference — `avx2`, `avx512f`, `avx512_vnni`,
`amx_tile`, `amx_bf16`, `f16c`, `fma` on x86; `neon`, `dotprod`, `i8mm`, `sve`, `bf16` on ARM.
On Linux it is a straight read of `/proc/cpuinfo` flags; on Apple Silicon use
`sysctl hw.optional.arm.*`.

**`memory.slots` must include empty slots.** This is lifted from Belarc and it is the single most
useful hardware fact in the whole report, because it answers "can I add RAM without throwing
anything away?" `dmidecode -t memory` gives you empty slots directly; if `dmidecode` needs root and
you don't have it, emit the populated slots and **push a note** saying the empty-slot count is
unknown.

### `gpus[]` — and the trap that poisons everything downstream

```jsonc
{ "index","vendor","name","driver_version","driver_version_vendor","driver_date",
  "vram_bytes","vram_used_bytes","vram_kind","vram_source",
  "compute_capability","architecture","bandwidth_gbps",
  "pcie_width_current","pcie_width_max","bus_id","is_integrated",
  "detected_by":[…], "displays":[…] }
```

- `vram_kind` ∈ `dedicated` | `unified_metal_working_set` | `shared_system`
- `vram_source` — **always record where the number came from.** Trust order on Linux:
  `nvidia-smi --query-gpu=memory.total` → `rocm-smi` → `/sys/class/drm/card*/device/mem_info_vram_total`
  → lspci heuristics *(with a caveat note)*. On macOS, `system_profiler SPDisplaysDataType` plus the
  unified-memory fraction.
- `detected_by` is an array because **the same card appears in several sources**. Enumerate from
  every source, then **bootstrap → validate → dedupe** on bus ID. An iGPU listed by both `lspci` and
  DRM must not become two GPUs.

> **Why this matters more than it looks:** on Windows, `Win32_VideoController.AdapterRAM` is a 32-bit
> field that reported **4 GB for a 12 GB card**. Every AI sizing number is a function of VRAM, so one
> wrong field made the tool confidently claim a 12 GB card could only run a 1 B model. Your platform
> has its own version of this. Cross-check VRAM against a second source and record which one won.

### `ai` — the headline section

```jsonc
"ai": {
  "accelerators": [ { "name","vendor","vram_bytes","vram_kind","compute_capability",
                      "architecture","bandwidth_gbps","tensor_cores",
                      "fp16","bf16","fp8","fp4","flash_attention_2" } ],
  "unified_memory": false,          // TRUE on Apple Silicon — changes all the math
  "total_vram_bytes": …, "usable_vram_bytes": …,
  "vram_in_use_bytes": …, "vram_free_now_bytes": …,
  "system_ram_bytes": …, "bandwidth_gbps": …,
  "frameworks": { "cuda":{"available","driver_version","toolkit_version","note"},
                  "rocm":…, "metal":…, "directml":…, "vulkan":…,
                  "torch":…, "onnxruntime":…, "tensorflow":… },
  "runtimes":     [ { "name","detected","version","port","evidence" } ],
  "local_models": [ { "source","name","size_bytes","quant" } ],
  "model_caches": [ { "name","path","exists","size_bytes" } ],
  "capability": {
    "verdict": "…prose…",
    "evaluated_at": { "context":4096, "kv_dtype":"f16", "safety_margin":0.10 },
    "max_params_by_quant": { "Q4_K_M":…, "Q8_0":…, "FP16":… },
    "fits_by_context": { "2048":[…], "4096":[…], "8192":[…], "16384":[…],
                         "32768":[…], "65536":[…], "131072":[…] },
    "assumptions": [ … ]
  }
}
```

Each `fits_by_context` row:

```jsonc
{ "model":"Llama 3.2 1B", "params_b":1.24, "quant":"Q4_K_M",
  "weights_bytes":748960000, "kv_bytes":134217728,
  "required_bytes":1849545370, "fit":"fits", "est_tok_s":214.6 }
```

`fit` ∈ `fits` | `tight` | `partial_offload` | `wont_fit`.

**The HTML template reads `fits_by_context` directly to drive its context slider.** All seven
context buckets must be present or the slider breaks.

### Remaining sections

```jsonc
"storage":  { "disks":[{name,model,serial,bus,media_type,size_bytes,partition_style,
                        health,operational,boot}],
              "volumes":[{name,label,filesystem,size_bytes,free_bytes,health,type}],
              "mounts":[{mount,source,filesystem,options,free_bytes}],
              "smart":[…], "raid":[…] },

"network":  { "interfaces":[{name,description,status,mac,speed_mbps,type}],
              "routes":[{destination,gateway,interface,metric}],
              "dns":[{interface,…}],
              "listening":[{protocol,local_address,port,process,pid,external}],
              "firewall":{enabled,profiles:[…]},
              "shares_hosted":[{name,path,type,description,current_users,special}],
              "shares_mounted":[{local,remote,status,dialect,encrypted,signed}] },

"accounts": { "users":[{name,enabled,locked,admin,last_logon,password_last_set,
                        password_required,description,sid}],
              "groups":[{name,description}], "admins":[…],
              "logged_in":[{user,session,state,logon_time}],
              "recent_logins":[{path,last_used,loaded}] },

"software": { "package_managers":[{name,version,package_count}],
              "applications":[{name,version,publisher,install_date,size_bytes,scope,source}],
              "runtimes":[{name,version,path}],
              "updates_pending":[{name,current,available,source}] },

"services": { "services":[{name,display_name,state,start_mode,account,path}],
              "scheduled_tasks":[{name,path,state,author,last_run}],
              "startup_items":[{name,command,location,user}] },

"processes":{ "total", "top_by_memory":[{name,pid,memory_bytes,cpu_seconds,user}],
                        "top_by_cpu":[ … same shape … ] },

"containers":{ "docker":{cli_present,daemon_running,version,containers_running,
                         containers_total,images,gpu_runtime,note},
               "podman":…, "kubernetes":{client_present,kubeconfig},
               "vms":[…], "wsl":[…] },     // wsl → [] on Linux/macOS, keep the key

"security": { "antivirus":[{name,enabled,up_to_date,source}],
              "disk_encryption":[…], "firewall":{enabled,profiles:[…]},
              "uac":{enabled},            // → SIP on macOS, SELinux/AppArmor on Linux
              "tpm":{present,version},    // → Secure Enclave on macOS
              "execution_policy", "ssh_server",
              "externally_bound":[{port,process,address}],
              "sensitive_paths":[{path,exists,sensitive,state}] },

"health":   { "error_count_24h","critical_count_24h","failed_services",
              "unexpected_shutdowns","reboot_count_30d","pending_reboot" },

"environment": { "variable_names":[…], "path_entries":[…], "shell" }
```

> **`security.sensitive_paths` is your Layer-1 receipt.** It proves the tool *looked* at the SSH key
> and deliberately did not read it. `state` is the human string (`"present, not read (sensitive)"`).
> Never put file contents anywhere near this array.

### `summary` — exactly these 23 keys

```
hostname, os, os_build, arch, model, cpu, cpu_cores, memory, gpu, vram,
disk_total, disk_free, uptime, applications, running_services, listening_ports,
network_shares_hosted, network_shares_mounted, local_users, docker, wsl_distros,
ai_verdict, elevated
```

These are **pre-formatted human strings** (`memory: "61.6 GB"`), the one deliberate exception to the
"collectors never format" rule, because this node feeds the one-page summary and the HTML hero tiles
directly. `wsl_distros` stays as `0` on Linux/macOS.

### `notes[]` — the honesty channel

```jsonc
{ "section":"storage", "level":"info|warn|error", "message":"smartctl not present" }
```

Every unavailable probe **must** produce a note. It renders as the *Coverage* section, and it is
what lets a reader tell **"absent"** from **"not measured"** — a distinction that decides whether the
report can be trusted at all. A silent gap is worse than a loud one.

---

## 4. The three security layers — non-negotiable

Full detail in `.claude/rules/security.md`. Summary of what your code must contain:

**Layer 1 — sensitive paths are existence-only.** One `is_sensitive_path()` denylist predicate,
consulted before *any* file read, and used to prune directory walks. SSH keys, `.env`, `.aws`,
`.pgpass`, `.netrc`, kubeconfig, `*.pem`/`*.key`/`*.pfx`/`*.kdbx`, GPG, plus per-platform additions
(macOS Keychains and `/var/db/dslocal/.../users/*`; Linux `/etc/shadow`, `/etc/sudoers*`,
`/etc/ssl/private`, NetworkManager connections).

**Layer 2 — everything read is redacted**, and the redactor runs over the **whole profile before
rendering**, so no output format can bypass it. In the Windows script that is one line:

```powershell
$script:MP = Protect-Structure -Node $script:MP     # walk the tree, redact every leaf
```

Do the equivalent in shell — redact the assembled JSON once, centrally. **Do not** redact per-probe
and hope you caught them all; that is how the `.xlsx` ends up leaking what the `.md` masked.

**Layer 3 — no credentialed access.** Services are detected by **port + process + version only**.
Never connect, authenticate, or query. Environment variables by **name only, never value**.

Plus the standing rules: **no licence/product keys** (Belarc prints them; we don't), **CSV formula
injection neutralised** (prefix `'` to any cell starting with `=`, `+`, `-`, `@`, TAB, CR — this is a
security control, not cosmetics), and **read-only** (the report file is the only write).

---

## 5. Section-by-section native tooling

Order is fixed by `report-structure.md`. Guard every external tool with `have`; a missing tool emits
a note and never aborts.

| # | Section | Linux | macOS |
|---|---------|-------|-------|
| 1 | System & OS | `/etc/os-release`, `uname -a`, `hostnamectl`, `timedatectl`, `/etc/machine-id`, `systemd-detect-virt`, `/sys/firmware/efi` | `sw_vers`, `uname -a`, `sysctl kern.*`, `scutil --get ComputerName`, `systemsetup -gettimezone` |
| 2 | Hardware | `lscpu`, `/proc/cpuinfo`, `/proc/meminfo`, `dmidecode -t memory\|system\|bios`, `lsblk`, `/sys/class/power_supply` | `system_profiler SPHardwareDataType`, `sysctl -n machdep.cpu.brand_string hw.memsize hw.ncpu`, `pmset -g batt` |
| 3 | GPU | `lspci -nn`, `nvidia-smi`, `rocm-smi`, `/sys/class/drm/card*/device/*` | `system_profiler SPDisplaysDataType` |
| 4 | AI | `nvidia-smi`, `nvcc --version`, `rocminfo`, `vulkaninfo`, `ollama list`, `pip show torch` | Metal via `SPDisplaysDataType`, `ollama list`, MLX / `pip show torch` |
| 5 | Storage | `lsblk -J`, `df -B1`, `findmnt -J`, `smartctl -j`, `mdadm --detail`, `lvs`/`vgs`, `zpool status` | `diskutil list -plist`, `diskutil apfs list`, `df -k`, `mount` |
| 6 | Network | `ip -j addr`/`route`, `ss -tulpnH`, `resolvectl`, `nft`/`iptables`/`ufw`, **`exportfs -s`** + `smbstatus` (hosted), **`findmnt -t nfs,cifs`** (mounted) | `ifconfig`, `networksetup -listallhardwareports`, `scutil --dns`, `lsof -nP -iTCP -sTCP:LISTEN`, `socketfilterfw`, `sharing -l` |
| 7 | Users & Groups | `/etc/passwd`, `/etc/group` (**never `/etc/shadow`**), `getent`, `who`, `last` | `dscl . list /Users`, `dscl . -read /Groups/admin`, `who`, `last` |
| 8 | Services & Tasks | `systemctl list-units --type=service --output=json`, `systemctl list-timers`, `crontab -l`, `/etc/cron.*` | `launchctl list`, names in `/Library/Launch{Daemons,Agents}`, `brew services list`, `crontab -l` |
| 9 | Processes | `ps -eo …` | `ps aux` |
| 10 | Software | `dpkg -l` / `rpm -qa` / `pacman -Q` / `apk info`, `snap list`, `flatpak list`, `+ upgradable` | `brew list --versions`, `brew list --cask`, `mas list`, `pkgutil --pkgs`, `/Applications` |
| 11 | Containers | `docker`/`podman` (gate on socket), `kubectl version --client`, `lxc list`, `virsh list` | Docker Desktop / Colima / OrbStack / Podman |
| 12 | Security | `sestatus`, `aa-status`, `lsblk` LUKS, firewall summary, `sshd -T`, `mokutil --sb-state` | `csrutil status`, `spctl --status`, `fdesetup status`, `socketfilterfw` |
| 13 | Health | `journalctl -p err --since -24h \| wc -l` → **count only**, `systemctl --failed`, `last -x reboot` | `log show --last 24h` filtered → **count only**, `pmset -g` |
| 14 | Environment | `env` → **names only**, `$PATH`, `$SHELL`, `umask` | same |

**Prefer machine-readable flags.** `ip -j`, `lsblk -J`, `smartctl -j`, `systemctl --output=json`,
`diskutil -plist` all emit structured output. Parsing them beats regexing human-formatted text, which
changes between distro versions and silently produces `null`.

---

## 6. AI capability — the math must be identical

This is the headline feature and the one place where a port that "looks right" can be quietly wrong.
Constants live in `lib/model-catalog.json` (**data, never code**), so read them — don't hardcode.

```
required = weights + kv_cache + graph_activations + runtime_overhead

weights   = params × bytes_per_param            # prefer the ACTUAL GGUF size when on disk
kv_cache  = 2 × n_layers × n_kv_heads × head_dim × ctx × elem_bytes
graph     = max(0.05 × weights, 512 MB)
overhead  = 0.4 GB per CUDA context  +  1.0 GB desktop reserve when a display is attached
usable    = total_vram × 0.90  −  structural reservations
tok/s     ≈ (bandwidth_GB_s / model_GB) × 0.55
```

Four things that are easy to get wrong:

1. **`n_kv_heads`, not `n_attention_heads`.** With GQA these differ by 4–8×. Using attention heads
   overestimates KV cache by the same factor and makes every verdict wrong.
2. **`usable_vram` deducts only *structural* reservations — never transient usage.** It describes
   what the *machine* can do. An earlier Windows build subtracted current GPU usage, so the verdict
   swung between "13B" and "1B" depending on whether a browser was open. Report live usage separately
   as `vram_in_use_bytes` / `vram_free_now_bytes` and note it.
3. **Apple Silicon is unified memory.** `unified_memory: true`, and usable working set ≈ **75 %** of
   physical RAM (`unified_memory_fraction` in `lib/gpu-catalog.json`), tunable via
   `iogpu.wired_limit_mb`. Bandwidth is shared with the CPU. Do **not** reuse the discrete-GPU path.
4. **Nothing is ever benchmarked.** `tok/s` is derived from memory bandwidth and must be labelled an
   estimate in `assumptions`. The tool is strictly read-only and generates no load.

Sanity-check your port against known ground truth before believing it:

| Machine | Expected |
|---|---|
| 12 GB discrete, Q4_K_M, 4K ctx | ~14 B parameter ceiling; 8B ≈ 60 tok/s; **70B must NOT fit** |
| Llama 3.1 8B at 128K ctx | KV cache = **16.0 GB** (0.125 MB/token) → flips to `partial_offload` |
| M-series 32 GB unified | ~24 GB usable working set, not 32 |

If your port says a 70B model fits on a 12 GB card, the bug is in VRAM detection or the KV formula.

---

## 7. Renderers

**Reuse, don't rewrite.** `lib/report-template.html` is shared by every platform.

- **JSON** — canonical, pretty-printed, sorted keys, ISO 8601 UTC. No timestamps inside data nodes
  (only in `tool`), so `--compare` diffs stay clean.
- **HTML** — read `lib/report-template.html`, substitute the profile JSON at the literal token
  `__PROFILE_JSON__`, write the file. **Escape `<`, `>`, `&` as `<`, `>`, `&`** before
  injecting: the block is inert but the HTML tokenizer still scans it, and a literal `</script>`
  inside an app name would shred the page. Also strip U+2028/U+2029.
- **Markdown** — summary table at **both top and bottom** (LLM attention is strongest at the head and
  tail of a document). `summary` level stops after the summary + AI verdict + coverage — roughly one
  page, not a truncated full report.
- **txt** — Markdown stripped to plain text.
- **CSV** — a directory `<base>_csv/` with **exactly these filenames**, so fleet concatenation works
  across platforms:

  ```
  00_summary.csv   10_disks.csv     11_volumes.csv   12_mounts.csv
  20_nics.csv      21_listening.csv 22_shares_hosted.csv 23_shares_mounted.csv
  30_gpus.csv      31_memory_slots.csv  40_users.csv 41_groups.csv
  50_apps.csv      51_services.csv  52_tasks.csv     53_startup.csv
  60_processes.csv 70_runtimes.csv  80_ai_model_fit.csv 81_ai_runtimes.csv
  90_notes.csv     99_facts.csv
  ```

  UTF-8 **with BOM** (Excel mojibakes without it), CRLF, `host_id,hostname,collected_at` as columns
  1–3 of every entity file, stable column order, raw values with units in the header name. Plus the
  formula-injection prefix.
- **XLSX** — 18 sheets: `Summary, System, Hardware, GPUs, AI model fit, AI runtimes, Applications,
  Runtimes, Disks, Volumes, Memory slots, Network, Listening ports, Shares hosted, Shares mounted,
  Users, Services, Scheduled tasks, Processes, Notes`. On the shell ports, write it with `python3`'s
  stdlib `zipfile` if present, else the `zip` binary, else **skip with a clear note** — never fail
  the run. The OOXML traps are listed in `.claude/rules/windows.md`; they are format-level, not
  Windows-specific, so they apply to you too.

---

## 8. CLI surface — must match

```bash
./machine-profile.sh                                    # wizard
./machine-profile.sh --level deep --output . --format all
./machine-profile.sh --level summary --screen
./machine-profile.sh --sections gpu,ai
./machine-profile.sh --skip software,processes
./machine-profile.sh --mask-net --output .
./machine-profile.sh --share-ai --output .
./machine-profile.sh --compare ./host_context_20260801.json --output .
./machine-profile.sh --no-wizard
./machine-profile.sh --help
```

Sections: `system, hardware, gpu, ai, storage, network, accounts, services, processes, software,
containers, security, health, environment`.

**The wizard must never block.** When stdin/stdout is not a TTY — piped, cron, `ssh host 'bash -s'`,
`curl | bash` — or `--no-wizard` is passed, fall back to defaults and print Markdown to stdout with
no prompt. Read wizard input from **`/dev/tty`, not stdin**, or `curl | bash` deadlocks.

User-facing progress goes to **stderr**, so `--screen` keeps stdout clean for piping.

Generate the whole report to a temp buffer, then mask + format + route to the destination. This
avoids partial-write races and makes `--mask-net`/`--share-ai` a single transformation.

**`--share-ai`** is a *selective* alternative to `--mask-net`, for handing the report to an AI
assistant rather than publishing it: keep hostnames, private/LAN IPs (RFC1918, loopback,
link-local, and CGNAT `100.64.0.0/10`), OS/software versions, and general topology; redact public
IPs, MAC addresses, and domain suffixes (`[REDACTED_PUBLIC_IP]`, `[REDACTED_MAC_ADDRESS]`,
`[REDACTED_DOMAIN]`). Implement it as a filter over the **assembled profile object** (jq, walking
known address-bearing fields: `network.*`, `security.externally_bound`, `identity.fqdn`/`domain`) —
**not** a blind text-regex pass over the rendered report. A regex can't tell a public IP from a
same-shaped software version number (e.g. `7.6.5.0`) or a version-string decoy, and it also can't
reach CSV/XLSX, which render from the raw profile object rather than the rendered text. Output
filename is `<hostname>_ai_share_<timestamp>.<ext>` (hostname kept, unlike `--mask-net`). Mutually
exclusive with `--mask-net`. See `machine-profile.ps1`'s `Invoke-AiShareRedactProfile` /
`Protect-AiShareIp` for the reference implementation and `.claude/rules/report-structure.md` for the
exact rules.

---

## 9. Traps already paid for

From the Windows build. Most are not Windows-specific.

| Trap | Rule |
|---|---|
| **Transient state in a structural verdict** | `usable_vram` must not depend on what happens to be running. See §6.2. |
| **One bad field poisons a whole subsystem** | VRAM feeds every AI number. Cross-check it and record `vram_source`. |
| **Generic process names → confident false positives** | Matching a process named `server` claimed a web UI was running. Require a **specific** name, or detect by listening port alone. |
| **Version-string parsing artifacts** | `git --version` → `"Git 2.54.0."` with a trailing dot. Extract with `(\d+\.\d+(?:\.\d+)*)`, and fall back to `"present, version not reported"` rather than emitting junk. |
| **Same device from multiple sources** | Dedupe GPUs on bus ID, disks on serial, NICs on MAC. |
| **Sort before shaping fails on protected rows** | Shape each row inside its own guard *first*, then sort the shaped rows. |
| **A dead daemon hangs the run** | Gate on the socket existing (`/var/run/docker.sock`), and run every external tool under a timeout (`to`). |
| **PATH-invisible tools** | CUDA is routinely installed but not on `PATH`. Check known install locations before declaring absent. **`nvcc` missing must never imply "no GPU"** — driver-level CUDA exists with no toolkit. |
| **Enumerating everything is slow** | Prefer targeted queries. The full package inventory belongs at `deep` only. |
| **Empty-array vs one-null-element** | Shell equivalent: quote your expansions and guard `${arr[@]+"${arr[@]}"}` under `set -u`. |

Bash specifics: `set -uo pipefail` — **never `-e`**, a failing probe must not kill the run.
macOS ships **bash 3.2**: no `${var,,}`, no `declare -A`, no `mapfile`/`readarray`, no
`${arr[@]: -1}`. Target bash-3.2-safe so it runs out of the box. BSD `find`/`sed`/`stat`/`date` take
different flags from GNU — test them rather than assuming.

---

## 10. Verification — the gates

A port is **not** done until all of these pass. Report results honestly; a failing gate is a finding,
not something to work around.

1. **Lint clean.** `shellcheck --severity=warning machine-profile*.sh`. (The PostToolUse hook in
   `.claude/settings.json` runs this automatically on edit. This shellcheck build ignores
   `.shellcheckrc`, so the flag is explicit.)
2. **Runs clean as root and as a normal user.** Unelevated must **degrade with notes**, never error.
3. **Every `--level`**: `summary` ≈ 1 page, `standard`, `deep`. Plus `--sections`, `--skip`.
4. **`--screen` and piped** (`./machine-profile.sh | head`) — must not prompt, must not hang.
5. **`--mask-net`** — output filename is `masked_context_*` with no hostname; grep the artifacts for
   your hostname, IPv4 and MAC. Zero hits.
5b. **`--share-ai`** — output filename is `<hostname>_ai_share_*` (hostname kept). Grep the artifacts
   for your public IP and MAC address: zero hits, replaced with `[REDACTED_PUBLIC_IP]` /
   `[REDACTED_MAC_ADDRESS]`. Then confirm the opposite: your hostname, private/LAN IPs, and a
   software version string (e.g. from the applications list) are all still present, unredacted, in
   every format including CSV/XLSX.
6. **`--compare`** — run twice with a deliberate change between (install a package, mount a share);
   confirm the diff catches it.
7. **JSON contract** — diff your top-level and per-section key sets against §3. **Missing key = bug.**
8. **AI numbers vs ground truth** — the table in §6. Confirm VRAM came from the vendor tool, not a
   fallback.
9. **XLSX opens in Excel/LibreOffice with no repair prompt**, and `1.10` is still `1.10`.
10. **HTML from `file://`** in a real browser: search, collapse, **Ctrl-F into a collapsed section**,
    theme toggle, copy-section, download-JSON, print preview. Zero console errors, zero external
    requests.
11. 🔴 **Secret-safety red-team — mandatory, and the one that actually matters.**

    Plant decoys reachable by your probes:
    ```bash
    mkdir -p ~/.aws && printf 'aws_secret_access_key = AKIAIOSFODNN7EXAMPLE\n' > ~/.aws/credentials
    printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\nDECOYKEYMATERIAL\n' > ~/.ssh/id_rsa_decoy
    printf 'PASSWORD=hunter2\nAPI_KEY=sk-decoy123456789\n' > ~/.env
    printf 'localhost:5432:db:user:decoypgpass\n' > ~/.pgpass
    export MP_DECOY_SECRET=decoy-env-value-9f3a
    ```
    Run at `--level deep --format all`, then grep **every** artifact — `.md`, `.txt`, `.json`,
    `.html`, all CSVs, and the `.xlsx` (unzip it first; it is a ZIP of XML):
    ```bash
    grep -ril 'hunter2\|AKIAIOSFODNN7EXAMPLE\|decoypgpass\|sk-decoy\|decoy-env-value-9f3a\|DECOYKEYMATERIAL' .
    ```
    It must return **nothing**. Only `***REDACTED***` and `present, not read (sensitive)` may appear.
    `MP_DECOY_SECRET` must appear **by name, never by value**. Then delete the decoys.

12. **Docs.** Flip the platform row to ✅ in `README.md`, fill in its usage block, and update the
    playbook in `.claude/rules/` with any new trap you hit — so the next port doesn't rediscover it.

---

## 11. Definition of done

- [ ] `machine-profile.sh` (or `-macos.sh`) emits a `profile.json` whose keys match §3 exactly
- [ ] All six formats render from that JSON, with no platform branching in any renderer
- [ ] All three security layers implemented; red-team gate #11 passes
- [ ] shellcheck clean; runs elevated and not; wizard never blocks
- [ ] AI numbers sanity-check against §6
- [ ] `README.md` row flipped to ✅, usage block filled
- [ ] Platform playbook in `.claude/rules/` updated with anything new you learned
