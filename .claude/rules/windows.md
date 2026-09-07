---
description: Windows script (machine-profile.ps1) playbook — how the PowerShell collector works and the traps that will bite you.
paths:
  - "**/machine-profile.ps1"
  - "**/server-audit.ps1"
---

# Windows playbook — `machine-profile.ps1`

The **reference implementation**. Verified end-to-end on Windows 11 Pro (build 26200), both
PowerShell 5.1 and 7.6, elevated and not. **First read** `.claude/rules/security.md` and
`.claude/rules/report-structure.md`.

The script collects into one canonical `profile.json` and renders every other format from it.
Collectors only fill the profile; renderers only read it.

## Runtime & conventions

- `#requires -Version 5.1`. Must work on **both** Windows PowerShell 5.1 and PowerShell 7+.
- `Set-StrictMode -Version Latest` and `$ErrorActionPreference = 'Continue'` — a failing probe must
  never abort the run.
- **CIM only.** `Get-CimInstance`, never `Get-WmiObject` (under pwsh 7 it is only a slow
  WinPSCompat proxy that spins up a compatibility runspace) and never `wmic.exe` (removed from
  current Windows builds).
- **Probe by cmdlet, never by module name.** `Get-Module -ListAvailable Defender` returns nothing
  under pwsh 7 even though `Get-MpComputerStatus` works fine. Use `Test-HasCommand`.
- Elevation is detected and warned about, never required. Only `Get-BitLockerVolume`,
  `Get-WindowsOptionalFeature -Online` and `Get-Tpm` genuinely need it.
- User-facing messages go to **stderr** (`Write-Msg`) so `-Screen` keeps stdout clean for piping.

## Traps that have already bitten (do not regress these)

| Trap | Rule |
|---|---|
| 🚫 **`Win32_Product`** | **Never enumerate it.** Doing so triggers an MSI consistency check and self-repair for *every installed product* — minutes of runtime, event-log spam, and it can genuinely reconfigure applications. Use the Uninstall registry keys (HKLM + WOW6432Node + HKCU), filtering `SystemComponent`, `ReleaseType` and `ParentKeyName`, or you get thousands of hotfix rows. |
| **`AdapterRAM` lies** | `Win32_VideoController.AdapterRAM` is a 32-bit DWORD and caps at 4 GB — it reported 4 GB for a 12 GB RTX 5070. Resolve VRAM in trust order: `nvidia-smi --query-gpu=memory.total` → registry `HardwareInformation.qwMemorySize` → `AdapterRAM` **with a recorded caveat**. Always store `vram_source`. This single field poisons every AI sizing number if wrong. |
| **Defender ≠ antivirus** | `AntivirusEnabled=False` usually means a *third-party* AV is registered, not that the machine is unprotected. Cross-check `root\SecurityCenter2\AntiVirusProduct`. |
| **`@($null)` is one element** | `@(Invoke-Probe …)` where the probe failed yields a one-element array containing `$null`, which explodes under StrictMode. `Invoke-Probe` therefore uses a **bare `return`** (emits nothing) rather than `return $null`. |
| **`-File` flattens arrays** | Invoked as `pwsh -File script.ps1 -Sections gpu,ai`, the parameter arrives as the single string `"gpu,ai"`. Normalise with `Split-SectionList` (splits on commas, trims, validates). |
| **if-expressions unwrap** | `$x = if (…) { @('one') }` assigns a *string*, not an array, so `.Count` fails. Use `,@('one')` or re-wrap with `@(…)`. |
| **`.CPU` throws on protected processes** | Under 5.1, `Sort-Object -Property CPU` emits one error per protected process (Idle, Secure System, AV agents). Shape rows with per-process `try/catch` **first**, then sort the shaped rows. |
| **`$K:` in strings** | `"**$K:**"` parses as a drive-qualified variable. Use `${K}` or string concatenation. |
| **`wsl -l -v` is UTF-16LE** | Set `StandardOutputEncoding = [Text.Encoding]::Unicode` or you get NUL-riddled strings. |
| **Docker with a dead daemon hangs** | Gate on the named pipe (`\\.\pipe\dockerDesktopLinuxEngine`) existing, and run every external tool through `Invoke-BoundedExe` with a timeout. |
| **PATH-invisible tools** | 7-Zip and CUDA are commonly installed but not on PATH. Check known install locations before declaring absent. `nvcc` missing must **not** imply "no GPU" — driver-level CUDA exists without any toolkit. |
| **`Get-ComputerInfo` is slow** | 5–30 s because it enumerates hotfixes. Use targeted CIM classes instead. |

## Helpers (use these — do not hand-roll)

`Test-HasCommand`, `Test-IsElevated`, `Invoke-Probe` (guarded probe + auto note), `Invoke-BoundedExe`
(external command with timeout), `Protect-Text` / `Protect-Structure` (layer 2), `Test-SensitivePath`
/ `Get-PathPresence` / `Get-SafeContent` / `Get-SafeChildName` (layer 1), `Get-ServiceDetection`
(layer 3), `Add-CollectionNote`, `Format-ByteSize`, `Test-WantSection`, `Test-IsDeep`,
`Invoke-AiShareRedactProfile` / `Protect-AiShareIp` (the `-ShareAI` field-aware redactor — see
`report-structure.md`).

**`Add-CollectionNote` is the graceful-degradation channel.** Anything unavailable must produce a
note, which surfaces in the report's *Coverage* section. A reader must be able to tell *absent* from
*not measured*.

## Native tooling per section

- **System/OS:** `Win32_OperatingSystem`, `Win32_ComputerSystem`, `Get-TimeZone`, registry
  `CurrentVersion` (EditionID, UBR, DisplayVersion), `Confirm-SecureBootUEFI`.
- **Hardware:** `Win32_Processor` (mask ProcessorId), `Win32_PhysicalMemory` **plus
  `Win32_PhysicalMemoryArray.MemoryDevices` to synthesise empty slots**, `Win32_BIOS`,
  `Win32_BaseBoard`, `Win32_SystemEnclosure`, `Win32_Battery`. CPU ISA flags via
  `System.Runtime.Intrinsics.X86.*` `IsSupported` (unavailable on 5.1 — fall back and note it).
- **GPU:** `Win32_VideoController` + `nvidia-smi --query-gpu=…` + the driver-class registry, merged
  with **bootstrap → validate → dedupe**; the same card appears in several sources. Record both the
  WDDM `driver_version` and the vendor `driver_version_vendor`.
- **Storage:** `Get-Disk`, `Get-Volume`, `Get-PhysicalDisk`, `Get-StorageReliabilityCounter`,
  `Get-VirtualDisk`, `Get-PSDrive`.
- **Network:** `Get-NetAdapter`, `Get-NetIPAddress`, `Get-NetTCPConnection -State Listen` joined to
  `Get-Process`, `Get-DnsClientServerAddress`, `Get-NetRoute`, `Get-NetFirewallProfile`.
  **Shares both directions:** `Get-SmbShare` (hosted) and `Get-SmbMapping` + `Get-SmbConnection`
  (mounted, with dialect/encryption/signing). Flag `EnableSMB1Protocol`.
- **Users/Groups:** `Get-LocalUser`, `Get-LocalGroup`, `Get-LocalGroupMember Administrators`,
  `Win32_LoggedOnUser`, `Win32_UserProfile`. **Never** read SAM/SECURITY hives.
- **Services/Tasks:** `Win32_Service`, `Get-ScheduledTask`, Run registry keys (redact values).
- **Packages:** Uninstall registry keys; `Get-AppxPackage` at deep level only; `winget`/`choco`
  versions.
- **Containers:** Docker via the named-pipe gate, `wsl -l -v`, `Get-VM`, kubeconfig **existence only**.
- **Security:** `root\SecurityCenter2\AntiVirusProduct`, `Get-MpComputerStatus`,
  `Get-BitLockerVolume`, `Get-NetFirewallProfile`, UAC `EnableLUA`, `Get-ExecutionPolicy`, `Get-Tpm`.
- **Health:** `Get-WinEvent -FilterHashtable` → **counts only, never message text**.
- **Environment:** `Get-ChildItem Env:` → `.Name` only, **never `.Value`**.

## Windows-specific sensitive paths (already in the denylist)

DPAPI master keys (`%APPDATA%\Microsoft\Protect\*`), Credential Manager / Vault, SAM & SECURITY
hives, `%USERPROFILE%\.ssh`, `*.pfx`, `*.pem`, `*.key`, `*.kdbx`, `unattend.xml` / `sysprep.xml`,
browser credential stores (`Login Data`, `Web Data`, `Local State`) — plus everything in
`security.md`. Registry values that could hold secrets go through `Protect-Text`.

## Output formats

- **JSON** — canonical. `ConvertTo-Json -Depth 12` (5.1 defaults to 2 and will silently truncate).
- **HTML** — `lib/report-template.html` with the profile injected at `__PROFILE_JSON__`. Escape
  `<`, `>` and `&` as `<` / `>` / `&`: the block is inert but the HTML tokenizer still
  scans it, and a literal `</script>` would shred the page.
- **CSV** — per-entity files + `00_summary.csv` + `99_facts.csv`. UTF-8 **with BOM** (Excel mojibakes
  without it), CRLF, delimiter from `(Get-Culture).TextInfo.ListSeparator`. **Neutralise formula
  injection**: prefix `'` to any cell starting with `=`, `+`, `-`, `@`, TAB or CR. Cells carry
  attacker-influenceable strings (app DisplayName, publisher, service paths), so this is a security
  control, not a nicety.
- **XLSX** — hand-rolled OOXML via `System.IO.Compression.ZipFile`, no modules. Traps:
  worksheet child order is schema-enforced (`cols` **before** `sheetData`, `autoFilter` **after**);
  `styles.xml` fill 0 must be `none` and fill 1 must be `gray125`; never `<color theme=…>` without
  shipping `theme1.xml`; strip XML-illegal control chars (`\x00-\x08` etc. appear in real
  DisplayNames); type cells by **column name**, never by sniffing values, or `1.10` becomes `1.1`;
  dispose the archive last (that writes the central directory); `StreamWriter` needs
  `UTF8Encoding($false)` or it emits a BOM inside the part.

## Lint & test

```powershell
Invoke-ScriptAnalyzer -Path machine-profile.ps1 -Severity Warning,Error   # must be clean
```

Then run all of: both engines (`pwsh` and `powershell.exe`), elevated and not, each `-Level`,
`-Sections`/`-Skip`, `-MaskNet`, `-Compare`, `-Screen`, and piped (must not prompt). Open the XLSX in
Excel — **any "repair" prompt is a bug**. Open the HTML from `file://`. Finally run the secret-safety
red-team from `security.md` against *every* artifact, including the `.xlsx`.
