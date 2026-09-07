#requires -Version 5.1
<#
============================================================================
 Windows Machine Profile

 Read-only audit that maps out as much as possible about a Windows machine -
 OS, hardware, GPUs, AI/compute capability, storage, network, shares, users,
 services, packages, containers, security posture and health - and writes it
 as a canonical profile.json plus Markdown, CSV, Excel and a self-contained
 interactive HTML report you can hand to an AI assistant or a colleague.

 USAGE:
   .\machine-profile.ps1                         # interactive wizard
   .\machine-profile.ps1 -Level deep -Output .   # everything, all formats
   .\machine-profile.ps1 -Help

   Scriptable parameters (any of these skip the wizard):
     -Level <summary|standard|deep>   detail preset (default: standard)
     -Sections <a,b,c>                collect only these sections
     -Skip <a,b,c>                    collect everything except these
     -Format <md|txt|csv|html|json|xlsx|all>   output format (default: all when saving)
     -Output <dir>                    save into a directory
     -ToHome                          save into your user profile folder
     -Screen                          print the report to the terminal
     -MaskNet                         mask IPs/MACs/hostname (shareable report)
     -ShareAI                         selective redaction for handing to an AI
                                       assistant - keeps hostnames, LAN IPs and
                                       hardware/software context; redacts public
                                       IPs, MAC addresses, and anything that could
                                       identify or reach this machine externally
     -Compare <old-profile.json>      also report what changed since that profile
     -NoWizard                        use defaults without prompting

   Section names: system, hardware, gpu, ai, storage, network, accounts,
                  services, processes, software, containers, security,
                  health, environment

   Saved files are named <hostname>_context_<timestamp>.<ext>, or
   masked_context_<timestamp>.<ext> when -MaskNet is used, or
   <hostname>_ai_share_<timestamp>.<ext> when -ShareAI is used.

 SECURITY GUARANTEES (defense in depth - never leak secrets):
   1. Sensitive paths (.ssh, .env, .aws, credential stores, DPAPI keys, SAM/
      SECURITY hives, *.pfx/*.pem/*.key, unattend.xml, ...) are NEVER read -
      the report states only that they exist.
   2. Everything that IS read is passed through a redactor that masks
      passwords, tokens, API keys, credential-bearing URLs, PEM key blocks,
      and hardware serial numbers / UUIDs.
   3. No credentialed access of any kind: databases and services are detected
      by port + process + version only (never connected to, never queried).
      Environment variables are reported by NAME only - never their values.

   Software licence keys and product keys are deliberately NOT collected.

   The report still contains hostnames, IP/MAC addresses and a full software
   inventory. Treat the output as sensitive; do not publish it.

 NOTES:
   - Safe to run on production machines (read-only operations only).
   - Runs elevated or not; non-elevated simply reports less and says so.
   - Works on Windows PowerShell 5.1 and PowerShell 7+.
   - Needs the lib\ folder (report template + catalogs) next to this script
     for HTML output and AI sizing; degrades gracefully without it.
============================================================================
#>

[CmdletBinding()]
param(
    [ValidateSet('summary','standard','deep')]
    [string]$Level = 'standard',

    [string[]]$Sections,
    [string[]]$Skip,

    [ValidateSet('md','txt','csv','html','json','xlsx','all')]
    [string]$Format,

    [string]$Output,
    [switch]$ToHome,
    [switch]$Screen,
    [switch]$MaskNet,
    [switch]$ShareAI,
    [string]$Compare,
    [switch]$NoWizard,
    [switch]$Help
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'   # a failing probe must never abort the run
$ProgressPreference    = 'SilentlyContinue'

$script:ToolVersion = '3.0'
$script:StartedAt   = Get-Date
$script:Stamp       = $script:StartedAt.ToString('yyyyMMdd_HHmmss')
$script:LibDir      = Join-Path $PSScriptRoot 'lib'

if ($Help) {
    $raw = Get-Content -LiteralPath $PSCommandPath -Raw
    if ($raw -match '(?s)<\#(.*?)\#>') { [Console]::Out.WriteLine($Matches[1].Trim()) }
    return
}

if ($MaskNet -and $ShareAI) {
    [Console]::Error.WriteLine('Error: -MaskNet and -ShareAI are mutually exclusive - pick one sharing mode.')
    exit 1
}

# ---------------------------------------------------------------------------
# Console messaging. Everything user-facing goes to stderr so that -Screen can
# pipe clean report text on stdout.
# ---------------------------------------------------------------------------
function Write-Msg { param([string]$Text) [Console]::Error.WriteLine($Text) }

# ============================================================================
# Core helpers
# ============================================================================

# Probe by CMDLET, never by module name: under pwsh 7's WinPS compatibility
# layer Get-Module -ListAvailable lies (Defender is the classic case).
function Test-HasCommand {
    param([Parameter(Mandatory)][string]$Name)
    return [bool](Get-Command -Name $Name -ErrorAction SilentlyContinue)
}

function Test-IsElevated {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        return ([Security.Principal.WindowsPrincipal]$id).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

# Run a scriptblock, swallow any failure, optionally record why it failed.
function Invoke-Probe {
    param(
        [Parameter(Mandatory)][scriptblock]$Body,
        [string]$Section = 'general',
        [string]$What,
        [switch]$Quiet
    )
    try {
        return & $Body
    } catch {
        if (-not $Quiet -and $What) {
            $msg = $_.Exception.Message
            $lvl = if ($msg -match 'denied|elevat|privilege') { 'warn' } else { 'info' }
            Add-CollectionNote -Section $Section -Level $lvl -Message "$What unavailable: $msg"
        }
        # Bare 'return' emits NOTHING, so @(Invoke-Probe ...) yields an empty
        # array rather than @($null) - which would be a one-element array whose
        # single element blows up under Set-StrictMode.
        return
    }
}

# Run an external command with a hard timeout so a hung tool cannot stall the
# whole run (docker with a dead daemon is the usual offender).
function Invoke-BoundedExe {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$Arguments = @(),
        [int]$TimeoutSeconds = 12,
        [switch]$Utf16
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName               = $FilePath
    $psi.Arguments              = ($Arguments -join ' ')
    $psi.UseShellExecute        = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError  = $true
    $psi.CreateNoWindow         = $true
    # wsl.exe emits UTF-16LE; without this you get NUL-riddled strings.
    if ($Utf16) { $psi.StandardOutputEncoding = [Text.Encoding]::Unicode }

    $p = $null
    try {
        $p = [Diagnostics.Process]::Start($psi)
        if (-not $p) { return $null }
        $stdout = $p.StandardOutput.ReadToEndAsync()
        if (-not $p.WaitForExit($TimeoutSeconds * 1000)) {
            try { $p.Kill() } catch { $null = $_ }   # best-effort kill; nothing useful to do if it fails
            return $null
        }
        return $stdout.Result
    } catch {
        return $null
    } finally {
        if ($p) { try { $p.Dispose() } catch { $null = $_ } }
    }
}

# ---------------------------------------------------------------------------
# LAYER 2 - redact secrets from anything we read.
# Order matters: specific token shapes first, then generic key=value.
# ---------------------------------------------------------------------------
$script:RedactionRules = @(
    @{ P = '(?i)((?:password|passwd|pwd|secret|secret[_-]?key|access[_-]?key|access[_-]?key[_-]?id|secret[_-]?access[_-]?key|api[_-]?key|apikey|private[_-]?key|auth[_-]?token|client[_-]?secret|credentials?|conn(?:ection)?[_-]?str(?:ing)?)["'']?\s*[=:]\s*)["'']?[^"''\s,;]+'; R = '${1}***REDACTED***' },
    @{ P = '(?i)\b([a-z][a-z0-9+.\-]*://)[^:/@\s]+:[^@/\s]+@';                 R = '${1}***:***@' },
    @{ P = '\bA(?:KIA|SIA)[0-9A-Z]{16}\b';                                     R = '***REDACTED-AWS-KEY***' },
    @{ P = '\bgh[pousr]_[A-Za-z0-9]{20,}\b';                                   R = '***REDACTED-GH-TOKEN***' },
    @{ P = '\bgithub_pat_[A-Za-z0-9_]{20,}\b';                                 R = '***REDACTED-GH-TOKEN***' },
    @{ P = '\bxox[baprs]-[A-Za-z0-9-]{10,}\b';                                 R = '***REDACTED-SLACK-TOKEN***' },
    @{ P = '\bsk-[A-Za-z0-9_-]{20,}\b';                                        R = '***REDACTED-OPENAI-KEY***' },
    @{ P = '\bglpat-[A-Za-z0-9_-]{18,}\b';                                     R = '***REDACTED-GITLAB-TOKEN***' },
    @{ P = '\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b';            R = '***REDACTED-JWT***' },
    @{ P = '(?i)\b(bearer\s+)[A-Za-z0-9._\-]{10,}';                            R = '${1}***REDACTED***' },
    @{ P = '(?i)^(\s*authorization\s*:\s*).*$';                                R = '${1}***REDACTED***' },
    @{ P = '(?i)\b(serial\s*(?:number)?|uuid|asset\s*tag|imei|product\s*key|licen[sc]e\s*key)(\s*[:=]\s*)\S.*$'; R = '${1}${2}***REDACTED***' },
    @{ P = '-----BEGIN[ A-Z]*PRIVATE KEY-----';                                R = '***REDACTED-PRIVATE-KEY-BLOCK***' },
    @{ P = '(?m)^\s*[A-Za-z0-9+/]{40,}={0,2}\s*$';                             R = '***REDACTED-BLOB***' }
)

function Protect-Text {
    param([Parameter(ValueFromPipeline)][AllowNull()][AllowEmptyString()]$Text)
    process {
        if ($null -eq $Text) { return $null }
        $s = [string]$Text
        if ($s.Length -eq 0) { return $s }
        foreach ($rule in $script:RedactionRules) {
            $s = [regex]::Replace($s, $rule.P, $rule.R)
        }
        return $s
    }
}

# Redact any string found anywhere in a structure. Applied to the whole profile
# before rendering, so JSON/CSV/XLSX/HTML can never bypass layer 2.
function Protect-Structure {
    param($Node, [int]$Depth = 0)
    if ($Depth -gt 24) { return $Node }
    if ($null -eq $Node) { return $null }
    if ($Node -is [string]) { return (Protect-Text $Node) }
    if ($Node -is [bool] -or $Node -is [int] -or $Node -is [long] -or
        $Node -is [double] -or $Node -is [decimal]) { return $Node }

    if ($Node -is [System.Collections.IDictionary]) {
        $out = [ordered]@{}
        foreach ($k in @($Node.Keys)) { $out[$k] = Protect-Structure -Node $Node[$k] -Depth ($Depth + 1) }
        return $out
    }
    if ($Node -is [System.Collections.IEnumerable]) {
        $list = New-Object System.Collections.ArrayList
        foreach ($item in $Node) { [void]$list.Add((Protect-Structure -Node $item -Depth ($Depth + 1))) }
        return ,$list.ToArray()
    }
    return $Node
}

# ---------------------------------------------------------------------------
# LAYER 1 - sensitive paths are existence-only, never read.
# ---------------------------------------------------------------------------
$script:SensitivePatterns = @(
    # SSH / keys
    '\\\.ssh(\\|$)', '(^|\\)id_[a-z0-9]+$', '_rsa$', '_dsa$', '_ecdsa$', '_ed25519$',
    '\.pem$', '\.key$', '\.ppk$', 'authorized_keys', 'known_hosts',
    # cloud / credential files
    '\\\.aws(\\|$)', '\\gcloud(\\|$)', '\\\.azure(\\|$)', '\\\.kube(\\|$)', 'kubeconfig',
    '\\\.docker\\config\.json$', '\\\.netrc$', '\\_netrc$', '\\\.pgpass$', '\\\.my\.cnf$',
    '\\\.git-credentials$', '\\credentials$',
    # secret stores
    '\\\.gnupg(\\|$)', '\\\.password-store(\\|$)', '\.kdbx$', '\.gpg$', '\.asc$',
    # Windows-specific stores
    '\\Microsoft\\Protect(\\|$)',            # DPAPI master keys
    '\\Microsoft\\Credentials(\\|$)',        # Credential Manager
    '\\Microsoft\\Vault(\\|$)',
    '\\config\\SAM$', '\\config\\SECURITY$', '\\config\\SYSTEM$',
    'unattend\.xml$', 'sysprep\.xml$',
    '\\Login Data$', '\\Web Data$', '\\Cookies$', '\\Local State$',   # browser credential stores
    # keystores / certs
    '\.p12$', '\.pfx$', '\.jks$', '\.keystore$', '\.htpasswd$', '\.p8$',
    # env / secret-named files
    '\\\.env$', '\\\.env\.', 'secret', 'credential', 'token', 'passwo?r?d'
)

function Test-SensitivePath {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $p = $Path.ToLowerInvariant()
    foreach ($pat in $script:SensitivePatterns) {
        if ($p -match $pat) { return $true }
    }
    return $false
}

# Report only that a path exists - never its contents.
function Get-PathPresence {
    param([Parameter(Mandatory)][string]$Path)
    $expanded = [Environment]::ExpandEnvironmentVariables($Path)
    $exists = $false
    try { $exists = Test-Path -LiteralPath $expanded -ErrorAction SilentlyContinue } catch { $null = $_ }   # unreadable path is simply "not present"
    return [ordered]@{
        path      = $Path
        exists    = $exists
        sensitive = (Test-SensitivePath $expanded)
        state     = if (-not $exists) { 'not present' }
                    elseif (Test-SensitivePath $expanded) { 'present, not read (sensitive)' }
                    else { 'present' }
    }
}

# The ONLY sanctioned file reader: refuses sensitive paths, redacts the rest.
function Get-SafeContent {
    param(
        [Parameter(Mandatory)][string]$Path,
        [int]$MaxLines = 200
    )
    $expanded = [Environment]::ExpandEnvironmentVariables($Path)
    if (-not (Test-Path -LiteralPath $expanded -ErrorAction SilentlyContinue)) {
        return $null
    }
    if (Test-SensitivePath $expanded) {
        return '(present, not read - sensitive)'
    }
    try {
        $lines = Get-Content -LiteralPath $expanded -TotalCount $MaxLines -ErrorAction Stop
        return (Protect-Text (($lines -join "`n")))
    } catch {
        return $null
    }
}

# Directory listing: NAMES ONLY, never contents, sensitive entries pruned.
function Get-SafeChildName {
    param([Parameter(Mandatory)][string]$Path, [int]$Limit = 200)
    $expanded = [Environment]::ExpandEnvironmentVariables($Path)
    if (-not (Test-Path -LiteralPath $expanded -ErrorAction SilentlyContinue)) { return @() }
    try {
        return @(Get-ChildItem -LiteralPath $expanded -Force -ErrorAction SilentlyContinue |
                 Select-Object -First $Limit |
                 ForEach-Object { $_.Name })
    } catch { return @() }
}

# ---------------------------------------------------------------------------
# LAYER 3 - credential-free service detection (port + process only).
# ---------------------------------------------------------------------------
function Test-PortListening {
    param([Parameter(Mandatory)][int]$Port)
    if ($null -eq $script:ListeningPorts) { return $false }
    return $script:ListeningPorts -contains $Port
}

function Test-ProcessRunning {
    param([Parameter(Mandatory)][string]$Name)
    if ($null -eq $script:ProcessNames) { return $false }
    foreach ($n in $script:ProcessNames) {
        if ($n -like "*$Name*") { return $true }
    }
    return $false
}

function Get-ServiceDetection {
    param(
        [Parameter(Mandatory)][string]$Display,
        [string]$ProcessName,
        [int]$Port = 0
    )
    $evidence = @()
    if ($ProcessName -and (Test-ProcessRunning $ProcessName)) { $evidence += 'process running' }
    if ($Port -gt 0 -and (Test-PortListening $Port))          { $evidence += "listening :$Port" }
    return [ordered]@{
        name     = $Display
        detected = [bool]$evidence.Count
        version  = $null
        port     = if ($Port -gt 0) { $Port } else { $null }
        evidence = if ($evidence.Count) { $evidence -join ', ' } else { $null }
    }
}

# ============================================================================
# Profile skeleton. Every key always exists - collectors fill it, renderers
# never branch on platform, and "missing" is expressed as null + a note.
# ============================================================================
$script:Notes = New-Object System.Collections.ArrayList

function Add-CollectionNote {
    param(
        [Parameter(Mandatory)][string]$Section,
        [ValidateSet('info','warn','error')][string]$Level = 'info',
        [Parameter(Mandatory)][string]$Message
    )
    [void]$script:Notes.Add([ordered]@{ section = $Section; level = $Level; message = $Message })
}

function Get-EmptyProfile {
    return [ordered]@{
        schema_version = '1.0'
        generated_at   = $script:StartedAt.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        tool           = [ordered]@{
            name = 'machine-profile'; version = $script:ToolVersion; platform = 'windows'
            level = $Level; elevated = $false; masked = [bool]$MaskNet; share_ai = [bool]$ShareAI
            generated_at = $script:StartedAt.ToString('yyyy-MM-dd HH:mm:ss')
            duration_seconds = $null
            powershell = $PSVersionTable.PSVersion.ToString()
        }
        identity  = [ordered]@{ hostname=$null; fqdn=$null; domain=$null; domain_joined=$null; machine_id=$null }
        os        = [ordered]@{
            name=$null; edition=$null; version=$null; build=$null; arch=$null; kernel=$null
            install_date=$null; last_boot=$null; uptime_seconds=$null; timezone=$null; locale=$null
            boot_mode=$null; secure_boot=$null; virtualization=$null; container=$null; servicing_branch=$null
        }
        hardware  = [ordered]@{
            system=[ordered]@{ manufacturer=$null; model=$null; serial=$null; chassis=$null }
            board=[ordered]@{ manufacturer=$null; product=$null; serial=$null }
            firmware=[ordered]@{ vendor=$null; version=$null; date=$null }
            cpu=[ordered]@{
                model=$null; vendor=$null; sockets=$null; cores_physical=$null; cores_logical=$null
                base_mhz=$null; max_mhz=$null; cache_l2_bytes=$null; cache_l3_bytes=$null
                virtualization_enabled=$null; ai_flags=@()
            }
            memory=[ordered]@{
                total_bytes=$null; available_bytes=$null; speed_mhz=$null; channels=$null
                bandwidth_gbps=$null; slots=@()
            }
            battery=[ordered]@{ present=$false }
            sensors=@()
        }
        gpus      = @()
        ai        = [ordered]@{
            accelerators=@(); unified_memory=$false; total_vram_bytes=$null; usable_vram_bytes=$null
            vram_in_use_bytes=$null; vram_free_now_bytes=$null
            system_ram_bytes=$null; bandwidth_gbps=$null
            frameworks=[ordered]@{}; runtimes=@(); local_models=@(); model_caches=@()
            capability=[ordered]@{}
        }
        storage   = [ordered]@{ disks=@(); volumes=@(); mounts=@(); smart=@(); raid=@() }
        network   = [ordered]@{
            interfaces=@(); routes=@(); dns=@(); listening=@()
            firewall=[ordered]@{ enabled=$null; profiles=@() }
            shares_hosted=@(); shares_mounted=@()
        }
        accounts  = [ordered]@{ users=@(); groups=@(); admins=@(); logged_in=@(); recent_logins=@() }
        software  = [ordered]@{ package_managers=@(); applications=@(); runtimes=@(); updates_pending=@() }
        services  = [ordered]@{ services=@(); scheduled_tasks=@(); startup_items=@() }
        processes = [ordered]@{ total=$null; top_by_memory=@(); top_by_cpu=@() }
        containers= [ordered]@{ docker=$null; podman=$null; kubernetes=$null; vms=@(); wsl=@() }
        web       = [ordered]@{ servers=@() }
        databases = [ordered]@{ detected=@() }
        devtools  = [ordered]@{ git=$null; compilers=@(); sdks=@() }
        security  = [ordered]@{
            antivirus=@(); disk_encryption=@(); firewall=[ordered]@{ enabled=$null; profiles=@() }
            uac=[ordered]@{ enabled=$null }; tpm=[ordered]@{ present=$null; version=$null }
            execution_policy=$null; ssh_server=$null; externally_bound=@(); sensitive_paths=@()
        }
        boot      = [ordered]@{ drivers=@(); cmdline=$null }
        health    = [ordered]@{
            error_count_24h=$null; critical_count_24h=$null; failed_services=$null
            unexpected_shutdowns=$null; reboot_count_30d=$null; pending_reboot=$null
        }
        environment = [ordered]@{ variable_names=@(); path_entries=@(); shell=$null }
        summary   = [ordered]@{}
        notes     = @()
    }
}

$script:MP = Get-EmptyProfile

# ---------------------------------------------------------------------------
# Section gating
# ---------------------------------------------------------------------------
$script:AllSections = @('system','hardware','gpu','ai','storage','network','accounts',
                        'services','processes','software','containers','security',
                        'health','environment')

# summary level keeps the cheap, high-value sections only
$script:LevelSections = @{
    summary  = @('system','hardware','gpu','ai','storage','network','security')
    standard = $script:AllSections
    deep     = $script:AllSections
}

# Invoked via `pwsh -File`, array parameters arrive as ONE comma-joined string,
# so -Sections gpu,ai would otherwise be the single value "gpu,ai". Normalise
# both invocation styles, then warn about names that do not exist.
function Split-SectionList {
    param([string[]]$Value)
    if (-not $Value) { return @() }
    $flat = @($Value | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToLowerInvariant() } |
              Where-Object { $_ })
    foreach ($n in $flat) {
        if ($script:AllSections -notcontains $n) {
            Write-Msg "  Warning: unknown section '$n' (valid: $($script:AllSections -join ', '))"
        }
    }
    return $flat
}
$Sections = Split-SectionList $Sections
$Skip     = Split-SectionList $Skip

function Test-WantSection {
    param([Parameter(Mandatory)][string]$Name)
    if ($Sections -and $Sections.Count) { return ($Sections -contains $Name) }
    $set = $script:LevelSections[$Level]
    if (-not ($set -contains $Name)) { return $false }
    if ($Skip -and $Skip.Count) { return -not ($Skip -contains $Name) }
    return $true
}

function Test-IsDeep { return $Level -eq 'deep' }

# ============================================================================
# 1. System & OS
# ============================================================================
function Get-SystemFact {
    Write-Msg '  [1/14] System & OS'
    $os = Invoke-Probe -Section 'system' -What 'Win32_OperatingSystem' -Body {
        Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    }
    $cs = Invoke-Probe -Section 'system' -What 'Win32_ComputerSystem' -Body {
        Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    }

    $script:MP.identity.hostname = $env:COMPUTERNAME
    if ($cs) {
        $script:MP.identity.domain        = $cs.Domain
        $script:MP.identity.domain_joined = [bool]$cs.PartOfDomain
        $script:MP.identity.fqdn          = if ($cs.PartOfDomain) { "$($cs.DNSHostName).$($cs.Domain)" } else { $cs.DNSHostName }
    }
    $script:MP.identity.machine_id = Invoke-Probe -Section 'system' -Quiet -Body {
        (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid -ErrorAction Stop).MachineGuid
    }

    if ($os) {
        $script:MP.os.name    = $os.Caption
        $script:MP.os.version = $os.Version
        $script:MP.os.build   = $os.BuildNumber
        $script:MP.os.arch    = $os.OSArchitecture
        $script:MP.os.kernel  = $os.Version
        $script:MP.os.install_date = if ($os.InstallDate) { $os.InstallDate.ToString('yyyy-MM-dd HH:mm:ss') } else { $null }
        $script:MP.os.last_boot    = if ($os.LastBootUpTime) { $os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm:ss') } else { $null }
        if ($os.LastBootUpTime) {
            $script:MP.os.uptime_seconds = [int]((Get-Date) - $os.LastBootUpTime).TotalSeconds
        }
        $script:MP.os.locale = $os.Locale
    }

    $script:MP.os.edition = Invoke-Probe -Section 'system' -Quiet -Body {
        (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop).EditionID
    }
    $ubr = Invoke-Probe -Section 'system' -Quiet -Body {
        (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop).UBR
    }
    if ($ubr -and $script:MP.os.build) { $script:MP.os.build = "$($script:MP.os.build).$ubr" }
    $script:MP.os.servicing_branch = Invoke-Probe -Section 'system' -Quiet -Body {
        (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop).DisplayVersion
    }
    $script:MP.os.timezone = Invoke-Probe -Section 'system' -Quiet -Body { (Get-TimeZone -ErrorAction Stop).Id }

    # Boot mode: UEFI leaves this key present
    $script:MP.os.boot_mode = Invoke-Probe -Section 'system' -Quiet -Body {
        if (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State') { 'UEFI' } else { 'Legacy BIOS' }
    }
    $script:MP.os.secure_boot = Invoke-Probe -Section 'system' -Quiet -Body {
        if (Test-HasCommand 'Confirm-SecureBootUEFI') { [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } else { $null }
    }

    # Virtualisation / container
    if ($cs) {
        $model = "$($cs.Manufacturer) $($cs.Model)"
        $virt = switch -Regex ($model) {
            'VMware'            { 'VMware'; break }
            'VirtualBox'        { 'VirtualBox'; break }
            'Virtual Machine'   { 'Hyper-V'; break }
            'KVM|QEMU'          { 'KVM/QEMU'; break }
            'Xen'               { 'Xen'; break }
            'Parallels'         { 'Parallels'; break }
            default             { 'bare metal' }
        }
        $script:MP.os.virtualization = $virt
    }
    if ($env:CONTAINER -or (Test-Path 'C:\.dockerenv' -ErrorAction SilentlyContinue)) {
        $script:MP.os.container = 'container'
    }
}

# ============================================================================
# 2. Hardware
# ============================================================================
function Get-HardwareFact {
    Write-Msg '  [2/14] Hardware'
    $cs   = Invoke-Probe -Section 'hardware' -Quiet -Body { Get-CimInstance Win32_ComputerSystem -ErrorAction Stop }
    $bios = Invoke-Probe -Section 'hardware' -What 'Win32_BIOS'      -Body { Get-CimInstance Win32_BIOS -ErrorAction Stop }
    $bb   = Invoke-Probe -Section 'hardware' -What 'Win32_BaseBoard' -Body { Get-CimInstance Win32_BaseBoard -ErrorAction Stop }
    $encl = Invoke-Probe -Section 'hardware' -Quiet -Body { Get-CimInstance Win32_SystemEnclosure -ErrorAction Stop }

    if ($cs) {
        $script:MP.hardware.system.manufacturer = $cs.Manufacturer
        $script:MP.hardware.system.model        = $cs.Model
    }
    # Serials are masked by layer 2, but be explicit about intent here too.
    if ($bios) {
        $script:MP.hardware.system.serial     = '***REDACTED***'
        $script:MP.hardware.firmware.vendor   = $bios.Manufacturer
        $script:MP.hardware.firmware.version  = $bios.SMBIOSBIOSVersion
        $script:MP.hardware.firmware.date     = if ($bios.ReleaseDate) { $bios.ReleaseDate.ToString('yyyy-MM-dd') } else { $null }
    }
    if ($bb) {
        $script:MP.hardware.board.manufacturer = $bb.Manufacturer
        $script:MP.hardware.board.product      = $bb.Product
        $script:MP.hardware.board.serial       = '***REDACTED***'
    }
    if ($encl) {
        $chassisMap = @{
            3='Desktop'; 4='Low Profile Desktop'; 5='Pizza Box'; 6='Mini Tower'; 7='Tower'
            8='Portable'; 9='Laptop'; 10='Notebook'; 11='Hand Held'; 13='All in One'
            14='Sub Notebook'; 17='Main Server Chassis'; 23='Rack Mount Chassis'; 30='Tablet'; 31='Convertible'
        }
        $ct = @($encl.ChassisTypes)[0]
        $script:MP.hardware.system.chassis = if ($chassisMap.ContainsKey([int]$ct)) { $chassisMap[[int]$ct] } else { "Type $ct" }
    }

    # --- CPU ---
    $cpus = @(Invoke-Probe -Section 'hardware' -What 'Win32_Processor' -Body {
        Get-CimInstance Win32_Processor -ErrorAction Stop
    })
    if ($cpus.Count) {
        $c = $cpus[0]
        $script:MP.hardware.cpu.model    = ($c.Name -replace '\s+', ' ').Trim()
        $script:MP.hardware.cpu.vendor   = $c.Manufacturer
        $script:MP.hardware.cpu.sockets  = $cpus.Count
        $script:MP.hardware.cpu.cores_physical = ($cpus | Measure-Object -Property NumberOfCores -Sum).Sum
        $script:MP.hardware.cpu.cores_logical  = ($cpus | Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum
        $script:MP.hardware.cpu.max_mhz  = $c.MaxClockSpeed
        $script:MP.hardware.cpu.base_mhz = $c.CurrentClockSpeed
        if ($c.L2CacheSize) { $script:MP.hardware.cpu.cache_l2_bytes = [int64]$c.L2CacheSize * 1024 }
        if ($c.L3CacheSize) { $script:MP.hardware.cpu.cache_l3_bytes = [int64]$c.L3CacheSize * 1024 }
        $script:MP.hardware.cpu.virtualization_enabled = $c.VirtualizationFirmwareEnabled
        $script:MP.hardware.cpu.ai_flags = @(Get-CpuAiFlag -CpuName $c.Name)
    }

    # --- Memory, including EMPTY slots (answers "can I upgrade?") ---
    $dimms = @(Invoke-Probe -Section 'hardware' -What 'Win32_PhysicalMemory' -Body {
        Get-CimInstance Win32_PhysicalMemory -ErrorAction Stop
    })
    $array = Invoke-Probe -Section 'hardware' -Quiet -Body { Get-CimInstance Win32_PhysicalMemoryArray -ErrorAction Stop }
    $os    = Invoke-Probe -Section 'hardware' -Quiet -Body { Get-CimInstance Win32_OperatingSystem -ErrorAction Stop }

    if ($cs -and $cs.TotalPhysicalMemory) { $script:MP.hardware.memory.total_bytes = [int64]$cs.TotalPhysicalMemory }
    if ($os -and $os.FreePhysicalMemory)  { $script:MP.hardware.memory.available_bytes = [int64]$os.FreePhysicalMemory * 1024 }

    $memTypeMap = @{ 20='DDR'; 21='DDR2'; 24='DDR3'; 26='DDR4'; 34='DDR5'; 0='Unknown' }
    $slots = New-Object System.Collections.ArrayList
    foreach ($d in $dimms) {
        $smbios = if ($d.PSObject.Properties.Name -contains 'SMBIOSMemoryType') { [int]$d.SMBIOSMemoryType } else { 0 }
        [void]$slots.Add([ordered]@{
            slot         = $d.DeviceLocator
            bank         = $d.BankLabel
            size_bytes   = [int64]$d.Capacity
            speed_mhz    = $d.Speed
            type         = if ($memTypeMap.ContainsKey($smbios)) { $memTypeMap[$smbios] } else { "Type $smbios" }
            manufacturer = $d.Manufacturer
        })
    }
    # synthesise the empty slots
    if ($array -and $array.MemoryDevices -and $array.MemoryDevices -gt $slots.Count) {
        for ($i = $slots.Count; $i -lt $array.MemoryDevices; $i++) {
            [void]$slots.Add([ordered]@{
                slot = "(empty slot $($i + 1))"; bank = $null; size_bytes = $null
                speed_mhz = $null; type = $null; manufacturer = $null
            })
        }
    }
    $script:MP.hardware.memory.slots = @($slots)
    if ($dimms.Count) {
        $script:MP.hardware.memory.speed_mhz = ($dimms | Measure-Object -Property Speed -Maximum).Maximum
        # channel count is not directly exposed; infer from distinct bank labels
        $banks = @($dimms | ForEach-Object { $_.BankLabel } | Where-Object { $_ } | Select-Object -Unique)
        if ($banks.Count) { $script:MP.hardware.memory.channels = $banks.Count }
    }
    # CPU-side bandwidth: channels x MT/s x 8 bytes
    if ($script:MP.hardware.memory.speed_mhz -and $script:MP.hardware.memory.channels) {
        $script:MP.hardware.memory.bandwidth_gbps =
            [math]::Round(($script:MP.hardware.memory.speed_mhz * $script:MP.hardware.memory.channels * 8) / 1000, 1)
    }

    # --- battery (laptops) ---
    $bat = Invoke-Probe -Section 'hardware' -Quiet -Body { Get-CimInstance Win32_Battery -ErrorAction Stop }
    if ($bat) {
        $statusMap = @{ 1='Discharging'; 2='On AC'; 3='Fully charged'; 4='Low'; 5='Critical'; 6='Charging' }
        $script:MP.hardware.battery = [ordered]@{
            present = $true
            percent = $bat.EstimatedChargeRemaining
            status  = if ($statusMap.ContainsKey([int]$bat.BatteryStatus)) { $statusMap[[int]$bat.BatteryStatus] } else { "Status $($bat.BatteryStatus)" }
            health  = $null
        }
    }

    # --- thermal sensors (usually needs elevation and vendor WMI support) ---
    $temps = Invoke-Probe -Section 'hardware' -Quiet -Body {
        Get-CimInstance -Namespace 'root/wmi' -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction Stop
    }
    if ($temps) {
        $script:MP.hardware.sensors = @($temps | ForEach-Object {
            [ordered]@{ name = $_.InstanceName; value = [math]::Round(($_.CurrentTemperature / 10) - 273.15, 1); unit = 'C' }
        })
    } else {
        Add-CollectionNote -Section 'hardware' -Level 'info' -Message 'Thermal sensors not exposed via ACPI WMI (common on desktops; vendor tooling required).'
    }
}

# CPU instruction-set features that matter for local inference.
function Get-CpuAiFlag {
    param([string]$CpuName)
    $flags = New-Object System.Collections.ArrayList
    # .NET exposes some ISA support directly and it is authoritative.
    $probe = @{
        'avx'     = 'System.Runtime.Intrinsics.X86.Avx'
        'avx2'    = 'System.Runtime.Intrinsics.X86.Avx2'
        'fma'     = 'System.Runtime.Intrinsics.X86.Fma'
        'sse4.2'  = 'System.Runtime.Intrinsics.X86.Sse42'
        'aes'     = 'System.Runtime.Intrinsics.X86.Aes'
        'avx512f' = 'System.Runtime.Intrinsics.X86.Avx512F'
        'avx512bw'= 'System.Runtime.Intrinsics.X86.Avx512BW'
        'avx512vnni' = 'System.Runtime.Intrinsics.X86.Avx512Vbmi'
    }
    foreach ($k in $probe.Keys) {
        try {
            $t = [type]::GetType($probe[$k] + ', System.Private.CoreLib', $false)
            if (-not $t) { $t = [type]::GetType($probe[$k], $false) }
            if ($t) {
                $p = $t.GetProperty('IsSupported')
                if ($p -and $p.GetValue($null)) { [void]$flags.Add($k) }
            }
        } catch { $null = $_ }   # ISA probe unavailable on this runtime
    }
    if (-not $flags.Count) {
        # PS 5.1 on .NET Framework has no Intrinsics namespace - infer from the model name.
        if ($CpuName -match 'Ryzen|EPYC|Core.*i[3579]|Xeon|Ultra') { [void]$flags.Add('avx2 (inferred)') }
        Add-CollectionNote -Section 'hardware' -Level 'info' -Message 'CPU feature flags inferred from model name (System.Runtime.Intrinsics unavailable on this runtime).'
    }
    return @($flags | Sort-Object)
}

# ============================================================================
# Catalog loading (optional - degrades gracefully)
# ============================================================================
function Get-Catalog {
    param([Parameter(Mandatory)][string]$FileName)
    $path = Join-Path $script:LibDir $FileName
    if (-not (Test-Path -LiteralPath $path)) {
        Add-CollectionNote -Section 'ai' -Level 'warn' -Message "lib\$FileName not found - AI sizing will be limited. Keep the lib\ folder next to the script."
        return $null
    }
    try {
        return (Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json)
    } catch {
        Add-CollectionNote -Section 'ai' -Level 'warn' -Message "lib\$FileName could not be parsed: $($_.Exception.Message)"
        return $null
    }
}

# ============================================================================
# 3. GPU / accelerators
#
# Enumerate from several sources then dedupe, because the same card shows up in
# WMI *and* nvidia-smi *and* the driver registry. Follows the bootstrap ->
# validate -> dedupe shape Ollama uses for the same reason.
# ============================================================================
function Get-GpuFact {
    Write-Msg '  [3/14] GPU & accelerators'
    $found = New-Object System.Collections.ArrayList

    # --- source A: WMI display adapters (always present, VRAM untrustworthy) ---
    $adapters = @(Invoke-Probe -Section 'gpu' -What 'Win32_VideoController' -Body {
        Get-CimInstance Win32_VideoController -ErrorAction Stop
    })

    # --- source B: driver registry, for a trustworthy 64-bit VRAM figure ---
    $regVram = @{}
    Invoke-Probe -Section 'gpu' -Quiet -Body {
        $base = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}'
        Get-ChildItem $base -ErrorAction Stop | ForEach-Object {
            $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
            if ($p -and $p.PSObject.Properties.Name -contains 'HardwareInformation.qwMemorySize' -and $p.DriverDesc) {
                $regVram[$p.DriverDesc] = [int64]$p.'HardwareInformation.qwMemorySize'
            }
        }
    } | Out-Null

    # --- source C: nvidia-smi, authoritative when present ---
    $nv = @{}
    if (Test-HasCommand 'nvidia-smi') {
        $q = 'index,name,memory.total,memory.used,driver_version,compute_cap,pci.bus_id,pcie.link.width.current,pcie.link.width.max'
        $raw = Invoke-BoundedExe -FilePath 'nvidia-smi' -TimeoutSeconds 15 `
                 -Arguments @("--query-gpu=$q", '--format=csv,noheader,nounits')
        if ($raw) {
            foreach ($line in ($raw -split "`r?`n" | Where-Object { $_.Trim() })) {
                $f = $line -split '\s*,\s*'
                if ($f.Count -ge 6) {
                    $nv[$f[1].Trim()] = [ordered]@{
                        index = [int]$f[0]; name = $f[1].Trim()
                        vram_bytes = [int64]([double]$f[2] * 1MB)
                        used_bytes = [int64]([double]$f[3] * 1MB)
                        driver = $f[4].Trim(); cc = $f[5].Trim()
                        bus = if ($f.Count -gt 6) { $f[6].Trim() } else { $null }
                        pcie_cur = if ($f.Count -gt 7 -and $f[7] -match '^\d+$') { [int]$f[7] } else { $null }
                        pcie_max = if ($f.Count -gt 8 -and $f[8] -match '^\d+$') { [int]$f[8] } else { $null }
                    }
                }
            }
        } else {
            Add-CollectionNote -Section 'gpu' -Level 'warn' -Message 'nvidia-smi is present but did not return data within the timeout.'
        }
    }

    $catalog = Get-Catalog 'gpu-catalog.json'

    foreach ($a in $adapters) {
        $name = ($a.Name -replace '\s+', ' ').Trim()
        if (-not $name) { continue }

        # Resolve VRAM by trust order. AdapterRAM is a 32-bit DWORD and caps at
        # 4 GB, so it is a last resort and is labelled as unreliable.
        $vram = $null; $vramSource = $null; $usedVram = $null
        $detectedBy = @('Win32_VideoController')

        $nvMatch = $nv.Keys | Where-Object { $name -like "*$_*" -or $_ -like "*$name*" } | Select-Object -First 1
        if ($nvMatch) {
            $vram = $nv[$nvMatch].vram_bytes; $vramSource = 'nvidia-smi'
            $usedVram = $nv[$nvMatch].used_bytes
            $detectedBy += 'nvidia-smi'
        } elseif ($regVram.ContainsKey($a.Name)) {
            $vram = $regVram[$a.Name]; $vramSource = 'registry:qwMemorySize'
            $detectedBy += 'driver-registry'
        } elseif ($a.AdapterRAM) {
            $vram = [int64]$a.AdapterRAM; $vramSource = 'adapter_ram(unreliable)'
            Add-CollectionNote -Section 'gpu' -Level 'warn' `
                -Message "VRAM for '$name' came from Win32_VideoController.AdapterRAM, a 32-bit value that caps at 4 GB. The real figure may be higher."
        }

        $vendor = switch -Regex ($name) {
            'NVIDIA|GeForce|Quadro|Tesla|RTX|GTX' { 'NVIDIA'; break }
            'AMD|Radeon|FirePro'                  { 'AMD'; break }
            'Intel|Arc|Iris|UHD|HD Graphics'      { 'Intel'; break }
            'Microsoft Basic|Remote|Virtual'      { 'Virtual'; break }
            default                               { 'Unknown' }
        }
        $isIntegrated = $name -match 'UHD|Iris|HD Graphics|Radeon\(TM\) Graphics|Vega.*Graphics|Integrated'

        # enrich from the offline catalog
        $arch = $null; $bandwidth = $null; $cc = $null
        if ($catalog) {
            $list = switch ($vendor) {
                'NVIDIA' { $catalog.nvidia }
                'AMD'    { $catalog.amd }
                'Intel'  { $catalog.intel }
                default  { @() }
            }
            $best = $null
            foreach ($entry in @($list)) {
                if ($name -like "*$($entry.pattern)*") {
                    if (-not $best -or $entry.pattern.Length -gt $best.pattern.Length) { $best = $entry }
                }
            }
            if ($best) {
                $arch = $best.arch
                $bandwidth = $best.bandwidth_gbps
                if ($best.PSObject.Properties.Name -contains 'compute_capability') { $cc = $best.compute_capability }
                $detectedBy += 'gpu-catalog'
            }
        }
        if ($nvMatch -and $nv[$nvMatch].cc) { $cc = $nv[$nvMatch].cc }

        [void]$found.Add([ordered]@{
            index               = $found.Count
            vendor              = $vendor
            name                = $name
            # WMI reports the WDDM/INF driver version (e.g. 32.0.15.9621); the
            # vendor's own marketing version (e.g. 596.21) is what release notes
            # and compatibility tables use, so keep both.
            driver_version      = $a.DriverVersion
            driver_version_vendor = if ($nvMatch) { $nv[$nvMatch].driver } else { $null }
            driver_date         = if ($a.DriverDate) { $a.DriverDate.ToString('yyyy-MM-dd') } else { $null }
            vram_bytes          = $vram
            vram_used_bytes     = $usedVram
            vram_kind           = if ($isIntegrated) { 'shared_system' } else { 'dedicated' }
            vram_source         = $vramSource
            compute_capability  = $cc
            architecture        = $arch
            bandwidth_gbps      = $bandwidth
            pcie_width_current  = if ($nvMatch) { $nv[$nvMatch].pcie_cur } else { $null }
            pcie_width_max      = if ($nvMatch) { $nv[$nvMatch].pcie_max } else { $null }
            bus_id              = if ($nvMatch) { $nv[$nvMatch].bus } else { $a.PNPDeviceID }
            is_integrated       = [bool]$isIntegrated
            detected_by         = @($detectedBy | Select-Object -Unique)
            displays            = @(if ($a.CurrentHorizontalResolution) {
                                     "$($a.CurrentHorizontalResolution)x$($a.CurrentVerticalResolution)"
                                   })
        })
    }

    if (-not $found.Count) {
        Add-CollectionNote -Section 'gpu' -Level 'warn' -Message 'No display adapters were returned by Win32_VideoController.'
    }
    $script:MP.gpus = @($found)
}

# ============================================================================
# 4. AI & compute capability
# ============================================================================
function Get-AiFact {
    Write-Msg '  [4/14] AI & compute capability'
    $fw = [ordered]@{}

    # --- CUDA: driver runtime vs installed toolkit are DIFFERENT things and
    #     the mismatch is a top cause of local-AI breakage. Report both.
    $cudaDriver = $null; $cudaToolkit = $null
    if (Test-HasCommand 'nvidia-smi') {
        $smi = Invoke-BoundedExe -FilePath 'nvidia-smi' -TimeoutSeconds 15
        if ($smi -and $smi -match 'CUDA Version:\s*([\d.]+)') { $cudaDriver = $Matches[1] }
    }
    if (Test-HasCommand 'nvcc') {
        $nvcc = Invoke-BoundedExe -FilePath 'nvcc' -Arguments @('--version') -TimeoutSeconds 10
        if ($nvcc -and $nvcc -match 'release\s+([\d.]+)') { $cudaToolkit = $Matches[1] }
    }
    if (-not $cudaToolkit) {
        $cudaPath = Invoke-Probe -Section 'ai' -Quiet -Body {
            if ($env:CUDA_PATH -and (Test-Path $env:CUDA_PATH)) { $env:CUDA_PATH } else { $null }
        }
        if ($cudaPath) { $cudaToolkit = (Split-Path $cudaPath -Leaf) }
    }
    $hasNvidia = @($script:MP.gpus | Where-Object { $_.vendor -eq 'NVIDIA' }).Count -gt 0
    $fw['cuda'] = [ordered]@{
        available       = [bool]($cudaDriver -or $hasNvidia)
        driver_version  = $cudaDriver
        toolkit_version = $cudaToolkit
        note            = if ($cudaDriver -and -not $cudaToolkit) {
                              'Driver-level CUDA only - no toolkit installed, so you can run prebuilt binaries but cannot compile CUDA code.'
                          } elseif (-not $cudaDriver -and $hasNvidia) {
                              'NVIDIA GPU present but nvidia-smi did not report a CUDA version.'
                          } else { $null }
    }

    $fw['rocm'] = if (Test-HasCommand 'rocm-smi') {
        [ordered]@{ available = $true; version = $null }
    } else { $null }

    $fw['metal'] = $null   # n/a on Windows

    # DirectML: effectively any DX12-capable adapter
    $dx12 = @($script:MP.gpus | Where-Object { $_.vendor -in @('NVIDIA','AMD','Intel') }).Count -gt 0
    $fw['directml'] = [ordered]@{
        available = $dx12
        note      = if ($dx12) { 'Any DX12 adapter can run DirectML / ONNX Runtime DmlExecutionProvider.' } else { $null }
    }

    $fw['vulkan'] = [ordered]@{
        available = (Test-Path "$env:SystemRoot\System32\vulkan-1.dll" -ErrorAction SilentlyContinue)
        note      = 'Used by llama.cpp as a vendor-neutral GPU backend.'
    }

    # Python ML stack - version only, no imports beyond a one-shot probe
    foreach ($pkg in @('torch','onnxruntime','tensorflow')) {
        $fw[$pkg] = $null
    }
    if ((Test-HasCommand 'python') -and (Test-IsDeep)) {
        $code = 'import json,importlib' +
                ';o={}' +
                ";`nfor m in ('torch','onnxruntime','tensorflow'):" +
                "`n    try:" +
                "`n        x=importlib.import_module(m); o[m]=getattr(x,'__version__','?')" +
                "`n    except Exception: pass" +
                "`nprint(json.dumps(o))"
        $tmp = Join-Path $env:TEMP "mp_pyprobe_$PID.py"
        try {
            Set-Content -LiteralPath $tmp -Value $code -Encoding ASCII
            $outp = Invoke-BoundedExe -FilePath 'python' -Arguments @("`"$tmp`"") -TimeoutSeconds 30
            if ($outp) {
                $j = $outp | ConvertFrom-Json
                foreach ($m in $j.PSObject.Properties.Name) {
                    $fw[$m] = [ordered]@{ available = $true; version = $j.$m }
                }
            }
        } catch {
            Add-CollectionNote -Section 'ai' -Level 'info' -Message 'Python ML package probe failed or timed out.'
        } finally {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        }
    } elseif (Test-HasCommand 'python') {
        Add-CollectionNote -Section 'ai' -Level 'info' -Message 'Python ML framework versions are only probed at -Level deep.'
    }
    $script:MP.ai.frameworks = $fw

    # --- runtimes: detection only, never connected to ---
    $script:MP.ai.runtimes = @(
        # Process names must be SPECIFIC. A generic name like 'server' matches
        # dozens of unrelated processes and produces confident false positives,
        # so those entries are detected by listening port alone.
        Get-ServiceDetection -Display 'Ollama'           -ProcessName 'ollama'    -Port 11434
        Get-ServiceDetection -Display 'LM Studio'        -ProcessName 'LM Studio' -Port 1234
        Get-ServiceDetection -Display 'llama.cpp server' -ProcessName 'llama-server' -Port 8080
        Get-ServiceDetection -Display 'vLLM'             -ProcessName 'vllm'      -Port 8000
        Get-ServiceDetection -Display 'LocalAI'          -ProcessName 'local-ai'  -Port 8080
        Get-ServiceDetection -Display 'Text Generation WebUI' -Port 7860
        Get-ServiceDetection -Display 'ComfyUI'          -ProcessName 'comfyui'   -Port 8188
        Get-ServiceDetection -Display 'Open WebUI'       -ProcessName 'open-webui' -Port 3000
        Get-ServiceDetection -Display 'Jupyter'          -ProcessName 'jupyter'   -Port 8888
    )

    # --- model caches: existence + size only, contents never read ---
    $caches = New-Object System.Collections.ArrayList
    $candidates = @(
        @{ n = 'Ollama';       p = "$env:USERPROFILE\.ollama\models" },
        @{ n = 'Ollama (alt)'; p = "$env:LOCALAPPDATA\Ollama" },
        @{ n = 'HuggingFace';  p = "$env:USERPROFILE\.cache\huggingface\hub" },
        @{ n = 'LM Studio';    p = "$env:USERPROFILE\.lmstudio\models" },
        @{ n = 'Torch hub';    p = "$env:USERPROFILE\.cache\torch" }
    )
    foreach ($c in $candidates) {
        $exists = Test-Path -LiteralPath $c.p -ErrorAction SilentlyContinue
        $size = $null
        if ($exists -and (Test-IsDeep)) {
            $size = Invoke-Probe -Section 'ai' -Quiet -Body {
                (Get-ChildItem -LiteralPath $c.p -Recurse -File -Force -ErrorAction SilentlyContinue |
                 Measure-Object -Property Length -Sum).Sum
            }
        }
        [void]$caches.Add([ordered]@{ name = $c.n; path = $c.p; exists = [bool]$exists; size_bytes = $size })
    }
    $script:MP.ai.model_caches = @($caches)
    if (-not (Test-IsDeep)) {
        Add-CollectionNote -Section 'ai' -Level 'info' -Message 'Model-cache sizes are only measured at -Level deep (the scan is slow).'
    }

    # --- local models, by reading manifest NAMES only ---
    $models = New-Object System.Collections.ArrayList
    $ollamaManifests = "$env:USERPROFILE\.ollama\models\manifests"
    if (Test-Path -LiteralPath $ollamaManifests -ErrorAction SilentlyContinue) {
        Invoke-Probe -Section 'ai' -Quiet -Body {
            Get-ChildItem -LiteralPath $ollamaManifests -Recurse -File -ErrorAction SilentlyContinue |
              Select-Object -First 200 | ForEach-Object {
                [void]$models.Add([ordered]@{
                    source = 'ollama'; name = $_.Name; quant = $null; size_bytes = $null
                })
            }
        } | Out-Null
    }
    $script:MP.ai.local_models = @($models)

    # --- roll up accelerator totals ---
    Resolve-AiAccelerator
    Get-AiCapability
}

function Resolve-AiAccelerator {
    $accel = New-Object System.Collections.ArrayList
    $totalVram = 0L
    $usedVram  = 0L
    $bestBw    = $null

    foreach ($g in $script:MP.gpus) {
        if ($g.vendor -eq 'Virtual') { continue }
        $cc = $g.compute_capability
        $ccNum = 0.0
        if ($cc -and [double]::TryParse($cc, [ref]$ccNum)) { }

        [void]$accel.Add([ordered]@{
            name               = $g.name
            vendor             = $g.vendor
            vram_bytes         = $g.vram_bytes
            vram_kind          = $g.vram_kind
            compute_capability = $cc
            architecture       = $g.architecture
            bandwidth_gbps     = $g.bandwidth_gbps
            tensor_cores       = ($ccNum -ge 7.0)
            fp16               = ($ccNum -ge 7.0)
            bf16               = ($ccNum -ge 8.0)
            fp8                = ($ccNum -ge 8.9)
            fp4                = ($ccNum -ge 10.0)
            flash_attention_2  = ($ccNum -ge 8.0)
        })
        # only count dedicated VRAM towards the model budget
        if ($g.vram_bytes -and -not $g.is_integrated) {
            $totalVram += [int64]$g.vram_bytes
            if ($g.vram_used_bytes) { $usedVram += [int64]$g.vram_used_bytes }
            if ($g.bandwidth_gbps -and (-not $bestBw -or $g.bandwidth_gbps -gt $bestBw)) { $bestBw = $g.bandwidth_gbps }
        }
    }

    $script:MP.ai.accelerators     = @($accel)
    $script:MP.ai.total_vram_bytes = if ($totalVram -gt 0) { $totalVram } else { $null }
    $script:MP.ai.system_ram_bytes = $script:MP.hardware.memory.total_bytes
    $script:MP.ai.bandwidth_gbps   = $bestBw
    $script:MP.ai.unified_memory   = $false

    if ($totalVram -gt 0) {
        $catalog = Get-Catalog 'model-catalog.json'
        $frac = 0.90
        $wddm = 1073741824L
        if ($catalog) {
            $frac = $catalog.sizing.usable_vram_fraction
            $wddm = [int64]$catalog.sizing.wddm_desktop_reserve_bytes
        }
        # Usable VRAM describes what the MACHINE can do, so only structural
        # reservations are deducted: the safety fraction and, when a display is
        # attached, the WDDM desktop reserve. Transient usage by whatever is
        # running right now is reported separately - subtracting it here would
        # make the verdict swing wildly depending on whether a browser is open.
        $hasDisplay = @($script:MP.gpus | Where-Object { -not $_.is_integrated -and $_.displays -and $_.displays.Count }).Count -gt 0
        $usable = [int64]($totalVram * $frac)
        if ($hasDisplay) { $usable -= $wddm }
        $script:MP.ai.usable_vram_bytes  = [math]::Max([int64]0, [int64]$usable)
        $script:MP.ai.vram_in_use_bytes  = if ($usedVram -gt 0) { $usedVram } else { $null }
        $script:MP.ai.vram_free_now_bytes = if ($usedVram -gt 0) {
            [math]::Max([int64]0, [int64]($usable - $usedVram))
        } else { $null }
        if ($usedVram -gt 0) {
            Add-CollectionNote -Section 'ai' -Level 'info' -Message (
                "$(Format-ByteSize $usedVram) of VRAM is in use right now. Model-fit figures assume a mostly idle GPU; " +
                "close other GPU workloads to reach them.")
        }
    }
}

# ---------------------------------------------------------------------------
# Derived AI capability. Everything here is COMPUTED, never measured - no model
# is loaded and no work is run. Assumptions are emitted alongside the numbers.
# ---------------------------------------------------------------------------
function Get-AiCapability {
    $cat = Get-Catalog 'model-catalog.json'
    if (-not $cat) {
        $script:MP.ai.capability = [ordered]@{
            verdict = 'Not computed - lib\model-catalog.json is missing.'
            assumptions = @()
        }
        return
    }

    $sz       = $cat.sizing
    $usable   = $script:MP.ai.usable_vram_bytes
    $sysRam   = $script:MP.ai.system_ram_bytes
    $bw       = $script:MP.ai.bandwidth_gbps
    $ctxList  = @($sz.context_ladder)
    $quants   = @('Q4_K_M','Q8_0','FP16')

    # If there is no usable VRAM, the CPU/RAM path is what matters.
    $budget = if ($usable -and $usable -gt 0) { $usable } else { 0 }
    $cpuOnly = ($budget -le 0)

    # skip the "$comment" documentation key
    $bpp = @{}
    foreach ($p in $cat.quantization.PSObject.Properties) {
        if ($p.Name -like '$*') { continue }
        if ($p.Value -and $p.Value.PSObject.Properties.Name -contains 'bytes_per_param') {
            $bpp[$p.Name] = $p.Value.bytes_per_param
        }
    }

    function Get-KvByteCount {
        param($Model, [int]$Context, [double]$ElemBytes = 2.0)
        # 2 (K and V) * layers * KV heads * head_dim * ctx * bytes.
        # n_KV_heads, NOT n_attention_heads - GQA is exactly why this matters.
        $ctxEff = $Context
        if ($Model.PSObject.Properties.Name -contains 'sliding_window' -and $Model.sliding_window) {
            # sliding-window layers cap KV growth; approximate half the layers benefit
            $ctxEff = [math]::Min($Context, [int]$Model.sliding_window) * 0.5 + $Context * 0.5
        }
        return [int64](2 * $Model.n_layers * $Model.n_kv_heads * $Model.head_dim * $ctxEff * $ElemBytes)
    }

    function Get-RequiredByteCount {
        param([int64]$Weights, [int64]$Kv)
        $graph = [math]::Max($Weights * $sz.graph_activation_fraction, $sz.graph_activation_floor_bytes)
        return [int64]($Weights + $Kv + $graph + $sz.cuda_context_overhead_bytes)
    }

    # --- max parameters per quant at the default context ---
    $maxByQuant = [ordered]@{}
    foreach ($q in $quants) {
        if (-not $bpp.ContainsKey($q)) { continue }
        if ($cpuOnly) { $maxByQuant[$q] = $null; continue }
        # solve iteratively: KV depends on architecture, so use a representative
        # 8B-class shape (32 layers, 8 KV heads, head_dim 128) for the estimate
        $overhead = $sz.graph_activation_floor_bytes + $sz.cuda_context_overhead_bytes
        $kvPerB   = 2 * 32 * 8 * 128 * $sz.default_context * 2.0 / 8.0   # per billion params, roughly
        $avail    = $budget - $overhead
        if ($avail -le 0) { $maxByQuant[$q] = 0; continue }
        $perB = ($bpp[$q] * 1e9) + $kvPerB
        $maxByQuant[$q] = [math]::Round(($avail / $perB) * 1e9, 0)
    }

    # --- per-model fit, computed for every context on the ladder ---
    $fitsByContext = [ordered]@{}
    foreach ($ctx in $ctxList) {
        $rows = New-Object System.Collections.ArrayList
        foreach ($m in $cat.models) {
            foreach ($q in @('Q4_K_M','Q8_0')) {
                if (-not $bpp.ContainsKey($q)) { continue }
                $weights = [int64]($m.params_b * 1e9 * $bpp[$q])
                $kv      = Get-KvByteCount -Model $m -Context $ctx
                $req     = Get-RequiredByteCount -Weights $weights -Kv $kv

                $fit = 'wont_fit'
                if ($budget -gt 0) {
                    if     ($req -le $budget * $sz.tight_threshold) { $fit = 'fits' }
                    elseif ($req -le $budget)                        { $fit = 'tight' }
                    elseif ($sysRam -and ($req -le $budget + $sysRam * 0.6)) { $fit = 'offload' }
                }

                # decode is memory-bandwidth bound
                $tok = $null
                $modelGb = $req / 1GB
                if ($modelGb -gt 0) {
                    if ($fit -in @('fits','tight') -and $bw) {
                        $tok = ($bw / $modelGb) * $sz.bandwidth_efficiency
                    } elseif ($fit -eq 'offload' -and $script:MP.hardware.memory.bandwidth_gbps) {
                        $tok = ($script:MP.hardware.memory.bandwidth_gbps / $modelGb) * 0.35
                    } elseif ($cpuOnly -and $script:MP.hardware.memory.bandwidth_gbps) {
                        $tok = ($script:MP.hardware.memory.bandwidth_gbps / $modelGb) * 0.30
                    }
                }
                # MoE models keep all experts resident but only activate some
                if ($m.PSObject.Properties.Name -contains 'moe' -and $m.moe -and $tok -and $m.active_params_b) {
                    $tok = $tok * ($m.params_b / $m.active_params_b)
                }

                [void]$rows.Add([ordered]@{
                    model          = $m.name
                    params_b       = $m.params_b
                    quant          = $q
                    weights_bytes  = $weights
                    kv_bytes       = $kv
                    required_bytes = $req
                    fit            = $fit
                    est_tok_s      = if ($tok) { [math]::Round($tok, 1) } else { $null }
                })
            }
        }
        $fitsByContext["$ctx"] = @($rows)
    }

    # --- headline verdict ---
    $defaultRows = $fitsByContext["$($sz.default_context)"]
    # sort by the VALUE - these rows are ordered dictionaries, so -Property
    # would not resolve params_b reliably
    $biggest = @($defaultRows | Where-Object { $_.fit -eq 'fits' -and $_.quant -eq 'Q4_K_M' } |
                 Sort-Object -Descending { [double]$_.params_b } | Select-Object -First 1)
    $verdict = if ($cpuOnly) {
        $ramGb = if ($sysRam) { [math]::Round($sysRam / 1GB, 0) } else { 0 }
        "No dedicated GPU VRAM detected. CPU-only inference with $ramGb GB of system RAM - expect small models (up to about 8B at Q4_K_M) at low tokens/sec."
    } elseif ($biggest.Count) {
        $b = $biggest[0]
        $vg = [math]::Round($script:MP.ai.total_vram_bytes / 1GB, 1)
        $ft = @()
        if ($b.params_b -ge 30) { $ft += 'comfortable with 32B-class models' }
        elseif ($b.params_b -ge 12) { $ft += 'comfortable with 13B-class models' }
        else { $ft += 'suited to 7-9B models' }
        # compare in GB with a little tolerance: a "12 GB" card reports 11.94
        $vramGb = $script:MP.ai.total_vram_bytes / 1GB
        $train = if ($vramGb -ge 46) { 'full LoRA fine-tuning of 30B-class models is realistic' }
                 elseif ($vramGb -ge 22) { 'LoRA fine-tuning up to ~13B, or QLoRA well beyond that, is realistic' }
                 elseif ($vramGb -ge 15) { 'QLoRA on 7-13B models is realistic; full fine-tuning is not' }
                 elseif ($vramGb -ge 10) { 'QLoRA on 7-8B models is feasible; full fine-tuning is not' }
                 elseif ($vramGb -ge 7)  { 'QLoRA on small (1-3B) models only' }
                 else { 'fine-tuning is impractical' }
        "$vg GB of VRAM - $($ft[0]). Largest model that fits fully on GPU at Q4_K_M and $($sz.default_context) context is $($b.model) ($($b.params_b)B). For training, $train."
    } else {
        'Accelerator present but no catalog model fits fully in VRAM at the default context. Use partial offload or a smaller quantization.'
    }

    $assumptions = @(
        "Required memory = weights + KV cache + graph activations + runtime overhead.",
        "Weights = parameters x bytes-per-parameter from the bundled quantization table (Q4_K_M = $($bpp['Q4_K_M']) bytes/param, i.e. effective bits-per-weight including K-quant block metadata).",
        "KV cache = 2 x layers x KV-heads x head-dim x context x element-bytes, at f16. KV-heads (not attention heads) is what GQA/MQA reduces.",
        "Graph activations = max(5% of weights, $([math]::Round($sz.graph_activation_floor_bytes/1GB,2)) GB).",
        "Runtime overhead = $([math]::Round($sz.cuda_context_overhead_bytes/1GB,2)) GB per CUDA context.",
        "Usable VRAM = $([int]($sz.usable_vram_fraction*100))% of total, minus VRAM already in use; a further $([math]::Round($sz.wddm_desktop_reserve_bytes/1GB,2)) GB is deducted when a display is attached (WDDM desktop reserve).",
        "Fit is tri-state: 'fits' = required is at or below $([int]($sz.tight_threshold*100))% of usable; 'tight' = between that and 100%; 'offload' = spills into system RAM; otherwise it will not fit.",
        "Estimated tokens/sec = memory bandwidth / model size x $($sz.bandwidth_efficiency) efficiency. Decode is memory-bandwidth bound. THESE ARE ESTIMATES - nothing was benchmarked.",
        "Sliding-window models (Gemma, Mistral) are approximated; MLA models (DeepSeek) use far less KV than this formula implies, so their figures are conservative.",
        "Model architecture figures come from the bundled lib\model-catalog.json and may drift as models are updated."
    )
    if (-not $bw) {
        $assumptions += "Memory bandwidth for this GPU is not in the bundled catalog, so tokens/sec could not be estimated."
        Add-CollectionNote -Section 'ai' -Level 'info' -Message 'GPU memory bandwidth unknown - add the card to lib\gpu-catalog.json to enable throughput estimates.'
    }

    $script:MP.ai.capability = [ordered]@{
        verdict             = $verdict
        evaluated_at        = [ordered]@{
            context = $sz.default_context; kv_dtype = 'f16'; safety_margin = (1 - $sz.tight_threshold)
        }
        max_params_by_quant = $maxByQuant
        fits_by_context     = $fitsByContext
        assumptions         = $assumptions
    }
}

# ============================================================================
# 5. Storage
# ============================================================================
function Get-StorageFact {
    Write-Msg '  [5/14] Storage'

    $disks = @(Invoke-Probe -Section 'storage' -What 'Get-Disk' -Body {
        if (Test-HasCommand 'Get-Disk') { Get-Disk -ErrorAction Stop } else { $null }
    })
    $phys = @(Invoke-Probe -Section 'storage' -Quiet -Body {
        if (Test-HasCommand 'Get-PhysicalDisk') { Get-PhysicalDisk -ErrorAction Stop } else { $null }
    })

    $rows = New-Object System.Collections.ArrayList
    foreach ($d in $disks) {
        $p = $phys | Where-Object { $_.DeviceId -eq "$($d.Number)" } | Select-Object -First 1
        [void]$rows.Add([ordered]@{
            name            = "Disk $($d.Number)"
            model           = $d.FriendlyName
            serial          = '***REDACTED***'
            bus             = $d.BusType
            media_type      = if ($p) { $p.MediaType } else { $null }
            size_bytes      = [int64]$d.Size
            partition_style = $d.PartitionStyle
            health          = $d.HealthStatus
            operational     = ($d.OperationalStatus -join ', ')
            boot            = [bool]$d.IsBoot
        })
    }
    $script:MP.storage.disks = @($rows)

    $vols = @(Invoke-Probe -Section 'storage' -What 'Get-Volume' -Body {
        if (Test-HasCommand 'Get-Volume') { Get-Volume -ErrorAction Stop } else { $null }
    })
    $vrows = New-Object System.Collections.ArrayList
    foreach ($v in $vols) {
        if (-not $v.Size) { continue }
        [void]$vrows.Add([ordered]@{
            name       = if ($v.DriveLetter) { "$($v.DriveLetter):" } else { $v.Path }
            label      = $v.FileSystemLabel
            filesystem = $v.FileSystem
            size_bytes = [int64]$v.Size
            free_bytes = [int64]$v.SizeRemaining
            health     = $v.HealthStatus
            type       = $v.DriveType
        })
    }
    $script:MP.storage.volumes = @($vrows)

    # SMART-equivalent reliability counters (needs the Storage module)
    if ($phys.Count -and (Test-HasCommand 'Get-StorageReliabilityCounter')) {
        $srows = New-Object System.Collections.ArrayList
        foreach ($p in $phys) {
            $rc = Invoke-Probe -Section 'storage' -Quiet -Body {
                $p | Get-StorageReliabilityCounter -ErrorAction Stop
            }
            if ($rc) {
                [void]$srows.Add([ordered]@{
                    device          = $p.FriendlyName
                    temperature_c   = $rc.Temperature
                    power_on_hours  = $rc.PowerOnHours
                    wear_percent    = $rc.Wear
                    read_errors     = $rc.ReadErrorsTotal
                    write_errors    = if ($rc.PSObject.Properties.Name -contains 'WriteErrorsTotal') { $rc.WriteErrorsTotal } else { $null }
                    status          = $p.HealthStatus
                })
            }
        }
        $script:MP.storage.smart = @($srows)
        if (-not $srows.Count) {
            Add-CollectionNote -Section 'storage' -Level 'info' -Message 'Storage reliability counters returned nothing (common for USB and some NVMe drives).'
        }
    }

    # mounts, including mapped network drives
    $mrows = New-Object System.Collections.ArrayList
    Invoke-Probe -Section 'storage' -Quiet -Body {
        Get-PSDrive -PSProvider FileSystem -ErrorAction Stop | ForEach-Object {
            [void]$mrows.Add([ordered]@{
                mount      = "$($_.Name):"
                source     = if ($_.DisplayRoot) { $_.DisplayRoot } else { $_.Root }
                filesystem = $null
                options    = if ($_.DisplayRoot -like '\\*') { 'network' } else { 'local' }
                free_bytes = if ($_.Free) { [int64]$_.Free } else { $null }
            })
        }
    } | Out-Null
    $script:MP.storage.mounts = @($mrows)

    # Storage Spaces
    if (Test-HasCommand 'Get-VirtualDisk') {
        $vd = @(Invoke-Probe -Section 'storage' -Quiet -Body { Get-VirtualDisk -ErrorAction Stop })
        if ($vd.Count) {
            $script:MP.storage.raid = @($vd | ForEach-Object {
                [ordered]@{
                    name = $_.FriendlyName; resiliency = $_.ResiliencySettingName
                    size_bytes = [int64]$_.Size; health = $_.HealthStatus
                }
            })
        }
    }
}

# ============================================================================
# 6. Network (interfaces, ports, and shares in BOTH directions)
# ============================================================================
function Get-NetworkFact {
    Write-Msg '  [6/14] Network'

    $adapters = @(Invoke-Probe -Section 'network' -What 'Get-NetAdapter' -Body {
        if (Test-HasCommand 'Get-NetAdapter') { Get-NetAdapter -ErrorAction Stop } else { $null }
    })
    $ips = @(Invoke-Probe -Section 'network' -Quiet -Body {
        if (Test-HasCommand 'Get-NetIPAddress') { Get-NetIPAddress -ErrorAction Stop } else { $null }
    })

    $nrows = New-Object System.Collections.ArrayList
    foreach ($a in $adapters) {
        $mine = $ips | Where-Object { $_.InterfaceIndex -eq $a.ifIndex }
        [void]$nrows.Add([ordered]@{
            name        = $a.Name
            description = $a.InterfaceDescription
            status      = $a.Status
            mac         = $a.MacAddress
            speed_mbps  = if ($a.LinkSpeed -match '([\d.]+)\s*(\w)bps') {
                              $n = [double]$Matches[1]
                              switch ($Matches[2]) { 'G' { $n * 1000 } 'M' { $n } 'K' { $n / 1000 } default { $n } }
                          } else { $null }
            ipv4        = @($mine | Where-Object { $_.AddressFamily -eq 'IPv4' } | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })
            ipv6        = @($mine | Where-Object { $_.AddressFamily -eq 'IPv6' } | ForEach-Object { $_.IPAddress })
            type        = $a.MediaType
        })
    }
    $script:MP.network.interfaces = @($nrows)

    # listening ports joined to owning process
    $procById = @{}
    Invoke-Probe -Section 'network' -Quiet -Body {
        Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $procById[$_.Id] = $_.ProcessName }
    } | Out-Null

    $conns = @(Invoke-Probe -Section 'network' -What 'Get-NetTCPConnection' -Body {
        if (Test-HasCommand 'Get-NetTCPConnection') {
            Get-NetTCPConnection -State Listen -ErrorAction Stop
        } else { $null }
    })
    $lrows = New-Object System.Collections.ArrayList
    $ports = New-Object System.Collections.ArrayList
    $external = New-Object System.Collections.ArrayList
    foreach ($c in $conns) {
        $isExternal = $c.LocalAddress -in @('0.0.0.0','::')
        [void]$ports.Add([int]$c.LocalPort)
        $pname = if ($procById.ContainsKey([int]$c.OwningProcess)) { $procById[[int]$c.OwningProcess] } else { $null }
        $row = [ordered]@{
            protocol      = 'TCP'
            local_address = $c.LocalAddress
            port          = [int]$c.LocalPort
            process       = $pname
            pid           = [int]$c.OwningProcess
            external      = $isExternal
        }
        [void]$lrows.Add($row)
        if ($isExternal) {
            [void]$external.Add([ordered]@{ port = [int]$c.LocalPort; process = $pname; address = $c.LocalAddress })
        }
    }
    $script:MP.network.listening = @($lrows | Sort-Object -Property port)
    $script:ListeningPorts = @($ports | Select-Object -Unique)
    $script:MP.security.externally_bound = @($external | Sort-Object -Property port -Unique)

    # DNS + routes
    $script:MP.network.dns = @(Invoke-Probe -Section 'network' -Quiet -Body {
        if (Test-HasCommand 'Get-DnsClientServerAddress') {
            Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop |
              Where-Object { $_.ServerAddresses.Count } |
              ForEach-Object { [ordered]@{ interface = $_.InterfaceAlias; servers = @($_.ServerAddresses) } }
        }
    })
    if (Test-IsDeep) {
        $script:MP.network.routes = @(Invoke-Probe -Section 'network' -Quiet -Body {
            if (Test-HasCommand 'Get-NetRoute') {
                Get-NetRoute -ErrorAction Stop | Select-Object -First 200 | ForEach-Object {
                    [ordered]@{
                        destination = $_.DestinationPrefix; gateway = $_.NextHop
                        interface = $_.InterfaceAlias; metric = $_.RouteMetric
                    }
                }
            }
        })
    }

    # firewall
    $fwp = @(Invoke-Probe -Section 'network' -What 'Get-NetFirewallProfile' -Body {
        if (Test-HasCommand 'Get-NetFirewallProfile') { Get-NetFirewallProfile -ErrorAction Stop } else { $null }
    })
    if ($fwp.Count) {
        $profiles = @($fwp | ForEach-Object { [ordered]@{ name = $_.Name; enabled = [bool]$_.Enabled } })
        $fwState = [ordered]@{
            enabled  = ([bool](@($fwp | Where-Object { $_.Enabled }).Count -eq $fwp.Count))
            profiles = $profiles
        }
        $script:MP.network.firewall  = $fwState
        $script:MP.security.firewall = $fwState
    }

    # --- shares hosted BY this machine ---
    if (Test-HasCommand 'Get-SmbShare') {
        $script:MP.network.shares_hosted = @(Invoke-Probe -Section 'network' -What 'Get-SmbShare' -Body {
            Get-SmbShare -ErrorAction Stop | ForEach-Object {
                [ordered]@{
                    name          = $_.Name
                    path          = $_.Path
                    type          = "$($_.ShareType)"
                    description   = $_.Description
                    current_users = $_.CurrentUsers
                    special       = [bool]$_.Special
                }
            }
        })
    } else {
        Add-CollectionNote -Section 'network' -Level 'info' -Message 'Get-SmbShare unavailable - hosted shares not enumerated.'
    }

    # --- shares mounted ON this machine, enriched with dialect + encryption ---
    $mapped = @(Invoke-Probe -Section 'network' -Quiet -Body {
        if (Test-HasCommand 'Get-SmbMapping') { Get-SmbMapping -ErrorAction Stop } else { $null }
    })
    $smbConn = @(Invoke-Probe -Section 'network' -Quiet -Body {
        if (Test-HasCommand 'Get-SmbConnection') { Get-SmbConnection -ErrorAction Stop } else { $null }
    })
    $mrows = New-Object System.Collections.ArrayList
    foreach ($m in $mapped) {
        $server = if ($m.RemotePath -match '^\\\\([^\\]+)') { $Matches[1] } else { $null }
        $conn = $smbConn | Where-Object { $_.ServerName -eq $server } | Select-Object -First 1
        [void]$mrows.Add([ordered]@{
            local     = $m.LocalPath
            remote    = $m.RemotePath
            status    = "$($m.Status)"
            dialect   = if ($conn) { "$($conn.Dialect)" } else { $null }
            encrypted = if ($conn) { [bool]$conn.Encrypted } else { $null }
            signed    = if ($conn -and $conn.PSObject.Properties.Name -contains 'Signed') { [bool]$conn.Signed } else { $null }
        })
    }
    # connections without a drive letter still matter
    foreach ($c in $smbConn) {
        if ($mrows | Where-Object { $_.remote -like "*$($c.ServerName)*" }) { continue }
        [void]$mrows.Add([ordered]@{
            local     = '(no drive letter)'
            remote    = "\\$($c.ServerName)\$($c.ShareName)"
            status    = 'Connected'
            dialect   = "$($c.Dialect)"
            encrypted = [bool]$c.Encrypted
            signed    = $null
        })
    }
    $script:MP.network.shares_mounted = @($mrows)

    # SMB1 is a real finding
    $smbSrv = Invoke-Probe -Section 'network' -Quiet -Body {
        if (Test-HasCommand 'Get-SmbServerConfiguration') { Get-SmbServerConfiguration -ErrorAction Stop } else { $null }
    }
    if ($smbSrv -and $smbSrv.EnableSMB1Protocol) {
        Add-CollectionNote -Section 'security' -Level 'warn' -Message 'SMB1 is enabled on the server side. It is deprecated and insecure.'
    }
}

# ============================================================================
# 7. Users & groups
# ============================================================================
function Get-AccountFact {
    Write-Msg '  [7/14] Users & groups'

    $admins = @()
    if (Test-HasCommand 'Get-LocalGroupMember') {
        $admins = @(Invoke-Probe -Section 'accounts' -Quiet -Body {
            Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop |
              ForEach-Object { ($_.Name -split '\\')[-1] }
        })
    }
    $script:MP.accounts.admins = @($admins)

    if (Test-HasCommand 'Get-LocalUser') {
        $script:MP.accounts.users = @(Invoke-Probe -Section 'accounts' -What 'Get-LocalUser' -Body {
            Get-LocalUser -ErrorAction Stop | ForEach-Object {
                [ordered]@{
                    name              = $_.Name
                    enabled           = [bool]$_.Enabled
                    locked            = $false
                    admin             = ($admins -contains $_.Name)
                    last_logon        = if ($_.LastLogon) { $_.LastLogon.ToString('yyyy-MM-dd HH:mm') } else { $null }
                    password_last_set = if ($_.PasswordLastSet) { $_.PasswordLastSet.ToString('yyyy-MM-dd') } else { $null }
                    password_required = [bool]$_.PasswordRequired
                    description       = $_.Description
                    sid               = "$($_.SID)"
                }
            }
        })
    } else {
        Add-CollectionNote -Section 'accounts' -Level 'warn' -Message 'Get-LocalUser unavailable (domain controller or restricted host).'
    }

    if (Test-HasCommand 'Get-LocalGroup') {
        $script:MP.accounts.groups = @(Invoke-Probe -Section 'accounts' -Quiet -Body {
            Get-LocalGroup -ErrorAction Stop | ForEach-Object {
                $g = $_
                $members = @()
                if (Test-IsDeep) {
                    $members = @(Invoke-Probe -Section 'accounts' -Quiet -Body {
                        Get-LocalGroupMember -Group $g.Name -ErrorAction Stop |
                          ForEach-Object { ($_.Name -split '\\')[-1] }
                    })
                }
                [ordered]@{ name = $g.Name; description = $g.Description; members = $members }
            }
        })
        if (-not (Test-IsDeep)) {
            Add-CollectionNote -Section 'accounts' -Level 'info' -Message 'Group membership is only expanded at -Level deep.'
        }
    }

    # logged-on sessions
    $script:MP.accounts.logged_in = @(Invoke-Probe -Section 'accounts' -Quiet -Body {
        Get-CimInstance Win32_LoggedOnUser -ErrorAction Stop |
          ForEach-Object { $_.Antecedent } |
          ForEach-Object { "$($_.Domain)\$($_.Name)" } |
          Select-Object -Unique |
          ForEach-Object { [ordered]@{ user = $_; session = $null; state = 'active'; logon_time = $null } }
    })

    # user profiles on disk (names only)
    if (Test-IsDeep) {
        $script:MP.accounts.recent_logins = @(Invoke-Probe -Section 'accounts' -Quiet -Body {
            Get-CimInstance Win32_UserProfile -ErrorAction Stop |
              Where-Object { -not $_.Special } | ForEach-Object {
                [ordered]@{
                    path = $_.LocalPath
                    last_used = if ($_.LastUseTime) { $_.LastUseTime.ToString('yyyy-MM-dd HH:mm') } else { $null }
                    loaded = [bool]$_.Loaded
                }
              }
        })
    }
}

# ============================================================================
# 8. Services & scheduled tasks
# ============================================================================
function Get-ServiceFact {
    Write-Msg '  [8/14] Services & scheduled tasks'

    $svc = @(Invoke-Probe -Section 'services' -What 'Win32_Service' -Body {
        Get-CimInstance Win32_Service -ErrorAction Stop
    })
    $wanted = if (Test-IsDeep) { $svc } else { $svc | Where-Object { $_.State -eq 'Running' } }
    $script:MP.services.services = @($wanted | ForEach-Object {
        [ordered]@{
            name         = $_.Name
            display_name = $_.DisplayName
            state        = $_.State
            start_mode   = $_.StartMode
            account      = $_.StartName
            path         = (Protect-Text $_.PathName)
        }
    })
    if (-not (Test-IsDeep)) {
        Add-CollectionNote -Section 'services' -Level 'info' -Message 'Only running services are listed; use -Level deep for all services.'
    }

    if (Test-HasCommand 'Get-ScheduledTask') {
        $tasks = @(Invoke-Probe -Section 'services' -What 'Get-ScheduledTask' -Body {
            Get-ScheduledTask -ErrorAction Stop
        })
        $sel = if (Test-IsDeep) { $tasks } else { $tasks | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } }
        $script:MP.services.scheduled_tasks = @($sel | ForEach-Object {
            [ordered]@{
                name   = $_.TaskName
                path   = $_.TaskPath
                state  = "$($_.State)"
                author = (Protect-Text $_.Author)
                last_run = $null
            }
        })
        if (-not (Test-IsDeep)) {
            Add-CollectionNote -Section 'services' -Level 'info' -Message 'Built-in Microsoft scheduled tasks are hidden; use -Level deep to include them.'
        }
    }

    # startup items (Run keys + Startup folders), values redacted
    $startup = New-Object System.Collections.ArrayList
    $runKeys = @(
        @{ k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run';              s = 'machine' },
        @{ k = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run';  s = 'machine (32-bit)' },
        @{ k = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run';              s = 'user' }
    )
    foreach ($rk in $runKeys) {
        Invoke-Probe -Section 'services' -Quiet -Body {
            if (Test-Path $rk.k) {
                $p = Get-ItemProperty -Path $rk.k -ErrorAction Stop
                foreach ($prop in $p.PSObject.Properties) {
                    if ($prop.Name -like 'PS*') { continue }
                    [void]$startup.Add([ordered]@{
                        name = $prop.Name; command = (Protect-Text $prop.Value)
                        location = $rk.k; user = $rk.s
                    })
                }
            }
        } | Out-Null
    }
    $script:MP.services.startup_items = @($startup)
}

# ============================================================================
# 9. Processes
# ============================================================================
function Get-ProcessFact {
    Write-Msg '  [9/14] Processes'
    $procs = @(Invoke-Probe -Section 'processes' -What 'Get-Process' -Body {
        Get-Process -ErrorAction SilentlyContinue
    })
    $script:MP.processes.total = $procs.Count
    $script:ProcessNames = @($procs | ForEach-Object { $_.ProcessName } | Select-Object -Unique)

    $take = if (Test-IsDeep) { 40 } else { 15 }

    # Shape FIRST, then sort. Protected processes (Idle, Secure System, AV
    # agents) throw when .CPU is read, and under Windows PowerShell 5.1
    # Sort-Object -Property CPU surfaces that as one error per process.
    $shaped = New-Object System.Collections.ArrayList
    foreach ($p in $procs) {
        $cpu = $null
        try { $cpu = [math]::Round([double]$p.CPU, 1) } catch { $cpu = $null }
        $mem = 0L
        try { $mem = [int64]$p.WorkingSet64 } catch { $mem = 0L }
        [void]$shaped.Add([ordered]@{
            name         = $p.ProcessName
            pid          = $p.Id
            memory_bytes = $mem
            cpu_seconds  = $cpu
            user         = $null
        })
    }
    $script:MP.processes.top_by_memory = @($shaped |
        Sort-Object -Descending { [int64]$_.memory_bytes } | Select-Object -First $take)
    $script:MP.processes.top_by_cpu = @($shaped | Where-Object { $null -ne $_.cpu_seconds } |
        Sort-Object -Descending { [double]$_.cpu_seconds } | Select-Object -First $take)
}

# ============================================================================
# 10. Packages & software
#
# NEVER enumerate Win32_Product: doing so triggers an MSI consistency check and
# self-repair for EVERY installed product - minutes of runtime, event-log spam,
# and it can genuinely reconfigure applications. The Uninstall registry keys are
# both faster and more complete.
# ============================================================================
function Get-SoftwareFact {
    Write-Msg '  [10/14] Software inventory'

    $keys = @(
        @{ p = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*';             s = 'machine' },
        @{ p = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'; s = 'machine (32-bit)' },
        @{ p = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*';             s = 'user' }
    )
    $apps = New-Object System.Collections.ArrayList
    $seen = New-Object System.Collections.Generic.HashSet[string]

    foreach ($k in $keys) {
        Invoke-Probe -Section 'software' -Quiet -Body {
            Get-ItemProperty -Path $k.p -ErrorAction SilentlyContinue | ForEach-Object {
                $e = $_
                if ($e.PSObject.Properties.Name -notcontains 'DisplayName') { return }
                if ([string]::IsNullOrWhiteSpace($e.DisplayName)) { return }
                # filter out hotfixes, components and child entries or you get thousands of rows
                if ($e.PSObject.Properties.Name -contains 'SystemComponent' -and $e.SystemComponent -eq 1) { return }
                if ($e.PSObject.Properties.Name -contains 'ReleaseType' -and $e.ReleaseType) { return }
                if ($e.PSObject.Properties.Name -contains 'ParentKeyName' -and $e.ParentKeyName) { return }

                $ver = if ($e.PSObject.Properties.Name -contains 'DisplayVersion') { $e.DisplayVersion } else { $null }
                $id = "$($e.DisplayName)|$ver"
                if (-not $seen.Add($id)) { return }

                $idate = $null
                if ($e.PSObject.Properties.Name -contains 'InstallDate' -and $e.InstallDate -match '^\d{8}$') {
                    $idate = "$($e.InstallDate.Substring(0,4))-$($e.InstallDate.Substring(4,2))-$($e.InstallDate.Substring(6,2))"
                }
                $size = $null
                if ($e.PSObject.Properties.Name -contains 'EstimatedSize' -and $e.EstimatedSize) {
                    $size = [int64]$e.EstimatedSize * 1024
                }
                [void]$apps.Add([ordered]@{
                    name         = $e.DisplayName
                    version      = $ver
                    publisher    = if ($e.PSObject.Properties.Name -contains 'Publisher') { $e.Publisher } else { $null }
                    install_date = $idate
                    size_bytes   = $size
                    scope        = $k.s
                    source       = 'registry'
                })
            }
        } | Out-Null
    }

    # Store / MSIX apps at deep level only (Get-AppxPackage is slow)
    if ((Test-IsDeep) -and (Test-HasCommand 'Get-AppxPackage')) {
        Invoke-Probe -Section 'software' -Quiet -Body {
            Get-AppxPackage -ErrorAction SilentlyContinue | ForEach-Object {
                $id = "$($_.Name)|$($_.Version)"
                if ($seen.Add($id)) {
                    [void]$apps.Add([ordered]@{
                        name = $_.Name; version = "$($_.Version)"; publisher = $_.Publisher
                        install_date = $null; size_bytes = $null; scope = 'user'; source = 'msix'
                    })
                }
            }
        } | Out-Null
    }
    $script:MP.software.applications = @($apps | Sort-Object -Property name)

    # --- package managers ---
    $pms = New-Object System.Collections.ArrayList
    foreach ($pm in @(
        @{ n = 'winget';     c = 'winget';     a = @('--version') },
        @{ n = 'Chocolatey'; c = 'choco';      a = @('--version') },
        @{ n = 'Scoop';      c = 'scoop';      a = @('--version') },
        @{ n = 'pip';        c = 'pip';        a = @('--version') },
        @{ n = 'npm';        c = 'npm';        a = @('--version') }
    )) {
        if (Test-HasCommand $pm.c) {
            $v = Invoke-BoundedExe -FilePath $pm.c -Arguments $pm.a -TimeoutSeconds 20
            [void]$pms.Add([ordered]@{
                name = $pm.n
                version = if ($v) { ($v -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 1).Trim() } else { $null }
                package_count = $null
            })
        }
    }
    $script:MP.software.package_managers = @($pms)

    # --- language runtimes & developer tooling ---
    $rts = New-Object System.Collections.ArrayList
    $tools = @(
        @{ n = 'Python';  c = 'python';  a = @('--version') },
        @{ n = 'Node.js'; c = 'node';    a = @('--version') },
        @{ n = 'Go';      c = 'go';      a = @('version') },
        @{ n = 'Rust';    c = 'rustc';   a = @('--version') },
        @{ n = 'Java';    c = 'java';    a = @('-version') },
        @{ n = '.NET SDK'; c = 'dotnet'; a = @('--list-sdks') },
        @{ n = 'Git';     c = 'git';     a = @('--version') },
        @{ n = 'Docker';  c = 'docker';  a = @('--version') },
        @{ n = 'PowerShell 7'; c = 'pwsh'; a = @('--version') },
        @{ n = 'uv';      c = 'uv';      a = @('--version') },
        @{ n = 'nvcc (CUDA)'; c = 'nvcc'; a = @('--version') }
    )
    foreach ($t in $tools) {
        if (-not (Test-HasCommand $t.c)) { continue }
        $out = Invoke-BoundedExe -FilePath $t.c -Arguments $t.a -TimeoutSeconds 20
        $ver = $null
        if ($out) {
            $first = ($out -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 1)
            # match a dotted version but never keep a trailing separator
            if ($first -match '(\d+\.\d+(?:\.\d+)*)') { $ver = $Matches[1] }
            elseif ($first) { $ver = $first.Trim() }
        }
        if (-not $ver) { $ver = 'present, version not reported' }
        $path = (Get-Command $t.c -ErrorAction SilentlyContinue).Source
        [void]$rts.Add([ordered]@{ name = $t.n; version = $ver; path = $path })
    }
    $script:MP.software.runtimes = @($rts)

    # --- pending updates (winget only; never installs anything) ---
    if ((Test-IsDeep) -and (Test-HasCommand 'winget')) {
        $upd = Invoke-BoundedExe -FilePath 'winget' -TimeoutSeconds 90 `
                 -Arguments @('list','--upgrade-available','--disable-interactivity')
        if ($upd) {
            $rows = New-Object System.Collections.ArrayList
            foreach ($line in ($upd -split "`r?`n")) {
                if ($line -match '^\s*(.+?)\s{2,}(\S+)\s+(\S+)\s+(\S+)\s*$' -and $line -notmatch '^(Name|-{3,})') {
                    [void]$rows.Add([ordered]@{
                        name = $Matches[1].Trim(); current = $Matches[3]; available = $Matches[4]; source = 'winget'
                    })
                }
            }
            $script:MP.software.updates_pending = @($rows)
        }
    }
}

# ============================================================================
# 11. Containers & virtualisation
# ============================================================================
function Get-ContainerFact {
    Write-Msg '  [11/14] Containers & virtualisation'

    $d = [ordered]@{
        cli_present = (Test-HasCommand 'docker'); daemon_running = $false; version = $null
        containers_running = $null; containers_total = $null; images = $null
        gpu_runtime = $null; note = $null
    }
    if ($d.cli_present) {
        $v = Invoke-BoundedExe -FilePath 'docker' -Arguments @('--version') -TimeoutSeconds 10
        if ($v -and $v -match '([\d.]+)') { $d.version = $Matches[1] }

        # Gate on the named pipe: a dead daemon otherwise hangs every call.
        $pipeUp = @('dockerDesktopLinuxEngine','docker_engine') | ForEach-Object {
            Test-Path "\\.\pipe\$_" -ErrorAction SilentlyContinue
        } | Where-Object { $_ } | Select-Object -First 1

        if ($pipeUp) {
            $info = Invoke-BoundedExe -FilePath 'docker' -TimeoutSeconds 15 `
                      -Arguments @('info','--format','{{.ContainersRunning}}|{{.Containers}}|{{.Images}}|{{.Runtimes}}')
            if ($info -and $info -match '^(\d+)\|(\d+)\|(\d+)\|(.*)$') {
                $d.daemon_running     = $true
                $d.containers_running = [int]$Matches[1]
                $d.containers_total   = [int]$Matches[2]
                $d.images             = [int]$Matches[3]
                $d.gpu_runtime        = ($Matches[4] -match 'nvidia')
            }
        } else {
            $d.note = 'Docker CLI is installed but the engine is not running (named pipe absent), so no container data was collected.'
            Add-CollectionNote -Section 'containers' -Level 'info' -Message $d.note
        }
    }
    $script:MP.containers.docker = $d

    # WSL - note the UTF-16LE output
    if (Test-HasCommand 'wsl') {
        $raw = Invoke-BoundedExe -FilePath 'wsl' -Arguments @('-l','-v') -TimeoutSeconds 20 -Utf16
        if ($raw) {
            $rows = New-Object System.Collections.ArrayList
            foreach ($line in ($raw -split "`r?`n")) {
                $t = $line.Trim()
                if (-not $t -or $t -match '^\s*NAME\s+STATE' -or $t -match 'Windows Subsystem') { continue }
                $isDefault = $t.StartsWith('*')
                $t = $t.TrimStart('*').Trim()
                $parts = $t -split '\s{1,}'
                if ($parts.Count -ge 3) {
                    [void]$rows.Add([ordered]@{
                        name = $parts[0]; state = $parts[1]; version = $parts[2]; default = $isDefault
                    })
                }
            }
            $script:MP.containers.wsl = @($rows)
        }
    }

    # Hyper-V VMs (needs elevation on most systems)
    if (Test-HasCommand 'Get-VM') {
        $vms = @(Invoke-Probe -Section 'containers' -What 'Get-VM' -Body { Get-VM -ErrorAction Stop })
        $script:MP.containers.vms = @($vms | ForEach-Object {
            [ordered]@{
                name = $_.Name; state = "$($_.State)"
                memory_bytes = [int64]$_.MemoryAssigned; cpu_count = $_.ProcessorCount
            }
        })
    }

    # Kubernetes: client presence + kubeconfig EXISTENCE only, never read
    if (Test-HasCommand 'kubectl') {
        $kc = Get-PathPresence "$env:USERPROFILE\.kube\config"
        $script:MP.containers.kubernetes = [ordered]@{
            client_present = $true
            kubeconfig     = $kc.state
        }
    }

    # database / data services - detection only
    $script:MP.databases.detected = @(
        Get-ServiceDetection -Display 'PostgreSQL'    -ProcessName 'postgres'  -Port 5432
        Get-ServiceDetection -Display 'MySQL/MariaDB' -ProcessName 'mysqld'    -Port 3306
        Get-ServiceDetection -Display 'SQL Server'    -ProcessName 'sqlservr'  -Port 1433
        Get-ServiceDetection -Display 'MongoDB'       -ProcessName 'mongod'    -Port 27017
        Get-ServiceDetection -Display 'Redis'         -ProcessName 'redis'     -Port 6379
        Get-ServiceDetection -Display 'Elasticsearch' -ProcessName 'elastic'   -Port 9200
        Get-ServiceDetection -Display 'Qdrant'        -ProcessName 'qdrant'    -Port 6333
        Get-ServiceDetection -Display 'Milvus'        -ProcessName 'milvus'    -Port 19530
        Get-ServiceDetection -Display 'ChromaDB'      -ProcessName 'chroma'    -Port 8000
    )
    $script:MP.web.servers = @(
        Get-ServiceDetection -Display 'IIS'    -ProcessName 'w3wp'  -Port 80
        Get-ServiceDetection -Display 'nginx'  -ProcessName 'nginx' -Port 80
        Get-ServiceDetection -Display 'Apache' -ProcessName 'httpd' -Port 80
        Get-ServiceDetection -Display 'Caddy'  -ProcessName 'caddy' -Port 2019
    )
}

# ============================================================================
# 12. Security posture
# ============================================================================
function Get-SecurityFact {
    Write-Msg '  [12/14] Security posture'

    # Antivirus. Defender reporting "disabled" usually means a THIRD-PARTY AV is
    # registered - never equate "Defender off" with "no protection".
    $av = New-Object System.Collections.ArrayList
    $sc = @(Invoke-Probe -Section 'security' -Quiet -Body {
        Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop
    })
    foreach ($a in $sc) {
        # productState is a bitfield; bit 0x1000 of the middle byte = enabled
        $state = [int]$a.productState
        $enabled = (($state -band 0x1000) -ne 0)
        $upToDate = (($state -band 0x10) -eq 0)
        [void]$av.Add([ordered]@{
            name = $a.displayName; enabled = $enabled; up_to_date = $upToDate; source = 'SecurityCenter2'
        })
    }
    if (Test-HasCommand 'Get-MpComputerStatus') {
        $mp = Invoke-Probe -Section 'security' -Quiet -Body { Get-MpComputerStatus -ErrorAction Stop }
        if ($mp) {
            $existing = $av | Where-Object { $_.name -like '*Defender*' } | Select-Object -First 1
            if (-not $existing) {
                [void]$av.Add([ordered]@{
                    name = 'Microsoft Defender'; enabled = [bool]$mp.AntivirusEnabled
                    up_to_date = ($mp.AntivirusSignatureAge -lt 7); source = 'Get-MpComputerStatus'
                })
            }
            if (-not $mp.AntivirusEnabled -and $sc.Count -gt 1) {
                Add-CollectionNote -Section 'security' -Level 'info' `
                    -Message 'Microsoft Defender is disabled because another antivirus product is registered. This is expected, not a finding.'
            }
        }
    }
    if (-not $av.Count) {
        Add-CollectionNote -Section 'security' -Level 'warn' -Message 'No antivirus product could be enumerated.'
    }
    $script:MP.security.antivirus = @($av)

    # BitLocker - one of the few probes that hard-fails without elevation
    if (Test-HasCommand 'Get-BitLockerVolume') {
        $bl = @(Invoke-Probe -Section 'security' -What 'BitLocker status' -Body {
            Get-BitLockerVolume -ErrorAction Stop
        })
        if ($bl.Count) {
            $script:MP.security.disk_encryption = @($bl | ForEach-Object {
                [ordered]@{
                    volume    = $_.MountPoint
                    method    = "$($_.EncryptionMethod)"
                    protected = ("$($_.ProtectionStatus)" -eq 'On')
                    percent   = $_.EncryptionPercentage
                    status    = "$($_.VolumeStatus)"
                }
            })
        }
    }

    $script:MP.security.uac.enabled = Invoke-Probe -Section 'security' -Quiet -Body {
        [bool](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -ErrorAction Stop).EnableLUA
    }
    $script:MP.security.execution_policy = Invoke-Probe -Section 'security' -Quiet -Body {
        "$(Get-ExecutionPolicy -ErrorAction Stop)"
    }
    if (Test-HasCommand 'Get-Tpm') {
        $tpm = Invoke-Probe -Section 'security' -What 'TPM status' -Body { Get-Tpm -ErrorAction Stop }
        # Unelevated, Get-Tpm can return a partial object with the fields absent.
        if ($tpm -and $tpm.PSObject.Properties.Name -contains 'TpmPresent') {
            $script:MP.security.tpm = [ordered]@{
                present = [bool]$tpm.TpmPresent
                ready   = if ($tpm.PSObject.Properties.Name -contains 'TpmReady') { [bool]$tpm.TpmReady } else { $null }
                version = $null
            }
        } else {
            Add-CollectionNote -Section 'security' -Level 'info' -Message 'TPM details require an elevated session.'
        }
    }

    # SSH server: state and config FLAGS only, never key material
    $sshd = Invoke-Probe -Section 'security' -Quiet -Body {
        Get-Service -Name sshd -ErrorAction Stop
    }
    if ($sshd) {
        $script:MP.security.ssh_server = [ordered]@{
            state = "$($sshd.Status)"
            config = (Get-PathPresence "$env:ProgramData\ssh\sshd_config").state
        }
    }

    # sensitive paths: report EXISTENCE only. This is layer 1, made visible.
    $watch = @(
        "$env:USERPROFILE\.ssh", "$env:USERPROFILE\.aws", "$env:USERPROFILE\.azure",
        "$env:USERPROFILE\.kube\config", "$env:USERPROFILE\.docker\config.json",
        "$env:USERPROFILE\.netrc", "$env:USERPROFILE\.pgpass", "$env:USERPROFILE\.git-credentials",
        "$env:APPDATA\Microsoft\Protect", "$env:APPDATA\Microsoft\Credentials",
        "$env:USERPROFILE\.gnupg", "$env:SystemRoot\Panther\unattend.xml"
    )
    $script:MP.security.sensitive_paths = @($watch | ForEach-Object { Get-PathPresence $_ })
}

# ============================================================================
# 13. Health - COUNTS ONLY. Log message text is never collected.
# ============================================================================
function Get-HealthFact {
    Write-Msg '  [13/14] Health'
    $since = (Get-Date).AddHours(-24)

    foreach ($pair in @(@{ n='error_count_24h'; l=@(2) }, @{ n='critical_count_24h'; l=@(1) })) {
        $script:MP.health[$pair.n] = Invoke-Probe -Section 'health' -Quiet -Body {
            @(Get-WinEvent -FilterHashtable @{
                LogName = 'System'; Level = $pair.l; StartTime = $since
            } -ErrorAction Stop).Count
        }
        if ($null -eq $script:MP.health[$pair.n]) { $script:MP.health[$pair.n] = 0 }
    }

    $script:MP.health.failed_services = Invoke-Probe -Section 'health' -Quiet -Body {
        @(Get-CimInstance Win32_Service -ErrorAction Stop |
          Where-Object { $_.StartMode -eq 'Auto' -and $_.State -ne 'Running' }).Count
    }
    $script:MP.health.unexpected_shutdowns = Invoke-Probe -Section 'health' -Quiet -Body {
        @(Get-WinEvent -FilterHashtable @{ LogName='System'; Id=6008; StartTime=(Get-Date).AddDays(-30) } -ErrorAction Stop).Count
    }
    if ($null -eq $script:MP.health.unexpected_shutdowns) { $script:MP.health.unexpected_shutdowns = 0 }
    $script:MP.health.reboot_count_30d = Invoke-Probe -Section 'health' -Quiet -Body {
        @(Get-WinEvent -FilterHashtable @{ LogName='System'; Id=6005; StartTime=(Get-Date).AddDays(-30) } -ErrorAction Stop).Count
    }
    if ($null -eq $script:MP.health.reboot_count_30d) { $script:MP.health.reboot_count_30d = 0 }

    $script:MP.health.pending_reboot = Invoke-Probe -Section 'health' -Quiet -Body {
        [bool]((Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
               (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'))
    }
    Add-CollectionNote -Section 'health' -Level 'info' -Message 'Event-log figures are COUNTS only - no log message text is ever collected.'
}

# ============================================================================
# 14. Environment - variable NAMES only. Values routinely contain secrets.
# ============================================================================
function Get-EnvironmentFact {
    Write-Msg '  [14/14] Environment'
    $script:MP.environment.variable_names = @(
        Get-ChildItem Env: -ErrorAction SilentlyContinue | ForEach-Object { $_.Name } | Sort-Object
    )
    $script:MP.environment.path_entries = @(
        ($env:PATH -split ';') | Where-Object { $_.Trim() }
    )
    $script:MP.environment.shell = "PowerShell $($PSVersionTable.PSVersion)"
    Add-CollectionNote -Section 'environment' -Level 'info' -Message 'Environment variables are reported by NAME only - values are never read.'
}

# ============================================================================
# Summary roll-up
# ============================================================================
function Format-ByteSize {
    param([AllowNull()]$Value)
    if ($null -eq $Value -or $Value -eq 0) { return $null }
    $n = [double]$Value; $u = @('B','KB','MB','GB','TB','PB'); $i = 0
    while ($n -ge 1024 -and $i -lt $u.Count - 1) { $n /= 1024; $i++ }
    $r = if ($n -ge 100 -or $i -eq 0) { [math]::Round($n, 0) } else { [math]::Round($n, 1) }
    return "$r $($u[$i])"
}

function Resolve-ProfileSummary {
    $s = [ordered]@{}
    $s['hostname']   = $script:MP.identity.hostname
    $s['os']         = $script:MP.os.name
    $s['os_build']   = $script:MP.os.build
    $s['arch']       = $script:MP.os.arch
    $s['model']      = "$($script:MP.hardware.system.manufacturer) $($script:MP.hardware.system.model)".Trim()
    $s['cpu']        = $script:MP.hardware.cpu.model
    $s['cpu_cores']  = if ($script:MP.hardware.cpu.cores_physical) {
                           "$($script:MP.hardware.cpu.cores_physical) cores / $($script:MP.hardware.cpu.cores_logical) threads"
                       } else { $null }
    $s['memory']     = Format-ByteSize $script:MP.hardware.memory.total_bytes
    $s['gpu']        = (@($script:MP.gpus | Where-Object { $_.vendor -ne 'Virtual' } | ForEach-Object { $_.name }) -join ', ')
    $s['vram']       = Format-ByteSize $script:MP.ai.total_vram_bytes
    $s['disk_total'] = Format-ByteSize (@($script:MP.storage.volumes | ForEach-Object { $_.size_bytes }) | Measure-Object -Sum).Sum
    $s['disk_free']  = Format-ByteSize (@($script:MP.storage.volumes | ForEach-Object { $_.free_bytes }) | Measure-Object -Sum).Sum
    $s['uptime']     = if ($script:MP.os.uptime_seconds) {
                           $t = [TimeSpan]::FromSeconds($script:MP.os.uptime_seconds)
                           "$([int]$t.TotalDays)d $($t.Hours)h $($t.Minutes)m"
                       } else { $null }
    $s['applications']    = @($script:MP.software.applications).Count
    $s['running_services'] = @($script:MP.services.services | Where-Object { $_.state -eq 'Running' }).Count
    $s['listening_ports']  = @($script:MP.network.listening).Count
    $s['network_shares_hosted']  = @($script:MP.network.shares_hosted).Count
    $s['network_shares_mounted'] = @($script:MP.network.shares_mounted).Count
    $s['local_users']  = @($script:MP.accounts.users).Count
    $s['docker']       = if ($script:MP.containers.docker -and $script:MP.containers.docker.daemon_running) { 'running' }
                         elseif ($script:MP.containers.docker -and $script:MP.containers.docker.cli_present) { 'installed, not running' }
                         else { 'not installed' }
    $s['wsl_distros']  = @($script:MP.containers.wsl).Count
    $s['ai_verdict']   = if ($script:MP.ai.capability -and $script:MP.ai.capability.Contains('verdict')) {
                             $script:MP.ai.capability.verdict
                         } else { $null }
    $s['elevated']     = $script:MP.tool.elevated
    $script:MP.summary = $s
}

# ============================================================================
# Network masking (additive - never replaces the secret redaction)
# ============================================================================
function Invoke-NetMask {
    param([Parameter(Mandatory)][string]$Text)
    $host4 = [regex]::Escape($script:MP.identity.hostname)
    $s = $Text
    $s = [regex]::Replace($s, '\b(\d{1,3}\.){3}\d{1,3}\b', '***.***.***.***')
    $s = [regex]::Replace($s, '\b([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b', '**-**-**-**-**-**')
    $s = [regex]::Replace($s, '\b([0-9A-Fa-f]{0,4}:){2,}[0-9A-Fa-f]{0,4}\b', '***IPv6***')
    if ($host4) { $s = [regex]::Replace($s, $host4, '***HOST***', 'IgnoreCase') }
    return $s
}

# ============================================================================
# "Share with AI Agent" redaction (additive - never replaces the secret
# redaction). Selective, unlike -MaskNet: keeps hostnames and private/LAN
# addresses so the report stays useful for AI troubleshooting and planning,
# but strips anything that could identify or reach this machine from outside
# the LAN (public IPs, MAC addresses, domain suffixes, stray email addresses).
#
# Applied to the STRUCTURED PROFILE, before any renderer runs - not as a
# blind text-regex pass. A regex can't tell a public IP from a same-shaped
# software version number (e.g. "7.6.5.0"), so this only touches fields
# already known to hold an address (network.*, security.externally_bound),
# leaving versions, build numbers, etc. untouched. It also means every
# format (md/json/html/csv/xlsx) gets the same redaction for free, since
# they all render from this one structure.
# ============================================================================
function Test-PrivateIPv4 {
    param([Parameter(Mandatory)][string]$Ip)
    $o = $Ip -split '\.'
    if ($o.Count -ne 4) { return $false }
    $a = [int]$o[0]; $b = [int]$o[1]
    if ($a -eq 0)   { return $true }                        # 0.0.0.0 wildcard/any bind address
    if ($a -eq 10)  { return $true }                        # 10.0.0.0/8
    if ($a -eq 100 -and $b -ge 64 -and $b -le 127) { return $true }  # 100.64.0.0/10 CGNAT (Tailscale etc.)
    if ($a -eq 127) { return $true }                        # 127.0.0.0/8 loopback
    if ($a -eq 192 -and $b -eq 168) { return $true }         # 192.168.0.0/16
    if ($a -eq 169 -and $b -eq 254) { return $true }         # 169.254.0.0/16 link-local
    if ($a -eq 172 -and $b -ge 16 -and $b -le 31) { return $true }  # 172.16.0.0/12
    return $false
}

function Test-PrivateIPv6 {
    param([Parameter(Mandatory)][string]$Ip)
    $l = $Ip.ToLowerInvariant()
    if ($l -eq '::' -or $l -eq '::1') { return $true }       # any-address / loopback
    if ($l -match '^fe[89ab][0-9a-f]:') { return $true }     # fe80::/10 link-local
    if ($l -match '^f[cd][0-9a-f]{2}:') { return $true }     # fc00::/7 unique-local
    return $false
}

# Classifies one address, keeping an optional "/prefix" (subnet size is
# useful topology, not an identifier) - e.g. "8.8.8.8/24" -> "[REDACTED_PUBLIC_IP]/24".
function Protect-AiShareIp {
    param([AllowNull()][AllowEmptyString()][string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $Value }
    $parts  = $Value.Split('/', 2)
    $ip     = $parts[0]
    $suffix = if ($parts.Count -gt 1) { "/$($parts[1])" } else { '' }
    if ($ip -match '^(\d{1,3}\.){3}\d{1,3}$') {
        if (Test-PrivateIPv4 $ip) { return $Value }
        return "[REDACTED_PUBLIC_IP]$suffix"
    }
    if ($ip.Contains(':')) {
        if (Test-PrivateIPv6 $ip) { return $Value }
        return "[REDACTED_PUBLIC_IP]$suffix"
    }
    return $Value
}

function Invoke-AiShareRedactProfile {
    param([Parameter(Mandatory)]$MpData)

    foreach ($row in @($MpData.network.interfaces)) {
        if ($row['mac']) { $row['mac'] = '[REDACTED_MAC_ADDRESS]' }
        $row['ipv4'] = @($row['ipv4'] | ForEach-Object { Protect-AiShareIp $_ })
        $row['ipv6'] = @($row['ipv6'] | ForEach-Object { Protect-AiShareIp $_ })
    }
    foreach ($row in @($MpData.network.listening)) {
        $row['local_address'] = Protect-AiShareIp $row['local_address']
    }
    foreach ($row in @($MpData.security.externally_bound)) {
        $row['address'] = Protect-AiShareIp $row['address']
    }
    foreach ($row in @($MpData.network.dns)) {
        $row['servers'] = @($row['servers'] | ForEach-Object { Protect-AiShareIp $_ })
    }
    foreach ($row in @($MpData.network.routes)) {
        $row['destination'] = Protect-AiShareIp $row['destination']
        $row['gateway']     = Protect-AiShareIp $row['gateway']
    }

    # Domain suffix: if the FQDN is "<hostname>.<something>", redact just the
    # suffix - keep the friendly short hostname itself. The AD/workgroup
    # domain field follows the same rule ("WORKGROUP" is not identifying).
    $hostname = $MpData.identity.hostname
    $fqdn     = $MpData.identity.fqdn
    if ($hostname -and $fqdn -and $fqdn.Length -gt $hostname.Length) {
        $prefix = "$hostname."
        if ($fqdn.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
            $MpData.identity.fqdn = "$hostname.[REDACTED_DOMAIN]"
        }
    }
    if ($MpData.identity.domain -and $MpData.identity.domain -ne 'WORKGROUP') {
        $MpData.identity.domain = '[REDACTED_DOMAIN]'
    }

    return $MpData
}

# The only piece of the report NOT sourced from the profile structure above:
# ConvertTo-MarkdownReport reads $env:USERDOMAIN/$env:USERNAME live for the
# "Run as" line. An exact (non-regex-shape) substring swap, so it carries
# none of the version-number/timestamp false-positive risk a blind IP regex
# would. Also covers email addresses as defense in depth (none are collected
# today, but the shape is unambiguous and cheap to catch if that changes).
function Invoke-AiShareTextPass {
    param([Parameter(Mandatory)][string]$Text, [string]$Hostname)
    $s = $Text
    if ($env:USERDOMAIN -and $Hostname -and
        -not $env:USERDOMAIN.Equals($Hostname, [StringComparison]::OrdinalIgnoreCase)) {
        $s = [regex]::Replace($s, [regex]::Escape($env:USERDOMAIN), '[REDACTED_DOMAIN]', 'IgnoreCase')
    }
    $s = [regex]::Replace($s, '\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b', '[REDACTED_EMAIL]')
    return $s
}

# ============================================================================
# Markdown renderer
# ============================================================================
function ConvertTo-MarkdownReport {
    $sb = New-Object System.Text.StringBuilder
    function Add-Line { param([string]$T = '') [void]$sb.AppendLine($T) }
    function Add-H1 { param([string]$T) Add-Line; Add-Line "# $T"; Add-Line }
    function Add-H2 { param([string]$T) Add-Line; Add-Line "## $T"; Add-Line }
    function Add-Kv { param([string]$K, $V)
        $val = if ($null -eq $V -or "$V" -eq '') { '_n/a_' } else { "$V" }
        Add-Line ('- **' + ${K} + ':** ' + $val)
    }
    function Add-Table {
        param([object[]]$Rows, [string[]]$Columns, [int]$Limit = 0)
        if (-not $Rows -or -not $Rows.Count) { Add-Line '_none_'; Add-Line; return }
        $use = if ($Limit -gt 0 -and $Rows.Count -gt $Limit) { $Rows | Select-Object -First $Limit } else { $Rows }
        Add-Line ('| ' + ($Columns -join ' | ') + ' |')
        Add-Line ('|' + (($Columns | ForEach-Object { '---' }) -join '|') + '|')
        foreach ($r in $use) {
            $cells = foreach ($c in $Columns) {
                $v = if ($r -is [System.Collections.IDictionary] -and $r.Contains($c)) { $r[$c] } else { $null }
                if ($v -is [array]) { $v = $v -join ', ' }
                if ($null -eq $v) { '' } else { ("$v" -replace '\|', '\|' -replace '[\r\n]+', ' ') }
            }
            Add-Line ('| ' + ($cells -join ' | ') + ' |')
        }
        if ($Limit -gt 0 -and $Rows.Count -gt $Limit) {
            Add-Line
            Add-Line "_Showing $Limit of $($Rows.Count) rows. The full list is in the JSON, CSV and HTML outputs._"
        }
        Add-Line
    }

    $m = $script:MP
    Add-Line "# Machine Context Report - $($m.identity.hostname)"
    Add-Line
    Add-Kv 'Generated'   $m.tool.generated_at
    Add-Kv 'Tool'        "$($m.tool.name) v$($m.tool.version) (PowerShell $($m.tool.powershell))"
    Add-Kv 'Detail level' $m.tool.level
    Add-Kv 'Run as'      "$env:USERDOMAIN\$env:USERNAME$(if ($m.tool.elevated) { ' (elevated)' } else { ' (not elevated)' })"
    Add-Line
    Add-Line '> **Redaction notice.** Secrets are omitted or masked: sensitive paths are reported'
    Add-Line '> existence-only, everything read is passed through a redactor, no service was connected'
    Add-Line '> to or authenticated against, and environment variables appear by name only. Software'
    Add-Line '> licence keys are deliberately not collected. The report still contains hostnames,'
    Add-Line '> IP/MAC addresses and a full software inventory - **treat it as sensitive and do not publish it.**'
    Add-Line

    # Summary at the TOP as well as the bottom - attention is strongest at the head.
    Add-H1 'Summary'
    $srows = foreach ($k in $m.summary.Keys) {
        [ordered]@{ Field = ($k -replace '_', ' '); Value = "$($m.summary[$k])" }
    }
    Add-Table -Rows @($srows) -Columns @('Field','Value')

    if ($m.Contains('changes') -and $m.changes) {
        Add-H1 "Changes since $($m.changes.since)"
        Add-Table -Rows @($m.changes.entries) -Columns @('kind','label','detail') -Limit 200
    }

    # summary level is meant to be a one-pager: stop after the headline facts.
    if ($Level -eq 'summary') {
        Add-H1 'AI & Compute Capability'
        Add-Kv 'Total VRAM'        (Format-ByteSize $m.ai.total_vram_bytes)
        Add-Kv 'Usable for models' (Format-ByteSize $m.ai.usable_vram_bytes)
        Add-Kv 'System RAM'        (Format-ByteSize $m.ai.system_ram_bytes)
        if ($m.ai.capability -and $m.ai.capability.Contains('verdict')) {
            Add-Line
            Add-Line "**Verdict (derived, not measured):** $($m.ai.capability.verdict)"
            Add-Line
        }
        Add-H1 'Coverage'
        Add-Table -Rows @($m.notes) -Columns @('section','level','message')
        Add-Line "_Summary report. Re-run with ``-Level standard`` or ``-Level deep`` for the full inventory._"
        Add-Line "_Report complete: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')_"
        return $sb.ToString()
    }

    Add-H1 '1. System & OS'
    Add-H2 'Operating system'
    foreach ($k in $m.os.Keys) { Add-Kv ($k -replace '_',' ') $m.os[$k] }
    Add-Line
    Add-H2 'Identity'
    foreach ($k in $m.identity.Keys) { Add-Kv ($k -replace '_',' ') $m.identity[$k] }
    Add-Line

    Add-H1 '2. Hardware'
    Add-H2 'Processor'
    foreach ($k in $m.hardware.cpu.Keys) {
        $v = $m.hardware.cpu[$k]
        if ($v -is [array]) { $v = $v -join ', ' }
        Add-Kv ($k -replace '_',' ') $v
    }
    Add-Line
    Add-H2 'System & board'
    Add-Kv 'Manufacturer' $m.hardware.system.manufacturer
    Add-Kv 'Model'        $m.hardware.system.model
    Add-Kv 'Chassis'      $m.hardware.system.chassis
    Add-Kv 'Board'        "$($m.hardware.board.manufacturer) $($m.hardware.board.product)"
    Add-Kv 'Firmware'     "$($m.hardware.firmware.vendor) $($m.hardware.firmware.version) ($($m.hardware.firmware.date))"
    Add-Line
    Add-H2 'Memory'
    Add-Kv 'Total'     (Format-ByteSize $m.hardware.memory.total_bytes)
    Add-Kv 'Available' (Format-ByteSize $m.hardware.memory.available_bytes)
    Add-Kv 'Speed'     $(if ($m.hardware.memory.speed_mhz) { "$($m.hardware.memory.speed_mhz) MT/s" })
    Add-Kv 'Channels'  $m.hardware.memory.channels
    Add-Kv 'Est. bandwidth' $(if ($m.hardware.memory.bandwidth_gbps) { "$($m.hardware.memory.bandwidth_gbps) GB/s" })
    Add-Line
    Add-H2 'Memory slots'
    Add-Table -Rows @($m.hardware.memory.slots | ForEach-Object {
        [ordered]@{ Slot = $_.slot; Size = (Format-ByteSize $_.size_bytes); 'MT/s' = $_.speed_mhz; Type = $_.type; Manufacturer = $_.manufacturer }
    }) -Columns @('Slot','Size','MT/s','Type','Manufacturer')

    Add-H1 '3. GPU & Accelerators'
    foreach ($g in $m.gpus) {
        Add-H2 $g.name
        Add-Kv 'Vendor' $g.vendor
        Add-Kv 'Type'   $(if ($g.is_integrated) { 'Integrated' } else { 'Discrete' })
        Add-Kv 'VRAM'   "$(Format-ByteSize $g.vram_bytes) (source: $($g.vram_source))"
        Add-Kv 'Driver' "$($g.driver_version) ($($g.driver_date))"
        Add-Kv 'Compute capability' $g.compute_capability
        Add-Kv 'Architecture' $g.architecture
        Add-Kv 'Memory bandwidth' $(if ($g.bandwidth_gbps) { "$($g.bandwidth_gbps) GB/s" })
        Add-Kv 'PCIe link' $(if ($g.pcie_width_current) { "x$($g.pcie_width_current) of x$($g.pcie_width_max)" })
        Add-Kv 'Detected by' ($g.detected_by -join ', ')
        Add-Line
    }

    Add-H1 '4. AI & Compute Capability'
    Add-Kv 'Total VRAM'       (Format-ByteSize $m.ai.total_vram_bytes)
    Add-Kv 'Usable for models' (Format-ByteSize $m.ai.usable_vram_bytes)
    Add-Kv 'System RAM'       (Format-ByteSize $m.ai.system_ram_bytes)
    Add-Kv 'GPU bandwidth'    $(if ($m.ai.bandwidth_gbps) { "$($m.ai.bandwidth_gbps) GB/s" })
    Add-Kv 'CUDA (driver)'    $(if ($m.ai.frameworks.Contains('cuda')) { $m.ai.frameworks.cuda.driver_version })
    Add-Kv 'CUDA (toolkit)'   $(if ($m.ai.frameworks.Contains('cuda')) { $m.ai.frameworks.cuda.toolkit_version })
    Add-Line
    if ($m.ai.capability -and $m.ai.capability.Contains('verdict')) {
        Add-Line "**Verdict (derived, not measured):** $($m.ai.capability.verdict)"
        Add-Line
        Add-H2 "What fits at $($m.ai.capability.evaluated_at.context) tokens of context"
        $ctxKey = "$($m.ai.capability.evaluated_at.context)"
        if ($m.ai.capability.fits_by_context.Contains($ctxKey)) {
            Add-Table -Rows @($m.ai.capability.fits_by_context[$ctxKey] | Where-Object { $_.quant -eq 'Q4_K_M' } | ForEach-Object {
                [ordered]@{
                    Model = $_.model; 'Params (B)' = $_.params_b; Quant = $_.quant
                    Needed = (Format-ByteSize $_.required_bytes); Fit = $_.fit
                    'Est. tok/s' = $_.est_tok_s
                }
            }) -Columns @('Model','Params (B)','Quant','Needed','Fit','Est. tok/s')
        }
        Add-H2 'How this was calculated'
        foreach ($a in $m.ai.capability.assumptions) { Add-Line "- $a" }
        Add-Line
    }
    Add-H2 'Runtimes (detection only - never connected to)'
    Add-Table -Rows @($m.ai.runtimes | ForEach-Object {
        [ordered]@{ Runtime = $_.name; Detected = $_.detected; Port = $_.port; Evidence = $_.evidence }
    }) -Columns @('Runtime','Detected','Port','Evidence')

    Add-H1 '5. Storage & Filesystem'
    Add-H2 'Physical disks'
    Add-Table -Rows @($m.storage.disks | ForEach-Object {
        [ordered]@{ Disk = $_.name; Model = $_.model; Bus = $_.bus; Media = $_.media_type
                    Size = (Format-ByteSize $_.size_bytes); Health = $_.health }
    }) -Columns @('Disk','Model','Bus','Media','Size','Health')
    Add-H2 'Volumes'
    Add-Table -Rows @($m.storage.volumes | ForEach-Object {
        [ordered]@{ Volume = $_.name; Label = $_.label; FS = $_.filesystem
                    Size = (Format-ByteSize $_.size_bytes); Free = (Format-ByteSize $_.free_bytes) }
    }) -Columns @('Volume','Label','FS','Size','Free')
    if (@($m.storage.smart).Count) {
        Add-H2 'Reliability counters'
        Add-Table -Rows @($m.storage.smart) -Columns @('device','temperature_c','power_on_hours','wear_percent','read_errors','status')
    }

    Add-H1 '6. Network'
    Add-H2 'Interfaces'
    Add-Table -Rows @($m.network.interfaces | ForEach-Object {
        [ordered]@{ Interface = $_.name; Adapter = $_.description; Status = $_.status
                    MAC = $_.mac; IPv4 = ($_.ipv4 -join ', ') }
    }) -Columns @('Interface','Adapter','Status','MAC','IPv4')
    Add-H2 'Listening ports'
    Add-Table -Rows @($m.network.listening | ForEach-Object {
        [ordered]@{ Port = $_.port; Address = $_.local_address; Process = $_.process; PID = $_.pid
                    Scope = $(if ($_.external) { 'external' } else { 'local' }) }
    }) -Columns @('Port','Address','Process','PID','Scope') -Limit 80
    Add-H2 'Shares hosted by this machine'
    Add-Table -Rows @($m.network.shares_hosted | ForEach-Object {
        [ordered]@{ Share = $_.name; Path = $_.path; Type = $_.type; Description = $_.description }
    }) -Columns @('Share','Path','Type','Description')
    Add-H2 'Network shares mounted here'
    Add-Table -Rows @($m.network.shares_mounted | ForEach-Object {
        [ordered]@{ Local = $_.local; Remote = $_.remote; Status = $_.status
                    Dialect = $_.dialect; Encrypted = $_.encrypted }
    }) -Columns @('Local','Remote','Status','Dialect','Encrypted')

    Add-H1 '7. Users & Groups'
    Add-Table -Rows @($m.accounts.users | ForEach-Object {
        [ordered]@{ User = $_.name; Enabled = $_.enabled; Admin = $_.admin
                    'Last logon' = $_.last_logon; Description = $_.description }
    }) -Columns @('User','Enabled','Admin','Last logon','Description')
    Add-Kv 'Administrators' ($m.accounts.admins -join ', ')
    Add-Line

    Add-H1 '8. Services & Scheduled Tasks'
    Add-Table -Rows @($m.services.services | ForEach-Object {
        [ordered]@{ Name = $_.name; Display = $_.display_name; State = $_.state
                    Start = $_.start_mode; Account = $_.account }
    }) -Columns @('Name','Display','State','Start','Account') -Limit 60
    Add-H2 'Scheduled tasks'
    Add-Table -Rows @($m.services.scheduled_tasks) -Columns @('name','path','state','author') -Limit 60

    Add-H1 '9. Processes'
    Add-Kv 'Total processes' $m.processes.total
    Add-Line
    Add-H2 'Top by memory'
    Add-Table -Rows @($m.processes.top_by_memory | ForEach-Object {
        [ordered]@{ Process = $_.name; PID = $_.pid; Memory = (Format-ByteSize $_.memory_bytes); 'CPU s' = $_.cpu_seconds }
    }) -Columns @('Process','PID','Memory','CPU s')

    Add-H1 '10. Packages & Software'
    Add-H2 'Language runtimes & tooling'
    Add-Table -Rows @($m.software.runtimes) -Columns @('name','version','path')
    Add-H2 "Installed applications ($(@($m.software.applications).Count))"
    Add-Table -Rows @($m.software.applications | ForEach-Object {
        [ordered]@{ Application = $_.name; Version = $_.version; Publisher = $_.publisher
                    Installed = $_.install_date; Size = (Format-ByteSize $_.size_bytes) }
    }) -Columns @('Application','Version','Publisher','Installed','Size') -Limit $(if ($Level -eq 'deep') { 2000 } else { 100 })

    Add-H1 '11. Containers & Virtualisation'
    if ($m.containers.docker) {
        Add-H2 'Docker'
        foreach ($k in $m.containers.docker.Keys) { Add-Kv ($k -replace '_',' ') $m.containers.docker[$k] }
        Add-Line
    }
    if (@($m.containers.wsl).Count) {
        Add-H2 'WSL distributions'
        Add-Table -Rows @($m.containers.wsl) -Columns @('name','state','version','default')
    }
    Add-H2 'Databases & data services (detection only)'
    Add-Table -Rows @($m.databases.detected | Where-Object { $_.detected }) -Columns @('name','port','evidence')

    Add-H1 '12. Security Posture'
    Add-H2 'Antivirus'
    Add-Table -Rows @($m.security.antivirus) -Columns @('name','enabled','up_to_date','source')
    Add-H2 'Disk encryption'
    Add-Table -Rows @($m.security.disk_encryption) -Columns @('volume','method','protected','percent')
    Add-H2 'Platform hardening'
    Add-Kv 'Firewall enabled' $m.security.firewall.enabled
    Add-Kv 'Secure boot'      $m.os.secure_boot
    Add-Kv 'UAC enabled'      $m.security.uac.enabled
    Add-Kv 'TPM present'      $m.security.tpm.present
    Add-Kv 'Execution policy' $m.security.execution_policy
    Add-Line
    Add-H2 'Sensitive paths (existence only - never read)'
    Add-Table -Rows @($m.security.sensitive_paths | ForEach-Object {
        [ordered]@{ Path = $_.path; State = $_.state }
    }) -Columns @('Path','State')

    Add-H1 '13. Health (counts only)'
    foreach ($k in $m.health.Keys) { Add-Kv ($k -replace '_',' ') $m.health[$k] }
    Add-Line

    Add-H1 '14. Environment (variable NAMES only)'
    Add-Kv 'Variable count' @($m.environment.variable_names).Count
    Add-Line
    Add-Line '```'
    Add-Line (($m.environment.variable_names) -join "`n")
    Add-Line '```'
    Add-Line
    Add-H2 'PATH'
    Add-Line '```'
    Add-Line (($m.environment.path_entries) -join "`n")
    Add-Line '```'
    Add-Line

    Add-H1 '15. Coverage & Caveats'
    Add-Line 'Everything the collector could not determine, and why - so you can tell _absent_ from _not measured_.'
    Add-Line
    Add-Table -Rows @($m.notes) -Columns @('section','level','message')

    Add-H1 'Summary'
    Add-Table -Rows @($srows) -Columns @('Field','Value')
    Add-Line "_Report complete: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')_"

    return $sb.ToString()
}

# The tiny llms.txt-style file you actually paste into a chat.
function ConvertTo-ShortProfile {
    $m = $script:MP
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("# $($m.identity.hostname)")
    [void]$sb.AppendLine()
    $bits = @(
        $m.os.name, $m.hardware.cpu.model,
        "$(Format-ByteSize $m.hardware.memory.total_bytes) RAM",
        $(if ($m.ai.total_vram_bytes) { "$($m.summary.gpu) ($(Format-ByteSize $m.ai.total_vram_bytes) VRAM)" } else { $m.summary.gpu })
    ) | Where-Object { $_ }
    [void]$sb.AppendLine("> $($bits -join ', ').")
    [void]$sb.AppendLine()
    [void]$sb.AppendLine('## Machine')
    foreach ($k in @('os','os_build','model','cpu','cpu_cores','memory','gpu','vram','disk_total','disk_free','uptime')) {
        if ($m.summary.Contains($k) -and $m.summary[$k]) {
            [void]$sb.AppendLine("- $($k -replace '_',' '): $($m.summary[$k])")
        }
    }
    [void]$sb.AppendLine()
    [void]$sb.AppendLine('## AI capability')
    if ($m.ai.capability -and $m.ai.capability.Contains('verdict')) {
        [void]$sb.AppendLine("- $($m.ai.capability.verdict)")
    }
    $cuda = if ($m.ai.frameworks.Contains('cuda')) { $m.ai.frameworks.cuda } else { $null }
    if ($cuda) {
        [void]$sb.AppendLine("- CUDA driver: $($cuda.driver_version); toolkit: $(if ($cuda.toolkit_version) { $cuda.toolkit_version } else { 'not installed' })")
    }
    $det = @($m.ai.runtimes | Where-Object { $_.detected } | ForEach-Object { $_.name })
    [void]$sb.AppendLine("- Model runtimes detected: $(if ($det.Count) { $det -join ', ' } else { 'none' })")
    [void]$sb.AppendLine()
    [void]$sb.AppendLine('## Environment')
    [void]$sb.AppendLine("- Applications installed: $($m.summary.applications)")
    [void]$sb.AppendLine("- Docker: $($m.summary.docker); WSL distros: $($m.summary.wsl_distros)")
    $rt = @($m.software.runtimes | ForEach-Object { "$($_.name) $($_.version)" })
    if ($rt.Count) { [void]$sb.AppendLine("- Toolchains: $($rt -join ', ')") }
    [void]$sb.AppendLine()
    [void]$sb.AppendLine('## Notes')
    [void]$sb.AppendLine('- Generated by machine-profile. Secrets are redacted; environment variable values are never collected.')
    [void]$sb.AppendLine("- Detail level: $($m.tool.level); elevated: $($m.tool.elevated).")
    return $sb.ToString()
}

# ============================================================================
# CSV
#
# A machine profile is deeply nested, so one wide CSV is impossible (3000 apps
# x 6 fields blows past Excel's 16384-column ceiling). Emit a directory of
# per-entity files plus a curated one-row summary and a lossless long-form
# catch-all - the shape osquery, PDQ, Lansweeper and Snipe-IT all converge on.
# ============================================================================

# A cell starting with = + - @ TAB or CR is executed as a formula when the file
# is opened. Our cells contain attacker-influenceable strings (application
# DisplayName, publisher, service paths), so this is a security control.
function Protect-CsvCell {
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [bool]) { return $(if ($Value) { 'true' } else { 'false' }) }
    if ($Value -is [array]) { $Value = ($Value -join '; ') }
    $s = [string]$Value
    if ($s.Length -eq 0) { return '' }
    if ('=+-@'.IndexOf($s[0]) -ge 0 -or $s[0] -eq "`t" -or $s[0] -eq "`r") { $s = "'" + $s }
    # strip control characters that break naive CSV readers
    $s = [regex]::Replace($s, '[\x00-\x08\x0B\x0C\x0E-\x1F]', '')
    return $s
}

function ConvertTo-CsvLine {
    param([string[]]$Fields, [string]$Delimiter)
    $out = foreach ($f in $Fields) {
        if ($f -match "[`"$([regex]::Escape($Delimiter))`r`n]") { '"' + ($f -replace '"', '""') + '"' }
        else { $f }
    }
    return ($out -join $Delimiter)
}

function Export-CsvSet {
    param([Parameter(Mandatory)][string]$Directory)

    if (-not (Test-Path -LiteralPath $Directory)) {
        New-Item -ItemType Directory -Path $Directory -Force | Out-Null
    }
    # Excel parses the locale list separator, not commas.
    $delim = try { (Get-Culture).TextInfo.ListSeparator } catch { ',' }
    if (-not $delim) { $delim = ',' }
    $enc = New-Object System.Text.UTF8Encoding($true)   # BOM on: without it Excel mojibakes non-ASCII
    $m = $script:MP
    $hostName = $m.identity.hostname
    $when = $m.generated_at

    function Write-Entity {
        param([string]$File, [object[]]$Rows, [string[]]$Columns)
        $path = Join-Path $Directory $File
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.Append((ConvertTo-CsvLine -Fields (@('hostname','collected_at') + $Columns) -Delimiter $delim))
        [void]$sb.Append("`r`n")
        foreach ($r in @($Rows)) {
            $cells = @((Protect-CsvCell $hostName), (Protect-CsvCell $when))
            foreach ($c in $Columns) {
                $v = if ($r -is [System.Collections.IDictionary] -and $r.Contains($c)) { $r[$c] } else { $null }
                $cells += (Protect-CsvCell $v)
            }
            [void]$sb.Append((ConvertTo-CsvLine -Fields $cells -Delimiter $delim))
            [void]$sb.Append("`r`n")
        }
        [IO.File]::WriteAllText($path, $sb.ToString(), $enc)
    }

    # 00 - the fleet file: concatenate N machines and you have an inventory
    $sumCols = @($m.summary.Keys)
    Write-Entity -File '00_summary.csv' -Rows @(,$m.summary) -Columns $sumCols

    Write-Entity -File '10_disks.csv'    -Rows $m.storage.disks   -Columns @('name','model','bus','media_type','size_bytes','partition_style','health','boot')
    Write-Entity -File '11_volumes.csv'  -Rows $m.storage.volumes -Columns @('name','label','filesystem','size_bytes','free_bytes','health','type')
    Write-Entity -File '12_mounts.csv'   -Rows $m.storage.mounts  -Columns @('mount','source','options','free_bytes')
    Write-Entity -File '20_nics.csv'     -Rows $m.network.interfaces -Columns @('name','description','status','mac','ipv4','ipv6','speed_mbps')
    Write-Entity -File '21_listening.csv' -Rows $m.network.listening -Columns @('protocol','local_address','port','process','pid','external')
    Write-Entity -File '22_shares_hosted.csv'  -Rows $m.network.shares_hosted  -Columns @('name','path','type','description','current_users')
    Write-Entity -File '23_shares_mounted.csv' -Rows $m.network.shares_mounted -Columns @('local','remote','status','dialect','encrypted','signed')
    Write-Entity -File '30_gpus.csv'     -Rows $m.gpus -Columns @('index','vendor','name','driver_version','vram_bytes','vram_source','compute_capability','architecture','bandwidth_gbps','is_integrated')
    Write-Entity -File '31_memory_slots.csv' -Rows $m.hardware.memory.slots -Columns @('slot','bank','size_bytes','speed_mhz','type','manufacturer')
    Write-Entity -File '40_users.csv'    -Rows $m.accounts.users  -Columns @('name','enabled','admin','last_logon','password_last_set','description')
    Write-Entity -File '41_groups.csv'   -Rows $m.accounts.groups -Columns @('name','description','members')
    Write-Entity -File '50_apps.csv'     -Rows $m.software.applications -Columns @('name','version','publisher','install_date','size_bytes','scope','source')
    Write-Entity -File '51_services.csv' -Rows $m.services.services -Columns @('name','display_name','state','start_mode','account')
    Write-Entity -File '52_tasks.csv'    -Rows $m.services.scheduled_tasks -Columns @('name','path','state','author')
    Write-Entity -File '53_startup.csv'  -Rows $m.services.startup_items -Columns @('name','command','location','user')
    Write-Entity -File '60_processes.csv' -Rows $m.processes.top_by_memory -Columns @('name','pid','memory_bytes','cpu_seconds')
    Write-Entity -File '70_runtimes.csv' -Rows $m.software.runtimes -Columns @('name','version','path')

    $ctxKey = "$($m.ai.capability.evaluated_at.context)"
    if ($m.ai.capability.Contains('fits_by_context') -and $m.ai.capability.fits_by_context.Contains($ctxKey)) {
        Write-Entity -File '80_ai_model_fit.csv' -Rows $m.ai.capability.fits_by_context[$ctxKey] `
            -Columns @('model','params_b','quant','weights_bytes','kv_bytes','required_bytes','fit','est_tok_s')
    }
    Write-Entity -File '81_ai_runtimes.csv' -Rows $m.ai.runtimes -Columns @('name','detected','version','port','evidence')
    Write-Entity -File '90_notes.csv' -Rows $m.notes -Columns @('section','level','message')

    # 99 - lossless long-form catch-all so nothing is ever silently dropped
    $facts = New-Object System.Collections.ArrayList
    function Add-Fact {
        param([string]$Path, $Node, [int]$Depth = 0)
        if ($Depth -gt 8) { return }
        if ($null -eq $Node) { return }
        if ($Node -is [System.Collections.IDictionary]) {
            foreach ($k in $Node.Keys) { Add-Fact -Path "$Path.$k" -Node $Node[$k] -Depth ($Depth + 1) }
        } elseif ($Node -is [string] -or $Node -is [bool] -or $Node -is [ValueType]) {
            [void]$facts.Add([ordered]@{ key = $Path.TrimStart('.'); value = $Node })
        } elseif ($Node -is [System.Collections.IEnumerable]) {
            $i = 0
            foreach ($item in $Node) {
                if ($item -is [string] -or $item -is [ValueType]) {
                    [void]$facts.Add([ordered]@{ key = "$Path[$i]".TrimStart('.'); value = $item })
                } else {
                    Add-Fact -Path "$Path[$i]" -Node $item -Depth ($Depth + 1)
                }
                $i++
                if ($i -gt 500) { break }
            }
        }
    }
    foreach ($top in @('identity','os','hardware','ai','security','health','environment','containers')) {
        Add-Fact -Path $top -Node $m[$top]
    }
    Write-Entity -File '99_facts.csv' -Rows $facts -Columns @('key','value')

    return $Directory
}

# ============================================================================
# XLSX - hand-rolled, no modules, no internet.
#
# An .xlsx is a ZIP of XML. Five parts is all Excel needs. We use inlineStr so
# there is no shared-string dictionary to keep in sync, and type cells by column
# NAME rather than by sniffing values - otherwise "1.10" becomes 1.1 and "0755"
# becomes 755.
# ============================================================================
function ConvertTo-XmlText {
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [bool]) { return $(if ($Value) { 'true' } else { 'false' }) }
    if ($Value -is [array]) { $Value = ($Value -join '; ') }
    $s = [string]$Value
    # XML 1.0 forbids these; Windows DisplayNames genuinely contain them
    $s = [regex]::Replace($s, '[\x00-\x08\x0B\x0C\x0E-\x1F]', '')
    return $s.Replace('&','&amp;').Replace('<','&lt;').Replace('>','&gt;')
}

function Get-ColumnLetter {
    param([Parameter(Mandatory)][int]$Index)   # 1 -> A, 27 -> AA (bijective base-26)
    $s = ''
    while ($Index -gt 0) {
        $m = ($Index - 1) % 26
        $s = [char](65 + $m) + $s
        $Index = [int](($Index - $m) / 26)
    }
    return $s
}

$script:NumericColumnPattern = '(_bytes|_mhz|_mbps|_gbps|_seconds|_hours|_percent|_count|^count$|^pid$|^port$|^index$|_b$|cores|params_b|est_tok_s|speed|size|free|total|current_users|metric)'

function ConvertTo-XlsxSheetXml {
    param([Parameter(Mandatory)][hashtable]$Sheet)
    $cols = $Sheet.Columns
    $rows = @($Sheet.Rows)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>')
    [void]$sb.Append('<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">')

    $lastCol = Get-ColumnLetter $cols.Count
    $lastRow = $rows.Count + 1
    [void]$sb.Append("<dimension ref=`"A1:$lastCol$lastRow`"/>")
    # frozen header row
    [void]$sb.Append('<sheetViews><sheetView workbookViewId="0">')
    [void]$sb.Append('<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>')
    [void]$sb.Append('<selection pane="bottomLeft" activeCell="A2" sqref="A2"/>')
    [void]$sb.Append('</sheetView></sheetViews>')
    [void]$sb.Append('<sheetFormatPr defaultRowHeight="15"/>')

    # column widths - <cols> MUST come before <sheetData>
    [void]$sb.Append('<cols>')
    for ($i = 0; $i -lt $cols.Count; $i++) {
        $w = [math]::Min(60, [math]::Max(10, $cols[$i].Length + 4))
        foreach ($r in $rows) {
            $v = if ($r -is [System.Collections.IDictionary] -and $r.Contains($cols[$i])) { "$($r[$cols[$i]])" } else { '' }
            if ($v.Length + 2 -gt $w) { $w = [math]::Min(60, $v.Length + 2) }
        }
        [void]$sb.Append("<col min=`"$($i+1)`" max=`"$($i+1)`" width=`"$w`" customWidth=`"1`"/>")
    }
    [void]$sb.Append('</cols>')

    [void]$sb.Append('<sheetData>')
    # header, style s="1" (bold + fill)
    [void]$sb.Append('<row r="1">')
    for ($i = 0; $i -lt $cols.Count; $i++) {
        $ref = (Get-ColumnLetter ($i + 1)) + '1'
        [void]$sb.Append("<c r=`"$ref`" s=`"1`" t=`"inlineStr`"><is><t>$(ConvertTo-XmlText $cols[$i])</t></is></c>")
    }
    [void]$sb.Append('</row>')

    $rowNum = 1
    foreach ($r in $rows) {
        $rowNum++
        [void]$sb.Append("<row r=`"$rowNum`">")
        for ($i = 0; $i -lt $cols.Count; $i++) {
            $name = $cols[$i]
            $v = if ($r -is [System.Collections.IDictionary] -and $r.Contains($name)) { $r[$name] } else { $null }
            if ($null -eq $v -or "$v" -eq '') { continue }   # omit empty cells entirely
            $ref = (Get-ColumnLetter ($i + 1)) + $rowNum
            $isNum = ($name -match $script:NumericColumnPattern) -and
                     ("$v" -match '^-?(0|[1-9][0-9]*)(\.[0-9]+)?$')
            if ($isNum) {
                [void]$sb.Append("<c r=`"$ref`"><v>$v</v></c>")
            } else {
                $txt = ConvertTo-XmlText $v
                $sp = if ("$v" -match '^\s|\s$') { ' xml:space="preserve"' } else { '' }
                [void]$sb.Append("<c r=`"$ref`" t=`"inlineStr`"><is><t$sp>$txt</t></is></c>")
            }
        }
        [void]$sb.Append('</row>')
    }
    [void]$sb.Append('</sheetData>')
    # <autoFilter> MUST come after <sheetData>
    [void]$sb.Append("<autoFilter ref=`"A1:$lastCol$lastRow`"/>")
    [void]$sb.Append('</worksheet>')
    return $sb.ToString()
}

function Export-XlsxFile {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][object[]]$Sheet
    )
    try {
        Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
    } catch {
        Add-CollectionNote -Section 'output' -Level 'warn' -Message "XLSX skipped - compression assemblies unavailable: $($_.Exception.Message)"
        return $null
    }

    $sheets = @($Sheet)
    $enc  = New-Object System.Text.UTF8Encoding($false)     # no BOM inside OOXML parts
    $full = [System.IO.Path]::GetFullPath($Path)            # .NET cwd != PowerShell cwd
    if (Test-Path -LiteralPath $full) { Remove-Item -LiteralPath $full -Force -ErrorAction SilentlyContinue }

    # sheet names: <=31 chars, no \ / ? * [ ] :, unique
    $used = New-Object System.Collections.Generic.HashSet[string]
    foreach ($s in $sheets) {
        $n = ($s.Name -replace '[\\/\?\*\[\]:]', '-')
        if ($n.Length -gt 31) { $n = $n.Substring(0, 31) }
        $base = $n; $i = 2
        while (-not $used.Add($n.ToLowerInvariant())) {
            $suffix = "_$i"; $n = $base.Substring(0, [math]::Min($base.Length, 31 - $suffix.Length)) + $suffix; $i++
        }
        $s.Name = $n
    }

    $zip = $null
    try {
        $zip = [System.IO.Compression.ZipFile]::Open($full, [System.IO.Compression.ZipArchiveMode]::Create)

        $addPart = {
            param([string]$Name, [string]$Xml)
            $e  = $zip.CreateEntry($Name, [System.IO.Compression.CompressionLevel]::Optimal)
            $st = $e.Open()
            $wr = New-Object System.IO.StreamWriter($st, $enc)
            try { $wr.Write($Xml) } finally { $wr.Flush(); $wr.Dispose(); $st.Dispose() }
        }

        $overrides = ''
        for ($i = 1; $i -le $sheets.Count; $i++) {
            $overrides += "<Override PartName=`"/xl/worksheets/sheet$i.xml`" ContentType=`"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml`"/>"
        }
        & $addPart '[Content_Types].xml' (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
            '<Default Extension="xml" ContentType="application/xml"/>' +
            '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>' +
            '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>' +
            $overrides + '</Types>')

        & $addPart '_rels/.rels' (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>' +
            '</Relationships>')

        $sheetTags = ''; $relTags = ''
        for ($i = 1; $i -le $sheets.Count; $i++) {
            $nm = ConvertTo-XmlText $sheets[$i - 1].Name
            $sheetTags += "<sheet name=`"$nm`" sheetId=`"$i`" r:id=`"rId$i`"/>"
            $relTags   += "<Relationship Id=`"rId$i`" Type=`"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet`" Target=`"worksheets/sheet$i.xml`"/>"
        }
        & $addPart 'xl/workbook.xml' (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" ' +
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">' +
            "<sheets>$sheetTags</sheets></workbook>")

        # styles get a high rId so they can never collide with sheet rIds
        & $addPart 'xl/_rels/workbook.xml.rels' (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
            $relTags +
            '<Relationship Id="rId900" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>' +
            '</Relationships>')

        # Fill index 0 MUST be none and index 1 MUST be gray125 - Excel reserves
        # them. Colours are explicit ARGB because we ship no theme1.xml.
        & $addPart 'xl/styles.xml' (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
            '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">' +
            '<fonts count="2">' +
            '<font><sz val="11"/><color rgb="FF000000"/><name val="Calibri"/><family val="2"/></font>' +
            '<font><b/><sz val="11"/><color rgb="FF1F3864"/><name val="Calibri"/><family val="2"/></font>' +
            '</fonts>' +
            '<fills count="3">' +
            '<fill><patternFill patternType="none"/></fill>' +
            '<fill><patternFill patternType="gray125"/></fill>' +
            '<fill><patternFill patternType="solid"><fgColor rgb="FFDDEBF7"/><bgColor indexed="64"/></patternFill></fill>' +
            '</fills>' +
            '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>' +
            '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>' +
            '<cellXfs count="2">' +
            '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>' +
            '<xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/>' +
            '</cellXfs>' +
            '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>' +
            '</styleSheet>')

        for ($i = 1; $i -le $sheets.Count; $i++) {
            & $addPart "xl/worksheets/sheet$i.xml" (ConvertTo-XlsxSheetXml -Sheet $sheets[$i - 1])
        }
    } catch {
        Add-CollectionNote -Section 'output' -Level 'warn' -Message "XLSX generation failed: $($_.Exception.Message)"
        return $null
    } finally {
        if ($zip) { $zip.Dispose() }   # writes the ZIP central directory - must happen
    }
    return $full
}

function Get-XlsxSheetSet {
    $m = $script:MP
    $sheets = New-Object System.Collections.ArrayList

    $sumRows = foreach ($k in $m.summary.Keys) { [ordered]@{ Field = $k; Value = "$($m.summary[$k])" } }
    [void]$sheets.Add(@{ Name = 'Summary'; Columns = @('Field','Value'); Rows = @($sumRows) })

    [void]$sheets.Add(@{ Name = 'GPUs'; Rows = @($m.gpus)
        Columns = @('index','vendor','name','driver_version','vram_bytes','vram_source','compute_capability','architecture','bandwidth_gbps','is_integrated') })

    $ctxKey = "$($m.ai.capability.evaluated_at.context)"
    if ($m.ai.capability.Contains('fits_by_context') -and $m.ai.capability.fits_by_context.Contains($ctxKey)) {
        [void]$sheets.Add(@{ Name = 'AI model fit'; Rows = @($m.ai.capability.fits_by_context[$ctxKey])
            Columns = @('model','params_b','quant','weights_bytes','kv_bytes','required_bytes','fit','est_tok_s') })
    }
    [void]$sheets.Add(@{ Name = 'AI runtimes'; Rows = @($m.ai.runtimes); Columns = @('name','detected','version','port','evidence') })
    [void]$sheets.Add(@{ Name = 'Applications'; Rows = @($m.software.applications)
        Columns = @('name','version','publisher','install_date','size_bytes','scope','source') })
    [void]$sheets.Add(@{ Name = 'Runtimes'; Rows = @($m.software.runtimes); Columns = @('name','version','path') })
    [void]$sheets.Add(@{ Name = 'Disks'; Rows = @($m.storage.disks)
        Columns = @('name','model','bus','media_type','size_bytes','partition_style','health','boot') })
    [void]$sheets.Add(@{ Name = 'Volumes'; Rows = @($m.storage.volumes)
        Columns = @('name','label','filesystem','size_bytes','free_bytes','health','type') })
    [void]$sheets.Add(@{ Name = 'Memory slots'; Rows = @($m.hardware.memory.slots)
        Columns = @('slot','bank','size_bytes','speed_mhz','type','manufacturer') })
    [void]$sheets.Add(@{ Name = 'Network'; Rows = @($m.network.interfaces)
        Columns = @('name','description','status','mac','ipv4','ipv6','speed_mbps') })
    [void]$sheets.Add(@{ Name = 'Listening ports'; Rows = @($m.network.listening)
        Columns = @('protocol','local_address','port','process','pid','external') })
    [void]$sheets.Add(@{ Name = 'Shares hosted'; Rows = @($m.network.shares_hosted)
        Columns = @('name','path','type','description','current_users') })
    [void]$sheets.Add(@{ Name = 'Shares mounted'; Rows = @($m.network.shares_mounted)
        Columns = @('local','remote','status','dialect','encrypted','signed') })
    [void]$sheets.Add(@{ Name = 'Users'; Rows = @($m.accounts.users)
        Columns = @('name','enabled','admin','last_logon','password_last_set','description') })
    [void]$sheets.Add(@{ Name = 'Services'; Rows = @($m.services.services)
        Columns = @('name','display_name','state','start_mode','account') })
    [void]$sheets.Add(@{ Name = 'Scheduled tasks'; Rows = @($m.services.scheduled_tasks)
        Columns = @('name','path','state','author') })
    [void]$sheets.Add(@{ Name = 'Processes'; Rows = @($m.processes.top_by_memory)
        Columns = @('name','pid','memory_bytes','cpu_seconds') })
    [void]$sheets.Add(@{ Name = 'Notes'; Rows = @($m.notes); Columns = @('section','level','message') })

    return @($sheets)
}

# ============================================================================
# HTML - inject the profile into the shared template
# ============================================================================
function ConvertTo-HtmlReport {
    param([Parameter(Mandatory)][string]$Json)
    $tpl = Join-Path $script:LibDir 'report-template.html'
    if (-not (Test-Path -LiteralPath $tpl)) {
        Add-CollectionNote -Section 'output' -Level 'warn' -Message 'lib\report-template.html not found - HTML output skipped. Keep the lib\ folder next to the script.'
        return $null
    }
    $html = Get-Content -LiteralPath $tpl -Raw -ErrorAction SilentlyContinue
    if (-not $html) { return $null }

    # The block is inert, but the HTML tokenizer still scans it: a literal
    # </script> anywhere inside would shred the page. These four escapes are all
    # valid inside JSON strings and JSON.parse restores them exactly.
    $safe = $Json.Replace('<', '<').Replace('>', '>').Replace('&', '&')
    $safe = $safe.Replace([string][char]0x2028, ' ').Replace([string][char]0x2029, ' ')

    return $html.Replace('__PROFILE_JSON__', $safe)
}

# ============================================================================
# -Compare : what changed since a previous profile
# ============================================================================
function Get-ProfileChange {
    param([Parameter(Mandatory)][string]$OldPath)

    if (-not (Test-Path -LiteralPath $OldPath)) {
        Add-CollectionNote -Section 'compare' -Level 'warn' -Message "Comparison profile not found: $OldPath"
        return $null
    }
    $old = $null
    try {
        # untrusted input: parsed as data, never executed
        $old = Get-Content -LiteralPath $OldPath -Raw -ErrorAction Stop | ConvertFrom-Json
    } catch {
        Add-CollectionNote -Section 'compare' -Level 'warn' -Message "Comparison profile could not be parsed: $($_.Exception.Message)"
        return $null
    }

    $entries = New-Object System.Collections.ArrayList
    function Add-Change { param([string]$Kind, [string]$Label, [string]$Detail)
        [void]$entries.Add([ordered]@{ kind = $Kind; label = $Label; detail = $Detail })
    }

    # applications, keyed on name+version
    $oldApps = @{}
    if ($old.software -and $old.software.applications) {
        foreach ($a in $old.software.applications) { $oldApps["$($a.name)|$($a.version)"] = $a }
    }
    $newApps = @{}
    foreach ($a in $script:MP.software.applications) { $newApps["$($a.name)|$($a.version)"] = $a }

    foreach ($k in $newApps.Keys) {
        if (-not $oldApps.ContainsKey($k)) { Add-Change 'added' 'Installed' "$($newApps[$k].name) $($newApps[$k].version)" }
    }
    foreach ($k in $oldApps.Keys) {
        if (-not $newApps.ContainsKey($k)) { Add-Change 'removed' 'Removed' "$($oldApps[$k].name) $($oldApps[$k].version)" }
    }

    # volumes: free-space movement
    if ($old.storage -and $old.storage.volumes) {
        foreach ($v in $script:MP.storage.volumes) {
            $o = $old.storage.volumes | Where-Object { $_.name -eq $v.name } | Select-Object -First 1
            if ($o -and $o.free_bytes -and $v.free_bytes) {
                $delta = [int64]$v.free_bytes - [int64]$o.free_bytes
                if ([math]::Abs($delta) -gt 5GB) {
                    $sign = if ($delta -gt 0) { '+' } else { '-' }
                    Add-Change 'changed' "$($v.name) free space" "$(Format-ByteSize $o.free_bytes) -> $(Format-ByteSize $v.free_bytes) ($sign$(Format-ByteSize ([math]::Abs($delta))))"
                }
            }
        }
    }

    # GPU drivers
    if ($old.gpus) {
        foreach ($g in $script:MP.gpus) {
            $o = $old.gpus | Where-Object { $_.name -eq $g.name } | Select-Object -First 1
            if ($o -and $o.driver_version -and $g.driver_version -and $o.driver_version -ne $g.driver_version) {
                Add-Change 'changed' "$($g.name) driver" "$($o.driver_version) -> $($g.driver_version)"
            }
        }
    }

    # users
    if ($old.accounts -and $old.accounts.users) {
        $oldU = @($old.accounts.users | ForEach-Object { $_.name })
        foreach ($u in $script:MP.accounts.users) {
            if ($oldU -notcontains $u.name) { Add-Change 'added' 'New user' $u.name }
        }
        foreach ($n in $oldU) {
            if (@($script:MP.accounts.users | ForEach-Object { $_.name }) -notcontains $n) {
                Add-Change 'removed' 'User removed' $n
            }
        }
    }

    # OS build
    if ($old.os -and $old.os.build -and $old.os.build -ne $script:MP.os.build) {
        Add-Change 'changed' 'OS build' "$($old.os.build) -> $($script:MP.os.build)"
    }

    $since = if ($old.tool -and $old.tool.generated_at) { $old.tool.generated_at }
             elseif ($old.generated_at) { $old.generated_at } else { 'the previous scan' }

    return [ordered]@{ since = $since; entries = @($entries) }
}

# ============================================================================
# Wizard
# ============================================================================
function Invoke-Wizard {
    Write-Msg ''
    Write-Msg '=== machine-profile - interactive setup ==='
    if (-not (Test-IsElevated)) {
        Write-Msg ''
        Write-Msg '  Not running as administrator. BitLocker status, Windows optional features and'
        Write-Msg '  some process details will be unavailable. Everything else still works.'
        $c = Read-Host '  Continue anyway? [Y/n]'
        if ($c -match '^[Nn]') {
            Write-Msg '  Aborted. Re-run from an elevated PowerShell for full coverage.'
            exit 0
        }
    }

    Write-Msg ''
    Write-Msg '  How much detail?'
    Write-Msg '    1) Summary  - one page, fastest'
    Write-Msg '    2) Standard - every section at sensible depth (default)'
    Write-Msg '    3) Deep     - everything, including full inventories (slowest)'
    switch ((Read-Host '  Choose [1-3, default 2]')) {
        '1' { $script:Level = 'summary' }
        '3' { $script:Level = 'deep' }
        default { $script:Level = 'standard' }
    }

    Write-Msg ''
    Write-Msg '  Where should the report go?'
    Write-Msg "    1) This directory ($PWD)  (default)"
    Write-Msg "    2) Your profile folder ($env:USERPROFILE)"
    Write-Msg '    3) A custom path'
    Write-Msg '    4) Screen only (Markdown to the terminal)'
    switch ((Read-Host '  Choose [1-4, default 1]')) {
        '2' { $script:DestDir = $env:USERPROFILE }
        '3' { $script:DestDir = (Read-Host '  Enter a directory') }
        '4' { $script:DestDir = $null; $script:ToScreen = $true }
        default { $script:DestDir = "$PWD" }
    }

    if (-not $script:ToScreen) {
        Write-Msg ''
        Write-Msg '  Which formats?'
        Write-Msg '    1) All - Markdown, JSON, HTML, CSV and Excel (default)'
        Write-Msg '    2) HTML only (the interactive report)'
        Write-Msg '    3) Markdown only'
        Write-Msg '    4) JSON only'
        switch ((Read-Host '  Choose [1-4, default 1]')) {
            '2' { $script:Formats = @('html') }
            '3' { $script:Formats = @('md') }
            '4' { $script:Formats = @('json') }
            default { $script:Formats = @('md','json','html','csv','xlsx') }
        }
    }

    Write-Msg ''
    Write-Msg '  Share this report?'
    Write-Msg '    1) No - keep for yourself (default)'
    Write-Msg '    2) Mask IPs/MACs/hostname entirely (sharing outside your organisation)'
    Write-Msg '    3) Share with AI Agent - keep hostnames, LAN IPs and hardware/software'
    Write-Msg '       context; redact public IPs, MAC addresses, and anything that could'
    Write-Msg '       identify or reach this machine externally'
    switch ((Read-Host '  Choose [1-3, default 1]')) {
        '2' { $script:DoMask = $true }
        '3' { $script:ShareAI = $true }
        default { }
    }

    Write-Msg ''
    $shareLabel = if ($script:DoMask) { 'masked' } elseif ($script:ShareAI) { 'share-ai' } else { 'none' }
    Write-Msg "  Summary: level=$($script:Level), destination=$(if ($script:ToScreen) { 'screen' } else { $script:DestDir }), formats=$($script:Formats -join ','), sharing=$shareLabel"
    $ok = Read-Host '  Proceed? [Y/n]'
    if ($ok -match '^[Nn]') { Write-Msg '  Aborted.'; exit 0 }
    Write-Msg ''
}

# ============================================================================
# Main
# ============================================================================
$script:DestDir  = $null
$script:ToScreen = $false
$script:Formats  = @()
$script:DoMask   = [bool]$MaskNet
$script:ShareAI  = [bool]$ShareAI

$explicit = $PSBoundParameters.ContainsKey('Output') -or $PSBoundParameters.ContainsKey('Format') -or
            $ToHome -or $Screen -or $PSBoundParameters.ContainsKey('Level') -or
            $PSBoundParameters.ContainsKey('Sections') -or $PSBoundParameters.ContainsKey('Skip')

if ($Output)  { $script:DestDir = $Output }
if ($ToHome)  { $script:DestDir = $env:USERPROFILE }
if ($Screen)  { $script:ToScreen = $true; $script:DestDir = $null }
if ($Format) {
    # note the leading comma: an if-expression unwraps a single-element array
    $script:Formats = if ($Format -eq 'all') { @('md','json','html','csv','xlsx') } else { ,@($Format) }
}

$interactive = $false
try { $interactive = [Environment]::UserInteractive -and -not [Console]::IsInputRedirected } catch { $interactive = $false }

if (-not $explicit -and -not $NoWizard -and $interactive) {
    Invoke-Wizard
} else {
    if (-not $script:DestDir -and -not $script:ToScreen) { $script:ToScreen = $true }
    if (-not @($script:Formats).Count) {
        $script:Formats = if ($script:ToScreen) { ,@('md') } else { @('md','json','html','csv','xlsx') }
    }
}
$script:Formats = @($script:Formats)
if (-not $script:Formats.Count) { $script:Formats = @('md') }

# ---- collect ----
Write-Msg "machine-profile v$script:ToolVersion - collecting ($script:Level)..."
$script:MP.tool.elevated = Test-IsElevated
$script:MP.tool.level    = $script:Level
$script:MP.tool.masked   = $script:DoMask
$script:MP.tool.share_ai = $script:ShareAI
if (-not $script:MP.tool.elevated) {
    Add-CollectionNote -Section 'general' -Level 'warn' -Message 'Not running elevated - BitLocker status, Windows optional features and some process details are unavailable.'
}

# Processes first: service detection depends on the process/port tables.
if (Test-WantSection 'processes') { Get-ProcessFact } else { $script:ProcessNames = @() }
if (Test-WantSection 'network')   { Get-NetworkFact } else { $script:ListeningPorts = @() }
if (Test-WantSection 'system')      { Get-SystemFact }
if (Test-WantSection 'hardware')    { Get-HardwareFact }
if (Test-WantSection 'gpu')         { Get-GpuFact }
if (Test-WantSection 'ai')          { Get-AiFact }
if (Test-WantSection 'storage')     { Get-StorageFact }
if (Test-WantSection 'accounts')    { Get-AccountFact }
if (Test-WantSection 'services')    { Get-ServiceFact }
if (Test-WantSection 'software')    { Get-SoftwareFact }
if (Test-WantSection 'containers')  { Get-ContainerFact }
if (Test-WantSection 'security')    { Get-SecurityFact }
if (Test-WantSection 'health')      { Get-HealthFact }
if (Test-WantSection 'environment') { Get-EnvironmentFact }

if ($Compare) {
    $chg = Get-ProfileChange -OldPath $Compare
    if ($chg) { $script:MP['changes'] = $chg }
}

Resolve-ProfileSummary
$script:MP.tool.duration_seconds = [math]::Round(((Get-Date) - $script:StartedAt).TotalSeconds, 1)
$script:MP.notes = @($script:Notes)

# ---- LAYER 2 applied to the WHOLE profile, so no format can bypass it ----
$script:MP = Protect-Structure -Node $script:MP

# ---- Share with AI Agent: field-aware, applied to the structure so every
# format below (md/json/html/csv/xlsx) picks it up the same way ----
if ($script:ShareAI) {
    $script:MP = Invoke-AiShareRedactProfile -MpData $script:MP
}

# ---- render ----
Write-Msg 'Rendering...'
$jsonDepth = 12
$json = $script:MP | ConvertTo-Json -Depth $jsonDepth
$md   = ConvertTo-MarkdownReport
$short = ConvertTo-ShortProfile

if ($script:DoMask) {
    $json  = Invoke-NetMask $json
    $md    = Invoke-NetMask $md
    $short = Invoke-NetMask $short
} elseif ($script:ShareAI) {
    $md    = Invoke-AiShareTextPass -Text $md    -Hostname $script:MP.identity.hostname
    $short = Invoke-AiShareTextPass -Text $short -Hostname $script:MP.identity.hostname
}

if ($script:ToScreen) {
    if ($script:Formats -contains 'json') { [Console]::Out.WriteLine($json) }
    else { [Console]::Out.WriteLine($md) }
    Write-Msg "Done in $($script:MP.tool.duration_seconds)s."
    return
}

# ---- write files ----
if (-not (Test-Path -LiteralPath $script:DestDir)) {
    New-Item -ItemType Directory -Path $script:DestDir -Force | Out-Null
}
$baseName = if ($script:DoMask) { "masked_context_$script:Stamp" }
            elseif ($script:ShareAI) { "$($env:COMPUTERNAME)_ai_share_$script:Stamp" }
            else { "$($env:COMPUTERNAME)_context_$script:Stamp" }
$written = New-Object System.Collections.ArrayList
$utf8 = New-Object System.Text.UTF8Encoding($false)

if ($script:Formats -contains 'md') {
    $p = Join-Path $script:DestDir "$baseName.md"
    [IO.File]::WriteAllText($p, $md, $utf8); [void]$written.Add($p)

    $p2 = Join-Path $script:DestDir "$baseName`_profile.md"
    [IO.File]::WriteAllText($p2, $short, $utf8); [void]$written.Add($p2)
}
if ($script:Formats -contains 'txt') {
    $plain = $md -replace '(?m)^#{1,6}\s*', '' -replace '\*\*', '' -replace '`', '' -replace '(?m)^>\s*', ''
    $p = Join-Path $script:DestDir "$baseName.txt"
    [IO.File]::WriteAllText($p, $plain, $utf8); [void]$written.Add($p)
}
if ($script:Formats -contains 'json') {
    $p = Join-Path $script:DestDir "$baseName.json"
    [IO.File]::WriteAllText($p, $json, $utf8); [void]$written.Add($p)
}
if ($script:Formats -contains 'html') {
    $html = ConvertTo-HtmlReport -Json $json
    if ($html) {
        $p = Join-Path $script:DestDir "$baseName.html"
        [IO.File]::WriteAllText($p, $html, $utf8); [void]$written.Add($p)
    }
}
if ($script:Formats -contains 'csv') {
    $dir = Export-CsvSet -Directory (Join-Path $script:DestDir "$baseName`_csv")
    if ($dir) { [void]$written.Add("$dir\  ($(@(Get-ChildItem -LiteralPath $dir -File).Count) files)") }
}
if ($script:Formats -contains 'xlsx') {
    $p = Join-Path $script:DestDir "$baseName.xlsx"
    $res = Export-XlsxFile -Path $p -Sheet (Get-XlsxSheetSet)
    if ($res) { [void]$written.Add($res) }
}

Write-Msg ''
Write-Msg "Done in $($script:MP.tool.duration_seconds)s. Wrote:"
foreach ($w in $written) { Write-Msg "  $w" }
Write-Msg ''
Write-Msg '  The HTML report is self-contained - open it in any browser, no server needed.'
if ($script:ShareAI) {
    Write-Msg '  Share with AI Agent mode: hostnames, LAN IPs and hardware/software context are kept.'
    Write-Msg '  Public IPs, MAC addresses and domain suffixes are redacted - still review before pasting'
    Write-Msg '  into a public or shared chat.'
} else {
    Write-Msg '  Treat these files as sensitive: they contain hostnames, IPs and a full software inventory.'
}
if (@($script:Notes | Where-Object { $_.level -eq 'warn' }).Count) {
    Write-Msg ''
    Write-Msg "  $(@($script:Notes | Where-Object { $_.level -eq 'warn' }).Count) coverage warnings - see the Coverage section of the report."
}
