#!/usr/bin/env bash
# ============================================================================
# machine-profile.sh — read-only Linux machine profiler
#
# Maps this machine (OS, hardware, GPUs, AI/compute capability, storage,
# network, users, services, packages, containers, security posture, health)
# into a canonical profile.json, then renders Markdown/TXT/JSON/HTML/CSV/XLSX
# from it. Mirrors machine-profile.ps1 (the Windows reference implementation)
# section-for-section and format-for-format.
#
# USAGE:
#   ./machine-profile.sh                       interactive wizard (TTY only)
#   ./machine-profile.sh --no-wizard            defaults: md to stdout
#   sudo ./machine-profile.sh --level deep --format all --output ~/reports
#   ./machine-profile.sh --help
#
# FLAGS:
#   --level <summary|standard|deep>   depth of collection (default: standard)
#   --sections <a,b,c>                only these sections
#   --skip <a,b,c>                    all sections except these
#   --format <md|txt|json|html|csv|xlsx|all>   output format(s) (default: md)
#   --output <dir> | -o <dir>         write report(s) into this directory
#   --to-home                         write report(s) into $HOME
#   --screen                          print Markdown to stdout
#   --mask-net                        mask IPs/MACs/hostname (shareable report)
#   --share-ai                        selective redaction for handing to an AI
#                                      assistant - keeps hostnames, LAN IPs and
#                                      hardware/software context; redacts public
#                                      IPs, MAC addresses, and anything that could
#                                      identify or reach this machine externally
#   --compare <old-profile.json>      diff against a prior run
#   --no-wizard                       skip wizard, use defaults, never prompt
#   --help | -h                       show this help
#
# SECTIONS: system, hardware, gpu, ai, storage, network, accounts, services,
#           processes, software, containers, web, databases, devtools,
#           security, boot, health, environment
#
# SECURITY GUARANTEES (see .claude/rules/security.md for the full model):
#   1. Sensitive paths (SSH keys, cloud creds, .env, kubeconfig, /etc/shadow,
#      NetworkManager connections, ...) are never read — existence only.
#   2. Everything read is passed through a redactor (secrets/tokens/PEM
#      blocks/serials) applied once, centrally, to the whole profile object
#      before any rendering — no output format can bypass it.
#   3. No credentialed access: services are detected by port+process+version
#      only. Environment variables are reported by NAME only, never values.
#
# The report still contains hostnames/IPs/MACs and a full software inventory.
# Treat output as sensitive; do not publish it. Use --mask-net to share.
# ============================================================================

set -uo pipefail

# ---------------------------------------------------------------------------
# Constants & script-scope state
# ---------------------------------------------------------------------------
readonly MP_VERSION="1.0.0"
readonly MP_SCHEMA_VERSION="1.0"
MP_STARTED_EPOCH=$(date +%s); readonly MP_STARTED_EPOCH
MP_GENERATED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ); readonly MP_GENERATED_AT
MP_STAMP=$(date +%Y%m%d_%H%M%S); readonly MP_STAMP
MP_SCRIPT_PATH="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; readonly MP_SCRIPT_PATH
readonly MP_LIB_DIR="${MP_SCRIPT_PATH}/lib"

LEVEL="standard"               # summary | standard | deep
SECTIONS_INCLUDE=""            # comma list, empty = all-for-level
SECTIONS_SKIP=""                # comma list
FORMATS=""                      # comma list, resolved later
DEST=""                          # dir | home | screen (empty until decided)
DEST_PATH=""
MASK_NET=""
SHARE_AI=""
COMPARE_PATH=""
NO_WIZARD=""
EXPLICIT=""                      # non-empty if any scriptable flag was given

readonly MP_ALL_SECTIONS="system hardware gpu ai storage network accounts services processes software containers web databases devtools security boot health environment"
# shellcheck disable=SC2034  # documents the intended per-level narrowing; consulted by want_section
readonly MP_SUMMARY_SECTIONS="system hardware gpu ai storage health"

declare -a MP_NOTES=()

# ---------------------------------------------------------------------------
# Progress / logging (stderr only — keeps --screen stdout pipeable)
# ---------------------------------------------------------------------------
log() { printf '%s\n' "$*" >&2; }

# ---------------------------------------------------------------------------
# Markdown emitters (renderer-only; never touch collector state)
# ---------------------------------------------------------------------------
h1() { printf '\n# %s\n\n' "$1"; }
h2() { printf '\n## %s\n\n' "$1"; }
h3() { printf '\n### %s\n\n' "$1"; }
mnote() { printf '_%s_\n\n' "$1"; }
kv() { printf -- '- **%s:** %s\n' "$1" "${2:-n/a}"; }
# stdin: TSV rows -> a Markdown table. $1... = column headers.
mdtable() {
    local -a headers=("$@")
    local header_line sep_line
    header_line=$(printf '| %s ' "${headers[@]}"); header_line+='|'
    sep_line=$(printf -- '| %s ' "${headers[@]//?/---}"); sep_line+='|'
    local body; body=$(cat)
    if [ -z "$body" ]; then mnote "none"; return; fi
    printf '%s\n%s\n' "$header_line" "$sep_line"
    printf '%s\n' "$body" | awk -F'\t' '{printf "|"; for(i=1;i<=NF;i++) printf " %s |", $i; printf "\n"}'
    printf '\n'
}

# ---------------------------------------------------------------------------
# Core helpers
# ---------------------------------------------------------------------------
have() { command -v "$1" >/dev/null 2>&1; }

is_root() { [ "$(id -u 2>/dev/null)" = "0" ]; }

# Bounded run for commands that can hang (network probes, find, smartctl, docker).
to() { if have timeout; then timeout "$1" "${@:2}"; else "${@:2}"; fi; }

# ---------------------------------------------------------------------------
# Notes — the graceful-degradation channel. Every unavailable probe pushes one.
# ---------------------------------------------------------------------------
add_note() { # section level(info|warn|error) message
    local section="$1" level="$2" message="$3"
    MP_NOTES+=("$(jq -n --arg section "$section" --arg level "$level" --arg message "$message" \
        '{section:$section, level:$level, message:$message}')")
}

notes_json() {
    if [ "${#MP_NOTES[@]}" -eq 0 ]; then
        printf '[]'
    else
        printf '%s\n' "${MP_NOTES[@]}" | jq -s '.'
    fi
}

# ---------------------------------------------------------------------------
# Section gating
# ---------------------------------------------------------------------------
want_section() { # name
    local name="$1"
    if [ -n "$SECTIONS_INCLUDE" ]; then
        [[ ",${SECTIONS_INCLUDE}," == *",${name},"* ]] && return 0 || return 1
    fi
    if [ -n "$SECTIONS_SKIP" ] && [[ ",${SECTIONS_SKIP}," == *",${name},"* ]]; then
        return 1
    fi
    if [ "$LEVEL" = "summary" ]; then
        [[ " ${MP_SUMMARY_SECTIONS} " == *" ${name} "* ]] && return 0 || return 1
    fi
    return 0
}

is_deep() { [ "$LEVEL" = "deep" ]; }

# ---------------------------------------------------------------------------
# Layer 1 — sensitive paths: existence-only, never read.
# ---------------------------------------------------------------------------
is_sensitive_path() {
    local p="${1,,}"
    case "$p" in
        */.ssh|*/.ssh/*|*_rsa|*_dsa|*_ecdsa|*_ed25519|*/id_*|*.pem|*.key|*.ppk|*authorized_keys*|*known_hosts*) return 0 ;;
        */.aws/*|*/.config/gcloud/*|*/.azure/*|*/.kube/config|*kubeconfig*|*/.docker/config.json|*/.netrc|*/.pgpass|*/.my.cnf|*/.mylogin.cnf|*/.git-credentials|*/credentials) return 0 ;;
        */.gnupg/*|*/.password-store/*|*.kdbx|*.gpg|*.asc) return 0 ;;
        /etc/shadow|/etc/gshadow|/etc/sudoers|/etc/sudoers.d/*|/etc/ssl/private/*|/etc/ssh/*_key|/etc/networkmanager/system-connections/*|/etc/wpa_supplicant/*) return 0 ;;
        *.p12|*.pfx|*.jks|*.keystore|*.htpasswd|*.p8) return 0 ;;
        */.env|*/.env.*|*.env|*secret*|*credential*|*token*) return 0 ;;
    esac
    return 1
}

# Returns a jq object: {path, exists, sensitive, state}
path_presence_json() {
    local path="$1" exists="false" state="not present"
    # sensitivity is a property of the PATH PATTERN, independent of whether
    # the path actually exists here - a non-existent ~/.ssh/id_rsa is still a
    # sensitive pattern, and callers should be able to tell "sensitive but
    # absent" from "not a sensitive path at all".
    local sensitive="false"
    is_sensitive_path "$path" && sensitive="true"
    if [ -e "$path" ]; then
        exists="true"
        if [ "$sensitive" = "true" ]; then state="present, not read (sensitive)"; else state="present"; fi
    fi
    jq -n --arg path "$path" --argjson exists "$exists" --argjson sensitive "$sensitive" --arg state "$state" \
        '{path:$path, exists:$exists, sensitive:$sensitive, state:$state}'
}

exists_note() { # path -> human line, for markdown-adjacent uses
    if [ -e "$1" ]; then printf 'present, not read (sensitive)'
    else printf 'not present'; fi
}

# The only sanctioned reader for config files: refuses sensitive paths, redacts the rest.
safe_cat() { # path -> stdout (redacted) or a marker string
    local f="$1"
    if [ ! -e "$f" ]; then printf ''; return; fi
    if is_sensitive_path "$f"; then printf '(present, not read - sensitive)'; return; fi
    redact < "$f"
}

# List directory entry NAMES only (never contents), newline separated.
safe_ls() {
    local d="$1"
    [ -d "$d" ] || return 0
    ls -A1 -- "$d" 2>/dev/null
}

# ---------------------------------------------------------------------------
# Layer 2 — redaction. Two forms: `redact` (stdin, for plain text destined
# into JSON string fields) and `mp_redact_jq_filter` (a jq filter applied ONCE
# to the fully assembled profile object, walking every string leaf) — the
# central, un-bypassable pass, mirroring Protect-Structure in the reference
# implementation.
# ---------------------------------------------------------------------------
redact() {
    sed -E \
        -e 's#((password|passwd|pwd|secret|secret[_-]?key|access[_-]?key|access[_-]?key[_-]?id|secret[_-]?access[_-]?key|api[_-]?key|apikey|private[_-]?key|auth[_-]?token|client[_-]?secret|credentials?|conn(ection)?[_-]?str(ing)?)["'"'"']?[[:space:]]*[=:][[:space:]]*)["'"'"']?[^"'"'"'[:space:]]+#\1***REDACTED***#gI' \
        -e 's#([a-zA-Z][a-zA-Z0-9+.-]*://)[^:/@[:space:]]+:[^@/[:space:]]+@#\1***:***@#g' \
        -e 's#A(KIA|SIA)[0-9A-Z]{16}#***REDACTED-AWS-KEY***#g' \
        -e 's#gh[pousr]_[A-Za-z0-9]{20,}#***REDACTED-GH-TOKEN***#g' \
        -e 's#github_pat_[A-Za-z0-9_]{20,}#***REDACTED-GH-TOKEN***#g' \
        -e 's#xox[baprs]-[A-Za-z0-9-]{10,}#***REDACTED-SLACK-TOKEN***#g' \
        -e 's#sk-[A-Za-z0-9_-]{20,}#***REDACTED-OPENAI-KEY***#g' \
        -e 's#glpat-[A-Za-z0-9_-]{18,}#***REDACTED-GITLAB-TOKEN***#g' \
        -e 's#eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+#***REDACTED-JWT***#g' \
        -e 's#([Bb]earer[[:space:]]+)[A-Za-z0-9._-]{10,}#\1***REDACTED***#g' \
        -e 's#^([Aa]uthorization[[:space:]]*:[[:space:]]*).*#\1***REDACTED***#g' \
        -e 's#(Serial Number|UUID|Asset Tag|IMEI)([[:space:]]*[:=][[:space:]]*).*#\1\2***REDACTED***#gI' \
        -e 's#-----BEGIN[ A-Z]*PRIVATE KEY-----#***REDACTED-PRIVATE-KEY-BLOCK***#g' \
        -e 's#^[[:space:]]*[A-Za-z0-9+/]{40,}={0,2}[[:space:]]*$#***REDACTED-BLOB***#g'
}

# jq filter text (Oniguruma regex via gsub), walking every string leaf of the
# whole profile exactly once. Ordering mirrors `redact()` above. Defined via a
# quoted heredoc (not a single-quoted string) because the patterns need to
# match literal apostrophes, which a bash single-quoted string cannot contain.
# NOTE: gsub's replacement filter only exposes NAMED captures as top-level
# fields on `.` (unnamed positional captures are NOT reachable via
# `.captures[N]` there) - every group we need to reference is named.
MP_REDACT_JQ=$(cat <<'JQEOF'
def redact_str:
  gsub("(?i)(?<prefix>(password|passwd|pwd|secret|secret[_-]?key|access[_-]?key|access[_-]?key[_-]?id|secret[_-]?access[_-]?key|api[_-]?key|apikey|private[_-]?key|auth[_-]?token|client[_-]?secret|credentials?|conn(ection)?[_-]?str(ing)?)[\"']?\\s*[=:]\\s*)[\"']?[^\"'\\s,;]+"; "\(.prefix)***REDACTED***")
  | gsub("(?i)(?<scheme>[a-z][a-z0-9+.-]*://)[^:/@\\s]+:[^@/\\s]+@"; "\(.scheme)***:***@")
  | gsub("\\bA(KIA|SIA)[0-9A-Z]{16}\\b"; "***REDACTED-AWS-KEY***")
  | gsub("\\bgh[pousr]_[A-Za-z0-9]{20,}\\b"; "***REDACTED-GH-TOKEN***")
  | gsub("\\bgithub_pat_[A-Za-z0-9_]{20,}\\b"; "***REDACTED-GH-TOKEN***")
  | gsub("\\bxox[baprs]-[A-Za-z0-9-]{10,}\\b"; "***REDACTED-SLACK-TOKEN***")
  | gsub("\\bsk-[A-Za-z0-9_-]{20,}\\b"; "***REDACTED-OPENAI-KEY***")
  | gsub("\\bglpat-[A-Za-z0-9_-]{18,}\\b"; "***REDACTED-GITLAB-TOKEN***")
  | gsub("\\beyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\b"; "***REDACTED-JWT***")
  | gsub("(?i)(?<bprefix>bearer\\s+)[A-Za-z0-9._-]{10,}"; "\(.bprefix)***REDACTED***")
  | gsub("(?i)^(?<aprefix>authorization\\s*:\\s*).*$"; "\(.aprefix)***REDACTED***")
  | gsub("(?i)(?<label>serial\\s*(number)?|uuid|asset\\s*tag|imei|product\\s*key|licen[sc]e\\s*key)(?<sep>\\s*[:=]\\s*)\\S.*$"; "\(.label)\(.sep)***REDACTED***")
  | gsub("-----BEGIN[ A-Z]*PRIVATE KEY-----"; "***REDACTED-PRIVATE-KEY-BLOCK***")
  | gsub("(?m)^\\s*[A-Za-z0-9+/]{40,}={0,2}\\s*$"; "***REDACTED-BLOB***");
walk(if type == "string" then redact_str else . end)
JQEOF
)
readonly MP_REDACT_JQ

protect_structure() { # reads profile JSON on stdin, writes redacted JSON on stdout
    jq "$MP_REDACT_JQ"
}

# ---------------------------------------------------------------------------
# "Share with AI Agent" redaction (--share-ai) - additive, never a substitute
# for protect_structure above. Selective, unlike --mask-net: keeps hostnames
# and private/LAN addresses so the report stays useful for AI troubleshooting
# and planning, but strips anything that could identify or reach this machine
# from outside the LAN (public IPs, MAC addresses, domain suffixes).
#
# Applied to the assembled PROFILE_JSON itself - not a blind text-regex pass
# like mask_net() below. A regex can't tell a public IP from a same-shaped
# software version number (e.g. "7.6.5.0"), so this only touches fields
# already known to hold an address (network.*, security.externally_bound),
# leaving versions, build numbers, etc. untouched. It also means every
# rendered format picks up the same redaction, since they all read from this
# one JSON object.
# ---------------------------------------------------------------------------
MP_AI_SHARE_JQ=$(cat <<'JQEOF'
def redact_addr:
  if . == null then .
  else
    (split("/")) as $parts
    | ($parts[0]) as $ip
    | (if ($parts | length) > 1 then "/" + $parts[1] else "" end) as $suffix
    | (
        if ($ip | test("^(\\d{1,3}\\.){3}\\d{1,3}$")) then
          ($ip | split(".") | map(tonumber)) as $o
          | (
              if ($o[0] == 0) or ($o[0] == 10) or ($o[0] == 127)
                 or ($o[0] == 100 and $o[1] >= 64 and $o[1] <= 127)
                 or ($o[0] == 192 and $o[1] == 168)
                 or ($o[0] == 169 and $o[1] == 254)
                 or ($o[0] == 172 and $o[1] >= 16 and $o[1] <= 31)
              then .
              else "[REDACTED_PUBLIC_IP]" + $suffix
              end
            )
        elif ($ip | contains(":")) then
          ($ip | ascii_downcase) as $l
          | (
              if $l == "::" or $l == "::1"
                 or ($l | test("^fe[89ab][0-9a-f]:"))
                 or ($l | test("^f[cd][0-9a-f]{2}:"))
              then .
              else "[REDACTED_PUBLIC_IP]" + $suffix
              end
            )
        else . end
      )
  end;
.network.interfaces = [ .network.interfaces[]?
    | .mac = (if .mac == null then null else "[REDACTED_MAC_ADDRESS]" end)
    | .addresses = [ (.addresses // [])[] | .address = (.address | redact_addr) ]
  ]
  | .network.listening = [ .network.listening[]? | .local_address = (.local_address | redact_addr) ]
  | .network.dns = [ .network.dns[]? | .address = (.address | redact_addr) ]
  | .network.routes = [ .network.routes[]? | .destination = (.destination | redact_addr) | .gateway = (.gateway | redact_addr) ]
  | .security.externally_bound = [ .security.externally_bound[]? | .address = (.address | redact_addr) ]
  | .identity.fqdn = (
      (.identity.hostname) as $host
      | (.identity.fqdn) as $fqdn
      | if $host != null and $fqdn != null and ($fqdn | length) > ($host | length)
           and ($fqdn | ascii_downcase | startswith(($host | ascii_downcase) + "."))
        then $host + ".[REDACTED_DOMAIN]"
        else $fqdn
        end
    )
  | .identity.domain = (if .identity.domain != null and .identity.domain != "" then "[REDACTED_DOMAIN]" else .identity.domain end)
JQEOF
)
readonly MP_AI_SHARE_JQ

ai_share_redact_profile() { # reads profile JSON on stdin, writes redacted JSON on stdout
    jq "$MP_AI_SHARE_JQ"
}

# ---------------------------------------------------------------------------
# Layer 3 — credential-free service detection (port + process only, no
# connect/auth/query). Populated by network/processes collectors below.
# ---------------------------------------------------------------------------
declare -a MP_LISTENING_PORTS=()
declare -a MP_PROCESS_NAMES=()

port_listening() { # port
    local port="$1" p
    for p in ${MP_LISTENING_PORTS[@]+"${MP_LISTENING_PORTS[@]}"}; do
        [ "$p" = "$port" ] && return 0
    done
    return 1
}

process_running() { # name (substring, case-sensitive against comm list)
    local name="$1" p
    for p in ${MP_PROCESS_NAMES[@]+"${MP_PROCESS_NAMES[@]}"}; do
        [[ "$p" == *"$name"* ]] && return 0
    done
    return 1
}

# Returns a jq object: {name, detected, version, port, evidence:[...]}
detect_service_json() { # display procname port
    local display="$1" proc="$2" port="${3:-0}"
    local -a evidence=()
    process_running "$proc" && evidence+=("process running")
    if [ "$port" != "0" ] && port_listening "$port"; then
        evidence+=("listening :$port")
    fi
    local detected="false"
    [ "${#evidence[@]}" -gt 0 ] && detected="true"
    local ev_json
    if [ "${#evidence[@]}" -eq 0 ]; then ev_json='[]'
    else ev_json=$(printf '%s\n' "${evidence[@]}" | jq -R . | jq -s .); fi
    jq -n --arg name "$display" --argjson detected "$detected" --argjson port "$port" --argjson evidence "$ev_json" \
        '{name:$name, detected:$detected, version:null, port:$port, evidence:$evidence}'
}

# ---------------------------------------------------------------------------
# Generic small helpers used across collectors
# ---------------------------------------------------------------------------

# stdin (newline-separated, possibly empty) -> JSON array of strings
lines_json() {
    local out
    out="$(grep -v '^[[:space:]]*$' 2>/dev/null || true)"
    if [ -z "$out" ]; then printf '[]'; return; fi
    printf '%s\n' "$out" | jq -R . | jq -s .
}

# Extract the first x.y(.z...) version number from arbitrary text, else empty.
extract_version() {
    grep -oE '[0-9]+(\.[0-9]+){1,3}' | head -n1
}

# bytes from a `key: value kB` /proc/meminfo-style line already isolated to the number (kB units)
kb_to_bytes() { # number in KB -> bytes
    local n="${1:-0}"
    [[ "$n" =~ ^[0-9]+$ ]] || { printf '0'; return; }
    echo $((n * 1024))
}

json_or_null() { # value -> quoted JSON string, or null if empty
    local v="${1:-}"
    if [ -z "$v" ]; then printf 'null'; else jq -n --arg v "$v" '$v'; fi
}

# ---------------------------------------------------------------------------
# CLI flag parsing
# ---------------------------------------------------------------------------
print_help() {
    awk '/^# ={10,}/{b++; next} b==1{l=$0; sub(/^# ?/,"",l); print l} b>=2{exit}' "$0"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --level)
            LEVEL="${2:-}"; EXPLICIT=1
            case "$LEVEL" in summary|standard|deep) ;; *) echo "Error: --level must be summary, standard, or deep" >&2; exit 1 ;; esac
            shift 2 ;;
        --sections)
            SECTIONS_INCLUDE="${2:-}"; EXPLICIT=1; shift 2 ;;
        --skip)
            SECTIONS_SKIP="${2:-}"; EXPLICIT=1; shift 2 ;;
        --format)
            FORMATS="${2:-}"; EXPLICIT=1
            shift 2 ;;
        --output|-o)
            DEST="dir"; DEST_PATH="${2:-}"; EXPLICIT=1
            [ -z "$DEST_PATH" ] && { echo "Error: --output needs a directory" >&2; exit 1; }
            shift 2 ;;
        --to-home)   DEST="home";   EXPLICIT=1; shift ;;
        --screen)    DEST="screen"; EXPLICIT=1; shift ;;
        --mask-net)  MASK_NET=1;    EXPLICIT=1; shift ;;
        --share-ai)  SHARE_AI=1;    EXPLICIT=1; shift ;;
        --compare)
            COMPARE_PATH="${2:-}"; EXPLICIT=1
            [ -z "$COMPARE_PATH" ] && { echo "Error: --compare needs a path to a prior profile.json" >&2; exit 1; }
            shift 2 ;;
        --no-wizard) NO_WIZARD=1; shift ;;
        --help|-h)   print_help; exit 0 ;;
        *) echo "Unknown option: $1 (try --help)" >&2; exit 1 ;;
    esac
done

if [ -n "$MASK_NET" ] && [ -n "$SHARE_AI" ]; then
    echo "Error: --mask-net and --share-ai are mutually exclusive - pick one sharing mode." >&2
    exit 1
fi

if [ -n "$FORMATS" ]; then
    for f in ${FORMATS//,/ }; do
        case "$f" in md|txt|json|html|csv|xlsx|all) ;; *) echo "Error: unknown format '$f' (md|txt|json|html|csv|xlsx|all)" >&2; exit 1 ;; esac
    done
fi

for s in ${SECTIONS_INCLUDE//,/ } ${SECTIONS_SKIP//,/ }; do
    [[ " ${MP_ALL_SECTIONS} " == *" ${s} "* ]] || echo "Warning: unknown section '$s' (see --help)" >&2
done

# ============================================================================
# Collectors — each fills exactly one profile.json section. Order below is
# execution order: processes/network run first because service detection
# (Layer 3) depends on the process and listening-port tables they populate.
# ============================================================================

# --- processes --------------------------------------------------------------
#
# Convention (all collect_* functions): assign the section's JSON to a global
# <NAME>_JSON variable rather than printing it, and call the function as a
# bare statement (never via `X=$(collect_foo)`). Command substitution forks a
# subshell, and several collectors need real side effects in the parent shell
# — add_note() appending to MP_NOTES, network/processes populating
# MP_LISTENING_PORTS/MP_PROCESS_NAMES for Layer 3 — which a subshell would
# silently discard.
collect_processes() {
    if ! want_section processes; then add_note "processes" "info" "section skipped: excluded by --sections/--skip or --level ${LEVEL}";  PROCESSES_JSON='{"total":null,"top_by_memory":[],"top_by_cpu":[]}'; return; fi
    if ! have ps; then
        add_note "processes" "warn" "ps not available; process table unavailable"
        PROCESSES_JSON='{"total":null,"top_by_memory":[],"top_by_cpu":[]}'; return
    fi

    local total
    total=$(ps -e --no-headers 2>/dev/null | wc -l | tr -d ' ')

    # Populate Layer 3's process-name table from the full process list.
    mapfile -t MP_PROCESS_NAMES < <(ps -e -o comm= 2>/dev/null | sort -u)

    local limit=15
    is_deep && limit=50

    local mem_json cpu_json
    mem_json=$(ps -eo pid,comm,rss,cputime,user --sort=-rss --no-headers 2>/dev/null | head -n "$limit" | \
        awk '{pid=$1; user=$NF; cputime=$(NF-1); rss=$(NF-2); $1="";$NF="";$(NF-1)="";$(NF-2)=""; name=$0; gsub(/^ +| +$/,"",name); gsub(/ +/," ",name); printf("%s\t%s\t%s\t%s\n", pid, name, rss, user)}' | \
        jq -R -s '[splits("\n") | select(length>0) | split("\t") | {pid:(.[0]|tonumber), name:.[1], memory_bytes:((.[2]|tonumber)*1024), cpu_seconds:null, user:.[3]}]')
    cpu_json=$(ps -eo pid,comm,rss,%cpu,user --sort=-%cpu --no-headers 2>/dev/null | head -n "$limit" | \
        awk '{pid=$1; user=$NF; pcpu=$(NF-1); rss=$(NF-2); $1="";$NF="";$(NF-1)="";$(NF-2)=""; name=$0; gsub(/^ +| +$/,"",name); gsub(/ +/," ",name); printf("%s\t%s\t%s\t%s\t%s\n", pid, name, rss, pcpu, user)}' | \
        jq -R -s '[splits("\n") | select(length>0) | split("\t") | {pid:(.[0]|tonumber), name:.[1], memory_bytes:((.[2]|tonumber)*1024), cpu_percent:(.[3]|tonumber), user:.[4]}]')

    PROCESSES_JSON=$(jq -n --argjson total "${total:-null}" --argjson mem "$mem_json" --argjson cpu "$cpu_json" \
        '{total:$total, top_by_memory:$mem, top_by_cpu:$cpu}')
}

# --- network -----------------------------------------------------------------
collect_network() {
    if ! want_section network; then add_note "network" "info" "section skipped: excluded by --sections/--skip or --level ${LEVEL}";  NETWORK_JSON='{"interfaces":[],"routes":[],"dns":[],"listening":[],"firewall":{"enabled":null,"profiles":[]},"shares_hosted":[],"shares_mounted":[]}'; return; fi

    local interfaces='[]' routes='[]' dns='[]' listening='[]' shares_mounted='[]' shares_hosted='[]'
    local fw_enabled="null" fw_profiles='[]'

    if have ip; then
        interfaces=$(to 8 ip -j addr 2>/dev/null | jq '[.[] | {
            name: .ifname,
            description: (.ifname),
            status: (.operstate // "unknown" | ascii_downcase),
            mac: (.address // null),
            speed_mbps: null,
            type: (if (.link_type // "") == "loopback" then "loopback" else "ethernet" end),
            addresses: [(.addr_info // [])[] | {family, address: .local, prefixlen}]
        }]' 2>/dev/null) || { interfaces='[]'; add_note "network" "warn" "ip -j addr failed"; }
        routes=$(to 8 ip -j route 2>/dev/null | jq '[.[] | {
            destination: (.dst // "default"),
            gateway: (.gateway // null),
            interface: (.dev // null),
            metric: (.metric // null)
        }]' 2>/dev/null) || { routes='[]'; add_note "network" "warn" "ip -j route failed"; }
    else
        add_note "network" "warn" "ip command not available; interfaces/routes unavailable"
    fi

    if [ -r /etc/resolv.conf ]; then
        dns=$(awk '/^nameserver/{print $2}' /etc/resolv.conf 2>/dev/null | jq -R -s '[splits("\n") | select(length>0) | {interface:null, address:.}]')
    fi

    if have ss; then
        local ss_lines
        ss_lines=$(to 8 ss -tulpnH 2>/dev/null | awk '{
            proto=$1; local=$5;
            n=split(local, a, ":"); port=a[n]; addr=substr(local,1,length(local)-length(port)-1);
            gsub(/%[a-zA-Z0-9_]+$/, "", addr);
            proc=""; pid="";
            if (match($0, /users:\(\("[^"]+",pid=[0-9]+/)) {
                s = substr($0, RSTART, RLENGTH);
                match(s, /"[^"]+"/); proc = substr(s, RSTART+1, RLENGTH-2);
                match(s, /pid=[0-9]+/); pid = substr(s, RSTART+4, RLENGTH-4);
            }
            if (port ~ /^[0-9]+$/) printf("%s\t%s\t%s\t%s\t%s\n", proto, addr, port, proc, pid);
        }' | sort -u)
        if [ -n "$ss_lines" ]; then
            listening=$(printf '%s\n' "$ss_lines" | jq -R -s '[splits("\n") | select(length>0) | split("\t") |
                {protocol:.[0], local_address:.[1], port:(.[2]|tonumber), process:(if .[3]=="" then null else .[3] end), pid:(if .[4]=="" then null else (.[4]|tonumber) end), external:(.[1] as $a | ($a!="127.0.0.1" and $a!="::1" and $a!="localhost"))}]')
            mapfile -t MP_LISTENING_PORTS < <(printf '%s\n' "$ss_lines" | awk -F'\t' '{print $3}' | sort -un)
        fi
    else
        add_note "network" "warn" "ss not available; listening ports unavailable"
    fi

    if have ufw && to 4 ufw status 2>/dev/null | grep -qi '^Status:'; then
        local ufw_status
        ufw_status=$(to 4 ufw status 2>/dev/null | awk -F': ' '/^Status:/{print $2}')
        fw_enabled=$([ "$ufw_status" = "active" ] && echo true || echo false)
        fw_profiles='["ufw"]'
    elif have nft && to 4 nft list ruleset >/dev/null 2>&1; then
        fw_enabled="true"; fw_profiles='["nftables"]'
    elif have iptables && [ "$(to 4 iptables -S 2>/dev/null | wc -l)" -gt 3 ]; then
        fw_enabled="true"; fw_profiles='["iptables"]'
    else
        add_note "network" "info" "no firewall tool detected or ruleset empty"
    fi

    if have findmnt; then
        shares_mounted=$(to 6 findmnt -t nfs,nfs4,cifs -J 2>/dev/null | jq '[(.filesystems // [])[] | {
            local: .target, remote: .source, status: "mounted",
            dialect: .fstype, encrypted: (.options // "" | test("seal|encrypt")),
            signed: (.options // "" | test("sign"))
        }]' 2>/dev/null) || shares_mounted='[]'
    fi

    if have exportfs; then
        local exp
        exp=$(to 6 exportfs -s 2>/dev/null)
        if [ -n "$exp" ]; then
            shares_hosted=$(printf '%s\n' "$exp" | awk '{print $1}' | jq -R -s '[splits("\n") | select(length>0) | {name:., path:., type:"nfs", description:null, current_users:null, special:null}]')
        fi
    else
        add_note "network" "info" "exportfs not available; NFS-hosted-share detection skipped"
    fi
    if have smbstatus; then
        local smb
        smb=$(to 6 smbstatus --shares 2>/dev/null | awk 'NR>2 && NF>0 {print $1}')
        if [ -n "$smb" ]; then
            local smb_json
            smb_json=$(printf '%s\n' "$smb" | jq -R -s '[splits("\n") | select(length>0) | {name:., path:null, type:"smb", description:null, current_users:null, special:null}]')
            shares_hosted=$(jq -n --argjson a "$shares_hosted" --argjson b "$smb_json" '$a + $b')
        fi
    fi

    NETWORK_JSON=$(jq -n --argjson interfaces "$interfaces" --argjson routes "$routes" --argjson dns "$dns" \
        --argjson listening "$listening" --argjson fw_enabled "$fw_enabled" --argjson fw_profiles "$fw_profiles" \
        --argjson shares_hosted "$shares_hosted" --argjson shares_mounted "$shares_mounted" \
        '{interfaces:$interfaces, routes:$routes, dns:$dns, listening:$listening,
          firewall:{enabled:$fw_enabled, profiles:$fw_profiles},
          shares_hosted:$shares_hosted, shares_mounted:$shares_mounted}')
}

# --- identity & os -----------------------------------------------------------
collect_identity_os() {
    if ! want_section system; then add_note "system" "info" "section skipped: excluded by --sections/--skip or --level ${LEVEL}"; 
        IDENTITY_JSON='{"hostname":null,"fqdn":null,"domain":null,"domain_joined":false,"machine_id":null}'
        OS_JSON='{"name":null,"edition":null,"version":null,"build":null,"arch":null,"kernel":null,"install_date":null,"last_boot":null,"uptime_seconds":null,"timezone":null,"locale":null,"boot_mode":null,"secure_boot":null,"virtualization":null,"container":null,"servicing_branch":null}'
        return
    fi

    local hostname_short fqdn machine_id
    hostname_short=$(hostname 2>/dev/null || echo "unknown")
    fqdn=$(hostname -f 2>/dev/null || echo "$hostname_short")
    machine_id=$(cat /etc/machine-id 2>/dev/null || true)

    IDENTITY_JSON=$(jq -n --arg hostname "$hostname_short" --arg fqdn "$fqdn" --argjson machine_id "$(json_or_null "$machine_id")" \
        '{hostname:$hostname, fqdn:$fqdn, domain:null, domain_joined:false, machine_id:$machine_id}')

    local name="unknown" version="unknown" build=null arch
    arch=$(uname -m 2>/dev/null || echo unknown)
    if [ -r /etc/os-release ]; then
        # shellcheck disable=SC1091
        name=$(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-${NAME:-unknown}}")
        version=$(. /etc/os-release 2>/dev/null; echo "${VERSION_ID:-unknown}")
    else
        add_note "system" "warn" "/etc/os-release missing; OS name/version unknown"
    fi
    # Omarchy's ARM build (Apple Silicon) keeps Arch Linux ARM's os-release; the
    # installed tree still says what it is. Base distro goes to os.build.
    if [[ "$name" != Omarchy* ]] && [ -r /usr/share/omarchy/version ]; then
        build=$(jq -n --arg b "$name" '$b')
        name="Omarchy"
        # The package version is authoritative; the ARM build's version file was left at 4.0.0.alpha.
        version=$(pacman -Q omarchy 2>/dev/null | awk '{print $2}' | sed 's/-[0-9]*$//')
        [ -z "$version" ] && version=$(head -n1 /usr/share/omarchy/version | sed 's/-[0-9]*$//')
    fi
    # Proxmox VE is Debian underneath and leaves os-release alone.
    if have pveversion; then
        build=$(jq -n --arg b "$name" '$b')
        name="Proxmox VE"
        version=$(pveversion 2>/dev/null | sed -n 's|^pve-manager/\([0-9.]*\).*|\1|p')
        [ -z "$version" ] && version="unknown"
    fi
    local kernel; kernel=$(uname -r 2>/dev/null || echo unknown)

    local uptime_seconds; uptime_seconds=$(awk '{print int($1)}' /proc/uptime 2>/dev/null || echo null)
    local last_boot; last_boot=$(date -u -d "@$(($(date +%s) - uptime_seconds))" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo null)

    local timezone; timezone=$(timedatectl show -p Timezone --value 2>/dev/null || cat /etc/timezone 2>/dev/null || echo null)
    local locale; locale="${LANG:-unknown}"

    local boot_mode="bios"; [ -d /sys/firmware/efi ] && boot_mode="uefi"

    local secure_boot="null"
    if have mokutil; then
        local sb; sb=$(to 4 mokutil --sb-state 2>/dev/null)
        if echo "$sb" | grep -qi "enabled"; then secure_boot="true"
        elif echo "$sb" | grep -qi "disabled"; then secure_boot="false"
        else add_note "system" "info" "mokutil could not determine secure boot state"; fi
    else
        add_note "system" "info" "mokutil not available; secure boot state unknown"
    fi

    # systemd-detect-virt exits non-zero on bare metal (while still printing
    # "none") and on detection failure alike, so its exit status can't be
    # used to gate a fallback - only its (possibly empty) stdout can.
    local virt="none"
    if have systemd-detect-virt; then
        virt=$(to 4 systemd-detect-virt 2>/dev/null)
        [ -z "$virt" ] && virt="none"
    else
        add_note "system" "info" "systemd-detect-virt not available; virtualization unknown"
    fi

    local container="false"
    if have systemd-detect-virt; then
        local c; c=$(to 4 systemd-detect-virt --container 2>/dev/null)
        [ -n "$c" ] && [ "$c" != "none" ] && container=$(jq -n --arg c "$c" '$c')
    fi
    if [ -f /.dockerenv ]; then container='"docker"'; fi

    local servicing_branch="stable"
    case "${version,,}" in *lts*|*.04) servicing_branch="lts" ;; esac
    [ -r /etc/os-release ] && grep -qi 'lts' /etc/os-release && servicing_branch="lts"

    OS_JSON=$(jq -n \
        --arg name "$name" --arg edition "" --arg version "$version" --argjson build "$build" \
        --arg arch "$arch" --arg kernel "$kernel" --argjson install_date null \
        --arg last_boot "$last_boot" --argjson uptime_seconds "${uptime_seconds:-null}" \
        --arg timezone "${timezone:-unknown}" --arg locale "$locale" --arg boot_mode "$boot_mode" \
        --argjson secure_boot "$secure_boot" --arg virtualization "$virt" --argjson container "$container" \
        --arg servicing_branch "$servicing_branch" \
        '{name:$name, edition:(if $edition=="" then null else $edition end), version:$version, build:$build,
          arch:$arch, kernel:$kernel, install_date:$install_date, last_boot:$last_boot,
          uptime_seconds:$uptime_seconds, timezone:$timezone, locale:$locale, boot_mode:$boot_mode,
          secure_boot:$secure_boot, virtualization:$virtualization, container:$container,
          servicing_branch:$servicing_branch}')
}

# --- hardware -----------------------------------------------------------------
lscpu_field() { # "Model name:" -> value
    lscpu -J 2>/dev/null | jq -r --arg f "$1" '.lscpu[] | select(.field==$f) | .data // ""' | head -n1
}

cpu_ai_flags_json() {
    local line
    line=$(grep -m1 '^flags' /proc/cpuinfo 2>/dev/null || grep -m1 '^Features' /proc/cpuinfo 2>/dev/null || true)
    local -a want=(avx2 avx512f avx512vnni amx_tile amx_bf16 f16c fma neon asimddp sve bf16)
    local -a present=()
    for w in "${want[@]}"; do
        [[ " $line " == *" $w "* ]] && present+=("$w")
    done
    if [ "${#present[@]}" -eq 0 ]; then printf '[]'; else printf '%s\n' "${present[@]}" | jq -R . | jq -s .; fi
}

collect_hardware() {
    if ! want_section hardware; then add_note "hardware" "info" "section skipped: excluded by --sections/--skip or --level ${LEVEL}"; 
        HARDWARE_JSON='{"system":{},"board":{},"firmware":{},"cpu":{},"memory":{},"battery":{"present":false},"sensors":[]}'
        return
    fi

    local sys_mfr="" sys_model="" sys_serial="" sys_chassis=""
    local board_mfr="" board_product="" board_serial=""
    local fw_vendor="" fw_version="" fw_date=""

    if have dmidecode; then
        if is_root; then
            sys_mfr=$(to 4 dmidecode -t system 2>/dev/null | awk -F': ' '/Manufacturer/{print $2; exit}')
            sys_model=$(to 4 dmidecode -t system 2>/dev/null | awk -F': ' '/Product Name/{print $2; exit}')
            sys_serial=$(to 4 dmidecode -t system 2>/dev/null | awk -F': ' '/Serial Number/{print $2; exit}')
            sys_chassis=$(to 4 dmidecode -t chassis 2>/dev/null | awk -F': ' '/Type:/{print $2; exit}')
            board_mfr=$(to 4 dmidecode -t baseboard 2>/dev/null | awk -F': ' '/Manufacturer/{print $2; exit}')
            board_product=$(to 4 dmidecode -t baseboard 2>/dev/null | awk -F': ' '/Product Name/{print $2; exit}')
            board_serial=$(to 4 dmidecode -t baseboard 2>/dev/null | awk -F': ' '/Serial Number/{print $2; exit}')
            fw_vendor=$(to 4 dmidecode -t bios 2>/dev/null | awk -F': ' '/Vendor/{print $2; exit}')
            fw_version=$(to 4 dmidecode -t bios 2>/dev/null | awk -F': ' '/Version/{print $2; exit}')
            fw_date=$(to 4 dmidecode -t bios 2>/dev/null | awk -F': ' '/Release Date/{print $2; exit}')
        else
            add_note "hardware" "warn" "dmidecode needs root; system/board/firmware/serials unavailable"
        fi
    else
        add_note "hardware" "warn" "dmidecode not installed; system/board/firmware unavailable"
    fi

    # Fallbacks that need neither root nor dmidecode. /sys/class/dmi/id carries the
    # same SMBIOS strings (serials there are root-only and deliberately not read);
    # Apple Silicon and other device-tree machines have no SMBIOS at all, but
    # /proc/device-tree/model names the machine (e.g. "Apple MacBook Pro (14-inch, M2 Max, 2023)").
    local dmi=/sys/class/dmi/id
    rd() { [ -r "$1" ] && tr -d '\0' <"$1" 2>/dev/null | sed 's/[[:space:]]*$//'; }
    [ -z "$sys_mfr" ]       && sys_mfr=$(rd "$dmi/sys_vendor")
    [ -z "$sys_model" ]     && sys_model=$(rd "$dmi/product_name")
    [ -z "$board_mfr" ]     && board_mfr=$(rd "$dmi/board_vendor")
    [ -z "$board_product" ] && board_product=$(rd "$dmi/board_name")
    [ -z "$fw_vendor" ]     && fw_vendor=$(rd "$dmi/bios_vendor")
    [ -z "$fw_version" ]    && fw_version=$(rd "$dmi/bios_version")
    [ -z "$fw_date" ]       && fw_date=$(rd "$dmi/bios_date")
    if [ -z "$sys_chassis" ] && [ -r "$dmi/chassis_type" ]; then
        case "$(rd "$dmi/chassis_type")" in
            3|4|5|6|7|15|16|35|36) sys_chassis="Desktop" ;; 8|9|10|14|31|32) sys_chassis="Notebook" ;;
            13) sys_chassis="All in One" ;; 17|23|28|29) sys_chassis="Server" ;; 30) sys_chassis="Tablet" ;;
        esac
    fi
    if [ -z "$sys_model" ] && [ -r /proc/device-tree/model ]; then
        sys_model=$(rd /proc/device-tree/model)
        [ -z "$sys_mfr" ] && case "$sys_model" in Apple*) sys_mfr="Apple" ;; esac
        [ -z "$sys_chassis" ] && case "$sys_model" in *MacBook*) sys_chassis="Notebook" ;; *"Mac mini"*|*"Mac Studio"*|*iMac*) sys_chassis="Desktop" ;; esac
    fi
    # Vendors' placeholder strings are not a model.
    case "$sys_model" in "To Be Filled By O.E.M."|"System Product Name"|"Default string") sys_model="" ;; esac
    case "$sys_mfr"   in "To Be Filled By O.E.M."|"System manufacturer"|"Default string") sys_mfr="" ;; esac

    # Serials are masked here at the source, structurally - the field VALUE
    # is just a bare serial string with no "Serial Number:" label text in it,
    # so the generic text-pattern redactor (which matches on that label
    # appearing in the string content) would never catch it downstream.
    [ -n "$sys_serial" ] && sys_serial="***REDACTED***"
    [ -n "$board_serial" ] && board_serial="***REDACTED***"

    SYS_JSON=$(jq -n --argjson mfr "$(json_or_null "$sys_mfr")" --argjson model "$(json_or_null "$sys_model")" \
        --argjson serial "$(json_or_null "$sys_serial")" --argjson chassis "$(json_or_null "$sys_chassis")" \
        '{manufacturer:$mfr, model:$model, serial:$serial, chassis:$chassis}')
    BOARD_JSON=$(jq -n --argjson mfr "$(json_or_null "$board_mfr")" --argjson product "$(json_or_null "$board_product")" \
        --argjson serial "$(json_or_null "$board_serial")" \
        '{manufacturer:$mfr, product:$product, serial:$serial}')
    FW_JSON=$(jq -n --argjson vendor "$(json_or_null "$fw_vendor")" --argjson version "$(json_or_null "$fw_version")" \
        --argjson date "$(json_or_null "$fw_date")" \
        '{vendor:$vendor, version:$version, date:$date}')

    local cpu_model cpu_vendor sockets cores_phys cores_logical base_mhz max_mhz l2 l3 virt_en
    cpu_model=$(lscpu_field "Model name:"); cpu_vendor=$(lscpu_field "Vendor ID:")
    sockets=$(lscpu_field "Socket(s):"); cores_phys=$(lscpu_field "Core(s) per socket:")
    cores_logical=$(lscpu_field "CPU(s):")
    max_mhz=$(lscpu_field "CPU max MHz:" | awk '{printf "%d", $1+0}')
    base_mhz=$(lscpu_field "CPU min MHz:" | awk '{printf "%d", $1+0}')
    l2=$(lscpu_field "L2 cache:"); l3=$(lscpu_field "L3 cache:")
    virt_en="false"; [ -n "$(lscpu_field "Virtualization:")" ] && virt_en="true"
    if [ -n "$sockets" ] && [ -n "$cores_phys" ]; then
        cores_phys=$((sockets * cores_phys))
    fi

    cpu_l2_bytes=$(printf '%s' "$l2" | awk '{v=$1+0; u=tolower($2); if(u=="gib")v*=1024*1024*1024; else if(u=="mib")v*=1024*1024; else if(u=="kib")v*=1024; printf "%d", v}')
    cpu_l3_bytes=$(printf '%s' "$l3" | awk '{v=$1+0; u=tolower($2); if(u=="gib")v*=1024*1024*1024; else if(u=="mib")v*=1024*1024; else if(u=="kib")v*=1024; printf "%d", v}')

    local ai_flags; ai_flags=$(cpu_ai_flags_json)

    CPU_JSON=$(jq -n \
        --argjson model "$(json_or_null "$cpu_model")" --argjson vendor "$(json_or_null "$cpu_vendor")" \
        --argjson sockets "${sockets:-null}" --argjson cores_physical "${cores_phys:-null}" \
        --argjson cores_logical "${cores_logical:-null}" \
        --argjson base_mhz "${base_mhz:-null}" --argjson max_mhz "${max_mhz:-null}" \
        --argjson cache_l2_bytes "${cpu_l2_bytes:-null}" --argjson cache_l3_bytes "${cpu_l3_bytes:-null}" \
        --argjson virtualization_enabled "$virt_en" --argjson ai_flags "$ai_flags" \
        '{model:$model, vendor:$vendor, sockets:$sockets, cores_physical:$cores_physical,
          cores_logical:$cores_logical, base_mhz:$base_mhz, max_mhz:$max_mhz,
          cache_l2_bytes:$cache_l2_bytes, cache_l3_bytes:$cache_l3_bytes,
          virtualization_enabled:$virtualization_enabled, ai_flags:$ai_flags}')

    local mem_total_kb mem_avail_kb
    mem_total_kb=$(awk '/^MemTotal:/{print $2}' /proc/meminfo 2>/dev/null)
    mem_avail_kb=$(awk '/^MemAvailable:/{print $2}' /proc/meminfo 2>/dev/null)
    local mem_total_bytes mem_avail_bytes
    mem_total_bytes=$(kb_to_bytes "${mem_total_kb:-0}")
    mem_avail_bytes=$(kb_to_bytes "${mem_avail_kb:-0}")

    local slots_json='[]' speed_mhz="null" channels="null"
    if have dmidecode && is_root && have python3; then
        slots_json=$(to 6 dmidecode -t memory 2>/dev/null | awk '
            /^Handle.*DMI type 17/{if(h)print rec; h=1; rec=""; next}
            # Anchored: "Non-Volatile Size: None", "Cache Size:", "Logical Size:" follow the
            # real "Size: 32 GB" in each record and used to overwrite it (every slot read 0).
            /^[ \t]+Size: /{gsub(/^[ \t]+Size: /,""); rec=rec "SIZE\t" $0 "\n"}
            /^[ \t]+Type: /{gsub(/^[ \t]+Type: /,""); rec=rec "TYPE\t" $0 "\n"}
            /^[ \t]+Form Factor: /{gsub(/^[ \t]+Form Factor: /,""); rec=rec "FF\t" $0 "\n"}
            /Locator: /{ if($0 !~ /Bank Locator/) { gsub(/^[ \t]+Locator: /,""); rec=rec "LOC\t" $0 "\n" } }
            /^[ \t]*Speed: /{gsub(/^[ \t]+Speed: /,""); rec=rec "SPEED\t" $0 "\n"}
            /Manufacturer: /{gsub(/^[ \t]+Manufacturer: /,""); rec=rec "MFR\t" $0 "\n"}
            END{if(h)print rec}
        ' | awk -v RS="\n\n" '{print; print "---RECSEP---"}' 2>/dev/null | \
        python3 -c '
import sys, json
recs = []
for chunk in sys.stdin.read().split("---RECSEP---"):
    chunk = chunk.strip()
    if not chunk:
        continue
    fields = {}
    for line in chunk.split("\n"):
        if "\t" in line:
            k, v = line.split("\t", 1)
            fields[k] = v.strip()
    size = fields.get("SIZE", "")
    populated = size != "" and "no module" not in size.lower()
    size_bytes = 0
    if populated:
        parts = size.split()
        try:
            n = float(parts[0]); unit = parts[1].lower() if len(parts) > 1 else "mb"
            # dmidecode >= 3.5 prints IEC units ("16 GiB"); older ones "16384 MB" / "16 GB".
            mult = {"tb":1024**4, "tib":1024**4, "gb":1024**3, "gib":1024**3, "mb":1024**2, "mib":1024**2,
                    "kb":1024, "kib":1024}.get(unit, 1024**2)
            size_bytes = int(n * mult)
        except Exception:
            size_bytes = 0
    speed = fields.get("SPEED", "")
    speed_mhz = None
    if speed and "unknown" not in speed.lower():
        try: speed_mhz = int(float(speed.split()[0]))
        except Exception: speed_mhz = None
    recs.append({
        "locator": fields.get("LOC") or None,
        "populated": populated,
        "size_bytes": size_bytes if populated else 0,
        "speed_mhz": speed_mhz,
        "manufacturer": fields.get("MFR") if populated else None,
        "type": (fields.get("TYPE") or None) if populated and fields.get("TYPE") not in ("Unknown", "Other") else None,
        "form_factor": (fields.get("FF") or None) if populated else None,
    })
print(json.dumps(recs))
' 2>/dev/null)
        [ -z "$slots_json" ] && slots_json='[]'
        if [ "$slots_json" != "[]" ]; then
            speed_mhz=$(printf '%s' "$slots_json" | jq '[.[] | select(.speed_mhz != null) | .speed_mhz] | max // null')
            channels=$(printf '%s' "$slots_json" | jq '[.[] | select(.populated)] | length')
        fi
    else
        add_note "hardware" "warn" "dmidecode needs root and python3; memory.slots (incl. empty-slot count) unavailable"
    fi

    MEMORY_JSON=$(jq -n --argjson total_bytes "$mem_total_bytes" --argjson available_bytes "$mem_avail_bytes" \
        --argjson speed_mhz "${speed_mhz:-null}" --argjson channels "${channels:-null}" --argjson bandwidth_gbps null \
        --argjson slots "$slots_json" \
        '{total_bytes:$total_bytes, available_bytes:$available_bytes, speed_mhz:$speed_mhz,
          channels:$channels, bandwidth_gbps:$bandwidth_gbps, slots:$slots}')

    local battery_present="false"
    if compgen -G "/sys/class/power_supply/BAT*" >/dev/null 2>&1; then
        battery_present="true"
    fi
    BATTERY_JSON=$(jq -n --argjson present "$battery_present" '{present:$present}')

    HARDWARE_JSON=$(jq -n --argjson system "$SYS_JSON" --argjson board "$BOARD_JSON" --argjson firmware "$FW_JSON" \
        --argjson cpu "$CPU_JSON" --argjson memory "$MEMORY_JSON" --argjson battery "$BATTERY_JSON" --argjson sensors '[]' \
        '{system:$system, board:$board, firmware:$firmware, cpu:$cpu, memory:$memory, battery:$battery, sensors:$sensors}')
}

# --- GPUs ---------------------------------------------------------------------
# Longest-substring-ci catalog lookup (lib/gpu-catalog.json's documented
# match strategy): normalise to uppercase, keep the longest matching pattern.
gpu_catalog_lookup() { # vendor_key("nvidia"|"amd"|"intel") name -> json or null
    local vendor_key="$1" name="$2" catalog="${MP_LIB_DIR}/gpu-catalog.json"
    [ -f "$catalog" ] || { printf 'null'; return; }
    jq -n --arg name "$name" --arg vk "$vendor_key" --slurpfile cat "$catalog" '
        ($cat[0][$vk] // []) as $list
        | ($name | ascii_upcase) as $n
        | [$list[] | select($n | contains(.pattern | ascii_upcase))]
        | sort_by(-(.pattern | length))
        | .[0] // null
    ' 2>/dev/null || printf 'null'
}

collect_gpus() {
    if ! want_section gpu; then add_note "gpu" "info" "section skipped: excluded by --sections/--skip or --level ${LEVEL}";  GPUS_JSON='[]'; return; fi
    if ! have lspci; then
        add_note "gpu" "warn" "lspci not available; GPU detection skipped entirely"
        GPUS_JSON='[]'; return
    fi

    # 1) Bootstrap from lspci -nn: every display-class PCI device, bus id + name.
    local lspci_lines
    lspci_lines=$(lspci -nn 2>/dev/null | grep -iE 'vga compatible controller|3d controller|display controller')
    local -a bus_ids=() names=() vendors=()
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        local bus name vendor
        bus=$(awk '{print $1}' <<<"$line")
        name=$(sed -E 's/^[0-9a-f:.]+ [^:]+: //; s/ \[[0-9a-f]{4}:[0-9a-f]{4}\]//; s/ \(rev [0-9a-f]+\)$//' <<<"$line")
        vendor="unknown"
        case "$name" in
            *NVIDIA*) vendor="nvidia" ;;
            *AMD*|*ATI*|*"Advanced Micro Devices"*) vendor="amd" ;;
            *Intel*) vendor="intel" ;;
            *Apple*) vendor="apple" ;;
        esac
        bus_ids+=("$bus"); names+=("$name"); vendors+=("$vendor")
    done <<<"$lspci_lines"

    if [ "${#bus_ids[@]}" -eq 0 ]; then
        add_note "gpu" "info" "no display-class PCI devices found (headless or virtualized)"
        GPUS_JSON='[]'; return
    fi

    # 2) Validate/enrich from nvidia-smi, if it actually works (it can be
    # present but broken - e.g. NVML/driver version mismatch after a driver
    # update - which must degrade to the lspci+catalog path, not abort).
    local nvsmi_json='[]'
    if have nvidia-smi; then
        local nvsmi_csv
        local nvsmi_rc
        # nvidia-smi prints its NVML init errors to STDOUT (not stderr) and
        # exits non-zero - e.g. a driver/library version mismatch after an
        # update - so the exit code, not "is output non-empty", is what
        # gates whether the CSV is trustworthy.
        nvsmi_csv=$(to 8 nvidia-smi --query-gpu=index,name,driver_version,memory.total,memory.used,pci.bus_id,pcie.link.width.current,pcie.link.width.max,compute_cap --format=csv,noheader,nounits 2>/dev/null)
        nvsmi_rc=$?
        if [ "$nvsmi_rc" -ne 0 ]; then
            add_note "gpu" "warn" "nvidia-smi exited non-zero (rc=$nvsmi_rc) - driver/library version mismatch or no permission; falling back to lspci + catalog for NVIDIA GPU detail"
            nvsmi_csv=""
        fi
        if [ -n "$nvsmi_csv" ]; then
            nvsmi_json=$(printf '%s\n' "$nvsmi_csv" | jq -R -s '
                [splits("\n") | select(length>0) | split(",") | map(sub("^ +";""))] |
                map({
                    index: (.[0] | tonumber),
                    name: .[1],
                    driver_version: .[2],
                    vram_bytes: ((.[3] | tonumber) * 1024 * 1024),
                    vram_used_bytes: ((.[4] | tonumber) * 1024 * 1024),
                    bus_id: (.[5] | split(":") | .[-2:] | map(ascii_downcase) | join(":")),
                    pcie_width_current: (.[6] | tonumber? // null),
                    pcie_width_max: (.[7] | tonumber? // null),
                    compute_capability: .[8]
                })
            ' 2>/dev/null) || { nvsmi_json='[]'; add_note "gpu" "warn" "nvidia-smi produced unparseable output"; }
        fi
    fi

    local nvidia_driver_fallback=""
    if [ "$nvsmi_json" = "[]" ] && have modinfo; then
        nvidia_driver_fallback=$(to 4 modinfo nvidia 2>/dev/null | awk -F': +' '/^version:/{print $2; exit}')
    fi

    # 3) Assemble, dedupe-by-bus-id: nvidia-smi row wins when present; else
    # fall back to lspci name + catalog lookup, recording provenance either way.
    local -a rows=()
    local i
    for i in "${!bus_ids[@]}"; do
        local bus="${bus_ids[$i]}" name="${names[$i]}" vendor="${vendors[$i]}"
        local nv_row; nv_row=$(jq -n --argjson arr "$nvsmi_json" --arg bus "$bus" '$arr[] | select(.bus_id == $bus)' 2>/dev/null)
        local row
        if [ -n "$nv_row" ]; then
            row=$(jq -n --argjson nv "$nv_row" --arg bus "$bus" --arg vendor "$vendor" '
                {
                    index: $nv.index, vendor: $vendor, name: $nv.name,
                    driver_version: $nv.driver_version, driver_version_vendor: "nvidia", driver_date: null,
                    vram_bytes: $nv.vram_bytes, vram_used_bytes: $nv.vram_used_bytes, vram_kind: "dedicated",
                    vram_source: "nvidia-smi",
                    compute_capability: $nv.compute_capability, architecture: null, bandwidth_gbps: null,
                    pcie_width_current: $nv.pcie_width_current, pcie_width_max: $nv.pcie_width_max,
                    bus_id: $bus, is_integrated: false, detected_by: ["lspci","nvidia-smi"], displays: []
                }')
            local cat; cat=$(gpu_catalog_lookup "$vendor" "$(jq -r '.name' <<<"$nv_row")")
            if [ "$cat" != "null" ]; then
                row=$(jq -n --argjson row "$row" --argjson cat "$cat" '$row | .architecture=$cat.arch | .bandwidth_gbps=$cat.bandwidth_gbps')
            fi
        else
            local cat; cat=$(gpu_catalog_lookup "$vendor" "$name")
            local drv="null" drv_vendor="null"
            if [ "$vendor" = "nvidia" ] && [ -n "$nvidia_driver_fallback" ]; then
                drv=$(jq -n --arg v "$nvidia_driver_fallback" '$v'); drv_vendor='"nvidia"'
            fi
            if [ "$cat" != "null" ]; then
                row=$(jq -n --argjson cat "$cat" --arg name "$name" --arg vendor "$vendor" --arg bus "$bus" \
                    --argjson drv "$drv" --argjson drv_vendor "$drv_vendor" '
                    {
                        index: null, vendor: $vendor, name: $name,
                        driver_version: $drv, driver_version_vendor: $drv_vendor, driver_date: null,
                        vram_bytes: (($cat.vram_gb) * 1024*1024*1024), vram_used_bytes: null,
                        vram_kind: "dedicated", vram_source: "catalog-estimate",
                        compute_capability: ($cat.compute_capability // null), architecture: ($cat.arch // null),
                        bandwidth_gbps: ($cat.bandwidth_gbps // null),
                        pcie_width_current: null, pcie_width_max: null,
                        bus_id: $bus, is_integrated: false, detected_by: ["lspci","gpu-catalog"], displays: []
                    }')
                add_note "gpu" "info" "$name: VRAM/bandwidth/arch estimated from gpu-catalog.json (no nvidia-smi/rocm-smi data available)"
            else
                row=$(jq -n --arg name "$name" --arg vendor "$vendor" --arg bus "$bus" --argjson drv "$drv" --argjson drv_vendor "$drv_vendor" '
                    {
                        index: null, vendor: $vendor, name: $name,
                        driver_version: $drv, driver_version_vendor: $drv_vendor, driver_date: null,
                        vram_bytes: null, vram_used_bytes: null, vram_kind: "dedicated", vram_source: "unknown",
                        compute_capability: null, architecture: null, bandwidth_gbps: null,
                        pcie_width_current: null, pcie_width_max: null,
                        bus_id: $bus, is_integrated: false, detected_by: ["lspci"], displays: []
                    }')
                add_note "gpu" "warn" "$name: not in gpu-catalog.json and no live query tool succeeded - VRAM/bandwidth/arch unknown"
            fi
        fi
        rows+=("$row")
    done

    GPUS_JSON=$(printf '%s\n' "${rows[@]}" | jq -s '.')
}

# --- AI capability sizing (PORTING.md §6) --------------------------------------
# jq module: given usable VRAM + bandwidth + the catalog, compute per-context
# fit tables and the max-params-by-quant headline. Every constant comes from
# lib/model-catalog.json - never hardcoded - so the numbers stay auditable and
# a catalog refresh doesn't require a script change.
MP_AI_CAPABILITY_JQ=$(cat <<'JQEOF'
def kv_bytes(m; ctx; elem_bytes):
  (if (m.attention // "") == "sliding_window" then ctx / 2 else ctx end) as $ctx_eff
  | 2 * m.n_layers * m.n_kv_heads * m.head_dim * $ctx_eff * elem_bytes;

def required_bytes(weights; kv; sizing):
  weights + kv
  + ([weights * sizing.graph_activation_fraction, sizing.graph_activation_floor_bytes] | max)
  + sizing.cuda_context_overhead_bytes;

def classify_fit(required; weights; usable; sizing):
  if usable == null or usable <= 0 then "wont_fit"
  elif required <= (usable * sizing.tight_threshold) then "fits"
  elif required <= usable then "tight"
  elif weights <= usable then "partial_offload"
  else "wont_fit" end;

def tok_s(weights_bytes; bandwidth_gbps; sizing; accel_kind):
  (weights_bytes / 1000000000.0) as $model_gb
  | if bandwidth_gbps != null and bandwidth_gbps > 0 and $model_gb > 0 then
      (bandwidth_gbps / $model_gb) * sizing.bandwidth_efficiency
    else
      (sizing.fallback_tok_s_constant[accel_kind] // sizing.fallback_tok_s_constant.cpu)
    end;

def fit_row(m; ctx; usable; bandwidth_gbps; sizing; kv_elem_bytes; accel_kind; quant_bytes_per_param; quant_name):
  (m.params_b * 1000000000 * quant_bytes_per_param) as $weights
  | kv_bytes(m; ctx; kv_elem_bytes) as $kv
  | required_bytes($weights; $kv; sizing) as $req
  | {
      model: m.name, params_b: m.params_b, quant: quant_name,
      weights_bytes: ($weights | round), kv_bytes: ($kv | round), required_bytes: ($req | round),
      fit: classify_fit($req; $weights; usable; sizing),
      est_tok_s: (tok_s($weights; bandwidth_gbps; sizing; accel_kind) | round)
    };

def ai_capability(models; sizing; quantization; usable_vram_bytes; bandwidth_gbps; accel_kind; recommended_quant):
  (quantization[recommended_quant].bytes_per_param) as $rec_bpp
  | (sizing.kv_cache_dtypes.f16 // 2.0) as $kv_elem
  | (sizing.context_ladder) as $ladder
  | {
      fits_by_context: (reduce $ladder[] as $ctx ({}; . + {($ctx|tostring): (models | map(fit_row(.; $ctx; usable_vram_bytes; bandwidth_gbps; sizing; $kv_elem; accel_kind; $rec_bpp; recommended_quant)))})),
      max_params_by_quant: (reduce (["Q4_K_M","Q8_0","FP16"][]) as $q ({};
          . + {($q): (
            (quantization[$q].bytes_per_param) as $bpp
            | ([models[] | select(
                 (.params_b * 1000000000 * $bpp) as $w
                 | kv_bytes(.; sizing.default_context; $kv_elem) as $kv
                 | required_bytes($w; $kv; sizing) as $req
                 | classify_fit($req; $w; usable_vram_bytes; sizing) as $f
                 | $f == "fits" or $f == "tight"
               ) | .params_b] | max) // 0
          )}
      ))
    };
JQEOF
)

collect_ai() {
    if ! want_section ai; then add_note "ai" "info" "section skipped: excluded by --sections/--skip or --level ${LEVEL}"; 
        AI_JSON='{"accelerators":[],"unified_memory":false,"total_vram_bytes":null,"usable_vram_bytes":null,"vram_in_use_bytes":null,"vram_free_now_bytes":null,"system_ram_bytes":null,"bandwidth_gbps":null,"frameworks":{},"runtimes":[],"local_models":[],"model_caches":[],"capability":{}}'
        return
    fi

    local sizing='{}' models='[]' quantization='{}'
    local catalog="${MP_LIB_DIR}/model-catalog.json"
    if [ -f "$catalog" ]; then
        sizing=$(jq -c '.sizing' "$catalog" 2>/dev/null) || sizing='{}'
        models=$(jq -c '.models' "$catalog" 2>/dev/null) || models='[]'
        quantization=$(jq -c '.quantization' "$catalog" 2>/dev/null) || quantization='{}'
    else
        add_note "ai" "warn" "lib/model-catalog.json missing; AI capability sizing skipped"
    fi

    # Accelerators, from dedicated GPUs already collected. Compute-capability
    # thresholds gate the feature flags (see model-catalog.json's
    # compute_capability_gates: 7.0 fp16 tensor cores, 8.0 bf16/FA2, 8.9 fp8, 10.0 fp4).
    local accelerators; accelerators=$(jq -c '[.[] | select(.vendor=="nvidia" or .vendor=="amd" or .vendor=="intel") | {
        name, vendor, vram_bytes, vram_kind,
        compute_capability: .compute_capability,
        architecture, bandwidth_gbps,
        tensor_cores: ((.compute_capability // "0") | tonumber? >= 7.0),
        fp16: ((.compute_capability // "0") | tonumber? >= 7.0),
        bf16: ((.compute_capability // "0") | tonumber? >= 8.0),
        fp8: ((.compute_capability // "0") | tonumber? >= 8.9),
        fp4: ((.compute_capability // "0") | tonumber? >= 10.0),
        flash_attention_2: ((.compute_capability // "0") | tonumber? >= 8.0)
    }]' <<<"$GPUS_JSON" 2>/dev/null) || accelerators='[]'

    # "0" and "unknown" are different facts - a GPU with no known VRAM figure
    # must not be reported as a GPU with zero VRAM, so these stay null unless
    # at least one accelerator actually reported a value.
    local total_vram usable_vram vram_used bandwidth
    if [ "$(jq '[.[] | select(.vram_bytes != null)] | length' <<<"$accelerators")" -gt 0 ]; then
        total_vram=$(jq '[.[] | .vram_bytes // 0] | add' <<<"$accelerators")
    else
        total_vram="null"
    fi
    if [ "$(jq '[.[] | select(.vram_used_bytes != null)] | length' <<<"$accelerators")" -gt 0 ]; then
        vram_used=$(jq '[.[] | .vram_used_bytes // 0] | add' <<<"$accelerators" 2>/dev/null || echo null)
    else
        vram_used="null"
    fi
    bandwidth=$(jq '[.[] | .bandwidth_gbps // 0] | max // 0' <<<"$accelerators" 2>/dev/null || echo 0)
    [ "$bandwidth" = "0" ] && bandwidth="null"
    local usable_fraction; usable_fraction=$(jq -r '.usable_vram_fraction // 0.9' <<<"$sizing")
    if [ "$total_vram" != "0" ] && [ "$total_vram" != "null" ]; then
        usable_vram=$(jq -n --argjson t "$total_vram" --argjson f "$usable_fraction" '($t*$f)|round')
    else
        usable_vram="null"
        add_note "ai" "warn" "no VRAM figure available for any accelerator; AI capability sizing skipped (see gpu notes for why)"
    fi
    local vram_free_now="null"
    [ "$total_vram" != "0" ] && [ "$total_vram" != "null" ] && vram_free_now=$(jq -n --argjson t "$total_vram" --argjson u "$vram_used" '$t-$u')

    local system_ram_bytes; system_ram_bytes=$(jq -r '.total_bytes // null' <<<"$MEMORY_JSON" 2>/dev/null || echo null)

    # CUDA: driver-side (nvidia-smi) vs toolkit-side (nvcc) are reported
    # SEPARATELY - nvcc missing must never be read as "no GPU"; driver-level
    # CUDA can exist without the toolkit ever being installed.
    local cuda_avail="false" cuda_driver_ver="null" cuda_toolkit_ver="null" cuda_note="null"
    if [ "$(jq 'length' <<<"$accelerators")" -gt 0 ] && [ "$(jq '[.[] | select(.vendor=="nvidia")] | length' <<<"$accelerators")" -gt 0 ]; then
        cuda_avail="true"
    fi
    if have nvidia-smi; then
        local dv dv_rc
        dv=$(to 4 nvidia-smi --query-gpu=driver_version --format=csv,noheader 2>/dev/null)
        dv_rc=$?
        # See the identical nvidia-smi rc-gating note in collect_gpus(): its
        # NVML init errors land on stdout with a non-zero exit, not stderr.
        if [ "$dv_rc" -eq 0 ] && [ -n "$dv" ]; then
            cuda_driver_ver=$(json_or_null "${dv%%$'\n'*}")
        fi
    fi
    if [ "$cuda_driver_ver" = "null" ] && have modinfo; then
        local dv2; dv2=$(to 4 modinfo nvidia 2>/dev/null | awk -F': +' '/^version:/{print $2; exit}')
        [ -n "$dv2" ] && { cuda_driver_ver=$(json_or_null "$dv2"); cuda_note='"driver version from modinfo; nvidia-smi unavailable"'; }
    fi
    if have nvcc; then
        cuda_toolkit_ver=$(json_or_null "$(to 4 nvcc --version 2>/dev/null | extract_version)")
    else
        add_note "ai" "info" "nvcc not found; CUDA toolkit version unknown (driver-level CUDA can still work without it)"
    fi
    local cuda_json; cuda_json=$(jq -n --argjson available "$cuda_avail" --argjson driver_version "$cuda_driver_ver" \
        --argjson toolkit_version "$cuda_toolkit_ver" --argjson note "$cuda_note" \
        '{available:$available, driver_version:$driver_version, toolkit_version:$toolkit_version, note:$note}')

    local rocm_avail="false"; have rocm-smi && rocm_avail="true"
    local rocm_json; rocm_json=$(jq -n --argjson available "$rocm_avail" '{available:$available, driver_version:null, toolkit_version:null, note:null}')
    local metal_json='{"available":false,"driver_version":null,"toolkit_version":null,"note":"not applicable on Linux"}'
    local directml_json='{"available":false,"driver_version":null,"toolkit_version":null,"note":"not applicable on Linux"}'
    local vulkan_avail="false"; have vulkaninfo && vulkan_avail="true"
    local vulkan_json; vulkan_json=$(jq -n --argjson available "$vulkan_avail" '{available:$available, driver_version:null, toolkit_version:null, note:null}')

    local torch_ver="null" onnx_ver="null" tf_ver="null"
    if have python3; then
        torch_ver=$(json_or_null "$(to 6 python3 -c 'import torch;print(torch.__version__)' 2>/dev/null)")
        onnx_ver=$(json_or_null "$(to 6 python3 -c 'import onnxruntime;print(onnxruntime.__version__)' 2>/dev/null)")
        tf_ver=$(json_or_null "$(to 6 python3 -c 'import tensorflow;print(tensorflow.__version__)' 2>/dev/null)")
    else
        add_note "ai" "info" "python3 not available; ML framework versions (torch/onnxruntime/tensorflow) unknown"
    fi
    local torch_json onnx_json tf_json
    torch_json=$(jq -n --argjson v "$torch_ver" '{available:($v!=null), driver_version:null, toolkit_version:$v, note:null}')
    onnx_json=$(jq -n --argjson v "$onnx_ver" '{available:($v!=null), driver_version:null, toolkit_version:$v, note:null}')
    tf_json=$(jq -n --argjson v "$tf_ver" '{available:($v!=null), driver_version:null, toolkit_version:$v, note:null}')

    local frameworks_json; frameworks_json=$(jq -n --argjson cuda "$cuda_json" --argjson rocm "$rocm_json" \
        --argjson metal "$metal_json" --argjson directml "$directml_json" --argjson vulkan "$vulkan_json" \
        --argjson torch "$torch_json" --argjson onnxruntime "$onnx_json" --argjson tensorflow "$tf_json" \
        '{cuda:$cuda, rocm:$rocm, metal:$metal, directml:$directml, vulkan:$vulkan, torch:$torch, onnxruntime:$onnxruntime, tensorflow:$tensorflow}')

    # Runtimes: credential-free port+process detection (Layer 3).
    local runtimes_json
    runtimes_json=$(jq -n \
        --argjson ollama "$(detect_service_json "Ollama" "ollama" 11434)" \
        --argjson lmstudio "$(detect_service_json "LM Studio" "lms" 1234)" \
        --argjson llamacpp "$(detect_service_json "llama.cpp server" "llama-server" 8080)" \
        --argjson vllm "$(detect_service_json "vLLM" "vllm" 8000)" \
        --argjson localai "$(detect_service_json "LocalAI" "local-ai" 8080)" \
        --argjson textgen "$(detect_service_json "Text Generation WebUI" "" 7860)" \
        --argjson comfyui "$(detect_service_json "ComfyUI" "comfyui" 8188)" \
        --argjson openwebui "$(detect_service_json "Open WebUI" "open-webui" 3000)" \
        --argjson jupyter "$(detect_service_json "Jupyter" "jupyter" 8888)" \
        '[$ollama,$lmstudio,$llamacpp,$vllm,$localai,$textgen,$comfyui,$openwebui,$jupyter]')

    # Model caches: existence + size only, never contents.
    local -a cache_dirs=("$HOME/.ollama/models" "$HOME/.cache/huggingface" "$HOME/.cache/lm-studio/models")
    local -a cache_rows=()
    local d
    for d in "${cache_dirs[@]}"; do
        local exists="false" size_bytes="null"
        if [ -e "$d" ]; then
            exists="true"
            size_bytes=$(to 10 du -sb "$d" 2>/dev/null | awk '{print $1}')
            [ -z "$size_bytes" ] && size_bytes="null"
        fi
        cache_rows+=("$(jq -n --arg name "$(basename "$d")" --arg path "$d" --argjson exists "$exists" --argjson size_bytes "$size_bytes" \
            '{name:$name, path:$path, exists:$exists, size_bytes:$size_bytes}')")
    done
    local model_caches_json; model_caches_json=$(printf '%s\n' "${cache_rows[@]}" | jq -s '.')

    local local_models_json='[]'
    if have ollama; then
        local ol; ol=$(to 6 ollama list 2>/dev/null)
        if [ -n "$ol" ] && ! grep -qi "could not connect" <<<"$ol"; then
            local_models_json=$(printf '%s\n' "$ol" | tail -n +2 | awk 'NF{print $1"\t"$2}' | \
                jq -R -s '[splits("\n") | select(length>0) | split("\t") | {source:"ollama", name:.[0], size_bytes:null, quant:null}]')
        fi
    fi

    # Capability verdict: only computed when we have a real usable-VRAM figure.
    local capability_json
    if [ "$usable_vram" != "null" ] && [ -n "$MP_AI_CAPABILITY_JQ" ] && [ "$models" != "[]" ]; then
        local accel_kind="cpu"
        [ "$(jq '[.[] | select(.vendor=="nvidia")] | length' <<<"$accelerators")" -gt 0 ] && accel_kind="cuda"
        [ "$(jq '[.[] | select(.vendor=="amd")] | length' <<<"$accelerators")" -gt 0 ] && accel_kind="rocm"
        local cap_core
        cap_core=$(jq -n --argjson models "$models" --argjson sizing "$sizing" --argjson quantization "$quantization" \
            --argjson usable "$usable_vram" --argjson bw "$bandwidth" --arg accel "$accel_kind" \
            "${MP_AI_CAPABILITY_JQ}
             ai_capability(\$models; \$sizing; \$quantization; \$usable; \$bw; \$accel; \"Q4_K_M\")" 2>/dev/null)
        if [ -z "$cap_core" ]; then
            add_note "ai" "error" "AI capability jq computation failed"
            cap_core='{"fits_by_context":{},"max_params_by_quant":{}}'
        fi
        local accel_count; accel_count=$(jq 'length' <<<"$accelerators")
        local verdict; verdict="Estimated from ${usable_vram} usable VRAM bytes across ${accel_count} accelerator(s); see assumptions below. Nothing was benchmarked."
        capability_json=$(jq -n --argjson core "$cap_core" --arg verdict "$verdict" \
            --argjson ctx "$(jq '.default_context // 4096' <<<"$sizing")" \
            --argjson kv_dtype "\"f16\"" --argjson margin "$(jq '.usable_vram_fraction // 0.9' <<<"$sizing" | jq '1 - .')" '
            {
                verdict: $verdict,
                evaluated_at: {context:$ctx, kv_dtype:$kv_dtype, safety_margin:$margin},
                max_params_by_quant: $core.max_params_by_quant,
                fits_by_context: $core.fits_by_context,
                assumptions: [
                    "tok/s is derived from memory bandwidth only (bandwidth_gbps / model_size_gb * 0.55) - nothing is benchmarked.",
                    "usable_vram_bytes deducts only structural reservations (usable_vram_fraction), never transient usage.",
                    "KV cache uses n_kv_heads (not total attention heads) at f16 - GQA models will be far smaller than a naive head count suggests.",
                    "GPU VRAM/bandwidth not confirmed live are estimated from lib/gpu-catalog.json and may be wrong for unlisted models."
                ]
            }')
    else
        capability_json='{"verdict":"AI capability sizing skipped: no usable VRAM figure available (see notes).","evaluated_at":{},"max_params_by_quant":{},"fits_by_context":{},"assumptions":[]}'
    fi

    AI_JSON=$(jq -n --argjson accelerators "$accelerators" --argjson total_vram_bytes "${total_vram:-null}" \
        --argjson usable_vram_bytes "$usable_vram" --argjson vram_in_use_bytes "${vram_used:-null}" \
        --argjson vram_free_now_bytes "$vram_free_now" --argjson system_ram_bytes "${system_ram_bytes:-null}" \
        --argjson bandwidth_gbps "$bandwidth" --argjson frameworks "$frameworks_json" --argjson runtimes "$runtimes_json" \
        --argjson local_models "$local_models_json" --argjson model_caches "$model_caches_json" --argjson capability "$capability_json" \
        '{accelerators:$accelerators, unified_memory:false, total_vram_bytes:$total_vram_bytes,
          usable_vram_bytes:$usable_vram_bytes, vram_in_use_bytes:$vram_in_use_bytes,
          vram_free_now_bytes:$vram_free_now_bytes, system_ram_bytes:$system_ram_bytes,
          bandwidth_gbps:$bandwidth_gbps, frameworks:$frameworks, runtimes:$runtimes,
          local_models:$local_models, model_caches:$model_caches, capability:$capability}')
}

# --- storage --------------------------------------------------------------
collect_storage() {
    if ! want_section storage; then add_note "storage" "info" "section skipped: excluded by --sections/--skip or --level ${LEVEL}"; 
        STORAGE_JSON='{"disks":[],"volumes":[],"mounts":[],"smart":[],"raid":[]}'
        return
    fi

    local disks='[]' volumes='[]' mounts='[]' smart='[]' raid='[]'

    if have lsblk; then
        local lsblk_json
        lsblk_json=$(to 8 lsblk -J -b -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT,MODEL,SERIAL,TRAN,ROTA,LABEL 2>/dev/null)
        if [ -n "$lsblk_json" ]; then
            # serial is masked structurally at the source (see the same note
            # in collect_hardware) - the bare value never reaches the profile.
            disks=$(jq '[.blockdevices[] | select(.type=="disk") | {
                name: ("/dev/" + .name), model: (.model // null),
                serial: (if (.serial // null) != null then "***REDACTED***" else null end),
                bus: (.tran // "unknown"), media_type: (if .rota then "hdd" else "ssd" end),
                size_bytes: .size, partition_style: null, health: null, operational: null,
                boot: ((.children // []) | any(.mountpoint == "/" or .mountpoint == "/boot" or .mountpoint == "/boot/efi"))
            }]' <<<"$lsblk_json" 2>/dev/null) || disks='[]'
            volumes=$(jq '[.blockdevices[] | .. | objects | select(.type? and (.type=="part" or .type=="lvm")) | {
                name: (.name // null), label: (.label // null), filesystem: (.fstype // null),
                size_bytes: (.size // null), free_bytes: null, health: null, type: .type
            }]' <<<"$lsblk_json" 2>/dev/null) || volumes='[]'
        else
            add_note "storage" "warn" "lsblk -J produced no output"
        fi
    else
        add_note "storage" "warn" "lsblk not available; disks/volumes unavailable"
    fi

    if have df; then
        mounts=$(to 8 df -B1 --output=source,fstype,size,avail,target 2>/dev/null | tail -n +2 | \
            awk '{src=$1; fstype=$2; size=$3; avail=$4; $1=$2=$3=$4=""; sub(/^ +/,""); print src"\t"fstype"\t"size"\t"avail"\t"$0}' | \
            jq -R -s '[splits("\n") | select(length>0) | split("\t") | {mount:.[4], source:.[0], filesystem:.[1], options:null, free_bytes:(.[3]|tonumber?)}]')
    else
        add_note "storage" "warn" "df not available; mount table unavailable"
    fi

    if have findmnt; then
        local fstab
        fstab=$(to 6 findmnt -J 2>/dev/null | jq '[.. | objects | select(.target?) | {mount:.target, source:.source, filesystem:.fstype, options:.options, free_bytes:null}]' 2>/dev/null)
        if [ -n "$fstab" ] && [ "$fstab" != "[]" ]; then
            # A plain `*` merge lets whichever source sorts second inside the
            # group clobber the other - findmnt's entry always carries a null
            # free_bytes, so if it landed second it silently overwrote df's
            # real free-space number with null. Merge non-null fields only,
            # in order, so df's numeric fields always win over findmnt's nulls.
            mounts=$(jq -n --argjson a "$mounts" --argjson b "$fstab" '
                ($a + $b) | group_by(.mount) | map(reduce .[] as $i ({}; . + ($i | with_entries(select(.value != null)))))
            ' 2>/dev/null) || true
        fi
    fi

    if have smartctl && is_root; then
        local scan
        scan=$(to 6 smartctl --scan 2>/dev/null | awk '{print $1}')
        if [ -n "$scan" ]; then
            local -a smart_rows=()
            local dev
            while IFS= read -r dev; do
                [ -z "$dev" ] && continue
                local row
                row=$(to 8 smartctl -j -H "$dev" 2>/dev/null | jq --arg dev "$dev" '{
                    device: $dev,
                    passed: (.smart_status.passed // null),
                    temperature_c: (.temperature.current // null)
                }' 2>/dev/null)
                [ -n "$row" ] && smart_rows+=("$row")
            done <<<"$scan"
            [ "${#smart_rows[@]}" -gt 0 ] && smart=$(printf '%s\n' "${smart_rows[@]}" | jq -s '.')
        fi
    elif have smartctl; then
        add_note "storage" "info" "smartctl needs root; SMART health unavailable"
    else
        add_note "storage" "info" "smartctl not installed; SMART health unavailable"
    fi

    if have vgs && [ -n "$(to 4 vgs --noheadings 2>/dev/null)" ]; then
        raid=$(to 4 vgs --noheadings -o vg_name 2>/dev/null | awk '{print $1}' | jq -R -s '[splits("\n") | select(length>0) | {type:"lvm", name:., detail:null}]')
    fi
    if have mdadm; then
        local md; md=$(to 6 mdadm --detail --scan 2>/dev/null)
        if [ -n "$md" ]; then
            local md_json; md_json=$(printf '%s\n' "$md" | jq -R -s '[splits("\n") | select(length>0) | {type:"mdadm", name:null, detail:.}]')
            raid=$(jq -n --argjson a "$raid" --argjson b "$md_json" '$a + $b')
        fi
    fi
    if have zpool; then
        local zp; zp=$(to 6 zpool list -H -o name 2>/dev/null)
        if [ -n "$zp" ]; then
            local zp_json; zp_json=$(printf '%s\n' "$zp" | jq -R -s '[splits("\n") | select(length>0) | {type:"zfs", name:., detail:null}]')
            raid=$(jq -n --argjson a "$raid" --argjson b "$zp_json" '$a + $b')
        fi
    fi

    STORAGE_JSON=$(jq -n --argjson disks "$disks" --argjson volumes "$volumes" --argjson mounts "${mounts:-[]}" \
        --argjson smart "$smart" --argjson raid "$raid" \
        '{disks:$disks, volumes:$volumes, mounts:$mounts, smart:$smart, raid:$raid}')
}

# --- accounts ------------------------------------------------------------------
collect_accounts() {
    if ! want_section accounts; then add_note "accounts" "info" "section skipped: excluded by --sections/--skip or --level ${LEVEL}"; 
        ACCOUNTS_JSON='{"users":[],"groups":[],"admins":[],"logged_in":[],"recent_logins":[]}'
        return
    fi

    local users groups admins logged_in recent_logins

    users=$(awk -F: '$3>=1000 && $3<65534 {print $1"\t"$3"\t"$6"\t"$7}' /etc/passwd 2>/dev/null | \
        jq -R -s '[splits("\n") | select(length>0) | split("\t") | {
            name:.[0], enabled:true, locked:null, admin:false, last_logon:null,
            password_last_set:null, password_required:null, description:null, sid:.[1]
        }]') || users='[]'

    groups=$(awk -F: '{print $1}' /etc/group 2>/dev/null | jq -R -s '[splits("\n") | select(length>0) | {name:., description:null}]') || groups='[]'

    local admin_names
    admin_names=$( (getent group sudo wheel admin 2>/dev/null | awk -F: '{print $4}' | tr ',' '\n' | sort -u) )
    admins=$(printf '%s\n' "$admin_names" | jq -R -s '[splits("\n") | select(length>0)]') || admins='[]'
    if [ -n "$admin_names" ]; then
        users=$(jq --argjson admins "$admins" '[.[] | .admin = ((.name as $n | $admins | index($n)) != null)]' <<<"$users" 2>/dev/null) || true
    fi

    if have who; then
        logged_in=$(to 4 who 2>/dev/null | awk '{print $1"\t"$2"\t"$3" "$4}' | \
            jq -R -s '[splits("\n") | select(length>0) | split("\t") | {user:.[0], session:.[1], state:"active", logon_time:.[2]}]') || logged_in='[]'
    else
        add_note "accounts" "info" "who not available; logged-in users unavailable"
    fi

    if have last; then
        recent_logins=$(to 6 last -x reboot -n 10 2>/dev/null | grep -v '^$' | grep -v '^wtmp' | \
            awk '{print $1"\t"$5" "$6" "$7" "$8}' | jq -R -s '[splits("\n") | select(length>0) | split("\t") | {path:"wtmp", last_used:.[1], loaded:.[0]}]') || recent_logins='[]'
    else
        add_note "accounts" "info" "last not available; recent login history unavailable"
    fi

    ACCOUNTS_JSON=$(jq -n --argjson users "$users" --argjson groups "$groups" --argjson admins "$admins" \
        --argjson logged_in "${logged_in:-[]}" --argjson recent_logins "${recent_logins:-[]}" \
        '{users:$users, groups:$groups, admins:$admins, logged_in:$logged_in, recent_logins:$recent_logins}')
}

# --- services & scheduled tasks -------------------------------------------------
collect_services() {
    if ! want_section services; then add_note "services" "info" "section skipped: excluded by --sections/--skip or --level ${LEVEL}"; 
        SERVICES_JSON='{"services":[],"scheduled_tasks":[],"startup_items":[]}'
        return
    fi

    local services='[]' scheduled='[]' startup='[]'

    if have systemctl; then
        services=$(to 10 systemctl list-units --type=service --all --output=json --no-pager 2>/dev/null | jq '[.[] | {
            name: .unit, display_name: (.description // .unit), state: (.active + "/" + .sub),
            start_mode: null, account: null, path: null
        }]' 2>/dev/null) || { services='[]'; add_note "services" "warn" "systemctl list-units failed"; }

        local timers
        timers=$(to 10 systemctl list-timers --all --output=json --no-pager 2>/dev/null | jq '[.[] | {
            name: .unit, path: null, state: (.left // "unknown"), author: null, last_run: (.last // null)
        }]' 2>/dev/null)
        [ -n "$timers" ] && [ "$timers" != "null" ] && scheduled="$timers"
    else
        add_note "services" "warn" "systemctl not available; services/timers unavailable"
    fi

    if have crontab; then
        local cron_out
        cron_out=$(to 4 crontab -l 2>/dev/null | grep -vE '^\s*#|^\s*$')
        if [ -n "$cron_out" ]; then
            local cron_json
            cron_json=$(printf '%s\n' "$cron_out" | redact | jq -R -s '[splits("\n") | select(length>0) | {name:"crontab", path:"user crontab", state:.,  author:null, last_run:null}]')
            scheduled=$(jq -n --argjson a "$scheduled" --argjson b "$cron_json" '$a + $b')
        fi
    fi
    if [ -d /etc/cron.d ]; then
        local cron_d; cron_d=$(safe_ls /etc/cron.d)
        if [ -n "$cron_d" ]; then
            local cron_d_json; cron_d_json=$(printf '%s\n' "$cron_d" | jq -R -s '[splits("\n") | select(length>0) | {name:., path:"/etc/cron.d", state:"file", author:null, last_run:null}]')
            scheduled=$(jq -n --argjson a "$scheduled" --argjson b "$cron_d_json" '$a + $b')
        fi
    fi

    if [ -d /etc/systemd/system ]; then
        local startup_names; startup_names=$(safe_ls /etc/systemd/system | grep -E '\.service$|\.timer$' || true)
        if [ -n "$startup_names" ]; then
            startup=$(printf '%s\n' "$startup_names" | jq -R -s '[splits("\n") | select(length>0) | {name:., command:null, location:"/etc/systemd/system", user:null}]')
        fi
    fi

    SERVICES_JSON=$(jq -n --argjson services "$services" --argjson scheduled_tasks "$scheduled" --argjson startup_items "$startup" \
        '{services:$services, scheduled_tasks:$scheduled_tasks, startup_items:$startup_items}')
}

# --- software -------------------------------------------------------------------
collect_software() {
    if ! want_section software; then add_note "software" "info" "section skipped: excluded by --sections/--skip or --level ${LEVEL}"; 
        SOFTWARE_JSON='{"package_managers":[],"applications":[],"runtimes":[],"updates_pending":[]}'
        return
    fi

    local -a pm_rows=()
    local apps='[]' pending='[]'

    if have dpkg-query; then
        local cnt; cnt=$(to 10 dpkg-query -W 2>/dev/null | wc -l)
        pm_rows+=("$(jq -n --argjson n "$cnt" '{name:"apt/dpkg", version:null, package_count:$n}')")
        if is_deep; then
            apps=$(to 20 dpkg-query -W -f='${Package}\t${Version}\t${Maintainer}\n' 2>/dev/null | \
                jq -R -s '[splits("\n") | select(length>0) | split("\t") | {name:.[0], version:.[1], publisher:.[2], install_date:null, size_bytes:null, scope:"system", source:"apt"}]')
        else
            add_note "software" "info" "full application inventory skipped at this --level (use --level deep)"
        fi
    fi
    if have rpm; then
        local cnt; cnt=$(to 10 rpm -qa 2>/dev/null | wc -l)
        [ "$cnt" -gt 0 ] && pm_rows+=("$(jq -n --argjson n "$cnt" '{name:"rpm", version:null, package_count:$n}')")
    fi
    if have snap; then
        local cnt; cnt=$(to 6 snap list 2>/dev/null | tail -n +2 | wc -l)
        pm_rows+=("$(jq -n --argjson n "$cnt" '{name:"snap", version:null, package_count:$n}')")
    fi
    if have flatpak; then
        local cnt; cnt=$(to 6 flatpak list 2>/dev/null | wc -l)
        pm_rows+=("$(jq -n --argjson n "$cnt" '{name:"flatpak", version:null, package_count:$n}')")
    fi
    local pm_json='[]'
    [ "${#pm_rows[@]}" -gt 0 ] && pm_json=$(printf '%s\n' "${pm_rows[@]}" | jq -s '.')

    if is_deep && have apt; then
        pending=$(to 20 apt list --upgradable 2>/dev/null | tail -n +2 | \
            sed -E 's#^([^/]+)/[^ ]+ ([^ ]+) .*\[upgradable from: ([^]]+)\]#\1\t\2\t\3#' | \
            jq -R -s '[splits("\n") | select(length>0) | split("\t") | select(length==3) | {name:.[0], current:.[2], available:.[1], source:"apt"}]') || pending='[]'
    fi

    local -a rt_rows=()
    add_runtime() { # name cmd versionflag
        have "$2" || return
        local v; v=$(to 4 "$2" "$3" 2>&1 | extract_version)
        local p; p=$(command -v "$2")
        rt_rows+=("$(jq -n --arg name "$1" --argjson v "$(json_or_null "$v")" --arg p "$p" '{name:$name, version:$v, path:$p}')")
    }
    add_runtime "Python" python3 --version
    add_runtime "Node.js" node --version
    add_runtime "Go" go version
    add_runtime "Rust" rustc --version
    add_runtime "Java" java -version
    add_runtime ".NET SDK" dotnet --version
    add_runtime "Git" git --version
    add_runtime "Docker CLI" docker --version
    add_runtime "PowerShell" pwsh --version
    add_runtime "uv" uv --version
    add_runtime "nvcc" nvcc --version
    local rt_json='[]'
    [ "${#rt_rows[@]}" -gt 0 ] && rt_json=$(printf '%s\n' "${rt_rows[@]}" | jq -s '.')

    # `applications` can be thousands of entries at --level deep - too big for
    # --argjson (which passes the value via argv and can blow ARG_MAX). Feed
    # it as the main stdin input instead; stdin has no such size limit.
    SOFTWARE_JSON=$(jq --argjson package_managers "$pm_json" --argjson runtimes "$rt_json" --argjson updates_pending "$pending" \
        '{package_managers:$package_managers, applications:., runtimes:$runtimes, updates_pending:$updates_pending}' <<<"$apps")
}

# --- containers & orchestration -------------------------------------------------
collect_containers() {
    if ! want_section containers; then add_note "containers" "info" "section skipped: excluded by --sections/--skip or --level ${LEVEL}"; 
        CONTAINERS_JSON='{"docker":{"cli_present":false},"podman":null,"kubernetes":{"client_present":false,"kubeconfig":false},"vms":[],"wsl":[]}'
        return
    fi

    local docker_json podman_json='null' k8s_json vms='[]' wsl='[]'

    local docker_cli="false" docker_running="false" docker_ver="null" d_running=0 d_total=0 d_images=0 gpu_rt="false" docker_note="null"
    if have docker; then
        docker_cli="true"
        if [ -S /var/run/docker.sock ]; then
            local dv; dv=$(to 6 docker version --format '{{.Server.Version}}' 2>/dev/null)
            if [ -n "$dv" ]; then
                docker_running="true"; docker_ver=$(json_or_null "$dv")
                d_total=$(to 6 docker ps -aq 2>/dev/null | wc -l)
                d_running=$(to 6 docker ps -q 2>/dev/null | wc -l)
                d_images=$(to 6 docker images -q 2>/dev/null | wc -l)
                to 6 docker info 2>/dev/null | grep -qi 'Runtimes:.*nvidia' && gpu_rt="true"
            else
                docker_note='"docker CLI present but daemon did not respond"'
            fi
        else
            docker_note='"docker CLI present but /var/run/docker.sock not found - daemon likely not running"'
        fi
    else
        add_note "containers" "info" "docker not installed"
    fi
    docker_json=$(jq -n --argjson cli_present "$docker_cli" --argjson daemon_running "$docker_running" \
        --argjson version "$docker_ver" --argjson containers_running "$d_running" --argjson containers_total "$d_total" \
        --argjson images "$d_images" --argjson gpu_runtime "$gpu_rt" --argjson note "$docker_note" \
        '{cli_present:$cli_present, daemon_running:$daemon_running, version:$version, containers_running:$containers_running, containers_total:$containers_total, images:$images, gpu_runtime:$gpu_runtime, note:$note}')

    if have podman; then
        local pv; pv=$(to 6 podman version --format '{{.Version}}' 2>/dev/null)
        podman_json=$(jq -n --argjson present true --argjson version "$(json_or_null "$pv")" '{cli_present:$present, version:$version}')
    fi

    local kc_present="false"
    [ -f "$HOME/.kube/config" ] && kc_present="true"
    local k8s_client="false" k8s_ver="null"
    if have kubectl; then
        k8s_client="true"
        k8s_ver=$(json_or_null "$(to 4 kubectl version --client 2>/dev/null | extract_version)")
    fi
    k8s_json=$(jq -n --argjson client_present "$k8s_client" --argjson kubeconfig "$kc_present" --argjson client_version "$k8s_ver" \
        '{client_present:$client_present, kubeconfig:$kubeconfig, client_version:$client_version}')

    if have virsh; then
        local vm_list; vm_list=$(to 6 virsh list --all --name 2>/dev/null | grep -v '^$')
        [ -n "$vm_list" ] && vms=$(printf '%s\n' "$vm_list" | jq -R -s '[splits("\n") | select(length>0) | {name:., type:"kvm/libvirt", state:null}]')
    fi
    if have lxc; then
        local lxc_list; lxc_list=$(to 6 lxc list --format csv -c n 2>/dev/null)
        if [ -n "$lxc_list" ]; then
            local lxc_json; lxc_json=$(printf '%s\n' "$lxc_list" | jq -R -s '[splits("\n") | select(length>0) | {name:., type:"lxc", state:null}]')
            vms=$(jq -n --argjson a "$vms" --argjson b "$lxc_json" '$a + $b')
        fi
    fi

    CONTAINERS_JSON=$(jq -n --argjson docker "$docker_json" --argjson podman "$podman_json" --argjson kubernetes "$k8s_json" \
        --argjson vms "$vms" --argjson wsl "$wsl" \
        '{docker:$docker, podman:$podman, kubernetes:$kubernetes, vms:$vms, wsl:$wsl}')
}

# --- web/proxy servers, databases, developer tooling (credential-free detect) ---
collect_web() {
    if ! want_section web; then add_note "web" "info" "section skipped: excluded by --sections/--skip or --level ${LEVEL}";  WEB_JSON='{"servers":[]}'; return; fi
    local servers
    servers=$(jq -n \
        --argjson nginx "$(detect_service_json "nginx" "nginx" 80)" \
        --argjson apache "$(detect_service_json "Apache" "apache2" 80)" \
        --argjson caddy "$(detect_service_json "Caddy" "caddy" 2019)" \
        --argjson traefik "$(detect_service_json "Traefik" "traefik" 8080)" \
        --argjson haproxy "$(detect_service_json "HAProxy" "haproxy" 80)" \
        '[$nginx,$apache,$caddy,$traefik,$haproxy] | map(select(.detected))')
    WEB_JSON=$(jq -n --argjson servers "$servers" '{servers:$servers}')
}

collect_databases() {
    if ! want_section databases; then add_note "databases" "info" "section skipped: excluded by --sections/--skip or --level ${LEVEL}";  DATABASES_JSON='{"detected":[]}'; return; fi
    local detected
    detected=$(jq -n \
        --argjson pg "$(detect_service_json "PostgreSQL" "postgres" 5432)" \
        --argjson mysql "$(detect_service_json "MySQL/MariaDB" "mysqld" 3306)" \
        --argjson mssql "$(detect_service_json "SQL Server" "sqlservr" 1433)" \
        --argjson mongo "$(detect_service_json "MongoDB" "mongod" 27017)" \
        --argjson redis "$(detect_service_json "Redis" "redis" 6379)" \
        --argjson es "$(detect_service_json "Elasticsearch" "elastic" 9200)" \
        --argjson qdrant "$(detect_service_json "Qdrant" "qdrant" 6333)" \
        --argjson milvus "$(detect_service_json "Milvus" "milvus" 19530)" \
        --argjson chroma "$(detect_service_json "ChromaDB" "chroma" 8000)" \
        --argjson clickhouse "$(detect_service_json "ClickHouse" "clickhouse-serv" 8123)" \
        '[$pg,$mysql,$mssql,$mongo,$redis,$es,$qdrant,$milvus,$chroma,$clickhouse] | map(select(.detected))')
    DATABASES_JSON=$(jq -n --argjson detected "$detected" '{detected:$detected}')
}

collect_devtools() {
    if ! want_section devtools; then add_note "devtools" "info" "section skipped: excluded by --sections/--skip or --level ${LEVEL}";  DEVTOOLS_JSON='{"git":null,"compilers":[],"sdks":[]}'; return; fi
    local git_json='null'
    if have git; then
        local gv gu ge
        gv=$(to 4 git --version 2>/dev/null | extract_version)
        gu=$(to 4 git config --global user.name 2>/dev/null)
        ge=$(to 4 git config --global user.email 2>/dev/null)
        git_json=$(jq -n --argjson version "$(json_or_null "$gv")" \
            --argjson user_configured "$([ -n "$gu" ] && echo true || echo false)" \
            --argjson email_configured "$([ -n "$ge" ] && echo true || echo false)" \
            '{version:$version, user_configured:$user_configured, email_configured:$email_configured}')
    else
        add_note "devtools" "info" "git not installed"
    fi

    local -a comp_rows=()
    add_compiler() { have "$2" || return; local v; v=$(to 4 "$2" "$3" 2>&1 | extract_version); comp_rows+=("$(jq -n --arg name "$1" --argjson v "$(json_or_null "$v")" '{name:$name, version:$v}')"); }
    add_compiler "gcc" gcc --version
    add_compiler "clang" clang --version
    add_compiler "make" make --version
    add_compiler "cmake" cmake --version
    local comp_json='[]'
    [ "${#comp_rows[@]}" -gt 0 ] && comp_json=$(printf '%s\n' "${comp_rows[@]}" | jq -s '.')

    local -a sdk_rows=()
    add_sdk() { have "$2" || return; local v; v=$(to 4 "$2" "$3" 2>&1 | extract_version); sdk_rows+=("$(jq -n --arg name "$1" --argjson v "$(json_or_null "$v")" '{name:$name, version:$v}')"); }
    add_sdk "pyenv" pyenv --version
    add_sdk "nvm" node --version
    add_sdk "rustup" rustup --version
    add_sdk "sdkman/gradle" gradle --version
    local sdk_json='[]'
    [ "${#sdk_rows[@]}" -gt 0 ] && sdk_json=$(printf '%s\n' "${sdk_rows[@]}" | jq -s '.')

    DEVTOOLS_JSON=$(jq -n --argjson git "$git_json" --argjson compilers "$comp_json" --argjson sdks "$sdk_json" \
        '{git:$git, compilers:$compilers, sdks:$sdks}')
}

# --- security posture -----------------------------------------------------------
collect_security() {
    if ! want_section security; then add_note "security" "info" "section skipped: excluded by --sections/--skip or --level ${LEVEL}"; 
        SECURITY_JSON='{"antivirus":[],"disk_encryption":[],"firewall":{"enabled":null,"profiles":[]},"uac":{"enabled":null},"tpm":{"present":null,"version":null},"execution_policy":null,"ssh_server":null,"externally_bound":[],"sensitive_paths":[]}'
        return
    fi

    local mac_enabled="null" mac_profiles='[]'
    if have sestatus; then
        local st; st=$(to 4 sestatus 2>/dev/null | awk -F': +' '/SELinux status/{print $2}')
        mac_enabled=$([ "$st" = "enabled" ] && echo true || echo false); mac_profiles='["selinux"]'
    elif have aa-status; then
        if is_root; then
            to 4 aa-status --enabled >/dev/null 2>&1 && mac_enabled="true" || mac_enabled="false"
        else
            add_note "security" "info" "aa-status needs root; AppArmor enablement unknown"
        fi
        mac_profiles='["apparmor"]'
    else
        add_note "security" "info" "no SELinux/AppArmor tool found"
    fi

    local luks='[]'
    if have lsblk; then
        luks=$(to 6 lsblk -J -o NAME,FSTYPE 2>/dev/null | jq '[.blockdevices[] | .. | objects | select(.fstype? == "crypto_LUKS") | {name:.name, type:"luks"}]' 2>/dev/null) || luks='[]'
    fi

    local fw_enabled="${fw_enabled:-null}" fw_profiles="${fw_profiles:-[]}"
    if [ -n "${NETWORK_JSON:-}" ]; then
        fw_enabled=$(jq '.firewall.enabled' <<<"$NETWORK_JSON" 2>/dev/null || echo null)
        fw_profiles=$(jq -c '.firewall.profiles' <<<"$NETWORK_JSON" 2>/dev/null || echo '[]')
    fi

    local tpm_present="false" tpm_version="null"
    if [ -e /dev/tpm0 ] || [ -e /dev/tpmrm0 ]; then tpm_present="true"; fi
    if have tpm2_getcap && is_root; then
        local tv; tv=$(to 4 tpm2_getcap properties-fixed 2>/dev/null | grep -m1 -A1 TPM2_PT_FAMILY_INDICATOR | tail -1)
        [ -n "$tv" ] && tpm_version=$(json_or_null "$tv")
    fi

    local ssh_json='null'
    if have sshd; then
        local sshd_t
        sshd_t=$(to 4 sshd -T 2>/dev/null)
        if [ -n "$sshd_t" ]; then
            local permit_root pw_auth
            permit_root=$(awk '/^permitrootlogin/{print $2}' <<<"$sshd_t")
            pw_auth=$(awk '/^passwordauthentication/{print $2}' <<<"$sshd_t")
            ssh_json=$(jq -n --arg permit_root_login "${permit_root:-unknown}" --arg password_authentication "${pw_auth:-unknown}" \
                '{permit_root_login:$permit_root_login, password_authentication:$password_authentication}')
        else
            add_note "security" "info" "sshd -T needs root; SSH server flags unavailable"
        fi
    fi

    local secure_boot="${secure_boot:-null}"
    if [ -n "${OS_JSON:-}" ]; then secure_boot=$(jq '.secure_boot' <<<"$OS_JSON" 2>/dev/null || echo null); fi

    local externally_bound='[]'
    if [ -n "${NETWORK_JSON:-}" ]; then
        externally_bound=$(jq '[.listening[] | select(.external) | {port:.port, process:.process, address:.local_address}]' <<<"$NETWORK_JSON" 2>/dev/null) || externally_bound='[]'
    fi

    local -a sp_checks=("$HOME/.ssh/id_rsa" "$HOME/.aws/credentials" "$HOME/.kube/config" "$HOME/.docker/config.json" "/etc/shadow" "/etc/sudoers")
    local -a sp_rows=()
    local p
    for p in "${sp_checks[@]}"; do sp_rows+=("$(path_presence_json "$p")"); done
    local sensitive_paths_json; sensitive_paths_json=$(printf '%s\n' "${sp_rows[@]}" | jq -s '.')

    SECURITY_JSON=$(jq -n \
        --argjson uac_enabled "$mac_enabled" --argjson mac_profiles "$mac_profiles" \
        --argjson disk_encryption "$luks" --argjson fw_enabled "$fw_enabled" --argjson fw_profiles "$fw_profiles" \
        --argjson tpm_present "$tpm_present" --argjson tpm_version "$tpm_version" --argjson ssh_server "$ssh_json" \
        --argjson externally_bound "$externally_bound" --argjson sensitive_paths "$sensitive_paths_json" \
        '{antivirus:[], disk_encryption:$disk_encryption, firewall:{enabled:$fw_enabled, profiles:$fw_profiles},
          uac:{enabled:$uac_enabled, profiles:$mac_profiles}, tpm:{present:$tpm_present, version:$tpm_version},
          execution_policy:null, ssh_server:$ssh_server, externally_bound:$externally_bound, sensitive_paths:$sensitive_paths}')
}

# --- boot & kernel ----------------------------------------------------------------
collect_boot() {
    if ! want_section boot; then add_note "boot" "info" "section skipped: excluded by --sections/--skip or --level ${LEVEL}";  BOOT_JSON='{"drivers":[],"cmdline":null}'; return; fi
    local drivers='[]' cmdline="null"
    if have lsmod; then
        drivers=$(to 6 lsmod 2>/dev/null | tail -n +2 | awk '{print $1}' | jq -R -s '[splits("\n") | select(length>0)]')
    else
        add_note "boot" "info" "lsmod not available; loaded kernel modules unavailable"
    fi
    if [ -r /proc/cmdline ]; then
        cmdline=$(redact < /proc/cmdline | jq -R -s 'rtrimstr("\n")')
    fi
    local sysctls='{}'
    if have sysctl; then
        sysctls=$(to 4 sysctl -n kernel.ostype kernel.osrelease vm.swappiness 2>/dev/null | \
            paste -d'\t' <(echo -e "ostype\nosrelease\nswappiness") - | \
            jq -R -s 'reduce (splits("\n") | select(length>0) | split("\t")) as $kv ({}; . + {($kv[0]): $kv[1]})')
    fi
    BOOT_JSON=$(jq -n --argjson drivers "$drivers" --argjson cmdline "$cmdline" --argjson sysctls "$sysctls" \
        '{drivers:$drivers, cmdline:$cmdline, sysctls:$sysctls}')
}

# --- health (counts only) ---------------------------------------------------------
collect_health() {
    if ! want_section health; then add_note "health" "info" "section skipped: excluded by --sections/--skip or --level ${LEVEL}"; 
        HEALTH_JSON='{"error_count_24h":null,"critical_count_24h":null,"failed_services":null,"unexpected_shutdowns":null,"reboot_count_30d":null,"pending_reboot":null}'
        return
    fi
    local err_count="null" crit_count="null" failed="null" unexpected="null" reboots="null" pending_reboot="false"

    if have journalctl; then
        err_count=$(to 8 journalctl -p err --since "-24 hours" --no-pager 2>/dev/null | wc -l)
        crit_count=$(to 8 journalctl -p crit --since "-24 hours" --no-pager 2>/dev/null | wc -l)
        unexpected=$(to 8 journalctl --since "-30 days" -k --no-pager 2>/dev/null | grep -Eic '\bunexpectedly\b|\bsegfault\b|\boom\b' || true)
    else
        add_note "health" "info" "journalctl not available; error/critical log counts unavailable"
    fi
    if have systemctl; then
        failed=$(to 6 systemctl --failed --no-legend 2>/dev/null | wc -l)
    fi
    if have last; then
        reboots=$(to 8 last -x reboot --since "-30 days" 2>/dev/null | grep -c "system boot" || true)
    fi
    [ -f /var/run/reboot-required ] && pending_reboot="true"

    HEALTH_JSON=$(jq -n --argjson error_count_24h "$err_count" --argjson critical_count_24h "$crit_count" \
        --argjson failed_services "$failed" --argjson unexpected_shutdowns "${unexpected:-0}" \
        --argjson reboot_count_30d "$reboots" --argjson pending_reboot "$pending_reboot" \
        '{error_count_24h:$error_count_24h, critical_count_24h:$critical_count_24h, failed_services:$failed_services,
          unexpected_shutdowns:$unexpected_shutdowns, reboot_count_30d:$reboot_count_30d, pending_reboot:$pending_reboot}')
}

# --- environment --------------------------------------------------------------
collect_environment() {
    if ! want_section environment; then add_note "environment" "info" "section skipped: excluded by --sections/--skip or --level ${LEVEL}"; 
        ENVIRONMENT_JSON='{"variable_names":[],"path_entries":[],"shell":null}'
        return
    fi
    local names path_entries shell_val
    names=$(compgen -e 2>/dev/null | sort -u | jq -R -s '[splits("\n") | select(length>0)]')
    path_entries=$(printf '%s\n' "${PATH//:/$'\n'}" | jq -R -s '[splits("\n") | select(length>0)]')
    shell_val=$(json_or_null "${SHELL:-}")
    ENVIRONMENT_JSON=$(jq -n --argjson variable_names "$names" --argjson path_entries "$path_entries" --argjson shell "$shell_val" \
        '{variable_names:$variable_names, path_entries:$path_entries, shell:$shell}')
}

# ============================================================================
# Assembly: tool metadata, the 23-key summary rollup, and the final merge.
# ============================================================================

build_tool_json() {
    local elapsed=$(( $(date +%s) - MP_STARTED_EPOCH ))
    local elevated="false"; is_root && elevated="true"
    local masked="false"; [ -n "$MASK_NET" ] && masked="true"
    local share_ai="false"; [ -n "$SHARE_AI" ] && share_ai="true"
    TOOL_JSON=$(jq -n --arg name "machine-profile.sh" --arg version "$MP_VERSION" --arg platform "linux" \
        --arg level "$LEVEL" --argjson elevated "$elevated" --argjson masked "$masked" --argjson share_ai "$share_ai" \
        --arg generated_at "$MP_GENERATED_AT" --argjson duration_seconds "$elapsed" --arg bash "${BASH_VERSION:-unknown}" \
        '{name:$name, version:$version, platform:$platform, level:$level, elevated:$elevated, masked:$masked, share_ai:$share_ai,
          generated_at:$generated_at, duration_seconds:$duration_seconds, bash:$bash}')
}

# summary is the one place collectors are allowed to pre-format for humans.
resolve_summary() {
    local os_name cpu_model mem_total gpu_name vram disk_total disk_free uptime_s
    os_name=$(jq -r '.name // "unknown"' <<<"$OS_JSON")
    local os_build; os_build=$(jq -r '.build // .kernel // "unknown"' <<<"$OS_JSON")
    local arch; arch=$(jq -r '.arch // "unknown"' <<<"$OS_JSON")
    local model; model=$(jq -r '.system.model // "unknown"' <<<"$HARDWARE_JSON")
    cpu_model=$(jq -r '.cpu.model // "unknown"' <<<"$HARDWARE_JSON")
    local cpu_cores; cpu_cores=$(jq -r '(.cpu.cores_logical // "?") | tostring' <<<"$HARDWARE_JSON")
    mem_total=$(jq -r '.memory.total_bytes // 0' <<<"$HARDWARE_JSON")
    gpu_name=$(jq -r '[.[].name] | join(", ") | if .=="" then "none detected" else . end' <<<"$GPUS_JSON")
    vram=$(jq -r '.total_vram_bytes' <<<"$AI_JSON")  # "null" text -> fmt_bytes reports "unknown", not "0 B"
    disk_total=$(jq -r '[.disks[].size_bytes // 0] | add // 0' <<<"$STORAGE_JSON")
    disk_free=$(jq -r '[.mounts[] | select(.mount=="/") | .free_bytes // 0] | add // 0' <<<"$STORAGE_JSON")
    uptime_s=$(jq -r '.uptime_seconds // 0' <<<"$OS_JSON")
    local apps_count; apps_count=$(jq -r '(.applications | length) as $n | if $n==0 then (.package_managers | map(.package_count) | add // 0) else $n end' <<<"$SOFTWARE_JSON")
    local running_services; running_services=$(jq -r '[.services[] | select(.state | test("^active"))] | length' <<<"$SERVICES_JSON")
    local listening_ports; listening_ports=$(jq -r '.listening | length' <<<"$NETWORK_JSON")
    local shares_hosted; shares_hosted=$(jq -r '.shares_hosted | length' <<<"$NETWORK_JSON")
    local shares_mounted; shares_mounted=$(jq -r '.shares_mounted | length' <<<"$NETWORK_JSON")
    local local_users; local_users=$(jq -r '.users | length' <<<"$ACCOUNTS_JSON")
    local docker_summary; docker_summary=$(jq -r 'if .docker.daemon_running then (.docker.containers_running|tostring)+"/"+(.docker.containers_total|tostring)+" containers" else "not running" end' <<<"$CONTAINERS_JSON")
    local ai_verdict; ai_verdict=$(jq -r '.capability.verdict // "unknown"' <<<"$AI_JSON")
    local elevated_str="false"; is_root && elevated_str="true"

    fmt_bytes() { # bytes -> "12.3 GB" style, or "unknown"
        local b="${1:-0}"
        [ -z "$b" ] || ! [[ "$b" =~ ^[0-9]+$ ]] && { printf 'unknown'; return; }
        awk -v b="$b" 'BEGIN{
            split("B KB MB GB TB PB", units, " "); u=1; v=b;
            while (v>=1024 && u<6) { v=v/1024; u++ }
            if (u==1) printf "%d %s", v, units[u]; else printf "%.1f %s", v, units[u]
        }'
    }

    SUMMARY_JSON=$(jq -n \
        --arg hostname "$(jq -r '.hostname // "unknown"' <<<"$IDENTITY_JSON")" \
        --arg os "$os_name" --arg os_build "$os_build" --arg arch "$arch" --arg model "$model" \
        --arg cpu "$cpu_model" --arg cpu_cores "$cpu_cores" \
        --arg memory "$(fmt_bytes "$mem_total")" --arg gpu "$gpu_name" --arg vram "$(fmt_bytes "$vram")" \
        --arg disk_total "$(fmt_bytes "$disk_total")" --arg disk_free "$(fmt_bytes "$disk_free")" \
        --arg uptime "$(awk -v s="${uptime_s:-0}" 'BEGIN{d=int(s/86400); h=int((s%86400)/3600); printf "%dd %dh", d, h}')" \
        --arg applications "$apps_count" --arg running_services "$running_services" --arg listening_ports "$listening_ports" \
        --arg network_shares_hosted "$shares_hosted" --arg network_shares_mounted "$shares_mounted" \
        --arg local_users "$local_users" --arg docker "$docker_summary" --arg wsl_distros "0" \
        --arg ai_verdict "$ai_verdict" --arg elevated "$elevated_str" \
        '{hostname:$hostname, os:$os, os_build:$os_build, arch:$arch, model:$model, cpu:$cpu, cpu_cores:$cpu_cores,
          memory:$memory, gpu:$gpu, vram:$vram, disk_total:$disk_total, disk_free:$disk_free, uptime:$uptime,
          applications:$applications, running_services:$running_services, listening_ports:$listening_ports,
          network_shares_hosted:$network_shares_hosted, network_shares_mounted:$network_shares_mounted,
          local_users:$local_users, docker:$docker, wsl_distros:$wsl_distros, ai_verdict:$ai_verdict, elevated:$elevated}')
}

# Merge every section into one profile object. Every section is written to a
# temp file and read back with --slurpfile rather than --argjson-from-variable
# - some sections (applications, services, listening ports, notes) can run to
# hundreds of KB on a busy box, and --argjson passes its value via argv, which
# blows the OS argument-length limit (see the deep-mode applications bug this
# was written to fix). --slurpfile reads from disk, so size is never an issue.
assemble_profile() {
    local tmpdir; tmpdir=$(mktemp -d)
    local -a keys=(tool identity os hardware gpus ai storage network accounts software services processes
                    containers web databases devtools security boot health environment summary notes)
    local -A vals=(
        [tool]="$TOOL_JSON" [identity]="$IDENTITY_JSON" [os]="$OS_JSON" [hardware]="$HARDWARE_JSON"
        [gpus]="$GPUS_JSON" [ai]="$AI_JSON" [storage]="$STORAGE_JSON" [network]="$NETWORK_JSON"
        [accounts]="$ACCOUNTS_JSON" [software]="$SOFTWARE_JSON" [services]="$SERVICES_JSON"
        [processes]="$PROCESSES_JSON" [containers]="$CONTAINERS_JSON" [web]="$WEB_JSON"
        [databases]="$DATABASES_JSON" [devtools]="$DEVTOOLS_JSON" [security]="$SECURITY_JSON"
        [boot]="$BOOT_JSON" [health]="$HEALTH_JSON" [environment]="$ENVIRONMENT_JSON"
        [summary]="$SUMMARY_JSON" [notes]="$(notes_json)"
    )
    local k
    for k in "${keys[@]}"; do printf '%s' "${vals[$k]}" > "$tmpdir/$k.json"; done

    PROFILE_JSON=$(jq -n \
        --arg schema_version "$MP_SCHEMA_VERSION" --arg generated_at "$MP_GENERATED_AT" \
        --slurpfile tool "$tmpdir/tool.json" --slurpfile identity "$tmpdir/identity.json" \
        --slurpfile os "$tmpdir/os.json" --slurpfile hardware "$tmpdir/hardware.json" \
        --slurpfile gpus "$tmpdir/gpus.json" --slurpfile ai "$tmpdir/ai.json" \
        --slurpfile storage "$tmpdir/storage.json" --slurpfile network "$tmpdir/network.json" \
        --slurpfile accounts "$tmpdir/accounts.json" --slurpfile software "$tmpdir/software.json" \
        --slurpfile services "$tmpdir/services.json" --slurpfile processes "$tmpdir/processes.json" \
        --slurpfile containers "$tmpdir/containers.json" --slurpfile web "$tmpdir/web.json" \
        --slurpfile databases "$tmpdir/databases.json" --slurpfile devtools "$tmpdir/devtools.json" \
        --slurpfile security "$tmpdir/security.json" --slurpfile boot "$tmpdir/boot.json" \
        --slurpfile health "$tmpdir/health.json" --slurpfile environment "$tmpdir/environment.json" \
        --slurpfile summary "$tmpdir/summary.json" --slurpfile notes "$tmpdir/notes.json" \
        '{schema_version:$schema_version, generated_at:$generated_at,
          tool:$tool[0], identity:$identity[0], os:$os[0], hardware:$hardware[0], gpus:$gpus[0], ai:$ai[0],
          storage:$storage[0], network:$network[0], accounts:$accounts[0], software:$software[0],
          services:$services[0], processes:$processes[0], containers:$containers[0], web:$web[0],
          databases:$databases[0], devtools:$devtools[0], security:$security[0], boot:$boot[0],
          health:$health[0], environment:$environment[0], summary:$summary[0], notes:$notes[0]}')

    rm -rf "$tmpdir"
}

# ============================================================================
# Renderers - read profile.json only, never touch raw command output or
# collector state. Section order matches .claude/rules/report-structure.md.
# ============================================================================

# jq -r wrapper against a specific JSON string (avoids re-piping profile
# through `<<<` at every call site below).
jr() { jq -r "$1" <<<"$2" 2>/dev/null; } # filter json -> text

render_markdown() { # profile_json
    local p="$1"
    local elevated_str; elevated_str=$(jr '.tool.elevated' "$p")

    h1 "Machine Profile: $(jr '.identity.hostname' "$p")"
    kv "Generated" "$(jr '.tool.generated_at' "$p") (took $(jr '.tool.duration_seconds' "$p")s)"
    kv "Tool" "machine-profile.sh v$(jr '.tool.version' "$p") on $(jr '.tool.platform' "$p"), level=$(jr '.tool.level' "$p")"
    kv "Run as" "$(id -un 2>/dev/null || echo unknown) (elevated: $elevated_str)"
    [ "$elevated_str" != "true" ] && mnote "⚠ Not running elevated - some fields (dmidecode serials/memory slots, sshd flags, AppArmor state, SMART health) will be incomplete. Re-run with sudo for full coverage."
    mnote "🔒 Secrets are never read (existence-only for sensitive paths) and everything read is redacted before this report is built. It still contains hostnames, IPs, MACs and a full software inventory - treat it as sensitive; do not publish it. Use --mask-net for a shareable copy."

    # --level summary is a ~1-page digest: Summary + AI headline + Coverage
    # only, matching machine-profile.ps1's ConvertTo-MarkdownReport early
    # return. Full section detail needs --level standard or deep.
    if [ "$LEVEL" = "summary" ]; then
        h2 "AI capability"
        printf '%s\n\n' "$(jr '.ai.capability.verdict' "$p")"
        h2 "Summary"
        jr '.summary | to_entries[] | [.key, (.value|tostring)] | @tsv' "$p" | mdtable "Field" "Value"
        h2 "Coverage (notes)"
        local note_count; note_count=$(jr '.notes | length' "$p")
        if [ "$note_count" = "0" ]; then
            mnote "no degradations - every probe ran cleanly"
        else
            jr '.notes[] | [.level, .section, .message] | @tsv' "$p" | mdtable "Level" "Section" "Message"
        fi
        printf '\n_Generated by machine-profile.sh v%s at %s. Run with --level standard or --level deep for full section detail._\n' \
            "$(jr '.tool.version' "$p")" "$(jr '.tool.generated_at' "$p")"
        return
    fi

    h2 "1. System & OS"
    if ! want_section system; then mnote "⏭ skipped: excluded by --sections/--skip or --level=$LEVEL (see Coverage below)"; fi
    kv "Hostname / FQDN" "$(jr '.identity.hostname' "$p") / $(jr '.identity.fqdn' "$p")"
    kv "OS" "$(jr '.os.name' "$p") ($(jr '.os.version' "$p"))"
    kv "Kernel" "$(jr '.os.kernel' "$p")"
    kv "Architecture" "$(jr '.os.arch' "$p")"
    kv "Boot mode" "$(jr '.os.boot_mode' "$p") | Secure Boot: $(jr '.os.secure_boot' "$p")"
    kv "Virtualization / container" "$(jr '.os.virtualization' "$p") / $(jr '.os.container' "$p")"
    kv "Timezone / locale" "$(jr '.os.timezone' "$p") / $(jr '.os.locale' "$p")"
    kv "Uptime" "$(jr '.summary.uptime' "$p") (last boot $(jr '.os.last_boot' "$p"))"
    kv "Machine ID" "$(jr '.identity.machine_id' "$p")"

    h2 "2. Hardware"
    if ! want_section hardware; then mnote "⏭ skipped: excluded by --sections/--skip or --level=$LEVEL (see Coverage below)"; fi
    kv "System" "$(jr '.hardware.system.manufacturer' "$p") $(jr '.hardware.system.model' "$p") ($(jr '.hardware.system.chassis' "$p")), serial $(jr '.hardware.system.serial' "$p")"
    kv "Board" "$(jr '.hardware.board.manufacturer' "$p") $(jr '.hardware.board.product' "$p")"
    kv "Firmware" "$(jr '.hardware.firmware.vendor' "$p") v$(jr '.hardware.firmware.version' "$p") ($(jr '.hardware.firmware.date' "$p"))"
    kv "CPU" "$(jr '.hardware.cpu.model' "$p") - $(jr '.hardware.cpu.sockets' "$p") socket(s), $(jr '.hardware.cpu.cores_physical' "$p") physical / $(jr '.hardware.cpu.cores_logical' "$p") logical cores"
    kv "CPU clock" "$(jr '.hardware.cpu.base_mhz' "$p")-$(jr '.hardware.cpu.max_mhz' "$p") MHz"
    kv "CPU AI flags" "$(jr '(.hardware.cpu.ai_flags // []) | join(", ") | if .=="" then "none" else . end' "$p")"
    kv "Memory" "$(jr '.summary.memory' "$p") total, $(jr '.summary.memory' "$p") populated across $(jr '.hardware.memory.slots | length' "$p") slot(s)"
    jr '.hardware.memory.slots[] | [.locator, (if .populated then "yes" else "no" end), (if .populated then (.size_bytes/1073741824|floor|tostring)+" GiB" else "-" end), (.speed_mhz|tostring), (.manufacturer // "-")] | @tsv' "$p" | \
        mdtable "Locator" "Populated" "Size" "Speed (MT/s)" "Manufacturer"
    kv "Battery" "$(jr 'if .hardware.battery.present then "present" else "not present (desktop/server)" end' "$p")"

    h2 "3. GPU / Accelerators"
    if ! want_section gpu; then mnote "⏭ skipped: excluded by --sections/--skip or --level=$LEVEL (see Coverage below)"; fi
    local gpu_count; gpu_count=$(jr '.gpus | length' "$p")
    if [ "$gpu_count" = "0" ]; then mnote "no display-class PCI devices found"; else
        jr '.gpus[] | [.name, .vendor, (if .vram_bytes then (.vram_bytes/1073741824|floor|tostring)+" GiB" else "unknown" end), (.driver_version // "-"), (.architecture // "-"), .vram_source, (.detected_by|join("+"))] | @tsv' "$p" | \
            mdtable "Name" "Vendor" "VRAM" "Driver" "Architecture" "VRAM source" "Detected by"
    fi

    h2 "4. Storage & Filesystem"
    if ! want_section storage; then mnote "⏭ skipped: excluded by --sections/--skip or --level=$LEVEL (see Coverage below)"; fi
    jr '.storage.disks[] | [.name, (.model // "-"), .bus, .media_type, (.size_bytes/1073741824/1024*1024|floor|tostring)+" GiB", (if .boot then "yes" else "no" end)] | @tsv' "$p" | \
        mdtable "Device" "Model" "Bus" "Media" "Size" "Boot"
    kv "Filesystems (/, and others)" "$(jr '.storage.mounts | length' "$p") mounted"
    jr '[.storage.mounts[] | select(.filesystem != null and (.filesystem | test("^(proc|sys|cgroup|tmpfs|devpts|overlay|squashfs|efivarfs|debugfs|tracefs|mqueue|hugetlbfs|bpf|pstore|autofs|binfmt_misc|configfs|fusectl|securityfs|nsfs)$") | not))] | .[0:20][] | [.mount, .source, .filesystem, (if .free_bytes then (.free_bytes/1073741824|floor|tostring)+" GiB free" else "-" end)] | @tsv' "$p" | \
        mdtable "Mount" "Source" "Filesystem" "Free"
    local smart_count; smart_count=$(jr '.storage.smart | length' "$p")
    if [ "$smart_count" != "0" ]; then
        jr '.storage.smart[] | [.device, (if .passed==true then "PASSED" elif .passed==false then "FAILED" else "unknown" end)] | @tsv' "$p" | mdtable "Device" "SMART"
    else
        mnote "SMART health: not available (needs smartctl + root)"
    fi
    local raid_count; raid_count=$(jr '.storage.raid | length' "$p")
    [ "$raid_count" = "0" ] && mnote "No RAID/LVM/ZFS pools detected"

    h2 "5. Network"
    if ! want_section network; then mnote "⏭ skipped: excluded by --sections/--skip or --level=$LEVEL (see Coverage below)"; fi
    jr '.network.interfaces[] | [.name, .status, (.mac // "-"), ([.addresses[].address] | join(", "))] | @tsv' "$p" | mdtable "Interface" "Status" "MAC" "Addresses"
    kv "Default route" "$(jr '(.network.routes[] | select(.destination=="default")) | (.gateway // "-") + " via " + (.interface // "-")' "$p")"
    kv "DNS servers" "$(jr '[.network.dns[].address] | join(", ")' "$p")"
    kv "Firewall" "enabled=$(jr '.network.firewall.enabled' "$p") ($(jr '.network.firewall.profiles | join(", ")' "$p"))"
    kv "Listening ports" "$(jr '.network.listening | length' "$p") ($(jr '[.network.listening[] | select(.external)] | length' "$p") externally bound)"
    kv "NFS/SMB shares hosted" "$(jr '.network.shares_hosted | length' "$p")"
    kv "NFS/SMB shares mounted" "$(jr '.network.shares_mounted | length' "$p")"
    jr '.network.shares_mounted[] | [.local, .remote, .dialect] | @tsv' "$p" | mdtable "Local" "Remote" "Dialect"

    h2 "6. Users & Groups"
    if ! want_section accounts; then mnote "⏭ skipped: excluded by --sections/--skip or --level=$LEVEL (see Coverage below)"; fi
    kv "Local (non-system) users" "$(jr '.accounts.users | length' "$p")"
    kv "Admin/sudo group members" "$(jr '.accounts.admins | join(", ")' "$p")"
    jr '.accounts.logged_in[] | [.user, .session, .logon_time] | @tsv' "$p" | mdtable "User" "Session" "Since"

    h2 "7. Services & Scheduled Tasks"
    if ! want_section services; then mnote "⏭ skipped: excluded by --sections/--skip or --level=$LEVEL (see Coverage below)"; fi
    kv "systemd units" "$(jr '.services.services | length' "$p") total, $(jr '[.services.services[] | select(.state|test("^active"))] | length' "$p") active"
    kv "Scheduled tasks (timers/cron)" "$(jr '.services.scheduled_tasks | length' "$p")"
    jr '[.services.services[] | select(.state | test("^failed"))] | .[] | [.name, .state] | @tsv' "$p" | mdtable "Failed unit" "State"

    h2 "8. Processes"
    if ! want_section processes; then mnote "⏭ skipped: excluded by --sections/--skip or --level=$LEVEL (see Coverage below)"; fi
    kv "Total processes" "$(jr '.processes.total' "$p")"
    jr '.processes.top_by_memory[0:10][] | [.pid|tostring, .name, (.memory_bytes/1048576|floor|tostring)+" MiB", .user] | @tsv' "$p" | mdtable "PID" "Name" "Memory" "User"

    h2 "9. Packages & Software"
    if ! want_section software; then mnote "⏭ skipped: excluded by --sections/--skip or --level=$LEVEL (see Coverage below)"; fi
    jr '.software.package_managers[] | [.name, (.package_count|tostring)] | @tsv' "$p" | mdtable "Package manager" "Count"
    jr '.software.runtimes[] | [.name, (.version // "-"), .path] | @tsv' "$p" | mdtable "Runtime" "Version" "Path"
    kv "Pending updates" "$(jr '.software.updates_pending | length' "$p") (only checked at --level deep)"

    h2 "10. Containers & Orchestration"
    if ! want_section containers; then mnote "⏭ skipped: excluded by --sections/--skip or --level=$LEVEL (see Coverage below)"; fi
    kv "Docker" "$(jr 'if .containers.docker.daemon_running then "running v"+.containers.docker.version+" - "+(.containers.docker.containers_running|tostring)+"/"+(.containers.docker.containers_total|tostring)+" containers, "+(.containers.docker.images|tostring)+" images, gpu_runtime="+(.containers.docker.gpu_runtime|tostring) else (.containers.docker.note // "not running") end' "$p")"
    kv "Podman" "$(jr 'if .containers.podman then "present v"+(.containers.podman.version // "unknown") else "not installed" end' "$p")"
    kv "Kubernetes client" "$(jr 'if .containers.kubernetes.client_present then "present" else "not installed" end' "$p") (kubeconfig: $(jr '.containers.kubernetes.kubeconfig' "$p"))"
    kv "VMs/LXC" "$(jr '.containers.vms | length' "$p")"

    h2 "11. Web / Proxy Servers"
    if ! want_section web; then mnote "⏭ skipped: excluded by --sections/--skip or --level=$LEVEL (see Coverage below)"; fi
    jr '.web.servers[] | [.name, (.evidence|join(", "))] | @tsv' "$p" | mdtable "Server" "Evidence"

    h2 "12. Databases & Data Services"
    if ! want_section databases; then mnote "⏭ skipped: excluded by --sections/--skip or --level=$LEVEL (see Coverage below)"; fi
    jr '.databases.detected[] | [.name, (.evidence|join(", "))] | @tsv' "$p" | mdtable "Service" "Evidence"

    h2 "13. AI / ML Runtimes"
    if ! want_section ai; then mnote "⏭ skipped: excluded by --sections/--skip or --level=$LEVEL (see Coverage below)"; fi
    kv "AI capability verdict" "$(jr '.ai.capability.verdict' "$p")"
    kv "Total / usable VRAM" "$(jr '.summary.vram' "$p") total"
    kv "CUDA" "driver=$(jr '.ai.frameworks.cuda.driver_version' "$p"), toolkit=$(jr '.ai.frameworks.cuda.toolkit_version' "$p")"
    kv "ML frameworks (python)" "torch=$(jr '.ai.frameworks.torch.toolkit_version' "$p"), onnxruntime=$(jr '.ai.frameworks.onnxruntime.toolkit_version' "$p"), tensorflow=$(jr '.ai.frameworks.tensorflow.toolkit_version' "$p")"
    jr '[.ai.runtimes[] | select(.detected)] | .[] | [.name, (.evidence|join(", "))] | @tsv' "$p" | mdtable "AI runtime" "Evidence"
    h3 "Model caches"
    jr '.ai.model_caches[] | select(.exists) | [.name, .path, (if .size_bytes then (.size_bytes/1073741824*100|floor)/100|tostring+" GiB" else "unknown size" end)] | @tsv' "$p" | mdtable "Model cache" "Path" "Size"
    if [ "$(jr '.ai.capability.max_params_by_quant | length' "$p")" != "0" ]; then
        h3 "Model fit at default context ($(jr '.ai.capability.evaluated_at.context' "$p") tokens)"
        jr '.ai.capability.max_params_by_quant | to_entries[] | [.key, (.value|tostring)+"B params"] | @tsv' "$p" | mdtable "Quantization" "Max model size that fits"
        mnote "Derived from bandwidth/VRAM only - nothing was benchmarked. $(jr '.ai.capability.assumptions | join(" ")' "$p")"
    fi

    h2 "14. Developer Tooling"
    if ! want_section devtools; then mnote "⏭ skipped: excluded by --sections/--skip or --level=$LEVEL (see Coverage below)"; fi
    kv "Git" "$(jr 'if .devtools.git then (.devtools.git.version // "unknown")+" (user configured: "+(.devtools.git.user_configured|tostring)+")" else "not installed" end' "$p")"
    jr '.devtools.compilers[] | [.name, (.version // "-")] | @tsv' "$p" | mdtable "Compiler" "Version"

    h2 "15. Security Posture"
    if ! want_section security; then mnote "⏭ skipped: excluded by --sections/--skip or --level=$LEVEL (see Coverage below)"; fi
    kv "MAC (SELinux/AppArmor)" "enabled=$(jr '.security.uac.enabled' "$p") ($(jr '.security.uac.profiles | join(", ")' "$p"))"
    kv "Firewall" "enabled=$(jr '.security.firewall.enabled' "$p")"
    kv "Disk encryption (LUKS)" "$(jr '.security.disk_encryption | length' "$p") volume(s)"
    kv "TPM" "present=$(jr '.security.tpm.present' "$p")"
    kv "SSH server" "$(jr 'if .security.ssh_server then "PermitRootLogin="+.security.ssh_server.permit_root_login+", PasswordAuthentication="+.security.ssh_server.password_authentication else "unavailable (needs root)" end' "$p")"
    kv "Externally-bound listeners" "$(jr '.security.externally_bound | length' "$p")"
    jr '.security.sensitive_paths[] | [.path, .state] | @tsv' "$p" | mdtable "Sensitive path" "State"

    h2 "16. Boot & Kernel"
    if ! want_section boot; then mnote "⏭ skipped: excluded by --sections/--skip or --level=$LEVEL (see Coverage below)"; fi
    kv "Loaded kernel modules" "$(jr '.boot.drivers | length' "$p")"
    kv "Kernel cmdline" "$(jr '.boot.cmdline' "$p")"

    h2 "17. Health (counts only)"
    if ! want_section health; then mnote "⏭ skipped: excluded by --sections/--skip or --level=$LEVEL (see Coverage below)"; fi
    kv "Errors / critical (24h)" "$(jr '.health.error_count_24h' "$p") / $(jr '.health.critical_count_24h' "$p")"
    kv "Failed systemd units" "$(jr '.health.failed_services' "$p")"
    kv "Kernel oom/segfault/unexpected events (30d)" "$(jr '.health.unexpected_shutdowns' "$p")"
    kv "Reboots (30d)" "$(jr '.health.reboot_count_30d' "$p")"
    kv "Pending reboot" "$(jr '.health.pending_reboot' "$p")"

    h2 "18. Environment"
    if ! want_section environment; then mnote "⏭ skipped: excluded by --sections/--skip or --level=$LEVEL (see Coverage below)"; fi
    kv "Shell" "$(jr '.environment.shell' "$p")"
    kv "PATH entries" "$(jr '.environment.path_entries | length' "$p")"
    kv "Environment variable names" "$(jr '.environment.variable_names | join(", ")' "$p")"

    h2 "Coverage (notes)"
    local note_count; note_count=$(jr '.notes | length' "$p")
    if [ "$note_count" = "0" ]; then
        mnote "no degradations - every probe ran cleanly"
    else
        jr '.notes[] | [.level, .section, .message] | @tsv' "$p" | mdtable "Level" "Section" "Message"
    fi

    h2 "Summary"
    jr '.summary | to_entries[] | [.key, (.value|tostring)] | @tsv' "$p" | mdtable "Field" "Value"

    printf '\n_Generated by machine-profile.sh v%s at %s._\n' "$(jr '.tool.version' "$p")" "$(jr '.tool.generated_at' "$p")"
}

# TXT = the same Markdown, stripped to plain text. No separate collector pass.
render_txt() { # markdown_text
    sed -E \
        -e 's/^#{1,6} *//' \
        -e 's/\*\*([^*]*)\*\*/\1/g' \
        -e 's/`([^`]*)`/\1/g' \
        -e 's/^> *//' \
        -e 's/^\| *//; s/ *\|$//; s/ *\| */  /g' \
        <<<"$1"
}

# Short "paste into a chat" digest, always written alongside the main report.
render_short() { # profile_json
    local p="$1"
    printf '# %s - machine profile (short)\n\n' "$(jr '.identity.hostname' "$p")"
    printf 'Generated %s by machine-profile.sh v%s (level=%s, elevated=%s)\n\n' \
        "$(jr '.tool.generated_at' "$p")" "$(jr '.tool.version' "$p")" "$(jr '.tool.level' "$p")" "$(jr '.tool.elevated' "$p")"
    printf '## Machine\n\n'
    jr '.summary | to_entries[] | "- **\(.key):** \(.value)"' "$p"
    printf '\n## AI capability\n\n%s\n\n' "$(jr '.ai.capability.verdict' "$p")"
    printf '## Notes\n\n'
    local nc; nc=$(jr '.notes | length' "$p")
    if [ "$nc" = "0" ]; then printf '_none_\n'; else jr '.notes[] | "- [\(.level)/\(.section)] \(.message)"' "$p"; fi
}

# HTML: literal-substitute the redacted+escaped profile JSON into the shared
# template. No fetch/module/webfont support from file:// - see the template's
# own header comment - so this is a pure string op, never a parse+re-render.
# Entirely file/stdin based (never argv) - the profile can be well over 1MB
# at --level deep, and passing that through a shell variable into a command
# argument (awk -v, jq --argjson, etc.) risks the same ARG_MAX failure fixed
# earlier for the applications list.
render_html() { # profile_json out_file
    local p="$1" out_file="$2" template="${MP_LIB_DIR}/report-template.html"
    if [ ! -f "$template" ]; then
        add_note "render" "warn" "lib/report-template.html missing; HTML output unavailable"
        { printf '<!doctype html><html><body><pre>'; jq -r '@html' <<<"$p" 2>/dev/null || printf '%s' "$p"; printf '</pre></body></html>'; } > "$out_file"
        return
    fi
    if ! have python3; then
        add_note "render" "warn" "python3 not available; HTML output unavailable (needs it for the JSON-escaping substitution)"
        return 1
    fi
    python3 -c '
import sys
profile = sys.stdin.read()
template_path, out_path = sys.argv[1], sys.argv[2]
escaped = (profile.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                   .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))
with open(template_path, "r", encoding="utf-8") as f:
    tmpl = f.read()
with open(out_path, "w", encoding="utf-8") as f:
    f.write(tmpl.replace("__PROFILE_JSON__", escaped))
' "$template" "$out_file" <<<"$p"
}

# --- CSV ------------------------------------------------------------------------
# Cells carry attacker-influenceable strings (package names, hostnames, ...),
# so formula-injection neutralization is a security control, not a nicety:
# prefix a leading = + - @ / tab / CR with a quote so spreadsheet software
# treats the cell as text, never a formula.
MP_CSV_NEUTRALIZE_JQ=$(cat <<'JQEOF'
def neutralize:
  if type == "string" and test("^[=+\\-@\t\r]") then "'" + . else . end;
JQEOF
)
readonly MP_CSV_NEUTRALIZE_JQ

emit_csv() { # header_line jq_row_filter json -> csv text on stdout
    local header="$1" filter="$2" json="$3"
    printf '%s\n' "$header"
    jq -r "${MP_CSV_NEUTRALIZE_JQ}
        ${filter} | map(if . == null then \"\" else . end) | map(neutralize) | @csv" <<<"$json" 2>/dev/null
}

render_csv() { # profile_json out_dir
    local p="$1" dir="$2"
    mkdir -p "$dir"
    emit_csv "field,value" '.summary | to_entries[] | [.key, .value]' "$p" > "$dir/00_summary.csv"
    emit_csv "index,vendor,name,vram_bytes,driver_version,architecture,bus_id" \
        '.gpus[] | [.index, .vendor, .name, .vram_bytes, .driver_version, .architecture, .bus_id]' "$p" > "$dir/10_gpus.csv"
    emit_csv "device,model,bus,media_type,size_bytes,boot" \
        '.storage.disks[] | [.name, .model, .bus, .media_type, .size_bytes, .boot]' "$p" > "$dir/20_disks.csv"
    emit_csv "mount,source,filesystem,free_bytes" \
        '.storage.mounts[] | [.mount, .source, .filesystem, .free_bytes]' "$p" > "$dir/21_mounts.csv"
    emit_csv "name,status,mac,addresses" \
        '.network.interfaces[] | [.name, .status, .mac, ([.addresses[].address] | join("; "))]' "$p" > "$dir/30_network_interfaces.csv"
    emit_csv "protocol,local_address,port,process,external" \
        '.network.listening[] | [.protocol, .local_address, .port, .process, .external]' "$p" > "$dir/31_listening.csv"
    emit_csv "name,admin,description" \
        '.accounts.users[] | [.name, .admin, .description]' "$p" > "$dir/40_users.csv"
    emit_csv "name,state" \
        '.services.services[] | [.name, .state]' "$p" > "$dir/50_services.csv"
    emit_csv "pid,name,memory_bytes,user" \
        '.processes.top_by_memory[] | [.pid, .name, .memory_bytes, .user]' "$p" > "$dir/60_processes.csv"
    emit_csv "name,version,publisher,source" \
        '.software.applications[] | [.name, .version, .publisher, .source]' "$p" > "$dir/70_applications.csv"
    emit_csv "level,section,message" \
        '.notes[] | [.level, .section, .message]' "$p" > "$dir/80_notes.csv"

    # Lossless flattened dump of the branches most likely to matter for a
    # quick grep/import - depth- and array-capped so one giant array can't
    # make this file unusably huge (mirrors the reference implementation's
    # depth-8/array-500 caps).
    jq -r "${MP_CSV_NEUTRALIZE_JQ}
        (walk(if type==\"array\" and length>500 then .[0:500] else . end)
         | {identity, os, hardware, ai, security, health, environment, containers}) as \$root
        | [\"path\",\"value\"], (\$root | [paths(scalars) as \$path | select((\$path|length)<=8) | [(\$path|join(\".\")), getpath(\$path)]][] )
        | map(if . == null then \"\" else . end) | map(neutralize) | @csv" <<<"$p" > "$dir/99_facts.csv" 2>/dev/null

    printf '%s\n' "$dir"
}

# --- XLSX -------------------------------------------------------------------
# Hand-built OOXML (a zip of XML parts), via python3's stdlib zipfile/csv/xml
# modules - reuses the CSVs render_csv already wrote, one worksheet per file.
# Every cell is written as an inline string (never a typed number), which is
# what keeps "1.10" from being silently reformatted to "1.1" by a spreadsheet
# app - the exact failure mode PORTING.md calls out for this format.
render_xlsx() { # csv_dir out_file
    local csv_dir="$1" out_file="$2"
    if ! have python3; then
        add_note "render" "warn" "python3 not available; XLSX output unavailable"
        return 1
    fi
    python3 -c '
import csv, glob, os, re, sys, zipfile
from xml.sax.saxutils import escape

csv_dir, out_file = sys.argv[1], sys.argv[2]

def col_letter(n):
    s = ""
    while n > 0:
        n, r = divmod(n - 1, 26)
        s = chr(65 + r) + s
    return s

def sheet_xml(rows):
    out = ["<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>",
           "<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">",
           "<sheetData>"]
    for r, row in enumerate(rows, start=1):
        cells = []
        for c, val in enumerate(row, start=1):
            ref = f"{col_letter(c)}{r}"
            cells.append(f"<c r=\"{ref}\" t=\"inlineStr\"><is><t xml:space=\"preserve\">{escape(str(val))}</t></is></c>")
        out.append(f"<row r=\"{r}\">" + "".join(cells) + "</row>")
    out.append("</sheetData></worksheet>")
    return "".join(out)

files = sorted(glob.glob(os.path.join(csv_dir, "*.csv")))
sheets = []
for path in files:
    name = re.sub(r"^[0-9]+_", "", os.path.splitext(os.path.basename(path))[0])[:31]
    name = re.sub(r"[\\/?*\[\]:]", "_", name) or "sheet"
    with open(path, newline="", encoding="utf-8") as f:
        rows = list(csv.reader(f))
    if not rows:
        continue
    sheets.append((name, rows))

if not sheets:
    sys.exit(1)

content_types = ["<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>",
    "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">",
    "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>",
    "<Default Extension=\"xml\" ContentType=\"application/xml\"/>",
    "<Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>"]
for i in range(len(sheets)):
    content_types.append(f"<Override PartName=\"/xl/worksheets/sheet{i+1}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>")
content_types.append("</Types>")

root_rels = ("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
    "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">"
    "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"xl/workbook.xml\"/>"
    "</Relationships>")

workbook = ["<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>",
    "<workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\">",
    "<sheets>"]
for i, (name, _) in enumerate(sheets):
    workbook.append(f"<sheet name=\"{escape(name)}\" sheetId=\"{i+1}\" r:id=\"rId{i+1}\"/>")
workbook.append("</sheets></workbook>")

workbook_rels = ["<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>",
    "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">"]
for i in range(len(sheets)):
    workbook_rels.append(f"<Relationship Id=\"rId{i+1}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet{i+1}.xml\"/>")
workbook_rels.append("</Relationships>")

with zipfile.ZipFile(out_file, "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("[Content_Types].xml", "".join(content_types))
    z.writestr("_rels/.rels", root_rels)
    z.writestr("xl/workbook.xml", "".join(workbook))
    z.writestr("xl/_rels/workbook.xml.rels", "".join(workbook_rels))
    for i, (_, rows) in enumerate(sheets):
        z.writestr(f"xl/worksheets/sheet{i+1}.xml", sheet_xml(rows))
' "$csv_dir" "$out_file"
}

# --- net masking (--mask-net) ------------------------------------------------
# Additive on top of Layer 2 - masks IPs/MACs/hostname in the rendered TEXT
# formats (md/txt/short/json) right before writing/printing. Never a
# replacement for the secret redaction, which has already run by this point.
mask_net() { # text hostname
    local text="$1" hostname="$2"
    sed -E \
        -e "s/\\b${hostname}\\b/***HOST***/gi" \
        -e 's/\b([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/**-**-**-**-**-**/g' \
        -e 's/\b(([0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4})\b/***IPv6***/g' \
        -e 's/\b([0-9]{1,3}\.){3}[0-9]{1,3}\b/***.***.***.***/g' \
        <<<"$text"
}

# --- compare (--compare <old-profile.json>) ----------------------------------
render_compare() { # old_path new_profile_json
    local old_path="$1" new_json="$2"
    if [ ! -r "$old_path" ]; then
        log "Warning: --compare path not readable: $old_path"; printf '{"since":null,"entries":[]}'; return
    fi
    local old_json; old_json=$(jq -c '.' "$old_path" 2>/dev/null)
    if [ -z "$old_json" ]; then
        log "Warning: --compare path is not valid JSON: $old_path"; printf '{"since":null,"entries":[]}'; return
    fi
    jq -n --slurpfile old <(printf '%s' "$old_json") --slurpfile new <(printf '%s' "$new_json") '
        ($old[0]) as $o | ($new[0]) as $n |
        {
            since: ($o.generated_at // null),
            entries: (
                ( [$n.software.applications[].name] - [$o.software.applications[].name] | map({kind:"application_added", label:., detail:null}) ) +
                ( [$o.software.applications[].name] - [$n.software.applications[].name] | map({kind:"application_removed", label:., detail:null}) ) +
                ( [$n.accounts.users[].name] - [$o.accounts.users[].name] | map({kind:"user_added", label:., detail:null}) ) +
                ( [$o.accounts.users[].name] - [$n.accounts.users[].name] | map({kind:"user_removed", label:., detail:null}) ) +
                ( if ($o.os.build // $o.os.kernel) != ($n.os.build // $n.os.kernel) then
                    [{kind:"os_build_changed", label:(($o.os.build // $o.os.kernel // "unknown")+" -> "+($n.os.build // $n.os.kernel // "unknown")), detail:null}]
                  else [] end ) +
                ( [range(0; ($n.gpus|length))] | map(
                    ($n.gpus[.].driver_version // null) as $nv | ($o.gpus[.].bus_id as $b | ($o.gpus | map(select(.bus_id==$b)) | .[0].driver_version // null)) as $ov
                    | select($nv != null and $ov != null and $nv != $ov)
                    | {kind:"gpu_driver_changed", label:$n.gpus[.].name, detail:($ov+" -> "+$nv)}
                  ) ) +
                ( [$n.storage.mounts[] | select(.mount=="/")][0] as $nm | [$o.storage.mounts[] | select(.mount=="/")][0] as $om |
                    if $nm and $om and $nm.free_bytes and $om.free_bytes and (($om.free_bytes - $nm.free_bytes) | fabs) > 5368709120 then
                        [{kind:"disk_free_changed", label:"/", detail:(($om.free_bytes/1073741824|floor|tostring)+" GiB -> "+($nm.free_bytes/1073741824|floor|tostring)+" GiB")}]
                    else [] end )
            )
        }
    ' 2>/dev/null || printf '{"since":null,"entries":[]}'
}

# --- clipboard ----------------------------------------------------------------
clip_copy() { # text -> 0 on success
    local text="$1"
    if have pbcopy; then printf '%s' "$text" | pbcopy; return $?; fi
    if have wl-copy; then printf '%s' "$text" | wl-copy; return $?; fi
    if have xclip; then printf '%s' "$text" | xclip -selection clipboard; return $?; fi
    if have xsel; then printf '%s' "$text" | xsel --clipboard --input; return $?; fi
    return 1
}

# ---------------------------------------------------------------------------
# Wizard - TTY only, reads from /dev/tty (not stdin) so `curl | bash` and
# piped runs never block. Any scriptable flag skips this entirely.
# ---------------------------------------------------------------------------
invoke_wizard() {
    if ! is_root; then
        log "Not running elevated - some fields (memory slots, SMART, AppArmor state, sshd flags) will be incomplete."
        printf 'Continue anyway? [Y/n] ' >&2
        local ans; read -r ans < /dev/tty
        [[ "$ans" =~ ^[Nn] ]] && exit 0
    fi

    printf '\nDetail level:\n  1) Summary\n  2) Standard (default)\n  3) Deep\nChoice [2]: ' >&2
    local lv; read -r lv < /dev/tty
    case "$lv" in 1) LEVEL="summary" ;; 3) LEVEL="deep" ;; *) LEVEL="standard" ;; esac

    printf '\nDestination:\n  1) current directory (default)\n  2) home directory\n  3) custom path\n  4) screen only\nChoice [1]: ' >&2
    local d; read -r d < /dev/tty
    case "$d" in
        2) DEST="home" ;;
        3) printf 'Path: ' >&2; read -r DEST_PATH < /dev/tty; DEST="dir" ;;
        4) DEST="screen" ;;
        *) DEST="dir"; DEST_PATH="." ;;
    esac

    if [ "$DEST" != "screen" ]; then
        printf '\nFormat:\n  1) All (md, json, html, csv, xlsx - default)\n  2) HTML only\n  3) Markdown only\n  4) JSON only\nChoice [1]: ' >&2
        local f; read -r f < /dev/tty
        case "$f" in 2) FORMATS="html" ;; 3) FORMATS="md" ;; 4) FORMATS="json" ;; *) FORMATS="all" ;; esac
    else
        FORMATS="md"
    fi

    printf '\nShare this report?\n  1) No - keep for yourself (default)\n  2) Mask IPs/MACs/hostname entirely (sharing outside your organisation)\n  3) Share with AI Agent - keep hostnames, LAN IPs and hardware/software\n     context; redact public IPs, MAC addresses, and anything that could\n     identify or reach this machine externally\nChoice [1]: ' >&2
    local m; read -r m < /dev/tty
    case "$m" in 2) MASK_NET=1 ;; 3) SHARE_AI=1 ;; esac

    local share_label="none"; [ -n "$MASK_NET" ] && share_label="masked"; [ -n "$SHARE_AI" ] && share_label="share-ai"
    printf '\nLevel=%s, destination=%s%s, format=%s, sharing=%s\nProceed? [Y/n] ' "$LEVEL" "$DEST" "${DEST_PATH:+ ($DEST_PATH)}" "$FORMATS" "$share_label" >&2
    local go; read -r go < /dev/tty
    [[ "$go" =~ ^[Nn] ]] && exit 0
}

# ============================================================================
# Main
# ============================================================================
main() {
    local interactive="false"
    if [ -t 0 ] && [ -t 1 ] && [ -e /dev/tty ]; then interactive="true"; fi

    if [ -z "$EXPLICIT" ] && [ -z "$NO_WIZARD" ] && [ "$interactive" = "true" ]; then
        invoke_wizard
    else
        [ -z "$DEST" ] && DEST="screen"
        [ -z "$FORMATS" ] && FORMATS=$([ "$DEST" = "screen" ] && echo "md" || echo "all")
    fi

    if [ "$FORMATS" = "all" ]; then FORMATS="md,txt,json,html,csv,xlsx"; fi

    log "machine-profile.sh v${MP_VERSION} - collecting (level=${LEVEL})..."

    collect_processes;   log "  processes"
    collect_network;     log "  network"
    collect_identity_os; log "  system/os"
    collect_hardware;    log "  hardware"
    collect_gpus;        log "  gpu"
    collect_ai;          log "  ai"
    collect_storage;     log "  storage"
    collect_accounts;    log "  accounts"
    collect_services;    log "  services"
    collect_software;    log "  software"
    collect_containers;  log "  containers"
    collect_web;         log "  web"
    collect_databases;   log "  databases"
    collect_devtools;    log "  devtools"
    collect_security;    log "  security"
    collect_boot;        log "  boot"
    collect_health;      log "  health"
    collect_environment; log "  environment"

    build_tool_json
    resolve_summary
    assemble_profile

    # One central, un-bypassable redaction pass over the whole assembled
    # profile - every renderer below reads only this already-redacted JSON.
    PROFILE_JSON=$(protect_structure <<<"$PROFILE_JSON")

    # Share with AI Agent: field-aware, applied to the JSON itself so every
    # rendered format (md/txt/json/html/csv/xlsx) picks it up the same way.
    if [ -n "$SHARE_AI" ]; then
        PROFILE_JSON=$(ai_share_redact_profile <<<"$PROFILE_JSON")
    fi

    if [ -n "$COMPARE_PATH" ]; then
        local changes; changes=$(render_compare "$COMPARE_PATH" "$PROFILE_JSON")
        PROFILE_JSON=$(jq --argjson changes "$changes" '. + {changes:$changes}' <<<"$PROFILE_JSON")
    fi

    local hostname; hostname=$(jq -r '.identity.hostname' <<<"$PROFILE_JSON")
    local basename_stem
    if [ -n "$MASK_NET" ]; then basename_stem="masked_context_${MP_STAMP}"
    elif [ -n "$SHARE_AI" ]; then basename_stem="${hostname}_ai_share_${MP_STAMP}"
    else basename_stem="${hostname}_context_${MP_STAMP}"
    fi

    local md_text json_text short_text
    md_text=$(render_markdown "$PROFILE_JSON")
    json_text="$PROFILE_JSON"
    short_text=$(render_short "$PROFILE_JSON")
    if [ -n "$MASK_NET" ]; then
        md_text=$(mask_net "$md_text" "$hostname")
        json_text=$(mask_net "$json_text" "$hostname")
        short_text=$(mask_net "$short_text" "$hostname")
    fi

    if [ "$DEST" = "screen" ]; then
        printf '%s\n' "$md_text"
        log ""
        log "(Coverage/notes: $(jq '.notes | length' <<<"$PROFILE_JSON") item(s) - see the Coverage section above.)"
        return 0
    fi

    local outdir
    case "$DEST" in
        home) outdir="$HOME" ;;
        dir)  outdir="${DEST_PATH:-.}" ;;
        *)    outdir="." ;;
    esac
    mkdir -p "$outdir" 2>/dev/null || { log "Error: cannot create output directory: $outdir"; exit 1; }

    local -a written=()
    for fmt in ${FORMATS//,/ }; do
        case "$fmt" in
            md)
                printf '%s\n' "$md_text" > "$outdir/${basename_stem}.md"
                printf '%s\n' "$short_text" > "$outdir/${basename_stem}_short.md"
                written+=("${basename_stem}.md" "${basename_stem}_short.md") ;;
            txt)
                render_txt "$md_text" > "$outdir/${basename_stem}.txt"
                written+=("${basename_stem}.txt") ;;
            json)
                printf '%s\n' "$json_text" > "$outdir/${basename_stem}.json"
                written+=("${basename_stem}.json") ;;
            html)
                render_html "$PROFILE_JSON" "$outdir/${basename_stem}.html" && written+=("${basename_stem}.html") ;;
            csv)
                render_csv "$PROFILE_JSON" "$outdir/${basename_stem}_csv" >/dev/null
                written+=("${basename_stem}_csv/") ;;
            xlsx)
                if [ ! -d "$outdir/${basename_stem}_csv" ]; then render_csv "$PROFILE_JSON" "$outdir/${basename_stem}_csv" >/dev/null; fi
                render_xlsx "$outdir/${basename_stem}_csv" "$outdir/${basename_stem}.xlsx" && written+=("${basename_stem}.xlsx") ;;
            *) log "Unknown format '$fmt', skipping" ;;
        esac
    done

    log ""
    log "Wrote to $outdir:"
    local w; for w in "${written[@]}"; do log "  - $w"; done
    log ""
    if [ -n "$SHARE_AI" ]; then
        log "Share with AI Agent mode: hostnames, LAN IPs and hardware/software context are kept."
        log "Public IPs, MAC addresses and domain suffixes are redacted - still review before pasting"
        log "into a public or shared chat."
    fi
    log "$(jq '.notes | length' <<<"$PROFILE_JSON") coverage note(s). AI verdict: $(jq -r '.ai.capability.verdict' <<<"$PROFILE_JSON")"

    if [ "$interactive" = "true" ] && [ -z "$EXPLICIT" ]; then
        printf 'Copy the short profile to the clipboard? [y/N] ' >&2
        local cp; read -r cp < /dev/tty 2>/dev/null || cp="n"
        if [[ "$cp" =~ ^[Yy] ]]; then
            if clip_copy "$short_text"; then log "Copied."; else log "No clipboard tool found (tried pbcopy/wl-copy/xclip/xsel)."; fi
        fi
    fi
}

main "$@"
