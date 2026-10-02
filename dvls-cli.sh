#!/usr/bin/env bash
#
# dvls-cli.sh - the generic DVLS command line, in bash + curl + jq: auth,
# folder export/import, listing, and single-entry read/write. Self-contained;
# app-specific scripts sign in once and drive everything through it.
#
# (Born as dvlsexport.sh, a port of the dvlsexport binary — renamed once it
# grew past exporting. Same CLI shape and environment variables, so
# tests/lib.sh can drive either implementation: DX=./dvls-cli.sh
# ./tests/run-all.sh)
#
# Seven things here are not obvious, and each is a way a straightforward
# implementation goes quietly wrong:
#
#   1. NO credential ever reaches a command line. /proc/PID/cmdline is
#      world-readable while /proc/PID/environ is owner-only, so the bearer
#      token is written to a 0600 file that curl reads with -H @file. Passing
#      -H "Authorization: Bearer $T" instead would put a live credential in ps
#      output for the whole length of every transfer — 1 MiB over a VPN is not
#      brief.
#   2. DVLS answers HTTP 200 for application-level failures like access
#      denied, with the detail only in `.result` (2 is AccessDenied). Every
#      response is checked for it, INCLUDING the ones the read-only preflight
#      makes: trusting the status code alone there turns a denial into a
#      successfully-read empty entry, which is the exact hole the preflight
#      exists to close. The same applies to a downloaded file — an error
#      envelope answered with HTTP 200 must not be written out as if it were
#      the payload.
#   3. The server's `path` filter is an unanchored prefix, so asking for
#      k8s-secrets\dev also returns k8s-secrets\dev-old. Re-filter here.
#   4. Values are shell-quoted before landing in a file that gets sourced. A
#      token containing a backtick, unquoted, is command execution as whoever
#      sourced it.
#   5. Secret files are created 0600 from the outset rather than chmod'd
#      afterwards, which would leave a world-readable window.
#   6. Command substitution strips trailing newlines, and a PEM private key
#      ends with one. Every value that crosses a $( ) boundary has a sentinel
#      byte appended and stripped again, or it arrives one byte short and no
#      checksum against the vault will ever match.
#   7. BOTH directions are two-phase. Nothing is written to disk until every
#      entry has been read, and nothing is uploaded until every local file has
#      been checked and every target resolved. Half a cluster's secrets is
#      worse than none: it is discovered halfway through a build.
set -uo pipefail

usage() {
    cat <<EOF
usage:
  ${0##*/} [flags] <folder> <dir>            export the folder into <dir>
  ${0##*/} -import [flags] <folder> <dir>    upload <dir>'s cluster files
  ${0##*/} -list [flags] <folder>            list the folder's entries
  ${0##*/} -json [flags] <folder> [entry]    entry JSON, secret values included
  ${0##*/} -put [flags] <folder> <entry> <subtype>
                                             create or update ONE Credential
                                             entry; data object JSON on stdin

  ${0##*/} -login                            sign in as yourself (device flow)
  ${0##*/} -status | -logout                 show or drop that session
  ${0##*/} -whoami                           who that session belongs to
  ${0##*/} -token                            print a bearer token, for scripts
  ${0##*/} -vault-id                         print the vault's id, for scripts

flags:
  -server URL       DVLS base URL            (env DVLS_SERVER_URL)
  -vault NAME       vault name               (env DVLS_VAULT)
  -vault-id-is ID   a vault id resolved earlier, skipping the name lookup
                    (env DVLS_VAULT_ID)
  -api-key KEY      bearer token: an admin-issued API key, or an OAuth
                    access token from -login   (env DVLS_API_KEY)
  -cacert FILE      PEM roots, REPLACING the built-in set (env DVLS_CA_BUNDLE)
  -cluster NAME     names the output files; defaults to the folder's last part
  -as-is            -import: upload EVERY file in <dir> under its own name,
                    instead of only those suffixed -<cluster>
  -titles FILE      -import: TSV of "<filename>TAB<entry name>" naming the
                    entries created for those files. A name is permanent, so
                    the caller that knows what a file IS supplies it
  -no-env           do not compose dvls-composed.env
  -skip-duplicates  a variable produced by more than one entry is left out of
                    dvls-composed.env with a warning, instead of failing the
                    export; each is named on a "# skipped-duplicate" line
  -report-json     append one machine-readable outcome line to stderr:
                    {"ok":…,"reason":…} — branch on reason, not on message
  -description TEXT description for an entry -put creates
EOF
}

# die must be fatal even when it fires inside a command substitution.
#
# Almost every API call here is used as "x="$(api_get ...)"", which bash runs
# in a SUBSHELL — so a plain `exit 1` there kills only the subshell and the
# caller carries on with an empty string. That is how an export against a
# folder this identity could list but not read produced a credentials file
# holding 1 of ~30 variables and still exited 0. A partial export that reports
# success is worse than no export at all: it is discovered halfway through a
# cluster build.
#
# $$ stays the top-level shell's PID inside subshells, so signalling it is the
# one reliable way out from any depth.
TOP_PID=$$
trap 'exit 1' TERM
# Only the FIRST die speaks. A failure deep in a subshell unwinds through the
# callers that were waiting on it, and each of those has its own, vaguer
# account of what went wrong — so without this the specific cause scrolls away
# above a generic one. mkdir is the atomic test-and-set: exactly one caller
# creates the marker, whichever got there first, and that is the proximate
# cause by construction.
# die <reason> <message> [key=value ...]
#
# The reason is a closed vocabulary meant to be BRANCHED ON; the message is
# prose and its wording is not a contract. A one-argument call still works and
# reports "error", so no site is silently mislabelled while being converted.
die() {
    local reason=error msg="$1"
    if [ "$#" -ge 2 ]; then reason="$1"; msg="$2"; shift 2; else shift; fi
    if [ -z "$TMPD" ] || mkdir "$TMPD/.died" 2>/dev/null; then
        printf 'error: %s\n' "$msg" >&2
    fi
    emit_report false "$reason" "$msg" "$@"
    kill -TERM "$TOP_PID" 2>/dev/null; exit 1
}

# Everything transient lives under one private directory, removed however this
# script ends — including the signalled exit above. Without this, a die from
# inside a subshell leaves half-downloaded secret bytes behind in the
# destination directory.
TMPD=""; STAGE=""
cleanup() {
    local rc=$?
    # Whatever happens, a caller that asked for a report gets one. Without this
    # the contract "there is always a final line" is false exactly when it
    # matters most: an unbound variable, a signal, a bug in here.
    if [ "$rc" != 0 ]; then
        emit_report false internal "exited $rc without reporting a reason"
    fi
    [ -n "$TMPD" ] && rm -rf -- "$TMPD"
    [ -n "$STAGE" ] && rm -rf -- "$STAGE"
    return "$rc"
}
trap cleanup EXIT

# ---- the structured outcome -----------------------------------------------
#
# One line of JSON on stderr, last, when -report-json is given. It cannot go on
# stdout: -json, -token, -vault-id, -whoami and -list all put payload there.
# The prose above it is unchanged, so humans lose nothing and the line is
# simply appended — `tail -1 | jq` is the parse.
#
# Emitted exactly once, by whichever caller gets there first, on the same
# principle as die: a failure deep in a subshell unwinds through callers that
# each have a vaguer account of it, and the first one is the proximate cause.
#
# NEVER carries a secret value. Identifiers and classifications only — entry
# names, paths, file names, status codes. The envelope is more likely to be
# logged than the prose was, which makes that rule stricter here, not looser.
REPORT_JSON=0; REPORTED=0
emit_report() {   # emit_report <true|false> <reason> <message> [key=value ...]
    [ "$REPORT_JSON" = 1 ] || return 0
    # Once only, by two guards because neither covers the whole run: the
    # variable is the only thing that exists before TMPD does, and the marker
    # is the only thing a subshell can set that its parent will see.
    [ "$REPORTED" = 0 ] || return 0
    if [ -n "$TMPD" ]; then mkdir "$TMPD/.reported" 2>/dev/null || return 0; fi
    REPORTED=1
    local ok="$1" reason="$2" msg="$3"; shift 3
    local args=(-n --argjson ok "$ok" --arg reason "$reason" --arg message "$msg" --arg mode "${MODE:-}")
    local prog='{ok:$ok, reason:$reason, mode:$mode, message:$message}'
    local kv k v
    for kv in "$@"; do
        k="${kv%%=*}"; v="${kv#*=}"
        [ -n "$v" ] || continue
        case "$k" in
            # A _json suffix means the value is already JSON — a count, or the
            # failures array. Everything else is a string, deliberately: an
            # HTTP status can be "000" or "result:2", neither of which is a
            # number.
            *_json) args+=(--argjson "${k%_json}" "$v"); prog="$prog + {${k%_json}:\$${k%_json}}" ;;
            *)      args+=(--arg "$k" "$v");            prog="$prog + {$k:\$$k}" ;;
        esac
    done
    jq -c "${args[@]}" "$prog" >&2 2>/dev/null || true
}

# json_array <json-object>... — the failures[] of an aggregate report.
json_array() {
    local out
    out="$(printf '%s,' "$@")"
    printf '[%s]' "${out%,}"
}

# ---- the failure ledger ---------------------------------------------------
#
# Both preflights do the same thing: check every item, remember every failure,
# and only then refuse. Collecting is the point — a mis-scoped identity usually
# denies more than one thing, and finding out one run at a time is a bad
# afternoon.
#
# What differs between them is WHAT gets checked and what advice to give, so
# the wording stays at each site. Only the bookkeeping lives here, because that
# is the part that silently drifts: the prose list, the machine-readable array,
# the count and the exit status all describe the same failures, and one
# function owning all four is the only way they cannot disagree.
FAILS=(); FAILS_JSON=()
fail_reset() { FAILS=(); FAILS_JSON=(); }
fail_add()   { FAILS+=("$1"); FAILS_JSON+=("$2"); }
fail_any()   { [ "${#FAILS[@]}" -gt 0 ]; }
fail_count() { printf '%s' "${#FAILS[@]}"; }

# fail_abort <reason> <header> <footer> <json-summary> [key=value ...]
fail_abort() {
    local reason="$1" header="$2" footer="$3" summary="$4"; shift 4
    # %s\n, not %s: both strings arrive through "$( )", which strips the
    # trailing newline off whatever the caller formatted.
    printf '%s\n' "$header" >&2
    printf '    %s\n' "${FAILS[@]}" >&2
    printf '%s\n' "$footer" >&2
    emit_report false "$reason" "$summary" \
        "count_json=${#FAILS[@]}" "failures_json=$(json_array "${FAILS_JSON[@]}")" "$@"
    exit 1
}

# reason_for <status> — the machine-readable twin of denial_hint. Same inputs,
# same six shapes; one produces a sentence for a person, the other a token to
# branch on.
reason_for() {
    case "$1" in
        401|result:10)      printf 'not-authenticated' ;;
        403|result:2)       printf 'access-denied' ;;
        404|result:6)       printf 'entry-not-found' ;;
        000|429|5??)        printf 'server-unavailable' ;;
        *)                  printf 'server-refused' ;;
    esac
}

# ---- preflight ------------------------------------------------------------
# Fail here, loudly and completely, rather than somewhere downstream where the
# symptom is a secret file with the wrong contents.
#
#   bash 4      associative arrays. Every cache below is one — the per-entry
#               attachment and detail caches, and the map that catches two
#               entries offering the SAME file name. bash 3.2 rejects
#               `declare -A`, then treats every write as index 0, so those
#               checks silently stop working rather than failing.
#   base64      decodes the id_token so a signed-in session can name the human
#               it belongs to. Credential values no longer travel this way —
#               the env file is composed inside one jq program, which carries
#               bytes natively.
#
# Everything missing is reported at once: finding out one tool at a time,
# reinstalling, and rerunning is a waste of somebody's afternoon.
_missing=()
for t in curl jq base64 tr wc cut head tail sed sort mktemp sha256sum; do
    command -v "$t" >/dev/null 2>&1 || _missing+=("$t")
done
if [ "${#_missing[@]}" -gt 0 ]; then
    _pkgs() {
        printf '%s\n' "${_missing[@]}" \
            | sed -e 's/^\(base64\|tr\|wc\|cut\|head\|tail\|sort\|mktemp\|sha256sum\)$/coreutils/' \
            | sort -u | tr '\n' ' '
    }
    printf 'error: %s required tool(s) missing: %s\n' "${#_missing[@]}" "${_missing[*]}" >&2
    printf '\n  Fedora/RHEL:  sudo dnf install -y %s\n' "$(_pkgs)" >&2
    printf '  Debian/Ubuntu: sudo apt install -y %s\n\n' "$(_pkgs)" >&2
    exit 1
fi
if [ "${BASH_VERSINFO[0]:-0}" -lt 4 ]; then
    printf 'error: bash 4 or newer required, this is %s\n' "${BASH_VERSION:-unknown}" >&2
    printf '  bash 3.2 accepts the script but silently breaks every associative-array cache.\n' >&2
    exit 1
fi

# ---- arguments ------------------------------------------------------------

SERVER="${DVLS_SERVER_URL:-}"; VAULT="${DVLS_VAULT:-}"
# A pre-resolved vault id. This tool is stateless and callers invoke it once
# per operation, so the name->id lookup is a request every single time for an
# id that never changes. store-secrets.sh is the state: it resolves once with
# -vault-id and passes it back in, exactly as it does with -token.
VAULT_ID="${DVLS_VAULT_ID:-}"; VAULT_ID_FROM="${DVLS_VAULT_ID:+DVLS_VAULT_ID}"
API_KEY="${DVLS_API_KEY:-}"
CA="${DVLS_CA_BUNDLE:-}";      MODE="export"
# The name the composed export is written under. FIXED and cluster-independent
# on purpose: it used to be credentials-<cluster>.env, which is also the shape
# callers name their own per-component files in, so a consumer that split this
# export per its own mapping table landed one of the results on top of the
# input it was reading. This name is this client's, and nothing else claims it.
readonly ENVFILE_NAME="dvls-composed.env"
CLUSTER=""; NO_ENV=0; SKIP_DUPLICATES=0; AS_IS=0; TITLES_FILE=""; declare -A TITLE_OF=(); POS=()
PUT_DESCRIPTION="stored by dvls-cli.sh"

# A flag whose value is missing would otherwise expand $2 under `set -u` and
# abort with "$2: unbound variable", which names nothing the caller can act on.
need_arg() { [ "$#" -ge 2 ] || { usage >&2; die usage "flag $1 needs a value"; }; }

while [ $# -gt 0 ]; do
    case "$1" in
        -server)     need_arg "$@"; SERVER="$2"; shift 2 ;;
        -vault)      need_arg "$@"; VAULT="$2"; shift 2 ;;
        -vault-id-is) need_arg "$@"; VAULT_ID="$2"; VAULT_ID_FROM="-vault-id-is"; shift 2 ;;
        -api-key)    need_arg "$@"; API_KEY="$2"; shift 2 ;;
        -cacert)     need_arg "$@"; CA="$2"; shift 2 ;;
        -cluster)    need_arg "$@"; CLUSTER="$2"; shift 2 ;;
        -as-is)      AS_IS=1; shift ;;
        -titles)     need_arg "$@"; TITLES_FILE="$2"; shift 2 ;;
        -no-env)     NO_ENV=1; shift ;;
        -skip-duplicates) SKIP_DUPLICATES=1; shift ;;
        -report-json) REPORT_JSON=1; shift ;;
        -description) need_arg "$@"; PUT_DESCRIPTION="$2"; shift 2 ;;
        # Every mode flag is its own mode name, so there is nothing to map.
        -import|-list|-json|-put|-login|-logout|-status|-token|-whoami|-vault-id)
                     MODE="${1#-}"; shift ;;
        -h|-help|--help) usage; exit 0 ;;
        -*)          die usage "unknown flag $1" ;;
        *)           POS+=("$1"); shift ;;
    esac
done

[ -n "$SERVER" ] || die missing-config "no server (use -server or DVLS_SERVER_URL)"
SERVER="${SERVER%/}"
# The auth modes need a server but no vault: signing in is not about a vault.
case "$MODE" in
    login|logout|status|token|whoami) ;;
    *) [ -n "$VAULT" ] || [ -n "$VAULT_ID" ] \
           || die missing-config "no vault (use -vault or DVLS_VAULT, or a pre-resolved DVLS_VAULT_ID)" ;;
esac

case "$MODE" in
    login|logout|status|token|whoami) ;;   # no folder, no vault, no token yet
    "vault-id") ;;                         # a vault, but no folder
    list|json) [ "${#POS[@]}" -ge 1 ] || { usage >&2; die usage "expected <folder>"; } ;;
    put)    [ "${#POS[@]}" -eq 3 ] || { usage >&2; die usage "expected <folder> <entry> <subtype>"; } ;;
    *)      [ "${#POS[@]}" -ge 2 ] || { usage >&2; die usage "expected <folder> <dir>"; } ;;
esac
# DVLS separates folder levels with a backslash; accept '/' so callers do not
# have to fight bash quoting. The auth modes take no folder at all.
FOLDER=""; DIR="."; ENTRY_NAME=""; ESUBTYPE=""
if [ "${#POS[@]}" -gt 0 ]; then
    FOLDER="${POS[0]//\//\\}"
    case "$MODE" in
        json) ENTRY_NAME="${POS[1]:-}" ;;
        put)  ENTRY_NAME="${POS[1]}"; ESUBTYPE="${POS[2]}" ;;
        *)    DIR="${POS[1]:-.}" ;;
    esac
    [ -n "$CLUSTER" ] || CLUSTER="${FOLDER##*\\}"
fi

TMPD="$(mktemp -d "${TMPDIR:-/tmp}/dvls-cli.XXXXXX")" || die local-io "cannot create a temporary directory"
chmod 700 "$TMPD"

# Bounded, not unbounded. A bootstrap that hangs on a stalled connection is
# worse than one that fails: the failure is visible, the hang is discovered
# when somebody notices the pipeline has been sitting there for an hour.
# --max-time is generous because a Talos secrets bundle over a VPN is not
# fast, and this tool is not on anybody's hot path.
#
# No --fail-with-body: every call captures %{http_code} and decides for itself,
# which is what lets a 403 be told apart from a 503 (see transient below) and
# keeps the curl requirement at 7.55 rather than 7.76.
CURL=(curl -sS --connect-timeout 15 --max-time 300)
if [ -n "$CA" ]; then CURL+=(--cacert "$CA"); fi

# retry <description> <command...>
#
# The command reports 0 for success, 2 for "repeating this could plausibly
# help", and anything else for a permanent failure that must not be repeated.
# Three attempts with a widening pause. Repeatability matters more than speed
# here: a single dropped connection partway through a cluster bootstrap costs
# far more than the seconds spent retrying — but retrying a 403 three times
# only delays the report of something that will never succeed.
#
# ONLY for calls that are safe to repeat. That is not a formality —
# POST /api/connections/partial/save IGNORES a supplied id and creates a new
# entry every time, so retrying it after an ambiguous failure silently leaves
# two entries where one was wanted. Entry creation is therefore never retried;
# reads, byte uploads to a known attachment id, and metadata saves that carry
# an id all are, because repeating them lands on the same object.
RETRIES="${DVLS_RETRIES:-3}"
retry() {
    local what="$1"; shift
    local attempt=1 rc
    while :; do
        "$@"; rc=$?
        [ "$rc" -eq 0 ] && return 0
        [ "$rc" -ne 2 ] && return "$rc"
        [ "$attempt" -ge "$RETRIES" ] && return "$rc"
        printf 'note: %s failed (attempt %s/%s), retrying in %ss\n' \
            "$what" "$attempt" "$RETRIES" "$attempt" >&2
        sleep "$attempt"
        attempt=$((attempt + 1))
    done
}

# transient <http-status> -> 0 when another attempt could plausibly succeed.
# 000 is curl's own failure (connection reset, timeout, DNS).
transient() {
    case "$1" in 000|429|500|502|503|504) return 0 ;; *) return 1 ;; esac
}

# ---- HTTP -----------------------------------------------------------------

# http <curl-args...> -> HTTP_BODY / HTTP_STATUS
# Returns non-zero only when curl itself failed, and then HTTP_BODY carries
# curl's own message: a TLS verification failure reported as "no response from
# the server" sends the reader off to debug the wrong layer entirely.
HTTP_BODY=""; HTTP_STATUS=""
http() {
    local raw
    raw="$("${CURL[@]}" -w $'\n%{http_code}' "$@" 2>"$TMPD/curl.err")" || {
        HTTP_BODY="$(sed -e 's/\r//g' -e '/^[[:space:]]*$/d' "$TMPD/curl.err" | tail -1)"
        HTTP_STATUS="000"
        return 1
    }
    HTTP_STATUS="${raw##*$'\n'}"
    HTTP_BODY="${raw%$'\n'*}"
    return 0
}

# The response envelope. `result` 1 is success; read endpoints omit the field
# entirely, and absent is NOT the same as 0 (SaveResultError), so only a
# present-and-not-1 value is a failure.
envelope_result() {
    # Checked on EVERY response, so the cheap test comes first: if the text
    # "result" does not occur anywhere in the body, no result key can exist,
    # and there is nothing for jq to find. Read endpoints omit the envelope
    # entirely — which is most of the traffic — so this is the difference
    # between one jq per request and one jq per request that could fail.
    # `case` is a builtin: no process at all.
    case "$1" in *'"result"'*) ;; *) return 0 ;; esac
    printf '%s' "$1" | jq -r 'if type=="object" and has("result") then .result else empty end' 2>/dev/null
}
result_name() {
    case "$1" in
        0)  printf 'Error' ;;            2)  printf 'AccessDenied' ;;
        3)  printf 'InvalidData' ;;      4)  printf 'AlreadyExists' ;;
        5)  printf 'MaximumReached' ;;   6)  printf 'NotFound' ;;
        7)  printf 'LicenseExpired' ;;   10) printf 'WebApiRedirectToLogin' ;;
        *)  printf 'unknown' ;;
    esac
}
envelope_message() {
    printf '%s' "$1" | jq -r 'if type=="object" then (.message // .errorMessage // "") else "" end' 2>/dev/null
}

# _api_once <method> <path> [json-body]
#
# A request body goes through a 0600 file rather than a pipe. `printf … | http`
# would run http — and every variable it sets — in a SUBSHELL, so the caller
# would read a stale HTTP_STATUS and mistake every response for a failure. A
# file also keeps the body off argv, which matters for the login form.
_api_once() {
    local method="$1" path="$2"
    local args=(-H @"$AUTH_FILE" -H 'Content-Type: application/json')
    if [ "$method" != GET ]; then
        (umask 077; printf '%s' "${3-}" > "$TMPD/req.body") || die local-io "cannot stage a request body"
        args+=(-X "$method" --data-binary @"$TMPD/req.body")
    fi
    http "${args[@]}" "$SERVER$path" || return 2
    case "$HTTP_STATUS" in 2*) return 0 ;; esac
    transient "$HTTP_STATUS" && return 2
    return 1
}

# api <method> <path> [json-body] [repeatable] -> JSON on stdout, transport AND
# envelope checked.
#
# "repeatable" is a claim about the ENDPOINT, not about how much the caller
# would like it to work: it may only be passed where repeating the request
# lands on the same object. Attachment metadata saves that carry an id
# qualify; entry creation does not, and tests/mock.sh proves it by performing
# a creation and then losing the answer.
# A request against the vault we were HANDED can fail simply because that id is
# wrong, and "access denied on this entry" then points at the wrong thing
# entirely. vault_blame settles which it is; it is defined later, so ask before
# calling — the vault listing itself runs before it exists.
api_die() {   # <what> <path>
    # VID does not exist yet while the vault listing itself is being fetched,
    # and under `set -u` naming it there aborts with "VID: unbound variable" —
    # replacing the real failure with a bug report about this function.
    if [ -n "${VID:-}" ]; then
        case "$2" in
            "/api/v1/vault/$VID/"*)
                declare -F vault_blame >/dev/null 2>&1 && vault_blame ;;
        esac
    fi
    die "$(reason_for "$HTTP_STATUS")" "$1 failed: $(denial_hint "$HTTP_STATUS" "$HTTP_BODY")" "http=$HTTP_STATUS"
}

api() {
    local method="$1" path="$2" what="$1 $2"
    if [ "$method" = GET ] || [ "${4:-}" = repeatable ]; then
        retry "$what" _api_once "$method" "$path" "${3-}" || api_die "$what" "$path"
    else
        _api_once "$method" "$path" "${3-}" || api_die "$what" "$path"
    fi
    local out="$HTTP_BODY" r
    r="$(envelope_result "$out")"
    if [ -n "$r" ] && [ "$r" != 1 ]; then
        die "$(reason_for "result:$r")" "$what refused: result $r $(result_name "$r") $(envelope_message "$out")" "http=result:$r"
    fi
    printf '%s' "$out"
}

# GET is always safe to repeat. PUT is id-targeted, so repeating it lands on
# the same object — retryable, unlike entry creation. POST retries only where
# the caller has declared the endpoint repeatable.
api_get()  { api GET "$1"; }
api_post() { api POST "$1" "$2" "${3:-}"; }
api_put()  { api PUT "$1" "$2" repeatable; }

urlenc() { jq -rn --arg s "$1" '$s|@uri'; }

# A single entry read back from /api/v1/vault/{vault}/entry/{id} arrives either
# bare or wrapped in a `data` envelope, depending on the endpoint and version.
# Unwrap it exactly once, defined here rather than repeated at each of the four
# places that need it — four copies of one expression is four chances for three
# of them to stay behind when the fifth case turns up.
#
# The `.data.id != null` test is what tells a WRAPPER apart from an entry whose
# own payload happens to be called data.
JQ_UNWRAP='if has("data") and (.data|type)=="object" and (.data.id? != null) then .data else . end'

# ---- the jq library -------------------------------------------------------
#
# Every rule that decides what an entry BECOMES, in one place, because more
# than one mode needs each of them: -list shows the variable an entry will
# contribute, and the export actually writes it. As bash functions these
# existed twice over, with nothing keeping the two copies in step.
#
# shout replaces every BYTE outside [A-Za-z0-9], which is why it is arithmetic
# on codepoints and not the gsub one-liner anybody would reach for first: "ü"
# is TWO bytes, so bücher-token must become B__CHER_TOKEN. README.md, "The name
# is derived per BYTE", has the measurements; tests/mock.sh has the golden
# table that keeps it that way. No regex in here on purpose — explode/implode
# need no Oniguruma, no Unicode tables and no locale.
JQ_LIB='
def shout:
    explode | map(
        if   (. >= 48 and . <= 57) or (. >= 65 and . <= 90) then [.]
        elif (. >= 97 and . <= 122)                         then [. - 32]
        elif . < 128    then [95]
        elif . < 2048   then [95,95]
        elif . < 65536  then [95,95,95]
        else                 [95,95,95,95] end)
    | add // [] | implode;

# Subtypes carrying exactly one secret give a bare variable named after the
# entry. Keyed on the subtype, not on how many fields happen to be populated.
def single_valued($s): $s == "AccessCode" or $s == "ConnectionString";

# A shell variable may not START with a digit, and entry names beginning with
# one are perfectly ordinary — 2fa-token, 365-license, or a timestamped test
# artifact. Without the guard the composed file is written happily and then
# fails to source with "not a valid identifier", leaving every variable in it
# unset, not just that one.
def varname($name; $sub; $field):
    (if single_valued($sub) then ($name|shout)
     else ($name|shout) + "_" + ($field|shout) end)
    | (explode[0] // 0) as $c
    | if $c >= 48 and $c <= 57 then "_" + . else . end;

# The field names are go-dvls ToCredentialMap, which is what the External
# Secrets DVLS provider publishes as the keys of the generated Secret. They
# are not ours to choose. An unhandled subtype yields a marker object rather
# than an error, so the caller can name the entry in the message; a null
# subType lands there too, which is what an error envelope parsed as an entry
# looks like.
def fields($s; $d):
    def emit($k; $v): if ($v // "") != "" then {field:$k, value:$v} else empty end;
    if   $s == "Default"    then emit("username";$d.username), emit("password";$d.password), emit("domain";$d.domain)
    elif $s == "AccessCode" then emit("password";$d.password)
    elif $s == "ApiKey"     then emit("api-id";$d.apiId), emit("api-key";$d.apiKey), emit("tenant-id";$d.tenantId)
    elif $s == "AzureServicePrincipal" then emit("client-id";$d.clientId), emit("client-secret";$d.clientSecret), emit("tenant-id";$d.tenantId)
    elif $s == "ConnectionString" then emit("connection-string";$d.connectionString)
    elif $s == "PrivateKey" then emit("username";$d.privateKeyOverrideUsername), emit("password";$d.privateKeyOverridePassword),
                                 emit("private-key";$d.privateKeyData), emit("public-key";$d.publicKeyData),
                                 emit("passphrase";$d.privateKeyPassPhrase)
    else {unsupported: $s} end;

def slash: split("\\") | join("/");
'

# Returns non-zero on any failure instead of dying, so the preflights below can
# gather EVERY access failure and report them together. A mis-scoped API key
# is the normal first-day outcome of asking admins for access, and finding out
# about it one entry per run is a bad way to spend an afternoon.
#
# "Failure" here includes HTTP 200 carrying result 2. That is how DVLS reports
# access denied, and a status-only check silently accepts it as a successful
# read of an entry with no fields in it.
# api_soft <path> <jq-program> [jq-args...]
#   -> parsed output in SOFT_OUT, raw body in SOFT_BODY, outcome in SOFT_STATUS
#
# ONE parse per response. The envelope verdict and whatever the caller wanted
# from the body come out of the same jq: checking the envelope separately meant
# every soft request was decoded twice, once to ask whether it succeeded and
# again to use it.
#
# The verdict is the first line — empty when the response carries no envelope,
# which is what a read endpoint returns — and is split off with parameter
# expansion, so it costs no process.
SOFT_BODY=""; SOFT_STATUS=""; SOFT_OUT=""
_api_soft_once() {   # <path>
    if ! http -H @"$AUTH_FILE" -H 'Content-Type: application/json' "$SERVER$1"; then
        SOFT_BODY="$HTTP_BODY"; SOFT_STATUS="000"; return 2
    fi
    SOFT_BODY="$HTTP_BODY"; SOFT_STATUS="$HTTP_STATUS"
    case "$SOFT_STATUS" in 200|201) return 0 ;; esac
    transient "$SOFT_STATUS" && return 2
    return 1
}

api_soft() {
    local path="$1" prog="$2"; shift 2
    SOFT_OUT=""
    if ! retry "GET $path" _api_soft_once "$path"; then
        # Not every failure is an answer ABOUT this entry, and only the ones
        # that are may be collected and walked past. A 401 says the session is
        # gone; a 5xx or a dropped connection says the server is not answering
        # anybody. Continuing through the remaining entries in either case asks
        # the same doomed question once per entry and then reports "ask for
        # read access", which is the wrong advice for both.
        case "$SOFT_STATUS" in
            401)         die not-authenticated "not authenticated (token rejected or expired) — nothing was read" ;;
            000|429|5??) die server-unavailable "$path: $(denial_hint "$SOFT_STATUS" "$SOFT_BODY") — the server is not answering, so nothing was read" "http=$SOFT_STATUS" ;;
        esac
        return 1     # 403 / 404: a real per-entry answer. The caller collects it.
    fi
    local parsed r
    # -rc: raw for the string rows, compact for a caller that yields an object.
    # jq failure is deliberately not fatal here, exactly as before — a body
    # this cannot parse yields no rows, and the preflight reports the entry as
    # contributing nothing rather than bringing the run down inside a loop
    # whose whole purpose is to collect every failure.
    parsed="$(printf '%s' "$SOFT_BODY" | jq -rc "$@" \
        '(if type=="object" and has("result") then (.result|tostring) else "" end), ('"$prog"')' 2>/dev/null)"
    r="${parsed%%$'\n'*}"
    # result 10 is WebApiRedirectToLogin — the envelope's way of saying 401.
    [ "$r" = 10 ] && die not-authenticated "not authenticated (the server answered with a redirect to login) — nothing was read"
    if [ -n "$r" ] && [ "$r" != 1 ]; then SOFT_STATUS="result:$r"; return 1; fi
    case "$parsed" in *$'\n'*) SOFT_OUT="${parsed#*$'\n'}" ;; *) SOFT_OUT="" ;; esac
    return 0
}

# denial_hint turns an outcome into the thing the reader actually needs to do
# about it.
denial_hint() {
    local s="$1" detail="${2:-}"
    case "$s" in
        401) printf 'not authenticated (token rejected or expired)' ;;
        403) printf 'access denied — the API identity is not scoped to this entry' ;;
        404) printf 'not found (deleted since the listing?)' ;;
        000) printf 'no response from the server%s' "${detail:+ — $detail}" ;;
        result:2) printf 'access denied — the API identity is not scoped to this entry (HTTP 200, result 2 AccessDenied)' ;;
        result:*) printf 'refused by the server (HTTP 200, result %s %s%s)' \
                    "${s#result:}" "$(result_name "${s#result:}")" \
                    "$(m="$(envelope_message "$detail")"; [ -n "$m" ] && printf ': %s' "$m")" ;;
        *)   printf 'HTTP %s%s' "$s" "$(m="$(envelope_message "$detail")"; [ -n "$m" ] && printf ' — %s' "$m")" ;;
    esac
}

# ---- authentication -------------------------------------------------------
#
# ONE credential type: a bearer token, and this script obtains it itself.
#
#   -login    OAuth2 device flow — sign in as yourself, like `az login`.
#             Approve in a browser; the token is cached and refreshed.
#   DVLS_API_KEY   an API key issued by a DVLS admin, for anything unattended
#                  that cannot approve a browser prompt.
#
# Both end up in `Authorization: Bearer`, so there is one code path. The
# application identity that used to live here is gone: it needed a login
# exchange against /api/v1/login and put its session token in a `tokenId`
# header — a second protocol for no benefit.
#
# The OAuth half lives HERE rather than in a sibling script because this is
# the DVLS client, and authenticating is part of being one. An earlier version
# kept it in ../dvls-auth.sh, which meant a tool in this directory told its
# users to run something in the parent repo before it would work.
#
# Which header carries it, and what has to be enabled on the server for any of
# this to work, are measured in dvls-rest-api.md, "Authentication" — the vendor
# KB stops after obtaining the token and never shows it sent to an endpoint.
# The short of it: Authorization: Bearer, and nothing to enable.

_dvls_auth_grn=$'\033[0;32m'; _dvls_auth_ylw=$'\033[1;33m'
_dvls_auth_bld=$'\033[1m'; _dvls_auth_nc=$'\033[0m'
_auth_log()  { printf '%s[dvls-auth]%s %s\n' "$_dvls_auth_grn" "$_dvls_auth_nc" "$1" >&2; }
_auth_warn() { printf '%s[dvls-auth] WARNING:%s %s\n' "$_dvls_auth_ylw" "$_dvls_auth_nc" "$1" >&2; }

# The OIDC client DVLS ships. Overridable only because a future DVLS might
# register a purpose-built CLI client; there is nothing to create today.
DVLS_OAUTH_CLIENT="${DVLS_OAUTH_CLIENT:-dvls}"
DVLS_OAUTH_SCOPE="${DVLS_OAUTH_SCOPE:-openid offline_access}"

# Where the token lives. NOT in the repo: it is a credential, and the working
# tree is one `git add -f` away from publishing it.
dvls_auth_cache_file() {
    local server="${1:-$SERVER}" host
    host="${server#*://}"; host="${host%%/*}"
    printf '%s/dvls/token-%s.json' "${XDG_CONFIG_HOME:-$HOME/.config}" "${host//[^A-Za-z0-9._-]/_}"
}

# The OIDC calls go through the SAME curl configuration as everything else.
# They used to build their own, which quietly meant -cacert / DVLS_CA_BUNDLE
# applied to every request except the ones that sign you in: against a DVLS
# behind a private CA, -login failed while the rest of the tool worked.
#
# --max-time is re-appended because curl takes the last one given, and these
# are short exchanges; the 300s that suits a 1 MiB secrets bundle would leave
# the device-flow poll hanging on a stalled token endpoint.
AUTH_CURL=("${CURL[@]}" --max-time 60)

# _dvls_auth_post <url> <body> — POST a form without putting it on argv.
# /proc/PID/cmdline is world-readable and these bodies carry device codes and
# refresh tokens. The body stages inside TMPD, which the exit trap removes
# however this script ends — the previous private mktemp leaked its file on
# any signal.
_dvls_auth_post() {
    local url="$1" body="$2" rc
    (umask 077; printf '%s' "$body" > "$TMPD/auth.form") || return 1
    "${AUTH_CURL[@]}" -X POST "$url" \
        -H 'Content-Type: application/x-www-form-urlencoded' --data-binary @"$TMPD/auth.form"
    rc=$?
    rm -f "$TMPD/auth.form"
    return "$rc"
}

# The provider's endpoints, straight from discovery rather than hardcoded.
_dvls_auth_discover() {
    "${AUTH_CURL[@]}" "$SERVER/.well-known/openid-configuration"
}

# _dvls_auth_save <token-json> — persist, 0600, with an absolute expiry.
_dvls_auth_save() {
    local json="$1" cache dir now exp sub
    cache="$(dvls_auth_cache_file)"; dir="${cache%/*}"
    mkdir -p "$dir" 2>/dev/null; chmod 700 "$dir" 2>/dev/null
    now="$(date +%s)"
    exp="$(printf '%s' "$json" | jq -r '.expires_in // 300')"
    # The subject is read out of the id_token so `status` can name the human
    # without another round trip.
    sub="$(printf '%s' "$json" | jq -r '.id_token // empty' | cut -d. -f2 \
           | { read -r p || true; [ -n "${p:-}" ] && printf '%s%s' "$p" "$(printf '%*s' $(((4 - ${#p} % 4) % 4)) '' | tr ' ' '=')"; } \
           | tr '_-' '/+' | base64 -d 2>/dev/null | jq -r '.sub // empty' 2>/dev/null)"
    (umask 077
     printf '%s' "$json" | jq --argjson at $((now + exp - 30)) --arg sub "${sub:-unknown}" \
        '{access_token, refresh_token, scope, expires_at:$at, subject:$sub}' > "$cache")
    chmod 600 "$cache" 2>/dev/null
}

# dvls_auth_login — the device flow. Interactive by definition.
dvls_auth_login() {
    local disc dev_ep tok_ep dev err device_code user_code verify interval expires r e deadline
    disc="$(_dvls_auth_discover)" || { _auth_warn "cannot reach the OIDC discovery endpoint"; return 1; }
    dev_ep="$(printf '%s' "$disc" | jq -r '.device_authorization_endpoint // empty')"
    tok_ep="$(printf '%s' "$disc" | jq -r '.token_endpoint // empty')"
    [ -n "$dev_ep" ] && [ -n "$tok_ep" ] || { _auth_warn "this DVLS advertises no device flow"; return 1; }

    dev="$(_dvls_auth_post "$dev_ep" \
            "client_id=$(urlenc "$DVLS_OAUTH_CLIENT")&scope=$(urlenc "$DVLS_OAUTH_SCOPE")")" || return 1
    err="$(printf '%s' "$dev" | jq -r '.error // empty')"
    if [ -n "$err" ]; then
        _auth_warn "$err: $(printf '%s' "$dev" | jq -r '.error_description // ""')"
        return 1
    fi
    device_code="$(printf '%s' "$dev" | jq -r .device_code)"
    user_code="$(printf '%s' "$dev" | jq -r .user_code)"
    verify="$(printf '%s' "$dev" | jq -r '.verification_uri_complete // .verification_uri')"
    interval="$(printf '%s' "$dev" | jq -r '.interval // 5')"
    [ "$interval" = null ] && interval=5
    expires="$(printf '%s' "$dev" | jq -r '.expires_in // 600')"

    printf '\n%sSign in to DVLS%s\n  %s\n  code: %s%s%s\n\n' \
        "$_dvls_auth_bld" "$_dvls_auth_nc" "$verify" \
        "$_dvls_auth_bld" "$user_code" "$_dvls_auth_nc" >&2
    command -v xdg-open >/dev/null 2>&1 && xdg-open "$verify" >/dev/null 2>&1 &

    deadline=$((SECONDS + expires))
    while [ "$SECONDS" -lt "$deadline" ]; do
        sleep "$interval"
        r="$(_dvls_auth_post "$tok_ep" \
              "grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code=$(urlenc "$device_code")&client_id=$(urlenc "$DVLS_OAUTH_CLIENT")")" || continue
        e="$(printf '%s' "$r" | jq -r '.error // empty')"
        case "$e" in
            authorization_pending) printf '.' >&2 ;;
            slow_down) interval=$((interval + 5)); printf '.' >&2 ;;
            '') printf '\n' >&2; _dvls_auth_save "$r"
                _auth_log "signed in as $(dvls_auth_subject)"; return 0 ;;
            *)  printf '\n' >&2
                _auth_warn "$e: $(printf '%s' "$r" | jq -r '.error_description // ""')"; return 1 ;;
        esac
    done
    printf '\n' >&2
    _auth_warn "the sign-in was not approved in time"
    return 1
}

# _dvls_auth_refresh — trade the refresh token for a new access token.
# OpenIddict rotates the refresh token, so the response replaces the cache
# wholesale; keeping the old one would work exactly once.
_dvls_auth_refresh() {
    local cache rt disc tok_ep r e
    cache="$(dvls_auth_cache_file)"
    [ -f "$cache" ] || return 1
    rt="$(jq -r '.refresh_token // empty' < "$cache")"
    [ -n "$rt" ] || return 1
    disc="$(_dvls_auth_discover)" || return 1
    tok_ep="$(printf '%s' "$disc" | jq -r '.token_endpoint // empty')"
    [ -n "$tok_ep" ] || return 1
    r="$(_dvls_auth_post "$tok_ep" \
          "grant_type=refresh_token&refresh_token=$(urlenc "$rt")&client_id=$(urlenc "$DVLS_OAUTH_CLIENT")")" || return 1
    e="$(printf '%s' "$r" | jq -r '.error // empty')"
    [ -z "$e" ] || return 1
    _dvls_auth_save "$r"
    return 0
}

dvls_auth_subject() {
    local cache; cache="$(dvls_auth_cache_file)"
    [ -f "$cache" ] && jq -r '.subject // "unknown"' < "$cache" || printf 'nobody'
}

# dvls_auth_token — echo a usable bearer token, or fail so the caller can fall
# back to the application identity.
#
# Never prompts unless there is a terminal to prompt on: a cron job that
# silently waited for a browser approval would simply hang.
dvls_auth_token() {
    local cache exp now
    cache="$(dvls_auth_cache_file)"
    now="$(date +%s)"

    if [ -f "$cache" ]; then
        exp="$(jq -r '.expires_at // 0' < "$cache")"
        if [ "$now" -lt "$exp" ]; then
            jq -r '.access_token // empty' < "$cache"; return 0
        fi
        if _dvls_auth_refresh; then
            jq -r '.access_token // empty' < "$cache"; return 0
        fi
        _auth_warn "the DVLS session expired and could not be refreshed"
    fi

    if [ -t 0 ] && [ -t 2 ] && [ "${DVLS_AUTH_NO_PROMPT:-0}" != 1 ]; then
        dvls_auth_login || return 1
        jq -r '.access_token // empty' < "$cache"; return 0
    fi
    return 1
}

dvls_auth_logout() {
    local cache; cache="$(dvls_auth_cache_file)"
    if [ -f "$cache" ]; then
        command -v shred >/dev/null 2>&1 && shred -u "$cache" 2>/dev/null || rm -f "$cache"
        _auth_log "signed out"
    else
        _auth_log "was not signed in"
    fi
}

dvls_auth_status() {
    local cache exp now left
    cache="$(dvls_auth_cache_file)"
    if [ ! -f "$cache" ]; then
        printf 'not signed in (%s)\n' "$SERVER"
        printf 'DVLS_API_KEY from the environment would be used instead, if set\n'
        return 1
    fi
    now="$(date +%s)"; exp="$(jq -r '.expires_at // 0' < "$cache")"
    left=$((exp - now))
    printf 'signed in as %s\n  server:  %s\n  scope:   %s\n  access:  %s\n  refresh: %s\n  cache:   %s (%s)\n' \
        "$(dvls_auth_subject)" "$SERVER" "$(jq -r '.scope // "?"' < "$cache")" \
        "$( [ "$left" -gt 0 ] && printf 'valid for %ss' "$left" || printf 'expired — will refresh on next use' )" \
        "$( [ -n "$(jq -r '.refresh_token // empty' < "$cache")" ] && printf 'present' || printf 'ABSENT — will prompt again' )" \
        "$cache" "$(stat -c '%a' "$cache" 2>/dev/null)"
}

AUTH_FILE="$TMPD/auth.hdr"

# resolve_bearer — an explicit key, else a signed-in session, else fail with
# the two things a reader can actually do about it.
resolve_bearer() {
    [ -n "$API_KEY" ] && { printf '%s' "$API_KEY"; return 0; }
    local t
    t="$(dvls_auth_token 2>/dev/null || true)"
    [ -n "$t" ] && { printf '%s' "$t"; return 0; }
    return 1
}

case "$MODE" in
    login)  dvls_auth_login; exit $? ;;
    logout) dvls_auth_logout; emit_report true ok "signed out"; exit 0 ;;
    status) dvls_auth_status; exit $? ;;
    whoami) dvls_auth_subject; printf '\n'; emit_report true ok "$(dvls_auth_subject)" "subject=$(dvls_auth_subject)"; exit 0 ;;
    token)  t="$(resolve_bearer)" || die not-authenticated "not signed in. Run:  ${0##*/} -login    — or set DVLS_API_KEY"
            printf '%s\n' "$t"; emit_report true ok "bearer token issued"; exit 0 ;;
esac

BEARER="$(resolve_bearer)" \
    || die not-authenticated "no credentials. Sign in:  ${0##*/} -login    — or set DVLS_API_KEY to an API key from a DVLS admin"
# The header goes to a 0600 file and is passed to curl by reference: argv is
# world-readable through /proc, and a 1 MiB transfer is not brief.
(umask 077; printf 'Authorization: Bearer %s\n' "$BEARER" > "$AUTH_FILE") \
    || die local-io "cannot write the auth header"

# ---- vault and entries ----------------------------------------------------

# Paginate to the end. Stop on an empty page, on having seen totalCount, or on
# reaching totalPage — DVLS omits some of these depending on the endpoint, and
# relying on one alone either truncates or loops forever. The page cap is the
# backstop for a server that reports neither and ignores pageNumber: bounded
# failure, like every other call here.
MAX_PAGES=1000
#
# One jq per page, not four. The count, the two totals and the rows all come
# out of a single parse: the meta line first, marked with a byte no JSON object
# can start with, then the rows as compact JSON. Reading the same body four
# times cost four processes per page and could not tell a caller anything the
# first read did not already know.
fetch_pages() {   # fetch_pages <path> <query-without-paging>
    local path="$1" q="$2" page=1 fetched=0 out="" chunk n total tp
    while :; do
        # ONE parse per page for everything: the count, both totals and the
        # rows. The meta rides on the first line and is split off with
        # parameter expansion, which costs no process — reading the same body a
        # second time only ever repeated what the first read had established.
        # `|| die` is load-bearing, not decoration. api_get dies on a hard
        # failure, but it dies inside THIS command substitution — and a
        # signalled exit cannot interrupt the subshell that fetch_pages itself
        # is running in, because callers invoke it as "$(fetch_pages …)". The
        # loop therefore has to notice the failure and end itself; without
        # that it read an empty page, failed to recognise it as empty, and
        # walked all the way to MAX_PAGES, one denied request at a time. An
        # expired token — a 300-second event — was enough to trigger it.
        chunk="$(api_get "$path?${q:+$q&}pageNumber=$page&pageSize=100" \
            | jq -r '"\(.data|length)\t\(.totalCount // 0)\t\(.totalPage // 0)", (.data[]|tojson)')" \
            || die page-unreadable "$path: page $page could not be read"
        IFS=$'\t' read -r n total tp <<< "${chunk%%$'\n'*}"
        # A page whose count is not a number is not an empty page; it is a body
        # this cannot parse. Treating the two alike is what let the loop spin.
        case "$n$total$tp" in ''|*[!0-9]*) die page-unreadable "$path: page $page came back unreadable" ;; esac
        [ "$n" -eq 0 ] && break
        out+="${chunk#*$'\n'}"$'\n'
        fetched=$((fetched + n))
        [ "$total" -gt 0 ] && [ "$fetched" -ge "$total" ] && break
        [ "$tp" -gt 0 ] && [ "$page" -ge "$tp" ] && break
        page=$((page + 1))
        [ "$page" -gt "$MAX_PAGES" ] && die pagination-broken "$path returned more than $MAX_PAGES pages — the server is not honouring pageNumber"
    done
    printf '%s' "$out"
}

if [ -n "$VAULT_ID" ]; then
    # Taken on trust, so that the common case costs no request. It is checked
    # only if something later goes wrong — see vault_blame.
    VID="$VAULT_ID"
else
    vaults="$(fetch_pages /api/v1/vault "")"
    VID="$(printf '%s\n' "$vaults" | jq -r --arg n "$VAULT" 'select(.name==$n)|.id')"
    if [ -z "$VID" ]; then
        die vault-not-found "vault \"$VAULT\" not found. This identity can see: $(printf '%s\n' "$vaults" | jq -rs 'map(.name)|sort|join(", ")')" "vault=$VAULT"
    fi
    [ "$(printf '%s\n' "$VID" | wc -l)" -eq 1 ] || die vault-ambiguous "$VAULT is ambiguous"
fi

# vault_blame — called ONLY when a folder appears not to exist.
#
# A wrong vault id makes every folder in the world look empty, and without
# this the folder takes the blame for it: "folder X is empty or does not
# exist" is true, useless, and points at the wrong thing entirely.
#
# So the id is verified here, on a run that has already failed, where one more
# request costs nothing and being precise costs everything. The happy path
# still pays nothing — which is the whole reason the id was taken on trust.
VAULT_BLAMED=0
vault_blame() {
    [ -n "$VAULT_ID_FROM" ] || return 0     # resolved from a name; already proven
    [ "$VAULT_BLAMED" = 0 ] || return 0     # the listing below must not recurse
    VAULT_BLAMED=1
    local vs
    vs="$(fetch_pages /api/v1/vault "")"
    printf '%s\n' "$vs" | jq -e --arg i "$VID" 'select(.id==$i)|.id' >/dev/null 2>&1 && return 0
    die vault-id-invalid "vault id \"$VID\" (from $VAULT_ID_FROM) is not a vault this identity can see — that, not the folder, is what is wrong here. Vaults it can see: $(printf '%s\n' "$vs" | jq -rs 'map("\(.name)=\(.id)")|sort|join(", ")')" "vault=$VID"
}

# -vault-id resolves the name ONCE and prints the id, for a caller that will
# hand it back through DVLS_VAULT_ID on every following invocation. Same shape
# as -token: this tool stays stateless, the caller keeps the state.
if [ "$MODE" = "vault-id" ]; then printf '%s\n' "$VID"; emit_report true ok "vault resolved" "vault=$VID"; exit 0; fi

# ---- put ------------------------------------------------------------------
# Create or update ONE Credential entry. The data object arrives on stdin —
# never argv, /proc/PID/cmdline is world-readable — and on update it is
# MERGED into what is stored, so a field this write does not own is not
# silently blanked. At most the folder's LEAF is created: a missing parent is
# a typo, and creating a whole tree from one is worse than failing.
if [ "$MODE" = put ]; then
    (umask 077; cat > "$TMPD/put.data") || die local-io "cannot stage the data object"
    jq -e 'type=="object"' "$TMPD/put.data" >/dev/null 2>&1 \
        || die usage "-put expects a JSON object of entry data fields on stdin"

    folder_entry_id() {  # <backslash-path> -> that folder's own entry id, or empty
        fetch_pages "/api/v1/vault/$VID/entry" "path=$(urlenc "$1")" \
            | jq -r --arg p "$1" 'select(.type=="Folder" and .path==$p)|.id' | head -1
    }

    # ONE listing answers both questions this mode asks. The server's path
    # filter returns the folder's OWN entry alongside its children, so "does
    # this folder exist" and "does this entry already exist in it" come out of
    # the same response — they used to be two requests with an identical query
    # string, issued seconds apart.
    listing="$(fetch_pages "/api/v1/vault/$VID/entry" "path=$(urlenc "$FOLDER")")"

    if [ -z "$(printf '%s\n' "$listing" | jq -r --arg p "$FOLDER" 'select(.type=="Folder" and .path==$p)|.id' | head -1)" ]; then
        case "$FOLDER" in
            *\\*) parent="${FOLDER%\\*}"; leaf="${FOLDER##*\\}" ;;
            *)    vault_blame
                  die folder-not-found "folder \"${FOLDER//\\//}\" does not exist — a top-level folder is not something to create by accident" "folder=${FOLDER//\\//}" ;;
        esac
        if [ -z "$(folder_entry_id "$parent")" ]; then
            vault_blame
            die parent-folder-missing "cannot create \"${FOLDER//\\//}\": its parent \"${parent//\\//}\" does not exist" "folder=${FOLDER//\\//}"
        fi
        # NOT retried: creation is not repeatable (see api_post).
        api_post "/api/v1/vault/$VID/entry" \
            "$(jq -n --arg n "$leaf" --arg p "$parent" \
                 '{name:$n, path:$p, type:"Folder", subType:"Folder", data:{}}')" >/dev/null
        printf 'created folder %s\n' "${FOLDER//\\//}" >&2
        # The folder is new, so the listing above predates it. Ask again rather
        # than assume the folder this process just made is empty.
        listing="$(fetch_pages "/api/v1/vault/$VID/entry" "path=$(urlenc "$FOLDER")")"
    fi

    eid="$(printf '%s\n' "$listing" \
        | jq -r --arg p "$FOLDER" --arg n "$ENTRY_NAME" \
            'select(.type=="Credential" and .path==$p and .name==$n)|.id' | head -1)"
    if [ -n "$eid" ]; then
        cur="$(api_get "/api/v1/vault/$VID/entry/$eid")"
        stored_sub="$(printf '%s' "$cur" | jq -r "($JQ_UNWRAP) | .subType // empty")"
        [ "$stored_sub" = "$ESUBTYPE" ] \
            || die subtype-mismatch "\"$ENTRY_NAME\" exists with subtype $stored_sub, not $ESUBTYPE — updating across subtypes silently reshapes the entry" "entry=$ENTRY_NAME"
        printf '%s' "$cur" | jq --slurpfile d "$TMPD/put.data" \
            "($JQ_UNWRAP) | .data = ((.data // {}) * \$d[0])" > "$TMPD/put.entry" \
            || die local-io "cannot merge the data object into the stored entry"
        api_put "/api/v1/vault/$VID/entry/$eid" "$(cat "$TMPD/put.entry")" >/dev/null
        printf 'updated %s (%s)\n' "${FOLDER//\\//}/$ENTRY_NAME" "$ESUBTYPE" >&2
        emit_report true ok "updated ${FOLDER//\\//}/$ENTRY_NAME" \
            "action=updated" "folder=${FOLDER//\\//}" "entry=$ENTRY_NAME" "subtype=$ESUBTYPE"
    else
        jq -n --arg n "$ENTRY_NAME" --arg p "$FOLDER" --arg t "$ESUBTYPE" \
              --arg d "$PUT_DESCRIPTION" --slurpfile data "$TMPD/put.data" \
            '{name:$n, path:$p, type:"Credential", subType:$t, description:$d, data:$data[0]}' \
            > "$TMPD/put.entry" || die local-io "cannot build the entry body"
        # NOT retried: creation is not repeatable (see api_post).
        api_post "/api/v1/vault/$VID/entry" "$(cat "$TMPD/put.entry")" >/dev/null
        printf 'created %s (%s)\n' "${FOLDER//\\//}/$ENTRY_NAME" "$ESUBTYPE" >&2
        emit_report true ok "created ${FOLDER//\\//}/$ENTRY_NAME" \
            "action=created" "folder=${FOLDER//\\//}" "entry=$ENTRY_NAME" "subtype=$ESUBTYPE"
    fi
    exit 0
fi

# The server's path filter is an unanchored prefix, so re-filter to the exact
# folder or a true descendant of it.
entries="$(fetch_pages "/api/v1/vault/$VID/entry" "path=$(urlenc "$FOLDER")" \
    | jq -c --arg p "$FOLDER" 'select(.path == $p or (.path | startswith($p + "\\")))')"
if [ -z "$entries" ]; then
    vault_blame
    die folder-not-found "folder \"${FOLDER//\\//}\" in vault \"${VAULT:-$VID}\" is empty or does not exist" "folder=${FOLDER//\\//}"
fi

# A folder's own entry reports its path as itself, so listing k8s-secrets\dev
# always returns the dev folder entry. It is not content; drop it.
entries="$(printf '%s\n' "$entries" | jq -c 'select(.type != "Folder")')"

# ---- json -----------------------------------------------------------------
# The folder's entries as raw JSON lines — or, with a name, that ONE entry in
# full, secret values included. For scripts; -list is the human view.
if [ "$MODE" = json ]; then
    if [ -n "$ENTRY_NAME" ]; then
        eid="$(printf '%s\n' "$entries" | jq -r --arg p "$FOLDER" --arg n "$ENTRY_NAME" \
                'select(.path==$p and .name==$n)|.id' | head -1)"
        [ -n "$eid" ] || die entry-not-found "no entry \"$ENTRY_NAME\" in \"${FOLDER//\\//}\"" "entry=$ENTRY_NAME"
        api_get "/api/v1/vault/$VID/entry/$eid" \
            | jq "$JQ_UNWRAP"
    else
        printf '%s\n' "$entries"
    fi
    emit_report true ok "entry JSON emitted" "folder=${FOLDER//\\//}" "entry=$ENTRY_NAME"
    exit 0
fi

# ---- attachments ----------------------------------------------------------
# How this endpoint pair actually behaves — and why it is not what go-dvls
# implies — is measured and written up in dvls-rest-api.md, "Documents — the
# undocumented half". The two consequences that shape the code here:
#
#   bytes go to /api/attachment/{id}/document and come back from the SAME
#   place. /api/connections/{entryId}/document is a different storage slot
#   that this upload never fills, and it answers HTTP 200 with an error
#   envelope — which is why error_envelope_file exists below.
#
#   attachments are fetched for EVERY entry, not just Document ones, because
#   DVLS hangs them off any entry: the web UI shows an Attachments tab on
#   ordinary credential entries too.

# The 4th field is who last changed the attachment and when, as DVLS itself
# records it. Reported on export so it is obvious when the stored copy is not
# the one this tool last uploaded — a colleague editing a kubeconfig in the
# web UI is legitimate, but you want to know before building a cluster with it.
#
# Deliberately NOT a checksum of our own. One was tried and removed: a digest
# this tool writes beside bytes this tool wrote is self-attested, proves
# nothing a corrupting server could not also fake, and — because a UI edit is
# a perfectly legal operation — turns correct behaviour into a failure that
# has to be cleared by hand. The server's own audit fields answer the same
# question without any of that.
# JQ_ATT_ROWS — an attachment listing as shell assignments, one line each.
#
# The file name and the audit user are server-supplied, which is why they used
# to be carried base64-encoded: a tab in a name would shift every following
# field and a newline would split one record into two that both look valid.
# @sh solves the same problem without a decode step — it quotes for the shell,
# so a name containing anything at all survives eval intact, and the two
# base64 processes per attachment are gone along with the trailing-newline
# dance that decoding one needed.
#
# The audit fields say who last changed the stored copy. Informational: a
# colleague editing a kubeconfig in the web UI is legitimate, but you want to
# know before building a cluster with it. Deliberately NOT a checksum of our
# own — one was tried and removed, being self-attested, unable to prove
# anything a corrupting server could not also fake, and turning a legal UI edit
# into a failure that had to be cleared by hand.
JQ_ATT_ROWS='.data // [] | .[] |
    "A_ID=\((.idString // .id // "")|@sh) A_NAME=\((.filename // "")|@sh)"
  + " A_SIZE=\((.size // 0)|tostring|@sh) A_MODUSER=\((.modifiedUsername // "")|@sh)"'


# list_exports <entry-name> <subtype> — the "EXPORTS AS" cell for a Credential.
# Uses the same varname/shout as the export does, because a listing that
# advertises a different variable from the one the export writes is worse than
# no listing at all.
list_exports() {
    jq -rn "$JQ_LIB"'
        $n as $name | $s as $sub |
        if single_valued($sub) then "$" + varname($name; $sub; "")
        else "$" + ($name|shout) + "_*" end' --arg n "$1" --arg s "$2"
}

# JQ_COMPOSE — the whole env file, from every credential entry at once.
#
# Input is the slurped array of {name, path, entry} objects the export cached
# during its preflight. Output is:
#
#   line 1     the variable count, or "!err<TAB>message"
#   line 2..   the file itself
#
# Under -skip-duplicates a variable two entries both produce is not an error
# but is left out entirely — picking one would be a guess — and named at the
# end on a "# skipped-duplicate<TAB>VAR<TAB>path<TAB>path..." comment line. It
# rides inside the file so a consumer can still refuse when the ambiguous
# variable is one it actually needs.
#
# The count rides on line 1 so that composing and counting are one pass; the
# error rides there too so that the wording stays exactly what it always was,
# rather than becoming whatever jq prints when a program calls error().
#
# This replaced a bash loop that cost roughly five processes PER VARIABLE —
# a jq to list the fields, a base64 to carry each value, two tr to build each
# name and a sed to quote it. It also means no secret value is ever held in a
# shell variable: the bytes go response -> jq -> 0600 file.
#
# Ordering is jq sort_by, which is codepoint order. The old `printf | sort`
# was LOCALE-collated, so the same vault composed a differently-ordered file
# depending on who ran the export; this is byte-reproducible and equal to
# LC_ALL=C sort.
JQ_COMPOSE='
[ .[] as $e
  | ($e.entry.subType // null) as $s
  | [ fields($s; $e.entry.data // {}) ] as $fs
  | if ($fs|length) == 1 and ($fs[0]|has("unsupported"))
    then {reason: "unsupported-subtype", err: "entry \"\($e.name)\": unsupported credential subtype \"\($s)\""}
    else $fs[] | {var: varname($e.name; $s; .field), value: .value, path: $e.path}
    end ] as $rows
| ([ $rows[] | select(has("err")) ]) as $errs
| if ($errs|length) > 0 then "!err\t" + $errs[0].reason + "\t" + $errs[0].err
  else
    ([ $rows[] | select(has("var")) ] | group_by(.var) | map(select(length > 1))) as $dups
    | if ($dups|length) > 0 and $skipdup != "1" then
        $dups[0] as $d
        | "!err\tduplicate-variable\t$\($d[0].var) is produced by two entries — \($d[0].path|slash) and \($d[1].path|slash). Export one leaf folder rather than a parent that contains both, or pass -skip-duplicates to leave it out."
      else
        ($dups | map({key: .[0].var, value: true}) | from_entries) as $dupset
        | [ $rows[] | select($dupset[.var] | not) ] as $keep
        | "\($keep|length)",
          (if ($keep|length) > 0 then
             "# Generated by dvls-cli.sh. Do not edit: the vault is authoritative.",
             ($keep | sort_by(.var)[] | "export \(.var)=\(.value|@sh)")
           else empty end),
          ($dups | sort_by(.[0].var)[]
             | "# skipped-duplicate\t\(.[0].var)\t" + (map(.path|slash) | join("\t")))
      end
  end'

# An error envelope answered with HTTP 200 is not file content. DVLS does
# exactly this on /api/connections/{id}/document, and a client that writes the
# body out lands "Index was outside the bounds of the array." inside a
# kubeconfig, 0600 and looking entirely plausible. Only a small body starting
# with '{' is inspected, and it must carry BOTH a non-success result and a
# message — a real Talos bundle or kubeconfig is neither shaped like that nor
# that small.
ENV_RESULT=""
error_envelope_file() {
    ENV_RESULT=""
    local sz r
    sz="$(wc -c < "$1")"
    [ "$sz" -gt 0 ] && [ "$sz" -le 4096 ] || return 1
    [ "$(head -c 1 "$1")" = "{" ] || return 1
    r="$(jq -r 'if type=="object" and has("result") and (has("message") or has("errorMessage"))
                then .result else empty end' < "$1" 2>/dev/null)"
    [ -n "$r" ] && [ "$r" != 1 ] || return 1
    ENV_RESULT="$r"
    return 0
}

# fetch_document <attachment-id> <destination> <label> — bytes, not JSON.
#
# umask 077 inside the subshell: curl creates the destination itself, and
# without it the file is born 0644 and the secret is world-readable for as
# long as the transfer takes. Everything downstream (mv into place) preserves
# the mode it was created with.
FETCH_STATUS=""
_fetch_doc_once() {
    local code
    code="$(umask 077; "${CURL[@]}" -H @"$AUTH_FILE" -H 'Content-Type: application/json' \
              -o "$2" -w '%{http_code}' "$SERVER/api/attachment/$1/document" 2>"$TMPD/curl.err")" || {
        FETCH_STATUS="000"; return 2
    }
    FETCH_STATUS="$code"
    case "$code" in
        2*) ;;
        *)  transient "$code" && return 2; return 1 ;;
    esac
    if error_envelope_file "$2"; then FETCH_STATUS="result:$ENV_RESULT"; return 1; fi
    return 0
}
fetch_document() { retry "$3" _fetch_doc_once "$1" "$2"; }

# upload_bytes <attachment-id> <file> <content-type> -> body in $UP_BODY,
# outcome in $UP_STATUS.
#
# Retried: the bytes go to an attachment id that already exists, so repeating
# the request replaces the same bytes rather than adding a second copy. That is
# NOT true of the entry creation two steps earlier, which is why the two are
# different calls with different rules and not one convenience wrapper.
#
# The caller decides what a failure means — the same transport error is
# "replacing X failed" for an attachment that already held bytes and "X failed,
# entry now has no payload" for one that does not.
UP_BODY=""; UP_STATUS=""
_upload_bytes_once() {   # <attachment-id> <file> <content-type>
    UP_BODY="$("${CURL[@]}" -X POST -H @"$AUTH_FILE" -H "Content-Type: $3" \
                 -w $'\n%{http_code}' --data-binary "@$2" \
                 "$SERVER/api/attachment/$1/document" 2>"$TMPD/curl.err")" || {
        UP_STATUS="000"; UP_BODY=""; return 2
    }
    UP_STATUS="${UP_BODY##*$'\n'}"; UP_BODY="${UP_BODY%$'\n'*}"
    case "$UP_STATUS" in 2*) return 0 ;; esac
    transient "$UP_STATUS" && return 2
    return 1
}
upload_bytes() { retry "upload of ${2##*/}" _upload_bytes_once "$1" "$2" "$3"; }

# verify_upload <attachment-id> <local-file> <display-name> <entry-id>
#
# Reads the bytes back and compares checksums. "result": 1 means the server
# ACCEPTED the request, not that the payload landed intact — and this API has
# already been caught storing a file that could not be read back at all, while
# reporting success and showing a size in the UI. A secret that is silently
# truncated is worse than one that failed to upload, because nothing tells you
# until a cluster will not come up.
verify_upload() {
    local aid="$1" src="$2" name="$3" eid="$4" tmp want got
    tmp="$TMPD/verify.bytes"
    if ! fetch_document "$aid" "$tmp" "read-back of $name"; then
        rm -f "$tmp"
        die upload-unverifiable "$name was uploaded but cannot be read back (entry $eid, $(denial_hint "$FETCH_STATUS")) — do not trust it" "file=$name"
    fi
    want="$(sha256sum < "$src" | cut -d' ' -f1)"
    got="$(sha256sum < "$tmp" | cut -d' ' -f1)"
    rm -f "$tmp"
    if [ "$want" != "$got" ]; then
        die upload-corrupted "$name did NOT survive the upload (entry $eid): sent sha256 $want, stored $got" "file=$name"
    fi
}

# Create at 0600 from the start, then write.
write_secret_file() {  # write_secret_file <path>  (content on stdin)
    local p="$1"
    rm -f -- "$p"
    (umask 077; cat > "$p")
}

safe_name() {  # reject a server-supplied name that is not a plain file name
    # No NUL check: a bash variable cannot hold one, and writing the pattern
    # anyway ($'\0' expands to the empty string) turns the case into "**",
    # which matches every name and rejects all of them.
    case "$1" in ""|.|..|*/*|*\\*) return 1 ;; esac
    return 0
}

# ENTRY_ROWS — every entry projected to shell assignments, in ONE parse for the
# whole run.
#
# This started as three to six jq processes per entry, and the entry stream is
# walked as many as three times: by -list, by the import target map, and by
# both halves of the export. Even at one parse per entry that was sixteen
# processes for an eight-entry folder, all of them decoding objects that had
# already been decoded. Now it is one, and the loops below are plain iteration
# over an array with eval — a builtin, so a pass costs nothing at all.
#
# @sh quotes for the shell exactly the way the composed env file does, so eval
# is safe on it. //"" is not cosmetic: @sh renders a JSON null as the bare word
# null, which would arrive as the four-character string "null".
JQ_ENTRY_ROW='"E_ID=\(.id//""|@sh) E_NAME=\(.name//""|@sh)"
    + " E_TYPE=\(.type//""|@sh) E_SUB=\(.subType//""|@sh) E_PATH=\(.path//""|@sh)"'
mapfile -t ENTRY_ROWS < <(printf '%s\n' "$entries" | jq -r "$JQ_ENTRY_ROW")

# ---- list -----------------------------------------------------------------

if [ "$MODE" = list ]; then
    printf '%-34s %-30s %-24s %s\n' PATH NAME TYPE "EXPORTS AS"
    listed=0; list_denied_json=()
    for row in "${ENTRY_ROWS[@]}"; do
        eval "$row"
        # Values are never fetched here; the listing alone shows which
        # variables an entry will contribute. A denial is reported in place
        # rather than being fatal: -list is the natural way to find out how
        # far a fresh API identity actually reaches, so it must survive the
        # answer "not very".
        att=""; att_denied=""
        if api_soft "/api/attachment/$E_ID" "$JQ_ATT_ROWS"; then
            while IFS= read -r arow; do
                [ -n "$arow" ] || continue
                eval "$arow"
                att="${att:+$att, }$A_NAME"
            done <<< "$SOFT_OUT"
        else
            att_denied="(denied: $(denial_hint "$SOFT_STATUS" "$SOFT_BODY"))"
            list_denied_json+=("$(jq -nc --arg e "$E_NAME" --arg r "$(reason_for "$SOFT_STATUS")" --arg h "$SOFT_STATUS" \
                '{entry:$e, stage:"attachments", reason:$r, http:$h}')")
        fi
        if [ -n "$att_denied" ]; then exports="$att_denied"
        elif [ -n "$att" ]; then exports="$att"
        elif [ "$E_TYPE" = Credential ]; then exports="$(list_exports "$E_NAME" "$E_SUB")"
        else exports="-"; fi
        printf '%-34s %-30s %-24s %s\n' "${E_PATH//\\//}" "$E_NAME" "$E_TYPE/$E_SUB" "$exports"
        listed=$((listed + 1))
    done
    # The denials here are deliberately NOT fatal — finding out how far an
    # identity reaches is what -list is for. They still belong in the report,
    # because prose in a table is the only place they exist otherwise.
    emit_report true ok "listed $listed entries" "folder=${FOLDER//\\//}" \
        "count_json=$listed" "denied_json=$(json_array "${list_denied_json[@]}")"
    exit 0
fi

# ---- import ---------------------------------------------------------------

if [ "$MODE" = import ]; then
    # ---- phase 1: check every file and resolve every target, before a single
    # byte is uploaded.
    #
    # Entry creation cannot be retried (partial/save ignores a supplied id
    # and duplicates), a Document entry cannot be updated, and deletion is not
    # something to count on — a signed-in user has it, an API key identity may
    # not. So anything a half-finished run creates may be litter nobody can
    # clear unattended. Everything knowable in advance is checked in advance.
    # Caller-supplied entry names, read before anything is uploaded so a
    # malformed map fails with nothing written. Read with IFS=$'\t' and two
    # fields, so a name may contain spaces; a name containing a TAB cannot be
    # expressed and is not worth the escaping.
    if [ -n "$TITLES_FILE" ]; then
        [ -r "$TITLES_FILE" ] || die local-io "cannot read -titles file \"$TITLES_FILE\""
        while IFS=$'\t' read -r _tf _tn; do
            [ -n "${_tf:-}" ] || continue
            [ -n "${_tn:-}" ] || die usage "-titles: no entry name for \"$_tf\""
            TITLE_OF[$_tf]="$_tn"
        done < "$TITLES_FILE"
    fi

    # WHICH files. The -<cluster> suffix is a selector, not a storage format:
    # it exists so one working tree holding several clusters' files can hand
    # this a directory and have the right ones picked. A caller that has
    # already staged exactly what it means to upload — a private temp
    # directory built one file at a time — has nothing to select, and the
    # suffix would only force it to rename secrets.yaml into something that
    # is not what the file is called. -as-is takes the directory at its word.
    #
    # It stays opt-in: silently uploading everything in a directory is the
    # wrong default for a caller that pointed at a working tree, where the
    # unmatched files are the whole reason the filter is there.
    shopt -s nullglob
    candidates=()
    for f in "$DIR"/*; do
        [ -f "$f" ] || continue
        b="${f##*/}"
        case "$b" in .*) continue ;; esac
        if [ "$AS_IS" = 1 ]; then
            candidates+=("$f")
        else
            case "$b" in *-"$CLUSTER"|*-"$CLUSTER".env) candidates+=("$f") ;; esac
        fi
    done
    shopt -u nullglob

    files=(); fail_reset; declare -A SIZE_OF=()
    for f in "${candidates[@]}"; do
        b="${f##*/}"
        # The env file is composed FROM credential entries; pushing it back as
        # a document would create a flattened second copy that External
        # Secrets cannot see and nobody rotates. It is the normal contents of
        # an export directory, so it is skipped rather than fatal — the
        # documented round trip is export here, import the same directory.
        if [ "$b" = "$ENVFILE_NAME" ]; then
            printf 'note: skipping %s — it is composed from this folder'"'"'s Credential entries; edit those in DVLS instead\n' "$b" >&2
            continue
        fi
        if [ ! -r "$f" ]; then
            fail_add "$b — cannot be read" \
                     "$(jq -nc --arg f "$b" '{file:$f, reason:"unreadable-file"}')"
            continue
        fi
        # Measured once, here, and remembered for phase 2 — the upload used to
        # ask again for a number the preflight had already established.
        sz="$(wc -c < "$f")"
        SIZE_OF[$f]="$sz"
        # An empty file is never a secret. Uploading one replaces the vault's
        # copy with nothing and passes verification (empty matches empty),
        # which is how a generator that died halfway silently destroys the
        # only good copy of a kubeconfig.
        if [ "$sz" -le 0 ]; then
            fail_add "$b — is empty (0 bytes); refusing to replace a stored secret with nothing" \
                     "$(jq -nc --arg f "$b" '{file:$f, reason:"empty-source-file"}')"
            continue
        fi
        files+=("$f")
    done

    if fail_any; then
        fail_abort files-unusable \
            "$(printf 'error: %s of the files for cluster "%s" cannot be uploaded:' "$(fail_count)" "$CLUSTER")" \
            "$(printf '\nNothing was uploaded.')" \
            "$(fail_count) of the files for cluster \"$CLUSTER\" cannot be uploaded" \
            "cluster=$CLUSTER"
    fi
    if [ "$AS_IS" = 1 ]; then
        [ "${#files[@]}" -gt 0 ] || die no-matching-files "no files in \"$DIR\" (-as-is uploads every file there; it holds none)"
    else
        [ "${#files[@]}" -gt 0 ] || die no-matching-files "no files for cluster \"$CLUSTER\" in \"$DIR\" (expecting names ending in -$CLUSTER or -$CLUSTER.env; to upload them under their own names instead, pass -as-is)"
    fi

    # Where does each name already live? Built ONCE — the previous shape
    # re-listed every entry's attachments for every file, which is
    # files×entries requests to answer one question.
    #
    # Only the target folder itself, never a descendant: a kubeconfig-dev
    # archived under k8s-secrets\dev\old is a different object, and
    # "updating" it instead of writing to dev is silent misfiling.
    declare -A AID_OF=() EID_OF=() ASIZE_OF=() OWNER_OF=()
    fail_reset
    for row in "${ENTRY_ROWS[@]}"; do
        eval "$row"
        [ "$E_PATH" = "$FOLDER" ] || continue
        # api_soft, not api_get: a denial here used to be fatal on the FIRST
        # entry, so an identity scoped to less than the folder learned about
        # one entry per run — on the side that writes, which is the side with
        # no undo. It also asked once per entry when the session had expired,
        # which api_soft now stops at the first.
        #
        # Still fatal, just fully reported: without every attachment name this
        # cannot tell create from update, and guessing risks a second entry
        # nobody can delete.
        if ! api_soft "/api/attachment/$E_ID" "$JQ_ATT_ROWS"; then
            fail_add "$E_NAME — attachments: $(denial_hint "$SOFT_STATUS" "$SOFT_BODY")" \
                     "$(jq -nc --arg e "$E_NAME" --arg r "$(reason_for "$SOFT_STATUS")" --arg h "$SOFT_STATUS" \
                         '{entry:$e, stage:"attachments", reason:$r, http:$h}')"
            continue
        fi
        while IFS= read -r arow; do
            [ -n "$arow" ] || continue
            eval "$arow"
            if [ -n "${AID_OF[$A_NAME]:-}" ] && [ "${EID_OF[$A_NAME]}" != "$E_ID" ]; then
                die duplicate-filename "\"$A_NAME\" is attached to two entries in \"${FOLDER//\\//}\" — \"${OWNER_OF[$A_NAME]}\" and \"$E_NAME\". Which one an import should update is ambiguous; remove one in DVLS." "file=$A_NAME"
            fi
            AID_OF[$A_NAME]="$A_ID"; EID_OF[$A_NAME]="$E_ID"; ASIZE_OF[$A_NAME]="$A_SIZE"; OWNER_OF[$A_NAME]="$E_NAME"
        done <<< "$SOFT_OUT"
    done
    if fail_any; then
        fail_abort entries-unreadable \
            "$(printf 'error: %s of the entries in "%s" cannot be read:' "$(fail_count)" "${FOLDER//\\//}")" \
            "$(printf '\nNothing was uploaded. Without every attachment name this cannot tell\na new file from one already stored — ask for read access to\n"%s" and run again.' "${FOLDER//\\//}")" \
            "$(fail_count) of the entries in \"${FOLDER//\\//}\" cannot be read" \
            "folder=${FOLDER//\\//}"
    fi

    # ---- phase 2: upload
    for f in "${files[@]}"; do
        b="${f##*/}"
        size="${SIZE_OF[$f]}"

        # Is this file already here? Then EDIT it rather than adding a second
        # copy. Verified against DVLS 2026.2.14.0: re-saving the attachment
        # with its id set updates the metadata in place, and re-posting to
        # the same attachment id replaces the bytes. No delete right is
        # needed for either — which matters, because an identity scoped to
        # add/edit is the right shape for automation.
        existing_aid="${AID_OF[$b]:-}"; existing_eid="${EID_OF[$b]:-}"

        # tr is the portable NUL test: grep cannot match a NUL byte.
        if [ "$(tr -d '\0' < "$f" | wc -c)" -ne "$size" ]; then ct="application/octet-stream"
        else ct="text/plain; charset=utf-8"; fi

        if [ -n "$existing_aid" ]; then
            # The stored size is refreshed by this very save, so it is only
            # stale for attachments somebody else wrote — worth a note, never
            # a refusal: a legitimately shorter kubeconfig is ordinary.
            old="${ASIZE_OF[$b]:-0}"
            if [ "$old" -gt 0 ] && [ $((size * 2)) -lt "$old" ]; then
                printf 'note: %s is %s bytes, replacing a stored %s — much smaller; check this is intended\n' \
                    "$b" "$size" "$old" >&2
            fi
            # description:"" clears the sha256 an earlier version of this tool
            # wrote here. It was self-attested and a legitimate UI edit
            # invalidated it, so it is not maintained any more.
            meta="$(jq -n --arg i "$existing_aid" --arg c "$existing_eid" --arg fn "$b" --argjson sz "$size" \
                      '{id:$i, idString:$i, connectionID:$c, filename:$fn, title:$fn,
                        description:"", size:$sz, isPrivate:false}')"
            api_post '/api/attachment/save?=&private=false&useSensitiveMode=true' "$meta" repeatable >/dev/null
            upload_bytes "$existing_aid" "$f" "$ct" \
                || die upload-failed "replacing $b failed: $(denial_hint "$UP_STATUS" "$UP_BODY")" "file=$b" "http=$UP_STATUS"
            r="$(envelope_result "$UP_BODY")"
            [ -z "$r" ] || [ "$r" = 1 ] || die server-refused "replacing $b refused: result $r $(result_name "$r")" "file=$b"
            verify_upload "$existing_aid" "$f" "$b" "$existing_eid"
            printf '  %s (%s bytes) -> updated %s (verified)\n' "$b" "$size" "$existing_eid" >&2
            continue
        fi

        # The entry NAME, and it is permanent: a Document entry rejects every
        # edit after creation (v1 PUT answers 422, partial/save duplicates), so
        # there is no renaming a wrong one — only a second entry beside it that
        # nobody can delete. It therefore says nothing it cannot know. It used
        # to name the platform ("… for Hetzner $CLUSTER cluster") and that was
        # wrong the moment a second repo used this client: k8s-onprem-talos
        # stores an on-prem cluster's CA through the very same code path, and
        # the label would have been baked in, unfixably, as Hetzner. The vault
        # folder and the cluster name already say where a cluster lives.
        # The entry NAME, and it is permanent: a Document entry rejects every
        # edit after creation (v1 PUT answers 422, partial/save duplicates), so
        # there is no renaming a wrong one — only a second entry beside it that
        # nobody can delete.
        #
        # A caller that knows what its files ARE says so through -titles; this
        # client does not, and must not start guessing from file names. The
        # three patterns below are the legacy of when it did, kept only so the
        # names already in the vault stay reproducible.
        title="${TITLE_OF[$b]:-}"
        if [ -z "$title" ]; then
            title="$b for cluster $CLUSTER"
            case "$b" in
                kubeconfig-*)     title="kubectl config for $CLUSTER cluster" ;;
                talosconfig-*)    title="Talos OS config for $CLUSTER cluster" ;;
                talos-secrets-*)  title="Talos secrets bundle for $CLUSTER cluster" ;;
            esac
        fi

        # 1/3: the entry. Every constant in this body is measured, and
        # dvls-rest-api.md, "Documents — the undocumented half", says which
        # and why. Do not tidy any of them away: dataMode 3 is the difference
        # between a clean entry and a permanent red "The file was not saved in
        # the database" banner on a file that is perfectly intact, and dropping
        # the password object makes the save answer "Object reference not set
        # to an instance of an object."
        #
        # NOT retried, at any level: partial/save ignores a supplied id and
        # creates a new entry every time. tests/mock.sh proves it by performing
        # the save and then losing the answer.
        entry_body="$(jq -n --arg v "$VID" --arg n "$title" --arg g "$FOLDER" --arg fn "$b" '{
            repositoryId:$v, name:$n, group:$g, connectionType:45, connectionSubType:"Certificate",
            data:{dataMode:3, fileName:$fn, type:"Certificate",
                  useWebDefaultCredentials:false,
                  password:{hasSensitiveData:true, sensitiveData:""}}}')"
        eid="$(api_post /api/connections/partial/save "$entry_body" | jq -r '.id // .data.id // empty')"
        [ -n "$eid" ] || die id-missing "document entry was saved but no id came back"

        # 2/3: attachment metadata. The query string is verbatim from go-dvls,
        # empty leading parameter and all. isPrivate is false here where
        # go-dvls hardcodes true — it contradicts its own private=false query
        # parameter, and a private attachment is invisible to every other
        # identity.
        meta="$(jq -n --arg c "$eid" --arg fn "$b" --argjson sz "$size" \
                  '{connectionID:$c, filename:$fn, title:$fn, size:$sz, isPrivate:false}')"
        aid="$(api_post '/api/attachment/save?=&private=false&useSensitiveMode=true' "$meta" | jq -r '.id // .data.id // empty')"
        [ -n "$aid" ] || die id-missing "attachment metadata saved but no id came back (entry $eid now has no payload)"

        # 3/3: the bytes.
        upload_bytes "$aid" "$f" "$ct" \
            || die upload-failed "uploading $b failed: $(denial_hint "$UP_STATUS" "$UP_BODY") (entry $eid now has no payload)" "file=$b" "http=$UP_STATUS"
        r="$(envelope_result "$UP_BODY")"
        [ -z "$r" ] || [ "$r" = 1 ] || die server-refused "uploading $b refused: result $r $(result_name "$r") (entry $eid now has no payload)" "file=$b"
        verify_upload "$aid" "$f" "$b" "$eid"

        printf '  %s (%s bytes) -> %s (verified)\n' "$b" "$size" "$eid" >&2
    done
    emit_report true ok "${#files[@]} file(s) uploaded and verified" \
        "folder=${FOLDER//\\//}" "cluster=$CLUSTER" "count_json=${#files[@]}"
    exit 0
fi

# ---- export ---------------------------------------------------------------

# ---- phase 1: prove we can read everything, before writing anything -------
#
# An identity can list a folder and still be denied the entries inside it —
# that is what a too-narrow scope looks like from here, and it is the most
# likely way this tool meets a fresh API key. Fetching as we go would write
# some files, fail partway, and leave a directory that looks like a successful
# export minus whatever was unreadable.
#
# So: fetch every entry's metadata first, collect EVERY denial, and refuse to
# write anything unless the whole folder is readable. Results are cached, so
# this costs no extra requests — only their order changes.
declare -A ATT_OF=() FULL_OF=()
fail_reset

for row in "${ENTRY_ROWS[@]}"; do
    eval "$row"

    if api_soft "/api/attachment/$E_ID" "$JQ_ATT_ROWS"; then
        ATT_OF[$E_ID]="$SOFT_OUT"
    else
        fail_add "$E_NAME — attachments: $(denial_hint "$SOFT_STATUS" "$SOFT_BODY")" \
                 "$(jq -nc --arg e "$E_NAME" --arg r "$(reason_for "$SOFT_STATUS")" --arg h "$SOFT_STATUS" \
                     '{entry:$e, stage:"attachments", reason:$r, http:$h}')"
        continue
    fi

    if [ "$E_TYPE" = Credential ] && [ "$NO_ENV" != 1 ]; then
        # Wrapped with the name and path HERE, in the parse that checks the
        # envelope anyway, so the write pass can hand the whole set to one jq
        # without touching a single value itself.
        if api_soft "/api/v1/vault/$VID/entry/$E_ID" \
               "{name:\$n, path:\$p, entry:($JQ_UNWRAP)}" --arg n "$E_NAME" --arg p "$E_PATH"; then
            FULL_OF[$E_ID]="$SOFT_OUT"
        else
            fail_add "$E_NAME — secret values: $(denial_hint "$SOFT_STATUS" "$SOFT_BODY")" \
                     "$(jq -nc --arg e "$E_NAME" --arg r "$(reason_for "$SOFT_STATUS")" --arg h "$SOFT_STATUS" \
                         '{entry:$e, stage:"secret-values", reason:$r, http:$h}')"
        fi
    fi
done

if fail_any; then
    fail_abort entries-unreadable \
        "$(printf 'error: %s of the entries in "%s" cannot be read:' "$(fail_count)" "${FOLDER//\\//}")" \
        "$(printf '\nNothing was written. This is almost always the API identity being\nscoped to less than the folder it can list — ask for read access to\n"%s" and run again.' "${FOLDER//\\//}")" \
        "$(fail_count) of the entries in \"${FOLDER//\\//}\" cannot be read" \
        "folder=${FOLDER//\\//}"
fi

# ---- phase 2: write -------------------------------------------------------
#
# Into a staging directory first, and into place only once everything has
# arrived. Phase 1 proves the METADATA is readable; the bytes are still ahead,
# and a document that 403s on its payload halfway through would otherwise
# leave the destination holding a mix of this run's files and the last one's —
# which is exactly the "looks like a successful export" state the two-phase
# design exists to prevent.

mkdir -p "$DIR" || die local-io "cannot create \"$DIR\""
STAGE="$(mktemp -d "$DIR/.dvls-stage.XXXXXX")" || die local-io "cannot create a staging directory in \"$DIR\""
written=0; NVARS=0
declare -A FILE_FROM=()
skipped=()

for row in "${ENTRY_ROWS[@]}"; do
    eval "$row"

    had_attachment=0
    while IFS= read -r arow; do
        [ -n "$arow" ] || continue
        eval "$arow"
        safe_name "$A_NAME" || die attachment-name-unsafe "entry \"$E_NAME\" has an attachment with an unusable file name \"$A_NAME\"" "entry=$E_NAME"
        # Two entries offering the same file name silently overwrote each
        # other here, with both counted as written. Same cause as a duplicate
        # variable name, same answer: name both paths and let the caller pick
        # a narrower folder.
        if [ -n "${FILE_FROM[$A_NAME]:-}" ]; then
            die duplicate-filename "\"$A_NAME\" is provided by two entries — ${FILE_FROM[$A_NAME]//\\//} and ${E_PATH//\\//}. Export one leaf folder rather than a parent that contains both." "file=$A_NAME"
        fi
        FILE_FROM[$A_NAME]="$E_PATH"
        if ! fetch_document "$A_ID" "$STAGE/$A_NAME" "fetch of $A_NAME"; then
            die attachment-unreadable "cannot fetch attachment \"$A_NAME\" of \"$E_NAME\": $(denial_hint "$FETCH_STATUS")" "file=$A_NAME" "http=$FETCH_STATUS"
        fi
        got="$(wc -c < "$STAGE/$A_NAME")"
        # A size mismatch is reported, not fatal. DVLS keeps the attachment's
        # size in metadata that an in-place byte overwrite does NOT refresh,
        # so a stale listing is normal and says nothing about the transfer.
        # An empty body, on the other hand, is always wrong.
        if [ "$got" != "$A_SIZE" ]; then
            printf 'note: %s: listing says %s bytes, %s arrived (stale metadata)\n' "$A_NAME" "$A_SIZE" "$got" >&2
        fi
        if [ "$got" -eq 0 ]; then
            die attachment-empty "attachment \"$A_NAME\" of \"$E_NAME\" came back empty" "file=$A_NAME"
        fi
        # Who touched it last, straight from DVLS's own audit fields.
        if [ -n "$A_MODUSER" ]; then
            printf '  %s (%s bytes, last changed by %s)\n' "$A_NAME" "$got" "$A_MODUSER" >&2
        else
            printf '  %s (%s bytes)\n' "$A_NAME" "$got" >&2
        fi
        written=$((written + 1)); had_attachment=1
    done <<< "${ATT_OF[$E_ID]:-}"

    if [ "$E_TYPE" = Credential ]; then
        [ "$NO_ENV" = 1 ] && continue
        # Fetched during preflight; the listing never carries secret values.
        # Nothing is decoded, named or quoted here — the whole set goes to one
        # jq below, so this loop never touches a secret at all. printf is a
        # builtin, so collecting them costs no process.
        full="${FULL_OF[$E_ID]:-}"
        [ -n "$full" ] || die internal "internal: no cached entry for \"$E_NAME\""
        printf '%s\n' "$full" >> "$TMPD/creds.jsonl"
        continue
    fi

    [ "$had_attachment" = 1 ] && continue
    skipped+=("$E_NAME ($E_TYPE/$E_SUB)")
done

if [ -s "$TMPD/creds.jsonl" ]; then
    envfile="$ENVFILE_NAME"
    (umask 077; jq -rs --arg skipdup "$SKIP_DUPLICATES" "$JQ_LIB$JQ_COMPOSE" \
        < "$TMPD/creds.jsonl" > "$TMPD/env.out") \
        || die local-io "cannot compose $envfile"
    # Line 1 is the count, or the error the composer wants reported verbatim.
    IFS= read -r first < "$TMPD/env.out"
    case "$first" in
        "!err"*) rest="${first#*$'\t'}"; die "${rest%%$'\t'*}" "${rest#*$'\t'}" ;;
    esac
    if [ "$first" -gt 0 ]; then
        tail -n +2 "$TMPD/env.out" | write_secret_file "$STAGE/$envfile" \
            || die local-io "cannot write $envfile"
        printf '  %s (%s variables)\n' "$envfile" "$first" >&2
        written=$((written + 1)); NVARS="$first"
    fi
    # sed, not a read loop over env.out: that would pull every secret value
    # through a shell variable just to find the comment lines.
    while IFS=$'\t' read -r var paths; do
        printf 'warning: $%s is produced by more than one entry (%s) — left out of %s\n' \
            "$var" "${paths//$'\t'/, }" "$envfile" >&2
    done < <(sed -n $'s/^# skipped-duplicate\t//p' "$TMPD/env.out")
fi

if [ "${#skipped[@]}" -gt 0 ]; then
    printf 'note: %s entries are neither a document nor a credential and were not exported:\n' "${#skipped[@]}" >&2
    printf '    %s\n' "${skipped[@]}" >&2
fi
[ "$written" -gt 0 ] || die nothing-exported "nothing exported from \"${FOLDER//\\//}\" — it holds no document or credential entries" "folder=${FOLDER//\\//}"

# Everything arrived. Only now does the destination change; a rename within
# one filesystem is atomic, so no reader ever sees a half-written secret.
shopt -s nullglob dotglob
for f in "$STAGE"/*; do
    mv -f "$f" "$DIR/${f##*/}" || die local-io "cannot move ${f##*/} into \"$DIR\""
done
shopt -u nullglob dotglob
rmdir "$STAGE" 2>/dev/null && STAGE=""

# Everything is on disk and verified. Say so in one line a caller can parse —
# "no envelope" would otherwise be indistinguishable from a crash.
emit_report true ok "exported $written item(s) from ${FOLDER//\\//}" \
    "folder=${FOLDER//\\//}" "cluster=$CLUSTER" "written_json=$written" \
    "variables_json=${NVARS:-0}"
