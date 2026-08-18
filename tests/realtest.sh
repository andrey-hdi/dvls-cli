#!/usr/bin/env bash
#
# realtest.sh - the only suite that talks to a real Devolutions Server.
#
# Everything else runs against a mock built from go-dvls's source, which means
# it can only be as right as our reading of that source. This suite settles
# the questions no amount of reading answers:
#
#   1. Does the v1 entry listing return DOCUMENT entries, and does the
#      attachment listing name their files? go-dvls cannot answer either — it
#      drops entry types it has no factory for, and has no attachment read
#      path at all. Settled on 2026-07-31: yes to both, and a Document
#      entry's data is EMPTY, so the attachment listing is the only source of
#      a file name. This suite is what keeps that true.
#   2. Does authentication work, and TLS?
#   3. Do the credential field names the server emits match the ones External
#      Secrets will publish?
#
# READ-ONLY by default. Writing to a shared corporate vault is opt-in, needs a
# scratch folder named explicitly, and is the only part that leaves a trace.
#
#   DVLS_SERVER_URL_REAL   e.g. https://gateway.hdi.at/dvls
#   DVLS_VAULT_REAL        vault name
#   DVLS_FOLDER_REAL       folder to read (a cluster folder)
#   DVLS_API_KEY, or a signed-in session (dvls-cli.sh -login)
#   DVLS_CA_BUNDLE         only behind TLS interception; gateway.hdi.at
#                          presents a public certificate and needs none
#   DVLS_REALTEST_WRITE    set to a scratch folder path to also test upload
set -uo pipefail
cd "$(dirname "$0")/.."
TMPDIR_T="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_T"' EXIT

# Capture the caller's real credentials BEFORE lib.sh is sourced. lib.sh
# exports the mock's fixture values under the same names, so sourcing first
# and unsetting afterwards would throw away exactly what this suite needs —
# and the failure looks like "no credentials set" when they plainly were.
_real_api_key="${DVLS_API_KEY:-}"
# No API key in the environment? Use the signed-in person's token. These
# suites are run by a human, and dvls-cli hands one out with -token.
if [ -z "$_real_api_key" ]; then
    _real_api_key="$("$(dirname "${BASH_SOURCE[0]}")/../dvls-cli.sh" -token 2>/dev/null || true)"
fi

# shellcheck source=lib.sh
. tests/lib.sh

# Now restore, so a genuinely missing credential still fails loudly rather
# than silently authenticating as the fixture.
unset DVLS_APP_KEY DVLS_APP_SECRET DVLS_VAULT DVLS_SERVER_URL
[ -n "$_real_api_key" ] && export DVLS_API_KEY="$_real_api_key"

[ -x "$DX" ] || { echo "not executable: $DX" >&2; exit 1; }

: "${DVLS_SERVER_URL_REAL:?set DVLS_SERVER_URL_REAL}"
: "${DVLS_VAULT_REAL:?set DVLS_VAULT_REAL}"
: "${DVLS_FOLDER_REAL:?set DVLS_FOLDER_REAL}"

export DVLS_SERVER_URL="$DVLS_SERVER_URL_REAL"
export DVLS_VAULT="$DVLS_VAULT_REAL"

if [ -z "${DVLS_API_KEY:-}" ]; then
    echo "no bearer token — run './dvls-cli.sh -login', or set DVLS_API_KEY" >&2
    exit 1
fi
if [ -z "${DVLS_CA_BUNDLE:-}" ] && [ -f /etc/pki/tls/certs/ca-bundle.crt ]; then
    export DVLS_CA_BUNDLE=/etc/pki/tls/certs/ca-bundle.crt
    note "using the system CA bundle ($DVLS_CA_BUNDLE)"
fi

# ---- reachability and TLS -------------------------------------------------

if listing="$("$DX" -list "$DVLS_FOLDER_REAL" 2>"$TMPDIR_T/list.err")"; then
    pass "authenticated and listed $DVLS_FOLDER_REAL over TLS"
else
    fail "cannot list $DVLS_FOLDER_REAL"
    sed 's/^/      /' "$TMPDIR_T/list.err"
    case "$(cat "$TMPDIR_T/list.err")" in
        *nknown*ssuer*|*ertificate*)
            note "TLS interception? point DVLS_CA_BUNDLE at the corporate roots" ;;
    esac
    exit 1
fi

printf '%s\n' "$listing" | sed 's/^/      /'

# ---- question 1: what does a document entry actually look like? -----------

if printf '%s\n' "$listing" | grep -qv '^NAME'; then
    types="$(printf '%s\n' "$listing" | awk 'NR>1 && $0 !~ /^ / {print $(NF-1)}' | sort -u | tr '\n' ' ')"
    note "entry type/subType values this server returns: $types"
fi

if printf '%s\n' "$listing" | grep -q 'Credential/'; then
    pass "the listing returns Credential entries"
else
    note "no Credential entries in this folder"
fi

# A Document entry's data is empty on the v1 API, so a file name in the last
# column can only have come from the attachment listing. That is the whole
# corrected read path, asserted in one line.
if printf '%s\n' "$listing" | awk 'NR>1 {print $NF}' | grep -qv '^\$\|^-$\|^EXPORTS$'; then
    pass "document entries are listed and the attachment listing names their files"
else
    note "no attachments in this folder — nothing to check the document path against"
fi

# ---- read it back ---------------------------------------------------------

# "Has entries" is not the same as "has anything to export". A folder can
# hold document entries with no attachment behind them — a URL-mode entry, or
# one whose upload failed — and exporting those yields nothing, correctly.
# This suite is read-only and has no business assuming somebody left usable
# content behind; integrity.sh is the one that creates what it needs.
#
# The last column of -list is the file name or $VARIABLE an entry contributes,
# and "-" when it contributes nothing.
if ! printf '%s\n' "$listing" | awk 'NR>1 && $NF != "-" && $NF != "" {found=1} END{exit !found}'; then
    skip "export ($DVLS_FOLDER_REAL holds nothing exportable — run integrity.sh to populate it)"
elif "$DX" "$DVLS_FOLDER_REAL" "$TMPDIR_T/out" >"$TMPDIR_T/export.log" 2>&1; then
    pass "export completed"
    ( cd "$TMPDIR_T/out" && ls -l | sed 's/^/      /' )
else
    fail "export failed"
    sed 's/^/      /' "$TMPDIR_T/export.log"
fi

# Values are never printed. Only the variable NAMES are, because those are
# what an ExternalSecret's remoteRef has to agree with.
envfile="$TMPDIR_T/out/credentials-${DVLS_FOLDER_REAL##*/}.env"
# shellcheck disable=SC2015
if [ -f "$envfile" ]; then
    names="$(grep -o '^export [A-Z0-9_]*' "$envfile" | cut -d' ' -f2 | tr '\n' ' ')"
    note "variables composed from this folder's Credential entries: $names"
fi

# ---- write, only when explicitly asked ------------------------------------

if [ -n "${DVLS_REALTEST_WRITE:-}" ]; then
    scratch="$TMPDIR_T/upload"
    cluster="${DVLS_REALTEST_WRITE##*/}"
    mkdir -p "$scratch"
    printf 'dvls-cli realtest payload\n' > "$scratch/realtest-probe-$cluster"
    if "$DX" -import "$DVLS_REALTEST_WRITE" "$scratch" >"$TMPDIR_T/upload.log" 2>&1; then
        pass "uploaded a document to $DVLS_REALTEST_WRITE"
        # Immediately re-run: the second pass must take the in-place update
        # path rather than creating a duplicate. This is the store-secrets.sh
        # case, and it is the one that needs no delete right.
        if "$DX" -import "$DVLS_REALTEST_WRITE" "$scratch" 2>&1 | grep -q updated; then
            pass "a second import updates in place instead of duplicating"
        else
            fail "a second import did not take the update path"
        fi
        note "still unverified: read it back AS A SECOND IDENTITY to confirm"
        note "the isPrivate=false divergence from go-dvls is the right call"
    else
        fail "upload to $DVLS_REALTEST_WRITE failed"
        sed 's/^/      /' "$TMPDIR_T/upload.log"
    fi
else
    skip "upload (set DVLS_REALTEST_WRITE=<scratch folder> to include it)"
fi

exit "$FAILED"
