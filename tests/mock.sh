#!/usr/bin/env bash
#
# mock.sh - everything dvls-cli does, against oracle/mockdvls.
#
# The fixture is built to punish the shortcuts: pagination that reports
# totalPage but not totalCount, an unanchored server-side path filter that
# leaks a neighbouring folder, a listing that omits secret values, a Document
# entry whose data is empty so only the attachment listing names its file, a
# Document entry with no attachment at all, and a 1 MiB payload.
set -uo pipefail
cd "$(dirname "$0")/.."
TMPDIR_T="$(mktemp -d)"
trap 'stop_mock; rm -rf "$TMPDIR_T"' EXIT
# shellcheck source=lib.sh
. tests/lib.sh
require_built

start_mock

out="$TMPDIR_T/out"

# ---- export ---------------------------------------------------------------

if "$DX" k8s-stg "$out" >"$TMPDIR_T/export.log" 2>&1; then
    pass "export succeeds"
else
    fail "export succeeds"
    sed 's/^/      /' "$TMPDIR_T/export.log"
fi

got="$(cd "$out" 2>/dev/null && ls | LC_ALL=C sort | tr '\n' ' ')"
expect_same "exports exactly the folder's file-shaped entries plus the env file" \
    "dvls-composed.env kubeconfig-k8s-stg talos-secrets-k8s-stg talosconfig-k8s-stg " "$got"

expect_same "document bytes survive verbatim" \
    "$(printf 'apiVersion: v1\nkind: Config\nclusters: []\n')" \
    "$(cat "$out/kubeconfig-k8s-stg")"

# The neighbouring folder k8s-stg-old is returned by the server's own filter.
# A client that trusts it writes a stale kubeconfig over the live one.
expect_absent "the unanchored server-side path filter is re-applied client-side" \
    "$got" "kubeconfig-k8s-stg-old"

# A Document entry with no attachment has nothing to fetch. A client that
# assumes every Document has bytes aborts the whole export here.
expect_absent "document entries with no attachment are skipped" "$got" "runbook"

# 1 MiB, covering the full byte range. This is where a client that buffers a
# response in a shell variable, or forgets to stream, falls over.
expect_same "a 1 MiB attachment survives byte-for-byte" \
    "1048576" "$(wc -c < "$out/talos-secrets-k8s-stg")"
expect_same "1 MiB payload content is correct" \
    "$(python3 -c "
import hashlib;print(hashlib.sha256(bytes((i*37+11)%256 for i in range(1<<20))).hexdigest())")" \
    "$(sha256sum "$out/talos-secrets-k8s-stg" | cut -d' ' -f1)"

# The trap: /api/connections/{id}/document is the endpoint go-dvls reads a
# document from, and the mock answers it with DVLS's real failure — HTTP 200
# carrying result 0. Everything above passing means nothing went near it.
note "document bytes came from the attachment endpoints, not /api/connections/{id}/document"

# ---- the composed env file ------------------------------------------------

env_body="$(cat "$out/dvls-composed.env")"

expect_contains "single-valued subtype gives a bare variable" \
    "$env_body" "export HETZNER_PROJECT_TOKEN='hcloud-token-value'"

# The ApiKey subtype carries two secrets, so both get a field suffix — and
# they keep go-dvls's field names (api-id/api-key), which is what External
# Secrets will publish as the keys of the generated Secret.
expect_contains "multi-field subtype suffixes each field (id)" \
    "$env_body" "export S3_API_ID='AKIAEXAMPLE'"
expect_contains "multi-field subtype suffixes each field (key)" \
    "$env_body" "export S3_API_KEY='s3cr3t/value+with=chars'"

# A value with a backtick or $ in it, sourced unquoted, is code execution as
# whoever ran the script.
sourced="$(set -a; . "$out/dvls-composed.env"; printf '%s' "$S3_API_KEY")"
expect_same "the file survives being sourced by bash" \
    's3cr3t/value+with=chars' "$sourced"

mode="$(stat -c '%a' "$out/dvls-composed.env")"
expect_same "secrets are created 0600, not chmod'd afterwards" "600" "$mode"

badmode=""
for f in "$out"/*; do
    m="$(stat -c '%a' "$f")"
    [ "$m" = 600 ] || badmode="$badmode ${f##*/}=$m"
done
expect_same "every exported file is 0600, attachments included" "" "$badmode"

# A PEM private key ENDS with a newline, and "$(...)" strips trailing
# newlines. A value that crosses a command substitution unprotected arrives
# one byte short of what the vault holds — silently, forever, and no checksum
# against the vault will ever match again.
want_pem="$(printf -- '-----BEGIN KEY-----\nabcdef\n-----END KEY-----\n' | sha256sum | cut -d' ' -f1)"
got_pem="$(set -a; . "$out/dvls-composed.env"; printf '%s' "$PEM_KEY_PRIVATE_KEY" | sha256sum | cut -d' ' -f1)"
expect_same "a secret's trailing newline survives export and sourcing" "$want_pem" "$got_pem"

# An entry whose name starts with a digit yields an illegal shell identifier.
# Written unguarded, the whole file fails to source and every variable in it
# is silently missing — not just that one.
expect_contains "a name starting with a digit gets a legal identifier" \
    "$env_body" "export _2FA_TOKEN='otp-seed-value'"
if ( set -e; set -a; . "$out/dvls-composed.env" ) 2>"$TMPDIR_T/src.err"; then
    pass "the composed file sources without error"
else
    fail "the composed file sources without error"
    sed 's/^/      /' "$TMPDIR_T/src.err"
fi

# A variable name is a published interface: something out there already
# sources it. The name is derived by replacing every BYTE outside
# [A-Za-z0-9], so the two bytes of "ü" in "bücher-token" become TWO
# underscores. An implementation that works on codepoints instead produces
# one, and the only symptom is a variable that is quietly unset wherever it
# was being used. Pinned so that rename cannot happen by accident.
u8="$TMPDIR_T/utf8"
"$DX" k8s-utf8 "$u8" >/dev/null 2>&1
expect_contains "a non-ASCII entry name keeps its byte-derived variable name" \
    "$(cat "$u8/dvls-composed.env" 2>/dev/null)" "export B__CHER_TOKEN='umlaut-secret'"

# ---- the naming rule, by value --------------------------------------------
# A golden table rather than a comparison against some other implementation:
# whatever composes the file, THESE are the names it has to produce, because
# something out there already sources them.
#
# The cases are chosen for the ways a rewrite goes wrong. Every non-ASCII row
# distinguishes byte replacement from codepoint replacement — 2-, 3- and
# 4-byte characters give two, three and four underscores. The last three are
# the Unicode case-folding traps: ß upcases to SS and ﬁ to FI under a full
# Unicode fold, and İ lowercases to i̇ under a Turkish one. None of that may
# happen here; only a-z may change case.
#
# -list is the probe because it reports the variable an entry WILL contribute
# without needing the entry to exist, and it reads the name straight from the
# argument.
nm="$TMPDIR_T/naming"
"$DX" k8s-naming "$nm" >/dev/null 2>&1
nm_body="$(cat "$nm/dvls-composed.env" 2>/dev/null)"
while IFS='|' read -r label want; do
    [ -n "$label" ] || continue
    expect_contains "naming: $label" "$nm_body" "$want"
done <<'GOLDEN'
plain ascii|export PLAIN_ASCII_TOKEN='v-plain'
leading digit|export _9LIVES='v-digit'
2-byte codepoint|export B__CHER='v-2byte'
3-byte codepoint|export ____TOKEN='v-3byte'
4-byte astral|export _____KEY='v-4byte'
sharp s must not become SS|export ___SHARP='v-sharp'
ligature must not become FI|export ____LIG='v-lig'
dotted capital I|export __STANBUL='v-dotted'
punctuation runs|export DOT_DASH_UNDER_SCORE='v-punct'
multi-field suffix (id)|export MULTI_API_ID='v-id'
multi-field suffix (key)|export MULTI_API_KEY='v-key'
GOLDEN

# ---- pagination -----------------------------------------------------------
# The mock serves 2 entries per page regardless of the requested pageSize, and
# k8s-stg holds 5. Everything above already depends on all of them arriving,
# but assert it directly so a pagination regression names itself.
listing="$("$DX" -list k8s-stg 2>/dev/null)"
count="$(printf '%s\n' "$listing" | grep -c 'Credential/\|Document/')"
expect_same "every page of the listing is walked" "8" "$count"

# ---- -list is value-free --------------------------------------------------
expect_absent "-list never prints a secret (token)" "$listing" "hcloud-token-value"
expect_absent "-list never prints a secret (s3)" "$listing" "s3cr3t"
expect_contains "-list shows which variables an entry will contribute" \
    "$listing" "HETZNER_PROJECT_TOKEN"

# ---- -no-env --------------------------------------------------------------
out2="$TMPDIR_T/out2"
"$DX" -no-env k8s-stg "$out2" >/dev/null 2>&1
got2="$(cd "$out2" && ls | LC_ALL=C sort | tr '\n' ' ')"
expect_same "-no-env skips the env file and the per-entry secret reads" \
    "kubeconfig-k8s-stg talos-secrets-k8s-stg talosconfig-k8s-stg " "$got2"

# ---- duplicate variables --------------------------------------------------
# k8s-dup/keycloak and k8s-dup/vpp-infra/cnpg both produce KEYCLOAK_DB_PASSWORD.
dupdef="$("$DX" -report-json k8s-dup "$TMPDIR_T/dup0" 2>&1 >/dev/null)"
expect_same "a duplicate variable fails the export by default" "duplicate-variable" \
    "$(printf '%s\n' "$dupdef" | tail -1 | jq -r .reason)"
expect_contains "and the refusal points at the opt-out" "$dupdef" "-skip-duplicates"

dupout="$TMPDIR_T/dup1"
if duplog="$("$DX" -skip-duplicates k8s-dup "$dupout" 2>&1)"; then
    pass "-skip-duplicates exports despite the duplicate"
else
    fail "-skip-duplicates exports despite the duplicate"
    printf '%s\n' "$duplog" | sed 's/^/      /'
fi
dupenv="$(cat "$dupout/dvls-composed.env" 2>/dev/null)"
expect_contains "the unambiguous neighbour still exports" "$dupenv" \
    "export HETZNER_PROJECT_TOKEN='dup-tree-token'"
expect_absent "neither duplicate value is guessed at (one)" "$dupenv" "dup-value-one"
expect_absent "neither duplicate value is guessed at (two)" "$dupenv" "dup-value-two"
expect_contains "the skipped variable is named in the file, with both paths" "$dupenv" \
    "$(printf '# skipped-duplicate\tKEYCLOAK_DB_PASSWORD\tk8s-dup/keycloak\tk8s-dup/vpp-infra/cnpg')"
expect_contains "and warned about on stderr" "$duplog" \
    "warning: \$KEYCLOAK_DB_PASSWORD is produced by more than one entry"
expect_absent "the warning carries no value" "$duplog" "dup-value-"
expect_same "the file still sources, without the skipped variable" "dup-tree-token|unset" \
    "$(env -i bash -c '. "$1"; printf "%s|%s" "$HETZNER_PROJECT_TOKEN" "${KEYCLOAK_DB_PASSWORD-unset}"' _ "$dupout/dvls-composed.env")"

# ---- import ---------------------------------------------------------------

up="$TMPDIR_T/up"
mkdir -p "$up"
printf 'machine:\n  secrets: bundle\n' > "$up/bootstrap-token-k8s-stg"
if "$DX" -import k8s-stg "$up" >"$TMPDIR_T/import.log" 2>&1; then
    pass "import succeeds"
else
    fail "import succeeds"
    sed 's/^/      /' "$TMPDIR_T/import.log"
fi

# Prove the bytes arrived, not merely that the three calls were made.
uploaded="$(curl -sS "$MOCK_URL/_test/uploads/attachment-new")"
expect_same "uploaded bytes match the file" \
    "$(cat "$up/bootstrap-token-k8s-stg")" "$uploaded"

# The env file is composed FROM credential entries; storing it back as a
# document would create a flattened second copy that External Secrets cannot
# see and nobody rotates. It is also the normal contents of an export
# directory, and the documented round trip is "export here, import the same
# directory" — so it is SKIPPED, not fatal. Failing on it aborted mid-flight,
# after files sorting earlier had already been uploaded.
#
# TWO layers keep it out, and both are checked. Normally the name simply does
# not match the -<cluster> filter, so it is never even a candidate. Under
# -as-is, where the caller asks for EVERY file, the explicit guard in the
# client is the only thing left — so that is where the reason is printed.
cp "$out/dvls-composed.env" "$up/"
printf 'sorts-before-credentials\n' > "$up/argocd-token-k8s-stg"
if envout="$("$DX" -import k8s-stg "$up" 2>&1)"; then
    expect_same "the generated env file is not a candidate for its cluster" "0" \
        "$(printf '%s\n' "$envout" | grep -c 'dvls-composed.env' || true)"
    expect_contains "the rest of the directory still uploads" "$envout" "argocd-token-k8s-stg"
else
    fail "an export directory containing the env file can be imported"
    printf '%s\n' "$envout" | sed 's/^/      /'
fi
expect_same "the skipped env file was never uploaded" "0" \
    "$(curl -sS "$MOCK_URL/_test/uploads/attachment-new" | grep -c 'Generated by dvls-cli' || true)"

# -as-is: the name filter no longer protects it, so the client's own guard must.
asis="$TMPDIR_T/asis"; mkdir -p "$asis"
cp "$out/dvls-composed.env" "$asis/"
printf 'plain-document\n' > "$asis/some-other-file"
if envout="$("$DX" -import -as-is k8s-stg "$asis" 2>&1)"; then
    expect_contains "under -as-is the env file is skipped, with the reason" \
        "$envout" "skipping dvls-composed.env"
    expect_contains "under -as-is the rest still uploads" "$envout" "some-other-file"
else
    fail "an -as-is import of a directory containing the env file must not abort"
    printf '%s\n' "$envout" | sed 's/^/      /'
fi
expect_same "the env file was never uploaded under -as-is either" "0" \
    "$(curl -sS "$MOCK_URL/_test/uploads/attachment-new" | grep -c 'Generated by dvls-cli' || true)"
rm -rf "$asis"
rm -f "$up/dvls-composed.env" "$up/argocd-token-k8s-stg"

# An empty file is never a secret. Uploading one replaces the vault's copy
# with nothing and PASSES verification, because empty matches empty — which is
# how a generator that died halfway destroys the only good copy of a
# kubeconfig while the tool prints "(verified)".
: > "$up/kubeconfig-k8s-stg"
before="$(curl -sS "$MOCK_URL/api/attachment/att-kubeconfig/document" -H "tokenId: x")"
expect_fails "a zero-byte file is refused instead of uploaded" \
    "$DX" -import k8s-stg "$up"
expect_same "the stored copy is untouched after that refusal" \
    "$before" "$(curl -sS "$MOCK_URL/api/attachment/att-kubeconfig/document" -H "tokenId: x")"

# ...and the refusal is a PREFLIGHT: a good file next to the bad one must not
# be uploaded either. The vault has no undo, entry creation cannot be retried
# and an unattended identity may not be able to delete, so anything a half-run
# creates may be litter it cannot clear.
printf 'would-be-uploaded\n' > "$up/preflight-probe-k8s-stg"
"$DX" -import k8s-stg "$up" >/dev/null 2>&1
expect_absent "nothing is uploaded when any file fails the preflight" \
    "$(curl -sS "$MOCK_URL/_test/uploads/attachment-new")" "would-be-uploaded"
rm -f "$up/kubeconfig-k8s-stg" "$up/preflight-probe-k8s-stg"

# Re-storing a regenerated kubeconfig is the normal case, not an edge case:
# it is what store-secrets.sh does. The attachment is edited in place — its
# metadata re-saved and its bytes replaced — which needs no delete right.
printf 'regenerated\n' > "$up/kubeconfig-k8s-stg"
if out="$("$DX" -import k8s-stg "$up" 2>&1)"; then
    expect_contains "an existing document is edited in place, not duplicated" "$out" "updated"
else
    fail "an existing document is edited in place, not duplicated"
    printf '%s\n' "$out" | sed 's/^/      /'
fi
# The client saying "updated" is not evidence. Read the attachment back and
# check the bytes actually changed on the server.
expect_same "the updated bytes are what the server now holds" \
    "regenerated" "$(curl -sS "$MOCK_URL/api/attachment/att-kubeconfig/document" -H "tokenId: x")"
rm -f "$up/kubeconfig-k8s-stg"

# The server reporting result 1 says it accepted the request, not that the
# bytes landed. The mock stores anything carrying this marker truncated while
# still answering success — exactly the shape of failure that would otherwise
# be discovered when a cluster refuses to come up.
printf 'secret-material CORRUPTME trailing-bytes\n' > "$up/corrupt-probe-k8s-stg"
out="$("$DX" -import k8s-stg "$up" 2>&1)"
rc=$?
if [ "$rc" = 0 ]; then
    fail "a silently truncated upload is detected"
    printf '%s\n' "$out" | sed 's/^/      /'
else
    expect_contains "a silently truncated upload is detected" "$out" "did NOT survive the upload"
fi
rm -f "$up/corrupt-probe-k8s-stg"

# Files belonging to another cluster are not swept in, matching kpexport's
# rule exactly — during the migration both tools read the same directory.
printf 'y\n' > "$up/kubeconfig-k8s-dev"
"$DX" -import k8s-stg "$up" >"$TMPDIR_T/import2.log" 2>&1
expect_absent "another cluster's files are left alone" \
    "$(cat "$TMPDIR_T/import2.log")" "kubeconfig-k8s-dev"

# ---- transient failures ---------------------------------------------------
# Stability over speed: one dropped connection partway through a bootstrap
# costs far more than the seconds spent retrying. Arm the mock to fail the
# next two byte transfers and check the export still completes intact.
# Baseline first, so the comparison is against what the server holds NOW —
# earlier tests in this file have already updated some attachments, and a
# hardcoded expectation would be asserting the fixture rather than the retry.
"$DX" k8s-stg "$TMPDIR_T/noflake" >/dev/null 2>&1
curl -sS "$MOCK_URL/_test/flaky/2" >/dev/null
flakeout="$TMPDIR_T/flake"
if out="$("$DX" k8s-stg "$flakeout" 2>&1)"; then
    pass "a transient failure is retried rather than fatal"
    expect_contains "the retry is reported, not silent" "$out" "retrying in"
    # The point of a retry is that it changes nothing about the outcome.
    expect_same "a retried export is byte-identical to an unretried one" \
        "$(cd "$TMPDIR_T/noflake" && sha256sum -- * | LC_ALL=C sort)" \
        "$(cd "$flakeout" && sha256sum -- * | LC_ALL=C sort)"
else
    fail "a transient failure is retried rather than fatal"
    printf '%s\n' "$out" | sed 's/^/      /'
fi

# ---- ...and what must NOT be retried --------------------------------------
# The other half of the retry rule, and the expensive half. POST
# /api/connections/partial/save IGNORES a supplied id and creates a new entry
# every time, so a retry there leaves TWO entries where one was wanted — and an
# unattended identity may hold add/edit rights without delete, making the extra
# one litter nobody can clear.
#
# The failure is armed with when=after: the save HAPPENS and the answer is
# lost. Failing before the handler would prove nothing, because retrying a
# request that never arrived is harmless — a client that wrongly retries
# creation would pass that version of this test.
#
# What is asserted is the number of creation REQUESTS, not the number of
# entries: the echoed id is fixed, so only the call count can tell the two
# behaviours apart.
# Its own directory, holding exactly one file: an armed failure is consumed by
# whichever file the import reaches first, so a shared directory would test
# whatever happened to sort earliest rather than what this test names.
mkdir -p "$TMPDIR_T/upnew"
printf 'never-retried\n' > "$TMPDIR_T/upnew/newdoc-probe-k8s-stg"
creates_before="$(curl -sS "$MOCK_URL/_test/creates")"
curl -sS "$MOCK_URL/_test/flaky/1?path=/api/connections/partial/save&when=after" >/dev/null
expect_fails "an ambiguous entry creation is fatal rather than retried" \
    "$DX" -import k8s-stg "$TMPDIR_T/upnew"
curl -sS "$MOCK_URL/_test/flaky/0" >/dev/null   # disarm, whatever happened above
creates_after="$(curl -sS "$MOCK_URL/_test/creates")"
expect_same "exactly one entry-creation request was sent" \
    "1" "$((creates_after - creates_before))"

# The retry that IS allowed must still work when armed exactly the same way:
# an attachment metadata save carries an id, so repeating it lands on the same
# object. Without this, "creation is not retried" could be satisfied by a
# client that retries nothing at all.
mkdir -p "$TMPDIR_T/upedit"
printf 'retryable\n' > "$TMPDIR_T/upedit/kubeconfig-k8s-stg"
curl -sS "$MOCK_URL/_test/flaky/1?path=/api/attachment/save&when=after" >/dev/null
if out="$("$DX" -import k8s-stg "$TMPDIR_T/upedit" 2>&1)"; then
    expect_contains "an id-carrying metadata save is retried" "$out" "retrying in"
    expect_same "and the bytes still land" \
        "retryable" "$(curl -sS "$MOCK_URL/api/attachment/att-kubeconfig/document" -H "tokenId: x")"
else
    fail "an id-carrying metadata save is retried"
    printf '%s\n' "$out" | sed 's/^/      /'
fi
curl -sS "$MOCK_URL/_test/flaky/0" >/dev/null

# ---- a permanently denied LISTING must fail fast, not spin ----------------
# fetch_pages runs inside "$(fetch_pages …)", so the signalled exit that die
# uses cannot interrupt it — the loop has to notice the failure and end itself.
# Until it did, a denied listing was not recognised as a failed page or as an
# empty one, so the client walked toward MAX_PAGES asking the same forbidden
# question a thousand times. An expired access token, which happens every 300
# seconds, was enough to trigger it.
#
# The assertion is on WALL CLOCK as much as exit status: a run that eventually
# gives up after a thousand requests would still exit non-zero.
# Asserted on the REQUEST COUNT, because exit status cannot show it: a client
# that walks to MAX_PAGES still exits non-zero at the end, and against a local
# mock it does so in a few seconds, looking entirely healthy. Only the number
# of times it asked the forbidden question tells the two apart.
req_before="$(curl -sS "$MOCK_URL/_test/requests")"
curl -sS "$MOCK_URL/_test/flaky/1000?path=/api/v1/vault/vault-1/entry&status=403" >/dev/null
timeout 60 "$DX" -list k8s-stg >/dev/null 2>"$TMPDIR_T/spin.err"; rc=$?
curl -sS "$MOCK_URL/_test/flaky/0" >/dev/null
req_after="$(curl -sS "$MOCK_URL/_test/requests")"
spent=$((req_after - req_before))
if [ "$rc" = 0 ] || [ "$rc" = 124 ]; then
    fail "a permanently denied listing is fatal (exit $rc after $spent requests)"
elif [ "$spent" -gt 8 ]; then
    fail "a permanently denied listing fails FAST — it asked $spent times before giving up"
else
    pass "a permanently denied listing fails fast ($spent requests, exit $rc)"
fi
expect_contains "and the denial is what gets reported" \
    "$(cat "$TMPDIR_T/spin.err")" "access denied"

# ---- a dead session must not be asked once per entry ----------------------
# 403 means "not this entry" and is collected, walked past, and reported in
# full — that is what the preflight is for. 401 means the session is gone and
# 5xx means the server is answering nobody; neither is an answer ABOUT an
# entry, so continuing costs one doomed request per entry and then blames the
# API scope for something that is not a scope problem at all.
#
# k8s-stg holds 8 entries, so "does it scale with entry count" is the whole
# question. Measured in requests, because the exit status is 1 either way.
hammer() {   # hammer <label> <path-prefix> <status> <max-requests> <args...>
    local label="$1" path="$2" status="$3" cap="$4"; shift 4
    curl -sS "$MOCK_URL/_test/flaky/0" >/dev/null
    local before; before="$(curl -sS "$MOCK_URL/_test/requests")"
    curl -sS "$MOCK_URL/_test/flaky/100000?path=$path&status=$status" >/dev/null
    timeout 90 "$DX" "$@" >/dev/null 2>&1; local rc=$?
    curl -sS "$MOCK_URL/_test/flaky/0" >/dev/null
    local spent=$(( $(curl -sS "$MOCK_URL/_test/requests") - before ))
    if [ "$rc" = 0 ] || [ "$rc" = 124 ]; then
        fail "$label (exit $rc after $spent requests)"
    elif [ "$spent" -gt "$cap" ]; then
        fail "$label — spent $spent requests, more than $cap: it is asking once per entry"
    else
        pass "$label ($spent requests)"
    fi
}
hammer "an expired session stops at the first entry, not the eighth" \
       "/api/attachment" 401 8  k8s-stg "$TMPDIR_T/h1"
hammer "a server answering 5xx stops too, after its retries"  \
       "/api/attachment" 503 12 k8s-stg "$TMPDIR_T/h2"
hammer "an expired session is fatal to -list as well"  \
       "/api/attachment" 401 8  -list k8s-stg

# ...while a per-entry DENIAL is still collected for every entry, which is the
# behaviour the two-phase preflight exists to provide. Same probe, 403.
curl -sS "$MOCK_URL/_test/flaky/0" >/dev/null
before403="$(curl -sS "$MOCK_URL/_test/requests")"
curl -sS "$MOCK_URL/_test/flaky/100000?path=/api/attachment&status=403" >/dev/null
denials="$("$DX" k8s-stg "$TMPDIR_T/h3" 2>&1)"
curl -sS "$MOCK_URL/_test/flaky/0" >/dev/null
spent403=$(( $(curl -sS "$MOCK_URL/_test/requests") - before403 ))
if [ "$spent403" -le 8 ]; then
    fail "a 403 is still asked for EVERY entry (only $spent403 requests — it gave up early)"
else
    pass "a 403 is still collected for every entry ($spent403 requests)"
fi
expect_contains "and every one of them is reported" "$denials" "cannot be read"

# ---- the WRITE side collects denials too ----------------------------------
# The import path resolves every attachment name before it uploads anything,
# to tell a new file from one already stored. That scan used to die on the
# FIRST denial, so an identity scoped to less than the folder learned about one
# entry per run — on the side that writes, which is the side with no undo. It
# is still fatal (guessing create-vs-update risks a second entry nobody can
# delete), just fully reported.
mkdir -p "$TMPDIR_T/wimp"; printf 'probe\n' > "$TMPDIR_T/wimp/wprobe-k8s-stg"
curl -sS "$MOCK_URL/_test/flaky/0" >/dev/null
curl -sS "$MOCK_URL/_test/flaky/100000?path=/api/attachment&status=403" >/dev/null
wout="$("$DX" -import k8s-stg "$TMPDIR_T/wimp" 2>&1)"; wrc=$?
wjson="$("$DX" -report-json -import k8s-stg "$TMPDIR_T/wimp" 2>&1 >/dev/null | tail -1)"
curl -sS "$MOCK_URL/_test/flaky/0" >/dev/null
if [ "$wrc" = 0 ]; then
    fail "an import that cannot resolve its targets is fatal"
else
    pass "an import that cannot resolve its targets is fatal"
fi
expect_same "the import reports EVERY denied entry, not the first" "8" \
    "$(printf '%s\n' "$wout" | grep -c 'attachments: access denied')"
expect_contains "and says why it matters for a write" "$wout" "a new file from one already stored"
expect_same "the structured reason matches the read side" "entries-unreadable" \
    "$(printf '%s' "$wjson" | jq -r .reason)"
expect_same "and itemises all eight" "8" "$(printf '%s' "$wjson" | jq -r '.failures|length')"

# ---- the structured outcome -----------------------------------------------
# Everything above asserts on prose or on request counts because that was all
# there was. -report-json gives a closed vocabulary to branch on instead: the
# reason is a contract, the message is not.
#
# The envelope is the LAST line of stderr — stdout carries payload for -json,
# -token, -vault-id and -list, so it can never go there.
report() { "$DX" -report-json "$@" 2>&1 >/dev/null | tail -1; }

expect_same "reason: an unsupported subtype" "unsupported-subtype" \
    "$(report k8s-odd "$TMPDIR_T/r1" | jq -r .reason)"
expect_same "reason: a missing folder" "folder-not-found" \
    "$(report k8s-nonexistent "$TMPDIR_T/r2" | jq -r .reason)"
expect_same "reason: a missing vault" "vault-not-found" \
    "$(env DVLS_VAULT=nope "$DX" -report-json -list k8s-stg 2>&1 >/dev/null | tail -1 | jq -r .reason)"
expect_same "reason: a bad flag" "usage" \
    "$(report -nonsense k8s-stg "$TMPDIR_T/r3" | jq -r .reason)"

# The aggregate is the case prose cannot express: three separate failures, each
# with its own entry, stage and status, in one machine-readable object.
agg="$(report k8s-locked "$TMPDIR_T/r4")"
expect_same "aggregate: reason"  "entries-unreadable" "$(printf '%s' "$agg" | jq -r .reason)"
expect_same "aggregate: count"   "3"                  "$(printf '%s' "$agg" | jq -r .count)"
expect_same "aggregate: every failure is itemised" "3" \
    "$(printf '%s' "$agg" | jq -r '.failures|length')"
expect_same "aggregate: each names its stage and status" "access-denied 403" \
    "$(printf '%s' "$agg" | jq -r '.failures[0] | "\(.reason) \(.http)"')"

# Success must report too, or "no envelope" is indistinguishable from a crash.
ok="$(report k8s-stg "$TMPDIR_T/r5")"
expect_same "success: ok is true" "true" "$(printf '%s' "$ok" | jq -r .ok)"
expect_same "success: the export counts what it wrote" "4" \
    "$(printf '%s' "$ok" | jq -r .written)"

# An envelope is far more likely to be logged than the prose was. It carries
# identifiers and classifications — never a value.
for secret in hcloud-token-value s3cr3t otp-seed-value; do
    expect_absent "no secret reaches the envelope ($secret)" "$ok$agg" "$secret"
done

# Without the flag nothing changes: the envelope is opt-in, and the human
# output above is byte-for-byte what it always was.
expect_absent "the envelope is opt-in" \
    "$("$DX" k8s-stg "$TMPDIR_T/r6" 2>&1 >/dev/null)" '"ok":'

# ---- failure modes --------------------------------------------------------

expect_fails "a missing folder is an error, not an empty export" \
    "$DX" k8s-nonexistent "$TMPDIR_T/none"
expect_fails "a missing vault is an error" \
    env DVLS_VAULT=nope "$DX" k8s-stg "$TMPDIR_T/none"

# ---- partial reads must never look like success ---------------------------
# An identity can be granted listing over a tree while only being able to read
# part of it. The 403 arrives inside a command substitution, so the naive
# handling is to print it and carry on — producing a credentials file with
# holes and exit status 0, which is discovered halfway through a cluster build.
locked="$TMPDIR_T/locked"
expect_fails "an unreadable entry aborts the export instead of exporting partially" \
    "$DX" k8s-locked "$locked"

# Nothing at all, not merely no env file: the preflight runs before the
# destination directory is even created.
if [ -e "$locked" ]; then
    fail "the destination directory was created despite the failure"
    ls -a "$locked" | sed 's/^/      /'
else
    pass "nothing is written — not even the destination directory"
fi

# A mis-scoped key usually denies MORE than one thing. Reporting the first and
# stopping means finding out about the rest one run at a time.
denial="$("$DX" k8s-locked "$locked" 2>&1)"
for want in unreadable-token unreadable-token-two unreadable-document; do
    expect_contains "every denial is reported, not just the first ($want)" "$denial" "$want"
done
expect_contains "the report says what to do about it" "$denial" "scoped to less than"
expect_contains "a denied attachment listing is caught too" "$denial" "attachments:"
expect_contains "a denied secret read is caught too" "$denial" "secret values:"

# A denial is permanent. Retrying it three times with a widening pause only
# delays a report of something that will never succeed.
expect_absent "a denial is not retried" "$denial" "retrying in"

# ---- the denial DVLS actually sends ---------------------------------------
# HTTP 200 carrying result 2. dvls-cli/dvls-rest-api.md documents it, and a
# preflight that checks only the status code reads it as a successful read of
# an entry with no fields in it — then writes a credentials file holding
# garbage, and exits 0. That is the exact failure the two-phase design exists
# to prevent, arriving through the shape it did not check.
d2="$TMPDIR_T/denied200"
expect_fails "an HTTP 200 + result 2 denial aborts the export" "$DX" k8s-denied "$d2"
out200="$("$DX" k8s-denied "$d2" 2>&1)"
expect_contains "the result-2 entry read is reported as a denial" "$out200" "denied-200-token"
expect_contains "the result-2 attachment listing is reported too" "$out200" "denied-200-document"
expect_contains "the report names the result code" "$out200" "result 2"
if [ -e "$d2" ]; then
    fail "nothing is written for a result-2 denial"
    ls -a "$d2" | sed 's/^/      /'
else
    pass "nothing is written for a result-2 denial"
fi

# ---- a credential subtype with no field mapping ---------------------------
# Exporting it as a variable holding the decoded subtype NAME is worse than
# refusing: the file looks complete, and the secret that was asked for is not
# in it. The guard for this was dead for the life of the script — the sentinel
# it emitted was a NUL, and read(1) drops NULs.
odd="$TMPDIR_T/odd"
expect_fails "an unsupported credential subtype is fatal, not exported as garbage" \
    "$DX" k8s-odd "$odd"
oddout="$("$DX" k8s-odd "$odd" 2>&1)"
expect_contains "the unsupported subtype is named" "$oddout" "SensitiveData"
expect_absent "no env file is left behind for it" "$(ls "$odd" 2>/dev/null)" "credentials"

# ---- who last changed it -------------------------------------------------
# DVLS records modifiedUsername/modifiedDate itself. Reporting them makes an
# edit made outside this tool visible, which is the only honest thing to say
# about it: it is legitimate, and only a human can judge whether it was meant.
#
# A checksum of our own was tried here and removed. Self-attested, and a UI
# edit — a legal operation — turned it into a failure that had to be cleared
# by hand.
expect_contains "an export says who last changed an attachment" \
    "$(cat "$TMPDIR_T/export.log")" "last changed by"

# ---- bytes that are not bytes ---------------------------------------------
# HTTP 200 with an error envelope where a file was expected. Written out
# verbatim it becomes a kubeconfig containing "Index was outside the bounds of
# the array." — 0600, right name, and wrong in a way nothing downstream
# notices until a cluster refuses to come up.
envd="$TMPDIR_T/envdoc"
expect_fails "an error envelope served as file bytes is refused" "$DX" k8s-envdoc "$envd"
if [ -f "$envd/envelope-doc-k8s-envdoc" ]; then
    fail "the error envelope was written out as the file"
    sed 's/^/      /' "$envd/envelope-doc-k8s-envdoc"
else
    pass "the error envelope is not written out as the file"
fi

exit "$FAILED"
