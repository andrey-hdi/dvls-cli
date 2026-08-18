#!/usr/bin/env bash
#
# oracle.sh - does dvls-cli speak the same protocol as Devolutions' own
#             client?
#
# /api/connections and /api/attachment are undocumented, so the check is
# differential: drive the same mock server twice — once through
# github.com/Devolutions/go-dvls v0.20.1 and once through dvls-cli — record
# every request, and diff.
#
# READ THIS BEFORE TRUSTING IT. go-dvls is an oracle for authentication,
# pagination, vault and entry listing, credential reads and the three-call
# document create. It is NOT an oracle for reading a file back: it uploads
# through /api/attachment/{id}/document and reads through
# /api/connections/{id}/document, which is a different storage slot its own
# upload never fills. Against DVLS 2026.2.14.0 that read fails outright. So
# every GET under /api/attachment is excluded below — go-dvls has no such
# call to compare against, and matching it there would mean reproducing a bug.
#
# That is the standing lesson from this suite: a differential test against a
# reference implementation is necessary and not sufficient. It has already
# reported a full pass on a client that matched go-dvls exactly while go-dvls
# itself was wrong about where a document's bytes live. Only the live suites,
# against a real instance, caught that.
set -uo pipefail
cd "$(dirname "$0")/.."
TMPDIR_T="$(mktemp -d)"
trap 'stop_mock; rm -rf "$TMPDIR_T"' EXIT
# shellcheck source=lib.sh
. tests/lib.sh
require_built

DOCS="entry-kubeconfig,entry-talosconfig"

# Three exclusions, each for a different reason, none of them "it was easier":
#
#   GET /api/attachment    go-dvls has no attachment read path at all, so
#                          there is nothing to compare against.
#   GET /api/connections   this is where go-dvls reads a document from, and
#                          it is the bug: the bytes are not there. Matching it
#                          would mean reproducing the defect.
#   GET /api/is-logged     go-dvls preflights a session check before EVERY
#                          request because its Client is long-lived. A
#                          one-shot CLI logs in once and exits seconds later;
#                          that is a lifecycle difference, not a protocol one.
#   POST /api/v1/login     go-dvls only knows the application identity and
#                          must exchange it for a session token. dvls-cli
#                          carries a bearer token and has nothing to exchange.
#                          Same reason the auth header itself is excluded —
#                          see --allow-auth below, which prints why on every
#                          run rather than hiding it.
IGNORE=(
  --ignore "GET:/api/attachment"
  --ignore "GET:/api/connections"
  --ignore "GET:/api/is-logged"
  --ignore "POST:/api/v1/login"
  --allow-auth "go-dvls can only authenticate as an application identity: it POSTs to /api/v1/login and carries the session token in a tokenId header. dvls-cli takes a bearer token — an OAuth access token from a signed-in person, or an admin-issued API key — so it has no login exchange to compare and uses Authorization instead. A permanent, deliberate difference in credential type, not in protocol; every other field of every call is still compared."
)

# ---- read path ------------------------------------------------------------
# login, is-logged preflight, paginated vault list, paginated + path-filtered
# entry list, per-entry credential GET, document GET.

start_mock "$TMPDIR_T/trace-oracle.jsonl"
"$REF" -server "$MOCK_URL" -app-key "$DVLS_APP_KEY" -app-secret "$DVLS_APP_SECRET" \
       -vault "$DVLS_VAULT" -folder 'k8s-stg' -documents "$DOCS" -mode read \
       >"$TMPDIR_T/oracle-read.txt" 2>"$TMPDIR_T/oracle-read.err"
rc=$?
stop_mock
if [ "$rc" != 0 ]; then
    fail "oracle read run"
    sed 's/^/      /' "$TMPDIR_T/oracle-read.err"
    exit 1
fi

start_mock "$TMPDIR_T/trace-dvls-cli.jsonl"
"$DX" k8s-stg "$TMPDIR_T/out" >"$TMPDIR_T/dx-read.log" 2>&1
rc=$?
stop_mock
if [ "$rc" != 0 ]; then
    fail "dvls-cli read run"
    sed 's/^/      /' "$TMPDIR_T/dx-read.log"
    exit 1
fi

if out="$(python3 tests/tracediff.py "${IGNORE[@]}" "$TMPDIR_T/trace-oracle.jsonl" "$TMPDIR_T/trace-dvls-cli.jsonl" 2>&1)"; then
    pass "read path: identical call set to go-dvls"
    printf '%s\n' "$out" | sed 's/^/      /'
else
    fail "read path: call set differs from go-dvls"
    printf '%s\n' "$out" | sed 's/^/      /'
fi

# ---- the field names External Secrets will see ----------------------------
# go-dvls's ToCredentialMap is what the External Secrets DVLS provider uses to
# key the generated Secret. dvls-cli derives its variable names from the
# same mapping, so a divergence here means an ExternalSecret's remoteRef and
# this tool would disagree about what one entry is called.
oracle_fields="$(awk -F'\t' '$1=="cred" {print $2"/"$3"="$4}' "$TMPDIR_T/oracle-read.txt" | sort)"
expect_contains "oracle reports go-dvls's own field name for an ApiKey id" \
    "$oracle_fields" "s3/api-id=AKIAEXAMPLE"

# Same value, reached independently: the oracle through ToCredentialMap, and
# dvls-cli through its own reading of the entry JSON.
dx_value="$(set -a; . "$TMPDIR_T/out/credentials-k8s-stg.env"; printf '%s' "$S3_API_KEY")"
oracle_value="$(awk -F'\t' '$1=="cred" && $2=="s3" && $3=="api-key" {print $4}' "$TMPDIR_T/oracle-read.txt")"
expect_same "both clients read the same secret out of the same entry" \
    "$oracle_value" "$dx_value"

# ---- write path -----------------------------------------------------------
# The three-call document upload: save the entry, save the attachment
# metadata, POST the bytes. This is the sequence with no documentation at all
# behind it, so agreeing with go-dvls is the only evidence there is.

payload="$TMPDIR_T/payload/bootstrap-token-k8s-stg"
mkdir -p "$(dirname "$payload")"
printf 'machine:\n  secrets: bundle\n' > "$payload"

start_mock "$TMPDIR_T/trace-oracle-write.jsonl"
"$REF" -server "$MOCK_URL" -app-key "$DVLS_APP_KEY" -app-secret "$DVLS_APP_SECRET" \
       -vault "$DVLS_VAULT" -folder 'k8s-stg' -mode write \
       -upload-file "$payload" \
       -upload-name "bootstrap-token-k8s-stg for cluster k8s-stg" \
       -upload-filename "bootstrap-token-k8s-stg" \
       >"$TMPDIR_T/oracle-write.txt" 2>"$TMPDIR_T/oracle-write.err"
rc=$?
oracle_upload="$(curl -sS "$MOCK_URL/_test/uploads/attachment-new" 2>/dev/null)"
stop_mock
if [ "$rc" != 0 ]; then
    fail "oracle write run"
    sed 's/^/      /' "$TMPDIR_T/oracle-write.err"
    exit 1
fi

start_mock "$TMPDIR_T/trace-dvls-cli-write.jsonl"
"$DX" -import k8s-stg "$(dirname "$payload")" >"$TMPDIR_T/dx-write.log" 2>&1
rc=$?
dx_upload="$(curl -sS "$MOCK_URL/_test/uploads/attachment-new" 2>/dev/null)"
stop_mock
if [ "$rc" != 0 ]; then
    fail "dvls-cli write run"
    sed 's/^/      /' "$TMPDIR_T/dx-write.log"
    exit 1
fi

# Two attachment fields where dvls-cli knowingly differs. Declaring them
# here keeps the departure visible on every run — and keeps the reason
# attached to it — instead of quietly widening the comparison.
ALLOW=(
  "${IGNORE[@]}"
  --allow "title=go-dvls never sets it, leaving a blank row in the DVLS attachments pane"
  --allow "data=go-dvls sends dataMode 2 plus documentSize, claiming an inline payload that the attachment upload never fills; DVLS then shows a permanent red \"The file was not saved in the database\" banner on an entry whose bytes are intact. dataMode 3 claims no inline payload, which is what is actually true, and the round trip is unaffected"
  --allow "isPrivate=go-dvls hardcodes true while sending private=false in the same request's query string; a private attachment would be invisible to every other identity, which is the failure this design exists to avoid"
)

if out="$(python3 tests/tracediff.py "${ALLOW[@]}" "$TMPDIR_T/trace-oracle-write.jsonl" "$TMPDIR_T/trace-dvls-cli-write.jsonl" 2>&1)"; then
    pass "write path: identical call set to go-dvls"
    printf '%s\n' "$out" | sed 's/^/      /'
else
    fail "write path: call set differs from go-dvls"
    printf '%s\n' "$out" | sed 's/^/      /'
fi

# Both clients uploaded through the same endpoint, so comparing what the mock
# received is still meaningful; what they would each read BACK is not, since
# go-dvls reads from the slot its own upload does not fill.
expect_same "both clients upload the same bytes" "$oracle_upload" "$dx_upload"

exit "$FAILED"
