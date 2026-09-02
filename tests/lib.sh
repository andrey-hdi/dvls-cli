#!/usr/bin/env bash
# Shared helpers for the dvls-cli test suite.
#
# Every suite but realtest.sh runs against oracle/mockdvls — a local stand-in
# server — so the whole thing works with no DVLS instance, no credentials and
# no network. See tests/README.md for what each suite proves.

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DX_DIR="$(cd "$TESTS_DIR/.." && pwd)"

# The tool under test. Overridable so the same suite can drive a different
# implementation — any replacement has to earn its place against these tests
# before it earns the name.
DX="${DX:-$DX_DIR/dvls-cli.sh}"
MOCK="$DX_DIR/oracle/bin/mockdvls"
REF="$DX_DIR/oracle/bin/refclient"

# Credentials the mock accepts — not secret by any definition; the mock does
# not check them at all, it only records WHICH header carried one.
#
# dvls-cli takes a bearer token and nothing else. The app key/secret pair
# below is still exported because oracle.sh passes it to the go-dvls
# refclient, which only knows how to authenticate that way — that difference
# between the two clients is declared in oracle.sh rather than hidden.
export DVLS_API_KEY="test-api-key"
export DVLS_APP_KEY="test-app-key"
export DVLS_APP_SECRET="test-app-secret"
export DVLS_VAULT="k8s-infra"

FAILED=0
pass() { printf '  \033[32mPASS\033[0m %s\n' "$1"; }
fail() { printf '  \033[31mFAIL\033[0m %s\n' "$1"; FAILED=$((FAILED + 1)); }
skip() { printf '  \033[33mSKIP\033[0m %s\n' "$1"; }
note() { printf '  \033[34mNOTE\033[0m %s\n' "$1"; }

require_built() {
    local missing=0
    for b in "$DX" "$MOCK" "$REF"; do
        [ -x "$b" ] || { echo "missing $b" >&2; missing=1; }
    done
    if [ "$missing" = 1 ]; then
        echo "the suite runs in a container, which builds them:" >&2
        echo "  $DX_DIR/tests/docker.sh $(basename "$0" .sh)" >&2
        echo "or, to run this suite here, build them yourself with Go:" >&2
        echo "  (cd $DX_DIR/oracle && go build -mod=vendor -o bin/ ./...)" >&2
        exit 1
    fi
}

# start_mock [trace-file] -> sets MOCK_URL and MOCK_PID
#
# Binds port 0 and reads the real port back out of a file, so concurrent runs
# and a busy machine cannot collide on a hardcoded port.
MOCK_PID=""
MOCK_URL=""
start_mock() {
    local trace="${1:-}"
    local portfile
    portfile="$(mktemp)"
    rm -f "$portfile"
    "$MOCK" -addr 127.0.0.1:0 -port-file "$portfile" ${trace:+-trace "$trace"} \
        >/dev/null 2>"$TMPDIR_T/mock.log" &
    MOCK_PID=$!
    for _ in $(seq 1 100); do
        [ -s "$portfile" ] && break
        sleep 0.05
    done
    if [ ! -s "$portfile" ]; then
        echo "mock did not start; log:" >&2
        cat "$TMPDIR_T/mock.log" >&2
        exit 1
    fi
    MOCK_URL="http://$(cat "$portfile")"
    export DVLS_SERVER_URL="$MOCK_URL"
    rm -f "$portfile"
}

stop_mock() {
    [ -n "$MOCK_PID" ] && kill "$MOCK_PID" 2>/dev/null
    wait "$MOCK_PID" 2>/dev/null
    MOCK_PID=""
}

# expect_same <label> <expected> <actual>
expect_same() {
    local label="$1" a="$2" b="$3"
    if [ "$a" = "$b" ]; then
        pass "$label"
    else
        fail "$label"
        diff <(printf '%s\n' "$a") <(printf '%s\n' "$b") | head -10 | sed 's/^/      /' || true
    fi
}

# expect_contains <label> <haystack> <needle>
expect_contains() {
    local label="$1" hay="$2" needle="$3"
    case "$hay" in
        *"$needle"*) pass "$label" ;;
        *) fail "$label"; printf '      wanted to find: %s\n' "$needle" >&2 ;;
    esac
}

# expect_absent <label> <haystack> <needle>
expect_absent() {
    local label="$1" hay="$2" needle="$3"
    case "$hay" in
        *"$needle"*) fail "$label"; printf '      unexpectedly present: %s\n' "$needle" >&2 ;;
        *) pass "$label" ;;
    esac
}

# expect_fails <label> <command...> — the command must exit non-zero.
expect_fails() {
    local label="$1"; shift
    if "$@" >/dev/null 2>&1; then
        fail "$label (command succeeded but should not have)"
    else
        pass "$label"
    fi
}
