#!/usr/bin/env bash
#
# run-all.sh - the whole suite.
#
#   mock.sh       every feature, end to end, against a local stand-in server
#   oracle.sh     the calls go-dvls also makes, driven through Devolutions'
#                 own Go client, with both request traces diffed
#   realtest.sh   the real instance, read-only — opt-in, needs credentials
#   integrity.sh  the real instance, WRITES — sha256 round trip across two
#                 generations of three payloads plus a hostile credential
#
# bash, curl, jq, Go and python3 are the requirements. No DVLS instance and no
# network are needed for anything except realtest.sh, which skips itself.
set -uo pipefail
cd "$(dirname "$0")/.."

need() { command -v "$1" >/dev/null 2>&1 || { echo "missing $1" >&2; exit 1; }; }
need go; need python3; need curl; need jq

if [ ! -x oracle/bin/mockdvls ] || [ ! -x oracle/bin/refclient ]; then
    echo ">> building the mock server and the go-dvls oracle"
    ( cd oracle && go build -mod=vendor -o bin/ ./... ) || exit 1
fi

rc=0

for s in mock oracle; do
    printf '\n\033[1m######## %s ########\033[0m\n' "$s"
    ./tests/$s.sh || rc=1
done

printf '\n\033[1m######## realtest ########\033[0m\n'
if [ -n "${DVLS_SERVER_URL_REAL:-}" ]; then
    ./tests/realtest.sh || rc=1
else
    echo "  SKIP no real instance (set DVLS_SERVER_URL_REAL and credentials; see tests/README.md)"
fi

printf '\n\033[1m######## integrity ########\033[0m\n'
if [ -n "${DVLS_INTEGRITY_FOLDER:-}" ]; then
    ./tests/integrity.sh || rc=1
else
    echo "  SKIP writes to a real vault (set DVLS_INTEGRITY_FOLDER to a folder you may dirty)"
fi

printf '\n'
[ "$rc" = 0 ] && echo "ALL SUITES PASSED" || echo "SOME SUITES FAILED"
exit "$rc"
