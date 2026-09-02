#!/usr/bin/env bash
#
# run-all.sh - the whole suite, in a container.
#
#   deps.sh       that the tool's own dependency preflight is honest — and
#                 that it needs neither Go nor python3 to run
#   mock.sh       every feature, end to end, against a local stand-in server
#   oracle.sh     the calls go-dvls also makes, driven through Devolutions'
#                 own Go client, with both request traces diffed
#   realtest.sh   the real instance, read-only — opt-in, needs credentials
#   integrity.sh  the real instance, WRITES — sha256 round trip across two
#                 generations of three payloads plus a hostile credential
#
# The suite needs curl, jq and python3 to run, and Go to BUILD the two helpers
# under oracle/ — and a workstation that runs dvls-cli perfectly well may have
# no Go at all. So this always goes through tests/docker.sh, which builds the
# helpers in one container stage and runs the tests in another that has no Go
# in it. All this machine needs is podman or docker.
#
#     ./tests/run-all.sh              everything
#     ./tests/run-all.sh --rebuild    everything, ignoring the layer cache
#     ./tests/docker.sh mock          one suite; --shell for a shell in there
#
# No DVLS instance and no network are needed except by realtest.sh and
# integrity.sh, which skip themselves.
set -uo pipefail
cd "$(dirname "$0")/.."

# The image sets DVLS_TESTS_CONTAINER=1, which is what stops this from
# delegating a second time once it is inside. Arguments go straight through to
# tests/docker.sh, which is where they are checked.
[ "${DVLS_TESTS_CONTAINER:-0}" = 1 ] || exec ./tests/docker.sh "$@"

# The image installs all three. Checking anyway costs one line and turns a
# confusing suite failure into a sentence, if the Dockerfile ever drifts.
for t in curl jq python3; do
    command -v "$t" >/dev/null 2>&1 || { echo "missing $t in the test image" >&2; exit 1; }
done

rc=0

for s in deps mock oracle; do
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
