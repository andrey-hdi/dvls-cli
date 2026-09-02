#!/usr/bin/env bash
#
# deps.sh - is the tool's own dependency list true?
#
# dvls-cli documents what it needs and refuses to start without it, listing
# everything missing at once. Two claims worth a test, because both are load
# bearing for how this thing gets deployed:
#
#   1. It runs with nothing but bash, curl, jq and the file utilities. No Go,
#      no python3 — those belong to the TEST suite, which is exactly why the
#      container in tests/Dockerfile builds the Go helpers in one stage and
#      runs the suite in another that has no Go in it.
#   2. The preflight reports every missing tool in one go, with the package
#      that carries it. Finding out one tool at a time, reinstalling, and
#      rerunning is somebody's afternoon.
#
# The check is a PATH holding only symlinks to what is allowed, so "it needs
# nothing else" is enforced rather than asserted.
set -uo pipefail
cd "$(dirname "$0")/.."
TMPDIR_T="$(mktemp -d)"
trap 'stop_mock; rm -rf "$TMPDIR_T"' EXIT
# shellcheck source=lib.sh
. tests/lib.sh
require_built

# The eleven tools the preflight checks for, plus the standard file utilities
# the script uses without announcing them. Every one of these ships in bash,
# coreutils, curl or jq — the four packages the tool's own error message names.
# Nothing else goes in, and notably not go, python3, awk or perl.
ALLOWED=(bash curl jq base64 tr wc cut head tail sed sort mktemp sha256sum
         cat chmod cp date dirname basename env find grep id install ln
         mkdir mv rm sleep stat touch xdg-open shred)

SANDBOX="$TMPDIR_T/bin"
mkdir -p "$SANDBOX"
# `command -v` answers with the name, not a path, for builtins — skip those:
# what is being built here is a PATH, and a builtin is not on it.
for t in "${ALLOWED[@]}"; do
    p="$(command -v "$t" 2>/dev/null)" || continue
    case "$p" in /*) ln -sf "$p" "$SANDBOX/$t" ;; esac
done

# ---- 1. nothing but the documented tools ----------------------------------

for absent in go python3 awk perl; do
    if PATH="$SANDBOX" command -v "$absent" >/dev/null 2>&1; then
        fail "the sandbox PATH leaks $absent (the rest of this suite proves nothing)"
        exit "$FAILED"
    fi
done
pass "the sandbox PATH has no go, python3, awk or perl on it"

start_mock
out="$TMPDIR_T/out"
if PATH="$SANDBOX" "$DX" k8s-stg "$out" >"$TMPDIR_T/export.log" 2>&1; then
    pass "a full export runs with only bash, curl, jq and coreutils on PATH"
else
    fail "a full export runs with only bash, curl, jq and coreutils on PATH"
    sed 's/^/      /' "$TMPDIR_T/export.log"
fi

# Not just exit 0 — the same bytes a normal run produces. A missing tool that
# the script tolerates quietly would show up here as a short file.
if [ -f "$out/dvls-composed.env" ]; then
    sandbox_sum="$(cd "$out" && ls | sort | xargs -I{} sha256sum {} 2>/dev/null | sha256sum)"
    full="$TMPDIR_T/out-full"
    "$DX" k8s-stg "$full" >/dev/null 2>&1
    full_sum="$(cd "$full" && ls | sort | xargs -I{} sha256sum {} 2>/dev/null | sha256sum)"
    expect_same "and produces byte-identical output to a run with a full PATH" \
        "$full_sum" "$sandbox_sum"
else
    fail "and produces byte-identical output to a run with a full PATH (no env file)"
fi
stop_mock

# ---- 2. the preflight ------------------------------------------------------
# No server is involved: the preflight runs before the arguments are even
# parsed, which is the point of it.

rm -f "$SANDBOX/jq" "$SANDBOX/curl"
pre="$(PATH="$SANDBOX" "$DX" k8s-stg "$TMPDIR_T/never" 2>&1)"; rc=$?

if [ "$rc" = 0 ]; then
    fail "a missing jq is fatal rather than a later mystery"
else
    pass "a missing jq is fatal rather than a later mystery"
fi
expect_contains "both missing tools are named, not just the first" "$pre" "curl"
expect_contains "both missing tools are named, not just the first (jq)" "$pre" "jq"
expect_contains "and counted, so the message cannot be half-read" "$pre" "2 required tool(s) missing"
expect_contains "the fix is spelled out for Fedora" "$pre" "dnf install"
expect_contains "the fix is spelled out for Debian" "$pre" "apt install"
if [ -d "$TMPDIR_T/never" ]; then
    fail "nothing is written when the preflight fails"
else
    pass "nothing is written when the preflight fails"
fi

# A coreutils tool has to resolve to its PACKAGE, or the advice sends someone
# looking for a project called sha256sum.
ln -sf "$(command -v jq)" "$SANDBOX/jq"
ln -sf "$(command -v curl)" "$SANDBOX/curl"
rm -f "$SANDBOX/sha256sum" "$SANDBOX/base64"
pre2="$(PATH="$SANDBOX" "$DX" -list k8s-stg 2>&1)" || true
expect_contains "a missing coreutils tool is named" "$pre2" "sha256sum"
expect_contains "and mapped to the package that carries it" "$pre2" "coreutils"
# Two coreutils tools are missing, so a naive message would say "coreutils
# coreutils". sort -u in the tool is what keeps it from doing that.
dnf_line="$(printf '%s\n' "$pre2" | grep -m1 'dnf install' || true)"
expect_same "the package list is deduplicated, not one entry per tool" \
    "1" "$(printf '%s\n' "$dnf_line" | grep -o coreutils | wc -l | tr -d ' ')"

exit "$FAILED"
