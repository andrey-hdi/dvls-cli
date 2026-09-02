#!/usr/bin/env bash
#
# docker.sh - build the Go helpers and run the suite in a container.
#
# There is no non-container way to run this suite, on purpose. Go compiles
# oracle/mockdvls and oracle/refclient and is needed for nothing else, and a
# workstation that runs dvls-cli perfectly well may have no Go on it at all —
# so the build happens in here, and the tests run in a second stage that has
# no Go in it (tests/Dockerfile). With no container engine this fails, loudly:
# a harness that quietly ran somewhere other than it reported would be worse
# than one that stops.
#
# ./tests/run-all.sh delegates here, so a plain test run already does this.
# Call it directly to pick suites or get a shell:
#
#   ./tests/docker.sh                 the whole suite (tests/run-all.sh)
#   ./tests/docker.sh mock oracle     named suites, in order
#   ./tests/docker.sh --shell         a shell in the test image
#   ./tests/docker.sh --rebuild ...   build with --no-cache first
#
# podman or docker, whichever answers; CONTAINER_ENGINE overrides.
#
# The live suites run in here too. Nothing is mounted and no secret is ever
# passed on a command line: realtest.sh and integrity.sh need
# DVLS_SERVER_URL_REAL and friends, which are forwarded by name, and the
# bearer token is resolved on the host — through dvls-cli's own refresh, so an
# interactive `-login` session still counts — and handed over as an
# environment variable the engine never sees the value of.
set -uo pipefail
cd "$(dirname "$0")/.."

IMAGE="${DVLS_TEST_IMAGE:-dvls-cli-tests:latest}"
NO_CACHE=()
SHELL_MODE=0
ARGS=()

while [ $# -gt 0 ]; do
    case "$1" in
        --shell)    SHELL_MODE=1 ;;
        --rebuild)  NO_CACHE=(--no-cache) ;;
        # The header comment above IS the help text; printing it from the file
        # keeps the two from drifting apart.
        -h|--help)  awk 'NR>2 && /^#/ {sub(/^# ?/, ""); print; next} NR>2 {exit}' "$0"; exit 0 ;;
        --)         shift; ARGS+=("$@"); break ;;
        -*)         echo "unknown option: $1" >&2; exit 2 ;;
        *)          ARGS+=("$1") ;;
    esac
    shift
done

# ---- the engine -----------------------------------------------------------
# `info` rather than `command -v`: a Fedora box with the docker CLI installed
# and no daemon running is common, and its build failure is much less legible
# than picking the engine that actually answers.
ENGINE="${CONTAINER_ENGINE:-}"
if [ -n "$ENGINE" ]; then
    command -v "$ENGINE" >/dev/null 2>&1 \
        || { echo "CONTAINER_ENGINE=$ENGINE not found (unset it to auto-detect)" >&2; exit 1; }
else
    for c in podman docker; do
        command -v "$c" >/dev/null 2>&1 && "$c" info >/dev/null 2>&1 && { ENGINE="$c"; break; }
    done
fi
if [ -z "$ENGINE" ]; then
    cat >&2 <<'EOF'
error: no working container engine found (tried podman, then docker).

The test suite runs in a container and there is no way around it: Go builds
the two helpers under oracle/, and this is what keeps that off your machine.

  Fedora/RHEL:   sudo dnf install -y podman
  Debian/Ubuntu: sudo apt install -y podman
EOF
    exit 1
fi

printf '\033[1m>> %s build %s\033[0m\n' "$ENGINE" "$IMAGE"
"$ENGINE" build "${NO_CACHE[@]}" -f tests/Dockerfile -t "$IMAGE" . || exit 1

# ---- what to run inside ---------------------------------------------------
if [ "$SHELL_MODE" = 1 ]; then
    CMD=(bash)
elif [ "${#ARGS[@]}" -eq 0 ]; then
    CMD=(./tests/run-all.sh)
else
    CMD=()
    for a in "${ARGS[@]}"; do
        case "$a" in
            # `mock`, `mock.sh` and `tests/mock.sh` all mean the same thing.
            deps|mock|oracle|realtest|integrity|run-all) CMD+=("./tests/$a.sh") ;;
            *.sh)                                        CMD+=("./${a#./}") ;;
            *)                                           CMD+=("$a") ;;
        esac
    done
    # Several suites in one go: one container, no early stop, worst exit status
    # wins — the same contract run-all.sh has.
    if [ "${#CMD[@]}" -gt 1 ]; then
        CMD=(bash -c 'rc=0
for s in "$@"; do
    printf "\n\033[1m######## %s ########\033[0m\n" "$s"
    "$s" || rc=1
done
exit $rc' _ "${CMD[@]}")
    fi
fi

RUN=(--rm --init)
[ "$SHELL_MODE" = 1 ] && [ -t 0 ] && RUN+=(-it)

# ---- the live suites ------------------------------------------------------
# Forwarded by name (--env VAR, not --env VAR=value) so no value reaches the
# process table. Absent variables are left absent: realtest.sh and
# integrity.sh each skip themselves, which is what run-all.sh expects.
for v in DVLS_SERVER_URL_REAL DVLS_VAULT_REAL DVLS_FOLDER_REAL \
         DVLS_REALTEST_WRITE DVLS_INTEGRITY_FOLDER \
         DVLS_API_KEY DVLS_APP_KEY DVLS_APP_SECRET; do
    [ -n "${!v:-}" ] && RUN+=(--env "$v")
done

# A container has no browser and no token cache, so it cannot do the
# interactive `-login` dance. It does not have to: resolve the bearer on the
# host — dvls-cli refreshes it if it is stale — and forward that instead.
if [ -z "${DVLS_API_KEY:-}" ] && [ -n "${DVLS_SERVER_URL_REAL:-}" ]; then
    if tok="$(DVLS_SERVER_URL="$DVLS_SERVER_URL_REAL" ./dvls-cli.sh -token 2>/dev/null)" \
       && [ -n "$tok" ]; then
        export DVLS_API_KEY="$tok"
        RUN+=(--env DVLS_API_KEY)
        printf '   forwarding the bearer token from this host'\''s signed-in session\n'
    fi
fi

# A CA bundle is only needed behind TLS interception. Mount a copy rather than
# the file itself: relabelling something under /etc/pki for SELinux would
# outlive this test run.
CA_TMP=""
trap '[ -n "$CA_TMP" ] && rm -rf "$CA_TMP"' EXIT
if [ -n "${DVLS_CA_BUNDLE:-}" ]; then
    if [ -r "$DVLS_CA_BUNDLE" ]; then
        CA_TMP="$(mktemp -d)"
        cp "$DVLS_CA_BUNDLE" "$CA_TMP/bundle.pem" || exit 1
        chmod 755 "$CA_TMP"; chmod 644 "$CA_TMP/bundle.pem"
        opt=ro
        command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled 2>/dev/null && opt=ro,z
        RUN+=(--volume "$CA_TMP:/ca:$opt" --env DVLS_CA_BUNDLE=/ca/bundle.pem)
    else
        echo "warning: DVLS_CA_BUNDLE=$DVLS_CA_BUNDLE is not readable; not forwarded" >&2
    fi
fi

printf '\033[1m>> %s run %s\033[0m\n' "$ENGINE" "${CMD[*]}"
"$ENGINE" run "${RUN[@]}" "$IMAGE" "${CMD[@]}"
