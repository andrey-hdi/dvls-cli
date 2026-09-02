# tests/Dockerfile - build the Go helpers, then run the suite without Go.
#
# Two stages, and the split is the point. Go builds oracle/mockdvls and
# oracle/refclient; the stage that runs the tests does not have Go in it. So
# a green run is also evidence of what the tool claims about itself: bash,
# curl, jq and coreutils, nothing more. python3 is here for tests/tracediff.py
# — the suite needs it, the tool does not.
#
# Built and run by tests/docker.sh, which picks podman or docker. Both base
# images are registry-qualified because podman refuses to guess.

ARG GO_IMAGE=docker.io/library/golang:1.26
ARG RUNTIME_IMAGE=docker.io/library/debian:trixie-slim

FROM ${GO_IMAGE} AS build
WORKDIR /src/oracle
# The vendor directory pins go-dvls at v0.20.1 — the revision the protocol was
# read from. -mod=vendor keeps the build offline and keeps the oracle from
# quietly becoming a different client than the one anybody read.
COPY oracle/go.mod oracle/go.sum ./
COPY oracle/vendor ./vendor
COPY oracle/mockdvls ./mockdvls
COPY oracle/refclient ./refclient
# CGO off so the binaries also work outside this image — a container run can
# leave them behind for a host run, whatever libc the host has.
RUN CGO_ENABLED=0 go build -mod=vendor -trimpath -o /out/ ./...

FROM ${RUNTIME_IMAGE}
# bash, coreutils, sed, grep and findutils are essential packages in Debian and
# are already here. These four are not: curl and jq the tool needs, python3 the
# trace diff needs, ca-certificates only for the live suites against a real
# instance.
# Quiet only to keep the build log readable: an install this
# ordinary should not print 40 lines of progress bars over a test run.
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get -qq update \
 && apt-get -qq install -y --no-install-recommends -o Dpkg::Use-Pty=0 \
        ca-certificates curl jq python3 >/dev/null \
 && rm -rf /var/lib/apt/lists/*

# Non-root, because the tool writes secrets 0600 and roots read everything.
RUN useradd --create-home --uid 1000 tester

WORKDIR /src
COPY --from=build /out/mockdvls /out/refclient ./oracle/bin/
COPY dvls-cli.sh ./
COPY tests ./tests
# The tree stays root-owned and unwritable to the test user on purpose: a suite
# that needs to write into the checkout is a suite that would litter somebody's
# working copy. Everything transient goes to TMPDIR.
USER tester
# DVLS_TESTS_CONTAINER is the recursion guard: run-all.sh hands itself to
# tests/docker.sh unless it is already inside the image.
ENV HOME=/home/tester \
    DVLS_TESTS_CONTAINER=1
CMD ["./tests/run-all.sh"]
