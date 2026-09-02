# dvls-cli tests

`./tests/run-all.sh` runs everything, **in a container**. All it wants on the
machine is podman or docker; the image builds the mock server and the go-dvls
oracle in one stage and runs the suite in another, so nothing here depends on
a Go toolchain being installed — see [How the container run
works](#how-the-container-run-works) below.

```sh
./tests/run-all.sh              # everything
./tests/run-all.sh --rebuild    # same, ignoring the layer cache
./tests/docker.sh mock          # one suite; --shell for a shell in there
```

There is no non-container mode and no fallback to one. With no engine
installed the run fails and says so: a harness that quietly ran somewhere
other than it reported would be worse than one that stops.

No DVLS instance and no network are needed except by `realtest.sh` and
`integrity.sh`, which skip themselves.

| suite | what it proves | independent of this tool? |
|---|---|---|
| `deps.sh` | that the tool's stated dependencies are the real ones: a full export runs on a PATH holding nothing but `bash`, `curl`, `jq` and the file utilities — no Go, no python3, no awk — and produces byte-identical output; and that the preflight names *every* missing tool at once, with the package that carries it | no |
| `mock.sh` | every feature end to end against `oracle/mockdvls`: export, the composed env file, `-list` staying value-free, `-no-env`, import including in-place update, a 1 MiB attachment, and the refusals — plus the traps the fixture sets (below) | no — the fixture is ours |
| `oracle.sh` | that dvls-cli puts the **same requests on the wire** as Devolutions' own Go client, *for the calls where go-dvls is right* | partly — see the warning below |
| `realtest.sh` | a real instance, read-only: authentication, TLS, and what the v1 listing actually returns | **yes** — real server |
| `integrity.sh` | a real instance, **writes**: sha256 round trip across two generations of three payloads (55 B, 1.3 KB with NULs, 1 MiB) plus a credential holding quotes, backticks, `$`, tab, newline and non-ASCII; and that a re-import updates in place rather than duplicating | **yes** — real server |

## The oracle is necessary and NOT sufficient

Read this before trusting `oracle.sh`.

It once passed completely — proving a client made byte-identical calls to
go-dvls — while that client was **broken**. go-dvls uploads a file through
`/api/attachment/{id}/document` and reads it back through
`/api/connections/{id}/document`, which is a different storage slot its own
upload never fills. Against DVLS 2026.2.14.0 the read fails outright and the
web UI shows *"The file was not saved in the database"*. The mock had been
built by reading go-dvls, so it inherited the same assumption and cheerfully
confirmed it.

A differential test against a reference implementation checks that you match
the reference. It cannot check that the reference is right. Only
`realtest.sh`, against a real instance, caught this — in about twenty minutes.

`oracle.sh` therefore excludes these classes of call, each for a stated reason:

| excluded | why |
|---|---|
| `GET /api/attachment*` | go-dvls has no attachment read path; nothing to compare |
| `GET /api/connections*` | this is the broken read; matching it means copying the bug |
| `GET /api/is-logged` | go-dvls preflights a session check before every request because its client is long-lived; a one-shot CLI logs in once. A lifecycle difference, not a protocol one |
| `POST /api/v1/login` | go-dvls can only authenticate as an application identity and must exchange it for a session token. dvls-cli carries a bearer token and has nothing to exchange |
| the **auth header** itself (`--allow-auth`) | for the same reason: go-dvls sends `tokenId`, dvls-cli sends `Authorization: Bearer`. A permanent difference in credential *type*, not in protocol — every other field of every call is still compared, and the reason is printed on every run |

Exclusions are printed with a count on every run, so the comparison cannot
quietly shrink.

## What the oracle still covers

Half of what this tool does has no specification. `/api/v1/vault/...` is
documented; `/api/connections`, `/api/connections/partial/save` and
`/api/attachment/*` are not, and the Swagger that would describe them is
behind Windows authentication on each instance. Reading
[go-dvls](https://github.com/Devolutions/go-dvls) is the only way to learn
them, and a reading can be wrong.

Authentication, pagination, vault and entry listing, credential reads, and the
three-call document create. It drives the **same mock server twice** — once
through go-dvls v0.20.1, once through dvls-cli — records every request, and
diffs the two recordings. A misread endpoint, a wrong query encoding, a
credential in the wrong header, or a pagination walk that stops early all show
up as a line in one trace and not the other.

Traces are compared as **sorted multisets**, not sequences: the order in which
a client visits independent entries is its own design choice, while the order
it walks pages of one listing is preserved inside each line's query string.

`oracle/vendor/` pins go-dvls at v0.20.1 (commit `c624dc0`, 2026-07-21) — the
revision the protocol was first read from. **Do not bump it casually.**
Upgrading replaces the oracle, and the suite would then confirm agreement with
a client nobody has read.

### Declared divergences

Two request fields differ from go-dvls on purpose. They are declared in
`oracle.sh` with `--allow KEY=REASON` and printed on every run rather than
hidden, so a deliberate departure keeps having to justify itself:

- **`title`** — go-dvls never sets it, so its attachments appear as a blank
  row in the DVLS attachments pane. Naming them after the file costs nothing.
- **`isPrivate`** — go-dvls hardcodes `true` while sending `private=false` in
  the same request's query string. It contradicts itself, so there is no
  reference behaviour to copy; a private attachment is visible only to the
  identity that created it, which for a shared cluster vault is the exact
  failure this design exists to avoid. **Still unverified against a real
  server** — see below.

Everything else go-dvls sends and dvls-cli does not (`description`,
`expiration`, `idString`, `connectionIDString`) is reported as a note: the
server treats those as optional, and sending empty strings for them would add
nothing.

## The fixture's traps

`oracle/mockdvls` is deliberately awkward, in the ways a real DVLS is:

1. **Pagination reports `totalPage` but not `totalCount`**, and serves 2
   entries per page regardless of the `pageSize` asked for. A client that
   understands only one of the stop conditions either truncates or loops.
2. **The server-side `path` filter is an unanchored prefix**, so asking for
   `k8s-stg` also returns `k8s-stg-old`. A client that trusts it writes a
   stale kubeconfig over the live one.
3. **The entry listing omits secret values.** Only the per-entry GET carries
   them. A client that reads the listing alone exports empty credentials and
   reports success.
4. **A Document entry's `data` is `{}`** — as the real v1 API returns it — so
   the file name is only discoverable through the attachment listing.
5. **`GET /api/connections/{id}/document` answers HTTP 200 with `result: 0`**,
   reproducing the real failure. A client that reads from there, or that
   ignores the envelope, writes the error text into a secret file.
6. **Access denied arrives in two different shapes.** `k8s-locked` denies with
   HTTP 403; `k8s-denied` denies with **HTTP 200 carrying `result: 2`**, which
   is what a real identity actually meets. A client can easily handle one and
   not the other — and the second one is invisible to a status-code check, so
   it reads as a successful read of an entry with no fields in it.
7. **A credential whose value ends with a newline** (`pem-key`, in `k8s-stg`).
   Every PEM private key does, and `"$(...)"` strips trailing newlines, so a
   value that crosses a command substitution unprotected arrives one byte
   short — silently, and no checksum against the vault matches again.
8. **A credential subtype with no field mapping** (`k8s-odd`). Exporting it as
   a variable holding the subtype *name* is worse than refusing: the file
   looks complete and the secret asked for is not in it.
9. **An attachment whose bytes are an error envelope** with HTTP 200
   (`k8s-envdoc`). Written out verbatim it becomes a kubeconfig containing
   *"Index was outside the bounds of the array."* — 0600, right file name, and
   wrong in a way nothing notices until a cluster refuses to come up.

It also holds a Document entry with **no attachment at all** (nothing to
fetch), and a **1 MiB** payload covering the full byte range — the size at
which a client that buffers a response in a shell variable stops working.

Traps 6-9 were added after a review found each one live in the client. Every
one of them produced a plausible-looking secrets directory and **exit status
0**, which is the only failure mode this tool genuinely has to prevent.

## Settled against the real instance (2026-07-31)

- The v1 listing **is type-agnostic** — one call returned `Document`,
  `Folder`, `Credential` and `RDPConfigured` entries. Documents show up as
  `Document/Certificate` with `data: {}`.
- Attachment round trip is **byte-perfect**, including NUL bytes.
- **In-place update works and needs no delete right.** `DELETE` returned 403
  for an add/edit identity; re-saving the attachment metadata with its id and
  re-posting the bytes returns `result: 1`.
- Posting bytes alone does **not** refresh the stored `size`, so a listing can
  report a stale length. Treated as information, not a failed transfer.

## Still unknown

**Whether `isPrivate: false` is honoured.** Upload a document, then read it
back **as a second identity**. Same-identity reads prove nothing.

## How the container run works

Go compiles `oracle/mockdvls` and `oracle/refclient` and does nothing else
here — neither the suite nor the tool needs it afterwards. A workstation with
`bash`, `curl` and `jq` runs dvls-cli perfectly well and may have no Go at
all, which is why the container is the default rather than an alternative.

`run-all.sh` hands itself to `tests/docker.sh`, which is also callable
directly when one suite or a shell is what you want:

```sh
./tests/docker.sh                 # build the helpers and run the whole suite
./tests/docker.sh deps mock       # named suites, in order
./tests/docker.sh --shell         # a shell in the test image
./tests/docker.sh --rebuild       # ignore the layer cache
```

The image sets `DVLS_TESTS_CONTAINER=1`; that is what keeps `run-all.sh` from
delegating a second time once it is inside.

podman or docker, whichever answers `info` first — a machine with the docker
CLI installed and no daemon running is common enough that picking by
`command -v` alone gives a much worse error. `CONTAINER_ENGINE=docker`
overrides the choice, `DVLS_TEST_IMAGE` the tag.

`tests/Dockerfile` is two stages, and the split is load bearing:

- **build** — `golang:1.26`, `go build -mod=vendor` against the pinned
  `oracle/vendor/`, so the oracle stays the revision somebody read and the
  build needs no network of its own. `CGO_ENABLED=0`, so the binaries do not
  depend on the runtime stage happening to share a libc with the builder.
- **run** — plain Debian with `curl`, `jq`, `python3` and `ca-certificates`
  added, and **no Go in it**. So a green containerised run is also evidence of
  what `deps.sh` asserts. It runs as a non-root user with the checkout
  root-owned and unwritable: a suite that needs to write inside the tree is a
  suite that would litter somebody's working copy.

Nothing is bind-mounted — the context is copied in at build time, so an edit
means a rebuild, which the layer order keeps to about a second (`oracle/`
changes rarely and is copied first; `tests/` and `dvls-cli.sh` last).

The live suites work from in the container, which is where they now run by
default. Their variables are forwarded
**by name** (`--env VAR`, never `--env VAR=value`), so no secret reaches the
host's process table. A container has no browser and no token cache, so it
cannot do the interactive `-login` dance; it does not need to — the bearer is
resolved on the host, through dvls-cli's own refresh, and forwarded:

```sh
export DVLS_SERVER_URL_REAL=https://gateway.hdi.at/dvls
export DVLS_VAULT_REAL=DEVOPS
export DVLS_FOLDER_REAL='k8s-secrets/cloud-dev'
./dvls-cli.sh -login            # on the host, once — a browser is needed
./tests/docker.sh
```

`DVLS_CA_BUNDLE` is forwarded as a *copy* mounted at `/ca/bundle.pem`, not as
the file itself: relabelling something under `/etc/pki` for SELinux would
outlive the test run.

## Running realtest

Read-only by default. Writing to a shared corporate vault is opt-in and needs
a scratch folder named explicitly.

```sh
export DVLS_SERVER_URL_REAL=https://gateway.hdi.at/dvls
export DVLS_VAULT_REAL=DEVOPS
export DVLS_FOLDER_REAL='k8s-secrets/cloud-dev'
export DVLS_API_KEY=...        # or just: ./dvls-cli.sh -login
./tests/realtest.sh
```

`DVLS_CA_BUNDLE` is only needed on a workstation behind TLS interception;
`gateway.hdi.at` presents a public Sectigo certificate, so curl's default
trust store is enough.

Only `cloud-dev` is writable today. Point `DVLS_REALTEST_WRITE` at a folder
you are allowed to write, or leave it unset and the suite stays read-only.
