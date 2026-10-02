# dvls-cli

Moves git-ignored secrets between a [Devolutions Server](https://devolutions.net/server/)
vault and a local working tree, over REST only. bash + curl + jq, no
PowerShell, nothing to build, nothing to install from a container.

It is meant to be the **single boundary** between a project and its vault:
your own scripts sign in once and drive every read and write through it, so
the network protocol, the retry rules and the failure vocabulary live in one
place instead of being re-implemented per repo. It materialises a directory of
files and composes a `.env`; the caller does not care where the bytes came
from, only that the directory afterwards holds what it asked for.

The protocol facts this client is built on — the routes, the response shapes
and the several places the API disagrees with its own Swagger — are in
[dvls-rest-api.md](dvls-rest-api.md).

## Quick start

```sh
export DVLS_SERVER_URL=https://dvls.example.com
export DVLS_VAULT=MyVault

./dvls-cli.sh -login                              # once: OAuth device flow
                                                  # (unattended: export DVLS_API_KEY instead)

./dvls-cli.sh -list   secrets/app-prod            # names and types, never values
./dvls-cli.sh         secrets/app-prod ./secrets  # export
./dvls-cli.sh -import secrets/app-prod ./secrets  # upload / update in place
./dvls-cli.sh -json   secrets/app-prod s3         # one entry, raw JSON, values included
printf '{"apiId":"…","apiKey":"…"}' \
  | ./dvls-cli.sh -put secrets/app-prod s3 ApiKey # create/update one entry
```

| mode | does |
|---|---|
| *(default)* `<folder> <dir>` | export the folder into `<dir>` |
| `-import <folder> <dir>` | upload `<dir>`'s files into the folder |
| `-list <folder>` | names, types, and which variable each entry will contribute |
| `-json <folder> [entry]` | raw entry JSON, secret values included |
| `-put <folder> <entry> <subtype>` | create or update ONE Credential entry, data object on stdin |
| `-login` / `-logout` / `-status` | your own session |
| `-token` | print a bearer token, for scripts |
| `-vault-id` | print the vault's id, for scripts |
| `-whoami` | who the cached session belongs to |

| flag | env | does |
|---|---|---|
| `-server URL` | `DVLS_SERVER_URL` | base URL |
| `-vault NAME` | `DVLS_VAULT` | vault name |
| `-vault-id-is ID` | `DVLS_VAULT_ID` | a vault id resolved earlier, skipping the name lookup |
| `-api-key KEY` | `DVLS_API_KEY` | bearer token — an admin-issued API key, or an access token from `-login` |
| `-cacert FILE` | `DVLS_CA_BUNDLE` | PEM roots, **replacing** the built-in set |
| `-cluster NAME` | | the **set name** (see below); defaults to the folder's last part |
| `-as-is` | | `-import`: upload every file in `<dir>` under its own name |
| `-titles FILE` | | `-import`: TSV of `<filename>⇥<entry name>` for entries it creates |
| `-no-env` | | do not compose `credentials-<name>.env` |
| `-skip-duplicates` | | leave a variable two entries both produce out of the env file, with a warning, instead of failing |
| `-report-json` | | append one machine-readable outcome line to stderr |
| `-description TEXT` | | description for an entry `-put` creates |

**The set name** (`-cluster`, named for where this tool grew up) is what one
run's files are collectively called. On `-import` it selects the files to
upload — those suffixed `-<name>` — so a caller can point the tool at a
working tree holding several environments' files and get the right ones
picked. It does NOT name the composed export: that is always
`dvls-composed.env`, fixed and set-independent, so it cannot collide with a
name the caller uses for its own per-component files. A caller
that stages exactly what it means to upload passes `-as-is` instead and the
name only affects the env file.

`-cacert` / `DVLS_CA_BUNDLE` is there for a workstation behind TLS
interception; a server presenting a publicly-trusted certificate needs
neither.

The composed `.env` file is byte-reproducible regardless of locale. The
*directory listing* is not yours to assume, though — set `LC_ALL=C` if you
script around `ls` output, because names differing only in punctuation sort
either side of each other depending on collation.

## Stability over speed

This is a credentials utility. Every design choice below trades execution time
for the property that a run either produces correct output or fails visibly —
never something in between.

### Nothing is written until everything can be read

Export runs in two phases: first it fetches every entry's metadata and collects
*every* access failure, then — only if the whole folder is readable — it
writes. An identity that can list a folder but not read the entries inside it
is what a too-narrow API scope looks like from here, and it is the most likely
way this tool meets a fresh key. Fetching as it went would leave a directory
that looks like a successful export minus whatever was unreadable.

```
error: 3 of the entries in "locked-folder" cannot be read:
    unreadable-token — secret values: access denied — the API identity is not scoped to this entry
    unreadable-token-two — secret values: access denied — …
    unreadable-document — attachments: access denied — …

Nothing was written. This is almost always the API identity being
scoped to less than the folder it can list — ask for read access to
"locked-folder" and run again.
```

All denials at once, not the first one — a mis-scoped key usually denies more
than one thing, and finding out one run at a time is a bad afternoon. The
destination directory is not even created. The preflight costs no extra
requests; its results are cached and reused.

A denial is recognised in **both** shapes the server uses: HTTP 403, and HTTP
200 carrying `result: 2`. The second is the one a real API identity meets, and
a status-code-only check reads it as a successful read of an entry with no
fields in it — which is how a preflight built to prevent exactly this ends up
writing a credentials file full of holes and exiting 0.

The bytes are checked as well as the metadata: an attachment download that
comes back as a JSON error envelope with HTTP 200 is refused rather than
written out. Otherwise a config file ends up containing *"Index was outside the
bounds of the array."* at mode 0600 under the right file name.

Files land in a staging directory and are moved into place only once
everything has arrived, so a failure halfway through leaves the destination
exactly as it was rather than holding a mix of this run's files and the last
one's.

### Nothing is uploaded until every file passes

`-import` has the same two-phase shape, and needs it more: the vault has no
undo worth relying on. Entry creation cannot be retried, a Document entry
cannot be renamed, and deletion depends on who you are — a signed-in user can,
an application identity may not (`DELETE` answering 403 is a real
configuration). So anything a half-finished run creates may be litter an
unattended caller cannot clear.

Empty files are refused outright — replacing a stored secret with nothing
*passes* a checksum verification, because empty matches empty — and a
previously exported `credentials-<name>.env` is skipped with a note rather
than being fatal, so the documented round trip (export into a directory,
import that same directory) works.

Both preflights share one failure ledger. What they check is unrelated — HTTP
reads on one side, `stat` and `wc` on the other — and the advice they give
differs on purpose, so the wording stays at each site. Only the bookkeeping is
shared, because that is the part that drifts: the prose list, the machine-
readable array, the count and the exit status all describe the same failures,
and one function owning all four is the only way they cannot disagree.

`-import` resolves every attachment name before uploading, to tell a new file
from one already stored. That scan used to die on the **first** denial, so an
identity scoped to less than the folder learned about one entry per run — on
the side that writes, which is the side with no undo. It now reports every
affected entry at once, like the read side. Still fatal: without the full
picture it cannot tell create from update, and guessing risks a second entry
nobody can delete.

### Every upload is read back and checksummed

`"result": 1` means the server accepted the request, not that the payload
landed — this API has already been caught storing a file it could not return,
while reporting success and showing a size in the web interface. A silently
truncated secret is worse than a failed upload, because nothing tells you until
whatever consumes it refuses to start. Uploads therefore transfer twice, and
print `(verified)` only after the stored bytes match.

### Transient failures are retried, ambiguous ones never

Three attempts with a widening pause (`DVLS_RETRIES`, default 3), reported
rather than silent. "Transient" means a timeout, a dropped connection, or
429/5xx — a 401, 403 or 404 is answered the same way three times in a row, so
retrying one only delays the report by six seconds.

| call | retried | why |
|---|---|---|
| any read | yes | repeating it lands on the same object |
| bytes → a known attachment id | yes | replaces the same bytes |
| attachment metadata save carrying an `id` | yes | updates in place |
| `POST /api/connections/partial/save` | **never** | ignores a supplied `id` and creates a **new entry every time** |

### A failure that is not about the entry aborts the run

The preflight collects denials and walks past them — that is the whole point of
it. But only a failure that is *an answer about that entry* may be walked past:

| failure | treated as |
|---|---|
| `403`, or HTTP 200 with `result: 2` | a denial for that entry — collected, reported with all the others |
| `404` | the same; the entry went away since the listing |
| **`401`**, or `result: 10` (`WebApiRedirectToLogin`) | **fatal at once** — the session is gone, not this entry |
| **`000` / `429` / `5xx`, after its retries** | **fatal at once** — the server is answering nobody |

Without that split, an access token expiring mid-run — a 300-second event —
made the preflight ask a doomed question once per entry and then report *"ask
for read access"*, which is the wrong advice for a token problem. On an
eight-entry folder that was 14 requests where 7 will do; on a large one it is
one wasted request per entry. `-list` was worse: it collected the denials,
printed a table of them and **exited 0**.

`tests/mock.sh` asserts this by request count, since exit status alone cannot
tell the two behaviours apart.

That last row is the expensive one. Retrying an entry creation after an
ambiguous failure silently leaves two entries where one was wanted, and an
identity scoped to add/edit may not be able to remove either. `tests/mock.sh`
proves the rule by performing the save and *then* losing the answer — failing
before the handler would prove nothing, since retrying a request that never
arrived is harmless.

### An export says who last changed each file

DVLS records `modifiedUsername` and `modifiedDate` on every attachment, so a
stored copy that is not the one this tool last uploaded is visible without any
extra bookkeeping:

```
  app-prod.conf (2243 bytes, last changed by j.smith@example.com)
```

A checksum of our own was tried here and **removed**. DVLS offers none — no
hash field, no `ETag`, nothing in the Swagger, and no user-defined attribute
anywhere in the REST API (`tags` is the only extensible field, and a Document
entry rejects every edit after creation with `HTTP 422`). The only place one
would fit is the attachment's free-text `description` — and a digest this tool
writes beside bytes this tool wrote is **self-attested**: it proves nothing a
corrupting server could not equally fake, while a perfectly legal edit in the
web UI invalidates it and turns correct behaviour into a failure someone has
to clear by hand. The server's own audit fields answer the same question
without being either.

### One credential type: a bearer token

Either an OAuth access token from a signed-in person (`./dvls-cli.sh -login`)
or an API key issued by a DVLS admin for something unattended —
indistinguishable here, which is the point. The older application identity
that needed `/api/v1/login` and a `tokenId` header is not supported; it was a
second protocol for no benefit.

**No credential ever reaches a command line.** `/proc/PID/cmdline` is
world-readable, so the token goes into a 0600 file that curl reads with
`-H @file`. Passing `-H "Authorization: Bearer …"` would put a live credential
in `ps` output for the whole length of every transfer, and a 1 MiB bundle over
a VPN is not brief.

### Failures are bounded, files are 0600 from the outset

A failing run must cost a handful of requests, not a thousand. That is not
automatic: `fetch_pages` runs inside `"$(fetch_pages …)"`, so the signalled
exit `die` uses cannot interrupt it — the trap cannot fire while the shell is
waiting on the very subshell that is looping. The paging loop therefore checks
its own pipeline status and refuses to mistake an unparseable page for an empty
one. Until it did, a denied listing walked all the way to `MAX_PAGES`, asking
the same forbidden question **1001 times**; an expired token was enough to
trigger it.

`--connect-timeout 15 --max-time 300` on every call. A bootstrap that hangs is
worse than one that fails: the failure is visible, the hang is discovered when
somebody notices the pipeline has been sitting there for an hour.

Secret files are *created* 0600, not chmod'd afterwards, and a failed fetch
leaves no half-written file under the real name.

### Only the first failure speaks

A failure deep in a subshell unwinds through the callers that were waiting on
it, and each of those has its own, vaguer account of what went wrong. Reporting
all of them buries the specific cause above a generic one, so exactly one
message is printed — whichever caller got there first, which is the proximate
cause by construction. The same rule governs the `-report-json` envelope.

### The caller keeps the state

dvls-cli is stateless by design and callers invoke it once per operation, so
the vault name→id lookup was a request on every single invocation — for an id
that never changes. The caller is where the state lives, so it resolves once
and passes the id back in:

```sh
export DVLS_API_KEY="$(./dvls-cli.sh -token)"       # sign in once
export DVLS_VAULT_ID="$(./dvls-cli.sh -vault-id)"   # resolve the vault once
```

That is one request fewer on **every** invocation, in every mode.

`-put` gained a second saving that needs no opt-in: it used to issue **two
requests with an identical query string** — one to check the folder exists, one
to check the entry does. The server's path filter returns a folder's own entry
alongside its children, so a single response answers both. (On the
folder-*creation* branch the listing is reissued, because the cached one
predates the folder just made.)

Measured against a real server:

| mode | before | now | with `DVLS_VAULT_ID` |
|---|---|---|---|
| `-put` (update) | 5 | 4 | **3** |
| `-put` (create) | 4 | 3 | **2** |
| `-list`, export, `-import` | *n* | *n* | ***n*−1** |

`-put` is the one called in a loop, which is where it matters: a run over
thirty entries goes from 150 requests to **92** (two to resolve token and
vault, then three each). Over a VPN every one of those is a fresh TLS
handshake.

The other modes scale as `1 + 1 + entries + credentials + attachments`, and
that part is irreducible — measured, not assumed. The entry listing withholds
sensitive fields under every parameter tried, entry details never mention
attachments, and no bulk route exists.

A supplied id is taken **on trust**, because checking it would cost the very
request the caller is trying to avoid. The failure that creates is that a wrong
id makes *every* folder look empty or denied, and the folder gets blamed for a
vault problem. So the id is verified on the failure path only — one request, on
a run that has already gone wrong, where a round trip costs nothing and being
precise costs everything:

```
error: vault id "00000000-…" (from DVLS_VAULT_ID) is not a vault this identity
can see — that, not the folder, is what is wrong here. Vaults it can see:
MyVault=130ce0d7-…, User vault=eeb563d7-…
```

With a *correct* id and a folder that genuinely is not there, the folder is
still what gets blamed. The happy path pays nothing either way.

## Structured outcome, for orchestration

`-report-json` appends **one line of JSON to stderr, last**, describing how the
run ended. Everything else is unchanged — the prose stays, the flag only adds a
line, so `tail -1 | jq` is the whole parse.

It cannot go on stdout: `-json`, `-token`, `-vault-id`, `-whoami` and `-list`
all put payload there.

```console
$ dvls-cli.sh -report-json secrets/app-prod ./secrets 2>&1 >/dev/null | tail -1
{"ok":true,"reason":"ok","mode":"export","message":"exported 4 item(s) from …",
 "folder":"secrets/app-prod","cluster":"app-prod","written":4,"variables":5}
```

**Branch on `reason`, never on `message`.** The reason is a closed vocabulary
and a contract; the message is prose and its wording may change.

| group | reasons |
|---|---|
| identity | `not-authenticated`, `access-denied` |
| target | `vault-not-found`, `vault-ambiguous`, `vault-id-invalid`, `folder-not-found`, `entry-not-found`, `parent-folder-missing` |
| server | `server-unavailable`, `server-refused`, `page-unreadable`, `pagination-broken` |
| integrity | `upload-corrupted`, `upload-unverifiable`, `upload-failed`, `attachment-empty`, `attachment-unreadable`, `attachment-name-unsafe`, `id-missing` |
| data | `subtype-mismatch`, `unsupported-subtype`, `duplicate-variable`, `duplicate-filename`, `empty-source-file`, `no-matching-files`, `nothing-exported` |
| aggregate | `entries-unreadable`, `files-unusable` |
| local | `usage`, `missing-config`, `missing-tool`, `unsupported-bash`, `local-io`, `internal` |

The aggregates carry what prose cannot — every failure, itemised:

```json
{"ok":false,"reason":"entries-unreadable","mode":"export","count":3,
 "failures":[{"entry":"unreadable-token","stage":"secret-values","reason":"access-denied","http":"403"},
             {"entry":"unreadable-document","stage":"attachments","reason":"access-denied","http":"403"}]}
```

`-list`'s per-entry denials are deliberately **not** fatal — finding out how far
an identity reaches is what `-list` is for — so they ride in the *success*
envelope as `denied[]`.

Three guarantees worth relying on:

- **Exactly one envelope per run.** The first cause wins, on the same principle
  as the prose: a failure deep in a subshell unwinds through callers that each
  have a vaguer account of it.
- **Always an envelope.** An `EXIT` trap emits `{"ok":false,"reason":"internal"}`
  if the run ends without one — an unbound variable, a signal, a bug in here.
  Otherwise the contract is false exactly when a caller needs it most.
- **Never a secret.** Identifiers and classifications only: entry names, paths,
  file names, status codes. An envelope is far more likely to be logged than
  prose was, which makes that rule stricter here, not looser. `tests/mock.sh`
  asserts it against the fixture's known values.

## One parse per response

Not a performance goal in itself — it is why the code is shaped the way it is,
and worth knowing before editing it.

Every jq program lives in a constant (`JQ_LIB`, `JQ_COMPOSE`, `JQ_ATT_ROWS`,
`JQ_ENTRY_ROW`, `JQ_UNWRAP`) and every HTTP response is decoded **once**,
producing everything its caller needs — including the envelope verdict. Data
crosses into the shell as `@sh`-quoted assignments consumed with `eval`, which
costs no process, rather than as fields that then need decoding.

An eight-entry export spawns **66 processes, 21 of them curl** — down from 197.
The remaining jq calls are one per response that needs parsing. Two
consequences worth preserving:

- **No secret value is ever held in a shell variable.** The env file is
  composed by a single jq program: bytes go response → jq → `0600` file.
- **HTTP requests are the floor, and stay there.** Batching them into fewer
  curl invocations was considered and rejected: it would take retry and the
  transient/permanent classification from per-call to per-batch, and that
  reporting is the reason the rest of this document is true.

## What it reads, and why in two ways

**Attachments** — the file-shaped secrets: configs, key bundles, certificates,
anything whose value is a file rather than a field. Written out verbatim. They
hang off any entry, of any type. External Secrets Operator **cannot** read
these; its DVLS provider supports Credential and Secret entries only, so
attachments are bootstrap-only by construction.

**Credential entries** — the structured secrets. Composed into one
`credentials-<name>.env` for shell scripts, *and* readable in-cluster by
External Secrets from the very same entries. One authoring surface, two
consumers, no duplication.

Credential entries are written one at a time through `-put <folder> <entry>
<subtype>`, which takes a JSON object of data fields on stdin, merges into an
existing entry rather than blanking fields it does not own, and creates at
most the folder's leaf. A blind write-back of a flattened `.env` would
destroy the field structure, so the export→import round trip deliberately
skips the composed env file; deciding WHICH entries and fields a variable
belongs to is the caller's job, not this tool's. `-json <folder> [entry]` is
the matching raw read.

`-import` **updates in place** when a file of that name is already there: the
attachment's metadata is re-saved and its bytes replaced. That needs no delete
right, which matters — an identity scoped to add/edit is the right shape for
automation.

The `-<name>` suffix on an uploaded file is a **selector, not a storage
format**. It exists so a caller can point this at a working tree holding
several environments' files and get the right ones picked. A caller that
instead stages exactly what it means to upload in a private temp directory,
one file at a time, has nothing to select and passes **`-as-is`** to upload
each file under its own name (`signing.key`, not `signing.key-app-prod`). Opt-in
on purpose: uploading everything in a directory is the wrong default for a
caller that pointed at a working tree, where the unmatched files are exactly
why the filter exists.

### The caller names the entries

An entry name is **permanent** — a Document entry rejects every edit after
creation — so guessing one from a file name is a guess that cannot be taken
back. This client does not know what `signing.key` contains and must not
learn: teaching it one repo's file names is how a generic boundary stops being
one. **`-titles FILE`** takes a TSV of `<filename>⇥<entry name>` and the caller
supplies the answer, having staged the files in the first place:

```
app-prod.conf	application config for app-prod
signing.key	JWT signing key for app-prod
```

The map is read before anything is uploaded, so a malformed one costs nothing.
A file with no row falls back to the built-in naming — which still carries
three `kubeconfig-*` / `talosconfig-*` / `talos-secrets-*` patterns from this
tool's origin, kept only so names already in a vault stay reproducible. New
callers should pass `-titles` rather than rely on them.

Documents are created with `dataMode: 3`. `dataMode: 2` claims an inline
payload that only the attachment actually holds, and DVLS then shows a
permanent red *"The file was not saved in the database"* banner on an entry
whose bytes are perfectly intact. The visible cost is that the Overview tab
renders the file name under a **URL** heading, since dataMode 3 means URL
mode; the real name is read from the attachment listing, never from there.

## How an entry becomes a variable

Field names come from go-dvls's `ToCredentialMap` — the same names External
Secrets publishes as the keys of the generated Secret, so an ExternalSecret's
`remoteRef` and this tool cannot disagree about what an entry is called.

The variable name is the entry name upper-snaked. Subtypes carrying a single
secret (`AccessCode`, `ConnectionString`) give a bare variable; everything else
suffixes the field:

| entry | subType | variable |
|---|---|---|
| `deploy-token` | AccessCode | `DEPLOY_TOKEN` |
| `s3` | ApiKey | `S3_API_ID`, `S3_API_KEY` |
| `2fa-token` | AccessCode | `_2FA_TOKEN` |

Keyed on the subtype, not on how many fields happen to be filled in: an ApiKey
entry with only `apiKey` set would otherwise export as `$S3` today and silently
become `$S3_API_KEY` the day somebody fills in `apiId`.

A leading underscore is added when the name would otherwise start with a
digit. A shell variable may not, and the composed file would be written
happily and then fail to source with *"not a valid identifier"* — losing
**every** variable in it, not just the offending one.

Values are single-quoted with the usual `'\''` escape (jq's `@sh`), so a
secret containing `$`, a backtick, a newline or non-ASCII survives being
`source`d intact. An unquoted backtick in a token is command execution as
whoever sourced the file. A **trailing** newline survives too, and every PEM
private key ends with one: no value crosses a command substitution, which is
what strips them.

Variables are emitted in codepoint order, so the same vault always composes the
same file. The previous `sort` was locale-collated, which meant the order
depended on the caller's `LC_ALL`.

### The name is derived per BYTE

`ü` is two bytes, so `bücher-token` becomes `B__CHER_TOKEN` — two underscores,
not one. This matters because a variable name is a published interface:
something already sources it, and a rename is invisible until whatever depended
on it finds the variable unset.

It is written as arithmetic on codepoints (`explode` → UTF-8 byte width →
`implode`) rather than the `gsub("[^A-Za-z0-9]"; "_")` that anybody would reach
for first. Measured over a corpus of 14 names, the regex form disagrees on
**every** non-ASCII one; this form on none. It also needs no regex engine, so it
does not vary with how jq was built.

Only `a`–`z` change case, deliberately. A full Unicode fold would turn `ß` into
`SS` and `ﬁ` into `FI`, renaming those entries' variables.

`tests/mock.sh` holds a golden table of eleven names — 2-, 3- and 4-byte
characters, the case-folding traps, a leading digit, punctuation runs —
asserted by value, so any reimplementation has to produce the same names or
fail loudly.

That derivation is all this tool does. **Which** entry a given secret belongs
in, and what your scripts want the variable called, is not its business: that
convention belongs one level up, in the calling project, and is worth writing
down there.

Export one **leaf** folder, not a parent. A real vault reuses entry names
across sibling folders — three `ews-user` entries, one per environment — and
exporting a parent that contains several is refused, naming both paths so the
fix is obvious (a narrower `<folder>`, not a rename).

When the parent is the only sensible unit — a caller that wants a few known
variables out of a folder other people also keep entries in — pass
`-skip-duplicates`. Each ambiguous variable is then left out entirely (picking
one would be a guess), warned about on stderr, and named in the file itself on
a `# skipped-duplicate⇥VAR⇥path⇥path…` comment line, so the caller can still
refuse if it is a variable it needed.

## Shell traps this code was bitten by

Each of these was a real bug, found by testing — they apply equally to any
script around this tool:

- **`%b` and `echo -e` are unsafe with DVLS paths.** Every path contains
  backslashes, and `\c` in `secrets\config` means "stop printing here",
  swallowing the rest of the line. Use `printf '%s'`.
- **`IFS=$'\t'` collapses adjacent tabs**, because tab is IFS whitespace. An
  empty TSV column silently shifts every later column left — so use a `-`
  placeholder rather than an empty column in any TSV you feed this.
  Server-supplied strings cross into the shell `@sh`-quoted for the same
  reason: a tab or newline in a file name cannot corrupt the record.
- **`"$( )"` strips trailing newlines**, and every PEM key ends with one. The
  tool avoids this by never letting a secret value cross a command
  substitution; anything you write around it has to make its own arrangement.
- **`cmd | func` runs `func` in a subshell**, so anything it assigns is
  lost. Request bodies go through 0600 files and HTTP status through
  globals, never through pipes into functions.
- **A herestring is a temp file on bash < 5.1.** `<<<` is used only for data
  that carries no secret; anything holding one is fed through a pipe, or it
  would land in `$TMPDIR` in plaintext.
- **A verifier must not read its own writes.** A backend-aware pull once made
  the tool "verify" the vault against itself — passing every check while
  proving nothing. Verify an upload against the local source files, never
  against a pull.

## Requirements

`curl` (7.55 or newer, for `-H @file`), `jq`, coreutils and **bash 4 or
newer**. The script checks all of it up front and reports everything missing at
once, with the install command.

bash 4 is not cosmetic: every cache is an associative array — the per-entry
attachment and detail caches, and the map that catches two entries offering the
same file name. bash 3.2 accepts `declare -A` syntactically, then treats every
write as index 0, so those checks stop working rather than failing.

```sh
sudo dnf install -y curl jq          # Fedora
sudo apt install -y curl jq          # Debian/Ubuntu
```

The test suite wants more than that — `python3` to compare request traces, and
`go` to build the mock server and the go-dvls oracle — so it runs in a
container and asks only for podman or docker. Those stay development
dependencies of the *tests*: running the tool needs neither, and
`tests/deps.sh` proves it by exporting a whole folder on a PATH that has
neither on it. The container earns that claim too, since the stage the suite
runs in has no Go in it.

There is no non-container mode: with no engine installed, the run fails and
says so rather than testing something other than what it reports.

## Testing

`./tests/run-all.sh`, which builds and runs everything in a container —
podman or docker, whichever answers — so a machine with no Go still runs the
whole suite, and one with no engine fails loudly instead of running something
else. `./tests/docker.sh mock` picks a single suite. No DVLS instance is
needed except by `realtest.sh` (read-only) and `integrity.sh` (writes), which
skip themselves unless pointed at one:

```sh
export DVLS_SERVER_URL_REAL=https://dvls.example.com
export DVLS_VAULT_REAL=MyVault
export DVLS_FOLDER_REAL=secrets/app-prod        # realtest.sh: read-only
export DVLS_INTEGRITY_FOLDER=secrets/cli-test   # integrity.sh: WRITES here
```

Those variables reach the container too: they are forwarded by name, so no
secret lands in the host's process table, and the bearer token is resolved on
the host — an interactive `./dvls-cli.sh -login` session counts — since a
container has neither a browser nor a token cache.

Point `integrity.sh` at a scratch folder you are willing to litter: it leaves
four `<stamp>-donotuse-itsatest-*` entries behind per run, since the tool has
no delete.

**Only the live suites are proof.** Every defect that mattered was found by
`integrity.sh` against a real instance, never by the mock — including one case
where the mock was green while the client was fundamentally broken, because
the mock had been built from the same wrong assumption. `mock.sh` earns its
place for the failure paths that cannot be staged live, and it has grown to
cover the ones this tool actually met:

- a server returning 403, and the HTTP 200 + `result: 2` shape it really uses
- pagination boundaries, and a listing denied *permanently* — asserted by
  **request count**, because a client walking to `MAX_PAGES` still exits
  non-zero and, against a local mock, does it fast enough to look healthy
- an expired session mid-run, asserted the same way: it must stop at the first
  entry, not ask once per entry
- a silently truncated upload
- an entry creation whose answer is **lost after the save happened** — the only
  version of that test which can tell a client that retries creation apart from
  one that does not
- the naming golden table, and that no secret reaches a `-report-json` envelope

It is a cheap pre-flight, not evidence of correctness.

See [tests/README.md](tests/README.md) for what each suite proves and why the
differential test against go-dvls is necessary and **not sufficient**.

## Not implemented

- **Batch writes.** `-put` is one entry per invocation, deliberately —
  callers reuse one token and invoke per operation; predictability beats
  round-trip counts.
- **Batched HTTP.** Considered and rejected — see *One parse per response*.
- **Delete.** Deliberately absent, and not needed: updates happen in place.
- **Document entry renames.** A Document entry cannot be updated at all — the
  v1 `PUT` answers 422 and `partial/save` duplicates. Its name and description
  are fixed at creation.
