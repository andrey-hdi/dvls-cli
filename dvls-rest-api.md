# The Devolutions Server REST API, as far as we need it

Everything here was read out of
[go-dvls](https://github.com/Devolutions/go-dvls) **v0.20.1** (commit
`c624dc0`, 2026-07-21), Devolutions' own Go client — and then **corrected
against a real instance**, which is the only reason it is right. Two things
below contradict go-dvls outright. Where they do, the instance won.

Our instance is `https://gateway.hdi.at/dvls`, **DVLS 2026.2.14.0**.

This file lives next to [`dvls-cli.sh`](dvls-cli.sh), the client built on it.
Last verified 2026-08-03, during and after the KeePass → DVLS migration;
everything marked *measured* cost real time to find and is in Devolutions'
documentation nowhere.

## Two APIs, not one

| | versioned | web-interface |
|---|---|---|
| routes | `/api/v1/vault…` | `/api/connections…`, `/api/attachment…` |
| documented | yes | **no** |
| stability | contract | convention only |
| what lives here | vaults, entries, credential values | everything file-shaped |
| External Secrets uses | this | nothing |

The split matters more than it looks. The documented half is enough for
credentials and therefore enough for External Secrets. Binaries — kubeconfigs,
talosconfigs, the Talos secrets bundle — exist **only** on the undocumented
half. That is the whole reason a bespoke client had to be written instead of
using the ESO provider for everything.

## Getting the Swagger

The spec is on the instance but **a DVLS API key will not open it**:

```
GET https://gateway.hdi.at/dvls/swagger/v1/swagger.json
 -> 401, WWW-Authenticate: Negotiate, NTLM
```

That is IIS Windows Authentication, which runs *before* DVLS's own auth — an
`Authorization: Bearer` or `tokenId` header never reaches the application.
Verified: both still 401.

To fetch it, use a **domain identity**:

- domain-joined Windows, in a browser: open the URL, IIS does SSO. Or
  `Invoke-WebRequest -UseDefaultCredentials -Uri … -OutFile swagger.json`
- Linux with Kerberos: `dnf install krb5-workstation`, `kinit you@REALM`, then
  `curl --negotiate -u : -o swagger.json https://gateway.hdi.at/dvls/swagger/v1/swagger.json`
- the interactive UI is at `/dvls/swagger/index.html`, same auth

Note `/dvls/api/docs` is **not** an endpoint. Every unmatched `/api/*` path
returns the same 1594-byte Angular shell, so a 200 there means nothing; the
in-app API documentation is a client-side route inside the SPA.

`/api/public-instance-information` is anonymous and reports the version.

The fetched spec is thin: **7 paths and 13 schemas**. `/api/attachment` and
`/api/connections` — everything file-shaped — are **not in it at all**
(*measured*).

## Authentication

Three schemes exist. dvls-cli uses the first two, which share one header;
the third is retired here but is what go-dvls still does.

**OAuth2 device flow — a signed-in person** (what `dvls-cli.sh -login`
does). All *measured*, because the vendor KB stops after obtaining the token
and never shows it being sent to an endpoint:

- endpoints from `/.well-known/openid-configuration`; `client_id=dvls`
  (the OIDC client DVLS ships), scope `openid offline_access`. **Nothing
  needs enabling server-side.** The `api` scope the server advertises is
  neither granted to that client nor needed.
- send the access token as `Authorization: Bearer <token>` → 200. Sending it
  as `tokenId: <token>` → **401**.
- the access token lives **300 s**, with a **rotating refresh token**
  (OpenIddict): every refresh replaces both, and keeping the old refresh
  token works exactly once. Never copy a token cache between machines — the
  two would invalidate each other on every use.

**API key** (admin-issued, for unattended runs) — `Authorization: Bearer
<key>`. No login, no expiry handling. Identical header to the OAuth token,
so a client needs exactly one code path for both.

**Application key + secret** — *retired here 2026-08-03; kept for
reference.* Trade them for a session token:

```
POST /api/v1/login
Content-Type: application/x-www-form-urlencoded

AppKey=…&AppSecret=…
-> {"tokenId": "…"}
```

then send `tokenId: <token>` — *not* `Authorization` — on every request. Bad
credentials come back as **HTTP 200 with an empty `tokenId`**, not 401, so an
empty token has to be treated as failure explicitly. It is a second protocol
for no benefit, which is why the application identity was removed.

The session expires, so go-dvls calls `GET /api/is-logged` before *every*
request and re-logs-in when it answers the bare literal `false`. That matters
for a long-lived client object; a one-shot CLI that logs in and exits seconds
later does not need it, and dvls-cli skips it. The endpoint answers a bare
JSON literal (`true`/`false`), not an object, which is worth knowing if you do
call it.

## The response envelope

JSON responses carry `result` and `message` alongside their payload. `result`
is a `SaveResult`: **1 is success**, and DVLS answers **HTTP 200 for
application-level failures** like access-denied, with the detail only in
`result`. Read endpoints omit the field, so a client must distinguish "absent"
from "0" or it reports every successful read as an error.

Access denied in particular arrives as **either HTTP 403 or HTTP 200 with
`result: 2`** (*measured*). A status-code-only check reads the second form as
a successful read of an empty entry — the exact hole a preflight exists to
close.

```
0 Error   1 Success   2 AccessDenied   3 InvalidData   4 AlreadyExists
5 MaximumReached   6 NotFound   7 LicenseExpired   8 Unknown
9 TwoFactorTypeNotConfigured   10 WebApiRedirectToLogin   11 DuplicateLoginEmail
```

## Vaults and entries — the documented half

```
GET /api/v1/vault?pageNumber=N&pageSize=100
GET /api/v1/vault/{vaultId}/entry?path=…&name=…&pageNumber=N&pageSize=100
GET /api/v1/vault/{vaultId}/entry/{entryId}
POST/PUT/DELETE the same routes
```

There is no lookup-by-name: `GetByName` lists everything and filters
client-side.

**Pagination** reports `currentPage`, `pageSize`, `totalCount`, `totalPage` —
but not always all of them, and the server may ignore the requested
`pageSize`. Stop on an empty page, *or* on having seen `totalCount`, *or* on
reaching `totalPage`; relying on one alone either truncates or loops forever.

**Folder paths use a backslash**, and the server's `path` filter is an
**unanchored prefix**: asking for `k8s-stg` also returns `k8s-stg-old`.
go-dvls re-filters client-side (`path == want || path.startsWith(want + "\")`)
and so must anything else.

**Credential values arrive inline** on the single-entry GET. There is no
reveal call. The legacy `POST /api/connections/partial/{id}/sensitive-data`
exists for the older entry shapes (host, website, certificate password) only.

### Writing Credential and Folder entries (what `-put` does)

The v1 controller creates and updates **Credential and Folder** types (and
nothing else — a Document answers 422, below). All *measured*:

```
POST /api/v1/vault/{vaultId}/entry
  {"name": …, "path": <PARENT>, "type": "Folder", "subType": "Folder", "data": {}}
  {"name": …, "path": <folder>, "type": "Credential", "subType": "ApiKey",
   "description": …, "data": {"apiId": …, "apiKey": …}}

PUT  /api/v1/vault/{vaultId}/entry/{entryId}     -> update in place
```

- **The folder path asymmetry is the server's, not a typo:** a folder's own
  entry reports its `path` as **itself** (`k8s-secrets\cloud-dev\hetzner`
  with `name: hetzner`), but *creating* one carries the **parent** in
  `path`. Mixing the two up creates a folder inside itself.
- **Update = GET the entry, modify, PUT the whole body.** Within `data`, the server **keeps a field the PUT omits**; only a field sent explicitly as `""` or `null` is cleared. Measured 2026-09-30 on a `Credential/Default` entry (vault DEVOPS): starting from `username` + `password`, PUT `{"password": …}` left `username` unchanged, while PUT `{"username": "", "password": …}` and `{"username": null, …}` both cleared it. Other subtypes were not measured. This corrects an earlier note here claiming a sparse `data` blanks every field it omits. Consequence for go-dvls clients: its data structs tag every field `omitempty`, so an empty field is never sent and **a field cannot be cleared through go-dvls types**; the request has to carry the field explicitly (ESO's DVLS provider sends a struct without `omitempty` for that update).
- POST creation is **not safely repeatable** (a retry after an ambiguous
  failure can duplicate); PUT is id-targeted and is.

**Deletion is a right of its own:** `DELETE /api/v1/vault/{vault}/entry/{id}`
worked for a signed-in user, and answered **403** for the API-key application
identity even on entries it had just created. Automation that only
creates/updates never needs it — but it also cannot clean up its own litter.

**There are no checksums anywhere** (*measured*): no hash field, no `ETag`,
nothing in the Swagger, and no user-definable attribute to smuggle one into
(`tags` is the only extensible field, and Document entries reject edits).
Verification is read-back-and-compare, full stop.

### Credential field names

`ToCredentialMap` in `entry_credential.go` is what the External Secrets DVLS
provider publishes as the keys of the generated Secret, so these names are not
ours to choose:

| subType | JSON in `data` | field name |
|---|---|---|
| `Default` | `username`, `password`, `domain` | same |
| `AccessCode` | `password` | `password` |
| `ApiKey` | `apiId`, `apiKey`, `tenantId` | `api-id`, `api-key`, `tenant-id` |
| `AzureServicePrincipal` | `clientId`, `clientSecret`, `tenantId` | `client-id`, `client-secret`, `tenant-id` |
| `ConnectionString` | `connectionString` | `connection-string` |
| `PrivateKey` | `privateKeyOverrideUsername`, `privateKeyOverridePassword`, `privateKeyData`, `publicKeyData`, `privateKeyPassPhrase` | `username`, `password`, `private-key`, `public-key`, `passphrase` |

Empty fields are omitted rather than emitted blank.

## Documents — the undocumented half

**A Document entry's `data` is empty on the v1 API.** No `dataMode`, no
`fileName`, in both the listing and the single-entry GET:

```json
{"id": "...", "name": "...", "type": "Document", "subType": "Certificate", "data": {}}
```

So an entry cannot be classified by its payload, and its file name is not
there. `type == "Document"` is the only signal the v1 API gives.

**The bytes live behind the attachment endpoints, and nowhere else:**

```
GET /api/attachment/{entryId}               -> [{id, idString, filename, size, title}]
GET /api/attachment/{attachmentId}/document -> raw bytes, no envelope
```

That first call is not in go-dvls at all, and without it a document's file
name is undiscoverable. It works for **any** entry — the DVLS web UI shows an
Attachments tab on ordinary credential entries too.

> **`GET /api/connections/{entryId}/document` does not work for anything
> written this way.** It reads the entry's *own* payload slot, which the
> attachment upload never fills. DVLS 2026.2.14.0 answers HTTP 200 with
> `{"errorMessage": "Index was outside the bounds of the array.", "result": 0}`
> and the web UI shows *"The file was not saved in the database"*.
> go-dvls uploads through the attachment and reads back through this, so its
> own round trip cannot succeed. Do not copy it.

**Writing** is three calls, in this order:

```
1. POST /api/connections/partial/save
   {"repositoryId": vault, "name": …, "group": "k8s-secrets\\cloud-stg",
    "connectionType": 45, "connectionSubType": "Certificate",
    "data": {"dataMode": 3, "fileName": …,
             "type": "Certificate", "useWebDefaultCredentials": false,
             "password": {"hasSensitiveData": true, "sensitiveData": ""}}}
   -> {"data": {…the entry, echoed back, with "id"…}, "result": 1}

2. POST /api/attachment/save?=&private=false&useSensitiveMode=true
   {"connectionID": entryId, "filename": …, "size": N}
   -> id

3. POST /api/attachment/{attachmentId}/document
   <raw bytes>
```

`connectionType` 45 is `Document`. The query string in step 2 is copied
verbatim from go-dvls, empty leading parameter and all.

Because it is three calls, a failure partway leaves an entry with no payload.

**`dataMode` matters** (*measured*). `2` claims an inline payload — which
step 3 never fills, because the bytes go to the attachment — so the web UI
shows a permanent red *"The file was not saved in the database"* banner on
every entry created that way, for a file that is actually intact. `3` means
"no inline payload", which is the truth: banner gone, round trip unaffected.
The one cosmetic trade-off: in dataMode 3 the entry's Overview tab renders a
URL field showing `fileName`. There is **no write route for the entry's own
payload slot at all** — `/api/connections/{id}/document` is GET-only (405 on
POST/PUT) — so the attachment is not a workaround, it is the only place the
bytes can live.

**A Document entry itself cannot be updated at all.** `PUT /api/v1/vault/{vault}/entry/{id}`
answers **422** `"the specified entry type is not supported on edit"` (the v1
controller edits only Credential and Folder types), and
`POST /api/connections/partial/save` **ignores a supplied `id` and
creates a second entry**. So an entry's name and description are fixed at
creation. This is also why an import must locate the existing attachment
before writing: taking the create path for a file that is already there
silently duplicates the entry rather than replacing it.

**Updating an existing file needs no delete right.** Find the attachment by
name through `GET /api/attachment/{entryId}`, then:

```
POST /api/attachment/save?=&private=false&useSensitiveMode=true
   {"id": attachmentId, "idString": attachmentId, "connectionID": entryId,
    "filename": ..., "size": N}            -> same id back, metadata updated

POST /api/attachment/{attachmentId}/document
   <new bytes>                             -> result 1, bytes replaced
```

Verified through three generations of differing length on one entry, each
round trip byte-identical, no duplicate created. **Caveat:** posting bytes
alone does NOT refresh the stored `size`, so a listing can report the old
length until the metadata is re-saved. Treat a size mismatch as information,
not as a failed transfer.

Deleting, by contrast, needs a right of its own (see the entry-writing
section above): `DELETE /api/v1/vault/{vault}/entry/{id}` answers **403**
`You do not have the right to delete this entry` for an identity granted only
add/edit, while a signed-in user succeeds. Since update works in place,
automation never needs it.

Two go-dvls oddities worth knowing:

- The `password` object is **mandatory**, not an oddity. Omitting it — or
  omitting `dataMode` — makes step 1 answer `result: 0`, `"Object reference
  not set to an instance of an object."`: the server dereferences it without
  a null check. `hasSensitiveData: true` with an empty `sensitiveData` is what
  go-dvls sends and what works.
- `isPrivate` is hardcoded `true` in the body while the *same request* sends
  `private=false` in its query string. dvls-cli sends `false`, on the
  grounds that a private attachment is visible only to its creator — which
  for a shared cluster vault is the failure the design exists to avoid.
  **Unverified against a real server.**

## Where go-dvls cannot be followed

**It cannot list a document entry.** `Entry.UnmarshalJSON` decodes `data`
through a fixed factory table keyed on `type/subType`, and `getEntries`
silently *skips* anything with no factory — which includes documents, and in
a real vault also every `RDPConfigured` session entry. The certificate service
can only reach a document through an id you already have.

**It reads files from the wrong endpoint**, as above.

**It has no attachment read path**, so it cannot discover a file name.

The v1 listing itself is type-agnostic — a real vault returned `Document`,
`Folder`, `Credential` and `RDPConfigured` entries from one call — so the
right approach is to parse `data` as opaque JSON and key off `type`, rather
than through a closed table that drops what it does not recognise.

The standing lesson: `dvls-cli/tests/oracle.sh` proved a client made
byte-identical calls to go-dvls, and go-dvls was wrong. Differential testing
against a reference implementation is necessary and not sufficient. Only
`realtest.sh`, against a real instance, found it.

## Not modelled here

PAM (`/api/v1/pam/…`), users, groups, vault permissions, secure messages, and
the entry types dvls-cli has no use for (host, website, RDP, SSH). go-dvls
covers host and website if they are ever needed.
