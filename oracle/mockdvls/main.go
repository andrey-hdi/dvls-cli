// Command mockdvls is a stand-in Devolutions Server for the test suite.
//
// It exists to be driven twice — once by Devolutions' own Go client and once
// by dvls-cli — while recording every request both make. tests/oracle.sh
// then diffs the two recordings. There is no public specification for
// /api/connections and /api/attachment, so for the calls go-dvls gets right,
// making the same ones is the only evidence available short of a real server.
//
// The fixture is deliberately awkward in three ways that a naive client gets
// wrong:
//
//   - vaults and entries are paginated, and totalPage is reported while
//     totalCount is not, so a client that only understands one of them either
//     truncates or loops;
//   - the path filter is applied as an UNANCHORED prefix, exactly as the real
//     server does, so asking for "k8s-stg" also hands back "k8s-stg-old" and
//     the client is expected to discard it;
//   - the entry listing omits secret values, so a client that does not follow
//     up with a per-entry GET silently exports empty credentials;
//   - a Document entry's "data" is EMPTY, and its bytes live behind the
//     attachment endpoints, NOT behind /api/connections/{id}/document. That
//     last one is measured, not inferred: go-dvls uploads through
//     /api/attachment/{id}/document and reads back through
//     /api/connections/{id}/document, which is a different storage slot its
//     own upload never fills. Against DVLS 2026.2.14.0 that read answers
//     "Index was outside the bounds of the array" and the web UI shows "The
//     file was not saved in the database". This mock reproduces the failure
//     so no client can pass by making go-dvls's mistake.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// ---- fixture --------------------------------------------------------------

type entry struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Path        string         `json:"path"`
	Type        string         `json:"type"`
	SubType     string         `json:"subType"`
	Description string         `json:"description,omitempty"`
	Data        map[string]any `json:"data"`
	// secret is merged into Data by the single-entry GET only. The listing
	// never carries it.
	secret map[string]any
}

// attachment is what actually holds a file. It hangs off an entry of any
// type — DVLS shows an Attachments tab on ordinary credential entries too.
type attachment struct {
	ID       string `json:"id"`
	IDString string `json:"idString"`
	EntryID  string `json:"connectionID"`
	FileName string `json:"filename"`
	Title    string `json:"title"`
	// Description carries "sha256:<hex>" of the bytes as dvls-cli uploaded
	// them. DVLS has no checksum of its own, so this is the only way an
	// export can notice that stored bytes drifted from what was uploaded.
	Description string `json:"description,omitempty"`
	// Who last touched it, as the real listing reports. Shown when a digest
	// does not match, because "edited by X on Y" usually settles the question
	// the digest alone cannot answer.
	ModifiedUsername string `json:"modifiedUsername,omitempty"`
	ModifiedDate     string `json:"modifiedDate,omitempty"`
	Size             int    `json:"size"`
	bytes            []byte
}

var vaults = []map[string]string{
	{"id": "vault-1", "name": "k8s-infra"},
	{"id": "vault-2", "name": "decoy"},
}

var entries = []*entry{
	{
		// data is deliberately empty: that is what the v1 API returns for a
		// Document entry, so the file name is only discoverable through the
		// attachment listing.
		ID: "entry-kubeconfig", Name: "kubectl config for Hetzner k8s-stg cluster",
		Path: `k8s-stg`, Type: "Document", SubType: "Certificate",
		Data: map[string]any{},
	},
	{
		ID: "entry-talosconfig", Name: "Talos OS config for Hetzner k8s-stg cluster",
		Path: `k8s-stg`, Type: "Document", SubType: "Certificate",
		Data: map[string]any{},
	},
	{
		ID: "entry-hetzner", Name: "hetzner-project-token",
		Path: `k8s-stg`, Type: "Credential", SubType: "AccessCode",
		Description: "Hetzner Cloud API token for this project",
		Data:        map[string]any{},
		secret:      map[string]any{"password": "hcloud-token-value"},
	},
	{
		ID: "entry-s3", Name: "s3",
		Path: `k8s-stg`, Type: "Credential", SubType: "ApiKey",
		Data:   map[string]any{},
		secret: map[string]any{"apiId": "AKIAEXAMPLE", "apiKey": "s3cr3t/value+with=chars"},
	},
	{
		// Name starts with a digit. The derived variable must be prefixed or
		// the composed env file cannot be sourced at all.
		ID: "entry-2fa", Name: "2fa-token",
		Path: `k8s-stg`, Type: "Credential", SubType: "AccessCode",
		Data:   map[string]any{},
		secret: map[string]any{"password": "otp-seed-value"},
	},
	// The naming golden table's fixture. Every one of these exists to make a
	// specific rewrite of the variable-naming rule fail loudly: the non-ASCII
	// names distinguish byte replacement from codepoint replacement (2-, 3-
	// and 4-byte characters must give two, three and four underscores), and
	// ß / ﬁ / İ are the Unicode case-folding traps — a full Unicode upcase
	// turns them into SS, FI and a dotted I, none of which may happen here.
	// Their own folder, so no existing expectation moves.
	{
		ID: "nm-folder", Name: "k8s-naming",
		Path: `k8s-naming`, Type: "Folder", SubType: "Folder", Data: map[string]any{},
	},
	{
		ID: "nm-plain", Name: "plain-ascii-token", Path: `k8s-naming`,
		Type: "Credential", SubType: "AccessCode", Data: map[string]any{},
		secret: map[string]any{"password": "v-plain"},
	},
	{
		ID: "nm-digit", Name: "9lives", Path: `k8s-naming`,
		Type: "Credential", SubType: "AccessCode", Data: map[string]any{},
		secret: map[string]any{"password": "v-digit"},
	},
	{
		ID: "nm-2byte", Name: "bücher", Path: `k8s-naming`,
		Type: "Credential", SubType: "AccessCode", Data: map[string]any{},
		secret: map[string]any{"password": "v-2byte"},
	},
	{
		ID: "nm-3byte", Name: "日-token", Path: `k8s-naming`,
		Type: "Credential", SubType: "AccessCode", Data: map[string]any{},
		secret: map[string]any{"password": "v-3byte"},
	},
	{
		ID: "nm-4byte", Name: "🔑-key", Path: `k8s-naming`,
		Type: "Credential", SubType: "AccessCode", Data: map[string]any{},
		secret: map[string]any{"password": "v-4byte"},
	},
	{
		ID: "nm-sharp", Name: "ß-sharp", Path: `k8s-naming`,
		Type: "Credential", SubType: "AccessCode", Data: map[string]any{},
		secret: map[string]any{"password": "v-sharp"},
	},
	{
		ID: "nm-lig", Name: "ﬁ-lig", Path: `k8s-naming`,
		Type: "Credential", SubType: "AccessCode", Data: map[string]any{},
		secret: map[string]any{"password": "v-lig"},
	},
	{
		ID: "nm-dotted", Name: "İstanbul", Path: `k8s-naming`,
		Type: "Credential", SubType: "AccessCode", Data: map[string]any{},
		secret: map[string]any{"password": "v-dotted"},
	},
	{
		ID: "nm-punct", Name: "dot.dash-under_score", Path: `k8s-naming`,
		Type: "Credential", SubType: "AccessCode", Data: map[string]any{},
		secret: map[string]any{"password": "v-punct"},
	},
	{
		ID: "nm-multi", Name: "multi", Path: `k8s-naming`,
		Type: "Credential", SubType: "ApiKey", Data: map[string]any{},
		secret: map[string]any{"apiId": "v-id", "apiKey": "v-key"},
	},
	{
		// A folder's OWN entry — the thing -put looks up before it will write
		// anything, and the reason a folder that exists can still be reported
		// as missing. It lives in the k8s-utf8 tree rather than k8s-stg so
		// that adding it changes no existing expectation: the export path
		// drops Folder entries before it does anything with them, and
		// tests/oracle.sh drives k8s-stg only.
		ID: "folder-utf8", Name: "k8s-utf8",
		Path: `k8s-utf8`, Type: "Folder", SubType: "Folder",
		Data: map[string]any{},
	},
	{
		// A non-ASCII entry name, in a folder of its own so it changes nothing
		// else. The variable name is derived by replacing every BYTE outside
		// [A-Za-z0-9], so the two bytes of "ü" become two underscores. Any
		// reimplementation that works on CODEPOINTS instead produces one — a
		// silently renamed variable, which an already-deployed consumer
		// sources as unset. Pinned deliberately: the name is a published
		// interface, not an implementation detail.
		ID: "entry-utf8", Name: "bücher-token",
		Path: `k8s-utf8`, Type: "Credential", SubType: "AccessCode",
		Data:   map[string]any{},
		secret: map[string]any{"password": "umlaut-secret"},
	},
	{
		// A document entry with NO attachment: nothing to fetch, and asking
		// for one anyway is an error rather than an empty file.
		ID: "entry-link", Name: "runbook",
		Path: `k8s-stg`, Type: "Document", SubType: "Certificate",
		Data: map[string]any{},
	},
	{
		ID: "entry-big", Name: "Talos secrets bundle for Hetzner k8s-stg cluster",
		Path: `k8s-stg`, Type: "Document", SubType: "Certificate",
		Data: map[string]any{},
	},
	{
		// Lists fine, 403s on read. A real identity can be granted listing
		// on a whole tree while only being able to read part of it, and a
		// client that shrugs that off writes a credentials file with holes
		// in it and exits 0.
		ID: "entry-forbidden", Name: "unreadable-token",
		Path: `k8s-locked`, Type: "Credential", SubType: "AccessCode",
		Data: map[string]any{},
	},
	{
		// A SECOND denied entry, so the suite can tell "reports every
		// denial" apart from "reports the first one and stops".
		ID: "entry-forbidden2", Name: "unreadable-token-two",
		Path: `k8s-locked`, Type: "Credential", SubType: "AccessCode",
		Data: map[string]any{},
	},
	{
		// Denied at the ATTACHMENT listing rather than the entry: the other
		// half of a too-narrow scope, and a different code path.
		ID: "entry-attforbidden", Name: "unreadable-document",
		Path: `k8s-locked`, Type: "Document", SubType: "Certificate",
		Data: map[string]any{},
	},
	{
		// A secret whose value ENDS WITH A NEWLINE. Every PEM private key
		// does, and "$(...)" strips trailing newlines, so a client that lets a
		// value cross a command substitution unprotected exports something one
		// byte shorter than what the vault holds — forever after failing any
		// checksum comparison, and never failing loudly.
		ID: "entry-pem", Name: "pem-key",
		Path: `k8s-stg`, Type: "Credential", SubType: "PrivateKey",
		Data:   map[string]any{},
		secret: map[string]any{"privateKeyData": "-----BEGIN KEY-----\nabcdef\n-----END KEY-----\n"},
	},
	{
		// Denied the way DVLS actually denies: HTTP 200 carrying result 2.
		// A preflight that checks only the status code accepts this as a
		// successful read of an entry with no fields in it.
		ID: "entry-denied200", Name: "denied-200-token",
		Path: `k8s-denied`, Type: "Credential", SubType: "AccessCode",
		Data: map[string]any{},
	},
	{
		// The same shape on the attachment listing rather than the entry.
		ID: "entry-denied200-att", Name: "denied-200-document",
		Path: `k8s-denied`, Type: "Document", SubType: "Certificate",
		Data: map[string]any{},
	},
	{
		// A credential subtype this client has no field mapping for. Exporting
		// it as a variable holding the decoded subtype NAME is worse than
		// refusing: the file looks complete and the real secret is absent.
		ID: "entry-newsub", Name: "future-cred",
		Path: `k8s-odd`, Type: "Credential", SubType: "SensitiveData",
		Data:   map[string]any{},
		secret: map[string]any{"sensitiveData": "brand-new-subtype-value"},
	},
	{
		// An entry whose attachment BYTES come back as an error envelope with
		// HTTP 200 — what /api/connections/{id}/document does for real. A
		// client that writes the body out lands that JSON inside a kubeconfig.
		ID: "entry-envdoc", Name: "envelope-document",
		Path: `k8s-envdoc`, Type: "Document", SubType: "Certificate",
		Data: map[string]any{},
	},
	{
		// Two entries in different subfolders of one tree that name the same
		// variable — the real shape is a cluster folder where keycloak/ and
		// vpp-infra/cnpg/ each hold a keycloak-db-password. Exporting the
		// parent is ambiguous: refused by default, left out (and named) under
		// -skip-duplicates, while the unambiguous neighbour still exports.
		ID: "entry-dup-a", Name: "keycloak-db-password",
		Path: `k8s-dup\keycloak`, Type: "Credential", SubType: "AccessCode",
		Data:   map[string]any{},
		secret: map[string]any{"password": "dup-value-one"},
	},
	{
		ID: "entry-dup-b", Name: "keycloak-db-password",
		Path: `k8s-dup\vpp-infra\cnpg`, Type: "Credential", SubType: "AccessCode",
		Data:   map[string]any{},
		secret: map[string]any{"password": "dup-value-two"},
	},
	{
		ID: "entry-dup-unique", Name: "hetzner-project-token",
		Path: `k8s-dup`, Type: "Credential", SubType: "AccessCode",
		Data:   map[string]any{},
		secret: map[string]any{"password": "dup-tree-token"},
	},
	{
		// The decoy the unanchored server-side filter leaks.
		ID: "entry-old", Name: "kubeconfig-k8s-stg-old",
		Path: `k8s-stg-old`, Type: "Document", SubType: "Certificate",
		Data: map[string]any{},
	},
}

// attachments, keyed by entry id. The 1 MiB payload is not padding: it is
// the size at which a client that buffers a response in a shell variable, or
// forgets to stream, stops working — and a Talos secrets bundle plus a
// kubeconfig is the realistic upper end of what this tool moves.
var attachments = map[string][]*attachment{
	"entry-kubeconfig": {{
		ID: "att-kubeconfig", IDString: "att-kubeconfig", EntryID: "entry-kubeconfig",
		FileName: "kubeconfig-k8s-stg", Title: "kubeconfig-k8s-stg", Size: 41,
		// DVLS maintains these itself; an export reports them so an edit
		// made outside the tool is visible.
		ModifiedUsername: "someone.else@example.com",
		ModifiedDate:     "2026-08-01T09:12:00Z",
		bytes:            []byte("apiVersion: v1\nkind: Config\nclusters: []\n"),
	}},
	"entry-talosconfig": {{
		ID: "att-talosconfig", IDString: "att-talosconfig", EntryID: "entry-talosconfig",
		FileName: "talosconfig-k8s-stg", Title: "talosconfig-k8s-stg", Size: 26,
		bytes: []byte("context: k8s-stg\ncontexts:\n"),
	}},
	"entry-old": {{
		ID: "att-old", IDString: "att-old", EntryID: "entry-old",
		FileName: "kubeconfig-k8s-stg-old", Title: "kubeconfig-k8s-stg-old", Size: 6,
		bytes: []byte("stale\n"),
	}},
	"entry-big": {{
		ID: "att-big", IDString: "att-big", EntryID: "entry-big",
		FileName: "talos-secrets-k8s-stg", Title: "talos-secrets-k8s-stg", Size: 1 << 20,
		bytes: bigPayload(),
	}},
	// Its bytes are served as an HTTP 200 error envelope; see the document
	// handler. The listing has to name it, or the client never asks.
	"entry-envdoc": {{
		ID: "att-envelope", IDString: "att-envelope", EntryID: "entry-envdoc",
		FileName: "envelope-doc-k8s-envdoc", Title: "envelope-doc-k8s-envdoc", Size: 64,
	}},
}

// bigPayload is 1 MiB of bytes that cover the full 0-255 range, so NULs and
// high bytes are both in play. Deterministic, so a golden hash stays stable.
func bigPayload() []byte {
	b := make([]byte, 1<<20)
	for i := range b {
		b[i] = byte((i*37 + 11) % 256)
	}
	return b
}

// pageSize is smaller than the client's requested pageSize on purpose: the
// server, not the caller, decides how much it returns, and a client that
// assumes its own pageSize was honoured stops early.
const pageSize = 2

// ---- request trace --------------------------------------------------------

// traceLine is what oracle.sh compares. The query is normalised into sorted
// key=value pairs because Go's url.Values.Encode sorts alphabetically while a
// hand-built query string does not, and that ordering carries no meaning.
type traceLine struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Query  string `json:"query"`
	Body   any    `json:"body,omitempty"`
	// Auth records WHICH header carried the credential, not its value:
	// a session token goes in "tokenId" and an API key in "Authorization",
	// and swapping them is a silent 401 against a real server.
	Auth string `json:"auth"`
}

var (
	traceMu sync.Mutex
	traceW  io.Writer = io.Discard
)

func record(r *http.Request, body []byte) {
	q := r.URL.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		for _, v := range q[k] {
			parts = append(parts, k+"="+v)
		}
	}

	line := traceLine{
		Method: r.Method,
		Path:   r.URL.Path,
		Query:  strings.Join(parts, "&"),
	}
	switch {
	case r.Header.Get("Authorization") != "":
		line.Auth = "Authorization"
	case r.Header.Get("tokenId") != "":
		line.Auth = "tokenId"
	default:
		line.Auth = "none"
	}

	if len(body) > 0 {
		var parsed any
		if json.Unmarshal(body, &parsed) == nil {
			line.Body = parsed
		} else {
			// A raw upload. Its length is the interesting part; the bytes
			// themselves are compared by the round-trip test, not here.
			line.Body = map[string]any{"__raw_bytes": len(body)}
		}
	}

	traceMu.Lock()
	defer traceMu.Unlock()
	enc := json.NewEncoder(traceW)
	if err := enc.Encode(line); err != nil {
		log.Printf("trace write failed: %v", err)
	}
}

// ---- handlers -------------------------------------------------------------

func envelope(w http.ResponseWriter, payload map[string]any) {
	if payload == nil {
		payload = map[string]any{}
	}
	payload["result"] = 1
	payload["message"] = ""
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(payload)
}

// page slices a list the way DVLS does and reports totalPage but NOT
// totalCount, which is the combination that catches a client relying on only
// one of the two stop conditions.
func page[T any](items []T, r *http.Request) (data []T, meta map[string]any) {
	n, _ := strconv.Atoi(r.URL.Query().Get("pageNumber"))
	if n < 1 {
		n = 1
	}
	total := (len(items) + pageSize - 1) / pageSize
	start := (n - 1) * pageSize
	if start > len(items) {
		start = len(items)
	}
	end := start + pageSize
	if end > len(items) {
		end = len(items)
	}
	return items[start:end], map[string]any{
		"currentPage": n,
		"pageSize":    pageSize,
		"totalPage":   total,
	}
}

func writeList(w http.ResponseWriter, data any, meta map[string]any) {
	out := map[string]any{"data": data}
	for k, v := range meta {
		out[k] = v
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func main() {
	addr := flag.String("addr", "127.0.0.1:0", "listen address")
	tracePath := flag.String("trace", "", "write a JSONL request trace here")
	portFile := flag.String("port-file", "", "write the chosen port here once listening")
	flag.Parse()

	if *tracePath != "" {
		f, err := os.Create(*tracePath)
		if err != nil {
			log.Fatalf("cannot create trace: %v", err)
		}
		defer f.Close()
		traceW = f
	}

	mux := http.NewServeMux()

	// Wrap every handler so the trace is written before the response, and so
	// the body is available to both.
	handle := func(pattern string, fn func(http.ResponseWriter, *http.Request, []byte)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			requests.Add(1)
			record(r, body)
			switch flakeNow(r.URL.Path) {
			case flakeBefore:
				http.Error(w, "denied by the test harness", flakeStatus())
				return
			case flakeAfter:
				// Perform it, then lose the answer. The state change is real;
				// only the client's knowledge of it is missing.
				fn(httptest.NewRecorder(), r, body)
				http.Error(w, "denied by the test harness", flakeStatus())
				return
			}
			fn(w, r, body)
		})
	}

	handle("/api/v1/login", func(w http.ResponseWriter, r *http.Request, body []byte) {
		// The real server answers 200 with an empty tokenId for bad
		// credentials rather than 401; both clients must treat that as a
		// failure, so keep the shape.
		if !strings.Contains(string(body), "AppSecret=") {
			_ = json.NewEncoder(w).Encode(map[string]any{"tokenId": ""})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"tokenId": "session-token-1"})
	})

	handle("/api/is-logged", func(w http.ResponseWriter, r *http.Request, _ []byte) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("true"))
	})

	handle("/api/v1/vault", func(w http.ResponseWriter, r *http.Request, _ []byte) {
		data, meta := page(vaults, r)
		writeList(w, data, meta)
	})

	handle("/api/v1/vault/", func(w http.ResponseWriter, r *http.Request, body []byte) {
		// /api/v1/vault/{vaultId}/entry[/{entryId}]
		rest := strings.TrimPrefix(r.URL.Path, "/api/v1/vault/")
		parts := strings.Split(rest, "/")
		if len(parts) < 2 || parts[1] != "entry" {
			http.NotFound(w, r)
			return
		}
		if len(parts) == 2 {
			listEntries(w, r)
			return
		}
		getEntry(w, r, parts[2])
	})

	handle("/api/connections/", func(w http.ResponseWriter, r *http.Request, body []byte) {
		// /api/connections/{entryId}/document  and  /api/connections/partial/save
		rest := strings.TrimPrefix(r.URL.Path, "/api/connections/")
		if rest == "partial/save" {
			saveDocumentEntry(w, body)
			return
		}
		id, suffix, _ := strings.Cut(rest, "/")
		if suffix != "document" {
			http.NotFound(w, r)
			return
		}
		// The trap. This is the endpoint go-dvls reads a document from, and
		// against a real server it fails for anything go-dvls itself wrote:
		// the bytes went into the attachment, and this reads the entry's own
		// payload slot. Answering HTTP 200 with result 0 is exactly what
		// DVLS 2026.2.14.0 does, so a client that ignores the envelope
		// silently writes this error text into the secret file.
		_ = id
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"errorMessage": "Index was outside the bounds of the array.",
			"result":       0,
		})
	})

	handle("/api/attachment/", func(w http.ResponseWriter, r *http.Request, body []byte) {
		rest := strings.TrimPrefix(r.URL.Path, "/api/attachment/")
		if rest == "save" {
			// A real server stores what it is sent. The mock used to throw the
			// payload away, which made an in-place update serve NEW bytes
			// beside the OLD description — a state DVLS cannot actually be in,
			// and one that made the digest check look broken when it was
			// right. Model the write.
			var meta struct {
				ID          string `json:"id"`
				IDString    string `json:"idString"`
				Description string `json:"description"`
				Title       string `json:"title"`
				Size        int    `json:"size"`
			}
			if json.Unmarshal(body, &meta) == nil {
				id := meta.IDString
				if id == "" {
					id = meta.ID
				}
				if id != "" {
					for _, list := range attachments {
						for _, a := range list {
							if a.ID == id {
								a.Description = meta.Description
								a.Title = meta.Title
								a.Size = meta.Size
							}
						}
					}
				}
			}
			envelope(w, map[string]any{"data": map[string]any{"id": "attachment-new"}})
			return
		}
		if strings.HasSuffix(rest, "/document") {
			id := strings.TrimSuffix(rest, "/document")
			// Bytes that are not bytes: HTTP 200 carrying an error envelope,
			// the same answer /api/connections/{id}/document gives for real.
			// A client that trusts the status code writes this JSON out as the
			// secret — 0600, right file name, entirely plausible-looking.
			if id == "att-envelope" && r.Method == http.MethodGet {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"errorMessage": "Index was outside the bounds of the array.",
					"result":       0,
				})
				return
			}
			if r.Method == http.MethodPost {
				stored := append([]byte(nil), body...)
				// A payload carrying this marker is stored TRUNCATED while
				// the response still says result 1. A verification that has
				// never seen a corrupt upload is not a verification.
				if bytes.Contains(stored, []byte("CORRUPTME")) && len(stored) > 8 {
					stored = stored[:len(stored)-8]
				}
				uploads.Lock()
				uploads.byID[id] = stored
				uploads.Unlock()
				envelope(w, nil)
				return
			}
			// GET: the bytes, raw. This is the ONLY way to read a file back.
			//
			// Anything uploaded to this id wins over the fixture: a real
			// server returns what was written last. Checking the fixture
			// first made in-place updates invisible — the mock kept handing
			// back the original bytes — so the update test passed without
			// ever confirming the payload had changed. The upload
			// verification in dvls-cli.sh is what exposed that.
			uploads.Lock()
			b, ok := uploads.byID[id]
			uploads.Unlock()
			if ok {
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write(b)
				return
			}
			for _, list := range attachments {
				for _, a := range list {
					if a.ID == id {
						w.Header().Set("Content-Type", "application/octet-stream")
						_, _ = w.Write(a.bytes)
						return
					}
				}
			}
			http.NotFound(w, r)
			return
		}
		// GET /api/attachment/{entryId} lists an entry's attachments. This is
		// the call go-dvls does not have, and without it a document entry's
		// file name is undiscoverable: the v1 API reports "data": {} for it.
		if rest == "entry-attforbidden" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"message": "You do not have the right to view this entry",
			})
			return
		}
		// The other denial shape, and the one that matters more: HTTP 200
		// with result 2. dvls-cli/dvls-rest-api.md documents it, this mock's own
		// /api/connections handler relies on it, and a client checking only
		// the status code reads it as "an entry with no attachments".
		if rest == "entry-denied200-att" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result":  2,
				"message": "You do not have the right to view this entry",
			})
			return
		}
		list := attachments[rest]
		if list == nil {
			list = []*attachment{}
		}
		envelope(w, map[string]any{"data": list})
	})

	// A dump of what was uploaded, so the round-trip test can prove the bytes
	// survived rather than merely that the calls were made. Not part of the
	// DVLS API; never traced.
	mux.HandleFunc("/_test/flaky/", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/_test/flaky/"))
		when := flakeBefore
		if r.URL.Query().Get("when") == "after" {
			when = flakeAfter
		}
		// A permanent status is how a test distinguishes "retry recovers"
		// from "this will never work": 503 is transient and must be retried,
		// 401/403 must not be, and neither may be allowed to spin.
		st, _ := strconv.Atoi(r.URL.Query().Get("status"))
		flaky.Lock()
		flaky.remaining = n
		flaky.path = r.URL.Query().Get("path")
		flaky.when = when
		flaky.status = st
		flaky.Unlock()
		_, _ = w.Write([]byte("ok"))
	})

	mux.HandleFunc("/_test/requests", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%d", requests.Load())
	})

	mux.HandleFunc("/_test/creates", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%d", creates.Load())
	})

	mux.HandleFunc("/_test/uploads/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/_test/uploads/")
		uploads.Lock()
		defer uploads.Unlock()
		b, ok := uploads.byID[id]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	})

	srv := &http.Server{Handler: mux}
	ln, err := listen(*addr)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	if *portFile != "" {
		if err := os.WriteFile(*portFile, []byte(ln.Addr().String()), 0o600); err != nil {
			log.Fatalf("cannot write port file: %v", err)
		}
	}
	fmt.Fprintln(os.Stderr, "mockdvls listening on", ln.Addr())
	log.Fatal(srv.Serve(ln))
}

// listen binds and reports the address, so the harness can use port 0 and
// learn the real port from -port-file instead of racing on a fixed one.
func listen(addr string) (net.Listener, error) {
	return net.Listen("tcp", addr)
}

// flaky makes the next N matching requests fail with 503, so a client's retry
// can be shown to actually recover rather than merely existing. Armed through
//
//	/_test/flaky/{n}                     the attachment byte endpoints
//	/_test/flaky/{n}?path=<prefix>       any path prefix
//	/_test/flaky/{n}?path=<prefix>&when=after
//
// The path is settable because retry policy is NOT uniform, and a test that
// can only arm one endpoint can only prove half of it. Byte uploads to a known
// attachment id are safe to repeat; POST /api/connections/partial/save is not,
// because it ignores a supplied id and creates a second entry every time.
//
// when=after is the difference between a test and a real test. Failing BEFORE
// the handler models a request that never arrived — a retry of that is
// harmless, so it cannot tell a client that retries entry creation apart from
// one that does not. Failing AFTER models the dangerous case: the save HAPPENED
// and the answer was lost. A client that retries there ends up with two
// entries, which is the exact outcome the no-retry rule exists to prevent.
const (
	flakeNone = iota
	flakeBefore
	flakeAfter
)

var flaky = struct {
	sync.Mutex
	remaining int
	path      string
	when      int
	status    int
}{}

func flakeNow(p string) int {
	flaky.Lock()
	defer flaky.Unlock()
	if flaky.remaining <= 0 {
		return flakeNone
	}
	if flaky.path == "" {
		// The default: attachment bytes, where a dropped transfer hurts most.
		if !strings.HasPrefix(p, "/api/attachment/") || !strings.HasSuffix(p, "/document") {
			return flakeNone
		}
	} else if !strings.HasPrefix(p, flaky.path) {
		return flakeNone
	}
	flaky.remaining--
	return flaky.when
}

func flakeStatus() int {
	flaky.Lock()
	defer flaky.Unlock()
	if flaky.status != 0 {
		return flaky.status
	}
	return http.StatusServiceUnavailable
}

var uploads = struct {
	sync.Mutex
	byID map[string][]byte
}{byID: map[string][]byte{}}

func listEntries(w http.ResponseWriter, r *http.Request) {
	want := r.URL.Query().Get("path")
	var matched []*entry
	for _, e := range entries {
		// Unanchored prefix match, like the real server: "k8s-stg" matches
		// "k8s-stg-old" too. The client is expected to re-filter.
		if want == "" || strings.HasPrefix(e.Path, want) {
			matched = append(matched, e)
		}
	}
	data, meta := page(matched, r)
	// Strip secrets: a listing never carries them.
	out := make([]map[string]any, 0, len(data))
	for _, e := range data {
		out = append(out, map[string]any{
			"id": e.ID, "name": e.Name, "path": e.Path,
			"type": e.Type, "subType": e.SubType,
			"description": e.Description, "data": e.Data,
		})
	}
	writeList(w, out, meta)
}

func getEntry(w http.ResponseWriter, r *http.Request, id string) {
	if id == "entry-forbidden" || id == "entry-forbidden2" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message": "You do not have the right to view this entry",
		})
		return
	}
	// Access denied as DVLS actually reports it: HTTP 200, result 2. Kept
	// alongside the 403 above because a client can easily handle one and not
	// the other, and this is the shape that reaches a real API identity.
	if id == "entry-denied200" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"result":  2,
			"message": "You do not have the right to view this entry",
		})
		return
	}
	for _, e := range entries {
		if e.ID != id {
			continue
		}
		data := map[string]any{}
		for k, v := range e.Data {
			data[k] = v
		}
		for k, v := range e.secret {
			data[k] = v
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": e.ID, "name": e.Name, "path": e.Path,
			"type": e.Type, "subType": e.SubType,
			"description": e.Description, "data": data,
		})
		return
	}
	http.NotFound(w, r)
}

// saveDocumentEntry echoes the submitted entry back under "data" with an id
// attached, which is what the real server does and what go-dvls depends on:
// its EntryCertificate.UnmarshalJSON overwrites the caller's struct from this
// response, so a mock that answered with only an id would blank out the file
// name and make the client look like it had lost it.
func saveDocumentEntry(w http.ResponseWriter, body []byte) {
	var submitted map[string]any
	if err := json.Unmarshal(body, &submitted); err != nil {
		http.Error(w, "unparseable entry", http.StatusBadRequest)
		return
	}
	// Counted, because the real endpoint ignores a supplied id and creates a
	// new entry per call: how MANY times a client asked is the only thing that
	// distinguishes one that retries creation from one that does not, and the
	// echoed id cannot show it. Read back through /_test/creates.
	creates.Add(1)
	submitted["id"] = "entry-new"
	envelope(w, map[string]any{"data": submitted})
}

// creates counts calls to /api/connections/partial/save. See saveDocumentEntry.
var creates atomic.Int64

// requests counts every API call, so a test can assert that a client which is
// supposed to give up actually gave up. Exit status alone cannot show it: a
// client looping to a thousand pages still exits non-zero at the end, and
// against a local mock it does so fast enough to look healthy. Read back
// through /_test/requests.
var requests atomic.Int64
