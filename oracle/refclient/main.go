// Command refclient performs, through Devolutions' own Go client, the same
// DVLS operations dvls-cli performs. It is the oracle: whatever requests
// this program puts on the wire are, by definition, the right ones.
//
// It discovers nothing. The entry ids it works on are passed in, because
// go-dvls cannot list a document entry at all — its Entry unmarshaller has no
// factory for that type and getEntries silently drops anything it cannot
// decode (entries.go). That gap is itself worth knowing: it is why dvls-cli
// parses entry payloads as raw JSON rather than through a fixed type table.
//
// What the comparison proves is per-call equivalence — same path, same query
// encoding, same auth header, same preflight, same pagination walk, same body
// shape — not that the two programs sequence their work identically. The
// order in which dvls-cli visits independent entries is its own business,
// which is why tests/oracle.sh compares sorted traces.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	dvls "github.com/Devolutions/go-dvls"
)

func main() {
	var (
		server   = flag.String("server", "", "DVLS base URL")
		appKey   = flag.String("app-key", "", "application key")
		appSec   = flag.String("app-secret", "", "application secret")
		vaultNm  = flag.String("vault", "", "vault name")
		folder   = flag.String("folder", "", "folder path inside the vault")
		docIDs   = flag.String("documents", "", "comma-separated document entry ids to read")
		mode     = flag.String("mode", "read", "read | write")
		upFile   = flag.String("upload-file", "", "write mode: file to upload")
		upName   = flag.String("upload-name", "", "write mode: entry name")
		upTarget = flag.String("upload-filename", "", "write mode: stored file name")
	)
	flag.Parse()

	client, err := dvls.NewClient(*appKey, *appSec, *server)
	if err != nil {
		log.Fatalf("login: %v", err)
	}

	vault, err := client.Vaults.GetByName(*vaultNm)
	if err != nil {
		log.Fatalf("vault %q: %v", *vaultNm, err)
	}

	switch *mode {
	case "read":
		readAll(&client, vault.Id, *folder, *docIDs)
	case "write":
		// dvls-cli lists the folder before uploading, so it can refuse to
		// clobber a document that is already there. Mirror that here: the
		// comparison is between two runs of the same OPERATION, and dropping
		// the preflight would make the diff report a design decision as a
		// protocol difference.
		if _, err := client.Entries.Credential.GetEntries(vault.Id, dvls.GetEntriesOptions{
			Path: folder,
		}); err != nil {
			log.Fatalf("preflight list: %v", err)
		}
		writeOne(&client, vault.Id, *folder, *upName, *upTarget, *upFile)
	default:
		log.Fatalf("unknown mode %q", *mode)
	}
}

func readAll(client *dvls.Client, vaultID, folder, docIDs string) {
	// Lists every page of the folder. go-dvls keeps only Credential entries,
	// but it still walks the whole listing, which is the part being compared.
	creds, err := client.Entries.Credential.GetEntries(vaultID, dvls.GetEntriesOptions{
		Path: &folder,
	})
	if err != nil {
		log.Fatalf("list entries: %v", err)
	}

	for _, c := range creds {
		full, err := client.Entries.Credential.GetById(vaultID, c.Id)
		if err != nil {
			log.Fatalf("get credential %s: %v", c.Id, err)
		}
		m, err := full.ToCredentialMap()
		if err != nil {
			log.Fatalf("flatten %s: %v", c.Id, err)
		}
		// Printed so tests/oracle.sh can compare the FIELD NAMES against the
		// ones dvls-cli derives its environment variables from. Values are
		// printed too: the fixture's secrets are not real, and a name-only
		// comparison would not catch a client reading the wrong JSON key.
		for k, v := range m {
			fmt.Printf("cred\t%s\t%s\t%s\n", full.Name, k, v)
		}
	}

	for _, id := range strings.Split(docIDs, ",") {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		content, err := client.Entries.Certificate.GetFileContent(id)
		if err != nil {
			log.Fatalf("get document %s: %v", id, err)
		}
		fmt.Printf("doc\t%s\t%d\n", id, len(content))
	}
}

func writeOne(client *dvls.Client, vaultID, folder, name, fileName, path string) {
	content, err := os.ReadFile(path)
	if err != nil {
		log.Fatalf("read %s: %v", path, err)
	}
	entry := dvls.EntryCertificate{
		VaultId:               vaultID,
		Name:                  name,
		EntryFolderPath:       folder,
		CertificateIdentifier: fileName,
	}
	created, err := client.Entries.Certificate.NewFile(entry, content)
	if err != nil {
		log.Fatalf("upload: %v", err)
	}
	fmt.Printf("uploaded\t%s\n", created.Id)
}
