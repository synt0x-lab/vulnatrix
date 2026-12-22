// Command gen writes cwe.json from the pinned MITRE CWE archive and asvs.json
// from the pinned OWASP ASVS release. Run it with "go generate ./internal/catalog".
package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"
)

const (
	version = "5.0"
	url     = "https://cwe.mitre.org/data/xml/cwec_v" + version + ".xml.zip"
	digest  = "bcda44c9abf61ff977f50c3c6649eea5a97a7b0626b0396c2c3ec4bfb973a3dc"

	asvsVersion = "5.0.0"
	asvsURL     = "https://github.com/OWASP/ASVS/releases/download/v5.0.0_release/OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json"
	asvsDigest  = "8201b20eec2908c3380ac600c91c8ba746346fbb808859366abb232027532311"
)

type entry struct {
	ID     int    `xml:"ID,attr"`
	Status string `xml:"Status,attr"`
	Usage  string `xml:"Mapping_Notes>Usage"`
	kind   string
}

type catalog struct {
	Version    string  `xml:"Version,attr"`
	Weaknesses []entry `xml:"Weaknesses>Weakness"`
	Groupings  []entry `xml:"Groupings>Grouping"` // CWE 5.0 renamed Category
	Views      []entry `xml:"Views>View"`
}

func main() {
	log.SetFlags(0)
	if err := errors.Join(runCWE(), runASVS()); err != nil {
		log.Fatal(err)
	}
}

// runASVS writes the requirement IDs only: the texts are OWASP's (CC BY-SA).
func runASVS() error {
	data, err := download(asvsURL, asvsDigest)
	if err != nil {
		return err
	}
	var doc struct {
		Requirements []struct {
			ID string `json:"req_id"`
		} `json:"requirements"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	if len(doc.Requirements) == 0 {
		return fmt.Errorf("%s: no requirements", asvsURL)
	}
	ids := make([]string, 0, len(doc.Requirements))
	for _, r := range doc.Requirements {
		ids = append(ids, "v"+asvsVersion+"-"+strings.TrimPrefix(r.ID, "V"))
	}
	out, err := json.MarshalIndent(map[string]any{"version": asvsVersion, "url": asvsURL, "sha256": asvsDigest, "requirements": ids}, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile("asvs.json", append(out, '\n'), 0o600)
}

func runCWE() error {
	data, err := download(url, digest)
	if err != nil {
		return err
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return err
	}
	f, err := z.Open("cwec_v" + version + ".xml")
	if err != nil {
		return err
	}
	var c catalog
	if err := xml.NewDecoder(f).Decode(&c); err != nil {
		return err
	}
	if c.Version != version || len(c.Weaknesses) == 0 || len(c.Groupings) == 0 || len(c.Views) == 0 {
		return fmt.Errorf("%s: unexpected content", url)
	}
	var all []entry
	for _, group := range []struct {
		kind    string
		entries []entry
	}{{"weakness", c.Weaknesses}, {"category", c.Groupings}, {"view", c.Views}} {
		for _, e := range group.entries {
			if e.Usage == "" || e.Status == "" {
				return fmt.Errorf("CWE-%d has no status or mapping usage", e.ID)
			}
			e.kind = group.kind
			all = append(all, e)
		}
	}
	slices.SortFunc(all, func(a, b entry) int { return a.ID - b.ID })

	// One line per entry, so that a new CWE version gives a readable diff.
	var out strings.Builder
	fmt.Fprintf(&out, "{\n\"version\": %q,\n\"url\": %q,\n\"sha256\": %q,\n\"entries\": {\n", version, url, digest)
	for i, e := range all {
		line, err := json.Marshal(map[string]string{"kind": e.kind, "status": e.Status, "usage": e.Usage})
		if err != nil {
			return err
		}
		comma := ","
		if i == len(all)-1 {
			comma = ""
		}
		fmt.Fprintf(&out, "\"%d\": %s%s\n", e.ID, line, comma)
	}
	out.WriteString("}\n}\n")
	return os.WriteFile("cwe.json", []byte(out.String()), 0o600)
}

// download returns the content of from if its SHA-256 is the pinned one.
func download(from, pinned string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, from, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", from, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != pinned {
		return nil, fmt.Errorf("%s: SHA-256 %x, pinned %s", from, sum, pinned)
	}
	return data, nil
}
