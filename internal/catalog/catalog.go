// Package catalog knows which CWE, OWASP Top 10 and ASVS identifiers exist.
// It holds identifiers and mapping facts only; names and texts belong to MITRE
// and OWASP.
package catalog

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
)

//go:generate go run ./gen

//go:embed cwe.json
var cweJSON []byte

//go:embed asvs.json
var asvsJSON []byte

// CWE is what the MITRE list says about one ID.
type CWE struct {
	Kind   string `json:"kind"` // weakness, category or view
	Status string `json:"status"`
	Usage  string `json:"usage"` // Allowed, Allowed-with-Review, Discouraged, Prohibited
}

type cweList struct {
	Version string      `json:"version"`
	Entries map[int]CWE `json:"entries"`
}

var loadCWE = sync.OnceValue(func() cweList {
	var l cweList
	if err := json.Unmarshal(cweJSON, &l); err != nil {
		panic(fmt.Sprintf("embedded cwe.json: %v", err))
	}
	return l
})

var loadASVS = sync.OnceValue(func() []string {
	var l struct {
		Requirements []string `json:"requirements"`
	}
	if err := json.Unmarshal(asvsJSON, &l); err != nil {
		panic(fmt.Sprintf("embedded asvs.json: %v", err))
	}
	return l.Requirements
})

// CWEVersion is the version of the MITRE list.
func CWEVersion() string { return loadCWE().Version }

// CWEURL is MITRE's page of a CWE.
func CWEURL(id int) string { return fmt.Sprintf("https://cwe.mitre.org/data/definitions/%d.html", id) }

// Mappable returns an error if a finding must not refer to the CWE: MITRE does
// not list it, it is not a weakness, or it is deprecated or Prohibited.
func Mappable(id int) error {
	e, ok := loadCWE().Entries[id]
	switch {
	case !ok:
		return fmt.Errorf("CWE-%d is not in CWE %s", id, CWEVersion())
	case e.Kind != "weakness":
		return fmt.Errorf("CWE-%d is a %s, not a weakness", id, e.Kind)
	case e.Status == "Deprecated" || e.Status == "Obsolete":
		return fmt.Errorf("CWE-%d is %s", id, e.Status)
	case e.Usage == "Prohibited":
		return fmt.Errorf("MITRE prohibits mapping to CWE-%d", id)
	}
	return nil
}

// NeedsRationale reports whether MITRE advises care when mapping to the CWE,
// and the usage it states.
func NeedsRationale(id int) (string, bool) {
	usage := loadCWE().Entries[id].Usage
	return usage, usage != "Allowed"
}

// KnownOWASP reports whether the ID is a category of the OWASP Top 10:2025.
func KnownOWASP(id string) bool {
	return slices.Contains([]string{
		"A01:2025", "A02:2025", "A03:2025", "A04:2025", "A05:2025",
		"A06:2025", "A07:2025", "A08:2025", "A09:2025", "A10:2025",
	}, id)
}

// KnownASVS reports whether the ID is a requirement of ASVS 5.0.0.
func KnownASVS(id string) bool { return slices.Contains(loadASVS(), id) }
