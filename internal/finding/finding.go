// Package finding holds the canonical model, reads the YAML sources and
// validates them.
package finding

import (
	"fmt"
	"slices"
)

// SchemaVersion is the version of schema/vulnatrix.schema.json.
const SchemaVersion = "1.0.0"

// Dataset is vulnatrix.json. Its form is defined by the JSON Schema.
type Dataset struct {
	SchemaVersion  string    `json:"schemaVersion"`
	DatasetVersion string    `json:"datasetVersion"`
	GeneratedAt    string    `json:"generatedAt"`
	CWEVersion     string    `json:"cweVersion"`
	Findings       []Finding `json:"findings"`
}

// Finding is one report text.
type Finding struct {
	ID           string       `json:"id"`
	Title        string       `json:"title"`
	Summary      string       `json:"summary"`
	Description  string       `json:"description"`
	Impact       string       `json:"impact"`
	Remediation  string       `json:"remediation"`
	References   []Reference  `json:"references"`
	CWE          CWE          `json:"cwe"`
	OWASP        []string     `json:"owasp,omitempty"`
	ASVS         []string     `json:"asvs,omitempty"`
	TypicalCVSS  *TypicalCVSS `json:"typicalCvss,omitempty"`
	VariantOf    string       `json:"variantOf,omitempty"`
	GobreakxRefs []string     `json:"gobreakx,omitempty"`
	Retired      *Retired     `json:"retired,omitempty"`
	Review       Review       `json:"review"`
	Changelog    []Change     `json:"changelog,omitempty"`
}

// Reference is a source for the reader of a report.
type Reference struct {
	Title string `json:"title"`
	URL   string `json:"url"`
}

// CWE is the mapping to the MITRE list.
type CWE struct {
	Primary   int    `json:"primary"`
	Related   []int  `json:"related,omitempty"`
	Rationale string `json:"rationale,omitempty"`
}

// All returns the primary CWE followed by the related ones.
func (c CWE) All() []int { return append([]int{c.Primary}, c.Related...) }

// Label formats a CWE ID.
func Label(cwe int) string { return fmt.Sprintf("CWE-%d", cwe) }

// TypicalCVSS is a typical case, not a rating.
type TypicalCVSS struct {
	Vector    string `json:"vector"`
	Rationale string `json:"rationale"`
}

// Retired marks a withdrawn finding.
type Retired struct {
	Since      string `json:"since"`
	Reason     string `json:"reason"`
	ReplacedBy string `json:"replacedBy,omitempty"`
}

// Review states of a finding.
const (
	Draft    = "draft"
	Approved = "approved"
)

// Review records the maintainer's review.
type Review struct {
	Status     string `json:"status"`
	ReviewedBy string `json:"reviewedBy,omitempty"`
	ReviewedAt string `json:"reviewedAt,omitempty"`
	// ContentHash is what ContentHash returned for the approved content.
	ContentHash string `json:"contentHash,omitempty"`
}

// Change is a change of the text after its publication.
type Change struct {
	Date   string `json:"date"`
	Change string `json:"change"`
}

// Active returns the findings that are not retired.
func (d Dataset) Active() []Finding {
	return slices.DeleteFunc(slices.Clone(d.Findings), func(f Finding) bool { return f.Retired != nil })
}

// Drafts returns the IDs of the findings that are not approved.
func (d Dataset) Drafts() []string {
	var ids []string
	for _, f := range d.Findings {
		if f.Review.Status != Approved {
			ids = append(ids, f.ID)
		}
	}
	return ids
}
