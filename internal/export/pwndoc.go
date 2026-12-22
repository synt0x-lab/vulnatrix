package export

import "github.com/synt0x-lab/vulnatrix/internal/finding"

type pwndocDetails struct {
	Locale      string   `json:"locale"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Remediation string   `json:"remediation"`
	References  []string `json:"references"`
}

type pwndocVulnerability struct {
	CVSSv4  string          `json:"cvssv4,omitempty"`
	Details []pwndocDetails `json:"details"`
}

// pwndoc writes the vulnerability list that PwnDoc and PwnDoc-NG import. They
// have no impact field; the impact ends the description. "observation" stays
// empty, it belongs to the engagement. An "id" key must never appear: PwnDoc
// would take the file for a Serpico export.
func pwndoc(d finding.Dataset, o Options) ([]byte, error) {
	out := make([]pwndocVulnerability, 0, len(d.Findings))
	for _, f := range d.Findings {
		description, impact, remediation, err := htmlTexts(f)
		if err != nil {
			return nil, err
		}
		v := pwndocVulnerability{Details: []pwndocDetails{{
			Locale: "en", Title: f.Title,
			Description: description + "\n<p><strong>Impact</strong></p>\n" + impact,
			Remediation: remediation, References: urls(f),
		}}}
		if o.TypicalCVSS && f.TypicalCVSS != nil {
			v.CVSSv4 = f.TypicalCVSS.Vector
		}
		out = append(out, v)
	}
	return encodeJSON(out)
}
