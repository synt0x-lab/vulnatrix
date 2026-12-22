package export

import (
	"github.com/synt0x-lab/vulnatrix/internal/finding"
)

// The importer refuses unknown keys.
type dojoFinding struct {
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	Description string   `json:"description"`
	Impact      string   `json:"impact"`
	Mitigation  string   `json:"mitigation"`
	References  string   `json:"references"`
	CWE         int      `json:"cwe"`
	CWEs        []string `json:"cwes"`
	VulnID      string   `json:"vuln_id_from_tool"`
	Active      bool     `json:"active"`
	Verified    bool     `json:"verified"`
	Tags        []string `json:"tags"`
}

var dojoSeverity = map[string]string{
	"info": "Info", "low": "Low", "medium": "Medium", "high": "High", "critical": "Critical",
}

// defectdojo writes a generic findings report. DefectDojo has no import for
// templates, so the texts arrive as findings; they are inactive and unverified,
// because nobody has found them yet.
func defectdojo(d finding.Dataset, o Options) ([]byte, error) {
	out := make([]dojoFinding, 0, len(d.Findings))
	for _, f := range d.Findings {
		x := dojoFinding{
			Title: f.Title, Severity: dojoSeverity[o.Severities[f.ID]],
			Description: f.Summary + "\n\n" + f.Description,
			Impact:      f.Impact, Mitigation: f.Remediation, References: referenceList(f),
			CWE: f.CWE.Primary, VulnID: f.ID, Tags: tags(f),
		}
		for _, c := range f.CWE.All() {
			x.CWEs = append(x.CWEs, finding.Label(c))
		}
		out = append(out, x)
	}
	return encodeJSON(map[string]any{
		"name": "Vulnatrix", "version": d.DatasetVersion,
		"description": "Finding texts of the Vulnatrix library, not results of a test.",
		"findings":    out,
	})
}
