package export

import (
	"bytes"
	"encoding/csv"
	"strings"

	"github.com/synt0x-lab/vulnatrix/internal/finding"
)

// ghostwriterHeader is the documented header, plus "tags", which the importer
// also reads.
var ghostwriterHeader = []string{
	"title", "description", "severity", "impact", "mitigation", "replication_steps",
	"host_detection_techniques", "network_detection_techniques", "references",
	"finding_type", "finding_guidance", "tags",
}

// The names of a default Ghostwriter installation.
var ghostwriterSeverity = map[string]string{
	"info": "Informational", "low": "Low", "medium": "Medium", "high": "High", "critical": "Critical",
}

// ghostwriter writes the CSV of the findings library. The text fields are HTML.
// finding_guidance is a note for the team, which the report templates that come
// with Ghostwriter do not print; only there may the CWE rationale appear.
func ghostwriter(d finding.Dataset, o Options) ([]byte, error) {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	if err := w.Write(ghostwriterHeader); err != nil {
		return nil, err
	}
	for _, f := range d.Findings {
		description, impact, mitigation, err := htmlTexts(f)
		if err != nil {
			return nil, err
		}
		var refs strings.Builder
		refs.WriteString("<ul>\n")
		for _, r := range f.References {
			refs.WriteString(`<li><a href="` + escape(r.URL) + `">` + escape(r.Title) + "</a></li>\n")
		}
		refs.WriteString("</ul>")
		guidance := "<p>Vulnatrix " + f.ID + ". Add the affected component, the evidence and the replication steps, and check the severity.</p>"
		if f.CWE.Rationale != "" {
			guidance += "\n<p>" + finding.Label(f.CWE.Primary) + ": " + escape(f.CWE.Rationale) + "</p>"
		}
		if err := w.Write([]string{
			f.Title, description, ghostwriterSeverity[o.Severities[f.ID]], impact, mitigation, "", "", "",
			refs.String(), "Web", guidance, strings.Join(tags(f), ","),
		}); err != nil {
			return nil, err
		}
	}
	w.Flush()
	return b.Bytes(), w.Error()
}
