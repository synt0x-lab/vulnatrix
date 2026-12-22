package export

import (
	"strconv"
	"strings"

	"github.com/synt0x-lab/vulnatrix/internal/catalog"
	"github.com/synt0x-lab/vulnatrix/internal/finding"
)

type sarifText struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

type sarifComponentRef struct {
	Name string `json:"name"`
	GUID string `json:"guid"`
}

type sarifRelationship struct {
	Target struct {
		ID            string            `json:"id"`
		ToolComponent sarifComponentRef `json:"toolComponent"`
	} `json:"target"`
	Kinds []string `json:"kinds"`
}

type sarifRule struct {
	ID               string              `json:"id"`
	GUID             string              `json:"guid"`
	Name             string              `json:"name"`
	ShortDescription sarifText           `json:"shortDescription"`
	FullDescription  sarifText           `json:"fullDescription"`
	HelpURI          string              `json:"helpUri"`
	Help             sarifText           `json:"help"`
	Relationships    []sarifRelationship `json:"relationships"`
	Properties       map[string]any      `json:"properties"`
}

type sarifTaxon struct {
	ID      string `json:"id"`
	HelpURI string `json:"helpUri"`
}

// sarif writes a rule catalog without results: "results" is left out, because
// an empty array would claim a scan that found nothing. A rule has no level.
func sarif(d finding.Dataset, _ Options) ([]byte, error) {
	cwe := sarifComponentRef{Name: "CWE", GUID: uuid("taxonomy/cwe")}
	rules := make([]sarifRule, 0, len(d.Findings))
	taxa := []sarifTaxon{}
	seen := map[int]bool{}
	for _, f := range d.Findings {
		help := sarifHelp(f)
		r := sarifRule{
			ID: f.ID, GUID: uuid("finding/" + f.ID), Name: f.Title,
			ShortDescription: sarifText{Text: f.Title},
			FullDescription:  sarifText{Text: f.Summary},
			HelpURI:          catalog.CWEURL(f.CWE.Primary),
			// "text" is required next to "markdown"; Markdown reads as plain text.
			Help: sarifText{Text: help, Markdown: help},
			Properties: map[string]any{
				"description": f.Description, "impact": f.Impact, "remediation": f.Remediation,
				"references": f.References, "primaryCwe": finding.Label(f.CWE.Primary), "reviewStatus": f.Review.Status,
			},
		}
		if len(f.OWASP) > 0 {
			r.Properties["owasp"] = f.OWASP
		}
		if len(f.ASVS) > 0 {
			r.Properties["asvs"] = f.ASVS
		}
		if f.TypicalCVSS != nil {
			// Never as security-severity or level: tools read those as a rating.
			r.Properties["typicalCvss"] = f.TypicalCVSS
		}
		if len(f.GobreakxRefs) > 0 {
			r.Properties["gobreakx"] = f.GobreakxRefs
		}
		for _, id := range f.CWE.All() {
			rel := sarifRelationship{Kinds: []string{"relevant"}}
			rel.Target.ID, rel.Target.ToolComponent = strconv.Itoa(id), cwe
			r.Relationships = append(r.Relationships, rel)
			if !seen[id] {
				seen[id] = true
				taxa = append(taxa, sarifTaxon{ID: strconv.Itoa(id), HelpURI: catalog.CWEURL(id)})
			}
		}
		rules = append(rules, r)
	}
	return encodeJSON(map[string]any{
		"$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name": "Vulnatrix", "semanticVersion": d.DatasetVersion,
				"informationUri":      "https://github.com/synt0x-lab/vulnatrix",
				"supportedTaxonomies": []any{cwe},
				"rules":               rules,
			}},
			"taxonomies": []any{map[string]any{
				"name": cwe.Name, "guid": cwe.GUID, "version": d.CWEVersion, "organization": "MITRE",
				"informationUri":   "https://cwe.mitre.org/",
				"shortDescription": sarifText{Text: "The CWEs the rules refer to"},
				"isComprehensive":  false,
				"taxa":             taxa,
			}},
		}},
	})
}

func sarifHelp(f finding.Finding) string {
	var b strings.Builder
	b.WriteString(f.Summary + "\n\n" + strings.TrimSpace(f.Description))
	b.WriteString("\n\n**Impact**\n\n" + strings.TrimSpace(f.Impact))
	b.WriteString("\n\n**Remediation**\n\n" + strings.TrimSpace(f.Remediation))
	b.WriteString("\n\n**References**\n\n" + referenceList(f))
	return b.String()
}

func referenceList(f finding.Finding) string {
	var b strings.Builder
	for _, r := range f.References {
		b.WriteString("- [" + r.Title + "](" + r.URL + ")\n")
	}
	return b.String()
}
