// Package export turns the canonical dataset into the formats of other tools.
// Every adapter is a pure function: the same dataset and severities give the
// same bytes.
package export

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // G505: UUID version 5 is defined with SHA-1
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/synt0x-lab/vulnatrix/internal/finding"
	"github.com/synt0x-lab/vulnatrix/internal/markdown"
)

// Severities maps finding IDs to one of severity.Levels.
type Severities map[string]string

// Format is one export target.
type Format struct {
	// File is the default file name.
	File string
	// Target names the format and the tool version it was checked against.
	Target string
	// NeedsSeverity marks a target that refuses a finding without a severity.
	NeedsSeverity bool
	// NoTypicalCVSS is why the target cannot take Options.TypicalCVSS, empty if
	// it can.
	NoTypicalCVSS string
	convert       func(finding.Dataset, Options) ([]byte, error)
}

// Options are the choices of the user for one export.
type Options struct {
	Severities Severities
	// TypicalCVSS fills the CVSS field of the target with the typical vector.
	TypicalCVSS bool
}

const (
	noCVSSOption = "the option exists for pwndoc and sysreptor only"
	noCVSS4      = "PwnDoc-NG has no CVSS 4.0 field, and a vector is not converted to 3.1"
)

// Formats are the targets by the name used on the command line.
var Formats = map[string]Format{
	"sarif":       {File: "vulnatrix.sarif", Target: "SARIF 2.1.0", NoTypicalCVSS: noCVSSOption, convert: sarif},
	"sysreptor":   {File: "vulnatrix-sysreptor.tar.gz", Target: "SysReptor templates/v2 (2026.123)", convert: sysreptor},
	"pwndoc":      {File: "vulnatrix-pwndoc.json", Target: "PwnDoc 1.7.0", convert: pwndoc},
	"pwndoc-ng":   {File: "vulnatrix-pwndoc-ng.json", Target: "PwnDoc-NG (3e52fa6)", NoTypicalCVSS: noCVSS4, convert: pwndoc},
	"defectdojo":  {File: "vulnatrix-defectdojo.json", Target: "DefectDojo Generic Findings Import (3.6.200)", NeedsSeverity: true, NoTypicalCVSS: noCVSSOption, convert: defectdojo},
	"ghostwriter": {File: "vulnatrix-ghostwriter.csv", Target: "Ghostwriter findings CSV (7.3.9)", NeedsSeverity: true, NoTypicalCVSS: noCVSSOption, convert: ghostwriter},
}

// Names returns the format names in order.
func Names() []string { return slices.Sorted(maps.Keys(Formats)) }

// Convert runs the adapter on the findings that are not retired. Severities must be given exactly for the targets
// that need them.
func (f Format) Convert(d finding.Dataset, o Options) ([]byte, error) {
	if o.TypicalCVSS && f.NoTypicalCVSS != "" {
		return nil, errors.New(f.NoTypicalCVSS)
	}
	if !f.NeedsSeverity && o.Severities != nil {
		return nil, fmt.Errorf("%s has no severity", f.Target)
	}
	d.Findings = d.Active()
	if f.NeedsSeverity {
		for _, x := range d.Findings {
			if o.Severities[x.ID] == "" {
				return nil, fmt.Errorf("%s has no severity", x.ID)
			}
		}
	}
	return f.convert(d, o)
}

// tags are the identifiers for targets without fields for them.
func tags(f finding.Finding) []string {
	t := []string{"vulnatrix", f.ID}
	for _, c := range f.CWE.All() {
		t = append(t, finding.Label(c))
	}
	return append(t, f.OWASP...)
}

func urls(f finding.Finding) []string {
	u := make([]string, 0, len(f.References))
	for _, r := range f.References {
		u = append(u, r.URL)
	}
	return u
}

// htmlTexts renders the summary with the description, the impact and the
// remediation for targets that store HTML.
func htmlTexts(f finding.Finding) (description, impact, remediation string, err error) {
	for _, t := range []struct {
		to       *string
		markdown string
	}{
		{&description, f.Description},
		{&impact, f.Impact},
		{&remediation, f.Remediation},
	} {
		if *t.to, err = markdown.HTML(t.markdown); err != nil {
			return "", "", "", fmt.Errorf("%s: %w", f.ID, err)
		}
	}
	return "<p>" + escape(f.Summary) + "</p>\n" + description, impact, remediation, nil
}

func encodeJSON(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	err := enc.Encode(v)
	return b.Bytes(), err
}

func escape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}

// uuid derives a stable UUID (version 5, URL namespace) from a name.
func uuid(name string) string {
	h := sha1.New() //nolint:gosec // G401: see the import
	h.Write([]byte("\x6b\xa7\xb8\x11\x9d\xad\x11\xd1\x80\xb4\x00\xc0\x4f\xd4\x30\xc8"))
	h.Write([]byte("https://github.com/synt0x-lab/vulnatrix/" + name))
	u := h.Sum(nil)[:16]
	u[6] = u[6]&0x0f | 0x50
	u[8] = u[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[:4], u[4:6], u[6:8], u[8:10], u[10:])
}
