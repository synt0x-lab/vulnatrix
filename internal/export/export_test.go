package export

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/synt0x-lab/vulnatrix/internal/finding"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// sample has every optional field and characters that each format must escape.
// It is fixed, so that the golden files change only with the adapters.
func sample() finding.Dataset {
	return finding.Dataset{
		SchemaVersion: finding.SchemaVersion, DatasetVersion: "1.2.3", GeneratedAt: "2026-12-22T10:00:00Z", CWEVersion: "5.0",
		Findings: []finding.Finding{{
			ID: "VX-SQLI-01", Title: `Quotes "and" <tags> & more`, Summary: "Summary with <b>, & and \"quotes\".",
			Description: "First `<script>` paragraph, with a comma.\n\n- **one**\n- two\n", Impact: "Impact.\n", Remediation: "1. Do\n2. Check\n",
			References: []finding.Reference{
				{Title: "CWE-89", URL: "https://cwe.mitre.org/data/definitions/89.html"},
				{Title: "A & B", URL: "https://example.org/?a=1&b=2"},
			},
			CWE: finding.CWE{Primary: 89, Related: []int{943}}, OWASP: []string{"A05:2025"}, ASVS: []string{"v5.0.0-1.2.4"},
			TypicalCVSS:  &finding.TypicalCVSS{Vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", Rationale: "Typical."},
			GobreakxRefs: []string{"VA-SQLI-01"}, Review: finding.Review{Status: finding.Approved, ReviewedBy: "a", ReviewedAt: "2026-12-22"},
		}, {
			ID: "VX-AUTHZ-01", Title: "Minimal", Summary: "Summary.", Description: "Text.", Impact: "Text.", Remediation: "Text.",
			References: []finding.Reference{{Title: "CWE-862", URL: "https://cwe.mitre.org/data/definitions/862.html"}},
			CWE:        finding.CWE{Primary: 862, Rationale: "Why <this> CWE."}, Review: finding.Review{Status: finding.Draft},
		}},
	}
}

func convert(t *testing.T, name string) []byte {
	t.Helper()
	name, cvss := strings.CutSuffix(name, "+cvss")
	f := Formats[name]
	var s Severities
	if f.NeedsSeverity {
		s = Severities{"VX-SQLI-01": "critical", "VX-AUTHZ-01": "info"}
	}
	data, err := f.Convert(sample(), Options{Severities: s, TypicalCVSS: cvss})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// unpack shows an archive as text for its golden file.
func unpack(t *testing.T, data []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	for tr := tar.NewReader(zr); ; {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out.Bytes()
		}
		if err != nil {
			t.Fatal(err)
		}
		content, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		out.WriteString("== " + h.Name + " " + h.ModTime.UTC().String() + "\n" + string(content))
	}
}

func TestGolden(t *testing.T) {
	for _, name := range append(Names(), "pwndoc+cvss", "sysreptor+cvss") {
		t.Run(name, func(t *testing.T) {
			got := convert(t, name)
			if !bytes.Equal(got, convert(t, name)) {
				t.Error("two runs differ")
			}
			if strings.HasPrefix(name, "sysreptor") {
				got = unpack(t, got)
			}
			path := filepath.Join("testdata", name+".golden")
			if *update {
				if err := os.WriteFile(path, got, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path) //nolint:gosec // G304: a test file
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("the output differs from %s; check the change and run the test with -update", path)
			}
		})
	}
}

// No target may get a finding without a severity if it needs one, and none may
// get one from us if it does not.
func TestSeverityIsNeverMadeUp(t *testing.T) {
	for _, name := range Names() {
		f := Formats[name]
		if f.NeedsSeverity {
			for _, s := range []Severities{nil, {}, {"VX-SQLI-01": "high"}} {
				if data, err := f.Convert(sample(), Options{Severities: s}); err == nil || data != nil {
					t.Errorf("%s: no error for %v", name, s)
				}
			}
			continue
		}
		if _, err := f.Convert(sample(), Options{Severities: Severities{"VX-SQLI-01": "high"}}); err == nil {
			t.Errorf("%s: a severity is ignored silently", name)
		}
	}
	for _, name := range []string{"sysreptor", "pwndoc", "pwndoc-ng", "defectdojo", "ghostwriter"} {
		data := convert(t, name)
		if name == "sysreptor" {
			data = unpack(t, data)
		}
		if strings.Contains(strings.ToLower(string(data)), "cvss") {
			t.Errorf("%s contains a CVSS vector, which the tool shows as a rating", name)
		}
	}
	for _, word := range []string{`"level"`, "security-severity", `"results"`} {
		if bytes.Contains(convert(t, "sarif"), []byte(word)) {
			t.Errorf("sarif contains %s", word)
		}
	}
}

func TestRetiredIsNotExported(t *testing.T) {
	for _, name := range Names() {
		f := Formats[name]
		d := sample()
		d.Findings[1].Retired = &finding.Retired{Since: "1.2.3", Reason: "Merged."}
		var s Severities
		if f.NeedsSeverity {
			s = Severities{"VX-SQLI-01": "high"} // none is needed for the retired one
		}
		data, err := f.Convert(d, Options{Severities: s})
		if err != nil {
			t.Fatal(name, err)
		}
		if name == "sysreptor" {
			data = unpack(t, data)
		}
		if strings.Contains(string(data), "Minimal") || !strings.Contains(string(data), "Quotes") {
			t.Errorf("%s: wrong findings", name)
		}
		if len(d.Findings) != 2 {
			t.Errorf("%s changed its input", name)
		}
	}
}

func TestTypicalCVSSOption(t *testing.T) {
	const vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	for name, field := range map[string]string{"pwndoc": `"cvssv4": "`, "sysreptor": `"cvss": "`} { //nolint:gosec // G101: field names
		data := convert(t, name+"+cvss")
		if name == "sysreptor" {
			data = unpack(t, data)
		}
		// Once, in its field: not in a text, and not for the finding without one.
		if s := string(data); strings.Count(s, "CVSS:") != 1 || strings.Count(s, field) != 1 || !strings.Contains(s, field+vector) {
			t.Errorf("%s: the vector is missing or in the wrong place", name)
		}
	}
	for _, name := range []string{"sarif", "defectdojo", "ghostwriter", "pwndoc-ng"} {
		if _, err := Formats[name].Convert(sample(), Options{TypicalCVSS: true}); err == nil || !strings.Contains(err.Error(), Formats[name].NoTypicalCVSS) {
			t.Errorf("%s: error %v", name, err)
		}
	}
	if !bytes.Equal(convert(t, "pwndoc"), convert(t, "pwndoc-ng")) {
		t.Error("without the option, both PwnDoc files are the same")
	}
}

func TestSARIFSchema(t *testing.T) {
	raw, err := os.ReadFile("testdata/sarif-schema-2.1.0.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource("sarif.json", doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("sarif.json")
	if err != nil {
		t.Fatal(err)
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(convert(t, "sarif")))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(v); err != nil {
		t.Error(err)
	}
}

func TestGhostwriterCSV(t *testing.T) {
	rows, err := csv.NewReader(bytes.NewReader(convert(t, "ghostwriter"))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	documented := "title,description,severity,impact,mitigation,replication_steps,host_detection_techniques,network_detection_techniques,references,finding_type,finding_guidance"
	if strings.Join(rows[0][:11], ",") != documented || len(rows) != 3 {
		t.Errorf("header %v, %d rows", rows[0], len(rows))
	}
	if rows[1][2] != "Critical" || rows[2][2] != "Informational" {
		t.Errorf("severities %q, %q", rows[1][2], rows[2][2])
	}
}

// The rationale is for the pentester. It must not reach a field that a report shows.
func TestRationaleIsInternal(t *testing.T) {
	for _, name := range append(Names(), "pwndoc+cvss", "sysreptor+cvss") {
		data := convert(t, name)
		if strings.HasPrefix(name, "sysreptor") {
			data = unpack(t, data)
		}
		if got := bytes.Contains(data, []byte("Why ")); got != (name == "ghostwriter") {
			t.Errorf("%s: contains the rationale: %v", name, got)
		}
	}
	rows, err := csv.NewReader(bytes.NewReader(convert(t, "ghostwriter"))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	for i, column := range rows[0] {
		if got := strings.Contains(rows[2][i], "CWE-862: Why &lt;this&gt; CWE."); got != (column == "finding_guidance") {
			t.Errorf("%s: contains the rationale: %v", column, got)
		}
	}
}

// DefectDojo stops at a key it does not know (json_parser.py of 3.6.200).
func TestDefectDojoKeys(t *testing.T) {
	allowed := []string{
		"title", "severity", "description", "impact", "mitigation", "references", "cwe", "cwes",
		"vuln_id_from_tool", "active", "verified", "tags",
	}
	var report struct {
		Findings []map[string]any `json:"findings"`
	}
	if err := json.Unmarshal(convert(t, "defectdojo"), &report); err != nil {
		t.Fatal(err)
	}
	for _, f := range report.Findings {
		for key := range f {
			if !slices.Contains(allowed, key) {
				t.Errorf("unexpected key %q", key)
			}
		}
		if f["active"] != false {
			t.Error("a library text must not arrive as an active finding")
		}
	}
}
