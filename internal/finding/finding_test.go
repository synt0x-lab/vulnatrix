package finding

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const valid = `id: VX-SQLI-01
title: SQL Injection
summary: One sentence.
description: Text with ` + "`<b>`" + ` in code.
impact: Text.
remediation: Text.
references:
  - {title: CWE-89, url: https://cwe.mitre.org/data/definitions/89.html}
cwe: {primary: 89}
review: {status: draft}
`

func dir(t *testing.T, files map[string]string) string {
	t.Helper()
	d := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(d, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func TestRepositoryFindings(t *testing.T) {
	if _, err := LoadDir("../../findings"); err != nil {
		t.Fatal(err)
	}
}

func TestValidation(t *testing.T) {
	if _, err := LoadDir(dir(t, map[string]string{"VX-SQLI-01.yaml": valid})); err != nil {
		t.Fatalf("the valid finding is refused: %v", err)
	}
	mapped := func(cwe string) []string {
		return []string{"definitions/89", "definitions/" + cwe, "primary: 89", "primary: " + cwe}
	}
	for name, c := range map[string]struct {
		replace []string
		want    string
	}{
		"unknown field":              {[]string{"title: SQL", "x-ghostwriter: a\ntitle: SQL"}, "x-ghostwriter"},
		"severity field":             {[]string{"title: SQL", "severity: high\ntitle: SQL"}, "severity"},
		"missing impact":             {[]string{"impact: Text.\n", ""}, "impact"},
		"duplicate key":              {[]string{"impact: Text.", "impact: Text.\nimpact: Other."}, "duplicate key"},
		"multi-line summary":         {[]string{"summary: One sentence.", "summary: \"a\\nb\""}, "summary"},
		"unknown class":              {[]string{"VX-SQLI", "VX-NOPE"}, "unknown class"},
		"no CWE page":                {[]string{"definitions/89", "definitions/90"}, "references do not contain"},
		"unknown CWE":                {mapped("999999"), "is not in CWE"},
		"category":                   {mapped("310"), "is a category"},
		"view":                       {mapped("1000"), "is a view"},
		"deprecated":                 {mapped("247"), "Deprecated"},
		"discouraged":                {mapped("284"), `"Discouraged"`},
		"allowed with review":        {mapped("862"), `"Allowed-with-Review"`},
		"unknown related CWE":        {[]string{"primary: 89", "primary: 89, related: [999999]"}, "is not in CWE"},
		"related is primary":         {[]string{"primary: 89", "primary: 89, related: [89]"}, "both primary and related"},
		"unknown OWASP":              {[]string{"review:", "owasp: [\"A11:2025\"]\nreview:"}, "A11:2025"},
		"unknown ASVS":               {[]string{"review:", "asvs: [v5.0.0-1.99.1]\nreview:"}, "v5.0.0-1.99.1"},
		"CVSS without rationale":     {[]string{"review:", "typicalCvss: {vector: \"CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N\"}\nreview:"}, "rationale"},
		"CVSS 3.1":                   {[]string{"review:", "typicalCvss: {vector: \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\", rationale: a}\nreview:"}, "vector"},
		"missing general finding":    {[]string{"review:", "variantOf: VX-SQLI-09\nreview:"}, "does not exist"},
		"variant of itself":          {[]string{"review:", "variantOf: VX-SQLI-01\nreview:"}, "leads back"},
		"raw HTML":                   {[]string{"impact: Text.", "impact: a <b>b</b>"}, "raw HTML"},
		"heading":                    {[]string{"impact: Text.", "impact: \"# Title\""}, "a heading"},
		"script link":                {[]string{"impact: Text.", "impact: \"[a](javascript:alert(1))\""}, "only https"},
		"approved without review":    {[]string{"status: draft", "status: approved"}, "reviewedBy"},
		"draft with a reviewer":      {[]string{"status: draft", "status: draft, reviewedBy: a"}, "reviewedBy"},
		"impossible review date":     {[]string{"status: draft", "status: approved, reviewedBy: a, reviewedAt: 2026-02-30"}, "reviewedAt"},
		"e-mail as reviewer":         {[]string{"status: draft", "status: approved, reviewedBy: a@example.org, reviewedAt: 2026-12-22, contentHash: \"sha256:0000000000000000000000000000000000000000000000000000000000000000\""}, "reviewedBy"},
		"real name as reviewer":      {[]string{"status: draft", "status: approved, reviewedBy: Some Name, reviewedAt: 2026-12-22, contentHash: \"sha256:0000000000000000000000000000000000000000000000000000000000000000\""}, "reviewedBy"},
		"approved without hash":      {[]string{"status: draft", "status: approved, reviewedBy: a, reviewedAt: 2026-12-22"}, "contentHash"},
		"approved with a wrong hash": {[]string{"status: draft", "status: approved, reviewedBy: a, reviewedAt: 2026-12-22, contentHash: \"sha256:0000000000000000000000000000000000000000000000000000000000000000\""}, "changed after its approval"},
		"image":                      {[]string{"impact: Text.", "impact: \"![a](https://example.org/a.png)\""}, "an image"},
		"http link":                  {[]string{"impact: Text.", "impact: \"[a](http://example.org)\""}, "only https"},
		"retired without reason":     {[]string{"review:", "retired: {since: 1.1.0}\nreview:"}, "reason"},
		"retired since a date":       {[]string{"review:", "retired: {since: 2026-12-22, reason: a}\nreview:"}, "since"},
		"OWASP without version":      {[]string{"review:", "owasp: [A05]\nreview:"}, "owasp"},
		"ASVS without version":       {[]string{"review:", "asvs: [\"1.2.4\"]\nreview:"}, "asvs"},
		"alias":                      {[]string{"impact: Text.", "impact: &a Text.", "remediation: Text.", "remediation: *a"}, "aliases"},
		"spreadsheet formula title":  {[]string{"title: SQL Injection", "title: \"=1+1\""}, "title"},
	} {
		t.Run(name, func(t *testing.T) {
			source := strings.NewReplacer(c.replace...).Replace(valid)
			if source == valid {
				t.Fatal("the case changes nothing")
			}
			id := "VX-SQLI-01"
			if strings.Contains(source, "VX-NOPE") {
				id = "VX-NOPE-01"
			}
			_, err := LoadDir(dir(t, map[string]string{id + ".yaml": source}))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %v, want one with %q", err, c.want)
			}
		})
	}
}

func TestCodeMayHoldHTML(t *testing.T) {
	source := strings.Replace(valid, "impact: Text.\n", "impact: |\n  Inline `<script>`.\n\n  ```html\n  <script>alert(1)</script>\n  ```\n", 1)
	if _, err := LoadDir(dir(t, map[string]string{"VX-SQLI-01.yaml": source})); err != nil {
		t.Error(err)
	}
}

func TestVariants(t *testing.T) {
	variant := func(n, of, extra string) string {
		s := strings.NewReplacer("SQLI-01", "SQLI-0"+n, "SQL Injection", "Title "+n).Replace(valid)
		if of != "" {
			s += "variantOf: VX-SQLI-0" + of + "\n"
		}
		return s + extra
	}
	load := func(a, b, c string) error {
		_, err := LoadDir(dir(t, map[string]string{"VX-SQLI-01.yaml": a, "VX-SQLI-02.yaml": b, "VX-SQLI-03.yaml": c}))
		return err
	}
	if err := load(variant("1", "", ""), variant("2", "1", ""), variant("3", "2", "")); err != nil {
		t.Errorf("a chain is refused: %v", err)
	}
	if err := load(variant("1", "3", ""), variant("2", "1", ""), variant("3", "2", "")); err == nil || strings.Count(err.Error(), "leads back") != 3 {
		t.Errorf("a cycle of three: %v", err)
	}
}

func TestRetired(t *testing.T) {
	source := func(n string) string {
		return strings.NewReplacer("SQLI-01", "SQLI-0"+n, "SQL Injection", "Title "+n).Replace(valid)
	}
	// load approves and retires the first of three findings.
	load := func(replacedBy string, second string) error {
		d := dir(t, map[string]string{"VX-SQLI-01.yaml": source("1"), "VX-SQLI-02.yaml": source("2") + second, "VX-SQLI-03.yaml": source("3")})
		for _, id := range []string{"VX-SQLI-01", "VX-SQLI-02"} {
			if id == "VX-SQLI-02" && !strings.Contains(second, "retired") {
				continue
			}
			path := filepath.Join(d, id+".yaml")
			data, err := os.ReadFile(path) //nolint:gosec // G304: a test file
			if err != nil {
				t.Fatal(err)
			}
			plain := strings.Replace(string(data), second, "", 1)
			f, err := Parse([]byte(plain))
			if err != nil {
				t.Fatal(err)
			}
			hash, err := ContentHash(f)
			if err != nil {
				t.Fatal(err)
			}
			text := strings.Replace(plain, "{status: draft}", "{status: approved, reviewedBy: a, reviewedAt: 2026-12-22, contentHash: \""+hash+"\"}", 1)
			if id == "VX-SQLI-01" {
				text += "retired: {since: 1.1.0, reason: Merged" + replacedBy + "}\n"
			} else {
				text += second
			}
			if err := os.WriteFile(path, []byte(text), 0o600); err != nil { //nolint:gosec // G703: a test file
				t.Fatal(err)
			}
		}
		_, err := LoadDir(d)
		return err
	}
	if err := load("", ""); err != nil {
		t.Error(err)
	}
	if err := load(", replacedBy: VX-SQLI-03", "variantOf: VX-SQLI-03\n"); err != nil {
		t.Error(err)
	}
	for name, c := range map[string][3]string{
		"variant of a retired finding":  {"", "variantOf: VX-SQLI-01\n", "is retired"},
		"unknown replacement":           {", replacedBy: VX-SQLI-09", "", "not another finding"},
		"replaced by itself":            {", replacedBy: VX-SQLI-01", "", "not another finding"},
		"replaced by a retired finding": {", replacedBy: VX-SQLI-02", "retired: {since: 1.1.0, reason: a}\n", "not another finding"},
	} {
		if err := load(c[0], c[1]); err == nil || !strings.Contains(err.Error(), c[2]) {
			t.Errorf("%s: error %v, want one with %q", name, err, c[2])
		}
	}
}

func TestCheckPrevious(t *testing.T) {
	now := []Finding{{ID: "VX-SQLI-01", Retired: &Retired{}}, {ID: "VX-SQLI-03"}}
	// A file of another schema version with fields unknown today.
	previous := func(ids string) []byte {
		return []byte(`{"schemaVersion": "9.0.0", "x": 1, "findings": [` + ids + `]}`)
	}
	if err := CheckPrevious(previous(`{"id": "VX-SQLI-01", "y": 2}`), now); err != nil {
		t.Errorf("a retired finding counts as gone: %v", err)
	}
	err := CheckPrevious(previous(`{"id": "VX-SQLI-01"}, {"id": "VX-SQLI-02"}`), now)
	if err == nil || !strings.Contains(err.Error(), "VX-SQLI-02") || strings.Contains(err.Error(), "VX-SQLI-01") {
		t.Errorf("error %v, want one naming VX-SQLI-02", err)
	}
	for _, bad := range [][]byte{previous(""), []byte("{}"), []byte("x"), previous(`{"name": "a"}`)} {
		if CheckPrevious(bad, now) == nil {
			t.Errorf("%s is accepted as a previous release", bad)
		}
	}
}

func TestLongTitleWarns(t *testing.T) {
	title := func(n int) []Finding { return []Finding{{ID: "VX-SQLI-01", Title: strings.Repeat("é", n)}} }
	if len(Warnings(title(100))) != 0 || len(Warnings(title(101))) != 1 {
		t.Error("the warning must start above 100 characters")
	}
}

func TestAcrossFiles(t *testing.T) {
	second := strings.Replace(valid, "SQLI-01", "SQLI-02", 1)
	for name, c := range map[string]struct {
		files map[string]string
		want  string
	}{
		"same title":                     {map[string]string{"VX-SQLI-01.yaml": valid, "VX-SQLI-02.yaml": second}, "same title"},
		"ID used twice, wrong file name": {map[string]string{"VX-SQLI-01.yaml": valid, "VX-SQLI-02.yaml": valid}, "named after it"},
		"other file":                     {map[string]string{"VX-SQLI-01.yaml": valid, "a.yml": valid}, "not a .yaml file"},
		"empty":                          {nil, "no findings"},
	} {
		if _, err := LoadDir(dir(t, c.files)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want one with %q", name, err, c.want)
		}
	}
}

func TestNew(t *testing.T) {
	d := dir(t, map[string]string{"VX-SQLI-01.yaml": "", "VX-SQLI-07.yaml": ""})
	path, err := New(d, "SQLI")
	if err != nil || filepath.Base(path) != "VX-SQLI-08.yaml" {
		t.Fatalf("%s, %v: want the ID after the highest one", path, err)
	}
	if path, err = New(d, "XSS"); err != nil || filepath.Base(path) != "VX-XSS-01.yaml" {
		t.Fatalf("%s, %v", path, err)
	}
	data, err := os.ReadFile(path) //nolint:gosec // G304: a test file
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(data); err == nil {
		t.Error("an unfilled stub must not validate")
	}
	if _, err := New(d, "NOPE"); err == nil {
		t.Error("an unknown class is accepted")
	}
	full := dir(t, map[string]string{"VX-SQLI-99.yaml": ""})
	if _, err := New(full, "SQLI"); err == nil {
		t.Error("no error without a free ID")
	}
}
