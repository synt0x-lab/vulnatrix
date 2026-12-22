package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/vulnatrix/internal/finding"
	"github.com/synt0x-lab/vulnatrix/schema"
)

// cli runs commands. The clock is fixed.
type cli struct {
	t   *testing.T
	err bytes.Buffer
}

// source is the absolute path of three short findings. The tests do not use the
// findings of the repository, so that a new text does not change them.
var source = func() string {
	path, err := filepath.Abs("testdata/findings")
	if err != nil {
		panic(err)
	}
	return path
}()

func setup(t *testing.T) *cli {
	t.Helper()
	t.Chdir(t.TempDir())
	t.Setenv("SOURCE_DATE_EPOCH", "1766400000")
	c := &cli{t: t}
	if err := c.run("", false, "build", "--findings", source); err != nil {
		t.Fatal(err)
	}
	return c
}

func (c *cli) run(input string, interactive bool, args ...string) error {
	c.err.Reset()
	var out bytes.Buffer
	return run(env{
		in: strings.NewReader(input), out: &out, err: &c.err, interactive: interactive,
		now: func() time.Time { return time.Unix(1900000000, 0) },
	}, args)
}

func (c *cli) refused(err error, want string) {
	c.t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		c.t.Errorf("error %v, want one with %q", err, want)
	}
	for _, f := range []string{"vulnatrix-ghostwriter.csv", "vulnatrix-defectdojo.json"} {
		if _, err := os.Stat(filepath.Join("dist", f)); err == nil {
			c.t.Errorf("%s was written although the export failed", f)
		}
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // G304: a test file
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestNoSilentDefault(t *testing.T) {
	c := setup(t)
	write := func(content string) {
		if err := os.WriteFile("s.yaml", []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, format := range []string{"ghostwriter", "defectdojo"} {
		// Without a terminal nothing is asked, and answers on stdin do not count.
		err := c.run("high\nhigh\nhigh\n", false, "export", "--format", format)
		c.refused(err, "VX-AUTHZ-01, VX-SQLI-01, VX-XSS-01")

		// A severity.yaml that happens to lie there is not used without a word.
		if err := os.WriteFile("severity.yaml", []byte("default: low\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		c.refused(c.run("", false, "export", "--format", format), "no severity for")
		if err := os.Remove("severity.yaml"); err != nil {
			t.Fatal(err)
		}

		// A partial file is an error in batch mode, also in a terminal.
		write("VX-SQLI-01: high\n")
		err = c.run("high\nhigh\n", true, "export", "--format", format, "--severity-file", "s.yaml")
		c.refused(err, "VX-AUTHZ-01, VX-XSS-01")
		if strings.Contains(err.Error(), "VX-SQLI-01") {
			t.Error("an answered finding is reported as missing")
		}
		c.refused(c.run("", true, "export", "--format", format, "--severity-default", ""), "is not one of")
		c.refused(c.run("", true, "export", "--format", format, "--severity-default", "none"), "is not one of")
		c.refused(c.run("high\n", true, "export", "--format", format), "input ended")
		if err := os.Remove("severity.yaml"); err != nil { // the one saved answer
			t.Fatal(err)
		}
	}
}

func TestThreeModesAgree(t *testing.T) {
	c := setup(t)
	const out = "dist/vulnatrix-ghostwriter.csv"
	// Interactive: the typical CVSS case is offered where there is one.
	if err := c.run("medium\ny\nlow\n", true, "export", "--format", "ghostwriter"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(c.err.String(), "or y for"); got != 2 {
		t.Errorf("%d offers, want 2:\n%s", got, c.err.String())
	}
	interactive := read(t, out)
	if got, want := read(t, "severity.yaml"), "VX-AUTHZ-01: medium\nVX-SQLI-01: high\nVX-XSS-01: low\n"; got != want {
		t.Errorf("severity.yaml is %q, want %q", got, want)
	}
	// Batch from the saved answers gives the same bytes.
	if err := c.run("", false, "export", "--format", "ghostwriter", "--severity-file", "severity.yaml"); err != nil {
		t.Fatal(err)
	}
	if read(t, out) != interactive {
		t.Error("batch and interactive differ")
	}
	// The explicit default rates all alike.
	if err := c.run("", false, "export", "--format", "ghostwriter", "--severity-default", "low"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(read(t, out), ",Low,"); got != 3 {
		t.Errorf("%d findings are Low, want 3", got)
	}
}

func TestFormatsWithoutSeverity(t *testing.T) {
	c := setup(t)
	for _, format := range []string{"sarif", "sysreptor", "pwndoc", "pwndoc-ng"} {
		if err := c.run("", false, "export", "--format", format); err != nil {
			t.Error(err)
		}
		if err := c.run("", false, "export", "--format", format, "--severity-default", "low"); err == nil {
			t.Errorf("%s: a severity option is ignored silently", format)
		}
	}
	if err := c.run("", false, "export", "--format", "word"); err == nil {
		t.Error("an unknown format is accepted")
	}
}

func TestReleaseRefusesDrafts(t *testing.T) {
	setup(t)
	c := &cli{t: t}
	if err := os.Mkdir("f", 0o750); err != nil {
		t.Fatal(err)
	}
	draft := `id: VX-SQLI-01
title: SQL Injection
summary: Text.
description: Text.
impact: Text.
remediation: Text.
references: [{title: CWE-89, url: https://cwe.mitre.org/data/definitions/89.html}]
cwe: {primary: 89}
review: {status: draft}
`
	build := func(source string) error {
		if err := os.WriteFile("f/VX-SQLI-01.yaml", []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
		return c.run("", false, "build", "--findings", "f", "--out", "r.json", "--release", "--dataset-version", "1.0.0")
	}
	if err := build(draft); err == nil || !strings.Contains(err.Error(), "VX-SQLI-01") {
		t.Errorf("error %v, want one naming the draft", err)
	}
	if _, err := os.Stat("r.json"); err == nil {
		t.Error("a release file was written")
	}
	if err := c.run("", false, "approve", "--findings", "f", "VX-SQLI-01"); err == nil || read(t, "f/VX-SQLI-01.yaml") != draft {
		t.Errorf("approved without a terminal: %v", err)
	}
	if err := c.run("", true, "approve", "--findings", "f", "VX-SQLI-01"); err != nil {
		t.Fatal(err)
	}
	if err := build(read(t, "f/VX-SQLI-01.yaml")); err != nil {
		t.Fatal(err)
	}
	if read(t, "vulnatrix.schema.json") != string(schema.JSON) {
		t.Error("the dataset has no schema next to it")
	}
	first := read(t, "r.json")
	if err := c.run("", false, "build", "--findings", "f", "--out", "r.json", "--release", "--dataset-version", "1.0.0"); err != nil || read(t, "r.json") != first {
		t.Errorf("the build is not reproducible: %v", err)
	}
	if err := c.run("", false, "build", "--findings", "f", "--dataset-version", "v1"); err == nil {
		t.Error("a wrong version is accepted")
	}
}

func TestTypicalCVSSOption(t *testing.T) {
	c := setup(t)
	for _, format := range []string{"sysreptor", "pwndoc"} {
		if err := c.run("", false, "export", "--format", format, "--include-typical-cvss"); err != nil {
			t.Fatal(err)
		}
		if got := c.err.String(); !strings.Contains(got, "typical values, not a rating; review every finding that has one: VX-SQLI-01, VX-XSS-01\n") {
			t.Errorf("%s: the notice is %q", format, got)
		}
	}
	for _, format := range []string{"sarif", "defectdojo", "ghostwriter", "pwndoc-ng"} {
		err := c.run("", false, "export", "--format", format, "--severity-default", "low", "--include-typical-cvss")
		if format == "sarif" || format == "pwndoc-ng" {
			err = c.run("", false, "export", "--format", format, "--include-typical-cvss")
		}
		c.refused(err, "--include-typical-cvss")
	}
}

func TestPreviousRelease(t *testing.T) {
	c := setup(t)
	findings := t.TempDir()
	// The findings without one of those in the "release".
	for _, f := range []string{"VX-SQLI-01", "VX-XSS-01"} {
		if err := os.WriteFile(filepath.Join(findings, f+".yaml"), []byte(read(t, filepath.Join(source, f+".yaml"))), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.run("", false, "validate", "--findings", source, "--previous", "dist/vulnatrix.json"); err != nil {
		t.Error(err)
	}
	c.refused(c.run("", false, "validate", "--findings", findings, "--previous", "dist/vulnatrix.json"), "VX-AUTHZ-01")
	c.refused(c.run("", false, "validate", "--findings", findings, "--previous", "missing.json"), "missing.json")
}

func TestVersion(t *testing.T) {
	for _, c := range []struct{ release, module, want string }{
		{"0.1.0", "v9.9.9", "0.1.0"}, // the release build wins
		{"0.1.0", "", "0.1.0"},
		{"", "v0.1.0", "0.1.0"}, // go install ...@latest
		{"", "v0.1.0-rc.1", "0.1.0-rc.1"},
		{"", "(devel)", "0.0.0-dev"},
		{"", "", "0.0.0-dev"},
	} {
		if got := resolveVersion(c.release, c.module); got != c.want {
			t.Errorf("release %q, module %q: %q, want %q", c.release, c.module, got, c.want)
		}
	}

	old := version
	t.Cleanup(func() { version = old })
	version = "1.2.3"
	var out bytes.Buffer
	if err := run(env{out: &out}, []string{"version"}); err != nil {
		t.Fatal(err)
	}
	if want := "vulnatrix 1.2.3 (schema " + finding.SchemaVersion; !strings.HasPrefix(out.String(), want) {
		t.Errorf("version prints %q, want it to start with %q", out.String(), want)
	}
}
