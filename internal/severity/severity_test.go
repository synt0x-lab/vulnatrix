package severity

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/vulnatrix/internal/finding"
)

var three = []finding.Finding{
	{ID: "VX-A-01"},
	{ID: "VX-B-01", TypicalCVSS: &finding.TypicalCVSS{Vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}},
	{ID: "VX-C-01"},
}

func open(t *testing.T, content string) *File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "severity.yaml")
	if content != "" {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f, err := Open(path, content == "")
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestResolve(t *testing.T) {
	levels, err := Resolve(three, open(t, "VX-A-01: HIGH\ndefault: low\n"), "")
	if err != nil || levels["VX-A-01"] != "high" || levels["VX-B-01"] != "low" {
		t.Errorf("%v, %v", levels, err)
	}
	if levels, err = Resolve(three, open(t, "VX-A-01: high\n"), "info"); err != nil || levels["VX-A-01"] != "high" || levels["VX-C-01"] != "info" {
		t.Errorf("%v, %v", levels, err)
	}
	if _, err := Resolve(three, open(t, "default: low\n"), "info"); err == nil {
		t.Error("two defaults are accepted")
	}
	for name, f := range map[string]*File{"no source": nil, "partial file": open(t, "VX-A-01: high\n")} {
		levels, err := Resolve(three, f, "")
		var missing *MissingError
		if levels != nil || !errors.As(err, &missing) || !slices.Contains(missing.IDs, "VX-B-01") || !slices.Contains(missing.IDs, "VX-C-01") {
			t.Errorf("%s: %v, %v: want an error with the missing IDs", name, levels, err)
		}
		if name == "partial file" && slices.Contains(missing.IDs, "VX-A-01") {
			t.Errorf("%s: an answered finding is reported", name)
		}
	}
}

func TestAskKeepsAnswers(t *testing.T) {
	f := open(t, "# agreed with the client\nVX-A-01: low # internal only\n")
	var out bytes.Buffer
	// A wrong answer and an empty one are asked again; then the input ends.
	err := Ask(three, f, strings.NewReader("severe\n\ny\n"), &out)
	if err == nil {
		t.Fatal("no error at the end of the input")
	}
	if strings.Count(out.String(), "is not one of") != 2 || strings.Contains(out.String(), "VX-A-01") {
		t.Errorf("unexpected dialog:\n%s", out.String())
	}
	saved, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if want := "# agreed with the client\nVX-A-01: low # internal only\nVX-B-01: high\n"; string(saved) != want {
		t.Errorf("saved %q, want %q", saved, want)
	}
	// The next run asks for the rest only. "y" is no answer without an offer.
	again, err := Open(f.path, true)
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := Ask(three, again, strings.NewReader("y\ncritical\n"), &out); err != nil {
		t.Fatal(err)
	}
	levels, err := Resolve(three, again, "")
	if err != nil || levels["VX-B-01"] != "high" || levels["VX-C-01"] != "critical" || strings.Contains(out.String(), "VX-B-01") {
		t.Errorf("%v, %v\n%s", levels, err, out.String())
	}
}

func TestOpenRefuses(t *testing.T) {
	for _, content := range []string{"VX-A-01: severe\n", "VX-A-01: high\nVX-A-01: low\n", "- a\n", "VX-A-01:\n"} {
		path := filepath.Join(t.TempDir(), "s.yaml")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(path, true); err == nil {
			t.Errorf("%q is accepted", content)
		}
	}
	if _, err := Open(filepath.Join(t.TempDir(), "missing.yaml"), false); err == nil {
		t.Error("a missing severity file is accepted")
	}
}
