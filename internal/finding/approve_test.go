package finding

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var day = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

func TestApprove(t *testing.T) {
	// A comment and a key after the review must survive.
	source := strings.Replace(valid, "review: {status: draft}\n",
		"# kept\nreview:\n  status: draft\nchangelog:\n  - {date: 2026-12-01, change: First version}\n", 1)
	d := dir(t, map[string]string{"VX-SQLI-01.yaml": source})
	path := filepath.Join(d, "VX-SQLI-01.yaml")
	read := func() string {
		data, err := os.ReadFile(path) //nolint:gosec // G304: a test file
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	write := func(s string) {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	hash, err := Approve(d, "VX-SQLI-01", day)
	if err != nil {
		t.Fatal(err)
	}
	approved := read()
	want := strings.Replace(source, "  status: draft\n",
		"  status: approved\n  reviewedBy: synt0x\n  reviewedAt: 2026-12-22\n  contentHash: "+hash+"\n", 1)
	if approved != want {
		t.Errorf("the file is\n%s\nwant\n%s", approved, want)
	}
	if _, err := LoadDir(d); err != nil {
		t.Fatal(err)
	}
	if _, err := Approve(d, "VX-SQLI-01", day.AddDate(0, 0, 1)); err == nil || read() != approved {
		t.Errorf("an unchanged finding was approved again: %v", err)
	}

	// Any change of the content is noticed, one of the changelog is not.
	write(strings.Replace(approved, "First version", "Other words", 1))
	if _, err := LoadDir(d); err != nil {
		t.Errorf("a changelog entry breaks the approval: %v", err)
	}
	write(strings.Replace(approved, "# kept", "retired: {since: 1.1.0, reason: Text.}", 1))
	if _, err := LoadDir(d); err != nil {
		t.Errorf("a withdrawal needs a new approval: %v", err)
	}
	for _, change := range [][2]string{
		{"One sentence.", "One sentence!"},
		{"remediation: Text.", "remediation: Text. " + "More."},
		{"cwe: {primary: 89}", "cwe: {primary: 89, related: [943]}"},
	} {
		changed := strings.Replace(approved, change[0], change[1], 1)
		if changed == approved {
			t.Fatalf("%q changes nothing", change[1])
		}
		write(changed)
		if _, err := LoadDir(d); err == nil || !strings.Contains(err.Error(), "changed after its approval") {
			t.Errorf("%q: error %v", change[1], err)
		}
		if again, err := Approve(d, "VX-SQLI-01", day); err != nil || again == hash {
			t.Errorf("%q cannot be approved again: %v", change[1], err)
		}
	}
}

func TestApproveRefuses(t *testing.T) {
	broken := strings.NewReplacer("SQLI-01", "XSS-01", "SQL Injection", "XSS", "impact: Text.\n", "").Replace(valid)
	d := dir(t, map[string]string{"VX-SQLI-01.yaml": valid, "VX-XSS-01.yaml": broken})
	for _, id := range []string{"VX-SQLI-01", "VX-XSS-01", "VX-SQLI-09", "../VX-SQLI-01"} {
		if _, err := Approve(d, id, day); err == nil {
			t.Errorf("%s was approved", id)
		}
	}
	if data, err := os.ReadFile(filepath.Join(d, "VX-SQLI-01.yaml")); err != nil || string(data) != valid { //nolint:gosec // G304: a test file
		t.Error("a refused approval changed the file")
	}
}
