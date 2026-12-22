package finding

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Reviewer is the public alias of the maintainer.
const Reviewer = "synt0x"

// ContentHash is the SHA-256 of the finding without review, retired and
// changelog, as JSON with sorted keys and no white space. A new optional field of the schema
// does not change the hash of a finding that does not use it.
func ContentHash(f Finding) (string, error) {
	raw, err := json.Marshal(f)
	if err != nil {
		return "", err
	}
	var content map[string]any
	if err := json.Unmarshal(raw, &content); err != nil {
		return "", err
	}
	delete(content, "review")
	delete(content, "retired") // a withdrawal needs no new approval
	delete(content, "changelog")
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(content); err != nil { // sorts the keys of a map
		return "", err
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(bytes.TrimSuffix(b.Bytes(), []byte("\n")))), nil
}

// Approve writes the review of a finding into its source and returns the content
// hash. Only the review block of the file changes. All findings must be valid.
func Approve(dir, id string, now time.Time) (string, error) {
	if !idPattern.MatchString(id) {
		return "", fmt.Errorf("%q is not a finding ID", id)
	}
	path := filepath.Join(dir, id+".yaml")
	source, err := os.ReadFile(path) //nolint:gosec // G304: the ID is checked, the directory is the caller's
	if err != nil {
		return "", err
	}
	before, err := Parse(source)
	if err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	hash, err := ContentHash(before)
	if err != nil {
		return "", err
	}
	if before.Review.Status == Approved && before.Review.ContentHash == hash {
		return "", fmt.Errorf("%s is already approved and unchanged", id)
	}
	edited, err := replaceReview(source, fmt.Sprintf("review:\n  status: %s\n  reviewedBy: %s\n  reviewedAt: %s\n  contentHash: %s\n",
		Approved, Reviewer, now.Format(time.DateOnly), hash))
	if err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	// The check of the whole directory includes that the hash still matches, so
	// the edit cannot have touched the content.
	findings, err := loadDir(dir, path, edited)
	if err != nil {
		return "", err
	}
	i := slices.IndexFunc(findings, func(f Finding) bool { return f.ID == id })
	if i < 0 || !slices.Equal(findings[i].Changelog, before.Changelog) {
		return "", errors.New("the review block could not be replaced safely; write it as an indented block")
	}
	return hash, os.WriteFile(path, edited, 0o644) //nolint:gosec // G306, G703: a source file
}

// replaceReview replaces the lines of the top-level key "review". The rest of
// the file, with its comments and line breaks, stays as it is.
func replaceReview(source []byte, block string) ([]byte, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(source, &root); err != nil {
		return nil, err
	}
	m := root.Content[0]
	for i := 0; i < len(m.Content); i += 2 {
		if m.Content[i].Value != "review" {
			continue
		}
		lines := strings.SplitAfter(string(source), "\n")
		first, last := m.Content[i].Line, lastLine(m.Content[i+1])
		return []byte(strings.Join(lines[:first-1], "") + block + strings.Join(lines[last:], "")), nil
	}
	return nil, errors.New("no review")
}

func lastLine(n *yaml.Node) int {
	last := n.Line
	for _, c := range n.Content {
		last = max(last, lastLine(c))
	}
	return last
}
