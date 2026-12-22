// Package markdown checks the Markdown of findings and renders it as HTML for
// the targets that store HTML.
package markdown

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/text"
)

// Check refuses what a report template cannot take over safely: raw HTML,
// headings (the report owns its outline), images, and links other than https.
func Check(source string) error {
	src := []byte(source)
	var errs []error
	err := ast.Walk(goldmark.DefaultParser().Parse(text.NewReader(src)), func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch n := n.(type) {
		case *ast.RawHTML, *ast.HTMLBlock:
			errs = append(errs, errors.New("raw HTML (put markup in a code span)"))
		case *ast.Heading:
			errs = append(errs, errors.New("a heading"))
		case *ast.Image:
			errs = append(errs, errors.New("an image"))
		case *ast.Link:
			if !strings.HasPrefix(string(n.Destination), "https://") {
				errs = append(errs, fmt.Errorf("a link to %q, only https is allowed", n.Destination))
			}
		case *ast.AutoLink:
			if u := string(n.URL(src)); !strings.HasPrefix(u, "https://") {
				errs = append(errs, fmt.Errorf("a link to %q, only https is allowed", u))
			}
		}
		return ast.WalkContinue, nil
	})
	return errors.Join(append(errs, err)...)
}

// HTML renders checked Markdown. Raw HTML would be left out, not passed through.
func HTML(source string) (string, error) {
	var b bytes.Buffer
	if err := goldmark.Convert([]byte(source), &b); err != nil {
		return "", err
	}
	return strings.TrimSpace(b.String()), nil
}
