// Package severity collects the severities that some targets require. Vulnatrix
// does not rate findings: every value comes from the user, and a finding without
// one is an error, never a silent default.
package severity

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	gocvss40 "github.com/pandatix/go-cvss/40"
	"go.yaml.in/yaml/v3"

	"github.com/synt0x-lab/vulnatrix/internal/finding"
)

// Levels are the accepted severities, from lowest to highest.
var Levels = []string{"info", "low", "medium", "high", "critical"}

// Parse accepts a level in any case.
func Parse(s string) (string, error) {
	level := strings.ToLower(strings.TrimSpace(s))
	if !slices.Contains(Levels, level) {
		return "", fmt.Errorf("severity %q is not one of %s", s, strings.Join(Levels, ", "))
	}
	return level, nil
}

const defaultKey = "default"

// File is a severity file: finding ID to severity, and optionally "default".
type File struct {
	path   string
	doc    yaml.Node // keeps the user's comments and order
	levels map[string]string
}

// Open reads a severity file. With create, a missing file is an empty one.
func Open(path string, create bool) (*File, error) {
	f := &File{path: path, levels: map[string]string{}}
	data, err := os.ReadFile(path) //nolint:gosec // G304: the user names the file
	if create && errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if err != nil {
		return nil, err
	}
	raw := map[string]string{}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := yaml.Unmarshal(data, &f.doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for id, s := range raw {
		level, err := Parse(s)
		if err != nil {
			return nil, fmt.Errorf("%s: %s: %w", path, id, err)
		}
		f.levels[id] = level
	}
	if len(f.doc.Content) == 0 {
		f.doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode}}}
	}
	return f, nil
}

// set adds an answer and saves the file at once, so that an aborted session
// keeps the answers given so far.
func (f *File) set(id, level string) error {
	f.levels[id] = level
	m := f.doc.Content[0]
	m.Style = 0 // block style, also after an empty "{}"
	m.Content = append(m.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Value: id}, &yaml.Node{Kind: yaml.ScalarNode, Value: level})
	var b bytes.Buffer
	if err := yaml.NewEncoder(&b).Encode(&f.doc); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(f.path), ".severity-*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(b.Bytes())
	if err = errors.Join(err, tmp.Close()); err == nil {
		err = os.Rename(tmp.Name(), f.path)
	}
	if err != nil {
		return errors.Join(err, os.Remove(tmp.Name()))
	}
	return nil
}

// Unknown returns the IDs of the file that are not among the findings.
func (f *File) Unknown(findings []finding.Finding) []string {
	var ids []string
	for id := range f.levels {
		if id != defaultKey && !slices.ContainsFunc(findings, func(x finding.Finding) bool { return x.ID == id }) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

// MissingError lists the findings without a severity.
type MissingError struct{ IDs []string }

func (e *MissingError) Error() string {
	return fmt.Sprintf("no severity for %s; there is no silent default: "+
		"use --severity-file, --severity-default, or run it in a terminal without them to be asked",
		strings.Join(e.IDs, ", "))
}

// Resolve returns the severity of every finding from the file (which may be nil)
// and the explicit default (which may be empty).
func Resolve(findings []finding.Finding, f *File, def string) (map[string]string, error) {
	if f != nil && f.levels[defaultKey] != "" {
		if def != "" {
			return nil, fmt.Errorf("both %s and --severity-default give a default", f.path)
		}
		def = f.levels[defaultKey]
	}
	levels := make(map[string]string, len(findings))
	var missing []string
	for _, x := range findings {
		level := def
		if f != nil && f.levels[x.ID] != "" {
			level = f.levels[x.ID]
		}
		if level == "" {
			missing = append(missing, x.ID)
			continue
		}
		levels[x.ID] = level
	}
	if len(missing) > 0 {
		return nil, &MissingError{IDs: missing}
	}
	return levels, nil
}

// Ask asks for the severity of every finding the file does not cover and saves
// each answer. A typical CVSS vector is offered, and taken only if confirmed.
func Ask(findings []finding.Finding, f *File, in io.Reader, out io.Writer) error {
	if f.levels[defaultKey] != "" {
		return nil
	}
	input := bufio.NewScanner(in)
	for _, x := range findings {
		if f.levels[x.ID] != "" {
			continue
		}
		offer := ""
		p := &printer{w: out}
		p.f("\n%s  %s (%s)\n", x.ID, x.Title, finding.Label(x.CWE.Primary))
		if c := x.TypicalCVSS; c != nil {
			var err error
			if offer, err = Rating(c.Vector); err != nil {
				return err
			}
			p.f("  typical case: %s, %s\n  %s\n", offer, c.Vector, c.Rationale)
		}
		for f.levels[x.ID] == "" {
			p.f("  severity (%s)", strings.Join(Levels, "/"))
			if offer != "" {
				p.f(", or y for %s", offer)
			}
			p.f(": ")
			if p.err != nil {
				return p.err
			}
			if !input.Scan() {
				return errors.Join(errors.New("input ended before every severity was answered"), input.Err())
			}
			answer := strings.TrimSpace(input.Text())
			if offer != "" && strings.EqualFold(answer, "y") {
				answer = offer
			}
			level, err := Parse(answer)
			if err != nil {
				p.f("  %v\n", err)
				continue
			}
			if err := f.set(x.ID, level); err != nil {
				return err
			}
		}
	}
	return nil
}

type printer struct {
	w   io.Writer
	err error
}

func (p *printer) f(format string, args ...any) {
	if p.err == nil {
		_, p.err = fmt.Fprintf(p.w, format, args...)
	}
}

// Rating is the qualitative rating of a CVSS 4.0 vector. The score is not
// shown: at exact ties go-cvss can differ by 0.1 from the FIRST calculator.
func Rating(vector string) (string, error) {
	c, err := gocvss40.ParseVector(vector)
	if err != nil {
		return "", err
	}
	r, err := gocvss40.Rating(c.Score())
	if err != nil {
		return "", err
	}
	if r == "NONE" {
		return "info", nil
	}
	return strings.ToLower(r), nil
}
