package finding

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"

	"github.com/synt0x-lab/vulnatrix/schema"
)

type schemas struct{ dataset, finding *jsonschema.Schema }

var compiled = sync.OnceValues(func() (schemas, error) {
	const url = "https://github.com/synt0x-lab/vulnatrix/schema/vulnatrix.schema.json"
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schema.JSON))
	if err != nil {
		return schemas{}, err
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource(url, doc); err != nil {
		return schemas{}, err
	}
	var s schemas
	if s.dataset, err = c.Compile(url); err != nil {
		return schemas{}, err
	}
	s.finding, err = c.Compile(url + "#/$defs/finding")
	return s, err
})

// LoadDir reads and validates every finding of a directory, ordered by ID. The
// error names every problem of every file.
func LoadDir(dir string) ([]Finding, error) { return loadDir(dir, "", nil) }

// loadDir is LoadDir with other content for one of the files.
func loadDir(dir, replaced string, content []byte) ([]Finding, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*"))
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("%s: no findings", dir)
	}
	var findings []Finding
	var errs []error
	for _, path := range paths {
		if !strings.HasSuffix(path, ".yaml") {
			errs = append(errs, fmt.Errorf("%s: not a .yaml file", path))
			continue
		}
		data, err := os.ReadFile(path) //nolint:gosec // G304: the directory is the caller's
		if err != nil {
			return nil, err
		}
		if path == replaced {
			data = content
		}
		f, err := Parse(data)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", path, err))
			continue
		}
		if name := strings.TrimSuffix(filepath.Base(path), ".yaml"); name != f.ID {
			errs = append(errs, fmt.Errorf("%s: the ID is %s, the file must be named after it", path, f.ID))
		}
		findings = append(findings, f)
	}
	// Cross-checks need all files; without them they would report false errors.
	if len(errs) == 0 {
		errs = append(errs, check(findings))
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	sortByID(findings)
	return findings, nil
}

func sortByID(findings []Finding) {
	slices.SortFunc(findings, func(a, b Finding) int { return strings.Compare(a.ID, b.ID) })
}

// Parse reads one YAML source and validates it against the schema.
func Parse(data []byte) (Finding, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var root yaml.Node
	if err := dec.Decode(&root); err != nil {
		return Finding{}, err
	}
	if err := dec.Decode(new(yaml.Node)); err == nil {
		return Finding{}, errors.New("more than one YAML document")
	}
	v, err := toJSON(root.Content[0])
	if err != nil {
		return Finding{}, err
	}
	s, err := compiled()
	if err != nil {
		return Finding{}, err
	}
	if err := s.finding.Validate(v); err != nil {
		return Finding{}, err
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return Finding{}, err
	}
	var f Finding
	return f, json.Unmarshal(raw, &f)
}

// toJSON converts a YAML node to JSON values. Only what JSON can say is
// accepted: no aliases, tags or duplicate keys. An unquoted date stays a string.
func toJSON(n *yaml.Node) (any, error) {
	fail := func(what string) (any, error) { return nil, fmt.Errorf("line %d: %s", n.Line, what) }
	switch n.Kind {
	case yaml.MappingNode:
		m := make(map[string]any, len(n.Content)/2)
		for i := 0; i < len(n.Content); i += 2 {
			key := n.Content[i]
			if key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str" {
				return fail("a key is not a string")
			}
			if _, ok := m[key.Value]; ok {
				return nil, fmt.Errorf("line %d: duplicate key %q", key.Line, key.Value)
			}
			v, err := toJSON(n.Content[i+1])
			if err != nil {
				return nil, err
			}
			m[key.Value] = v
		}
		return m, nil
	case yaml.SequenceNode:
		s := make([]any, 0, len(n.Content))
		for _, c := range n.Content {
			v, err := toJSON(c)
			if err != nil {
				return nil, err
			}
			s = append(s, v)
		}
		return s, nil
	case yaml.ScalarNode:
		switch n.ShortTag() {
		case "!!str", "!!timestamp":
			return n.Value, nil
		case "!!int":
			i, err := strconv.Atoi(n.Value)
			if err != nil {
				return fail(fmt.Sprintf("%q is not a decimal integer", n.Value))
			}
			return json.Number(strconv.Itoa(i)), nil
		case "!!bool":
			return n.Value == "true", nil
		case "!!null":
			return nil, nil
		}
		return fail("unsupported value " + n.ShortTag())
	}
	return fail("aliases are not supported")
}

// Encode writes a dataset as canonical JSON.
func Encode(d Dataset) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(d); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Decode reads canonical JSON and validates it like the sources.
func Decode(data []byte) (Dataset, error) {
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return Dataset{}, err
	}
	s, err := compiled()
	if err != nil {
		return Dataset{}, err
	}
	if err := s.dataset.Validate(v); err != nil {
		return Dataset{}, err
	}
	var d Dataset
	if err := json.Unmarshal(data, &d); err != nil {
		return Dataset{}, err
	}
	return d, check(d.Findings)
}
