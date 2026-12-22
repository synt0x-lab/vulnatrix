package finding

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
)

// The empty fields fail the validation until they are written.
const stub = `id: %s
title: ""
summary: ""
description: |
impact: |
remediation: |
references:
  - title: ""
    url: ""
cwe:
  primary: 0
review:
  status: draft
`

// New creates a stub with the next free ID of the class and returns its path.
// The next ID follows the highest one, so a gap is not filled.
func New(dir, class string) (string, error) {
	if classes[class] == "" {
		return "", fmt.Errorf("unknown class %q, known are %v; a new one is added in internal/finding/classes.go", class, Classes())
	}
	paths, err := filepath.Glob(filepath.Join(dir, "VX-"+class+"-[0-9][0-9].yaml"))
	if err != nil {
		return "", err
	}
	next := 1
	if len(paths) > 0 {
		m := idPattern.FindStringSubmatch(filepath.Base(slices.Max(paths))[:len("VX--00")+len(class)])
		if m == nil {
			return "", errors.New("unexpected file name")
		}
		last, err := strconv.Atoi(m[2])
		if err != nil {
			return "", err
		}
		next = last + 1
	}
	if next > 99 {
		return "", fmt.Errorf("class %s has no free ID", class)
	}
	id := fmt.Sprintf("VX-%s-%02d", class, next)
	path := filepath.Join(dir, id+".yaml")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) //nolint:gosec // G302, G304: a source file
	if err != nil {
		return "", err
	}
	_, err = fmt.Fprintf(f, stub, id)
	return path, errors.Join(err, f.Close())
}
