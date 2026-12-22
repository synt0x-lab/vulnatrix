package finding

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// CheckPrevious compares the findings with vulnatrix.json of the previous
// release: a published finding may be retired, but not disappear. Only the IDs
// are read, because the older file follows the schema of its own release.
func CheckPrevious(previous []byte, findings []Finding) error {
	var old struct {
		Findings []struct {
			ID string `json:"id"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(previous, &old); err != nil {
		return err
	}
	if len(old.Findings) == 0 {
		return errors.New("the previous dataset has no findings")
	}
	var gone []string
	for _, o := range old.Findings {
		if !idPattern.MatchString(o.ID) {
			return fmt.Errorf("the previous dataset has the invalid ID %q", o.ID)
		}
		if !slices.ContainsFunc(findings, func(f Finding) bool { return f.ID == o.ID }) {
			gone = append(gone, o.ID)
		}
	}
	if len(gone) > 0 {
		return fmt.Errorf("published findings are gone: %s; keep the file and set retired", strings.Join(gone, ", "))
	}
	return nil
}
