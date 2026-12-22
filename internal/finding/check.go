package finding

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/synt0x-lab/vulnatrix/internal/catalog"
	"github.com/synt0x-lab/vulnatrix/internal/markdown"
)

// check applies the rules that a JSON Schema cannot express.
func check(findings []Finding) error {
	var errs []error
	byID := make(map[string]Finding, len(findings))
	titles := make(map[string]string, len(findings))
	for _, f := range findings {
		if _, ok := byID[f.ID]; ok {
			errs = append(errs, fmt.Errorf("%s: the ID is used twice", f.ID))
		}
		byID[f.ID] = f
		// Targets identify a finding by its title.
		title := strings.ToLower(f.Title)
		if other, ok := titles[title]; ok {
			errs = append(errs, fmt.Errorf("%s: same title as %s", f.ID, other))
		}
		titles[title] = f.ID
	}
	for _, f := range findings {
		report := func(format string, args ...any) {
			errs = append(errs, fmt.Errorf(f.ID+": "+format, args...))
		}
		if m := idPattern.FindStringSubmatch(f.ID); m == nil || classes[m[1]] == "" {
			report("unknown class, known are %v", Classes())
		}
		for _, c := range f.CWE.All() {
			if err := catalog.Mappable(c); err != nil {
				report("%w", err)
			}
		}
		if slices.Contains(f.CWE.Related, f.CWE.Primary) {
			report("CWE-%d is both primary and related", f.CWE.Primary)
		}
		if usage, needed := catalog.NeedsRationale(f.CWE.Primary); needed && f.CWE.Rationale == "" {
			report("cwe.rationale is required, MITRE's mapping usage of CWE-%d is %q", f.CWE.Primary, usage)
		}
		if url := catalog.CWEURL(f.CWE.Primary); !slices.ContainsFunc(f.References, func(r Reference) bool { return r.URL == url }) {
			report("references do not contain %s", url)
		}
		for _, id := range f.OWASP {
			if !catalog.KnownOWASP(id) {
				report("%s is not in the OWASP Top 10:2025", id)
			}
		}
		for _, id := range f.ASVS {
			if !catalog.KnownASVS(id) {
				report("%s is not in ASVS 5.0.0", id)
			}
		}
		for field, text := range map[string]string{"description": f.Description, "impact": f.Impact, "remediation": f.Remediation} {
			if err := markdown.Check(text); err != nil {
				report("%s contains %w", field, err)
			}
		}
		if f.VariantOf != "" {
			switch general, ok := byID[f.VariantOf]; {
			case !ok:
				report("variantOf %s does not exist", f.VariantOf)
			case general.Retired != nil:
				report("variantOf %s is retired", f.VariantOf)
			case inCycle(f, byID):
				report("variantOf %s leads back to the finding", f.VariantOf)
			}
		}
		if f.Retired != nil && f.Retired.ReplacedBy != "" {
			if by, ok := byID[f.Retired.ReplacedBy]; !ok || by.ID == f.ID || by.Retired != nil {
				report("retired.replacedBy %s is not another finding that is in use", f.Retired.ReplacedBy)
			}
		}
		if f.Review.Status == Approved {
			hash, err := ContentHash(f)
			if err != nil {
				report("%w", err)
			} else if hash != f.Review.ContentHash {
				report("the content changed after its approval (review.contentHash); set the status to draft or approve it again")
			}
		}
	}
	return errors.Join(errs...)
}

// inCycle reports whether following variantOf from f comes back to f.
func inCycle(f Finding, byID map[string]Finding) bool {
	seen := map[string]bool{}
	for next := f.VariantOf; next != "" && !seen[next]; next = byID[next].VariantOf {
		if next == f.ID {
			return true
		}
		seen[next] = true
	}
	return false
}

const longTitle = 100

// Warnings names what is allowed but should be looked at.
func Warnings(findings []Finding) []string {
	var w []string
	for _, f := range findings {
		if n := utf8.RuneCountInString(f.Title); n > longTitle {
			w = append(w, fmt.Sprintf("%s: the title has %d characters, more than %d", f.ID, n, longTitle))
		}
	}
	return w
}
