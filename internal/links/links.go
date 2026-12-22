// Package links asks whether the references of the findings still answer. It is
// the only package that uses the network; nothing but its command calls it.
package links

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/synt0x-lab/vulnatrix/internal/finding"
)

// State is what an answer says about a URL.
type State string

// States of a URL.
const (
	OK      State = "ok"
	Moved   State = "moved"   // answers under another address
	Unclear State = "unclear" // the site refuses automated requests
	Failed  State = "failed"
)

// Result is the answer for one URL.
type Result struct {
	URL    string
	Used   []string // IDs of the findings that refer to it
	State  State
	Detail string
}

const (
	workers = 8
	tries   = 2
	// A few sites refuse the default name of the Go client.
	userAgent = "Mozilla/5.0 (compatible; link-checker)"
)

// Checker asks for URLs.
type Checker struct {
	Client *http.Client
	Pause  time.Duration // before the second try
}

// New returns a Checker for the internet.
func New() Checker {
	return Checker{Client: &http.Client{Timeout: 20 * time.Second}, Pause: 2 * time.Second}
}

// Check asks for the references of all findings that are not retired, each URL
// once. The results are in the order of the URLs.
func (c Checker) Check(ctx context.Context, findings []finding.Finding) []Result {
	used := map[string][]string{}
	for _, f := range (finding.Dataset{Findings: findings}).Active() {
		for _, r := range f.References {
			if !slices.Contains(used[r.URL], f.ID) {
				used[r.URL] = append(used[r.URL], f.ID)
			}
		}
	}
	results := make([]Result, 0, len(used))
	for u, ids := range used {
		results = append(results, Result{URL: u, Used: ids})
	}
	slices.SortFunc(results, func(a, b Result) int { return strings.Compare(a.URL, b.URL) })

	var wg sync.WaitGroup
	slots := make(chan struct{}, workers)
	for i := range results {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			results[i].State, results[i].Detail = c.ask(ctx, results[i].URL)
		})
	}
	wg.Wait()
	return results
}

// ask tries again after an error that may pass.
func (c Checker) ask(ctx context.Context, address string) (State, string) {
	var state State
	var detail string
	for try := range tries {
		if try > 0 {
			select {
			case <-ctx.Done():
				return Failed, ctx.Err().Error()
			case <-time.After(c.Pause):
			}
		}
		var again bool
		if state, detail, again = c.get(ctx, address); !again {
			break
		}
	}
	return state, detail
}

func (c Checker) get(ctx context.Context, address string) (state State, detail string, again bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return Failed, err.Error(), false
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.Client.Do(req)
	if err != nil {
		var u *url.Error
		if errors.As(err, &u) {
			err = u.Err // the URL is shown anyway
		}
		return Failed, err.Error(), true
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.CopyN(io.Discard, resp.Body, 1<<16)
	switch code := resp.StatusCode; {
	case code == http.StatusUnauthorized || code == http.StatusForbidden || code == http.StatusTooManyRequests:
		return Unclear, resp.Status, false
	case code != http.StatusOK:
		return Failed, resp.Status, code >= http.StatusInternalServerError
	}
	from := *req.URL
	from.Fragment, from.RawFragment = "", ""
	to := *resp.Request.URL
	to.Fragment, to.RawFragment = "", ""
	if to.String() != from.String() {
		return Moved, fmt.Sprintf("now %s", &to), false
	}
	return OK, "", false
}
