package links

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/synt0x-lab/vulnatrix/internal/finding"
)

// The server is on the loopback interface: the test needs no network.
func TestCheck(t *testing.T) {
	var busy, asked atomic.Int32
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(http.ResponseWriter, *http.Request) { asked.Add(1) })
	mux.HandleFunc("/gone", status(http.StatusNotFound))
	mux.HandleFunc("/refused", status(http.StatusForbidden))
	mux.HandleFunc("/down", status(http.StatusBadGateway))
	mux.HandleFunc("/old", http.RedirectHandler("/ok2", http.StatusMovedPermanently).ServeHTTP)
	mux.HandleFunc("/ok2", status(http.StatusOK))
	mux.HandleFunc("/old-gone", http.RedirectHandler("/gone", http.StatusFound).ServeHTTP)
	mux.HandleFunc("/busy", func(w http.ResponseWriter, _ *http.Request) {
		if busy.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	s := httptest.NewServer(mux)
	defer s.Close()
	closed := httptest.NewServer(mux)
	closed.Close()

	want := map[string]State{
		s.URL + "/ok": OK, s.URL + "/ok2#part": OK, s.URL + "/busy": OK, s.URL + "/old": Moved,
		s.URL + "/refused": Unclear, s.URL + "/gone": Failed, s.URL + "/old-gone": Failed,
		s.URL + "/down": Failed, closed.URL + "/ok": Failed,
	}
	a, b := finding.Finding{ID: "VX-A-01"}, finding.Finding{ID: "VX-B-01"}
	for u := range want {
		a.References = append(a.References, finding.Reference{URL: u})
	}
	b.References = []finding.Reference{{URL: s.URL + "/ok"}}
	retired := finding.Finding{ID: "VX-C-01", Retired: &finding.Retired{}, References: []finding.Reference{{URL: s.URL + "/unknown"}}}

	results := Checker{Client: s.Client()}.Check(t.Context(), []finding.Finding{a, b, retired})
	if len(results) != len(want) {
		t.Errorf("%d results, want %d", len(results), len(want))
	}
	for _, r := range results {
		if r.State != want[r.URL] {
			t.Errorf("%s is %s (%s), want %s", r.URL, r.State, r.Detail, want[r.URL])
		}
		if r.URL == s.URL+"/ok" && strings.Join(r.Used, " ") != "VX-A-01 VX-B-01" {
			t.Errorf("used by %v", r.Used)
		}
	}
	if asked.Load() != 1 {
		t.Errorf("a URL used twice was asked for %d times", asked.Load())
	}
}
