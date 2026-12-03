// Copyright 2026 The Goliash Authors
// SPDX-License-Identifier: AGPL-3.0-only

package versions

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pipozzz/goliash/internal/store"
)

// The CVEs Goliash knows of are scored once a day, a hundred per request; one FIRST has no score for is not asked
// again the same day.
func TestRefreshEPSS(t *testing.T) {
	var asked atomic.Int32
	var lastQuery atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		lastQuery.Store(r.URL.Query().Get("cve"))
		_, _ = w.Write([]byte(`{"status":"OK","data":[
			{"cve":"CVE-2021-44228","epss":"0.944310000","percentile":"0.999950000","date":"2026-12-02"},
			{"cve":"CVE-2024-29041","epss":"0.007860000","percentile":"0.570580000","date":"2026-12-02"}]}`))
	}))
	defer srv.Close()
	l := newLab(t)
	ctx := context.Background()
	for _, v := range []store.Vuln{
		{ID: "GHSA-jfh8-c2jp-5v3q", Aliases: []string{"CVE-2021-44228"}},
		{ID: "GHSA-rv95-896h-c2vc", Aliases: []string{"CVE-2024-29041"}},
		{ID: "GHSA-new0-0000-0000", Aliases: []string{"CVE-2026-99999"}}, // not scored yet
	} {
		if err := l.st.SetVuln(ctx, v); err != nil {
			t.Fatal(err)
		}
	}
	l.checker.SetEPSS(NewEPSS(srv.URL))
	if err := l.checker.refreshEPSS(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := l.st.EPSSScores(ctx)
	if err != nil || len(got) != 2 || got["CVE-2021-44228"].Score != 0.94431 || got["CVE-2024-29041"].Percentile != 0.57058 {
		t.Fatalf("scores %+v %v", got, err)
	}
	if q, _ := lastQuery.Load().(string); !strings.Contains(q, "CVE-2026-99999") || asked.Load() != 1 {
		t.Fatalf("asked %d times for %q", asked.Load(), q)
	}
	if err := l.checker.refreshEPSS(ctx); err != nil || asked.Load() != 1 {
		t.Errorf("asked again the same day (%d times)", asked.Load())
	}
	l.checker.now = func() time.Time { return time.Now().UTC().Add(25 * time.Hour) }
	if err := l.checker.refreshEPSS(ctx); err != nil || asked.Load() != 2 {
		t.Errorf("not asked again a day later (%d times)", asked.Load())
	}
}

func TestLikely(t *testing.T) {
	if (VulnFinding{}).Likely() || (VulnFinding{EPSS: &store.EPSS{Score: 0.05}}).Likely() || !(VulnFinding{EPSS: &store.EPSS{Score: 0.1}}).Likely() {
		t.Error("likely is an EPSS of 10% or more")
	}
}

// An upgrade whose running image has a vulnerability likely to be exploited counts as a security fix, not as the
// minor it is; one exploited in the wild stays first.
func TestWithVulnerabilitiesLikely(t *testing.T) {
	svc := store.Service{ID: "svc", Name: "shop"}
	env := store.Environment{ID: "prod", Name: "prod"}
	us := []Update{{Service: svc, Environment: env, Jump: JumpMinor, Running: "1.0.0", Target: "1.1.0"}}
	r := VulnReport{Findings: []VulnFinding{
		{Key: "CVE-2026-1111", EPSS: &store.EPSS{Score: 0.4}, Affected: []Affected{{ServiceID: "svc", EnvironmentID: "prod"}}},
		{Key: "CVE-2026-2222", EPSS: &store.EPSS{Score: 0.01}, Affected: []Affected{{ServiceID: "svc", EnvironmentID: "prod"}}},
	}}
	got := WithVulnerabilities(us, r)
	if len(got[0].Likely) != 1 || got[0].Likely[0] != "CVE-2026-1111" || got[0].Urgency != UrgencySecurity {
		t.Fatalf("update %+v", got[0])
	}
	r.Findings[0].Exploited = &store.Exploited{CVE: "CVE-2026-1111"}
	got = WithVulnerabilities([]Update{{Service: svc, Environment: env, Jump: JumpMinor}}, r)
	if got[0].Urgency != UrgencyExploited || len(got[0].Likely) != 0 {
		t.Errorf("an exploited one is not first: %+v", got[0])
	}
}
