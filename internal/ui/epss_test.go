// Copyright 2026 The Goliash Authors
// SPDX-License-Identifier: AGPL-3.0-only

package ui

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/pipozzz/goliash/internal/store"
)

// A vulnerability FIRST predicts likely to be exploited counts as exploitable on Security, comes first, and shows
// its EPSS; one unlikely to be is left out of "Only exploitable".
func TestEPSSOnSecurity(t *testing.T) {
	e := newUIEnv(t)
	ctx := context.Background()
	sc := e.ws.Scope()
	envs, _ := e.st.ListEnvironments(ctx, sc)
	prod := envs[len(envs)-1]
	tg, _ := e.st.CreateTarget(ctx, store.Target{Scope: sc, EnvironmentID: prod.ID, Platform: "kubernetes", Name: "prod-epss"})
	svc, _ := e.st.EnsureService(ctx, sc, "shop-api")
	if err := e.st.ApplySnapshot(ctx, store.SnapshotChanges{Scope: sc, TargetID: tg.ID, SnapshotID: store.NewID(), At: time.Now(), Upsert: []store.Instance{{
		TargetID: tg.ID, EnvironmentID: prod.ID, ServiceID: svc.ID, WorkloadID: "shop", WorkloadKind: "deployment", WorkloadName: "shop-api",
		ContainerName: "app", Image: "ghcr.io/acme/shop-api:2.0.0", Tag: "2.0.0", Digest: "sha256:bb", Running: 1, IsMain: true,
	}}}); err != nil {
		t.Fatal(err)
	}
	likely, unlikely := "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "pkg:npm/express@4.17.1"
	_ = e.st.SetImageSBOM(ctx, sc, store.ImageSBOM{Repo: "ghcr.io/acme/shop-api", Digest: "sha256:bb", Purls: []string{likely, unlikely}, Source: "sbom"})
	_ = e.st.SetPackageVulns(ctx, map[string][]string{likely: {"GHSA-likely"}, unlikely: {"GHSA-unlikely"}})
	_ = e.st.SetVuln(ctx, store.Vuln{ID: "GHSA-likely", Aliases: []string{"CVE-2026-1111"}, Severity: "MODERATE", Fixes: map[string][]string{}})
	_ = e.st.SetVuln(ctx, store.Vuln{ID: "GHSA-unlikely", Aliases: []string{"CVE-2026-2222"}, Severity: "CRITICAL", Fixes: map[string][]string{}})
	if err := e.st.SetEPSS(ctx, []store.EPSS{
		{CVE: "CVE-2026-1111", Score: 0.94, Percentile: 0.999, ScoredOn: "2026-12-02"},
		{CVE: "CVE-2026-2222", Score: 0.003, Percentile: 0.2, ScoredOn: "2026-12-02"},
	}); err != nil {
		t.Fatal(err)
	}
	viewer := e.as(store.RoleViewer)
	_, page := get(t, viewer, e.srv.URL+"/security", nil)
	if !strings.Contains(page, "Exploitable") || !strings.Contains(page, "0 exploited in the wild, 1 likely soon") || !strings.Contains(page, "1 vulnerability is likely to be exploited") {
		t.Error("Security does not count the likely exploited vulnerability")
	}
	_, page = get(t, viewer, e.srv.URL+"/security/vulns", nil)
	if i, j := strings.Index(page, "CVE-2026-1111"), strings.Index(page, "CVE-2026-2222"); i < 0 || j < 0 || i > j {
		t.Error("the likely exploited moderate one does not come before the unlikely critical one")
	}
	if !strings.Contains(page, ">EPSS 94%<") || strings.Contains(page, ">EPSS 0%<") {
		t.Error("the EPSS badge is missing, or shown for a score under 1%")
	}
	if _, page = get(t, viewer, e.srv.URL+"/security/vulns?exploitable=1", nil); !strings.Contains(page, "CVE-2026-1111") || strings.Contains(page, "CVE-2026-2222") {
		t.Error("Only exploitable does not keep only the likely one")
	}
	if _, body := get(t, viewer, e.srv.URL+"/security/vulns.csv", nil); !strings.Contains(body, ",epss\n") || !strings.Contains(body, ",0.9400\n") {
		t.Errorf("csv has no EPSS: %.300s", body)
	}
}

func TestLikelyMoreAndEPSSText(t *testing.T) {
	it := UpdateItem{Service: "redis cache", Likely: []string{"CVE-1", "CVE-2", "CVE-3", "CVE-4"}}
	if likelyMoreHref(it) != "/security/vulns?exploitable=1&q=redis+cache" || likelyMoreTitle(it) != "Also likely to be exploited: CVE-3, CVE-4" {
		t.Errorf("%q / %q", likelyMoreHref(it), likelyMoreTitle(it))
	}
	for score, want := range map[float64]string{0.9998: "EPSS 99%", 1: "EPSS 100%", 0.1: "EPSS 10%", 0.012: "EPSS 1%", 0.004: ""} {
		if got := epssText(&store.EPSS{Score: score}); got != want {
			t.Errorf("epssText(%v) = %q, want %q", score, got, want)
		}
	}
}
