// Copyright 2026 The Goliash Authors
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"testing"
)

func TestEPSS(t *testing.T) {
	forEachDialect(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		if err := s.SetEPSS(ctx, []EPSS{{CVE: "CVE-2021-44228", Score: 0.94, Percentile: 0.999, ScoredOn: "2026-12-02"}}); err != nil {
			t.Fatal(err)
		}
		if err := s.SetEPSS(ctx, []EPSS{{CVE: "CVE-2021-44228", Score: 0.97, Percentile: 1, ScoredOn: "2026-12-03"}, {CVE: "CVE-2024-29041", Score: 0.008, Percentile: 0.57, ScoredOn: "2026-12-03"}}); err != nil {
			t.Fatal(err)
		}
		got, err := s.EPSSScores(ctx)
		if err != nil || len(got) != 2 {
			t.Fatalf("scores %+v %v", got, err)
		}
		if e := got["CVE-2021-44228"]; e.Score != 0.97 || e.Percentile != 1 || e.ScoredOn != "2026-12-03" || e.FetchedAt.IsZero() {
			t.Errorf("log4shell %+v", e)
		}
	})
}
