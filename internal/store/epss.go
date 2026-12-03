// Copyright 2026 The Goliash Authors
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"time"
)

// EPSS is FIRST's Exploit Prediction Scoring System score of a CVE: the probability it is exploited in the next 30
// days (0–1), and the share of scored CVEs below it.
type EPSS struct {
	CVE               string
	Score, Percentile float64
	ScoredOn          string    // YYYY-MM-DD, the day FIRST scored it
	FetchedAt         time.Time // when Goliash read it
}

// SetEPSS keeps the scores read, replacing older ones for the same CVEs.
func (s *Store) SetEPSS(ctx context.Context, scores []EPSS) error {
	now := s.now()
	return s.inTx(ctx, func(tx *sql.Tx) error {
		for _, e := range scores {
			if _, err := s.exec(ctx, tx, `INSERT INTO epss (cve, score, percentile, scored_on, fetched_at) VALUES (?, ?, ?, ?, ?)
				ON CONFLICT (cve) DO UPDATE SET score = excluded.score, percentile = excluded.percentile,
				scored_on = excluded.scored_on, fetched_at = excluded.fetched_at`,
				e.CVE, e.Score, e.Percentile, e.ScoredOn, now); err != nil {
				return err
			}
		}
		return nil
	})
}

// EPSSScores returns every score kept, by CVE.
func (s *Store) EPSSScores(ctx context.Context) (map[string]EPSS, error) {
	v, err := keep(s, "epss", []string{"epss"}, func() (map[string]EPSS, error) { return s.epssScores(ctx) })
	return copyMap(v), err
}

func (s *Store) epssScores(ctx context.Context) (map[string]EPSS, error) {
	rows, err := s.query(ctx, s.db, `SELECT cve, score, percentile, scored_on, fetched_at FROM epss`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]EPSS{}
	for rows.Next() {
		var e EPSS
		if err := rows.Scan(&e.CVE, &e.Score, &e.Percentile, &e.ScoredOn, &e.FetchedAt); err != nil {
			return nil, err
		}
		e.FetchedAt = e.FetchedAt.UTC()
		out[e.CVE] = e
	}
	return out, rows.Err()
}
