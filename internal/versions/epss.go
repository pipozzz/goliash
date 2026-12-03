// Copyright 2026 The Goliash Authors
// SPDX-License-Identifier: AGPL-3.0-only

package versions

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pipozzz/goliash/internal/store"
)

// EPSS reads FIRST's Exploit Prediction Scoring System: per CVE, the probability it is exploited in the next 30
// days. Only CVE IDs are sent, a hundred at a time.
type EPSS struct {
	HTTP *http.Client
	URL  string
}

// DefaultEPSSURL is FIRST's API.
const DefaultEPSSURL = "https://api.first.org/data/v1/epss"

const (
	epssRefresh = 24 * time.Hour // FIRST scores every CVE again once a day
	epssBatch   = 100            // CVEs per request
	epssPerRun  = 3000           // CVEs read per run, so a first run on a big database does not ask for hours
	// LikelyEPSS is the probability from which a CVE counts as likely to be exploited: about one in ten CVEs
	// scored this high is exploited within a month, against well under one in a hundred overall.
	LikelyEPSS = 0.1
)

// NewEPSS returns a reader for url; empty means FIRST's.
func NewEPSS(url string) *EPSS {
	if url == "" {
		url = DefaultEPSSURL
	}
	return &EPSS{HTTP: &http.Client{Timeout: 30 * time.Second}, URL: url}
}

// SetEPSS gives the checker FIRST's exploit prediction scores; nil turns them off.
func (c *Checker) SetEPSS(e *EPSS) { c.epss = e }

// Fetch reads the scores of the CVEs, at most a hundred.
func (e *EPSS) Fetch(ctx context.Context, cves []string) ([]store.EPSS, error) {
	q := url.Values{"cve": {strings.Join(cves, ",")}, "limit": {strconv.Itoa(len(cves))}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, e.URL+"?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := e.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("epss answered %d", resp.StatusCode)
	}
	var doc struct {
		Data []struct {
			CVE        string `json:"cve"`
			EPSS       string `json:"epss"`
			Percentile string `json:"percentile"`
			Date       string `json:"date"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("epss: %w", err)
	}
	out := make([]store.EPSS, 0, len(doc.Data))
	for _, d := range doc.Data {
		score, err1 := strconv.ParseFloat(d.EPSS, 64)
		pct, err2 := strconv.ParseFloat(d.Percentile, 64)
		if err1 != nil || err2 != nil || CVEOf(d.CVE) == "" {
			continue
		}
		out = append(out, store.EPSS{CVE: d.CVE, Score: score, Percentile: pct, ScoredOn: d.Date})
	}
	return out, nil
}

// refreshEPSS reads the scores of the CVEs Goliash knows of (in the advisories read and the products' CVEs) that
// have none, or one a day old. A CVE FIRST has not scored yet is asked again the next day.
func (c *Checker) refreshEPSS(ctx context.Context) error {
	if c.epss == nil || !c.epssMu.TryLock() { // another check is reading them
		return nil
	}
	defer c.epssMu.Unlock()
	known, err := c.store.EPSSScores(ctx)
	if err != nil {
		return err
	}
	cves := map[string]bool{}
	vulns, err := c.store.ListVulns(ctx)
	if err != nil {
		return err
	}
	for _, v := range vulns {
		for _, id := range append([]string{v.ID}, v.Aliases...) {
			if cve := CVEOf(id); cve != "" {
				cves[cve] = true
			}
		}
	}
	products, err := c.store.ListProductVulns(ctx)
	if err != nil {
		return err
	}
	for _, p := range products {
		for _, v := range p.Vulns {
			if cve := CVEOf(v.CVE); cve != "" {
				cves[cve] = true
			}
		}
	}
	now := c.now()
	var due []string
	for cve := range cves {
		if e, ok := known[cve]; !ok || now.Sub(e.FetchedAt) >= epssRefresh {
			due = append(due, cve)
		}
	}
	if c.epssAsked == nil {
		c.epssAsked = map[string]time.Time{}
	}
	sort.Strings(due)
	var ask []string
	for _, cve := range due {
		if at, ok := c.epssAsked[cve]; ok && now.Sub(at) < epssRefresh { // asked, not scored: FIRST has none yet
			continue
		}
		if ask = append(ask, cve); len(ask) == epssPerRun {
			break
		}
	}
	for start := 0; start < len(ask); start += epssBatch {
		batch := ask[start:min(start+epssBatch, len(ask))]
		scores, err := c.epss.Fetch(ctx, batch)
		if err != nil {
			return err
		}
		for _, cve := range batch {
			c.epssAsked[cve] = now
		}
		if err := c.store.SetEPSS(ctx, scores); err != nil {
			return err
		}
	}
	return nil
}
