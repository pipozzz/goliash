// Copyright 2026 The Goliash Authors
// SPDX-License-Identifier: AGPL-3.0-only

package ui

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pipozzz/goliash/internal/auth"
	"github.com/pipozzz/goliash/internal/store"
	"github.com/pipozzz/goliash/internal/versions"
)

// WatchView is a security watch on the Security page: what it looks for, why, until when, and what it covers.
type WatchView struct {
	ID, Term, Note, Until, By string
	Matches                   []versions.WatchMatch
}

// watchViews lists the workspace's active security watches with the services each covers.
func (s *Server) watchViews(ctx context.Context, sc store.Scope) ([]WatchView, error) {
	now := time.Now()
	ws, err := s.store.ListWatches(ctx, sc, now)
	if err != nil || len(ws) == 0 {
		return nil, err
	}
	o, err := versions.LoadOverview(ctx, s.store, sc)
	if err != nil {
		return nil, err
	}
	terms := make([]string, len(ws))
	for i, w := range ws {
		terms[i] = w.Term
	}
	matches, err := versions.WatchMatches(ctx, s.store, sc, o, terms)
	if err != nil {
		return nil, err
	}
	out := make([]WatchView, 0, len(ws))
	for _, w := range ws {
		v := WatchView{ID: w.ID, Term: w.Term, Note: w.Note, By: w.CreatedBy, Matches: matches[w.Term]}
		if !w.Until.IsZero() {
			v.Until = w.Until.Format("2 Jan 2006")
		}
		out = append(out, v)
	}
	return out, nil
}

// addWatch starts a security watch: "php", why, and for how many days (0: until removed).
func (s *Server) addWatch(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	const page = "/security#watches"
	term := strings.TrimSpace(r.FormValue("term"))
	if term == "" || len(term) > 100 {
		return back(w, r, page, "error", "Name what to watch: a product, image or package, like php or openssl.")
	}
	note := strings.TrimSpace(r.FormValue("note"))
	if len(note) > 200 {
		note = note[:200]
	}
	watch := store.SecurityWatch{Scope: p.Scope, Term: term, Note: note, CreatedBy: p.User.Email}
	switch days := r.FormValue("days"); days {
	case "", "0":
	case "7", "14", "30", "90":
		n := map[string]int{"7": 7, "14": 14, "30": 30, "90": 90}[days]
		watch.Until = time.Now().Add(time.Duration(n) * 24 * time.Hour)
	default:
		return back(w, r, page, "error", "Pick how long to watch.")
	}
	if _, err := s.store.AddWatch(r.Context(), watch); err != nil {
		return err
	}
	s.audit(r.Context(), p, "workspace.watch", "term", term, "note", note)
	return back(w, r, page, "notice", "Watching “"+term+"”: a new release of what it covers is announced at once.")
}

// deleteWatch ends a security watch.
func (s *Server) deleteWatch(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	if err := s.store.DeleteWatch(r.Context(), p.Scope, r.PathValue("id")); err != nil {
		return err
	}
	s.audit(r.Context(), p, "workspace.unwatch", "id", r.PathValue("id"))
	return back(w, r, "/security#watches", "notice", "Watch removed.")
}

// deadlineDays are the remediation deadlines an admin may pick, in days; 0 sets none.
var deadlineDays = []int{0, 3, 7, 14, 30, 60, 90, 180, 365}

// minAgeDays are the minimum release ages an admin may pick, in days; 0 proposes releases at once.
var minAgeDays = []int{0, 1, 3, 7, 14, 30}

// setDeadlines sets the workspace's remediation deadlines.
func (s *Server) setDeadlines(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	const page = "/security#deadlines"
	days := func(name string) (int, bool) {
		n, err := strconv.Atoi(r.FormValue(name))
		return n, err == nil && slices.Contains(deadlineDays, n)
	}
	exploited, ok1 := days("exploited")
	security, ok2 := days("security")
	eol, ok3 := days("eol")
	// The jumps came later: a form without them keeps none.
	optional := func(name string) (int, bool) {
		if r.FormValue(name) == "" {
			return 0, true
		}
		return days(name)
	}
	patch, ok4 := optional("patch")
	minor, ok5 := optional("minor")
	major, ok6 := optional("major")
	minAge, err := strconv.Atoi(r.FormValue("min_age"))
	if r.FormValue("min_age") == "" {
		minAge, err = 0, nil
	}
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || err != nil || !slices.Contains(minAgeDays, minAge) {
		return back(w, r, page, "error", "Pick the days from the lists.")
	}
	rem := store.Remediation{
		Exploited: exploited, Security: security, EOL: eol, Patch: patch, Minor: minor, Major: major,
		MinAge: minAge, Approval: r.FormValue("approval") == "on", ExposedStricter: r.FormValue("exposed_stricter") == "on",
	}
	// The other levels: an empty choice takes a normal service's days.
	tierDays := func(name string) (*int, bool) {
		v := r.FormValue(name)
		if v == "" {
			return nil, true
		}
		n, ok := days(name)
		return &n, ok
	}
	for _, level := range store.Criticalities {
		if level == store.CriticalityNormal {
			continue
		}
		var t store.TierDays
		var oks [6]bool
		t.Exploited, oks[0] = tierDays(level + "_exploited")
		t.Security, oks[1] = tierDays(level + "_security")
		t.EOL, oks[2] = tierDays(level + "_eol")
		t.Patch, oks[3] = tierDays(level + "_patch")
		t.Minor, oks[4] = tierDays(level + "_minor")
		t.Major, oks[5] = tierDays(level + "_major")
		if slices.Contains(oks[:], false) {
			return back(w, r, page, "error", "Pick the days from the lists.")
		}
		if t != (store.TierDays{}) {
			if rem.Tiers == nil {
				rem.Tiers = map[string]store.TierDays{}
			}
			rem.Tiers[level] = t
		}
	}
	if err := s.store.SetRemediation(r.Context(), p.Scope, rem); err != nil {
		return err
	}
	s.audit(r.Context(), p, "workspace.deadlines", "exploited", strconv.Itoa(exploited), "security", strconv.Itoa(security), "eol", strconv.Itoa(eol),
		"patch", strconv.Itoa(patch), "minor", strconv.Itoa(minor), "major", strconv.Itoa(major), "min_age", strconv.Itoa(minAge), "exposed_stricter", strconv.FormatBool(rem.ExposedStricter), "approval", strconv.FormatBool(rem.Approval),
		"tiers", strings.Join(deadlineSummary(rem), "; "))
	if !rem.Any() && rem.MinAge == 0 {
		return back(w, r, page, "notice", "Saved, with no remediation deadlines.")
	}
	return back(w, r, page, "notice", "Remediation deadlines saved: Updates marks what is due and what is past.")
}

// dueCounts counts the open upgrades past their remediation deadline and those due within a week.
func (s *Server) dueCounts(ctx context.Context, sc store.Scope) (overdue, soon int, err error) {
	o, err := versions.LoadOverview(ctx, s.store, sc)
	if err != nil {
		return 0, 0, err
	}
	acks, err := s.store.ListAcks(ctx, sc)
	if err != nil {
		return 0, 0, err
	}
	now := time.Now()
	// The work list, as Updates and the deadline alerts count it: with what runs an exploited vulnerability and has
	// no newer release.
	for _, u := range versions.LoadWork(ctx, s.store, sc, o, acks, now) {
		switch {
		case u.Acked || u.Due.IsZero():
		case u.Overdue(now):
			overdue++
		case u.DaysLeft(now) <= 7:
			soon++
		}
	}
	return overdue, soon, nil
}

// deadlineLabel names a deadline choice: "7 days", "none".
// criticalityLabel names a level as the pages show it.
func criticalityLabel(level string) string {
	switch level {
	case store.CriticalityCritical:
		return "Critical"
	case store.CriticalityHigh:
		return "High"
	case store.CriticalityLow:
		return "Low"
	}
	return "Normal"
}

// criticalityBadge is the badge class of a level: the more critical, the louder.
func criticalityBadge(level string) string {
	switch level {
	case store.CriticalityCritical:
		return "eol"
	case store.CriticalityHigh:
		return "warn"
	}
	return "neutral"
}

// criticalityTag marks a critical or high service on an update ("critical service", "high: exposed" when its
// exposure raised it there); "" for the others.
func criticalityTag(level string, raised bool) string {
	if level != store.CriticalityCritical && level != store.CriticalityHigh {
		return ""
	}
	if raised {
		return strings.ToLower(criticalityLabel(level)) + ": exposed"
	}
	return strings.ToLower(criticalityLabel(level)) + " service"
}

// criticalityFrom says where a level the service was not given by hand comes from: "(from its labels)".
func criticalityFrom(c versions.Criticality) string {
	switch c.Source {
	case "label":
		return "(from its labels)"
	case "app":
		return "(from " + c.App + ")"
	}
	return ""
}

// criticalityAuto is the choice that leaves a service's level to its labels and applications, saying what that
// gives now: "Normal (default)", "High (from its labels)"; "Automatic" while one is set by hand.
func criticalityAuto(c versions.Criticality) string {
	if c.Source == "service" {
		return "Automatic"
	}
	if from := criticalityFrom(c); from != "" {
		return criticalityLabel(c.Level) + " " + from
	}
	return criticalityLabel(c.Level) + " (default)"
}

// deadlineRow is one level's line in the deadlines form: the choice of each select, "" taking a normal service's.
type deadlineRow struct {
	Level, Label             string
	Exploited, Security, EOL string
	Patch, Minor, Major      string
	Normal                   bool // the normal level, whose days the others fall back to
}

// deadlineRows are the deadlines form's lines, most critical first.
func deadlineRows(r store.Remediation) []deadlineRow {
	val := func(p *int) string {
		if p == nil {
			return ""
		}
		return itoa(*p)
	}
	var out []deadlineRow
	for _, level := range store.Criticalities {
		row := deadlineRow{Level: level, Label: criticalityLabel(level)}
		if level == store.CriticalityNormal {
			row.Normal = true
			row.Exploited, row.Security, row.EOL = itoa(r.Exploited), itoa(r.Security), itoa(r.EOL)
			row.Patch, row.Minor, row.Major = itoa(r.Patch), itoa(r.Minor), itoa(r.Major)
		} else {
			t := r.Tiers[level]
			row.Exploited, row.Security, row.EOL = val(t.Exploited), val(t.Security), val(t.EOL)
			row.Patch, row.Minor, row.Major = val(t.Patch), val(t.Minor), val(t.Major)
		}
		out = append(out, row)
	}
	return out
}

// recommendedDeadlines are the days the deadlines form offers to fill in: a month for a fix or a patch, a week
// for an exploited vulnerability, stricter for critical and high services and looser for low ones. The
// approval rule stays as cur has it.
func recommendedDeadlines(cur store.Remediation) store.Remediation {
	d := func(n int) *int { return &n }
	return store.Remediation{
		Exploited: 7, Security: 30, EOL: 30, Patch: 30, Minor: 90,
		MinAge: 3, ExposedStricter: true, Approval: cur.Approval,
		Tiers: map[string]store.TierDays{
			store.CriticalityCritical: {Exploited: d(3), Security: d(7), EOL: d(14), Patch: d(14)},
			store.CriticalityHigh:     {Exploited: d(3), Security: d(14)},
			store.CriticalityLow:      {Exploited: d(14), Security: d(60), EOL: d(90), Patch: d(90), Minor: d(180)},
		},
	}
}

// tierHint says under a deadlines row's level which services it covers.
func tierHint(row deadlineRow) string {
	if row.Normal {
		return "default, no criticality set"
	}
	return "empty fields as normal"
}

// tierField names a deadlines form select: the normal level's keep their old names.
func tierField(row deadlineRow, reason string) string {
	if row.Normal {
		return reason
	}
	return row.Level + "_" + reason
}

// deadlineSummary says the deadlines in force, a line per level when levels differ.
func deadlineSummary(r store.Remediation) []string {
	jumps := false
	for _, level := range store.Criticalities {
		if d := r.For(level); d.Patch > 0 || d.Minor > 0 || d.Major > 0 {
			jumps = true
		}
	}
	line := func(d store.Days) string {
		out := "exploited vulnerability: " + deadlineLabel(d.Exploited) + " · security fix: " + deadlineLabel(d.Security) +
			" · end of life: " + deadlineLabel(d.EOL)
		// The jumps only when some level gives them days, so a workspace that keeps to security reads as before.
		if jumps {
			out += " · patch: " + deadlineLabel(d.Patch) + " · minor: " + deadlineLabel(d.Minor) + " · major: " + deadlineLabel(d.Major)
		}
		return out
	}
	if !r.Tiered() {
		return []string{line(r.For(store.CriticalityNormal))}
	}
	var out []string
	for _, level := range store.Criticalities {
		out = append(out, criticalityLabel(level)+" — "+line(r.For(level)))
	}
	return out
}

// minAgeLabel names a minimum release age: "at once", "3 days".
func minAgeLabel(days int) string {
	if days == 0 {
		return "at once"
	}
	return plural(days, "day", "days")
}

func deadlineLabel(days int) string {
	if days == 0 {
		return "none"
	}
	return plural(days, "day", "days")
}

// overdueNames names the first upgrades past their deadline: "php in prod (12 days over), nginx in prod (2 days
// over) and 3 more".
func overdueNames(us []versions.Update, now time.Time) string {
	const shown = 3
	var names []string
	for i, u := range us {
		if i == shown {
			names = append(names, "and "+itoa(len(us)-shown)+" more")
			break
		}
		names = append(names, u.Service.Name+" in "+u.Environment.Name+" ("+plural(-u.DaysLeft(now), "day", "days")+" over)")
	}
	return strings.Join(names, ", ")
}
