// Copyright 2026 The Goliash Authors
// SPDX-License-Identifier: AGPL-3.0-only

package versions

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/pipozzz/goliash/internal/store"
)

func TestResolveCriticality(t *testing.T) {
	apps := map[string]string{"shop": store.CriticalityHigh, "tools": store.CriticalityLow, "pay": store.CriticalityCritical}
	for name, c := range map[string]struct {
		svc    store.Service
		labels []string
		apps   []string
		want   Criticality
	}{
		"nothing":            {want: Criticality{Level: store.CriticalityNormal}},
		"by hand wins":       {svc: store.Service{Criticality: store.CriticalityLow}, labels: []string{store.CriticalityCritical}, apps: []string{"pay"}, want: Criticality{Level: store.CriticalityLow, Source: "service"}},
		"labels beat apps":   {labels: []string{store.CriticalityLow}, apps: []string{"pay"}, want: Criticality{Level: store.CriticalityLow, Source: "label"}},
		"labels disagree":    {labels: []string{store.CriticalityLow, store.CriticalityHigh}, want: Criticality{Level: store.CriticalityHigh, Source: "label"}},
		"apps disagree":      {apps: []string{"tools", "shop"}, want: Criticality{Level: store.CriticalityHigh, Source: "app", App: "shop"}},
		"app without level":  {apps: []string{"other"}, want: Criticality{Level: store.CriticalityNormal}},
		"one app only lower": {apps: []string{"tools"}, want: Criticality{Level: store.CriticalityLow, Source: "app", App: "tools"}},
	} {
		if got := ResolveCriticality(c.svc, c.labels, c.apps, apps); got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

// A critical service gets its level's days; a level that leaves a reason out, and a normal service, get the
// normal days.
func TestWithDeadlinesByCriticality(t *testing.T) {
	day := func(s string) time.Time { d, _ := time.Parse(time.DateOnly, s); return d }
	three, none := 3, 0
	r := store.Remediation{Exploited: 7, Security: 30, Tiers: map[string]store.TierDays{
		store.CriticalityCritical: {Security: &three},
		store.CriticalityLow:      {Security: &none},
	}}
	fix := func(level string) Update {
		return Update{Criticality: level, SecurityFix: "CVE-1", SecuritySince: day("2026-10-01"), Exploited: []string{"CVE-2"}, ExploitedSince: day("2026-10-01")}
	}
	us := WithDeadlines([]Update{fix(store.CriticalityCritical), fix(""), fix(store.CriticalityLow), fix(store.CriticalityHigh)}, r)
	for i, want := range []struct{ due, why string }{
		{"2026-10-04", "security fix"},            // the critical level's 3 days
		{"2026-10-08", "exploited vulnerability"}, // normal: 7 days beat 30
		{"2026-10-08", "exploited vulnerability"}, // low: no security deadline, the normal exploited one
		{"2026-10-08", "exploited vulnerability"}, // high has no days of its own
	} {
		if got := us[i].Due.Format(time.DateOnly); got != want.due || us[i].DueFor != want.why {
			t.Errorf("%d: %s for %q, want %+v", i, got, us[i].DueFor, want)
		}
	}
	if d := r.For(store.CriticalityLow); d != (store.Days{Exploited: 7}) {
		t.Errorf("low days %+v", d)
	}
	if !r.Tiered() || !r.Any() || (store.Remediation{Tiers: map[string]store.TierDays{store.CriticalityLow: {Security: &none}}}).Any() {
		t.Error("Tiered or Any wrong")
	}
	if !(store.Remediation{Tiers: map[string]store.TierDays{store.CriticalityCritical: {Security: &three}}}).Any() {
		t.Error("a level's own deadline is a deadline")
	}
}

// Levels come from the service, its workloads' labels and its applications; an application's level follows a
// rename, and the deadlines stored with levels read back the same.
func TestLoadCriticality(t *testing.T) {
	l := newLab(t)
	ctx := context.Background()
	deploy := func(svc store.Service, app, level string) {
		tg := l.targets["prod-a"]
		existing, _ := l.st.ListTargetInstances(ctx, l.sc, tg.ID)
		var keep []store.Instance
		for _, i := range existing {
			if i.WorkloadID != svc.Name {
				keep = append(keep, i)
			}
		}
		ch := store.SnapshotChanges{Scope: l.sc, TargetID: tg.ID, SnapshotID: store.NewID(), At: time.Now(), Upsert: append(keep, store.Instance{
			TargetID: tg.ID, EnvironmentID: tg.EnvironmentID, ServiceID: svc.ID, WorkloadID: svc.Name,
			WorkloadKind: "deployment", WorkloadName: svc.Name, ContainerName: "app", Image: "nginx:1.27.2", Tag: "1.27.2",
			Running: 1, IsMain: true, App: app, AppSource: "app.kubernetes.io/part-of", Criticality: level,
		})}
		if err := l.st.ApplySnapshot(ctx, ch); err != nil {
			t.Fatal(err)
		}
	}
	level := func(svc store.Service) Criticality {
		services, _ := l.st.ListServices(ctx, l.sc)
		active, _ := l.st.ListActiveInstances(ctx, l.sc)
		got, err := LoadCriticality(ctx, l.st, l.sc, services, active)
		if err != nil {
			t.Fatal(err)
		}
		own, _ := l.st.ListServiceInstances(ctx, l.sc, svc.ID)
		fresh, _ := l.st.GetService(ctx, l.sc, svc.ID)
		one, err := ServiceCriticality(ctx, l.st, l.sc, fresh, own)
		if err != nil || one != got[svc.ID] {
			t.Fatalf("one service %+v (%v), all %+v", one, err, got[svc.ID])
		}
		return got[svc.ID]
	}
	deploy(l.svc, "webshop", "")
	if c := level(l.svc); c != (Criticality{Level: store.CriticalityNormal}) {
		t.Fatalf("default %+v", c)
	}
	if err := l.st.SetAppCriticality(ctx, l.sc, "webshop", store.CriticalityHigh); err != nil {
		t.Fatal(err)
	}
	if c := level(l.svc); c != (Criticality{Level: store.CriticalityHigh, Source: "app", App: "webshop"}) {
		t.Fatalf("from the application %+v", c)
	}
	if err := l.st.RenameApp(ctx, l.sc, "webshop", "shop"); err != nil {
		t.Fatal(err)
	}
	if levels, _ := l.st.AppCriticalities(ctx, l.sc); levels["shop"] != store.CriticalityHigh || levels["webshop"] != "" {
		t.Fatalf("app levels after rename %v", levels)
	}
	deploy(l.svc, "webshop", store.CriticalityLow)
	if c := level(l.svc); c != (Criticality{Level: store.CriticalityLow, Source: "label"}) {
		t.Fatalf("from the label %+v", c)
	}
	if err := l.st.SetServiceCriticality(ctx, l.sc, l.svc.ID, store.CriticalityCritical); err != nil {
		t.Fatal(err)
	}
	if c := level(l.svc); c != (Criticality{Level: store.CriticalityCritical, Source: "service"}) {
		t.Fatalf("set by hand %+v", c)
	}
	three := 3
	rem := store.Remediation{Security: 30, Tiers: map[string]store.TierDays{store.CriticalityCritical: {Security: &three}}}
	if err := l.st.SetRemediation(ctx, l.sc, rem); err != nil {
		t.Fatal(err)
	}
	if got, _ := l.st.Remediation(ctx, l.sc); got.For(store.CriticalityCritical).Security != 3 || got.For(store.CriticalityHigh).Security != 30 {
		t.Fatalf("read back %+v", got)
	}
}

// Any newer release can have a deadline by how far it jumps, from when the first release of that jump came out;
// a release younger than the minimum age waits, with no deadline, unless something urgent asks for it.
func TestJumpDeadlinesAndCooldown(t *testing.T) {
	day := func(s string) time.Time { d, _ := time.Parse(time.DateOnly, s); return d }
	o := Overview{ReleaseAt: map[string]map[string]time.Time{"svc": {
		"1.4.2": day("2026-01-01"), "1.4.3": day("2026-03-01"), "1.5.0-rc.1": day("2026-02-01"), "1.5.0": day("2026-03-20"),
		"1.5.0-alpine": day("2026-02-15"), "2.0.0": day("2026-03-25"), "not-a-version": day("2026-01-01"),
	}}}
	since := jumpSince(o, "svc", "1.4.2", "1.5.0")
	if len(since) != 2 || !since[JumpPatch].Equal(day("2026-03-01")) || !since[JumpMinor].Equal(day("2026-03-20")) {
		t.Fatalf("jump since %v", since)
	}
	if got := jumpSince(o, "svc", "1.4.2", "2.0.0")[JumpMajor]; !got.Equal(day("2026-03-25")) {
		t.Fatalf("major since %v", got)
	}
	now := day("2026-03-26")
	r := store.Remediation{Patch: 14, Minor: 60, Major: 90, MinAge: 3}
	us := []Update{
		{Running: "1.4.2", Target: "1.5.0", TargetAt: day("2026-03-20"), JumpSince: since},                                            // old enough
		{Running: "1.4.2", Target: "2.0.0", TargetAt: day("2026-03-25"), JumpSince: map[Jump]time.Time{JumpMajor: day("2026-03-25")}}, // too young
		{Running: "1.4.2", Target: "2.0.0", TargetAt: day("2026-03-25"), SecurityFix: "CVE-1", SecuritySince: day("2026-03-25")},      // a fix does not wait
		{Running: "1.4.2", Target: "1.5.0"}, // no date: does not wait
	}
	us = WithDeadlines(WithCooldown(us, r.MinAge, now), r)
	if !us[0].CoolsUntil.IsZero() || us[0].Due.Format(time.DateOnly) != "2026-03-15" || us[0].DueFor != "patch release" {
		t.Errorf("old enough: waits %v, due %v for %q", us[0].CoolsUntil, us[0].Due, us[0].DueFor)
	}
	if us[1].CoolsUntil.Format(time.DateOnly) != "2026-03-28" || !us[1].Due.IsZero() {
		t.Errorf("too young: waits %v, due %v", us[1].CoolsUntil, us[1].Due)
	}
	if !us[2].CoolsUntil.IsZero() {
		t.Errorf("a security fix waited until %v", us[2].CoolsUntil)
	}
	if !us[3].CoolsUntil.IsZero() || !us[3].Due.IsZero() {
		t.Errorf("no dates: %+v", us[3])
	}
	// A critical service may take patches sooner; a low one none.
	seven, none := 7, 0
	r.Tiers = map[string]store.TierDays{store.CriticalityCritical: {Patch: &seven}, store.CriticalityLow: {Patch: &none, Minor: &none}}
	crit, low := us[0], us[0]
	crit.Criticality, low.Criticality = store.CriticalityCritical, store.CriticalityLow
	got := WithDeadlines([]Update{crit, low}, r)
	if got[0].Due.Format(time.DateOnly) != "2026-03-08" || !got[1].Due.IsZero() {
		t.Errorf("by level: critical %v, low %v", got[0].Due, got[1].Due)
	}
	// Automatic pull requests: the same age, and a release on the way that fixes vulnerabilities does not wait.
	if UpgradeCools(o, "svc", "1.4.2", "2.0.0", 3, now).IsZero() || !UpgradeCools(o, "svc", "1.4.2", "1.5.0", 3, now).IsZero() {
		t.Error("UpgradeCools by age")
	}
	o.ReleaseSecurity = map[string]string{"svc|2.0.0": "CVE-2"}
	if !UpgradeCools(o, "svc", "1.4.2", "2.0.0", 3, now).IsZero() {
		t.Error("a security release waited")
	}
}

// Within an urgency, the more critical service comes first, then the sooner deadline; exposure raises a level by
// one when the workspace asks for it.
func TestCriticalityOrderAndExposure(t *testing.T) {
	day := func(s string) time.Time { d, _ := time.Parse(time.DateOnly, s); return d }
	us := []Update{
		{Service: store.Service{Name: "a"}, Urgency: UrgencyMinor, Criticality: store.CriticalityNormal, Due: day("2026-01-05")},
		{Service: store.Service{Name: "b"}, Urgency: UrgencyMinor, Criticality: store.CriticalityNormal},
		{Service: store.Service{Name: "c"}, Urgency: UrgencyMinor, Criticality: store.CriticalityNormal, Due: day("2026-01-02")},
		{Service: store.Service{Name: "d"}, Urgency: UrgencyMinor, Criticality: store.CriticalityCritical},
		{Service: store.Service{Name: "e"}, Urgency: UrgencySecurity, Criticality: store.CriticalityLow},
	}
	sortUpdates(us)
	var got []string
	for _, u := range us {
		got = append(got, u.Service.Name)
	}
	if strings.Join(got, "") != "edcab" {
		t.Errorf("order %v", got)
	}
	for in, want := range map[string]string{
		store.CriticalityLow: store.CriticalityNormal, store.CriticalityNormal: store.CriticalityHigh, "": store.CriticalityHigh,
		store.CriticalityHigh: store.CriticalityCritical, store.CriticalityCritical: store.CriticalityCritical,
	} {
		if s := store.Stricter(in); s != want {
			t.Errorf("Stricter(%q) = %q, want %q", in, s, want)
		}
	}
}
