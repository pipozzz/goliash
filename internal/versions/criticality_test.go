// Copyright 2026 The Goliash Authors
// SPDX-License-Identifier: AGPL-3.0-only

package versions

import (
	"context"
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
