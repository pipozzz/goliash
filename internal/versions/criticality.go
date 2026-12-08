// Copyright 2026 The Goliash Authors
// SPDX-License-Identifier: AGPL-3.0-only

package versions

import (
	"context"

	"github.com/pipozzz/goliash/internal/store"
)

// Criticality is how much a service matters and where that comes from.
type Criticality struct {
	Level  string // store.CriticalityCritical …; normal when nothing says otherwise
	Source string // "service" (set on its page), "label", "app" (App names which), or "" for the default
	App    string // the application it comes from, for Source "app"
}

// ResolveCriticality works out a service's level: the one people set on the service wins, then the one its
// running workloads' labels give, then the one of its applications; where labels or applications disagree, the
// most critical counts, so a deadline is never looser than someone asked for. Without any, it is normal.
func ResolveCriticality(svc store.Service, labelLevels []string, apps []string, appLevels map[string]string) Criticality {
	if svc.Criticality != "" {
		return Criticality{Level: svc.Criticality, Source: "service"}
	}
	level := ""
	for _, l := range labelLevels {
		level = store.MoreCritical(level, l)
	}
	if level != "" {
		return Criticality{Level: level, Source: "label"}
	}
	c := Criticality{Level: store.CriticalityNormal}
	for _, a := range apps {
		if l := appLevels[a]; l != "" && (c.Source == "" || store.CriticalityRank(l) < store.CriticalityRank(c.Level)) {
			c = Criticality{Level: l, Source: "app", App: a}
		}
	}
	return c
}

// LoadCriticality returns every service's level by service ID, with the active instances the caller has read.
func LoadCriticality(ctx context.Context, st *store.Store, sc store.Scope, services []store.Service, active []store.Instance) (map[string]Criticality, error) {
	labels := map[string][]string{}
	for _, in := range active {
		if in.Criticality != "" && in.ServiceID != "" {
			labels[in.ServiceID] = append(labels[in.ServiceID], in.Criticality)
		}
	}
	appLevels, err := st.AppCriticalities(ctx, sc)
	if err != nil {
		return nil, err
	}
	var apps map[string][]string
	if len(appLevels) > 0 {
		if apps, err = ServiceApps(ctx, st, sc); err != nil {
			return nil, err
		}
	}
	out := make(map[string]Criticality, len(services))
	for _, svc := range services {
		out[svc.ID] = ResolveCriticality(svc, labels[svc.ID], apps[svc.ID], appLevels)
	}
	return out, nil
}

// ServiceCriticality works out one service's level from its own instances (removed ones are skipped), reading the
// workspace's other instances only when an application has a level.
func ServiceCriticality(ctx context.Context, st *store.Store, sc store.Scope, svc store.Service, own []store.Instance) (Criticality, error) {
	var labels []string
	for _, in := range own {
		if in.RemovedAt.IsZero() && in.Criticality != "" {
			labels = append(labels, in.Criticality)
		}
	}
	if svc.Criticality != "" || len(labels) > 0 {
		return ResolveCriticality(svc, labels, nil, nil), nil
	}
	appLevels, err := st.AppCriticalities(ctx, sc)
	if err != nil || len(appLevels) == 0 {
		return Criticality{Level: store.CriticalityNormal}, err
	}
	apps, err := ServiceApps(ctx, st, sc)
	if err != nil {
		return Criticality{Level: store.CriticalityNormal}, err
	}
	return ResolveCriticality(svc, nil, apps[svc.ID], appLevels), nil
}
