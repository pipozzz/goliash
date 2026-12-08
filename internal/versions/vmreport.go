// Copyright 2026 The Goliash Authors
// SPDX-License-Identifier: AGPL-3.0-only

package versions

import (
	"context"
	"maps"
	"slices"
	"sort"
	"time"

	"github.com/pipozzz/goliash/internal/store"
)

// The vulnerability management report is one month of a workspace's patching, as evidence for an audit (NIS2,
// ISO 27001 A.8.8, SOC 2, DORA): the remediation policy in force, production's posture at the month's end, the
// upgrades deployed during it and whether security fixes met their deadline, each team, and what is open and
// accepted as the report is made.

// VMReport is the vulnerability management report of one month.
type VMReport struct {
	From, To  time.Time // the month: From inclusive, To exclusive
	Prod      store.Environment
	Policy    store.Remediation
	MonthEnd  *store.PostureSample // production's posture on the month's last recorded day; nil before recording began
	Upgrades  []VMUpgrade          // deployed to production during the month, oldest first
	Security  int                  // of them, upgrades that brought a release fixing vulnerabilities
	Deadlined int                  // of those, upgrades with a security-fix deadline (their service's level's)
	InTime    int                  // of those, deployed within it
	// Levels are the month by criticality, most critical first: only levels with an upgrade, and only when the
	// deadlines differ by level or a service is not normal.
	Levels    []VMLevel
	Median    int // days to patch, over the month's upgrades
	P90       int
	Teams     []VMTeam // per team (the services' owner), most upgrades first
	Exploited []VulnFinding
	Overdue   []Update
	Accepted  []VMAccepted
	// Mitigations of exploited vulnerabilities with no fix: in force, or closed during or after the month.
	Mitigations []VMMitigation
	// NotAffected are vulnerabilities said not to affect a service: in force, or withdrawn during or after the month.
	NotAffected []VMNotAffected
}

// VMNotAffected is a "not affected" exception, with the service's name.
type VMNotAffected struct {
	store.VulnException
	Service string
	Auto    string   // why Goliash left it out itself; empty for an exception people recorded
	CVEs    []string // what it left out for that reason, in that service
}

// VMMitigation is a mitigation, with the names it applies to.
type VMMitigation struct {
	store.Mitigation
	Service, Environment string
}

// VMAccepted is a risk accepted as the report is made: an acknowledgement, with the names it applies to.
type VMAccepted struct {
	store.Ack
	Service, Environment string // Environment is "" for every environment
}

// VMUpgrade is one upgrade deployed to production, and whether it fixed vulnerabilities in time.
type VMUpgrade struct {
	PatchSample
	SecurityFix string // what the releases on the way fixed (CVE ids, or "security"); "" when nothing known
	InTime      *bool  // within the security-fix deadline; nil when not a security fix or no deadline is set
	// Criticality is its service's level as the report is made (exposure counted when the workspace asks), and
	// Deadline the security-fix days of that level; 0 for none.
	Criticality string
	Deadline    int
	// Pull is the pull request that brought the version, merged before the deploy: one Goliash opened (who asked
	// for it, when it was opened and merged), else the one the forge says merged the commit deployed (Renovate's, a
	// person's; when it was opened is not known). The trail from the fix to production; nil when none is known.
	Pull *store.GitOpsPull
}

// pullFor finds the merged pull request that brought an upgrade to an environment: the same service and version,
// merged before the deploy (Goliash sees a merge when it next asks the forge, so an hour's slack).
func pullFor(pulls []store.GitOpsPull, s PatchSample, env string) *store.GitOpsPull {
	for i := range pulls {
		p := &pulls[i]
		if p.ServiceID == s.ServiceID && p.To == s.To && p.Environment == env && p.State == "merged" &&
			!p.MergedAt.IsZero() && !p.MergedAt.After(s.At.Add(time.Hour)) {
			return p
		}
	}
	return nil
}

// commitPull is the pull request the forge says merged the commit a GitOps application had synced when the
// upgrade reached the environment, as a pull without an opening date.
func commitPull(commits []store.DeployCommit, s PatchSample, envID string) *store.GitOpsPull {
	for _, d := range commits {
		if d.ServiceID == s.ServiceID && d.To == s.To && d.EnvironmentID == envID && d.PullURL != "" &&
			d.DeployedAt.Sub(s.At).Abs() <= 24*time.Hour {
			return &store.GitOpsPull{
				ServiceID: d.ServiceID, To: d.To, URL: d.PullURL, OpenedBy: d.PullBy, State: "merged", MergedAt: d.PullMergedAt,
			}
		}
	}
	return nil
}

// VMTeam is one team's month.
type VMTeam struct {
	Owner                       string
	Upgrades, Median            int
	Security, Deadlined, InTime int
}

// VMLevel is one criticality level's month: its deadlines and how its services' security fixes kept to them.
type VMLevel struct {
	Level                       string
	Days                        store.Days
	Upgrades                    int
	Security, Deadlined, InTime int
}

// SLAPercent is the share of security fixes with a deadline deployed within it, 0–100; -1 when there were none.
func (r VMReport) SLAPercent() int { return slaPercent(r.Deadlined, r.InTime) }

// SLAPercent is the level's share of security fixes deployed within their deadline; -1 when none had one.
func (l VMLevel) SLAPercent() int { return slaPercent(l.Deadlined, l.InTime) }

func slaPercent(deadlined, inTime int) int {
	if deadlined == 0 {
		return -1
	}
	return inTime * 100 / deadlined
}

// LoadVMReport builds the report of the month starting at from.
func LoadVMReport(ctx context.Context, st *store.Store, sc store.Scope, from, now time.Time) (VMReport, error) {
	r := VMReport{From: from, To: from.AddDate(0, 1, 0)}
	o, err := LoadOverview(ctx, st, sc)
	if err != nil {
		return r, err
	}
	pos, err := LoadPosture(ctx, st, sc, o, now)
	if err != nil {
		return r, err
	}
	r.Prod = pos.Prod
	if r.Policy, err = st.Remediation(ctx, sc); err != nil {
		return r, err
	}
	hist, err := st.PostureHistory(ctx, sc, from.Format(time.DateOnly))
	if err != nil {
		return r, err
	}
	last := r.To.Format(time.DateOnly)
	for i := range hist {
		if hist[i].Day < last {
			s := hist[i]
			r.MonthEnd = &s
		}
	}

	samples, err := PatchTimes(ctx, st, sc, o, pos.Prod.ID, from)
	if err != nil {
		return r, err
	}
	// What each release fixes, for every service: the overview reads it only for services with an upstream.
	all, err := releasesByService(ctx, st, sc)
	if err != nil {
		return r, err
	}
	o.ReleaseSecurity = maps.Clone(o.ReleaseSecurity) // the overview is shared: added to in a copy
	for id, rels := range all {
		for _, rel := range rels {
			if rel.Security != "" {
				o.ReleaseSecurity[id+"|"+rel.Version] = rel.Security
			}
		}
	}
	pulls, err := st.ListGitOpsPulls(ctx, sc)
	if err != nil {
		return r, err
	}
	commits, err := st.ListDeployCommits(ctx, sc, from.Add(-24*time.Hour))
	if err != nil {
		return r, err
	}
	levelOf, err := reportCriticality(ctx, st, sc, pos.Prod.ID, r.Policy.ExposedStricter)
	if err != nil {
		return r, err
	}
	levels := map[string]*VMLevel{}
	teams := map[string]*VMTeam{}
	teamDays := map[string][]int{}
	var days []int
	for _, s := range samples {
		if !s.At.Before(r.To) {
			continue
		}
		u := VMUpgrade{PatchSample: s, SecurityFix: securityUpTo(o, s.ServiceID, s.From, s.To), Pull: pullFor(pulls, s, pos.Prod.Name)}
		if u.Pull == nil {
			u.Pull = commitPull(commits, s, pos.Prod.ID)
		}
		t := teams[s.Owner]
		if t == nil {
			t = &VMTeam{Owner: s.Owner}
			teams[s.Owner] = t
		}
		t.Upgrades++
		teamDays[s.Owner] = append(teamDays[s.Owner], s.Days)
		days = append(days, s.Days)
		u.Criticality = levelOf(s.ServiceID)
		days := r.Policy.For(u.Criticality)
		u.Deadline = days.Security
		l := levels[u.Criticality]
		if l == nil {
			l = &VMLevel{Level: u.Criticality, Days: days}
			levels[u.Criticality] = l
		}
		l.Upgrades++
		if u.SecurityFix != "" {
			r.Security++
			t.Security++
			l.Security++
			if u.Deadline > 0 {
				ok := s.Days <= u.Deadline
				u.InTime = &ok
				r.Deadlined++
				t.Deadlined++
				l.Deadlined++
				if ok {
					r.InTime++
					t.InTime++
					l.InTime++
				}
			}
		}
		r.Upgrades = append(r.Upgrades, u)
	}
	if _, onlyNormal := levels[store.CriticalityNormal]; r.Policy.Tiered() || len(levels) > 1 || (len(levels) == 1 && !onlyNormal) {
		for _, c := range store.Criticalities {
			if l := levels[c]; l != nil {
				r.Levels = append(r.Levels, *l)
			}
		}
	}
	r.Median, r.P90 = percentile(days, 50), percentile(days, 90)
	for owner, t := range teams {
		t.Median = percentile(teamDays[owner], 50)
		r.Teams = append(r.Teams, *t)
	}
	sort.Slice(r.Teams, func(i, j int) bool {
		if r.Teams[i].Upgrades != r.Teams[j].Upgrades {
			return r.Teams[i].Upgrades > r.Teams[j].Upgrades
		}
		return r.Teams[i].Owner < r.Teams[j].Owner
	})

	// What is open and accepted as the report is made.
	if vulns, err := LoadVulnReport(ctx, st, sc, pos.Prod.ID); err == nil {
		for _, f := range vulns.Findings {
			if f.Exploited != nil {
				r.Exploited = append(r.Exploited, f)
			}
		}
		for _, n := range vulns.NotAffected {
			if n.Auto == "" {
				continue
			}
			if i := slices.IndexFunc(r.NotAffected, func(x VMNotAffected) bool { return x.Auto == n.Auto && x.Service == n.Service }); i >= 0 {
				if !slices.Contains(r.NotAffected[i].CVEs, n.Key) {
					r.NotAffected[i].CVEs = append(r.NotAffected[i].CVEs, n.Key)
				}
				continue
			}
			r.NotAffected = append(r.NotAffected, VMNotAffected{VulnException: store.VulnException{CVE: n.Key}, Service: n.Service, Auto: n.Auto, CVEs: []string{n.Key}})
		}
	}
	acks, err := st.ListAcks(ctx, sc)
	if err != nil {
		return r, err
	}
	for _, u := range LoadUpdates(ctx, st, sc, o, acks, now) {
		if !u.Acked && u.Overdue(now) && u.Environment.ID == pos.Prod.ID {
			r.Overdue = append(r.Overdue, u)
		}
	}
	if ms, err := st.ListMitigationsSince(ctx, sc, from); err == nil {
		for _, m := range ms {
			r.Mitigations = append(r.Mitigations, VMMitigation{Mitigation: m, Service: o.Services[m.ServiceID].Name, Environment: o.Envs[m.EnvironmentID].Name})
		}
	}
	if es, err := st.ListVulnExceptionsSince(ctx, sc, from); err == nil {
		for _, e := range es {
			r.NotAffected = append(r.NotAffected, VMNotAffected{VulnException: e, Service: o.Services[e.ServiceID].Name})
		}
	}
	for _, a := range acks {
		if a.UntilAt.IsZero() || a.UntilAt.After(now) {
			r.Accepted = append(r.Accepted, VMAccepted{Ack: a, Service: o.Services[a.ServiceID].Name, Environment: o.Envs[a.EnvironmentID].Name})
		}
	}
	return r, nil
}

// reportCriticality returns each service's level as the report is made, by service ID: as Updates works it out,
// one level up for a service exposed in production when the workspace asks for that.
func reportCriticality(ctx context.Context, st *store.Store, sc store.Scope, prodID string, exposedStricter bool) (func(string) string, error) {
	services, err := st.ListServices(ctx, sc)
	if err != nil {
		return nil, err
	}
	active, err := st.ListActiveInstances(ctx, sc)
	if err != nil {
		return nil, err
	}
	levels, err := LoadCriticality(ctx, st, sc, services, active)
	if err != nil {
		return nil, err
	}
	exposed := map[string]bool{}
	for _, in := range active {
		if in.EnvironmentID == prodID && len(in.Exposed) > 0 {
			exposed[in.ServiceID] = true
		}
	}
	return func(id string) string {
		c := levels[id].Level
		if c == "" {
			c = store.CriticalityNormal
		}
		if exposedStricter && exposed[id] {
			c = store.Stricter(c)
		}
		return c
	}, nil
}
