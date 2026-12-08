// Copyright 2026 The Goliash Authors
// SPDX-License-Identifier: AGPL-3.0-only

package versions

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/pipozzz/goliash/internal/registry"
	"github.com/pipozzz/goliash/internal/store"
)

// Overview is everything the matrix view shows for a workspace.
type Overview struct {
	Matrix    Matrix
	Upstreams map[string]Upstream          // service ID -> newest acceptable release
	Refs      map[string]Reference         // service ID -> upstream repo and reference tag
	Drifts    map[string][]store.Drift     // service ID + "|" + environment ID -> open drifts, each once
	AppDrifts map[string][]store.Drift     // service ID + "|" + app + "|" + environment ID, for services split by application
	Policies  map[string]Policy            // service ID -> policy
	Services  map[string]store.Service     // by ID
	Envs      map[string]store.Environment // by ID
	Targets   []store.Target
	CheckErrs map[string]string // service ID -> last upstream check error
	// CheckedAt is when each service's upstream was last looked at; TagCount how many of its tags Goliash knows.
	CheckedAt map[string]time.Time
	TagCount  map[string]int
	// Stale lists targets whose data may be out of date (agent silent, or no recent
	// snapshot), with their last snapshot time.
	Stale map[string]time.Time
	// Where is where each target is (TargetWhere), by target ID.
	Where map[string]map[string]string
	// ReleaseURL maps service ID + "|" + version to its release notes link.
	ReleaseURL map[string]string
	// ReleaseSecurity maps service ID + "|" + version to the security fixes that release names.
	ReleaseSecurity map[string]string
	// ReleaseSecurityAt maps service ID + "|" + version to when Goliash found that release fixing vulnerabilities.
	ReleaseSecurityAt map[string]time.Time
	// ReleaseAt maps service ID, then version, to when that release came out: published, else found by Goliash.
	ReleaseAt map[string]map[string]time.Time
	// ReleaseBreaking maps service ID + "|" + version to what that release's notes say breaks.
	ReleaseBreaking map[string]string
	// Released lists each service's known releases, by service ID: the stops of an upgrade path.
	Released map[string][]string
	// SplitApps lists services whose versions are compared per application.
	SplitApps map[string]bool
	// Resolved maps image digests to the exact release behind a moving tag.
	Resolved map[string]string
	// Registries holds the hosts the workspace gave the server credentials for, secrets left out.
	Registries RegistryAuth
}

// StaleTarget reports whether a target's data is out of date: its agent stopped
// sending heartbeats, or its last snapshot is older than three poll intervals
// (at least 15 minutes).
func StaleTarget(t store.Target, agentStale bool, now time.Time) bool {
	if t.LastSnapshotAt.IsZero() || Manual(t.Platform) {
		return false
	}
	limit := 3 * time.Duration(t.PollIntervalSeconds) * time.Second
	if limit < 15*time.Minute {
		limit = 15 * time.Minute
	}
	return agentStale || now.Sub(t.LastSnapshotAt) > limit
}

// DriftsAt returns the open drifts of a service in an environment, in every
// application when it splits by application.
func (o Overview) DriftsAt(serviceID, envID string) []store.Drift {
	return o.Drifts[serviceID+"|"+envID]
}

// DriftsIn returns the open drifts of a service within one application in an
// environment. A service that does not split by application drifts as a whole, so
// any app gets all its drifts.
func (o Overview) DriftsIn(serviceID, app, envID string) []store.Drift {
	if o.SplitApps[serviceID] {
		return o.AppDrifts[serviceID+"|"+app+"|"+envID]
	}
	return o.Drifts[serviceID+"|"+envID]
}

// DriftsOn is DriftsIn for one target: a drift whose older version runs on other targets of the environment only
// (its On names them) is theirs, and in targets that disagree only those not on the newest version are behind.
func (o Overview) DriftsOn(serviceID, app, envID, target string) []store.Drift {
	var out []store.Drift
	for _, d := range o.DriftsIn(serviceID, app, envID) {
		var det DriftDetail
		_ = json.Unmarshal(d.Detail, &det)
		switch {
		case len(det.On) > 0 && !slices.Contains(det.On, target):
			continue
		case d.Kind == "inconsistent" && onNewest(det.Targets, target):
			continue
		}
		out = append(out, d)
	}
	return out
}

// onNewest reports whether target runs the newest of the versions targets that disagree run.
func onNewest(targets map[string]string, target string) bool {
	mine, ok := targets[target]
	if !ok {
		return false
	}
	v, ok := ParseVersion(mine)
	if !ok {
		return false
	}
	for _, other := range targets {
		if o, ok := ParseVersion(other); ok && o.Compare(v) > 0 {
			return false
		}
	}
	return true
}

// LoadOverview reads the matrix, upstream state and open drifts of a workspace.
func LoadOverview(ctx context.Context, st *store.Store, sc store.Scope) (Overview, error) {
	return memoized(ctx, "overview "+sc.WorkspaceID, func() (Overview, error) { return sharedOverview(ctx, st, sc) })
}

// overviewTables are the tables the overview is read from: a kept overview is stale once one is written.
var overviewTables = []string{
	"services", "registry_credentials", "environments", "targets", "agents", "instances", "app_names", "tag_resolutions",
	"releases", "drifts",
}

// overviewCache keeps the overviews (see sharedBuilds); its stale targets depend on the time, so it is kept
// shorter.
var overviewCache = sharedBuilds[Overview]{ttl: 20 * time.Second, cheap: 250 * time.Millisecond, stale: time.Minute, rebuild: 10 * time.Second}

// sharedOverview is the overview reused across requests while its tables are unchanged: the matrix, the tiles,
// the favicon and the badges all start from it, and building it (the newest release of every service from all its
// tags) is the heaviest read of a page. It is shared: callers must not change it in place.
func sharedOverview(ctx context.Context, st *store.Store, sc store.Scope) (Overview, error) {
	return overviewCache.get(ctx, fmt.Sprintf("%p|%s", st, sc.WorkspaceID), st.Generations(overviewTables...)+fmt.Sprint(st.ReleasesGeneration()),
		func(ctx context.Context) (Overview, error) { return loadOverview(ctx, st, sc) })
}

func loadOverview(ctx context.Context, st *store.Store, sc store.Scope) (Overview, error) {
	o := Overview{
		Upstreams: map[string]Upstream{}, Drifts: map[string][]store.Drift{}, AppDrifts: map[string][]store.Drift{}, Policies: map[string]Policy{},
		Services: map[string]store.Service{}, Envs: map[string]store.Environment{}, CheckErrs: map[string]string{},
		Stale: map[string]time.Time{}, ReleaseURL: map[string]string{}, CheckedAt: map[string]time.Time{}, TagCount: map[string]int{},
		ReleaseSecurity:   map[string]string{},
		ReleaseBreaking:   map[string]string{},
		Released:          map[string][]string{},
		ReleaseSecurityAt: map[string]time.Time{},
		ReleaseAt:         map[string]map[string]time.Time{},
	}
	services, err := st.ListServices(ctx, sc)
	if err != nil {
		return o, err
	}
	creds, err := st.ListRegistryCredentials(ctx, sc)
	if err != nil {
		return o, err
	}
	o.Registries = RegistryAuth{}
	for _, c := range creds {
		o.Registries[c.Host] = registry.Credentials{}
	}
	envs, err := st.ListEnvironments(ctx, sc)
	if err != nil {
		return o, err
	}
	if o.Targets, err = st.ListTargets(ctx, sc); err != nil {
		return o, err
	}
	agents, err := st.ListAgents(ctx, sc)
	if err != nil {
		return o, err
	}
	agentStale := map[string]bool{}
	agentWhere := map[string]map[string]string{}
	for _, a := range agents {
		agentStale[a.ID] = !a.StaleSince.IsZero()
		agentWhere[a.ID] = a.Where
	}
	now := time.Now()
	o.Where = make(map[string]map[string]string, len(o.Targets))
	for _, t := range o.Targets {
		o.Where[t.ID] = TargetWhere(t, agentWhere[t.AgentID])
		if StaleTarget(t, agentStale[t.AgentID], now) {
			o.Stale[t.ID] = t.LastSnapshotAt
		}
	}
	active, err := st.ListActiveInstances(ctx, sc)
	if err != nil {
		return o, err
	}
	if active, err = namedInstances(ctx, st, sc, active, services); err != nil {
		return o, err
	}
	o.Matrix = BuildMatrix(services, envs, o.Targets, active)
	if o.Resolved, err = resolvedDigests(ctx, st, sc); err != nil {
		return o, err
	}
	applyResolutions(&o.Matrix, o.Resolved)
	o.SplitApps = splitApps(o.Matrix)
	o.Refs = References(o.Matrix, active)
	for _, s := range services {
		o.Services[s.ID] = s
	}
	for _, e := range envs {
		o.Envs[e.ID] = e
	}
	checks, err := st.UpstreamChecks(ctx, sc)
	if err != nil {
		return o, err
	}
	for id := range o.Refs {
		if msg := checks[id].Error; msg != "" {
			o.CheckErrs[id] = msg
		}
		o.CheckedAt[id] = checks[id].At
	}
	if err := loadUpstreams(ctx, st, sc, &o, nil); err != nil {
		return o, err
	}
	drifts, err := st.OpenDrifts(ctx, sc)
	if err != nil {
		return o, err
	}
	for _, d := range drifts {
		k := d.ServiceID + "|" + d.EnvironmentID
		o.Drifts[k] = append(o.Drifts[k], d)
		if d.App != "" {
			k = d.ServiceID + "|" + d.App + "|" + d.EnvironmentID
			o.AppDrifts[k] = append(o.AppDrifts[k], d)
		}
	}
	return o, nil
}

// SplitServices are the services split by application, by the matrix's rule from what runs: two applications run
// the service in one environment. Each application's upgrades, vulnerabilities and exposure are then its own line.
func SplitServices(active []store.Instance) map[string]bool {
	apps := map[[2]string]map[string]bool{}
	out := map[string]bool{}
	for _, in := range active {
		if !in.IsMain || in.ServiceID == "" || !in.RemovedAt.IsZero() {
			continue
		}
		k := [2]string{in.ServiceID, in.EnvironmentID}
		if apps[k] == nil {
			apps[k] = map[string]bool{}
		}
		apps[k][in.App] = true
		if len(apps[k]) > 1 {
			out[in.ServiceID] = true
		}
	}
	return out
}

// lineApp is the application an instance's line of a service is about: its own when the service is split, else none.
func lineApp(split map[string]bool, in store.Instance) string {
	if split[in.ServiceID] {
		return in.App
	}
	return ""
}

func splitApps(m Matrix) map[string]bool {
	out := map[string]bool{}
	for _, r := range m.Rows {
		if len(r.Parts) > 0 {
			out[r.Service.ID] = true
		}
	}
	return out
}

// loadUpstreams fills each referenced service's policy and newest acceptable release. With at, only releases
// out by then count: published by then when the date is known, else seen by Goliash by then.
func loadUpstreams(ctx context.Context, st *store.Store, sc store.Scope, o *Overview, at *time.Time) error {
	all, err := releasesByService(ctx, st, sc)
	if err != nil {
		return err
	}
	for id, ref := range o.Refs {
		p, _, _ := PolicyFor(o.Services[id], ref.Repo)
		o.Policies[id] = p
		releases := all[id]
		var tags []string
		for _, r := range releases {
			out := r.DiscoveredAt
			if !r.PublishedAt.IsZero() {
				out = r.PublishedAt
			}
			if at != nil && out.After(*at) {
				continue
			}
			tags = append(tags, r.Version)
			if o.ReleaseAt != nil {
				if o.ReleaseAt[id] == nil {
					o.ReleaseAt[id] = map[string]time.Time{}
				}
				o.ReleaseAt[id][r.Version] = out
			}
			if r.ChangelogURL != "" {
				o.ReleaseURL[id+"|"+r.Version] = r.ChangelogURL
			}
			if r.Security != "" && o.ReleaseSecurity != nil {
				o.ReleaseSecurity[id+"|"+r.Version] = r.Security
				if o.ReleaseSecurityAt != nil {
					o.ReleaseSecurityAt[id+"|"+r.Version] = r.DiscoveredAt
				}
			}
			if r.Breaking != "" && o.ReleaseBreaking != nil {
				o.ReleaseBreaking[id+"|"+r.Version] = r.Breaking
			}
		}
		if o.TagCount != nil {
			o.TagCount[id] = len(tags)
		}
		if o.Released != nil && StepNote(ref.Repo) != "" {
			o.Released[id] = tags
		}
		if len(tags) > 0 {
			o.Upstreams[id] = Latest(tags, ref.Tag, p)
		}
	}
	return nil
}

// releaseCacheTTL bounds how long a workspace's releases are reused; writes in this process drop them sooner.
const releaseCacheTTL = time.Minute

var releaseCache struct {
	sync.Mutex
	m map[string]cachedReleases
}

type cachedReleases struct {
	gen  uint64
	at   time.Time
	data map[string][]store.Release
}

// releasesByService is store.ReleasesByService, reused across page loads until releases change: the largest
// read of a matrix, and the same for a minute at a time.
func releasesByService(ctx context.Context, st *store.Store, sc store.Scope) (map[string][]store.Release, error) {
	gen := st.ReleasesGeneration()
	key := fmt.Sprintf("%p|%s", st, sc.WorkspaceID)
	releaseCache.Lock()
	c, ok := releaseCache.m[key]
	releaseCache.Unlock()
	if ok && c.gen == gen && time.Since(c.at) < releaseCacheTTL {
		return c.data, nil
	}
	data, err := st.ReleasesByService(ctx, sc)
	if err != nil {
		return nil, err
	}
	releaseCache.Lock()
	if releaseCache.m == nil {
		releaseCache.m = map[string]cachedReleases{}
	}
	releaseCache.m[key] = cachedReleases{gen: gen, at: time.Now(), data: data}
	releaseCache.Unlock()
	return data, nil
}
