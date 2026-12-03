// Copyright 2026 The Goliash Authors
// SPDX-License-Identifier: AGPL-3.0-only

package versions

import (
	"context"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/pipozzz/goliash/internal/registry"
	"github.com/pipozzz/goliash/internal/store"
)

// SBOMReader reads the package URLs of an image's SBOM attestation. registry.Client implements it.
type SBOMReader interface {
	ImageSBOM(ctx context.Context, repository, digest string, creds registry.Credentials) (registry.SBOM, error)
}

// VEXReader reads the OpenVEX statements attached to an image. registry.Client implements it.
type VEXReader interface {
	ImageVEX(ctx context.Context, repository, digest string, creds registry.Credentials) ([]registry.VEXStatement, error)
}

const (
	vexPerRun  = 20             // images whose VEX documents are read per run
	vexRefresh = 24 * time.Hour // publishers add statements as they look into new vulnerabilities
)

// hasVEX reports whether a registry lookup found a VEX document for the image.
func hasVEX(ev store.ImageEvidence) bool {
	for _, f := range ev.Found {
		if strings.HasSuffix(f, " vex") || f == "vex artifact" {
			return true
		}
	}
	return false
}

// readVEX reads the VEX documents of running images that have one, a few per run.
func (c *Checker) readVEX(ctx context.Context, sc store.Scope, keys map[string]bool, evidence map[string]store.ImageEvidence, auth RegistryAuth) error {
	reader, ok := c.tags.(VEXReader)
	if !ok {
		return nil
	}
	known, err := c.store.ListImageVEX(ctx, sc)
	if err != nil {
		return err
	}
	now, read := c.now(), 0
	for key := range keys {
		repo, digest, _ := strings.Cut(key, "@")
		if v, ok := known[key]; !hasVEX(evidence[key]) || !auth.Reads(repo) || (ok && now.Sub(v.FetchedAt) < vexRefresh) || read >= vexPerRun {
			continue
		}
		read++
		creds, _ := auth.For(repo)
		list, err := reader.ImageVEX(ctx, repo, digest, creds)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rec := store.ImageVEX{Repo: repo, Digest: digest, Statements: VEXStatements(list)}
		if err != nil {
			rec.Error = err.Error()
		}
		if err := c.store.SetImageVEX(ctx, sc, rec); err != nil {
			return err
		}
	}
	return nil
}

// VEXStatements converts a registry's statements for the store.
func VEXStatements(list []registry.VEXStatement) []store.VEXStatement {
	out := make([]store.VEXStatement, 0, len(list))
	for _, s := range list {
		out = append(out, store.VEXStatement(s))
	}
	return out
}

// PackageReader reads the operating system packages installed in an image, for an image without an SBOM.
// registry.Client implements it.
type PackageReader interface {
	ImagePackages(ctx context.Context, repository, digest string, creds registry.Credentials) (registry.SBOM, error)
}

// NeedsLicenses reports whether an SBOM was read before licenses were kept, and so is read once more for them.
func NeedsLicenses(b store.ImageSBOM) bool {
	return b.Error == "" && len(b.Purls) > 0 && !b.LicensesRead
}

// appPackagesFrom is when reading an image without an SBOM started to include the application's packages, not
// only the operating system's. Migrations that make every such image be read again set its read time before it.
var appPackagesFrom = time.Date(2026, 10, 29, 12, 0, 0, 0, time.UTC)

// NeedsAppPackages reports whether an image's packages were read from its package database before the application's
// packages were read too (or none were found then): it is read again, once.
func NeedsAppPackages(b store.ImageSBOM) bool {
	if b.Source == "packages" && !b.FetchedAt.IsZero() && b.FetchedAt.Before(appPackagesFrom) {
		return true
	}
	// Read before a Debian or Ubuntu package built from a source of another version (bsdutils 1:2.38.1 of
	// util-linux 2.38.1) named the source's version, which its advisories are compared with: read again, once.
	if b.Source == "packages" && !b.FetchedAt.IsZero() && b.FetchedAt.Before(sourceVersionsFrom) && hasDeb(b.Purls) {
		return true
	}
	// Read before the packages its Go executables link were kept: read again, once, so Go advisories about
	// packages none links leave its findings.
	return b.Source == "packages" && !b.GoLinkedRead && b.Error == "" && hasGo(b.Purls)
}

// sourceVersionsFrom is when Debian and Ubuntu packages started to name their source package's version.
var sourceVersionsFrom = time.Date(2026, 11, 11, 0, 0, 0, 0, time.UTC)

func hasDeb(purls []string) bool {
	for _, p := range purls {
		if strings.HasPrefix(p, "pkg:deb/") {
			return true
		}
	}
	return false
}

func hasGo(purls []string) bool {
	for _, p := range purls {
		if strings.HasPrefix(p, "pkg:golang/") {
			return true
		}
	}
	return false
}

const (
	sbomsPerRun    = 5              // SBOMs read per workspace and run
	packagesPerRun = 2              // images without an SBOM read for their packages per workspace and run (layers are big)
	sbomRetry      = 24 * time.Hour // after a failed or empty read; a read SBOM never changes, its digest does not
	osvTTL         = 24 * time.Hour // how long OSV's answer for a package is trusted
	osvPerRun      = 5000           // packages asked per workspace and run
	detailsPerRun  = 500            // vulnerability records read per run
	detailsRefresh = 7 * 24 * time.Hour
	distroRefresh  = 30 * 24 * time.Hour // Debian's and Ubuntu's records, which change date every day
	heavyPackage   = 200                 // vulnerabilities that make a package's records too heavy to read all
)

// CheckVulnerabilities reads the SBOMs of running images that have one, asks OSV which known vulnerabilities
// affect their packages, and keeps the records of those vulnerabilities.
func (c *Checker) CheckVulnerabilities(ctx context.Context, sc store.Scope) error {
	if err := c.refreshKEV(ctx); err != nil && ctx.Err() == nil {
		c.log.WarnContext(ctx, "known exploited vulnerabilities not refreshed", "err", err)
	}
	// The scores last, once this run has read its advisories: a CVE found now is scored now, not at the next run.
	defer func() {
		if err := c.refreshEPSS(ctx); err != nil && ctx.Err() == nil {
			c.log.WarnContext(ctx, "exploit prediction scores not refreshed", "err", err)
		}
	}()
	reader, ok := c.tags.(SBOMReader)
	if c.osv == nil || !ok {
		return nil
	}
	active, err := c.store.ListActiveInstances(ctx, sc)
	if err != nil {
		return err
	}
	evidence, err := c.store.ListImageEvidence(ctx, sc)
	if err != nil {
		return err
	}
	sboms, err := c.store.ListImageSBOMs(ctx, sc)
	if err != nil {
		return err
	}
	now := c.now()
	auth := c.registryAuth(ctx, sc)
	read, unpacked := 0, 0
	packages, _ := c.tags.(PackageReader)
	keys, hostKeys := map[string]bool{}, map[string]bool{}
	for _, in := range active {
		if in.CodeDigest != "" { // a .zip Lambda function: its agent sends the packages of its code
			keys[in.PackagesKey("")] = true
			if in.WorkloadKind == "host_os" {
				hostKeys[in.PackagesKey("")] = true
			}
			continue
		}
		if in.Digest == "" {
			continue
		}
		repo := ParseImage(in.Image).Repo()
		key := repo + "@" + in.Digest
		if keys[key] {
			continue
		}
		keys[key] = true
		b, have := sboms[key]
		ev, checked := evidence[key]
		if auth.Reads(repo) && checked && !ev.CheckedAt.IsZero() && ev.Error == "" && !ev.SBOM && packages != nil && unpacked < packagesPerRun &&
			(!have || (b.Source == "packages" && b.Error != "" && now.Sub(b.FetchedAt) >= sbomRetry) || NeedsAppPackages(b)) {
			// No SBOM: read the image's own package database and application manifests, so it is not a blind spot.
			unpacked++
			creds, _ := auth.For(repo)
			list, err := packages.ImagePackages(ctx, repo, in.Digest, creds)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			rec := store.ImageSBOM{Repo: repo, Digest: in.Digest, Purls: list.Purls, Source: "packages", GoLinked: list.GoLinked}
			if err != nil {
				rec.Error = err.Error()
			}
			if err := c.store.SetImageSBOM(ctx, sc, rec); err != nil {
				return err
			}
			sboms[key] = rec
			continue
		}
		if !auth.Reads(repo) || !ev.SBOM || (have && b.Source != "packages" && ((b.Error == "" && len(b.Purls) > 0 && !NeedsLicenses(b)) || now.Sub(b.FetchedAt) < sbomRetry)) || read >= sbomsPerRun {
			continue
		}
		read++
		creds, _ := auth.For(repo)
		sbom, err := reader.ImageSBOM(ctx, repo, in.Digest, creds)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rec := store.ImageSBOM{Repo: repo, Digest: in.Digest, Purls: sbom.Purls, Licenses: sbom.Licenses}
		if err != nil {
			rec.Error = err.Error()
		}
		if err := c.store.SetImageSBOM(ctx, sc, rec); err != nil {
			return err
		}
		sboms[key] = rec
	}

	// The packages of the bases' current builds that images were built on older builds of: which of an image's
	// vulnerabilities a rebuild on its base fixes. Read from the layers, as for an image without an SBOM.
	bases := map[string]bool{}
	for key := range keys {
		base, ok := RebuildBase(evidence[key])
		if !ok || bases[base] {
			continue
		}
		bases[base] = true
		repo, digest, _ := strings.Cut(base, "@")
		if b, have := sboms[base]; packages == nil || !auth.Reads(repo) || unpacked >= packagesPerRun ||
			(have && (b.Error == "" || now.Sub(b.FetchedAt) < sbomRetry)) {
			continue
		}
		unpacked++
		creds, _ := auth.For(repo)
		list, err := packages.ImagePackages(ctx, repo, digest, creds)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rec := store.ImageSBOM{Repo: repo, Digest: digest, Purls: list.Purls, Source: "packages", GoLinked: list.GoLinked}
		if err != nil {
			rec.Error = err.Error()
		}
		if err := c.store.SetImageSBOM(ctx, sc, rec); err != nil {
			return err
		}
		sboms[base] = rec
	}

	if err := c.readVEX(ctx, sc, keys, evidence, auth); err != nil {
		return err
	}

	// The images of the versions open upgrades move to, that run nowhere yet: what upgrading fixes.
	releases, err := c.readReleases(ctx, sc, active, auth, sboms)
	if err != nil {
		return err
	}

	// OSV, for the packages of running images whose answer is missing or old; not for the kernel packages that never
	// affect where they are (ignored), whose records only take room.
	onHost := map[string]bool{}
	for key := range hostKeys {
		for _, p := range sboms[key].Purls {
			onHost[p] = true
		}
	}
	var purls, ignored []string
	seen := map[string]bool{}
	for _, set := range []map[string]bool{keys, bases, releases} {
		for key := range set {
			for _, p := range sboms[key].Purls {
				if seen[p] {
					continue
				}
				seen[p] = true
				if neverAffects(purlName(p), onHost[p]) {
					ignored = append(ignored, p)
					continue
				}
				purls = append(purls, p)
			}
		}
	}
	sort.Strings(purls)
	if err := c.refreshDebianTracker(ctx, purls); err != nil && ctx.Err() == nil {
		c.log.WarnContext(ctx, "debian security tracker not read", "err", err)
	}
	known, err := c.store.PackageVulnsOf(ctx, purls)
	if err != nil {
		return err
	}
	var stale, amazon []string
	for _, p := range purls {
		if k, ok := known[p]; !ok || now.Sub(k.CheckedAt) >= osvTTL {
			if _, _, _, isAmazon := amazonPurl(p); isAmazon {
				amazon = append(amazon, p) // Amazon Linux's own advisories: OSV has none
				continue
			}
			stale = append(stale, p)
		}
	}
	if len(amazon) > 0 {
		answers, err := c.amazonLinuxVulns(ctx, amazon)
		if err != nil && ctx.Err() == nil {
			c.log.WarnContext(ctx, "amazon linux advisories not read", "err", err)
		}
		if len(answers) > 0 {
			if err := c.store.SetPackageVulns(ctx, answers); err != nil {
				return err
			}
		}
	}
	if len(stale) > osvPerRun {
		stale = stale[:osvPerRun]
	}
	if len(stale) > 0 {
		answers, err := c.osv.QueryBatch(ctx, stale)
		if err != nil {
			return err
		}
		// What a newer version of each fixes, for the packages with vulnerabilities: IDs, a fraction of the records.
		var withVulns []string
		for _, p := range stale {
			if len(answers[p]) > 0 {
				withVulns = append(withVulns, p)
			}
		}
		newest, err := c.osv.QueryNewest(ctx, withVulns)
		if err != nil {
			return err
		}
		for p, ids := range newest {
			answers[NewestKey(p)] = ids
		}
		if err := c.store.SetPackageVulns(ctx, answers); err != nil {
			return err
		}
		for p, ids := range answers {
			known[p] = store.PackageVulns{Purl: p, Vulns: ids, CheckedAt: now}
		}
	}
	if more, err := c.store.PackageVulnsOf(ctx, newestKeys(purls)); err == nil {
		maps.Copy(known, more)
	}
	// A package with too many vulnerabilities to read their records whose newest version was not asked about yet (its
	// answer older than the question): asked now, rather than at its next refresh, so its records are not read.
	var unasked []string
	for _, p := range purls {
		if len(known[p].Vulns) >= heavyPackage && known[NewestKey(p)].CheckedAt.IsZero() && newestAsked(p) {
			unasked = append(unasked, p)
		}
	}
	if len(unasked) > 0 {
		newest, err := c.osv.QueryNewest(ctx, unasked)
		if err != nil {
			return err
		}
		answers := map[string][]string{}
		for _, p := range unasked {
			answers[NewestKey(p)] = newest[p]
			known[NewestKey(p)] = store.PackageVulns{Purl: NewestKey(p), Vulns: newest[p], CheckedAt: now}
		}
		if err := c.store.SetPackageVulns(ctx, answers); err != nil {
			return err
		}
	}
	if old, err := c.store.PackageVulnsOf(ctx, ignored); err == nil {
		maps.Copy(known, old)
	}

	// The records of the vulnerabilities found, for their CVE aliases, summary and severity.
	records, err := recordsOf(ctx, c.store, known)
	if err != nil {
		return err
	}
	kev, _, _ := c.store.KnownExploited(ctx)
	// fixAppeared lists the records that say no version fixes a package, where OSV now answers that a newer one
	// does: read again, for the version.
	fixAppeared := map[string]bool{}
	for _, p := range purls {
		nk, ok := known[NewestKey(p)]
		if !ok {
			continue
		}
		still := map[string]bool{}
		for _, id := range nk.Vulns {
			still[id] = true
		}
		for _, id := range known[p].Vulns {
			if r, ok := records[id]; ok && !still[id] && len(fixesFor(p, r.Fixes)) == 0 {
				fixAppeared[id] = true
			}
		}
	}
	fresh := func(id string) bool {
		r, ok := records[id]
		if !ok || r.Fixes == nil || fixAppeared[id] {
			return false
		}
		if distroRecord(id) && !strings.HasPrefix(id, "GO-") {
			// Debian and Ubuntu publish their records again every day, changed or not: a record is read again when
			// a fix appears (above), when Goliash reads more of it, or after a month.
			return now.Sub(r.FetchedAt) < distroRefresh && slices.Contains(r.Fixes[fixesFormat], fixesFormatNow)
		}
		// Kept until it is a week old, or OSV says it changed since (a fix added).
		return now.Sub(r.FetchedAt) < detailsRefresh && !c.osv.Modified(id).After(r.FetchedAt) &&
			(slices.Contains(r.Fixes[fixesFormat], fixesFormatNow) || !distroRecord(id))
	}
	// Which records to read, the most useful first: those exploited in the wild, then those of packages with few
	// vulnerabilities. A Linux kernel has thousands, each record listing every build of every kernel (gigabytes):
	// its records are read only when exploited, and a newer version's answer says which have a fix.
	type want struct {
		id   string
		rank int
	}
	var wants []want
	rank := map[string]int{}
	for _, p := range purls {
		n := len(known[p].Vulns)
		perCVE := perCVERecords(known[p].Vulns)
		for _, id := range known[p].Vulns {
			if strings.HasPrefix(id, "ALAS") || fresh(id) || perCVE && distroNotice(id) { // Amazon Linux's advisories come with their packages; a notice is not used where per-CVE records are
				continue
			}
			r := n
			if _, ok := kev[CVEOf(id)]; ok {
				r = 0
			} else if n >= heavyPackage && known[NewestKey(p)].CheckedAt.After(time.Time{}) {
				continue // the newest version's answer stands in for its records
			}
			if old, ok := rank[id]; !ok || r < old {
				if !ok {
					wants = append(wants, want{id: id})
				}
				rank[id] = r
			}
		}
	}
	// Records an older Goliash read of such a package (a kernel's thousands) are forgotten: every report reads the
	// whole table, and on a small server that is the disk read again and again.
	drop := unusedRecords(purls, ignored, known, records, kev)
	if err := c.store.DeleteVulns(ctx, drop); err != nil {
		return err
	}
	for i := range wants {
		wants[i].rank = rank[wants[i].id]
	}
	sort.SliceStable(wants, func(i, j int) bool { return wants[i].rank < wants[j].rank })
	for i, w := range wants {
		if i >= detailsPerRun {
			break
		}
		v, err := c.osv.Vuln(ctx, w.id)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		}
		if err := c.store.SetVuln(ctx, store.Vuln{ID: v.ID, Aliases: v.Aliases, Summary: v.Summary, Severity: v.Severity, Fixes: v.Fixes}); err != nil {
			return err
		}
	}
	return nil
}

// unusedRecords are the records kept that no package needs: those of vulnerabilities only packages with too many to
// read have (a kernel), the newest version's answer standing in for them, or ignored packages (kernel packages that
// never affect where they are). Kept: those exploited in the wild, and those another package has.
func unusedRecords(purls, ignored []string, known map[string]store.PackageVulns, records map[string]store.Vuln, kev map[string]store.Exploited) []string {
	heavy := func(p string) bool {
		return len(known[p].Vulns) >= heavyPackage && !known[NewestKey(p)].CheckedAt.IsZero()
	}
	light := map[string]bool{} // what packages whose records are read have
	var candidates []string
	for _, p := range purls {
		if heavy(p) {
			candidates = append(candidates, p)
			continue
		}
		for _, id := range known[p].Vulns {
			light[id] = true
		}
	}
	candidates = append(candidates, ignored...)
	var drop []string
	dropped := map[string]bool{}
	for _, p := range candidates {
		for _, id := range known[p].Vulns {
			_, kept := records[id]
			_, exploited := kev[CVEOf(id)]
			if kept && !exploited && !light[id] && !dropped[id] {
				dropped[id] = true
				drop = append(drop, id)
			}
		}
	}
	return drop
}

// newestKeys are the keys of the newest versions' answers of packages.
func newestKeys(purls []string) []string {
	out := make([]string, 0, len(purls))
	for _, p := range purls {
		out = append(out, NewestKey(p))
	}
	return out
}

// Affected is one running image a vulnerability is in.
type Affected struct {
	// Host is a server's own package, from its package database: its kernel packages are the kernel it runs.
	// Server names that server (its target).
	Host     bool
	Server   string
	ServerID string // the server's target ID
	// GoUnlinked names the Go packages with the vulnerable code when none of the image's Go executables links any
	// of them (net/http, for a program without it): the advisory does not concern the image.
	GoUnlinked                   string
	Service, Env, Image, Package string
	Fix                          string // the version of the package that fixes it, when known
	// FixNewer says a newer version of the package fixes it, by OSV's answer for the newest one, when the record
	// that would say which version was not read (a Linux kernel's weigh gigabytes).
	FixNewer                 bool
	ServiceID, EnvironmentID string
	App                      string    // the application, when the service is split by application
	Since                    time.Time // since when the image has run there (its earliest target)
	Exposed                  []string  // how it can be reached from outside its cluster or host, if it can
	// Mitigation is what was done there instead of an upgrade, for an exploited vulnerability with no fix.
	Mitigation *store.Mitigation
	// Upstream is what NVD says of the product upstream, when the distribution's advisory has no fix.
	Upstream *UpstreamFix
	// VEX is what the image's publisher says of it, when its VEX document has a statement.
	VEX *store.VEXStatement
	// Distro is what the distribution's security tracker says when OSV may lag behind it: DistroNotAffected
	// (the release never had the vulnerable code) or DistroUndetermined (not assessed yet).
	Distro string
	// Newer is a newer release of the image's distribution that fixes it, when its own has no fix; Current names
	// the image's own release (Debian 12 (bookworm)).
	Newer   *NewerRelease
	Current string
	// Rebuild is the base (node:22-alpine) whose current build no longer has it: the image was built on an older
	// build of its base, and rebuilding it with --pull fixes it, with no change to the Dockerfile.
	Rebuild string
	// EOLOS names the image's operating system release when the package comes from it and it is past its end of
	// life ("Debian 11 (bullseye)"): no fix will come for that release, a base on a supported one is the remedy.
	EOLOS string
}

// VulnFinding is one vulnerability (its CVE when it has one) and the running images it is in.
type VulnFinding struct {
	Key      string   // the CVE, else the advisory ID
	IDs      []string // every advisory that names it (DEBIAN-CVE-…, DSA-…, GHSA-…)
	Aliases  []string // every CVE those advisories name
	Summary  string
	Severity string
	Affected []Affected
	// Exploited is set when CISA lists the CVE as exploited in the wild.
	Exploited *store.Exploited
	// EPSS is FIRST's prediction that the CVE is exploited in the next 30 days, when it has one (the highest of the
	// CVEs the advisories name).
	EPSS    *store.EPSS
	Fixable bool      // a fixed version exists for at least one affected package
	Since   time.Time // since when it has run: the earliest of its affected images
}

// Likely reports whether the vulnerability is likely to be exploited soon: FIRST's prediction is at least
// LikelyEPSS. One CISA already lists as exploited is more than likely: see Exploited.
func (f VulnFinding) Likely() bool { return f.EPSS != nil && f.EPSS.Score >= LikelyEPSS }

// NoFix reports whether the vulnerability is exploited in the wild and no affected package has a fixed version:
// something other than an upgrade has to keep it from being used, a mitigation.
func (f VulnFinding) NoFix() bool { return f.Exploited != nil && !f.Fixable }

// Unmitigated are the places where a vulnerability with no fix runs without a mitigation.
func (f VulnFinding) Unmitigated() []Affected {
	if !f.NoFix() {
		return nil
	}
	var out []Affected
	seen := map[string]bool{}
	for _, a := range f.Affected {
		k := a.ServiceID + "|" + a.EnvironmentID
		if a.Mitigation == nil && !seen[k] {
			seen[k] = true
			out = append(out, a)
		}
	}
	return out
}

// MitigateBy is the date a mitigation is due for a vulnerability with no fix: the remediation deadline for an
// exploited vulnerability, from when CISA listed it while it ran (or it started running); zero without a deadline.
func (f VulnFinding) MitigateBy(days int) time.Time {
	if !f.NoFix() || days <= 0 {
		return time.Time{}
	}
	from := f.Since
	if added, err := time.Parse(time.DateOnly, f.Exploited.DateAdded); err == nil && added.After(from) {
		from = added
	}
	if from.IsZero() {
		return time.Time{}
	}
	return from.AddDate(0, 0, days)
}

// IsExposed reports whether an image with the vulnerability can be reached from outside its cluster or host.
func (f VulnFinding) IsExposed() bool {
	for _, a := range f.Affected {
		if len(a.Exposed) > 0 {
			return true
		}
	}
	return false
}

// DueDate is the date CISA set for fixing an exploited vulnerability (BOD 22-01); zero when none is set.
func (f VulnFinding) DueDate() time.Time {
	if f.Exploited == nil || f.Exploited.DueDate == "" {
		return time.Time{}
	}
	d, err := time.Parse("2006-01-02", f.Exploited.DueDate)
	if err != nil {
		return time.Time{}
	}
	return d
}

// PastDue tells whether CISA's due date for an exploited vulnerability has passed while it still runs.
func (f VulnFinding) PastDue(now time.Time) bool {
	d := f.DueDate()
	return !d.IsZero() && now.After(d.AddDate(0, 0, 1))
}

// DaysRunning is how many whole days the vulnerability has run in the report's scope.
func (f VulnFinding) DaysRunning(now time.Time) int {
	if f.Since.IsZero() {
		return 0
	}
	return int(now.Sub(f.Since).Hours() / 24)
}

// VulnReport is what the SBOMs and OSV say about the running images.
type VulnReport struct {
	Findings []VulnFinding
	Images   int // running images with a digest
	WithSBOM int // of them, with an SBOM read (or their package database, FromPackages)
	// FromPackages counts the images without an SBOM whose system packages Goliash read from the image itself.
	FromPackages int
	// Blind are the running images whose packages are not known at all: their vulnerabilities are not either.
	Blind []BlindImage
	// Unsupported are the running images on a distribution release past its security support, or on one OSV has no
	// advisories for (Amazon Linux, Fedora): OSV's data for it
	// stops with that support, so its count is too low.
	Unsupported []BlindImage
	Packages    int // distinct packages in those SBOMs
	Unasked     int // packages OSV has not answered for yet
	Pending     int // advisories whose record (and so their CVE) is not read yet: an answer may be incomplete
	Exploited   int // findings CISA lists as exploited in the wild
	Likely      int // findings not (yet) listed as exploited that FIRST predicts likely to be: EPSS at least LikelyEPSS
	Fixable     int // findings with a fixed version for an affected package
	PastDue     int // exploited findings still running after CISA's due date
	// NotAffected are the vulnerabilities left out of Findings for a service: people said they do not affect it,
	// or upstream's version ranges show the version that runs is past the fix.
	NotAffected []NotAffected
}

// NotAffected is a vulnerability left out for a service, and why: an exception people recorded, or Goliash's Auto.
type NotAffected struct {
	Key, Service, ServiceID, Package string
	Exception                        store.VulnException // zero when Goliash left it out itself
	Auto                             string              // why Goliash left it out: upstream fixed it, or a kernel package
}

// BlindImage is a running image whose packages Goliash does not know, and why.
type BlindImage struct {
	Image, Service, Environment string
	Source                      string // the service's source repository, for how to add an SBOM to its build
	Why                         string
}

// LoadVulnReport builds the report for the running images, envID limiting it to one environment ("" for all).
func LoadVulnReport(ctx context.Context, st *store.Store, sc store.Scope, envID string) (VulnReport, error) {
	return memoized(ctx, "vulns "+sc.WorkspaceID+" "+envID, func() (VulnReport, error) { return sharedVulnReport(ctx, st, sc, envID) })
}

// vulnTables are the tables the vulnerability report is read from: a kept report is stale once one is written.
var vulnTables = []string{
	"instances", "services", "environments", "image_sboms", "osv_packages", "osv_vulns", "known_exploited", "mitigations",
	"vuln_exceptions", "upstream_cves", "product_releases", "image_vex", "product_vulns", "image_evidence", "tag_resolutions", "distro_statuses",
}

// vulnCache keeps the reports (see sharedBuilds).
var vulnCache = sharedBuilds[VulnReport]{ttl: time.Minute, cheap: 250 * time.Millisecond, stale: 5 * time.Minute, rebuild: 15 * time.Second}

// sharedVulnReport is the report reused across requests while its tables are unchanged: every page marks
// exploited vulnerabilities, and building it goes through every package of every image. It is shared: callers
// must not change it in place.
func sharedVulnReport(ctx context.Context, st *store.Store, sc store.Scope, envID string) (VulnReport, error) {
	return vulnCache.get(ctx, fmt.Sprintf("%p|%s|%s", st, sc.WorkspaceID, envID), st.Generations(vulnTables...),
		func(ctx context.Context) (VulnReport, error) { return loadVulnReport(ctx, st, sc, envID) })
}

func loadVulnReport(ctx context.Context, st *store.Store, sc store.Scope, envID string) (VulnReport, error) {
	var r VulnReport
	active, err := st.ListActiveInstances(ctx, sc)
	if err != nil {
		return r, err
	}
	sboms, err := st.ListImageSBOMs(ctx, sc)
	if err != nil {
		return r, err
	}
	services, err := st.ListServices(ctx, sc)
	if err != nil {
		return r, err
	}
	envs, err := st.ListEnvironments(ctx, sc)
	if err != nil {
		return r, err
	}
	svcName, envName, svcSource := map[string]string{}, map[string]string{}, map[string]string{}
	for _, s := range services {
		svcName[s.ID], svcSource[s.ID] = s.Name, s.SourceURL
	}
	for _, e := range envs {
		envName[e.ID] = e.Name
	}
	vex, err := st.ListImageVEX(ctx, sc)
	if err != nil {
		return r, err
	}
	evidence, err := st.ListImageEvidence(ctx, sc)
	if err != nil {
		return r, err
	}
	distroStatuses, _, err := st.DistroStatuses(ctx, "Debian")
	if err != nil {
		return r, err
	}
	type use struct {
		service, env, image, serviceID, envID, key, app string
		since                                           time.Time
		exposed                                         []string
		host                                            bool   // a server's own packages: its kernel is the one it runs
		server, serverID                                string // and its name and target
	}
	serverName := map[string]string{}
	if ts, err := st.ListTargets(ctx, sc); err == nil {
		for _, t := range ts {
			if t.Platform == "host" {
				serverName[t.ID] = t.Name
			}
		}
	}
	byPurl := map[string][]use{}
	images := map[string]bool{}
	split := SplitServices(active)
	for _, in := range active {
		key := in.PackagesKey(ParseImage(in.Image).Repo())
		if key == "" || (envID != "" && in.EnvironmentID != envID) {
			continue
		}
		if !images[key] {
			images[key] = true
			if Managed(ParseImage(in.Image).Repo()) {
				// A managed service's engine (RDS, ElastiCache, EKS…): AWS runs and patches it, there is no image to
				// read or SBOM to add; its CVEs are looked up by engine version (product findings).
				continue
			}
			r.Images++
			b := sboms[key]
			switch {
			case len(b.Purls) > 0:
				r.WithSBOM++
				if b.Source == "packages" {
					r.FromPackages++
				}
				if why := undercounted(b.Purls); why != "" {
					name := svcName[in.ServiceID]
					if name == "" {
						name = in.WorkloadName
					}
					r.Unsupported = append(r.Unsupported, BlindImage{
						Image: in.Image, Service: name, Environment: envName[in.EnvironmentID], Source: svcSource[in.ServiceID],
						Why: why,
					})
				}
			default:
				name := svcName[in.ServiceID]
				if name == "" {
					name = in.WorkloadName
				}
				why := blindWhy(b)
				switch {
				case in.WorkloadKind == "host_os":
					why = hostBlindWhy(b)
				case in.CodeDigest != "":
					why = codeBlindWhy(b)
				case LambdaRuntime(ParseImage(in.Image).Repo()) != "":
					// A .zip function, named by its runtime's AWS base image: the server reads no image for it.
					why = "a .zip function: its agent sends the packages of its code (GOLIASH_LAMBDA_CODE, on by default), and has not yet"
				}
				r.Blind = append(r.Blind, BlindImage{Image: in.Image, Service: name, Environment: envName[in.EnvironmentID], Source: svcSource[in.ServiceID], Why: why})
			}
		}
		name := svcName[in.ServiceID]
		if name == "" {
			name = in.WorkloadName
		}
		for _, p := range sboms[key].Purls {
			byPurl[p] = append(byPurl[p], use{name, envName[in.EnvironmentID], in.Image, in.ServiceID, in.EnvironmentID, key, lineApp(split, in), in.FirstSeenAt, in.Exposed, in.WorkloadKind == "host_os", serverName[in.TargetID], in.TargetID})
		}
	}
	purls := make([]string, 0, len(byPurl))
	for p := range byPurl {
		purls = append(purls, p)
	}
	r.Packages = len(purls)
	pv, err := st.PackageVulnsOf(ctx, purls)
	if err != nil {
		return r, err
	}
	r.Unasked = len(purls) - len(pv)
	// What the newest version of each package still has: an advisory missing there is fixed by a newer version,
	// even when its record (too heavy, for a kernel) was not read for which.
	stillNewest := map[string]map[string]bool{}
	if nv, err := st.PackageVulnsOf(ctx, newestKeys(purls)); err == nil {
		for _, p := range purls {
			if k, ok := nv[NewestKey(p)]; ok {
				stillNewest[p] = map[string]bool{}
				for _, id := range k.Vulns {
					stillNewest[p][id] = true
				}
			}
		}
	}
	records, err := recordsOf(ctx, st, pv)
	if err != nil {
		return r, err
	}
	kev, _, err := st.KnownExploited(ctx)
	if err != nil {
		return r, err
	}
	epss, err := st.EPSSScores(ctx)
	if err != nil {
		return r, err
	}
	rebuilds, err := rebuildBases(ctx, st, images, evidence, sboms, records)
	if err != nil {
		return r, err
	}
	findings := map[string]*VulnFinding{}
	where := affectedIndex{}
	pending := map[string]bool{}
	eolMemo := map[ImageOS]string{}
	for p, k := range pv {
		perCVE := perCVERecords(k.Vulns)
		for _, id := range k.Vulns {
			if perCVE && distroNotice(id) {
				continue // the package's own record of each CVE says it; the notice would join them into one
			}
			rec, have := records[id]
			if !have && CVEOf(id) == "" {
				pending[id] = true
			}
			key := CVEOf(id)
			for _, a := range rec.Aliases {
				if key == "" {
					key = CVEOf(a)
				}
			}
			if key == "" {
				key = id
			}
			f := findings[key]
			if f == nil {
				f = &VulnFinding{Key: key}
				findings[key] = f
			}
			if !contains(f.IDs, id) {
				f.IDs = append(f.IDs, id)
			}
			for _, a := range append([]string{id}, rec.Aliases...) {
				if c := CVEOf(a); c != "" && !contains(f.Aliases, c) {
					f.Aliases = append(f.Aliases, c)
				}
			}
			if f.Summary == "" {
				f.Summary = rec.Summary
			}
			if severityRank(rec.Severity) > severityRank(f.Severity) {
				f.Severity = rec.Severity
			}
			fix := chooseFix(advisoryVersion(p), fixesFor(p, rec.Fixes))
			var newer *NewerRelease // once a package and advisory, not once an image that has them
			current := ""
			if fix == "" {
				if n, cur, ok := newerReleaseFix(p, rec.Fixes); ok {
					newer, current = &n, cur
				}
			}
			ids := append([]string{id}, f.Aliases...)
			distro := distroStatus(distroStatuses, p, ids)
			if m := minorFor(p, rec.Fixes); m != "" && (distro == "" || distro == DistroUndetermined) {
				distro = m // the distribution's own record says it plans no update: OSV has it before the tracker
			}
			fixNewer := false
			if still, ok := stillNewest[p]; ok && fix == "" && !still[id] {
				fixNewer = true // OSV: the newest version no longer has it
			}
			eolOS := ""
			if fix == "" && !fixNewer {
				eolOS = eolOSOf(ctx, p, eolMemo)
			}
			imports := importsFor(p, rec.Fixes)
			for _, u := range byPurl[p] {
				a := Affected{Service: u.service, Env: u.env, Image: u.image, Package: purlName(p), Fix: fix, ServiceID: u.serviceID, EnvironmentID: u.envID, App: u.app, Since: u.since, Exposed: u.exposed}
				a.GoUnlinked = unlinked(imports, sboms[u.key].GoLinked)
				a.Host, a.Server = u.host, u.server
				if u.host {
					a.ServerID = u.serverID
				}
				a.VEX = vexFor(vex[u.key].Statements, ids, p)
				a.Distro = distro
				a.Newer, a.Current = newer, current
				a.EOLOS = eolOS
				a.FixNewer = fixNewer
				a.Rebuild = rebuilds[u.key].fixes(p, ids)
				if i := where.index(f, a); i >= 0 {
					f.Affected[i].FixNewer = f.Affected[i].FixNewer || fixNewer
					if f.Affected[i].Rebuild == "" {
						f.Affected[i].Rebuild = a.Rebuild
					}
					if f.Affected[i].Fix == "" {
						f.Affected[i].Fix = fix
					}
					if f.Affected[i].VEX == nil {
						f.Affected[i].VEX = a.VEX
					}
					if a.GoUnlinked == "" { // one image that links it keeps the finding
						f.Affected[i].GoUnlinked = ""
					}
					if f.Affected[i].Distro == "" {
						f.Affected[i].Distro = a.Distro
					}
					if f.Affected[i].EOLOS == "" && f.Affected[i].Fix == "" {
						f.Affected[i].EOLOS = a.EOLOS
					}
					if f.Affected[i].Newer == nil && f.Affected[i].Fix == "" {
						f.Affected[i].Newer, f.Affected[i].Current = a.Newer, a.Current
					}
					f.Affected[i].Exposed = union(f.Affected[i].Exposed, u.exposed)
					if !u.since.IsZero() && (f.Affected[i].Since.IsZero() || u.since.Before(f.Affected[i].Since)) {
						f.Affected[i].Since = u.since
					}
				} else {
					where.add(f, a)
				}
			}
		}
	}
	r.Pending = len(pending)
	if err := addProductFindings(ctx, st, sc, active, services, envName, envID, findings); err != nil {
		return r, err
	}
	mitigations, err := st.ListOpenMitigations(ctx, sc)
	if err != nil {
		return r, err
	}
	exceptions, err := st.ListOpenVulnExceptions(ctx, sc)
	if err != nil {
		return r, err
	}
	if upstream, err := st.ListUpstreamCVEs(ctx); err == nil {
		releases, _ := st.ListProductReleases(ctx)
		addUpstreamFixes(upstream, releases, findings)
	}
	// What people said does not affect a service goes, what upstream fixed before the version that runs, and the
	// kernel's packages: from the finding, and the finding when nothing is left.
	listed := map[string]bool{} // not affected entries already listed: a set, not a search through the list
	for key, f := range findings {
		kept := f.Affected[:0]
		for _, a := range f.Affected {
			if why := autoNotAffected(a); why != "" {
				if k := f.Key + "|" + a.ServiceID + "|" + a.Package; !listed[k] {
					listed[k] = true
					r.NotAffected = append(r.NotAffected, NotAffected{Key: f.Key, Service: a.Service, ServiceID: a.ServiceID, Package: a.Package, Auto: why})
				}
				continue
			}
			i := slices.IndexFunc(exceptions, func(e store.VulnException) bool {
				return e.ServiceID == a.ServiceID && (e.CVE == f.Key || slices.Contains(f.Aliases, e.CVE))
			})
			if i < 0 {
				kept = append(kept, a)
				continue
			}
			if k := f.Key + "|exception|" + exceptions[i].ID; !listed[k] {
				listed[k] = true
				r.NotAffected = append(r.NotAffected, NotAffected{Key: f.Key, Service: a.Service, ServiceID: a.ServiceID, Package: a.Package, Exception: exceptions[i]})
			}
		}
		f.Affected = kept
		if len(f.Affected) == 0 {
			delete(findings, key)
		}
	}
	for _, f := range findings {
		sort.Strings(f.IDs)
		sort.Strings(f.Aliases)
		for _, c := range append([]string{f.Key}, f.Aliases...) {
			if e, ok := kev[c]; ok {
				f.Exploited = &e
				break
			}
		}
		for _, c := range append([]string{f.Key}, f.Aliases...) {
			if e, ok := epss[c]; ok && (f.EPSS == nil || e.Score > f.EPSS.Score) {
				f.EPSS = &e
			}
		}
		for i := range f.Affected {
			a := &f.Affected[i]
			for j := range mitigations {
				m := &mitigations[j]
				if m.ServiceID == a.ServiceID && m.EnvironmentID == a.EnvironmentID && (m.CVE == f.Key || slices.Contains(f.Aliases, m.CVE)) {
					a.Mitigation = m
				}
			}
			f.Fixable = f.Fixable || a.Fix != "" || a.FixNewer || a.Newer != nil || a.Rebuild != "" || (a.Upstream != nil && a.Upstream.Affected)
			if !a.Since.IsZero() && (f.Since.IsZero() || a.Since.Before(f.Since)) {
				f.Since = a.Since
			}
		}
		if f.Exploited != nil {
			r.Exploited++
		} else if f.Likely() {
			r.Likely++
		}
		if f.PastDue(time.Now()) {
			r.PastDue++
		}
		if f.Fixable {
			r.Fixable++
		}
		r.Findings = append(r.Findings, *f)
	}
	sort.Slice(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if (a.Exploited != nil) != (b.Exploited != nil) {
			return a.Exploited != nil
		}
		if a.Likely() != b.Likely() { // then what FIRST predicts is exploited next
			return a.Likely()
		}
		if a.IsExposed() != b.IsExposed() { // reachable from outside first
			return a.IsExposed()
		}
		if severityRank(a.Severity) != severityRank(b.Severity) {
			return severityRank(a.Severity) > severityRank(b.Severity)
		}
		if len(a.Affected) != len(b.Affected) {
			return len(a.Affected) > len(b.Affected)
		}
		return a.Key > b.Key // newest CVEs first
	})
	return r, nil
}

// baseBuild is the current build of an image's base, as a rebuild with --pull would use it: its packages by name,
// and what OSV says of them.
type baseBuild struct {
	name    string            // node:22-alpine
	purls   map[string]string // package name -> its package URL in the base
	vulns   map[string]store.PackageVulns
	records map[string]store.Vuln // for the CVEs an advisory names
}

// rebuildBases finds, for each running image built on an older build of its base, the base's current build, when
// its packages are read and asked about.
func rebuildBases(ctx context.Context, st *store.Store, images map[string]bool, evidence map[string]store.ImageEvidence, sboms map[string]store.ImageSBOM,
	records map[string]store.Vuln,
) (map[string]*baseBuild, error) {
	out := map[string]*baseBuild{}
	builds := map[string]*baseBuild{}
	var purls []string
	for key := range images {
		base, ok := RebuildBase(evidence[key])
		if !ok || len(sboms[base].Purls) == 0 {
			continue
		}
		b := builds[base]
		if b == nil {
			b = &baseBuild{name: ShortImage(evidence[key].BaseImage), purls: map[string]string{}}
			for _, p := range sboms[base].Purls {
				name, _, _ := strings.Cut(purlName(p), " ")
				b.purls[name] = p
				purls = append(purls, p)
			}
			builds[base] = b
		}
		out[key] = b
	}
	if len(purls) == 0 {
		return out, nil
	}
	vulns, err := st.PackageVulnsOf(ctx, purls)
	if err != nil {
		return nil, err
	}
	// The records of the bases' vulnerabilities the report did not read for the images: read now, into its map.
	var missing []string
	for _, k := range vulns {
		for _, id := range k.Vulns {
			if _, ok := records[id]; !ok {
				missing = append(missing, id)
			}
		}
	}
	more, err := st.VulnsOf(ctx, missing)
	if err != nil {
		return nil, err
	}
	maps.Copy(records, more)
	for _, b := range builds {
		b.vulns, b.records = vulns, records
	}
	return out, nil
}

// fixes names the base when its current build has package p at another version without the vulnerability ids
// (an advisory and the CVEs it names) name: "" when the image has no such base, the package is not the base's (the image added it), or OSV has not
// answered for the base's version yet.
func (b *baseBuild) fixes(p string, ids []string) string {
	if b == nil {
		return ""
	}
	name, _, _ := strings.Cut(purlName(p), " ")
	bp, ok := b.purls[name]
	if !ok || purlVersion(bp) == purlVersion(p) {
		return ""
	}
	k, asked := b.vulns[bp]
	if !asked {
		return ""
	}
	for _, id := range k.Vulns { // the same vulnerability, under this advisory or another naming its CVE
		for _, a := range append([]string{id}, b.records[id].Aliases...) {
			if slices.Contains(ids, a) || (CVEOf(a) != "" && slices.Contains(ids, CVEOf(a))) {
				return ""
			}
		}
	}
	return b.name
}

// PackageLabel is how the vulnerability report names a package: its name and version, "openssl 3.0.2-0ubuntu1.12".
func PackageLabel(p string) string { return purlName(p) }

// purlName is a package URL as people read it: openssl 3.0.11-1~deb12u2.
func purlName(p string) string {
	p = strings.SplitN(p, "?", 2)[0]
	if i := strings.LastIndex(p, "/"); i >= 0 {
		p = p[i+1:]
	}
	return strings.Replace(p, "@", " ", 1)
}

func severityRank(s string) int {
	return map[string]int{"LOW": 1, "MODERATE": 2, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}[strings.ToUpper(s)]
}

// affectedIndex finds an affected image in a finding by service, environment, image and package without searching
// its list: a vulnerability in a package every image has is in hundreds of them.
type affectedIndex map[*VulnFinding]map[string]int

func affectedKey(a Affected) string {
	return a.Service + "\x00" + a.App + "\x00" + a.Env + "\x00" + a.Image + "\x00" + a.Package
}

func (x affectedIndex) index(f *VulnFinding, a Affected) int {
	if i, ok := x[f][affectedKey(a)]; ok {
		return i
	}
	return -1
}

func (x affectedIndex) add(f *VulnFinding, a Affected) {
	if x[f] == nil {
		x[f] = map[string]int{}
	}
	x[f][affectedKey(a)] = len(f.Affected)
	f.Affected = append(f.Affected, a)
}

// indexAffected finds the same service, environment, image and package in list, fix aside.
func indexAffected(list []Affected, a Affected) int {
	for i, x := range list {
		if x.Service == a.Service && x.Env == a.Env && x.Image == a.Image && x.Package == a.Package {
			return i
		}
	}
	return -1
}

// advisoryVersion is the version a package's advisories speak of: its source package's version where it is
// filed under its source package (telnet 0.17+2.5-3ubuntu4.2 is built from inetutils 2:2.5-3ubuntu4.2).
func advisoryVersion(p string) string {
	if qs := osvQueries(p); len(qs) > 0 && qs[0].Version != "" {
		return qs[0].Version
	}
	return purlVersion(p)
}

// purlVersion is the version of a package URL.
func purlVersion(p string) string {
	p = strings.SplitN(p, "?", 2)[0]
	_, v, _ := strings.Cut(p[strings.LastIndex(p, "/")+1:], "@")
	if u, err := url.PathUnescape(v); err == nil {
		v = u
	}
	return v
}

// chooseFix picks the version to move to among those that fix an advisory: the lowest above the running
// one (log4j 2.14.1 -> 2.15.0, not the 2.12.2 of an older branch); none when every fix is below it (2.12.2 alone
// for 2.14.1 would be a downgrade); the last listed when the versions do not compare.
func chooseFix(running string, fixes []string) string {
	if len(fixes) == 0 {
		return ""
	}
	cur, ok := ParseVersion(running)
	if !ok {
		return fixes[len(fixes)-1]
	}
	best, found, unsure := "", false, false
	var low Version
	for _, f := range fixes {
		v, ok := ParseVersion(f)
		if !ok || v.Compare(cur) == 0 {
			unsure = true // unreadable, or equal as read (2.35-0ubuntu3.6 and 2.35-0ubuntu3.8): not known to be lower
			continue
		}
		if v.Compare(cur) < 0 {
			continue
		}
		if !found || v.Compare(low) < 0 {
			best, low, found = f, v, true
		}
	}
	switch {
	case found:
		return best
	case unsure:
		return fixes[len(fixes)-1]
	}
	return "" // every fix is of an older branch: none to move to, not a downgrade to recommend
}

// AlertVulnerabilities announces, once per service and environment, the vulnerabilities exploited in the
// wild (CISA KEV) or rated critical that run there: a vulnerability event each, handed to notification rules. The
// workspace's first complete look is recorded without announcing, so an installation does not hear about
// every vulnerability it already runs.
func (c *Checker) AlertVulnerabilities(ctx context.Context, sc store.Scope) error {
	if c.osv == nil {
		return nil
	}
	r, err := LoadVulnReport(ctx, c.store, sc, "")
	if err != nil {
		return err
	}
	done, baseline, err := c.store.VulnAlerts(ctx, sc)
	if err != nil {
		return err
	}
	if !baseline && (r.WithSBOM == 0 || r.Pending > 0 || r.Unasked > 0) {
		return nil // wait for a complete picture before the first look
	}
	var record []store.VulnAlert
	var evs []store.Event
	now := c.now()
	// Past-due reminders start after the first look that knows them: vulnerabilities already past due then (an
	// upgrade from a Goliash without reminders) are recorded, not announced again.
	dueBaseline := store.VulnAlert{CVE: "past-due baseline"}
	remind := done[dueBaseline]
	if !remind {
		record = append(record, dueBaseline)
	}
	for _, f := range r.Findings {
		critical := strings.EqualFold(f.Severity, "CRITICAL")
		if f.Exploited == nil && !critical {
			continue
		}
		pastDue := f.PastDue(now)
		for _, a := range f.Affected {
			if a.ServiceID == "" {
				continue
			}
			key := store.VulnAlert{CVE: f.Key, ServiceID: a.ServiceID, EnvironmentID: a.EnvironmentID}
			// The reminder that CISA's due date passed while it still runs is announced once more, apart.
			due := store.VulnAlert{CVE: f.Key + pastDueSuffix, ServiceID: a.ServiceID, EnvironmentID: a.EnvironmentID}
			announce := !done[key] || (pastDue && !done[due])
			if !announce {
				continue
			}
			fresh := !done[key] // its first alert
			for _, k := range []store.VulnAlert{key, due} {
				if k == key || pastDue {
					if !done[k] {
						done[k] = true
						record = append(record, k)
					}
				}
			}
			if !baseline || (!fresh && !remind) {
				continue
			}
			note := vulnNote(f)
			if pastDue {
				note += " " + PastDueFlag
			}
			fix := a.Fix
			if fix == "" && a.FixNewer {
				fix = "a newer version" // which one is not read (a kernel's records), but one has it
			}
			evs = append(evs, store.Event{
				Type: "vulnerability", ServiceID: a.ServiceID, EnvironmentID: a.EnvironmentID, TargetID: a.ServerID, // a server's: which
				FromVersion: a.Package, ToVersion: fix, Note: note, Source: "poll", At: now,
			})
		}
	}
	if len(record) == 0 && baseline {
		return nil
	}
	if err := c.store.RecordVulnAlerts(ctx, sc, record, !baseline); err != nil {
		return err
	}
	// Announced, not kept in the history of version events: vulnerability_alerts records what was announced.
	c.emit(sc, evs)
	return nil
}

// PastDueFlag marks a vulnerability alert sent because CISA's due date for fixing it passed while it runs.
const PastDueFlag = "past-due"

// pastDueSuffix keys the past-due reminder apart from the first alert in vulnerability_alerts.
const pastDueSuffix = " " + PastDueFlag

// vulnNote is a vulnerability event's note: the CVE, then exploited, ransomware and severity when they apply.
func vulnNote(f VulnFinding) string {
	parts := []string{f.Key}
	if f.Exploited != nil {
		parts = append(parts, "exploited")
		if f.Exploited.Ransomware {
			parts = append(parts, "ransomware")
		}
	}
	if f.Severity != "" {
		parts = append(parts, strings.ToLower(f.Severity))
	}
	return strings.Join(parts, " ")
}

// FindingMatches reports whether a finding answers a query (upper case): a CVE or advisory ID, a package or
// a service.
func FindingMatches(f VulnFinding, q string) bool {
	for _, id := range append(append([]string{f.Key}, f.IDs...), f.Aliases...) {
		if strings.Contains(strings.ToUpper(id), q) {
			return true
		}
	}
	for _, a := range f.Affected {
		if strings.Contains(strings.ToUpper(a.Package), q) || strings.Contains(strings.ToUpper(a.Service), q) || strings.ToUpper(a.Image) == q {
			return true
		}
	}
	return false
}

// addProductFindings adds the CVEs NVD says affect the product versions running (PostgreSQL 16.2, nginx 1.25.3),
// to the findings by CVE: the same CVE from an SBOM and from NVD is one finding.
func addProductFindings(ctx context.Context, st *store.Store, sc store.Scope, active []store.Instance, services []store.Service, envName map[string]string, envID string, findings map[string]*VulnFinding) error {
	known, err := st.ListProductVulns(ctx)
	if err != nil || len(known) == 0 {
		return err
	}
	svcs := make(map[string]store.Service, len(services))
	for _, s := range services {
		svcs[s.ID] = s
	}
	evidence, err := st.ListImageEvidence(ctx, sc)
	if err != nil {
		return err
	}
	resolved := resolvedVersions(ctx, st, sc)
	for _, in := range active {
		if envID != "" && in.EnvironmentID != envID {
			continue
		}
		uses := productsOf(svcs[in.ServiceID], in, resolved, evidence[ParseImage(in.Image).Repo()+"@"+in.Digest])
		advised := false // the product's own GitHub advisories were read: NVD's answer for it is not used
		for _, use := range uses {
			if _, ok := known[use.CPE+"@"+use.Version]; ok && use.fromGitHub() {
				advised = true
			}
		}
		for _, use := range uses {
			if use.Own && advised && !use.fromGitHub() {
				continue
			}
			for _, v := range known[use.CPE+"@"+use.Version].Vulns {
				f := findings[v.CVE]
				if f == nil {
					f = &VulnFinding{Key: v.CVE}
					findings[v.CVE] = f
				}
				if !contains(f.IDs, v.CVE) {
					f.IDs = append(f.IDs, v.CVE)
				}
				if !contains(f.Aliases, v.CVE) {
					f.Aliases = append(f.Aliases, v.CVE)
				}
				if f.Summary == "" {
					f.Summary = v.Summary
				}
				if severityRank(v.Severity) > severityRank(f.Severity) {
					f.Severity = v.Severity
				}
				a := Affected{
					Service: svcs[in.ServiceID].Name, Env: envName[in.EnvironmentID], Image: in.Image, Package: use.Name + " " + use.Version,
					Fix: v.Fix, ServiceID: in.ServiceID, EnvironmentID: in.EnvironmentID, Since: in.FirstSeenAt, Exposed: in.Exposed,
				}
				if i := indexAffected(f.Affected, a); i >= 0 {
					if f.Affected[i].Fix == "" {
						f.Affected[i].Fix = v.Fix
					}
					f.Affected[i].Exposed = union(f.Affected[i].Exposed, in.Exposed)
				} else {
					f.Affected = append(f.Affected, a)
				}
			}
		}
	}
	return nil
}

// productName is a CPE product as people say it: postgresql, nginx (for f5:nginx_open_source too), node.js.
func productName(cpe string) string {
	_, product, _ := strings.Cut(cpe, ":")
	product = strings.TrimSuffix(strings.TrimSuffix(product, "_open_source"), "_server")
	return strings.ReplaceAll(product, "_", " ")
}

// blindWhy says why an image's packages are unknown.
// codeBlindWhy says why the packages of a .zip Lambda function's code are not known.
func hostBlindWhy(b store.ImageSBOM) string {
	switch {
	case b.FetchedAt.IsZero():
		return "the server's packages are not read yet (an agent before 1.236 does not send them)"
	case b.Error != "":
		return "its package database could not be read: " + b.Error
	}
	return "no packages found in its package database"
}

func codeBlindWhy(b store.ImageSBOM) string {
	switch {
	case b.FetchedAt.IsZero():
		return "the code of this .zip function is not read yet (its agent reads a few functions per round)"
	case b.Error != "":
		return "its code could not be read: " + b.Error
	}
	return "no packages found in its code (no node_modules, Python packages, jars, Go build information, gems or deps.json)"
}

func blindWhy(b store.ImageSBOM) string {
	switch {
	case b.Source == "packages" && strings.Contains(b.Error, "Berkeley DB"):
		return "no SBOM, and its RPM database is a Berkeley DB (RHEL 8, Amazon Linux 2 and older), which Goliash does not read"
	case b.Source == "packages" && (strings.Contains(b.Error, "no dpkg or apk package database") || strings.Contains(b.Error, "no dpkg, apk or RPM package database")):
		return "no SBOM, no dpkg, apk or RPM package database and no application manifests (scratch, distroless or built from source)"
	case b.Error != "":
		return "no SBOM; " + readFailure(b.Error)
	case b.FetchedAt.IsZero():
		return "no SBOM; its packages are not read yet (private registries: give the server read access)"
	}
	return "no SBOM"
}

// readFailure says in a few words why reading an image from its registry failed.
func readFailure(err string) string {
	switch {
	case strings.Contains(err, "MANIFEST_UNKNOWN") || strings.Contains(err, "BLOB_UNKNOWN") || strings.Contains(err, " 404"):
		return "the registry no longer has this image (deleted, or the tag was pushed again)"
	case strings.Contains(err, "denied") || strings.Contains(err, " 401") || strings.Contains(err, " 403"):
		return "the registry refused the server: give it read access under Settings → Registries"
	case strings.Contains(err, "larger than"):
		return "the image is too large to read for its packages"
	case strings.Contains(err, "zstd"):
		return "its layers are zstd-compressed, which Goliash does not read"
	}
	if len(err) > 120 {
		err = err[:120] + "…"
	}
	return "reading it failed: " + err
}

// union is a with what b adds, each once, sorted.
func union(a, b []string) []string {
	if len(b) == 0 {
		return a
	}
	out := append([]string{}, a...)
	for _, s := range b {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}

// unlinked names the packages an advisory's vulnerable code is in, when the image's Go executables link none of them;
// "" when it does not say, nothing is known of what they link, or one of them is linked.
func unlinked(imports, linked []string) string {
	if len(imports) == 0 || linked == nil {
		return ""
	}
	for _, p := range imports {
		if _, found := slices.BinarySearch(linked, p); found {
			return ""
		}
	}
	return strings.Join(imports, ", ")
}

// recordsOf reads the records of the vulnerabilities OSV answered for the given packages, and only those.
func recordsOf(ctx context.Context, st *store.Store, answers ...map[string]store.PackageVulns) (map[string]store.Vuln, error) {
	seen := map[string]bool{}
	var ids []string
	for _, m := range answers {
		for _, k := range m {
			for _, id := range k.Vulns {
				if !seen[id] {
					seen[id] = true
					ids = append(ids, id)
				}
			}
		}
	}
	return st.VulnsOf(ctx, ids)
}

// perCVERecords reports whether a package's advisories include a distribution's record per CVE.
func perCVERecords(ids []string) bool {
	return slices.ContainsFunc(ids, func(id string) bool {
		return strings.HasPrefix(id, "UBUNTU-CVE-") || strings.HasPrefix(id, "DEBIAN-CVE-")
	})
}

// distroNotice reports whether an advisory is a distribution's security notice (Ubuntu's USN, Debian's DSA and
// DLA): one notice covers several CVEs, not all of them in every release it names. Kept as a finding, it joins
// them into one, and one exploited elsewhere marks the package exploited where it does not apply: USN-7604-1 named
// CVE-2025-32463 (sudo's chroot, 1.9.14 on) for Ubuntu 22.04's sudo 1.9.9. Where the distribution has a record per
// CVE (UBUNTU-CVE-, DEBIAN-CVE-), those say which CVEs the package has.
func distroNotice(id string) bool {
	for _, p := range []string{"USN-", "DSA-", "DLA-", "DTSA-"} {
		if strings.HasPrefix(id, p) {
			return true
		}
	}
	return false
}
