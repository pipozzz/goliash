// Copyright 2026 The Goliash Authors
// SPDX-License-Identifier: AGPL-3.0-only

package versions

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pipozzz/goliash/internal/registry"

	"github.com/pipozzz/goliash/catalog"
	"github.com/pipozzz/goliash/internal/store"
)

// Version is a tag read as a version: "v1.27.2", "15.6-alpine", "2.0.0-rc.1".
type Version struct {
	Raw     string
	Parts   []int  // 1 to 4 numeric components
	Pre     string // prerelease: rc.1, beta2, alpha …
	Variant string // build flavour that is not a prerelease: alpine, bookworm-slim …
	Line    bool   // a release line tagged with a trailing ".x" (v0.63.x): a moving tag, whatever its precision
}

var (
	// A trailing ".x" names a release line as a moving tag (Metabase's v0.63.x): read as 0.63.
	versionRe = regexp.MustCompile(`^[vV]?(\d+(?:\.\d+){0,3})(\.[xX])?(?:[-_+](.+))?$`)
	preRe     = regexp.MustCompile(`^(?i)(alpha|beta|rc|pre|preview|dev|snapshot|canary|nightly|next|m|testing|test|unstable|experimental|insiders)[.]?\d*$`)
)

// ParseVersion reads a tag as a version. ok is false for tags such as "latest",
// "stable" or "sha-1a2b3c".
func ParseVersion(tag string) (Version, bool) {
	m := versionRe.FindStringSubmatch(tag)
	if m == nil {
		return Version{}, false
	}
	v := Version{Raw: tag, Line: m[2] != ""}
	for _, p := range strings.Split(m[1], ".") {
		n, err := strconv.Atoi(p)
		if err != nil || n > 1_000_000 { // dates and build numbers like 20240101 are not versions
			return Version{}, false
		}
		v.Parts = append(v.Parts, n)
	}
	if m[3] != "" {
		tokens := strings.FieldsFunc(m[3], func(r rune) bool { return r == '-' })
		i := 0
		for i < len(tokens) && preRe.MatchString(tokens[i]) {
			i++
		}
		// "rc.1" splits as one token; "rc" "1" style is joined back.
		v.Pre = strings.Join(tokens[:i], "-")
		v.Variant = strings.Join(tokens[i:], "-")
	}
	return v, true
}

func (v Version) part(i int) int {
	if i < len(v.Parts) {
		return v.Parts[i]
	}
	return 0
}

// Compare orders versions: -1, 0 or 1. A prerelease sorts before its release.
func (v Version) Compare(o Version) int {
	for i := range 4 {
		if a, b := v.part(i), o.part(i); a != b {
			if a < b {
				return -1
			}
			return 1
		}
	}
	switch {
	case v.Pre == o.Pre:
		return 0
	case v.Pre == "":
		return 1
	case o.Pre == "":
		return -1
	}
	return comparePre(v.Pre, o.Pre)
}

func comparePre(a, b string) int {
	na, nb := trailingNumber(a), trailingNumber(b)
	sa, sb := strings.TrimRight(a, "0123456789."), strings.TrimRight(b, "0123456789.")
	if sa != sb {
		return strings.Compare(strings.ToLower(sa), strings.ToLower(sb)) // alpha < beta < rc
	}
	switch {
	case na < nb:
		return -1
	case na > nb:
		return 1
	}
	return 0
}

func trailingNumber(s string) int {
	i := len(s)
	for i > 0 && s[i-1] >= '0' && s[i-1] <= '9' {
		i--
	}
	n, _ := strconv.Atoi(s[i:])
	return n
}

// Jump is the size of a version step.
type Jump string

// Jumps, smallest first.
const (
	JumpNone  Jump = ""
	JumpPatch Jump = "patch"
	JumpMinor Jump = "minor"
	JumpMajor Jump = "major"
)

func (j Jump) rank() int {
	switch j {
	case JumpPatch:
		return 1
	case JumpMinor:
		return 2
	case JumpMajor:
		return 3
	}
	return 0
}

// AtLeast reports whether j is as large as other.
func (j Jump) AtLeast(other Jump) bool { return j.rank() >= other.rank() && j != JumpNone }

// JumpTo returns how far "to" is ahead of v; JumpNone when it is not newer.
func (v Version) JumpTo(to Version) Jump {
	switch {
	case v.Compare(to) >= 0:
		return JumpNone
	case to.part(0) != v.part(0):
		return JumpMajor
	case to.part(1) != v.part(1):
		return JumpMinor
	}
	return JumpPatch
}

// Policy is a service's version policy, stored as JSON on the service.
type Policy struct {
	TagFilter string `json:"tag_filter,omitempty"` // regexp tags must match; default: same shape as the running tag
	// MajorFilter is a regexp a release's major version must match, the tag's shape still compared: "[02468]$"
	// keeps Node.js to its even, long-term support majors.
	MajorFilter string `json:"major_filter,omitempty"`
	Track       Jump   `json:"track,omitempty"`      // smallest jump worth an alert; default patch
	PinMajor    *int   `json:"pin_major,omitempty"`  // newer majors are information, not alerts
	Prerelease  bool   `json:"prerelease,omitempty"` // consider alpha, beta, rc
	// AnyPrecision compares versions however many parts they have: a managed engine's offered versions (Valkey 8.1)
	// with what runs (8.0.1, or a serverless cache's 8). Set for managed engines, never stored.
	AnyPrecision bool `json:"-"`
	// DriftAlertAfter overrides how long a drift lasts before it is announced, per kind
	// ("env", "upstream", "inconsistent"), as Go durations like "168h" or "15m".
	DriftAlertAfter map[string]string `json:"drift_alert_after,omitempty"`

	// Where release notes live: GitHub releases of GitHub ("owner/repo") or GitLab
	// releases of GitLab ("gitlab.com/group/project"), whose tags are the version after
	// GitHubTagPrefix, or a Changelog URL template with {version}.
	GitHub string `json:"github,omitempty"`
	GitLab string `json:"gitlab,omitempty"`
	// EOL names the endoflife.date product whose release cycles end support ("postgresql");
	// empty means the one the site lists for the image, "none" turns it off.
	EOL             string `json:"eol,omitempty"`
	GitHubTagPrefix string `json:"github_tag_prefix,omitempty"`
	Changelog       string `json:"changelog,omitempty"`
	// Security names a feed saying which releases fix vulnerabilities, besides release notes: "php.net".
	Security string `json:"security,omitempty"`
	// CPE names the product in NVD ("postgresql:postgresql"), whose CVEs are looked up by the running version.
	CPE []string `json:"cpe,omitempty"`
	// Advisories names the GitHub repository whose security advisories are read when it is not GitHub: its
	// releases come from elsewhere (php/php-src for PHP, released on php.net).
	Advisories string `json:"advisories,omitempty"`
	// BaseImage names the image the service's own image is built on ("node:18-alpine"), for images that
	// do not declare it; "none" turns base image tracking off.
	BaseImage string `json:"base_image,omitempty"`
	// MaxSizeMB is the service's image size budget: what pulling it may download, in MB (1,000,000 bytes);
	// 0: none.
	MaxSizeMB int `json:"max_size_mb,omitempty"`
	// Signer is who should sign the service's images: the identity in their keyless signatures' certificates,
	// exactly, or a prefix ending in * (https://github.com/acme/*). Empty: no expectation.
	Signer string `json:"signer,omitempty"`
	// AutoPR opens pull requests by itself, per environment, for upgrades up to a jump: {"dev": "minor",
	// "staging": "patch"} upgrades dev to the newest acceptable release when it is at most a minor jump away. It
	// needs a GitOps application (Argo CD, Flux) and a token for its repository.
	AutoPR map[string]Jump `json:"auto_pr,omitempty"`
	// PRReviewers are asked to review the pull requests Goliash opens for the service: people (alice) and teams
	// (@acme/payments); PRLabels are put on them.
	PRReviewers []string `json:"pr_reviewers,omitempty"`
	PRLabels    []string `json:"pr_labels,omitempty"`
}

// ExpectedSigner is who should sign a service's images, empty when its policy names nobody.
func ExpectedSigner(svc store.Service) string {
	p, err := ParsePolicy(svc.VersionPolicy)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(p.Signer)
}

// SizeBudget is a service's image size budget in bytes, 0 when it has none.
func SizeBudget(svc store.Service) int64 {
	p, err := ParsePolicy(svc.VersionPolicy)
	if err != nil || p.MaxSizeMB <= 0 {
		return 0
	}
	return int64(p.MaxSizeMB) * 1_000_000
}

// PolicySource says where a service's effective policy comes from.
type PolicySource string

// Policy sources.
const (
	FromService PolicySource = "service" // set on the service
	FromCatalog PolicySource = "catalog" // the global catalog's default for its image
	FromDefault PolicySource = "default" // nothing set: built-in defaults
)

// PolicyFor returns a service's effective policy for its upstream repository: its own
// when set, else the catalog's default for that image. Release notes sources come from
// the catalog unless the service names its own.
func PolicyFor(svc store.Service, repo string) (Policy, PolicySource, error) {
	p, src, err := policyFor(svc, repo)
	p.AnyPrecision = Managed(repo)
	return p, src, err
}

func policyFor(svc store.Service, repo string) (Policy, PolicySource, error) {
	own, err := ParsePolicy(svc.VersionPolicy)
	if err != nil {
		return own, FromService, err
	}
	src := FromService
	if isEmptyPolicy(svc.VersionPolicy) {
		src = FromDefault
	}
	entry, ok := catalog.Lookup(repo)
	if !ok {
		if own.GitHub == "" && own.GitLab == "" && own.Changelog == "" {
			own.GitHub, own.GitLab = LabelGitHub(svc, repo), LabelGitLab(svc, repo)
		}
		return own, src, nil
	}
	p := own
	if src == FromDefault {
		if p, err = ParsePolicy(entry.PolicyJSON()); err != nil {
			return own, src, err
		}
		src = FromCatalog
	}
	if p.GitHub == "" && p.GitLab == "" && p.Changelog == "" {
		p.GitHub, p.GitLab, p.GitHubTagPrefix, p.Changelog = entry.GitHub, entry.GitLab, entry.GitHubTagPrefix, entry.Changelog
	}
	if p.EOL == "" {
		p.EOL = entry.EOL
	}
	if p.Security == "" {
		p.Security = entry.Security
	}
	if p.Advisories == "" {
		p.Advisories = entry.Advisories
	}
	if len(p.CPE) == 0 {
		p.CPE = entry.CPE
	}
	return p, src, nil
}

// LabelGitHub is the GitHub repository repo's image declares in its
// org.opencontainers.image.source label, as last read by the checker. Docker Official
// Images (docker.io/library/…) are skipped: their label points at the packaging
// repository, not the project.
func LabelGitHub(svc store.Service, repo string) string {
	if svc.SourceImage != repo || strings.HasPrefix(repo, "docker.io/library/") {
		return ""
	}
	return registry.GitHubRepository(svc.SourceURL)
}

// gitlabHosts are the GitLab hosts release notes may come from (see NewGitLab).
var gitlabHosts atomic.Value // []string

// LabelGitLab is the GitLab project ("host/group/project") repo's image declares in its
// org.opencontainers.image.source label, when it is on an allowed GitLab host.
func LabelGitLab(svc store.Service, repo string) string {
	if svc.SourceImage != repo || strings.HasPrefix(repo, "docker.io/library/") {
		return ""
	}
	hosts, _ := gitlabHosts.Load().([]string)
	if len(hosts) == 0 {
		hosts = []string{"gitlab.com"}
	}
	return registry.GitLabProject(svc.SourceURL, hosts)
}

func isEmptyPolicy(raw []byte) bool {
	var m map[string]any
	return len(raw) == 0 || (json.Unmarshal(raw, &m) == nil && len(m) == 0)
}

// Default delays before a drift is announced. It shows in the UI immediately.
var defaultDriftAlertAfter = map[string]time.Duration{
	"env":          7 * 24 * time.Hour, // prod may trail staging for a release cycle
	"upstream":     0,                  // the tracked jump already filters noise
	"inconsistent": 15 * time.Minute,   // a rollout across several targets takes a while
	"declared":     30 * time.Minute,   // a pipeline deploys a while after the commit
	"eol":          0,                  // dates are known in advance; say it once
}

// AlertAfter returns how long a drift of the kind lasts before it is announced.
func (p Policy) AlertAfter(kind string) time.Duration {
	if v, ok := p.DriftAlertAfter[kind]; ok {
		if d, err := time.ParseDuration(v); err == nil && d >= 0 {
			return d
		}
	}
	return defaultDriftAlertAfter[kind]
}

// ParsePolicy reads a stored policy; empty input is the default policy.
func ParsePolicy(raw []byte) (Policy, error) {
	var p Policy
	if len(raw) == 0 {
		return p, nil
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return p, err
	}
	if p.TagFilter != "" {
		if _, err := regexp.Compile(p.TagFilter); err != nil {
			return p, fmt.Errorf("tag_filter: %w", err)
		}
	}
	if p.MajorFilter != "" {
		if _, err := regexp.Compile(p.MajorFilter); err != nil {
			return p, fmt.Errorf("major_filter: %w", err)
		}
	}
	switch p.Track {
	case JumpNone, JumpPatch, JumpMinor, JumpMajor:
	default:
		return p, fmt.Errorf("track must be patch, minor or major, not %q", p.Track)
	}
	for kind, v := range p.DriftAlertAfter {
		if _, ok := defaultDriftAlertAfter[kind]; !ok {
			return p, fmt.Errorf("drift_alert_after: unknown drift kind %q", kind)
		}
		if d, err := time.ParseDuration(v); err != nil || d < 0 {
			return p, fmt.Errorf("drift_alert_after.%s: %q is not a duration like 168h", kind, v)
		}
	}
	for env, j := range p.AutoPR {
		if j != JumpPatch && j != JumpMinor && j != JumpMajor {
			return p, fmt.Errorf("auto_pr.%s must be patch, minor or major, not %q", env, j)
		}
	}
	return p, nil
}

// Upstream is what the registry offers compared to a running tag.
type Upstream struct {
	Latest       Version // newest acceptable tag within the pinned major (or overall when unpinned)
	LatestAny    Version // newest acceptable tag ignoring the pin
	HasLatest    bool
	HasLatestAny bool
}

// Candidates filters tags to those comparable with the running tag under the policy,
// sorted newest first.
func Candidates(tags []string, running string, p Policy) []Version {
	cur, curOK := ParseVersion(running)
	var filter, major *regexp.Regexp
	if p.TagFilter != "" {
		filter, _ = regexp.Compile(p.TagFilter)
	}
	if p.MajorFilter != "" {
		major, _ = regexp.Compile(p.MajorFilter)
	}
	var out []Version
	seen := map[string]bool{}
	for _, t := range tags {
		if filter != nil && !filter.MatchString(t) {
			continue
		}
		v, ok := ParseVersion(t)
		if !ok {
			continue
		}
		if major != nil && !major.MatchString(strconv.Itoa(v.part(0))) {
			continue
		}
		if v.Line && (!curOK || !cur.Line) {
			continue // v0.65.10.x moves with the line: the release it points at is the version
		}
		if v.Pre != "" && !p.Prerelease && (!curOK || cur.Pre == "") {
			continue
		}
		if filter == nil && curOK {
			// Without a filter, only compare like with like: same flavour, same precision.
			if v.Variant != cur.Variant || len(v.Parts) != len(cur.Parts) && !p.AnyPrecision && !hotfixScheme(len(v.Parts), len(cur.Parts)) {
				continue
			}
			if p.AnyPrecision && len(v.Parts) > len(cur.Parts) {
				// What runs names a line (a serverless cache's 8): its releases count as that line, 8.1 as 8.
				v = truncateVersion(v, len(cur.Parts))
				if seen[v.Raw] {
					continue
				}
				seen[v.Raw] = true
			}
		}
		if filter == nil && !curOK && v.Variant != WordFlavour(running) {
			continue // "alpine" is compared with 8.2.1-alpine, "latest" with plain releases
		}
		out = append(out, v)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Compare(out[j]) > 0 })
	return out
}

// hotfixScheme says whether tags of a and b parts are one release scheme: releases with three numbers and hotfixes
// with a fourth (Metabase's v0.65.10 after v0.65.9.4), the missing fourth read as 0. Fewer numbers stay apart: 16
// names a line that moves, 16.4 a release.
func hotfixScheme(a, b int) bool { return a >= 3 && b >= 3 }

// truncateVersion is v at n parts: 8.1.2 at one is 8.
func truncateVersion(v Version, n int) Version {
	parts := make([]string, n)
	for i := range n {
		parts[i] = strconv.Itoa(v.part(i))
	}
	out, _ := ParseVersion(strings.Join(parts, "."))
	return out
}

// genericTags name a line of plain releases rather than a flavour.
var genericTags = map[string]bool{"latest": true, "stable": true, "main": true, "mainline": true, "release": true, "lts": true, "": true}

// WordFlavour is the flavour a tag that is no version stands for: "alpine" for
// "alpine" (the newest 8.2.1-alpine), none for "latest" or "stable".
func WordFlavour(tag string) string {
	if genericTags[strings.ToLower(tag)] {
		return ""
	}
	return tag
}

// Latest finds the newest acceptable versions among tags for a running tag.
func Latest(tags []string, running string, p Policy) Upstream {
	var u Upstream
	for _, v := range Candidates(tags, running, p) {
		if !u.HasLatestAny {
			u.LatestAny, u.HasLatestAny = v, true
		}
		if p.PinMajor == nil || v.part(0) == *p.PinMajor {
			u.Latest, u.HasLatest = v, true
			break
		}
	}
	return u
}

// Lagging reports whether the running tag is behind the newest acceptable version by
// at least the tracked jump, and by how much.
func Lagging(running string, u Upstream, p Policy) (Jump, bool) {
	cur, ok := ParseVersion(running)
	if !ok || !u.HasLatest {
		return JumpNone, false
	}
	j := cur.JumpTo(u.Latest)
	track := p.Track
	if track == JumpNone {
		track = JumpPatch
	}
	return j, j.AtLeast(track)
}
