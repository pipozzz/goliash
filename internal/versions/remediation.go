// Copyright 2026 The Goliash Authors
// SPDX-License-Identifier: AGPL-3.0-only

package versions

import (
	"strings"
	"time"

	"github.com/pipozzz/goliash/internal/store"
)

// WithDeadlines sets each update's remediation deadline: for each reason it has and the workspace set days for
// (those of its service's criticality), when the reason became known plus those days; the earliest wins. An
// exploited vulnerability counts from CISA listing it while it ran there, a security fix from Goliash finding the
// release, an end of life from its date.
func WithDeadlines(us []Update, rem store.Remediation) []Update {
	for i := range us {
		u := &us[i]
		r := rem.For(u.Criticality)
		u.Due, u.DueFor = time.Time{}, ""
		consider := func(days int, since time.Time, why string) {
			if days <= 0 || since.IsZero() {
				return
			}
			due := since.UTC().Truncate(24*time.Hour).AddDate(0, 0, days)
			if u.Due.IsZero() || due.Before(u.Due) {
				u.Due, u.DueFor = due, why
			}
		}
		if len(u.Exploited) > 0 {
			consider(r.Exploited, u.ExploitedSince, "exploited vulnerability")
		}
		if u.SecurityFix != "" {
			consider(r.Security, u.SecuritySince, "security fix")
		}
		if u.EOLPassed {
			if eol, err := time.Parse(time.DateOnly, u.EOL); err == nil {
				consider(r.EOL, eol, "end of life")
			}
		}
		if u.CoolsUntil.IsZero() { // a release still too young is not asked for yet
			consider(r.Patch, u.JumpSince[JumpPatch], "patch release")
			consider(r.Minor, u.JumpSince[JumpMinor], "minor release")
			consider(r.Major, u.JumpSince[JumpMajor], "major release")
		}
	}
	return us
}

// Urgent reports whether something besides a newer release asks for the upgrade: an exploited or likely exploited
// vulnerability, a release that fixes vulnerabilities, or a release cycle past its end of life.
func (u Update) Urgent() bool {
	return len(u.Exploited) > 0 || len(u.Likely) > 0 || u.SecurityFix != "" || u.EOLPassed
}

// WithCooldown marks the upgrades whose target came out less than minAge days ago and that nothing urgent asks
// for: they wait (CoolsUntil) until the release is that old. 0 days marks none.
func WithCooldown(us []Update, minAge int, now time.Time) []Update {
	for i := range us {
		u := &us[i]
		u.CoolsUntil = time.Time{}
		if minAge <= 0 || u.Target == "" || u.MaintenanceOnly || u.Urgent() {
			continue
		}
		u.CoolsUntil = ReleaseCools(u.TargetAt, minAge, now)
	}
	return us
}

// ReleaseCools returns until when a release out at (zero: not known) is younger than minAge days; zero once it is
// old enough, or when its date is not known.
func ReleaseCools(at time.Time, minAge int, now time.Time) time.Time {
	if minAge <= 0 || at.IsZero() {
		return time.Time{}
	}
	if until := at.AddDate(0, 0, minAge); until.After(now) {
		return until
	}
	return time.Time{}
}

// jumpSince is when the first release after running, up to target, of each jump from running came out. Only
// releases of target's shape count: no prereleases for a final target, the same variant (alpine …).
func jumpSince(o Overview, svc, running, target string) map[Jump]time.Time {
	from, ok1 := ParseVersion(running)
	to, ok2 := ParseVersion(target)
	if !ok1 || !ok2 {
		return nil
	}
	var out map[Jump]time.Time
	for ver, at := range o.ReleaseAt[svc] {
		v, ok := ParseVersion(ver)
		if !ok || v.Compare(to) > 0 || v.Variant != to.Variant || (v.Pre != "" && to.Pre == "") {
			continue
		}
		j := from.JumpTo(v)
		if j == JumpNone {
			continue
		}
		if out == nil {
			out = map[Jump]time.Time{}
		}
		if first, seen := out[j]; !seen || at.Before(first) {
			out[j] = at
		}
	}
	return out
}

// DaysLeft is how many days remain until the deadline: negative once it has passed, 0 on its day.
func (u Update) DaysLeft(now time.Time) int {
	today := now.UTC().Truncate(24 * time.Hour)
	return int(u.Due.Sub(today).Hours() / 24)
}

// Overdue reports whether the update's deadline has passed.
func (u Update) Overdue(now time.Time) bool { return !u.Due.IsZero() && u.DaysLeft(now) < 0 }

// securitySince is when Goliash found the first release after running, up to target, that fixes vulnerabilities.
func securitySince(o Overview, svc, running, target string) time.Time {
	from, ok1 := ParseVersion(running)
	to, ok2 := ParseVersion(target)
	if !ok1 || !ok2 {
		return time.Time{}
	}
	var first time.Time
	for key, at := range o.ReleaseSecurityAt {
		id, ver, _ := strings.Cut(key, "|")
		if id != svc {
			continue
		}
		v, ok := ParseVersion(ver)
		if !ok || v.Compare(from) <= 0 || v.Compare(to) > 0 {
			continue
		}
		if first.IsZero() || at.Before(first) {
			first = at
		}
	}
	return first
}

// UpgradeCools returns until when an upgrade of a service from running to target waits for the minimum release
// age (zero when it need not): target is younger than minAge days and no release on the way fixes
// vulnerabilities. For automatic pull requests, which know nothing of the running image's vulnerabilities.
func UpgradeCools(o Overview, svc, running, target string, minAge int, now time.Time) time.Time {
	if minAge <= 0 || securityUpTo(o, svc, running, target) != "" {
		return time.Time{}
	}
	return ReleaseCools(o.ReleaseAt[svc][target], minAge, now)
}
