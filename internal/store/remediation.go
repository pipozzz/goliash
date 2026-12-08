// Copyright 2026 The Goliash Authors
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Remediation is how many days a workspace gives itself to upgrade away from each reason, counted from when the
// reason became known; 0 sets no deadline for it. The days are a normal service's; Tiers can give critical, high and
// low services others.
type Remediation struct {
	Exploited int `json:"exploited,omitempty"` // a vulnerability exploited in the wild runs (from CISA listing it)
	Security  int `json:"security,omitempty"`  // a newer release fixes vulnerabilities (from its discovery)
	EOL       int `json:"eol,omitempty"`       // the running release cycle reached its end of life (from that date)
	// Patch, Minor and Major give an upgrade without a security reason a deadline too, by how far it jumps, counted
	// from when the first release of that jump came out.
	Patch int `json:"patch,omitempty"`
	Minor int `json:"minor,omitempty"`
	Major int `json:"major,omitempty"`
	// MinAge is how many days a release must be out before it is proposed without a security reason: a younger
	// target waits (no deadline, no automatic pull request). 0 proposes releases at once.
	MinAge int `json:"min_age,omitempty"`
	// ExposedStricter gives a service reachable from outside its cluster or host the deadlines of the next more
	// critical level: normal ones a high service's, high ones a critical's.
	ExposedStricter bool `json:"exposed_stricter,omitempty"`
	// Approval makes a member's accepted risk wait for an admin's approval, with a reason and an end.
	Approval bool `json:"approval,omitempty"`
	// Tiers holds the days of the other levels (CriticalityCritical, CriticalityHigh, CriticalityLow): a reason
	// a level leaves out (nil) gets a normal service's days.
	Tiers map[string]TierDays `json:"tiers,omitempty"`
}

// TierDays is one level's remediation deadlines, in days: nil takes a normal service's, 0 sets none.
type TierDays struct {
	Exploited *int `json:"exploited,omitempty"`
	Security  *int `json:"security,omitempty"`
	EOL       *int `json:"eol,omitempty"`
	Patch     *int `json:"patch,omitempty"`
	Minor     *int `json:"minor,omitempty"`
	Major     *int `json:"major,omitempty"`
}

func (t TierDays) any() bool {
	return t.Exploited != nil || t.Security != nil || t.EOL != nil || t.Patch != nil || t.Minor != nil || t.Major != nil
}

// Days is a level's deadlines for each reason, in days; 0 sets none.
type Days struct{ Exploited, Security, EOL, Patch, Minor, Major int }

// Any reports whether any of the days sets a deadline.
func (d Days) Any() bool {
	return d.Exploited > 0 || d.Security > 0 || d.EOL > 0 || d.Patch > 0 || d.Minor > 0 || d.Major > 0
}

// For returns the deadlines of a service of the level ("" or unknown: normal).
func (r Remediation) For(criticality string) Days {
	d := Days{Exploited: r.Exploited, Security: r.Security, EOL: r.EOL, Patch: r.Patch, Minor: r.Minor, Major: r.Major}
	if criticality == CriticalityNormal {
		return d
	}
	t, ok := r.Tiers[criticality]
	if !ok {
		return d
	}
	pick := func(p *int, normal int) int {
		if p == nil {
			return normal
		}
		return *p
	}
	return Days{
		Exploited: pick(t.Exploited, d.Exploited), Security: pick(t.Security, d.Security), EOL: pick(t.EOL, d.EOL),
		Patch: pick(t.Patch, d.Patch), Minor: pick(t.Minor, d.Minor), Major: pick(t.Major, d.Major),
	}
}

// Tiered reports whether some level has deadlines of its own.
func (r Remediation) Tiered() bool {
	for _, t := range r.Tiers {
		if t.any() {
			return true
		}
	}
	return false
}

// AcceptDays is the longest a risk accepted while waiting for approval may last: one made without an end, or
// until a version, ends then.
const AcceptDays = 90

// ErrNeedsReason is returned for an acknowledgement that needs approval but gives no reason.
var ErrNeedsReason = errors.New("say why the risk is accepted: an admin approves it")

// Accept applies the approval rule to an acknowledgement someone with role makes: with Approval set, one a
// member makes needs a reason, ends within AcceptDays, and waits for an admin.
func (r Remediation) Accept(a *Ack, role string, now time.Time) error {
	a.Reason = strings.TrimSpace(a.Reason)
	if !r.Approval || RoleRank(role) >= RoleRank(RoleAdmin) {
		return nil
	}
	if a.Reason == "" {
		return ErrNeedsReason
	}
	if limit := now.AddDate(0, 0, AcceptDays); a.UntilAt.IsZero() || a.UntilAt.After(limit) {
		a.UntilAt = limit
	}
	a.Pending = true
	return nil
}

// Any reports whether any deadline is set.
func (r Remediation) Any() bool {
	for _, c := range Criticalities {
		if r.For(c).Any() {
			return true
		}
	}
	return false
}

// Remediation returns the workspace's remediation deadlines.
func (s *Store) Remediation(ctx context.Context, sc Scope) (Remediation, error) {
	var raw string
	if err := s.queryRow(ctx, s.db, `SELECT remediation FROM workspaces WHERE org_id = ? AND id = ?`, sc.OrgID, sc.WorkspaceID).Scan(&raw); err != nil {
		return Remediation{}, err
	}
	var r Remediation
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &r)
	}
	return r, nil
}

// SetRemediation replaces the workspace's remediation deadlines.
func (s *Store) SetRemediation(ctx context.Context, sc Scope, r Remediation) error {
	raw := ""
	if r.Any() || r.Approval || r.Tiered() || r.MinAge > 0 || r.ExposedStricter {
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		raw = string(b)
	}
	_, err := s.exec(ctx, s.db, `UPDATE workspaces SET remediation = ? WHERE org_id = ? AND id = ?`, raw, sc.OrgID, sc.WorkspaceID)
	return err
}

// ClaimDefaultAlerts marks the workspace as given its default security alerts and reports whether this call did:
// true once per workspace, so a rule deleted afterwards is not created again.
func (s *Store) ClaimDefaultAlerts(ctx context.Context, sc Scope) (bool, error) {
	res, err := s.exec(ctx, s.db, `UPDATE workspaces SET default_alerts = 1 WHERE org_id = ? AND id = ? AND default_alerts = 0`, sc.OrgID, sc.WorkspaceID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}
