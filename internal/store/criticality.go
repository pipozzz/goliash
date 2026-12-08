// Copyright 2026 The Goliash Authors
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"database/sql"
	"strings"
)

// How much a service matters to the business. The remediation deadlines can differ per level (Remediation.Tiers);
// a service nobody gave one is normal.
const (
	CriticalityCritical = "critical"
	CriticalityHigh     = "high"
	CriticalityNormal   = "normal"
	CriticalityLow      = "low"
)

// Criticalities lists the levels, most critical first.
var Criticalities = []string{CriticalityCritical, CriticalityHigh, CriticalityNormal, CriticalityLow}

// ParseCriticality reads a level as people and labels write it ("Critical", "medium"); "" when it names none.
func ParseCriticality(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "crit", "tier0", "tier-0", "tier1", "tier-1":
		return CriticalityCritical
	case "high", "important":
		return CriticalityHigh
	case "normal", "medium", "standard", "default":
		return CriticalityNormal
	case "low", "minor":
		return CriticalityLow
	}
	return ""
}

// CriticalityRank orders the levels: 0 for critical, 3 for low; an unset level counts as normal.
func CriticalityRank(c string) int {
	switch c {
	case CriticalityCritical:
		return 0
	case CriticalityHigh:
		return 1
	case CriticalityLow:
		return 3
	}
	return 2
}

// MoreCritical returns the more critical of two levels; an unset one gives way to any set one.
func MoreCritical(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	case CriticalityRank(b) < CriticalityRank(a):
		return b
	}
	return a
}

// Stricter is the next more critical level: low gives normal, normal (or unset) high, high and critical critical.
func Stricter(c string) string {
	switch c {
	case CriticalityLow:
		return CriticalityNormal
	case CriticalityHigh, CriticalityCritical:
		return CriticalityCritical
	}
	return CriticalityHigh
}

// SetServiceCriticality gives a service its level by hand; "" leaves it to its labels and applications.
func (s *Store) SetServiceCriticality(ctx context.Context, sc Scope, id, criticality string) error {
	res, err := s.exec(ctx, s.db, `UPDATE services SET criticality = ? WHERE org_id = ? AND workspace_id = ? AND id = ?`,
		criticality, sc.OrgID, sc.WorkspaceID, id)
	return expectOne(res, err)
}

// AppCriticalities maps applications to their level, for services in them without their own.
func (s *Store) AppCriticalities(ctx context.Context, sc Scope) (map[string]string, error) {
	rows, err := s.query(ctx, s.db, `SELECT app, criticality FROM app_criticality WHERE org_id = ? AND workspace_id = ?`, sc.OrgID, sc.WorkspaceID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var app, c string
		if err := rows.Scan(&app, &c); err != nil {
			return nil, err
		}
		out[app] = c
	}
	return out, rows.Err()
}

// SetAppCriticality remembers an application's level; "" forgets it.
func (s *Store) SetAppCriticality(ctx context.Context, sc Scope, app, criticality string) error {
	app = strings.TrimSpace(app)
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := s.exec(ctx, tx, `DELETE FROM app_criticality WHERE org_id = ? AND workspace_id = ? AND app = ?`, sc.OrgID, sc.WorkspaceID, app); err != nil {
			return err
		}
		if criticality == "" {
			return nil
		}
		_, err := s.exec(ctx, tx, `INSERT INTO app_criticality (org_id, workspace_id, app, criticality, created_at) VALUES (?, ?, ?, ?, ?)`,
			sc.OrgID, sc.WorkspaceID, app, criticality, s.now())
		return err
	})
}
