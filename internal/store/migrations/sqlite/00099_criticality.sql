-- Copyright 2026 The Goliash Authors
-- SPDX-License-Identifier: AGPL-3.0-only

-- +goose Up
-- How much a service matters to the business: critical, high, normal or low; '' when nobody set it here. The
-- remediation deadlines can differ per level (workspaces.remediation's "tiers").
ALTER TABLE services ADD COLUMN criticality TEXT NOT NULL DEFAULT '';
-- The level a workload's labels give (goliash.criticality), if any.
ALTER TABLE instances ADD COLUMN criticality TEXT NOT NULL DEFAULT '';
-- An application's level, which its services without their own get. app is the name the matrix shows.
CREATE TABLE app_criticality (
    org_id       TEXT NOT NULL,
    workspace_id TEXT NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    app          TEXT NOT NULL,
    criticality  TEXT NOT NULL,
    created_at   TIMESTAMP NOT NULL,
    PRIMARY KEY (workspace_id, app)
);

-- +goose Down
DROP TABLE app_criticality;
ALTER TABLE instances DROP COLUMN criticality;
ALTER TABLE services DROP COLUMN criticality;
