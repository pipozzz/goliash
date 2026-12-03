-- Copyright 2026 The Goliash Authors
-- SPDX-License-Identifier: AGPL-3.0-only

-- +goose Up
-- FIRST's Exploit Prediction Scoring System per CVE: the probability it is exploited in the next 30 days, and the
-- share of CVEs scored lower. Read daily for the CVEs Goliash knows of, to put the likely exploited first.
CREATE TABLE epss (
    cve        TEXT PRIMARY KEY,
    score      DOUBLE PRECISION NOT NULL,
    percentile DOUBLE PRECISION NOT NULL,
    scored_on  TEXT NOT NULL,
    fetched_at TIMESTAMP NOT NULL
);

-- +goose Down
DROP TABLE epss;
