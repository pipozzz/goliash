// Copyright 2026 The Goliash Authors
// SPDX-License-Identifier: AGPL-3.0-only

package ui

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/pipozzz/goliash/internal/store"
)

// While OSV has not answered for an image's packages, Security says it is looking them up instead of "0 known
// vulnerabilities".
func TestSecurityVulnsPending(t *testing.T) {
	e := newUIEnv(t)
	ctx := context.Background()
	sc := e.ws.Scope()
	envs, _ := e.st.ListEnvironments(ctx, sc)
	prod := envs[len(envs)-1]
	tg, _ := e.st.CreateTarget(ctx, store.Target{Scope: sc, EnvironmentID: prod.ID, Platform: "kubernetes", Name: "prod-pending"})
	svc, _ := e.st.EnsureService(ctx, sc, "shop-api")
	if err := e.st.ApplySnapshot(ctx, store.SnapshotChanges{Scope: sc, TargetID: tg.ID, SnapshotID: store.NewID(), At: time.Now(), Upsert: []store.Instance{{
		TargetID: tg.ID, EnvironmentID: prod.ID, ServiceID: svc.ID, WorkloadID: "shop", WorkloadKind: "deployment", WorkloadName: "shop-api",
		ContainerName: "app", Image: "ghcr.io/acme/shop-api:2.0.0", Tag: "2.0.0", Digest: "sha256:bb", Running: 1, IsMain: true,
	}}}); err != nil {
		t.Fatal(err)
	}
	pkg := "pkg:npm/left-pad@1.0.0"
	_ = e.st.SetImageSBOM(ctx, sc, store.ImageSBOM{Repo: "ghcr.io/acme/shop-api", Digest: "sha256:bb", Purls: []string{pkg}, Source: "sbom"})
	viewer := e.as(store.RoleViewer)
	if _, page := get(t, viewer, e.srv.URL+"/security", nil); !strings.Contains(page, "Looking up the packages of 1 image on OSV") || strings.Contains(page, "0 known vulnerabilities") {
		t.Error("Security says 0 known vulnerabilities while OSV has not answered")
	}
	_ = e.st.SetPackageVulns(ctx, map[string][]string{pkg: {}})
	if _, page := get(t, viewer, e.srv.URL+"/security", nil); !strings.Contains(page, "0 known vulnerabilities") || strings.Contains(page, "Looking up the packages") {
		t.Error("once OSV answered, Security does not count")
	}
}
