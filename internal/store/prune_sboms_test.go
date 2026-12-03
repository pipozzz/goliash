// Copyright 2026 The Goliash Authors
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"testing"
	"time"
)

func TestPruneSBOMs(t *testing.T) {
	forEachDialect(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		f := setup(t, s)
		sc := f.ws.Scope()
		now := time.Now().UTC()
		in := func(digest string) Instance {
			return Instance{
				TargetID: f.tgt.ID, EnvironmentID: f.env.ID, WorkloadID: "w" + digest, WorkloadName: "api" + digest,
				ContainerName: "api", Image: "ghcr.io/acme/api:" + digest[7:], Tag: digest[7:], Digest: digest, Running: 1, IsMain: true,
			}
		}
		apply := func(at time.Time, up []Instance, remove ...string) {
			t.Helper()
			if err := s.ApplySnapshot(ctx, SnapshotChanges{Scope: sc, SnapshotID: NewID(), TargetID: f.tgt.ID, At: at, Upsert: up, Remove: remove}); err != nil {
				t.Fatal(err)
			}
		}
		idOf := func(digest string) string {
			t.Helper()
			all, _ := s.ListActiveInstances(ctx, sc)
			for _, i := range all {
				if i.Digest == digest {
					return i.ID
				}
			}
			t.Fatalf("%s not running", digest)
			return ""
		}
		// gone: stopped 450 days ago; running: still runs; recent: stopped 10 days ago.
		apply(now.Add(-500*24*time.Hour), []Instance{in("sha256:gone"), in("sha256:running"), in("sha256:recent")})
		apply(now.Add(-450*24*time.Hour), nil, idOf("sha256:gone"))
		apply(now.Add(-10*24*time.Hour), nil, idOf("sha256:recent"))
		if err := s.SetReleaseImage(ctx, sc, ReleaseImage{Repo: "ghcr.io/acme/api", Tag: "2.0", Digest: "sha256:release"}); err != nil {
			t.Fatal(err)
		}

		old := now.Add(-420 * 24 * time.Hour)
		s.now = func() time.Time { return old }
		for _, d := range []string{"sha256:gone", "sha256:running", "sha256:recent", "sha256:release", "sha256:never"} {
			if err := s.SetImageSBOM(ctx, sc, ImageSBOM{Repo: "ghcr.io/acme/api", Digest: d, Purls: []string{"pkg:deb/debian/openssl@3.0.11"}}); err != nil {
				t.Fatal(err)
			}
		}
		s.now = func() time.Time { return now }
		// Read a moment ago (goliash verify, a scan): kept although nothing runs it.
		if err := s.SetImageSBOM(ctx, sc, ImageSBOM{Repo: "ghcr.io/acme/api", Digest: "sha256:fresh"}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ListImageSBOMs(ctx, sc); err != nil { // cached, so the prune must drop the cache too
			t.Fatal(err)
		}

		n, err := s.PruneSBOMs(ctx, now.Add(-sbomKept))
		if err != nil || n != 2 {
			t.Fatalf("pruned %d, %v; want gone and never", n, err)
		}
		left, err := s.ListImageSBOMs(ctx, sc)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range []string{"sha256:running", "sha256:recent", "sha256:release", "sha256:fresh"} {
			if _, ok := left["ghcr.io/acme/api@"+d]; !ok {
				t.Errorf("%s pruned", d)
			}
		}
		if len(left) != 4 {
			t.Fatalf("left %d SBOMs, want 4", len(left))
		}
	})
}
