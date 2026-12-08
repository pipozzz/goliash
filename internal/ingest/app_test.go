// Copyright 2026 The Goliash Authors
// SPDX-License-Identifier: AGPL-3.0-only

package ingest

import (
	"strings"
	"testing"

	"github.com/pipozzz/goliash/internal/store"
)

func TestWorkloadApp(t *testing.T) {
	for _, c := range []struct {
		labels            map[string]string
		custom, ns        string
		wantApp, wantFrom string
		kind, name        string
	}{
		{map[string]string{"team-app": "billing", "app.kubernetes.io/part-of": "shop"}, "team-app", "prod", "billing", "team-app", "", ""},
		{map[string]string{"app.kubernetes.io/part-of": "shop", "app.kubernetes.io/instance": "shop-api"}, "", "prod", "shop", "app.kubernetes.io/part-of", "", ""},
		{map[string]string{"app.kubernetes.io/instance": "my-release"}, "team-app", "prod", "my-release", "app.kubernetes.io/instance", "", ""},
		{map[string]string{"goliash.app": "x", "app.kubernetes.io/part-of": "y"}, "", "", "x", "goliash.app", "", ""},
		{map[string]string{"com.docker.compose.project": "stack"}, "", "", "stack", "com.docker.compose.project", "", ""},
		{map[string]string{"app.kubernetes.io/name": "api"}, "", "payments", "payments", "namespace", "", ""},
		{nil, "", "", "", "", "", ""},
		{nil, "", "default", "gitea", "nomad job", "nomad_job", "gitea"},
		{map[string]string{"goliash.app": "forge"}, "", "default", "forge", "goliash.app", "nomad_job", "gitea"},
		{nil, "", "velin-lawrio-ysp9bd", "velin-lawrio", "compose project", "compose_service", "db"},
		{nil, "", "shop", "shop", "compose project", "swarm_service", "api"},
		// AWS: the stack, not the region.
		{map[string]string{"aws:cloudformation:stack-name": "firefish-api-dev-adam"}, "", "eu-central-1", "firefish-api-dev-adam", "CloudFormation stack", "lambda_function", "f"},
		{map[string]string{"aws:cloudformation:stack-name": "shop-api-ApiStack-1A2B3C4D5E6F"}, "", "eu-central-1", "shop-api", "CloudFormation stack", "lambda_function", "f"},
		{map[string]string{"aws:cloudformation:stack-name": "billing", "goliash.app": "payments"}, "", "eu-central-1", "payments", "goliash.app", "lambda_function", "f"},
		{map[string]string{"copilot-application": "shop", "aws:cloudformation:stack-name": "shop-prod-api"}, "", "prod-cluster", "shop", "copilot-application", "ecs_service", "api"},
	} {
		app, from := workloadApp(c.labels, c.custom, c.ns, c.kind, c.name)
		if app != c.wantApp || from != c.wantFrom {
			t.Errorf("%v: %s from %s, want %s from %s", c.labels, app, from, c.wantApp, c.wantFrom)
		}
	}
}

func TestWithoutGeneratedSuffix(t *testing.T) {
	for in, want := range map[string]string{
		"cefiro-db-wruzyw":      "cefiro-db",
		"auth-authentik-ggmijo": "auth-authentik",
		"goliash-db-qm1ia8":     "goliash-db",
		"code-server":           "code-server",
		"gitea":                 "gitea",
		"my-app-Backup":         "my-app-Backup",
		"shop-api-v2":           "shop-api-v2",
	} {
		if got := withoutGeneratedSuffix(in); got != want {
			t.Errorf("%s -> %s, want %s", in, got, want)
		}
	}
	if app, src := workloadApp(nil, "", "default", "nomad_job", "cefiro-redis-gxs2nz"); app != "cefiro-redis" || src != "nomad job" {
		t.Errorf("nomad job %s %s", app, src)
	}
	if app, _ := workloadApp(map[string]string{"app.kubernetes.io/part-of": "shop-web-abc123"}, "", "", "", ""); app != "shop-web-abc123" {
		t.Error("an explicit label lost its suffix")
	}
}

func TestWorkloadTeam(t *testing.T) {
	for labels, want := range map[string]string{
		"goliash.team=payments,team=x": "payments", "team=checkout": "checkout", "owner=sre": "sre",
		"app.kubernetes.io/team=platform": "platform", "app=web": "",
	} {
		m := map[string]string{}
		for _, kv := range strings.Split(labels, ",") {
			k, v, _ := strings.Cut(kv, "=")
			m[k] = v
		}
		if got := workloadTeam(m); got != want {
			t.Errorf("%s: %q, want %q", labels, got, want)
		}
	}
}

func TestWorkloadCriticality(t *testing.T) {
	for labels, want := range map[string]string{
		"goliash.criticality=Critical":                          store.CriticalityCritical,
		"goliash.dev/criticality=high":                          store.CriticalityHigh,
		"goliash.criticality=bogus,goliash.dev/criticality=low": store.CriticalityLow,
		"goliash.criticality=medium":                            store.CriticalityNormal,
		"criticality=critical":                                  "",
	} {
		m := map[string]string{}
		for _, kv := range strings.Split(labels, ",") {
			k, v, _ := strings.Cut(kv, "=")
			m[k] = v
		}
		if got := workloadCriticality(m); got != want {
			t.Errorf("%s: %q, want %q", labels, got, want)
		}
	}
}
