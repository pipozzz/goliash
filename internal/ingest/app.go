// Copyright 2026 The Goliash Authors
// SPDX-License-Identifier: AGPL-3.0-only

package ingest

import (
	"regexp"
	"strings"

	"github.com/pipozzz/goliash/internal/mapping"
	"github.com/pipozzz/goliash/internal/store"
)

// appLabels are the labels that name the application a workload belongs to, most
// specific first: Goliash's own, the Kubernetes recommended labels (part-of groups
// the components of one application; instance is usually the Helm release), the
// older Helm release label, and Compose and Swarm projects.
var appLabels = []string{
	"goliash.app",
	"app.kubernetes.io/part-of",
	"app.kubernetes.io/instance",
	"release",
	"com.docker.compose.project",
	"com.docker.stack.namespace",
}

// workloadApp names the application of a workload and says where the name came
// from: custom (a workspace's own label key, tried first), one of appLabels, or the
// namespace when no label names it. A Nomad job is an application of its own, so
// without a label its name stands in, not the (usually shared) namespace; a Compose
// service's or Swarm service's namespace is its project or stack.
func workloadApp(labels map[string]string, custom, namespace, kind, name string) (app, source string) {
	if custom != "" {
		if v := strings.TrimSpace(labels[custom]); v != "" {
			return v, custom
		}
	}
	for _, k := range appLabels {
		if v := strings.TrimSpace(labels[k]); v != "" {
			if k == "com.docker.compose.project" || k == "com.docker.stack.namespace" {
				v = withoutGeneratedSuffix(v)
			}
			return v, k
		}
	}
	// AWS: the CloudFormation stack (SAM, Serverless, CDK and Copilot deploy through it) or Copilot's application
	// groups a region's functions and services, where the namespace is only the region or the cluster.
	if v := strings.TrimSpace(labels["copilot-application"]); v != "" {
		return v, "copilot-application"
	}
	if v := strings.TrimSpace(labels[cfnStackTag]); v != "" {
		return nestedStackSuffix.ReplaceAllString(v, ""), "CloudFormation stack"
	}
	if kind == "nomad_job" && name != "" {
		return withoutGeneratedSuffix(name), "nomad job"
	}
	// The Docker collector reports a Compose project (and Swarm a stack) as the
	// namespace: there it names the application, not an environment.
	if (kind == "compose_service" || kind == "swarm_service") && namespace != "" {
		return withoutGeneratedSuffix(namespace), "compose project"
	}
	if namespace != "" {
		return withoutGeneratedSuffix(namespace), "namespace"
	}
	return "", ""
}

// cfnStackTag is the tag CloudFormation puts on what a stack creates.
const cfnStackTag = "aws:cloudformation:stack-name"

// nestedStackSuffix is what CloudFormation adds to a nested stack's name: shop-api-ApiStack-1A2B3C4D5E6F.
var nestedStackSuffix = regexp.MustCompile(`-[A-Za-z0-9]+Stack-[A-Z0-9]{8,14}$|-[A-Z0-9]{12,14}$`)

// withoutGeneratedSuffix drops the random suffix platforms add to the names they
// generate (see mapping.StableName).
func withoutGeneratedSuffix(name string) string { return mapping.StableName(name) }

// teamLabels name the team that owns a workload, most specific first.
var teamLabels = []string{"goliash.team", "team", "owner", "app.kubernetes.io/team"}

// workloadTeam is the team a workload's labels name, if any.
func workloadTeam(labels map[string]string) string {
	for _, k := range teamLabels {
		if v := strings.TrimSpace(labels[k]); v != "" {
			return v
		}
	}
	return ""
}

// criticalityLabels give how much a workload matters, most specific first.
var criticalityLabels = []string{"goliash.criticality", "goliash.dev/criticality"}

// workloadCriticality is the level a workload's labels give (store.CriticalityCritical …), if they name one.
func workloadCriticality(labels map[string]string) string {
	for _, k := range criticalityLabels {
		if c := store.ParseCriticality(labels[k]); c != "" {
			return c
		}
	}
	return ""
}
