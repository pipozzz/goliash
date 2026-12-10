// Copyright 2026 The Goliash Authors
// SPDX-License-Identifier: AGPL-3.0-only

package ui

import (
	"context"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/pipozzz/goliash/internal/store"
)

// An admin sets remediation deadlines on the Security page; Updates, its CSV and the Security page then say what is
// due. A member may not set them.
func TestRemediationDeadlines(t *testing.T) {
	e := newUIEnv(t)
	ctx := context.Background()
	admin, member, viewer := e.as(store.RoleAdmin), e.as(store.RoleMember), e.as(store.RoleViewer)
	svc, _ := e.st.GetServiceByName(ctx, e.ws.Scope(), e.serviceOf("evil"))
	if _, err := e.st.InsertReleases(ctx, e.ws.Scope(), svc.ID, []string{"1.28.0"}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetReleaseSecurity(ctx, e.ws.Scope(), svc.ID, "1.28.0", "CVE-2026-1"); err != nil {
		t.Fatal(err)
	}
	_ = e.ui.checker.EvaluateDrift(ctx, e.ws.Scope())
	if _, page := get(t, viewer, e.srv.URL+"/updates", nil); strings.Contains(page, "due in") {
		t.Fatal("a deadline before any is set")
	}
	form := url.Values{"exploited": {"7"}, "security": {"3"}, "eol": {"30"}}
	if code, _, _ := post(t, member, e.srv.URL+"/security/deadlines", form); code != 403 && code != 404 {
		t.Fatalf("a member set deadlines: %d", code)
	}
	if code, _, _ := post(t, admin, e.srv.URL+"/security/deadlines", url.Values{"exploited": {"5"}, "security": {"3"}, "eol": {"30"}}); code >= 400 {
		t.Fatalf("odd days accepted? %d", code)
	}
	if rem, _ := e.st.Remediation(ctx, e.ws.Scope()); rem.Any() {
		t.Fatalf("days off the list were saved: %+v", rem)
	}
	post(t, admin, e.srv.URL+"/security/deadlines", form)
	if rem, _ := e.st.Remediation(ctx, e.ws.Scope()); !reflect.DeepEqual(rem, store.Remediation{Exploited: 7, Security: 3, EOL: 30}) {
		t.Fatalf("deadlines %+v", rem)
	}
	_, page := get(t, viewer, e.srv.URL+"/updates", nil)
	if !strings.Contains(page, `class="badge warn" href="/security#deadlines"`) || !strings.Contains(page, ">due in 3 days</a>") {
		t.Error("Updates does not mark the deadline")
	}
	_, body := get(t, viewer, e.srv.URL+"/updates.csv", nil)
	if !strings.Contains(body, ",due,days_left,") || !strings.Contains(body, ",3,") {
		t.Errorf("CSV misses the deadline: %q", body)
	}
	if _, body = get(t, viewer, e.srv.URL+"/updates?due=over", nil); strings.Contains(body, "1.28.0</") {
		t.Error("due=over shows an upgrade that is not past its deadline")
	}
	_, page = get(t, viewer, e.srv.URL+"/security", nil)
	for _, want := range []string{`id="deadlines"`, "security fix: 3 days", "nothing past deadline", "1 due within a week"} {
		if !strings.Contains(page, want) {
			t.Errorf("Security page misses %q", want)
		}
	}
	if strings.Contains(page, `action="/security/deadlines"`) {
		t.Error("a viewer is offered the deadlines form")
	}
	post(t, admin, e.srv.URL+"/security/deadlines", url.Values{"exploited": {"0"}, "security": {"0"}, "eol": {"0"}})
	if rem, _ := e.st.Remediation(ctx, e.ws.Scope()); rem.Any() {
		t.Fatalf("deadlines not cleared: %+v", rem)
	}
}

// Critical services can have deadlines of their own: an admin sets them per level on the Security page, a member
// makes a service critical on its page or its application, and Updates then counts its deadline from that level.
func TestCriticalityDeadlines(t *testing.T) {
	e := newUIEnv(t)
	ctx := context.Background()
	admin, member, viewer := e.as(store.RoleAdmin), e.as(store.RoleMember), e.as(store.RoleViewer)
	name := e.serviceOf("evil")
	svc, _ := e.st.GetServiceByName(ctx, e.ws.Scope(), name)
	if _, err := e.st.InsertReleases(ctx, e.ws.Scope(), svc.ID, []string{"1.28.0"}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetReleaseSecurity(ctx, e.ws.Scope(), svc.ID, "1.28.0", "CVE-2026-1"); err != nil {
		t.Fatal(err)
	}
	_ = e.ui.checker.EvaluateDrift(ctx, e.ws.Scope())
	form := url.Values{"exploited": {"7"}, "security": {"30"}, "eol": {"30"}, "critical_security": {"3"}, "low_security": {"0"}, "high_exploited": {""}}
	if code, _, _ := post(t, admin, e.srv.URL+"/security/deadlines", url.Values{"exploited": {"7"}, "security": {"30"}, "eol": {"30"}, "critical_security": {"5"}}); code >= 400 {
		t.Fatalf("odd days: %d", code)
	}
	if rem, _ := e.st.Remediation(ctx, e.ws.Scope()); rem.Any() {
		t.Fatalf("days off the list were saved: %+v", rem)
	}
	post(t, admin, e.srv.URL+"/security/deadlines", form)
	rem, _ := e.st.Remediation(ctx, e.ws.Scope())
	if rem.For(store.CriticalityCritical).Security != 3 || rem.For(store.CriticalityLow) != (store.Days{Exploited: 7, EOL: 30}) || rem.For(store.CriticalityHigh) != rem.For(store.CriticalityNormal) {
		t.Fatalf("deadlines %+v", rem)
	}
	if _, page := get(t, viewer, e.srv.URL+"/updates", nil); !strings.Contains(page, "Remediation deadline (security fix)") || strings.Contains(page, ">due in 3 days</a>") || strings.Contains(page, "critical service") {
		t.Error("a normal service does not get the normal deadline")
	}
	_, page := get(t, viewer, e.srv.URL+"/security", nil)
	for _, want := range []string{"Critical — exploited vulnerability: 7 days · security fix: 3 days", "Low — exploited vulnerability: 7 days · security fix: none"} {
		if !strings.Contains(page, want) {
			t.Errorf("Security page misses %q", want)
		}
	}
	_, page = get(t, admin, e.srv.URL+"/security", nil)
	// The form says which services the normal row covers and what an empty field means.
	for _, want := range []string{"default, no criticality set", "empty fields as normal", "Normal is the default"} {
		if !strings.Contains(page, want) {
			t.Errorf("deadlines form misses %q", want)
		}
	}
	if !strings.Contains(page, `name="critical_security"`) || !strings.Contains(page, `<option value="">as normal</option>`) {
		t.Error("the form has no levels")
	}

	// A viewer may not set it; a member makes the service critical on its page.
	path := e.srv.URL + "/services/" + url.PathEscape(name) + "/criticality"
	if code, _, _ := post(t, viewer, path, url.Values{"criticality": {"critical"}}); code != 403 && code != 404 {
		t.Fatalf("a viewer set the criticality: %d", code)
	}
	if code, _, _ := post(t, member, path, url.Values{"criticality": {"urgent"}}); code >= 400 {
		t.Fatalf("an unknown level: %d", code)
	}
	if got, _ := e.st.GetServiceByName(ctx, e.ws.Scope(), name); got.Criticality != "" {
		t.Fatalf("an unknown level was saved: %q", got.Criticality)
	}
	post(t, member, path, url.Values{"criticality": {"critical"}})
	_, page = get(t, viewer, e.srv.URL+"/updates", nil)
	if !strings.Contains(page, ">due in 3 days</a>") || !strings.Contains(page, ">critical service</span>") {
		t.Error("Updates does not count a critical service's deadline from its level")
	}
	if _, page = get(t, member, e.srv.URL+"/services/"+url.PathEscape(name), nil); !strings.Contains(page, `<option value="critical" selected>Critical</option>`) {
		t.Error("the service page does not show its level")
	}

	// Back to its applications: an application's level counts for it.
	post(t, member, path, url.Values{"criticality": {""}})
	_, page = get(t, member, e.srv.URL+"/services/"+url.PathEscape(name), nil)
	if !strings.Contains(page, "Normal (default)") {
		t.Error("the service page does not say it is normal by default")
	}
	apps, _ := e.st.AppCriticalities(ctx, e.ws.Scope())
	if len(apps) != 0 {
		t.Fatalf("app levels before any %v", apps)
	}
	if code, _, _ := post(t, member, e.srv.URL+"/apps/criticality", url.Values{"app": {"some-app"}, "criticality": {"low"}}); code >= 400 {
		t.Fatalf("app criticality: %d", code)
	}
	if apps, _ = e.st.AppCriticalities(ctx, e.ws.Scope()); apps["some-app"] != store.CriticalityLow {
		t.Fatalf("app levels %v", apps)
	}
	post(t, member, e.srv.URL+"/apps/criticality", url.Values{"app": {"some-app"}, "criticality": {""}})
	if apps, _ = e.st.AppCriticalities(ctx, e.ws.Scope()); len(apps) != 0 {
		t.Fatalf("app level not forgotten %v", apps)
	}
}

// Deadlines for any newer release and the minimum release age are saved from the same form; an older form without
// them keeps working, and a release that fixes vulnerabilities does not wait.
func TestJumpDeadlinesForm(t *testing.T) {
	e := newUIEnv(t)
	ctx := context.Background()
	admin, viewer := e.as(store.RoleAdmin), e.as(store.RoleViewer)
	svc, _ := e.st.GetServiceByName(ctx, e.ws.Scope(), e.serviceOf("evil"))
	if _, err := e.st.InsertReleases(ctx, e.ws.Scope(), svc.ID, []string{"1.28.0"}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetReleaseSecurity(ctx, e.ws.Scope(), svc.ID, "1.28.0", "CVE-2026-1"); err != nil {
		t.Fatal(err)
	}
	_ = e.ui.checker.EvaluateDrift(ctx, e.ws.Scope())
	form := url.Values{
		"exploited": {"7"}, "security": {"30"}, "eol": {"30"}, "patch": {"14"}, "minor": {"60"}, "major": {"365"},
		"critical_patch": {"7"}, "low_minor": {"0"}, "min_age": {"3"}, "exposed_stricter": {"on"},
	}
	if code, _, _ := post(t, admin, e.srv.URL+"/security/deadlines", url.Values{"exploited": {"7"}, "security": {"30"}, "eol": {"30"}, "min_age": {"5"}}); code >= 400 {
		t.Fatalf("odd age: %d", code)
	}
	if rem, _ := e.st.Remediation(ctx, e.ws.Scope()); rem.Any() || rem.MinAge != 0 {
		t.Fatalf("an age off the list was saved: %+v", rem)
	}
	post(t, admin, e.srv.URL+"/security/deadlines", form)
	rem, _ := e.st.Remediation(ctx, e.ws.Scope())
	if d := rem.For(store.CriticalityCritical); d.Patch != 7 || d.Minor != 60 || d.Major != 365 || rem.MinAge != 3 {
		t.Fatalf("critical %+v, min age %d", d, rem.MinAge)
	}
	if d := rem.For(store.CriticalityLow); d.Minor != 0 || d.Patch != 14 || !rem.ExposedStricter {
		t.Fatalf("low %+v, exposed stricter %v", d, rem.ExposedStricter)
	}
	// The monthly report shows the deadlines per level and the rules besides days.
	code, report := get(t, viewer, e.srv.URL+"/security/report", nil)
	for _, want := range []string{"<th>Criticality</th><th>Exploited in the wild</th>", "count one level more critical", "New releases wait 3 days"} {
		if code != 200 || !strings.Contains(report, want) {
			t.Errorf("report (%d) misses %q", code, want)
		}
	}
	if _, body := get(t, viewer, e.srv.URL+"/security/report.csv", nil); !strings.Contains(body, ",criticality,deadline_days") {
		t.Errorf("report CSV header %q", strings.SplitN(body, "\n", 2)[0])
	}
	_, page := get(t, viewer, e.srv.URL+"/security", nil)
	for _, want := range []string{"New releases wait 3 days", "Exposed services count one level more critical", "Critical — exploited vulnerability: 7 days · security fix: 30 days · end of life: 30 days · patch: 7 days · minor: 60 days · major: 365 days"} {
		if !strings.Contains(page, want) {
			t.Errorf("Security page misses %q", want)
		}
	}
	if _, page = get(t, viewer, e.srv.URL+"/updates", nil); strings.Contains(page, "waits until") {
		t.Error("a release that fixes vulnerabilities waits for the minimum age")
	}
	// The form as it was: no jumps, no age.
	post(t, admin, e.srv.URL+"/security/deadlines", url.Values{"exploited": {"7"}, "security": {"30"}, "eol": {"30"}})
	if rem, _ = e.st.Remediation(ctx, e.ws.Scope()); rem.Patch != 0 || rem.MinAge != 0 || rem.Exploited != 7 {
		t.Fatalf("older form %+v", rem)
	}
}

// An admin can have the deadlines form filled with recommended days: nothing is saved until the form is, and
// the form as filled saves exactly the recommended deadlines. A viewer gets no form.
func TestRecommendedDeadlines(t *testing.T) {
	e := newUIEnv(t)
	ctx := context.Background()
	admin, viewer := e.as(store.RoleAdmin), e.as(store.RoleViewer)
	_, page := get(t, admin, e.srv.URL+"/security", nil)
	if !strings.Contains(page, "?deadlines=recommended") || strings.Contains(page, "Recommended deadlines are filled in") {
		t.Fatal("the form offers no recommended deadlines")
	}
	_, page = get(t, admin, e.srv.URL+"/security?deadlines=recommended", nil)
	if !strings.Contains(page, "Recommended deadlines are filled in") {
		t.Fatal("no notice on the filled form")
	}
	if rem, _ := e.st.Remediation(ctx, e.ws.Scope()); rem.Any() {
		t.Fatalf("filling the form saved deadlines: %+v", rem)
	}
	form := filledForm(page)
	if form.Get("security") != "30" || form.Get("critical_exploited") != "3" || form.Get("high_eol") != "" || form.Get("min_age") != "3" || form.Get("exposed_stricter") != "on" {
		t.Fatalf("filled form %v", form)
	}
	post(t, admin, e.srv.URL+"/security/deadlines", form)
	got, _ := e.st.Remediation(ctx, e.ws.Scope())
	if want := recommendedDeadlines(store.Remediation{}); !reflect.DeepEqual(got, want) {
		t.Fatalf("saved %+v, want %+v", got, want)
	}
	if _, page := get(t, viewer, e.srv.URL+"/security?deadlines=recommended", nil); strings.Contains(page, "Recommended deadlines are filled in") {
		t.Fatal("a viewer got the form")
	}
}

var (
	selectRe   = regexp.MustCompile(`(?s)<select name="([a-z_]+)"[^>]*>(.*?)</select>`)
	selectedRe = regexp.MustCompile(`<option value="([0-9]*)" selected`)
	checkedRe  = regexp.MustCompile(`<input type="checkbox" name="([a-z_]+)" checked`)
)

// filledForm reads what the deadlines form would send as rendered: each select's selected option and each
// checked box.
func filledForm(page string) url.Values {
	i := strings.Index(page, `action="/security/deadlines"`)
	page = page[i : i+strings.Index(page[i:], "</form>")]
	form := url.Values{}
	for _, m := range selectRe.FindAllStringSubmatch(page, -1) {
		v := ""
		if s := selectedRe.FindStringSubmatch(m[2]); s != nil {
			v = s[1]
		}
		form.Set(m[1], v)
	}
	for _, m := range checkedRe.FindAllStringSubmatch(page, -1) {
		form.Set(m[1], "on")
	}
	return form
}
