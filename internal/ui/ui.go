// Copyright 2026 The Goliash Authors
// SPDX-License-Identifier: AGPL-3.0-only

package ui

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/a-h/templ"

	"github.com/pipozzz/goliash/internal/api"
	"github.com/pipozzz/goliash/internal/auth"
	"github.com/pipozzz/goliash/internal/demo"
	"github.com/pipozzz/goliash/internal/goli"
	"github.com/pipozzz/goliash/internal/mapping"
	"github.com/pipozzz/goliash/internal/notifier"
	"github.com/pipozzz/goliash/internal/registry"
	"github.com/pipozzz/goliash/internal/store"
	"github.com/pipozzz/goliash/internal/tokens"
	"github.com/pipozzz/goliash/internal/versions"
)

//go:embed static
var static embed.FS

// assetVersion changes whenever an embedded asset changes, so browsers can cache
// /static files for long and still pick up new ones after an upgrade.
var assetVersion = func() string {
	h := sha256.New()
	_ = fs.WalkDir(static, "static", func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := static.ReadFile(path)
			h.Write(b)
		}
		return nil
	})
	return hex.EncodeToString(h.Sum(nil))[:12]
}()

func asset(name string) string { return "/static/" + name + "?v=" + assetVersion }

// Server renders the web UI.
type Server struct {
	store       *store.Store
	auth        *auth.Auth
	checker     *versions.Checker
	notify      *notifier.Notifier
	hub         *Hub
	log         *slog.Logger
	publicURL   string
	smtp        bool
	pushSubject string
	version     string
	updateCheck bool
	argoCDURL   string
	pulls       PullRequester
	autoMu      sync.Mutex
	autoFailed  map[string]time.Time // automatic pull requests that could not be opened, and when
	autoHeld    map[string]string    // automatic pull requests held for a person, and why
	snapshots   SnapshotSink
	goli        *goli.Assistant
	goliCache   goliCache
	slack       *SlackConfig // Goli answers Slack's /goli command
	slackHooks  string       // where Slack response URLs may point
	slackHTTP   *http.Client
	goliDemo    bool       // Goli answers on the public demo too
	goliDocs    *goli.Docs // Goli on a website, for its usage on the Status page
	api         http.Handler
	oauthHTTP   *http.Client // fetches apps' client metadata documents, from the internet only

	favMu    sync.Mutex
	favicons map[string]cachedFavicon // per workspace
}

// Options wire the UI to the rest of the server.
type Options struct {
	GoliSeason string // GOLIASH_GOLI_SEASON: "" by the calendar, "off", or a season Goli always wears
	Store      *store.Store
	Auth       *auth.Auth
	Checker    *versions.Checker
	Notifier   *notifier.Notifier
	Hub        *Hub
	Log        *slog.Logger
	PublicURL  string
	SMTP       bool   // whether e-mail is configured
	Version    string // the server's release
	// UpdateCheck lets the status page ask Goliash's registry for a newer release of Goliash.
	UpdateCheck bool
	// ArgoCDURL is the Argo CD UI (GOLIASH_ARGOCD_URL), for links to applications; empty, no links.
	ArgoCDURL string
	// PullRequests opens upgrades as pull requests in GitOps repositories (GOLIASH_GITOPS_TOKEN); nil, no button.
	PullRequests PullRequester
	// PushSubject is who web pushes come from; empty when the server has no https
	// address or mail sender to give, and Apple's push service refuses them.
	PushSubject string
	// Snapshots processes the versions people enter by hand like collected ones.
	Snapshots SnapshotSink
	// Goli answers questions when an AI provider is configured; API serves the REST API it reads through.
	Goli *goli.Assistant
	API  http.Handler
	// GoliInDemo lets Goli answer on a public demo, where anyone may ask: per visitor address, not per the one
	// shared demo user.
	GoliInDemo bool
	// GoliDocs is Goli answering from the documentation for a website, when on.
	GoliDocs *goli.Docs
	// Slack lets a Slack app's /goli command ask Goli; nil keeps it off.
	Slack *SlackConfig
}

// siteDescription is what link previews say about any page.
const siteDescription = "What runs where, on which version: one matrix of every service in every environment, " +
	"across Kubernetes, ECS, Lambda, Nomad, Swarm and Docker, with drift, new releases and end of life."

// publicBase is the server's public URL, for absolute links in link previews.
var publicBase string

// New returns the UI server.
func New(o Options) *Server {
	publicBase = strings.TrimSuffix(o.PublicURL, "/")
	goliSeasonSetting = o.GoliSeason
	return &Server{
		store: o.Store, auth: o.Auth, checker: o.Checker, notify: o.Notifier, hub: o.Hub, log: o.Log,
		publicURL: strings.TrimSuffix(o.PublicURL, "/"), smtp: o.SMTP, pushSubject: o.PushSubject, version: o.Version, updateCheck: o.UpdateCheck, argoCDURL: o.ArgoCDURL, pulls: o.PullRequests, autoFailed: map[string]time.Time{}, autoHeld: map[string]string{},
		snapshots: o.Snapshots, goli: o.Goli, api: o.API, goliDemo: o.GoliInDemo, goliDocs: o.GoliDocs,
		oauthHTTP: publicOnlyClient(),
		slack:     o.Slack, slackHooks: slackHooks, slackHTTP: &http.Client{Timeout: 20 * time.Second},
	}
}

// Register adds the UI routes to mux.
func (s *Server) Register(mux *http.ServeMux) {
	sub, _ := fs.Sub(static, "static")
	files := http.StripPrefix("/static/", http.FileServer(http.FS(sub)))
	mux.Handle("GET /static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		files.ServeHTTP(w, r)
	}))
	mux.HandleFunc("GET /sw.js", s.serviceWorker)
	mux.HandleFunc("GET /badge/{ws}/{file}", s.badge)
	mux.HandleFunc("GET /manifest.webmanifest", s.manifest)
	mux.HandleFunc("GET /splash/{size}", s.splash)
	s.oauthRoutes(mux)
	mux.HandleFunc("GET /login", s.login)
	mux.HandleFunc("GET /login/2fa", s.secondFactorPage)
	mux.HandleFunc("GET /login/link", s.linkConfirm)
	mux.HandleFunc("GET /setup", s.setupPage)
	mux.HandleFunc("/", s.notFound)

	v, m, a := store.RoleViewer, store.RoleMember, store.RoleAdmin
	mux.Handle("GET /{$}", s.page(v, s.matrix))
	mux.Handle("GET /ui/matrix", s.page(v, s.matrixGrid))
	mux.Handle("GET /ui/timeline", s.page(v, s.timeline))
	mux.Handle("GET /status", s.page(v, s.status))
	mux.Handle("GET /ui/stream", s.page(v, s.stream))
	mux.Handle("GET /services/{name}", s.page(v, s.service))
	mux.Handle("POST /services/{name}/policy", s.page(m, s.savePolicy))
	mux.Handle("POST /services/{name}/team", s.page(m, s.setServiceTeam))
	mux.Handle("POST /services/{name}/criticality", s.page(m, s.setServiceCriticality))
	mux.Handle("POST /services/team", s.page(m, s.setServicesTeam))
	mux.Handle("POST /services/{name}/gitops/pr", s.page(m, s.openGitOpsPR))
	mux.Handle("POST /updates/prs", s.page(m, s.openBulkPRs))
	mux.Handle("GET /delivery/promote-app/preview", s.page(v, s.previewAppPromotion))
	mux.Handle("POST /delivery/promote-app", s.page(m, s.openAppPromotion))
	mux.Handle("GET /services/{name}/gitops/preview", s.page(store.RoleViewer, s.previewGitOpsPR))
	mux.Handle("POST /delivery/promote", s.page(m, s.promotePR))
	mux.Handle("POST /services/{name}/manual", s.page(m, s.setManualVersion))
	mux.Handle("GET /services/new", s.page(m, s.newService))
	mux.Handle("POST /services/new", s.page(m, s.createService))
	mux.Handle("POST /services/{name}/ack", s.page(m, s.ack))
	mux.Handle("POST /services/{name}/check", s.page(m, s.checkNow))
	mux.Handle("GET /events", s.page(v, s.events))
	// The menu calls the page History: its address as one would guess it.
	mux.HandleFunc("GET /history", func(w http.ResponseWriter, r *http.Request) {
		target := url.URL{Path: "/events", RawQuery: r.URL.Query().Encode()} // a path of this site, the filters re-encoded
		http.Redirect(w, r, target.String(), http.StatusMovedPermanently)    //nolint:gosec // fixed same-site path
	})
	mux.Handle("GET /promotions", s.page(v, s.promotions))
	mux.Handle("GET /delivery", s.page(v, s.promotions))
	mux.Handle("GET /gitops", s.page(v, s.gitOpsPage))
	mux.Handle("GET /report", s.page(v, s.report))
	mux.Handle("GET /hygiene", s.page(v, s.hygiene))
	mux.Handle("GET /infrastructure", s.page(v, s.infrastructure))
	mux.Handle("GET /security", s.page(v, s.security))
	mux.Handle("GET /security.csv", s.page(v, s.securityCSV))
	mux.Handle("GET /security/patching.csv", s.page(v, s.patchingCSV))
	mux.Handle("GET /security/vulns", s.page(v, s.vulns))
	mux.Handle("GET /security/report", s.page(v, s.vmReport))
	mux.Handle("GET /security/report.csv", s.page(v, s.vmReportCSV))
	mux.Handle("GET /security/licenses", s.page(v, s.licenses))
	mux.Handle("GET /security/licenses.csv", s.page(v, s.licensesCSV))
	mux.Handle("GET /security/vulns.csv", s.page(v, s.vulnsCSV))
	mux.Handle("GET /today", s.page(v, s.today))
	mux.Handle("GET /updates", s.page(v, s.updates))
	mux.Handle("GET /updates.csv", s.page(v, s.updatesCSV))
	mux.Handle("GET /tiles", s.page(v, s.tiles))
	mux.Handle("POST /views", s.page(v, s.saveView))
	mux.Handle("POST /views/{id}/delete", s.page(v, s.deleteView))
	mux.Handle("POST /views/{id}/home", s.page(v, s.homeOnView))
	mux.Handle("GET /apps", s.page(v, s.apps))
	mux.Handle("POST /apps/rename", s.page(m, s.renameApp))
	mux.Handle("POST /apps/team", s.page(m, s.appTeam))
	mux.Handle("POST /apps/criticality", s.page(m, s.appCriticality))
	mux.Handle("GET /teams", s.page(v, s.teams))
	mux.Handle("POST /teams/rename", s.page(m, s.renameTeam))
	mux.Handle("POST /teams/notify", s.page(m, s.notifyTeam))
	mux.Handle("POST /teams/assign", s.page(m, s.assignTeam))
	mux.Handle("POST /teams/unassign", s.page(m, s.unassignTeam))
	mux.Handle("GET /ui/favicon.svg", s.page(v, s.favicon))
	mux.Handle("GET /ui/palette.json", s.page(v, s.palette))
	mux.Handle("GET /search", s.page(v, s.search))
	mux.Handle("POST /ui/goli", s.page(v, s.goliAsk))
	mux.Handle("GET /ui/notifications", s.page(v, s.bellList))
	mux.Handle("GET /ui/notifications/unread", s.page(v, s.bellCount))
	mux.Handle("POST /ui/notifications/seen", s.page(v, s.bellSeen))
	mux.Handle("POST /ui/notifications/read", s.page(v, s.bellRead))
	mux.HandleFunc("POST /goli/ask", s.goliAPI)
	mux.HandleFunc("POST /integrations/slack/goli", s.goliSlack)
	mux.Handle("GET /inbox", s.page(v, s.inbox))
	mux.Handle("POST /inbox/map", s.page(m, s.inboxMap))
	mux.Handle("POST /security/watches", s.page(m, s.addWatch))
	mux.Handle("POST /security/deadlines", s.page(a, s.setDeadlines))
	mux.Handle("POST /updates/ticket", s.page(m, s.fileTicket))
	mux.Handle("POST /security/mitigations", s.page(m, s.createMitigation))
	mux.Handle("POST /security/exceptions", s.page(a, s.createVulnException))
	mux.Handle("POST /security/exceptions/{id}/close", s.page(a, s.closeVulnException))
	mux.Handle("POST /security/mitigations/{id}/close", s.page(m, s.closeMitigation))
	mux.Handle("GET /agents/{id}/aws", s.page(a, s.addAWS))
	mux.Handle("GET /agents/{id}/add/{what}", s.page(a, s.addSource))
	mux.Handle("POST /agents/{id}/found", s.page(a, s.addFound))
	mux.Handle("POST /security/risks/{id}/approve", s.page(a, s.approveRisk))
	mux.Handle("POST /security/risks/{id}/reject", s.page(a, s.rejectRisk))
	mux.Handle("POST /security/watches/{id}/delete", s.page(m, s.deleteWatch))
	mux.Handle("POST /inbox/ignore", s.page(m, s.inboxIgnore))
	mux.Handle("POST /inbox/map-all", s.page(m, s.inboxMapAll))
	mux.Handle("POST /inbox/auto-map", s.page(m, s.setAutoMap))
	mux.Handle("GET /agents", s.page(v, s.agents))
	mux.Handle("POST /agents", s.page(a, s.createAgent))
	mux.Handle("GET /agents/{id}", s.page(v, s.agent))
	mux.Handle("GET /connect", s.page(a, s.connect))
	mux.Handle("GET /connect/{platform}", s.page(a, s.connectForm))
	mux.Handle("POST /connect/{platform}", s.page(a, s.connectCreate))
	mux.Handle("GET /connect/status/{id}", s.page(v, s.connectProgress))
	mux.Handle("GET /connect/code/{id}", s.page(v, s.connectCodeProgress))
	mux.Handle("POST /enroll-codes/{id}/revoke", s.page(a, s.revokeCode))
	mux.Handle("GET /cleanup", s.page(a, s.cleanup))
	mux.Handle("POST /cleanup", s.page(a, s.cleanupDelete))
	mux.Handle("POST /enroll-codes/{id}/environment", s.page(a, s.setCodeEnv))
	mux.Handle("POST /agents/{id}/rotate", s.page(a, s.rotateAgent))
	mux.Handle("POST /agents/{id}/revoke", s.page(a, s.revokeAgent))
	mux.Handle("POST /agents/{id}/rename", s.page(a, s.renameAgent))
	mux.Handle("POST /agents/{id}/delete", s.page(a, s.deleteAgent))
	mux.Handle("POST /targets/{id}/agent", s.page(a, s.moveTarget))
	mux.Handle("POST /targets/{id}/delete", s.page(a, s.deleteTarget))
	mux.Handle("POST /environments", s.page(a, s.createEnvironment))
	mux.Handle("POST /targets", s.page(a, s.createTarget))
	mux.Handle("GET /notifications", s.page(v, s.notifications))
	mux.Handle("GET /notifications/deliveries", s.page(v, s.sentNotifications))
	mux.Handle("GET /integrations", s.page(v, s.integrations))
	mux.Handle("GET /integrations/dashboards/{file}", s.page(v, s.dashboard))
	mux.Handle("POST /integrations/token", s.page(a, s.integrationToken))
	mux.Handle("POST /notifications/channels", s.page(a, s.createChannel))
	mux.Handle("POST /notifications/channels/{id}/test", s.page(a, s.testChannel))
	mux.Handle("POST /notifications/channels/{id}/push", s.page(v, s.pushSubscribe))
	mux.Handle("POST /notifications/channels/{id}/push/delete", s.page(v, s.pushUnsubscribe))
	mux.Handle("POST /ui/push/status", s.page(v, s.pushStatus))
	mux.Handle("POST /notifications/rules", s.page(m, s.createRule))
	mux.Handle("POST /notifications/channels/{id}/delete", s.page(a, s.deleteChannel))
	mux.Handle("GET /notifications/channels/{id}", s.page(a, s.editChannel))
	mux.Handle("POST /notifications/channels/{id}", s.page(a, s.updateChannel))
	mux.Handle("POST /services/{name}/delete", s.page(a, s.deleteService))
	mux.Handle("POST /services/{name}/rename", s.page(m, s.renameService))
	mux.Handle("POST /services/{name}/split", s.page(m, s.splitService))
	mux.Handle("POST /workspaces/{id}/rename", s.page(a, s.renameWorkspace))
	mux.Handle("POST /notifications/rules/{id}/pause", s.page(m, s.pauseRule))
	mux.Handle("POST /notifications/rules/{id}/plan", s.page(m, s.sendPlanNow))
	mux.Handle("POST /notifications/rules/{id}/posture", s.page(m, s.sendPostureNow))
	mux.Handle("POST /notifications/rules/{id}/brief", s.page(m, s.sendBriefNow))
	mux.Handle("POST /notifications/deliveries/{id}/retry", s.page(m, s.retryDelivery))
	mux.Handle("POST /notifications/rules/{id}/delete", s.page(m, s.deleteRule))
	mux.Handle("GET /notifications/rules/{id}", s.page(m, s.editRule))
	mux.Handle("POST /notifications/rules/{id}", s.page(m, s.updateRule))
	mux.Handle("POST /environments/{id}", s.page(a, s.updateEnvironment))
	mux.Handle("POST /environments/{id}/delete", s.page(a, s.deleteEnvironment))
	mux.Handle("GET /targets/{id}", s.page(v, s.targetView))
	mux.Handle("GET /targets/{id}/edit", s.page(a, s.editTarget))
	mux.Handle("POST /targets/{id}", s.page(a, s.updateTarget))
	mux.Handle("POST /inbox/rules/{id}/delete", s.page(m, s.deleteMappingRule))
	mux.Handle("POST /services/{name}/acks/{id}/delete", s.page(m, s.deleteAck))
	mux.Handle("GET /settings", s.page(a, s.settings))
	mux.Handle("POST /settings/users", s.page(a, s.inviteUser))
	mux.Handle("POST /settings/users/{id}/role", s.page(a, s.setRole))
	mux.Handle("POST /settings/users/{id}/link", s.page(a, s.userLink))
	mux.Handle("POST /settings/users/{id}/delete", s.page(a, s.deleteUser))
	mux.Handle("POST /settings/users/{id}/sign-out", s.page(a, s.signOutUser))
	mux.Handle("POST /settings/users/{id}/password/delete", s.page(a, s.removePassword))
	mux.Handle("GET /account", s.page(v, s.account))
	mux.Handle("POST /account/2fa/setup", s.page(v, s.startTwoFactor))
	mux.Handle("GET /account/2fa", s.page(v, s.twoFactorSetup))
	mux.Handle("POST /account/2fa/enable", s.page(v, s.enableTwoFactor))
	mux.Handle("POST /account/2fa/codes", s.page(v, s.newRecoveryCodes))
	mux.Handle("POST /account/2fa/disable", s.page(v, s.disableTwoFactor))
	mux.Handle("POST /account/passkeys/options", s.page(v, s.passkeyOptions))
	mux.Handle("POST /account/passkeys", s.page(v, s.addPasskey))
	mux.Handle("POST /account/passkeys/{id}/rename", s.page(v, s.renamePasskey))
	mux.Handle("POST /account/passkeys/{id}/delete", s.page(v, s.deletePasskey))
	mux.Handle("POST /settings/users/{id}/2fa/delete", s.page(a, s.resetTwoFactor))
	mux.Handle("POST /settings/require-2fa", s.page(a, s.setRequireTwoFactor))
	mux.Handle("GET /settings/sso", s.page(a, s.ssoPage))
	mux.Handle("POST /settings/sso", s.page(a, s.ssoSave))
	mux.Handle("POST /settings/sso/delete", s.page(a, s.ssoDelete))
	mux.Handle("POST /settings/app-label", s.page(a, s.setAppLabel))
	mux.Handle("POST /settings/freezes", s.page(a, s.addFreeze))
	mux.Handle("POST /settings/freezes/{id}/delete", s.page(a, s.deleteFreeze))
	mux.Handle("POST /account/name", s.page(v, s.saveName))
	mux.Handle("POST /account/home", s.page(v, s.saveHomeView))
	mux.Handle("POST /account/password", s.page(v, s.changePassword))
	mux.Handle("POST /account/sessions/others", s.page(v, s.signOutOthers))
	mux.Handle("POST /account/sessions/{id}/delete", s.page(v, s.signOutSession))
	mux.Handle("POST /settings/registries", s.page(a, s.saveRegistry))
	mux.Handle("POST /settings/registries/{id}/delete", s.page(a, s.deleteRegistry))
	mux.Handle("POST /settings/tokens", s.page(a, s.createToken))
	mux.Handle("POST /settings/tokens/{id}/revoke", s.page(a, s.revokeToken))
	mux.Handle("POST /workspace", s.page(v, s.switchWorkspace))
	mux.Handle("GET /workspaces", s.page(a, s.workspaces))
	mux.Handle("POST /workspaces/example", s.page(a, s.exploreExample))
	mux.Handle("POST /workspaces", s.page(a, s.createWorkspace))
}

type handler func(w http.ResponseWriter, r *http.Request, p auth.Principal) error

// page authenticates, checks the role and turns handler errors into a page.
func (s *Server) page(role string, h handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet { // the overview and the vulnerability report, built once a page (an action changes them)
			r = r.WithContext(versions.WithMemo(r.Context()))
		}
		p, ok, err := s.auth.Authenticate(r)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if ok && p.Via == "session" && p.Scope.WorkspaceID == "" {
			s.problem(w, r, http.StatusForbidden, "No workspace yet", "You have no access to any workspace yet. Ask an admin to invite you to one.", true)
			return
		}
		if !ok && s.auth.Demo() {
			// A visitor of the public demo: sign them in as its viewer and answer this
			// very request, without a redirect (link-preview crawlers keep no cookies).
			ck, err := s.auth.SignInDemo(w, r)
			if err == nil {
				r = withCookie(r, ck)
				p, ok, err = s.auth.Authenticate(r)
			}
			if err != nil {
				s.fail(w, r, err)
				return
			}
		}
		if !ok || p.Via != "session" {
			if r.Header.Get("HX-Request") == "true" {
				w.Header().Set("HX-Redirect", "/login")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if pageOpened(r) {
				s.auth.RememberLanding(w, r)
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if s.needsTwoFactor(r, p) {
			_ = back(w, r, "/account", "error", "Your organization requires two-factor sign-in. Set it up, or add a passkey and sign in with it, to continue.")
			return
		}
		if !p.Can(role) && !demoBrowsable(s.auth.Demo(), r) {
			s.problem(w, r, http.StatusForbidden, "Not allowed", "Your role ("+p.Role+") does not allow this. Ask an admin of this workspace.", true)
			return
		}
		if err := h(w, r, p); err != nil {
			s.fail(w, r, err)
		}
	})
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	s.log.ErrorContext(r.Context(), "ui request failed", "path", r.URL.Path, "err", err)
	s.problem(w, r, http.StatusInternalServerError, "Something went wrong", "The request failed. The error is in the server log; try again in a moment.", true)
}

// problem answers with an error page. Parts of a page that htmx loads get a short
// line instead, so a failed refresh does not put a whole page into a panel.
func (s *Server) problem(w http.ResponseWriter, r *http.Request, status int, title, msg string, signedIn bool) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Header.Get("HX-Request") == "true" && r.Header.Get("HX-Boosted") != "true" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		_ = errorLine(msg).Render(r.Context(), w)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = ErrorPage(ErrorView{Status: status, Title: title, Message: msg, SignedIn: signedIn}).Render(r.Context(), w)
}

// notFound answers paths nothing else serves: a page for people, JSON for API clients.
func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/agent/") || !strings.Contains(r.Header.Get("Accept"), "text/html") {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"title":"Not Found","status":404}`))
		return
	}
	_, signedIn, _ := s.auth.Authenticate(r)
	s.problem(w, r, http.StatusNotFound, "Page not found", "Nothing lives at this address. It may have moved, or the thing it showed was deleted.", signedIn)
}

func (s *Server) base(ctx context.Context, p auth.Principal, page, title string) Base {
	b := Base{
		Title: title, Page: page, Email: p.User.Email, Role: p.Role,
		CanMember: p.Can(store.RoleMember), CanAdmin: p.Can(store.RoleAdmin), OrgAdmin: p.OrgWide(), PreviewPRs: s.demoPulls(),
		Workspace: p.Workspace.Name, Demo: s.auth.Demo(), Goli: s.goliOn(),
	}
	if b.Goli {
		b.GoliVia = s.goli.Via()
	}
	for _, a := range p.Workspaces {
		b.Workspaces = append(b.Workspaces, WorkspaceOption{ID: a.Workspace.ID, Name: a.Workspace.Name, Current: a.Workspace.ID == p.Scope.WorkspaceID})
	}
	if items, err := s.inboxItems(ctx, p.Scope); err == nil {
		b.InboxCount = len(items)
	}
	b.Unread = s.bellUnread(ctx, p.Scope, p.User.ID)
	b.Freeze = s.activeFreeze(ctx, p.Scope)
	return b
}

// withFlash fills notice and error from the query string set by redirects.
func withFlash(b Base, r *http.Request) Base {
	b.Notice, b.Error = r.URL.Query().Get("notice"), r.URL.Query().Get("error")
	return b
}

// back redirects to a page of this UI with a notice or error. path is always built
// by the handlers from fixed prefixes; anything else falls back to the home page.
func back(w http.ResponseWriter, r *http.Request, path, key, msg string) error {
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.HasPrefix(path, "/\\") {
		path = "/"
	}
	path, fragment, _ := strings.Cut(path, "#") // the message goes in the query, before a fragment
	if fragment != "" {
		fragment = "#" + fragment
	}
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	http.Redirect(w, r, path+sep+key+"="+url.QueryEscape(msg)+fragment, http.StatusSeeOther) //nolint:gosec // same-site path, checked above
	return nil
}

// audit records a change made in the UI; kv are detail key/value pairs, never secrets.
func (s *Server) audit(ctx context.Context, p auth.Principal, action string, kv ...string) {
	details := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		details[kv[i]] = kv[i+1]
	}
	if err := s.store.Audit(ctx, store.AuditEntry{
		OrgID: p.Scope.OrgID, WorkspaceID: p.Scope.WorkspaceID,
		Actor: p.Name(), Action: action, Details: details,
	}); err != nil {
		s.log.ErrorContext(ctx, "audit log write failed", "action", action, "err", err)
	}
}

func render(w http.ResponseWriter, r *http.Request, c templ.Component) error {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.Method != http.MethodGet || r.Header.Get("HX-Request") != "true" {
		return c.Render(r.Context(), w)
	}
	// A live panel's refresh (the matrix, the tiles, every minute and at every change an agent reports) sends the
	// version of what it shows: when nothing changed, 204 tells it to keep it, instead of a megabyte of HTML the
	// browser lays out again.
	var buf bytes.Buffer
	if err := c.Render(r.Context(), &buf); err != nil {
		return err
	}
	sum := sha256.Sum256(buf.Bytes())
	version := hex.EncodeToString(sum[:12])
	w.Header().Set("X-Content-Version", version)
	if r.Header.Get("X-Have-Version") == version {
		w.WriteHeader(http.StatusNoContent)
		return nil
	}
	_, err := w.Write(buf.Bytes())
	return err
}

// ---- sign-in ----

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if _, ok, _ := s.auth.Authenticate(r); ok || s.auth.Demo() {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	v := LoginView{
		Sent: r.URL.Query().Get("sent") == "1", Mail: s.auth.MailEnabled(), OIDC: s.auth.OIDCName(),
		Password: s.auth.PasswordsEnabled(), NoAccounts: s.auth.NoAccounts(r.Context()), Passkeys: s.auth.PasskeysEnabled(),
		SetupLink: s.auth.OpenSetupLink(r.Context()),
	}
	switch r.URL.Query().Get("error") {
	case "password":
		v.Error = "That e-mail and password do not match an account."
	case "throttled":
		v.Error = "Too many attempts. Wait 15 minutes, or sign in with a link."
	case "setup":
		v.Error = "That setup link is used or expired, or someone has an account already."
	case "expired":
		v.Error = "The sign-in step expired or was already used. Start again."
	case "link":
		v.Error = "That sign-in link is used or expired. Ask for a new one."
	case "oidc":
		v.Error = "Single sign-on did not work for this account. Ask an admin to invite you."
	}
	_ = render(w, r, Login(v))
}

// ---- matrix ----

func (s *Server) overview(ctx context.Context, sc store.Scope, groupBy string) (MatrixGrid, error) {
	o, err := versions.LoadOverview(ctx, s.store, sc)
	if err != nil {
		return MatrixGrid{}, err
	}
	agents, err := s.store.ListAgents(ctx, sc)
	if err != nil {
		return MatrixGrid{}, err
	}
	g := buildGrid(o, len(agents), groupBy)
	g.targets, g.where = o.Targets, o.Where
	g.Unread = unreadRegistries(o)
	g.Watched = watchedOnly(o)
	if rep, err := versions.LoadVulnReport(ctx, s.store, sc, ""); err == nil {
		markExploited(&g, rep)
	}
	if issues, err := versions.RolloutIssues(ctx, s.store, sc, o, time.Now()); err == nil {
		markRollouts(&g, issues)
	}
	if apps, err := versions.GitOpsApps(ctx, s.store, sc, o); err == nil {
		markGitOps(&g, apps, time.Now(), func(a versions.GitOpsApp) string { return s.gitPins(a, time.Now()) })
		g.gitops = apps
	}
	if len(g.Rows) == 0 {
		if g.Steps, err = s.firstSteps(ctx, sc, g); err != nil {
			return g, err
		}
	}
	return g, nil
}

// firstSteps is the checklist an empty matrix shows, ticked off as the workspace fills.
func (s *Server) firstSteps(ctx context.Context, sc store.Scope, g MatrixGrid) ([]Step, error) {
	envs, err := s.store.ListEnvironments(ctx, sc)
	if err != nil {
		return nil, err
	}
	chans, err := s.store.ListChannels(ctx, sc)
	if err != nil {
		return nil, err
	}
	users, err := s.store.CountUsers(ctx, sc.OrgID)
	if err != nil {
		return nil, err
	}
	data := g.Unmapped > 0 || len(g.Rows) > 0
	steps := []Step{
		{Title: "Connect a cluster or host", Text: "Kubernetes, Docker, Swarm, Nomad, ECS, Lambda, a Linux server or Compose files: pick one and get a single command: the agent it starts registers itself and adds what it finds.", Href: "/connect", Action: "Connect", Done: g.Targets > 0 && len(envs) > 0},
		{Title: "Get the first report", Text: "Start the agent with the command Connect shows. The matrix fills in within a minute of its first report.", Href: "/agents", Action: "Open agents", Done: data},
		{Title: "Map workloads to services", Text: "Label workloads with goliash.service, map their images once in the inbox, or let Goliash map them automatically; new workloads follow.", Href: "/inbox#auto-map", Action: "Open the inbox", Done: len(g.Rows) > 0},
		{Title: "Get notified", Text: "Send new releases and drift to Slack, Discord, Telegram, ntfy, Grafana, a webhook or e-mail.", Href: "/notifications", Action: "Add a channel", Done: slices.ContainsFunc(chans, sendsOut), Optional: true},
		{Title: "Invite your team", Text: "Viewers read, members map services and acknowledge, admins configure.", Href: "/settings", Action: "Invite people", Done: users > 1, Optional: true},
	}
	// The first step not done, required ones first, is the one to take now.
	for _, optional := range []bool{false, true} {
		for i := range steps {
			if !steps[i].Done && steps[i].Optional == optional {
				steps[i].Next = true
				return steps, nil
			}
		}
	}
	return steps, nil
}

// homeView is what "/" opens: the person's choice; on the public demo, where everyone shares one account,
// this browser's; else by device: tiles on a phone, where the table does not fit, the table elsewhere.
func (s *Server) homeView(r *http.Request, p auth.Principal) string {
	if !s.auth.Demo() && p.User.HomeView != "" {
		return p.User.HomeView
	}
	if c, err := r.Cookie("goliash_view"); err == nil && (c.Value == "tiles" || c.Value == "table") {
		return c.Value // chosen in this browser (on the demo, or before views were kept per person)
	}
	if phone(r) {
		return "tiles"
	}
	return "table"
}

// phone reports whether the request comes from a phone: the browser says so (Chromium's client hint), or its
// user agent does.
func phone(r *http.Request) bool {
	if r.Header.Get("Sec-CH-UA-Mobile") == "?1" {
		return true
	}
	ua := r.UserAgent()
	return strings.Contains(ua, "iPhone") || (strings.Contains(ua, "Android") && strings.Contains(ua, "Mobile"))
}

// rememberView keeps the view someone switched to: on their account, or in this browser on the demo.
func (s *Server) rememberView(w http.ResponseWriter, r *http.Request, p auth.Principal, view string) {
	if !s.auth.Demo() && p.User.ID != "" {
		if p.User.HomeView == view || strings.HasPrefix(p.User.HomeView, homeViewPref) {
			return // the same, or a saved view chosen on purpose: switching table and tiles keeps it
		}
		if err := s.store.SetHomeView(r.Context(), p.User.ID, view); err != nil {
			s.log.WarnContext(r.Context(), "saving the home view failed", "err", err)
		}
		// The old per-browser choice would override nothing now; drop it.
		http.SetCookie(w, &http.Cookie{Name: "goliash_view", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode}) //nolint:gosec // deleting
		return
	}
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure follows the public URL scheme
		Name: "goliash_view", Value: view, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: strings.HasPrefix(s.publicURL, "https://"), MaxAge: 365 * 24 * 3600,
	})
}

func (s *Server) matrix(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	// "/" opens the person's home view; ?view=table asks for the table, and remembers it.
	switch view := r.URL.Query().Get("view"); {
	case view == "table":
		s.rememberView(w, r, p, "table")
	case view == "" && r.URL.Query().Get("at") == "":
		if home := viewURL(s.homeViewURL(r.Context(), p)); home != "" && r.URL.RawQuery == "" {
			http.Redirect(w, r, home, http.StatusFound) //nolint:gosec // viewURL keeps only this site's "/" and "/tiles"
			return nil
		}
		if s.homeView(r, p) == "tiles" {
			return s.tiles(w, r, p)
		}
	}
	v := MatrixView{Base: withFlash(s.base(r.Context(), p, "matrix", "Matrix"), r), Yesterday: time.Now().UTC().Add(-24 * time.Hour).Format("2006-01-02T15:04")}
	v.Q, v.Drift = r.URL.Query().Get("q"), r.URL.Query().Get("drift") == "1"
	v.Views = s.viewTabs(r.Context(), r, p, "/?view=table")
	if q := r.URL.Query().Get("at"); q != "" {
		at, err := api.ParseAt(q)
		if err != nil {
			return back(w, r, "/", "error", "Enter a date and time like 2026-09-12T14:00.")
		}
		o, err := versions.OverviewAt(r.Context(), s.store, p.Scope, at)
		if err != nil {
			return err
		}
		v.Grid, v.At = buildGrid(o, 0, s.grouping(w, r, matrixGroupCookie)), at.UTC().Format("2006-01-02T15:04")
		v.Grid.Past = true
		pastDrifts(&v.Grid)
		return render(w, r, MatrixPage(v))
	}
	g, err := s.overview(r.Context(), p.Scope, s.grouping(w, r, matrixGroupCookie))
	if err != nil {
		return err
	}
	g.Explore = p.OrgWide() && !s.auth.Demo()
	g.CanAdmin, g.CanBulk = p.Can(store.RoleAdmin), p.Can(store.RoleMember)
	if p.Can(store.RoleMember) || s.demoPulls() {
		s.markPRs(r.Context(), p.Scope, &g)
	}
	v.Grid = g
	if findings, err := versions.LoadHygiene(r.Context(), s.store, p.Scope); err == nil {
		for _, f := range findings {
			if f.Severity == "warning" {
				v.Hygiene++
			}
		}
	}
	return render(w, r, MatrixPage(v))
}

func (s *Server) matrixGrid(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	// The timeline asks for the matrix as of a moment; only the grid is redrawn.
	if q := r.URL.Query().Get("at"); q != "" {
		at, err := api.ParseAt(q)
		if err != nil {
			http.Error(w, "at: a date and time like 2026-09-12T14:00", http.StatusBadRequest)
			return nil
		}
		o, err := versions.OverviewAt(r.Context(), s.store, p.Scope, at)
		if err != nil {
			return err
		}
		g := buildGrid(o, 0, r.URL.Query().Get("group"))
		g.Past = true
		pastDrifts(&g)
		return render(w, r, MatrixGridView(g))
	}
	g, err := s.overview(r.Context(), p.Scope, r.URL.Query().Get("group"))
	if err != nil {
		return err
	}
	g.Explore = p.OrgWide() && !s.auth.Demo()
	g.CanAdmin, g.CanBulk = p.Can(store.RoleAdmin), p.Can(store.RoleMember)
	if p.Can(store.RoleMember) || s.demoPulls() {
		s.markPRs(r.Context(), p.Scope, &g)
	}
	return render(w, r, MatrixGridView(g))
}

// stream sends "changed" whenever the workspace's data changes (server-sent events).
func (s *Server) stream(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	flusher, ok := w.(http.Flusher)
	if !ok {
		return errors.New("streaming unsupported")
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	ch, cancel := s.hub.Subscribe(p.Scope.WorkspaceID)
	defer cancel()
	// The release's assets: a page that reconnects after an upgrade learns it runs old code.
	_, _ = fmt.Fprintf(w, "retry: 5000\n\nevent: version\ndata: %s\n\n", assetVersion)
	flusher.Flush()
	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return nil
		case <-ch:
			_, _ = fmt.Fprint(w, "event: changed\ndata: {}\n\n")
		case <-ping.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
		}
		flusher.Flush()
	}
}

// ---- service ----

func (s *Server) service(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ctx := r.Context()
	name := r.PathValue("name")
	svc, err := s.store.GetServiceByName(ctx, p.Scope, name)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return nil
	}
	if err != nil {
		return err
	}
	o, err := versions.LoadOverview(ctx, s.store, p.Scope)
	if err != nil {
		return err
	}
	v := ServiceView{Base: withFlash(s.base(ctx, p, "matrix", svc.Name), r), Name: svc.Name, Owner: svc.Owner, OwnerSource: svc.OwnerSource, App: svc.App, Kind: svc.Kind, Upstream: svc.Upstream}
	if all, err := s.store.ListServices(ctx, p.Scope); err == nil {
		seen := map[string]bool{}
		for _, x := range all {
			if x.Owner != "" && !seen[x.Owner] {
				seen[x.Owner] = true
				v.TeamNames = append(v.TeamNames, x.Owner)
			}
		}
		sort.Strings(v.TeamNames)
	}
	if own, err := s.store.ListServiceInstances(ctx, p.Scope, svc.ID); err == nil {
		v.Criticality, _ = versions.ServiceCriticality(ctx, s.store, p.Scope, svc, own)
	}
	ref := o.Refs[svc.ID]
	v.RefRepo = ref.Repo
	v.KindShown, v.KindChosen = versions.ServiceKind(svc, ref.Repo), svc.KindChosen
	v.KindAuto = versions.ServiceKind(store.Service{Upstream: svc.Upstream, PrivateUpstream: svc.PrivateUpstream}, ref.Repo)
	v.Private = versions.CheckedByAgent(svc, ref.Repo, o.Registries)
	if u, ok := o.Upstreams[svc.ID]; ok {
		if u.HasLatest {
			v.Latest = u.Latest.Raw
		}
		if u.HasLatestAny {
			v.LatestAny = u.LatestAny.Raw
		}
	}
	var builds []store.TagTime
	if _, isVersion := versions.ParseVersion(ref.Tag); !isVersion && ref.Repo != "" && v.Latest == "" {
		builds, _ = s.store.TagTimes(ctx, p.Scope, ref.Repo)
		if b, ok := versions.NewestBuildOf(builds, ref.Tag); ok {
			v.Build = &b
		}
	}
	v.CheckedAt, v.CheckError, _ = s.store.UpstreamStatus(ctx, p.Scope, svc.ID)
	if v.CheckError == versions.BuiltLocally {
		v.CheckError = "" // not a failure: the notice below says what it is
	}
	if u, ok := versions.WhyUnknown(o, svc.ID); ok && v.Build == nil { // with push times, Newest build says it
		v.Unknown = versions.UnknownService{Service: svc.Name, Repo: ref.Repo, Unknown: u}
	}
	if issues, err := versions.RolloutIssues(ctx, s.store, p.Scope, o, time.Now()); err == nil {
		for _, is := range issues {
			if is.ServiceID == svc.ID {
				v.Rollouts = append(v.Rollouts, is)
			}
		}
	} else {
		return err
	}
	if apps, err := versions.GitOpsApps(ctx, s.store, p.Scope, o); err == nil {
		for _, a := range apps {
			if a.ServiceID == svc.ID {
				v.GitOps = append(v.GitOps, s.gitOpsRow(ctx, p.Scope, a, v.Latest))
			}
		}
	} else {
		return err
	}
	if v.Split, err = s.splitApps(ctx, p.Scope, svc); err != nil {
		return err
	}
	envName := map[string]string{}
	for _, e := range o.Matrix.Environments {
		envName[e.ID] = e.Name
		v.EnvNames = append(v.EnvNames, e.Name)
	}
	if v.Manual, err = s.manualEntries(ctx, p.Scope, svc, envName); err != nil {
		return err
	}
	pol, src, _ := versions.PolicyFor(svc, ref.Repo)
	v.PolicyFrom = string(src)
	v.NotesGitHub, v.NotesGitLab, v.NotesChangelog = pol.GitHub, pol.GitLab, pol.Changelog
	switch own, _ := versions.ParsePolicy(svc.VersionPolicy); {
	case pol.GitHub == "" && pol.GitLab == "" && pol.Changelog == "":
	case own.GitHub != "" || own.GitLab != "" || own.Changelog != "":
		v.NotesFrom = "set in the policy"
	case (pol.GitHub != "" && pol.GitHub == versions.LabelGitHub(svc, ref.Repo)) || (pol.GitLab != "" && pol.GitLab == versions.LabelGitLab(svc, ref.Repo)):
		v.NotesFrom = "from the image's source label"
	default:
		v.NotesFrom = "from the catalog"
	}
	v.Policy = PolicyForm{TagFilter: pol.TagFilter, Track: string(pol.Track), Prerelease: pol.Prerelease}
	if own, err := versions.ParsePolicy(svc.VersionPolicy); err == nil {
		v.Policy.BaseImage = own.BaseImage
		if own.MaxSizeMB > 0 {
			v.Policy.MaxSizeMB = strconv.Itoa(own.MaxSizeMB)
		}
		v.Policy.Signer = own.Signer
		v.Policy.AutoPR = formatAutoPR(own.AutoPR)
		v.Policy.Reviewers, v.Policy.Labels = strings.Join(own.PRReviewers, ", "), strings.Join(own.PRLabels, ", ")
	}
	if base := versions.BaseImage(svc); base != "" {
		st := s.checker.BaseStatus(versions.CacheOnly(ctx), base, time.Now())
		v.BuiltOn = &st
	}
	if pol.PinMajor != nil {
		v.Policy.PinMajor = strconv.Itoa(*pol.PinMajor)
	}

	var row *versions.Row
	for i := range o.Matrix.Rows {
		if o.Matrix.Rows[i].Service.ID == svc.ID {
			row = &o.Matrix.Rows[i]
		}
	}
	exposed, maint := map[string][]string{}, map[string][]string{}
	if active, err := s.store.ListActiveInstances(ctx, p.Scope); err == nil {
		for _, in := range active {
			if in.ServiceID != svc.ID || !in.IsMain {
				continue
			}
			for _, w := range in.Exposed {
				if !slices.Contains(exposed[in.EnvironmentID], w) {
					exposed[in.EnvironmentID] = append(exposed[in.EnvironmentID], w)
				}
			}
			for _, m := range in.Maintenance {
				if !slices.Contains(maint[in.EnvironmentID], m) {
					maint[in.EnvironmentID] = append(maint[in.EnvironmentID], m)
				}
			}
		}
	}
	tix := map[string][]TicketView{}
	if ts, err := s.store.ListOpenTickets(ctx, p.Scope); err == nil {
		for _, t := range ts {
			if t.ServiceID == svc.ID {
				tix[t.EnvironmentID] = append(tix[t.EnvironmentID], TicketView{Key: t.ExternalKey, URL: t.URL})
			}
		}
	}
	for ei, e := range o.Matrix.Environments {
		se := ServiceEnv{Name: e.Name, Exposed: exposed[e.ID], Maintenance: maint[e.ID], Tickets: tix[e.ID]}
		var running []versions.RunningVersion
		if row != nil {
			running = row.Cells[ei].Versions
			for _, ver := range running {
				vv := VersionView{Tag: ver.Tag, Resolved: ver.Resolved, Running: ver.Running, Targets: strings.Join(ver.Targets, ", ")}
				if b, ok := versions.NewestBuildOf(builds, ver.Tag); ok && !b.RunningPushedAt.IsZero() {
					vv.PushedAt, vv.Older = b.RunningPushedAt, b.Newer
				}
				for i, name := range ver.Targets {
					if i < len(ver.TargetIDs) {
						vv.Links = append(vv.Links, TargetLink{Name: name, ID: ver.TargetIDs[i]})
					}
				}
				se.Versions = append(se.Versions, vv)
			}
		}
		for _, d := range o.DriftsAt(svc.ID, e.ID) {
			b := driftBadge(d)
			if d.App != "" {
				b.Label = d.App + ": " + b.Label
			}
			// With more than one version running, show each drift next to the version it is about.
			if i := driftVersion(b, running); i >= 0 && len(running) > 1 && d.Kind != "inconsistent" {
				se.Versions[i].Drifts = append(se.Versions[i].Drifts, b)
				continue
			}
			se.Drifts = append(se.Drifts, b)
		}
		// Drift is tracked for the version most replicas run; say so for the others too.
		if up, ok := o.Upstreams[svc.ID]; ok && len(running) > 1 {
			for i, ver := range running[1:] {
				vv := &se.Versions[i+1]
				if len(vv.Drifts) > 0 {
					continue
				}
				if jump, lag := versions.Lagging(ver.Version(), up, pol); lag {
					vv.Drifts = append(vv.Drifts, DriftBadge{
						Kind: "upstream", Label: "upstream " + up.Latest.Raw, Running: ver.Version(),
						Title: fmt.Sprintf("%s is available (%s); running %s", up.Latest.Raw, jump, ver.Version()),
					})
				}
			}
		}
		v.Envs = append(v.Envs, se)
		if len(se.Versions) > 0 {
			v.Runs = true
		}
		region := ""
		for _, ver := range running {
			for _, id := range ver.TargetIDs {
				for _, t := range o.Targets {
					if t.ID != id {
						continue
					}
					if !slices.Contains(v.Platforms, t.Platform) {
						v.Platforms = append(v.Platforms, t.Platform)
					}
					if region == "" {
						region = targetRegion(t.Settings)
					}
				}
			}
		}
		// A managed service or a .zip function behind: the AWS command that upgrades it there.
		if up, ok := o.Upstreams[svc.ID]; ok && up.HasLatest {
			for _, ver := range running {
				if ver.Version() == up.Latest.Raw {
					continue
				}
				if cmd := awsUpgradeCommand(o.Refs[svc.ID].Repo, svc.Name, region, ver.Version(), up.Latest.Raw); cmd != "" {
					v.Upgrades = append(v.Upgrades, AWSUpgrade{Env: se.Name, From: ver.Version(), To: up.Latest.Raw, Command: cmd})
				}
			}
		}
	}
	v.CanPR = s.pulls != nil
	v.What = rowWhat(o.Refs[svc.ID].Repo)
	v.Platforms = sortKinds(v.Platforms)

	releases, err := s.store.ListReleases(ctx, p.Scope, svc.ID)
	if err != nil {
		return err
	}
	type relv struct {
		v   versions.Version
		rel store.Release
	}
	var parsed []relv
	for _, rel := range releases {
		if pv, ok := versions.ParseVersion(rel.Version); ok {
			parsed = append(parsed, relv{pv, rel})
		}
	}
	sort.Slice(parsed, func(i, j int) bool { return parsed[i].v.Compare(parsed[j].v) > 0 })
	runs := map[string][]string{} // version -> the environments running it
	for _, row := range o.Matrix.Rows {
		if row.Service.ID != svc.ID {
			continue
		}
		for ei, c := range row.Cells {
			for _, ver := range c.Versions {
				if ei < len(o.Matrix.Environments) && !slices.Contains(runs[ver.Tag], o.Matrix.Environments[ei].Name) {
					runs[ver.Tag] = append(runs[ver.Tag], o.Matrix.Environments[ei].Name)
				}
			}
		}
	}
	upgrades := map[string]versions.Update{} // target -> the upgrade to it that leaves the fewest exploited
	if acks, err := s.store.ListAcks(ctx, p.Scope); err == nil {
		for _, u := range versions.LoadWork(ctx, s.store, p.Scope, o, acks, time.Now()) {
			if u.Service.ID != svc.ID || u.Target == "" || !u.Vulns.Known || len(u.Exploited) == 0 {
				continue
			}
			if prev, ok := upgrades[u.Target]; !ok || len(u.Exploited) > len(prev.Exploited) {
				upgrades[u.Target] = u
			}
		}
	}
	for i := 0; i < len(parsed) && i < 12; i++ {
		rv := ReleaseView{Version: parsed[i].rel.Version, Published: parsed[i].rel.PublishedAt, URL: parsed[i].rel.ChangelogURL, Runs: runs[parsed[i].rel.Version]}
		if u, ok := upgrades[rv.Version]; ok {
			rv.Still = stillExploited(u.Exploited, u.Vulns)
			if n := len(u.Exploited) - len(rv.Still); n > 0 {
				rv.Fixes = "fixes " + plural(n, "exploited vulnerability", "exploited vulnerabilities") + " running in " + u.Environment.Name
			}
		}
		v.Releases = append(v.Releases, rv)
	}

	if deploys, err := s.store.ListEvents(ctx, p.Scope, store.EventFilter{
		ServiceID: svc.ID, Types: []string{"deployed", "version_changed", "removed"}, Limit: 2000,
	}); err == nil {
		envs, eerr := s.store.ListEnvironments(ctx, p.Scope)
		tgts, terr := s.store.ListTargets(ctx, p.Scope)
		if eerr == nil && terr == nil {
			names := map[string]string{}
			for _, t := range tgts {
				names[t.ID] = t.Name
			}
			deploys = s.withRunningInstances(ctx, p.Scope, svc.ID, deploys)
			v.Versions = versionTimeline(deploys, envs, names, s.instanceParts(ctx, p.Scope, svc.ID, deploys), time.Now(), 30*24*time.Hour)
			if running, err := s.runningInstances(ctx, p.Scope, svc.ID); err == nil {
				v.Versions.SetRunning(running)
			}
		}
	}
	evs, err := s.store.ListEvents(ctx, p.Scope, store.EventFilter{ServiceID: svc.ID, Limit: 25})
	if err != nil {
		return err
	}
	v.Events = eventViews(evs, o)
	withPulls(v.Events, evs, s.eventPulls(ctx, p.Scope, o, oldestEvent(evs)))
	if s.goliOn() {
		askAround(v.Events)
	}

	acks, err := s.store.ListAcks(ctx, p.Scope)
	if err != nil {
		return err
	}
	for _, a := range acks {
		if a.ServiceID != svc.ID {
			continue
		}
		av := AckView{ID: a.ID, Kind: a.Kind, Env: o.Envs[a.EnvironmentID].Name, By: a.CreatedBy, Created: a.CreatedAt, Until: ackUntilText(a)}
		av.Active = a.UntilAt.IsZero() || time.Now().Before(a.UntilAt)
		v.Acks = append(v.Acks, av)
	}
	if v.CanMember {
		v.Badges = s.serviceBadges(r.Context(), p.Scope, v.Name, v.Envs)
	}
	if v.Sizes, v.SizeChange, err = s.serviceSizes(ctx, p.Scope, svc, time.Now()); err != nil {
		return err
	}
	if v.Security, err = s.serviceSecurity(ctx, p.Scope, svc); err != nil {
		return err
	}
	return render(w, r, ServicePage(v))
}

func (s *Server) savePolicy(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ctx := r.Context()
	name := r.PathValue("name")
	path := serviceURL(name)
	svc, err := s.store.GetServiceByName(ctx, p.Scope, name)
	if err != nil {
		return back(w, r, "/", "error", "Unknown service")
	}
	// Start from the service's own policy, so settings the form does not show (release notes, end of life,
	// alert delays) stay as they are.
	pol, _ := versions.ParsePolicy(svc.VersionPolicy)
	pol.TagFilter, pol.Track = strings.TrimSpace(r.FormValue("tag_filter")), versions.Jump(r.FormValue("track"))
	pol.Prerelease, pol.PinMajor = r.FormValue("prerelease") == "1", nil
	pol.BaseImage = strings.TrimSpace(r.FormValue("base_image"))
	pol.Signer = strings.TrimSpace(r.FormValue("signer"))
	if len(pol.Signer) > 300 {
		return back(w, r, path, "error", "The expected signer is too long.")
	}
	autoPR, err := parseAutoPR(r.FormValue("auto_pr"))
	if err != nil {
		return back(w, r, path, "error", "Automatic pull requests: "+err.Error()+", like dev=minor, staging=patch.")
	}
	pol.AutoPR = autoPR
	pol.PRReviewers, pol.PRLabels = commaList(r.FormValue("pr_reviewers")), commaList(r.FormValue("pr_labels"))
	if len(pol.PRReviewers) > 20 || len(pol.PRLabels) > 20 {
		return back(w, r, path, "error", "At most 20 reviewers and 20 labels.")
	}
	pol.MaxSizeMB = 0
	if ms := strings.TrimSpace(r.FormValue("max_size_mb")); ms != "" {
		n, err := strconv.Atoi(ms)
		if err != nil || n < 0 {
			return back(w, r, path, "error", "The size budget must be a whole number of MB, e.g. 300.")
		}
		pol.MaxSizeMB = n
	}
	if pm := strings.TrimSpace(r.FormValue("pin_major")); pm != "" {
		n, err := strconv.Atoi(pm)
		if err != nil || n < 0 {
			return back(w, r, path, "error", "Pin major must be a whole number, e.g. 15.")
		}
		pol.PinMajor = &n
	}
	raw, _ := json.Marshal(pol)
	if _, err := versions.ParsePolicy(raw); err != nil {
		return back(w, r, path, "error", "Policy not saved: "+err.Error())
	}
	kind, chosen := r.FormValue("kind"), true
	if kind != "own" && kind != "third_party" {
		kind, chosen = "own", false // worked out from the image
	}
	svc.KindChosen = chosen
	svc.Owner, svc.Kind, svc.Upstream, svc.VersionPolicy = strings.TrimSpace(r.FormValue("owner")), kind,
		strings.TrimSpace(r.FormValue("upstream")), raw
	if err := s.store.UpdateService(ctx, svc); err != nil {
		return err
	}
	if app := strings.TrimSpace(r.FormValue("app")); app != svc.App {
		if app != "" && !appName.MatchString(app) {
			return back(w, r, path, "error", "An application name has letters, digits, spaces, dots, dashes or slashes.")
		}
		if err := s.store.SetServiceApp(ctx, p.Scope, svc.ID, app); err != nil {
			return err
		}
		s.audit(ctx, p, "service.app", "service", svc.Name, "app", app)
	}
	if s.checker != nil {
		_ = s.checker.EvaluateDrift(ctx, p.Scope)
	}
	s.hub.Publish(p.Scope.WorkspaceID)
	s.audit(ctx, p, "service.update", "service", svc.Name, "owner", svc.Owner, "kind", svc.Kind, "upstream", svc.Upstream, "policy", string(raw))
	return back(w, r, path, "notice", "Policy saved. Drift was re-evaluated with it.")
}

func (s *Server) ack(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ctx := r.Context()
	name := r.PathValue("name")
	path := serviceURL(name)
	svc, err := s.store.GetServiceByName(ctx, p.Scope, name)
	if err != nil {
		return back(w, r, "/", "error", "Unknown service")
	}
	// The Updates page puts items off from its own list and comes back to it.
	if ret := r.FormValue("return"); ret == "/updates" || strings.HasPrefix(ret, "/updates?") {
		path = ret
	}
	a := store.Ack{
		Scope: p.Scope, ServiceID: svc.ID, Kind: r.FormValue("kind"), UntilVersion: strings.TrimSpace(r.FormValue("until_version")),
		CreatedBy: p.Name(), Reason: r.FormValue("reason"),
	}
	if name := r.FormValue("environment"); name != "" {
		env, err := s.store.GetEnvironmentByName(ctx, p.Scope, name)
		if err != nil {
			return back(w, r, path, "error", "Unknown environment.")
		}
		a.EnvironmentID = env.ID
	}
	if a.Kind != "release" && a.Kind != "drift" {
		return back(w, r, path, "error", "Choose releases or drift.")
	}
	if d, err := time.ParseDuration(r.FormValue("for")); err == nil && d > 0 {
		a.UntilAt = time.Now().Add(d)
	}
	if a.UntilVersion == "" && a.UntilAt.IsZero() {
		return back(w, r, path, "error", "Give a version or a duration.")
	}
	rem, err := s.store.Remediation(ctx, p.Scope)
	if err != nil {
		return err
	}
	if err := rem.Accept(&a, p.Role, time.Now()); err != nil {
		return back(w, r, path, "error", "Say why the risk is accepted: an admin approves it.")
	}
	if _, err := s.store.CreateAck(ctx, a); err != nil {
		return err
	}
	s.audit(ctx, p, "ack.create", "service", svc.Name, "kind", a.Kind, "until_version", a.UntilVersion, "until", short(a.UntilAt),
		"reason", a.Reason, "pending", strconv.FormatBool(a.Pending))
	if a.Pending {
		return back(w, r, path, "notice", "Sent for approval: it quiets notifications once an admin approves it on the Security page.")
	}
	return back(w, r, path, "notice", "Acknowledged. Matching notifications stay quiet.")
}

func (s *Server) checkNow(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ctx := r.Context()
	name := r.PathValue("name")
	path := serviceURL(name)
	svc, err := s.store.GetServiceByName(ctx, p.Scope, name)
	if err != nil || s.checker == nil {
		return back(w, r, "/", "error", "Unknown service")
	}
	// Its images and their vulnerabilities, in the background: reading layers and asking OSV takes a while.
	scope := p.Scope
	refresh := " Reading its images and asking OSV about their packages now: vulnerabilities update within minutes."
	if !s.checker.RefreshSecurity(scope, func() { s.hub.Publish(scope.WorkspaceID) }) {
		refresh = " Its images and vulnerabilities are being read already."
	}
	err = s.checker.CheckService(ctx, p.Scope, svc.ID)
	s.hub.Publish(p.Scope.WorkspaceID)
	switch {
	case errors.Is(err, versions.ErrNeedsCredentials):
		return back(w, r, path, "notice", "The registry refused it without credentials, so the agents check it with theirs."+refresh)
	case err != nil && strings.Contains(err.Error(), "the agent checks it"):
		return back(w, r, path, "notice", "The agents check its registry, within minutes of a change."+refresh)
	case errors.Is(err, versions.ErrNoUpstream):
		return back(w, r, path, "notice", "No upstream to check."+refresh)
	case err != nil:
		return back(w, r, path, "error", "Upstream check failed: "+err.Error()+"."+refresh)
	}
	return back(w, r, path, "notice", "Upstream checked."+refresh)
}

// ---- history ----

var eventTypes = []string{"deployed", "version_changed", "removed", "new_release", "drift_detected", "drift_resolved"}

func (s *Server) events(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ctx := r.Context()
	q := r.URL.Query()
	v := EventsView{Service: q.Get("service"), Env: q.Get("environment"), Type: q.Get("type"), Types: eventTypes, Since: q.Get("since")}
	f := store.EventFilter{Limit: 50}
	if v.Type != "" {
		f.Types = []string{v.Type}
	}
	if d, ok := sinceOptions[v.Since]; ok {
		f.Since = time.Now().Add(-d)
	} else {
		v.Since = ""
	}
	if b := q.Get("before"); b != "" {
		if t, err := time.Parse(time.RFC3339Nano, b); err == nil {
			f.Before = t
		}
	}
	o, err := versions.LoadOverview(ctx, s.store, p.Scope)
	if err != nil {
		return err
	}
	for _, svc := range o.Services {
		v.Services = append(v.Services, svc.Name)
		if svc.Name == v.Service {
			f.ServiceID = svc.ID
		}
	}
	sort.Strings(v.Services)
	for _, e := range o.Matrix.Environments {
		v.EnvNames = append(v.EnvNames, e.Name)
		if e.Name == v.Env {
			f.EnvironmentID = e.ID
		}
	}
	evs, err := s.store.ListEvents(ctx, p.Scope, f)
	if err != nil {
		return err
	}
	v.Events = eventViews(evs, o)
	withPulls(v.Events, evs, s.eventPulls(ctx, p.Scope, o, oldestEvent(evs)))
	if s.goliOn() {
		askAround(v.Events)
	}
	if len(evs) == f.Limit {
		more := url.Values{"before": {evs[len(evs)-1].At.Format(time.RFC3339Nano)}}
		for k, val := range map[string]string{"service": v.Service, "environment": v.Env, "type": v.Type, "since": v.Since} {
			if val != "" {
				more.Set(k, val)
			}
		}
		v.MoreURL = "/events?" + more.Encode()
	}
	if r.Header.Get("HX-Request") == "true" && q.Get("before") != "" {
		return render(w, r, EventsChunk(v))
	}
	v.Base = withFlash(s.base(ctx, p, "events", "History"), r)
	return render(w, r, EventsPage(v))
}

func (s *Server) report(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ctx := r.Context()
	now := time.Now().UTC()
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, -1, 0) // last full month
	if q := r.URL.Query().Get("month"); q != "" {
		m, err := time.Parse("2006-01", q)
		if err != nil {
			return back(w, r, "/report", "error", "Pick a month like 2026-09.")
		}
		month = m
	}
	rep, err := versions.MonthReport(ctx, s.store, p.Scope, month, now)
	if err != nil {
		return err
	}
	v := ReportView{
		Base: s.base(ctx, p, "promotions", "Report "+month.Format("2006-01")), Month: month.Format("January 2006"),
		Generated: now.Format("2 January 2006 15:04 UTC"), Services: rep.Services, Targets: rep.Targets, Deploys: rep.Deploys,
		Prev: month.AddDate(0, -1, 0).Format("2006-01"), PrevLabel: month.AddDate(0, -1, 0).Format("January"),
	}
	v.Workspace = p.Workspace.Name
	if next := month.AddDate(0, 1, 0); !next.After(now) {
		v.Next, v.NextLabel = next.Format("2006-01"), next.Format("January")
	}
	for _, a := range rep.Attention {
		label, text := attention(a.Kind, a.Detail)
		v.Attention = append(v.Attention, AttentionView{
			Service: a.Service, Environment: a.Environment, Kind: a.Kind,
			Label: label, Text: text, Since: a.Since.Format("2 Jan 2006"),
		})
	}
	for _, e := range rep.Envs {
		v.EnvNames = append(v.EnvNames, e.Name)
	}
	for i := 1; i < len(rep.Envs); i++ {
		v.LeadNames = append(v.LeadNames, rep.Envs[i-1].Name+" → "+rep.Envs[i].Name)
	}
	for _, d := range rep.Delivery {
		row := DeliveryRow{Service: d.Service.Name}
		for _, e := range d.Envs {
			row.Envs = append(row.Envs, DeliveryCell{Deploys: e.Deploys, Rollbacks: e.Rollbacks})
		}
		for _, lt := range d.LeadTimes {
			lead := "—"
			if lt.Samples > 0 {
				lead = versions.HumanDuration(lt.Median)
			}
			row.Leads = append(row.Leads, lead)
		}
		v.Delivery = append(v.Delivery, row)
	}
	for _, rel := range rep.Releases {
		v.Releases = append(v.Releases, ReportReleaseView{Service: rel.Service, Version: rel.Version, At: rel.At.Format("2 Jan")})
	}
	if v.Pulls, err = s.reportPulls(ctx, p.Scope, month, month.AddDate(0, 1, 0)); err != nil {
		return err
	}
	return render(w, r, ReportPage(v))
}

func (s *Server) hygiene(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	findings, err := versions.LoadHygiene(r.Context(), s.store, p.Scope)
	if err != nil {
		return err
	}
	v := HygieneView{Base: s.base(r.Context(), p, "security", "Image hygiene"), Kind: r.URL.Query().Get("kind"), Team: r.URL.Query().Get("team")}
	teams := map[string]bool{}
	for _, f := range findings {
		for _, t := range f.Teams {
			teams[t] = true
		}
	}
	v.Teams = sortedSet(teams)
	if v.Team != "" {
		mine := findings[:0:0]
		for _, f := range findings {
			if slices.Contains(f.Teams, v.Team) {
				mine = append(mine, f)
			}
		}
		findings = mine
	}
	v.Total = len(findings)
	v.Kinds = []HygieneKind{
		{Kind: "expiring", Label: "Deleted by lifecycle policy", Help: "running images the ECR lifecycle policy deletes: a new task cannot pull them", Warn: true},
		{Kind: "moving-tag", Label: "Moving tags", Help: "latest, stable and the like: the version cannot be known", Warn: true},
		{Kind: "retagged", Label: "Tags pushed again", Help: "one tag running as different images", Warn: true},
		{Kind: "untrusted-registry", Label: "Untrusted registries", Help: "outside GOLIASH_ALLOWED_REGISTRIES", Warn: true},
		{Kind: "outdated-base", Label: "Outdated base", Help: "built on an older build of its FROM image: its fixes are missing", Warn: true},
		{Kind: "over-budget", Label: "Over size budget", Help: "bigger than its service's image size budget", Warn: true},
		{Kind: "unexpected-signer", Label: "Unexpected signer", Help: "not signed by who its service's policy names", Warn: true},
		{Kind: "eol-os", Label: "OS past end of life", Help: "built on an operating system release that gets no more security fixes", Warn: true},
		{Kind: "eol-runtime", Label: "Go past end of life", Help: "Go programs built with a Go release whose standard library gets no more fixes", Warn: true},
		{Kind: "quiet-upstream", Label: "Quiet upstream", Help: "no release for over a year: it may be unmaintained", Warn: true},
		{Kind: "unpinned", Label: "Digest unknown", Help: "a tag pushed again would go unnoticed; often a collector permission"},
	}
	known := false
	for i := range v.Kinds {
		for _, f := range findings {
			if f.Kind == v.Kinds[i].Kind {
				v.Kinds[i].Count++
			}
		}
		known = known || v.Kinds[i].Kind == v.Kind
	}
	if !known {
		v.Kind = ""
	}
	for _, f := range findings {
		if v.Kind == "" || f.Kind == v.Kind {
			v.Findings = append(v.Findings, f)
		}
	}
	unpinned := 0
	for _, k := range v.Kinds {
		if k.Kind == "unpinned" {
			unpinned = k.Count
		}
	}
	if unpinned > 0 && (v.Kind == "" || v.Kind == "unpinned") {
		if v.DigestHints, err = s.digestHints(r.Context(), p.Scope); err != nil {
			return err
		}
	}
	return render(w, r, HygienePage(v))
}

// sinceOptions are the history page's "changed in the last …" periods.
var sinceOptions = map[string]time.Duration{"1h": time.Hour, "6h": 6 * time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour}

func (s *Server) promotions(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ctx := r.Context()
	o, err := versions.LoadOverview(ctx, s.store, p.Scope)
	if err != nil {
		return err
	}
	list, err := versions.Promotions(ctx, s.store, p.Scope, o)
	if err != nil {
		return err
	}
	if err := versions.AddLicenseDeltas(ctx, s.store, p.Scope, list); err != nil {
		return err
	}
	if err := versions.AddVulnDeltas(ctx, s.store, p.Scope, list); err != nil {
		return err
	}
	v := PromotionsView{Base: withFlash(s.base(ctx, p, "promotions", "Delivery"), r)}
	if v.Rollouts, err = versions.RolloutIssues(ctx, s.store, p.Scope, o, time.Now()); err != nil {
		return err
	}
	stats, err := versions.DeliveryStats(ctx, s.store, p.Scope, o, 30*24*time.Hour, time.Now())
	if err != nil {
		return err
	}
	for _, e := range o.Matrix.Environments {
		v.EnvNames = append(v.EnvNames, e.Name)
	}
	for i := 1; i < len(o.Matrix.Environments); i++ {
		v.LeadNames = append(v.LeadNames, o.Matrix.Environments[i-1].Name+" → "+o.Matrix.Environments[i].Name)
	}
	for _, d := range stats {
		row := DeliveryRow{Service: d.Service.Name}
		for _, e := range d.Envs {
			row.Envs = append(row.Envs, DeliveryCell{Deploys: e.Deploys, Rollbacks: e.Rollbacks, Last: e.LastDeploy})
		}
		for _, lt := range d.LeadTimes {
			lead := "—"
			if lt.Samples > 0 {
				lead = versions.HumanDuration(lt.Median)
			}
			row.Leads = append(row.Leads, lead)
		}
		v.Delivery = append(v.Delivery, row)
	}
	apps, err := versions.GitOpsApps(ctx, s.store, p.Scope, o)
	if err != nil {
		return err
	}
	if v.Pulls, err = s.pullViews(ctx, p.Scope, o, apps); err != nil {
		return err
	}
	if v.CanMember || v.PreviewPRs {
		for _, g := range s.appPromotions(ctx, p.Scope, o, list, apps) {
			av := AppPromotionView{App: g.App, Target: g.Target, From: g.From, To: g.To, URL: "/delivery/promote-app/preview?" + g.key().Encode()}
			for _, u := range g.items {
				av.Services = append(av.Services, u.service+" "+u.app.Tag+" → "+u.to)
			}
			v.AppPromotions = append(v.AppPromotions, av)
		}
	}
	for _, pr := range list {
		pv := PromotionView{Service: pr.Service.Name, App: pr.App, From: pr.From.Name, To: pr.To.Name, Version: pr.Version, Running: pr.Running, Since: pr.Since, Vulns: pr.Vulns, Licenses: pr.Licenses}
		for _, a := range promotionApps(apps, pr, s.canPR) {
			pp := PromotePR{TargetID: a.TargetID, WorkloadID: a.WorkloadID, Target: a.Target, App: a.App}
			if open, ok := s.pullFor(ctx, p.Scope, a, pr.Version); ok && open.State != "closed" {
				pp.URL, pp.State, pp.Checks = open.URL, open.State, open.Checks
			}
			pv.PRs = append(pv.PRs, pp)
		}
		for _, rel := range pr.Releases {
			pv.Releases = append(pv.Releases, ReleaseView{Version: rel.Version, Published: rel.PublishedAt, URL: rel.ChangelogURL})
		}
		v.Promotions = append(v.Promotions, pv)
	}
	if err := s.deliveryCharts(r, p, &v); err != nil {
		return err
	}
	return render(w, r, PromotionsPage(v))
}

// ---- inbox ----

func (s *Server) inboxItems(ctx context.Context, sc store.Scope) ([]InboxItem, error) {
	active, err := s.store.ListActiveInstances(ctx, sc)
	if err != nil {
		return nil, err
	}
	targets, err := s.store.ListTargets(ctx, sc)
	if err != nil {
		return nil, err
	}
	envs, err := s.store.ListEnvironments(ctx, sc)
	if err != nil {
		return nil, err
	}
	tName, envName := map[string]string{}, map[string]string{}
	for _, t := range targets {
		tName[t.ID] = t.Name
	}
	for _, e := range envs {
		envName[e.ID] = e.Name
	}
	rules, err := s.store.ListMappingRules(ctx, sc)
	if err != nil {
		return nil, err
	}
	mapper, _ := mapping.New(rules)
	seen := map[string]bool{}
	var items []InboxItem
	for _, i := range active {
		if i.ServiceID != "" || !i.IsMain || seen[i.TargetID+"/"+i.WorkloadID] {
			continue
		}
		ref := versions.ParseImage(i.Image)
		// Ignored images leave the inbox at once, not only from the next snapshot.
		if mapper.Map(mapping.Workload{Name: i.WorkloadName}, i.ContainerName, ref).Ignore {
			continue
		}
		seen[i.TargetID+"/"+i.WorkloadID] = true
		items = append(items, InboxItem{
			TargetID: i.TargetID, WorkloadID: i.WorkloadID, Target: tName[i.TargetID],
			Env: envName[i.EnvironmentID], Namespace: i.Namespace, Workload: i.WorkloadName, Kind: i.WorkloadKind,
			Image: i.Image, Repo: ref.Repo(), Suggested: i.SuggestedService,
		})
		if i.AppSource != "namespace" { // a namespace is often an environment: not an identity
			items[len(items)-1].App = i.App
		}
	}
	// One workload name in several applications ("db" in four projects) maps within its
	// application, to a service named with it.
	apps := map[string]map[string]bool{}
	for _, it := range items {
		n := mapping.StableName(it.Workload)
		if apps[n] == nil {
			apps[n] = map[string]bool{}
		}
		apps[n][it.App] = true
	}
	for i := range items {
		n := mapping.StableName(items[i].Workload)
		items[i].OwnName = n
		if items[i].App != "" && len(apps[n]) > 1 {
			items[i].InApp, items[i].OwnName = true, ownName(items[i].App, n)
		}
	}
	sort.Slice(items, func(a, b int) bool { return items[a].Workload < items[b].Workload })
	return items, nil
}

func (s *Server) inbox(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ctx := r.Context()
	items, err := s.inboxItems(ctx, p.Scope)
	if err != nil {
		return err
	}
	svcs, err := s.store.ListServices(ctx, p.Scope)
	if err != nil {
		return err
	}
	v := InboxView{Base: withFlash(s.base(ctx, p, "inbox", "Inbox"), r), Groups: groupInbox(items)}
	if v.AutoMap, err = s.store.WorkspaceAutoMap(ctx, p.Scope.WorkspaceID); err != nil {
		return err
	}
	svcName := map[string]string{}
	for _, svc := range svcs {
		v.Services = append(v.Services, svc.Name)
		svcName[svc.ID] = svc.Name
	}
	rules, err := s.store.ListMappingRules(ctx, p.Scope)
	if err != nil {
		return err
	}
	labels := map[string]string{"image_repo": "image", "workload_name": "workload name", "label": "label", "ignore": "ignore"}
	for _, rule := range rules {
		v.Rules = append(v.Rules, MappingRuleView{
			ID: rule.ID, Match: labels[rule.MatchType], Pattern: rule.Pattern, Service: svcName[rule.ServiceID], Created: rule.CreatedAt,
		})
	}
	return render(w, r, InboxPage(v))
}

// groupInbox groups inbox items by image repository, largest groups first.
func groupInbox(items []InboxItem) []InboxGroup {
	byRepo := map[string]*InboxGroup{}
	var order []string
	for _, it := range items {
		g := byRepo[it.Repo]
		if g == nil {
			g = &InboxGroup{Repo: it.Repo, Suggested: it.Suggested}
			byRepo[it.Repo] = g
			order = append(order, it.Repo)
		}
		g.Workloads = append(g.Workloads, it)
		if tag := versions.ParseImage(it.Image).Tag; tag != "" && !slices.Contains(g.Tags, tag) {
			g.Tags = append(g.Tags, tag)
		}
		if it.Env != "" && !slices.Contains(g.Envs, it.Env) {
			g.Envs = append(g.Envs, it.Env)
		}
		if it.App != "" && !slices.Contains(g.Apps, it.App) {
			g.Apps = append(g.Apps, it.App)
		}
	}
	groups := make([]InboxGroup, 0, len(order))
	for _, repo := range order {
		groups = append(groups, *byRepo[repo])
	}
	sort.SliceStable(groups, func(a, b int) bool {
		if len(groups[a].Workloads) != len(groups[b].Workloads) {
			return len(groups[a].Workloads) > len(groups[b].Workloads)
		}
		return groups[a].Repo < groups[b].Repo
	})
	return groups
}

var serviceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)

// inboxMap maps inbox workloads to a service and adds a rule, so later ones map by
// themselves. By default it maps every workload running the image (an image rule);
// with only=workload it maps one workload and adds a workload-name rule, which wins
// over image rules (the same image running as web and worker).
func (s *Server) inboxMap(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ctx := r.Context()
	name := strings.TrimSpace(r.FormValue("service"))
	if !serviceName.MatchString(name) {
		return back(w, r, "/inbox", "error", "Service names use letters, digits, dots, dashes and underscores.")
	}
	repo, workloadName, app := r.FormValue("repo"), r.FormValue("workload_name"), r.FormValue("app")
	// A shared image (a Lambda runtime, a database engine) names no service: map the one workload by its name.
	onlyWorkload := r.FormValue("only") == "workload" || mapping.SharedImage(repo)
	if repo == "" || (onlyWorkload && workloadName == "") {
		return back(w, r, "/inbox", "error", "Nothing to map.")
	}
	items, err := s.inboxItems(ctx, p.Scope)
	if err != nil {
		return err
	}
	svc, err := s.store.EnsureService(ctx, p.Scope, name)
	if err != nil {
		return err
	}
	rule := store.MappingRule{Scope: p.Scope, Priority: 100, MatchType: "image_repo", Pattern: mapping.ImagePattern(repo), ServiceID: svc.ID}
	if onlyWorkload {
		rule = store.MappingRule{Scope: p.Scope, Priority: 50, MatchType: "workload_name", Pattern: mapping.WorkloadPattern(workloadName), ServiceID: svc.ID}
		if app != "" {
			// Ahead of name-only rules: "db" of one application, whatever "db" elsewhere maps to.
			rule.Priority, rule.MatchType, rule.Pattern = 40, "app_workload", mapping.AppWorkloadPattern(app, workloadName)
		}
	}
	if _, err := s.store.CreateMappingRule(ctx, rule); err != nil {
		return err
	}
	mapped := 0
	for _, it := range items {
		if it.Repo != repo || (onlyWorkload && (mapping.StableName(it.Workload) != mapping.StableName(workloadName) || (app != "" && it.App != app))) {
			continue
		}
		if err := s.store.MapInstances(ctx, p.Scope, it.TargetID, it.WorkloadID, svc.ID); err != nil {
			return err
		}
		mapped++
	}
	if s.checker != nil {
		_ = s.checker.EvaluateDrift(ctx, p.Scope)
	}
	s.hub.Publish(p.Scope.WorkspaceID)
	s.audit(ctx, p, "mapping.create", "service", svc.Name, rule.MatchType, rule.Pattern)
	msg := fmt.Sprintf("Mapped %s to %s. New workloads running %s map to it by themselves.", plural(mapped, "workload", "workloads"), svc.Name, repo)
	if onlyWorkload {
		msg = fmt.Sprintf("Mapped %s to %s. Workloads named %s keep mapping to it, also after a redeploy renames them.", workloadName, svc.Name, mapping.StableName(workloadName))
		if app != "" {
			msg = fmt.Sprintf("Mapped %s of %s to %s. Workloads named %s in %s keep mapping to it; the same name in other applications stays apart.", workloadName, app, svc.Name, mapping.StableName(workloadName), app)
		}
	}
	return back(w, r, "/inbox", "notice", msg)
}

func (s *Server) inboxIgnore(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	repo := r.FormValue("repo")
	if repo == "" {
		return back(w, r, "/inbox", "error", "Nothing to ignore.")
	}
	if _, err := s.store.CreateMappingRule(r.Context(), store.MappingRule{
		Scope: p.Scope, Priority: 0, MatchType: "ignore",
		Pattern: mapping.ImagePattern(repo),
	}); err != nil {
		return err
	}
	s.audit(r.Context(), p, "mapping.ignore", "image", repo)
	return back(w, r, "/inbox", "notice", repo+" is ignored.")
}

// ---- agents and targets ----

func (s *Server) agentsView(ctx context.Context, p auth.Principal) (AgentsView, error) {
	v := AgentsView{Base: s.base(ctx, p, "agents", "Agents"), ServerURL: s.publicURL}
	agents, err := s.store.ListAgents(ctx, p.Scope)
	if err != nil {
		return v, err
	}
	agentName := map[string]string{}
	for _, a := range agents {
		agentName[a.ID] = a.Name
		v.AgentNames = append(v.AgentNames, a.Name)
		av := agentView(a)
		if found, err := s.foundOf(ctx, p.Scope, a); err == nil {
			av.Found = len(found)
		}
		if ts, err := s.store.ListAgentTargets(ctx, p.Scope, a.ID); err == nil {
			var ps []string
			for _, t := range ts {
				if !slices.Contains(ps, t.Platform) {
					ps = append(ps, t.Platform)
				}
			}
			slices.Sort(ps)
			av.Collects = strings.Join(ps, ", ")
		}
		v.Agents = append(v.Agents, av)
		v.Moves = append(v.Moves, AgentOption{ID: a.ID, Name: a.Name})
	}
	envs, err := s.store.ListEnvironments(ctx, p.Scope)
	if err != nil {
		return v, err
	}
	envName := map[string]string{}
	for _, e := range envs {
		envName[e.ID] = e.Name
		v.EnvNames = append(v.EnvNames, e.Name)
	}
	targets, err := s.store.ListTargets(ctx, p.Scope)
	if err != nil {
		return v, err
	}
	agentStale, agentWhere := map[string]bool{}, map[string]map[string]string{}
	for _, a := range agents {
		agentStale[a.ID] = !a.StaleSince.IsZero()
		agentWhere[a.ID] = a.Where
	}
	perEnv, livePerEnv := map[string]int{}, map[string]int{}
	for _, t := range targets {
		perEnv[t.EnvironmentID]++
		if targetLive(t, agentStale[t.AgentID]) {
			livePerEnv[t.EnvironmentID]++
		}
	}
	for _, e := range envs {
		v.Envs = append(v.Envs, EnvView{ID: e.ID, Name: e.Name, Position: e.Position, Targets: perEnv[e.ID], Live: livePerEnv[e.ID]})
	}
	for _, t := range targets {
		by := agentName[t.AgentID]
		if t.AgentID == "" {
			by = "server"
		}
		tv := TargetView{
			ID: t.ID, AgentID: t.AgentID,
			Name: t.Name, Platform: t.Platform, Env: envName[t.EnvironmentID], Agent: by,
			Status: t.CollectorStatus, Error: t.CollectorError, LastSnapshot: t.LastSnapshotAt,
		}
		for _, it := range whereItems(versions.TargetWhere(t, agentWhere[t.AgentID])) {
			if it.Key != "platform" {
				tv.Where = append(tv.Where, it)
			}
		}
		if versions.StaleTarget(t, agentStale[t.AgentID], time.Now()) {
			tv.Status = "stale"
			tv.Error = "No recent snapshot; the versions shown may be out of date."
		}
		v.Targets = append(v.Targets, tv)
	}
	v.Targets = oneMachine(v.Targets)
	codes, err := s.store.ListEnrollmentCodes(ctx, p.Scope)
	if err != nil {
		return v, err
	}
	if len(codes) > 0 {
		if v.EnvList, err = s.store.ListEnvironments(ctx, p.Scope); err != nil {
			return v, err
		}
	}
	now := time.Now()
	for _, c := range codes {
		v.Codes = append(v.Codes, CodeView{
			ID: c.ID, Env: envName[c.EnvironmentID], EnvID: c.EnvironmentID, Many: !c.Single, Agents: c.Agents, Expires: c.ExpiresAt,
			Expired: c.Expired(now), LastUsed: c.LastUsedAt, By: c.CreatedBy,
		})
	}
	return v, nil
}

// revokeCode stops an enrollment code from admitting any agent.
func (s *Server) revokeCode(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ctx := r.Context()
	if err := s.store.RevokeEnrollmentCode(ctx, p.Scope, r.PathValue("id")); err != nil {
		return back(w, r, "/agents", "error", "Unknown or already revoked code.")
	}
	s.audit(ctx, p, "enroll.revoke", "code", r.PathValue("id"))
	return back(w, r, "/agents", "notice", "Code revoked: no agent can register with it. Agents that did keep working until they restart.")
}

func (s *Server) agents(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	v, err := s.agentsView(r.Context(), p)
	if err != nil {
		return err
	}
	v.Base = withFlash(v.Base, r)
	return render(w, r, AgentsPage(v))
}

func (s *Server) createAgent(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ctx := r.Context()
	name := strings.TrimSpace(r.FormValue("name"))
	if !serviceName.MatchString(name) {
		return back(w, r, "/agents", "error", "Agent names use letters, digits, dots, dashes and underscores.")
	}
	token, hash := tokens.New(tokens.Agent)
	a, err := s.store.CreateAgent(ctx, p.Scope, name, hash)
	if err != nil {
		return back(w, r, "/agents", "error", "Could not create the agent; is the name taken?")
	}
	s.audit(ctx, p, "agent.create", "agent", name)
	return s.showAgent(w, r, p, a.ID, token, false, "Agent "+name+" created. Copy its token now.")
}

func (s *Server) createEnvironment(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	name := strings.TrimSpace(r.FormValue("name"))
	if !serviceName.MatchString(name) {
		return back(w, r, "/agents", "error", "Environment names use letters, digits, dots, dashes and underscores.")
	}
	pos, _ := strconv.Atoi(r.FormValue("position"))
	if _, err := s.store.CreateEnvironment(r.Context(), p.Scope, name, pos); err != nil {
		return back(w, r, "/agents", "error", "Could not create the environment; is the name taken?")
	}
	s.audit(r.Context(), p, "environment.create", "environment", name, "position", strconv.Itoa(pos))
	return back(w, r, "/agents", "notice", "Environment "+name+" created.")
}

func (s *Server) createTarget(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ctx := r.Context()
	name := strings.TrimSpace(r.FormValue("name"))
	if !serviceName.MatchString(name) {
		return back(w, r, "/agents", "error", "Target names use letters, digits, dots, dashes and underscores.")
	}
	platform := r.FormValue("platform")
	switch platform {
	case "kubernetes", "ecs", "nomad", "swarm", "docker", "compose", "lambda", "rds", "elasticache", "eks", "opensearch", "msk":
	default:
		return back(w, r, "/agents", "error", "Unknown platform.")
	}
	settings := strings.TrimSpace(r.FormValue("settings"))
	if settings == "" {
		settings = "{}"
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal([]byte(settings), &probe); err != nil {
		return back(w, r, "/agents", "error", "Settings must be a JSON object.")
	}
	env, err := s.store.GetEnvironmentByName(ctx, p.Scope, r.FormValue("environment"))
	if err != nil {
		return back(w, r, "/agents", "error", "Unknown environment.")
	}
	t := store.Target{Scope: p.Scope, EnvironmentID: env.ID, Platform: platform, Name: name, Settings: json.RawMessage(settings)}
	if agent := r.FormValue("agent"); agent != "" {
		a, err := s.store.GetAgentByName(ctx, p.Scope, agent)
		if err != nil {
			return back(w, r, "/agents", "error", "Unknown agent.")
		}
		t.AgentID = a.ID
	}
	if t.AgentID == "" && !serverCollectAllowed(p, platform) {
		return back(w, r, "/agents", "error", "A target without an agent is collected by the server itself, with its own access: only organization admins can add one. Pick an agent.")
	}
	if _, err := s.store.CreateTarget(ctx, t); err != nil {
		return back(w, r, "/agents", "error", "Could not create the target; is the name taken?")
	}
	s.audit(ctx, p, "target.create", "target", name, "platform", platform, "environment", env.Name, "agent", r.FormValue("agent"))
	return back(w, r, "/agents", "notice", "Target "+name+" created. The agent picks it up within a minute.")
}

// ---- notifications ----

func (s *Server) notifications(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ctx := r.Context()
	v := NotificationsView{Base: withFlash(s.base(ctx, p, "notifications", "Notifications"), r), SMTP: s.smtp}
	if add := r.URL.Query().Get("add"); slices.Contains(store.ChannelTypes, add) && add != "push" {
		v.Add = add
	}
	if err := s.ensurePushChannel(r, p); err != nil {
		return err
	}
	chans, err := s.store.ListChannels(ctx, p.Scope)
	if err != nil {
		return err
	}
	pushAll, pushMine, err := s.store.PushCounts(ctx, p.Scope, p.User.ID)
	if err != nil {
		return err
	}
	chName, chType := map[string]string{}, map[string]string{}
	for _, c := range chans {
		chName[c.ID], chType[c.ID] = c.Name, c.Type
		var cfg struct {
			URL    string   `json:"url"`
			To     []string `json:"to"`
			ChatID string   `json:"chat_id"`
		}
		_ = json.Unmarshal(c.Config, &cfg)
		detail := strings.Join(cfg.To, ", ")
		if cfg.ChatID != "" {
			detail = "chat " + cfg.ChatID
		}
		if cfg.URL != "" {
			if u, err := url.Parse(cfg.URL); err == nil {
				detail = u.Host // never show the full webhook URL: it is a secret
			}
		}
		cv := ChannelView{ID: c.ID, Name: c.Name, Type: c.Type, Detail: detail}
		if c.Type == "push" {
			cv.Browsers, cv.Mine = pushAll[c.ID], pushMine[c.ID]
			cv.Detail = plural(cv.Browsers, "browser", "browsers")
			v.PushKey = s.pushKey(r)
			v.PushWarning = s.pushSubject == ""
		}
		v.Channels = append(v.Channels, cv)
	}
	rules, err := s.store.ListRules(ctx, p.Scope)
	if err != nil {
		return err
	}
	for _, rule := range rules {
		var f notifier.Filter
		_ = json.Unmarshal(rule.Filter, &f)
		var parts []string
		if len(f.Services) > 0 {
			parts = append(parts, "services "+strings.Join(f.Services, ", "))
		}
		if len(f.Owners) > 0 {
			parts = append(parts, "owners "+strings.Join(f.Owners, ", "))
		}
		if len(f.Apps) > 0 {
			parts = append(parts, "applications "+strings.Join(f.Apps, ", "))
		}
		if len(f.Environments) > 0 {
			parts = append(parts, "in "+strings.Join(f.Environments, ", "))
		}
		if f.Production {
			parts = append(parts, "production only")
		}
		if len(f.Where) > 0 {
			parts = append(parts, "running in "+strings.Join(f.Where, " "))
		}
		if f.MinJump != "" {
			parts = append(parts, "releases from "+string(f.MinJump))
		}
		names := make([]string, 0, len(rule.EventTypes))
		for _, t := range rule.EventTypes {
			if l, ok := ruleEventLabels[t]; ok {
				names = append(names, l)
			} else {
				names = append(names, t)
			}
		}
		events := strings.Join(names, ", ")
		if events == "" {
			events = "everything"
		}
		zone := "UTC"
		if f.Timezone != "" {
			zone = f.Timezone
		}
		mode := rule.Mode
		if mode != "instant" && f.DigestHour != nil {
			mode += fmt.Sprintf(" at %02d:00 %s", *f.DigestHour, zone)
		}
		if mode == "instant" && f.Quiet() {
			mode += fmt.Sprintf(", quiet %02d:00–%02d:00 %s", *f.QuietFrom, *f.QuietTo, zone)
		}
		v.Rules = append(v.Rules, RuleView{
			ID: rule.ID, Paused: rule.Paused, Channel: chName[rule.ChannelID], Events: events, Mode: mode,
			Default: notifier.IsDefaultRule(rule, chType[rule.ChannelID]),
			Plan:    slices.Contains(rule.EventTypes, notifier.EventUpdatesPlan),
			Report:  slices.Contains(rule.EventTypes, notifier.EventPostureReport),
			Brief:   slices.Contains(rule.EventTypes, notifier.EventSecurityBrief),
			Filter:  orDash(strings.Join(parts, "; ")),
		})
	}
	deliveries, err := s.store.RecentDeliveries(ctx, p.Scope, 25)
	if err != nil {
		return err
	}
	for _, d := range deliveries {
		v.Deliveries = append(v.Deliveries, deliveryView(d, time.Now().UTC()))
	}
	return render(w, r, NotificationsPage(v))
}

func (s *Server) createChannel(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	name := strings.TrimSpace(r.FormValue("name"))
	typ := r.FormValue("type")
	cfg, problem := channelConfig(r, typ, nil)
	if problem != "" {
		return back(w, r, "/notifications", "error", problem)
	}
	if name == "" {
		return back(w, r, "/notifications", "error", "Give the channel a name.")
	}
	if typ == "push" {
		return back(w, r, "/notifications", "error", pushChannelName+" is the one web push channel: press Notify this browser in its row.")
	}
	if typ == "email" && !s.smtp && cfg["smtp_addr"] == nil {
		return back(w, r, "/notifications", "error", "This server has no mail relay: give the channel its own mail server.")
	}
	raw, _ := json.Marshal(cfg)
	if _, err := s.store.CreateChannel(r.Context(), store.Channel{Scope: p.Scope, Type: typ, Name: name, Config: raw}); err != nil {
		return back(w, r, "/notifications", "error", "Could not add the channel; is the name taken?")
	}
	s.audit(r.Context(), p, "channel.create", "channel", name, "type", typ)
	return back(w, r, "/notifications", "notice", "Channel "+name+" added. Send a test to check it.")
}

// channelConfig reads a channel's settings from a form. When editing, old holds the
// stored settings: an empty field keeps its value, so secrets never travel back to
// the browser. problem is a message for the person when something is missing.
func channelConfig(r *http.Request, typ string, old map[string]any) (cfg map[string]any, problem string) {
	_ = r.ParseForm()
	given := func(form string) string {
		// The add form has a field per channel type, some with the same name (url): the one filled in counts.
		for _, v := range r.Form[form] {
			if v = strings.TrimSpace(v); v != "" {
				return v
			}
		}
		return ""
	}
	// A secret left empty keeps the stored one, but not when the channel now points elsewhere: it would go there.
	moved := false
	for _, k := range []string{"url", "smtp_addr"} {
		v, was := given(k), old[k]
		if u, err := url.Parse(v); k == "url" && err == nil {
			v = u.String() // as stored
		}
		if v != "" && was != nil && v != was {
			moved = true
		}
	}
	field := func(form, key string) string {
		if v := given(form); v != "" {
			return v
		}
		if moved && channelSecrets[key] {
			return ""
		}
		if v, ok := old[key].(string); ok {
			return v
		}
		return ""
	}
	httpURL := func(raw string) (string, bool) {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return "", false
		}
		return u.String(), true
	}
	cfg = map[string]any{}
	switch typ {
	case "slack", "webhook", "discord", "ntfy", "teams", "gchat":
		u, ok := httpURL(field("url", "url"))
		if !ok {
			return nil, "Enter the full URL, starting with https://."
		}
		cfg["url"] = u
		if secret := field("secret", "secret"); secret != "" && typ == "webhook" {
			cfg["secret"] = secret
		}
		if token := field("token", "token"); token != "" && typ == "ntfy" {
			cfg["token"] = token
		}
	case "grafana":
		u, ok := httpURL(field("url", "url"))
		token := field("token", "token")
		if !ok || token == "" {
			return nil, "Enter Grafana's URL and a service account token."
		}
		cfg["url"], cfg["token"] = u, token
	case "pagerduty":
		token := field("token", "token")
		if token == "" {
			return nil, "Enter the integration key of a PagerDuty service (Events API v2)."
		}
		cfg["token"] = token
	case "opsgenie":
		token := field("token", "token")
		if token == "" {
			return nil, "Enter the API key of an Opsgenie API integration."
		}
		cfg["token"] = token
		if raw := field("url", "url"); raw != "" {
			u, ok := httpURL(raw)
			if !ok {
				return nil, "Enter Opsgenie's API address, such as https://api.eu.opsgenie.com, or leave it empty for the US."
			}
			cfg["url"] = strings.TrimSuffix(u, "/")
		}
	case "telegram":
		token, chat := field("token", "bot_token"), field("chat_id", "chat_id")
		if token == "" || chat == "" {
			return nil, "Enter the bot token and the chat ID."
		}
		cfg["bot_token"], cfg["chat_id"] = token, chat
	case "jira":
		u, ok := httpURL(field("url", "url"))
		token, project := field("token", "token"), strings.ToUpper(field("project", "project"))
		if !ok || token == "" || project == "" {
			return nil, "Enter Jira's address, an API token (or a personal access token) and a project key."
		}
		cfg["url"], cfg["token"], cfg["project"] = strings.TrimSuffix(u, "/"), token, project
		keepFields(r, old, cfg, "email", "teams", "issue_type", "labels")
	case "shortcut":
		token := field("token", "token")
		if token == "" {
			return nil, "Enter a Shortcut API token."
		}
		cfg["token"] = token
		keepFields(r, old, cfg, "team", "teams", "story_type", "labels")
	case "github_issues":
		token, repo := field("token", "token"), field("repo", "repo")
		if token == "" || strings.Count(repo, "/") != 1 {
			return nil, "Enter a token and the repository as owner/name."
		}
		cfg["token"], cfg["repo"] = token, repo
		if raw := field("url", "url"); raw != "" {
			u, ok := httpURL(raw)
			if !ok {
				return nil, "Enter GitHub Enterprise's API address, starting with https://, or leave it empty for github.com."
			}
			cfg["url"] = strings.TrimSuffix(u, "/")
		}
		keepFields(r, old, cfg, "teams", "labels")
	case "gitlab_issues":
		token, proj := field("token", "token"), field("project", "project")
		if token == "" || !strings.Contains(proj, "/") {
			return nil, "Enter a token and the project as group/name."
		}
		cfg["token"], cfg["project"] = token, proj
		if raw := field("url", "url"); raw != "" {
			u, ok := httpURL(raw)
			if !ok {
				return nil, "Enter your GitLab's address, starting with https://, or leave it empty for gitlab.com."
			}
			cfg["url"] = strings.TrimSuffix(u, "/")
		}
		keepFields(r, old, cfg, "teams", "labels")
	case "linear":
		token, team := field("token", "token"), field("team", "team")
		if token == "" || team == "" {
			return nil, "Enter a Linear API key and a team."
		}
		cfg["token"], cfg["team"] = token, team
		keepFields(r, old, cfg, "teams")
	case "push", "inapp":
		// Nothing to set: browsers subscribe from the Notifications page; the bell is Goliash itself.
	case "email":
		var to []string
		for _, a := range strings.Split(r.FormValue("to"), ",") {
			if a = strings.TrimSpace(a); a != "" {
				to = append(to, a)
			}
		}
		if len(to) == 0 {
			return nil, "Enter at least one recipient."
		}
		for _, a := range to {
			if !strings.Contains(a, "@") || strings.ContainsAny(a, "\r\n<>") {
				return nil, a + " is not an e-mail address."
			}
		}
		cfg["to"] = to
		// The channel's own mail server, optional: the server's GOLIASH_SMTP_* otherwise.
		if r.FormValue("smtp_clear") != "" {
			break
		}
		addr := field("smtp_addr", "smtp_addr")
		if addr == "" {
			break
		}
		if _, port, err := net.SplitHostPort(addr); err != nil || port == "" {
			return nil, "Give the mail server as host:port, such as smtp.example.com:587."
		}
		from := field("smtp_from", "smtp_from")
		if !strings.Contains(from, "@") || strings.ContainsAny(from, "\r\n") {
			return nil, "Give the address mail comes from, such as goliash@example.com."
		}
		cfg["smtp_addr"], cfg["smtp_from"] = addr, from
		if u := field("smtp_username", "smtp_username"); u != "" {
			cfg["smtp_username"] = u
			if pw := field("smtp_password", "smtp_password"); pw != "" {
				cfg["smtp_password"] = pw
			}
		}
		switch mode := r.FormValue("smtp_tls"); mode {
		case "tls", "starttls", "none":
			cfg["smtp_tls"] = mode
		case "":
			if v, ok := old["smtp_tls"].(string); ok {
				cfg["smtp_tls"] = v
			}
		default:
			return nil, "Unknown TLS mode."
		}
	default:
		return nil, "Unknown channel type."
	}
	return cfg, ""
}

func (s *Server) testChannel(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	chans, err := s.store.ListChannels(r.Context(), p.Scope)
	if err != nil {
		return err
	}
	for _, c := range chans {
		if c.ID != r.PathValue("id") {
			continue
		}
		var report *notifier.PushReport
		if err := s.notify.SendTest(r.Context(), c, "Goliash"); errors.As(err, &report) {
			return back(w, r, "/notifications", "error", "Test to "+c.Name+": "+report.Error()+".")
		} else if err != nil {
			return back(w, r, "/notifications", "error", "Test to "+c.Name+" failed: "+err.Error())
		}
		return back(w, r, "/notifications", "notice", "Test sent to "+c.Name+".")
	}
	return back(w, r, "/notifications", "error", "Unknown channel.")
}

// sendBriefNow sends a rule's security brief at once, to check the channel without waiting.
func (s *Server) sendBriefNow(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	err := s.notify.SendBriefNow(r.Context(), p.Scope, r.PathValue("id"))
	switch {
	case errors.Is(err, store.ErrNotFound):
		return back(w, r, "/notifications", "error", "That rule is gone.")
	case errors.Is(err, notifier.ErrNotABriefRule):
		return back(w, r, "/notifications", "error", "That rule does not send the security brief.")
	case err != nil:
		return back(w, r, "/notifications", "error", "Sending the brief failed: "+err.Error())
	}
	s.audit(r.Context(), p, "rule.brief_now", "rule", r.PathValue("id"))
	return back(w, r, "/notifications", "notice", "Security brief sent.")
}

// sendPostureNow sends a rule's security posture report at once, to check the channel without waiting.
func (s *Server) sendPostureNow(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	err := s.notify.SendPostureNow(r.Context(), p.Scope, r.PathValue("id"))
	switch {
	case errors.Is(err, store.ErrNotFound):
		return back(w, r, "/notifications", "error", "That rule is gone.")
	case errors.Is(err, notifier.ErrNotAReportRule):
		return back(w, r, "/notifications", "error", "That rule does not send the security posture report.")
	case err != nil:
		return back(w, r, "/notifications", "error", "Sending the report failed: "+err.Error())
	}
	s.audit(r.Context(), p, "rule.posture_now", "rule", r.PathValue("id"))
	return back(w, r, "/notifications", "notice", "Security posture report sent.")
}

// sendPlanNow sends a rule's upgrade plan at once, to check it without waiting.
func (s *Server) sendPlanNow(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	n, err := s.notify.SendPlanNow(r.Context(), p.Scope, r.PathValue("id"))
	switch {
	case errors.Is(err, store.ErrNotFound):
		return back(w, r, "/notifications", "error", "That rule is gone.")
	case errors.Is(err, notifier.ErrNotAPlanRule):
		return back(w, r, "/notifications", "error", "That rule does not send the upgrade plan.")
	case err != nil:
		return back(w, r, "/notifications", "error", "Sending the plan failed: "+err.Error())
	case n == 0:
		return back(w, r, "/notifications", "notice", "Nothing to upgrade for this rule's filters, so nothing was sent.")
	}
	s.audit(r.Context(), p, "rule.plan_now", "rule", r.PathValue("id"), "updates", itoa(n))
	return back(w, r, "/notifications", "notice", "Upgrade plan sent: "+plural(n, "update", "updates")+".")
}

// ruleFromForm reads a rule's settings from the add or edit form. problem is a message
// for the person when something is off.
func (s *Server) ruleFromForm(r *http.Request, p auth.Principal) (rule store.Rule, channel, problem string) {
	ctx := r.Context()
	if err := r.ParseForm(); err != nil {
		return rule, "", "The form did not arrive whole."
	}
	ch, err := s.store.GetChannelByName(ctx, p.Scope, r.FormValue("channel"))
	if err != nil {
		return rule, "", "Unknown channel."
	}
	mode := r.FormValue("mode")
	if mode != "daily" && mode != "weekly" {
		mode = "instant"
	}
	split := func(s string) []string {
		var out []string
		for _, x := range strings.Split(s, ",") {
			if x = strings.TrimSpace(x); x != "" {
				out = append(out, x)
			}
		}
		return out
	}
	hour, err := strconv.Atoi(r.FormValue("digest_hour"))
	if err != nil || hour < 0 || hour > 23 {
		hour = 8
	}
	f := notifier.Filter{
		Services: split(r.FormValue("services")), Owners: split(r.FormValue("owners")),
		Environments: split(r.FormValue("envs")), MinJump: versions.Jump(r.FormValue("min_jump")), DigestHour: &hour,
		Apps: split(r.FormValue("apps")), Production: r.FormValue("production") == "1",
	}
	where, rest := versions.SplitWhere(r.FormValue("where"))
	if rest = strings.TrimSpace(rest); rest != "" {
		return rule, "", "Where it runs takes words like region:eu-central-1 or account:123456789012, not " + rest + "."
	}
	f.Where = where
	if tz := strings.TrimSpace(r.FormValue("timezone")); tz != "" && tz != "UTC" {
		if _, err := time.LoadLocation(tz); err != nil {
			return rule, "", "Unknown time zone " + tz + "; use a name such as Europe/Bratislava."
		}
		f.Timezone = tz
	}
	from, errFrom := strconv.Atoi(r.FormValue("quiet_from"))
	to, errTo := strconv.Atoi(r.FormValue("quiet_to"))
	if errFrom == nil && errTo == nil && from >= 0 && from < 24 && to >= 0 && to < 24 && from != to {
		f.QuietFrom, f.QuietTo = &from, &to
	}
	raw, _ := json.Marshal(f)
	events := r.Form["events"]
	if len(events) == 0 {
		return rule, "", "Pick at least one kind of event."
	}
	return store.Rule{Scope: p.Scope, ChannelID: ch.ID, EventTypes: events, Filter: raw, Mode: mode}, ch.Name, ""
}

func (s *Server) createRule(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	rule, channel, problem := s.ruleFromForm(r, p)
	if problem != "" {
		return back(w, r, "/notifications", "error", problem)
	}
	if _, err := s.store.CreateRule(r.Context(), rule); err != nil {
		return err
	}
	s.audit(r.Context(), p, "notification_rule.create", "channel", channel, "mode", rule.Mode, "events", strings.Join(rule.EventTypes, ","))
	return back(w, r, "/notifications", "notice", "Rule added.")
}

// editRule shows a rule's form, filled in.
func (s *Server) editRule(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ctx := r.Context()
	rules, err := s.store.ListRules(ctx, p.Scope)
	if err != nil {
		return err
	}
	chans, err := s.store.ListChannels(ctx, p.Scope)
	if err != nil {
		return err
	}
	for _, rule := range rules {
		if rule.ID != r.PathValue("id") {
			continue
		}
		v := RuleEditView{Base: withFlash(s.base(ctx, p, "notifications", "Edit rule"), r), ID: rule.ID, Form: ruleForm(rule)}
		for _, c := range chans {
			v.Channels = append(v.Channels, ChannelView{ID: c.ID, Name: c.Name, Type: c.Type})
			if c.ID == rule.ChannelID {
				v.Form.Channel = c.Name
			}
		}
		return render(w, r, RulePage(v))
	}
	return back(w, r, "/notifications", "error", "That rule is gone.")
}

// updateRule saves an edited rule.
func (s *Server) updateRule(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	rule, channel, problem := s.ruleFromForm(r, p)
	if problem != "" {
		return back(w, r, "/notifications/rules/"+r.PathValue("id"), "error", problem)
	}
	rule.ID = r.PathValue("id")
	if err := s.store.UpdateRule(r.Context(), rule); errors.Is(err, store.ErrNotFound) {
		return back(w, r, "/notifications", "error", "That rule is gone.")
	} else if err != nil {
		return err
	}
	s.audit(r.Context(), p, "notification_rule.update", "rule", rule.ID, "channel", channel, "mode", rule.Mode, "events", strings.Join(rule.EventTypes, ","))
	return back(w, r, "/notifications", "notice", "Rule saved.")
}

// ruleForm fills the rule form from a stored rule.
func ruleForm(rule store.Rule) RuleForm {
	var f notifier.Filter
	_ = json.Unmarshal(rule.Filter, &f)
	out := RuleForm{
		Mode: rule.Mode, MinJump: string(f.MinJump), Events: rule.EventTypes, DigestHour: 8,
		Services: strings.Join(f.Services, ", "), Owners: strings.Join(f.Owners, ", "), Envs: strings.Join(f.Environments, ", "), Production: f.Production,
		Apps: strings.Join(f.Apps, ", "), Where: strings.Join(f.Where, " "),
	}
	if f.DigestHour != nil {
		out.DigestHour = *f.DigestHour
	}
	out.Timezone, out.QuietFrom, out.QuietTo = f.Timezone, -1, -1
	if f.Quiet() {
		out.QuietFrom, out.QuietTo = *f.QuietFrom, *f.QuietTo
	}
	if len(out.Events) == 0 { // every type
		out.Events = []string{"new_release", "drift_detected", "drift_resolved", "version_changed", "removed", "agent_stale", "vulnerability", "security_release", "watch"}
	}
	return out
}

// ---- users, workspaces and tokens ----

// accessLabel describes a user's access to the current workspace.
func orgRoleOf(u store.User) string {
	if store.OrgWide(u.Role) {
		return u.Role
	}
	return ""
}

func accessLabel(u store.User, wsRole string) string {
	if store.OrgWide(u.Role) {
		return u.Role + " of the organization"
	}
	if wsRole == "" {
		return "no access here"
	}
	return wsRole
}

func (s *Server) settingsView(ctx context.Context, p auth.Principal) (SettingsView, error) {
	v := SettingsView{Base: s.base(ctx, p, "settings", "Workspace settings"), CanGrantOwner: p.User.Role == store.RoleOwner, SelfHas2FA: p.User.TOTPEnabled, GroupRoles: s.auth.GroupRoles(), SSOOn: s.auth.OIDCEnabled(), SSOName: s.auth.OIDCName()}
	if req, err := s.store.RequireTwoFactor(ctx, p.User.OrgID); err == nil {
		v.Require2FA = req
	}
	if key, err := s.store.WorkspaceAppLabel(ctx, p.Scope.WorkspaceID); err == nil {
		v.AppLabel = key
	}
	users, err := s.store.ListUsers(ctx, p.User.OrgID)
	if err != nil {
		return v, err
	}
	if !s.auth.Demo() {
		if v.Apps, err = s.store.ListWorkspaceOAuthGrants(ctx, p.Scope.WorkspaceID); err != nil {
			return v, err
		}
	}
	roles, err := s.store.WorkspaceRoles(ctx, p.Scope.WorkspaceID)
	if err != nil {
		return v, err
	}
	for _, u := range users {
		// Workspace admins see the people of their workspace only (an MSP's clients
		// never see each other); organization admins see everyone.
		if !p.OrgWide() && roles[u.ID] == "" {
			continue
		}
		v.Users = append(v.Users, UserView{
			Disabled: u.Disabled,
			ID:       u.ID, Email: u.Email, Role: roles[u.ID], Access: accessLabel(u, roles[u.ID]), OrgWide: store.OrgWide(u.Role),
			OrgRole:   orgRoleOf(u),
			LastLogin: u.LastLoginAt, IsSelf: u.ID == p.User.ID, HasPassword: u.HasPassword, TOTP: u.TOTPEnabled,
		})
	}
	if v.Registries, v.Unread, err = s.registriesView(ctx, p.Scope); err != nil {
		return v, err
	}
	v.Encrypts = s.store.Encrypts()
	toks, err := s.store.ListAPITokens(ctx, p.Scope)
	if err != nil {
		return v, err
	}
	now := time.Now()
	for _, t := range toks {
		v.Tokens = append(v.Tokens, TokenView{
			ID: t.ID, Name: t.Name, Role: t.Role, CreatedBy: t.CreatedBy, CreatedAt: t.CreatedAt,
			LastUsed: t.LastUsed, ExpiresAt: t.ExpiresAt, Expired: t.Expired(now),
		})
	}
	entries, err := s.store.ListAudit(ctx, p.User.OrgID, 200)
	if err != nil {
		return v, err
	}
	for _, e := range entries {
		if !p.OrgWide() && e.WorkspaceID != p.Scope.WorkspaceID {
			continue
		}
		keys := make([]string, 0, len(e.Details))
		for k := range e.Details {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var parts []string
		for _, k := range keys {
			if e.Details[k] != "" && e.Details[k] != "never" {
				parts = append(parts, k+"="+e.Details[k])
			}
		}
		v.Audit = append(v.Audit, AuditView{At: e.At, Actor: e.Actor, Action: e.Action, Details: strings.Join(parts, " ")})
		if len(v.Audit) == 100 {
			break
		}
	}
	return v, nil
}

func (s *Server) settings(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	v, err := s.settingsView(r.Context(), p)
	if err != nil {
		return err
	}
	v.Base = withFlash(v.Base, r)
	if v.Freezes, err = s.freezeViews(r.Context(), p.Scope); err != nil {
		return err
	}
	if h := registry.NormalizeHost(r.URL.Query().Get("registry")); validRegistryHost(h) {
		v.RegistryHost = h
	}
	return render(w, r, SettingsPage(v))
}

func (s *Server) showSecret(w http.ResponseWriter, r *http.Request, p auth.Principal, label, secret, notice string) error {
	v, err := s.settingsView(r.Context(), p)
	if err != nil {
		return err
	}
	v.Secret, v.SecretLabel, v.Notice = secret, label, notice
	w.Header().Set("Cache-Control", "no-store")
	return render(w, r, SettingsPage(v))
}

// inviteUser gives an e-mail address access: a role in this workspace (viewer,
// member, admin), or the whole organization (org-admin, owner) for organization admins.
func (s *Server) inviteUser(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ctx := r.Context()
	access := r.FormValue("role")
	email := strings.TrimSpace(r.FormValue("email"))
	if !strings.Contains(email, "@") {
		return back(w, r, "/settings", "error", "Enter an e-mail address.")
	}
	orgRole := ""
	switch access {
	case store.RoleViewer, store.RoleMember, store.RoleAdmin:
	case "org-admin":
		orgRole = store.RoleAdmin
	case store.RoleOwner:
		orgRole = store.RoleOwner
	default:
		return back(w, r, "/settings", "error", "Choose a role.")
	}
	if (orgRole != "" && !p.OrgWide()) || (orgRole == store.RoleOwner && p.User.Role != store.RoleOwner) {
		return back(w, r, "/settings", "error", "Choose a role you are allowed to give.")
	}

	userRole := orgRole
	if userRole == "" {
		userRole = store.RoleViewer // workspace access comes from the membership
		if access != store.RoleViewer {
			userRole = store.RoleMember
		}
	}
	u, err := s.store.CreateUser(ctx, p.User.OrgID, email, "", userRole)
	isNew := err == nil
	if errors.Is(err, store.ErrExists) {
		if u, err = s.store.GetUserByEmail(ctx, p.User.OrgID, email); err != nil {
			return err
		}
		if orgRole != "" || store.OrgWide(u.Role) {
			return back(w, r, "/settings", "error", email+" already has an account.")
		}
		if !p.OrgWide() {
			return back(w, r, "/settings", "error", email+" already has an account: an organization admin can add them to this workspace.")
		}
	} else if err != nil {
		return err
	}
	if orgRole == "" {
		if err := s.store.SetMembership(ctx, u.ID, p.Scope.WorkspaceID, access); err != nil {
			return err
		}
	}
	s.audit(ctx, p, "user.invite", "user", u.Email, "role", access, "workspace", p.Workspace.Slug)
	if !isNew {
		return back(w, r, "/settings", "notice", u.Email+" now has "+access+" access to "+p.Workspace.Name+".")
	}
	link, err := s.auth.InviteLink(ctx, u)
	if err != nil {
		return err
	}
	notice := u.Email + " invited (" + access + "). Send them this link: it works once, for " + strconv.Itoa(auth.InviteDays) +
		" days, and asks them to confirm, so a chat's link preview does not use it up."
	if s.auth.MailEnabled() {
		if err := s.auth.MailInvite(ctx, u.Email, p.Name(), p.Workspace.Name, link); err != nil {
			s.log.ErrorContext(ctx, "sending the invitation failed", "to", u.Email, "err", err)
		} else {
			notice = u.Email + " invited (" + access + ") and e-mailed the link below, which works once, for " + strconv.Itoa(auth.InviteDays) + " days."
		}
	}
	return s.showSecret(w, r, p, "Sign-in link for "+u.Email+":", link, notice)
}

// manageable returns a user the principal may manage in the current workspace.
func (s *Server) manageable(ctx context.Context, p auth.Principal, id string) (store.User, string, bool) {
	u, err := s.store.GetUser(ctx, id)
	if err != nil || u.OrgID != p.User.OrgID || u.ID == p.User.ID {
		return store.User{}, "", false
	}
	roles, err := s.store.WorkspaceRoles(ctx, p.Scope.WorkspaceID)
	if err != nil {
		return store.User{}, "", false
	}
	if store.OrgWide(u.Role) && !p.OrgWide() {
		return store.User{}, "", false
	}
	if !p.OrgWide() && roles[u.ID] == "" {
		return store.User{}, "", false
	}
	return u, roles[u.ID], true
}

// accountManageable returns a user whose account (sign-in, second factor, password, sessions) the principal may
// act on: an organization admin anyone they may manage, a workspace admin only people who use no other workspace.
func (s *Server) accountManageable(ctx context.Context, p auth.Principal, id string) (store.User, bool) {
	u, _, ok := s.manageable(ctx, p, id)
	if !ok || p.OrgWide() {
		return u, ok
	}
	ws, err := s.store.UserWorkspaces(ctx, u)
	if err != nil {
		return store.User{}, false
	}
	for _, a := range ws {
		if a.Workspace.ID != p.Scope.WorkspaceID {
			return store.User{}, false
		}
	}
	return u, true
}

func (s *Server) userLink(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	u, ok := s.accountManageable(r.Context(), p, r.PathValue("id"))
	if !ok {
		return back(w, r, "/settings", "error", "Unknown user.")
	}
	link, err := s.auth.InviteLink(r.Context(), u)
	if err != nil {
		return err
	}
	s.audit(r.Context(), p, "user.login_link", "user", u.Email)
	return s.showSecret(w, r, p, "Sign-in link for "+u.Email+":", link, "It works once, for "+strconv.Itoa(auth.InviteDays)+" days.")
}

// setRole changes a person's role in this workspace; "none" takes their access away.
func (s *Server) setRole(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ctx := r.Context()
	role := r.FormValue("role")
	u, old, ok := s.manageable(ctx, p, r.PathValue("id"))
	if !ok {
		return back(w, r, "/settings", "error", "You cannot change this user here.")
	}
	if old == "" && store.OrgWide(u.Role) {
		old = "org-" + u.Role
	}
	orgRole := map[string]string{"org-admin": store.RoleAdmin, store.RoleOwner: store.RoleOwner}[role]
	if orgRole != "" || store.OrgWide(u.Role) {
		// Organization roles: only organization admins change them, only owners touch owners,
		// and the last owner stays.
		if !p.OrgWide() || ((orgRole == store.RoleOwner || u.Role == store.RoleOwner) && p.User.Role != store.RoleOwner) {
			return back(w, r, "/settings", "error", "Choose a role you are allowed to give.")
		}
		if u.Role == store.RoleOwner && orgRole != store.RoleOwner {
			if n, err := s.countOwners(ctx, u.OrgID); err != nil || n < 2 {
				return back(w, r, "/settings", "error", "The organization needs another owner first.")
			}
		}
	}
	if orgRole != "" {
		if err := s.store.SetUserRole(ctx, u.OrgID, u.ID, orgRole); err != nil {
			return err
		}
		s.audit(ctx, p, "user.role", "user", u.Email, "from", old, "to", "org-"+orgRole)
		return back(w, r, "/settings", "notice", u.Email+" is now "+orgRole+" of the organization.")
	}
	if store.OrgWide(u.Role) {
		// Back to workspace access: memberships decide from now on, starting with this workspace.
		base := store.RoleMember
		if role == store.RoleViewer {
			base = store.RoleViewer
		}
		if err := s.store.SetUserRole(ctx, u.OrgID, u.ID, base); err != nil {
			return err
		}
	}
	switch role {
	case store.RoleViewer, store.RoleMember, store.RoleAdmin:
		if err := s.store.SetMembership(ctx, u.ID, p.Scope.WorkspaceID, role); err != nil {
			return err
		}
	case "none":
		if err := s.store.RemoveMembership(ctx, u.ID, p.Scope.WorkspaceID); err != nil {
			return err
		}
	default:
		return back(w, r, "/settings", "error", "Choose a role.")
	}
	s.audit(ctx, p, "user.role", "user", u.Email, "from", old, "to", role, "workspace", p.Workspace.Slug)
	if role == "none" {
		return back(w, r, "/settings", "notice", u.Email+" no longer has access to "+p.Workspace.Name+".")
	}
	return back(w, r, "/settings", "notice", u.Email+" is now "+role+" in "+p.Workspace.Name+".")
}

func (s *Server) countOwners(ctx context.Context, orgID string) (int, error) {
	users, err := s.store.ListUsers(ctx, orgID)
	n := 0
	for _, u := range users {
		if u.Role == store.RoleOwner {
			n++
		}
	}
	return n, err
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	u, _, ok := s.manageable(r.Context(), p, r.PathValue("id"))
	if !ok || !p.OrgWide() {
		return back(w, r, "/settings", "error", "Only organization admins can remove people.")
	}
	if u.Role == store.RoleOwner && p.User.Role != store.RoleOwner {
		return back(w, r, "/settings", "error", "Only owners can remove an owner.")
	}
	if u.Role == store.RoleOwner {
		if n, err := s.countOwners(r.Context(), u.OrgID); err != nil || n < 2 {
			return back(w, r, "/settings", "error", "The organization needs another owner first.")
		}
	}
	if err := s.store.DeleteUser(r.Context(), p.User.OrgID, u.ID); err != nil {
		return err
	}
	s.audit(r.Context(), p, "user.delete", "user", u.Email, "role", u.Role)
	return back(w, r, "/settings", "notice", u.Email+" removed.")
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		return back(w, r, "/settings", "error", "Give the token a name.")
	}
	if len(name) > 100 {
		return back(w, r, "/settings", "error", "Use at most 100 characters for the name.")
	}
	role := r.FormValue("role")
	if role != store.RoleViewer && role != store.RoleMember {
		return back(w, r, "/settings", "error", "Choose viewer or member.")
	}
	t := store.APIToken{Name: name, Role: role, CreatedBy: p.Name()}
	if days, err := strconv.Atoi(r.FormValue("expires")); err == nil && days > 0 && days <= 3650 {
		t.ExpiresAt = time.Now().Add(time.Duration(days) * 24 * time.Hour)
	}
	token, hash := tokens.New(tokens.API)
	if _, err := s.store.CreateAPIToken(r.Context(), p.Scope, t, hash); err != nil {
		return err
	}
	expires := "never"
	if !t.ExpiresAt.IsZero() {
		expires = t.ExpiresAt.UTC().Format(time.DateOnly)
	}
	s.audit(r.Context(), p, "api_token.create", "token", name, "role", role, "expires", expires)
	return s.showSecret(w, r, p, "API token "+name+" ("+role+") for "+p.Workspace.Name+":", token, "")
}

func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	toks, err := s.store.ListAPITokens(r.Context(), p.Scope)
	if err != nil {
		return err
	}
	for _, t := range toks {
		if t.ID != r.PathValue("id") {
			continue
		}
		if err := s.store.RevokeAPIToken(r.Context(), p.Scope, t.ID); err != nil {
			return err
		}
		s.audit(r.Context(), p, "api_token.revoke", "token", t.Name)
		return back(w, r, "/settings", "notice", "Token "+t.Name+" revoked. It stops working now.")
	}
	return back(w, r, "/settings", "error", "That token is already revoked.")
}

// Cookies that remember how this browser last grouped the matrix and target pages.
const (
	matrixGroupCookie = "goliash_matrix_group"
	targetGroupCookie = "goliash_target_group"
)

// grouping returns the grouping a page asks for: the link's ?group=, remembered in
// cookie for the next visit, else the remembered one. Unknown values fall back later.
func (s *Server) grouping(w http.ResponseWriter, r *http.Request, cookie string) string {
	if g := r.URL.Query().Get("group"); g != "" {
		if len(g) <= 16 {
			http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure follows the public URL scheme
				Name: cookie, Value: g, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode,
				Secure: strings.HasPrefix(s.publicURL, "https://"), MaxAge: 365 * 24 * 3600,
			})
		}
		return g
	}
	if c, err := r.Cookie(cookie); err == nil {
		return c.Value
	}
	return ""
}

// switchWorkspace remembers the workspace this browser works in.
func (s *Server) switchWorkspace(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id := r.FormValue("workspace")
	for _, a := range p.Workspaces {
		if a.Workspace.ID == id {
			http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure follows the public URL scheme
				Name: auth.WorkspaceCookie, Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode,
				Secure: strings.HasPrefix(s.publicURL, "https://"), MaxAge: 365 * 24 * 3600,
			})
			return back(w, r, "/", "notice", "Switched to "+a.Workspace.Name+".")
		}
	}
	return back(w, r, "/", "error", "You cannot open that workspace.")
}

var workspaceSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

func (s *Server) workspaces(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ctx := r.Context()
	if !p.OrgWide() {
		s.problem(w, r, http.StatusForbidden, "Not allowed", "Only organization owners and admins manage workspaces.", true)
		return nil
	}
	v := WorkspacesView{Base: withFlash(s.base(ctx, p, "workspaces", "Workspaces"), r)}
	all, err := s.store.ListOrgWorkspaces(ctx, p.User.OrgID)
	if err != nil {
		return err
	}
	for _, ws := range all {
		c, err := s.store.CountWorkspace(ctx, ws.ID)
		if err != nil {
			return err
		}
		v.Items = append(v.Items, WorkspaceItem{
			ID: ws.ID, Name: ws.Name, Slug: ws.Slug, Targets: c.Targets,
			Services: c.Services, Members: c.Members, Current: ws.ID == p.Scope.WorkspaceID,
		})
	}
	return render(w, r, WorkspacesPage(v))
}

func (s *Server) createWorkspace(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ctx := r.Context()
	if !p.OrgWide() {
		s.problem(w, r, http.StatusForbidden, "Not allowed", "Only organization owners and admins manage workspaces.", true)
		return nil
	}
	name := strings.TrimSpace(r.FormValue("name"))
	slug := strings.ToLower(strings.TrimSpace(r.FormValue("slug")))
	if name == "" || !workspaceSlug.MatchString(slug) {
		return back(w, r, "/workspaces", "error", "Give a name and a slug of lowercase letters, digits and dashes.")
	}
	ws, err := s.store.CreateWorkspace(ctx, p.User.OrgID, name, slug)
	if err != nil {
		return back(w, r, "/workspaces", "error", "Could not create the workspace; is the slug taken?")
	}
	for i, env := range []string{"dev", "staging", "prod"} {
		if r.FormValue("envs") == "1" {
			if _, err := s.store.CreateEnvironment(ctx, ws.Scope(), env, (i+1)*10); err != nil {
				return err
			}
		}
	}
	// An organization-level change: recorded without a workspace, so only organization admins see it.
	_ = s.store.Audit(ctx, store.AuditEntry{
		OrgID: p.User.OrgID, Actor: p.Name(), Action: "workspace.create",
		Details: map[string]string{"workspace": ws.Slug, "name": ws.Name},
	})
	return back(w, r, "/workspaces", "notice", "Workspace "+ws.Name+" created. Switch to it to add agents and people.")
}

// Hub fans out "something changed" to open browser streams, per workspace.
type Hub struct {
	mu       sync.Mutex
	subs     map[string]map[chan struct{}]bool
	versions map[string]uint64 // per workspace, counts the changes this server heard of
	relay    func(workspaceID string) error
}

// SetRelay sends changes through relay (to every server, this one included, which
// then calls PublishLocal) instead of only to this server's browsers.
func (h *Hub) SetRelay(relay func(workspaceID string) error) { h.relay = relay }

// NewHub returns an empty hub.
func NewHub() *Hub {
	return &Hub{subs: map[string]map[chan struct{}]bool{}, versions: map[string]uint64{}}
}

// Version is how many changes of the workspace this server heard of: what is
// computed from its data stays valid while it does not move.
func (h *Hub) Version(workspaceID string) uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.versions[workspaceID]
}

// Subscribe returns a channel that receives a value after changes in the workspace.
func (h *Hub) Subscribe(workspaceID string) (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	h.mu.Lock()
	if h.subs[workspaceID] == nil {
		h.subs[workspaceID] = map[chan struct{}]bool{}
	}
	h.subs[workspaceID][ch] = true
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		delete(h.subs[workspaceID], ch)
		h.mu.Unlock()
	}
}

// Publish tells the workspace's streams that data changed. It never blocks.
func (h *Hub) Publish(workspaceID string) {
	if h.relay != nil && h.relay(workspaceID) == nil {
		return
	}
	h.PublishLocal(workspaceID)
}

// PublishLocal tells this server's browsers of a workspace that something changed.
func (h *Hub) PublishLocal(workspaceID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.versions[workspaceID]++
	for ch := range h.subs[workspaceID] {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

var labelKey = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._/-]{0,252})$`)

// setAppLabel sets the label key that names a workload's application in this
// workspace, before the well-known ones. It applies from each target's next snapshot.
func (s *Server) setAppLabel(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	key := strings.TrimSpace(r.FormValue("key"))
	if key != "" && !labelKey.MatchString(key) {
		return back(w, r, "/settings", "error", "A label key is letters, digits, dots, dashes, underscores and slashes, like example.com/app.")
	}
	if err := s.store.SetWorkspaceAppLabel(r.Context(), p.Scope.OrgID, p.Scope.WorkspaceID, key); err != nil {
		return err
	}
	s.audit(r.Context(), p, "workspace.app_label", "key", key)
	if key == "" {
		return back(w, r, "/settings", "notice", "Applications come from the well-known labels again, from each target's next snapshot.")
	}
	return back(w, r, "/settings", "notice", "Applications come from the "+key+" label first, from each target's next snapshot.")
}

// renameService renames a service, or merges it into the service that has the name
// when asked to (a postgres image first mapped as "cefiro-db" becomes "postgres").
func (s *Server) renameService(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ctx := r.Context()
	svc, err := s.store.GetServiceByName(ctx, p.Scope, r.PathValue("name"))
	if err != nil {
		return back(w, r, "/", "error", "Unknown service.")
	}
	path := serviceURL(svc.Name)
	to := strings.TrimSpace(r.FormValue("to"))
	if !serviceName.MatchString(to) {
		return back(w, r, path, "error", "Service names use letters, digits, dots, dashes and underscores.")
	}
	if to == svc.Name {
		return back(w, r, path, "notice", "That is its name already.")
	}
	err = s.store.RenameService(ctx, p.Scope, svc.ID, to)
	switch {
	case errors.Is(err, store.ErrExists):
		if r.FormValue("merge") != "1" {
			return back(w, r, path, "error", "A service named "+to+" exists. Tick “merge into it” to join "+svc.Name+" with it.")
		}
		into, err := s.store.GetServiceByName(ctx, p.Scope, to)
		if err != nil {
			return err
		}
		if err := s.store.MergeService(ctx, p.Scope, svc.ID, into.ID); err != nil {
			return err
		}
		s.audit(ctx, p, "service.merge", "service", svc.Name, "into", to)
		s.reevaluate(r, p)
		return back(w, r, serviceURL(to), "notice", svc.Name+" was merged into "+to+": its workloads, history, rules and acknowledgements are "+to+"'s now. Notification rules naming "+svc.Name+" need the new name.")
	case err != nil:
		return err
	}
	s.audit(ctx, p, "service.rename", "service", svc.Name, "to", to)
	s.reevaluate(r, p)
	return back(w, r, serviceURL(to), "notice", svc.Name+" is "+to+" now. Notification rules naming "+svc.Name+" need the new name.")
}

// inboxMapAll maps every image in the Inbox to its suggested service at once (each one
// as Map would: a rule for the image, so the next workloads map by themselves).
func (s *Server) inboxMapAll(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ctx := r.Context()
	if err := r.ParseForm(); err != nil {
		return err
	}
	repos, names := r.Form["repo"], r.Form["service"]
	if len(repos) == 0 || len(repos) != len(names) {
		return back(w, r, "/inbox", "error", "Nothing to map.")
	}
	images, workloads, skipped, err := s.mapImages(ctx, p, repos, names)
	if err != nil {
		return err
	}
	msg := fmt.Sprintf("Mapped %s (%s). New workloads running them map by themselves.", plural(images, "image", "images"), plural(workloads, "workload", "workloads"))
	if len(skipped) > 0 {
		msg += " Skipped, names to check: " + strings.Join(skipped, ", ") + "."
	}
	return back(w, r, "/inbox", "notice", msg)
}

// DemoGuard keeps a public demo read-only: it refuses every change but switching
// workspaces (and what agents send), so no visitor can set a password, a passkey or two-factor sign-in on
// the shared account, sign the others out, or post anything.
func DemoGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			// Goli's documentation answers change nothing; the demo may well serve them.
			if !demoWritable(r.URL.Path) {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				if r.Header.Get("HX-Request") == "true" {
					w.Header().Set("HX-Reswap", "none")
				}
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte("This is a read-only demo. Run your own: docker run --rm -p 8080:8080 ghcr.io/pipozzz/goliash try\n"))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// pageOpened reports whether a request opens a page in the browser, worth coming back to after signing in: not
// htmx's partial requests, the live stream reconnecting or a fetch (the browser says so in Sec-Fetch-Dest), and
// none of the UI's own endpoints under /ui/.
func pageOpened(r *http.Request) bool {
	if r.Method != http.MethodGet || r.Header.Get("HX-Request") != "" || strings.HasPrefix(r.URL.Path, "/ui/") {
		return false
	}
	dest := r.Header.Get("Sec-Fetch-Dest")
	return dest == "" || dest == "document"
}

// demoWritable are the requests a public demo accepts besides reading: switching workspaces, what agents
// send, Goli's answers, and MCP with its OAuth sign-in, so visitors can connect their AI assistant to the demo.
// None of them change the data or the shared account: an app gets the demo viewer's read-only access.
func demoWritable(path string) bool {
	switch path {
	case "/workspace", "/goli/docs", "/ui/goli", "/mcp", "/oauth/register", "/oauth/authorize", "/oauth/token", "/oauth/revoke":
		return true
	}
	return strings.HasPrefix(path, "/agent/")
}

// demoBrowsable reports whether a public demo shows a page to its viewers although
// their role would not: the Connect pages, so visitors see how connecting works.
// DemoGuard refuses what they would submit.
func demoBrowsable(demo bool, r *http.Request) bool {
	if !demo || r.Method != http.MethodGet {
		return false
	}
	p := r.URL.Path
	return p == "/connect" || (strings.HasPrefix(p, "/connect/") && !strings.HasPrefix(p, "/connect/code/") && !strings.HasPrefix(p, "/connect/status/"))
}

// withCookie is r with ck in place of any cookie of the same name: a visitor's
// session from before the demo restarted must not shadow the new one.
func withCookie(r *http.Request, ck *http.Cookie) *http.Request {
	r = r.Clone(r.Context())
	old := r.Cookies()
	r.Header.Del("Cookie")
	for _, c := range old {
		if c.Name != ck.Name {
			r.AddCookie(c)
		}
	}
	r.AddCookie(ck)
	return r
}

// appWorkloads is a service's running workloads by application (applications that
// labels, projects or jobs name; not bare namespaces), each with its stable names.
func (s *Server) appWorkloads(ctx context.Context, sc store.Scope, serviceID string) (map[string]map[string]bool, error) {
	active, err := s.store.ListActiveInstances(ctx, sc)
	if err != nil {
		return nil, err
	}
	out := map[string]map[string]bool{}
	for _, in := range active {
		if in.ServiceID != serviceID || !in.IsMain || in.App == "" || in.AppSource == "namespace" {
			continue
		}
		if out[in.App] == nil {
			out[in.App] = map[string]bool{}
		}
		out[in.App][mapping.StableName(in.WorkloadName)] = true
	}
	return out, nil
}

// splitApps proposes services of their own for a service that runs in several
// applications: the one with the most workloads keeps the name, the others become
// "<application>-<workload>" ("portal-db").
func (s *Server) splitApps(ctx context.Context, sc store.Scope, svc store.Service) ([]SplitApp, error) {
	byApp, err := s.appWorkloads(ctx, sc, svc.ID)
	if err != nil || len(byApp) < 2 {
		return nil, err
	}
	var out []SplitApp
	for app, names := range byApp {
		out = append(out, SplitApp{App: app, Workloads: len(names)})
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].Workloads != out[b].Workloads {
			return out[a].Workloads > out[b].Workloads
		}
		return out[a].App < out[b].App
	})
	taken := map[string]bool{svc.Name: true}
	for i := range out {
		if i == 0 {
			out[i].Name = svc.Name
			continue
		}
		name := out[i].App + "-" + svc.Name
		if names := sortedSet(byApp[out[i].App]); len(names) == 1 && names[0] != svc.Name {
			name = out[i].App + "-" + names[0]
		}
		for n := 2; taken[name]; n++ {
			name = fmt.Sprintf("%s-%d", out[i].App+"-"+svc.Name, n)
		}
		taken[name], out[i].Name = true, name
	}
	return out, nil
}

// splitService gives the workloads of chosen applications services of their own:
// each moves with its history, and a rule per workload keeps the next snapshots there.
func (s *Server) splitService(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ctx := r.Context()
	svc, err := s.store.GetServiceByName(ctx, p.Scope, r.PathValue("name"))
	if err != nil {
		return back(w, r, "/", "error", "Unknown service.")
	}
	path := serviceURL(svc.Name)
	if err := r.ParseForm(); err != nil {
		return err
	}
	apps, names := r.PostForm["app"], r.PostForm["name"]
	if len(apps) != len(names) {
		return back(w, r, path, "error", "Name a service for each application.")
	}
	byApp, err := s.appWorkloads(ctx, p.Scope, svc.ID)
	if err != nil {
		return err
	}
	var done []string
	for i, app := range apps {
		name := strings.TrimSpace(names[i])
		if name == svc.Name || byApp[app] == nil {
			continue
		}
		if !serviceName.MatchString(name) {
			return back(w, r, path, "error", "Service names use letters, digits, dots, dashes and underscores.")
		}
		_, existed := s.store.GetServiceByName(ctx, p.Scope, name)
		to, err := s.store.EnsureService(ctx, p.Scope, name)
		if err != nil {
			return err
		}
		if existed != nil { // a new service: the same kind of thing, checked the same way
			to.Kind, to.KindChosen, to.Upstream, to.VersionPolicy = svc.Kind, svc.KindChosen, svc.Upstream, svc.VersionPolicy
			if err := s.store.UpdateService(ctx, to); err != nil {
				return err
			}
		}
		for _, wl := range sortedSet(byApp[app]) {
			if _, err := s.store.CreateMappingRule(ctx, store.MappingRule{
				Scope: p.Scope, Priority: 40, MatchType: "app_workload", Pattern: mapping.AppWorkloadPattern(app, wl), ServiceID: to.ID,
			}); err != nil {
				return err
			}
		}
		if _, err := s.store.MoveAppInstances(ctx, p.Scope, svc.ID, to.ID, app); err != nil {
			return err
		}
		s.audit(ctx, p, "service.split", "service", svc.Name, "app", app, "to", name)
		done = append(done, app+" → "+name)
	}
	if len(done) == 0 {
		return back(w, r, path, "notice", "Nothing to split: every application keeps "+svc.Name+".")
	}
	if s.checker != nil {
		_ = s.checker.EvaluateDrift(ctx, p.Scope)
	}
	s.hub.Publish(p.Scope.WorkspaceID)
	return back(w, r, path, "notice", "Split by application: "+strings.Join(done, ", ")+". Their history moved along, and they keep mapping there.")
}

// ownName is the service suggested for workload name in app: "velin-lawrio-db".
// Platforms that name a project and its one application alike ("lecanva-lecanva")
// say it once: "lecanva-db".
func ownName(app, name string) string {
	parts := strings.Split(app, "-")
	if n := len(parts); n%2 == 0 && strings.Join(parts[:n/2], "-") == strings.Join(parts[n/2:], "-") {
		app = strings.Join(parts[:n/2], "-")
	}
	return app + "-" + name
}

// driftVersion finds the running version a drift is about (a leading v aside), or -1.
func driftVersion(b DriftBadge, running []versions.RunningVersion) int {
	if b.Running == "" {
		return -1
	}
	want := strings.TrimPrefix(b.Running, "v")
	for i, v := range running {
		if strings.TrimPrefix(v.Version(), "v") == want || strings.TrimPrefix(v.Tag, "v") == want {
			return i
		}
	}
	return -1
}

// instanceParts names the application, or else the workload, of each instance the events are about, so the
// versions chart can tell apart what one target runs for several applications at once.
func (s *Server) instanceParts(ctx context.Context, sc store.Scope, serviceID string, events []store.Event) map[string]string {
	parts := map[string]string{}
	all, err := s.store.ListServiceInstances(ctx, sc, serviceID)
	if err != nil {
		return parts
	}
	byTarget := map[string][]store.Instance{}
	for _, in := range all {
		byTarget[in.TargetID] = append(byTarget[in.TargetID], in)
	}
	seen := map[string]bool{}
	for _, ev := range events {
		if ev.TargetID == "" || seen[ev.TargetID] {
			continue
		}
		seen[ev.TargetID] = true
		insts := byTarget[ev.TargetID]
		// An application the service runs as several workloads on the target (two ECS services) is told apart by
		// workload: one lane each, not one lane that seems to switch between their versions.
		workloads := map[[2]string]map[string]bool{}
		for _, in := range insts {
			k := [2]string{in.ServiceID, in.App}
			if workloads[k] == nil {
				workloads[k] = map[string]bool{}
			}
			workloads[k][in.WorkloadName] = true
		}
		for _, in := range insts {
			if in.App != "" && len(workloads[[2]string{in.ServiceID, in.App}]) == 1 {
				parts[in.ID] = in.App
			} else {
				parts[in.ID] = in.WorkloadName
			}
		}
	}
	return parts
}

// runningInstances are the service's instances that run now: still seen, and not scaled to nothing (an ECS service
// replaced by the next version's and kept with no task). Platforms that report no counts (Lambda, Compose, a
// manual service) run while seen.
func (s *Server) runningInstances(ctx context.Context, sc store.Scope, serviceID string) (map[string]bool, error) {
	active, err := s.store.ListActiveInstances(ctx, sc)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, in := range active {
		if in.ServiceID == serviceID && !scaledToZero(in) {
			out[in.ID] = true
		}
	}
	return out, nil
}

// scaledToZero says an instance is asked to run no replica and runs none.
func scaledToZero(in store.Instance) bool {
	return in.Running == 0 && in.Desired != nil && *in.Desired == 0
}

// withRunningInstances adds a deploy, at first sight, for each running instance of the service the events do
// not mention: it ran before Goliash's history begins, and the versions chart should still show it.
func (s *Server) withRunningInstances(ctx context.Context, sc store.Scope, serviceID string, events []store.Event) []store.Event {
	active, err := s.store.ListActiveInstances(ctx, sc)
	if err != nil {
		return events
	}
	known := map[string]bool{}
	for _, ev := range events {
		known[ev.InstanceID] = true
	}
	for _, in := range active {
		if in.ServiceID != serviceID || !in.IsMain || known[in.ID] || in.FirstSeenAt.IsZero() {
			continue
		}
		events = append(events, store.Event{
			Type: "deployed", ServiceID: serviceID, EnvironmentID: in.EnvironmentID, TargetID: in.TargetID,
			InstanceID: in.ID, ToVersion: in.Tag, At: in.FirstSeenAt,
		})
	}
	return events
}

// digestAdvice says, per platform, why a target may report no image digests and how to get them.
var digestAdvice = map[string]string{
	"docker": "The agent reads digests from Docker's image API. Behind a socket proxy, allow image reads " +
		"(IMAGES=1 for tecnativa/docker-socket-proxy and its forks).",
	"compose": "Compose files name tags, not digests; collect the Docker host that runs them to know the digests.",
	"swarm":   "Swarm keeps a digest only when the service was deployed with image resolution; deploy without --resolve-image=never.",
	"nomad":   "Nomad reports the image as the job writes it; pin it by digest (image@sha256:…) to make it known.",
	"lambda":  "Functions deployed as zip archives run a managed runtime image; only container-image functions have a digest.",
}

// digestHints lists the targets none of whose containers report a digest, with advice for their platform.
func (s *Server) digestHints(ctx context.Context, sc store.Scope) ([]DigestHint, error) {
	active, err := s.store.ListActiveInstances(ctx, sc)
	if err != nil {
		return nil, err
	}
	targets, err := s.store.ListTargets(ctx, sc)
	if err != nil {
		return nil, err
	}
	images, digests := map[string]map[string]bool{}, map[string]int{}
	for _, in := range active {
		if images[in.TargetID] == nil {
			images[in.TargetID] = map[string]bool{}
		}
		images[in.TargetID][in.Image] = true
		if in.Digest != "" {
			digests[in.TargetID]++
		}
	}
	var out []DigestHint
	for _, t := range targets {
		if len(images[t.ID]) == 0 || digests[t.ID] > 0 || versions.Manual(t.Platform) || versions.Packaged(t.Platform) {
			continue
		}
		advice := digestAdvice[t.Platform]
		if advice == "" {
			advice = "This platform reported no digests; the image references in its workloads can pin them (image@sha256:…)."
		}
		out = append(out, DigestHint{Target: t.Name, Platform: t.Platform, Images: len(images[t.ID]), Advice: advice})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Target < out[j].Target })
	return out, nil
}

// exploreExample opens an Example workspace filled with three weeks of example data, created the first time,
// so a new installation can be explored without touching the real workspace.
func (s *Server) exploreExample(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ctx := r.Context()
	if !p.OrgWide() {
		return back(w, r, "/", "error", "Only organization owners and admins create workspaces.")
	}
	ws, err := s.store.GetWorkspaceBySlug(ctx, p.User.OrgID, "example")
	if errors.Is(err, store.ErrNotFound) {
		if ws, err = s.store.CreateWorkspace(ctx, p.User.OrgID, "Example", "example"); err != nil {
			return err
		}
		if err := demo.Seed(ctx, s.store, ws, s.log); err != nil && !errors.Is(err, demo.ErrAlreadySeeded) {
			return err
		}
		_ = s.store.Audit(ctx, store.AuditEntry{
			OrgID: p.User.OrgID, Actor: p.Name(), Action: "workspace.create",
			Details: map[string]string{"workspace": ws.Slug, "name": ws.Name, "with": "example data"},
		})
	} else if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure follows the public URL scheme
		Name: auth.WorkspaceCookie, Value: ws.ID, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: strings.HasPrefix(s.publicURL, "https://"), MaxAge: 365 * 24 * 3600,
	})
	return back(w, r, "/", "notice", "This is the Example workspace: three weeks of made-up data to look around. "+
		"Switch back to your own in the menu at the top; delete Example under Settings → Workspaces when you are done.")
}

// unreadRegistries lists private registries whose services have no known release yet: neither the server
// (no credentials) nor an agent could read them.
func unreadRegistries(o versions.Overview) []UnreadRegistry {
	items, lastErr := map[string][]UnreadService{}, map[string]string{}
	for id, ref := range o.Refs {
		if u, ok := o.Upstreams[id]; (ok && u.HasLatest) || versions.PackageRepo(ref.Repo) || !versions.CheckedByAgent(o.Services[id], ref.Repo, o.Registries) {
			continue
		}
		if _, ok := versions.ParseVersion(ref.Tag); !ok && o.CheckErrs[id] == "" {
			continue // it runs a commit hash or latest: no newest release to know, whoever reads the registry
		}
		if (o.TagCount[id] > 0 || !o.CheckedAt[id].IsZero()) && o.CheckErrs[id] == "" {
			// An agent read its tags without an error: none is a version (an asset hash, latest) or none compares
			// with what runs. Its row says why; the registry and the agent's permissions are not the matter.
			continue
		}
		host := versions.RegistryHost(ref.Repo)
		items[host] = append(items[host], unreadService(o, id, ref))
		if e := o.CheckErrs[id]; e != "" && (lastErr[host] == "" || e < lastErr[host]) {
			lastErr[host] = e // one of them, the same on every page load
		}
	}
	managed := map[string]bool{}
	for _, ref := range o.Refs {
		if versions.Managed(ref.Repo) {
			managed[versions.RegistryHost(ref.Repo)] = true
		}
	}
	out := make([]UnreadRegistry, 0, len(items))
	for host, l := range items {
		out = append(out, UnreadRegistry{
			Host: host, Services: len(l), ECR: isECR(host), Managed: managed[host], Error: lastErr[host], Items: l,
		})
	}
	sortUnread(out)
	return out
}

// timelineChanges caps the moments the timeline marks, newest kept.
const timelineChanges = 5000

// timeline tells the time travel bar how far back it reaches and when versions changed, so it can mark
// deployments on its track and step from one to the next.
func (s *Server) timeline(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	now := time.Now().UTC().Truncate(time.Minute)
	evs, err := s.store.ListEvents(r.Context(), p.Scope, store.EventFilter{
		Types: []string{"deployed", "version_changed", "removed"}, Since: now.Add(-400 * 24 * time.Hour), Limit: timelineChanges,
	})
	if err != nil {
		return err
	}
	seen := map[int64]bool{}
	changes := []int64{}
	from := now.Add(-30 * 24 * time.Hour)
	for _, e := range evs {
		// The first whole minute that shows the change: the matrix "as of" a minute includes what happened before it.
		t := e.At.UTC().Truncate(time.Minute).Add(time.Minute)
		if t.After(now) {
			t = now
		}
		if t.Before(from) {
			from = t
		}
		if !seen[t.Unix()] {
			seen[t.Unix()] = true
			changes = append(changes, t.Unix())
		}
	}
	slices.Sort(changes)
	w.Header().Set("Cache-Control", "no-store")
	return writeJSON(w, http.StatusOK, map[string]any{"from": from.Add(-time.Hour).Unix(), "to": now.Unix(), "changes": changes})
}

// mapImages maps every waiting workload of each image repos[i] to the service names[i], with a rule per image
// so new workloads follow, and reports how many images and workloads it mapped and which it skipped.
func (s *Server) mapImages(ctx context.Context, p auth.Principal, repos, names []string) (images, workloads int, skipped []string, err error) {
	items, err := s.inboxItems(ctx, p.Scope)
	if err != nil {
		return 0, 0, nil, err
	}
	for i, repo := range repos {
		name := strings.TrimSpace(names[i])
		if repo == "" || !serviceName.MatchString(name) || mapping.SharedImage(repo) { // a shared image maps workload by workload
			skipped = append(skipped, repo)
			continue
		}
		svc, err := s.store.EnsureService(ctx, p.Scope, name)
		if err != nil {
			return images, workloads, skipped, err
		}
		if _, err := s.store.CreateMappingRule(ctx, store.MappingRule{Scope: p.Scope, Priority: 100, MatchType: "image_repo", Pattern: mapping.ImagePattern(repo), ServiceID: svc.ID}); err != nil {
			return images, workloads, skipped, err
		}
		for _, it := range items {
			if it.Repo != repo {
				continue
			}
			if err := s.store.MapInstances(ctx, p.Scope, it.TargetID, it.WorkloadID, svc.ID); err != nil {
				return images, workloads, skipped, err
			}
			workloads++
		}
		images++
		s.audit(ctx, p, "mapping.create", "service", svc.Name, "image_repo", mapping.ImagePattern(repo))
	}
	if s.checker != nil {
		_ = s.checker.EvaluateDrift(ctx, p.Scope)
	}
	s.hub.Publish(p.Scope.WorkspaceID)
	return images, workloads, skipped, nil
}

// setAutoMap turns automatic mapping on or off; turning it on maps what waits in the inbox as suggested too.
func (s *Server) setAutoMap(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ctx := r.Context()
	on := r.FormValue("auto_map") == "on"
	if err := s.store.SetWorkspaceAutoMap(ctx, p.User.OrgID, p.Scope.WorkspaceID, on); err != nil {
		return err
	}
	s.audit(ctx, p, "workspace.auto_map", "on", strconv.FormatBool(on))
	if !on {
		return back(w, r, "/inbox", "notice", "New images wait here again. What was mapped stays mapped.")
	}
	images, workloads, err := s.mapSuggested(ctx, p)
	if err != nil {
		return err
	}
	msg := "New images now map to the service suggested for them as soon as they report; rename or merge services any time."
	if images > 0 {
		msg = fmt.Sprintf("Mapped %s waiting here (%s). ", plural(images, "image", "images"), plural(workloads, "workload", "workloads")) + msg
	}
	return back(w, r, "/inbox", "notice", msg)
}

// mapSuggested maps every image waiting in the inbox to the service suggested for it.
func (s *Server) mapSuggested(ctx context.Context, p auth.Principal) (images, workloads int, err error) {
	items, err := s.inboxItems(ctx, p.Scope)
	if err != nil {
		return 0, 0, err
	}
	var repos, names []string
	for _, g := range groupInbox(items) {
		if g.Suggested != "" {
			repos, names = append(repos, g.Repo), append(names, g.Suggested)
		}
	}
	images, workloads, _, err = s.mapImages(ctx, p, repos, names)
	return images, workloads, err
}

// serviceFindingsShown is how many vulnerabilities the service page lists before linking to the rest.
const serviceFindingsShown = 8

// serviceSecurity gathers the service's running images with their evidence and the vulnerabilities their SBOMs
// show: exploited ones first, then by severity.
func (s *Server) serviceSecurity(ctx context.Context, sc store.Scope, svc store.Service) (ServiceSecurity, error) {
	var out ServiceSecurity
	active, err := s.store.ListActiveInstances(ctx, sc)
	if err != nil {
		return out, err
	}
	envs, err := s.store.ListEnvironments(ctx, sc)
	if err != nil {
		return out, err
	}
	envName, envPos := map[string]string{}, map[string]int{}
	for _, e := range envs {
		envName[e.ID], envPos[e.ID] = e.Name, e.Position
	}
	known, err := s.store.ListImageEvidence(ctx, sc)
	if err != nil {
		return out, err
	}
	sboms, err := s.store.ListImageSBOMs(ctx, sc)
	if err != nil {
		return out, err
	}
	seen := map[string]bool{}
	base := versions.ShortImage(versions.BaseImage(svc)) // what its images are built on, for the release to move to
	type row struct {
		ImageSecurity
		pos int
	}
	var rows []row
	serverName := map[string]string{}
	if ts, err := s.store.ListTargets(ctx, sc); err == nil {
		for _, t := range ts {
			if t.Platform == "host" {
				serverName[t.ID] = t.Name
			}
		}
	}
	for _, in := range active {
		// A Linux server's OS and a .zip function have no image digest: their packages are kept by the code's.
		code := in.Digest == "" && in.CodeDigest != ""
		if in.ServiceID != svc.ID || !in.IsMain || in.Digest == "" && !code {
			continue
		}
		repo := versions.ParseImage(in.Image).Repo()
		digest := in.Digest
		if code {
			digest = in.CodeDigest
		}
		k := in.EnvironmentID + "|" + repo + "@" + digest
		if seen[k] || versions.PackageRepo(repo) && !code {
			continue
		}
		seen[k] = true
		ev, ok := known[repo+"@"+in.Digest]
		image := securityImage(in.Image, serverName[in.TargetID])
		rows = append(rows, row{ImageSecurity{
			Env: envName[in.EnvironmentID], Image: image, Digest: digest,
			Checked: ok && !ev.CheckedAt.IsZero(), Signed: ev.Signed, SBOM: ev.SBOM, Provenance: ev.Provenance, Size: ev.Size,
		}, envPos[in.EnvironmentID]})
		if code {
			rows[len(rows)-1].Packages = true // a server's OS or a .zip function: packages its agent sends, no image
			if len(sboms[in.PackagesKey(repo)].Purls) > 0 {
				out.WithSBOM++
			}
		}
		if len(ev.Signers) > 0 {
			rows[len(rows)-1].Signer, rows[len(rows)-1].SignerFull = shortSigner(ev.Signers[0].Identity), ev.Signers[0].Identity
		}
		if ev.BaseStatus == "outdated" {
			stale, rebuild := versions.OutdatedBase(ev)
			rows[len(rows)-1].OldBase, rows[len(rows)-1].Rebuild = versions.ShortImage(stale), versions.ShortImage(rebuild)
		}
		if len(ev.BaseChain) > 0 {
			rows[len(rows)-1].Chain = versions.ChainText(ev.BaseChain)
		}
		if g, ok := versions.GoOf(sboms[in.PackagesKey(repo)].Purls); ok {
			rows[len(rows)-1].Go, rows[len(rows)-1].GoPast = g, versions.GoPastEOL(ctx, g)
		}
		if o, ok := versions.OSOf(sboms[in.PackagesKey(repo)].Purls); ok {
			r := &rows[len(rows)-1]
			r.OS = o.String()
			if cy, _, ok := versions.OSCycle(ctx, o); ok {
				o.Version = cy.Name
				r.OS = o.String()
				now := time.Now()
				switch {
				case cy.IsEOL || !cy.EOLFrom.IsZero() && !cy.EOLFrom.After(now):
					r.OSPast = true
					if !cy.EOLFrom.IsZero() {
						r.OSEnd = cy.EOLFrom.Format("Jan 2006")
					}
				case !cy.EOLFrom.IsZero() && cy.EOLFrom.Sub(now) <= 90*24*time.Hour:
					r.OSEnd = cy.EOLFrom.Format("Jan 2, 2006")
				}
			}
		}
		if base == "" && ev.BaseImage != "" {
			base = versions.ShortImage(ev.BaseImage)
		}
		if ev.SBOM {
			out.WithSBOM++
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].pos != rows[j].pos {
			return rows[i].pos > rows[j].pos // production first
		}
		return rows[i].Image < rows[j].Image
	})
	for _, r := range rows {
		// What reaching production would change: each other environment's image against production's.
		if first := rows[0]; r.Env != first.Env && r.Size > 0 && first.Size > 0 && r.Digest != first.Digest {
			r.Delta, r.DeltaFrom = r.Size-first.Size, first.Env
		}
		out.Images = append(out.Images, r.ImageSecurity)
	}
	if len(out.Images) == 0 {
		return out, nil
	}
	if res, err := versions.ServiceResolutions(ctx, s.store, sc, svc.ID, time.Now().AddDate(0, 0, -resolvedDays)); err == nil {
		out.Resolved = res
	}
	rep, err := versions.LoadVulnReport(ctx, s.store, sc, "")
	if err != nil {
		return out, nil // the evidence is still worth showing
	}
	for _, n := range rep.NotAffected {
		if n.ServiceID != svc.ID {
			continue
		}
		if n.Auto != "" { // one line per reason: a kernel package can bring hundreds
			if i := slices.IndexFunc(out.NotAffected, func(v NotAffectedView) bool { return v.ID == "" && v.Why == n.Auto }); i >= 0 {
				if !slices.Contains(out.NotAffected[i].CVEs, n.Key) {
					out.NotAffected[i].CVEs = append(out.NotAffected[i].CVEs, n.Key)
				}
				continue
			}
			out.NotAffected = append(out.NotAffected, NotAffectedView{CVE: n.Key, CVEs: []string{n.Key}, Why: n.Auto, By: "Goliash"})
			continue
		}
		e := n.Exception
		out.NotAffected = append(out.NotAffected, NotAffectedView{
			ID: e.ID, CVE: n.Key, Why: notAffectedLabels[e.Justification], Note: e.Note, By: e.CreatedBy, Review: e.ReviewAt.Format("2 Jan 2006"),
		})
	}
	// Per image: what is in each, and which images an environment runs more than one of (then "where" names them).
	imageAt := map[[2]string]int{}
	perEnv := map[string]int{}
	for i, im := range out.Images {
		imageAt[[2]string{im.Env, im.Image}] = i
		perEnv[im.Env]++
	}
	for _, b := range rep.Blind {
		if i, ok := imageAt[[2]string{b.Environment, b.Image}]; ok {
			out.Images[i].Blind = b.Why
		}
	}
	for _, b := range rep.Unsupported {
		if i, ok := imageAt[[2]string{b.Environment, b.Image}]; ok {
			out.Images[i].Unsupported = b.Why
		}
	}
	for _, f := range rep.Findings {
		counted := map[int]bool{}
		for _, a := range f.Affected {
			if i, ok := imageAt[[2]string{a.Env, securityImage(a.Image, a.Server)}]; ok && a.ServiceID == svc.ID && !counted[i] {
				counted[i] = true
				out.Images[i].Vulns++
				if a.Rebuild != "" {
					out.Images[i].RebuildFixes++
				}
				if f.Exploited != nil {
					out.Images[i].Exploited++
				}
			}
		}
	}
	rank := map[string]int{"CRITICAL": 4, "HIGH": 3, "MODERATE": 2, "MEDIUM": 2, "LOW": 1}
	var all []ServiceFinding
	for _, f := range rep.Findings {
		var pkgs, fixes, where []string
		var whereIDs []string
		tagsAt := map[string][]string{} // environment ID -> the versions it is in there
		var upstream *versions.UpstreamFix
		var newer *versions.NewerRelease
		unassessed := false
		current, rebuild := "", ""
		for _, a := range f.Affected {
			if a.ServiceID != svc.ID {
				continue
			}
			if !slices.Contains(whereIDs, a.EnvironmentID) {
				whereIDs = append(whereIDs, a.EnvironmentID)
			}
			if tag := versions.ParseImage(a.Image).Tag; tag != "" && !slices.Contains(tagsAt[a.EnvironmentID], tag) {
				tagsAt[a.EnvironmentID] = append(tagsAt[a.EnvironmentID], tag)
			}
			if !slices.Contains(pkgs, a.Package) {
				pkgs = append(pkgs, a.Package)
			}
			if a.Fix != "" && !slices.Contains(fixes, a.Fix) {
				fixes = append(fixes, a.Fix)
			}
			if a.Upstream != nil && upstream == nil {
				upstream = a.Upstream
			}
			if a.Newer != nil && newer == nil {
				newer, current = a.Newer, a.Current
			}
			unassessed = unassessed || a.Distro == versions.DistroUndetermined
			if rebuild == "" {
				rebuild = a.Rebuild
			}
		}
		if len(pkgs) == 0 {
			continue
		}
		sort.Slice(whereIDs, func(i, j int) bool { return envPos[whereIDs[i]] > envPos[whereIDs[j]] })
		for _, id := range whereIDs {
			w := envName[id]
			if perEnv[w] > 1 && len(tagsAt[id]) > 0 { // which of the versions running there
				w += " (" + strings.Join(tagsAt[id], ", ") + ")"
			}
			where = append(where, w)
		}
		sf := ServiceFinding{
			Key: f.Key, Summary: f.Summary, Severity: f.Severity, Package: strings.Join(pkgs, ", "),
			Fix: strings.Join(fixes, ", "), Envs: strings.Join(where, ", "), Exploited: f.Exploited != nil, NoFix: f.NoFix(),
			Unassessed: unassessed, Rebuild: rebuild,
		}
		if upstream != nil {
			sf.Upstream, sf.UpstreamShort = upstream.Advice(f.Key), upstream.Short()
		}
		if newer != nil {
			sf.Newer, sf.NewerShort = newer.AdviceOn(current, base), "fixed in "+newer.Label()
		}
		if sf.NoFix {
			for _, m := range mitigationsOf(f) {
				if strings.HasPrefix(m.Where, svc.Name+" (") {
					sf.Mitigations = append(sf.Mitigations, m)
				}
			}
			for _, a := range f.Unmitigated() {
				if a.ServiceID == svc.ID {
					sf.Places = append(sf.Places, MitigationPlace{Value: a.ServiceID + "|" + a.EnvironmentID, Label: a.Service + " (" + a.Env + ")"})
				}
			}
			if rem, err := s.store.Remediation(ctx, sc); err == nil {
				sf.MitigateBy = f.MitigateBy(rem.Exploited)
			}
		}
		if sf.Exploited {
			out.Exploited++
		}
		all = append(all, sf)
	}
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].Exploited != all[j].Exploited {
			return all[i].Exploited
		}
		if a, b := rank[strings.ToUpper(all[i].Severity)], rank[strings.ToUpper(all[j].Severity)]; a != b {
			return a > b
		}
		return all[i].Key > all[j].Key
	})
	out.Total = len(all)
	if len(all) > serviceFindingsShown {
		out.More = len(all) - serviceFindingsShown
		all = all[:serviceFindingsShown]
	}
	out.Findings = all
	return out, nil
}

// keepFields copies optional settings from a form: a value sets it, an empty field clears it, and a form without the
// field keeps what was stored.
func keepFields(r *http.Request, old, cfg map[string]any, keys ...string) {
	_ = r.ParseForm()
	for _, k := range keys {
		v := ""
		for _, x := range r.Form[k] { // the add form repeats names across channel types: the filled one counts
			if v = strings.TrimSpace(x); v != "" {
				break
			}
		}
		if v != "" {
			cfg[k] = v
		} else if v, ok := old[k].(string); ok && !r.Form.Has(k) {
			cfg[k] = v
		}
	}
}

// sendsOut reports whether a channel reaches people outside Goliash: the bell every workspace starts with does not.
func sendsOut(c store.Channel) bool { return c.Type != "inapp" }

// securityImage is how a service's Security panel names what runs: the image, and for a Linux server's operating
// system the server too, as every server of an environment runs the same one.
func securityImage(image, server string) string {
	if server == "" {
		return image
	}
	return image + " on " + server
}

// serverCollectAllowed reports whether the principal may have the server itself collect a target of platform: it
// does so with the server's own access (its cluster account, Docker socket, cloud role), so only organization
// admins may, but for Compose files, read from Git through the public-only client.
func serverCollectAllowed(p auth.Principal, platform string) bool {
	return platform == "compose" || p.OrgWide()
}

// channelSecrets are the channel settings that are credentials, kept on an edit only while the address stays.
var channelSecrets = map[string]bool{"token": true, "bot_token": true, "secret": true, "smtp_password": true}
