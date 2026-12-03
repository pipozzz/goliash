// Copyright 2026 The Goliash Authors
// SPDX-License-Identifier: AGPL-3.0-only

// Command goliash is the Goliash server: UI, API and database.
//
//	goliash [serve]                     run the server (default)
//	goliash env create    -name prod -position 30
//	goliash agent create  -name eu-cluster
//	goliash target create -agent eu-cluster -env prod -platform kubernetes -name prod-eu-1
//	goliash matrix | events | drift | check | rule create | service set
//	goliash channel create | channel test | notify create | ack
//	goliash user create | login-link | token create
//	goliash version
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/pipozzz/goliash/internal/netguard"

	_ "time/tzdata" // rules' time zones, also in images without /usr/share/zoneinfo

	"github.com/pipozzz/goliash/internal/memlimit"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/term"

	"github.com/pipozzz/goliash/internal/api"
	"github.com/pipozzz/goliash/internal/auth"
	"github.com/pipozzz/goliash/internal/collectors"
	"github.com/pipozzz/goliash/internal/collectors/compose"
	"github.com/pipozzz/goliash/internal/collectors/docker"
	"github.com/pipozzz/goliash/internal/collectors/ecs"
	"github.com/pipozzz/goliash/internal/collectors/eks"
	"github.com/pipozzz/goliash/internal/collectors/elasticache"
	"github.com/pipozzz/goliash/internal/collectors/kubernetes"
	"github.com/pipozzz/goliash/internal/collectors/lambda"
	"github.com/pipozzz/goliash/internal/collectors/msk"
	"github.com/pipozzz/goliash/internal/collectors/nomad"
	"github.com/pipozzz/goliash/internal/collectors/opensearch"
	"github.com/pipozzz/goliash/internal/collectors/rds"
	"github.com/pipozzz/goliash/internal/collectors/swarm"
	"github.com/pipozzz/goliash/internal/demo"
	"github.com/pipozzz/goliash/internal/gitops"
	"github.com/pipozzz/goliash/internal/goli"
	"github.com/pipozzz/goliash/internal/ingest"
	"github.com/pipozzz/goliash/internal/mapping"
	"github.com/pipozzz/goliash/internal/mcpserver"
	"github.com/pipozzz/goliash/internal/notifier"
	"github.com/pipozzz/goliash/internal/registry"
	"github.com/pipozzz/goliash/internal/scim"
	"github.com/pipozzz/goliash/internal/store"
	"github.com/pipozzz/goliash/internal/tokens"
	"github.com/pipozzz/goliash/internal/ui"
	"github.com/pipozzz/goliash/internal/versions"
	"github.com/pipozzz/goliash/pkg/agentproto"
	"github.com/pipozzz/goliash/pkg/buildinfo"
)

const usage = `Usage:
  goliash [serve] [flags]                 run the server
  goliash env create -name NAME [-position N]
  goliash agent create -name NAME         prints the agent token once
  goliash agent list                      agents with status, version and last contact
  goliash agent rotate -name NAME         new token; the old one works until the agent uses the new one
  goliash agent revoke -name NAME         every token of the agent stops working
  goliash enroll create -env NAME [-many] [-expires 168h|never]
                                          prints an enrollment code once: agents started with it register themselves
  goliash enroll list                     enrollment codes with their environment and agents
  goliash enroll revoke -id ID            no agent can enroll with the code any more
  goliash target create -agent NAME -env NAME -platform PLATFORM -name NAME [-settings JSON] [-poll SECONDS]
                                          PLATFORM: kubernetes, ecs, nomad, swarm, docker, compose, host, lambda,
                                          rds, elasticache, eks, opensearch, msk or manual
  goliash matrix [-at 2026-09-12T14:00]   service × environment versions, now or as of a time
  goliash inventory [-at T] [-environment E] [-format table|csv|cyclonedx]
                                          every running container with image and digest (audits, SBOM)
  goliash hygiene                         moving tags, retagged images, untrusted registries, missing digests
  goliash images SERVICE                  its running images: size against budget, base, signed, SBOM, provenance, last layer change
  goliash licenses [-class attention|all|CLASS] [-environment E] [-os] [-fail-on CLASSES]
                                          licenses of packages in running images, copyleft and unknown first;
                                          -fail-on network-copyleft,source-available exits 1 when one runs
  goliash login [-no-browser] URL         sign the CLI in through the browser (OAuth, read only) for ask and mcp
  goliash logout [URL]                    end that sign-in
  goliash mcp [-server URL] [-token T]    MCP server on stdin/stdout for AI assistants (env GOLIASH_URL, GOLIASH_TOKEN)
  goliash ask [-server URL] [-token T] [-i] QUESTION
                                          ask Goli, the assistant; the answer streams to stdout (env GOLIASH_URL, GOLIASH_TOKEN);
                                          -i keeps the conversation going
  goliash verify [-server URL] [-token T] [-service S] [-sbom FILE] [-fail-on RULES] [-json] IMAGE
                                          in CI, before a deploy: exits 1 when the image carries a vulnerability
                                          exploited in the wild, is past its end of life or is not signed as its
                                          service's policy wants (env GOLIASH_URL, GOLIASH_TOKEN)
  goliash events [-service NAME] [-env NAME] [-since 2h] [-limit N]
  goliash drift                           open drifts
  goliash promotions                      versions waiting for the next environment, with their releases
  goliash delivery [-window 720h]         deploys per environment and lead times between environments
  goliash check [-service NAME]           check upstream registries now
  goliash service set -name NAME [-upstream REPO] [-owner O] [-app A] [-kind own|third_party|auto]
                      [-track patch|minor|major] [-pin-major N] [-tag-filter REGEXP] [-prerelease]
  goliash channel create -type TYPE -name NAME [-url URL] [-secret S] [-token T] [-chat-id ID] [-to a@b,c@d]
                         [-smtp-addr HOST:PORT -smtp-from ADDR [-smtp-username U] [-smtp-tls starttls|tls|none]]
                         [-project P] [-repo OWNER/NAME] [-team T] [-teams MAP] [-labels L] [-email E]
                         [-issue-type T] [-story-type T]
                         TYPE: slack, teams, gchat, discord, telegram, ntfy, grafana, pagerduty, opsgenie, webhook,
                         email, push, inapp, or a ticket tracker: gitlab_issues, github_issues, jira, linear, shortcut
  goliash channel test -name NAME
  goliash badges reset                    invalidate every badge address handed out
  goliash service rename -name NAME -to NAME [-merge]   rename a service, or join it with the one named
  goliash app rename -from NAME [-to NAME] show an application under another name (an existing one merges)
  goliash team rename -from NAME -to NAME   rename a team on all its services
  goliash notify create -channel NAME [-events new_release,drift_detected] [-mode instant|daily|weekly]
                        [-services a,b] [-owners x] [-apps webshop] [-envs prod] [-min-jump minor] [-digest-hour 8]
                        [-timezone Europe/Bratislava] [-quiet 22-7]
  goliash ack -service NAME -kind release|drift [-until-version 2.1.0] [-for 336h] [-env prod]
  goliash workspace create -name N -slug S [-envs]   a workspace per client or team
  goliash workspace list
  goliash user grant -email E -role viewer|member|admin|none   access to the -workspace
  goliash user create -email E [-role owner|admin|member|viewer] [-name N]
  goliash user password -email E [-remove]   set a password (asked for, or one line on stdin)
  goliash user 2fa -email E -reset        turn two-factor sign-in off (lost phone, no recovery codes)
  goliash login-link -email E             one-time sign-in link (creates the first user as owner)
  goliash token create -name N [-role viewer|member] [-expires 90d]   API token for /api/v1, /metrics and /mcp (shown once)
  goliash token list
  goliash token revoke -name N
  goliash rule create -match image_repo|workload_name|label|ignore -pattern REGEXP [-service NAME] [-priority N]
  goliash backup -out DIR                 SQLite: a consistent copy of the database (and goliash.key) while the server runs
  goliash healthcheck                     exit 0 when the local server answers /healthz (container health checks)
  goliash try [-listen :8080] [-public] [-reset 1h]
                                          a throwaway server with example data and a link that signs you in;
                                          -public makes it a read-only demo for everyone, -reset restarts it fresh
  goliash scan [-kube-context C] [-docker-host H] [-no-kubernetes] [-no-docker] [-env prod]
                                          what runs here and what is behind, with nothing installed: reads the current
                                          Kubernetes context and the local Docker, read-only, in a throwaway server
  goliash demo                            fill the workspace with three weeks of example data
  goliash version

Commands that work on the database take -database (env GOLIASH_DATABASE_URL, default goliash.db) and
-workspace SLUG (env GOLIASH_WORKSPACE, default: the first workspace). ask, mcp, verify, login and
logout talk to a server instead, and try makes a database of its own.
`

// commandLine is the command and flags to run: those given, or, when none are,
// GOLIASH_ARGS split at spaces, for platforms that let you set environment variables
// more easily than a container's command (GOLIASH_ARGS="try -public -reset 1h").
func commandLine(args []string, env string) []string {
	if len(args) > 0 || strings.TrimSpace(env) == "" {
		return args
	}
	return strings.Fields(env)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, commandLine(os.Args[1:], os.Getenv("GOLIASH_ARGS")), os.Stdout); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(2)
		}
		var status exitStatus
		if errors.As(err, &status) {
			os.Exit(int(status))
		}
		slog.Error("goliash failed", "err", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	cmd := "serve"
	if len(args) > 0 {
		switch args[0] {
		case "-version", "--version", "-h", "-help", "--help":
			cmd, args = args[0], args[1:] // not flags of serve, which a leading "-" otherwise means
		}
	}
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") && cmd == "serve" {
		cmd, args = args[0], args[1:]
		if len(args) > 0 && args[0] == "create" && (cmd == "env" || cmd == "agent" || cmd == "target" || cmd == "rule") {
			cmd, args = cmd+" create", args[1:]
		}
		if len(args) > 0 && (args[0] == "set" || args[0] == "rename") && cmd == "service" {
			cmd, args = "service "+args[0], args[1:]
		}
		if len(args) > 0 && cmd == "channel" && (args[0] == "create" || args[0] == "test") {
			cmd, args = "channel "+args[0], args[1:]
		}
		if len(args) > 0 && cmd == "notify" && args[0] == "create" {
			cmd, args = "notify create", args[1:]
		}
		if len(args) > 0 && (cmd == "user" || cmd == "token") && args[0] == "create" {
			cmd, args = cmd+" create", args[1:]
		}
		if len(args) > 0 && cmd == "agent" && (args[0] == "list" || args[0] == "rotate" || args[0] == "revoke") {
			cmd, args = "agent "+args[0], args[1:]
		}
		if len(args) > 0 && cmd == "enroll" && (args[0] == "create" || args[0] == "list" || args[0] == "revoke") {
			cmd, args = "enroll "+args[0], args[1:]
		}
		if len(args) > 0 && (cmd == "app" || cmd == "team") && args[0] == "rename" {
			cmd, args = cmd+" rename", args[1:]
		}
		if len(args) > 0 && cmd == "badges" && args[0] == "reset" {
			cmd, args = "badges reset", args[1:]
		}
		if len(args) > 0 && cmd == "token" && (args[0] == "list" || args[0] == "revoke") {
			cmd, args = "token "+args[0], args[1:]
		}
		if len(args) > 0 && ((cmd == "user" && (args[0] == "grant" || args[0] == "password" || args[0] == "2fa")) || (cmd == "workspace" && (args[0] == "create" || args[0] == "list"))) {
			cmd, args = cmd+" "+args[0], args[1:]
		}
	}

	switch cmd {
	case "serve":
		return serve(ctx, args)
	case "env create":
		return envCreate(ctx, args, out)
	case "agent create":
		return agentCreate(ctx, args, out)
	case "target create":
		return targetCreate(ctx, args, out)
	case "matrix":
		return matrixCmd(ctx, args, out)
	case "events":
		return eventsCmd(ctx, args, out)
	case "rule create":
		return ruleCreate(ctx, args, out)
	case "drift":
		return driftCmd(ctx, args, out)
	case "promotions":
		return promotionsCmd(ctx, args, out)
	case "delivery":
		return deliveryCmd(ctx, args, out)
	case "inventory":
		return inventoryCmd(ctx, args, out)
	case "hygiene":
		return hygieneCmd(ctx, args, out)
	case "licenses":
		return licensesCmd(ctx, args, out)
	case "images":
		return imagesCmd(ctx, args, out)
	case "ask":
		return askCmd(ctx, args, os.Stdin, os.Stdout, os.Stderr)
	case "verify":
		return verifyCmd(ctx, args, os.Stdout)
	case "login":
		return loginCmd(ctx, args, out)
	case "logout":
		return logoutCmd(ctx, args, out)
	case "mcp":
		return mcpCmd(ctx, args)
	case "check":
		return checkCmd(ctx, args, out)
	case "service set":
		return serviceSet(ctx, args, out)
	case "service rename":
		return serviceRename(ctx, args, out)
	case "channel create":
		return channelCreate(ctx, args, out)
	case "channel test":
		return channelTest(ctx, args, out)
	case "notify create":
		return notifyCreate(ctx, args, out)
	case "ack":
		return ackCmd(ctx, args, out)
	case "user create":
		return userCreate(ctx, args, out)
	case "user 2fa":
		return userTwoFactor(ctx, args, out)
	case "user password":
		return userPassword(ctx, args, os.Stdin, out)
	case "user grant":
		return userGrant(ctx, args, out)
	case "workspace create":
		return workspaceCreate(ctx, args, out)
	case "workspace list":
		return workspaceList(ctx, args, out)
	case "login-link":
		return loginLink(ctx, args, out)
	case "token create":
		return tokenCreate(ctx, args, out)
	case "agent list":
		return agentList(ctx, args, out)
	case "agent rotate":
		return agentRotate(ctx, args, out)
	case "agent revoke":
		return agentRevoke(ctx, args, out)
	case "enroll create":
		return enrollCreate(ctx, args, out)
	case "enroll list":
		return enrollList(ctx, args, out)
	case "enroll revoke":
		return enrollRevoke(ctx, args, out)
	case "token list":
		return tokenList(ctx, args, out)
	case "token revoke":
		return tokenRevoke(ctx, args, out)
	case "demo":
		return demoCmd(ctx, args, out)
	case "try":
		return tryCmd(ctx, args, out)
	case "scan":
		return scanCmd(ctx, args, out)
	case "backup":
		return backupCmd(ctx, args, out)
	case "badges reset":
		return badgesReset(ctx, args, out)
	case "app rename":
		return appRename(ctx, args, out)
	case "team rename":
		return teamRename(ctx, args, out)
	case "healthcheck":
		return healthcheck(ctx)
	case "version", "-version", "--version":
		_, _ = fmt.Fprintln(out, "goliash", buildinfo.String())
		return nil
	case "help", "-h", "-help", "--help":
		_, _ = fmt.Fprint(out, usage)
		return nil
	default:
		_, _ = fmt.Fprint(os.Stderr, usage)
		return fmt.Errorf("unknown command %q", cmd)
	}
}

// cliWorkspace is the -workspace flag every command takes.
var cliWorkspace string

func newFlags(name string) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	dsn := fs.String("database", envOr("GOLIASH_DATABASE_URL", "goliash.db"),
		"SQLite file path or postgres:// URL (env GOLIASH_DATABASE_URL)")
	fs.StringVar(&cliWorkspace, "workspace", os.Getenv("GOLIASH_WORKSPACE"),
		"workspace slug (env GOLIASH_WORKSPACE); default: the first workspace")
	return fs, dsn
}

// openDefault opens the database and returns the default workspace.
func openDefault(ctx context.Context, dsn string) (*store.Store, store.Workspace, error) {
	db, err := store.Open(ctx, dsn)
	if err != nil {
		return nil, store.Workspace{}, err
	}
	if err := useSecretKey(ctx, db, dsn); err != nil {
		_ = db.Close()
		return nil, store.Workspace{}, err
	}
	ws, err := db.EnsureDefaultWorkspace(ctx)
	if err != nil {
		_ = db.Close()
		return nil, store.Workspace{}, fmt.Errorf("default workspace: %w", err)
	}
	if cliWorkspace != "" {
		if ws, err = db.GetWorkspaceBySlug(ctx, ws.OrgID, cliWorkspace); err != nil {
			_ = db.Close()
			return nil, store.Workspace{}, fmt.Errorf("workspace %q: %w (see goliash workspace list)", cliWorkspace, err)
		}
	}
	return db, ws, nil
}

// useSecretKey gives the store the key that encrypts notification channel secrets:
// GOLIASH_SECRET_KEY or the file in GOLIASH_SECRET_KEY_FILE (32 bytes, base64 or hex),
// else goliash.key next to a SQLite database, created on first use. PostgreSQL without
// a key keeps secrets in the clear, with a warning.
func useSecretKey(ctx context.Context, db *store.Store, dsn string) error {
	key, source, err := secretKey(dsn)
	if err != nil {
		return err
	}
	if key == nil {
		slog.Warn("notification channel secrets are stored unencrypted; set GOLIASH_SECRET_KEY")
	} else {
		if err := db.SetSecretKey(key); err != nil {
			return fmt.Errorf("%s: %w", source, err)
		}
		if n, err := db.SealSecrets(ctx); err != nil {
			return fmt.Errorf("encrypt stored secrets: %w", err)
		} else if n > 0 {
			slog.Info("encrypted stored channel secrets", "channels", n, "key", source)
		}
	}
	if err := db.CheckSecrets(ctx); err != nil {
		return fmt.Errorf("stored secrets: %w", err)
	}
	return nil
}

func secretKey(dsn string) (key []byte, source string, err error) {
	if v := os.Getenv("GOLIASH_SECRET_KEY"); v != "" {
		key, err = decodeKey(v)
		return key, "GOLIASH_SECRET_KEY", err
	}
	if path := os.Getenv("GOLIASH_SECRET_KEY_FILE"); path != "" {
		b, err := os.ReadFile(path) //nolint:gosec // the operator names the file
		if err != nil {
			return nil, "", fmt.Errorf("GOLIASH_SECRET_KEY_FILE: %w", err)
		}
		key, err = decodeKey(string(b))
		return key, path, err
	}
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		return nil, "", nil
	}
	dbPath := strings.TrimPrefix(dsn, "sqlite://")
	if dbPath == ":memory:" {
		return nil, "", nil
	}
	path := filepath.Join(filepath.Dir(dbPath), "goliash.key")
	if b, err := os.ReadFile(path); err == nil { //nolint:gosec // next to the database the operator chose
		key, err = decodeKey(string(b))
		return key, path, err
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, "", err
	}
	key = make([]byte, store.SecretKeySize)
	_, _ = rand.Read(key)
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
		return nil, "", fmt.Errorf("create secret key: %w", err)
	}
	slog.Info("created a secret key for channel secrets; back it up with the database", "path", path)
	return key, path, nil
}

func decodeKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, dec := range []func(string) ([]byte, error){base64.StdEncoding.DecodeString, base64.RawURLEncoding.DecodeString, hex.DecodeString} {
		if b, err := dec(s); err == nil && len(b) == store.SecretKeySize {
			return b, nil
		}
	}
	return nil, fmt.Errorf("secret key must be %d bytes as base64 or hex (openssl rand -base64 32)", store.SecretKeySize)
}

func serve(ctx context.Context, args []string) error {
	fs, dsn := newFlags("serve")
	listen := fs.String("listen", envOr("GOLIASH_LISTEN", ":8080"), "HTTP listen address (env GOLIASH_LISTEN)")
	upstreamEvery := fs.Duration("upstream-interval", time.Hour, "how often public registries are checked for new tags")
	collect := fs.Bool("collect", true, "collect targets that have no agent in the server itself")
	eol := fs.Bool("eol", true, "report end-of-life release cycles from endoflife.date; false also turns off the OSV, CISA KEV, Debian tracker and NVD lookups (offline)")
	keepSnapshots := fs.Int("keep-snapshots", 20, "processed snapshots kept per target; older ones are deleted hourly")
	publicURL := fs.String("public-url", envOr("GOLIASH_PUBLIC_URL", "http://localhost:8080"),
		"URL people use to reach this server, for sign-in links and cookies (env GOLIASH_PUBLIC_URL)")
	debug := fs.Bool("debug", debugOn(os.Getenv("GOLIASH_DEBUG")), "debug logging (env GOLIASH_DEBUG)")
	logFormat := fs.String("log-format", envOr("GOLIASH_LOG_FORMAT", "text"), "text or json (env GOLIASH_LOG_FORMAT)")
	logLevel := fs.String("log-level", envOr("GOLIASH_LOG_LEVEL", "info"), "debug, info, warn or error (env GOLIASH_LOG_LEVEL)")
	drain := fs.Duration("drain", envDuration("GOLIASH_DRAIN", 0),
		"on shutdown, answer /readyz with 503 this long before closing, so load balancers stop sending (env GOLIASH_DRAIN)")
	backupDir := fs.String("backup-dir", os.Getenv("GOLIASH_BACKUP_DIR"), "SQLite: write a backup here every day (env GOLIASH_BACKUP_DIR)")
	demoUser := fs.String("demo-user", "", "a public read-only demo: sign every visitor in as this existing viewer and refuse all changes")
	demoPulls := fs.Bool("demo-pulls", false, "demo data: preview the pull requests GitOps upgrades would open, open none (goliash try sets it)")
	backupKeep := fs.Int("backup-keep", envInt("GOLIASH_BACKUP_KEEP", 7), "backups kept in -backup-dir (env GOLIASH_BACKUP_KEEP)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// "goliash -database x.db matrix" would otherwise start a server instead of the command.
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected %q: flags go after the command, e.g. goliash %s -database …", fs.Arg(0), fs.Arg(0))
	}

	var level slog.Level
	if err := level.UnmarshalText([]byte(*logLevel)); err != nil {
		return fmt.Errorf("-log-level %q: use debug, info, warn or error", *logLevel)
	}
	if *debug {
		level = slog.LevelDebug
	}
	log, err := newLogger(*logFormat, level)
	if err != nil {
		return err
	}
	memlimit.Set(log)
	servePprof(log)
	slog.SetDefault(log)

	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	log.Info("database ready", "dialect", db.Dialect(), "workspace", ws.Slug)
	if boot, err := loadBootstrap(); err != nil {
		return err
	} else if boot != nil {
		if err := applyBootstrap(ctx, db, ws, boot, *publicURL, log); err != nil {
			return fmt.Errorf("bootstrap: %w", err)
		}
	}
	setupLink := ""
	if n, err := db.CountUsers(ctx, ws.OrgID); err == nil && n == 0 {
		a, err := auth.New(db, log, *publicURL, nil)
		if err != nil {
			return err
		}
		link, err := a.SetupLink(ctx)
		if err != nil {
			return err
		}
		setupLink = link
		log.Warn("nobody has an account yet: open this link to create the first one (it works once, for 24 hours; restart for a new one)",
			"link", link)
	}
	if email := strings.TrimSpace(os.Getenv("GOLIASH_RECOVERY_EMAIL")); email != "" {
		if err := recoveryLink(ctx, db, ws, email, *publicURL, log); err != nil {
			return fmt.Errorf("recovery: %w", err)
		}
	}

	svc := ingest.New(db, log)
	reg := registry.New()
	reg.HTTP = netguard.Client(30 * time.Second) // private registries' addresses are typed in
	// A Go module proxy, for the version of a Go program built from a release's checkout: asked only about
	// modules the Go vulnerability database lists, never a company's own. "off" leaves those programs out.
	reg.GoProxy = registry.GoProxySetting(os.Getenv("GOLIASH_GOPROXY"))
	checker := versions.NewChecker(db, reg, log, *upstreamEvery)
	checker.SetGitHub(versions.NewGitHub(os.Getenv("GOLIASH_GITHUB_TOKEN")))
	checker.SetGitLab(versions.NewGitLab(os.Getenv("GOLIASH_GITLAB_URL"), os.Getenv("GOLIASH_GITLAB_TOKEN")))
	// Owners from the CODEOWNERS of the repositories GitOps applications deploy from, read with the GitOps
	// tokens; GOLIASH_CODEOWNERS=off leaves them out.
	warnGitOpsScope(ctx, db, log)
	if r := gitOpsRouter(); len(r) > 0 && os.Getenv("GOLIASH_CODEOWNERS") != "off" {
		checker.SetCodeOwners(gitops.NewCodeOwners(r).Team)
	}
	// Owners of a Backstage catalog's components (a static token from its external access, if it asks for one).
	if u := os.Getenv("GOLIASH_BACKSTAGE_URL"); u != "" {
		checker.SetBackstage(versions.NewBackstage(u, os.Getenv("GOLIASH_BACKSTAGE_TOKEN")))
	}
	if *eol {
		checker.SetEOL(versions.NewEOL())
		// Known vulnerabilities of the packages in running images' SBOMs: osv.dev unless a mirror is named,
		// or none with "off". Only package names and versions leave the server.
		if osvURL := os.Getenv("GOLIASH_OSV_URL"); osvURL != "off" {
			checker.SetOSV(versions.NewOSV(osvURL))
		}
		// CISA's catalog of vulnerabilities exploited in the wild, to put those first.
		if kevURL := os.Getenv("GOLIASH_KEV_URL"); kevURL != "off" {
			checker.SetKEV(versions.NewKEV(kevURL))
		}
		// FIRST's exploit prediction scores of the CVEs found, to put the likely exploited first: CVE IDs only.
		if epssURL := os.Getenv("GOLIASH_EPSS_URL"); epssURL != "off" {
			checker.SetEPSS(versions.NewEPSS(epssURL))
		}
		// Debian's security tracker, for what OSV's copy of it lags behind on: no data about the images leaves.
		if u := os.Getenv("GOLIASH_DEBIAN_TRACKER_URL"); u != "off" {
			checker.SetDebianTracker(u)
		}
		// NVD's CVEs for the version of products built into their images (PostgreSQL, nginx, Keycloak…), named by
		// the catalog's CPE: only the product and version leave the server.
		if os.Getenv("GOLIASH_NVD") != "off" {
			checker.SetNVD(versions.NewNVD(os.Getenv("GOLIASH_NVD_API_KEY")))
		}
	}
	versions.SetAllowedRegistries(splitList(os.Getenv("GOLIASH_ALLOWED_REGISTRIES")))
	svc.SetUpstreams(checker)
	notify := notifier.New(db, log, senders(db, *publicURL))
	notify.SetPublicURL(*publicURL)
	if os.Getenv("GOLIASH_UPDATE_CHECK") != "off" {
		notify.SetUpdateCheck(buildinfo.Version, checker.NewerGoliash)
		notify.SetSecurityCheck(checker.GoliashSecurityFixes)
	}
	hub := ui.NewHub()
	notify.OnSent(func(sc store.Scope) { hub.Publish(sc.WorkspaceID) }) // the bell updates on open pages
	svc.OnEvents(func(sc store.Scope, evs []store.Event) {
		hub.Publish(sc.WorkspaceID)
		notify.Handle(sc, evs)
		// A deploy can open or close drift; do not wait for the next minute.
		if err := checker.EvaluateDrift(ctx, sc); err != nil && ctx.Err() == nil {
			log.Error("drift evaluation failed", "err", err)
		}
	})
	checker.OnEvents(func(sc store.Scope, evs []store.Event) {
		hub.Publish(sc.WorkspaceID)
		notify.Handle(sc, evs)
	})
	agents, err := api.NewAgentHandler(db, svc, log)
	if err != nil {
		return err
	}
	authn, err := newAuth(ctx, db, log, *publicURL)
	if err == nil && setupLink != "" {
		// Right after an installation the login page offers the first account itself, for a while: whoever
		// installed it is the one looking. GOLIASH_SETUP_WINDOW=0 keeps it to the log.
		if window := envDuration("GOLIASH_SETUP_WINDOW", 15*time.Minute); window > 0 {
			authn.OpenSetup(setupLink, time.Now().Add(window))
		}
	}
	if err != nil {
		return err
	}
	agents.SetClientIP(authn.ClientIP)
	guard := func(h http.Handler) http.Handler { return h }
	if *demoUser != "" {
		ws, err := db.EnsureDefaultWorkspace(ctx)
		if err != nil {
			return err
		}
		u, err := db.GetUserByEmail(ctx, ws.OrgID, *demoUser)
		if err != nil {
			return fmt.Errorf("-demo-user %s: %w", *demoUser, err)
		}
		if u.Role != store.RoleViewer {
			return fmt.Errorf("-demo-user %s is %s; a public demo signs everyone in, so it must be a viewer", u.Email, u.Role)
		}
		authn.SetDemoUser(u)
		guard = ui.DemoGuard
		log.Warn("public demo: every visitor is signed in as a read-only viewer", "user", u.Email)
	}
	mux := http.NewServeMux()
	agents.Register(mux)
	authn.Routes(mux)
	leader := db.NewLeader(log)
	public := api.NewPublicHandler(db, authn, log)
	public.SetHealth(checker, buildinfo.Version, os.Getenv("GOLIASH_UPDATE_CHECK") != "off")
	public.SetLeader(leader.IsLeader)
	public.Register(mux)
	aiCfg, aiOn, err := goli.ConfigFromEnv()
	if err != nil {
		return err
	}
	var assistant *goli.Assistant
	if aiOn {
		assistant = goli.New(aiCfg, log)
		notify.SetGoli(true) // single alerts offer to ask Goli about them
		log.Info("Goli, the assistant, is on", "provider", aiCfg.Provider, "model", aiCfg.Model, "base_url", aiCfg.BaseURL)
		// Upgrade plans and digests open with Goli's take: one call per message and channel, its lines only.
		if on := (notifier.TakeOn{
			Plans: os.Getenv("GOLIASH_AI_PLAN_SUMMARY") == "true", Digests: os.Getenv("GOLIASH_AI_DIGEST_SUMMARY") == "true",
		}); on.Plans || on.Digests {
			notify.SetTake(func(ctx context.Context, workspace string, plan bool, items []notifier.Item) (string, error) {
				var b strings.Builder
				fmt.Fprintf(&b, "Workspace: %s\n", workspace)
				for _, it := range items {
					fmt.Fprintf(&b, "- %s (%s)\n", it.Text, it.At.UTC().Format("2006-01-02 15:04 UTC"))
				}
				instructions := goli.TakeInstructions
				if !plan {
					instructions = goli.DigestInstructions
				}
				return assistant.Complete(ctx, instructions, b.String())
			}, on)
		}
	}
	docsCfg, docsOn, err := goli.DocsConfigFromEnv()
	if err != nil {
		return err
	}
	var docs *goli.Docs
	if docsOn && assistant == nil {
		log.Warn("GOLIASH_DOCS_ASSISTANT needs GOLIASH_AI_API_KEY; the docs assistant is off")
	} else if docsOn {
		docs = goli.NewDocs(assistant, docsCfg, authn.ClientIP, log)
		log.Info("Goli answers questions about Goliash", "docs", docsCfg.URL, "origins", docsCfg.Origins, "model", docs.Model())
	}
	uiServer := ui.New(ui.Options{
		Store: db, Auth: authn, Checker: checker, Notifier: notify, Hub: hub, Log: log, PublicURL: *publicURL,
		SMTP: smtpFromEnv().Addr != "", PushSubject: pushSubject(*publicURL), Version: buildinfo.Version,
		Snapshots: svc, UpdateCheck: os.Getenv("GOLIASH_UPDATE_CHECK") != "off", Goli: assistant, API: mux,
		GoliInDemo: os.Getenv("GOLIASH_DEMO_GOLI") == "true", GoliDocs: docs, Slack: slackFromEnv(log),
		ArgoCDURL: os.Getenv("GOLIASH_ARGOCD_URL"), PullRequests: gitOpsPulls(*demoPulls), GoliSeason: os.Getenv("GOLIASH_GOLI_SEASON"),
	})
	uiServer.Register(mux)
	// SCIM provisioning from the identity provider, with a bearer token of its own.
	if tok := os.Getenv("GOLIASH_SCIM_TOKEN"); tok != "" {
		if len(tok) < 32 {
			return errors.New("GOLIASH_SCIM_TOKEN: use at least 32 random characters, e.g. openssl rand -hex 32")
		}
		envRoles, err := auth.ParseGroupRoles(os.Getenv("GOLIASH_GROUP_ROLES"))
		if err != nil {
			return err
		}
		// The environment's group roles, or those of the single sign-on set up in Goliash.
		roles := func() auth.GroupRoles {
			if len(envRoles) > 0 {
				return envRoles
			}
			return authn.CurrentGroupRoles()
		}
		mux.Handle("/scim/v2/", scim.New(db, tok, roles, *publicURL, log))
		log.Info("scim provisioning enabled", "url", strings.TrimSuffix(*publicURL, "/")+"/scim/v2", "group_roles", len(roles()))
	}
	notify.SetGitPins(uiServer.GitPinsNow)
	notify.SetRollback(uiServer.RollbackOffer)
	notify.SetPlanPRs(uiServer.PlanPRs)
	// An API token, or an OAuth access token an app got when someone allowed it (the 401 tells apps where).
	mux.Handle("/mcp", mcpserver.HTTPHandler(loopbackURL(*listen), uiServer.OAuthResourceMetadataURL))
	// Goli answering questions about Goliash on a website, from its documentation only.
	csrf := http.NewCrossOriginProtection()
	if docs != nil {
		mux.Handle("/goli/docs", docs)
		// Only this path takes cross-origin posts; it reads no cookies and checks the origin itself.
		csrf.AddInsecureBypassPattern("/goli/docs")
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := db.Ping(r.Context()); err != nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	// Readiness: whether to send this server requests. It says no while shutting
	// down, so load balancers move traffic away before connections close.
	var draining atomic.Bool
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if draining.Load() {
			http.Error(w, "shutting down", http.StatusServiceUnavailable)
			return
		}
		pctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := db.Ping(pctx); err != nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})

	// Every server serves the UI, the API and agents; one, the leader, runs the
	// background work. With PostgreSQL several servers may share the database: changes
	// and new snapshots reach the others through LISTEN/NOTIFY.
	if db.Clustered() {
		hub.SetRelay(func(ws string) error { return db.Notify(context.WithoutCancel(ctx), channelChanged, ws) })
		svc.OnArrive(func() { _ = db.Notify(context.WithoutCancel(ctx), channelSnapshot, "") })
		go db.Listen(ctx, []string{channelChanged, channelSnapshot}, log, func(channel, payload string) {
			switch channel {
			case channelChanged:
				hub.PublishLocal(payload)
			case channelSnapshot:
				if leader.IsLeader() {
					svc.Wake()
				}
			}
		})
	}
	go leader.Run(ctx, func(lctx context.Context) {
		svc.OnAgentBack(notify.AgentBack)
		go svc.WatchStale(lctx, time.Minute, notify.AgentStale)
		go notify.Run(lctx, 15*time.Second)
		go svc.RunProcessor(lctx, 10*time.Second)
		go checker.Run(lctx, *upstreamEvery, time.Minute)
		go housekeeping(lctx, db, log, *keepSnapshots)
		go uiServer.RunAutoPRs(lctx, 30*time.Minute)
		if *backupDir != "" {
			go backups(lctx, db, *dsn, *backupDir, *backupKeep, log)
		}
		if *collect {
			go ingest.NewServerCollectors(svc, db, map[agentproto.Platform]collectors.Factory{
				agentproto.Kubernetes:  kubernetes.New,
				agentproto.Ecs:         ecs.New,
				agentproto.Lambda:      lambda.New,
				agentproto.Rds:         rds.New,
				agentproto.Elasticache: elasticache.New,
				agentproto.Eks:         eks.New,
				agentproto.Opensearch:  opensearch.New,
				agentproto.Msk:         msk.New,
				agentproto.Nomad:       nomad.New,
				agentproto.Swarm:       swarm.New,
				agentproto.Docker:      docker.New,
				agentproto.Compose:     compose.NewRemote, // URLs only: no reading the server's files
			}, log).Run(lctx, time.Minute)
		}
	})

	srv := &http.Server{
		Addr: *listen,
		// Browsers may not send state-changing requests from other origins (CSRF);
		// agents and API clients send no Origin and are unaffected.
		Handler: ui.SecurityHeaders(ui.Compress(ui.Timing(ui.LimitBodies(guard(csrf.Handler(mux)), 1<<20, "/agent/"), log)),
			strings.HasPrefix(*publicURL, "https://")),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
	}
	errCh := make(chan error, 1)
	go func() {
		log.Info("goliash server starting", "listen", *listen, "version", buildinfo.Version)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}
	draining.Store(true)
	if *drain > 0 {
		log.Info("draining before shutdown", "for", *drain)
		time.Sleep(*drain)
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return srv.Shutdown(shutdownCtx) //nolint:contextcheck // the parent context is already cancelled
}

func envCreate(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("env create")
	name := fs.String("name", "", "environment name, e.g. prod")
	position := fs.Int("position", 0, "promotion order; lower comes first (dev 10, staging 20, prod 30)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" {
		return errors.New("-name is required")
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	env, err := db.CreateEnvironment(ctx, ws.Scope(), *name, *position)
	if err != nil {
		return err
	}
	cliAudit(ctx, db, ws, "environment.create", "environment", env.Name)
	_, _ = fmt.Fprintf(out, "environment %s created (%s)\n", env.Name, env.ID)
	return nil
}

// agentByName opens the database and finds an agent for the agent subcommands.
func agentByName(ctx context.Context, cmd string, args []string) (*store.Store, store.Workspace, store.Agent, error) {
	fs, dsn := newFlags(cmd)
	name := fs.String("name", "", "agent name")
	if err := fs.Parse(args); err != nil {
		return nil, store.Workspace{}, store.Agent{}, err
	}
	if *name == "" {
		return nil, store.Workspace{}, store.Agent{}, errors.New("-name is required")
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return nil, store.Workspace{}, store.Agent{}, err
	}
	a, err := db.GetAgentByName(ctx, ws.Scope(), *name)
	if errors.Is(err, store.ErrNotFound) {
		_ = db.Close()
		return nil, store.Workspace{}, store.Agent{}, fmt.Errorf("no agent %s in workspace %s", *name, ws.Slug)
	}
	if err != nil {
		_ = db.Close()
		return nil, store.Workspace{}, store.Agent{}, err
	}
	return db, ws, a, nil
}

func agentList(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("agent list")
	if err := fs.Parse(args); err != nil {
		return err
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	agents, err := db.ListAgents(ctx, ws.Scope())
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "NAME\tSTATUS\tVERSION\tHOST\tLAST SEEN")
	for _, a := range agents {
		status := "online"
		switch {
		case a.ActiveTokens == 0:
			status = "revoked"
		case a.LastSeenAt.IsZero():
			status = "never"
		case !a.StaleSince.IsZero():
			status = "stale"
		}
		if a.ActiveTokens > 1 {
			status += " (rotation pending)"
		}
		seen := "never"
		if !a.LastSeenAt.IsZero() {
			seen = a.LastSeenAt.UTC().Format(time.DateTime)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", a.Name, status, a.Version, a.Hostname, seen)
	}
	return tw.Flush()
}

func agentRotate(ctx context.Context, args []string, out io.Writer) error {
	db, ws, a, err := agentByName(ctx, "agent rotate", args)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	token, hash := tokens.New(tokens.Agent)
	if err := db.AddAgentToken(ctx, ws.Scope(), a.ID, hash); err != nil {
		return err
	}
	cliAudit(ctx, db, ws, "agent.rotate_token", "agent", a.Name)
	_, _ = fmt.Fprintf(out, "New token for %s (shown once). The old token works until the agent first uses this one:\n%s\n", a.Name, token)
	return nil
}

func agentRevoke(ctx context.Context, args []string, out io.Writer) error {
	db, ws, a, err := agentByName(ctx, "agent revoke", args)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	if err := db.RevokeAgentTokens(ctx, ws.Scope(), a.ID); err != nil {
		return err
	}
	cliAudit(ctx, db, ws, "agent.revoke", "agent", a.Name)
	_, _ = fmt.Fprintf(out, "every token of %s revoked; goliash agent rotate gives it a new one\n", a.Name)
	return nil
}

func agentCreate(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("agent create")
	name := fs.String("name", "", "agent name, e.g. eu-cluster")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" {
		return errors.New("-name is required")
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	token, hash := tokens.New(tokens.Agent)
	a, err := db.CreateAgent(ctx, ws.Scope(), *name, hash)
	if err != nil {
		return err
	}
	cliAudit(ctx, db, ws, "agent.create", "agent", a.Name)
	_, _ = fmt.Fprintf(out, "agent %s created (%s)\n\nToken (shown once, store it as GOLIASH_AGENT_TOKEN):\n%s\n", a.Name, a.ID, token)
	return nil
}

func enrollCreate(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("enroll create")
	envName := fs.String("env", "", "environment the agents' targets go to")
	expires := fs.String("expires", "168h", `how long new agents may enroll ("never" for no limit); agents that enrolled keep working`)
	many := fs.Bool("many", false, "a code for many agents (e.g. every host of a fleet), told apart by their platform; default: one agent")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *envName == "" {
		return errors.New("-env is required")
	}
	var until time.Time
	if *expires != "never" {
		d, err := time.ParseDuration(*expires)
		if err != nil || d <= 0 {
			return fmt.Errorf("-expires %q: use a duration like 168h, or never", *expires)
		}
		until = time.Now().Add(d)
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	env, err := db.GetEnvironmentByName(ctx, ws.Scope(), *envName)
	if err != nil {
		return fmt.Errorf("environment %q: %w", *envName, err)
	}
	code, hash := tokens.New(tokens.Enroll)
	c, err := db.CreateEnrollmentCode(ctx, ws.Scope(), env.ID, hash, "cli", until, !*many)
	if err != nil {
		return err
	}
	cliAudit(ctx, db, ws, "enroll.create", "environment", env.Name, "code", c.ID)
	kind := "one agent"
	if *many {
		kind = "many agents"
	}
	valid := "never expires"
	if !until.IsZero() {
		valid = "admits new agents until " + until.Format(time.RFC3339)
	}
	_, _ = fmt.Fprintf(out, "enrollment code %s for %s in %s (%s)\n\nCode (shown once, start agents with GOLIASH_ENROLL_CODE):\n%s\n",
		c.ID, kind, env.Name, valid, code)
	return nil
}

func enrollList(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("enroll list")
	if err := fs.Parse(args); err != nil {
		return err
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	codes, err := db.ListEnrollmentCodes(ctx, ws.Scope())
	if err != nil {
		return err
	}
	envs, err := db.ListEnvironments(ctx, ws.Scope())
	if err != nil {
		return err
	}
	envName := map[string]string{}
	for _, e := range envs {
		envName[e.ID] = e.Name
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ID\tENVIRONMENT\tFOR\tAGENTS\tNEW AGENTS UNTIL\tLAST USED")
	for _, c := range codes {
		until, used := "no limit", "never"
		if !c.ExpiresAt.IsZero() {
			until = c.ExpiresAt.Format(time.RFC3339)
			if c.Expired(time.Now()) {
				until += " (expired)"
			}
		}
		if !c.LastUsedAt.IsZero() {
			used = c.LastUsedAt.Format(time.RFC3339)
		}
		kind := "many"
		if c.Single {
			kind = "one"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\n", c.ID, envName[c.EnvironmentID], kind, c.Agents, until, used)
	}
	return tw.Flush()
}

func enrollRevoke(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("enroll revoke")
	id := fs.String("id", "", "code ID, from goliash enroll list")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *id == "" {
		return errors.New("-id is required")
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	if err := db.RevokeEnrollmentCode(ctx, ws.Scope(), *id); err != nil {
		return fmt.Errorf("code %s: %w", *id, err)
	}
	cliAudit(ctx, db, ws, "enroll.revoke", "code", *id)
	_, _ = fmt.Fprintf(out, "code %s revoked: no agent can enroll with it; enrolled agents keep working until they restart\n", *id)
	return nil
}

func targetCreate(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("target create")
	agentName := fs.String("agent", "", "agent that collects the target (empty: the server collects it)")
	envName := fs.String("env", "", "environment the target belongs to")
	platform := fs.String("platform", "", "kubernetes, ecs, nomad, swarm, docker, compose, host, lambda, rds, elasticache, eks, opensearch, msk or manual")
	name := fs.String("name", "", "target name, e.g. prod-eu-1")
	settings := fs.String("settings", "", `platform settings as JSON, e.g. {"ecs":{"region":"eu-west-1"}}`)
	poll := fs.Int("poll", 300, "full snapshot interval in seconds")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *envName == "" || *platform == "" || *name == "" {
		return errors.New("-env, -platform and -name are required")
	}
	if !knownPlatform(*platform) {
		return fmt.Errorf("unknown platform %q: one of %s", *platform, strings.Join(platformNames(), ", "))
	}
	raw := json.RawMessage(*settings)
	if *settings == "" {
		raw = json.RawMessage(`{}`)
	} else if !json.Valid(raw) {
		return errors.New("-settings is not valid JSON")
	}

	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	env, err := db.GetEnvironmentByName(ctx, ws.Scope(), *envName)
	if err != nil {
		return fmt.Errorf("environment %q: %w", *envName, err)
	}
	t := store.Target{
		Scope: ws.Scope(), EnvironmentID: env.ID, Platform: *platform, Name: *name,
		Settings: raw, PollIntervalSeconds: *poll,
	}
	if *agentName != "" {
		a, err := db.GetAgentByName(ctx, ws.Scope(), *agentName)
		if err != nil {
			return fmt.Errorf("agent %q: %w", *agentName, err)
		}
		t.AgentID = a.ID
	}
	t, err = db.CreateTarget(ctx, t)
	if err != nil {
		return err
	}
	cliAudit(ctx, db, ws, "target.create", "target", t.Name, "platform", t.Platform)
	_, _ = fmt.Fprintf(out, "target %s created (%s)\n", t.Name, t.ID)
	return nil
}

func matrixCmd(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("matrix")
	asOf := fs.String("at", "", "show what ran at this time (UTC), e.g. 2026-09-12T14:00")
	if err := fs.Parse(args); err != nil {
		return err
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	var o versions.Overview
	if *asOf != "" {
		at, perr := api.ParseAt(*asOf)
		if perr != nil {
			return perr
		}
		o, err = versions.OverviewAt(ctx, db, ws.Scope(), at)
		_, _ = fmt.Fprintf(out, "As of %s UTC\n\n", at.UTC().Format("2006-01-02 15:04"))
	} else {
		o, err = versions.LoadOverview(ctx, db, ws.Scope())
	}
	if err != nil {
		return err
	}
	m := o.Matrix

	tw := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	header := []string{"SERVICE"}
	for _, e := range m.Environments {
		header = append(header, strings.ToUpper(e.Name))
	}
	header = append(header, "LATEST")
	_, _ = fmt.Fprintln(tw, strings.Join(header, "\t"))
	for _, row := range m.Rows {
		cols := []string{row.Service.Name}
		for ei, c := range row.Cells {
			if c.Empty() {
				cols = append(cols, "-")
				continue
			}
			var vs []string
			for _, v := range c.Versions {
				vs = append(vs, fmt.Sprintf("%s (%d)", v.Tag, v.Running))
			}
			cell := strings.Join(vs, " + ")
			for _, d := range o.DriftsAt(row.Service.ID, m.Environments[ei].ID) {
				cell += " !" + d.Kind
			}
			cols = append(cols, cell)
		}
		latest := "?"
		if u, ok := o.Upstreams[row.Service.ID]; ok && u.HasLatest {
			latest = u.Latest.Raw
			if u.LatestAny.Raw != u.Latest.Raw {
				latest += " (" + u.LatestAny.Raw + " outside pin)"
			}
		} else if ref := o.Refs[row.Service.ID]; versions.CheckedByAgent(row.Service, ref.Repo, o.Registries) {
			latest = "? (agent checks " + ref.Repo + ")"
		}
		cols = append(cols, latest)
		_, _ = fmt.Fprintln(tw, strings.Join(cols, "\t"))
	}
	_ = tw.Flush()
	if m.Unmapped > 0 {
		_, _ = fmt.Fprintf(out, "\n%d workload(s) not mapped to a service yet.\n", m.Unmapped)
	}
	return nil
}

func driftCmd(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("drift")
	if err := fs.Parse(args); err != nil {
		return err
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	o, err := versions.LoadOverview(ctx, db, ws.Scope())
	if err != nil {
		return err
	}
	var all []store.Drift
	for _, ds := range o.Drifts {
		all = append(all, ds...)
	}
	// Oldest first, as the API lists them: the same order every time.
	sort.SliceStable(all, func(i, j int) bool {
		if !all[i].Since.Equal(all[j].Since) {
			return all[i].Since.Before(all[j].Since)
		}
		return all[i].ID < all[j].ID
	})
	tw := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	_, _ = fmt.Fprintln(tw, "SERVICE\tAPP\tENV\tKIND\tSINCE\tDETAIL")
	{
		for _, d := range all {
			var det versions.DriftDetail
			_ = json.Unmarshal(d.Detail, &det)
			detail := det.Running + " behind " + det.Other
			switch d.Kind {
			case "env":
				detail = fmt.Sprintf("%s, %s runs %s", det.Running, det.OtherIn, det.Other)
			case "upstream":
				detail = fmt.Sprintf("%s, upstream %s (%s)", det.Running, det.Other, det.Jump)
			case "declared":
				detail = fmt.Sprintf("%s, Git declares %s", det.Running, det.Other)
			case "eol":
				detail = fmt.Sprintf("%s, cycle %s end of life %s", det.Running, det.Other, det.EOL)
			case "inconsistent":
				var parts []string
				for t, v := range det.Targets {
					parts = append(parts, t+"="+v)
				}
				sort.Strings(parts)
				detail = strings.Join(parts, " ")
			}
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", o.Services[d.ServiceID].Name, orDashCLI(d.App), o.Envs[d.EnvironmentID].Name,
				d.Kind, ago(time.Since(d.Since)), detail)
		}
	}
	return tw.Flush()
}

func checkCmd(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("check")
	service := fs.String("service", "", "check only this service")
	if err := fs.Parse(args); err != nil {
		return err
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	checker := versions.NewChecker(db, registry.New(), log, time.Minute)
	checker.SetGitHub(versions.NewGitHub(os.Getenv("GOLIASH_GITHUB_TOKEN")))
	checker.SetGitLab(versions.NewGitLab(os.Getenv("GOLIASH_GITLAB_URL"), os.Getenv("GOLIASH_GITLAB_TOKEN")))
	// Notifications are queued here and delivered by the running server.
	checker.OnEvents(notifier.New(db, log, nil).Handle)
	sc := ws.Scope()
	if *service != "" {
		svc, err := db.GetServiceByName(ctx, sc, *service)
		if err != nil {
			return fmt.Errorf("service %q: %w", *service, err)
		}
		if err := checker.CheckService(ctx, sc, svc.ID); err != nil {
			return err
		}
	} else {
		if err := checker.CheckUpstreams(ctx, sc); err != nil {
			return err
		}
		if err := checker.EvaluateDrift(ctx, sc); err != nil {
			return err
		}
	}
	_, _ = fmt.Fprintln(out, "upstreams checked")
	return matrixCmd(ctx, []string{"-database", *dsn}, out)
}

func serviceSet(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("service set")
	name := fs.String("name", "", "service name")
	upstream := fs.String("upstream", "", "image repository to read releases from, e.g. docker.io/library/postgres")
	owner := fs.String("owner", "", "owning team or person")
	app := fs.String("app", "", "place the service in this application whatever its labels say (empty: from its labels)")
	kind := fs.String("kind", "", "own, third_party, or auto (worked out from the image)")
	track := fs.String("track", "", "smallest version jump that alerts: patch, minor or major")
	pinMajor := fs.Int("pin-major", -1, "stay on this major; newer majors are information only (-1: no pin)")
	tagFilter := fs.String("tag-filter", "", "regular expression upstream tags must match")
	prerelease := fs.Bool("prerelease", false, "consider alpha, beta and rc tags")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" {
		return errors.New("-name is required")
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	svc, err := db.EnsureService(ctx, ws.Scope(), *name)
	if err != nil {
		return err
	}
	policy, err := versions.ParsePolicy(svc.VersionPolicy)
	if err != nil {
		return err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if set["upstream"] {
		svc.Upstream = *upstream
	}
	if set["owner"] {
		svc.Owner = *owner
	}
	if set["kind"] {
		switch *kind {
		case "own", "third_party":
			svc.Kind, svc.KindChosen = *kind, true
		case "auto":
			svc.Kind, svc.KindChosen = "own", false
		default:
			return fmt.Errorf("-kind is own, third_party or auto (from the image), not %q", *kind)
		}
	}
	if set["track"] {
		policy.Track = versions.Jump(*track)
	}
	if set["pin-major"] {
		policy.PinMajor = nil
		if *pinMajor >= 0 {
			policy.PinMajor = pinMajor
		}
	}
	if set["tag-filter"] {
		policy.TagFilter = *tagFilter
	}
	if set["prerelease"] {
		policy.Prerelease = *prerelease
	}
	raw, err := json.Marshal(policy)
	if err != nil {
		return err
	}
	if _, err := versions.ParsePolicy(raw); err != nil {
		return err
	}
	svc.VersionPolicy = raw
	if err := db.UpdateService(ctx, svc); err != nil {
		return err
	}
	if set["app"] {
		if err := db.SetServiceApp(ctx, ws.Scope(), svc.ID, *app); err != nil {
			return err
		}
		cliAudit(ctx, db, ws, "service.app", "service", svc.Name, "app", *app)
	}
	cliAudit(ctx, db, ws, "service.update", "service", svc.Name, "policy", string(raw))
	_, _ = fmt.Fprintf(out, "service %s updated: upstream=%q policy=%s\n", svc.Name, svc.Upstream, raw)
	return nil
}

func eventsCmd(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("events")
	service := fs.String("service", "", "only events of this service")
	envName := fs.String("env", "", "only events in this environment")
	since := fs.Duration("since", 0, "only events of the last duration, e.g. 2h (what changed before an incident)")
	limit := fs.Int("limit", 50, "number of events")
	if err := fs.Parse(args); err != nil {
		return err
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	sc := ws.Scope()
	f := store.EventFilter{Limit: *limit}
	if *since > 0 {
		f.Since = time.Now().Add(-*since)
	}
	if *service != "" {
		svc, err := db.GetServiceByName(ctx, sc, *service)
		if err != nil {
			return fmt.Errorf("service %q: %w", *service, err)
		}
		f.ServiceID = svc.ID
	}
	if *envName != "" {
		env, err := db.GetEnvironmentByName(ctx, sc, *envName)
		if err != nil {
			return fmt.Errorf("environment %q: %w", *envName, err)
		}
		f.EnvironmentID = env.ID
	}
	evs, err := db.ListEvents(ctx, sc, f)
	if err != nil {
		return err
	}
	names := map[string]string{}
	services, _ := db.ListServices(ctx, sc)
	for _, s := range services {
		names[s.ID] = s.Name
	}
	envs, _ := db.ListEnvironments(ctx, sc)
	for _, e := range envs {
		names[e.ID] = e.Name
	}
	targets, _ := db.ListTargets(ctx, sc)
	for _, t := range targets {
		names[t.ID] = t.Name
	}
	tw := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	_, _ = fmt.Fprintln(tw, "TIME (UTC)\tEVENT\tSERVICE\tENV\tTARGET\tCHANGE")
	for _, e := range evs {
		svc := names[e.ServiceID]
		if svc == "" {
			svc = "(unmapped)"
		}
		change := strings.TrimSpace(e.FromVersion + " → " + e.ToVersion)
		switch e.Type {
		case "deployed":
			change = e.ToVersion
		case "removed":
			change = e.FromVersion
		}
		if e.Note != "" {
			change += " (" + e.Note + ")"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", e.At.Format("2006-01-02 15:04"), e.Type, svc,
			names[e.EnvironmentID], names[e.TargetID], change)
	}
	return tw.Flush()
}

func ruleCreate(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("rule create")
	match := fs.String("match", "", "image_repo, workload_name, label (pattern key=regexp) or ignore")
	pattern := fs.String("pattern", "", "regular expression, matched against the whole value")
	service := fs.String("service", "", "service the rule maps to (created if missing); not for ignore")
	priority := fs.Int("priority", 100, "lower runs first")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *match == "" || *pattern == "" || (*match != "ignore" && *service == "") {
		return errors.New("-match and -pattern are required, and -service unless -match ignore")
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	r := store.MappingRule{Scope: ws.Scope(), Priority: *priority, MatchType: *match, Pattern: *pattern}
	if _, errs := mapping.New([]store.MappingRule{r}); len(errs) > 0 {
		return errs[0]
	}
	if *service != "" {
		svc, err := db.EnsureService(ctx, ws.Scope(), *service)
		if err != nil {
			return err
		}
		r.ServiceID = svc.ID
	}
	r, err = db.CreateMappingRule(ctx, r)
	if err != nil {
		return err
	}
	cliAudit(ctx, db, ws, "mapping.create", "match", r.MatchType, "pattern", r.Pattern)
	_, _ = fmt.Fprintf(out, "rule %s created; it applies from the next snapshot\n", r.ID)
	return nil
}

// newAuth configures sign-in from the environment: e-mailed magic links when SMTP is
// set, OIDC when GOLIASH_OIDC_ISSUER is set.
func newAuth(ctx context.Context, db *store.Store, log *slog.Logger, publicURL string) (*auth.Auth, error) {
	var mail auth.MailFunc
	if cfg := smtpFromEnv(); cfg.Addr != "" && cfg.From != "" {
		mail = func(ctx context.Context, to, subject, body string) error {
			ch := store.Channel{Name: "sign-in", Config: json.RawMessage(fmt.Sprintf(`{"to":[%q]}`, to))}
			return notifier.Email{Config: cfg}.SendPlain(ctx, ch, subject, body)
		}
	}
	a, err := auth.New(db, log, publicURL, mail)
	if err != nil {
		return nil, err
	}
	a.SetPasswordLogin(os.Getenv("GOLIASH_PASSWORD_LOGIN") != "false")
	a.SetSessionTTL(envDuration("GOLIASH_SESSION_TTL", 30*24*time.Hour))
	db.SetSessionIdle(envDuration("GOLIASH_SESSION_IDLE", 14*24*time.Hour))
	a.SetTrustProxy(os.Getenv("GOLIASH_TRUST_PROXY") == "true")
	if issuer := os.Getenv("GOLIASH_OIDC_ISSUER"); issuer != "" {
		groups, err := auth.ParseGroupRoles(os.Getenv("GOLIASH_GROUP_ROLES"))
		if err != nil {
			return nil, err
		}
		o, err := auth.NewOIDC(ctx, auth.OIDCConfig{
			Issuer: issuer, ClientID: os.Getenv("GOLIASH_OIDC_CLIENT_ID"), ClientSecret: os.Getenv("GOLIASH_OIDC_CLIENT_SECRET"),
			Name: os.Getenv("GOLIASH_OIDC_NAME"), Domains: splitList(os.Getenv("GOLIASH_OIDC_DOMAINS")),
			Groups: groups, GroupsClaim: os.Getenv("GOLIASH_OIDC_GROUPS_CLAIM"), Scopes: splitList(os.Getenv("GOLIASH_OIDC_SCOPES")),
		}, publicURL)
		if err != nil {
			return nil, err
		}
		a.SetOIDC(o)
		a.SetOIDCFromEnv(true)
		log.Info("oidc sign-in enabled", "issuer", issuer, "group_roles", len(groups))
		return a, nil
	}
	// Single sign-on set up in Goliash (Settings → Single sign-on). A provider that does not answer leaves the other
	// ways of signing in working; an admin sees why on the settings page.
	if ws, err := db.ListWorkspaces(ctx); err == nil && len(ws) > 0 {
		if v, err := db.GetSSO(ctx, ws[0].OrgID); err == nil {
			if err := a.ApplySSO(ctx, v); err != nil {
				log.Error("single sign-on not enabled", "issuer", v.Issuer, "err", err)
			} else {
				log.Info("oidc sign-in enabled", "issuer", v.Issuer, "from", "settings")
			}
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
	}
	return a, nil
}

func userCreate(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("user create")
	email := fs.String("email", "", "e-mail address")
	role := fs.String("role", store.RoleViewer, "owner or admin (whole organization), member or viewer (the -workspace)")
	name := fs.String("name", "", "display name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *email == "" || store.RoleRank(*role) == 0 {
		return errors.New("-email and a valid -role are required")
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	u, err := db.CreateUser(ctx, ws.OrgID, *email, *name, *role)
	if err != nil {
		return err
	}
	if !store.OrgWide(u.Role) {
		if err := db.SetMembership(ctx, u.ID, ws.ID, u.Role); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(out, "%s may open workspace %s; grant more with goliash user grant\n", u.Email, ws.Slug)
	}
	cliAudit(ctx, db, ws, "user.create", "user", u.Email, "role", u.Role)
	_, _ = fmt.Fprintf(out, "user %s created with role %s\n", u.Email, u.Role)
	return nil
}

func userGrant(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("user grant")
	email := fs.String("email", "", "e-mail address of an existing user")
	role := fs.String("role", store.RoleViewer, "viewer, member, admin, or none to take access away")
	if err := fs.Parse(args); err != nil {
		return err
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	u, err := db.GetUserByEmail(ctx, ws.OrgID, *email)
	if err != nil {
		return fmt.Errorf("user %q: %w", *email, err)
	}
	if store.OrgWide(u.Role) {
		return fmt.Errorf("%s is %s of the organization and already reaches every workspace", u.Email, u.Role)
	}
	switch *role {
	case store.RoleViewer, store.RoleMember, store.RoleAdmin:
		err = db.SetMembership(ctx, u.ID, ws.ID, *role)
	case "none":
		err = db.RemoveMembership(ctx, u.ID, ws.ID)
	default:
		return errors.New("-role must be viewer, member, admin or none")
	}
	if err != nil {
		return err
	}
	cliAudit(ctx, db, ws, "user.role", "user", u.Email, "to", *role, "workspace", ws.Slug)
	_, _ = fmt.Fprintf(out, "%s: %s in %s\n", u.Email, *role, ws.Slug)
	return nil
}

func workspaceCreate(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("workspace create")
	name := fs.String("name", "", "display name, e.g. Client A")
	slug := fs.String("slug", "", "short id, e.g. client-a")
	envs := fs.Bool("envs", false, "also create dev, staging and prod")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" || *slug == "" {
		return errors.New("-name and -slug are required")
	}
	db, def, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	ws, err := db.CreateWorkspace(ctx, def.OrgID, *name, strings.ToLower(*slug))
	if err != nil {
		return err
	}
	if *envs {
		for i, env := range []string{"dev", "staging", "prod"} {
			if _, err := db.CreateEnvironment(ctx, ws.Scope(), env, (i+1)*10); err != nil {
				return err
			}
		}
	}
	_ = db.Audit(ctx, store.AuditEntry{
		OrgID: ws.OrgID, Actor: "cli", Action: "workspace.create",
		Details: map[string]string{"workspace": ws.Slug, "name": ws.Name},
	})
	_, _ = fmt.Fprintf(out, "workspace %s created; use -workspace %s with other commands\n", ws.Name, ws.Slug)
	return nil
}

func workspaceList(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("workspace list")
	if err := fs.Parse(args); err != nil {
		return err
	}
	db, def, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	all, err := db.ListOrgWorkspaces(ctx, def.OrgID)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	_, _ = fmt.Fprintln(tw, "SLUG\tNAME\tTARGETS\tSERVICES\tMEMBERS")
	for _, w := range all {
		c, err := db.CountWorkspace(ctx, w.ID)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%d\n", w.Slug, w.Name, c.Targets, c.Services, c.Members)
	}
	return tw.Flush()
}

// userTwoFactor turns someone's two-factor sign-in off and signs them out everywhere.
func userTwoFactor(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("user 2fa")
	email := fs.String("email", "", "e-mail address of the user")
	reset := fs.Bool("reset", false, "turn two-factor sign-in off")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *email == "" || !*reset {
		return errors.New("-email and -reset are required")
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	u, err := db.GetUserByEmail(ctx, ws.OrgID, *email)
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("no user %s", *email)
	}
	if err != nil {
		return err
	}
	if err := db.DisableTOTP(ctx, u.ID); err != nil {
		return err
	}
	if _, err := db.DeleteUserSessions(ctx, u.ID, ""); err != nil {
		return err
	}
	cliAudit(ctx, db, ws, "user.2fa_reset", "user", u.Email)
	_, _ = fmt.Fprintf(out, "two-factor sign-in of %s is off; every device signed out\n", u.Email)
	return nil
}

// userPassword sets or removes a user's password and signs them out everywhere.
// It asks for the password on a terminal, else reads one line from stdin.
func userPassword(ctx context.Context, args []string, in *os.File, out io.Writer) error {
	fs, dsn := newFlags("user password")
	email := fs.String("email", "", "e-mail address of the user")
	remove := fs.Bool("remove", false, "remove the password (they sign in with a link or single sign-on)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *email == "" {
		return errors.New("-email is required")
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	u, err := db.GetUserByEmail(ctx, ws.OrgID, *email)
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("no user %s; create one with goliash user create", *email)
	}
	if err != nil {
		return err
	}
	if *remove {
		if err := db.SetUserPassword(ctx, u.ID, "", ""); err != nil {
			return err
		}
		cliAudit(ctx, db, ws, "user.password_remove", "user", u.Email)
		_, _ = fmt.Fprintf(out, "password of %s removed; every device signed out\n", u.Email)
		return nil
	}
	password, err := readPassword(in, out)
	if err != nil {
		return err
	}
	if err := auth.CheckPassword(password, u.Email); err != nil {
		return err
	}
	if err := db.SetUserPassword(ctx, u.ID, auth.HashPassword(password), ""); err != nil {
		return err
	}
	cliAudit(ctx, db, ws, "user.password_set", "user", u.Email)
	_, _ = fmt.Fprintf(out, "password of %s set; every device signed out\n", u.Email)
	return nil
}

func readPassword(in *os.File, out io.Writer) (string, error) {
	if !term.IsTerminal(int(in.Fd())) { //nolint:gosec // a file descriptor fits in int
		line, err := bufio.NewReader(in).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	_, _ = fmt.Fprint(out, "New password: ")
	first, err := term.ReadPassword(int(in.Fd())) //nolint:gosec // a file descriptor fits in int
	_, _ = fmt.Fprintln(out)
	if err != nil {
		return "", err
	}
	_, _ = fmt.Fprint(out, "Repeat it: ")
	second, err := term.ReadPassword(int(in.Fd())) //nolint:gosec // a file descriptor fits in int
	_, _ = fmt.Fprintln(out)
	if err != nil {
		return "", err
	}
	if string(first) != string(second) {
		return "", errors.New("the two passwords differ")
	}
	return string(first), nil
}

func loginLink(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("login-link")
	email := fs.String("email", "", "e-mail address of the user")
	publicURL := fs.String("public-url", envOr("GOLIASH_PUBLIC_URL", "http://localhost:8080"), "server URL (env GOLIASH_PUBLIC_URL)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *email == "" {
		return errors.New("-email is required")
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	u, err := db.GetUserByEmail(ctx, ws.OrgID, *email)
	if errors.Is(err, store.ErrNotFound) {
		n, cerr := db.CountUsers(ctx, ws.OrgID)
		if cerr != nil {
			return cerr
		}
		if n > 0 {
			return fmt.Errorf("no user %s; create one with goliash user create", *email)
		}
		if u, err = db.CreateUser(ctx, ws.OrgID, *email, "", store.RoleOwner); err == nil {
			_, _ = fmt.Fprintf(out, "first user %s created as owner\n", u.Email)
		}
	}
	if err != nil {
		return err
	}
	a, err := auth.New(db, slog.New(slog.NewTextHandler(io.Discard, nil)), *publicURL, nil)
	if err != nil {
		return err
	}
	link, err := a.LoginLink(ctx, u)
	if err != nil {
		return err
	}
	cliAudit(ctx, db, ws, "user.login_link", "user", u.Email)
	_, _ = fmt.Fprintf(out, "Sign-in link for %s (works once, expires in 15 minutes):\n%s\n", u.Email, link)
	return nil
}

func tokenCreate(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("token create")
	name := fs.String("name", "", "what the token is for, e.g. prometheus")
	role := fs.String("role", store.RoleViewer, "viewer reads; member also acknowledges")
	expires := fs.String("expires", "", "lifetime, e.g. 90d or 720h (default: never)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" {
		return errors.New("-name is required")
	}
	if *role != store.RoleViewer && *role != store.RoleMember {
		return errors.New("-role must be viewer or member")
	}
	t := store.APIToken{Name: *name, Role: *role, CreatedBy: "cli"}
	if *expires != "" {
		d, err := parseLifetime(*expires)
		if err != nil {
			return err
		}
		t.ExpiresAt = time.Now().Add(d)
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	token, hash := tokens.New(tokens.API)
	if _, err := db.CreateAPIToken(ctx, ws.Scope(), t, hash); err != nil {
		return err
	}
	exp := "never"
	if !t.ExpiresAt.IsZero() {
		exp = t.ExpiresAt.UTC().Format(time.DateOnly)
	}
	cliAudit(ctx, db, ws, "api_token.create", "token", *name, "role", *role, "expires", exp)
	_, _ = fmt.Fprintf(out, "API token %s (%s, expires %s; shown once):\n%s\n", *name, *role, exp, token)
	return nil
}

// parseLifetime reads a duration with an optional day unit: 90d, 36h, 1d12h.
func parseLifetime(s string) (time.Duration, error) {
	var days int
	if i := strings.Index(s, "d"); i > 0 {
		n, err := strconv.Atoi(s[:i])
		if err != nil {
			return 0, fmt.Errorf("bad lifetime %q", s)
		}
		days, s = n, s[i+1:]
	}
	var rest time.Duration
	if s != "" {
		var err error
		if rest, err = time.ParseDuration(s); err != nil {
			return 0, fmt.Errorf("bad lifetime %q: use e.g. 90d or 720h", s)
		}
	}
	d := time.Duration(days)*24*time.Hour + rest
	if d <= 0 || d > 10*365*24*time.Hour {
		return 0, errors.New("the lifetime must be between a moment and ten years")
	}
	return d, nil
}

func tokenList(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("token list")
	if err := fs.Parse(args); err != nil {
		return err
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	toks, err := db.ListAPITokens(ctx, ws.Scope())
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "NAME\tROLE\tCREATED\tBY\tLAST USED\tEXPIRES")
	day := func(t time.Time, zero string) string {
		if t.IsZero() {
			return zero
		}
		return t.UTC().Format(time.DateOnly)
	}
	now := time.Now()
	for _, t := range toks {
		exp := day(t.ExpiresAt, "never")
		if t.Expired(now) {
			exp += " (expired)"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", t.Name, t.Role, day(t.CreatedAt, ""), t.CreatedBy, day(t.LastUsed, "never"), exp)
	}
	return tw.Flush()
}

func tokenRevoke(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("token revoke")
	name := fs.String("name", "", "name of the token")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" {
		return errors.New("-name is required")
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	toks, err := db.ListAPITokens(ctx, ws.Scope())
	if err != nil {
		return err
	}
	var match []store.APIToken
	for _, t := range toks {
		if t.Name == *name {
			match = append(match, t)
		}
	}
	switch len(match) {
	case 0:
		return fmt.Errorf("no API token %s in workspace %s", *name, ws.Slug)
	case 1:
	default:
		return fmt.Errorf("%d tokens are named %s; revoke them on the Users page", len(match), *name)
	}
	if err := db.RevokeAPIToken(ctx, ws.Scope(), match[0].ID); err != nil {
		return err
	}
	cliAudit(ctx, db, ws, "api_token.revoke", "token", *name)
	_, _ = fmt.Fprintf(out, "API token %s revoked\n", *name)
	return nil
}

// housekeeping deletes data nothing reads any more, hourly.
// Notification channels between servers sharing a PostgreSQL database.
const (
	channelChanged  = "goliash_changed"  // payload: workspace ID; browsers reload parts
	channelSnapshot = "goliash_snapshot" // a snapshot arrived; the leader processes it
)

func housekeeping(ctx context.Context, db *store.Store, log *slog.Logger, keep int) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		r, err := db.Housekeep(ctx, keep)
		switch {
		case err != nil && ctx.Err() == nil:
			log.Error("housekeeping failed", "err", err)
		case r != (store.HousekeepingResult{}):
			log.Info("housekeeping", "snapshots", r.Snapshots, "notifications", r.Notifications,
				"sessions", r.Sessions, "login_tokens", r.LoginTokens, "osv", r.OSV, "sboms", r.SBOMs)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// healthcheck calls /healthz on the local listen port; distroless images have no curl.
func healthcheck(ctx context.Context) error {
	listen := envOr("GOLIASH_LISTEN", ":8080")
	host, port, ok := strings.Cut(listen, ":")
	if !ok {
		return fmt.Errorf("cannot read port from GOLIASH_LISTEN=%q", listen)
	}
	if host == "" || host == "0.0.0.0" {
		host = "127.0.0.1"
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+host+":"+port+"/healthz", nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("/healthz answered %d", resp.StatusCode)
	}
	return nil
}

// localURL is the address a server listening on listen is opened at from this machine: the port it took, on
// localhost unless it listens on one address that is not the loopback.
func localURL(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" {
		return "http://localhost:8080"
	}
	switch host {
	case "", "0.0.0.0", "::", "127.0.0.1", "::1":
		host = "localhost"
	}
	return "http://" + net.JoinHostPort(host, port)
}

// tryCmd runs a throwaway server with example data and prints a link that signs
// you in: one command to see Goliash. Everything is gone when it stops.
func tryCmd(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("try", flag.ContinueOnError)
	listen := fs.String("listen", ":8080", "HTTP listen address")
	publicURL := fs.String("public-url", "", "URL you open it at (default: http://localhost and the port it listens on)")
	public := fs.Bool("public", false, "a public demo: every visitor is signed in as a read-only viewer")
	reset := fs.Duration("reset", 0, "stop after this long (e.g. 1h), so a restart brings fresh data")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *publicURL == "" {
		*publicURL = localURL(*listen)
	}
	dir, err := os.MkdirTemp("", "goliash-try-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	// A throwaway server: its new key and web push setup are nothing to report.
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer slog.SetDefault(prev)
	if os.Getenv("GOLIASH_PUSH_SUBJECT") == "" {
		_ = os.Setenv("GOLIASH_PUSH_SUBJECT", "mailto:try@example.com")
	}
	dsn := filepath.Join(dir, "goliash.db")
	db, ws, err := openDefault(ctx, dsn)
	if err != nil {
		return err
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := demo.Seed(ctx, db, ws, quiet); err != nil {
		_ = db.Close()
		return err
	}
	u, err := db.CreateUser(ctx, ws.OrgID, "you@example.com", "You", store.RoleOwner)
	if err != nil {
		_ = db.Close()
		return err
	}
	if *public {
		viewer, err := db.CreateUser(ctx, ws.OrgID, "demo@goliash.dev", "Demo visitor", store.RoleViewer)
		if err == nil {
			err = db.SetMembership(ctx, viewer.ID, ws.ID, store.RoleViewer)
		}
		if err != nil {
			_ = db.Close()
			return err
		}
	}
	a, err := auth.New(db, quiet, *publicURL, nil)
	if err != nil {
		_ = db.Close()
		return err
	}
	link, err := a.LoginLink(ctx, u)
	_ = db.Close()
	if err != nil {
		return err
	}
	serveArgs := []string{"-database", dsn, "-listen", *listen, "-public-url", *publicURL, "-log-level", "warn", "-demo-pulls"}
	if *public {
		serveArgs = append(serveArgs, "-demo-user", "demo@goliash.dev")
	}
	if *reset > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *reset)
		defer cancel()
	}
	go func() {
		// After the server's own start-up lines, so the link is what one sees last.
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
			if *public {
				_, _ = fmt.Fprintf(out, "\n  Public demo at %s: visitors are signed in as a read-only viewer.\n"+
					"  Operator sign-in as owner (works once, for 15 minutes): %s\n\n", *publicURL, link)
				return
			}
			_, _ = fmt.Fprintf(out, "\n  Goliash is running with three weeks of example data.\n\n  Open %s\n\n"+
				"  (signs you in; works once, for 15 minutes). Stop with Ctrl-C: nothing is kept.\n"+
				"  To run it for real: https://goliash.dev/getting-started/\n\n", link)
		}
	}()
	return serve(ctx, serveArgs)
}

func demoCmd(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("demo")
	if err := fs.Parse(args); err != nil {
		return err
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	if err := demo.Seed(ctx, db, ws, slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(out, "Demo data added: 4 demo-* targets in dev, staging and prod, 7 services, three weeks of history.")
	return nil
}

// cliAudit records a change made from the command line.
func cliAudit(ctx context.Context, db *store.Store, ws store.Workspace, action string, kv ...string) {
	details := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		details[kv[i]] = kv[i+1]
	}
	if err := db.Audit(ctx, store.AuditEntry{OrgID: ws.OrgID, WorkspaceID: ws.ID, Actor: "cli", Action: action, Details: details}); err != nil {
		slog.Warn("audit log write failed", "err", err)
	}
}

// senders are the notification senders: every channel type, web push included.
func senders(db *store.Store, publicURL string) map[string]notifier.Sender {
	hc := netguard.Client(30 * time.Second) // channel addresses are typed in: not the server itself, nor its cloud's metadata
	out := notifier.DefaultSenders(hc, smtpFromEnv())
	subject := pushSubject(publicURL)
	if subject == "" {
		slog.Warn("web push reaches no Apple device (iPhone, iPad, Safari): set GOLIASH_PUBLIC_URL to the server's https address or GOLIASH_PUSH_SUBJECT to mailto:you@example.com")
	}
	out["push"] = notifier.WebPush{Store: db, HTTP: hc, Subject: subject}
	return out
}

// pushSubject tells push services who sends: GOLIASH_PUSH_SUBJECT, the public URL when
// it is https, else the mail sender. Apple (Safari, iPhone) refuses anything else, such
// as a localhost address; "" when there is nothing usable.
func pushSubject(publicURL string) string {
	if s := os.Getenv("GOLIASH_PUSH_SUBJECT"); s != "" {
		return s
	}
	if u, err := url.Parse(publicURL); err == nil && u.Scheme == "https" && strings.Contains(u.Hostname(), ".") {
		return publicURL
	}
	if from := smtpFromEnv().From; strings.Contains(from, "@") {
		if addr, err := mail.ParseAddress(from); err == nil {
			return "mailto:" + addr.Address
		}
	}
	return ""
}

func smtpFromEnv() notifier.SMTPConfig {
	return notifier.SMTPConfig{
		Addr:     os.Getenv("GOLIASH_SMTP_ADDR"),
		Username: os.Getenv("GOLIASH_SMTP_USERNAME"),
		Password: os.Getenv("GOLIASH_SMTP_PASSWORD"),
		From:     os.Getenv("GOLIASH_SMTP_FROM"),
		TLS:      os.Getenv("GOLIASH_SMTP_TLS"),
	}
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func channelCreate(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("channel create")
	typ := fs.String("type", "", "slack, teams, gchat, discord, telegram, ntfy, grafana, pagerduty, opsgenie, webhook, email, push, inapp, or a tracker: gitlab_issues, github_issues, jira, linear, shortcut")
	name := fs.String("name", "", "channel name")
	url := fs.String("url", "", "webhook URL (Slack, Teams workflow, Google Chat, Discord, webhook), or an ntfy topic URL")
	secret := fs.String("secret", "", "webhook signing secret (HMAC-SHA256)")
	token := fs.String("token", "", "Telegram bot token, Grafana service account token, or ntfy access token")
	chatID := fs.String("chat-id", "", "Telegram chat ID")
	to := fs.String("to", "", "comma-separated e-mail recipients")
	smtpAddr := fs.String("smtp-addr", "", "the e-mail channel's own mail server, host:port (default: GOLIASH_SMTP_ADDR)")
	smtpFrom := fs.String("smtp-from", "", "sender address for -smtp-addr")
	smtpUser := fs.String("smtp-username", "", "user name for -smtp-addr")
	smtpTLS := fs.String("smtp-tls", "", "starttls, tls or none (default: tls on port 465, else starttls)")
	project := fs.String("project", "", "trackers: the default GitLab project (group/name) or Jira project key")
	repo := fs.String("repo", "", "github_issues: the default repository, owner/name")
	team := fs.String("team", "", "linear: the default team (key or name); shortcut: the team's mention name")
	teams := fs.String("teams", "", "trackers: where each team's tickets go, e.g. \"team-payments=acme/payments, team-data=acme/data\"")
	labels := fs.String("labels", "", "trackers: more labels, comma-separated")
	email := fs.String("email", "", "jira (Cloud): the account of the API token")
	issueType := fs.String("issue-type", "", "jira: the issue type (default Task)")
	storyType := fs.String("story-type", "", "shortcut: chore (default), bug or feature")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *token == "" { // trackers: keep the token out of argv, where ps shows it
		*token = os.Getenv("GOLIASH_CHANNEL_TOKEN")
	}
	cfg := map[string]any{}
	set := func(kv ...string) {
		for i := 0; i+1 < len(kv); i += 2 {
			if v := strings.TrimSpace(kv[i+1]); v != "" {
				cfg[kv[i]] = v
			}
		}
	}
	switch *typ {
	case "slack", "webhook", "discord", "ntfy", "teams", "gchat":
		if *url == "" {
			return errors.New("-url is required")
		}
		cfg["url"] = *url
		if *secret != "" && *typ == "webhook" {
			cfg["secret"] = *secret
		}
		if *token != "" && *typ == "ntfy" {
			cfg["token"] = *token
		}
	case "grafana":
		if *url == "" || *token == "" {
			return errors.New("-url (Grafana) and -token (service account token) are required")
		}
		cfg["url"], cfg["token"] = *url, *token
	case "pagerduty":
		if *token == "" {
			return errors.New("-token (or GOLIASH_CHANNEL_TOKEN), a PagerDuty service's integration key (Events API v2), is required")
		}
		cfg["token"] = *token
	case "opsgenie":
		if *token == "" {
			return errors.New("-token (or GOLIASH_CHANNEL_TOKEN), an Opsgenie API integration's key, is required; -url https://api.eu.opsgenie.com for EU accounts")
		}
		set("token", *token, "url", strings.TrimSuffix(*url, "/"))
	case "telegram":
		if *token == "" || *chatID == "" {
			return errors.New("-token and -chat-id are required")
		}
		cfg["bot_token"], cfg["chat_id"] = *token, *chatID
	case "gitlab_issues":
		if *token == "" || !strings.Contains(*project, "/") {
			return errors.New("-token (or GOLIASH_CHANNEL_TOKEN), a token with the api scope, and -project group/name are required; -url for self-managed GitLab")
		}
		set("token", *token, "project", *project, "url", strings.TrimSuffix(*url, "/"), "teams", *teams, "labels", *labels)
	case "github_issues":
		if *token == "" || strings.Count(*repo, "/") != 1 {
			return errors.New("-token (or GOLIASH_CHANNEL_TOKEN) and -repo owner/name are required; -url for GitHub Enterprise's API")
		}
		set("token", *token, "repo", *repo, "url", strings.TrimSuffix(*url, "/"), "teams", *teams, "labels", *labels)
	case "jira":
		if *token == "" || *url == "" || *project == "" {
			return errors.New("-url, -token (or GOLIASH_CHANNEL_TOKEN) and -project (a key) are required; -email for Jira Cloud")
		}
		set("url", strings.TrimSuffix(*url, "/"), "token", *token, "project", strings.ToUpper(*project), "email", *email,
			"teams", *teams, "issue_type", *issueType, "labels", *labels)
	case "linear":
		if *token == "" || *team == "" {
			return errors.New("-token (or GOLIASH_CHANNEL_TOKEN), a Linear API key, and -team are required")
		}
		set("token", *token, "team", *team, "teams", *teams)
	case "shortcut":
		if *token == "" {
			return errors.New("-token (or GOLIASH_CHANNEL_TOKEN) is required")
		}
		set("token", *token, "team", *team, "teams", *teams, "story_type", *storyType, "labels", *labels)
	case "push", "inapp":
		// Browsers subscribe from the Notifications page; inapp only feeds the bell.
	case "email":
		if *to == "" {
			return errors.New("-to is required")
		}
		cfg["to"] = splitList(*to)
		if *smtpAddr != "" {
			if *smtpFrom == "" {
				return errors.New("-smtp-from is required with -smtp-addr")
			}
			cfg["smtp_addr"], cfg["smtp_from"] = *smtpAddr, *smtpFrom
			if *smtpUser != "" {
				// The password comes from the environment, not argv (visible in ps).
				cfg["smtp_username"], cfg["smtp_password"] = *smtpUser, os.Getenv("GOLIASH_CHANNEL_SMTP_PASSWORD")
			}
			if *smtpTLS != "" {
				cfg["smtp_tls"] = *smtpTLS
			}
		}
	default:
		return errors.New("-type must be slack, teams, gchat, discord, telegram, ntfy, grafana, pagerduty, opsgenie, webhook, email, push, inapp, gitlab_issues, github_issues, jira, linear or shortcut")
	}
	if *name == "" {
		return errors.New("-name is required")
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	raw, _ := json.Marshal(cfg)
	ch, err := db.CreateChannel(ctx, store.Channel{Scope: ws.Scope(), Type: *typ, Name: *name, Config: raw})
	if err != nil {
		return err
	}
	cliAudit(ctx, db, ws, "channel.create", "channel", ch.Name, "type", ch.Type)
	_, _ = fmt.Fprintf(out, "channel %s created (%s)\n", ch.Name, ch.ID)
	return nil
}

func channelTest(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("channel test")
	name := fs.String("name", "", "channel name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	ch, err := db.GetChannelByName(ctx, ws.Scope(), *name)
	if err != nil {
		return fmt.Errorf("channel %q: %w", *name, err)
	}
	n := notifier.New(db, slog.New(slog.NewTextHandler(io.Discard, nil)), senders(db, envOr("GOLIASH_PUBLIC_URL", "")))
	if err := n.SendTest(ctx, ch, ws.Name); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "test notification sent to %s\n", ch.Name)
	return nil
}

func notifyCreate(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("notify create")
	channel := fs.String("channel", "", "channel name")
	events := fs.String("events", "", "comma-separated event types (empty: all events), e.g. new_release,drift_detected,agent_stale; updates_plan for the upgrade plan, posture_report for the security posture report, security_brief for the security brief, delivery_brief for the deploys brief")
	mode := fs.String("mode", "instant", "instant, daily or weekly")
	services := fs.String("services", "", "only these services")
	owners := fs.String("owners", "", "only services of these owners")
	apps := fs.String("apps", "", "only services in these applications")
	envs := fs.String("envs", "", "only these environments")
	production := fs.Bool("production", false, "only the last environment (production), whatever it is called")
	where := fs.String("where", "", "only what runs there, e.g. \"region:eu-central-1 account:123456789012\"")
	minJump := fs.String("min-jump", "", "new releases: smallest jump to report (patch, minor, major)")
	digestHour := fs.Int("digest-hour", 8, "hour digests go out, in -timezone")
	timezone := fs.String("timezone", "", "IANA time zone for -digest-hour and -quiet, e.g. Europe/Bratislava (default UTC)")
	quiet := fs.String("quiet", "", "instant rules: hold notifications in these hours and send them together after, e.g. 22-7")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *mode != "instant" && *mode != "daily" && *mode != "weekly" {
		return errors.New("-mode must be instant, daily or weekly")
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	ch, err := db.GetChannelByName(ctx, ws.Scope(), *channel)
	if err != nil {
		return fmt.Errorf("channel %q: %w", *channel, err)
	}
	f := notifier.Filter{
		Services: splitList(*services), Owners: splitList(*owners), Environments: splitList(*envs), Production: *production,
		Apps: splitList(*apps), MinJump: versions.Jump(*minJump), DigestHour: digestHour, Timezone: *timezone,
	}
	w, rest := versions.SplitWhere(*where)
	if rest = strings.TrimSpace(rest); rest != "" {
		return fmt.Errorf("-where takes words like region:eu-central-1, not %q", rest)
	}
	f.Where = w
	if *timezone != "" {
		if _, err := time.LoadLocation(*timezone); err != nil {
			return fmt.Errorf("-timezone: %w", err)
		}
	}
	if *quiet != "" {
		a, b, ok := strings.Cut(*quiet, "-")
		from, errA := strconv.Atoi(strings.TrimSpace(a))
		to, errB := strconv.Atoi(strings.TrimSpace(b))
		if !ok || errA != nil || errB != nil || from < 0 || from > 23 || to < 0 || to > 23 || from == to {
			return errors.New("-quiet takes two hours, such as 22-7")
		}
		f.QuietFrom, f.QuietTo = &from, &to
	}
	raw, _ := json.Marshal(f)
	r, err := db.CreateRule(ctx, store.Rule{Scope: ws.Scope(), ChannelID: ch.ID, EventTypes: splitList(*events), Filter: raw, Mode: *mode})
	if err != nil {
		return err
	}
	cliAudit(ctx, db, ws, "notification_rule.create", "channel", ch.Name, "mode", r.Mode)
	_, _ = fmt.Fprintf(out, "notification rule %s created: %s → %s (%s)\n", r.ID, strings.Join(r.EventTypes, ","), ch.Name, r.Mode)
	return nil
}

func ackCmd(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("ack")
	service := fs.String("service", "", "service name")
	kind := fs.String("kind", "release", "release or drift")
	untilVersion := fs.String("until-version", "", "quiet until this version (e.g. 2.1.0)")
	forDur := fs.Duration("for", 0, "quiet for this long (e.g. 336h for 14 days)")
	envName := fs.String("env", "", "only this environment (drift)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *untilVersion == "" && *forDur == 0 {
		return errors.New("-until-version or -for is required")
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	svc, err := db.GetServiceByName(ctx, ws.Scope(), *service)
	if err != nil {
		return fmt.Errorf("service %q: %w", *service, err)
	}
	a := store.Ack{Scope: ws.Scope(), ServiceID: svc.ID, Kind: *kind, UntilVersion: *untilVersion, CreatedBy: "cli"}
	if *forDur > 0 {
		a.UntilAt = time.Now().Add(*forDur)
	}
	if *envName != "" {
		e, err := db.GetEnvironmentByName(ctx, ws.Scope(), *envName)
		if err != nil {
			return fmt.Errorf("environment %q: %w", *envName, err)
		}
		a.EnvironmentID = e.ID
	}
	if _, err := db.CreateAck(ctx, a); err != nil {
		return err
	}
	cliAudit(ctx, db, ws, "ack.create", "service", svc.Name, "kind", *kind)
	_, _ = fmt.Fprintf(out, "acknowledged %s %s\n", svc.Name, *kind)
	return nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func promotionsCmd(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("promotions")
	if err := fs.Parse(args); err != nil {
		return err
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	o, err := versions.LoadOverview(ctx, db, ws.Scope())
	if err != nil {
		return err
	}
	list, err := versions.Promotions(ctx, db, ws.Scope(), o)
	if err != nil {
		return err
	}
	if err := versions.AddVulnDeltas(ctx, db, ws.Scope(), list); err != nil {
		return err
	}
	if len(list) == 0 {
		_, _ = fmt.Fprintln(out, "Nothing waits: every environment runs what the one before it runs.")
		return nil
	}
	tw := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	_, _ = fmt.Fprintln(tw, "SERVICE\tPROMOTE\tFROM → TO\tWAITING\tVULNERABILITIES\tRELEASES")
	for _, p := range list {
		var rel []string
		for _, r := range p.Releases {
			rel = append(rel, r.Version)
		}
		vulns := "-"
		if p.Vulns.Known {
			vulns = fmt.Sprintf("%d fixed, %d new", len(p.Vulns.Fixed), len(p.Vulns.New))
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s → %s\t%s → %s\t%s\t%s\t%s\n", p.Service.Name, p.Running, p.Version, p.From.Name, p.To.Name,
			time.Since(p.Since).Round(time.Hour), vulns, strings.Join(rel, ", "))
	}
	return tw.Flush()
}

func deliveryCmd(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("delivery")
	window := fs.Duration("window", 30*24*time.Hour, "look back this long")
	if err := fs.Parse(args); err != nil {
		return err
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	o, err := versions.LoadOverview(ctx, db, ws.Scope())
	if err != nil {
		return err
	}
	stats, err := versions.DeliveryStats(ctx, db, ws.Scope(), o, *window, time.Now())
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	header := []string{"SERVICE"}
	for _, e := range o.Matrix.Environments {
		header = append(header, strings.ToUpper(e.Name)+" DEPLOYS")
	}
	for i := 1; i < len(o.Matrix.Environments); i++ {
		header = append(header, strings.ToUpper(o.Matrix.Environments[i-1].Name+"→"+o.Matrix.Environments[i].Name))
	}
	_, _ = fmt.Fprintln(tw, strings.Join(header, "\t"))
	for _, d := range stats {
		cols := []string{d.Service.Name}
		for _, e := range d.Envs {
			c := strconv.Itoa(e.Deploys)
			if e.Rollbacks > 0 {
				c += fmt.Sprintf(" (%d rolled back)", e.Rollbacks)
			}
			cols = append(cols, c)
		}
		for _, lt := range d.LeadTimes {
			if lt.Samples == 0 {
				cols = append(cols, "-")
			} else {
				cols = append(cols, versions.HumanDuration(lt.Median))
			}
		}
		_, _ = fmt.Fprintln(tw, strings.Join(cols, "\t"))
	}
	return tw.Flush()
}

func inventoryCmd(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("inventory")
	asOf := fs.String("at", "", "what ran at this time (UTC), e.g. 2026-09-12T14:00")
	asCSV := fs.Bool("csv", false, "write CSV (same as -format csv)")
	format := fs.String("format", "table", "table, csv or cyclonedx (a CycloneDX 1.6 SBOM with the packages of each image's SBOM)")
	envName := fs.String("environment", "", "only what runs in this environment")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *asCSV {
		*format = "csv"
	}
	switch *format {
	case "table", "csv", "cyclonedx":
	default:
		return fmt.Errorf("unknown -format %q: table, csv or cyclonedx", *format)
	}
	var at *time.Time
	if *asOf != "" {
		t, err := api.ParseAt(*asOf)
		if err != nil {
			return err
		}
		at = &t
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	items, err := versions.Inventory(ctx, db, ws.Scope(), at)
	if err != nil {
		return err
	}
	if *envName != "" {
		if _, err := db.GetEnvironmentByName(ctx, ws.Scope(), *envName); err != nil {
			return fmt.Errorf("no environment %q", *envName)
		}
		kept := items[:0]
		for _, i := range items {
			if i.Environment == *envName {
				kept = append(kept, i)
			}
		}
		items = kept
	}
	if *format == "cyclonedx" {
		sboms, err := db.ListImageSBOMs(ctx, ws.Scope())
		if err != nil {
			return err
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(versions.InventoryBOM(items, sboms, ws.Name, buildinfo.Version, at, time.Now()))
	}
	if *format == "csv" {
		cw := csv.NewWriter(out)
		_ = cw.Write([]string{"environment", "target", "platform", "service", "namespace", "workload", "kind", "container", "image", "tag", "digest", "running", "first_seen"})
		for _, i := range items {
			_ = cw.Write([]string{
				i.Environment, i.Target, i.Platform, i.Service, i.Namespace, i.Workload, i.Kind, i.Container,
				i.Image, i.Tag, i.Digest, strconv.Itoa(i.Running), i.FirstSeen.UTC().Format(time.RFC3339),
			})
		}
		cw.Flush()
		return cw.Error()
	}
	tw := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ENV\tTARGET\tSERVICE\tWORKLOAD\tCONTAINER\tIMAGE\tRUNNING")
	for _, i := range items {
		svc := i.Service
		if svc == "" {
			svc = "-"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%d\n", i.Environment, i.Target, svc, i.Workload, i.Container, i.Image, i.Running)
	}
	return tw.Flush()
}

func hygieneCmd(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("hygiene")
	team := fs.String("team", "", "only the images of services this team owns")
	if err := fs.Parse(args); err != nil {
		return err
	}
	versions.SetAllowedRegistries(splitList(os.Getenv("GOLIASH_ALLOWED_REGISTRIES")))
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	versions.SetSharedEOL(versions.NewEOL())
	if err := versions.WarmEOL(ctx, db, ws.Scope()); err != nil { // operating systems and Go past their end of life
		_, _ = fmt.Fprintln(os.Stderr, "goliash: "+err.Error()+"; leaving out what is past its end of life")
	}
	findings, err := versions.LoadHygiene(ctx, db, ws.Scope())
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	_, _ = fmt.Fprintln(tw, "SEVERITY\tKIND\tIMAGE\tDETAIL\tWHERE")
	for _, f := range findings {
		if *team != "" && !slices.Contains(f.Teams, *team) {
			continue
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", f.Severity, f.Kind, f.Image, f.Detail, strings.Join(f.Where, "; "))
	}
	return tw.Flush()
}

// loopbackURL is how the server reaches its own REST API (for the MCP endpoint).
func loopbackURL(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "http://127.0.0.1:8080"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port)
}

func mcpCmd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	server := fs.String("server", defaultServer(), "Goliash server URL (env GOLIASH_URL; default: the one signed in to)")
	token := fs.String("token", os.Getenv("GOLIASH_TOKEN"), "API token, glsh_api_… (env GOLIASH_TOKEN; default: goliash login's)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	tok := tokenFor(*server, *token)
	if tok == nil {
		return errors.New("sign in first: goliash login " + *server + " (or set GOLIASH_TOKEN)")
	}
	return mcpserver.NewServer(&mcpserver.Client{BaseURL: *server, TokenFunc: tok}).Run(ctx, &mcp.StdioTransport{})
}

// askCmd asks the server's Goli a question with an API token and prints the answer as it is written; what Goli
// looks at goes to stderr, so the answer alone can be piped. With -i it keeps asking: each line read is a question,
// with the conversation so far, until an empty line or the end of the input.
func askCmd(ctx context.Context, args []string, in io.Reader, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("ask", flag.ContinueOnError)
	server := fs.String("server", defaultServer(), "Goliash server URL (env GOLIASH_URL; default: the one signed in to)")
	token := fs.String("token", os.Getenv("GOLIASH_TOKEN"), "API token, glsh_api_… (env GOLIASH_TOKEN; default: goliash login's)")
	chat := fs.Bool("i", false, "a conversation: ask, then ask on, until an empty line or Ctrl-D")
	if err := fs.Parse(args); err != nil {
		return err
	}
	question := strings.TrimSpace(strings.Join(fs.Args(), " "))
	if question == "" && !*chat {
		return errors.New(`ask something: goliash ask "what changed in prod in the last two hours?" (or goliash ask -i)`)
	}
	tok := tokenFor(*server, *token)
	if tok == nil {
		return errors.New("sign in first: goliash login " + *server + " (or set GOLIASH_TOKEN)")
	}
	ask := func(history []map[string]string) (string, error) {
		t, err := tok(ctx)
		if err != nil {
			return "", err
		}
		return askGoli(ctx, *server, t, history, out, errOut)
	}
	if !*chat {
		_, err := ask([]map[string]string{{"role": "user", "text": question}})
		return err
	}
	var history []map[string]string
	lines := bufio.NewScanner(in)
	for {
		if question == "" {
			_, _ = io.WriteString(errOut, "goli> ")
			if !lines.Scan() {
				_, _ = fmt.Fprintln(errOut)
				return lines.Err()
			}
			if question = strings.TrimSpace(lines.Text()); question == "" {
				return nil
			}
		}
		history = append(history, map[string]string{"role": "user", "text": question})
		answer, err := ask(history)
		if err != nil {
			_, _ = fmt.Fprintln(errOut, "goli:", err)
			history = history[:len(history)-1]
		} else {
			history = append(history, map[string]string{"role": "assistant", "text": answer})
		}
		_, _ = fmt.Fprintln(out)
		question = ""
	}
}

// askGoli asks once with the conversation so far, streaming the answer to out, and returns it.
func askGoli(ctx context.Context, server, token string, history []map[string]string, out, errOut io.Writer) (string, error) {
	body, _ := json.Marshal(map[string]any{"history": history})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(server, "/")+"/goli/ask", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return "", errors.New("the server has Goli off: it needs an AI model (see https://goliash.dev/guide/goli/)")
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("goliash answered %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	looked := map[string]bool{}
	var answer strings.Builder
	for sc.Scan() {
		data, ok := strings.CutPrefix(sc.Text(), "data: ")
		if !ok {
			continue
		}
		var ev struct{ Type, Text, Tool string }
		if json.Unmarshal([]byte(data), &ev) != nil {
			continue
		}
		switch ev.Type {
		case "text":
			answer.WriteString(ev.Text)
			_, _ = io.WriteString(out, ev.Text)
		case "tool":
			if !looked[ev.Tool] {
				looked[ev.Tool] = true
				_, _ = fmt.Fprintf(errOut, "· looking at %s\n", ev.Tool)
			}
		case "error":
			_, _ = fmt.Fprintln(out)
			return answer.String(), errors.New(ev.Text)
		case "done":
			_, _ = fmt.Fprintln(out)
			return answer.String(), nil
		}
	}
	if err := sc.Err(); err != nil {
		return answer.String(), err
	}
	return answer.String(), errors.New("the answer ended early")
}

// newLogger logs as text (people) or JSON (log collectors such as Loki or Elasticsearch).
func newLogger(format string, level slog.Level) (*slog.Logger, error) {
	opts := &slog.HandlerOptions{Level: level}
	switch format {
	case "", "text":
		return slog.New(slog.NewTextHandler(os.Stderr, opts)), nil
	case "json":
		return slog.New(slog.NewJSONHandler(os.Stderr, opts)), nil
	}
	return nil, fmt.Errorf("log format %q: use text or json", format)
}

func envInt(key string, fallback int) int {
	if n, err := strconv.Atoi(os.Getenv(key)); err == nil {
		return n
	}
	return fallback
}

func envDuration(key string, fallback time.Duration) time.Duration {
	if d, err := time.ParseDuration(os.Getenv(key)); err == nil {
		return d
	}
	return fallback
}

// backupTo writes goliash-<time>.db into dir and copies the secret key file next to
// it, so channel secrets can be read after a restore. It returns the backup's path.
func backupTo(ctx context.Context, db *store.Store, dsn, dir string, now time.Time) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil { //nolint:gosec // the operator names the backup directory
		return "", err
	}
	path := filepath.Join(dir, "goliash-"+now.UTC().Format("20060102T150405Z")+".db")
	if err := db.Backup(ctx, path); err != nil {
		return "", err
	}
	if os.Getenv("GOLIASH_SECRET_KEY") == "" && os.Getenv("GOLIASH_SECRET_KEY_FILE") == "" {
		key := filepath.Join(filepath.Dir(strings.TrimPrefix(dsn, "sqlite://")), "goliash.key")
		if b, err := os.ReadFile(key); err == nil { //nolint:gosec // next to the operator's database
			if err := os.WriteFile(strings.TrimSuffix(path, ".db")+".key", b, 0o600); err != nil { //nolint:gosec // inside the backup directory
				return path, err
			}
		}
	}
	return path, nil
}

// pruneBackups keeps the newest keep backups in dir.
func pruneBackups(dir string, keep int) error {
	matches, err := filepath.Glob(filepath.Join(dir, "goliash-*.db"))
	if err != nil || len(matches) <= keep {
		return err
	}
	sort.Strings(matches) // names sort by time
	for _, old := range matches[:len(matches)-keep] {
		if err := os.Remove(old); err != nil { //nolint:gosec // a backup this server wrote
			return err
		}
		_ = os.Remove(strings.TrimSuffix(old, ".db") + ".key") //nolint:gosec // its key, beside it
	}
	return nil
}

// backups writes a SQLite backup at start and every day after, keeping keep of them.
func backups(ctx context.Context, db *store.Store, dsn, dir string, keep int, log *slog.Logger) {
	if db.Dialect() != store.SQLite {
		log.Warn("GOLIASH_BACKUP_DIR is for SQLite; back PostgreSQL up with pg_dump")
		return
	}
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()
	for {
		if path, err := backupTo(ctx, db, dsn, dir, time.Now()); err != nil && ctx.Err() == nil {
			log.Error("backup failed", "dir", dir, "err", err)
		} else if err == nil {
			log.Info("backup written", "path", path)
			if err := pruneBackups(dir, keep); err != nil {
				log.Error("removing old backups failed", "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// serviceRename renames a service, or merges it into the one with the new name.
func serviceRename(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("service rename")
	name := fs.String("name", "", "the service's name")
	to := fs.String("to", "", "its new name")
	merge := fs.Bool("merge", false, "if a service has that name, merge into it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" || *to == "" {
		return errors.New("-name and -to are required")
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	svc, err := db.GetServiceByName(ctx, ws.Scope(), *name)
	if err != nil {
		return fmt.Errorf("service %q: %w", *name, err)
	}
	err = db.RenameService(ctx, ws.Scope(), svc.ID, *to)
	if errors.Is(err, store.ErrExists) && *merge {
		into, err := db.GetServiceByName(ctx, ws.Scope(), *to)
		if err != nil {
			return err
		}
		if err := db.MergeService(ctx, ws.Scope(), svc.ID, into.ID); err != nil {
			return err
		}
		cliAudit(ctx, db, ws, "service.merge", "service", *name, "into", *to)
		_, _ = fmt.Fprintf(out, "service %s merged into %s\n", *name, *to)
		return nil
	}
	if errors.Is(err, store.ErrExists) {
		return fmt.Errorf("a service named %s exists; add -merge to join %s with it", *to, *name)
	}
	if err != nil {
		return err
	}
	cliAudit(ctx, db, ws, "service.rename", "service", *name, "to", *to)
	_, _ = fmt.Fprintf(out, "service %s is %s now\n", *name, *to)
	return nil
}

// appRename shows an application under another name; naming an existing one merges.
func appRename(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("app rename")
	from := fs.String("from", "", "the application's name, as its labels give it")
	to := fs.String("to", "", "the name to show it under (an existing application merges); empty: its own name again")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *from == "" {
		return errors.New("-from is required")
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	if err := db.RenameApp(ctx, ws.Scope(), *from, *to); err != nil {
		return err
	}
	cliAudit(ctx, db, ws, "app.rename", "app", *from, "to", *to)
	if *to == "" {
		_, _ = fmt.Fprintf(out, "application %s goes by its own name again\n", *from)
	} else {
		_, _ = fmt.Fprintf(out, "application %s is shown as %s\n", *from, *to)
	}
	return nil
}

// teamRename renames a team on every service it owns.
func teamRename(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("team rename")
	from := fs.String("from", "", "the team's name")
	to := fs.String("to", "", "its new name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *from == "" || *to == "" {
		return errors.New("-from and -to are required")
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	n, err := db.RenameOwner(ctx, ws.Scope(), *from, *to)
	if err != nil {
		return err
	}
	cliAudit(ctx, db, ws, "team.rename", "team", *from, "to", *to)
	_, _ = fmt.Fprintf(out, "team %s is %s now on %d services\n", *from, *to, n)
	return nil
}

// badgesReset makes a new badge key: every badge address handed out stops working.
func badgesReset(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("badges reset")
	if err := fs.Parse(args); err != nil {
		return err
	}
	db, ws, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	if err := db.DeleteServerSecret(ctx, "badges"); err != nil {
		return err
	}
	cliAudit(ctx, db, ws, "badges.reset", "server", "badges")
	_, _ = fmt.Fprintln(out, "badge key reset: badges already shared no longer load; copy new ones from the service pages")
	return nil
}

func backupCmd(ctx context.Context, args []string, out io.Writer) error {
	fs, dsn := newFlags("backup")
	dir := fs.String("out", ".", "directory for the backup")
	if err := fs.Parse(args); err != nil {
		return err
	}
	db, _, err := openDefault(ctx, *dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	path, err := backupTo(ctx, db, *dsn, *dir, time.Now())
	if errors.Is(err, store.ErrBackupUnsupported) {
		return errors.New("PostgreSQL: use pg_dump, e.g. pg_dump -Fc \"$GOLIASH_DATABASE_URL\" > goliash.dump")
	}
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "backup written to %s\n", path)
	return nil
}

// slackFromEnv turns on Goli's /goli command for a Slack app: GOLIASH_SLACK_SIGNING_SECRET checks Slack's
// requests and GOLIASH_SLACK_GOLI_TOKEN is the API token Goli reads with; GOLIASH_SLACK_IN_CHANNEL=true posts
// answers to the channel instead of to the asker alone.
func slackFromEnv(log *slog.Logger) *ui.SlackConfig {
	secret, token := os.Getenv("GOLIASH_SLACK_SIGNING_SECRET"), os.Getenv("GOLIASH_SLACK_GOLI_TOKEN")
	if secret == "" && token == "" {
		return nil
	}
	if secret == "" || token == "" {
		log.Warn("Goli in Slack needs both GOLIASH_SLACK_SIGNING_SECRET and GOLIASH_SLACK_GOLI_TOKEN; it is off")
		return nil
	}
	return &ui.SlackConfig{SigningSecret: secret, Token: token, InChannel: os.Getenv("GOLIASH_SLACK_IN_CHANNEL") == "true"}
}

// gitOpsPulls opens upgrades as pull or merge requests in GitOps repositories: on GitHub with
// GOLIASH_GITOPS_TOKEN (a token that may write contents and pull requests of the deploy repositories;
// GOLIASH_GITOPS_GITHUB_API for GitHub Enterprise), on GitLab with GOLIASH_GITOPS_GITLAB_TOKEN (gitlab.com, or
// GOLIASH_GITLAB_URL), on Gitea or Forgejo with GOLIASH_GITOPS_GITEA_TOKEN and GOLIASH_GITEA_URL.
func gitOpsPulls(demo bool) ui.PullRequester {
	if demo { // the demo data's repositories are made up: show what would be opened, open nothing
		return gitops.Demo{}
	}
	if r := gitOpsRouter(); len(r) > 0 {
		return r
	}
	return nil
}

// gitOpsRouter is a provider for each forge with a GitOps token.
func gitOpsRouter() gitops.Router {
	var r gitops.Router
	if token := os.Getenv("GOLIASH_GITOPS_TOKEN"); token != "" {
		r = append(r, gitops.NewGitHub(token, os.Getenv("GOLIASH_GITOPS_GITHUB_API")))
	}
	if token := os.Getenv("GOLIASH_GITOPS_GITLAB_TOKEN"); token != "" {
		r = append(r, gitops.NewGitLab(token, os.Getenv("GOLIASH_GITLAB_URL")))
	}
	if token, base := os.Getenv("GOLIASH_GITOPS_GITEA_TOKEN"), os.Getenv("GOLIASH_GITEA_URL"); token != "" && base != "" {
		r = append(r, gitops.NewGitea(token, base))
	}
	// The repositories the token may be used on, when not every one it reaches (several workspaces' agents report
	// the repositories they deploy from).
	return gitops.Restrict(r, splitList(os.Getenv("GOLIASH_GITOPS_REPOS")))
}

// warnGitOpsScope warns when a GitOps token serves several workspaces with no list of repositories it may be used
// on: an admin of one workspace could have its agent report another's repository.
func warnGitOpsScope(ctx context.Context, db *store.Store, log *slog.Logger) {
	if len(gitOpsRouter()) == 0 || os.Getenv("GOLIASH_GITOPS_REPOS") != "" {
		return
	}
	if ws, err := db.ListWorkspaces(ctx); err == nil && len(ws) > 1 {
		log.Warn("a GitOps token serves several workspaces: set GOLIASH_GITOPS_REPOS to the repositories it may open pull requests in")
	}
}

// debugOn reads GOLIASH_DEBUG: set, it turns debug logging on, but for the values that say off.
func debugOn(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "0", "false", "off", "no":
		return false
	}
	return true
}

// platformNames are the platforms a target can be on, as the agent protocol names them.
func platformNames() []string {
	return []string{
		string(agentproto.Kubernetes), string(agentproto.Ecs), string(agentproto.Nomad), string(agentproto.Swarm),
		string(agentproto.Docker), string(agentproto.Compose), string(agentproto.Host), string(agentproto.Lambda),
		string(agentproto.Rds), string(agentproto.Elasticache), string(agentproto.Eks), string(agentproto.Opensearch),
		string(agentproto.Msk), string(agentproto.Manual),
	}
}

// knownPlatform reports whether a target can be on platform: a typo would make one nothing ever collects.
func knownPlatform(platform string) bool { return slices.Contains(platformNames(), platform) }

func orDashCLI(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// ago says how long, as people do: 11d, 5h, 40m.
func ago(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	case d >= time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dm", int(d.Minutes()))
}
