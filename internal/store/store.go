// Copyright 2026 The Goliash Authors
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"crypto/cipher"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" driver
	"github.com/oklog/ulid/v2"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"
	_ "modernc.org/sqlite" // registers the "sqlite" driver
)

// Dialect is the SQL database behind a Store.
type Dialect string

// Supported dialects.
const (
	SQLite   Dialect = "sqlite"
	Postgres Dialect = "postgres"
)

// ErrNotFound is returned when a lookup matches no row.
var ErrNotFound = errors.New("not found")

//go:embed migrations
var migrations embed.FS

// Store is the data access layer. Queries are written once with "?" placeholders
// and rebound for PostgreSQL.
type Store struct {
	db      *sql.DB
	rdb     *sql.DB // SQLite file: connections that only read, beside db's one writer; nil otherwise
	dialect Dialect
	now     func() time.Time
	aead    cipher.AEAD // encrypts secrets at rest; nil without a secret key

	sessionIdle time.Duration // sessions unused this long stop working; 0: never

	// releasesGen counts this process's writes to releases, so a cache of them knows when it is stale.
	releasesGen atomic.Uint64

	osvPruned atomic.Int64 // when PruneOSV last ran (Unix seconds): once a day

	tables tableGens // writes per table, for cache
	cache  readCache // whole tables pages read again and again
}

// ReleasesGeneration changes whenever this process writes releases: a cache built at one generation is
// stale at another. Other processes' writes do not count; caches also expire.
func (s *Store) ReleasesGeneration() uint64 { return s.releasesGen.Load() }

// Open connects to the database named by dsn and applies pending migrations.
//
// dsn is either a postgres:// or postgresql:// URL, or a SQLite file path,
// optionally prefixed with sqlite:// ("sqlite://:memory:" for an in-memory database).
func Open(ctx context.Context, dsn string) (*Store, error) {
	dialect, driver, source, err := parseDSN(dsn)
	if err != nil {
		return nil, err
	}

	db, err := sql.Open(driver, source)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", dialect, err)
	}
	if dialect == SQLite {
		// SQLite allows one writer at a time; a single connection avoids SQLITE_BUSY
		// and keeps an in-memory database alive for the lifetime of the Store.
		db.SetMaxOpenConns(1)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("connect to %s: %w", dialect, err)
	}

	s := &Store{db: db, dialect: dialect, now: func() time.Time { return time.Now().UTC() }}
	if err := s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	// SQLite in WAL mode lets readers run beside the one writer: pages no longer queue behind a checker writing
	// thousands of rows. The readers open the same file, read-only, with a smaller page cache each.
	if dialect == SQLite && !strings.Contains(source, ":memory:") {
		rsource := strings.Replace(source, url.QueryEscape("cache_size(-32768)"), url.QueryEscape("cache_size(-8192)"), 1) +
			"&_pragma=" + url.QueryEscape("query_only(1)")
		rdb, err := sql.Open(driver, rsource)
		if err == nil {
			rdb.SetMaxOpenConns(readers)
			rdb.SetMaxIdleConns(readers)
			if err = rdb.PingContext(ctx); err == nil {
				s.rdb = rdb
			} else {
				_ = rdb.Close()
			}
		}
	}
	return s, nil
}

// readers is how many SQLite connections read at once, beside the one that writes.
const readers = 4

func parseDSN(dsn string) (dialect Dialect, driver, source string, err error) {
	switch {
	case strings.HasPrefix(dsn, "postgres://"), strings.HasPrefix(dsn, "postgresql://"):
		return Postgres, "pgx", dsn, nil
	case dsn == "":
		return "", "", "", errors.New("empty database DSN")
	}

	path := strings.TrimPrefix(dsn, "sqlite://")
	pragmas := url.Values{}
	// A 32 MB page cache and memory-mapped reads keep large workspaces (thousands of services) from reading
	// the same pages from disk on every page load; mmap shares the OS page cache across connections.
	for _, p := range []string{"foreign_keys(1)", "journal_mode(WAL)", "busy_timeout(5000)", "synchronous(NORMAL)", "cache_size(-32768)", "mmap_size(268435456)", "temp_store(MEMORY)"} {
		pragmas.Add("_pragma", p)
	}
	pragmas.Set("_txlock", "immediate")
	if path == ":memory:" {
		return SQLite, "sqlite", "file::memory:?" + pragmas.Encode(), nil
	}
	return SQLite, "sqlite", "file:" + path + "?" + pragmas.Encode(), nil
}

func (s *Store) migrations() (*goose.Provider, error) {
	dir, err := fs.Sub(migrations, "migrations/"+string(s.dialect))
	if err != nil {
		return nil, err
	}
	gooseDialect := goose.DialectSQLite3
	if s.dialect == Postgres {
		gooseDialect = goose.DialectPostgres
	}
	var opts []goose.ProviderOption
	if s.dialect == Postgres {
		// Several servers may start together on one database: one migrates, the others wait.
		locker, err := lock.NewPostgresSessionLocker()
		if err != nil {
			return nil, err
		}
		opts = append(opts, goose.WithSessionLocker(locker))
	}
	provider, err := goose.NewProvider(gooseDialect, s.db, dir, opts...)
	if err != nil {
		return nil, fmt.Errorf("migrations: %w", err)
	}
	return provider, nil
}

func (s *Store) migrate(ctx context.Context) error {
	provider, err := s.migrations()
	if err != nil {
		return err
	}
	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("migrate %s: %w", s.dialect, err)
	}
	return nil
}

// Close closes the database.
func (s *Store) Close() error {
	if s.rdb != nil {
		_ = s.rdb.Close()
	}
	return s.db.Close()
}

// Dialect reports which database the Store uses.
func (s *Store) Dialect() Dialect { return s.dialect }

// Ping checks the database connection.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// queryer is satisfied by *sql.DB and *sql.Tx.
type queryer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// rebind turns "?" placeholders into "$1", "$2", … for PostgreSQL.
// Queries in this package never contain a literal "?".
func (s *Store) rebind(query string) string {
	if s.dialect != Postgres {
		return query
	}
	var b strings.Builder
	b.Grow(len(query) + 8)
	n := 0
	for _, r := range query {
		if r == '?' {
			n++
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// touch writes only timestamps (an agent's or a target's last contact, a collector's status): it does not count as
// a change for what is kept, which then shows them up to cacheTTL late. Heartbeats would otherwise drop every
// kept list each minute.
func (s *Store) touch(ctx context.Context, q queryer, query string, args ...any) (sql.Result, error) {
	return q.ExecContext(ctx, s.rebind(query), args...)
}

func (s *Store) exec(ctx context.Context, q queryer, query string, args ...any) (sql.Result, error) {
	res, err := q.ExecContext(ctx, s.rebind(query), args...)
	// A statement that changed no row leaves what is kept valid: a target's every snapshot deletes its GitOps rows
	// before writing them again, mostly none, and a delete counted would drop every kept list several times a minute.
	if err == nil {
		if n, nerr := res.RowsAffected(); nerr == nil && n == 0 {
			return res, nil
		}
	}
	s.tables.wrote(q, query)
	return res, err
}

func (s *Store) queryRow(ctx context.Context, q queryer, query string, args ...any) *sql.Row {
	return s.reader(q).QueryRowContext(ctx, s.rebind(query), args...)
}

func (s *Store) query(ctx context.Context, q queryer, query string, args ...any) (*sql.Rows, error) {
	return s.reader(q).QueryContext(ctx, s.rebind(query), args...)
}

// reader is where a read outside a transaction goes: a SQLite reader connection when there are any. A read in a
// transaction stays in it, and so sees its writes.
func (s *Store) reader(q queryer) queryer {
	if q == queryer(s.db) && s.rdb != nil {
		return s.rdb
	}
	return q
}

// inTx runs fn in a transaction and commits it when fn returns nil.
func (s *Store) inTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer s.tables.done(tx)
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// NewID returns a new ULID string.
func NewID() string { return ulid.Make().String() }

func timeOrZero(t sql.NullTime) time.Time {
	if !t.Valid {
		return time.Time{}
	}
	return t.Time.UTC()
}

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}
