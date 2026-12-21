// Package store is notimux's SQL metadata layer: accounts, tokens, and —
// from later milestones — streams, ingest configs, and consumer-owned state
// (ROADMAP.md §4, §7). M1 targets SQLite via the pure-Go modernc driver
// (no CGo; keeps the single-static-binary goal); the SQL is kept portable
// for a future Postgres backend behind the same methods.
//
// Timestamps are stored as RFC3339Nano text for portability across engines.
package store

import (
	"context"
	"crypto/cipher"
	"database/sql"
	"embed"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Store wraps the metadata database.
type Store struct {
	db     *sql.DB
	logger *slog.Logger
	gcm    cipher.AEAD // nil when no secret key was configured
	macKey []byte      // the configured key; HMAC input for secret fingerprints
}

// SetLogger sets the store's logger, used for non-fatal diagnostics
// only. Defaults to slog.Default(). Call before serving.
func (s *Store) SetLogger(l *slog.Logger) {
	if l != nil {
		s.logger = l
	}
}

// OpenSQLite opens (creating if needed) the SQLite database at path and
// applies the pragmas notimux relies on. Options configure secret-at-rest
// encryption for ingestion configs (ROADMAP.md §8).
func OpenSQLite(ctx context.Context, path string, opts ...Option) (*Store, error) {
	var openOpts openOptions
	for _, opt := range opts {
		if err := opt(&openOpts); err != nil {
			return nil, err
		}
	}

	// The per-connection pragmas ride the DSN: modernc's shorthand
	// keys are validated up front and applied on every new pooled
	// connection — busy_timeout first, by the driver's own documented
	// order — so a racing writer waits behind the write lock instead
	// of surfacing instant SQLITE_BUSY. Arming only one connection
	// (the old one-shot Exec loop) was the #13 CI flake's root: the
	// delivery POST pool made store writes concurrent (msg-id ensures,
	// delivery marks, the pass's reclaim sweep), and a write landing
	// on an unarmed connection failed a key resolution outright.
	// journal_mode deliberately does NOT ride the DSN: it is a
	// database property, and the driver re-runs every DSN pragma on
	// each lazily-opened connection — re-asserting a mode change while
	// other connections hold transactions stalls on the write lock
	// (the driver's own docs note mode-changing params "might
	// otherwise unexpectedly fail with SQLITE_BUSY"). It is set once,
	// below, on an idle database.
	// Encode the filesystem path as a file: URI before appending the pragma
	// query. A raw path can contain '?', '#' or '%' that SQLite's URI
	// parser would otherwise read as the query/fragment or a percent
	// escape (issue #51). We cannot use net/url.URL here: for a relative
	// path it emits "file://name" because URL.String() writes "//" when
	// Scheme is set and Host is empty, turning the first path segment into
	// a host. Instead, escapeSQLiteURIPath percent-encodes only the three
	// bytes that change URI semantics ('?', '#', '%') and leaves every
	// other byte (including '/', '\', spaces and drive letters) untouched,
	// preserving the original "file:" + path behaviour. The pragma query
	// and journal_mode handling below are unchanged: DSN pragmas ride
	// every connection, journal_mode is a database property set once on an
	// idle database.
	dsn := "file:" + escapeSQLiteURIPath(path) + "?_busy_timeout=5000&_foreign_keys=1&_synchronous=NORMAL"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open %s: %w", path, err)
	}
	// WAL is persistent once set; the eager exec arms fresh databases
	// and doubles as the open's fail-fast probe.
	if _, err := db.ExecContext(ctx, "PRAGMA journal_mode=WAL"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: journal_mode=WAL: %w", err)
	}

	st := &Store{db: db, logger: slog.Default()}
	if openOpts.secretKey != nil {
		gcm, err := newGCM(openOpts.secretKey)
		if err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("store: init secret cipher: %w", err)
		}
		st.gcm = gcm
		st.macKey = openOpts.secretKey
	}
	return st, nil
}

// escapeSQLiteURIPath percent-encodes only the three bytes that change the
// meaning of a SQLite file: URI — '?' (query separator), '#' (fragment
// separator) and '%' (escape introducer) — and leaves every other byte
// untouched, including '/', '\', spaces and Windows drive letters. This
// matches the original "file:" + path behaviour for relative paths, which
// net/url.URL cannot do: url.URL.String() writes "//" when Scheme is set
// and Host is empty, turning a relative filename into a host.
func escapeSQLiteURIPath(path string) string {
	var b strings.Builder
	b.Grow(len(path))
	for i := 0; i < len(path); i++ {
		switch path[i] {
		case '?':
			b.WriteString("%3F")
		case '#':
			b.WriteString("%23")
		case '%':
			b.WriteString("%25")
		default:
			b.WriteByte(path[i])
		}
	}
	return b.String()
}

// Close closes the underlying database.
func (s *Store) Close() error { return s.db.Close() }

// execConditional runs one conditional INSERT ... SELECT on a dedicated
// connection and reports how many rows it inserted. SQLite takes the
// write lock before the inner SELECT runs, so the count decides under
// the lock: concurrent writers serialize, and the loser inserts nothing
// rather than acting on a stale count. The statement must run in
// autocommit — wrapping it in a deferred transaction risks
// SQLITE_BUSY_SNAPSHOT, which no busy timeout clears. The busy timeout
// is armed per connection because OpenSQLite's pragma reached only one
// pooled connection; without it a racing writer would surface SQLITE_BUSY
// instead of the refused insert.
func (s *Store) execConditional(ctx context.Context, query string, args ...any) (int64, error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return 0, fmt.Errorf("store: conditional insert: %w", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `PRAGMA busy_timeout=5000`); err != nil {
		return 0, fmt.Errorf("store: conditional insert: %w", err)
	}
	res, err := conn.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, fmt.Errorf("store: conditional insert: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: conditional insert: %w", err)
	}
	return n, nil
}

// Migrate applies pending embedded migrations in order. Re-running is a
// no-op.
func (s *Store) Migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version    INTEGER PRIMARY KEY,
		applied_at TEXT NOT NULL
	)`); err != nil {
		return fmt.Errorf("store: create schema_migrations: %w", err)
	}

	entries, err := migrationsFS.ReadDir("migrations")
	if err != nil {
		return fmt.Errorf("store: read migrations dir: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	for _, name := range names {
		if err := s.applyMigration(ctx, name); err != nil {
			return fmt.Errorf("store: apply migration %q: %w", name, err)
		}
	}
	return nil
}

func (s *Store) applyMigration(ctx context.Context, name string) error {
	// Version is the numeric prefix: "0001_accounts.sql" → 1.
	base := strings.TrimSuffix(name, ".sql")
	versionStr, _, ok := strings.Cut(base, "_")
	if !ok {
		return fmt.Errorf("store: bad migration name %q", name)
	}
	version, err := strconv.Atoi(versionStr)
	if err != nil {
		return fmt.Errorf("store: bad migration name %q: %w", name, err)
	}
	var applied bool
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) > 0 FROM schema_migrations WHERE version = ?`, version,
	).Scan(&applied); err != nil {
		return fmt.Errorf("store: check migration %d: %w", version, err)
	}
	if applied {
		return nil
	}

	body, err := migrationsFS.ReadFile("migrations/" + name)
	if err != nil {
		return fmt.Errorf("store: read migration %q: %w", name, err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin migration %d: %w", version, err)
	}
	if _, err := tx.ExecContext(ctx, string(body)); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("store: migration %d: %w", version, err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
		version, formatTime(time.Now()),
	); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("store: record migration %d: %w", version, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit migration %d: %w", version, err)
	}
	return nil
}

// formatTime renders a timestamp for storage.
func formatTime(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// parseTime reads a stored timestamp.
func parseTime(s string) (time.Time, error) { return time.Parse(time.RFC3339Nano, s) }
