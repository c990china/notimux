package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// TestOpenSQLiteDSNPathEncoding ensures a database path containing the
// characters that SQLite's file: URI parser treats specially ('?', '#',
// '%') survives intact: the file is created at the exact path and the DSN
// pragmas are applied rather than being swallowed as query/fragment.
func TestOpenSQLiteDSNPathEncoding(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "weird?name#frag%percent.db")

	st, err := OpenSQLite(ctx, path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("db file not created at exact path: %v", err)
	}

	var busy int
	if err := st.db.QueryRow("PRAGMA busy_timeout").Scan(&busy); err != nil {
		t.Fatalf("busy_timeout: %v", err)
	}
	if busy != 5000 {
		t.Fatalf("busy_timeout = %d, want 5000", busy)
	}

	var fk int
	if err := st.db.QueryRow("PRAGMA foreign_keys").Scan(&fk); err != nil {
		t.Fatalf("foreign_keys: %v", err)
	}
	if fk != 1 {
		t.Fatalf("foreign_keys = %d, want 1", fk)
	}

	// A truncated path would have created a stray file named "weird".
	if _, err := os.Stat(filepath.Join(dir, "weird")); err == nil {
		t.Fatal("path was truncated at '?': stray file 'weird' created")
	}
}

// TestOpenSQLiteDSNRelativePath guards the regression where a relative
// database path is mis-parsed as a host by url.URL ("file://rel?...").
// The default DB path ("notimux.db") is relative, so this must work.
func TestOpenSQLiteDSNRelativePath(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	t.Chdir(dir)

	const name = "rel?weird#x%y.db"
	st, err := OpenSQLite(ctx, name)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if _, err := os.Stat(name); err != nil {
		t.Fatalf("db file not created at relative path: %v", err)
	}

	var busy int
	if err := st.db.QueryRow("PRAGMA busy_timeout").Scan(&busy); err != nil {
		t.Fatalf("busy_timeout: %v", err)
	}
	if busy != 5000 {
		t.Fatalf("busy_timeout = %d, want 5000", busy)
	}

	var fk int
	if err := st.db.QueryRow("PRAGMA foreign_keys").Scan(&fk); err != nil {
		t.Fatalf("foreign_keys: %v", err)
	}
	if fk != 1 {
		t.Fatalf("foreign_keys = %d, want 1", fk)
	}

	// A host-parsed path ("file://rel?...") would not create "rel".
	if _, err := os.Stat("rel"); err == nil {
		t.Fatal("path was parsed as host: stray file 'rel' created")
	}
}
