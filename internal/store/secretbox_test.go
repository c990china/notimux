package store

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// openEncrypted opens a store with the given key, migrating (sealing) any
// existing rows.
func openEncrypted(t *testing.T, path, keyPath string, key []byte) *Store {
	t.Helper()
	ctx := context.Background()
	var opts []Option
	if key != nil {
		opts = append(opts, WithSecretKey(key))
	} else {
		opts = append(opts, WithSecretKeyFile(keyPath))
	}
	st, err := OpenSQLite(ctx, path, opts...)
	if err != nil {
		t.Fatalf("open encrypted store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return st
}

func TestIngestConfigEncryptionRoundtrip(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st := openEncrypted(t, dir+"/n.db", dir+"/n.db.key", nil)

	acct, _ := st.CreateAccount(ctx, "enc")
	strm, _ := st.CreateStream(ctx, acct.ID, "hooks", "github")

	secret := `{"secret":"s3cr3t-hmac-key-material"}`
	if err := st.SetIngestConfig(ctx, strm.ID, json.RawMessage(secret)); err != nil {
		t.Fatalf("set: %v", err)
	}

	// The stored row is ciphertext: no plaintext secret on disk.
	var stored string
	if err := st.db.QueryRow(
		`SELECT data FROM ingest_configs WHERE stream_id = ?`, strm.ID,
	).Scan(&stored); err != nil {
		t.Fatalf("raw read: %v", err)
	}
	if !strings.HasPrefix(stored, "enc2:") {
		t.Fatalf("stored config not sealed: %q", stored)
	}
	if strings.Contains(stored, "s3cr3t") {
		t.Fatal("plaintext secret leaked into storage")
	}

	// Decryption is transparent to callers.
	got, err := st.GetIngestConfig(ctx, strm.ID)
	if err != nil || string(got) != secret {
		t.Fatalf("roundtrip: %q, %v", got, err)
	}
}

func TestIngestConfigLegacyPlaintextTolerated(t *testing.T) {
	// Rows written before encryption was enabled must keep working.
	ctx := context.Background()
	dir := t.TempDir()

	st, err := OpenSQLite(ctx, dir+"/n.db")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	acct, _ := st.CreateAccount(ctx, "legacy")
	strm, _ := st.CreateStream(ctx, acct.ID, "hooks", "github")
	legacy := `{"secret":"plaintext-old"}`
	if err := st.SetIngestConfig(ctx, strm.ID, json.RawMessage(legacy)); err != nil {
		t.Fatalf("set plaintext: %v", err)
	}
	_ = st.Close()

	// Reopen WITH encryption: the legacy row reads through unchanged, and
	// new writes seal.
	key := make([]byte, 32)
	st = openEncrypted(t, dir+"/n.db", "", key)
	got, err := st.GetIngestConfig(ctx, strm.ID)
	if err != nil || string(got) != legacy {
		t.Fatalf("legacy row should read through: %q, %v", got, err)
	}
	if err := st.SetIngestConfig(ctx, strm.ID, json.RawMessage(`{"secret":"new"}`)); err != nil {
		t.Fatalf("re-seal: %v", err)
	}
	got, err = st.GetIngestConfig(ctx, strm.ID)
	if err != nil || string(got) != `{"secret":"new"}` {
		t.Fatalf("sealed roundtrip: %q, %v", got, err)
	}
}

func TestWrongKeyRefusesToDecrypt(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	good := make([]byte, 32)
	st := openEncrypted(t, dir+"/n.db", "", good)
	acct, _ := st.CreateAccount(ctx, "a")
	strm, _ := st.CreateStream(ctx, acct.ID, "hooks", "github")
	_ = st.SetIngestConfig(ctx, strm.ID, json.RawMessage(`{"secret":"x"}`))
	_ = st.Close()

	bad := make([]byte, 32)
	bad[0] ^= 0xff
	st = openEncrypted(t, dir+"/n.db", "", bad)
	if _, err := st.GetIngestConfig(ctx, strm.ID); err == nil {
		t.Fatal("wrong key should refuse to decrypt")
	}
}

func TestKeyFileLifecycle(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "n.key")

	// First use creates the file.
	loadOrCreateKey(keyPath)
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("key file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key file perms = %v, want 0600", info.Mode().Perm())
	}

	// Reload returns the same key.
	k1, err := loadOrCreateKey(keyPath)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	k2, err := loadOrCreateKey(keyPath)
	if err != nil || string(k1) != string(k2) {
		t.Fatalf("reload mismatch: %v", err)
	}

	// A garbage key file errors instead of silently replacing secrets,
	// and its bytes survive the refusal.
	if err := os.WriteFile(keyPath, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateKey(keyPath); err == nil {
		t.Fatal("garbage key file should error")
	}
	got, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "garbage" {
		t.Fatalf("garbage key file was modified: %q", got)
	}
}

// Simultaneous first starts must converge on one key: O_EXCL decides
// the winner, everyone else reads the winner's file.
func TestKeyFileExclusiveCreate(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "n.key")

	const creators = 8
	keys := make([][]byte, creators)
	errs := make([]error, creators)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range creators {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			keys[i], errs[i] = loadOrCreateKey(keyPath)
		}()
	}
	close(start)
	wg.Wait()

	for i := range creators {
		if errs[i] != nil {
			t.Fatalf("creator %d: %v", i, errs[i])
		}
		if string(keys[i]) != string(keys[0]) {
			t.Fatalf("creator %d got a different key", i)
		}
	}

	b, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(key) != 32 || string(key) != string(keys[0]) {
		t.Fatalf("key file does not hold the shared key: %q, %v", b, err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key file perms = %v, want 0600", info.Mode().Perm())
	}
}

// A symlink planted at the key path before first start is refused, not
// followed — neither written through nor adopted as the key.
func TestKeyFileSymlinkRefused(t *testing.T) {
	t.Run("dangling", func(t *testing.T) {
		dir := t.TempDir()
		keyPath := filepath.Join(dir, "n.key")
		target := filepath.Join(dir, "no-such-file")
		if err := os.Symlink(target, keyPath); err != nil {
			t.Skipf("symlinks unsupported: %v", err)
		}
		if _, err := loadOrCreateKey(keyPath); err == nil {
			t.Fatal("dangling symlink at key path should be refused")
		}
		if _, err := os.Lstat(keyPath); err != nil {
			t.Fatalf("key path no longer a symlink: %v", err)
		}
		if _, err := os.Stat(target); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("symlink target was created: %v", err)
		}
	})

	t.Run("existing valid target", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "real.key")
		encoded := base64.StdEncoding.EncodeToString(make([]byte, 32)) + "\n"
		if err := os.WriteFile(target, []byte(encoded), 0o600); err != nil {
			t.Fatal(err)
		}
		keyPath := filepath.Join(dir, "n.key")
		if err := os.Symlink(target, keyPath); err != nil {
			t.Skipf("symlinks unsupported: %v", err)
		}
		// The old read-then-WriteFile path would have followed the
		// link and adopted these bytes as the key.
		if _, err := loadOrCreateKey(keyPath); err == nil {
			t.Fatal("symlink to a valid key should be refused")
		}
		got, err := os.ReadFile(target)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(encoded) {
			t.Fatalf("symlink target was modified: %q", got)
		}
	})
}

func TestWithSecretKeyValidation(t *testing.T) {
	if _, err := OpenSQLite(context.Background(), t.TempDir()+"/n.db", WithSecretKey([]byte("short"))); err == nil {
		t.Fatal("short key should be rejected")
	}
}

// sealLegacy builds a pre-#24 blob by hand: enc1, nil AAD — exactly
// what a deployment running the old code stored.
func sealLegacy(t *testing.T, key, plaintext []byte) string {
	t.Helper()
	gcm, err := newGCM(key)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	sealed := gcm.Seal(nil, nonce, plaintext, nil)
	return "enc1:" + base64.StdEncoding.EncodeToString(append(nonce, sealed...))
}

// TestIngestConfigBoundToStream pins issue #24's attack: a database
// writer who does not have the key copies their own sealed blob onto
// another stream's row, to sign as that stream. The copy does not open
// as its new row; the home row is unaffected.
func TestIngestConfigBoundToStream(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st := openEncrypted(t, dir+"/n.db", dir+"/n.db.key", nil)

	acct, _ := st.CreateAccount(ctx, "aad")
	strmA, _ := st.CreateStream(ctx, acct.ID, "a", "github")
	strmB, _ := st.CreateStream(ctx, acct.ID, "b", "github")
	secret := `{"secret":"bound-to-a"}`

	if err := st.SetIngestConfig(ctx, strmA.ID, json.RawMessage(secret)); err != nil {
		t.Fatalf("set: %v", err)
	}

	var blob string
	if err := st.db.QueryRowContext(ctx,
		`SELECT data FROM ingest_configs WHERE stream_id = ?`, strmA.ID,
	).Scan(&blob); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO ingest_configs (stream_id, data) VALUES (?, ?)`,
		strmB.ID, blob,
	); err != nil {
		t.Fatal(err)
	}

	if _, err := st.GetIngestConfig(ctx, strmB.ID); err == nil {
		t.Fatal("a blob copied onto another stream's row should not open as that row")
	}
	got, err := st.GetIngestConfig(ctx, strmA.ID)
	if err != nil || string(got) != secret {
		t.Fatalf("home row should still open: %q, %v", got, err)
	}
}

// TestIngestConfigLegacyResealOnRead: a pre-#24 enc1 blob reads
// through the old nil-AAD way, and the read re-seals it in place bound
// to the stream — the in-place migration, no SQL schema change.
func TestIngestConfigLegacyResealOnRead(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := make([]byte, 32)
	st := openEncrypted(t, dir+"/n.db", "", key)

	acct, _ := st.CreateAccount(ctx, "legacy-enc1")
	strm, _ := st.CreateStream(ctx, acct.ID, "hooks", "github")
	cfg := `{"secret":"legacy-plaintext"}`

	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO ingest_configs (stream_id, data) VALUES (?, ?)`,
		strm.ID, sealLegacy(t, key, []byte(cfg)),
	); err != nil {
		t.Fatal(err)
	}

	got, err := st.GetIngestConfig(ctx, strm.ID)
	if err != nil || string(got) != cfg {
		t.Fatalf("legacy blob should read through: %q, %v", got, err)
	}
	var stored string
	if err := st.db.QueryRowContext(ctx,
		`SELECT data FROM ingest_configs WHERE stream_id = ?`, strm.ID,
	).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stored, "enc2:") {
		t.Fatalf("legacy blob was not re-sealed in place: %q", stored)
	}
	got, err = st.GetIngestConfig(ctx, strm.ID)
	if err != nil || string(got) != cfg {
		t.Fatalf("re-sealed blob should read: %q, %v", got, err)
	}
}
