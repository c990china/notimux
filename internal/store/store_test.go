package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/typograph/notimux/internal/auth"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	st, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return st
}

func TestMigrateIdempotent(t *testing.T) {
	st := testStore(t) // migrates once on setup
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	var count int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 7 {
		t.Fatalf("expected 7 applied migrations, got %d", count)
	}
}

func TestAccountTokenLifecycle(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)

	acct, err := st.CreateAccount(ctx, "ci-bot")
	if err != nil {
		t.Fatalf("create account: %v", err)
	}
	if acct.ID == "" || acct.Name != "ci-bot" {
		t.Fatalf("bad account: %+v", acct)
	}

	tok, plaintext, err := st.CreateToken(ctx, acct.ID, "default")
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	if plaintext == "" || tok.Prefix != plaintext[:12] {
		t.Fatalf("bad token mint: %+v", tok)
	}

	// The plaintext token resolves to its account and records usage.
	p, err := st.AccountByTokenHash(ctx, auth.HashToken(plaintext))
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if p.Account.ID != acct.ID || p.TokenID != tok.ID {
		t.Fatalf("resolved principal: %+v", p)
	}

	toks, err := st.ListTokens(ctx, acct.ID)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(toks) != 1 || toks[0].ID != tok.ID {
		t.Fatalf("listed tokens: %+v", toks)
	}
	if toks[0].LastUsedAt == nil {
		t.Fatal("token usage should have been recorded on resolve")
	}

	// A garbage hash does not authenticate.
	if _, err := st.AccountByTokenHash(ctx, auth.HashToken("ntmx_garbage")); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("garbage hash: want auth.ErrUnauthorized, got %v", err)
	}

	// Revocation stops authentication, and the revocation is visible.
	if _, err := st.RevokeToken(ctx, acct.ID, tok.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, err := st.AccountByTokenHash(ctx, auth.HashToken(plaintext)); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("revoked token: want auth.ErrUnauthorized, got %v", err)
	}
	toks, err = st.ListTokens(ctx, acct.ID)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(toks) != 1 || toks[0].RevokedAt == nil {
		t.Fatalf("revocation not visible: %+v", toks)
	}

	// Revoking again reports not found (already revoked).
	if _, err := st.RevokeToken(ctx, acct.ID, tok.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("double revoke: want ErrNotFound, got %v", err)
	}
}

func TestTokenUsageTouchThrottled(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)

	acct, err := st.CreateAccount(ctx, "hot-token")
	if err != nil {
		t.Fatalf("create account: %v", err)
	}
	_, plaintext, err := st.CreateToken(ctx, acct.ID, "default")
	if err != nil {
		t.Fatalf("create token: %v", err)
	}

	// First resolve records usage.
	if _, err := st.AccountByTokenHash(ctx, auth.HashToken(plaintext)); err != nil {
		t.Fatalf("first resolve: %v", err)
	}
	toks, err := st.ListTokens(ctx, acct.ID)
	if err != nil || len(toks) != 1 {
		t.Fatalf("list: %v, %d", err, len(toks))
	}
	first := toks[0].LastUsedAt
	if first == nil {
		t.Fatal("first resolve should record usage")
	}

	// A second resolve within the touch interval must not rewrite
	// last_used_at: hot tokens are not a write per request.
	if _, err := st.AccountByTokenHash(ctx, auth.HashToken(plaintext)); err != nil {
		t.Fatalf("second resolve: %v", err)
	}
	toks, err = st.ListTokens(ctx, acct.ID)
	if err != nil || len(toks) != 1 {
		t.Fatalf("list: %v, %d", err, len(toks))
	}
	if !toks[0].LastUsedAt.Equal(*first) {
		t.Fatalf("throttled touch rewrote last_used_at: %v != %v", *toks[0].LastUsedAt, *first)
	}
}

func TestCreateAccountIfBelow(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)

	// Two accounts fit under a ceiling of two.
	for i := 0; i < 2; i++ {
		acct, err := st.CreateAccountIfBelow(ctx, fmt.Sprintf("a%d", i), 2)
		if err != nil {
			t.Fatalf("create %d: %v", i, err)
		}
		if acct.ID == "" || acct.Name != fmt.Sprintf("a%d", i) {
			t.Fatalf("create %d: bad account %+v", i, acct)
		}
	}
	// The third is refused, and the count stays at the ceiling.
	if _, err := st.CreateAccountIfBelow(ctx, "third", 2); !errors.Is(err, ErrAccountLimit) {
		t.Fatalf("create beyond ceiling: want ErrAccountLimit, got %v", err)
	}
	n, err := st.CountAccounts(ctx)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 2 {
		t.Fatalf("count = %d, want 2", n)
	}

	// The unconditional insert is untouched: conformance fixtures keep
	// creating accounts directly until #23 closes that escape.
	if _, err := st.CreateAccount(ctx, "fixture"); err != nil {
		t.Fatalf("unconditional create: %v", err)
	}
}

// TestCreateAccountIfBelowConcurrent races registrations the way the
// pre-check alone cannot: every goroutine passes a stale count together,
// and the conditional insert must still stop the table at the ceiling.
func TestCreateAccountIfBelowConcurrent(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	const max, racers = 3, 16

	start := make(chan struct{})
	results := make([]error, racers)
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, err := st.CreateAccountIfBelow(ctx, fmt.Sprintf("racer-%d", i), max)
			results[i] = err
		}(i)
	}
	close(start)
	wg.Wait()

	for i, err := range results {
		if err != nil && !errors.Is(err, ErrAccountLimit) {
			t.Fatalf("racer %d: %v", i, err)
		}
	}
	n, err := st.CountAccounts(ctx)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != max {
		t.Fatalf("concurrent creates: count = %d, want ceiling %d", n, max)
	}
}

func TestCreateStreamIfBelow(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	owner, err := st.CreateAccount(ctx, "cap-owner")
	if err != nil {
		t.Fatalf("create account: %v", err)
	}

	for i := 0; i < 2; i++ {
		if _, err := st.CreateStreamIfBelow(ctx, owner.ID, "s", "generic", 2); err != nil {
			t.Fatalf("create %d: %v", i, err)
		}
	}
	if _, err := st.CreateStreamIfBelow(ctx, owner.ID, "overflow", "generic", 2); !errors.Is(err, ErrStreamLimit) {
		t.Fatalf("create beyond cap: want ErrStreamLimit, got %v", err)
	}
	n, err := st.CountStreamsByOwner(ctx, owner.ID)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 2 {
		t.Fatalf("count = %d, want 2", n)
	}

	// Another owner's cap is independent.
	other, _ := st.CreateAccount(ctx, "other")
	if _, err := st.CreateStreamIfBelow(ctx, other.ID, "theirs", "generic", 2); err != nil {
		t.Fatalf("other owner create: %v", err)
	}
}

// TestCreateStreamIfBelowConcurrent is the stream-side twin of the
// account-ceiling race: the insert, not the pre-count, holds the cap.
func TestCreateStreamIfBelowConcurrent(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	owner, _ := st.CreateAccount(ctx, "racer-owner")
	const max, racers = 2, 12

	start := make(chan struct{})
	results := make([]error, racers)
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, err := st.CreateStreamIfBelow(ctx, owner.ID, "racer", "generic", max)
			results[i] = err
		}(i)
	}
	close(start)
	wg.Wait()

	for i, err := range results {
		if err != nil && !errors.Is(err, ErrStreamLimit) {
			t.Fatalf("racer %d: %v", i, err)
		}
	}
	n, err := st.CountStreamsByOwner(ctx, owner.ID)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != max {
		t.Fatalf("concurrent creates: count = %d, want cap %d", n, max)
	}
}

func TestTouchNeeded(t *testing.T) {
	fresh := sql.NullString{String: formatTime(time.Now().Add(-10 * time.Second)), Valid: true}
	stale := sql.NullString{String: formatTime(time.Now().Add(-2 * time.Minute)), Valid: true}
	cases := []struct {
		name string
		in   sql.NullString
		want bool
	}{
		{"null", sql.NullString{}, true},
		{"empty", sql.NullString{String: "", Valid: true}, true},
		{"unparseable", sql.NullString{String: "not-a-time", Valid: true}, true},
		{"fresh", fresh, false},
		{"stale", stale, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := touchNeeded(tc.in); got != tc.want {
				t.Fatalf("touchNeeded(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestStreamLifecycle(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)

	alice, _ := st.CreateAccount(ctx, "alice")
	s1, err := st.CreateStream(ctx, alice.ID, "hooks", "github")
	if err != nil {
		t.Fatalf("create stream: %v", err)
	}
	s2, _ := st.CreateStream(ctx, alice.ID, "pings", "generic")
	if s1.ID == s2.ID {
		t.Fatal("stream IDs should be distinct")
	}

	// Ingest config roundtrip — stored opaque.
	data := json.RawMessage(`{"secret":"abc"}`)
	if err := st.SetIngestConfig(ctx, s1.ID, data); err != nil {
		t.Fatalf("set config: %v", err)
	}
	got, err := st.GetIngestConfig(ctx, s1.ID)
	if err != nil || string(got) != string(data) {
		t.Fatalf("config roundtrip: %q, %v", got, err)
	}
	if _, err := st.GetIngestConfig(ctx, s2.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing config: want ErrNotFound, got %v", err)
	}

	// Upsert replaces.
	if err := st.SetIngestConfig(ctx, s1.ID, json.RawMessage(`{"secret":"xyz"}`)); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	got, _ = st.GetIngestConfig(ctx, s1.ID)
	if string(got) != `{"secret":"xyz"}` {
		t.Fatalf("upsert did not replace: %q", got)
	}

	// Owner-scoped queries.
	n, err := st.CountStreamsByOwner(ctx, alice.ID)
	if err != nil || n != 2 {
		t.Fatalf("count: %d, %v", n, err)
	}
	list, err := st.ListStreamsByOwner(ctx, alice.ID)
	if err != nil || len(list) != 2 {
		t.Fatalf("list: %v, %d", err, len(list))
	}

	// Foreign delete is indistinguishable from missing.
	bob, _ := st.CreateAccount(ctx, "bob")
	if err := st.DeleteStream(ctx, bob.ID, s1.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign delete: want ErrNotFound, got %v", err)
	}
	if err := st.DeleteStream(ctx, alice.ID, s1.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := st.GetStream(ctx, s1.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get after delete: %v", err)
	}

	// The ingest config cascaded away with its stream.
	if _, err := st.GetIngestConfig(ctx, s1.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("config should cascade with stream: %v", err)
	}

	// Sweeper side: all remaining IDs.
	ids, err := st.ListStreamIDs(ctx)
	if err != nil || len(ids) != 1 || ids[0] != s2.ID {
		t.Fatalf("stream ids: %v, %v", ids, err)
	}
}

func TestRevokeForeignToken(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)

	alice, _ := st.CreateAccount(ctx, "alice")
	bob, _ := st.CreateAccount(ctx, "bob")
	_, plaintext, err := st.CreateToken(ctx, alice.ID, "default")
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	_ = bob

	// Bob cannot revoke Alice's token, and cannot tell it exists.
	if _, err := st.RevokeToken(ctx, bob.ID, lookupTokenID(t, st, plaintext)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign revoke: want ErrNotFound, got %v", err)
	}
	// Alice still authenticates.
	if _, err := st.AccountByTokenHash(ctx, auth.HashToken(plaintext)); err != nil {
		t.Fatalf("alice's token should still work: %v", err)
	}
}

// lookupTokenID fetches the stored record ID for a plaintext token, for
// test assertions that exercise ownership checks.
func lookupTokenID(t *testing.T, st *Store, plaintext string) string {
	t.Helper()
	var id string
	if err := st.db.QueryRow(
		`SELECT id FROM tokens WHERE token_hash = ?`, auth.HashToken(plaintext),
	).Scan(&id); err != nil {
		t.Fatalf("lookup token: %v", err)
	}
	return id
}
