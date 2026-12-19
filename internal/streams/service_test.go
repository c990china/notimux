package streams

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/typograph/notimux/internal/core"
	"github.com/typograph/notimux/internal/core/logtest"
	"github.com/typograph/notimux/internal/ingest"
	"github.com/typograph/notimux/internal/store"
)

func testService(t *testing.T, maxPerAccount int64) (*Service, *store.Store, *logtest.Mem) {
	t.Helper()
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, t.TempDir()+"/test.db")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	log := logtest.NewMem()
	svc := New(Options{
		Store:         st,
		Log:           log,
		Registry:      ingest.NewRegistry(ingest.GitHubAdapter{}, ingest.StripeAdapter{}, ingest.SWHAdapter{}, ingest.GenericAdapter{}),
		BaseURL:       "https://hooks.example.com",
		MaxPerAccount: maxPerAccount,
		Policy: Policy{
			RetentionAge:      7 * 24 * time.Hour,
			RetentionMaxBytes: 256 << 20,
			DuplicateWindow:   24 * time.Hour,
		},
		Logger: slog.New(slog.DiscardHandler),
	})
	return svc, st, log
}

func account(t *testing.T, st *store.Store, name string) core.Account {
	t.Helper()
	acct, err := st.CreateAccount(context.Background(), name)
	if err != nil {
		t.Fatalf("account: %v", err)
	}
	return acct
}

func TestCreateListGetDelete(t *testing.T) {
	ctx := context.Background()
	svc, st, log := testService(t, 20)
	owner := account(t, st, "owner")

	created, err := svc.Create(ctx, owner, "my ci hooks", "github")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created.Stream.ID == "" || created.Stream.OwnerAccount != owner.ID {
		t.Fatalf("created stream: %+v", created.Stream)
	}
	if !strings.HasPrefix(created.WebhookURL, "https://hooks.example.com/hooks/strm_") {
		t.Fatalf("webhook URL = %q", created.WebhookURL)
	}
	if created.Secret == "" {
		t.Fatal("github configure should return a secret")
	}
	if created.Policy["duplicate_window"] != "24h0m0s" {
		t.Fatalf("effective policy missing: %v", created.Policy)
	}

	// The log was provisioned.
	ids, err := log.Streams(ctx)
	if err != nil || len(ids) != 1 || ids[0] != created.Stream.ID {
		t.Fatalf("log streams: %v, %v", ids, err)
	}

	// List shows it, without secrets.
	items, err := svc.List(ctx, owner)
	if err != nil || len(items) != 1 {
		t.Fatalf("list: %v, %d", err, len(items))
	}
	blob, _ := json.Marshal(items)
	if strings.Contains(string(blob), created.Secret) {
		t.Fatal("list output leaks the secret")
	}
	if items[0].Adapter["secret_set"] != true {
		t.Fatalf("adapter status: %v", items[0].Adapter)
	}

	// Get returns the newest event position once events exist.
	env := &core.Envelope{StreamID: created.Stream.ID, EventID: "evt_1", Blob: []byte("x")}
	if err := log.Append(ctx, env); err != nil {
		t.Fatalf("append: %v", err)
	}
	status, err := svc.Get(ctx, owner, created.Stream.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if status.LastEventSeq == nil || *status.LastEventSeq != 1 {
		t.Fatalf("last event seq: %v", status.LastEventSeq)
	}

	// Delete removes both stores.
	if err := svc.Delete(ctx, owner, created.Stream.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := svc.Get(ctx, owner, created.Stream.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get after delete: %v", err)
	}
	ids, err = log.Streams(ctx)
	if err != nil || len(ids) != 0 {
		t.Fatalf("log after delete: %v, %v", ids, err)
	}
}

func TestForeignStreamsIndistinguishable(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := testService(t, 20)
	alice := account(t, st, "alice")
	bob := account(t, st, "bob")

	created, err := svc.Create(ctx, alice, "alice's stream", "github")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	for _, fn := range []struct {
		name string
		call func() error
	}{
		{"get", func() error { _, err := svc.Get(ctx, bob, created.Stream.ID); return err }},
		{"set secret", func() error {
			return svc.SetSecret(ctx, bob, created.Stream.ID, SetSecretRequest{Secret: "x"})
		}},
		{"rotate", func() error { _, err := svc.Rotate(ctx, bob, created.Stream.ID); return err }},
		{"delete", func() error { return svc.Delete(ctx, bob, created.Stream.ID) }},
	} {
		if err := fn.call(); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s on foreign stream: want ErrNotFound, got %v", fn.name, err)
		}
	}

	// Alice's stream survived.
	if _, err := svc.Get(ctx, alice, created.Stream.ID); err != nil {
		t.Fatalf("alice's stream should be intact: %v", err)
	}
}

func TestStreamCap(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := testService(t, 2)
	owner := account(t, st, "owner")

	for i := 0; i < 2; i++ {
		if _, err := svc.Create(ctx, owner, "s", "generic"); err != nil {
			t.Fatalf("create %d: %v", i, err)
		}
	}
	_, err := svc.Create(ctx, owner, "overflow", "generic")
	if !errors.Is(err, ErrLimit) {
		t.Fatalf("create beyond cap: want ErrLimit, got %v", err)
	}
}

// TestStreamCapConcurrent races creates the way the pre-count alone
// cannot: everyone passes a stale count together, and the store-side
// insert must still hold the cap (the racers stay under the mutation
// burst).
func TestStreamCapConcurrent(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := testService(t, 2)
	owner := account(t, st, "racer")

	const racers = 8
	start := make(chan struct{})
	results := make([]error, racers)
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, err := svc.Create(ctx, owner, fmt.Sprintf("racer-%d", i), "generic")
			results[i] = err
		}(i)
	}
	close(start)
	wg.Wait()

	for i, err := range results {
		if err != nil && !errors.Is(err, ErrLimit) {
			t.Fatalf("racer %d: %v", i, err)
		}
	}
	n, err := st.CountStreamsByOwner(ctx, owner.ID)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 2 {
		t.Fatalf("concurrent creates: count = %d, want cap 2", n)
	}
}

func TestValidationAndSources(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := testService(t, 20)
	owner := account(t, st, "owner")

	if _, err := svc.Create(ctx, owner, "", "github"); err == nil {
		t.Fatal("empty name should fail")
	}
	if _, err := svc.Create(ctx, owner, strings.Repeat("x", 65), "github"); err == nil {
		t.Fatal("over-long name should fail")
	}
	_, err := svc.Create(ctx, owner, "s", "carrier-pigeon")
	if !errors.Is(err, ErrBadSource) {
		t.Fatalf("unknown source: want ErrBadSource, got %v", err)
	}
	if !strings.Contains(err.Error(), "github") {
		t.Fatalf("error should list valid sources: %v", err)
	}
}

func TestMutationRateLimit(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := testService(t, 100)
	owner := account(t, st, "hammer")

	// The burst (10) is consumed by creates; the 11th mutation within the
	// window is rejected — while reads stay unaffected.
	for i := 0; i < mutationBurst; i++ {
		if _, err := svc.Create(ctx, owner, "s", "generic"); err != nil {
			t.Fatalf("create %d: %v", i, err)
		}
	}
	if _, err := svc.Create(ctx, owner, "overflow", "generic"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("create beyond burst: want ErrRateLimited, got %v", err)
	}
	if items, err := svc.List(ctx, owner); err != nil || len(items) != mutationBurst {
		t.Fatalf("list should be unaffected: %v, %d", err, len(items))
	}
}

func TestStripeSetSecretFlow(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := testService(t, 20)
	owner := account(t, st, "owner")

	created, err := svc.Create(ctx, owner, "payments", "stripe")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created.Secret != "" {
		t.Fatal("stripe create shows no secret — Stripe generates it")
	}
	if err := svc.SetSecret(ctx, owner, created.Stream.ID, SetSecretRequest{Secret: "whsec_stripe_generated"}); err != nil {
		t.Fatalf("set secret: %v", err)
	}
	// Rotate is unsupported for stripe.
	if _, err := svc.Rotate(ctx, owner, created.Stream.ID); !errors.Is(err, ingest.ErrUnsupported) {
		t.Fatalf("stripe rotate: want ErrUnsupported, got %v", err)
	}
	// GitHub refuses set_stream_secret.
	gh, err := svc.Create(ctx, owner, "hooks", "github")
	if err != nil {
		t.Fatalf("create github: %v", err)
	}
	if err := svc.SetSecret(ctx, owner, gh.Stream.ID, SetSecretRequest{Secret: "x"}); !errors.Is(err, ingest.ErrUnsupported) {
		t.Fatalf("github set secret: want ErrUnsupported, got %v", err)
	}
	gen, err := svc.Create(ctx, owner, "catch-all", "generic")
	if err != nil {
		t.Fatalf("create generic: %v", err)
	}
	if err := svc.SetSecret(ctx, owner, gen.Stream.ID, SetSecretRequest{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty generic secret: want ErrInvalid, got %v", err)
	}
	if err := svc.SetSecret(ctx, owner, gen.Stream.ID, SetSecretRequest{Secret: "tok", AcceptUnauthenticated: true}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("secret and flag together: want ErrInvalid, got %v", err)
	}
}

// TestGenericQueryTokenOptIn pins issue #19 at the service seam: the
// tri-state flag crosses both faces' shared path here — an explicit
// value never combines with accept_unauthenticated, an arm lands in the
// stored config, a plain secret change preserves it (the anti-trap: a
// config rebuilt from the request alone would silently turn the
// transport back off), and only an explicit false disarms it.
func TestGenericQueryTokenOptIn(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := testService(t, 20)
	owner := account(t, st, "query-owner")

	created, err := svc.Create(ctx, owner, "catch-all", "generic")
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	yes, no := true, false
	if err := svc.SetSecret(ctx, owner, created.Stream.ID, SetSecretRequest{AcceptUnauthenticated: true, AllowQueryToken: &yes}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("flag and accept_unauthenticated together: want ErrInvalid, got %v", err)
	}
	if err := svc.SetSecret(ctx, owner, created.Stream.ID, SetSecretRequest{Secret: "tok-q", AllowQueryToken: &yes}); err != nil {
		t.Fatalf("arm: %v", err)
	}
	status := func() map[string]any {
		t.Helper()
		raw, err := st.GetIngestConfig(ctx, created.Stream.ID)
		if err != nil {
			t.Fatalf("config: %v", err)
		}
		m, err := ingest.GenericAdapter{}.Status(raw)
		if err != nil {
			t.Fatalf("status: %v", err)
		}
		return m
	}
	if got := status(); got["query_token"] != true {
		t.Fatalf("arm did not land: %v", got)
	}
	if err := svc.SetSecret(ctx, owner, created.Stream.ID, SetSecretRequest{Secret: "tok-q2"}); err != nil {
		t.Fatalf("plain secret change on an armed stream: %v", err)
	}
	if got := status(); got["query_token"] != true {
		t.Fatalf("a plain secret change disarmed the query transport: %v", got)
	}
	if err := svc.SetSecret(ctx, owner, created.Stream.ID, SetSecretRequest{Secret: "tok-h", AllowQueryToken: &no}); err != nil {
		t.Fatalf("disarm: %v", err)
	}
	if got := status(); got["query_token"] != false {
		t.Fatalf("explicit false did not disarm: %v", got)
	}
}
