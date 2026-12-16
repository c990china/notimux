package mcp

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/typograph/notimux/internal/auth"
	"github.com/typograph/notimux/internal/core/logtest"
	"github.com/typograph/notimux/internal/delivery/memtest"
	"github.com/typograph/notimux/internal/store"
)

func TestWebhookRevokeStopsCreatorDelivery(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, t.TempDir()+"/revoke.db")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	log := logtest.NewMem()
	queue := memtest.New(log)

	recv := newDeliveryReceiver()
	rs := httptest.NewTLSServer(recv)
	t.Cleanup(rs.Close)

	acct, err := st.CreateAccount(ctx, "revoke-owner")
	if err != nil {
		t.Fatalf("account: %v", err)
	}
	tokA, _, err := st.CreateToken(ctx, acct.ID, "a")
	if err != nil {
		t.Fatalf("token a: %v", err)
	}
	tokB, _, err := st.CreateToken(ctx, acct.ID, "b")
	if err != nil {
		t.Fatalf("token b: %v", err)
	}

	mk := func(name, eventID, creator string) store.WebhookSubscription {
		t.Helper()
		strm, err := st.CreateStream(ctx, acct.ID, name, "github")
		if err != nil {
			t.Fatalf("stream: %v", err)
		}
		now := time.Now()
		sub := store.WebhookSubscription{
			ID:             "sub_" + name,
			OwnerAccount:   acct.ID,
			StreamID:       strm.ID,
			URL:            rs.URL,
			EventName:      "github.webhook",
			Arguments:      `{"stream":"` + strm.ID + `"}`,
			Secret:         testWhsec(t),
			Status:         store.WebhookSubActive,
			ExpiresAt:      now.Add(time.Hour),
			CreatedAt:      now,
			UpdatedAt:      now,
			CreatedByToken: creator,
		}
		if err := st.UpsertWebhookSubscription(ctx, &sub, time.Hour); err != nil {
			t.Fatalf("upsert: %v", err)
		}
		appendEnvelope(t, log, strm.ID, eventID, now)
		if err := queue.Ensure(ctx, strm.ID, sub.ID, 0); err != nil {
			t.Fatalf("ensure: %v", err)
		}
		return sub
	}
	subA := mk("a", "evt_a", tokA.ID)
	subB := mk("b", "evt_b", tokB.ID)

	grants, err := st.RevokeToken(ctx, acct.ID, tokA.ID)
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if len(grants) != 1 || grants[0].ID != subA.ID {
		t.Fatalf("grants = %+v", grants)
	}
	if err := queue.Remove(ctx, subA.StreamID, subA.ID); err != nil {
		t.Fatalf("remove: %v", err)
	}

	srv := New(Options{
		Store:               st,
		Log:                 log,
		Queue:               queue,
		Version:             "test",
		Logger:              noopLogger(),
		WebhookAllowPrivate: true,
		WebhookTLS:          &tls.Config{InsecureSkipVerify: true},
	})

	// The row is gone. An in-flight deliver of the stale struct must
	// not POST, including when the consumer is still there.
	if err := queue.Ensure(ctx, subA.StreamID, subA.ID, 0); err != nil {
		t.Fatalf("re-ensure: %v", err)
	}
	srv.engine.deliver(ctx, subA)
	if posts := recv.eventPosts(); len(posts) != 0 {
		t.Fatalf("revoked creator still delivered: %+v", posts)
	}

	srv.engine.deliver(ctx, subB)
	posts := recv.eventPosts()
	if len(posts) != 1 || posts[0].Key != "evt_b" {
		t.Fatalf("other token's delivery = %+v", posts)
	}
}

func TestListAndDeleteSubscriptions(t *testing.T) {
	ctx := context.Background()
	ts, st, _, srv := newTestStack(t, Options{Queue: memtest.New(logtest.NewMem())})
	_ = srv
	acct, err := st.CreateAccount(ctx, "lister")
	if err != nil {
		t.Fatalf("account: %v", err)
	}
	tok, plaintext, err := st.CreateToken(ctx, acct.ID, "default")
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	secret := testWhsec(t)
	now := time.Now().UTC().Truncate(time.Second)
	sub := store.WebhookSubscription{
		ID:             "sub_list",
		OwnerAccount:   acct.ID,
		StreamID:       "strm_list",
		URL:            "https://cb.example/list",
		EventName:      "github.webhook",
		Arguments:      `{"stream":"strm_list"}`,
		Secret:         secret,
		Status:         store.WebhookSubActive,
		ExpiresAt:      now.Add(time.Hour),
		CreatedAt:      now,
		UpdatedAt:      now,
		CreatedByToken: tok.ID,
	}
	if err := st.UpsertWebhookSubscription(ctx, &sub, time.Hour); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	// A pre-fix row: no creator. Revoke must leave it, and delete-by-id
	// must be able to remove it.
	legacy := sub
	legacy.ID = "sub_legacy"
	legacy.URL = "https://cb.example/legacy"
	legacy.Arguments = `{"stream":"strm_legacy"}`
	legacy.StreamID = "strm_legacy"
	legacy.CreatedByToken = ""
	legacy.Secret = testWhsec(t)
	if err := st.UpsertWebhookSubscription(ctx, &legacy, time.Hour); err != nil {
		t.Fatalf("legacy: %v", err)
	}

	cs := connect(ctx, t, ts, plaintext)
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "list_subscriptions"})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if res.IsError {
		t.Fatalf("list error: %+v", res.Content)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), secret) || strings.Contains(string(raw), legacy.Secret) {
		t.Fatalf("list returned a secret: %s", raw)
	}
	out, ok := res.StructuredContent.(map[string]any)
	if !ok {
		t.Fatalf("structured: %+v", res.StructuredContent)
	}
	listed, _ := out["subscriptions"].([]any)
	if len(listed) != 2 {
		t.Fatalf("subscriptions = %v", out)
	}
	var sawURL bool
	for _, item := range listed {
		row, _ := item.(map[string]any)
		if row["url"] == "https://cb.example/list" {
			sawURL = true
		}
		if _, secretField := row["secret"]; secretField {
			t.Fatal("subscription view has a secret field")
		}
	}
	if !sawURL {
		t.Fatalf("list missed the URL: %v", out)
	}

	otherAcct, err := st.CreateAccount(ctx, "other")
	if err != nil {
		t.Fatalf("other: %v", err)
	}
	_, otherToken, err := st.CreateToken(ctx, otherAcct.ID, "default")
	if err != nil {
		t.Fatalf("other token: %v", err)
	}
	other := connect(ctx, t, ts, otherToken)
	foreign, err := other.CallTool(ctx, &mcp.CallToolParams{
		Name:      "delete_subscription",
		Arguments: map[string]any{"subscription_id": "sub_list"},
	})
	if err != nil || !foreign.IsError {
		t.Fatalf("foreign delete: err=%v res=%+v", err, foreign)
	}
	if _, err := st.GetWebhookSubscription(ctx, "sub_list"); err != nil {
		t.Fatalf("foreign delete removed the row: %v", err)
	}

	if _, err := st.RevokeToken(ctx, acct.ID, tok.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, err := st.GetWebhookSubscription(ctx, "sub_list"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("creator grant should be gone: %v", err)
	}
	if _, err := st.GetWebhookSubscription(ctx, "sub_legacy"); err != nil {
		t.Fatalf("NULL creator should survive revoke: %v", err)
	}

	// The revoked token cannot call the tool. A second token on the
	// account can delete the unattributed row.
	_, keeper, err := st.CreateToken(ctx, acct.ID, "keeper")
	if err != nil {
		t.Fatalf("keeper: %v", err)
	}
	keep := connect(ctx, t, ts, keeper)
	deleted := callTool(t, keep, "delete_subscription", map[string]any{"subscription_id": "sub_legacy"})
	if deleted["status"] != "deleted" {
		t.Fatalf("delete = %v", deleted)
	}
	if _, err := st.GetWebhookSubscription(ctx, "sub_legacy"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("legacy row after delete: %v", err)
	}
}

func TestCallerTokenFromHeader(t *testing.T) {
	ctx := context.Background()
	_, st, _, srv := newTestStack(t, Options{})
	acct, err := st.CreateAccount(ctx, "header-probe")
	if err != nil {
		t.Fatalf("account: %v", err)
	}
	_, plaintext, err := st.CreateToken(ctx, acct.ID, "default")
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	hdr := auth.WithAuthorization(ctx, "Bearer "+plaintext)
	owner, tokenID, err := srv.caller(hdr, nil)
	if err != nil || owner.ID != acct.ID || tokenID == "" {
		t.Fatalf("header caller: %v %q %v", owner, tokenID, err)
	}
	listed, err := st.ListTokens(ctx, acct.ID)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if listed[0].LastUsedAt != nil {
		t.Fatal("header lookup wrote last_used_at")
	}
	if _, _, err := srv.caller(ctx, nil); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("no credentials: %v", err)
	}
}
