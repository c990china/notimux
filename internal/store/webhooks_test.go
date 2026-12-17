package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/typograph/notimux/internal/auth"
)

// The M6 review batch regression tests for the webhook registry. The
// sweep race was the production defect: a live re-subscribe of an old
// grant reads as a crashed handshake if the sweep filters on created_at
// (the upsert keeps it) — it must filter on updated_at (the upsert
// refreshes it).

func newWebhookRow(owner, id string, status string, created, updated time.Time) WebhookSubscription {
	return WebhookSubscription{
		ID:           id,
		OwnerAccount: owner,
		StreamID:     "strm_ws_" + id,
		URL:          "https://cb.example.com/" + id,
		EventName:    "github.webhook",
		Arguments:    `{"stream":"strm_ws_` + id + `"}`,
		Secret:       "whsec_registrytest",
		Status:       status,
		ExpiresAt:    updated.Add(24 * time.Hour),
		CreatedAt:    created,
		UpdatedAt:    updated,
	}
}

func TestStalePendingSweepUsesUpdatedNotCreated(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	acct, err := st.CreateAccount(ctx, "sweep-probe")
	if err != nil {
		t.Fatalf("account: %v", err)
	}

	old := time.Now().Add(-48 * time.Hour)
	fresh := time.Now()

	// The original subscribe, two days ago (pending — its handshake
	// crashed then, or it is simply the row a renewal will land on).
	original := newWebhookRow(acct.ID, "sub_orig", WebhookSubPending, old, old)
	if err := st.UpsertWebhookSubscription(ctx, &original, time.Hour); err != nil {
		t.Fatalf("upsert original: %v", err)
	}

	// The renewal, now: same identity key, fresh secret/TTL, pending
	// while its handshake runs. The upsert keeps the row's original
	// created_at and refreshes updated_at — exactly the shape a
	// created_at filter would wrongly sweep mid-handshake.
	renewal := original
	renewal.ID = "sub_renew" // discarded: the conflict keeps the row's id
	renewal.Secret = "whsec_renewed"
	renewal.Status = WebhookSubPending
	renewal.UpdatedAt = fresh
	if err := st.UpsertWebhookSubscription(ctx, &renewal, time.Hour); err != nil {
		t.Fatalf("upsert renewal: %v", err)
	}
	if renewal.ID != original.ID {
		t.Fatalf("renewal minted a new id: %q vs %q", renewal.ID, original.ID)
	}

	// A genuinely crashed handshake on another key: stale everywhere.
	crashed := newWebhookRow(acct.ID, "sub_dead", WebhookSubPending, old, old)
	if err := st.UpsertWebhookSubscription(ctx, &crashed, time.Hour); err != nil {
		t.Fatalf("upsert crashed: %v", err)
	}

	swept, err := st.ListStalePendingWebhookSubscriptions(ctx, fresh.Add(-15*time.Minute))
	if err != nil {
		t.Fatalf("list stale: %v", err)
	}
	for _, sub := range swept {
		if sub.ID == original.ID {
			t.Fatalf("live renewal (stale created_at, fresh updated_at) was swept: %+v", sub)
		}
	}
	foundDead := false
	for _, sub := range swept {
		if sub.ID == crashed.ID {
			foundDead = true
		}
	}
	if !foundDead {
		t.Fatalf("crashed handshake (stale updated_at) was not swept: %+v", swept)
	}
}

// TestDeleteWebhookSubscriptionIfPending pins the conditional cleanup
// the first-subscribe failure path depends on: the delete lands only
// while the row is still pending — a row a concurrent retry's refresh
// activated is not the failed call's to delete.
func TestDeleteWebhookSubscriptionIfPending(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	acct, err := st.CreateAccount(ctx, "owner")
	if err != nil {
		t.Fatalf("account: %v", err)
	}

	// A pending row: the failed first subscribe's own mint — deleted.
	pending := newWebhookRow(acct.ID, "sub_pending", WebhookSubPending, time.Now(), time.Now())
	if err := st.UpsertWebhookSubscription(ctx, &pending, time.Hour); err != nil {
		t.Fatalf("upsert pending: %v", err)
	}
	if err := st.DeleteWebhookSubscriptionIfPending(ctx, pending.ID); err != nil {
		t.Fatalf("delete pending: %v", err)
	}
	if _, err := st.GetWebhookSubscription(ctx, pending.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pending row survived its own cleanup: %v", err)
	}

	// An active row: a retry's activated grant — not the caller's.
	active := newWebhookRow(acct.ID, "sub_active", WebhookSubActive, time.Now(), time.Now())
	if err := st.UpsertWebhookSubscription(ctx, &active, time.Hour); err != nil {
		t.Fatalf("upsert active: %v", err)
	}
	if err := st.DeleteWebhookSubscriptionIfPending(ctx, active.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("conditional delete touched an active row: %v", err)
	}
	if _, err := st.GetWebhookSubscription(ctx, active.ID); err != nil {
		t.Fatalf("active row did not survive: %v", err)
	}
}

func TestWebhookGrantAttributesCreator(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	acct, err := st.CreateAccount(ctx, "owner")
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

	now := time.Now().UTC().Truncate(time.Second)
	sub := WebhookSubscription{
		ID:             "sub_attr",
		OwnerAccount:   acct.ID,
		StreamID:       "strm_1",
		URL:            "https://cb.example/hook",
		EventName:      "github.webhook",
		Arguments:      `{"stream":"strm_1"}`,
		Secret:         "whsec_one",
		Status:         WebhookSubActive,
		ExpiresAt:      now.Add(time.Hour),
		CreatedAt:      now,
		UpdatedAt:      now,
		CreatedByToken: tokA.ID,
	}
	if err := st.UpsertWebhookSubscription(ctx, &sub, time.Hour); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if sub.CreatedByToken != tokA.ID {
		t.Fatalf("creator = %q", sub.CreatedByToken)
	}

	// A refresh from B does not adopt the grant.
	refreshed := sub
	refreshed.Secret = "whsec_two"
	refreshed.ExpiresAt = now.Add(2 * time.Hour)
	refreshed.UpdatedAt = now.Add(time.Minute)
	refreshed.CreatedByToken = tokB.ID
	if err := st.UpsertWebhookSubscription(ctx, &refreshed, time.Hour); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if refreshed.CreatedByToken != tokA.ID {
		t.Fatalf("refresh moved creator to %q", refreshed.CreatedByToken)
	}
	if !refreshed.ExpiresAt.Equal(now.Add(2 * time.Hour)) {
		t.Fatalf("expiry = %v, want the refresh", refreshed.ExpiresAt)
	}
	if refreshed.Secret != "whsec_two" {
		t.Fatalf("secret = %q", refreshed.Secret)
	}
}

func TestWebhookRefreshDoesNotResurrectRevokedCreator(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	acct, err := st.CreateAccount(ctx, "owner")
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
	now := time.Now().UTC().Truncate(time.Second)
	sub := WebhookSubscription{
		ID:             "sub_dead",
		OwnerAccount:   acct.ID,
		StreamID:       "strm_1",
		URL:            "https://cb.example/dead",
		EventName:      "github.webhook",
		Arguments:      `{"stream":"strm_1"}`,
		Secret:         "whsec_old",
		Status:         WebhookSubActive,
		ExpiresAt:      now.Add(time.Hour),
		CreatedAt:      now,
		UpdatedAt:      now,
		CreatedByToken: tokA.ID,
	}
	if err := st.UpsertWebhookSubscription(ctx, &sub, time.Hour); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	// Revoke the creator without the grant-delete path, so the row is
	// still there when the refresh lands.
	if _, err := st.db.ExecContext(ctx, `UPDATE tokens SET revoked_at = ? WHERE id = ?`, formatTime(time.Now()), tokA.ID); err != nil {
		t.Fatalf("stamp revoked: %v", err)
	}

	refreshed := sub
	refreshed.Secret = "whsec_new"
	refreshed.ExpiresAt = now.Add(3 * time.Hour)
	refreshed.UpdatedAt = now.Add(time.Minute)
	refreshed.CreatedByToken = tokB.ID
	if err := st.UpsertWebhookSubscription(ctx, &refreshed, time.Hour); !errors.Is(err, ErrCreatorRevoked) {
		t.Fatalf("refresh of revoked creator: %v", err)
	}
	if _, err := st.GetWebhookSubscription(ctx, sub.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("dead grant should not survive the refused refresh: %v", err)
	}

	// The row is gone, so B subscribing to the same URL is a new grant.
	again := sub
	again.ID = "sub_new"
	again.CreatedByToken = tokB.ID
	again.ExpiresAt = now.Add(4 * time.Hour)
	if err := st.UpsertWebhookSubscription(ctx, &again, time.Hour); err != nil {
		t.Fatalf("new grant: %v", err)
	}
	if again.CreatedByToken != tokB.ID {
		t.Fatalf("new grant creator = %q", again.CreatedByToken)
	}
}

func TestRevokeDeletesOnlyCreatorGrants(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	acct, err := st.CreateAccount(ctx, "owner")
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
	now := time.Now().UTC().Truncate(time.Second)
	mk := func(id, url, creator string) {
		t.Helper()
		sub := WebhookSubscription{
			ID:             id,
			OwnerAccount:   acct.ID,
			StreamID:       "strm_" + id,
			URL:            url,
			EventName:      "github.webhook",
			Arguments:      `{"stream":"strm_` + id + `"}`,
			Secret:         "whsec_" + id,
			Status:         WebhookSubActive,
			ExpiresAt:      now.Add(time.Hour),
			CreatedAt:      now,
			UpdatedAt:      now,
			CreatedByToken: creator,
		}
		if err := st.UpsertWebhookSubscription(ctx, &sub, time.Hour); err != nil {
			t.Fatalf("upsert %s: %v", id, err)
		}
	}
	mk("sub_a", "https://cb.example/a", tokA.ID)
	mk("sub_b", "https://cb.example/b", tokB.ID)
	mk("sub_old", "https://cb.example/old", "")

	grants, err := st.RevokeToken(ctx, acct.ID, tokA.ID)
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if len(grants) != 1 || grants[0].ID != "sub_a" || grants[0].StreamID != "strm_sub_a" {
		t.Fatalf("deleted grants = %+v", grants)
	}
	if _, err := st.GetWebhookSubscription(ctx, "sub_a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("A's grant should be gone: %v", err)
	}
	if _, err := st.GetWebhookSubscription(ctx, "sub_b"); err != nil {
		t.Fatalf("B's grant should survive: %v", err)
	}
	old, err := st.GetWebhookSubscription(ctx, "sub_old")
	if err != nil {
		t.Fatalf("NULL creator should survive revoke: %v", err)
	}
	if old.CreatedByToken != "" {
		t.Fatalf("NULL creator became %q", old.CreatedByToken)
	}

	// A foreign id is not found. The NULL row can be deleted by its owner.
	other, err := st.CreateAccount(ctx, "other")
	if err != nil {
		t.Fatalf("other: %v", err)
	}
	if _, err := st.DeleteWebhookSubscriptionForOwner(ctx, other.ID, "sub_old"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign delete: %v", err)
	}
	deleted, err := st.DeleteWebhookSubscriptionForOwner(ctx, acct.ID, "sub_old")
	if err != nil {
		t.Fatalf("delete by id: %v", err)
	}
	if deleted.URL != "https://cb.example/old" {
		t.Fatalf("deleted url = %q", deleted.URL)
	}
	if _, err := st.GetWebhookSubscription(ctx, "sub_old"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted row still present: %v", err)
	}
}

func TestTokenRevokedDoesNotTouchUsage(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	acct, err := st.CreateAccount(ctx, "owner")
	if err != nil {
		t.Fatalf("account: %v", err)
	}
	tok, plaintext, err := st.CreateToken(ctx, acct.ID, "a")
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	revoked, err := st.TokenRevoked(ctx, tok.ID)
	if err != nil || revoked {
		t.Fatalf("live token: revoked=%v err=%v", revoked, err)
	}
	missing, err := st.TokenRevoked(ctx, "tok_missing")
	if err != nil || !missing {
		t.Fatalf("missing token: revoked=%v err=%v", missing, err)
	}
	p, err := st.PrincipalByTokenHash(ctx, auth.HashToken(plaintext))
	if err != nil || p.TokenID != tok.ID {
		t.Fatalf("lookup: %+v, %v", p, err)
	}
	listed, err := st.ListTokens(ctx, acct.ID)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if listed[0].LastUsedAt != nil {
		t.Fatal("token lookup wrote last_used_at")
	}
	if _, err := st.RevokeToken(ctx, acct.ID, tok.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	revoked, err = st.TokenRevoked(ctx, tok.ID)
	if err != nil || !revoked {
		t.Fatalf("revoked token: revoked=%v err=%v", revoked, err)
	}
}
