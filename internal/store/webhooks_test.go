package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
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

// TestUpsertPendingRefusedOnActiveRow pins the conflict clause's
// wholesale refusal (issues #29, #40): a stale first subscribe's
// pending upsert can land after a sibling cache-hit call activated
// the same identity key, and none of its terms may reach the live
// row — not status, not secret, not expiry, not a rotation armed,
// not even updated_at. The loser's failure cleanup keys on the
// surviving active status. The legitimate writers stay unguarded: a
// pending-over-pending renewal and the active-over-pending healing
// retry take their callers' terms in full (an active-over-active
// refresh is pinned by TestWebhookGrantAttributesCreator).
func TestUpsertPendingRefusedOnActiveRow(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	acct, err := st.CreateAccount(ctx, "owner")
	if err != nil {
		t.Fatalf("account: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)

	// The sibling's activation: the grant is live.
	active := newWebhookRow(acct.ID, "sub_live", WebhookSubActive, now, now)
	if err := st.UpsertWebhookSubscription(ctx, &active, time.Hour); err != nil {
		t.Fatalf("upsert active: %v", err)
	}

	// The stale first subscribe: same identity key, its own status
	// pending, its own secret, expiry, and clock — the conflict must
	// refuse the whole write. The read-back carries the surviving
	// row, which the caller's failure cleanup keys on.
	stale := active
	stale.Secret = "whsec_stale"
	stale.Status = WebhookSubPending
	stale.ExpiresAt = now.Add(48 * time.Hour)
	stale.UpdatedAt = now.Add(time.Minute)
	if err := st.UpsertWebhookSubscription(ctx, &stale, time.Hour); err != nil {
		t.Fatalf("upsert stale: %v", err)
	}
	if stale.Status != WebhookSubActive {
		t.Fatalf("read-back status = %q, want the surviving active", stale.Status)
	}
	row, err := st.GetWebhookSubscriptionByKey(ctx, acct.ID, active.URL, active.EventName, active.Arguments)
	if err != nil {
		t.Fatalf("row: %v", err)
	}
	if row.ID != active.ID || row.Status != WebhookSubActive {
		t.Fatalf("row = id %s status %s, want the live grant undemoted", row.ID, row.Status)
	}
	if row.Secret != active.Secret {
		t.Fatalf("secret = %q, want the winner's (the whole write is refused)", row.Secret)
	}
	if !row.ExpiresAt.Equal(active.ExpiresAt) {
		t.Fatalf("expiry = %v, want the winner's %v", row.ExpiresAt, active.ExpiresAt)
	}
	if row.PrevSecret != "" || row.PrevSecretExpires != nil {
		t.Fatalf("refused write armed a rotation: prev=%q expires=%v", row.PrevSecret, row.PrevSecretExpires)
	}
	if !row.UpdatedAt.Equal(active.UpdatedAt) {
		t.Fatalf("updated_at = %v, want untouched %v", row.UpdatedAt, active.UpdatedAt)
	}

	// A renewal of a crashed handshake — pending over pending — takes
	// its caller's terms: the sweeper's crash-recovery path depends
	// on the fresh write landing.
	crashed := newWebhookRow(acct.ID, "sub_crashed", WebhookSubPending, now, now)
	if err := st.UpsertWebhookSubscription(ctx, &crashed, time.Hour); err != nil {
		t.Fatalf("upsert crashed: %v", err)
	}
	renewal := crashed
	renewal.Secret = "whsec_renewed"
	renewal.ExpiresAt = now.Add(48 * time.Hour)
	renewal.UpdatedAt = now.Add(time.Minute)
	if err := st.UpsertWebhookSubscription(ctx, &renewal, time.Hour); err != nil {
		t.Fatalf("upsert renewal: %v", err)
	}
	row, err = st.GetWebhookSubscriptionByKey(ctx, acct.ID, crashed.URL, crashed.EventName, crashed.Arguments)
	if err != nil {
		t.Fatalf("renewal row: %v", err)
	}
	if row.Status != WebhookSubPending || row.Secret != "whsec_renewed" || !row.ExpiresAt.Equal(now.Add(48*time.Hour)) {
		t.Fatalf("renewal terms did not land: status %s secret %q expires %v",
			row.Status, row.Secret, row.ExpiresAt)
	}

	// The healing retry — active over pending — is legitimate and
	// takes its caller's terms in full.
	pending := newWebhookRow(acct.ID, "sub_pending", WebhookSubPending, now, now)
	if err := st.UpsertWebhookSubscription(ctx, &pending, time.Hour); err != nil {
		t.Fatalf("upsert pending: %v", err)
	}
	healing := pending
	healing.Secret = "whsec_healed"
	healing.ExpiresAt = now.Add(72 * time.Hour)
	healing.Status = WebhookSubActive
	if err := st.UpsertWebhookSubscription(ctx, &healing, time.Hour); err != nil {
		t.Fatalf("upsert healing: %v", err)
	}
	if healing.Status != WebhookSubActive {
		t.Fatalf("healing upsert read back %q", healing.Status)
	}
	if healing.Secret != "whsec_healed" || !healing.ExpiresAt.Equal(now.Add(72*time.Hour)) {
		t.Fatalf("healing terms did not land: secret %q expires %v", healing.Secret, healing.ExpiresAt)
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

// TestWebhookSameSecretRefreshKeepsRotationGrace pins issue #10: a
// re-upsert of the SAME secret — an RPC retry after a lost response, a
// plain TTL refresh — is not a rotation. Ciphertext comparison said it
// was: sealConfig mints a random GCM nonce, so two seals of one secret
// never compare equal, and every refresh inside the grace hour
// overwrote prev_secret with a seal of the current secret. Both storage
// modes pin it; the sealed one is the production path.
func TestWebhookSameSecretRefreshKeepsRotationGrace(t *testing.T) {
	run := func(t *testing.T, st *Store) {
		ctx := context.Background()
		acct, err := st.CreateAccount(ctx, "grace-owner")
		if err != nil {
			t.Fatalf("account: %v", err)
		}
		now := time.Now().UTC().Truncate(time.Second)
		mk := func(secret string, at time.Time) WebhookSubscription {
			return WebhookSubscription{
				ID:           "sub_gr",
				OwnerAccount: acct.ID,
				StreamID:     "strm_ws_gr",
				URL:          "https://cb.example.com/gr",
				EventName:    "github.webhook",
				Arguments:    `{"stream":"strm_ws_gr"}`,
				Secret:       secret,
				Status:       WebhookSubActive,
				ExpiresAt:    at.Add(24 * time.Hour),
				CreatedAt:    at,
				UpdatedAt:    at,
			}
		}
		key := func(sub WebhookSubscription) WebhookSubscription {
			row, err := st.GetWebhookSubscriptionByKey(ctx, sub.OwnerAccount, sub.URL, sub.EventName, sub.Arguments)
			if err != nil {
				t.Fatalf("row: %v", err)
			}
			return row
		}

		// Subscribe under A, rotate to B, then re-upsert B — the
		// retry — all within the grace hour.
		subA := mk("whsec_old", now)
		if err := st.UpsertWebhookSubscription(ctx, &subA, time.Hour); err != nil {
			t.Fatalf("upsert A: %v", err)
		}
		rot := mk("whsec_new", now.Add(time.Minute))
		if err := st.UpsertWebhookSubscription(ctx, &rot, time.Hour); err != nil {
			t.Fatalf("rotate A→B: %v", err)
		}
		afterRot := key(rot)
		if afterRot.Secret != "whsec_new" || afterRot.PrevSecret != "whsec_old" {
			t.Fatalf("rotation did not arm the grace: secret=%q prev=%q", afterRot.Secret, afterRot.PrevSecret)
		}
		if afterRot.PrevSecretExpires == nil {
			t.Fatal("rotation did not set a grace expiry")
		}

		// The re-upsert of the same secret inside the grace window:
		// the grace must survive it untouched.
		retry := mk("whsec_new", now.Add(2*time.Minute))
		if err := st.UpsertWebhookSubscription(ctx, &retry, time.Hour); err != nil {
			t.Fatalf("retry B: %v", err)
		}
		afterRetry := key(retry)
		if afterRetry.Secret != "whsec_new" {
			t.Fatalf("retry moved the secret: %q", afterRetry.Secret)
		}
		if afterRetry.PrevSecret != "whsec_old" {
			t.Fatalf("same-secret upsert wiped the rotation grace: prev=%q want %q", afterRetry.PrevSecret, "whsec_old")
		}
		if !afterRetry.PrevSecretExpires.Equal(*afterRot.PrevSecretExpires) {
			t.Fatalf("same-secret upsert re-armed the grace: expires=%v want %v",
				afterRetry.PrevSecretExpires, afterRot.PrevSecretExpires)
		}

		// A genuine second rotation still moves the grace.
		rot2 := mk("whsec_third", now.Add(3*time.Minute))
		if err := st.UpsertWebhookSubscription(ctx, &rot2, time.Hour); err != nil {
			t.Fatalf("rotate B→C: %v", err)
		}
		if key(rot2).PrevSecret != "whsec_new" {
			t.Fatalf("second rotation did not move the grace: prev=%q want %q", key(rot2).PrevSecret, "whsec_new")
		}
	}

	t.Run("sealed", func(t *testing.T) {
		dir := t.TempDir()
		run(t, openEncrypted(t, dir+"/n.db", "", make([]byte, 32)))
	})
	t.Run("plaintext at rest", func(t *testing.T) {
		run(t, testStore(t))
	})
}

// TestWebhookLegacyRowWithoutFingerprintRotatesOnce pins the migration
// 0007 backfill semantics: rows written before the fingerprint column
// have NULL, which never equals the incoming fingerprint, so their first
// refresh takes the rotate branch — a same-secret refresh arms a
// same-secret grace (harmless: both signatures verify) rather than
// silently skipping a real rotation. The write stamps the fingerprint,
// so the behavior is once per row.
func TestWebhookLegacyRowWithoutFingerprintRotatesOnce(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	acct, err := st.CreateAccount(ctx, "legacy-fp")
	if err != nil {
		t.Fatalf("account: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)

	// A row minted the pre-0007 way: no fingerprint.
	if _, err := st.db.ExecContext(ctx, `
		INSERT INTO webhook_subscriptions
			(id, owner_account, stream_id, url, event_name, arguments,
			 secret, status, expires_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"sub_legacy_fp", acct.ID, "strm_ws_legacy_fp", "https://cb.example.com/legacy",
		"github.webhook", `{"stream":"strm_ws_legacy_fp"}`,
		"whsec_legacy", WebhookSubActive,
		formatTime(now.Add(24*time.Hour)), formatTime(now), formatTime(now),
	); err != nil {
		t.Fatalf("seed legacy row: %v", err)
	}

	// First refresh, same secret: the NULL fingerprint never matches,
	// so the row rotates once — and the write stamps the token.
	same := WebhookSubscription{
		ID:           "sub_legacy_fp",
		OwnerAccount: acct.ID,
		StreamID:     "strm_ws_legacy_fp",
		URL:          "https://cb.example.com/legacy",
		EventName:    "github.webhook",
		Arguments:    `{"stream":"strm_ws_legacy_fp"}`,
		Secret:       "whsec_legacy",
		Status:       WebhookSubActive,
		ExpiresAt:    now.Add(48 * time.Hour),
		CreatedAt:    now,
		UpdatedAt:    now.Add(time.Minute),
	}
	if err := st.UpsertWebhookSubscription(ctx, &same, time.Hour); err != nil {
		t.Fatalf("refresh legacy row: %v", err)
	}
	row, err := st.GetWebhookSubscriptionByKey(ctx, acct.ID, same.URL, same.EventName, same.Arguments)
	if err != nil {
		t.Fatalf("row after first refresh: %v", err)
	}
	if row.PrevSecret != "whsec_legacy" {
		t.Fatalf("legacy row's first refresh did not rotate: prev=%q", row.PrevSecret)
	}
	var fp string
	if err := st.db.QueryRowContext(ctx,
		`SELECT secret_fingerprint FROM webhook_subscriptions WHERE id = ?`, row.ID,
	).Scan(&fp); err != nil {
		t.Fatalf("read fingerprint: %v", err)
	}
	if fp == "" {
		t.Fatal("first refresh did not stamp the fingerprint")
	}
	// Nothing is sealed here, so the token is the secret itself.
	if fp != "whsec_legacy" {
		t.Fatalf("plaintext-mode fingerprint = %q, want the secret", fp)
	}

	// Second refresh, same secret again: the stamped fingerprint
	// matches now, the spurious grace is kept as-is, never re-armed.
	again := same
	again.UpdatedAt = now.Add(2 * time.Minute)
	if err := st.UpsertWebhookSubscription(ctx, &again, time.Hour); err != nil {
		t.Fatalf("second refresh: %v", err)
	}
	row2, err := st.GetWebhookSubscriptionByKey(ctx, acct.ID, same.URL, same.EventName, same.Arguments)
	if err != nil {
		t.Fatalf("row after second refresh: %v", err)
	}
	if row2.PrevSecret != "whsec_legacy" || !row2.PrevSecretExpires.Equal(*row.PrevSecretExpires) {
		t.Fatalf("stamped row rotated again: prev=%q expires=%v want %q / %v",
			row2.PrevSecret, row2.PrevSecretExpires, row.PrevSecret, row.PrevSecretExpires)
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

// TestWebhookSecretBoundToRow pins issue #24's attack on the webhook
// side: a keyless database writer copies their own sealed secret onto
// another subscription's row. The copy does not open; the home row is
// unaffected.
func TestWebhookSecretBoundToRow(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st := openEncrypted(t, dir+"/n.db", "", make([]byte, 32))
	acct, err := st.CreateAccount(ctx, "bound")
	if err != nil {
		t.Fatalf("account: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)

	home := newWebhookRow(acct.ID, "sub_home", WebhookSubActive, now, now)
	home.Secret = "whsec_home"
	if err := st.UpsertWebhookSubscription(ctx, &home, time.Hour); err != nil {
		t.Fatalf("upsert home: %v", err)
	}
	victim := newWebhookRow(acct.ID, "sub_victim", WebhookSubActive, now, now)
	victim.Secret = "whsec_victim"
	if err := st.UpsertWebhookSubscription(ctx, &victim, time.Hour); err != nil {
		t.Fatalf("upsert victim: %v", err)
	}

	var blob string
	if err := st.db.QueryRowContext(ctx,
		`SELECT secret FROM webhook_subscriptions WHERE id = ?`, home.ID,
	).Scan(&blob); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx,
		`UPDATE webhook_subscriptions SET secret = ? WHERE id = ?`,
		blob, victim.ID,
	); err != nil {
		t.Fatal(err)
	}

	if _, err := st.GetWebhookSubscription(ctx, victim.ID); err == nil {
		t.Fatal("a blob copied onto another row should not open as that row")
	}
	row, err := st.GetWebhookSubscription(ctx, home.ID)
	if err != nil || row.Secret != "whsec_home" {
		t.Fatalf("home row should still open: %q, %v", row.Secret, err)
	}
}

// TestListDeliverableWebhookSubscriptionsSkipsUnreadableRow pins issue
// #52 at the store boundary: the strict list still fails on a row whose
// sealed secret does not open (#24's refusal is correct and unchanged),
// while the engine's skipping list returns the healthy rows, reports the
// bad one by identity, and never hands it back as deliverable.
func TestListDeliverableWebhookSubscriptionsSkipsUnreadableRow(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st := openEncrypted(t, dir+"/n.db", "", make([]byte, 32))
	acct, err := st.CreateAccount(ctx, "skip-probe")
	if err != nil {
		t.Fatalf("account: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)

	home := newWebhookRow(acct.ID, "sub_home", WebhookSubActive, now, now)
	home.Secret = "whsec_home"
	if err := st.UpsertWebhookSubscription(ctx, &home, time.Hour); err != nil {
		t.Fatalf("upsert home: %v", err)
	}
	victim := newWebhookRow(acct.ID, "sub_victim", WebhookSubActive, now, now)
	victim.Secret = "whsec_victim"
	if err := st.UpsertWebhookSubscription(ctx, &victim, time.Hour); err != nil {
		t.Fatalf("upsert victim: %v", err)
	}

	// The #24 shape: home's sealed blob copied verbatim onto victim.
	var blob string
	if err := st.db.QueryRowContext(ctx,
		`SELECT secret FROM webhook_subscriptions WHERE id = ?`, home.ID,
	).Scan(&blob); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx,
		`UPDATE webhook_subscriptions SET secret = ? WHERE id = ?`,
		blob, victim.ID,
	); err != nil {
		t.Fatal(err)
	}

	// The strict contract other callers rely on is untouched.
	if _, err := st.ListWebhookSubscriptions(ctx); err == nil {
		t.Fatal("strict list should still fail on an unopenable secret")
	}

	subs, bad, err := st.ListDeliverableWebhookSubscriptions(ctx)
	if err != nil {
		t.Fatalf("deliverable list: %v", err)
	}
	if len(bad) != 1 {
		t.Fatalf("bad rows = %d, want 1", len(bad))
	}
	got := bad[0]
	if got.ID != victim.ID || got.StreamID != victim.StreamID || got.OwnerAccount != acct.ID {
		t.Fatalf("bad row identity = %+v, want id %q stream %q owner %q",
			got, victim.ID, victim.StreamID, acct.ID)
	}
	if got.Err == nil {
		t.Fatal("bad row carries no unseal error")
	}
	if len(subs) != 1 || subs[0].ID != home.ID {
		t.Fatalf("deliverable rows = %+v, want only %q", subs, home.ID)
	}
	if subs[0].Secret != "whsec_home" {
		t.Fatalf("healthy secret = %q, want whsec_home", subs[0].Secret)
	}
}

// TestWebhookLegacyBlobResealOnRead: enc1-era secret and prev_secret
// blobs read through the old nil-AAD way, and the read re-seals both
// in place bound to the row — inline on the single-row path, deferred
// until the cursor closes on the list path.
func TestWebhookLegacyBlobResealOnRead(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := make([]byte, 32)
	st := openEncrypted(t, dir+"/n.db", "", key)
	acct, err := st.CreateAccount(ctx, "legacy-enc1")
	if err != nil {
		t.Fatalf("account: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	seed := func(id string) {
		t.Helper()
		if _, err := st.db.ExecContext(ctx, `
			INSERT INTO webhook_subscriptions
				(id, owner_account, stream_id, url, event_name, arguments,
				 secret, prev_secret, status, expires_at, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id, acct.ID, "strm_ws_"+id, "https://cb.example.com/"+id,
			"github.webhook", `{"stream":"strm_ws_`+id+`"}`,
			sealLegacy(t, key, []byte("whsec_"+id)),
			sealLegacy(t, key, []byte("whsec_prev_"+id)),
			WebhookSubActive,
			formatTime(now.Add(24*time.Hour)), formatTime(now), formatTime(now),
		); err != nil {
			t.Fatalf("seed %s: %v", id, err)
		}
	}
	seed("sub_leg_inline")
	seed("sub_leg_list")

	// Single-row path: the read migrates immediately.
	row, err := st.GetWebhookSubscription(ctx, "sub_leg_inline")
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if row.Secret != "whsec_sub_leg_inline" || row.PrevSecret != "whsec_prev_sub_leg_inline" {
		t.Fatalf("legacy blobs should read through: secret=%q prev=%q", row.Secret, row.PrevSecret)
	}
	var secret, prev string
	if err := st.db.QueryRowContext(ctx,
		`SELECT secret, prev_secret FROM webhook_subscriptions WHERE id = ?`, "sub_leg_inline",
	).Scan(&secret, &prev); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(secret, "enc2:") || !strings.HasPrefix(prev, "enc2:") {
		t.Fatalf("legacy blobs were not re-sealed in place: %q %q", secret, prev)
	}

	// List path: the migration flushes after the cursor closes.
	subs, err := st.ListWebhookSubscriptions(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	sawListRow := false
	for _, sub := range subs {
		if sub.ID != "sub_leg_list" {
			continue
		}
		sawListRow = true
		if sub.Secret != "whsec_sub_leg_list" || sub.PrevSecret != "whsec_prev_sub_leg_list" {
			t.Fatalf("legacy row should read through the list path: secret=%q prev=%q",
				sub.Secret, sub.PrevSecret)
		}
	}
	if !sawListRow {
		t.Fatal("seeded list row not returned")
	}
	if err := st.db.QueryRowContext(ctx,
		`SELECT secret, prev_secret FROM webhook_subscriptions WHERE id = ?`, "sub_leg_list",
	).Scan(&secret, &prev); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(secret, "enc2:") || !strings.HasPrefix(prev, "enc2:") {
		t.Fatalf("list-path legacy blobs were not re-sealed: %q %q", secret, prev)
	}
}

// TestUpsertDivergentIDRefused pins the contract issue #24 tightens:
// the secret is sealed bound to the caller's id, so an upsert whose id
// differs from the surviving row's id would write a secret the row can
// never open — it fails at read-back instead of silently discarding
// the caller's id. Production callers pass the derived id, which the
// conflict keeps, so this is unreachable in practice. Recovery from a
// row poisoned this way is delete and re-subscribe.
func TestUpsertDivergentIDRefused(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st := openEncrypted(t, dir+"/n.db", "", make([]byte, 32))
	acct, err := st.CreateAccount(ctx, "divergent")
	if err != nil {
		t.Fatalf("account: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)

	original := newWebhookRow(acct.ID, "sub_keep", WebhookSubActive, now, now)
	if err := st.UpsertWebhookSubscription(ctx, &original, time.Hour); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	divergent := original
	divergent.ID = "sub_other" // the conflict would discard it
	divergent.Secret = "whsec_other"
	if err := st.UpsertWebhookSubscription(ctx, &divergent, time.Hour); err == nil {
		t.Fatal("divergent-id upsert should fail at read-back")
	}
	if _, err := st.GetWebhookSubscription(ctx, original.ID); err == nil {
		t.Fatal("the poisoned row should refuse to open — delete and re-subscribe to recover")
	}

	// Recovery: the row is gone, so the next upsert is a fresh insert
	// whose id matches its seal.
	if err := st.DeleteWebhookSubscription(ctx, original.ID); err != nil {
		t.Fatalf("delete poisoned row: %v", err)
	}
	fresh := original
	fresh.Secret = "whsec_fresh"
	if err := st.UpsertWebhookSubscription(ctx, &fresh, time.Hour); err != nil {
		t.Fatalf("re-subscribe after delete: %v", err)
	}
}

// TestWebhookMsgIDLifecycle pins the message-identity store (issue #14,
// migration 0008): the per-(subscription, position) webhook-id — its
// read/ensure/sweep contract and the cascade that ties its lifetime to
// the subscription row.
func TestWebhookMsgIDLifecycle(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	acct, err := st.CreateAccount(ctx, "msgids-owner")
	if err != nil {
		t.Fatalf("account: %v", err)
	}
	row := newWebhookRow(acct.ID, "sub_msgids", WebhookSubActive, time.Now(), time.Now())
	if err := st.UpsertWebhookSubscription(ctx, &row, time.Hour); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	// Unminted reads as not-found — the engine's mint trigger.
	if _, err := st.WebhookMsgID(ctx, row.ID, 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unminted read = %v, want ErrNotFound", err)
	}

	// The first mint persists and reads back.
	id, err := st.EnsureWebhookMsgID(ctx, row.ID, 1, "msg_first")
	if err != nil || id != "msg_first" {
		t.Fatalf("ensure first = %q, %v; want msg_first", id, err)
	}
	if got, err := st.WebhookMsgID(ctx, row.ID, 1); err != nil || got != "msg_first" {
		t.Fatalf("read back = %q, %v; want msg_first", got, err)
	}

	// A concurrent first attempt's mint loses the insert race and
	// adopts the winner: both callers of one message agree on one id.
	id, err = st.EnsureWebhookMsgID(ctx, row.ID, 1, "msg_second")
	if err != nil || id != "msg_first" {
		t.Fatalf("ensure conflict = %q, %v; want the surviving msg_first", id, err)
	}

	// The floor sweep reclaims at-or-below, never above.
	for _, seq := range []int64{2, 3} {
		if _, err := st.EnsureWebhookMsgID(ctx, row.ID, seq, fmt.Sprintf("msg_%d", seq)); err != nil {
			t.Fatalf("ensure seq %d: %v", seq, err)
		}
	}
	if err := st.DeleteWebhookMsgIDsAtOrBelow(ctx, row.ID, 2); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if _, err := st.WebhookMsgID(ctx, row.ID, 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("seq 1 survived the floor sweep: %v", err)
	}
	if _, err := st.WebhookMsgID(ctx, row.ID, 2); !errors.Is(err, ErrNotFound) {
		t.Fatalf("seq 2 survived the floor sweep: %v", err)
	}
	if got, err := st.WebhookMsgID(ctx, row.ID, 3); err != nil || got != "msg_3" {
		t.Fatalf("seq 3 = %q, %v; want msg_3 above the floor", got, err)
	}

	// The cascade: ids die with the subscription row, every teardown
	// path, atomically.
	if err := st.DeleteWebhookSubscription(ctx, row.ID); err != nil {
		t.Fatalf("delete subscription: %v", err)
	}
	if _, err := st.WebhookMsgID(ctx, row.ID, 3); !errors.Is(err, ErrNotFound) {
		t.Fatalf("id rows survived the subscription row: %v", err)
	}
}

// TestCountWebhookSubscriptionsCountsPending pins what the per-account
// cap counts (issue #13 review): every row the account holds, pending
// included — an in-flight first subscribe is about to cost a consumer,
// which is the guard's whole concern, and filtering pending let caller
// concurrency overshoot inside one handshake window.
func TestCountWebhookSubscriptionsCountsPending(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	acct, err := st.CreateAccount(ctx, "cap-owner")
	if err != nil {
		t.Fatalf("account: %v", err)
	}
	now := time.Now()
	active := newWebhookRow(acct.ID, "sub_cap_active", WebhookSubActive, now, now)
	if err := st.UpsertWebhookSubscription(ctx, &active, time.Hour); err != nil {
		t.Fatalf("upsert active: %v", err)
	}
	pending := newWebhookRow(acct.ID, "sub_cap_pending", WebhookSubPending, now, now)
	if err := st.UpsertWebhookSubscription(ctx, &pending, time.Hour); err != nil {
		t.Fatalf("upsert pending: %v", err)
	}
	n, err := st.CountWebhookSubscriptionsByOwner(ctx, acct.ID)
	if err != nil || n != 2 {
		t.Fatalf("count = %d, %v; want 2 — a pending row is a consumer about to exist", n, err)
	}
}

// TestDeleteWebhookSubscriptionIfLapsed pins the expiry sweep's
// one-statement guard (#41): the delete takes only a row still lapsed
// past the cutoff — a refresh that rewrote the expiry to the future
// between a stale selection and this delete makes the WHERE miss under
// the write lock, so the reactivated grant keeps its row.
func TestDeleteWebhookSubscriptionIfLapsed(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	acct, err := st.CreateAccount(ctx, "lapse-owner")
	if err != nil {
		t.Fatalf("account: %v", err)
	}
	now := time.Now()
	cutoff := now.Add(-24 * time.Hour)

	lapsed := newWebhookRow(acct.ID, "sub_lapse_old", WebhookSubActive, now, now)
	lapsed.ExpiresAt = now.Add(-25 * time.Hour)
	if err := st.UpsertWebhookSubscription(ctx, &lapsed, time.Hour); err != nil {
		t.Fatalf("upsert lapsed: %v", err)
	}
	// Lapsed past the cutoff: deleted.
	if err := st.DeleteWebhookSubscriptionIfLapsed(ctx, lapsed.ID, cutoff); err != nil {
		t.Fatalf("lapsed delete: %v", err)
	}
	// Gone: ErrNotFound — not the caller's to take twice.
	if err := st.DeleteWebhookSubscriptionIfLapsed(ctx, lapsed.ID, cutoff); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete of a missing row = %v, want ErrNotFound", err)
	}

	// The refresh-won row: a future expiry makes the delete refuse.
	fresh := newWebhookRow(acct.ID, "sub_lapse_live", WebhookSubActive, now, now)
	fresh.ExpiresAt = now.Add(time.Hour)
	if err := st.UpsertWebhookSubscription(ctx, &fresh, time.Hour); err != nil {
		t.Fatalf("upsert fresh: %v", err)
	}
	if err := st.DeleteWebhookSubscriptionIfLapsed(ctx, fresh.ID, cutoff); !errors.Is(err, ErrNotFound) {
		t.Fatalf("refreshed row deleted by the lapsed sweep: %v", err)
	}
	if _, err := st.GetWebhookSubscription(ctx, fresh.ID); err != nil {
		t.Fatalf("refreshed row lost: %v", err)
	}
}

// TestUpsertReadbackDistinguishesSweepFromRevoke pins the read-back
// miss (#41): a row vanishing between the upsert's write and its
// identity-key read is not blanket-reported as a revoke. The hook is
// the only way to order that microseconds window — no sleep can.
func TestUpsertReadbackDistinguishesSweepFromRevoke(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	acct, err := st.CreateAccount(ctx, "readback-owner")
	if err != nil {
		t.Fatalf("account: %v", err)
	}
	tok, _, err := st.CreateToken(ctx, acct.ID, "readback")
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	mk := func(id string) WebhookSubscription {
		now := time.Now()
		return WebhookSubscription{
			ID:             id,
			OwnerAccount:   acct.ID,
			StreamID:       "strm_" + id,
			URL:            "https://cb.example.com/" + id,
			EventName:      "github.webhook",
			Arguments:      `{"stream":"strm_` + id + `"}`,
			Secret:         "whsec_readbacktest",
			Status:         WebhookSubActive,
			ExpiresAt:      now.Add(time.Hour),
			CreatedAt:      now,
			UpdatedAt:      now,
			CreatedByToken: tok.ID,
		}
	}
	orig := testAfterUpsertWrite
	t.Cleanup(func() { testAfterUpsertWrite = orig })

	// The sweeper's action: the row deleted under the write, the
	// creator live. Not a revoke — the miss answers ErrNotFound.
	testAfterUpsertWrite = func() {
		_ = st.DeleteWebhookSubscription(ctx, "sub_readback_a")
	}
	subA := mk("sub_readback_a")
	err = st.UpsertWebhookSubscription(ctx, &subA, time.Hour)
	testAfterUpsertWrite = nil
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("swept-under-write upsert = %v, want ErrNotFound — a sweep is not a revoke", err)
	}

	// A revoke in the same window: the cascade deletes the row and
	// flips the token — revoked means revoked.
	testAfterUpsertWrite = func() {
		_, _ = st.RevokeToken(ctx, acct.ID, tok.ID)
	}
	subB := mk("sub_readback_b")
	err = st.UpsertWebhookSubscription(ctx, &subB, time.Hour)
	testAfterUpsertWrite = nil
	if !errors.Is(err, ErrCreatorRevoked) {
		t.Fatalf("revoked-under-write upsert = %v, want ErrCreatorRevoked", err)
	}
}
