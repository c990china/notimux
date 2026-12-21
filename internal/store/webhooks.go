package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// MCP webhook-out subscriptions and the verification cache — consumer-
// owned state behind the store layer like every other SQL table
// (ROADMAP.md §3 invariant 3, §6, migration 0004). Per-subscription
// whsec_ secrets are sealed at rest exactly like ingestion configs
// (ROADMAP.md §8), bound to their row (issue #24): signing needs the
// bytes, so encryption, never hashing. Delivery position lives in the
// broker, never here — one owner per fact. Transport identity is the
// one delivery-adjacent fact kept here (migration 0008, issue #14):
// the per-(subscription, position) webhook-id, reused across a
// message's retries and restarts, and reclaimed once the broker's ack
// floor passes the position — never load-bearing past the floor,
// never a second opinion on it.

// Subscription lifecycle states. Verification runs inside the
// events/subscribe call: only a FIRST subscribe is pending, and only
// while its handshake is in flight — a refresh of an existing grant
// verifies first and never demotes the row. A stale first subscribe
// whose upsert lands after a sibling activated the same key cannot
// demote or re-term it either (the conflict clause refuses a pending
// write on an active row wholesale). Anything pending longer than the
// handshake window is a crash leftover, swept by the engine pass.
const (
	WebhookSubPending = "pending"
	WebhookSubActive  = "active"
)

// ErrCreatorRevoked is returned when a refresh would update a grant
// whose creating token is already revoked. The row is not extended.
var ErrCreatorRevoked = errors.New("store: subscription creator revoked")

// WebhookSubscription is one webhook-out grant: the key
// (owner, url, event_name, arguments) is the subscription identity —
// re-subscribing it is an idempotent refresh that keeps the id.
type WebhookSubscription struct {
	ID                string
	OwnerAccount      string
	StreamID          string
	URL               string
	EventName         string
	Arguments         string // canonical JSON — part of the identity key
	Secret            string // plaintext in memory; sealed at rest
	PrevSecret        string // replaced secret, valid until PrevSecretExpires (SEP-3415 rotation grace)
	PrevSecretExpires *time.Time
	Status            string
	ExpiresAt         time.Time
	LastDeliveryAt    *time.Time
	LastError         *string // categorical only, the spec's enum — never response bytes
	LastErrorAt       *time.Time
	CreatedAt         time.Time
	UpdatedAt         time.Time
	// CreatedByToken is the bearer that created the grant. Empty means
	// the row predates attribution and is not deleted on revoke.
	CreatedByToken string
}

// testAfterUpsertWrite, when set, parks UpsertWebhookSubscription
// between its write and its identity-key read-back — the microseconds
// window (issue #41) a concurrent sweeper, unsubscribe, or revoke
// cascade lives in, too narrow for any sleep to order. Nil in
// production; tests must clear it.
var testAfterUpsertWrite func()

// UpsertWebhookSubscription idempotently creates or refreshes the
// subscription keyed on (owner, url, event_name, arguments): a conflict
// keeps the existing row's id, delivery status, created_at, and
// created_by_token, and takes the caller's secret and expiry. A pending
// write on an active row is refused wholesale (issues #29, #40): a
// stale first subscribe's upsert can land after a sibling cache-hit
// call activated the same key, and no call may re-term a row its
// lookup said did not exist — the conflict's WHERE skips the whole
// update, so the loser's status, secret, expiry, rotation state, and
// even updated_at never land. Every legitimate write carries status
// active and applies in full: a refresh, the healing retry over a
// crashed handshake's pending row, and a pending-over-pending renewal.
// A refresh does not adopt the grant. When the secret changes, the
// replaced one moves into prev_secret with a grace window (SEP-3415
// rotation: in-flight deliveries verify under either). Rotation
// detection compares the deterministic secret_fingerprint, never the
// sealed secret — a random GCM nonce makes two seals of one value
// differ, so a ciphertext comparison read a re-upsert of the same
// secret (an RPC retry, a plain refresh) as another rotation and wiped
// prev_secret mid-grace (issue #10). A grant whose creator is already
// revoked is not extended — ErrCreatorRevoked, and the dead row is
// removed so the identity key is free for a later subscribe. A row
// that vanishes between the write and the read-back is not
// blanket-reported as a revoke (#41): the creator is re-checked —
// revoked means revoked; anything else (the lapsed sweep taking a row
// this write re-lapsed, a concurrent unsubscribe or admin delete)
// answers ErrNotFound, and the caller can resubscribe on a clean key.
// The stored row is read back into sub so the caller sees the
// surviving identity.
// The secret is sealed bound to sub.ID (issue #24), so an upsert whose
// id differs from the surviving row's id fails at that read-back
// instead of silently discarding the caller's id — production callers
// pass the id derived from the identity key, which the conflict keeps,
// so this is unreachable in practice.
func (s *Store) UpsertWebhookSubscription(ctx context.Context, sub *WebhookSubscription, rotationGrace time.Duration) error {
	if sub.CreatedByToken != "" {
		revoked, err := s.TokenRevoked(ctx, sub.CreatedByToken)
		if err != nil {
			return err
		}
		if revoked {
			return ErrCreatorRevoked
		}
	}
	stored := sub.Secret
	if s.gcm != nil {
		sealed, err := sealConfig(s.gcm, []byte(sub.Secret), []byte(sub.ID))
		if err != nil {
			return fmt.Errorf("store: seal webhook secret: %w", err)
		}
		stored = sealed
	}
	fp := s.secretFingerprint(sub.Secret)
	var createdBy any
	if sub.CreatedByToken != "" {
		createdBy = sub.CreatedByToken
	}
	prevExpires := time.Now().Add(rotationGrace)
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO webhook_subscriptions
			(id, owner_account, stream_id, url, event_name, arguments,
			 secret, secret_fingerprint, status, expires_at, created_at,
			 updated_at, created_by_token)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(owner_account, url, event_name, arguments) DO UPDATE SET
			secret     = excluded.secret,
			secret_fingerprint = excluded.secret_fingerprint,
			status     = excluded.status,
			expires_at = excluded.expires_at,
			updated_at = excluded.updated_at,
			prev_secret = CASE
				WHEN webhook_subscriptions.secret_fingerprint = excluded.secret_fingerprint
				THEN webhook_subscriptions.prev_secret
				ELSE webhook_subscriptions.secret END,
			prev_secret_expires = CASE
				WHEN webhook_subscriptions.secret_fingerprint = excluded.secret_fingerprint
				THEN webhook_subscriptions.prev_secret_expires
				ELSE ? END
		WHERE (webhook_subscriptions.created_by_token IS NULL
		   OR EXISTS (
				SELECT 1 FROM tokens
				WHERE tokens.id = webhook_subscriptions.created_by_token
				  AND tokens.revoked_at IS NULL
		   ))
		AND NOT (
			webhook_subscriptions.status = 'active'
			AND excluded.status = 'pending'
		)`,
		sub.ID, sub.OwnerAccount, sub.StreamID, sub.URL, sub.EventName, sub.Arguments,
		stored, fp, sub.Status, formatTime(sub.ExpiresAt), formatTime(sub.CreatedAt), formatTime(sub.UpdatedAt),
		createdBy,
		formatTime(prevExpires),
	); err != nil {
		return fmt.Errorf("store: upsert webhook subscription: %w", err)
	}
	if testAfterUpsertWrite != nil {
		testAfterUpsertWrite()
	}
	row, err := s.GetWebhookSubscriptionByKey(ctx, sub.OwnerAccount, sub.URL, sub.EventName, sub.Arguments)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			// The row vanished between the write and the read-back
			// (#41). The lapsed sweep's delete is conditional, but a
			// row this write left lapsed can still be swept here, and
			// a concurrent unsubscribe or admin delete can take any
			// row. A sweep and a revoke are different facts: re-check
			// the creator — revoked means revoked; anything else is
			// the row simply being gone, and the caller gets the
			// miss, never a false "access revoked".
			if sub.CreatedByToken != "" {
				revoked, rerr := s.TokenRevoked(ctx, sub.CreatedByToken)
				if rerr != nil {
					return rerr
				}
				if revoked {
					return ErrCreatorRevoked
				}
			}
			return ErrNotFound
		}
		return err
	}
	if row.CreatedByToken != "" {
		revoked, err := s.TokenRevoked(ctx, row.CreatedByToken)
		if err != nil {
			return err
		}
		if revoked {
			// The conflict update was skipped. Drop the dead grant so
			// the identity key does not stay occupied.
			if err := s.DeleteWebhookSubscription(ctx, row.ID); err != nil && !errors.Is(err, ErrNotFound) {
				return err
			}
			return ErrCreatorRevoked
		}
	}
	*sub = row
	return nil
}

// GetWebhookSubscription fetches a subscription by id.
func (s *Store) GetWebhookSubscription(ctx context.Context, id string) (WebhookSubscription, error) {
	return s.queryWebhookSubscription(ctx, webhookCols+` WHERE id = ?`, id)
}

// GetWebhookSubscriptionByKey resolves the subscription identity key.
func (s *Store) GetWebhookSubscriptionByKey(ctx context.Context, owner, url, eventName, arguments string) (WebhookSubscription, error) {
	return s.queryWebhookSubscription(ctx, webhookCols+`
		WHERE owner_account = ? AND url = ? AND event_name = ? AND arguments = ?`,
		owner, url, eventName, arguments,
	)
}

// ListWebhookSubscriptions returns every non-pending subscription — the
// engine pass splits active from expired and sweeps the difference.
func (s *Store) ListWebhookSubscriptions(ctx context.Context) ([]WebhookSubscription, error) {
	return s.queryWebhookSubscriptions(ctx, webhookCols+` WHERE status <> ?`, WebhookSubPending)
}

// UnreadableWebhookSecret is one row a skipping list left out because its
// sealed secret could not be opened. The error is the store's unseal
// failure — a class of failure, never key material or plaintext.
type UnreadableWebhookSecret struct {
	ID           string
	StreamID     string
	OwnerAccount string
	Err          error
}

// ListDeliverableWebhookSubscriptions is ListWebhookSubscriptions for the
// engine pass (issue #52): a row whose sealed secret cannot be opened is
// skipped — and reported to the caller — instead of failing the whole
// scan. The refusal itself is correct and stays (#24: a blob copied from
// another row does not open as this one); the bug was that one bad row
// aborted the pass and stalled delivery for every tenant and every
// subscription. The bad row is never returned, so it can never be
// delivered under a secret this server cannot read. Rows with a readable
// secret come back exactly as ListWebhookSubscriptions returns them,
// legacy re-seals included. The owner-facing lists stay strict: a caller
// that asked for one account's grants must not silently lose one, and
// only the delivery engine can act on a skipped row.
func (s *Store) ListDeliverableWebhookSubscriptions(ctx context.Context) ([]WebhookSubscription, []UnreadableWebhookSecret, error) {
	return s.readWebhookSubscriptions(ctx, true, webhookCols+` WHERE status <> ?`, WebhookSubPending)
}

// ListWebhookSubscriptionsByOwner returns one account's grants, oldest
// first. The signing secret is on the struct for store callers; faces
// that list grants must not return it.
func (s *Store) ListWebhookSubscriptionsByOwner(ctx context.Context, owner string) ([]WebhookSubscription, error) {
	return s.queryWebhookSubscriptions(ctx, webhookCols+`
		WHERE owner_account = ? ORDER BY created_at, id`, owner)
}

// CountWebhookSubscriptionsByOwner counts every row the account
// holds, pending included (issue #13 review): a pending row is an
// in-flight first subscribe about to cost a consumer — exactly what
// the cap exists to bound — and filtering pending let caller
// concurrency overshoot the cap inside one handshake window. A
// crashed pending row counts until the sweeper reclaims it
// (pendingSweepAge) — the fair price of a runaway guard, not
// accounting.
func (s *Store) CountWebhookSubscriptionsByOwner(ctx context.Context, owner string) (int64, error) {
	var n int64
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM webhook_subscriptions WHERE owner_account = ?`,
		owner,
	).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count webhook subscriptions: %w", err)
	}
	return n, nil
}

// ListStalePendingWebhookSubscriptions returns pending rows not
// refreshed since cutoff — crash leftovers from interrupted verification
// handshakes. The filter is `updated_at`, deliberately: the idempotent
// upsert keeps a renewal's original `created_at`, so a live re-subscribe
// of an old grant (the >24h verification-cache-miss case) has a stale
// `created_at` with a fresh `updated_at` — filtering on `created_at`
// let the engine's 500ms sweep delete such rows mid-handshake.
func (s *Store) ListStalePendingWebhookSubscriptions(ctx context.Context, cutoff time.Time) ([]WebhookSubscription, error) {
	return s.queryWebhookSubscriptions(ctx, webhookCols+`
		WHERE status = ? AND updated_at < ?`, WebhookSubPending, formatTime(cutoff))
}

// SetWebhookSubscriptionStatus flips pending → active after a
// successful verification handshake.
func (s *Store) SetWebhookSubscriptionStatus(ctx context.Context, id, status string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE webhook_subscriptions SET status = ?, updated_at = ? WHERE id = ?`,
		status, formatTime(time.Now()), id,
	)
	if err != nil {
		return fmt.Errorf("store: set subscription status: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// MarkWebhookDelivered records a successful delivery, clearing the last
// error — a working delivery is the absence of status.
func (s *Store) MarkWebhookDelivered(ctx context.Context, id string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE webhook_subscriptions
		SET last_delivery_at = ?, last_error = NULL, last_error_at = NULL
		WHERE id = ?`, formatTime(at), id,
	)
	if err != nil {
		return fmt.Errorf("store: mark webhook delivered: %w", err)
	}
	return nil
}

// MarkWebhookError records a categorical delivery error (never response
// bytes — no oracle; ROADMAP.md §6).
func (s *Store) MarkWebhookError(ctx context.Context, id, category string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE webhook_subscriptions
		SET last_error = ?, last_error_at = ? WHERE id = ?`,
		category, formatTime(at), id,
	)
	if err != nil {
		return fmt.Errorf("store: mark webhook error: %w", err)
	}
	return nil
}

// DeleteWebhookSubscriptionForOwner removes a subscription if it
// belongs to owner. A foreign or missing id is ErrNotFound — callers
// cannot tell them apart. The deleted row is returned so the caller
// can drop the delivery consumer.
func (s *Store) DeleteWebhookSubscriptionForOwner(ctx context.Context, owner, id string) (WebhookSubscription, error) {
	sub, err := s.GetWebhookSubscription(ctx, id)
	if err != nil {
		return WebhookSubscription{}, err
	}
	if sub.OwnerAccount != owner {
		return WebhookSubscription{}, ErrNotFound
	}
	if err := s.DeleteWebhookSubscription(ctx, id); err != nil {
		return WebhookSubscription{}, err
	}
	return sub, nil
}

// DeleteWebhookSubscription removes a subscription by id.
func (s *Store) DeleteWebhookSubscription(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM webhook_subscriptions WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete webhook subscription: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteWebhookSubscriptionIfPending removes a subscription by id only
// while it is still pending — the row a failed first-subscribe
// verification minted. The check and the delete are one statement, so
// a concurrent refresh that activates the row between the caller's
// handshake and this call cannot lose its grant to it. ErrNotFound
// when the id is gone or the row is no longer pending — the caller
// cannot tell the two apart, and must not care.
func (s *Store) DeleteWebhookSubscriptionIfPending(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM webhook_subscriptions WHERE id = ? AND status = ?`,
		id, WebhookSubPending,
	)
	if err != nil {
		return fmt.Errorf("store: delete pending webhook subscription: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteWebhookSubscriptionIfLapsed removes a subscription by id only
// while its lease is still past the given cutoff — the expiry sweep's
// one-statement guard (issue #41), the lesson the pending sweep
// already learned: a refresh that rewrote the row with a future expiry
// between a stale selection and this delete makes the WHERE miss under
// the write lock, so a reactivated grant cannot lose its row to the
// sweep. The cutoff is the caller's now-minus-grace; the grace itself
// stays with the engine. ErrNotFound when the id is gone or the row is
// live again — the sweep treats both as "not mine to take" and leaves
// the queue state alone. expires_at is RFC3339Nano text compared
// lexicographically, the same comparison the stale-pending sweep
// makes on updated_at: a mis-order only occurs when one fraction is a
// digit-prefix of the other, always in the keep direction — the row
// sweeps a pass later, nothing against a 24h grace.
func (s *Store) DeleteWebhookSubscriptionIfLapsed(ctx context.Context, id string, cutoff time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM webhook_subscriptions WHERE id = ? AND expires_at <= ?`,
		id, formatTime(cutoff),
	)
	if err != nil {
		return fmt.Errorf("store: delete lapsed webhook subscription: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteWebhookSubscriptionByKey resolves the identity key and removes
// it, returning the deleted row — the engine needs its stream and id
// for queue teardown. ErrNotFound when no subscription matches.
func (s *Store) DeleteWebhookSubscriptionByKey(ctx context.Context, owner, url, eventName, arguments string) (WebhookSubscription, error) {
	sub, err := s.GetWebhookSubscriptionByKey(ctx, owner, url, eventName, arguments)
	if err != nil {
		return WebhookSubscription{}, err
	}
	if err := s.DeleteWebhookSubscription(ctx, sub.ID); err != nil {
		return WebhookSubscription{}, err
	}
	return sub, nil
}

// MarkWebhookVerified records that owner proved control of url at.
func (s *Store) MarkWebhookVerified(ctx context.Context, owner, url string, at time.Time) error {
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO webhook_verifications (owner_account, url, verified_at) VALUES (?, ?, ?)
		ON CONFLICT(owner_account, url) DO UPDATE SET verified_at = excluded.verified_at`,
		owner, url, formatTime(at),
	); err != nil {
		return fmt.Errorf("store: mark webhook verified: %w", err)
	}
	return nil
}

// WebhookVerifiedWithin reports whether owner's url was verified within
// maxAge — the per-(principal, url) cache that spares re-subscribes the
// handshake (spec, webhook mode).
func (s *Store) WebhookVerifiedWithin(ctx context.Context, owner, url string, maxAge time.Duration) (bool, error) {
	var verifiedAt string
	err := s.db.QueryRowContext(ctx,
		`SELECT verified_at FROM webhook_verifications WHERE owner_account = ? AND url = ?`,
		owner, url,
	).Scan(&verifiedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, fmt.Errorf("store: webhook verification cache: %w", err)
	}
	at, err := parseTime(verifiedAt)
	if err != nil {
		return false, fmt.Errorf("store: webhook verification cache: %w", err)
	}
	return time.Since(at) <= maxAge, nil
}

// WebhookMsgID returns the persisted webhook-id for a subscription's
// message (issue #14), ErrNotFound when none is minted yet.
func (s *Store) WebhookMsgID(ctx context.Context, subID string, seq int64) (string, error) {
	var id string
	err := s.db.QueryRowContext(ctx,
		`SELECT msg_id FROM webhook_msg_ids WHERE subscription_id = ? AND seq = ?`,
		subID, seq,
	).Scan(&id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("store: webhook msg id: %w", err)
	}
	return id, nil
}

// EnsureWebhookMsgID persists minted as the message's webhook-id and
// returns the stored one. A concurrent first attempt for the same
// (subscription, position) — two workers handed one redelivered
// message — mints two ids; ON CONFLICT DO NOTHING keeps the first and
// the loser reads it back, so every attempt of one message signs under
// one identity (SEP-3415, issue #14).
func (s *Store) EnsureWebhookMsgID(ctx context.Context, subID string, seq int64, minted string) (string, error) {
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO webhook_msg_ids (subscription_id, seq, msg_id)
		VALUES (?, ?, ?)
		ON CONFLICT (subscription_id, seq) DO NOTHING`,
		subID, seq, minted,
	)
	if err != nil {
		return "", fmt.Errorf("store: ensure webhook msg id: %w", err)
	}
	if n, rerr := res.RowsAffected(); rerr == nil && n == 1 {
		return minted, nil
	}
	return s.WebhookMsgID(ctx, subID, seq)
}

// DeleteWebhookMsgIDsAtOrBelow reclaims message ids the subscription's
// ack floor has passed: resolved deliveries and crash-orphaned rows.
// A pending or mid-attempt message always sits above the floor, so the
// sweep can never take a live identity (issue #14).
func (s *Store) DeleteWebhookMsgIDsAtOrBelow(ctx context.Context, subID string, floor int64) error {
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM webhook_msg_ids WHERE subscription_id = ? AND seq <= ?`,
		subID, floor,
	); err != nil {
		return fmt.Errorf("store: delete webhook msg ids: %w", err)
	}
	return nil
}

const webhookCols = `
	SELECT id, owner_account, stream_id, url, event_name, arguments,
	       secret, prev_secret, prev_secret_expires, status, expires_at,
	       last_delivery_at, last_error, last_error_at, created_at,
	       updated_at, created_by_token
	FROM webhook_subscriptions`

func (s *Store) queryWebhookSubscription(ctx context.Context, query string, args ...any) (WebhookSubscription, error) {
	sub, err := scanWebhookSubscription(s.db.QueryRowContext(ctx, query, args...))
	if err != nil {
		return WebhookSubscription{}, err
	}
	reseals, err := s.unsealWebhookSecret(&sub)
	if err != nil {
		return WebhookSubscription{}, err
	}
	if len(reseals) > 0 {
		s.flushSecretReseals(ctx, sub.ID, reseals)
	}
	return sub, nil
}

func (s *Store) queryWebhookSubscriptions(ctx context.Context, query string, args ...any) ([]WebhookSubscription, error) {
	subs, _, err := s.readWebhookSubscriptions(ctx, false, query, args...)
	return subs, err
}

// readWebhookSubscriptions runs one list query and unseals each row.
// With skipUnreadable set, a row whose secret does not open is collected
// into the bad slice and the scan carries on; otherwise the first such
// row fails the call, the strict contract every other list caller keeps.
func (s *Store) readWebhookSubscriptions(ctx context.Context, skipUnreadable bool, query string, args ...any) ([]WebhookSubscription, []UnreadableWebhookSecret, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, nil, fmt.Errorf("store: query webhook subscriptions: %w", err)
	}
	defer rows.Close()
	var subs []WebhookSubscription
	var bad []UnreadableWebhookSecret
	// Legacy re-seals queue up here and flush only after the read
	// cursor closes — never write through an open scan.
	type pendingReseal struct {
		subID   string
		reseals []secretReseal
	}
	var pending []pendingReseal
	for rows.Next() {
		sub, err := scanWebhookSubscription(rows)
		if err != nil {
			return nil, nil, err
		}
		reseals, err := s.unsealWebhookSecret(&sub)
		if err != nil {
			if !skipUnreadable {
				return nil, nil, err
			}
			// Identity fields are already scanned; only the secrets
			// are unusable. Report the row, keep scanning.
			bad = append(bad, UnreadableWebhookSecret{
				ID:           sub.ID,
				StreamID:     sub.StreamID,
				OwnerAccount: sub.OwnerAccount,
				Err:          err,
			})
			continue
		}
		if len(reseals) > 0 {
			pending = append(pending, pendingReseal{sub.ID, reseals})
		}
		subs = append(subs, sub)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	for _, p := range pending {
		s.flushSecretReseals(ctx, p.subID, p.reseals)
	}
	return subs, bad, nil
}

// secretReseal is one pending in-place legacy migration: column's old
// enc1 blob, replaced by a fresh enc2 seal bound to the row.
type secretReseal struct {
	column  string // "secret" or "prev_secret" — fixed internal set, never caller input
	oldBlob string
	newBlob string
}

// unsealWebhookSecret decrypts the stored secrets — the current one and
// a rotation's previous one (copied verbatim, so it carries the same
// sealed prefix and the same row binding). Both open bound to the row
// id (issue #24); a blob copied onto this row from another does not
// open. Rows written before encryption was configured (no prefix) pass
// through unchanged — the same tolerant legacy path as ingestion
// configs. Legacy enc1 blobs open the old nil-AAD way and queue a
// re-seal the caller flushes when its read cursor allows writes.
func (s *Store) unsealWebhookSecret(sub *WebhookSubscription) ([]secretReseal, error) {
	if s.gcm == nil {
		return nil, nil
	}
	id := []byte(sub.ID)
	var reseals []secretReseal
	for _, f := range []struct {
		column string
		field  *string
	}{
		{"secret", &sub.Secret},
		{"prev_secret", &sub.PrevSecret},
	} {
		if *f.field == "" || !isSealed(*f.field) {
			continue
		}
		plain, legacy, err := openConfig(s.gcm, *f.field, id)
		if err != nil {
			return nil, fmt.Errorf("store: unseal webhook secret: %w", err)
		}
		if legacy {
			sealed, serr := sealConfig(s.gcm, plain, id)
			if serr != nil {
				return nil, fmt.Errorf("store: unseal webhook secret: %w", serr)
			}
			reseals = append(reseals, secretReseal{f.column, *f.field, sealed})
		}
		*f.field = string(plain)
	}
	return reseals, nil
}

// flushSecretReseals applies pending legacy migrations as compare-and-
// swap updates on the exact old blob. A lost CAS means a concurrent
// write replaced the column with a fresh enc2 seal already — drop the
// migration quietly. A failed write leaves the row legacy; the next
// read queues it again. It touches only the sealed column — never
// updated_at: the stale-pending sweep filters on it, and an at-rest
// format migration is not a subscription change.
func (s *Store) flushSecretReseals(ctx context.Context, subID string, reseals []secretReseal) {
	for _, r := range reseals {
		if _, err := s.db.ExecContext(ctx,
			`UPDATE webhook_subscriptions SET `+r.column+` = ? WHERE id = ? AND `+r.column+` = ?`,
			r.newBlob, subID, r.oldBlob,
		); err != nil {
			s.logger.Warn("webhook secret re-seal failed (non-fatal; retried on next read)",
				"subscription", subID, "column", r.column, "error", err)
		}
	}
}

func scanWebhookSubscription(row interface{ Scan(...any) error }) (WebhookSubscription, error) {
	var sub WebhookSubscription
	var expiresAt, createdAt, updatedAt string
	var prevSecret, prevSecretExpires, lastDelivery, lastError, lastErrorAt, createdBy sql.NullString
	if err := row.Scan(
		&sub.ID, &sub.OwnerAccount, &sub.StreamID, &sub.URL, &sub.EventName, &sub.Arguments,
		&sub.Secret, &prevSecret, &prevSecretExpires, &sub.Status, &expiresAt,
		&lastDelivery, &lastError, &lastErrorAt, &createdAt, &updatedAt, &createdBy,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return WebhookSubscription{}, ErrNotFound
		}
		return WebhookSubscription{}, fmt.Errorf("store: scan webhook subscription: %w", err)
	}
	sub.PrevSecret = prevSecret.String
	sub.PrevSecretExpires = nullableTime(prevSecretExpires)
	sub.CreatedByToken = createdBy.String
	var err error
	if sub.ExpiresAt, err = parseTime(expiresAt); err != nil {
		return WebhookSubscription{}, fmt.Errorf("store: scan webhook subscription: %w", err)
	}
	if sub.CreatedAt, err = parseTime(createdAt); err != nil {
		return WebhookSubscription{}, fmt.Errorf("store: scan webhook subscription: %w", err)
	}
	if sub.UpdatedAt, err = parseTime(updatedAt); err != nil {
		return WebhookSubscription{}, fmt.Errorf("store: scan webhook subscription: %w", err)
	}
	sub.LastDeliveryAt = nullableTime(lastDelivery)
	sub.LastError = nullableString(lastError)
	sub.LastErrorAt = nullableTime(lastErrorAt)
	return sub, nil
}

func nullableString(ns sql.NullString) *string {
	if !ns.Valid {
		return nil
	}
	v := ns.String
	return &v
}

func nullableTime(ns sql.NullString) *time.Time {
	if !ns.Valid {
		return nil
	}
	t, err := parseTime(ns.String)
	if err != nil {
		return nil
	}
	return &t
}
