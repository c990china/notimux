// The MCP Events consumer, webhook-out mode (M6 of ROADMAP.md §6, wire
// contract corrected against the official conformance suite
// 2026-12-08): events/subscribe and events/unsubscribe. A subscription
// is a lease keyed on (principal, delivery.url, name, canonical
// arguments); the whsec_ secret is client-supplied; the callback proves
// liveness once per (principal, URL) through the signed challenge/echo
// handshake; deliveries themselves are Standard-Webhooks-signed POSTs
// made by the engine (webhook.go).
//
// Wire shapes are the suite's, not guesses: subscribe params nest the
// target under `delivery` and carry `ttlMs` (clamped, never rejected);
// the response is {id, refreshBefore, cursor, truncated,
// deliveryStatus} with the id derived deterministically over the key;
// unsubscribe nests the same way — {name, arguments, delivery:{url}},
// no top-level form (#12) — and answers an empty result. The one
// deliberate divergence:
// an explicit ttlMs:null (a no-expiry request) is answered with
// notimux's finite default — allowed by the suite, matching the
// ROADMAP's finite-grants-only stance (§6, §14).
package mcp

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/typograph/notimux/internal/delivery"
	"github.com/typograph/notimux/internal/store"
)

const (
	eventsMethodSubscribe   = "events/subscribe"
	eventsMethodUnsubscribe = "events/unsubscribe"

	// codeCallbackEndpoint is the spec's CallbackEndpointError.
	codeCallbackEndpoint = -32027
)

// The spec's categorical error reasons (SEP-3415) — the closed
// vocabulary for CallbackEndpointError.data.reason and
// deliveryStatus.lastError, shared by callbackReason below and
// deliveryErrorCategory in webhook.go so the two wire surfaces cannot
// drift. The class of failure is all a caller learns: never response
// bytes, never how a name resolved.
const (
	reasonConnectionRefused = "connection_refused"
	reasonTimeout           = "timeout"
	reasonTLSError          = "tls_error"
	reasonHTTP4xx           = "http_4xx"
	reasonHTTP5xx           = "http_5xx"
	reasonChallengeFailed   = "challenge_failed"
)

// TTL bounds (SEP-3415: clamping announces itself via refreshBefore —
// there is no rejection path for TTL values). A suggestion outside the
// bounds is clamped, not refused; omitted or null means the server
// default.
const (
	minSubscribeTTLMs   = int64(60_000) // one minute
	maxSubscribeTTLMs   = int64(30 * 24 * 3600 * 1000)
	defaultSubscribeTTL = 7 * 24 * time.Hour
)

// secretRotationGrace is how long a replaced delivery secret stays
// valid: in-flight deliveries dual-sign so receivers verify under
// either (SEP-3415 rotation SHOULD; store migration 0005).
const secretRotationGrace = time.Hour

const (
	verificationCacheTTL = 24 * time.Hour
	verificationTimeout  = 10 * time.Second
)

// Per-host verification pacing (issue #13, SEP-3415's SHOULD: servers
// rate-limit verification POSTs per destination host — a server must
// not become a spam amplifier against one endpoint). One token per
// host per second, a small burst. The per-(principal, url) cache
// already spares honest re-subscribes the handshake for a day, so this
// only binds cross-URL / cross-principal bursts against one host. A
// dry bucket WAITS within the caller's context — no new error shape on
// the wire; a hammering caller's excess handshakes queue at the refill
// rate and lapse into the existing timeout classification. Hard-coded
// per ROADMAP §9.
const (
	verifyHostBurst  = 4
	verifyHostRefill = time.Second
)

// staleVerifyHostAfter is when an idle verification bucket becomes
// prunable (same rule as the ingest keyLimiters' staleKeyAfter): a host
// not verified against for this long has refilled to its burst, so its
// bucket is indistinguishable from a fresh one and safe to forget.
const staleVerifyHostAfter = time.Hour

// verifyHosts paces verification POSTs per destination host: one lazy
// token bucket per host. Idle buckets are forgotten opportunistically
// (issue #50, see reserve), so the map is bounded by the hosts verified
// against in the stale window, not by every host ever verified against.
type verifyHosts struct {
	mu      sync.Mutex
	burst   float64
	refill  time.Duration
	buckets map[string]*verifyBucket
	last    map[string]time.Time
}

type verifyBucket struct {
	tokens float64
	last   time.Time
}

func newVerifyHosts(burst int, refill time.Duration) *verifyHosts {
	return &verifyHosts{
		burst:   float64(burst),
		refill:  refill,
		buckets: map[string]*verifyBucket{},
		last:    map[string]time.Time{},
	}
}

// pruneIdle forgets buckets idle past staleVerifyHostAfter. Caller holds
// v.mu.
func (v *verifyHosts) pruneIdle(now time.Time) {
	for host := range v.buckets {
		if now.Sub(v.last[host]) > staleVerifyHostAfter {
			delete(v.buckets, host)
			delete(v.last, host)
		}
	}
}

// take reserves one verification against host, waiting for the next
// token when the bucket is dry; ctx ends the wait.
func (v *verifyHosts) take(ctx context.Context, host string) error {
	for {
		wait, ok := v.reserve(host)
		if ok {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

// reserve holds one token for host or reports the wait until one. The
// lazy refill clamps at the burst; the mutex is never held across a
// wait, so hosts pace independently.
func (v *verifyHosts) reserve(host string) (time.Duration, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := time.Now()
	// Opportunistic prune instead of a wholesale reset: a wholesale
	// reset could be *sprayed* — an attacker verifying against many
	// distinct hosts would wipe every honest host's limiter in one
	// shot. This sweep only forgets entries idle long enough for their
	// buckets to have fully refilled anyway; a forgotten bucket refills
	// while untracked, exactly like an idle ingest key.
	if len(v.buckets) > 0 {
		v.pruneIdle(now)
	}
	b, ok := v.buckets[host]
	if !ok {
		b = &verifyBucket{tokens: v.burst, last: now}
		if v.buckets == nil {
			v.buckets = map[string]*verifyBucket{}
		}
		v.buckets[host] = b
	}
	if v.last == nil {
		v.last = map[string]time.Time{}
	}
	v.last[host] = now
	if perSec := 1 / v.refill.Seconds(); perSec > 0 {
		b.tokens += now.Sub(b.last).Seconds() * perSec
		if b.tokens > v.burst {
			b.tokens = v.burst
		}
	}
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return 0, true
	}
	return time.Duration((1 - b.tokens) * float64(v.refill)), false
}

// testBeforeSubscribeUpsert, when set, parks a lapsed first subscribe
// between its identity-key lookup and the upsert — the microseconds-wide
// window (issue #29) nothing awaits, so no sleep can order it. Only the
// !verified && !refresh path runs it: a cache-hit activation is the
// sibling racing through. Nil in production; tests clear it in
// t.Cleanup.
var testBeforeSubscribeUpsert func()

// SubscribeDelivery is the webhook target and credential, nested under
// `delivery` per the spec: mode, the https callback URL, and the
// client-supplied whsec_ signing secret.
type SubscribeDelivery struct {
	Mode   string `json:"mode,omitempty"`
	URL    string `json:"url"`
	Secret string `json:"secret"`
}

// SubscribeEventsParams per the spec: name + arguments identify the
// subscription (same identity as poll/stream); delivery carries the
// webhook target; ttlMs bounds the grant (number | null; null requests
// no-expiry, which notimux answers with its finite default). cursor is
// optional and nullable (absent == null, meaning start from now) and
// is the replay point on a lapsed or restarted subscription (#9);
// maxAgeMs bounds how far back that replay reaches, ignored when the
// cursor is null (the spec's Cursor Lifecycle, the same reading poll
// and push take).
type SubscribeEventsParams struct {
	mcp.ParamsBase
	Name      string            `json:"name"`
	Arguments json.RawMessage   `json:"arguments,omitempty"`
	Delivery  SubscribeDelivery `json:"delivery"`
	TtlMs     *int64            `json:"ttlMs,omitempty"`
	Cursor    *string           `json:"cursor,omitempty"`
	MaxAgeMs  *int64            `json:"maxAgeMs,omitempty"`
}

// DeliveryStatus is the subscription's visible state — active, the
// last successful delivery, and a categorical lastError from the
// spec's enum (connection_refused, timeout, tls_error, http_4xx,
// http_5xx, challenge_failed) — never response bytes (ROADMAP.md §6,
// no oracle). It rides the subscribe result; the idempotent
// re-subscribe doubles as its read path.
type DeliveryStatus struct {
	Active         bool       `json:"active"`
	LastDeliveryAt *time.Time `json:"lastDeliveryAt,omitempty"`
	LastError      *string    `json:"lastError,omitempty"`
}

// SubscribeEventsResult per the spec: the deterministic id, the
// authoritative grant (refreshBefore, always present, nullable — ours
// is never null), the safe-to-persist watermark cursor, and truncation
// of the position it starts from.
type SubscribeEventsResult struct {
	mcp.ResultBase
	ResultType     string         `json:"resultType"`
	ID             string         `json:"id"`
	RefreshBefore  *time.Time     `json:"refreshBefore"`
	Cursor         string         `json:"cursor"`
	Truncated      bool           `json:"truncated"`
	DeliveryStatus DeliveryStatus `json:"deliveryStatus"`
}

// UnsubscribeDelivery is the spec's delivery object on
// events/unsubscribe — the same target nesting subscribe takes, minus
// the secret. mode rides it advisory-only: the identity key does not
// carry mode, so it is accepted and ignored.
type UnsubscribeDelivery struct {
	Mode string `json:"mode,omitempty"`
	URL  string `json:"url"`
}

// UnsubscribeEventsParams per the spec: name + arguments +
// delivery.url resolve the same identity key subscribe upserts on. The
// url nests under `delivery` (#12 — the M6-guessed top-level `url` was
// never the suite's shape and is not accepted); a body without one is
// InvalidParams, not a key that cannot match.
type UnsubscribeEventsParams struct {
	mcp.ParamsBase
	Name      string              `json:"name"`
	Arguments json.RawMessage     `json:"arguments,omitempty"`
	Delivery  UnsubscribeDelivery `json:"delivery"`
}

// UnsubscribeEventsResult: an empty Result, per the spec.
type UnsubscribeEventsResult struct {
	mcp.ResultBase
	ResultType string `json:"resultType"`
}

// registerEventsSubscribe wires the webhook-out methods. Registered
// only when Options.Queue is set — a server without a delivery queue
// answers -32601 rather than pretending.
func (s *Server) registerEventsSubscribe() {
	mcp.AddReceivingCustomMethod(s.sdk, eventsMethodSubscribe,
		func(ctx context.Context, _ *mcp.ServerSession, params *SubscribeEventsParams) (*SubscribeEventsResult, error) {
			return s.subscribe(ctx, params)
		})

	mcp.AddReceivingCustomMethod(s.sdk, eventsMethodUnsubscribe,
		func(ctx context.Context, _ *mcp.ServerSession, params *UnsubscribeEventsParams) (*UnsubscribeEventsResult, error) {
			return s.unsubscribe(ctx, params)
		})
}

// canonicalArguments re-marshals the subscription arguments through a
// struct, so key order and whitespace can never split one logical
// subscription into two registry rows.
func canonicalArguments(raw json.RawMessage) (pollArguments, string, error) {
	var args pollArguments
	if len(raw) == 0 {
		return pollArguments{}, "", errInvalidParams("arguments are required")
	}
	if err := json.Unmarshal(raw, &args); err != nil || args.Stream == "" {
		return pollArguments{}, "", errInvalidParams("arguments.stream is required")
	}
	canon, err := json.Marshal(args)
	if err != nil {
		return pollArguments{}, "", errInvalidParams("arguments are not canonicalizable")
	}
	return args, string(canon), nil
}

// subscriptionID derives the spec's deterministic id over the key: a
// truncated SHA-256 of the canonical key serialization. A refresh
// addresses the same subscription even across an unsubscribe cycle,
// and a leaked id gains a caller nothing (it is never input).
func subscriptionID(owner, url, name, args string) string {
	h := sha256.Sum256([]byte(owner + "\x00" + url + "\x00" + name + "\x00" + args))
	return "sub_" + base64.RawURLEncoding.EncodeToString(h[:16])
}

// ttlFromSuggestion clamps the client's ttlMs suggestion into the
// server's bounds — never rejects (SEP-3415: the grant announces itself
// via refreshBefore; there is no rejection path). nil (omitted or an
// explicit no-expiry request) means the server default.
func ttlFromSuggestion(ms *int64) time.Duration {
	if ms == nil {
		return defaultSubscribeTTL
	}
	if *ms < minSubscribeTTLMs {
		return time.Duration(minSubscribeTTLMs) * time.Millisecond
	}
	if *ms > maxSubscribeTTLMs {
		return time.Duration(maxSubscribeTTLMs) * time.Millisecond
	}
	return time.Duration(*ms) * time.Millisecond
}

func (s *Server) subscribe(ctx context.Context, params *SubscribeEventsParams) (*SubscribeEventsResult, error) {
	if s.opts.Queue == nil {
		return nil, errInternal("webhook delivery is not enabled on this server")
	}
	// Same bar as poll (delivery-time re-checks come with the engine).
	// The creating token is stored on the grant. A missing token id
	// does not open a grant we could not later attribute.
	owner, tokenID, err := s.requireCaller(ctx, nil)
	if err != nil {
		return nil, err
	}
	et, ok := lookupEventType(params.Name)
	if !ok {
		return nil, errNotFoundEvent(params.Name)
	}
	args, canon, err := canonicalArguments(params.Arguments)
	if err != nil {
		return nil, err
	}
	st, err := s.opts.Store.GetStream(ctx, args.Stream)
	if err != nil || st.OwnerAccount != owner.ID {
		return nil, errForbidden("no such stream")
	}
	if et.source != "" && st.Source != et.source {
		return nil, errForbidden("event type does not serve this stream's source")
	}
	if params.Delivery.Mode != "" && params.Delivery.Mode != "webhook" {
		return nil, errInvalidParams("delivery.mode must be webhook")
	}
	if _, err := delivery.ValidateURL(params.Delivery.URL); err != nil {
		return nil, errInvalidParams("delivery.url: " + err.Error())
	}
	secret, err := delivery.DecodeSecret(params.Delivery.Secret)
	if err != nil {
		return nil, errInvalidParams("delivery.secret: " + err.Error())
	}
	ttl := ttlFromSuggestion(params.TtlMs)

	now := time.Now()

	// The replay point (#9): a null cursor starts at the current tail
	// (delivery from now); a supplied cursor is where a lapsed or
	// restarted subscription resumes from — everything before it the
	// client already holds settled. Retention and the maxAgeMs floor
	// may clamp it forward; a live consumer may already sit past it
	// (the seam contract: a refresh never rewinds). The response's
	// truncated, computed from what the client sent, is the receipt
	// for every one of those.
	var floor time.Time
	if params.MaxAgeMs != nil {
		if *params.MaxAgeMs < 0 {
			return nil, errInvalidParams("maxAgeMs must be non-negative")
		}
		if params.Cursor != nil {
			floor = now.Add(-time.Duration(*params.MaxAgeMs) * time.Millisecond)
		} else {
			s.opts.Logger.Debug("maxAgeMs ignored: null cursor starts from now",
				"stream", args.Stream, "max_age_ms", *params.MaxAgeMs)
		}
	}
	var start, cursorSeq int64
	supplied := params.Cursor != nil && *params.Cursor != ""
	if !supplied {
		tail, terr := s.log().Tail(ctx, args.Stream)
		if terr != nil {
			// Fail rather than provision from a guess: a silent zero
			// (the old currentTail behavior) would replay the
			// stream's entire history at the receiver.
			return nil, errInternal("log unavailable")
		}
		start = tail
	} else {
		seq, derr := decodePollCursor(*params.Cursor, args.Stream)
		if derr != nil {
			return nil, errInvalidParams("invalid cursor")
		}
		start, cursorSeq = seq, seq
		tail, terr := s.log().Tail(ctx, args.Stream)
		if terr != nil {
			return nil, errInternal("log unavailable")
		}
		// Retention clamp — soft on a probe failure: the broker
		// provisions a start below the retained range from its own
		// oldest anyway, so a missed clamp costs nothing it does not
		// already correct.
		if oldest, has, oerr := s.log().OldestSeq(ctx, args.Stream); oerr == nil && has && start < oldest-1 {
			start = oldest - 1
		}
		// The maxAgeMs floor: replay only what is recent enough. Soft
		// for the same reason — an unclamped start replays events the
		// client's own cursor claimed settled: at-least-once, never a
		// loss.
		if !floor.IsZero() {
			if first, has, ferr := s.log().FirstSeqNotBefore(ctx, args.Stream, floor); ferr == nil {
				candidate := first - 1
				if !has {
					// Nothing retained is that recent: the replay
					// window is empty — deliver from now.
					candidate = tail
				}
				if candidate > start {
					start = candidate
				}
			}
		}
		// A cursor beyond the tail (possible after a stream delete and
		// recreate — positions restart at 1): start from now, the
		// honest equivalent of "later than everything real". NOT
		// truncated — delivery starting earlier than the client asked
		// is redundancy, not loss.
		if start > tail {
			start = tail
		}
	}

	// The per-(principal, url) verification cache (spec): a callback
	// proven live recently spares the re-subscribe the handshake.
	// Trust assumption (M6 review, recorded): the cache proves endpoint
	// reachability FOR THE PRINCIPAL, nothing about any subscription's
	// secret — a compromised or rotated secret on one subscription
	// does NOT force re-verification of the URL for the principal's
	// other subscriptions. That is sound because the same client
	// supplied both the URL and the secret, and every delivery is
	// signed under the secret the receiver chose for itself — the
	// handshake's only job is "this URL is live and answers."
	verified, err := s.opts.Store.WebhookVerifiedWithin(ctx, owner.ID, params.Delivery.URL, verificationCacheTTL)
	if err != nil {
		return nil, errInternal("verification cache unavailable")
	}
	// A row already living under this identity key makes the call a
	// refresh, and that changes what a failed handshake may destroy.
	// The spec's rule — a failed verification leaves no subscription
	// behind — governs the row a FIRST subscribe mints (which never
	// had a queue: provisioning follows verification). A refresh
	// addresses a live grant whose consumer exists, so it verifies
	// FIRST and writes nothing on failure: the grant keeps delivering
	// on its existing terms and the client retries (#11 — flipping a
	// live row to pending paused its deliveries, and a failed or
	// crashed handshake deleted the row and stranded the consumer).
	_, kerr := s.opts.Store.GetWebhookSubscriptionByKey(ctx, owner.ID, params.Delivery.URL, et.Name, canon)
	if kerr != nil && !errors.Is(kerr, store.ErrNotFound) {
		return nil, errInternal("subscription store unavailable")
	}
	refresh := kerr == nil

	// The per-account cap (issue #13): only a FIRST subscribe mints a
	// new row — a refresh addresses one the cap already counts and is
	// never refused, so an existing instance over the ceiling keeps
	// working and only new keys are turned away. The check precedes
	// the handshake and any store write: no receiver contact, no
	// pending row to clean up. The count includes pending rows — an
	// in-flight first subscribe is about to cost a consumer, the
	// guard's whole concern — so the hole caller concurrency opened
	// inside one handshake window collapses to the microsecond
	// check-then-act gap: concurrent first subscribes can still slip
	// one past each other, a runaway guard, not accounting.
	if !refresh && s.opts.MaxWebhookSubscriptions > 0 {
		n, cerr := s.opts.Store.CountWebhookSubscriptionsByOwner(ctx, owner.ID)
		if cerr != nil {
			return nil, errInternal("subscription store unavailable")
		}
		if n >= s.opts.MaxWebhookSubscriptions {
			s.opts.Logger.Warn("webhook subscription cap reached",
				"owner_account", owner.ID, "limit", s.opts.MaxWebhookSubscriptions)
			return nil, errResourceExhausted("subscriptions", s.opts.MaxWebhookSubscriptions)
		}
	}

	// Status on arrival: a cache-covered call is active either way;
	// only a first subscribe that must still prove its endpoint is
	// pending.
	status := store.WebhookSubActive
	if !verified && !refresh {
		status = store.WebhookSubPending
	}

	// Idempotent upsert: the identity key survives (the id is derived,
	// so even a row deleted long ago addresses the same subscription),
	// a fresh secret and TTL take effect, and a changed secret keeps
	// the previous one valid for the rotation grace.
	sub := store.WebhookSubscription{
		ID:             subscriptionID(owner.ID, params.Delivery.URL, et.Name, canon),
		OwnerAccount:   owner.ID,
		StreamID:       args.Stream,
		URL:            params.Delivery.URL,
		EventName:      et.Name,
		Arguments:      canon,
		Secret:         params.Delivery.Secret,
		Status:         status,
		ExpiresAt:      now.Add(ttl),
		CreatedAt:      now,
		UpdatedAt:      now,
		CreatedByToken: tokenID,
	}

	// A refresh with a lapsed cache re-proves the endpoint BEFORE any
	// store write — the handshake signs under the caller's new secret
	// and the derived id, which is the id the row already carries, so
	// it needs no upsert to have run. A failure returns with the
	// existing grant untouched; the new secret and TTL apply only on
	// success.
	if !verified && refresh {
		if err := s.verifyCallback(ctx, sub, secret); err != nil {
			return nil, errCallbackEndpoint(callbackReason(err))
		}
	}

	// The row read back here is the surviving one when this call's
	// upsert lost the race to a sibling's activation: the conflict
	// clause refused the pending write wholesale, so the failure
	// cleanup below keys on the surviving active status. A SUCCESSFUL
	// stale call is then a no-op answered with the winner's terms —
	// its own secret and TTL are ignored, the wart #40's narrow guard
	// accepts (the response reports the surviving row, so it never
	// lies about what is live).
	if !verified && !refresh && testBeforeSubscribeUpsert != nil {
		testBeforeSubscribeUpsert()
	}
	if err := s.opts.Store.UpsertWebhookSubscription(ctx, &sub, secretRotationGrace); err != nil {
		if errors.Is(err, store.ErrCreatorRevoked) {
			return nil, errForbidden("access revoked")
		}
		// The row vanished under the write and the creator is live
		// (#41): a sweep of a lapsed row this write re-created, or a
		// concurrent unsubscribe — the grant is gone, and the client
		// resubscribes on a now-clean key. Never "access revoked".
		if errors.Is(err, store.ErrNotFound) {
			return nil, errNotFoundSubscription()
		}
		return nil, errInternal("subscription store unavailable")
	}

	if !verified && !refresh {
		if err := s.verifyCallback(ctx, sub, secret); err != nil {
			// The spec: a failed verification leaves no subscription
			// behind — the pending row this call minted, and only
			// while it is STILL pending. Timeout-and-retry is the
			// normal client pattern: the retry is a refresh that may
			// have activated this row while our handshake was in
			// flight, and that grant must survive us. The check and
			// the delete are one statement, so a concurrent
			// activation cannot interleave. A delete that lands takes
			// any consumer with it (teardown order, like the sweep);
			// one that does not leaves a pending row the sweeper owns
			// after pendingSweepAge.
			if derr := s.opts.Store.DeleteWebhookSubscriptionIfPending(ctx, sub.ID); derr == nil {
				_ = s.opts.Queue.Remove(ctx, sub.StreamID, sub.ID)
			}
			return nil, errCallbackEndpoint(callbackReason(err))
		}
		if err := s.opts.Store.SetWebhookSubscriptionStatus(ctx, sub.ID, store.WebhookSubActive); err != nil {
			return nil, errInternal("subscription store unavailable")
		}
		sub.Status = store.WebhookSubActive
	}

	// The grant's position: the replay point resolved above for a
	// fresh consumer — the same safe-to-persist cursor the response
	// returns and every delivery carries. An existing consumer keeps
	// its state (the seam contract), so a refresh never rewinds or
	// duplicates; a reactivation resumes its pending set.
	if err := s.opts.Queue.Ensure(ctx, args.Stream, sub.ID, start); err != nil {
		return nil, errInternal("delivery queue unavailable")
	}
	// Revoke may have deleted the grant between the upsert and the
	// queue provision. Do not leave a consumer for a row that is gone
	// or whose creator is already revoked.
	if gone, err := s.grantGone(ctx, sub.ID); err != nil {
		return nil, errInternal("subscription store unavailable")
	} else if gone {
		_ = s.opts.Queue.Remove(ctx, args.Stream, sub.ID)
		return nil, errForbidden("access revoked")
	}
	wm, err := s.opts.Queue.Watermark(ctx, args.Stream, sub.ID)
	if err != nil {
		return nil, errInternal("delivery queue unavailable")
	}
	// truncated, computed from what the client sent (#9): a supplied
	// cursor that delivery starts later than — a retention or maxAgeMs
	// clamp moved the start forward (for a fresh consumer the
	// watermark IS the start), or a live consumer's floor already sits
	// past it (a refresh never rewinds). A null cursor keeps the
	// retention-gap report: the watermark precedes what is still
	// retained.
	truncated := false
	if supplied {
		truncated = wm > cursorSeq
	} else if oldest, has, oerr := s.log().OldestSeq(ctx, args.Stream); oerr == nil && has && wm < oldest-1 {
		truncated = true
	}

	s.opts.Logger.Info("webhook subscription upserted",
		"subscription_id", sub.ID,
		"stream_id", args.Stream,
		"owner_account", owner.ID,
		"event_name", et.Name,
		"refresh_before", sub.ExpiresAt.Format(time.RFC3339),
	)

	refreshBefore := sub.ExpiresAt // always present; null only if the client asked for no-expiry, which we never grant
	return &SubscribeEventsResult{
		ResultType:    "complete",
		ID:            sub.ID,
		RefreshBefore: &refreshBefore,
		Cursor:        encodePollCursor(args.Stream, wm),
		Truncated:     truncated,
		DeliveryStatus: DeliveryStatus{
			Active:         sub.Status == store.WebhookSubActive,
			LastDeliveryAt: sub.LastDeliveryAt,
			LastError:      sub.LastError,
		},
	}, nil
}

// grantGone reports whether the grant is missing or its creator token
// is revoked. A revoked creator's row is deleted so the engine cannot
// deliver it. A lookup error is not treated as gone.
func (s *Server) grantGone(ctx context.Context, id string) (bool, error) {
	row, err := s.opts.Store.GetWebhookSubscription(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if row.CreatedByToken == "" {
		return false, nil
	}
	revoked, err := s.opts.Store.TokenRevoked(ctx, row.CreatedByToken)
	if err != nil {
		return false, err
	}
	if !revoked {
		return false, nil
	}
	if err := s.opts.Store.DeleteWebhookSubscription(ctx, id); err != nil && !errors.Is(err, store.ErrNotFound) {
		return false, err
	}
	return true, nil
}

// verifyCallback runs the handshake with its own timeout; a hanging
// receiver must not hold the subscribe call.
func (s *Server) verifyCallback(ctx context.Context, sub store.WebhookSubscription, secret []byte) error {
	// Per-host pacing (SEP-3415's SHOULD, issue #13) before the POST:
	// a dry bucket waits within the caller's context, so the wire
	// keeps its closed error vocabulary and the destination host sees
	// at most one handshake per refill interval regardless of how many
	// callers queue.
	if host, uerr := url.Parse(sub.URL); uerr == nil && host.Hostname() != "" {
		if werr := s.verifyHosts.take(ctx, host.Hostname()); werr != nil {
			return werr
		}
	}
	vctx, cancel := context.WithTimeout(ctx, verificationTimeout)
	defer cancel()
	err := delivery.VerifyCallback(vctx, s.deliveryClient, sub.URL, sub.ID, secret)
	if err != nil {
		// The raw error rides the log only: blocked vs unresolvable is
		// operator signal, deliberately collapsed to one reason on the
		// wire (#15).
		s.opts.Logger.Warn("webhook verification failed",
			"subscription_id", sub.ID,
			"owner_account", sub.OwnerAccount,
			"reason", callbackReason(err),
			"err", err,
		)
		return err
	}
	return s.opts.Store.MarkWebhookVerified(ctx, sub.OwnerAccount, sub.URL, time.Now())
}

func (s *Server) unsubscribe(ctx context.Context, params *UnsubscribeEventsParams) (*UnsubscribeEventsResult, error) {
	if s.opts.Queue == nil {
		return nil, errInternal("webhook delivery is not enabled on this server")
	}
	owner, err := s.principal(ctx, nil)
	if err != nil {
		return nil, errForbidden("no authenticated principal")
	}
	et, ok := lookupEventType(params.Name)
	if !ok {
		return nil, errNotFoundEvent(params.Name)
	}
	_, canon, err := canonicalArguments(params.Arguments)
	if err != nil {
		return nil, err
	}
	// The spec's error table: a request statically missing its
	// delivery.url is InvalidParams. Before #12 the field read
	// top-level, so a conformant body resolved an empty url —
	// answered NotFound while the grant kept delivering until TTL.
	if params.Delivery.URL == "" {
		return nil, errInvalidParams("delivery.url is required")
	}

	// Same-key resolution, eager cleanup: the queue goes away with the
	// row, in the order that cannot strand a consumer. Only a resolved
	// key miss is the spec's NotFound; any other lookup failure is an
	// internal store error and must say so — #13's CI flake lied
	// here, a transient SQLITE_BUSY surfacing as NotFound on a live
	// row.
	sub, err := s.opts.Store.DeleteWebhookSubscriptionByKey(ctx, owner.ID, params.Delivery.URL, et.Name, canon)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, errNotFoundSubscription()
		}
		return nil, errInternal("subscription store unavailable")
	}
	if err := s.opts.Queue.Remove(ctx, sub.StreamID, sub.ID); err != nil {
		return nil, errInternal("delivery queue unavailable")
	}
	s.opts.Logger.Info("webhook subscription removed",
		"subscription_id", sub.ID,
		"stream_id", sub.StreamID,
		"owner_account", owner.ID,
	)
	// The spec: an empty result.
	return &UnsubscribeEventsResult{ResultType: "complete"}, nil
}

// callbackReason maps a failed handshake onto the spec's reason enum
// (SEP-3415) — the closed vocabulary CallbackEndpointError.data.reason
// carries, mirroring the delivery engine's lastError categorization
// (deliveryErrorCategory, webhook.go). The SSRF guard's verdicts are
// deliberately indistinguishable here (#15): blocked and unresolvable
// both read as one connection failure, so a caller learns nothing
// about how a name resolved against the special-purpose ranges — the
// resolution oracle the free-form reasons opened.
func callbackReason(err error) string {
	if errors.Is(err, delivery.ErrChallengeMismatch) {
		return reasonChallengeFailed
	}
	// Transport classes, read through VerifyCallback's cause-preserving
	// wrap: a deadline or socket timeout, then a certificate failure.
	if errors.Is(err, context.DeadlineExceeded) {
		return reasonTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return reasonTimeout
	}
	var tlsErr *tls.CertificateVerificationError
	if errors.As(err, &tlsErr) {
		return reasonTLSError
	}
	var rej *delivery.RejectedError
	if errors.As(err, &rej) {
		if rej.Status/100 == 5 {
			return reasonHTTP5xx
		}
		return reasonHTTP4xx
	}
	// A bare ErrEndpointRejected is the redirect refusal: the receiver
	// answered 3xx and this server does not follow — the same
	// http_4xx read deliveryErrorCategory takes.
	if errors.Is(err, delivery.ErrEndpointRejected) {
		return reasonHTTP4xx
	}
	// Blocked, unresolvable, unreachable, and anything unclassified:
	// one connection failure, no finer grain on the wire. (A static
	// URL problem never reaches here — ValidateURL answers it
	// InvalidParams before the dial.)
	return reasonConnectionRefused
}

func errNotFoundSubscription() error {
	return &jsonrpc.Error{Code: codeNotFound, Message: "NotFound", Data: rawJSON(map[string]string{"kind": "subscription"})}
}

func errCallbackEndpoint(reason string) error {
	return &jsonrpc.Error{
		Code:    codeCallbackEndpoint,
		Message: "CallbackEndpointError",
		Data:    rawJSON(map[string]string{"reason": reason}),
	}
}
