// The webhook-out delivery engine (M6): one pass per tick over active
// subscriptions — fetch due envelopes from each subscription's queue,
// POST each occurrence Standard-Webhooks-signed to the callback, Ack on
// 2xx, Nak-with-backoff on failure, Ack-on-give-up at the attempt
// bound. The queue (the broker) owns retry state; the engine owns
// classification and the wire shapes.
//
// Revocation is detected the same way push detects it — the
// delivery-time ownership re-check — and ends the subscription with a
// signed `terminated` envelope, the mirror of push's
// notifications/events/terminated (verified live in the M5 manual
// test's revocation pass). Expired grants and crash-leftover pending
// rows are swept by the same pass (ROADMAP.md §4: the one sweeper M6
// adds).
package mcp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"

	"github.com/typograph/notimux/internal/delivery"
	"github.com/typograph/notimux/internal/store"
)

const (
	// engineTick is a fixed poll — correct and simple, at the cost of
	// doing work when idle: with many active subscriptions every pass
	// sweeps the registry and the broker even when nothing is due (M6
	// review note; the same pre-alpha trade readTick documents in the
	// push engine). The improvement path, when idle cost matters, is
	// backlog-aware ticking — visit only subscriptions with pending,
	// or wake the pass from Append.
	engineTick      = 500 * time.Millisecond
	engineBatch     = 16
	deliveryTimeout = 15 * time.Second

	// deliveryWorkers bounds concurrent callback POSTs (issue #13):
	// event attempts and envelope notices run on a fixed pool, so one
	// callback that accepts TCP and never answers holds one worker for
	// at most deliveryTimeout while every other subscription keeps
	// delivering — the shared sender is never hostage to one
	// receiver. The pass goroutine stays the only fetcher: it
	// classifies, dispatches, and never POSTs. A full pool parks the
	// pass until a worker frees — bounded by one timeout window, the
	// accepted head-of-line trade for a fixed goroutine count.
	// Hard-coded per ROADMAP §9; pairs with engineBatch, and the
	// broker's per-consumer MaxAckPending bounds what one
	// subscription can feed in.
	deliveryWorkers = 8

	// pendingSweepAge bounds how long a pending row can outlive its
	// handshake: the handshake itself takes seconds, so anything older
	// is a crashed subscribe.
	pendingSweepAge = 15 * time.Minute

	// expiryGrace is how long an expired grant is retained past its
	// refreshBefore lease. Expiry is a lapsed lease, not deletion
	// (SEP-3415): the engine suspends the subscription — pending
	// intact — and a refresh reactivates it; only a lease this far
	// lapsed is GC'd.
	expiryGrace = 24 * time.Hour
)

// maxAttempts is the per-event give-up bound — one number living in
// three coupled places that must move together: here, the bus's
// queueMaxDeliver, and memtest's MaxDeliver (the twin mirrors the
// broker). Five attempts at the backoff table below span ≈9 minutes,
// inside the ROADMAP's 10–15 minute bound; retuning means changing all
// three, deliberately. Hard-coded for v0.1 (fewer knobs, ROADMAP §9);
// operational configuration arrives with deploy polish (M7) if anyone
// asks for it. The fifth failure abandons the event, explicitly and
// recorded, rather than letting the broker drop it silently.
const maxAttempts = int64(5)

// retryBackoff returns the redelivery delay after the given failed
// attempt (1-based). Retries at +10s, +1m, +3m, +5m span ≈9 minutes —
// inside the ROADMAP's 10–15 minute bound, and every retry rides the
// broker's timer (NakWithDelay), never an engine-side queue.
func retryBackoff(attempt int64) time.Duration {
	switch attempt {
	case 1:
		return 10 * time.Second
	case 2:
		return time.Minute
	case 3:
		return 3 * time.Minute
	default:
		return 5 * time.Minute
	}
}

// webhookOccurrence is the poll occurrence plus the cursor — the wire
// shape of a webhook delivery body. Clients MUST NOT depend on
// receiving gap/terminated envelopes (the spec's frame rules), but
// event bodies carry the same resume cursor poll and push do. That
// cursor is the subscription's watermark (SEP-3415, #9): everything at
// or before it is acknowledged or abandoned, so a conformant receiver
// persists it as its resume point — and the engine must therefore
// stamp the ack floor, NEVER the event's own position. The floor
// cannot cover an event still being attempted, so a body delivered
// while an earlier event still owes its receiver says so, and
// persisting it can never skip that earlier event.
type webhookOccurrence struct {
	EventOccurrence
	Cursor string `json:"cursor"`
}

// gapEnvelope reports positions the receiver will never see: retention
// eviction (the forward-jump check in deliver), or an event abandoned
// at the attempt bound — the notice goes out before the abandoning ack
// advances the watermark past it (#9). Either way the cursor is the
// hole's end, the highest never-arriving position, so a receiver that
// persists it skips exactly the hole. Shape pinned at M7 conformance.
type gapEnvelope struct {
	Type   string `json:"type"`
	Cursor string `json:"cursor"`
}

// terminatedEnvelope reports revoked access — same cascade the M5
// manual test observed client-side (automation paused, Forbidden).
type terminatedEnvelope struct {
	Type  string        `json:"type"`
	Error jsonrpc.Error `json:"error"`
}

// webhookEngine drives deliveries for the subscriptions in the store.
type webhookEngine struct {
	s      *Server
	queue  deliveryQueue
	client *http.Client
	retry  func(int64) time.Duration
	tick   time.Duration

	// lastSeq carries the highest position handed toward this
	// subscription's receiver this process. Gap detection: a due
	// position beyond lastSeq+1 means positions in between will never
	// arrive. Seeded from the queue's watermark (the ack floor) each
	// pass when unknown; advisory only — after a restart with holes
	// still in flight, a redundant gap envelope is harmless, a missing
	// one is not (the spec prices at-least-once, receivers own their
	// cursors).
	lastSeq map[string]int64

	// jobs feeds the POST pool (issue #13). Unbuffered by design: the
	// in-flight callback count is deliveryWorkers, exactly.
	jobs chan deliveryJob

	// poolOn marks the worker pool as live — set in run() after the
	// workers exist, before the first pass. A deliver() outside a
	// running engine (the synchronous direct calls tests make without
	// StartDeliveryEngine) POSTs inline instead, the engine's original
	// serial semantics; production passes never see it false.
	poolOn atomic.Bool
}

// deliveryJob is one POST a pool worker owns: either an event attempt
// (due non-nil) with its marshaled body and optional pre-event gap
// notice, or a standalone envelope (env non-nil). The pass goroutine
// never POSTs — it fetches, classifies, and dispatches.
type deliveryJob struct {
	sub     store.WebhookSubscription
	secrets [][]byte
	due     delivery.Due
	body    []byte
	notice  *gapEnvelope // sent before the attempt — the jump-notice ordering, preserved inside the worker
	env     any          // standalone envelope POST (terminated); due is nil
	envTyp  string
}

// deliveryQueue is the seam type the engine consumes; it is
// delivery.Queue in production and memtest.Mem in tests. Indirection
// keeps this file's tests honest about what the engine calls.
type deliveryQueue interface {
	Fetch(ctx context.Context, streamID, subID string, max int) ([]delivery.Due, error)
	Watermark(ctx context.Context, streamID, subID string) (int64, error)
	Remove(ctx context.Context, streamID, subID string) error
}

// StartDeliveryEngine runs the webhook-out engine until ctx is
// cancelled. No-op when webhook delivery is disabled (Options.Queue
// nil) — the caller (main) may start it unconditionally. Shutdown
// does not drain in-flight deliveries (M6 review note; the POST pool,
// #13, widened the window to the workers): a pass or pool worker
// interrupted mid-POST leaves its dues neither acked nor naked, and
// the broker's AckWait redelivers them after restart — a hard kill
// behaves identically, and at-least-once holds either way.
func (s *Server) StartDeliveryEngine(ctx context.Context) {
	if s.engine == nil {
		return
	}
	go s.engine.run(ctx)
}

func (e *webhookEngine) run(ctx context.Context) {
	for i := 0; i < deliveryWorkers; i++ {
		go e.work(ctx)
	}
	e.poolOn.Store(true)
	e.pass(ctx) // deliver any pre-existing backlog immediately
	ticker := time.NewTicker(e.tick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.pass(ctx)
		}
	}
}

// work runs one pool goroutine: POST jobs until the engine stops. A
// worker interrupted mid-POST leaves its due neither acked nor naked —
// the same AckWait redelivery the pass's crash window always had.
func (e *webhookEngine) work(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-e.jobs:
			e.runJob(ctx, job)
		}
	}
}

// runJob owns one POST. The pre-event gap notice goes first inside the
// same worker — the ordering the inline engine guaranteed, preserved
// without a synchronous POST on the pass goroutine (issue #13).
func (e *webhookEngine) runJob(ctx context.Context, job deliveryJob) {
	if job.env != nil {
		e.postEnvelope(ctx, job.sub, job.secrets, job.envTyp, job.env)
		return
	}
	if job.notice != nil {
		e.postEnvelope(ctx, job.sub, job.secrets, "gap", job.notice)
	}
	e.attempt(ctx, job.sub, job.secrets, job.due, job.body)
}

// dispatch hands one POST to the pool. A full pool parks the caller
// until a worker frees — bounded by deliveryTimeout (issue #13): the
// alternative, unbounded POST concurrency, is the cross-tenant stall
// the pool exists to remove. With no pool running — a test driving
// deliver() directly, engine never started — the job runs inline,
// the serial semantics that caller is pinning.
func (e *webhookEngine) dispatch(ctx context.Context, job deliveryJob) {
	if !e.poolOn.Load() {
		e.runJob(ctx, job)
		return
	}
	select {
	case e.jobs <- job:
	case <-ctx.Done():
	}
}

// pass sweeps crash leftovers, expires grants, and delivers what is
// due for every active subscription.
func (e *webhookEngine) pass(ctx context.Context) {
	now := time.Now()

	// Crash leftovers: a pending row older than the handshake window.
	// Under the subscribe flow a pending row is a first subscribe
	// interrupted mid-handshake — provisioning follows verification,
	// so it has no queue — but the sweep does not assume: it removes
	// any consumer the row ever had (a no-op when there is none), so
	// the row and its delivery state always leave together (#11). The
	// delete is conditional for the same reason: a refresh may
	// activate a row after the list selected it and before the delete
	// lands — an activated row is a live grant, never a leftover.
	if stale, err := e.s.opts.Store.ListStalePendingWebhookSubscriptions(ctx, now.Add(-pendingSweepAge)); err == nil {
		for _, sub := range stale {
			if derr := e.s.opts.Store.DeleteWebhookSubscriptionIfPending(ctx, sub.ID); derr == nil {
				_ = e.queue.Remove(ctx, sub.StreamID, sub.ID)
				e.s.opts.Logger.Warn("swept crashed webhook verification", "subscription_id", sub.ID)
			}
		}
	}

	subs, unreadable, err := e.s.opts.Store.ListDeliverableWebhookSubscriptions(ctx)
	if err != nil {
		e.s.opts.Logger.Warn("webhook engine pass failed", "error", err.Error())
		return
	}
	// One row whose sealed secret cannot be opened must not stop the
	// pass (issue #52): the refusal is correct (#24 — a copied
	// ciphertext does not open, and nothing is ever delivered under a
	// secret this server cannot read), but a shared pass that aborts on
	// it stalls delivery for every tenant. Skip the row, record the
	// categorical failure on it, and carry on with the rest.
	for _, bad := range unreadable {
		e.s.opts.Logger.Error("webhook subscription secret unreadable; skipping delivery",
			"subscription_id", bad.ID, "stream_id", bad.StreamID,
			"owner_account", bad.OwnerAccount, "error", bad.Err.Error())
		if merr := e.s.opts.Store.MarkWebhookError(ctx, bad.ID, reasonSecretUnreadable, now); merr != nil {
			e.s.opts.Logger.Warn("could not record unreadable secret",
				"subscription_id", bad.ID, "error", merr.Error())
		}
	}
	for _, sub := range subs {
		if ctx.Err() != nil {
			return
		}
		// An expired grant is a lapsed lease, not deletion (SEP-3415):
		// suspended — the client missed its refreshBefore, a refresh
		// reactivates with pending intact — and GC'd only once the
		// lease is this far lapsed. The delete is conditional, the
		// lesson the pending sweep already learned (#41): a refresh
		// can rewrite this row with a future expiry between the
		// list's selection and the delete — one statement re-checks
		// the lease under the write lock, and the reactivated grant
		// survives. On the miss the queue state stays: a consumer
		// stranded against a deleted row is the leak teardown's
		// comment already prices; a consumer removed from a live
		// grant is the bug.
		if !sub.ExpiresAt.After(now) {
			if now.After(sub.ExpiresAt.Add(expiryGrace)) {
				if derr := e.s.opts.Store.DeleteWebhookSubscriptionIfLapsed(ctx, sub.ID, now.Add(-expiryGrace)); derr == nil {
					_ = e.queue.Remove(ctx, sub.StreamID, sub.ID)
					delete(e.lastSeq, sub.ID)
					e.s.opts.Logger.Info("webhook subscription expired and swept",
						"subscription_id", sub.ID, "stream_id", sub.StreamID)
				} else {
					e.s.opts.Logger.Info("lapsed grant refreshed mid-sweep",
						"subscription_id", sub.ID, "stream_id", sub.StreamID)
				}
			}
			continue
		}
		// Delivery-time authorization — the same bar poll and push
		// re-check. A missing or foreign stream reads identically, and
		// ends the subscription with the signed terminated envelope.
		st, err := e.s.opts.Store.GetStream(ctx, sub.StreamID)
		if err != nil || st.OwnerAccount != sub.OwnerAccount {
			e.terminate(ctx, sub)
			continue
		}
		e.deliver(ctx, sub)
	}
}

// deliver runs one batch for one subscription.
func (e *webhookEngine) deliver(ctx context.Context, sub store.WebhookSubscription) {
	dues, err := e.queue.Fetch(ctx, sub.StreamID, sub.ID, engineBatch)
	if err != nil {
		return
	}

	// The ack floor, read once per pass (#9): every body this batch
	// carries it as its cursor — the watermark, never the event's own
	// position. Read AFTER the fetch, deliberately (issue #13): the
	// pool's workers ack asynchronously, so a floor read before the
	// fetch could lag every ack that lands while the fetch window is
	// open — a due fetched into that window would carry a floor a
	// full window stale. Read after it, the floor still lags —
	// mid-batch acks are not reflected — which is strictly safe
	// either way: a stamped cursor can only lag the true floor, never
	// run ahead; a receiver resuming from it replays at worst
	// already-acked events, the at-least-once price receivers already
	// pay and dedupe by eventId. On a transient queue failure, skip
	// the subscription this tick — no sound basis for the body
	// cursor, and none for gap detection: guessing a position would
	// emit a false gap whose cursor tells a trusting receiver to skip
	// positions it may not have.
	floor, err := e.queue.Watermark(ctx, sub.StreamID, sub.ID)
	if err != nil {
		return
	}
	// Reclaim message ids the floor has passed — resolved deliveries
	// and crash orphans, on every pass, idle included: a resolved
	// delivery's row is one tick of garbage even if nothing further
	// ever arrives, and a pending or mid-attempt message always sits
	// above the floor, so the sweep cannot take a live identity
	// (issue #14). Best-effort: a transient store error retries on
	// the next pass.
	_ = e.s.opts.Store.DeleteWebhookMsgIDsAtOrBelow(ctx, sub.ID, floor)

	if len(dues) == 0 {
		return
	}

	// Subscribe validated the current secret; an undecodable stored
	// one means the row predates a change and can never deliver —
	// teardown rather than retry forever.
	if _, err := delivery.DecodeSecret(sub.Secret); err != nil {
		e.s.opts.Logger.Error("webhook subscription has an undecodable secret", "subscription_id", sub.ID)
		e.teardown(ctx, sub)
		return
	}
	secrets := e.signingSecrets(sub)

	// Gap detection seeds from that floor on this process's first pass
	// over the subscription — lastSeq carries the highest position
	// handed toward this receiver, advisory only (after a restart with
	// holes still in flight, a redundant gap envelope is harmless, a
	// missing one is not; the spec prices at-least-once, receivers own
	// their cursors).
	seen, known := e.lastSeq[sub.ID]
	if !known {
		seen = floor
	}

	for _, due := range dues {
		if ctx.Err() != nil {
			return
		}
		// Revoke deletes the row. Re-read before any POST so an
		// in-flight batch cannot send one more. A lookup error is not
		// a revoke — skip this tick and let the broker redeliver.
		ok, err := e.stillGranted(ctx, sub.ID)
		if err != nil || !ok {
			return
		}
		// A forward jump means positions in between will never arrive
		// (eviction or abandonment). One advisory notice rides the
		// first due's job, sent by its worker BEFORE the event — the
		// notice-before-event ordering the inline engine guaranteed,
		// preserved without a synchronous POST on the pass goroutine
		// (issue #13); best-effort either way, its failure changes
		// nothing about the event's own attempt.
		var notice *gapEnvelope
		if due.Seq() > seen+1 {
			notice = &gapEnvelope{
				Type:   "gap",
				Cursor: encodePollCursor(sub.StreamID, due.Seq()-1),
			}
		}
		if due.Seq() > seen {
			seen = due.Seq()
		}

		body, merr := json.Marshal(webhookOccurrence{
			EventOccurrence: occurrence(sub.EventName, due.Envelope()),
			Cursor:          encodePollCursor(sub.StreamID, floor),
		})
		if merr != nil {
			// Unmarshalable occurrence cannot ever deliver: abandon.
			_ = due.Ack(ctx)
			continue
		}

		e.dispatch(ctx, deliveryJob{sub: sub, secrets: secrets, due: due, body: body, notice: notice})
	}
	e.lastSeq[sub.ID] = seen
}

// signingSecrets collects the signing secrets for a subscription: the
// current one, plus a rotation's previous one while its grace holds —
// deliveries dual-sign so in-flight receivers verify under either
// (SEP-3415 rotation SHOULD; store migration 0005).
func (e *webhookEngine) signingSecrets(sub store.WebhookSubscription) [][]byte {
	secrets := [][]byte{}
	if s, err := delivery.DecodeSecret(sub.Secret); err == nil {
		secrets = append(secrets, s)
	}
	if sub.PrevSecretExpires != nil && time.Now().Before(*sub.PrevSecretExpires) && sub.PrevSecret != "" {
		if prev, err := delivery.DecodeSecret(sub.PrevSecret); err == nil {
			secrets = append(secrets, prev)
		}
	}
	return secrets
}

// attempt POSTs one delivery body and finishes the due by result
// class: Ack on 2xx, Ack on non-retryable (410/413 — the receiver
// said never, not not-now), Nak-with-backoff on retryable failure, Ack
// with a recorded category once the attempt bound is exhausted.
func (e *webhookEngine) attempt(ctx context.Context, sub store.WebhookSubscription, secrets [][]byte, due delivery.Due, body []byte) {
	now := time.Now()
	pctx, cancel := context.WithTimeout(ctx, deliveryTimeout)
	defer cancel()

	// The webhook-id is the transport message identity, minted once
	// per delivered message and REUSED across that message's retries
	// AND across restarts (SEP-3415) — never derived from eventId,
	// never shared between events. It persists keyed (subscription,
	// seq) in the store (migration 0008, issue #14): a restart's
	// redelivery reads the same identity back, so a receiver deduping
	// on webhook-id cannot double-process the retry. Reclamation is
	// the pass's floor sweep, never a resolution-path delete — the row
	// outlives the ack by construction, so a crash mid-resolution
	// costs one orphan row, never a changed identity.
	id, serr := e.s.opts.Store.WebhookMsgID(ctx, sub.ID, due.Seq())
	if serr != nil && !errors.Is(serr, store.ErrNotFound) {
		// No identity, no POST: fail this attempt closed and let the
		// broker's redelivery retry it.
		_ = due.Nak(ctx, e.retry(due.Attempts()))
		return
	}
	if errors.Is(serr, store.ErrNotFound) {
		minted, merr := delivery.MintID("msg_", 16)
		if merr != nil {
			// CSPRNG failure (never in practice): leave the due in
			// flight; the broker's AckWait redelivers it.
			_ = e.s.opts.Store.MarkWebhookError(ctx, sub.ID, "timeout", now)
			return
		}
		if id, serr = e.s.opts.Store.EnsureWebhookMsgID(ctx, sub.ID, due.Seq(), minted); serr != nil {
			_ = due.Nak(ctx, e.retry(due.Attempts()))
			return
		}
	}

	// The row can vanish between the batch check and this POST.
	granted, gerr := e.stillGranted(ctx, sub.ID)
	if gerr != nil {
		_ = due.Nak(ctx, e.retry(due.Attempts()))
		return
	}
	if !granted {
		return
	}

	resp, err := e.post(pctx, sub, secrets, id, body)
	if err == nil {
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	}
	// The spec-enum read of this attempt, for every terminal outcome.
	category := deliveryErrorCategory(resp, err)

	if err == nil && resp.StatusCode/100 == 2 {
		_ = due.Ack(ctx)
		_ = e.s.opts.Store.MarkWebhookDelivered(ctx, sub.ID, now)
		return
	}
	if err == nil && (resp.StatusCode == http.StatusGone || resp.StatusCode == http.StatusRequestEntityTooLarge) {
		// Non-retryable: consumed, categorically recorded.
		_ = due.Ack(ctx)
		_ = e.s.opts.Store.MarkWebhookError(ctx, sub.ID, category, now)
		return
	}

	// Retryable. At the bound, abandon explicitly — the recorded
	// category is the receipt — and say so (#9): one best-effort gap
	// envelope for the position this receiver will never see
	// successfully delivered. The notice goes out BEFORE the ack — the
	// ack advances the watermark, and every later body would otherwise
	// silently carry a cursor beyond an event the receiver was never
	// told about. A crash between notice and ack resurrects the event
	// through the broker's redelivery: no lie told, one more chance
	// taken — the right side of that trade.
	if due.Attempts() >= maxAttempts {
		e.postEnvelope(ctx, sub, secrets, "gap", &gapEnvelope{
			Type:   "gap",
			Cursor: encodePollCursor(sub.StreamID, due.Seq()),
		})
		_ = due.Ack(ctx)
		_ = e.s.opts.Store.MarkWebhookError(ctx, sub.ID, category, now)
		return
	}
	_ = due.Nak(ctx, e.retry(due.Attempts()))
	_ = e.s.opts.Store.MarkWebhookError(ctx, sub.ID, category, now)
}

// deliveryErrorCategory maps an attempt's outcome onto the spec's
// lastError enum (SEP-3415: connection_refused, timeout, tls_error,
// http_4xx, http_5xx; challenge_failed is a verification outcome this
// engine never records on a delivery). The constants are shared with
// callbackReason (events_subscribe.go), which maps the handshake's
// synchronous error onto the same enum. Categorical by construction —
// no response bytes, no oracle.
func deliveryErrorCategory(resp *http.Response, err error) string {
	if err != nil {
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
		if errors.Is(err, delivery.ErrRedirect) {
			// A redirect is this server's policy refusal of a 3xx
			// answer — the receiver responded, so the nearest spec
			// category is http_4xx.
			return reasonHTTP4xx
		}
		return reasonConnectionRefused
	}
	if resp.StatusCode/100 == 5 {
		return reasonHTTP5xx
	}
	return reasonHTTP4xx
}

// stillGranted re-reads the grant. A missing row is stop. A lookup
// error is returned and is not a revoke.
func (e *webhookEngine) stillGranted(ctx context.Context, id string) (bool, error) {
	_, err := e.s.opts.Store.GetWebhookSubscription(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// terminate revokes a subscription: teardown, then one best-effort
// signed terminated envelope on the pool (issue #13). The order is
// deliberate — revoke cleanup is never delayed behind a POST, and the
// goodbye must never park the pass on a full pool: it rides a
// non-blocking dispatch and is dropped if all workers are busy, the
// same best-effort it always was. The receiver sees it after the row
// may already be gone — the window the inline engine's teardown raced
// identically.
func (e *webhookEngine) terminate(ctx context.Context, sub store.WebhookSubscription) {
	secrets := e.signingSecrets(sub)
	e.teardown(ctx, sub)
	if len(secrets) > 0 {
		job := deliveryJob{sub: sub, secrets: secrets, envTyp: "terminated", env: &terminatedEnvelope{
			Type: "terminated",
			Error: jsonrpc.Error{
				Code:    codeForbidden,
				Message: "Forbidden",
				Data:    rawJSON(map[string]string{"reason": "access revoked"}),
			},
		}}
		if !e.poolOn.Load() {
			// No pool running: the inline semantics a direct test
			// call expects.
			e.runJob(ctx, job)
			e.s.opts.Logger.Info("webhook subscription terminated", "subscription_id", sub.ID, "stream_id", sub.StreamID)
			return
		}
		select {
		case e.jobs <- job:
		case <-ctx.Done():
		default:
			// Pool full: the goodbye is best-effort, revoke cleanup
			// is not.
		}
	}
	e.s.opts.Logger.Info("webhook subscription terminated", "subscription_id", sub.ID, "stream_id", sub.StreamID)
}

// teardown removes the row and the queue state, row first — the order
// that cannot strand a delivering consumer against a deleted row. The
// reverse crash window (row deleted, process dies before Queue.Remove)
// strands a consumer holding at most its pending set; retention bounds
// it (eviction clears pending at the age ceiling) and the stream's own
// deletion removes the consumer with the stream. Accepted for v0.1;
// revisit only if consumer accounting ever matters operationally.
// Message ids die with the row — webhook_msg_ids cascades on the
// subscription delete (migration 0008), nothing left to sweep here.
func (e *webhookEngine) teardown(ctx context.Context, sub store.WebhookSubscription) {
	_ = e.s.opts.Store.DeleteWebhookSubscription(ctx, sub.ID)
	_ = e.queue.Remove(ctx, sub.StreamID, sub.ID)
	delete(e.lastSeq, sub.ID)
}

// postEnvelope sends a non-event envelope (gap, terminated) — its id in
// the spec's msg_<type>_<random> form (issue #14), best-effort, never
// retried.
func (e *webhookEngine) postEnvelope(ctx context.Context, sub store.WebhookSubscription, secrets [][]byte, typ string, env any) {
	body, err := json.Marshal(env)
	if err != nil {
		return
	}
	id, err := delivery.MintID("msg_"+typ+"_", 16)
	if err != nil {
		return
	}
	pctx, cancel := context.WithTimeout(ctx, deliveryTimeout)
	defer cancel()
	resp, err := e.post(pctx, sub, secrets, id, body)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
}

// post sends one signed body. Callers own response hygiene.
func (e *webhookEngine) post(ctx context.Context, sub store.WebhookSubscription, secrets [][]byte, id string, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sub.URL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	// The subscription id on every POST — the receiver's routing key.
	req.Header.Set("X-MCP-Subscription-Id", sub.ID)
	for k, v := range delivery.SignHeaders(secrets, id, time.Now(), body) {
		req.Header.Set(k, v)
	}
	return e.client.Do(req)
}
