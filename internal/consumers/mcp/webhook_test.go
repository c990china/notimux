package mcp

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	_ "modernc.org/sqlite"

	"github.com/typograph/notimux/internal/core/logtest"
	"github.com/typograph/notimux/internal/delivery"
	"github.com/typograph/notimux/internal/delivery/memtest"
	"github.com/typograph/notimux/internal/ingest"
	"github.com/typograph/notimux/internal/store"
	"github.com/typograph/notimux/internal/streams"
)

// newWebhookStack spins the full stack with webhook-out enabled over a
// memtest queue (ROADMAP.md §4 seam): SSRF-relaxed for localhost
// receivers when relaxGuard is set, millisecond engine cadence, and the
// engine running until the test ends. Returns the queue for teardown
// assertions and the Server for direct poking.
func newWebhookStack(t *testing.T, relaxGuard bool) (*httptest.Server, *store.Store, *logtest.Mem, *memtest.Mem, *Server) {
	return newWebhookStackWithKey(t, relaxGuard, nil)
}

// newWebhookStackWithKey is newWebhookStack with secret-at-rest
// encryption enabled when key is non-nil — the production store
// configuration, which rotation tests must not skip: the sealed path is
// where a ciphertext comparison silently wiped the grace (issue #10).
// The variadic mutators let a test adjust Options (the subscription
// cap, issue #13) without disturbing the shared default stack.
func newWebhookStackWithKey(t *testing.T, relaxGuard bool, key []byte, mutators ...func(*Options)) (*httptest.Server, *store.Store, *logtest.Mem, *memtest.Mem, *Server) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	var storeOpts []store.Option
	if key != nil {
		storeOpts = append(storeOpts, store.WithSecretKey(key))
	}
	st, err := store.OpenSQLite(ctx, t.TempDir()+"/test.db", storeOpts...)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	log := logtest.NewMem()
	queue := memtest.New(log)
	opts := Options{
		Store: st,
		Log:   log,
		Streams: streams.New(streams.Options{
			Store:    st,
			Log:      log,
			Registry: ingest.NewRegistry(ingest.GitHubAdapter{}, ingest.StripeAdapter{}, ingest.SWHAdapter{}, ingest.GenericAdapter{}),
			BaseURL:  "https://hooks.example.com",
			Logger:   noopLogger(),
		}),
		Version:              "test",
		Logger:               noopLogger(),
		AdvertiseEvents:      true,
		Queue:                queue,
		WebhookAllowPrivate:  relaxGuard,
		WebhookTLS:           &tls.Config{InsecureSkipVerify: true}, // test receivers are self-signed
		DeliveryTick:         5 * time.Millisecond,
		DeliveryRetryBackoff: func(int64) time.Duration { return 2 * time.Millisecond },
	}
	for _, mutate := range mutators {
		mutate(&opts)
	}
	srv := New(opts)
	srv.StartDeliveryEngine(ctx)

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, st, log, queue, srv
}

// receivedPost is one callback POST as the receiver saw it. Key is the
// dedup identity the receiver actually uses: the body's eventId for
// event posts (per SEP-3415 the webhook-id is one per delivered
// message — stable across that message's retries and restarts, issue
// #14 — and never derived from eventId), the webhook-id for envelopes.
type receivedPost struct {
	ID     string // webhook-id — one per delivered message (#14)
	Key    string // dedup identity (eventId for events)
	SubID  string // X-MCP-Subscription-Id
	TS     string // webhook-timestamp
	Sig    string // webhook-signature
	Type   string // "" for events; "gap" / "terminated" for envelopes
	Body   []byte
	Status int // what the receiver answered
}

// deliveryReceiver is the ROADMAP.md §12 webhook-out harness: a raw
// receiver that records every POST, answers verification handshakes,
// and lets a test script its responses per (webhook-id, attempt).
type deliveryReceiver struct {
	mu         sync.Mutex
	posts      []receivedPost
	attempts   map[string]int
	verifs     int
	failPolicy func(id string, attempt int) int // nil → always 200
	delay      time.Duration                    // hold each response (pacing for gap tests)
}

func newDeliveryReceiver() *deliveryReceiver {
	return &deliveryReceiver{attempts: make(map[string]int)}
}

func (r *deliveryReceiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(req.Body, 1<<20))
	var probe struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Error     *struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(body, &probe)

	if probe.Type == "verification" {
		r.mu.Lock()
		r.verifs++
		r.mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(probe.Challenge))
		return
	}

	// The dedup key a real receiver uses: the body's eventId for
	// event posts (SEP-3415 — the webhook-id is one per delivered
	// message, stable across retries and restarts, never derived from
	// eventId); the webhook-id for non-event envelopes.
	id := req.Header.Get("webhook-id")
	key := id
	if probe.Type == "" {
		var ev struct {
			EventID string `json:"eventId"`
		}
		if json.Unmarshal(body, &ev) == nil && ev.EventID != "" {
			key = ev.EventID
		}
	}

	r.mu.Lock()
	r.attempts[key]++
	attempt := r.attempts[key]
	status := http.StatusOK
	if r.failPolicy != nil {
		status = r.failPolicy(key, attempt)
	}
	delay := r.delay
	r.posts = append(r.posts, receivedPost{
		ID:     id,
		Key:    key,
		SubID:  req.Header.Get("X-MCP-Subscription-Id"),
		TS:     req.Header.Get("webhook-timestamp"),
		Sig:    req.Header.Get("webhook-signature"),
		Type:   probe.Type,
		Body:   append([]byte(nil), body...),
		Status: status,
	})
	r.mu.Unlock()

	if delay > 0 {
		time.Sleep(delay)
	}
	w.WriteHeader(status)
}

func (r *deliveryReceiver) eventPosts() []receivedPost {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []receivedPost
	for _, p := range r.posts {
		if p.Type == "" {
			out = append(out, p)
		}
	}
	return out
}

func (r *deliveryReceiver) envelopePosts(typ string) []receivedPost {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []receivedPost
	for _, p := range r.posts {
		if p.Type == typ {
			out = append(out, p)
		}
	}
	return out
}

func (r *deliveryReceiver) attemptsFor(id string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.attempts[id]
}

// waitFor polls cond until it holds or the timeout lapses.
func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// verifyPostSig recomputes the Standard Webhooks signature — the
// receiver-side check every real receiver performs.
func verifyPostSig(t *testing.T, secret []byte, p receivedPost) {
	t.Helper()
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(p.ID + "." + p.TS + "."))
	mac.Write(p.Body)
	want := "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if p.Sig != want {
		t.Fatalf("signature mismatch for %s: got %s, want %s", p.ID, p.Sig, want)
	}
}

// eventBody is the delivery body as the receiver parses it.
type eventBody struct {
	EventID   string    `json:"eventId"`
	Name      string    `json:"name"`
	Timestamp time.Time `json:"timestamp"`
	Data      struct {
		Body map[string]any `json:"body"`
	} `json:"data"`
	Cursor string `json:"cursor"`
}

func TestWebhookDeliveryEndToEnd(t *testing.T) {
	ctx := context.Background()
	ts, st, log, _, _ := newWebhookStack(t, true)

	recv := newDeliveryReceiver()
	rs := httptest.NewTLSServer(recv)
	t.Cleanup(rs.Close)

	secretString := testWhsec(t)
	secret, err := delivery.DecodeSecret(secretString)
	if err != nil {
		t.Fatalf("decode secret: %v", err)
	}

	acct, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)
	res := mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, secretString, nil)

	appendEnvelope(t, log, streamID, "evt_alpha", time.Now())
	appendEnvelope(t, log, streamID, "evt_beta", time.Now())

	waitFor(t, 3*time.Second, "both deliveries", func() bool {
		return len(recv.eventPosts()) == 2
	})

	posts := recv.eventPosts()
	if len(posts) != 2 {
		t.Fatalf("posts = %d, want 2", len(posts))
	}
	// The pool (#13) posts one batch's dues concurrently: alpha and
	// beta may arrive in either order — pin the set, never the
	// sequence.
	if (posts[0].Key == "evt_alpha") == (posts[1].Key == "evt_alpha") {
		t.Fatalf("dedup keys = %q, %q, want evt_alpha and evt_beta", posts[0].Key, posts[1].Key)
	}
	// Each event's own log position, for the per-body checks below.
	position := map[string]int64{"evt_alpha": 1, "evt_beta": 2}
	for i, p := range posts {
		pos := position[p.Key]
		if p.SubID != res.ID {
			t.Fatalf("post %d subscription id = %q, want %q", i, p.SubID, res.ID)
		}
		verifyPostSig(t, secret, p)

		var body eventBody
		if err := json.Unmarshal(p.Body, &body); err != nil {
			t.Fatalf("post %d body: %v", i, err)
		}
		if body.EventID != p.Key || body.Name != "github.webhook" {
			t.Fatalf("post %d body = %+v", i, body)
		}
		if body.Data.Body["n"] != p.Key {
			t.Fatalf("post %d data.body = %v", i, body.Data.Body)
		}
		// #9: the body cursor is the watermark, never the event's own
		// position. It must decode and sit strictly behind the event
		// being delivered — the ack floor cannot cover an event still
		// being attempted.
		seq, err := decodePollCursor(body.Cursor, streamID)
		if err != nil || seq >= pos {
			t.Fatalf("post %d cursor decodes to seq %d (%v), want it behind %d", i, seq, err, pos)
		}
	}

	// The deliveryStatus read path: the idempotent re-subscribe (the
	// verification is cached) reports the last successful delivery and
	// no error.
	again := mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, secretString, nil)
	if again.ID != res.ID {
		t.Fatalf("re-subscribe id = %q, want %q", again.ID, res.ID)
	}
	if again.DeliveryStatus.LastDeliveryAt == nil {
		t.Fatal("deliveryStatus.lastDeliveryAt not set")
	}
	if again.DeliveryStatus.LastError != nil {
		t.Fatalf("deliveryStatus.lastError = %v", *again.DeliveryStatus.LastError)
	}
	_ = acct
}

// TestWebhookRetryThenSuccess is the duplicate-delivery chaos case
// (ROADMAP.md §12): at-least-once means a failing receiver sees the
// same event several times — every retry of one message carries the
// SAME webhook-id (SEP-3415: per-message identity, never derived from
// eventId), so receiver-side dedup runs on the body's eventId, which
// is stable across every redelivery.
func TestWebhookRetryThenSuccess(t *testing.T) {
	ctx := context.Background()
	ts, st, log, _, _ := newWebhookStack(t, true)

	recv := newDeliveryReceiver()
	recv.failPolicy = func(id string, attempt int) int {
		if id == "evt_flaky" && attempt <= 2 {
			return http.StatusInternalServerError
		}
		return http.StatusOK
	}
	rs := httptest.NewTLSServer(recv)
	t.Cleanup(rs.Close)

	secretString := testWhsec(t)
	_, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)
	res := mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, secretString, nil)

	appendEnvelope(t, log, streamID, "evt_flaky", time.Now())

	waitFor(t, 5*time.Second, "flaky event delivered on retry", func() bool {
		return recv.attemptsFor("evt_flaky") == 3
	})

	posts := recv.eventPosts()
	if len(posts) != 3 {
		t.Fatalf("posts = %d, want 3 (two failures, one success)", len(posts))
	}
	// SEP-3415: the webhook-id is minted once per delivered message and
	// REUSED across that message's retries — the three posts of this
	// one event share a single id, which is never derived from the
	// stable body eventId.
	if posts[0].ID == "" || posts[1].ID != posts[0].ID || posts[2].ID != posts[0].ID {
		t.Fatalf("retries did not reuse the message id: %q %q %q", posts[0].ID, posts[1].ID, posts[2].ID)
	}
	for i, p := range posts {
		if p.Key != "evt_flaky" {
			t.Fatalf("post %d body eventId = %q, want the stable evt_flaky", i, p.Key)
		}
		var body eventBody
		if err := json.Unmarshal(p.Body, &body); err != nil || body.EventID != "evt_flaky" {
			t.Fatalf("post %d body: %v %s", i, err, p.Body)
		}
	}
	if posts[2].Status != http.StatusOK || posts[0].Status != http.StatusInternalServerError {
		t.Fatalf("attempt statuses = %d, %d, %d", posts[0].Status, posts[1].Status, posts[2].Status)
	}

	// A worked-off retry clears the error state.
	again := mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, secretString, nil)
	if again.DeliveryStatus.LastError != nil {
		t.Fatalf("lastError = %v after eventual success", *again.DeliveryStatus.LastError)
	}

	// #14: resolution reclaims the persisted id — the ack floor passes
	// the position and the engine pass's sweep takes the row.
	waitFor(t, 3*time.Second, "the persisted msg id reclaimed", func() bool {
		_, err := st.WebhookMsgID(ctx, res.ID, 1)
		return errors.Is(err, store.ErrNotFound)
	})
}

// TestWebhookGiveUp proves the bounded-retry contract: five attempts,
// then the event is abandoned with a categorical receipt — and the
// subscription keeps serving later events.
func TestWebhookGiveUp(t *testing.T) {
	ctx := context.Background()
	ts, st, log, _, _ := newWebhookStack(t, true)

	recv := newDeliveryReceiver()
	recv.failPolicy = func(id string, _ int) int {
		if id == "evt_doomed" {
			return http.StatusInternalServerError
		}
		return http.StatusOK
	}
	rs := httptest.NewTLSServer(recv)
	t.Cleanup(rs.Close)

	secretString := testWhsec(t)
	_, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)
	mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, secretString, nil)

	appendEnvelope(t, log, streamID, "evt_doomed", time.Now())
	waitFor(t, 5*time.Second, "give-up after the attempt bound", func() bool {
		return recv.attemptsFor("evt_doomed") == 5
	})
	time.Sleep(150 * time.Millisecond)
	if n := recv.attemptsFor("evt_doomed"); n != 5 {
		t.Fatalf("attempts = %d after give-up, want 5", n)
	}

	// The abandonment notice (#9): one gap envelope for the position the
	// receiver will never see successfully delivered, its cursor the
	// hole's end — the abandoned position itself. It went out before the
	// abandoning ack, so the floor the next body carries has already
	// passed the hole, notice first.
	gaps := recv.envelopePosts("gap")
	if len(gaps) != 1 {
		t.Fatalf("abandonment gap envelopes = %d, want 1: %+v", len(gaps), gaps)
	}
	var gapBody struct {
		Type   string `json:"type"`
		Cursor string `json:"cursor"`
	}
	if err := json.Unmarshal(gaps[0].Body, &gapBody); err != nil || gapBody.Type != "gap" {
		t.Fatalf("gap body: %v %s", err, gaps[0].Body)
	}
	if seq, err := decodePollCursor(gapBody.Cursor, streamID); err != nil || seq != 1 {
		t.Fatalf("gap cursor = seq %d (%v), want 1 — the abandoned position", seq, err)
	}
	// #14: the envelope's id takes the spec's msg_<type>_<random> form.
	if !strings.HasPrefix(gaps[0].ID, "msg_gap_") {
		t.Fatalf("gap envelope id = %q, want msg_gap_ prefix", gaps[0].ID)
	}

	// The receipt is categorical (the spec's enum) and visible on the
	// status read path: the final attempt was a 500.
	again := mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, secretString, nil)
	if again.DeliveryStatus.LastError == nil || *again.DeliveryStatus.LastError != "http_5xx" {
		t.Fatalf("lastError = %+v, want http_5xx", again.DeliveryStatus.LastError)
	}

	// The subscription is not suspended (the deferred spec MAY): the
	// next event delivers normally — and its body cursor sits past the
	// abandoned position, the floor having advanced behind the notice.
	appendEnvelope(t, log, streamID, "evt_after", time.Now())
	waitFor(t, 3*time.Second, "delivery after a give-up", func() bool {
		return recv.attemptsFor("evt_after") == 1
	})
	for _, p := range recv.eventPosts() {
		if p.Key != "evt_after" {
			continue
		}
		var body eventBody
		if err := json.Unmarshal(p.Body, &body); err != nil {
			t.Fatalf("evt_after body: %v", err)
		}
		if seq, err := decodePollCursor(body.Cursor, streamID); err != nil || seq != 1 {
			t.Fatalf("evt_after cursor = seq %d (%v), want 1 — the floor past the abandoned hole", seq, err)
		}
	}
}

// TestWebhookGone pins the non-retryable class: 410 is consumed, not
// retried (ROADMAP.md §11 M6).
func TestWebhookGone(t *testing.T) {
	ctx := context.Background()
	ts, st, log, _, _ := newWebhookStack(t, true)

	recv := newDeliveryReceiver()
	recv.failPolicy = func(id string, _ int) int {
		if id == "evt_gone" {
			return http.StatusGone
		}
		return http.StatusOK
	}
	rs := httptest.NewTLSServer(recv)
	t.Cleanup(rs.Close)

	secretString := testWhsec(t)
	_, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)
	mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, secretString, nil)

	appendEnvelope(t, log, streamID, "evt_gone", time.Now())
	waitFor(t, 3*time.Second, "the single 410 attempt", func() bool {
		return recv.attemptsFor("evt_gone") == 1
	})
	time.Sleep(150 * time.Millisecond)
	if n := recv.attemptsFor("evt_gone"); n != 1 {
		t.Fatalf("410 retried: %d attempts", n)
	}

	again := mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, secretString, nil)
	if again.DeliveryStatus.LastError == nil || *again.DeliveryStatus.LastError != "http_4xx" {
		t.Fatalf("lastError = %+v, want http_4xx", again.DeliveryStatus.LastError)
	}
}

// TestWebhookTerminatedOnStreamDelete closes the revocation loop the
// M5 manual test verified for push, now for webhook-out: deleting the
// stream ends the subscription with a signed terminated envelope, and
// the registry row goes away.
func TestWebhookTerminatedOnStreamDelete(t *testing.T) {
	ctx := context.Background()
	ts, st, log, _, _ := newWebhookStack(t, true)

	recv := newDeliveryReceiver()
	rs := httptest.NewTLSServer(recv)
	t.Cleanup(rs.Close)

	secretString := testWhsec(t)
	secret, _ := delivery.DecodeSecret(secretString)
	acct, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)
	res := mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, secretString, nil)

	appendEnvelope(t, log, streamID, "evt_last", time.Now())
	waitFor(t, 3*time.Second, "delivery before revocation", func() bool {
		return len(recv.eventPosts()) == 1
	})

	if err := st.DeleteStream(ctx, acct.ID, streamID); err != nil {
		t.Fatalf("delete stream: %v", err)
	}

	waitFor(t, 3*time.Second, "the terminated envelope", func() bool {
		return len(recv.envelopePosts("terminated")) == 1
	})
	post := recv.envelopePosts("terminated")[0]
	verifyPostSig(t, secret, post)
	// #14: the envelope's id takes the spec's msg_<type>_<random> form.
	if !strings.HasPrefix(post.ID, "msg_terminated_") {
		t.Fatalf("terminated envelope id = %q, want msg_terminated_ prefix", post.ID)
	}
	if post.SubID != res.ID {
		t.Fatalf("terminated envelope sub id = %q", post.SubID)
	}
	var body struct {
		Type  string `json:"type"`
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Data    struct {
				Reason string `json:"reason"`
			} `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal(post.Body, &body); err != nil {
		t.Fatalf("terminated body: %v", err)
	}
	if body.Type != "terminated" || body.Error == nil || body.Error.Code != -32024 || body.Error.Data.Reason != "access revoked" {
		t.Fatalf("terminated body = %s", post.Body)
	}

	waitFor(t, 2*time.Second, "registry teardown", func() bool {
		_, err := st.GetWebhookSubscriptionByKey(ctx, acct.ID, rs.URL, "github.webhook", string(pollArgs(streamID)))
		return errors.Is(err, store.ErrNotFound)
	})
}

// TestWebhookGapOnEviction pins the gap envelope: positions lost to
// retention eviction mid-subscription are announced before delivery
// resumes (ROADMAP.md §6).
func TestWebhookGapOnEviction(t *testing.T) {
	ctx := context.Background()
	ts, st, log, _, _ := newWebhookStack(t, true)

	recv := newDeliveryReceiver()
	recv.delay = 200 * time.Millisecond // hold the engine mid-pass while the test evicts
	rs := httptest.NewTLSServer(recv)
	t.Cleanup(rs.Close)

	secretString := testWhsec(t)
	_, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)
	mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, secretString, nil)

	// Position 1 is in flight when 2 and 3 land — then 1 and 2 are
	// evicted before the engine ever fetches them.
	appendEnvelope(t, log, streamID, "evt_one", time.Now())
	waitFor(t, 3*time.Second, "the in-flight delivery", func() bool {
		return recv.attemptsFor("evt_one") == 1
	})
	appendEnvelope(t, log, streamID, "evt_two", time.Now())
	appendEnvelope(t, log, streamID, "evt_three", time.Now())
	log.DropBefore(streamID, 3)

	waitFor(t, 5*time.Second, "the gap envelope and the surviving event", func() bool {
		return len(recv.envelopePosts("gap")) == 1 && recv.attemptsFor("evt_three") == 1
	})

	gap := recv.envelopePosts("gap")[0]
	var body struct {
		Type   string `json:"type"`
		Cursor string `json:"cursor"`
	}
	if err := json.Unmarshal(gap.Body, &body); err != nil || body.Type != "gap" {
		t.Fatalf("gap body: %v %s", err, gap.Body)
	}
	if seq, err := decodePollCursor(body.Cursor, streamID); err != nil || seq != 2 {
		t.Fatalf("gap cursor = seq %d (%v), want 2", seq, err)
	}
	// #14: the envelope's id takes the spec's msg_<type>_<random> form.
	if !strings.HasPrefix(gap.ID, "msg_gap_") {
		t.Fatalf("gap envelope id = %q, want msg_gap_ prefix", gap.ID)
	}
	// evt_two was evicted before delivery: it must never arrive.
	if recv.attemptsFor("evt_two") != 0 {
		t.Fatalf("evicted evt_two was delivered: %d attempts", recv.attemptsFor("evt_two"))
	}
	// Exactly one gap, not one per pass.
	time.Sleep(150 * time.Millisecond)
	if n := len(recv.envelopePosts("gap")); n != 1 {
		t.Fatalf("gap envelopes = %d, want 1", n)
	}
}

// TestWebhookOrderTolerance is the out-of-order chaos case (ROADMAP.md
// §12): a Nak'd first event redelivers after the second event has
// already been delivered. Receivers reconcile by cursor/eventId, and
// the receiver harness proves the retry inverts order — with every
// post still individually signed and cursor-bearing. Since the POST
// pool (#13) one batch's attempts are concurrent, the test pins the
// inversion (the retry arrives after evt_second), not the batch's
// internal arrival order.
func TestWebhookOrderTolerance(t *testing.T) {
	ctx := context.Background()
	ts, st, log, _, _ := newWebhookStack(t, true)

	recv := newDeliveryReceiver()
	recv.failPolicy = func(id string, attempt int) int {
		if id == "evt_first" && attempt == 1 {
			return http.StatusInternalServerError // Nak the first event once
		}
		return http.StatusOK
	}
	rs := httptest.NewTLSServer(recv)
	t.Cleanup(rs.Close)

	secretString := testWhsec(t)
	secret, _ := delivery.DecodeSecret(secretString)
	_, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)
	mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, secretString, nil)

	appendEnvelope(t, log, streamID, "evt_first", time.Now())
	appendEnvelope(t, log, streamID, "evt_second", time.Now())

	waitFor(t, 5*time.Second, "both events delivered (first on retry)", func() bool {
		return recv.attemptsFor("evt_first") == 2 && recv.attemptsFor("evt_second") == 1
	})

	posts := recv.eventPosts()
	if len(posts) != 3 {
		t.Fatalf("posts = %d, want 3", len(posts))
	}
	// The inversion, robust to the pool (#13): one batch's POSTs run
	// concurrently, so evt_first's first attempt and evt_second may
	// arrive in either order. What must hold — the out-of-order shape
	// receivers reconcile by cursor/eventId — is that evt_first's
	// RETRY is the last arrival, after evt_second.
	if posts[0].Key == posts[1].Key || posts[2].Key != "evt_first" {
		order := []string{posts[0].Key, posts[1].Key, posts[2].Key}
		t.Fatalf("delivery order = %v, want evt_first's retry last, after evt_second", order)
	}
	// #9 in miniature: evt_second was delivered and acknowledged while
	// evt_first still owed its retry — so every body this sequence
	// carries must say the watermark sits behind evt_first's position
	// (0), the ack floor blocked by the pending event. The old bug
	// stamped evt_second's body with its own position (2), which a
	// conformant receiver would persist and skip evt_first with.
	for i, p := range posts {
		verifyPostSig(t, secret, p)
		var body eventBody
		if err := json.Unmarshal(p.Body, &body); err != nil {
			t.Fatalf("body: %v", err)
		}
		if seq, err := decodePollCursor(body.Cursor, streamID); err != nil || seq != 0 {
			t.Fatalf("post %d (%s) cursor = seq %d (%v), want 0 — the floor behind the pending event", i, p.Key, seq, err)
		}
	}
}

// TestWebhookBodyCursorIsTheWatermark is #9's own pin: event N fails,
// event N+1 succeeds, and the cursor on N+1's body still sits behind N
// — the ack floor, never the event's own position. A conformant
// receiver persists body cursors as its resume point; the old own-seq
// cursor told it N+1's position was settled while N was still owed, so
// any later resume skipped N. Once N settles, the floor advances and
// later bodies say so.
func TestWebhookBodyCursorIsTheWatermark(t *testing.T) {
	ctx := context.Background()
	ts, st, log, queue, _ := newWebhookStack(t, true)

	recv := newDeliveryReceiver()
	recv.failPolicy = func(id string, attempt int) int {
		if id == "evt_n" && attempt == 1 {
			return http.StatusInternalServerError // N fails once
		}
		return http.StatusOK
	}
	rs := httptest.NewTLSServer(recv)
	t.Cleanup(rs.Close)

	secretString := testWhsec(t)
	_, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)
	res := mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, secretString, nil)

	appendEnvelope(t, log, streamID, "evt_n", time.Now())  // position 1 = N
	appendEnvelope(t, log, streamID, "evt_n1", time.Now()) // position 2 = N+1

	// N+1 delivered and acknowledged while N was still owed its retry
	// (N's first attempt failed; its redelivery rides the broker's
	// timer). N+1's cursor was stamped at its batch's start, so
	// whenever the observation lands the stamp is already fixed.
	waitFor(t, 5*time.Second, "N+1 delivered while N is still owed", func() bool {
		return recv.attemptsFor("evt_n1") == 1
	})

	cursorOf := func(key string) int64 {
		t.Helper()
		for _, p := range recv.eventPosts() {
			if p.Key != key {
				continue
			}
			var body eventBody
			if err := json.Unmarshal(p.Body, &body); err != nil {
				t.Fatalf("%s body: %v", key, err)
			}
			seq, err := decodePollCursor(body.Cursor, streamID)
			if err != nil {
				t.Fatalf("%s cursor: %v", key, err)
			}
			return seq
		}
		t.Fatalf("no post recorded for %s", key)
		return -1
	}

	// The pin: N+1's cursor is the pre-batch ack floor — 0, behind N at
	// position 1. N's own first attempt carries the same floor.
	if seq := cursorOf("evt_n1"); seq != 0 {
		t.Fatalf("N+1's cursor = seq %d, want 0 — the watermark behind N, not N+1's own position", seq)
	}
	// The pool posts one batch concurrently (#13): N's failed first
	// attempt can arrive after N+1's success — wait for it before
	// reading its cursor. The count is a floor, not equality: N fails
	// once and retries, so both attempts can land before the first
	// poll reads the map.
	waitFor(t, 5*time.Second, "N's failed first attempt recorded", func() bool {
		return recv.attemptsFor("evt_n") >= 1
	})
	if seq := cursorOf("evt_n"); seq != 0 {
		t.Fatalf("N's cursor = seq %d, want 0 — its own attempt never settles itself", seq)
	}

	// N settles on retry; the floor advances past both positions —
	// waited on directly, so the next assertion reads a provable floor.
	waitFor(t, 5*time.Second, "the floor past N and N+1", func() bool {
		wm, err := queue.Watermark(ctx, streamID, res.ID)
		return err == nil && wm == 2
	})

	// A later event's body carries the advanced watermark.
	appendEnvelope(t, log, streamID, "evt_n2", time.Now()) // position 3
	waitFor(t, 5*time.Second, "delivery past the settled pair", func() bool {
		return recv.attemptsFor("evt_n2") == 1
	})
	if seq := cursorOf("evt_n2"); seq != 2 {
		t.Fatalf("N+2's cursor = seq %d, want 2 — the floor past the settled pair", seq)
	}

	// Nothing was abandoned in this run: no gap envelope, no notice.
	if gaps := recv.envelopePosts("gap"); len(gaps) != 0 {
		t.Fatalf("gap envelopes = %d, want 0: %+v", len(gaps), gaps)
	}
}

// TestWebhookUnsubscribeStopsDelivery: eager teardown means no
// in-flight backlog leaks after unsubscribe.
func TestWebhookUnsubscribeStopsDelivery(t *testing.T) {
	ctx := context.Background()
	ts, st, log, _, _ := newWebhookStack(t, true)

	recv := newDeliveryReceiver()
	rs := httptest.NewTLSServer(recv)
	t.Cleanup(rs.Close)

	secretString := testWhsec(t)
	_, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)
	mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, secretString, nil)

	appendEnvelope(t, log, streamID, "evt_before", time.Now())
	waitFor(t, 3*time.Second, "delivery before unsubscribe", func() bool {
		return len(recv.eventPosts()) == 1
	})

	params := &UnsubscribeEventsParams{Name: "github.webhook", Arguments: pollArgs(streamID), Delivery: UnsubscribeDelivery{URL: rs.URL}}
	if _, err := mcp.CallCustomMethod[*UnsubscribeEventsParams, *UnsubscribeEventsResult](ctx, cs, eventsMethodUnsubscribe, params); err != nil {
		t.Fatalf("unsubscribe: %v", err)
	}
	appendEnvelope(t, log, streamID, "evt_after", time.Now())
	time.Sleep(200 * time.Millisecond)
	if recv.attemptsFor("evt_after") != 0 {
		t.Fatal("event delivered after unsubscribe")
	}
}

// TestWebhookEngineWatermarkErrorSkipsSub pins the review-batch
// hardening: with no basis for gap detection (Watermark failing), the
// engine skips the subscription this pass — it must NOT guess a
// position and emit a false gap, whose cursor would tell a trusting
// receiver to skip events. The skipped due stays in flight (the
// broker's AckWait semantics), so the control leg runs on a second,
// untouched subscription. The engine here is never started; the test
// drives deliver() directly for determinism.
func TestWebhookEngineWatermarkErrorSkipsSub(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, t.TempDir()+"/wm.db")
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

	acct, err := st.CreateAccount(ctx, "wm-probe")
	if err != nil {
		t.Fatalf("account: %v", err)
	}
	mkSub := func(name, eventID string) (store.WebhookSubscription, string) {
		strm, err := st.CreateStream(ctx, acct.ID, name, "github")
		if err != nil {
			t.Fatalf("stream: %v", err)
		}
		now := time.Now()
		sub := store.WebhookSubscription{
			ID:           "sub_wm_" + name,
			OwnerAccount: acct.ID,
			StreamID:     strm.ID,
			URL:          rs.URL,
			EventName:    "github.webhook",
			Arguments:    `{"stream":"` + strm.ID + `"}`,
			Secret:       testWhsec(t),
			Status:       store.WebhookSubActive,
			ExpiresAt:    now.Add(time.Hour),
			CreatedAt:    now,
			UpdatedAt:    now,
		}
		if err := st.UpsertWebhookSubscription(ctx, &sub, time.Hour); err != nil {
			t.Fatalf("upsert sub: %v", err)
		}
		appendEnvelope(t, log, strm.ID, eventID, now)
		if err := queue.Ensure(ctx, strm.ID, sub.ID, 0); err != nil {
			t.Fatalf("ensure queue: %v", err)
		}
		return sub, strm.ID
	}
	subA, _ := mkSub("broken leg", "evt_wm")
	subB, _ := mkSub("control leg", "evt_ctl")

	srv := New(Options{
		Store:               st,
		Log:                 log,
		Queue:               queue,
		Version:             "test",
		Logger:              noopLogger(),
		WebhookAllowPrivate: true,
		WebhookTLS:          &tls.Config{InsecureSkipVerify: true},
	})
	if srv.engine == nil {
		t.Fatal("engine not built")
	}

	// The broken view: Watermark fails, everything else works. The pass
	// skips the subscription entirely — no delivery, and crucially no
	// false gap envelope.
	srv.engine.queue = brokenWatermark{queue}
	srv.engine.deliver(ctx, subA)
	if posts := recv.eventPosts(); len(posts) != 0 {
		t.Fatalf("delivered despite watermark failure: %+v", posts)
	}
	if gaps := recv.envelopePosts("gap"); len(gaps) != 0 {
		t.Fatalf("false gap emitted on a watermark failure: %+v", gaps)
	}

	// Control leg on the untouched subscription: the healthy watermark
	// delivers on the very same call shape — the skip was the
	// watermark, nothing else. And the delivered body carries the
	// healthy floor read as its cursor (#9) — the same read whose
	// failure skips the whole subscription.
	srv.engine.queue = queue
	srv.engine.deliver(ctx, subB)
	posts := recv.eventPosts()
	if len(posts) != 1 || posts[0].Key != "evt_ctl" {
		t.Fatalf("control delivery = %+v", posts)
	}
	var ctlBody eventBody
	if err := json.Unmarshal(posts[0].Body, &ctlBody); err != nil {
		t.Fatalf("control body: %v", err)
	}
	if seq, derr := decodePollCursor(ctlBody.Cursor, subB.StreamID); derr != nil || seq != 0 {
		t.Fatalf("control cursor = seq %d (%v), want 0 — the floor the batch read", seq, derr)
	}
}

// TestWebhookPassSkipsUnreadableSecret pins issue #52 end to end: one
// subscription whose sealed secret cannot be opened — another row's
// ciphertext copied onto it, the #24 attack — no longer aborts the
// shared pass. The healthy subscription on the same store still gets
// delivered, the bad row is skipped (nothing posted for it), and its
// lastError records the categorical secret_unreadable class.
func TestWebhookPassSkipsUnreadableSecret(t *testing.T) {
	ctx := context.Background()
	key := make([]byte, 32)
	path := t.TempDir() + "/pass.db"
	st, err := store.OpenSQLite(ctx, path, store.WithSecretKey(key))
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

	acct, err := st.CreateAccount(ctx, "pass-skip-probe")
	if err != nil {
		t.Fatalf("account: %v", err)
	}
	mkSub := func(name, eventID string) store.WebhookSubscription {
		t.Helper()
		strm, err := st.CreateStream(ctx, acct.ID, name, "github")
		if err != nil {
			t.Fatalf("stream: %v", err)
		}
		now := time.Now()
		sub := store.WebhookSubscription{
			ID:           "sub_" + strm.ID,
			OwnerAccount: acct.ID,
			StreamID:     strm.ID,
			URL:          rs.URL,
			EventName:    "github.webhook",
			Arguments:    `{"stream":"` + strm.ID + `"}`,
			Secret:       testWhsec(t),
			Status:       store.WebhookSubActive,
			ExpiresAt:    now.Add(time.Hour),
			CreatedAt:    now,
			UpdatedAt:    now,
		}
		if err := st.UpsertWebhookSubscription(ctx, &sub, time.Hour); err != nil {
			t.Fatalf("upsert sub: %v", err)
		}
		appendEnvelope(t, log, strm.ID, eventID, now)
		if err := queue.Ensure(ctx, strm.ID, sub.ID, 0); err != nil {
			t.Fatalf("ensure queue: %v", err)
		}
		return sub
	}
	healthy := mkSub("healthy leg", "evt_ok")
	broken := mkSub("broken leg", "evt_never")

	// The #24 shape, written straight to the database: the healthy
	// row's sealed blob copied verbatim onto the broken row. It is
	// bound to the healthy row's id, so it cannot open as the broken
	// one. A second connection on the same file keeps the test from
	// needing store internals.
	raw, err := sql.Open("sqlite", "file:"+path+"?_busy_timeout=5000")
	if err != nil {
		t.Fatalf("open raw connection: %v", err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	var blob string
	if err := raw.QueryRowContext(ctx,
		`SELECT secret FROM webhook_subscriptions WHERE id = ?`, healthy.ID,
	).Scan(&blob); err != nil {
		t.Fatalf("read healthy seal: %v", err)
	}
	if _, err := raw.ExecContext(ctx,
		`UPDATE webhook_subscriptions SET secret = ? WHERE id = ?`, blob, broken.ID,
	); err != nil {
		t.Fatalf("copy seal onto broken row: %v", err)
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
	if srv.engine == nil {
		t.Fatal("engine not built")
	}

	srv.engine.pass(ctx)

	posts := recv.eventPosts()
	if len(posts) != 1 || posts[0].Key != "evt_ok" || posts[0].SubID != healthy.ID {
		t.Fatalf("posts = %+v, want exactly the healthy subscription's evt_ok", posts)
	}

	var category string
	if err := raw.QueryRowContext(ctx,
		`SELECT last_error FROM webhook_subscriptions WHERE id = ?`, broken.ID,
	).Scan(&category); err != nil {
		t.Fatalf("read broken row lastError: %v", err)
	}
	if category != reasonSecretUnreadable {
		t.Fatalf("broken row lastError = %q, want %q", category, reasonSecretUnreadable)
	}
}

// brokenWatermark fails only Watermark — the exact transient the
// hardening guards against.
type brokenWatermark struct{ deliveryQueue }

func (b brokenWatermark) Watermark(context.Context, string, string) (int64, error) {
	return 0, errors.New("queue unavailable")
}

// TestWebhookExpiredGrantLifecycle pins the SEP-3415 lease semantics:
// an expired grant is SUSPENDED (pending intact, refresh reactivates)
// and only swept once the lease is 24h lapsed. Expiry is not
// revocation — no terminated envelope either way. The engine is
// PARKED: passes are driven explicitly, the direct-call shape, so
// seeding an already-sweepable row cannot race its own upsert
// read-back (#41's test window — a live 5ms engine could sweep the
// ancient row between the write and the read-back and surface
// ErrCreatorRevoked). The sweep's own selection-to-delete race is
// pinned at the store, where the conditional delete re-checks the
// lease under the write lock.
func TestWebhookExpiredGrantLifecycle(t *testing.T) {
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
	queue := memtest.New(log)
	srv := New(Options{
		Store:               st,
		Log:                 log,
		Queue:               queue,
		Version:             "test",
		Logger:              noopLogger(),
		WebhookAllowPrivate: true,
		WebhookTLS:          &tls.Config{InsecureSkipVerify: true},
	})
	if srv.engine == nil {
		t.Fatal("engine not built")
	}

	recv := newDeliveryReceiver()
	rs := httptest.NewTLSServer(recv)
	t.Cleanup(rs.Close)

	acct, streamID, _ := streamWithSource(t, st, "github")
	now := time.Now()
	seed := func(id, path string, expiresAt time.Time) {
		t.Helper()
		sub := store.WebhookSubscription{
			ID:           id,
			OwnerAccount: acct.ID,
			StreamID:     streamID,
			URL:          rs.URL + path,
			EventName:    "github.webhook",
			Arguments:    string(pollArgs(streamID)),
			Secret:       testWhsec(t),
			Status:       store.WebhookSubActive,
			ExpiresAt:    expiresAt,
			CreatedAt:    now,
			UpdatedAt:    now,
		}
		if err := st.UpsertWebhookSubscription(ctx, &sub, time.Hour); err != nil {
			t.Fatalf("seed %s: %v", id, err)
		}
	}
	rowByURL := func(path string) error {
		_, err := st.GetWebhookSubscriptionByKey(ctx, acct.ID, rs.URL+path, "github.webhook", string(pollArgs(streamID)))
		return err
	}

	// Distinct identity keys so each case stands alone. Lapsed an
	// hour ago: suspended, retained. Lapsed beyond the grace window:
	// swept.
	seed("sub_lapsed", "/lapsed", now.Add(-time.Hour))
	seed("sub_ancient", "/ancient", now.Add(-25*time.Hour))
	if err := rowByURL("/lapsed"); err != nil {
		t.Fatalf("lapsed grant missing before any pass: %v", err)
	}
	if err := rowByURL("/ancient"); err != nil {
		t.Fatalf("ancient grant missing before any pass: %v", err)
	}

	srv.engine.pass(ctx)

	if err := rowByURL("/lapsed"); err != nil {
		t.Fatalf("lapsed grant was swept within the grace window: %v", err)
	}
	if err := rowByURL("/ancient"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("long-lapsed grant survived its sweep: %v", err)
	}

	// The refresh-won outcome (#41): the ancient key re-upserted with
	// a FUTURE expiry — exactly the row a stale selection would have
	// torn down under the old unconditional delete — survives the
	// pass, both the selection and the conditional delete refusing it.
	seed("sub_ancient", "/ancient", now.Add(time.Hour))
	srv.engine.pass(ctx)
	if err := rowByURL("/ancient"); err != nil {
		t.Fatalf("refreshed grant lost to the expiry sweep: %v", err)
	}

	// Expiry is not revocation: no terminated envelope, either case.
	if posts := recv.envelopePosts("terminated"); len(posts) != 0 {
		t.Fatalf("expiry emitted %d terminated envelopes", len(posts))
	}
}

// TestWebhookRefreshReactivatesSuspendedGrant closes the
// refresh-reactivates loop (SEP-3415): a subscription whose lease
// lapsed is suspended with pending intact; the refresh's idempotent
// upsert reactivates it and the pending event delivers.
func TestWebhookRefreshReactivatesSuspendedGrant(t *testing.T) {
	ctx := context.Background()
	ts, st, log, _, _ := newWebhookStack(t, true)

	recv := newDeliveryReceiver()
	rs := httptest.NewTLSServer(recv)
	t.Cleanup(rs.Close)

	secretString := testWhsec(t)
	acct, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)
	mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, secretString, nil)

	appendEnvelope(t, log, streamID, "evt_before_lapse", time.Now())
	waitFor(t, 3*time.Second, "delivery before the lapse", func() bool {
		return recv.attemptsFor("evt_before_lapse") == 1
	})

	// Lapse the lease directly (within the grace window).
	sub, err := st.GetWebhookSubscriptionByKey(ctx, acct.ID, rs.URL, "github.webhook", string(pollArgs(streamID)))
	if err != nil {
		t.Fatalf("row: %v", err)
	}
	sub.ExpiresAt = time.Now().Add(-time.Minute)
	sub.UpdatedAt = time.Now()
	if err := st.UpsertWebhookSubscription(ctx, &sub, time.Hour); err != nil {
		t.Fatalf("lapse: %v", err)
	}

	// While suspended, nothing delivers.
	appendEnvelope(t, log, streamID, "evt_while_suspended", time.Now())
	time.Sleep(300 * time.Millisecond)
	if recv.attemptsFor("evt_while_suspended") != 0 {
		t.Fatal("event delivered while the grant was suspended")
	}

	// The refresh reactivates the same subscription (same id — the id
	// is derived over the key) and the pending event delivers.
	refreshed := mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, secretString, nil)
	waitFor(t, 3*time.Second, "the pending event after reactivation", func() bool {
		return recv.attemptsFor("evt_while_suspended") == 1
	})
	row, err := st.GetWebhookSubscriptionByKey(ctx, acct.ID, rs.URL, "github.webhook", string(pollArgs(streamID)))
	if err != nil {
		t.Fatalf("row after refresh: %v", err)
	}
	if row.ID != refreshed.ID || row.Status != store.WebhookSubActive {
		t.Fatalf("refresh did not reactivate the same subscription: %s %s", row.ID, row.Status)
	}
}

// TestWebhookRotationDualSigns pins the rotation grace (SEP-3415
// SHOULD, store migration 0005): a refresh's new secret keeps the
// previous one valid for a short window, and every delivery in that
// window carries both signatures.
func TestWebhookRotationDualSigns(t *testing.T) {
	ctx := context.Background()
	ts, st, log, _, _ := newWebhookStack(t, true)

	recv := newDeliveryReceiver()
	rs := httptest.NewTLSServer(recv)
	t.Cleanup(rs.Close)

	oldSecret := testWhsec(t)
	newSecret := testWhsec(t)
	_, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)

	// Original subscription under the old secret.
	mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, oldSecret, nil)
	appendEnvelope(t, log, streamID, "evt_pre_rotation", time.Now())
	waitFor(t, 3*time.Second, "pre-rotation delivery", func() bool {
		return recv.attemptsFor("evt_pre_rotation") == 1
	})

	// The refresh rotates the secret.
	mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, newSecret, nil)
	appendEnvelope(t, log, streamID, "evt_post_rotation", time.Now())
	waitFor(t, 3*time.Second, "post-rotation delivery", func() bool {
		return recv.attemptsFor("evt_post_rotation") == 1
	})

	post := recv.eventPosts()[1]
	if post.ID == "evt_pre_rotation" {
		post = recv.eventPosts()[0]
	}
	// Two v1 fields, one under each secret.
	fields := strings.Fields(post.Sig)
	if len(fields) != 2 || !strings.HasPrefix(fields[0], "v1,") || !strings.HasPrefix(fields[1], "v1,") {
		t.Fatalf("rotation delivery not dual-signed: %q", post.Sig)
	}
	oldBytes, _ := delivery.DecodeSecret(oldSecret)
	newBytes, _ := delivery.DecodeSecret(newSecret)
	matched := map[string]bool{}
	for _, field := range fields {
		sig := strings.TrimPrefix(field, "v1,")
		mac := hmac.New(sha256.New, oldBytes)
		mac.Write([]byte(post.ID + "." + post.TS + "."))
		mac.Write(post.Body)
		if base64.StdEncoding.EncodeToString(mac.Sum(nil)) == sig {
			matched["old"] = true
			continue
		}
		mac = hmac.New(sha256.New, newBytes)
		mac.Write([]byte(post.ID + "." + post.TS + "."))
		mac.Write(post.Body)
		if base64.StdEncoding.EncodeToString(mac.Sum(nil)) == sig {
			matched["new"] = true
		}
	}
	if !matched["old"] || !matched["new"] {
		t.Fatalf("dual signature did not cover both secrets: %v", matched)
	}
}

// coveredSecrets re-computes each secret's v1 signature over the POST
// exactly as a receiver would (SEP-3415: HMAC over id.timestamp.body)
// and reports which named secrets the delivery's webhook-signature
// covers.
func coveredSecrets(post receivedPost, secrets map[string]string) map[string]bool {
	matched := map[string]bool{}
	for name, secret := range secrets {
		raw, err := delivery.DecodeSecret(secret)
		if err != nil {
			continue
		}
		mac := hmac.New(sha256.New, raw)
		mac.Write([]byte(post.ID + "." + post.TS + "."))
		mac.Write(post.Body)
		want := "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
		for _, field := range strings.Fields(post.Sig) {
			if field == want {
				matched[name] = true
			}
		}
	}
	return matched
}

// TestWebhookSameSecretRefreshKeepsDualSigns pins issue #10 on the
// production path: the store seals secrets at rest, sealConfig's random
// GCM nonce makes two seals of one secret differ, and the upsert's
// same-secret branch therefore read a re-subscribe — an RPC retry after
// a lost response, or a plain TTL refresh — as another rotation,
// wiping prev_secret mid-grace. After the retry, deliveries must still
// dual-sign with the replaced secret for the grace hour.
func TestWebhookSameSecretRefreshKeepsDualSigns(t *testing.T) {
	ctx := context.Background()
	ts, st, log, _, _ := newWebhookStackWithKey(t, true, make([]byte, 32))

	recv := newDeliveryReceiver()
	rs := httptest.NewTLSServer(recv)
	t.Cleanup(rs.Close)

	oldSecret := testWhsec(t)
	newSecret := testWhsec(t)
	_, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)

	mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, oldSecret, nil)
	mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, newSecret, nil) // rotate
	// The retry: the same new secret again, inside the grace hour.
	mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, newSecret, nil)

	appendEnvelope(t, log, streamID, "evt_after_retry", time.Now())
	waitFor(t, 3*time.Second, "delivery after the retry", func() bool {
		return recv.attemptsFor("evt_after_retry") == 1
	})

	var post receivedPost
	for _, p := range recv.eventPosts() {
		if p.Key == "evt_after_retry" {
			post = p
			break
		}
	}
	if post.ID == "" {
		t.Fatal("no delivery recorded for evt_after_retry")
	}
	if got := coveredSecrets(post, map[string]string{"old": oldSecret, "new": newSecret}); !got["old"] || !got["new"] {
		t.Fatalf("post-retry delivery lost the rotation grace: covered=%v sig=%q", got, post.Sig)
	}
}

// TestWebhookSweepRemovesConsumerWithRow pins the #11 sweeper half: a
// stale pending row takes its consumer with it — the pair leaves
// together, never the row alone. Pending rows normally have no consumer
// (provisioning follows verification); this one models the leftover
// the sweep must still handle correctly.
func TestWebhookSweepRemovesConsumerWithRow(t *testing.T) {
	ctx := context.Background()
	_, st, _, queue, _ := newWebhookStack(t, true)

	acct, streamID, _ := streamWithSource(t, st, "github")

	stale := time.Now().Add(-20 * time.Minute)
	sub := store.WebhookSubscription{
		ID:           "sub_sweep_orphan",
		OwnerAccount: acct.ID,
		StreamID:     streamID,
		URL:          "https://cb.example.com/orphan",
		EventName:    "github.webhook",
		Arguments:    string(pollArgs(streamID)),
		Secret:       testWhsec(t),
		Status:       store.WebhookSubPending,
		ExpiresAt:    time.Now().Add(24 * time.Hour),
		CreatedAt:    stale,
		UpdatedAt:    stale,
	}
	// The consumer a crashed handshake would have left behind —
	// provisioned BEFORE the row, so no engine pass can land between
	// them and skip it.
	if err := queue.Ensure(ctx, sub.StreamID, sub.ID, 0); err != nil {
		t.Fatalf("ensure consumer: %v", err)
	}
	if err := st.UpsertWebhookSubscription(ctx, &sub, time.Hour); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	waitFor(t, 2*time.Second, "the stale pending row swept", func() bool {
		_, err := st.GetWebhookSubscription(ctx, sub.ID)
		return errors.Is(err, store.ErrNotFound)
	})
	if queue.Exists(sub.StreamID, sub.ID) {
		t.Fatal("sweep removed the row but left its consumer behind")
	}
}

// TestSlowCallbackDoesNotStallOthers is issue #13's shared-sender case:
// one callback that accepts TCP and never answers holds ONE pool
// worker, while every other subscription keeps delivering. A serial
// engine cannot pass — the stalled attempt parks the only goroutine
// for deliveryTimeout, and the fast subscription waits behind it.
func TestSlowCallbackDoesNotStallOthers(t *testing.T) {
	ctx := context.Background()
	ts, st, log, _, _ := newWebhookStack(t, true)

	// One receiver, two paths: /slow holds the response open (the
	// callback that accepted TCP and did not answer), /fast responds
	// immediately. Verification echoes on both.
	release := make(chan struct{})
	stallArrived := make(chan struct{}, 1)
	fastDone := make(chan struct{}, 1)
	recv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		var probe struct {
			Type      string `json:"type"`
			Challenge string `json:"challenge"`
		}
		_ = json.Unmarshal(body, &probe)
		if probe.Type == "verification" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(probe.Challenge))
			return
		}
		switch r.URL.Path {
		case "/slow":
			select {
			case stallArrived <- struct{}{}:
			default:
			}
			<-release
		case "/fast":
			select {
			case fastDone <- struct{}{}:
			default:
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(recv.Close)
	// Registered after recv.Close so LIFO runs it FIRST: release the
	// stalled request before httptest.Server.Close waits on it —
	// Close drains in-flight requests, and the handler parks on
	// release until then.
	t.Cleanup(func() { close(release) })

	secretString := testWhsec(t)
	_, slowStream, token := streamWithSource(t, st, "github")
	_, fastStream, token2 := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)
	cs2 := subscribeClient(ctx, t, ts.URL, token2)
	mustSubscribe(ctx, t, cs, "github.webhook", slowStream, recv.URL+"/slow", secretString, nil)
	mustSubscribe(ctx, t, cs2, "github.webhook", fastStream, recv.URL+"/fast", secretString, nil)

	appendEnvelope(t, log, slowStream, "evt_slow", time.Now())
	waitFor(t, 5*time.Second, "the stalled callback holding a POST open", func() bool {
		return len(stallArrived) > 0
	})

	// The fast subscription must deliver WHILE the slow POST is still
	// open. The 2s deadline is the pool's proof: far under the stall
	// the serial engine would impose, far over anything CI latency
	// adds to a pool dispatch.
	appendEnvelope(t, log, fastStream, "evt_fast", time.Now())
	waitFor(t, 2*time.Second, "the fast delivery while the stalled callback holds a worker", func() bool {
		return len(fastDone) > 0
	})
}
