package mcp

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/typograph/notimux/internal/store"
)

// testWhsec mints a spec-valid client secret: whsec_ + base64 of 24
// bytes.
func testWhsec(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return "whsec_" + base64.StdEncoding.EncodeToString(raw)
}

// subscribeClient connects an MCP client with the webhook-out custom
// methods registered for sending.
func subscribeClient(ctx context.Context, t *testing.T, serverURL, token string) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "notimux-subscribe-test", Version: "0"}, nil)
	if err := mcp.AddSendingCustomMethod[*SubscribeEventsParams, *SubscribeEventsResult](client, eventsMethodSubscribe); err != nil {
		t.Fatalf("register subscribe: %v", err)
	}
	if err := mcp.AddSendingCustomMethod[*UnsubscribeEventsParams, *UnsubscribeEventsResult](client, eventsMethodUnsubscribe); err != nil {
		t.Fatalf("register unsubscribe: %v", err)
	}
	tp := &mcp.StreamableClientTransport{
		Endpoint: serverURL + "/mcp",
		HTTPClient: &http.Client{Transport: &bearerTransport{
			token: token,
			base:  http.DefaultTransport,
		}},
	}
	cs, err := client.Connect(ctx, tp, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func subscribeParams(name, stream, url, secret string, ttlMs *int64) *SubscribeEventsParams {
	return &SubscribeEventsParams{
		Name:      name,
		Arguments: pollArgs(stream),
		Delivery:  SubscribeDelivery{Mode: "webhook", URL: url, Secret: secret},
		TtlMs:     ttlMs,
	}
}

func mustSubscribe(ctx context.Context, t *testing.T, cs *mcp.ClientSession, name, stream, url, secret string, ttlMs *int64) *SubscribeEventsResult {
	t.Helper()
	res, err := mcp.CallCustomMethod[*SubscribeEventsParams, *SubscribeEventsResult](ctx, cs, eventsMethodSubscribe, subscribeParams(name, stream, url, secret, ttlMs))
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	return res
}

// subscribeExpectCode asserts the wire error (spec-literal table
// helper, mirroring pollExpectCode).
func subscribeExpectCode(ctx context.Context, t *testing.T, cs *mcp.ClientSession, name, stream, url, secret string, ttlMs *int64, wantCode int64, wantData ...string) {
	t.Helper()
	_, err := mcp.CallCustomMethod[*SubscribeEventsParams, *SubscribeEventsResult](ctx, cs, eventsMethodSubscribe, subscribeParams(name, stream, url, secret, ttlMs))
	if err == nil {
		t.Fatalf("expected error %d, got success", wantCode)
	}
	var wire *jsonrpc.Error
	if !errors.As(err, &wire) {
		t.Fatalf("error is not a wire error: %v", err)
	}
	if wire.Code != wantCode {
		t.Fatalf("code = %d, want %d (%v)", wire.Code, wantCode, wire)
	}
	for _, want := range wantData {
		if !strings.Contains(string(wire.Data), want) {
			t.Fatalf("data = %s, want it to contain %q", wire.Data, want)
		}
	}
}

// echoReceiver answers verification handshakes faithfully, counts
// how many it saw, and counts the event deliveries through them. All
// state is mutex-guarded: handshakes arrive on a subscribe call's
// goroutine, deliveries on the engine's.
type echoReceiver struct {
	mu               sync.Mutex
	verifyStatus     int           // 0 = echo the challenge; else respond with this status
	echoWrong        bool          // echo the wrong challenge
	stallFirstVerify chan struct{} // non-nil: the FIRST handshake parks on it, then answers 503
	verifications    int
	events           int
}

func (r *echoReceiver) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(req.Body, 4<<10))
		var probe struct {
			Type      string `json:"type"`
			Challenge string `json:"challenge"`
		}
		_ = json.Unmarshal(body, &probe)
		if probe.Type == "verification" {
			r.mu.Lock()
			r.verifications++
			n := r.verifications
			gate, status, wrong := r.stallFirstVerify, r.verifyStatus, r.echoWrong
			r.mu.Unlock()
			if n == 1 && gate != nil {
				// Choreography for the retry race: park the first
				// handshake until the test releases it — with a
				// backstop, so a failed test can never hang cleanup —
				// then fail it. Later handshakes behave normally.
				select {
				case <-gate:
				case <-time.After(10 * time.Second):
				}
				status = http.StatusServiceUnavailable
			}
			if status != 0 {
				w.WriteHeader(status)
				return
			}
			ch := probe.Challenge
			if wrong {
				ch = "not-" + ch
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(ch))
			return
		}
		r.mu.Lock()
		r.events++
		r.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
}

// failVerifications makes handshakes answer with status from now on.
func (r *echoReceiver) failVerifications(status int) {
	r.mu.Lock()
	r.verifyStatus = status
	r.mu.Unlock()
}

func (r *echoReceiver) handshakes() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.verifications
}

func (r *echoReceiver) eventDeliveries() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.events
}

func TestSubscribeHappyPath(t *testing.T) {
	ctx := context.Background()
	ts, st, _, _, _ := newWebhookStack(t, true)

	recv := &echoReceiver{}
	rs := httptest.NewTLSServer(recv.handler())
	t.Cleanup(rs.Close)

	acct, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)

	before := time.Now()
	res := mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, testWhsec(t), nil)

	if !strings.HasPrefix(res.ID, "sub_") {
		t.Fatalf("subscription id = %q, want sub_ prefix", res.ID)
	}
	if !res.DeliveryStatus.Active {
		t.Fatalf("deliveryStatus: %+v", res.DeliveryStatus)
	}
	// refreshBefore: the authoritative grant, always present (ours is
	// never null), within the default TTL's reach.
	if res.RefreshBefore == nil {
		t.Fatal("refreshBefore missing")
	}
	if d := time.Until(*res.RefreshBefore); d < 6*24*time.Hour || d > 8*24*time.Hour {
		t.Fatalf("default grant out of range: %v", d)
	}
	if before.After(*res.RefreshBefore) {
		t.Fatal("grant in the past")
	}
	// cursor: the fresh watermark the queue starts from.
	if _, err := decodePollCursor(res.Cursor, streamID); err != nil {
		t.Fatalf("cursor: %v", err)
	}
	if res.Truncated {
		t.Fatal("fresh grant must not be truncated")
	}
	if recv.handshakes() != 1 {
		t.Fatalf("handshakes = %d, want 1", recv.handshakes())
	}

	sub, err := st.GetWebhookSubscriptionByKey(ctx, acct.ID, rs.URL, "github.webhook", string(pollArgs(streamID)))
	if err != nil {
		t.Fatalf("registry row: %v", err)
	}
	if sub.ID != res.ID || sub.Status != store.WebhookSubActive {
		t.Fatalf("row = id %s status %s", sub.ID, sub.Status)
	}
	if sub.Secret == "" {
		t.Fatal("registry row lost the secret")
	}
}

// TestSubscribeDeterministicID: the id is derived over the key, so a
// refresh — even after a full unsubscribe — addresses the same
// subscription.
func TestSubscribeDeterministicID(t *testing.T) {
	ctx := context.Background()
	ts, st, _, _, _ := newWebhookStack(t, true)

	recv := &echoReceiver{}
	rs := httptest.NewTLSServer(recv.handler())
	t.Cleanup(rs.Close)

	acct, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)

	first := mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, testWhsec(t), nil)

	// Unsubscribe, then subscribe the same key again: same id.
	params := &UnsubscribeEventsParams{Name: "github.webhook", Arguments: pollArgs(streamID), Delivery: UnsubscribeDelivery{URL: rs.URL}}
	if _, err := mcp.CallCustomMethod[*UnsubscribeEventsParams, *UnsubscribeEventsResult](ctx, cs, eventsMethodUnsubscribe, params); err != nil {
		t.Fatalf("unsubscribe: %v", err)
	}
	again := mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, testWhsec(t), nil)
	if again.ID != first.ID {
		t.Fatalf("re-subscribe after unsubscribe minted a new id: %q vs %q", again.ID, first.ID)
	}
	// And the id is a function of the key: another key gets another id.
	other := mustSubscribe(ctx, t, cs, "webhook.received", streamID, rs.URL+"/other", testWhsec(t), nil)
	if other.ID == first.ID {
		t.Fatal("two different keys derived the same id")
	}
	_ = acct
}

func TestSubscribeIdempotentKey(t *testing.T) {
	ctx := context.Background()
	ts, st, _, _, _ := newWebhookStack(t, true)

	recv := &echoReceiver{}
	rs := httptest.NewTLSServer(recv.handler())
	t.Cleanup(rs.Close)

	_, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)

	first := mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, testWhsec(t), nil)
	second := mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, testWhsec(t), nil)

	if first.ID != second.ID {
		t.Fatalf("re-subscribe minted a new id: %q vs %q", first.ID, second.ID)
	}
	// The per-(principal, url) cache: the second subscribe skipped the
	// handshake.
	if recv.handshakes() != 1 {
		t.Fatalf("handshakes = %d, want 1 (cached verification)", recv.handshakes())
	}
}

// TestSubscribeTTLMsClamps: the spec has no rejection path for TTL
// values — a suggestion outside the bounds is clamped and the grant
// announces itself via refreshBefore (spec-literal rows
// ttl-no-rejection-path, ttl-refresh-before-lte-suggestion).
func TestSubscribeTTLMsClamps(t *testing.T) {
	ctx := context.Background()
	ts, st, _, _, _ := newWebhookStack(t, true)

	recv := &echoReceiver{}
	rs := httptest.NewTLSServer(recv.handler())
	t.Cleanup(rs.Close)

	_, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)

	absurdLow, absurdHigh := int64(1), int64(365*24*3600*1000)
	for _, tc := range []struct {
		label string
		ttl   *int64
		min   time.Duration // granted window must be at least…
		max   time.Duration // …and at most
	}{
		{"below the floor clamps to it", &absurdLow, 55 * time.Second, 65 * time.Second},
		{"above the ceiling clamps to it", &absurdHigh, 29 * 24 * time.Hour, 31 * 24 * time.Hour},
		{"null means the server default", nil, 6 * 24 * time.Hour, 8 * 24 * time.Hour},
	} {
		res := mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, testWhsec(t), tc.ttl)
		if res.RefreshBefore == nil {
			t.Fatalf("%s: no grant", tc.label)
		}
		d := time.Until(*res.RefreshBefore)
		if d < tc.min || d > tc.max {
			t.Fatalf("%s: grant %v, want within [%v, %v]", tc.label, d, tc.min, tc.max)
		}
	}
}

func TestSubscribeValidationTable(t *testing.T) {
	ctx := context.Background()
	ts, st, _, _, _ := newWebhookStack(t, true)

	recv := &echoReceiver{}
	rs := httptest.NewTLSServer(recv.handler())
	t.Cleanup(rs.Close)

	_, streamID, token := streamWithSource(t, st, "github")
	_, _, foreignToken := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)

	t.Run("http url", func(t *testing.T) {
		subscribeExpectCode(ctx, t, cs, "github.webhook", streamID, "http://127.0.0.1:9/x", testWhsec(t), nil, -32602, "delivery.url")
	})
	t.Run("non-webhook delivery mode", func(t *testing.T) {
		p := subscribeParams("github.webhook", streamID, rs.URL, testWhsec(t), nil)
		p.Delivery.Mode = "carrier-pigeon"
		if _, err := mcp.CallCustomMethod[*SubscribeEventsParams, *SubscribeEventsResult](ctx, cs, eventsMethodSubscribe, p); err == nil {
			t.Fatal("non-webhook mode accepted")
		}
	})
	t.Run("short secret", func(t *testing.T) {
		subscribeExpectCode(ctx, t, cs, "github.webhook", streamID, rs.URL, "whsec_too-short", nil, -32602, "delivery.secret")
	})
	t.Run("secret without prefix", func(t *testing.T) {
		subscribeExpectCode(ctx, t, cs, "github.webhook", streamID, rs.URL, base64.StdEncoding.EncodeToString(make([]byte, 32)), nil, -32602, "delivery.secret")
	})
	t.Run("unknown event type", func(t *testing.T) {
		subscribeExpectCode(ctx, t, cs, "nope.event", streamID, rs.URL, testWhsec(t), nil, -32023)
	})
	t.Run("foreign stream", func(t *testing.T) {
		other := subscribeClient(ctx, t, ts.URL, foreignToken)
		subscribeExpectCode(ctx, t, other, "github.webhook", streamID, rs.URL, testWhsec(t), nil, -32024)
	})
	t.Run("source mismatch", func(t *testing.T) {
		_, stripeID, stripeToken := streamWithSource(t, st, "stripe")
		stripe := subscribeClient(ctx, t, ts.URL, stripeToken)
		subscribeExpectCode(ctx, t, stripe, "github.webhook", stripeID, rs.URL, testWhsec(t), nil, -32024)
	})
}

func TestSubscribeVerificationFails(t *testing.T) {
	ctx := context.Background()
	ts, st, _, _, _ := newWebhookStack(t, true)

	recv := &echoReceiver{verifyStatus: http.StatusNotFound}
	rs := httptest.NewTLSServer(recv.handler())
	t.Cleanup(rs.Close)

	acct, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)

	subscribeExpectCode(ctx, t, cs, "github.webhook", streamID, rs.URL, testWhsec(t), nil, -32027, "callback rejected")

	// A failed verification leaves no subscription behind.
	_, err := st.GetWebhookSubscriptionByKey(ctx, acct.ID, rs.URL, "github.webhook", string(pollArgs(streamID)))
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("registry row survived a failed verification: %v", err)
	}
}

func TestSubscribeChallengeMismatch(t *testing.T) {
	ctx := context.Background()
	ts, st, _, _, _ := newWebhookStack(t, true)

	recv := &echoReceiver{echoWrong: true}
	rs := httptest.NewTLSServer(recv.handler())
	t.Cleanup(rs.Close)

	acct, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)

	subscribeExpectCode(ctx, t, cs, "github.webhook", streamID, rs.URL, testWhsec(t), nil, -32027, "challenge mismatch")
	_, err := st.GetWebhookSubscriptionByKey(ctx, acct.ID, rs.URL, "github.webhook", string(pollArgs(streamID)))
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("registry row survived a mismatched challenge: %v", err)
	}
}

// TestSubscribeRefreshKeepsGrantOnFailedHandshake pins #11: a refresh
// of a live grant after the verification cache lapses re-proves the
// endpoint, and a failed handshake must not destroy what it found.
// The row and its consumer survive on the grant's own terms — the
// refresh's new secret and TTL apply only on success — and delivery
// never pauses.
func TestSubscribeRefreshKeepsGrantOnFailedHandshake(t *testing.T) {
	ctx := context.Background()
	ts, st, log, queue, _ := newWebhookStack(t, true)

	recv := &echoReceiver{}
	rs := httptest.NewTLSServer(recv.handler())
	t.Cleanup(rs.Close)

	acct, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)

	first := mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, testWhsec(t), nil)
	if !queue.Exists(streamID, first.ID) {
		t.Fatal("consumer missing after the first subscribe")
	}

	// The grant is live and delivering.
	appendEnvelope(t, log, streamID, "evt_live", time.Now())
	waitFor(t, 3*time.Second, "delivery before the refresh", func() bool {
		return recv.eventDeliveries() == 1
	})
	row, err := st.GetWebhookSubscriptionByKey(ctx, acct.ID, rs.URL, "github.webhook", string(pollArgs(streamID)))
	if err != nil {
		t.Fatalf("row: %v", err)
	}

	// A day past the cache: the refresh must re-run the handshake.
	if err := st.MarkWebhookVerified(ctx, acct.ID, rs.URL, time.Now().Add(-25*time.Hour)); err != nil {
		t.Fatalf("lapse the verification cache: %v", err)
	}

	// The endpoint now refuses handshakes. The refresh carries a new
	// secret and a longer TTL — neither may take effect.
	recv.failVerifications(http.StatusServiceUnavailable)
	longer := int64(30 * 24 * 3600 * 1000)
	subscribeExpectCode(ctx, t, cs, "github.webhook", streamID, rs.URL, testWhsec(t), &longer, -32027, "callback rejected")
	if recv.handshakes() != 2 {
		t.Fatalf("handshakes = %d, want 2 (original + failed refresh)", recv.handshakes())
	}

	// The row survives on its own terms: same id, still active, the
	// failed refresh's secret and TTL never applied.
	after, err := st.GetWebhookSubscriptionByKey(ctx, acct.ID, rs.URL, "github.webhook", string(pollArgs(streamID)))
	if err != nil {
		t.Fatalf("a failed refresh deleted the live row: %v", err)
	}
	if after.ID != first.ID || after.Status != store.WebhookSubActive {
		t.Fatalf("row = id %s status %s", after.ID, after.Status)
	}
	if after.Secret != row.Secret {
		t.Fatal("a failed refresh replaced the secret")
	}
	if !after.ExpiresAt.Equal(row.ExpiresAt) {
		t.Fatalf("a failed refresh moved the expiry: %v vs %v", after.ExpiresAt, row.ExpiresAt)
	}
	if !queue.Exists(streamID, first.ID) {
		t.Fatal("a failed refresh removed the consumer")
	}

	// And the grant kept delivering throughout.
	appendEnvelope(t, log, streamID, "evt_after_refresh", time.Now())
	waitFor(t, 3*time.Second, "delivery after the failed refresh", func() bool {
		return recv.eventDeliveries() == 2
	})
}

// TestSubscribeStaleFirstHandshakeSparesActivatedRow pins the retry
// race on the first-subscribe failure path: the client's first
// subscribe parks in its handshake, the client retries, the retry is
// a refresh that activates the row and provisions its consumer, and
// only then does the original call's handshake fail. The original must
// delete only the pending row it minted — the retry's activated grant
// and its consumer survive.
func TestSubscribeStaleFirstHandshakeSparesActivatedRow(t *testing.T) {
	ctx := context.Background()
	ts, st, log, queue, _ := newWebhookStack(t, true)

	release := make(chan struct{})
	recv := &echoReceiver{stallFirstVerify: release}
	rs := httptest.NewTLSServer(recv.handler())
	t.Cleanup(rs.Close)
	// Registered after rs so it unwinds the parked handshake BEFORE
	// rs.Close waits on it; the channel read makes the close
	// idempotent.
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})

	acct, streamID, token := streamWithSource(t, st, "github")
	orig := subscribeClient(ctx, t, ts.URL, token)

	// The original call: a first subscribe (no row at its lookup)
	// that parks inside its handshake.
	done := make(chan error, 1)
	go func() {
		_, err := mcp.CallCustomMethod[*SubscribeEventsParams, *SubscribeEventsResult](
			ctx, orig, eventsMethodSubscribe,
			subscribeParams("github.webhook", streamID, rs.URL, testWhsec(t), nil))
		done <- err
	}()
	waitFor(t, 3*time.Second, "the original's handshake parked", func() bool {
		return recv.handshakes() == 1
	})

	// The retry, on its own session: it sees the pending row, so it is
	// a refresh — its handshake echoes, the row activates, and the
	// consumer provisions.
	retry := subscribeClient(ctx, t, ts.URL, token)
	saved := mustSubscribe(ctx, t, retry, "github.webhook", streamID, rs.URL, testWhsec(t), nil)
	if !queue.Exists(streamID, saved.ID) {
		t.Fatal("consumer missing after the retry")
	}

	// Now the original's handshake fails. Its cleanup must find the
	// row active and leave it — and the retry's consumer — alone.
	close(release)
	err := <-done
	var wire *jsonrpc.Error
	if !errors.As(err, &wire) || wire.Code != -32027 {
		t.Fatalf("original call error = %v, want CallbackEndpointError", err)
	}

	row, rerr := st.GetWebhookSubscriptionByKey(ctx, acct.ID, rs.URL, "github.webhook", string(pollArgs(streamID)))
	if rerr != nil {
		t.Fatalf("the original's late failure deleted the retry's grant: %v", rerr)
	}
	if row.ID != saved.ID || row.Status != store.WebhookSubActive {
		t.Fatalf("row = id %s status %s", row.ID, row.Status)
	}
	if !queue.Exists(streamID, saved.ID) {
		t.Fatal("the original's late failure removed the retry's consumer")
	}

	// And the grant delivers.
	appendEnvelope(t, log, streamID, "evt_after_race", time.Now())
	waitFor(t, 3*time.Second, "delivery after the race", func() bool {
		return recv.eventDeliveries() == 1
	})
}

func TestSubscribeBlockedBySSRFGuard(t *testing.T) {
	// The strict guard (no AllowPrivate): a loopback callback is
	// refused at dial time — the production posture, proven against a
	// real TLS receiver.
	ctx := context.Background()
	ts, st, _, _, _ := newWebhookStack(t, false)

	recv := &echoReceiver{}
	rs := httptest.NewTLSServer(recv.handler())
	t.Cleanup(rs.Close)

	_, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)
	subscribeExpectCode(ctx, t, cs, "github.webhook", streamID, rs.URL, testWhsec(t), nil, -32027, "callback address blocked")
}

func TestUnsubscribe(t *testing.T) {
	ctx := context.Background()
	ts, st, _, queue, _ := newWebhookStack(t, true)

	recv := &echoReceiver{}
	rs := httptest.NewTLSServer(recv.handler())
	t.Cleanup(rs.Close)

	acct, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)
	res := mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, testWhsec(t), nil)

	// The result is an empty Result (spec) — no fields beyond
	// resultType ride it.
	params := &UnsubscribeEventsParams{Name: "github.webhook", Arguments: pollArgs(streamID), Delivery: UnsubscribeDelivery{URL: rs.URL}}
	out, err := mcp.CallCustomMethod[*UnsubscribeEventsParams, *UnsubscribeEventsResult](ctx, cs, eventsMethodUnsubscribe, params)
	if err != nil {
		t.Fatalf("unsubscribe: %v", err)
	}
	if out.ResultType != "complete" {
		t.Fatalf("unsubscribe result: %+v", out)
	}
	blob, _ := json.Marshal(out)
	if strings.Contains(string(blob), `"id"`) {
		t.Fatalf("unsubscribe result carries an id field: %s", blob)
	}
	if _, err := st.GetWebhookSubscriptionByKey(ctx, acct.ID, rs.URL, "github.webhook", string(pollArgs(streamID))); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("row survived unsubscribe: %v", err)
	}
	if dues, _ := queue.Fetch(ctx, streamID, res.ID, 16); len(dues) != 0 {
		t.Fatalf("queue state survived unsubscribe: %d dues", len(dues))
	}

	// Second unsubscribe: same-key resolution fails with NotFound.
	_, err = mcp.CallCustomMethod[*UnsubscribeEventsParams, *UnsubscribeEventsResult](ctx, cs, eventsMethodUnsubscribe, params)
	if err == nil {
		t.Fatal("second unsubscribe should fail")
	}
	var wire *jsonrpc.Error
	if !errors.As(err, &wire) || wire.Code != -32023 {
		t.Fatalf("second unsubscribe error = %v, want -32023", err)
	}
}

// TestUnsubscribeSpecBody pins the webhook-out wire at the JSON level.
// #12's class of bug is invisible to struct-built tests — the SDK
// client marshals our own struct, so the wire never carries the
// suite's body — and the conformance suite's unsubscribe rows sit
// behind the loopback wall locally (#16), so this is the only local
// guard that row will have. The spec's literal bodies are posted
// through raw HTTP, subscribe's leg included: that struct already
// matches the spec, but nothing pinned it at the JSON level either.
func TestUnsubscribeSpecBody(t *testing.T) {
	ctx := context.Background()
	ts, st, _, queue, _ := newWebhookStack(t, true)

	recv := &echoReceiver{}
	rs := httptest.NewTLSServer(recv.handler())
	t.Cleanup(rs.Close)

	acct, streamID, token := streamWithSource(t, st, "github")
	sse := newPushSSEClient(t, ts.URL, token)

	// postRaw posts a literal request body — the spec's, never a
	// struct's — under the Final wire's routing header, and parses the
	// response frame (readAll takes plain JSON or the SSE framing the
	// 2026-07-28 wire puts on every POST response).
	postRaw := func(body string) map[string]any {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/mcp", strings.NewReader(body))
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Mcp-Name", "github.webhook")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("do: %v", err)
		}
		defer resp.Body.Close()
		frame := sse.readAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d, frame: %v", resp.StatusCode, frame)
		}
		return frame
	}
	resultOf := func(msg map[string]any) map[string]any {
		res, ok := msg["result"].(map[string]any)
		if !ok {
			t.Fatalf("frame carries no result: %v", msg)
		}
		return res
	}
	expectInvalidParams := func(msg map[string]any) {
		if e, ok := msg["error"].(map[string]any); !ok || e["code"] != float64(-32602) {
			t.Fatalf("error = %v, want InvalidParams -32602: %v", msg["error"], msg)
		} else if data, _ := e["data"].(map[string]any); data["detail"] != "delivery.url is required" {
			t.Fatalf("error data = %v, want delivery.url named: %v", e["data"], e)
		}
	}

	// The spec's subscribe body, verbatim in shape (SEP-3415
	// "Subscribing"): the target nested under delivery, ttlMs a
	// suggestion. cursor and maxAgeMs ride along unmodeled — tolerated,
	// not honored (that gap is #9's, not this test's).
	subscribeBody := fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"events/subscribe","params":{"name":"github.webhook","arguments":{"stream":%q},"delivery":{"mode":"webhook","url":%q,"secret":%q},"cursor":null,"maxAgeMs":300000,"ttlMs":3600000}}`,
		streamID, rs.URL, testWhsec(t))
	res := resultOf(postRaw(subscribeBody))
	if res["resultType"] != "complete" {
		t.Fatalf("subscribe result: %v", res)
	}
	id, _ := res["id"].(string)
	if !strings.HasPrefix(id, "sub_") {
		t.Fatalf("subscription id = %q, want sub_ prefix", res["id"])
	}
	ds, _ := res["deliveryStatus"].(map[string]any)
	active, _ := ds["active"].(bool)
	if !active {
		t.Fatalf("deliveryStatus not active: %v", res)
	}

	// The spec's unsubscribe body: the url nested under delivery — the
	// shape the top-level reader could not see, so a conformant client
	// used to get a false NotFound and the grant kept delivering (#12).
	unsubscribeBody := fmt.Sprintf(`{"jsonrpc":"2.0","id":3,"method":"events/unsubscribe","params":{"name":"github.webhook","arguments":{"stream":%q},"delivery":{"url":%q}}}`,
		streamID, rs.URL)
	out := resultOf(postRaw(unsubscribeBody))
	if out["resultType"] != "complete" {
		t.Fatalf("unsubscribe result: %v", out)
	}
	if _, carries := out["id"]; carries {
		t.Fatalf("unsubscribe result is not empty: %v", out)
	}
	if _, err := st.GetWebhookSubscriptionByKey(ctx, acct.ID, rs.URL, "github.webhook", string(pollArgs(streamID))); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("row survived the spec-body unsubscribe: %v", err)
	}
	if queue.Exists(streamID, id) {
		t.Fatal("consumer survived the spec-body unsubscribe")
	}

	// A repeat resolves no key: NotFound, kind subscription.
	again := postRaw(unsubscribeBody)
	e, ok := again["error"].(map[string]any)
	if !ok {
		t.Fatalf("repeat unsubscribe frame: %v", again)
	}
	if code, _ := e["code"].(float64); code != -32023 {
		t.Fatalf("repeat unsubscribe error = %v, want -32023 NotFound", e)
	}
	if data, _ := e["data"].(map[string]any); data["kind"] != "subscription" {
		t.Fatalf("repeat unsubscribe data = %v, want kind subscription", e)
	}

	// No url in any shape: statically invalid, InvalidParams — the
	// honest answer where the empty-string lookup used to lie with a
	// NotFound.
	expectInvalidParams(postRaw(fmt.Sprintf(`{"jsonrpc":"2.0","id":4,"method":"events/unsubscribe","params":{"name":"github.webhook","arguments":{"stream":%q}}}`, streamID)))

	// The removed top-level form: never the suite's shape, never
	// documented, never exercised by a recorded client. The decoder
	// drops the unknown field and the request fails loudly naming
	// delivery.url — not the false NotFound of the empty-key era.
	expectInvalidParams(postRaw(fmt.Sprintf(`{"jsonrpc":"2.0","id":5,"method":"events/unsubscribe","params":{"name":"github.webhook","arguments":{"stream":%q},"url":%q}}`, streamID, rs.URL)))
}
