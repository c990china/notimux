package mcp

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/typograph/notimux/internal/delivery"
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
	t.Run("undecodable cursor", func(t *testing.T) {
		p := subscribeParams("github.webhook", streamID, rs.URL, testWhsec(t), nil)
		bad := "!!! not a cursor !!!"
		p.Cursor = &bad
		_, err := mcp.CallCustomMethod[*SubscribeEventsParams, *SubscribeEventsResult](ctx, cs, eventsMethodSubscribe, p)
		var wire *jsonrpc.Error
		if !errors.As(err, &wire) || wire.Code != -32602 {
			t.Fatalf("undecodable cursor error = %v, want InvalidParams -32602", err)
		}
	})
	t.Run("negative maxAgeMs", func(t *testing.T) {
		p := subscribeParams("github.webhook", streamID, rs.URL, testWhsec(t), nil)
		c := encodePollCursor(streamID, 0)
		negative := int64(-1)
		p.Cursor, p.MaxAgeMs = &c, &negative
		_, err := mcp.CallCustomMethod[*SubscribeEventsParams, *SubscribeEventsResult](ctx, cs, eventsMethodSubscribe, p)
		var wire *jsonrpc.Error
		if !errors.As(err, &wire) || wire.Code != -32602 {
			t.Fatalf("negative maxAgeMs error = %v, want InvalidParams -32602", err)
		}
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

	subscribeExpectCode(ctx, t, cs, "github.webhook", streamID, rs.URL, testWhsec(t), nil, -32027, "http_4xx")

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

	subscribeExpectCode(ctx, t, cs, "github.webhook", streamID, rs.URL, testWhsec(t), nil, -32027, "challenge_failed")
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
	subscribeExpectCode(ctx, t, cs, "github.webhook", streamID, rs.URL, testWhsec(t), &longer, -32027, "http_5xx")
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

// TestSubscribeStaleFirstUpsertLeavesActiveGrant pins the upsert race
// issue #29 closes: two concurrent first subscribes on one identity key,
// the cache-hit one activating first (a sibling's recent handshake
// warmed the per-(principal, url) cache between the two calls' reads),
// the cache-lapsed one's upsert landing second. The conflict clause
// must keep the row active throughout — the engine skips pending rows,
// so a demotion would pause delivery for the loser's handshake — and
// the loser's FAILED handshake must leave both the row and the
// winner's consumer intact.
func TestSubscribeStaleFirstUpsertLeavesActiveGrant(t *testing.T) {
	ctx := context.Background()
	ts, st, log, queue, _ := newWebhookStack(t, true)

	// Two gates: the first parks the lapsed call before its upsert
	// (the lookup→upsert window), the second fails its handshake after
	// the winner has delivered.
	seamRelease := make(chan struct{})
	handshakeRelease := make(chan struct{})
	closeOnce := func(ch chan struct{}) {
		select {
		case <-ch:
		default:
			close(ch)
		}
	}

	recv := &echoReceiver{stallFirstVerify: handshakeRelease}
	rs := httptest.NewTLSServer(recv.handler())
	t.Cleanup(rs.Close)

	// The seam: the lapsed first subscribe parks between its lookup
	// and its upsert. Nil in production; cleared before the test ends
	// so a later test cannot inherit it.
	atSeam := make(chan struct{})
	testBeforeSubscribeUpsert = func() {
		close(atSeam)
		<-seamRelease
	}
	t.Cleanup(func() { testBeforeSubscribeUpsert = nil })

	acct, streamID, token := streamWithSource(t, st, "github")
	lapsed := subscribeClient(ctx, t, ts.URL, token)
	cached := subscribeClient(ctx, t, ts.URL, token)

	// The gates unwind FIRST in cleanup (LIFO: registered after the
	// client sessions, whose Close waits on the in-flight call), so a
	// parked call never blocks the sequence; the select keeps each
	// close idempotent.
	t.Cleanup(func() { closeOnce(seamRelease); closeOnce(handshakeRelease) })

	// Call A: cache empty (a lapse is just an empty cache row), no
	// row at its lookup — a first subscribe bound for pending. It
	// parks at the seam, before the upsert.
	done := make(chan error, 1)
	go func() {
		_, err := mcp.CallCustomMethod[*SubscribeEventsParams, *SubscribeEventsResult](
			ctx, lapsed, eventsMethodSubscribe,
			subscribeParams("github.webhook", streamID, rs.URL, testWhsec(t), nil))
		done <- err
	}()
	select {
	case <-atSeam:
	case <-time.After(3 * time.Second):
		t.Fatal("the lapsed call never reached its upsert")
	}

	// The sibling's handshake, warmed while A is parked: the cache is
	// per (principal, url), so C now reads a hit.
	if err := st.MarkWebhookVerified(ctx, acct.ID, rs.URL, time.Now()); err != nil {
		t.Fatalf("warm the verification cache: %v", err)
	}

	// Call C: same key, cache hit, lookup still misses — a first
	// subscribe that activates in one write and provisions its
	// consumer, with no handshake of its own.
	saved := mustSubscribe(ctx, t, cached,
		"github.webhook", streamID, rs.URL, testWhsec(t), nil)
	if !queue.Exists(streamID, saved.ID) {
		t.Fatal("consumer missing after the cache-hit activation")
	}
	row, rerr := st.GetWebhookSubscriptionByKey(ctx, acct.ID, rs.URL, "github.webhook", string(pollArgs(streamID)))
	if rerr != nil {
		t.Fatalf("row after the activation: %v", rerr)
	}
	if row.ID != saved.ID || row.Status != store.WebhookSubActive {
		t.Fatalf("row after the activation = id %s status %s", row.ID, row.Status)
	}

	// A's pending upsert lands second, on the conflict. The row must
	// stay active; A's handshake then parks on the receiver's gate.
	close(seamRelease)
	waitFor(t, 3*time.Second, "the lapsed call's handshake parked", func() bool {
		return recv.handshakes() == 1
	})
	row, rerr = st.GetWebhookSubscriptionByKey(ctx, acct.ID, rs.URL, "github.webhook", string(pollArgs(streamID)))
	if rerr != nil {
		t.Fatalf("row after the stale upsert: %v", rerr)
	}
	if row.ID != saved.ID || row.Status != store.WebhookSubActive {
		t.Fatalf("the stale upsert demoted the live grant: id %s status %s", row.ID, row.Status)
	}

	// Delivery must not pause for A's handshake — the engine skips
	// pending rows, so a demotion here is the bug's user-visible face.
	appendEnvelope(t, log, streamID, "evt_during_race", time.Now())
	waitFor(t, 3*time.Second, "delivery during the loser's handshake", func() bool {
		return recv.eventDeliveries() == 1
	})

	// A's handshake fails. Its cleanup keys on the row's status —
	// active is not the failed call's to delete.
	close(handshakeRelease)
	err := <-done
	var wire *jsonrpc.Error
	if !errors.As(err, &wire) || wire.Code != -32027 {
		t.Fatalf("lapsed call error = %v, want CallbackEndpointError", err)
	}
	row, rerr = st.GetWebhookSubscriptionByKey(ctx, acct.ID, rs.URL, "github.webhook", string(pollArgs(streamID)))
	if rerr != nil {
		t.Fatalf("the lapsed call's failed handshake deleted the live grant: %v", rerr)
	}
	if row.ID != saved.ID || row.Status != store.WebhookSubActive {
		t.Fatalf("row after the failed handshake = id %s status %s", row.ID, row.Status)
	}
	if !queue.Exists(streamID, saved.ID) {
		t.Fatal("the lapsed call's failed handshake removed the winner's consumer")
	}
}

// TestSubscribeStaleFirstUpsertLeavesWinnerTerms pins the
// re-credentialing half of the same race, issue #40: two concurrent
// first subscribes on one identity key with DIFFERENT secrets, the
// cache-hit one activating first, the cache-lapsed one's upsert
// landing second — the loser's terms must land nowhere. Before #40
// the stale write replaced the live grant's secret and expiry and
// armed a one-hour rotation that silently re-pointed the receiver's
// signatures after the grace. Its FAILED handshake must leave the row
// active under the winner's secret, rotation state, and expiry.
func TestSubscribeStaleFirstUpsertLeavesWinnerTerms(t *testing.T) {
	ctx := context.Background()
	ts, st, log, queue, _ := newWebhookStack(t, true)

	// Two gates: the first parks the lapsed call before its upsert
	// (the lookup→upsert window), the second fails its handshake after
	// the winner has delivered.
	seamRelease := make(chan struct{})
	handshakeRelease := make(chan struct{})
	closeOnce := func(ch chan struct{}) {
		select {
		case <-ch:
		default:
			close(ch)
		}
	}

	recv := &echoReceiver{stallFirstVerify: handshakeRelease}
	rs := httptest.NewTLSServer(recv.handler())
	t.Cleanup(rs.Close)

	// The seam: the lapsed first subscribe parks between its lookup
	// and its upsert. Nil in production; cleared before the test ends
	// so a later test cannot inherit it.
	atSeam := make(chan struct{})
	testBeforeSubscribeUpsert = func() {
		close(atSeam)
		<-seamRelease
	}
	t.Cleanup(func() { testBeforeSubscribeUpsert = nil })

	acct, streamID, token := streamWithSource(t, st, "github")
	lapsed := subscribeClient(ctx, t, ts.URL, token)
	cached := subscribeClient(ctx, t, ts.URL, token)

	// The gates unwind FIRST in cleanup (LIFO: registered after the
	// client sessions, whose Close waits on the in-flight call), so a
	// parked call never blocks the sequence; the select keeps each
	// close idempotent.
	t.Cleanup(func() { closeOnce(seamRelease); closeOnce(handshakeRelease) })

	// Distinct terms: the loser's secret and TTL must be
	// distinguishable from the winner's — a default-TTL race with one
	// secret would prove nothing about re-credentialing.
	secretLoser, secretWinner := testWhsec(t), testWhsec(t)
	winnerTTL := int64(24 * 3600 * 1000) // one day; the loser takes the default

	// Call A: cache empty, no row at its lookup — a first subscribe
	// bound for pending under the loser's secret. It parks at the
	// seam, before the upsert.
	done := make(chan error, 1)
	go func() {
		_, err := mcp.CallCustomMethod[*SubscribeEventsParams, *SubscribeEventsResult](
			ctx, lapsed, eventsMethodSubscribe,
			subscribeParams("github.webhook", streamID, rs.URL, secretLoser, nil))
		done <- err
	}()
	select {
	case <-atSeam:
	case <-time.After(3 * time.Second):
		t.Fatal("the lapsed call never reached its upsert")
	}

	// The sibling's handshake, warmed while A is parked: the cache is
	// per (principal, url), so C now reads a hit.
	if err := st.MarkWebhookVerified(ctx, acct.ID, rs.URL, time.Now()); err != nil {
		t.Fatalf("warm the verification cache: %v", err)
	}

	// Call C: same key, cache hit, lookup still misses — a first
	// subscribe that activates in one write under the winner's secret
	// and TTL, with no handshake of its own.
	saved := mustSubscribe(ctx, t, cached,
		"github.webhook", streamID, rs.URL, secretWinner, &winnerTTL)
	if !queue.Exists(streamID, saved.ID) {
		t.Fatal("consumer missing after the cache-hit activation")
	}
	winner, rerr := st.GetWebhookSubscriptionByKey(ctx, acct.ID, rs.URL, "github.webhook", string(pollArgs(streamID)))
	if rerr != nil {
		t.Fatalf("row after the activation: %v", rerr)
	}
	if winner.ID != saved.ID || winner.Status != store.WebhookSubActive {
		t.Fatalf("row after the activation = id %s status %s", winner.ID, winner.Status)
	}
	if winner.Secret != secretWinner {
		t.Fatalf("the winner's secret did not take: %q", winner.Secret)
	}

	// A's pending upsert lands second, on the conflict. The winner's
	// terms must survive it untouched — no secret swap, no TTL move,
	// no rotation armed, not even an updated_at trace; A's handshake
	// then parks on the receiver's gate.
	close(seamRelease)
	waitFor(t, 3*time.Second, "the lapsed call's handshake parked", func() bool {
		return recv.handshakes() == 1
	})
	row, rerr := st.GetWebhookSubscriptionByKey(ctx, acct.ID, rs.URL, "github.webhook", string(pollArgs(streamID)))
	if rerr != nil {
		t.Fatalf("row after the stale upsert: %v", rerr)
	}
	if row.Secret != secretWinner || !row.ExpiresAt.Equal(winner.ExpiresAt) {
		t.Fatalf("the stale upsert re-termed the live grant: winner secret kept=%v expires %v want %v",
			row.Secret == secretWinner, row.ExpiresAt, winner.ExpiresAt)
	}
	if row.PrevSecret != "" || row.PrevSecretExpires != nil {
		t.Fatalf("the stale upsert armed a rotation: prev=%q expires=%v", row.PrevSecret, row.PrevSecretExpires)
	}
	if !row.UpdatedAt.Equal(winner.UpdatedAt) {
		t.Fatalf("the stale upsert left a trace: updated_at %v want %v", row.UpdatedAt, winner.UpdatedAt)
	}

	// Delivery must not pause for A's handshake — the engine skips
	// pending rows, so a demotion here is the bug's user-visible face.
	appendEnvelope(t, log, streamID, "evt_during_clobber_race", time.Now())
	waitFor(t, 3*time.Second, "delivery during the loser's handshake", func() bool {
		return recv.eventDeliveries() == 1
	})

	// A's handshake fails. Its cleanup keys on the row's status —
	// active is not the failed call's to delete — and its terms are
	// nowhere on the row.
	close(handshakeRelease)
	err := <-done
	var wire *jsonrpc.Error
	if !errors.As(err, &wire) || wire.Code != -32027 {
		t.Fatalf("lapsed call error = %v, want CallbackEndpointError", err)
	}
	row, rerr = st.GetWebhookSubscriptionByKey(ctx, acct.ID, rs.URL, "github.webhook", string(pollArgs(streamID)))
	if rerr != nil {
		t.Fatalf("the lapsed call's failed handshake deleted the live grant: %v", rerr)
	}
	if row.ID != saved.ID || row.Status != store.WebhookSubActive {
		t.Fatalf("row after the failed handshake = id %s status %s", row.ID, row.Status)
	}
	if row.Secret != secretWinner || !row.ExpiresAt.Equal(winner.ExpiresAt) || row.PrevSecret != "" || row.PrevSecretExpires != nil {
		t.Fatalf("the failed call's terms are on the live row: winner secret kept=%v expires %v prev=%q",
			row.Secret == secretWinner, row.ExpiresAt, row.PrevSecret)
	}
	if !queue.Exists(streamID, saved.ID) {
		t.Fatal("the lapsed call's failed handshake removed the winner's consumer")
	}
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
	subscribeExpectCode(ctx, t, cs, "github.webhook", streamID, rs.URL, testWhsec(t), nil, -32027, "connection_refused")
}

// socketTimeout satisfies net.Error the way a transport timeout does —
// the class VerifyCallback chains under its unreachable sentinel.
type socketTimeout struct{}

var _ net.Error = socketTimeout{}

func (socketTimeout) Error() string   { return "delivery: socket timed out" }
func (socketTimeout) Timeout() bool   { return true }
func (socketTimeout) Temporary() bool { return true }

// TestCallbackReasonEnum pins #15's contract at the mapping table:
// CallbackEndpointError.data.reason comes from the spec's closed enum,
// every handshake category lands on its enum value, and the guard's
// verdicts are indistinguishable — blocked, unresolvable, and every
// other transport failure read as one connection_refused, so the wire
// never tells a caller how a name resolved. The wrapped rows are the
// exact shapes VerifyCallback produces (its cause-preserving multi-%w
// and its typed RejectedError); the e2e assertions above pin the same
// values on the wire through real receivers.
func TestCallbackReasonEnum(t *testing.T) {
	rows := []struct {
		name string
		err  error
		want string
	}{
		{"challenge mismatch", delivery.ErrChallengeMismatch, reasonChallengeFailed},
		{"deadline through the wrap", fmt.Errorf("%w: %w", delivery.ErrEndpointUnreachable, context.DeadlineExceeded), reasonTimeout},
		{"socket timeout through the wrap", fmt.Errorf("%w: %w", delivery.ErrEndpointUnreachable, socketTimeout{}), reasonTimeout},
		{"tls failure through the wrap", fmt.Errorf("%w: %w", delivery.ErrEndpointUnreachable, &tls.CertificateVerificationError{Err: errors.New("x509: certificate signed by unknown authority")}), reasonTLSError},
		{"4xx answer", &delivery.RejectedError{Status: http.StatusNotFound}, reasonHTTP4xx},
		{"5xx answer", &delivery.RejectedError{Status: http.StatusServiceUnavailable}, reasonHTTP5xx},
		{"redirect refusal", delivery.ErrEndpointRejected, reasonHTTP4xx},
		{"blocked address", delivery.ErrBlockedIP, reasonConnectionRefused},
		{"unresolvable host", delivery.ErrUnresolvable, reasonConnectionRefused},
		{"unreachable endpoint", delivery.ErrEndpointUnreachable, reasonConnectionRefused},
		{"unclassified internal", errors.New("delivery: id mint failed"), reasonConnectionRefused},
	}
	for _, tt := range rows {
		if got := callbackReason(tt.err); got != tt.want {
			t.Errorf("%s: callbackReason = %q, want %q", tt.name, got, tt.want)
		}
	}

	// The oracle closure itself: the guard's verdicts are the same
	// string, not merely similar ones.
	if blocked, unresolvable := callbackReason(delivery.ErrBlockedIP), callbackReason(delivery.ErrUnresolvable); blocked != unresolvable {
		t.Fatalf("blocked (%q) and unresolvable (%q) are distinguishable on the wire", blocked, unresolvable)
	}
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
	// suggestion. cursor:null with maxAgeMs is the spec's own
	// "start from now" combination — the null cursor wins and the
	// floor is ignored (Cursor Lifecycle), so this body behaves exactly
	// like one that carried neither field.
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

// subWithOpts is mustSubscribe with a params mutator — the replay-point
// tests need the cursor and maxAgeMs fields, which mustSubscribe's
// signature (pinned by its many callers) does not carry.
func subWithOpts(ctx context.Context, t *testing.T, cs *mcp.ClientSession, name, stream, url, secret string, opts func(*SubscribeEventsParams)) (*SubscribeEventsResult, error) {
	t.Helper()
	params := subscribeParams(name, stream, url, secret, nil)
	if opts != nil {
		opts(params)
	}
	return mcp.CallCustomMethod[*SubscribeEventsParams, *SubscribeEventsResult](ctx, cs, eventsMethodSubscribe, params)
}

// TestSubscribeReplayFromCursor is #9's restart loop: a client that
// persisted the response cursor and returns after an unsubscribe cycle
// replays from that cursor — the retained window is not lost to the
// tail. The response answers truncated:false (delivery starts exactly
// where the client sent it) and the replayed events redeliver, the
// dedupe-by-eventId price at-least-once already charges.
func TestSubscribeReplayFromCursor(t *testing.T) {
	ctx := context.Background()
	ts, st, log, _, _ := newWebhookStack(t, true)

	recv := newDeliveryReceiver()
	rs := httptest.NewTLSServer(recv)
	t.Cleanup(rs.Close)

	secretString := testWhsec(t)
	_, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)

	// The first grant, from an empty stream: its watermark (0) is what
	// the client persists.
	first := mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, secretString, nil)
	cursorSeq, err := decodePollCursor(first.Cursor, streamID)
	if err != nil || cursorSeq != 0 {
		t.Fatalf("first cursor = seq %d (%v), want 0", cursorSeq, err)
	}

	appendEnvelope(t, log, streamID, "evt_a", time.Now())
	appendEnvelope(t, log, streamID, "evt_b", time.Now())
	waitFor(t, 3*time.Second, "both deliveries under the first grant", func() bool {
		return recv.attemptsFor("evt_a") == 1 && recv.attemptsFor("evt_b") == 1
	})

	// The restart: unsubscribe, an event lands while nobody listens,
	// then the client comes back at its persisted cursor.
	if _, err := mcp.CallCustomMethod[*UnsubscribeEventsParams, *UnsubscribeEventsResult](ctx, cs, eventsMethodUnsubscribe,
		&UnsubscribeEventsParams{Name: "github.webhook", Arguments: pollArgs(streamID), Delivery: UnsubscribeDelivery{URL: rs.URL}}); err != nil {
		t.Fatalf("unsubscribe: %v", err)
	}
	appendEnvelope(t, log, streamID, "evt_c", time.Now())

	res, err := subWithOpts(ctx, t, cs, "github.webhook", streamID, rs.URL, secretString, func(p *SubscribeEventsParams) {
		c := first.Cursor
		p.Cursor = &c
	})
	if err != nil {
		t.Fatalf("re-subscribe with cursor: %v", err)
	}
	if res.ID != first.ID {
		t.Fatalf("re-subscribe id = %q, want the same deterministic id %q", res.ID, first.ID)
	}
	if res.Truncated {
		t.Fatal("replay from the persisted cursor is not truncated — delivery starts exactly there")
	}
	if seq, derr := decodePollCursor(res.Cursor, streamID); derr != nil || seq != cursorSeq {
		t.Fatalf("response cursor = seq %d (%v), want %d — the replay start", seq, derr, cursorSeq)
	}

	// The replay: everything after the cursor. evt_a and evt_b
	// redeliver (the receiver dedupes by eventId), evt_c arrives for
	// the first time.
	waitFor(t, 3*time.Second, "the replayed window", func() bool {
		return recv.attemptsFor("evt_a") == 2 && recv.attemptsFor("evt_b") == 2 && recv.attemptsFor("evt_c") == 1
	})
}

// TestSubscribeCursorRetentionTruncated: a cursor that precedes what
// is still retained clamps forward to the oldest retained position and
// says so — truncated is the receipt, the spec's Gaps semantics on the
// replay path.
func TestSubscribeCursorRetentionTruncated(t *testing.T) {
	ctx := context.Background()
	ts, st, log, _, _ := newWebhookStack(t, true)

	recv := newDeliveryReceiver()
	rs := httptest.NewTLSServer(recv)
	t.Cleanup(rs.Close)

	secretString := testWhsec(t)
	_, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)

	appendEnvelope(t, log, streamID, "evt_evicted1", time.Now())
	appendEnvelope(t, log, streamID, "evt_evicted2", time.Now())
	appendEnvelope(t, log, streamID, "evt_kept", time.Now())
	log.DropBefore(streamID, 3) // retention took the first two positions

	res, err := subWithOpts(ctx, t, cs, "github.webhook", streamID, rs.URL, secretString, func(p *SubscribeEventsParams) {
		c := encodePollCursor(streamID, 0)
		p.Cursor = &c
	})
	if err != nil {
		t.Fatalf("subscribe below retained history: %v", err)
	}
	if !res.Truncated {
		t.Fatal("a cursor below retained history must answer truncated")
	}
	if seq, derr := decodePollCursor(res.Cursor, streamID); derr != nil || seq != 2 {
		t.Fatalf("response cursor = seq %d (%v), want 2 — delivery resumes at the oldest retained", seq, derr)
	}

	waitFor(t, 3*time.Second, "the retained tail delivered", func() bool {
		return recv.attemptsFor("evt_kept") == 1
	})
	if recv.attemptsFor("evt_evicted1") != 0 || recv.attemptsFor("evt_evicted2") != 0 {
		t.Fatal("evicted positions were replayed")
	}
}

// TestSubscribeCursorMaxAgeFloor: maxAgeMs bounds the replay window —
// a cursor asking for the full history alongside a five-minute floor
// skips everything older, truncated the receipt, and the replay
// carries only what is recent.
func TestSubscribeCursorMaxAgeFloor(t *testing.T) {
	ctx := context.Background()
	ts, st, log, _, _ := newWebhookStack(t, true)

	recv := newDeliveryReceiver()
	rs := httptest.NewTLSServer(recv)
	t.Cleanup(rs.Close)

	secretString := testWhsec(t)
	_, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)

	appendEnvelope(t, log, streamID, "evt_stale", time.Now().Add(-10*time.Minute))
	appendEnvelope(t, log, streamID, "evt_fresh", time.Now())

	var maxAge int64 = 5 * 60 * 1000
	res, err := subWithOpts(ctx, t, cs, "github.webhook", streamID, rs.URL, secretString, func(p *SubscribeEventsParams) {
		c := encodePollCursor(streamID, 0)
		p.Cursor, p.MaxAgeMs = &c, &maxAge
	})
	if err != nil {
		t.Fatalf("subscribe with a maxAgeMs floor: %v", err)
	}
	if !res.Truncated {
		t.Fatal("the floor skipped retained events — truncated is the receipt")
	}
	if seq, derr := decodePollCursor(res.Cursor, streamID); derr != nil || seq != 1 {
		t.Fatalf("response cursor = seq %d (%v), want 1 — delivery starts at the fresh event", seq, derr)
	}

	waitFor(t, 3*time.Second, "the recent event replayed", func() bool {
		return recv.attemptsFor("evt_fresh") == 1
	})
	if recv.attemptsFor("evt_stale") != 0 {
		t.Fatal("the stale event was replayed past the maxAgeMs floor")
	}
}

// TestSubscribeCursorRefreshTruncated: a refresh supplies a cursor the
// live consumer has already moved past. The seam contract keeps the
// consumer's truth (a refresh never rewinds — nothing replays), and
// the response answers truncated: delivery starts later than the
// client sent. A cursor at the consumer's own watermark is not
// truncated.
func TestSubscribeCursorRefreshTruncated(t *testing.T) {
	ctx := context.Background()
	ts, st, log, _, _ := newWebhookStack(t, true)

	recv := newDeliveryReceiver()
	rs := httptest.NewTLSServer(recv)
	t.Cleanup(rs.Close)

	secretString := testWhsec(t)
	_, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)
	mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, secretString, nil)

	appendEnvelope(t, log, streamID, "evt_one", time.Now())
	appendEnvelope(t, log, streamID, "evt_two", time.Now())
	waitFor(t, 3*time.Second, "both settled under the live grant", func() bool {
		return recv.attemptsFor("evt_one") == 1 && recv.attemptsFor("evt_two") == 1
	})

	// A stale persisted cursor (0) on the live grant: the consumer's
	// floor (2) already sits past it — no rewind, truncated the
	// receipt.
	stale, err := subWithOpts(ctx, t, cs, "github.webhook", streamID, rs.URL, secretString, func(p *SubscribeEventsParams) {
		c := encodePollCursor(streamID, 0)
		p.Cursor = &c
	})
	if err != nil {
		t.Fatalf("refresh with a stale cursor: %v", err)
	}
	if !stale.Truncated {
		t.Fatal("a cursor the consumer already passed must answer truncated")
	}
	if seq, derr := decodePollCursor(stale.Cursor, streamID); derr != nil || seq != 2 {
		t.Fatalf("refresh cursor = seq %d (%v), want 2 — the consumer's truth", seq, derr)
	}

	// A cursor at the consumer's own watermark: honored exactly.
	atFloor, err := subWithOpts(ctx, t, cs, "github.webhook", streamID, rs.URL, secretString, func(p *SubscribeEventsParams) {
		c := encodePollCursor(streamID, 2)
		p.Cursor = &c
	})
	if err != nil {
		t.Fatalf("refresh at the watermark: %v", err)
	}
	if atFloor.Truncated {
		t.Fatal("a cursor at the watermark is not truncated")
	}

	// Nothing replayed in either case — the grant never rewinds.
	time.Sleep(150 * time.Millisecond)
	if recv.attemptsFor("evt_one") != 1 || recv.attemptsFor("evt_two") != 1 {
		t.Fatal("the live consumer rewound for a supplied cursor")
	}
}

// TestSubscribeCursorBeyondTail: positions restart at 1 after a
// stream delete and recreate (the Log contract), so a persisted cursor
// can name a position that no longer exists. The replay point clamps
// to the tail — start from now — and is NOT truncated: delivery
// starting earlier than the client asked is redundancy, not loss.
func TestSubscribeCursorBeyondTail(t *testing.T) {
	ctx := context.Background()
	ts, st, log, _, _ := newWebhookStack(t, true)

	recv := newDeliveryReceiver()
	rs := httptest.NewTLSServer(recv)
	t.Cleanup(rs.Close)

	secretString := testWhsec(t)
	_, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)

	res, err := subWithOpts(ctx, t, cs, "github.webhook", streamID, rs.URL, secretString, func(p *SubscribeEventsParams) {
		c := encodePollCursor(streamID, 1000) // the previous life's tail
		p.Cursor = &c
	})
	if err != nil {
		t.Fatalf("subscribe beyond the tail: %v", err)
	}
	if res.Truncated {
		t.Fatal("a beyond-tail cursor is redundancy, not truncation")
	}
	if seq, derr := decodePollCursor(res.Cursor, streamID); derr != nil || seq != 0 {
		t.Fatalf("response cursor = seq %d (%v), want 0 — the empty tail it clamped to", seq, derr)
	}

	appendEnvelope(t, log, streamID, "evt_new_life", time.Now())
	waitFor(t, 3*time.Second, "delivery from the clamped start", func() bool {
		return recv.attemptsFor("evt_new_life") == 1
	})
}

// TestWebhookSubscriptionCap pins the per-account ceiling (issue #13):
// a first subscribe over the cap answers ResourceExhausted naming the
// limit, a refresh of an existing key is never refused, the refusal
// happens before any handshake or store write, and another account's
// budget is its own.
func TestWebhookSubscriptionCap(t *testing.T) {
	ctx := context.Background()
	ts, st, _, _, _ := newWebhookStackWithKey(t, true, nil, func(o *Options) {
		o.MaxWebhookSubscriptions = 3
	})

	recv := newDeliveryReceiver()
	rs := httptest.NewTLSServer(recv)
	t.Cleanup(rs.Close)

	secretString := testWhsec(t)
	acct, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)

	// Three distinct keys (distinct callback paths) fill the budget.
	resOne := mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL+"/one", secretString, nil)
	mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL+"/two", secretString, nil)
	mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL+"/three", secretString, nil)

	// The fourth distinct key is refused: -32025, the limit named in
	// data with the ceiling.
	_, err := subWithOpts(ctx, t, cs, "github.webhook", streamID, rs.URL+"/four", secretString, nil)
	var wire *jsonrpc.Error
	if !errors.As(err, &wire) || wire.Code != -32025 || wire.Message != "ResourceExhausted" {
		t.Fatalf("over-cap subscribe err = %v, want -32025 ResourceExhausted", err)
	}
	if !strings.Contains(string(wire.Data), `"limit":"subscriptions"`) || !strings.Contains(string(wire.Data), `"max":3`) {
		t.Fatalf("refusal data = %s, want the subscriptions limit named with its ceiling", wire.Data)
	}
	// The refusal left no row: the cap check precedes the upsert and
	// the handshake — nothing to clean up, no receiver contact.
	if _, kerr := st.GetWebhookSubscriptionByKey(ctx, acct.ID, rs.URL+"/four", "github.webhook", string(pollArgs(streamID))); !errors.Is(kerr, store.ErrNotFound) {
		t.Fatalf("refused subscribe left a row: %v", kerr)
	}

	// A refresh of an existing key sails over the cap — an instance
	// over the ceiling keeps working; only new keys are turned away.
	again := mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL+"/one", secretString, nil)
	if again.ID != resOne.ID {
		t.Fatalf("refresh minted a new id: %q vs %q", again.ID, resOne.ID)
	}

	// Another account's budget is its own — the cap is per account,
	// never a shared-instance total.
	_, streamID2, token2 := streamWithSource(t, st, "github")
	cs2 := subscribeClient(ctx, t, ts.URL, token2)
	mustSubscribe(ctx, t, cs2, "github.webhook", streamID2, rs.URL+"/four", secretString, nil)

	// The review's exploit window, pinned closed: a pending row — an
	// in-flight first subscribe — counts against the cap. Seed one
	// directly (the sweeper tests' row shape; no handshake, no
	// consumer) and a new first subscribe is refused while it is
	// still in flight, instead of sailing past with three active rows
	// and an unbounded handshake window.
	now := time.Now()
	seeded := store.WebhookSubscription{
		ID:           "sub_cap_seeded",
		OwnerAccount: acct.ID,
		StreamID:     streamID,
		URL:          rs.URL + "/inflight",
		EventName:    "github.webhook",
		Arguments:    string(pollArgs(streamID)),
		Secret:       secretString,
		Status:       store.WebhookSubPending,
		ExpiresAt:    now.Add(time.Hour),
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := st.UpsertWebhookSubscription(ctx, &seeded, time.Hour); err != nil {
		t.Fatalf("upsert seeded pending row: %v", err)
	}
	_, err = subWithOpts(ctx, t, cs, "github.webhook", streamID, rs.URL+"/five", secretString, nil)
	var pend *jsonrpc.Error
	if !errors.As(err, &pend) || pend.Code != -32025 {
		t.Fatalf("first subscribe with a pending row in flight = %v, want -32025 — the pending row counts", err)
	}
}

// TestVerifyHostsPacing pins the per-host verification bucket (issue
// #13): the burst takes without waiting, the next token waits one
// refill, hosts pace independently, and a cancelled context ends the
// wait instead of hanging. Uses a 20ms refill so nothing sleeps on
// wall-clock seconds.
func TestVerifyHostsPacing(t *testing.T) {
	ctx := context.Background()
	v := newVerifyHosts(2, 20*time.Millisecond)

	// The burst takes without waiting.
	for i := 0; i < 2; i++ {
		if _, ok := v.reserve("h"); !ok {
			t.Fatalf("burst take %d waited", i)
		}
	}
	// The bucket is dry: the next token waits one refill.
	if _, ok := v.reserve("h"); ok {
		t.Fatal("dry bucket handed out a token")
	}
	// Another host paces independently — its burst is untouched.
	if _, ok := v.reserve("other"); !ok {
		t.Fatal("per-host isolation broken: another host waited for h's refill")
	}
	// The paced take waits ≈ one refill interval before serving. The
	// lower bound only: CI can be slower, never faster than the token.
	start := time.Now()
	if err := v.take(ctx, "h"); err != nil {
		t.Fatalf("paced take: %v", err)
	}
	if d := time.Since(start); d < 15*time.Millisecond {
		t.Fatalf("paced take returned after %v, want at least one 20ms refill", d)
	}
	// A cancelled context ends the wait.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := v.take(cctx, "h"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled take = %v, want context.Canceled", err)
	}
}

// TestVerifyHostsPrunesIdle pins #50: a bucket idle past the stale
// window is forgotten on the next reserve, while a recently used
// host's bucket — drained state included — survives the sweep and is
// never wholesale-reset. A one-hour refill keeps the test off the
// wall clock: no bucket can refill mid-test on its own.
func TestVerifyHostsPrunesIdle(t *testing.T) {
	v := newVerifyHosts(2, time.Hour)

	// Drain both hosts so a reset would be visible: each bucket starts
	// full and ends empty.
	for _, host := range []string{"idle", "active"} {
		for i := 0; i < 2; i++ {
			if _, ok := v.reserve(host); !ok {
				t.Fatalf("burst take %d for %s waited", i, host)
			}
		}
		if _, ok := v.reserve(host); ok {
			t.Fatalf("dry bucket for %s handed out a token", host)
		}
	}

	// "idle" fell out of use past the stale window; "active" was seen
	// just now.
	v.last["idle"] = time.Now().Add(-2 * staleVerifyHostAfter)

	// A reserve for another host runs the opportunistic sweep.
	if _, ok := v.reserve("fresh"); !ok {
		t.Fatal("fresh host's burst take waited")
	}
	if _, ok := v.buckets["idle"]; ok {
		t.Fatal("idle bucket was not pruned")
	}
	if _, ok := v.last["idle"]; ok {
		t.Fatal("idle host's last-seen entry was not pruned")
	}
	if _, ok := v.buckets["active"]; !ok {
		t.Fatal("active bucket was pruned")
	}
	if _, ok := v.reserve("active"); ok {
		t.Fatal("active bucket was reset to full instead of kept drained")
	}

	// The forgotten host returns as a fresh full bucket — it would
	// have refilled to full while untracked anyway.
	if _, ok := v.reserve("idle"); !ok {
		t.Fatal("re-created bucket for idle host was not full")
	}
}
