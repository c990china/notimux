package ingest

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"github.com/typograph/notimux/internal/peer"

	"github.com/typograph/notimux/internal/core/logtest"
	"github.com/typograph/notimux/internal/store"
)

// testHandler spins the ingest endpoint over a real store and log.
func testHandler(t *testing.T, maxBody int64) (*httptest.Server, *store.Store, *logtest.Mem) {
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
	h := NewHandler(HandlerOptions{
		Store:        st,
		Log:          log,
		Registry:     NewRegistry(GitHubAdapter{}, StripeAdapter{}, SWHAdapter{}, GenericAdapter{}),
		MaxBodyBytes: maxBody,
		// The recorder-based tests cannot set conn deadlines, so the
		// handler's degrade-to-size-cap Warn would fire on every one of
		// them; keep their output clean.
		Logger: slog.New(slog.DiscardHandler),
	})
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	return ts, st, log
}

// makeStream provisions a stream directly (the service layer is tested
// elsewhere; the handler needs only store + config).
func makeStream(t *testing.T, st *store.Store, source string) (string, json.RawMessage) {
	t.Helper()
	ctx := context.Background()
	acct, err := st.CreateAccount(ctx, "ingest-owner")
	if err != nil {
		t.Fatalf("account: %v", err)
	}
	strm, err := st.CreateStream(ctx, acct.ID, "test stream", source)
	if err != nil {
		t.Fatalf("stream: %v", err)
	}
	adapter := map[string]Adapter{
		"github": GitHubAdapter{}, "stripe": StripeAdapter{},
		"swh": SWHAdapter{}, "generic": GenericAdapter{},
	}[source]
	result, err := adapter.Configure(ctx, ConfigureRequest{StreamID: strm.ID, BaseURL: "https://h.example.com"})
	if err != nil {
		t.Fatalf("configure: %v", err)
	}
	if err := st.SetIngestConfig(ctx, strm.ID, result.IngestConfig); err != nil {
		t.Fatalf("config: %v", err)
	}
	return strm.ID, result.IngestConfig
}

func post(t *testing.T, ts *httptest.Server, path string, header http.Header, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader(body))
	for k, vs := range header {
		for _, v := range vs {
			r.Header.Add(k, v)
		}
	}
	w := httptest.NewRecorder()
	ts.Config.Handler.ServeHTTP(w, r)
	return w
}

func TestHandlerGitHubEndToEnd(t *testing.T) {
	ctx := context.Background()
	ts, st, log := testHandler(t, 1<<20)
	streamID, cfgRaw := makeStream(t, st, "github")

	var cfg githubConfig
	_ = json.Unmarshal(cfgRaw, &cfg)

	body := `{"action":"opened","number":42}`
	sig := "sha256=" + hexHMAC(cfg.Secret, []byte(body))
	header := http.Header{
		"X-Hub-Signature-256": {sig},
		"X-Github-Event":      {"pull_request"},
		"X-Github-Delivery":   {"guid-abc-123"},
	}

	// Valid delivery: accepted, sequenced, durably stored.
	w := post(t, ts, "/hooks/"+streamID, header, body)
	if w.Code != http.StatusOK {
		t.Fatalf("delivery: status %d, body %s", w.Code, w.Body.String())
	}
	var ack map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &ack)
	if ack["accepted"] != true || ack["seq"] != float64(1) {
		t.Fatalf("ack: %v", ack)
	}

	envs, err := log.Read(ctx, streamID, 0, 10)
	if err != nil || len(envs) != 1 {
		t.Fatalf("log read: %v, %d envelopes", err, len(envs))
	}
	env := envs[0]
	if env.EventID != "guid-abc-123" {
		t.Fatalf("EventID = %q (transport-level delivery GUID)", env.EventID)
	}
	if string(env.Blob) != body {
		t.Fatalf("Blob = %q", env.Blob)
	}
	if env.Meta["X-Github-Event"] != "pull_request" {
		t.Fatalf("Meta = %v", env.Meta)
	}

	// A redelivery of the same event (same GUID): accepted, deduped —
	// same position, still one envelope.
	w = post(t, ts, "/hooks/"+streamID, header, body)
	if w.Code != http.StatusOK {
		t.Fatalf("redelivery: status %d", w.Code)
	}
	_ = json.Unmarshal(w.Body.Bytes(), &ack)
	if ack["seq"] != float64(1) {
		t.Fatalf("redelivery seq = %v, want 1 (deduped)", ack["seq"])
	}
	envs, _ = log.Read(ctx, streamID, 0, 10)
	if len(envs) != 1 {
		t.Fatalf("redelivery stored %d envelopes, want 1", len(envs))
	}

	// Bad signature: 401, nothing stored.
	bad := http.Header{
		"X-Hub-Signature-256": {"sha256=" + hexHMAC("wrong-secret", []byte(body))},
		"X-Github-Event":      {"pull_request"},
		"X-Github-Delivery":   {"guid-def-456"},
	}
	if w := post(t, ts, "/hooks/"+streamID, bad, body); w.Code != http.StatusUnauthorized {
		t.Fatalf("bad signature: status %d", w.Code)
	}
	envs, _ = log.Read(ctx, streamID, 0, 10)
	if len(envs) != 1 {
		t.Fatalf("rejected delivery should not be stored: %d", len(envs))
	}
}

func TestHandlerUnknownStreamAndMissingConfig(t *testing.T) {
	ts, st, _ := testHandler(t, 1<<20)
	_ = st

	if w := post(t, ts, "/hooks/strm_nope", nil, "{}"); w.Code != http.StatusNotFound {
		t.Fatalf("unknown stream: status %d", w.Code)
	}

	// A stream without an ingest config (crash between create and
	// configure) cannot authenticate: 401, not 500.
	ctx := context.Background()
	acct, _ := st.CreateAccount(ctx, "x")
	strm, _ := st.CreateStream(ctx, acct.ID, "bare", "github")
	if w := post(t, ts, "/hooks/"+strm.ID, nil, "{}"); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "delivery rejected") {
		t.Fatalf("unconfigured stream: status %d body %s", w.Code, w.Body.String())
	}
}

// TestHandlerReferrerPolicy pins issue #19's browser half: the ingest
// route answers with Referrer-Policy: no-referrer on every response, so
// a credential-bearing URL loaded in a browser does not leak onward as
// Referer. The header is set in ServeHTTP before the mux writes
// anything, covering the POST path and the mux's own 405 for browser
// GETs alike. It does not scrub a fronting proxy's access log.
func TestHandlerReferrerPolicy(t *testing.T) {
	ts, st, _ := testHandler(t, 1<<20)
	streamID, _ := makeStream(t, st, "generic")

	// A rejected POST (no credential) still carries the header.
	if w := post(t, ts, "/hooks/"+streamID, nil, "{}"); w.Code != http.StatusUnauthorized {
		t.Fatalf("uncredentialed POST: status %d", w.Code)
	} else if w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("POST response Referrer-Policy = %q", w.Header().Get("Referrer-Policy"))
	}

	// The mux's own 405 for a browser GET carries it too.
	r := httptest.NewRequest(http.MethodGet, ts.URL+"/hooks/"+streamID, nil)
	gw := httptest.NewRecorder()
	ts.Config.Handler.ServeHTTP(gw, r)
	if gw.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want 405", gw.Code)
	}
	if gw.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("GET response Referrer-Policy = %q", gw.Header().Get("Referrer-Policy"))
	}
}

func TestHandlerBodyCap(t *testing.T) {
	ts, st, _ := testHandler(t, 64) // tiny cap for the test
	streamID, _ := makeStream(t, st, "generic")

	if w := post(t, ts, "/hooks/"+streamID, nil, strings.Repeat("x", 65)); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize body: status %d", w.Code)
	}
}

// TestHandlerTrickledBodyCutOff pins #20: MaxBytesReader caps bytes,
// not time — a client that sends headers and then trickles a partial
// body would otherwise hold the handler's goroutine indefinitely. The
// body read deadline cuts it: the answer is a 400 (not the oversize
// 413), and nothing reaches the log.
func TestHandlerTrickledBodyCutOff(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, t.TempDir()+"/trickle.db")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	log := logtest.NewMem()
	h := NewHandler(HandlerOptions{
		Store:           st,
		Log:             log,
		Registry:        NewRegistry(GitHubAdapter{}, StripeAdapter{}, SWHAdapter{}, GenericAdapter{}),
		MaxBodyBytes:    1 << 20,
		BodyReadTimeout: 150 * time.Millisecond,
		Logger:          slog.New(slog.DiscardHandler),
	})
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)

	streamID, _ := makeStream(t, st, "generic")

	// Headers promising 1024 bytes, then a few and silence: the body
	// never finishes.
	conn, err := net.DialTimeout("tcp", ts.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	req := "POST /hooks/" + streamID + " HTTP/1.1\r\n" +
		"Host: hooks\r\n" +
		"Content-Type: application/json\r\n" +
		"Content-Length: 1024\r\n\r\n" +
		`{"partial`
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatalf("write headers: %v", err)
	}

	// The cut must land inside the bound: the 400 arrives and the
	// server closes the connection (the body was never drained).
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("read deadline: %v", err)
	}
	resp, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("the trickle was never cut: %v", err)
	}
	if !strings.Contains(string(resp), "400 Bad Request") {
		t.Fatalf("cut answer = %q, want the 400 (not the oversize 413)", resp)
	}

	// The read never finished, so nothing was verified or appended.
	ids, err := log.Streams(ctx)
	if err != nil {
		t.Fatalf("streams: %v", err)
	}
	if len(ids) != 0 {
		t.Fatalf("a cut trickle appended: %v", ids)
	}
}

func TestHandlerMetaPolicyNone(t *testing.T) {
	ctx := context.Background()
	ts, st, log := testHandler(t, 1<<20)
	streamID, cfgRaw := makeStream(t, st, "github")
	_ = cfgRaw

	// The stream opts out of header recording entirely (ROADMAP §2
	// rule 2).
	if err := st.SetStreamMetaPolicy(ctx, streamID, "none"); err != nil {
		t.Fatalf("set policy: %v", err)
	}

	body := `{"hi":true}`
	header := http.Header{
		"X-Hub-Signature-256": {"sha256=" + hexHMAC(githubSecret(t, st, streamID), []byte(body))},
		"X-Github-Event":      {"push"},
		"X-Github-Delivery":   {"guid-789"},
	}
	if w := post(t, ts, "/hooks/"+streamID, header, body); w.Code != http.StatusOK {
		t.Fatalf("delivery: status %d", w.Code)
	}
	envs, _ := log.Read(ctx, streamID, 0, 10)
	if len(envs) != 1 || envs[0].Meta != nil {
		t.Fatalf("meta_policy=none should record no headers: %+v", envs)
	}
}

func TestHandlerUnarmedRejectsEmptyKey(t *testing.T) {
	ctx := context.Background()
	ts, st, log := testHandler(t, 1<<20)

	// Stripe starts unarmed: the URL exists, the secret does not.
	stripeID, _ := makeStream(t, st, "stripe")
	body := `{"id":"evt_forged"}`
	tsUnix := timeNowUnix()
	sig := hexHMAC("", []byte(tsUnix+"."+body))
	w := post(t, ts, "/hooks/"+stripeID, http.Header{
		"Stripe-Signature": {"t=" + tsUnix + ",v1=" + sig},
	}, body)
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "delivery rejected") {
		t.Fatalf("unarmed stripe: status %d body %s", w.Code, w.Body.String())
	}
	if envs, _ := log.Read(ctx, stripeID, 0, 10); len(envs) != 0 {
		t.Fatalf("unarmed stripe stored %d envelopes", len(envs))
	}

	// The gate is not Stripe-shaped: a blank secret on a source that
	// normally mints one is also closed.
	githubID, _ := makeStream(t, st, "github")
	if err := st.SetIngestConfig(ctx, githubID, []byte(`{"secret":""}`)); err != nil {
		t.Fatalf("blank github config: %v", err)
	}
	w = post(t, ts, "/hooks/"+githubID, http.Header{
		"X-Hub-Signature-256": {"sha256=" + hexHMAC("", []byte(body))},
		"X-Github-Delivery":   {"guid-blank"},
	}, body)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("blank github secret: status %d body %s", w.Code, w.Body.String())
	}
	if envs, _ := log.Read(ctx, githubID, 0, 10); len(envs) != 0 {
		t.Fatalf("blank github secret stored %d envelopes", len(envs))
	}

	// After the secret is stored, an empty-key signature still fails and
	// a real one is accepted.
	armed, err := (StripeAdapter{}).SetSecret(ctx, []byte(`{}`), SetSecretRequest{Secret: "whsec_real"})
	if err != nil {
		t.Fatalf("arm stripe: %v", err)
	}
	if err := st.SetIngestConfig(ctx, stripeID, armed); err != nil {
		t.Fatalf("store armed config: %v", err)
	}
	w = post(t, ts, "/hooks/"+stripeID, http.Header{
		"Stripe-Signature": {"t=" + tsUnix + ",v1=" + sig},
	}, body)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("empty key after arm: status %d", w.Code)
	}
	realSig := hexHMAC("whsec_real", []byte(tsUnix+"."+body))
	w = post(t, ts, "/hooks/"+stripeID, http.Header{
		"Stripe-Signature": {"t=" + tsUnix + ",v1=" + realSig},
	}, body)
	if w.Code != http.StatusOK {
		t.Fatalf("armed stripe: status %d body %s", w.Code, w.Body.String())
	}

	// Generic is closed until an explicit opt-in. An empty secret does
	// not open it.
	genericID, genericCfg := makeStream(t, st, "generic")
	if w := post(t, ts, "/hooks/"+genericID, nil, body); w.Code != http.StatusUnauthorized {
		t.Fatalf("generic without token: status %d", w.Code)
	}
	if _, err := (GenericAdapter{}).SetSecret(ctx, genericCfg, SetSecretRequest{}); err == nil {
		t.Fatal("empty generic secret should be rejected")
	}
	opened, err := (GenericAdapter{}).SetSecret(ctx, genericCfg, SetSecretRequest{AcceptUnauthenticated: true})
	if err != nil {
		t.Fatalf("opt in: %v", err)
	}
	if err := st.SetIngestConfig(ctx, genericID, opened); err != nil {
		t.Fatalf("store opt-in: %v", err)
	}
	if w := post(t, ts, "/hooks/"+genericID, nil, body); w.Code != http.StatusOK {
		t.Fatalf("opted-in generic: status %d body %s", w.Code, w.Body.String())
	}
}

func TestIngestClientIPLimit(t *testing.T) {
	h := NewHandler(HandlerOptions{
		Store:        discardStore(t),
		Log:          logtest.NewMem(),
		Registry:     NewRegistry(GitHubAdapter{}),
		MaxBodyBytes: 1 << 20,
	})
	h.ips = newKeyLimiters(0, 1)

	// Untrusted peer: a spoofed header does not mint a new bucket.
	first := hookReq("192.0.2.10:9", "203.0.113.1")
	if w := serve(h, first); w.Code == http.StatusTooManyRequests {
		t.Fatal("first request should pass the IP bucket")
	}
	second := hookReq("192.0.2.10:9", "203.0.113.2")
	if w := serve(h, second); w.Code != http.StatusTooManyRequests {
		t.Fatalf("spoofed XFF reset the bucket: status %d", w.Code)
	}
	if _, ok := h.ips.m["203.0.113.1"]; ok {
		t.Fatal("untrusted XFF became a limiter key")
	}

	// Trusted peer, two headers: the proxy-appended value is the key,
	// not the client-supplied first header.
	h.ips = newKeyLimiters(0, 1)
	trusted, err := peer.ParseList("10.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	h.trusted = trusted
	r := hookReq("10.1.1.1:9", "")
	r.Header.Add("X-Forwarded-For", "1.1.1.1")
	r.Header.Add("X-Forwarded-For", "203.0.113.5")
	serve(h, r)
	if _, ok := h.ips.m["203.0.113.5"]; !ok {
		t.Fatalf("keys = %v, want the appended address", keysOf(h.ips.m))
	}
	if _, ok := h.ips.m["1.1.1.1"]; ok {
		t.Fatal("leftmost spoof became a limiter key")
	}
	again := hookReq("10.1.1.1:9", "")
	again.Header.Add("X-Forwarded-For", "9.9.9.9")
	again.Header.Add("X-Forwarded-For", "203.0.113.5")
	if w := serve(h, again); w.Code != http.StatusTooManyRequests {
		t.Fatalf("rightmost change of the spoof should not reset the bucket: %d", w.Code)
	}
}

func TestIngestUnknownIDDoesNotGrowStreamMap(t *testing.T) {
	h := NewHandler(HandlerOptions{
		Store:        discardStore(t),
		Log:          logtest.NewMem(),
		Registry:     NewRegistry(GitHubAdapter{}),
		MaxBodyBytes: 1 << 20,
	})
	h.ips = newKeyLimiters(0, 2)
	w := serve(h, hookReq("192.0.2.8:9", ""))
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown stream: %d", w.Code)
	}
	if len(h.streams.m) != 0 {
		t.Fatalf("unknown id created %d stream-limiter keys", len(h.streams.m))
	}
	if len(h.ips.m) != 1 {
		t.Fatalf("IP keys = %d, want 1", len(h.ips.m))
	}
}

func TestKeyLimiterCap(t *testing.T) {
	l := newKeyLimiters(rate.Inf, 1)
	l.max = 1
	if !l.Allow("old") {
		t.Fatal("first key")
	}
	if l.Allow("new") {
		t.Fatal("new key at cap should be refused")
	}
	if !l.Allow("old") {
		t.Fatal("existing key should still pass")
	}
	l.last["old"] = time.Now().Add(-2 * staleKeyAfter)
	if !l.Allow("fresh") {
		t.Fatal("idle entry should be pruned to make room")
	}
	if _, ok := l.m["old"]; ok {
		t.Fatal("idle entry was not pruned")
	}
}

func discardStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.OpenSQLite(context.Background(), t.TempDir()+"/hooks.db")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return st
}

func hookReq(remote, xff string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/hooks/strm_missing", strings.NewReader("{}"))
	r.RemoteAddr = remote
	if xff != "" {
		r.Header.Set("X-Forwarded-For", xff)
	}
	return r
}

func serve(h *Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func keysOf(m map[string]*rate.Limiter) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func timeNowUnix() string {
	return strconvItoa(time.Now().Unix())
}

func githubSecret(t *testing.T, st *store.Store, streamID string) string {
	t.Helper()
	cfgRaw, err := st.GetIngestConfig(context.Background(), streamID)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	var cfg githubConfig
	_ = json.Unmarshal(cfgRaw, &cfg)
	return cfg.Secret
}

// TestHandlerKeepAliveSurvivesTheDeadline pins the never-clear
// contract's other half: when the handler answers without reading the
// body (unknown stream), net/http's post-handler drain consumes it to
// EOF and clears the deadline there — so the connection survives an
// idle gap past the deadline and serves the next request.
func TestHandlerKeepAliveSurvivesTheDeadline(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, t.TempDir()+"/keepalive.db")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	h := NewHandler(HandlerOptions{
		Store:           st,
		Log:             logtest.NewMem(),
		Registry:        NewRegistry(GitHubAdapter{}, StripeAdapter{}, SWHAdapter{}, GenericAdapter{}),
		MaxBodyBytes:    1 << 20,
		BodyReadTimeout: 150 * time.Millisecond,
		Logger:          slog.New(slog.DiscardHandler),
	})
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)

	conn, err := net.DialTimeout("tcp", ts.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	body := `{"hi":true}`
	req := "POST /hooks/strm_nope HTTP/1.1\r\n" +
		"Host: hooks\r\n" +
		"Content-Type: application/json\r\n" +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body

	post := func(tag string) {
		t.Helper()
		if _, err := conn.Write([]byte(req)); err != nil {
			t.Fatalf("%s: write: %v", tag, err)
		}
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("%s: a stale deadline killed the keep-alive: %v", tag, err)
		}
		_, _ = io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: status %d", tag, resp.StatusCode)
		}
	}

	// The handler 404s without reading; the drain consumes the body to
	// EOF and clears the deadline in doing so.
	post("first POST")
	// Idle past the deadline: a stale one would have failed the
	// background read in the gap and closed the connection.
	time.Sleep(250 * time.Millisecond)
	post("second POST on the same conn")
}
