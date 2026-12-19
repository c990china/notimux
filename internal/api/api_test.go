package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/typograph/notimux/internal/config"
	"github.com/typograph/notimux/internal/core/logtest"
	"github.com/typograph/notimux/internal/ingest"
	"github.com/typograph/notimux/internal/store"
	"github.com/typograph/notimux/internal/streams"
)

func newTestServer(t *testing.T, invite string) http.Handler {
	t.Helper()
	h, _ := newTestServerStore(t, config.Config{InviteCode: invite})
	return h
}

// newTestServerStore builds a test server with caller-controlled config
// and returns its store, so tests can break the store on purpose (the
// count-failure fixtures close it before registering).
func newTestServerStore(t *testing.T, cfg config.Config) (http.Handler, *store.Store) {
	t.Helper()
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	svc := streams.New(streams.Options{
		Store:         st,
		Log:           logtest.NewMem(),
		Registry:      ingest.NewRegistry(ingest.GitHubAdapter{}, ingest.StripeAdapter{}, ingest.SWHAdapter{}, ingest.GenericAdapter{}),
		BaseURL:       "https://hooks.example.com",
		MaxPerAccount: 20,
		Logger:        slog.New(slog.DiscardHandler),
	})
	srv := New(cfg, st, svc, slog.New(slog.DiscardHandler))
	return srv.Handler(), st
}

// register creates an account and returns its status, decoded body, and
// minted token (when present).
func register(t *testing.T, h http.Handler, name, invite string) (int, map[string]any, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"name": name, "invite_code": invite})
	r := httptest.NewRequest(http.MethodPost, "/v1/agents", bytes.NewReader(body))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	var decoded map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &decoded)
	token, _ := decoded["token"].(string)
	return w.Code, decoded, token
}

// authed performs a request with an optional bearer token and optional
// JSON body.
func authed(t *testing.T, h http.Handler, method, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, path, nil)
	} else {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestRegisterOpenFlow(t *testing.T) {
	h := newTestServer(t, "")

	code, body, token := register(t, h, "ci-bot", "")
	if code != http.StatusCreated {
		t.Fatalf("register status = %d", code)
	}
	if !strings.HasPrefix(token, "ntmx_") {
		t.Fatalf("register returned no token: %v", body)
	}
	if body["agent_id"] == "" || body["name"] != "ci-bot" {
		t.Fatalf("register body: %v", body)
	}

	// The token authenticates.
	w := authed(t, h, http.MethodGet, "/v1/me", token, "")
	if w.Code != http.StatusOK {
		t.Fatalf("/v1/me status = %d", w.Code)
	}
	var me map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &me)
	if me["name"] != "ci-bot" {
		t.Fatalf("/v1/me body: %v", me)
	}
}

func TestRegisterInviteGated(t *testing.T) {
	h := newTestServer(t, "sesame")

	if code, _, _ := register(t, h, "a", ""); code != http.StatusForbidden {
		t.Fatalf("missing invite: status = %d", code)
	}
	if code, _, _ := register(t, h, "b", "wrong"); code != http.StatusForbidden {
		t.Fatalf("wrong invite: status = %d", code)
	}
	if code, _, token := register(t, h, "c", "sesame"); code != http.StatusCreated || token == "" {
		t.Fatalf("right invite: status = %d", code)
	}
}

func TestRegisterValidation(t *testing.T) {
	h := newTestServer(t, "")

	if code, _, _ := register(t, h, "", ""); code != http.StatusBadRequest {
		t.Fatalf("empty name: status = %d", code)
	}
	if code, _, _ := register(t, h, strings.Repeat("x", 65), ""); code != http.StatusBadRequest {
		t.Fatalf("long name: status = %d", code)
	}

	r := httptest.NewRequest(http.MethodPost, "/v1/agents", strings.NewReader("{not json"))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("bad JSON: status = %d", w.Code)
	}
}

func TestRegisterIgnoresSpoofedForwardedFor(t *testing.T) {
	h := newTestServer(t, "")
	for i := 0; i < 3; i++ {
		r := httptest.NewRequest(http.MethodPost, "/v1/agents", strings.NewReader(`{"name":"bot"}`))
		r.RemoteAddr = "192.0.2.10:9"
		r.Header.Set("X-Forwarded-For", "203.0.113."+string(rune('1'+i)))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusCreated {
			t.Fatalf("register %d: status %d body %s", i, w.Code, w.Body.String())
		}
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/agents", strings.NewReader(`{"name":"bot"}`))
	r.RemoteAddr = "192.0.2.10:9"
	r.Header.Set("X-Forwarded-For", "198.51.100.9")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("spoofed XFF should not reset registration: status %d", w.Code)
	}
}

func TestRegistrationLimiterCap(t *testing.T) {
	l := newIPLimiters()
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
}

func TestRegisterRateLimit(t *testing.T) {
	h := newTestServer(t, "")
	for i := 0; i < 3; i++ {
		if code, _, _ := register(t, h, "bot", ""); code != http.StatusCreated {
			t.Fatalf("register %d: unexpected status %d", i, code)
		}
	}
	if code, _, _ := register(t, h, "bot", ""); code != http.StatusTooManyRequests {
		t.Fatalf("4th register: status = %d, want 429", code)
	}
}

func TestRegisterAccountCeiling(t *testing.T) {
	h, _ := newTestServerStore(t, config.Config{MaxAccounts: 2})

	for i := 0; i < 2; i++ {
		if code, _, token := register(t, h, fmt.Sprintf("a%d", i), ""); code != http.StatusCreated || token == "" {
			t.Fatalf("register %d: status %d, token %q", i, code, token)
		}
	}
	code, body, token := register(t, h, "third", "")
	if code != http.StatusTooManyRequests {
		t.Fatalf("register beyond ceiling: status %d, want 429", code)
	}
	if token != "" {
		t.Fatal("register beyond ceiling must not mint a token")
	}
	if msg, _ := body["error"].(string); !strings.Contains(msg, "account limit") {
		t.Fatalf("body: %v", body)
	}
}

// TestRegisterCeilingCountFailsClosed breaks the store with a ceiling
// configured: a count that errors must refuse registration (503), never
// treat the failure as under the ceiling.
func TestRegisterCeilingCountFailsClosed(t *testing.T) {
	h, st := newTestServerStore(t, config.Config{MaxAccounts: 2})
	if err := st.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	code, body, token := register(t, h, "late", "")
	if code != http.StatusServiceUnavailable {
		t.Fatalf("count failure under a ceiling: status %d, want 503", code)
	}
	if token != "" {
		t.Fatal("a failed count must not mint a token")
	}
	if msg, _ := body["error"].(string); msg != "registration unavailable" {
		t.Fatalf("body must not leak the driver error: %v", body)
	}
}

// TestRegisterUnlimitedCountFailureStays500: without a ceiling the count
// is never made, so a broken store is an ordinary internal error.
func TestRegisterUnlimitedCountFailureStays500(t *testing.T) {
	h, st := newTestServerStore(t, config.Config{})
	if err := st.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	if code, _, _ := register(t, h, "late", ""); code != http.StatusInternalServerError {
		t.Fatalf("store failure without a ceiling: status %d, want 500", code)
	}
}

// TestRegisterTrickledBodyCutOff pins #20 on /v1: the decode runs
// under the body read deadline, so a trickled registration body is cut
// instead of holding the goroutine — and no account is created.
func TestRegisterTrickledBodyCutOff(t *testing.T) {
	orig := bodyReadTimeout
	bodyReadTimeout = 150 * time.Millisecond
	t.Cleanup(func() { bodyReadTimeout = orig })

	h, st := newTestServerStore(t, config.Config{})
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)

	// Headers promising 512 bytes, then a few and silence: the body
	// never finishes.
	conn, err := net.DialTimeout("tcp", ts.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	req := "POST /v1/agents HTTP/1.1\r\n" +
		"Host: api\r\n" +
		"Content-Type: application/json\r\n" +
		"Content-Length: 512\r\n\r\n" +
		`{"name":"tr`
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatalf("write headers: %v", err)
	}

	// The cut must land inside the bound: the invalid-JSON 400 arrives
	// and the server closes the connection (the body was never
	// drained).
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("read deadline: %v", err)
	}
	resp, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("the trickle was never cut: %v", err)
	}
	if !strings.Contains(string(resp), "400 Bad Request") {
		t.Fatalf("cut answer = %q, want the invalid-JSON 400", resp)
	}
	if n, err := st.CountAccounts(context.Background()); err != nil || n != 0 {
		t.Fatalf("a cut trickle created an account: count %d, %v", n, err)
	}
}

func TestAuthRequired(t *testing.T) {
	h := newTestServer(t, "")

	for _, tc := range []struct {
		name, header string
	}{
		{"no header", ""},
		{"wrong scheme", "ntmx_bad"},
		{"garbage token", "ntmx_garbage"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
			if tc.header != "" {
				r.Header.Set("Authorization", tc.header)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", w.Code)
			}
		})
	}
}

func TestTokenLifecycle(t *testing.T) {
	h := newTestServer(t, "")
	_, _, token := register(t, h, "ci-bot", "")

	// Mint a second token.
	w := authed(t, h, http.MethodPost, "/v1/tokens", token, `{"name":"ci"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create token: status = %d", w.Code)
	}
	var created map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	second, _ := created["token"].(string)
	tokenID, _ := created["token_id"].(string)
	if second == "" || tokenID == "" {
		t.Fatalf("create token body: %v", created)
	}

	// Both tokens appear in the list, without token material.
	w = authed(t, h, http.MethodGet, "/v1/tokens", token, "")
	if w.Code != http.StatusOK {
		t.Fatalf("list tokens: status = %d", w.Code)
	}
	var listed struct {
		Tokens []map[string]any `json:"tokens"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &listed)
	if len(listed.Tokens) != 2 {
		t.Fatalf("listed %d tokens, want 2", len(listed.Tokens))
	}
	for _, tok := range listed.Tokens {
		if _, has := tok["token"]; has {
			t.Fatal("token list must not contain token material")
		}
	}

	// The second token authenticates; then revoke it.
	if w := authed(t, h, http.MethodGet, "/v1/me", second, ""); w.Code != http.StatusOK {
		t.Fatalf("second token should authenticate: %d", w.Code)
	}
	if w := authed(t, h, http.MethodDelete, "/v1/tokens/"+tokenID, token, ""); w.Code != http.StatusNoContent {
		t.Fatalf("revoke: status = %d", w.Code)
	}
	if w := authed(t, h, http.MethodGet, "/v1/me", second, ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token should not authenticate: %d", w.Code)
	}
	// The original token still works.
	if w := authed(t, h, http.MethodGet, "/v1/me", token, ""); w.Code != http.StatusOK {
		t.Fatalf("original token should still work: %d", w.Code)
	}

	// Revoking an unknown token is 404.
	if w := authed(t, h, http.MethodDelete, "/v1/tokens/tok_doesnotexist", token, ""); w.Code != http.StatusNotFound {
		t.Fatalf("unknown revoke: status = %d", w.Code)
	}
}

func TestHealth(t *testing.T) {
	h := newTestServer(t, "")
	if w := authed(t, h, http.MethodGet, "/healthz", "", ""); w.Code != http.StatusOK {
		t.Fatalf("healthz: status = %d", w.Code)
	}
}

func TestStreamRoutesParity(t *testing.T) {
	h := newTestServer(t, "")
	_, _, token := register(t, h, "stream-owner", "")

	// Create.
	w := authed(t, h, http.MethodPost, "/v1/streams", token, `{"name":"my hooks","source":"github"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create stream: status = %d, body %s", w.Code, w.Body.String())
	}
	var created struct {
		Stream struct {
			StreamID string `json:"stream_id"`
		} `json:"stream"`
		WebhookURL string `json:"webhook_url"`
		Secret     string `json:"secret"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	if created.Stream.StreamID == "" || created.WebhookURL == "" || created.Secret == "" {
		t.Fatalf("create stream body: %s", w.Body.String())
	}
	streamID := created.Stream.StreamID

	// List shows it, without the secret.
	w = authed(t, h, http.MethodGet, "/v1/streams", token, "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), streamID) {
		t.Fatalf("list streams: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), created.Secret) {
		t.Fatal("list output leaks the secret")
	}

	// Get.
	w = authed(t, h, http.MethodGet, "/v1/streams/"+streamID, token, "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"secret_set":true`) {
		t.Fatalf("get stream: %d %s", w.Code, w.Body.String())
	}

	// Rotate returns a new secret once.
	w = authed(t, h, http.MethodPost, "/v1/streams/"+streamID+"/rotate", token, "")
	if w.Code != http.StatusOK {
		t.Fatalf("rotate: status = %d", w.Code)
	}
	var rotated map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &rotated)
	if rotated["secret"] == "" || rotated["secret"] == created.Secret {
		t.Fatalf("rotate returned no new secret: %s", w.Body.String())
	}

	// Stripe-style set secret on a stripe stream.
	w = authed(t, h, http.MethodPost, "/v1/streams", token, `{"name":"pay","source":"stripe"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create stripe stream: %d", w.Code)
	}
	var stripe struct {
		Stream struct {
			StreamID string `json:"stream_id"`
		} `json:"stream"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &stripe)
	w = authed(t, h, http.MethodPost, "/v1/streams/"+stripe.Stream.StreamID+"/secret", token, `{"secret":"whsec_stripe_x"}`)
	if w.Code != http.StatusNoContent {
		t.Fatalf("set secret: status = %d", w.Code)
	}

	// An empty secret is a client error, not a 500, and does not disarm.
	w = authed(t, h, http.MethodPost, "/v1/streams", token, `{"name":"catch","source":"generic"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create generic stream: %d %s", w.Code, w.Body.String())
	}
	var generic struct {
		Stream struct {
			StreamID string `json:"stream_id"`
		} `json:"stream"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &generic)
	if w := authed(t, h, http.MethodPost, "/v1/streams/"+generic.Stream.StreamID+"/secret", token, `{"secret":""}`); w.Code != http.StatusBadRequest {
		t.Fatalf("empty secret: status = %d body %s", w.Code, w.Body.String())
	}
	if w := authed(t, h, http.MethodPost, "/v1/streams/"+generic.Stream.StreamID+"/secret", token, `{"secret":"tok","accept_unauthenticated":true}`); w.Code != http.StatusBadRequest {
		t.Fatalf("secret and flag: status = %d body %s", w.Code, w.Body.String())
	}

	// The query-transport opt-in (issue #19) crosses the REST face in
	// both directions — arm and explicit disarm, visible through the
	// status read. (The plain-change-preserve rule and the
	// flag/accept_unauthenticated rejection are pinned at the service
	// seam, whose budget this long test shares.)
	if w := authed(t, h, http.MethodPost, "/v1/streams/"+generic.Stream.StreamID+"/secret", token, `{"secret":"tok","allow_query_token":true}`); w.Code != http.StatusNoContent {
		t.Fatalf("arm allow_query_token: status = %d body %s", w.Code, w.Body.String())
	}
	if w := authed(t, h, http.MethodGet, "/v1/streams/"+generic.Stream.StreamID, token, ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"query_token":true`) {
		t.Fatalf("arm did not land: %d %s", w.Code, w.Body.String())
	}
	if w := authed(t, h, http.MethodPost, "/v1/streams/"+generic.Stream.StreamID+"/secret", token, `{"secret":"tok3","allow_query_token":false}`); w.Code != http.StatusNoContent {
		t.Fatalf("disarm allow_query_token: status = %d body %s", w.Code, w.Body.String())
	}
	if w := authed(t, h, http.MethodGet, "/v1/streams/"+generic.Stream.StreamID, token, ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"query_token":false`) {
		t.Fatalf("explicit false did not disarm: %d %s", w.Code, w.Body.String())
	}

	// Errors: bad source 400, unknown stream 404, unauthenticated 401.
	if w := authed(t, h, http.MethodPost, "/v1/streams", token, `{"name":"x","source":"pigeon"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("bad source: status = %d", w.Code)
	}
	if w := authed(t, h, http.MethodGet, "/v1/streams/strm_missing", token, ""); w.Code != http.StatusNotFound {
		t.Fatalf("unknown stream: status = %d", w.Code)
	}
	if w := authed(t, h, http.MethodGet, "/v1/streams", "", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated list: status = %d", w.Code)
	}

	// Delete.
	if w := authed(t, h, http.MethodDelete, "/v1/streams/"+streamID, token, ""); w.Code != http.StatusNoContent {
		t.Fatalf("delete: status = %d", w.Code)
	}
	if w := authed(t, h, http.MethodGet, "/v1/streams/"+streamID, token, ""); w.Code != http.StatusNotFound {
		t.Fatalf("get after delete: status = %d", w.Code)
	}
}

func TestStreamOwnershipAcrossAccounts(t *testing.T) {
	h := newTestServer(t, "")
	_, _, alice := register(t, h, "alice", "")
	_, _, bob := register(t, h, "bob", "")

	w := authed(t, h, http.MethodPost, "/v1/streams", alice, `{"name":"alice only","source":"generic"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d", w.Code)
	}
	var created struct {
		Stream struct {
			StreamID string `json:"stream_id"`
		} `json:"stream"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &created)

	// Bob cannot see, modify, or delete Alice's stream — all 404.
	id := created.Stream.StreamID
	if w := authed(t, h, http.MethodGet, "/v1/streams/"+id, bob, ""); w.Code != http.StatusNotFound {
		t.Fatalf("bob get: %d", w.Code)
	}
	if w := authed(t, h, http.MethodDelete, "/v1/streams/"+id, bob, ""); w.Code != http.StatusNotFound {
		t.Fatalf("bob delete: %d", w.Code)
	}
	// And Bob's list does not include it.
	if w := authed(t, h, http.MethodGet, "/v1/streams", bob, ""); strings.Contains(w.Body.String(), id) {
		t.Fatal("bob's list should not contain alice's stream")
	}
}

// TestRegisterKeepAliveSurvivesTheDeadline pins the never-clear
// contract's other half: once decodeBody drains the body to EOF,
// net/http clears the deadline before the response is even written —
// so the connection survives an idle gap past the deadline and
// serves the next registration.
func TestRegisterKeepAliveSurvivesTheDeadline(t *testing.T) {
	orig := bodyReadTimeout
	bodyReadTimeout = 150 * time.Millisecond
	t.Cleanup(func() { bodyReadTimeout = orig })

	h, st := newTestServerStore(t, config.Config{})
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)

	conn, err := net.DialTimeout("tcp", ts.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	register := func(tag, name string) {
		t.Helper()
		body := `{"name":"` + name + `"}`
		req := "POST /v1/agents HTTP/1.1\r\n" +
			"Host: api\r\n" +
			"Content-Type: application/json\r\n" +
			"Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
		if _, err := conn.Write([]byte(req)); err != nil {
			t.Fatalf("%s: write: %v", tag, err)
		}
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("%s: a stale deadline killed the keep-alive: %v", tag, err)
		}
		_, _ = io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("%s: status %d", tag, resp.StatusCode)
		}
	}

	register("first POST", "ka-1")
	// Idle past the deadline: a stale one would have failed the
	// background read in the gap and closed the connection.
	time.Sleep(250 * time.Millisecond)
	register("second POST on the same conn", "ka-2")

	if n, err := st.CountAccounts(context.Background()); err != nil || n != 2 {
		t.Fatalf("keep-alive registrations: count %d, %v", n, err)
	}
}
