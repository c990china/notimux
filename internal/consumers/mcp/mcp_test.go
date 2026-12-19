package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/typograph/notimux/internal/auth"
	"github.com/typograph/notimux/internal/core"
	"github.com/typograph/notimux/internal/core/logtest"
	"github.com/typograph/notimux/internal/ingest"
	"github.com/typograph/notimux/internal/store"
	"github.com/typograph/notimux/internal/streams"
)

// bearerTransport adds the Authorization header to every request, and
// faithfully injects the routing header the Final SEP-3415 requires:
// Mcp-Name = params.name on the four routed events methods (real
// clients do this; draft-era ones predate the rule — see
// TestRoutingHeaderGuard for the enforcement side).
type bearerTransport struct {
	token string
	base  http.RoundTripper
}

func (t *bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+t.token)
	if r.Body != nil && r.Method == http.MethodPost {
		if body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20)); err == nil {
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
			if method, name, ok := routingEventName(body); ok && routedEventMethods[method] && name != "" {
				r.Header.Set(mcpNameHeader, name)
			}
		}
	}
	return t.base.RoundTrip(r)
}

// newTestStack spins the full MCP surface over real HTTP: store, service,
// SDK server behind auth middleware. The returned log is the stack's
// event log, for seeding envelopes in events tests; the returned Server
// lets webhook tests run the delivery engine.
func newTestStack(t *testing.T, opts Options) (*httptest.Server, *store.Store, *logtest.Mem, *Server) {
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
	opts.Store = st
	opts.Log = log
	opts.Streams = streams.New(streams.Options{
		Store:    st,
		Log:      log,
		Registry: ingest.NewRegistry(ingest.GitHubAdapter{}, ingest.StripeAdapter{}, ingest.SWHAdapter{}, ingest.GenericAdapter{}),
		BaseURL:  "https://hooks.example.com",
		Logger:   noopLogger(),
	})
	if opts.Version == "" {
		opts.Version = "test"
	}
	// Quiet by default: the auth middleware logs rejections through the
	// server logger, and tests exercise rejection paths on purpose.
	if opts.Logger == nil {
		opts.Logger = noopLogger()
	}
	srv := New(opts)

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, st, log, srv
}

func noopLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

// registerAndConnect registers an account directly in the store and
// connects an MCP client with its token.
func registerAndConnect(ctx context.Context, t *testing.T, ts *httptest.Server, st *store.Store, name string) (*mcp.ClientSession, string) {
	t.Helper()
	acct, err := st.CreateAccount(ctx, name)
	if err != nil {
		t.Fatalf("account: %v", err)
	}
	_, token, err := st.CreateToken(ctx, acct.ID, "default")
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	return connect(ctx, t, ts, token), token
}

func connect(ctx context.Context, t *testing.T, ts *httptest.Server, token string) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "notimux-test", Version: "0"}, nil)
	tp := &mcp.StreamableClientTransport{
		Endpoint: ts.URL + "/mcp",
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

func callTool(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) map[string]any {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if res.IsError {
		t.Fatalf("%s returned a tool error: %+v", name, res.Content)
	}
	out, ok := res.StructuredContent.(map[string]any)
	if !ok {
		t.Fatalf("%s: no structured content: %+v", name, res.Content)
	}
	return out
}

func TestMCPToolsOverHTTP(t *testing.T) {
	ctx := context.Background()
	ts, st, _, _ := newTestStack(t, Options{})
	cs, _ := registerAndConnect(ctx, t, ts, st, "ci-bot")

	// All nine tools are listed.
	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("list tools: %v", err)
	}
	want := map[string]bool{
		"create_stream": false, "list_streams": false, "get_stream": false,
		"set_stream_secret": false, "rotate_secret": false,
		"delete_stream": false, "whoami": false,
		"list_subscriptions": false, "delete_subscription": false,
	}
	for _, tool := range tools.Tools {
		if _, ok := want[tool.Name]; ok {
			want[tool.Name] = true
		}
	}
	for name, seen := range want {
		if !seen {
			t.Fatalf("tool %q missing from tools/list", name)
		}
	}

	// whoami reports the account.
	me := callTool(t, cs, "whoami", nil)
	if me["name"] != "ci-bot" {
		t.Fatalf("whoami: %v", me)
	}

	// create_stream returns URL + secret + policy.
	created := callTool(t, cs, "create_stream", map[string]any{"name": "my hooks", "source": "github"})
	streamID, _ := created["stream_id"].(string)
	if streamID == "" {
		t.Fatalf("create_stream: %v", created)
	}
	if url, _ := created["webhook_url"].(string); !strings.HasPrefix(url, "https://hooks.example.com/hooks/") {
		t.Fatalf("webhook_url: %v", created["webhook_url"])
	}
	secret, _ := created["secret"].(string)
	if secret == "" {
		t.Fatalf("create_stream returned no secret: %v", created)
	}

	// get_stream shows status without the secret.
	got := callTool(t, cs, "get_stream", map[string]any{"stream_id": streamID})
	blob, _ := json.Marshal(got)
	if strings.Contains(string(blob), secret) {
		t.Fatal("get_stream leaked the secret")
	}

	// rotate_secret mints a new one.
	rotated := callTool(t, cs, "rotate_secret", map[string]any{"stream_id": streamID})
	if s, _ := rotated["secret"].(string); s == "" || s == secret {
		t.Fatalf("rotate_secret: %v", rotated)
	}

	// Stripe: create, then set_stream_secret with the provider's key.
	stripe := callTool(t, cs, "create_stream", map[string]any{"name": "pay", "source": "stripe"})
	stripeID, _ := stripe["stream_id"].(string)
	if s, _ := stripe["secret"].(string); s != "" {
		t.Fatal("stripe create should return no secret")
	}
	callTool(t, cs, "set_stream_secret", map[string]any{"stream_id": stripeID, "secret": "whsec_stripe_key"})
	// github rejects set_stream_secret (adapter contract).
	if res, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "set_stream_secret",
		Arguments: map[string]any{"stream_id": streamID, "secret": "nope"},
	}); err != nil || !res.IsError {
		t.Fatalf("github set_stream_secret should fail: err=%v res=%+v", err, res)
	}

	// list_streams shows both streams.
	listed := callTool(t, cs, "list_streams", nil)
	streamsList, _ := listed["streams"].([]any)
	if len(streamsList) != 2 {
		t.Fatalf("list_streams: %v", listed)
	}

	// Ownership: another account cannot see the first one's streams.
	other, _ := registerAndConnect(ctx, t, ts, st, "other-bot")
	if res, err := other.CallTool(ctx, &mcp.CallToolParams{
		Name:      "get_stream",
		Arguments: map[string]any{"stream_id": streamID},
	}); err != nil || !res.IsError {
		t.Fatalf("foreign get_stream should fail: err=%v res=%+v", err, res)
	}

	// delete_stream, then it is gone.
	callTool(t, cs, "delete_stream", map[string]any{"stream_id": streamID})
	if res, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "get_stream",
		Arguments: map[string]any{"stream_id": streamID},
	}); err != nil || !res.IsError {
		t.Fatalf("get_stream after delete should fail: err=%v res=%+v", err, res)
	}
}

func TestSetStreamSecretArmingOverMCP(t *testing.T) {
	ctx := context.Background()
	ts, st, log, _ := newTestStack(t, Options{})
	cs, _ := registerAndConnect(ctx, t, ts, st, "generic-bot")

	created := callTool(t, cs, "create_stream", map[string]any{"name": "catch-all", "source": "generic"})
	streamID, _ := created["stream_id"].(string)
	if streamID == "" || created["secret"] == "" {
		t.Fatalf("create_stream: %v", created)
	}

	// An omitted secret is an error and does not disarm the stream.
	if res, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "set_stream_secret",
		Arguments: map[string]any{"stream_id": streamID},
	}); err != nil || !res.IsError {
		t.Fatalf("omitted secret should fail: err=%v res=%+v", err, res)
	}
	if blob, _ := json.Marshal(callTool(t, cs, "get_stream", map[string]any{"stream_id": streamID})); !strings.Contains(string(blob), `"token_required":true`) {
		t.Fatalf("omitted secret disarmed the stream: %s", blob)
	}

	// The flag has to cross the tool boundary. A forgotten copy in the
	// handler would leave this POST rejected.
	callTool(t, cs, "set_stream_secret", map[string]any{
		"stream_id":              streamID,
		"accept_unauthenticated": true,
	})
	blob, _ := json.Marshal(callTool(t, cs, "get_stream", map[string]any{"stream_id": streamID}))
	if !strings.Contains(string(blob), `"unauthenticated":true`) || !strings.Contains(string(blob), `"token_required":false`) {
		t.Fatalf("opt-in did not land: %s", blob)
	}

	hooks := ingest.NewHandler(ingest.HandlerOptions{
		Store:        st,
		Log:          log,
		Registry:     ingest.NewRegistry(ingest.GenericAdapter{}),
		MaxBodyBytes: 1 << 20,
	})
	r := httptest.NewRequest(http.MethodPost, "/hooks/"+streamID, strings.NewReader(`{"ok":true}`))
	w := httptest.NewRecorder()
	hooks.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("unauthenticated POST after opt-in: status %d body %s", w.Code, w.Body.String())
	}
}

// TestGenericQueryTokenOptInOverMCP pins issue #19's owner surface: the
// query transport is off by default, arms only through an explicit
// set_stream_secret flag, survives a plain secret change, and disarms
// by an explicit false. The handler half answers accordingly.
func TestGenericQueryTokenOptInOverMCP(t *testing.T) {
	ctx := context.Background()
	ts, st, log, _ := newTestStack(t, Options{})
	cs, _ := registerAndConnect(ctx, t, ts, st, "query-bot")

	created := callTool(t, cs, "create_stream", map[string]any{"name": "catch-all", "source": "generic"})
	streamID, _ := created["stream_id"].(string)
	secret, _ := created["secret"].(string)
	if streamID == "" || secret == "" {
		t.Fatalf("create_stream: %v", created)
	}

	hooks := ingest.NewHandler(ingest.HandlerOptions{
		Store:        st,
		Log:          log,
		Registry:     ingest.NewRegistry(ingest.GenericAdapter{}),
		MaxBodyBytes: 1 << 20,
	})
	post := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"ok":true}`))
		w := httptest.NewRecorder()
		hooks.ServeHTTP(w, r)
		return w
	}
	postHeader := func(token string, query string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/hooks/"+streamID+query, strings.NewReader(`{"ok":true}`))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		hooks.ServeHTTP(w, r)
		return w
	}

	// Off by default: the query form answers like any wrong
	// credential, while the header works. The minted secret is base64,
	// so the query is form-encoded — its rejection means the transport
	// is off, not that the token was mangled in transit.
	if w := post("/hooks/" + streamID + "?" + url.Values{"token": {secret}}.Encode()); w.Code != http.StatusUnauthorized {
		t.Fatalf("query token on a default stream: status %d", w.Code)
	}
	if w := postHeader(secret, ""); w.Code != http.StatusOK {
		t.Fatalf("header token on a default stream: status %d", w.Code)
	}

	// The flag has to cross the tool boundary (issue #19): a forgotten
	// copy in the handler would leave the arm below a silent no-op.
	callTool(t, cs, "set_stream_secret", map[string]any{
		"stream_id":         streamID,
		"secret":            "tok-query",
		"allow_query_token": true,
	})
	if w := post("/hooks/" + streamID + "?token=tok-query"); w.Code != http.StatusOK {
		t.Fatalf("query token on an armed stream: status %d body %s", w.Code, w.Body.String())
	}

	// A plain secret change must keep the transport armed — the
	// sticky-state rule (a config rebuilt from the request alone would
	// silently turn it back off).
	callTool(t, cs, "set_stream_secret", map[string]any{
		"stream_id": streamID,
		"secret":    "tok-query2",
	})
	if w := post("/hooks/" + streamID + "?token=tok-query2"); w.Code != http.StatusOK {
		t.Fatalf("plain secret change disarmed the query transport: status %d", w.Code)
	}

	// A junk query never defeats a good header, armed or not.
	if w := postHeader("tok-query2", "?token=tok-wrong"); w.Code != http.StatusOK {
		t.Fatalf("a wrong query token defeated a good header: status %d", w.Code)
	}

	// An explicit false disarms it; the header keeps working.
	callTool(t, cs, "set_stream_secret", map[string]any{
		"stream_id":         streamID,
		"secret":            "tok-header",
		"allow_query_token": false,
	})
	if w := post("/hooks/" + streamID + "?token=tok-header"); w.Code != http.StatusUnauthorized {
		t.Fatalf("query token after an explicit disarm: status %d", w.Code)
	}
	if w := postHeader("tok-header", ""); w.Code != http.StatusOK {
		t.Fatalf("header token after disarm: status %d", w.Code)
	}

	// The flag never combines with accept_unauthenticated.
	if res, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name: "set_stream_secret",
		Arguments: map[string]any{
			"stream_id":              streamID,
			"accept_unauthenticated": true,
			"allow_query_token":      true,
		},
	}); err != nil || !res.IsError {
		t.Fatalf("flag and accept_unauthenticated together should fail: err=%v res=%+v", err, res)
	}
}

func TestPrincipalPaths(t *testing.T) {
	// Every principal path is fail-closed: the context the middleware
	// injects, the Extra.Header fallback, and neither. (External review of
	// M2: make it impossible to call tools without a validated principal
	// — provably, not by assertion.)
	ctx := context.Background()
	_, st, _, _ := newTestStack(t, Options{})
	acct, err := st.CreateAccount(ctx, "principal-probe")
	if err != nil {
		t.Fatalf("account: %v", err)
	}
	_, token, err := st.CreateToken(ctx, acct.ID, "default")
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	s := &Server{opts: Options{Store: st}}

	// Path 1: middleware-injected context principal — used directly.
	injected := auth.WithPrincipal(ctx, core.Principal{Account: acct})
	got, err := s.principal(injected, nil)
	if err != nil || got.ID != acct.ID {
		t.Fatalf("ctx path: %v, %v", got, err)
	}

	// Path 2: header fallback — resolves a valid token from Extra.Header.
	extra := &mcp.RequestExtra{Header: http.Header{}}
	extra.Header.Set("Authorization", "Bearer "+token)
	got, err = s.principal(ctx, extra)
	if err != nil || got.ID != acct.ID {
		t.Fatalf("header path: %v, %v", got, err)
	}

	// Path 3: garbage header — fail closed.
	extra.Header.Set("Authorization", "Bearer ntmx_garbage")
	if _, err := s.principal(ctx, extra); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("garbage header: want ErrUnauthorized, got %v", err)
	}

	// Path 4: neither context nor header — fail closed.
	if _, err := s.principal(ctx, nil); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("no credentials: want ErrUnauthorized, got %v", err)
	}
}

func TestMCPRequiresAuth(t *testing.T) {
	ctx := context.Background()
	ts, st, _, _ := newTestStack(t, Options{})
	acct, err := st.CreateAccount(ctx, "ghost")
	if err != nil {
		t.Fatalf("account: %v", err)
	}
	_, token, err := st.CreateToken(ctx, acct.ID, "default")
	if err != nil {
		t.Fatalf("token: %v", err)
	}

	// No token: the auth middleware rejects the handshake.
	client := mcp.NewClient(&mcp.Implementation{Name: "no-auth", Version: "0"}, nil)
	tp := &mcp.StreamableClientTransport{Endpoint: ts.URL + "/mcp"}
	if _, err := client.Connect(ctx, tp, nil); err == nil {
		t.Fatal("connect without a token should fail")
	}

	// A garbage token fails too.
	tp = &mcp.StreamableClientTransport{Endpoint: ts.URL + "/mcp", HTTPClient: &http.Client{
		Transport: &bearerTransport{token: "ntmx_garbage", base: http.DefaultTransport},
	}}
	if _, err := client.Connect(ctx, tp, nil); err == nil {
		t.Fatal("connect with a garbage token should fail")
	}

	// A valid token connects.
	connect(ctx, t, ts, token)
}

func TestEventsAdvertisementOff(t *testing.T) {
	// M2: the extension is NOT advertised — it activates with
	// events/list + events/poll in M4 (ROADMAP §6). Tools-only is honest
	// capability reporting.
	ctx := context.Background()
	ts, st, _, _ := newTestStack(t, Options{})
	cs, _ := registerAndConnect(ctx, t, ts, st, "caps")

	res, err := cs.ListTools(ctx, nil)
	if err != nil || len(res.Tools) != 9 {
		t.Fatalf("tools/list: %v, %d tools", err, len(res.Tools))
	}
	// The events extension key must not appear in capabilities; check via
	// a raw discover result if exposed, else settle for tools presence.
	if init := cs.InitializeResult(); init != nil {
		blob, _ := json.Marshal(init.Capabilities)
		if strings.Contains(string(blob), "io.modelcontextprotocol/events") {
			t.Fatalf("events advertised early: %s", blob)
		}
	}
}

func TestEventsAdvertisementOn(t *testing.T) {
	// The M4 flip, proven now: with AdvertiseEvents, the Final-form
	// extension key and the draft-era top-level key both appear.
	ctx := context.Background()
	ts, st, _, _ := newTestStack(t, Options{AdvertiseEvents: true})
	cs, _ := registerAndConnect(ctx, t, ts, st, "caps")

	init := cs.InitializeResult()
	if init == nil {
		t.Fatal("no initialize result")
	}
	blob, _ := json.Marshal(init.Capabilities)
	for _, want := range []string{
		`"io.modelcontextprotocol/events"`,
		`"events"`,
	} {
		if !strings.Contains(string(blob), want) {
			t.Fatalf("capabilities missing %s: %s", want, blob)
		}
	}
}
