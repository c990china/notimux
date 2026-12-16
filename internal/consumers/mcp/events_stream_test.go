package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// pushSSEClient hand-drives the Streamable HTTP transport for
// events/stream: the modern server/discover handshake, then a long-lived
// POST whose SSE frames are read directly. The SDK client cannot
// receive events notifications (its client-side handlers are drops, per
// the fork charter), so push is asserted at the wire.
type pushSSEClient struct {
	t        *testing.T
	base     string
	client   *http.Client
	nextID   int64
	protocol string
}

func newPushSSEClient(t *testing.T, base, token string) *pushSSEClient {
	return &pushSSEClient{
		t:        t,
		base:     base,
		client:   &http.Client{Transport: &bearerTransport{token: token, base: http.DefaultTransport}},
		protocol: "2026-07-28",
	}
}

func (c *pushSSEClient) post(body any, extra ...string) *http.Response {
	c.t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		c.t.Fatalf("marshal: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, c.base, bytes.NewReader(data))
	if err != nil {
		c.t.Fatalf("request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Protocol-Version", c.protocol)
	for i := 0; i+1 < len(extra); i += 2 {
		req.Header.Set(extra[i], extra[i+1])
	}
	resp, err := c.client.Do(req)
	if err != nil {
		c.t.Fatalf("post: %v", err)
	}
	return resp
}

// discover performs the SEP-2575 handshake: server/discover, with the
// per-request _meta the modern protocol requires. Stateless — no
// session id.
func (c *pushSSEClient) discover(ctx context.Context) {
	c.t.Helper()
	c.nextID = 1
	body := map[string]any{
		"jsonrpc": "2.0",
		"id":      c.nextID,
		"method":  "server/discover",
		"params": map[string]any{
			"_meta": map[string]any{
				"io.modelcontextprotocol/protocolVersion":    c.protocol,
				"io.modelcontextprotocol/clientInfo":         map[string]any{"name": "push-test", "version": "0"},
				"io.modelcontextprotocol/clientCapabilities": map[string]any{},
			},
		},
	}
	resp := c.post(body, "Mcp-Method", "server/discover")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(resp.Body)
		c.t.Fatalf("discover status = %d, body: %s", resp.StatusCode, data)
	}
	msg := c.readAll(resp.Body)
	res, ok := msg["result"].(map[string]any)
	if !ok {
		c.t.Fatalf("discover response: %v", msg)
	}
	supported, _ := res["supportedVersions"].([]any)
	found := false
	for _, v := range supported {
		if v == c.protocol {
			found = true
		}
	}
	if !found {
		c.t.Fatalf("server does not negotiate %s: %v", c.protocol, supported)
	}
}

// streamParams builds an events/stream params map with the _meta the
// modern protocol requires on every request.
func streamParams(name, stream, cursor string, heartbeatMs int64) map[string]any {
	params := map[string]any{
		"name":      name,
		"arguments": map[string]any{"stream": stream},
		"_meta": map[string]any{
			"io.modelcontextprotocol/protocolVersion":    "2026-07-28",
			"io.modelcontextprotocol/clientCapabilities": map[string]any{},
		},
	}
	if cursor != "" {
		params["cursor"] = cursor
	}
	if heartbeatMs > 0 {
		params["heartbeatMs"] = heartbeatMs
	}
	return params
}

// stream opens events/stream and returns the raw SSE response.
func (c *pushSSEClient) stream(ctx context.Context, params map[string]any) *http.Response {
	c.t.Helper()
	c.nextID++
	body := map[string]any{
		"jsonrpc": "2.0",
		"id":      c.nextID,
		"method":  eventsMethodStream,
		"params":  params,
	}
	resp := c.post(body, "Mcp-Method", eventsMethodStream)
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		c.t.Fatalf("events/stream status = %d, body: %s", resp.StatusCode, data)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		c.t.Fatalf("events/stream content type = %q, want SSE", ct)
	}
	return resp
}

// readFrame reads the next data: frame (skipping event:/comment lines).
func (c *pushSSEClient) readFrame(r *bufio.Reader) map[string]any {
	c.t.Helper()
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			c.t.Fatalf("read SSE: %v", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" || strings.HasPrefix(line, ":") || strings.HasPrefix(line, "event:") {
			continue
		}
		data, ok := strings.CutPrefix(line, "data:")
		if !ok {
			c.t.Fatalf("unexpected SSE line %q", line)
		}
		var msg map[string]any
		if err := json.Unmarshal([]byte(strings.TrimSpace(data)), &msg); err != nil {
			c.t.Fatalf("bad frame %q: %v", data, err)
		}
		return msg
	}
}

// readAll reads the full body and returns the first JSON-RPC message in
// it (plain JSON or SSE).
func (c *pushSSEClient) readAll(r io.Reader) map[string]any {
	c.t.Helper()
	data, err := io.ReadAll(r)
	if err != nil {
		c.t.Fatalf("read body: %v", err)
	}
	var msg map[string]any
	for _, line := range strings.Split(string(data), "\n") {
		if d, ok := strings.CutPrefix(strings.TrimRight(line, "\r"), "data:"); ok {
			if err := json.Unmarshal([]byte(strings.TrimSpace(d)), &msg); err == nil && len(msg) > 0 {
				return msg
			}
		}
	}
	if err := json.Unmarshal(data, &msg); err != nil {
		c.t.Fatalf("bad message %q: %v", data, err)
	}
	return msg
}

func frameMethod(msg map[string]any) string {
	m, _ := msg["method"].(string)
	return m
}

func frameParams(t *testing.T, msg map[string]any) map[string]any {
	t.Helper()
	params, ok := msg["params"].(map[string]any)
	if !ok {
		t.Fatalf("frame has no params: %v", msg)
	}
	return params
}

func frameMetaOf(t *testing.T, params map[string]any) map[string]any {
	t.Helper()
	meta, _ := params["_meta"].(map[string]any)
	return meta
}

// assertActive checks an active frame's shape and returns its params.
func assertActive(t *testing.T, msg map[string]any, wantTruncated bool, wantHeartbeat int64, wantSubID int64) map[string]any {
	t.Helper()
	if frameMethod(msg) != notificationActive {
		t.Fatalf("frame = %v, want %s", msg, notificationActive)
	}
	p := frameParams(t, msg)
	if tr, _ := p["truncated"].(bool); tr != wantTruncated {
		t.Fatalf("active truncated = %v, want %v", tr, wantTruncated)
	}
	if hb, _ := p["heartbeatMs"].(float64); int64(hb) != wantHeartbeat {
		t.Fatalf("active heartbeatMs = %v, want %d", p["heartbeatMs"], wantHeartbeat)
	}
	if id, _ := frameMetaOf(t, p)["io.modelcontextprotocol/subscriptionId"].(float64); int64(id) != wantSubID {
		t.Fatalf("active _meta.subscriptionId = %v, want %d", frameMetaOf(t, p), wantSubID)
	}
	return p
}

// assertEvent checks an event frame and returns its params.
func assertEvent(t *testing.T, msg map[string]any, wantEventID string, wantSubID int64) map[string]any {
	t.Helper()
	if frameMethod(msg) != notificationEvent {
		t.Fatalf("frame = %v, want %s", msg, notificationEvent)
	}
	p := frameParams(t, msg)
	if id, _ := p["eventId"].(string); id != wantEventID {
		t.Fatalf("event eventId = %v, want %q", p["eventId"], wantEventID)
	}
	if id, _ := frameMetaOf(t, p)["io.modelcontextprotocol/subscriptionId"].(float64); int64(id) != wantSubID {
		t.Fatalf("event _meta.subscriptionId = %v", frameMetaOf(t, p))
	}
	return p
}

func TestEventsStreamLifecycleOverSSE(t *testing.T) {
	// The full push story over the wire: bootstrap (start from now), a
	// live delivery, a heartbeat carrying cursor advancement, revocation
	// (stream deletion) → terminated, and the graceful final frame.
	ctx := context.Background()
	ts, st, log, _ := newTestStack(t, Options{AdvertiseEvents: true})
	acct, streamID, token := streamWithSource(t, st, "github")
	client := newPushSSEClient(t, ts.URL+"/mcp", token)
	client.discover(ctx)

	resp := client.stream(ctx, streamParams("github.webhook", streamID, "", 1000))
	defer resp.Body.Close()
	reader := bufio.NewReader(resp.Body)
	const subID = int64(2)

	// Bootstrap: start from now, nothing delivered, granted 1s.
	active := client.readFrame(reader)
	ap := assertActive(t, active, false, 1000, subID)
	bootstrapCursor, _ := ap["cursor"].(string)
	if bootstrapCursor == "" {
		t.Fatal("active cursor missing")
	}

	// Live delivery lands mid-stream.
	appendEnvelope(t, log, streamID, "evt_live1", time.Now().UTC())
	env := assertEvent(t, client.readFrame(reader), "evt_live1", subID)
	if body, ok := env["data"].(map[string]any); !ok || body["body"] == nil {
		t.Fatalf("event data: %v", env["data"])
	}

	// Quiet period: the heartbeat arrives within ~2× the grant and
	// carries the position checked up to.
	deadline := time.Now().Add(4 * time.Second)
	var heartbeat map[string]any
	for time.Now().Before(deadline) {
		msg := client.readFrame(reader)
		if frameMethod(msg) == notificationHeartbeat {
			heartbeat = msg
			break
		}
		t.Fatalf("expected heartbeat, got %v", frameMethod(msg))
	}
	hp := frameParams(t, heartbeat)
	if cursor, _ := hp["cursor"].(string); cursor == "" {
		t.Fatalf("heartbeat cursor missing: %v", hp)
	}

	// Revocation: delete the stream; the next delivery re-check ends the
	// subscription with terminated, then the final frame closes it.
	if err := st.DeleteStream(ctx, acct.ID, streamID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	deadline = time.Now().Add(5 * time.Second)
	var terminated map[string]any
	for time.Now().Before(deadline) {
		msg := client.readFrame(reader)
		if frameMethod(msg) == notificationTerminated {
			terminated = msg
			break
		}
	}
	tp := frameParams(t, terminated)
	errObj, ok := tp["error"].(map[string]any)
	if !ok || errObj["code"] != float64(codeForbidden) {
		t.Fatalf("terminated error: %v", tp["error"])
	}

	// The graceful final frame: resultType complete, subscription id.
	final := client.readFrame(reader)
	res, ok := final["result"].(map[string]any)
	if !ok {
		t.Fatalf("final frame is not a result: %v", final)
	}
	if final["id"] != float64(subID) {
		t.Fatalf("final id = %v", final["id"])
	}
	if res["resultType"] != "complete" {
		t.Fatalf("final resultType = %v", res)
	}
	if id, _ := frameMetaOf(t, res)["io.modelcontextprotocol/subscriptionId"].(float64); int64(id) != subID {
		t.Fatalf("final _meta.subscriptionId = %v", frameMetaOf(t, res))
	}
}

func TestEventsStreamTokenRevoke(t *testing.T) {
	ctx := context.Background()
	ts, st, log, _ := newTestStack(t, Options{AdvertiseEvents: true})
	acct, streamID, tokenA := streamWithSource(t, st, "github")
	toks, err := st.ListTokens(ctx, acct.ID)
	if err != nil || len(toks) != 1 {
		t.Fatalf("tokens: %+v, %v", toks, err)
	}
	_, tokenB, err := st.CreateToken(ctx, acct.ID, "other")
	if err != nil {
		t.Fatalf("token b: %v", err)
	}

	clientA := newPushSSEClient(t, ts.URL+"/mcp", tokenA)
	clientA.discover(ctx)
	respA := clientA.stream(ctx, streamParams("github.webhook", streamID, "", 1000))
	defer respA.Body.Close()
	readerA := bufio.NewReader(respA.Body)
	assertActive(t, clientA.readFrame(readerA), false, 1000, 2)

	clientB := newPushSSEClient(t, ts.URL+"/mcp", tokenB)
	clientB.discover(ctx)
	respB := clientB.stream(ctx, streamParams("github.webhook", streamID, "", 1000))
	defer respB.Body.Close()
	readerB := bufio.NewReader(respB.Body)
	assertActive(t, clientB.readFrame(readerB), false, 1000, 2)

	if _, err := st.RevokeToken(ctx, acct.ID, toks[0].ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	var terminated map[string]any
	for time.Now().Before(deadline) {
		msg := clientA.readFrame(readerA)
		if frameMethod(msg) == notificationTerminated {
			terminated = msg
			break
		}
	}
	if terminated == nil {
		t.Fatal("revoked token's stream did not terminate")
	}
	tp := frameParams(t, terminated)
	errObj, ok := tp["error"].(map[string]any)
	if !ok || errObj["code"] != float64(codeForbidden) {
		t.Fatalf("terminated error: %v", tp["error"])
	}
	raw, _ := json.Marshal(terminated)
	if strings.Contains(string(raw), toks[0].ID) {
		t.Fatalf("terminated frame names the token: %s", raw)
	}

	// A new request with the revoked token is rejected before a stream opens.
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tokenA)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked token request: status %d, want 401", resp.StatusCode)
	}

	// B's stream on the same account stays up and still receives.
	appendEnvelope(t, log, streamID, "evt_b_live", time.Now().UTC())
	deadline = time.Now().Add(5 * time.Second)
	var gotB bool
	for time.Now().Before(deadline) {
		msg := clientB.readFrame(readerB)
		switch frameMethod(msg) {
		case notificationEvent:
			assertEvent(t, msg, "evt_b_live", 2)
			gotB = true
		case notificationTerminated:
			t.Fatal("other token's stream terminated")
		}
		if gotB {
			break
		}
	}
	if !gotB {
		t.Fatal("other token's stream did not receive the event")
	}
}

func TestEventsStreamTokenLookupErrorDoesNotTerminate(t *testing.T) {
	ctx := context.Background()
	ts, st, log, srv := newTestStack(t, Options{AdvertiseEvents: true})
	_, streamID, token := streamWithSource(t, st, "github")
	srv.tokenRevoked = func(context.Context, string) (bool, error) {
		return false, errors.New("sqlite busy")
	}

	client := newPushSSEClient(t, ts.URL+"/mcp", token)
	client.discover(ctx)
	resp := client.stream(ctx, streamParams("github.webhook", streamID, "", 1000))
	defer resp.Body.Close()
	reader := bufio.NewReader(resp.Body)
	assertActive(t, client.readFrame(reader), false, 1000, 2)

	appendEnvelope(t, log, streamID, "evt_busy", time.Now().UTC())
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		msg := client.readFrame(reader)
		switch frameMethod(msg) {
		case notificationEvent:
			assertEvent(t, msg, "evt_busy", 2)
			return
		case notificationTerminated:
			t.Fatal("lookup error terminated the stream")
		}
	}
	t.Fatal("event did not arrive while the token lookup was failing")
}

func TestEventsStreamReplayAndTruncation(t *testing.T) {
	ctx := context.Background()
	ts, st, log, _ := newTestStack(t, Options{AdvertiseEvents: true})
	_, streamID, token := streamWithSource(t, st, "github")
	client := newPushSSEClient(t, ts.URL+"/mcp", token)
	client.discover(ctx)

	base := time.Now().UTC()
	appendEnvelope(t, log, streamID, "evt_1", base)
	appendEnvelope(t, log, streamID, "evt_2", base.Add(time.Second))
	appendEnvelope(t, log, streamID, "evt_3", base.Add(2*time.Second))

	// Retention evicted the first two: an explicit cursor before them
	// replays from the oldest retained, with truncated: true. A 1s
	// heartbeat keeps the abandoned-handler teardown fast: the handler
	// notices the closed connection when its heartbeat write fails.
	log.DropBefore(streamID, 3)

	resp := client.stream(ctx, streamParams("github.webhook", streamID, encodePollCursor(streamID, 0), 1000))
	defer resp.Body.Close()
	reader := bufio.NewReader(resp.Body)

	active := client.readFrame(reader)
	assertActive(t, active, true, 1000, 2)
	env := assertEvent(t, client.readFrame(reader), "evt_3", 2)
	if cursor, _ := env["cursor"].(string); cursor == "" {
		t.Fatal("event cursor missing")
	}

	// Close the stream (client abort): the server releases the
	// subscription silently — no frame expected, just a clean end.
	resp.Body.Close()

	// Full replay without eviction: explicit cursor 0 delivers all.
	_, streamID2, token2 := streamWithSource(t, st, "github")
	base2 := time.Now().UTC()
	appendEnvelope(t, log, streamID2, "evt_a", base2)
	appendEnvelope(t, log, streamID2, "evt_b", base2.Add(time.Second))
	c2 := newPushSSEClient(t, ts.URL+"/mcp", token2)
	c2.discover(ctx)
	resp2 := c2.stream(ctx, streamParams("github.webhook", streamID2, encodePollCursor(streamID2, 0), 1000))
	defer resp2.Body.Close()
	r2 := bufio.NewReader(resp2.Body)
	assertActive(t, c2.readFrame(r2), false, 1000, 2)
	assertEvent(t, c2.readFrame(r2), "evt_a", 2)
	assertEvent(t, c2.readFrame(r2), "evt_b", 2)
	resp2.Body.Close()
}

func TestEventsStreamAuthzErrors(t *testing.T) {
	ctx := context.Background()
	ts, st, _, _ := newTestStack(t, Options{AdvertiseEvents: true})
	_, streamID, token := streamWithSource(t, st, "github")
	client := newPushSSEClient(t, ts.URL+"/mcp", token)
	client.discover(ctx)

	// Errors before the stream opens answer the request with a
	// JSON-RPC error (delivered as the SSE response's first frame).
	resp := client.stream(ctx, streamParams("github.webhook", "strm_foreign", "", 1000))
	defer resp.Body.Close()
	reader := bufio.NewReader(resp.Body)
	errFrame := client.readFrame(reader)
	errObj, ok := errFrame["error"].(map[string]any)
	if !ok {
		t.Fatalf("expected a JSON-RPC error frame, got %v", errFrame)
	}
	if errObj["code"] != float64(codeForbidden) {
		t.Fatalf("error code = %v, want %d", errObj["code"], codeForbidden)
	}
	if errFrame["id"] != float64(client.nextID) {
		t.Fatalf("error id = %v, want %d", errFrame["id"], client.nextID)
	}

	// Unknown event name → NotFound with kind "event".
	resp = client.stream(ctx, streamParams("nope.webhook", streamID, "", 1000))
	defer resp.Body.Close()
	errFrame = client.readFrame(bufio.NewReader(resp.Body))
	errObj, _ = errFrame["error"].(map[string]any)
	if errObj == nil || errObj["code"] != float64(codeNotFound) {
		t.Fatalf("unknown event: %v", errFrame)
	}
}
