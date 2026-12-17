package mcp

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/typograph/notimux/internal/bus"
	"github.com/typograph/notimux/internal/core"
	"github.com/typograph/notimux/internal/delivery"
	"github.com/typograph/notimux/internal/ingest"
	"github.com/typograph/notimux/internal/store"
	"github.com/typograph/notimux/internal/streams"
)

// TestWebhookEngineOverJetStream is the M6 acceptance test in the
// literal sense: the delivery engine driving real JetStream durable
// pull consumers (ROADMAP.md §4, §11 M6) — not the memtest twin. The
// retry observed by the receiver is the broker's NakWithDelay
// redelivery, counted through the consumer's NumDelivered.
func TestWebhookEngineOverJetStream(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	b, err := bus.RunEmbedded(t.TempDir()+"/js", bus.Config{
		RetentionAge:      time.Hour,
		RetentionMaxBytes: 1 << 20,
	})
	if err != nil {
		t.Fatalf("embedded bus: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })

	st, err := store.OpenSQLite(ctx, t.TempDir()+"/test.db")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	srv := New(Options{
		Store: st,
		Log:   b,
		Streams: streams.New(streams.Options{
			Store:    st,
			Log:      b,
			Registry: ingest.NewRegistry(ingest.GitHubAdapter{}, ingest.StripeAdapter{}, ingest.SWHAdapter{}, ingest.GenericAdapter{}),
			BaseURL:  "https://hooks.example.com",
			Logger:   noopLogger(),
		}),
		Version:             "test",
		Logger:              noopLogger(),
		AdvertiseEvents:     true,
		Queue:               b,
		WebhookAllowPrivate: true,
		WebhookTLS:          &tls.Config{InsecureSkipVerify: true},
		DeliveryTick:        10 * time.Millisecond,
		DeliveryRetryBackoff: func(int64) time.Duration {
			return 50 * time.Millisecond
		},
	})
	srv.StartDeliveryEngine(ctx)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	recv := newDeliveryReceiver()
	recv.failPolicy = func(id string, attempt int) int {
		if id == "evt_jet" && attempt == 1 {
			return http.StatusInternalServerError
		}
		return http.StatusOK
	}
	rs := httptest.NewTLSServer(recv)
	t.Cleanup(rs.Close)

	secretString := testWhsec(t)
	acct, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)
	res := mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, secretString, nil)
	if !res.DeliveryStatus.Active {
		t.Fatalf("subscription not active: %+v", res.DeliveryStatus)
	}

	// The durable append the production path uses (ingest handler →
	// core.Log → JetStream).
	env := &core.Envelope{
		StreamID:   streamID,
		EventID:    "evt_jet",
		ReceivedAt: time.Now().UTC(),
		Blob:       []byte(`{"n":"jet"}`),
		Meta:       map[string]string{"X-Github-Event": "push"},
	}
	if err := b.Append(ctx, env); err != nil {
		t.Fatalf("append: %v", err)
	}

	waitFor(t, 10*time.Second, "delivery through the broker's retry", func() bool {
		return recv.attemptsFor("evt_jet") == 2
	})

	posts := recv.eventPosts()
	if len(posts) != 2 || posts[0].Status != http.StatusInternalServerError || posts[1].Status != http.StatusOK {
		t.Fatalf("posts = %+v", posts)
	}
	var body eventBody
	if err := json.Unmarshal(posts[1].Body, &body); err != nil || body.EventID != "evt_jet" || body.Name != "github.webhook" {
		t.Fatalf("delivery body: %v %s", err, posts[1].Body)
	}
	secret, err := delivery.DecodeSecret(secretString)
	if err != nil {
		t.Fatalf("decode secret: %v", err)
	}
	verifyPostSig(t, secret, posts[0])
	verifyPostSig(t, secret, posts[1])

	// #9 over the real broker: every body carries the consumer's ack
	// floor (the per-batch Info read under bus.Watermark), which the
	// failed attempt held at 0 — never the event's own position 1.
	// Persisting either cursor and resuming cannot skip evt_jet.
	for i, p := range posts {
		var b eventBody
		if err := json.Unmarshal(p.Body, &b); err != nil {
			t.Fatalf("post %d body: %v", i, err)
		}
		if seq, derr := decodePollCursor(b.Cursor, streamID); derr != nil || seq != 0 {
			t.Fatalf("post %d cursor = seq %d (%v), want 0 — the broker's ack floor", i, seq, derr)
		}
	}
	_ = acct
}

// TestWebhookReplayFromCursorOverJetStream runs #9's restart loop
// against the real broker: the replay grant provisions its durable
// consumer at the client's persisted cursor (DeliverByStartSequence
// over a non-empty tail — a provisioning shape the null-cursor path
// never exercises), the retained window replays through JetStream, and
// the replayed bodies carry the broker's own advancing AckFloor.
func TestWebhookReplayFromCursorOverJetStream(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	b, err := bus.RunEmbedded(t.TempDir()+"/js", bus.Config{
		RetentionAge:      time.Hour,
		RetentionMaxBytes: 1 << 20,
	})
	if err != nil {
		t.Fatalf("embedded bus: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })

	st, err := store.OpenSQLite(ctx, t.TempDir()+"/test.db")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	srv := New(Options{
		Store: st,
		Log:   b,
		Streams: streams.New(streams.Options{
			Store:    st,
			Log:      b,
			Registry: ingest.NewRegistry(ingest.GitHubAdapter{}, ingest.StripeAdapter{}, ingest.SWHAdapter{}, ingest.GenericAdapter{}),
			BaseURL:  "https://hooks.example.com",
			Logger:   noopLogger(),
		}),
		Version:              "test",
		Logger:               noopLogger(),
		AdvertiseEvents:      true,
		Queue:                b,
		WebhookAllowPrivate:  true,
		WebhookTLS:           &tls.Config{InsecureSkipVerify: true},
		DeliveryTick:         10 * time.Millisecond,
		DeliveryRetryBackoff: func(int64) time.Duration { return 50 * time.Millisecond },
	})
	srv.StartDeliveryEngine(ctx)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	recv := newDeliveryReceiver()
	rs := httptest.NewTLSServer(recv)
	t.Cleanup(rs.Close)

	secretString := testWhsec(t)
	_, streamID, token := streamWithSource(t, st, "github")
	cs := subscribeClient(ctx, t, ts.URL, token)

	// The first grant from an empty stream: its watermark (0) is the
	// cursor the client persists.
	first := mustSubscribe(ctx, t, cs, "github.webhook", streamID, rs.URL, secretString, nil)
	if seq, derr := decodePollCursor(first.Cursor, streamID); derr != nil || seq != 0 {
		t.Fatalf("first cursor = seq %d (%v), want 0", seq, derr)
	}

	appendDurable := func(id string) {
		t.Helper()
		env := &core.Envelope{
			StreamID:   streamID,
			EventID:    id,
			ReceivedAt: time.Now().UTC(),
			Blob:       []byte(`{"n":"` + id + `"}`),
			Meta:       map[string]string{"X-Github-Event": "push"},
		}
		if err := b.Append(ctx, env); err != nil {
			t.Fatalf("append: %v", err)
		}
	}

	appendDurable("evt_jet_a")
	appendDurable("evt_jet_b")
	waitFor(t, 10*time.Second, "both delivered under the first grant", func() bool {
		return recv.attemptsFor("evt_jet_a") == 1 && recv.attemptsFor("evt_jet_b") == 1
	})

	// The restart: unsubscribe, an event lands while nobody listens,
	// then the client returns at its persisted cursor.
	if _, err := mcp.CallCustomMethod[*UnsubscribeEventsParams, *UnsubscribeEventsResult](ctx, cs, eventsMethodUnsubscribe,
		&UnsubscribeEventsParams{Name: "github.webhook", Arguments: pollArgs(streamID), Delivery: UnsubscribeDelivery{URL: rs.URL}}); err != nil {
		t.Fatalf("unsubscribe: %v", err)
	}
	appendDurable("evt_jet_c")

	res, err := subWithOpts(ctx, t, cs, "github.webhook", streamID, rs.URL, secretString, func(p *SubscribeEventsParams) {
		c := first.Cursor
		p.Cursor = &c
	})
	if err != nil {
		t.Fatalf("re-subscribe at the cursor: %v", err)
	}
	if res.Truncated {
		t.Fatal("replay from the persisted cursor is not truncated")
	}
	if seq, derr := decodePollCursor(res.Cursor, streamID); derr != nil || seq != 0 {
		t.Fatalf("re-subscribe cursor = seq %d (%v), want 0 — the replay start", seq, derr)
	}

	// The replay through the broker: a and b redeliver (dedupe by
	// eventId), c arrives for the first time.
	waitFor(t, 10*time.Second, "the replayed window through the broker", func() bool {
		return recv.attemptsFor("evt_jet_a") == 2 && recv.attemptsFor("evt_jet_b") == 2 && recv.attemptsFor("evt_jet_c") == 1
	})

	// The replayed batch carried the broker's ack floor at its start
	// (0); after the pair settles, the next delivery's floor has
	// advanced — waited on directly through the bus's Watermark, the
	// same read the engine stamps bodies with.
	waitFor(t, 10*time.Second, "the broker floor past the settled pair", func() bool {
		wm, werr := b.Watermark(ctx, streamID, res.ID)
		return werr == nil && wm == 3
	})
	appendDurable("evt_jet_d")
	waitFor(t, 10*time.Second, "delivery past the replayed window", func() bool {
		return recv.attemptsFor("evt_jet_d") == 1
	})
	for _, p := range recv.eventPosts() {
		if p.Key != "evt_jet_d" {
			continue
		}
		var body eventBody
		if err := json.Unmarshal(p.Body, &body); err != nil {
			t.Fatalf("evt_jet_d body: %v", err)
		}
		if seq, derr := decodePollCursor(body.Cursor, streamID); derr != nil || seq != 3 {
			t.Fatalf("evt_jet_d cursor = seq %d (%v), want 3 — the broker's advanced ack floor", seq, derr)
		}
	}
}
