package bus

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/typograph/notimux/internal/core"
)

func testBus(t *testing.T) *Bus {
	t.Helper()
	b, err := RunEmbedded(filepath.Join(t.TempDir(), "js"), Config{
		RetentionAge:      time.Hour,
		RetentionMaxBytes: 1 << 20,
	})
	if err != nil {
		t.Fatalf("embedded bus: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b
}

func mustAppend(t *testing.T, b *Bus, streamID, eventID string, blob []byte) core.Envelope {
	t.Helper()
	env := &core.Envelope{
		StreamID:   streamID,
		EventID:    eventID,
		ReceivedAt: time.Now().UTC(),
		Blob:       blob,
		Meta:       map[string]string{"x-test-event": eventID},
	}
	if err := b.Append(context.Background(), env); err != nil {
		t.Fatalf("append: %v", err)
	}
	return *env
}

func TestAppendReadRoundtrip(t *testing.T) {
	ctx := context.Background()
	b := testBus(t)
	const stream = "strm_round"

	if err := b.EnsureStream(ctx, stream); err != nil {
		t.Fatalf("ensure: %v", err)
	}

	envs := []core.Envelope{
		mustAppend(t, b, stream, "evt_1", []byte("one")),
		mustAppend(t, b, stream, "evt_2", []byte("two")),
		mustAppend(t, b, stream, "evt_3", []byte("three")),
	}
	for i, env := range envs {
		if env.Seq != int64(i+1) {
			t.Fatalf("append %d: Seq = %d, want %d", i, env.Seq, i+1)
		}
	}

	got, err := b.Read(ctx, stream, 0, 10)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("read: got %d envelopes, want 3", len(got))
	}
	for i, env := range got {
		if env.Seq != int64(i+1) {
			t.Fatalf("read[%d].Seq = %d", i, env.Seq)
		}
		if env.EventID != envs[i].EventID {
			t.Fatalf("read[%d].EventID = %q, want %q", i, env.EventID, envs[i].EventID)
		}
		if string(env.Blob) != string(envs[i].Blob) {
			t.Fatalf("read[%d].Blob = %q, want %q", i, env.Blob, envs[i].Blob)
		}
		if env.Meta["x-test-event"] != envs[i].EventID {
			t.Fatalf("read[%d].Meta = %v", i, env.Meta)
		}
		if !env.ReceivedAt.Equal(envs[i].ReceivedAt) {
			t.Fatalf("read[%d].ReceivedAt = %v, want %v", i, env.ReceivedAt, envs[i].ReceivedAt)
		}
	}

	// Resume from a cursor.
	got, err = b.Read(ctx, stream, 1, 10)
	if err != nil {
		t.Fatalf("read after 1: %v", err)
	}
	if len(got) != 2 || got[0].Seq != 2 || got[1].Seq != 3 {
		t.Fatalf("read after 1: %+v", got)
	}

	// Nothing past the tail.
	got, err = b.Read(ctx, stream, 3, 10)
	if err != nil {
		t.Fatalf("read after 3: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("read after tail: got %d envelopes", len(got))
	}

	// Bounded reads.
	got, err = b.Read(ctx, stream, 0, 2)
	if err != nil {
		t.Fatalf("limited read: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("limited read: got %d, want 2", len(got))
	}

	// Positions.
	tail, err := b.Tail(ctx, stream)
	if err != nil || tail != 3 {
		t.Fatalf("tail = %d, %v", tail, err)
	}
	oldest, ok, err := b.OldestSeq(ctx, stream)
	if err != nil || !ok || oldest != 1 {
		t.Fatalf("oldest = %d, %v, %v", oldest, ok, err)
	}
}

func TestMissingStream(t *testing.T) {
	ctx := context.Background()
	b := testBus(t)

	got, err := b.Read(ctx, "strm_never", 0, 10)
	if err != nil || len(got) != 0 {
		t.Fatalf("read missing: %v, %d", err, len(got))
	}
	if _, ok, err := b.OldestSeq(ctx, "strm_never"); err != nil || ok {
		t.Fatalf("oldest missing: %v, %v", err, ok)
	}
	if tail, err := b.Tail(ctx, "strm_never"); err != nil || tail != 0 {
		t.Fatalf("tail missing: %d, %v", tail, err)
	}
}

func TestDeleteStream(t *testing.T) {
	ctx := context.Background()
	b := testBus(t)
	const stream = "strm_del"

	mustAppend(t, b, stream, "evt_1", []byte("one"))
	if err := b.DeleteStream(ctx, stream); err != nil {
		t.Fatalf("delete: %v", err)
	}

	got, err := b.Read(ctx, stream, 0, 10)
	if err != nil || len(got) != 0 {
		t.Fatalf("read after delete: %v, %d", err, len(got))
	}
	if _, ok, err := b.OldestSeq(ctx, stream); err != nil || ok {
		t.Fatalf("oldest after delete: %v, %v", err, ok)
	}

	// Deleting again is a no-op.
	if err := b.DeleteStream(ctx, stream); err != nil {
		t.Fatalf("double delete: %v", err)
	}

	// A re-provisioned stream restarts its positions at 1. (Subscription
	// termination on delete is consumer territory, M4+.)
	env := mustAppend(t, b, stream, "evt_2", []byte("two"))
	if env.Seq != 1 {
		t.Fatalf("reprovisioned Seq = %d, want 1", env.Seq)
	}
}

func TestAppendDedupWithinWindow(t *testing.T) {
	ctx := context.Background()
	b := testBus(t)
	const stream = "strm_dedup"

	first := mustAppend(t, b, stream, "evt_dup", []byte("one"))
	// The same EventID redelivered (e.g. a provider retry) stores nothing
	// and maps to the original's position.
	second := mustAppend(t, b, stream, "evt_dup", []byte("one"))
	if second.Seq != first.Seq {
		t.Fatalf("redelivery Seq = %d, want original %d", second.Seq, first.Seq)
	}

	got, err := b.Read(ctx, stream, 0, 10)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d envelopes, want 1 (duplicate suppressed)", len(got))
	}
	if tail, err := b.Tail(ctx, stream); err != nil || tail != first.Seq {
		t.Fatalf("tail = %d, %v", tail, err)
	}

	// A distinct EventID still gets the next dense position.
	third := mustAppend(t, b, stream, "evt_other", []byte("two"))
	if third.Seq != first.Seq+1 {
		t.Fatalf("distinct EventID Seq = %d, want %d", third.Seq, first.Seq+1)
	}
}

func TestAppendDedupBeyondWindow(t *testing.T) {
	ctx := context.Background()
	// A short duplicate window so the test can observe re-storage.
	b, err := RunEmbedded(filepath.Join(t.TempDir(), "js"), Config{
		RetentionAge:      time.Hour,
		RetentionMaxBytes: 1 << 20,
		DuplicateWindow:   2 * time.Second,
	})
	if err != nil {
		t.Fatalf("embedded bus: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	const stream = "strm_dedup_beyond"

	first := mustAppend(t, b, stream, "evt_late", []byte("one"))
	time.Sleep(2500 * time.Millisecond)
	// Beyond the window the same EventID is stored again: at-least-once,
	// consumers dedupe by EventID.
	second := mustAppend(t, b, stream, "evt_late", []byte("one"))
	if second.Seq == first.Seq {
		t.Fatal("repeat beyond the window should be stored as a new envelope")
	}

	got, err := b.Read(ctx, stream, 0, 10)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d envelopes, want 2", len(got))
	}
	if got[0].EventID != got[1].EventID {
		t.Fatalf("expected the same EventID stored twice: %q, %q", got[0].EventID, got[1].EventID)
	}
}

func TestAppendMintsEmptyEventID(t *testing.T) {
	ctx := context.Background()
	b := testBus(t)
	const stream = "strm_mint"

	// An adapter that forgot to mint would otherwise collapse distinct
	// deliveries under an empty dedup key; the log defends the contract.
	for i, blob := range []string{"a", "b"} {
		env := &core.Envelope{StreamID: stream, Blob: []byte(blob)}
		if err := b.Append(ctx, env); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
		if env.EventID == "" {
			t.Fatalf("append %d: EventID not minted", i)
		}
	}

	got, err := b.Read(ctx, stream, 0, 10)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d envelopes, want 2 (distinct minted IDs)", len(got))
	}
	if got[0].EventID == got[1].EventID {
		t.Fatal("minted EventIDs should be distinct")
	}
}

// TestFirstSeqNotBefore pins the core.Log time probe over the real
// broker: the answer resolves against the broker's store clock (the
// contract allows this — store time runs at or after ReceivedAt), so a
// floor between two stores lands on the next message, a floor before
// everything lands on the oldest, and a floor after everything (or a
// missing/empty stream) answers none.
func TestFirstSeqNotBefore(t *testing.T) {
	ctx := context.Background()
	b := testBus(t)
	const stream = "strm_floor"

	if err := b.EnsureStream(ctx, stream); err != nil {
		t.Fatalf("ensure: %v", err)
	}

	// An empty stream: nothing is that new, not an error.
	if seq, ok, err := b.FirstSeqNotBefore(ctx, stream, time.Now().Add(time.Hour)); err != nil || ok {
		t.Fatalf("empty stream, future floor: seq %d ok %v err %v — want none", seq, ok, err)
	}

	mustAppend(t, b, stream, "evt_1", []byte("one"))
	mustAppend(t, b, stream, "evt_2", []byte("two"))
	if seq, ok, err := b.FirstSeqNotBefore(ctx, stream, time.Now().Add(-time.Hour)); err != nil || !ok || seq != 1 {
		t.Fatalf("past floor = seq %d ok %v (%v), want 1 — the oldest stored", seq, ok, err)
	}

	// A floor landing between two stores: the first message stored at
	// or after it.
	mustAppend(t, b, stream, "evt_3", []byte("three"))
	mid := time.Now()
	mustAppend(t, b, stream, "evt_4", []byte("four"))
	if seq, ok, err := b.FirstSeqNotBefore(ctx, stream, mid); err != nil || !ok || seq != 4 {
		t.Fatalf("mid floor = seq %d ok %v (%v), want 4", seq, ok, err)
	}

	// A missing stream reports none, not an error.
	if seq, ok, err := b.FirstSeqNotBefore(ctx, "strm_never", time.Now()); err != nil || ok {
		t.Fatalf("missing stream: seq %d ok %v err %v — want none", seq, ok, err)
	}
}

func TestStreamsListing(t *testing.T) {
	ctx := context.Background()
	b := testBus(t)

	mustAppend(t, b, "strm_a", "evt_1", []byte("one"))
	mustAppend(t, b, "strm_b", "evt_2", []byte("two"))

	ids, err := b.Streams(ctx)
	if err != nil {
		t.Fatalf("streams: %v", err)
	}
	if len(ids) != 2 {
		t.Fatalf("got %d stream IDs, want 2: %v", len(ids), ids)
	}
	set := map[string]bool{}
	for _, id := range ids {
		set[id] = true
	}
	if !set["strm_a"] || !set["strm_b"] {
		t.Fatalf("unexpected IDs: %v", ids)
	}

	if err := b.DeleteStream(ctx, "strm_a"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	ids, err = b.Streams(ctx)
	if err != nil || len(ids) != 1 || ids[0] != "strm_b" {
		t.Fatalf("after delete: %v, %v", ids, err)
	}
}

func TestEffectiveDuplicateWindow(t *testing.T) {
	if got := (Config{}).EffectiveDuplicateWindow(); got != 24*time.Hour {
		t.Fatalf("default window = %v", got)
	}
	if got := (Config{DuplicateWindow: time.Hour}).EffectiveDuplicateWindow(); got != time.Hour {
		t.Fatalf("explicit window = %v", got)
	}
	// The retention clamp (M1 test finding): dedup only has meaning
	// against retained envelopes.
	if got := (Config{DuplicateWindow: 24 * time.Hour, RetentionAge: time.Hour}).EffectiveDuplicateWindow(); got != time.Hour {
		t.Fatalf("clamped window = %v", got)
	}
}

func TestConcurrentAppend(t *testing.T) {
	ctx := context.Background()
	b := testBus(t)
	const stream = "strm_conc"
	const workers, perWorker = 10, 10

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				env := &core.Envelope{
					StreamID:   stream,
					EventID:    fmt.Sprintf("evt_%d_%d", w, i),
					ReceivedAt: time.Now().UTC(),
					Blob:       []byte("x"),
				}
				if err := b.Append(ctx, env); err != nil {
					t.Errorf("append: %v", err)
					return
				}
			}
		}(w)
	}
	wg.Wait()

	got, err := b.Read(ctx, stream, 0, maxReadLimit)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(got) != workers*perWorker {
		t.Fatalf("got %d envelopes, want %d", len(got), workers*perWorker)
	}
	seen := map[int64]bool{}
	for _, env := range got {
		if seen[env.Seq] {
			t.Fatalf("duplicate Seq %d", env.Seq)
		}
		seen[env.Seq] = true
		if env.Seq < 1 || env.Seq > workers*perWorker {
			t.Fatalf("Seq %d out of range", env.Seq)
		}
	}
}
