// Package memtest provides an in-memory delivery.Queue for tests — the
// twin of the bus's JetStream durable consumers (ROADMAP.md §4, the
// delivery seam). It models the broker's semantics faithfully enough to
// drive the engine: ordered first delivery, Nak-with-delay redelivery
// with attempt counts, MaxDeliver give-up (messages beyond the bound
// stop being handed out and are never acked — the ack floor does not
// advance, which is exactly how the broker surfaces a hole), and the
// watermark as the contiguous acked prefix.
//
// Deliberately NOT modeled: the broker's AckWait auto-redelivery (tests
// drive retries explicitly through Nak) and multi-replica spread.
package memtest

import (
	"context"
	"sync"
	"time"

	"github.com/typograph/notimux/internal/core"
	"github.com/typograph/notimux/internal/delivery"
)

// MaxDeliver mirrors the bus consumer bound (internal/bus/queue.go).
const MaxDeliver = 5

// memAckWait mirrors the broker's in-flight window: a due handed out
// is not handed out again until it is Nak'd (retry) or the window
// lapses (crash backstop — not modeled beyond this guard).
const memAckWait = 90 * time.Second

// Mem is an in-memory delivery.Queue over any core.Log (logtest.Mem in
// practice). Safe for concurrent use.
type Mem struct {
	log core.Log

	mu   sync.Mutex
	subs map[string]*memSub
}

type memSub struct {
	streamID      string
	after         int64 // position delivery began after — the watermark before any ack
	deliveredUpTo int64 // highest position ever handed out
	ackedFloor    int64 // contiguous acked prefix
	ackedBeyond   map[int64]bool
	pending       map[int64]*memPend
}

type memPend struct {
	env      core.Envelope
	attempts int64
	nextAt   time.Time
}

var _ delivery.Queue = (*Mem)(nil)

// New builds the twin over log.
func New(log core.Log) *Mem {
	return &Mem{log: log, subs: make(map[string]*memSub)}
}

func key(streamID, subID string) string { return streamID + "\x00" + subID }

// Ensure implements delivery.Queue: provisioning is a no-op when the
// subscription already exists — its pending set is the truth.
func (m *Mem) Ensure(_ context.Context, streamID, subID string, after int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := key(streamID, subID)
	if _, ok := m.subs[k]; ok {
		return nil
	}
	m.subs[k] = &memSub{
		streamID:      streamID,
		after:         after,
		deliveredUpTo: after, // fresh delivery begins strictly beyond the grant's start position
		ackedFloor:    after,
		ackedBeyond:   make(map[int64]bool),
		pending:       make(map[int64]*memPend),
	}
	return nil
}

// Fetch implements delivery.Queue: due retries (Nak delay elapsed,
// under the deliver bound) first, then fresh envelopes beyond the
// highest handed-out position — seq order throughout.
func (m *Mem) Fetch(ctx context.Context, streamID, subID string, max int) ([]delivery.Due, error) {
	if max <= 0 {
		return nil, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	sub, ok := m.subs[key(streamID, subID)]
	if !ok {
		return nil, nil
	}
	now := time.Now()
	var out []delivery.Due

	// Retries due now, ascending by position.
	for seq := int64(1); seq <= sub.deliveredUpTo && len(out) < max; seq++ {
		p, ok := sub.pending[seq]
		if !ok || p.nextAt.After(now) || p.attempts >= MaxDeliver {
			continue
		}
		p.attempts++
		out = append(out, &memDue{m: m, streamID: streamID, subID: subID, seq: seq, attempts: p.attempts, env: p.env})
	}

	// Fresh envelopes.
	if len(out) < max {
		envs, err := m.log.Read(ctx, streamID, sub.deliveredUpTo, max-len(out))
		if err != nil {
			return nil, err
		}
		for _, env := range envs {
			if _, pending := sub.pending[env.Seq]; pending {
				continue
			}
			sub.pending[env.Seq] = &memPend{env: env, attempts: 1, nextAt: now.Add(memAckWait)}
			if env.Seq > sub.deliveredUpTo {
				sub.deliveredUpTo = env.Seq
			}
			out = append(out, &memDue{m: m, streamID: streamID, subID: subID, seq: env.Seq, attempts: 1, env: env})
			if len(out) == max {
				break
			}
		}
	}
	return out, nil
}

// Watermark implements delivery.Queue: the contiguous acked prefix,
// falling back to the position delivery began after.
func (m *Mem) Watermark(_ context.Context, streamID, subID string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sub, ok := m.subs[key(streamID, subID)]
	if !ok {
		return 0, nil
	}
	return sub.ackedFloor, nil
}

// Remove implements delivery.Queue.
func (m *Mem) Remove(_ context.Context, streamID, subID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.subs, key(streamID, subID))
	return nil
}

// Exists reports whether a consumer is provisioned for the
// subscription — the direct probe the Queue methods cannot give (a
// missing consumer is indistinguishable from an empty one there:
// Fetch returns nil, Watermark returns 0).
func (m *Mem) Exists(streamID, subID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.subs[key(streamID, subID)]
	return ok
}

type memDue struct {
	m               *Mem
	streamID, subID string
	seq, attempts   int64
	env             core.Envelope
}

func (d *memDue) Seq() int64              { return d.seq }
func (d *memDue) Envelope() core.Envelope { return d.env }
func (d *memDue) Attempts() int64         { return d.attempts }

func (d *memDue) Ack(_ context.Context) error {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	sub, ok := d.m.subs[key(d.streamID, d.subID)]
	if !ok {
		return nil
	}
	delete(sub.pending, d.seq)
	sub.ackedBeyond[d.seq] = true
	// Advance the contiguous prefix.
	for sub.ackedBeyond[sub.ackedFloor+1] {
		sub.ackedFloor++
		delete(sub.ackedBeyond, sub.ackedFloor)
	}
	return nil
}

func (d *memDue) Nak(_ context.Context, delay time.Duration) error {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	// Same existence guard as Ack: the subscription may have been
	// removed (unsubscribe or teardown racing this pass) between Fetch
	// and Nak — the broker answers that with an error the engine
	// tolerates; the twin must not panic.
	sub, ok := d.m.subs[key(d.streamID, d.subID)]
	if !ok {
		return nil
	}
	if p, ok := sub.pending[d.seq]; ok {
		p.nextAt = time.Now().Add(delay)
	}
	return nil
}
