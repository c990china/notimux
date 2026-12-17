// Package logtest provides an in-memory core.Log for tests.
package logtest

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"

	"github.com/typograph/notimux/internal/core"
)

// mintEventID asserts no identity, per ROADMAP.md §2 rule 4.
func mintEventID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "evt_" + base64.RawURLEncoding.EncodeToString(buf), nil
}

// Mem is a minimal in-memory core.Log faithful to the Append contract
// (ROADMAP.md §2 rule 4): idempotent per (stream, EventID) within the
// duplicate window; a redelivery maps to the original Seq and stores
// nothing. Set DuplicateWindow below the default to exercise
// beyond-window behavior.
type Mem struct {
	mu      sync.Mutex
	streams map[string][]core.Envelope
	// dups tracks EventID → {seq, at} per stream for the window.
	dups      map[string]map[string]dupEntry
	dupWindow time.Duration
}

type dupEntry struct {
	seq int64
	at  time.Time
}

// NewMem returns an empty in-memory log.
func NewMem() *Mem {
	return &Mem{
		streams:   make(map[string][]core.Envelope),
		dups:      make(map[string]map[string]dupEntry),
		dupWindow: 24 * time.Hour,
	}
}

// SetDuplicateWindow tunes the dedup window (tests exercise expiry).
func (m *Mem) SetDuplicateWindow(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dupWindow = d
}

func (m *Mem) EnsureStream(_ context.Context, streamID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.streams[streamID]; !ok {
		m.streams[streamID] = nil
	}
	return nil
}

func (m *Mem) Append(_ context.Context, env *core.Envelope) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	// The defensive mint, same rule as the real log: an empty EventID
	// would otherwise collapse distinct deliveries under one dedup key.
	if env.EventID == "" {
		minted, err := mintEventID()
		if err != nil {
			return err
		}
		env.EventID = minted
	}

	if m.dups[env.StreamID] == nil {
		m.dups[env.StreamID] = make(map[string]dupEntry)
	}
	// Drop expired dedup entries (bounded maps; notification volumes are
	// tiny).
	for id, e := range m.dups[env.StreamID] {
		if time.Since(e.at) > m.dupWindow {
			delete(m.dups[env.StreamID], id)
		}
	}
	if prior, ok := m.dups[env.StreamID][env.EventID]; ok {
		env.Seq = prior.seq // redelivery: maps to the original position
		return nil
	}

	env.Seq = int64(len(m.streams[env.StreamID]) + 1)
	m.dups[env.StreamID][env.EventID] = dupEntry{seq: env.Seq, at: time.Now()}
	envs := make([]core.Envelope, len(m.streams[env.StreamID])+1)
	copy(envs, m.streams[env.StreamID])
	envs[len(envs)-1] = *env
	m.streams[env.StreamID] = envs
	return nil
}

func (m *Mem) Read(_ context.Context, streamID string, afterSeq int64, limit int) ([]core.Envelope, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	envs := m.streams[streamID]
	out := []core.Envelope{}
	for _, env := range envs {
		if env.Seq > afterSeq && len(out) < limit {
			out = append(out, env)
		}
	}
	return out, nil
}

func (m *Mem) OldestSeq(_ context.Context, streamID string) (int64, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	envs := m.streams[streamID]
	if len(envs) == 0 {
		return 0, false, nil
	}
	return envs[0].Seq, true, nil
}

// FirstSeqNotBefore implements core.Log: a scan for the oldest
// retained envelope with ReceivedAt at or after notBefore — exact,
// since the twin reads the envelope's own clock. The bus resolves
// against the broker's store clock instead (see Bus.FirstSeqNotBefore
// for why both are within the contract).
func (m *Mem) FirstSeqNotBefore(_ context.Context, streamID string, notBefore time.Time) (int64, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, env := range m.streams[streamID] {
		if !env.ReceivedAt.Before(notBefore) {
			return env.Seq, true, nil
		}
	}
	return 0, false, nil
}

func (m *Mem) Tail(_ context.Context, streamID string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	envs := m.streams[streamID]
	if len(envs) == 0 {
		return 0, nil
	}
	return envs[len(envs)-1].Seq, nil
}

func (m *Mem) DeleteStream(_ context.Context, streamID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.streams, streamID)
	return nil
}

// DropBefore simulates retention eviction for tests: envelopes with
// Seq < seq are removed, as the real log's ceiling eviction does.
func (m *Mem) DropBefore(streamID string, seq int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	envs := m.streams[streamID]
	kept := make([]core.Envelope, 0, len(envs))
	for _, e := range envs {
		if e.Seq >= seq {
			kept = append(kept, e)
		}
	}
	m.streams[streamID] = kept
}

func (m *Mem) Streams(context.Context) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ids := make([]string, 0, len(m.streams))
	for id := range m.streams {
		ids = append(ids, id)
	}
	return ids, nil
}
