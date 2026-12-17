// Package bus implements core.Log over NATS JetStream (ROADMAP.md §4).
//
// Each notimux stream is one JetStream stream: subject evt.{streamID},
// file storage, limits retention with a per-stream age and byte ceiling.
// A JetStream stream's sequence space is therefore the notimux stream's
// Seq — dense, monotonic, and replayable by position, which is exactly
// the cursor model the MCP Events spec expects. JetStream also owns the
// "queue mechanics": durability, retention, and (from M6) the durable
// pull consumers that are webhook subscriptions.
//
// The per-JS-stream choice trades some server-side state for a perfect
// fit with the Log API. core.Log is the seam: a single-stream,
// counter-based implementation can replace this one without changes to
// ingest or consumers, if stream counts ever make that matter.
package bus

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/typograph/notimux/internal/core"
)

// Config tunes per-stream retention.
type Config struct {
	// RetentionAge bounds how long envelopes are kept per stream.
	RetentionAge time.Duration
	// RetentionMaxBytes bounds a stream's total stored bytes.
	RetentionMaxBytes int64
	// MaxStoreBytes caps the embedded server's total JetStream store
	// (server.Options.JetStreamMaxStore), bounding self-host disk
	// (ROADMAP.md §4). Zero leaves the server default.
	MaxStoreBytes int64
	// DuplicateWindow is the Append dedup window (ROADMAP.md §2 rule 4).
	// Zero means the default (24h).
	DuplicateWindow time.Duration
}

// defaultDuplicateWindow suppresses redeliveries long enough to catch
// provider retry storms; beyond it, at-least-once plus consumer-side
// EventID dedup takes over.
const defaultDuplicateWindow = 24 * time.Hour

// EffectiveDuplicateWindow returns the window actually applied to
// provisioned streams, after the retention clamp — dedup only has
// meaning against envelopes still retained (ROADMAP.md §2 rule 4).
func (c Config) EffectiveDuplicateWindow() time.Duration {
	w := c.DuplicateWindow
	if w <= 0 {
		w = defaultDuplicateWindow
	}
	if c.RetentionAge > 0 && w > c.RetentionAge {
		w = c.RetentionAge
	}
	return w
}

// read limits for Log.Read.
const (
	defaultReadLimit = 256
	maxReadLimit     = 1024
	// readWait bounds how long a Read with nothing to deliver waits before
	// returning an empty batch. Read is a snapshot read, not a wait.
	readWait = 250 * time.Millisecond
)

// Bus is the JetStream-backed implementation of core.Log. It is safe for
// concurrent use.
type Bus struct {
	nc  *nats.Conn
	ns  *server.Server // nil when connecting externally
	js  jetstream.JetStream
	cfg Config

	mu      sync.RWMutex
	streams map[string]jetstream.Stream // provisioned-stream cache
}

// ConnectExternal attaches to an external NATS cluster (the SaaS shape).
func ConnectExternal(url string, cfg Config) (*Bus, error) {
	nc, err := nats.Connect(url, nats.Name("notimux"))
	if err != nil {
		return nil, fmt.Errorf("bus: connect %s: %w", url, err)
	}
	js, err := jetstream.New(nc)
	if err != nil {
		_ = nc.Drain()
		return nil, fmt.Errorf("bus: jetstream: %w", err)
	}
	return &Bus{nc: nc, js: js, cfg: cfg, streams: make(map[string]jetstream.Stream)}, nil
}

// RunEmbedded starts an in-process nats-server with JetStream enabled and
// connects to it — no TCP listener, so the self-hosted binary exposes no
// NATS surface at all.
func RunEmbedded(jsDir string, cfg Config) (*Bus, error) {
	if err := os.MkdirAll(jsDir, 0o755); err != nil {
		return nil, fmt.Errorf("bus: create JetStream dir: %w", err)
	}
	opts := &server.Options{
		JetStream:  true,
		StoreDir:   jsDir,
		DontListen: true,
		NoSigs:     true,
		NoLog:      true,
	}
	if cfg.MaxStoreBytes > 0 {
		// Cap the embedded server's total store so self-host disk is
		// structurally bounded (ROADMAP.md §4): per-stream ceilings
		// bound each stream, and this bounds the sum.
		opts.JetStreamMaxStore = cfg.MaxStoreBytes
	}
	ns, err := server.NewServer(opts)
	if err != nil {
		return nil, fmt.Errorf("bus: embedded server: %w", err)
	}
	go ns.Start()
	if !ns.ReadyForConnections(10 * time.Second) {
		ns.Shutdown()
		return nil, errors.New("bus: embedded NATS not ready in time")
	}

	nc, err := nats.Connect("", nats.Name("notimux"), nats.InProcessServer(ns))
	if err != nil {
		ns.Shutdown()
		return nil, fmt.Errorf("bus: in-process connect: %w", err)
	}
	js, err := jetstream.New(nc)
	if err != nil {
		_ = nc.Drain()
		ns.Shutdown()
		return nil, fmt.Errorf("bus: jetstream: %w", err)
	}
	return &Bus{nc: nc, ns: ns, js: js, cfg: cfg, streams: make(map[string]jetstream.Stream)}, nil
}

// Close drains the client and, for an embedded server, shuts it down.
func (b *Bus) Close() error {
	var err error
	if b.nc != nil {
		if derr := b.nc.Drain(); derr != nil {
			err = derr
		}
	}
	if b.ns != nil {
		b.ns.Shutdown()
	}
	return err
}

func streamName(streamID string) string { return streamNamePrefix + streamID }
func subject(streamID string) string    { return "evt." + streamID }

// streamNamePrefix namespaces notimux's JetStream streams. The sweeper
// strips it to recover notimux stream IDs.
const streamNamePrefix = "ntx-"

// ensure returns the provisioned JetStream stream for a notimux stream,
// provisioning it idempotently on first use.
func (b *Bus) ensure(ctx context.Context, streamID string) (jetstream.Stream, error) {
	b.mu.RLock()
	s, ok := b.streams[streamID]
	b.mu.RUnlock()
	if ok {
		return s, nil
	}

	window := b.cfg.EffectiveDuplicateWindow()
	s, err := b.js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name:      streamName(streamID),
		Subjects:  []string{subject(streamID)},
		Storage:   jetstream.FileStorage,
		Retention: jetstream.LimitsPolicy,
		// A bounded log: keep newest, evict oldest at the ceilings.
		Discard:    jetstream.DiscardOld,
		MaxAge:     b.cfg.RetentionAge,
		MaxBytes:   b.cfg.RetentionMaxBytes,
		Duplicates: window,
	})
	if err != nil {
		return nil, fmt.Errorf("bus: ensure stream %s: %w", streamID, err)
	}

	b.mu.Lock()
	if b.streams == nil {
		b.streams = make(map[string]jetstream.Stream)
	}
	b.streams[streamID] = s
	b.mu.Unlock()
	return s, nil
}

// lookup finds a stream's storage without provisioning it. ok is false for
// a stream that has never been appended to (or has been deleted).
func (b *Bus) lookup(ctx context.Context, streamID string) (jetstream.Stream, bool, error) {
	s, err := b.js.Stream(ctx, streamName(streamID))
	if err != nil {
		if errors.Is(err, jetstream.ErrStreamNotFound) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("bus: lookup stream %s: %w", streamID, err)
	}
	return s, true, nil
}

// EnsureStream implements core.Log.
func (b *Bus) EnsureStream(ctx context.Context, streamID string) error {
	_, err := b.ensure(ctx, streamID)
	return err
}

// Append implements core.Log. The stored payload carries the envelope
// without its Seq: the log is the authority for positions, and Read
// rebuilds Seq from JetStream metadata. Publishes carry the EventID as
// the JetStream message ID, so the server suppresses redeliveries within
// the stream's duplicate window (ROADMAP.md §2 rule 4); a suppressed
// duplicate acks with the original envelope's sequence.
func (b *Bus) Append(ctx context.Context, env *core.Envelope) error {
	if env == nil || env.StreamID == "" {
		return errors.New("bus: envelope needs a stream ID")
	}
	// Adapters mint EventIDs per ROADMAP.md §2 rule 4; the log defends
	// the contract anyway — an empty ID would collapse distinct
	// deliveries under one dedup key, so it is minted here too
	// (asserting no identity, same rule).
	if env.EventID == "" {
		minted, err := mintEventID()
		if err != nil {
			return err
		}
		env.EventID = minted
	}
	if _, err := b.ensure(ctx, env.StreamID); err != nil {
		return err
	}
	payload, err := json.Marshal(core.Envelope{
		StreamID:   env.StreamID,
		EventID:    env.EventID,
		ReceivedAt: env.ReceivedAt,
		Blob:       env.Blob,
		Meta:       env.Meta,
	})
	if err != nil {
		return fmt.Errorf("bus: encode envelope: %w", err)
	}
	ack, err := b.js.Publish(ctx, subject(env.StreamID), payload,
		jetstream.WithMsgID(msgID(env.StreamID, env.EventID)))
	if err != nil {
		return fmt.Errorf("bus: append to %s: %w", env.StreamID, err)
	}
	// For a duplicate, this is the original's position — exactly the
	// contract: nothing new is stored.
	env.Seq = int64(ack.Sequence)
	return nil
}

// Read implements core.Log.
func (b *Bus) Read(ctx context.Context, streamID string, afterSeq int64, limit int) ([]core.Envelope, error) {
	if limit <= 0 || limit > maxReadLimit {
		limit = defaultReadLimit
	}
	s, ok, err := b.lookup(ctx, streamID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return []core.Envelope{}, nil
	}

	start := uint64(1)
	if afterSeq >= 0 {
		start = uint64(afterSeq) + 1
	}

	// An ephemeral, named pull consumer per read; the name lets us clean
	// it up by construction, and InactiveThreshold is the backstop.
	name, err := readConsumerName()
	if err != nil {
		return nil, err
	}
	c, err := s.CreateConsumer(ctx, jetstream.ConsumerConfig{
		Name:              name,
		DeliverPolicy:     jetstream.DeliverByStartSequencePolicy,
		OptStartSeq:       start,
		InactiveThreshold: 30 * time.Second,
	})
	if err != nil {
		return nil, fmt.Errorf("bus: read consumer on %s: %w", streamID, err)
	}
	defer func() {
		_ = b.js.DeleteConsumer(context.Background(), streamName(streamID), name)
	}()

	batch, err := c.Fetch(limit, jetstream.FetchMaxWait(readWait))
	if err != nil {
		return nil, fmt.Errorf("bus: fetch from %s: %w", streamID, err)
	}
	envs := []core.Envelope{}
	for m := range batch.Messages() {
		var env core.Envelope
		if err := json.Unmarshal(m.Data(), &env); err != nil {
			return nil, fmt.Errorf("bus: decode envelope from log: %w", err)
		}
		md, err := m.Metadata()
		if err != nil {
			return nil, fmt.Errorf("bus: envelope metadata: %w", err)
		}
		env.Seq = int64(md.Sequence.Stream)
		envs = append(envs, env)
	}
	if err := batch.Error(); err != nil {
		return nil, fmt.Errorf("bus: fetch from %s: %w", streamID, err)
	}
	return envs, nil
}

// OldestSeq implements core.Log.
func (b *Bus) OldestSeq(ctx context.Context, streamID string) (int64, bool, error) {
	info, err := b.info(ctx, streamID)
	if err != nil || info == nil {
		return 0, false, err
	}
	if info.State.Msgs == 0 {
		return 0, false, nil
	}
	return int64(info.State.FirstSeq), true, nil
}

// Tail implements core.Log.
func (b *Bus) Tail(ctx context.Context, streamID string) (int64, error) {
	info, err := b.info(ctx, streamID)
	if err != nil || info == nil {
		return 0, err
	}
	if info.State.Msgs == 0 {
		return 0, nil
	}
	return int64(info.State.LastSeq), nil
}

// FirstSeqNotBefore implements core.Log: the broker's own answer — an
// ephemeral DeliverByStartTime consumer fetches the first message
// stored at or after notBefore. Store time runs at or after the
// envelope's ReceivedAt (publish follows receipt), so this answer sits
// at or before the exact ReceivedAt-first: the replay window it shapes
// can only keep a boundary envelope the exact floor would skip, never
// skip one it would keep. A stream with nothing that new reports none.
func (b *Bus) FirstSeqNotBefore(ctx context.Context, streamID string, notBefore time.Time) (int64, bool, error) {
	s, ok, err := b.lookup(ctx, streamID)
	if err != nil || !ok {
		return 0, false, err
	}
	// An ephemeral, named pull consumer per probe — the same shape
	// Read uses: the name lets us clean it up by construction, and
	// InactiveThreshold is the backstop.
	name, err := readConsumerName()
	if err != nil {
		return 0, false, err
	}
	c, err := s.CreateConsumer(ctx, jetstream.ConsumerConfig{
		Name:              name,
		DeliverPolicy:     jetstream.DeliverByStartTimePolicy,
		OptStartTime:      &notBefore,
		InactiveThreshold: 30 * time.Second,
	})
	if err != nil {
		return 0, false, fmt.Errorf("bus: floor consumer on %s: %w", streamID, err)
	}
	defer func() {
		_ = b.js.DeleteConsumer(context.Background(), streamName(streamID), name)
	}()
	batch, err := c.Fetch(1, jetstream.FetchMaxWait(readWait))
	if err != nil {
		return 0, false, fmt.Errorf("bus: floor probe on %s: %w", streamID, err)
	}
	for m := range batch.Messages() {
		md, merr := m.Metadata()
		if merr != nil {
			return 0, false, fmt.Errorf("bus: floor probe metadata: %w", merr)
		}
		return int64(md.Sequence.Stream), true, nil
	}
	// An expired max-wait is the "nothing that new" answer, not an
	// error.
	if err := batch.Error(); err != nil && !errors.Is(err, nats.ErrTimeout) {
		return 0, false, fmt.Errorf("bus: floor probe on %s: %w", streamID, err)
	}
	return 0, false, nil
}

// info returns stream state, or (nil, nil) for a stream that has never
// been provisioned.
func (b *Bus) info(ctx context.Context, streamID string) (*jetstream.StreamInfo, error) {
	s, ok, err := b.lookup(ctx, streamID)
	if err != nil || !ok {
		return nil, err
	}
	info, err := s.Info(ctx)
	if err != nil {
		return nil, fmt.Errorf("bus: info %s: %w", streamID, err)
	}
	return info, nil
}

// DeleteStream implements core.Log. Deleting a stream that never existed
// is a no-op.
func (b *Bus) DeleteStream(ctx context.Context, streamID string) error {
	b.mu.Lock()
	delete(b.streams, streamID)
	b.mu.Unlock()
	err := b.js.DeleteStream(ctx, streamName(streamID))
	if err != nil && !errors.Is(err, jetstream.ErrStreamNotFound) {
		return fmt.Errorf("bus: delete stream %s: %w", streamID, err)
	}
	return nil
}

// Streams implements core.Log: it lists the notimux stream IDs with
// provisioned JetStream storage (the sweeper side of the orphan
// reconciliation, ROADMAP.md §4).
func (b *Bus) Streams(ctx context.Context) ([]string, error) {
	l := b.js.ListStreams(ctx)
	ids := []string{}
	for info := range l.Info() {
		if id, ok := strings.CutPrefix(info.Config.Name, streamNamePrefix); ok {
			ids = append(ids, id)
		}
	}
	if err := l.Err(); err != nil {
		return nil, fmt.Errorf("bus: list streams: %w", err)
	}
	return ids, nil
}

func readConsumerName() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "rd-" + hex.EncodeToString(buf), nil
}

func msgID(streamID, eventID string) string { return streamID + "/" + eventID }

// mintEventID generates a random event ID, asserting no identity
// (ROADMAP.md §2 rule 4).
func mintEventID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "evt_" + base64.RawURLEncoding.EncodeToString(buf), nil
}
