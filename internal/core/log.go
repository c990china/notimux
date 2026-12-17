package core

import (
	"context"
	"time"
)

// Log is the durable per-stream event log that forms the spine of the
// system (ROADMAP.md §3). Every consumer — MCP events now, RSS feeds or
// digests later — reads the same log; every ingest adapter appends to it.
// Implementations must:
//
//   - assign Seq densely and monotonically per stream;
//   - return from Append only once the envelope is durably stored;
//   - deliver Read results ordered by Seq, containing only retained
//     envelopes with Seq greater than afterSeq.
type Log interface {
	// EnsureStream idempotently provisions storage for a stream, applying
	// the configured retention policy. Safe to call repeatedly.
	EnsureStream(ctx context.Context, streamID string) error

	// Append durably stores env and assigns env.Seq. It is idempotent per
	// (stream, EventID) within the log's duplicate window (ROADMAP.md §2
	// rule 4, default 24h): a redelivery within the window stores nothing
	// and maps env.Seq to the original envelope's position; beyond the
	// window it is stored again — at-least-once, with consumers
	// deduplicating by EventID. An empty EventID is defensively minted
	// (asserting no identity), so distinct deliveries never collapse
	// under an empty dedup key.
	Append(ctx context.Context, env *Envelope) error

	// Read returns up to limit envelopes with Seq > afterSeq, in order.
	// afterSeq < 0 reads from the oldest retained envelope. A missing or
	// empty stream reads as an empty slice, not an error. Read is a
	// snapshot read, not a wait.
	Read(ctx context.Context, streamID string, afterSeq int64, limit int) ([]Envelope, error)

	// OldestSeq reports the Seq of the oldest retained envelope, and
	// whether the stream holds any retained envelope at all. Consumers use
	// it to detect gaps (truncated replay).
	OldestSeq(ctx context.Context, streamID string) (seq int64, ok bool, err error)

	// FirstSeqNotBefore reports the Seq of the oldest retained envelope
	// stored at or after notBefore, and whether any retained envelope is
	// that new. The subscribe replay point uses it to bound how far back
	// a maxAgeMs replay window reaches (poll filters per event at read
	// time; subscribe resolves the window once, at provisioning).
	// Implementations may resolve "stored at or after" against a clock
	// at or after the envelope's ReceivedAt — the difference can only
	// keep a boundary envelope the exact floor would skip, never skip
	// one it would keep.
	FirstSeqNotBefore(ctx context.Context, streamID string, notBefore time.Time) (seq int64, ok bool, err error)

	// Tail reports the Seq of the newest retained envelope, or 0 if the
	// stream holds none.
	Tail(ctx context.Context, streamID string) (int64, error)

	// DeleteStream removes the stream's storage entirely. Reads after
	// deletion behave as for a missing stream. Positions restart at 1 if
	// the stream is provisioned again.
	DeleteStream(ctx context.Context, streamID string) error

	// Streams lists the IDs of streams with provisioned storage. The
	// lifecycle sweeper uses it to find orphans — storage without a
	// corresponding SQL row, left by a delete_stream crash window
	// (ROADMAP.md §4).
	Streams(ctx context.Context) ([]string, error)
}
