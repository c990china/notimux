package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/typograph/notimux/internal/auth"
	"github.com/typograph/notimux/internal/core"
)

// ErrStreamLimit reports that the per-account stream cap
// (NOTIMUX_MAX_STREAMS) refused the insert.
var ErrStreamLimit = errors.New("store: stream limit reached")

// CreateStream inserts a stream row owned by owner.
func (s *Store) CreateStream(ctx context.Context, owner, name, source string) (core.Stream, error) {
	id, err := auth.NewID("strm")
	if err != nil {
		return core.Stream{}, err
	}
	now := time.Now().UTC()
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO streams (id, owner_account, name, source, meta_policy, created_at)
		 VALUES (?, ?, ?, ?, 'standard', ?)`,
		id, owner, name, source, formatTime(now),
	); err != nil {
		return core.Stream{}, fmt.Errorf("store: create stream: %w", err)
	}
	return core.Stream{
		ID:           id,
		OwnerAccount: owner,
		Name:         name,
		Source:       source,
		MetaPolicy:   "standard",
		CreatedAt:    now,
	}, nil
}

// CreateStreamIfBelow inserts a stream row owned by owner only while the
// owner stays under max streams, deciding in the same statement — the
// store-side twin of the account ceiling. Two creates that pass an
// earlier count together cannot overshoot the cap: one inserts, the
// other gets ErrStreamLimit. Callers gate on max > 0 first.
func (s *Store) CreateStreamIfBelow(ctx context.Context, owner, name, source string, max int64) (core.Stream, error) {
	id, err := auth.NewID("strm")
	if err != nil {
		return core.Stream{}, err
	}
	now := time.Now().UTC()
	n, err := s.execConditional(ctx,
		`INSERT INTO streams (id, owner_account, name, source, meta_policy, created_at)
		 SELECT ?, ?, ?, ?, 'standard', ?
		 WHERE (SELECT COUNT(*) FROM streams WHERE owner_account = ?) < ?`,
		id, owner, name, source, formatTime(now), owner, max,
	)
	if err != nil {
		return core.Stream{}, err
	}
	if n == 0 {
		return core.Stream{}, ErrStreamLimit
	}
	return core.Stream{
		ID:           id,
		OwnerAccount: owner,
		Name:         name,
		Source:       source,
		MetaPolicy:   "standard",
		CreatedAt:    now,
	}, nil
}

// GetStream fetches a stream by ID.
func (s *Store) GetStream(ctx context.Context, id string) (core.Stream, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, owner_account, name, source, meta_policy, created_at
		FROM streams WHERE id = ?`, id,
	)
	return scanStream(row)
}

// ListStreamsByOwner returns the owner's streams, newest first.
func (s *Store) ListStreamsByOwner(ctx context.Context, owner string) ([]core.Stream, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, owner_account, name, source, meta_policy, created_at
		FROM streams WHERE owner_account = ?
		ORDER BY created_at DESC, id DESC`, owner,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list streams: %w", err)
	}
	defer rows.Close()

	var streams []core.Stream
	for rows.Next() {
		st, err := scanStream(rows)
		if err != nil {
			return nil, err
		}
		streams = append(streams, st)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list streams: %w", err)
	}
	return streams, nil
}

// CountStreamsByOwner counts the owner's streams.
func (s *Store) CountStreamsByOwner(ctx context.Context, owner string) (int64, error) {
	var n int64
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM streams WHERE owner_account = ?`, owner,
	).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count streams: %w", err)
	}
	return n, nil
}

// SetIngestConfig stores a stream's adapter-owned config (upsert). The
// data is opaque to the store (ROADMAP.md §8); with a secret key
// configured, it is encrypted at rest bound to the stream row
// (ROADMAP.md §8, SECURITY.md, issue #24).
func (s *Store) SetIngestConfig(ctx context.Context, streamID string, data json.RawMessage) error {
	stored := string(data)
	if s.gcm != nil {
		sealed, err := sealConfig(s.gcm, data, []byte(streamID))
		if err != nil {
			return fmt.Errorf("store: seal ingest config: %w", err)
		}
		stored = sealed
	}
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO ingest_configs (stream_id, data) VALUES (?, ?)
		ON CONFLICT (stream_id) DO UPDATE SET data = excluded.data`,
		streamID, stored,
	); err != nil {
		return fmt.Errorf("store: set ingest config: %w", err)
	}
	return nil
}

// GetIngestConfig reads a stream's adapter-owned config, decrypting when
// a secret key is configured. Rows without a sealed prefix (stored
// before encryption was enabled) pass through unchanged. A legacy enc1
// blob (nil AAD) opens the old way and is re-sealed in place, bound to
// the stream (issue #24).
func (s *Store) GetIngestConfig(ctx context.Context, streamID string) (json.RawMessage, error) {
	var data string
	if err := s.db.QueryRowContext(ctx,
		`SELECT data FROM ingest_configs WHERE stream_id = ?`, streamID,
	).Scan(&data); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("store: get ingest config: %w", err)
	}
	if s.gcm != nil {
		plaintext, legacy, err := openConfig(s.gcm, data, []byte(streamID))
		if err != nil {
			return nil, err
		}
		if legacy {
			s.resealIngestConfig(ctx, streamID, data, plaintext)
		}
		return json.RawMessage(plaintext), nil
	}
	return json.RawMessage(data), nil
}

// resealIngestConfig migrates a legacy enc1 blob in place, bound to its
// stream row. The write is a compare-and-swap on the exact old blob: a
// lost CAS means a concurrent write already replaced it with a fresh
// enc2 seal, so the migration quietly drops. It never fails the read —
// a failed write leaves the row legacy and the next read queues it
// again.
func (s *Store) resealIngestConfig(ctx context.Context, streamID, oldStored string, plaintext []byte) {
	sealed, err := sealConfig(s.gcm, plaintext, []byte(streamID))
	if err != nil {
		return
	}
	if _, err := s.db.ExecContext(ctx,
		`UPDATE ingest_configs SET data = ? WHERE stream_id = ? AND data = ?`,
		sealed, streamID, oldStored,
	); err != nil {
		s.logger.Warn("ingest config re-seal failed (non-fatal; retried on next read)",
			"stream_id", streamID, "error", err)
	}
}

// DeleteStream deletes a stream owned by owner. A stream that does not
// exist or belongs to another account reports ErrNotFound — callers
// cannot distinguish foreign streams from missing ones. The SQL row goes
// first; log storage follows, and the lifecycle sweeper catches crash
// windows (ROADMAP.md §4).
func (s *Store) DeleteStream(ctx context.Context, owner, id string) error {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM streams WHERE id = ? AND owner_account = ?`, id, owner,
	)
	if err != nil {
		return fmt.Errorf("store: delete stream: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("store: delete stream: %w", err)
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetStreamMetaPolicy updates a stream's transport-header recording
// policy (ROADMAP.md §2 rule 2: "none" opts out entirely).
func (s *Store) SetStreamMetaPolicy(ctx context.Context, streamID, policy string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE streams SET meta_policy = ? WHERE id = ?`, policy, streamID,
	)
	if err != nil {
		return fmt.Errorf("store: set meta policy: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("store: set meta policy: %w", err)
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ListStreamIDs returns every stream ID — the SQL side of the lifecycle
// sweeper.
func (s *Store) ListStreamIDs(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM streams`)
	if err != nil {
		return nil, fmt.Errorf("store: list stream ids: %w", err)
	}
	defer rows.Close()

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("store: list stream ids: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func scanStream(row interface{ Scan(...any) error }) (core.Stream, error) {
	var st core.Stream
	var created string
	if err := row.Scan(&st.ID, &st.OwnerAccount, &st.Name, &st.Source, &st.MetaPolicy, &created); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return core.Stream{}, ErrNotFound
		}
		return core.Stream{}, fmt.Errorf("store: scan stream: %w", err)
	}
	createdAt, err := parseTime(created)
	if err != nil {
		return core.Stream{}, fmt.Errorf("store: scan stream: %w", err)
	}
	st.CreatedAt = createdAt
	return st, nil
}
