// Package streams is the stream-management service: the single
// implementation behind both of its faces — the MCP tools and the
// /v1/streams REST surface (ROADMAP.md §3, invariant 4). Neither face
// contains stream logic of its own.
package streams

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/typograph/notimux/internal/core"
	"github.com/typograph/notimux/internal/ingest"
	"github.com/typograph/notimux/internal/store"
)

var (
	// ErrNotFound reports an unknown stream — or one owned by another
	// account; callers cannot tell the difference.
	ErrNotFound = errors.New("streams: no such stream")
	// ErrLimit reports the per-account stream cap (ROADMAP.md §7).
	ErrLimit = errors.New("streams: stream limit reached")
	// ErrRateLimited reports the per-account mutation limit
	// (ROADMAP.md §7).
	ErrRateLimited = errors.New("streams: too many stream mutations; slow down")
	// ErrBadSource reports an unregistered source label.
	ErrBadSource = errors.New("streams: unknown source")
	// ErrInvalid reports a rejected set_stream_secret: empty secret, or
	// a secret combined with accept_unauthenticated.
	ErrInvalid = errors.New("streams: invalid secret update")
)

// maxNameLen bounds stream names on both faces.
const maxNameLen = 64

// Policy is the effective log policy, surfaced per stream at creation
// (ROADMAP.md §11, M2) so operators can see what was applied — including
// the dedup-window clamp.
type Policy struct {
	RetentionAge      time.Duration
	RetentionMaxBytes int64
	DuplicateWindow   time.Duration
}

// Options configures a Service.
type Options struct {
	Store    *store.Store
	Log      core.Log
	Registry *ingest.Registry
	// BaseURL is notimux's externally reachable base, used to build
	// webhook URLs.
	BaseURL string
	// MaxPerAccount caps streams per account (ROADMAP.md §7).
	MaxPerAccount int64
	// Policy is the effective log policy logged and surfaced at
	// creation.
	Policy Policy
	Logger *slog.Logger
}

// Mutation throttling (ROADMAP.md §7): the cap bounds create, but rotate
// and set_secret are otherwise unbounded writes. Generous for real use;
// enough to stop a hammering client.
const (
	mutationRate  = rate.Limit(0.5) // sustained: one per 2s
	mutationBurst = 10
)

// Service manages streams across both faces.
type Service struct {
	opts      Options
	mutations *accountLimiters
}

// New creates a stream-management service.
func New(opts Options) *Service {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.MaxPerAccount <= 0 {
		opts.MaxPerAccount = 20
	}
	return &Service{opts: opts, mutations: newAccountLimiters(mutationRate, mutationBurst)}
}

// accountLimiters rate-limits mutations per account. Process-local, like
// the registration limiter (#1): single-node enforcement until a
// store-backed limiter lands before multi-replica SaaS.
type accountLimiters struct {
	mu    sync.Mutex
	m     map[string]*rate.Limiter
	rate  rate.Limit
	burst int
}

func newAccountLimiters(r rate.Limit, burst int) *accountLimiters {
	return &accountLimiters{m: make(map[string]*rate.Limiter), rate: r, burst: burst}
}

func (l *accountLimiters) Allow(accountID string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	lim, ok := l.m[accountID]
	if !ok {
		lim = rate.NewLimiter(l.rate, l.burst)
		l.m[accountID] = lim
	}
	return lim.Allow()
}

// allowMutation gates a mutating service call per account.
func (s *Service) allowMutation(owner core.Account) error {
	if !s.mutations.Allow(owner.ID) {
		return ErrRateLimited
	}
	return nil
}

// Created is the create_stream result. Secret is shown exactly once and
// never stored in the clear outside the opaque ingest config.
type Created struct {
	Stream       core.Stream    `json:"stream"`
	WebhookURL   string         `json:"webhook_url,omitempty"`
	Secret       string         `json:"secret,omitempty" jsonschema:"shown once — store it now"`
	Instructions string         `json:"instructions,omitempty"`
	Policy       map[string]any `json:"effective_policy"`
}

// Create provisions a stream for the owner: SQL row, adapter
// configuration, log storage — with the effective policy logged
// (ROADMAP.md §11, M2).
func (s *Service) Create(ctx context.Context, owner core.Account, name, source string) (Created, error) {
	if err := s.allowMutation(owner); err != nil {
		return Created{}, err
	}
	name = strings.TrimSpace(name)
	if name == "" || len(name) > maxNameLen {
		return Created{}, fmt.Errorf("streams: name must be 1-%d characters", maxNameLen)
	}
	adapter, ok := s.opts.Registry.Get(source)
	if !ok {
		return Created{}, fmt.Errorf("%w: %q (one of: %s)",
			ErrBadSource, source, strings.Join(s.opts.Registry.Sources(), ", "))
	}

	// The per-account cap (ROADMAP.md §7) — the account-level bound on
	// disk use, alongside the per-stream and global store ceilings. The
	// count fails closed (the caller refuses on error), and the insert
	// below is the enforcement: it decides under the store's write lock,
	// so two creates that pass this check together cannot overshoot.
	count, err := s.opts.Store.CountStreamsByOwner(ctx, owner.ID)
	if err != nil {
		return Created{}, err
	}
	if count >= s.opts.MaxPerAccount {
		return Created{}, fmt.Errorf("%w: max %d streams per account",
			ErrLimit, s.opts.MaxPerAccount)
	}

	st, err := s.opts.Store.CreateStreamIfBelow(ctx, owner.ID, name, source, s.opts.MaxPerAccount)
	if err != nil {
		if errors.Is(err, store.ErrStreamLimit) {
			// Lost the race to the cap after the pre-check passed.
			return Created{}, fmt.Errorf("%w: max %d streams per account",
				ErrLimit, s.opts.MaxPerAccount)
		}
		return Created{}, err
	}
	result, err := adapter.Configure(ctx, ingest.ConfigureRequest{
		StreamID: st.ID,
		BaseURL:  s.opts.BaseURL,
	})
	if err != nil {
		_ = s.opts.Store.DeleteStream(ctx, owner.ID, st.ID)
		return Created{}, err
	}
	if err := s.opts.Store.SetIngestConfig(ctx, st.ID, result.IngestConfig); err != nil {
		_ = s.opts.Store.DeleteStream(ctx, owner.ID, st.ID)
		return Created{}, err
	}
	if err := s.opts.Log.EnsureStream(ctx, st.ID); err != nil {
		return Created{}, err
	}

	s.opts.Logger.Info("stream created",
		"stream_id", st.ID,
		"source", st.Source,
		"owner_account", owner.ID,
		"retention_age", s.opts.Policy.RetentionAge.String(),
		"retention_max_bytes", s.opts.Policy.RetentionMaxBytes,
		"duplicate_window", s.opts.Policy.DuplicateWindow.String(),
	)

	return Created{
		Stream:       st,
		WebhookURL:   result.WebhookURL,
		Secret:       result.Secret,
		Instructions: result.Instructions,
		Policy: map[string]any{
			"retention_age":       s.opts.Policy.RetentionAge.String(),
			"retention_max_bytes": s.opts.Policy.RetentionMaxBytes,
			"duplicate_window":    s.opts.Policy.DuplicateWindow.String(),
		},
	}, nil
}

// Status is a stream plus its adapter-owned summary. Status summaries
// never contain credential material (ingest.Adapter contract).
type Status struct {
	core.Stream
	Adapter map[string]any `json:"status,omitempty"`
	// LastEventSeq is the stream's newest envelope position, when known
	// (Get only — listing skips the per-stream log round-trip).
	LastEventSeq *int64 `json:"last_event_seq,omitempty"`
}

// List returns the owner's streams with adapter summaries.
func (s *Service) List(ctx context.Context, owner core.Account) ([]Status, error) {
	items, err := s.opts.Store.ListStreamsByOwner(ctx, owner.ID)
	if err != nil {
		return nil, err
	}
	out := make([]Status, 0, len(items))
	for _, st := range items {
		out = append(out, Status{Stream: st, Adapter: s.adapterStatus(ctx, st)})
	}
	return out, nil
}

// Get returns one stream's status, including its newest event position.
func (s *Service) Get(ctx context.Context, owner core.Account, id string) (Status, error) {
	st, err := s.owned(ctx, owner, id)
	if err != nil {
		return Status{}, err
	}
	status := Status{Stream: st, Adapter: s.adapterStatus(ctx, st)}
	if tail, err := s.opts.Log.Tail(ctx, st.ID); err == nil && tail > 0 {
		status.LastEventSeq = &tail
	}
	return status, nil
}

// SetSecretRequest is a set_stream_secret call from either face.
// Secret must be non-empty unless AcceptUnauthenticated is set.
// AllowQueryToken is the generic-only transport opt-in (issue #19):
// nil keeps the stream's current posture, true also accepts the token
// as ?token=, false returns the stream to header-only.
type SetSecretRequest struct {
	Secret                string
	AcceptUnauthenticated bool
	AllowQueryToken       *bool
}

// SetSecret stores a provider-generated credential (stripe-style) or a
// replacement shared token (generic). An empty secret is an error.
// AcceptUnauthenticated is the only disarm, and only generic honors it.
// AllowQueryToken is the generic-only query-transport opt-in; only
// generic honors it. Sources that own their credentials reject the call.
func (s *Service) SetSecret(ctx context.Context, owner core.Account, id string, req SetSecretRequest) error {
	if err := s.allowMutation(owner); err != nil {
		return err
	}
	if req.Secret == "" && !req.AcceptUnauthenticated {
		return fmt.Errorf("%w: secret is required", ErrInvalid)
	}
	if req.Secret != "" && req.AcceptUnauthenticated {
		return fmt.Errorf("%w: secret and accept_unauthenticated are mutually exclusive", ErrInvalid)
	}
	if req.AllowQueryToken != nil && req.AcceptUnauthenticated {
		return fmt.Errorf("%w: allow_query_token and accept_unauthenticated are mutually exclusive", ErrInvalid)
	}
	if len(req.Secret) > 512 {
		return errors.New("streams: secret too long (max 512 characters)")
	}
	st, err := s.owned(ctx, owner, id)
	if err != nil {
		return err
	}
	adapter, ok := s.opts.Registry.Get(st.Source)
	if !ok {
		return fmt.Errorf("%w: %q", ErrBadSource, st.Source)
	}
	cfg, err := s.opts.Store.GetIngestConfig(ctx, st.ID)
	if err != nil {
		return err
	}
	updated, err := adapter.SetSecret(ctx, cfg, ingest.SetSecretRequest{
		Secret:                req.Secret,
		AcceptUnauthenticated: req.AcceptUnauthenticated,
		AllowQueryToken:       req.AllowQueryToken,
	})
	if err != nil {
		return err
	}
	if err := s.opts.Store.SetIngestConfig(ctx, st.ID, updated); err != nil {
		return err
	}
	s.opts.Logger.Info("stream secret set", "stream_id", st.ID, "owner_account", owner.ID)
	return nil
}

// Rotate replaces a notimux-generated credential; the previous one stays
// valid for the adapter's grace window (ROADMAP.md §8).
func (s *Service) Rotate(ctx context.Context, owner core.Account, id string) (ingest.RotateResult, error) {
	if err := s.allowMutation(owner); err != nil {
		return ingest.RotateResult{}, err
	}
	st, err := s.owned(ctx, owner, id)
	if err != nil {
		return ingest.RotateResult{}, err
	}
	adapter, ok := s.opts.Registry.Get(st.Source)
	if !ok {
		return ingest.RotateResult{}, fmt.Errorf("%w: %q", ErrBadSource, st.Source)
	}
	cfg, err := s.opts.Store.GetIngestConfig(ctx, st.ID)
	if err != nil {
		return ingest.RotateResult{}, err
	}
	result, err := adapter.Rotate(ctx, cfg, ingest.ConfigureRequest{
		StreamID: st.ID,
		BaseURL:  s.opts.BaseURL,
	})
	if err != nil {
		return ingest.RotateResult{}, err
	}
	if err := s.opts.Store.SetIngestConfig(ctx, st.ID, result.IngestConfig); err != nil {
		return ingest.RotateResult{}, err
	}
	s.opts.Logger.Info("stream secret rotated", "stream_id", st.ID, "owner_account", owner.ID)
	return result, nil
}

// Delete removes a stream: SQL row first, then log storage — the
// lifecycle sweeper catches crash windows in between (ROADMAP.md §4).
func (s *Service) Delete(ctx context.Context, owner core.Account, id string) error {
	if err := s.opts.Store.DeleteStream(ctx, owner.ID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrNotFound
		}
		return err
	}
	if err := s.opts.Log.DeleteStream(ctx, id); err != nil {
		return err
	}
	s.opts.Logger.Info("stream deleted", "stream_id", id, "owner_account", owner.ID)
	return nil
}

// owned resolves a stream and checks ownership; foreign streams are
// indistinguishable from missing ones.
func (s *Service) owned(ctx context.Context, owner core.Account, id string) (core.Stream, error) {
	st, err := s.opts.Store.GetStream(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return core.Stream{}, ErrNotFound
		}
		return core.Stream{}, err
	}
	if st.OwnerAccount != owner.ID {
		return core.Stream{}, ErrNotFound
	}
	return st, nil
}

// adapterStatus summarizes the stored ingest config. A missing config
// (crash between creation and storage) reads as "not configured" rather
// than an error.
func (s *Service) adapterStatus(ctx context.Context, st core.Stream) map[string]any {
	adapter, ok := s.opts.Registry.Get(st.Source)
	if !ok {
		return nil
	}
	cfg, err := s.opts.Store.GetIngestConfig(ctx, st.ID)
	if err != nil {
		return map[string]any{"configured": false}
	}
	status, err := adapter.Status(cfg)
	if err != nil {
		return map[string]any{"configured": false}
	}
	return status
}
