// The inbound webhook endpoint: POST /hooks/{stream_id}. The flow per
// ROADMAP.md §8: route → rate-limit → cap body → adapter.Verify (the
// only rejection path) → mint envelope → durable Append → 2xx. The ack
// is fast because durability is JetStream's job, not a local queue's.
package ingest

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/typograph/notimux/internal/core"
	"github.com/typograph/notimux/internal/store"
)

// Inbound rate limits (ROADMAP.md §7). Generous for legitimate bursts
// (a repo release can fan out many deliveries); enough to stop floods.
const (
	ipRate      = rate.Limit(20) // per source IP
	ipBurst     = 100
	streamRate  = rate.Limit(10) // per stream
	streamBurst = 50
)

// Meta caps (ROADMAP.md §2 rule 2 / §7).
const (
	maxMetaKeys  = 16
	maxMetaBytes = 1 << 10
)

// HandlerOptions wires the ingest endpoint.
type HandlerOptions struct {
	Store    *store.Store
	Log      core.Log
	Registry *Registry
	// MaxBodyBytes caps inbound bodies (413 beyond).
	MaxBodyBytes int64
	Logger       *slog.Logger
}

// Handler serves POST /hooks/{stream_id}.
type Handler struct {
	opts    HandlerOptions
	ips     *keyLimiters
	streams *keyLimiters
	mux     *http.ServeMux
}

// NewHandler builds the ingest endpoint.
func NewHandler(opts HandlerOptions) *Handler {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	h := &Handler{
		opts:    opts,
		ips:     newKeyLimiters(ipRate, ipBurst),
		streams: newKeyLimiters(streamRate, streamBurst),
	}
	h.mux = http.NewServeMux()
	h.mux.HandleFunc("POST /hooks/{id}", h.handleDelivery)
	return h
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) handleDelivery(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	streamID := r.PathValue("id")

	st, err := h.opts.Store.GetStream(ctx, streamID)
	if err != nil {
		// Unknown — or deleted — streams read identically.
		http.NotFound(w, r)
		return
	}
	adapter, ok := h.opts.Registry.Get(st.Source)
	if !ok {
		h.opts.Logger.Error("stream has no registered source adapter", "stream_id", st.ID, "source", st.Source)
		http.NotFound(w, r)
		return
	}

	if !h.ips.Allow(clientIP(r)) || !h.streams.Allow(streamID) {
		writeIngestError(w, http.StatusTooManyRequests, "rate limit exceeded")
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, h.opts.MaxBodyBytes))
	if err != nil {
		writeIngestError(w, http.StatusRequestEntityTooLarge, "body too large")
		return
	}

	cfg, err := h.opts.Store.GetIngestConfig(ctx, st.ID)
	if err != nil {
		// A stream provisioned but never configured cannot authenticate
		// anything yet. Same body as a bad signature: no oracle for
		// "secret not set" versus "signature wrong".
		writeIngestError(w, http.StatusUnauthorized, "delivery rejected")
		return
	}
	if !adapter.Ready(cfg) {
		// Provider-minted secrets (Stripe) leave the URL live before the
		// secret exists. The endpoint stays closed until it is armed.
		writeIngestError(w, http.StatusUnauthorized, "delivery rejected")
		return
	}

	d := Delivery{Header: r.Header, Query: r.URL.Query(), Body: body}
	if err := adapter.Verify(ctx, cfg, d); err != nil {
		if errors.Is(err, ErrBadDelivery) {
			writeIngestError(w, http.StatusUnauthorized, "delivery rejected")
			return
		}
		// Config decode failures are server-side, not the sender's.
		h.opts.Logger.Error("verify error", "stream_id", st.ID, "err", err)
		writeIngestError(w, http.StatusInternalServerError, "verification error")
		return
	}

	// Mint the envelope (ROADMAP.md §2 rule 4): the adapter supplies the
	// EventID from transport evidence; an empty ID mints CSPRNG in
	// Append, asserting no identity — never a content hash.
	env := &core.Envelope{
		StreamID:   st.ID,
		EventID:    adapter.EventID(d),
		ReceivedAt: time.Now().UTC(),
		Blob:       body,
	}
	if st.MetaPolicy != "none" {
		env.Meta = capMeta(adapter.Meta(d))
	}

	// Durable append before the ack (ROADMAP.md §8). Duplicate EventIDs
	// within the window map to the original position and store nothing.
	if err := h.opts.Log.Append(ctx, env); err != nil {
		h.opts.Logger.Error("append failed", "stream_id", st.ID, "err", err)
		writeIngestError(w, http.StatusInternalServerError, "storage unavailable")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"accepted": true, "seq": env.Seq})
}

// capMeta enforces the Meta caps: at most maxMetaKeys entries and at most
// maxMetaBytes total value bytes, kept deterministic by key order.
func capMeta(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make(map[string]string, len(keys))
	total := 0
	for _, k := range keys {
		if len(out) >= maxMetaKeys {
			break
		}
		if total+len(m[k]) > maxMetaBytes {
			continue // oversized entry: skip, keep filling
		}
		out[k] = m[k]
		total += len(m[k])
	}
	return out
}

// keyLimiters is a per-key token bucket (source IPs, stream IDs) with a
// bound against key spray. Process-local — same single-node caveat as
// the other limiters (#1).
type keyLimiters struct {
	mu    sync.Mutex
	m     map[string]*rate.Limiter
	last  map[string]time.Time
	rl    rate.Limit
	burst int
}

func newKeyLimiters(rl rate.Limit, burst int) *keyLimiters {
	return &keyLimiters{m: make(map[string]*rate.Limiter), last: make(map[string]time.Time), rl: rl, burst: burst}
}

const maxTrackedKeys = 100_000

// staleKeyAfter is when an idle limiter becomes prunable. Old entries
// (a source IP that stopped sending, a stream that went quiet) are
// safe to forget; their token buckets refill while untracked.
const staleKeyAfter = time.Hour

func (l *keyLimiters) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	// Opportunistic prune instead of a wholesale reset: a wholesale
	// reset (the first draft) could be *sprayed* — an attacker sending
	// 100k requests from distinct sources would wipe every honest
	// stream's limit in one shot. This sweep only forgets entries idle
	// long enough for their buckets to have fully refilled anyway.
	if len(l.m) >= maxTrackedKeys/2 {
		for k := range l.m {
			if time.Since(l.last[k]) > staleKeyAfter {
				delete(l.m, k)
				delete(l.last, k)
			}
		}
	}

	lim, ok := l.m[key]
	if !ok {
		lim = rate.NewLimiter(l.rl, l.burst)
		l.m[key] = lim
	}
	l.last[key] = time.Now()
	return lim.Allow()
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeIngestError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// clientIP extracts the originating address; X-Forwarded-For is trusted
// when present (set it in your reverse proxy; direct clients cannot).
func clientIP(r *http.Request) string {
	if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
		first := strings.TrimSpace(strings.SplitN(fwd, ",", 2)[0])
		if first != "" {
			if host, _, err := net.SplitHostPort(first); err == nil {
				return host
			}
			return first
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
