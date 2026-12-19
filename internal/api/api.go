// Package api serves the /v1 REST surface: account registration and token
// management (ROADMAP.md §7, §10). Stream management (/v1/streams) and the
// MCP endpoint (/mcp) land in M2 alongside this file; inbound webhook
// ingestion (/hooks) in M3.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/typograph/notimux/internal/auth"
	"github.com/typograph/notimux/internal/config"
	"github.com/typograph/notimux/internal/core"
	"github.com/typograph/notimux/internal/peer"
	"github.com/typograph/notimux/internal/store"
	"github.com/typograph/notimux/internal/streams"
)

// maxBody limits JSON request bodies on this surface.
const maxBody = 4 << 10 // 4 KiB

// SubscriptionRemover drops a webhook delivery consumer after its grant
// is deleted. The store does not know about the queue.
type SubscriptionRemover interface {
	Remove(ctx context.Context, streamID, subID string) error
}

// Server builds the /v1 route table.
type Server struct {
	cfg     config.Config
	store   *store.Store
	streams *streams.Service
	log     *slog.Logger
	ips     *ipLimiters
	trusted []netip.Prefix
	subs    SubscriptionRemover
}

// New creates a Server.
func New(cfg config.Config, st *store.Store, svc *streams.Service, log *slog.Logger) *Server {
	return &Server{cfg: cfg, store: st, streams: svc, log: log, ips: newIPLimiters(), trusted: cfg.TrustedProxies}
}

// SetSubscriptionRemover wires the delivery queue so a revoked token's
// webhook consumers are removed with the grants. Nil skips the queue
// call; the rows are still deleted, and an in-flight delivery re-reads
// the row before it POSTs.
func (s *Server) SetSubscriptionRemover(r SubscriptionRemover) {
	s.subs = r
}

// Handler builds the /v1 route table behind the surface-wide body
// read deadline (#20) — armed at entry, never cleared by us: net/http
// zeroes the conn deadline once a request body is drained (at EOF it
// starts the background read, which clears the deadline; bodyless
// requests clear it immediately), and the post-handler drain of an
// unread body inherits the armed deadline. That drain is what finally
// releases the goroutine a trickle is squatting, including on the
// early-return paths (rate limits, auth) that never reach a decode.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("POST /v1/agents", s.handleRegister)
	mux.HandleFunc("GET /v1/me", s.auth(s.handleMe))
	mux.HandleFunc("POST /v1/tokens", s.auth(s.handleCreateToken))
	mux.HandleFunc("GET /v1/tokens", s.auth(s.handleListTokens))
	mux.HandleFunc("DELETE /v1/tokens/{id}", s.auth(s.handleRevokeToken))
	mux.HandleFunc("GET /v1/subscriptions", s.auth(s.handleListSubscriptions))
	mux.HandleFunc("DELETE /v1/subscriptions/{id}", s.auth(s.handleDeleteSubscription))
	mux.HandleFunc("POST /v1/streams", s.auth(s.handleCreateStream))
	mux.HandleFunc("GET /v1/streams", s.auth(s.handleListStreams))
	mux.HandleFunc("GET /v1/streams/{id}", s.auth(s.handleGetStream))
	mux.HandleFunc("POST /v1/streams/{id}/secret", s.auth(s.handleSetStreamSecret))
	mux.HandleFunc("POST /v1/streams/{id}/rotate", s.auth(s.handleRotateStream))
	mux.HandleFunc("DELETE /v1/streams/{id}", s.auth(s.handleDeleteStream))
	return s.readDeadline(mux)
}

// readDeadline arms the body read deadline around next (#20).
func (s *Server) readDeadline(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := http.NewResponseController(w).SetReadDeadline(time.Now().Add(bodyReadTimeout)); err != nil {
			// Nothing wraps w on this surface, so this is unreachable in
			// practice; degrade to the size cap alone rather than refuse.
			s.log.Warn("body read deadline unavailable", "err", err)
		}
		next.ServeHTTP(w, r)
	})
}

// auth wraps a handler with the bearer-token middleware.
func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return auth.Middleware(s.store, s.log)(next).ServeHTTP
}

type registerRequest struct {
	Name       string `json:"name"`
	InviteCode string `json:"invite_code"`
}

// handleRegister creates an account and mints its first token (shown once,
// never stored). Registration is open unless an invite code is configured.
// The global account ceiling (NOTIMUX_MAX_ACCOUNTS, default unlimited) is a
// belt-and-suspenders bound: even a leaked invite code cannot mint unbounded
// accounts.
func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if !s.ips.Allow(peer.ClientIP(r, s.trusted)) {
		writeError(w, http.StatusTooManyRequests, "registration rate limit exceeded; slow down")
		return
	}

	var req registerRequest
	if err := decodeBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > 64 {
		writeError(w, http.StatusBadRequest, "name must be 1-64 characters")
		return
	}
	if !auth.CheckInvite(req.InviteCode, s.cfg.InviteCode) {
		writeError(w, http.StatusForbidden, "registration requires a valid invite code")
		return
	}

	// The global ceiling: enforced by the store insert itself, so it
	// holds even when the process-local rate limiter is bypassed (the
	// friends-VPS review 2026-12-08). It bounds one database file, not a
	// fleet — a store-backed limiter is the multi-replica work (#1).
	// The count ahead of the insert is the fast path, and it fails
	// closed: a store that cannot be counted is refused rather than
	// treated as under the ceiling.
	var acct core.Account
	if s.cfg.MaxAccounts > 0 {
		n, err := s.store.CountAccounts(r.Context())
		if err != nil {
			s.log.Error("account ceiling count failed", "err", err)
			writeError(w, http.StatusServiceUnavailable, "registration unavailable")
			return
		}
		if n >= s.cfg.MaxAccounts {
			s.log.Warn("account ceiling reached", "count", n, "max", s.cfg.MaxAccounts)
			writeError(w, http.StatusTooManyRequests, "account limit reached; contact the operator")
			return
		}
		acct, err = s.store.CreateAccountIfBelow(r.Context(), req.Name, s.cfg.MaxAccounts)
		if err != nil {
			if errors.Is(err, store.ErrAccountLimit) {
				// The pre-check passed but the insert lost the race to
				// the ceiling. Same answer as the pre-check: 429.
				s.log.Warn("account ceiling reached", "max", s.cfg.MaxAccounts)
				writeError(w, http.StatusTooManyRequests, "account limit reached; contact the operator")
				return
			}
			s.serverError(w, r, err)
			return
		}
	} else {
		var err error
		acct, err = s.store.CreateAccount(r.Context(), req.Name)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	tok, plaintext, err := s.store.CreateToken(r.Context(), acct.ID, "default")
	if err != nil {
		s.serverError(w, r, err)
		return
	}

	s.log.Info("account registered", "account_id", acct.ID, "token_id", tok.ID)
	writeJSON(w, http.StatusCreated, map[string]any{
		"agent_id": acct.ID,
		"name":     acct.Name,
		"token":    plaintext,
	})
}

// handleMe reports the authenticated account.
func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid or missing bearer token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"agent_id":   p.Account.ID,
		"name":       p.Account.Name,
		"created_at": p.Account.CreatedAt,
	})
}

type tokenRequest struct {
	Name string `json:"name"`
}

// handleCreateToken mints an additional token for the authenticated
// account.
func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid or missing bearer token")
		return
	}
	var req tokenRequest
	if err := decodeBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if len(req.Name) > 64 {
		writeError(w, http.StatusBadRequest, "name must be at most 64 characters")
		return
	}

	tok, plaintext, err := s.store.CreateToken(r.Context(), p.Account.ID, req.Name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.log.Info("token minted", "account_id", p.Account.ID, "token_id", tok.ID)
	writeJSON(w, http.StatusCreated, map[string]any{
		"token_id": tok.ID,
		"name":     tok.Name,
		"token":    plaintext,
	})
}

// handleListTokens lists the account's tokens — never any token material.
func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid or missing bearer token")
		return
	}
	toks, err := s.store.ListTokens(r.Context(), p.Account.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": toks})
}

// handleRevokeToken revokes one of the account's tokens. A token that does
// not exist or belongs to someone else is reported the same way: 404.
func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid or missing bearer token")
		return
	}
	grants, err := s.store.RevokeToken(r.Context(), p.Account.ID, r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "no such token")
			return
		}
		s.serverError(w, r, err)
		return
	}
	s.removeGrants(r.Context(), grants)
	s.log.Info("token revoked", "account_id", p.Account.ID, "token_id", r.PathValue("id"))
	w.WriteHeader(http.StatusNoContent)
}

// subscriptionView is a grant as listed. The signing secret is never
// included.
type subscriptionView struct {
	ID        string    `json:"id"`
	StreamID  string    `json:"stream_id"`
	EventName string    `json:"event_name"`
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
	Status    string    `json:"status"`
}

func subscriptionViews(subs []store.WebhookSubscription) []subscriptionView {
	out := make([]subscriptionView, 0, len(subs))
	for _, sub := range subs {
		out = append(out, subscriptionView{
			ID:        sub.ID,
			StreamID:  sub.StreamID,
			EventName: sub.EventName,
			URL:       sub.URL,
			ExpiresAt: sub.ExpiresAt,
			Status:    sub.Status,
		})
	}
	return out
}

func (s *Server) handleListSubscriptions(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid or missing bearer token")
		return
	}
	subs, err := s.store.ListWebhookSubscriptionsByOwner(r.Context(), p.Account.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"subscriptions": subscriptionViews(subs)})
}

func (s *Server) handleDeleteSubscription(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid or missing bearer token")
		return
	}
	sub, err := s.store.DeleteWebhookSubscriptionForOwner(r.Context(), p.Account.ID, r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "no such subscription")
			return
		}
		s.serverError(w, r, err)
		return
	}
	s.removeGrants(r.Context(), []store.RevokedGrant{{ID: sub.ID, StreamID: sub.StreamID}})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) removeGrants(ctx context.Context, grants []store.RevokedGrant) {
	if s.subs == nil {
		return
	}
	for _, g := range grants {
		if err := s.subs.Remove(ctx, g.StreamID, g.ID); err != nil {
			s.log.Error("webhook consumer remove failed", "subscription_id", g.ID, "err", err)
		}
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// principal resolves the authenticated account, replying 401 if absent.
func principal(w http.ResponseWriter, r *http.Request) (core.Account, bool) {
	p, ok := auth.PrincipalFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid or missing bearer token")
		return core.Account{}, false
	}
	return p.Account, true
}

type createStreamRequest struct {
	Name   string `json:"name"`
	Source string `json:"source"`
}

// handleCreateStream provisions a stream (the REST face of create_stream).
func (s *Server) handleCreateStream(w http.ResponseWriter, r *http.Request) {
	owner, ok := principal(w, r)
	if !ok {
		return
	}
	var req createStreamRequest
	if err := decodeBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	created, err := s.streams.Create(r.Context(), owner, req.Name, req.Source)
	if err != nil {
		s.streamError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

// handleListStreams lists the account's streams.
func (s *Server) handleListStreams(w http.ResponseWriter, r *http.Request) {
	owner, ok := principal(w, r)
	if !ok {
		return
	}
	items, err := s.streams.List(r.Context(), owner)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"streams": items})
}

// handleGetStream returns one stream's status.
func (s *Server) handleGetStream(w http.ResponseWriter, r *http.Request) {
	owner, ok := principal(w, r)
	if !ok {
		return
	}
	status, err := s.streams.Get(r.Context(), owner, r.PathValue("id"))
	if err != nil {
		s.streamError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, status)
}

type setSecretRequest struct {
	Secret                string `json:"secret"`
	AcceptUnauthenticated bool   `json:"accept_unauthenticated"`
	// AllowQueryToken is tri-state: absent keeps the generic stream's
	// query-transport posture, true arms it, false disarms it.
	AllowQueryToken *bool `json:"allow_query_token"`
}

// handleSetStreamSecret stores a provider-generated secret (stripe-style)
// or a replacement shared token (generic). An empty secret is rejected.
// accept_unauthenticated is the generic-only opt-in to no token.
func (s *Server) handleSetStreamSecret(w http.ResponseWriter, r *http.Request) {
	owner, ok := principal(w, r)
	if !ok {
		return
	}
	var req setSecretRequest
	if err := decodeBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.streams.SetSecret(r.Context(), owner, r.PathValue("id"), streams.SetSecretRequest{
		Secret:                req.Secret,
		AcceptUnauthenticated: req.AcceptUnauthenticated,
		AllowQueryToken:       req.AllowQueryToken,
	}); err != nil {
		s.streamError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleRotateStream replaces a notimux-generated credential.
func (s *Server) handleRotateStream(w http.ResponseWriter, r *http.Request) {
	owner, ok := principal(w, r)
	if !ok {
		return
	}
	result, err := s.streams.Rotate(r.Context(), owner, r.PathValue("id"))
	if err != nil {
		s.streamError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"secret": result.Secret})
}

// handleDeleteStream removes a stream.
func (s *Server) handleDeleteStream(w http.ResponseWriter, r *http.Request) {
	owner, ok := principal(w, r)
	if !ok {
		return
	}
	if err := s.streams.Delete(r.Context(), owner, r.PathValue("id")); err != nil {
		s.streamError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// streamError maps service errors to responses. Foreign streams are
// indistinguishable from missing ones: 404.
func (s *Server) streamError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, streams.ErrNotFound):
		writeError(w, http.StatusNotFound, "no such stream")
	case errors.Is(err, streams.ErrBadSource), errors.Is(err, streams.ErrInvalid):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, streams.ErrLimit):
		// REST face of the MCP ResourceExhausted condition (ROADMAP §7).
		writeError(w, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, streams.ErrRateLimited):
		writeError(w, http.StatusTooManyRequests, err.Error())
	default:
		s.serverError(w, r, err)
	}
}

// bodyReadTimeout bounds how long a /v1 request body may take to
// arrive (issue #20): MaxBytesReader caps bytes, not time, and a
// trickled body would otherwise hold the goroutine — through the
// handler's own read and net/http's post-handler drain alike. A var so
// tests can shorten it (the testBeforeSubscribeUpsert seam precedent).
var bodyReadTimeout = 30 * time.Second

// decodeBody parses a small JSON request body. The read runs under
// the surface deadline armed in Handler (#20).
func decodeBody(w http.ResponseWriter, r *http.Request, v any) error {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(v); err != nil {
		return fmt.Errorf("invalid JSON body")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func (s *Server) serverError(w http.ResponseWriter, r *http.Request, err error) {
	s.log.Error("internal error", "method", r.Method, "path", r.URL.Path, "err", err)
	writeError(w, http.StatusInternalServerError, "internal error")
}

// ipLimiters rate-limits registration per client IP. Registration is a
// rare event; the default is deliberately tight.
//
// Process-local: enforcement is single-node only until a store-backed
// limiter lands before multi-replica SaaS (#1; see ROADMAP.md §7).
// Stream-creation caps (ROADMAP.md §7) arrive with the stream tools in
// M2.
type ipLimiters struct {
	mu  sync.Mutex
	m   map[string]*ipEntry
	max int
}

type ipEntry struct {
	lim  *rate.Limiter
	last time.Time
}

func newIPLimiters() *ipLimiters {
	return &ipLimiters{m: make(map[string]*ipEntry)}
}

// Allow consumes one registration slot for ip.
func (l *ipLimiters) Allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	if e, ok := l.m[ip]; ok {
		e.last = time.Now()
		return e.lim.Allow()
	}
	if len(l.m) >= l.maxKeys() {
		for k, v := range l.m {
			if time.Since(v.last) > time.Hour {
				delete(l.m, k)
			}
		}
	}
	if len(l.m) >= l.maxKeys() {
		return false
	}
	e := &ipEntry{lim: rate.NewLimiter(rate.Limit(0.2), 3), last: time.Now()} // 3 burst, then 1 per 5s
	l.m[ip] = e
	return e.lim.Allow()
}

func (l *ipLimiters) maxKeys() int {
	if l.max > 0 {
		return l.max
	}
	return peer.MaxLimiterKeys
}
