// Package mcp implements notimux's MCP surface: the stream-management
// tools (this milestone) and, from M4, the Events consumer for
// io.modelcontextprotocol/events (poll → M4, push → M5, webhook-out → M6).
//
// Stream logic does not live here: the tools are a thin face over
// internal/streams, which is also the face behind /v1/streams REST
// (ROADMAP.md §3, invariant 4).
package mcp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/typograph/notimux/internal/auth"
	"github.com/typograph/notimux/internal/core"
	"github.com/typograph/notimux/internal/delivery"
	"github.com/typograph/notimux/internal/store"
	"github.com/typograph/notimux/internal/streams"
)

// eventsExtensionID is the MCP Events extension identifier
// (io.modelcontextprotocol/events, ROADMAP.md §6).
const eventsExtensionID = "io.modelcontextprotocol/events"

// Options configures the MCP server.
type Options struct {
	// Streams is the stream-management service both faces share.
	Streams *streams.Service
	// Store resolves bearer tokens to principals.
	Store *store.Store
	// Log is the event log (core.Log) behind the Events methods.
	Log core.Log
	// Version is the server version advertised in discover.
	Version string
	// Logger is for integration-debugging diagnostics; defaults to
	// slog.Default().
	Logger *slog.Logger
	// AdvertiseEvents turns on the Events extension capability — Final
	// form plus the draft-era top-level `events` key via
	// ServerCapabilities.Experimental (ROADMAP.md §6). The events/*
	// methods are served regardless; the flag controls discovery, and
	// stays off until at least one delivery mode answers (poll, M4).
	AdvertiseEvents bool

	// Queue is the delivery seam for webhook-out (ROADMAP.md §4): the
	// bus (JetStream durable pull consumers) in production, a memtest
	// twin in tests. Nil disables the webhook-out methods — a server
	// without a queue answers -32601 rather than pretending to deliver.
	Queue delivery.Queue

	// WebhookAllowPrivate relaxes the SSRF guard for tests (localhost
	// receivers). Never set in production; no env knob exists to
	// loosen a running server.
	WebhookAllowPrivate bool

	// WebhookTLS overrides callback certificate verification (tests
	// point the guard at httptest's self-signed servers).
	WebhookTLS *tls.Config

	// DeliveryTick / DeliveryRetryBackoff tune the webhook engine's
	// cadence and retry schedule; zero/nil means the defaults
	// (webhook.go). Test knobs.
	DeliveryTick         time.Duration
	DeliveryRetryBackoff func(attempt int64) time.Duration

	// MaxPushStreams caps concurrent events/stream requests per
	// principal (ROADMAP §7; the conformance quota row probes it) —
	// a runaway guard, not a quota: the spec exempts events/stream
	// from general concurrency caps, so the default sits far above
	// any honest client. Default 64; never below 3.
	MaxPushStreams int64

	// MaxWebhookSubscriptions caps webhook subscriptions per account
	// (issue #13): each active row is a JetStream consumer, so an
	// uncapped registry is a runaway resource on a shared instance. A
	// runaway guard, not accounting — refreshes of existing keys are
	// never refused, only first subscribes. Zero means unlimited.
	// Default 64 (config: NOTIMUX_MAX_SUBSCRIPTIONS).
	MaxWebhookSubscriptions int64

	// ConformanceControls registers the events_conformance_* fixture
	// tools the official SEP-3415 suite probes for (quota,
	// subscribe_as, subscription_exists). Test/conformance instances
	// only — never enable in production.
	ConformanceControls bool

	// ConformanceOperators is the allowlist behind
	// events_conformance_subscribe_as: the account IDs allowed to
	// mint fixture accounts while ConformanceControls is on. Empty
	// refuses every caller (#23) — the mint is operator-only, not a
	// capability of any authenticated account. Account IDs, not
	// names: names are not unique, IDs are exact.
	ConformanceOperators []string
}

// Server is notimux's MCP server.
type Server struct {
	opts   Options
	sdk    *mcp.Server
	engine *webhookEngine
	// deliveryClient is the SSRF-guarded client for the verification
	// handshake; the engine keeps its own (delivery-timeout) twin.
	deliveryClient *http.Client
	// pushSlots counts live push streams per principal.
	pushSlots *streamSlots
	// verifyHosts paces verification POSTs per destination host
	// (issue #13; SEP-3415's SHOULD).
	verifyHosts *verifyHosts
	// tokenRevoked, when set, replaces the store lookup. Tests inject a
	// database error so a busy lookup does not drop a live stream.
	tokenRevoked func(context.Context, string) (bool, error)
}

// New builds the MCP server and registers the stream tools.
func New(opts Options) *Server {
	caps := &mcp.ServerCapabilities{}
	if opts.AdvertiseEvents {
		caps.AddExtension(eventsExtensionID, map[string]any{"listChanged": false})
		// Draft-era clients (deployed before SEP-3415 Final) read the old
		// top-level capability key.
		caps.Experimental = map[string]any{"events": map[string]any{"listChanged": false}}
	}

	sdk := mcp.NewServer(&mcp.Implementation{Name: "notimux", Version: opts.Version}, &mcp.ServerOptions{
		Capabilities: caps,
		Instructions: "notimux receives webhook notifications from upstream providers (GitHub, Stripe, Standard Webhooks, generic) and delivers them as events. Create a stream, configure the provider with the returned webhook URL and secret, then subscribe to its events.",
	})
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	// The push-stream cap: default 8; the spec's floor is 3 (three
	// concurrent streams on one type must stay open), so a smaller
	// value is raised to it rather than accepted — a cap below 3 would
	// fail a spec MUST silently.
	if opts.MaxPushStreams <= 0 {
		opts.MaxPushStreams = 64
	}
	if opts.MaxPushStreams < 3 {
		opts.MaxPushStreams = 3
	}
	s := &Server{opts: opts, sdk: sdk, pushSlots: newStreamSlots(), verifyHosts: newVerifyHosts(verifyHostBurst, verifyHostRefill)}
	s.registerTools()
	s.registerEvents()
	s.registerEventsStream()
	if opts.ConformanceControls {
		s.registerConformanceControls()
	}
	if opts.Queue != nil {
		// Webhook-out (M6): the guarded callback client, the engine,
		// and the events/subscribe surface arrive together — a server
		// that advertises nothing it cannot serve.
		guard := delivery.GuardConfig{AllowPrivate: opts.WebhookAllowPrivate, TLS: opts.WebhookTLS}
		s.deliveryClient = guard.Client(verificationTimeout)
		retry := opts.DeliveryRetryBackoff
		if retry == nil {
			retry = retryBackoff
		}
		tick := opts.DeliveryTick
		if tick <= 0 {
			tick = engineTick
		}
		s.engine = &webhookEngine{
			s:       s,
			queue:   opts.Queue,
			client:  guard.Client(deliveryTimeout),
			retry:   retry,
			tick:    tick,
			lastSeq: make(map[string]int64),
			jobs:    make(chan deliveryJob),
		}
		s.registerEventsSubscribe()
	}
	return s
}

// Handler serves the MCP Streamable HTTP endpoint behind bearer-token
// authentication. The transport runs stateless — required for real
// 2026-07-28 sessions on this SDK (stateful caps negotiation at
// 2025-11-25), and a natural fit: notimux keeps no session state, so
// every request is authenticated from its headers and answered from the
// shared store and log. The SDK derives session contexts from the HTTP
// request (connectStreamable(req.Context(), ...)), so tool handlers
// receive the principal directly. Both auth paths fail closed; see
// TestMCPRequiresAuth and TestPrincipalPaths.
func (s *Server) Handler() http.Handler {
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s.sdk }, &mcp.StreamableHTTPOptions{Stateless: true})
	// The routing-header rule answers on the HTTP layer (400 +
	// HeaderMismatch), which only a wrapper ahead of the SDK can do;
	// auth stays the outermost concern.
	guarded := s.routingHeaderGuard(h)
	return auth.Middleware(s.opts.Store, s.opts.Logger)(guarded)
}

// principal resolves the calling account. The auth middleware normally
// carries the principal in the request context; the SDK also surfaces the
// HTTP headers on the request's Extra, which covers session continuations
// the middleware has not seen.
func (s *Server) principal(ctx context.Context, extra *mcp.RequestExtra) (core.Account, error) {
	if p, ok := auth.PrincipalFrom(ctx); ok {
		return p.Account, nil
	}
	owner, _, err := s.caller(ctx, extra)
	return owner, err
}

// caller resolves the account and the token id that authenticated it.
// The token id comes from the middleware context, or from the
// Authorization header when the context does not have one. The header
// lookup does not write last_used_at. If neither yields a token id,
// the call fails closed.
func (s *Server) caller(ctx context.Context, extra *mcp.RequestExtra) (core.Account, string, error) {
	if p, ok := auth.PrincipalFrom(ctx); ok && p.TokenID != "" {
		return p.Account, p.TokenID, nil
	}
	header := ""
	if h, ok := auth.AuthorizationFrom(ctx); ok {
		header = h
	}
	if header == "" && extra != nil {
		header = extra.Header.Get("Authorization")
	}
	tok, ok := auth.BearerFromHeader(header)
	if !ok {
		return core.Account{}, "", auth.ErrUnauthorized
	}
	p, err := s.opts.Store.PrincipalByTokenHash(ctx, auth.HashToken(tok))
	if err != nil {
		return core.Account{}, "", err
	}
	if p.TokenID == "" {
		return core.Account{}, "", auth.ErrUnauthorized
	}
	return p.Account, p.TokenID, nil
}

// requireCaller is caller with the errors a method handler returns.
// A missing token does not open the call. A lookup error is not
// reported as a revoke.
func (s *Server) requireCaller(ctx context.Context, extra *mcp.RequestExtra) (core.Account, string, error) {
	owner, tokenID, err := s.caller(ctx, extra)
	if err != nil {
		if errors.Is(err, auth.ErrUnauthorized) {
			return core.Account{}, "", errForbidden("no authenticated principal")
		}
		return core.Account{}, "", errInternal("authentication unavailable")
	}
	return owner, tokenID, nil
}

// tokenIsRevoked reports whether the token that opened a stream is
// gone or revoked. A database error is returned and is not a revoke.
func (s *Server) tokenIsRevoked(ctx context.Context, tokenID string) (bool, error) {
	if s.tokenRevoked != nil {
		return s.tokenRevoked(ctx, tokenID)
	}
	return s.opts.Store.TokenRevoked(ctx, tokenID)
}

// log returns the event log behind the Events methods.
func (s *Server) log() core.Log { return s.opts.Log }

func (s *Server) registerTools() {
	s.addCreateStream()
	s.addListStreams()
	s.addGetStream()
	s.addSetStreamSecret()
	s.addRotateSecret()
	s.addDeleteStream()
	s.addWhoami()
	s.addListSubscriptions()
	s.addDeleteSubscription()
}

type createStreamIn struct {
	Name   string `json:"name"   jsonschema:"human-readable name for the stream"`
	Source string `json:"source" jsonschema:"upstream source: github, stripe, swh, or generic"`
}

type createStreamOut struct {
	StreamID        string         `json:"stream_id"`
	Name            string         `json:"name"`
	Source          string         `json:"source"`
	WebhookURL      string         `json:"webhook_url,omitempty"`
	Secret          string         `json:"secret,omitempty" jsonschema:"shown once — store it now"`
	Instructions    string         `json:"instructions,omitempty"`
	EffectivePolicy map[string]any `json:"effective_policy"`
}

func (s *Server) addCreateStream() {
	mcp.AddTool(s.sdk, &mcp.Tool{
		Name:        "create_stream",
		Description: "Create a notification stream that receives webhooks from an upstream provider (github, stripe, swh, or generic). Returns the webhook URL, a secret, and setup instructions to configure the provider.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in createStreamIn) (*mcp.CallToolResult, createStreamOut, error) {
		owner, err := s.principal(ctx, req.Extra)
		if err != nil {
			return nil, createStreamOut{}, err
		}
		created, err := s.opts.Streams.Create(ctx, owner, in.Name, in.Source)
		if err != nil {
			return nil, createStreamOut{}, toolError(err)
		}
		return nil, createStreamOut{
			StreamID:        created.Stream.ID,
			Name:            created.Stream.Name,
			Source:          created.Stream.Source,
			WebhookURL:      created.WebhookURL,
			Secret:          created.Secret,
			Instructions:    created.Instructions,
			EffectivePolicy: created.Policy,
		}, nil
	})
}

type listStreamsOut struct {
	Streams []streams.Status `json:"streams"`
}

func (s *Server) addListStreams() {
	mcp.AddTool(s.sdk, &mcp.Tool{
		Name:        "list_streams",
		Description: "List your notification streams with their setup status. Never returns secret material.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, listStreamsOut, error) {
		owner, err := s.principal(ctx, req.Extra)
		if err != nil {
			return nil, listStreamsOut{}, err
		}
		items, err := s.opts.Streams.List(ctx, owner)
		if err != nil {
			return nil, listStreamsOut{}, err
		}
		return nil, listStreamsOut{Streams: items}, nil
	})
}

type streamIDIn struct {
	StreamID string `json:"stream_id" jsonschema:"ID of your stream"`
}

type getStreamOut struct {
	streams.Status
}

func (s *Server) addGetStream() {
	mcp.AddTool(s.sdk, &mcp.Tool{
		Name:        "get_stream",
		Description: "Get one stream's details and setup status, including the position of its newest event. Never returns secret material.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in streamIDIn) (*mcp.CallToolResult, getStreamOut, error) {
		owner, err := s.principal(ctx, req.Extra)
		if err != nil {
			return nil, getStreamOut{}, err
		}
		status, err := s.opts.Streams.Get(ctx, owner, in.StreamID)
		if err != nil {
			return nil, getStreamOut{}, toolError(err)
		}
		return nil, getStreamOut{Status: status}, nil
	})
}

type setStreamSecretIn struct {
	StreamID              string `json:"stream_id" jsonschema:"ID of your stream"`
	Secret                string `json:"secret,omitempty" jsonschema:"the provider-generated signing secret (stripe), or a replacement shared token (generic). Required unless accept_unauthenticated is true."`
	AcceptUnauthenticated bool   `json:"accept_unauthenticated,omitempty" jsonschema:"generic streams only: accept deliveries with no token. The URL is then the only credential. Do not set this together with secret."`
	AllowQueryToken       *bool  `json:"allow_query_token,omitempty" jsonschema:"generic streams only: absent keeps the stream's current posture; true also accepts the token as '?token=' — it will then appear in a fronting proxy's access log; false returns the stream to the Authorization header alone. Do not set this together with accept_unauthenticated."`
}

type setStreamSecretOut struct {
	Status string `json:"status" jsonschema:"\"updated\""`
}

func (s *Server) addSetStreamSecret() {
	mcp.AddTool(s.sdk, &mcp.Tool{
		Name:        "set_stream_secret",
		Description: "Store a secret the provider generated (stripe signing secret), or replace the shared token of a generic stream. An empty secret is an error. For a generic stream only, accept_unauthenticated true (with no secret) accepts deliveries that carry no token; the URL is then the only credential.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in setStreamSecretIn) (*mcp.CallToolResult, setStreamSecretOut, error) {
		owner, err := s.principal(ctx, req.Extra)
		if err != nil {
			return nil, setStreamSecretOut{}, err
		}
		if err := s.opts.Streams.SetSecret(ctx, owner, in.StreamID, streams.SetSecretRequest{
			Secret:                in.Secret,
			AcceptUnauthenticated: in.AcceptUnauthenticated,
			AllowQueryToken:       in.AllowQueryToken,
		}); err != nil {
			return nil, setStreamSecretOut{}, toolError(err)
		}
		return nil, setStreamSecretOut{Status: "updated"}, nil
	})
}

type rotateSecretOut struct {
	Secret string `json:"secret" jsonschema:"the new secret, shown once — store it now; the previous one stays valid for the grace window"`
}

func (s *Server) addRotateSecret() {
	mcp.AddTool(s.sdk, &mcp.Tool{
		Name:        "rotate_secret",
		Description: "Rotate a stream's notimux-generated secret (github, swh, generic). The previous secret stays valid for a 24h grace window so in-flight deliveries pass.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in streamIDIn) (*mcp.CallToolResult, rotateSecretOut, error) {
		owner, err := s.principal(ctx, req.Extra)
		if err != nil {
			return nil, rotateSecretOut{}, err
		}
		result, err := s.opts.Streams.Rotate(ctx, owner, in.StreamID)
		if err != nil {
			return nil, rotateSecretOut{}, toolError(err)
		}
		return nil, rotateSecretOut{Secret: result.Secret}, nil
	})
}

type deleteStreamOut struct {
	Status string `json:"status" jsonschema:"\"deleted\""`
}

func (s *Server) addDeleteStream() {
	mcp.AddTool(s.sdk, &mcp.Tool{
		Name:        "delete_stream",
		Description: "Delete one of your streams. Its webhook URL stops accepting deliveries and its event storage is removed.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in streamIDIn) (*mcp.CallToolResult, deleteStreamOut, error) {
		owner, err := s.principal(ctx, req.Extra)
		if err != nil {
			return nil, deleteStreamOut{}, err
		}
		if err := s.opts.Streams.Delete(ctx, owner, in.StreamID); err != nil {
			return nil, deleteStreamOut{}, toolError(err)
		}
		return nil, deleteStreamOut{Status: "deleted"}, nil
	})
}

type whoamiOut struct {
	AgentID   string    `json:"agent_id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

func (s *Server) addWhoami() {
	mcp.AddTool(s.sdk, &mcp.Tool{
		Name:        "whoami",
		Description: "Report the authenticated account.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, whoamiOut, error) {
		owner, err := s.principal(ctx, req.Extra)
		if err != nil {
			return nil, whoamiOut{}, err
		}
		return nil, whoamiOut{AgentID: owner.ID, Name: owner.Name, CreatedAt: owner.CreatedAt}, nil
	})
}

// subscriptionView is a grant as listed. The signing secret is never
// included — not in the struct, so it cannot leak into the tool result.
type subscriptionView struct {
	ID        string    `json:"id"`
	StreamID  string    `json:"stream_id"`
	EventName string    `json:"event_name"`
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
	Status    string    `json:"status"`
}

type listSubscriptionsOut struct {
	Subscriptions []subscriptionView `json:"subscriptions"`
}

func (s *Server) addListSubscriptions() {
	mcp.AddTool(s.sdk, &mcp.Tool{
		Name:        "list_subscriptions",
		Description: "List this account's webhook subscriptions. Returns id, stream, event name, URL, expiry, and status. Never the signing secret, and never another account's grants. Grants created before token attribution have no creator and survive token revoke; delete them here by id.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, listSubscriptionsOut, error) {
		owner, err := s.principal(ctx, req.Extra)
		if err != nil {
			return nil, listSubscriptionsOut{}, err
		}
		subs, err := s.opts.Store.ListWebhookSubscriptionsByOwner(ctx, owner.ID)
		if err != nil {
			return nil, listSubscriptionsOut{}, errInternal("subscription store unavailable")
		}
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
		return nil, listSubscriptionsOut{Subscriptions: out}, nil
	})
}

type deleteSubscriptionIn struct {
	SubscriptionID string `json:"subscription_id" jsonschema:"the subscription id from list_subscriptions"`
}

type deleteSubscriptionOut struct {
	Status string `json:"status"`
}

func (s *Server) addDeleteSubscription() {
	mcp.AddTool(s.sdk, &mcp.Tool{
		Name:        "delete_subscription",
		Description: "Delete one of this account's webhook subscriptions by id and remove its delivery queue. A foreign or missing id is not found.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in deleteSubscriptionIn) (*mcp.CallToolResult, deleteSubscriptionOut, error) {
		owner, err := s.principal(ctx, req.Extra)
		if err != nil {
			return nil, deleteSubscriptionOut{}, err
		}
		sub, err := s.opts.Store.DeleteWebhookSubscriptionForOwner(ctx, owner.ID, in.SubscriptionID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, deleteSubscriptionOut{}, errors.New("no such subscription")
			}
			return nil, deleteSubscriptionOut{}, errInternal("subscription store unavailable")
		}
		if s.opts.Queue != nil {
			if err := s.opts.Queue.Remove(ctx, sub.StreamID, sub.ID); err != nil {
				return nil, deleteSubscriptionOut{}, errInternal("delivery queue unavailable")
			}
		}
		s.opts.Logger.Info("webhook subscription removed",
			"subscription_id", sub.ID,
			"stream_id", sub.StreamID,
			"owner_account", owner.ID,
		)
		return nil, deleteSubscriptionOut{Status: "deleted"}, nil
	})
}

// toolError shapes service errors into agent-readable messages. Foreign
// streams read the same as missing ones.
func toolError(err error) error {
	switch {
	case errors.Is(err, streams.ErrNotFound):
		return errors.New("no such stream")
	case errors.Is(err, streams.ErrBadSource), errors.Is(err, streams.ErrInvalid):
		return err
	case errors.Is(err, streams.ErrLimit):
		return err
	default:
		return fmt.Errorf("streams: %w", err)
	}
}
