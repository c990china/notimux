package ingest

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// GenericAdapter accepts any sender, verified by a shared token in the
// `Authorization: Bearer` header — no signature scheme is attempted
// (ROADMAP.md §8). notimux generates the token at Configure.
// set_stream_secret replaces it. An empty secret is an error. The
// `?token=` transport is a per-stream opt-in (issue #19): a query token
// rides the request target into a fronting proxy's access log, so it is
// off by default and armed only by an explicit allow_query_token.
// Deliveries with no token are accepted only after an explicit
// accept_unauthenticated opt-in; the URL is then the only credential.
type GenericAdapter struct{}

var _ Adapter = GenericAdapter{}

type genericConfig struct {
	Token       string    `json:"token,omitempty"`
	PrevToken   string    `json:"prev_token,omitempty"`
	PrevExpires time.Time `json:"prev_token_expires,omitempty"`
	// Unauthenticated is the explicit opt-in to accept deliveries with
	// no token. It is never inferred from an empty Token.
	Unauthenticated bool `json:"unauthenticated,omitempty"`
	// AllowQueryToken is the explicit opt-in to also accept the token
	// as ?token= — a transport whose credential the request target
	// carries into fronting proxies' access logs (issue #19). Off by
	// default; sticky across SetSecret and Rotate.
	AllowQueryToken bool `json:"allow_query_token,omitempty"`
}

func (GenericAdapter) Source() string      { return "generic" }
func (GenericAdapter) Description() string { return "Any sender, verified by an optional shared token" }

func (a GenericAdapter) Configure(_ context.Context, req ConfigureRequest) (ConfigureResult, error) {
	token, err := mintBase64("", 32)
	if err != nil {
		return ConfigureResult{}, err
	}
	cfg, err := json.Marshal(genericConfig{Token: token})
	if err != nil {
		return ConfigureResult{}, err
	}
	return ConfigureResult{
		IngestConfig: cfg,
		WebhookURL:   webhookURL(req.BaseURL, req.StreamID),
		Secret:       token,
		Instructions: "Send POST deliveries to webhook_url with header 'Authorization: Bearer <secret>'. The token is required. If your sender cannot set headers, the stream owner can call set_stream_secret with allow_query_token — the token is then also accepted as '?token=<secret>' and will appear in a fronting proxy's access log. To accept deliveries with no token, call set_stream_secret with accept_unauthenticated true and no secret — anyone who obtains this URL can then post to your stream; the URL's unguessability is the only protection left.",
	}, nil
}

func (a GenericAdapter) Rotate(_ context.Context, raw json.RawMessage, _ ConfigureRequest) (RotateResult, error) {
	cfg, err := decodeConfig[genericConfig](raw)
	if err != nil {
		return RotateResult{}, fmt.Errorf("ingest: generic rotate: %w", err)
	}
	token, err := mintBase64("", 32)
	if err != nil {
		return RotateResult{}, err
	}
	cfg.PrevToken = cfg.Token
	cfg.PrevExpires = time.Now().Add(RotationGrace)
	cfg.Token = token
	// A new token re-arms sender authentication. The unauthenticated
	// opt-in must not linger and claim both postures at once.
	cfg.Unauthenticated = false
	// AllowQueryToken carries forward untouched: rotation is a
	// credential change, not a transport change — clearing it here
	// would hard-break an armed stream's sender mid-rotation (issue
	// #19). Unlike Unauthenticated it is not a disarm, so it stays.
	out, err := json.Marshal(cfg)
	if err != nil {
		return RotateResult{}, err
	}
	return RotateResult{IngestConfig: out, Secret: token}, nil
}

// SetSecret replaces the shared token, or disarms it entirely via the
// accept_unauthenticated opt-in. The query transport is sticky state
// (issue #19): the existing config's AllowQueryToken survives a secret
// change — the request's nil flag means "unchanged", true arms, false
// returns the stream to header-only. A config rebuilt from the request
// alone would silently turn an armed stream's transport back off on its
// first secret change.
func (a GenericAdapter) SetSecret(_ context.Context, raw json.RawMessage, req SetSecretRequest) (json.RawMessage, error) {
	cfg, err := decodeConfig[genericConfig](raw)
	if err != nil {
		return nil, fmt.Errorf("ingest: generic set secret: %w", err)
	}
	if req.AcceptUnauthenticated {
		if req.Secret != "" {
			return nil, fmt.Errorf("ingest: generic secret and accept_unauthenticated are mutually exclusive")
		}
		if req.AllowQueryToken != nil {
			return nil, fmt.Errorf("ingest: generic allow_query_token and accept_unauthenticated are mutually exclusive")
		}
		return json.Marshal(genericConfig{Unauthenticated: true})
	}
	if req.Secret == "" {
		return nil, fmt.Errorf("ingest: generic secret must be non-empty")
	}
	if req.AllowQueryToken != nil {
		cfg.AllowQueryToken = *req.AllowQueryToken
	}
	cfg.Token = req.Secret
	// A replaced token leaves no rotation grace (set_stream_secret is
	// a cutover, not a rotation) and re-arms authentication: the
	// unauthenticated posture never survives a new secret.
	cfg.Unauthenticated = false
	cfg.PrevToken = ""
	var zero time.Time
	cfg.PrevExpires = zero
	return json.Marshal(cfg)
}

// Ready is true when a token is set, or when the owner has explicitly
// opted into unauthenticated deliveries. A blank token with no opt-in
// is not armed.
func (a GenericAdapter) Ready(raw json.RawMessage) bool {
	cfg, err := decodeConfig[genericConfig](raw)
	if err != nil {
		return false
	}
	return cfg.Token != "" || cfg.Unauthenticated
}

func (a GenericAdapter) Status(raw json.RawMessage) (map[string]any, error) {
	cfg, err := decodeConfig[genericConfig](raw)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"token_required":  cfg.Token != "",
		"unauthenticated": cfg.Unauthenticated,
		// The leaky-transport posture is owner-visible: an armed
		// stream's token sits in fronting proxies' access logs.
		"query_token": cfg.AllowQueryToken,
	}, nil
}

// Verify checks the shared token, supplied in the
// `Authorization: Bearer` header and compared in constant time
// (ROADMAP.md §8). The `?token=` form resolves only when the stream
// opted in (issue #19: a query token rides the request target into
// fronting proxies' access logs) and no header was supplied — a
// present header always wins, so a junk query never defeats it.
// Within the rotation grace window, the previous token is also
// accepted on whichever transport resolved — the same cutover
// cushion the signed adapters give their senders. A delivery with no
// token is accepted only when the owner set accept_unauthenticated.
// An empty token without that flag is rejected.
func (a GenericAdapter) Verify(_ context.Context, raw json.RawMessage, d Delivery) error {
	cfg, err := decodeConfig[genericConfig](raw)
	if err != nil {
		return err
	}
	if cfg.Token == "" {
		if cfg.Unauthenticated {
			return nil
		}
		return ErrBadDelivery
	}
	provided := ""
	if tok, ok := bearerFromHeader(d.Header.Get("Authorization")); ok {
		provided = tok
	} else if cfg.AllowQueryToken {
		provided = d.Query.Get("token")
	}
	if !equalSecret(provided, cfg.Token) {
		// A rotated-out token still passes through its grace
		// window (issue #18), the guard shape the signed adapters
		// use: prev present, window open, constant-time compare.
		if cfg.PrevToken != "" && time.Now().Before(cfg.PrevExpires) &&
			equalSecret(provided, cfg.PrevToken) {
			return nil
		}
		return ErrBadDelivery
	}
	return nil
}

// EventID is empty: generic senders assert no identity, so the log mints
// (CSPRNG — never a content hash; ROADMAP.md §2 rule 4).
func (a GenericAdapter) EventID(Delivery) string { return "" }

// Meta is empty: generic senders carry their own conventions in the body.
func (a GenericAdapter) Meta(Delivery) map[string]string { return nil }

// bearerFromHeader extracts a bearer token from a header value, without
// importing auth (ingest owns its own transport parsing).
func bearerFromHeader(h string) (string, bool) {
	rest, ok := strings.CutPrefix(h, "Bearer ")
	if !ok {
		return "", false
	}
	return strings.TrimSpace(rest), true
}
