package ingest

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// GenericAdapter accepts any sender, verified by a shared token supplied
// as `Authorization: Bearer <token>` or `?token=` — no signature scheme
// is attempted (ROADMAP.md §8). notimux generates the token at Configure.
// set_stream_secret replaces it. An empty secret is an error. Deliveries
// with no token are accepted only after an explicit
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
		Instructions: "Send POST deliveries to webhook_url with header 'Authorization: Bearer <secret>' (or '?token=<secret>'). The token is required. To accept deliveries with no token, call set_stream_secret with accept_unauthenticated true and no secret — anyone who obtains this URL can then post to your stream; the URL's unguessability is the only protection left.",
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
	out, err := json.Marshal(cfg)
	if err != nil {
		return RotateResult{}, err
	}
	return RotateResult{IngestConfig: out, Secret: token}, nil
}

func (a GenericAdapter) SetSecret(_ context.Context, _ json.RawMessage, req SetSecretRequest) (json.RawMessage, error) {
	if req.AcceptUnauthenticated {
		if req.Secret != "" {
			return nil, fmt.Errorf("ingest: generic secret and accept_unauthenticated are mutually exclusive")
		}
		return json.Marshal(genericConfig{Unauthenticated: true})
	}
	if req.Secret == "" {
		return nil, fmt.Errorf("ingest: generic secret must be non-empty")
	}
	return json.Marshal(genericConfig{Token: req.Secret})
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
	}, nil
}

// Verify checks the shared token: `Authorization: Bearer <t>` or
// `?token=<t>`, compared in constant time (ROADMAP.md §8). Within the
// rotation grace window, the previous token is also accepted — the
// same cutover cushion the signed adapters give their senders. A
// delivery with no token is accepted only when the owner set
// accept_unauthenticated. An empty token without that flag is rejected.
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
	provided := d.Query.Get("token")
	if provided == "" {
		if tok, ok := bearerFromHeader(d.Header.Get("Authorization")); ok {
			provided = tok
		}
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
