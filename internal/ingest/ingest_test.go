package ingest

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func testRegistry() *Registry {
	return NewRegistry(GitHubAdapter{}, StripeAdapter{}, SWHAdapter{}, GenericAdapter{})
}

func TestRegistry(t *testing.T) {
	r := testRegistry()
	if got, want := strings.Join(r.Sources(), ","), "generic,github,stripe,swh"; got != want {
		t.Fatalf("sources = %q, want %q", got, want)
	}
	if _, ok := r.Get("nope"); ok {
		t.Fatal("unknown source should not resolve")
	}
	for _, src := range r.Sources() {
		a, ok := r.Get(src)
		if !ok || a.Source() != src {
			t.Fatalf("Get(%q) broken", src)
		}
	}
}

func TestGitHubConfigureAndRotate(t *testing.T) {
	ctx := context.Background()
	a := GitHubAdapter{}
	req := ConfigureRequest{StreamID: "strm_x", BaseURL: "https://hooks.example.com"}

	r1, err := a.Configure(ctx, req)
	if err != nil {
		t.Fatalf("configure: %v", err)
	}
	r2, _ := a.Configure(ctx, req)
	if r1.Secret == "" || r1.Secret == r2.Secret {
		t.Fatalf("secrets should be non-empty and distinct: %q, %q", r1.Secret, r2.Secret)
	}
	if r1.WebhookURL != "https://hooks.example.com/hooks/strm_x" {
		t.Fatalf("webhook URL = %q", r1.WebhookURL)
	}
	if r1.Instructions == "" {
		t.Fatal("instructions should be present")
	}

	// The opaque config carries the secret we showed.
	var cfg githubConfig
	if err := json.Unmarshal(r1.IngestConfig, &cfg); err != nil {
		t.Fatalf("config not valid JSON: %v", err)
	}
	if cfg.Secret != r1.Secret {
		t.Fatal("stored secret should match the one shown")
	}

	rot, err := a.Rotate(ctx, r1.IngestConfig, req)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	var cfg2 githubConfig
	if err := json.Unmarshal(rot.IngestConfig, &cfg2); err != nil {
		t.Fatalf("rotated config not valid JSON: %v", err)
	}
	if cfg2.Secret != rot.Secret || cfg2.Secret == cfg1Secret(cfg) {
		t.Fatal("rotation should mint a new secret")
	}
	if cfg2.PrevSecret != cfg.Secret || cfg2.PrevExpires.IsZero() {
		t.Fatal("previous secret should be kept with an expiry")
	}

	if _, err := a.SetSecret(ctx, r1.IngestConfig, SetSecretRequest{Secret: "x"}); err == nil {
		t.Fatal("github SetSecret should be unsupported")
	}
}

func cfg1Secret(c githubConfig) string { return c.Secret }

func TestStripeFlow(t *testing.T) {
	ctx := context.Background()
	a := StripeAdapter{}
	req := ConfigureRequest{StreamID: "strm_x", BaseURL: "https://hooks.example.com"}

	r1, err := a.Configure(ctx, req)
	if err != nil {
		t.Fatalf("configure: %v", err)
	}
	if r1.Secret != "" {
		t.Fatal("stripe configure returns no secret — Stripe generates it")
	}
	if !strings.Contains(r1.Instructions, "set_stream_secret") {
		t.Fatal("instructions should point at set_stream_secret")
	}

	// SetSecret stores; Status reflects it.
	updated, err := a.SetSecret(ctx, r1.IngestConfig, SetSecretRequest{Secret: "whsec_stripe_123"})
	if err != nil {
		t.Fatalf("set secret: %v", err)
	}
	st, err := a.Status(updated)
	if err != nil || st["secret_set"] != true {
		t.Fatalf("status = %v, %v", st, err)
	}

	if _, err := a.Rotate(ctx, updated, req); err == nil {
		t.Fatal("stripe rotate should be unsupported")
	}
	if _, err := a.SetSecret(ctx, r1.IngestConfig, SetSecretRequest{}); err == nil {
		t.Fatal("empty stripe secret should be rejected")
	}
	if _, err := a.SetSecret(ctx, r1.IngestConfig, SetSecretRequest{AcceptUnauthenticated: true}); err == nil {
		t.Fatal("stripe should reject accept_unauthenticated")
	}
	if (StripeAdapter{}).Ready(r1.IngestConfig) {
		t.Fatal("fresh stripe stream must not be armed")
	}
	if !(StripeAdapter{}).Ready(updated) {
		t.Fatal("stripe stream must be armed after set_stream_secret")
	}
}

func TestGenericTokenLifecycle(t *testing.T) {
	ctx := context.Background()
	a := GenericAdapter{}
	req := ConfigureRequest{StreamID: "strm_x", BaseURL: "https://hooks.example.com"}

	r1, err := a.Configure(ctx, req)
	if err != nil {
		t.Fatalf("configure: %v", err)
	}
	st, err := a.Status(r1.IngestConfig)
	if err != nil || st["token_required"] != true {
		t.Fatalf("status = %v, %v", st, err)
	}

	if a.Ready(r1.IngestConfig) != true {
		t.Fatal("fresh generic stream must be armed")
	}
	if _, err := a.SetSecret(ctx, r1.IngestConfig, SetSecretRequest{}); err == nil {
		t.Fatal("empty generic secret should be rejected")
	}
	if _, err := a.SetSecret(ctx, r1.IngestConfig, SetSecretRequest{Secret: "tok", AcceptUnauthenticated: true}); err == nil {
		t.Fatal("secret and accept_unauthenticated together should be rejected")
	}

	// Unauthenticated deliveries are an explicit opt-in, not an empty secret.
	cleared, err := a.SetSecret(ctx, r1.IngestConfig, SetSecretRequest{AcceptUnauthenticated: true})
	if err != nil {
		t.Fatalf("opt in: %v", err)
	}
	st, err = a.Status(cleared)
	if err != nil || st["token_required"] != false || st["unauthenticated"] != true {
		t.Fatalf("status after opt-in = %v, %v", st, err)
	}
	if !a.Ready(cleared) {
		t.Fatal("explicit unauthenticated stream must be armed")
	}
	blank, _ := json.Marshal(genericConfig{})
	if a.Ready(blank) {
		t.Fatal("blank generic config must not be armed")
	}

	// Rotating an opted-in stream installs a token and clears the flag.
	rotated, err := a.Rotate(ctx, cleared, req)
	if err != nil {
		t.Fatalf("rotate opted-in: %v", err)
	}
	st, err = a.Status(rotated.IngestConfig)
	if err != nil || st["token_required"] != true || st["unauthenticated"] != false {
		t.Fatalf("status after rotate = %v, %v", st, err)
	}
	if err := a.Verify(ctx, rotated.IngestConfig, Delivery{Body: []byte("x")}); err == nil {
		t.Fatal("rotated stream should require the new token")
	}

	// The query transport is sticky state (issue #19): armed once, it
	// survives a secret change whose request leaves the flag absent —
	// a config rebuilt from the request alone would silently turn the
	// transport back off — and it survives rotation. Only an explicit
	// false disarms it.
	yes, no := true, false
	if _, err := a.SetSecret(ctx, rotated.IngestConfig, SetSecretRequest{AcceptUnauthenticated: true, AllowQueryToken: &yes}); err == nil {
		t.Fatal("allow_query_token and accept_unauthenticated together should be rejected")
	}
	armed, err := a.SetSecret(ctx, rotated.IngestConfig, SetSecretRequest{Secret: "tok-q", AllowQueryToken: &yes})
	if err != nil {
		t.Fatalf("arm query token: %v", err)
	}
	st, err = a.Status(armed)
	if err != nil || st["query_token"] != true {
		t.Fatalf("status after arm = %v, %v", st, err)
	}
	// The anti-trap case: a plain secret change, flag absent in the
	// request, must keep the transport armed.
	kept, err := a.SetSecret(ctx, armed, SetSecretRequest{Secret: "tok-q2"})
	if err != nil {
		t.Fatalf("secret change on an armed stream: %v", err)
	}
	st, err = a.Status(kept)
	if err != nil || st["query_token"] != true {
		t.Fatalf("a plain secret change disarmed the query transport: %v, %v", st, err)
	}
	// Rotation preserves it too: a credential change is not a
	// transport change.
	rotQ, err := a.Rotate(ctx, kept, req)
	if err != nil {
		t.Fatalf("rotate armed: %v", err)
	}
	st, err = a.Status(rotQ.IngestConfig)
	if err != nil || st["query_token"] != true {
		t.Fatalf("rotate disarmed the query transport: %v, %v", st, err)
	}
	// The armed query form really verifies.
	if err := a.Verify(ctx, rotQ.IngestConfig, Delivery{Query: url.Values{"token": {"tok-q2"}}, Body: []byte("x")}); err != nil {
		t.Fatalf("armed query transport rejected the previous token: %v", err)
	}
	// An explicit false disarms it; the header keeps working.
	off, err := a.SetSecret(ctx, rotQ.IngestConfig, SetSecretRequest{Secret: "tok-h", AllowQueryToken: &no})
	if err != nil {
		t.Fatalf("disarm query token: %v", err)
	}
	st, err = a.Status(off)
	if err != nil || st["query_token"] != false {
		t.Fatalf("status after disarm = %v, %v", st, err)
	}
	if err := a.Verify(ctx, off, Delivery{Query: url.Values{"token": {"tok-h"}}, Body: []byte("x")}); err == nil {
		t.Fatal("query token accepted after an explicit disarm")
	}
	if err := a.Verify(ctx, off, Delivery{Header: http.Header{"Authorization": {"Bearer tok-h"}}, Body: []byte("x")}); err != nil {
		t.Fatalf("header token rejected after disarm: %v", err)
	}
	// The accept_unauthenticated disarm-everything path drops the
	// flag with it: an unauthenticated stream has no token to carry.
	bare, err := a.SetSecret(ctx, off, SetSecretRequest{AcceptUnauthenticated: true})
	if err != nil {
		t.Fatalf("opt in after disarm: %v", err)
	}
	st, err = a.Status(bare)
	if err != nil || st["unauthenticated"] != true || st["query_token"] != false {
		t.Fatalf("status after unauthenticated clear = %v, %v", st, err)
	}
}

// TestStatusNeverLeaksCredentials asserts the Adapter contract: Status
// output must never contain credential material.
func TestStatusNeverLeaksCredentials(t *testing.T) {
	ctx := context.Background()
	for _, a := range []Adapter{GitHubAdapter{}, StripeAdapter{}, SWHAdapter{}, GenericAdapter{}} {
		r, err := a.Configure(ctx, ConfigureRequest{StreamID: "strm_x", BaseURL: "https://h.example.com"})
		if err != nil {
			t.Fatalf("%s configure: %v", a.Source(), err)
		}
		st, err := a.Status(r.IngestConfig)
		if err != nil {
			t.Fatalf("%s status: %v", a.Source(), err)
		}
		blob, _ := json.Marshal(st)
		if r.Secret != "" && strings.Contains(string(blob), r.Secret) {
			t.Fatalf("%s status leaks the secret: %s", a.Source(), blob)
		}
	}
}

func TestDecodeConfigToleratesNil(t *testing.T) {
	cfg, err := decodeConfig[githubConfig](nil)
	if err != nil || cfg.Secret != "" {
		t.Fatalf("nil config should decode to zero value: %v, %v", cfg, err)
	}
}
