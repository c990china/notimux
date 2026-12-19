// Package ingest holds the ingestion adapter framework (ROADMAP.md §8).
// Each adapter owns sender authentication and the credential lifecycle
// for its source; the core stores the adapter's configuration as opaque
// JSON it never interprets. Verify — authenticating inbound deliveries —
// joins the Adapter interface in M3, with the HTTP ingest path.
package ingest

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// ErrUnsupported is returned by adapters asked for a capability their
// source cannot have — e.g. SetSecret on a source whose credential
// notimux generates.
var ErrUnsupported = errors.New("ingest: unsupported for this source")

// ErrBadDelivery reports a delivery that failed adapter verification.
// The message is deliberately generic: no response oracle.
var ErrBadDelivery = errors.New("ingest: delivery rejected")

// SetSecretRequest is one set_stream_secret call. Secret must be
// non-empty unless AcceptUnauthenticated is set, and only the generic
// adapter honors that flag. An empty Secret never means "clear".
// AllowQueryToken is the generic-only transport opt-in (issue #19):
// nil keeps the stream's current posture, true also accepts the token
// as ?token= (it will sit in a fronting proxy's access log), false
// returns the stream to header-only.
type SetSecretRequest struct {
	Secret                string
	AcceptUnauthenticated bool
	AllowQueryToken       *bool
}

// RotationGrace is how long a replaced credential stays valid, so
// deliveries already in flight pass verification (ROADMAP.md §8).
const RotationGrace = 24 * time.Hour

// ConfigureRequest is what an adapter needs to provision a stream.
type ConfigureRequest struct {
	StreamID string
	// BaseURL is notimux's externally reachable base; webhook URLs are
	// built from it.
	BaseURL string
}

// Delivery is one inbound request as the adapter sees it: transport
// material only. Body is the raw request bytes; adapters verify
// signatures over exactly these bytes and never re-serialize.
type Delivery struct {
	Header http.Header
	Query  url.Values
	Body   []byte
}

// ConfigureResult is what create_stream shows the caller.
type ConfigureResult struct {
	// IngestConfig is the adapter-owned config, stored opaquely by the
	// core (ROADMAP.md §8).
	IngestConfig json.RawMessage
	// WebhookURL is the delivery endpoint for webhook sources.
	WebhookURL string
	// Secret is shown to the caller exactly once; empty when the source
	// has none yet.
	Secret string
	// Instructions tell the caller how to finish setup.
	Instructions string
}

// RotateResult is what rotate_secret shows the caller.
type RotateResult struct {
	IngestConfig json.RawMessage
	Secret       string
}

// Adapter owns sender authentication and the credential lifecycle for a
// source (ROADMAP.md §8). Adapters never parse Blob content beyond the
// one sanctioned EventID extraction; their credential schemes operate on
// transport-level material.
type Adapter interface {
	// Source is the configured source label ("github", "stripe", ...).
	Source() string
	// Description is one line for listings and tool output.
	Description() string
	// Configure provisions a new stream.
	Configure(ctx context.Context, req ConfigureRequest) (ConfigureResult, error)
	// Rotate replaces a credential notimux generates, keeping the
	// previous one valid for RotationGrace.
	Rotate(ctx context.Context, cfg json.RawMessage, req ConfigureRequest) (RotateResult, error)
	// SetSecret stores a credential the provider generates
	// (stripe-style), or a replacement shared token for generic streams.
	// An empty secret is never a clear. ErrUnsupported for sources that
	// own their credential.
	SetSecret(ctx context.Context, cfg json.RawMessage, req SetSecretRequest) (json.RawMessage, error)
	// Ready reports whether sender authentication is armed. The ingest
	// handler refuses deliveries until this is true: a URL may exist
	// before a provider-minted secret does, but it must not accept POSTs.
	// Decode failure is not ready.
	Ready(cfg json.RawMessage) bool
	// Status summarizes the stored config for display. It must never
	// include credential material.
	Status(cfg json.RawMessage) (map[string]any, error)
	// Verify authenticates an inbound delivery (ROADMAP.md §8): the
	// only rejection path. Signature schemes check the current
	// credential and, within the rotation grace window, the previous
	// one, comparing in constant time over the raw Body bytes.
	Verify(ctx context.Context, cfg json.RawMessage, d Delivery) error
	// EventID extracts the upstream delivery ID (ROADMAP.md §2 rule 4):
	// transport-level where the source provides one, best-effort for the
	// one sanctioned body-borne case (stripe), and "" when absent — the
	// log then mints, asserting no identity.
	EventID(d Delivery) string
	// Meta returns the transport headers the adapter records verbatim
	// (ROADMAP.md §2 rule 2): its own allowlist, credential-derived
	// values excluded.
	Meta(d Delivery) map[string]string
}

// Registry indexes adapters by source label.
type Registry struct {
	bySource map[string]Adapter
}

// NewRegistry indexes the given adapters by their source labels.
func NewRegistry(adapters ...Adapter) *Registry {
	r := &Registry{bySource: make(map[string]Adapter, len(adapters))}
	for _, a := range adapters {
		r.bySource[a.Source()] = a
	}
	return r
}

// Get returns the adapter for a source label.
func (r *Registry) Get(source string) (Adapter, bool) {
	a, ok := r.bySource[source]
	return a, ok
}

// Sources lists the registered source labels, sorted.
func (r *Registry) Sources() []string {
	srcs := make([]string, 0, len(r.bySource))
	for s := range r.bySource {
		srcs = append(srcs, s)
	}
	sort.Strings(srcs)
	return srcs
}

// webhookURL builds the delivery endpoint handed to providers. The /hooks
// route itself lands with M3 (ROADMAP.md §11).
func webhookURL(base, streamID string) string {
	return strings.TrimRight(base, "/") + "/hooks/" + streamID
}

func mintBytes(n int) ([]byte, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func mintHex(n int) (string, error) {
	buf, err := mintBytes(n)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// mintBase64 mints prefix + raw URL-safe base64 (unpadded) of n
// random bytes — for opaque tokens compared as whole strings, like the
// generic adapter's bearer tokens. Never for a credential a peer will
// base64-decode: raw URL-safe output does not round-trip through
// StdEncoding (issue #8).
func mintBase64(prefix string, n int) (string, error) {
	buf, err := mintBytes(n)
	if err != nil {
		return "", err
	}
	return prefix + base64.RawURLEncoding.EncodeToString(buf), nil
}

// mintStdBase64 mints prefix + standard base64 (padded) of n random
// bytes — for credentials a peer will standard-base64-decode. Standard
// Webhooks senders and SWHAdapter.Verify both decode whsec_ secrets
// this way (issue #8).
func mintStdBase64(prefix string, n int) (string, error) {
	buf, err := mintBytes(n)
	if err != nil {
		return "", err
	}
	return prefix + base64.StdEncoding.EncodeToString(buf), nil
}

// decodeConfig unmarshals an adapter config, tolerating nil (a crash
// between stream creation and config storage leaves none).
func decodeConfig[T any](cfg json.RawMessage) (T, error) {
	var out T
	if len(cfg) == 0 {
		return out, nil
	}
	if err := json.Unmarshal(cfg, &out); err != nil {
		return out, fmt.Errorf("ingest: decode config: %w", err)
	}
	return out, nil
}

// verifyHexHMAC reports whether wantHex (hex) is the HMAC-SHA256 of body
// under secret, in constant time.
func verifyHexHMAC(secret string, body []byte, wantHex string) bool {
	if secret == "" {
		return false
	}
	want, err := hex.DecodeString(wantHex)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return hmac.Equal(mac.Sum(nil), want)
}

// hexHMAC signs body under secret (test helper for known-answer vectors).
func hexHMAC(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// verifyBase64HMAC reports whether wantB64 (standard base64) is the
// HMAC-SHA256 of body under secretBytes, in constant time.
func verifyBase64HMAC(secretBytes []byte, body []byte, wantB64 string) bool {
	if len(secretBytes) == 0 {
		return false
	}
	want, err := base64.StdEncoding.DecodeString(wantB64)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, secretBytes)
	mac.Write(body)
	return hmac.Equal(mac.Sum(nil), want)
}

// equalSecret compares two tokens in constant time.
func equalSecret(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
