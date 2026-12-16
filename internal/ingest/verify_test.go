package ingest

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func strconvItoa(n int64) string { return strconv.FormatInt(n, 10) }

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

func githubDelivery(secret string, body []byte) (json.RawMessage, Delivery) {
	d := Delivery{
		Header: http.Header{
			"X-Hub-Signature-256": {"sha256=" + hexHMAC(secret, body)},
			"X-Github-Event":      {"push"},
			"X-Github-Delivery":   {"d-1234-5678"},
		},
		Body: body,
	}
	cfg, _ := json.Marshal(githubConfig{Secret: secret})
	return cfg, d
}

func TestGitHubVerify(t *testing.T) {
	ctx := context.Background()
	body := []byte(`{"action":"opened"}`)
	cfg, d := githubDelivery("sekrit", body)

	if err := (GitHubAdapter{}).Verify(ctx, cfg, d); err != nil {
		t.Fatalf("valid delivery rejected: %v", err)
	}

	// Tampered body: signature no longer matches.
	tampered := d
	tampered.Body = append(append([]byte{}, body...), 'x')
	if err := (GitHubAdapter{}).Verify(ctx, cfg, tampered); err == nil {
		t.Fatal("tampered body accepted")
	}

	// Wrong secret.
	d.Header.Set("X-Hub-Signature-256", "sha256="+hexHMAC("other", body))
	if err := (GitHubAdapter{}).Verify(ctx, cfg, d); err == nil {
		t.Fatal("wrong secret accepted")
	}

	// Missing header entirely.
	d.Header.Del("X-Hub-Signature-256")
	if err := (GitHubAdapter{}).Verify(ctx, cfg, d); err == nil {
		t.Fatal("unsigned delivery accepted")
	}

	// EventID and Meta come from transport only.
	_, d = githubDelivery("sekrit", body)
	if got := (GitHubAdapter{}).EventID(d); got != "d-1234-5678" {
		t.Fatalf("EventID = %q", got)
	}
	meta := (GitHubAdapter{}).Meta(d)
	if meta["X-Github-Event"] != "push" || meta["X-Github-Delivery"] != "d-1234-5678" {
		t.Fatalf("Meta = %v", meta)
	}
	if _, hasSig := meta["X-Hub-Signature-256"]; hasSig {
		t.Fatal("Meta must never record the credential-derived signature")
	}
}

// TestGitHubVerifyRotationGrace is the M3 acceptance criterion for the
// grace window (external review of M2): a delivery signed with the
// previous secret passes within the window and fails after it.
func TestGitHubVerifyRotationGrace(t *testing.T) {
	ctx := context.Background()
	body := []byte(`{"ping":true}`)
	oldSecret, newSecret := "old-sekret", "new-sekret"
	cfgRaw, _ := json.Marshal(githubConfig{
		Secret:      newSecret,
		PrevSecret:  oldSecret,
		PrevExpires: time.Now().Add(time.Hour),
	})
	d := Delivery{
		Header: http.Header{"X-Hub-Signature-256": {"sha256=" + hexHMAC(oldSecret, body)}},
		Body:   body,
	}
	if err := (GitHubAdapter{}).Verify(ctx, cfgRaw, d); err != nil {
		t.Fatalf("previous secret should pass within the grace window: %v", err)
	}

	// After expiry, only the current secret passes.
	expired, _ := json.Marshal(githubConfig{
		Secret:      newSecret,
		PrevSecret:  oldSecret,
		PrevExpires: time.Now().Add(-time.Minute),
	})
	if err := (GitHubAdapter{}).Verify(ctx, expired, d); err == nil {
		t.Fatal("previous secret should fail after the grace window")
	}
}

func stripeDelivery(t *testing.T, secret string, body []byte, age time.Duration) (json.RawMessage, Delivery) {
	t.Helper()
	ts := time.Now().Add(-age).Unix()
	sig := hexHMAC(secret, []byte(strconvItoa(ts)+"."+string(body)))
	d := Delivery{
		Header: http.Header{
			"Stripe-Signature": {"t=" + strconvItoa(ts) + ",v1=" + sig},
		},
		Body: body,
	}
	cfg, _ := json.Marshal(stripeConfig{Secret: secret})
	return cfg, d
}

func TestEmptyKeyDoesNotVerify(t *testing.T) {
	body := []byte(`{"id":"evt_x"}`)
	if verifyHexHMAC("", body, hexHMAC("", body)) {
		t.Fatal("empty hex key must not verify")
	}
	if verifyBase64HMAC(nil, body, "") {
		t.Fatal("empty base64 key must not verify")
	}
	ctx := context.Background()
	cfg, d := stripeDelivery(t, "", body, 0)
	if err := (StripeAdapter{}).Verify(ctx, cfg, d); err == nil {
		t.Fatal("Verify must reject an empty-key stripe signature")
	}
}

func TestStripeVerify(t *testing.T) {
	ctx := context.Background()
	body := []byte(`{"id":"evt_123","type":"payment_intent.succeeded"}`)

	cfg, d := stripeDelivery(t, "whsec_stripe", body, 0)
	if err := (StripeAdapter{}).Verify(ctx, cfg, d); err != nil {
		t.Fatalf("valid delivery rejected: %v", err)
	}

	// The body-borne EventID extraction — the one sanctioned parse.
	if got := (StripeAdapter{}).EventID(d); got != "evt_123" {
		t.Fatalf("EventID = %q, want evt_123", got)
	}
	// An unparseable body mints (empty) rather than rejects.
	broken := d
	broken.Body = []byte("{not json")
	if got := (StripeAdapter{}).EventID(broken); got != "" {
		t.Fatalf("unparseable body EventID = %q", got)
	}

	// Stale timestamp: outside tolerance.
	cfg, d = stripeDelivery(t, "whsec_stripe", body, 10*time.Minute)
	if err := (StripeAdapter{}).Verify(ctx, cfg, d); err == nil {
		t.Fatal("stale timestamp accepted")
	}

	// Wrong secret: fresh timestamp, signature computed with another key.
	ts := time.Now().Unix()
	wrong := Delivery{
		Header: http.Header{"Stripe-Signature": {
			"t=" + strconvItoa(ts) + ",v1=" + hexHMAC("other", []byte(strconvItoa(ts)+"."+string(body))),
		}},
		Body: body,
	}
	if err := (StripeAdapter{}).Verify(ctx, cfg, wrong); err == nil {
		t.Fatal("wrong secret accepted")
	}
}

func TestStripeVerifyPrevSecretGrace(t *testing.T) {
	ctx := context.Background()
	body := []byte(`{"id":"evt_x"}`)
	oldSecret, newSecret := "whsec_old", "whsec_new"

	// SetSecret preserves the previous secret for the grace window.
	empty, _ := json.Marshal(stripeConfig{Secret: oldSecret})
	updated, err := (StripeAdapter{}).SetSecret(ctx, empty, SetSecretRequest{Secret: newSecret})
	if err != nil {
		t.Fatalf("set secret: %v", err)
	}

	ts := time.Now().Unix()
	sig := hexHMAC(oldSecret, []byte(strconvItoa(ts)+"."+string(body)))
	d := Delivery{
		Header: http.Header{"Stripe-Signature": {"t=" + strconvItoa(ts) + ",v1=" + sig}},
		Body:   body,
	}
	if err := (StripeAdapter{}).Verify(ctx, updated, d); err != nil {
		t.Fatalf("in-flight delivery signed with the old secret should pass: %v", err)
	}
}

func swhDelivery(t *testing.T, secretB64 string, body []byte, age time.Duration) (json.RawMessage, Delivery) {
	t.Helper()
	id := "msg_swh_001"
	ts := time.Now().Add(-age).Unix()
	tsStr := strconvItoa(ts)
	secretBytes, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(secretB64, "whsec_"))
	mac := hmacSHA256(secretBytes, id+"."+tsStr+"."+string(body))
	sig := "v1," + base64.StdEncoding.EncodeToString(mac)
	d := Delivery{
		Header: http.Header{
			"Webhook-Id":        {id},
			"Webhook-Timestamp": {tsStr},
			"Webhook-Signature": {sig},
		},
		Body: body,
	}
	cfg, _ := json.Marshal(swhConfig{Secret: secretB64})
	return cfg, d
}

func TestSWHVerify(t *testing.T) {
	ctx := context.Background()
	body := []byte(`{"event":"order.shipped"}`)
	secret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("swh-secret-material"))

	cfg, d := swhDelivery(t, secret, body, 0)
	if err := (SWHAdapter{}).Verify(ctx, cfg, d); err != nil {
		t.Fatalf("valid delivery rejected: %v", err)
	}
	if got := (SWHAdapter{}).EventID(d); got != "msg_swh_001" {
		t.Fatalf("EventID = %q", got)
	}

	// Stale timestamp.
	_, d = swhDelivery(t, secret, body, 10*time.Minute)
	if err := (SWHAdapter{}).Verify(ctx, cfg, d); err == nil {
		t.Fatal("stale timestamp accepted")
	}

	// Tampered body.
	_, d = swhDelivery(t, secret, body, 0)
	tampered := d
	tampered.Body = append(append([]byte{}, body...), '!')
	if err := (SWHAdapter{}).Verify(ctx, cfg, tampered); err == nil {
		t.Fatal("tampered body accepted")
	}

	// Multiple signatures (rotation): old then new, either accepted.
	_, d = swhDelivery(t, secret, body, 0)
	secret2 := "whsec_" + base64.StdEncoding.EncodeToString([]byte("rotated"))
	_, d2 := swhDelivery(t, secret2, body, 0)
	d.Header.Set("webhook-signature", d.Header.Get("webhook-signature")+" "+d2.Header.Get("webhook-signature"))
	cfg2, _ := json.Marshal(swhConfig{Secret: strings.TrimPrefix(secret2, "whsec_")})
	if err := (SWHAdapter{}).Verify(ctx, cfg2, d); err != nil {
		t.Fatalf("multi-signature rotation delivery rejected: %v", err)
	}

	// Meta records identity headers, never the signature.
	meta := (SWHAdapter{}).Meta(d)
	if meta["webhook-id"] != "msg_swh_001" {
		t.Fatalf("Meta = %v", meta)
	}
	if _, has := meta["webhook-signature"]; has {
		t.Fatal("Meta must never record the credential-derived signature")
	}
}

func TestGenericVerify(t *testing.T) {
	ctx := context.Background()
	cfg, _ := json.Marshal(genericConfig{Token: "tok-abc"})
	body := []byte(`hello`)

	// Bearer header.
	d := Delivery{Header: http.Header{"Authorization": {"Bearer tok-abc"}}, Body: body}
	if err := (GenericAdapter{}).Verify(ctx, cfg, d); err != nil {
		t.Fatalf("bearer delivery rejected: %v", err)
	}

	// Query parameter.
	d = Delivery{Query: url.Values{"token": {"tok-abc"}}, Body: body}
	if err := (GenericAdapter{}).Verify(ctx, cfg, d); err != nil {
		t.Fatalf("query-token delivery rejected: %v", err)
	}

	// Wrong token.
	d = Delivery{Query: url.Values{"token": {"tok-wrong"}}, Body: body}
	if err := (GenericAdapter{}).Verify(ctx, cfg, d); err == nil {
		t.Fatal("wrong token accepted")
	}

	// No credential at all.
	d = Delivery{Body: body}
	if err := (GenericAdapter{}).Verify(ctx, cfg, d); err == nil {
		t.Fatal("uncredentialed delivery accepted against a configured token")
	}

	// A blank token with no opt-in is rejected. Unauthenticated
	// deliveries require the explicit flag.
	blank, _ := json.Marshal(genericConfig{})
	if err := (GenericAdapter{}).Verify(ctx, blank, Delivery{Body: body}); err == nil {
		t.Fatal("blank generic config should reject")
	}
	open, _ := json.Marshal(genericConfig{Unauthenticated: true})
	if err := (GenericAdapter{}).Verify(ctx, open, Delivery{Body: body}); err != nil {
		t.Fatalf("explicit unauthenticated opt-in should accept: %v", err)
	}

	// Generic asserts no identity.
	if got := (GenericAdapter{}).EventID(Delivery{}); got != "" {
		t.Fatalf("generic EventID = %q, want empty", got)
	}
}

// TestMetaCasingInsensitive pins the header-lookup contract: providers
// send mixed-case headers, net/http canonicalizes both ends, and the
// adapter allowlists must find them regardless.
func TestMetaCasingInsensitive(t *testing.T) {
	h := http.Header{}
	h.Set("x-github-event", "push")
	h.Set("x-github-delivery", "guid-case")
	meta := (GitHubAdapter{}).Meta(Delivery{Header: h})
	if meta["X-Github-Event"] != "push" || meta["X-Github-Delivery"] != "guid-case" {
		t.Fatalf("github Meta casing mismatch: %v", meta)
	}

	swh := http.Header{}
	swh.Set("WEBHOOK-ID", "msg_case")
	swhMeta := (SWHAdapter{}).Meta(Delivery{Header: swh})
	if swhMeta["webhook-id"] != "msg_case" {
		t.Fatalf("swh Meta casing mismatch: %v", swhMeta)
	}
}

func TestCapMeta(t *testing.T) {
	m := map[string]string{}
	for i := 0; i < maxMetaKeys+5; i++ {
		m[string(rune('a'+i%26))+strconvItoa(int64(i))] = "v"
	}
	capped := capMeta(m)
	if len(capped) != maxMetaKeys {
		t.Fatalf("capped keys = %d, want %d", len(capped), maxMetaKeys)
	}

	// Value bytes cap: one big entry is dropped, the rest survive.
	m = map[string]string{"a": strings.Repeat("x", maxMetaBytes+1), "b": "keep"}
	capped = capMeta(m)
	if _, has := capped["a"]; has {
		t.Fatal("oversized value should be dropped")
	}
	if capped["b"] != "keep" {
		t.Fatal("remaining entries should survive")
	}
}
