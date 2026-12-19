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

// swhSignedDelivery builds one Standard Webhooks delivery the way a
// sender library does: HMAC-SHA256 over "id.timestamp.body" under
// key, carried as a single "v1,<base64>" signature field.
func swhSignedDelivery(key []byte, id string, body []byte, age time.Duration) Delivery {
	ts := time.Now().Add(-age).Unix()
	tsStr := strconvItoa(ts)
	mac := hmacSHA256(key, id+"."+tsStr+"."+string(body))
	return Delivery{
		Header: http.Header{
			"Webhook-Id":        {id},
			"Webhook-Timestamp": {tsStr},
			"Webhook-Signature": {"v1," + base64.StdEncoding.EncodeToString(mac)},
		},
		Body: body,
	}
}

func swhDelivery(t *testing.T, secretB64 string, body []byte, age time.Duration) (json.RawMessage, Delivery) {
	t.Helper()
	secretBytes, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(secretB64, "whsec_"))
	d := swhSignedDelivery(secretBytes, "msg_swh_001", body, age)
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

// TestSWHConfigureSecretRoundTrip pins the mint encoding (issue #8):
// the secret Configure hands out must be usable by a Standard Webhooks
// sender — standard-base64-decoded, then HMAC'd over
// "id.timestamp.body" — and satisfy Verify against the config
// Configure actually stored.
func TestSWHConfigureSecretRoundTrip(t *testing.T) {
	ctx := context.Background()
	a := SWHAdapter{}
	res, err := a.Configure(ctx, ConfigureRequest{StreamID: "strm_swh", BaseURL: "https://h.example.com"})
	if err != nil {
		t.Fatalf("configure: %v", err)
	}

	// A sender library standard-base64-decodes the whsec_ value.
	if !strings.HasPrefix(res.Secret, "whsec_") {
		t.Fatalf("minted secret %q lacks the whsec_ prefix", res.Secret)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(res.Secret, "whsec_"))
	if err != nil {
		t.Fatalf("minted secret is not standard base64: %v", err)
	}
	if len(key) != 32 {
		t.Fatalf("minted key = %d bytes, want 32", len(key))
	}

	d := swhSignedDelivery(key, "msg_mint_1", []byte(`{"event":"round.trip"}`), 0)
	if err := a.Verify(ctx, res.IngestConfig, d); err != nil {
		t.Fatalf("delivery signed with the minted secret rejected: %v", err)
	}
}

// TestSWHRotateSecretRoundTrip: Rotate mints a usable secret too, and
// a delivery signed with the pre-rotation secret passes within the
// grace window — after the window, only the new secret does (issue #8).
func TestSWHRotateSecretRoundTrip(t *testing.T) {
	ctx := context.Background()
	a := SWHAdapter{}
	req := ConfigureRequest{StreamID: "strm_swh", BaseURL: "https://h.example.com"}
	first, err := a.Configure(ctx, req)
	if err != nil {
		t.Fatalf("configure: %v", err)
	}
	rot, err := a.Rotate(ctx, first.IngestConfig, req)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}

	newKey, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(rot.Secret, "whsec_"))
	if err != nil {
		t.Fatalf("rotated secret is not standard base64: %v", err)
	}
	oldKey, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(first.Secret, "whsec_"))
	if err != nil {
		t.Fatalf("pre-rotation secret is not standard base64: %v", err)
	}

	body := []byte(`{"event":"rotated"}`)
	fresh := swhSignedDelivery(newKey, "msg_rot_new", body, 0)
	if err := a.Verify(ctx, rot.IngestConfig, fresh); err != nil {
		t.Fatalf("delivery signed with the rotated secret rejected: %v", err)
	}

	// In-flight delivery signed with the pre-rotation secret passes
	// within the grace window.
	inFlight := swhSignedDelivery(oldKey, "msg_rot_old", body, 0)
	if err := a.Verify(ctx, rot.IngestConfig, inFlight); err != nil {
		t.Fatalf("in-flight delivery signed with the previous secret should pass: %v", err)
	}

	// After the window expires, only the current secret passes.
	var cfg swhConfig
	if err := json.Unmarshal(rot.IngestConfig, &cfg); err != nil {
		t.Fatalf("unmarshal rotated config: %v", err)
	}
	cfg.PrevExpires = time.Now().Add(-time.Minute)
	expired, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal expired config: %v", err)
	}
	if err := a.Verify(ctx, expired, inFlight); err == nil {
		t.Fatal("previous secret should fail after the grace window")
	}
	if err := a.Verify(ctx, expired, fresh); err != nil {
		t.Fatalf("current secret should still pass after the grace window: %v", err)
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

	// The query form is off by default (issue #19): its token rides
	// the request target into fronting proxies' access logs, so a
	// default stream answers it like any wrong credential.
	d = Delivery{Query: url.Values{"token": {"tok-abc"}}, Body: body}
	if err := (GenericAdapter{}).Verify(ctx, cfg, d); err == nil {
		t.Fatal("query-token delivery accepted on a default stream")
	}

	// An armed stream accepts the query form.
	armed, _ := json.Marshal(genericConfig{Token: "tok-abc", AllowQueryToken: true})
	if err := (GenericAdapter{}).Verify(ctx, armed, d); err != nil {
		t.Fatalf("query-token delivery rejected on an armed stream: %v", err)
	}

	// A present header always wins: junk in the query never defeats a
	// good header, armed or not.
	dual := Delivery{
		Header: http.Header{"Authorization": {"Bearer tok-abc"}},
		Query:  url.Values{"token": {"tok-wrong"}},
		Body:   body,
	}
	if err := (GenericAdapter{}).Verify(ctx, cfg, dual); err != nil {
		t.Fatalf("a wrong query token defeated a good header: %v", err)
	}

	// Wrong token.
	d = Delivery{Query: url.Values{"token": {"tok-wrong"}}, Body: body}
	if err := (GenericAdapter{}).Verify(ctx, armed, d); err == nil {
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

// TestGenericVerifyRotationGrace pins issue #18: a just-rotated generic
// stream still verifies its previous token until the grace ends — the
// same cutover cushion the signed adapters give their senders. The
// stream is armed for the query transport first (issue #19), so the
// query leg rides the exact path a real armed stream takes: the flag
// survives SetSecret and Rotate, and the grace window answers on
// whichever transport resolved.
func TestGenericVerifyRotationGrace(t *testing.T) {
	ctx := context.Background()
	req := ConfigureRequest{StreamID: "strm_gr", BaseURL: "https://h.example.com"}
	r1, err := (GenericAdapter{}).Configure(ctx, req)
	if err != nil {
		t.Fatalf("configure: %v", err)
	}
	arm := true
	armed, err := (GenericAdapter{}).SetSecret(ctx, r1.IngestConfig, SetSecretRequest{Secret: "tok-armed", AllowQueryToken: &arm})
	if err != nil {
		t.Fatalf("arm the query transport: %v", err)
	}
	rot, err := (GenericAdapter{}).Rotate(ctx, armed, req)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	body := []byte(`hello`)

	// The previous token passes within the grace on the header.
	oldBearer := Delivery{Header: http.Header{"Authorization": {"Bearer tok-armed"}}, Body: body}
	if err := (GenericAdapter{}).Verify(ctx, rot.IngestConfig, oldBearer); err != nil {
		t.Fatalf("previous token should pass within the grace window: %v", err)
	}

	// ...and on the query form, because the armed stream's flag
	// survived the rotation — rotation is a credential change, not a
	// transport change.
	oldQuery := Delivery{Query: url.Values{"token": {"tok-armed"}}, Body: body}
	if err := (GenericAdapter{}).Verify(ctx, rot.IngestConfig, oldQuery); err != nil {
		t.Fatalf("previous token should pass on the query transport within the grace window: %v", err)
	}

	// The new token passes, as ever.
	newBearer := Delivery{Header: http.Header{"Authorization": {"Bearer " + rot.Secret}}, Body: body}
	if err := (GenericAdapter{}).Verify(ctx, rot.IngestConfig, newBearer); err != nil {
		t.Fatalf("current token should pass: %v", err)
	}

	// A token that is neither current nor previous never passes,
	// grace or not.
	other := Delivery{Header: http.Header{"Authorization": {"Bearer tok-neither"}}, Body: body}
	if err := (GenericAdapter{}).Verify(ctx, rot.IngestConfig, other); err == nil {
		t.Fatal("a foreign token passed inside the grace window")
	}

	// After the grace expires, only the current token passes.
	expired, _ := json.Marshal(genericConfig{
		Token:           rot.Secret,
		PrevToken:       "tok-armed",
		PrevExpires:     time.Now().Add(-time.Minute),
		AllowQueryToken: true,
	})
	if err := (GenericAdapter{}).Verify(ctx, expired, oldBearer); err == nil {
		t.Fatal("previous token should fail after the grace window")
	}
	if err := (GenericAdapter{}).Verify(ctx, expired, oldQuery); err == nil {
		t.Fatal("previous token should fail on the query transport after the grace window")
	}
	if err := (GenericAdapter{}).Verify(ctx, expired, newBearer); err != nil {
		t.Fatalf("current token should still pass after the grace window: %v", err)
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
