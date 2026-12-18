package delivery

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/typograph/notimux/internal/ingest"
)

func testSecret(t *testing.T) (string, []byte) {
	t.Helper()
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return "whsec_" + base64.StdEncoding.EncodeToString(raw), raw
}

func TestDecodeSecretBounds(t *testing.T) {
	ok := []int{minSecretBytes, 32, maxSecretBytes}
	for _, n := range ok {
		raw := make([]byte, n)
		if _, err := rand.Read(raw); err != nil {
			t.Fatalf("rand: %v", err)
		}
		s := "whsec_" + base64.StdEncoding.EncodeToString(raw)
		if _, err := DecodeSecret(s); err != nil {
			t.Errorf("DecodeSecret(len %d) = %v, want ok", n, err)
		}
	}
	bad := []string{
		"whsec_",                 // empty
		"whsec_" + b64n(1),       // far under the floor
		"whsec_" + b64n(23),      // one under the floor
		"whsec_" + b64n(65),      // one over the ceiling
		"whsec_!!!not-base64!!!", // undecodable
		"secret_" + b64n(32),     // wrong prefix
		"whsec_" + b64n(32),      // fine — control for the loop
	}
	wantErr := map[int]bool{0: true, 1: true, 2: true, 3: true, 4: true, 5: true, 6: false}
	for i, s := range bad {
		_, err := DecodeSecret(s)
		if wantErr[i] && err == nil {
			t.Errorf("DecodeSecret(%d) accepted an invalid secret", i)
		}
		if !wantErr[i] && err != nil {
			t.Errorf("DecodeSecret(%d) = %v, want ok", i, err)
		}
	}
}

func b64n(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

// TestSignHeadersVector recomputes the signature independently — the
// formula is the contract: HMAC-SHA256 over "id.timestamp.body".
func TestSignHeadersVector(t *testing.T) {
	_, secret := testSecret(t)
	body := []byte(`{"hello":"webhook"}`)
	id := "evt_fixed"
	at := time.Unix(1765000000, 0)

	headers := SignHeaders([][]byte{secret}, id, at, body)

	if headers["webhook-id"] != id {
		t.Fatalf("webhook-id = %q", headers["webhook-id"])
	}
	if headers["webhook-timestamp"] != "1765000000" {
		t.Fatalf("webhook-timestamp = %q", headers["webhook-timestamp"])
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(id + ".1765000000."))
	mac.Write(body)
	want := "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if headers["webhook-signature"] != want {
		t.Fatalf("webhook-signature = %q, want %q", headers["webhook-signature"], want)
	}
}

// TestSignerSatisfiesInboundSWHVerifier is the M6 cross-check: the
// outbound signer's deliveries must always pass the inbound Standard
// Webhooks verifier (internal/ingest/swh.go). Two implementations of
// one spec, each the other's oracle (ROADMAP.md §12).
func TestSignerSatisfiesInboundSWHVerifier(t *testing.T) {
	secretString, secretBytes := testSecret(t)
	cfg, err := json.Marshal(map[string]string{"secret": secretString})
	if err != nil {
		t.Fatalf("marshal cfg: %v", err)
	}

	for i, body := range [][]byte{
		[]byte(`{"eventId":"e1","name":"github.webhook"}`),
		[]byte(`{"type":"verification","challenge":"vrf_ABCDEF"}`),
		[]byte(`binary-ish \x00\x01 payload`),
	} {
		id, err := MintID("evt_", 16)
		if err != nil {
			t.Fatalf("mint: %v", err)
		}
		h := http.Header{}
		for k, v := range SignHeaders([][]byte{secretBytes}, id, time.Now(), body) {
			h.Set(k, v)
		}
		d := ingest.Delivery{Header: h, Body: body}
		if err := (ingest.SWHAdapter{}).Verify(context.Background(), cfg, d); err != nil {
			t.Errorf("case %d: inbound verifier rejected outbound signing: %v", i, err)
		}
	}
}

// TestSignerSatisfiesInboundSWHVerifierMintedSecret extends the M6
// cross-check to the credential the swh ingest adapter actually hands
// out (issue #8): Configure → decode like a sender library →
// SignHeaders → the inbound verifier accepts.
func TestSignerSatisfiesInboundSWHVerifierMintedSecret(t *testing.T) {
	res, err := (ingest.SWHAdapter{}).Configure(context.Background(), ingest.ConfigureRequest{StreamID: "strm_x", BaseURL: "https://h.example.com"})
	if err != nil {
		t.Fatalf("configure: %v", err)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(res.Secret, "whsec_"))
	if err != nil {
		t.Fatalf("minted secret is not standard base64: %v", err)
	}

	body := []byte(`{"eventId":"e_minted"}`)
	id, err := MintID("evt_", 16)
	if err != nil {
		t.Fatalf("mint id: %v", err)
	}
	h := http.Header{}
	for k, v := range SignHeaders([][]byte{key}, id, time.Now(), body) {
		h.Set(k, v)
	}
	d := ingest.Delivery{Header: h, Body: body}
	if err := (ingest.SWHAdapter{}).Verify(context.Background(), res.IngestConfig, d); err != nil {
		t.Fatalf("inbound verifier rejected outbound signing under the minted secret: %v", err)
	}
}

// TestSignHeadersDistinctIdsDistinctSignatures: the webhook-id is part
// of the signed bytes and is never derived from eventId (SEP-3415) —
// distinct messages carry distinct CSPRNG ids, while #14 keeps ONE id
// across a message's retries and restarts, so a receiver's dedup key is
// the webhook-id and the body's eventId is the stable content key.
// This pins the signer underneath both: different ids never collide
// under one signature. (The engine-level reuse across retries and
// restart lives in internal/consumers/mcp/webhook_test.go and
// webhook_jets_test.go, against the real receiver harness.)
func TestSignHeadersDistinctIdsDistinctSignatures(t *testing.T) {
	_, secret := testSecret(t)
	body := []byte(`{"n":1}`)
	at := time.Now().Truncate(time.Second)
	h1 := SignHeaders([][]byte{secret}, "msg_first", at, body)
	h2 := SignHeaders([][]byte{secret}, "msg_second", at, body)
	if h1["webhook-signature"] == h2["webhook-signature"] {
		t.Fatal("distinct webhook-ids produced identical signatures")
	}
}

// TestSignHeadersDualSignsRotation: two secrets produce two v1 fields
// over the same id.timestamp.body — the rotation-grace form (SEP-3415
// SHOULD), which the inbound SWH verifier accepts field-by-field.
func TestSignHeadersDualSignsRotation(t *testing.T) {
	_, current := testSecret(t)
	_, previous := testSecret(t)
	body := []byte(`{"eventId":"evt_rot"}`)
	at := time.Now()

	headers := SignHeaders([][]byte{current, previous}, "msg_rot", at, body)
	fields := strings.Fields(headers["webhook-signature"])
	if len(fields) != 2 {
		t.Fatalf("webhook-signature = %q, want two v1 fields", headers["webhook-signature"])
	}
	for _, secret := range [][]byte{current, previous} {
		mac := hmac.New(sha256.New, secret)
		mac.Write([]byte("msg_rot." + headers["webhook-timestamp"] + "."))
		mac.Write(body)
		want := "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
		if fields[0] != want && fields[1] != want {
			t.Fatalf("no signature under one of the rotation secrets: %v", fields)
		}
	}
}
