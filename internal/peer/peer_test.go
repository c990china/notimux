package peer

import (
	"net/http"
	"testing"
)

func req(remote string, headers ...string) *http.Request {
	r := &http.Request{RemoteAddr: remote, Header: make(http.Header)}
	for i := 0; i < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	return r
}

func TestClientIPIgnoresUntrustedForwarding(t *testing.T) {
	r := req("192.0.2.10:443", "X-Forwarded-For", "203.0.113.5")
	if got := ClientIP(r, nil); got != "192.0.2.10" {
		t.Fatalf("untrusted peer = %q, want RemoteAddr", got)
	}
	trusted, err := ParseList("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	if got := ClientIP(r, trusted); got != "192.0.2.10" {
		t.Fatalf("peer outside set = %q, want RemoteAddr", got)
	}
}

func TestClientIPRightmostUntrusted(t *testing.T) {
	trusted, err := ParseList("10.1.1.1, 10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	r := req("10.1.1.1:9", "X-Forwarded-For", "1.1.1.1, 203.0.113.5")
	if got := ClientIP(r, trusted); got != "203.0.113.5" {
		t.Fatalf("comma-separated = %q", got)
	}

	// A proxy that adds a second header must not leave the client-supplied
	// first value as the one we read.
	r = req("10.1.1.1:9")
	r.Header.Add("X-Forwarded-For", "1.1.1.1")
	r.Header.Add("X-Forwarded-For", "203.0.113.5")
	if got := ClientIP(r, trusted); got != "203.0.113.5" {
		t.Fatalf("two headers = %q, want the proxy-appended address", got)
	}

	// The inner proxy is trusted too, so it is not the client.
	r = req("10.1.1.1:9", "X-Forwarded-For", "203.0.113.9, 10.2.2.2")
	if got := ClientIP(r, trusted); got != "203.0.113.9" {
		t.Fatalf("skipped trusted hop = %q", got)
	}
}

func TestClientIPFallback(t *testing.T) {
	trusted, err := ParseList("10.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	r := req("10.1.1.1:9", "X-Forwarded-For", "not-an-ip, also-bad")
	if got := ClientIP(r, trusted); got != "10.1.1.1" {
		t.Fatalf("garbage header = %q, want peer", got)
	}
	r = req("10.1.1.1:9")
	if got := ClientIP(r, trusted); got != "10.1.1.1" {
		t.Fatalf("missing header = %q, want peer", got)
	}
}

func TestClientIPUnmaps(t *testing.T) {
	trusted, err := ParseList("172.17.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	r := req("[::ffff:172.17.0.1]:9", "X-Forwarded-For", "::ffff:203.0.113.8")
	if got := ClientIP(r, trusted); got != "203.0.113.8" {
		t.Fatalf("mapped = %q", got)
	}
	r = req("[::ffff:10.0.0.1]:9", "X-Forwarded-For", "1.2.3.4")
	if got := ClientIP(r, trusted); got != "10.0.0.1" {
		t.Fatalf("untrusted mapped peer = %q", got)
	}
}

func TestClientIPBracketedIPv6(t *testing.T) {
	trusted, err := ParseList("2001:db8::1")
	if err != nil {
		t.Fatal(err)
	}
	r := req("[2001:db8::1]:443", "X-Forwarded-For", "[2001:db8:1::5]:54400")
	if got := ClientIP(r, trusted); got != "2001:db8:1::5" {
		t.Fatalf("bracketed = %q", got)
	}
}

func TestParseListRejectsGarbage(t *testing.T) {
	if _, err := ParseList("10.0.0.0/8, not-a-cidr"); err == nil {
		t.Fatal("bad entry should fail")
	}
	if p, err := ParseList(""); err != nil || p != nil {
		t.Fatalf("empty = %v, %v", p, err)
	}
}
