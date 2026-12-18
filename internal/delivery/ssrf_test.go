package delivery

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestValidateURL(t *testing.T) {
	ok := []string{
		"https://hooks.example.com/callback",
		"https://hooks.example.com:8443/callback?x=1",
		"https://10.0.0.1/", // address class is a dial-time concern
	}
	for _, raw := range ok {
		if _, err := ValidateURL(raw); err != nil {
			t.Errorf("ValidateURL(%q) = %v, want ok", raw, err)
		}
	}
	bad := []struct {
		raw  string
		want error
	}{
		{"http://hooks.example.com/", ErrNotHTTPS},
		{"ftp://hooks.example.com/", ErrNotHTTPS},
		{"https://", ErrBadURL},
		{"https://user:pass@hooks.example.com/", ErrBadURL},
		{"https://hooks.example.com:" + repeat("9", 7), ErrBadURL},
		{"https://" + repeat("a", 2100), ErrBadURL},
	}
	for _, tc := range bad {
		_, err := ValidateURL(tc.raw)
		if !errors.Is(err, tc.want) {
			t.Errorf("ValidateURL(%q) = %v, want %v", tc.raw, err, tc.want)
		}
	}
}

func repeat(s string, n int) string {
	out := ""
	for i := 0; i < n; i++ {
		out += s
	}
	return out
}

// TestAllowedIPTable is the classifier's spec-literal table: every IANA
// special-purpose and private range refused, public addresses allowed,
// and the two embedding edge cases — IPv4-mapped IPv6 and NAT64 —
// classified by the address they carry (the mcpkit lesson, ROADMAP.md
// §5).
func TestAllowedIPTable(t *testing.T) {
	var gc GuardConfig
	allowed := []string{
		"8.8.8.8", "1.1.1.1", "93.184.216.34",
		"2606:4700:4700::1111", "2001:4860:4860::8888",
		// Inside 2001::/23 but outside 2001::/32 — the PCP anycast
		// (globally reachable). Pins the Teredo prefix's boundary: a
		// widening typo to /23 would block it.
		"2001:1::1",
	}
	blocked := []string{
		// IPv4 specials and privates.
		"0.0.0.0", "0.1.2.3", "10.1.2.3", "100.64.0.1", "127.0.0.1",
		"169.254.169.254", // the cloud-metadata classic
		"172.16.0.1", "172.31.255.255", "192.0.0.8", "192.0.2.1",
		"192.88.99.1", // deprecated 6to4 relay anycast
		"192.168.1.1", "198.18.0.1", "198.19.255.255", "198.51.100.7",
		"203.0.113.9", "224.0.0.1", "240.0.0.1", "255.255.255.255",
		// IPv6 specials.
		"::", "::1", "100::", "2001:db8::1", "2002:0102:0304::1",
		"100:0:0:1::1", // dummy prefix (RFC 9780) — outside 100::/64
		"2001::1",      // Teredo
		"2001:2::1",    // benchmarking
		"2001:10::1",   // deprecated ORCHID
		"2001:20::1",   // ORCHIDv2
		"3fff::1",      // documentation (RFC 9637)
		"5f00::1",      // SRv6 SIDs (RFC 9602)
		"fec0::1",      // deprecated site-local
		"fc00::1", "fd12:3456::1", "fe80::1", "ff02::1",
		// Embedding edge cases.
		"::ffff:127.0.0.1",         // IPv4-mapped loopback
		"::ffff:169.254.169.254",   // IPv4-mapped metadata
		"64:ff9b::127.0.0.1",       // NAT64-wrapped loopback
		"64:ff9b::169.254.169.254", // NAT64-wrapped metadata
		"64:ff9b:1::127.0.0.1",     // local-use NAT64
		"::ffff:192.88.99.1",       // IPv4-mapped 6to4 anycast
		"64:ff9b::192.88.99.1",     // NAT64-wrapped 6to4 anycast
	}
	for _, s := range allowed {
		ip := netip.MustParseAddr(s)
		if !gc.allowedIP(ip) {
			t.Errorf("allowedIP(%s) = blocked, want allowed", s)
		}
	}
	for _, s := range blocked {
		ip := netip.MustParseAddr(s)
		if gc.allowedIP(ip) {
			t.Errorf("allowedIP(%s) = allowed, want blocked", s)
		}
	}
	// The test relaxation must open exactly the test door.
	gcTest := GuardConfig{AllowPrivate: true}
	if !gcTest.allowedIP(netip.MustParseAddr("127.0.0.1")) {
		t.Error("AllowPrivate must admit loopback for tests")
	}
}

// TestGuardClientBlocksLoopback proves the guard bites at dial time on
// an IP literal.
func TestGuardClientBlocksLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	strict := GuardConfig{}.Client(2 * time.Second)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://"+srv.Listener.Addr().String(), nil)
	if _, err := strict.Do(req); err == nil {
		t.Fatal("strict guard reached a loopback callback")
	}

	relaxed := GuardConfig{AllowPrivate: true}.Client(2 * time.Second)
	req, _ = http.NewRequestWithContext(context.Background(), http.MethodPost, "http://"+srv.Listener.Addr().String(), nil)
	if _, err := relaxed.Do(req); err != nil {
		t.Fatalf("AllowPrivate test mode should reach the loopback receiver: %v", err)
	}
}

// TestGuardClientBlocksHostname proves resolution is classified too —
// "localhost" is a name, but it resolves where the guard refuses.
func TestGuardClientBlocksHostname(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}
	strict := GuardConfig{}.Client(2 * time.Second)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://localhost:"+port, nil)
	if _, err := strict.Do(req); err == nil {
		t.Fatal("strict guard reached a callback via localhost")
	}
}

// TestGuardUnresolvableCategory pins the DNS-failure category: a host
// that cannot resolve is unresolvable, not blocked — fail-closed either
// way, but the client-facing reason should say what actually happened.
// The .invalid TLD (RFC 6761) is guaranteed never to resolve.
func TestGuardUnresolvableCategory(t *testing.T) {
	gc := GuardConfig{AllowPrivate: true} // even relaxed: resolution is still required
	_, err := gc.validateHost(context.Background(), "no-such-host-m6.invalid")
	if !errors.Is(err, ErrUnresolvable) {
		t.Fatalf("err = %v, want ErrUnresolvable", err)
	}
}

func TestGuardClientRefusesRedirects(t *testing.T) {
	// The first hop is public (the test relaxes the guard so the dial
	// succeeds); the redirect target is the point — it must never be
	// followed.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.example.com/x", http.StatusFound)
	}))
	t.Cleanup(srv.Close)

	client := GuardConfig{AllowPrivate: true}.Client(2 * time.Second)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://"+srv.Listener.Addr().String(), nil)
	_, err := client.Do(req)
	if !errors.Is(err, ErrRedirect) {
		t.Fatalf("redirect follow-up = %v, want ErrRedirect", err)
	}
}
