package delivery

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"
)

// The SSRF guard for webhook-out callbacks (ROADMAP.md §6): https-only
// endpoints, every resolved address classified against IANA
// special-purpose ranges at dial time — on every delivery — a
// pinned-IP connect that keeps the URL's hostname for TLS SNI and cert
// verification, and no redirects, ever.
//
// The IP classifier and its NAT64 edge case follow mcpkit's design
// (Apache-2.0, ROADMAP.md §5: cribbed, never depended on) —
// table-checked here against the IANA special-purpose registries.

// Callback endpoint rules that never need a dial.
var (
	ErrNotHTTPS     = errors.New("delivery: callback url must be https")
	ErrBadURL       = errors.New("delivery: invalid callback url")
	ErrUnresolvable = errors.New("delivery: callback host does not resolve")
	ErrBlockedIP    = errors.New("delivery: callback resolves to a blocked address")
	// ErrRedirect surfaces from the client when a callback answers 3xx —
	// redirects are not followed, so a public front cannot bounce a
	// delivery to an internal target.
	ErrRedirect = errors.New("delivery: callback redirected (not followed)")
)

// maxCallbackURLLen bounds the endpoint URL; real receivers sit far
// below this.
const maxCallbackURLLen = 2048

// GuardConfig builds the callback client. The zero value is the
// production configuration: strict. Tests relax it — AllowPrivate
// admits loopback/private targets (httptest servers live on 127.0.0.1)
// and TLS overrides certificate verification for self-signed test
// servers — and no environment knob exists to loosen a running server.
type GuardConfig struct {
	AllowPrivate bool
	TLS          *tls.Config
}

// ValidateURL enforces the endpoint rules that need no dial: https, a
// host, no embedded credentials, sane length. Address classification
// happens at dial time, per delivery (ROADMAP.md §6).
func ValidateURL(raw string) (*url.URL, error) {
	if len(raw) > maxCallbackURLLen {
		return nil, ErrBadURL
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, ErrBadURL
	}
	if u.Scheme != "https" {
		return nil, ErrNotHTTPS
	}
	if u.User != nil {
		return nil, ErrBadURL
	}
	if port := u.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return nil, ErrBadURL
		}
	}
	return u, nil
}

// Client returns the guarded HTTP client. The transport resolves,
// classifies, and dials; the URL's hostname never reaches the dialer,
// so TLS SNI and certificate verification keep using the original host.
//
// Proxy environment variables are deliberately NOT honored: with a
// proxy, the transport dials the proxy and validateHost never runs —
// HTTP(S)_PROXY would silently defeat the entire guard. Self-hosters
// behind an intercepting proxy will see webhook-out fail rather than
// route through it; that is the safe direction to fail (documented for
// the M7 self-host guide).
func (gc GuardConfig) Client(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("delivery: callback address: %w", err)
			}
			ips, err := gc.validateHost(ctx, host)
			if err != nil {
				return nil, err
			}
			// Pinned-IP connect: dial the validated address, not the
			// hostname — resolution cannot change between validation
			// and connect within one request.
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
		},
		TLSClientConfig: gc.TLS,
	}
	return &http.Client{
		Transport: transport,
		// No redirects: a 3xx is a delivery failure, never a follow.
		CheckRedirect: func(*http.Request, []*http.Request) error { return ErrRedirect },
		Timeout:       timeout,
	}
}

// validateHost resolves host — or parses it as an IP literal — and
// requires EVERY resolved address to pass the classifier. The
// first-record-public-second-record-private DNS trick gets no quarter.
func (gc GuardConfig) validateHost(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		if !gc.allowedIP(ip) {
			return nil, ErrBlockedIP
		}
		return []netip.Addr{ip}, nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addrs) == 0 {
		// Unresolvable is its own category, not "blocked": the answer
		// shapes the client-facing reason, and DNS failure is a
		// reachability fact. Still fail-closed either way.
		return nil, ErrUnresolvable
	}
	ips := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok || !gc.allowedIP(ip) {
			return nil, ErrBlockedIP
		}
		ips = append(ips, ip)
	}
	return ips, nil
}

func (gc GuardConfig) allowedIP(ip netip.Addr) bool {
	if gc.AllowPrivate {
		return true
	}
	// IPv4-mapped IPv6 classifies by its embedded IPv4.
	if ip.Is4In6() {
		ip = ip.Unmap()
	}
	if ip.Is4() {
		return allowedByTable(ip, blockedV4)
	}
	// NAT64 (RFC 6052): 64:ff9b::/96 embeds an IPv4 address in the low
	// 32 bits — the embedded address must survive the IPv4 rules. The
	// NAT64 edge case mcpkit taught the spec world about.
	if nat64Prefix.Contains(ip) {
		var inner [4]byte
		a16 := ip.As16()
		copy(inner[:], a16[12:])
		return allowedByTable(netip.AddrFrom4(inner), blockedV4)
	}
	return allowedByTable(ip, blockedV6)
}

func allowedByTable(ip netip.Addr, table []netip.Prefix) bool {
	for _, p := range table {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

var nat64Prefix = mustPrefix("64:ff9b::/96")

// blockedV4 / blockedV6: IANA special-purpose and private ranges — the
// ranges a callback must never resolve to. Multicast and reserved
// blocks are included for completeness: un dialable, but refused early
// and categorically either way.
var blockedV4 = []netip.Prefix{
	mustPrefix("0.0.0.0/8"),       // "this network" (RFC 791)
	mustPrefix("10.0.0.0/8"),      // private (RFC 1918)
	mustPrefix("100.64.0.0/10"),   // CGNAT (RFC 6598)
	mustPrefix("127.0.0.0/8"),     // loopback
	mustPrefix("169.254.0.0/16"),  // link-local, incl. cloud metadata services
	mustPrefix("172.16.0.0/12"),   // private (RFC 1918)
	mustPrefix("192.0.0.0/24"),    // IETF protocol assignments
	mustPrefix("192.0.2.0/24"),    // TEST-NET-1
	mustPrefix("192.88.99.0/24"),  // deprecated 6to4 relay anycast (RFC 7526)
	mustPrefix("192.168.0.0/16"),  // private (RFC 1918)
	mustPrefix("198.18.0.0/15"),   // benchmarking (RFC 2544)
	mustPrefix("198.51.100.0/24"), // TEST-NET-2
	mustPrefix("203.0.113.0/24"),  // TEST-NET-3
	mustPrefix("224.0.0.0/4"),     // multicast
	mustPrefix("240.0.0.0/4"),     // reserved, incl. broadcast
}

var blockedV6 = []netip.Prefix{
	mustPrefix("::/128"),         // unspecified
	mustPrefix("::1/128"),        // loopback
	mustPrefix("64:ff9b:1::/48"), // local-use NAT64
	mustPrefix("100::/64"),       // discard-only
	mustPrefix("100:0:0:1::/64"), // dummy prefix (RFC 9780) — disjoint from 100::/64
	mustPrefix("2001::/32"),      // Teredo (RFC 4380)
	mustPrefix("2001:2::/48"),    // benchmarking (RFC 5180)
	mustPrefix("2001:10::/28"),   // deprecated ORCHID (RFC 4843)
	mustPrefix("2001:20::/28"),   // ORCHIDv2 (RFC 7343)
	mustPrefix("2001:db8::/32"),  // documentation
	mustPrefix("2002::/16"),      // 6to4 — embedded IPv4 is untrustworthy; refuse wholesale
	mustPrefix("3fff::/20"),      // documentation (RFC 9637)
	mustPrefix("5f00::/16"),      // SRv6 SIDs (RFC 9602)
	mustPrefix("fc00::/7"),       // unique local
	mustPrefix("fe80::/10"),      // link-local
	mustPrefix("fec0::/10"),      // deprecated site-local (RFC 3879)
	mustPrefix("ff00::/8"),       // multicast
}

func mustPrefix(s string) netip.Prefix {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		panic("delivery: bad blocked prefix: " + s)
	}
	return p
}
