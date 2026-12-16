// Package peer decides which address a request is rate-limited as.
//
// X-Forwarded-For is read only when the immediate TCP peer is in the
// configured trusted-proxy set. The client is the rightmost address in
// that header that is not itself a trusted proxy. A direct client, or a
// peer outside the set, is RemoteAddr. Client-supplied forwarding
// headers are otherwise ignored.
package peer

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// MaxLimiterKeys is the cap on distinct per-IP limiter entries. A new
// key at the cap is refused rather than inserted.
const MaxLimiterKeys = 100_000

// ParseList parses a comma-separated list of CIDRs or bare IPs. A bare
// IP is a single-address prefix. Empty input is an empty set. A bad
// entry is an error — callers must fail startup rather than fall open.
func ParseList(s string) ([]netip.Prefix, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var out []netip.Prefix
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := parsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("peer: invalid trusted proxy %q", part)
		}
		out = append(out, p)
	}
	return out, nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	ip = ip.Unmap()
	return netip.PrefixFrom(ip, ip.BitLen()), nil
}

func contains(trusted []netip.Prefix, ip netip.Addr) bool {
	for _, p := range trusted {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// ClientIP is the address a rate limiter should key on. It is never an
// unparseable header fragment.
func ClientIP(r *http.Request, trusted []netip.Prefix) string {
	peer, ok := parseRemote(r.RemoteAddr)
	if !ok {
		return r.RemoteAddr
	}
	if !contains(trusted, peer) {
		return peer.String()
	}
	if ip, ok := rightmostUntrusted(forwarded(r.Header.Values("X-Forwarded-For")), trusted); ok {
		return ip.String()
	}
	return peer.String()
}

func parseRemote(addr string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

// forwarded flattens every X-Forwarded-For header value, in order.
// Header.Get returns only the first, which is the client-supplied one
// when a proxy adds a second header.
func forwarded(values []string) []string {
	var out []string
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}

func rightmostUntrusted(tokens []string, trusted []netip.Prefix) (netip.Addr, bool) {
	for i := len(tokens) - 1; i >= 0; i-- {
		ip, ok := parseToken(tokens[i])
		if !ok {
			continue
		}
		if contains(trusted, ip) {
			continue
		}
		return ip, true
	}
	return netip.Addr{}, false
}

func parseToken(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Addr{}, false
	}
	if strings.HasPrefix(s, "[") {
		if host, _, err := net.SplitHostPort(s); err == nil {
			s = host
		} else {
			s = strings.Trim(s, "[]")
		}
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.Unmap(), true
	}
	host, _, err := net.SplitHostPort(s)
	if err != nil {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}
