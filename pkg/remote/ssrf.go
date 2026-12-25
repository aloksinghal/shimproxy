package remote

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

var (
	ErrBlockedScheme    = errors.New("mcp-shield: blocked upstream URL scheme (https required)")
	ErrBlockedHost      = errors.New("mcp-shield: upstream host is not in allowlist")
	ErrBlockedIP        = errors.New("mcp-shield: upstream resolved to a blocked private, loopback, or link-local IP")
	ErrInvalidURL       = errors.New("mcp-shield: invalid upstream URL")
	ErrTooManyRedirects = errors.New("mcp-shield: too many redirects")
)

var extraBlockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),     // RFC 1122 "this network"
	netip.MustParsePrefix("100.64.0.0/10"), // RFC 6598 CGNAT / shared address space
	netip.MustParsePrefix("169.254.0.0/16"), // Link-local / cloud metadata (IMDS)
	netip.MustParsePrefix("192.0.0.0/24"),  // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),  // TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"), // Benchmarking
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),   // Reserved
	netip.MustParsePrefix("fe80::/10"),     // IPv6 link-local
	netip.MustParsePrefix("fc00::/7"),      // IPv6 unique local
}

// SSRFPolicy enforces scheme, host allowlist, redirect, and dial-time IP checks
// to block SSRF, DNS rebinding, and cloud metadata pivoting.
type SSRFPolicy struct {
	AllowInsecureHTTP bool
	AllowPrivateIPs   bool
	AllowedHosts      []string // Exact hostnames or wildcard patterns like "*.example.com"
	MaxRedirects      int      // Defaults to 5 if <= 0
}

// ValidateURL verifies the scheme, structure, literal IP restrictions, and host allowlist.
func (p SSRFPolicy) ValidateURL(u *url.URL) error {
	if u == nil {
		return ErrInvalidURL
	}

	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
	case "http":
		if !p.AllowInsecureHTTP {
			return fmt.Errorf("%w: got %q", ErrBlockedScheme, u.Scheme)
		}
	default:
		return fmt.Errorf("%w: got %q", ErrBlockedScheme, u.Scheme)
	}

	host := normalizeHost(u.Hostname())
	if host == "" {
		return fmt.Errorf("%w: missing hostname", ErrInvalidURL)
	}
	if u.User != nil {
		return fmt.Errorf("%w: embedded URL userinfo is forbidden", ErrInvalidURL)
	}

	if len(p.AllowedHosts) > 0 && !matchesHostAllowlist(host, p.AllowedHosts) {
		return fmt.Errorf("%w: %q", ErrBlockedHost, host)
	}

	// If host is an IP literal, reject blocked ranges immediately.
	if addr, err := netip.ParseAddr(host); err == nil {
		if !p.AllowPrivateIPs && isBlockedIP(addr) {
			return fmt.Errorf("%w: %s", ErrBlockedIP, addr.String())
		}
	}

	return nil
}

// ParseAndValidateURL parses rawURL and validates it against p.
func (p SSRFPolicy) ParseAndValidateURL(rawURL string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidURL, err)
	}
	if err := p.ValidateURL(u); err != nil {
		return nil, err
	}
	return u, nil
}

// NewSafeHTTPClient builds an *http.Client that enforces p on every request,
// redirect, and DNS-resolved connection dial (mitigating DNS rebinding).
func (p SSRFPolicy) NewSafeHTTPClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	transport := &http.Transport{
		Proxy: nil, // Ignore HTTP_PROXY/HTTPS_PROXY to prevent proxy-based SSRF bypasses
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalidURL, err)
			}
			host = normalizeHost(host)

			if len(p.AllowedHosts) > 0 && !matchesHostAllowlist(host, p.AllowedHosts) {
				return nil, fmt.Errorf("%w: %q", ErrBlockedHost, host)
			}

			// Fast path for IP literals.
			if ip, err := netip.ParseAddr(host); err == nil {
				if !p.AllowPrivateIPs && isBlockedIP(ip) {
					return nil, fmt.Errorf("%w: %s", ErrBlockedIP, ip.String())
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			}

			// Resolve DNS at dial time and pin connection directly to the validated IP
			// so a subsequent DNS lookup cannot rebind to a private/metadata address.
			addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, fmt.Errorf("dns lookup failed for %q: %w", host, err)
			}
			if len(addrs) == 0 {
				return nil, fmt.Errorf("no IP addresses resolved for %q", host)
			}

			var safeAddrs []netip.Addr
			for _, ip := range addrs {
				if !p.AllowPrivateIPs && isBlockedIP(ip) {
					return nil, fmt.Errorf("%w: %s (resolved from %s)", ErrBlockedIP, ip.String(), host)
				}
				safeAddrs = append(safeAddrs, ip)
			}

			var lastErr error
			for _, ip := range safeAddrs {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}

	maxRedirects := p.MaxRedirects
	if maxRedirects <= 0 {
		maxRedirects = 5
	}

	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return ErrTooManyRedirects
			}
			if err := p.ValidateURL(req.URL); err != nil {
				return fmt.Errorf("redirect target rejected: %w", err)
			}
			// Never forward credentials across hosts on redirect.
			if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
				req.Header.Del("Authorization")
				req.Header.Del("Proxy-Authorization")
				req.Header.Del("Cookie")
			}
			return nil
		},
	}
}

func normalizeHost(h string) string {
	h = strings.TrimSpace(h)
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	return strings.ToLower(h)
}

func matchesHostAllowlist(host string, allowlist []string) bool {
	for _, entry := range allowlist {
		pat := normalizeHost(entry)
		if pat == "" {
			continue
		}
		if strings.HasPrefix(pat, "*.") {
			suffix := pat[1:] // ".example.com"
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				return true
			}
			continue
		}
		if host == pat {
			return true
		}
	}
	return false
}

func isBlockedIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	for _, prefix := range extraBlockedPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}
