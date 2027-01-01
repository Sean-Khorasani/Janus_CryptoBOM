// Package netguard provides SSRF hardening for HTTP clients that talk to
// operator-configured URLs (LLM providers, SIEM webhooks, notification routes).
// Validation of literal hosts is not enough: a public-looking hostname can
// resolve to a private/metadata IP (DNS rebinding), or a redirect can land on
// an internal address. Safe clients resolve once, validate every resolved IP,
// pin the connection to the validated IP, and re-validate/limit redirects.
package netguard

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxRedirects = 3

var blockedCIDRs = mustCIDRs(
	"100.64.0.0/10", // carrier-grade NAT
	"192.0.0.0/24",  // IETF protocol assignments
	"192.0.2.0/24",  // TEST-NET-1
	"198.18.0.0/15", // benchmarking
	"198.51.100.0/24",
	"203.0.113.0/24",
	"240.0.0.0/4", // reserved
)

func mustCIDRs(raw ...string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(raw))
	for _, c := range raw {
		_, ipnet, err := net.ParseCIDR(c)
		if err == nil {
			out = append(out, ipnet)
		}
	}
	return out
}

func isExplicitLoopbackHost(host string) bool {
	lower := strings.ToLower(strings.TrimSpace(host))
	return lower == "localhost" || strings.HasPrefix(lower, "127.")
}

// ValidateURL enforces the URL policy: http/https only, localhost/127.x allowed
// for local testing, remote endpoints must be https and must not be literal
// private, loopback, link-local, unspecified, multicast or metadata addresses.
func ValidateURL(rawURL string) error {
	if strings.TrimSpace(rawURL) == "" {
		return fmt.Errorf("URL must not be empty")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported URL scheme %q; use https", u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("URL userinfo is not allowed")
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("URL must include a host")
	}
	lowerHost := strings.ToLower(host)
	for _, blocked := range []string{"metadata.google.internal", "metadata", "169.254.169.254", "fd00:ec2::254"} {
		if lowerHost == blocked {
			return fmt.Errorf("metadata endpoint %q is not allowed", host)
		}
	}
	isLocalhost := isExplicitLoopbackHost(host)
	if ip := net.ParseIP(host); ip != nil && !isLocalhost {
		if err := checkIP(ip, false); err != nil {
			return fmt.Errorf("IP %q is not allowed: %w", host, err)
		}
	}
	if u.Scheme == "http" && !isLocalhost {
		return fmt.Errorf("http is only allowed for localhost; use https for remote endpoints")
	}
	return nil
}

func checkIP(ip net.IP, allowLoopback bool) error {
	if ip == nil {
		return fmt.Errorf("invalid IP")
	}
	if ip.IsLoopback() {
		if allowLoopback {
			return nil
		}
		return fmt.Errorf("loopback address blocked")
	}
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return fmt.Errorf("private, link-local, multicast or unspecified address blocked")
	}
	for _, network := range blockedCIDRs {
		if network.Contains(ip) {
			return fmt.Errorf("reserved address range blocked")
		}
	}
	return nil
}

// checkLocalIP allows only loopback, private (RFC1918/ULA) and link-local
// unicast addresses. Used by the air-gapped LLM endpoint policy so scan data
// can only reach local/private model servers.
func checkLocalIP(ip net.IP) error {
	if ip == nil {
		return fmt.Errorf("invalid IP")
	}
	if ip.IsUnspecified() || ip.IsMulticast() {
		return fmt.Errorf("unspecified or multicast address blocked")
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		// Link-local metadata endpoints are never valid LLM destinations.
		if ip.String() == "169.254.169.254" || ip.String() == "fd00:ec2::254" {
			return fmt.Errorf("metadata endpoint blocked")
		}
		return nil
	}
	return fmt.Errorf("public address %s blocked in air-gapped mode", ip.String())
}

// ValidateLocalURL enforces the URL policy for air-gapped (local/private)
// endpoints: http or https, no userinfo, metadata hosts blocked, and literal
// IPs must be loopback, private or link-local unicast. Hostnames are resolved
// and validated at dial time by NewLocalOnlyClient (which fails closed if any
// resolved address is public).
func ValidateLocalURL(rawURL string) error {
	if strings.TrimSpace(rawURL) == "" {
		return fmt.Errorf("URL must not be empty")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported URL scheme %q; use http or https", u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("URL userinfo is not allowed")
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("URL must include a host")
	}
	lowerHost := strings.ToLower(host)
	for _, blocked := range []string{"metadata.google.internal", "metadata", "169.254.169.254", "fd00:ec2::254"} {
		if lowerHost == blocked {
			return fmt.Errorf("metadata endpoint %q is not allowed", host)
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		if err := checkLocalIP(ip); err != nil {
			return fmt.Errorf("IP %q is not allowed in air-gapped mode: %w", host, err)
		}
	}
	return nil
}

// localOnlyDialer resolves and pins addresses only when every candidate is a
// local/private/link-local address (fail closed on any public candidate).
type localOnlyDialer struct {
	timeout time.Duration
}

func (d localOnlyDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var ips []net.IP
	if literal := net.ParseIP(host); literal != nil {
		if err := checkLocalIP(literal); err != nil {
			return nil, fmt.Errorf("blocked air-gapped destination %s: %w", host, err)
		}
		ips = []net.IP{literal}
	} else {
		addrs, err := lookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", host, err)
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("resolve %s: no addresses", host)
		}
		for _, a := range addrs {
			if err := checkLocalIP(a.IP); err != nil {
				return nil, fmt.Errorf("blocked air-gapped destination %s (%s): %w", host, a.IP, err)
			}
			ips = append(ips, a.IP)
		}
	}
	dialer := &net.Dialer{Timeout: d.timeout, KeepAlive: 30 * time.Second}
	var lastErr error
	for _, ip := range ips {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// NewLocalOnlyClient returns an HTTP client for air-gapped LLM endpoints:
// only loopback/private/link-local destinations are reachable, ambient proxies
// are ignored, and redirects must stay on the same host and pass
// ValidateLocalURL.
func NewLocalOnlyClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.Proxy = nil
	base.DialContext = localOnlyDialer{timeout: timeout}.DialContext
	return &http.Client{
		Timeout:   timeout,
		Transport: base,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("too many redirects")
			}
			if err := ValidateLocalURL(req.URL.String()); err != nil {
				return fmt.Errorf("redirect target rejected: %w", err)
			}
			if len(via) > 0 && !strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) {
				return fmt.Errorf("cross-host redirect blocked")
			}
			return nil
		},
	}
}

// lookupIPAddr is injectable for deterministic DNS tests.
var lookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

type safeDialer struct {
	timeout time.Duration
}

func (d safeDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	allowLoopback := isExplicitLoopbackHost(host)
	var ips []net.IP
	if literal := net.ParseIP(host); literal != nil {
		if err := checkIP(literal, allowLoopback); err != nil {
			return nil, fmt.Errorf("blocked destination %s: %w", host, err)
		}
		ips = []net.IP{literal}
	} else {
		addrs, err := lookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", host, err)
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("resolve %s: no addresses", host)
		}
		for _, a := range addrs {
			if err := checkIP(a.IP, allowLoopback); err != nil {
				return nil, fmt.Errorf("blocked destination %s (%s): %w", host, a.IP, err)
			}
			ips = append(ips, a.IP)
		}
	}
	dialer := &net.Dialer{Timeout: d.timeout, KeepAlive: 30 * time.Second}
	var lastErr error
	for _, ip := range ips {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func safeTransport(timeout time.Duration) *http.Transport {
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.Proxy = nil // never route operator-configured URLs through ambient env proxies
	base.DialContext = safeDialer{timeout: timeout}.DialContext
	return base
}

func redirectPolicy(sameHostOnly bool) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return fmt.Errorf("too many redirects")
		}
		if err := ValidateURL(req.URL.String()); err != nil {
			return fmt.Errorf("redirect target rejected: %w", err)
		}
		if sameHostOnly && len(via) > 0 && !strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) {
			return fmt.Errorf("cross-host redirect blocked")
		}
		if req.URL.Scheme != "https" && !isExplicitLoopbackHost(req.URL.Hostname()) {
			return fmt.Errorf("redirect to cleartext http blocked")
		}
		return nil
	}
}

// NewSafeClient returns an HTTP client whose transport resolves and pins
// validated public IPs (explicit localhost/127.x allowed for local testing) and
// re-validates same-host redirects.
func NewSafeClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     safeTransport(timeout),
		CheckRedirect: redirectPolicy(true),
	}
}

// NewNoRedirectSafeClient is NewSafeClient with redirects disabled entirely
// (used by raw LLM forwarding where following redirects could leak credentials).
func NewNoRedirectSafeClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: safeTransport(timeout),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
