package httpapi

import (
	"context"
	"net"
	"net/http"
	"strings"
)

// Trusted proxy client-IP resolution (JT-059). Janus sits behind Arremon (or
// another trusted reverse proxy) which overwrites X-Forwarded-For with the
// effective client IP. Only peers inside configured trusted_proxies CIDRs may
// supply forwarding headers; untrusted peers and malformed chains fall back to
// the socket peer address.

type clientIPContextKey struct{}

func compileTrustedProxies(entries []string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(entries))
	for _, raw := range entries {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if _, network, err := net.ParseCIDR(raw); err == nil {
			out = append(out, network)
			continue
		}
		if ip := net.ParseIP(raw); ip != nil {
			bits := 128
			if v4 := ip.To4(); v4 != nil {
				ip = v4
				bits = 32
			}
			out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		}
	}
	return out
}

func remoteHostIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(remoteAddr, "[]")
}

func parseForwardedIP(token string) net.IP {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil
	}
	if ip := net.ParseIP(token); ip != nil {
		return ip
	}
	if strings.HasPrefix(token, "[") {
		if host, _, err := net.SplitHostPort(token); err == nil {
			return net.ParseIP(strings.Trim(host, "[]"))
		}
		return net.ParseIP(strings.Trim(token, "[]"))
	}
	if host, _, err := net.SplitHostPort(token); err == nil {
		return net.ParseIP(host)
	}
	return nil
}

func ipInNetworks(ip net.IP, networks []*net.IPNet) bool {
	for _, network := range networks {
		if network != nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

func resolveClientIPFromRequest(r *http.Request, trusted []*net.IPNet) string {
	remote := remoteHostIP(r.RemoteAddr)
	if len(trusted) == 0 {
		return remote
	}
	remoteIP := net.ParseIP(remote)
	if remoteIP == nil || !ipInNetworks(remoteIP, trusted) {
		return remote
	}
	values := r.Header.Values("X-Forwarded-For")
	if len(values) == 0 {
		return remote
	}
	var tokens []string
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			if token := strings.TrimSpace(part); token != "" {
				tokens = append(tokens, token)
			}
		}
	}
	if len(tokens) == 0 {
		return remote
	}
	parsed := make([]net.IP, 0, len(tokens))
	for _, token := range tokens {
		ip := parseForwardedIP(token)
		if ip == nil {
			// Fail closed on a malformed chain: never trust attacker-controlled text.
			return remote
		}
		parsed = append(parsed, ip)
	}
	// Right-most untrusted hop is the effective client IP; trusted hops are
	// skipped. If every hop is trusted, use the left-most origin address.
	for i := len(parsed) - 1; i >= 0; i-- {
		if !ipInNetworks(parsed[i], trusted) {
			return parsed[i].String()
		}
	}
	return parsed[0].String()
}

// ClientIPResolver resolves and stores the effective client IP in the request
// context for rate limiting, audit logging and structured request logs.
func ClientIPResolver(trusted []*net.IPNet, next http.Handler) http.Handler {
	if len(trusted) == 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := resolveClientIPFromRequest(r, trusted)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), clientIPContextKey{}, ip)))
	})
}

func resolvedClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	if ip, ok := r.Context().Value(clientIPContextKey{}).(string); ok && ip != "" {
		return ip
	}
	return remoteHostIP(r.RemoteAddr)
}
