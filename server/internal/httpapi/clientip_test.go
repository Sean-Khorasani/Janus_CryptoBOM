package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestResolveClientIPTrustedProxyChains(t *testing.T) {
	trusted := compileTrustedProxies([]string{"127.0.0.0/8", "198.51.100.0/24", "::1/128"})
	cases := []struct {
		name   string
		remote string
		xff    string
		want   string
	}{
		{"untrusted peer ignores spoofed xff", "203.0.113.9:443", "198.51.100.10", "203.0.113.9"},
		{"trusted proxy single client", "127.0.0.1:54321", "203.0.113.7", "203.0.113.7"},
		{"trusted multi-hop rightmost untrusted", "127.0.0.1:54321", "1.2.3.4, 203.0.113.7, 198.51.100.10", "203.0.113.7"},
		{"all hops trusted uses leftmost", "127.0.0.1:54321", "198.51.100.10, 127.0.0.1", "198.51.100.10"},
		{"malformed chain fails closed to peer", "127.0.0.1:54321", "203.0.113.7, not-an-ip", "127.0.0.1"},
		{"ipv6 trusted proxy", "[::1]:54321", "2001:db8::5", "2001:db8::5"},
		{"bracketed ipv6 xff with port", "127.0.0.1:54321", "[2001:db8::9]:443", "2001:db8::9"},
		{"trusted proxy no xff uses peer", "127.0.0.1:54321", "", "127.0.0.1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
			req.RemoteAddr = tc.remote
			if tc.xff != "" {
				req.Header.Set("X-Forwarded-For", tc.xff)
			}
			if got := resolveClientIPFromRequest(req, trusted); got != tc.want {
				t.Fatalf("resolveClientIPFromRequest = %q, want %q", got, tc.want)
			}
		})
	}
	// With no configured trusted proxies, forwarding headers are always ignored.
	req := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	if got := resolveClientIPFromRequest(req, nil); got != "127.0.0.1" {
		t.Fatalf("no trusted proxies resolved %q, want 127.0.0.1", got)
	}
}

func TestRateLimitUsesResolvedClientIPBehindTrustedProxy(t *testing.T) {
	trusted := compileTrustedProxies([]string{"127.0.0.0/8"})
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	h := ClientIPResolver(trusted, RateLimit(1, ok))
	call := func(remote, xff string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
		req.RemoteAddr = remote
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}
	if code := call("127.0.0.1:5001", "203.0.113.1"); code != http.StatusOK {
		t.Fatalf("client A req 1: got %d, want 200", code)
	}
	// Same real client, different source port -> same window.
	if code := call("127.0.0.1:5002", "203.0.113.1"); code != http.StatusTooManyRequests {
		t.Fatalf("client A req 2: got %d, want 429", code)
	}
	// Different real client through the same proxy -> independent window.
	if code := call("127.0.0.1:5003", "203.0.113.2"); code != http.StatusOK {
		t.Fatalf("client B: got %d, want 200", code)
	}
	// An untrusted peer cannot reset its limiter by spoofing X-Forwarded-For.
	if code := call("198.51.100.5:6001", "203.0.113.3"); code != http.StatusOK {
		t.Fatalf("untrusted peer req 1: got %d, want 200", code)
	}
	if code := call("198.51.100.5:6002", "203.0.113.4"); code != http.StatusTooManyRequests {
		t.Fatalf("untrusted peer req 2: got %d, want 429", code)
	}
}

func TestHostRateLimitUsesResolvedClientIPWhenNoHost(t *testing.T) {
	trusted := compileTrustedProxies([]string{"127.0.0.0/8"})
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	h := ClientIPResolver(trusted, HostRateLimit(1, ok))
	call := func(remote, xff string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/agent/heartbeat", nil)
		req.RemoteAddr = remote
		req.Header.Set("X-Forwarded-For", xff)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}
	if code := call("127.0.0.1:7001", "203.0.113.7"); code != http.StatusOK {
		t.Fatalf("client A req 1: got %d", code)
	}
	if code := call("127.0.0.1:7002", "203.0.113.7"); code != http.StatusTooManyRequests {
		t.Fatalf("client A req 2: got %d, want 429", code)
	}
	if code := call("127.0.0.1:7003", "203.0.113.8"); code != http.StatusOK {
		t.Fatalf("client B: got %d, want 200", code)
	}
}

func TestLoginAuditUsesResolvedClientIP(t *testing.T) {
	st := newMemoryTenantPolicyStore()
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
	req.RemoteAddr = "127.0.0.1:5001"
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	trusted := compileTrustedProxies([]string{"127.0.0.0/8"})
	h := ClientIPResolver(trusted, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		loginAudit(st, r, "alice", "tenant-a", false, "bad password")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("login audit handler status = %d", w.Code)
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.audits) != 1 || !strings.Contains(st.audits[0].Details, "ip=203.0.113.7") {
		t.Fatalf("login audit did not record resolved client IP: %+v", st.audits)
	}
}
