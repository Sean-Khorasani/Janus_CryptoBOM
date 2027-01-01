package netguard

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestValidateURLPolicy(t *testing.T) {
	ok := []string{
		"https://siem.example.com/ingest",
		"https://hooks.example.com:8443/x",
		"http://localhost:9000/hook",
		"http://127.0.0.1:9000/hook",
	}
	for _, u := range ok {
		if err := ValidateURL(u); err != nil {
			t.Errorf("expected %q allowed, got %v", u, err)
		}
	}
	bad := []string{
		"",
		"ftp://example.com/x",
		"http://siem.example.com/x",
		"https://169.254.169.254/latest",
		"https://metadata.google.internal/",
		"https://10.0.0.5/ingest",
		"https://192.168.1.10/ingest",
		"https://[::1]/ingest",
		"https://user:pass@example.com/x",
	}
	for _, u := range bad {
		if err := ValidateURL(u); err == nil {
			t.Errorf("expected %q rejected", u)
		}
	}
}

func TestSafeClientBlocksDNSResolvedPrivateIP(t *testing.T) {
	orig := lookupIPAddr
	defer func() { lookupIPAddr = orig }()
	lookupIPAddr = func(_ context.Context, host string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("10.23.45.67")}}, nil
	}
	client := NewSafeClient(2 * time.Second)
	_, err := client.Get("https://rebind.example.test/hook")
	if err == nil || !strings.Contains(err.Error(), "blocked destination") {
		t.Fatalf("expected blocked destination error, got %v", err)
	}
}

func TestSafeClientBlocksLiteralPrivateIPAtDial(t *testing.T) {
	client := NewSafeClient(2 * time.Second)
	_, err := client.Get("https://10.0.0.5/hook")
	if err == nil || !strings.Contains(err.Error(), "blocked destination") {
		t.Fatalf("expected blocked literal private IP, got %v", err)
	}
}

func TestSafeClientAllowsExplicitLocalhost(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	client := NewSafeClient(2 * time.Second)
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("localhost request failed: %v", err)
	}
	resp.Body.Close()
}

func TestSafeClientRejectsCrossHostAndMetadataRedirects(t *testing.T) {
	orig := lookupIPAddr
	defer func() { lookupIPAddr = orig }()
	// A target server that redirects to a different hostname must be blocked by
	// CheckRedirect before any request to that host is attempted.
	var target *httptest.Server
	target = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirect.Close()
	client := NewSafeClient(2 * time.Second)
	// redirect/target are both 127.0.0.1 (same hostname), so use a server that
	// redirects to localhost vs 127.0.0.1 to exercise the cross-host check.
	crossHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, strings.Replace(target.URL, "127.0.0.1", "localhost", 1), http.StatusFound)
	}))
	defer crossHost.Close()
	if _, err := client.Get(crossHost.URL); err == nil || !strings.Contains(err.Error(), "cross-host redirect blocked") {
		t.Fatalf("cross-host redirect error = %v", err)
	}

	metaRedirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
	}))
	defer metaRedirect.Close()
	if _, err := client.Get(metaRedirect.URL); err == nil || !strings.Contains(err.Error(), "redirect target rejected") {
		t.Fatalf("metadata redirect error = %v", err)
	}
}

func TestNoRedirectSafeClientDoesNotFollow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/next", http.StatusFound)
	}))
	defer srv.Close()
	client := NewNoRedirectSafeClient(2 * time.Second)
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302 (redirect not followed)", resp.StatusCode)
	}
}

func TestValidateLocalURLPolicy(t *testing.T) {
	allowed := []string{
		"http://127.0.0.1:11434/v1",
		"http://localhost:8000/v1",
		"https://10.0.0.5/v1",
		"http://192.168.1.20:8080",
		"https://[::1]:11434/v1",
		"https://[fd00::1]/v1",
		"https://ollama.internal/v1",
	}
	for _, raw := range allowed {
		if err := ValidateLocalURL(raw); err != nil {
			t.Fatalf("ValidateLocalURL(%q) = %v, want nil", raw, err)
		}
	}
	rejected := []struct {
		raw  string
		want string
	}{
		{"", "must not be empty"},
		{"ftp://127.0.0.1/v1", "unsupported URL scheme"},
		{"http://user:pass@127.0.0.1/v1", "userinfo"},
		{"http://8.8.8.8/v1", "public address"},
		{"https://[2001:4860:4860::8888]/v1", "public address"},
		{"http://169.254.169.254/latest", "metadata endpoint"},
		{"http://metadata.google.internal/computeMetadata/v1", "metadata endpoint"},
		{"http://[fd00:ec2::254]/latest", "metadata endpoint"},
		{"http://0.0.0.0:11434/v1", "unspecified or multicast"},
		{"http://224.0.0.1/v1", "unspecified or multicast"},
	}
	for _, tc := range rejected {
		err := ValidateLocalURL(tc.raw)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("ValidateLocalURL(%q) err = %v, want containing %q", tc.raw, err, tc.want)
		}
	}
}

func TestLocalOnlyClientAllowsLoopbackAndBlocksPublic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	client := NewLocalOnlyClient(2 * time.Second)
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("loopback request failed: %v", err)
	}
	resp.Body.Close()

	// Literal public or metadata destinations are rejected before dialing.
	for _, raw := range []string{"http://93.184.216.34/", "http://169.254.169.254/latest/meta-data"} {
		_, err := client.Get(raw)
		if err == nil || !strings.Contains(err.Error(), "air-gapped") {
			t.Fatalf("air-gapped GET %s err = %v, want blocked error", raw, err)
		}
	}

	// Redirects to public destinations are rejected.
	publicRedirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://93.184.216.34/", http.StatusFound)
	}))
	defer publicRedirect.Close()
	if _, err := client.Get(publicRedirect.URL); err == nil || !strings.Contains(err.Error(), "redirect target rejected") {
		t.Fatalf("public redirect err = %v, want redirect target rejected", err)
	}

	// A hostname resolving to a public address is rejected at dial time.
	originalLookup := lookupIPAddr
	lookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		if host == "mixed.local.test" || host == "public.local.test" {
			return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}, {IP: net.ParseIP("93.184.216.34")}}, nil
		}
		return originalLookup(ctx, host)
	}
	defer func() { lookupIPAddr = originalLookup }()
	if _, err := client.Get("http://public.local.test:8080/"); err == nil || !strings.Contains(err.Error(), "air-gapped") {
		t.Fatalf("public DNS resolution err = %v, want blocked", err)
	}
}
