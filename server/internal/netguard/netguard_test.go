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
