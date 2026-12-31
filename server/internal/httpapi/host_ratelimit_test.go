package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHostRateLimitIsPerHostAndReturnsBackpressure(t *testing.T) {
	reached := 0
	limited := HostRateLimit(2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached++
		w.WriteHeader(http.StatusOK)
	}))
	do := func(host string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/agent/heartbeat?host_uuid="+host, nil)
		limited.ServeHTTP(rr, req)
		return rr
	}
	if rr := do("host-a"); rr.Code != http.StatusOK {
		t.Fatalf("first host-a status = %d", rr.Code)
	}
	if rr := do("host-a"); rr.Code != http.StatusOK {
		t.Fatalf("second host-a status = %d", rr.Code)
	}
	rr := do("host-a")
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("third host-a status=%d retry-after=%q", rr.Code, rr.Header().Get("Retry-After"))
	}
	if rr := do("host-b"); rr.Code != http.StatusOK {
		t.Fatalf("other host should be unaffected, status = %d", rr.Code)
	}
	if reached != 3 {
		t.Fatalf("reached = %d, want 3", reached)
	}
}

func TestHostRateLimitDisabledWhenZero(t *testing.T) {
	called := false
	h := HostRateLimit(0, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/agent/heartbeat?host_uuid=h", nil))
	if rr.Code != http.StatusOK || !called {
		t.Fatalf("status=%d called=%v", rr.Code, called)
	}
}
