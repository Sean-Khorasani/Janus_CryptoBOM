package httpapi

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/ws"
)

func TestSPAHandler(t *testing.T) {
	const (
		indexBody = "<html>Janus UI</html>"
		assetBody = "console.log('janus');"
	)

	uiDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(uiDir, "index.html"), []byte(indexBody), 0o600); err != nil {
		t.Fatalf("write index: %v", err)
	}
	assetsDir := filepath.Join(uiDir, "assets")
	if err := os.Mkdir(assetsDir, 0o700); err != nil {
		t.Fatalf("create assets directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(assetsDir, "app.js"), []byte(assetBody), 0o600); err != nil {
		t.Fatalf("write asset: %v", err)
	}

	tests := []struct {
		name       string
		root       string
		method     string
		path       string
		wantStatus int
		wantBody   string
	}{
		{
			name:       "missing UI directory returns 404",
			root:       filepath.Join(t.TempDir(), "missing"),
			method:     http.MethodGet,
			path:       "/",
			wantStatus: http.StatusNotFound,
		},
		{
			name:       "root serves index",
			root:       uiDir,
			method:     http.MethodGet,
			path:       "/",
			wantStatus: http.StatusOK,
			wantBody:   indexBody,
		},
		{
			name:       "existing asset is served",
			root:       uiDir,
			method:     http.MethodGet,
			path:       "/assets/app.js",
			wantStatus: http.StatusOK,
			wantBody:   assetBody,
		},
		{
			name:       "unknown SPA route falls back to index",
			root:       uiDir,
			method:     http.MethodGet,
			path:       "/findings/critical",
			wantStatus: http.StatusOK,
			wantBody:   indexBody,
		},
		{
			name:       "non-GET returns 404",
			root:       uiDir,
			method:     http.MethodPost,
			path:       "/",
			wantStatus: http.StatusNotFound,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.path, nil)
			rec := httptest.NewRecorder()

			spaHandler(tt.root).ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if tt.wantBody != "" && rec.Body.String() != tt.wantBody {
				t.Fatalf("body = %q, want %q", rec.Body.String(), tt.wantBody)
			}
		})
	}
}

func TestSPAHandlerRejectsTraversal(t *testing.T) {
	uiDir := t.TempDir()
	outside := filepath.Join(filepath.Dir(uiDir), "secret.txt")
	if err := os.WriteFile(outside, []byte("do-not-serve"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(outside) })
	if err := os.WriteFile(filepath.Join(uiDir, "index.html"), []byte("index"), 0o600); err != nil {
		t.Fatalf("write index: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/../secret.txt", nil)
	rec := httptest.NewRecorder()
	spaHandler(uiDir).ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), "do-not-serve") {
		t.Fatalf("traversal leaked file outside UI root: %q", rec.Body.String())
	}
	if rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest {
		t.Fatalf("traversal status = %d, want 200 SPA fallback or 400 rejection", rec.Code)
	}

	req = httptest.NewRequest(http.MethodHead, "/", nil)
	rec = httptest.NewRecorder()
	spaHandler(uiDir).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("HEAD status = %d, want 200", rec.Code)
	}
}

func TestNewServesUIWithoutShadowingAPI(t *testing.T) {
	uiDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(uiDir, "index.html"), []byte("<html>Janus UI</html>"), 0o600); err != nil {
		t.Fatalf("write index: %v", err)
	}
	if err := os.Mkdir(filepath.Join(uiDir, "assets"), 0o700); err != nil {
		t.Fatalf("mkdir assets: %v", err)
	}
	if err := os.WriteFile(filepath.Join(uiDir, "assets", "app.js"), []byte("console.log('janus')"), 0o600); err != nil {
		t.Fatalf("write asset: %v", err)
	}

	cfg := config.Config{
		UIDir:              uiDir,
		DisableAuth:        false,
		APIRateLimitPerMin: 0,
		LLM:                config.LLMConfig{CapabilityMode: "disabled"},
	}
	h, _ := New(&handlerMockStore{}, nil, nil, []byte("0123456789abcdef"), false, ws.New(), cfg)

	cases := []struct {
		name     string
		method   string
		path     string
		wantCode int
		wantBody string
	}{
		{"root serves index without auth", http.MethodGet, "/", http.StatusOK, "<html>Janus UI</html>"},
		{"asset served without auth", http.MethodGet, "/assets/app.js", http.StatusOK, "console.log('janus')"},
		{"spa route falls back without auth", http.MethodGet, "/findings/critical", http.StatusOK, "<html>Janus UI</html>"},
		{"api health works", http.MethodGet, "/api/health", http.StatusOK, "connected"},
		{"protected api still requires auth", http.MethodGet, "/api/overview", http.StatusUnauthorized, ""},
		{"unknown api is not index", http.MethodGet, "/api/does-not-exist", http.StatusUnauthorized, ""},
		{"unknown metrics is not index", http.MethodGet, "/metrics/extra", http.StatusUnauthorized, ""},
		{"post to spa is 404", http.MethodPost, "/", http.StatusNotFound, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				body, _ := io.ReadAll(rec.Result().Body)
				t.Fatalf("status = %d, want %d (body %q)", rec.Code, tc.wantCode, string(body))
			}
			if tc.wantBody != "" && !strings.Contains(rec.Body.String(), tc.wantBody) {
				t.Fatalf("body = %q, want substring %q", rec.Body.String(), tc.wantBody)
			}
		})
	}
}
