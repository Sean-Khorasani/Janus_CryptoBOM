package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/config"
)

func TestPKICertificateInventorySyncAndList(t *testing.T) {
	csr1, parsed1 := makeTestCSR(t)
	_ = csr1
	certPEM1, _ := makeTestCAAndCert(t, parsed1, false)
	csr2, parsed2 := makeTestCSR(t)
	_ = csr2
	certPEM2, _ := makeTestCAAndCert(t, parsed2, false)
	st := newPKIMockStore()
	api := &API{
		store:   st,
		revoked: newRevocationCache(),
		cfg:     config.Config{CommandSigningKey: []byte("pki-inventory-signing-key-0123456789")},
	}
	vaultToken := strings.Join([]string{"hvs", "inventory", "token", "123"}, "-")

	// Unconfigured tenants cannot sync.
	w := httptest.NewRecorder()
	api.adminPKISync(w, iamCtxRequest(http.MethodPost, "/api/admin/pki/sync", `{}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "not configured") {
		t.Fatalf("unconfigured inventory sync = %d %s", w.Code, w.Body.String())
	}

	mode := "ok"
	requests := []string{}
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.URL.Path)
		if r.Header.Get("X-Vault-Token") != vaultToken || r.Header.Get("X-Vault-Namespace") != "team-a" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/v1/pki_int/certs":
			if r.URL.Query().Get("list") != "true" || mode == "list_error" {
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{"list failed"}})
				return
			}
			if mode == "invalid_list" {
				_, _ = w.Write([]byte(`not-json`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"keys": []string{"deadbeef", "1a2b3c"}}})
		case "/v1/pki_int/cert/1a2b3c":
			if mode == "cert_error" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if mode == "invalid_cert" {
				_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"certificate": "not-a-pem"}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"certificate": certPEM1, "revocation_time": 0}})
		case "/v1/pki_int/cert/deadbeef":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"certificate": certPEM2, "revocation_time": 1700000000,
				"revocation_time_rfc3339": "2023-11-14T22:13:20Z",
			}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer vault.Close()
	api.pkiClient = vault.Client()
	w = httptest.NewRecorder()
	api.adminPKI(w, iamCtxRequest(http.MethodPut, "/api/admin/pki",
		fmt.Sprintf(`{"provider":"vault","base_url":"%s","mount":"pki_int","role":"web-server","namespace":"team-a","token":"%s"}`, vault.URL, vaultToken),
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("save PKI config = %d %s", w.Code, w.Body.String())
	}

	// Full sync stores sorted certificates with parsed metadata and revocation.
	w = httptest.NewRecorder()
	api.adminPKISync(w, iamCtxRequest(http.MethodPost, "/api/admin/pki/sync", `{}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("inventory sync = %d %s", w.Code, w.Body.String())
	}
	var syncResp struct {
		Status    string `json:"status"`
		Provider  string `json:"provider"`
		Count     int    `json:"count"`
		TotalKeys int    `json:"total_keys"`
		Truncated bool   `json:"truncated"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &syncResp); err != nil {
		t.Fatal(err)
	}
	if syncResp.Status != "synced" || syncResp.Provider != "vault" || syncResp.Count != 2 || syncResp.TotalKeys != 2 || syncResp.Truncated {
		t.Fatalf("inventory sync response = %+v", syncResp)
	}
	if len(st.certs["tenant-a"]) != 2 || st.certs["tenant-a"][0].SerialNumber != "1a2b3c" || st.certs["tenant-a"][1].SerialNumber != "deadbeef" {
		t.Fatalf("stored certificates = %+v", st.certs["tenant-a"])
	}
	first := st.certs["tenant-a"][0]
	if first.CommonName != "edge.example" || first.NotAfter == nil || first.RevokedAt != nil || first.CertificatePEM == "" {
		t.Fatalf("first certificate = %+v", first)
	}
	second := st.certs["tenant-a"][1]
	if second.RevokedAt == nil || !second.RevokedAt.Equal(time.Unix(1700000000, 0).UTC()) {
		t.Fatalf("second certificate revocation = %+v", second)
	}
	cfgNow := st.configs["tenant-a"]
	if cfgNow.LastInventoryStatus != "synced" || cfgNow.LastInventoryCount != 2 || cfgNow.LastInventorySyncedAt == nil {
		t.Fatalf("inventory config metadata = %+v", cfgNow)
	}
	lastAudit := st.audit[len(st.audit)-1]
	if lastAudit.Action != "PKI_INVENTORY_SYNC" || !strings.Contains(lastAudit.Details, "success=true") || !strings.Contains(lastAudit.Details, "count=2") {
		t.Fatalf("inventory sync audit = %+v", lastAudit)
	}
	// Certificate list endpoint is tenant-scoped and readable by viewers.
	w = httptest.NewRecorder()
	api.listPKICertificates(w, iamCtxRequest(http.MethodGet, "/api/pki/certificates", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "2" || !strings.Contains(w.Body.String(), `"serial_number":"deadbeef"`) {
		t.Fatalf("list certificates = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	w = httptest.NewRecorder()
	api.listPKICertificates(w, iamCtxRequest(http.MethodGet, "/api/pki/certificates", "", "viewer", "viewer", "tenant-b"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "0" {
		t.Fatalf("tenant-b certificates = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}

	// Limit truncates the sync and replaces stale certificates.
	w = httptest.NewRecorder()
	api.adminPKISync(w, iamCtxRequest(http.MethodPost, "/api/admin/pki/sync", `{"limit":1}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"count":1`) || !strings.Contains(w.Body.String(), `"truncated":true`) {
		t.Fatalf("limited inventory sync = %d %s", w.Code, w.Body.String())
	}
	if len(st.certs["tenant-a"]) != 1 || st.certs["tenant-a"][0].SerialNumber != "1a2b3c" {
		t.Fatalf("certificates after limited sync = %+v", st.certs["tenant-a"])
	}
	for _, bad := range []string{`not-json`, `{"limit":501}`, `{"limit":-1}`} {
		w = httptest.NewRecorder()
		api.adminPKISync(w, iamCtxRequest(http.MethodPost, "/api/admin/pki/sync", bad, "root", "admin", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad inventory body %q = %d %s", bad, w.Code, w.Body.String())
		}
	}

	// Failures record inventory error status without wiping the last good inventory.
	for _, tc := range []struct {
		mode string
		want string
	}{
		{"list_error", "HTTP 500 listing certificates"},
		{"invalid_list", "invalid Vault certificate list response"},
		{"cert_error", "HTTP 404 fetching certificate 1a2b3c"},
		{"invalid_cert", "non-certificate PEM"},
	} {
		mode = tc.mode
		w = httptest.NewRecorder()
		api.adminPKISync(w, iamCtxRequest(http.MethodPost, "/api/admin/pki/sync", `{}`, "root", "admin", "tenant-a"))
		if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), tc.want) {
			t.Fatalf("inventory sync %s = %d %s, want 502 containing %q", tc.mode, w.Code, w.Body.String(), tc.want)
		}
		if cfgNow = st.configs["tenant-a"]; cfgNow.LastInventoryStatus != "error" || !strings.Contains(cfgNow.LastInventoryError, tc.want) || cfgNow.LastInventoryCount != 0 {
			t.Fatalf("inventory failure metadata %s = %+v", tc.mode, cfgNow)
		}
		lastAudit = st.audit[len(st.audit)-1]
		if lastAudit.Action != "PKI_INVENTORY_SYNC" || !strings.Contains(lastAudit.Details, "success=false") || !strings.Contains(lastAudit.Details, tc.want) {
			t.Fatalf("inventory failure audit %s = %+v", tc.mode, lastAudit)
		}
		if len(st.certs["tenant-a"]) != 1 {
			t.Fatalf("failed inventory sync wiped certificates: %+v", st.certs["tenant-a"])
		}
	}
	mode = "ok"
	// Tenant isolation and method gates.
	w = httptest.NewRecorder()
	api.adminPKISync(w, iamCtxRequest(http.MethodPost, "/api/admin/pki/sync", `{}`, "root-b", "admin", "tenant-b"))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("tenant-b inventory sync = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminPKISync(w, iamCtxRequest(http.MethodGet, "/api/admin/pki/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET inventory sync = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.listPKICertificates(w, iamCtxRequest(http.MethodPost, "/api/pki/certificates", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST certificate list = %d", w.Code)
	}
}
