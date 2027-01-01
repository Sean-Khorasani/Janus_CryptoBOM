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

func TestAdminPKIVenafiConfig(t *testing.T) {
	st := newPKIMockStore()
	api := &API{
		store:   st,
		revoked: newRevocationCache(),
		cfg:     config.Config{CommandSigningKey: []byte("pki-venafi-config-signing-key-0123456789")},
	}
	token := strings.Join([]string{"venafi", "api", "key", "123"}, "-")

	w := httptest.NewRecorder()
	api.adminPKI(w, iamCtxRequest(http.MethodGet, "/api/admin/pki", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"configured":false`) {
		t.Fatalf("initial PKI GET = %d %s", w.Code, w.Body.String())
	}
	for _, bad := range []string{
		`not-json`,
		`{"provider":"keyfactor","base_url":"https://api.venafi.cloud","token":"x"}`,
		`{"provider":"venafi","base_url":"ftp://api.venafi.cloud","token":"x"}`,
		`{"provider":"venafi","base_url":"http://api.venafi.cloud","token":"x"}`,
		`{"provider":"venafi","base_url":"https://api.venafi.cloud?x=1","token":"x"}`,
		`{"provider":"venafi","token":"bad\nline"}`,
		`{"provider":"venafi"}`,
	} {
		w = httptest.NewRecorder()
		api.adminPKI(w, iamCtxRequest(http.MethodPut, "/api/admin/pki", bad, "root", "admin", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad Venafi PKI config %q = %d %s", bad, w.Code, w.Body.String())
		}
	}
	w = httptest.NewRecorder()
	api.adminPKI(w, iamCtxRequest(http.MethodPut, "/api/admin/pki",
		fmt.Sprintf(`{"provider":"venafi","token":"%s"}`, token), "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("save Venafi PKI config = %d %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, `"configured":true`) || !strings.Contains(body, `"provider":"venafi"`) ||
		!strings.Contains(body, `"base_url":"https://api.venafi.cloud"`) || !strings.Contains(body, `"token_configured":true`) {
		t.Fatalf("saved Venafi PKI view = %s", body)
	}
	if strings.Contains(body, token) || strings.Contains(body, "ciphertext") {
		t.Fatalf("Venafi PKI config response leaked token material: %s", body)
	}
	stored := st.configs["tenant-a"]
	if stored == nil || stored.Provider != "venafi" || stored.Mount != "" || stored.Role != "" ||
		!strings.HasPrefix(stored.TokenCiphertext, "v1:") || stored.TokenCiphertext == token {
		t.Fatalf("stored Venafi PKI config = %+v", stored)
	}
	lastAudit := st.audit[len(st.audit)-1]
	if lastAudit.Action != "PKI_CONFIG_UPDATE" || !strings.Contains(lastAudit.Details, "provider=venafi") ||
		!strings.Contains(lastAudit.Details, "token_configured=true") || strings.Contains(lastAudit.Details, token) {
		t.Fatalf("Venafi PKI config audit = %+v", lastAudit)
	}
	// Blank token preserves existing ciphertext for the same provider.
	oldCipher := stored.TokenCiphertext
	w = httptest.NewRecorder()
	api.adminPKI(w, iamCtxRequest(http.MethodPut, "/api/admin/pki", `{"provider":"venafi","token":""}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || st.configs["tenant-a"].TokenCiphertext != oldCipher {
		t.Fatalf("preserve Venafi token PUT = %d %s cipher=%q", w.Code, w.Body.String(), st.configs["tenant-a"].TokenCiphertext)
	}
	// Switching providers requires credentials for the new provider.
	w = httptest.NewRecorder()
	api.adminPKI(w, iamCtxRequest(http.MethodPut, "/api/admin/pki",
		`{"provider":"vault","base_url":"https://vault.example:8200","role":"web"}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "token is required") {
		t.Fatalf("provider switch without vault token = %d %s", w.Code, w.Body.String())
	}
	// Clear token removes credential; explicit Vault switch saves normalized vault fields.
	w = httptest.NewRecorder()
	api.adminPKI(w, iamCtxRequest(http.MethodPut, "/api/admin/pki", `{"provider":"venafi","clear_token":true}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"token_configured":false`) ||
		st.configs["tenant-a"].TokenCiphertext != "" {
		t.Fatalf("clear Venafi token = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminPKI(w, iamCtxRequest(http.MethodPut, "/api/admin/pki",
		fmt.Sprintf(`{"provider":"vault","base_url":"https://vault.example:8200","role":"web","token":"%s"}`, token),
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"provider":"vault"`) ||
		!strings.Contains(w.Body.String(), `"mount":"pki"`) || !strings.Contains(w.Body.String(), `"role":"web"`) {
		t.Fatalf("switch to Vault PKI = %d %s", w.Code, w.Body.String())
	}
}

func TestVenafiPKIInventorySyncAndList(t *testing.T) {
	st := newPKIMockStore()
	api := &API{
		store:   st,
		revoked: newRevocationCache(),
		cfg:     config.Config{CommandSigningKey: []byte("pki-venafi-sync-signing-key-0123456789")},
	}
	token := strings.Join([]string{"venafi", "sync", "token", "123"}, "-")
	w := httptest.NewRecorder()
	api.adminPKISync(w, iamCtxRequest(http.MethodPost, "/api/admin/pki/sync", `{}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "not configured") {
		t.Fatalf("unconfigured Venafi sync = %d %s", w.Code, w.Body.String())
	}

	mode := "ok"
	requestAuth := ""
	requestPath := ""
	requestLimit := ""
	requestCount := 0
	venafi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount++
		requestAuth = r.Header.Get("tppl-api-key")
		requestPath = r.URL.Path
		requestLimit = r.URL.Query().Get("limit")
		if requestAuth != token {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path != "/outagedetection/v1/certificates" {
			http.NotFound(w, r)
			return
		}
		if mode == "list_error" {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"boom"}`))
			return
		}
		if mode == "invalid_list" {
			_, _ = w.Write([]byte(`not-json`))
			return
		}
		certs := []map[string]any{
			{
				"id": "id-1", "subjectCN": []string{"edge.example", "www.edge.example"},
				"subjectDN": "CN=edge.example", "issuerDN": "CN=Venafi Test CA",
				"validityStart": "2027-01-01T00:00:00.000+0000", "validityEnd": "2028-01-01T00:00:00.000+0000",
				"serialNumber": "AA11", "fingerprint": "FP1", "certificateStatus": "ACTIVE",
			},
			{
				"id": "id-2", "certificateName": "legacy.example", "subjectCN": []string{},
				"issuerCN":      []string{"Venafi Test CA 2"},
				"validityStart": "2026-01-01T00:00:00Z", "validityEnd": "2027-01-02T00:00:00Z",
				"serialNumber": "BB22", "fingerprint": "FP2", "certificateStatus": "RETIRED",
				"modificationDate": "2026-12-31T00:00:00Z",
			},
		}
		if mode == "invalid_time" {
			certs[0]["validityEnd"] = "not-a-date"
		}
		if mode == "missing_serial" {
			certs[0]["serialNumber"] = ""
			certs[0]["id"] = ""
			certs[0]["fingerprint"] = ""
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"count": 2, "certificates": certs})
	}))
	defer venafi.Close()
	api.pkiClient = venafi.Client()
	w = httptest.NewRecorder()
	api.adminPKI(w, iamCtxRequest(http.MethodPut, "/api/admin/pki",
		fmt.Sprintf(`{"provider":"venafi","base_url":"%s","token":"%s"}`, venafi.URL, token),
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("save Venafi PKI config = %d %s", w.Code, w.Body.String())
	}

	// Full sync maps metadata, status/revocation and metadata-only PEM.
	w = httptest.NewRecorder()
	api.adminPKISync(w, iamCtxRequest(http.MethodPost, "/api/admin/pki/sync", `{}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("Venafi inventory sync = %d %s", w.Code, w.Body.String())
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
	if syncResp.Status != "synced" || syncResp.Provider != "venafi" || syncResp.Count != 2 || syncResp.TotalKeys != 2 || syncResp.Truncated {
		t.Fatalf("Venafi sync response = %+v", syncResp)
	}
	if requestAuth != token || requestPath != "/outagedetection/v1/certificates" || requestLimit != "200" || requestCount < 1 {
		t.Fatalf("Venafi request auth=%q path=%q limit=%q count=%d", requestAuth, requestPath, requestLimit, requestCount)
	}
	certs := st.certs["tenant-a"]
	if len(certs) != 2 || certs[0].SerialNumber != "AA11" || certs[1].SerialNumber != "BB22" {
		t.Fatalf("stored Venafi certificates = %+v", certs)
	}
	first, second := certs[0], certs[1]
	if first.Provider != "venafi" || first.CommonName != "edge.example" || first.Subject != "CN=edge.example" ||
		first.Issuer != "CN=Venafi Test CA" || first.NotBefore == nil || first.NotBefore.UTC().Format(time.RFC3339) != "2027-01-01T00:00:00Z" ||
		first.NotAfter == nil || first.NotAfter.UTC().Format(time.RFC3339) != "2028-01-01T00:00:00Z" ||
		first.RevokedAt != nil || first.CertificatePEM != "" {
		t.Fatalf("first Venafi certificate = %+v", first)
	}
	if second.Provider != "venafi" || second.CommonName != "legacy.example" || second.Subject != "CN=legacy.example" ||
		second.Issuer != "CN=Venafi Test CA 2" || second.RevokedAt == nil ||
		second.RevokedAt.UTC().Format(time.RFC3339) != "2026-12-31T00:00:00Z" {
		t.Fatalf("second Venafi certificate = %+v", second)
	}
	cfgNow := st.configs["tenant-a"]
	if cfgNow.LastInventoryStatus != "synced" || cfgNow.LastInventoryCount != 2 || cfgNow.LastInventorySyncedAt == nil {
		t.Fatalf("Venafi inventory config metadata = %+v", cfgNow)
	}
	lastAudit := st.audit[len(st.audit)-1]
	if lastAudit.Action != "PKI_INVENTORY_SYNC" || !strings.Contains(lastAudit.Details, "success=true") ||
		!strings.Contains(lastAudit.Details, "provider=venafi") || !strings.Contains(lastAudit.Details, "count=2") ||
		strings.Contains(lastAudit.Details, token) {
		t.Fatalf("Venafi inventory sync audit = %+v", lastAudit)
	}
	// List endpoint is tenant-scoped and shows provider.
	w = httptest.NewRecorder()
	api.listPKICertificates(w, iamCtxRequest(http.MethodGet, "/api/pki/certificates", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "2" ||
		!strings.Contains(w.Body.String(), `"provider":"venafi"`) || !strings.Contains(w.Body.String(), `"serial_number":"BB22"`) {
		t.Fatalf("list Venafi certificates = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	w = httptest.NewRecorder()
	api.listPKICertificates(w, iamCtxRequest(http.MethodGet, "/api/pki/certificates", "", "viewer", "viewer", "tenant-b"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "0" {
		t.Fatalf("tenant-b Venafi certificates = %d %q", w.Code, w.Header().Get("X-Total-Count"))
	}
	// Limit truncates and replaces cached inventory.
	w = httptest.NewRecorder()
	api.adminPKISync(w, iamCtxRequest(http.MethodPost, "/api/admin/pki/sync", `{"limit":1}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"count":1`) ||
		!strings.Contains(w.Body.String(), `"total_keys":2`) || !strings.Contains(w.Body.String(), `"truncated":true`) {
		t.Fatalf("limited Venafi sync = %d %s", w.Code, w.Body.String())
	}
	if requestLimit != "1" || len(st.certs["tenant-a"]) != 1 || st.certs["tenant-a"][0].SerialNumber != "AA11" {
		t.Fatalf("Venafi limited limit=%q certs=%+v", requestLimit, st.certs["tenant-a"])
	}
	for _, bad := range []string{`not-json`, `{"limit":501}`, `{"limit":-1}`} {
		w = httptest.NewRecorder()
		api.adminPKISync(w, iamCtxRequest(http.MethodPost, "/api/admin/pki/sync", bad, "root", "admin", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad Venafi sync body %q = %d %s", bad, w.Code, w.Body.String())
		}
	}

	// Failure modes record error metadata/audit and preserve cached certificates.
	for _, tc := range []struct {
		mode string
		want string
	}{
		{"list_error", "HTTP 500 listing certificates"},
		{"invalid_list", "invalid Venafi certificate list response"},
		{"invalid_time", "invalid Venafi certificate timestamp for AA11"},
		{"missing_serial", "invalid Venafi certificate record"},
	} {
		mode = tc.mode
		w = httptest.NewRecorder()
		api.adminPKISync(w, iamCtxRequest(http.MethodPost, "/api/admin/pki/sync", `{}`, "root", "admin", "tenant-a"))
		if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), tc.want) {
			t.Fatalf("Venafi sync %s = %d %s, want 502 containing %q", tc.mode, w.Code, w.Body.String(), tc.want)
		}
		cfgNow = st.configs["tenant-a"]
		if cfgNow.LastInventoryStatus != "error" || !strings.Contains(cfgNow.LastInventoryError, tc.want) || cfgNow.LastInventoryCount != 0 {
			t.Fatalf("Venafi failure metadata %s = %+v", tc.mode, cfgNow)
		}
		lastAudit = st.audit[len(st.audit)-1]
		if lastAudit.Action != "PKI_INVENTORY_SYNC" || !strings.Contains(lastAudit.Details, "success=false") ||
			!strings.Contains(lastAudit.Details, tc.want) {
			t.Fatalf("Venafi failure audit %s = %+v", tc.mode, lastAudit)
		}
		if len(st.certs["tenant-a"]) != 1 {
			t.Fatalf("failed Venafi sync wiped certificates: %+v", st.certs["tenant-a"])
		}
	}
	mode = "ok"

	// Missing/undecryptable token fails closed.
	goodCipher := st.configs["tenant-a"].TokenCiphertext
	st.configs["tenant-a"].TokenCiphertext = "v1:not-valid-ciphertext"
	w = httptest.NewRecorder()
	api.adminPKISync(w, iamCtxRequest(http.MethodPost, "/api/admin/pki/sync", `{}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "could not be decrypted") {
		t.Fatalf("corrupt Venafi token sync = %d %s", w.Code, w.Body.String())
	}
	st.configs["tenant-a"].TokenCiphertext = ""
	w = httptest.NewRecorder()
	api.adminPKISync(w, iamCtxRequest(http.MethodPost, "/api/admin/pki/sync", `{}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "missing") {
		t.Fatalf("missing Venafi token sync = %d %s", w.Code, w.Body.String())
	}
	st.configs["tenant-a"].TokenCiphertext = goodCipher

	// Venafi configuration rejects CSR issuance; Vault is required.
	csrPEM, _ := makeTestCSR(t)
	issueBody, _ := json.Marshal(map[string]string{"csr_pem": csrPEM})
	w = httptest.NewRecorder()
	api.issueCertificate(w, iamCtxRequest(http.MethodPost, "/api/certificates/issue", string(issueBody), "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "only supported for Vault") {
		t.Fatalf("issue with Venafi config = %d %s", w.Code, w.Body.String())
	}
	// Tenant isolation and method gates.
	w = httptest.NewRecorder()
	api.adminPKISync(w, iamCtxRequest(http.MethodPost, "/api/admin/pki/sync", `{}`, "root-b", "admin", "tenant-b"))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("tenant-b Venafi sync = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminPKISync(w, iamCtxRequest(http.MethodGet, "/api/admin/pki/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET PKI sync = %d", w.Code)
	}
}
