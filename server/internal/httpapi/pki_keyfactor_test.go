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

func TestAdminPKIKeyfactorConfig(t *testing.T) {
	st := newPKIMockStore()
	api := &API{
		store:   st,
		revoked: newRevocationCache(),
		cfg:     config.Config{CommandSigningKey: []byte("pki-keyfactor-config-signing-key-0123456789")},
	}
	token := strings.Join([]string{"keyfactor", "password", "123"}, "-")

	w := httptest.NewRecorder()
	api.adminPKI(w, iamCtxRequest(http.MethodGet, "/api/admin/pki", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"configured":false`) {
		t.Fatalf("initial PKI GET = %d %s", w.Code, w.Body.String())
	}
	for _, bad := range []string{
		`not-json`,
		`{"provider":"unknown","base_url":"https://keyfactor.example.com","token":"x"}`,
		`{"provider":"keyfactor","token":"x"}`,
		`{"provider":"keyfactor","base_url":"ftp://keyfactor.example.com","token":"x"}`,
		`{"provider":"keyfactor","base_url":"http://keyfactor.example.com","token":"x"}`,
		`{"provider":"keyfactor","base_url":"https://keyfactor.example.com?x=1","token":"x"}`,
		`{"provider":"keyfactor","base_url":"https://keyfactor.example.com","username":"bad\nuser","token":"x"}`,
		`{"provider":"keyfactor","base_url":"https://keyfactor.example.com","token":"bad\nline"}`,
		`{"provider":"keyfactor","base_url":"https://keyfactor.example.com"}`,
	} {
		w = httptest.NewRecorder()
		api.adminPKI(w, iamCtxRequest(http.MethodPut, "/api/admin/pki", bad, "root", "admin", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad Keyfactor PKI config %q = %d %s", bad, w.Code, w.Body.String())
		}
	}
	putBody := fmt.Sprintf(`{"provider":"keyfactor","base_url":"https://keyfactor.example.com","username":"svc-janus","token":"%s"}`, token)
	w = httptest.NewRecorder()
	api.adminPKI(w, iamCtxRequest(http.MethodPut, "/api/admin/pki", putBody, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("save Keyfactor PKI config = %d %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, `"configured":true`) || !strings.Contains(body, `"provider":"keyfactor"`) ||
		!strings.Contains(body, `"base_url":"https://keyfactor.example.com"`) ||
		!strings.Contains(body, `"username":"svc-janus"`) || !strings.Contains(body, `"token_configured":true`) {
		t.Fatalf("saved Keyfactor PKI view = %s", body)
	}
	if strings.Contains(body, token) || strings.Contains(body, "ciphertext") {
		t.Fatalf("Keyfactor PKI config response leaked token material: %s", body)
	}
	stored := st.configs["tenant-a"]
	if stored == nil || stored.Provider != "keyfactor" || stored.Username != "svc-janus" ||
		stored.Mount != "" || stored.Role != "" || stored.Namespace != "" ||
		!strings.HasPrefix(stored.TokenCiphertext, "v1:") || stored.TokenCiphertext == token {
		t.Fatalf("stored Keyfactor PKI config = %+v", stored)
	}
	lastAudit := st.audit[len(st.audit)-1]
	if lastAudit.Action != "PKI_CONFIG_UPDATE" || !strings.Contains(lastAudit.Details, "provider=keyfactor") ||
		!strings.Contains(lastAudit.Details, "username_configured=true") ||
		!strings.Contains(lastAudit.Details, "token_configured=true") || strings.Contains(lastAudit.Details, token) {
		t.Fatalf("Keyfactor PKI config audit = %+v", lastAudit)
	}
	// Blank username/token preserve stored values for the same provider.
	oldCipher := stored.TokenCiphertext
	w = httptest.NewRecorder()
	api.adminPKI(w, iamCtxRequest(http.MethodPut, "/api/admin/pki",
		`{"provider":"keyfactor","base_url":"https://keyfactor.example.com","username":"","token":""}`,
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || st.configs["tenant-a"].TokenCiphertext != oldCipher ||
		st.configs["tenant-a"].Username != "svc-janus" {
		t.Fatalf("preserve Keyfactor credentials PUT = %d %s stored=%+v", w.Code, w.Body.String(), st.configs["tenant-a"])
	}
	// Clear username while preserving token.
	w = httptest.NewRecorder()
	api.adminPKI(w, iamCtxRequest(http.MethodPut, "/api/admin/pki",
		`{"provider":"keyfactor","base_url":"https://keyfactor.example.com","clear_username":true}`,
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || st.configs["tenant-a"].Username != "" ||
		st.configs["tenant-a"].TokenCiphertext != oldCipher {
		t.Fatalf("clear Keyfactor username = %d %s stored=%+v", w.Code, w.Body.String(), st.configs["tenant-a"])
	}
	// Provider switch requires a token; clear token removes credential.
	w = httptest.NewRecorder()
	api.adminPKI(w, iamCtxRequest(http.MethodPut, "/api/admin/pki",
		`{"provider":"venafi","base_url":"https://api.venafi.cloud"}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "token is required") {
		t.Fatalf("provider switch without token = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminPKI(w, iamCtxRequest(http.MethodPut, "/api/admin/pki",
		`{"provider":"keyfactor","base_url":"https://keyfactor.example.com","clear_token":true}`,
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"token_configured":false`) ||
		st.configs["tenant-a"].TokenCiphertext != "" {
		t.Fatalf("clear Keyfactor token = %d %s", w.Code, w.Body.String())
	}
}

func TestKeyfactorPKIInventorySyncAndList(t *testing.T) {
	st := newPKIMockStore()
	api := &API{
		store:   st,
		revoked: newRevocationCache(),
		cfg:     config.Config{CommandSigningKey: []byte("pki-keyfactor-sync-signing-key-0123456789")},
	}
	username := "svc-janus"
	password := strings.Join([]string{"keyfactor", "sync", "password", "123"}, "-")
	w := httptest.NewRecorder()
	api.adminPKISync(w, iamCtxRequest(http.MethodPost, "/api/admin/pki/sync", `{}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "not configured") {
		t.Fatalf("unconfigured Keyfactor sync = %d %s", w.Code, w.Body.String())
	}

	mode := "ok"
	requests := 0
	requestPath := ""
	requestQuery := ""
	lastAuth := ""
	lastUser, lastPass, basicOK := "", "", false
	requestedWith := ""
	keyfactor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		requestPath = r.URL.Path
		requestQuery = r.URL.RawQuery
		lastAuth = r.Header.Get("Authorization")
		requestedWith = r.Header.Get("x-keyfactor-requested-with")
		lastUser, lastPass, basicOK = r.BasicAuth()
		if requestedWith != "APIClient" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/KeyfactorAPI/Certificates" {
			http.NotFound(w, r)
			return
		}
		if mode == "list_error" {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"Message":"boom"}`))
			return
		}
		if mode == "invalid_list" {
			_, _ = w.Write([]byte(`not-json`))
			return
		}
		records := []map[string]any{
			{
				"Id": 101, "IssuedCN": "edge.example", "IssuedDN": "CN=edge.example,O=Acme",
				"IssuerDN": "CN=Keyfactor Test CA", "NotBefore": "2027-01-01T00:00:00Z",
				"NotAfter": "2028-01-01T00:00:00.000Z", "SerialNumber": "K1AA",
				"Thumbprint": "TP1", "CertState": 1, "CertStateString": "Active",
				"KeyAlgorithm": "RSA", "KeySizeInBits": 2048,
			},
			{
				"Id": 102, "IssuedCN": "old.example", "IssuedDN": "CN=old.example",
				"IssuerDN": "", "CertificateAuthorityName": "Keyfactor Test CA 2",
				"NotBefore": "2026-01-01T00:00:00Z", "NotAfter": "2027-01-02T00:00:00Z",
				"SerialNumber": "K2BB", "Thumbprint": "TP2", "CertState": 2,
				"CertStateString": "Revoked", "RevocationDate": "2026-12-31T00:00:00Z",
			},
			{
				"Id": 103, "IssuedCN": "thumb.example", "IssuedDN": "CN=thumb.example",
				"IssuerDN": "CN=Keyfactor Test CA", "NotBefore": "2027-02-01T00:00:00Z",
				"NotAfter": "2028-02-01T00:00:00Z", "SerialNumber": "", "Thumbprint": "TP3",
				"CertState": 1, "CertStateString": "Active",
			},
		}
		if mode == "invalid_time" {
			records[0]["NotAfter"] = "not-a-date"
		}
		if mode == "missing_serial" {
			records[0]["Id"] = 0
			records[0]["SerialNumber"] = ""
			records[0]["Thumbprint"] = ""
		}
		_ = json.NewEncoder(w).Encode(records)
	}))
	defer keyfactor.Close()
	api.pkiClient = keyfactor.Client()
	w = httptest.NewRecorder()
	api.adminPKI(w, iamCtxRequest(http.MethodPut, "/api/admin/pki",
		fmt.Sprintf(`{"provider":"keyfactor","base_url":"%s","username":"%s","token":"%s"}`, keyfactor.URL, username, password),
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("save Keyfactor PKI config = %d %s", w.Code, w.Body.String())
	}

	// Full sync maps records, revoked metadata and serial fallback.
	w = httptest.NewRecorder()
	api.adminPKISync(w, iamCtxRequest(http.MethodPost, "/api/admin/pki/sync", `{}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("Keyfactor inventory sync = %d %s", w.Code, w.Body.String())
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
	if syncResp.Status != "synced" || syncResp.Provider != "keyfactor" || syncResp.Count != 3 ||
		syncResp.TotalKeys != 3 || syncResp.Truncated {
		t.Fatalf("Keyfactor sync response = %+v", syncResp)
	}
	if requests != 1 || requestPath != "/KeyfactorAPI/Certificates" || requestedWith != "APIClient" ||
		!basicOK || lastUser != username || lastPass != password {
		t.Fatalf("Keyfactor request count=%d path=%q requestedWith=%q basic=%t user=%q", requests, requestPath, requestedWith, basicOK, lastUser)
	}
	if !strings.Contains(requestQuery, "PageReturned=1") || !strings.Contains(requestQuery, "ReturnLimit=200") ||
		!strings.Contains(requestQuery, "includeRevoked=true") || !strings.Contains(requestQuery, "includeExpired=true") ||
		!strings.Contains(requestQuery, "includeLocations=false") || !strings.Contains(requestQuery, "includeMetadata=false") {
		t.Fatalf("Keyfactor request query = %q", requestQuery)
	}
	certs := st.certs["tenant-a"]
	if len(certs) != 3 || certs[0].SerialNumber != "K1AA" || certs[1].SerialNumber != "K2BB" || certs[2].SerialNumber != "TP3" {
		t.Fatalf("stored Keyfactor certificates = %+v", certs)
	}
	first, second, third := certs[0], certs[1], certs[2]
	if first.Provider != "keyfactor" || first.CommonName != "edge.example" ||
		first.Subject != "CN=edge.example,O=Acme" || first.Issuer != "CN=Keyfactor Test CA" ||
		first.NotBefore == nil || first.NotBefore.UTC().Format(time.RFC3339) != "2027-01-01T00:00:00Z" ||
		first.NotAfter == nil || first.NotAfter.UTC().Format(time.RFC3339) != "2028-01-01T00:00:00Z" ||
		first.RevokedAt != nil || first.CertificatePEM != "" {
		t.Fatalf("first Keyfactor certificate = %+v", first)
	}
	if second.Provider != "keyfactor" || second.Issuer != "CN=Keyfactor Test CA 2" ||
		second.RevokedAt == nil || second.RevokedAt.UTC().Format(time.RFC3339) != "2026-12-31T00:00:00Z" {
		t.Fatalf("second Keyfactor certificate = %+v", second)
	}
	if third.Provider != "keyfactor" || third.SerialNumber != "TP3" || third.CommonName != "thumb.example" {
		t.Fatalf("third Keyfactor certificate = %+v", third)
	}
	cfgNow := st.configs["tenant-a"]
	if cfgNow.LastInventoryStatus != "synced" || cfgNow.LastInventoryCount != 3 || cfgNow.LastInventorySyncedAt == nil {
		t.Fatalf("Keyfactor inventory config metadata = %+v", cfgNow)
	}
	lastAudit := st.audit[len(st.audit)-1]
	if lastAudit.Action != "PKI_INVENTORY_SYNC" || !strings.Contains(lastAudit.Details, "success=true") ||
		!strings.Contains(lastAudit.Details, "provider=keyfactor") || !strings.Contains(lastAudit.Details, "count=3") ||
		strings.Contains(lastAudit.Details, password) {
		t.Fatalf("Keyfactor inventory sync audit = %+v", lastAudit)
	}
	// List endpoint is tenant-scoped and shows provider.
	w = httptest.NewRecorder()
	api.listPKICertificates(w, iamCtxRequest(http.MethodGet, "/api/pki/certificates", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "3" ||
		!strings.Contains(w.Body.String(), `"provider":"keyfactor"`) || !strings.Contains(w.Body.String(), `"serial_number":"K1AA"`) {
		t.Fatalf("list Keyfactor certificates = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	w = httptest.NewRecorder()
	api.listPKICertificates(w, iamCtxRequest(http.MethodGet, "/api/pki/certificates", "", "viewer", "viewer", "tenant-b"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "0" {
		t.Fatalf("tenant-b Keyfactor certificates = %d %q", w.Code, w.Header().Get("X-Total-Count"))
	}
	// Limit truncates and replaces cached inventory.
	w = httptest.NewRecorder()
	api.adminPKISync(w, iamCtxRequest(http.MethodPost, "/api/admin/pki/sync", `{"limit":2}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"count":2`) ||
		!strings.Contains(w.Body.String(), `"total_keys":3`) || !strings.Contains(w.Body.String(), `"truncated":true`) {
		t.Fatalf("limited Keyfactor sync = %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(requestQuery, "ReturnLimit=2") || len(st.certs["tenant-a"]) != 2 ||
		st.certs["tenant-a"][0].SerialNumber != "K1AA" || st.certs["tenant-a"][1].SerialNumber != "K2BB" {
		t.Fatalf("Keyfactor limited query=%q certs=%+v", requestQuery, st.certs["tenant-a"])
	}
	for _, bad := range []string{`not-json`, `{"limit":501}`, `{"limit":-1}`} {
		w = httptest.NewRecorder()
		api.adminPKISync(w, iamCtxRequest(http.MethodPost, "/api/admin/pki/sync", bad, "root", "admin", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad Keyfactor sync body %q = %d %s", bad, w.Code, w.Body.String())
		}
	}

	// Failure modes record error metadata/audit and preserve cached certificates.
	for _, tc := range []struct {
		mode string
		want string
	}{
		{"list_error", "HTTP 500 listing certificates"},
		{"invalid_list", "invalid Keyfactor certificate list response"},
		{"invalid_time", "invalid Keyfactor certificate timestamp for K1AA"},
		{"missing_serial", "invalid Keyfactor certificate record"},
	} {
		mode = tc.mode
		w = httptest.NewRecorder()
		api.adminPKISync(w, iamCtxRequest(http.MethodPost, "/api/admin/pki/sync", `{}`, "root", "admin", "tenant-a"))
		if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), tc.want) {
			t.Fatalf("Keyfactor sync %s = %d %s, want 502 containing %q", tc.mode, w.Code, w.Body.String(), tc.want)
		}
		cfgNow = st.configs["tenant-a"]
		if cfgNow.LastInventoryStatus != "error" || !strings.Contains(cfgNow.LastInventoryError, tc.want) || cfgNow.LastInventoryCount != 0 {
			t.Fatalf("Keyfactor failure metadata %s = %+v", tc.mode, cfgNow)
		}
		lastAudit = st.audit[len(st.audit)-1]
		if lastAudit.Action != "PKI_INVENTORY_SYNC" || !strings.Contains(lastAudit.Details, "success=false") ||
			!strings.Contains(lastAudit.Details, tc.want) {
			t.Fatalf("Keyfactor failure audit %s = %+v", tc.mode, lastAudit)
		}
		if len(st.certs["tenant-a"]) != 2 {
			t.Fatalf("failed Keyfactor sync wiped certificates: %+v", st.certs["tenant-a"])
		}
	}
	mode = "ok"

	// Missing/undecryptable token fails closed.
	goodCipher := st.configs["tenant-a"].TokenCiphertext
	st.configs["tenant-a"].TokenCiphertext = "v1:not-valid-ciphertext"
	w = httptest.NewRecorder()
	api.adminPKISync(w, iamCtxRequest(http.MethodPost, "/api/admin/pki/sync", `{}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "could not be decrypted") {
		t.Fatalf("corrupt Keyfactor token sync = %d %s", w.Code, w.Body.String())
	}
	st.configs["tenant-a"].TokenCiphertext = ""
	w = httptest.NewRecorder()
	api.adminPKISync(w, iamCtxRequest(http.MethodPost, "/api/admin/pki/sync", `{}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "missing") {
		t.Fatalf("missing Keyfactor token sync = %d %s", w.Code, w.Body.String())
	}
	st.configs["tenant-a"].TokenCiphertext = goodCipher

	// Keyfactor configuration rejects CSR issuance; Vault is required.
	csrPEM, _ := makeTestCSR(t)
	issueBody, _ := json.Marshal(map[string]string{"csr_pem": csrPEM})
	w = httptest.NewRecorder()
	api.issueCertificate(w, iamCtxRequest(http.MethodPost, "/api/certificates/issue", string(issueBody), "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "only supported for Vault") {
		t.Fatalf("issue with Keyfactor config = %d %s", w.Code, w.Body.String())
	}

	// Bearer token mode, base URL including /KeyfactorAPI, and tenant isolation.
	w = httptest.NewRecorder()
	api.adminPKISync(w, iamCtxRequest(http.MethodPost, "/api/admin/pki/sync", `{}`, "root-c", "admin", "tenant-c"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "not configured") {
		t.Fatalf("tenant-c Keyfactor sync = %d %s", w.Code, w.Body.String())
	}
	bearerToken := strings.Join([]string{"keyfactor", "bearer", "token", "456"}, "-")
	w = httptest.NewRecorder()
	api.adminPKI(w, iamCtxRequest(http.MethodPut, "/api/admin/pki",
		fmt.Sprintf(`{"provider":"keyfactor","base_url":"%s/KeyfactorAPI","token":"%s"}`, keyfactor.URL, bearerToken),
		"root-b", "admin", "tenant-b"))
	if w.Code != http.StatusOK {
		t.Fatalf("save bearer Keyfactor config = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminPKISync(w, iamCtxRequest(http.MethodPost, "/api/admin/pki/sync", `{"limit":1}`, "root-b", "admin", "tenant-b"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"provider":"keyfactor"`) ||
		lastAuth != "Bearer "+bearerToken {
		t.Fatalf("bearer Keyfactor sync = %d %s auth=%q", w.Code, w.Body.String(), lastAuth)
	}
	w = httptest.NewRecorder()
	api.adminPKISync(w, iamCtxRequest(http.MethodGet, "/api/admin/pki/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET PKI sync = %d", w.Code)
	}
}
