package httpapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/store"
)

type pkiMockStore struct {
	*iamMockStore
	configs map[string]*store.TenantPKIConfig
	certs   map[string][]store.TenantPKICertificate
}

func newPKIMockStore() *pkiMockStore {
	return &pkiMockStore{
		iamMockStore: newIAMMockStore(),
		configs:      map[string]*store.TenantPKIConfig{},
		certs:        map[string][]store.TenantPKICertificate{},
	}
}

func clonePKIConfig(c *store.TenantPKIConfig) *store.TenantPKIConfig {
	if c == nil {
		return nil
	}
	copied := *c
	if c.LastIssuedAt != nil {
		t := *c.LastIssuedAt
		copied.LastIssuedAt = &t
	}
	return &copied
}

func (m *pkiMockStore) GetTenantPKIConfig(_ context.Context, tenantID string) (*store.TenantPKIConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg, ok := m.configs[tenantID]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	return clonePKIConfig(cfg), nil
}

func (m *pkiMockStore) UpsertTenantPKIConfig(_ context.Context, c *store.TenantPKIConfig) (*store.TenantPKIConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	updated := *c
	updated.UpdatedAt = time.Now().UTC()
	if existing, ok := m.configs[c.TenantID]; ok {
		updated.LastIssuedAt = existing.LastIssuedAt
		updated.LastIssuedSerial = existing.LastIssuedSerial
		updated.LastIssuedCommonName = existing.LastIssuedCommonName
		updated.LastIssueStatus = existing.LastIssueStatus
		updated.LastIssueError = existing.LastIssueError
		updated.LastInventorySyncedAt = existing.LastInventorySyncedAt
		updated.LastInventoryStatus = existing.LastInventoryStatus
		updated.LastInventoryError = existing.LastInventoryError
		updated.LastInventoryCount = existing.LastInventoryCount
	}
	m.configs[c.TenantID] = clonePKIConfig(&updated)
	return clonePKIConfig(&updated), nil
}

func (m *pkiMockStore) DeleteTenantPKIConfig(_ context.Context, tenantID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.configs[tenantID]; !ok {
		return false, nil
	}
	delete(m.configs, tenantID)
	return true, nil
}

func (m *pkiMockStore) RecordTenantPKIIssue(_ context.Context, tenantID, status, errMsg, serial, commonName string, issuedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg, ok := m.configs[tenantID]
	if !ok {
		return nil
	}
	cfg.LastIssuedAt = &issuedAt
	cfg.LastIssueStatus = status
	cfg.LastIssueError = errMsg
	cfg.LastIssuedSerial = serial
	cfg.LastIssuedCommonName = commonName
	return nil
}

func (m *pkiMockStore) RecordTenantPKIInventorySync(_ context.Context, tenantID, status, errMsg string, count int, syncedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg, ok := m.configs[tenantID]
	if !ok {
		return nil
	}
	t := syncedAt
	cfg.LastInventorySyncedAt = &t
	cfg.LastInventoryStatus = status
	cfg.LastInventoryError = errMsg
	cfg.LastInventoryCount = count
	return nil
}

func (m *pkiMockStore) ReplaceTenantPKICertificates(_ context.Context, tenantID, provider string, certs []store.TenantPKICertificate, syncedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]store.TenantPKICertificate, 0, len(certs))
	for _, cert := range certs {
		copied := cert
		copied.TenantID = tenantID
		if copied.Provider == "" {
			copied.Provider = provider
		}
		copied.SyncedAt = syncedAt
		out = append(out, copied)
	}
	m.certs[tenantID] = out
	return nil
}

func (m *pkiMockStore) ListTenantPKICertificates(_ context.Context, tenantID, _ string) ([]store.TenantPKICertificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []store.TenantPKICertificate{}
	out = append(out, m.certs[tenantID]...)
	return out, nil
}

func makeTestCSR(t *testing.T) (string, *x509.CertificateRequest) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "edge.example", Organization: []string{"Acme"}},
		DNSNames: []string{"edge.example", "www.edge.example"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	return string(pemBytes), csr
}

func makeTestCAAndCert(t *testing.T, csr *x509.CertificateRequest, useOtherKey bool) (certPEM, caPEM string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Janus Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey := csr.PublicKey
	if useOtherKey {
		otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leafKey = &otherKey.PublicKey
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(0x1a2b3c),
		Subject:      csr.Subject,
		DNSNames:     csr.DNSNames,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, leafKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})),
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
}

func TestAdminPKIConfigAndVaultIssuance(t *testing.T) {
	csrPEM, csr := makeTestCSR(t)
	certPEM, caPEM := makeTestCAAndCert(t, csr, false)
	otherCertPEM, _ := makeTestCAAndCert(t, csr, true)

	st := newPKIMockStore()
	api := &API{
		store:   st,
		revoked: newRevocationCache(),
		cfg:     config.Config{CommandSigningKey: []byte("pki-test-signing-key-0123456789")},
	}
	vaultToken := strings.Join([]string{"hvs", "vault", "token", "123"}, "-")

	// Unconfigured behavior.
	w := httptest.NewRecorder()
	api.adminPKI(w, iamCtxRequest(http.MethodGet, "/api/admin/pki", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"configured":false`) {
		t.Fatalf("initial PKI GET = %d %s", w.Code, w.Body.String())
	}
	initialIssue, _ := json.Marshal(map[string]string{"csr_pem": csrPEM})
	w = httptest.NewRecorder()
	api.issueCertificate(w, iamCtxRequest(http.MethodPost, "/api/certificates/issue", string(initialIssue), "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "not configured") {
		t.Fatalf("unconfigured issue = %d %s", w.Code, w.Body.String())
	}

	// Validation matrix.
	for _, bad := range []string{
		`not-json`,
		`{"provider":"keyfactor","base_url":"https://vault.example","role":"web","token":"x"}`,
		`{"provider":"vault","base_url":"ftp://vault.example","role":"web","token":"x"}`,
		`{"provider":"vault","base_url":"http://vault.example","role":"web","token":"x"}`,
		`{"provider":"vault","base_url":"https://vault.example?x=1","role":"web","token":"x"}`,
		`{"provider":"vault","base_url":"https://vault.example","mount":"../pki","role":"web","token":"x"}`,
		`{"provider":"vault","base_url":"https://vault.example","role":"web/server","token":"x"}`,
		`{"provider":"vault","base_url":"https://vault.example","role":"","token":"x"}`,
		`{"provider":"vault","base_url":"https://vault.example","role":"web","namespace":"../team","token":"x"}`,
		`{"provider":"vault","base_url":"https://vault.example","role":"web","token":"bad\nline"}`,
		`{"provider":"vault","base_url":"https://vault.example","role":"web"}`,
	} {
		w = httptest.NewRecorder()
		api.adminPKI(w, iamCtxRequest(http.MethodPut, "/api/admin/pki", bad, "root", "admin", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad PKI config %q = %d %s", bad, w.Code, w.Body.String())
		}
	}

	// Configurable mock Vault PKI server.
	mode := "ok"
	var gotPath, gotToken, gotNamespace string
	var gotBody map[string]string
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotToken = r.Header.Get("X-Vault-Token")
		gotNamespace = r.Header.Get("X-Vault-Namespace")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		switch mode {
		case "error":
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{"permission denied"}})
		case "invalid":
			_, _ = w.Write([]byte(`not-json`))
		case "mismatch":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"certificate": otherCertPEM, "issuing_ca": caPEM, "ca_chain": []string{caPEM}, "serial_number": "deadbeef",
			}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"certificate": certPEM, "issuing_ca": caPEM, "ca_chain": []string{caPEM}, "serial_number": "1a2b3c",
			}})
		}
	}))
	defer vault.Close()
	api.pkiClient = vault.Client()

	putBody := fmt.Sprintf(`{"provider":"vault","base_url":"%s","mount":"pki_int","role":"web-server","namespace":"team-a","token":"%s"}`, vault.URL, vaultToken)
	w = httptest.NewRecorder()
	api.adminPKI(w, iamCtxRequest(http.MethodPut, "/api/admin/pki", putBody, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("save PKI config = %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"configured":true`) || !strings.Contains(w.Body.String(), `"token_configured":true`) ||
		!strings.Contains(w.Body.String(), `"mount":"pki_int"`) || !strings.Contains(w.Body.String(), `"role":"web-server"`) ||
		!strings.Contains(w.Body.String(), `"namespace":"team-a"`) {
		t.Fatalf("saved PKI view = %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), vaultToken) || strings.Contains(w.Body.String(), "token_ciphertext") {
		t.Fatalf("PKI config response leaked token material: %s", w.Body.String())
	}
	savedCfg := st.configs["tenant-a"]
	if savedCfg == nil || !strings.HasPrefix(savedCfg.TokenCiphertext, "v1:") || savedCfg.TokenCiphertext == vaultToken {
		t.Fatalf("stored PKI config = %+v", savedCfg)
	}
	lastAudit := st.audit[len(st.audit)-1]
	if lastAudit.Action != "PKI_CONFIG_UPDATE" || !strings.Contains(lastAudit.Details, "token_configured=true") || strings.Contains(lastAudit.Details, vaultToken) {
		t.Fatalf("PKI config audit = %+v", lastAudit)
	}
	// Blank token preserves existing ciphertext.
	oldCipher := savedCfg.TokenCiphertext
	w = httptest.NewRecorder()
	api.adminPKI(w, iamCtxRequest(http.MethodPut, "/api/admin/pki",
		fmt.Sprintf(`{"provider":"vault","base_url":"%s","mount":"pki_int","role":"web-server","namespace":"team-a","token":""}`, vault.URL),
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || st.configs["tenant-a"].TokenCiphertext != oldCipher {
		t.Fatalf("preserve PKI token PUT = %d %s cipher=%q", w.Code, w.Body.String(), st.configs["tenant-a"].TokenCiphertext)
	}

	// Valid issuance.
	issueBody, _ := json.Marshal(map[string]string{"csr_pem": csrPEM})
	w = httptest.NewRecorder()
	api.issueCertificate(w, iamCtxRequest(http.MethodPost, "/api/certificates/issue", string(issueBody), "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("issue certificate = %d %s", w.Code, w.Body.String())
	}
	if gotPath != "/v1/pki_int/sign/web-server" || gotToken != vaultToken || gotNamespace != "team-a" ||
		gotBody["csr"] != strings.TrimSpace(csrPEM) || gotBody["format"] != "pem" {
		t.Fatalf("Vault request path=%q token=%q ns=%q body=%+v", gotPath, gotToken, gotNamespace, gotBody)
	}
	var issueResp struct {
		Certificate  string    `json:"certificate"`
		IssuingCA    string    `json:"issuing_ca"`
		CAChain      []string  `json:"ca_chain"`
		SerialNumber string    `json:"serial_number"`
		CommonName   string    `json:"common_name"`
		NotAfter     time.Time `json:"not_after"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &issueResp); err != nil {
		t.Fatal(err)
	}
	if issueResp.Certificate != certPEM || issueResp.IssuingCA != caPEM || len(issueResp.CAChain) != 1 ||
		issueResp.SerialNumber != "1a2b3c" || issueResp.CommonName != "edge.example" ||
		issueResp.NotAfter.Before(time.Now()) {
		t.Fatalf("issue response = %+v", issueResp)
	}
	cfgNow := st.configs["tenant-a"]
	if cfgNow.LastIssueStatus != "issued" || cfgNow.LastIssuedSerial != "1a2b3c" ||
		cfgNow.LastIssuedCommonName != "edge.example" || cfgNow.LastIssuedAt == nil {
		t.Fatalf("PKI issue metadata = %+v", cfgNow)
	}
	lastAudit = st.audit[len(st.audit)-1]
	if lastAudit.Action != "PKI_ISSUE" || !strings.Contains(lastAudit.Details, "success=true") ||
		!strings.Contains(lastAudit.Details, "serial=1a2b3c") || !strings.Contains(lastAudit.Details, "role=web-server") {
		t.Fatalf("PKI issue audit = %+v", lastAudit)
	}

	// Invalid CSR inputs are rejected before contacting Vault.
	for _, bad := range []string{
		`not-json`,
		`{"csr_pem":""}`,
		`{"csr_pem":"not a csr"}`,
		`{"csr_pem":"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"}`,
		`{"csr_pem":"-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----"}`,
	} {
		w = httptest.NewRecorder()
		api.issueCertificate(w, iamCtxRequest(http.MethodPost, "/api/certificates/issue", bad, "op-a", "operator", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad CSR %q = %d %s", bad, w.Code, w.Body.String())
		}
	}

	// Vault errors and response validation record failure metadata and audit.
	for _, tc := range []struct {
		mode string
		want int
		text string
	}{
		{"error", http.StatusBadGateway, "permission denied"},
		{"invalid", http.StatusBadGateway, "invalid Vault PKI response"},
		{"mismatch", http.StatusBadGateway, "public key does not match CSR"},
	} {
		mode = tc.mode
		w = httptest.NewRecorder()
		api.issueCertificate(w, iamCtxRequest(http.MethodPost, "/api/certificates/issue", string(issueBody), "op-a", "operator", "tenant-a"))
		if w.Code != tc.want || !strings.Contains(w.Body.String(), tc.text) {
			t.Fatalf("Vault %s issue = %d %s, want %d containing %q", tc.mode, w.Code, w.Body.String(), tc.want, tc.text)
		}
		if cfgNow = st.configs["tenant-a"]; cfgNow.LastIssueStatus != "error" || !strings.Contains(cfgNow.LastIssueError, tc.text) || cfgNow.LastIssuedSerial != "" {
			t.Fatalf("failed %s issue metadata = %+v", tc.mode, cfgNow)
		}
		lastAudit = st.audit[len(st.audit)-1]
		if lastAudit.Action != "PKI_ISSUE" || !strings.Contains(lastAudit.Details, "success=false") || !strings.Contains(lastAudit.Details, tc.text) {
			t.Fatalf("failed %s issue audit = %+v", tc.mode, lastAudit)
		}
	}

	// Tenant isolation.
	w = httptest.NewRecorder()
	api.adminPKI(w, iamCtxRequest(http.MethodGet, "/api/admin/pki", "", "root-b", "admin", "tenant-b"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"configured":false`) {
		t.Fatalf("tenant-b PKI config = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.issueCertificate(w, iamCtxRequest(http.MethodPost, "/api/certificates/issue", string(issueBody), "op-b", "operator", "tenant-b"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "not configured") {
		t.Fatalf("tenant-b issue = %d %s", w.Code, w.Body.String())
	}

	// Clear token and delete config.
	w = httptest.NewRecorder()
	api.adminPKI(w, iamCtxRequest(http.MethodPut, "/api/admin/pki",
		fmt.Sprintf(`{"provider":"vault","base_url":"%s","mount":"pki_int","role":"web-server","namespace":"team-a","clear_token":true}`, vault.URL),
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || st.configs["tenant-a"].TokenCiphertext != "" || !strings.Contains(w.Body.String(), `"token_configured":false`) {
		t.Fatalf("clear PKI token = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminPKI(w, iamCtxRequest(http.MethodDelete, "/api/admin/pki", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"deleted":true`) {
		t.Fatalf("delete PKI config = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminPKI(w, iamCtxRequest(http.MethodDelete, "/api/admin/pki", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("second delete PKI config = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.adminPKI(w, iamCtxRequest(http.MethodPost, "/api/admin/pki", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST PKI config = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.issueCertificate(w, iamCtxRequest(http.MethodGet, "/api/certificates/issue", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET issue certificate = %d", w.Code)
	}
}
