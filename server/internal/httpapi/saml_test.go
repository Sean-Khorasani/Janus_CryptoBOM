package httpapi

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/jackc/pgx/v5"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/janus-cbom/janus/server/internal/samlsp"
	"github.com/janus-cbom/janus/server/internal/store"
)

type samlMockStore struct {
	*iamMockStore
	configs    map[string]*samlsp.Config
	states     map[string]store.SAMLAuthState
	identities map[string]string // tenant|issuer|subject -> username
}

func newSAMLMockStore() *samlMockStore {
	return &samlMockStore{
		iamMockStore: newIAMMockStore(),
		configs:      map[string]*samlsp.Config{},
		states:       map[string]store.SAMLAuthState{},
		identities:   map[string]string{},
	}
}

func cloneSAMLConfig(c *samlsp.Config) *samlsp.Config {
	if c == nil {
		return nil
	}
	copied := *c
	copied.AllowedDomains = append([]string(nil), c.AllowedDomains...)
	return &copied
}

func (m *samlMockStore) GetSAMLConfig(_ context.Context, tenantID string) (*samlsp.Config, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg, ok := m.configs[tenantID]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	return cloneSAMLConfig(cfg), nil
}

func (m *samlMockStore) UpdateSAMLConfig(_ context.Context, tenantID string, cfg *samlsp.Config, updatedBy string) error {
	if err := samlsp.ValidateConfig(*cfg); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	copied := *cfg
	copied.TenantID = tenantID
	copied.UpdatedBy = updatedBy
	copied.UpdatedAt = time.Now().UTC()
	copied.AllowedDomains = append([]string(nil), cfg.AllowedDomains...)
	m.configs[tenantID] = &copied
	*cfg = copied
	return nil
}

func (m *samlMockStore) DeleteSAMLConfig(_ context.Context, tenantID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.configs, tenantID)
	return nil
}

func (m *samlMockStore) CreateSAMLAuthState(_ context.Context, state *store.SAMLAuthState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.states[state.StateHash] = *state
	return nil
}

func (m *samlMockStore) ConsumeSAMLAuthState(_ context.Context, stateHash string, now time.Time) (*store.SAMLAuthState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.states[stateHash]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	delete(m.states, stateHash)
	if !state.ExpiresAt.After(now) {
		return nil, pgx.ErrNoRows
	}
	return &state, nil
}

func samlUsernameBase(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if at := strings.Index(raw, "@"); at > 0 {
		raw = raw[:at]
	}
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	out := strings.Trim(b.String(), ".-_")
	if len(out) > 48 {
		out = out[:48]
	}
	return out
}

func (m *samlMockStore) ProvisionSAMLUser(_ context.Context, tenantID, issuer, subject, email, displayName, role string) (*store.LocalUser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := tenantID + "|" + issuer + "|" + subject
	if username, ok := m.identities[key]; ok {
		user, exists := m.users[username]
		if !exists {
			return nil, fmt.Errorf("identity user missing")
		}
		user.Role = role
		now := time.Now().UTC()
		user.LastLoginAt = &now
		return cloneLocalUser(user), nil
	}
	base := samlUsernameBase(email)
	if base == "" {
		base = samlUsernameBase(displayName)
	}
	if base == "" {
		base = "sso"
	}
	sum := sha256.Sum256([]byte(issuer + "\x00" + subject))
	username := base + "-" + hex.EncodeToString(sum[:5])
	for attempt := 0; ; attempt++ {
		if _, exists := m.users[username]; !exists {
			break
		}
		username = fmt.Sprintf("%s-%d", base, attempt+1)
	}
	now := time.Now().UTC()
	user := &store.LocalUser{
		UserID: "user-" + username, Username: username, PasswordHash: "!sso",
		Role: role, TenantID: tenantID, Status: "active", CreatedAt: now, UpdatedAt: now,
	}
	m.users[username] = user
	m.identities[key] = username
	return cloneLocalUser(user), nil
}

func newTestSAMLFixture(t *testing.T, now time.Time) (string, []byte, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Janus Test SAML IdP"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), der, key
}

type samlResponseOptions struct {
	RequestID string
	Email     string
	NameID    string
	Groups    []string
	Audience  string
	Sign      bool
}

func buildTestSAMLResponse(t *testing.T, cfg samlsp.Config, certDER []byte, key *rsa.PrivateKey, now time.Time, opts samlResponseOptions) string {
	t.Helper()
	if opts.RequestID == "" {
		opts.RequestID = "req-1"
	}
	if opts.Email == "" {
		opts.Email = "alice@example.com"
	}
	if opts.NameID == "" {
		opts.NameID = opts.Email
	}
	if opts.Audience == "" {
		opts.Audience = cfg.SPEntityID
	}
	if opts.Groups == nil {
		opts.Groups = []string{"SOC Admins"}
	}
	issue := now.UTC().Format(time.RFC3339)
	notBefore := now.Add(-5 * time.Minute).UTC().Format(time.RFC3339)
	notOnOrAfter := now.Add(30 * time.Minute).UTC().Format(time.RFC3339)
	groupValues := ""
	for _, group := range opts.Groups {
		groupValues += "<saml:AttributeValue>" + group + "</saml:AttributeValue>"
	}
	assertionXML := fmt.Sprintf(`<saml:Assertion xmlns:saml="%s" ID="assert-1" Version="2.0" IssueInstant="%s">
    <saml:Issuer>%s</saml:Issuer>
    <saml:Subject>
      <saml:NameID>%s</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData NotOnOrAfter="%s" Recipient="%s" InResponseTo="%s"/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Conditions NotBefore="%s" NotOnOrAfter="%s">
      <saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AttributeStatement>
      <saml:Attribute Name="email"><saml:AttributeValue>%s</saml:AttributeValue></saml:Attribute>
      <saml:Attribute Name="displayName"><saml:AttributeValue>Alice Smith</saml:AttributeValue></saml:Attribute>
      <saml:Attribute Name="groups">%s</saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>`,
		samlsp.AssertionNS, issue, cfg.IDPEntityID, opts.NameID,
		notOnOrAfter, cfg.ACSURL, opts.RequestID, notBefore, notOnOrAfter, opts.Audience,
		opts.Email, groupValues)
	outputAssertion := assertionXML
	if opts.Sign {
		assertionDoc := etree.NewDocument()
		if err := assertionDoc.ReadFromString(assertionXML); err != nil {
			t.Fatal(err)
		}
		ks := dsig.TLSCertKeyStore(tls.Certificate{Certificate: [][]byte{certDER}, PrivateKey: key})
		signingCtx := dsig.NewDefaultSigningContext(&ks)
		if err := signingCtx.SetSignatureMethod(dsig.RSASHA256SignatureMethod); err != nil {
			t.Fatal(err)
		}
		signed, err := signingCtx.SignEnveloped(assertionDoc.Root())
		if err != nil {
			t.Fatal(err)
		}
		signedDoc := etree.NewDocument()
		signedDoc.SetRoot(signed)
		var writeErr error
		outputAssertion, writeErr = signedDoc.WriteToString()
		if writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	responseXML := fmt.Sprintf(`<samlp:Response xmlns:samlp="%s" xmlns:saml="%s" ID="resp-1" Version="2.0" IssueInstant="%s" Destination="%s" InResponseTo="%s">
  <saml:Issuer>%s</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  %s
</samlp:Response>`, samlsp.ProtocolNS, samlsp.AssertionNS, issue, cfg.ACSURL, opts.RequestID, cfg.IDPEntityID, outputAssertion)
	return base64.StdEncoding.EncodeToString([]byte(responseXML))
}

func startSAMLLogin(t *testing.T, api *API, tenant string) (relayState, requestID, location string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/auth/saml/login?tenant="+url.QueryEscape(tenant), nil)
	w := httptest.NewRecorder()
	api.samlLogin(w, req)
	if w.Code != http.StatusFound {
		t.Fatalf("SAML login redirect = %d %s", w.Code, w.Body.String())
	}
	location = w.Header().Get("Location")
	parsed, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	relayState = parsed.Query().Get("RelayState")
	compressed, err := base64.StdEncoding.DecodeString(parsed.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatal(err)
	}
	inflated, err := io.ReadAll(flate.NewReader(bytes.NewReader(compressed)))
	if err != nil {
		t.Fatal(err)
	}
	requestDoc := etree.NewDocument()
	if err := requestDoc.ReadFromBytes(inflated); err != nil {
		t.Fatal(err)
	}
	requestID = requestDoc.Root().SelectAttrValue("ID", "")
	if relayState == "" || requestID == "" {
		t.Fatalf("missing relay/request ID: %s", location)
	}
	return relayState, requestID, location
}

func lastSAMLAudit(st *samlMockStore) store.AuditLog {
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.audit) == 0 {
		return store.AuditLog{}
	}
	return st.audit[len(st.audit)-1]
}

func postSAMLACS(t *testing.T, api *API, response, relayState string) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{}
	form.Set("SAMLResponse", response)
	if relayState != "" {
		form.Set("RelayState", relayState)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/auth/saml/acs", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	api.samlACS(w, req)
	return w
}

func TestSAMLConfigLoginAndACSProvisioning(t *testing.T) {
	now := time.Now().UTC()
	certPEM, certDER, key := newTestSAMLFixture(t, now)
	st := newSAMLMockStore()
	api := &API{store: st, revoked: newRevocationCache(), jwtSecret: []byte("saml-test-jwt-secret-0123456789")}

	// Config validation, masking/audit and persistence.
	w := httptest.NewRecorder()
	api.adminSAMLConfig(w, iamCtxRequest(http.MethodGet, "/api/admin/saml-config", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("missing SAML GET = %d %s", w.Code, w.Body.String())
	}
	for _, bad := range []string{
		`not-json`,
		`{"enabled":true}`,
		`{"enabled":true,"idp_entity_id":"https://idp.example","idp_sso_url":"ftp://idp.example","idp_certificate_pem":"x"}`,
	} {
		w = httptest.NewRecorder()
		api.adminSAMLConfig(w, iamCtxRequest(http.MethodPut, "/api/admin/saml-config", bad, "root", "admin", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad SAML config %q = %d %s", bad, w.Code, w.Body.String())
		}
	}
	cfg := samlsp.DefaultConfig()
	cfg.TenantID = "tenant-a"
	cfg.Enabled = true
	cfg.IDPEntityID = "https://idp.example/metadata"
	cfg.IDPSSOURL = "https://idp.example/sso"
	cfg.IDPCertificatePEM = certPEM
	cfg.SPEntityID = "https://janus.example/saml"
	cfg.ACSURL = "https://janus.example/api/auth/saml/acs"
	cfg.AllowedDomains = []string{"example.com"}
	cfg.AdminGroup = "SOC Admins"
	cfg.OperatorGroup = "Operators"
	payload, _ := json.Marshal(cfg)
	w = httptest.NewRecorder()
	api.adminSAMLConfig(w, iamCtxRequest(http.MethodPut, "/api/admin/saml-config", string(payload), "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("save SAML config = %d %s", w.Code, w.Body.String())
	}
	if last := lastSAMLAudit(st); last.Action != "SAML_CONFIG_UPDATE" || !strings.Contains(last.Details, "idp_entity_id=https://idp.example/metadata") {
		t.Fatalf("SAML config audit = %+v", last)
	}
	w = httptest.NewRecorder()
	api.adminSAMLConfig(w, iamCtxRequest(http.MethodGet, "/api/admin/saml-config", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"enabled":true`) || !strings.Contains(w.Body.String(), `"sp_entity_id":"https://janus.example/saml"`) {
		t.Fatalf("GET SAML config = %d %s", w.Code, w.Body.String())
	}

	// SP-initiated login redirect, signed assertion ACS, JIT provisioning.
	relay, requestID, location := startSAMLLogin(t, api, "tenant-a")
	if !strings.Contains(location, "idp.example/sso") || !strings.Contains(location, "SAMLRequest=") {
		t.Fatalf("SAML login redirect location = %q", location)
	}
	storedCfg, _ := st.GetSAMLConfig(context.Background(), "tenant-a")
	response := buildTestSAMLResponse(t, *storedCfg, certDER, key, now, samlResponseOptions{RequestID: requestID, Sign: true})
	w = postSAMLACS(t, api, response, relay)
	if w.Code != http.StatusOK {
		t.Fatalf("SAML ACS = %d %s", w.Code, w.Body.String())
	}
	var loginResp struct {
		Token    string `json:"token"`
		Role     string `json:"role"`
		Username string `json:"username"`
		TenantID string `json:"tenant_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &loginResp); err != nil {
		t.Fatal(err)
	}
	if loginResp.Role != "admin" || loginResp.TenantID != "tenant-a" || !strings.HasPrefix(loginResp.Username, "alice-") {
		t.Fatalf("SAML login response = %+v", loginResp)
	}
	payloadToken, err := VerifyTokenPayload(loginResp.Token, api.jwtSecret)
	if err != nil || payloadToken.Sub != loginResp.Username || payloadToken.Role != "admin" || payloadToken.Tenant != "tenant-a" {
		t.Fatalf("SAML JWT payload = %+v err=%v", payloadToken, err)
	}
	user, err := st.GetLocalUser(context.Background(), loginResp.Username)
	if err != nil || user.Role != "admin" || user.PasswordHash != "!sso" || user.Status != "active" || user.TenantID != "tenant-a" {
		t.Fatalf("provisioned SAML user = %+v err=%v", user, err)
	}
	firstUsername := loginResp.Username
	if audit := lastSAMLAudit(st); audit.Action != "LOGIN_SUCCESS" || !strings.Contains(audit.Details, "reason=saml") {
		t.Fatalf("SAML login success audit = %+v", audit)
	}
	// Relay state is single-use.
	w = postSAMLACS(t, api, response, relay)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid or expired SAML state") {
		t.Fatalf("replayed SAML ACS = %d %s", w.Code, w.Body.String())
	}

	// Subsequent login updates role via operator group and reuses the user.
	relay, requestID, _ = startSAMLLogin(t, api, "tenant-a")
	response = buildTestSAMLResponse(t, *storedCfg, certDER, key, now, samlResponseOptions{RequestID: requestID, Groups: []string{"Operators"}, Sign: true})
	w = postSAMLACS(t, api, response, relay)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"role":"operator"`) || !strings.Contains(w.Body.String(), firstUsername) {
		t.Fatalf("SAML operator login = %d %s", w.Code, w.Body.String())
	}

	// Validation failure -> 401 and audit, wrong domain -> 403.
	relay, requestID, _ = startSAMLLogin(t, api, "tenant-a")
	badResponse := buildTestSAMLResponse(t, *storedCfg, certDER, key, now, samlResponseOptions{RequestID: requestID, Sign: true})
	rawBad, _ := base64.StdEncoding.DecodeString(badResponse)
	tampered := strings.Replace(string(rawBad), "alice@example.com</saml:AttributeValue>", "mallory@example.com</saml:AttributeValue>", 1)
	w = postSAMLACS(t, api, base64.StdEncoding.EncodeToString([]byte(tampered)), relay)
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "SAML assertion validation failed") {
		t.Fatalf("tampered SAML ACS = %d %s", w.Code, w.Body.String())
	}
	if audit := lastSAMLAudit(st); audit.Action != "LOGIN_FAILED" || !strings.Contains(audit.Details, "reason=saml_invalid_response") {
		t.Fatalf("tampered SAML audit = %+v", audit)
	}
	relay, requestID, _ = startSAMLLogin(t, api, "tenant-a")
	domainResponse := buildTestSAMLResponse(t, *storedCfg, certDER, key, now, samlResponseOptions{
		RequestID: requestID, Email: "alice@other.example", NameID: "alice@other.example", Sign: true,
	})
	w = postSAMLACS(t, api, domainResponse, relay)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "email domain is not allowed") {
		t.Fatalf("disallowed domain SAML ACS = %d %s", w.Code, w.Body.String())
	}
	if audit := lastSAMLAudit(st); audit.Action != "LOGIN_FAILED" || !strings.Contains(audit.Details, "reason=saml_domain_not_allowed") {
		t.Fatalf("domain SAML audit = %+v", audit)
	}

	// Disabled SAML account cannot log in.
	st.mu.Lock()
	st.users[firstUsername].Status = "disabled"
	st.mu.Unlock()
	relay, requestID, _ = startSAMLLogin(t, api, "tenant-a")
	response = buildTestSAMLResponse(t, *storedCfg, certDER, key, now, samlResponseOptions{RequestID: requestID, Sign: true})
	w = postSAMLACS(t, api, response, relay)
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "account is not active") {
		t.Fatalf("disabled SAML user ACS = %d %s", w.Code, w.Body.String())
	}

	// Request/state/method validation and tenant isolation.
	w = httptest.NewRecorder()
	api.samlLogin(w, httptest.NewRequest(http.MethodGet, "/api/auth/saml/login?tenant=tenant-b", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("unconfigured SAML login = %d %s", w.Code, w.Body.String())
	}
	w = postSAMLACS(t, api, response, "missing-state")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("missing SAML state = %d %s", w.Code, w.Body.String())
	}
	w = postSAMLACS(t, api, "", "state")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("missing SAML response = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.samlACS(w, httptest.NewRequest(http.MethodGet, "/api/auth/saml/acs", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET SAML ACS = %d", w.Code)
	}
	// Delete config and audit.
	w = httptest.NewRecorder()
	api.adminSAMLConfig(w, iamCtxRequest(http.MethodDelete, "/api/admin/saml-config", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("delete SAML config = %d %s", w.Code, w.Body.String())
	}
	if audit := lastSAMLAudit(st); audit.Action != "SAML_CONFIG_DELETE" {
		t.Fatalf("SAML delete audit = %+v", audit)
	}
	w = httptest.NewRecorder()
	api.samlLogin(w, httptest.NewRequest(http.MethodGet, "/api/auth/saml/login?tenant=tenant-a", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("deleted SAML login = %d %s", w.Code, w.Body.String())
	}
}
