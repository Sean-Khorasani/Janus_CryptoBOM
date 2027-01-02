package httpapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/policy"
)

var pkiTestSerial int64 = 100

func pkiTestTemplate(cn string, notBefore, notAfter time.Time) *x509.Certificate {
	pkiTestSerial++
	return &x509.Certificate{
		SerialNumber:          big.NewInt(pkiTestSerial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
	}
}

func pkiTestCertPEM(t *testing.T, template, parent *x509.Certificate, pub, priv any) (*x509.Certificate, []byte) {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, priv)
	if err != nil {
		t.Fatalf("create test certificate %q: %v", template.Subject.CommonName, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse test certificate %q: %v", template.Subject.CommonName, err)
	}
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return cert, block
}

func pkiTestBundle(t *testing.T, now time.Time) ([]byte, []byte) {
	t.Helper()
	rsa1024, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	tpl1 := pkiTestTemplate("legacy-rsa-1024", now.Add(-time.Hour), now.Add(365*24*time.Hour))
	tpl1.SignatureAlgorithm = x509.SHA256WithRSA
	_, pem1 := pkiTestCertPEM(t, tpl1, tpl1, &rsa1024.PublicKey, rsa1024)

	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl2 := pkiTestTemplate("sha1-rsa-2048", now.Add(-time.Hour), now.Add(365*24*time.Hour))
	tpl2.SignatureAlgorithm = x509.SHA1WithRSA
	_, pem2 := pkiTestCertPEM(t, tpl2, tpl2, &rsa2048.PublicKey, rsa2048)

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl3 := pkiTestTemplate("expiring-ecdsa", now.Add(-time.Hour), now.Add(10*24*time.Hour))
	_, pem3 := pkiTestCertPEM(t, tpl3, tpl3, &ecKey.PublicKey, ecKey)

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl4 := pkiTestTemplate("expired-ed25519", now.Add(-48*time.Hour), now.Add(-24*time.Hour))
	_, pem4 := pkiTestCertPEM(t, tpl4, tpl4, edPub, edPriv)

	ecFutureKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl5 := pkiTestTemplate("future-ecdsa", now.Add(24*time.Hour), now.Add(365*24*time.Hour))
	_, pem5 := pkiTestCertPEM(t, tpl5, tpl5, &ecFutureKey.PublicKey, ecFutureKey)

	ignored := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("ignored-public-key-metadata")})
	bundle := append([]byte{}, pem1...)
	bundle = append(bundle, pem2...)
	bundle = append(bundle, pem3...)
	bundle = append(bundle, pem4...)
	bundle = append(bundle, pem5...)
	bundle = append(bundle, ignored...)
	return bundle, pem1
}

func TestImportPKICertificatesCreatesTelemetryAndFindings(t *testing.T) {
	now := time.Now().UTC()
	bundle, _ := pkiTestBundle(t, now)
	st := &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}}}
	api := &API{store: st, engine: policy.NewEngine(policy.NIST2026Profile())}
	handler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.importPKI))
	req := httptest.NewRequest(http.MethodPost, "/api/imports/pki?source=pki%3Aprod%3Aca", strings.NewReader(string(bundle)))
	req = req.WithContext(context.WithValue(context.WithValue(context.WithValue(req.Context(), UserContextKey, "op"), RoleContextKey, "operator"), TenantContextKey, "tenant-a"))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("PKI import = %d body=%s", w.Code, w.Body.String())
	}
	if st.tenant != "tenant-a" || st.agent == nil || st.telemetry == nil {
		t.Fatalf("missing captured import: tenant=%q agent=%+v telemetry=%+v", st.tenant, st.agent, st.telemetry)
	}
	wantHost := importPKISourceHostUUID("pki:prod:ca")
	if !strings.HasPrefix(wantHost, "pki-") || st.agent.HostUuid != wantHost ||
		st.agent.Hostname != "pki:prod:ca" || st.agent.AgentVersion != "pki-import" ||
		st.agent.OsName != "pki" || len(st.agent.Capabilities) != 1 || st.agent.Capabilities[0] != "pki-import" {
		t.Fatalf("agent registration = %+v want host %s", st.agent, wantHost)
	}
	if len(st.telemetry.Components) != 5 {
		t.Fatalf("components = %d, want 5", len(st.telemetry.Components))
	}
	compsByName := map[string]*pb.CbomComponent{}
	for _, comp := range st.telemetry.Components {
		compsByName[comp.Name] = comp
		if comp.ComponentType != "certificate" || comp.Language != "x509" || !strings.HasPrefix(comp.BomRef, "pki:") ||
			!strings.HasPrefix(comp.FilePath, "x509:") || len(comp.Algorithms) != 2 || !comp.Reachable {
			t.Fatalf("malformed certificate component: %+v", comp)
		}
		if comp.Algorithms[0].Role != pb.CryptoRoleCertPublicKey || comp.Algorithms[1].Role != pb.CryptoRoleCertSignature ||
			comp.Algorithms[0].Status != "present" || comp.Algorithms[1].Status != "present" ||
			!comp.Algorithms[0].QuantumVulnerable || !comp.Algorithms[1].QuantumVulnerable {
			t.Fatalf("certificate algorithms = %+v", comp.Algorithms)
		}
	}
	legacy := compsByName["legacy-rsa-1024"]
	if legacy == nil || legacy.Algorithms[0].Name != "RSA-1024" || legacy.Algorithms[0].KeyBits != 1024 ||
		legacy.Algorithms[1].Name != "SHA256-RSA" {
		t.Fatalf("legacy component = %+v", legacy)
	}
	expired := compsByName["expired-ed25519"]
	if expired == nil || expired.Algorithms[0].Name != "Ed25519" || expired.Algorithms[1].Name != "Ed25519" {
		t.Fatalf("ed25519 component = %+v", expired)
	}
	manual := map[string]int{}
	for _, finding := range st.telemetry.Findings {
		switch {
		case strings.HasPrefix(finding.PolicyRuleId, "PKI-"):
			manual[finding.PolicyRuleId]++
			if !strings.HasPrefix(finding.FindingId, "pki-") || finding.AssetRef == "" ||
				finding.Description == "" || finding.MigrationProfile != pkiIssueMigrationProf {
				t.Fatalf("malformed PKI finding: %+v", finding)
			}
		}
	}
	wantRules := map[string]int{
		"PKI-WEAK-KEY-SIZE": 1, "PKI-QUANTUM-VULNERABLE-KEY": 4, "PKI-WEAK-SIGNATURE-HASH": 1,
		"PKI-QUANTUM-VULNERABLE-SIGNATURE": 4, "PKI-CERT-EXPIRED": 1,
		"PKI-CERT-EXPIRING-SOON": 1, "PKI-CERT-NOT-YET-VALID": 1,
	}
	for rule, want := range wantRules {
		if manual[rule] != want {
			t.Fatalf("manual rule %s = %d, want %d; all=%v", rule, manual[rule], want, manual)
		}
	}
	if len(manual) != len(wantRules) {
		t.Fatalf("unexpected manual rules: %v", manual)
	}
	sev := map[string]int32{}
	for _, issue := range scanPKICertificates(mustParseAllCerts(t, bundle), now).Issues {
		sev[issue.Rule] = issue.Severity
	}
	if sev["PKI-WEAK-KEY-SIZE"] != 5 || sev["PKI-WEAK-SIGNATURE-HASH"] != 5 ||
		sev["PKI-CERT-EXPIRED"] != 4 || sev["PKI-QUANTUM-VULNERABLE-KEY"] != 4 ||
		sev["PKI-QUANTUM-VULNERABLE-SIGNATURE"] != 3 || sev["PKI-CERT-EXPIRING-SOON"] != 3 ||
		sev["PKI-CERT-NOT-YET-VALID"] != 3 {
		t.Fatalf("issue severities = %v", sev)
	}

	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["status"] != "imported" || resp["format"] != "pki" || resp["tenant_id"] != "tenant-a" ||
		resp["host_uuid"] != wantHost || resp["certificates"] != float64(5) || resp["components"] != float64(5) ||
		resp["weak_keys"] != float64(1) || resp["weak_signatures"] != float64(1) ||
		resp["expired"] != float64(1) || resp["expiring_soon"] != float64(1) ||
		resp["chain_errors"] != float64(0) || resp["ignored_blocks"] != float64(1) ||
		resp["findings"] != float64(len(st.telemetry.Findings)) {
		t.Fatalf("import response = %+v", resp)
	}
	if len(st.audits) != 1 || st.audits[0].Action != "PKI_IMPORT" ||
		!strings.Contains(st.audits[0].Details, "certificates=5") ||
		!strings.Contains(st.audits[0].Details, "weak_keys=1") ||
		!strings.Contains(st.audits[0].Details, "ignored_blocks=1") ||
		!strings.Contains(st.audits[0].Details, "findings="+intStr(int64(len(st.telemetry.Findings)))) {
		t.Fatalf("audits = %+v", st.audits)
	}
	if got := importPKISourceHostUUID("pki:prod:ca"); got != wantHost {
		t.Fatalf("source host uuid determinism: %s != %s", got, wantHost)
	}
}

func mustParseAllCerts(t *testing.T, raw []byte) []*x509.Certificate {
	t.Helper()
	rest := raw
	out := []*x509.Certificate{}
	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remaining
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, cert)
	}
	return out
}

func TestImportPKIValidationIsolationJSONAndRoleGuard(t *testing.T) {
	now := time.Now().UTC()
	bundle, pem1 := pkiTestBundle(t, now)
	st := &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{"host-b": "tenant-b"}}}
	api := &API{store: st}
	handler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.importPKI))
	do := func(method, path, body, role, tenant string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req = req.WithContext(context.WithValue(context.WithValue(context.WithValue(req.Context(), UserContextKey, "u"), RoleContextKey, role), TenantContextKey, tenant))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	if w := do(http.MethodGet, "/api/imports/pki?source=x", "", "operator", "tenant-a"); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET = %d", w.Code)
	}
	if w := do(http.MethodPost, "/api/imports/pki?source=x", string(bundle), "viewer", "tenant-a"); w.Code != http.StatusForbidden {
		t.Fatalf("viewer = %d", w.Code)
	}
	if w := do(http.MethodPost, "/api/imports/pki", string(bundle), "operator", "tenant-a"); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "host_uuid or source") {
		t.Fatalf("missing identity = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodPost, "/api/imports/pki?host_uuid=host-b", string(bundle), "operator", "tenant-a"); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant host = %d %s", w.Code, w.Body.String())
	}
	for _, tc := range []struct{ path, body, msg string }{
		{"/api/imports/pki?source=empty", "", "PEM bundle is empty"},
		{"/api/imports/pki?source=plain", "not a certificate", "no certificates found"},
		{"/api/imports/pki?source=bad-pem", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", "invalid X.509 certificate"},
		{"/api/imports/pki?source=bad-json", `{"pem":`, "invalid JSON certificate bundle"},
		{"/api/imports/pki?source=no-cert-json", `{"pem":""}`, "no certificates found"},
	} {
		w := do(http.MethodPost, tc.path, tc.body, "operator", "tenant-a")
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tc.msg) {
			t.Fatalf("validation %s = %d %s, want 400 containing %q", tc.path, w.Code, w.Body.String(), tc.msg)
		}
	}
	// Private key blocks are rejected and never parsed/stored.
	fakePrivate := "-----BEGIN " + "PRIVATE " + "KEY-----\nAAAA\n-----END " + "PRIVATE " + "KEY-----\n"
	if w := do(http.MethodPost, "/api/imports/pki?source=key", fakePrivate, "operator", "tenant-a"); w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "private key material") || st.telemetry != nil {
		t.Fatalf("private key bundle = %d %s telemetry=%v", w.Code, w.Body.String(), st.telemetry != nil)
	}
	// Certificate cap returns 413.
	repeated := strings.Repeat(string(pem1), pkiImportMaxCerts+1)
	if w := do(http.MethodPost, "/api/imports/pki?source=too-many", repeated, "operator", "tenant-a"); w.Code != http.StatusRequestEntityTooLarge ||
		!strings.Contains(w.Body.String(), "too many certificates") {
		t.Fatalf("too many certificates = %d %s", w.Code, w.Body.String())
	}
	// JSON bundle wrapper works and uses the deterministic JSON source identity.
	jsonBody, err := json.Marshal(map[string]any{"certificates": []string{string(pem1)}})
	if err != nil {
		t.Fatal(err)
	}
	jsonAPI := &API{store: &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}}}}
	jsonReq := httptest.NewRequest(http.MethodPost, "/api/imports/pki?source=json:ca", strings.NewReader(string(jsonBody)))
	jsonReq = jsonReq.WithContext(context.WithValue(context.WithValue(context.WithValue(jsonReq.Context(), UserContextKey, "u"), RoleContextKey, "operator"), TenantContextKey, "tenant-a"))
	jsonW := httptest.NewRecorder()
	RequireRole([]string{"operator", "admin"})(http.HandlerFunc(jsonAPI.importPKI)).ServeHTTP(jsonW, jsonReq)
	if jsonW.Code != http.StatusCreated {
		t.Fatalf("JSON bundle import = %d %s", jsonW.Code, jsonW.Body.String())
	}
	var jsonResp map[string]any
	if err := json.Unmarshal(jsonW.Body.Bytes(), &jsonResp); err != nil {
		t.Fatal(err)
	}
	if jsonResp["format"] != "pki" || jsonResp["certificates"] != float64(1) || jsonResp["components"] != float64(1) ||
		jsonResp["host_uuid"] != importPKISourceHostUUID("json:ca") {
		t.Fatalf("JSON import response = %+v", jsonResp)
	}
}

func TestPKIScanChainValidationAndDuplicateHandling(t *testing.T) {
	now := time.Now().UTC()
	rootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTpl := pkiTestTemplate("Test Root", now.Add(-time.Hour), now.Add(365*24*time.Hour))
	rootTpl.IsCA = true
	rootTpl.BasicConstraintsValid = true
	rootTpl.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	rootCert, _ := pkiTestCertPEM(t, rootTpl, rootTpl, &rootKey.PublicKey, rootKey)

	otherKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTpl := pkiTestTemplate("Broken Leaf", now.Add(-time.Hour), now.Add(365*24*time.Hour))
	// Sign with a different key than the bundled issuer public key.
	leafCert, _ := pkiTestCertPEM(t, leafTpl, rootTpl, &leafKey.PublicKey, otherKey)
	scan := scanPKICertificates([]*x509.Certificate{rootCert, leafCert, leafCert}, now)
	if scan.Certificates != 2 || len(scan.Components) != 2 {
		t.Fatalf("duplicate certs not deduped: certificates=%d components=%d", scan.Certificates, len(scan.Components))
	}
	if scan.ChainErrors != 1 {
		t.Fatalf("chain errors = %d, want 1; issues=%+v", scan.ChainErrors, scan.Issues)
	}
	foundChain := false
	for _, issue := range scan.Issues {
		if issue.Rule == "PKI-CHAIN-SIGNATURE-INVALID" && issue.Severity == 4 && issue.AssetRef != "" && issue.Description != "" {
			foundChain = true
		}
	}
	if !foundChain {
		t.Fatalf("missing chain signature issue: %+v", scan.Issues)
	}
	// A self-signed root and a validly signed child bundle verify cleanly.
	validChildKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	validChildTpl := pkiTestTemplate("Valid Child", now.Add(-time.Hour), now.Add(365*24*time.Hour))
	validChild, _ := pkiTestCertPEM(t, validChildTpl, rootTpl, &validChildKey.PublicKey, rootKey)
	validScan := scanPKICertificates([]*x509.Certificate{rootCert, validChild}, now)
	if validScan.ChainErrors != 0 {
		t.Fatalf("valid chain reported errors: %+v", validScan.Issues)
	}
}
