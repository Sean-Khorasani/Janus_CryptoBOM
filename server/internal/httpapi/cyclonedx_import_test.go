package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/policy"
	"github.com/janus-cbom/janus/server/internal/store"
)

type sbomImportMockStore struct {
	*handlerMockStore
	agent     *pb.AgentRegistration
	telemetry *pb.CbomTelemetryPayload
	tenant    string
	audits    []store.AuditLog
	upsertErr error
	insertErr error
}

func (m *sbomImportMockStore) UpsertAgent(_ context.Context, reg *pb.AgentRegistration, _ string, tenantID string) error {
	if m.upsertErr != nil {
		return m.upsertErr
	}
	m.agent = reg
	m.tenant = tenantID
	return nil
}

func (m *sbomImportMockStore) InsertTelemetry(_ context.Context, payload *pb.CbomTelemetryPayload) error {
	if m.insertErr != nil {
		return m.insertErr
	}
	m.telemetry = payload
	return nil
}

func (m *sbomImportMockStore) InsertAuditLog(_ context.Context, entry *store.AuditLog) error {
	m.audits = append(m.audits, *entry)
	return nil
}

const sampleCycloneDX = `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "metadata": {"component": {"type": "application", "name": "demo-app"}},
  "components": [
    {
      "bom-ref": "pkg:crypto/rsa@1.0", "type": "library", "name": "RSA", "version": "1.0.0",
      "purl": "pkg:crypto/rsa@1.0",
      "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "pke", "parameterSetIdentifier": "2048"}}
    },
    {
      "bom-ref": "pkg:crypto/aes@2.0", "type": "library", "name": "AES", "version": "2.0.0",
      "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "ae", "parameterSetIdentifier": "256", "mode": "GCM"}},
      "components": [
        {
          "bom-ref": "pkg:crypto/ed25519@1", "type": "library", "name": "Ed25519", "version": "1",
          "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "signature", "curve": "Ed25519"}}
        }
      ]
    },
    {"bom-ref": "pkg:generic/helper@3", "type": "library", "name": "helper", "version": "3"}
  ]
}`

func TestImportCycloneDXCreatesTenantTelemetry(t *testing.T) {
	st := &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}}}
	api := &API{store: st, engine: policy.NewEngine(policy.NIST2026Profile())}
	handler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.importCycloneDX))

	req := httptest.NewRequest(http.MethodPost, "/api/imports/cyclonedx?source=repo%3Aorg%2Fapp", strings.NewReader(sampleCycloneDX))
	req = req.WithContext(context.WithValue(context.WithValue(context.WithValue(req.Context(), UserContextKey, "op"), RoleContextKey, "operator"), TenantContextKey, "tenant-a"))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("import = %d, body %s", w.Code, w.Body.String())
	}
	if st.tenant != "tenant-a" || st.agent == nil || st.telemetry == nil {
		t.Fatalf("missing captured data: tenant=%q agent=%+v telemetry=%+v", st.tenant, st.agent, st.telemetry)
	}
	wantHost := importSourceHostUUID("repo:org/app")
	if st.agent.HostUuid != wantHost || st.agent.Hostname != "repo:org/app" {
		t.Fatalf("unexpected agent: %+v", st.agent)
	}
	if len(st.telemetry.Components) != 4 {
		t.Fatalf("components = %d, want 4 (including nested)", len(st.telemetry.Components))
	}
	compByRef := map[string]*pb.CbomComponent{}
	for _, comp := range st.telemetry.Components {
		compByRef[comp.BomRef] = comp
	}
	rsa := compByRef["pkg:crypto/rsa@1.0"]
	if rsa == nil || len(rsa.Algorithms) != 1 || rsa.Algorithms[0].Name != "RSA-2048" || rsa.Purl != "pkg:crypto/rsa@1.0" {
		t.Fatalf("unexpected RSA component: %+v", rsa)
	}
	aes := compByRef["pkg:crypto/aes@2.0"]
	if aes == nil || len(aes.Algorithms) != 1 || aes.Algorithms[0].Name != "AES-256-GCM" {
		t.Fatalf("unexpected AES component: %+v", aes)
	}
	ed := compByRef["pkg:crypto/ed25519@1"]
	if ed == nil || len(ed.Algorithms) != 1 || ed.Algorithms[0].Name != "Ed25519" {
		t.Fatalf("unexpected nested component: %+v", ed)
	}
	if helper := compByRef["pkg:generic/helper@3"]; helper == nil || len(helper.Algorithms) != 0 {
		t.Fatalf("unexpected helper component: %+v", helper)
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["status"] != "imported" || resp["host_uuid"] != wantHost || resp["components"] != float64(4) || resp["algorithms"] != float64(3) || resp["findings"] != float64(1) {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if len(st.telemetry.Findings) != 1 || st.telemetry.Findings[0].PolicyRuleId != "JANUS-PQC-007" {
		t.Fatalf("expected policy findings on imported payload, got %+v", st.telemetry.Findings)
	}
	if len(st.audits) != 1 || st.audits[0].Action != "SBOM_IMPORT" || !strings.Contains(st.audits[0].Details, "components=4") || !strings.Contains(st.audits[0].Details, "algorithms=3") || !strings.Contains(st.audits[0].Details, "findings=1") {
		t.Fatalf("unexpected audits: %+v", st.audits)
	}
	if got := importSourceHostUUID("repo:org/app"); got != wantHost {
		t.Fatalf("source host uuid not deterministic: %s != %s", got, wantHost)
	}
}

func TestCycloneDXPrimitiveRoleAndKeyBitsMapping(t *testing.T) {
	roles := map[string]int32{
		"ae": pb.CryptoRoleSymmetric, "block-cipher": pb.CryptoRoleSymmetric,
		"hash": pb.CryptoRoleHash, "mac": pb.CryptoRoleMAC,
		"key-agree": pb.CryptoRoleKeyExchange, "kem": pb.CryptoRoleKEM,
		"pke": pb.CryptoRoleKEM, "signature": pb.CryptoRoleSignature,
		"kdf": pb.CryptoRoleKDF, "unknown": pb.CryptoRoleUnspecified,
	}
	for primitive, want := range roles {
		if got := cyclonedxCryptoRole(primitive); got != want {
			t.Fatalf("cyclonedxCryptoRole(%q) = %d, want %d", primitive, got, want)
		}
	}
	if got := cyclonedxKeyBits("2048"); got != 2048 {
		t.Fatalf("cyclonedxKeyBits(2048) = %d", got)
	}
	if got := cyclonedxKeyBits("P-256"); got != 0 {
		t.Fatalf("cyclonedxKeyBits(P-256) = %d, want 0", got)
	}
}

func TestImportCycloneDXGuardsAndErrors(t *testing.T) {
	st := &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{"foreign-host": "tenant-b"}}}
	api := &API{store: st}
	handler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.importCycloneDX))

	// Viewer role denied.
	req := httptest.NewRequest(http.MethodPost, "/api/imports/cyclonedx?source=x", strings.NewReader(sampleCycloneDX))
	req = req.WithContext(context.WithValue(context.WithValue(context.WithValue(req.Context(), UserContextKey, "v"), RoleContextKey, "viewer"), TenantContextKey, "tenant-a"))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer = %d, want 403", w.Code)
	}

	// Method and query validation.
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, iamCtxRequest(http.MethodGet, "/api/imports/cyclonedx?source=x", "", "op", "operator", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET = %d, want 405", w.Code)
	}
	for _, target := range []string{
		"/api/imports/cyclonedx",
		"/api/imports/cyclonedx?host_uuid=bad%07host",
		"/api/imports/cyclonedx?source=" + strings.Repeat("x", 129),
	} {
		w = httptest.NewRecorder()
		handler.ServeHTTP(w, iamCtxRequest(http.MethodPost, target, sampleCycloneDX, "op", "operator", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s = %d, want 400 (%s)", target, w.Code, w.Body.String())
		}
	}

	// Cross-tenant host_uuid rejected before any write.
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, iamCtxRequest(http.MethodPost, "/api/imports/cyclonedx?host_uuid=foreign-host", sampleCycloneDX, "op", "operator", "tenant-a"))
	if w.Code != http.StatusNotFound || st.agent != nil {
		t.Fatalf("cross-tenant host = %d agent=%+v, want 404/no write", w.Code, st.agent)
	}

	// Invalid documents.
	for _, body := range []string{
		`not-json`,
		`{"bomFormat":"SPDX","specVersion":"2.3","components":[{"name":"x"}]}`,
		`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`,
	} {
		w = httptest.NewRecorder()
		handler.ServeHTTP(w, iamCtxRequest(http.MethodPost, "/api/imports/cyclonedx?source=test", body, "op", "operator", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("body %q = %d, want 400 (%s)", body, w.Code, w.Body.String())
		}
	}

	// Store failures sanitized.
	st.upsertErr = errors.New("internal upsert dsn")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, iamCtxRequest(http.MethodPost, "/api/imports/cyclonedx?source=test", sampleCycloneDX, "op", "operator", "tenant-a"))
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "internal upsert dsn") {
		t.Fatalf("upsert error leaked: %d %s", w.Code, w.Body.String())
	}
	st.upsertErr = nil
	st.insertErr = errors.New("internal insert detail")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, iamCtxRequest(http.MethodPost, "/api/imports/cyclonedx?source=test", sampleCycloneDX, "op", "operator", "tenant-a"))
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "internal insert detail") {
		t.Fatalf("insert error leaked: %d %s", w.Code, w.Body.String())
	}
	if len(st.audits) != 0 {
		t.Fatalf("failed import should not audit: %+v", st.audits)
	}
}
