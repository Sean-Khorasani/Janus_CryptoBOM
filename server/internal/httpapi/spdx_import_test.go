package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/policy"
)

const sampleSPDX = `{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "demo-sbom",
  "packages": [
    {
      "SPDXID": "SPDXRef-Pkg-nginx", "name": "nginx", "versionInfo": "1.25.3",
      "primaryPackagePurpose": "APPLICATION",
      "externalRefs": [
        {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "locator": "pkg:deb/debian/nginx@1.25.3"}
      ]
    },
    {
      "SPDXID": "SPDXRef-Pkg-openssl", "name": "openssl", "versionInfo": "3.0.2",
      "primaryPackagePurpose": "LIBRARY"
    },
    {"SPDXID": "SPDXRef-Pkg-helper", "name": "helper", "packageFileName": "helper.bin"},
    {"name": "fallback-pkg"}
  ],
  "relationships": [
    {"spdxElementId": "SPDXRef-Pkg-nginx", "relationshipType": "DEPENDS_ON", "relatedSPDXElement": "SPDXRef-Pkg-openssl"},
    {"spdxElementId": "SPDXRef-Pkg-helper", "relationshipType": "DEPENDENCY_OF", "relatedSPDXElement": "SPDXRef-Pkg-nginx"},
    {"spdxElementId": "SPDXRef-Pkg-nginx", "relationshipType": "CONTAINS", "relatedSPDXElement": "SPDXRef-Pkg-openssl"}
  ]
}`

func TestImportSPDXCreatesTenantTelemetry(t *testing.T) {
	st := &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}}}
	api := &API{store: st, engine: policy.NewEngine(policy.NIST2026Profile())}
	handler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.importSPDX))

	req := httptest.NewRequest(http.MethodPost, "/api/imports/spdx?source=repo%3Aorg%2Fspdx", strings.NewReader(sampleSPDX))
	req = req.WithContext(context.WithValue(context.WithValue(context.WithValue(req.Context(), UserContextKey, "op"), RoleContextKey, "operator"), TenantContextKey, "tenant-a"))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("import = %d, body %s", w.Code, w.Body.String())
	}
	if st.tenant != "tenant-a" || st.agent == nil || st.telemetry == nil {
		t.Fatalf("missing captured data: tenant=%q agent=%+v telemetry=%+v", st.tenant, st.agent, st.telemetry)
	}
	wantHost := importSPDXSourceHostUUID("repo:org/spdx")
	if st.agent.HostUuid != wantHost || st.agent.Hostname != "repo:org/spdx" || st.agent.OsName != "spdx" || st.agent.OsVersion != "SPDX-2.3" {
		t.Fatalf("unexpected agent: %+v", st.agent)
	}
	if len(st.telemetry.Components) != 4 {
		t.Fatalf("components = %d, want 4", len(st.telemetry.Components))
	}
	byName := map[string]int{}
	for i, comp := range st.telemetry.Components {
		byName[comp.Name] = i
	}
	nginx := st.telemetry.Components[byName["nginx"]]
	if nginx.BomRef != "SPDXRef-Pkg-nginx" || nginx.Version != "1.25.3" || nginx.ComponentType != "application" ||
		nginx.Purl != "pkg:deb/debian/nginx@1.25.3" || len(nginx.Dependencies) != 2 ||
		nginx.Dependencies[0] != "SPDXRef-Pkg-openssl" || nginx.Dependencies[1] != "SPDXRef-Pkg-helper" {
		t.Fatalf("unexpected nginx component: %+v", nginx)
	}
	helper := st.telemetry.Components[byName["helper"]]
	if helper.Version != "helper.bin" || helper.ComponentType != "library" {
		t.Fatalf("unexpected helper component: %+v", helper)
	}
	fallback := st.telemetry.Components[byName["fallback-pkg"]]
	if fallback.BomRef != "spdx:fallback-pkg@#3" {
		t.Fatalf("unexpected fallback bom-ref: %q", fallback.BomRef)
	}

	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["status"] != "imported" || resp["format"] != "spdx" || resp["spec_version"] != "SPDX-2.3" ||
		resp["host_uuid"] != wantHost || resp["components"] != float64(4) || resp["algorithms"] != float64(0) ||
		resp["dependencies"] != float64(2) || resp["findings"] != float64(1) {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if len(st.telemetry.Findings) != 1 || st.telemetry.Findings[0].PolicyRuleId != "CVE-2023-3446" {
		t.Fatalf("expected local advisory finding on imported SPDX payload, got %+v", st.telemetry.Findings)
	}
	if len(st.audits) != 1 || st.audits[0].Action != "SBOM_IMPORT" ||
		!strings.Contains(st.audits[0].Details, "format=spdx") ||
		!strings.Contains(st.audits[0].Details, "spec=SPDX-2.3") ||
		!strings.Contains(st.audits[0].Details, "dependencies=2") ||
		!strings.Contains(st.audits[0].Details, "findings=1") {
		t.Fatalf("unexpected audits: %+v", st.audits)
	}
	if got := importSPDXSourceHostUUID("repo:org/spdx"); got != wantHost || got == importSourceHostUUID("repo:org/spdx") {
		t.Fatalf("spdx source host uuid = %s (cdx %s)", got, importSourceHostUUID("repo:org/spdx"))
	}
}

func TestImportSPDXGuardsAndErrors(t *testing.T) {
	st := &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{"foreign-host": "tenant-b"}}}
	api := &API{store: st}
	handler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.importSPDX))

	req := httptest.NewRequest(http.MethodPost, "/api/imports/spdx?source=x", strings.NewReader(sampleSPDX))
	req = req.WithContext(context.WithValue(context.WithValue(context.WithValue(req.Context(), UserContextKey, "v"), RoleContextKey, "viewer"), TenantContextKey, "tenant-a"))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer = %d, want 403", w.Code)
	}
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, iamCtxRequest(http.MethodGet, "/api/imports/spdx?source=x", "", "op", "operator", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET = %d, want 405", w.Code)
	}
	for _, target := range []string{
		"/api/imports/spdx",
		"/api/imports/spdx?host_uuid=bad%07host",
		"/api/imports/spdx?source=" + strings.Repeat("x", 129),
	} {
		w = httptest.NewRecorder()
		handler.ServeHTTP(w, iamCtxRequest(http.MethodPost, target, sampleSPDX, "op", "operator", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s = %d, want 400 (%s)", target, w.Code, w.Body.String())
		}
	}
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, iamCtxRequest(http.MethodPost, "/api/imports/spdx?host_uuid=foreign-host", sampleSPDX, "op", "operator", "tenant-a"))
	if w.Code != http.StatusNotFound || st.agent != nil {
		t.Fatalf("cross-tenant host = %d agent=%+v, want 404/no write", w.Code, st.agent)
	}

	var many strings.Builder
	many.WriteString(`{"spdxVersion":"SPDX-2.3","packages":[`)
	for i := 0; i < spdxImportMaxComps+1; i++ {
		if i > 0 {
			many.WriteByte(',')
		}
		many.WriteString(`{"name":"p"}`)
	}
	many.WriteString(`]}`)
	for _, tc := range []struct {
		body string
		want int
	}{
		{`not-json`, http.StatusBadRequest},
		{`{"spdxVersion":"SPDX-1.2","packages":[{"name":"x"}]}`, http.StatusBadRequest},
		{`{"spdxVersion":"SPDX-2.3","packages":[]}`, http.StatusBadRequest},
		{many.String(), http.StatusRequestEntityTooLarge},
	} {
		w = httptest.NewRecorder()
		handler.ServeHTTP(w, iamCtxRequest(http.MethodPost, "/api/imports/spdx?source=test", tc.body, "op", "operator", "tenant-a"))
		if w.Code != tc.want {
			t.Fatalf("body len %d = %d, want %d (%s)", len(tc.body), w.Code, tc.want, w.Body.String())
		}
	}

	st.upsertErr = errors.New("internal upsert dsn")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, iamCtxRequest(http.MethodPost, "/api/imports/spdx?source=test", sampleSPDX, "op", "operator", "tenant-a"))
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "internal upsert dsn") {
		t.Fatalf("upsert error leaked: %d %s", w.Code, w.Body.String())
	}
	st.upsertErr = nil
	st.insertErr = errors.New("internal insert detail")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, iamCtxRequest(http.MethodPost, "/api/imports/spdx?source=test", sampleSPDX, "op", "operator", "tenant-a"))
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "internal insert detail") {
		t.Fatalf("insert error leaked: %d %s", w.Code, w.Body.String())
	}
	if len(st.audits) != 0 {
		t.Fatalf("failed import should not audit: %+v", st.audits)
	}
}
