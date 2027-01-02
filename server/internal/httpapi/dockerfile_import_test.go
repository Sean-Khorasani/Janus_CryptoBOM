package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/policy"
)

const sampleDockerfile = `# syntax=docker/dockerfile:1
FROM eclipse-temurin:17-jre AS runtime
ENV TLS_MIN_VERSION=1.1 \
    TLS_CIPHERS="TLS_AES_256_GCM_SHA384:RC4-SHA" \
    NODE_TLS_REJECT_UNAUTHORIZED=0 \
    DB_PASSWORD=TLSv1.0-RC4-SENSITIVE-DO-NOT-INGEST
ARG SSL_PROTOCOLS=TLSv1.0
RUN update-crypto-policies --set LEGACY
ENTRYPOINT ["java", "-jar", "/app.jar", "--tls-min-version", "1.0", "--ssl-ciphers", "3DES"]
FROM golang:1.24 AS build
ENV TLS_MIN_VERSION=1.3 TLS_CIPHERS="TLS_AES_256_GCM_SHA384"
ENTRYPOINT ["--tls-min-version=1.3"]
`

func TestImportDockerfileCreatesTelemetryAndFindings(t *testing.T) {
	st := &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}}}
	api := &API{store: st, engine: policy.NewEngine(policy.NIST2026Profile())}
	handler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.importDockerfile))
	req := httptest.NewRequest(http.MethodPost, "/api/imports/dockerfile?source=dockerfile%3Apayments-api", strings.NewReader(sampleDockerfile))
	req = req.WithContext(context.WithValue(context.WithValue(context.WithValue(req.Context(), UserContextKey, "op"), RoleContextKey, "operator"), TenantContextKey, "tenant-a"))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("dockerfile import = %d body=%s", w.Code, w.Body.String())
	}
	if st.tenant != "tenant-a" || st.agent == nil || st.telemetry == nil {
		t.Fatalf("missing captured import: tenant=%q agent=%+v telemetry=%+v", st.tenant, st.agent, st.telemetry)
	}
	wantHost := importDockerfileSourceHostUUID("dockerfile:payments-api")
	if !strings.HasPrefix(wantHost, "docker-") || st.agent.HostUuid != wantHost ||
		st.agent.Hostname != "dockerfile:payments-api" || st.agent.AgentVersion != "dockerfile-import" ||
		st.agent.OsName != "dockerfile" || len(st.agent.Capabilities) != 1 || st.agent.Capabilities[0] != "dockerfile-import" {
		t.Fatalf("agent registration = %+v want host %s", st.agent, wantHost)
	}
	if len(st.telemetry.Components) != 2 {
		t.Fatalf("components = %d, want 2", len(st.telemetry.Components))
	}
	comps := map[string]*pb.CbomComponent{}
	for _, comp := range st.telemetry.Components {
		comps[comp.BomRef] = comp
		if comp.ComponentType != "container-image" || comp.Language != "dockerfile" || !comp.Reachable ||
			!strings.HasPrefix(comp.FilePath, "dockerfile:") {
			t.Fatalf("malformed Dockerfile component: %+v", comp)
		}
	}
	runtimeComp := comps["dockerfile:stage:runtime"]
	if runtimeComp == nil || runtimeComp.Name != "runtime" || runtimeComp.Version != "eclipse-temurin:17-jre" ||
		runtimeComp.FilePath != "dockerfile:FROM eclipse-temurin:17-jre" {
		t.Fatalf("runtime component = %+v", runtimeComp)
	}
	buildComp := comps["dockerfile:stage:build"]
	if buildComp == nil || buildComp.Name != "build" || buildComp.Version != "golang:1.24" || len(buildComp.Algorithms) != 0 {
		t.Fatalf("build component = %+v", buildComp)
	}
	hasAlg := func(comp *pb.CbomComponent, name string) bool {
		if comp == nil {
			return false
		}
		for _, alg := range comp.Algorithms {
			if alg.Name == name {
				return true
			}
		}
		return false
	}
	for _, wantAlg := range []string{"TLSv1.1", "RC4", "TLSv1.0", "3DES"} {
		if !hasAlg(runtimeComp, wantAlg) {
			t.Fatalf("runtime component missing weak algorithm %s: %+v", wantAlg, runtimeComp.Algorithms)
		}
	}
	manual := map[string]int{}
	for _, finding := range st.telemetry.Findings {
		if strings.HasPrefix(finding.PolicyRuleId, "DOCKER-") {
			manual[finding.PolicyRuleId]++
			if !strings.HasPrefix(finding.FindingId, "docker-") || finding.AssetRef == "" ||
				finding.Description == "" || finding.MigrationProfile != "enable-tls13-hybrid" || finding.Severity != 4 {
				t.Fatalf("malformed Dockerfile finding: %+v", finding)
			}
		}
		if strings.Contains(finding.Description, "SENSITIVE-DO-NOT-INGEST") || strings.Contains(finding.Description, "DB_PASSWORD") {
			t.Fatalf("sensitive env leaked into finding: %+v", finding)
		}
	}
	wantRules := map[string]int{
		"DOCKER-TLS-WEAK-PROTOCOL": 3, "DOCKER-TLS-WEAK-CIPHER": 2,
		"DOCKER-TLS-VERIFY-DISABLED": 1, "DOCKER-CRYPTO-POLICY-LEGACY": 1,
	}
	for rule, want := range wantRules {
		if manual[rule] != want {
			t.Fatalf("manual rule %s = %d, want %d; all=%v", rule, manual[rule], want, manual)
		}
	}
	if len(manual) != len(wantRules) {
		t.Fatalf("unexpected manual rules: %v", manual)
	}
	if len(st.telemetry.Findings) < 7 {
		t.Fatalf("findings = %d, want at least 7", len(st.telemetry.Findings))
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["status"] != "imported" || resp["format"] != "dockerfile" || resp["tenant_id"] != "tenant-a" ||
		resp["host_uuid"] != wantHost || resp["stages"] != float64(2) || resp["components"] != float64(2) ||
		resp["weak_settings"] != float64(7) || resp["findings"] != float64(len(st.telemetry.Findings)) {
		t.Fatalf("dockerfile response = %+v", resp)
	}
	if len(st.audits) != 1 || st.audits[0].Action != "DOCKERFILE_IMPORT" ||
		!strings.Contains(st.audits[0].Details, "stages=2") ||
		!strings.Contains(st.audits[0].Details, "components=2") ||
		!strings.Contains(st.audits[0].Details, "weak_settings=7") ||
		!strings.Contains(st.audits[0].Details, "findings="+intStr(int64(len(st.telemetry.Findings)))) {
		t.Fatalf("audits = %+v", st.audits)
	}
	if got := importDockerfileSourceHostUUID("dockerfile:payments-api"); got != wantHost {
		t.Fatalf("source host uuid determinism: %s != %s", got, wantHost)
	}
}

func TestImportDockerfileValidationIsolationJSONAndRoleGuard(t *testing.T) {
	st := &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{"host-b": "tenant-b"}}}
	api := &API{store: st}
	handler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.importDockerfile))
	do := func(method, path, body, role, tenant string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req = req.WithContext(context.WithValue(context.WithValue(context.WithValue(req.Context(), UserContextKey, "u"), RoleContextKey, role), TenantContextKey, tenant))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	if w := do(http.MethodGet, "/api/imports/dockerfile?source=x", "", "operator", "tenant-a"); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET = %d", w.Code)
	}
	if w := do(http.MethodPost, "/api/imports/dockerfile?source=x", sampleDockerfile, "viewer", "tenant-a"); w.Code != http.StatusForbidden {
		t.Fatalf("viewer = %d", w.Code)
	}
	if w := do(http.MethodPost, "/api/imports/dockerfile", sampleDockerfile, "operator", "tenant-a"); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "host_uuid or source") {
		t.Fatalf("missing identity = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodPost, "/api/imports/dockerfile?host_uuid=host-b", sampleDockerfile, "operator", "tenant-a"); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant host = %d %s", w.Code, w.Body.String())
	}
	for _, tc := range []struct{ body, msg string }{
		{"", "Dockerfile is empty"},
		{"{", "invalid JSON Dockerfile bundle"},
		{"FROM alpine:3.20\nENV TLS_MIN_VERSION=1.1 \\\n", "dangling line continuation"},
		{"# only a comment\n", "contains no FROM stage"},
		{"ENV TLS_MIN_VERSION=1.1\n", "appears before FROM"},
		{"FROM alpine:3.20 AS dup\nFROM alpine:3.21 AS dup\n", "duplicate Dockerfile stage"},
		{"FROM\n", "missing an image reference"},
	} {
		w := do(http.MethodPost, "/api/imports/dockerfile?source=validate", tc.body, "operator", "tenant-a")
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tc.msg) {
			t.Fatalf("validation %q = %d %s, want 400 containing %q", tc.body, w.Code, w.Body.String(), tc.msg)
		}
	}
	tooMany := "FROM alpine:3.20\n" + strings.Repeat("RUN true\n", dockerfileImportMaxInstructions+1)
	if w := do(http.MethodPost, "/api/imports/dockerfile?source=many", tooMany, "operator", "tenant-a"); w.Code != http.StatusRequestEntityTooLarge ||
		!strings.Contains(w.Body.String(), "too many Dockerfile instructions") {
		t.Fatalf("too many instructions = %d %s", w.Code, w.Body.String())
	}
	jsonBody := `{"dockerfile":"FROM alpine:3.20\nENV TLS_MIN_VERSION=1.1\n"}`
	jsonAPI := &API{store: &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}}}}
	jsonReq := httptest.NewRequest(http.MethodPost, "/api/imports/dockerfile?source=docker:json", strings.NewReader(jsonBody))
	jsonReq = jsonReq.WithContext(context.WithValue(context.WithValue(context.WithValue(jsonReq.Context(), UserContextKey, "u"), RoleContextKey, "operator"), TenantContextKey, "tenant-a"))
	jsonW := httptest.NewRecorder()
	RequireRole([]string{"operator", "admin"})(http.HandlerFunc(jsonAPI.importDockerfile)).ServeHTTP(jsonW, jsonReq)
	if jsonW.Code != http.StatusCreated {
		t.Fatalf("JSON Dockerfile import = %d %s", jsonW.Code, jsonW.Body.String())
	}
	var jsonResp map[string]any
	if err := json.Unmarshal(jsonW.Body.Bytes(), &jsonResp); err != nil {
		t.Fatal(err)
	}
	if jsonResp["format"] != "dockerfile" || jsonResp["stages"] != float64(1) || jsonResp["components"] != float64(1) ||
		jsonResp["weak_settings"] != float64(1) || jsonResp["host_uuid"] != importDockerfileSourceHostUUID("docker:json") {
		t.Fatalf("JSON Dockerfile response = %+v", jsonResp)
	}
}
