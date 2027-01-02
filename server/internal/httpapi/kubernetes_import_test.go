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

const sampleKubernetesManifest = `apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
  namespace: prod
  annotations:
    nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1.1 TLSv1.2"
    nginx.ingress.kubernetes.io/ssl-ciphers: "ECDHE-RSA-AES128-GCM-SHA256:RC4-SHA"
    nginx.ingress.kubernetes.io/ssl-redirect: "true"
spec:
  tls:
    - hosts: ["app.example.com"]
      secretName: web-tls
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: nginx-config
  namespace: prod
data:
  nginx.conf: |
    server {
      ssl_protocols TLSv1.0 TLSv1.2;
      ssl_ciphers 'ECDHE-RSA-AES128-GCM-SHA256:3DES';
    }
  password: "TLSv1.1 RC4-SENSITIVE-DO-NOT-INGEST"
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
spec:
  template:
    spec:
      initContainers:
        - name: init
          args: ["--tls-min-version", "1.0"]
      containers:
        - name: api
          image: example/api:1
          env:
            - name: TLS_MIN_VERSION
              value: "1.0"
            - name: UNRELATED_SETTING
              value: "TLSv1.1"
          args:
            - --tls-min-version=1.1
            - --listen=:8443
        - name: safe
          args:
            - --tls-min-version=1.3
            - --ssl-ciphers=TLS_AES_256_GCM_SHA384
---
apiVersion: v1
kind: Secret
metadata:
  name: tls-secret
  namespace: prod
type: kubernetes.io/tls
data:
  tls.crt: redacted-fixture-cert
  tls.key: redacted-fixture-key
---
apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: Service
    metadata:
      name: svc
      namespace: prod
`

func TestImportKubernetesManifestCreatesTelemetryAndFindings(t *testing.T) {
	st := &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}}}
	api := &API{store: st, engine: policy.NewEngine(policy.NIST2026Profile())}
	handler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.importKubernetes))
	req := httptest.NewRequest(http.MethodPost, "/api/imports/kubernetes?source=k8s%3Aprod%2Fcluster", strings.NewReader(sampleKubernetesManifest))
	req = req.WithContext(context.WithValue(context.WithValue(context.WithValue(req.Context(), UserContextKey, "op"), RoleContextKey, "operator"), TenantContextKey, "tenant-a"))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("import = %d body=%s", w.Code, w.Body.String())
	}
	if st.tenant != "tenant-a" || st.agent == nil || st.telemetry == nil {
		t.Fatalf("missing captured import: tenant=%q agent=%+v telemetry=%+v", st.tenant, st.agent, st.telemetry)
	}
	wantHost := importKubernetesSourceHostUUID("k8s:prod/cluster")
	if st.agent.HostUuid != wantHost || st.agent.Hostname != "k8s:prod/cluster" ||
		st.agent.AgentVersion != "kubernetes-import" || st.agent.OsName != "kubernetes" {
		t.Fatalf("agent registration = %+v want host %s", st.agent, wantHost)
	}
	if !strings.HasPrefix(wantHost, "k8s-") {
		t.Fatalf("host uuid = %q, want k8s- prefix", wantHost)
	}

	comps := map[string]*pb.CbomComponent{}
	for _, comp := range st.telemetry.Components {
		comps[comp.BomRef] = comp
	}
	for _, ref := range []string{
		"k8s:Ingress/prod/web",
		"k8s:Ingress/prod/web#tls/web-tls",
		"k8s:ConfigMap/prod/nginx-config",
		"k8s:Deployment/prod/api/container/init",
		"k8s:Deployment/prod/api/container/api",
		"k8s:Deployment/prod/api/container/safe",
	} {
		if comps[ref] == nil {
			t.Fatalf("missing component %q (have %v)", ref, len(comps))
		}
	}
	if len(comps) != 6 {
		t.Fatalf("components = %d, want 6: %v", len(comps), comps)
	}
	hasAlg := func(ref, name string) bool {
		comp := comps[ref]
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
	for _, pair := range [][2]string{
		{"k8s:Ingress/prod/web", "TLSv1.1"},
		{"k8s:Ingress/prod/web", "RC4"},
		{"k8s:ConfigMap/prod/nginx-config", "TLSv1.0"},
		{"k8s:ConfigMap/prod/nginx-config", "3DES"},
		{"k8s:Deployment/prod/api/container/api", "TLSv1.0"},
		{"k8s:Deployment/prod/api/container/api", "TLSv1.1"},
	} {
		if !hasAlg(pair[0], pair[1]) {
			t.Fatalf("component %s missing weak algorithm %s: %+v", pair[0], pair[1], comps[pair[0]].Algorithms)
		}
	}
	if algs := comps["k8s:Deployment/prod/api/container/safe"].Algorithms; len(algs) != 0 {
		t.Fatalf("safe container should have no weak algorithms: %+v", algs)
	}

	manualRules := map[string]int{}
	for _, finding := range st.telemetry.Findings {
		switch finding.PolicyRuleId {
		case "K8S-TLS-WEAK-PROTOCOL", "K8S-TLS-WEAK-CIPHER":
			manualRules[finding.PolicyRuleId]++
			if !strings.HasPrefix(finding.FindingId, "k8s-") || finding.AssetRef == "" || finding.Description == "" {
				t.Fatalf("malformed k8s finding: %+v", finding)
			}
			if finding.Severity != 4 || finding.MigrationProfile != "enable-tls13-hybrid" {
				t.Fatalf("k8s finding metadata = %+v", finding)
			}
		}
	}
	// Weak settings: ingress protocol+RC4, configmap protocol+3DES, init arg 1.0,
	// api env 1.0, api arg 1.1 = 7 total.
	if manualRules["K8S-TLS-WEAK-PROTOCOL"] != 5 || manualRules["K8S-TLS-WEAK-CIPHER"] != 2 {
		t.Fatalf("manual k8s findings = %v, all=%+v", manualRules, st.telemetry.Findings)
	}
	for _, finding := range st.telemetry.Findings {
		if strings.Contains(finding.Description, "SENSITIVE-DO-NOT-INGEST") ||
			strings.Contains(finding.Description, "redacted-fixture-cert") || strings.Contains(finding.Description, "redacted-fixture-key") {
			t.Fatalf("finding leaked secret/config value: %+v", finding)
		}
	}

	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["status"] != "imported" || resp["format"] != "kubernetes" || resp["tenant_id"] != "tenant-a" ||
		resp["host_uuid"] != wantHost || resp["resources"] != float64(6) || resp["components"] != float64(6) ||
		resp["weak_settings"] != float64(7) || resp["findings"] != float64(len(st.telemetry.Findings)) {
		t.Fatalf("response = %+v", resp)
	}
	if len(st.telemetry.Findings) < 7 {
		t.Fatalf("findings = %d, want at least 7", len(st.telemetry.Findings))
	}
	if len(st.audits) != 1 || st.audits[0].Action != "KUBERNETES_IMPORT" ||
		!strings.Contains(st.audits[0].Details, "resources=6") ||
		!strings.Contains(st.audits[0].Details, "weak_settings=7") ||
		!strings.Contains(st.audits[0].Details, "findings="+intStr(int64(len(st.telemetry.Findings)))) {
		t.Fatalf("audits = %+v", st.audits)
	}
	if got := importKubernetesSourceHostUUID("k8s:prod/cluster"); got != wantHost {
		t.Fatalf("source host uuid determinism: %s != %s", got, wantHost)
	}
}

func TestImportKubernetesValidationIsolationAndRoleGuard(t *testing.T) {
	st := &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{"host-b": "tenant-b"}}}
	api := &API{store: st}
	handler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.importKubernetes))
	do := func(method, path, body, role, tenant string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req = req.WithContext(context.WithValue(context.WithValue(context.WithValue(req.Context(), UserContextKey, "u"), RoleContextKey, role), TenantContextKey, tenant))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	if w := do(http.MethodGet, "/api/imports/kubernetes?source=x", "", "operator", "tenant-a"); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET = %d", w.Code)
	}
	if w := do(http.MethodPost, "/api/imports/kubernetes?source=x", sampleKubernetesManifest, "viewer", "tenant-a"); w.Code != http.StatusForbidden {
		t.Fatalf("viewer = %d", w.Code)
	}
	if w := do(http.MethodPost, "/api/imports/kubernetes", sampleKubernetesManifest, "operator", "tenant-a"); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "host_uuid or source") {
		t.Fatalf("missing identity = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodPost, "/api/imports/kubernetes?host_uuid=host-b", sampleKubernetesManifest, "operator", "tenant-a"); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant host = %d %s", w.Code, w.Body.String())
	}
	for _, tc := range []struct{ body, msg string }{
		{"", "manifest is empty"},
		{"apiVersion: v1\nkind: Service\nmetadata:\n  name: x\n", "\"status\":\"imported\""},
		{"apiVersion: v1\nmetadata:\n  name: no-kind\n", "contains no Kubernetes objects"},
		{"kind: [unterminated", "invalid Kubernetes"},
		{"- just\n- a\n- list\n", "manifest document must be a Kubernetes object"},
	} {
		w := do(http.MethodPost, "/api/imports/kubernetes?source=validate", tc.body, "operator", "tenant-a")
		if tc.msg == "\"status\":\"imported\"" {
			if w.Code != http.StatusCreated {
				t.Fatalf("valid manifest %q = %d %s", tc.body, w.Code, w.Body.String())
			}
			continue
		}
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tc.msg) {
			t.Fatalf("validation %q = %d %s, want 400 %q", tc.body, w.Code, w.Body.String(), tc.msg)
		}
	}
}

func TestKubernetesWeakTokenHelpers(t *testing.T) {
	for _, tc := range []struct {
		value, hint string
		want        string
	}{
		{"TLSv1.0", "ssl_protocols", "TLSv1.0"},
		{"TLSv1.1 TLSv1.2", "ssl_protocols", "TLSv1.1"},
		{"1.0", "TLS_MIN_VERSION", "TLSv1.0"},
		{"VersionTLS11", "tls-min-version", "TLSv1.1"},
		{"SSLv3", "ssl_protocols", "SSLv3"},
		{"TLSv1.3", "ssl_protocols", ""},
		{"1.3", "TLS_MIN_VERSION", ""},
		{"TLSv1.2", "ssl_protocols", ""},
		{"1.1", "unrelated", ""},
	} {
		got := k8sWeakProtocolVersions(tc.value, tc.hint)
		if tc.want == "" {
			if len(got) != 0 {
				t.Fatalf("protocols(%q,%q) = %v, want none", tc.value, tc.hint, got)
			}
			continue
		}
		found := false
		for _, token := range got {
			if token == tc.want {
				found = true
			}
		}
		if !found {
			t.Fatalf("protocols(%q,%q) = %v, want %s", tc.value, tc.hint, got, tc.want)
		}
	}
	if got := k8sWeakCipherTokens("TLS_AES_256_GCM_SHA384:ECDHE-RSA-AES128-GCM-SHA256"); len(got) != 0 {
		t.Fatalf("strong ciphers = %v", got)
	}
	got := k8sWeakCipherTokens("ECDHE-RSA-AES128-GCM-SHA256:RC4-SHA:3DES:NULL:MD5")
	joined := strings.Join(got, ",")
	for _, want := range []string{"RC4", "3DES", "NULL", "MD5"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("weak ciphers %q missing %s", joined, want)
		}
	}
}
