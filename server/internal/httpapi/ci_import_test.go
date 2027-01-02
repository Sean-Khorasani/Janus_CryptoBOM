package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/policy"
)

const sampleGitHubActionsWorkflow = `name: release
env:
  NODE_TLS_REJECT_UNAUTHORIZED: "0"
  API_TOKEN: "TLSv1.0 RC4-SENSITIVE-DO-NOT-INGEST"
  TLS_MIN_VERSION: "1.1"
jobs:
  build:
    env:
      SSL_CIPHERS: "AES128-SHA:3DES"
    steps:
      - name: legacy curl
        run: |
          export GIT_SSL_NO_VERIFY=1
          curl --tlsv1.0 --ciphers RC4-SHA https://example.test
          curl -k https://example.test/health
          sudo update-crypto-policies --set LEGACY
      - name: scope
        with:
          insecure: true
        run: echo ok
  safe:
    env:
      TLS_MIN_VERSION: "1.2"
    steps:
      - run: curl --tlsv1.2 --ciphers ECDHE-RSA-AES256-GCM-SHA384 https://example.test
`

const sampleGitLabCI = `stages: [test, deploy]
variables:
  NODE_TLS_REJECT_UNAUTHORIZED: "0"
  TLS_MIN_VERSION: "1.0"
.template:
  script:
    - curl -k https://example.test
test:
  variables:
    SSL_CIPHERS: "RC4-SHA"
  before_script:
    - git config --global http.sslVerify false
  script:
    - curl --tlsv1.1 --ciphers 3DES https://example.test
    - sudo update-crypto-policies --set LEGACY
  after_script:
    - echo done
deploy:
  script:
    - echo deploy
  variables:
    TLS_MIN_VERSION: "1.2"
`

func ciTestContext(req *http.Request, role, tenant string) *http.Request {
	return req.WithContext(context.WithValue(context.WithValue(context.WithValue(req.Context(), UserContextKey, "u"), RoleContextKey, role), TenantContextKey, tenant))
}

func TestImportCIWorkflowCreatesTelemetryAndFindings(t *testing.T) {
	cases := []struct {
		name       string
		source     string
		body       string
		provider   string
		jobs       int
		comps      int
		weak       int
		rules      map[string]int
		wantAlgs   map[string]map[string]bool
		auditLabel string
	}{
		{
			name: "github-actions", source: "ci:org/repo/.github/workflows/release.yml", body: sampleGitHubActionsWorkflow,
			provider: "github-actions", jobs: 2, comps: 3, weak: 10,
			rules: map[string]int{
				"CI-TLS-VERIFY-DISABLED":  3,
				"CI-TLS-WEAK-PROTOCOL":    2,
				"CI-TLS-WEAK-CIPHER":      4,
				"CI-CRYPTO-POLICY-LEGACY": 1,
			},
			wantAlgs: map[string]map[string]bool{
				"ci:github:workflow": {"TLSv1.1": true},
				"ci:github:build":    {"3DES": true, "SHA1": true, "TLSv1.0": true, "RC4": true},
				"ci:github:safe":     {},
			},
		},
		{
			name: "gitlab-ci", source: "ci:org/repo/.gitlab-ci.yml", body: sampleGitLabCI,
			provider: "gitlab-ci", jobs: 2, comps: 3, weak: 8,
			rules: map[string]int{
				"CI-TLS-VERIFY-DISABLED":  2,
				"CI-TLS-WEAK-PROTOCOL":    2,
				"CI-TLS-WEAK-CIPHER":      3,
				"CI-CRYPTO-POLICY-LEGACY": 1,
			},
			wantAlgs: map[string]map[string]bool{
				"ci:gitlab:variables": {"TLSv1.0": true},
				"ci:gitlab:test":      {"TLSv1.1": true, "RC4": true, "SHA1": true, "3DES": true},
				"ci:gitlab:deploy":    {},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}}}
			api := &API{store: st, engine: policy.NewEngine(policy.NIST2026Profile())}
			handler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.importCI))
			req := httptest.NewRequest(http.MethodPost, "/api/imports/ci?source="+strings.ReplaceAll(tc.source, "/", "%2F"), strings.NewReader(tc.body))
			req = ciTestContext(req, "operator", "tenant-a")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if w.Code != http.StatusCreated {
				t.Fatalf("ci import = %d body=%s", w.Code, w.Body.String())
			}
			if st.tenant != "tenant-a" || st.agent == nil || st.telemetry == nil {
				t.Fatalf("missing captured import: tenant=%q agent=%+v telemetry=%+v", st.tenant, st.agent, st.telemetry)
			}
			wantHost := importCISourceHostUUID(tc.source)
			if !strings.HasPrefix(wantHost, "ci-") || len(wantHost) != len("ci-")+12 || importCISourceHostUUID(tc.source) != wantHost {
				t.Fatalf("source host uuid = %q", wantHost)
			}
			if st.agent.HostUuid != wantHost || st.agent.Hostname != tc.source ||
				st.agent.AgentVersion != "ci-import" || st.agent.OsName != "ci" ||
				len(st.agent.Capabilities) != 1 || st.agent.Capabilities[0] != "ci-import" {
				t.Fatalf("agent registration = %+v want host %s", st.agent, wantHost)
			}
			comps := map[string]*pb.CbomComponent{}
			for _, comp := range st.telemetry.Components {
				comps[comp.BomRef] = comp
				if comp.Language != "ci-workflow" || !comp.Reachable || comp.ComponentType != "ci-job" ||
					!strings.HasPrefix(comp.BomRef, "ci:") || comp.FilePath != comp.BomRef {
					t.Fatalf("malformed CI component: %+v", comp)
				}
			}
			if len(comps) != tc.comps {
				t.Fatalf("components = %d, want %d: %v", len(comps), tc.comps, comps)
			}
			for ref, want := range tc.wantAlgs {
				comp := comps[ref]
				if comp == nil {
					t.Fatalf("missing component %s", ref)
				}
				got := map[string]bool{}
				for _, alg := range comp.Algorithms {
					got[alg.Name] = true
					if alg.Status != "weak-config" || alg.Family != "tls" {
						t.Fatalf("algorithm %+v on %s", alg, ref)
					}
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("%s algorithms = %v, want %v", ref, got, want)
				}
			}
			manualRules := map[string]int{}
			for _, finding := range st.telemetry.Findings {
				switch finding.PolicyRuleId {
				case "CI-TLS-WEAK-PROTOCOL", "CI-TLS-WEAK-CIPHER", "CI-TLS-VERIFY-DISABLED", "CI-CRYPTO-POLICY-LEGACY":
					manualRules[finding.PolicyRuleId]++
					if !strings.HasPrefix(finding.FindingId, "ci-") || finding.AssetRef == "" ||
						finding.Description == "" || finding.Severity != 4 ||
						finding.MigrationProfile != "enable-tls13-hybrid" {
						t.Fatalf("malformed CI finding: %+v", finding)
					}
				}
				if strings.Contains(finding.Description, "SENSITIVE-DO-NOT-INGEST") ||
					strings.Contains(finding.Description, "API_TOKEN") {
					t.Fatalf("finding leaked workflow content: %+v", finding)
				}
			}
			if !reflect.DeepEqual(manualRules, tc.rules) {
				t.Fatalf("manual rules = %v, want %v", manualRules, tc.rules)
			}
			if len(st.telemetry.Findings) < tc.weak {
				t.Fatalf("findings = %d, want at least %d", len(st.telemetry.Findings), tc.weak)
			}
			var resp map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			if resp["status"] != "imported" || resp["format"] != "ci" || resp["provider"] != tc.provider ||
				resp["tenant_id"] != "tenant-a" || resp["host_uuid"] != wantHost ||
				resp["hostname"] != tc.source || resp["jobs"] != float64(tc.jobs) ||
				resp["components"] != float64(tc.comps) || resp["weak_settings"] != float64(tc.weak) ||
				resp["findings"] != float64(len(st.telemetry.Findings)) {
				t.Fatalf("ci response = %+v", resp)
			}
			if len(st.audits) != 1 || st.audits[0].Action != "CI_IMPORT" ||
				!strings.Contains(st.audits[0].Details, "provider="+tc.provider) ||
				!strings.Contains(st.audits[0].Details, "jobs="+intStr(int64(tc.jobs))) ||
				!strings.Contains(st.audits[0].Details, "components="+intStr(int64(tc.comps))) ||
				!strings.Contains(st.audits[0].Details, "weak_settings="+intStr(int64(tc.weak))) ||
				!strings.Contains(st.audits[0].Details, "findings="+intStr(int64(len(st.telemetry.Findings)))) {
				t.Fatalf("audits = %+v", st.audits)
			}
		})
	}
}

func TestImportCIValidationIsolationAndRoleGuard(t *testing.T) {
	st := &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{"host-b": "tenant-b"}}}
	api := &API{store: st}
	handler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.importCI))
	do := func(method, path, body, role, tenant string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req = ciTestContext(req, role, tenant)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	if w := do(http.MethodGet, "/api/imports/ci?source=x", "", "operator", "tenant-a"); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET = %d", w.Code)
	}
	if w := do(http.MethodPost, "/api/imports/ci?source=x", sampleGitHubActionsWorkflow, "viewer", "tenant-a"); w.Code != http.StatusForbidden {
		t.Fatalf("viewer = %d", w.Code)
	}
	if w := do(http.MethodPost, "/api/imports/ci", sampleGitHubActionsWorkflow, "operator", "tenant-a"); w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "host_uuid or source") {
		t.Fatalf("missing identity = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodPost, "/api/imports/ci?host_uuid=host-b", sampleGitHubActionsWorkflow, "operator", "tenant-a"); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant host = %d %s", w.Code, w.Body.String())
	}
	var builder strings.Builder
	builder.WriteString("jobs:\n")
	for i := 0; i < ciImportMaxJobs+1; i++ {
		builder.WriteString("  j")
		builder.WriteString(intStr(int64(i)))
		builder.WriteString(":\n    steps:\n      - run: echo ok\n")
	}
	for _, tc := range []struct {
		body string
		code int
		msg  string
	}{
		{"", http.StatusBadRequest, "CI workflow is empty"},
		{"{bad", http.StatusBadRequest, "invalid CI YAML/JSON workflow"},
		{"a: 1\n---\nb: 2\n", http.StatusBadRequest, "single document"},
		{"[]", http.StatusBadRequest, "must be a mapping"},
		{"{}", http.StatusBadRequest, "contains no jobs"},
		{"stages: [build]\n", http.StatusBadRequest, "contains no jobs"},
		{"jobs: not-a-map", http.StatusBadRequest, "GitHub Actions jobs must be a mapping"},
		{builder.String(), http.StatusRequestEntityTooLarge, "too many CI jobs"},
	} {
		w := do(http.MethodPost, "/api/imports/ci?source=validate", tc.body, "operator", "tenant-a")
		label := tc.msg
		if len(tc.body) < 80 {
			label = tc.body
		}
		if w.Code != tc.code || !strings.Contains(w.Body.String(), tc.msg) {
			t.Fatalf("validation %q = %d %s, want %d containing %q", label, w.Code, w.Body.String(), tc.code, tc.msg)
		}
	}
	simple := `{"jobs":{"only":{"steps":[{"run":"npm config set strict-ssl false"}]}}}`
	simpleAPI := &API{store: &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}}}}
	req := httptest.NewRequest(http.MethodPost, "/api/imports/ci?host_uuid=host-simple", strings.NewReader(simple))
	req = ciTestContext(req, "operator", "tenant-a")
	w := httptest.NewRecorder()
	RequireRole([]string{"operator", "admin"})(http.HandlerFunc(simpleAPI.importCI)).ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("simple CI import = %d %s", w.Code, w.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["format"] != "ci" || resp["provider"] != "github-actions" || resp["jobs"] != float64(1) ||
		resp["components"] != float64(1) || resp["weak_settings"] != float64(1) ||
		resp["host_uuid"] != "host-simple" || resp["hostname"] != "ci-import" {
		t.Fatalf("simple CI response = %+v", resp)
	}
}

func TestCIHelperParsing(t *testing.T) {
	if !ciVerifyDisabled("NODE_TLS_REJECT_UNAUTHORIZED", "0") || !ciVerifyDisabled("PYTHONHTTPSVERIFY", "0") ||
		!ciVerifyDisabled("GIT_SSL_NO_VERIFY", "1") || ciVerifyDisabled("GIT_SSL_NO_VERIFY", "0") ||
		!ciVerifyDisabled("NPM_CONFIG_STRICT_SSL", "false") || !ciVerifyDisabled("skip_tls_verify", "true") ||
		ciVerifyDisabled("TLS_MIN_VERSION", "1.2") {
		t.Fatal("verify-disabled helper classification mismatch")
	}
	if !ciLineVerifyDisabled("curl -k https://example.test") ||
		!ciLineVerifyDisabled("curl --insecure https://example.test") ||
		!ciLineVerifyDisabled("wget --no-check-certificate https://example.test") ||
		!ciLineVerifyDisabled("git config --global http.sslVerify false") ||
		!ciLineVerifyDisabled("export GIT_SSL_NO_VERIFY=1") ||
		ciLineVerifyDisabled("curl --tlsv1.2 https://example.test") ||
		ciLineVerifyDisabled("npm config set strict-ssl true") {
		t.Fatal("script verify-disabled detection mismatch")
	}
	if !ciLineLegacyPolicy("sudo update-crypto-policies --set LEGACY") ||
		ciLineLegacyPolicy("sudo update-crypto-policies --set DEFAULT") ||
		ciLineLegacyPolicy("echo legacy") {
		t.Fatal("legacy crypto policy detection mismatch")
	}
}
