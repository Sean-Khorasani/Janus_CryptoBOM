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

const sampleTerraformPlan = `{
  "format_version": "1.2",
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_lb_listener.web",
          "type": "aws_lb_listener",
          "name": "web",
          "values": {"protocol": "HTTPS", "ssl_policy": "ELBSecurityPolicy-TLS-1-1-2017-01"}
        },
        {
          "address": "aws_lb_listener.old",
          "type": "aws_lb_listener",
          "name": "old",
          "values": {"ssl_policy": "ELBSecurityPolicy-2016-08"}
        },
        {
          "address": "aws_cloudfront_distribution.cdn",
          "type": "aws_cloudfront_distribution",
          "name": "cdn",
          "values": {"viewer_certificate": {"minimum_protocol_version": "TLSv1_2016_08"}}
        },
        {
          "address": "aws_kms_key.app",
          "type": "aws_kms_key",
          "name": "app",
          "values": {"key_spec": "RSA_2048", "description": "TLSv1.1 RC4-SENSITIVE-DO-NOT-INGEST"}
        },
        {
          "address": "aws_acm_certificate.legacy",
          "type": "aws_acm_certificate",
          "name": "legacy",
          "values": {"key_algorithm": "RSA_1024"}
        },
        {
          "address": "tls_private_key.legacy",
          "type": "tls_private_key",
          "name": "legacy",
          "values": {"algorithm": "RSA", "rsa_bits": 1024}
        },
        {
          "address": "helm_release.legacy",
          "type": "helm_release",
          "name": "legacy",
          "values": {"skip_tls_verify": true}
        },
        {
          "address": "aws_lb_listener.safe",
          "type": "aws_lb_listener",
          "name": "safe",
          "values": {"ssl_policy": "ELBSecurityPolicy-TLS13-1-2-2021-06"}
        },
        {
          "address": "aws_kms_key.safe",
          "type": "aws_kms_key",
          "name": "safe",
          "values": {"key_spec": "SYMMETRIC_DEFAULT"}
        },
        {
          "address": "aws_secretsmanager_secret_version.legacy",
          "type": "aws_secretsmanager_secret_version",
          "name": "legacy",
          "values": {"secret_string": "TLSv1.0 RC4-SENSITIVE-DO-NOT-INGEST"}
        }
      ],
      "child_modules": [
        {
          "address": "module.db",
          "resources": [
            {
              "address": "module.db.aws_db_instance.main",
              "type": "aws_db_instance",
              "name": "main",
              "values": {"engine": "postgres"}
            }
          ]
        }
      ]
    }
  },
  "resource_changes": [{"address": "aws_kms_key.app", "change": {"after_sensitive": {"description": true}}}]
}`

func TestImportTerraformPlanCreatesTelemetryAndFindings(t *testing.T) {
	st := &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}}}
	api := &API{store: st, engine: policy.NewEngine(policy.NIST2026Profile())}
	handler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.importTerraform))
	req := httptest.NewRequest(http.MethodPost, "/api/imports/terraform?source=tf%3Aprod%2Fpayments", strings.NewReader(sampleTerraformPlan))
	req = req.WithContext(context.WithValue(context.WithValue(context.WithValue(req.Context(), UserContextKey, "op"), RoleContextKey, "operator"), TenantContextKey, "tenant-a"))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("terraform import = %d body=%s", w.Code, w.Body.String())
	}
	if st.tenant != "tenant-a" || st.agent == nil || st.telemetry == nil {
		t.Fatalf("missing captured import: tenant=%q agent=%+v telemetry=%+v", st.tenant, st.agent, st.telemetry)
	}
	wantHost := importTerraformSourceHostUUID("tf:prod/payments")
	if !strings.HasPrefix(wantHost, "tf-") || importTerraformSourceHostUUID("tf:prod/payments") != wantHost {
		t.Fatalf("source host uuid = %q", wantHost)
	}
	if st.agent.HostUuid != wantHost || st.agent.Hostname != "tf:prod/payments" ||
		st.agent.AgentVersion != "terraform-import" || st.agent.OsName != "terraform" ||
		len(st.agent.Capabilities) != 1 || st.agent.Capabilities[0] != "terraform-import" {
		t.Fatalf("agent registration = %+v want host %s", st.agent, wantHost)
	}
	comps := map[string]*pb.CbomComponent{}
	for _, comp := range st.telemetry.Components {
		comps[comp.BomRef] = comp
		if comp.Language != "terraform" || !comp.Reachable || !strings.HasPrefix(comp.BomRef, "terraform:") {
			t.Fatalf("malformed Terraform component: %+v", comp)
		}
	}
	if len(comps) != 11 {
		t.Fatalf("components = %d, want 11: %v", len(comps), comps)
	}
	kms := comps["terraform:aws_kms_key.app"]
	if kms == nil || kms.Name != "aws_kms_key.app" || kms.Version != "aws_kms_key" ||
		kms.ComponentType != "aws_kms_key" || kms.FilePath != kms.BomRef {
		t.Fatalf("kms component = %+v", kms)
	}
	hasAlg := func(comp *pb.CbomComponent, name string, quantum bool) bool {
		if comp == nil {
			return false
		}
		for _, alg := range comp.Algorithms {
			if alg.Name == name {
				return alg.QuantumVulnerable == quantum
			}
		}
		return false
	}
	if !hasAlg(kms, "RSA-2048", true) {
		t.Fatalf("kms algorithms = %+v", kms.Algorithms)
	}
	acm := comps["terraform:aws_acm_certificate.legacy"]
	if !hasAlg(acm, "RSA-1024", true) || len(acm.Algorithms) != 1 || acm.Algorithms[0].Status != "weak-config" {
		t.Fatalf("acm algorithms = %+v", acm.Algorithms)
	}
	tlsKey := comps["terraform:tls_private_key.legacy"]
	if !hasAlg(tlsKey, "RSA-1024", true) || len(tlsKey.Algorithms) != 1 || tlsKey.Algorithms[0].Status != "weak-config" {
		t.Fatalf("tls private key algorithms = %+v", tlsKey.Algorithms)
	}
	for _, ref := range []string{
		"terraform:aws_lb_listener.safe",
		"terraform:aws_kms_key.safe",
		"terraform:aws_secretsmanager_secret_version.legacy",
		"terraform:module.db.aws_db_instance.main",
	} {
		if comp := comps[ref]; comp == nil || len(comp.Algorithms) != 0 {
			t.Fatalf("safe/inventory component %s = %+v", ref, comp)
		}
	}
	manualRules := map[string]int{}
	for _, finding := range st.telemetry.Findings {
		switch finding.PolicyRuleId {
		case "TF-TLS-WEAK-PROTOCOL", "TF-TLS-WEAK-CIPHER", "TF-LEGACY-TLS-POLICY",
			"TF-TLS-VERIFY-DISABLED", "TF-QUANTUM-VULNERABLE-KEY", "TF-WEAK-KEY-SIZE":
			manualRules[finding.PolicyRuleId]++
			if !strings.HasPrefix(finding.FindingId, "tf-") || finding.AssetRef == "" ||
				finding.Description == "" || finding.Severity != 4 {
				t.Fatalf("malformed Terraform finding: %+v", finding)
			}
			if finding.PolicyRuleId == "TF-QUANTUM-VULNERABLE-KEY" || finding.PolicyRuleId == "TF-WEAK-KEY-SIZE" {
				if finding.MigrationProfile != "pqc-certificate-migration" {
					t.Fatalf("key finding profile = %+v", finding)
				}
			} else if finding.MigrationProfile != "enable-tls13-hybrid" {
				t.Fatalf("TLS finding profile = %+v", finding)
			}
		}
		if strings.Contains(finding.Description, "SENSITIVE-DO-NOT-INGEST") ||
			strings.Contains(finding.Description, "secret_string") {
			t.Fatalf("finding leaked plan content: %+v", finding)
		}
	}
	wantRules := map[string]int{
		"TF-TLS-WEAK-PROTOCOL":      2,
		"TF-LEGACY-TLS-POLICY":      1,
		"TF-TLS-VERIFY-DISABLED":    1,
		"TF-QUANTUM-VULNERABLE-KEY": 3,
		"TF-WEAK-KEY-SIZE":          2,
	}
	if !reflect.DeepEqual(manualRules, wantRules) {
		t.Fatalf("manual rules = %v, want %v", manualRules, wantRules)
	}
	if len(st.telemetry.Findings) < 9 {
		t.Fatalf("findings = %d, want at least 9", len(st.telemetry.Findings))
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["status"] != "imported" || resp["format"] != "terraform" || resp["tenant_id"] != "tenant-a" ||
		resp["host_uuid"] != wantHost || resp["hostname"] != "tf:prod/payments" ||
		resp["resources"] != float64(11) || resp["components"] != float64(11) ||
		resp["weak_settings"] != float64(9) || resp["quantum_vulnerable"] != float64(3) ||
		resp["findings"] != float64(len(st.telemetry.Findings)) {
		t.Fatalf("terraform response = %+v", resp)
	}
	if len(st.audits) != 1 || st.audits[0].Action != "TERRAFORM_IMPORT" ||
		!strings.Contains(st.audits[0].Details, "resources=11") ||
		!strings.Contains(st.audits[0].Details, "components=11") ||
		!strings.Contains(st.audits[0].Details, "weak_settings=9") ||
		!strings.Contains(st.audits[0].Details, "quantum_vulnerable=3") ||
		!strings.Contains(st.audits[0].Details, "findings="+intStr(int64(len(st.telemetry.Findings)))) {
		t.Fatalf("audits = %+v", st.audits)
	}
}

func TestImportTerraformValidationIsolationAndRoleGuard(t *testing.T) {
	st := &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{"host-b": "tenant-b"}}}
	api := &API{store: st}
	handler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.importTerraform))
	do := func(method, path, body, role, tenant string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req = req.WithContext(context.WithValue(context.WithValue(context.WithValue(req.Context(), UserContextKey, "u"), RoleContextKey, role), TenantContextKey, tenant))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	if w := do(http.MethodGet, "/api/imports/terraform?source=x", "", "operator", "tenant-a"); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET = %d", w.Code)
	}
	if w := do(http.MethodPost, "/api/imports/terraform?source=x", sampleTerraformPlan, "viewer", "tenant-a"); w.Code != http.StatusForbidden {
		t.Fatalf("viewer = %d", w.Code)
	}
	if w := do(http.MethodPost, "/api/imports/terraform", sampleTerraformPlan, "operator", "tenant-a"); w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "host_uuid or source") {
		t.Fatalf("missing identity = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodPost, "/api/imports/terraform?host_uuid=host-b", sampleTerraformPlan, "operator", "tenant-a"); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant host = %d %s", w.Code, w.Body.String())
	}
	var builder strings.Builder
	builder.WriteString(`{"resources":[`)
	for i := 0; i < terraformImportMaxResources+1; i++ {
		if i > 0 {
			builder.WriteString(",")
		}
		builder.WriteString(`{"type":"aws_s3_bucket","name":"b`)
		builder.WriteString(intStr(int64(i)))
		builder.WriteString(`","values":{}}`)
	}
	builder.WriteString(`]}`)
	for _, tc := range []struct {
		body string
		code int
		msg  string
	}{
		{"", http.StatusBadRequest, "plan is empty"},
		{"{bad", http.StatusBadRequest, "invalid Terraform plan JSON"},
		{"[]", http.StatusBadRequest, "must be a JSON object"},
		{"{}", http.StatusBadRequest, "missing planned_values"},
		{`{"planned_values":{}}`, http.StatusBadRequest, "missing root_module"},
		{`{"planned_values":{"root_module":{"resources":[123]}}}`, http.StatusBadRequest, "must be an object"},
		{`{"planned_values":{"root_module":{"resources":[{"name":"x"}]}}}`, http.StatusBadRequest, "missing type"},
		{`{"planned_values":{"root_module":{"resources":[]}}}`, http.StatusBadRequest, "no planned resources"},
		{builder.String(), http.StatusRequestEntityTooLarge, "too many Terraform planned resources"},
	} {
		w := do(http.MethodPost, "/api/imports/terraform?source=validate", tc.body, "operator", "tenant-a")
		if w.Code != tc.code || !strings.Contains(w.Body.String(), tc.msg) {
			t.Fatalf("validation %q = %d %s, want %d containing %q", tc.body[:min(len(tc.body), 60)], w.Code, w.Body.String(), tc.code, tc.msg)
		}
	}
	simple := `{"resources":[{"type":"aws_kms_key","name":"k","values":{"key_spec":"RSA_2048"}}]}`
	simpleAPI := &API{store: &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}}}}
	req := httptest.NewRequest(http.MethodPost, "/api/imports/terraform?source=tf:simple", strings.NewReader(simple))
	req = req.WithContext(context.WithValue(context.WithValue(context.WithValue(req.Context(), UserContextKey, "u"), RoleContextKey, "operator"), TenantContextKey, "tenant-a"))
	w := httptest.NewRecorder()
	RequireRole([]string{"operator", "admin"})(http.HandlerFunc(simpleAPI.importTerraform)).ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("simple Terraform import = %d %s", w.Code, w.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["format"] != "terraform" || resp["resources"] != float64(1) || resp["components"] != float64(1) ||
		resp["weak_settings"] != float64(1) || resp["quantum_vulnerable"] != float64(1) ||
		resp["host_uuid"] != importTerraformSourceHostUUID("tf:simple") {
		t.Fatalf("simple Terraform response = %+v", resp)
	}
}

func TestTerraformHelperParsing(t *testing.T) {
	if !terraformVerifyDisabled("skip_tls_verify", "true") || !terraformVerifyDisabled("verify", "false") ||
		terraformVerifyDisabled("verify", "true") || terraformVerifyDisabled("skip_tls_verify", "false") {
		t.Fatal("verify-disabled helper classification mismatch")
	}
	if name, weak, vuln := terraformCurveKeyName("P-224"); name != "ECDSA-P224" || !weak || !vuln {
		t.Fatalf("P-224 = %q weak=%v vuln=%v", name, weak, vuln)
	}
	if name, weak, vuln := terraformCurveKeyName("P-384"); name != "ECDSA-P384" || weak || !vuln {
		t.Fatalf("P-384 = %q weak=%v vuln=%v", name, weak, vuln)
	}
	if terraformIntValue(float64(2048)) != 2048 || terraformIntValue("1024") != 1024 || terraformIntValue(true) != 0 {
		t.Fatal("terraform int conversion mismatch")
	}
}
