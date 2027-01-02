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

const sampleCloudFormationTemplate = `AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  DbPassword:
    Type: String
    NoEcho: true
    Default: "TLSv1.0 RC4-SENSITIVE-DO-NOT-INGEST"
Resources:
  LegacyListener:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      Protocol: HTTPS
      Port: 443
      SslPolicy: ELBSecurityPolicy-TLS-1-1-2017-01
  LegacyPolicyLB:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      SslPolicy: ELBSecurityPolicy-2016-08
  WeakCipherLB:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      CipherSuites:
        - ECDHE-RSA-AES128-GCM-SHA256
        - TLS_RSA_WITH_AES_128_CBC_SHA
        - TLS_RSA_WITH_3DES_EDE_CBC_SHA
  KmsClassicalKey:
    Type: AWS::KMS::Key
    Properties:
      KeySpec: RSA_2048
      Description: "TLSv1.1 RC4-SENSITIVE-DO-NOT-INGEST"
  AcmWeakCert:
    Type: AWS::CertificateManager::Certificate
    Properties:
      DomainName: legacy.example.com
      KeyAlgorithm: RSA_1024
  CloudFrontOld:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        ViewerCertificate:
          MinimumProtocolVersion: TLSv1_2016_08
  ApiGwOld:
    Type: AWS::ApiGateway::DomainName
    Properties:
      DomainName: api.example.com
      SecurityPolicy: TLS_1_0
  SafeListener:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      Protocol: HTTPS
      SslPolicy: ELBSecurityPolicy-TLS13-1-2-2021-06
  SafeKms:
    Type: AWS::KMS::Key
    Properties:
      KeySpec: SYMMETRIC_DEFAULT
  SecretResource:
    Type: AWS::SecretsManager::Secret
    Properties:
      Name: tls-secret
      SecretString: "TLSv1.0 RC4-SENSITIVE-DO-NOT-INGEST"
`

func TestImportCloudFormationCreatesTelemetryAndFindings(t *testing.T) {
	st := &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}}}
	api := &API{store: st, engine: policy.NewEngine(policy.NIST2026Profile())}
	handler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.importCloudFormation))
	req := httptest.NewRequest(http.MethodPost, "/api/imports/cloudformation?source=cfn%3Aprod%2Fpayments", strings.NewReader(sampleCloudFormationTemplate))
	req = req.WithContext(context.WithValue(context.WithValue(context.WithValue(req.Context(), UserContextKey, "op"), RoleContextKey, "operator"), TenantContextKey, "tenant-a"))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("cloudformation import = %d body=%s", w.Code, w.Body.String())
	}
	if st.tenant != "tenant-a" || st.agent == nil || st.telemetry == nil {
		t.Fatalf("missing captured import: tenant=%q agent=%+v telemetry=%+v", st.tenant, st.agent, st.telemetry)
	}
	wantHost := importCloudFormationSourceHostUUID("cfn:prod/payments")
	if !strings.HasPrefix(wantHost, "cfn-") || importCloudFormationSourceHostUUID("cfn:prod/payments") != wantHost {
		t.Fatalf("source host uuid = %q", wantHost)
	}
	if st.agent.HostUuid != wantHost || st.agent.Hostname != "cfn:prod/payments" ||
		st.agent.AgentVersion != "cloudformation-import" || st.agent.OsName != "cloudformation" ||
		len(st.agent.Capabilities) != 1 || st.agent.Capabilities[0] != "cloudformation-import" {
		t.Fatalf("agent registration = %+v want host %s", st.agent, wantHost)
	}
	comps := map[string]*pb.CbomComponent{}
	for _, comp := range st.telemetry.Components {
		comps[comp.BomRef] = comp
		if comp.Language != "cloudformation" || !comp.Reachable || !strings.HasPrefix(comp.BomRef, "cloudformation:") {
			t.Fatalf("malformed CloudFormation component: %+v", comp)
		}
	}
	if len(comps) != 10 {
		t.Fatalf("components = %d, want 10: %v", len(comps), comps)
	}
	kms := comps["cloudformation:AWS::KMS::Key:KmsClassicalKey"]
	if kms == nil || kms.Name != "KmsClassicalKey" || kms.Version != "AWS::KMS::Key" ||
		strings.ToLower(kms.ComponentType) != "aws::kms::key" || kms.FilePath != kms.BomRef {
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
	acm := comps["cloudformation:AWS::CertificateManager::Certificate:AcmWeakCert"]
	if !hasAlg(acm, "RSA-1024", true) || len(acm.Algorithms) != 1 || acm.Algorithms[0].Status != "weak-config" {
		t.Fatalf("acm algorithms = %+v", acm.Algorithms)
	}
	weakCiphers := comps["cloudformation:AWS::ElasticLoadBalancingV2::Listener:WeakCipherLB"]
	for _, name := range []string{"3DES", "CBC", "SHA1"} {
		if !hasAlg(weakCiphers, name, false) {
			t.Fatalf("weak cipher component missing %s: %+v", name, weakCiphers.Algorithms)
		}
	}
	for _, ref := range []string{
		"cloudformation:AWS::ElasticLoadBalancingV2::Listener:SafeListener",
		"cloudformation:AWS::KMS::Key:SafeKms",
		"cloudformation:AWS::SecretsManager::Secret:SecretResource",
	} {
		if comp := comps[ref]; comp == nil || len(comp.Algorithms) != 0 {
			t.Fatalf("safe component %s = %+v", ref, comp)
		}
	}
	manualRules := map[string]int{}
	for _, finding := range st.telemetry.Findings {
		switch finding.PolicyRuleId {
		case "CFN-TLS-WEAK-PROTOCOL", "CFN-TLS-WEAK-CIPHER", "CFN-LEGACY-TLS-POLICY",
			"CFN-QUANTUM-VULNERABLE-KEY", "CFN-WEAK-KEY-SIZE":
			manualRules[finding.PolicyRuleId]++
			if !strings.HasPrefix(finding.FindingId, "cfn-") || finding.AssetRef == "" ||
				finding.Description == "" || finding.Severity != 4 {
				t.Fatalf("malformed CloudFormation finding: %+v", finding)
			}
			if finding.PolicyRuleId == "CFN-QUANTUM-VULNERABLE-KEY" || finding.PolicyRuleId == "CFN-WEAK-KEY-SIZE" {
				if finding.MigrationProfile != "pqc-certificate-migration" {
					t.Fatalf("key finding profile = %+v", finding)
				}
			} else if finding.MigrationProfile != "enable-tls13-hybrid" {
				t.Fatalf("TLS finding profile = %+v", finding)
			}
		}
		if strings.Contains(finding.Description, "SENSITIVE-DO-NOT-INGEST") ||
			strings.Contains(finding.Description, "DbPassword") ||
			strings.Contains(finding.Description, "SecretString") {
			t.Fatalf("finding leaked template content: %+v", finding)
		}
	}
	wantRules := map[string]int{
		"CFN-TLS-WEAK-PROTOCOL":      3,
		"CFN-TLS-WEAK-CIPHER":        5,
		"CFN-LEGACY-TLS-POLICY":      1,
		"CFN-QUANTUM-VULNERABLE-KEY": 2,
		"CFN-WEAK-KEY-SIZE":          1,
	}
	if !reflect.DeepEqual(manualRules, wantRules) {
		t.Fatalf("manual rules = %v, want %v", manualRules, wantRules)
	}
	if len(st.telemetry.Findings) < 12 {
		t.Fatalf("findings = %d, want at least 12", len(st.telemetry.Findings))
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["status"] != "imported" || resp["format"] != "cloudformation" || resp["tenant_id"] != "tenant-a" ||
		resp["host_uuid"] != wantHost || resp["hostname"] != "cfn:prod/payments" ||
		resp["resources"] != float64(10) || resp["components"] != float64(10) ||
		resp["weak_settings"] != float64(12) || resp["quantum_vulnerable"] != float64(2) ||
		resp["findings"] != float64(len(st.telemetry.Findings)) {
		t.Fatalf("cloudformation response = %+v", resp)
	}
	if len(st.audits) != 1 || st.audits[0].Action != "CLOUDFORMATION_IMPORT" ||
		!strings.Contains(st.audits[0].Details, "resources=10") ||
		!strings.Contains(st.audits[0].Details, "components=10") ||
		!strings.Contains(st.audits[0].Details, "weak_settings=12") ||
		!strings.Contains(st.audits[0].Details, "quantum_vulnerable=2") ||
		!strings.Contains(st.audits[0].Details, "findings="+intStr(int64(len(st.telemetry.Findings)))) {
		t.Fatalf("audits = %+v", st.audits)
	}
}

func TestImportCloudFormationValidationIsolationJSONAndRoleGuard(t *testing.T) {
	st := &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{"host-b": "tenant-b"}}}
	api := &API{store: st}
	handler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.importCloudFormation))
	do := func(method, path, body, role, tenant string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req = req.WithContext(context.WithValue(context.WithValue(context.WithValue(req.Context(), UserContextKey, "u"), RoleContextKey, role), TenantContextKey, tenant))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	if w := do(http.MethodGet, "/api/imports/cloudformation?source=x", "", "operator", "tenant-a"); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET = %d", w.Code)
	}
	if w := do(http.MethodPost, "/api/imports/cloudformation?source=x", sampleCloudFormationTemplate, "viewer", "tenant-a"); w.Code != http.StatusForbidden {
		t.Fatalf("viewer = %d", w.Code)
	}
	if w := do(http.MethodPost, "/api/imports/cloudformation", sampleCloudFormationTemplate, "operator", "tenant-a"); w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "host_uuid or source") {
		t.Fatalf("missing identity = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodPost, "/api/imports/cloudformation?host_uuid=host-b", sampleCloudFormationTemplate, "operator", "tenant-a"); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant host = %d %s", w.Code, w.Body.String())
	}
	var builder strings.Builder
	builder.WriteString("Resources:\n")
	for i := 0; i < cloudformationImportMaxResources+1; i++ {
		builder.WriteString("  R")
		builder.WriteString(intStr(int64(i)))
		builder.WriteString(":\n    Type: AWS::S3::Bucket\n")
	}
	for _, tc := range []struct {
		body string
		code int
		msg  string
	}{
		{"", http.StatusBadRequest, "template is empty"},
		{"Resources: [\n", http.StatusBadRequest, "invalid CloudFormation"},
		{"---\n- just\n- a list\n", http.StatusBadRequest, "must be a mapping"},
		{"Resources:\n  A:\n    Type: AWS::S3::Bucket\n---\nResources: {}\n", http.StatusBadRequest, "single document"},
		{"AWSTemplateFormatVersion: '2010-09-09'\n", http.StatusBadRequest, "missing Resources"},
		{"Resources: []\n", http.StatusBadRequest, "Resources must be a mapping"},
		{"Resources: {}\n", http.StatusBadRequest, "must not be empty"},
		{"Resources:\n  A: not-a-map\n", http.StatusBadRequest, "must be a mapping"},
		{"Resources:\n  A:\n    Properties: {}\n", http.StatusBadRequest, "missing Type"},
		{"Resources:\n  Bad-Id:\n    Type: AWS::KMS::Key\n", http.StatusBadRequest, "alphanumeric"},
		{"Resources:\n  Good:\n    Type: AWS::KMS::Key\n    Properties: []\n", http.StatusBadRequest, "Properties must be a mapping"},
		{builder.String(), http.StatusRequestEntityTooLarge, "too many CloudFormation resources"},
	} {
		w := do(http.MethodPost, "/api/imports/cloudformation?source=validate", tc.body, "operator", "tenant-a")
		if w.Code != tc.code || !strings.Contains(w.Body.String(), tc.msg) {
			t.Fatalf("validation %q = %d %s, want %d containing %q", tc.body[:min(len(tc.body), 60)], w.Code, w.Body.String(), tc.code, tc.msg)
		}
	}
	jsonBody := `{"Resources":{"KmsKey":{"Type":"AWS::KMS::Key","Properties":{"KeySpec":"RSA_2048"}}}}`
	jsonAPI := &API{store: &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}}}}
	jsonReq := httptest.NewRequest(http.MethodPost, "/api/imports/cloudformation?source=cfn:json", strings.NewReader(jsonBody))
	jsonReq = jsonReq.WithContext(context.WithValue(context.WithValue(context.WithValue(jsonReq.Context(), UserContextKey, "u"), RoleContextKey, "operator"), TenantContextKey, "tenant-a"))
	jsonW := httptest.NewRecorder()
	RequireRole([]string{"operator", "admin"})(http.HandlerFunc(jsonAPI.importCloudFormation)).ServeHTTP(jsonW, jsonReq)
	if jsonW.Code != http.StatusCreated {
		t.Fatalf("JSON CloudFormation import = %d %s", jsonW.Code, jsonW.Body.String())
	}
	var jsonResp map[string]any
	if err := json.Unmarshal(jsonW.Body.Bytes(), &jsonResp); err != nil {
		t.Fatal(err)
	}
	if jsonResp["format"] != "cloudformation" || jsonResp["resources"] != float64(1) || jsonResp["components"] != float64(1) ||
		jsonResp["weak_settings"] != float64(1) || jsonResp["quantum_vulnerable"] != float64(1) ||
		jsonResp["host_uuid"] != importCloudFormationSourceHostUUID("cfn:json") {
		t.Fatalf("JSON CloudFormation response = %+v", jsonResp)
	}
}

func TestCloudFormationWeakTokenHelpers(t *testing.T) {
	if got := cfnWeakProtocols("SslPolicy", "ELBSecurityPolicy-TLS-1-0-2015-04"); !reflect.DeepEqual(got, []string{"TLSv1.0"}) {
		t.Fatalf("ELB TLS 1.0 policy = %v", got)
	}
	if got := cfnWeakProtocols("SecurityPolicy", "TLS_1_1"); !reflect.DeepEqual(got, []string{"TLSv1.1"}) {
		t.Fatalf("API Gateway TLS 1.1 policy = %v", got)
	}
	if got := cfnWeakProtocols("MinimumProtocolVersion", "TLSv1.2_2021"); len(got) != 0 {
		t.Fatalf("safe CloudFront minimum protocol = %v", got)
	}
	if got := cfnWeakCiphers("ECDHE-RSA-AES128-GCM-SHA256"); len(got) != 0 {
		t.Fatalf("safe cipher = %v", got)
	}
	if got := cfnWeakCiphers("TLS_RSA_WITH_AES_128_CBC_SHA"); !reflect.DeepEqual(got, []string{"CBC", "SHA1"}) {
		t.Fatalf("CBC/SHA1 cipher = %v", got)
	}
	if got := cfnWeakCiphers("RC4-SHA:3DES"); !reflect.DeepEqual(got, []string{"3DES", "RC4", "SHA1"}) {
		t.Fatalf("legacy cipher list = %v", got)
	}
	if got := cfnLegacyTLSPolicy("SslPolicy", "ELBSecurityPolicy-2015-05"); got != "ELBSecurityPolicy-2015-05" {
		t.Fatalf("legacy policy = %q", got)
	}
	if got := cfnLegacyTLSPolicy("SslPolicy", "ELBSecurityPolicy-TLS13-1-2-2021-06"); got != "" {
		t.Fatalf("safe policy flagged as legacy = %q", got)
	}
	if name, weak, quantum := cfnClassicalKey("RSA_1024"); name != "RSA-1024" || !weak || !quantum {
		t.Fatalf("RSA_1024 = %q weak=%v quantum=%v", name, weak, quantum)
	}
	if name, weak, quantum := cfnClassicalKey("ECC_NIST_P256"); name != "ECDSA-P256" || weak || !quantum {
		t.Fatalf("ECC_NIST_P256 = %q weak=%v quantum=%v", name, weak, quantum)
	}
	if name, weak, quantum := cfnClassicalKey("SYMMETRIC_DEFAULT"); name != "" || weak || quantum {
		t.Fatalf("SYMMETRIC_DEFAULT = %q weak=%v quantum=%v", name, weak, quantum)
	}
}
