package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/policy"
)

const sampleKMSInventory = `{
  "provider": "aws",
  "keys": [
    {"id":"arn:aws:kms:us-east-1:111122223333:key/legacy-rsa","provider":"aws","KeySpec":"RSA_1024","KeyUsage":"SIGN_VERIFY","KeyState":"Enabled","rotation_enabled":false,"deletion_protection":false},
    {"KeyId":"sym-1","key_spec":"SYMMETRIC_DEFAULT","KeyState":"Enabled","rotationEnabled":true,"deletion_protection":true},
    {"id":"hsm-p256","provider":"azure","kty":"EC-HSM","crv":"P-256","key_size":256,"rotation_enabled":false,"deletion_protection":false,"state":"enabled"},
    {"id":"gcp-rsa","provider":"gcp","versionTemplate":{"algorithm":"RSA_SIGN_PSS_2048_SHA1","protectionLevel":"HSM"},"rotationPeriod":"7776000s","state":"ENABLED"},
    {"id":"gcp-mldsa","provider":"gcp","versionTemplate":{"algorithm":"PQ_SIGN_ML_DSA_65","protectionLevel":"SOFTWARE"},"rotationPeriod":"","state":"ENABLED"},
    {"id":"generic-3des","provider":"generic","algorithm":"3DES","rotation_enabled":false,"state":"disabled"},
    {"id":"weird-disabled","provider":"aws","key_spec":"RSA_4096","rotation_enabled":false,"deletion_protection":false,"state":"PendingDeletion","enabled":false},
    {"id":"dup-sym","provider":"aws","key_spec":"AES_128","rotation_enabled":true,"deletion_protection":true},
    {"id":"dup-sym","provider":"aws","key_spec":"AES_128"},
    {"id":"sym-1","provider":"aws","key_spec":"SYMMETRIC_DEFAULT"}
  ]
}`

func TestImportKMSInventoryCreatesTelemetryAndFindings(t *testing.T) {
	st := &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}}}
	api := &API{store: st, engine: policy.NewEngine(policy.NIST2026Profile())}
	handler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.importKMS))
	req := httptest.NewRequest(http.MethodPost, "/api/imports/kms?source=kms%3Aprod%2Finventory", strings.NewReader(sampleKMSInventory))
	req = ciTestContext(req, "operator", "tenant-a")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("kms import = %d body=%s", w.Code, w.Body.String())
	}
	if st.tenant != "tenant-a" || st.agent == nil || st.telemetry == nil {
		t.Fatalf("missing captured import: tenant=%q agent=%+v telemetry=%+v", st.tenant, st.agent, st.telemetry)
	}
	wantHost := importKMSSourceHostUUID("kms:prod/inventory")
	if !strings.HasPrefix(wantHost, "kms-") || len(wantHost) != len("kms-")+12 || importKMSSourceHostUUID("kms:prod/inventory") != wantHost {
		t.Fatalf("source host uuid = %q", wantHost)
	}
	if st.agent.HostUuid != wantHost || st.agent.Hostname != "kms:prod/inventory" ||
		st.agent.AgentVersion != "kms-import" || st.agent.OsName != "kms" || st.agent.OsVersion != "inventory" ||
		len(st.agent.Capabilities) != 1 || st.agent.Capabilities[0] != "kms-import" {
		t.Fatalf("agent registration = %+v want host %s", st.agent, wantHost)
	}
	comps := map[string]*pb.CbomComponent{}
	for _, comp := range st.telemetry.Components {
		comps[comp.BomRef] = comp
		if comp.Language != "kms-inventory" || !comp.Reachable || comp.FilePath == "" ||
			comp.Name == "" || comp.Version == "" || (comp.ComponentType != "kms-key" && comp.ComponentType != "hsm-key") {
			t.Fatalf("malformed KMS component: %+v", comp)
		}
	}
	if len(comps) != 8 {
		t.Fatalf("components = %d, want 8: %v", len(comps), comps)
	}
	hasAlg := func(ref, name, family, curve string, bits uint32, weak, quantum bool) *pb.CryptoAlgorithm {
		t.Helper()
		comp := comps[ref]
		if comp == nil {
			t.Fatalf("missing component %s", ref)
		}
		for _, alg := range comp.Algorithms {
			if alg.Name != name {
				continue
			}
			wantStatus := "present"
			if weak {
				wantStatus = "weak-config"
			}
			if alg.Family != family || alg.Curve != curve || alg.KeyBits != bits ||
				alg.Status != wantStatus || alg.QuantumVulnerable != quantum {
				t.Fatalf("%s algorithm %+v mismatch (want family=%s curve=%s bits=%d weak=%v quantum=%v)",
					ref, alg, family, curve, bits, weak, quantum)
			}
			return alg
		}
		t.Fatalf("%s missing algorithm %s (have %+v)", ref, name, comp.Algorithms)
		return nil
	}
	hasAlg("kms:aws:arn:aws:kms:us-east-1:111122223333:key/legacy-rsa", "RSA-1024", "asymmetric", "", 1024, true, true)
	hasAlg("kms:aws:sym-1", "AES-256", "symmetric", "", 256, false, false)
	hasAlg("kms:azure:hsm-p256", "ECDSA-P256", "asymmetric", "P-256", 256, false, true)
	hasAlg("kms:gcp:gcp-rsa", "RSA-2048", "asymmetric", "", 2048, true, true)
	hasAlg("kms:gcp:gcp-mldsa", "ML-DSA-65", "asymmetric", "", 0, false, false)
	hasAlg("kms:generic:generic-3des", "3DES", "symmetric", "", 0, true, false)
	hasAlg("kms:aws:weird-disabled", "RSA-4096", "asymmetric", "", 4096, false, true)
	hasAlg("kms:aws:dup-sym", "AES-128", "symmetric", "", 128, false, false)
	if comps["kms:aws:arn:aws:kms:us-east-1:111122223333:key/legacy-rsa"].ComponentType != "kms-key" ||
		comps["kms:azure:hsm-p256"].ComponentType != "hsm-key" ||
		comps["kms:gcp:gcp-rsa"].ComponentType != "hsm-key" ||
		comps["kms:gcp:gcp-mldsa"].ComponentType != "kms-key" {
		t.Fatalf("component types = legacy=%s azure=%s gcpRsa=%s gcpMldsa=%s",
			comps["kms:aws:arn:aws:kms:us-east-1:111122223333:key/legacy-rsa"].ComponentType,
			comps["kms:azure:hsm-p256"].ComponentType,
			comps["kms:gcp:gcp-rsa"].ComponentType,
			comps["kms:gcp:gcp-mldsa"].ComponentType)
	}
	if comps["kms:aws:weird-disabled"] == nil || comps["kms:aws:weird-disabled"].Name != "weird-disabled" ||
		comps["kms:aws:weird-disabled"].Version != "aws" || comps["kms:aws:weird-disabled"].FilePath != "kms:aws" {
		t.Fatalf("weird-disabled component = %+v", comps["kms:aws:weird-disabled"])
	}

	manualRules := map[string]int{}
	for _, finding := range st.telemetry.Findings {
		switch finding.PolicyRuleId {
		case "KMS-QUANTUM-VULNERABLE-KEY", "KMS-WEAK-KEY-SIZE", "KMS-LEGACY-ALGORITHM",
			"KMS-WEAK-SIGNATURE-HASH", "KMS-ROTATION-DISABLED", "KMS-DELETION-PROTECTION-DISABLED":
			manualRules[finding.PolicyRuleId]++
			if !strings.HasPrefix(finding.FindingId, "kms-") || finding.AssetRef == "" ||
				finding.Description == "" || finding.Title == "" {
				t.Fatalf("malformed KMS finding: %+v", finding)
			}
			if finding.PolicyRuleId == "KMS-ROTATION-DISABLED" || finding.PolicyRuleId == "KMS-DELETION-PROTECTION-DISABLED" {
				if finding.Severity != 3 || finding.MigrationProfile != "kms-key-lifecycle" {
					t.Fatalf("lifecycle finding = %+v", finding)
				}
			} else if finding.Severity != 4 || finding.MigrationProfile != "pqc-certificate-migration" {
				t.Fatalf("key finding = %+v", finding)
			}
		}
		if strings.Contains(finding.Description, "SENSITIVE-DO-NOT-INGEST") {
			t.Fatalf("finding leaked inventory content: %+v", finding)
		}
	}
	wantRules := map[string]int{
		"KMS-QUANTUM-VULNERABLE-KEY":       4,
		"KMS-WEAK-KEY-SIZE":                1,
		"KMS-LEGACY-ALGORITHM":             1,
		"KMS-WEAK-SIGNATURE-HASH":          1,
		"KMS-ROTATION-DISABLED":            3,
		"KMS-DELETION-PROTECTION-DISABLED": 2,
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
	if resp["status"] != "imported" || resp["format"] != "kms" || resp["tenant_id"] != "tenant-a" ||
		resp["provider"] != "mixed" || resp["host_uuid"] != wantHost ||
		resp["hostname"] != "kms:prod/inventory" || resp["keys"] != float64(8) ||
		resp["components"] != float64(8) || resp["weak_settings"] != float64(12) ||
		resp["quantum_vulnerable"] != float64(4) || resp["findings"] != float64(len(st.telemetry.Findings)) {
		t.Fatalf("kms response = %+v", resp)
	}
	providers, _ := resp["providers"].([]any)
	if len(providers) != 4 || providers[0] != "aws" || providers[1] != "azure" || providers[2] != "gcp" || providers[3] != "generic" {
		t.Fatalf("providers = %+v", resp["providers"])
	}
	if len(st.audits) != 1 || st.audits[0].Action != "KMS_IMPORT" ||
		!strings.Contains(st.audits[0].Details, "provider=mixed") ||
		!strings.Contains(st.audits[0].Details, "keys=8") ||
		!strings.Contains(st.audits[0].Details, "components=8") ||
		!strings.Contains(st.audits[0].Details, "weak_settings=12") ||
		!strings.Contains(st.audits[0].Details, "quantum_vulnerable=4") ||
		!strings.Contains(st.audits[0].Details, "findings="+intStr(int64(len(st.telemetry.Findings)))) {
		t.Fatalf("audits = %+v", st.audits)
	}
}

func TestImportKMSValidationIsolationAndRoleGuard(t *testing.T) {
	st := &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{"host-b": "tenant-b"}}}
	api := &API{store: st}
	handler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.importKMS))
	do := func(method, path, body, role, tenant string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req = ciTestContext(req, role, tenant)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	if w := do(http.MethodGet, "/api/imports/kms?source=x", "", "operator", "tenant-a"); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET = %d", w.Code)
	}
	if w := do(http.MethodPost, "/api/imports/kms?source=x", sampleKMSInventory, "viewer", "tenant-a"); w.Code != http.StatusForbidden {
		t.Fatalf("viewer = %d", w.Code)
	}
	if w := do(http.MethodPost, "/api/imports/kms", sampleKMSInventory, "operator", "tenant-a"); w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "host_uuid or source") {
		t.Fatalf("missing identity = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodPost, "/api/imports/kms?host_uuid=host-b", sampleKMSInventory, "operator", "tenant-a"); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant host = %d %s", w.Code, w.Body.String())
	}
	var builder strings.Builder
	builder.WriteString(`{"keys":[`)
	for i := 0; i < kmsImportMaxKeys+1; i++ {
		if i > 0 {
			builder.WriteString(",")
		}
		builder.WriteString(`{"id":"k`)
		builder.WriteString(intStr(int64(i)))
		builder.WriteString(`","key_spec":"SYMMETRIC_DEFAULT"}`)
	}
	builder.WriteString(`]}`)
	for _, tc := range []struct {
		body string
		code int
		msg  string
	}{
		{"", http.StatusBadRequest, "KMS inventory is empty"},
		{"{bad", http.StatusBadRequest, "invalid KMS inventory JSON"},
		{"[]", http.StatusBadRequest, "must be a JSON object"},
		{"{}", http.StatusBadRequest, "requires a keys array"},
		{`{"keys":"nope"}`, http.StatusBadRequest, "keys must be an array"},
		{`{"keys":[]}`, http.StatusBadRequest, "contains no keys"},
		{`{"keys":[123]}`, http.StatusBadRequest, "key 1 must be an object"},
		{`{"keys":[{}]}`, http.StatusBadRequest, "missing an id, name or ARN"},
		{`{"keys":[{"id":"bad\nid"}]}`, http.StatusBadRequest, "control character"},
		{`{"provider":"BAD PROVIDER","keys":[{"id":"x"}]}`, http.StatusBadRequest, "provider"},
		{`{"keys":[{"id":"x","provider":"bad provider"}]}`, http.StatusBadRequest, "provider"},
		{`{"keys":[{"id":"x","rotation_enabled":"maybe"}]}`, http.StatusBadRequest, "must be a boolean"},
		{`{"keys":[{"id":"x","rotation":{"enabled":"maybe"}}]}`, http.StatusBadRequest, "rotation.enabled"},
		{`{"keys":[{"id":"x","deletion_protection":"maybe"}]}`, http.StatusBadRequest, "must be a boolean"},
		{`{"keys":[{"id":"x","key_size":"huge"}]}`, http.StatusBadRequest, "positive integer"},
		{builder.String(), http.StatusRequestEntityTooLarge, "too many KMS inventory keys"},
	} {
		w := do(http.MethodPost, "/api/imports/kms?source=validate", tc.body, "operator", "tenant-a")
		label := tc.msg
		if len(tc.body) < 80 {
			label = tc.body
		}
		if w.Code != tc.code || !strings.Contains(w.Body.String(), tc.msg) {
			t.Fatalf("validation %q = %d %s, want %d containing %q", label, w.Code, w.Body.String(), tc.code, tc.msg)
		}
	}
	simple := `{"provider":"aws","keys":[{"id":"k1","key_spec":"SYMMETRIC_DEFAULT","rotation_enabled":true,"deletion_protection":true}]}`
	simpleAPI := &API{store: &sbomImportMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}}}}
	req := httptest.NewRequest(http.MethodPost, "/api/imports/kms?host_uuid=host-simple", strings.NewReader(simple))
	req = ciTestContext(req, "operator", "tenant-a")
	w := httptest.NewRecorder()
	RequireRole([]string{"operator", "admin"})(http.HandlerFunc(simpleAPI.importKMS)).ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("simple KMS import = %d %s", w.Code, w.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["format"] != "kms" || resp["provider"] != "aws" || resp["keys"] != float64(1) ||
		resp["components"] != float64(1) || resp["weak_settings"] != float64(0) ||
		resp["host_uuid"] != "host-simple" || resp["hostname"] != "kms-import" {
		t.Fatalf("simple KMS response = %+v", resp)
	}
}

func TestKMSAlgorithmClassificationAndHelpers(t *testing.T) {
	cases := []struct {
		raw       string
		bits      int
		curve     string
		hashHint  string
		name      string
		family    string
		wantBits  uint32
		wantCurve string
		weak      bool
		quantum   bool
		legacy    string
		weakHash  string
	}{
		{"RSA_1024", 0, "", "", "RSA-1024", "asymmetric", 1024, "", true, true, "", ""},
		{"RSA_3072", 0, "", "", "RSA-3072", "asymmetric", 3072, "", false, true, "", ""},
		{"ECC_NIST_P384", 0, "", "", "ECDSA-P384", "asymmetric", 384, "P-384", false, true, "", ""},
		{"ECC_NIST_P224", 0, "", "", "ECDSA-P224", "asymmetric", 224, "P-224", true, true, "", ""},
		{"ECC_SECG_P256K1", 0, "", "", "ECDSA-secp256k1", "asymmetric", 256, "secp256k1", false, true, "", ""},
		{"EC", 0, "P-256", "", "ECDSA-P256", "asymmetric", 256, "P-256", false, true, "", ""},
		{"EC", 256, "", "", "ECDSA-P256", "asymmetric", 256, "P-256", false, true, "", ""},
		{"EC", 224, "", "", "ECDSA-P224", "asymmetric", 224, "P-224", true, true, "", ""},
		{"ED25519", 0, "", "", "Ed25519", "asymmetric", 256, "Ed25519", false, true, "", ""},
		{"X25519", 0, "", "", "X25519", "asymmetric", 255, "Curve25519", false, true, "", ""},
		{"SM2", 0, "", "", "SM2", "asymmetric", 256, "SM2", false, true, "", ""},
		{"DSA", 1024, "", "", "DSA-1024", "asymmetric", 1024, "", true, true, "", ""},
		{"EC_SIGN_P256_SHA256", 0, "", "", "ECDSA-P256", "asymmetric", 256, "P-256", false, true, "", ""},
		{"RSA_SIGN_PSS_2048_SHA1", 0, "", "", "RSA-2048", "asymmetric", 2048, "", false, true, "", "SHA-1"},
		{"RSA_2048", 0, "", "RSASSA_PKCS1_V1_5_SHA_256", "RSA-2048", "asymmetric", 2048, "", false, true, "", ""},
		{"HMAC_SHA256", 0, "", "", "HMAC-SHA256", "mac", 256, "", false, false, "", ""},
		{"HMAC_128", 0, "", "", "HMAC-SHA128", "mac", 128, "", true, false, "", ""},
		{"HMAC_MD5", 0, "", "", "HMAC-MD5", "mac", 0, "", false, false, "", "MD5"},
		{"AES_128", 0, "", "", "AES-128", "symmetric", 128, "", false, false, "", ""},
		{"GOOGLE_SYMMETRIC_ENCRYPTION", 0, "", "", "AES-256", "symmetric", 256, "", false, false, "", ""},
		{"oct", 256, "", "", "AES-256", "symmetric", 256, "", false, false, "", ""},
		{"3DES", 0, "", "", "3DES", "symmetric", 0, "", false, false, "3DES", ""},
		{"RC4", 0, "", "", "RC4", "symmetric", 0, "", false, false, "RC4", ""},
		{"PQ_SIGN_ML_DSA_87", 0, "", "", "ML-DSA-87", "asymmetric", 0, "", false, false, "", ""},
		{"PQ_KEM_ML_KEM_768", 0, "", "", "ML-KEM-768", "asymmetric", 0, "", false, false, "", ""},
		{"SLH_DSA_SHA2_128s", 0, "", "", "SLH-DSA", "asymmetric", 0, "", false, false, "", ""},
		{"FALCON-512", 0, "", "", "Falcon", "asymmetric", 0, "", false, false, "", ""},
		{"UNKNOWN_ALG", 0, "", "", "UNKNOWN_ALG", "other", 0, "", false, false, "", ""},
		{"", 0, "", "", "", "other", 0, "", false, false, "", ""},
	}
	for _, tc := range cases {
		got := classifyKMSAlgorithm(tc.raw, tc.bits, tc.curve, tc.hashHint)
		if got.Name != tc.name || got.Family != tc.family || got.KeyBits != tc.wantBits || got.Curve != tc.wantCurve ||
			got.Weak != tc.weak || got.QuantumVulnerable != tc.quantum || got.Legacy != tc.legacy || got.WeakHash != tc.weakHash {
			t.Errorf("classify(%q, bits=%d, curve=%q) = %+v, want name=%q family=%q bits=%d curve=%q weak=%v quantum=%v legacy=%q weakHash=%q",
				tc.raw, tc.bits, tc.curve, got, tc.name, tc.family, tc.wantBits, tc.wantCurve, tc.weak, tc.quantum, tc.legacy, tc.weakHash)
		}
	}
	for _, tc := range []struct {
		obj map[string]any
		alg string
		hsm bool
	}{
		{map[string]any{}, "RSA-HSM", true},
		{map[string]any{"hsm": true}, "RSA", true},
		{map[string]any{"hsm": "false"}, "RSA", false},
		{map[string]any{"versionTemplate": map[string]any{"protectionLevel": "HSM"}}, "RSA", true},
		{map[string]any{"protection_level": "HSM"}, "RSA", true},
		{map[string]any{"origin": "AWS_CLOUDHSM"}, "RSA", true},
		{map[string]any{}, "RSA_2048", false},
	} {
		if got := kmsKeyIsHSM(tc.obj, tc.alg); got != tc.hsm {
			t.Errorf("kmsKeyIsHSM(%v, %q) = %v, want %v", tc.obj, tc.alg, got, tc.hsm)
		}
	}
	for _, tc := range []struct {
		obj      map[string]any
		inactive bool
	}{
		{map[string]any{"state": "Enabled"}, false},
		{map[string]any{"state": "PendingDeletion"}, true},
		{map[string]any{"state": "DISABLED"}, true},
		{map[string]any{"state": "Destroyed"}, true},
		{map[string]any{"enabled": false}, true},
		{map[string]any{"enabled": true}, false},
		{map[string]any{"attributes": map[string]any{"enabled": false}}, true},
		{map[string]any{"state": "ENABLED", "attributes": map[string]any{"enabled": true}}, false},
	} {
		if got := kmsKeyStateInactive(tc.obj); got != tc.inactive {
			t.Errorf("kmsKeyStateInactive(%v) = %v, want %v", tc.obj, got, tc.inactive)
		}
	}
	merged := kmsMergedKey(map[string]any{
		"KeyMetadata":     map[string]any{"KeyId": "nested-id", "KeySpec": "RSA_2048", "KeyState": "Enabled"},
		"RotationEnabled": true,
	})
	if merged["KeyId"] != "nested-id" || merged["KeySpec"] != "RSA_2048" || merged["RotationEnabled"] != true {
		t.Fatalf("merged metadata = %v", merged)
	}
}
