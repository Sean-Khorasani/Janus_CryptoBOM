package httpapi

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/policy"
	"github.com/janus-cbom/janus/server/internal/store"
)

func TestPolicyBundleExportVerifyAndImport(t *testing.T) {
	signingKey := []byte("policy-bundle-signing-key-0123456789")
	st := newPolicyGitMockStore()
	api := &API{store: st, revoked: newRevocationCache(), cfg: config.Config{CommandSigningKey: signingKey}}
	profile := policy.Profile{
		Version: "bundle-policy-1", MinimumRSAKeyBits: 3072, MinimumDHSafePrimeBits: 3072,
		RequireTLS13: true, RequireHybridPQTLS13: true,
		PreferredKEM: "X25519MLKEM768", PreferredSignature: "ML-DSA-65",
		MinimumConfidence: 0.8, FrameworkMappings: []string{"NIST.FIPS.203"},
	}
	profileJSON, _ := json.Marshal(profile)
	st.profiles["tenant-a|bundle-policy-1"] = &store.TenantPolicyProfile{
		TenantID: "tenant-a", Version: "bundle-policy-1", ProfileJSON: string(profileJSON),
	}

	// Signing key endpoint exposes the public verification key.
	w := httptest.NewRecorder()
	api.policySigningKey(w, iamCtxRequest(http.MethodGet, "/api/policy-signing-key", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("signing key = %d %s", w.Code, w.Body.String())
	}
	var keyResp struct {
		Algorithm string `json:"algorithm"`
		KeyID     string `json:"key_id"`
		PublicKey string `json:"public_key"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &keyResp); err != nil {
		t.Fatal(err)
	}
	_, derivedPub, derivedKeyID := derivePolicyBundleKeys(signingKey)
	if keyResp.Algorithm != "ed25519" || keyResp.KeyID != derivedKeyID || keyResp.PublicKey != base64.StdEncoding.EncodeToString(derivedPub) {
		t.Fatalf("signing key response = %+v, want key_id=%s", keyResp, derivedKeyID)
	}
	w = httptest.NewRecorder()
	api.policySigningKey(w, iamCtxRequest(http.MethodPost, "/api/policy-signing-key", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST signing key = %d", w.Code)
	}

	// Export a signed bundle for a tenant policy.
	w = httptest.NewRecorder()
	api.policyByVersion(w, iamCtxRequest(http.MethodGet, "/api/policies/bundle-policy-1/bundle", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("export bundle = %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Header().Get("Content-Disposition"), "bundle-policy-1.bundle.json") {
		t.Fatalf("bundle content disposition = %q", w.Header().Get("Content-Disposition"))
	}
	var bundle PolicyBundle
	if err := json.Unmarshal(w.Body.Bytes(), &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.BundleVersion != 1 || bundle.Algorithm != "ed25519" || bundle.KeyID != derivedKeyID ||
		bundle.TenantID != "tenant-a" || bundle.Version != "bundle-policy-1" ||
		bundle.Profile.PreferredSignature != "ML-DSA-65" || bundle.Signature == "" {
		t.Fatalf("exported bundle = %+v", bundle)
	}
	profileSum := sha256.Sum256([]byte(string(profileJSON)))
	if bundle.ProfileSHA256 != hex.EncodeToString(profileSum[:]) {
		t.Fatalf("bundle digest = %s, want %s", bundle.ProfileSHA256, hex.EncodeToString(profileSum[:]))
	}
	if err := verifyPolicyBundle(derivedPub, &bundle); err != nil {
		t.Fatalf("exported bundle did not verify: %v", err)
	}
	foundAudit := false
	for _, audit := range st.audit {
		if audit.Action == "POLICY_BUNDLE_EXPORT" && strings.Contains(audit.Details, "version=bundle-policy-1") && strings.Contains(audit.Details, "key_id="+derivedKeyID) {
			foundAudit = true
		}
	}
	if !foundAudit {
		t.Fatalf("missing POLICY_BUNDLE_EXPORT audit: %+v", st.audit)
	}
	// Unknown version and wrong method.
	w = httptest.NewRecorder()
	api.policyByVersion(w, iamCtxRequest(http.MethodGet, "/api/policies/missing-policy/bundle", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("missing bundle export = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.policyByVersion(w, iamCtxRequest(http.MethodPost, "/api/policies/bundle-policy-1/bundle", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST bundle export = %d", w.Code)
	}

	// Import stages a pending proposal and does not apply the profile directly;
	// without an existing tenant profile the staged action is import.
	delete(st.profiles, "tenant-a|bundle-policy-1")
	validBody, _ := json.Marshal(bundle)
	w = httptest.NewRecorder()
	api.importPolicyBundle(w, iamCtxRequest(http.MethodPost, "/api/policies/import-bundle", string(validBody), "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusCreated {
		t.Fatalf("import bundle = %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"status":"pending_approval"`) || !strings.Contains(w.Body.String(), `"action":"import"`) ||
		!strings.Contains(w.Body.String(), `"proposal_id":"prop-1"`) {
		t.Fatalf("import bundle response = %s", w.Body.String())
	}
	if len(st.proposals) != 1 {
		t.Fatalf("proposals = %+v", st.proposals)
	}
	var staged policy.Profile
	_ = json.Unmarshal([]byte(st.proposals[0].ProfileJSON), &staged)
	if staged.PreferredSignature != "ML-DSA-65" || st.proposals[0].RequestedBy != "op-a" ||
		!strings.Contains(st.proposals[0].Note, "signed policy bundle key_id="+derivedKeyID) {
		t.Fatalf("staged proposal = %+v profile=%+v", st.proposals[0], staged)
	}
	foundImportAudit := false
	for _, audit := range st.audit {
		if audit.Action == "POLICY_BUNDLE_IMPORT" && strings.Contains(audit.Details, "proposal_id=prop-1") && strings.Contains(audit.Details, "key_id="+derivedKeyID) {
			foundImportAudit = true
		}
	}
	if !foundImportAudit {
		t.Fatalf("missing POLICY_BUNDLE_IMPORT audit: %+v", st.audit)
	}

	// Existing tenant profile switches action to update.
	st.profiles["tenant-a|bundle-policy-1"] = &store.TenantPolicyProfile{TenantID: "tenant-a", Version: "bundle-policy-1", ProfileJSON: string(profileJSON)}
	w = httptest.NewRecorder()
	api.importPolicyBundle(w, iamCtxRequest(http.MethodPost, "/api/policies/import-bundle", string(validBody), "root", "admin", "tenant-a"))
	if w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), `"action":"update"`) || !strings.Contains(w.Body.String(), `"proposal_id":"prop-2"`) {
		t.Fatalf("update bundle import = %d %s", w.Code, w.Body.String())
	}

	// Tampering and cross-tenant / wrong-key rejection.
	tamperCases := []struct {
		name string
		mod  func(*PolicyBundle)
		body string
		from string
		want string
	}{
		{"malformed json", nil, `not-json`, "tenant-a", "invalid policy bundle JSON"},
		{"profile tamper", func(b *PolicyBundle) { b.Profile.MinimumRSAKeyBits = 1024 }, "", "tenant-a", "digest mismatch"},
		{"unsigned metadata tamper", func(b *PolicyBundle) { b.CreatedAt = b.CreatedAt.Add(time.Second) }, "", "tenant-a", "signature is invalid"},
		{"bad signature encoding", func(b *PolicyBundle) { b.Signature = "@@@" }, "", "tenant-a", "signature is malformed"},
		{"unsupported version", func(b *PolicyBundle) { b.BundleVersion = 2 }, "", "tenant-a", "unsupported policy bundle"},
		{"wrong key id", func(b *PolicyBundle) { b.KeyID = "0000000000000000" }, "", "tenant-a", "key_id does not match"},
		{"wrong tenant", nil, "", "tenant-b", "tenant_id does not match"},
	}
	for _, tc := range tamperCases {
		body := string(validBody)
		if tc.body != "" {
			body = tc.body
		}
		if tc.mod != nil {
			copyBundle := bundle
			tc.mod(&copyBundle)
			raw, _ := json.Marshal(copyBundle)
			body = string(raw)
		}
		w = httptest.NewRecorder()
		api.importPolicyBundle(w, iamCtxRequest(http.MethodPost, "/api/policies/import-bundle", body, "op-a", "operator", tc.from))
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tc.want) {
			t.Fatalf("tamper %s = %d %s, want 400 containing %q", tc.name, w.Code, w.Body.String(), tc.want)
		}
	}
	w = httptest.NewRecorder()
	api.importPolicyBundle(w, iamCtxRequest(http.MethodGet, "/api/policies/import-bundle", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET import-bundle = %d", w.Code)
	}

	// Different signing key fails key_id check; missing key returns 503.
	otherAPI := &API{store: st, revoked: newRevocationCache(), cfg: config.Config{CommandSigningKey: []byte("another-policy-signing-key-0123456789")}}
	w = httptest.NewRecorder()
	otherAPI.importPolicyBundle(w, iamCtxRequest(http.MethodPost, "/api/policies/import-bundle", string(validBody), "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "key_id does not match") {
		t.Fatalf("wrong server key import = %d %s", w.Code, w.Body.String())
	}
	noKeyAPI := &API{store: st, revoked: newRevocationCache()}
	w = httptest.NewRecorder()
	noKeyAPI.policySigningKey(w, iamCtxRequest(http.MethodGet, "/api/policy-signing-key", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing signing key = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	noKeyAPI.policyByVersion(w, iamCtxRequest(http.MethodGet, "/api/policies/bundle-policy-1/bundle", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing signing key bundle export = %d", w.Code)
	}

	// Pending proposal cap applies to bundle imports.
	for len(st.proposals) < 52 {
		st.proposals = append(st.proposals, store.TenantPolicyProposal{
			ProposalID: fmt.Sprintf("seed-%d", len(st.proposals)), TenantID: "tenant-a",
			Version: "bundle-policy-1", Action: "update", Status: "pending", RequestedBy: "other",
		})
	}
	w = httptest.NewRecorder()
	api.importPolicyBundle(w, iamCtxRequest(http.MethodPost, "/api/policies/import-bundle", string(validBody), "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "pending policy proposal limit") {
		t.Fatalf("pending limit bundle import = %d %s", w.Code, w.Body.String())
	}
}
