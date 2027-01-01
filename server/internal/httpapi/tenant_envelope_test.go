package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/config"
)

func envelopeCtx(tenant, user string) context.Context {
	ctx := context.WithValue(context.Background(), TenantContextKey, tenant)
	return context.WithValue(ctx, UserContextKey, user)
}

func TestTenantEnvelopeEncryptDecryptLegacyAndIsolation(t *testing.T) {
	st := newMemoryTenantLLMStore()
	api := newTenantLLMTestAPI(st)
	ctxA := envelopeCtx("tenant-a", "admin-a")
	ctxB := envelopeCtx("tenant-b", "admin-b")

	// First use lazily creates a per-tenant DEK wrapped by the server KEK.
	cipherA, err := api.encryptTenantField(ctxA, "tenant-a", "super-secret-token")
	if err != nil {
		t.Fatalf("encrypt tenant-a: %v", err)
	}
	if !strings.HasPrefix(cipherA, "v2:") || strings.Count(cipherA, ":") != 2 {
		t.Fatalf("envelope ciphertext format = %q", cipherA)
	}
	if strings.Contains(cipherA, "super-secret-token") {
		t.Fatal("ciphertext leaked plaintext")
	}
	keys, err := st.ListTenantDataKeys(ctxA, "tenant-a")
	if err != nil || len(keys) != 1 || keys[0].Status != "active" || keys[0].CreatedBy != "admin-a" {
		t.Fatalf("tenant-a keys = %+v err=%v", keys, err)
	}
	if len(keys[0].WrappedKey) == 0 {
		t.Fatal("stored data key must be wrapped")
	}
	keyID := keys[0].KeyID
	parts := strings.SplitN(strings.TrimPrefix(cipherA, "v2:"), ":", 2)
	if parts[0] != keyID {
		t.Fatalf("ciphertext key id = %q, want %q", parts[0], keyID)
	}

	// Same tenant decrypts; another tenant cannot.
	if plain, err := api.decryptTenantField(ctxA, "tenant-a", cipherA); err != nil || plain != "super-secret-token" {
		t.Fatalf("decrypt tenant-a = %q err=%v", plain, err)
	}
	if _, err := api.decryptTenantField(ctxB, "tenant-b", cipherA); err == nil {
		t.Fatal("cross-tenant decrypt must fail closed")
	}
	if _, err := api.decryptTenantField(ctxA, "tenant-a", "v2:"+keyID+":AAAA"); err == nil {
		t.Fatal("truncated payload must fail")
	}
	if _, err := api.decryptTenantField(ctxA, "tenant-a", "v2:onlyone"); err == nil {
		t.Fatal("malformed v2 ciphertext must fail")
	}
	// Tampering with the ciphertext must fail authentication.
	if _, err := api.decryptTenantField(ctxA, "tenant-a", cipherA+"A"); err == nil {
		t.Fatal("tampered ciphertext must fail")
	}
	// Tenant-b gets its own DEK and ciphertext for the same plaintext.
	cipherB, err := api.encryptTenantField(ctxB, "tenant-b", "super-secret-token")
	if err != nil {
		t.Fatalf("encrypt tenant-b: %v", err)
	}
	if cipherB == cipherA {
		t.Fatal("different tenants must not share ciphertext/key")
	}
	keysB, _ := st.ListTenantDataKeys(ctxB, "tenant-b")
	if len(keysB) != 1 || keysB[0].KeyID == keyID {
		t.Fatalf("tenant-b key = %+v", keysB)
	}
	if plain, err := api.decryptTenantField(ctxB, "tenant-b", cipherB); err != nil || plain != "super-secret-token" {
		t.Fatalf("decrypt tenant-b = %q err=%v", plain, err)
	}

	// Legacy v1 ciphertext (encrypted directly with KEK) still decrypts.
	legacy, err := encryptTenantSecret(api.tenantSecretKey(), "legacy-secret")
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := api.decryptTenantField(ctxA, "tenant-a", legacy); err != nil || plain != "legacy-secret" {
		t.Fatalf("legacy decrypt = %q err=%v", plain, err)
	}
	if plain, err := api.decryptTenantSecretForTest(legacy); err != nil || plain != "legacy-secret" {
		t.Fatalf("legacy helper decrypt = %q err=%v", plain, err)
	}

	// Stores without tenantDataKeyStore fall back to legacy v1 format.
	legacyAPI := &API{store: &handlerMockStore{}, cfg: config.Config{CommandSigningKey: []byte("legacy-fallback-key-0123456789")}}
	fallbackCipher, err := legacyAPI.encryptTenantField(ctxA, "tenant-a", "fallback-secret")
	if err != nil || !strings.HasPrefix(fallbackCipher, "v1:") {
		t.Fatalf("fallback cipher = %q err=%v", fallbackCipher, err)
	}
	if plain, err := legacyAPI.decryptTenantField(ctxA, "tenant-a", fallbackCipher); err != nil || plain != "fallback-secret" {
		t.Fatalf("fallback decrypt = %q err=%v", plain, err)
	}
	// A v2 ciphertext cannot be decrypted without the key store.
	if _, err := legacyAPI.decryptTenantField(ctxA, "tenant-a", cipherA); err == nil {
		t.Fatal("v2 ciphertext with store lacking key support must fail")
	}
}

// decryptTenantSecretForTest wraps the legacy helper to make the legacy
// compatibility assertion above explicit without exporting it.
func (a *API) decryptTenantSecretForTest(encoded string) (string, error) {
	return decryptTenantSecret(a.tenantSecretKey(), encoded)
}

func TestAdminTenantDataKeyStatusAndRotate(t *testing.T) {
	st := newMemoryTenantLLMStore()
	api := newTenantLLMTestAPI(st)
	ctxA := envelopeCtx("tenant-a", "admin-a")

	before, err := api.encryptTenantField(ctxA, "tenant-a", "value-before-rotation")
	if err != nil {
		t.Fatal(err)
	}
	req := iamCtxRequest(http.MethodGet, "/api/admin/tenant-key", "", "admin-a", "admin", "tenant-a")
	req = req.WithContext(context.WithValue(req.Context(), TenantContextKey, "tenant-a"))
	w := httptest.NewRecorder()
	api.adminTenantDataKey(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET tenant-key = %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "wrapped_key") || strings.Contains(w.Body.String(), "v1:") {
		t.Fatalf("tenant-key status leaked key material: %s", w.Body.String())
	}
	var status struct {
		TenantID     string   `json:"tenant_id"`
		ActiveKeyID  string   `json:"active_key_id"`
		KeyCount     int      `json:"key_count"`
		Ciphertexts  []string `json:"ciphertext_formats"`
		ActiveCreate string   `json:"active_key_created_at"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status.TenantID != "tenant-a" || status.ActiveKeyID == "" || status.KeyCount != 1 || len(status.Ciphertexts) != 2 {
		t.Fatalf("tenant-key status = %+v", status)
	}
	oldKeyID := status.ActiveKeyID

	// Tenant isolation: tenant-b has no active key yet.
	reqB := iamCtxRequest(http.MethodGet, "/api/admin/tenant-key", "", "admin-b", "admin", "tenant-b")
	reqB = reqB.WithContext(context.WithValue(reqB.Context(), TenantContextKey, "tenant-b"))
	wB := httptest.NewRecorder()
	api.adminTenantDataKey(wB, reqB)
	if wB.Code != http.StatusOK || strings.Contains(wB.Body.String(), oldKeyID) || !strings.Contains(wB.Body.String(), `"key_count":0`) {
		t.Fatalf("tenant-b tenant-key status = %d %s", wB.Code, wB.Body.String())
	}
	// Method guard.
	w = httptest.NewRecorder()
	api.adminTenantDataKey(w, iamCtxRequest(http.MethodPost, "/api/admin/tenant-key", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST tenant-key = %d, want 405", w.Code)
	}
	w = httptest.NewRecorder()
	api.adminTenantDataKeyRotate(w, iamCtxRequest(http.MethodGet, "/api/admin/tenant-key/rotate", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET tenant-key rotate = %d, want 405", w.Code)
	}

	// Rotate: retires the old key and activates a new one.
	reqRot := iamCtxRequest(http.MethodPost, "/api/admin/tenant-key/rotate", "", "admin-a", "admin", "tenant-a")
	reqRot = reqRot.WithContext(context.WithValue(reqRot.Context(), TenantContextKey, "tenant-a"))
	w = httptest.NewRecorder()
	api.adminTenantDataKeyRotate(w, reqRot)
	if w.Code != http.StatusOK {
		t.Fatalf("POST tenant-key/rotate = %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "wrapped_key") {
		t.Fatalf("rotate response leaked wrapped key: %s", w.Body.String())
	}
	var rotated struct {
		Rotated       bool   `json:"rotated"`
		ActiveKeyID   string `json:"active_key_id"`
		PreviousKeyID string `json:"previous_key_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &rotated); err != nil {
		t.Fatal(err)
	}
	if !rotated.Rotated || rotated.ActiveKeyID == "" || rotated.ActiveKeyID == oldKeyID || rotated.PreviousKeyID != oldKeyID {
		t.Fatalf("rotate response = %+v", rotated)
	}

	// Old ciphertext still decrypts via the retired key; new writes use the new key.
	if plain, err := api.decryptTenantField(ctxA, "tenant-a", before); err != nil || plain != "value-before-rotation" {
		t.Fatalf("old ciphertext after rotation = %q err=%v", plain, err)
	}
	after, err := api.encryptTenantField(ctxA, "tenant-a", "value-after-rotation")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(after, "v2:"+rotated.ActiveKeyID+":") {
		t.Fatalf("new ciphertext key prefix = %q, want active %q", after, rotated.ActiveKeyID)
	}
	if plain, err := api.decryptTenantField(ctxA, "tenant-a", after); err != nil || plain != "value-after-rotation" {
		t.Fatalf("new ciphertext decrypt = %q err=%v", plain, err)
	}

	// Status reflects one active and one retired key, and the rotation is audited.
	req = iamCtxRequest(http.MethodGet, "/api/admin/tenant-key", "", "admin-a", "admin", "tenant-a")
	req = req.WithContext(context.WithValue(req.Context(), TenantContextKey, "tenant-a"))
	w = httptest.NewRecorder()
	api.adminTenantDataKey(w, req)
	var full struct {
		ActiveKeyID string `json:"active_key_id"`
		KeyCount    int    `json:"key_count"`
		Keys        []struct {
			KeyID     string  `json:"key_id"`
			Status    string  `json:"status"`
			RetiredAt *string `json:"retired_at"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &full); err != nil {
		t.Fatal(err)
	}
	if full.ActiveKeyID != rotated.ActiveKeyID || full.KeyCount != 2 {
		t.Fatalf("post-rotate status = %+v", full)
	}
	activeCount, retiredCount := 0, 0
	for _, k := range full.Keys {
		if k.Status == "active" {
			activeCount++
		}
		if k.Status == "retired" && k.RetiredAt != nil {
			retiredCount++
		}
	}
	if activeCount != 1 || retiredCount != 1 {
		t.Fatalf("key states after rotate = %+v", full.Keys)
	}
	foundAudit := false
	for _, al := range st.audits {
		if al.Action == "TENANT_DATA_KEY_ROTATE" && strings.Contains(al.Details, "new_key_id="+rotated.ActiveKeyID) &&
			strings.Contains(al.Details, "retired_key_id="+oldKeyID) && !strings.Contains(al.Details, "value-") {
			foundAudit = true
		}
	}
	if !foundAudit {
		t.Fatalf("missing rotation audit: %+v", st.audits)
	}
}
