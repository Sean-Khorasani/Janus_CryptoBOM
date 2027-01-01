package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/config"
)

func TestAdminKMSVaultTransitConfig(t *testing.T) {
	st := newKMSMockStore()
	api := &API{
		store:   st,
		revoked: newRevocationCache(),
		cfg:     config.Config{CommandSigningKey: []byte("kms-vault-config-test-signing-key-0123456789")},
	}
	token := strings.Join([]string{"hvs", "transit", "token", "123"}, "-")

	w := httptest.NewRecorder()
	api.adminKMS(w, iamCtxRequest(http.MethodGet, "/api/admin/kms", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"configured":false`) {
		t.Fatalf("initial KMS GET = %d %s", w.Code, w.Body.String())
	}
	for _, bad := range []string{
		`not-json`,
		`{"provider":"venafi","base_url":"https://vault.example:8200","token":"x"}`,
		`{"provider":"vault_transit","token":"x"}`,
		`{"provider":"vault_transit","base_url":"ftp://vault.example","token":"x"}`,
		`{"provider":"vault_transit","base_url":"http://vault.example","token":"x"}`,
		`{"provider":"vault_transit","base_url":"https://vault.example:8200?x=1","token":"x"}`,
		`{"provider":"vault_transit","base_url":"https://vault.example:8200","mount":"../transit","token":"x"}`,
		`{"provider":"vault_transit","base_url":"https://vault.example:8200","namespace":"../team","token":"x"}`,
		`{"provider":"vault_transit","base_url":"https://vault.example:8200","token":"bad\nline"}`,
		`{"provider":"vault_transit","base_url":"https://vault.example:8200"}`,
	} {
		w = httptest.NewRecorder()
		api.adminKMS(w, iamCtxRequest(http.MethodPut, "/api/admin/kms", bad, "root", "admin", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad Vault transit config %q = %d %s", bad, w.Code, w.Body.String())
		}
	}
	putBody := fmt.Sprintf(`{"provider":"vault_transit","base_url":"https://vault.example:8200","mount":"transit-prod","namespace":"team-a","token":"%s"}`, token)
	w = httptest.NewRecorder()
	api.adminKMS(w, iamCtxRequest(http.MethodPut, "/api/admin/kms", putBody, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("save Vault transit config = %d %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, `"configured":true`) || !strings.Contains(body, `"provider":"vault_transit"`) ||
		!strings.Contains(body, `"token_configured":true`) || !strings.Contains(body, `"mount":"transit-prod"`) ||
		!strings.Contains(body, `"namespace":"team-a"`) || !strings.Contains(body, `"base_url":"https://vault.example:8200"`) {
		t.Fatalf("saved Vault transit view = %s", body)
	}
	if strings.Contains(body, token) || strings.Contains(body, "ciphertext") {
		t.Fatalf("Vault transit config response leaked token material: %s", body)
	}
	stored := st.kmsConfigs["tenant-a"]
	if stored == nil || stored.Provider != "vault_transit" || !strings.HasPrefix(stored.SecretCiphertext, "v1:") ||
		stored.SecretCiphertext == token || stored.Region != "" || stored.AccessKeyID != "" {
		t.Fatalf("stored Vault transit config = %+v", stored)
	}
	lastAudit := st.audit[len(st.audit)-1]
	if lastAudit.Action != "KMS_CONFIG_UPDATE" || !strings.Contains(lastAudit.Details, "token_configured=true") ||
		!strings.Contains(lastAudit.Details, "provider=vault_transit") || strings.Contains(lastAudit.Details, token) {
		t.Fatalf("Vault transit config audit = %+v", lastAudit)
	}
	// Blank token preserves existing ciphertext.
	oldCipher := stored.SecretCiphertext
	w = httptest.NewRecorder()
	api.adminKMS(w, iamCtxRequest(http.MethodPut, "/api/admin/kms",
		`{"provider":"vault_transit","base_url":"https://vault.example:8200","mount":"transit-prod","namespace":"team-a","token":""}`,
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || st.kmsConfigs["tenant-a"].SecretCiphertext != oldCipher {
		t.Fatalf("preserve Vault transit token PUT = %d %s cipher=%q", w.Code, w.Body.String(), st.kmsConfigs["tenant-a"].SecretCiphertext)
	}
	// Switching provider requires credentials for the new provider.
	w = httptest.NewRecorder()
	api.adminKMS(w, iamCtxRequest(http.MethodPut, "/api/admin/kms",
		`{"provider":"aws_kms","region":"us-east-1","access_key_id":"AKIA12345678"}`,
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "secret_access_key is required") {
		t.Fatalf("provider switch without AWS secret = %d %s", w.Code, w.Body.String())
	}
	// Clear token removes the credential; update while still configured.
	w = httptest.NewRecorder()
	api.adminKMS(w, iamCtxRequest(http.MethodPut, "/api/admin/kms",
		`{"provider":"vault_transit","base_url":"https://vault.example:8200","mount":"transit-prod","namespace":"team-a","clear_token":true}`,
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"token_configured":false`) ||
		st.kmsConfigs["tenant-a"].SecretCiphertext != "" {
		t.Fatalf("clear Vault transit token PUT = %d %s", w.Code, w.Body.String())
	}
	// Re-saving with clear_token preserves last sync metadata.
	syncedAt := time.Now().UTC()
	if err := st.RecordTenantKMSSync(context.Background(), "tenant-a", "synced", "", 2, syncedAt); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	api.adminKMS(w, iamCtxRequest(http.MethodPut, "/api/admin/kms", putBody, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || st.kmsConfigs["tenant-a"].LastSyncStatus != "synced" {
		t.Fatalf("Vault transit update preserving sync metadata = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminKMS(w, iamCtxRequest(http.MethodDelete, "/api/admin/kms", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"deleted":true`) {
		t.Fatalf("delete Vault transit config = %d %s", w.Code, w.Body.String())
	}
}

func TestVaultTransitKMSInventorySync(t *testing.T) {
	st := newKMSMockStore()
	api := &API{
		store:   st,
		revoked: newRevocationCache(),
		cfg:     config.Config{CommandSigningKey: []byte("kms-vault-sync-test-signing-key-0123456789")},
	}
	token := strings.Join([]string{"hvs", "transit", "sync", "123"}, "-")
	w := httptest.NewRecorder()
	api.adminKMSSync(w, iamCtxRequest(http.MethodPost, "/api/admin/kms/sync", `{}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "not configured") {
		t.Fatalf("unconfigured Vault transit sync = %d %s", w.Code, w.Body.String())
	}

	mode := "ok"
	requests := []string{}
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != token || r.Header.Get("X-Vault-Namespace") != "team-a" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		requests = append(requests, r.URL.Path)
		switch r.URL.Path {
		case "/v1/transit-prod/keys":
			if r.URL.Query().Get("list") != "true" || mode == "list_error" {
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{"list failed"}})
				return
			}
			if mode == "invalid_list" {
				_, _ = w.Write([]byte(`not-json`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"keys": []string{"zeta", "alpha", "deleted/", "alpha"},
			}})
		case "/v1/transit-prod/keys/alpha":
			if mode == "key_error" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if mode == "invalid_key" {
				_, _ = w.Write([]byte(`{}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"name": "alpha", "type": "aes256-gcm96", "latest_version": 3,
				"keys":                map[string]int64{"1": 1700000000, "2": 1700005000, "3": 1700010000},
				"supports_decryption": true, "supports_signing": false,
			}})
		case "/v1/transit-prod/keys/zeta":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"name": "zeta", "type": "ed25519", "latest_version": 2,
				"keys":                map[string]int64{"1": 1710000000, "2": 1710003600},
				"supports_decryption": false, "supports_signing": true,
			}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer vault.Close()
	api.kmsClient = vault.Client()
	w = httptest.NewRecorder()
	api.adminKMS(w, iamCtxRequest(http.MethodPut, "/api/admin/kms",
		fmt.Sprintf(`{"provider":"vault_transit","base_url":"%s","mount":"transit-prod","namespace":"team-a","token":"%s"}`,
			vault.URL, token),
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("save Vault transit config = %d %s", w.Code, w.Body.String())
	}

	// Full sync maps sorted keys with type/latest version/usage/creation date.
	w = httptest.NewRecorder()
	api.adminKMSSync(w, iamCtxRequest(http.MethodPost, "/api/admin/kms/sync", `{}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("Vault transit sync = %d %s", w.Code, w.Body.String())
	}
	var syncResp struct {
		Status    string `json:"status"`
		Provider  string `json:"provider"`
		Count     int    `json:"count"`
		TotalKeys int    `json:"total_keys"`
		Truncated bool   `json:"truncated"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &syncResp); err != nil {
		t.Fatal(err)
	}
	if syncResp.Status != "synced" || syncResp.Provider != "vault_transit" || syncResp.Count != 2 ||
		syncResp.TotalKeys != 2 || syncResp.Truncated {
		t.Fatalf("Vault transit sync response = %+v", syncResp)
	}
	keys := st.kmsKeys["tenant-a"]
	if len(keys) != 2 || keys[0].KeyID != "alpha" || keys[1].KeyID != "zeta" {
		t.Fatalf("stored Vault transit keys = %+v", keys)
	}
	alpha, zeta := keys[0], keys[1]
	if alpha.Provider != "vault_transit" || alpha.KeySpec != "aes256-gcm96" || alpha.KeyUsage != "ENCRYPT_DECRYPT" ||
		alpha.KeyManager != "vault_transit" || alpha.KeyState != "Enabled" || alpha.Origin != "vault" ||
		!alpha.Enabled || alpha.LatestVersion != 3 || alpha.CreationDate == nil ||
		alpha.CreationDate.Unix() != 1700000000 || alpha.Description != "Vault Transit key in mount transit-prod" {
		t.Fatalf("alpha Vault transit key = %+v", alpha)
	}
	if zeta.KeySpec != "ed25519" || zeta.KeyUsage != "SIGN_VERIFY" || zeta.LatestVersion != 2 ||
		zeta.CreationDate == nil || zeta.CreationDate.Unix() != 1710000000 {
		t.Fatalf("zeta Vault transit key = %+v", zeta)
	}
	cfgNow := st.kmsConfigs["tenant-a"]
	if cfgNow.LastSyncStatus != "synced" || cfgNow.LastSyncCount != 2 || cfgNow.LastSyncError != "" || cfgNow.LastSyncAt == nil {
		t.Fatalf("Vault transit config sync metadata = %+v", cfgNow)
	}
	lastAudit := st.audit[len(st.audit)-1]
	if lastAudit.Action != "KMS_INVENTORY_SYNC" || !strings.Contains(lastAudit.Details, "success=true") ||
		!strings.Contains(lastAudit.Details, "provider=vault_transit") || !strings.Contains(lastAudit.Details, "mount=transit-prod") ||
		strings.Contains(lastAudit.Details, token) {
		t.Fatalf("Vault transit sync audit = %+v", lastAudit)
	}
	w = httptest.NewRecorder()
	api.listKMSKeys(w, iamCtxRequest(http.MethodGet, "/api/kms/keys", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "2" ||
		!strings.Contains(w.Body.String(), `"provider":"vault_transit"`) ||
		!strings.Contains(w.Body.String(), `"key_spec":"aes256-gcm96"`) ||
		!strings.Contains(w.Body.String(), `"latest_version":3`) {
		t.Fatalf("list Vault transit keys = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	w = httptest.NewRecorder()
	api.listKMSKeys(w, iamCtxRequest(http.MethodGet, "/api/kms/keys", "", "viewer", "viewer", "tenant-b"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "0" {
		t.Fatalf("tenant-b Vault transit keys = %d %q", w.Code, w.Header().Get("X-Total-Count"))
	}

	// Limit truncates sorted keys and replaces cached entries.
	mode = "ok"
	w = httptest.NewRecorder()
	api.adminKMSSync(w, iamCtxRequest(http.MethodPost, "/api/admin/kms/sync", `{"limit":1}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"count":1`) ||
		!strings.Contains(w.Body.String(), `"total_keys":2`) || !strings.Contains(w.Body.String(), `"truncated":true`) {
		t.Fatalf("limited Vault transit sync = %d %s", w.Code, w.Body.String())
	}
	if len(st.kmsKeys["tenant-a"]) != 1 || st.kmsKeys["tenant-a"][0].KeyID != "alpha" {
		t.Fatalf("Vault transit keys after limited sync = %+v", st.kmsKeys["tenant-a"])
	}
	for _, bad := range []string{`not-json`, `{"limit":501}`, `{"limit":-1}`} {
		w = httptest.NewRecorder()
		api.adminKMSSync(w, iamCtxRequest(http.MethodPost, "/api/admin/kms/sync", bad, "root", "admin", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad Vault transit sync body %q = %d %s", bad, w.Code, w.Body.String())
		}
	}

	// Vault/list/key errors record failure metadata and preserve cached keys.
	for _, tc := range []struct {
		mode string
		want string
	}{
		{"list_error", "HTTP 500 listing transit keys"},
		{"invalid_list", "invalid Vault transit key list response"},
		{"key_error", "HTTP 404 reading transit key alpha"},
		{"invalid_key", "invalid Vault transit key response for alpha"},
	} {
		mode = tc.mode
		w = httptest.NewRecorder()
		api.adminKMSSync(w, iamCtxRequest(http.MethodPost, "/api/admin/kms/sync", `{}`, "root", "admin", "tenant-a"))
		if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), tc.want) {
			t.Fatalf("Vault transit sync %s = %d %s, want 502 containing %q", tc.mode, w.Code, w.Body.String(), tc.want)
		}
		cfgNow = st.kmsConfigs["tenant-a"]
		if cfgNow.LastSyncStatus != "error" || !strings.Contains(cfgNow.LastSyncError, tc.want) || cfgNow.LastSyncCount != 0 {
			t.Fatalf("Vault transit failure metadata %s = %+v", tc.mode, cfgNow)
		}
		lastAudit = st.audit[len(st.audit)-1]
		if lastAudit.Action != "KMS_INVENTORY_SYNC" || !strings.Contains(lastAudit.Details, "success=false") ||
			!strings.Contains(lastAudit.Details, tc.want) {
			t.Fatalf("Vault transit failure audit %s = %+v", tc.mode, lastAudit)
		}
		if len(st.kmsKeys["tenant-a"]) != 1 {
			t.Fatalf("failed Vault transit sync wiped cached keys: %+v", st.kmsKeys["tenant-a"])
		}
	}
	mode = "ok"

	// Missing/undecryptable token fails closed; tenant isolation.
	goodCipher := st.kmsConfigs["tenant-a"].SecretCiphertext
	st.kmsConfigs["tenant-a"].SecretCiphertext = "v1:not-valid-ciphertext"
	w = httptest.NewRecorder()
	api.adminKMSSync(w, iamCtxRequest(http.MethodPost, "/api/admin/kms/sync", `{}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "could not be decrypted") {
		t.Fatalf("corrupt Vault transit token sync = %d %s", w.Code, w.Body.String())
	}
	st.kmsConfigs["tenant-a"].SecretCiphertext = ""
	w = httptest.NewRecorder()
	api.adminKMSSync(w, iamCtxRequest(http.MethodPost, "/api/admin/kms/sync", `{}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "missing") {
		t.Fatalf("missing Vault transit token sync = %d %s", w.Code, w.Body.String())
	}
	st.kmsConfigs["tenant-a"].SecretCiphertext = goodCipher
	w = httptest.NewRecorder()
	api.adminKMSSync(w, iamCtxRequest(http.MethodPost, "/api/admin/kms/sync", `{}`, "root-b", "admin", "tenant-b"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "not configured") {
		t.Fatalf("tenant-b Vault transit sync = %d %s", w.Code, w.Body.String())
	}
	// Ensure the mock observed expected Vault endpoints.
	if len(requests) == 0 || requests[0] != "/v1/transit-prod/keys" {
		t.Fatalf("Vault transit requests = %v", requests)
	}
}
