package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/store"
)

type kmsMockStore struct {
	*pkiMockStore
	kmsConfigs map[string]*store.TenantKMSConfig
	kmsKeys    map[string][]store.TenantKMSKey
}

func newKMSMockStore() *kmsMockStore {
	return &kmsMockStore{
		pkiMockStore: newPKIMockStore(),
		kmsConfigs:   map[string]*store.TenantKMSConfig{},
		kmsKeys:      map[string][]store.TenantKMSKey{},
	}
}

func cloneKMSConfig(c *store.TenantKMSConfig) *store.TenantKMSConfig {
	if c == nil {
		return nil
	}
	copied := *c
	if c.LastSyncAt != nil {
		t := *c.LastSyncAt
		copied.LastSyncAt = &t
	}
	return &copied
}

func (m *kmsMockStore) GetTenantKMSConfig(_ context.Context, tenantID string) (*store.TenantKMSConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg, ok := m.kmsConfigs[tenantID]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	return cloneKMSConfig(cfg), nil
}

func (m *kmsMockStore) UpsertTenantKMSConfig(_ context.Context, c *store.TenantKMSConfig) (*store.TenantKMSConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	updated := *c
	updated.UpdatedAt = time.Now().UTC()
	if existing, ok := m.kmsConfigs[c.TenantID]; ok {
		updated.LastSyncAt = existing.LastSyncAt
		updated.LastSyncStatus = existing.LastSyncStatus
		updated.LastSyncError = existing.LastSyncError
		updated.LastSyncCount = existing.LastSyncCount
	}
	m.kmsConfigs[c.TenantID] = cloneKMSConfig(&updated)
	return cloneKMSConfig(&updated), nil
}

func (m *kmsMockStore) DeleteTenantKMSConfig(_ context.Context, tenantID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.kmsConfigs[tenantID]; !ok {
		return false, nil
	}
	delete(m.kmsConfigs, tenantID)
	return true, nil
}

func (m *kmsMockStore) RecordTenantKMSSync(_ context.Context, tenantID, status, errMsg string, count int, syncedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg, ok := m.kmsConfigs[tenantID]
	if !ok {
		return nil
	}
	t := syncedAt
	cfg.LastSyncAt = &t
	cfg.LastSyncStatus = status
	cfg.LastSyncError = errMsg
	cfg.LastSyncCount = count
	return nil
}

func (m *kmsMockStore) ReplaceTenantKMSKeys(_ context.Context, tenantID, provider string, keys []store.TenantKMSKey, syncedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]store.TenantKMSKey, 0, len(keys))
	for _, key := range keys {
		copied := key
		copied.TenantID = tenantID
		if copied.Provider == "" {
			copied.Provider = provider
		}
		copied.SyncedAt = syncedAt
		out = append(out, copied)
	}
	m.kmsKeys[tenantID] = out
	return nil
}

func (m *kmsMockStore) ListTenantKMSKeys(_ context.Context, tenantID, provider string) ([]store.TenantKMSKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []store.TenantKMSKey{}
	for _, key := range m.kmsKeys[tenantID] {
		if provider == "" || key.Provider == provider {
			out = append(out, key)
		}
	}
	return out, nil
}

func TestAdminKMSConfigValidateAndMask(t *testing.T) {
	st := newKMSMockStore()
	api := &API{
		store:   st,
		revoked: newRevocationCache(),
		cfg:     config.Config{CommandSigningKey: []byte("kms-config-test-signing-key-0123456789")},
	}
	secret := strings.Join([]string{"aws", "secret", "value", "123"}, "-")
	session := strings.Join([]string{"aws", "session", "token", "456"}, "-")

	w := httptest.NewRecorder()
	api.adminKMS(w, iamCtxRequest(http.MethodGet, "/api/admin/kms", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"configured":false`) {
		t.Fatalf("initial KMS GET = %d %s", w.Code, w.Body.String())
	}
	for _, bad := range []string{
		`not-json`,
		`{"provider":"vault","region":"us-east-1","access_key_id":"AKIA12345678","secret_access_key":"x"}`,
		`{"provider":"aws_kms","region":"bad region","access_key_id":"AKIA12345678","secret_access_key":"x"}`,
		`{"provider":"aws_kms","region":"us-east-1","access_key_id":"short","secret_access_key":"x"}`,
		`{"provider":"aws_kms","region":"us-east-1","access_key_id":"AKIA12345678"}`,
		`{"provider":"aws_kms","region":"us-east-1","access_key_id":"AKIA12345678","secret_access_key":"x","base_url":"ftp://kms.example"}`,
		`{"provider":"aws_kms","region":"us-east-1","access_key_id":"AKIA12345678","secret_access_key":"x","base_url":"http://kms.example"}`,
		`{"provider":"aws_kms","region":"us-east-1","access_key_id":"AKIA12345678","secret_access_key":"bad\nline"}`,
		`{"provider":"aws_kms","region":"us-east-1","access_key_id":"AKIA12345678","secret_access_key":"ok","session_token":"bad\nline"}`,
	} {
		w = httptest.NewRecorder()
		api.adminKMS(w, iamCtxRequest(http.MethodPut, "/api/admin/kms", bad, "root", "admin", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad KMS config %q = %d %s", bad, w.Code, w.Body.String())
		}
	}
	putBody := fmt.Sprintf(`{"provider":"aws_kms","region":"us-east-1","access_key_id":"AKIA12345678","secret_access_key":"%s","session_token":"%s"}`, secret, session)
	w = httptest.NewRecorder()
	api.adminKMS(w, iamCtxRequest(http.MethodPut, "/api/admin/kms", putBody, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("save KMS config = %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"configured":true`) ||
		!strings.Contains(w.Body.String(), `"secret_configured":true`) ||
		!strings.Contains(w.Body.String(), `"session_token_configured":true`) ||
		!strings.Contains(w.Body.String(), `"region":"us-east-1"`) {
		t.Fatalf("saved KMS view = %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), secret) || strings.Contains(w.Body.String(), session) ||
		strings.Contains(w.Body.String(), "ciphertext") {
		t.Fatalf("KMS config response leaked secret material: %s", w.Body.String())
	}
	stored := st.kmsConfigs["tenant-a"]
	if stored == nil || !strings.HasPrefix(stored.SecretCiphertext, "v1:") ||
		!strings.HasPrefix(stored.SessionTokenCiphertext, "v1:") ||
		stored.SecretCiphertext == secret || stored.SessionTokenCiphertext == session {
		t.Fatalf("stored KMS config = %+v", stored)
	}
	lastAudit := st.audit[len(st.audit)-1]
	if lastAudit.Action != "KMS_CONFIG_UPDATE" || !strings.Contains(lastAudit.Details, "secret_configured=true") ||
		strings.Contains(lastAudit.Details, secret) || strings.Contains(lastAudit.Details, session) {
		t.Fatalf("KMS config audit = %+v", lastAudit)
	}
	// Blank secret/session preserve existing ciphertext.
	secretCipher := stored.SecretCiphertext
	sessionCipher := stored.SessionTokenCiphertext
	w = httptest.NewRecorder()
	api.adminKMS(w, iamCtxRequest(http.MethodPut, "/api/admin/kms",
		`{"provider":"aws_kms","region":"us-east-1","access_key_id":"AKIA12345678","secret_access_key":"","session_token":""}`,
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || st.kmsConfigs["tenant-a"].SecretCiphertext != secretCipher ||
		st.kmsConfigs["tenant-a"].SessionTokenCiphertext != sessionCipher {
		t.Fatalf("preserve KMS secrets PUT = %d %s stored=%+v", w.Code, w.Body.String(), st.kmsConfigs["tenant-a"])
	}
	// Explicit clear flags remove stored secrets.
	w = httptest.NewRecorder()
	api.adminKMS(w, iamCtxRequest(http.MethodPut, "/api/admin/kms",
		`{"provider":"aws_kms","region":"us-east-1","access_key_id":"AKIA12345678","clear_secret":true,"clear_session_token":true}`,
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"secret_configured":false`) ||
		!strings.Contains(w.Body.String(), `"session_token_configured":false`) {
		t.Fatalf("clear KMS secrets PUT = %d %s", w.Code, w.Body.String())
	}
	// Saves preserve last sync metadata, and delete is tenant-scoped.
	syncedAt := time.Now().UTC()
	if err := st.RecordTenantKMSSync(context.Background(), "tenant-a", "synced", "", 2, syncedAt); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	api.adminKMS(w, iamCtxRequest(http.MethodPut, "/api/admin/kms",
		fmt.Sprintf(`{"provider":"aws_kms","region":"us-west-2","access_key_id":"AKIA12345678","secret_access_key":"%s"}`, secret),
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || st.kmsConfigs["tenant-a"].LastSyncStatus != "synced" ||
		st.kmsConfigs["tenant-a"].Region != "us-west-2" {
		t.Fatalf("KMS update preserving sync metadata = %d %s stored=%+v", w.Code, w.Body.String(), st.kmsConfigs["tenant-a"])
	}
	w = httptest.NewRecorder()
	api.adminKMS(w, iamCtxRequest(http.MethodDelete, "/api/admin/kms", "", "root-b", "admin", "tenant-b"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("delete unconfigured KMS = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminKMS(w, iamCtxRequest(http.MethodDelete, "/api/admin/kms", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"deleted":true`) {
		t.Fatalf("delete KMS config = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminKMS(w, iamCtxRequest(http.MethodPost, "/api/admin/kms", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST admin KMS = %d", w.Code)
	}
	if last := st.audit[len(st.audit)-1]; last.Action != "KMS_CONFIG_DELETE" {
		t.Fatalf("KMS delete audit = %+v", last)
	}
}

func TestAWSKMSSigningAndInventorySync(t *testing.T) {
	st := newKMSMockStore()
	api := &API{
		store:   st,
		revoked: newRevocationCache(),
		cfg:     config.Config{CommandSigningKey: []byte("kms-sync-test-signing-key-0123456789")},
	}
	secret := strings.Join([]string{"aws", "sync", "secret", "123"}, "-")
	session := strings.Join([]string{"aws", "sync", "session", "456"}, "-")
	accessKey := "AKIA12345678"

	w := httptest.NewRecorder()
	api.adminKMSSync(w, iamCtxRequest(http.MethodPost, "/api/admin/kms/sync", `{}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "not configured") {
		t.Fatalf("unconfigured KMS sync = %d %s", w.Code, w.Body.String())
	}

	mode := "ok"
	var targets []string
	var secondListMarker string
	var sawSessionToken bool
	var sawWrongSignature bool
	kmsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyRaw := make([]byte, 0)
		buf := make([]byte, 4096)
		for {
			n, readErr := r.Body.Read(buf)
			if n > 0 {
				bodyRaw = append(bodyRaw, buf[:n]...)
			}
			if readErr != nil {
				break
			}
		}
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential="+accessKey+"/") ||
			!strings.Contains(auth, "/us-east-1/kms/aws4_request") ||
			!strings.Contains(auth, "SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target") {
			sawWrongSignature = true
			w.WriteHeader(http.StatusForbidden)
			return
		}
		sigRE := regexp.MustCompile(`Signature=[0-9a-f]{64}$`)
		if !sigRE.MatchString(auth) || !regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z$`).MatchString(r.Header.Get("X-Amz-Date")) {
			sawWrongSignature = true
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Header.Get("X-Amz-Security-Token") == session {
			sawSessionToken = true
		}
		target := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "TrentService.")
		targets = append(targets, target)
		switch target {
		case "ListKeys":
			if mode == "list_error" {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"__type":"InternalException","message":"boom"}`))
				return
			}
			if mode == "invalid_list" {
				_, _ = w.Write([]byte(`not-json`))
				return
			}
			var req map[string]any
			_ = json.Unmarshal(bodyRaw, &req)
			if marker, _ := req["Marker"].(string); marker != "" {
				secondListMarker = marker
				_ = json.NewEncoder(w).Encode(map[string]any{
					"Keys": []map[string]any{{"KeyId": "key-c", "KeyArn": "arn:aws:kms:us-east-1:123456789012:key/key-c"}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Keys": []map[string]any{
					{"KeyId": "key-b", "KeyArn": "arn:aws:kms:us-east-1:123456789012:key/key-b"},
					{"KeyId": "key-a", "KeyArn": "arn:aws:kms:us-east-1:123456789012:key/key-a"},
				},
				"Truncated": true, "NextMarker": "page-2",
			})
		case "DescribeKey":
			if mode == "describe_error" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if mode == "invalid_describe" {
				_, _ = w.Write([]byte(`{}`))
				return
			}
			var req map[string]string
			_ = json.Unmarshal(bodyRaw, &req)
			meta := map[string]any{
				"KeyId": req["KeyId"], "Arn": "arn:aws:kms:us-east-1:123456789012:key/" + req["KeyId"],
				"AWSAccountId": "123456789012", "CreationDate": 1700000000,
				"Enabled": true, "Description": "prod " + req["KeyId"],
				"KeyUsage": "ENCRYPT_DECRYPT", "KeyState": "Enabled", "Origin": "AWS_KMS",
				"KeyManager": "CUSTOMER", "KeySpec": "SYMMETRIC_DEFAULT",
			}
			if req["KeyId"] == "key-b" {
				delete(meta, "KeySpec")
				meta["CustomerMasterKeySpec"] = "RSA_2048"
				meta["KeyState"] = "PendingDeletion"
				meta["Enabled"] = false
				meta["MultiRegion"] = true
				meta["DeletionDate"] = 1700003600
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"KeyMetadata": meta})
		default:
			http.NotFound(w, r)
		}
	}))
	defer kmsServer.Close()
	api.kmsClient = kmsServer.Client()

	// Save config pointing at the mock KMS endpoint.
	w = httptest.NewRecorder()
	api.adminKMS(w, iamCtxRequest(http.MethodPut, "/api/admin/kms",
		fmt.Sprintf(`{"provider":"aws_kms","base_url":"%s","region":"us-east-1","access_key_id":"%s","secret_access_key":"%s","session_token":"%s"}`,
			kmsServer.URL, accessKey, secret, session),
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("save KMS config = %d %s", w.Code, w.Body.String())
	}

	// Full sync: pagination, sorted keys, metadata mapping, audit.
	w = httptest.NewRecorder()
	api.adminKMSSync(w, iamCtxRequest(http.MethodPost, "/api/admin/kms/sync", `{}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("KMS sync = %d %s", w.Code, w.Body.String())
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
	if syncResp.Status != "synced" || syncResp.Provider != "aws_kms" || syncResp.Count != 3 || syncResp.TotalKeys != 3 || syncResp.Truncated {
		t.Fatalf("KMS sync response = %+v", syncResp)
	}
	if sawWrongSignature || !sawSessionToken || secondListMarker != "page-2" {
		t.Fatalf("KMS signing/pagination wrong=%t session=%t marker=%q targets=%v", sawWrongSignature, sawSessionToken, secondListMarker, targets)
	}
	if len(targets) != 5 || targets[0] != "ListKeys" || targets[1] != "ListKeys" || strings.Count(strings.Join(targets, ","), "DescribeKey") != 3 {
		t.Fatalf("KMS request targets = %v", targets)
	}
	keys := st.kmsKeys["tenant-a"]
	if len(keys) != 3 || keys[0].KeyID != "key-a" || keys[1].KeyID != "key-b" || keys[2].KeyID != "key-c" {
		t.Fatalf("stored KMS keys = %+v", keys)
	}
	keyA, keyB := keys[0], keys[1]
	if keyA.ARN != "arn:aws:kms:us-east-1:123456789012:key/key-a" || keyA.AccountID != "123456789012" ||
		keyA.KeySpec != "SYMMETRIC_DEFAULT" || keyA.KeyUsage != "ENCRYPT_DECRYPT" || !keyA.Enabled ||
		keyA.KeyState != "Enabled" || keyA.DeletionDate != nil || keyA.CreationDate == nil ||
		keyA.CreationDate.Unix() != 1700000000 || keyA.Description != "prod key-a" {
		t.Fatalf("key-a fields = %+v", keyA)
	}
	if keyB.KeySpec != "RSA_2048" || keyB.Enabled || keyB.KeyState != "PendingDeletion" || !keyB.MultiRegion ||
		keyB.DeletionDate == nil || keyB.DeletionDate.Unix() != 1700003600 {
		t.Fatalf("key-b fields = %+v", keyB)
	}
	cfgNow := st.kmsConfigs["tenant-a"]
	if cfgNow.LastSyncStatus != "synced" || cfgNow.LastSyncCount != 3 || cfgNow.LastSyncError != "" || cfgNow.LastSyncAt == nil {
		t.Fatalf("KMS config sync metadata = %+v", cfgNow)
	}
	lastAudit := st.audit[len(st.audit)-1]
	if lastAudit.Action != "KMS_INVENTORY_SYNC" || !strings.Contains(lastAudit.Details, "success=true") ||
		!strings.Contains(lastAudit.Details, "count=3") || strings.Contains(lastAudit.Details, secret) {
		t.Fatalf("KMS sync audit = %+v", lastAudit)
	}

	// List endpoint is tenant-scoped and viewer-readable.
	w = httptest.NewRecorder()
	api.listKMSKeys(w, iamCtxRequest(http.MethodGet, "/api/kms/keys", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "3" ||
		!strings.Contains(w.Body.String(), `"key_id":"key-b"`) || !strings.Contains(w.Body.String(), `"key_spec":"RSA_2048"`) {
		t.Fatalf("list KMS keys = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	w = httptest.NewRecorder()
	api.listKMSKeys(w, iamCtxRequest(http.MethodGet, "/api/kms/keys", "", "viewer", "viewer", "tenant-b"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "0" {
		t.Fatalf("other tenant KMS keys = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}

	// Limit truncates and replaces stale cached keys.
	mode = "ok"
	w = httptest.NewRecorder()
	api.adminKMSSync(w, iamCtxRequest(http.MethodPost, "/api/admin/kms/sync", `{"limit":2}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"count":2`) ||
		!strings.Contains(w.Body.String(), `"total_keys":3`) || !strings.Contains(w.Body.String(), `"truncated":true`) {
		t.Fatalf("limited KMS sync = %d %s", w.Code, w.Body.String())
	}
	if len(st.kmsKeys["tenant-a"]) != 2 || st.kmsKeys["tenant-a"][0].KeyID != "key-a" || st.kmsKeys["tenant-a"][1].KeyID != "key-b" {
		t.Fatalf("KMS keys after limited sync = %+v", st.kmsKeys["tenant-a"])
	}
	for _, bad := range []string{`not-json`, `{"limit":501}`, `{"limit":-1}`} {
		w = httptest.NewRecorder()
		api.adminKMSSync(w, iamCtxRequest(http.MethodPost, "/api/admin/kms/sync", bad, "root", "admin", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad KMS sync body %q = %d %s", bad, w.Code, w.Body.String())
		}
	}

	// Upstream/parse failures record error metadata/audit without wiping the last good inventory.
	for _, tc := range []struct {
		mode string
		want string
	}{
		{"list_error", "HTTP 500 listing keys"},
		{"invalid_list", "invalid aws kms list keys response"},
		{"describe_error", "HTTP 404 describing key key-a"},
		{"invalid_describe", "invalid aws kms describe key response"},
	} {
		mode = tc.mode
		w = httptest.NewRecorder()
		api.adminKMSSync(w, iamCtxRequest(http.MethodPost, "/api/admin/kms/sync", `{}`, "root", "admin", "tenant-a"))
		if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), tc.want) {
			t.Fatalf("KMS sync %s = %d %s, want 502 containing %q", tc.mode, w.Code, w.Body.String(), tc.want)
		}
		cfgNow = st.kmsConfigs["tenant-a"]
		if cfgNow.LastSyncStatus != "error" || !strings.Contains(cfgNow.LastSyncError, tc.want) || cfgNow.LastSyncCount != 0 {
			t.Fatalf("KMS failure metadata %s = %+v", tc.mode, cfgNow)
		}
		lastAudit = st.audit[len(st.audit)-1]
		if lastAudit.Action != "KMS_INVENTORY_SYNC" || !strings.Contains(lastAudit.Details, "success=false") ||
			!strings.Contains(lastAudit.Details, tc.want) {
			t.Fatalf("KMS failure audit %s = %+v", tc.mode, lastAudit)
		}
		if len(st.kmsKeys["tenant-a"]) != 2 {
			t.Fatalf("failed KMS sync wiped cached keys: %+v", st.kmsKeys["tenant-a"])
		}
	}
	mode = "ok"

	// Stored credential decrypt failure and missing secret fail closed.
	goodCipher := st.kmsConfigs["tenant-a"].SecretCiphertext
	st.kmsConfigs["tenant-a"].SecretCiphertext = "v1:not-valid-ciphertext"
	w = httptest.NewRecorder()
	api.adminKMSSync(w, iamCtxRequest(http.MethodPost, "/api/admin/kms/sync", `{}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "could not be decrypted") {
		t.Fatalf("corrupt KMS secret sync = %d %s", w.Code, w.Body.String())
	}
	st.kmsConfigs["tenant-a"].SecretCiphertext = ""
	w = httptest.NewRecorder()
	api.adminKMSSync(w, iamCtxRequest(http.MethodPost, "/api/admin/kms/sync", `{}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "missing") {
		t.Fatalf("missing KMS secret sync = %d %s", w.Code, w.Body.String())
	}
	st.kmsConfigs["tenant-a"].SecretCiphertext = goodCipher

	// Tenant isolation and method gates.
	w = httptest.NewRecorder()
	api.adminKMSSync(w, iamCtxRequest(http.MethodPost, "/api/admin/kms/sync", `{}`, "root-b", "admin", "tenant-b"))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("tenant-b KMS sync = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminKMSSync(w, iamCtxRequest(http.MethodGet, "/api/admin/kms/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET KMS sync = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.listKMSKeys(w, iamCtxRequest(http.MethodPost, "/api/kms/keys", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST KMS key list = %d", w.Code)
	}

	// Scoped permission group reads use crypto:read; missing grant is denied.
	scopedReq := iamCtxRequest(http.MethodGet, "/api/kms/keys", "", "scoped", "viewer", "tenant-a")
	if !scopedRequestAllowed(scopedReq.WithContext(WithScopedPermissions(scopedReq.Context(), []string{"crypto:read"}))) {
		t.Fatalf("scoped crypto:read should allow KMS key list")
	}
	scopedReq = iamCtxRequest(http.MethodGet, "/api/kms/keys", "", "scoped", "viewer", "tenant-a")
	if scopedRequestAllowed(scopedReq.WithContext(WithScopedPermissions(scopedReq.Context(), []string{"fleet:read"}))) {
		t.Fatalf("scoped fleet:read should not allow KMS key list")
	}
}
