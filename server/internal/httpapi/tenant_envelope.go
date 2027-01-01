package httpapi

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

// Field-level envelope encryption (migration 116).
//
// Legacy ciphertext ("v1:<base64>") is encrypted directly with the global
// secret-encryption KEK. Envelope ciphertext ("v2:<key_id>:<base64>") uses a
// per-tenant AES-256 data encryption key (DEK) wrapped by the KEK, with the
// tenant and key_id bound as GCM additional data. Retired DEKs remain stored
// (wrapped) so existing ciphertext keeps decrypting after rotation, while new
// writes use the active DEK. A store that does not implement
// tenantDataKeyStore falls back to legacy v1 encryption/decryption.

const tenantFieldV2Prefix = "v2:"

type tenantDataKeyStore interface {
	GetActiveTenantDataKey(ctx context.Context, tenantID string) (*store.TenantDataKey, error)
	CreateOrGetTenantDataKey(ctx context.Context, tenantID, keyID, wrappedKey, createdBy string) (*store.TenantDataKey, error)
	GetTenantDataKey(ctx context.Context, tenantID, keyID string) (*store.TenantDataKey, error)
	ListTenantDataKeys(ctx context.Context, tenantID string) ([]store.TenantDataKey, error)
	RotateTenantDataKey(ctx context.Context, tenantID, newKeyID, wrappedKey, createdBy string) (*store.TenantDataKey, *store.TenantDataKey, error)
}

func normalizeEnvelopeTenant(tenant string) string {
	tenant = strings.TrimSpace(tenant)
	if tenant == "" {
		return "default"
	}
	return tenant
}

func envelopeActor(ctx context.Context) string {
	if actor, _ := ctx.Value(UserContextKey).(string); strings.TrimSpace(actor) != "" {
		return actor
	}
	return "system"
}

func tenantFieldAAD(tenant, keyID string) []byte {
	return []byte(tenantFieldV2Prefix + tenant + ":" + keyID)
}

func (a *API) wrapTenantDataKey(dek []byte) (string, error) {
	encoded := base64.RawURLEncoding.EncodeToString(dek)
	return encryptTenantSecret(a.tenantSecretKey(), encoded)
}

func (a *API) unwrapTenantDataKey(wrapped string) ([]byte, error) {
	encoded, err := decryptTenantSecret(a.tenantSecretKey(), wrapped)
	if err != nil {
		return nil, fmt.Errorf("unwrap tenant data key: %w", err)
	}
	dek, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(dek) != 32 {
		return nil, errors.New("unwrapped tenant data key is invalid")
	}
	return dek, nil
}

func newTenantDataKeyMaterial() (string, []byte, error) {
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return "", nil, fmt.Errorf("generate tenant data key: %w", err)
	}
	return uuid.NewString(), dek, nil
}

// activeTenantEnvelope returns the tenant's active DEK, creating one on first
// use. Callers must use the returned DEK (which may differ from a candidate
// generated during a concurrent first-use race).
func (a *API) activeTenantEnvelope(ctx context.Context, tenant string) (*store.TenantDataKey, []byte, error) {
	tenant = normalizeEnvelopeTenant(tenant)
	st, ok := a.store.(tenantDataKeyStore)
	if !ok {
		return nil, nil, errors.New("tenant data key store is unavailable")
	}
	key, err := st.GetActiveTenantDataKey(ctx, tenant)
	if err == nil && key != nil {
		dek, uErr := a.unwrapTenantDataKey(key.WrappedKey)
		if uErr != nil {
			return nil, nil, uErr
		}
		return key, dek, nil
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, err
	}
	candidateID, candidateDEK, err := newTenantDataKeyMaterial()
	if err != nil {
		return nil, nil, err
	}
	wrapped, err := a.wrapTenantDataKey(candidateDEK)
	if err != nil {
		return nil, nil, err
	}
	created, err := st.CreateOrGetTenantDataKey(ctx, tenant, candidateID, wrapped, envelopeActor(ctx))
	if err != nil {
		return nil, nil, err
	}
	dek, err := a.unwrapTenantDataKey(created.WrappedKey)
	if err != nil {
		return nil, nil, err
	}
	return created, dek, nil
}

// encryptTenantField encrypts a tenant secret using envelope encryption when
// the store supports tenant data keys, otherwise legacy v1 encryption.
func (a *API) encryptTenantField(ctx context.Context, tenant, plaintext string) (string, error) {
	tenant = normalizeEnvelopeTenant(tenant)
	if _, ok := a.store.(tenantDataKeyStore); !ok {
		return encryptTenantSecret(a.tenantSecretKey(), plaintext)
	}
	key, dek, err := a.activeTenantEnvelope(ctx, tenant)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return "", fmt.Errorf("init tenant field cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("init tenant field gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate tenant field nonce: %w", err)
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), tenantFieldAAD(tenant, key.KeyID))
	return tenantFieldV2Prefix + key.KeyID + ":" + base64.RawURLEncoding.EncodeToString(sealed), nil
}

// decryptTenantField decrypts v2 envelope ciphertext using the recorded
// tenant key and falls back to legacy v1 KEK decryption for existing values.
func (a *API) decryptTenantField(ctx context.Context, tenant, encoded string) (string, error) {
	if !strings.HasPrefix(encoded, tenantFieldV2Prefix) {
		return decryptTenantSecret(a.tenantSecretKey(), encoded)
	}
	tenant = normalizeEnvelopeTenant(tenant)
	rest := strings.TrimPrefix(encoded, tenantFieldV2Prefix)
	sep := strings.IndexByte(rest, ':')
	if sep <= 0 || sep == len(rest)-1 {
		return "", errors.New("malformed tenant field ciphertext")
	}
	keyID := rest[:sep]
	payload := rest[sep+1:]
	st, ok := a.store.(tenantDataKeyStore)
	if !ok {
		return "", errors.New("tenant data key store is unavailable")
	}
	key, err := st.GetTenantDataKey(ctx, tenant, keyID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", errors.New("tenant data key not found for ciphertext")
		}
		return "", err
	}
	dek, err := a.unwrapTenantDataKey(key.WrappedKey)
	if err != nil {
		return "", err
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return "", fmt.Errorf("decode tenant field ciphertext: %w", err)
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return "", fmt.Errorf("init tenant field cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("init tenant field gcm: %w", err)
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("tenant field ciphertext too short")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], tenantFieldAAD(tenant, keyID))
	if err != nil {
		return "", errors.New("decrypt tenant field failed")
	}
	return string(plain), nil
}

// adminTenantDataKey handles GET /api/admin/tenant-key: active key metadata
// and key history without wrapped key material.
func (a *API) adminTenantDataKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := normalizeEnvelopeTenant(TenantFromContext(r.Context()))
	st, ok := a.store.(tenantDataKeyStore)
	if !ok {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "tenant data key store is unavailable"})
		return
	}
	keys, err := st.ListTenantDataKeys(r.Context(), tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	activeID := ""
	activeCreatedAt := ""
	for _, key := range keys {
		if key.Status == "active" {
			activeID = key.KeyID
			activeCreatedAt = key.CreatedAt.UTC().Format("2006-01-02T15:04:05Z07:00")
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tenant_id":             tenant,
		"active_key_id":         activeID,
		"active_key_created_at": activeCreatedAt,
		"key_count":             len(keys),
		"keys":                  keys,
		"ciphertext_formats":    []string{"v1-legacy-kek", "v2-envelope-dek"},
	})
}

// adminTenantDataKeyRotate handles POST /api/admin/tenant-key/rotate: retires
// the active tenant DEK (kept wrapped for decrypting existing v2 ciphertext)
// and activates a fresh DEK for subsequent writes.
func (a *API) adminTenantDataKeyRotate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := normalizeEnvelopeTenant(TenantFromContext(r.Context()))
	st, ok := a.store.(tenantDataKeyStore)
	if !ok {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "tenant data key store is unavailable"})
		return
	}
	actor := auditActor(r)
	newKeyID, dek, err := newTenantDataKeyMaterial()
	if err != nil {
		writeError(w, err)
		return
	}
	wrapped, err := a.wrapTenantDataKey(dek)
	if err != nil {
		writeError(w, err)
		return
	}
	created, retired, err := st.RotateTenantDataKey(r.Context(), tenant, newKeyID, wrapped, actor)
	if err != nil {
		writeError(w, err)
		return
	}
	retiredID := ""
	if retired != nil {
		retiredID = retired.KeyID
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "TENANT_DATA_KEY_ROTATE",
		Details:  fmt.Sprintf("tenant=%s new_key_id=%s retired_key_id=%s", tenant, created.KeyID, retiredID),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"tenant_id":       tenant,
		"rotated":         true,
		"active_key_id":   created.KeyID,
		"previous_key_id": retiredID,
		"key":             created,
	})
}
