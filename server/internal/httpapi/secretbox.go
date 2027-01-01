package httpapi

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Tenant secret encryption (AES-256-GCM). Ciphertext format:
// "v1:" + base64url(nonce || ciphertext || tag). The key is derived from the
// configured secret-encryption KEK (falling back to the command signing key)
// with a domain-separation label; rotate the KEK only with re-entry of tenant
// secrets because existing ciphertext becomes unreadable.

const tenantSecretAAD = "janus-tenant-secret-v1"

func deriveTenantSecretKey(master []byte) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte(tenantSecretAAD))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(master)
	return h.Sum(nil)
}

func encryptTenantSecret(key []byte, plaintext string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("init cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("init gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), []byte(tenantSecretAAD))
	return "v1:" + base64.RawURLEncoding.EncodeToString(sealed), nil
}

func decryptTenantSecret(key []byte, encoded string) (string, error) {
	if !strings.HasPrefix(encoded, "v1:") {
		return "", errors.New("unsupported secret encoding version")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(encoded, "v1:"))
	if err != nil {
		return "", fmt.Errorf("decode secret: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("init cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("init gcm: %w", err)
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("ciphertext too short")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], []byte(tenantSecretAAD))
	if err != nil {
		return "", errors.New("decrypt secret failed")
	}
	return string(plain), nil
}

func (a *API) tenantSecretKey() []byte {
	master := a.cfg.SecretEncryptionKey
	if len(master) == 0 {
		master = a.cfg.CommandSigningKey
	}
	return deriveTenantSecretKey(master)
}
