package httpapi

import (
	"strings"
	"testing"
)

func TestTenantSecretEncryptionRoundTripAndTamperRejection(t *testing.T) {
	key := deriveTenantSecretKey([]byte("test-master-key-0123456789abcdef"))
	if len(key) != 32 {
		t.Fatalf("derived key len = %d, want 32", len(key))
	}
	// Deterministic derivation for the same master and domain-separated for a different master.
	if string(deriveTenantSecretKey([]byte("test-master-key-0123456789abcdef"))) != string(key) {
		t.Fatal("key derivation is not deterministic")
	}
	if string(deriveTenantSecretKey([]byte("other-master-key-0123456789abcdef"))) == string(key) {
		t.Fatal("key derivation ignored master change")
	}

	const secret = "sk-tenant-super-secret-key"
	enc, err := encryptTenantSecret(key, secret)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if !strings.HasPrefix(enc, "v1:") || strings.Contains(enc, secret) {
		t.Fatalf("ciphertext format/leak: %q", enc)
	}
	plain, err := decryptTenantSecret(key, enc)
	if err != nil || plain != secret {
		t.Fatalf("decrypt = %q err=%v", plain, err)
	}
	// Each encryption uses a fresh nonce.
	enc2, err := encryptTenantSecret(key, secret)
	if err != nil {
		t.Fatalf("encrypt 2: %v", err)
	}
	if enc2 == enc {
		t.Fatal("two encryptions reused the same nonce/ciphertext")
	}
	// Wrong key and tampered ciphertext fail closed.
	if _, err := decryptTenantSecret(deriveTenantSecretKey([]byte("wrong-key-0123456789abcdefghij")), enc); err == nil {
		t.Fatal("decrypt with wrong key succeeded")
	}
	tampered := enc[:len(enc)-1] + string(byte(enc[len(enc)-1]^1))
	if _, err := decryptTenantSecret(key, tampered); err == nil {
		t.Fatal("decrypt with tampered ciphertext succeeded")
	}
	for _, bad := range []string{"", "legacy:abc", "v1:!!!", "v1:"} {
		if _, err := decryptTenantSecret(key, bad); err == nil {
			t.Fatalf("decrypt accepted malformed value %q", bad)
		}
	}
}
