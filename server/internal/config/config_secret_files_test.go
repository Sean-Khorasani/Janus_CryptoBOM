package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSecretEncryptionKeyFileAndFallback(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "secret-encryption.key")
	if err := os.WriteFile(keyPath, []byte("ffffffffffffffffffffffffffffffff\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("JANUS_COMMAND_SIGNING_KEY", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	t.Setenv("JANUS_SECRET_ENCRYPTION_KEY", "")
	t.Setenv("JANUS_SECRET_ENCRYPTION_KEY_FILE", "")
	t.Cleanup(func() { fileVals = nil; fileValsLoaded = false })
	if cfg := FromEnv(); string(cfg.SecretEncryptionKey) != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("fallback SecretEncryptionKey = %q", cfg.SecretEncryptionKey)
	}
	t.Setenv("JANUS_SECRET_ENCRYPTION_KEY_FILE", keyPath)
	if cfg := FromEnv(); string(cfg.SecretEncryptionKey) != "ffffffffffffffffffffffffffffffff" {
		t.Fatalf("file SecretEncryptionKey = %q", cfg.SecretEncryptionKey)
	}
	t.Setenv("JANUS_SECRET_ENCRYPTION_KEY_FILE", "")
	t.Setenv("JANUS_SECRET_ENCRYPTION_KEY", "iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii")
	if cfg := FromEnv(); string(cfg.SecretEncryptionKey) != "iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii" {
		t.Fatalf("inline SecretEncryptionKey = %q", cfg.SecretEncryptionKey)
	}
}

func TestSecretFileEnvironmentVariants(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "database.url")
	if err := os.WriteFile(dbPath, []byte("postgres://janus:pw@db:5432/janus?sslmode=disable\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pwPath := filepath.Join(dir, "admin.password")
	if err := os.WriteFile(pwPath, []byte("admin-from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hashPath := filepath.Join(dir, "viewer.hash")
	if err := os.WriteFile(hashPath, []byte("$2a$10$hash-from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("JANUS_COMMAND_SIGNING_KEY", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	t.Setenv("JANUS_DATABASE_URL", "")
	t.Setenv("JANUS_DATABASE_URL_FILE", dbPath)
	t.Setenv("JANUS_ADMIN_PASSWORD", "")
	t.Setenv("JANUS_ADMIN_PASSWORD_FILE", pwPath)
	t.Setenv("JANUS_VIEWER_PASSWORD", "")
	t.Setenv("JANUS_VIEWER_PASSWORD_HASH", "")
	t.Setenv("JANUS_VIEWER_PASSWORD_HASH_FILE", hashPath)
	t.Cleanup(func() { fileVals = nil; fileValsLoaded = false })

	cfg := FromEnv()
	if cfg.DatabaseURL != "postgres://janus:pw@db:5432/janus?sslmode=disable" {
		t.Fatalf("DatabaseURL = %q", cfg.DatabaseURL)
	}
	byRole := map[string]Credential{}
	for _, c := range cfg.Credentials {
		byRole[c.Role] = c
	}
	if len(byRole["admin"].Hash) == 0 {
		t.Fatal("admin credential from password file missing")
	}
	if string(byRole["viewer"].Hash) != "$2a$10$hash-from-file" {
		t.Fatalf("viewer hash = %q", byRole["viewer"].Hash)
	}
}
