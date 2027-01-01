package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Live-DB check for schema 100 AWS KMS config/key cache, replacement,
// sync metadata, tenant isolation and DSAR export/purge.
func TestKMSInventoryStoreLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	suffix := time.Now().UnixNano()
	tenant := fmt.Sprintf("kms-live-%d", suffix)
	other := fmt.Sprintf("kms-other-%d", suffix)
	for _, id := range []string{tenant, other} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant %s: %v", id, err)
		}
	}
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenant_kms_keys WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenant_kms_configs WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	})

	if _, err := pg.GetTenantKMSConfig(ctx, tenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("missing KMS config err = %v, want ErrNoRows", err)
	}
	saved, err := pg.UpsertTenantKMSConfig(ctx, &TenantKMSConfig{
		TenantID: tenant, Provider: "aws_kms", BaseURL: "https://kms.example",
		Region: "us-east-1", AccessKeyID: "AKIA12345678",
		SecretCiphertext: "v1:secret-1", SessionTokenCiphertext: "v1:session-1", UpdatedBy: "admin",
	})
	if err != nil || saved.Provider != "aws_kms" || saved.Region != "us-east-1" ||
		saved.AccessKeyID != "AKIA12345678" || saved.SecretCiphertext != "v1:secret-1" ||
		saved.SessionTokenCiphertext != "v1:session-1" || saved.Mount != "" || saved.Namespace != "" ||
		saved.UpdatedAt.IsZero() {
		t.Fatalf("upsert KMS config = %+v err=%v", saved, err)
	}
	loaded, err := pg.GetTenantKMSConfig(ctx, tenant)
	if err != nil || loaded.BaseURL != "https://kms.example" || loaded.SecretCiphertext != "v1:secret-1" ||
		loaded.SessionTokenCiphertext != "v1:session-1" {
		t.Fatalf("get KMS config = %+v err=%v", loaded, err)
	}
	if _, err := pg.GetTenantKMSConfig(ctx, other); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant KMS config err = %v, want ErrNoRows", err)
	}

	syncedAt := time.Now().UTC().Truncate(time.Microsecond)
	if err := pg.RecordTenantKMSSync(ctx, tenant, "error", "aws kms returned HTTP 500", 0, syncedAt); err != nil {
		t.Fatalf("record KMS sync failure: %v", err)
	}
	if err := pg.RecordTenantKMSSync(ctx, tenant, "synced", "", 2, syncedAt.Add(time.Second)); err != nil {
		t.Fatalf("record KMS sync success: %v", err)
	}
	saved, err = pg.UpsertTenantKMSConfig(ctx, &TenantKMSConfig{
		TenantID: tenant, Provider: "aws_kms", BaseURL: "https://kms.example",
		Region: "us-west-2", AccessKeyID: "AKIA12345678",
		SecretCiphertext: "v1:secret-2", UpdatedBy: "admin2",
	})
	if err != nil || saved.Region != "us-west-2" || saved.SecretCiphertext != "v1:secret-2" ||
		saved.SessionTokenCiphertext != "" || saved.LastSyncStatus != "synced" ||
		saved.LastSyncError != "" || saved.LastSyncCount != 2 || saved.LastSyncAt == nil {
		t.Fatalf("updated KMS config = %+v err=%v", saved, err)
	}

	if list, err := pg.ListTenantKMSKeys(ctx, tenant, ""); err != nil || len(list) != 0 {
		t.Fatalf("initial KMS keys = %+v err=%v", list, err)
	}
	created := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Microsecond)
	deletion := time.Now().UTC().Add(72 * time.Hour).Truncate(time.Microsecond)
	err = pg.ReplaceTenantKMSKeys(ctx, tenant, "aws_kms", []TenantKMSKey{
		{KeyID: "key-b", ARN: "arn:aws:kms:us-west-2:123456789012:key/key-b", AccountID: "123456789012",
			Description: "backup key", KeyManager: "CUSTOMER", KeyState: "PendingDeletion",
			KeySpec: "RSA_2048", KeyUsage: "ENCRYPT_DECRYPT", Origin: "AWS_KMS",
			Enabled: false, MultiRegion: true, CreationDate: &created, DeletionDate: &deletion},
		{KeyID: "key-a", ARN: "arn:aws:kms:us-west-2:123456789012:key/key-a", AccountID: "123456789012",
			Description: "primary key", KeyManager: "AWS", KeyState: "Enabled",
			KeySpec: "SYMMETRIC_DEFAULT", KeyUsage: "ENCRYPT_DECRYPT", Origin: "AWS_KMS",
			Enabled: true, LatestVersion: 7, CreationDate: &created},
	}, syncedAt)
	if err != nil {
		t.Fatalf("replace KMS keys: %v", err)
	}
	list, err := pg.ListTenantKMSKeys(ctx, tenant, "")
	if err != nil || len(list) != 2 || list[0].KeyID != "key-a" || list[1].KeyID != "key-b" {
		t.Fatalf("listed KMS keys = %+v err=%v", list, err)
	}
	if list[0].ARN != "arn:aws:kms:us-west-2:123456789012:key/key-a" || !list[0].Enabled ||
		list[0].KeySpec != "SYMMETRIC_DEFAULT" || list[0].LatestVersion != 7 || list[0].CreationDate == nil ||
		!list[0].CreationDate.Equal(created) || !list[0].SyncedAt.Equal(syncedAt) {
		t.Fatalf("key-a fields = %+v", list[0])
	}
	if list[1].KeyState != "PendingDeletion" || list[1].KeySpec != "RSA_2048" || list[1].Enabled ||
		!list[1].MultiRegion || list[1].DeletionDate == nil || !list[1].DeletionDate.Equal(deletion) {
		t.Fatalf("key-b fields = %+v", list[1])
	}
	if otherList, err := pg.ListTenantKMSKeys(ctx, other, "aws_kms"); err != nil || len(otherList) != 0 {
		t.Fatalf("other tenant KMS keys = %+v err=%v", otherList, err)
	}
	// Replacement removes stale keys.
	if err := pg.ReplaceTenantKMSKeys(ctx, tenant, "aws_kms", []TenantKMSKey{
		{KeyID: "key-a", ARN: "arn:aws:kms:us-west-2:123456789012:key/key-a", Enabled: true,
			KeyState: "Enabled", KeySpec: "SYMMETRIC_DEFAULT", KeyUsage: "ENCRYPT_DECRYPT"},
	}, syncedAt.Add(time.Second)); err != nil {
		t.Fatalf("replace KMS keys with one: %v", err)
	}
	list, err = pg.ListTenantKMSKeys(ctx, tenant, "")
	if err != nil || len(list) != 1 || list[0].KeyID != "key-a" || list[0].Description != "" {
		t.Fatalf("KMS keys after replacement = %+v err=%v", list, err)
	}

	if _, err := pg.UpsertTenantKMSConfig(ctx, &TenantKMSConfig{
		TenantID: other, Provider: "vault_transit", BaseURL: "https://vault-other.example:8200",
		Mount: "transit-prod", Namespace: "team-a",
		SecretCiphertext: "v1:other-vault-token", UpdatedBy: "other-admin",
	}); err != nil {
		t.Fatalf("other KMS config: %v", err)
	}
	if err := pg.ReplaceTenantKMSKeys(ctx, other, "vault_transit", []TenantKMSKey{
		{KeyID: "vault-key", KeySpec: "aes256-gcm96", KeyUsage: "ENCRYPT_DECRYPT",
			KeyManager: "vault_transit", KeyState: "Enabled", Origin: "vault",
			Enabled: true, LatestVersion: 4},
	}, syncedAt); err != nil {
		t.Fatalf("other Vault transit keys: %v", err)
	}
	if otherKeys, err := pg.ListTenantKMSKeys(ctx, other, "vault_transit"); err != nil || len(otherKeys) != 1 ||
		otherKeys[0].KeyID != "vault-key" || otherKeys[0].LatestVersion != 4 {
		t.Fatalf("other Vault transit keys = %+v err=%v", otherKeys, err)
	}
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var exportedConfigs []map[string]any
	if err := json.Unmarshal(exp.TenantKMSConfigs, &exportedConfigs); err != nil || len(exportedConfigs) != 1 {
		t.Fatalf("exported KMS configs = %s err=%v", string(exp.TenantKMSConfigs), err)
	}
	if _, leaked := exportedConfigs[0]["secret_ciphertext"]; leaked {
		t.Fatalf("export leaked KMS secret ciphertext: %+v", exportedConfigs[0])
	}
	if _, leaked := exportedConfigs[0]["session_token_ciphertext"]; leaked {
		t.Fatalf("export leaked KMS session ciphertext: %+v", exportedConfigs[0])
	}
	if exportedConfigs[0]["region"] != "us-west-2" || exportedConfigs[0]["provider"] != "aws_kms" {
		t.Fatalf("exported KMS config = %+v", exportedConfigs[0])
	}
	var exportedKeys []map[string]any
	if err := json.Unmarshal(exp.TenantKMSKeys, &exportedKeys); err != nil || len(exportedKeys) != 1 {
		t.Fatalf("exported KMS keys = %s err=%v", string(exp.TenantKMSKeys), err)
	}
	if exportedKeys[0]["key_id"] != "key-a" || exportedKeys[0]["provider"] != "aws_kms" {
		t.Fatalf("exported KMS key = %+v", exportedKeys[0])
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil || counts["tenant_kms_configs"] != 1 || counts["tenant_kms_keys"] != 1 {
		t.Fatalf("purge counts = %+v err=%v", counts, err)
	}
	if _, err := pg.GetTenantKMSConfig(ctx, tenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("KMS config after purge err = %v, want ErrNoRows", err)
	}
	if remaining, err := pg.ListTenantKMSKeys(ctx, tenant, ""); err != nil || len(remaining) != 0 {
		t.Fatalf("KMS keys after purge = %+v err=%v", remaining, err)
	}
	if remaining, err := pg.GetTenantKMSConfig(ctx, other); err != nil ||
		remaining.Provider != "vault_transit" || remaining.Mount != "transit-prod" || remaining.Namespace != "team-a" ||
		remaining.BaseURL != "https://vault-other.example:8200" || remaining.SecretCiphertext != "v1:other-vault-token" {
		t.Fatalf("other KMS config after purge = %+v err=%v", remaining, err)
	}
	if otherKeys, err := pg.ListTenantKMSKeys(ctx, other, "vault_transit"); err != nil || len(otherKeys) != 1 {
		t.Fatalf("other Vault transit keys after purge = %+v err=%v", otherKeys, err)
	}
	if deleted, err := pg.DeleteTenantKMSConfig(ctx, other); err != nil || !deleted {
		t.Fatalf("delete KMS config = %v err=%v", deleted, err)
	}
	if deleted, err := pg.DeleteTenantKMSConfig(ctx, other); err != nil || deleted {
		t.Fatalf("second delete KMS config = %v err=%v", deleted, err)
	}
}
