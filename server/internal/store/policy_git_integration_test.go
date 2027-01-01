package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Live-DB check for schema 94 policy Git config storage, sync metadata, tenant
// isolation and DSAR export/purge.
func TestPolicyGitConfigStoreLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	suffix := time.Now().UnixNano()
	tenant := fmt.Sprintf("pgit-live-%d", suffix)
	other := fmt.Sprintf("pgit-other-%d", suffix)
	for _, id := range []string{tenant, other} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant %s: %v", id, err)
		}
	}
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenant_policy_git_configs WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	})

	if _, err := pg.GetTenantPolicyGitConfig(ctx, tenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("missing config err = %v, want ErrNoRows", err)
	}
	saved, err := pg.UpsertTenantPolicyGitConfig(ctx, &TenantPolicyGitConfig{
		TenantID: tenant, Provider: "github", Repository: "acme/policies",
		Branch: "main", Path: "security/policy.yaml", TokenCiphertext: "v1:ciphertext-1", UpdatedBy: "admin",
	})
	if err != nil || saved.Provider != "github" || saved.Repository != "acme/policies" || saved.Path != "security/policy.yaml" ||
		saved.TokenCiphertext != "v1:ciphertext-1" || saved.UpdatedBy != "admin" || saved.UpdatedAt.IsZero() {
		t.Fatalf("upsert config = %+v err=%v", saved, err)
	}
	loaded, err := pg.GetTenantPolicyGitConfig(ctx, tenant)
	if err != nil || loaded.Branch != "main" || loaded.TokenCiphertext != "v1:ciphertext-1" {
		t.Fatalf("get config = %+v err=%v", loaded, err)
	}
	if _, err := pg.GetTenantPolicyGitConfig(ctx, other); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant config err = %v, want ErrNoRows", err)
	}

	// Update replaces fields while preserving existing last-sync metadata.
	synced := time.Now().UTC().Truncate(time.Microsecond)
	if err := pg.RecordTenantPolicyGitSync(ctx, tenant, "error", "upstream HTTP 500", "rev-1", "", synced); err != nil {
		t.Fatalf("record failure: %v", err)
	}
	saved, err = pg.UpsertTenantPolicyGitConfig(ctx, &TenantPolicyGitConfig{
		TenantID: tenant, Provider: "gitlab", BaseURL: "https://gitlab.example", Repository: "group/policies",
		Branch: "dev", Path: "crypto/policy.json", TokenCiphertext: "v1:ciphertext-2", UpdatedBy: "admin2",
		WriteBackStatus: true, StatusContext: "ci/janus-policy",
	})
	if err != nil || saved.Provider != "gitlab" || saved.BaseURL != "https://gitlab.example" || saved.TokenCiphertext != "v1:ciphertext-2" ||
		saved.LastSyncStatus != "error" || saved.LastSyncError != "upstream HTTP 500" || saved.LastSyncedAt == nil || !saved.LastSyncedAt.Equal(synced) ||
		!saved.WriteBackStatus || saved.StatusContext != "ci/janus-policy" {
		t.Fatalf("updated config = %+v err=%v", saved, err)
	}
	if err := pg.RecordTenantPolicyGitSync(ctx, tenant, "pending_approval", "", "sha-abc", "prop-123", synced.Add(time.Second)); err != nil {
		t.Fatalf("record success: %v", err)
	}
	writebackAt := synced.Add(2 * time.Second)
	if err := pg.RecordTenantPolicyGitWriteback(ctx, tenant, "success", "ci/janus-policy", "commit-sha-1", "", writebackAt); err != nil {
		t.Fatalf("record writeback: %v", err)
	}
	loaded, err = pg.GetTenantPolicyGitConfig(ctx, tenant)
	if err != nil || loaded.LastSyncStatus != "pending_approval" || loaded.LastCommitSHA != "sha-abc" || loaded.LastProposalID != "prop-123" ||
		loaded.LastWritebackState != "success" || loaded.LastWritebackContext != "ci/janus-policy" ||
		loaded.LastWritebackSHA != "commit-sha-1" || loaded.LastWritebackError != "" ||
		loaded.LastWritebackAt == nil || !loaded.LastWritebackAt.Equal(writebackAt) {
		t.Fatalf("loaded after sync = %+v err=%v", loaded, err)
	}
	if err := pg.RecordTenantPolicyGitWriteback(ctx, tenant, "failure", "ci/janus-policy", "", "status write returned HTTP 500", writebackAt.Add(time.Second)); err != nil {
		t.Fatalf("record writeback failure: %v", err)
	}
	loaded, err = pg.GetTenantPolicyGitConfig(ctx, tenant)
	if err != nil || loaded.LastWritebackState != "failure" || !strings.Contains(loaded.LastWritebackError, "HTTP 500") {
		t.Fatalf("loaded after writeback failure = %+v err=%v", loaded, err)
	}

	// DSAR export strips token ciphertext; purge removes the config without touching other tenants.
	if _, err := pg.UpsertTenantPolicyGitConfig(ctx, &TenantPolicyGitConfig{
		TenantID: other, Provider: "github", Repository: "other/policies", Path: "p.yaml", TokenCiphertext: "v1:other-secret",
	}); err != nil {
		t.Fatalf("other config: %v", err)
	}
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var exported []map[string]any
	if err := json.Unmarshal(exp.TenantPolicyGitConfigs, &exported); err != nil || len(exported) != 1 {
		t.Fatalf("exported configs = %s err=%v", string(exp.TenantPolicyGitConfigs), err)
	}
	if _, leaked := exported[0]["token_ciphertext"]; leaked {
		t.Fatalf("export leaked token ciphertext: %+v", exported[0])
	}
	if exported[0]["repository"] != "group/policies" {
		t.Fatalf("exported config = %+v", exported[0])
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil || counts["tenant_policy_git_configs"] != 1 {
		t.Fatalf("purge counts = %+v err=%v", counts, err)
	}
	if _, err := pg.GetTenantPolicyGitConfig(ctx, tenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("config after purge err = %v, want ErrNoRows", err)
	}
	if remaining, err := pg.GetTenantPolicyGitConfig(ctx, other); err != nil || remaining.Repository != "other/policies" {
		t.Fatalf("other config after purge = %+v err=%v", remaining, err)
	}
	if deleted, err := pg.DeleteTenantPolicyGitConfig(ctx, other); err != nil || !deleted {
		t.Fatalf("delete config = %v err=%v", deleted, err)
	}
	if deleted, err := pg.DeleteTenantPolicyGitConfig(ctx, other); err != nil || deleted {
		t.Fatalf("second delete config = %v err=%v", deleted, err)
	}
}
