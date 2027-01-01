package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/samlsp"
)

// Live-DB check for schema 107 SAML config, auth states, JIT identities,
// tenant isolation and DSAR export/purge.
func TestSAMLConfigAndUserStoreLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	suffix := time.Now().UnixNano()
	tenant := fmt.Sprintf("saml-live-%d", suffix)
	other := fmt.Sprintf("saml-other-%d", suffix)
	aliceEmail := "alice@example.com"
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM saml_identities WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM saml_auth_states WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM local_users WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenant_saml_configs WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	})
	for _, id := range []string{tenant, other} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant %s: %v", id, err)
		}
	}
	if _, err := pg.GetSAMLConfig(ctx, tenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("missing SAML config err = %v, want ErrNoRows", err)
	}
	// Test cert PEM only needs to be parseable by UpdateSAMLConfig validation.
	cfg := samlsp.DefaultConfig()
	cfg.TenantID = tenant
	cfg.Enabled = true
	cfg.IDPEntityID = "https://idp.example/metadata"
	cfg.IDPSSOURL = "https://idp.example/sso"
	cfg.IDPCertificatePEM = testSAMLPublicCertPEM(t)
	cfg.SPEntityID = "https://janus.example/saml"
	cfg.ACSURL = "https://janus.example/api/auth/saml/acs"
	cfg.AllowedDomains = []string{"example.com"}
	cfg.AdminGroup = "SOC Admins"
	cfg.OperatorGroup = "Operators"
	if err := pg.UpdateSAMLConfig(ctx, tenant, &cfg, "admin"); err != nil {
		t.Fatalf("update SAML config: %v", err)
	}
	loaded, err := pg.GetSAMLConfig(ctx, tenant)
	if err != nil || !loaded.Enabled || loaded.IDPEntityID != "https://idp.example/metadata" ||
		loaded.SPEntityID != "https://janus.example/saml" || loaded.ACSURL != "https://janus.example/api/auth/saml/acs" ||
		loaded.AdminGroup != "SOC Admins" || loaded.OperatorGroup != "Operators" || loaded.DefaultRole != "viewer" ||
		len(loaded.AllowedDomains) != 1 || loaded.AllowedDomains[0] != "example.com" || loaded.UpdatedBy != "admin" {
		t.Fatalf("loaded SAML config = %+v err=%v", loaded, err)
	}
	if _, err := pg.GetSAMLConfig(ctx, other); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant SAML config err = %v, want ErrNoRows", err)
	}

	// Single-use auth states and expiry.
	now := time.Now().UTC()
	if err := pg.CreateSAMLAuthState(ctx, &SAMLAuthState{
		StateHash: "hash-1", TenantID: tenant, RequestID: "req-1", ExpiresAt: now.Add(10 * time.Minute),
	}); err != nil {
		t.Fatalf("create SAML state: %v", err)
	}
	state, err := pg.ConsumeSAMLAuthState(ctx, "hash-1", now)
	if err != nil || state.TenantID != tenant || state.RequestID != "req-1" {
		t.Fatalf("consume SAML state = %+v err=%v", state, err)
	}
	if _, err := pg.ConsumeSAMLAuthState(ctx, "hash-1", now); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("replayed SAML state err = %v, want ErrNoRows", err)
	}
	if err := pg.CreateSAMLAuthState(ctx, &SAMLAuthState{
		StateHash: "hash-expired", TenantID: tenant, RequestID: "req-2", ExpiresAt: now.Add(-time.Minute),
	}); err != nil {
		t.Fatalf("create expired SAML state: %v", err)
	}
	if _, err := pg.ConsumeSAMLAuthState(ctx, "hash-expired", now); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("expired SAML state err = %v, want ErrNoRows", err)
	}
	if err := pg.CreateSAMLAuthState(ctx, &SAMLAuthState{
		StateHash: "hash-purge", TenantID: tenant, RequestID: "req-3", ExpiresAt: now.Add(10 * time.Minute),
	}); err != nil {
		t.Fatalf("create purge SAML state: %v", err)
	}

	// JIT SAML user provisioning, role refresh and tenant isolation.
	user, err := pg.ProvisionSAMLUser(ctx, tenant, "https://idp.example/metadata", "alice@example.com", aliceEmail, "Alice Smith", "admin")
	if err != nil || user.Role != "admin" || user.PasswordHash != "!sso" || user.Status != "active" || user.TenantID != tenant {
		t.Fatalf("provision SAML user = %+v err=%v", user, err)
	}
	username := user.Username
	updated, err := pg.ProvisionSAMLUser(ctx, tenant, "https://idp.example/metadata", "alice@example.com", aliceEmail, "Alice Smith", "operator")
	if err != nil || updated.Username != username || updated.Role != "operator" || updated.UserID != user.UserID {
		t.Fatalf("updated SAML user = %+v err=%v", updated, err)
	}
	// Same subject under a different IdP issuer gets a separate identity/user.
	otherIssuerUser, err := pg.ProvisionSAMLUser(ctx, tenant, "https://idp2.example/metadata", "alice@example.com", aliceEmail, "Alice Two", "viewer")
	if err != nil || otherIssuerUser.Username == username || otherIssuerUser.Role != "viewer" {
		t.Fatalf("second issuer SAML user = %+v err=%v", otherIssuerUser, err)
	}

	if err := pg.UpdateSAMLConfig(ctx, other, &samlsp.Config{
		Enabled: true, IDPEntityID: "https://other-idp.example", IDPSSOURL: "https://other-idp.example/sso",
		IDPCertificatePEM: testSAMLPublicCertPEM(t), SPEntityID: "https://other.example/sp",
		ACSURL: "https://other.example/acs",
	}, "other-admin"); err != nil {
		t.Fatalf("other SAML config: %v", err)
	}
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var exportedConfigs []map[string]any
	if err := json.Unmarshal(exp.TenantSAMLConfigs, &exportedConfigs); err != nil || len(exportedConfigs) != 1 {
		t.Fatalf("exported SAML configs = %s err=%v", string(exp.TenantSAMLConfigs), err)
	}
	if exportedConfigs[0]["idp_entity_id"] != "https://idp.example/metadata" || exportedConfigs[0]["sp_entity_id"] != "https://janus.example/saml" {
		t.Fatalf("exported SAML config = %+v", exportedConfigs[0])
	}
	var exportedIdentities []map[string]any
	if err := json.Unmarshal(exp.SAMLIdentities, &exportedIdentities); err != nil || len(exportedIdentities) != 2 {
		t.Fatalf("exported SAML identities = %s err=%v", string(exp.SAMLIdentities), err)
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil || counts["tenant_saml_configs"] != 1 || counts["saml_identities"] != 2 ||
		counts["saml_auth_states"] != 1 || counts["local_users"] != 2 {
		t.Fatalf("purge counts = %+v err=%v", counts, err)
	}
	if _, err := pg.GetSAMLConfig(ctx, tenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("SAML config after purge err = %v, want ErrNoRows", err)
	}
	if remaining, err := pg.GetSAMLConfig(ctx, other); err != nil || remaining.IDPEntityID != "https://other-idp.example" {
		t.Fatalf("other SAML config after purge = %+v err=%v", remaining, err)
	}
	if err := pg.DeleteSAMLConfig(ctx, other); err != nil {
		t.Fatalf("delete other SAML config: %v", err)
	}
	if _, err := pg.GetSAMLConfig(ctx, other); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("other SAML config after delete err = %v, want ErrNoRows", err)
	}
}
