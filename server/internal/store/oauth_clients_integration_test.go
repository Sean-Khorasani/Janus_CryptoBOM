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

func TestOAuthClientsAndDSARLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenantA := "ut-oauth-a-" + suffix
	tenantB := "ut-oauth-b-" + suffix
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM oauth_clients WHERE tenant_id IN ($1,$2)`, tenantA, tenantB)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenantA, tenantB)
	})
	for _, id := range []string{tenantA, tenantB} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant %s: %v", id, err)
		}
	}
	groupID := "00000000-0000-0000-0000-000000000123"
	client := &OAuthClient{
		ClientID: "oc-" + suffix, TenantID: tenantA, Name: "ci-runner",
		SecretPrefix: "client-prefix", SecretHash: "hash-a", Role: "operator",
		PermissionGroupID: &groupID, TokenTTLSeconds: 900, CreatedBy: "admin-a",
	}
	if err := pg.CreateOAuthClient(ctx, client); err != nil {
		t.Fatalf("create oauth client: %v", err)
	}
	if client.CreatedAt.IsZero() {
		t.Fatal("oauth client missing created_at")
	}
	got, err := pg.GetOAuthClientByID(ctx, client.ClientID)
	if err != nil || got.TenantID != tenantA || got.Name != "ci-runner" || got.SecretHash != "hash-a" ||
		got.SecretPrefix != "client-prefix" || got.Role != "operator" || got.TokenTTLSeconds != 900 ||
		got.PermissionGroupID == nil || *got.PermissionGroupID != groupID || got.RevokedAt != nil {
		t.Fatalf("get oauth client = %+v err=%v", got, err)
	}
	if _, err := pg.GetOAuthClientByID(ctx, "oc-missing-"+suffix); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("missing client err = %v, want ErrNoRows", err)
	}
	dupe := &OAuthClient{
		ClientID: "oc-dupe-" + suffix, TenantID: tenantA, Name: "ci-runner",
		SecretHash: "hash-b", Role: "viewer", TokenTTLSeconds: 300,
	}
	if err := pg.CreateOAuthClient(ctx, dupe); err == nil {
		t.Fatal("duplicate client name in tenant succeeded")
	}
	other := &OAuthClient{
		ClientID: "oc-other-" + suffix, TenantID: tenantB, Name: "ci-runner",
		SecretHash: "hash-c", Role: "viewer", TokenTTLSeconds: 300,
	}
	if err := pg.CreateOAuthClient(ctx, other); err != nil {
		t.Fatalf("create tenant-b oauth client with same name: %v", err)
	}
	listA, err := pg.ListOAuthClients(ctx, tenantA)
	if err != nil || len(listA) != 1 || listA[0].ClientID != client.ClientID {
		t.Fatalf("list oauth A = %+v err=%v", listA, err)
	}
	listB, err := pg.ListOAuthClients(ctx, tenantB)
	if err != nil || len(listB) != 1 || listB[0].ClientID != other.ClientID {
		t.Fatalf("list oauth B = %+v err=%v", listB, err)
	}
	if err := pg.TouchOAuthClient(ctx, client.ClientID); err != nil {
		t.Fatalf("touch oauth client: %v", err)
	}
	got, err = pg.GetOAuthClientByID(ctx, client.ClientID)
	if err != nil || got.LastUsedAt == nil {
		t.Fatalf("touched client = %+v err=%v", got, err)
	}
	// Cross-tenant revoke returns false and leaves the client active.
	if revoked, err := pg.RevokeOAuthClient(ctx, tenantB, client.ClientID); err != nil || revoked {
		t.Fatalf("cross-tenant revoke = %v err=%v", revoked, err)
	}
	if revoked, err := pg.RevokeOAuthClient(ctx, tenantA, client.ClientID); err != nil || !revoked {
		t.Fatalf("revoke = %v err=%v", revoked, err)
	}
	if revoked, err := pg.RevokeOAuthClient(ctx, tenantA, client.ClientID); err != nil || revoked {
		t.Fatalf("second revoke = %v err=%v", revoked, err)
	}
	got, err = pg.GetOAuthClientByID(ctx, client.ClientID)
	if err != nil || got.RevokedAt == nil {
		t.Fatalf("revoked client = %+v err=%v", got, err)
	}

	// DSAR export includes the client metadata without the secret hash.
	exported, err := pg.ExportTenantData(ctx, tenantA)
	if err != nil {
		t.Fatalf("export tenant data: %v", err)
	}
	var exportedClients []map[string]any
	if err := json.Unmarshal(exported.OAuthClients, &exportedClients); err != nil {
		t.Fatalf("unmarshal oauth_clients export: %v (%s)", err, string(exported.OAuthClients))
	}
	if len(exportedClients) != 1 || exportedClients[0]["client_id"] != client.ClientID {
		t.Fatalf("exported oauth clients = %+v", exportedClients)
	}
	if _, hasHash := exportedClients[0]["secret_hash"]; hasHash {
		t.Fatalf("DSAR export leaked secret_hash: %+v", exportedClients[0])
	}
}
