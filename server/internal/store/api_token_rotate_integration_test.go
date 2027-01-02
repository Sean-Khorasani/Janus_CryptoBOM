package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Live-DB check for API token rotation (old hash invalidated, new hash active,
// revoked/expired/cross-tenant tokens cannot rotate).
func TestAPITokenRotateLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := fmt.Sprintf("token-rot-%d", time.Now().UnixNano())
	other := fmt.Sprintf("token-rot-other-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM api_tokens WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	})
	for _, id := range []string{tenant, other} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant: %v", err)
		}
	}
	exp := time.Now().Add(24 * time.Hour)
	tok := &APIToken{
		TokenID: "tok-" + tenant, Name: "ci", Prefix: "jn_oldprefix", TokenHash: "old-hash",
		Role: "operator", TenantID: tenant, CreatedBy: "admin", ExpiresAt: &exp, RateLimitPerMinute: 45,
	}
	if err := pg.CreateAPIToken(ctx, tok); err != nil {
		t.Fatalf("create token: %v", err)
	}
	rotated, err := pg.RotateAPIToken(ctx, tok.TokenID, tenant, "new-hash", "jn_newprefix")
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if rotated.TokenID != tok.TokenID || rotated.Name != "ci" || rotated.Role != "operator" ||
		rotated.TenantID != tenant || rotated.Prefix != "jn_newprefix" || rotated.TokenHash != "new-hash" || rotated.LastUsedAt != nil ||
		rotated.RateLimitPerMinute != 45 {
		t.Fatalf("rotated token = %+v", rotated)
	}
	if _, err := pg.GetAPITokenByHash(ctx, "old-hash"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("old hash lookup err = %v, want ErrNoRows", err)
	}
	byNew, err := pg.GetAPITokenByHash(ctx, "new-hash")
	if err != nil || byNew.TokenID != tok.TokenID || byNew.Role != "operator" || byNew.RateLimitPerMinute != 45 {
		t.Fatalf("new hash lookup = %+v err=%v", byNew, err)
	}
	updated, err := pg.UpdateAPITokenRateLimit(ctx, tenant, tok.TokenID, 15)
	if err != nil || updated.RateLimitPerMinute != 15 || updated.TokenID != tok.TokenID {
		t.Fatalf("update rate limit = %+v err=%v", updated, err)
	}
	byNew, err = pg.GetAPITokenByHash(ctx, "new-hash")
	if err != nil || byNew.RateLimitPerMinute != 15 {
		t.Fatalf("rate limit not persisted: %+v err=%v", byNew, err)
	}
	if _, err := pg.UpdateAPITokenRateLimit(ctx, other, tok.TokenID, 5); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant rate limit err = %v, want ErrNoRows", err)
	}
	if _, err := pg.RotateAPIToken(ctx, tok.TokenID, other, "cross-hash", "jn_cross"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant rotate err = %v, want ErrNoRows", err)
	}

	// Revoked token cannot rotate and remains revoked.
	if revoked, err := pg.RevokeAPIToken(ctx, tok.TokenID, tenant); err != nil || !revoked {
		t.Fatalf("revoke = %v err=%v", revoked, err)
	}
	if _, err := pg.RotateAPIToken(ctx, tok.TokenID, tenant, "revoked-hash", "jn_revoked"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("revoked rotate err = %v, want ErrNoRows", err)
	}
	if _, err := pg.UpdateAPITokenRateLimit(ctx, tenant, tok.TokenID, 5); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("revoked rate limit err = %v, want ErrNoRows", err)
	}
	// Expired token cannot rotate.
	past := time.Now().Add(-time.Hour)
	expired := &APIToken{
		TokenID: "tok-exp-" + tenant, Name: "expired", Prefix: "jn_expired", TokenHash: "expired-hash",
		Role: "viewer", TenantID: tenant, CreatedBy: "admin", ExpiresAt: &past,
	}
	if err := pg.CreateAPIToken(ctx, expired); err != nil {
		t.Fatalf("create expired token: %v", err)
	}
	if _, err := pg.RotateAPIToken(ctx, expired.TokenID, tenant, "expired-new", "jn_expnew"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("expired rotate err = %v, want ErrNoRows", err)
	}
}
