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

// Live-DB check for schema 81 risk register CRUD, filters, DSAR and tenancy.
func TestRiskRegisterStoreAndDSARLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := fmt.Sprintf("risk-live-%d", time.Now().UnixNano())
	other := fmt.Sprintf("risk-other-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM risk_register_entries WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	})
	for _, id := range []string{tenant, other} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant: %v", err)
		}
	}
	due := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	low, err := pg.CreateRiskRegisterEntry(ctx, &RiskRegisterEntry{
		TenantID: tenant, Title: "Weak TLS listener", Category: "cryptographic",
		Owner: "alice", Status: "open", Likelihood: 2, Impact: 3,
		Treatment: "Upgrade cert", ReviewDueAt: &due, CreatedBy: "alice", UpdatedBy: "alice",
	})
	if err != nil {
		t.Fatalf("create low: %v", err)
	}
	if low.Score != 6 || low.EntryID == "" {
		t.Fatalf("low score/id = %+v", low)
	}
	high, err := pg.CreateRiskRegisterEntry(ctx, &RiskRegisterEntry{
		TenantID: tenant, Title: "RSA-1024 signing key", Category: "cryptographic",
		Owner: "bob", Status: "in_progress", Likelihood: 5, Impact: 5,
		Treatment: "Rotate to ML-DSA", AssetRef: "host-1", FindingID: "f-1",
		CreatedBy: "alice", UpdatedBy: "alice",
	})
	if err != nil {
		t.Fatalf("create high: %v", err)
	}
	if high.Score != 25 {
		t.Fatalf("high score = %d", high.Score)
	}
	otherEntry, err := pg.CreateRiskRegisterEntry(ctx, &RiskRegisterEntry{
		TenantID: other, Title: "Other tenant risk", Status: "open",
		Likelihood: 1, Impact: 1, CreatedBy: "bob", UpdatedBy: "bob",
	})
	if err != nil {
		t.Fatalf("create other: %v", err)
	}

	all, err := pg.ListRiskRegisterEntries(ctx, tenant, RiskRegisterFilter{})
	if err != nil || len(all) != 2 || all[0].EntryID != high.EntryID {
		t.Fatalf("list all = %+v err=%v", all, err)
	}
	byOwner, err := pg.ListRiskRegisterEntries(ctx, tenant, RiskRegisterFilter{Owner: "alice"})
	if err != nil || len(byOwner) != 1 || byOwner[0].EntryID != low.EntryID {
		t.Fatalf("list owner = %+v err=%v", byOwner, err)
	}
	byQuery, err := pg.ListRiskRegisterEntries(ctx, tenant, RiskRegisterFilter{Query: "SIGNING"})
	if err != nil || len(byQuery) != 1 || byQuery[0].EntryID != high.EntryID {
		t.Fatalf("list query = %+v err=%v", byQuery, err)
	}
	minScore, err := pg.ListRiskRegisterEntries(ctx, tenant, RiskRegisterFilter{MinScore: 20})
	if err != nil || len(minScore) != 1 || minScore[0].Score != 25 {
		t.Fatalf("list min_score = %+v err=%v", minScore, err)
	}
	byStatus, err := pg.ListRiskRegisterEntries(ctx, tenant, RiskRegisterFilter{Status: "in_progress"})
	if err != nil || len(byStatus) != 1 || byStatus[0].EntryID != high.EntryID {
		t.Fatalf("list status = %+v err=%v", byStatus, err)
	}

	if _, err := pg.GetRiskRegisterEntry(ctx, other, high.EntryID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant get err=%v", err)
	}
	updated, err := pg.UpdateRiskRegisterEntry(ctx, &RiskRegisterEntry{
		TenantID: tenant, EntryID: high.EntryID, Title: "RSA-1024 signing key",
		Category: "cryptographic", Owner: "bob", Status: "mitigated",
		Likelihood: 2, Impact: 4, Treatment: "Rotated", AssetRef: "host-1",
		FindingID: "f-1", UpdatedBy: "carol",
	})
	if err != nil || updated.Score != 8 || updated.Status != "mitigated" || updated.UpdatedBy != "carol" {
		t.Fatalf("update = %+v err=%v", updated, err)
	}
	if _, err := pg.UpdateRiskRegisterEntry(ctx, &RiskRegisterEntry{
		TenantID: other, EntryID: high.EntryID, Title: "Sneak", Status: "open",
		Likelihood: 1, Impact: 1, UpdatedBy: "mallory",
	}); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant update err=%v", err)
	}
	if deleted, err := pg.DeleteRiskRegisterEntry(ctx, other, high.EntryID); err != nil || deleted {
		t.Fatalf("cross-tenant delete = %v err=%v", deleted, err)
	}

	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(exp.RiskRegister, &rows); err != nil || len(rows) != 2 {
		t.Fatalf("exported risk register = %s err=%v", string(exp.RiskRegister), err)
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil || counts["risk_register_entries"] != 2 {
		t.Fatalf("purge counts = %+v err=%v", counts, err)
	}
	otherRemaining, err := pg.GetRiskRegisterEntry(ctx, other, otherEntry.EntryID)
	if err != nil || otherRemaining.Title != "Other tenant risk" {
		t.Fatalf("other tenant entry = %+v err=%v", otherRemaining, err)
	}
	// Ensure cross-tenant delete path leaves other rows intact.
	if deleted, err := pg.DeleteRiskRegisterEntry(ctx, other, otherEntry.EntryID); err != nil || !deleted {
		t.Fatalf("delete other = %v err=%v", deleted, err)
	}
}
