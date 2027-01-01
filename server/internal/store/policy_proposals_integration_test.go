package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Live-DB check for schema 78 maker-checker policy proposals and DSAR integration.
func TestPolicyProposalsApprovalRollbackAndDSARLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := fmt.Sprintf("policy-proposals-live-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenant_policy_proposals WHERE tenant_id=$1`, tenant)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenant_policy_revisions WHERE tenant_id=$1`, tenant)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenant_policy_profiles WHERE tenant_id=$1`, tenant)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id=$1`, tenant)
	})
	if err := pg.CreateTenant(ctx, &Tenant{TenantID: tenant, Name: "Policy Proposals Live"}); err != nil {
		t.Fatalf("create tenant: %v", err)
	}

	version1 := "proposal-live-1"
	profile1 := `{"version":"proposal-live-1","minimum_rsa_key_bits":4096,"minimum_dh_safe_prime_bits":3072}`
	p1, err := pg.CreateTenantPolicyProposal(ctx, &TenantPolicyProposal{
		TenantID: tenant, Version: version1, Action: "update", ProfileJSON: profile1, Note: "raise floor", RequestedBy: "alice",
	})
	if err != nil {
		t.Fatalf("create proposal: %v", err)
	}
	if p1.ProposalID == "" || p1.Status != "pending" || p1.RequestedBy != "alice" || p1.RequestedAt.IsZero() {
		t.Fatalf("created proposal = %+v", p1)
	}
	if _, err := pg.GetTenantPolicyProfile(ctx, tenant, version1); err == nil {
		t.Fatal("pending proposal should not create a profile")
	}
	pending, err := pg.ListTenantPolicyProposals(ctx, tenant, version1, "pending")
	if err != nil || len(pending) != 1 || pending[0].ProposalID != p1.ProposalID {
		t.Fatalf("pending proposals = %+v err=%v", pending, err)
	}
	approved, err := pg.DecideTenantPolicyProposal(ctx, tenant, version1, p1.ProposalID, "approve", "bob", "reviewed")
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if approved.Status != "approved" || approved.DecidedBy != "bob" || approved.DecidedAt == nil || approved.DecisionNote != "reviewed" {
		t.Fatalf("approved proposal = %+v", approved)
	}
	stored, err := pg.GetTenantPolicyProfile(ctx, tenant, version1)
	if err != nil || !strings.Contains(stored.ProfileJSON, "4096") {
		t.Fatalf("stored profile = %+v err=%v", stored, err)
	}
	revs, err := pg.ListTenantPolicyRevisions(ctx, tenant, version1)
	if err != nil || len(revs) != 1 || revs[0].Action != "approved" || revs[0].ChangedBy != "bob" {
		t.Fatalf("revisions = %+v err=%v", revs, err)
	}
	if _, err := pg.DecideTenantPolicyProposal(ctx, tenant, version1, p1.ProposalID, "approve", "carol", ""); !errors.Is(err, ErrPolicyProposalDecided) {
		t.Fatalf("repeat decide err = %v, want ErrPolicyProposalDecided", err)
	}

	// Reject path records the decision but never applies the profile.
	version2 := "proposal-live-2"
	rejected, err := pg.CreateTenantPolicyProposal(ctx, &TenantPolicyProposal{
		TenantID: tenant, Version: version2, Action: "import", ProfileJSON: `{"version":"proposal-live-2"}`, RequestedBy: "alice",
	})
	if err != nil {
		t.Fatalf("create reject proposal: %v", err)
	}
	decided, err := pg.DecideTenantPolicyProposal(ctx, tenant, version2, rejected.ProposalID, "reject", "bob", "not now")
	if err != nil || decided.Status != "rejected" {
		t.Fatalf("reject = %+v err=%v", decided, err)
	}
	if _, err := pg.GetTenantPolicyProfile(ctx, tenant, version2); err == nil {
		t.Fatal("rejected proposal created a profile")
	}
	if rejectedList, err := pg.ListTenantPolicyProposals(ctx, tenant, "", "rejected"); err != nil || len(rejectedList) != 1 {
		t.Fatalf("rejected list = %+v err=%v", rejectedList, err)
	}

	// DSAR export includes proposals; purge removes them.
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(exp.TenantPolicyProposals, &rows); err != nil {
		t.Fatalf("decode exported proposals: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("exported proposals = %+v", rows)
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("purge: %v", err)
	}
	if counts["tenant_policy_proposals"] != 2 {
		t.Fatalf("purge tenant_policy_proposals = %d, want 2", counts["tenant_policy_proposals"])
	}
}
