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

// Live-DB check for schema 108 approval-chain policies, distinct approval votes,
// policy-driven resolution, reset-on-reentry, DSAR export and purge.
func TestCaseApprovalPolicyAndVotesLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := fmt.Sprintf("case-approval-policy-%d", time.Now().UnixNano())
	other := fmt.Sprintf("case-approval-other-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM case_approval_policies WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM soc_cases WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	})
	for _, id := range []string{tenant, other} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant %s: %v", id, err)
		}
	}
	if _, err := pg.GetCaseApprovalPolicy(ctx, tenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("missing approval policy err = %v, want ErrNoRows", err)
	}
	if _, err := pg.UpsertCaseApprovalPolicy(ctx, &CaseApprovalPolicy{TenantID: tenant, RequiredApprovals: 2, UpdatedBy: "root"}); err != nil {
		t.Fatalf("upsert approval policy: %v", err)
	}
	policy, err := pg.GetCaseApprovalPolicy(ctx, tenant)
	if err != nil || policy.RequiredApprovals != 2 || policy.UpdatedBy != "root" || policy.UpdatedAt == nil {
		t.Fatalf("loaded approval policy = %+v err=%v", policy, err)
	}
	if _, err := pg.GetCaseApprovalPolicy(ctx, other); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant approval policy err = %v, want ErrNoRows", err)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	created, err := pg.CreateSOCCase(ctx, &SOCCase{
		TenantID: tenant, Title: "Two approvals", Status: "pending_approval",
		Priority: "high", Queue: "incident", FindingIDs: []string{},
		CreatedBy: "alice", UpdatedBy: "alice",
	})
	if err != nil {
		t.Fatalf("create case: %v", err)
	}
	if created.ApprovalCount != 0 || created.ApprovalRequired != 2 {
		t.Fatalf("created case approval metadata = %+v", created)
	}
	partial, votes, err := pg.DecideSOCCaseWithPolicy(ctx, tenant, created.CaseID, "approve", "admin-b", "first vote", now, 2)
	if err != nil {
		t.Fatalf("first vote: %v", err)
	}
	if partial.Status != "pending_approval" || partial.ApprovalDecision != "" || partial.ApprovalBy != "" ||
		partial.ApprovalCount != 1 || partial.ApprovalRequired != 2 || votes != 1 ||
		len(partial.Approvals) != 1 || partial.Approvals[0].Approver != "admin-b" || partial.Approvals[0].Note != "first vote" {
		t.Fatalf("partial vote case = %+v votes=%d", partial, votes)
	}
	if _, _, err := pg.DecideSOCCaseWithPolicy(ctx, tenant, created.CaseID, "approve", "admin-b", "again", now, 2); !errors.Is(err, ErrSOCCaseAlreadyVoted) {
		t.Fatalf("duplicate voter err = %v, want ErrSOCCaseAlreadyVoted", err)
	}
	// Reading the case annotates policy requirement, count and votes.
	loaded, err := pg.GetSOCCase(ctx, tenant, created.CaseID)
	if err != nil || loaded.ApprovalCount != 1 || loaded.ApprovalRequired != 2 || len(loaded.Approvals) != 1 {
		t.Fatalf("annotated case = %+v err=%v", loaded, err)
	}
	listed, err := pg.ListSOCCases(ctx, tenant, SOCCaseFilter{Status: "pending_approval"})
	if err != nil || len(listed) != 1 || listed[0].ApprovalCount != 1 || listed[0].ApprovalRequired != 2 {
		t.Fatalf("annotated list = %+v err=%v", listed, err)
	}
	resolved, votes, err := pg.DecideSOCCaseWithPolicy(ctx, tenant, created.CaseID, "approve", "admin-c", "second vote", now.Add(time.Second), 2)
	if err != nil {
		t.Fatalf("second vote: %v", err)
	}
	if resolved.Status != "resolved" || resolved.ApprovalDecision != "approved" || resolved.ApprovalBy != "admin-c" ||
		resolved.ApprovalAt == nil || resolved.ApprovalCount != 2 || resolved.ApprovalRequired != 2 ||
		votes != 2 || len(resolved.Approvals) != 2 || resolved.Approvals[1].Approver != "admin-c" {
		t.Fatalf("resolved case = %+v votes=%d", resolved, votes)
	}

	// Rejection is immediate even after a partial approval.
	rejectCase, err := pg.CreateSOCCase(ctx, &SOCCase{
		TenantID: tenant, Title: "Reject chain", Status: "pending_approval",
		Priority: "medium", Queue: "triage", FindingIDs: []string{},
		CreatedBy: "alice", UpdatedBy: "alice",
	})
	if err != nil {
		t.Fatalf("create reject case: %v", err)
	}
	if _, _, err := pg.DecideSOCCaseWithPolicy(ctx, tenant, rejectCase.CaseID, "approve", "admin-b", "", now, 2); err != nil {
		t.Fatalf("partial before reject: %v", err)
	}
	rejected, votes, err := pg.DecideSOCCaseWithPolicy(ctx, tenant, rejectCase.CaseID, "reject", "admin-c", "needs evidence", now.Add(time.Second), 2)
	if err != nil || rejected.Status != "in_progress" || rejected.ApprovalDecision != "rejected" ||
		rejected.ApprovalBy != "admin-c" || votes != 2 || len(rejected.Approvals) != 2 {
		t.Fatalf("rejected case = %+v votes=%d err=%v", rejected, votes, err)
	}
	if _, _, err := pg.DecideSOCCaseWithPolicy(ctx, tenant, rejectCase.CaseID, "approve", "admin-d", "", now, 2); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("decision after reject err = %v, want ErrNoRows", err)
	}

	// Re-entering pending_approval clears votes and decision fields.
	reopened, err := pg.UpdateSOCCase(ctx, &SOCCase{
		TenantID: tenant, CaseID: rejected.CaseID, Title: rejected.Title,
		Status: "pending_approval", Priority: "medium", Queue: "triage",
		FindingIDs: []string{}, UpdatedBy: "alice",
	})
	if err != nil {
		t.Fatalf("reopen case: %v", err)
	}
	if reopened.Status != "pending_approval" || reopened.ApprovalDecision != "" || reopened.ApprovalBy != "" ||
		reopened.ApprovalCount != 0 || reopened.ApprovalRequired != 2 || len(reopened.Approvals) != 0 {
		t.Fatalf("reopened case = %+v", reopened)
	}
	if _, votes, err := pg.DecideSOCCaseWithPolicy(ctx, tenant, rejected.CaseID, "approve", "admin-b", "fresh vote", now, 2); err != nil || votes != 1 {
		t.Fatalf("revote after reopen = %d err=%v", votes, err)
	}
	// Explicit vote clearing allows the same approver to vote again.
	if err := pg.DeleteCaseApprovals(ctx, tenant, rejected.CaseID); err != nil {
		t.Fatalf("delete approvals: %v", err)
	}
	cleared, err := pg.GetSOCCase(ctx, tenant, rejected.CaseID)
	if err != nil || cleared.ApprovalCount != 0 || cleared.ApprovalRequired != 2 || len(cleared.Approvals) != 0 {
		t.Fatalf("case after vote clear = %+v err=%v", cleared, err)
	}
	if _, votes, err := pg.DecideSOCCaseWithPolicy(ctx, tenant, rejected.CaseID, "approve", "admin-b", "again", now, 2); err != nil || votes != 1 {
		t.Fatalf("vote after clear = %d err=%v", votes, err)
	}

	// DSAR export and purge include approval policies and votes; other tenants untouched.
	if _, err := pg.UpsertCaseApprovalPolicy(ctx, &CaseApprovalPolicy{TenantID: other, RequiredApprovals: 3, UpdatedBy: "other-admin"}); err != nil {
		t.Fatalf("other approval policy: %v", err)
	}
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var exportedPolicies []map[string]any
	if err := json.Unmarshal(exp.CaseApprovalPolicies, &exportedPolicies); err != nil || len(exportedPolicies) != 1 || exportedPolicies[0]["required_approvals"].(float64) != 2 {
		t.Fatalf("exported approval policies = %s err=%v", string(exp.CaseApprovalPolicies), err)
	}
	var exportedVotes []map[string]any
	if err := json.Unmarshal(exp.CaseApprovals, &exportedVotes); err != nil || len(exportedVotes) != 3 {
		t.Fatalf("exported approval votes = %s err=%v", string(exp.CaseApprovals), err)
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil || counts["case_approval_policies"] != 1 || counts["case_approvals"] != 3 || counts["soc_cases"] != 2 {
		t.Fatalf("purge counts = %+v err=%v", counts, err)
	}
	if _, err := pg.GetCaseApprovalPolicy(ctx, tenant); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("policy after purge err = %v, want ErrNoRows", err)
	}
	if remaining, err := pg.GetCaseApprovalPolicy(ctx, other); err != nil || remaining.RequiredApprovals != 3 {
		t.Fatalf("other policy after purge = %+v err=%v", remaining, err)
	}
	if deleted, err := pg.DeleteCaseApprovalPolicy(ctx, other); err != nil || !deleted {
		t.Fatalf("delete other policy = %v err=%v", deleted, err)
	}
	if _, err := pg.GetCaseApprovalPolicy(ctx, other); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("other policy after delete err = %v, want ErrNoRows", err)
	}
}
