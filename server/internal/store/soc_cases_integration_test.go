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

// Live-DB check for schema 83 SOC cases, filters, overdue, finding validation,
// tenancy and DSAR integration.
func TestSOCCasesStoreAndDSARLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := fmt.Sprintf("case-live-%d", time.Now().UnixNano())
	other := fmt.Sprintf("case-other-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM soc_cases WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM crypto_findings WHERE finding_id IN ($1,$2)`, tenant+"-f1", other+"-f1")
		_, _ = pg.pool.Exec(ctx, `DELETE FROM assets WHERE host_uuid IN ($1,$2)`, tenant+"-host", other+"-host")
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	})
	for _, id := range []string{tenant, other} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant: %v", err)
		}
	}
	for _, item := range []struct {
		tenantID, host, finding, telemetry string
	}{
		{tenant, tenant + "-host", tenant + "-f1", tenant + "-t1"},
		{other, other + "-host", other + "-f1", other + "-t1"},
	} {
		if _, err := pg.pool.Exec(ctx, `INSERT INTO assets
(host_uuid, tenant_id, hostname, os_name, os_version, arch, execution_mode)
VALUES ($1,$2,$3,'Linux','6','x86_64',1)`, item.host, item.tenantID, item.host); err != nil {
			t.Fatalf("insert asset: %v", err)
		}
		if _, err := pg.pool.Exec(ctx, `INSERT INTO telemetry_payloads
(telemetry_id, host_uuid, scan_started, scan_finished, component_count, finding_count, network_observation_count, payload)
VALUES ($1,$2,now(),now(),0,1,0,'{}'::jsonb)`, item.telemetry, item.host); err != nil {
			t.Fatalf("insert telemetry: %v", err)
		}
		if _, err := pg.pool.Exec(ctx, `INSERT INTO crypto_findings
(finding_id, telemetry_id, host_uuid, severity, title, description, asset_ref, algorithm, policy_rule_id, migration_profile, status)
VALUES ($1,$2,$3,4,'Test case finding','desc',$4,'RSA','JANUS-1','pqc','open')`,
			item.finding, item.telemetry, item.host, item.tenantID+"-ref"); err != nil {
			t.Fatalf("insert finding: %v", err)
		}
	}
	if missing, err := pg.FindMissingTenantFindingIDs(ctx, tenant, []string{tenant + "-f1", other + "-f1", "does-not-exist"}); err != nil || len(missing) != 2 {
		t.Fatalf("missing findings = %v err=%v", missing, err)
	}
	if missing, err := pg.FindMissingTenantFindingIDs(ctx, tenant, nil); err != nil || len(missing) != 0 {
		t.Fatalf("empty missing findings = %v err=%v", missing, err)
	}

	past := time.Now().UTC().Add(-2 * time.Hour)
	future := time.Now().UTC().Add(24 * time.Hour)
	standard, err := pg.CreateSOCCase(ctx, &SOCCase{
		TenantID: tenant, Title: "Investigate legacy RSA exposure",
		Summary: "Host reported RSA-1024 certificate", Status: "new", Priority: "high",
		Queue: "triage", Assignee: "alice", DueAt: &past,
		FindingIDs: []string{tenant + "-f1"}, CreatedBy: "alice", UpdatedBy: "alice",
	})
	if err != nil {
		t.Fatalf("create standard: %v", err)
	}
	if !standard.Overdue || len(standard.FindingIDs) != 1 || standard.FindingIDs[0] != tenant+"-f1" {
		t.Fatalf("standard case = %+v", standard)
	}
	critical, err := pg.CreateSOCCase(ctx, &SOCCase{
		TenantID: tenant, Title: "Critical incident", Status: "in_progress",
		Priority: "critical", Queue: "incident", Assignee: "bob",
		FindingIDs: []string{}, CreatedBy: "alice", UpdatedBy: "alice",
	})
	if err != nil {
		t.Fatalf("create critical: %v", err)
	}
	closed, err := pg.CreateSOCCase(ctx, &SOCCase{
		TenantID: tenant, Title: "Closed case", Status: "closed",
		Priority: "low", Queue: "triage", DueAt: &past,
		FindingIDs: []string{}, CreatedBy: "alice", UpdatedBy: "alice",
	})
	if err != nil {
		t.Fatalf("create closed: %v", err)
	}
	if closed.Overdue {
		t.Fatalf("closed case must not be overdue: %+v", closed)
	}
	otherCase, err := pg.CreateSOCCase(ctx, &SOCCase{
		TenantID: other, Title: "Other tenant case", Status: "new",
		Priority: "low", Queue: "triage", FindingIDs: []string{},
		CreatedBy: "bob", UpdatedBy: "bob",
	})
	if err != nil {
		t.Fatalf("create other: %v", err)
	}

	list, err := pg.ListSOCCases(ctx, tenant, SOCCaseFilter{})
	if err != nil || len(list) != 3 {
		t.Fatalf("list = %+v err=%v", list, err)
	}
	if list[0].CaseID != critical.CaseID {
		t.Fatalf("expected critical first, got %+v", list)
	}
	overdue := true
	overdueRows, err := pg.ListSOCCases(ctx, tenant, SOCCaseFilter{Overdue: &overdue})
	if err != nil || len(overdueRows) != 1 || overdueRows[0].CaseID != standard.CaseID {
		t.Fatalf("overdue list = %+v err=%v", overdueRows, err)
	}
	notOverdue := false
	notOverdueRows, err := pg.ListSOCCases(ctx, tenant, SOCCaseFilter{Overdue: &notOverdue})
	if err != nil || len(notOverdueRows) != 2 {
		t.Fatalf("not overdue list = %+v err=%v", notOverdueRows, err)
	}
	byQueue, err := pg.ListSOCCases(ctx, tenant, SOCCaseFilter{Queue: "incident"})
	if err != nil || len(byQueue) != 1 || byQueue[0].CaseID != critical.CaseID {
		t.Fatalf("queue filter = %+v err=%v", byQueue, err)
	}
	byQuery, err := pg.ListSOCCases(ctx, tenant, SOCCaseFilter{Query: "LEGACY rsa"})
	if err != nil || len(byQuery) != 1 || byQuery[0].CaseID != standard.CaseID {
		t.Fatalf("query filter = %+v err=%v", byQuery, err)
	}
	if _, err := pg.GetSOCCase(ctx, other, standard.CaseID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant get err=%v", err)
	}
	paged, err := pg.ListSOCCases(ctx, tenant, SOCCaseFilter{Limit: 1, Offset: 1})
	if err != nil || len(paged) != 1 || paged[0].CaseID != standard.CaseID {
		t.Fatalf("paged cases = %+v err=%v", paged, err)
	}
	total, err := pg.CountSOCCases(ctx, tenant, SOCCaseFilter{})
	if err != nil || total != 3 {
		t.Fatalf("count cases = %d err=%v", total, err)
	}
	incidentTotal, err := pg.CountSOCCases(ctx, tenant, SOCCaseFilter{Queue: "incident"})
	if err != nil || incidentTotal != 1 {
		t.Fatalf("count incident cases = %d err=%v", incidentTotal, err)
	}
	if otherTotal, err := pg.CountSOCCases(ctx, other, SOCCaseFilter{}); err != nil || otherTotal != 1 {
		t.Fatalf("count other tenant cases = %d err=%v", otherTotal, err)
	}

	updated, err := pg.UpdateSOCCase(ctx, &SOCCase{
		TenantID: tenant, CaseID: standard.CaseID, Title: "Investigate legacy RSA exposure",
		Summary: "Escalated", Status: "pending_approval", Priority: "critical",
		Queue: "incident", Assignee: "carol", DueAt: &future,
		FindingIDs: []string{tenant + "-f1"}, UpdatedBy: "carol",
	})
	if err != nil || updated.Status != "pending_approval" || updated.Priority != "critical" || updated.Overdue || updated.UpdatedBy != "carol" || updated.CreatedBy != "alice" {
		t.Fatalf("updated = %+v err=%v", updated, err)
	}
	if _, err := pg.UpdateSOCCase(ctx, &SOCCase{
		TenantID: other, CaseID: standard.CaseID, Title: "Sneak", Status: "new",
		Priority: "low", Queue: "triage", FindingIDs: []string{}, UpdatedBy: "mallory",
	}); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant update err=%v", err)
	}
	if deleted, err := pg.DeleteSOCCase(ctx, other, standard.CaseID); err != nil || deleted {
		t.Fatalf("cross-tenant delete = %v err=%v", deleted, err)
	}

	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(exp.SocCases, &rows); err != nil || len(rows) != 3 {
		t.Fatalf("exported cases = %s err=%v", string(exp.SocCases), err)
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil || counts["soc_cases"] != 3 {
		t.Fatalf("purge counts = %+v err=%v", counts, err)
	}
	otherRemaining, err := pg.GetSOCCase(ctx, other, otherCase.CaseID)
	if err != nil || otherRemaining.Title != "Other tenant case" {
		t.Fatalf("other tenant case = %+v err=%v", otherRemaining, err)
	}
	if deleted, err := pg.DeleteSOCCase(ctx, other, otherCase.CaseID); err != nil || !deleted {
		t.Fatalf("delete other = %v err=%v", deleted, err)
	}
}

// Live-DB check for schema 89 duplicate-case merge (union findings, source closure).
func TestSOCCaseMergeLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := fmt.Sprintf("case-merge-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM soc_cases WHERE tenant_id=$1`, tenant)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id=$1`, tenant)
	})
	if err := pg.CreateTenant(ctx, &Tenant{TenantID: tenant, Name: tenant}); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	target, err := pg.CreateSOCCase(ctx, &SOCCase{
		TenantID: tenant, Title: "Target", Status: "in_progress", Priority: "high",
		Queue: "incident", FindingIDs: []string{"f2", "f3"}, CreatedBy: "alice", UpdatedBy: "alice",
	})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}
	source, err := pg.CreateSOCCase(ctx, &SOCCase{
		TenantID: tenant, Title: "Source", Status: "triaged", Priority: "medium",
		Queue: "triage", FindingIDs: []string{"f1", "f2"}, CreatedBy: "bob", UpdatedBy: "bob",
	})
	if err != nil {
		t.Fatalf("create source: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	updatedTarget, updatedSource, err := pg.MergeSOCCase(ctx, tenant, source.CaseID, target.CaseID, "carol", now)
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	if strings.Join(updatedTarget.FindingIDs, ",") != "f2,f3,f1" || updatedTarget.Status != "in_progress" || updatedTarget.UpdatedBy != "carol" {
		t.Fatalf("merged target = %+v", updatedTarget)
	}
	if updatedSource.Status != "closed" || updatedSource.MergedIntoCaseID != target.CaseID ||
		updatedSource.MergedAt == nil || !updatedSource.MergedAt.Equal(now) || updatedSource.UpdatedBy != "carol" {
		t.Fatalf("merged source = %+v", updatedSource)
	}
	reloadedSource, err := pg.GetSOCCase(ctx, tenant, source.CaseID)
	if err != nil || reloadedSource.Status != "closed" || reloadedSource.MergedIntoCaseID != target.CaseID {
		t.Fatalf("reloaded source = %+v err=%v", reloadedSource, err)
	}
	if _, _, err := pg.MergeSOCCase(ctx, tenant, source.CaseID, target.CaseID, "carol", now); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("second merge err = %v, want ErrNoRows", err)
	}
	// Limit enforcement: 30 + 30 distinct findings exceeds 50.
	manyTarget, err := pg.CreateSOCCase(ctx, &SOCCase{
		TenantID: tenant, Title: "Many target", Status: "new", Priority: "low", Queue: "triage",
		FindingIDs: makeIDs("mt", 30), CreatedBy: "alice", UpdatedBy: "alice",
	})
	if err != nil {
		t.Fatalf("create many target: %v", err)
	}
	manySource, err := pg.CreateSOCCase(ctx, &SOCCase{
		TenantID: tenant, Title: "Many source", Status: "new", Priority: "low", Queue: "triage",
		FindingIDs: makeIDs("ms", 30), CreatedBy: "alice", UpdatedBy: "alice",
	})
	if err != nil {
		t.Fatalf("create many source: %v", err)
	}
	if _, _, err := pg.MergeSOCCase(ctx, tenant, manySource.CaseID, manyTarget.CaseID, "carol", now); !errors.Is(err, ErrSOCCaseFindingLimit) {
		t.Fatalf("limit merge err = %v, want ErrSOCCaseFindingLimit", err)
	}
}

func makeIDs(prefix string, count int) []string {
	out := make([]string, count)
	for i := range out {
		out[i] = fmt.Sprintf("%s-%d", prefix, i)
	}
	return out
}

// Live-DB check for migration 84 atomic overdue-case escalation claiming.
// Live-DB check for schema 87 case approvals, conditional decision and
// approval-field reset when re-entering pending_approval.
func TestSOCCaseApprovalWorkflowLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := fmt.Sprintf("case-approve-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM soc_cases WHERE tenant_id=$1`, tenant)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id=$1`, tenant)
	})
	if err := pg.CreateTenant(ctx, &Tenant{TenantID: tenant, Name: tenant}); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	created, err := pg.CreateSOCCase(ctx, &SOCCase{
		TenantID: tenant, Title: "Approve me", Status: "pending_approval",
		Priority: "high", Queue: "incident", FindingIDs: []string{},
		CreatedBy: "alice", UpdatedBy: "alice",
	})
	if err != nil {
		t.Fatalf("create case: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	approved, err := pg.DecideSOCCase(ctx, tenant, created.CaseID, "approve", "bob", "approved by SOC lead", now)
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if approved.Status != "resolved" || approved.ApprovalDecision != "approved" || approved.ApprovalBy != "bob" ||
		approved.ApprovalNote != "approved by SOC lead" || approved.ApprovalAt == nil || !approved.ApprovalAt.Equal(now) ||
		approved.UpdatedBy != "bob" {
		t.Fatalf("approved case = %+v", approved)
	}
	if _, err := pg.DecideSOCCase(ctx, tenant, created.CaseID, "approve", "bob", "", now); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("second decision err = %v, want ErrNoRows", err)
	}
	rejectedCase, err := pg.CreateSOCCase(ctx, &SOCCase{
		TenantID: tenant, Title: "Reject me", Status: "pending_approval",
		Priority: "medium", Queue: "triage", FindingIDs: []string{},
		CreatedBy: "alice", UpdatedBy: "alice",
	})
	if err != nil {
		t.Fatalf("create reject case: %v", err)
	}
	rejected, err := pg.DecideSOCCase(ctx, tenant, rejectedCase.CaseID, "reject", "carol", "needs evidence", now)
	if err != nil {
		t.Fatalf("reject: %v", err)
	}
	if rejected.Status != "in_progress" || rejected.ApprovalDecision != "rejected" || rejected.ApprovalBy != "carol" || rejected.ApprovalNote != "needs evidence" {
		t.Fatalf("rejected case = %+v", rejected)
	}
	// Re-entering pending_approval clears the previous decision fields.
	reopened, err := pg.UpdateSOCCase(ctx, &SOCCase{
		TenantID: tenant, CaseID: rejectedCase.CaseID, Title: "Reject me",
		Status: "pending_approval", Priority: "medium", Queue: "triage",
		FindingIDs: []string{}, UpdatedBy: "alice",
	})
	if err != nil {
		t.Fatalf("reopen for approval: %v", err)
	}
	if reopened.Status != "pending_approval" || reopened.ApprovalDecision != "" || reopened.ApprovalBy != "" ||
		reopened.ApprovalNote != "" || reopened.ApprovalAt != nil {
		t.Fatalf("reopened case approval fields = %+v", reopened)
	}
}

func TestClaimOverdueSOCCasesLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := fmt.Sprintf("case-claim-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM soc_cases WHERE tenant_id=$1`, tenant)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id=$1`, tenant)
	})
	if err := pg.CreateTenant(ctx, &Tenant{TenantID: tenant, Name: tenant}); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	now := time.Now().UTC()
	past := now.Add(-2 * time.Hour)
	future := now.Add(1 * time.Hour)
	mk := func(title, status string, due *time.Time) *SOCCase {
		c, err := pg.CreateSOCCase(ctx, &SOCCase{
			TenantID: tenant, Title: title, Status: status, Priority: "high",
			Queue: "triage", DueAt: due, FindingIDs: []string{},
			CreatedBy: "alice", UpdatedBy: "alice",
		})
		if err != nil {
			t.Fatalf("create %s: %v", title, err)
		}
		return c
	}
	dueOpen := mk("Due open", "new", &past)
	_ = mk("Future open", "new", &future)
	_ = mk("Resolved past due", "resolved", &past)
	_ = mk("Closed past due", "closed", &past)
	recent := mk("Recently escalated", "in_progress", &past)
	old := mk("Previously escalated", "in_progress", &past)
	if _, err := pg.pool.Exec(ctx,
		`UPDATE soc_cases SET escalated_at=$2, escalation_count=1 WHERE case_id::text=$1`,
		recent.CaseID, now.Add(-1*time.Hour)); err != nil {
		t.Fatalf("seed recent escalation: %v", err)
	}
	if _, err := pg.pool.Exec(ctx,
		`UPDATE soc_cases SET escalated_at=$2, escalation_count=1 WHERE case_id::text=$1`,
		old.CaseID, now.Add(-5*time.Hour)); err != nil {
		t.Fatalf("seed old escalation: %v", err)
	}

	claimed, err := pg.ClaimOverdueSOCCases(ctx, now, now.Add(-4*time.Hour), 10)
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if len(claimed) != 2 {
		t.Fatalf("claimed %d cases, want 2: %+v", len(claimed), claimed)
	}
	byLetter := map[string]SOCCase{}
	for _, c := range claimed {
		byLetter[c.CaseID] = c
		if c.EscalatedAt == nil || c.EscalatedAt.Before(now.Add(-time.Minute)) {
			t.Fatalf("claimed case escalated_at = %v", c.EscalatedAt)
		}
	}
	first, ok1 := byLetter[dueOpen.CaseID]
	second, ok2 := byLetter[old.CaseID]
	if !ok1 || first.EscalationCount != 1 || !ok2 || second.EscalationCount != 2 {
		t.Fatalf("claimed escalation counts = %+v", claimed)
	}
	again, err := pg.ClaimOverdueSOCCases(ctx, now, now.Add(-4*time.Hour), 10)
	if err != nil || len(again) != 0 {
		t.Fatalf("second claim = %+v err=%v", again, err)
	}
	unchanged, err := pg.GetSOCCase(ctx, tenant, recent.CaseID)
	if err != nil || unchanged.EscalationCount != 1 {
		t.Fatalf("recently escalated case = %+v err=%v", unchanged, err)
	}
	reloaded, err := pg.GetSOCCase(ctx, tenant, dueOpen.CaseID)
	if err != nil || reloaded.EscalationCount != 1 || reloaded.EscalatedAt == nil {
		t.Fatalf("reloaded claimed case = %+v err=%v", reloaded, err)
	}
}
