package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func strPtr(v string) *string { return &v }

// Live-DB check for BulkUpdateSOCCases: multi-field atomic updates, tenant
// isolation, rollback when any ID is missing/cross-tenant, approval-vote
// preservation on non-status edits, vote/decision reset when re-entering
// pending_approval, and assignee clearing.
func TestSOCCasesBulkUpdateLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := fmt.Sprintf("casebulk-live-%d", time.Now().UnixNano())
	other := fmt.Sprintf("casebulk-other-%d", time.Now().UnixNano())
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
	for _, item := range []struct{ tenantID, host, finding, telemetry string }{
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
VALUES ($1,$2,$3,4,'Bulk case finding','desc',$4,'RSA','JANUS-1','pqc','open')`,
			item.finding, item.telemetry, item.host, item.tenantID+"-ref"); err != nil {
			t.Fatalf("insert finding: %v", err)
		}
	}

	create := func(tenantID, title, status, priority, queue, assignee string, findingIDs []string) *SOCCase {
		t.Helper()
		c, err := pg.CreateSOCCase(ctx, &SOCCase{
			TenantID: tenantID, Title: title, Status: status, Priority: priority, Queue: queue,
			Assignee: assignee, FindingIDs: findingIDs, CreatedBy: "maker", UpdatedBy: "maker",
		})
		if err != nil {
			t.Fatalf("create %s: %v", title, err)
		}
		return c
	}
	a := create(tenant, "Case A", "new", "high", "triage", "alice", []string{tenant + "-f1"})
	b := create(tenant, "Case B", "triaged", "medium", "incident", "bob", []string{})
	c := create(other, "Other tenant case", "new", "low", "triage", "", []string{})

	// Empty IDs rejected.
	if _, err := pg.BulkUpdateSOCCases(ctx, tenant, nil, SOCCaseBulkPatch{Status: strPtr("closed")}, "op-1"); err == nil {
		t.Fatal("empty caseIDs must error")
	}

	// Multi-field update across two cases.
	now := time.Now().UTC().Truncate(time.Microsecond)
	updated, err := pg.BulkUpdateSOCCases(ctx, tenant, []string{a.CaseID, b.CaseID}, SOCCaseBulkPatch{
		Status: strPtr("pending_approval"), Priority: strPtr("critical"), Assignee: strPtr("carol"),
	}, "op-1")
	if err != nil || len(updated) != 2 {
		t.Fatalf("bulk update = %d rows err=%v", len(updated), err)
	}
	for _, row := range updated {
		if row.Status != "pending_approval" || row.Priority != "critical" || row.Assignee != "carol" || row.UpdatedBy != "op-1" {
			t.Fatalf("updated row = %+v", row)
		}
	}
	gotB, err := pg.GetSOCCase(ctx, tenant, b.CaseID)
	if err != nil || gotB.Status != "pending_approval" || gotB.Queue != "incident" || gotB.Priority != "critical" {
		t.Fatalf("case B after bulk = %+v err=%v", gotB, err)
	}
	gotC, err := pg.GetSOCCase(ctx, other, c.CaseID)
	if err != nil || gotC.Status != "new" || gotC.Priority != "low" {
		t.Fatalf("other tenant case mutated: %+v err=%v", gotC, err)
	}

	// Partial approval vote (1 of 2 required) on A.
	voted, count, err := pg.DecideSOCCaseWithPolicy(ctx, tenant, a.CaseID, "approve", "admin-1", "first vote", now, 2)
	if err != nil || count != 1 || voted.Status != "pending_approval" || voted.ApprovalCount != 1 {
		t.Fatalf("partial approval on A = %+v count=%d err=%v", voted, count, err)
	}

	// Non-status bulk edit preserves approval votes and decision fields.
	updated, err = pg.BulkUpdateSOCCases(ctx, tenant, []string{a.CaseID}, SOCCaseBulkPatch{Assignee: strPtr("dave")}, "op-2")
	if err != nil || len(updated) != 1 || updated[0].Assignee != "dave" || len(updated[0].Approvals) != 1 || updated[0].ApprovalCount != 1 {
		t.Fatalf("assignee-only bulk on pending case = %+v err=%v", updated, err)
	}
	var votes int
	if err := pg.pool.QueryRow(ctx, `SELECT count(*) FROM case_approvals WHERE tenant_id=$1 AND case_id::text=$2`, tenant, a.CaseID).Scan(&votes); err != nil || votes != 1 {
		t.Fatalf("stored approval votes after assignee edit = %d err=%v, want 1", votes, err)
	}

	// Leave pending_approval then re-enter: votes and decision fields reset.
	if _, err := pg.BulkUpdateSOCCases(ctx, tenant, []string{a.CaseID}, SOCCaseBulkPatch{Status: strPtr("in_progress")}, "op-2"); err != nil {
		t.Fatalf("bulk to in_progress: %v", err)
	}
	reentered, err := pg.BulkUpdateSOCCases(ctx, tenant, []string{a.CaseID}, SOCCaseBulkPatch{Status: strPtr("pending_approval")}, "op-2")
	if err != nil || len(reentered) != 1 {
		t.Fatalf("bulk re-enter pending = %+v err=%v", reentered, err)
	}
	if len(reentered[0].Approvals) != 0 || reentered[0].ApprovalCount != 0 || reentered[0].ApprovalDecision != "" || reentered[0].ApprovalBy != "" || reentered[0].ApprovalNote != "" {
		t.Fatalf("re-entered pending case retained approval state: %+v", reentered[0])
	}
	if err := pg.pool.QueryRow(ctx, `SELECT count(*) FROM case_approvals WHERE tenant_id=$1 AND case_id::text=$2`, tenant, a.CaseID).Scan(&votes); err != nil || votes != 0 {
		t.Fatalf("stored approval votes after re-enter = %d err=%v, want 0", votes, err)
	}

	// Atomicity: one missing ID rolls back the entire batch.
	_, err = pg.BulkUpdateSOCCases(ctx, tenant, []string{a.CaseID, "missing-case-id"}, SOCCaseBulkPatch{Status: strPtr("closed"), Priority: strPtr("low")}, "op-3")
	if !errors.Is(err, ErrSOCCaseNotFound) {
		t.Fatalf("missing-id bulk err = %v, want ErrSOCCaseNotFound", err)
	}
	afterFailed, err := pg.GetSOCCase(ctx, tenant, a.CaseID)
	if err != nil || afterFailed.Status != "pending_approval" || afterFailed.Priority != "critical" || afterFailed.Assignee != "dave" || afterFailed.UpdatedBy != "op-2" {
		t.Fatalf("case A changed by failed atomic bulk: %+v err=%v", afterFailed, err)
	}
	// Cross-tenant ID also fails atomically and leaves the foreign case alone.
	_, err = pg.BulkUpdateSOCCases(ctx, tenant, []string{a.CaseID, c.CaseID}, SOCCaseBulkPatch{Status: strPtr("closed")}, "op-3")
	if !errors.Is(err, ErrSOCCaseNotFound) {
		t.Fatalf("cross-tenant bulk err = %v, want ErrSOCCaseNotFound", err)
	}
	afterFailed, _ = pg.GetSOCCase(ctx, tenant, a.CaseID)
	otherAfter, _ := pg.GetSOCCase(ctx, other, c.CaseID)
	if afterFailed.Status != "pending_approval" || otherAfter.Status != "new" {
		t.Fatalf("failed cross-tenant bulk mutated rows: A=%q C=%q", afterFailed.Status, otherAfter.Status)
	}

	// Clearing assignee with an empty string and updating queue works.
	cleared, err := pg.BulkUpdateSOCCases(ctx, tenant, []string{a.CaseID, b.CaseID}, SOCCaseBulkPatch{Assignee: strPtr(""), Queue: strPtr("soc-tier2")}, "op-4")
	if err != nil || len(cleared) != 2 {
		t.Fatalf("clear assignee/queue bulk = %d err=%v", len(cleared), err)
	}
	for _, row := range cleared {
		if row.Assignee != "" || row.Queue != "soc-tier2" || row.UpdatedBy != "op-4" {
			t.Fatalf("cleared row = %+v", row)
		}
	}
}
