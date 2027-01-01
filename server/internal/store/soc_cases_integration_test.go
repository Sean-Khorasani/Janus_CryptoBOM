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
