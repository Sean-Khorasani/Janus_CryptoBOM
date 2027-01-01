package store

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

// Live-DB check for schema 90 case evidence, tenant isolation, merge transfer and DSAR.
func TestCaseEvidenceStoreMergeAndDSARLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := fmt.Sprintf("evid-live-%d", time.Now().UnixNano())
	other := fmt.Sprintf("evid-other-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM case_evidence WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM soc_cases WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	})
	for _, id := range []string{tenant, other} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant %s: %v", id, err)
		}
	}
	target, err := pg.CreateSOCCase(ctx, &SOCCase{
		TenantID: tenant, Title: "Target", Status: "new", Priority: "high", Queue: "incident",
		FindingIDs: []string{}, CreatedBy: "alice", UpdatedBy: "alice",
	})
	if err != nil {
		t.Fatalf("create target case: %v", err)
	}
	source, err := pg.CreateSOCCase(ctx, &SOCCase{
		TenantID: tenant, Title: "Source", Status: "triaged", Priority: "medium", Queue: "triage",
		FindingIDs: []string{}, CreatedBy: "bob", UpdatedBy: "bob",
	})
	if err != nil {
		t.Fatalf("create source case: %v", err)
	}
	otherCase, err := pg.CreateSOCCase(ctx, &SOCCase{
		TenantID: other, Title: "Other", Status: "new", Priority: "low", Queue: "triage",
		FindingIDs: []string{}, CreatedBy: "carol", UpdatedBy: "carol",
	})
	if err != nil {
		t.Fatalf("create other case: %v", err)
	}
	note, err := pg.CreateCaseEvidence(ctx, &CaseEvidence{
		TenantID: tenant, CaseID: source.CaseID, Kind: "note", Label: "Analyst note",
		Content: "Observed legacy TLS on gateway", CreatedBy: "alice",
	})
	if err != nil || note.EvidenceID == "" || note.Kind != "note" || note.Content != "Observed legacy TLS on gateway" {
		t.Fatalf("create note = %+v err=%v", note, err)
	}
	link, err := pg.CreateCaseEvidence(ctx, &CaseEvidence{
		TenantID: tenant, CaseID: target.CaseID, Kind: "link", Label: "Ticket",
		Content: "https://tickets.example/INC-100", CreatedBy: "bob",
	})
	if err != nil {
		t.Fatalf("create link: %v", err)
	}
	if _, err := pg.CreateCaseEvidence(ctx, &CaseEvidence{
		TenantID: other, CaseID: otherCase.CaseID, Kind: "note", Content: "Other tenant evidence",
		CreatedBy: "carol",
	}); err != nil {
		t.Fatalf("create other evidence: %v", err)
	}
	listSource, err := pg.ListCaseEvidence(ctx, tenant, source.CaseID)
	if err != nil || len(listSource) != 1 || listSource[0].EvidenceID != note.EvidenceID {
		t.Fatalf("source evidence = %+v err=%v", listSource, err)
	}
	listOtherTenant, err := pg.ListCaseEvidence(ctx, tenant, otherCase.CaseID)
	if err != nil || len(listOtherTenant) != 0 {
		t.Fatalf("cross-tenant evidence list = %+v err=%v", listOtherTenant, err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	updatedTarget, updatedSource, err := pg.MergeSOCCase(ctx, tenant, source.CaseID, target.CaseID, "carol", now)
	if err != nil || updatedTarget.CaseID != target.CaseID || updatedSource.CaseID != source.CaseID {
		t.Fatalf("merge cases = %+v %+v err=%v", updatedTarget, updatedSource, err)
	}
	targetEvidence, err := pg.ListCaseEvidence(ctx, tenant, target.CaseID)
	if err != nil || len(targetEvidence) != 2 {
		t.Fatalf("target evidence after merge = %+v err=%v", targetEvidence, err)
	}
	if targetEvidence[0].EvidenceID != note.EvidenceID && targetEvidence[1].EvidenceID != note.EvidenceID {
		t.Fatalf("source evidence not moved to target: %+v", targetEvidence)
	}
	if deleted, err := pg.DeleteCaseEvidence(ctx, other, link.EvidenceID); err != nil || deleted {
		t.Fatalf("cross-tenant delete evidence = %v err=%v", deleted, err)
	}
	if deleted, err := pg.DeleteCaseEvidence(ctx, tenant, link.EvidenceID); err != nil || !deleted {
		t.Fatalf("delete evidence = %v err=%v", deleted, err)
	}
	if deleted, err := pg.DeleteCaseEvidence(ctx, tenant, link.EvidenceID); err != nil || deleted {
		t.Fatalf("second delete evidence = %v err=%v", deleted, err)
	}

	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(exp.CaseEvidence, &rows); err != nil || len(rows) != 1 {
		t.Fatalf("exported evidence = %s err=%v", string(exp.CaseEvidence), err)
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil || counts["case_evidence"] != 1 || counts["soc_cases"] != 2 {
		t.Fatalf("purge counts = %+v err=%v", counts, err)
	}
	otherEvidence, err := pg.ListCaseEvidence(ctx, other, otherCase.CaseID)
	if err != nil || len(otherEvidence) != 1 {
		t.Fatalf("other tenant evidence after purge = %+v err=%v", otherEvidence, err)
	}
}
