package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestAgentlessScanOrchestrationLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenantA := "ut-agentless-a-" + suffix
	tenantB := "ut-agentless-b-" + suffix
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM agentless_scan_jobs WHERE tenant_id IN ($1,$2)`, tenantA, tenantB)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM agentless_schedules WHERE tenant_id IN ($1,$2)`, tenantA, tenantB)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM agentless_targets WHERE tenant_id IN ($1,$2)`, tenantA, tenantB)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM agentless_credentials WHERE tenant_id IN ($1,$2)`, tenantA, tenantB)
	})

	// Credentials round-trip ciphertext, enforce tenant-scoped names and isolation.
	credA := &AgentlessCredential{
		Name: "scan-cred", AuthType: "ssh_password", Username: "scan",
		SecretCiphertext: "v2:key-id:ciphertext-a", PassphraseCiphertext: "", CreatedBy: "admin-a",
	}
	if err := pg.UpsertAgentlessCredentialForTenant(ctx, tenantA, credA); err != nil {
		t.Fatalf("upsert credential A: %v", err)
	}
	if credA.CredentialID == "" || credA.CreatedAt.IsZero() || credA.UpdatedAt.IsZero() || !credA.SecretConfigured {
		t.Fatalf("credential A = %+v", credA)
	}
	gotCred, err := pg.GetAgentlessCredentialForTenant(ctx, tenantA, credA.CredentialID)
	if err != nil || gotCred.SecretCiphertext != "v2:key-id:ciphertext-a" || gotCred.Username != "scan" || !gotCred.SecretConfigured {
		t.Fatalf("get credential A = %+v err=%v", gotCred, err)
	}
	if _, err := pg.GetAgentlessCredentialForTenant(ctx, tenantB, credA.CredentialID); err == nil {
		t.Fatal("cross-tenant credential lookup succeeded")
	}
	credB := &AgentlessCredential{Name: "scan-cred", AuthType: "ssh_password", Username: "scan-b", SecretCiphertext: "cipher-b"}
	if err := pg.UpsertAgentlessCredentialForTenant(ctx, tenantB, credB); err != nil {
		t.Fatalf("upsert credential B with same name in other tenant: %v", err)
	}
	dupeCred := &AgentlessCredential{Name: "scan-cred", AuthType: "ssh_password", Username: "x", SecretCiphertext: "c"}
	if err := pg.UpsertAgentlessCredentialForTenant(ctx, tenantA, dupeCred); err == nil {
		t.Fatal("duplicate credential name in tenant succeeded")
	}
	credA.Username = "scan2"
	credA.SecretCiphertext = "v2:key-id:rotated"
	if err := pg.UpsertAgentlessCredentialForTenant(ctx, tenantA, credA); err != nil {
		t.Fatalf("update credential A: %v", err)
	}
	gotCred, err = pg.GetAgentlessCredentialForTenant(ctx, tenantA, credA.CredentialID)
	if err != nil || gotCred.Username != "scan2" || gotCred.SecretCiphertext != "v2:key-id:rotated" ||
		gotCred.CreatedBy != "admin-a" || !gotCred.UpdatedAt.After(gotCred.CreatedAt.Add(-time.Second)) {
		t.Fatalf("updated credential A = %+v err=%v", gotCred, err)
	}
	listCreds, err := pg.ListAgentlessCredentialsForTenant(ctx, tenantA)
	if err != nil || len(listCreds) != 1 || listCreds[0].Name != "scan-cred" {
		t.Fatalf("list credentials A = %+v err=%v", listCreds, err)
	}

	// Targets round-trip, enforce tenant/name uniqueness and clear credential on delete.
	targetA := &AgentlessTarget{
		Name: "edge-a", Address: "192.0.2.10", Port: 2222, Protocol: "ssh",
		CredentialID: credA.CredentialID, HostKeyFingerprint: "SHA256:" + strings.Repeat("A", 43),
		Enabled: true, CreatedBy: "admin-a",
	}
	if err := pg.UpsertAgentlessTargetForTenant(ctx, tenantA, targetA); err != nil {
		t.Fatalf("upsert target A: %v", err)
	}
	if targetA.TargetID == "" {
		t.Fatal("target A missing id")
	}
	gotTarget, err := pg.GetAgentlessTargetForTenant(ctx, tenantA, targetA.TargetID)
	if err != nil || gotTarget.Name != "edge-a" || gotTarget.Port != 2222 ||
		gotTarget.CredentialID != credA.CredentialID || gotTarget.LastScanAt != nil || gotTarget.LastScanStatus != "" {
		t.Fatalf("target A = %+v err=%v", gotTarget, err)
	}
	if _, err := pg.GetAgentlessTargetForTenant(ctx, tenantB, targetA.TargetID); err == nil {
		t.Fatal("cross-tenant target lookup succeeded")
	}
	targetDisabled := &AgentlessTarget{
		Name: "edge-off", Address: "192.0.2.11", Port: 22, Protocol: "ssh",
		CredentialID: credA.CredentialID, HostKeyFingerprint: "SHA256:" + strings.Repeat("B", 43),
		Enabled: false, CreatedBy: "admin-a",
	}
	if err := pg.UpsertAgentlessTargetForTenant(ctx, tenantA, targetDisabled); err != nil {
		t.Fatalf("upsert disabled target: %v", err)
	}
	dupeTarget := &AgentlessTarget{Name: "edge-a", Address: "192.0.2.12", Port: 22, Protocol: "ssh",
		CredentialID: credA.CredentialID, HostKeyFingerprint: "SHA256:" + strings.Repeat("C", 43), Enabled: true}
	if err := pg.UpsertAgentlessTargetForTenant(ctx, tenantA, dupeTarget); err == nil {
		t.Fatal("duplicate target name in tenant succeeded")
	}
	targetB := &AgentlessTarget{Name: "edge-b", Address: "192.0.2.20", Port: 22, Protocol: "ssh",
		CredentialID: credB.CredentialID, HostKeyFingerprint: "SHA256:" + strings.Repeat("D", 43), Enabled: true}
	if err := pg.UpsertAgentlessTargetForTenant(ctx, tenantB, targetB); err != nil {
		t.Fatalf("upsert target B: %v", err)
	}
	listTargets, err := pg.ListAgentlessTargetsForTenant(ctx, tenantA)
	if err != nil || len(listTargets) != 2 {
		t.Fatalf("list targets A = %+v err=%v", listTargets, err)
	}
	if listB, err := pg.ListAgentlessTargetsForTenant(ctx, tenantB); err != nil || len(listB) != 1 || listB[0].Name != "edge-b" {
		t.Fatalf("list targets B = %+v err=%v", listB, err)
	}
	// Cross-tenant update of an existing target ID fails without changing tenant A.
	cross := *targetA
	cross.Name = "hijack"
	cross.TenantID = tenantB
	if err := pg.UpsertAgentlessTargetForTenant(ctx, tenantB, &cross); err == nil {
		t.Fatal("cross-tenant target update succeeded")
	}

	// Schedules: create, update, due-run enqueue, claim and finish.
	sched := &AgentlessSchedule{
		Name: "nightly", TargetIDs: []string{targetA.TargetID, targetDisabled.TargetID},
		IntervalMinutes: 15, Enabled: true, CreatedBy: "admin-a",
	}
	past := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
	sched.NextRunAt = &past
	if err := pg.UpsertAgentlessScheduleForTenant(ctx, tenantA, sched); err != nil {
		t.Fatalf("upsert schedule: %v", err)
	}
	gotSched, err := pg.GetAgentlessScheduleForTenant(ctx, tenantA, sched.ScheduleID)
	if err != nil || gotSched.Name != "nightly" || gotSched.IntervalMinutes != 15 || len(gotSched.TargetIDs) != 2 ||
		gotSched.NextRunAt == nil || gotSched.LastRunAt != nil {
		t.Fatalf("schedule = %+v err=%v", gotSched, err)
	}
	if _, err := pg.GetAgentlessScheduleForTenant(ctx, tenantB, sched.ScheduleID); err == nil {
		t.Fatal("cross-tenant schedule lookup succeeded")
	}
	dupeSched := &AgentlessSchedule{Name: "nightly", TargetIDs: []string{targetA.TargetID}, IntervalMinutes: 5, Enabled: true}
	if err := pg.UpsertAgentlessScheduleForTenant(ctx, tenantA, dupeSched); err == nil {
		t.Fatal("duplicate schedule name in tenant succeeded")
	}
	schedB := &AgentlessSchedule{Name: "nightly", TargetIDs: []string{targetB.TargetID}, IntervalMinutes: 5, Enabled: true}
	if err := pg.UpsertAgentlessScheduleForTenant(ctx, tenantB, schedB); err != nil {
		t.Fatalf("upsert schedule B: %v", err)
	}
	// Schedule B is disabled so only tenant A's enabled targets enqueue.
	schedB.Enabled = false
	if err := pg.UpsertAgentlessScheduleForTenant(ctx, tenantB, schedB); err != nil {
		t.Fatalf("disable schedule B: %v", err)
	}

	now := time.Now().UTC()
	created, err := pg.RunDueAgentlessSchedules(ctx, now)
	if err != nil || created != 1 {
		t.Fatalf("run due schedules = %d err=%v", created, err)
	}
	if again, err := pg.RunDueAgentlessSchedules(ctx, now); err != nil || again != 0 {
		t.Fatalf("second due run = %d err=%v", again, err)
	}
	gotSched, err = pg.GetAgentlessScheduleForTenant(ctx, tenantA, sched.ScheduleID)
	if err != nil || gotSched.LastRunAt == nil || gotSched.NextRunAt == nil ||
		!gotSched.NextRunAt.After(*gotSched.LastRunAt) || gotSched.NextRunAt.Sub(*gotSched.LastRunAt) != 15*time.Minute {
		t.Fatalf("advanced schedule = %+v err=%v", gotSched, err)
	}

	jobs, err := pg.ListAgentlessScanJobsForTenant(ctx, tenantA, 50)
	if err != nil || len(jobs) != 1 {
		// Other tests could have left jobs for other tenants, which are excluded by tenant.
		t.Fatalf("jobs A = %+v err=%v", jobs, err)
	}
	if jobs[0].TargetID != targetA.TargetID || jobs[0].TargetName != "edge-a" || jobs[0].Address != "192.0.2.10" ||
		jobs[0].ScheduleID != sched.ScheduleID || jobs[0].Status != "queued" || jobs[0].RequestedBy != "schedule" {
		t.Fatalf("queued job = %+v", jobs[0])
	}
	if jobsB, err := pg.ListAgentlessScanJobsForTenant(ctx, tenantB, 50); err != nil || len(jobsB) != 0 {
		t.Fatalf("jobs B = %+v err=%v", jobsB, err)
	}
	if _, err := pg.GetAgentlessScanJobForTenant(ctx, tenantB, jobs[0].JobID); err == nil {
		t.Fatal("cross-tenant job lookup succeeded")
	}

	claimed, err := pg.ClaimNextAgentlessJob(ctx)
	if err != nil || claimed == nil {
		t.Fatalf("claim job = %+v err=%v", claimed, err)
	}
	if claimed.JobID != jobs[0].JobID || claimed.TenantID != tenantA || claimed.Status != "running" || claimed.StartedAt == nil {
		t.Fatalf("claimed job = %+v", claimed)
	}
	output := "hostname=edge-a\nopenssl=OpenSSL test\n"
	if err := pg.FinishAgentlessJob(ctx, claimed.JobID, "completed", output, ""); err != nil {
		t.Fatalf("finish job: %v", err)
	}
	finished, err := pg.GetAgentlessScanJobForTenant(ctx, tenantA, claimed.JobID)
	if err != nil || finished.Status != "completed" || finished.Output != output || finished.Error != "" || finished.FinishedAt == nil {
		t.Fatalf("finished job = %+v err=%v", finished, err)
	}
	// Target now reports its last scan metadata.
	targetAfter, err := pg.GetAgentlessTargetForTenant(ctx, tenantA, targetA.TargetID)
	if err != nil || targetAfter.LastScanAt == nil || targetAfter.LastScanStatus != "completed" {
		t.Fatalf("target after scan = %+v err=%v", targetAfter, err)
	}

	// Explicit run-now job and job tenant isolation.
	runNow := &AgentlessScanJob{TargetID: targetA.TargetID, Command: "inventory", RequestedBy: "operator-a"}
	if err := pg.CreateAgentlessScanJob(ctx, tenantA, runNow); err != nil {
		t.Fatalf("create run-now job: %v", err)
	}
	if runNow.JobID == "" || runNow.CreatedAt.IsZero() {
		t.Fatalf("run-now job = %+v", runNow)
	}
	if _, err := pg.GetAgentlessScanJobForTenant(ctx, tenantB, runNow.JobID); err == nil {
		t.Fatal("cross-tenant run-now job lookup succeeded")
	}
	claimedNow, err := pg.ClaimNextAgentlessJob(ctx)
	if err == nil && claimedNow != nil && claimedNow.JobID != runNow.JobID {
		// Drain any other queued job defensively only if it belongs to our tenant.
		t.Fatalf("unexpected claimed job = %+v (wanted %s)", claimedNow, runNow.JobID)
	}
	if err != nil || claimedNow == nil || claimedNow.JobID != runNow.JobID {
		t.Fatalf("claim run-now job = %+v err=%v", claimedNow, err)
	}
	if err := pg.FinishAgentlessJob(ctx, runNow.JobID, "failed", "", "connect failed"); err != nil {
		t.Fatalf("fail run-now job: %v", err)
	}

	// Deleting a credential clears target credential references via FK.
	if deleted, err := pg.DeleteAgentlessCredentialForTenant(ctx, tenantA, credA.CredentialID); err != nil || !deleted {
		t.Fatalf("delete credential A = %v err=%v", deleted, err)
	}
	targetCleared, err := pg.GetAgentlessTargetForTenant(ctx, tenantA, targetA.TargetID)
	if err != nil || targetCleared.CredentialID != "" {
		t.Fatalf("target after credential delete = %+v err=%v", targetCleared, err)
	}
	if deleted, err := pg.DeleteAgentlessCredentialForTenant(ctx, tenantA, credA.CredentialID); err != nil || deleted {
		t.Fatalf("delete missing credential = %v err=%v", deleted, err)
	}
	if deleted, err := pg.DeleteAgentlessScheduleForTenant(ctx, tenantB, sched.ScheduleID); err != nil || deleted {
		t.Fatalf("cross-tenant schedule delete = %v err=%v", deleted, err)
	}
	if deleted, err := pg.DeleteAgentlessScheduleForTenant(ctx, tenantA, sched.ScheduleID); err != nil || !deleted {
		t.Fatalf("delete schedule A = %v err=%v", deleted, err)
	}
	if deleted, err := pg.DeleteAgentlessTargetForTenant(ctx, tenantA, targetA.TargetID); err != nil || !deleted {
		t.Fatalf("delete target A = %v err=%v", deleted, err)
	}
}
