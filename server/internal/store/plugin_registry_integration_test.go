package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestPluginRegistryAndUsageHealthLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenantA := "pr-live-a-" + suffix
	tenantB := "pr-live-b-" + suffix
	host := "pr-host-" + suffix
	scanID := "pr-scan-" + suffix
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM plugin_registry WHERE tenant_id IN ($1,$2)`, tenantA, tenantB)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM assets WHERE host_uuid=$1`, host)
	})

	futureNow := time.Now().UTC().Truncate(time.Microsecond)
	if _, err := pg.pool.Exec(ctx, `
INSERT INTO assets (host_uuid, hostname, os_name, os_version, arch, execution_mode, tenant_id, managed_agent)
VALUES ($1,$1,'Linux','1','x86_64',2,$2,true)`, host, tenantA); err != nil {
		t.Fatalf("insert asset: %v", err)
	}
	p1 := &PluginRegistryEntry{
		TenantID: tenantA, Name: "cng-probe", Version: "1.0.0", Description: "Windows probe",
		Command: "/usr/bin/certutil", Args: []string{"-csplist"}, TimeoutSeconds: 20,
		MaxMemoryMB: 256, MaxCPUPercent: 40, Enabled: true, CreatedBy: "op-a",
	}
	if err := pg.UpsertPluginRegistryEntryForTenant(ctx, tenantA, p1); err != nil {
		t.Fatalf("upsert p1: %v", err)
	}
	if p1.PluginID == "" || p1.TenantID != tenantA || p1.CreatedAt.IsZero() || p1.UpdatedAt.IsZero() {
		t.Fatalf("p1 after upsert = %+v", p1)
	}
	p2 := &PluginRegistryEntry{
		TenantID: tenantA, Name: "cng-probe", Version: "1.1.0", Command: "/usr/bin/certutil",
		Args: []string{"-csplist", "-v"}, TimeoutSeconds: 30, MaxMemoryMB: 512, MaxCPUPercent: 50,
		Enabled: false, CreatedBy: "op-a",
	}
	if err := pg.UpsertPluginRegistryEntryForTenant(ctx, tenantA, p2); err != nil {
		t.Fatalf("upsert p2: %v", err)
	}
	other := &PluginRegistryEntry{
		TenantID: tenantB, Name: "cng-probe", Version: "1.0.0", Command: "/bin/other",
		TimeoutSeconds: 30, MaxMemoryMB: 512, MaxCPUPercent: 50, Enabled: true,
	}
	if err := pg.UpsertPluginRegistryEntryForTenant(ctx, tenantB, other); err != nil {
		t.Fatalf("upsert other tenant: %v", err)
	}

	// Unique (tenant, name, version) and tenant-scoped updates.
	dup := &PluginRegistryEntry{
		TenantID: tenantA, Name: "cng-probe", Version: "1.0.0", Command: "/bin/dup",
		TimeoutSeconds: 30, MaxMemoryMB: 512, MaxCPUPercent: 50, Enabled: true,
	}
	if err := pg.UpsertPluginRegistryEntryForTenant(ctx, tenantA, dup); err == nil {
		t.Fatal("duplicate name/version should fail")
	}
	hijack := *p1
	hijack.TenantID = tenantB
	hijack.Command = "/bin/hijack"
	if err := pg.UpsertPluginRegistryEntryForTenant(ctx, tenantB, &hijack); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant update err = %v, want ErrNoRows", err)
	}
	if _, err := pg.GetPluginRegistryEntryForTenant(ctx, tenantB, p1.PluginID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant get err = %v, want ErrNoRows", err)
	}

	// Update preserves creation metadata.
	listA, err := pg.ListPluginRegistryForTenant(ctx, tenantA)
	if err != nil || len(listA) != 2 {
		t.Fatalf("list tenant A = %+v err=%v", listA, err)
	}
	createdAt := p2.CreatedAt
	time.Sleep(5 * time.Millisecond)
	p2.Command = "/usr/bin/certutil2"
	p2.Version = "1.1.1"
	if err := pg.UpsertPluginRegistryEntryForTenant(ctx, tenantA, p2); err != nil {
		t.Fatalf("update p2: %v", err)
	}
	if !p2.CreatedAt.Equal(createdAt) || p2.UpdatedAt.Before(createdAt) || p2.CreatedBy != "op-a" || p2.Command != "/usr/bin/certutil2" {
		t.Fatalf("updated p2 = %+v", p2)
	}

	// Usage health comes from latest-scan plugin components for the tenant.
	if _, err := pg.pool.Exec(ctx, `
INSERT INTO scan_runs (scan_id, host_uuid, scan_started, scan_finished)
VALUES ($1,$2,$3,$3)`, scanID, host, futureNow); err != nil {
		t.Fatalf("insert scan run: %v", err)
	}
	if _, err := pg.pool.Exec(ctx, `
INSERT INTO scan_components (scan_id, host_uuid, bom_ref, name, version, component_type, file_path, language, scan_finished)
VALUES ($1,$2,'plugin:cng-probe:1','cng-probe','','agent-plugin-output','/usr/bin/certutil','plugin',$3)`,
		scanID, host, futureNow); err != nil {
		t.Fatalf("insert scan component: %v", err)
	}
	gotP1, err := pg.GetPluginRegistryEntryForTenant(ctx, tenantA, p1.PluginID)
	if err != nil {
		t.Fatalf("get p1: %v", err)
	}
	if gotP1.AgentsReporting != 1 || gotP1.LastReportedAt == nil || !gotP1.LastReportedAt.Equal(futureNow) || gotP1.Args[0] != "-csplist" {
		t.Fatalf("p1 usage = %+v", gotP1)
	}
	// Usage is aggregated by plugin name within the tenant, so both versions of
	// cng-probe share the reported agent count.
	gotP2, err := pg.GetPluginRegistryEntryForTenant(ctx, tenantA, p2.PluginID)
	if err != nil || gotP2.AgentsReporting != 1 || gotP2.LastReportedAt == nil || !gotP2.LastReportedAt.Equal(futureNow) {
		t.Fatalf("p2 usage = %+v err=%v", gotP2, err)
	}
	otherList, err := pg.ListPluginRegistryForTenant(ctx, tenantB)
	if err != nil || len(otherList) != 1 || otherList[0].PluginID != other.PluginID || otherList[0].AgentsReporting != 0 {
		t.Fatalf("tenant B list = %+v err=%v", otherList, err)
	}

	// Delete tenant scoping and idempotency.
	if deleted, err := pg.DeletePluginRegistryEntryForTenant(ctx, tenantB, p1.PluginID); err != nil || deleted {
		t.Fatalf("cross-tenant delete = %v err=%v", deleted, err)
	}
	if deleted, err := pg.DeletePluginRegistryEntryForTenant(ctx, tenantA, p1.PluginID); err != nil || !deleted {
		t.Fatalf("delete p1 = %v err=%v", deleted, err)
	}
	if deleted, err := pg.DeletePluginRegistryEntryForTenant(ctx, tenantA, p1.PluginID); err != nil || deleted {
		t.Fatalf("second delete p1 = %v err=%v", deleted, err)
	}
	if _, err := pg.GetPluginRegistryEntryForTenant(ctx, tenantA, p1.PluginID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("get deleted p1 err = %v", err)
	}
}
