package store

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/pb"
)

// Creates an isolated temporary database at a historical schema version by
// applying migrations 1..fromVersion in order (in transactions, like
// EnsureSchema), seeds representative pre-upgrade rows, upgrades via
// EnsureSchema to the latest schema and verifies data/defaults and new tables.
func newHistoricalPostgres(t *testing.T, ctx context.Context, admin *Postgres, fromVersion int) *Postgres {
	t.Helper()
	baseURL := os.Getenv("JANUS_TEST_DATABASE_URL")
	if baseURL == "" {
		t.Skip("set JANUS_TEST_DATABASE_URL to run live upgrade tests")
	}
	var isSuper, canCreateDB bool
	if err := admin.pool.QueryRow(ctx, `SELECT rolsuper, rolcreatedb FROM pg_roles WHERE rolname=current_user`).Scan(&isSuper, &canCreateDB); err != nil {
		t.Fatalf("role check: %v", err)
	}
	if !isSuper && !canCreateDB {
		t.Skip("database role lacks CREATEDB privilege for isolated upgrade database test")
	}
	if fromVersion >= SchemaVersion() {
		t.Fatalf("fromVersion %d must be below latest %d", fromVersion, SchemaVersion())
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		t.Fatalf("parse JANUS_TEST_DATABASE_URL: %v", err)
	}
	suffix := time.Now().UnixNano()
	dbName := fmt.Sprintf("janus_upgrade_%d", suffix)
	u.Path = "/" + dbName
	tempDSN := u.String()

	if _, err := admin.pool.Exec(ctx, `CREATE DATABASE `+dbName); err != nil {
		t.Fatalf("create temp upgrade database: %v", err)
	}
	pgTemp, err := NewPostgres(ctx, PostgresConfig{
		DatabaseURL: tempDSN, MaxConns: 2, MinConns: 1,
		MaxConnLifetime: time.Minute, MaxConnIdleTime: time.Minute,
	})
	if err != nil {
		_, _ = admin.pool.Exec(ctx, `DROP DATABASE IF EXISTS `+dbName+` WITH (FORCE)`)
		t.Fatalf("connect temp upgrade database: %v", err)
	}
	t.Cleanup(func() {
		pgTemp.Close()
		_, _ = admin.pool.Exec(context.Background(), `DROP DATABASE IF EXISTS `+dbName+` WITH (FORCE)`)
	})

	// Ensure schema_version table exists matching EnsureSchema DDL.
	if _, err := pgTemp.pool.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_version (
  version INTEGER PRIMARY KEY,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  description TEXT NOT NULL DEFAULT ''
)`); err != nil {
		t.Fatalf("create schema_version in temp DB: %v", err)
	}
	migs := append([]migration(nil), migrations...)
	sort.Slice(migs, func(i, j int) bool { return migs[i].Version < migs[j].Version })
	applied := 0
	for _, m := range migs {
		if m.Version > fromVersion {
			break
		}
		tx, err := pgTemp.pool.Begin(ctx)
		if err != nil {
			t.Fatalf("begin historical migration v%d: %v", m.Version, err)
		}
		if _, err := tx.Exec(ctx, m.SQL); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatalf("apply historical migration v%d (%s): %v", m.Version, m.Description, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_version (version, description) VALUES ($1,$2)`, m.Version, m.Description); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatalf("record historical migration v%d: %v", m.Version, err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("commit historical migration v%d: %v", m.Version, err)
		}
		applied++
	}
	if applied == 0 || applied != fromVersion {
		t.Fatalf("applied %d historical migrations, expected contiguous 1..%d", applied, fromVersion)
	}
	return pgTemp
}

func assertUpgradedToLatest(t *testing.T, ctx context.Context, pg *Postgres) {
	t.Helper()
	var maxVersion, rowCount int
	if err := pg.pool.QueryRow(ctx, `SELECT COALESCE(MAX(version),0), count(*) FROM schema_version`).Scan(&maxVersion, &rowCount); err != nil {
		t.Fatalf("read schema_version: %v", err)
	}
	if maxVersion != SchemaVersion() || rowCount != SchemaVersion() {
		t.Fatalf("schema_version after upgrade: max=%d count=%d, want %d each", maxVersion, rowCount, SchemaVersion())
	}
	// Re-running EnsureSchema is a no-op on an already-upgraded database.
	if err := pg.EnsureSchema(ctx); err != nil {
		t.Fatalf("idempotent EnsureSchema after upgrade: %v", err)
	}
}

func TestUpgradeFromSchema68ReportSchedulesLive(t *testing.T) {
	ctx := context.Background()
	admin := liveTestPostgres(t, ctx)
	pg := newHistoricalPostgres(t, ctx, admin, 68)
	tenant := "up68-tenant"
	schedID := "00000000-0000-0000-0000-000000000068"

	// Seed rows using schema 68 columns only.
	if _, err := pg.pool.Exec(ctx, `INSERT INTO tenants (tenant_id, name) VALUES ($1,'Upgrade 68')`, tenant); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	if _, err := pg.pool.Exec(ctx, `INSERT INTO report_schedules
(schedule_id, tenant_id, name, format, interval_hours, webhook_url, secret_token, enabled, next_run_at, created_by)
VALUES ($1,$2,'Legacy webhook schedule','csv',12,'https://siem.example.com/v68','legacy-hmac-secret',true,now() + interval '2 hours','legacy-op')`,
		schedID, tenant); err != nil {
		t.Fatalf("seed v68 report schedule: %v", err)
	}

	if err := pg.EnsureSchema(ctx); err != nil {
		t.Fatalf("upgrade 68 -> latest: %v", err)
	}
	assertUpgradedToLatest(t, ctx, pg)

	// Pre-existing schedule preserved with new migration 112 column defaults and secret intact.
	got, err := pg.GetReportSchedule(ctx, tenant, schedID)
	if err != nil || got == nil {
		t.Fatalf("load upgraded schedule: %v", err)
	}
	if got.Name != "Legacy webhook schedule" || got.Format != "csv" || got.IntervalHours != 12 ||
		got.WebhookURL != "https://siem.example.com/v68" || got.SecretToken != "legacy-hmac-secret" ||
		got.DeliveryChannel != "webhook" || got.RouteID != "" || got.EmailTo != "" || !got.Enabled {
		t.Fatalf("upgraded v68 schedule fields = %+v", got)
	}
	settings, err := pg.GetTenantSettings(ctx, tenant)
	if err != nil || settings.EnforceMaintenanceWindows {
		t.Fatalf("upgraded default tenant settings = %+v err=%v", settings, err)
	}
	// New migration 112 columns accept new writes (email PDF schedule).
	createdEmail, err := pg.CreateReportSchedule(ctx, &ReportSchedule{
		TenantID: tenant, Name: "Post-upgrade email PDF", Format: "pdf", IntervalHours: 24,
		DeliveryChannel: "email", RouteID: "route-mail-1", EmailTo: "soc@example.com", Enabled: true,
	})
	if err != nil || createdEmail.DeliveryChannel != "email" || createdEmail.EmailTo != "soc@example.com" {
		t.Fatalf("post-upgrade create email schedule = %+v err=%v", createdEmail, err)
	}
}

func TestUpgradeFromSchema104SOCAndDepartmentsLive(t *testing.T) {
	ctx := context.Background()
	admin := liveTestPostgres(t, ctx)
	pg := newHistoricalPostgres(t, ctx, admin, 104)
	tenant := "up104-tenant"
	host := "up104-host-1"
	deptID := "00000000-0000-0000-0000-000000001040"

	if _, err := pg.pool.Exec(ctx, `INSERT INTO tenants (tenant_id, name) VALUES ($1,'Upgrade 104')`, tenant); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	if _, err := pg.pool.Exec(ctx, `INSERT INTO departments (department_id, tenant_id, code, name, created_by, updated_by)
VALUES ($1,$2,'eng','Engineering','admin','admin')`, deptID, tenant); err != nil {
		t.Fatalf("seed department: %v", err)
	}
	if _, err := pg.pool.Exec(ctx, `INSERT INTO assets (host_uuid, tenant_id, hostname, os_name, os_version, arch, execution_mode)
VALUES ($1,$2,'up104-host','linux','6','x86_64',1)`, host, tenant); err != nil {
		t.Fatalf("seed asset: %v", err)
	}
	if _, err := pg.pool.Exec(ctx, `INSERT INTO asset_metadata (host_uuid, owner, criticality, department_id)
VALUES ($1,'alice','high',$2)`, host, deptID); err != nil {
		t.Fatalf("seed asset metadata: %v", err)
	}
	var caseID string
	if err := pg.pool.QueryRow(ctx, `INSERT INTO soc_cases
(tenant_id, title, summary, status, priority, queue, finding_ids, created_by, updated_by)
VALUES ($1,'Legacy RSA case','pre-105 case','pending_approval','high','incident','[]'::jsonb,'alice','alice')
RETURNING case_id::text`, tenant).Scan(&caseID); err != nil {
		t.Fatalf("seed v104 SOC case: %v", err)
	}
	// Also seed a permission group at v104 (with department_id column present).
	pgGroupID := "00000000-0000-0000-0000-000000001045"
	if _, err := pg.pool.Exec(ctx, `INSERT INTO permission_groups (group_id, tenant_id, name, description, permissions, department_id, created_by)
VALUES ($1,$2,'Platform viewers','scoped viewers','{inventory:read}',$3,'admin')`, pgGroupID, tenant, deptID); err != nil {
		t.Fatalf("seed v104 permission group: %v", err)
	}

	if err := pg.EnsureSchema(ctx); err != nil {
		t.Fatalf("upgrade 104 -> latest: %v", err)
	}
	assertUpgradedToLatest(t, ctx, pg)

	// Pre-upgrade case preserved and enriched with approval defaults.
	c, err := pg.GetSOCCase(ctx, tenant, caseID)
	if err != nil || c.Title != "Legacy RSA case" || c.Status != "pending_approval" || c.Priority != "high" || c.ApprovalRequired != 1 {
		t.Fatalf("upgraded SOC case = %+v err=%v", c, err)
	}
	// Pre-upgrade permission group and department metadata preserved.
	group, err := pg.GetPermissionGroup(ctx, tenant, pgGroupID)
	if err != nil || group.Name != "Platform viewers" || group.DepartmentID != deptID || len(group.Permissions) != 1 {
		t.Fatalf("upgraded permission group = %+v err=%v", group, err)
	}
	// New post-104 tables/migrations (105 SLA, 107 SAML, 108 approvals, 109 discussion, 110 rules,
	// 111 idempotency, 113 maintenance setting, 114 m-of-n migration approvals) all work.
	if _, err := pg.UpsertCaseSLAPolicy(ctx, &CaseSLAPolicy{TenantID: tenant, Priority: "high", ResolutionHours: 24, EscalationCooldownMinutes: 60}); err != nil {
		t.Fatalf("post-upgrade SLA policy: %v", err)
	}
	if _, err := pg.UpsertCaseApprovalPolicy(ctx, &CaseApprovalPolicy{TenantID: tenant, RequiredApprovals: 2}); err != nil {
		t.Fatalf("post-upgrade case approval policy: %v", err)
	}
	if _, err := pg.CreateCaseComment(ctx, &CaseComment{TenantID: tenant, CaseID: caseID, Actor: "op", Body: "check @bob", Mentions: []string{"bob"}}); err != nil {
		t.Fatalf("post-upgrade case comment: %v", err)
	}
	if added, err := pg.AddCaseWatcher(ctx, &CaseWatcher{TenantID: tenant, CaseID: caseID, Username: "bob"}); err != nil || !added {
		t.Fatalf("post-upgrade watcher: %v added=%v", err, added)
	}
	if _, err := pg.UpsertCaseAssignmentRule(ctx, &CaseAssignmentRule{TenantID: tenant, Queue: "incident", Assignees: []string{"bob"}}); err != nil {
		t.Fatalf("post-upgrade assignment rule: %v", err)
	}
	if _, _, err := pg.BeginIdempotencyKey(ctx, tenant, strings.Repeat("a", 64), "POST", "/api/cases", strings.Repeat("b", 64), time.Now(), time.Hour); err != nil {
		t.Fatalf("post-upgrade idempotency key: %v", err)
	}
	if _, err := pg.UpsertMigrationApprovalPolicy(ctx, &MigrationApprovalPolicy{TenantID: tenant, RequiredApprovals: 2}); err != nil {
		t.Fatalf("post-upgrade migration approval policy: %v", err)
	}
	cmd := &pb.MigrationCommand{
		CommandId: "up104-cmd-1", HostUuid: host, TargetService: "nginx", MigrationProfile: "pqc",
		TargetKem: "ML-KEM-768", TargetSignature: "ML-DSA-65", ConfigPath: "/etc/nginx.conf",
		IssuedAtUnix: time.Now().Unix(),
	}
	if delivery, err := pg.InsertMigrationCommandWithApproval(ctx, cmd, tenant, 2, "maker", ""); err != nil || delivery != "pending_approval" {
		t.Fatalf("post-upgrade migration approval hold = %q err=%v", delivery, err)
	}

	// DSAR export and purge succeed on upgraded database mixing pre- and post-upgrade rows.
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil || len(exp.CaseComments) == 0 || len(exp.MigrationApprovals) == 0 || len(exp.CaseAssignmentRules) == 0 {
		t.Fatalf("post-upgrade DSAR export incomplete: err=%v", err)
	}
	if _, err := pg.PurgeTenantData(ctx, tenant); err != nil {
		t.Fatalf("post-upgrade DSAR purge: %v", err)
	}
	if _, err := pg.GetSOCCase(ctx, tenant, caseID); !isNoRowsErr(err) {
		t.Fatalf("case after purge err = %v, want ErrNoRows", err)
	}
}

func TestUpgradeFromSchema1BaselineLive(t *testing.T) {
	ctx := context.Background()
	admin := liveTestPostgres(t, ctx)
	pg := newHistoricalPostgres(t, ctx, admin, 1)
	host := "up1-host-1"

	// Seed initial-schema (v1) assets + telemetry + finding rows.
	if _, err := pg.pool.Exec(ctx, `INSERT INTO assets (host_uuid, hostname, os_name, os_version, arch, execution_mode)
VALUES ($1,'legacy-host','linux','6','x86_64',1)`, host); err != nil {
		t.Fatalf("seed v1 asset: %v", err)
	}
	if _, err := pg.pool.Exec(ctx, `INSERT INTO telemetry_payloads
(telemetry_id, host_uuid, scan_started, scan_finished, component_count, finding_count, network_observation_count, payload)
VALUES ('up1-tel', $1, now(), now(), 1, 1, 0, '{}'::jsonb)`, host); err != nil {
		t.Fatalf("seed v1 telemetry: %v", err)
	}
	if _, err := pg.pool.Exec(ctx, `INSERT INTO crypto_findings
(finding_id, telemetry_id, host_uuid, severity, title, description, asset_ref, algorithm, policy_rule_id, migration_profile)
VALUES ('up1-f1', 'up1-tel', $1, 5, 'Legacy TLS1.0', 'desc', 'web.conf', 'TLS1.0', 'JANUS-OLD', 'pqc')`, host); err != nil {
		t.Fatalf("seed v1 finding: %v", err)
	}

	if err := pg.EnsureSchema(ctx); err != nil {
		t.Fatalf("upgrade 1 -> latest: %v", err)
	}
	assertUpgradedToLatest(t, ctx, pg)

	// Pre-tenancy asset is attached to default tenant by migration 37 backfill; finding remains queryable.
	findings, total, err := pg.FindingsPaginated(ctx, QueryParams{Limit: 10, TenantID: "default", Search: "Legacy TLS1.0"})
	if err != nil || total != 1 || len(findings) != 1 || findings[0].FindingID != "up1-f1" {
		t.Fatalf("upgraded v1 finding query = %+v total=%d err=%v", findings, total, err)
	}
	if dept, err := pg.FindingDepartmentID(ctx, "up1-f1"); err != nil || dept != "" {
		t.Fatalf("upgraded v1 finding department = %q err=%v", dept, err)
	}
	// New migration 114 m-of-n policy and 113 maintenance settings work on upgraded baseline.
	if _, err := pg.UpsertMigrationApprovalPolicy(ctx, &MigrationApprovalPolicy{TenantID: "default", RequiredApprovals: 1}); err != nil {
		t.Fatalf("post-upgrade baseline migration approval policy: %v", err)
	}
	s := DefaultTenantSettings("default")
	s.EnforceMaintenanceWindows = true
	if err := pg.UpsertTenantSettings(ctx, "default", s, "admin"); err != nil {
		t.Fatalf("post-upgrade baseline settings upsert: %v", err)
	}
}

func isNoRowsErr(err error) bool {
	return errors.Is(err, pgx.ErrNoRows)
}
