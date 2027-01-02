package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/orchestrator"
	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/ws"
	"github.com/janus-cbom/janus/server/pkg/janusclient"
)

type sdkContractStore struct {
	*idempotencyTestStore
	assets         []store.Asset
	findings       []store.Finding
	statusUpdates  []string
	commands       []*pb.MigrationCommand
	approvalPolicy *store.MigrationApprovalPolicy
	windows        []store.MitigationWindow
}

func (m *sdkContractStore) ListMitigationWindows(_ context.Context, _ string, _, _ *time.Time) ([]store.MitigationWindow, error) {
	return append([]store.MitigationWindow(nil), m.windows...), nil
}

func (m *sdkContractStore) Overview(_ context.Context, tenant string) (*store.Overview, error) {
	if tenant != "tenant-a" {
		return &store.Overview{}, nil
	}
	return &store.Overview{Assets: 3, Findings: 5, CriticalFindings: 1, HighFindings: 2, ReadinessScore: 78}, nil
}

func (m *sdkContractStore) AssetsPaginated(_ context.Context, params store.FleetQueryParams) ([]store.Asset, int64, error) {
	var filtered []store.Asset
	for _, a := range m.assets {
		if params.Search != "" && !strings.Contains(strings.ToLower(a.Hostname), strings.ToLower(params.Search)) {
			continue
		}
		if params.CursorLastSeen != nil {
			// Keyset ordering is last_seen DESC, host_uuid ASC.
			if a.LastSeen.After(*params.CursorLastSeen) ||
				(a.LastSeen.Equal(*params.CursorLastSeen) && a.HostUUID <= params.CursorHostUUID) {
				continue
			}
		}
		filtered = append(filtered, a)
	}
	total := int64(len(filtered))
	start := params.Offset
	if start > len(filtered) {
		start = len(filtered)
	}
	end := len(filtered)
	if params.Limit > 0 && start+params.Limit < end {
		end = start + params.Limit
	}
	return append([]store.Asset(nil), filtered[start:end]...), total, nil
}

func (m *sdkContractStore) FindingsPaginated(_ context.Context, params store.QueryParams) ([]store.Finding, int64, error) {
	var filtered []store.Finding
	for _, f := range m.findings {
		if params.Status != "" && f.Status != params.Status {
			continue
		}
		if params.SeverityGte > 0 && f.Severity < int32(params.SeverityGte) {
			continue
		}
		if params.SeverityLte > 0 && f.Severity > int32(params.SeverityLte) {
			continue
		}
		filtered = append(filtered, f)
	}
	total := int64(len(filtered))
	start := params.Offset
	if start > len(filtered) {
		start = len(filtered)
	}
	end := len(filtered)
	if params.Limit > 0 && start+params.Limit < end {
		end = start + params.Limit
	}
	return append([]store.Finding(nil), filtered[start:end]...), total, nil
}

func (m *sdkContractStore) FindingTenant(_ context.Context, id string) (string, error) {
	switch id {
	case "finding-1", "finding-2":
		return "tenant-a", nil
	case "foreign-f":
		return "tenant-b", nil
	}
	return "", errors.New("finding not found")
}

func (m *sdkContractStore) UpdateFindingStatus(_ context.Context, findingID, status, actor string) error {
	for i := range m.findings {
		if m.findings[i].FindingID == findingID {
			m.findings[i].Status = status
			m.findings[i].UpdatedBy = actor
			m.statusUpdates = append(m.statusUpdates, findingID+"="+status+" by="+actor)
			return nil
		}
	}
	return errors.New("finding not found")
}

func (m *sdkContractStore) GetLatestConfigHash(_ context.Context, hostUUID, configPath string) (string, error) {
	if hostUUID == "" || configPath == "" {
		return "", errors.New("config not found")
	}
	return "sha256:deadbeef", nil
}

func (m *sdkContractStore) GetMigrationApprovalPolicy(_ context.Context, _ string) (*store.MigrationApprovalPolicy, error) {
	if m.approvalPolicy == nil {
		return nil, pgx.ErrNoRows
	}
	return m.approvalPolicy, nil
}

func (m *sdkContractStore) InsertMigrationCommandWithApproval(_ context.Context, cmd *pb.MigrationCommand, _ string, requiredApprovals int, _, _ string) (string, error) {
	m.commands = append(m.commands, cmd)
	if requiredApprovals > 0 && !cmd.DryRun {
		return "pending_approval", nil
	}
	return "queued", nil
}

func newSDKContractServer(t *testing.T) (*httptest.Server, *sdkContractStore, []byte) {
	t.Helper()
	base := newIdempotencyTestStore()
	base.handlerMockStore.hostTenants = map[string]string{
		"host-1": "tenant-a", "host-2": "tenant-a", "host-3": "tenant-a",
	}
	base.findings["tenant-a"] = map[string]bool{"finding-1": true, "finding-2": true}
	now := time.Now().UTC()
	st := &sdkContractStore{
		idempotencyTestStore: base,
		assets: []store.Asset{
			{HostUUID: "host-1", Hostname: "win-fin-1", OSName: "windows", Status: "online", LastSeen: now},
			{HostUUID: "host-2", Hostname: "win-fin-2", OSName: "windows", Status: "online", LastSeen: now.Add(-time.Minute)},
			{HostUUID: "host-3", Hostname: "linux-web-1", OSName: "linux", Status: "online", LastSeen: now.Add(-2 * time.Minute)},
		},
		findings: []store.Finding{
			{FindingID: "finding-1", HostUUID: "host-1", Severity: 5, Algorithm: "RSA", Title: "Weak RSA", Status: "open"},
			{FindingID: "finding-2", HostUUID: "host-2", Severity: 3, Algorithm: "SHA-1", Title: "Weak hash", Status: "open"},
		},
	}
	opHash, err := bcrypt.GenerateFromPassword([]byte("operator-pass-123"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	viewHash, err := bcrypt.GenerateFromPassword([]byte("viewer-pass-123"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("sdk-contract-jwt-secret-0123456789abcdef")
	cfg := config.Config{
		Credentials: []config.Credential{
			{Username: "op-sdk", Role: "operator", Hash: opHash, TenantID: "tenant-a"},
			{Username: "view-sdk", Role: "viewer", Hash: viewHash, TenantID: "tenant-a"},
		},
	}
	h, _ := New(st, orchestrator.New([]byte("0123456789abcdef0123456789abcdef")), nil, secret, false, ws.New(), cfg)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv, st, secret
}

func TestGoSDKAgainstRealServerStack(t *testing.T) {
	srv, st, secret := newSDKContractServer(t)
	ctx := context.Background()

	c, err := janusclient.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if h, err := c.Health(ctx); err != nil || h["status"] != "ok" {
		t.Fatalf("health = %v err=%v", h, err)
	}
	if _, err := c.GetOverview(ctx); !janusclient.IsStatus(err, 401) {
		t.Fatalf("unauthenticated overview must return 401, got %v", err)
	}
	if _, err := c.Login(ctx, "op-sdk", "bad-password", ""); !janusclient.IsStatus(err, 401) {
		t.Fatalf("bad password login must return 401, got %v", err)
	}
	lr, err := c.Login(ctx, "op-sdk", "operator-pass-123", "")
	if err != nil || lr.Role != "operator" || c.Token() == "" {
		t.Fatalf("login = %+v err=%v", lr, err)
	}

	ov, err := c.GetOverview(ctx)
	if err != nil || ov.Assets != 3 || ov.ReadinessScore != 78 {
		t.Fatalf("overview = %+v err=%v", ov, err)
	}
	page, err := c.ListAssets(ctx, janusclient.AssetFilter{Limit: 2, Search: "win"})
	if err != nil || page.Total != 2 || len(page.Items) != 2 {
		t.Fatalf("filtered ListAssets = %+v err=%v", page, err)
	}
	var collected []string
	if err := c.IterAssets(ctx, janusclient.AssetFilter{Limit: 1}, func(a janusclient.Asset) error {
		collected = append(collected, a.HostUUID)
		return nil
	}); err != nil {
		t.Fatalf("IterAssets: %v", err)
	}
	if fmt.Sprint(collected) != "[host-1 host-2 host-3]" {
		t.Fatalf("IterAssets hosts = %v", collected)
	}

	fp, err := c.ListFindings(ctx, janusclient.FindingFilter{Status: "open", SeverityGte: 4})
	if err != nil || len(fp.Items) != 1 || fp.Items[0].FindingID != "finding-1" {
		t.Fatalf("ListFindings = %+v err=%v", fp, err)
	}
	// Contract drift fix: invalid status and malformed input return 400 (not 500),
	// cross-tenant returns 404, and actor comes from the JWT not the client.
	if _, err := c.UpdateFindingStatus(ctx, "finding-1", "accepted"); !janusclient.IsStatus(err, 400) {
		t.Fatalf("invalid status must return 400, got %v", err)
	}
	if len(st.statusUpdates) != 0 {
		t.Fatalf("invalid status reached store: %v", st.statusUpdates)
	}
	stRes, err := c.UpdateFindingStatus(ctx, "finding-1", "accepted_risk")
	if err != nil || stRes.UpdatedBy != "op-sdk" || stRes.Status != "accepted_risk" {
		t.Fatalf("valid status update = %+v err=%v", stRes, err)
	}
	if _, err := c.UpdateFindingStatus(ctx, "foreign-f", "open"); !janusclient.IsStatus(err, 404) {
		t.Fatalf("cross-tenant status update must return 404, got %v", err)
	}

	viewer, _ := janusclient.New(srv.URL)
	if _, err := viewer.Login(ctx, "view-sdk", "viewer-pass-123", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := viewer.UpdateFindingStatus(ctx, "finding-1", "open"); !janusclient.IsStatus(err, 403) {
		t.Fatalf("viewer status update must return 403, got %v", err)
	}
	if _, err := viewer.CreateCase(ctx, janusclient.CaseInput{Title: "viewer", Priority: "low", Queue: "triage"}, ""); !janusclient.IsStatus(err, 403) {
		t.Fatalf("viewer create case must return 403, got %v", err)
	}

	caseIn := janusclient.CaseInput{
		Title: "SDK case", Summary: "from Go SDK", Status: "new", Priority: "high", Queue: "triage",
		FindingIDs: []string{"finding-1"},
	}
	c1, err := c.CreateCase(ctx, caseIn, "go-sdk-idem-1")
	if err != nil || c1.CaseID == "" || c1.ETag == "" {
		t.Fatalf("CreateCase = %+v err=%v", c1, err)
	}
	c2, err := c.CreateCase(ctx, caseIn, "go-sdk-idem-1")
	if err != nil || c2.CaseID != c1.CaseID {
		t.Fatalf("idempotent replay case = %+v err=%v (want same as %+v)", c2, err, c1)
	}
	caseIn.Summary = "different payload"
	if _, err := c.CreateCase(ctx, caseIn, "go-sdk-idem-1"); !janusclient.IsStatus(err, 422) {
		t.Fatalf("idempotency key conflict must return 422, got %v", err)
	}

	got, notMod, err := c.GetCase(ctx, c1.CaseID, "")
	if err != nil || notMod || got.ETag == "" {
		t.Fatalf("GetCase = %+v notMod=%v err=%v", got, notMod, err)
	}
	if _, notMod, err := c.GetCase(ctx, c1.CaseID, got.ETag); err != nil || !notMod {
		t.Fatalf("conditional GetCase notMod=%v err=%v, want true", notMod, err)
	}
	updIn := got.Input()
	updIn.Status = "in_progress"
	if _, err := c.UpdateCase(ctx, c1.CaseID, updIn, `"stale"`); !janusclient.IsStatus(err, 412) {
		t.Fatalf("stale If-Match must return 412, got %v", err)
	}
	updated, err := c.UpdateCase(ctx, c1.CaseID, updIn, got.ETag)
	if err != nil || updated.Status != "in_progress" || updated.ETag == got.ETag {
		t.Fatalf("UpdateCase = %+v err=%v", updated, err)
	}

	// Migrations: dry-run ungated; active needs step-up and m-of-n holds delivery.
	dry, err := c.EnqueueMigration(ctx, janusclient.MigrationEnqueueRequest{
		HostUUID: "host-1", TargetService: "nginx", MigrationProfile: "pqc", ConfigPath: "/etc/nginx.conf", DryRun: true,
	}, "")
	if err != nil || dry.ApprovalStatus != "not_required" {
		t.Fatalf("dry migration = %+v err=%v", dry, err)
	}
	if _, err := c.EnqueueMigration(ctx, janusclient.MigrationEnqueueRequest{
		HostUUID: "host-1", TargetService: "nginx", MigrationProfile: "pqc", ConfigPath: "/etc/nginx.conf", DryRun: false,
	}, ""); err == nil || !janusclient.IsStatus(err, 403) {
		t.Fatalf("active migration without step-up must return 403, got %v", err)
	}
	suToken, _, err := GenerateStepUpToken("op-sdk", "tenant-a", time.Minute, secret)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	st.windows = []store.MitigationWindow{{
		WindowID: "w-blackout", TenantID: "tenant-a", Kind: "blackout", StartsAt: now.Add(-time.Hour), EndsAt: now.Add(time.Hour),
	}}
	_, blkErr := c.EnqueueMigration(ctx, janusclient.MigrationEnqueueRequest{
		HostUUID: "host-1", TargetService: "nginx", MigrationProfile: "pqc", ConfigPath: "/etc/nginx.conf", DryRun: false,
	}, suToken)
	if !janusclient.IsStatus(blkErr, 409) {
		t.Fatalf("active migration during blackout must return 409, got %v", blkErr)
	}
	var blkAPIErr *janusclient.Error
	if !errors.As(blkErr, &blkAPIErr) || blkAPIErr.Code != "migration_blackout_window" {
		t.Fatalf("blackout error code = %+v", blkAPIErr)
	}
	st.windows = nil

	st.approvalPolicy = &store.MigrationApprovalPolicy{TenantID: "tenant-a", RequiredApprovals: 2}
	held, err := c.EnqueueMigration(ctx, janusclient.MigrationEnqueueRequest{
		HostUUID: "host-1", TargetService: "nginx", MigrationProfile: "pqc", ConfigPath: "/etc/nginx.conf", DryRun: false,
	}, suToken)
	if err != nil || held.ApprovalStatus != "pending" {
		t.Fatalf("held active migration = %+v err=%v", held, err)
	}

	// Versioned /api/v1 alias works through the client.
	v1, err := janusclient.New(srv.URL + "/api/v1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v1.Login(ctx, "op-sdk", "operator-pass-123", ""); err != nil {
		t.Fatalf("login through /api/v1: %v", err)
	}
	if ov1, err := v1.GetOverview(ctx); err != nil || ov1.Assets != 3 {
		t.Fatalf("overview through /api/v1 = %+v err=%v", ov1, err)
	}
}

func findWorkingPython(t *testing.T) string {
	t.Helper()
	names := []string{"python3", "python"}
	if runtime.GOOS == "windows" {
		// Prefer python.exe on Windows: python3.exe is often a WindowsApps alias
		// stub that opens Microsoft Store instead of running Python.
		names = []string{"python", "python3"}
	}
	for _, name := range names {
		path, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		out, err := exec.CommandContext(ctx, path, "-c", "import sys; print(sys.version_info[0])").CombinedOutput()
		cancel()
		if err == nil && strings.TrimSpace(string(out)) == "3" {
			return path
		}
	}
	return ""
}

func TestPythonSDKAgainstRealServerStack(t *testing.T) {
	py := findWorkingPython(t)
	if py == "" {
		t.Skip("working Python 3 interpreter not available on PATH; skipping cross-language Python SDK smoke")
	}
	srv, _, _ := newSDKContractServer(t)
	dir, err := filepath.Abs(filepath.Join("..", "..", "..", "sdk", "python", "tests"))
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "smoke_live.py")
	if _, err := os.Stat(script); err != nil {
		t.Fatalf("smoke script missing: %v", err)
	}
	cmd := exec.Command(py, "-B", script, srv.URL)
	cmd.Env = append(os.Environ(),
		"PYTHONDONTWRITEBYTECODE=1",
		"JANUS_SMOKE_OP_PASS=operator-pass-123",
		"JANUS_SMOKE_VIEW_PASS=viewer-pass-123",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Python SDK live smoke failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "PY_SDK_SMOKE_OK") {
		t.Fatalf("Python SDK smoke did not report success: %s", string(out))
	}
}

func findWorkingNode(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("node")
	if err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	out, err := exec.CommandContext(ctx, path, "-e", "process.stdout.write(process.versions.node.split('.')[0])").CombinedOutput()
	cancel()
	if err != nil {
		return ""
	}
	major, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || major < 18 {
		return ""
	}
	return path
}

func TestTypeScriptSDKAgainstRealServerStack(t *testing.T) {
	node := findWorkingNode(t)
	if node == "" {
		t.Skip("working Node 18+ interpreter not available on PATH; skipping TypeScript SDK live smoke")
	}
	srv, _, _ := newSDKContractServer(t)
	dir, err := filepath.Abs(filepath.Join("..", "..", "..", "sdk", "typescript", "tests"))
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "smoke_live.mjs")
	if _, err := os.Stat(script); err != nil {
		t.Fatalf("smoke script missing: %v", err)
	}
	cmd := exec.Command(node, script, srv.URL)
	cmd.Env = append(os.Environ(),
		"JANUS_SMOKE_OP_PASS=operator-pass-123",
		"JANUS_SMOKE_VIEW_PASS=viewer-pass-123",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("TypeScript SDK live smoke failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "TS_SDK_SMOKE_OK") {
		t.Fatalf("TypeScript SDK smoke did not report success: %s", string(out))
	}
}
