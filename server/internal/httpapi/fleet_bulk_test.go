package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

type fleetBulkMockStore struct {
	store.Store
	profiles         map[string][]store.ConfigProfile
	groups           map[string]map[string]store.AgentGroup
	members          map[string][]store.AgentGroupMember
	ops              map[string]map[string]store.AgentBulkOperation
	opOrder          map[string][]string
	audits           []store.AuditLog
	seq              int
	rollbackErr      error
	rollbackFailHost string
}

func newFleetBulkMockStore() *fleetBulkMockStore {
	return &fleetBulkMockStore{
		profiles: map[string][]store.ConfigProfile{
			"tenant-a": {{ProfileID: "p-high", TenantID: "tenant-a", Name: "High Security"}},
			"tenant-b": {{ProfileID: "p-other", TenantID: "tenant-b", Name: "Other"}},
		},
		groups:  map[string]map[string]store.AgentGroup{},
		members: map[string][]store.AgentGroupMember{},
		ops:     map[string]map[string]store.AgentBulkOperation{},
		opOrder: map[string][]string{},
	}
}

func (m *fleetBulkMockStore) GetConfigProfilesForTenant(_ context.Context, tenantID string) ([]store.ConfigProfile, error) {
	return append([]store.ConfigProfile(nil), m.profiles[tenantID]...), nil
}

func (m *fleetBulkMockStore) GetAgentGroupForTenant(_ context.Context, tenantID, groupID string) (*store.AgentGroup, error) {
	if g, ok := m.groups[tenantID][groupID]; ok {
		cp := g
		return &cp, nil
	}
	return nil, pgx.ErrNoRows
}

func (m *fleetBulkMockStore) ListAgentGroupMembersForTenant(_ context.Context, tenantID, groupID string) ([]store.AgentGroupMember, error) {
	if _, ok := m.groups[tenantID][groupID]; !ok {
		return nil, pgx.ErrNoRows
	}
	return append([]store.AgentGroupMember(nil), m.members[tenantID+"|"+groupID]...), nil
}

func (m *fleetBulkMockStore) recompute(op *store.AgentBulkOperation, includeItems bool) {
	op.TotalItems = len(op.Items)
	op.CompletedItems, op.FailedItems, op.PendingItems, op.RolledBackItems = 0, 0, 0, 0
	anyStarted := false
	for _, item := range op.Items {
		switch item.Status {
		case "completed":
			op.CompletedItems++
			anyStarted = true
		case "failed", "rollback_failed":
			op.FailedItems++
			anyStarted = true
		case "rolled_back":
			op.RolledBackItems++
			anyStarted = true
		default:
			op.PendingItems++
			if item.Status != "" && item.Status != "queued" {
				anyStarted = true
			}
		}
	}
	switch {
	case op.RolledBackAt != nil:
		if op.FailedItems > 0 {
			op.Status = "rollback_partial"
		} else {
			op.Status = "rolled_back"
		}
	case op.TotalItems > 0 && op.CompletedItems == op.TotalItems:
		op.Status = "completed"
	case op.TotalItems > 0 && op.FailedItems == op.TotalItems:
		op.Status = "failed"
	case op.TotalItems > 0 && op.PendingItems == 0:
		op.Status = "partially_completed"
	case anyStarted || op.CompletedItems > 0 || op.FailedItems > 0:
		op.Status = "in_progress"
	default:
		op.Status = "queued"
	}
	if !includeItems {
		op.Items = nil
	}
}

func (m *fleetBulkMockStore) CreateAgentBulkOperation(_ context.Context, tenantID string, op *store.AgentBulkOperation) error {
	m.seq++
	op.OperationID = fmt.Sprintf("op-%d", m.seq)
	op.TenantID = tenantID
	now := time.Now().UTC()
	op.CreatedAt, op.UpdatedAt = now, now
	if m.ops[tenantID] == nil {
		m.ops[tenantID] = map[string]store.AgentBulkOperation{}
	}
	for i := range op.Items {
		item := &op.Items[i]
		item.ItemID = int64(i + 1)
		item.OperationID = op.OperationID
		item.UpdatedAt = now
		if op.Action == "assign-profile" {
			item.Status = "completed"
			item.ResultProfileID = op.ProfileID
			if i == 0 {
				item.PreviousProfileSet = true
				item.PreviousProfileID = "p-prev"
			}
		} else {
			item.Status = "queued"
			item.CommandID = fmt.Sprintf("cmd-%s-%d", op.OperationID, i+1)
		}
	}
	m.recompute(op, true)
	cp := *op
	cp.Items = append([]store.AgentBulkOperationItem(nil), op.Items...)
	m.ops[tenantID][op.OperationID] = cp
	m.opOrder[tenantID] = append(m.opOrder[tenantID], op.OperationID)
	return nil
}

func (m *fleetBulkMockStore) GetAgentBulkOperation(_ context.Context, tenantID, operationID string) (*store.AgentBulkOperation, error) {
	op, ok := m.ops[tenantID][operationID]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	cp := op
	cp.Items = append([]store.AgentBulkOperationItem(nil), op.Items...)
	m.recompute(&cp, true)
	return &cp, nil
}

func (m *fleetBulkMockStore) ListAgentBulkOperations(_ context.Context, tenantID string, limit int) ([]store.AgentBulkOperation, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	ids := m.opOrder[tenantID]
	out := []store.AgentBulkOperation{}
	for i := len(ids) - 1; i >= 0 && len(out) < limit; i-- {
		op := m.ops[tenantID][ids[i]]
		op.Items = append([]store.AgentBulkOperationItem(nil), op.Items...)
		m.recompute(&op, false)
		out = append(out, op)
	}
	return out, nil
}

func (m *fleetBulkMockStore) RollbackAgentBulkOperation(_ context.Context, tenantID, operationID, actor string, now time.Time) (*store.AgentBulkOperation, error) {
	if m.rollbackErr != nil {
		return nil, m.rollbackErr
	}
	op, ok := m.ops[tenantID][operationID]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	if op.Action != "assign-profile" {
		return nil, store.ErrBulkOperationNotRollbackable
	}
	if op.RolledBackAt != nil {
		return nil, store.ErrBulkOperationAlreadyRolledBack
	}
	op.RolledBackAt = &now
	op.RollbackBy = actor
	op.UpdatedAt = now
	op.Items = append([]store.AgentBulkOperationItem(nil), op.Items...)
	for i := range op.Items {
		item := &op.Items[i]
		if item.HostUUID == m.rollbackFailHost {
			item.Status = "rollback_failed"
			item.Error = "previous profile or asset no longer exists in tenant"
		} else {
			item.Status = "rolled_back"
			item.Error = ""
		}
	}
	m.ops[tenantID][operationID] = op
	cp := op
	cp.Items = append([]store.AgentBulkOperationItem(nil), op.Items...)
	m.recompute(&cp, true)
	return &cp, nil
}

func (m *fleetBulkMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, *al)
	return nil
}

func TestFleetGroupBulkOperationsAndRollback(t *testing.T) {
	st := newFleetBulkMockStore()
	st.groups["tenant-a"] = map[string]store.AgentGroup{
		"grp-1":     {GroupID: "grp-1", TenantID: "tenant-a", Name: "Finance Windows", Priority: 10, Enabled: true},
		"grp-empty": {GroupID: "grp-empty", TenantID: "tenant-a", Name: "Empty", Priority: 20, Enabled: true},
		"grp-big":   {GroupID: "grp-big", TenantID: "tenant-a", Name: "Big", Priority: 30, Enabled: true},
	}
	st.members["tenant-a|grp-1"] = []store.AgentGroupMember{
		{HostUUID: "h-win-1", Hostname: "fin-1"},
		{HostUUID: "h-win-2", Hostname: "fin-2"},
	}
	st.members["tenant-a|grp-empty"] = []store.AgentGroupMember{}
	big := make([]store.AgentGroupMember, maxFleetBulkMembers+1)
	for i := range big {
		big[i] = store.AgentGroupMember{HostUUID: fmt.Sprintf("h-%d", i)}
	}
	st.members["tenant-a|grp-big"] = big
	api := &API{store: st}

	do := func(method, path, body, user, role, tenant string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := iamCtxRequest(method, path, body, user, role, tenant)
		switch {
		case strings.HasPrefix(path, "/api/fleet/groups/bulk"):
			api.fleetGroupBulk(rec, req)
		case strings.HasPrefix(path, "/api/fleet/bulk-operations/"):
			api.fleetBulkOperationByID(rec, req)
		default:
			api.fleetBulkOperations(rec, req)
		}
		return rec
	}

	// Gates and validation.
	if rec := do(http.MethodGet, "/api/fleet/groups/bulk", "", "op-a", "operator", "tenant-a"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET group bulk = %d", rec.Code)
	}
	if rec := do(http.MethodPost, "/api/fleet/groups/bulk", `{"group_id":"grp-1","action":"scan-now"}`, "viewer-a", "viewer", "tenant-a"); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer bulk = %d", rec.Code)
	}
	if rec := do(http.MethodPost, "/api/fleet/groups/bulk", `{bad`, "op-a", "operator", "tenant-a"); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad JSON bulk = %d", rec.Code)
	}
	for _, tc := range []struct {
		name string
		body string
		code int
		msg  string
	}{
		{"missing group", `{"action":"scan-now"}`, http.StatusBadRequest, "group_id is required"},
		{"bad action", `{"group_id":"grp-1","action":"delete-all"}`, http.StatusBadRequest, "action must be"},
		{"assign missing profile", `{"group_id":"grp-1","action":"assign-profile"}`, http.StatusBadRequest, "profile_id is required"},
		{"unknown profile", `{"group_id":"grp-1","action":"assign-profile","profile_id":"p-other"}`, http.StatusNotFound, "profile not found"},
		{"unknown group", `{"group_id":"missing","action":"scan-now"}`, http.StatusNotFound, "agent group not found"},
		{"empty group", `{"group_id":"grp-empty","action":"scan-now"}`, http.StatusConflict, "no matching agents"},
		{"too many members", `{"group_id":"grp-big","action":"scan-now"}`, http.StatusConflict, "maximum per bulk operation"},
	} {
		rec := do(http.MethodPost, "/api/fleet/groups/bulk", tc.body, "op-a", "operator", "tenant-a")
		if rec.Code != tc.code || !strings.Contains(rec.Body.String(), tc.msg) {
			t.Fatalf("%s = %d %s, want %d %q", tc.name, rec.Code, rec.Body.String(), tc.code, tc.msg)
		}
	}

	// Bulk rescan queues per-agent commands and persists progress items.
	rec := do(http.MethodPost, "/api/fleet/groups/bulk", `{"group_id":"grp-1","action":"scan-now","profile_id":"p-high"}`, "op-a", "operator", "tenant-a")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("bulk scan = %d %s", rec.Code, rec.Body.String())
	}
	var scanOp store.AgentBulkOperation
	if err := json.Unmarshal(rec.Body.Bytes(), &scanOp); err != nil {
		t.Fatal(err)
	}
	if scanOp.OperationID != "op-1" || scanOp.GroupID != "grp-1" || scanOp.GroupName != "Finance Windows" ||
		scanOp.Action != "scan-now" || scanOp.ProfileID != "" || scanOp.Status != "queued" ||
		scanOp.TotalItems != 2 || scanOp.PendingItems != 2 || len(scanOp.Items) != 2 ||
		scanOp.Items[0].HostUUID != "h-win-1" || scanOp.Items[0].CommandID == "" || scanOp.Actor != "op-a" {
		t.Fatalf("scan op = %+v", scanOp)
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "FLEET_BULK_OPERATION_CREATE" ||
		!strings.Contains(last.Details, "operation_id=op-1 group_id=grp-1 group=Finance Windows action=scan-now profile_id= items=2 status=queued tenant=tenant-a") {
		t.Fatalf("create audit = %+v", last)
	}

	// Profile assignment executes synchronously with rollback state captured.
	rec = do(http.MethodPost, "/api/fleet/groups/bulk", `{"group_id":"grp-1","action":"assign-profile","profile_id":"p-high"}`, "op-a", "operator", "tenant-a")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("bulk profile = %d %s", rec.Code, rec.Body.String())
	}
	var profileOp store.AgentBulkOperation
	if err := json.Unmarshal(rec.Body.Bytes(), &profileOp); err != nil {
		t.Fatal(err)
	}
	if profileOp.OperationID != "op-2" || profileOp.Action != "assign-profile" || profileOp.ProfileID != "p-high" ||
		profileOp.Status != "completed" || profileOp.CompletedItems != 2 || profileOp.TotalItems != 2 ||
		!profileOp.Items[0].PreviousProfileSet || profileOp.Items[0].PreviousProfileID != "p-prev" ||
		profileOp.Items[0].ResultProfileID != "p-high" || profileOp.Items[0].CommandID != "" {
		t.Fatalf("profile op = %+v", profileOp)
	}

	// List and detail routes.
	if rec := do(http.MethodPost, "/api/fleet/bulk-operations", "{}", "op-a", "operator", "tenant-a"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST list = %d", rec.Code)
	}
	rec = do(http.MethodGet, "/api/fleet/bulk-operations?limit=1", "", "viewer-a", "viewer", "tenant-a")
	if rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "1" {
		t.Fatalf("list = %d %s headers=%v", rec.Code, rec.Body.String(), rec.Header())
	}
	var listed []store.AgentBulkOperation
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil || len(listed) != 1 || listed[0].OperationID != "op-2" || listed[0].Items != nil {
		t.Fatalf("listed = %+v err=%v", listed, err)
	}
	rec = do(http.MethodGet, "/api/fleet/bulk-operations/op-1", "", "viewer-a", "viewer", "tenant-a")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"command_id":"cmd-op-1-1"`) {
		t.Fatalf("detail = %d %s", rec.Code, rec.Body.String())
	}
	for _, path := range []string{"/api/fleet/bulk-operations/missing", "/api/fleet/bulk-operations/op-1/unknown"} {
		if rec := do(http.MethodGet, path, "", "viewer-a", "viewer", "tenant-a"); rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s = %d", path, rec.Code)
		}
	}
	if rec := do(http.MethodGet, "/api/fleet/bulk-operations/op-2/rollback", "", "op-a", "operator", "tenant-a"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET rollback = %d", rec.Code)
	}
	if rec := do(http.MethodPost, "/api/fleet/bulk-operations/op-2/rollback", "", "viewer-a", "viewer", "tenant-a"); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer rollback = %d", rec.Code)
	}
	// Scan operations cannot be rolled back; unknown operations 404.
	if rec := do(http.MethodPost, "/api/fleet/bulk-operations/op-1/rollback", "", "op-a", "operator", "tenant-a"); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "only profile assignment") {
		t.Fatalf("scan rollback = %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPost, "/api/fleet/bulk-operations/missing/rollback", "", "op-a", "operator", "tenant-a"); rec.Code != http.StatusNotFound {
		t.Fatalf("missing rollback = %d", rec.Code)
	}

	// Rollback restores mappings and audits; second rollback conflicts.
	rec = do(http.MethodPost, "/api/fleet/bulk-operations/op-2/rollback", "", "op-b", "operator", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("rollback = %d %s", rec.Code, rec.Body.String())
	}
	var rolled store.AgentBulkOperation
	if err := json.Unmarshal(rec.Body.Bytes(), &rolled); err != nil {
		t.Fatal(err)
	}
	if rolled.Status != "rolled_back" || rolled.RolledBackItems != 2 || rolled.RollbackBy != "op-b" || rolled.RolledBackAt == nil || rolled.CompletedItems != 0 {
		t.Fatalf("rolled op = %+v", rolled)
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "FLEET_BULK_OPERATION_ROLLBACK" ||
		!strings.Contains(last.Details, "operation_id=op-2 group_id=grp-1 action=assign-profile rolled_back=2 failed=0 status=rolled_back tenant=tenant-a") {
		t.Fatalf("rollback audit = %+v", last)
	}
	if rec := do(http.MethodPost, "/api/fleet/bulk-operations/op-2/rollback", "", "op-b", "operator", "tenant-a"); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "already rolled back") {
		t.Fatalf("second rollback = %d %s", rec.Code, rec.Body.String())
	}

	// Partial rollback failure surfaces rollback_partial and failed count.
	rec = do(http.MethodPost, "/api/fleet/groups/bulk", `{"group_id":"grp-1","action":"assign-profile","profile_id":"p-high"}`, "op-a", "operator", "tenant-a")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("second assign = %d %s", rec.Code, rec.Body.String())
	}
	st.rollbackFailHost = "h-win-2"
	rec = do(http.MethodPost, "/api/fleet/bulk-operations/op-3/rollback", "", "op-a", "operator", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("partial rollback = %d %s", rec.Code, rec.Body.String())
	}
	var partial store.AgentBulkOperation
	_ = json.Unmarshal(rec.Body.Bytes(), &partial)
	if partial.Status != "rollback_partial" || partial.RolledBackItems != 1 || partial.FailedItems != 1 {
		t.Fatalf("partial rollback = %+v", partial)
	}

	// Bulk upgrade queues the same durable janus-agent control channel.
	rec = do(http.MethodPost, "/api/fleet/groups/bulk", `{"group_id":"grp-1","action":"upgrade"}`, "op-a", "operator", "tenant-a")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("bulk upgrade = %d %s", rec.Code, rec.Body.String())
	}
	var upgradeOp store.AgentBulkOperation
	if err := json.Unmarshal(rec.Body.Bytes(), &upgradeOp); err != nil {
		t.Fatal(err)
	}
	if upgradeOp.OperationID != "op-4" || upgradeOp.Action != "upgrade" || upgradeOp.Status != "queued" ||
		upgradeOp.TotalItems != 2 || len(upgradeOp.Items) != 2 || upgradeOp.Items[0].CommandID == "" ||
		upgradeOp.Items[1].CommandID == "" || upgradeOp.ProfileID != "" {
		t.Fatalf("upgrade op = %+v", upgradeOp)
	}

	// Bulk rollback-upgrade queues the same durable control channel.
	rec = do(http.MethodPost, "/api/fleet/groups/bulk", `{"group_id":"grp-1","action":"rollback-upgrade"}`, "op-a", "operator", "tenant-a")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("bulk rollback-upgrade = %d %s", rec.Code, rec.Body.String())
	}
	var rollbackOp store.AgentBulkOperation
	if err := json.Unmarshal(rec.Body.Bytes(), &rollbackOp); err != nil {
		t.Fatal(err)
	}
	if rollbackOp.OperationID != "op-5" || rollbackOp.Action != "rollback-upgrade" || rollbackOp.Status != "queued" ||
		rollbackOp.TotalItems != 2 || len(rollbackOp.Items) != 2 || rollbackOp.Items[0].CommandID == "" ||
		rollbackOp.Items[1].CommandID == "" || rollbackOp.ProfileID != "" {
		t.Fatalf("rollback-upgrade op = %+v", rollbackOp)
	}

	// Other tenant cannot see or act on the operation.
	if rec := do(http.MethodGet, "/api/fleet/bulk-operations/op-1", "", "viewer-b", "viewer", "tenant-b"); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant detail = %d", rec.Code)
	}
	if rec := do(http.MethodGet, "/api/fleet/bulk-operations", "", "viewer-b", "viewer", "tenant-b"); rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "0" {
		t.Fatalf("tenant-b list = %d %s", rec.Code, rec.Body.String())
	}
}
