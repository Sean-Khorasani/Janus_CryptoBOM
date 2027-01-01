package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/orchestrator"
	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/policy"
	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/ws"
)

type migApprovalMockStore struct {
	*calendarMockStore
	policies  map[string]store.MigrationApprovalPolicy
	cmds      map[string]store.MigrationCommandApprovalView
	votes     map[string][]store.MigrationApproval
	seq       int
	cmdsCount int
}

func newMigApprovalMockStore() *migApprovalMockStore {
	return &migApprovalMockStore{
		calendarMockStore: &calendarMockStore{hostOwners: map[string]string{}, hash: "hash-1"},
		policies:          map[string]store.MigrationApprovalPolicy{},
		cmds:              map[string]store.MigrationCommandApprovalView{},
		votes:             map[string][]store.MigrationApproval{},
	}
}

func (m *migApprovalMockStore) GetMigrationApprovalPolicy(_ context.Context, tenantID string) (*store.MigrationApprovalPolicy, error) {
	if m.policyErr != nil {
		return nil, m.policyErr
	}
	if p, ok := m.policies[tenantID]; ok {
		cp := p
		return &cp, nil
	}
	return nil, pgx.ErrNoRows
}

func (m *migApprovalMockStore) UpsertMigrationApprovalPolicy(_ context.Context, p *store.MigrationApprovalPolicy) (*store.MigrationApprovalPolicy, error) {
	saved := *p
	now := time.Now().UTC()
	saved.UpdatedAt = &now
	m.policies[p.TenantID] = saved
	cp := saved
	return &cp, nil
}

func (m *migApprovalMockStore) DeleteMigrationApprovalPolicy(_ context.Context, tenantID string) (bool, error) {
	if _, ok := m.policies[tenantID]; !ok {
		return false, nil
	}
	delete(m.policies, tenantID)
	return true, nil
}

func (m *migApprovalMockStore) InsertMigrationCommandWithApproval(_ context.Context, c *pb.MigrationCommand, tenantID string, requiredApprovals int, requestedBy, changeTicket string) (string, error) {
	m.cmdsCount++
	m.lastChangeTicket = changeTicket
	m.seq++
	if c.CommandId == "" {
		c.CommandId = fmt.Sprintf("cmd-%d", m.seq)
	}
	delivery := "queued"
	approvalStatus := ""
	req := 0
	if requiredApprovals > 0 && !c.DryRun {
		delivery = "pending_approval"
		approvalStatus = "pending"
		req = requiredApprovals
	}
	v := store.MigrationCommandApprovalView{
		CommandID: c.CommandId, TenantID: tenantID, HostUUID: c.HostUuid,
		TargetService: c.TargetService, ConfigPath: c.ConfigPath, DryRun: c.DryRun,
		DeliveryStatus: delivery, ApprovalStatus: approvalStatus, ApprovalRequired: req,
		Requester: requestedBy, ChangeTicket: changeTicket, IssuedAt: time.Now().UTC(), Approvals: []store.MigrationApproval{},
	}
	m.cmds[c.CommandId] = v
	m.commands = m.cmdsCount
	m.lastDelivery = delivery
	return delivery, nil
}

func (m *migApprovalMockStore) GetMigrationCommandApproval(_ context.Context, tenantID, commandID string) (*store.MigrationCommandApprovalView, error) {
	v, ok := m.cmds[commandID]
	if !ok || v.TenantID != tenantID {
		return nil, pgx.ErrNoRows
	}
	v.Approvals = append([]store.MigrationApproval(nil), m.votes[commandID]...)
	v.ApprovalCount = len(m.votes[commandID])
	return &v, nil
}

func (m *migApprovalMockStore) ListMigrationCommandApprovals(_ context.Context, tenantID, statusFilter string) ([]store.MigrationCommandApprovalView, error) {
	out := []store.MigrationCommandApprovalView{}
	for _, v := range m.cmds {
		if v.TenantID != tenantID || v.ApprovalRequired <= 0 {
			continue
		}
		if statusFilter != "" && statusFilter != "all" && v.ApprovalStatus != statusFilter {
			continue
		}
		vv, _ := m.GetMigrationCommandApproval(context.Background(), tenantID, v.CommandID)
		out = append(out, *vv)
	}
	return out, nil
}

func (m *migApprovalMockStore) DecideMigrationCommandApproval(_ context.Context, tenantID, commandID, decision, actor, note string, _ time.Time) (*store.MigrationCommandApprovalView, error) {
	v, ok := m.cmds[commandID]
	if !ok || v.TenantID != tenantID {
		return nil, pgx.ErrNoRows
	}
	if v.ApprovalStatus != "pending" {
		return nil, store.ErrMigrationApprovalNotPending
	}
	if v.Requester != "" && v.Requester == actor {
		return nil, store.ErrMigrationCommandSelfApproval
	}
	for _, existing := range m.votes[commandID] {
		if existing.Approver == actor {
			return nil, store.ErrMigrationCommandAlreadyVoted
		}
	}
	m.votes[commandID] = append(m.votes[commandID], store.MigrationApproval{
		TenantID: tenantID, CommandID: commandID, Approver: actor, Decision: decision, Note: note, CreatedAt: time.Now().UTC(),
	})
	approveCount := 0
	for _, vote := range m.votes[commandID] {
		if vote.Decision == "approve" {
			approveCount++
		}
	}
	switch {
	case decision == "reject":
		v.ApprovalStatus = "rejected"
		v.DeliveryStatus = "rejected"
	case approveCount >= v.ApprovalRequired:
		v.ApprovalStatus = "approved"
		v.DeliveryStatus = "queued"
	}
	v.Approvals = append([]store.MigrationApproval(nil), m.votes[commandID]...)
	v.ApprovalCount = len(m.votes[commandID])
	m.cmds[commandID] = v
	return m.GetMigrationCommandApproval(context.Background(), tenantID, commandID)
}

func TestMigrationApprovalPolicyAndMofNCommandWorkflow(t *testing.T) {
	st := newMigApprovalMockStore()
	st.hostOwners["host-a1"] = "tenant-a"
	api := &API{
		store: st, orch: orchestrator.New([]byte("0123456789abcdef0123456789abcdef")),
		engine: policy.NewEngine(policy.Profile{Version: "t"}), wsHub: ws.New(),
		revoked: newRevocationCache(), disableAuth: true,
	}

	// Default policy GET: configured=false required_approvals=0.
	w := httptest.NewRecorder()
	api.migrationApprovalPolicy(w, iamCtxRequest(http.MethodGet, "/api/migrations/approval-policy", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"configured":false`) || !strings.Contains(w.Body.String(), `"required_approvals":0`) {
		t.Fatalf("default approval policy = %d %s", w.Code, w.Body.String())
	}
	// Role gates (viewer/operator and scoped sessions cannot configure/vote).
	for _, role := range []string{"viewer", "operator"} {
		w = httptest.NewRecorder()
		api.migrationApprovalPolicy(w, iamCtxRequest(http.MethodPut, "/api/migrations/approval-policy", `{"required_approvals":2}`, "u", role, "tenant-a"))
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s PUT approval policy = %d, want 403", role, w.Code)
		}
	}
	scopedAdmin := WithScopedPermissions(iamCtxRequest(http.MethodPost, "/api/migrations/approvals/cmd-x", `{"decision":"approve"}`, "u", "admin", "tenant-a").Context(), []string{"inventory:write"})
	sw := httptest.NewRecorder()
	api.migrationApprovalDecision(sw, iamCtxRequest(http.MethodPost, "/api/migrations/approvals/cmd-x", `{"decision":"approve"}`, "u", "admin", "tenant-a").WithContext(scopedAdmin))
	if sw.Code != http.StatusForbidden {
		t.Fatalf("scoped session must never satisfy admin approval vote: %d", sw.Code)
	}
	// Validation matrix and method gates.
	for _, tc := range []struct {
		method, path, body string
		want               int
	}{
		{http.MethodPut, "/api/migrations/approval-policy", `not-json`, http.StatusBadRequest},
		{http.MethodPut, "/api/migrations/approval-policy", `{"required_approvals":0}`, http.StatusBadRequest},
		{http.MethodPut, "/api/migrations/approval-policy", `{"required_approvals":11}`, http.StatusBadRequest},
		{http.MethodPost, "/api/migrations/approval-policy", `{}`, http.StatusMethodNotAllowed},
		{http.MethodDelete, "/api/migrations/approval-policy", "", http.StatusNotFound},
		{http.MethodPost, "/api/migrations/approvals", `{}`, http.StatusMethodNotAllowed},
		{http.MethodGet, "/api/migrations/approvals?status=bogus", "", http.StatusBadRequest},
	} {
		w = httptest.NewRecorder()
		if strings.HasPrefix(tc.path, "/api/migrations/approvals") {
			api.migrationApprovalsList(w, iamCtxRequest(tc.method, tc.path, tc.body, "v", "viewer", "tenant-a"))
		} else {
			api.migrationApprovalPolicy(w, iamCtxRequest(tc.method, tc.path, tc.body, "root", "admin", "tenant-a"))
		}
		if w.Code != tc.want {
			t.Fatalf("%s %s = %d %s, want %d", tc.method, tc.path, w.Code, w.Body.String(), tc.want)
		}
	}

	// Set 2-of-N policy and audit.
	w = httptest.NewRecorder()
	api.migrationApprovalPolicy(w, iamCtxRequest(http.MethodPut, "/api/migrations/approval-policy", `{"required_approvals":2}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("PUT approval policy = %d %s", w.Code, w.Body.String())
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "MIGRATION_APPROVAL_POLICY_UPDATE" || !strings.Contains(last.Details, "required_approvals=2") {
		t.Fatalf("policy update audit = %+v", last)
	}
	// Other tenant has no policy and its active enqueue on its own host is not held.
	st.hostOwners["host-b1"] = "tenant-b"
	w = httptest.NewRecorder()
	api.enqueueMigration(w, iamCtxRequest(http.MethodPost, "/api/migrations/enqueue",
		`{"host_uuid":"host-b1","target_service":"nginx","config_path":"/etc/nginx.conf","patch_unified_diff":"x","dry_run":false}`,
		"maker-b", "admin", "tenant-b"))
	if w.Code != http.StatusAccepted || w.Header().Get("X-Janus-Approval-Status") != "not_required" || st.lastDelivery != "queued" {
		t.Fatalf("tenant-b without policy = %d hdr=%q body=%s", w.Code, w.Header().Get("X-Janus-Approval-Status"), w.Body.String())
	}

	// Clean slate for tenant-a workflow: enqueue active command by maker-admin -> held pending 2 approvals.
	st.cmds = map[string]store.MigrationCommandApprovalView{}
	w = httptest.NewRecorder()
	enqueueReq := iamCtxRequest(http.MethodPost, "/api/migrations/enqueue",
		`{"host_uuid":"host-a1","target_service":"nginx","config_path":"/etc/nginx.conf","patch_unified_diff":"x","dry_run":false}`,
		"maker-admin", "admin", "tenant-a")
	api.enqueueMigration(w, enqueueReq)
	if w.Code != http.StatusAccepted || w.Header().Get("X-Janus-Approval-Status") != "pending" || st.lastDelivery != "pending_approval" {
		t.Fatalf("policy-gated enqueue = %d hdr=%q body=%s", w.Code, w.Header().Get("X-Janus-Approval-Status"), w.Body.String())
	}
	var cmd pb.MigrationCommand
	if err := json.Unmarshal(w.Body.Bytes(), &cmd); err != nil {
		t.Fatal(err)
	}
	commandID := cmd.CommandId
	if !strings.Contains(st.audits[len(st.audits)-1].Details, "approval_status=pending approval_required=2") {
		t.Fatalf("enqueue audit missing approval hold: %+v", st.audits[len(st.audits)-1])
	}

	// Pending list shows held command; approved/rejected filters are empty.
	w = httptest.NewRecorder()
	api.migrationApprovalsList(w, iamCtxRequest(http.MethodGet, "/api/migrations/approvals", "", "op", "operator", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "1" || !strings.Contains(w.Body.String(), commandID) {
		t.Fatalf("pending list = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.migrationApprovalsList(w, iamCtxRequest(http.MethodGet, "/api/migrations/approvals?status=all", "", "viewer", "viewer", "tenant-b"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "0" {
		t.Fatalf("cross-tenant approvals list = %d %s", w.Code, w.Body.String())
	}

	// Requester self-approval rejected 409; validation errors 400; non-admin 403; cross-tenant 404.
	vote := func(user, role, tenant, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		api.migrationApprovalDecision(rec, iamCtxRequest(http.MethodPost, "/api/migrations/approvals/"+commandID, body, user, role, tenant))
		return rec
	}
	if w := vote("maker-admin", "admin", "tenant-a", `{"decision":"approve"}`); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "approver must differ from command requester") {
		t.Fatalf("self vote = %d %s", w.Code, w.Body.String())
	}
	if w := vote("admin-2", "operator", "tenant-a", `{"decision":"approve"}`); w.Code != http.StatusForbidden {
		t.Fatalf("operator vote = %d", w.Code)
	}
	for _, bad := range []string{`not-json`, `{"decision":"maybe"}`, `{"decision":"approve","note":"` + strings.Repeat("n", 501) + `"}`} {
		if w := vote("admin-2", "admin", "tenant-a", bad); w.Code != http.StatusBadRequest {
			t.Fatalf("bad vote body = %d", w.Code)
		}
	}
	if w := vote("admin-b", "admin", "tenant-b", `{"decision":"approve"}`); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant vote = %d %s", w.Code, w.Body.String())
	}

	// First distinct admin approval stays pending; second distinct approval queues delivery.
	w = vote("admin-2", "admin", "tenant-a", `{"decision":"approve","note":"looks good"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("first admin vote = %d %s", w.Code, w.Body.String())
	}
	var view store.MigrationCommandApprovalView
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if view.ApprovalStatus != "pending" || view.DeliveryStatus != "pending_approval" || view.ApprovalCount != 1 || view.ApprovalRequired != 2 || len(view.Approvals) != 1 {
		t.Fatalf("view after 1 vote = %+v", view)
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "MIGRATION_APPROVE" || !strings.Contains(last.Details, "approval_count=1 approval_required=2") {
		t.Fatalf("first vote audit = %+v", last)
	}
	if w := vote("admin-2", "admin", "tenant-a", `{"decision":"approve"}`); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "approver has already voted") {
		t.Fatalf("duplicate vote = %d %s", w.Code, w.Body.String())
	}
	w = vote("admin-3", "admin", "tenant-a", `{"decision":"approve"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("second admin vote = %d %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if view.ApprovalStatus != "approved" || view.DeliveryStatus != "queued" || view.ApprovalCount != 2 {
		t.Fatalf("view after threshold = %+v", view)
	}
	if w := vote("admin-4", "admin", "tenant-a", `{"decision":"approve"}`); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "command is not pending approval") {
		t.Fatalf("vote after decision = %d %s", w.Code, w.Body.String())
	}

	// Second command rejected by a single admin rejection immediately (never queued).
	w = httptest.NewRecorder()
	api.enqueueMigration(w, iamCtxRequest(http.MethodPost, "/api/migrations/enqueue",
		`{"host_uuid":"host-a1","target_service":"sshd","config_path":"/etc/ssh/sshd_config","patch_unified_diff":"x","dry_run":false}`,
		"maker-admin", "admin", "tenant-a"))
	var cmd2 pb.MigrationCommand
	if err := json.Unmarshal(w.Body.Bytes(), &cmd2); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	api.migrationApprovalDecision(rec, iamCtxRequest(http.MethodPost, "/api/migrations/approvals/"+cmd2.CommandId,
		`{"decision":"reject","note":"unsafe patch"}`, "admin-2", "admin", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("reject vote = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if view.ApprovalStatus != "rejected" || view.DeliveryStatus != "rejected" {
		t.Fatalf("rejected command view = %+v", view)
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "MIGRATION_REJECT" || !strings.Contains(last.Details, "delivery_status=rejected") {
		t.Fatalf("reject audit = %+v", last)
	}

	// Delete policy override -> subsequent active commands enqueue unheld; dry-run never held even with policy enabled.
	w = httptest.NewRecorder()
	api.migrationApprovalPolicy(w, iamCtxRequest(http.MethodDelete, "/api/migrations/approval-policy", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || st.audits[len(st.audits)-1].Action != "MIGRATION_APPROVAL_POLICY_DELETE" {
		t.Fatalf("DELETE approval policy = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.enqueueMigration(w, iamCtxRequest(http.MethodPost, "/api/migrations/enqueue",
		`{"host_uuid":"host-a1","target_service":"nginx","config_path":"/etc/nginx.conf","patch_unified_diff":"x","dry_run":false}`,
		"maker-admin", "admin", "tenant-a"))
	if w.Code != http.StatusAccepted || w.Header().Get("X-Janus-Approval-Status") != "not_required" {
		t.Fatalf("enqueue after policy delete = %d hdr=%q", w.Code, w.Header().Get("X-Janus-Approval-Status"))
	}

	// Policy lookup failure fails closed for active migration but never affects dry-run.
	st.policyErr = errors.New("policy table down")
	w = httptest.NewRecorder()
	api.enqueueMigration(w, iamCtxRequest(http.MethodPost, "/api/migrations/enqueue",
		`{"host_uuid":"host-a1","target_service":"nginx","config_path":"/etc/nginx.conf","patch_unified_diff":"x","dry_run":false}`,
		"maker-admin", "admin", "tenant-a"))
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "migration_approval_policy_unavailable") {
		t.Fatalf("policy lookup error active enqueue = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.enqueueMigration(w, iamCtxRequest(http.MethodPost, "/api/migrations/enqueue",
		`{"host_uuid":"host-a1","target_service":"nginx","config_path":"/etc/nginx.conf","patch_unified_diff":"x","dry_run":true}`,
		"maker-admin", "admin", "tenant-a"))
	if w.Code != http.StatusAccepted {
		t.Fatalf("dry-run must not query policy or fail on policy error = %d %s", w.Code, w.Body.String())
	}
	st.policyErr = nil

	// Shared LLM enqueueSuggestionCommand also holds active commands for m-of-n approval.
	if _, err := st.UpsertMigrationApprovalPolicy(context.Background(), &store.MigrationApprovalPolicy{TenantID: "tenant-a", RequiredApprovals: 2}); err != nil {
		t.Fatal(err)
	}
	sug := &store.LLMSuggestion{
		SuggestionID: "sug-m-of-n", FindingID: "f-1", ValidationStatus: "passed",
		ReviewDecision: "approved", ReviewedBy: "reviewer-1",
		CandidatePatch: "--- a/etc/nginx/nginx.conf\n+++ b/etc/nginx/nginx.conf\n@@ -1 +1 @@\n-ssl_protocols TLSv1.2;\n+ssl_protocols TLSv1.3;\n",
	}
	ctx := context.WithValue(context.Background(), TenantContextKey, "tenant-a")
	ctx = context.WithValue(ctx, UserContextKey, "llm-applier")
	llmCmd, status, reason := api.enqueueSuggestionCommand(ctx, sug, "nginx", boolPtr(false), "", "manual", "llm-applier")
	if llmCmd == nil || status != http.StatusAccepted {
		t.Fatalf("LLM policy-gated enqueue = status=%d reason=%q", status, reason)
	}
	if st.lastDelivery != "pending_approval" {
		t.Fatalf("LLM command delivery status = %q, want pending_approval", st.lastDelivery)
	}
	foundLLMAudit := false
	for _, al := range st.audits {
		if al.Action == "LLM_APPLY_REMEDIATION" && strings.Contains(al.Details, "approval_status=pending") && strings.Contains(al.Details, "approval_required=2") {
			foundLLMAudit = true
		}
	}
	if !foundLLMAudit {
		t.Fatalf("missing LLM_APPLY_REMEDIATION approval_status=pending audit in %+v", st.audits)
	}
}
