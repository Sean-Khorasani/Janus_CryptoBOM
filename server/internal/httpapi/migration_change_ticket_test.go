package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/orchestrator"
	"github.com/janus-cbom/janus/server/internal/policy"
	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/ws"
)

func TestNormalizeMigrationChangeTicket(t *testing.T) {
	cases := []struct {
		raw     string
		want    string
		wantErr bool
	}{
		{"", "", false},
		{"   ", "", false},
		{" CHG0030124 ", "CHG0030124", false},
		{strings.Repeat("A", 128), strings.Repeat("A", 128), false},
		{strings.Repeat("A", 129), "", true},
		{"CHG-1\n", "CHG-1", false},
		{"CHG\n1", "", true},
		{"CHG\t1", "", true},
		{"CHG\x001", "", true},
	}
	for _, tc := range cases {
		got, msg := normalizeMigrationChangeTicket(tc.raw)
		if tc.wantErr {
			if msg == "" || got != "" {
				t.Fatalf("normalize(%q) = (%q, %q), want validation error", tc.raw, got, msg)
			}
			continue
		}
		if msg != "" || got != tc.want {
			t.Fatalf("normalize(%q) = (%q, %q), want (%q, \"\")", tc.raw, got, msg, tc.want)
		}
	}
}

func TestMigrationChangeTicketPolicyManualAndLLM(t *testing.T) {
	st := newMigApprovalMockStore()
	st.hostOwners["host-1"] = "tenant-a"
	api := &API{
		store: st, orch: orchestrator.New([]byte("0123456789abcdef0123456789abcdef")),
		engine: policy.NewEngine(policy.Profile{Version: "t"}), wsHub: ws.New(),
		revoked: newRevocationCache(), disableAuth: true,
	}

	// Default tenant policy does not require a ticket; a supplied ticket is
	// trimmed/stored (even on dry-run) and appears in the enqueue audit.
	w := httptest.NewRecorder()
	api.enqueueMigration(w, iamCtxRequest(http.MethodPost, "/api/migrations/enqueue",
		`{"host_uuid":"host-1","target_service":"nginx","config_path":"/etc/nginx.conf","patch_unified_diff":"x","dry_run":true,"change_ticket":" CHG-001 "}`,
		"op-a", "operator", "tenant-a"))
	if w.Code != http.StatusAccepted || st.cmdsCount != 1 || st.lastChangeTicket != "CHG-001" {
		t.Fatalf("dry-run with ticket = %d stored=%q cmds=%d", w.Code, st.lastChangeTicket, st.cmdsCount)
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "ENQUEUE_MIGRATION" || !strings.Contains(last.Details, "change_ticket=CHG-001") {
		t.Fatalf("enqueue audit missing change ticket: %+v", last)
	}
	// Malformed tickets are rejected before command signing/persistence.
	for _, bad := range []string{
		strings.Repeat("T", 129),
		"CHG-1\\nINJECT",
	} {
		w = httptest.NewRecorder()
		api.enqueueMigration(w, iamCtxRequest(http.MethodPost, "/api/migrations/enqueue",
			`{"host_uuid":"host-1","target_service":"nginx","config_path":"/etc/nginx.conf","patch_unified_diff":"x","dry_run":true,"change_ticket":"`+bad+`"}`,
			"op-a", "operator", "tenant-a"))
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "change_ticket") || st.cmdsCount != 1 {
			t.Fatalf("malformed ticket %q = %d %s cmds=%d", bad, w.Code, w.Body.String(), st.cmdsCount)
		}
	}

	// Partial tenant settings PUT enables require_change_ticket and audits it;
	// omitting the field later preserves the stored true value.
	w = httptest.NewRecorder()
	api.tenantSettings(w, iamCtxRequest(http.MethodPut, "/api/tenant/settings", `{"display_name":"Ops","require_change_ticket":true}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"require_change_ticket":true`) {
		t.Fatalf("enable require_change_ticket = %d %s", w.Code, w.Body.String())
	}
	if last := st.audits[len(st.audits)-1]; !strings.Contains(last.Details, "require_change_ticket=true") {
		t.Fatalf("settings audit missing require_change_ticket: %+v", last)
	}
	w = httptest.NewRecorder()
	api.tenantSettings(w, iamCtxRequest(http.MethodPut, "/api/tenant/settings", `{"display_name":"Ops"}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"require_change_ticket":true`) {
		t.Fatalf("partial PUT did not preserve require_change_ticket = %d %s", w.Code, w.Body.String())
	}

	// Active manual enqueue without a ticket is refused 409, audits
	// MIGRATION_CHANGE_TICKET_BLOCKED and inserts nothing.
	w = httptest.NewRecorder()
	api.enqueueMigration(w, iamCtxRequest(http.MethodPost, "/api/migrations/enqueue",
		`{"host_uuid":"host-1","target_service":"nginx","config_path":"/etc/nginx.conf","patch_unified_diff":"x","dry_run":false}`,
		"op-a", "operator", "tenant-a"))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"code":"migration_change_ticket_required"`) || st.cmdsCount != 1 {
		t.Fatalf("missing ticket active enqueue = %d %s cmds=%d", w.Code, w.Body.String(), st.cmdsCount)
	}
	last := st.audits[len(st.audits)-1]
	if last.Action != "MIGRATION_CHANGE_TICKET_BLOCKED" || last.TenantID != "tenant-a" ||
		!strings.Contains(last.Details, "source=manual") || !strings.Contains(last.Details, "host=host-1") ||
		!strings.Contains(last.Details, "reason=missing_change_ticket") {
		t.Fatalf("blocked audit = %+v", last)
	}

	// Dry-run is never subject to the ticket requirement.
	w = httptest.NewRecorder()
	api.enqueueMigration(w, iamCtxRequest(http.MethodPost, "/api/migrations/enqueue",
		`{"host_uuid":"host-1","target_service":"nginx","config_path":"/etc/nginx.conf","patch_unified_diff":"x","dry_run":true}`,
		"op-a", "operator", "tenant-a"))
	if w.Code != http.StatusAccepted || st.cmdsCount != 2 || st.lastChangeTicket != "" {
		t.Fatalf("dry-run without ticket under requirement = %d cmds=%d ticket=%q", w.Code, st.cmdsCount, st.lastChangeTicket)
	}

	// Active manual enqueue with a ticket is accepted, stored and audited.
	w = httptest.NewRecorder()
	api.enqueueMigration(w, iamCtxRequest(http.MethodPost, "/api/migrations/enqueue",
		`{"host_uuid":"host-1","target_service":"nginx","config_path":"/etc/nginx.conf","patch_unified_diff":"x","dry_run":false,"change_ticket":"CHG-4242"}`,
		"op-a", "operator", "tenant-a"))
	if w.Code != http.StatusAccepted || st.cmdsCount != 3 || st.lastChangeTicket != "CHG-4242" {
		t.Fatalf("ticket active enqueue = %d %s ticket=%q", w.Code, w.Body.String(), st.lastChangeTicket)
	}
	if last := st.audits[len(st.audits)-1]; !strings.Contains(last.Details, "change_ticket=CHG-4242") {
		t.Fatalf("active enqueue audit missing ticket: %+v", last)
	}

	// Ticket-specific fail-closed on settings lookup errors.
	st.settingsErr = errors.New("settings table down")
	auditsBefore := len(st.audits)
	status, code, msg := api.checkActiveMigrationChangeTicket(context.Background(), "tenant-a", "op-a", "manual", "host-1", "", func(al *store.AuditLog) { _ = st.InsertAuditLog(context.Background(), al) })
	if status != http.StatusServiceUnavailable || code != "migration_change_ticket_unavailable" || msg == "" || len(st.audits) != auditsBefore+1 {
		t.Fatalf("settings error check = (%d, %q, %q) audits=%d", status, code, msg, len(st.audits)-auditsBefore)
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "MIGRATION_CHANGE_TICKET_BLOCKED" || !strings.Contains(last.Details, "reason=settings_lookup_error") {
		t.Fatalf("settings error audit = %+v", last)
	}
	if status, _, _ := api.checkActiveMigrationChangeTicket(context.Background(), "tenant-a", "op-a", "manual", "host-1", "CHG-9", nil); status != 0 {
		t.Fatalf("supplied ticket should not require settings lookup: %d", status)
	}
	st.settingsErr = nil

	// LLM remediation manual apply shares the same requirement and ticket linkage.
	sug := &store.LLMSuggestion{
		SuggestionID: "sug-ticket", FindingID: "f-1", ValidationStatus: "passed",
		ReviewDecision: "approved", ReviewedBy: "reviewer-1",
		CandidatePatch: "--- a/etc/nginx/nginx.conf\n+++ b/etc/nginx/nginx.conf\n@@ -1 +1 @@\n-ssl_protocols TLSv1.2;\n+ssl_protocols TLSv1.3;\n",
	}
	ctx := context.WithValue(context.Background(), TenantContextKey, "tenant-a")
	ctx = context.WithValue(ctx, UserContextKey, "llm-applier")
	cmd, status, reason := api.enqueueSuggestionCommand(ctx, sug, "nginx", boolPtr(false), "", "manual", "llm-applier")
	if cmd != nil || status != http.StatusConflict || !strings.Contains(reason, "change ticket") || st.cmdsCount != 3 {
		t.Fatalf("LLM active apply without ticket = cmd=%v status=%d reason=%q cmds=%d", cmd, status, reason, st.cmdsCount)
	}
	cmd, status, reason = api.enqueueSuggestionCommand(ctx, sug, "nginx", boolPtr(false), "CHG-LLM-1", "manual", "llm-applier")
	if cmd == nil || status != http.StatusAccepted || st.cmdsCount != 4 || st.lastChangeTicket != "CHG-LLM-1" {
		t.Fatalf("LLM active apply with ticket = cmd=%v status=%d reason=%q ticket=%q", cmd, status, reason, st.lastChangeTicket)
	}
	foundLLMAudit := false
	for _, al := range st.audits {
		if al.Action == "LLM_APPLY_REMEDIATION" && strings.Contains(al.Details, "change_ticket=CHG-LLM-1") {
			foundLLMAudit = true
		}
	}
	if !foundLLMAudit {
		t.Fatalf("missing LLM change_ticket audit in %+v", st.audits)
	}
	// Autonomous active apply has no ticket to attach and fails closed; dry-run passes.
	cmd, status, _ = api.enqueueSuggestionCommand(ctx, sug, "nginx", boolPtr(false), "", "autonomous", "system:autoremediation")
	if cmd != nil || status != http.StatusConflict || st.cmdsCount != 4 {
		t.Fatalf("autonomous active apply without ticket = cmd=%v status=%d cmds=%d", cmd, status, st.cmdsCount)
	}
	cmd, status, _ = api.enqueueSuggestionCommand(ctx, sug, "nginx", boolPtr(true), "", "manual", "llm-applier")
	if cmd == nil || status != http.StatusAccepted || !cmd.DryRun {
		t.Fatalf("LLM dry-run without ticket = cmd=%v status=%d", cmd, status)
	}
	// Malformed ticket is rejected with 400 before any command is inserted.
	beforeBad := st.cmdsCount
	cmd, status, reason = api.enqueueSuggestionCommand(ctx, sug, "nginx", boolPtr(false), "bad\nvalue", "manual", "llm-applier")
	if cmd != nil || status != http.StatusBadRequest || !strings.Contains(reason, "control characters") || st.cmdsCount != beforeBad {
		t.Fatalf("LLM malformed ticket = cmd=%v status=%d reason=%q cmds=%d", cmd, status, reason, st.cmdsCount)
	}

	// Approvals view includes the linked change ticket so approvers can verify it
	// before voting on an m-of-n held command.
	st.policies["tenant-a"] = store.MigrationApprovalPolicy{TenantID: "tenant-a", RequiredApprovals: 1}
	w = httptest.NewRecorder()
	api.enqueueMigration(w, iamCtxRequest(http.MethodPost, "/api/migrations/enqueue",
		`{"host_uuid":"host-1","target_service":"nginx","config_path":"/etc/nginx.conf","patch_unified_diff":"x","dry_run":false,"change_ticket":"CHG-APPROVE-1"}`,
		"maker-admin", "admin", "tenant-a"))
	if w.Code != http.StatusAccepted || w.Header().Get("X-Janus-Approval-Status") != "pending" {
		t.Fatalf("held enqueue with ticket = %d hdr=%q body=%s", w.Code, w.Header().Get("X-Janus-Approval-Status"), w.Body.String())
	}
	var heldCmd struct {
		CommandID string `json:"command_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &heldCmd); err != nil || heldCmd.CommandID == "" {
		t.Fatalf("decode held command = %+v err=%v", heldCmd, err)
	}
	w = httptest.NewRecorder()
	api.migrationApprovalsList(w, iamCtxRequest(http.MethodGet, "/api/migrations/approvals?status=pending", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), heldCmd.CommandID) ||
		!strings.Contains(w.Body.String(), `"change_ticket":"CHG-APPROVE-1"`) {
		t.Fatalf("approvals list with change ticket = %d %s", w.Code, w.Body.String())
	}
}
