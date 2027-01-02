package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

type caseTicketCrisisSyncStore struct {
	*caseTicketMockStore
	syncCalls []struct {
		TenantID   string
		CaseID     string
		CaseStatus string
		Note       string
		Actor      string
	}
	syncErr error
}

func (m *caseTicketCrisisSyncStore) SyncCrisisActionsFromCase(_ context.Context, tenantID, caseID, caseStatus, note, actor string, _ time.Time) (*store.CrisisActionCaseSyncResult, error) {
	m.syncCalls = append(m.syncCalls, struct {
		TenantID   string
		CaseID     string
		CaseStatus string
		Note       string
		Actor      string
	}{tenantID, caseID, caseStatus, note, actor})
	if m.syncErr != nil {
		return nil, m.syncErr
	}
	if caseStatus == "resolved" {
		return &store.CrisisActionCaseSyncResult{
			ActionsUpdated: 2, PlanIDs: []string{"plan-1"}, AutoResolvedPlans: []string{"plan-1"},
		}, nil
	}
	return &store.CrisisActionCaseSyncResult{
		ActionsUpdated: 1, PlanIDs: []string{"plan-1"}, ReopenedPlans: []string{"plan-1"},
	}, nil
}

func TestCaseTicketSyncPropagatesResolvedAndReopenedToCrisisActions(t *testing.T) {
	base := newCaseTicketMockStore()
	st := &caseTicketCrisisSyncStore{caseTicketMockStore: base}
	statusName, statusCategory := "Done", "done"
	jira := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/rest/api/3/issue/SEC-1") {
			t.Errorf("unexpected Jira path %q", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"fields": map[string]any{
				"status": map[string]any{
					"name":           statusName,
					"statusCategory": map[string]any{"key": statusCategory},
				},
			},
		})
	}))
	defer jira.Close()
	base.routes["tenant-a|route-jira"] = &store.NotificationRoute{
		RouteID: "route-jira", TenantID: "tenant-a", Name: "Jira", Channel: "jira", Target: jira.URL,
		Config: map[string]string{"email": "soc@example.com", "api_token": "test-token", "project_key": "SEC"}, Enabled: true,
	}
	ctx := context.Background()
	sc, err := base.CreateSOCCase(ctx, &store.SOCCase{
		Title: "Crisis manual action", Summary: "Rotate certificate", Status: "in_progress",
		Priority: "high", Queue: "incident", FindingIDs: []string{}, TenantID: "tenant-a",
		CreatedBy: "alice", UpdatedBy: "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	link, err := base.CreateCaseTicketLink(ctx, &store.CaseTicketLink{
		TenantID: "tenant-a", CaseID: sc.CaseID, Provider: "jira", RouteID: "route-jira",
		ExternalKey: "SEC-1", ExternalURL: jira.URL + "/browse/SEC-1",
		ExternalStatus: "In Progress", ExternalStatusCategory: "open", CreatedBy: "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	api := &API{store: st, revoked: newRevocationCache(), itsmClient: jira.Client()}
	path := "/api/cases/" + sc.CaseID + "/tickets/" + link.LinkID + "/sync"

	// Resolved external ticket resolves the case and linked crisis actions.
	w := httptest.NewRecorder()
	api.caseTicketSync(w, iamCtxRequest(http.MethodPost, path, "", "op-a", "operator", "tenant-a"), sc.CaseID, link.LinkID)
	if w.Code != http.StatusOK {
		t.Fatalf("resolved sync = %d %s", w.Code, w.Body.String())
	}
	var resolved map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resolved); err != nil {
		t.Fatal(err)
	}
	if resolved["case_status"] != "resolved" || resolved["case_status_changed"] != true ||
		resolved["crisis_actions_updated"] != float64(2) {
		t.Fatalf("resolved sync response = %+v", resolved)
	}
	if plans, ok := resolved["crisis_plan_ids"].([]any); !ok || len(plans) != 1 || plans[0] != "plan-1" {
		t.Fatalf("resolved crisis_plan_ids = %+v", resolved["crisis_plan_ids"])
	}
	if auto, ok := resolved["crisis_auto_resolved_plans"].([]any); !ok || len(auto) != 1 || auto[0] != "plan-1" {
		t.Fatalf("resolved auto_resolved_plans = %+v", resolved["crisis_auto_resolved_plans"])
	}
	if reopened, ok := resolved["crisis_reopened_plans"].([]any); !ok || len(reopened) != 0 {
		t.Fatalf("resolved reopened_plans = %+v", resolved["crisis_reopened_plans"])
	}
	if len(st.syncCalls) != 1 {
		t.Fatalf("sync calls = %+v", st.syncCalls)
	}
	call := st.syncCalls[0]
	if call.TenantID != "tenant-a" || call.CaseID != sc.CaseID || call.CaseStatus != "resolved" ||
		call.Actor != "itsm:jira" || call.Note != "linked SOC case "+sc.CaseID+" resolved via jira ticket SEC-1" {
		t.Fatalf("resolved sync call = %+v", call)
	}
	foundSyncAudit := false
	for _, al := range base.audits {
		if al.Action == "CRISIS_ACTION_ITSM_SYNC" && strings.Contains(al.Details, "case_id="+sc.CaseID) &&
			strings.Contains(al.Details, "case_status=resolved") && strings.Contains(al.Details, "actions_updated=2") &&
			strings.Contains(al.Details, "plan_ids=plan-1") && strings.Contains(al.Details, "auto_resolved_plans=plan-1") {
			foundSyncAudit = true
		}
	}
	if !foundSyncAudit {
		t.Fatalf("missing crisis ITSM sync audit: %+v", base.audits)
	}

	// Reopened external ticket reopens the resolved case and crisis actions/plan.
	statusName, statusCategory = "In Progress", "indeterminate"
	w = httptest.NewRecorder()
	api.caseTicketSync(w, iamCtxRequest(http.MethodPost, path, "", "op-a", "operator", "tenant-a"), sc.CaseID, link.LinkID)
	if w.Code != http.StatusOK {
		t.Fatalf("reopen sync = %d %s", w.Code, w.Body.String())
	}
	var reopened map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &reopened); err != nil {
		t.Fatal(err)
	}
	if reopened["case_status"] != "in_progress" || reopened["case_status_changed"] != true ||
		reopened["crisis_actions_updated"] != float64(1) {
		t.Fatalf("reopen sync response = %+v", reopened)
	}
	if plans, ok := reopened["crisis_reopened_plans"].([]any); !ok || len(plans) != 1 || plans[0] != "plan-1" {
		t.Fatalf("reopen reopened_plans = %+v", reopened["crisis_reopened_plans"])
	}
	if auto, ok := reopened["crisis_auto_resolved_plans"].([]any); !ok || len(auto) != 0 {
		t.Fatalf("reopen auto_resolved_plans = %+v", reopened["crisis_auto_resolved_plans"])
	}
	if len(st.syncCalls) != 2 {
		t.Fatalf("reopen sync calls = %+v", st.syncCalls)
	}
	call = st.syncCalls[1]
	if call.CaseStatus != "in_progress" || call.Actor != "itsm:jira" ||
		call.Note != "linked SOC case "+sc.CaseID+" reopened via jira ticket SEC-1" {
		t.Fatalf("reopen sync call = %+v", call)
	}

	// A crisis sync failure is logged and does not fail the ticket/case sync.
	st.syncErr = errors.New("crisis sync unavailable")
	statusName, statusCategory = "Done", "done"
	w = httptest.NewRecorder()
	api.caseTicketSync(w, iamCtxRequest(http.MethodPost, path, "", "op-a", "operator", "tenant-a"), sc.CaseID, link.LinkID)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"case_status":"resolved"`) ||
		!strings.Contains(w.Body.String(), `"crisis_actions_updated":0`) {
		t.Fatalf("sync with crisis error = %d %s", w.Code, w.Body.String())
	}
	if len(st.syncCalls) != 3 {
		t.Fatalf("sync calls after error = %+v", st.syncCalls)
	}
}
