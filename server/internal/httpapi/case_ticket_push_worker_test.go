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

	"github.com/janus-cbom/janus/server/internal/store"
)

func TestCaseTicketPushAndBackgroundSync(t *testing.T) {
	st := newCaseTicketMockStore()
	api := &API{store: st, revoked: newRevocationCache(), itsmClient: &http.Client{Timeout: 5 * time.Second}}
	sc, err := st.CreateSOCCase(context.Background(), &store.SOCCase{
		Title: "Push status case", Summary: "Push to ITSM", Status: "resolved",
		Priority: "high", Queue: "incident", FindingIDs: []string{}, TenantID: "tenant-a",
		CreatedBy: "alice", UpdatedBy: "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	jiraToken := strings.Join([]string{"jira", "push", "token", "123"}, "-")
	snPassword := strings.Join([]string{"sn", "push", "password", "123"}, "-")

	jiraStatusName, jiraStatusCategory := "In Progress", "indeterminate"
	jiraTransitionsMode := "ok"
	var pushedTransitionID string
	var pushedTransitionBody map[string]any
	jira := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/rest/api/3/issue/SEC-7/transitions":
			transitions := []map[string]any{
				{"id": "31", "name": "Done", "to": map[string]any{"name": "Done"}},
				{"id": "21", "name": "In Progress", "to": map[string]any{"name": "In Progress"}},
			}
			if jiraTransitionsMode == "none" {
				transitions = []map[string]any{}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"transitions": transitions})
		case r.Method == http.MethodPost && r.URL.Path == "/rest/api/3/issue/SEC-7/transitions":
			_ = json.NewDecoder(r.Body).Decode(&pushedTransitionBody)
			if tr, ok := pushedTransitionBody["transition"].(map[string]any); ok {
				pushedTransitionID = fmt.Sprint(tr["id"])
			}
			if pushedTransitionID == "31" {
				jiraStatusName, jiraStatusCategory = "Done", "done"
			} else if pushedTransitionID == "21" {
				jiraStatusName, jiraStatusCategory = "In Progress", "indeterminate"
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/rest/api/3/issue/SEC-7":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"fields": map[string]any{"status": map[string]any{
					"name": jiraStatusName, "statusCategory": map[string]any{"key": jiraStatusCategory},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer jira.Close()

	snSysID := "0123456789abcdef0123456789abcdef"
	snState := "2"
	var snPatchedState string
	servicenow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/now/table/incident":
			if r.URL.Query().Get("sysparm_query") != "number=INC0007" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"result": []map[string]any{{
				"sys_id": snSysID, "number": "INC0007", "state": snState,
			}}})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/now/table/incident/"+snSysID:
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			snPatchedState = body["state"]
			snState = snPatchedState
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"result":{}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer servicenow.Close()
	st.routes["tenant-a|route-jira"] = &store.NotificationRoute{
		RouteID: "route-jira", TenantID: "tenant-a", Name: "Jira", Channel: "jira", Target: jira.URL,
		Config: map[string]string{"email": "soc@example.com", "api_token": jiraToken, "project_key": "SEC"}, Enabled: true,
	}
	st.routes["tenant-a|route-sn"] = &store.NotificationRoute{
		RouteID: "route-sn", TenantID: "tenant-a", Name: "ServiceNow", Channel: "servicenow", Target: servicenow.URL,
		Config: map[string]string{"username": "svc-janus", "password": snPassword}, Enabled: true,
	}
	jiraLink, err := st.CreateCaseTicketLink(context.Background(), &store.CaseTicketLink{
		TenantID: "tenant-a", CaseID: sc.CaseID, Provider: "jira", RouteID: "route-jira",
		ExternalKey: "SEC-7", ExternalURL: jira.URL + "/browse/SEC-7",
		ExternalStatus: "In Progress", ExternalStatusCategory: "open",
	})
	if err != nil {
		t.Fatal(err)
	}
	snLink, err := st.CreateCaseTicketLink(context.Background(), &store.CaseTicketLink{
		TenantID: "tenant-a", CaseID: sc.CaseID, Provider: "servicenow", RouteID: "route-sn",
		ExternalKey: "INC0007", ExternalStatus: "In Progress", ExternalStatusCategory: "open",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Push resolved case -> Jira Done transition; link refreshes status.
	w := httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/"+sc.CaseID+"/tickets/"+jiraLink.LinkID+"/push", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("push Jira = %d %s", w.Code, w.Body.String())
	}
	if pushedTransitionID != "31" || !strings.Contains(w.Body.String(), `"status":"pushed"`) ||
		!strings.Contains(w.Body.String(), `"case_status":"resolved"`) || !strings.Contains(w.Body.String(), `"external_status":"Done"`) {
		t.Fatalf("push Jira result = %d %s transition=%q body=%+v", w.Code, w.Body.String(), pushedTransitionID, pushedTransitionBody)
	}
	updatedJira, _ := st.GetCaseTicketLink(context.Background(), "tenant-a", sc.CaseID, jiraLink.LinkID)
	if updatedJira.ExternalStatus != "Done" || updatedJira.ExternalStatusCategory != "done" || updatedJira.LastSyncError != "" {
		t.Fatalf("jira link after push = %+v", updatedJira)
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CASE_TICKET_PUSH" || !strings.Contains(last.Details, "success=true") || !strings.Contains(last.Details, "external_status=Done") {
		t.Fatalf("push Jira audit = %+v", last)
	}

	// Push closed case -> ServiceNow state 7 and Closed link status.
	sc.Status = "closed"
	sc.UpdatedBy = "alice"
	if _, err := st.UpdateSOCCase(context.Background(), sc); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/"+sc.CaseID+"/tickets/"+snLink.LinkID+"/push", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusOK || snPatchedState != "7" || !strings.Contains(w.Body.String(), `"external_status":"Closed"`) {
		t.Fatalf("push ServiceNow = %d %s patched=%q", w.Code, w.Body.String(), snPatchedState)
	}
	updatedSN, _ := st.GetCaseTicketLink(context.Background(), "tenant-a", sc.CaseID, snLink.LinkID)
	if updatedSN.ExternalStatus != "Closed" || updatedSN.ExternalStatusCategory != "closed" {
		t.Fatalf("servicenow link after push = %+v", updatedSN)
	}

	// No available Jira transition surfaces an error and records link error.
	sc.Status = "in_progress"
	if _, err := st.UpdateSOCCase(context.Background(), sc); err != nil {
		t.Fatal(err)
	}
	jiraStatusName, jiraStatusCategory = "Done", "done"
	jiraTransitionsMode = "none"
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/"+sc.CaseID+"/tickets/"+jiraLink.LinkID+"/push", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "no Jira workflow transition") {
		t.Fatalf("push without transition = %d %s", w.Code, w.Body.String())
	}
	updatedJira, _ = st.GetCaseTicketLink(context.Background(), "tenant-a", sc.CaseID, jiraLink.LinkID)
	if !strings.Contains(updatedJira.LastSyncError, "no Jira workflow transition") {
		t.Fatalf("jira link error after failed push = %+v", updatedJira)
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CASE_TICKET_PUSH" || !strings.Contains(last.Details, "success=false") {
		t.Fatalf("failed push audit = %+v", last)
	}
	jiraTransitionsMode = "ok"

	// Role/method/route gates for push.
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodGet, "/api/cases/"+sc.CaseID+"/tickets/"+jiraLink.LinkID+"/push", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET push = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/"+sc.CaseID+"/tickets/"+jiraLink.LinkID+"/push", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer push = %d", w.Code)
	}
	delete(st.routes, "tenant-a|route-sn")
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/"+sc.CaseID+"/tickets/"+snLink.LinkID+"/push", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "missing or incompatible") {
		t.Fatalf("push missing route = %d %s", w.Code, w.Body.String())
	}
	st.routes["tenant-a|route-sn"] = &store.NotificationRoute{
		RouteID: "route-sn", TenantID: "tenant-a", Name: "ServiceNow", Channel: "servicenow", Target: servicenow.URL,
		Config: map[string]string{"username": "svc-janus", "password": snPassword}, Enabled: true,
	}

	// Background worker claims due links, syncs status and maps the case status.
	workerSc, err := st.CreateSOCCase(context.Background(), &store.SOCCase{
		Title: "Worker sync case", Status: "in_progress", Priority: "medium",
		Queue: "triage", FindingIDs: []string{}, TenantID: "tenant-a", CreatedBy: "alice", UpdatedBy: "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	workerLink, err := st.CreateCaseTicketLink(context.Background(), &store.CaseTicketLink{
		TenantID: "tenant-a", CaseID: workerSc.CaseID, Provider: "jira", RouteID: "route-jira",
		ExternalKey: "SEC-7", ExternalStatus: "In Progress", ExternalStatusCategory: "open",
	})
	if err != nil {
		t.Fatal(err)
	}
	jiraStatusName, jiraStatusCategory = "Done", "done"
	synced, err := api.SyncDueCaseTicketLinks(context.Background(), time.Minute)
	if err != nil || synced < 1 {
		t.Fatalf("worker sync = %d err=%v", synced, err)
	}
	workerStored, _ := st.GetSOCCase(context.Background(), "tenant-a", workerSc.CaseID)
	if workerStored.Status != "resolved" || workerStored.UpdatedBy != "itsm:jira" {
		t.Fatalf("worker case status = %+v", workerStored)
	}
	workerLinkNow, _ := st.GetCaseTicketLink(context.Background(), "tenant-a", workerSc.CaseID, workerLink.LinkID)
	if workerLinkNow.ExternalStatus != "Done" || workerLinkNow.LastSyncedAt == nil {
		t.Fatalf("worker link = %+v", workerLinkNow)
	}
	// Claimed links are not returned again until the interval elapses.
	synced, err = api.SyncDueCaseTicketLinks(context.Background(), time.Minute)
	if err != nil || synced != 0 {
		t.Fatalf("second worker pass = %d err=%v", synced, err)
	}
}
