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
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/janus-cbom/janus/server/internal/store"
)

type caseTicketMockStore struct {
	*socCaseMockStore
	links    map[string][]store.CaseTicketLink
	routes   map[string]*store.NotificationRoute
	nextLink int
}

func newCaseTicketMockStore() *caseTicketMockStore {
	return &caseTicketMockStore{
		socCaseMockStore: newSOCCaseMockStore(),
		links:            map[string][]store.CaseTicketLink{},
		routes:           map[string]*store.NotificationRoute{},
	}
}

func ticketLinkKey(tenantID, caseID string) string { return tenantID + "|" + caseID }

func cloneTicketRoute(r *store.NotificationRoute) *store.NotificationRoute {
	if r == nil {
		return nil
	}
	copied := *r
	if r.Config != nil {
		copied.Config = map[string]string{}
		for k, v := range r.Config {
			copied.Config[k] = v
		}
	}
	return &copied
}

func (m *caseTicketMockStore) GetNotificationRoute(_ context.Context, tenantID, routeID string) (*store.NotificationRoute, error) {
	route, ok := m.routes[tenantID+"|"+routeID]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	return cloneTicketRoute(route), nil
}

func (m *caseTicketMockStore) ListCaseTicketLinks(_ context.Context, tenantID, caseID string) ([]store.CaseTicketLink, error) {
	out := []store.CaseTicketLink{}
	for _, link := range m.links[ticketLinkKey(tenantID, caseID)] {
		out = append(out, link)
	}
	return out, nil
}

func (m *caseTicketMockStore) GetCaseTicketLink(_ context.Context, tenantID, caseID, linkID string) (*store.CaseTicketLink, error) {
	for _, link := range m.links[ticketLinkKey(tenantID, caseID)] {
		if link.LinkID == linkID {
			copied := link
			return &copied, nil
		}
	}
	return nil, pgx.ErrNoRows
}

func (m *caseTicketMockStore) CreateCaseTicketLink(_ context.Context, l *store.CaseTicketLink) (*store.CaseTicketLink, error) {
	key := ticketLinkKey(l.TenantID, l.CaseID)
	for _, existing := range m.links[key] {
		if existing.Provider == l.Provider && existing.ExternalKey == l.ExternalKey {
			return nil, &pgconn.PgError{Code: "23505"}
		}
	}
	m.nextLink++
	now := time.Now().UTC()
	created := *l
	created.LinkID = fmt.Sprintf("link-%d", m.nextLink)
	created.CreatedAt = now
	created.UpdatedAt = now
	m.links[key] = append(m.links[key], created)
	return &created, nil
}

func (m *caseTicketMockStore) UpdateCaseTicketLinkSync(_ context.Context, tenantID, caseID, linkID, status, category, externalURL, syncError string, syncedAt time.Time) (*store.CaseTicketLink, error) {
	key := ticketLinkKey(tenantID, caseID)
	for i := range m.links[key] {
		if m.links[key][i].LinkID == linkID {
			link := &m.links[key][i]
			link.ExternalStatus = status
			link.ExternalStatusCategory = category
			link.ExternalURL = externalURL
			link.LastSyncError = syncError
			link.LastSyncedAt = &syncedAt
			link.UpdatedAt = time.Now().UTC()
			copied := *link
			return &copied, nil
		}
	}
	return nil, pgx.ErrNoRows
}

func (m *caseTicketMockStore) ClaimDueCaseTicketLinks(_ context.Context, olderThan time.Time, limit int) ([]store.CaseTicketLink, error) {
	if limit <= 0 {
		limit = 100
	}
	out := []store.CaseTicketLink{}
	for key := range m.links {
		rows := m.links[key]
		for i := range rows {
			if rows[i].LastSyncedAt == nil || rows[i].LastSyncedAt.Before(olderThan) {
				now := time.Now().UTC()
				rows[i].LastSyncedAt = &now
				rows[i].UpdatedAt = now
				out = append(out, rows[i])
				if len(out) >= limit {
					m.links[key] = rows
					return out, nil
				}
			}
		}
		m.links[key] = rows
	}
	return out, nil
}

func (m *caseTicketMockStore) DeleteCaseTicketLink(_ context.Context, tenantID, caseID, linkID string) (bool, error) {
	key := ticketLinkKey(tenantID, caseID)
	rows := m.links[key]
	for i := range rows {
		if rows[i].LinkID == linkID {
			m.links[key] = append(rows[:i], rows[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func TestCaseTicketLinksCreateLinkSyncAndStatusMapping(t *testing.T) {
	st := newCaseTicketMockStore()
	api := &API{store: st, revoked: newRevocationCache(), itsmClient: &http.Client{Timeout: 5 * time.Second}}
	sc, err := st.CreateSOCCase(context.Background(), &store.SOCCase{
		Title: "Legacy TLS on edge", Summary: "Gateway still serves RSA-1024", Status: "in_progress",
		Priority: "high", Queue: "incident", FindingIDs: []string{}, TenantID: "tenant-a",
		CreatedBy: "alice", UpdatedBy: "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	jiraToken := strings.Join([]string{"jira", "api", "token", "123"}, "-")
	snPassword := strings.Join([]string{"servicenow", "pass", "123"}, "-")

	jiraMode := "ok"
	jiraStatusName := "Done"
	jiraStatusCategory := "done"
	var createdPayload map[string]any
	var createdAuth string
	jira := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/rest/api/3/issue" {
			createdAuth = r.Header.Get("Authorization")
			_ = json.NewDecoder(r.Body).Decode(&createdPayload)
			if jiraMode == "create_error" {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"key": "SEC-42", "self": "http://jira/rest/api/3/issue/10042"})
			return
		}
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/rest/api/3/issue/") {
			if jiraMode == "status_error" {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			key := strings.TrimPrefix(r.URL.Path, "/rest/api/3/issue/")
			name := jiraStatusName
			category := jiraStatusCategory
			if key == "SEC-43" {
				name = "In Progress"
				category = "indeterminate"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"fields": map[string]any{"status": map[string]any{
					"name": name, "statusCategory": map[string]any{"key": category},
				}},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer jira.Close()
	snState := "6"
	var snCreated map[string]any
	snSysID := "0123456789abcdef0123456789abcdef"
	servicenow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/now/table/incident" {
			_ = json.NewDecoder(r.Body).Decode(&snCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"sys_id": snSysID, "number": "INC0012345"}})
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/api/now/table/incident" {
			if r.URL.Query().Get("sysparm_query") != "number=INC0012345" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"result": []map[string]any{{
				"sys_id": snSysID, "number": "INC0012345", "state": snState,
			}}})
			return
		}
		http.NotFound(w, r)
	}))
	defer servicenow.Close()

	st.routes["tenant-a|route-jira"] = &store.NotificationRoute{
		RouteID: "route-jira", TenantID: "tenant-a", Name: "Jira", Channel: "jira", Target: jira.URL,
		Config:  map[string]string{"email": "soc@example.com", "api_token": jiraToken, "project_key": "sec", "issue_type": "Bug"},
		Enabled: true,
	}
	st.routes["tenant-a|route-sn"] = &store.NotificationRoute{
		RouteID: "route-sn", TenantID: "tenant-a", Name: "ServiceNow", Channel: "servicenow", Target: servicenow.URL,
		Config: map[string]string{"username": "svc-janus", "password": snPassword}, Enabled: true,
	}
	st.routes["tenant-b|route-b"] = &store.NotificationRoute{
		RouteID: "route-b", TenantID: "tenant-b", Name: "Other", Channel: "jira", Target: jira.URL,
		Config: map[string]string{"email": "other@example.com", "api_token": jiraToken, "project_key": "OTH"}, Enabled: true,
	}

	// Empty list.
	w := httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodGet, "/api/cases/"+sc.CaseID+"/tickets", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "0" || !strings.Contains(w.Body.String(), "[]") {
		t.Fatalf("empty tickets = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodGet, "/api/cases/missing-case/tickets", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("missing case tickets = %d", w.Code)
	}

	// Validation and role gates.
	for _, tc := range []struct {
		body string
		user string
		role string
		want int
		text string
	}{
		{`not-json`, "op-a", "operator", http.StatusBadRequest, "invalid JSON"},
		{`{"provider":"linear","route_id":"route-jira"}`, "op-a", "operator", http.StatusBadRequest, "provider"},
		{`{"provider":"jira","route_id":""}`, "op-a", "operator", http.StatusBadRequest, "route_id"},
		{`{"provider":"jira","route_id":"route-jira","external_key":"BAD/KEY"}`, "op-a", "operator", http.StatusBadRequest, "external_key"},
		{`{"provider":"jira","route_id":"missing"}`, "op-a", "operator", http.StatusNotFound, "route not found"},
		{`{"provider":"jira","route_id":"route-sn"}`, "op-a", "operator", http.StatusBadRequest, "does not match"},
		{`{"provider":"jira","route_id":"route-b"}`, "op-a", "operator", http.StatusNotFound, "route not found"},
		{`{"provider":"jira","route_id":"route-jira"}`, "viewer", "viewer", http.StatusForbidden, "operator"},
	} {
		w = httptest.NewRecorder()
		api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/"+sc.CaseID+"/tickets", tc.body, tc.user, tc.role, "tenant-a"))
		if w.Code != tc.want || !strings.Contains(w.Body.String(), tc.text) {
			t.Fatalf("ticket POST %s = %d %s, want %d containing %q", tc.body, w.Code, w.Body.String(), tc.want, tc.text)
		}
	}

	// Create Jira ticket from case.
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/"+sc.CaseID+"/tickets", `{"provider":"jira","route_id":"route-jira"}`, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusCreated {
		t.Fatalf("create jira ticket = %d %s", w.Code, w.Body.String())
	}
	var jiraLink store.CaseTicketLink
	if err := json.Unmarshal(w.Body.Bytes(), &jiraLink); err != nil {
		t.Fatal(err)
	}
	if jiraLink.ExternalKey != "SEC-42" || jiraLink.Provider != "jira" || jiraLink.RouteID != "route-jira" ||
		jiraLink.ExternalStatus != "Done" || jiraLink.ExternalStatusCategory != "done" ||
		jiraLink.ExternalURL != jira.URL+"/browse/SEC-42" {
		t.Fatalf("created jira link = %+v", jiraLink)
	}
	if createdAuth == "" || createdPayload["fields"].(map[string]any)["summary"] != "Legacy TLS on edge" {
		t.Fatalf("jira create auth=%q payload=%+v", createdAuth, createdPayload)
	}
	fields := createdPayload["fields"].(map[string]any)
	if fields["project"].(map[string]any)["key"] != "SEC" || fields["issuetype"].(map[string]any)["name"] != "Bug" {
		t.Fatalf("jira create fields = %+v", fields)
	}
	lastAudit := st.audits[len(st.audits)-1]
	if lastAudit.Action != "CASE_TICKET_CREATE" || !strings.Contains(lastAudit.Details, "external_key=SEC-42") || !strings.Contains(lastAudit.Details, "case_id="+sc.CaseID) {
		t.Fatalf("create audit = %+v", lastAudit)
	}

	// Link an existing Jira ticket, then reject duplicates.
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/"+sc.CaseID+"/tickets", `{"provider":"jira","route_id":"route-jira","external_key":"SEC-43"}`, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusCreated {
		t.Fatalf("link jira ticket = %d %s", w.Code, w.Body.String())
	}
	var jiraLinked store.CaseTicketLink
	if err := json.Unmarshal(w.Body.Bytes(), &jiraLinked); err != nil {
		t.Fatal(err)
	}
	if jiraLinked.ExternalKey != "SEC-43" || jiraLinked.ExternalStatus != "In Progress" || jiraLinked.ExternalStatusCategory != "open" {
		t.Fatalf("linked jira = %+v", jiraLinked)
	}
	lastAudit = st.audits[len(st.audits)-1]
	if lastAudit.Action != "CASE_TICKET_LINK" || !strings.Contains(lastAudit.Details, "external_key=SEC-43") {
		t.Fatalf("link audit = %+v", lastAudit)
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/"+sc.CaseID+"/tickets", `{"provider":"jira","route_id":"route-jira","external_key":"SEC-43"}`, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusConflict {
		t.Fatalf("duplicate link = %d %s", w.Code, w.Body.String())
	}
	jiraMode = "status_error"
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/"+sc.CaseID+"/tickets", `{"provider":"jira","route_id":"route-jira","external_key":"SEC-44"}`, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "HTTP 500") {
		t.Fatalf("link fetch error = %d %s", w.Code, w.Body.String())
	}
	jiraMode = "ok"

	// Create ServiceNow incident and attach status from its API.
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/"+sc.CaseID+"/tickets", `{"provider":"servicenow","route_id":"route-sn"}`, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusCreated {
		t.Fatalf("create ServiceNow ticket = %d %s", w.Code, w.Body.String())
	}
	var snLink store.CaseTicketLink
	if err := json.Unmarshal(w.Body.Bytes(), &snLink); err != nil {
		t.Fatal(err)
	}
	if snLink.ExternalKey != "INC0012345" || snLink.ExternalStatus != "Resolved" ||
		snLink.ExternalStatusCategory != "done" || !strings.Contains(snLink.ExternalURL, snSysID) ||
		snCreated["short_description"] != "Legacy TLS on edge" {
		t.Fatalf("created ServiceNow link = %+v created=%+v", snLink, snCreated)
	}
	// Create-ticket upstream error.
	jiraMode = "create_error"
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/"+sc.CaseID+"/tickets", `{"provider":"jira","route_id":"route-jira"}`, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "HTTP 500") {
		t.Fatalf("create ticket error = %d %s", w.Code, w.Body.String())
	}
	jiraMode = "ok"

	// Sync open ticket does not change in-progress case.
	jiraStatusName, jiraStatusCategory = "Reopened", "indeterminate"
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/"+sc.CaseID+"/tickets/"+jiraLink.LinkID+"/sync", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"case_status":"in_progress"`) || !strings.Contains(w.Body.String(), `"case_status_changed":false`) {
		t.Fatalf("sync open jira = %d %s", w.Code, w.Body.String())
	}
	// Resolved ticket resolves the case.
	jiraStatusName, jiraStatusCategory = "Done", "done"
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/"+sc.CaseID+"/tickets/"+jiraLink.LinkID+"/sync", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"case_status":"resolved"`) || !strings.Contains(w.Body.String(), `"case_status_changed":true`) {
		t.Fatalf("sync resolved jira = %d %s", w.Code, w.Body.String())
	}
	if stored, _ := st.GetSOCCase(context.Background(), "tenant-a", sc.CaseID); stored.Status != "resolved" || stored.UpdatedBy != "itsm:jira" {
		t.Fatalf("case after resolve sync = %+v", stored)
	}
	lastAudit = st.audits[len(st.audits)-1]
	if lastAudit.Action != "CASE_TICKET_SYNC" || !strings.Contains(lastAudit.Details, "case_status=in_progress->resolved") {
		t.Fatalf("resolve sync audit = %+v", lastAudit)
	}
	// Reopened ticket returns resolved case to in_progress.
	jiraStatusName, jiraStatusCategory = "In Progress", "indeterminate"
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/"+sc.CaseID+"/tickets/"+jiraLink.LinkID+"/sync", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"case_status":"in_progress"`) || !strings.Contains(w.Body.String(), `"case_status_changed":true`) {
		t.Fatalf("sync reopen jira = %d %s", w.Code, w.Body.String())
	}
	// ServiceNow resolved state resolves case.
	snState = "6"
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/"+sc.CaseID+"/tickets/"+snLink.LinkID+"/sync", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"case_status":"resolved"`) {
		t.Fatalf("sync ServiceNow = %d %s", w.Code, w.Body.String())
	}
	// Sync failure records link error.
	jiraMode = "status_error"
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/"+sc.CaseID+"/tickets/"+jiraLink.LinkID+"/sync", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), `"last_sync_error":"jira returned HTTP 500"`) {
		t.Fatalf("sync error = %d %s", w.Code, w.Body.String())
	}
	jiraMode = "ok"
	// Missing route on sync is rejected.
	delete(st.routes, "tenant-a|route-sn")
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/"+sc.CaseID+"/tickets/"+snLink.LinkID+"/sync", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "missing or incompatible") {
		t.Fatalf("sync missing route = %d %s", w.Code, w.Body.String())
	}

	// Role and method gates for item routes.
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodGet, "/api/cases/"+sc.CaseID+"/tickets/"+jiraLink.LinkID, "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET ticket item = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodGet, "/api/cases/"+sc.CaseID+"/tickets/"+jiraLink.LinkID+"/sync", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET ticket sync = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodDelete, "/api/cases/"+sc.CaseID+"/tickets/"+jiraLink.LinkID, "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer delete ticket = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/"+sc.CaseID+"/tickets/"+jiraLink.LinkID+"/sync", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer sync ticket = %d", w.Code)
	}
	// Unlink lifecycle and isolation.
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodDelete, "/api/cases/"+sc.CaseID+"/tickets/"+jiraLink.LinkID, "", "op-a", "operator", "tenant-b"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant unlink = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodDelete, "/api/cases/"+sc.CaseID+"/tickets/"+jiraLink.LinkID, "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"deleted":true`) {
		t.Fatalf("unlink ticket = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodDelete, "/api/cases/"+sc.CaseID+"/tickets/"+jiraLink.LinkID, "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("second unlink = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodGet, "/api/cases/"+sc.CaseID+"/tickets", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "2" {
		t.Fatalf("remaining tickets = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
}
