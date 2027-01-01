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

	"github.com/janus-cbom/janus/server/internal/notify"
	"github.com/janus-cbom/janus/server/internal/store"
)

type caseCollabMockStore struct {
	*socCaseMockStore
	comments   map[string][]store.CaseComment
	watchers   map[string][]store.CaseWatcher
	routes     []store.NotificationRoute
	deliveries []store.NotificationDelivery
	seq        int
}

func newCaseCollabMockStore() *caseCollabMockStore {
	return &caseCollabMockStore{
		socCaseMockStore: newSOCCaseMockStore(),
		comments:         map[string][]store.CaseComment{},
		watchers:         map[string][]store.CaseWatcher{},
	}
}

func (m *caseCollabMockStore) ListCaseComments(_ context.Context, tenantID, caseID string) ([]store.CaseComment, error) {
	key := tenantID + "|" + caseID
	return append([]store.CaseComment(nil), m.comments[key]...), nil
}

func (m *caseCollabMockStore) CreateCaseComment(_ context.Context, c *store.CaseComment) (*store.CaseComment, error) {
	m.seq++
	saved := *c
	if saved.CommentID == "" {
		saved.CommentID = fmt.Sprintf("comment-%d", m.seq)
	}
	if saved.Mentions == nil {
		saved.Mentions = []string{}
	}
	saved.Mentions = append([]string(nil), saved.Mentions...)
	saved.CreatedAt = time.Now().UTC()
	key := saved.TenantID + "|" + saved.CaseID
	m.comments[key] = append(m.comments[key], saved)
	copied := saved
	return &copied, nil
}

func (m *caseCollabMockStore) ListCaseWatchers(_ context.Context, tenantID, caseID string) ([]store.CaseWatcher, error) {
	key := tenantID + "|" + caseID
	return append([]store.CaseWatcher(nil), m.watchers[key]...), nil
}

func (m *caseCollabMockStore) AddCaseWatcher(_ context.Context, w *store.CaseWatcher) (bool, error) {
	key := w.TenantID + "|" + w.CaseID
	for _, existing := range m.watchers[key] {
		if existing.Username == w.Username {
			return false, nil
		}
	}
	saved := *w
	saved.CreatedAt = time.Now().UTC()
	m.watchers[key] = append(m.watchers[key], saved)
	return true, nil
}

func (m *caseCollabMockStore) RemoveCaseWatcher(_ context.Context, tenantID, caseID, username string) (bool, error) {
	key := tenantID + "|" + caseID
	rows := m.watchers[key]
	for i := range rows {
		if rows[i].Username == username {
			m.watchers[key] = append(rows[:i], rows[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (m *caseCollabMockStore) ListNotificationRoutes(_ context.Context, tenantID string) ([]store.NotificationRoute, error) {
	var out []store.NotificationRoute
	for _, route := range m.routes {
		if route.TenantID == tenantID {
			out = append(out, route)
		}
	}
	return out, nil
}

func (m *caseCollabMockStore) GetNotificationRoute(_ context.Context, tenantID, routeID string) (*store.NotificationRoute, error) {
	for _, route := range m.routes {
		if route.TenantID == tenantID && route.RouteID == routeID {
			copied := route
			return &copied, nil
		}
	}
	return nil, fmt.Errorf("notification route not found")
}

func (m *caseCollabMockStore) InsertNotificationDelivery(_ context.Context, d *store.NotificationDelivery) error {
	if d.DeliveryID == "" {
		d.DeliveryID = fmt.Sprintf("delivery-%d", len(m.deliveries)+1)
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = time.Now().UTC()
	}
	m.deliveries = append(m.deliveries, *d)
	return nil
}

func (m *caseCollabMockStore) RecordNotificationDeliveryAttempt(_ context.Context, deliveryID, status, lastError string, nextAttemptAt *time.Time, delivered bool) error {
	for i := range m.deliveries {
		if m.deliveries[i].DeliveryID != deliveryID {
			continue
		}
		m.deliveries[i].Status = status
		m.deliveries[i].Attempts++
		m.deliveries[i].LastError = lastError
		m.deliveries[i].NextAttemptAt = nextAttemptAt
		if delivered {
			now := time.Now().UTC()
			m.deliveries[i].DeliveredAt = &now
		}
		return nil
	}
	return fmt.Errorf("delivery not found")
}

func (m *caseCollabMockStore) RecentNotificationDelivery(_ context.Context, _, _ string, _ time.Time) (bool, error) {
	return false, nil
}

func (m *caseCollabMockStore) ListDueNotificationDeliveries(_ context.Context, _ int) ([]store.NotificationDelivery, error) {
	return nil, nil
}

func TestCaseCommentsMentionsWatchersAndNotifications(t *testing.T) {
	st := newCaseCollabMockStore()
	st.cases["tenant-a"] = []store.SOCCase{
		{CaseID: "case-a", TenantID: "tenant-a", Title: "Rotate cert", Status: "in_progress", Priority: "high", Queue: "incident", FindingIDs: []string{}, CreatedBy: "alice"},
	}
	st.cases["tenant-b"] = []store.SOCCase{
		{CaseID: "case-b", TenantID: "tenant-b", Title: "Other", Status: "new", Priority: "low", Queue: "triage", FindingIDs: []string{}, CreatedBy: "bob"},
	}
	st.routes = []store.NotificationRoute{
		{RouteID: "route-a", TenantID: "tenant-a", Name: "email-a", Channel: "email", Enabled: true, MinSeverity: 0},
	}
	api := &API{store: st, revoked: newRevocationCache()}

	// Comments list defaults to empty array; tenant isolation yields 404s.
	w := httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodGet, "/api/cases/case-a/comments", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "0" || strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("GET empty comments = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	for _, tc := range []struct {
		method, path, tenant string
		want                 int
	}{
		{http.MethodGet, "/api/cases/case-b/comments", "tenant-a", http.StatusNotFound},
		{http.MethodGet, "/api/cases/missing/comments", "tenant-a", http.StatusNotFound},
		{http.MethodGet, "/api/cases/case-b/watchers", "tenant-a", http.StatusNotFound},
		{http.MethodPost, "/api/cases/case-b/watchers", "tenant-a", http.StatusNotFound},
		{http.MethodGet, "/api/cases/case-a/comments", "tenant-b", http.StatusNotFound},
		{http.MethodPut, "/api/cases/case-a/comments", "tenant-a", http.StatusMethodNotAllowed},
		{http.MethodPut, "/api/cases/case-a/watchers", "tenant-a", http.StatusMethodNotAllowed},
	} {
		w = httptest.NewRecorder()
		api.socCaseItem(w, iamCtxRequest(tc.method, tc.path, "{}", "op", "operator", tc.tenant))
		if w.Code != tc.want {
			t.Fatalf("%s %s tenant=%s = %d %s, want %d", tc.method, tc.path, tc.tenant, w.Code, w.Body.String(), tc.want)
		}
	}

	// Comment validation, role gates and mention limit.
	for _, tc := range []struct {
		body, role string
		want       int
	}{
		{"not-json", "operator", http.StatusBadRequest},
		{`{"body":"   "}`, "operator", http.StatusBadRequest},
		{`{"body":"bad\u0001note"}`, "operator", http.StatusBadRequest},
		{`{"body":"hi @alice"}`, "viewer", http.StatusForbidden},
	} {
		w = httptest.NewRecorder()
		api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-a/comments", tc.body, "op", tc.role, "tenant-a"))
		if w.Code != tc.want {
			t.Fatalf("POST comment body=%q role=%s = %d %s, want %d", tc.body, tc.role, w.Code, w.Body.String(), tc.want)
		}
	}
	tooMany := strings.Builder{}
	for i := 1; i <= maxCaseMentions+1; i++ {
		tooMany.WriteString(fmt.Sprintf("@user%d ", i))
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-a/comments", fmt.Sprintf(`{"body":%q}`, tooMany.String()), "op", "operator", "tenant-a"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "at most 20 users") {
		t.Fatalf("too many mentions = %d %s", w.Code, w.Body.String())
	}

	// Watcher add/list/default-self/remove/validation.
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodGet, "/api/cases/case-a/watchers", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "0" || strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("GET empty watchers = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-a/watchers", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer POST watcher = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-a/watchers", `{"username":"bad name"}`, "op", "operator", "tenant-a"))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid watcher username = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-a/watchers", "not-json", "op", "operator", "tenant-a"))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid watcher JSON = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-a/watchers", "", "op", "operator", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"username":"op"`) || !strings.Contains(w.Body.String(), `"added":true`) {
		t.Fatalf("default self watcher = %d %s", w.Code, w.Body.String())
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CASE_WATCH_ADD" || !strings.Contains(last.Details, "username=op added=true") {
		t.Fatalf("watch add audit = %+v", last)
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-a/watchers", `{"username":"dana"}`, "op", "operator", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"added":true`) {
		t.Fatalf("dana watcher = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-a/watchers", `{"username":"dana"}`, "op", "operator", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"added":false`) {
		t.Fatalf("duplicate watcher = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodGet, "/api/cases/case-a/watchers", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "2" || !strings.Contains(w.Body.String(), `"dana"`) || !strings.Contains(w.Body.String(), `"op"`) {
		t.Fatalf("GET watchers = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	// Cross-tenant watcher removal cannot touch tenant-a.
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodDelete, "/api/cases/case-b/watchers?username=dana", "", "admin", "admin", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant delete watcher = %d %s", w.Code, w.Body.String())
	}

	// Comment with duplicate mentions, self mention, email-like text and notifications.
	commentBody := "@bob please review @Bob and @carol. Contact ops@example.com or @op"
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodPost, "/api/cases/case-a/comments", fmt.Sprintf(`{"body":%q}`, commentBody), "op", "operator", "tenant-a"))
	if w.Code != http.StatusCreated {
		t.Fatalf("POST comment = %d %s", w.Code, w.Body.String())
	}
	var comment store.CaseComment
	if err := json.Unmarshal(w.Body.Bytes(), &comment); err != nil {
		t.Fatal(err)
	}
	if comment.CommentID == "" || comment.Actor != "op" || comment.CaseID != "case-a" ||
		len(comment.Mentions) != 3 || comment.Mentions[0] != "bob" || comment.Mentions[1] != "carol" || comment.Mentions[2] != "op" {
		t.Fatalf("comment response = %+v", comment)
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CASE_COMMENT_ADD" ||
		!strings.Contains(last.Details, "mentions=3") || !strings.Contains(last.Details, "comment_id="+comment.CommentID) {
		t.Fatalf("comment audit = %+v", last)
	}
	// Recipients: watcher dana (watch), bob/carol (mention), actor op excluded as watcher/self-mention.
	if len(st.deliveries) != 3 {
		t.Fatalf("notifications = %d, want 3: %+v", len(st.deliveries), st.deliveries)
	}
	wantRules := map[string]string{
		"case-comment:case-a:" + comment.CommentID + ":bob":   "CASE-MENTION",
		"case-comment:case-a:" + comment.CommentID + ":carol": "CASE-MENTION",
		"case-comment:case-a:" + comment.CommentID + ":dana":  "CASE-WATCH",
	}
	for _, delivery := range st.deliveries {
		var alert notify.Alert
		if err := json.Unmarshal(delivery.Payload, &alert); err != nil {
			t.Fatalf("delivery payload: %v", err)
		}
		rule, ok := wantRules[delivery.FindingID]
		if !ok || alert.PolicyRule != rule {
			t.Fatalf("unexpected delivery finding=%s rule=%s", delivery.FindingID, alert.PolicyRule)
		}
		if alert.Severity != 4 || alert.HostUUID != "case:case-a" || alert.Algorithm != "SOC-CASE" {
			t.Fatalf("unexpected alert = %+v", alert)
		}
	}
	if strings.Contains(fmt.Sprint(st.deliveries), ":op") {
		t.Fatalf("self watcher/mention should not be notified: %+v", st.deliveries)
	}

	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodGet, "/api/cases/case-a/comments", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "1" || !strings.Contains(w.Body.String(), `"mentions":["bob","carol","op"]`) {
		t.Fatalf("GET comments = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}

	// Watcher removal: explicit dana then default-self op; repeats 404.
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodDelete, "/api/cases/case-a/watchers?username=dana", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer DELETE watcher = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodDelete, "/api/cases/case-a/watchers?username=dana", "", "op", "operator", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"watching":false`) {
		t.Fatalf("DELETE watcher = %d %s", w.Code, w.Body.String())
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CASE_WATCH_REMOVE" || !strings.Contains(last.Details, "username=dana") {
		t.Fatalf("watch remove audit = %+v", last)
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodDelete, "/api/cases/case-a/watchers?username=dana", "", "op", "operator", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("repeat DELETE watcher = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.socCaseItem(w, iamCtxRequest(http.MethodDelete, "/api/cases/case-a/watchers", "", "op", "operator", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"username":"op"`) {
		t.Fatalf("default self unwatch = %d %s", w.Code, w.Body.String())
	}
}
