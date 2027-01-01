package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/store"
)

func TestNotificationRouteJiraAndServiceNowValidationMasking(t *testing.T) {
	jira := &store.NotificationRoute{
		Name: "Jira", Channel: "jira", Target: "https://acme.atlassian.net",
		Config: map[string]string{
			"email": "soc@example.com", "api_token": "jira-secret-token",
			"project_key": "sec", "issue_type": "Task",
		},
		MinSeverity: 1, DedupMinutes: 60,
	}
	if err := validateNotificationRoute(jira); err != nil {
		t.Fatalf("valid jira route: %v", err)
	}
	if jira.Config["project_key"] != "SEC" {
		t.Fatalf("project_key normalization = %q", jira.Config["project_key"])
	}
	for _, tc := range []struct {
		name string
		mod  func(*store.NotificationRoute)
		want string
	}{
		{"missing email", func(r *store.NotificationRoute) { delete(r.Config, "email") }, "requires config email"},
		{"bad email", func(r *store.NotificationRoute) { r.Config["email"] = "not-an-email" }, "requires config email"},
		{"missing token", func(r *store.NotificationRoute) { delete(r.Config, "api_token") }, "requires config api_token"},
		{"bad project", func(r *store.NotificationRoute) { r.Config["project_key"] = "1BAD" }, "project_key must be"},
		{"unordered key", func(r *store.NotificationRoute) { r.Config["password"] = "x" }, "unsupported config key"},
	} {
		candidate := &store.NotificationRoute{
			Name: "Jira", Channel: "jira", Target: "https://acme.atlassian.net",
			Config: map[string]string{
				"email": "soc@example.com", "api_token": "jira-secret-token", "project_key": "SEC",
			},
			MinSeverity: 1, DedupMinutes: 60,
		}
		tc.mod(candidate)
		if err := validateNotificationRoute(candidate); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s validation err = %v, want %q", tc.name, err, tc.want)
		}
	}
	sn := &store.NotificationRoute{
		Name: "ServiceNow", Channel: "servicenow", Target: "https://acme.service-now.com",
		Config: map[string]string{
			"username": "svc-janus", "password": "sn-secret-pass", "urgency": "1", "category": "security",
		},
		MinSeverity: 1, DedupMinutes: 60,
	}
	if err := validateNotificationRoute(sn); err != nil {
		t.Fatalf("valid servicenow route: %v", err)
	}
	for _, tc := range []struct {
		name string
		mod  func(*store.NotificationRoute)
		want string
	}{
		{"missing username", func(r *store.NotificationRoute) { delete(r.Config, "username") }, "requires config username"},
		{"missing password", func(r *store.NotificationRoute) { delete(r.Config, "password") }, "requires config password"},
		{"bad urgency", func(r *store.NotificationRoute) { r.Config["urgency"] = "9" }, "urgency must be 1, 2 or 3"},
		{"unsupported key", func(r *store.NotificationRoute) { r.Config["token"] = "x" }, "unsupported config key"},
	} {
		candidate := &store.NotificationRoute{
			Name: "ServiceNow", Channel: "servicenow", Target: "https://acme.service-now.com",
			Config:      map[string]string{"username": "svc-janus", "password": "sn-secret-pass"},
			MinSeverity: 1, DedupMinutes: 60,
		}
		tc.mod(candidate)
		if err := validateNotificationRoute(candidate); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s validation err = %v, want %q", tc.name, err, tc.want)
		}
	}

	jiraMasked := maskNotificationRoute(*jira)
	if jiraMasked.Target == jira.Target || jiraMasked.Config["api_token"] == jira.Config["api_token"] || jiraMasked.Config["project_key"] != "SEC" || jiraMasked.Config["email"] != "soc@example.com" {
		t.Fatalf("jira masked = %+v", jiraMasked)
	}
	snMasked := maskNotificationRoute(*sn)
	if snMasked.Target == sn.Target || snMasked.Config["password"] == sn.Config["password"] || snMasked.Config["username"] != "svc-janus" {
		t.Fatalf("servicenow masked = %+v", snMasked)
	}
	updated := *sn
	updated.Config = map[string]string{"username": "svc-janus", "password": maskedSecret, "urgency": "2"}
	mergeMaskedRouteSecrets(sn, &updated)
	if updated.Config["password"] != "sn-secret-pass" || updated.Config["urgency"] != "2" {
		t.Fatalf("servicenow merged config = %+v", updated.Config)
	}
}

func TestNotificationsCreateJiraAndServiceNowMaskSecrets(t *testing.T) {
	st := newNotificationMockStore()
	api := &API{store: st, revoked: newRevocationCache()}
	jiraBody := `{"name":"SOC Jira","channel":"jira","target":"https://acme.atlassian.net","config":{"email":"soc@example.com","api_token":"jira-secret-token","project_key":"sec"},"min_severity":4,"dedup_minutes":30,"enabled":true}`
	rec := httptest.NewRecorder()
	api.notificationsDispatch(rec, iamCtxRequest(http.MethodPost, "/api/notifications/routes", jiraBody, "op-a", "operator", "acme"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create jira route = %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "jira-secret-token") || strings.Contains(rec.Body.String(), "acme.atlassian.net") {
		t.Fatalf("jira create leaked secrets: %s", rec.Body.String())
	}
	snBody := `{"name":"SOC ServiceNow","channel":"servicenow","target":"https://acme.service-now.com","config":{"username":"svc-janus","password":"sn-secret-pass","urgency":"1"},"min_severity":4,"dedup_minutes":30,"enabled":true}`
	rec = httptest.NewRecorder()
	api.notificationsDispatch(rec, iamCtxRequest(http.MethodPost, "/api/notifications/routes", snBody, "op-a", "operator", "acme"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create servicenow route = %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "sn-secret-pass") || strings.Contains(rec.Body.String(), "acme.service-now.com") {
		t.Fatalf("servicenow create leaked secrets: %s", rec.Body.String())
	}
	for _, route := range st.routes {
		if route.Channel == "jira" && (route.Config["api_token"] != "jira-secret-token" || route.Config["project_key"] != "SEC") {
			t.Fatalf("stored jira route = %+v", route)
		}
		if route.Channel == "servicenow" && route.Config["password"] != "sn-secret-pass" {
			t.Fatalf("stored servicenow route = %+v", route)
		}
	}
}
