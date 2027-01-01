package notify

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/store"
)

func TestSendRouteJiraIssuePayloadAndBasicAuth(t *testing.T) {
	var gotPath, gotAuth, gotContentType string
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotContentType = r.Header.Get("Content-Type")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"key":"SEC-42"}`))
	}))
	defer srv.Close()

	route := store.NotificationRoute{
		RouteID: "route-jira", TenantID: "tenant-a", Name: "jira", Channel: "jira",
		Target: srv.URL + "/", Config: map[string]string{
			"email": "soc@example.com", "api_token": "jira-secret-token",
			"project_key": "SEC", "issue_type": "Bug",
		},
		MinSeverity: 1, DedupMinutes: 60, Enabled: true,
	}
	alert := Alert{
		Title: "RSA-1024 signing key", Severity: 5, Hostname: "edge-1", HostUUID: "host-1",
		Algorithm: "RSA", FindingID: "finding-1", Description: "Legacy key", PolicyRule: "JANUS-RSA",
		TenantID: "tenant-a",
	}
	if err := SendRoute(context.Background(), route, alert, srv.Client(), nil); err != nil {
		t.Fatalf("SendRoute jira: %v", err)
	}
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("soc@example.com:jira-secret-token"))
	if gotPath != "/rest/api/3/issue" || gotAuth != wantAuth || gotContentType != "application/json" {
		t.Fatalf("jira request path=%q auth=%q ct=%q", gotPath, gotAuth, gotContentType)
	}
	fields, _ := body["fields"].(map[string]any)
	project, _ := fields["project"].(map[string]any)
	issueType, _ := fields["issuetype"].(map[string]any)
	if project["key"] != "SEC" || issueType["name"] != "Bug" || fields["summary"] != alert.summary() ||
		!strings.Contains(fields["description"].(string), "Finding: finding-1") {
		t.Fatalf("jira payload = %+v", body)
	}
	if labels, _ := fields["labels"].([]any); len(labels) != 2 || labels[0] != "janus" || labels[1] != "crypto-finding" {
		t.Fatalf("jira labels = %+v", fields["labels"])
	}

	if err := SendRoute(context.Background(), store.NotificationRoute{Channel: "jira", Target: srv.URL}, alert, srv.Client(), nil); err == nil || !strings.Contains(err.Error(), "requires email") {
		t.Fatalf("missing jira config err = %v", err)
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusBadRequest) }))
	defer bad.Close()
	route.Target = bad.URL
	if err := SendRoute(context.Background(), route, alert, bad.Client(), nil); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("bad jira status err = %v", err)
	}
}

func TestSendRouteServiceNowIncidentPayloadAndBasicAuth(t *testing.T) {
	var gotPath, gotAuth string
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"result":{"sys_id":"abc123"}}`))
	}))
	defer srv.Close()

	route := store.NotificationRoute{
		RouteID: "route-sn", TenantID: "tenant-a", Name: "sn", Channel: "servicenow",
		Target: srv.URL, Config: map[string]string{
			"username": "svc-janus", "password": "sn-secret-pass",
			"urgency": "1", "category": "software",
		},
		MinSeverity: 1, DedupMinutes: 60, Enabled: true,
	}
	alert := Alert{
		Title: "Weak TLS listener", Severity: 4, Hostname: "edge-2", HostUUID: "host-2",
		Algorithm: "TLS1.1", FindingID: "finding-2", Description: "TLS 1.1 enabled", PolicyRule: "JANUS-TLS",
		TenantID: "tenant-a",
	}
	if err := SendRoute(context.Background(), route, alert, srv.Client(), nil); err != nil {
		t.Fatalf("SendRoute servicenow: %v", err)
	}
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("svc-janus:sn-secret-pass"))
	if gotPath != "/api/now/table/incident" || gotAuth != wantAuth {
		t.Fatalf("servicenow request path=%q auth=%q", gotPath, gotAuth)
	}
	if body["short_description"] != alert.summary() || body["urgency"] != "1" || body["impact"] != "1" ||
		body["category"] != "software" || !strings.Contains(body["description"].(string), "Finding: finding-2") {
		t.Fatalf("servicenow payload = %+v", body)
	}
	if err := SendRoute(context.Background(), store.NotificationRoute{Channel: "servicenow", Target: srv.URL}, alert, srv.Client(), nil); err == nil || !strings.Contains(err.Error(), "requires username") {
		t.Fatalf("missing servicenow config err = %v", err)
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnauthorized) }))
	defer bad.Close()
	route.Target = bad.URL
	if err := SendRoute(context.Background(), route, alert, bad.Client(), nil); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("bad servicenow status err = %v", err)
	}
}
