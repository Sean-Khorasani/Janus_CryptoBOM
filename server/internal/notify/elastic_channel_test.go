package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/store"
)

func TestSendRouteElasticECSEventAndApiKey(t *testing.T) {
	var gotAuth, gotContentType, gotPath string
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotContentType = r.Header.Get("Content-Type")
		gotPath = r.URL.Path
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"result":"created"}`))
	}))
	defer srv.Close()

	route := store.NotificationRoute{
		RouteID: "route-elastic", TenantID: "tenant-a", Name: "elastic", Channel: "elastic",
		Target: srv.URL + "/_doc", Config: map[string]string{
			"api_key": "elastic-api-key", "dataset": "custom.finding",
		},
		MinSeverity: 1, DedupMinutes: 60, Enabled: true,
	}
	alert := Alert{
		Title: "RSA-1024 signing key", Severity: 5, Hostname: "edge-1", HostUUID: "host-1",
		Algorithm: "RSA", FindingID: "finding-1", Description: "Legacy key", PolicyRule: "JANUS-RSA",
		TenantID: "tenant-a",
	}
	if err := SendRoute(context.Background(), route, alert, srv.Client(), nil); err != nil {
		t.Fatalf("SendRoute elastic: %v", err)
	}
	if gotPath != "/_doc" || gotAuth != "ApiKey elastic-api-key" || gotContentType != "application/json" {
		t.Fatalf("elastic request path=%q auth=%q ct=%q", gotPath, gotAuth, gotContentType)
	}
	event, _ := body["event"].(map[string]any)
	if event["kind"] != "alert" || event["dataset"] != "custom.finding" || event["action"] != "crypto-compliance-finding" ||
		body["@timestamp"] == "" || body["message"] != alert.summary() {
		t.Fatalf("elastic payload = %+v", body)
	}
	rule, _ := body["rule"].(map[string]any)
	host, _ := body["host"].(map[string]any)
	janus, _ := body["janus"].(map[string]any)
	if rule["id"] != "JANUS-RSA" || host["hostname"] != "edge-1" || host["id"] != "host-1" ||
		janus["finding_id"] != "finding-1" || janus["severity_tag"] != "critical" || janus["algorithm"] != "RSA" {
		t.Fatalf("elastic nested fields rule=%+v host=%+v janus=%+v", rule, host, janus)
	}

	// API key is optional and default dataset is used.
	noAuth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Fatalf("unexpected auth header: %q", r.Header.Get("Authorization"))
		}
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		w.WriteHeader(http.StatusOK)
	}))
	defer noAuth.Close()
	route.Target = noAuth.URL
	route.Config = map[string]string{}
	if err := SendRoute(context.Background(), route, alert, noAuth.Client(), nil); err != nil {
		t.Fatalf("SendRoute elastic no auth: %v", err)
	}
	if event, _ := body["event"].(map[string]any); event["dataset"] != "janus.finding" {
		t.Fatalf("default dataset = %+v", body["event"])
	}
	if err := SendRoute(context.Background(), store.NotificationRoute{Channel: "elastic"}, alert, noAuth.Client(), nil); err == nil || !strings.Contains(err.Error(), "no URL target") {
		t.Fatalf("missing target err = %v", err)
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusBadRequest) }))
	defer bad.Close()
	route.Target = bad.URL
	if err := SendRoute(context.Background(), route, alert, bad.Client(), nil); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("bad elastic status err = %v", err)
	}
}
