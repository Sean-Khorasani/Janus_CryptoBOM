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

func TestSendRouteSplunkHECPayloadAndAuth(t *testing.T) {
	var gotAuth, gotPath, gotContentType string
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotContentType = r.Header.Get("Content-Type")
		gotPath = r.URL.Path
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"text":"Success","code":0}`))
	}))
	defer srv.Close()

	route := store.NotificationRoute{
		RouteID: "route-splunk", TenantID: "tenant-a", Name: "splunk", Channel: "splunk_hec",
		Target: srv.URL + "/services/collector/event",
		Config: map[string]string{
			"token": "hec-secret-token", "index": "security", "source": "janus-prod",
			"sourcetype": "janus:crypto:finding",
		},
		MinSeverity: 1, DedupMinutes: 60, Enabled: true,
	}
	alert := Alert{
		Title: "RSA-1024 signing key", Severity: 5, Hostname: "edge-1", HostUUID: "host-1",
		Algorithm: "RSA", FindingID: "finding-1", Description: "Legacy key", PolicyRule: "JANUS-RSA",
		TenantID: "tenant-a",
	}
	if err := SendRoute(context.Background(), route, alert, srv.Client(), nil); err != nil {
		t.Fatalf("SendRoute splunk_hec: %v", err)
	}
	if gotAuth != "Splunk hec-secret-token" || gotPath != "/services/collector/event" || gotContentType != "application/json" {
		t.Fatalf("request auth=%q path=%q ct=%q", gotAuth, gotPath, gotContentType)
	}
	if body["index"] != "security" || body["source"] != "janus-prod" || body["sourcetype"] != "janus:crypto:finding" || body["host"] != "edge-1" {
		t.Fatalf("HEC envelope = %+v", body)
	}
	event, _ := body["event"].(map[string]any)
	if event["finding_id"] != "finding-1" || event["title"] != "RSA-1024 signing key" || event["severity"] != float64(5) ||
		event["policy_rule"] != "JANUS-RSA" || event["dedup_key"] != "janus-finding-1" {
		t.Fatalf("HEC event = %+v", event)
	}

	// Missing token/target and non-2xx statuses fail.
	if err := SendRoute(context.Background(), store.NotificationRoute{Channel: "splunk_hec", Target: srv.URL}, alert, srv.Client(), nil); err == nil || !strings.Contains(err.Error(), "no HEC token") {
		t.Fatalf("missing token err = %v", err)
	}
	if err := SendRoute(context.Background(), store.NotificationRoute{Channel: "splunk_hec", Config: map[string]string{"token": "x"}}, alert, srv.Client(), nil); err == nil || !strings.Contains(err.Error(), "no HEC URL") {
		t.Fatalf("missing target err = %v", err)
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer bad.Close()
	route.Target = bad.URL
	if err := SendRoute(context.Background(), route, alert, bad.Client(), nil); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("bad status err = %v", err)
	}
}
