package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

func TestSendRouteSentinelSharedKeyEvent(t *testing.T) {
	keyBytes := []byte("0123456789abcdef0123456789abcdef")
	sharedKey := base64.StdEncoding.EncodeToString(keyBytes)
	var gotAuth, gotLogType, gotDate, gotTimeField, gotPath string
	var rawBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotLogType = r.Header.Get("Log-Type")
		gotDate = r.Header.Get("x-ms-date")
		gotTimeField = r.Header.Get("time-generated-field")
		gotPath = r.URL.RequestURI()
		rawBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	route := store.NotificationRoute{
		RouteID: "route-sentinel", TenantID: "tenant-a", Name: "sentinel", Channel: "sentinel",
		Target: srv.URL + "/api/logs?api-version=2016-04-01",
		Config: map[string]string{"workspace_id": "ws-1", "shared_key": sharedKey, "log_type": "JanusCryptoFindings"},
	}
	alert := Alert{
		Title: "RSA-1024 signing key", Severity: 5, Hostname: "edge-1", HostUUID: "host-1",
		Algorithm: "RSA", FindingID: "finding-1", Description: "Legacy key", PolicyRule: "JANUS-RSA",
		TenantID: "tenant-a",
	}
	if err := SendRoute(context.Background(), route, alert, srv.Client(), nil); err != nil {
		t.Fatalf("SendRoute sentinel: %v", err)
	}
	if gotPath != "/api/logs?api-version=2016-04-01" || gotLogType != "JanusCryptoFindings" || gotTimeField != "TimeGenerated" {
		t.Fatalf("sentinel request path=%q logtype=%q timefield=%q", gotPath, gotLogType, gotTimeField)
	}
	if _, err := time.Parse(http.TimeFormat, gotDate); err != nil {
		t.Fatalf("sentinel x-ms-date %q invalid: %v", gotDate, err)
	}
	// Verify the SharedKey HMAC-SHA256 signature over the canonical string-to-sign.
	stringToSign := "POST\n" + strconv.Itoa(len(rawBody)) + "\napplication/json\nx-ms-date:" + gotDate + "\n/api/logs"
	mac := hmac.New(sha256.New, keyBytes)
	mac.Write([]byte(stringToSign))
	wantAuth := "SharedKey ws-1:" + base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if gotAuth != wantAuth {
		t.Fatalf("sentinel auth = %q, want %q", gotAuth, wantAuth)
	}
	var records []map[string]any
	if err := json.Unmarshal(rawBody, &records); err != nil || len(records) != 1 {
		t.Fatalf("sentinel body = %s err=%v", rawBody, err)
	}
	rec := records[0]
	if rec["FindingId"] != "finding-1" || rec["SeverityTag"] != "critical" || rec["Hostname"] != "edge-1" ||
		rec["Algorithm"] != "RSA" || rec["PolicyRule"] != "JANUS-RSA" || rec["TenantId"] != "tenant-a" ||
		rec["TimeGenerated"] == "" || rec["DedupKey"] == "" {
		t.Fatalf("sentinel record = %+v", rec)
	}

	// Default log type when omitted.
	route.Config = map[string]string{"workspace_id": "ws-1", "shared_key": sharedKey}
	if err := SendRoute(context.Background(), route, alert, srv.Client(), nil); err != nil {
		t.Fatalf("SendRoute sentinel default log type: %v", err)
	}
	if gotLogType != "JanusFindings" {
		t.Fatalf("default log type = %q", gotLogType)
	}

	// Bad base64 key and non-2xx status fail.
	route.Config = map[string]string{"workspace_id": "ws-1", "shared_key": "not-base64!"}
	if err := SendRoute(context.Background(), route, alert, srv.Client(), nil); err == nil || !strings.Contains(err.Error(), "base64") {
		t.Fatalf("bad sentinel key err = %v", err)
	}
	fail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer fail.Close()
	route.Target = fail.URL
	route.Config = map[string]string{"workspace_id": "ws-1", "shared_key": sharedKey}
	if err := SendRoute(context.Background(), route, alert, fail.Client(), nil); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("sentinel 403 err = %v", err)
	}
	if err := SendRoute(context.Background(), store.NotificationRoute{Channel: "sentinel"}, alert, srv.Client(), nil); err == nil || !strings.Contains(err.Error(), "no workspace URL target") {
		t.Fatalf("sentinel missing target err = %v", err)
	}
}

func TestSendRouteQRadarOffense(t *testing.T) {
	var gotPath, gotSEC, gotContentType string
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotSEC = r.Header.Get("SEC")
		gotContentType = r.Header.Get("Content-Type")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":42}`))
	}))
	defer srv.Close()

	route := store.NotificationRoute{
		RouteID: "route-qradar", TenantID: "tenant-a", Name: "qradar", Channel: "qradar",
		Target: srv.URL + "/", Config: map[string]string{"sec_token": "qr-sec-token"},
	}
	alert := Alert{
		Title: "RSA-1024 signing key", Severity: 5, Hostname: "edge-1", HostUUID: "host-1",
		Algorithm: "RSA", FindingID: "finding-1", Description: "Legacy key", PolicyRule: "JANUS-RSA",
		TenantID: "tenant-a",
	}
	if err := SendRoute(context.Background(), route, alert, srv.Client(), nil); err != nil {
		t.Fatalf("SendRoute qradar: %v", err)
	}
	if gotPath != "/api/siem/offenses" || gotSEC != "qr-sec-token" || gotContentType != "application/json" {
		t.Fatalf("qradar request path=%q sec=%q ct=%q", gotPath, gotSEC, gotContentType)
	}
	if body["severity"] != float64(10) || body["magnitude"] != float64(10) || body["credibility"] != float64(10) ||
		body["relevance"] != float64(10) || body["source"] != "edge-1" || body["event_count"] != float64(1) ||
		body["description"] != alert.summary() {
		t.Fatalf("qradar payload = %+v", body)
	}
	// Lower severity scales down to 2..8 and falls back to host UUID.
	alert.Severity = 1
	alert.Hostname = ""
	alert.HostUUID = ""
	if err := SendRoute(context.Background(), route, alert, srv.Client(), nil); err != nil {
		t.Fatalf("SendRoute qradar low severity: %v", err)
	}
	if body["severity"] != float64(2) || body["source"] != "janus" {
		t.Fatalf("qradar low-severity payload = %+v", body)
	}
	route.Config = map[string]string{}
	if err := SendRoute(context.Background(), route, alert, srv.Client(), nil); err == nil || !strings.Contains(err.Error(), "SEC token") {
		t.Fatalf("qradar missing token err = %v", err)
	}
	if err := SendRoute(context.Background(), store.NotificationRoute{Channel: "qradar"}, alert, srv.Client(), nil); err == nil || !strings.Contains(err.Error(), "no console URL target") {
		t.Fatalf("qradar missing target err = %v", err)
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnauthorized) }))
	defer bad.Close()
	route.Target = bad.URL
	route.Config = map[string]string{"sec_token": "qr-sec-token"}
	if err := SendRoute(context.Background(), route, alert, bad.Client(), nil); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("qradar 401 err = %v", err)
	}
}
