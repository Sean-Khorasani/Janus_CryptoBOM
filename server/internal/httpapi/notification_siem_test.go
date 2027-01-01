package httpapi

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/store"
)

func TestNotificationRouteSentinelAndQRadarValidationMasking(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	sentinel := &store.NotificationRoute{
		Name: "Sentinel", Channel: "sentinel", Target: "https://ws.ods.opinsights.azure.com/api/logs?api-version=2016-04-01",
		Config:      map[string]string{"workspace_id": "ws-1", "shared_key": key, "log_type": "JanusFindings"},
		MinSeverity: 1, DedupMinutes: 60,
	}
	if err := validateNotificationRoute(sentinel); err != nil {
		t.Fatalf("valid sentinel route: %v", err)
	}
	for _, tc := range []struct {
		name string
		mod  func(*store.NotificationRoute)
		want string
	}{
		{"missing workspace", func(r *store.NotificationRoute) { r.Config["workspace_id"] = "" }, "workspace_id"},
		{"missing shared key", func(r *store.NotificationRoute) { r.Config["shared_key"] = "" }, "shared_key"},
		{"bad base64", func(r *store.NotificationRoute) { r.Config["shared_key"] = "not base64!" }, "base64"},
		{"bad log type", func(r *store.NotificationRoute) { r.Config["log_type"] = "bad-type" }, "log_type"},
		{"long log type", func(r *store.NotificationRoute) { r.Config["log_type"] = strings.Repeat("a", 101) }, "log_type"},
		{"unsupported key", func(r *store.NotificationRoute) { r.Config["password"] = "x" }, "unsupported config key"},
	} {
		candidate := &store.NotificationRoute{
			Name: "Sentinel", Channel: "sentinel", Target: "https://ws.ods.opinsights.azure.com/api/logs?api-version=2016-04-01",
			Config:      map[string]string{"workspace_id": "ws-1", "shared_key": key},
			MinSeverity: 1, DedupMinutes: 60,
		}
		tc.mod(candidate)
		if err := validateNotificationRoute(candidate); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("sentinel %s err = %v, want %q", tc.name, err, tc.want)
		}
	}
	masked := maskNotificationRoute(*sentinel)
	if masked.Target == sentinel.Target || masked.Config["shared_key"] == key ||
		masked.Config["workspace_id"] != "ws-1" || masked.Config["log_type"] != "JanusFindings" {
		t.Fatalf("sentinel masked = %+v", masked)
	}
	merged := *sentinel
	merged.Config = map[string]string{"workspace_id": "ws-1", "shared_key": masked.Config["shared_key"], "log_type": "OtherLogs"}
	mergeMaskedRouteSecrets(sentinel, &merged)
	if merged.Config["shared_key"] != key || merged.Config["log_type"] != "OtherLogs" {
		t.Fatalf("sentinel merged config = %+v", merged.Config)
	}

	qradar := &store.NotificationRoute{
		Name: "QRadar", Channel: "qradar", Target: "https://qradar.example",
		Config:      map[string]string{"sec_token": "qr-sec-token"},
		MinSeverity: 1, DedupMinutes: 60,
	}
	if err := validateNotificationRoute(qradar); err != nil {
		t.Fatalf("valid qradar route: %v", err)
	}
	missing := *qradar
	missing.Config = map[string]string{}
	if err := validateNotificationRoute(&missing); err == nil || !strings.Contains(err.Error(), "sec_token") {
		t.Fatalf("qradar missing token err = %v", err)
	}
	qmasked := maskNotificationRoute(*qradar)
	if qmasked.Target == qradar.Target || qmasked.Config["sec_token"] == "qr-sec-token" {
		t.Fatalf("qradar masked = %+v", qmasked)
	}
	qmerged := *qradar
	qmerged.Config = map[string]string{"sec_token": qmasked.Config["sec_token"]}
	mergeMaskedRouteSecrets(qradar, &qmerged)
	if qmerged.Config["sec_token"] != "qr-sec-token" {
		t.Fatalf("qradar merged config = %+v", qmerged.Config)
	}

	st := newNotificationMockStore()
	api := &API{store: st, revoked: newRevocationCache()}
	body := `{"name":"Sentinel","channel":"sentinel","target":"https://ws.ods.opinsights.azure.com/api/logs?api-version=2016-04-01","config":{"workspace_id":"ws-1","shared_key":"` + key + `","log_type":"JanusFindings"},"min_severity":4,"dedup_minutes":30,"enabled":true}`
	rec := httptest.NewRecorder()
	api.notificationsDispatch(rec, iamCtxRequest(http.MethodPost, "/api/notifications/routes", body, "op-a", "operator", "acme"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create sentinel route = %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), key) || strings.Contains(rec.Body.String(), "ws.ods.opinsights.azure.com") {
		t.Fatalf("sentinel create leaked secret/target: %s", rec.Body.String())
	}
	body = `{"name":"QRadar","channel":"qradar","target":"https://qradar.example","config":{"sec_token":"qr-sec-token"},"min_severity":5,"dedup_minutes":60,"enabled":true}`
	rec = httptest.NewRecorder()
	api.notificationsDispatch(rec, iamCtxRequest(http.MethodPost, "/api/notifications/routes", body, "op-a", "operator", "acme"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create qradar route = %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "qr-sec-token") || strings.Contains(rec.Body.String(), "qradar.example") {
		t.Fatalf("qradar create leaked secret/target: %s", rec.Body.String())
	}
	foundSentinel, foundQRadar := false, false
	for _, saved := range st.routes {
		if saved.Channel == "sentinel" && saved.Config["workspace_id"] == "ws-1" && saved.Config["shared_key"] == key && saved.Config["log_type"] == "JanusFindings" {
			foundSentinel = true
		}
		if saved.Channel == "qradar" && saved.Config["sec_token"] == "qr-sec-token" && saved.Target == "https://qradar.example" {
			foundQRadar = true
		}
	}
	if !foundSentinel || !foundQRadar {
		t.Fatalf("stored routes sentinel=%t qradar=%t routes=%+v", foundSentinel, foundQRadar, st.routes)
	}
}
