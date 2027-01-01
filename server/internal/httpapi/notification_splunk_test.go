package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/store"
)

func TestNotificationRouteSplunkHECValidationAndMasking(t *testing.T) {
	route := &store.NotificationRoute{
		Name: "splunk", Channel: "SPLUNK_HEC",
		Target: "https://splunk.example:8088/services/collector/event",
		Config: map[string]string{
			"token": "hec-secret-token", "index": "security",
			"sourcetype": "janus:crypto:finding", "source": "janus",
		},
		MinSeverity: 1, DedupMinutes: 60,
	}
	if err := validateNotificationRoute(route); err != nil {
		t.Fatalf("valid splunk_hec route: %v", err)
	}
	if route.Channel != "splunk_hec" {
		t.Fatalf("channel normalization = %q", route.Channel)
	}
	for _, tc := range []struct {
		name string
		mod  func(*store.NotificationRoute)
		want string
	}{
		{"missing token", func(r *store.NotificationRoute) { delete(r.Config, "token") }, "requires config token"},
		{"unsupported key", func(r *store.NotificationRoute) { r.Config["password"] = "x" }, "unsupported config key"},
		{"control value", func(r *store.NotificationRoute) { r.Config["index"] = "bad\nindex" }, "without control characters"},
		{"long value", func(r *store.NotificationRoute) { r.Config["source"] = strings.Repeat("s", 257) }, "at most 256 characters"},
		{"bad target", func(r *store.NotificationRoute) { r.Target = "http://splunk.example:8088/services/collector/event" }, "http is only allowed for localhost"},
		{"missing target", func(r *store.NotificationRoute) { r.Target = "" }, "target URL is required"},
	} {
		candidate := &store.NotificationRoute{
			Name: "splunk", Channel: "splunk_hec",
			Target: "https://splunk.example:8088/services/collector/event",
			Config: map[string]string{"token": "t", "index": "security"}, MinSeverity: 1, DedupMinutes: 60,
		}
		tc.mod(candidate)
		if err := validateNotificationRoute(candidate); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s validation err = %v, want %q", tc.name, err, tc.want)
		}
	}
	// Localhost HTTP HEC is allowed for local collectors.
	local := &store.NotificationRoute{
		Name: "local splunk", Channel: "splunk_hec",
		Target: "http://127.0.0.1:8088/services/collector/event",
		Config: map[string]string{"token": "t"}, MinSeverity: 1, DedupMinutes: 60,
	}
	if err := validateNotificationRoute(local); err != nil {
		t.Fatalf("localhost splunk route: %v", err)
	}

	masked := maskNotificationRoute(*route)
	if masked.Target == route.Target || masked.Target == "" {
		t.Fatalf("target not masked: %+v", masked)
	}
	if masked.Config["token"] == route.Config["token"] || masked.Config["token"] == "" {
		t.Fatalf("token not masked: %+v", masked.Config)
	}
	if masked.Config["index"] != "security" || masked.Config["sourcetype"] != "janus:crypto:finding" {
		t.Fatalf("non-secret config masked/altered: %+v", masked.Config)
	}
	updated := *route
	updated.Config = map[string]string{
		"token": masked.Config["token"], "index": "audit", "sourcetype": route.Config["sourcetype"],
	}
	mergeMaskedRouteSecrets(route, &updated)
	if updated.Config["token"] != "hec-secret-token" || updated.Config["index"] != "audit" {
		t.Fatalf("merged config = %+v", updated.Config)
	}
}

func TestNotificationsCreateSplunkHECMasksSecrets(t *testing.T) {
	st := newNotificationMockStore()
	api := &API{store: st, revoked: newRevocationCache()}
	body := `{"name":"Splunk HEC","channel":"splunk_hec","target":"https://splunk.example:8088/services/collector/event","config":{"token":"hec-secret-token","index":"security","sourcetype":"janus:crypto:finding"},"min_severity":4,"dedup_minutes":30,"enabled":true}`
	rec := httptest.NewRecorder()
	api.notificationsDispatch(rec, iamCtxRequest(http.MethodPost, "/api/notifications/routes", body, "op-a", "operator", "acme"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create splunk route = %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "hec-secret-token") || strings.Contains(rec.Body.String(), "splunk.example") {
		t.Fatalf("create response leaked secret/target: %s", rec.Body.String())
	}
	foundRaw := false
	for _, route := range st.routes {
		if route.Channel == "splunk_hec" {
			foundRaw = route.Target == "https://splunk.example:8088/services/collector/event" && route.Config["token"] == "hec-secret-token"
		}
	}
	if !foundRaw {
		t.Fatalf("stored splunk route missing raw config: %+v", st.routes)
	}
	rec = httptest.NewRecorder()
	api.notificationsDispatch(rec, iamCtxRequest(http.MethodPost, "/api/notifications/routes", `{"name":"bad","channel":"splunk_hec","target":"https://splunk.example/event","config":{}}`, "op-a", "operator", "acme"))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "requires config token") {
		t.Fatalf("missing token create = %d %s", rec.Code, rec.Body.String())
	}
}
