package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/store"
)

func TestNotificationRouteElasticValidationMaskingAndCreate(t *testing.T) {
	route := &store.NotificationRoute{
		Name: "Elastic", Channel: "elastic", Target: "https://elastic.example/_doc",
		Config:      map[string]string{"api_key": "elastic-api-key", "dataset": "security.findings"},
		MinSeverity: 1, DedupMinutes: 60,
	}
	if err := validateNotificationRoute(route); err != nil {
		t.Fatalf("valid elastic route: %v", err)
	}
	for _, tc := range []struct {
		name string
		mod  func(*store.NotificationRoute)
		want string
	}{
		{"missing target", func(r *store.NotificationRoute) { r.Target = "" }, "target URL is required"},
		{"bad target", func(r *store.NotificationRoute) { r.Target = "ftp://elastic.example/x" }, "https"},
		{"unsupported key", func(r *store.NotificationRoute) { r.Config["password"] = "x" }, "unsupported config key"},
		{"long dataset", func(r *store.NotificationRoute) { r.Config["dataset"] = strings.Repeat("d", 257) }, "at most 256 characters"},
	} {
		candidate := &store.NotificationRoute{
			Name: "Elastic", Channel: "elastic", Target: "https://elastic.example/_doc",
			Config: map[string]string{"api_key": "k"}, MinSeverity: 1, DedupMinutes: 60,
		}
		tc.mod(candidate)
		if err := validateNotificationRoute(candidate); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s validation err = %v, want %q", tc.name, err, tc.want)
		}
	}
	masked := maskNotificationRoute(*route)
	if masked.Target == route.Target || masked.Config["api_key"] == route.Config["api_key"] || masked.Config["dataset"] != "security.findings" {
		t.Fatalf("elastic masked = %+v", masked)
	}
	updated := *route
	updated.Config = map[string]string{"api_key": masked.Config["api_key"], "dataset": "audit.findings"}
	mergeMaskedRouteSecrets(route, &updated)
	if updated.Config["api_key"] != "elastic-api-key" || updated.Config["dataset"] != "audit.findings" {
		t.Fatalf("elastic merged config = %+v", updated.Config)
	}

	st := newNotificationMockStore()
	api := &API{store: st, revoked: newRevocationCache()}
	body := `{"name":"Elastic Security","channel":"elastic","target":"https://elastic.example/_doc","config":{"api_key":"elastic-api-key","dataset":"security.findings"},"min_severity":4,"dedup_minutes":30,"enabled":true}`
	rec := httptest.NewRecorder()
	api.notificationsDispatch(rec, iamCtxRequest(http.MethodPost, "/api/notifications/routes", body, "op-a", "operator", "acme"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create elastic route = %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "elastic-api-key") || strings.Contains(rec.Body.String(), "elastic.example") {
		t.Fatalf("elastic create leaked secret/target: %s", rec.Body.String())
	}
	for _, saved := range st.routes {
		if saved.Channel == "elastic" && (saved.Config["api_key"] != "elastic-api-key" || saved.Config["dataset"] != "security.findings") {
			t.Fatalf("stored elastic route = %+v", saved)
		}
	}
}
