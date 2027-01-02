package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

func TestDeliveryCursorEncoding(t *testing.T) {
	at := time.Date(2027, 1, 2, 3, 4, 5, 123456000, time.UTC)
	encoded := encodeDeliveryCursor(at, "del-1")
	decoded, err := decodeDeliveryCursor(encoded)
	if err != nil || !decoded.CreatedAt.Equal(at) || decoded.DeliveryID != "del-1" {
		t.Fatalf("decoded cursor = %+v err=%v", decoded, err)
	}
	for _, raw := range []string{
		"a",
		base64.RawURLEncoding.EncodeToString([]byte(`{"v":"v1"}`)),
		base64.RawURLEncoding.EncodeToString([]byte(`{"v":"v1","created_at":"2027-01-02T03:04:05Z"}`)),
		base64.RawURLEncoding.EncodeToString([]byte(`{"v":"bad","created_at":"2027-01-02T03:04:05Z","delivery_id":"d"}`)),
	} {
		if _, err := decodeDeliveryCursor(raw); err == nil {
			t.Fatalf("invalid cursor %q decoded", raw)
		}
	}
}

func TestWebhookDeliveriesCursorPagination(t *testing.T) {
	st := newWebhookMockStore()
	api := newTestAPI(&handlerMockStore{})
	api.store = st
	base := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	seed := []struct {
		id, status string
		at         time.Time
	}{
		{"wh-1", "delivered", base},
		{"wh-2", "dlq", base},
		{"wh-3", "pending", base.Add(time.Second)},
		{"wh-4", "dlq", base.Add(2 * time.Second)},
		{"wh-5", "pending", base.Add(-time.Second)},
	}
	for _, item := range seed {
		if err := st.InsertWebhookDelivery(context.Background(), &store.WebhookDelivery{
			DeliveryID: item.id, WebhookID: "wh-a", TenantID: "tenant-a", Status: item.status,
		}); err != nil {
			t.Fatal(err)
		}
		st.mu.Lock()
		st.deliveries[item.id].CreatedAt = item.at
		st.deliveries[item.id].UpdatedAt = item.at
		st.mu.Unlock()
	}
	// Another tenant must not affect counts or pages.
	if err := st.InsertWebhookDelivery(context.Background(), &store.WebhookDelivery{
		DeliveryID: "other-1", WebhookID: "wh-b", TenantID: "tenant-b", Status: "delivered",
	}); err != nil {
		t.Fatal(err)
	}

	get := func(path string) (*httptest.ResponseRecorder, []store.WebhookDelivery) {
		t.Helper()
		rec := httptest.NewRecorder()
		api.webhookDeliveries(rec, iamCtxRequest(http.MethodGet, path, "", "viewer-a", "viewer", "tenant-a"))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, rec.Code, rec.Body.String())
		}
		var out []store.WebhookDelivery
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return rec, out
	}

	rec, page := get("/api/webhooks/deliveries?limit=2")
	if rec.Header().Get("X-Total-Count") != "5" || len(page) != 2 || page[0].DeliveryID != "wh-4" || page[1].DeliveryID != "wh-3" {
		t.Fatalf("webhook page 1 = %+v total=%q", page, rec.Header().Get("X-Total-Count"))
	}
	cursor := rec.Header().Get("X-Next-Cursor")
	if cursor == "" {
		t.Fatal("webhook page 1 missing X-Next-Cursor")
	}
	rec, page = get("/api/webhooks/deliveries?limit=2&cursor=" + cursor)
	if rec.Header().Get("X-Total-Count") != "5" || len(page) != 2 || page[0].DeliveryID != "wh-2" || page[1].DeliveryID != "wh-1" {
		t.Fatalf("webhook page 2 = %+v total=%q", page, rec.Header().Get("X-Total-Count"))
	}
	cursor = rec.Header().Get("X-Next-Cursor")
	if cursor == "" {
		t.Fatal("webhook page 2 missing X-Next-Cursor")
	}
	rec, page = get("/api/webhooks/deliveries?limit=2&cursor=" + cursor)
	if rec.Header().Get("X-Total-Count") != "5" || len(page) != 1 || page[0].DeliveryID != "wh-5" {
		t.Fatalf("webhook page 3 = %+v total=%q", page, rec.Header().Get("X-Total-Count"))
	}
	if rec.Header().Get("X-Next-Cursor") != "" {
		t.Fatalf("short final webhook page returned cursor %q", rec.Header().Get("X-Next-Cursor"))
	}

	// Filters apply before paging and total reflects the filtered set.
	rec, page = get("/api/webhooks/deliveries?status=dlq&limit=1")
	if rec.Header().Get("X-Total-Count") != "2" || len(page) != 1 || page[0].DeliveryID != "wh-4" {
		t.Fatalf("filtered webhook page 1 = %+v total=%q", page, rec.Header().Get("X-Total-Count"))
	}
	cursor = rec.Header().Get("X-Next-Cursor")
	rec, page = get("/api/webhooks/deliveries?status=dlq&limit=1&cursor=" + cursor)
	if rec.Header().Get("X-Total-Count") != "2" || len(page) != 1 || page[0].DeliveryID != "wh-2" {
		t.Fatalf("filtered webhook page 2 = %+v total=%q", page, rec.Header().Get("X-Total-Count"))
	}

	for _, bad := range []string{
		"/api/webhooks/deliveries?cursor=a",
		"/api/webhooks/deliveries?cursor=" + base64.RawURLEncoding.EncodeToString([]byte(`{"v":"v1"}`)),
		"/api/webhooks/deliveries?cursor=" + base64.RawURLEncoding.EncodeToString([]byte(`{"v":"bad","created_at":"2027-01-01T00:00:00Z","delivery_id":"x"}`)),
	} {
		rec := httptest.NewRecorder()
		api.webhookDeliveries(rec, iamCtxRequest(http.MethodGet, bad, "", "viewer-a", "viewer", "tenant-a"))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid %q = %d %s", bad, rec.Code, rec.Body.String())
		}
	}
}

func TestNotificationDeliveriesCursorPagination(t *testing.T) {
	st := newNotificationMockStore()
	api := newTestAPI(&handlerMockStore{})
	api.store = st
	base := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	seed := []struct {
		id, route string
		at        time.Time
	}{
		{"n-1", "r1", base},
		{"n-2", "r1", base},
		{"n-3", "r1", base.Add(time.Second)},
		{"n-4", "r2", base.Add(2 * time.Second)},
		{"other-1", "r1", base.Add(3 * time.Second)},
	}
	for _, item := range seed {
		tenant := "tenant-a"
		if strings.HasPrefix(item.id, "other-") {
			tenant = "tenant-b"
		}
		if err := st.InsertNotificationDelivery(context.Background(), &store.NotificationDelivery{
			DeliveryID: item.id, RouteID: item.route, TenantID: tenant, Status: "success",
			CreatedAt: item.at,
		}); err != nil {
			t.Fatal(err)
		}
	}
	get := func(path string) (*httptest.ResponseRecorder, []store.NotificationDelivery) {
		t.Helper()
		rec := httptest.NewRecorder()
		api.notificationsDispatch(rec, iamCtxRequest(http.MethodGet, path, "", "viewer-a", "viewer", "tenant-a"))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, rec.Code, rec.Body.String())
		}
		var out []store.NotificationDelivery
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return rec, out
	}

	// route_id=r1 for tenant-a: n-3, n-2, n-1 (desc with id tie-break).
	rec, page := get("/api/notifications/deliveries?route_id=r1&limit=2")
	if rec.Header().Get("X-Total-Count") != "3" || len(page) != 2 || page[0].DeliveryID != "n-3" || page[1].DeliveryID != "n-2" {
		t.Fatalf("notification page 1 = %+v total=%q", page, rec.Header().Get("X-Total-Count"))
	}
	cursor := rec.Header().Get("X-Next-Cursor")
	if cursor == "" {
		t.Fatal("notification page 1 missing X-Next-Cursor")
	}
	rec, page = get("/api/notifications/deliveries?route_id=r1&limit=2&cursor=" + cursor)
	if rec.Header().Get("X-Total-Count") != "3" || len(page) != 1 || page[0].DeliveryID != "n-1" {
		t.Fatalf("notification page 2 = %+v total=%q", page, rec.Header().Get("X-Total-Count"))
	}
	if rec.Header().Get("X-Next-Cursor") != "" {
		t.Fatalf("short final notification page returned cursor %q", rec.Header().Get("X-Next-Cursor"))
	}
	// Unfiltered tenant-a includes r2 as newest.
	rec, page = get("/api/notifications/deliveries?limit=1")
	if rec.Header().Get("X-Total-Count") != "4" || len(page) != 1 || page[0].DeliveryID != "n-4" {
		t.Fatalf("unfiltered notification page = %+v total=%q", page, rec.Header().Get("X-Total-Count"))
	}

	for _, bad := range []string{
		"/api/notifications/deliveries?limit=0",
		"/api/notifications/deliveries?limit=501",
		"/api/notifications/deliveries?limit=abc",
		"/api/notifications/deliveries?cursor=a",
		"/api/notifications/deliveries?cursor=" + base64.RawURLEncoding.EncodeToString([]byte(`{"v":"bad","created_at":"2027-01-01T00:00:00Z","delivery_id":"x"}`)),
	} {
		rec := httptest.NewRecorder()
		api.notificationsDispatch(rec, iamCtxRequest(http.MethodGet, bad, "", "viewer-a", "viewer", "tenant-a"))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid %q = %d %s", bad, rec.Code, rec.Body.String())
		}
	}
}
