package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/janus-cbom/janus/server/internal/store"
)

type notificationMockStore struct {
	handlerMockStore
	mu         sync.Mutex
	routes     map[string]store.NotificationRoute
	deliveries []*store.NotificationDelivery
	audits     []*store.AuditLog
}

func newNotificationMockStore() *notificationMockStore {
	return &notificationMockStore{routes: map[string]store.NotificationRoute{}}
}

func (m *notificationMockStore) ListNotificationRoutes(_ context.Context, tenantID string) ([]store.NotificationRoute, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []store.NotificationRoute{}
	for _, r := range m.routes {
		if r.TenantID == tenantID {
			out = append(out, r)
		}
	}
	return out, nil
}

func (m *notificationMockStore) GetNotificationRoute(_ context.Context, tenantID, routeID string) (*store.NotificationRoute, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.routes[routeID]
	if !ok || r.TenantID != tenantID {
		return nil, pgx.ErrNoRows
	}
	cp := r
	return &cp, nil
}

func (m *notificationMockStore) InsertNotificationRoute(_ context.Context, route *store.NotificationRoute) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := *route
	r.CreatedAt = time.Now()
	r.UpdatedAt = r.CreatedAt
	m.routes[r.RouteID] = r
	return nil
}

func (m *notificationMockStore) UpdateNotificationRoute(_ context.Context, route *store.NotificationRoute) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	old, ok := m.routes[route.RouteID]
	if !ok || old.TenantID != route.TenantID {
		return pgx.ErrNoRows
	}
	r := *route
	r.CreatedAt = old.CreatedAt
	r.UpdatedAt = time.Now()
	m.routes[r.RouteID] = r
	return nil
}

func (m *notificationMockStore) DeleteNotificationRoute(_ context.Context, tenantID, routeID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.routes[routeID]; ok && r.TenantID == tenantID {
		delete(m.routes, routeID)
	}
	return nil
}

func (m *notificationMockStore) InsertNotificationDelivery(_ context.Context, d *store.NotificationDelivery) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if d.DeliveryID == "" {
		d.DeliveryID = fmt.Sprintf("del-%d", len(m.deliveries)+1)
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = time.Now()
	}
	cp := *d
	cp.Payload = append([]byte(nil), d.Payload...)
	m.deliveries = append(m.deliveries, &cp)
	return nil
}

func (m *notificationMockStore) RecordNotificationDeliveryAttempt(_ context.Context, deliveryID, status, lastError string, nextAttemptAt *time.Time, delivered bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range m.deliveries {
		if d.DeliveryID == deliveryID {
			d.Status = status
			d.Attempts++
			d.LastError = lastError
			d.NextAttemptAt = nextAttemptAt
			if delivered {
				now := time.Now()
				d.DeliveredAt = &now
			}
			return nil
		}
	}
	return pgx.ErrNoRows
}

func (m *notificationMockStore) RecentNotificationDelivery(_ context.Context, routeID, findingID string, since time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range m.deliveries {
		if d.RouteID == routeID && d.FindingID == findingID && !d.CreatedAt.Before(since) {
			return true, nil
		}
	}
	return false, nil
}

func (m *notificationMockStore) ListNotificationDeliveries(_ context.Context, tenantID, routeID string, limit int, cursor *store.DeliveryCursor) ([]store.NotificationDelivery, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []store.NotificationDelivery{}
	for _, d := range m.deliveries {
		if d.TenantID != tenantID {
			continue
		}
		if routeID != "" && d.RouteID != routeID {
			continue
		}
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].DeliveryID > out[j].DeliveryID
	})
	total := int64(len(out))
	if cursor != nil {
		next := make([]store.NotificationDelivery, 0, len(out))
		for _, d := range out {
			if d.CreatedAt.Before(cursor.CreatedAt) ||
				(d.CreatedAt.Equal(cursor.CreatedAt) && d.DeliveryID < cursor.DeliveryID) {
				next = append(next, d)
			}
		}
		out = next
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out, total, nil
}

func (m *notificationMockStore) ListDueNotificationDeliveries(_ context.Context, _ int) ([]store.NotificationDelivery, error) {
	return nil, nil
}

func (m *notificationMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audits = append(m.audits, al)
	return nil
}

func operatorCtx(tenant string) context.Context {
	ctx := context.WithValue(context.Background(), RoleContextKey, "operator")
	ctx = context.WithValue(ctx, UserContextKey, "alice")
	ctx = context.WithValue(ctx, TenantContextKey, tenant)
	return ctx
}

func viewerCtx(tenant string) context.Context {
	ctx := context.WithValue(context.Background(), RoleContextKey, "viewer")
	ctx = context.WithValue(ctx, UserContextKey, "violet")
	ctx = context.WithValue(ctx, TenantContextKey, tenant)
	return ctx
}

func TestNotificationRoutesMaskSecretsAndPreserveOnUpdate(t *testing.T) {
	st := newNotificationMockStore()
	api := newTestAPI(&handlerMockStore{})
	api.store = st
	body := `{"name":"SOC Slack","channel":"slack","target":"http://127.0.0.1:9999/hook","config":{"secret":"super-secret"},"min_severity":5,"dedup_minutes":30,"enabled":true}`
	rr := httptest.NewRecorder()
	api.notificationsDispatch(rr, httptest.NewRequest(http.MethodPost, "/api/notifications/routes", strings.NewReader(body)).WithContext(operatorCtx("acme")))
	if rr.Code != http.StatusCreated {
		t.Fatalf("create status = %d: %s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "http://127.0.0.1:9999/hook") || strings.Contains(rr.Body.String(), "super-secret") {
		t.Fatalf("create response leaked secret: %s", rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), maskedSecret) {
		t.Fatalf("create response missing mask marker: %s", rr.Body.String())
	}
	var created store.NotificationRoute
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(st.routes) != 1 {
		t.Fatalf("routes stored = %d", len(st.routes))
	}
	var raw store.NotificationRoute
	for _, r := range st.routes {
		raw = r
	}
	if raw.Target != "http://127.0.0.1:9999/hook" || raw.Config["secret"] != "super-secret" || raw.TenantID != "acme" || raw.CreatedBy != "alice" {
		t.Fatalf("stored raw route = %+v", raw)
	}

	// GET list must mask secret values.
	rr = httptest.NewRecorder()
	api.notificationsDispatch(rr, httptest.NewRequest(http.MethodGet, "/api/notifications/routes", nil).WithContext(viewerCtx("acme")))
	if rr.Code != http.StatusOK || strings.Contains(rr.Body.String(), "super-secret") || strings.Contains(rr.Body.String(), "http://127.0.0.1:9999/hook") {
		t.Fatalf("list status=%d body=%s", rr.Code, rr.Body.String())
	}

	// PUT with masked values preserves the stored secret/target while changing other fields.
	update := `{"name":"Renamed","channel":"slack","target":"` + maskedSecret + `","config":{"secret":"` + maskedSecret + `"},"min_severity":4,"dedup_minutes":30,"enabled":true}`
	rr = httptest.NewRecorder()
	api.notificationsDispatch(rr, httptest.NewRequest(http.MethodPut, "/api/notifications/routes/"+created.RouteID, strings.NewReader(update)).WithContext(operatorCtx("acme")))
	if rr.Code != http.StatusOK {
		t.Fatalf("update status = %d: %s", rr.Code, rr.Body.String())
	}
	raw = st.routes[created.RouteID]
	if raw.Name != "Renamed" || raw.MinSeverity != 4 || raw.Target != "http://127.0.0.1:9999/hook" || raw.Config["secret"] != "super-secret" {
		t.Fatalf("updated raw route = %+v", raw)
	}
}

func TestNotificationRoutesTenantIsolationAndRoles(t *testing.T) {
	st := newNotificationMockStore()
	st.routes["own"] = store.NotificationRoute{RouteID: "own", TenantID: "acme", Name: "own", Channel: "pagerduty", Target: "rk-1", MinSeverity: 5, DedupMinutes: 60}
	st.routes["other"] = store.NotificationRoute{RouteID: "other", TenantID: "beta", Name: "other", Channel: "pagerduty", Target: "rk-2", MinSeverity: 5, DedupMinutes: 60}
	api := newTestAPI(&handlerMockStore{})
	api.store = st

	rr := httptest.NewRecorder()
	api.notificationsDispatch(rr, httptest.NewRequest(http.MethodGet, "/api/notifications/routes", nil).WithContext(viewerCtx("acme")))
	if rr.Code != http.StatusOK || strings.Contains(rr.Body.String(), "rk-2") || strings.Contains(rr.Body.String(), "rk-1") || strings.Contains(rr.Body.String(), `"route_id":"other"`) || !strings.Contains(rr.Body.String(), `"route_id":"own"`) {
		t.Fatalf("tenant list status=%d body=%s", rr.Code, rr.Body.String())
	}
	// Cross-tenant route access returns 404.
	rr = httptest.NewRecorder()
	api.notificationsDispatch(rr, httptest.NewRequest(http.MethodGet, "/api/notifications/routes/other", nil).WithContext(operatorCtx("acme")))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant get status = %d, want 404", rr.Code)
	}
	// Viewer cannot create/update/delete/test.
	create := `{"name":"x","channel":"slack","target":"http://127.0.0.1:1/x","enabled":true}`
	rr = httptest.NewRecorder()
	api.notificationsDispatch(rr, httptest.NewRequest(http.MethodPost, "/api/notifications/routes", strings.NewReader(create)).WithContext(viewerCtx("acme")))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("viewer create status = %d, want 403", rr.Code)
	}
	rr = httptest.NewRecorder()
	api.notificationsDispatch(rr, httptest.NewRequest(http.MethodPost, "/api/notifications/test", strings.NewReader(`{"route_id":"other"}`)).WithContext(operatorCtx("acme")))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant test status = %d, want 404", rr.Code)
	}
	// Cross-tenant delete must not remove the other tenant's route.
	rr = httptest.NewRecorder()
	api.notificationsDispatch(rr, httptest.NewRequest(http.MethodDelete, "/api/notifications/routes/other", nil).WithContext(operatorCtx("acme")))
	if rr.Code != http.StatusOK {
		t.Fatalf("delete status = %d", rr.Code)
	}
	if _, ok := st.routes["other"]; !ok {
		t.Fatal("cross-tenant delete removed route")
	}
}

func TestNotificationRouteValidation(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"metadata ip", `{"name":"x","channel":"slack","target":"http://169.254.169.254/latest","enabled":true}`},
		{"bad scheme", `{"name":"x","channel":"webhook","target":"ftp://example.com/x","enabled":true}`},
		{"unsupported channel", `{"name":"x","channel":"carrier-pigeon","target":"x","enabled":true}`},
		{"bad quiet", `{"name":"x","channel":"pagerduty","target":"rk","quiet_start":"25:00","quiet_end":"06:00","enabled":true}`},
		{"half quiet", `{"name":"x","channel":"pagerduty","target":"rk","quiet_start":"22:00","enabled":true}`},
		{"unknown config", `{"name":"x","channel":"pagerduty","target":"rk","config":{"secret":"x"},"enabled":true}`},
		{"email missing smtp", `{"name":"x","channel":"email","target":"soc@example.com","enabled":true}`},
		{"bad severity", `{"name":"x","channel":"pagerduty","target":"rk","min_severity":9,"enabled":true}`},
	}
	for _, tc := range cases {
		st := newNotificationMockStore()
		api := newTestAPI(&handlerMockStore{})
		api.store = st
		rr := httptest.NewRecorder()
		api.notificationsDispatch(rr, httptest.NewRequest(http.MethodPost, "/api/notifications/routes", strings.NewReader(tc.body)).WithContext(operatorCtx("default")))
		if rr.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400: %s", tc.name, rr.Code, rr.Body.String())
		}
		if len(st.routes) != 0 {
			t.Errorf("%s: invalid route was stored", tc.name)
		}
	}
}

func TestNotificationTestSendRecordsDelivery(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	st := newNotificationMockStore()
	st.routes["r1"] = store.NotificationRoute{RouteID: "r1", TenantID: "acme", Name: "slack", Channel: "slack", Target: srv.URL, MinSeverity: 5, DedupMinutes: 60, Enabled: true}
	api := newTestAPI(&handlerMockStore{})
	api.store = st
	rr := httptest.NewRecorder()
	api.notificationsDispatch(rr, httptest.NewRequest(http.MethodPost, "/api/notifications/test", strings.NewReader(`{"route_id":"r1"}`)).WithContext(operatorCtx("acme")))
	if rr.Code != http.StatusOK {
		t.Fatalf("test send status = %d: %s", rr.Code, rr.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp["success"] != true || resp["status"] != "success" {
		t.Fatalf("test send response = %+v", resp)
	}
	if len(st.deliveries) != 1 || st.deliveries[0].Status != "success" || st.deliveries[0].TenantID != "acme" {
		t.Fatalf("deliveries = %+v", st.deliveries)
	}
	if len(st.audits) != 1 || st.audits[0].Action != "NOTIFICATION_ROUTE_TEST" {
		t.Fatalf("audits = %+v", st.audits)
	}

	// Failing endpoint returns success=false with retry state and error, still recorded visibly.
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failSrv.Close()
	st.routes["r2"] = store.NotificationRoute{RouteID: "r2", TenantID: "acme", Name: "bad", Channel: "teams", Target: failSrv.URL, MinSeverity: 5, DedupMinutes: 60, Enabled: true}
	rr = httptest.NewRecorder()
	api.notificationsDispatch(rr, httptest.NewRequest(http.MethodPost, "/api/notifications/test", strings.NewReader(`{"route_id":"r2"}`)).WithContext(operatorCtx("acme")))
	var failResp map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &failResp)
	if failResp["success"] != false || failResp["status"] != "retrying" || !strings.Contains(failResp["error"].(string), "500") {
		t.Fatalf("failing test send response = %+v", failResp)
	}
	rr = httptest.NewRecorder()
	api.notificationsDispatch(rr, httptest.NewRequest(http.MethodGet, "/api/notifications/deliveries?route_id=r2", nil).WithContext(viewerCtx("acme")))
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "retrying") || !strings.Contains(rr.Body.String(), "500") {
		t.Fatalf("deliveries status=%d body=%s", rr.Code, rr.Body.String())
	}
}
