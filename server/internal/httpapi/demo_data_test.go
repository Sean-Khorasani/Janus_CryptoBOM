package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/store"
)

type demoDataMockStore struct {
	*handlerMockStore
	agent     *pb.AgentRegistration
	telemetry *pb.CbomTelemetryPayload
	tenant    string
	audits    []store.AuditLog
	upsertErr error
	insertErr error
}

func (m *demoDataMockStore) UpsertAgent(_ context.Context, reg *pb.AgentRegistration, _ string, tenantID string) error {
	if m.upsertErr != nil {
		return m.upsertErr
	}
	m.agent = reg
	m.tenant = tenantID
	return nil
}

func (m *demoDataMockStore) InsertTelemetry(_ context.Context, payload *pb.CbomTelemetryPayload) error {
	if m.insertErr != nil {
		return m.insertErr
	}
	m.telemetry = payload
	return nil
}

func (m *demoDataMockStore) InsertAuditLog(_ context.Context, entry *store.AuditLog) error {
	m.audits = append(m.audits, *entry)
	return nil
}

func TestAdminDemoDataSeedsTenantSample(t *testing.T) {
	st := &demoDataMockStore{handlerMockStore: &handlerMockStore{}}
	api := &API{store: st}
	handler := RequireRole([]string{"admin"})(http.HandlerFunc(api.adminDemoData))

	// Viewers cannot seed sample data.
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, iamCtxRequest(http.MethodPost, "/api/admin/demo-data", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer = %d, want 403", w.Code)
	}

	w = httptest.NewRecorder()
	handler.ServeHTTP(w, iamCtxRequest(http.MethodPost, "/api/admin/demo-data", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusCreated {
		t.Fatalf("seed = %d, body %s", w.Code, w.Body.String())
	}
	if st.tenant != "tenant-a" || st.agent == nil || st.telemetry == nil {
		t.Fatalf("missing captured data: tenant=%s agent=%+v telemetry=%+v", st.tenant, st.agent, st.telemetry)
	}
	wantHost := demoHostUUID("tenant-a")
	if st.agent.HostUuid != wantHost || st.agent.Hostname != "janus-demo-sample" {
		t.Fatalf("unexpected agent: %+v", st.agent)
	}
	if st.telemetry.HostUuid != wantHost || len(st.telemetry.Findings) != 3 || len(st.telemetry.Components) != 2 || len(st.telemetry.NetworkObservations) != 1 {
		t.Fatalf("unexpected telemetry shape: host=%s findings=%d components=%d net=%d",
			st.telemetry.HostUuid, len(st.telemetry.Findings), len(st.telemetry.Components), len(st.telemetry.NetworkObservations))
	}
	if st.telemetry.Findings[0].PolicyRuleId == "" || st.telemetry.Findings[0].MigrationProfile == "" || st.telemetry.Findings[0].FindingId == "" {
		t.Fatalf("finding missing metadata: %+v", st.telemetry.Findings[0])
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["status"] != "seeded" || resp["tenant_id"] != "tenant-a" || resp["host_uuid"] != wantHost || resp["findings"] != float64(3) {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if len(st.audits) != 1 || st.audits[0].Action != "DEMO_DATA_SEED" || st.audits[0].Username != "admin-a" ||
		!strings.Contains(st.audits[0].Details, "tenant=tenant-a") || !strings.Contains(st.audits[0].Details, "host_uuid="+wantHost) {
		t.Fatalf("unexpected audits: %+v", st.audits)
	}
	if demoHostUUID("tenant-b") == wantHost {
		t.Fatal("demo host UUID should be tenant-scoped")
	}

	w = httptest.NewRecorder()
	handler.ServeHTTP(w, iamCtxRequest(http.MethodGet, "/api/admin/demo-data", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET = %d, want 405", w.Code)
	}
}

func TestAdminDemoDataStoreErrorsSanitized(t *testing.T) {
	for _, stage := range []string{"upsert", "insert"} {
		st := &demoDataMockStore{handlerMockStore: &handlerMockStore{}}
		if stage == "upsert" {
			st.upsertErr = errors.New("db failure with internal dsn secret")
		} else {
			st.insertErr = errors.New("insert failure with internal details")
		}
		api := &API{store: st}
		w := httptest.NewRecorder()
		api.adminDemoData(w, iamCtxRequest(http.MethodPost, "/api/admin/demo-data", "", "admin-a", "admin", "tenant-a"))
		if w.Code != http.StatusInternalServerError {
			t.Fatalf("%s error = %d, want 500", stage, w.Code)
		}
		if strings.Contains(w.Body.String(), "internal dsn") || strings.Contains(w.Body.String(), "internal details") {
			t.Fatalf("%s leaked error details: %s", stage, w.Body.String())
		}
		if len(st.audits) != 0 {
			t.Fatalf("%s should not audit failed seed: %+v", stage, st.audits)
		}
	}
}
