package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

type assetMetadataMockStore struct {
	*handlerMockStore
	meta        map[string]*store.AssetMetadata
	audits      []store.AuditLog
	history     map[string][]store.AssetMetadataHistory
	departments map[string]string // department_id -> tenant_id
	deptList    map[string][]store.Department
}

func newAssetMetadataMockStore() *assetMetadataMockStore {
	return &assetMetadataMockStore{
		handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}},
		meta:             map[string]*store.AssetMetadata{},
		history:          map[string][]store.AssetMetadataHistory{},
		departments:      map[string]string{},
		deptList:         map[string][]store.Department{},
	}
}

func (m *assetMetadataMockStore) ListDepartments(_ context.Context, tenantID string) ([]store.Department, error) {
	return append([]store.Department(nil), m.deptList[tenantID]...), nil
}

func (m *assetMetadataMockStore) GetDepartment(_ context.Context, tenantID, departmentID string) (*store.Department, error) {
	if owner, ok := m.departments[departmentID]; ok && owner == tenantID {
		return &store.Department{DepartmentID: departmentID, TenantID: tenantID}, nil
	}
	return nil, pgx.ErrNoRows
}

func (m *assetMetadataMockStore) AssetTenant(_ context.Context, hostUUID string) (string, error) {
	if t, ok := m.hostTenants[hostUUID]; ok {
		return t, nil
	}
	return "", nil
}

func (m *assetMetadataMockStore) GetAssetMetadata(_ context.Context, hostUUID string) (*store.AssetMetadata, error) {
	if meta, ok := m.meta[hostUUID]; ok {
		c := *meta
		c.Tags = append([]string(nil), meta.Tags...)
		return &c, nil
	}
	return store.DefaultAssetMetadata(hostUUID), nil
}

func (m *assetMetadataMockStore) appendHistory(hostUUID, action, actor string, meta *store.AssetMetadata) {
	if m.history == nil {
		m.history = map[string][]store.AssetMetadataHistory{}
	}
	snap := *meta
	snap.Tags = append([]string(nil), meta.Tags...)
	hist := m.history[hostUUID]
	nextID := int64(len(hist) + 1)
	m.history[hostUUID] = append(hist, store.AssetMetadataHistory{
		HistoryID: nextID, HostUUID: hostUUID, Action: action, Snapshot: snap,
		ChangedBy: actor, ChangedAt: time.Now(),
	})
}

func (m *assetMetadataMockStore) UpsertAssetMetadata(_ context.Context, meta *store.AssetMetadata, updatedBy string) error {
	c := *meta
	c.Tags = append([]string(nil), meta.Tags...)
	c.UpdatedBy = updatedBy
	m.meta[meta.HostUUID] = &c
	m.appendHistory(meta.HostUUID, "updated", updatedBy, &c)
	return nil
}

func (m *assetMetadataMockStore) DeleteAssetMetadata(_ context.Context, hostUUID, deletedBy string) (bool, error) {
	existing, ok := m.meta[hostUUID]
	if !ok {
		return false, nil
	}
	m.appendHistory(hostUUID, "deleted", deletedBy, existing)
	delete(m.meta, hostUUID)
	return true, nil
}

func (m *assetMetadataMockStore) ListAssetMetadataHistory(_ context.Context, hostUUID string) ([]store.AssetMetadataHistory, error) {
	src := m.history[hostUUID]
	out := make([]store.AssetMetadataHistory, 0, len(src))
	for i := len(src) - 1; i >= 0; i-- {
		h := src[i]
		h.Snapshot.Tags = append([]string(nil), src[i].Snapshot.Tags...)
		out = append(out, h)
	}
	return out, nil
}

func (m *assetMetadataMockStore) ListAssetMetadataForTenant(_ context.Context, tenantID string) ([]store.AssetMetadata, error) {
	out := []store.AssetMetadata{}
	for host, meta := range m.meta {
		if m.hostTenants[host] == tenantID {
			c := *meta
			c.Tags = append([]string(nil), meta.Tags...)
			out = append(out, c)
		}
	}
	return out, nil
}

func (m *assetMetadataMockStore) ListRegistryAssetsForTenant(_ context.Context, tenantID string) ([]store.AssetRegistryEntry, error) {
	out := []store.AssetRegistryEntry{}
	for host, meta := range m.meta {
		if m.hostTenants[host] != tenantID {
			continue
		}
		out = append(out, store.AssetRegistryEntry{
			HostUUID: host, Hostname: meta.Hostname, OSName: "linux", OSVersion: "6.8",
			Arch: "x86_64", Owner: meta.Owner, BusinessService: meta.BusinessService,
			Criticality: meta.Criticality, Tags: append([]string(nil), meta.Tags...),
			LifecycleStatus: meta.LifecycleStatus, DecommissionReason: meta.DecommissionReason,
			DepartmentID: meta.DepartmentID,
		})
	}
	return out, nil
}

func (m *assetMetadataMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, *al)
	return nil
}

func TestAssetMetadataLifecycleValidationAndIsolation(t *testing.T) {
	st := newAssetMetadataMockStore()
	st.hostTenants["host-a1"] = "tenant-a"
	st.hostTenants["host-a2"] = "tenant-a"
	st.hostTenants["host-b1"] = "tenant-b"
	api := &API{store: st, revoked: newRevocationCache()}

	// Seed metadata for host-a1 and host-b1.
	st.meta["host-a1"] = &store.AssetMetadata{
		HostUUID: "host-a1", Hostname: "web-a1", Owner: "alice", BusinessService: "payments",
		Criticality: "high", Tags: []string{"prod", "pci"}, LifecycleStatus: "active",
	}
	st.meta["host-b1"] = &store.AssetMetadata{
		HostUUID: "host-b1", Hostname: "db-b1", Owner: "bob", BusinessService: "finance",
		Criticality: "critical", Tags: []string{"prod"}, LifecycleStatus: "active",
	}

	// List is tenant-scoped and supports filters.
	rec := httptest.NewRecorder()
	api.assetMetadataList(rec, iamCtxRequest(http.MethodGet, "/api/assets/metadata", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("list metadata: %d %s", rec.Code, rec.Body.String())
	}
	var list []store.AssetMetadata
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].HostUUID != "host-a1" {
		t.Fatalf("tenant-a metadata list = %+v", list)
	}
	if strings.Contains(rec.Body.String(), "host-b1") {
		t.Fatalf("tenant-b leaked into tenant-a list: %s", rec.Body.String())
	}
	for _, q := range []string{
		"lifecycle_status=active&tag=PCI",
		"criticality=high&owner=ali",
		"business_service=pay&q=web",
	} {
		rec = httptest.NewRecorder()
		api.assetMetadataList(rec, iamCtxRequest(http.MethodGet, "/api/assets/metadata?"+q, "", "viewer-a", "viewer", "tenant-a"))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "host-a1") {
			t.Fatalf("filter %q did not match host-a1: %d %s", q, rec.Code, rec.Body.String())
		}
	}
	for _, q := range []string{"lifecycle_status=decommissioned", "tag=missing", "criticality=low", "owner=nobody"} {
		rec = httptest.NewRecorder()
		api.assetMetadataList(rec, iamCtxRequest(http.MethodGet, "/api/assets/metadata?"+q, "", "viewer-a", "viewer", "tenant-a"))
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "host-a1") {
			t.Fatalf("filter %q unexpectedly matched host-a1: %d %s", q, rec.Code, rec.Body.String())
		}
	}
	rec = httptest.NewRecorder()
	api.assetMetadataList(rec, iamCtxRequest(http.MethodPost, "/api/assets/metadata", "{}", "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST list metadata: got %d, want 405", rec.Code)
	}

	// GET item: defaults when no row; tenant/cross-tenant isolation.
	rec = httptest.NewRecorder()
	api.assetMetadataItem(rec, iamCtxRequest(http.MethodGet, "/api/assets/metadata/host-a2", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET default metadata: %d %s", rec.Code, rec.Body.String())
	}
	var def store.AssetMetadata
	if err := json.Unmarshal(rec.Body.Bytes(), &def); err != nil {
		t.Fatal(err)
	}
	if def.HostUUID != "host-a2" || def.Criticality != "medium" || def.LifecycleStatus != "active" || def.Tags == nil || len(def.Tags) != 0 {
		t.Fatalf("default metadata = %+v", def)
	}
	for _, tc := range []struct{ user, tenant, host string }{
		{"viewer-b", "tenant-b", "host-a1"},
		{"viewer-a", "tenant-a", "host-b1"},
		{"viewer-a", "tenant-a", "missing-host"},
	} {
		rec = httptest.NewRecorder()
		api.assetMetadataItem(rec, iamCtxRequest(http.MethodGet, "/api/assets/metadata/"+tc.host, "", tc.user, "viewer", tc.tenant))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("cross-tenant GET %s as %s/%s: got %d, want 404", tc.host, tc.tenant, tc.user, rec.Code)
		}
	}

	// Viewer/put and viewer/delete are forbidden.
	rec = httptest.NewRecorder()
	api.assetMetadataItem(rec, iamCtxRequest(http.MethodPut, "/api/assets/metadata/host-a1", `{"owner":"x"}`, "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer PUT metadata: got %d, want 403", rec.Code)
	}
	rec = httptest.NewRecorder()
	api.assetMetadataItem(rec, iamCtxRequest(http.MethodDelete, "/api/assets/metadata/host-a1", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer DELETE metadata: got %d, want 403", rec.Code)
	}
	// Cross-tenant write is 404 before role/body handling (operator-b cannot touch tenant-a).
	rec = httptest.NewRecorder()
	api.assetMetadataItem(rec, iamCtxRequest(http.MethodPut, "/api/assets/metadata/host-a1", `{"owner":"evil"}`, "op-b", "operator", "tenant-b"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant PUT: got %d, want 404", rec.Code)
	}

	// Operator updates metadata; tags are trimmed/deduped/sorted.
	rec = httptest.NewRecorder()
	api.assetMetadataItem(rec, iamCtxRequest(http.MethodPut, "/api/assets/metadata/host-a1",
		`{"owner":" Alice ","business_service":" Payments ","criticality":"critical","tags":[" prod ","PCI","prod",""]}`,
		"op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("operator PUT: %d %s", rec.Code, rec.Body.String())
	}
	var updated store.AssetMetadata
	if err := json.Unmarshal(rec.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Owner != "Alice" || updated.BusinessService != "Payments" || updated.Criticality != "critical" ||
		len(updated.Tags) != 2 || updated.Tags[0] != "PCI" || updated.Tags[1] != "prod" || updated.LifecycleStatus != "active" ||
		updated.UpdatedBy != "op-a" {
		t.Fatalf("updated metadata = %+v", updated)
	}
	if st.audits[len(st.audits)-1].Action != "ASSET_METADATA_UPDATE" ||
		!strings.Contains(st.audits[len(st.audits)-1].Details, "host_uuid=host-a1") ||
		!strings.Contains(st.audits[len(st.audits)-1].Details, "tenant=tenant-a") {
		t.Fatalf("metadata update audit = %+v", st.audits[len(st.audits)-1])
	}

	// Validation errors leave state unchanged.
	for _, body := range []string{
		`{"criticality":"extreme"}`,
		`{"lifecycle_status":"retired"}`,
		`{"owner":"` + strings.Repeat("a", 129) + `"}`,
		`{"business_service":"` + strings.Repeat("b", 129) + `"}`,
		`{"tags":["` + strings.Repeat("c", 65) + `"]}`,
		`{"decommission_reason":"` + strings.Repeat("d", 257) + `"}`,
		`{"tags":["` + strings.Join(makeTags(33), `","`) + `"]}`,
		`not-json`,
	} {
		rec = httptest.NewRecorder()
		api.assetMetadataItem(rec, iamCtxRequest(http.MethodPut, "/api/assets/metadata/host-a1", body, "op-a", "operator", "tenant-a"))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid metadata %q: got %d, want 400 (%s)", body, rec.Code, rec.Body.String())
		}
	}
	afterBad, _ := st.GetAssetMetadata(context.Background(), "host-a1")
	if afterBad.Owner != "Alice" || afterBad.Criticality != "critical" || len(afterBad.Tags) != 2 {
		t.Fatalf("invalid PUT changed metadata: %+v", afterBad)
	}

	// Decommission transition sets reason + ASSET_DECOMMISSION audit.
	rec = httptest.NewRecorder()
	api.assetMetadataItem(rec, iamCtxRequest(http.MethodPut, "/api/assets/metadata/host-a2",
		`{"lifecycle_status":"decommissioned","decommission_reason":"end of life"}`,
		"admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("decommission: %d %s", rec.Code, rec.Body.String())
	}
	dec, _ := st.GetAssetMetadata(context.Background(), "host-a2")
	if dec.LifecycleStatus != "decommissioned" || dec.DecommissionReason != "end of life" {
		t.Fatalf("decommissioned metadata = %+v", dec)
	}
	if st.audits[len(st.audits)-1].Action != "ASSET_DECOMMISSION" ||
		!strings.Contains(st.audits[len(st.audits)-1].Details, "reason=end of life") {
		t.Fatalf("decommission audit = %+v", st.audits[len(st.audits)-1])
	}
	// Recommission clears reason and records ASSET_RECOMMISSION.
	rec = httptest.NewRecorder()
	api.assetMetadataItem(rec, iamCtxRequest(http.MethodPut, "/api/assets/metadata/host-a2",
		`{"lifecycle_status":"active"}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("recommission: %d %s", rec.Code, rec.Body.String())
	}
	re, _ := st.GetAssetMetadata(context.Background(), "host-a2")
	if re.LifecycleStatus != "active" || re.DecommissionReason != "" {
		t.Fatalf("recommissioned metadata = %+v", re)
	}
	if st.audits[len(st.audits)-1].Action != "ASSET_RECOMMISSION" {
		t.Fatalf("recommission audit = %+v", st.audits[len(st.audits)-1])
	}

	// Delete metadata resets to defaults and audits; missing metadata -> 404.
	rec = httptest.NewRecorder()
	api.assetMetadataItem(rec, iamCtxRequest(http.MethodDelete, "/api/assets/metadata/host-a2", "", "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"deleted"`) {
		t.Fatalf("delete metadata: %d %s", rec.Code, rec.Body.String())
	}
	if st.audits[len(st.audits)-1].Action != "ASSET_METADATA_DELETE" {
		t.Fatalf("delete audit = %+v", st.audits[len(st.audits)-1])
	}
	rec = httptest.NewRecorder()
	api.assetMetadataItem(rec, iamCtxRequest(http.MethodDelete, "/api/assets/metadata/host-a2", "", "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("delete missing metadata: got %d, want 404", rec.Code)
	}
	rec = httptest.NewRecorder()
	api.assetMetadataItem(rec, iamCtxRequest(http.MethodPost, "/api/assets/metadata/host-a1", "{}", "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST item: got %d, want 405", rec.Code)
	}
}

func TestAssetMetadataHistoryScopeAndSnapshots(t *testing.T) {
	st := newAssetMetadataMockStore()
	st.hostTenants["host-a1"] = "tenant-a"
	st.hostTenants["host-b1"] = "tenant-b"
	st.hostTenants["host-a2"] = "tenant-a"
	st.meta["host-a1"] = &store.AssetMetadata{
		HostUUID: "host-a1", Hostname: "web-a1", Owner: "alice", BusinessService: "payments",
		Criticality: "high", Tags: []string{"prod"}, LifecycleStatus: "active",
	}
	st.meta["host-b1"] = &store.AssetMetadata{
		HostUUID: "host-b1", Hostname: "db-b1", Owner: "bob", Criticality: "medium",
		Tags: []string{}, LifecycleStatus: "active",
	}
	api := &API{store: st, revoked: newRevocationCache()}

	// Asset with no metadata history returns an empty array.
	rec := httptest.NewRecorder()
	api.assetMetadataItem(rec, iamCtxRequest(http.MethodGet, "/api/assets/metadata/host-a2/history", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "0" || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("empty history: %d total=%q body=%s", rec.Code, rec.Header().Get("X-Total-Count"), rec.Body.String())
	}

	// Two updates via the API produce two snapshots.
	for _, body := range []string{
		`{"owner":"Alice","tags":["prod","pci"],"criticality":"critical"}`,
		`{"lifecycle_status":"decommissioned","decommission_reason":"retired"}`,
	} {
		rec = httptest.NewRecorder()
		api.assetMetadataItem(rec, iamCtxRequest(http.MethodPut, "/api/assets/metadata/host-a1", body, "op-a", "operator", "tenant-a"))
		if rec.Code != http.StatusOK {
			t.Fatalf("PUT for history: %d %s", rec.Code, rec.Body.String())
		}
	}
	rec = httptest.NewRecorder()
	api.assetMetadataItem(rec, iamCtxRequest(http.MethodGet, "/api/assets/metadata/host-a1/history", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("history GET: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Total-Count") != "2" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("history headers total=%q cache=%q", rec.Header().Get("X-Total-Count"), rec.Header().Get("Cache-Control"))
	}
	var hist []store.AssetMetadataHistory
	if err := json.Unmarshal(rec.Body.Bytes(), &hist); err != nil {
		t.Fatal(err)
	}
	if len(hist) != 2 || hist[0].Action != "updated" || hist[1].Action != "updated" ||
		hist[0].ChangedBy != "op-a" || hist[1].ChangedBy != "op-a" {
		t.Fatalf("history = %+v", hist)
	}
	if hist[0].Snapshot.LifecycleStatus != "decommissioned" || hist[0].Snapshot.DecommissionReason != "retired" ||
		hist[1].Snapshot.Owner != "Alice" || len(hist[1].Snapshot.Tags) != 2 || hist[1].Snapshot.Criticality != "critical" {
		t.Fatalf("history snapshots = %+v / %+v", hist[0].Snapshot, hist[1].Snapshot)
	}

	// Deleting metadata records a deleted snapshot containing the prior values.
	rec = httptest.NewRecorder()
	api.assetMetadataItem(rec, iamCtxRequest(http.MethodDelete, "/api/assets/metadata/host-a1", "", "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE metadata: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	api.assetMetadataItem(rec, iamCtxRequest(http.MethodGet, "/api/assets/metadata/host-a1/history", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "3" {
		t.Fatalf("history after delete: %d total=%q body=%s", rec.Code, rec.Header().Get("X-Total-Count"), rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &hist); err != nil {
		t.Fatal(err)
	}
	if hist[0].Action != "deleted" || hist[0].ChangedBy != "admin-a" ||
		hist[0].Snapshot.Owner != "Alice" || hist[0].Snapshot.LifecycleStatus != "decommissioned" {
		t.Fatalf("deleted history snapshot = %+v", hist[0])
	}

	// Tenant isolation, method gate and unknown asset.
	for _, tc := range []struct {
		method, user, tenant, host string
		want                       int
	}{
		{http.MethodGet, "viewer-a", "tenant-a", "host-b1", http.StatusNotFound},
		{http.MethodGet, "viewer-b", "tenant-b", "host-a1", http.StatusNotFound},
		{http.MethodGet, "viewer-a", "tenant-a", "missing", http.StatusNotFound},
		{http.MethodPost, "admin-a", "tenant-a", "host-a1", http.StatusMethodNotAllowed},
	} {
		rec = httptest.NewRecorder()
		api.assetMetadataItem(rec, iamCtxRequest(tc.method, "/api/assets/metadata/"+tc.host+"/history", "{}", tc.user, "viewer", tc.tenant))
		if rec.Code != tc.want {
			t.Fatalf("%s history %s as %s/%s: got %d, want %d (%s)", tc.method, tc.host, tc.tenant, tc.user, rec.Code, tc.want, rec.Body.String())
		}
	}
}

func TestAssetMetadataDepartmentAssignmentFilterAndRegistry(t *testing.T) {
	st := newAssetMetadataMockStore()
	st.hostTenants["host-a1"] = "tenant-a"
	st.hostTenants["host-a2"] = "tenant-a"
	st.departments["dept-a"] = "tenant-a"
	st.departments["dept-b"] = "tenant-b"
	st.meta["host-a1"] = &store.AssetMetadata{
		HostUUID: "host-a1", Hostname: "web-a1", Criticality: "high",
		Tags: []string{}, LifecycleStatus: "active", DepartmentID: "dept-a",
	}
	st.meta["host-a2"] = &store.AssetMetadata{
		HostUUID: "host-a2", Hostname: "api-a2", Criticality: "medium",
		Tags: []string{}, LifecycleStatus: "active",
	}
	api := &API{store: st, revoked: newRevocationCache()}

	// List department filters include exact and unassigned buckets.
	rec := httptest.NewRecorder()
	api.assetMetadataList(rec, iamCtxRequest(http.MethodGet, "/api/assets/metadata?department_id=dept-a", "", "viewer", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "host-a1") || strings.Contains(rec.Body.String(), "host-a2") {
		t.Fatalf("department filter = %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	api.assetMetadataList(rec, iamCtxRequest(http.MethodGet, "/api/assets/metadata?department_id=unassigned", "", "viewer", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "host-a2") || strings.Contains(rec.Body.String(), "host-a1") {
		t.Fatalf("unassigned filter = %d %s", rec.Code, rec.Body.String())
	}

	// Cross-tenant/unknown department rejected; same-tenant assignment saved.
	rec = httptest.NewRecorder()
	api.assetMetadataItem(rec, iamCtxRequest(http.MethodPut, "/api/assets/metadata/host-a2", `{"department_id":"dept-b"}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "unknown department_id for tenant") {
		t.Fatalf("cross-tenant department PUT = %d %s", rec.Code, rec.Body.String())
	}
	if st.meta["host-a2"].DepartmentID != "" {
		t.Fatalf("rejected assignment mutated metadata: %+v", st.meta["host-a2"])
	}
	rec = httptest.NewRecorder()
	api.assetMetadataItem(rec, iamCtxRequest(http.MethodPut, "/api/assets/metadata/host-a2", `{"department_id":"dept-a"}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"department_id":"dept-a"`) {
		t.Fatalf("department PUT = %d %s", rec.Code, rec.Body.String())
	}
	if st.meta["host-a2"].DepartmentID != "dept-a" {
		t.Fatalf("assignment not persisted: %+v", st.meta["host-a2"])
	}
	rec = httptest.NewRecorder()
	api.assetMetadataItem(rec, iamCtxRequest(http.MethodPut, "/api/assets/metadata/host-a2", `{"department_id":""}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"department_id":"dept-a"`) {
		t.Fatalf("clear department PUT = %d %s", rec.Code, rec.Body.String())
	}

	// Registry export includes department_id and import validates same-tenant departments.
	rec = httptest.NewRecorder()
	api.assetRegistryExport(rec, iamCtxRequest(http.MethodGet, "/api/assets/registry/export", "", "viewer", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"department_id":"dept-a"`) {
		t.Fatalf("registry export = %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	api.assetRegistryImport(rec, iamCtxRequest(http.MethodPost, "/api/assets/registry/import", `{"assets":[{"host_uuid":"host-a2","department_id":"dept-b"}]}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "unknown department_id for tenant") {
		t.Fatalf("import cross-tenant department = %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	api.assetRegistryImport(rec, iamCtxRequest(http.MethodPost, "/api/assets/registry/import", `{"assets":[{"host_uuid":"host-a2","department_id":"dept-a"}]}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"applied":1`) || st.meta["host-a2"].DepartmentID != "dept-a" {
		t.Fatalf("import department = %d %s meta=%+v", rec.Code, rec.Body.String(), st.meta["host-a2"])
	}
}

func makeTags(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "tag" + intStr(int64(i))
	}
	return out
}
