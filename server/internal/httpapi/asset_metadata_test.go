package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/store"
)

type assetMetadataMockStore struct {
	*handlerMockStore
	meta   map[string]*store.AssetMetadata
	audits []store.AuditLog
}

func newAssetMetadataMockStore() *assetMetadataMockStore {
	return &assetMetadataMockStore{
		handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}},
		meta:             map[string]*store.AssetMetadata{},
	}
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

func (m *assetMetadataMockStore) UpsertAssetMetadata(_ context.Context, meta *store.AssetMetadata, updatedBy string) error {
	c := *meta
	c.Tags = append([]string(nil), meta.Tags...)
	c.UpdatedBy = updatedBy
	m.meta[meta.HostUUID] = &c
	return nil
}

func (m *assetMetadataMockStore) DeleteAssetMetadata(_ context.Context, hostUUID string) (bool, error) {
	if _, ok := m.meta[hostUUID]; !ok {
		return false, nil
	}
	delete(m.meta, hostUUID)
	return true, nil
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

func makeTags(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "tag" + intStr(int64(i))
	}
	return out
}
