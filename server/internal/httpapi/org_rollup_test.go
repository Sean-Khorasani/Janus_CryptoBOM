package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/janus-cbom/janus/server/internal/store"
)

type orgRollupMockStore struct {
	*departmentMockStore
	counts []store.DepartmentAssetCount
}

func (m *orgRollupMockStore) AssetDepartmentCounts(_ context.Context, _ string) ([]store.DepartmentAssetCount, error) {
	return m.counts, nil
}

func TestOrgRollupAggregatesDescendantsAndUnassigned(t *testing.T) {
	st := &orgRollupMockStore{departmentMockStore: newDepartmentMockStore()}
	st.departments["tenant-a"] = []store.Department{
		{DepartmentID: "dept-root", TenantID: "tenant-a", Code: "eng", Name: "Engineering"},
		{DepartmentID: "dept-child", TenantID: "tenant-a", ParentID: "dept-root", Code: "platform", Name: "Platform"},
		{DepartmentID: "dept-gc", TenantID: "tenant-a", ParentID: "dept-child", Code: "sre", Name: "SRE"},
	}
	st.counts = []store.DepartmentAssetCount{
		{DepartmentID: "dept-root", Assets: 2, OpenFindings: 2, CriticalFindings: 1, HighFindings: 1},
		{DepartmentID: "dept-child", Assets: 3, OpenFindings: 4, CriticalFindings: 2, HighFindings: 1},
		{DepartmentID: "dept-gc", Assets: 1, OpenFindings: 1, CriticalFindings: 0, HighFindings: 1},
		{DepartmentID: "", Assets: 1, OpenFindings: 1, CriticalFindings: 0, HighFindings: 1},
	}
	api := &API{store: st}
	w := httptest.NewRecorder()
	api.orgRollup(w, iamCtxRequest(http.MethodGet, "/api/org/rollup", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "3" {
		t.Fatalf("rollup = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	var resp orgRollupResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Departments) != 3 {
		t.Fatalf("departments = %+v", resp.Departments)
	}
	byID := map[string]departmentRollupEntry{}
	for _, e := range resp.Departments {
		byID[e.DepartmentID] = e
	}
	root := byID["dept-root"]
	if root.Path != "Engineering" || root.Depth != 0 ||
		root.DirectAssets != 2 || root.TotalAssets != 6 ||
		root.DirectOpenFindings != 2 || root.TotalOpenFindings != 7 ||
		root.TotalCriticalFindings != 3 || root.TotalHighFindings != 3 {
		t.Fatalf("root rollup = %+v", root)
	}
	child := byID["dept-child"]
	if child.Path != "Engineering / Platform" || child.Depth != 1 ||
		child.DirectAssets != 3 || child.TotalAssets != 4 ||
		child.DirectOpenFindings != 4 || child.TotalOpenFindings != 5 ||
		child.TotalCriticalFindings != 2 || child.TotalHighFindings != 2 {
		t.Fatalf("child rollup = %+v", child)
	}
	gc := byID["dept-gc"]
	if gc.Path != "Engineering / Platform / SRE" || gc.Depth != 2 || gc.TotalAssets != 1 || gc.TotalOpenFindings != 1 {
		t.Fatalf("grandchild rollup = %+v", gc)
	}
	if resp.Unassigned.Assets != 1 || resp.Unassigned.OpenFindings != 1 || resp.Unassigned.CriticalFindings != 0 || resp.Unassigned.HighFindings != 1 {
		t.Fatalf("unassigned = %+v", resp.Unassigned)
	}
	w = httptest.NewRecorder()
	api.orgRollup(w, iamCtxRequest(http.MethodPost, "/api/org/rollup", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST rollup = %d", w.Code)
	}
}
