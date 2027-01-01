package httpapi

import (
	"fmt"
	"net/http"

	"github.com/janus-cbom/janus/server/internal/store"
)

type departmentRollupEntry struct {
	DepartmentID          string `json:"department_id"`
	ParentID              string `json:"parent_id,omitempty"`
	Code                  string `json:"code"`
	Name                  string `json:"name"`
	Description           string `json:"description,omitempty"`
	Manager               string `json:"manager,omitempty"`
	CostCenter            string `json:"cost_center,omitempty"`
	Path                  string `json:"path"`
	Depth                 int    `json:"depth"`
	DirectAssets          int64  `json:"direct_assets"`
	TotalAssets           int64  `json:"total_assets"`
	DirectOpenFindings    int64  `json:"direct_open_findings"`
	TotalOpenFindings     int64  `json:"total_open_findings"`
	TotalCriticalFindings int64  `json:"total_critical_findings"`
	TotalHighFindings     int64  `json:"total_high_findings"`
}

type unassignedRollup struct {
	Assets           int64 `json:"assets"`
	OpenFindings     int64 `json:"open_findings"`
	CriticalFindings int64 `json:"critical_findings"`
	HighFindings     int64 `json:"high_findings"`
}

type orgRollupResponse struct {
	Departments []departmentRollupEntry `json:"departments"`
	Unassigned  unassignedRollup        `json:"unassigned"`
}

// orgRollup handles GET /api/org/rollup: tenant department hierarchy with
// direct and descendant-rolled-up asset/open/critical/high finding counts plus
// the unassigned asset bucket.
func (a *API) orgRollup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	departments, err := a.store.ListDepartments(r.Context(), tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	counts, err := a.store.AssetDepartmentCounts(r.Context(), tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	countByID := make(map[string]store.DepartmentAssetCount, len(counts))
	unassigned := unassignedRollup{}
	for _, c := range counts {
		if c.DepartmentID == "" {
			unassigned = unassignedRollup{
				Assets: c.Assets, OpenFindings: c.OpenFindings,
				CriticalFindings: c.CriticalFindings, HighFindings: c.HighFindings,
			}
			continue
		}
		countByID[c.DepartmentID] = c
	}
	annotated := annotateDepartments(departments)
	entries := make([]departmentRollupEntry, 0, len(annotated))
	indexByID := make(map[string]int, len(annotated))
	for _, d := range annotated {
		c := countByID[d.DepartmentID]
		entry := departmentRollupEntry{
			DepartmentID: d.DepartmentID, ParentID: d.ParentID, Code: d.Code,
			Name: d.Name, Description: d.Description, Manager: d.Manager,
			CostCenter: d.CostCenter, Path: d.Path, Depth: d.Depth,
			DirectAssets: c.Assets, TotalAssets: c.Assets,
			DirectOpenFindings: c.OpenFindings, TotalOpenFindings: c.OpenFindings,
			TotalCriticalFindings: c.CriticalFindings, TotalHighFindings: c.HighFindings,
		}
		indexByID[d.DepartmentID] = len(entries)
		entries = append(entries, entry)
	}
	// Pre-order hierarchy guarantees descendants follow ancestors, so walking
	// backwards accumulates each child's totals into its parent.
	for i := len(entries) - 1; i >= 0; i-- {
		parent := entries[i].ParentID
		if parent == "" {
			continue
		}
		parentIdx, ok := indexByID[parent]
		if !ok {
			continue
		}
		entries[parentIdx].TotalAssets += entries[i].TotalAssets
		entries[parentIdx].TotalOpenFindings += entries[i].TotalOpenFindings
		entries[parentIdx].TotalCriticalFindings += entries[i].TotalCriticalFindings
		entries[parentIdx].TotalHighFindings += entries[i].TotalHighFindings
	}
	if entries == nil {
		entries = []departmentRollupEntry{}
	}
	w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(entries)))
	writeJSON(w, http.StatusOK, orgRollupResponse{Departments: entries, Unassigned: unassigned})
}
