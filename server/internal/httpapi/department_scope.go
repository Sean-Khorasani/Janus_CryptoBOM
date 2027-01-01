package httpapi

import (
	"net/http"
	"sort"

	"github.com/janus-cbom/janus/server/internal/store"
)

// departmentScopeSet resolves the caller's department scope (when present) to
// the selected department plus all descendants. A nil set means the session is
// not department-scoped; an empty non-nil set means the scope root no longer
// exists and access must fail closed.
func (a *API) departmentScopeSet(r *http.Request) (map[string]bool, error) {
	root := DepartmentScopeFromContext(r.Context())
	if root == "" {
		return nil, nil
	}
	tenant := TenantFromContext(r.Context())
	departments, err := a.store.ListDepartments(r.Context(), tenant)
	if err != nil {
		return nil, err
	}
	children := map[string][]string{}
	exists := false
	for _, d := range departments {
		if d.DepartmentID == root {
			exists = true
		}
		if d.ParentID != "" {
			children[d.ParentID] = append(children[d.ParentID], d.DepartmentID)
		}
	}
	if !exists {
		return map[string]bool{}, nil
	}
	set := map[string]bool{root: true}
	stack := []string{root}
	for len(stack) > 0 {
		next := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, child := range children[next] {
			if !set[child] {
				set[child] = true
				stack = append(stack, child)
			}
		}
	}
	return set, nil
}

func departmentScopeSortedIDs(set map[string]bool) []string {
	ids := make([]string, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func (a *API) loadAssetMetadataInScope(w http.ResponseWriter, r *http.Request, hostUUID string) (*store.AssetMetadata, bool) {
	current, err := a.store.GetAssetMetadata(r.Context(), hostUUID)
	if err != nil {
		writeError(w, err)
		return nil, false
	}
	scope, err := a.departmentScopeSet(r)
	if err != nil {
		writeError(w, err)
		return nil, false
	}
	if scope != nil && !scope[current.DepartmentID] {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "asset not found"})
		return nil, false
	}
	return current, true
}
