package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

// getSOCCaseScoped loads a tenant case and enforces department scope when the
// session is department-scoped. Out-of-scope and unassigned cases appear as 404.
func (a *API) getSOCCaseScoped(w http.ResponseWriter, r *http.Request, tenant, caseID string) (*store.SOCCase, bool) {
	entry, err := a.store.GetSOCCase(r.Context(), tenant, caseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "case not found"})
			return nil, false
		}
		writeError(w, err)
		return nil, false
	}
	scope, err := a.departmentScopeSet(r)
	if err != nil {
		writeError(w, err)
		return nil, false
	}
	if scope != nil {
		if len(scope) == 0 {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "case not found"})
			return nil, false
		}
		inScope, err := a.store.CaseInDepartmentScope(r.Context(), tenant, caseID, departmentScopeSortedIDs(scope))
		if err != nil {
			writeError(w, err)
			return nil, false
		}
		if !inScope {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "case not found"})
			return nil, false
		}
	}
	return entry, true
}

// checkCaseFindingScope validates that department-scoped case writes link at
// least one finding and only findings whose assets belong to the scope subtree.
func (a *API) checkCaseFindingScope(w http.ResponseWriter, r *http.Request, tenant string, findingIDs []string) bool {
	scope, err := a.departmentScopeSet(r)
	if err != nil {
		writeError(w, err)
		return false
	}
	if scope == nil {
		return true
	}
	if len(scope) == 0 {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "department scope no longer exists"})
		return false
	}
	if len(findingIDs) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "department-scoped cases require at least one linked finding in scope"})
		return false
	}
	outside, err := a.store.FindFindingIDsOutsideDepartments(r.Context(), tenant, findingIDs, departmentScopeSortedIDs(scope))
	if err != nil {
		writeError(w, err)
		return false
	}
	if len(outside) > 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("out-of-scope finding_ids for department: %s", strings.Join(outside, ", "))})
		return false
	}
	return true
}
