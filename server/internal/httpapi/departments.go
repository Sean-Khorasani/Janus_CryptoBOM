package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/metrics"
	"github.com/janus-cbom/janus/server/internal/store"
)

const maxDepartmentDepth = 8

var departmentCodeRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

type departmentRequest struct {
	Code        string `json:"code"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Manager     string `json:"manager"`
	CostCenter  string `json:"cost_center"`
	ParentID    string `json:"parent_id"`
}

func requireAdminRole(w http.ResponseWriter, r *http.Request) bool {
	if !isAdminRequest(r) {
		metrics.ObserveAuthFailure("forbidden")
		http.Error(w, "forbidden: admin role required", http.StatusForbidden)
		return false
	}
	return true
}

func parseDepartmentRequest(r *http.Request) (*store.Department, string) {
	var req departmentRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&req); err != nil {
		return nil, "invalid JSON body"
	}
	req.Code = strings.ToLower(strings.TrimSpace(req.Code))
	req.Name = strings.TrimSpace(req.Name)
	req.Description = strings.TrimSpace(req.Description)
	req.Manager = strings.TrimSpace(req.Manager)
	req.CostCenter = strings.TrimSpace(req.CostCenter)
	req.ParentID = strings.TrimSpace(req.ParentID)
	if !departmentCodeRE.MatchString(req.Code) {
		return nil, "code must be 1-32 lowercase letters, digits, underscores or hyphens starting with a letter or digit"
	}
	if !validRiskText(req.Name, 120, false, false) {
		return nil, "name must be 1-120 characters without control characters"
	}
	if !validRiskText(req.Description, 500, true, true) {
		return nil, "description must be at most 500 characters"
	}
	if !validRiskText(req.Manager, 120, true, false) {
		return nil, "manager must be at most 120 characters"
	}
	if !validRiskText(req.CostCenter, 64, true, false) {
		return nil, "cost_center must be at most 64 characters"
	}
	if len(req.ParentID) > 128 {
		return nil, "parent_id must be at most 128 characters"
	}
	return &store.Department{
		Code: req.Code, Name: req.Name, Description: req.Description,
		Manager: req.Manager, CostCenter: req.CostCenter, ParentID: req.ParentID,
	}, ""
}

func validateDepartmentParent(existing []store.Department, parentID, selfID string, maxDepth int) string {
	if parentID == "" {
		return ""
	}
	byID := make(map[string]store.Department, len(existing))
	for _, d := range existing {
		byID[d.DepartmentID] = d
	}
	cur := parentID
	depth := 0
	seen := make(map[string]bool)
	for cur != "" {
		if cur == selfID || seen[cur] {
			return "department hierarchy cycle detected"
		}
		seen[cur] = true
		parent, ok := byID[cur]
		if !ok {
			return "unknown parent_id for tenant"
		}
		depth++
		if depth > maxDepth {
			return fmt.Sprintf("maximum hierarchy depth is %d", maxDepth)
		}
		cur = parent.ParentID
	}
	return ""
}

func departmentCodeTaken(existing []store.Department, code, exceptID string) bool {
	for _, d := range existing {
		if d.Code == code && d.DepartmentID != exceptID {
			return true
		}
	}
	return false
}

// annotateDepartments returns tenant departments in depth-first hierarchy
// order with computed depth and "Parent / Child" paths.
func annotateDepartments(list []store.Department) []store.Department {
	byID := make(map[string]store.Department, len(list))
	for _, d := range list {
		byID[d.DepartmentID] = d
	}
	children := make(map[string][]store.Department)
	for _, d := range list {
		parent := d.ParentID
		if parent != "" {
			if _, ok := byID[parent]; !ok {
				parent = ""
			}
		}
		children[parent] = append(children[parent], d)
	}
	out := make([]store.Department, 0, len(list))
	visited := make(map[string]bool, len(list))
	var walk func(parent, prefix string, depth int)
	walk = func(parent, prefix string, depth int) {
		for _, d := range children[parent] {
			if visited[d.DepartmentID] {
				continue
			}
			visited[d.DepartmentID] = true
			namePath := d.Name
			if prefix != "" {
				namePath = prefix + " / " + d.Name
			}
			d.Depth = depth
			d.Path = namePath
			out = append(out, d)
			walk(d.DepartmentID, namePath, depth+1)
		}
	}
	walk("", "", 0)
	for _, d := range list {
		if !visited[d.DepartmentID] {
			visited[d.DepartmentID] = true
			d.Depth = 0
			d.Path = d.Name
			out = append(out, d)
		}
	}
	return out
}

func findAnnotatedDepartment(list []store.Department, id string, fallback *store.Department) *store.Department {
	annotated := annotateDepartments(list)
	for i := range annotated {
		if annotated[i].DepartmentID == id {
			return &annotated[i]
		}
	}
	if fallback != nil {
		fallback.Depth = 0
		fallback.Path = fallback.Name
		return fallback
	}
	return nil
}

// departments handles GET/POST /api/departments.
func (a *API) departments(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	switch r.Method {
	case http.MethodGet:
		list, err := a.store.ListDepartments(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		annotated := annotateDepartments(list)
		if annotated == nil {
			annotated = []store.Department{}
		}
		w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(annotated)))
		writeJSON(w, http.StatusOK, annotated)
	case http.MethodPost:
		if !requireAdminRole(w, r) {
			return
		}
		entry, problem := parseDepartmentRequest(r)
		if problem != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
			return
		}
		existing, err := a.store.ListDepartments(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		if departmentCodeTaken(existing, entry.Code, "") {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "department code already exists"})
			return
		}
		if problem := validateDepartmentParent(existing, entry.ParentID, "", maxDepartmentDepth); problem != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
			return
		}
		actor := auditActor(r)
		entry.TenantID = tenant
		entry.CreatedBy = actor
		entry.UpdatedBy = actor
		saved, err := a.store.CreateDepartment(r.Context(), entry)
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Action:  "DEPARTMENT_CREATE",
			Details: fmt.Sprintf("department_id=%s code=%s parent_id=%s", saved.DepartmentID, saved.Code, saved.ParentID),
		})
		response := saved
		if refreshed, err := a.store.ListDepartments(r.Context(), tenant); err == nil {
			response = findAnnotatedDepartment(refreshed, saved.DepartmentID, saved)
		}
		writeJSON(w, http.StatusCreated, response)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// departmentItem handles GET/PUT/DELETE /api/departments/{department_id}.
func (a *API) departmentItem(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	rawID := strings.TrimPrefix(r.URL.Path, "/api/departments/")
	departmentID, err := url.PathUnescape(rawID)
	if err != nil || strings.TrimSpace(departmentID) == "" || strings.Contains(departmentID, "/") || len(departmentID) > 128 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "department not found"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		entry, err := a.store.GetDepartment(r.Context(), tenant, departmentID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "department not found"})
				return
			}
			writeError(w, err)
			return
		}
		if refreshed, err := a.store.ListDepartments(r.Context(), tenant); err == nil {
			entry = findAnnotatedDepartment(refreshed, departmentID, entry)
		}
		writeJSON(w, http.StatusOK, entry)
	case http.MethodPut:
		if !requireAdminRole(w, r) {
			return
		}
		entry, problem := parseDepartmentRequest(r)
		if problem != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
			return
		}
		if _, err := a.store.GetDepartment(r.Context(), tenant, departmentID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "department not found"})
				return
			}
			writeError(w, err)
			return
		}
		existing, err := a.store.ListDepartments(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		if departmentCodeTaken(existing, entry.Code, departmentID) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "department code already exists"})
			return
		}
		if problem := validateDepartmentParent(existing, entry.ParentID, departmentID, maxDepartmentDepth); problem != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
			return
		}
		entry.TenantID = tenant
		entry.DepartmentID = departmentID
		entry.UpdatedBy = auditActor(r)
		saved, err := a.store.UpdateDepartment(r.Context(), entry)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "department not found"})
				return
			}
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Action:  "DEPARTMENT_UPDATE",
			Details: fmt.Sprintf("department_id=%s code=%s parent_id=%s", saved.DepartmentID, saved.Code, saved.ParentID),
		})
		response := saved
		if refreshed, err := a.store.ListDepartments(r.Context(), tenant); err == nil {
			response = findAnnotatedDepartment(refreshed, saved.DepartmentID, saved)
		}
		writeJSON(w, http.StatusOK, response)
	case http.MethodDelete:
		if !requireAdminRole(w, r) {
			return
		}
		if _, err := a.store.GetDepartment(r.Context(), tenant, departmentID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "department not found"})
				return
			}
			writeError(w, err)
			return
		}
		existing, err := a.store.ListDepartments(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		for _, d := range existing {
			if d.ParentID == departmentID {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "department has child departments"})
				return
			}
		}
		usedByGroups, err := a.store.CountPermissionGroupsForDepartment(r.Context(), tenant, departmentID)
		if err != nil {
			writeError(w, err)
			return
		}
		if usedByGroups > 0 {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "department is used by permission groups"})
			return
		}
		deleted, err := a.store.DeleteDepartment(r.Context(), tenant, departmentID)
		if err != nil {
			writeError(w, err)
			return
		}
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "department not found"})
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Action:  "DEPARTMENT_DELETE",
			Details: fmt.Sprintf("department_id=%s", departmentID),
		})
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "department_id": departmentID})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}
