package httpapi

import (
	"context"
	"net/http"
	"strings"

	"github.com/janus-cbom/janus/server/internal/metrics"
)

// PermissionDefinition describes one grant in the scoped-RBAC catalog.
type PermissionDefinition struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// PermissionCatalog is the complete set of permissions a custom permission group
// may grant. Admin-only capabilities are intentionally not representable here:
// scoped sessions can never satisfy admin-gated routes.
var PermissionCatalog = []PermissionDefinition{
	{"findings:read", "View findings, overview, search, analytics, posture snapshots and baselines"},
	{"findings:write", "Update findings, baselines, views and trigger finding simulations"},
	{"cases:read", "View SOC cases and case evidence"},
	{"cases:write", "Create, triage, approve, merge and attach evidence to SOC cases"},
	{"policies:read", "View policies, compliance rules, agility scorecards and wave plans"},
	{"policies:write", "Create, import, dry-run, activate and delete policies and wave plans"},
	{"fleet:read", "View fleet configuration, profiles, agents and diagnostics"},
	{"fleet:write", "Manage fleet configuration, profiles, agent commands and diagnostics"},
	{"inventory:read", "View assets, metadata, components, certificates and migrations"},
	{"inventory:write", "Manage asset metadata, imports, migrations and certificate CSRs"},
	{"notifications:read", "View notification routes, deliveries and webhook configuration"},
	{"notifications:write", "Manage notification routes, webhook deliveries and tests"},
	{"reports:read", "View reports, exports, custom dashboards and report schedules"},
	{"reports:write", "Create exports, report schedules and custom dashboards"},
	{"compliance:read", "View compliance frameworks, reports and exception requests"},
	{"compliance:write", "Request, approve, reject and revoke compliance exceptions"},
	{"risk:read", "View risk register entries and mitigation windows"},
	{"risk:write", "Manage risk register entries and mitigation windows"},
	{"ai:read", "View LLM jobs, verdicts, suggestions, prompts and usage"},
	{"ai:write", "Run LLM analysis, prompt dry-runs and review remediation suggestions"},
	{"crypto:read", "View HSM keys and certificate operations"},
	{"crypto:write", "Generate/sign/verify HSM keys and issue certificates"},
	{"organization:read", "View departments and organization rollups"},
	{"organization:write", "Manage departments and asset department assignments"},
	{"settings:read", "View tenant settings, readiness configuration and update policy"},
	{"settings:write", "Update tenant settings, readiness configuration and retention"},
}

var validPermissions = func() map[string]bool {
	out := make(map[string]bool, len(PermissionCatalog))
	for _, p := range PermissionCatalog {
		out[p.Name] = true
	}
	return out
}()

func permissionSet(permissions []string) map[string]bool {
	set := make(map[string]bool, len(permissions))
	for _, p := range permissions {
		if p = strings.TrimSpace(p); p != "" {
			set[p] = true
		}
	}
	return set
}

// WithScopedPermissions attaches a custom permission group's grants to ctx.
func WithScopedPermissions(ctx context.Context, permissions []string) context.Context {
	return context.WithValue(ctx, ScopedPermissionsContextKey, permissionSet(permissions))
}

// WithDepartmentScope attaches a permission group's department scope to ctx.
func WithDepartmentScope(ctx context.Context, departmentID string) context.Context {
	return context.WithValue(ctx, DepartmentScopeContextKey, departmentID)
}

// DepartmentScopeFromContext returns the permission group's department scope,
// or "" when the session is tenant-wide.
func DepartmentScopeFromContext(ctx context.Context) string {
	dept, _ := ctx.Value(DepartmentScopeContextKey).(string)
	return dept
}

// departmentScopeAllowsPath limits department-scoped sessions to the asset/
// inventory and finding endpoints whose data is filtered by the department
// subtree. Tenant-wide views, overview, analytics, search, baselines, saved
// views and bulk operations remain fail-closed.
func departmentScopeAllowsPath(r *http.Request) bool {
	path := r.URL.Path
	method := r.Method
	switch {
	case path == "/api/assets" && isReadMethod(method):
		return true
	case (path == "/api/assets/metadata" || strings.HasPrefix(path, "/api/assets/metadata/")) &&
		(method == http.MethodGet || method == http.MethodPut || method == http.MethodDelete):
		return true
	case path == "/api/assets/registry/export" && isReadMethod(method):
		return true
	case path == "/api/assets/registry/import" && method == http.MethodPost:
		return true
	case path == "/api/components" && isReadMethod(method):
		return true
	case path == "/api/findings" && isReadMethod(method):
		return true
	case strings.HasPrefix(path, "/api/findings/") && strings.HasSuffix(path, "/timeline") && isReadMethod(method):
		return true
	case strings.HasPrefix(path, "/api/findings/") && strings.HasSuffix(path, "/comments") &&
		(method == http.MethodGet || method == http.MethodPost):
		return true
	case strings.HasPrefix(path, "/api/findings/") && strings.HasSuffix(path, "/assign") &&
		(method == http.MethodGet || method == http.MethodPost):
		return true
	case strings.HasPrefix(path, "/api/findings/") && strings.HasSuffix(path, "/status") && method == http.MethodPut:
		return true
	case path == "/api/cases" && (isReadMethod(method) || method == http.MethodPost):
		return true
	case strings.HasPrefix(path, "/api/cases/") &&
		path != "/api/cases/sla-policies" && !strings.HasPrefix(path, "/api/cases/sla-policies/") &&
		path != "/api/cases/approval-policy" &&
		path != "/api/cases/assignment-rules" && !strings.HasPrefix(path, "/api/cases/assignment-rules/") &&
		(method == http.MethodGet || method == http.MethodPost || method == http.MethodPut || method == http.MethodDelete):
		return true
	default:
		return false
	}
}

func scopedPermissions(ctx context.Context) (map[string]bool, bool) {
	set, ok := ctx.Value(ScopedPermissionsContextKey).(map[string]bool)
	return set, ok
}

func hasScopedPermission(ctx context.Context, permission string) bool {
	set, ok := scopedPermissions(ctx)
	return ok && permission != "" && set[permission]
}

func isReadMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

// isUnscopedPath lists authenticated self-service/control endpoints that do not
// belong to a scoped resource (credential self-service, session/tenant switch,
// WebSocket tickets and health probes).
func isUnscopedPath(path string) bool {
	return strings.HasPrefix(path, "/api/auth/") ||
		path == "/api/ws" || path == "/api/ws/ticket" ||
		path == "/api/health" || path == "/api/livez" || path == "/api/readyz" || path == "/metrics"
}

// resourceForPath maps an API path to its RBAC resource namespace.
func resourceForPath(path string) string {
	switch {
	case strings.HasPrefix(path, "/api/analytics/mitigation-windows"), strings.HasPrefix(path, "/api/risk-register"):
		return "risk"
	case strings.HasPrefix(path, "/api/cases"), strings.HasPrefix(path, "/api/case-evidence"):
		return "cases"
	case strings.HasPrefix(path, "/api/policies"), strings.HasPrefix(path, "/api/policy/"),
		strings.HasPrefix(path, "/api/agility"), strings.HasPrefix(path, "/api/waves"):
		return "policies"
	case strings.HasPrefix(path, "/api/fleet"), strings.HasPrefix(path, "/api/agents"), strings.HasPrefix(path, "/api/agent/"):
		return "fleet"
	case strings.HasPrefix(path, "/api/imports"):
		return "inventory"
	case strings.HasPrefix(path, "/api/assets"), strings.HasPrefix(path, "/api/components"),
		strings.HasPrefix(path, "/api/scan-config"), strings.HasPrefix(path, "/api/migrations"):
		return "inventory"
	case strings.HasPrefix(path, "/api/notifications"), strings.HasPrefix(path, "/api/webhooks"):
		return "notifications"
	case path == "/api/report/compliance", strings.HasPrefix(path, "/api/compliance"):
		return "compliance"
	case strings.HasPrefix(path, "/api/exports"), strings.HasPrefix(path, "/api/export"),
		strings.HasPrefix(path, "/api/reports"), strings.HasPrefix(path, "/api/dashboards"):
		return "reports"
	case strings.HasPrefix(path, "/api/llm"):
		return "ai"
	case strings.HasPrefix(path, "/api/hsm"), strings.HasPrefix(path, "/api/certificates"),
		strings.HasPrefix(path, "/api/pki"), strings.HasPrefix(path, "/api/kms"):
		return "crypto"
	case strings.HasPrefix(path, "/api/departments"), strings.HasPrefix(path, "/api/org"):
		return "organization"
	case path == "/api/retention", strings.HasPrefix(path, "/api/readiness/config"),
		path == "/api/tenant/settings", path == "/api/tenant/update-policy":
		return "settings"
	case path == "/api/audit-logs", strings.HasPrefix(path, "/api/audit-logs/"),
		strings.HasPrefix(path, "/api/audit-pack"), strings.HasPrefix(path, "/api/admin"),
		strings.HasPrefix(path, "/api/tenants"), strings.HasPrefix(path, "/api/tenant/"):
		return "admin"
	case strings.HasPrefix(path, "/api/findings"), strings.HasPrefix(path, "/api/finding-baselines"),
		strings.HasPrefix(path, "/api/overview"), strings.HasPrefix(path, "/api/search"),
		strings.HasPrefix(path, "/api/analytics"), strings.HasPrefix(path, "/api/hosts/"),
		strings.HasPrefix(path, "/api/sla/"), strings.HasPrefix(path, "/api/confidence/"),
		strings.HasPrefix(path, "/api/lab/"), strings.HasPrefix(path, "/api/sandbox/"),
		path == "/api/report.html":
		return "findings"
	default:
		return ""
	}
}

// scopedRequestPermission resolves the permission needed for a request. When
// allowAll is true the route is explicitly outside scoped-resource enforcement
// (self-service credentials, WebSocket ticket, unknown read-only routes).
func scopedRequestPermission(r *http.Request) (permission string, allowAll bool) {
	if isUnscopedPath(r.URL.Path) {
		return "", true
	}
	read := isReadMethod(r.Method)
	resource := resourceForPath(r.URL.Path)
	if resource == "" {
		return "", read
	}
	if read {
		return resource + ":read", false
	}
	return resource + ":write", false
}

func scopedRequestAllowed(r *http.Request) bool {
	perm, allowAll := scopedRequestPermission(r)
	if allowAll {
		return true
	}
	return perm != "" && hasScopedPermission(r.Context(), perm)
}

// ScopeEnforce rejects requests from custom permission-group sessions unless
// the request's resource/method is covered by one of their granted permissions.
// Unscoped built-in role sessions pass through unchanged.
func ScopeEnforce(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, scoped := scopedPermissions(r.Context()); !scoped {
			next.ServeHTTP(w, r)
			return
		}
		if scopedRequestAllowed(r) {
			if DepartmentScopeFromContext(r.Context()) != "" && !departmentScopeAllowsPath(r) {
				metrics.ObserveAuthFailure("forbidden")
				http.Error(w, "forbidden: department scope does not cover this operation", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		metrics.ObserveAuthFailure("forbidden")
		http.Error(w, "forbidden: permission scope does not allow this operation", http.StatusForbidden)
	})
}

// isAdminRequest reports whether the caller holds an unscoped built-in admin
// session. Custom permission-group sessions are never treated as admin even if
// their stored base role is admin, so inline admin checks cannot be bypassed.
func isAdminRequest(r *http.Request) bool {
	if _, scoped := scopedPermissions(r.Context()); scoped {
		return false
	}
	role, _ := r.Context().Value(RoleContextKey).(string)
	return role == "admin"
}

// canWriteRequest reports whether the caller may perform the mutation currently
// being handled. Custom permission-group sessions require the resource:write
// grant for the request path; built-in roles keep operator/admin behavior.
func canWriteRequest(r *http.Request) bool {
	if _, scoped := scopedPermissions(r.Context()); scoped {
		resource := resourceForPath(r.URL.Path)
		return resource != "" && hasScopedPermission(r.Context(), resource+":write")
	}
	role, _ := r.Context().Value(RoleContextKey).(string)
	return role == "operator" || role == "admin"
}
