package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/janus-cbom/janus/server/internal/policy"
	"github.com/janus-cbom/janus/server/internal/store"
	"gopkg.in/yaml.v3"
)

// UX-006: tenant-scoped policy update / delete / export / import. Tenant profiles
// live in the shared store (schema 50) so mutations affect only the caller's tenant;
// process-wide built-in/file profiles remain available as read-only fallbacks.

func policyVersionValid(version string) bool {
	if version == "" || strings.Contains(version, "..") {
		return false
	}
	return sanitizePolicyFilename(strings.ToLower(version)) == strings.ToLower(version)
}

// policyByVersion handles /api/policies/{version} (PUT update, DELETE) and
// /api/policies/{version}/export (GET). Operator/admin gate is at registration;
// DELETE additionally requires admin.
func (a *API) policyByVersion(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/policies/")
	parts := strings.Split(rest, "/")
	version := parts[0]
	if !policyVersionValid(version) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid policy version"})
		return
	}
	safe := sanitizePolicyFilename(strings.ToLower(version))
	tenant := TenantFromContext(r.Context())
	actor := auditActor(r)

	// GET /api/policies/{version}/export → YAML download.
	if len(parts) == 2 && parts[1] == "export" {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		p, ok := a.tenantPolicyProfile(r.Context(), tenant, version)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "policy not found"})
			return
		}
		data, err := yaml.Marshal(p)
		if err != nil {
			writeError(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/x-yaml")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%s.yaml", safe))
		_, _ = w.Write(data)
		return
	}

	// Revision history, diff, rollback, and dry-run live under this subtree.
	if len(parts) >= 2 {
		switch {
		case len(parts) == 2 && parts[1] == "revisions":
			a.policyRevisions(w, r, version)
		case len(parts) == 3 && parts[1] == "revisions":
			a.policyRevisionByID(w, r, version, parts[2])
		case len(parts) == 2 && parts[1] == "diff":
			a.policyRevisionDiff(w, r, version)
		case len(parts) == 2 && parts[1] == "bundle":
			a.policyBundle(w, r, version)
		case len(parts) == 2 && parts[1] == "rollback":
			a.policyRollback(w, r, version)
		case len(parts) == 2 && parts[1] == "proposals":
			a.policyProposals(w, r, version)
		case len(parts) == 4 && parts[1] == "proposals" && (parts[3] == "approve" || parts[3] == "reject"):
			a.policyProposalDecision(w, r, version, parts[2], parts[3])
		default:
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		}
		return
	}

	switch r.Method {
	case http.MethodPut: // create/update a tenant-local profile override
		var p policy.Profile
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}
		p.Version = version // path is authoritative
		if err := saveTenantPolicyProfileAction(r.Context(), a.store, tenant, p, actor, "update"); err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{Username: actor, Action: "UPDATE_POLICY_PROFILE", Details: "version=" + version})
		a.wsHub.BroadcastTenant(tenant, "policy_switched", map[string]string{"version": version, "action": "updated"})
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "profile": p, "tenant": tenant})

	case http.MethodDelete: // admin only
		if !isAdminRequest(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "deleting a policy requires admin role"})
			return
		}
		_, err := a.store.GetTenantPolicyProfile(r.Context(), tenant, version)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				if _, builtIn := a.engine.GetProfile(version); builtIn {
					writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "built-in policy profiles cannot be deleted; update it to create a tenant override"})
				} else {
					writeJSON(w, http.StatusNotFound, map[string]string{"error": "policy not found"})
				}
				return
			}
			writeError(w, err)
			return
		}
		if a.policyProfileActiveVersion(r.Context(), tenant) == version {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "cannot delete the active policy profile; activate another profile first"})
			return
		}
		if err := a.store.DeleteTenantPolicyProfile(r.Context(), tenant, version); err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{Username: actor, Action: "DELETE_POLICY_PROFILE", Details: "version=" + version})
		a.wsHub.BroadcastTenant(tenant, "policy_switched", map[string]string{"version": version, "action": "deleted"})
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "version": version, "tenant": tenant})

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// importPolicy handles POST /api/policies/import - accepts a YAML profile,
// validates it, and saves it as a tenant-scoped override.
func (a *API) importPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20)) // 1 MiB cap
	if err != nil {
		writeError(w, err)
		return
	}
	var p policy.Profile
	if err := yaml.Unmarshal(body, &p); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid YAML: " + err.Error()})
		return
	}
	if !policyVersionValid(p.Version) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "policy 'version' is required and must contain only [a-z0-9._-]"})
		return
	}
	tenant := TenantFromContext(r.Context())
	actor := auditActor(r)
	if err := saveTenantPolicyProfileAction(r.Context(), a.store, tenant, p, actor, "import"); err != nil {
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{Username: actor, Action: "IMPORT_POLICY_PROFILE", Details: "version=" + p.Version})
	a.wsHub.BroadcastTenant(tenant, "policy_switched", map[string]string{"version": p.Version, "action": "imported"})
	writeJSON(w, http.StatusCreated, map[string]any{"status": "ok", "profile": p, "tenant": tenant})
}
