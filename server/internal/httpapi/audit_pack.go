package httpapi

import (
	"fmt"
	"net/http"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

const auditPackLogLimit = 500

// auditPack handles GET /api/audit-pack (admin-only): a no-store JSON bundle
// of tenant compliance evidence, policies, baselines, recent audit logs and
// posture snapshots for auditors.
func (a *API) auditPack(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	ctx := r.Context()
	tenant := TenantFromContext(ctx)
	if tenant == "" {
		tenant = "default"
	}
	overview, err := a.store.Overview(ctx, tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	findings, err := a.store.Findings(ctx, 1000, tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	exceptions, err := a.store.ListComplianceExceptionsTenant(ctx, tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	if exceptions == nil {
		exceptions = []store.ComplianceException{}
	}
	now := time.Now().UTC()
	frameworks := buildComplianceFrameworks(overview, findings, exceptions, now)
	profile := a.activeProfileForTenant(ctx)

	auditChain := map[string]any{"valid": false, "entries_checked": 0}
	if chain, err := a.store.VerifyAuditChain(ctx); err == nil && chain != nil {
		auditChain["valid"] = chain.Valid
		auditChain["entries_checked"] = chain.EntriesChecked
		if chain.BrokenAtLogID != "" {
			auditChain["broken_at_log_id"] = chain.BrokenAtLogID
		}
		if chain.Reason != "" {
			auditChain["reason"] = chain.Reason
		}
	}
	logs, err := a.store.ListAuditLogsByTenant(ctx, tenant, auditPackLogLimit)
	if err != nil {
		writeError(w, err)
		return
	}
	if logs == nil {
		logs = []store.AuditLog{}
	}
	baselines, err := a.store.ListFindingBaselines(ctx, tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	if baselines == nil {
		baselines = []store.FindingBaseline{}
	}
	snapshots, err := a.store.ListPostureSnapshots(ctx, tenant, now.AddDate(0, 0, -90), 100)
	if err != nil {
		writeError(w, err)
		return
	}
	if snapshots == nil {
		snapshots = []store.PostureSnapshot{}
	}
	revisions := []store.TenantPolicyRevision{}
	if revs, err := a.store.ListTenantPolicyRevisions(ctx, tenant, profile.Version); err == nil {
		revisions = revs
	}
	if revisions == nil {
		revisions = []store.TenantPolicyRevision{}
	}
	settings, err := a.store.GetTenantSettings(ctx, tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	if settings == nil {
		settings = store.DefaultTenantSettings(tenant)
	}

	pack := map[string]any{
		"schema_version":        "janus-audit-pack-v1",
		"generated_at":          now.Format(time.RFC3339),
		"tenant":                tenant,
		"tenant_settings":       settings,
		"policy_profile":        profile,
		"overview":              overview,
		"findings":              findings,
		"frameworks":            frameworks,
		"compliance_exceptions": exceptions,
		"finding_baselines":     baselines,
		"posture_snapshots_90d": snapshots,
		"policy_revisions":      revisions,
		"audit_chain":           auditChain,
		"audit_logs":            logs,
		"audit_log_limit":       auditPackLogLimit,
		"disclaimer":            "Audit pack is generated from current tenant-scoped state; framework mappings are not third-party certifications.",
	}
	a.insertAudit(r, &store.AuditLog{
		Action:  "AUDIT_PACK_EXPORT",
		Details: fmt.Sprintf("tenant=%s findings=%d baselines=%d audit_logs=%d frameworks=%d", tenant, len(findings), len(baselines), len(logs), len(frameworks)),
	})
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="janus-tenant-%s-audit-pack.json"`, tenant))
	writeJSON(w, http.StatusOK, pack)
}
