package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/janus-cbom/janus/server/internal/policy"
	"github.com/janus-cbom/janus/server/internal/store"
)

// Tenant policy revision endpoints (JT-046): immutable history snapshots with
// field-level diff and rollback. Snapshots are tenant-scoped and appended by
// create/update/import/rollback mutations.

type policyRevisionSummary struct {
	RevisionID    int64     `json:"revision_id"`
	Version       string    `json:"version"`
	Action        string    `json:"action"`
	ChangedBy     string    `json:"changed_by,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	ProfileSHA256 string    `json:"profile_sha256"`
}

type policyFieldDelta struct {
	Field string `json:"field"`
	From  any    `json:"from"`
	To    any    `json:"to"`
}

func summarizePolicyRevision(rev store.TenantPolicyRevision) policyRevisionSummary {
	sum := sha256.Sum256([]byte(rev.ProfileJSON))
	return policyRevisionSummary{
		RevisionID:    rev.RevisionID,
		Version:       rev.Version,
		Action:        rev.Action,
		ChangedBy:     rev.ChangedBy,
		CreatedAt:     rev.CreatedAt,
		ProfileSHA256: hex.EncodeToString(sum[:]),
	}
}

func decodePolicyRevision(revision *store.TenantPolicyRevision) (policy.Profile, bool) {
	if revision == nil {
		return policy.Profile{}, false
	}
	var p policy.Profile
	if err := json.Unmarshal([]byte(revision.ProfileJSON), &p); err != nil || p.Version == "" {
		return policy.Profile{}, false
	}
	return p, true
}

// policyRevisions handles GET /api/policies/{version}/revisions.
func (a *API) policyRevisions(w http.ResponseWriter, r *http.Request, version string) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := TenantFromContext(r.Context())
	_, profileErr := a.store.GetTenantPolicyProfile(r.Context(), tenant, version)
	tenantHasProfile := profileErr == nil
	if profileErr != nil && !errors.Is(profileErr, pgx.ErrNoRows) {
		writeError(w, profileErr)
		return
	}
	revs, err := a.store.ListTenantPolicyRevisions(r.Context(), tenant, version)
	if err != nil {
		writeError(w, err)
		return
	}
	builtIn := false
	if !tenantHasProfile && len(revs) == 0 {
		if _, ok := a.tenantPolicyProfile(r.Context(), tenant, version); !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "policy not found"})
			return
		}
		builtIn = true
	}
	out := make([]policyRevisionSummary, 0, len(revs))
	for _, rev := range revs {
		out = append(out, summarizePolicyRevision(rev))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":   version,
		"built_in":  builtIn,
		"revisions": out,
	})
}

// policyRevisionByID handles GET /api/policies/{version}/revisions/{id}.
func (a *API) policyRevisionByID(w http.ResponseWriter, r *http.Request, version, rawID string) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	revisionID, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || revisionID <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "revision id must be a positive integer"})
		return
	}
	tenant := TenantFromContext(r.Context())
	rev, err := a.store.GetTenantPolicyRevision(r.Context(), tenant, version, revisionID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "revision not found"})
			return
		}
		writeError(w, err)
		return
	}
	profile, ok := decodePolicyRevision(rev)
	if !ok {
		writeError(w, fmt.Errorf("policy revision %d has invalid profile JSON", revisionID))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"revision": summarizePolicyRevision(*rev),
		"profile":  profile,
	})
}

func parseRevisionQuery(raw string) (int64, error) {
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("revision id must be a positive integer")
	}
	return id, nil
}

// policyRevisionDiff handles GET /api/policies/{version}/diff?from=&to=.
// With no query parameters it compares the previous revision against the latest.
func (a *API) policyRevisionDiff(w http.ResponseWriter, r *http.Request, version string) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := TenantFromContext(r.Context())
	fromRaw := r.URL.Query().Get("from")
	toRaw := r.URL.Query().Get("to")
	var fromID, toID int64
	if (fromRaw == "") != (toRaw == "") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "from and to must both be specified"})
		return
	}
	if fromRaw == "" {
		revs, err := a.store.ListTenantPolicyRevisions(r.Context(), tenant, version)
		if err != nil {
			writeError(w, err)
			return
		}
		if len(revs) == 0 {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "no policy revisions found"})
			return
		}
		toID = revs[0].RevisionID
		fromID = revs[0].RevisionID
		if len(revs) > 1 {
			fromID = revs[1].RevisionID
		}
	} else {
		var err error
		if fromID, err = parseRevisionQuery(fromRaw); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid from: " + err.Error()})
			return
		}
		if toID, err = parseRevisionQuery(toRaw); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid to: " + err.Error()})
			return
		}
	}
	fromRev, err := a.store.GetTenantPolicyRevision(r.Context(), tenant, version, fromID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "from revision not found"})
			return
		}
		writeError(w, err)
		return
	}
	toRev, err := a.store.GetTenantPolicyRevision(r.Context(), tenant, version, toID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "to revision not found"})
			return
		}
		writeError(w, err)
		return
	}
	fromProfile, ok := decodePolicyRevision(fromRev)
	if !ok {
		writeError(w, fmt.Errorf("policy revision %d has invalid profile JSON", fromID))
		return
	}
	toProfile, ok := decodePolicyRevision(toRev)
	if !ok {
		writeError(w, fmt.Errorf("policy revision %d has invalid profile JSON", toID))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":       version,
		"from_revision": summarizePolicyRevision(*fromRev),
		"to_revision":   summarizePolicyRevision(*toRev),
		"changes":       diffPolicyProfiles(fromProfile, toProfile),
	})
}

func normalizeFrameworkMappings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func diffPolicyProfiles(from, to policy.Profile) []policyFieldDelta {
	changes := []policyFieldDelta{}
	fields := []struct {
		name string
		a, b any
	}{
		{"minimum_rsa_key_bits", from.MinimumRSAKeyBits, to.MinimumRSAKeyBits},
		{"minimum_dh_safe_prime_bits", from.MinimumDHSafePrimeBits, to.MinimumDHSafePrimeBits},
		{"require_tls_13", from.RequireTLS13, to.RequireTLS13},
		{"require_hybrid_pq_tls_13", from.RequireHybridPQTLS13, to.RequireHybridPQTLS13},
		{"preferred_kem", from.PreferredKEM, to.PreferredKEM},
		{"preferred_signature", from.PreferredSignature, to.PreferredSignature},
		{"minimum_confidence", from.MinimumConfidence, to.MinimumConfidence},
		{"effective_date", from.EffectiveDate, to.EffectiveDate},
		{"framework_mappings", normalizeFrameworkMappings(from.FrameworkMappings), normalizeFrameworkMappings(to.FrameworkMappings)},
	}
	for _, f := range fields {
		if !reflect.DeepEqual(f.a, f.b) {
			changes = append(changes, policyFieldDelta{Field: f.name, From: f.a, To: f.b})
		}
	}
	return changes
}

// policyRollback handles POST /api/policies/{version}/rollback with
// {"revision_id": N}. Rollback restores the snapshot as a new revision; it
// never rewrites history.
func (a *API) policyRollback(w http.ResponseWriter, r *http.Request, version string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		RevisionID int64 `json:"revision_id"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if err := json.Unmarshal(body, &req); err != nil || req.RevisionID <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "revision_id (positive integer) is required"})
		return
	}
	tenant := TenantFromContext(r.Context())
	actor := auditActor(r)
	rev, err := a.store.GetTenantPolicyRevision(r.Context(), tenant, version, req.RevisionID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "revision not found"})
			return
		}
		writeError(w, err)
		return
	}
	restored, ok := decodePolicyRevision(rev)
	if !ok {
		writeError(w, fmt.Errorf("policy revision %d has invalid profile JSON", req.RevisionID))
		return
	}
	restored.Version = version
	if err := saveTenantPolicyProfileAction(r.Context(), a.store, tenant, restored, actor, "rollback"); err != nil {
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "ROLLBACK_POLICY_PROFILE",
		Details:  fmt.Sprintf("version=%s revision=%d", version, req.RevisionID),
	})
	a.wsHub.BroadcastTenant(tenant, "policy_switched", map[string]string{
		"version":     version,
		"action":      "rolled_back",
		"revision_id": strconv.FormatInt(req.RevisionID, 10),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"status":                 "ok",
		"version":                version,
		"restored_from_revision": req.RevisionID,
		"profile":                restored,
		"tenant":                 tenant,
	})
}
