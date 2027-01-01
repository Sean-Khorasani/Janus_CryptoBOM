package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

const maxFindingBaselinesPerTenant = 500

var findingLineSuffix = regexp.MustCompile(`#L[0-9]+$`)

type findingBaselineRequest struct {
	AssetRef     string     `json:"asset_ref"`
	PolicyRuleID string     `json:"policy_rule_id"`
	Algorithm    string     `json:"algorithm"`
	Reason       string     `json:"reason"`
	ExpiresAt    *time.Time `json:"expires_at"`
	TTLHours     int        `json:"ttl_hours"`
}

func normalizeFindingBaselineAssetRef(raw string) string {
	ref := strings.TrimSpace(strings.ReplaceAll(raw, `\`, "/"))
	return findingLineSuffix.ReplaceAllString(ref, "")
}

func findingBaselineFingerprint(assetRef, policyRuleID, algorithm string) string {
	sum := sha256.Sum256([]byte(assetRef + "|" + policyRuleID + "|" + algorithm))
	return hex.EncodeToString(sum[:])
}

func validBaselineText(value string, maxRunes int) bool {
	if value == "" || utf8.RuneCountInString(value) > maxRunes {
		return false
	}
	for _, r := range value {
		if r < 0x20 && r != '\t' {
			return false
		}
	}
	return true
}

// findingBaselines handles GET/POST /api/finding-baselines.
func (a *API) findingBaselines(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	switch r.Method {
	case http.MethodGet:
		statusFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status")))
		switch statusFilter {
		case "", "all":
		case "active", "expired", "revoked":
		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "status must be active, expired, revoked or all"})
			return
		}
		items, err := a.store.ListFindingBaselines(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		filtered := make([]store.FindingBaseline, 0, len(items))
		for _, item := range items {
			if statusFilter == "" || statusFilter == "all" || item.Status == statusFilter {
				filtered = append(filtered, item)
			}
		}
		w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(filtered)))
		writeJSON(w, http.StatusOK, filtered)
	case http.MethodPost:
		if !requireWriteRole(w, r) {
			return
		}
		var req findingBaselineRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		assetRef := normalizeFindingBaselineAssetRef(req.AssetRef)
		rule := strings.TrimSpace(req.PolicyRuleID)
		algorithm := strings.TrimSpace(req.Algorithm)
		reason := strings.TrimSpace(req.Reason)
		if !validBaselineText(assetRef, 1024) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "asset_ref must be 1-1024 printable characters"})
			return
		}
		if !validBaselineText(rule, 128) || !validBaselineText(algorithm, 128) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "policy_rule_id and algorithm must be 1-128 characters"})
			return
		}
		if !validBaselineText(reason, 256) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "reason must be 1-256 characters"})
			return
		}
		now := time.Now().UTC()
		if req.ExpiresAt != nil && req.TTLHours != 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "specify expires_at or ttl_hours, not both"})
			return
		}
		var expiresAt *time.Time
		if req.ExpiresAt != nil {
			if !req.ExpiresAt.After(now) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expires_at must be in the future"})
				return
			}
			t := req.ExpiresAt.UTC()
			expiresAt = &t
		} else if req.TTLHours != 0 {
			if req.TTLHours < 1 || req.TTLHours > 8760 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ttl_hours must be between 1 and 8760"})
				return
			}
			t := now.Add(time.Duration(req.TTLHours) * time.Hour)
			expiresAt = &t
		}
		existing, err := a.store.ListFindingBaselines(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		found := false
		for _, item := range existing {
			if item.AssetRef == assetRef && item.PolicyRuleID == rule && item.Algorithm == algorithm {
				found = true
				break
			}
		}
		if !found && len(existing) >= maxFindingBaselinesPerTenant {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "finding baseline limit reached (500)"})
			return
		}
		saved, err := a.store.UpsertFindingBaseline(r.Context(), &store.FindingBaseline{
			TenantID:     tenant,
			Fingerprint:  findingBaselineFingerprint(assetRef, rule, algorithm),
			AssetRef:     assetRef,
			PolicyRuleID: rule,
			Algorithm:    algorithm,
			Reason:       reason,
			ExpiresAt:    expiresAt,
		}, auditActor(r))
		if err != nil {
			writeError(w, err)
			return
		}
		expiry := "none"
		if saved.ExpiresAt != nil {
			expiry = saved.ExpiresAt.UTC().Format(time.RFC3339)
		}
		a.insertAudit(r, &store.AuditLog{
			Action:  "FINDING_BASELINE_SAVE",
			Details: fmt.Sprintf("baseline_id=%s fingerprint=%s rule=%s algorithm=%s expires_at=%s", saved.BaselineID, saved.Fingerprint, saved.PolicyRuleID, saved.Algorithm, expiry),
		})
		writeJSON(w, http.StatusOK, saved)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// findingBaselineItem handles DELETE /api/finding-baselines/{id} (revoke).
func (a *API) findingBaselineItem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	rawID := strings.TrimPrefix(r.URL.Path, "/api/finding-baselines/")
	baselineID, err := url.PathUnescape(rawID)
	if err != nil || strings.TrimSpace(baselineID) == "" || strings.Contains(baselineID, "/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "finding baseline not found"})
		return
	}
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	revoked, err := a.store.RevokeFindingBaseline(r.Context(), tenant, baselineID, auditActor(r))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "finding baseline not found"})
			return
		}
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Action:  "FINDING_BASELINE_REVOKE",
		Details: fmt.Sprintf("baseline_id=%s fingerprint=%s", revoked.BaselineID, revoked.Fingerprint),
	})
	writeJSON(w, http.StatusOK, revoked)
}
