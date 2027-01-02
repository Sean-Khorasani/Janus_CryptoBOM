package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/crisis"
	"github.com/janus-cbom/janus/server/internal/store"
)

const crisisTrafficBlocksMaxBody = 64 << 10

type crisisTrafficBlocksView struct {
	PlanID            string                `json:"plan_id"`
	Rules             []crisis.TrafficBlock `json:"rules"`
	PolicyVersion     string                `json:"policy_version"`
	ContainmentActive bool                  `json:"containment_active"`
	Effective         bool                  `json:"effective"`
}

func crisisTrafficView(plan *crisis.Plan) crisisTrafficBlocksView {
	if plan == nil {
		return crisisTrafficBlocksView{Rules: []crisis.TrafficBlock{}}
	}
	rules := append([]crisis.TrafficBlock{}, plan.TrafficBlocks...)
	return crisisTrafficBlocksView{
		PlanID:            plan.PlanID,
		Rules:             rules,
		PolicyVersion:     crisis.TrafficPolicyVersion(rules),
		ContainmentActive: plan.ContainmentPolicyVersion != "" && plan.Status != crisis.PlanStatusResolved,
		Effective:         plan.TrafficBlockingActive,
	}
}

// activeCrisisTrafficPolicyForTenant merges validated traffic block rules
// from the tenant's contained, unresolved crisis plans into the deterministic
// agent-facing policy version and normalized rule list.
func (a *API) activeCrisisTrafficPolicyForTenant(ctx context.Context, tenant string) (string, []crisis.TrafficBlock, error) {
	raw, err := a.store.ListActiveCrisisTrafficBlocks(ctx, normalizeTenant(tenant))
	if err != nil {
		return "", nil, err
	}
	normalized, err := crisis.NormalizeTrafficBlocks(raw)
	if err != nil {
		return "", nil, err
	}
	return crisis.TrafficPolicyVersion(normalized), normalized, nil
}

// crisisPlanTrafficBlocks handles /api/crisis/plans/{plan_id}/traffic-blocks.
func (a *API) crisisPlanTrafficBlocks(w http.ResponseWriter, r *http.Request, tenant, planID string) {
	plan, ok := a.loadCrisisPlanForRequest(w, r, tenant, planID)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, crisisTrafficView(plan))
	case http.MethodPut:
		if plan.Status == crisis.PlanStatusResolved {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "crisis plan is resolved; reopen it before changing traffic blocks"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, crisisTrafficBlocksMaxBody)
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		var body struct {
			Rules []crisis.TrafficBlock `json:"rules"`
		}
		if err := dec.Decode(&body); err != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				writeError(w, err)
				return
			}
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if body.Rules == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "rules array is required"})
			return
		}
		normalized, err := crisis.NormalizeTrafficBlocks(body.Rules)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		updated, err := a.store.SetCrisisPlanTrafficBlocks(r.Context(), tenant, planID, normalized)
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "crisis plan not found"})
			return
		}
		if err != nil {
			writeError(w, err)
			return
		}
		a.enrichCrisisPlanSLA(r.Context(), tenant, updated, time.Now().UTC())
		view := crisisTrafficView(updated)
		a.insertAudit(r, &store.AuditLog{
			Username: auditActor(r),
			Action:   "CRISIS_TRAFFIC_BLOCKS_UPDATE",
			Details: fmt.Sprintf("plan_id=%s rules=%d policy_version=%s effective=%t",
				planID, len(normalized), view.PolicyVersion, view.Effective),
		})
		writeJSON(w, http.StatusOK, view)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}
