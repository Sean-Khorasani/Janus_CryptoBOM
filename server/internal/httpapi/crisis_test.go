package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/crisis"
	"github.com/janus-cbom/janus/server/internal/orchestrator"
	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/policy"
	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/waveplan"
	"github.com/janus-cbom/janus/server/internal/ws"
)

type crisisMockStore struct {
	store.Store
	assets             []store.Asset
	metadata           []store.AssetMetadata
	findings           []store.Finding
	suggestions        []store.LLMSuggestion
	migrations         []store.Migration
	plans              map[string]*crisis.Plan
	planOrder          []string
	drills             map[string]*store.CrisisDrill
	drillOrder         []string
	rules              map[string]*store.CrisisTriggerRule
	ruleOrder          []string
	ruleSeq            int
	wavePlans          []store.WavePlan
	slaPolicies        []store.CaseSLAPolicy
	narratives         map[string]*store.CrisisNarrativeRecord
	narrativeOrder     []string
	narrativeSeq       int
	narrativeRevisions map[string][]store.CrisisNarrativeRevision
	audits             []store.AuditLog
	cases              []store.SOCCase
	commands           []*pb.MigrationCommand
	lastChangeTicket   string
	settings           *store.TenantSettings
	settingsErr        error
	windows            []store.MitigationWindow
	approvalPolicy     *store.MigrationApprovalPolicy
	policyErr          error
	policyState        map[string]string
	policyProfiles     map[string]map[string]string
	policyRevisions    int
	planSeq            int
	caseSeq            int
	routes             []store.NotificationRoute
	deliveries         []store.NotificationDelivery
	deliverySeq        int
}

func newCrisisMockStore() *crisisMockStore {
	now := time.Now().UTC()
	return &crisisMockStore{
		plans:              map[string]*crisis.Plan{},
		drills:             map[string]*store.CrisisDrill{},
		rules:              map[string]*store.CrisisTriggerRule{},
		narratives:         map[string]*store.CrisisNarrativeRecord{},
		narrativeRevisions: map[string][]store.CrisisNarrativeRevision{},
		policyState:        map[string]string{},
		policyProfiles:     map[string]map[string]string{},
		assets: []store.Asset{
			{HostUUID: "h1", Hostname: "web-1"},
			{HostUUID: "h3", Hostname: "app-1"},
			{HostUUID: "h4", Hostname: "web-2"},
		},
		metadata: []store.AssetMetadata{
			{HostUUID: "h1", Hostname: "web-1", Owner: "alice", BusinessService: "Payments", Criticality: "critical", LifecycleStatus: "active", Tags: []string{}},
			{HostUUID: "h3", Hostname: "app-1", Owner: "bob", BusinessService: "Internal", Criticality: "high", LifecycleStatus: "active", Tags: []string{}},
			{HostUUID: "h4", Hostname: "web-2", Owner: "carol", BusinessService: "Payments", Criticality: "medium", LifecycleStatus: "active", Tags: []string{}},
		},
		findings: []store.Finding{
			{FindingID: "f1", HostUUID: "h1", Hostname: "web-1", Severity: 5, Title: "RSA TLS key exchange", AssetRef: "/etc/nginx/nginx.conf:12", Algorithm: "RSA-2048", MigrationProfile: "hybrid", Status: "open", Confidence: 1.0},
			{FindingID: "f2", HostUUID: "h3", Hostname: "app-1", Severity: 4, Title: "ECDSA source key", AssetRef: "src/auth.go:10", Algorithm: "ECDSA-P256", Status: "open", Confidence: 0.8},
			{FindingID: "f3", HostUUID: "h4", Hostname: "web-2", Severity: 4, Title: "RSA source app", AssetRef: "src/app.go", Algorithm: "RSA-2048", Status: "open"},
			{FindingID: "f4", HostUUID: "h1", Hostname: "web-1", Severity: 4, Title: "PQC signature", AssetRef: "/etc/nginx/nginx.conf", Algorithm: "ML-DSA-65", Status: "open"},
			{FindingID: "f5", HostUUID: "h4", Hostname: "web-2", Severity: 4, Title: "Already remediated", AssetRef: "src/app.go", Algorithm: "RSA-2048", Status: "remediated"},
		},
		suggestions: []store.LLMSuggestion{
			{
				SuggestionID: "s1", FindingID: "f1", RecommendationType: "config_change",
				ValidationStatus: "passed", ReviewDecision: "approved", ReviewedBy: "reviewer-1",
				CandidatePatch: "--- a/etc/nginx/nginx.conf\n+++ b/etc/nginx/nginx.conf\n@@ -1 +1 @@\n-ssl_protocols TLSv1.2;\n+ssl_protocols TLSv1.3;\n",
				CreatedAt:      now,
			},
		},
		migrations: []store.Migration{
			{CommandID: "m1", HostUUID: "h1", TargetService: "nginx", State: int32(pb.MigrationStateApplying), UpdatedAt: now},
		},
		settings: &store.TenantSettings{},
	}
}

func (m *crisisMockStore) Assets(_ context.Context, _ string) ([]store.Asset, error) {
	return append([]store.Asset(nil), m.assets...), nil
}
func (m *crisisMockStore) ListAssetMetadataForTenant(_ context.Context, _ string) ([]store.AssetMetadata, error) {
	return append([]store.AssetMetadata(nil), m.metadata...), nil
}
func (m *crisisMockStore) Findings(_ context.Context, _ int, _ string) ([]store.Finding, error) {
	return append([]store.Finding(nil), m.findings...), nil
}
func (m *crisisMockStore) FindingsPaginated(_ context.Context, params store.QueryParams) ([]store.Finding, int64, error) {
	total := int64(len(m.findings))
	if params.Offset > 0 {
		return []store.Finding{}, total, nil
	}
	return append([]store.Finding(nil), m.findings...), total, nil
}
func (m *crisisMockStore) ListSuggestionsForTenant(_ context.Context, _ string) ([]store.LLMSuggestion, error) {
	return append([]store.LLMSuggestion(nil), m.suggestions...), nil
}
func (m *crisisMockStore) Migrations(_ context.Context, _ string) ([]store.Migration, error) {
	return append([]store.Migration(nil), m.migrations...), nil
}
func (m *crisisMockStore) GetSuggestionByFinding(_ context.Context, findingID string) (*store.LLMSuggestion, error) {
	for i := range m.suggestions {
		if m.suggestions[i].FindingID == findingID {
			cp := m.suggestions[i]
			return &cp, nil
		}
	}
	return nil, pgx.ErrNoRows
}
func (m *crisisMockStore) GetLatestConfigHash(_ context.Context, _, _ string) (string, error) {
	return "hash-1", nil
}
func (m *crisisMockStore) GetTenantSettings(_ context.Context, tenantID string) (*store.TenantSettings, error) {
	if m.settingsErr != nil {
		return nil, m.settingsErr
	}
	if m.settings != nil {
		cp := *m.settings
		return &cp, nil
	}
	return store.DefaultTenantSettings(tenantID), nil
}
func (m *crisisMockStore) ListMitigationWindows(_ context.Context, _ string, _, _ *time.Time) ([]store.MitigationWindow, error) {
	return append([]store.MitigationWindow(nil), m.windows...), nil
}
func (m *crisisMockStore) GetMigrationApprovalPolicy(_ context.Context, _ string) (*store.MigrationApprovalPolicy, error) {
	if m.policyErr != nil {
		return nil, m.policyErr
	}
	if m.approvalPolicy == nil {
		return nil, pgx.ErrNoRows
	}
	cp := *m.approvalPolicy
	return &cp, nil
}
func (m *crisisMockStore) GetTenantPolicyState(_ context.Context, tenantID string) (*store.TenantPolicyState, error) {
	if version := m.policyState[tenantID]; version != "" {
		return &store.TenantPolicyState{TenantID: tenantID, ActiveVersion: version}, nil
	}
	return nil, pgx.ErrNoRows
}
func (m *crisisMockStore) SetTenantPolicyState(_ context.Context, tenantID, version, _ string) error {
	m.policyState[tenantID] = version
	return nil
}
func (m *crisisMockStore) GetTenantPolicyProfile(_ context.Context, tenantID, version string) (*store.TenantPolicyProfile, error) {
	if profiles, ok := m.policyProfiles[tenantID]; ok {
		if raw, exists := profiles[version]; exists {
			return &store.TenantPolicyProfile{TenantID: tenantID, Version: version, ProfileJSON: raw}, nil
		}
	}
	return nil, pgx.ErrNoRows
}
func (m *crisisMockStore) SaveTenantPolicyProfileRevision(_ context.Context, tenantID, version, profileJSON, _, _ string) error {
	if m.policyProfiles[tenantID] == nil {
		m.policyProfiles[tenantID] = map[string]string{}
	}
	m.policyProfiles[tenantID][version] = profileJSON
	m.policyRevisions++
	return nil
}
func (m *crisisMockStore) InsertMigrationCommandWithApproval(_ context.Context, cmd *pb.MigrationCommand, _ string, requiredApprovals int, _, changeTicket string) (string, error) {
	m.lastChangeTicket = changeTicket
	m.commands = append(m.commands, cmd)
	if requiredApprovals > 0 && !cmd.DryRun {
		return "pending_approval", nil
	}
	return "queued", nil
}
func (m *crisisMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, *al)
	return nil
}

func cloneCrisisPlan(p *crisis.Plan) *crisis.Plan {
	cp := *p
	cp.Actions = append([]crisis.Action(nil), p.Actions...)
	cp.BusinessServices = append([]crisis.BusinessService(nil), p.BusinessServices...)
	cp.TrafficBlocks = append([]crisis.TrafficBlock(nil), p.TrafficBlocks...)
	return &cp
}

func crisisMockProgress(actions []crisis.Action) crisis.PlanProgress {
	var pr crisis.PlanProgress
	for _, a := range actions {
		switch a.Status {
		case crisis.ActionStatusInProgress:
			pr.InProgress++
		case crisis.ActionStatusBlocked:
			pr.Blocked++
		case crisis.ActionStatusDone:
			pr.Done++
		case crisis.ActionStatusDismissed:
			pr.Dismissed++
		default:
			pr.Open++
		}
		if a.CommandID != "" {
			pr.AutoWithCommand++
		}
		if a.CaseID != "" {
			pr.WithCase++
		}
	}
	return pr
}

func (m *crisisMockStore) CreateCrisisPlan(_ context.Context, plan *crisis.Plan) error {
	m.planSeq++
	if plan.PlanID == "" {
		plan.PlanID = fmt.Sprintf("plan-%d", m.planSeq)
	}
	if plan.CreatedAt.IsZero() {
		plan.CreatedAt = time.Now().UTC()
	}
	plan.UpdatedAt = time.Now().UTC()
	for i := range plan.Actions {
		if plan.Actions[i].ActionID == "" {
			plan.Actions[i].ActionID = fmt.Sprintf("act-%d-%d", m.planSeq, i+1)
		}
		plan.Actions[i].CreatedAt = plan.CreatedAt
		plan.Actions[i].UpdatedAt = plan.CreatedAt
	}
	plan.Progress = crisisMockProgress(plan.Actions)
	plan.RefreshTrafficState()
	m.plans[plan.PlanID] = cloneCrisisPlan(plan)
	m.planOrder = append(m.planOrder, plan.PlanID)
	return nil
}
func (m *crisisMockStore) GetCrisisPlan(_ context.Context, tenantID, planID string) (*crisis.Plan, error) {
	p, ok := m.plans[planID]
	if !ok || (tenantID != "" && p.TenantID != tenantID) {
		return nil, pgx.ErrNoRows
	}
	cp := cloneCrisisPlan(p)
	cp.Progress = crisisMockProgress(cp.Actions)
	cp.RefreshTrafficState()
	return cp, nil
}
func (m *crisisMockStore) ListCrisisPlans(_ context.Context, tenantID string) ([]crisis.Plan, error) {
	out := []crisis.Plan{}
	for i := len(m.planOrder) - 1; i >= 0; i-- {
		p := m.plans[m.planOrder[i]]
		if p == nil || (tenantID != "" && p.TenantID != tenantID) {
			continue
		}
		cp := cloneCrisisPlan(p)
		cp.Progress = crisisMockProgress(cp.Actions)
		cp.Actions = []crisis.Action{}
		out = append(out, *cp)
	}
	return out, nil
}
func (m *crisisMockStore) UpdateCrisisPlanStatus(_ context.Context, tenantID, planID, status string, now time.Time) (*crisis.Plan, error) {
	p, ok := m.plans[planID]
	if !ok || (tenantID != "" && p.TenantID != tenantID) {
		return nil, pgx.ErrNoRows
	}
	p.Status = status
	p.UpdatedAt = now.UTC()
	if status == crisis.PlanStatusResolved {
		if p.ResolvedAt == nil {
			resolved := now.UTC()
			p.ResolvedAt = &resolved
		}
	} else {
		p.ResolvedAt = nil
	}
	return m.GetCrisisPlan(context.Background(), tenantID, planID)
}
func cloneCrisisNarrativeRecord(n *store.CrisisNarrativeRecord, withReport bool) store.CrisisNarrativeRecord {
	c := *n
	if withReport {
		c.Report = append(json.RawMessage(nil), n.Report...)
	} else {
		c.Report = nil
	}
	if n.ReviewedAt != nil {
		t := *n.ReviewedAt
		c.ReviewedAt = &t
	}
	if n.EditedAt != nil {
		t := *n.EditedAt
		c.EditedAt = &t
	}
	return c
}

func (m *crisisMockStore) CreateCrisisNarrative(_ context.Context, n *store.CrisisNarrativeRecord) error {
	if n == nil {
		return fmt.Errorf("nil crisis narrative")
	}
	if n.NarrativeID == "" {
		m.narrativeSeq++
		n.NarrativeID = fmt.Sprintf("narr-%d", m.narrativeSeq)
	}
	if n.TenantID == "" {
		n.TenantID = "default"
	}
	if n.ReviewStatus == "" {
		n.ReviewStatus = "pending_review"
	}
	if n.Audience == "" {
		n.Audience = "executive"
	}
	if n.CreatedAt.IsZero() {
		n.CreatedAt = time.Now().UTC()
	}
	c := cloneCrisisNarrativeRecord(n, true)
	if len(c.Report) == 0 {
		c.Report = json.RawMessage(`{}`)
	}
	m.narratives[c.NarrativeID] = &c
	m.narrativeOrder = append([]string{c.NarrativeID}, m.narrativeOrder...)
	n.Report = nil
	return nil
}

func (m *crisisMockStore) GetCrisisNarrative(_ context.Context, tenantID, narrativeID string) (*store.CrisisNarrativeRecord, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	n, ok := m.narratives[narrativeID]
	if !ok || n.TenantID != tenantID {
		return nil, pgx.ErrNoRows
	}
	c := cloneCrisisNarrativeRecord(n, true)
	return &c, nil
}

func (m *crisisMockStore) ListCrisisNarratives(_ context.Context, tenantID, planID string, limit int) ([]store.CrisisNarrativeRecord, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	out := []store.CrisisNarrativeRecord{}
	for _, id := range m.narrativeOrder {
		n := m.narratives[id]
		if n == nil || n.TenantID != tenantID || n.PlanID != planID {
			continue
		}
		out = append(out, cloneCrisisNarrativeRecord(n, false))
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (m *crisisMockStore) ReviewCrisisNarrative(_ context.Context, tenantID, narrativeID, decision, note, actor string, now time.Time) (*store.CrisisNarrativeRecord, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	n, ok := m.narratives[narrativeID]
	if !ok || n.TenantID != tenantID {
		return nil, pgx.ErrNoRows
	}
	n.ReviewStatus = strings.ToLower(strings.TrimSpace(decision))
	n.ReviewNote = note
	n.ReviewedBy = actor
	t := now.UTC()
	n.ReviewedAt = &t
	c := cloneCrisisNarrativeRecord(n, false)
	return &c, nil
}

func (m *crisisMockStore) EditCrisisNarrative(_ context.Context, tenantID, narrativeID string, report json.RawMessage, editedBy, note string, now time.Time) (*store.CrisisNarrativeRecord, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	n, ok := m.narratives[narrativeID]
	if !ok || n.TenantID != tenantID {
		return nil, pgx.ErrNoRows
	}
	if len(report) == 0 {
		return nil, fmt.Errorf("empty crisis narrative report")
	}
	ts := now.UTC()
	n.EditCount++
	n.EditedBy = editedBy
	n.EditedAt = &ts
	n.ReviewStatus = "pending_review"
	n.ReviewNote = ""
	n.ReviewedBy = ""
	n.ReviewedAt = nil
	n.Report = append(json.RawMessage(nil), report...)
	rev := store.CrisisNarrativeRevision{
		RevisionID: fmt.Sprintf("rev-%s-%d", n.NarrativeID, n.EditCount), TenantID: n.TenantID,
		NarrativeID: n.NarrativeID, RevisionNumber: n.EditCount, EditedBy: editedBy, EditNote: note,
		Report: append(json.RawMessage(nil), report...), CreatedAt: ts,
	}
	m.narrativeRevisions[narrativeID] = append(m.narrativeRevisions[narrativeID], rev)
	c := cloneCrisisNarrativeRecord(n, true)
	return &c, nil
}

func (m *crisisMockStore) ListCrisisNarrativeRevisions(_ context.Context, tenantID, narrativeID string, limit int) ([]store.CrisisNarrativeRevision, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	n, ok := m.narratives[narrativeID]
	if !ok || n.TenantID != tenantID {
		return []store.CrisisNarrativeRevision{}, nil
	}
	revs := m.narrativeRevisions[narrativeID]
	out := []store.CrisisNarrativeRevision{}
	for i := len(revs) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, revs[i])
	}
	return out, nil
}

func (m *crisisMockStore) ListCaseSLAPolicies(_ context.Context, tenantID string) ([]store.CaseSLAPolicy, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	out := []store.CaseSLAPolicy{}
	for _, p := range m.slaPolicies {
		t := p.TenantID
		if t == "" {
			t = "default"
		}
		if t == tenantID {
			out = append(out, p)
		}
	}
	return out, nil
}

func (m *crisisMockStore) GetWavePlans(_ context.Context, tenant string) ([]store.WavePlan, error) {
	if tenant == "" {
		tenant = "default"
	}
	out := []store.WavePlan{}
	for _, p := range m.wavePlans {
		planTenant := p.TenantID
		if planTenant == "" {
			planTenant = "default"
		}
		if planTenant != tenant {
			continue
		}
		cp := p
		cp.CanaryTargets = append([]string{}, p.CanaryTargets...)
		cp.AssetIDs = append([]string{}, p.AssetIDs...)
		out = append(out, cp)
	}
	return out, nil
}

func (m *crisisMockStore) GetMigrationByCommandID(_ context.Context, _ string, commandID string) (*store.Migration, error) {
	for i := range m.migrations {
		if m.migrations[i].CommandID == commandID {
			cp := m.migrations[i]
			return &cp, nil
		}
	}
	return nil, pgx.ErrNoRows
}
func (m *crisisMockStore) ListCrisisPlansDueVerification(_ context.Context, cutoff time.Time) ([]store.CrisisPlanRef, error) {
	out := []store.CrisisPlanRef{}
	for _, planID := range m.planOrder {
		p := m.plans[planID]
		if p == nil || (p.Status != crisis.PlanStatusActive && p.Status != crisis.PlanStatusMitigating) {
			continue
		}
		due := false
		for _, action := range p.Actions {
			if action.Status == crisis.ActionStatusDismissed {
				continue
			}
			if action.VerifiedAt == nil || action.VerifiedAt.Before(cutoff) {
				due = true
				break
			}
		}
		if due {
			out = append(out, store.CrisisPlanRef{TenantID: p.TenantID, PlanID: p.PlanID})
		}
	}
	return out, nil
}

func crisisMockCriticalityRank(value string) int {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func (m *crisisMockStore) CrisisPortfolio(_ context.Context, tenantID string, now time.Time) (*store.CrisisPortfolio, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	now = now.UTC()
	out := &store.CrisisPortfolio{
		TenantID: tenantID, GeneratedAt: now, Services: []store.CrisisPortfolioService{},
		Summary: store.CrisisPortfolioSummary{
			PlansByStatus:       map[string]int64{"active": 0, "mitigating": 0, "resolved": 0},
			PlansBySeverity:     map[string]int64{"critical": 0, "high": 0},
			ActionsByStatus:     map[string]int64{"open": 0, "in_progress": 0, "blocked": 0, "done": 0, "dismissed": 0},
			ActionsByAutomation: map[string]int64{"auto": 0, "assisted": 0, "manual": 0},
		},
	}
	services := map[string]*store.CrisisPortfolioService{}
	ensureService := func(name string) *store.CrisisPortfolioService {
		if svc, ok := services[name]; ok {
			return svc
		}
		svc := &store.CrisisPortfolioService{BusinessService: name}
		services[name] = svc
		return svc
	}
	mergeCriticality := func(dst *string, value string) {
		normalized := strings.ToLower(strings.TrimSpace(value))
		if normalized != "" && crisisMockCriticalityRank(normalized) > crisisMockCriticalityRank(*dst) {
			*dst = normalized
		}
	}
	linkedCases := map[string]bool{}
	openLinkedCases := map[string]bool{}
	for _, planID := range m.planOrder {
		p := m.plans[planID]
		if p == nil || p.TenantID != tenantID {
			continue
		}
		out.Summary.PlansTotal++
		out.Summary.PlansByStatus[p.Status]++
		out.Summary.PlansBySeverity[p.Severity]++
		openPlan := p.Status != crisis.PlanStatusResolved
		if openPlan {
			out.Summary.OpenPlans++
			if p.CreatedAt.Before(now) {
				age := int64(now.Sub(p.CreatedAt).Seconds())
				if age > out.Summary.OldestOpenPlanAgeSeconds {
					out.Summary.OldestOpenPlanAgeSeconds = age
				}
			}
			if p.ContainmentPolicyVersion != "" {
				out.Summary.ContainmentActivePlans++
			}
			for _, svc := range p.BusinessServices {
				if svc.BusinessService == "" {
					continue
				}
				entry := ensureService(svc.BusinessService)
				mergeCriticality(&entry.Criticality, svc.Criticality)
				entry.Plans++
				entry.OpenFindings += int64(svc.OpenFindings)
				entry.CriticalFindings += int64(svc.CriticalFindings)
				entry.HighFindings += int64(svc.HighFindings)
				entry.AssetsAffected += int64(svc.AssetsAffected)
			}
		}
		for _, action := range p.Actions {
			out.Summary.ActionsTotal++
			out.Summary.ActionsByStatus[action.Status]++
			out.Summary.ActionsByAutomation[action.Automation]++
			if action.VerifiedAt != nil {
				out.Summary.VerifiedActions++
			}
			if action.CaseID != "" {
				linkedCases[action.CaseID] = true
			}
			if action.Status != crisis.ActionStatusDone && action.Status != crisis.ActionStatusDismissed {
				out.Summary.OpenActions++
				if action.CaseID != "" {
					openLinkedCases[action.CaseID] = true
				}
			}
			if action.Status == crisis.ActionStatusBlocked {
				out.Summary.BlockedActions++
			}
			breached := false
			if action.Status != crisis.ActionStatusDone && action.Status != crisis.ActionStatusDismissed {
				hours := 168
				switch strings.ToUpper(action.PriorityLevel) {
				case "P0":
					hours = 4
				case "P1":
					hours = 24
				case "P2":
					hours = 72
				}
				breached = now.After(p.CreatedAt.Add(time.Duration(hours) * time.Hour))
			}
			if breached {
				out.Summary.SLABreachedActions++
			}
			if openPlan && action.BusinessService != "" {
				entry := ensureService(action.BusinessService)
				mergeCriticality(&entry.Criticality, action.Criticality)
				entry.ActionsTotal++
				if action.Status != crisis.ActionStatusDone && action.Status != crisis.ActionStatusDismissed {
					entry.ActionsOpen++
				}
				if action.Status == crisis.ActionStatusBlocked {
					entry.ActionsBlocked++
				}
				if action.Status == crisis.ActionStatusDone {
					entry.ActionsDone++
				}
				if action.Automation == crisis.AutomationAuto {
					entry.AutoActions++
				}
				if breached {
					entry.SLABreachedActions++
				}
			}
		}
	}
	out.Summary.LinkedCases = int64(len(linkedCases))
	out.Summary.OpenLinkedCases = int64(len(openLinkedCases))
	list := make([]store.CrisisPortfolioService, 0, len(services))
	for _, svc := range services {
		list = append(list, *svc)
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].ActionsOpen != list[j].ActionsOpen {
			return list[i].ActionsOpen > list[j].ActionsOpen
		}
		if list[i].OpenFindings != list[j].OpenFindings {
			return list[i].OpenFindings > list[j].OpenFindings
		}
		if crisisMockCriticalityRank(list[i].Criticality) != crisisMockCriticalityRank(list[j].Criticality) {
			return crisisMockCriticalityRank(list[i].Criticality) > crisisMockCriticalityRank(list[j].Criticality)
		}
		return list[i].BusinessService < list[j].BusinessService
	})
	if len(list) > 100 {
		out.ServicesTruncated = true
		list = list[:100]
	}
	out.Services = list
	return out, nil
}

func (m *crisisMockStore) UpdateCrisisActionVerification(_ context.Context, tenantID, planID, actionID, status, lastError, note, actor string, now time.Time) (*crisis.Action, error) {
	p, ok := m.plans[planID]
	if !ok || (tenantID != "" && p.TenantID != tenantID) {
		return nil, pgx.ErrNoRows
	}
	for i := range p.Actions {
		a := &p.Actions[i]
		if a.ActionID != actionID {
			continue
		}
		a.Status = status
		a.LastError = lastError
		a.VerificationNote = note
		verifiedAt := now.UTC()
		a.VerifiedAt = &verifiedAt
		a.VerifiedBy = actor
		a.UpdatedAt = verifiedAt
		p.UpdatedAt = verifiedAt
		cp := *a
		return &cp, nil
	}
	return nil, pgx.ErrNoRows
}
func (m *crisisMockStore) SetCrisisPlanContainment(_ context.Context, tenantID, planID, policyVersion, previousVersion, actor string, now time.Time) (*crisis.Plan, error) {
	p, ok := m.plans[planID]
	if !ok || (tenantID != "" && p.TenantID != tenantID) {
		return nil, pgx.ErrNoRows
	}
	p.ContainmentPolicyVersion = policyVersion
	p.PreviousPolicyVersion = previousVersion
	if policyVersion == "" {
		p.ContainmentActivatedAt = nil
		p.ContainmentActivatedBy = ""
	} else {
		activated := now.UTC()
		p.ContainmentActivatedAt = &activated
		p.ContainmentActivatedBy = actor
	}
	p.UpdatedAt = now.UTC()
	return m.GetCrisisPlan(context.Background(), tenantID, planID)
}
func (m *crisisMockStore) SetCrisisPlanTrafficBlocks(_ context.Context, tenantID, planID string, blocks []crisis.TrafficBlock) (*crisis.Plan, error) {
	p, ok := m.plans[planID]
	if !ok || (tenantID != "" && p.TenantID != tenantID) {
		return nil, pgx.ErrNoRows
	}
	p.TrafficBlocks = append([]crisis.TrafficBlock(nil), blocks...)
	p.UpdatedAt = time.Now().UTC()
	return m.GetCrisisPlan(context.Background(), tenantID, planID)
}
func (m *crisisMockStore) ListActiveCrisisTrafficBlocks(_ context.Context, tenantID string) ([]crisis.TrafficBlock, error) {
	out := []crisis.TrafficBlock{}
	for _, id := range m.planOrder {
		p := m.plans[id]
		if p == nil || (tenantID != "" && p.TenantID != tenantID) {
			continue
		}
		if p.Status == crisis.PlanStatusResolved || p.ContainmentPolicyVersion == "" || len(p.TrafficBlocks) == 0 {
			continue
		}
		out = append(out, p.TrafficBlocks...)
	}
	return out, nil
}
func (m *crisisMockStore) UpdateCrisisAction(_ context.Context, tenantID, planID, actionID, status, commandID, caseID, lastError string) (*crisis.Action, error) {
	p, ok := m.plans[planID]
	if !ok || (tenantID != "" && p.TenantID != tenantID) {
		return nil, pgx.ErrNoRows
	}
	for i := range p.Actions {
		a := &p.Actions[i]
		if a.ActionID != actionID {
			continue
		}
		if status != "" {
			a.Status = status
		}
		if commandID != "" {
			a.CommandID = commandID
		}
		if caseID != "" {
			a.CaseID = caseID
		}
		a.LastError = lastError
		a.UpdatedAt = time.Now().UTC()
		p.UpdatedAt = a.UpdatedAt
		cp := *a
		return &cp, nil
	}
	return nil, pgx.ErrNoRows
}
func (m *crisisMockStore) CreateSOCCase(_ context.Context, c *store.SOCCase) (*store.SOCCase, error) {
	m.caseSeq++
	if c.CaseID == "" {
		c.CaseID = fmt.Sprintf("case-%d", m.caseSeq)
	}
	if c.TenantID == "" {
		c.TenantID = "default"
	}
	c.CreatedAt = time.Now().UTC()
	c.UpdatedAt = c.CreatedAt
	cp := *c
	cp.FindingIDs = append([]string(nil), c.FindingIDs...)
	m.cases = append(m.cases, cp)
	return &cp, nil
}

func (m *crisisMockStore) ListNotificationRoutes(_ context.Context, tenantID string) ([]store.NotificationRoute, error) {
	out := []store.NotificationRoute{}
	for _, r := range m.routes {
		if r.TenantID == tenantID {
			out = append(out, r)
		}
	}
	return out, nil
}

func (m *crisisMockStore) GetNotificationRoute(_ context.Context, tenantID, routeID string) (*store.NotificationRoute, error) {
	for i := range m.routes {
		if m.routes[i].RouteID == routeID && m.routes[i].TenantID == tenantID {
			cp := m.routes[i]
			return &cp, nil
		}
	}
	return nil, pgx.ErrNoRows
}

func (m *crisisMockStore) InsertNotificationDelivery(_ context.Context, d *store.NotificationDelivery) error {
	m.deliverySeq++
	if d.DeliveryID == "" {
		d.DeliveryID = fmt.Sprintf("deliv-%d", m.deliverySeq)
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = time.Now().UTC()
	}
	cp := *d
	cp.Payload = append([]byte(nil), d.Payload...)
	m.deliveries = append(m.deliveries, cp)
	return nil
}

func (m *crisisMockStore) RecordNotificationDeliveryAttempt(_ context.Context, deliveryID, status, lastError string, nextAttemptAt *time.Time, delivered bool) error {
	for i := range m.deliveries {
		if m.deliveries[i].DeliveryID == deliveryID {
			m.deliveries[i].Status = status
			m.deliveries[i].Attempts++
			m.deliveries[i].LastError = lastError
			m.deliveries[i].NextAttemptAt = nextAttemptAt
			if delivered {
				now := time.Now().UTC()
				m.deliveries[i].DeliveredAt = &now
			}
			return nil
		}
	}
	return pgx.ErrNoRows
}

func (m *crisisMockStore) RecentNotificationDelivery(_ context.Context, routeID, findingID string, since time.Time) (bool, error) {
	for _, d := range m.deliveries {
		if d.RouteID == routeID && d.FindingID == findingID && !d.CreatedAt.Before(since) && d.Status != "skipped_dedup" {
			return true, nil
		}
	}
	return false, nil
}

func (m *crisisMockStore) ListDueNotificationDeliveries(_ context.Context, _ int) ([]store.NotificationDelivery, error) {
	return nil, nil
}

func (m *crisisMockStore) CreateCrisisDrill(_ context.Context, d *store.CrisisDrill) error {
	if d == nil {
		return fmt.Errorf("nil drill")
	}
	if d.DrillID == "" {
		d.DrillID = fmt.Sprintf("drill-%d", len(m.drillOrder)+1)
	}
	c := *d
	if c.TenantID == "" {
		c.TenantID = "default"
	}
	if c.Status == "" {
		c.Status = "gaps"
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	c.Report = append(json.RawMessage(nil), d.Report...)
	d.CreatedAt = c.CreatedAt
	m.drills[c.DrillID] = &c
	m.drillOrder = append([]string{c.DrillID}, m.drillOrder...)
	return nil
}

func (m *crisisMockStore) ListCrisisDrills(_ context.Context, tenant string, limit int) ([]store.CrisisDrill, error) {
	if tenant == "" {
		tenant = "default"
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	out := []store.CrisisDrill{}
	for _, id := range m.drillOrder {
		d := m.drills[id]
		if d == nil || d.TenantID != tenant {
			continue
		}
		c := *d
		c.Report = nil
		out = append(out, c)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (m *crisisMockStore) GetCrisisDrill(_ context.Context, tenant, drillID string) (*store.CrisisDrill, error) {
	if tenant == "" {
		tenant = "default"
	}
	d, ok := m.drills[drillID]
	if !ok || d.TenantID != tenant {
		return nil, pgx.ErrNoRows
	}
	c := *d
	c.Report = append(json.RawMessage(nil), d.Report...)
	return &c, nil
}

func cloneCrisisTriggerRule(r *store.CrisisTriggerRule) store.CrisisTriggerRule {
	c := *r
	c.AffectedAlgorithms = append([]string{}, r.AffectedAlgorithms...)
	if c.AffectedAlgorithms == nil {
		c.AffectedAlgorithms = []string{}
	}
	if r.LastTriggeredAt != nil {
		t := *r.LastTriggeredAt
		c.LastTriggeredAt = &t
	}
	return c
}

func (m *crisisMockStore) ListCrisisTriggerRules(_ context.Context, tenant string) ([]store.CrisisTriggerRule, error) {
	if tenant == "" {
		tenant = "default"
	}
	out := []store.CrisisTriggerRule{}
	for _, id := range m.ruleOrder {
		r := m.rules[id]
		if r == nil || r.TenantID != tenant {
			continue
		}
		out = append(out, cloneCrisisTriggerRule(r))
	}
	return out, nil
}

func (m *crisisMockStore) GetCrisisTriggerRule(_ context.Context, tenant, ruleID string) (*store.CrisisTriggerRule, error) {
	if tenant == "" {
		tenant = "default"
	}
	r, ok := m.rules[ruleID]
	if !ok || r.TenantID != tenant {
		return nil, pgx.ErrNoRows
	}
	c := cloneCrisisTriggerRule(r)
	return &c, nil
}

func (m *crisisMockStore) UpsertCrisisTriggerRuleForTenant(_ context.Context, tenant string, r *store.CrisisTriggerRule) error {
	if r == nil {
		return fmt.Errorf("nil trigger rule")
	}
	if tenant == "" {
		tenant = "default"
	}
	if r.RuleID == "" {
		m.ruleSeq++
		r.RuleID = fmt.Sprintf("rule-%d", m.ruleSeq)
	}
	existing, exists := m.rules[r.RuleID]
	if exists && existing.TenantID != tenant {
		return pgx.ErrNoRows
	}
	for id, other := range m.rules {
		if id != r.RuleID && other.TenantID == tenant && other.Name == r.Name {
			return &pgconn.PgError{Code: "23505"}
		}
	}
	now := time.Now().UTC()
	c := cloneCrisisTriggerRule(r)
	c.TenantID = tenant
	if exists {
		c.CreatedAt = existing.CreatedAt
		c.CreatedBy = existing.CreatedBy
		c.LastTriggeredAt = existing.LastTriggeredAt
		c.LastPlanID = existing.LastPlanID
	} else if c.CreatedAt.IsZero() {
		c.CreatedAt = now
	}
	c.UpdatedAt = now
	m.rules[c.RuleID] = &c
	if !exists {
		m.ruleOrder = append([]string{c.RuleID}, m.ruleOrder...)
	}
	*r = cloneCrisisTriggerRule(&c)
	return nil
}

func (m *crisisMockStore) DeleteCrisisTriggerRule(_ context.Context, tenant, ruleID string) (bool, error) {
	if tenant == "" {
		tenant = "default"
	}
	r, ok := m.rules[ruleID]
	if !ok || r.TenantID != tenant {
		return false, nil
	}
	delete(m.rules, ruleID)
	next := m.ruleOrder[:0]
	for _, id := range m.ruleOrder {
		if id != ruleID {
			next = append(next, id)
		}
	}
	m.ruleOrder = next
	return true, nil
}

func (m *crisisMockStore) ListDueCrisisTriggerRules(_ context.Context, now time.Time) ([]store.CrisisTriggerRule, error) {
	out := []store.CrisisTriggerRule{}
	for _, id := range m.ruleOrder {
		r := m.rules[id]
		if r == nil || !r.Enabled {
			continue
		}
		if r.LastTriggeredAt != nil && r.CooldownMinutes > 0 {
			next := r.LastTriggeredAt.Add(time.Duration(r.CooldownMinutes) * time.Minute)
			if now.Before(next) {
				continue
			}
		}
		out = append(out, cloneCrisisTriggerRule(r))
		if len(out) >= 200 {
			break
		}
	}
	return out, nil
}

func (m *crisisMockStore) MarkCrisisTriggerFired(_ context.Context, tenant, ruleID, planID string, now time.Time) error {
	if tenant == "" {
		tenant = "default"
	}
	r, ok := m.rules[ruleID]
	if !ok || r.TenantID != tenant {
		return pgx.ErrNoRows
	}
	t := now.UTC()
	r.LastTriggeredAt = &t
	r.LastPlanID = planID
	r.UpdatedAt = t
	return nil
}

func newCrisisTestAPI(st *crisisMockStore) *API {
	return &API{
		store:       st,
		orch:        orchestrator.New([]byte("0123456789abcdef0123456789abcdef")),
		engine:      policy.NewEngine(policy.Profile{Version: "t", PreferredKEM: "ML-KEM-1024", PreferredSignature: "ML-DSA-87"}),
		wsHub:       ws.New(),
		revoked:     newRevocationCache(),
		disableAuth: true,
		jwtSecret:   []byte("jwt-secret-0123456789abcdef"),
	}
}

func TestCrisisScenariosAndAssessHandler(t *testing.T) {
	st := newCrisisMockStore()
	api := newCrisisTestAPI(st)

	rec := httptest.NewRecorder()
	api.crisisScenarios(rec, iamCtxRequest(http.MethodGet, "/api/crisis/scenarios", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET scenarios = %d %s", rec.Code, rec.Body.String())
	}
	var scenariosResp struct {
		SchemaVersion string            `json:"schema_version"`
		Scenarios     []crisis.Scenario `json:"scenarios"`
		Recipes       []struct {
			ID      string `json:"id"`
			Version int    `json:"version"`
		} `json:"recipes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &scenariosResp); err != nil {
		t.Fatal(err)
	}
	if scenariosResp.SchemaVersion != crisis.SchemaVersion || len(scenariosResp.Scenarios) != 4 ||
		len(scenariosResp.Recipes) != 10 || scenariosResp.Recipes[0].ID != "nginx.tls_protocols" || scenariosResp.Recipes[0].Version != 1 {
		t.Fatalf("scenarios response = %+v", scenariosResp)
	}
	rec = httptest.NewRecorder()
	api.crisisScenarios(rec, iamCtxRequest(http.MethodPost, "/api/crisis/scenarios", "{}", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST scenarios = %d, want 405", rec.Code)
	}

	assess := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		api.crisisAssess(rec, iamCtxRequest(http.MethodPost, "/api/crisis/assess", body, "op-a", "operator", "tenant-a"))
		return rec
	}
	if rec := assess("not-json"); rec.Code != http.StatusBadRequest {
		t.Fatalf("assess invalid JSON = %d", rec.Code)
	}
	if rec := assess(`{}`); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "provide scenario_id") {
		t.Fatalf("assess empty = %d %s", rec.Code, rec.Body.String())
	}
	if rec := assess(`{"scenario_id":"nope"}`); rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "crisis scenario not found") {
		t.Fatalf("assess unknown scenario = %d %s", rec.Code, rec.Body.String())
	}
	if rec := assess(`{"scenario_id":"qday_public_key","change_ticket":"` + strings.Repeat("T", 129) + `"}`); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "change_ticket") {
		t.Fatalf("assess bad ticket = %d %s", rec.Code, rec.Body.String())
	}

	// Built-in scenario assessment (read-only: no plans/audits written).
	rec = assess(`{"scenario_id":"qday_public_key"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("assess qday = %d %s", rec.Code, rec.Body.String())
	}
	var assessment crisis.Assessment
	if err := json.Unmarshal(rec.Body.Bytes(), &assessment); err != nil {
		t.Fatal(err)
	}
	if assessment.SchemaVersion != crisis.SchemaVersion || assessment.Scenario.ID != "qday_public_key" ||
		assessment.Summary.OpenFindings != 3 || assessment.Summary.AutoActions != 1 ||
		assessment.Summary.AssistedActions != 0 || assessment.Summary.ManualActions != 2 ||
		assessment.Summary.AssetsAffected != 3 || assessment.Summary.BusinessServicesAffected != 2 ||
		assessment.Summary.InFlightMigrations != 1 || assessment.Summary.TopPriorityLevel != "P0" {
		t.Fatalf("assessment = %+v", assessment)
	}
	if len(assessment.Actions) != 3 || assessment.Actions[0].FindingID != "f1" || assessment.Actions[0].Automation != crisis.AutomationAuto ||
		assessment.Actions[0].SuggestionID != "s1" || assessment.Actions[1].FindingID != "f2" ||
		assessment.Actions[1].Automation != crisis.AutomationManual || assessment.Actions[2].FindingID != "f3" ||
		len(assessment.BusinessServices) != 2 || assessment.BusinessServices[0].BusinessService != "Payments" {
		t.Fatalf("assessment actions/services = %+v / %+v", assessment.Actions, assessment.BusinessServices)
	}
	if len(st.plans) != 0 || len(st.audits) != 0 {
		t.Fatalf("assess must be read-only: plans=%d audits=%d", len(st.plans), len(st.audits))
	}

	// Custom scenario matches a custom-algorithm finding; config file has no
	// suggestion so it is classified as assisted.
	st.findings = append(st.findings, store.Finding{
		FindingID: "f6", HostUUID: "h3", Hostname: "app-1", Severity: 3, Title: "Custom algorithm",
		AssetRef: "/etc/custom/custom.conf", Algorithm: "X-CUSTOM-99", Status: "open",
	})
	rec = assess(`{"affected_algorithms":["x-custom"],"title":"Vendor break"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("assess custom = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &assessment); err != nil {
		t.Fatal(err)
	}
	if assessment.Scenario.ID != "custom" || assessment.Scenario.Name != "Vendor break" ||
		assessment.Summary.OpenFindings != 1 || len(assessment.Actions) != 1 ||
		assessment.Actions[0].FindingID != "f6" || assessment.Actions[0].Automation != crisis.AutomationAssisted {
		t.Fatalf("custom assessment = %+v", assessment)
	}
}

func TestCrisisPlanLifecycleStatusAndActionUpdates(t *testing.T) {
	st := newCrisisMockStore()
	api := newCrisisTestAPI(st)
	do := func(method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		iamReq := iamCtxRequest(method, path, body, "op-a", "operator", "tenant-a")
		if strings.HasPrefix(path, "/api/crisis/plans/") {
			api.crisisPlanByID(rec, iamReq)
		} else {
			api.crisisPlans(rec, iamReq)
		}
		return rec
	}

	if rec := do(http.MethodPost, "/api/crisis/plans", "not-json"); rec.Code != http.StatusBadRequest {
		t.Fatalf("create invalid JSON = %d", rec.Code)
	}
	if rec := do(http.MethodPost, "/api/crisis/plans", `{"scenario_id":"nope"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("create unknown scenario = %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPost, "/api/crisis/plans", `{"scenario_id":"qday_public_key","title":"`+strings.Repeat("x", 161)+`"}`); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "title must be") {
		t.Fatalf("create long title = %d %s", rec.Code, rec.Body.String())
	}

	rec := do(http.MethodPost, "/api/crisis/plans", `{"scenario_id":"qday_public_key","change_ticket":" CHG-9 "}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create plan = %d %s", rec.Code, rec.Body.String())
	}
	var plan crisis.Plan
	if err := json.Unmarshal(rec.Body.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	if plan.PlanID != "plan-1" || plan.Title != "Q-Day public-key break" || plan.Status != crisis.PlanStatusActive ||
		plan.ChangeTicket != "CHG-9" || plan.CreatedBy != "op-a" || plan.SchemaVersion != crisis.SchemaVersion ||
		len(plan.Actions) != 3 || plan.Progress.Open != 3 || plan.Actions[0].ActionID == "" ||
		plan.Actions[1].ActionID == "" || plan.Actions[2].ActionID == "" {
		t.Fatalf("created plan = %+v", plan)
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CRISIS_PLAN_CREATE" ||
		!strings.Contains(last.Details, "plan_id=plan-1") || !strings.Contains(last.Details, "scenario=qday_public_key") ||
		!strings.Contains(last.Details, "actions=3 auto=1 assisted=0 manual=2") || !strings.Contains(last.Details, "services=2") {
		t.Fatalf("create audit = %+v", last)
	}
	manualActionID := plan.Actions[1].ActionID

	// List and detail.
	rec = do(http.MethodGet, "/api/crisis/plans", "")
	if rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "1" {
		t.Fatalf("list plans = %d hdr=%q %s", rec.Code, rec.Header().Get("X-Total-Count"), rec.Body.String())
	}
	var listed []crisis.Plan
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil || len(listed) != 1 || listed[0].PlanID != "plan-1" {
		t.Fatalf("listed plans = %+v err=%v", listed, err)
	}
	rec = do(http.MethodGet, "/api/crisis/plans/plan-1", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("get plan = %d %s", rec.Code, rec.Body.String())
	}
	rec = do(http.MethodGet, "/api/crisis/plans/missing", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("get missing plan = %d", rec.Code)
	}
	if rec := do(http.MethodPost, "/api/crisis/plans/plan-1", "{}"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST plan item = %d", rec.Code)
	}

	// Plan status validation and transitions.
	if rec := do(http.MethodPut, "/api/crisis/plans/plan-1", "not-json"); rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT plan invalid JSON = %d", rec.Code)
	}
	if rec := do(http.MethodPut, "/api/crisis/plans/plan-1", `{"status":"bogus"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT plan invalid status = %d", rec.Code)
	}
	rec = do(http.MethodPut, "/api/crisis/plans/plan-1", `{"status":"mitigating"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"mitigating"`) {
		t.Fatalf("PUT plan mitigating = %d %s", rec.Code, rec.Body.String())
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CRISIS_PLAN_STATUS" || !strings.Contains(last.Details, "plan_id=plan-1 status=mitigating") {
		t.Fatalf("plan status audit = %+v", last)
	}
	rec = do(http.MethodPut, "/api/crisis/plans/plan-1", `{"status":"resolved"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT plan resolved = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &plan); err != nil || plan.Status != crisis.PlanStatusResolved || plan.ResolvedAt == nil {
		t.Fatalf("resolved plan = %+v err=%v", plan, err)
	}
	if rec := do(http.MethodPost, "/api/crisis/plans/plan-1/execute", `{}`); rec.Code != http.StatusConflict {
		t.Fatalf("execute resolved plan = %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPost, "/api/crisis/plans/plan-1/cases", `{}`); rec.Code != http.StatusConflict {
		t.Fatalf("cases resolved plan = %d %s", rec.Code, rec.Body.String())
	}
	rec = do(http.MethodPut, "/api/crisis/plans/plan-1", `{"status":"active"}`)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"resolved_at"`) {
		t.Fatalf("reopen plan = %d %s", rec.Code, rec.Body.String())
	}

	// Action status updates.
	if rec := do(http.MethodPut, "/api/crisis/plans/plan-1/actions/"+manualActionID, `{"status":"nope"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT action invalid status = %d", rec.Code)
	}
	if rec := do(http.MethodPut, "/api/crisis/plans/plan-1/actions/"+manualActionID, `{"status":"blocked","last_error":"bad\nline"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT action control char error = %d %s", rec.Code, rec.Body.String())
	}
	rec = do(http.MethodPut, "/api/crisis/plans/plan-1/actions/"+manualActionID, `{"status":"blocked","last_error":"waiting for vendor"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT action blocked = %d %s", rec.Code, rec.Body.String())
	}
	var updatedAction crisis.Action
	if err := json.Unmarshal(rec.Body.Bytes(), &updatedAction); err != nil || updatedAction.Status != crisis.ActionStatusBlocked ||
		updatedAction.LastError != "waiting for vendor" || updatedAction.ActionID != manualActionID {
		t.Fatalf("updated action = %+v err=%v", updatedAction, err)
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CRISIS_ACTION_STATUS" || !strings.Contains(last.Details, "action_id="+manualActionID+" status=blocked") {
		t.Fatalf("action status audit = %+v", last)
	}
	rec = do(http.MethodPut, "/api/crisis/plans/plan-1/actions/"+manualActionID, `{"status":"done"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT action done = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &updatedAction); err != nil || updatedAction.Status != crisis.ActionStatusDone || updatedAction.LastError != "waiting for vendor" {
		t.Fatalf("done action preserves error = %+v err=%v", updatedAction, err)
	}
	if rec := do(http.MethodPut, "/api/crisis/plans/plan-1/actions/missing", `{"status":"done"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("PUT missing action = %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodGet, "/api/crisis/plans/plan-1/actions/"+manualActionID, ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET action = %d", rec.Code)
	}
	if rec := do(http.MethodGet, "/api/crisis/plans/plan-1/unknown", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown plan subroute = %d", rec.Code)
	}
}

func TestCrisisPlanExecuteAutoActions(t *testing.T) {
	st := newCrisisMockStore()
	api := newCrisisTestAPI(st)
	createPlan := func(ticket string) crisis.Plan {
		t.Helper()
		rec := httptest.NewRecorder()
		body := `{"scenario_id":"qday_public_key"`
		if ticket != "" {
			body += `,"change_ticket":"` + ticket + `"`
		}
		body += `}`
		api.crisisPlans(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans", body, "op-a", "operator", "tenant-a"))
		if rec.Code != http.StatusCreated {
			t.Fatalf("create plan = %d %s", rec.Code, rec.Body.String())
		}
		var plan crisis.Plan
		if err := json.Unmarshal(rec.Body.Bytes(), &plan); err != nil {
			t.Fatal(err)
		}
		return plan
	}
	execute := func(planID, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		api.crisisPlanByID(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans/"+planID+"/execute", body, "op-a", "operator", "tenant-a"))
		return rec
	}

	plan := createPlan("CHG-9")
	if rec := execute("plan-1", `not-json`); rec.Code != http.StatusBadRequest {
		t.Fatalf("execute invalid JSON = %d", rec.Code)
	}
	if rec := execute("plan-1", `{"change_ticket":"`+strings.Repeat("T", 129)+`"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("execute bad ticket = %d", rec.Code)
	}
	if rec := execute("missing", `{}`); rec.Code != http.StatusNotFound {
		t.Fatalf("execute missing plan = %d", rec.Code)
	}
	rec := httptest.NewRecorder()
	api.crisisPlanByID(rec, iamCtxRequest(http.MethodGet, "/api/crisis/plans/plan-1/execute", "", "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET execute = %d", rec.Code)
	}

	// Default dry-run enqueues the single auto action, audits and links command.
	rec = execute("plan-1", `{}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("execute dry-run = %d %s", rec.Code, rec.Body.String())
	}
	var resp crisisExecuteResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.DryRun || resp.Attempted != 1 || resp.Enqueued != 1 || resp.Blocked != 0 || resp.Skipped != 0 ||
		len(resp.Results) != 1 || resp.Results[0].ActionID != plan.Actions[0].ActionID ||
		resp.Results[0].Status != "enqueued" || resp.Results[0].CommandID == "" {
		t.Fatalf("execute response = %+v", resp)
	}
	if len(st.commands) != 1 || !st.commands[0].DryRun || st.lastChangeTicket != "CHG-9" {
		t.Fatalf("commands = %+v ticket=%q", st.commands, st.lastChangeTicket)
	}
	storedPlan, _ := st.GetCrisisPlan(context.Background(), "tenant-a", "plan-1")
	if storedPlan.Actions[0].Status != crisis.ActionStatusInProgress || storedPlan.Actions[0].CommandID != resp.Results[0].CommandID ||
		storedPlan.Progress.InProgress != 1 || storedPlan.Progress.AutoWithCommand != 1 {
		t.Fatalf("stored plan after execute = %+v", storedPlan)
	}
	sawExecuteAudit, sawApplyAudit := false, false
	for _, al := range st.audits {
		if al.Action == "CRISIS_PLAN_EXECUTE" && strings.Contains(al.Details, "plan_id=plan-1") &&
			strings.Contains(al.Details, "dry_run=true attempted=1 enqueued=1 blocked=0 skipped=0") {
			sawExecuteAudit = true
		}
		if al.Action == "LLM_APPLY_REMEDIATION" && strings.Contains(al.Details, "change_ticket=CHG-9") {
			sawApplyAudit = true
		}
	}
	if !sawExecuteAudit || !sawApplyAudit {
		t.Fatalf("audits = %+v", st.audits)
	}

	// Re-executing skips an already-commanded action.
	rec = execute("plan-1", `{}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("execute repeat = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Attempted != 0 || resp.Enqueued != 0 || resp.Skipped != 1 || len(resp.Results) != 1 ||
		resp.Results[0].Status != "skipped" || !strings.Contains(resp.Results[0].Reason, "already has a migration command") || len(st.commands) != 1 {
		t.Fatalf("repeat execute = %+v commands=%d", resp, len(st.commands))
	}

	// Explicit non-auto action is reported skipped.
	rec = execute("plan-1", `{"action_ids":["`+plan.Actions[1].ActionID+`"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("execute filter manual = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Attempted != 0 || resp.Enqueued != 0 || resp.Skipped != 1 || len(resp.Results) != 1 ||
		resp.Results[0].Status != "skipped" || !strings.Contains(resp.Results[0].Reason, "not automatic") {
		t.Fatalf("filter manual execute = %+v", resp)
	}

	// Missing suggestion marks the action blocked with a reason.
	plan2 := createPlan("")
	st.suggestions = nil
	rec = execute(plan2.PlanID, `{}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("execute missing suggestion = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Attempted != 1 || resp.Enqueued != 0 || resp.Blocked != 1 || len(resp.Results) != 1 ||
		resp.Results[0].Status != crisis.ActionStatusBlocked || resp.Results[0].HTTPStatus != http.StatusConflict ||
		!strings.Contains(resp.Results[0].Reason, "suggestion not found") {
		t.Fatalf("blocked execute = %+v", resp)
	}
	storedPlan2, _ := st.GetCrisisPlan(context.Background(), "tenant-a", plan2.PlanID)
	if storedPlan2.Actions[0].Status != crisis.ActionStatusBlocked || !strings.Contains(storedPlan2.Actions[0].LastError, "suggestion not found") {
		t.Fatalf("stored blocked plan = %+v", storedPlan2)
	}

	// Active execution requires step-up when auth is enabled, then succeeds
	// with step-up bypassed (disableAuth) as a non-dry-run command.
	now := time.Now().UTC()
	st.suggestions = []store.LLMSuggestion{{
		SuggestionID: "s-active", FindingID: "f1", RecommendationType: "config_change",
		ValidationStatus: "passed", ReviewDecision: "approved", ReviewedBy: "reviewer-1",
		CandidatePatch: "--- a/etc/nginx/nginx.conf\n+++ b/etc/nginx/nginx.conf\n@@ -1 +1 @@\n-ssl_protocols TLSv1.2;\n+ssl_protocols TLSv1.3;\n",
		CreatedAt:      now,
	}}
	plan3 := createPlan("CHG-ACTIVE")
	api.disableAuth = false
	rec = execute(plan3.PlanID, `{"dry_run":false}`)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "step_up_required") || len(st.commands) != 1 {
		t.Fatalf("active execute without step-up = %d %s commands=%d", rec.Code, rec.Body.String(), len(st.commands))
	}
	api.disableAuth = true
	rec = execute(plan3.PlanID, `{"dry_run":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("active execute = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.DryRun || resp.Enqueued != 1 || len(st.commands) != 2 || st.commands[1].DryRun {
		t.Fatalf("active execute response = %+v commands=%+v", resp, st.commands)
	}
}

func TestCrisisRecipeAutoClassificationAndExecution(t *testing.T) {
	st := newCrisisMockStore()
	st.findings = []store.Finding{
		{
			FindingID: "f-rec", HostUUID: "h1", Hostname: "web-1", Severity: 4, Title: "Legacy TLS protocol",
			AssetRef: "/etc/nginx/nginx.conf:8", Algorithm: "TLSv1.1", MigrationProfile: "hybrid", Status: "open", Confidence: 0.9,
		},
	}
	st.suggestions = nil
	api := newCrisisTestAPI(st)
	createPlan := func(body string) crisis.Plan {
		t.Helper()
		rec := httptest.NewRecorder()
		api.crisisPlans(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans", body, "op-a", "operator", "tenant-a"))
		if rec.Code != http.StatusCreated {
			t.Fatalf("create plan = %d %s", rec.Code, rec.Body.String())
		}
		var p crisis.Plan
		if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	execute := func(planID, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		api.crisisPlanByID(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans/"+planID+"/execute", body, "op-a", "operator", "tenant-a"))
		return rec
	}

	plan := createPlan(`{"scenario_id":"tls_downgrade","change_ticket":"CHG-R"}`)
	if len(plan.Actions) != 1 {
		t.Fatalf("plan actions = %+v", plan.Actions)
	}
	action := plan.Actions[0]
	if action.FindingID != "f-rec" || action.Automation != crisis.AutomationAuto || action.RecipeID != "nginx.tls_protocols" ||
		action.RecipeVersion != 1 || action.RecipeTitle != "Nginx TLS 1.3 protocols" || action.SuggestionID != "" ||
		action.Service != "nginx" || action.ConfigPath != "/etc/nginx/nginx.conf" ||
		!strings.Contains(action.AutomationReason, "deterministic recipe nginx.tls_protocols v1") ||
		len(action.RecommendedSteps) != 3 || !strings.Contains(action.RecommendedSteps[0], "deterministic recipe") ||
		!strings.Contains(string(action.RecipePayload), `"schema":"janus-recipe-v1"`) ||
		!strings.Contains(string(action.RecipePayload), `"recipe_id":"nginx.tls_protocols"`) {
		t.Fatalf("recipe action = %+v payload=%s", action, string(action.RecipePayload))
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CRISIS_PLAN_CREATE" || !strings.Contains(last.Details, "auto=1") {
		t.Fatalf("plan create audit = %+v", last)
	}

	// Dry-run execution enqueues the deterministic recipe payload as a signed
	// migration command without needing an LLM suggestion.
	rec := execute(plan.PlanID, `{}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("execute recipe dry-run = %d %s", rec.Code, rec.Body.String())
	}
	var resp crisisExecuteResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Enqueued != 1 || resp.Blocked != 0 || len(resp.Results) != 1 || resp.Results[0].Status != "enqueued" {
		t.Fatalf("recipe execute response = %+v", resp)
	}
	if len(st.commands) != 1 || !st.commands[0].DryRun || st.commands[0].TargetService != "nginx" ||
		st.commands[0].ConfigPath != "/etc/nginx/nginx.conf" ||
		st.commands[0].PatchUnifiedDiff != string(action.RecipePayload) || st.lastChangeTicket != "CHG-R" {
		t.Fatalf("recipe command = %+v ticket=%q", st.commands, st.lastChangeTicket)
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CRISIS_PLAN_EXECUTE" {
		// CRISIS_RECIPE_ENQUEUE is written before the outer execute audit.
		t.Fatalf("last audit = %+v", last)
	}
	sawRecipeAudit := false
	for _, al := range st.audits {
		if al.Action == "CRISIS_RECIPE_ENQUEUE" && strings.Contains(al.Details, "recipe_id=nginx.tls_protocols recipe_version=1") &&
			strings.Contains(al.Details, "host=h1 service=nginx config=/etc/nginx/nginx.conf") &&
			strings.Contains(al.Details, "dry_run=true change_ticket=CHG-R") {
			sawRecipeAudit = true
		}
	}
	if !sawRecipeAudit {
		t.Fatalf("missing CRISIS_RECIPE_ENQUEUE audit in %+v", st.audits)
	}

	// Active execution applies approval policy and records pending approval.
	st.approvalPolicy = &store.MigrationApprovalPolicy{RequiredApprovals: 2}
	api.disableAuth = true
	plan2 := createPlan(`{"scenario_id":"tls_downgrade","change_ticket":"CHG-R2"}`)
	rec = execute(plan2.PlanID, `{"dry_run":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("execute recipe active = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.DryRun || resp.Enqueued != 1 || len(st.commands) != 2 || st.commands[1].DryRun || st.lastChangeTicket != "CHG-R2" {
		t.Fatalf("active recipe execute = %+v commands=%+v", resp, st.commands)
	}
	sawApprovalAudit := false
	for _, al := range st.audits {
		if al.Action == "CRISIS_RECIPE_ENQUEUE" && strings.Contains(al.Details, "dry_run=false change_ticket=CHG-R2") &&
			strings.Contains(al.Details, "approval_status=pending approval_required=2") {
			sawApprovalAudit = true
		}
	}
	if !sawApprovalAudit {
		t.Fatalf("missing active recipe approval audit in %+v", st.audits)
	}

	// Active recipe execution obeys maintenance/blackout and change-ticket gates.
	st.approvalPolicy = nil
	now := time.Now().UTC()
	st.windows = []store.MitigationWindow{{WindowID: "wb", Label: "Freeze", Kind: "blackout", StartsAt: now.Add(-time.Hour), EndsAt: now.Add(time.Hour)}}
	plan3 := createPlan(`{"scenario_id":"tls_downgrade"}`)
	rec = execute(plan3.PlanID, `{"dry_run":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("execute recipe blackout = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Enqueued != 0 || resp.Blocked != 1 || len(resp.Results) != 1 || resp.Results[0].Status != crisis.ActionStatusBlocked ||
		resp.Results[0].HTTPStatus != http.StatusConflict || !strings.Contains(resp.Results[0].Reason, "blackout window") || len(st.commands) != 2 {
		t.Fatalf("blackout recipe execute = %+v commands=%d", resp, len(st.commands))
	}
	stored3, _ := st.GetCrisisPlan(context.Background(), "tenant-a", plan3.PlanID)
	if stored3.Actions[0].Status != crisis.ActionStatusBlocked || !strings.Contains(stored3.Actions[0].LastError, "blackout window") {
		t.Fatalf("stored blackout plan = %+v", stored3.Actions[0])
	}
	st.windows = nil
	st.settings = &store.TenantSettings{RequireChangeTicket: true}
	plan4 := createPlan(`{"scenario_id":"tls_downgrade"}`)
	rec = execute(plan4.PlanID, `{"dry_run":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("execute recipe ticket gate = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Enqueued != 0 || resp.Blocked != 1 || len(resp.Results) != 1 || !strings.Contains(resp.Results[0].Reason, "change ticket") || len(st.commands) != 2 {
		t.Fatalf("ticket gate recipe execute = %+v commands=%d", resp, len(st.commands))
	}
}

func TestCrisisContainmentActivationAndRevert(t *testing.T) {
	st := newCrisisMockStore()
	api := newCrisisTestAPI(st)
	createPlan := func(body string) crisis.Plan {
		t.Helper()
		rec := httptest.NewRecorder()
		api.crisisPlans(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans", body, "op-a", "operator", "tenant-a"))
		if rec.Code != http.StatusCreated {
			t.Fatalf("create plan = %d %s", rec.Code, rec.Body.String())
		}
		var p crisis.Plan
		if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	post := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		api.crisisPlanByID(rec, iamCtxRequest(http.MethodPost, path, "", "op-a", "operator", "tenant-a"))
		return rec
	}

	plan := createPlan(`{"scenario_id":"qday_public_key"}`)
	if rec := post("/api/crisis/plans/plan-1/containment/activate"); rec.Code != http.StatusOK {
		t.Fatalf("activate = %d %s", rec.Code, rec.Body.String())
	}
	var contained crisis.Plan
	rec := post("/api/crisis/plans/plan-1/containment/activate")
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "already active") {
		t.Fatalf("second activate = %d %s", rec.Code, rec.Body.String())
	}
	// First activation response was consumed above; fetch plan via GET.
	rec = httptest.NewRecorder()
	api.crisisPlanByID(rec, iamCtxRequest(http.MethodGet, "/api/crisis/plans/plan-1", "", "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("get plan = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &contained); err != nil {
		t.Fatal(err)
	}
	if contained.PlanID != plan.PlanID || contained.ContainmentPolicyVersion != "crisis-plan-1" ||
		contained.PreviousPolicyVersion != "t" || contained.ContainmentActivatedBy != "op-a" ||
		contained.ContainmentActivatedAt == nil {
		t.Fatalf("contained plan = %+v", contained)
	}
	if st.policyState["tenant-a"] != "crisis-plan-1" || st.policyRevisions != 1 {
		t.Fatalf("policy state = %q revisions=%d", st.policyState["tenant-a"], st.policyRevisions)
	}
	rawProfile := st.policyProfiles["tenant-a"]["crisis-plan-1"]
	if rawProfile == "" {
		t.Fatal("containment policy profile was not saved")
	}
	var saved policy.Profile
	if err := json.Unmarshal([]byte(rawProfile), &saved); err != nil {
		t.Fatalf("decode containment profile: %v", err)
	}
	if saved.Version != "crisis-plan-1" || saved.PreferredKEM != "ML-KEM-1024" ||
		len(saved.DeniedAlgorithms) != len(contained.Scenario.AffectedAlgorithms) ||
		saved.DeniedAlgorithms[0] != "RSA" || saved.DeniedAlgorithms[1] != "ECDSA" {
		t.Fatalf("containment profile = %+v", saved)
	}
	foundAudit := false
	for _, al := range st.audits {
		if al.Action == "CRISIS_CONTAINMENT_ACTIVATE" && strings.Contains(al.Details, "plan_id=plan-1 policy_version=crisis-plan-1 previous_version=t") &&
			strings.Contains(al.Details, "denied_algorithms=RSA,ECDSA") {
			foundAudit = true
		}
	}
	if !foundAudit {
		t.Fatalf("missing containment activation audit in %+v", st.audits)
	}

	// Revert restores the previous built-in engine profile and clears plan state.
	rec = post("/api/crisis/plans/plan-1/containment/revert")
	if rec.Code != http.StatusOK {
		t.Fatalf("revert = %d %s", rec.Code, rec.Body.String())
	}
	var reverted crisis.Plan
	if err := json.Unmarshal(rec.Body.Bytes(), &reverted); err != nil {
		t.Fatal(err)
	}
	if reverted.ContainmentPolicyVersion != "" || reverted.PreviousPolicyVersion != "" ||
		reverted.ContainmentActivatedAt != nil || reverted.ContainmentActivatedBy != "" {
		t.Fatalf("reverted plan = %+v", reverted)
	}
	if st.policyState["tenant-a"] != "t" {
		t.Fatalf("policy state after revert = %q, want t", st.policyState["tenant-a"])
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CRISIS_CONTAINMENT_REVERT" ||
		!strings.Contains(last.Details, "plan_id=plan-1 restored_version=t containment_version=crisis-plan-1") {
		t.Fatalf("revert audit = %+v", last)
	}
	if rec := post("/api/crisis/plans/plan-1/containment/revert"); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "no active containment policy") {
		t.Fatalf("repeat revert = %d %s", rec.Code, rec.Body.String())
	}

	// Merge scenario deny patterns with an existing tenant policy's deny list
	// and revert to that tenant policy profile.
	baseProfile := policy.Profile{Version: "base-v1", PreferredKEM: "ML-KEM-1024", PreferredSignature: "ML-DSA-87", DeniedAlgorithms: []string{"MD5"}}
	baseRaw, _ := json.Marshal(baseProfile)
	st.policyProfiles["tenant-a"]["base-v1"] = string(baseRaw)
	st.policyState["tenant-a"] = "base-v1"
	plan2 := createPlan(`{"scenario_id":"rsa_broken"}`)
	rec = post("/api/crisis/plans/" + plan2.PlanID + "/containment/activate")
	if rec.Code != http.StatusOK {
		t.Fatalf("activate plan2 = %d %s", rec.Code, rec.Body.String())
	}
	var saved2 policy.Profile
	if err := json.Unmarshal([]byte(st.policyProfiles["tenant-a"]["crisis-"+plan2.PlanID]), &saved2); err != nil {
		t.Fatal(err)
	}
	if saved2.Version != "crisis-"+plan2.PlanID || len(saved2.DeniedAlgorithms) != 4 ||
		saved2.DeniedAlgorithms[0] != "RSA" || saved2.DeniedAlgorithms[1] != "PKCS#1" ||
		saved2.DeniedAlgorithms[2] != "PKCS1" || saved2.DeniedAlgorithms[3] != "MD5" || saved2.PreferredSignature != "ML-DSA-87" {
		t.Fatalf("merged containment profile = %+v", saved2)
	}
	// Active policy changed externally -> revert refuses to overwrite it.
	st.policyState["tenant-a"] = "base-v1"
	if rec := post("/api/crisis/plans/" + plan2.PlanID + "/containment/revert"); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "active policy changed") {
		t.Fatalf("revert after external change = %d %s", rec.Code, rec.Body.String())
	}
	st.policyState["tenant-a"] = "crisis-" + plan2.PlanID
	rec = post("/api/crisis/plans/" + plan2.PlanID + "/containment/revert")
	if rec.Code != http.StatusOK {
		t.Fatalf("revert plan2 = %d %s", rec.Code, rec.Body.String())
	}
	if st.policyState["tenant-a"] != "base-v1" {
		t.Fatalf("policy state after plan2 revert = %q", st.policyState["tenant-a"])
	}

	// Resolved plans cannot activate containment; missing previous profile blocks revert.
	plan3 := createPlan(`{"scenario_id":"qday_public_key"}`)
	rec = httptest.NewRecorder()
	api.crisisPlanByID(rec, iamCtxRequest(http.MethodPut, "/api/crisis/plans/"+plan3.PlanID, `{"status":"resolved"}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("resolve plan3 = %d %s", rec.Code, rec.Body.String())
	}
	if rec := post("/api/crisis/plans/" + plan3.PlanID + "/containment/activate"); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "resolved") {
		t.Fatalf("activate resolved plan = %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	api.crisisPlanByID(rec, iamCtxRequest(http.MethodPut, "/api/crisis/plans/"+plan3.PlanID, `{"status":"active"}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusOK || post("/api/crisis/plans/"+plan3.PlanID+"/containment/activate").Code != http.StatusOK {
		t.Fatalf("activate reopened plan failed")
	}
	delete(st.policyProfiles["tenant-a"], "base-v1")
	if rec := post("/api/crisis/plans/" + plan3.PlanID + "/containment/revert"); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "no longer available") {
		t.Fatalf("revert missing previous profile = %d %s", rec.Code, rec.Body.String())
	}

	// Method, route and tenant gates.
	rec = httptest.NewRecorder()
	api.crisisPlanByID(rec, iamCtxRequest(http.MethodGet, "/api/crisis/plans/plan-1/containment/activate", "", "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET containment = %d", rec.Code)
	}
	if rec := post("/api/crisis/plans/missing/containment/activate"); rec.Code != http.StatusNotFound {
		t.Fatalf("missing plan containment = %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	api.crisisPlanByID(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans/plan-1/containment/bogus", "", "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("bogus containment action = %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	api.crisisPlanByID(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans/plan-1/containment/activate", "", "op-b", "operator", "tenant-b"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant containment = %d", rec.Code)
	}
}

func TestCrisisPlanNotifyPreviewDispatchDedupAndGuards(t *testing.T) {
	st := newCrisisMockStore()
	api := newCrisisTestAPI(st)
	rec := httptest.NewRecorder()
	api.crisisPlans(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans", `{"scenario_id":"qday_public_key"}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create plan = %d %s", rec.Code, rec.Body.String())
	}
	var plan crisis.Plan
	if err := json.Unmarshal(rec.Body.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	notifyURL := "/api/crisis/plans/" + plan.PlanID + "/notify"
	doNotify := func(method, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		api.crisisPlanByID(rec, iamCtxRequest(method, notifyURL, body, "op-a", "operator", "tenant-a"))
		return rec
	}
	if rec := doNotify(http.MethodGet, ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET notify = %d, want 405", rec.Code)
	}
	if rec := doNotify(http.MethodPost, "{bad"); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad JSON notify = %d, want 400", rec.Code)
	}
	if rec := doNotify(http.MethodPost, `{"event":"bogus"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad event notify = %d, want 400", rec.Code)
	}
	if rec := doNotify(http.MethodPost, `{"route_ids":[""]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("blank route id notify = %d, want 400", rec.Code)
	}
	many := make([]string, 51)
	for i := range many {
		many[i] = fmt.Sprintf("r-%d", i)
	}
	rawMany, _ := json.Marshal(map[string]any{"route_ids": many})
	if rec := doNotify(http.MethodPost, string(rawMany)); rec.Code != http.StatusBadRequest {
		t.Fatalf("too many route ids notify = %d, want 400", rec.Code)
	}
	if rec := doNotify(http.MethodPost, `{"route_ids":["missing-route"]}`); rec.Code != http.StatusNotFound {
		t.Fatalf("missing route id notify = %d, want 404", rec.Code)
	}
	rec = httptest.NewRecorder()
	api.crisisPlanByID(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans/missing/notify", `{}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing plan notify = %d, want 404", rec.Code)
	}

	// Dry-run renders the alert without sending or recording deliveries.
	rec = doNotify(http.MethodPost, `{"dry_run":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("dry-run notify = %d %s", rec.Code, rec.Body.String())
	}
	var resp crisisNotifyResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.DryRun || resp.Event != "summary" || resp.Severity != 5 ||
		resp.FindingID != "crisis-"+plan.PlanID+"-summary" ||
		resp.Delivered != 0 || resp.Queued != 0 || resp.Skipped != 0 || resp.Failed != 0 || len(resp.Results) != 0 {
		t.Fatalf("dry-run notify response = %+v", resp)
	}
	if !strings.HasPrefix(resp.Alert.Title, "Crypto crisis plan: ") || resp.Alert.PolicyRule != "JANUS-CRISIS-PLAN" ||
		resp.Alert.Hostname != "crisis-response" || resp.Alert.HostUUID != plan.PlanID ||
		resp.Alert.TenantID != "tenant-a" || !strings.Contains(resp.Alert.Algorithm, "RSA") ||
		!strings.Contains(resp.Alert.Description, "Plan "+plan.PlanID+" (active)") ||
		!strings.Contains(resp.Alert.Description, "Containment: inactive") ||
		!strings.Contains(resp.Alert.Description, "Top actions:") {
		t.Fatalf("dry-run alert = %+v", resp.Alert)
	}
	if len(st.deliveries) != 0 {
		t.Fatalf("dry-run created deliveries: %+v", st.deliveries)
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CRISIS_PLAN_NOTIFY" ||
		!strings.Contains(last.Details, "plan_id="+plan.PlanID+" event=summary tenant=tenant-a dry_run=true route_ids=all delivered=0 queued=0 skipped=0 failed=0 finding_id=crisis-"+plan.PlanID+"-summary") {
		t.Fatalf("dry-run audit = %+v", last)
	}

	// Active containment state is rendered in containment events.
	activated := time.Now().UTC().Truncate(time.Second)
	stored := st.plans[plan.PlanID]
	stored.ContainmentPolicyVersion = "crisis-" + plan.PlanID
	stored.PreviousPolicyVersion = "t"
	stored.ContainmentActivatedBy = "op-a"
	stored.ContainmentActivatedAt = &activated

	var slackCalls int
	var slackBody string
	slackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slackCalls++
		var buf strings.Builder
		if _, err := io.Copy(&buf, r.Body); err == nil {
			slackBody = buf.String()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer slackSrv.Close()
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failSrv.Close()
	st.routes = []store.NotificationRoute{
		{RouteID: "r-slack", TenantID: "tenant-a", Name: "SOC Slack", Channel: "slack", Target: slackSrv.URL, MinSeverity: 4, DedupMinutes: 60, Enabled: true},
		{RouteID: "r-disabled", TenantID: "tenant-a", Name: "Disabled", Channel: "webhook", Target: "https://example.invalid", MinSeverity: 1, Enabled: false},
		{RouteID: "r-high", TenantID: "tenant-a", Name: "Too high min", Channel: "webhook", Target: "https://example.invalid", MinSeverity: 6, Enabled: true},
		{RouteID: "r-err", TenantID: "tenant-a", Name: "Failing", Channel: "slack", Target: failSrv.URL, MinSeverity: 1, DedupMinutes: 0, Enabled: true},
		{RouteID: "r-other-tenant", TenantID: "tenant-b", Name: "Other", Channel: "slack", Target: slackSrv.URL, MinSeverity: 1, Enabled: true},
	}
	api.notifyClient = slackSrv.Client()

	// Cross-tenant route id is not found.
	if rec := doNotify(http.MethodPost, `{"route_ids":["r-other-tenant"]}`); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant route id notify = %d, want 404", rec.Code)
	}

	rec = doNotify(http.MethodPost, `{"event":"containment"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("containment notify = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Event != "containment" || resp.FindingID != "crisis-"+plan.PlanID+"-containment" ||
		resp.Delivered != 1 || resp.Queued != 0 || resp.Skipped != 2 || resp.Failed != 1 || len(resp.Results) != 4 {
		t.Fatalf("containment notify response = %+v", resp)
	}
	if !strings.HasPrefix(resp.Alert.Title, "Crypto crisis containment: ") || resp.Alert.PolicyRule != "JANUS-CRISIS-CONTAINMENT" ||
		!strings.Contains(resp.Alert.Description, "Containment: active crisis-"+plan.PlanID+" (previous t) by op-a at "+activated.Format("2006-01-02T15:04:05Z")) {
		t.Fatalf("containment alert = %+v", resp.Alert)
	}
	outcomes := map[string]int{}
	for i, outcome := range resp.Results {
		outcomes[outcome.RouteID] = i
		if outcome.RouteID == "r-other-tenant" {
			t.Fatalf("other tenant route delivered: %+v", resp.Results)
		}
	}
	if o := resp.Results[outcomes["r-slack"]]; o.Status != "success" || o.Channel != "slack" || o.DeliveryID == "" || o.Error != "" {
		t.Fatalf("slack outcome = %+v", o)
	}
	if o := resp.Results[outcomes["r-disabled"]]; o.Status != "skipped" || o.Reason != "disabled" {
		t.Fatalf("disabled outcome = %+v", o)
	}
	if o := resp.Results[outcomes["r-high"]]; o.Status != "skipped" || o.Reason != "severity_below_minimum" {
		t.Fatalf("severity outcome = %+v", o)
	}
	if o := resp.Results[outcomes["r-err"]]; o.Status != "retrying" || o.DeliveryID == "" || !strings.Contains(o.Error, "status 500") {
		t.Fatalf("error outcome = %+v", o)
	}
	if slackCalls != 1 || !strings.Contains(slackBody, "Crypto crisis containment:") ||
		!strings.Contains(slackBody, resp.FindingID) || !strings.Contains(slackBody, "JANUS-CRISIS-CONTAINMENT") {
		t.Fatalf("slack calls=%d body=%s", slackCalls, slackBody)
	}
	if len(st.deliveries) != 2 {
		t.Fatalf("deliveries = %+v, want 2", st.deliveries)
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CRISIS_PLAN_NOTIFY" ||
		!strings.Contains(last.Details, "event=containment tenant=tenant-a dry_run=false route_ids=all delivered=1 queued=0 skipped=2 failed=1") {
		t.Fatalf("containment audit = %+v", last)
	}

	// A repeated event is deduplicated for the slack route.
	rec = doNotify(http.MethodPost, `{"event":"containment"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("dedup notify = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Delivered != 0 || resp.Skipped != 3 || resp.Failed != 1 {
		t.Fatalf("dedup notify response = %+v", resp)
	}
	for _, outcome := range resp.Results {
		if outcome.RouteID == "r-slack" && (outcome.Status != "skipped" || outcome.Reason != "deduplicated") {
			t.Fatalf("dedup slack outcome = %+v", outcome)
		}
	}
	if slackCalls != 1 {
		t.Fatalf("slack calls after dedup = %d, want 1", slackCalls)
	}

	// Route filter + ignore_dedup sends only the selected route immediately.
	rec = doNotify(http.MethodPost, `{"event":"containment","route_ids":["r-slack"],"ignore_dedup":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("filtered notify = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Delivered != 1 || resp.Skipped != 0 || resp.Failed != 0 || len(resp.Results) != 1 || resp.Results[0].RouteID != "r-slack" {
		t.Fatalf("filtered notify response = %+v", resp)
	}
	if slackCalls != 2 {
		t.Fatalf("slack calls after ignore_dedup = %d, want 2", slackCalls)
	}
	if last := st.audits[len(st.audits)-1]; !strings.Contains(last.Details, "route_ids=r-slack delivered=1") {
		t.Fatalf("filtered audit = %+v", last)
	}

	// Verification event renders with its own rule/dedup key.
	rec = doNotify(http.MethodPost, `{"event":"verification","dry_run":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("verification preview = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.FindingID != "crisis-"+plan.PlanID+"-verification" ||
		!strings.HasPrefix(resp.Alert.Title, "Crypto crisis verification: ") ||
		resp.Alert.PolicyRule != "JANUS-CRISIS-VERIFY" {
		t.Fatalf("verification alert = %+v", resp)
	}
}

func TestCrisisVerificationAutoCloseAndCommandStates(t *testing.T) {
	st := newCrisisMockStore()
	api := newCrisisTestAPI(st)
	createPlan := func(body string) crisis.Plan {
		t.Helper()
		rec := httptest.NewRecorder()
		api.crisisPlans(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans", body, "op-a", "operator", "tenant-a"))
		if rec.Code != http.StatusCreated {
			t.Fatalf("create plan = %d %s", rec.Code, rec.Body.String())
		}
		var p crisis.Plan
		if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	verify := func(planID string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		api.crisisPlanByID(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans/"+planID+"/verify", "", "op-a", "operator", "tenant-a"))
		return rec
	}
	decodeVerify := func(rec *httptest.ResponseRecorder) crisisVerifyResponse {
		t.Helper()
		if rec.Code != http.StatusOK {
			t.Fatalf("verify = %d %s", rec.Code, rec.Body.String())
		}
		var resp crisisVerifyResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		return resp
	}
	findFinding := func(id string) *store.Finding {
		for i := range st.findings {
			if st.findings[i].FindingID == id {
				return &st.findings[i]
			}
		}
		return nil
	}

	plan := createPlan(`{"scenario_id":"qday_public_key"}`)
	if len(plan.Actions) != 3 {
		t.Fatalf("plan actions = %d, want 3", len(plan.Actions))
	}
	if rec := verify("missing"); rec.Code != http.StatusNotFound {
		t.Fatalf("verify missing plan = %d", rec.Code)
	}
	rec := httptest.NewRecorder()
	api.crisisPlanByID(rec, iamCtxRequest(http.MethodGet, "/api/crisis/plans/"+plan.PlanID+"/verify", "", "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET verify = %d", rec.Code)
	}

	// Initial verification: all findings still open, nothing closed.
	resp := decodeVerify(verify(plan.PlanID))
	if resp.Checked != 3 || resp.Open != 3 || resp.Verified != 0 || resp.Blocked != 0 ||
		resp.InProgress != 0 || resp.Reopened != 0 || resp.AutoResolved || resp.PlanStatus != crisis.PlanStatusActive {
		t.Fatalf("initial verify response = %+v", resp)
	}
	if len(resp.Results) != 3 || resp.Results[0].Outcome != "open" || resp.Results[0].FindingStatus != "open" ||
		!strings.Contains(resp.Results[0].Note, "still open") {
		t.Fatalf("initial verify results = %+v", resp.Results)
	}
	if resp.Plan == nil || resp.Plan.Progress.Open != 3 {
		t.Fatalf("initial verify plan = %+v", resp.Plan)
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CRISIS_PLAN_VERIFY" ||
		!strings.Contains(last.Details, "plan_id=plan-1 checked=3 verified=0 blocked=0 in_progress=0 reopened=0 open=3 dismissed=0 auto_resolved=false") {
		t.Fatalf("verify audit = %+v", last)
	}

	// Execute the auto action (dry-run) so it has a linked command, then mark the
	// linked migration succeeded and two findings remediated.
	rec = httptest.NewRecorder()
	api.crisisPlanByID(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans/plan-1/execute", `{}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("execute = %d %s", rec.Code, rec.Body.String())
	}
	var execResp crisisExecuteResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &execResp); err != nil || len(execResp.Results) != 1 || execResp.Results[0].CommandID == "" {
		t.Fatalf("execute response = %+v err=%v", execResp, err)
	}
	cmdID := execResp.Results[0].CommandID
	st.migrations = append(st.migrations, store.Migration{CommandID: cmdID, HostUUID: "h1", TargetService: "nginx", State: int32(pb.MigrationStateSucceeded)})
	findFinding("f1").Status = "remediated"
	findFinding("f2").Status = "remediated"

	resp = decodeVerify(verify(plan.PlanID))
	if resp.Verified != 2 || resp.Open != 1 || resp.AutoResolved || resp.PlanStatus != crisis.PlanStatusActive {
		t.Fatalf("partial verify response = %+v", resp)
	}
	if resp.Results[0].Outcome != "verified" || resp.Results[0].Status != crisis.ActionStatusDone ||
		resp.Results[0].FindingStatus != "remediated" || resp.Results[0].CommandState != "succeeded" ||
		!strings.Contains(resp.Results[0].Note, "finding f1 is remediated; migration "+cmdID+" succeeded") {
		t.Fatalf("verified f1 result = %+v", resp.Results[0])
	}
	if resp.Results[1].Outcome != "verified" || resp.Results[1].Status != crisis.ActionStatusDone || resp.Results[1].FindingStatus != "remediated" {
		t.Fatalf("verified f2 result = %+v", resp.Results[1])
	}
	if resp.Results[2].Outcome != "open" || resp.Results[2].Status != crisis.ActionStatusOpen {
		t.Fatalf("open f3 result = %+v", resp.Results[2])
	}
	if resp.Plan.Progress.Done != 2 || resp.Plan.Progress.Open != 1 {
		t.Fatalf("partial verify progress = %+v", resp.Plan.Progress)
	}

	// Regression: a remediated finding reappears -> done action is reopened.
	findFinding("f1").Status = "open"
	resp = decodeVerify(verify(plan.PlanID))
	if resp.Reopened != 1 || resp.Verified != 1 || resp.Open != 1 {
		t.Fatalf("regression verify response = %+v", resp)
	}
	if resp.Results[0].Outcome != "reopened" || resp.Results[0].PreviousStatus != crisis.ActionStatusDone ||
		resp.Results[0].Status != crisis.ActionStatusOpen || !strings.Contains(resp.Results[0].Note, "still open; action reopened") {
		t.Fatalf("reopened f1 result = %+v", resp.Results[0])
	}

	// Close everything -> plan auto-resolves.
	findFinding("f1").Status = "remediated"
	findFinding("f3").Status = "remediated"
	resp = decodeVerify(verify(plan.PlanID))
	if resp.Verified != 3 || !resp.AutoResolved || resp.PlanStatus != crisis.PlanStatusResolved ||
		resp.Plan == nil || resp.Plan.ResolvedAt == nil || resp.Plan.Progress.Done != 3 {
		t.Fatalf("auto-resolve verify response = %+v", resp)
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CRISIS_PLAN_VERIFY" || !strings.Contains(last.Details, "verified=3") || !strings.Contains(last.Details, "auto_resolved=true") {
		t.Fatalf("auto-resolve audit = %+v", last)
	}
	if rec := verify(plan.PlanID); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "resolved") {
		t.Fatalf("verify resolved plan = %d %s", rec.Code, rec.Body.String())
	}

	// Reopen and reset findings to exercise linked command failure/pending/
	// dry-run/success states and manual/dismissed handling on a new plan.
	rec = httptest.NewRecorder()
	api.crisisPlanByID(rec, iamCtxRequest(http.MethodPut, "/api/crisis/plans/plan-1", `{"status":"active"}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("reopen plan1 = %d %s", rec.Code, rec.Body.String())
	}
	for _, id := range []string{"f1", "f2", "f3"} {
		findFinding(id).Status = "open"
	}
	plan2 := createPlan(`{"scenario_id":"qday_public_key"}`)
	rec = httptest.NewRecorder()
	api.crisisPlanByID(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans/"+plan2.PlanID+"/execute", `{}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("execute plan2 = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &execResp); err != nil || len(execResp.Results) != 1 {
		t.Fatalf("execute plan2 response = %+v err=%v", execResp, err)
	}
	cmd2 := execResp.Results[0].CommandID
	appendMig := func(state int32, dryRun bool, lastErr string) {
		st.migrations = append(st.migrations, store.Migration{CommandID: cmd2, HostUUID: "h1", TargetService: "nginx", State: state, DryRun: dryRun, LastError: lastErr})
	}
	// Replace any existing cmd2 entry then test failed state.
	removeMig := func(id string) {
		out := st.migrations[:0]
		for _, m := range st.migrations {
			if m.CommandID != id {
				out = append(out, m)
			}
		}
		st.migrations = out
	}
	removeMig(cmd2)
	appendMig(int32(pb.MigrationStateFailed), false, "reload failed")
	resp = decodeVerify(verify(plan2.PlanID))
	if resp.Blocked != 1 || resp.Open != 2 || resp.Results[0].Outcome != "blocked" ||
		resp.Results[0].Status != crisis.ActionStatusBlocked || resp.Results[0].CommandState != "failed" ||
		resp.Results[0].Note != "linked migration "+cmd2+" failed; finding f1 is still open" {
		t.Fatalf("failed command verify = %+v", resp)
	}
	plan2Stored, _ := st.GetCrisisPlan(context.Background(), "tenant-a", plan2.PlanID)
	if !strings.Contains(plan2Stored.Actions[0].LastError, "migration "+cmd2+" failed: reload failed") ||
		plan2Stored.Actions[0].VerifiedBy != "op-a" || plan2Stored.Actions[0].VerifiedAt == nil {
		t.Fatalf("failed action persisted = %+v", plan2Stored.Actions[0])
	}

	// Rolling back -> blocked with rolling_back state.
	removeMig(cmd2)
	appendMig(int32(pb.MigrationStateRollingBack), false, "tls verification failed")
	resp = decodeVerify(verify(plan2.PlanID))
	if resp.Blocked != 1 || resp.Results[0].Status != crisis.ActionStatusBlocked ||
		!strings.Contains(resp.Results[0].Note, "rolling_back") {
		t.Fatalf("rolling back verify = %+v", resp)
	}
	plan2Stored, _ = st.GetCrisisPlan(context.Background(), "tenant-a", plan2.PlanID)
	if !strings.Contains(plan2Stored.Actions[0].LastError, "rolling_back: tls verification failed") {
		t.Fatalf("rolling back action error = %+v", plan2Stored.Actions[0])
	}

	// Applying -> in_progress and clears previous error.
	removeMig(cmd2)
	appendMig(int32(pb.MigrationStateApplying), false, "")
	resp = decodeVerify(verify(plan2.PlanID))
	if resp.InProgress != 1 || resp.Blocked != 0 || resp.Results[0].Outcome != "in_progress" ||
		resp.Results[0].Status != crisis.ActionStatusInProgress || !strings.Contains(resp.Results[0].Note, "is applying") {
		t.Fatalf("applying verify = %+v", resp)
	}
	plan2Stored, _ = st.GetCrisisPlan(context.Background(), "tenant-a", plan2.PlanID)
	if plan2Stored.Actions[0].LastError != "" {
		t.Fatalf("applying action error not cleared = %+v", plan2Stored.Actions[0])
	}

	// Dry-run succeeded with finding still open -> in_progress with guidance.
	removeMig(cmd2)
	appendMig(int32(pb.MigrationStateSucceeded), true, "")
	resp = decodeVerify(verify(plan2.PlanID))
	if resp.InProgress != 1 || !strings.Contains(resp.Results[0].Note, "dry-run migration "+cmd2+" succeeded; execute an active command") {
		t.Fatalf("dry-run succeeded verify = %+v", resp)
	}

	// Active command succeeded but finding still open -> in_progress re-scan note.
	removeMig(cmd2)
	appendMig(int32(pb.MigrationStateSucceeded), false, "")
	resp = decodeVerify(verify(plan2.PlanID))
	if resp.InProgress != 1 || !strings.Contains(resp.Results[0].Note, "succeeded but finding f1 is still open; re-scan required") {
		t.Fatalf("active succeeded verify = %+v", resp)
	}

	// Missing linked command keeps status and reports open with note.
	removeMig(cmd2)
	resp = decodeVerify(verify(plan2.PlanID))
	if resp.Open != 3 || resp.Results[0].Outcome != "open" || resp.Results[0].CommandState != "missing" ||
		!strings.Contains(resp.Results[0].Note, "migration "+cmd2+" not found") {
		t.Fatalf("missing command verify = %+v", resp)
	}

	// Manual blocked action preserves status/error; dismissed action stays closed.
	rec = httptest.NewRecorder()
	api.crisisPlanByID(rec, iamCtxRequest(http.MethodPut, "/api/crisis/plans/"+plan2.PlanID+"/actions/"+plan2.Actions[1].ActionID,
		`{"status":"blocked","last_error":"waiting for vendor"}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("block manual action = %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	api.crisisPlanByID(rec, iamCtxRequest(http.MethodPut, "/api/crisis/plans/"+plan2.PlanID+"/actions/"+plan2.Actions[2].ActionID,
		`{"status":"dismissed"}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("dismiss action = %d %s", rec.Code, rec.Body.String())
	}
	resp = decodeVerify(verify(plan2.PlanID))
	if resp.Blocked != 1 || resp.Open != 1 || resp.Dismissed != 1 || resp.AutoResolved {
		t.Fatalf("manual/dismissed verify = %+v", resp)
	}
	if resp.Results[1].Outcome != "blocked" || resp.Results[1].Status != crisis.ActionStatusBlocked ||
		!strings.Contains(resp.Results[1].Note, "waiting for vendor") {
		t.Fatalf("blocked manual result = %+v", resp.Results[1])
	}
	if resp.Results[2].Outcome != "dismissed" || resp.Results[2].Status != crisis.ActionStatusDismissed {
		t.Fatalf("dismissed result = %+v", resp.Results[2])
	}

	// Close remaining findings -> dismissed action does not block auto-resolve.
	findFinding("f1").Status = "remediated"
	findFinding("f2").Status = "remediated"
	resp = decodeVerify(verify(plan2.PlanID))
	if resp.Verified != 2 || resp.Dismissed != 1 || !resp.AutoResolved || resp.PlanStatus != crisis.PlanStatusResolved {
		t.Fatalf("plan2 auto-resolve verify = %+v", resp)
	}
}

func TestCrisisPlanCasesMaterializeGroupingChunkingAndFilter(t *testing.T) {
	st := newCrisisMockStore()
	api := newCrisisTestAPI(st)
	createPlan := func(scenarioID string) crisis.Plan {
		t.Helper()
		rec := httptest.NewRecorder()
		api.crisisPlans(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans", `{"scenario_id":"`+scenarioID+`"}`, "op-a", "operator", "tenant-a"))
		if rec.Code != http.StatusCreated {
			t.Fatalf("create plan = %d %s", rec.Code, rec.Body.String())
		}
		var plan crisis.Plan
		if err := json.Unmarshal(rec.Body.Bytes(), &plan); err != nil {
			t.Fatal(err)
		}
		return plan
	}
	cases := func(planID, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		api.crisisPlanByID(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans/"+planID+"/cases", body, "op-a", "operator", "tenant-a"))
		return rec
	}

	plan := createPlan("qday_public_key")
	if rec := cases("plan-1", "not-json"); rec.Code != http.StatusBadRequest {
		t.Fatalf("cases invalid JSON = %d", rec.Code)
	}
	if rec := cases("missing", "{}"); rec.Code != http.StatusNotFound {
		t.Fatalf("cases missing plan = %d", rec.Code)
	}
	rec := httptest.NewRecorder()
	api.crisisPlanByID(rec, iamCtxRequest(http.MethodGet, "/api/crisis/plans/plan-1/cases", "", "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET cases = %d", rec.Code)
	}

	// Manual/assisted actions grouped per service; auto action is excluded.
	rec = cases("plan-1", `{}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("cases = %d %s", rec.Code, rec.Body.String())
	}
	var resp crisisCasesResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.PlanID != "plan-1" || resp.Created != 2 || resp.ActionsLinked != 2 || len(resp.Cases) != 2 {
		t.Fatalf("cases response = %+v", resp)
	}
	// Equal group size sorts by service name: Internal before Payments.
	internalCase, paymentsCase := resp.Cases[0], resp.Cases[1]
	if internalCase.BusinessService != "Internal" || internalCase.Priority != "high" ||
		internalCase.ActionCount != 1 || internalCase.FindingCount != 1 || internalCase.CaseID == "" ||
		len(internalCase.ActionIDs) != 1 || internalCase.ActionIDs[0] != plan.Actions[1].ActionID {
		t.Fatalf("Internal case = %+v", internalCase)
	}
	if paymentsCase.BusinessService != "Payments" || paymentsCase.Priority != "medium" ||
		paymentsCase.ActionCount != 1 || paymentsCase.FindingCount != 1 ||
		paymentsCase.ActionIDs[0] != plan.Actions[2].ActionID {
		t.Fatalf("Payments case = %+v", paymentsCase)
	}
	if len(st.cases) != 2 {
		t.Fatalf("stored cases = %+v", st.cases)
	}
	ic := st.cases[0]
	if ic.Title != "Crisis: Q-Day public-key break — Internal" || ic.Queue != "incident" || ic.Status != "new" ||
		ic.Priority != "high" || ic.TenantID != "tenant-a" || ic.CreatedBy != "op-a" ||
		len(ic.FindingIDs) != 1 || ic.FindingIDs[0] != "f2" ||
		!strings.Contains(ic.Summary, "Crisis plan plan-1") || !strings.Contains(ic.Summary, "Scenario: Q-Day public-key break") ||
		!strings.Contains(ic.Summary, "Owners: bob") || !strings.Contains(ic.Summary, "[P1] h3") {
		t.Fatalf("Internal case stored = %+v", ic)
	}
	pc := st.cases[1]
	if pc.Title != "Crisis: Q-Day public-key break — Payments" || pc.Priority != "medium" ||
		len(pc.FindingIDs) != 1 || pc.FindingIDs[0] != "f3" || !strings.Contains(pc.Summary, "Owners: carol") {
		t.Fatalf("Payments case stored = %+v", pc)
	}
	storedPlan, _ := st.GetCrisisPlan(context.Background(), "tenant-a", "plan-1")
	if storedPlan.Actions[0].Status != crisis.ActionStatusOpen || storedPlan.Actions[0].CaseID != "" {
		t.Fatalf("auto action must not be linked to a case: %+v", storedPlan.Actions[0])
	}
	if storedPlan.Actions[1].Status != crisis.ActionStatusInProgress || storedPlan.Actions[1].CaseID != internalCase.CaseID ||
		storedPlan.Actions[2].Status != crisis.ActionStatusInProgress || storedPlan.Actions[2].CaseID != paymentsCase.CaseID ||
		storedPlan.Progress.WithCase != 2 {
		t.Fatalf("manual actions after cases = %+v", storedPlan)
	}
	sawCasesAudit := false
	for _, al := range st.audits {
		if al.Action == "CRISIS_PLAN_CASES_CREATE" && strings.Contains(al.Details, "plan_id=plan-1 cases=2 actions=2") {
			sawCasesAudit = true
		}
	}
	if !sawCasesAudit {
		t.Fatalf("missing cases audit in %+v", st.audits)
	}

	// Second materialization creates nothing because actions already have cases.
	rec = cases("plan-1", `{}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("repeat cases = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Created != 0 || resp.ActionsLinked != 0 || len(resp.Cases) != 0 || len(st.cases) != 2 {
		t.Fatalf("repeat cases response = %+v", resp)
	}

	// Service filter on a new plan only creates the Payments case.
	plan2 := createPlan("qday_public_key")
	rec = cases(plan2.PlanID, `{"business_services":["Payments"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("filtered cases = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Created != 1 || resp.ActionsLinked != 1 || len(resp.Cases) != 1 || resp.Cases[0].BusinessService != "Payments" {
		t.Fatalf("filtered cases response = %+v", resp)
	}
	storedPlan2, _ := st.GetCrisisPlan(context.Background(), "tenant-a", plan2.PlanID)
	if storedPlan2.Actions[1].CaseID != "" || storedPlan2.Actions[1].Status != crisis.ActionStatusOpen {
		t.Fatalf("filtered-out Internal action changed = %+v", storedPlan2.Actions[1])
	}

	// 51 manual actions in one service are chunked into 50 + 1 cases.
	chunkStore := newCrisisMockStore()
	chunkStore.findings = nil
	for i := 0; i < 51; i++ {
		chunkStore.findings = append(chunkStore.findings, store.Finding{
			FindingID: fmt.Sprintf("cf-%02d", i), HostUUID: "h4", Hostname: "web-2", Severity: 4,
			Title: "RSA app finding", AssetRef: "src/app.go", Algorithm: "RSA-2048", Status: "open",
		})
	}
	chunkAPI := newCrisisTestAPI(chunkStore)
	rec = httptest.NewRecorder()
	chunkAPI.crisisPlans(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans", `{"scenario_id":"qday_public_key"}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("chunk plan create = %d %s", rec.Code, rec.Body.String())
	}
	var chunkPlan crisis.Plan
	if err := json.Unmarshal(rec.Body.Bytes(), &chunkPlan); err != nil || len(chunkPlan.Actions) != 51 {
		t.Fatalf("chunk plan = %+v err=%v", chunkPlan, err)
	}
	rec = httptest.NewRecorder()
	chunkAPI.crisisPlanByID(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans/"+chunkPlan.PlanID+"/cases", `{}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("chunk cases = %d %s", rec.Code, rec.Body.String())
	}
	var chunkResp crisisCasesResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &chunkResp); err != nil {
		t.Fatal(err)
	}
	if chunkResp.Created != 2 || chunkResp.ActionsLinked != 51 || len(chunkResp.Cases) != 2 ||
		chunkResp.Cases[0].ActionCount != 50 || chunkResp.Cases[1].ActionCount != 1 ||
		chunkResp.Cases[0].FindingCount != 50 || chunkResp.Cases[1].FindingCount != 1 {
		t.Fatalf("chunk response = %+v", chunkResp)
	}
	if !strings.Contains(chunkStore.cases[0].Title, "(1/2)") || !strings.Contains(chunkStore.cases[1].Title, "(2/2)") {
		t.Fatalf("chunk case titles = %q / %q", chunkStore.cases[0].Title, chunkStore.cases[1].Title)
	}
}

func TestCrisisVerifyScheduledWorker(t *testing.T) {
	st := newCrisisMockStore()
	api := newCrisisTestAPI(st)
	rec := httptest.NewRecorder()
	api.crisisPlans(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans", `{"scenario_id":"qday_public_key"}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create plan = %d %s", rec.Code, rec.Body.String())
	}
	var plan crisis.Plan
	if err := json.Unmarshal(rec.Body.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	n, err := api.VerifyDueCrisisPlans(ctx, 5*time.Minute)
	if err != nil || n != 1 {
		t.Fatalf("first due verification = %d err=%v", n, err)
	}
	if len(st.audits) == 0 {
		t.Fatal("missing scheduled verification audit")
	}
	last := st.audits[len(st.audits)-1]
	if last.Username != "crisis-verifier" || last.Action != "CRISIS_PLAN_VERIFY" || last.TenantID != "tenant-a" ||
		!strings.Contains(last.Details, "plan_id="+plan.PlanID) {
		t.Fatalf("scheduled audit = %+v", last)
	}
	for _, action := range st.plans[plan.PlanID].Actions {
		if action.VerifiedAt == nil || action.VerifiedBy != "crisis-verifier" {
			t.Fatalf("action not verified by worker: %+v", action)
		}
	}
	// Immediately re-running the worker verifies nothing because actions are fresh.
	if n, err := api.VerifyDueCrisisPlans(ctx, 5*time.Minute); err != nil || n != 0 {
		t.Fatalf("fresh due verification = %d err=%v", n, err)
	}
	// Age actions past the cutoff: the plan becomes due again and re-verification reopens
	// nothing while findings stay open, preserving action verification metadata.
	old := time.Now().UTC().Add(-10 * time.Minute)
	for i := range st.plans[plan.PlanID].Actions {
		st.plans[plan.PlanID].Actions[i].VerifiedAt = &old
	}
	if n, err := api.VerifyDueCrisisPlans(ctx, 5*time.Minute); err != nil || n != 1 {
		t.Fatalf("stale due verification = %d err=%v", n, err)
	}
	// Close all plan findings and age actions again; worker auto-resolves the plan.
	for i := range st.findings {
		st.findings[i].Status = "remediated"
	}
	for i := range st.plans[plan.PlanID].Actions {
		st.plans[plan.PlanID].Actions[i].VerifiedAt = &old
	}
	if n, err := api.VerifyDueCrisisPlans(ctx, 5*time.Minute); err != nil || n != 1 {
		t.Fatalf("auto-resolve due verification = %d err=%v", n, err)
	}
	if st.plans[plan.PlanID].Status != crisis.PlanStatusResolved {
		t.Fatalf("plan status = %q, want resolved", st.plans[plan.PlanID].Status)
	}
	if n, err := api.VerifyDueCrisisPlans(ctx, 5*time.Minute); err != nil || n != 0 {
		t.Fatalf("resolved plan due verification = %d err=%v", n, err)
	}
	// Handler still enforces method/not-found/resolved guards after refactor.
	rec = httptest.NewRecorder()
	api.crisisPlanByID(rec, iamCtxRequest(http.MethodGet, "/api/crisis/plans/"+plan.PlanID+"/verify", "", "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET verify = %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	api.crisisPlanByID(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans/"+plan.PlanID+"/verify", "", "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusConflict {
		t.Fatalf("resolved verify = %d %s", rec.Code, rec.Body.String())
	}
}

func TestCrisisVerifyTLSCorrelation(t *testing.T) {
	st := newCrisisMockStore()
	api := newCrisisTestAPI(st)
	rec := httptest.NewRecorder()
	api.crisisPlans(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans", `{"scenario_id":"qday_public_key"}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create plan = %d %s", rec.Code, rec.Body.String())
	}
	var plan crisis.Plan
	if err := json.Unmarshal(rec.Body.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	action := plan.Actions[0]
	findFinding := func(id string) *store.Finding {
		for i := range st.findings {
			if st.findings[i].FindingID == id {
				return &st.findings[i]
			}
		}
		t.Fatalf("finding %s not found", id)
		return nil
	}
	verifyAction := func() crisisVerifyResult {
		t.Helper()
		rec := httptest.NewRecorder()
		api.crisisPlanByID(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans/"+plan.PlanID+"/verify", "", "op-a", "operator", "tenant-a"))
		if rec.Code != http.StatusOK {
			t.Fatalf("verify = %d %s", rec.Code, rec.Body.String())
		}
		var resp crisisVerifyResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		for _, result := range resp.Results {
			if result.ActionID == action.ActionID {
				return result
			}
		}
		t.Fatalf("action %s missing from verify results", action.ActionID)
		return crisisVerifyResult{}
	}

	st.plans[plan.PlanID].Actions[0].Status = crisis.ActionStatusInProgress
	st.plans[plan.PlanID].Actions[0].CommandID = "cmd-tls"
	st.migrations = append(st.migrations, store.Migration{
		CommandID: "cmd-tls", HostUUID: action.HostUUID, TargetService: "nginx",
		State: int32(pb.MigrationStateSucceeded),
		ObservedTLS: &pb.NetworkObservation{
			Protocol: "tls", TlsVersion: "TLSv1.2", CipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
			NamedGroup: "X25519", PqcHybrid: false,
		},
	})
	result := verifyAction()
	if result.Status != crisis.ActionStatusBlocked || result.Outcome != "blocked" || result.TLSRisk == "" ||
		!strings.Contains(result.TLSRisk, "TLS handshake still presents") || result.ObservedTLS == nil ||
		!strings.Contains(result.Note, "post-migration TLS handshake") {
		t.Fatalf("weak TLS verify result = %+v", result)
	}
	lastAudit := st.audits[len(st.audits)-1]
	if !strings.Contains(lastAudit.Details, "blocked=") {
		t.Fatalf("verify audit = %+v", lastAudit)
	}

	// Safe PQC hybrid handshake clears the TLS risk and keeps the action in progress
	// while the finding is still open.
	st.migrations[len(st.migrations)-1].ObservedTLS = &pb.NetworkObservation{
		Protocol: "tls", TlsVersion: "TLSv1.3", CipherSuite: "TLS_AES_256_GCM_SHA384",
		NamedGroup: "X25519MLKEM768", PqcHybrid: true,
	}
	result = verifyAction()
	if result.Status != crisis.ActionStatusInProgress || result.Outcome != "in_progress" ||
		result.TLSRisk != "" || result.ObservedTLS == nil || result.ObservedTLS.NamedGroup != "X25519MLKEM768" {
		t.Fatalf("safe TLS verify result = %+v", result)
	}

	// Once the finding is closed and the handshake is safe the action verifies done.
	findFinding(action.FindingID).Status = "remediated"
	result = verifyAction()
	if result.Status != crisis.ActionStatusDone || result.Outcome != "verified" || result.TLSRisk != "" ||
		!strings.Contains(result.Note, "migration cmd-tls succeeded") {
		t.Fatalf("closed+verified result = %+v", result)
	}

	// A closed finding paired with a weak observed handshake is blocked, not verified.
	st.migrations[len(st.migrations)-1].ObservedTLS = &pb.NetworkObservation{
		Protocol: "tls", TlsVersion: "TLSv1.2", CipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		NamedGroup: "X25519",
	}
	st.plans[plan.PlanID].Actions[0].Status = crisis.ActionStatusInProgress
	result = verifyAction()
	if result.Status != crisis.ActionStatusBlocked || result.Outcome != "blocked" ||
		!strings.Contains(result.TLSRisk, "RSA") || !strings.Contains(result.Note, "action blocked pending correction") {
		t.Fatalf("closed+weak TLS result = %+v", result)
	}

	// Cleartext observation is always a blocking risk regardless of scenario patterns.
	st.migrations[len(st.migrations)-1].ObservedTLS = &pb.NetworkObservation{Protocol: "tcp", Cleartext: true}
	result = verifyAction()
	if result.Status != crisis.ActionStatusBlocked || !strings.Contains(result.TLSRisk, "cleartext") {
		t.Fatalf("cleartext result = %+v", result)
	}
}

func TestCrisisDrillReadinessAndGuards(t *testing.T) {
	st := newCrisisMockStore()
	api := newCrisisTestAPI(st)
	drillHandler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.crisisDrill))
	itemHandler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.crisisDrillByID))
	request := func(handler http.Handler, method, path, body, role, tenant string) *httptest.ResponseRecorder {
		var reader io.Reader
		if body != "" {
			reader = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, path, reader)
		req = req.WithContext(context.WithValue(context.WithValue(context.WithValue(req.Context(), UserContextKey, "op-a"), RoleContextKey, role), TenantContextKey, tenant))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	do := func(method, body, role, tenant string) *httptest.ResponseRecorder {
		return request(drillHandler, method, "/api/crisis/drills", body, role, tenant)
	}
	byID := func(method, path, role, tenant string) *httptest.ResponseRecorder {
		return request(itemHandler, method, path, "", role, tenant)
	}

	// Configure a ready tenant: routed notification channel and active policy with deny list.
	st.routes = []store.NotificationRoute{
		{RouteID: "r-slack", TenantID: "tenant-a", Name: "SOC Slack", Channel: "slack", Enabled: true},
		{RouteID: "r-email-off", TenantID: "tenant-a", Name: "Disabled mail", Channel: "email", Enabled: false},
	}
	profileJSON, err := json.Marshal(policy.Profile{Version: "drill-policy", DeniedAlgorithms: []string{"RSA", "TLSv1.0"}})
	if err != nil {
		t.Fatal(err)
	}
	st.policyState["tenant-a"] = "drill-policy"
	st.policyProfiles["tenant-a"] = map[string]string{"drill-policy": string(profileJSON)}

	// Empty history, method and role guards.
	w := do(http.MethodGet, "", "operator", "tenant-a")
	if w.Code != http.StatusOK {
		t.Fatalf("empty drill history = %d %s", w.Code, w.Body.String())
	}
	var emptyHistory struct {
		SchemaVersion string              `json:"schema_version"`
		Drills        []store.CrisisDrill `json:"drills"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &emptyHistory); err != nil {
		t.Fatal(err)
	}
	if emptyHistory.SchemaVersion != crisisDrillSchemaVersion || emptyHistory.Drills == nil || len(emptyHistory.Drills) != 0 {
		t.Fatalf("empty history = %+v", emptyHistory)
	}
	if w := do(http.MethodGet, "", "viewer", "tenant-a"); w.Code != http.StatusForbidden {
		t.Fatalf("viewer GET history = %d", w.Code)
	}
	if w := do(http.MethodPut, `{}`, "operator", "tenant-a"); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT drill = %d", w.Code)
	}
	for _, path := range []string{"/api/crisis/drills?limit=0", "/api/crisis/drills?limit=101", "/api/crisis/drills?limit=x"} {
		if w := request(drillHandler, http.MethodGet, path, "", "operator", "tenant-a"); w.Code != http.StatusBadRequest {
			t.Fatalf("history %s = %d, want 400", path, w.Code)
		}
	}
	if w := do(http.MethodPost, `{"scenario_id":"qday_public_key"}`, "viewer", "tenant-a"); w.Code != http.StatusForbidden {
		t.Fatalf("viewer drill = %d", w.Code)
	}
	for _, tc := range []struct {
		body string
		code int
	}{
		{`{bad`, http.StatusBadRequest},
		{`{"scenario_id":"missing_scenario"}`, http.StatusNotFound},
		{`{}`, http.StatusBadRequest},
		{`{"affected_algorithms":["X-CUSTOM"],"title":"` + strings.Repeat("a", 161) + `"}`, http.StatusBadRequest},
	} {
		if w := do(http.MethodPost, tc.body, "operator", "tenant-a"); w.Code != tc.code {
			t.Fatalf("drill validation %s = %d %s, want %d", tc.body, w.Code, w.Body.String(), tc.code)
		}
	}

	w = do(http.MethodPost, `{"scenario_id":"qday_public_key","title":"Quarterly Q-Day drill"}`, "operator", "tenant-a")
	if w.Code != http.StatusOK {
		t.Fatalf("ready drill = %d %s", w.Code, w.Body.String())
	}
	var ready crisisDrillResponse
	if err := json.Unmarshal(w.Body.Bytes(), &ready); err != nil {
		t.Fatal(err)
	}
	if ready.SchemaVersion != crisisDrillSchemaVersion || ready.DrillID == "" || ready.TenantID != "tenant-a" ||
		ready.RunBy != "op-a" || ready.Title != "Quarterly Q-Day drill" || ready.Scenario.ID != "qday_public_key" ||
		!ready.Persisted || len(ready.Actions) == 0 || len(ready.BusinessServices) == 0 {
		t.Fatalf("ready drill response = %+v", ready)
	}
	if !ready.Readiness.Ready || ready.Readiness.Status != "ready" || ready.Readiness.Score != 100 ||
		ready.Readiness.Failed != 0 || ready.Readiness.Warnings != 0 || len(ready.Readiness.Gaps) != 0 ||
		ready.Readiness.Passed != len(ready.Readiness.Checks) || len(ready.Readiness.Checks) != 7 {
		t.Fatalf("ready readiness = %+v", ready.Readiness)
	}
	checkByName := map[string]crisisDrillCheck{}
	for _, check := range ready.Readiness.Checks {
		checkByName[check.Name] = check
	}
	if checkByName["active_policy"].Status != "pass" || !strings.Contains(checkByName["active_policy"].Detail, "drill-policy") ||
		!strings.Contains(checkByName["active_policy"].Detail, "2 algorithm") ||
		checkByName["notification_routes"].Status != "pass" || !strings.Contains(checkByName["notification_routes"].Detail, "1 enabled route(s) across slack") ||
		checkByName["automation_paths"].Status != "pass" {
		t.Fatalf("ready checks = %+v", checkByName)
	}
	if len(st.planOrder) != 0 || len(st.commands) != 0 {
		t.Fatalf("drill must not persist plans/commands: plans=%d commands=%d", len(st.planOrder), len(st.commands))
	}
	if len(st.drillOrder) != 1 || st.drillOrder[0] != ready.DrillID {
		t.Fatalf("drill history order = %v, want %s", st.drillOrder, ready.DrillID)
	}
	stored := st.drills[ready.DrillID]
	if stored == nil || stored.TenantID != "tenant-a" || stored.Actor != "op-a" || stored.Ready != true ||
		stored.Status != "ready" || stored.Score != 100 || stored.Passed != 7 || stored.Warnings != 0 || stored.Failed != 0 ||
		stored.ScenarioID != "qday_public_key" || !strings.Contains(string(stored.Report), `"drill_id":"`+ready.DrillID+`"`) {
		t.Fatalf("stored drill = %+v", stored)
	}
	last := st.audits[len(st.audits)-1]
	if last.Action != "CRISIS_DRILL_RUN" || !strings.Contains(last.Details, "ready=true") ||
		!strings.Contains(last.Details, "plan_id=none") || !strings.Contains(last.Details, "scenario=qday_public_key") ||
		!strings.Contains(last.Details, "persisted=true") || !strings.Contains(last.Details, "drill_id="+ready.DrillID) {
		t.Fatalf("drill audit = %+v", last)
	}

	// History list, detail and export are tenant-scoped and audited.
	w = request(drillHandler, http.MethodGet, "/api/crisis/drills?limit=5", "", "operator", "tenant-a")
	if w.Code != http.StatusOK {
		t.Fatalf("drill history = %d %s", w.Code, w.Body.String())
	}
	var history struct {
		SchemaVersion string              `json:"schema_version"`
		Drills        []store.CrisisDrill `json:"drills"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &history); err != nil {
		t.Fatal(err)
	}
	if len(history.Drills) != 1 || history.Drills[0].DrillID != ready.DrillID || history.Drills[0].Actor != "op-a" ||
		history.Drills[0].Title != "Quarterly Q-Day drill" || history.Drills[0].ScenarioID != "qday_public_key" ||
		!history.Drills[0].Ready || history.Drills[0].Status != "ready" || history.Drills[0].Score != 100 ||
		history.Drills[0].CreatedAt.IsZero() || len(history.Drills[0].Report) != 0 {
		t.Fatalf("drill history item = %+v", history.Drills)
	}
	detailPath := "/api/crisis/drills/" + ready.DrillID
	w = byID(http.MethodGet, detailPath, "operator", "tenant-a")
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("drill detail = %d headers=%v body=%s", w.Code, w.Header(), w.Body.String())
	}
	detailBody := w.Body.String()
	var detail crisisDrillResponse
	if err := json.Unmarshal([]byte(detailBody), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.DrillID != ready.DrillID || detail.RunBy != "op-a" || detail.Title != "Quarterly Q-Day drill" ||
		!detail.Persisted || !detail.Readiness.Ready || len(detail.Readiness.Checks) != 7 {
		t.Fatalf("drill detail = %+v", detail)
	}
	w = byID(http.MethodGet, detailPath+"/export", "operator", "tenant-a")
	if w.Code != http.StatusOK || w.Body.String() != detailBody ||
		!strings.Contains(w.Header().Get("Content-Disposition"), `attachment; filename="crisis-drill-`+ready.DrillID+`.json"`) {
		t.Fatalf("drill export = %d headers=%v body=%s", w.Code, w.Header(), w.Body.String())
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CRISIS_DRILL_EXPORT" || !strings.Contains(last.Details, ready.DrillID) {
		t.Fatalf("drill export audit = %+v", last)
	}
	if w := byID(http.MethodGet, detailPath, "viewer", "tenant-a"); w.Code != http.StatusForbidden {
		t.Fatalf("viewer detail = %d", w.Code)
	}
	if w := byID(http.MethodGet, detailPath, "operator", "tenant-b"); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant detail = %d", w.Code)
	}
	if w := byID(http.MethodGet, detailPath+"/export", "operator", "tenant-b"); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant export = %d", w.Code)
	}
	if w := byID(http.MethodGet, detailPath+"/nope", "operator", "tenant-a"); w.Code != http.StatusNotFound {
		t.Fatalf("unknown drill route = %d", w.Code)
	}
	if w := byID(http.MethodPost, detailPath, "operator", "tenant-a"); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST drill detail = %d", w.Code)
	}
	if w := byID(http.MethodGet, "/api/crisis/drills/", "operator", "tenant-a"); w.Code != http.StatusNotFound {
		t.Fatalf("empty drill id = %d", w.Code)
	}
	w = do(http.MethodGet, "", "operator", "tenant-b")
	if w.Code != http.StatusOK {
		t.Fatalf("tenant-b history = %d %s", w.Code, w.Body.String())
	}
	var otherHistory struct {
		Drills []store.CrisisDrill `json:"drills"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &otherHistory); err != nil {
		t.Fatal(err)
	}
	if otherHistory.Drills == nil || len(otherHistory.Drills) != 0 {
		t.Fatalf("tenant-b history = %+v", otherHistory.Drills)
	}

	// Tenant with stale/none matching exposure and no routing/policy deny list has gaps.
	st.routes = nil
	st.policyState["tenant-a"] = ""
	st.policyProfiles["tenant-a"] = map[string]string{}
	w = do(http.MethodPost, `{"affected_algorithms":["X-CUSTOM-CRYPTO","Y-UNKNOWN"],"title":"Custom tabletop"}`, "operator", "tenant-a")
	if w.Code != http.StatusOK {
		t.Fatalf("gap drill = %d %s", w.Code, w.Body.String())
	}
	var gaps crisisDrillResponse
	if err := json.Unmarshal(w.Body.Bytes(), &gaps); err != nil {
		t.Fatal(err)
	}
	if gaps.Readiness.Ready || gaps.Readiness.Status != "gaps" || gaps.Readiness.Failed == 0 ||
		gaps.Readiness.Warnings == 0 || gaps.Readiness.Score >= 100 || len(gaps.Readiness.Gaps) != gaps.Readiness.Failed+gaps.Readiness.Warnings {
		t.Fatalf("gap readiness = %+v", gaps.Readiness)
	}
	gapChecks := map[string]crisisDrillCheck{}
	for _, check := range gaps.Readiness.Checks {
		gapChecks[check.Name] = check
	}
	if gapChecks["affected_exposure"].Status != "warn" || gapChecks["action_plan"].Status != "warn" ||
		gapChecks["automation_paths"].Status != "warn" || gapChecks["notification_routes"].Status != "fail" ||
		gapChecks["active_policy"].Status != "warn" || gapChecks["active_assets"].Status != "pass" ||
		gapChecks["ownership"].Status != "warn" || len(gaps.Actions) != 0 {
		t.Fatalf("gap checks = %+v actions=%d", gapChecks, len(gaps.Actions))
	}
	joinedGaps := strings.Join(gaps.Readiness.Gaps, "\n")
	for _, want := range []string{"affected_exposure:", "action_plan:", "notification_routes:", "active_policy:"} {
		if !strings.Contains(joinedGaps, want) {
			t.Fatalf("gaps missing %q: %s", want, joinedGaps)
		}
	}
	if last := st.audits[len(st.audits)-1]; !strings.Contains(last.Details, "ready=false") {
		t.Fatalf("gap audit = %+v", last)
	}
	if len(st.drillOrder) != 2 || st.drillOrder[0] != gaps.DrillID || st.drillOrder[1] != ready.DrillID {
		t.Fatalf("drill order = %v", st.drillOrder)
	}
	if gapsFromList, err := st.ListCrisisDrills(context.Background(), "tenant-a", 1); err != nil || len(gapsFromList) != 1 || gapsFromList[0].DrillID != gaps.DrillID {
		t.Fatalf("limited history = %+v err=%v", gapsFromList, err)
	}
}

func TestCrisisTriggerRulesAndAutomaticTrigger(t *testing.T) {
	st := newCrisisMockStore()
	api := newCrisisTestAPI(st)
	triggersHandler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.crisisTriggers))
	byIDHandler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.crisisTriggerByID))
	request := func(handler http.Handler, method, path, body, role, tenant string) *httptest.ResponseRecorder {
		var reader io.Reader
		if body != "" {
			reader = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, path, reader)
		req = req.WithContext(context.WithValue(context.WithValue(context.WithValue(req.Context(), UserContextKey, "op-a"), RoleContextKey, role), TenantContextKey, tenant))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	do := func(method, body, role, tenant string) *httptest.ResponseRecorder {
		return request(triggersHandler, method, "/api/crisis/triggers", body, role, tenant)
	}
	byID := func(method, path, body, role, tenant string) *httptest.ResponseRecorder {
		return request(byIDHandler, method, path, body, role, tenant)
	}

	w := do(http.MethodGet, "", "operator", "tenant-a")
	if w.Code != http.StatusOK {
		t.Fatalf("empty trigger list = %d %s", w.Code, w.Body.String())
	}
	var empty struct {
		SchemaVersion string                    `json:"schema_version"`
		Triggers      []store.CrisisTriggerRule `json:"triggers"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &empty); err != nil {
		t.Fatal(err)
	}
	if empty.SchemaVersion != crisisTriggerSchemaVersion || empty.Triggers == nil || len(empty.Triggers) != 0 {
		t.Fatalf("empty triggers = %+v", empty)
	}
	if w := do(http.MethodGet, "", "viewer", "tenant-a"); w.Code != http.StatusForbidden {
		t.Fatalf("viewer GET triggers = %d", w.Code)
	}
	if w := do(http.MethodPost, `{"name":"x","scenario_id":"qday_public_key"}`, "viewer", "tenant-a"); w.Code != http.StatusForbidden {
		t.Fatalf("viewer POST triggers = %d", w.Code)
	}
	if w := do(http.MethodPut, `{}`, "operator", "tenant-a"); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT triggers = %d", w.Code)
	}

	for _, tc := range []struct {
		body string
		code int
	}{
		{`{bad`, http.StatusBadRequest},
		{`{}`, http.StatusBadRequest},
		{`{"scenario_id":"qday_public_key"}`, http.StatusBadRequest},
		{`{"name":"` + strings.Repeat("a", 129) + `","scenario_id":"qday_public_key"}`, http.StatusBadRequest},
		{`{"name":"x","scenario_id":"missing"}`, http.StatusBadRequest},
		{`{"name":"x","scenario_id":"qday_public_key","min_severity":0}`, http.StatusBadRequest},
		{`{"name":"x","scenario_id":"qday_public_key","min_severity":6}`, http.StatusBadRequest},
		{`{"name":"x","scenario_id":"qday_public_key","min_findings":0}`, http.StatusBadRequest},
		{`{"name":"x","scenario_id":"qday_public_key","min_findings":1001}`, http.StatusBadRequest},
		{`{"name":"x","scenario_id":"qday_public_key","cooldown_minutes":-1}`, http.StatusBadRequest},
		{`{"name":"x","scenario_id":"qday_public_key","cooldown_minutes":10081}`, http.StatusBadRequest},
		{`{"name":"x","scenario_id":"qday_public_key","affected_algorithms":["RSA"]}`, http.StatusBadRequest},
		{`{"name":"x","scenario_id":"qday_public_key","title":"` + strings.Repeat("t", 161) + `"}`, http.StatusBadRequest},
		{`{"name":"x","affected_algorithms":[""]}`, http.StatusBadRequest},
	} {
		if w := do(http.MethodPost, tc.body, "operator", "tenant-a"); w.Code != tc.code {
			t.Fatalf("trigger validation %s = %d %s, want %d", tc.body, w.Code, w.Body.String(), tc.code)
		}
	}

	w = do(http.MethodPost, `{"name":"Q-Day auto","scenario_id":"qday_public_key","title":"Auto Q-Day response","min_severity":4,"min_findings":3,"auto_contain":true,"cooldown_minutes":30}`, "operator", "tenant-a")
	if w.Code != http.StatusCreated {
		t.Fatalf("create auto rule = %d %s", w.Code, w.Body.String())
	}
	var autoRule store.CrisisTriggerRule
	if err := json.Unmarshal(w.Body.Bytes(), &autoRule); err != nil {
		t.Fatal(err)
	}
	if autoRule.RuleID == "" || autoRule.TenantID != "tenant-a" || autoRule.Name != "Q-Day auto" ||
		autoRule.Enabled != true || autoRule.ScenarioID != "qday_public_key" || len(autoRule.AffectedAlgorithms) != 0 ||
		autoRule.Title != "Auto Q-Day response" || autoRule.MinSeverity != 4 || autoRule.MinFindings != 3 ||
		autoRule.AutoContain != true || autoRule.CooldownMinutes != 30 || autoRule.CreatedBy != "op-a" ||
		autoRule.CreatedAt.IsZero() || autoRule.UpdatedAt.IsZero() || autoRule.LastTriggeredAt != nil || autoRule.LastPlanID != "" {
		t.Fatalf("created auto rule = %+v", autoRule)
	}
	last := st.audits[len(st.audits)-1]
	if last.Action != "CRISIS_TRIGGER_SAVE" || !strings.Contains(last.Details, "rule_id="+autoRule.RuleID) ||
		!strings.Contains(last.Details, "scenario=qday_public_key") || !strings.Contains(last.Details, "auto_contain=true") ||
		!strings.Contains(last.Details, "cooldown_minutes=30") || !strings.Contains(last.Details, "tenant=tenant-a") {
		t.Fatalf("trigger save audit = %+v", last)
	}
	if w := do(http.MethodPost, `{"name":"Q-Day auto","scenario_id":"rsa_broken"}`, "operator", "tenant-a"); w.Code != http.StatusConflict {
		t.Fatalf("duplicate trigger name = %d %s", w.Code, w.Body.String())
	}

	w = do(http.MethodPost, `{"name":"Vendor custom","affected_algorithms":["X-CUSTOM"],"min_severity":5,"min_findings":1,"auto_contain":false,"cooldown_minutes":0}`, "operator", "tenant-a")
	if w.Code != http.StatusCreated {
		t.Fatalf("create custom rule = %d %s", w.Code, w.Body.String())
	}
	var customRule store.CrisisTriggerRule
	if err := json.Unmarshal(w.Body.Bytes(), &customRule); err != nil {
		t.Fatal(err)
	}
	if customRule.ScenarioID != "" || len(customRule.AffectedAlgorithms) != 1 || customRule.AffectedAlgorithms[0] != "X-CUSTOM" ||
		customRule.AutoContain || customRule.CooldownMinutes != 0 || !customRule.Enabled {
		t.Fatalf("created custom rule = %+v", customRule)
	}

	// Create with defaults, then partially disable preserving other fields.
	w = do(http.MethodPost, `{"name":"Defaults","scenario_id":"rsa_broken"}`, "operator", "tenant-a")
	if w.Code != http.StatusCreated {
		t.Fatalf("create defaults rule = %d %s", w.Code, w.Body.String())
	}
	var defaultsRule store.CrisisTriggerRule
	if err := json.Unmarshal(w.Body.Bytes(), &defaultsRule); err != nil {
		t.Fatal(err)
	}
	if !defaultsRule.Enabled || defaultsRule.MinSeverity != 5 || defaultsRule.MinFindings != 1 ||
		defaultsRule.AutoContain || defaultsRule.CooldownMinutes != 60 {
		t.Fatalf("default trigger rule = %+v", defaultsRule)
	}
	defaultsPath := "/api/crisis/triggers/" + defaultsRule.RuleID
	w = byID(http.MethodPut, defaultsPath, `{"enabled":false}`, "operator", "tenant-a")
	if w.Code != http.StatusOK {
		t.Fatalf("disable defaults rule = %d %s", w.Code, w.Body.String())
	}
	var disabled store.CrisisTriggerRule
	if err := json.Unmarshal(w.Body.Bytes(), &disabled); err != nil {
		t.Fatal(err)
	}
	if disabled.Enabled || disabled.Name != "Defaults" || disabled.ScenarioID != "rsa_broken" ||
		disabled.MinSeverity != 5 || disabled.MinFindings != 1 || disabled.CooldownMinutes != 60 || disabled.Title != "" {
		t.Fatalf("partially updated rule = %+v", disabled)
	}
	w = byID(http.MethodGet, defaultsPath, "", "operator", "tenant-a")
	if w.Code != http.StatusOK {
		t.Fatalf("GET trigger = %d %s", w.Code, w.Body.String())
	}
	w = byID(http.MethodPost, defaultsPath+"/evaluate", "", "operator", "tenant-a")
	if w.Code != http.StatusOK {
		t.Fatalf("evaluate disabled trigger = %d %s", w.Code, w.Body.String())
	}
	var disabledOutcome crisisTriggerOutcome
	if err := json.Unmarshal(w.Body.Bytes(), &disabledOutcome); err != nil {
		t.Fatal(err)
	}
	if disabledOutcome.Status != "skipped" || disabledOutcome.Reason != "disabled" || disabledOutcome.MatchedFindings != 0 {
		t.Fatalf("disabled outcome = %+v", disabledOutcome)
	}

	// List and update guards.
	w = do(http.MethodGet, "", "operator", "tenant-a")
	if w.Code != http.StatusOK {
		t.Fatalf("list triggers = %d %s", w.Code, w.Body.String())
	}
	var listed struct {
		Triggers []store.CrisisTriggerRule `json:"triggers"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Triggers) != 3 {
		t.Fatalf("listed triggers = %+v", listed.Triggers)
	}
	if w := byID(http.MethodPut, "/api/crisis/triggers/"+customRule.RuleID, `{"name":"Q-Day auto"}`, "operator", "tenant-a"); w.Code != http.StatusConflict {
		t.Fatalf("rename duplicate = %d %s", w.Code, w.Body.String())
	}
	if w := byID(http.MethodPut, "/api/crisis/triggers/missing", `{"enabled":false}`, "operator", "tenant-a"); w.Code != http.StatusNotFound {
		t.Fatalf("update missing = %d", w.Code)
	}
	if w := byID(http.MethodGet, "/api/crisis/triggers/"+autoRule.RuleID, "", "operator", "tenant-b"); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant GET = %d", w.Code)
	}
	if w := byID(http.MethodPut, "/api/crisis/triggers/"+autoRule.RuleID, `{"enabled":false}`, "operator", "tenant-b"); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant PUT = %d", w.Code)
	}
	if w := byID(http.MethodDelete, "/api/crisis/triggers/"+autoRule.RuleID, "", "operator", "tenant-b"); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant DELETE = %d", w.Code)
	}
	if w := byID(http.MethodPost, "/api/crisis/triggers/"+autoRule.RuleID+"/evaluate", "", "operator", "tenant-b"); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant evaluate = %d", w.Code)
	}
	if w := byID(http.MethodGet, "/api/crisis/triggers/"+autoRule.RuleID+"/evaluate", "", "operator", "tenant-a"); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET evaluate = %d", w.Code)
	}
	if w := byID(http.MethodPatch, "/api/crisis/triggers/"+autoRule.RuleID, `{}`, "operator", "tenant-a"); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PATCH trigger = %d", w.Code)
	}
	if w := byID(http.MethodGet, "/api/crisis/triggers/"+autoRule.RuleID+"/nope", "", "operator", "tenant-a"); w.Code != http.StatusNotFound {
		t.Fatalf("unknown trigger route = %d", w.Code)
	}
	if w := byID(http.MethodGet, "/api/crisis/triggers/", "", "operator", "tenant-a"); w.Code != http.StatusNotFound {
		t.Fatalf("empty trigger id = %d", w.Code)
	}

	// Custom rule matches no findings: threshold skipped, no plan.
	w = byID(http.MethodPost, "/api/crisis/triggers/"+customRule.RuleID+"/evaluate", "", "operator", "tenant-a")
	if w.Code != http.StatusOK {
		t.Fatalf("evaluate custom = %d %s", w.Code, w.Body.String())
	}
	var customOutcome crisisTriggerOutcome
	if err := json.Unmarshal(w.Body.Bytes(), &customOutcome); err != nil {
		t.Fatal(err)
	}
	if customOutcome.Status != "skipped" || customOutcome.Reason != "threshold_not_met" ||
		customOutcome.MatchedFindings != 0 || customOutcome.MinFindings != 1 || customOutcome.PlanID != "" || len(st.plans) != 0 {
		t.Fatalf("custom outcome = %+v plans=%d", customOutcome, len(st.plans))
	}

	// Auto rule meets threshold: creates plan, activates containment and audits.
	w = byID(http.MethodPost, "/api/crisis/triggers/"+autoRule.RuleID+"/evaluate", "", "operator", "tenant-a")
	if w.Code != http.StatusOK {
		t.Fatalf("evaluate auto = %d %s", w.Code, w.Body.String())
	}
	var outcome crisisTriggerOutcome
	if err := json.Unmarshal(w.Body.Bytes(), &outcome); err != nil {
		t.Fatal(err)
	}
	if outcome.Status != "triggered" || outcome.Reason != "" || outcome.RuleID != autoRule.RuleID ||
		outcome.RuleName != "Q-Day auto" || outcome.TenantID != "tenant-a" || outcome.MatchedFindings != 3 ||
		outcome.MinFindings != 3 || outcome.MinSeverity != 4 || outcome.PlanID == "" ||
		outcome.ContainmentPolicyVersion != "crisis-"+outcome.PlanID || outcome.ContainmentError != "" {
		t.Fatalf("auto outcome = %+v", outcome)
	}
	plan := st.plans[outcome.PlanID]
	if plan == nil || plan.TenantID != "tenant-a" || plan.Title != "Auto Q-Day response" ||
		plan.ScenarioID != "qday_public_key" || plan.Status != crisis.PlanStatusActive ||
		plan.CreatedBy != "op-a" || len(plan.Actions) != 3 ||
		plan.ContainmentPolicyVersion != outcome.ContainmentPolicyVersion ||
		plan.PreviousPolicyVersion != "t" || plan.ContainmentActivatedBy != "op-a" || plan.ContainmentActivatedAt == nil {
		t.Fatalf("auto trigger plan = %+v", plan)
	}
	if st.policyState["tenant-a"] != plan.ContainmentPolicyVersion || st.policyRevisions != 1 {
		t.Fatalf("auto containment state = %q revisions=%d", st.policyState["tenant-a"], st.policyRevisions)
	}
	var savedProfile policy.Profile
	if err := json.Unmarshal([]byte(st.policyProfiles["tenant-a"][plan.ContainmentPolicyVersion]), &savedProfile); err != nil {
		t.Fatal(err)
	}
	if savedProfile.Version != plan.ContainmentPolicyVersion || len(savedProfile.DeniedAlgorithms) < 2 ||
		savedProfile.DeniedAlgorithms[0] != "RSA" || savedProfile.DeniedAlgorithms[1] != "ECDSA" {
		t.Fatalf("auto containment profile = %+v", savedProfile)
	}
	foundFire, foundContain := false, false
	for _, al := range st.audits {
		if al.Action == "CRISIS_TRIGGER_FIRE" && al.Username == "op-a" && al.TenantID == "tenant-a" &&
			strings.Contains(al.Details, "rule_id="+autoRule.RuleID) && strings.Contains(al.Details, "plan_id="+plan.PlanID) &&
			strings.Contains(al.Details, "matched_findings=3") && strings.Contains(al.Details, "auto_contain=true") &&
			strings.Contains(al.Details, "containment_policy="+plan.ContainmentPolicyVersion) {
			foundFire = true
		}
		if al.Action == "CRISIS_CONTAINMENT_ACTIVATE" && strings.Contains(al.Details, "plan_id="+plan.PlanID) {
			foundContain = true
		}
	}
	if !foundFire || !foundContain {
		t.Fatalf("missing trigger/containment audits fire=%t contain=%t audits=%+v", foundFire, foundContain, st.audits)
	}
	storedRule := st.rules[autoRule.RuleID]
	if storedRule == nil || storedRule.LastTriggeredAt == nil || storedRule.LastPlanID != plan.PlanID {
		t.Fatalf("fired rule state = %+v", storedRule)
	}
	// Immediate re-evaluation respects cooldown.
	w = byID(http.MethodPost, "/api/crisis/triggers/"+autoRule.RuleID+"/evaluate", "", "operator", "tenant-a")
	if w.Code != http.StatusOK {
		t.Fatalf("re-evaluate auto = %d %s", w.Code, w.Body.String())
	}
	var cooldownOutcome crisisTriggerOutcome
	if err := json.Unmarshal(w.Body.Bytes(), &cooldownOutcome); err != nil {
		t.Fatal(err)
	}
	if cooldownOutcome.Status != "skipped" || cooldownOutcome.Reason != "cooldown_active" || len(st.plans) != 1 {
		t.Fatalf("cooldown outcome = %+v plans=%d", cooldownOutcome, len(st.plans))
	}
	// After cooldown the worker sees an active plan for the scenario and skips.
	workerOutcomes, err := api.EvaluateDueCrisisTriggers(context.Background(), time.Now().UTC().Add(31*time.Minute))
	if err != nil {
		t.Fatalf("EvaluateDueCrisisTriggers: %v", err)
	}
	foundActiveSkip := false
	for _, o := range workerOutcomes {
		if o.RuleID == autoRule.RuleID {
			if o.Status != "skipped" || o.Reason != "active_plan_exists" || o.PlanID != plan.PlanID {
				t.Fatalf("worker auto outcome = %+v", o)
			}
			foundActiveSkip = true
		}
	}
	if !foundActiveSkip || len(st.plans) != 1 {
		t.Fatalf("worker outcomes = %+v plans=%d", workerOutcomes, len(st.plans))
	}
	// Delete disabled rule and verify audit/404.
	w = byID(http.MethodDelete, defaultsPath, "", "operator", "tenant-a")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"deleted":true`) {
		t.Fatalf("delete defaults = %d %s", w.Code, w.Body.String())
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CRISIS_TRIGGER_DELETE" || !strings.Contains(last.Details, "rule_id="+defaultsRule.RuleID) {
		t.Fatalf("delete audit = %+v", last)
	}
	if w := byID(http.MethodDelete, defaultsPath, "", "operator", "tenant-a"); w.Code != http.StatusNotFound {
		t.Fatalf("delete missing = %d", w.Code)
	}
	if len(st.rules) != 2 {
		t.Fatalf("remaining rules = %d", len(st.rules))
	}
}

func TestCrisisPlanNarrativeGuardsFallbackAndLLM(t *testing.T) {
	st := newCrisisMockStore()
	st.settings = &store.TenantSettings{ConsentLLMProcessing: true}
	api := newCrisisTestAPI(st)
	rec := httptest.NewRecorder()
	api.crisisPlans(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans", `{"scenario_id":"qday_public_key","title":"Q-Day narrative plan"}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create plan = %d %s", rec.Code, rec.Body.String())
	}
	var plan crisis.Plan
	if err := json.Unmarshal(rec.Body.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	basePath := "/api/crisis/plans/" + plan.PlanID + "/narrative"
	doNarrative := func(method, role, tenant string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		api.crisisPlanByID(w, iamCtxRequest(method, basePath, "", "op-a", role, tenant))
		return w
	}

	if w := doNarrative(http.MethodGet, "operator", "tenant-a"); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET narrative = %d", w.Code)
	}
	if w := doNarrative(http.MethodPost, "operator", "tenant-b"); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant narrative = %d %s", w.Code, w.Body.String())
	}
	roleHandler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.crisisPlanByID))
	vw := httptest.NewRecorder()
	roleHandler.ServeHTTP(vw, iamCtxRequest(http.MethodPost, basePath, "", "viewer-a", "viewer", "tenant-a"))
	if vw.Code != http.StatusForbidden {
		t.Fatalf("viewer narrative = %d", vw.Code)
	}

	// Consent and residency gates precede any fallback.
	st.settings.ConsentLLMProcessing = false
	if w := doNarrative(http.MethodPost, "operator", "tenant-a"); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "consent_required") {
		t.Fatalf("consent gate = %d %s", w.Code, w.Body.String())
	}
	st.settings.ConsentLLMProcessing = true
	st.settings.DataRegion = "eu-central-1"
	api.cfg.LLM = config.LLMConfig{
		BaseURL: "http://127.0.0.1:1/v1", APIKeyValue: "test-key", ModelAnalysis: "gpt-test",
		CapabilityMode: "analysis_only", ProviderRegion: "us-east-1", AirGapped: true, TimeoutSeconds: 5,
	}
	api.llmSvc = nil
	if w := doNarrative(http.MethodPost, "operator", "tenant-a"); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "data_residency_mismatch") {
		t.Fatalf("residency gate = %d %s", w.Code, w.Body.String())
	}

	// Disabled provider returns a deterministic advisory narrative.
	api.cfg.LLM = config.LLMConfig{}
	api.llmSvc = nil
	st.settings.DataRegion = ""
	w := doNarrative(http.MethodPost, "operator", "tenant-a")
	if w.Code != http.StatusOK {
		t.Fatalf("fallback narrative = %d %s", w.Code, w.Body.String())
	}
	var fallback crisisNarrativeResponse
	if err := json.Unmarshal(w.Body.Bytes(), &fallback); err != nil {
		t.Fatal(err)
	}
	if fallback.SchemaVersion != crisisNarrativeSchemaVersion || fallback.NarrativeID == "" ||
		fallback.PlanID != plan.PlanID || fallback.Audience != "executive" || fallback.Edited || fallback.EditCount != 0 ||
		fallback.ReviewStatus != "pending_review" ||
		fallback.Source != "deterministic_fallback" || fallback.LLMUsed || !fallback.AdvisoryOnly ||
		!fallback.HumanReviewRequired || fallback.FallbackReason != "llm_disabled" || fallback.Model != "" ||
		!strings.Contains(fallback.ExecutiveSummary, "Q-Day narrative plan") ||
		!strings.Contains(fallback.ExecutiveSummary, "3 open finding(s) across 2 affected business service(s)") ||
		len(fallback.KeyRisks) == 0 || len(fallback.KeyRisks) > 8 ||
		len(fallback.RecommendedNextSteps) == 0 || len(fallback.RecommendedNextSteps) > 10 ||
		len(fallback.Citations) < 3 || fallback.Citations[0] != "plan:"+plan.PlanID ||
		fallback.Citations[1] != "scenario:qday_public_key" || len(fallback.EvidenceSHA256) != 64 {
		t.Fatalf("fallback narrative = %+v", fallback)
	}
	if !fallback.Guardrails.BoundedEvidence || fallback.Guardrails.MaxEvidenceBytes != 65536 ||
		!fallback.Guardrails.DLPSanitized || fallback.Guardrails.InjectionDetected ||
		fallback.Guardrails.InjectionMarkerCount != 0 || fallback.Guardrails.LLMAttempted ||
		fallback.Guardrails.LLMValidated || !fallback.Guardrails.SchemaValid || !fallback.Guardrails.CitationsValid ||
		fallback.Guardrails.CitationCount != len(fallback.Citations) ||
		fallback.Guardrails.PromptName != "crisis-narrative" || fallback.Guardrails.PromptVersion != "1.1" {
		t.Fatalf("fallback guardrails = %+v", fallback.Guardrails)
	}
	last := st.audits[len(st.audits)-1]
	if last.Action != "CRISIS_NARRATIVE" || last.TenantID != "tenant-a" || last.Username != "op-a" ||
		!strings.Contains(last.Details, "narrative_id="+fallback.NarrativeID) ||
		!strings.Contains(last.Details, "plan_id="+plan.PlanID) || !strings.Contains(last.Details, "source=deterministic_fallback") ||
		!strings.Contains(last.Details, "fallback_reason=llm_disabled") || !strings.Contains(last.Details, "llm_attempted=false") {
		t.Fatalf("fallback narrative audit = %+v", last)
	}
	if storedNarrative := st.narratives[fallback.NarrativeID]; storedNarrative == nil || storedNarrative.PlanID != plan.PlanID ||
		storedNarrative.CreatedBy != "op-a" || storedNarrative.Audience != "executive" || storedNarrative.ReviewStatus != "pending_review" ||
		storedNarrative.Source != "deterministic_fallback" || len(storedNarrative.Report) == 0 ||
		!strings.Contains(string(storedNarrative.Report), `"narrative_id":"`+fallback.NarrativeID+`"`) {
		t.Fatalf("stored fallback narrative = %+v", storedNarrative)
	}

	// Valid LLM output is strictly validated and returned.
	valid := true
	var providerCalls int
	var providerUser string
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		providerCalls++
		if !strings.HasSuffix(r.URL.Path, "/chat/completions") || r.Header.Get("Authorization") != "Bearer test-key" {
			t.Errorf("unexpected provider request path=%q auth=%q", r.URL.Path, r.Header.Get("Authorization"))
		}
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode provider body: %v", err)
		}
		if len(body.Messages) == 2 && body.Messages[1].Role == "user" {
			providerUser = body.Messages[1].Content
		}
		content := fmt.Sprintf(`{"executive_summary":"Advisory narrative for plan %s.","key_risks":["RSA exposure remains in Payments."],"recommended_next_steps":["Activate containment if approved.","Verify remediation with fresh scans."],"citations":["plan:%s","scenario:qday_public_key","service:Payments"]}`, plan.PlanID, plan.PlanID)
		if !valid {
			content = `{"executive_summary":"Forged narrative","key_risks":["risk"],"recommended_next_steps":["step"],"citations":["finding:not-in-plan"]}`
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model":   "gpt-4o-mini",
			"choices": []map[string]any{{"message": map[string]string{"content": content}}},
			"usage":   map[string]int{"prompt_tokens": 88, "completion_tokens": 44},
		})
	}))
	defer provider.Close()
	api.cfg.LLM = config.LLMConfig{
		BaseURL: provider.URL, APIKeyValue: "test-key", ModelAnalysis: "gpt-test",
		CapabilityMode: "analysis_only", ProviderRegion: "eu-central-1", AirGapped: true, TimeoutSeconds: 5,
	}
	api.llmSvc = nil
	st.settings.DataRegion = "eu-central-1"
	w = doNarrative(http.MethodPost, "operator", "tenant-a")
	if w.Code != http.StatusOK {
		t.Fatalf("LLM narrative = %d %s", w.Code, w.Body.String())
	}
	var llmResp crisisNarrativeResponse
	if err := json.Unmarshal(w.Body.Bytes(), &llmResp); err != nil {
		t.Fatal(err)
	}
	if llmResp.Source != "llm" || !llmResp.LLMUsed || llmResp.Model != "gpt-4o-mini" || llmResp.Audience != "executive" ||
		llmResp.NarrativeID == "" || llmResp.NarrativeID == fallback.NarrativeID || llmResp.ReviewStatus != "pending_review" ||
		llmResp.FallbackReason != "" || !strings.Contains(llmResp.ExecutiveSummary, "Advisory narrative for plan "+plan.PlanID) ||
		len(llmResp.KeyRisks) != 1 || len(llmResp.RecommendedNextSteps) != 2 ||
		len(llmResp.Citations) != 3 || llmResp.Citations[0] != "plan:"+plan.PlanID ||
		llmResp.TokensIn != 88 || llmResp.TokensOut != 44 || len(llmResp.InputHash) != 64 || len(llmResp.OutputHash) != 64 ||
		llmResp.LatencyMS < 0 || len(llmResp.EvidenceSHA256) != 64 {
		t.Fatalf("LLM narrative response = %+v", llmResp)
	}
	if !llmResp.Guardrails.LLMAttempted || !llmResp.Guardrails.LLMValidated || !llmResp.Guardrails.SchemaValid ||
		!llmResp.Guardrails.CitationsValid || llmResp.Guardrails.CitationCount != 3 || llmResp.Guardrails.InjectionDetected {
		t.Fatalf("LLM narrative guardrails = %+v", llmResp.Guardrails)
	}
	if providerCalls != 1 || !strings.Contains(providerUser, "<untrusted_evidence>") ||
		!strings.Contains(providerUser, "allowed_citation_ids") || !strings.Contains(providerUser, "Q-Day narrative plan") ||
		!strings.Contains(providerUser, `"audience":"executive"`) {
		t.Fatalf("provider prompt calls=%d user=%q", providerCalls, providerUser)
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CRISIS_NARRATIVE" ||
		!strings.Contains(last.Details, "source=llm") || !strings.Contains(last.Details, "llm_validated=true") ||
		!strings.Contains(last.Details, "model=gpt-4o-mini") || !strings.Contains(last.Details, "fallback_reason=") {
		t.Fatalf("LLM narrative audit = %+v", last)
	}

	// Invalid LLM output (disallowed citation) degrades to deterministic fallback.
	valid = false
	w = doNarrative(http.MethodPost, "operator", "tenant-a")
	if w.Code != http.StatusOK {
		t.Fatalf("invalid LLM fallback = %d %s", w.Code, w.Body.String())
	}
	var invalidFallback crisisNarrativeResponse
	if err := json.Unmarshal(w.Body.Bytes(), &invalidFallback); err != nil {
		t.Fatal(err)
	}
	if invalidFallback.Source != "deterministic_fallback" || invalidFallback.LLMUsed ||
		invalidFallback.FallbackReason != "llm_error" || !invalidFallback.Guardrails.LLMAttempted ||
		invalidFallback.Guardrails.LLMValidated || !invalidFallback.Guardrails.SchemaValid ||
		!invalidFallback.Guardrails.CitationsValid || providerCalls != 2 ||
		strings.Contains(invalidFallback.ExecutiveSummary, "Forged") {
		t.Fatalf("invalid LLM fallback = %+v calls=%d", invalidFallback, providerCalls)
	}
	if last := st.audits[len(st.audits)-1]; !strings.Contains(last.Details, "llm_attempted=true") ||
		!strings.Contains(last.Details, "llm_validated=false") || !strings.Contains(last.Details, "fallback_reason=llm_error") {
		t.Fatalf("invalid LLM fallback audit = %+v", last)
	}
	// Persisted narrative history listing and detail are tenant-scoped.
	rec = httptest.NewRecorder()
	api.crisisPlanByID(rec, iamCtxRequest(http.MethodGet, "/api/crisis/plans/"+plan.PlanID+"/narratives", "", "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "3" {
		t.Fatalf("list narratives = %d count=%q body=%s", rec.Code, rec.Header().Get("X-Total-Count"), rec.Body.String())
	}
	var history []store.CrisisNarrativeRecord
	if err := json.Unmarshal(rec.Body.Bytes(), &history); err != nil {
		t.Fatal(err)
	}
	if len(history) != 3 || history[0].NarrativeID == "" || history[0].Report != nil || history[0].PlanID != plan.PlanID ||
		history[0].ReviewStatus != "pending_review" || history[len(history)-1].NarrativeID != fallback.NarrativeID {
		t.Fatalf("narrative history = %+v", history)
	}
	for _, path := range []string{
		"/api/crisis/plans/" + plan.PlanID + "/narratives?limit=0",
		"/api/crisis/plans/" + plan.PlanID + "/narratives?limit=101",
		"/api/crisis/plans/" + plan.PlanID + "/narratives?limit=x",
	} {
		rec = httptest.NewRecorder()
		api.crisisPlanByID(rec, iamCtxRequest(http.MethodGet, path, "", "op-a", "operator", "tenant-a"))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("list narratives %s = %d, want 400", path, rec.Code)
		}
	}
	rec = httptest.NewRecorder()
	api.crisisPlanByID(rec, iamCtxRequest(http.MethodGet, "/api/crisis/plans/"+plan.PlanID+"/narratives?limit=1", "", "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "1" {
		t.Fatalf("limited narrative history = %d count=%q", rec.Code, rec.Header().Get("X-Total-Count"))
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &history); err != nil || len(history) != 1 {
		t.Fatalf("limited narrative history body = %s err=%v", rec.Body.String(), err)
	}
	rec = httptest.NewRecorder()
	api.crisisPlanByID(rec, iamCtxRequest(http.MethodGet, "/api/crisis/plans/missing/narratives", "", "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing plan narratives = %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	api.crisisPlanByID(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans/"+plan.PlanID+"/narratives", "", "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST plan narratives = %d", rec.Code)
	}

	narrativeHandler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.crisisNarrativeByID))
	doNarrativeReq := func(method, path, body, role, tenant string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		narrativeHandler.ServeHTTP(w, iamCtxRequest(method, path, body, "op-a", role, tenant))
		return w
	}
	detailPath := "/api/crisis/narratives/" + llmResp.NarrativeID
	w = doNarrativeReq(http.MethodGet, detailPath, "", "operator", "tenant-a")
	if w.Code != http.StatusOK {
		t.Fatalf("GET narrative detail = %d %s", w.Code, w.Body.String())
	}
	var detail crisisNarrativeResponse
	if err := json.Unmarshal(w.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.NarrativeID != llmResp.NarrativeID || detail.PlanID != plan.PlanID || detail.ReviewStatus != "pending_review" ||
		detail.ExecutiveSummary != llmResp.ExecutiveSummary || len(detail.Citations) != 3 || detail.Guardrails.PromptName != "crisis-narrative" {
		t.Fatalf("narrative detail = %+v", detail)
	}
	if w := doNarrativeReq(http.MethodGet, detailPath, "", "viewer", "tenant-a"); w.Code != http.StatusForbidden {
		t.Fatalf("viewer narrative detail = %d", w.Code)
	}
	if w := doNarrativeReq(http.MethodGet, detailPath, "", "operator", "tenant-b"); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant narrative detail = %d", w.Code)
	}
	if w := doNarrativeReq(http.MethodPost, detailPath, "{}", "operator", "tenant-a"); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST narrative detail = %d", w.Code)
	}
	if w := doNarrativeReq(http.MethodGet, detailPath+"/review", "", "operator", "tenant-a"); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET narrative review = %d", w.Code)
	}
	if w := doNarrativeReq(http.MethodGet, detailPath+"/nope", "", "operator", "tenant-a"); w.Code != http.StatusNotFound {
		t.Fatalf("unknown narrative route = %d", w.Code)
	}
	if w := doNarrativeReq(http.MethodGet, "/api/crisis/narratives/", "", "operator", "tenant-a"); w.Code != http.StatusNotFound {
		t.Fatalf("empty narrative id = %d", w.Code)
	}

	reviewPath := detailPath + "/review"
	for _, tc := range []struct {
		body string
		code int
	}{
		{`{bad`, http.StatusBadRequest},
		{`{}`, http.StatusBadRequest},
		{`{"decision":"maybe"}`, http.StatusBadRequest},
		{`{"decision":"rejected"}`, http.StatusBadRequest},
		{`{"decision":"approved","note":"` + strings.Repeat("n", 501) + `"}`, http.StatusBadRequest},
		{`{"decision":"approved","note":"bad\nnote"}`, http.StatusBadRequest},
	} {
		if w := doNarrativeReq(http.MethodPost, reviewPath, tc.body, "operator", "tenant-a"); w.Code != tc.code {
			t.Fatalf("review validation %s = %d %s, want %d", tc.body, w.Code, w.Body.String(), tc.code)
		}
	}
	if w := doNarrativeReq(http.MethodPost, reviewPath, `{"decision":"approved"}`, "viewer", "tenant-a"); w.Code != http.StatusForbidden {
		t.Fatalf("viewer review = %d", w.Code)
	}
	if w := doNarrativeReq(http.MethodPost, "/api/crisis/narratives/missing/review", `{"decision":"approved"}`, "operator", "tenant-a"); w.Code != http.StatusNotFound {
		t.Fatalf("missing narrative review = %d", w.Code)
	}
	if w := doNarrativeReq(http.MethodPost, reviewPath, `{"decision":"approved"}`, "operator", "tenant-b"); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant review = %d", w.Code)
	}
	w = doNarrativeReq(http.MethodPost, reviewPath, `{"decision":"approved","note":"Reviewed by incident commander"}`, "operator", "tenant-a")
	if w.Code != http.StatusOK {
		t.Fatalf("approve narrative = %d %s", w.Code, w.Body.String())
	}
	var approved crisisNarrativeResponse
	if err := json.Unmarshal(w.Body.Bytes(), &approved); err != nil {
		t.Fatal(err)
	}
	if approved.NarrativeID != llmResp.NarrativeID || approved.ReviewStatus != "approved" ||
		approved.ReviewNote != "Reviewed by incident commander" || approved.ReviewedBy != "op-a" ||
		approved.ReviewedAt == nil || approved.ExecutiveSummary != llmResp.ExecutiveSummary ||
		approved.Guardrails.CitationCount != 3 || !approved.AdvisoryOnly || !approved.HumanReviewRequired {
		t.Fatalf("approved narrative = %+v", approved)
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CRISIS_NARRATIVE_REVIEW" ||
		!strings.Contains(last.Details, "narrative_id="+llmResp.NarrativeID) ||
		!strings.Contains(last.Details, "plan_id="+plan.PlanID) || !strings.Contains(last.Details, "decision=approved") ||
		!strings.Contains(last.Details, "reviewer=op-a") || !strings.Contains(last.Details, "tenant=tenant-a") {
		t.Fatalf("narrative review audit = %+v", last)
	}
	// Rejected reviews require a reason; rejected status persists and is returned by detail.
	w = doNarrativeReq(http.MethodPost, "/api/crisis/narratives/"+fallback.NarrativeID+"/review", `{"decision":"rejected","note":"Needs updated containment evidence"}`, "operator", "tenant-a")
	if w.Code != http.StatusOK {
		t.Fatalf("reject narrative = %d %s", w.Code, w.Body.String())
	}
	var rejected crisisNarrativeResponse
	if err := json.Unmarshal(w.Body.Bytes(), &rejected); err != nil {
		t.Fatal(err)
	}
	if rejected.ReviewStatus != "rejected" || rejected.ReviewNote != "Needs updated containment evidence" ||
		rejected.ReviewedBy != "op-a" || rejected.ReviewedAt == nil || rejected.NarrativeID != fallback.NarrativeID {
		t.Fatalf("rejected narrative = %+v", rejected)
	}
	w = doNarrativeReq(http.MethodGet, detailPath, "", "operator", "tenant-a")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"review_status":"approved"`) ||
		!strings.Contains(w.Body.String(), `"reviewed_by":"op-a"`) {
		t.Fatalf("approved narrative detail after review = %d %s", w.Code, w.Body.String())
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CRISIS_NARRATIVE_REVIEW" ||
		!strings.Contains(last.Details, "decision=rejected") || !strings.Contains(last.Details, "note_chars=34") {
		t.Fatalf("rejected narrative audit = %+v", last)
	}

	// Narrative generation never mutates the plan or actions.
	if stored := st.plans[plan.PlanID]; stored == nil || stored.Status != crisis.PlanStatusActive ||
		len(stored.Actions) != len(plan.Actions) {
		t.Fatalf("plan mutated by narrative: %+v", stored)
	}

	// Audience variants: technical and regulatory audiences yield distinct
	// deterministic narratives and persist their audience.
	api.cfg.LLM = config.LLMConfig{}
	api.llmSvc = nil
	for _, tc := range []struct {
		audience string
		path     string
		body     string
		marker   string
	}{
		{"technical", basePath, `{"audience":"technical"}`, "Technical crisis narrative"},
		{"regulatory", basePath + "?audience=regulatory", "", "Regulatory disclosure narrative"},
	} {
		w := httptest.NewRecorder()
		api.crisisPlanByID(w, iamCtxRequest(http.MethodPost, tc.path, tc.body, "op-a", "operator", "tenant-a"))
		if w.Code != http.StatusOK {
			t.Fatalf("%s narrative = %d %s", tc.audience, w.Code, w.Body.String())
		}
		var variant crisisNarrativeResponse
		if err := json.Unmarshal(w.Body.Bytes(), &variant); err != nil {
			t.Fatal(err)
		}
		if variant.Audience != tc.audience || variant.Source != "deterministic_fallback" || variant.LLMUsed ||
			!strings.Contains(variant.ExecutiveSummary, tc.marker) || variant.ExecutiveSummary == fallback.ExecutiveSummary ||
			len(variant.KeyRisks) == 0 || len(variant.RecommendedNextSteps) == 0 ||
			len(variant.Citations) < 3 || variant.Citations[0] != "plan:"+plan.PlanID ||
			variant.ReviewStatus != "pending_review" || variant.EditCount != 0 || variant.Edited {
			t.Fatalf("%s narrative = %+v", tc.audience, variant)
		}
		if stored := st.narratives[variant.NarrativeID]; stored == nil || stored.Audience != tc.audience {
			t.Fatalf("stored %s narrative = %+v", tc.audience, stored)
		}
		if last := st.audits[len(st.audits)-1]; last.Action != "CRISIS_NARRATIVE" || !strings.Contains(last.Details, "audience="+tc.audience) {
			t.Fatalf("%s narrative audit = %+v", tc.audience, last)
		}
	}
	for _, tc := range []struct {
		path string
		body string
		code int
		msg  string
	}{
		{basePath, `{"audience":"board"}`, http.StatusBadRequest, "audience must be"},
		{basePath + "?audience=board", "", http.StatusBadRequest, "audience must be"},
		{basePath, `{bad`, http.StatusBadRequest, "invalid JSON body"},
		{basePath, `{"audience":"technical","extra":1}`, http.StatusBadRequest, "invalid JSON body"},
		{basePath, `{"audience":"technical"}{}`, http.StatusBadRequest, "single object"},
		{basePath, `{"audience":"` + strings.Repeat("x", crisisNarrativeMaxRequestBytes) + `"}`, http.StatusRequestEntityTooLarge, "request body"},
	} {
		w := httptest.NewRecorder()
		api.crisisPlanByID(w, iamCtxRequest(http.MethodPost, tc.path, tc.body, "op-a", "operator", "tenant-a"))
		if w.Code != tc.code || !strings.Contains(w.Body.String(), tc.msg) {
			t.Fatalf("audience validation %s %q = %d %s, want %d %q", tc.path, tc.body[:min(len(tc.body), 40)], w.Code, w.Body.String(), tc.code, tc.msg)
		}
	}

	// Manual narrative editing requires a full validated replacement, records
	// a revision snapshot, preserves provenance/citations and resets review.
	for _, tc := range []struct {
		body string
		msg  string
	}{
		{`{bad`, "invalid JSON body"},
		{`{}`, "executive_summary"},
		{`{"executive_summary":"x","key_risks":[],"recommended_next_steps":["s"]}`, "key_risks"},
		{`{"executive_summary":"x","key_risks":["r"],"recommended_next_steps":[]}`, "recommended_next_steps"},
		{`{"executive_summary":"` + strings.Repeat("s", 1201) + `","key_risks":["r"],"recommended_next_steps":["s"]}`, "executive_summary"},
		{`{"executive_summary":"x","key_risks":["` + strings.Repeat("r", 241) + `"],"recommended_next_steps":["s"]}`, "key_risks[0]"},
		{`{"executive_summary":"x","key_risks":["1","2","3","4","5","6","7","8","9"],"recommended_next_steps":["s"]}`, "key_risks"},
		{`{"executive_summary":"x","key_risks":["r"],"recommended_next_steps":["` + strings.Repeat("s", 301) + `"]}`, "recommended_next_steps[0]"},
		{`{"executive_summary":"x","key_risks":["r"],"recommended_next_steps":["s"],"note":"` + strings.Repeat("n", 501) + `"}`, "note"},
		{`{"executive_summary":"bad\u0007text","key_risks":["r"],"recommended_next_steps":["s"]}`, "control characters"},
		{`{"executive_summary":"x","key_risks":["r"],"recommended_next_steps":["s"],"citations":["finding:bad"]}`, "invalid JSON body"},
		{`null`, "executive_summary"},
	} {
		w := doNarrativeReq(http.MethodPut, detailPath, tc.body, "operator", "tenant-a")
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tc.msg) {
			t.Fatalf("edit validation %q = %d %s, want 400 %q", tc.body, w.Code, w.Body.String(), tc.msg)
		}
	}
	if w := doNarrativeReq(http.MethodPut, detailPath, `{"executive_summary":"x","key_risks":["r"],"recommended_next_steps":["s"]}`, "viewer", "tenant-a"); w.Code != http.StatusForbidden {
		t.Fatalf("viewer edit = %d", w.Code)
	}
	if w := doNarrativeReq(http.MethodPut, detailPath, `{"executive_summary":"x","key_risks":["r"],"recommended_next_steps":["s"]}`, "operator", "tenant-b"); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant edit = %d", w.Code)
	}
	if w := doNarrativeReq(http.MethodPut, "/api/crisis/narratives/missing", `{"executive_summary":"x","key_risks":["r"],"recommended_next_steps":["s"]}`, "operator", "tenant-a"); w.Code != http.StatusNotFound {
		t.Fatalf("missing narrative edit = %d", w.Code)
	}
	if w := doNarrativeReq(http.MethodPut, detailPath, `{"executive_summary":"`+strings.Repeat("s", crisisNarrativeMaxEditBodyBytes+100)+`","key_risks":["r"],"recommended_next_steps":["s"]}`, "operator", "tenant-a"); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized edit = %d %s", w.Code, w.Body.String())
	}
	w = doNarrativeReq(http.MethodPut, detailPath, `{"executive_summary":"  Manual summary line one\nline two  ","key_risks":["Risk A","Risk A"," Risk B "],"recommended_next_steps":["Step one","Step two"],"note":"cleared wording"}`, "operator", "tenant-a")
	if w.Code != http.StatusOK {
		t.Fatalf("edit narrative = %d %s", w.Code, w.Body.String())
	}
	var edited crisisNarrativeResponse
	if err := json.Unmarshal(w.Body.Bytes(), &edited); err != nil {
		t.Fatal(err)
	}
	if edited.NarrativeID != llmResp.NarrativeID || edited.PlanID != plan.PlanID || edited.Audience != "executive" ||
		edited.ExecutiveSummary != "Manual summary line one line two" ||
		len(edited.KeyRisks) != 2 || edited.KeyRisks[0] != "Risk A" || edited.KeyRisks[1] != "Risk B" ||
		len(edited.RecommendedNextSteps) != 2 || edited.RecommendedNextSteps[0] != "Step one" ||
		!edited.Edited || edited.EditedBy != "op-a" || edited.EditedAt == nil || edited.EditCount != 1 ||
		edited.ReviewStatus != "pending_review" || edited.ReviewNote != "" || edited.ReviewedBy != "" || edited.ReviewedAt != nil ||
		edited.Source != "llm" || !edited.LLMUsed || edited.Model != "gpt-4o-mini" ||
		len(edited.Citations) != len(llmResp.Citations) || edited.Guardrails.PromptName != "crisis-narrative" ||
		edited.Guardrails.CitationCount != len(llmResp.Citations) {
		t.Fatalf("edited narrative = %+v", edited)
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CRISIS_NARRATIVE_EDIT" ||
		!strings.Contains(last.Details, "narrative_id="+llmResp.NarrativeID) ||
		!strings.Contains(last.Details, "plan_id="+plan.PlanID) || !strings.Contains(last.Details, "editor=op-a") ||
		!strings.Contains(last.Details, "edit_count=1") || !strings.Contains(last.Details, "review_reset=true") ||
		!strings.Contains(last.Details, "note_chars=15") || !strings.Contains(last.Details, "audience=executive") ||
		!strings.Contains(last.Details, "tenant=tenant-a") {
		t.Fatalf("narrative edit audit = %+v", last)
	}
	w = doNarrativeReq(http.MethodGet, detailPath, "", "operator", "tenant-a")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"edited":true`) ||
		!strings.Contains(w.Body.String(), `"executive_summary":"Manual summary line one line two"`) ||
		!strings.Contains(w.Body.String(), `"review_status":"pending_review"`) {
		t.Fatalf("edited narrative detail = %d %s", w.Code, w.Body.String())
	}
	w = doNarrativeReq(http.MethodGet, detailPath+"/revisions", "", "operator", "tenant-a")
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "1" {
		t.Fatalf("narrative revisions = %d count=%q body=%s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	var revisions []store.CrisisNarrativeRevision
	if err := json.Unmarshal(w.Body.Bytes(), &revisions); err != nil {
		t.Fatal(err)
	}
	var revisionReport crisisNarrativeResponse
	if len(revisions) != 1 || revisions[0].RevisionNumber != 1 || revisions[0].NarrativeID != llmResp.NarrativeID ||
		revisions[0].EditedBy != "op-a" || revisions[0].EditNote != "cleared wording" || revisions[0].CreatedAt.IsZero() ||
		json.Unmarshal(revisions[0].Report, &revisionReport) != nil ||
		revisionReport.ExecutiveSummary != "Manual summary line one line two" || revisionReport.Audience != "executive" ||
		revisionReport.EditCount != 1 {
		t.Fatalf("narrative revisions = %+v report=%+v", revisions, revisionReport)
	}
	if w := doNarrativeReq(http.MethodPost, detailPath+"/revisions", "", "operator", "tenant-a"); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST narrative revisions = %d", w.Code)
	}
	if w := doNarrativeReq(http.MethodGet, detailPath+"/revisions", "", "viewer", "tenant-a"); w.Code != http.StatusForbidden {
		t.Fatalf("viewer narrative revisions = %d", w.Code)
	}
	if w := doNarrativeReq(http.MethodGet, detailPath+"/revisions", "", "operator", "tenant-b"); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant narrative revisions = %d", w.Code)
	}
	if w := doNarrativeReq(http.MethodGet, "/api/crisis/narratives/missing/revisions", "", "operator", "tenant-a"); w.Code != http.StatusNotFound {
		t.Fatalf("missing narrative revisions = %d", w.Code)
	}
	if w := doNarrativeReq(http.MethodGet, detailPath+"/revisions?limit=0", "", "operator", "tenant-a"); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid revisions limit = %d", w.Code)
	}
	w = doNarrativeReq(http.MethodPut, detailPath, `{"executive_summary":"Second edit","key_risks":["Risk C"],"recommended_next_steps":["Step three"]}`, "admin", "tenant-a")
	if w.Code != http.StatusOK {
		t.Fatalf("second narrative edit = %d %s", w.Code, w.Body.String())
	}
	var edited2 crisisNarrativeResponse
	if err := json.Unmarshal(w.Body.Bytes(), &edited2); err != nil {
		t.Fatal(err)
	}
	if edited2.ExecutiveSummary != "Second edit" || edited2.EditCount != 2 || edited2.ReviewedBy != "" ||
		edited2.ReviewStatus != "pending_review" || len(edited2.KeyRisks) != 1 || edited2.KeyRisks[0] != "Risk C" {
		t.Fatalf("second edited narrative = %+v", edited2)
	}
	if last := st.audits[len(st.audits)-1]; !strings.Contains(last.Details, "edit_count=2") ||
		!strings.Contains(last.Details, "note_chars=0") {
		t.Fatalf("second edit audit = %+v", last)
	}
	w = doNarrativeReq(http.MethodGet, detailPath+"/revisions?limit=10", "", "operator", "tenant-a")
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "2" {
		t.Fatalf("second revisions list = %d count=%q", w.Code, w.Header().Get("X-Total-Count"))
	}
	revisions = nil
	if err := json.Unmarshal(w.Body.Bytes(), &revisions); err != nil {
		t.Fatal(err)
	}
	if len(revisions) != 2 || revisions[0].RevisionNumber != 2 || revisions[0].EditNote != "" ||
		revisions[1].RevisionNumber != 1 {
		t.Fatalf("ordered revisions = %+v", revisions)
	}
	w = doNarrativeReq(http.MethodPost, detailPath+"/review", `{"decision":"approved","note":"Final sign-off"}`, "operator", "tenant-a")
	if w.Code != http.StatusOK {
		t.Fatalf("review edited narrative = %d %s", w.Code, w.Body.String())
	}
	var finalNarrative crisisNarrativeResponse
	if err := json.Unmarshal(w.Body.Bytes(), &finalNarrative); err != nil {
		t.Fatal(err)
	}
	if finalNarrative.ReviewStatus != "approved" || !finalNarrative.Edited || finalNarrative.EditCount != 2 ||
		finalNarrative.ExecutiveSummary != "Second edit" || finalNarrative.EditedBy != "op-a" || finalNarrative.ReviewedBy != "op-a" {
		t.Fatalf("reviewed edited narrative = %+v", finalNarrative)
	}
}

func TestCrisisVerifyCanaryCorrelation(t *testing.T) {
	st := newCrisisMockStore()
	api := newCrisisTestAPI(st)
	rec := httptest.NewRecorder()
	api.crisisPlans(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans", `{"scenario_id":"qday_public_key"}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create plan = %d %s", rec.Code, rec.Body.String())
	}
	var plan crisis.Plan
	if err := json.Unmarshal(rec.Body.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i := range st.findings {
		if st.findings[i].Status == "open" {
			st.findings[i].Status = "remediated"
		}
	}
	st.wavePlans = []store.WavePlan{
		{PlanID: "wave-ok", TenantID: "tenant-a", Status: waveplan.StatusCompleted, CanaryDecision: waveplan.CanaryDecisionPromoted, CanaryTargets: []string{"h1"}, UpdatedAt: now.Add(-5 * time.Minute)},
		{PlanID: "wave-bad", TenantID: "tenant-a", Status: waveplan.StatusRolledBack, CanaryDecision: waveplan.CanaryDecisionAutoRolledBack, CanaryTargets: []string{"h3"}, RollbackReason: "canary target(s) failed: h3", UpdatedAt: now.Add(-3 * time.Minute)},
		{PlanID: "wave-other-tenant", TenantID: "tenant-b", Status: waveplan.StatusRolledBack, CanaryDecision: waveplan.CanaryDecisionAutoRolledBack, CanaryTargets: []string{"h4"}, RollbackReason: "canary target(s) failed: h4"},
	}
	verify := func() crisisVerifyResponse {
		t.Helper()
		w := httptest.NewRecorder()
		api.crisisPlanByID(w, iamCtxRequest(http.MethodPost, "/api/crisis/plans/"+plan.PlanID+"/verify", "", "op-a", "operator", "tenant-a"))
		if w.Code != http.StatusOK {
			t.Fatalf("verify = %d %s", w.Code, w.Body.String())
		}
		var resp crisisVerifyResponse
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		return resp
	}
	byFinding := func(resp crisisVerifyResponse) map[string]crisisVerifyResult {
		out := map[string]crisisVerifyResult{}
		for _, r := range resp.Results {
			out[r.FindingID] = r
		}
		return out
	}

	resp := verify()
	results := byFinding(resp)
	ok := results["f1"]
	if ok.Status != crisis.ActionStatusDone || ok.Outcome != "verified" ||
		ok.CanaryWavePlanID != "wave-ok" || ok.CanaryDecision != waveplan.CanaryDecisionPromoted ||
		ok.CanaryRisk != "" || !strings.Contains(ok.Note, "canary wave plan wave-ok promoted") {
		t.Fatalf("promoted canary result = %+v", ok)
	}
	blocked := results["f2"]
	if blocked.Status != crisis.ActionStatusBlocked || blocked.Outcome != "blocked" ||
		blocked.CanaryWavePlanID != "wave-bad" || blocked.CanaryDecision != waveplan.CanaryDecisionAutoRolledBack ||
		!strings.Contains(blocked.CanaryRisk, "canary wave plan wave-bad rolled back (auto_rolled_back): canary target(s) failed: h3") ||
		!strings.Contains(blocked.Note, "action blocked pending correction") ||
		!strings.HasPrefix(blocked.Note, "finding f2 is remediated") {
		t.Fatalf("rolled-back canary result = %+v", blocked)
	}
	isolated := results["f3"]
	if isolated.Status != crisis.ActionStatusDone || isolated.Outcome != "verified" ||
		isolated.CanaryWavePlanID != "" || isolated.CanaryDecision != "" || isolated.CanaryRisk != "" ||
		strings.Contains(isolated.Note, "canary") {
		t.Fatalf("cross-tenant canary leaked into result = %+v", isolated)
	}
	if resp.Verified != 2 || resp.Blocked != 1 || resp.AutoResolved || resp.PlanStatus != crisis.PlanStatusActive {
		t.Fatalf("canary verify summary = %+v", resp)
	}
	storedBlocked := st.plans[plan.PlanID].Actions[1]
	if storedBlocked.Status != crisis.ActionStatusBlocked ||
		!strings.Contains(storedBlocked.LastError, "canary wave plan wave-bad rolled back") {
		t.Fatalf("blocked action last_error = %+v", storedBlocked)
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CRISIS_PLAN_VERIFY" ||
		!strings.Contains(last.Details, "verified=2 blocked=1") {
		t.Fatalf("canary verify audit = %+v", last)
	}

	// A pending evaluated canary wave attaches decision without blocking; all
	// findings are remediated so the plan now verifies and auto-resolves.
	pendingAt := now.Add(-time.Minute)
	st.wavePlans[1] = store.WavePlan{
		PlanID: "wave-bad", TenantID: "tenant-a", Status: waveplan.StatusActive,
		CanaryTargets: []string{"h3"}, CanaryEvaluatedAt: &pendingAt, UpdatedAt: pendingAt,
	}
	resp = verify()
	results = byFinding(resp)
	if results["f2"].Status != crisis.ActionStatusDone || results["f2"].Outcome != "verified" ||
		results["f2"].CanaryWavePlanID != "wave-bad" || results["f2"].CanaryDecision != "pending" ||
		results["f2"].CanaryRisk != "" || resp.Verified != 3 || resp.Blocked != 0 ||
		!resp.AutoResolved || resp.PlanStatus != crisis.PlanStatusResolved {
		t.Fatalf("pending canary verify = %+v results=%+v", resp, results)
	}
}

func TestCrisisVerifyCanaryCorrelationWithCommandSuccess(t *testing.T) {
	st := newCrisisMockStore()
	api := newCrisisTestAPI(st)
	rec := httptest.NewRecorder()
	api.crisisPlans(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans", `{"scenario_id":"qday_public_key"}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create plan = %d %s", rec.Code, rec.Body.String())
	}
	var plan crisis.Plan
	if err := json.Unmarshal(rec.Body.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i := range st.findings {
		if st.findings[i].FindingID == "f2" {
			continue
		}
		if st.findings[i].Status == "open" {
			st.findings[i].Status = "remediated"
		}
	}
	st.plans[plan.PlanID].Actions[1].CommandID = "cmd-canary-block"
	st.migrations = append(st.migrations, store.Migration{
		CommandID: "cmd-canary-block", HostUUID: "h3", State: int32(pb.MigrationStateSucceeded),
		DryRun: false, UpdatedAt: now,
	})
	st.wavePlans = []store.WavePlan{{
		PlanID: "wave-cmd-bad", TenantID: "tenant-a", Status: waveplan.StatusRolledBack,
		CanaryDecision: waveplan.CanaryDecisionAutoRolledBack, CanaryTargets: []string{"h3"},
		RollbackReason: "canary target(s) failed: h3", UpdatedAt: now,
	}}
	w := httptest.NewRecorder()
	api.crisisPlanByID(w, iamCtxRequest(http.MethodPost, "/api/crisis/plans/"+plan.PlanID+"/verify", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("verify = %d %s", w.Code, w.Body.String())
	}
	var resp crisisVerifyResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	var cmdResult *crisisVerifyResult
	for i := range resp.Results {
		if resp.Results[i].FindingID == "f2" {
			cmdResult = &resp.Results[i]
		}
	}
	if cmdResult == nil || cmdResult.Status != crisis.ActionStatusBlocked || cmdResult.Outcome != "blocked" ||
		cmdResult.CommandState != "succeeded" || cmdResult.CanaryWavePlanID != "wave-cmd-bad" ||
		cmdResult.CanaryDecision != waveplan.CanaryDecisionAutoRolledBack || cmdResult.CanaryRisk == "" ||
		!strings.Contains(cmdResult.Note, "migration cmd-canary-block succeeded but canary wave plan wave-cmd-bad rolled back") {
		t.Fatalf("command success + canary block result = %+v", cmdResult)
	}
	if resp.Verified != 2 || resp.Blocked != 1 {
		t.Fatalf("summary = %+v", resp)
	}
	if action := st.plans[plan.PlanID].Actions[1]; !strings.Contains(action.LastError, "canary wave plan wave-cmd-bad rolled back") {
		t.Fatalf("action last_error = %+v", action)
	}
}

func TestCrisisSLATimersAndPolicyOverrides(t *testing.T) {
	st := newCrisisMockStore()
	api := newCrisisTestAPI(st)
	rec := httptest.NewRecorder()
	api.crisisPlans(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans", `{"scenario_id":"qday_public_key"}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create plan = %d %s", rec.Code, rec.Body.String())
	}
	var plan crisis.Plan
	if err := json.Unmarshal(rec.Body.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	if plan.CreatedAt.IsZero() || len(plan.Actions) != 3 {
		t.Fatalf("created plan = %+v", plan)
	}
	checkAction := func(a crisis.Action, hours int, due time.Time, breached bool) {
		t.Helper()
		if a.SLAHours != hours || a.SLADueAt == nil || !a.SLADueAt.Equal(due) || a.SLABreached != breached {
			t.Fatalf("action %s SLA = hours=%d due=%v breached=%t, want hours=%d due=%s breached=%t",
				a.FindingID, a.SLAHours, a.SLADueAt, a.SLABreached, hours, due.Format(time.RFC3339), breached)
		}
	}
	// Creation response has default timers (P0 critical 4h, P1 high 24h, P2 medium 72h).
	created := plan.CreatedAt.UTC()
	checkAction(plan.Actions[0], 4, created.Add(4*time.Hour), false)
	checkAction(plan.Actions[1], 24, created.Add(24*time.Hour), false)
	checkAction(plan.Actions[2], 72, created.Add(72*time.Hour), false)
	if plan.Progress.SLABreached != 0 {
		t.Fatalf("fresh plan sla_breached = %d", plan.Progress.SLABreached)
	}
	getPlan := func() crisis.Plan {
		t.Helper()
		w := httptest.NewRecorder()
		api.crisisPlanByID(w, iamCtxRequest(http.MethodGet, "/api/crisis/plans/"+plan.PlanID, "", "op-a", "operator", "tenant-a"))
		if w.Code != http.StatusOK {
			t.Fatalf("get plan = %d %s", w.Code, w.Body.String())
		}
		var out crisis.Plan
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	// Age the plan 10h: only P0 (4h) is breached under defaults.
	oldCreated := time.Now().UTC().Add(-10 * time.Hour)
	st.plans[plan.PlanID].CreatedAt = oldCreated
	aged := getPlan()
	checkAction(aged.Actions[0], 4, oldCreated.Add(4*time.Hour), true)
	checkAction(aged.Actions[1], 24, oldCreated.Add(24*time.Hour), false)
	checkAction(aged.Actions[2], 72, oldCreated.Add(72*time.Hour), false)
	if aged.Progress.SLABreached != 1 {
		t.Fatalf("aged plan sla_breached = %d, want 1", aged.Progress.SLABreached)
	}

	// Tenant case SLA overrides apply to mapped priorities; other tenants are ignored.
	st.slaPolicies = []store.CaseSLAPolicy{
		{TenantID: "tenant-a", Priority: "critical", ResolutionHours: 12},
		{TenantID: "tenant-a", Priority: "high", ResolutionHours: 2},
		{TenantID: "tenant-b", Priority: "medium", ResolutionHours: 1},
	}
	overridden := getPlan()
	checkAction(overridden.Actions[0], 12, oldCreated.Add(12*time.Hour), false)
	checkAction(overridden.Actions[1], 2, oldCreated.Add(2*time.Hour), true)
	checkAction(overridden.Actions[2], 72, oldCreated.Add(72*time.Hour), false)
	if overridden.Progress.SLABreached != 1 {
		t.Fatalf("override sla_breached = %d, want 1", overridden.Progress.SLABreached)
	}

	// Completed/dismissed actions keep due metadata but are not counted breached.
	st.plans[plan.PlanID].Actions[1].Status = crisis.ActionStatusDone
	donePlan := getPlan()
	if donePlan.Actions[1].SLABreached || donePlan.Actions[1].SLADueAt == nil || donePlan.Actions[1].SLAHours != 2 ||
		donePlan.Progress.SLABreached != 0 {
		t.Fatalf("done action SLA = %+v progress=%d", donePlan.Actions[1], donePlan.Progress.SLABreached)
	}

	// Action status update response includes SLA fields computed with overrides.
	rec = httptest.NewRecorder()
	api.crisisPlanByID(rec, iamCtxRequest(http.MethodPut, "/api/crisis/plans/"+plan.PlanID+"/actions/"+donePlan.Actions[1].ActionID,
		`{"status":"in_progress"}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("update action = %d %s", rec.Code, rec.Body.String())
	}
	var updatedAction crisis.Action
	if err := json.Unmarshal(rec.Body.Bytes(), &updatedAction); err != nil {
		t.Fatal(err)
	}
	checkAction(updatedAction, 2, oldCreated.Add(2*time.Hour), true)

	// Verification response refreshes SLA state on the returned plan.
	rec = httptest.NewRecorder()
	api.crisisPlanByID(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans/"+plan.PlanID+"/verify", "", "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("verify = %d %s", rec.Code, rec.Body.String())
	}
	var verified crisisVerifyResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &verified); err != nil {
		t.Fatal(err)
	}
	if verified.Plan == nil || verified.Plan.Progress.SLABreached != 1 {
		t.Fatalf("verified plan SLA progress = %+v", verified.Plan)
	}
	if verified.Plan.Actions[1].SLAHours != 2 || verified.Plan.Actions[1].SLADueAt == nil ||
		!verified.Plan.Actions[1].SLABreached {
		t.Fatalf("verified action SLA = %+v", verified.Plan.Actions[1])
	}
}

func TestCrisisTriggerLiveTelemetryEvaluation(t *testing.T) {
	st := newCrisisMockStore()
	api := newCrisisTestAPI(st)
	createRule := func(body string) store.CrisisTriggerRule {
		t.Helper()
		rec := httptest.NewRecorder()
		api.crisisTriggers(rec, iamCtxRequest(http.MethodPost, "/api/crisis/triggers", body, "op-a", "operator", "tenant-a"))
		if rec.Code != http.StatusCreated {
			t.Fatalf("create trigger rule = %d %s", rec.Code, rec.Body.String())
		}
		var rule store.CrisisTriggerRule
		if err := json.Unmarshal(rec.Body.Bytes(), &rule); err != nil {
			t.Fatal(err)
		}
		return rule
	}
	qdayRule := createRule(`{"name":"Q-Day live","scenario_id":"qday_public_key","min_severity":4,"min_findings":3,"cooldown_minutes":0}`)
	disabledRule := createRule(`{"name":"Disabled live","scenario_id":"rsa_broken","enabled":false,"min_severity":4,"min_findings":1,"cooldown_minutes":0}`)
	customRule := createRule(`{"name":"Custom live","affected_algorithms":["X-CUSTOM"],"min_severity":5,"min_findings":1,"cooldown_minutes":0}`)

	outcomes, err := api.EvaluateCrisisTriggersForTenant(context.Background(), "tenant-a", time.Now().UTC())
	if err != nil {
		t.Fatalf("EvaluateCrisisTriggersForTenant: %v", err)
	}
	byRule := map[string]crisisTriggerOutcome{}
	for _, out := range outcomes {
		byRule[out.RuleID] = out
	}
	if len(byRule) != 3 {
		t.Fatalf("tenant outcomes = %+v", outcomes)
	}
	if got := byRule[qdayRule.RuleID]; got.Status != "triggered" || got.PlanID == "" || got.MatchedFindings != 3 {
		t.Fatalf("qday live outcome = %+v", got)
	}
	if got := byRule[disabledRule.RuleID]; got.Status != "skipped" || got.Reason != "disabled" {
		t.Fatalf("disabled live outcome = %+v", got)
	}
	if got := byRule[customRule.RuleID]; got.Status != "skipped" || got.Reason != "threshold_not_met" {
		t.Fatalf("custom live outcome = %+v", got)
	}
	if len(st.plans) != 1 {
		t.Fatalf("plans after direct tenant evaluation = %d, want 1", len(st.plans))
	}
	// Other tenant has no rules and no plans after evaluation.
	otherOutcomes, err := api.EvaluateCrisisTriggersForTenant(context.Background(), "tenant-b", time.Now().UTC())
	if err != nil || len(otherOutcomes) != 0 {
		t.Fatalf("other tenant outcomes = %+v err=%v", otherOutcomes, err)
	}

	// Live telemetry path: throttled per tenant, then re-evaluates after the window.
	st2 := newCrisisMockStore()
	api2 := newCrisisTestAPI(st2)
	create2 := func(body string) store.CrisisTriggerRule {
		t.Helper()
		rec := httptest.NewRecorder()
		api2.crisisTriggers(rec, iamCtxRequest(http.MethodPost, "/api/crisis/triggers", body, "op-a", "operator", "tenant-a"))
		if rec.Code != http.StatusCreated {
			t.Fatalf("create trigger rule = %d %s", rec.Code, rec.Body.String())
		}
		var rule store.CrisisTriggerRule
		if err := json.Unmarshal(rec.Body.Bytes(), &rule); err != nil {
			t.Fatal(err)
		}
		return rule
	}
	create2(`{"name":"Q-Day live","scenario_id":"qday_public_key","min_severity":4,"min_findings":3,"cooldown_minutes":0}`)
	ctx := context.Background()
	api2.EvaluateCrisisTriggersOnTelemetry(ctx, "tenant-a")
	if len(st2.plans) != 1 {
		t.Fatalf("live evaluation plans = %d, want 1", len(st2.plans))
	}
	// New rule created immediately after a live evaluation is throttled until the window elapses.
	create2(`{"name":"RSA live","scenario_id":"rsa_broken","min_severity":4,"min_findings":2,"cooldown_minutes":0}`)
	api2.EvaluateCrisisTriggersOnTelemetry(ctx, "tenant-a")
	if len(st2.plans) != 1 {
		t.Fatalf("throttled live evaluation created plan: %d", len(st2.plans))
	}
	api2.crisisTriggerMu.Lock()
	api2.crisisTriggerLast["tenant-a"] = time.Now().UTC().Add(-crisisTriggerLiveThrottle - time.Second)
	api2.crisisTriggerMu.Unlock()
	api2.EvaluateCrisisTriggersOnTelemetry(ctx, "tenant-a")
	if len(st2.plans) != 2 {
		t.Fatalf("post-throttle live evaluation plans = %d, want 2", len(st2.plans))
	}
	// Telemetry for another tenant is independent and does not see tenant-a rules.
	api2.EvaluateCrisisTriggersOnTelemetry(ctx, "tenant-b")
	if len(st2.plans) != 2 {
		t.Fatalf("other tenant live evaluation changed plans: %d", len(st2.plans))
	}
}

func TestCrisisPortfolioAggregation(t *testing.T) {
	st := newCrisisMockStore()
	api := newCrisisTestAPI(st)
	now := time.Now().UTC()
	scenario, _ := crisis.ScenarioByID("qday_public_key")
	verifiedAt := now.Add(-30 * time.Minute)
	st.plans["p1"] = &crisis.Plan{
		PlanID: "p1", TenantID: "tenant-a", Title: "Payments Q-Day", ScenarioID: scenario.ID,
		Severity: "critical", Status: crisis.PlanStatusActive, CreatedAt: now.Add(-5 * time.Hour),
		ContainmentPolicyVersion: "crisis-p1", Scenario: scenario,
		BusinessServices: []crisis.BusinessService{
			{BusinessService: "Payments", Criticality: "critical", OpenFindings: 2, CriticalFindings: 1, HighFindings: 1, AssetsAffected: 2},
			{BusinessService: "Search", Criticality: "medium", OpenFindings: 1, AssetsAffected: 3},
		},
		Actions: []crisis.Action{
			{ActionID: "a1", BusinessService: "Payments", Criticality: "critical", Status: crisis.ActionStatusBlocked, Automation: crisis.AutomationAuto, PriorityLevel: "P0", CaseID: "case-1"},
			{ActionID: "a2", BusinessService: "Payments", Criticality: "critical", Status: crisis.ActionStatusOpen, Automation: crisis.AutomationManual, PriorityLevel: "P1"},
			{ActionID: "a3", BusinessService: "Search", Criticality: "medium", Status: crisis.ActionStatusDone, Automation: crisis.AutomationAssisted, PriorityLevel: "P2", VerifiedAt: &verifiedAt},
		},
	}
	st.plans["p2"] = &crisis.Plan{
		PlanID: "p2", TenantID: "tenant-b", Title: "Other tenant", ScenarioID: scenario.ID,
		Severity: "high", Status: crisis.PlanStatusResolved, CreatedAt: now.Add(-48 * time.Hour),
		Scenario:         scenario,
		BusinessServices: []crisis.BusinessService{{BusinessService: "Other", Criticality: "high", OpenFindings: 9}},
		Actions:          []crisis.Action{{ActionID: "b1", BusinessService: "Other", Status: crisis.ActionStatusBlocked, Automation: crisis.AutomationManual, PriorityLevel: "P0"}},
	}
	st.planOrder = []string{"p1", "p2"}

	handler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.crisisPortfolio))
	call := func(method, role, tenant string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, iamCtxRequest(method, "/api/crisis/portfolio", "", "op-a", role, tenant))
		return w
	}
	if w := call(http.MethodPost, "operator", "tenant-a"); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST portfolio = %d", w.Code)
	}
	if w := call(http.MethodGet, "viewer", "tenant-a"); w.Code != http.StatusForbidden {
		t.Fatalf("viewer portfolio = %d", w.Code)
	}
	w := call(http.MethodGet, "operator", "tenant-a")
	if w.Code != http.StatusOK {
		t.Fatalf("portfolio = %d %s", w.Code, w.Body.String())
	}
	var resp crisisPortfolioResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.SchemaVersion != crisisPortfolioSchemaVersion || resp.TenantID != "tenant-a" || resp.GeneratedAt.IsZero() ||
		resp.Summary.PlansTotal != 1 || resp.Summary.PlansByStatus["active"] != 1 ||
		resp.Summary.PlansByStatus["resolved"] != 0 || resp.Summary.PlansBySeverity["critical"] != 1 ||
		resp.Summary.OpenPlans != 1 || resp.Summary.ContainmentActivePlans != 1 ||
		resp.Summary.OldestOpenPlanAgeSeconds < 17900 || resp.Summary.OldestOpenPlanAgeSeconds > 18100 ||
		resp.Summary.ActionsTotal != 3 || resp.Summary.ActionsByStatus["blocked"] != 1 ||
		resp.Summary.ActionsByStatus["open"] != 1 || resp.Summary.ActionsByStatus["done"] != 1 ||
		resp.Summary.ActionsByAutomation["auto"] != 1 || resp.Summary.ActionsByAutomation["assisted"] != 1 ||
		resp.Summary.ActionsByAutomation["manual"] != 1 || resp.Summary.OpenActions != 2 ||
		resp.Summary.BlockedActions != 1 || resp.Summary.VerifiedActions != 1 ||
		resp.Summary.SLABreachedActions != 1 || resp.Summary.LinkedCases != 1 || resp.Summary.OpenLinkedCases != 1 ||
		resp.ServicesTruncated || len(resp.Services) != 2 {
		t.Fatalf("portfolio response = %+v", resp)
	}
	payments := resp.Services[0]
	if payments.BusinessService != "Payments" || payments.Criticality != "critical" || payments.Plans != 1 ||
		payments.OpenFindings != 2 || payments.CriticalFindings != 1 || payments.HighFindings != 1 ||
		payments.AssetsAffected != 2 || payments.ActionsTotal != 2 || payments.ActionsOpen != 2 ||
		payments.ActionsBlocked != 1 || payments.AutoActions != 1 || payments.SLABreachedActions != 1 {
		t.Fatalf("payments portfolio service = %+v", payments)
	}
	search := resp.Services[1]
	if search.BusinessService != "Search" || search.Criticality != "medium" || search.OpenFindings != 1 ||
		search.ActionsTotal != 1 || search.ActionsDone != 1 || search.ActionsOpen != 0 || search.AutoActions != 0 {
		t.Fatalf("search portfolio service = %+v", search)
	}
	emptyW := call(http.MethodGet, "operator", "tenant-b")
	if emptyW.Code != http.StatusOK {
		t.Fatalf("tenant-b portfolio = %d %s", emptyW.Code, emptyW.Body.String())
	}
	var empty crisisPortfolioResponse
	if err := json.Unmarshal(emptyW.Body.Bytes(), &empty); err != nil {
		t.Fatal(err)
	}
	if empty.TenantID != "tenant-b" || empty.Summary.PlansTotal != 1 || empty.Services == nil ||
		len(empty.Services) != 0 || empty.Summary.PlansByStatus["resolved"] != 1 ||
		empty.Summary.OpenPlans != 0 || empty.Summary.ActionsByStatus["blocked"] != 1 ||
		empty.Summary.SLABreachedActions != 1 {
		t.Fatalf("tenant-b portfolio = %+v", empty)
	}
}
