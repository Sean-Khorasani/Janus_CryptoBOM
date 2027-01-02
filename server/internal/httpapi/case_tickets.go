package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/netguard"
	"github.com/janus-cbom/janus/server/internal/store"
)

type caseTicketRequest struct {
	Provider    string `json:"provider"`
	RouteID     string `json:"route_id"`
	ExternalKey string `json:"external_key"`
}

type itsmTicketStatus struct {
	Status   string
	Category string
	URL      string
}

func normalizeTenant(tenant string) string {
	if tenant == "" {
		return "default"
	}
	return tenant
}

func validTicketProvider(provider string) bool {
	return provider == "jira" || provider == "servicenow"
}

func validExternalTicketKey(key string) bool {
	if len(key) < 1 || len(key) > 128 {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func (a *API) ticketHTTPClient() *http.Client {
	if a.itsmClient != nil {
		return a.itsmClient
	}
	return netguard.NewSafeClient(15 * time.Second)
}

func ticketProviderConfig(route *store.NotificationRoute, provider string) (string, map[string]string, error) {
	if route == nil {
		return "", nil, errors.New("notification route not found")
	}
	if strings.ToLower(route.Channel) != provider {
		return "", nil, fmt.Errorf("route channel %q does not match provider %q", route.Channel, provider)
	}
	base := strings.TrimRight(strings.TrimSpace(route.Target), "/")
	if base == "" {
		return "", nil, errors.New("route target is empty")
	}
	cfg := route.Config
	if cfg == nil {
		cfg = map[string]string{}
	}
	return base, cfg, nil
}

func readTicketResponse(body io.Reader, limit int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(body, limit+1))
}

func decodeTicketBody(raw []byte, limit int64) ([]byte, error) {
	if int64(len(raw)) > limit {
		return nil, errors.New("provider response too large")
	}
	return raw, nil
}

func (a *API) createJiraCaseTicket(ctx context.Context, route *store.NotificationRoute, c *store.SOCCase) (string, string, error) {
	base, cfg, err := ticketProviderConfig(route, "jira")
	if err != nil {
		return "", "", err
	}
	email := strings.TrimSpace(cfg["email"])
	token := strings.TrimSpace(cfg["api_token"])
	project := strings.ToUpper(strings.TrimSpace(cfg["project_key"]))
	if email == "" || token == "" || project == "" {
		return "", "", errors.New("jira route requires email, api_token and project_key config")
	}
	issueType := strings.TrimSpace(cfg["issue_type"])
	if issueType == "" {
		issueType = "Task"
	}
	description := fmt.Sprintf("Janus SOC case: %s\n\n%s", c.Title, c.Summary)
	payload := map[string]any{
		"fields": map[string]any{
			"project": map[string]string{"key": project}, "summary": c.Title,
			"description": description, "issuetype": map[string]string{"name": issueType},
			"labels": []string{"janus", "soc-case"},
		},
	}
	body, _ := json.Marshal(payload)
	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, base+"/rest/api/3/issue", bytes.NewReader(body))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "janus-itsm")
	req.SetBasicAuth(email, token)
	resp, err := a.ticketHTTPClient().Do(req)
	if err != nil {
		return "", "", errors.New("jira request failed")
	}
	defer resp.Body.Close()
	raw, _ := readTicketResponse(resp.Body, 512<<10)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("jira returned HTTP %d", resp.StatusCode)
	}
	var out struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || strings.TrimSpace(out.Key) == "" {
		return "", "", errors.New("jira did not return an issue key")
	}
	key := strings.TrimSpace(out.Key)
	return key, base + "/browse/" + url.PathEscape(key), nil
}

func fetchJiraTicketStatus(ctx context.Context, client *http.Client, route *store.NotificationRoute, key string) (*itsmTicketStatus, error) {
	base, cfg, err := ticketProviderConfig(route, "jira")
	if err != nil {
		return nil, err
	}
	email := strings.TrimSpace(cfg["email"])
	token := strings.TrimSpace(cfg["api_token"])
	if email == "" || token == "" {
		return nil, errors.New("jira route requires email and api_token config")
	}
	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	endpoint := base + "/rest/api/3/issue/" + url.PathEscape(key) + "?fields=status"
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "janus-itsm")
	req.SetBasicAuth(email, token)
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("jira request failed")
	}
	defer resp.Body.Close()
	raw, _ := readTicketResponse(resp.Body, 512<<10)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jira returned HTTP %d", resp.StatusCode)
	}
	var out struct {
		Fields struct {
			Status struct {
				Name           string `json:"name"`
				StatusCategory struct {
					Key string `json:"key"`
				} `json:"statusCategory"`
			} `json:"status"`
		} `json:"fields"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || strings.TrimSpace(out.Fields.Status.Name) == "" {
		return nil, errors.New("jira response did not include issue status")
	}
	status := strings.TrimSpace(out.Fields.Status.Name)
	catKey := strings.ToLower(strings.TrimSpace(out.Fields.Status.StatusCategory.Key))
	lowerStatus := strings.ToLower(status)
	category := "open"
	if catKey == "done" || strings.Contains(lowerStatus, "resolved") || strings.Contains(lowerStatus, "closed") || strings.Contains(lowerStatus, "done") {
		category = "done"
	}
	return &itsmTicketStatus{Status: status, Category: category, URL: base + "/browse/" + url.PathEscape(key)}, nil
}

func (a *API) createServiceNowCaseTicket(ctx context.Context, route *store.NotificationRoute, c *store.SOCCase) (string, string, error) {
	base, cfg, err := ticketProviderConfig(route, "servicenow")
	if err != nil {
		return "", "", err
	}
	username := strings.TrimSpace(cfg["username"])
	password := cfg["password"]
	if username == "" || password == "" {
		return "", "", errors.New("servicenow route requires username and password config")
	}
	urgency := strings.TrimSpace(cfg["urgency"])
	if urgency == "" {
		urgency = "2"
	}
	category := strings.TrimSpace(cfg["category"])
	if category == "" {
		category = "security"
	}
	payload := map[string]any{
		"short_description": c.Title,
		"description":       fmt.Sprintf("Janus SOC case: %s\n\n%s", c.Title, c.Summary),
		"urgency":           urgency,
		"impact":            urgency,
		"category":          category,
	}
	body, _ := json.Marshal(payload)
	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, base+"/api/now/table/incident", bytes.NewReader(body))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "janus-itsm")
	req.SetBasicAuth(username, password)
	resp, err := a.ticketHTTPClient().Do(req)
	if err != nil {
		return "", "", errors.New("servicenow request failed")
	}
	defer resp.Body.Close()
	raw, _ := readTicketResponse(resp.Body, 512<<10)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("servicenow returned HTTP %d", resp.StatusCode)
	}
	var out struct {
		Result map[string]any `json:"result"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.Result == nil {
		return "", "", errors.New("servicenow did not return an incident")
	}
	sysID := cmdbValueString(out.Result["sys_id"])
	number := cmdbValueString(out.Result["number"])
	key := number
	if key == "" {
		key = sysID
	}
	if key == "" {
		return "", "", errors.New("servicenow did not return an incident number or sys_id")
	}
	ticketURL := ""
	if sysID != "" {
		ticketURL = base + "/nav_to.do?uri=incident.do?sys_id=" + url.QueryEscape(sysID)
	}
	return key, ticketURL, nil
}

func isServiceNowSysID(value string) bool {
	if len(value) != 32 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func serviceNowStateStatus(state string) (string, string) {
	v := strings.TrimSpace(strings.ToLower(state))
	switch v {
	case "1", "new":
		return "New", "open"
	case "2", "in progress", "in_progress":
		return "In Progress", "open"
	case "3", "on hold", "on_hold":
		return "On Hold", "open"
	case "6", "resolved":
		return "Resolved", "done"
	case "7", "closed":
		return "Closed", "closed"
	default:
		if v == "" {
			return "", "unknown"
		}
		return state, "unknown"
	}
}

func fetchServiceNowTicketStatus(ctx context.Context, client *http.Client, route *store.NotificationRoute, key string) (*itsmTicketStatus, error) {
	base, cfg, err := ticketProviderConfig(route, "servicenow")
	if err != nil {
		return nil, err
	}
	username := strings.TrimSpace(cfg["username"])
	password := cfg["password"]
	if username == "" || password == "" {
		return nil, errors.New("servicenow route requires username and password config")
	}
	var endpoint string
	if isServiceNowSysID(key) {
		endpoint = base + "/api/now/table/incident/" + url.PathEscape(key) + "?sysparm_fields=sys_id,number,state"
	} else {
		endpoint = base + "/api/now/table/incident?sysparm_query=" + url.QueryEscape("number="+key) +
			"&sysparm_limit=1&sysparm_fields=sys_id,number,state"
	}
	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "janus-itsm")
	req.SetBasicAuth(username, password)
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("servicenow request failed")
	}
	defer resp.Body.Close()
	raw, _ := readTicketResponse(resp.Body, 512<<10)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("servicenow returned HTTP %d", resp.StatusCode)
	}
	var wrapper struct {
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil || len(wrapper.Result) == 0 {
		return nil, errors.New("servicenow response did not include an incident")
	}
	var record map[string]any
	if err := json.Unmarshal(wrapper.Result, &record); err != nil {
		var list []map[string]any
		if err := json.Unmarshal(wrapper.Result, &list); err != nil || len(list) == 0 {
			return nil, errors.New("servicenow incident not found")
		}
		record = list[0]
	}
	if record == nil {
		return nil, errors.New("servicenow incident not found")
	}
	status, category := serviceNowStateStatus(cmdbValueString(record["state"]))
	sysID := cmdbValueString(record["sys_id"])
	if sysID == "" && isServiceNowSysID(key) {
		sysID = key
	}
	linkURL := ""
	if sysID != "" {
		linkURL = base + "/nav_to.do?uri=incident.do?sys_id=" + url.QueryEscape(sysID)
	}
	return &itsmTicketStatus{Status: status, Category: category, URL: linkURL}, nil
}

func fetchTicketStatusForLink(ctx context.Context, client *http.Client, route *store.NotificationRoute, provider, key string) (*itsmTicketStatus, error) {
	if provider == "jira" {
		return fetchJiraTicketStatus(ctx, client, route, key)
	}
	return fetchServiceNowTicketStatus(ctx, client, route, key)
}

// caseTickets handles GET/POST /api/cases/{case_id}/tickets.
func (a *API) caseTickets(w http.ResponseWriter, r *http.Request, caseID string) {
	tenant := TenantFromContext(r.Context())
	tenant = normalizeTenant(tenant)
	current, ok := a.getSOCCaseScoped(w, r, tenant, caseID)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		links, err := a.store.ListCaseTicketLinks(r.Context(), tenant, caseID)
		if err != nil {
			writeError(w, err)
			return
		}
		if links == nil {
			links = []store.CaseTicketLink{}
		}
		w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(links)))
		writeJSON(w, http.StatusOK, links)
	case http.MethodPost:
		if !requireWriteRole(w, r) {
			return
		}
		var req caseTicketRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		req.Provider = strings.ToLower(strings.TrimSpace(req.Provider))
		req.RouteID = strings.TrimSpace(req.RouteID)
		req.ExternalKey = strings.TrimSpace(req.ExternalKey)
		if !validTicketProvider(req.Provider) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "provider must be jira or servicenow"})
			return
		}
		if req.RouteID == "" || len(req.RouteID) > 128 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "route_id is required"})
			return
		}
		if req.ExternalKey != "" && !validExternalTicketKey(req.ExternalKey) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "external_key must be 1-128 letters, digits, dot, underscore or hyphen"})
			return
		}
		route, err := a.store.GetNotificationRoute(r.Context(), tenant, req.RouteID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "notification route not found"})
				return
			}
			writeError(w, err)
			return
		}
		if _, _, err := ticketProviderConfig(route, req.Provider); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		sc := current
		actor := auditActor(r)
		action := "CASE_TICKET_CREATE"
		key := req.ExternalKey
		ticketURL := ""
		status := ""
		category := ""
		if key != "" {
			action = "CASE_TICKET_LINK"
			st, fetchErr := fetchTicketStatusForLink(r.Context(), a.ticketHTTPClient(), route, req.Provider, key)
			if fetchErr != nil {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to fetch ticket: " + fetchErr.Error()})
				return
			}
			status, category, ticketURL = st.Status, st.Category, st.URL
		} else {
			if req.Provider == "jira" {
				key, ticketURL, err = a.createJiraCaseTicket(r.Context(), route, sc)
			} else {
				key, ticketURL, err = a.createServiceNowCaseTicket(r.Context(), route, sc)
			}
			if err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to create ticket: " + err.Error()})
				return
			}
			if st, fetchErr := fetchTicketStatusForLink(r.Context(), a.ticketHTTPClient(), route, req.Provider, key); fetchErr == nil {
				status, category = st.Status, st.Category
				if ticketURL == "" || req.Provider == "servicenow" {
					if st.URL != "" {
						ticketURL = st.URL
					}
				}
			}
		}
		link, err := a.store.CreateCaseTicketLink(r.Context(), &store.CaseTicketLink{
			TenantID: tenant, CaseID: caseID, Provider: req.Provider, RouteID: req.RouteID,
			ExternalKey: key, ExternalURL: ticketURL, ExternalStatus: status,
			ExternalStatusCategory: category, CreatedBy: actor,
		})
		if err != nil {
			if isUniqueViolation(err) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "ticket is already linked to this case"})
				return
			}
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: action,
			Details: fmt.Sprintf("case_id=%s provider=%s external_key=%s route_id=%s tenant=%s", caseID, req.Provider, key, req.RouteID, tenant),
		})
		writeJSON(w, http.StatusCreated, link)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// caseTicketItem handles DELETE /api/cases/{case_id}/tickets/{link_id}.
func (a *API) caseTicketItem(w http.ResponseWriter, r *http.Request, caseID, linkID string) {
	if r.Method != http.MethodDelete {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	if _, ok := a.getSOCCaseScoped(w, r, tenant, caseID); !ok {
		return
	}
	deleted, err := a.store.DeleteCaseTicketLink(r.Context(), tenant, caseID, linkID)
	if err != nil {
		writeError(w, err)
		return
	}
	if !deleted {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "ticket link not found"})
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: auditActor(r), Action: "CASE_TICKET_UNLINK",
		Details: fmt.Sprintf("case_id=%s link_id=%s tenant=%s", caseID, linkID, tenant),
	})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "link_id": linkID})
}

type crisisActionCaseSyncStore interface {
	SyncCrisisActionsFromCase(ctx context.Context, tenantID, caseID, caseStatus, note, actor string, now time.Time) (*store.CrisisActionCaseSyncResult, error)
}

type caseTicketSyncOutcome struct {
	Link                    *store.CaseTicketLink
	CaseStatus              string
	CaseStatusChanged       bool
	CrisisActionsUpdated    int
	CrisisPlanIDs           []string
	CrisisAutoResolvedPlans []string
	CrisisReopenedPlans     []string
	StatusCode              int
	Error                   string
	InternalErr             error
}

func (a *API) syncCaseTicketCore(ctx context.Context, tenant, caseID, linkID, actor string) caseTicketSyncOutcome {
	tenant = normalizeTenant(tenant)
	sc, err := a.store.GetSOCCase(ctx, tenant, caseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return caseTicketSyncOutcome{StatusCode: http.StatusNotFound, Error: "case not found"}
		}
		return caseTicketSyncOutcome{StatusCode: http.StatusInternalServerError, InternalErr: err}
	}
	link, err := a.store.GetCaseTicketLink(ctx, tenant, caseID, linkID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return caseTicketSyncOutcome{StatusCode: http.StatusNotFound, Error: "ticket link not found"}
		}
		return caseTicketSyncOutcome{StatusCode: http.StatusInternalServerError, InternalErr: err}
	}
	route, err := a.store.GetNotificationRoute(ctx, tenant, link.RouteID)
	if err != nil || route == nil {
		return caseTicketSyncOutcome{StatusCode: http.StatusBadRequest, Error: "linked notification route is missing or incompatible"}
	}
	provider := link.Provider
	if _, _, cfgErr := ticketProviderConfig(route, provider); cfgErr != nil {
		return caseTicketSyncOutcome{StatusCode: http.StatusBadRequest, Error: "linked notification route is missing or incompatible"}
	}
	fetched, fetchErr := fetchTicketStatusForLink(ctx, a.ticketHTTPClient(), route, provider, link.ExternalKey)
	now := time.Now().UTC()
	if fetchErr != nil {
		updated, uErr := a.store.UpdateCaseTicketLinkSync(ctx, tenant, caseID, linkID,
			link.ExternalStatus, link.ExternalStatusCategory, link.ExternalURL, truncateRunes(fetchErr.Error(), 256), now)
		if uErr != nil {
			return caseTicketSyncOutcome{StatusCode: http.StatusInternalServerError, InternalErr: uErr}
		}
		_ = a.store.InsertAuditLog(ctx, &store.AuditLog{
			TenantID: tenant, Username: actor, Action: "CASE_TICKET_SYNC",
			Details: fmt.Sprintf("success=false case_id=%s link_id=%s provider=%s external_key=%s error=%s tenant=%s",
				caseID, linkID, provider, link.ExternalKey, truncateRunes(fetchErr.Error(), 160), tenant),
		})
		return caseTicketSyncOutcome{Link: updated, StatusCode: http.StatusBadGateway, Error: "ticket sync failed: " + fetchErr.Error()}
	}
	ticketURL := fetched.URL
	if ticketURL == "" {
		ticketURL = link.ExternalURL
	}
	updated, err := a.store.UpdateCaseTicketLinkSync(ctx, tenant, caseID, linkID, fetched.Status, fetched.Category, ticketURL, "", now)
	if err != nil {
		return caseTicketSyncOutcome{StatusCode: http.StatusInternalServerError, InternalErr: err}
	}
	// Two-way case status mapping: resolved/closed ITSM tickets resolve open
	// cases; a reopened ticket returns a resolved case to in_progress.
	oldStatus := sc.Status
	newStatus := oldStatus
	switch {
	case (fetched.Category == "done" || fetched.Category == "closed") && (oldStatus == "new" || oldStatus == "triaged" || oldStatus == "in_progress"):
		newStatus = "resolved"
	case fetched.Category == "open" && oldStatus == "resolved":
		newStatus = "in_progress"
	}
	caseStatusChanged := newStatus != oldStatus
	if caseStatusChanged {
		sc.Status = newStatus
		sc.UpdatedBy = "itsm:" + provider
		if _, err := a.store.UpdateSOCCase(ctx, sc); err != nil {
			return caseTicketSyncOutcome{StatusCode: http.StatusInternalServerError, InternalErr: err}
		}
	}
	out := caseTicketSyncOutcome{
		Link: updated, CaseStatus: newStatus, CaseStatusChanged: caseStatusChanged, StatusCode: http.StatusOK,
		CrisisPlanIDs: []string{}, CrisisAutoResolvedPlans: []string{}, CrisisReopenedPlans: []string{},
	}
	// Propagate resolved/reopened SOC case state into linked crisis actions
	// when the underlying store supports the transactional sync hook.
	crisisSyncStatus := ""
	switch {
	case newStatus == "resolved":
		crisisSyncStatus = "resolved"
	case caseStatusChanged && oldStatus == "resolved" && newStatus == "in_progress":
		crisisSyncStatus = "in_progress"
	}
	if crisisSyncStatus != "" {
		if syncer, ok := a.store.(crisisActionCaseSyncStore); ok {
			note := fmt.Sprintf("linked SOC case %s resolved via %s ticket %s", caseID, provider, link.ExternalKey)
			if crisisSyncStatus == "in_progress" {
				note = fmt.Sprintf("linked SOC case %s reopened via %s ticket %s", caseID, provider, link.ExternalKey)
			}
			syncRes, syncErr := syncer.SyncCrisisActionsFromCase(ctx, tenant, caseID, crisisSyncStatus, note, "itsm:"+provider, now)
			if syncErr != nil {
				slog.Warn("crisis action ITSM sync failed", "tenant", tenant, "case_id", caseID, "status", crisisSyncStatus, "error", syncErr)
			} else if syncRes != nil {
				out.CrisisActionsUpdated = syncRes.ActionsUpdated
				if syncRes.PlanIDs != nil {
					out.CrisisPlanIDs = syncRes.PlanIDs
				}
				if syncRes.AutoResolvedPlans != nil {
					out.CrisisAutoResolvedPlans = syncRes.AutoResolvedPlans
				}
				if syncRes.ReopenedPlans != nil {
					out.CrisisReopenedPlans = syncRes.ReopenedPlans
				}
				if out.CrisisActionsUpdated > 0 || len(out.CrisisPlanIDs) > 0 {
					insertAuditFor(ctx, a.store, &store.AuditLog{
						TenantID: tenant, Username: actor, Action: "CRISIS_ACTION_ITSM_SYNC",
						Details: fmt.Sprintf("case_id=%s case_status=%s provider=%s external_key=%s actions_updated=%d plan_ids=%s auto_resolved_plans=%s reopened_plans=%s tenant=%s",
							caseID, crisisSyncStatus, provider, link.ExternalKey, out.CrisisActionsUpdated,
							strings.Join(out.CrisisPlanIDs, ","), strings.Join(out.CrisisAutoResolvedPlans, ","),
							strings.Join(out.CrisisReopenedPlans, ","), tenant),
					})
				}
			}
		}
	}
	_ = a.store.InsertAuditLog(ctx, &store.AuditLog{
		TenantID: tenant, Username: actor, Action: "CASE_TICKET_SYNC",
		Details: fmt.Sprintf("success=true case_id=%s link_id=%s provider=%s external_key=%s status=%s category=%s case_status=%s->%s crisis_actions_updated=%d tenant=%s",
			caseID, linkID, provider, link.ExternalKey, fetched.Status, fetched.Category, oldStatus, newStatus, out.CrisisActionsUpdated, tenant),
	})
	return out
}

// caseTicketSync handles POST /api/cases/{case_id}/tickets/{link_id}/sync.
func (a *API) caseTicketSync(w http.ResponseWriter, r *http.Request, caseID, linkID string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	if _, ok := a.getSOCCaseScoped(w, r, tenant, caseID); !ok {
		return
	}
	out := a.syncCaseTicketCore(r.Context(), tenant, caseID, linkID, auditActor(r))
	if out.InternalErr != nil {
		writeError(w, out.InternalErr)
		return
	}
	if out.StatusCode >= 400 {
		body := map[string]any{"error": out.Error}
		if out.Link != nil {
			body["link"] = out.Link
		}
		writeJSON(w, out.StatusCode, body)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"link": out.Link, "case_status": out.CaseStatus, "case_status_changed": out.CaseStatusChanged,
		"crisis_actions_updated":     out.CrisisActionsUpdated,
		"crisis_plan_ids":            out.CrisisPlanIDs,
		"crisis_auto_resolved_plans": out.CrisisAutoResolvedPlans,
		"crisis_reopened_plans":      out.CrisisReopenedPlans,
	})
}
