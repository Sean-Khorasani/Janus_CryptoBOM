package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

func jiraTargetStatuses(caseStatus string) []string {
	switch caseStatus {
	case "new":
		return []string{"To Do", "New", "Open", "Backlog"}
	case "triaged":
		return []string{"In Progress", "To Do", "Open"}
	case "in_progress":
		return []string{"In Progress"}
	case "pending_approval":
		return []string{"In Review", "In Progress"}
	case "resolved":
		return []string{"Done", "Resolved"}
	case "closed":
		return []string{"Closed", "Done"}
	default:
		return nil
	}
}

type jiraTransition struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	To   struct {
		Name string `json:"name"`
	} `json:"to"`
}

func pushJiraTicketStatus(ctx context.Context, client *http.Client, route *store.NotificationRoute, key, currentStatus, caseStatus string) error {
	base, cfg, err := ticketProviderConfig(route, "jira")
	if err != nil {
		return err
	}
	email := strings.TrimSpace(cfg["email"])
	token := strings.TrimSpace(cfg["api_token"])
	if email == "" || token == "" {
		return errors.New("jira route requires email and api_token config")
	}
	targets := jiraTargetStatuses(caseStatus)
	if len(targets) == 0 {
		return fmt.Errorf("unsupported case status %q", caseStatus)
	}
	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	getReq, err := http.NewRequestWithContext(reqCtx, http.MethodGet,
		base+"/rest/api/3/issue/"+url.PathEscape(key)+"/transitions", nil)
	if err != nil {
		return err
	}
	getReq.Header.Set("Accept", "application/json")
	getReq.Header.Set("User-Agent", "janus-itsm")
	getReq.SetBasicAuth(email, token)
	resp, err := client.Do(getReq)
	if err != nil {
		return errors.New("jira transitions request failed")
	}
	raw, _ := readTicketResponse(resp.Body, 512<<10)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jira transitions returned HTTP %d", resp.StatusCode)
	}
	var out struct {
		Transitions []jiraTransition `json:"transitions"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return errors.New("invalid Jira transitions response")
	}
	chosen := ""
	for _, target := range targets {
		for _, tr := range out.Transitions {
			if strings.EqualFold(strings.TrimSpace(tr.To.Name), target) || strings.EqualFold(strings.TrimSpace(tr.Name), target) {
				chosen = tr.ID
				break
			}
		}
		if chosen != "" {
			break
		}
	}
	if chosen == "" {
		for _, target := range targets {
			if strings.EqualFold(strings.TrimSpace(currentStatus), target) {
				return nil
			}
		}
		return fmt.Errorf("no Jira workflow transition available for case status %s", caseStatus)
	}
	payload, _ := json.Marshal(map[string]any{"transition": map[string]string{"id": chosen}})
	postReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost,
		base+"/rest/api/3/issue/"+url.PathEscape(key)+"/transitions", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	postReq.Header.Set("Content-Type", "application/json")
	postReq.Header.Set("Accept", "application/json")
	postReq.Header.Set("User-Agent", "janus-itsm")
	postReq.SetBasicAuth(email, token)
	postResp, err := client.Do(postReq)
	if err != nil {
		return errors.New("jira transition request failed")
	}
	defer postResp.Body.Close()
	if postResp.StatusCode < 200 || postResp.StatusCode >= 300 {
		return fmt.Errorf("jira transition returned HTTP %d", postResp.StatusCode)
	}
	return nil
}

func serviceNowStateForCase(status string) string {
	switch status {
	case "new":
		return "1"
	case "triaged", "in_progress", "pending_approval":
		return "2"
	case "resolved":
		return "6"
	case "closed":
		return "7"
	default:
		return ""
	}
}

func resolveServiceNowIncidentSysID(ctx context.Context, client *http.Client, route *store.NotificationRoute, key string) (string, error) {
	if isServiceNowSysID(key) {
		return key, nil
	}
	base, cfg, err := ticketProviderConfig(route, "servicenow")
	if err != nil {
		return "", err
	}
	username := strings.TrimSpace(cfg["username"])
	password := cfg["password"]
	if username == "" || password == "" {
		return "", errors.New("servicenow route requires username and password config")
	}
	endpoint := base + "/api/now/table/incident?sysparm_query=" + url.QueryEscape("number="+key) +
		"&sysparm_limit=1&sysparm_fields=sys_id,number"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "janus-itsm")
	req.SetBasicAuth(username, password)
	resp, err := client.Do(req)
	if err != nil {
		return "", errors.New("servicenow lookup request failed")
	}
	defer resp.Body.Close()
	raw, _ := readTicketResponse(resp.Body, 512<<10)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("servicenow lookup returned HTTP %d", resp.StatusCode)
	}
	var wrapper struct {
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil || len(wrapper.Result) == 0 {
		return "", errors.New("servicenow incident not found")
	}
	var record map[string]any
	if err := json.Unmarshal(wrapper.Result, &record); err != nil {
		var list []map[string]any
		if err := json.Unmarshal(wrapper.Result, &list); err != nil || len(list) == 0 {
			return "", errors.New("servicenow incident not found")
		}
		record = list[0]
	}
	sysID := cmdbValueString(record["sys_id"])
	if sysID == "" {
		return "", errors.New("servicenow incident has no sys_id")
	}
	return sysID, nil
}

func pushServiceNowTicketStatus(ctx context.Context, client *http.Client, route *store.NotificationRoute, key, caseStatus string) error {
	base, cfg, err := ticketProviderConfig(route, "servicenow")
	if err != nil {
		return err
	}
	username := strings.TrimSpace(cfg["username"])
	password := cfg["password"]
	if username == "" || password == "" {
		return errors.New("servicenow route requires username and password config")
	}
	state := serviceNowStateForCase(caseStatus)
	if state == "" {
		return fmt.Errorf("unsupported case status %q", caseStatus)
	}
	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	sysID, err := resolveServiceNowIncidentSysID(reqCtx, client, route, key)
	if err != nil {
		return err
	}
	payload, _ := json.Marshal(map[string]string{"state": state})
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPatch,
		base+"/api/now/table/incident/"+url.PathEscape(sysID), bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "janus-itsm")
	req.SetBasicAuth(username, password)
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("servicenow update request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("servicenow update returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// caseTicketPush handles POST /api/cases/{case_id}/tickets/{link_id}/push:
// apply the current case status to the linked Jira/ServiceNow ticket.
func (a *API) caseTicketPush(w http.ResponseWriter, r *http.Request, caseID, linkID string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !requireWriteRole(w, r) {
		return
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	actor := auditActor(r)
	sc, err := a.store.GetSOCCase(r.Context(), tenant, caseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "case not found"})
			return
		}
		writeError(w, err)
		return
	}
	link, err := a.store.GetCaseTicketLink(r.Context(), tenant, caseID, linkID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "ticket link not found"})
			return
		}
		writeError(w, err)
		return
	}
	route, err := a.store.GetNotificationRoute(r.Context(), tenant, link.RouteID)
	if err != nil || route == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "linked notification route is missing or incompatible"})
		return
	}
	if _, _, cfgErr := ticketProviderConfig(route, link.Provider); cfgErr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "linked notification route is missing or incompatible"})
		return
	}
	var pushErr error
	switch link.Provider {
	case "jira":
		pushErr = pushJiraTicketStatus(r.Context(), a.ticketHTTPClient(), route, link.ExternalKey, link.ExternalStatus, sc.Status)
	case "servicenow":
		pushErr = pushServiceNowTicketStatus(r.Context(), a.ticketHTTPClient(), route, link.ExternalKey, sc.Status)
	default:
		pushErr = errors.New("unsupported ticket provider")
	}
	now := time.Now().UTC()
	if pushErr != nil {
		updated, uErr := a.store.UpdateCaseTicketLinkSync(r.Context(), tenant, caseID, linkID,
			link.ExternalStatus, link.ExternalStatusCategory, link.ExternalURL, truncateRunes(pushErr.Error(), 256), now)
		_ = a.store.InsertAuditLog(r.Context(), &store.AuditLog{
			TenantID: tenant, Username: actor, Action: "CASE_TICKET_PUSH",
			Details: fmt.Sprintf("success=false case_id=%s link_id=%s provider=%s external_key=%s case_status=%s error=%s tenant=%s",
				caseID, linkID, link.Provider, link.ExternalKey, sc.Status, truncateRunes(pushErr.Error(), 160), tenant),
		})
		body := map[string]any{"error": "ticket push failed: " + pushErr.Error()}
		if uErr == nil && updated != nil {
			body["link"] = updated
		}
		writeJSON(w, http.StatusBadGateway, body)
		return
	}
	status, category, ticketURL := link.ExternalStatus, link.ExternalStatusCategory, link.ExternalURL
	if fetched, fErr := fetchTicketStatusForLink(r.Context(), a.ticketHTTPClient(), route, link.Provider, link.ExternalKey); fErr == nil {
		status, category = fetched.Status, fetched.Category
		if fetched.URL != "" {
			ticketURL = fetched.URL
		}
	}
	updated, err := a.store.UpdateCaseTicketLinkSync(r.Context(), tenant, caseID, linkID, status, category, ticketURL, "", now)
	if err != nil {
		writeError(w, err)
		return
	}
	_ = a.store.InsertAuditLog(r.Context(), &store.AuditLog{
		TenantID: tenant, Username: actor, Action: "CASE_TICKET_PUSH",
		Details: fmt.Sprintf("success=true case_id=%s link_id=%s provider=%s external_key=%s case_status=%s external_status=%s category=%s tenant=%s",
			caseID, linkID, link.Provider, link.ExternalKey, sc.Status, status, category, tenant),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "pushed", "case_status": sc.Status, "link": updated,
	})
}
