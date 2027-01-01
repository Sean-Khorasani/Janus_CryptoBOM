package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/notify"
	"github.com/janus-cbom/janus/server/internal/store"
)

const maxCaseMentions = 20

var caseMentionRE = regexp.MustCompile(`(?:^|[^A-Za-z0-9._@-])@([A-Za-z0-9][A-Za-z0-9._-]{0,63})`)

// extractCaseMentions returns unique @mention usernames in first-seen order and
// whether the comment exceeds maxCaseMentions.
func extractCaseMentions(body string) ([]string, bool) {
	matches := caseMentionRE.FindAllStringSubmatch(body, -1)
	seen := map[string]bool{}
	out := []string{}
	for _, match := range matches {
		name := strings.TrimRight(match[1], ".")
		if name == "" {
			continue
		}
		key := strings.ToLower(name)
		if seen[key] {
			continue
		}
		if len(out) >= maxCaseMentions {
			return out, true
		}
		seen[key] = true
		out = append(out, name)
	}
	return out, false
}

func validCaseUsername(username string) bool {
	return validRiskText(username, 120, false, false) && !strings.ContainsAny(username, " \t\r\n")
}

func (a *API) caseForCollaboration(w http.ResponseWriter, r *http.Request, tenant, caseID string) (*store.SOCCase, bool) {
	current, err := a.store.GetSOCCase(r.Context(), tenant, caseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "case not found"})
			return nil, false
		}
		writeError(w, err)
		return nil, false
	}
	return current, true
}

// socCaseComments handles GET/POST /api/cases/{case_id}/comments: discussion
// comments with @mention extraction and watcher/mention notifications.
func (a *API) socCaseComments(w http.ResponseWriter, r *http.Request, caseID string) {
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	current, ok := a.caseForCollaboration(w, r, tenant, caseID)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		list, err := a.store.ListCaseComments(r.Context(), tenant, caseID)
		if err != nil {
			writeError(w, err)
			return
		}
		if list == nil {
			list = []store.CaseComment{}
		}
		w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(list)))
		writeJSON(w, http.StatusOK, list)
	case http.MethodPost:
		if !requireWriteRole(w, r) {
			return
		}
		var req struct {
			Body string `json:"body"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		body := strings.TrimSpace(req.Body)
		if !validRiskText(body, 4000, false, true) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "comment must be 1-4000 characters with no control characters other than newlines/tabs"})
			return
		}
		mentions, exceeded := extractCaseMentions(body)
		if exceeded {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("comment may mention at most %d users", maxCaseMentions)})
			return
		}
		actor := auditActor(r)
		saved, err := a.store.CreateCaseComment(r.Context(), &store.CaseComment{
			TenantID: tenant, CaseID: caseID, Actor: actor, Body: body, Mentions: mentions,
		})
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Action:  "CASE_COMMENT_ADD",
			Details: fmt.Sprintf("case_id=%s comment_id=%s mentions=%d", saved.CaseID, saved.CommentID, len(saved.Mentions)),
		})
		if a.wsHub != nil {
			a.wsHub.BroadcastTenant(tenant, "case_comment", map[string]string{
				"case_id": saved.CaseID, "comment_id": saved.CommentID, "actor": actor,
			})
		}
		recipients := map[string]string{}
		watchers, werr := a.store.ListCaseWatchers(r.Context(), tenant, caseID)
		if werr != nil {
			slog.Warn("case comment watcher lookup failed", "tenant", tenant, "case_id", caseID, "error", werr)
		} else {
			for _, watcher := range watchers {
				if strings.EqualFold(watcher.Username, actor) {
					continue
				}
				recipients[watcher.Username] = "watch"
			}
		}
		for _, mention := range saved.Mentions {
			if strings.EqualFold(mention, actor) {
				continue
			}
			recipients[mention] = "mention"
		}
		if len(recipients) > 0 {
			sent := notify.DispatchCaseCommentAlerts(r.Context(), a.store, tenant, *current, saved.CommentID, actor, saved.Body, recipients, nil, nil)
			if a.wsHub != nil {
				a.wsHub.BroadcastTenant(tenant, "case_mention", map[string]string{
					"case_id": saved.CaseID, "comment_id": saved.CommentID, "actor": actor,
					"recipients": strings.Join(sent, ","),
				})
			}
		}
		writeJSON(w, http.StatusCreated, saved)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// socCaseWatchers handles GET/POST/DELETE /api/cases/{case_id}/watchers.
// POST and DELETE default to the caller username when none is supplied.
func (a *API) socCaseWatchers(w http.ResponseWriter, r *http.Request, caseID string) {
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	if _, ok := a.caseForCollaboration(w, r, tenant, caseID); !ok {
		return
	}
	actor := auditActor(r)
	switch r.Method {
	case http.MethodGet:
		list, err := a.store.ListCaseWatchers(r.Context(), tenant, caseID)
		if err != nil {
			writeError(w, err)
			return
		}
		if list == nil {
			list = []store.CaseWatcher{}
		}
		w.Header().Set("X-Total-Count", fmt.Sprintf("%d", len(list)))
		writeJSON(w, http.StatusOK, list)
	case http.MethodPost:
		if !requireWriteRole(w, r) {
			return
		}
		var req struct {
			Username string `json:"username"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		username := strings.TrimSpace(req.Username)
		if username == "" {
			username = actor
		}
		if !validCaseUsername(username) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username must be 1-120 characters without whitespace or control characters"})
			return
		}
		added, err := a.store.AddCaseWatcher(r.Context(), &store.CaseWatcher{
			TenantID: tenant, CaseID: caseID, Username: username, CreatedBy: actor,
		})
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Action:  "CASE_WATCH_ADD",
			Details: fmt.Sprintf("case_id=%s username=%s added=%t", caseID, username, added),
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"case_id": caseID, "username": username, "watching": true, "added": added,
		})
	case http.MethodDelete:
		if !requireWriteRole(w, r) {
			return
		}
		username := strings.TrimSpace(r.URL.Query().Get("username"))
		if username == "" {
			username = actor
		}
		if !validCaseUsername(username) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username must be 1-120 characters without whitespace or control characters"})
			return
		}
		removed, err := a.store.RemoveCaseWatcher(r.Context(), tenant, caseID, username)
		if err != nil {
			writeError(w, err)
			return
		}
		if !removed {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "watcher not found"})
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Action:  "CASE_WATCH_REMOVE",
			Details: fmt.Sprintf("case_id=%s username=%s", caseID, username),
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"case_id": caseID, "username": username, "watching": false,
		})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}
