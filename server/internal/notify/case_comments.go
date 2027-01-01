package notify

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/janus-cbom/janus/server/internal/store"
)

// CaseCommentAlert builds a notification alert for one recipient of a SOC case
// comment. kind is "mention" when the recipient was @mentioned, otherwise
// "watch" for case watchers.
func CaseCommentAlert(c store.SOCCase, commentID, recipient, kind, actor, body string) Alert {
	recipient = strings.TrimSpace(recipient)
	excerpt := strings.TrimSpace(body)
	if runes := []rune(excerpt); len(runes) > 300 {
		excerpt = string(runes[:300]) + "..."
	}
	policyRule := "CASE-WATCH"
	title := fmt.Sprintf("SOC case comment: %s", c.Title)
	description := fmt.Sprintf("%s commented on watched case %s (%s priority, status %s) for %s: %s",
		actor, c.Title, c.Priority, c.Status, recipient, excerpt)
	if kind == "mention" {
		policyRule = "CASE-MENTION"
		title = fmt.Sprintf("SOC case mention: %s", c.Title)
		description = fmt.Sprintf("%s mentioned %s in a comment on case %s (%s priority, status %s): %s",
			actor, recipient, c.Title, c.Priority, c.Status, excerpt)
	}
	return Alert{
		Title:       title,
		Severity:    SOCCasePrioritySeverity(c.Priority),
		HostUUID:    "case:" + c.CaseID,
		Algorithm:   "SOC-CASE",
		FindingID:   fmt.Sprintf("case-comment:%s:%s:%s", c.CaseID, commentID, recipient),
		Description: description,
		PolicyRule:  policyRule,
	}
}

// DispatchCaseCommentAlerts sends a notification for each recipient of a case
// comment through the tenant's enabled notification routes. recipients maps
// username to "mention" or "watch"; dispatch order is deterministic.
// It returns the sorted recipient usernames dispatched.
func DispatchCaseCommentAlerts(ctx context.Context, st RouteStore, tenantID string, c store.SOCCase, commentID, actor, body string, recipients map[string]string, client *http.Client, smtpSend SMTPSendFunc) []string {
	if len(recipients) == 0 {
		return nil
	}
	names := make([]string, 0, len(recipients))
	for username := range recipients {
		names = append(names, username)
	}
	sort.Strings(names)
	sent := make([]string, 0, len(names))
	for _, username := range names {
		kind := recipients[username]
		if kind != "mention" {
			kind = "watch"
		}
		alert := CaseCommentAlert(c, commentID, username, kind, actor, body)
		Dispatch(ctx, st, tenantID, alert, client, smtpSend)
		sent = append(sent, username)
	}
	return sent
}
