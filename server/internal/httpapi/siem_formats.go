package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/janus-cbom/janus/server/internal/version"
)

// ocsfSeverityForFinding maps Janus severity 1..5 to OCSF severity_id and name.
func ocsfSeverityForFinding(severity int32) (int, string) {
	switch {
	case severity >= 5:
		return 5, "Critical"
	case severity == 4:
		return 4, "High"
	case severity == 3:
		return 3, "Medium"
	case severity == 2:
		return 2, "Low"
	default:
		return 1, "Informational"
	}
}

func cefHeaderEscape(value string) string {
	return strings.NewReplacer(
		"\\", "\\\\",
		"|", "\\|",
		"\r\n", " ",
		"\n", " ",
		"\r", " ",
	).Replace(value)
}

func cefExtensionEscape(value string) string {
	return strings.NewReplacer(
		"\\", "\\\\",
		"=", "\\=",
		"\r\n", "\\n",
		"\n", "\\n",
		"\r", "\\n",
	).Replace(value)
}

func cefFindingSeverity(severity int32) int {
	if severity < 0 {
		return 0
	}
	score := int(severity) * 2
	if score > 10 {
		return 10
	}
	return score
}

// exportOCSF streams caller-tenant findings as OCSF v1.3 Detection Finding
// events (class_uid 2004) in newline-delimited JSON.
func (a *API) exportOCSF(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	findings, err := a.store.Findings(r.Context(), 1000, TenantFromContext(r.Context()))
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	encoder := json.NewEncoder(w)
	now := time.Now().UTC()
	for _, f := range findings {
		severityID, severityName := ocsfSeverityForFinding(f.Severity)
		title := f.Title
		if title == "" {
			title = f.Algorithm
		}
		device := map[string]any{}
		if f.Hostname != "" {
			device["hostname"] = f.Hostname
		} else if f.AssetRef != "" {
			device["hostname"] = f.AssetRef
		}
		if f.HostUUID != "" {
			device["uid"] = f.HostUUID
		}
		event := map[string]any{
			"time":          now.UnixMilli(),
			"class_uid":     2004,
			"class_name":    "Detection Finding",
			"category_uid":  2,
			"category_name": "Findings",
			"activity_id":   1,
			"activity_name": "Create",
			"type_uid":      200401,
			"type_name":     "Detection Finding: Create",
			"severity_id":   severityID,
			"severity":      severityName,
			"metadata": map[string]any{
				"version": "1.3.0",
				"product": map[string]any{
					"name":        "Janus CryptoBOM",
					"vendor_name": "Janus",
					"version":     version.Version,
				},
			},
			"finding_info": map[string]any{
				"uid":   f.FindingID,
				"title": title,
				"desc":  f.Description,
			},
			"device": device,
			"observables": []map[string]any{
				{"name": "algorithm", "type": "Other", "value": f.Algorithm},
				{"name": "policy_rule_id", "type": "Other", "value": f.PolicyRuleID},
			},
			"unmapped": map[string]any{
				"asset_ref":         f.AssetRef,
				"status":            f.Status,
				"confidence":        f.Confidence,
				"host_uuid":         f.HostUUID,
				"algorithm":         f.Algorithm,
				"policy_rule_id":    f.PolicyRuleID,
				"migration_profile": f.MigrationProfile,
			},
		}
		_ = encoder.Encode(event)
	}
}

// exportCEF streams caller-tenant findings as ArcSight CEF lines.
func (a *API) exportCEF(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	findings, err := a.store.Findings(r.Context(), 1000, TenantFromContext(r.Context()))
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	now := time.Now().UTC()
	for _, f := range findings {
		host := f.Hostname
		if host == "" {
			host = f.AssetRef
		}
		if host == "" {
			host = f.HostUUID
		}
		headerName := f.Title
		if headerName == "" {
			headerName = f.PolicyRuleID
		}
		if headerName == "" {
			headerName = f.Algorithm
		}
		signature := f.PolicyRuleID
		if signature == "" {
			signature = "finding"
		}
		extensions := []string{
			"dvchost=" + cefExtensionEscape(host),
			"externalId=" + cefExtensionEscape(f.FindingID),
			"cs1Label=Algorithm", "cs1=" + cefExtensionEscape(f.Algorithm),
			"cs2Label=Rule", "cs2=" + cefExtensionEscape(f.PolicyRuleID),
			"cs3Label=Status", "cs3=" + cefExtensionEscape(f.Status),
			"cs4Label=AssetRef", "cs4=" + cefExtensionEscape(f.AssetRef),
			"cs5Label=MigrationProfile", "cs5=" + cefExtensionEscape(f.MigrationProfile),
			"cat=" + cefExtensionEscape(f.Algorithm),
			"rt=" + strconv.FormatInt(now.UnixMilli(), 10),
			"msg=" + cefExtensionEscape(f.Description),
		}
		line := fmt.Sprintf("CEF:0|Janus|CryptoBOM|%s|%s|%s|%d|%s",
			cefHeaderEscape(version.Version),
			cefHeaderEscape(signature),
			cefHeaderEscape(headerName),
			cefFindingSeverity(f.Severity),
			strings.Join(extensions, " "))
		_, _ = fmt.Fprintln(w, line)
	}
}
