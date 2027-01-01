package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/store"
)

func siemFormatTestFindings() []store.Finding {
	return []store.Finding{
		{
			FindingID: "finding-1", Severity: 5, Title: "RSA|weak=key\nline",
			Description: "Legacy = key\nnext", Hostname: "edge-1", HostUUID: "host-1",
			AssetRef: "edge-1:443", Algorithm: "RSA", PolicyRuleID: "JANUS-RSA-1024",
			Status: "open", MigrationProfile: "pqc", Confidence: 0.9,
		},
		{
			FindingID: "finding-2", Severity: 1, Title: "", Description: "Info finding",
			Hostname: "", HostUUID: "host-2", AssetRef: "host-2", Algorithm: "SHA-1",
			PolicyRuleID: "JANUS-SHA1", Status: "accepted_risk", Confidence: 0.4,
		},
	}
}

func TestExportOCSFFindingsStream(t *testing.T) {
	st := &handlerMockStore{findings: siemFormatTestFindings()}
	api := &API{store: st}
	w := httptest.NewRecorder()
	api.exportOCSF(w, iamCtxRequest(http.MethodGet, "/api/export/ocsf", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/x-ndjson" {
		t.Fatalf("ocsf response = %d %q", w.Code, w.Header().Get("Content-Type"))
	}
	lines := strings.Split(strings.TrimSpace(w.Body.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines = %d: %s", len(lines), w.Body.String())
	}
	type event struct {
		Time        int64  `json:"time"`
		ClassUID    int    `json:"class_uid"`
		ClassName   string `json:"class_name"`
		CategoryUID int    `json:"category_uid"`
		ActivityID  int    `json:"activity_id"`
		TypeUID     int    `json:"type_uid"`
		SeverityID  int    `json:"severity_id"`
		Severity    string `json:"severity"`
		Metadata    struct {
			Version string `json:"version"`
			Product struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"product"`
		} `json:"metadata"`
		FindingInfo struct {
			UID   string `json:"uid"`
			Title string `json:"title"`
			Desc  string `json:"desc"`
		} `json:"finding_info"`
		Device struct {
			Hostname string `json:"hostname"`
			UID      string `json:"uid"`
		} `json:"device"`
		Unmapped map[string]any `json:"unmapped"`
	}
	var first, second event
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("first json: %v", err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
		t.Fatalf("second json: %v", err)
	}
	if first.ClassUID != 2004 || first.ClassName != "Detection Finding" || first.CategoryUID != 2 ||
		first.ActivityID != 1 || first.TypeUID != 200401 || first.SeverityID != 5 || first.Severity != "Critical" ||
		first.Time <= 0 {
		t.Fatalf("first event identity = %+v", first)
	}
	if first.Metadata.Version != "1.3.0" || first.Metadata.Product.Name != "Janus CryptoBOM" || first.Metadata.Product.Version == "" {
		t.Fatalf("first metadata = %+v", first.Metadata)
	}
	if first.FindingInfo.UID != "finding-1" || first.FindingInfo.Title != "RSA|weak=key\nline" || first.FindingInfo.Desc != "Legacy = key\nnext" {
		t.Fatalf("first finding_info = %+v", first.FindingInfo)
	}
	if first.Device.Hostname != "edge-1" || first.Device.UID != "host-1" {
		t.Fatalf("first device = %+v", first.Device)
	}
	if first.Unmapped["policy_rule_id"] != "JANUS-RSA-1024" || first.Unmapped["algorithm"] != "RSA" || first.Unmapped["status"] != "open" || first.Unmapped["migration_profile"] != "pqc" {
		t.Fatalf("first unmapped = %+v", first.Unmapped)
	}
	if second.SeverityID != 1 || second.Severity != "Informational" || second.FindingInfo.UID != "finding-2" || second.FindingInfo.Title != "SHA-1" || second.Device.Hostname != "host-2" {
		t.Fatalf("second event = %+v", second)
	}

	empty := &handlerMockStore{findings: nil}
	emptyAPI := &API{store: empty}
	w = httptest.NewRecorder()
	emptyAPI.exportOCSF(w, iamCtxRequest(http.MethodGet, "/api/export/ocsf", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Body.Len() != 0 {
		t.Fatalf("empty ocsf = %d %q", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.exportOCSF(w, iamCtxRequest(http.MethodPost, "/api/export/ocsf", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST ocsf = %d", w.Code)
	}
}

func TestExportCEFindingsStreamEscaping(t *testing.T) {
	st := &handlerMockStore{findings: siemFormatTestFindings()}
	api := &API{store: st}
	w := httptest.NewRecorder()
	api.exportCEF(w, iamCtxRequest(http.MethodGet, "/api/export/cef", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("cef response = %d %q", w.Code, w.Header().Get("Content-Type"))
	}
	lines := strings.Split(strings.TrimSpace(w.Body.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines = %d: %s", len(lines), w.Body.String())
	}
	first := lines[0]
	if !strings.HasPrefix(first, "CEF:0|Janus|CryptoBOM|") {
		t.Fatalf("cef prefix = %q", first)
	}
	// Header pipe and newline escaped/neutralized; extension "=" and newline escaped.
	for _, want := range []string{
		`|JANUS-RSA-1024|RSA\|weak=key line|10|`,
		`dvchost=edge-1`,
		`externalId=finding-1`,
		`cs1Label=Algorithm cs1=RSA`,
		`cs2Label=Rule cs2=JANUS-RSA-1024`,
		`cs3Label=Status cs3=open`,
		`cs4Label=AssetRef cs4=edge-1:443`,
		`cs5Label=MigrationProfile cs5=pqc`,
		`msg=Legacy \= key\nnext`,
	} {
		if !strings.Contains(first, want) {
			t.Fatalf("cef first missing %q: %s", want, first)
		}
	}
	second := lines[1]
	if !strings.Contains(second, `|JANUS-SHA1|JANUS-SHA1|2|`) || !strings.Contains(second, `dvchost=host-2`) || !strings.Contains(second, `externalId=finding-2`) {
		t.Fatalf("cef second = %s", second)
	}

	empty := &handlerMockStore{findings: nil}
	emptyAPI := &API{store: empty}
	w = httptest.NewRecorder()
	emptyAPI.exportCEF(w, iamCtxRequest(http.MethodGet, "/api/export/cef", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Body.Len() != 0 {
		t.Fatalf("empty cef = %d %q", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.exportCEF(w, iamCtxRequest(http.MethodPost, "/api/export/cef", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST cef = %d", w.Code)
	}
}

func TestReportScheduleAcceptsOCSFAndCEF(t *testing.T) {
	for _, format := range []string{"ocsf", "cef"} {
		sched, msg := normalizeReportScheduleInput(&reportScheduleInput{
			Name: "SIEM export", Format: format, IntervalHours: 24,
			WebhookURL: "https://siem.example.com/hook",
		}, nil)
		if msg != "" || sched.Format != format {
			t.Fatalf("format %s msg=%q sched=%+v", format, msg, sched)
		}
	}
	if _, msg := normalizeReportScheduleInput(&reportScheduleInput{
		Name: "bad", Format: "syslog", IntervalHours: 24,
		WebhookURL: "https://siem.example.com/hook",
	}, nil); !strings.Contains(msg, "format must be") {
		t.Fatalf("bad format msg = %q", msg)
	}
}
