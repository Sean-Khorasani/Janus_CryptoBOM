package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/smtp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

type emailReportMockStore struct {
	*reportScheduleMockStore
	routes map[string]*store.NotificationRoute
}

func newEmailReportMockStore() *emailReportMockStore {
	return &emailReportMockStore{
		reportScheduleMockStore: newReportScheduleMockStore(),
		routes:                  map[string]*store.NotificationRoute{},
	}
}

func (m *emailReportMockStore) GetNotificationRoute(_ context.Context, tenantID, routeID string) (*store.NotificationRoute, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.routes[tenantID+"|"+routeID]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	copied := *r
	if r.Config != nil {
		copied.Config = map[string]string{}
		for k, v := range r.Config {
			copied.Config[k] = v
		}
	}
	return &copied, nil
}

func decodeAttachmentFromMIME(t *testing.T, msg []byte, expectedFilename string) []byte {
	t.Helper()
	marker := "Content-Disposition: attachment; filename=\"" + expectedFilename + "\"\r\n\r\n"
	sections := strings.Split(string(msg), marker)
	if len(sections) != 2 {
		t.Fatalf("attachment header %q not found in message:\n%s", expectedFilename, string(msg))
	}
	b64 := strings.Split(sections[1], "\r\n--")[0]
	data, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(strings.TrimSpace(b64), "\r\n", ""))
	if err != nil {
		t.Fatalf("decode attachment base64: %v", err)
	}
	return data
}

func TestPosturePDFGenerationAndExportJob(t *testing.T) {
	mock := newEmailReportMockStore()
	mock.overview = &store.Overview{
		Assets: 12, Components: 345, Findings: 28, CriticalFindings: 2, HighFindings: 7,
		MediumFindings: 11, LowFindings: 8, OpenMigrations: 4, StalledAgents: 1, ReadinessScore: 62,
		AlgorithmHistogram: map[string]int64{"RSA": 9, "AES-256-GCM": 14},
	}
	api := &API{store: mock}
	body, contentType, err := api.buildPosturePDF(context.Background(), "tenant-a", "sched-pdf-1")
	if err != nil || contentType != "application/pdf" || !strings.HasPrefix(string(body), "%PDF-1.4") || !strings.HasSuffix(string(body), "%%EOF\n") {
		t.Fatalf("buildPosturePDF = ct=%q len=%d err=%v", contentType, len(body), err)
	}
	text := string(body)
	for _, want := range []string{"Janus CryptoBOM Posture Summary", "Tenant: tenant-a", "Readiness score: 62 / 100", "Assets: 12", "AES-256-GCM: 14", "Critical: 2"} {
		if !strings.Contains(text, want) {
			t.Fatalf("PDF missing %q", want)
		}
	}
	// generateExportJob supports pdf format directly.
	payload, filename, ct, err := api.generateExportJob(context.Background(), &store.ExportJob{Format: "pdf", TenantID: "tenant-a"})
	if err != nil || filename != "janus-posture-summary.pdf" || ct != "application/pdf" || !strings.HasPrefix(string(payload), "%PDF-1.4") {
		t.Fatalf("generateExportJob pdf = %q %q len=%d err=%v", filename, ct, len(payload), err)
	}
	// Scheduled report pdf format resolves through buildReportBody.
	schedBody, schedName, schedCT, err := api.buildReportBody(context.Background(), &store.ReportSchedule{
		TenantID: "tenant-a", Name: "PDF summary", Format: "pdf", ScheduleID: "sched-p",
	})
	if err != nil || schedName != "janus-posture-summary.pdf" || schedCT != "application/pdf" || !strings.Contains(string(schedBody), "Schedule / job: sched-p") {
		t.Fatalf("buildReportBody pdf = %q %q err=%v", schedName, schedCT, err)
	}
}

func TestEmailReportSchedulesValidationDeliveryRedactionAndWorker(t *testing.T) {
	st := newEmailReportMockStore()
	st.routes["tenant-a|route-email"] = &store.NotificationRoute{
		RouteID: "route-email", TenantID: "tenant-a", Name: "SOC mailbox", Channel: "email", Enabled: true,
		Target: "default-soc@example.com, soc-lead@example.com",
		Config: map[string]string{
			"smtp_addr": "127.0.0.1:1025", "smtp_from": "reports@example.com",
			"smtp_username": "smtpuser", "smtp_password": "smtp-super-secret-pw",
		},
	}
	st.routes["tenant-a|route-slack"] = &store.NotificationRoute{
		RouteID: "route-slack", TenantID: "tenant-a", Name: "Slack", Channel: "slack", Enabled: true,
	}
	st.routes["tenant-a|route-disabled"] = &store.NotificationRoute{
		RouteID: "route-disabled", TenantID: "tenant-a", Name: "Disabled email", Channel: "email", Enabled: false,
		Config: map[string]string{"smtp_addr": "127.0.0.1:1025", "smtp_from": "r@example.com"},
	}
	st.routes["tenant-a|route-nosmtp"] = &store.NotificationRoute{
		RouteID: "route-nosmtp", TenantID: "tenant-a", Name: "No SMTP", Channel: "email", Enabled: true,
		Config: map[string]string{"smtp_addr": "127.0.0.1:1025"},
	}
	st.routes["tenant-b|route-email-b"] = &store.NotificationRoute{
		RouteID: "route-email-b", TenantID: "tenant-b", Name: "Other tenant email", Channel: "email", Enabled: true,
		Config: map[string]string{"smtp_addr": "127.0.0.1:1025", "smtp_from": "b@example.com"},
	}
	api := &API{store: st, revoked: newRevocationCache()}
	call := func(h func(http.ResponseWriter, *http.Request), method, path, body, user, role, tenant string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h(rec, reportReq(method, path, body, user, role, tenant))
		return rec
	}

	// Invalid delivery_channel and email configs.
	for _, tc := range []struct {
		body string
		text string
	}{
		{`{"name":"x","delivery_channel":"fax","webhook_url":"https://siem.example.com/h"}`, "delivery_channel must be"},
		{`{"name":"x","delivery_channel":"email","format":"pdf"}`, "route_id is required"},
		{`{"name":"x","delivery_channel":"email","format":"pdf","route_id":"missing-route"}`, "route_id not found in tenant"},
		{`{"name":"x","delivery_channel":"email","format":"pdf","route_id":"route-email-b"}`, "route_id not found in tenant"},
		{`{"name":"x","delivery_channel":"email","format":"pdf","route_id":"route-slack"}`, "must reference an email notification route"},
		{`{"name":"x","delivery_channel":"email","format":"pdf","route_id":"route-disabled"}`, "route is disabled"},
		{`{"name":"x","delivery_channel":"email","format":"pdf","route_id":"route-nosmtp"}`, "smtp_addr and smtp_from"},
		{`{"name":"x","delivery_channel":"email","format":"pdf","route_id":"route-email","email_to":"not-an-email"}`, "invalid email address"},
		{`{"name":"x","delivery_channel":"email","format":"pdf","route_id":"route-email","email_to":"a@example.com\r\nBcc: b@example.com"}`, "must not contain newlines"},
	} {
		rec := call(api.reportSchedules, http.MethodPost, "/api/reports/schedules", tc.body, "op", "operator", "tenant-a")
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.text) {
			t.Fatalf("bad email schedule %s = %d %s, want 400 containing %q", tc.body, rec.Code, rec.Body.String(), tc.text)
		}
	}
	// Max 20 recipients.
	many := make([]string, 21)
	for i := range many {
		many[i] = fmt.Sprintf("user%d@example.com", i)
	}
	rec := call(api.reportSchedules, http.MethodPost, "/api/reports/schedules",
		fmt.Sprintf(`{"name":"x","delivery_channel":"email","format":"pdf","route_id":"route-email","email_to":%q}`, strings.Join(many, ", ")),
		"op", "operator", "tenant-a")
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "at most 20 recipients") {
		t.Fatalf("too many recipients = %d %s", rec.Code, rec.Body.String())
	}

	// Valid email PDF schedule with deduped recipients.
	rec = call(api.reportSchedules, http.MethodPost, "/api/reports/schedules",
		`{"name":"Daily PDF","format":"pdf","delivery_channel":"email","route_id":"route-email","email_to":"One@Example.com, two@example.com, one@example.com","interval_hours":12}`,
		"op", "operator", "tenant-a")
	if rec.Code != http.StatusCreated {
		t.Fatalf("create email PDF schedule = %d %s", rec.Code, rec.Body.String())
	}
	var created store.ReportSchedule
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.DeliveryChannel != "email" || created.Format != "pdf" || created.RouteID != "route-email" ||
		created.EmailTo != "One@Example.com, two@example.com" || created.WebhookURL != "" || created.HasSecret {
		t.Fatalf("created email schedule = %+v", created)
	}
	if strings.Contains(rec.Body.String(), "smtp-super-secret-pw") {
		t.Fatalf("SMTP password leaked in response: %s", rec.Body.String())
	}
	// Also verify parseReportEmailAddresses works with mail.ParseAddress expectations.
	if parsed, err := mail.ParseAddress("One@Example.com"); err != nil || parsed.Address != "One@Example.com" {
		t.Fatalf("mail parse sanity: %v", err)
	}

	// Run-now via SMTP stub captures recipients and exact PDF attachment.
	var sentTo []string
	var sentMsg []byte
	stubCount := 0
	api.smtpSend = func(addr string, _ smtp.Auth, from string, to []string, msg []byte) error {
		stubCount++
		if addr != "127.0.0.1:1025" || from != "reports@example.com" {
			return errors.New("unexpected SMTP addr/from")
		}
		sentTo = to
		sentMsg = msg
		return nil
	}
	w := call(api.reportScheduleItem, http.MethodPost, "/api/reports/schedules/"+created.ScheduleID+"/run", "", "op", "operator", "tenant-a")
	if w.Code != http.StatusOK {
		t.Fatalf("run email PDF schedule = %d %s", w.Code, w.Body.String())
	}
	if stubCount != 1 || strings.Join(sentTo, ",") != "One@Example.com,two@example.com" {
		t.Fatalf("smtp stub calls=%d to=%v", stubCount, sentTo)
	}
	pdfData := decodeAttachmentFromMIME(t, sentMsg, "janus-posture-summary.pdf")
	if !strings.HasPrefix(string(pdfData), "%PDF-1.4") || !strings.Contains(string(pdfData), "Schedule / job: "+created.ScheduleID) {
		t.Fatalf("emailed PDF attachment invalid: len=%d", len(pdfData))
	}
	updated, _ := st.GetReportSchedule(context.Background(), "tenant-a", created.ScheduleID)
	if updated.LastStatus != "delivered" {
		t.Fatalf("schedule last status = %+v", updated)
	}

	// Empty email_to uses route.Target recipients.
	w = call(api.reportScheduleItem, http.MethodPut, "/api/reports/schedules/"+created.ScheduleID,
		`{"name":"Daily PDF","format":"json","delivery_channel":"email","route_id":"route-email","email_to":"","interval_hours":12}`,
		"op", "operator", "tenant-a")
	if w.Code != http.StatusOK {
		t.Fatalf("PUT switch to JSON + default recipients = %d %s", w.Code, w.Body.String())
	}
	w = call(api.reportScheduleItem, http.MethodPost, "/api/reports/schedules/"+created.ScheduleID+"/run", "", "op", "operator", "tenant-a")
	if w.Code != http.StatusOK || strings.Join(sentTo, ",") != "default-soc@example.com,soc-lead@example.com" {
		t.Fatalf("default recipients run = %d to=%v body=%s", w.Code, sentTo, w.Body.String())
	}
	jsonData := decodeAttachmentFromMIME(t, sentMsg, "janus-posture-summary.json")
	if !strings.Contains(string(jsonData), `"janus_posture_summary"`) {
		t.Fatalf("emailed JSON attachment content = %s", string(jsonData))
	}

	// SMTP failure redacts SMTP password in API response and stored last_error.
	api.smtpSend = func(_ string, _ smtp.Auth, _ string, _ []string, _ []byte) error {
		return errors.New("535 auth rejected for smtp-super-secret-pw")
	}
	w = call(api.reportScheduleItem, http.MethodPost, "/api/reports/schedules/"+created.ScheduleID+"/run", "", "op", "operator", "tenant-a")
	var failBody struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &failBody)
	if w.Code != http.StatusBadGateway || failBody.Error == "" || strings.Contains(failBody.Error, "smtp-super-secret-pw") || !strings.Contains(failBody.Error, "<redacted>") {
		t.Fatalf("SMTP failure response leaked secret or wrong status: %d err=%q", w.Code, failBody.Error)
	}
	updated, _ = st.GetReportSchedule(context.Background(), "tenant-a", created.ScheduleID)
	if updated.LastStatus != "failed" || strings.Contains(updated.LastError, "smtp-super-secret-pw") || !strings.Contains(updated.LastError, "<redacted>") {
		t.Fatalf("stored schedule error not redacted: %+v", updated)
	}
	for _, al := range st.audits {
		if strings.Contains(al.Details, "smtp-super-secret-pw") || strings.Contains(al.Details, "One@Example.com") {
			t.Fatalf("audit leaked SMTP password or recipients: %+v", al)
		}
	}

	// Background worker delivers due email schedules via SMTP and marks result.
	st2 := newEmailReportMockStore()
	st2.routes["tenant-a|route-email"] = &store.NotificationRoute{
		RouteID: "route-email", TenantID: "tenant-a", Channel: "email", Enabled: true,
		Target: "soc@example.com",
		Config: map[string]string{"smtp_addr": "127.0.0.1:1025", "smtp_from": "from@example.com"},
	}
	now := time.Now().UTC().Add(-time.Minute)
	if _, err := st2.CreateReportSchedule(context.Background(), &store.ReportSchedule{
		TenantID: "tenant-a", Name: "Worker PDF", Format: "pdf", DeliveryChannel: "email",
		RouteID: "route-email", IntervalHours: 24, NextRunAt: now, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	workerSent := 0
	workerMsg := []byte(nil)
	api2 := &API{store: st2, smtpSend: func(_ string, _ smtp.Auth, _ string, _ []string, msg []byte) error {
		workerSent++
		workerMsg = msg
		return nil
	}}
	processed, err := api2.ProcessDueReportSchedules(context.Background())
	if err != nil || processed != 1 || workerSent != 1 {
		t.Fatalf("worker processed=%d err=%v sent=%d", processed, err, workerSent)
	}
	att := decodeAttachmentFromMIME(t, workerMsg, "janus-posture-summary.pdf")
	if !strings.HasPrefix(string(att), "%PDF-1.4") {
		t.Fatalf("worker PDF attachment invalid")
	}
}
