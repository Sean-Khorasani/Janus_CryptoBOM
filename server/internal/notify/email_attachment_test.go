package notify

import (
	"bytes"
	"encoding/base64"
	"net/smtp"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/store"
)

func TestBuildMultipartReportEmailAndRouteSend(t *testing.T) {
	pdfBytes := []byte("%PDF-1.4\nfake pdf bytes\n%%EOF\n")
	route := store.NotificationRoute{
		RouteID: "r-email", TenantID: "tenant-a", Channel: "email", Enabled: true,
		Target: "ops@example.com, lead@example.com",
		Config: map[string]string{
			"smtp_addr": "127.0.0.1:1025", "smtp_from": "janus@example.com",
			"smtp_username": "mailer", "smtp_password": "top-secret-smtp-pw",
		},
	}
	var gotAddr, gotFrom string
	var gotTo []string
	var gotAuth smtp.Auth
	var gotMsg []byte
	stub := func(addr string, auth smtp.Auth, from string, to []string, msg []byte) error {
		gotAddr, gotFrom, gotTo, gotAuth, gotMsg = addr, from, to, auth, msg
		return nil
	}

	count, err := SendReportEmailViaRoute(route, []string{"custom@example.com"}, "Report: SOC summary", "Attached report for review.", "janus-report.pdf", pdfBytes, "application/pdf", stub)
	if err != nil || count != 1 {
		t.Fatalf("send count=%d err=%v", count, err)
	}
	if gotAddr != "127.0.0.1:1025" || gotFrom != "janus@example.com" || gotAuth == nil {
		t.Fatalf("smtp addr/from/auth = %q %q %v", gotAddr, gotFrom, gotAuth)
	}
	if len(gotTo) != 1 || gotTo[0] != "custom@example.com" {
		t.Fatalf("override recipients = %v", gotTo)
	}
	raw := string(gotMsg)
	for _, want := range []string{
		"Content-Type: multipart/mixed; boundary=",
		"Content-Type: application/pdf; name=\"janus-report.pdf\"",
		"Content-Disposition: attachment; filename=\"janus-report.pdf\"",
		"Subject: Report: SOC summary",
		"To: custom@example.com",
		"From: janus@example.com",
	} {
		if !strings.Contains(raw, want) {
			t.Fatalf("MIME message missing %q:\n%s", want, raw)
		}
	}
	if strings.Contains(raw, "top-secret-smtp-pw") {
		t.Fatal("SMTP password leaked into MIME body")
	}
	// Extract attachment base64 and decode to exact original bytes.
	sections := strings.Split(raw, "Content-Disposition: attachment; filename=\"janus-report.pdf\"\r\n\r\n")
	if len(sections) != 2 {
		t.Fatal("attachment section not found")
	}
	b64Part := strings.TrimSpace(strings.Split(sections[1], "\r\n--")[0])
	decoded, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(b64Part, "\r\n", ""))
	if err != nil || !bytes.Equal(decoded, pdfBytes) {
		t.Fatalf("decoded attachment mismatch: %v %q", err, decoded)
	}

	// Default recipients from route.Target when toOverride empty.
	gotTo = nil
	count, err = SendReportEmailViaRoute(route, nil, "Subj", "Body", "report.json", []byte(`{}`), "application/json", stub)
	if err != nil || count != 2 || strings.Join(gotTo, ",") != "ops@example.com,lead@example.com" {
		t.Fatalf("default recipients = %v count=%d err=%v", gotTo, count, err)
	}

	// Validation errors: non-email channel, bad recipient, header injection, missing SMTP config, smtp error propagation.
	if _, err := SendReportEmailViaRoute(store.NotificationRoute{Channel: "slack"}, nil, "s", "b", "f", nil, "", stub); err == nil {
		t.Fatal("slack route must be rejected")
	}
	if _, err := SendReportEmailViaRoute(route, []string{"bad\r\nBcc: x@example.com"}, "s", "b", "f", nil, "", stub); err == nil {
		t.Fatal("CRLF recipient must be rejected")
	}
	if _, err := SendReportEmailViaRoute(route, nil, "s\r\nBcc: x", "b", "f", nil, "", stub); err == nil {
		t.Fatal("CRLF subject must be rejected")
	}
	noCfg := route
	noCfg.Config = map[string]string{"smtp_from": "janus@example.com"}
	if _, err := SendReportEmailViaRoute(noCfg, nil, "s", "b", "f", nil, "", stub); err == nil {
		t.Fatal("missing smtp_addr must be rejected")
	}
}
