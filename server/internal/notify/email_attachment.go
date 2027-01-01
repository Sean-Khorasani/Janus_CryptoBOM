package notify

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

func base64WrappedLines(data []byte) string {
	encoded := base64.StdEncoding.EncodeToString(data)
	if len(encoded) <= 76 {
		return encoded
	}
	var b strings.Builder
	for len(encoded) > 76 {
		b.WriteString(encoded[:76] + "\r\n")
		encoded = encoded[76:]
	}
	b.WriteString(encoded)
	return b.String()
}

func sanitizeAttachmentFilename(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "report.txt"
	}
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), ".")
	if out == "" {
		return "report.txt"
	}
	return out
}

// BuildMultipartReportEmail builds an RFC 5322 multipart/mixed message with a
// text/plain body part and a base64-encoded attachment. Headers and addresses
// are validated against CRLF/header injection.
func BuildMultipartReportEmail(from string, to []string, subject, textBody, filename string, data []byte, contentType string) ([]byte, error) {
	from = strings.TrimSpace(from)
	if strings.ContainsAny(from, "\r\n") {
		return nil, errors.New("from address must not contain newlines")
	}
	fromAddr, err := mail.ParseAddress(from)
	if err != nil || fromAddr.Address == "" || !strings.Contains(fromAddr.Address, "@") {
		return nil, errors.New("from address is invalid")
	}
	if len(to) == 0 {
		return nil, errors.New("at least one recipient is required")
	}
	cleanTo := make([]string, 0, len(to))
	for _, recipient := range to {
		recipient = strings.TrimSpace(recipient)
		if recipient == "" || strings.ContainsAny(recipient, "\r\n") {
			return nil, errors.New("recipient address must not be empty or contain newlines")
		}
		parsed, pErr := mail.ParseAddress(recipient)
		if pErr != nil || !strings.Contains(parsed.Address, "@") {
			return nil, fmt.Errorf("invalid recipient email address")
		}
		cleanTo = append(cleanTo, parsed.Address)
	}
	if strings.ContainsAny(subject, "\r\n") {
		return nil, errors.New("subject must not contain newlines")
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	if mediaType, _, parseErr := mime.ParseMediaType(contentType); parseErr == nil && mediaType != "" {
		contentType = mediaType
	}
	filename = sanitizeAttachmentFilename(filename)
	boundaryBytes := make([]byte, 16)
	if _, err := rand.Read(boundaryBytes); err != nil {
		return nil, err
	}
	boundary := "janus-report-" + hex.EncodeToString(boundaryBytes)

	var b strings.Builder
	b.WriteString("From: " + fromAddr.Address + "\r\n")
	b.WriteString("To: " + strings.Join(cleanTo, ", ") + "\r\n")
	b.WriteString("Subject: " + mime.QEncoding.Encode("utf-8", subject) + "\r\n")
	b.WriteString("Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: multipart/mixed; boundary=\"" + boundary + "\"\r\n\r\n")

	b.WriteString("--" + boundary + "\r\n")
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	b.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
	b.WriteString(base64WrappedLines([]byte(textBody)) + "\r\n")

	b.WriteString("--" + boundary + "\r\n")
	b.WriteString("Content-Type: " + contentType + "; name=\"" + filename + "\"\r\n")
	b.WriteString("Content-Transfer-Encoding: base64\r\n")
	b.WriteString("Content-Disposition: attachment; filename=\"" + filename + "\"\r\n\r\n")
	b.WriteString(base64WrappedLines(data) + "\r\n")

	b.WriteString("--" + boundary + "--\r\n")
	return []byte(b.String()), nil
}

// SendReportEmailViaRoute sends a report attachment through an enabled tenant
// email notification route (smtp_addr, smtp_from and optional smtp_username /
// smtp_password from route.Config). When toOverride is non-empty those
// recipients replace route.Target recipients. Returns the number of recipients
// attempted. smtpSend defaults to net/smtp.SendMail when nil.
func SendReportEmailViaRoute(route store.NotificationRoute, toOverride []string, subject, textBody, filename string, data []byte, contentType string, smtpSend SMTPSendFunc) (int, error) {
	if !strings.EqualFold(strings.TrimSpace(route.Channel), "email") {
		return 0, errors.New("notification route channel must be email")
	}
	if route.Config == nil {
		return 0, errors.New("email route has no config")
	}
	addr := strings.TrimSpace(route.Config["smtp_addr"])
	from := strings.TrimSpace(route.Config["smtp_from"])
	if addr == "" || from == "" || strings.ContainsAny(addr, "\r\n") {
		return 0, errors.New("email route requires smtp_addr and smtp_from config")
	}
	recipients := toOverride
	if len(recipients) == 0 {
		for _, part := range strings.Split(route.Target, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				recipients = append(recipients, trimmed)
			}
		}
	}
	msg, err := BuildMultipartReportEmail(from, recipients, subject, textBody, filename, data, contentType)
	if err != nil {
		return 0, err
	}
	// Parse normalized recipients from message header for smtp.SendMail envelope.
	var toList []string
	for _, line := range strings.Split(string(msg), "\r\n") {
		if strings.HasPrefix(line, "To: ") {
			for _, part := range strings.Split(strings.TrimPrefix(line, "To: "), ",") {
				toList = append(toList, strings.TrimSpace(part))
			}
			break
		}
	}
	var auth smtp.Auth
	if username := strings.TrimSpace(route.Config["smtp_username"]); username != "" {
		host := addr
		if h, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
			host = h
		}
		auth = smtp.PlainAuth("", username, route.Config["smtp_password"], host)
	}
	if smtpSend == nil {
		smtpSend = defaultSMTPSend
	}
	if err := smtpSend(addr, auth, from, toList, msg); err != nil {
		return 0, fmt.Errorf("smtp send failed: %w", err)
	}
	return len(toList), nil
}
