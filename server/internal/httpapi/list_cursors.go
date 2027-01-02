package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

const listCursorVersion = "v1"

type findingCursorPayload struct {
	Version   string `json:"v"`
	Severity  int32  `json:"severity"`
	FindingID string `json:"finding_id"`
}

func encodeFindingCursor(severity int32, findingID string) string {
	data, _ := json.Marshal(findingCursorPayload{Version: listCursorVersion, Severity: severity, FindingID: findingID})
	return base64.RawURLEncoding.EncodeToString(data)
}

func decodeFindingCursor(raw string) (*store.FindingCursor, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return nil, errors.New("invalid cursor encoding")
	}
	var payload findingCursorPayload
	if err := json.Unmarshal(decoded, &payload); err != nil || payload.Version != listCursorVersion {
		return nil, errors.New("invalid cursor payload")
	}
	if payload.Severity < 0 || payload.Severity > 5 || payload.FindingID == "" {
		return nil, errors.New("invalid cursor payload")
	}
	return &store.FindingCursor{Severity: payload.Severity, FindingID: payload.FindingID}, nil
}

type componentCursorPayload struct {
	Version      string    `json:"v"`
	ScanFinished time.Time `json:"scan_finished"`
	HostUUID     string    `json:"host_uuid"`
	BomRef       string    `json:"bom_ref"`
	ScanID       string    `json:"scan_id"`
}

func encodeComponentCursor(c store.ComponentCursor) string {
	data, _ := json.Marshal(componentCursorPayload{
		Version: listCursorVersion, ScanFinished: c.ScanFinished,
		HostUUID: c.HostUUID, BomRef: c.BomRef, ScanID: c.ScanID,
	})
	return base64.RawURLEncoding.EncodeToString(data)
}

func decodeComponentCursor(raw string) (*store.ComponentCursor, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return nil, errors.New("invalid cursor encoding")
	}
	var payload componentCursorPayload
	if err := json.Unmarshal(decoded, &payload); err != nil || payload.Version != listCursorVersion {
		return nil, errors.New("invalid cursor payload")
	}
	if payload.ScanFinished.IsZero() || payload.HostUUID == "" {
		return nil, errors.New("invalid cursor payload")
	}
	return &store.ComponentCursor{
		ScanFinished: payload.ScanFinished, HostUUID: payload.HostUUID,
		BomRef: payload.BomRef, ScanID: payload.ScanID,
	}, nil
}

type certificateCursor struct {
	NotAfter *time.Time
	CertID   string
}

type certificateCursorPayload struct {
	Version  string     `json:"v"`
	NotAfter *time.Time `json:"not_after,omitempty"`
	CertID   string     `json:"cert_id"`
}

func encodeCertificateCursor(notAfter *time.Time, certID string) string {
	payload := certificateCursorPayload{Version: listCursorVersion, CertID: certID}
	if notAfter != nil {
		utc := notAfter.UTC()
		payload.NotAfter = &utc
	}
	data, _ := json.Marshal(payload)
	return base64.RawURLEncoding.EncodeToString(data)
}

func decodeCertificateCursor(raw string) (*certificateCursor, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return nil, errors.New("invalid cursor encoding")
	}
	var payload certificateCursorPayload
	if err := json.Unmarshal(decoded, &payload); err != nil || payload.Version != listCursorVersion {
		return nil, errors.New("invalid cursor payload")
	}
	if payload.CertID == "" || len(payload.CertID) > 256 {
		return nil, errors.New("invalid cursor payload")
	}
	if payload.NotAfter != nil {
		utc := payload.NotAfter.UTC()
		payload.NotAfter = &utc
	}
	return &certificateCursor{NotAfter: payload.NotAfter, CertID: payload.CertID}, nil
}

type deliveryCursorPayload struct {
	Version    string    `json:"v"`
	CreatedAt  time.Time `json:"created_at"`
	DeliveryID string    `json:"delivery_id"`
}

func encodeDeliveryCursor(createdAt time.Time, deliveryID string) string {
	data, _ := json.Marshal(deliveryCursorPayload{
		Version: listCursorVersion, CreatedAt: createdAt.UTC(), DeliveryID: deliveryID,
	})
	return base64.RawURLEncoding.EncodeToString(data)
}

func decodeDeliveryCursor(raw string) (*store.DeliveryCursor, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return nil, errors.New("invalid cursor encoding")
	}
	var payload deliveryCursorPayload
	if err := json.Unmarshal(decoded, &payload); err != nil || payload.Version != listCursorVersion {
		return nil, errors.New("invalid cursor payload")
	}
	if payload.CreatedAt.IsZero() || payload.DeliveryID == "" || len(payload.DeliveryID) > 256 {
		return nil, errors.New("invalid cursor payload")
	}
	return &store.DeliveryCursor{CreatedAt: payload.CreatedAt.UTC(), DeliveryID: payload.DeliveryID}, nil
}

type auditLogCursorPayload struct {
	Version string `json:"v"`
	Seq     int64  `json:"seq"`
}

func encodeAuditLogCursor(seq int64) string {
	data, _ := json.Marshal(auditLogCursorPayload{Version: listCursorVersion, Seq: seq})
	return base64.RawURLEncoding.EncodeToString(data)
}

func decodeAuditLogCursor(raw string) (*store.AuditLogCursor, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return nil, errors.New("invalid cursor encoding")
	}
	var payload auditLogCursorPayload
	if err := json.Unmarshal(decoded, &payload); err != nil || payload.Version != listCursorVersion || payload.Seq <= 0 {
		return nil, errors.New("invalid cursor payload")
	}
	return &store.AuditLogCursor{Seq: payload.Seq}, nil
}
