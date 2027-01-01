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
