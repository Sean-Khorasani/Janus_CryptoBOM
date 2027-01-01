package httpapi

import (
	"encoding/base64"
	"errors"
	"strings"
	"time"
)

const assetCursorVersion = "v1"

func encodeAssetCursor(lastSeen time.Time, hostUUID string) string {
	raw := assetCursorVersion + "|" + lastSeen.UTC().Format(time.RFC3339Nano) + "|" + hostUUID
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func decodeAssetCursor(raw string) (time.Time, string, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return time.Time{}, "", errors.New("invalid cursor encoding")
	}
	parts := strings.SplitN(string(decoded), "|", 3)
	if len(parts) != 3 || parts[0] != assetCursorVersion || parts[2] == "" {
		return time.Time{}, "", errors.New("invalid cursor payload")
	}
	lastSeen, err := time.Parse(time.RFC3339Nano, parts[1])
	if err != nil {
		return time.Time{}, "", errors.New("invalid cursor timestamp")
	}
	return lastSeen, parts[2], nil
}
