package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/store"
)

type cdxAlgorithmProperties struct {
	Primitive              string `json:"primitive"`
	ParameterSetIdentifier string `json:"parameterSetIdentifier"`
	Curve                  string `json:"curve"`
	Mode                   string `json:"mode"`
}

type cdxCryptoProperties struct {
	AssetType           string                  `json:"assetType"`
	AlgorithmProperties *cdxAlgorithmProperties `json:"algorithmProperties"`
}

type cdxComponent struct {
	Type             string               `json:"type"`
	BOMRef           string               `json:"bom-ref"`
	Name             string               `json:"name"`
	Version          string               `json:"version"`
	Group            string               `json:"group"`
	Purl             string               `json:"purl"`
	CryptoProperties *cdxCryptoProperties `json:"cryptoProperties"`
	Components       []cdxComponent       `json:"components"`
}

type cdxDocument struct {
	BOMFormat   string `json:"bomFormat"`
	SpecVersion string `json:"specVersion"`
	Metadata    struct {
		Component *cdxComponent `json:"component"`
	} `json:"metadata"`
	Components []cdxComponent `json:"components"`
}

const (
	cyclonedxImportMaxBytes  = 8 << 20
	cyclonedxImportMaxComps  = 5000
	cyclonedxImportSourceMax = 128
)

func importSourceHostUUID(source string) string {
	sum := sha256.Sum256([]byte("janus-cdx:" + source))
	return "sbom-" + hex.EncodeToString(sum[:6])
}

func sanitizeImportLabel(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 128 {
		return "", false
	}
	for _, r := range value {
		if r < 0x21 || r > 0x7e || r == '"' || r == '\\' || r == '<' || r == '>' {
			return "", false
		}
	}
	return value, true
}

func cyclonedxAlgorithmName(component cdxComponent) string {
	name := strings.TrimSpace(component.Name)
	props := component.CryptoProperties
	if props == nil || props.AlgorithmProperties == nil {
		return ""
	}
	ap := props.AlgorithmProperties
	base := strings.TrimSpace(name)
	if base == "" {
		base = strings.TrimSpace(ap.Primitive)
	}
	if base == "" {
		return ""
	}
	appendToken := func(tok string) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			return
		}
		if !strings.Contains(strings.ToUpper(base), strings.ToUpper(tok)) {
			base = base + "-" + tok
		}
	}
	if ap.ParameterSetIdentifier != "" {
		appendToken(ap.ParameterSetIdentifier)
	} else if ap.Curve != "" {
		appendToken(ap.Curve)
	}
	if ap.Mode != "" {
		appendToken(strings.ToUpper(ap.Mode))
	}
	return base
}

func cyclonedxCryptoRole(primitive string) int32 {
	switch strings.ToLower(strings.TrimSpace(primitive)) {
	case "ae", "block-cipher", "block_cipher", "symmetric":
		return pb.CryptoRoleSymmetric
	case "hash", "xof":
		return pb.CryptoRoleHash
	case "mac":
		return pb.CryptoRoleMAC
	case "key-agree", "key_agree", "key-exchange", "key_exchange":
		return pb.CryptoRoleKeyExchange
	case "kem", "pke":
		return pb.CryptoRoleKEM
	case "signature":
		return pb.CryptoRoleSignature
	case "kdf", "key-derivation":
		return pb.CryptoRoleKDF
	case "key-storage":
		return pb.CryptoRoleKeyStorage
	default:
		return pb.CryptoRoleUnspecified
	}
}

func cyclonedxKeyBits(parameterSetIdentifier string) uint32 {
	value := strings.TrimSpace(parameterSetIdentifier)
	if value == "" {
		return 0
	}
	n, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return 0
	}
	return uint32(n)
}

func flattenCycloneDXComponents(comps []cdxComponent, out *[]cdxComponent) error {
	for _, comp := range comps {
		if len(*out) >= cyclonedxImportMaxComps {
			return fmt.Errorf("too many components (max %d)", cyclonedxImportMaxComps)
		}
		*out = append(*out, comp)
		if len(comp.Components) > 0 {
			if err := flattenCycloneDXComponents(comp.Components, out); err != nil {
				return err
			}
		}
	}
	return nil
}

// importCycloneDX handles POST /api/imports/cyclonedx: ingests a CycloneDX
// SBOM/CBOM JSON document (from CI, Git, or another scanner) as a tenant-scoped
// synthetic asset through the normal telemetry pipeline. Identity comes from
// ?host_uuid=<id> or a deterministic ?source=<label> hash.
func (a *API) importCycloneDX(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	hostUUID := strings.TrimSpace(r.URL.Query().Get("host_uuid"))
	source := strings.TrimSpace(r.URL.Query().Get("source"))
	if hostUUID != "" {
		clean, ok := sanitizeImportLabel(hostUUID)
		if !ok || len(clean) > 120 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host_uuid must be 1-120 printable characters without control characters"})
			return
		}
		hostUUID = clean
		if owner, err := a.store.AssetTenant(r.Context(), hostUUID); err == nil && owner != "" && owner != tenant {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "asset not found"})
			return
		}
	} else if source != "" {
		cleanSource, ok := sanitizeImportLabel(source)
		if !ok || len(cleanSource) > cyclonedxImportSourceMax {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "source must be 1-128 printable characters without control characters"})
			return
		}
		source = cleanSource
		hostUUID = importSourceHostUUID(source)
	} else {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host_uuid or source query parameter is required"})
		return
	}
	hostname := source
	if hostname == "" {
		hostname = strings.TrimSpace(r.URL.Query().Get("hostname"))
		if hostname == "" {
			hostname = "cyclonedx-import"
		}
		if clean, ok := sanitizeImportLabel(hostname); ok && len(clean) <= 120 {
			hostname = clean
		} else {
			hostname = "cyclonedx-import"
		}
	}

	var doc cdxDocument
	r.Body = http.MaxBytesReader(w, r.Body, cyclonedxImportMaxBytes)
	if err := json.NewDecoder(r.Body).Decode(&doc); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid CycloneDX JSON document"})
		return
	}
	if !strings.EqualFold(strings.TrimSpace(doc.BOMFormat), "CycloneDX") || strings.TrimSpace(doc.SpecVersion) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "document must declare bomFormat CycloneDX and specVersion"})
		return
	}
	if len(doc.Components) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "document contains no components"})
		return
	}
	var flat []cdxComponent
	if err := flattenCycloneDXComponents(doc.Components, &flat); err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": err.Error()})
		return
	}
	components := make([]*pb.CbomComponent, 0, len(flat))
	algorithmCount := 0
	for i, comp := range flat {
		ref := strings.TrimSpace(comp.BOMRef)
		name := strings.TrimSpace(comp.Name)
		if ref == "" {
			if name != "" {
				ref = fmt.Sprintf("sbom:%s@%s#%d", name, strings.TrimSpace(comp.Version), i)
			} else {
				ref = fmt.Sprintf("sbom:component#%d", i)
			}
		}
		if name == "" {
			name = ref
		}
		compType := strings.TrimSpace(comp.Type)
		if compType == "" {
			compType = "library"
		}
		pbComp := &pb.CbomComponent{
			BomRef: ref, Name: name, Version: strings.TrimSpace(comp.Version),
			ComponentType: compType, Purl: strings.TrimSpace(comp.Purl),
			Reachable: true,
		}
		if alg := cyclonedxAlgorithmName(comp); alg != "" {
			props := comp.CryptoProperties
			ap := props.AlgorithmProperties
			pbComp.Algorithms = []*pb.CryptoAlgorithm{{
				Name: alg, Family: strings.TrimSpace(ap.Primitive),
				Role: cyclonedxCryptoRole(ap.Primitive), KeyBits: cyclonedxKeyBits(ap.ParameterSetIdentifier),
				Curve:  strings.TrimSpace(ap.Curve),
				Status: "imported", Confidence: 0.8,
				ImplementationLibrary: strings.TrimSpace(comp.Group),
			}}
			algorithmCount++
		}
		components = append(components, pbComp)
	}
	now := time.Now().UTC()
	reg := &pb.AgentRegistration{
		HostUuid: hostUUID, Hostname: hostname, OsName: "sbom", OsVersion: doc.SpecVersion,
		Arch: "unknown", ExecutionMode: 1, AgentVersion: "cyclonedx-import",
		Capabilities: []string{"sbom-import"},
	}
	if err := a.store.UpsertAgent(r.Context(), reg, "", tenant); err != nil {
		writeError(w, err)
		return
	}
	payload := &pb.CbomTelemetryPayload{
		TelemetryId:      uuid.NewString(),
		HostUuid:         hostUUID,
		ScanStartedUnix:  now.Unix(),
		ScanFinishedUnix: now.Unix(),
		Components:       components,
	}
	if a.engine != nil {
		a.engine.AssessWithProfile(payload, a.activeProfileForTenant(r.Context()))
	}
	if err := a.store.InsertTelemetry(r.Context(), payload); err != nil {
		writeError(w, err)
		return
	}
	actor := auditActor(r)
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "SBOM_IMPORT",
		Details:  fmt.Sprintf("tenant=%s host_uuid=%s source=%s format=cyclonedx spec=%s components=%d algorithms=%d findings=%d", tenant, hostUUID, source, doc.SpecVersion, len(components), algorithmCount, len(payload.Findings)),
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"status":       "imported",
		"tenant_id":    tenant,
		"host_uuid":    hostUUID,
		"hostname":     hostname,
		"format":       "cyclonedx",
		"spec_version": doc.SpecVersion,
		"components":   len(components),
		"algorithms":   algorithmCount,
		"findings":     len(payload.Findings),
	})
}
