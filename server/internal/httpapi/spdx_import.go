package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/store"
)

type spdxExternalRef struct {
	ReferenceCategory string `json:"referenceCategory"`
	ReferenceType     string `json:"referenceType"`
	Locator           string `json:"locator"`
}

type spdxPackage struct {
	SPDXID                string            `json:"SPDXID"`
	Name                  string            `json:"name"`
	VersionInfo           string            `json:"versionInfo"`
	PackageFileName       string            `json:"packageFileName"`
	PrimaryPackagePurpose string            `json:"primaryPackagePurpose"`
	ExternalRefs          []spdxExternalRef `json:"externalRefs"`
}

type spdxRelationship struct {
	SPDXElementID      string `json:"spdxElementId"`
	RelationshipType   string `json:"relationshipType"`
	RelatedSPDXElement string `json:"relatedSPDXElement"`
}

type spdxDocument struct {
	SPDXVersion   string             `json:"spdxVersion"`
	SPDXID        string             `json:"spdxId"`
	Name          string             `json:"name"`
	Packages      []spdxPackage      `json:"packages"`
	Relationships []spdxRelationship `json:"relationships"`
}

const (
	spdxImportMaxBytes = 8 << 20
	spdxImportMaxComps = 5000
)

func importSPDXSourceHostUUID(source string) string {
	sum := sha256.Sum256([]byte("janus-spdx:" + source))
	return "sbom-" + hex.EncodeToString(sum[:6])
}

func spdxPackageType(purpose string) string {
	switch strings.ToLower(strings.TrimSpace(purpose)) {
	case "application":
		return "application"
	case "framework":
		return "framework"
	case "library":
		return "library"
	case "container":
		return "container"
	case "operating-system":
		return "operating-system"
	case "device":
		return "device"
	case "firmware":
		return "firmware"
	case "file":
		return "file"
	default:
		return "library"
	}
}

func spdxPackagePurl(pkg spdxPackage) string {
	for _, ref := range pkg.ExternalRefs {
		if strings.EqualFold(strings.TrimSpace(ref.ReferenceType), "purl") {
			if locator := strings.TrimSpace(ref.Locator); locator != "" {
				return locator
			}
		}
	}
	return ""
}

// importSPDX handles POST /api/imports/spdx: ingests an SPDX 2.x JSON SBOM
// document as a tenant-scoped synthetic asset through the normal telemetry
// pipeline. Identity comes from ?host_uuid=<id> or deterministic ?source=<label>.
func (a *API) importSPDX(w http.ResponseWriter, r *http.Request) {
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
		hostUUID = importSPDXSourceHostUUID(source)
	} else {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host_uuid or source query parameter is required"})
		return
	}
	hostname := source
	if hostname == "" {
		hostname = strings.TrimSpace(r.URL.Query().Get("hostname"))
		if hostname == "" {
			hostname = "spdx-import"
		}
		if clean, ok := sanitizeImportLabel(hostname); ok && len(clean) <= 120 {
			hostname = clean
		} else {
			hostname = "spdx-import"
		}
	}

	var doc spdxDocument
	r.Body = http.MaxBytesReader(w, r.Body, spdxImportMaxBytes)
	if err := json.NewDecoder(r.Body).Decode(&doc); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid SPDX JSON document"})
		return
	}
	doc.SPDXVersion = strings.TrimSpace(doc.SPDXVersion)
	if !strings.HasPrefix(strings.ToUpper(doc.SPDXVersion), "SPDX-2.") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "document must declare spdxVersion SPDX-2.x"})
		return
	}
	if len(doc.Packages) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "document contains no packages"})
		return
	}
	if len(doc.Packages) > spdxImportMaxComps {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": fmt.Sprintf("too many packages (max %d)", spdxImportMaxComps)})
		return
	}

	components := make([]*pb.CbomComponent, 0, len(doc.Packages))
	refBySPDXID := make(map[string]string, len(doc.Packages))
	for i, pkg := range doc.Packages {
		spdxID := strings.TrimSpace(pkg.SPDXID)
		name := strings.TrimSpace(pkg.Name)
		ref := spdxID
		if ref == "" {
			if name != "" {
				ref = fmt.Sprintf("spdx:%s@%s#%d", name, strings.TrimSpace(pkg.VersionInfo), i)
			} else {
				ref = fmt.Sprintf("spdx:package#%d", i)
			}
		}
		if name == "" {
			name = ref
		}
		if spdxID != "" {
			refBySPDXID[spdxID] = ref
		}
		version := strings.TrimSpace(pkg.VersionInfo)
		if version == "" {
			version = strings.TrimSpace(pkg.PackageFileName)
		}
		components = append(components, &pb.CbomComponent{
			BomRef:        ref,
			Name:          name,
			Version:       version,
			ComponentType: spdxPackageType(pkg.PrimaryPackagePurpose),
			Purl:          spdxPackagePurl(pkg),
			Reachable:     true,
		})
	}
	compByRef := make(map[string]*pb.CbomComponent, len(components))
	for _, comp := range components {
		compByRef[comp.BomRef] = comp
	}
	dependencies := 0
	for _, rel := range doc.Relationships {
		fromRef, fromOK := refBySPDXID[strings.TrimSpace(rel.SPDXElementID)]
		toRef, toOK := refBySPDXID[strings.TrimSpace(rel.RelatedSPDXElement)]
		if !fromOK || !toOK || fromRef == toRef {
			continue
		}
		switch strings.ToUpper(strings.TrimSpace(rel.RelationshipType)) {
		case "DEPENDS_ON":
			compByRef[fromRef].Dependencies = append(compByRef[fromRef].Dependencies, toRef)
			dependencies++
		case "DEPENDENCY_OF":
			compByRef[toRef].Dependencies = append(compByRef[toRef].Dependencies, fromRef)
			dependencies++
		}
	}

	now := time.Now().UTC()
	reg := &pb.AgentRegistration{
		HostUuid: hostUUID, Hostname: hostname, OsName: "spdx", OsVersion: doc.SPDXVersion,
		Arch: "unknown", ExecutionMode: 1, AgentVersion: "spdx-import",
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
		Details:  fmt.Sprintf("tenant=%s host_uuid=%s source=%s format=spdx spec=%s components=%d algorithms=0 dependencies=%d findings=%d", tenant, hostUUID, source, doc.SPDXVersion, len(components), dependencies, len(payload.Findings)),
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"status":       "imported",
		"tenant_id":    tenant,
		"host_uuid":    hostUUID,
		"hostname":     hostname,
		"format":       "spdx",
		"spec_version": doc.SPDXVersion,
		"components":   len(components),
		"algorithms":   0,
		"dependencies": dependencies,
		"findings":     len(payload.Findings),
	})
}
