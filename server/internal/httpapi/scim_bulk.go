package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/janus-cbom/janus/server/internal/store"
)

const (
	scimBulkRequestSchema   = "urn:ietf:params:scim:api:messages:2.0:BulkRequest"
	scimBulkResponseSchema  = "urn:ietf:params:scim:api:messages:2.0:BulkResponse"
	scimBulkMaxOps          = 100
	scimBulkMaxPayloadBytes = 1 << 20
)

var scimBulkIDRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
var scimBulkRefRE = regexp.MustCompile(`bulkId:[A-Za-z0-9._-]+`)

type scimBulkOperation struct {
	Method  string          `json:"method"`
	BulkID  string          `json:"bulkId,omitempty"`
	Version string          `json:"version,omitempty"`
	Path    string          `json:"path"`
	Data    json.RawMessage `json:"data,omitempty"`
}

type scimBulkRequest struct {
	Schemas      []string            `json:"schemas"`
	FailOnErrors int                 `json:"failOnErrors,omitempty"`
	Operations   []scimBulkOperation `json:"operations"`
}

type scimBulkResult struct {
	Method   string          `json:"method,omitempty"`
	BulkID   string          `json:"bulkId,omitempty"`
	Version  string          `json:"version,omitempty"`
	Location string          `json:"location,omitempty"`
	Status   string          `json:"status"`
	Response json.RawMessage `json:"response,omitempty"`
}

type scimBulkResponse struct {
	Schemas    []string         `json:"schemas"`
	Operations []scimBulkResult `json:"operations"`
}

type scimCaptureWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (c *scimCaptureWriter) Header() http.Header {
	if c.header == nil {
		c.header = http.Header{}
	}
	return c.header
}

func (c *scimCaptureWriter) WriteHeader(status int) {
	if c.status == 0 {
		c.status = status
	}
}

func (c *scimCaptureWriter) Write(p []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	return c.body.Write(p)
}

func scimBulkResolveRefs(raw string, ids map[string]string) (string, bool) {
	if raw == "" {
		return raw, true
	}
	ok := true
	out := scimBulkRefRE.ReplaceAllStringFunc(raw, func(match string) string {
		key := strings.TrimPrefix(match, "bulkId:")
		if id, exists := ids[key]; exists {
			return id
		}
		ok = false
		return match
	})
	return out, ok
}

func scimBulkErrorResult(w *scimCaptureWriter, method, bulkID, version string, status int, scimType, detail string) scimBulkResult {
	writeSCIMError(w, status, scimType, detail)
	result := scimBulkResult{Method: method, BulkID: bulkID, Version: version, Status: strconv.Itoa(status)}
	if body := bytes.TrimSpace(w.body.Bytes()); len(body) > 0 && json.Valid(body) {
		result.Response = append(json.RawMessage(nil), body...)
	}
	return result
}

// scimBulk handles POST /scim/v2/Bulk (RFC 7644 section 3.7). Operations run
// sequentially against the same tenant-scoped handlers with per-operation
// status/response reporting; failOnErrors stops after the configured number of
// failed operations. bulkId values created by POST operations can be
// referenced as bulkId:<value> in later operation paths and data.
func (a *API) scimBulk(w http.ResponseWriter, r *http.Request, _ string) {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, scimBulkMaxPayloadBytes))
	var req scimBulkRequest
	if err := dec.Decode(&req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeSCIMError(w, http.StatusRequestEntityTooLarge, "tooMany", "bulk payload exceeds maximum size")
			return
		}
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "invalid JSON body")
		return
	}
	if len(req.Operations) == 0 {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "operations must contain at least one operation")
		return
	}
	if len(req.Operations) > scimBulkMaxOps {
		writeSCIMError(w, http.StatusRequestEntityTooLarge, "tooMany", fmt.Sprintf("bulk request supports at most %d operations", scimBulkMaxOps))
		return
	}
	if req.FailOnErrors < 0 {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "failOnErrors must be zero or positive")
		return
	}
	seenBulkIDs := map[string]bool{}
	for i, op := range req.Operations {
		if op.BulkID == "" {
			continue
		}
		if !scimBulkIDRE.MatchString(op.BulkID) {
			writeSCIMError(w, http.StatusBadRequest, "invalidValue", fmt.Sprintf("operation %d bulkId must be 1-64 letters, digits, dot, underscore or hyphen", i))
			return
		}
		if seenBulkIDs[op.BulkID] {
			writeSCIMError(w, http.StatusBadRequest, "invalidValue", "duplicate bulkId: "+op.BulkID)
			return
		}
		seenBulkIDs[op.BulkID] = true
	}

	bulkIDs := map[string]string{}
	results := make([]scimBulkResult, 0, len(req.Operations))
	failures := 0
	for _, op := range req.Operations {
		method := strings.ToUpper(strings.TrimSpace(op.Method))
		if method != http.MethodPost && method != http.MethodPut && method != http.MethodPatch && method != http.MethodDelete {
			capture := &scimCaptureWriter{}
			results = append(results, scimBulkErrorResult(capture, method, op.BulkID, op.Version, http.StatusBadRequest, "invalidSyntax", "method must be POST, PUT, PATCH or DELETE"))
			failures++
			if req.FailOnErrors > 0 && failures >= req.FailOnErrors {
				break
			}
			continue
		}
		opPath := strings.TrimSpace(op.Path)
		if opPath == "" || !strings.HasPrefix(opPath, "/") || strings.ContainsAny(opPath, "?#") {
			capture := &scimCaptureWriter{}
			results = append(results, scimBulkErrorResult(capture, method, op.BulkID, op.Version, http.StatusBadRequest, "invalidPath", "path must be an absolute Users or Groups path"))
			failures++
			if req.FailOnErrors > 0 && failures >= req.FailOnErrors {
				break
			}
			continue
		}
		resolvedPath, ok := scimBulkResolveRefs(opPath, bulkIDs)
		if !ok {
			capture := &scimCaptureWriter{}
			results = append(results, scimBulkErrorResult(capture, method, op.BulkID, op.Version, http.StatusBadRequest, "invalidValue", "unknown bulkId reference in path"))
			failures++
			if req.FailOnErrors > 0 && failures >= req.FailOnErrors {
				break
			}
			continue
		}
		if strings.HasPrefix(resolvedPath, "/scim/v2/") {
			resolvedPath = strings.TrimPrefix(resolvedPath, "/scim/v2")
		}
		resolvedPath = strings.TrimPrefix(resolvedPath, "/")
		if !(resolvedPath == "Users" || strings.HasPrefix(resolvedPath, "Users/") ||
			resolvedPath == "Groups" || strings.HasPrefix(resolvedPath, "Groups/")) {
			capture := &scimCaptureWriter{}
			results = append(results, scimBulkErrorResult(capture, method, op.BulkID, op.Version, http.StatusBadRequest, "invalidPath", "only /Users and /Groups resources are supported in bulk operations"))
			failures++
			if req.FailOnErrors > 0 && failures >= req.FailOnErrors {
				break
			}
			continue
		}
		data := []byte(op.Data)
		if len(data) > 0 {
			resolvedData, ok := scimBulkResolveRefs(string(data), bulkIDs)
			if !ok {
				capture := &scimCaptureWriter{}
				results = append(results, scimBulkErrorResult(capture, method, op.BulkID, op.Version, http.StatusBadRequest, "invalidValue", "unknown bulkId reference in data"))
				failures++
				if req.FailOnErrors > 0 && failures >= req.FailOnErrors {
					break
				}
				continue
			}
			data = []byte(resolvedData)
		}

		subURL := *r.URL
		subURL.Path = "/scim/v2/" + resolvedPath
		subURL.RawPath = ""
		subURL.RawQuery = ""
		subReq := r.Clone(r.Context())
		subReq.Method = method
		subReq.URL = &subURL
		subReq.RequestURI = subURL.Path
		subReq.Host = r.Host
		subReq.Header = r.Header.Clone()
		subReq.Header.Set("Content-Type", scimContentType)
		if len(data) > 0 {
			subReq.Body = io.NopCloser(bytes.NewReader(data))
			subReq.ContentLength = int64(len(data))
		} else {
			subReq.Body = http.NoBody
			subReq.ContentLength = 0
		}
		capture := &scimCaptureWriter{}
		a.scimDispatch(capture, subReq)
		status := capture.status
		if status == 0 {
			status = http.StatusOK
		}
		result := scimBulkResult{
			Method: method, BulkID: op.BulkID, Version: op.Version,
			Location: capture.Header().Get("Location"),
			Status:   strconv.Itoa(status),
		}
		if body := bytes.TrimSpace(capture.body.Bytes()); len(body) > 0 && json.Valid(body) {
			result.Response = append(json.RawMessage(nil), body...)
		}
		if method == http.MethodPost && op.BulkID != "" && status >= 200 && status < 300 {
			var created struct {
				ID string `json:"id"`
			}
			if json.Unmarshal(capture.body.Bytes(), &created) == nil && created.ID != "" {
				bulkIDs[op.BulkID] = created.ID
			}
		}
		if status >= 400 {
			failures++
		}
		results = append(results, result)
		if req.FailOnErrors > 0 && failures >= req.FailOnErrors {
			break
		}
	}

	tenant := TenantFromContext(r.Context())
	actor := auditActor(r)
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "SCIM_BULK",
		Details:  fmt.Sprintf("tenant=%s operations=%d processed=%d errors=%d", tenant, len(req.Operations), len(results), failures),
	})
	writeSCIM(w, http.StatusOK, scimBulkResponse{
		Schemas:    []string{scimBulkResponseSchema},
		Operations: results,
	})
}
