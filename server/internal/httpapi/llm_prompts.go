package httpapi

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/janus-cbom/janus/server/internal/llm"
)

// llmPrompts handles GET /api/llm/prompts: prompt registry metadata + hashes.
func (a *API) llmPrompts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"prompts": llm.PromptCatalog(),
	})
}

// llmPromptDryRun handles POST /api/llm/prompts/dry-run: renders the exact
// system/user messages and injection markers for an evidence payload offline
// (no provider call). Body: {prompt_name?, evidence?: object}.
func (a *API) llmPromptDryRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	var req struct {
		PromptName string          `json:"prompt_name"`
		Evidence   json.RawMessage `json:"evidence"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	evidence := []byte(req.Evidence)
	if len(evidence) == 0 {
		evidence = []byte("{}")
	}
	if len(evidence) > 64<<10 {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "evidence payload exceeds 64 KiB"})
		return
	}
	result, err := llm.RenderPromptDryRun(strings.TrimSpace(req.PromptName), evidence)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// llmEvals handles GET /api/llm/evals: deterministic offline injection-defense
// corpus metrics and prompt versions.
func (a *API) llmEvals(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, llm.RunOfflineEval())
}
