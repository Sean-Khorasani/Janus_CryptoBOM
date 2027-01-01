package llm

import "github.com/janus-cbom/janus/server/internal/agentcfg"

// PatchTargetPath extracts the post-image file path from a unified diff (the
// `+++ b/...` header). It delegates to the shared agentcfg policy mirrored from
// agent/src/mutation.rs.
func PatchTargetPath(patch string) string {
	return agentcfg.PatchTargetPath(patch)
}

// AgentWillApplyPath reports whether the agent's migration engine can mutate a
// config file path.
func AgentWillApplyPath(target string) (bool, string) {
	return agentcfg.WillApplyPath(target)
}

// AgentWillApplyPatch reports whether the agent's migration engine would accept the
// patch's target file type (the extension allowlist). It is the correctness gate before
// enqueuing: a passing ValidatePatch only proves the diff is structurally safe, not that
// the agent will act on it. Returns the resolved target path and, on rejection, a reason.
func AgentWillApplyPatch(patch string) (target string, ok bool, reason string) {
	return agentcfg.WillApplyPatch(patch)
}
