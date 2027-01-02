// Package agentcfg holds the canonical config-file mutability policy mirrored
// from agent/src/mutation.rs so server-side planning (remediation apply,
// crisis response plans) and the agent agree on what can be changed in place.
package agentcfg

import (
	"fmt"
	"path"
	"strings"
)

// allowedExtensions MUST mirror ALLOWED_EXTENSIONS in agent/src/mutation.rs.
var allowedExtensions = map[string]bool{
	"conf": true, "config": true, "cnf": true, "json": true, "toml": true,
	"yaml": true, "yml": true, "xml": true, "ini": true, "properties": true,
}

// allowedNoExtNames mirrors ALLOWED_NO_EXT_NAMES in agent/src/mutation.rs.
// java.security is extensionless but dot-containing, so it is checked as a
// known base file name before extension validation.
var allowedNoExtNames = map[string]bool{"sshd_config": true, "ssh_config": true, "java.security": true}

// PatchTargetPath extracts the post-image file path from a unified diff (the
// `+++ b/...` header), stripping the `b/` prefix and any trailing tab-delimited
// timestamp. Returns "" if no usable target header is present.
func PatchTargetPath(patch string) string {
	for _, line := range strings.Split(patch, "\n") {
		if !strings.HasPrefix(line, "+++ ") {
			continue
		}
		p := strings.TrimSpace(line[4:])
		if i := strings.IndexByte(p, '\t'); i >= 0 {
			p = p[:i]
		}
		p = strings.TrimPrefix(p, "b/")
		if p == "/dev/null" {
			continue // deletion marker — keep scanning for a real target
		}
		return p
	}
	return ""
}

// WillApplyPath reports whether the agent's migration engine can mutate the
// given config file path. On rejection it returns a human-readable reason.
func WillApplyPath(target string) (bool, string) {
	target = strings.TrimSpace(target)
	if target == "" {
		return false, "target file path is empty"
	}
	// Normalize Windows separators when deriving the base name.
	normalized := strings.ReplaceAll(target, "\\", "/")
	base := path.Base(normalized)
	if allowedNoExtNames[base] {
		return true, ""
	}
	if dot := strings.LastIndexByte(base, '.'); dot >= 0 && dot < len(base)-1 {
		ext := strings.ToLower(base[dot+1:])
		if allowedExtensions[ext] {
			return true, ""
		}
		return false, fmt.Sprintf("agent will not apply file type .%s (only config file types are mutable); use manual remediation for source files", ext)
	}
	return false, fmt.Sprintf("agent will not apply extensionless file %q (not a known config file)", base)
}

// WillApplyPatch reports whether the agent would accept a unified diff's target
// file type, returning the resolved target path and a rejection reason.
func WillApplyPatch(patch string) (target string, ok bool, reason string) {
	target = PatchTargetPath(patch)
	if target == "" {
		return "", false, "candidate patch has no resolvable target file"
	}
	ok, reason = WillApplyPath(target)
	return target, ok, reason
}
