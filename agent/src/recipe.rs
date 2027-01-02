//! Deterministic remediation recipes applied by the agent.
//!
//! When a migration command's `patch_unified_diff` carries a `janus-recipe-v1`
//! JSON document instead of a unified diff, the agent performs a bounded,
//! deterministic config transformation. Backups, validation, reload and
//! rollback are handled by the same mutation engine path as unified diffs.

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::Value;

pub const RECIPE_SCHEMA_V1: &str = "janus-recipe-v1";

#[derive(Debug, Deserialize)]
struct RecipeDocument {
    schema: String,
    recipe_id: String,
    version: u32,
    #[serde(default)]
    parameters: Value,
}

#[derive(Debug)]
pub struct RecipeOutcome {
    pub recipe_id: String,
    pub version: u32,
    pub content: String,
    pub changed: bool,
    pub summary: String,
}

/// Returns true when a payload should be parsed as a recipe document rather
/// than a unified diff. Unified diffs start with headers, never `{`.
pub fn is_recipe_payload(payload: &str) -> bool {
    payload.trim_start().starts_with('{')
}

/// Applies a deterministic recipe if `payload` is a recipe document, returning
/// `Ok(None)` for unified diffs / other non-recipe payloads.
pub fn apply_if_recipe(original: &str, payload: &str) -> Result<Option<RecipeOutcome>> {
    if !is_recipe_payload(payload) {
        return Ok(None);
    }
    let doc: RecipeDocument = serde_json::from_str(payload).context("parse recipe payload")?;
    if doc.schema != RECIPE_SCHEMA_V1 {
        bail!("unsupported recipe schema {:?}", doc.schema);
    }
    let mut outcome = match (doc.recipe_id.as_str(), doc.version) {
        ("nginx.tls_protocols", 1) => apply_nginx_tls_protocols(original, &doc.parameters)?,
        ("nginx.tls_ciphers", 1) => apply_nginx_tls_ciphers(original, &doc.parameters)?,
        ("apache.tls_protocols", 1) => apply_apache_tls_protocols(original, &doc.parameters)?,
        ("apache.tls_ciphers", 1) => apply_apache_tls_ciphers(original, &doc.parameters)?,
        ("ssh.sshd_crypto_hardening", 1) => apply_ssh_hardening(original, &doc.parameters)?,
        ("ssh.pqc_signature_hardening", 1) => apply_ssh_pqc_hardening(original, &doc.parameters)?,
        ("java.security_hardening", 1) => apply_java_security_hardening(original, &doc.parameters)?,
        ("openssl.config_hardening", 1) => {
            apply_openssl_config_hardening(original, &doc.parameters)?
        }
        (id, version) => bail!("unsupported recipe {id} v{version}"),
    };
    outcome.recipe_id = doc.recipe_id;
    outcome.version = doc.version;
    Ok(Some(outcome))
}

fn split_line_ending(line: &str) -> (&str, &str) {
    if let Some(body) = line.strip_suffix("\r\n") {
        (body, "\r\n")
    } else if let Some(body) = line.strip_suffix('\n') {
        (body, "\n")
    } else {
        (line, "")
    }
}

fn validate_value(value: &str, allowed_extra: &str, max_len: usize) -> Result<()> {
    if value.trim().is_empty() {
        bail!("recipe parameter must not be empty");
    }
    if value.len() > max_len {
        bail!("recipe parameter exceeds {max_len} characters");
    }
    for ch in value.chars() {
        if ch == '\n' || ch == '\r' || ch == ';' || ch == '#' {
            bail!("recipe parameter contains a forbidden character");
        }
        if !(ch.is_ascii_alphanumeric() || allowed_extra.contains(ch)) {
            bail!("recipe parameter contains unsupported character {ch:?}");
        }
    }
    Ok(())
}

fn directive_rest<'a>(trimmed: &'a str, keyword: &str) -> Option<&'a str> {
    if trimmed.len() <= keyword.len() {
        return None;
    }
    let (head, tail) = trimmed.split_at(keyword.len());
    if !head.eq_ignore_ascii_case(keyword) {
        return None;
    }
    if !tail
        .chars()
        .next()
        .map(|c| c.is_ascii_whitespace())
        .unwrap_or(false)
    {
        return None;
    }
    Some(tail.trim_start())
}

/// Replaces all active `<keyword> ...;` directives (preserving indentation,
/// line endings and trailing comments) with `<keyword> <new_value>;`.
fn replace_semicolon_directive(
    original: &str,
    keyword: &str,
    new_value: &str,
) -> Result<(String, usize)> {
    let mut out = String::with_capacity(original.len() + 32);
    let mut seen = 0usize;
    let mut changed = 0usize;
    for line in original.split_inclusive('\n') {
        let (body, ending) = split_line_ending(line);
        let trimmed = body.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            out.push_str(body);
            out.push_str(ending);
            continue;
        }
        let Some(rest) = directive_rest(trimmed, keyword) else {
            out.push_str(body);
            out.push_str(ending);
            continue;
        };
        seen += 1;
        let Some(semi) = rest.find(';') else {
            bail!("recipe precondition failed: {keyword} directive is multi-line or missing ';'");
        };
        let before_semi = &rest[..semi];
        if before_semi.contains('#') {
            bail!("recipe precondition failed: comment inside {keyword} directive");
        }
        let after = &rest[semi + 1..];
        let after_trimmed = after.trim_start();
        if !after_trimmed.is_empty() && !after_trimmed.starts_with('#') {
            bail!("recipe precondition failed: unexpected content after {keyword} directive");
        }
        let indent = &body[..body.len() - trimmed.len()];
        let new_body = format!("{indent}{keyword} {new_value};{after}");
        if new_body != body {
            changed += 1;
        }
        out.push_str(&new_body);
        out.push_str(ending);
    }
    if seen == 0 {
        bail!("recipe precondition failed: no active '{keyword}' directive found");
    }
    Ok((out, changed))
}

fn apply_nginx_tls_protocols(original: &str, params: &Value) -> Result<RecipeOutcome> {
    let protocols: Vec<String> = match params.get("protocols") {
        None => vec!["TLSv1.3".to_string()],
        Some(Value::Array(items)) if !items.is_empty() => {
            let mut out: Vec<String> = Vec::new();
            for item in items {
                let proto = item.as_str().context("protocols entries must be strings")?;
                if proto != "TLSv1.2" && proto != "TLSv1.3" {
                    bail!("unsupported nginx TLS protocol {proto:?}");
                }
                if !out.iter().any(|p| p == proto) {
                    out.push(proto.to_string());
                }
            }
            out
        }
        Some(_) => bail!("protocols must be a non-empty array"),
    };
    let value = protocols.join(" ");
    let (content, changed) = replace_semicolon_directive(original, "ssl_protocols", &value)?;
    Ok(RecipeOutcome {
        recipe_id: String::new(),
        version: 0,
        content,
        changed: changed > 0,
        summary: format!("ssl_protocols -> {value}"),
    })
}

fn apply_nginx_tls_ciphers(original: &str, params: &Value) -> Result<RecipeOutcome> {
    let ciphers = params
        .get("ciphers")
        .and_then(Value::as_str)
        .context("nginx.tls_ciphers requires a ciphers string")?;
    validate_value(ciphers, ":!+-._", 256)?;
    let (content, changed) = replace_semicolon_directive(original, "ssl_ciphers", ciphers)?;
    Ok(RecipeOutcome {
        recipe_id: String::new(),
        version: 0,
        content,
        changed: changed > 0,
        summary: format!("ssl_ciphers -> {ciphers}"),
    })
}

fn replace_apache_directive(
    original: &str,
    keyword: &str,
    new_value: &str,
) -> Result<(String, usize)> {
    let mut out = String::with_capacity(original.len() + 32);
    let mut seen = 0usize;
    let mut changed = 0usize;
    for line in original.split_inclusive('\n') {
        let (body, ending) = split_line_ending(line);
        let trimmed = body.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            out.push_str(body);
            out.push_str(ending);
            continue;
        }
        let Some(rest) = directive_rest(trimmed, keyword) else {
            out.push_str(body);
            out.push_str(ending);
            continue;
        };
        seen += 1;
        let comment = rest
            .find('#')
            .map(|idx| rest[idx..].trim_end())
            .unwrap_or("");
        let indent = &body[..body.len() - trimmed.len()];
        let new_body = if comment.is_empty() {
            format!("{indent}{keyword} {new_value}")
        } else {
            format!("{indent}{keyword} {new_value} {comment}")
        };
        if new_body != body {
            changed += 1;
        }
        out.push_str(&new_body);
        out.push_str(ending);
    }
    if seen == 0 {
        bail!("recipe precondition failed: no active '{keyword}' directive found");
    }
    Ok((out, changed))
}

fn apply_apache_tls_protocols(original: &str, params: &Value) -> Result<RecipeOutcome> {
    let protocol = params
        .get("protocol")
        .and_then(Value::as_str)
        .context("apache.tls_protocols requires a protocol string")?;
    validate_value(protocol, " -+.", 128)?;
    let normalized = protocol.split_whitespace().collect::<Vec<_>>().join(" ");
    let (content, changed) = replace_apache_directive(original, "SSLProtocol", &normalized)?;
    Ok(RecipeOutcome {
        recipe_id: String::new(),
        version: 0,
        content,
        changed: changed > 0,
        summary: format!("SSLProtocol -> {normalized}"),
    })
}

fn apply_apache_tls_ciphers(original: &str, params: &Value) -> Result<RecipeOutcome> {
    let ciphers = params
        .get("ciphers")
        .and_then(Value::as_str)
        .context("apache.tls_ciphers requires a ciphers string")?;
    validate_value(ciphers, ":!+-._", 256)?;
    let (content, changed) = replace_apache_directive(original, "SSLCipherSuite", ciphers)?;
    Ok(RecipeOutcome {
        recipe_id: String::new(),
        version: 0,
        content,
        changed: changed > 0,
        summary: format!("SSLCipherSuite -> {ciphers}"),
    })
}

fn ssh_value_for<'a>(params: &'a Value, key: &str, recipe_id: &str) -> Result<&'a str> {
    let value = params
        .get(key)
        .and_then(Value::as_str)
        .with_context(|| format!("{recipe_id} requires {key}"))?;
    validate_value(value, "@._,-", 512)?;
    Ok(value)
}

fn is_ssh_keyword(trimmed: &str, keyword: &str) -> bool {
    if trimmed.len() < keyword.len() {
        return false;
    }
    let (head, tail) = trimmed.split_at(keyword.len());
    head.eq_ignore_ascii_case(keyword)
        && (tail.is_empty()
            || tail
                .chars()
                .next()
                .map(|c| c.is_ascii_whitespace() || c == '=')
                .unwrap_or(false))
}

/// Replaces an sshd_config keyword line preserving indentation and trailing
/// `#` comment. The value continues after optional whitespace or `=`.
fn replace_ssh_line(body: &str, keyword: &str, new_value: &str) -> Option<String> {
    let trimmed = body.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') || !is_ssh_keyword(trimmed, keyword) {
        return None;
    }
    let rest = &trimmed[keyword.len()..];
    let rest = rest
        .trim_start()
        .strip_prefix('=')
        .unwrap_or(rest)
        .trim_start();
    let comment = rest
        .find('#')
        .map(|idx| rest[idx..].trim_end())
        .unwrap_or("");
    let indent = &body[..body.len() - trimmed.len()];
    let line = if comment.is_empty() {
        format!("{indent}{keyword} {new_value}")
    } else {
        format!("{indent}{keyword} {new_value} {comment}")
    };
    Some(line)
}

fn java_property_key(trimmed: &str) -> Option<&str> {
    let mut end = trimmed.len();
    for (idx, ch) in trimmed.char_indices() {
        if ch == '=' || ch == ':' || ch.is_whitespace() {
            end = idx;
            break;
        }
    }
    if end == 0 {
        None
    } else {
        Some(&trimmed[..end])
    }
}

fn apply_java_security_hardening(original: &str, params: &Value) -> Result<RecipeOutcome> {
    let tls = params
        .get("tls_disabled_algorithms")
        .and_then(Value::as_str)
        .context("java.security_hardening requires tls_disabled_algorithms")?;
    validate_value(tls, " ,<>&.", 512)?;
    let certpath = params
        .get("certpath_disabled_algorithms")
        .and_then(Value::as_str)
        .context("java.security_hardening requires certpath_disabled_algorithms")?;
    validate_value(certpath, " ,<>&.", 512)?;
    let targets = [
        ("jdk.tls.disabledAlgorithms", tls),
        ("jdk.certpath.disabledAlgorithms", certpath),
    ];
    let eol = if original.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let mut out = String::with_capacity(original.len() + 256);
    let mut found: Vec<&str> = Vec::new();
    let mut changed = 0usize;
    let mut continuation = false;
    for line in original.split_inclusive('\n') {
        let (body, ending) = split_line_ending(line);
        if continuation {
            continuation = body.ends_with('\\');
            out.push_str(body);
            out.push_str(ending);
            continue;
        }
        let trimmed = body.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
            out.push_str(body);
            out.push_str(ending);
            continue;
        }
        let key = java_property_key(trimmed)
            .context("recipe precondition failed: malformed java.security property line")?;
        if let Some((target_key, value)) = targets.iter().find(|(k, _)| *k == key) {
            if body.ends_with('\\') {
                bail!("recipe precondition failed: {target_key} uses line continuation");
            }
            if !found.contains(target_key) {
                found.push(target_key);
            }
            let indent = &body[..body.len() - trimmed.len()];
            let new_body = format!("{indent}{target_key}={value}");
            if new_body != body {
                changed += 1;
            }
            out.push_str(&new_body);
            out.push_str(ending);
        } else {
            if body.ends_with('\\') {
                continuation = true;
            }
            out.push_str(body);
            out.push_str(ending);
        }
    }
    if continuation {
        bail!("recipe precondition failed: java.security properties use an unterminated line continuation");
    }
    if found.is_empty() {
        bail!("recipe precondition failed: java.security file contains neither jdk.tls.disabledAlgorithms nor jdk.certpath.disabledAlgorithms");
    }
    for (key, value) in targets {
        if !found.contains(&key) {
            if !out.is_empty() && !out.ends_with('\n') {
                out.push_str(eol);
            }
            out.push_str(key);
            out.push('=');
            out.push_str(value);
            out.push_str(eol);
            changed += 1;
        }
    }
    Ok(RecipeOutcome {
        recipe_id: String::new(),
        version: 0,
        content: out,
        changed: changed > 0,
        summary: "jdk.tls.disabledAlgorithms/jdk.certpath.disabledAlgorithms hardened".to_string(),
    })
}

fn openssl_section_name(body: &str) -> Option<&str> {
    let trimmed = body.trim();
    if trimmed.len() >= 3 && trimmed.starts_with('[') && trimmed.ends_with(']') {
        let name = trimmed[1..trimmed.len() - 1].trim();
        if !name.is_empty() {
            return Some(name);
        }
    }
    None
}

fn append_openssl_missing(
    out: &mut String,
    found: &mut Vec<&str>,
    targets: &[(&str, &str)],
    eol: &str,
) -> usize {
    let mut changed = 0usize;
    for (key, value) in targets {
        if !found.contains(key) {
            if !out.is_empty() && !out.ends_with('\n') {
                out.push_str(eol);
            }
            out.push_str(key);
            out.push_str(" = ");
            out.push_str(value);
            out.push_str(eol);
            changed += 1;
        }
    }
    changed
}

fn apply_openssl_config_hardening(original: &str, params: &Value) -> Result<RecipeOutcome> {
    let section = params
        .get("section")
        .and_then(Value::as_str)
        .context("openssl.config_hardening requires section")?;
    validate_value(section, "_.-", 128)?;
    let min_protocol = params
        .get("min_protocol")
        .and_then(Value::as_str)
        .context("openssl.config_hardening requires min_protocol")?;
    if min_protocol != "TLSv1.2" && min_protocol != "TLSv1.3" {
        bail!("unsupported OpenSSL MinProtocol {min_protocol:?} (expected TLSv1.2 or TLSv1.3)");
    }
    let cipher_string = params
        .get("cipher_string")
        .and_then(Value::as_str)
        .context("openssl.config_hardening requires cipher_string")?;
    validate_value(cipher_string, ":+!-_=@.,", 512)?;
    let ciphersuites = params
        .get("ciphersuites")
        .and_then(Value::as_str)
        .context("openssl.config_hardening requires ciphersuites")?;
    validate_value(ciphersuites, ":_-", 256)?;
    let targets = [
        ("MinProtocol", min_protocol),
        ("CipherString", cipher_string),
        ("Ciphersuites", ciphersuites),
    ];
    let eol = if original.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let mut out = String::with_capacity(original.len() + 256);
    let mut found: Vec<&str> = Vec::new();
    let mut changed = 0usize;
    let mut seen_section = false;
    let mut in_target = false;
    for line in original.split_inclusive('\n') {
        let (body, ending) = split_line_ending(line);
        if let Some(name) = openssl_section_name(body) {
            if in_target {
                changed += append_openssl_missing(&mut out, &mut found, &targets, eol);
            }
            in_target = name == section;
            if in_target {
                seen_section = true;
            }
            out.push_str(body);
            out.push_str(ending);
            continue;
        }
        if !in_target {
            out.push_str(body);
            out.push_str(ending);
            continue;
        }
        let trimmed = body.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            out.push_str(body);
            out.push_str(ending);
            continue;
        }
        if trimmed.starts_with('.') {
            out.push_str(body);
            out.push_str(ending);
            continue;
        }
        let Some(eq) = trimmed.find('=') else {
            out.push_str(body);
            out.push_str(ending);
            continue;
        };
        let key = trimmed[..eq].trim();
        if key.is_empty() {
            out.push_str(body);
            out.push_str(ending);
            continue;
        }
        if let Some((target_key, value)) = targets.iter().find(|(k, _)| *k == key) {
            if body.trim_end().ends_with('\\') {
                bail!("recipe precondition failed: {target_key} uses line continuation");
            }
            if !found.contains(target_key) {
                found.push(target_key);
            }
            let rest = &trimmed[eq + 1..];
            let comment = rest
                .find('#')
                .map(|idx| rest[idx..].trim_end())
                .unwrap_or("");
            let indent = &body[..body.len() - trimmed.len()];
            let new_body = if comment.is_empty() {
                format!("{indent}{target_key} = {value}")
            } else {
                format!("{indent}{target_key} = {value} {comment}")
            };
            if new_body != body {
                changed += 1;
            }
            out.push_str(&new_body);
            out.push_str(ending);
        } else {
            out.push_str(body);
            out.push_str(ending);
        }
    }
    if in_target {
        changed += append_openssl_missing(&mut out, &mut found, &targets, eol);
    }
    if !seen_section {
        bail!("recipe precondition failed: OpenSSL section [{section}] not found");
    }
    Ok(RecipeOutcome {
        recipe_id: String::new(),
        version: 0,
        content: out,
        changed: changed > 0,
        summary: format!("[{section}] MinProtocol/CipherString/Ciphersuites hardened"),
    })
}

fn apply_ssh_fields(
    original: &str,
    params: &Value,
    recipe_id: &str,
    fields: &[(&str, &str)],
) -> Result<RecipeOutcome> {
    let mut values: Vec<(&str, &str)> = Vec::with_capacity(fields.len());
    for (key, keyword) in fields {
        values.push((*keyword, ssh_value_for(params, key, recipe_id)?));
    }
    let eol = if original.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let lines: Vec<&str> = original.split_inclusive('\n').collect();
    let first_match_idx = lines.iter().position(|line| {
        let (body, _) = split_line_ending(line);
        is_ssh_keyword(body.trim_start(), "Match")
    });

    // Pass 1: collect globally present directives and reject Match-block targets.
    let mut seen: Vec<&str> = Vec::new();
    let mut in_match = false;
    for line in &lines {
        let (body, _) = split_line_ending(line);
        let trimmed = body.trim_start();
        if is_ssh_keyword(trimmed, "Match") {
            in_match = true;
            continue;
        }
        for (keyword, _) in &values {
            if replace_ssh_line(body, keyword, "").is_some() {
                if in_match {
                    bail!(
                        "recipe precondition failed: {keyword} appears inside a Match block; refusing partial hardening"
                    );
                }
                if !seen.contains(keyword) {
                    seen.push(keyword);
                }
            }
        }
    }
    let missing: Vec<(&str, &str)> = values
        .iter()
        .filter(|(keyword, _)| !seen.contains(keyword))
        .copied()
        .collect();

    // Pass 2: rewrite existing global directives and insert missing ones before
    // the first Match block (or append at end when there is no Match block).
    let mut out = String::with_capacity(original.len() + 512);
    let mut changed = 0usize;
    for (index, line) in lines.iter().enumerate() {
        let (body, ending) = split_line_ending(line);
        if first_match_idx == Some(index) && !missing.is_empty() {
            if !out.is_empty() && !out.ends_with('\n') {
                out.push_str(eol);
            }
            for (keyword, value) in &missing {
                out.push_str(keyword);
                out.push(' ');
                out.push_str(value);
                out.push_str(eol);
            }
            changed += missing.len();
        }
        let mut replaced = false;
        for (keyword, value) in &values {
            if let Some(new_body) = replace_ssh_line(body, keyword, value) {
                if new_body != body {
                    changed += 1;
                }
                out.push_str(&new_body);
                out.push_str(ending);
                replaced = true;
                break;
            }
        }
        if !replaced {
            out.push_str(body);
            out.push_str(ending);
        }
    }
    if first_match_idx.is_none() && !missing.is_empty() {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push_str(eol);
        }
        for (keyword, value) in &missing {
            out.push_str(keyword);
            out.push(' ');
            out.push_str(value);
            out.push_str(eol);
        }
        changed += missing.len();
    }
    Ok(RecipeOutcome {
        recipe_id: String::new(),
        version: 0,
        content: out,
        changed: changed > 0,
        summary: format!(
            "updated {} {recipe_id} directives",
            seen.len() + missing.len()
        ),
    })
}

fn apply_ssh_hardening(original: &str, params: &Value) -> Result<RecipeOutcome> {
    let fields: [(&str, &str); 5] = [
        ("kex_algorithms", "KexAlgorithms"),
        ("ciphers", "Ciphers"),
        ("macs", "MACs"),
        ("host_key_algorithms", "HostKeyAlgorithms"),
        ("pubkey_algorithms", "PubkeyAcceptedAlgorithms"),
    ];
    apply_ssh_fields(original, params, "ssh.sshd_crypto_hardening", &fields)
}

fn apply_ssh_pqc_hardening(original: &str, params: &Value) -> Result<RecipeOutcome> {
    let fields: [(&str, &str); 4] = [
        ("host_key_algorithms", "HostKeyAlgorithms"),
        ("pubkey_algorithms", "PubkeyAcceptedAlgorithms"),
        ("casignature_algorithms", "CASignatureAlgorithms"),
        ("hostbased_algorithms", "HostbasedAcceptedAlgorithms"),
    ];
    apply_ssh_fields(original, params, "ssh.pqc_signature_hardening", &fields)
}

#[cfg(test)]
mod tests {
    use super::{apply_if_recipe, is_recipe_payload, RecipeOutcome};

    fn run(original: &str, payload: &str) -> RecipeOutcome {
        apply_if_recipe(original, payload)
            .expect("recipe result")
            .expect("recipe matched")
    }

    #[test]
    fn unified_diffs_are_not_recipe_payloads() {
        assert!(!is_recipe_payload(
            "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n"
        ));
        assert!(is_recipe_payload("  {\"schema\":\"janus-recipe-v1\"}"));
        assert!(apply_if_recipe("x", "--- a/x\n+++ b/x\n")
            .unwrap()
            .is_none());
    }

    #[test]
    fn nginx_protocols_recipe_preserves_formatting_and_is_idempotent() {
        let original =
            "server {\r\n    ssl_protocols TLSv1 TLSv1.1; # legacy\r\n    listen 443 ssl;\r\n}\r\n";
        let payload = r#"{"schema":"janus-recipe-v1","recipe_id":"nginx.tls_protocols","version":1,"parameters":{"protocols":["TLSv1.2","TLSv1.3"]}}"#;
        let outcome = run(original, payload);
        assert!(outcome.changed);
        assert_eq!(outcome.recipe_id, "nginx.tls_protocols");
        assert_eq!(outcome.version, 1);
        assert_eq!(
            outcome.content,
            "server {\r\n    ssl_protocols TLSv1.2 TLSv1.3; # legacy\r\n    listen 443 ssl;\r\n}\r\n"
        );
        assert!(!run(&outcome.content, payload).changed);

        // Reject invalid protocols and missing directives.
        let bad = r#"{"schema":"janus-recipe-v1","recipe_id":"nginx.tls_protocols","version":1,"parameters":{"protocols":["SSLv3"]}}"#;
        assert!(apply_if_recipe(original, bad).is_err());
        let missing = r#"{"schema":"janus-recipe-v1","recipe_id":"nginx.tls_protocols","version":1,"parameters":{}}"#;
        assert!(apply_if_recipe("server { listen 443 ssl; }\n", missing).is_err());
    }

    #[test]
    fn nginx_ciphers_recipe_replaces_and_validates_ciphers() {
        let original = "ssl_ciphers HIGH:RC4:!aNULL;\n";
        let payload = r#"{"schema":"janus-recipe-v1","recipe_id":"nginx.tls_ciphers","version":1,"parameters":{"ciphers":"ECDHE+AESGCM:!RC4"}}"#;
        let outcome = run(original, payload);
        assert_eq!(outcome.content, "ssl_ciphers ECDHE+AESGCM:!RC4;\n");
        let bad = r#"{"schema":"janus-recipe-v1","recipe_id":"nginx.tls_ciphers","version":1,"parameters":{"ciphers":"RC4\nfoo"}}"#;
        assert!(apply_if_recipe(original, bad).is_err());
    }

    #[test]
    fn apache_protocols_recipe_replaces_directive() {
        let original = "<VirtualHost *:443>\n  SSLProtocol all -SSLv3\n</VirtualHost>\n";
        let payload = r#"{"schema":"janus-recipe-v1","recipe_id":"apache.tls_protocols","version":1,"parameters":{"protocol":"all  -SSLv2 -SSLv3 -TLSv1 -TLSv1.1"}}"#;
        let outcome = run(original, payload);
        assert_eq!(
            outcome.content,
            "<VirtualHost *:443>\n  SSLProtocol all -SSLv2 -SSLv3 -TLSv1 -TLSv1.1\n</VirtualHost>\n"
        );
        assert!(apply_if_recipe(original, r#"{"schema":"janus-recipe-v1","recipe_id":"apache.tls_protocols","version":1,"parameters":{}}"#).is_err());
    }

    #[test]
    fn apache_ciphers_recipe_replaces_directive_and_validates() {
        let original =
            "<VirtualHost *:443>\n  SSLCipherSuite HIGH:RC4:3DES # legacy\r\n  SSLCipherSuite AES256-SHA\n</VirtualHost>\n";
        let payload = r#"{"schema":"janus-recipe-v1","recipe_id":"apache.tls_ciphers","version":1,"parameters":{"ciphers":"ECDHE+AESGCM:!RC4:!3DES"}}"#;
        let outcome = run(original, payload);
        assert!(outcome.changed);
        assert_eq!(outcome.recipe_id, "apache.tls_ciphers");
        assert_eq!(outcome.version, 1);
        assert_eq!(
            outcome.content,
            "<VirtualHost *:443>\n  SSLCipherSuite ECDHE+AESGCM:!RC4:!3DES # legacy\r\n  SSLCipherSuite ECDHE+AESGCM:!RC4:!3DES\n</VirtualHost>\n"
        );
        assert!(!run(&outcome.content, payload).changed);

        let bad = r#"{"schema":"janus-recipe-v1","recipe_id":"apache.tls_ciphers","version":1,"parameters":{"ciphers":"RC4\nfoo"}}"#;
        assert!(apply_if_recipe(original, bad).is_err());
        let missing = r#"{"schema":"janus-recipe-v1","recipe_id":"apache.tls_ciphers","version":1,"parameters":{}}"#;
        assert!(apply_if_recipe(
            "<VirtualHost *:443>\n  SSLProtocol all -SSLv3\n</VirtualHost>\n",
            missing
        )
        .is_err());
    }

    #[test]
    fn ssh_hardening_adds_missing_directives_before_match_blocks() {
        let original = "Port 22\n# comment\nCiphers aes128-cbc,3des-cbc\nMatch User backup\n  AllowTcpForwarding no\n";
        let payload = r#"{
          "schema":"janus-recipe-v1","recipe_id":"ssh.sshd_crypto_hardening","version":1,
          "parameters":{
            "kex_algorithms":"mlkem768x25519-sha256,curve25519-sha256",
            "ciphers":"chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
            "macs":"hmac-sha2-512",
            "host_key_algorithms":"ssh-ed25519,rsa-sha2-512",
            "pubkey_algorithms":"ssh-ed25519,rsa-sha2-512"
          }
        }"#;
        let outcome = run(original, payload);
        assert!(outcome.changed);
        assert_eq!(
            outcome.content,
            "Port 22\n# comment\nCiphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com\nKexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nMACs hmac-sha2-512\nHostKeyAlgorithms ssh-ed25519,rsa-sha2-512\nPubkeyAcceptedAlgorithms ssh-ed25519,rsa-sha2-512\nMatch User backup\n  AllowTcpForwarding no\n"
        );
        assert!(!run(&outcome.content, payload).changed);
        assert!(outcome.content.contains("AllowTcpForwarding no"));
    }

    #[test]
    fn ssh_hardening_updates_existing_directives_and_preserves_comments() {
        let original =
            "  Ciphers aes128-cbc # legacy list\r\nKexAlgorithms diffie-hellman-group1-sha1\r\n";
        let payload = r#"{
          "schema":"janus-recipe-v1","recipe_id":"ssh.sshd_crypto_hardening","version":1,
          "parameters":{
            "kex_algorithms":"curve25519-sha256",
            "ciphers":"aes256-gcm@openssh.com",
            "macs":"hmac-sha2-512",
            "host_key_algorithms":"ssh-ed25519",
            "pubkey_algorithms":"ssh-ed25519"
          }
        }"#;
        let outcome = run(original, payload);
        assert_eq!(
            outcome.content,
            "  Ciphers aes256-gcm@openssh.com # legacy list\r\nKexAlgorithms curve25519-sha256\r\nMACs hmac-sha2-512\r\nHostKeyAlgorithms ssh-ed25519\r\nPubkeyAcceptedAlgorithms ssh-ed25519\r\n"
        );
    }

    #[test]
    fn ssh_hardening_rejects_match_block_directives_missing_params_and_bad_chars() {
        let match_original = "Match User x\n  Ciphers aes128-cbc\n";
        let payload = r#"{
          "schema":"janus-recipe-v1","recipe_id":"ssh.sshd_crypto_hardening","version":1,
          "parameters":{
            "kex_algorithms":"curve25519-sha256","ciphers":"aes256-gcm@openssh.com",
            "macs":"hmac-sha2-512","host_key_algorithms":"ssh-ed25519","pubkey_algorithms":"ssh-ed25519"
          }
        }"#;
        assert!(apply_if_recipe(match_original, payload).is_err());
        let missing_param = r#"{"schema":"janus-recipe-v1","recipe_id":"ssh.sshd_crypto_hardening","version":1,"parameters":{"ciphers":"aes256-gcm@openssh.com"}}"#;
        assert!(apply_if_recipe("Port 22\n", missing_param).is_err());
        let bad_chars = r#"{
          "schema":"janus-recipe-v1","recipe_id":"ssh.sshd_crypto_hardening","version":1,
          "parameters":{
            "kex_algorithms":"curve25519-sha256\nPort 2222","ciphers":"aes256-gcm@openssh.com",
            "macs":"hmac-sha2-512","host_key_algorithms":"ssh-ed25519","pubkey_algorithms":"ssh-ed25519"
          }
        }"#;
        assert!(apply_if_recipe("Port 22\n", bad_chars).is_err());
    }

    #[test]
    fn ssh_pqc_signature_hardening_updates_and_inserts_directives_before_match() {
        let original = "Port 22\nHostKeyAlgorithms ssh-ed25519,rsa-sha2-512 # old\nMatch User backup\n  AllowTcpForwarding no\n";
        let payload = r#"{
          "schema":"janus-recipe-v1","recipe_id":"ssh.pqc_signature_hardening","version":1,
          "parameters":{
            "host_key_algorithms":"ssh-mldsa44-ed25519,ssh-mldsa87-p384,ssh-ed25519",
            "pubkey_algorithms":"ssh-mldsa44-ed25519,ssh-mldsa87-p384,ssh-ed25519",
            "casignature_algorithms":"ssh-mldsa44-ed25519,ssh-mldsa87-p384,ssh-ed25519",
            "hostbased_algorithms":"ssh-mldsa44-ed25519,ssh-mldsa87-p384,ssh-ed25519"
          }
        }"#;
        let outcome = run(original, payload);
        assert!(outcome.changed);
        assert_eq!(outcome.recipe_id, "ssh.pqc_signature_hardening");
        assert_eq!(outcome.version, 1);
        assert_eq!(
            outcome.content,
            "Port 22\nHostKeyAlgorithms ssh-mldsa44-ed25519,ssh-mldsa87-p384,ssh-ed25519 # old\nPubkeyAcceptedAlgorithms ssh-mldsa44-ed25519,ssh-mldsa87-p384,ssh-ed25519\nCASignatureAlgorithms ssh-mldsa44-ed25519,ssh-mldsa87-p384,ssh-ed25519\nHostbasedAcceptedAlgorithms ssh-mldsa44-ed25519,ssh-mldsa87-p384,ssh-ed25519\nMatch User backup\n  AllowTcpForwarding no\n"
        );
        assert!(!run(&outcome.content, payload).changed);

        let missing = r#"{"schema":"janus-recipe-v1","recipe_id":"ssh.pqc_signature_hardening","version":1,"parameters":{"host_key_algorithms":"ssh-mldsa44-ed25519"}}"#;
        assert!(apply_if_recipe("Port 22\n", missing).is_err());
        let match_block = "Match User x\n  CASignatureAlgorithms ssh-ed25519\n";
        assert!(apply_if_recipe(match_block, payload).is_err());
    }

    #[test]
    fn java_security_hardening_updates_existing_and_appends_missing_properties() {
        let original = "# Java security\r\njdk.tls.disabledAlgorithms=SSLv3, RC4\r\nsecurity.provider.1=sun.security.provider.Sun\r\n";
        let payload = r#"{"schema":"janus-recipe-v1","recipe_id":"java.security_hardening","version":1,"parameters":{"tls_disabled_algorithms":"TLSv1.1, RC4, NULL","certpath_disabled_algorithms":"MD5, RSA keySize < 1024"}}"#;
        let outcome = run(original, payload);
        assert!(outcome.changed);
        assert_eq!(outcome.recipe_id, "java.security_hardening");
        assert_eq!(outcome.version, 1);
        assert_eq!(
            outcome.content,
            "# Java security\r\njdk.tls.disabledAlgorithms=TLSv1.1, RC4, NULL\r\nsecurity.provider.1=sun.security.provider.Sun\r\njdk.certpath.disabledAlgorithms=MD5, RSA keySize < 1024\r\n"
        );
        assert!(!run(&outcome.content, payload).changed);
        assert!(outcome
            .content
            .contains("security.provider.1=sun.security.provider.Sun"));

        let lf_original = "jdk.certpath.disabledAlgorithms=MD5\njdk.tls.disabledAlgorithms=SSLv3\n";
        let lf_outcome = run(lf_original, payload);
        assert_eq!(
            lf_outcome.content,
            "jdk.certpath.disabledAlgorithms=MD5, RSA keySize < 1024\njdk.tls.disabledAlgorithms=TLSv1.1, RC4, NULL\n"
        );
        assert!(!run(&lf_outcome.content, payload).changed);

        let no_tls = run(
            "jdk.tls.disabledAlgorithms=SSLv3\n",
            r#"{"schema":"janus-recipe-v1","recipe_id":"java.security_hardening","version":1,"parameters":{"tls_disabled_algorithms":"TLSv1.1","certpath_disabled_algorithms":"MD5"}}"#,
        );
        assert!(no_tls
            .content
            .ends_with("jdk.certpath.disabledAlgorithms=MD5\n"));

        let missing_both = r#"{"schema":"janus-recipe-v1","recipe_id":"java.security_hardening","version":1,"parameters":{"tls_disabled_algorithms":"TLSv1.1","certpath_disabled_algorithms":"MD5"}}"#;
        assert!(apply_if_recipe("security.provider.1=sun\n", missing_both).is_err());
        let bad_value = r#"{"schema":"janus-recipe-v1","recipe_id":"java.security_hardening","version":1,"parameters":{"tls_disabled_algorithms":"TLSv1.1\nPort 1","certpath_disabled_algorithms":"MD5"}}"#;
        assert!(apply_if_recipe("jdk.tls.disabledAlgorithms=SSLv3\n", bad_value).is_err());
        let missing_param = r#"{"schema":"janus-recipe-v1","recipe_id":"java.security_hardening","version":1,"parameters":{"tls_disabled_algorithms":"TLSv1.1"}}"#;
        assert!(apply_if_recipe("jdk.tls.disabledAlgorithms=SSLv3\n", missing_param).is_err());
        let continuation =
            "jdk.tls.disabledAlgorithms=SSLv3, \\\nRC4\njdk.certpath.disabledAlgorithms=MD5\n";
        assert!(apply_if_recipe(continuation, missing_both).is_err());
    }

    #[test]
    fn openssl_config_hardening_updates_section_preserves_other_sections_and_is_idempotent() {
        let original = "# OpenSSL config\r\n[openssl_init]\r\nssl_conf = ssl_sect\r\n[system_default_sect]\r\nMinProtocol = TLSv1 # legacy\r\nCipherString = DEFAULT:@SECLEVEL=1\r\n[other_sect]\r\nMinProtocol = TLSv1\r\n";
        let payload = r#"{"schema":"janus-recipe-v1","recipe_id":"openssl.config_hardening","version":1,"parameters":{"section":"system_default_sect","min_protocol":"TLSv1.2","cipher_string":"ECDHE+AESGCM:!RC4:!3DES","ciphersuites":"TLS_AES_256_GCM_SHA384"}}"#;
        let outcome = run(original, payload);
        assert!(outcome.changed);
        assert_eq!(outcome.recipe_id, "openssl.config_hardening");
        assert_eq!(outcome.version, 1);
        assert_eq!(
            outcome.content,
            "# OpenSSL config\r\n[openssl_init]\r\nssl_conf = ssl_sect\r\n[system_default_sect]\r\nMinProtocol = TLSv1.2 # legacy\r\nCipherString = ECDHE+AESGCM:!RC4:!3DES\r\nCiphersuites = TLS_AES_256_GCM_SHA384\r\n[other_sect]\r\nMinProtocol = TLSv1\r\n"
        );
        assert!(!run(&outcome.content, payload).changed);

        assert!(apply_if_recipe("[openssl_init]\nssl_conf = ssl_sect\n", payload).is_err());
        let bad_protocol = r#"{"schema":"janus-recipe-v1","recipe_id":"openssl.config_hardening","version":1,"parameters":{"section":"system_default_sect","min_protocol":"TLSv1.1","cipher_string":"DEFAULT","ciphersuites":"TLS_AES_256_GCM_SHA384"}}"#;
        assert!(apply_if_recipe(original, bad_protocol).is_err());
        let bad_chars = r#"{"schema":"janus-recipe-v1","recipe_id":"openssl.config_hardening","version":1,"parameters":{"section":"system_default_sect","min_protocol":"TLSv1.2","cipher_string":"DEFAULT;bad","ciphersuites":"TLS_AES_256_GCM_SHA384"}}"#;
        assert!(apply_if_recipe(original, bad_chars).is_err());
        let continuation_original = "[system_default_sect]\nMinProtocol = TLSv1 \\\n  TLSv1.1\n";
        assert!(apply_if_recipe(continuation_original, payload).is_err());
        let missing_params = r#"{"schema":"janus-recipe-v1","recipe_id":"openssl.config_hardening","version":1,"parameters":{"section":"system_default_sect"}}"#;
        assert!(apply_if_recipe(original, missing_params).is_err());
    }

    #[test]
    fn unsupported_or_malformed_recipe_payloads_fail() {
        assert!(apply_if_recipe("x", "{not json").is_err());
        assert!(apply_if_recipe(
            "x",
            r#"{"schema":"other","recipe_id":"nginx.tls_protocols","version":1}"#
        )
        .is_err());
        assert!(apply_if_recipe(
            "x",
            r#"{"schema":"janus-recipe-v1","recipe_id":"nginx.tls_protocols","version":2}"#
        )
        .is_err());
    }
}
