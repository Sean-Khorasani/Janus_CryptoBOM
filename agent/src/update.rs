//! Signed agent auto-update.
//!
//! The agent fetches the server's update advisory (`GET /api/agent/upgrade`),
//! verifies the detached HMAC-SHA256 signature over the canonical manifest
//! bytes with the shared command signing key, checks that the manifest is not
//! stale/replayed, selects the signed artifact for this OS/arch, downloads it
//! through host-bound agent auth, enforces the signed size and SHA-256, and
//! atomically swaps the running binary with backup + health check + rollback.
//! There is no unsigned update path: a missing/invalid signature, mismatch, or
//! invalid artifact URL is rejected before any bytes touch the filesystem.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::comms;
use crate::config::AgentConfig;
use crate::version;

pub const DEFAULT_UPDATE_CHECK_INTERVAL_SECONDS: u64 = 6 * 60 * 60;
pub const MIN_UPDATE_CHECK_INTERVAL_SECONDS: u64 = 60;
pub const MAX_UPDATE_CHECK_INTERVAL_SECONDS: u64 = 7 * 24 * 60 * 60;

/// Upper bound for an agent update artifact. The signed manifest still governs
/// the exact size; this only bounds what an agent will accept at all.
pub const MAX_UPDATE_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;

/// How far in the future a signed manifest may be (clock-skew tolerance).
const MAX_MANIFEST_FUTURE_SKEW_SECONDS: i64 = 24 * 60 * 60;

const ARTIFACT_URL_PREFIX: &str = "/api/agent/upgrade/artifact/";

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct UpdateManifest {
    pub server_version: String,
    #[serde(default)]
    pub agent_protocol_version: String,
    pub recommended_version: String,
    #[serde(default)]
    pub signed_at_unix: i64,
    #[serde(default)]
    pub artifacts: Vec<UpdateArtifact>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct UpdateArtifact {
    pub os: String,
    pub arch: String,
    pub filename: String,
    pub sha256: String,
    pub size: u64,
    pub url: String,
}

#[derive(Debug, Deserialize)]
pub struct UpgradeResponse {
    #[serde(default)]
    pub auto_upgrade_available: bool,
    #[serde(default)]
    pub recommended_version: String,
    #[serde(default)]
    pub signed_manifest: String,
    #[serde(default)]
    pub manifest_signature: String,
}

#[derive(Debug)]
pub enum UpdateOutcome {
    UpToDate {
        recommended: String,
    },
    Unavailable {
        recommended: String,
        reason: String,
    },
    Available {
        recommended: String,
        artifact: UpdateArtifact,
    },
    Applied {
        from: String,
        to: String,
        backup: PathBuf,
    },
}

/// Map the Rust compile-time OS/arch to the canonical names used by the signed
/// manifest.
pub fn current_platform() -> (&'static str, &'static str) {
    let os = std::env::consts::OS;
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    (os, arch)
}

fn is_hex_sha256(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit())
}

fn parse_version(raw: &str) -> Option<[u64; 3]> {
    let trimmed = raw.trim();
    let trimmed = trimmed.strip_prefix('v').unwrap_or(trimmed);
    let core = trimmed.split(['-', '+']).next().unwrap_or("");
    if core.is_empty() {
        return None;
    }
    let mut parts = core.split('.');
    let mut out = [0u64; 3];
    for slot in &mut out {
        let part = parts.next().unwrap_or("0");
        if part.is_empty() {
            return None;
        }
        *slot = part.parse().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

/// True when `candidate` is a strictly newer semantic version than `current`.
/// An unparseable current version accepts any parseable candidate (for example
/// a development build `0.0.0+dev`); an unparseable candidate never updates.
pub fn version_is_newer(candidate: &str, current: &str) -> bool {
    let Some(candidate) = parse_version(candidate) else {
        return false;
    };
    match parse_version(current) {
        Some(current) => candidate > current,
        None => true,
    }
}

fn validate_manifest(manifest: &UpdateManifest) -> Result<()> {
    if manifest.recommended_version.trim().is_empty()
        || parse_version(&manifest.recommended_version).is_none()
    {
        bail!(
            "signed update manifest has an invalid recommended_version {:?}",
            manifest.recommended_version
        );
    }
    if manifest.server_version.trim().is_empty() {
        bail!("signed update manifest is missing server_version");
    }
    for artifact in &manifest.artifacts {
        if artifact.os != "linux" && artifact.os != "windows" {
            bail!(
                "signed update manifest has unsupported os {:?}",
                artifact.os
            );
        }
        if artifact.arch != "amd64" && artifact.arch != "arm64" {
            bail!(
                "signed update manifest has unsupported arch {:?}",
                artifact.arch
            );
        }
        if artifact.filename.is_empty()
            || artifact.filename.contains('/')
            || artifact.filename.contains('\\')
            || artifact.filename.contains("..")
        {
            bail!(
                "signed update manifest has invalid filename {:?}",
                artifact.filename
            );
        }
        if !is_hex_sha256(&artifact.sha256) {
            bail!(
                "signed update manifest has invalid sha256 {:?}",
                artifact.sha256
            );
        }
        if artifact.size == 0 || artifact.size > MAX_UPDATE_ARTIFACT_BYTES {
            bail!(
                "signed update manifest artifact {} has invalid size {}",
                artifact.filename,
                artifact.size
            );
        }
        let expected_url = format!("{}{}/{}", ARTIFACT_URL_PREFIX, artifact.os, artifact.arch);
        if artifact.url != expected_url {
            bail!(
                "signed update manifest artifact URL {:?} does not match expected {:?}",
                artifact.url,
                expected_url
            );
        }
    }
    Ok(())
}

/// Verify the detached manifest signature with the shared command signing key
/// and validate the signed contents. Fails closed on every mismatch.
pub fn verify_update_manifest(key: &[u8], response: &UpgradeResponse) -> Result<UpdateManifest> {
    if key.is_empty() {
        bail!("cannot verify signed update manifest without a command signing key");
    }
    if response.signed_manifest.trim().is_empty() || response.manifest_signature.trim().is_empty() {
        bail!("server returned an unsigned update manifest; refusing to trust it");
    }
    if !crate::command_sig::verify_blob_hmac(
        key,
        response.signed_manifest.as_bytes(),
        &response.manifest_signature,
    ) {
        bail!("signed update manifest signature verification failed");
    }
    let manifest: UpdateManifest =
        serde_json::from_str(&response.signed_manifest).context("parse signed update manifest")?;
    validate_manifest(&manifest)?;
    if !response.recommended_version.trim().is_empty()
        && response.recommended_version != manifest.recommended_version
    {
        bail!(
            "update response recommended_version {} does not match signed manifest {}",
            response.recommended_version,
            manifest.recommended_version
        );
    }
    Ok(manifest)
}

/// Reject stale/replayed manifests using a persisted watermark and a bounded
/// future clock-skew window.
pub fn check_manifest_freshness(
    manifest: &UpdateManifest,
    now_unix: i64,
    floor_unix: i64,
) -> Result<()> {
    if manifest.signed_at_unix <= 0 {
        bail!("signed update manifest is missing signed_at_unix");
    }
    if manifest.signed_at_unix > now_unix + MAX_MANIFEST_FUTURE_SKEW_SECONDS {
        bail!(
            "signed update manifest timestamp {} is too far in the future",
            manifest.signed_at_unix
        );
    }
    if manifest.signed_at_unix < floor_unix {
        bail!(
            "signed update manifest timestamp {} is older than the last accepted manifest {} (replay/downgrade rejected)",
            manifest.signed_at_unix,
            floor_unix
        );
    }
    Ok(())
}

pub fn select_artifact<'a>(
    manifest: &'a UpdateManifest,
    os: &str,
    arch: &str,
) -> Option<&'a UpdateArtifact> {
    manifest
        .artifacts
        .iter()
        .find(|a| a.os == os && a.arch == arch)
}

/// Enforce the signed size and SHA-256 of the downloaded artifact bytes.
pub fn verify_artifact_bytes(artifact: &UpdateArtifact, bytes: &[u8]) -> Result<()> {
    if bytes.len() as u64 != artifact.size {
        bail!(
            "downloaded agent update size {} does not match signed size {}",
            bytes.len(),
            artifact.size
        );
    }
    let digest = Sha256::digest(bytes);
    if !hex::encode(digest).eq_ignore_ascii_case(&artifact.sha256) {
        bail!("downloaded agent update SHA-256 does not match the signed manifest");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn fetch_update_manifest(
    base: &str,
    host_uuid: &str,
    key: &str,
    agent_id: Option<&str>,
    agent_key: Option<&str>,
    ca_cert: Option<&str>,
    agent_version: &str,
    channel: &str,
) -> Result<UpgradeResponse> {
    let req = comms::http_client(ca_cert)
        .get(format!("{}/api/agent/upgrade", base.trim_end_matches('/')))
        .query(&[
            ("host_uuid", host_uuid),
            ("agent_version", agent_version),
            ("channel", channel),
        ])
        .header("X-Janus-Agent-Token", comms::agent_token(host_uuid, key)?)
        .timeout(Duration::from_secs(5));
    let req = comms::with_per_agent_auth(req, agent_id, agent_key, "GET", "/api/agent/upgrade");
    let response = req.send().await.context("fetch signed update manifest")?;
    if !response.status().is_success() {
        bail!(
            "update manifest request failed with HTTP {}",
            response.status().as_u16()
        );
    }
    response
        .json()
        .await
        .context("decode signed update manifest response")
}

#[allow(clippy::too_many_arguments)]
pub async fn download_update_artifact(
    base: &str,
    host_uuid: &str,
    key: &str,
    agent_id: Option<&str>,
    agent_key: Option<&str>,
    ca_cert: Option<&str>,
    artifact: &UpdateArtifact,
) -> Result<Vec<u8>> {
    if !artifact.url.starts_with(ARTIFACT_URL_PREFIX) {
        bail!(
            "refusing to download agent update from unsigned path {:?}",
            artifact.url
        );
    }
    let req = comms::http_client(ca_cert)
        .get(format!("{}{}", base.trim_end_matches('/'), artifact.url))
        .query(&[("host_uuid", host_uuid)])
        .header("X-Janus-Agent-Token", comms::agent_token(host_uuid, key)?)
        .timeout(Duration::from_secs(120));
    let req = comms::with_per_agent_auth(req, agent_id, agent_key, "GET", &artifact.url);
    let response = req
        .send()
        .await
        .context("download signed agent update artifact")?;
    if !response.status().is_success() {
        bail!(
            "agent update artifact download failed with HTTP {}",
            response.status().as_u16()
        );
    }
    if let Some(length) = response.content_length() {
        if length != artifact.size {
            bail!(
                "agent update artifact Content-Length {} does not match signed size {}",
                length,
                artifact.size
            );
        }
    }
    let bytes = response
        .bytes()
        .await
        .context("read agent update artifact body")?
        .to_vec();
    verify_artifact_bytes(artifact, &bytes)?;
    Ok(bytes)
}

fn write_executable(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o755);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("create update file {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("write update file {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("sync update file {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
            .with_context(|| format!("mark {} executable", path.display()))?;
    }
    Ok(())
}

/// Run `<binary> --version` with a bounded wait and confirm it reports the
/// janus-agent binary. Used as the post-swap health check before keeping the
/// new binary.
pub fn health_check_binary(path: &Path) -> bool {
    let mut cmd = std::process::Command::new(path);
    cmd.arg("--version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW
        cmd.creation_flags(0x0800_0000);
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    // ETXTBSY (or Windows sharing violation) can occur transiently when
    // another thread forked while the freshly written binary was still open
    // for writing; retry until the child clears the descriptor.
    let mut child = loop {
        match cmd.spawn() {
            Ok(child) => break child,
            Err(err) if executable_transiently_busy(&err) && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return false,
        }
    };
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => return false,
        }
    };
    if !status.success() {
        return false;
    }
    let mut stdout = String::new();
    if let Some(mut out) = child.stdout.take() {
        use std::io::Read;
        if out.read_to_string(&mut stdout).is_err() {
            return false;
        }
    }
    stdout.contains("janus-agent")
}

fn executable_transiently_busy(err: &std::io::Error) -> bool {
    // ETXTBSY on Unix; ERROR_SHARING_VIOLATION (32) / ERROR_ACCESS_DENIED (5)
    // during an in-progress swap on Windows.
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(26)
    }
    #[cfg(windows)]
    {
        matches!(err.raw_os_error(), Some(5) | Some(32))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = err;
        false
    }
}

/// Atomically replace `target_exe` with verified `new_bytes`.
///
/// The previous binary is kept as `<target>.prev`, the new binary is written
/// beside the target with executable permissions and renamed into place, then
/// `--version` is run as a health check. If the swap or health check fails the
/// previous binary is restored and an error is returned.
pub fn install_binary_update(target_exe: &Path, new_bytes: &[u8]) -> Result<PathBuf> {
    if new_bytes.is_empty() {
        bail!("refusing to install an empty agent update");
    }
    let parent = target_exe
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .with_context(|| format!("create update directory {}", parent.display()))?;
    let file_name = target_exe
        .file_name()
        .context("agent executable path has no file name")?
        .to_string_lossy()
        .to_string();
    let temp = parent.join(format!(".{file_name}.new.{}", std::process::id()));
    let backup = parent.join(format!("{file_name}.prev"));
    if let Err(err) = write_executable(&temp, new_bytes) {
        let _ = std::fs::remove_file(&temp);
        return Err(err);
    }

    let had_existing = target_exe.exists();
    if had_existing {
        if backup.exists() {
            let _ = std::fs::remove_file(&backup);
        }
        if let Err(err) = std::fs::rename(target_exe, &backup) {
            let _ = std::fs::remove_file(&temp);
            return Err(err).context("back up current agent binary before update");
        }
    }
    if let Err(err) = std::fs::rename(&temp, target_exe) {
        if had_existing {
            let _ = std::fs::rename(&backup, target_exe);
        }
        let _ = std::fs::remove_file(&temp);
        return Err(err).context("install verified agent update binary");
    }

    if !health_check_binary(target_exe) {
        let _ = std::fs::remove_file(target_exe);
        if had_existing {
            let restored = std::fs::rename(&backup, target_exe).is_ok();
            if restored {
                bail!(
                    "updated agent binary failed health check; restored previous binary {}",
                    target_exe.display()
                );
            }
            bail!(
                "updated agent binary failed health check and restore of {} failed; previous binary remains at {}",
                target_exe.display(),
                backup.display()
            );
        }
        bail!("updated agent binary failed health check; no previous binary to restore");
    }
    Ok(backup)
}

/// Restore the `<target>.prev` binary saved by `install_binary_update` after an
/// operator-requested `rollback-upgrade` control verb.
///
/// The current binary is moved aside, the backup is renamed into place and
/// health-checked with `--version`. On any failure the current binary is
/// restored so a failed rollback never leaves the agent without a working
/// executable. On success the displaced binary is removed and `<target>.prev`
/// is consumed, so a second rollback fails without touching the binary.
pub fn rollback_installed_update(target_exe: &Path) -> Result<()> {
    let parent = target_exe
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = target_exe
        .file_name()
        .context("agent executable path has no file name")?
        .to_string_lossy()
        .to_string();
    let backup = parent.join(format!("{file_name}.prev"));
    if !backup.exists() {
        bail!("no previous agent binary available at {}", backup.display());
    }
    if !target_exe.exists() {
        bail!("current agent binary {} is missing", target_exe.display());
    }
    let displaced = parent.join(format!(".{file_name}.rolled-back.{}", std::process::id()));
    if displaced.exists() {
        let _ = std::fs::remove_file(&displaced);
    }
    if let Err(err) = std::fs::rename(target_exe, &displaced) {
        return Err(err).context("move current agent binary aside for rollback");
    }
    if let Err(err) = std::fs::rename(&backup, target_exe) {
        let _ = std::fs::rename(&displaced, target_exe);
        return Err(err).context("restore previous agent binary");
    }
    if !health_check_binary(target_exe) {
        let restored_backup = std::fs::rename(target_exe, &backup).is_ok();
        let restored_current = std::fs::rename(&displaced, target_exe).is_ok();
        if restored_backup && restored_current {
            bail!(
                "previous agent binary failed health check; kept current binary {}",
                target_exe.display()
            );
        }
        bail!(
            "previous agent binary failed health check; restore incomplete (backup_moved={restored_backup}, current_restored={restored_current})"
        );
    }
    let _ = std::fs::remove_file(&displaced);
    Ok(())
}

/// Fetch, verify, select, download, checksum-verify and optionally install the
/// signed agent update. Returns the outcome and the updated manifest timestamp
/// watermark.
#[allow(clippy::too_many_arguments)]
pub async fn check_and_install_update(
    cfg: &AgentConfig,
    host_uuid: &str,
    apply: bool,
    now_unix: i64,
    floor_unix: i64,
    target_exe: &Path,
    held_version: Option<&str>,
) -> Result<(UpdateOutcome, i64)> {
    let response = fetch_update_manifest(
        &cfg.http_endpoint(),
        host_uuid,
        &cfg.command_signing_key,
        cfg.agent_id.as_deref(),
        cfg.agent_key.as_deref(),
        cfg.tls_ca_cert.as_deref(),
        version::VERSION,
        &cfg.update_channel,
    )
    .await?;
    let manifest = verify_update_manifest(cfg.command_signing_key.as_bytes(), &response)?;
    check_manifest_freshness(&manifest, now_unix, floor_unix)?;
    let new_floor = floor_unix.max(manifest.signed_at_unix);
    if let Some(held) = held_version.map(str::trim).filter(|v| !v.is_empty()) {
        if held == manifest.recommended_version.trim() {
            return Ok((
                UpdateOutcome::Unavailable {
                    recommended: manifest.recommended_version.clone(),
                    reason: format!(
                        "recommended version {} is held after operator rollback",
                        manifest.recommended_version
                    ),
                },
                new_floor,
            ));
        }
    }

    if !response.auto_upgrade_available {
        return Ok((
            UpdateOutcome::Unavailable {
                recommended: manifest.recommended_version.clone(),
                reason:
                    "server reports auto_upgrade_available=false (no signed artifacts configured)"
                        .to_string(),
            },
            new_floor,
        ));
    }
    if !version_is_newer(&manifest.recommended_version, version::VERSION) {
        return Ok((
            UpdateOutcome::UpToDate {
                recommended: manifest.recommended_version,
            },
            new_floor,
        ));
    }
    let (os, arch) = current_platform();
    let Some(artifact) = select_artifact(&manifest, os, arch).cloned() else {
        return Ok((
            UpdateOutcome::Unavailable {
                recommended: manifest.recommended_version.clone(),
                reason: format!(
                    "signed update manifest has no artifact for {os}/{arch} (recommended {})",
                    manifest.recommended_version
                ),
            },
            new_floor,
        ));
    };
    if !apply {
        return Ok((
            UpdateOutcome::Available {
                recommended: manifest.recommended_version,
                artifact,
            },
            new_floor,
        ));
    }
    let bytes = download_update_artifact(
        &cfg.http_endpoint(),
        host_uuid,
        &cfg.command_signing_key,
        cfg.agent_id.as_deref(),
        cfg.agent_key.as_deref(),
        cfg.tls_ca_cert.as_deref(),
        &artifact,
    )
    .await?;
    verify_artifact_bytes(&artifact, &bytes)?;
    let backup = install_binary_update(target_exe, &bytes)?;
    Ok((
        UpdateOutcome::Applied {
            from: version::VERSION.to_string(),
            to: manifest.recommended_version,
            backup,
        },
        new_floor,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmac::{Hmac, Mac};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const KEY: &str = "0123456789abcdef0123456789abcdef";

    fn sign(key: &str, manifest: &str) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).unwrap();
        mac.update(manifest.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }

    fn sample_artifact() -> UpdateArtifact {
        UpdateArtifact {
            os: "linux".to_string(),
            arch: "amd64".to_string(),
            filename: "janus-agent-linux-amd64".to_string(),
            sha256: hex::encode(Sha256::digest(b"new-binary")),
            size: b"new-binary".len() as u64,
            url: "/api/agent/upgrade/artifact/linux/amd64".to_string(),
        }
    }

    fn sample_response(recommended: &str, artifacts: Vec<UpdateArtifact>) -> UpgradeResponse {
        let manifest = serde_json::json!({
            "server_version": "0.15.0",
            "agent_protocol_version": "1",
            "recommended_version": recommended,
            "signed_at_unix": 1_700_000_000i64,
            "artifacts": artifacts,
        });
        let text = serde_json::to_string(&manifest).unwrap();
        UpgradeResponse {
            auto_upgrade_available: !manifest["artifacts"].as_array().unwrap().is_empty(),
            recommended_version: recommended.to_string(),
            signed_manifest: text.clone(),
            manifest_signature: sign(KEY, &text),
        }
    }

    fn test_cfg(endpoint: &str) -> AgentConfig {
        AgentConfig {
            http_controller_endpoint: Some(endpoint.to_string()),
            command_signing_key: KEY.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn version_comparison_handles_semver_cores() {
        assert!(version_is_newer("0.15.0", "0.14.0"));
        assert!(version_is_newer("1.0.0", "0.99.99"));
        assert!(version_is_newer("0.14.1", "0.14.0"));
        assert!(!version_is_newer("0.14.0", "0.14.0"));
        assert!(!version_is_newer("0.13.9", "0.14.0"));
        assert!(version_is_newer("v1.2.3", "1.2.2"));
        assert!(version_is_newer("0.14.0+build.7", "0.13.0"));
        assert!(!version_is_newer("not-a-version", "0.14.0"));
        assert!(version_is_newer("0.14.1", "dev"));
    }

    #[test]
    fn manifest_signature_and_validation_fail_closed() {
        let response = sample_response("0.15.0", vec![sample_artifact()]);
        let manifest = verify_update_manifest(KEY.as_bytes(), &response).unwrap();
        assert_eq!(manifest.recommended_version, "0.15.0");
        assert_eq!(manifest.artifacts.len(), 1);

        // Wrong key, tampered manifest, missing signature, unsigned manifest.
        assert!(verify_update_manifest(b"wrong-key-wrong-key-wrong-key-32", &response).is_err());
        let mut tampered = sample_response("0.15.0", vec![sample_artifact()]);
        tampered.signed_manifest = tampered.signed_manifest.replace("0.15.0", "9.9.9");
        assert!(verify_update_manifest(KEY.as_bytes(), &tampered).is_err());
        let mut unsigned = sample_response("0.15.0", vec![sample_artifact()]);
        unsigned.manifest_signature.clear();
        assert!(verify_update_manifest(KEY.as_bytes(), &unsigned).is_err());
        assert!(verify_update_manifest(b"", &sample_response("0.15.0", vec![])).is_err());

        // Response recommended_version must match the signed manifest.
        let mut mismatch = sample_response("0.15.0", vec![sample_artifact()]);
        mismatch.recommended_version = "0.16.0".to_string();
        assert!(verify_update_manifest(KEY.as_bytes(), &mismatch).is_err());

        // Bad artifact metadata is rejected even with a valid signature.
        let bad_cases = [
            UpdateArtifact {
                url: "http://evil.example/x".to_string(),
                ..sample_artifact()
            },
            UpdateArtifact {
                sha256: "xyz".to_string(),
                ..sample_artifact()
            },
            UpdateArtifact {
                size: 0,
                ..sample_artifact()
            },
            UpdateArtifact {
                os: "freebsd".to_string(),
                ..sample_artifact()
            },
            UpdateArtifact {
                filename: "../escape".to_string(),
                ..sample_artifact()
            },
        ];
        for bad in bad_cases {
            let resp = sample_response("0.15.0", vec![bad.clone()]);
            assert!(
                verify_update_manifest(KEY.as_bytes(), &resp).is_err(),
                "artifact should be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn freshness_rejects_replay_and_future_manifests() {
        let manifest = UpdateManifest {
            server_version: "0.15.0".to_string(),
            agent_protocol_version: "1".to_string(),
            recommended_version: "0.15.0".to_string(),
            signed_at_unix: 1_700_000_000,
            artifacts: vec![],
        };
        assert!(check_manifest_freshness(&manifest, 1_700_000_100, 0).is_ok());
        // Older than stored floor -> replay/downgrade rejection.
        assert!(check_manifest_freshness(&manifest, 1_800_000_000, 1_700_000_001).is_err());
        // Same timestamp is accepted (idempotent refresh).
        assert!(check_manifest_freshness(&manifest, 1_800_000_000, 1_700_000_000).is_ok());
        // Too far in the future.
        assert!(check_manifest_freshness(&manifest, 1_600_000_000, 0).is_err());
        // Missing timestamp.
        let mut missing = manifest.clone();
        missing.signed_at_unix = 0;
        assert!(check_manifest_freshness(&missing, 1_700_000_100, 0).is_err());
    }

    #[test]
    fn artifact_selection_and_checksum_verification() {
        let manifest = UpdateManifest {
            server_version: "0.15.0".to_string(),
            agent_protocol_version: "1".to_string(),
            recommended_version: "0.15.0".to_string(),
            signed_at_unix: 1_700_000_000,
            artifacts: vec![sample_artifact()],
        };
        assert!(select_artifact(&manifest, "linux", "amd64").is_some());
        assert!(select_artifact(&manifest, "linux", "arm64").is_none());
        assert!(select_artifact(&manifest, "windows", "amd64").is_none());

        let artifact = sample_artifact();
        assert!(verify_artifact_bytes(&artifact, b"new-binary").is_ok());
        assert!(verify_artifact_bytes(&artifact, b"other").is_err());
        assert!(verify_artifact_bytes(&artifact, b"new-binary!").is_err());
    }

    fn write_fake_agent(path: &Path, version_line: &str, exit_code: i32) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let script = format!("#!/bin/sh\necho \"{version_line}\"\nexit {exit_code}\n");
            std::fs::write(path, script).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        #[cfg(windows)]
        {
            // On Windows a .cmd shim is used; health_check spawns the path
            // directly so tests only exercise real PE health checks there.
            let _ = (path, version_line, exit_code);
        }
    }

    #[cfg(unix)]
    #[test]
    fn health_check_retries_transient_text_busy() {
        let dir = tempfile_dir("update-busy");
        let target = dir.join("janus-agent");
        write_fake_agent(&target, "janus-agent 0.15.0", 0);
        // Holding a writable descriptor makes exec fail with ETXTBSY until it
        // is released (mirrors a forked child briefly inheriting the staging
        // file descriptor during an update swap).
        let handle = std::fs::OpenOptions::new()
            .write(true)
            .open(&target)
            .unwrap();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            drop(handle);
        });
        assert!(health_check_binary(&target));
        releaser.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn install_update_swaps_with_backup_and_rolls_back_on_bad_health_check() {
        let dir = tempfile_dir("update-swap");
        let target = dir.join("janus-agent");
        write_fake_agent(&target, "janus-agent 0.14.0", 0);

        let backup =
            install_binary_update(&target, b"#!/bin/sh\necho \"janus-agent 0.15.0\"\nexit 0\n")
                .unwrap();
        assert_eq!(backup, dir.join("janus-agent.prev"));
        let new_content = std::fs::read_to_string(&target).unwrap();
        assert!(new_content.contains("0.15.0"));
        let old_content = std::fs::read_to_string(&backup).unwrap();
        assert!(old_content.contains("0.14.0"));
        // temp staging files are cleaned up
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".new."))
            .collect();
        assert!(leftovers.is_empty(), "temp update files left behind");

        // Health check failure (non-zero exit) rolls back to the previous binary.
        let err =
            install_binary_update(&target, b"#!/bin/sh\necho \"janus-agent 0.15.0\"\nexit 7\n")
                .expect_err("failing binary must not be installed");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("rolled back") || msg.contains("restored"),
            "unexpected error: {msg}"
        );
        let restored = std::fs::read_to_string(&target).unwrap();
        assert!(restored.contains("0.15.0"));
        // Rollback moved the backup back into place.
        assert!(!backup.exists());

        // Wrong output (not janus-agent) is also rejected and rolled back.
        let err = install_binary_update(&target, b"#!/bin/sh\necho \"something-else\"\nexit 0\n")
            .expect_err("non-agent output must fail health check");
        assert!(format!("{err:#}").contains("health check"));
        let restored = std::fs::read_to_string(&target).unwrap();
        assert!(restored.contains("0.15.0"));

        // Empty update refused without touching the target.
        assert!(install_binary_update(&target, b"").is_err());
        assert!(std::fs::read_to_string(&target).unwrap().contains("0.15.0"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn tempfile_dir(prefix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "janus-agent-{prefix}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Minimal one-shot HTTP server for the integration test: answers the
    /// manifest and artifact routes with the supplied bytes.
    async fn spawn_update_server(
        manifest_json: String,
        signature: String,
        artifact: Vec<u8>,
    ) -> (String, Arc<tokio::sync::Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let seen_clone = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let manifest_json = manifest_json.clone();
                let signature = signature.clone();
                let artifact = artifact.clone();
                let seen = seen_clone.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let Ok(n) = socket.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let first_line = req.lines().next().unwrap_or("").to_string();
                    let path = first_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_string();
                    seen.lock().await.push(format!("{first_line}\n{}", req));
                    let (status, content_type, body): (&str, &str, Vec<u8>) =
                        if path.starts_with("/api/agent/upgrade/artifact/linux/amd64") {
                            ("200 OK", "application/octet-stream", artifact.clone())
                        } else if path.starts_with("/api/agent/upgrade") {
                            let payload = serde_json::json!({
                                "server_version": "0.15.0",
                                "agent_protocol_version": "1",
                                "recommended_version": "0.15.0",
                                "auto_upgrade_available": true,
                                "signed_manifest": manifest_json,
                                "manifest_signature": signature,
                            });
                            (
                                "200 OK",
                                "application/json",
                                serde_json::to_vec(&payload).unwrap(),
                            )
                        } else {
                            ("404 Not Found", "text/plain", b"not found".to_vec())
                        };
                    let header = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(header.as_bytes()).await;
                    let _ = socket.write_all(&body).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        (format!("http://{addr}"), seen)
    }

    #[cfg(unix)]
    #[test]
    fn rollback_restores_previous_binary_and_fails_without_backup() {
        let dir = tempfile_dir("update-rollback");
        let target = dir.join("janus-agent");
        write_fake_agent(&target, "janus-agent 0.15.0", 0);
        let backup = dir.join("janus-agent.prev");
        write_fake_agent(&backup, "janus-agent 0.14.0", 0);

        rollback_installed_update(&target).expect("rollback to backup");
        let restored = std::fs::read_to_string(&target).unwrap();
        assert!(restored.contains("0.14.0"));
        assert!(!backup.exists());
        // The displaced binary is removed on success.
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("rolled-back"))
            .collect();
        assert!(leftovers.is_empty());

        // A second rollback has no backup and leaves the binary untouched.
        let err = rollback_installed_update(&target).expect_err("no backup");
        assert!(
            format!("{err:#}").contains("no previous agent binary"),
            "{err:#}"
        );
        assert!(std::fs::read_to_string(&target).unwrap().contains("0.14.0"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn rollback_restores_current_binary_when_backup_fails_health_check() {
        let dir = tempfile_dir("update-rollback-bad");
        let target = dir.join("janus-agent");
        write_fake_agent(&target, "janus-agent 0.15.0", 0);
        let backup = dir.join("janus-agent.prev");
        write_fake_agent(&backup, "janus-agent 0.14.0", 1);

        let err = rollback_installed_update(&target).expect_err("bad backup health check");
        assert!(
            format!("{err:#}").contains("failed health check"),
            "{err:#}"
        );
        assert!(std::fs::read_to_string(&target).unwrap().contains("0.15.0"));
        assert!(backup.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn signed_update_end_to_end_download_swap_and_rollback() {
        let dir = tempfile_dir("update-e2e");
        let target = dir.join("janus-agent");
        write_fake_agent(&target, "janus-agent 0.14.0", 0);
        let good_script = b"#!/bin/sh\necho \"janus-agent 0.15.0\"\nexit 0\n".to_vec();
        let artifact = UpdateArtifact {
            os: "linux".to_string(),
            arch: "amd64".to_string(),
            filename: "janus-agent-linux-amd64".to_string(),
            sha256: hex::encode(Sha256::digest(&good_script)),
            size: good_script.len() as u64,
            url: "/api/agent/upgrade/artifact/linux/amd64".to_string(),
        };
        let manifest = serde_json::json!({
            "server_version": "0.15.0",
            "agent_protocol_version": "1",
            "recommended_version": "0.15.0",
            "signed_at_unix": 1_700_000_000i64,
            "artifacts": [artifact],
        });
        let manifest_json = serde_json::to_string(&manifest).unwrap();
        let signature = sign(KEY, &manifest_json);
        let (base, seen) = spawn_update_server(manifest_json, signature, good_script).await;
        let cfg = test_cfg(&base);
        let host_uuid = "host-123";

        // Apply enabled: downloads, verifies, swaps and health checks.
        let (outcome, floor) =
            check_and_install_update(&cfg, host_uuid, true, 1_700_000_100, 0, &target, None)
                .await
                .unwrap();
        match outcome {
            UpdateOutcome::Applied { to, backup, .. } => {
                assert_eq!(to, "0.15.0");
                assert!(backup.exists());
            }
            other => panic!("expected Applied, got {other:?}"),
        }
        assert_eq!(floor, 1_700_000_000);
        let installed = std::fs::read_to_string(&target).unwrap();
        assert!(installed.contains("0.15.0"));
        // Requests carried host-bound auth and host_uuid.
        {
            let seen = seen.lock().await;
            let manifest_req = seen
                .iter()
                .find(|r| r.contains("GET /api/agent/upgrade?"))
                .unwrap();
            assert!(manifest_req.to_lowercase().contains("x-janus-agent-token:"));
            assert!(manifest_req.contains("host_uuid=host-123"));
            assert!(manifest_req.contains("channel=stable"));
            let artifact_req = seen
                .iter()
                .find(|r| r.contains("GET /api/agent/upgrade/artifact/linux/amd64"))
                .unwrap();
            assert!(artifact_req.contains("host_uuid=host-123"));
        }

        // Dry-run mode reports Available without touching the binary.
        let (outcome, _) = check_and_install_update(
            &cfg,
            host_uuid,
            false,
            1_700_000_100,
            1_700_000_000,
            &target,
            None,
        )
        .await
        .unwrap();
        assert!(matches!(outcome, UpdateOutcome::Available { .. }));

        // A version that was rolled back is held and its artifact is not downloaded.
        let artifacts_before = seen
            .lock()
            .await
            .iter()
            .filter(|r| r.starts_with("GET /api/agent/upgrade/artifact/"))
            .count();
        let (outcome, _) = check_and_install_update(
            &cfg,
            host_uuid,
            true,
            1_700_000_100,
            1_700_000_000,
            &target,
            Some("0.15.0"),
        )
        .await
        .unwrap();
        match outcome {
            UpdateOutcome::Unavailable {
                recommended,
                reason,
            } => {
                assert_eq!(recommended, "0.15.0");
                assert!(reason.contains("held after operator rollback"), "{reason}");
            }
            other => panic!("expected held Unavailable, got {other:?}"),
        }
        let artifacts_after = seen
            .lock()
            .await
            .iter()
            .filter(|r| r.starts_with("GET /api/agent/upgrade/artifact/"))
            .count();
        assert_eq!(artifacts_before, artifacts_after);

        // Stale manifest is rejected before download/install.
        let err = check_and_install_update(
            &cfg,
            host_uuid,
            true,
            1_700_000_100,
            1_700_000_001,
            &target,
            None,
        )
        .await
        .unwrap_err();
        assert!(format!("{err:#}").contains("replay/downgrade"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn tampered_manifest_over_http_is_rejected() {
        let artifact = UpdateArtifact {
            os: "linux".to_string(),
            arch: "amd64".to_string(),
            filename: "janus-agent-linux-amd64".to_string(),
            sha256: hex::encode(Sha256::digest(b"payload")),
            size: b"payload".len() as u64,
            url: "/api/agent/upgrade/artifact/linux/amd64".to_string(),
        };
        let manifest = serde_json::json!({
            "server_version": "0.15.0",
            "agent_protocol_version": "1",
            "recommended_version": "0.15.0",
            "signed_at_unix": 1_700_000_000i64,
            "artifacts": [artifact],
        });
        let manifest_json = serde_json::to_string(&manifest).unwrap();
        // Manifest signed by a different key (not the agent's command key).
        let signature = sign("ffffffffffffffffffffffffffffffff", &manifest_json);
        let (base, _) = spawn_update_server(manifest_json, signature, b"payload".to_vec()).await;
        let cfg = test_cfg(&base);
        let dir = tempfile_dir("update-tamper");
        let target = dir.join("janus-agent");
        let err = check_and_install_update(&cfg, "host-1", true, 1_700_000_100, 0, &target, None)
            .await
            .expect_err("wrong signing key must fail");
        assert!(format!("{err:#}").contains("signature"));
        assert!(!target.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
