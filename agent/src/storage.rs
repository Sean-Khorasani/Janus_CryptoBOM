use crate::proto::CbomTelemetryPayload;
use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use rusqlite::{params, Connection};
use std::path::Path;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct OfflineStore {
    conn: Arc<Mutex<Connection>>,
}

impl OfflineStore {
    pub fn open(path: &str) -> Result<Self> {
        if let Some(parent) = Path::new(path)
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create sqlite cache directory {}", parent.display()))?;
        }
        let conn = Connection::open(path).with_context(|| format!("open sqlite cache {path}"))?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn ensure_schema(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute_batch(
            r#"
CREATE TABLE IF NOT EXISTS telemetry_queue (
  telemetry_id TEXT PRIMARY KEY,
  payload_json TEXT NOT NULL,
  created_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_type TEXT NOT NULL,
  detail TEXT NOT NULL,
  created_at_unix INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS scan_stats (
  stat_key TEXT PRIMARY KEY,
  stat_value INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS scan_state (
  file_path TEXT PRIMARY KEY,
  content_sha256 TEXT NOT NULL,
  last_scanned_unix INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS executed_commands (
  command_id TEXT PRIMARY KEY,
  outcome TEXT NOT NULL,
  executed_at_unix INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS agent_meta (
  meta_key TEXT PRIMARY KEY,
  meta_value TEXT NOT NULL
);
"#,
        )?;
        Ok(())
    }

    pub fn perform_maintenance(&self) -> Result<()> {
        {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            let mut stmt = conn.prepare("PRAGMA integrity_check")?;
            let mut rows = stmt.query([])?;
            if let Some(row) = rows.next()? {
                let res: String = row.get(0)?;
                if res != "ok" {
                    anyhow::bail!("sqlite integrity check failed: {}", res);
                }
            }
        }

        // Only VACUUM periodically (every 24 hours) to avoid expensive runs on every scan
        let last_vacuum = self.get_stat("last_vacuum_unix").unwrap_or(0);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as usize;
        let vacuum_interval: usize = 86400; // 24 hours
        if last_vacuum == 0 || now.saturating_sub(last_vacuum) > vacuum_interval {
            self.conn
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .execute("VACUUM", [])?;
            self.set_stat("last_vacuum_unix", now)?;
        }
        Ok(())
    }

    /// Check if a file's content hash has changed since last scan. Returns true if the file
    /// should be re-scanned (new file, changed content, or no previous scan record).
    #[allow(dead_code)]
    pub fn file_changed(&self, file_path: &str, content_hash: &str) -> bool {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt =
            match conn.prepare("SELECT content_sha256 FROM scan_state WHERE file_path = ?1") {
                Ok(s) => s,
                Err(_) => return true, // table may not exist yet
            };
        match stmt.query_row([file_path], |row| {
            let prev: String = row.get(0)?;
            Ok(prev)
        }) {
            Ok(prev_hash) => prev_hash != content_hash,
            Err(_) => true, // new file or error -> scan it
        }
    }

    /// OPS-007: returns true when the file can be skipped — its content hash matches the
    /// cached scan_state entry AND that entry was recorded within `max_age_secs`. A cache
    /// miss, hash mismatch, or stale entry returns false (the file must be re-scanned).
    pub fn unchanged_and_fresh(
        &self,
        file_path: &str,
        content_hash: &str,
        max_age_secs: i64,
    ) -> bool {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let mut stmt = match conn.prepare(
            "SELECT content_sha256, last_scanned_unix FROM scan_state WHERE file_path = ?1",
        ) {
            Ok(s) => s,
            Err(_) => return false,
        };
        match stmt.query_row([file_path], |row| {
            let prev: String = row.get(0)?;
            let scanned_at: i64 = row.get(1)?;
            Ok((prev, scanned_at))
        }) {
            Ok((prev_hash, scanned_at)) => {
                prev_hash == content_hash && (now - scanned_at) < max_age_secs
            }
            Err(_) => false,
        }
    }

    /// Update the scan state for a file after scanning.
    #[allow(dead_code)]
    pub fn upsert_scan_state(&self, file_path: &str, content_hash: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        conn.execute(
            "INSERT OR REPLACE INTO scan_state (file_path, content_sha256, last_scanned_unix) VALUES (?1, ?2, ?3)",
            params![file_path, content_hash, now],
        )?;
        Ok(())
    }

    /// Purge stale scan state entries for files that no longer exist.
    #[allow(dead_code)]
    pub fn purge_stale_scan_state(&self, current_paths: &[String]) -> Result<usize> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut deleted = 0;
        let mut stmt = conn.prepare("SELECT file_path FROM scan_state")?;
        let rows = stmt.query_map([], |row| {
            let p: String = row.get(0)?;
            Ok(p)
        })?;
        for path in rows.flatten() {
            if !current_paths.iter().any(|p| p == &path) {
                conn.execute("DELETE FROM scan_state WHERE file_path = ?1", params![path])?;
                deleted += 1;
            }
        }
        Ok(deleted)
    }

    pub fn get_stat(&self, key: &str) -> Result<usize> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT stat_value FROM scan_stats WHERE stat_key = ?1")?;
        let mut rows = stmt.query([key])?;
        if let Some(row) = rows.next()? {
            let val: i64 = row.get(0)?;
            Ok(val as usize)
        } else {
            Ok(0)
        }
    }

    pub fn set_stat(&self, key: &str, val: usize) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT OR REPLACE INTO scan_stats (stat_key, stat_value) VALUES (?1, ?2)",
            params![key, val as i64],
        )?;
        Ok(())
    }

    pub fn get_meta(&self, key: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT meta_value FROM agent_meta WHERE meta_key = ?1")?;
        let mut rows = stmt.query([key])?;
        if let Some(row) = rows.next()? {
            return Ok(Some(row.get(0)?));
        }
        Ok(None)
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT OR REPLACE INTO agent_meta (meta_key, meta_value) VALUES (?1, ?2)",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn delete_meta(&self, key: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute("DELETE FROM agent_meta WHERE meta_key = ?1", params![key])?;
        Ok(())
    }

    pub fn enqueue_payload(&self, payload: &CbomTelemetryPayload) -> Result<()> {
        let json = serde_json::to_string(payload)?;
        let protected = protect(json.as_bytes()).context("protect telemetry payload")?;
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT OR REPLACE INTO telemetry_queue (telemetry_id, payload_json, created_at_unix) VALUES (?1, ?2, ?3)",
            params![payload.telemetry_id, protected, now()],
        )?;
        Ok(())
    }

    pub fn pending_payloads(&self, limit: usize) -> Result<Vec<CbomTelemetryPayload>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT payload_json FROM telemetry_queue ORDER BY created_at_unix ASC LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit as i64], |row| {
            let raw: String = row.get(0)?;
            Ok(raw)
        })?;

        let mut out = Vec::new();
        for row in rows {
            let raw = row?;
            let json = unprotect(&raw).context("unprotect telemetry payload")?;
            out.push(serde_json::from_slice(&json)?);
        }
        Ok(out)
    }

    pub fn delete_payload(&self, telemetry_id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "DELETE FROM telemetry_queue WHERE telemetry_id = ?1",
            params![telemetry_id],
        )?;
        Ok(())
    }

    pub fn audit(&self, event_type: &str, detail: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO sync_audit (event_type, detail, created_at_unix) VALUES (?1, ?2, ?3)",
            params![event_type, detail, now()],
        )?;
        Ok(())
    }

    /// Returns true when this command id was already processed by a prior delivery.
    pub fn command_already_executed(&self, command_id: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let exists: i64 = conn.query_row(
            "SELECT COUNT(*) FROM executed_commands WHERE command_id = ?1",
            params![command_id],
            |row| row.get(0),
        )?;
        Ok(exists > 0)
    }

    /// Records a processed command id so replayed deliveries are rejected.
    pub fn mark_command_executed(&self, command_id: &str, outcome: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO executed_commands (command_id, outcome, executed_at_unix) VALUES (?1, ?2, ?3)
             ON CONFLICT(command_id) DO UPDATE SET outcome = excluded.outcome, executed_at_unix = excluded.executed_at_unix",
            params![command_id, outcome, now()],
        )?;
        Ok(())
    }
}

#[cfg(target_os = "windows")]
pub fn protect(data: &[u8]) -> Result<String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let mut input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    let ok = unsafe {
        CryptProtectData(
            &mut input,
            null(),
            null(),
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        anyhow::bail!("CryptProtectData failed");
    }
    let protected =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe {
        LocalFree(output.pbData as _);
    }
    Ok(format!("dpapi:{}", STANDARD.encode(protected)))
}

#[cfg(target_os = "windows")]
pub fn unprotect(raw: &str) -> Result<Vec<u8>> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let Some(encoded) = raw.strip_prefix("dpapi:") else {
        // Refuse to treat an unprefixed value as plaintext: stripping the prefix
        // would otherwise silently downgrade DPAPI-protected storage to plaintext
        // for a tampered DB (SEC). protect() always writes the dpapi: prefix.
        anyhow::bail!("cache value missing dpapi: prefix; refusing plaintext downgrade");
    };
    let mut protected = STANDARD.decode(encoded)?;
    let mut input = CRYPT_INTEGER_BLOB {
        cbData: protected.len() as u32,
        pbData: protected.as_mut_ptr(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &mut input,
            null_mut(),
            null(),
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        anyhow::bail!("CryptUnprotectData failed");
    }
    let plain =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe {
        LocalFree(output.pbData as _);
    }
    Ok(plain)
}

#[cfg(not(target_os = "windows"))]
pub fn protect(data: &[u8]) -> Result<String> {
    use ring::{
        aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
        rand::{SecureRandom, SystemRandom},
    };

    let key = linux_cache_key()?;
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &key)
            .map_err(|_| anyhow::anyhow!("create cache AEAD key"))?,
    );
    let mut nonce = [0_u8; 12];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| anyhow::anyhow!("generate cache AEAD nonce"))?;
    let mut protected = data.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::empty(),
        &mut protected,
    )
    .map_err(|_| anyhow::anyhow!("encrypt cache payload"))?;

    let mut encoded = Vec::with_capacity(nonce.len() + protected.len());
    encoded.extend_from_slice(&nonce);
    encoded.extend_from_slice(&protected);
    Ok(format!("aead-v1:{}", STANDARD.encode(encoded)))
}

#[cfg(not(target_os = "windows"))]
fn linux_cache_key() -> Result<[u8; 32]> {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(b"janus-cryptobom-cache-aead-v1");
    if let Some(path) = std::env::var_os("JANUS_CACHE_KEY_FILE") {
        let material = std::fs::read(&path)
            .with_context(|| format!("read JANUS_CACHE_KEY_FILE {}", Path::new(&path).display()))?;
        if material.len() < 32 {
            anyhow::bail!("JANUS_CACHE_KEY_FILE must contain at least 32 bytes");
        }
        hasher.update(b"file:");
        hasher.update(material);
    } else {
        hasher.update(b"legacy-machine-identity:");
        hasher.update(get_machine_identity().as_bytes());
    }
    Ok(hasher.finalize().into())
}

#[cfg(not(target_os = "windows"))]
fn get_machine_identity() -> String {
    if let Ok(id) = std::fs::read_to_string("/etc/machine-id") {
        return id.trim().to_string();
    }
    if let Ok(id) = std::fs::read_to_string("/var/lib/dbus/machine-id") {
        return id.trim().to_string();
    }
    hostname::get()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string()
}

#[cfg(not(target_os = "windows"))]
pub fn unprotect(raw: &str) -> Result<Vec<u8>> {
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
    use sha2::{Digest, Sha256};

    if let Some(encoded) = raw.strip_prefix("aead-v1:") {
        let mut protected = STANDARD.decode(encoded)?;
        if protected.len() < 12 + AES_256_GCM.tag_len() {
            anyhow::bail!("encrypted payload too short");
        }
        let nonce: [u8; 12] = protected[..12].try_into().expect("nonce length checked");
        protected.drain(..12);
        let key = linux_cache_key()?;
        let key = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &key)
                .map_err(|_| anyhow::anyhow!("create cache AEAD key"))?,
        );
        let plaintext = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::empty(),
                &mut protected,
            )
            .map_err(|_| anyhow::anyhow!("cache payload authentication failed"))?;
        return Ok(plaintext.to_vec());
    }

    // Legacy unauthenticated format retained only for upgrade compatibility.
    if let Some(encoded) = raw.strip_prefix("aes256ctr:") {
        let encrypted = STANDARD.decode(encoded)?;
        if encrypted.len() < 8 {
            anyhow::bail!("encrypted payload too short");
        }

        let machine_id = get_machine_identity();
        let pepper = b"janus-cryptobom-storage-v1";

        let mut hasher = Sha256::new();
        hasher.update(machine_id.as_bytes());
        hasher.update(pepper);
        let key = hasher.finalize();

        let counter_bytes: [u8; 8] = encrypted[..8].try_into().unwrap();
        let counter = u64::from_le_bytes(counter_bytes);
        let ciphertext = &encrypted[8..];

        let mut plaintext = Vec::with_capacity(ciphertext.len());
        for (i, chunk) in ciphertext.chunks(32).enumerate() {
            let mut block_hasher = Sha256::new();
            block_hasher.update(key);
            block_hasher.update((i as u64).to_le_bytes());
            block_hasher.update(counter.to_le_bytes());
            let keystream = block_hasher.finalize();
            for (b, k) in chunk.iter().zip(keystream.iter()) {
                plaintext.push(b ^ k);
            }
        }
        return Ok(plaintext);
    }

    // Legacy plaintext fallback — explicit opt-in prefix retained for upgrade
    // compatibility with caches written before authenticated encryption.
    if let Some(encoded) = raw.strip_prefix("plain:") {
        return Ok(STANDARD.decode(encoded)?);
    }
    // No recognized prefix: refuse rather than silently returning the raw bytes
    // as plaintext, which would let a tampered DB downgrade authenticated
    // storage by stripping the aead-v1: prefix (SEC).
    anyhow::bail!("cache value has no recognized encryption prefix; refusing plaintext downgrade")
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

#[cfg(test)]
mod tests {
    use super::OfflineStore;
    // protect/unprotect are only exercised by the non-Windows round-trip test.
    #[cfg(not(target_os = "windows"))]
    use super::{protect, unprotect};

    #[test]
    fn executed_command_ledger_rejects_replays() {
        let path = std::env::temp_dir().join(format!(
            "janus-storage-ledger-{}-{}.db",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let store = OfflineStore::open(path.to_str().expect("temporary path is UTF-8"))
            .expect("open temporary store");
        store.ensure_schema().expect("ensure schema");
        assert!(!store.command_already_executed("cmd-1").unwrap());
        store.mark_command_executed("cmd-1", "succeeded").unwrap();
        assert!(store.command_already_executed("cmd-1").unwrap());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn maintenance_completes_and_records_vacuum() {
        let path = std::env::temp_dir().join(format!(
            "janus-storage-maintenance-{}-{}.db",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let store = OfflineStore::open(path.to_str().expect("temporary path is UTF-8"))
            .expect("open temporary store");
        store.ensure_schema().expect("create schema");

        store.perform_maintenance().expect("perform maintenance");

        assert!(store.get_stat("last_vacuum_unix").unwrap_or(0) > 0);
        drop(store);
        std::fs::remove_file(path).expect("remove temporary store");
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn cache_protection_round_trips_and_rejects_tampering() {
        let protected = protect(b"sensitive telemetry").expect("protect payload");
        assert!(protected.starts_with("aead-v1:"));
        assert_eq!(
            unprotect(&protected).expect("unprotect payload"),
            b"sensitive telemetry"
        );

        let mut tampered = protected.into_bytes();
        let last = tampered.last_mut().expect("protected payload is non-empty");
        *last = if *last == b'A' { b'B' } else { b'A' };
        assert!(unprotect(std::str::from_utf8(&tampered).unwrap()).is_err());
    }
}
