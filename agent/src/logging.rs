//! Minimal structured JSON logger for the agent (no extra runtime dependency).
//!
//! Controlled by `RUST_LOG` (`error|warn|info|debug|trace`, default `info`).
//! Each operational log line is one JSON object on stderr:
//! {"timestamp_unix":...,"level":"info","service":"janus-agent","message":"..."}

use serde_json::json;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const ERROR: u8 = 1;
const WARN: u8 = 2;
const INFO: u8 = 3;
const DEBUG: u8 = 4;
const TRACE: u8 = 5;

static LEVEL: AtomicU8 = AtomicU8::new(INFO);

pub fn init() {
    let raw = std::env::var("RUST_LOG")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let level = if raw.contains("trace") {
        TRACE
    } else if raw.contains("debug") {
        DEBUG
    } else if raw.contains("warn") {
        WARN
    } else if raw.contains("error") {
        ERROR
    } else {
        INFO
    };
    LEVEL.store(level, Ordering::Relaxed);
}

fn emit(level: u8, name: &str, message: &str) {
    if level > LEVEL.load(Ordering::Relaxed) {
        return;
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let line = json!({
        "timestamp_unix": ts,
        "level": name,
        "service": "janus-agent",
        "version": crate::version::full(),
        "message": message,
    });
    eprintln!("{line}");
}

#[allow(dead_code)]
pub fn error(message: impl AsRef<str>) {
    emit(ERROR, "error", message.as_ref());
}

pub fn warn(message: impl AsRef<str>) {
    emit(WARN, "warn", message.as_ref());
}

pub fn info(message: impl AsRef<str>) {
    emit(INFO, "info", message.as_ref());
}

#[allow(dead_code)]
pub fn debug(message: impl AsRef<str>) {
    emit(DEBUG, "debug", message.as_ref());
}
