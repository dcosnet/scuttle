//! Layer 13 - JSON API over Unix-domain socket.
//!
//! Per `docs/MANIFEST.md` §5 Layer 13, the JSON API exposes scuttle's
//! operations over a Unix-domain socket for programmatic control. The
//! protocol is line-delimited JSON: each request is one JSON object on one
//! line, each response is one JSON object on one line.
//!
//! Supported requests:
//!   * `{"cmd": "list"}` — list block devices.
//!   * `{"cmd": "providers"}` — list PRNGs and hashes.
//!   * `{"cmd": "profiles"}` — list profiles.
//!   * `{"cmd": "smart", "device": "/dev/sda"}` — read SMART data.
//!   * `{"cmd": "selftest"}` — run startup KAT self-tests.
//!   * `{"cmd": "version"}` — get version info.
//!   * `{"cmd": "wipe", "device": "/dev/sdX", "method": "dodshort",
//!      "confirm": "/dev/sdX", ...}` — start a wipe in the background.
//!      Optional: `prng`, `hash` (sha-256|sha-512|blake3), `verify`
//!      (none|final|every|spot|entire|statistical), `rounds`, `noblank`,
//!      `certificate` (none|json|pdf|both), `out_dir`, `force`.
//!      `confirm` must repeat the device path for a block device (the API's
//!      `--i-know-this-destroys-data`); mounted devices need `force: true`.
//!   * `{"cmd": "status"}` — progress of the current/last wipe, with the
//!     audit record once it has finished.
//!   * `{"cmd": "cancel"}` — stop the running wipe at the next block; its
//!     audit record then has result "aborted".
//!   * `{"cmd": "quit"}` — close the connection.
//!
//! One wipe runs at a time. The socket is created with mode 0600, so only
//! its owner can connect.

use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ApiError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("bind error: {0}")]
    Bind(String),
}

/// A JSON API request.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Request {
    pub cmd: String,
    #[serde(default)]
    pub device: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub prng: Option<String>,
    #[serde(default)]
    pub hash: Option<String>,
    #[serde(default)]
    pub verify: Option<String>,
    #[serde(default)]
    pub rounds: Option<u32>,
    #[serde(default)]
    pub noblank: Option<bool>,
    #[serde(default)]
    pub certificate: Option<String>,
    #[serde(default)]
    pub out_dir: Option<String>,
    /// Must equal `device` to wipe a block device.
    #[serde(default)]
    pub confirm: Option<String>,
    /// Allow a mounted device.
    #[serde(default)]
    pub force: Option<bool>,
}

/// State of the background wipe.
#[derive(Default)]
struct JobState {
    running: bool,
    device: String,
    method: String,
    pass_index: usize,
    pass_total: usize,
    phase: &'static str,
    bytes_done: u64,
    bytes_total: u64,
    result: Option<serde_json::Value>,
    certificates: Vec<String>,
    error: Option<String>,
    cancel: Option<Arc<AtomicBool>>,
}

fn job() -> &'static Mutex<JobState> {
    static JOB: OnceLock<Mutex<JobState>> = OnceLock::new();
    JOB.get_or_init(|| Mutex::new(JobState::default()))
}

/// A JSON API response.
#[derive(Debug, Clone, Serialize)]
pub struct Response {
    pub ok: bool,
    pub cmd: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Response {
    pub fn ok(cmd: &str, data: serde_json::Value) -> Self {
        Self { ok: true, cmd: cmd.into(), data: Some(data), error: None }
    }
    pub fn err(cmd: &str, error: impl Into<String>) -> Self {
        Self { ok: false, cmd: cmd.into(), data: None, error: Some(error.into()) }
    }
}

/// Start the JSON API server on a Unix-domain socket.
pub fn serve(socket_path: &Path) -> Result<(), ApiError> {
    // Remove a stale socket left by an earlier run, but never any other file.
    if let Ok(meta) = std::fs::symlink_metadata(socket_path) {
        if !meta.file_type().is_socket() {
            return Err(ApiError::Bind(format!(
                "{} exists and is not a socket; refusing to replace it", socket_path.display())));
        }
        std::fs::remove_file(socket_path)?;
    }
    // Create the socket owner-only: umask before bind, chmod after.
    // SAFETY: umask only changes this process's file-creation mask.
    let old = unsafe { libc::umask(0o177) };
    let bound = UnixListener::bind(socket_path);
    unsafe { libc::umask(old) };
    let listener = bound
        .map_err(|e| ApiError::Bind(format!("bind {}: {}", socket_path.display(), e)))?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    log::info!("JSON API listening on {}", socket_path.display());
    eprintln!("scuttle: JSON API listening on {}", socket_path.display());

    for stream in listener.incoming() {
        let stream = stream?;
        // One thread per client, so `status` and `cancel` work while
        // another client waits on a wipe.
        std::thread::spawn(move || handle_client(stream));
    }
    Ok(())
}

fn handle_client(stream: UnixStream) {
    let reader = BufReader::new(&stream);
    let mut writer = &stream;
    for line in reader.lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        let req: Request = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                let resp = Response::err("parse", e.to_string());
                writeln!(writer, "{}", serde_json::to_string(&resp).unwrap()).ok();
                continue;
            }
        };
        let resp = handle_request(&req);
        let resp_json = serde_json::to_string(&resp).unwrap();
        if writeln!(writer, "{}", resp_json).is_err() { break; }
        if req.cmd == "quit" { break; }
    }
}

fn handle_request(req: &Request) -> Response {
    match req.cmd.as_str() {
        "list" => {
            let devs = scuttle_devices::enumerate().unwrap_or_default();
            let devices: Vec<serde_json::Value> = devs.iter().map(|d| serde_json::json!({
                "path": d.path, "bus": d.bus.as_str(),
                "model": d.model, "serial": d.serial,
                "size_bytes": d.size_bytes,
                "rotational": d.rotational, "removable": d.removable,
            })).collect();
            Response::ok("list", serde_json::json!({"devices": devices}))
        }
        "providers" => {
            let pr = scuttle_prng::PrngRegistry::default();
            let hr = scuttle_hash::HashRegistry::default();
            Response::ok("providers", serde_json::json!({
                "prngs": pr.list(),
                "hashes": hr.list(),
            }))
        }
        "profiles" => {
            Response::ok("profiles", serde_json::json!({
                "all": scuttle_profiles::list(),
                "legacy": scuttle_profiles::list_legacy(),
                "modern": scuttle_profiles::list_modern(),
            }))
        }
        "smart" => {
            let dev = match &req.device {
                Some(d) => d,
                None => return Response::err("smart", "missing 'device' field"),
            };
            match scuttle_smart::SmartData::read(Path::new(dev)) {
                Ok(data) => Response::ok("smart", serde_json::to_value(&data).unwrap_or_default()),
                Err(e) => Response::err("smart", e.to_string()),
            }
        }
        "selftest" => {
            let result = scuttle_security::run_startup_selftests();
            Response::ok("selftest", serde_json::json!({
                "all_passed": result.all_passed,
                "prngs_tested": result.prngs_tested,
                "hashes_tested": result.hashes_tested,
                "duration_sec": result.duration_sec,
                "failures": result.failures,
            }))
        }
        "version" => {
            Response::ok("version", serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "name": "scuttle",
                "license": "GPL-2.0-or-later",
            }))
        }
        "wipe" => start_wipe(req),
        "status" => status(),
        "cancel" => {
            let st = job().lock().unwrap();
            match (&st.cancel, st.running) {
                (Some(c), true) => {
                    c.store(true, Ordering::Relaxed);
                    Response::ok("cancel", serde_json::json!({"cancelling": st.device}))
                }
                _ => Response::err("cancel", "no wipe is running"),
            }
        }
        "quit" => Response::ok("quit", serde_json::json!({"bye": true})),
        other => Response::err("unknown", format!("unknown command: {}", other)),
    }
}

fn status() -> Response {
    let st = job().lock().unwrap();
    Response::ok("status", serde_json::json!({
        "running": st.running,
        "device": st.device,
        "method": st.method,
        "pass_index": st.pass_index,
        "pass_total": st.pass_total,
        "phase": st.phase,
        "bytes_done": st.bytes_done,
        "bytes_total": st.bytes_total,
        "result": st.result,
        "certificates": st.certificates,
        "error": st.error,
    }))
}

fn parse_verify(s: &str) -> Option<scuttle_verify::VerifyLevel> {
    use scuttle_verify::VerifyLevel as V;
    Some(match s.to_ascii_lowercase().as_str() {
        "none" | "off" => V::None,
        "final" | "last" => V::FinalPass,
        "every" | "all" => V::EveryPass,
        "spot" => V::Spot5Pct,
        "entire" => V::EntireDevice,
        "statistical" | "full" => V::FullStatistical,
        _ => return None,
    })
}

fn hash_by_name(s: &str) -> Option<Box<dyn scuttle_hash::HashProvider>> {
    Some(match s.to_ascii_lowercase().as_str() {
        "sha-256" | "sha256" => Box::new(scuttle_hash::Sha256),
        "sha-512" | "sha512" => Box::new(scuttle_hash::Sha512),
        "blake2b" | "blake2b-512" => Box::new(scuttle_hash::Blake2b),
        "blake3" | "blake3-256" => Box::new(scuttle_hash::Blake3),
        _ => return None,
    })
}

/// Validate a wipe request and start it on a background thread.
fn start_wipe(req: &Request) -> Response {
    let Some(device) = req.device.clone() else {
        return Response::err("wipe", "missing 'device' field");
    };
    let path = PathBuf::from(&device);
    if !path.exists() {
        return Response::err("wipe", format!("device does not exist: {device}"));
    }
    if scuttle_devices::is_block_device(&path) {
        if req.confirm.as_deref() != Some(device.as_str()) {
            return Response::err("wipe", "refusing: set \"confirm\" to the device path to wipe a block device");
        }
        let name = path.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        if let (false, Some((src, dst))) = (req.force.unwrap_or(false), scuttle_devices::in_use(&name)) {
            return Response::err("wipe", format!("{device} is in use: {src} on {dst} (set \"force\": true)"));
        }
    }
    let prng = match req.prng.as_deref() {
        Some(n) => match scuttle_prng::arc_by_name(n) {
            Some(p) => p,
            None => return Response::err("wipe", format!("unknown PRNG '{n}'")),
        },
        None => scuttle_prng::default_provider(),
    };
    let method_name = req.method.clone().unwrap_or_else(|| "random".into());
    let Some(method) = scuttle_methods::by_name(&method_name, prng) else {
        return Response::err("wipe", format!("unknown method '{method_name}'"));
    };
    let hash_name = req.hash.clone().unwrap_or_else(|| "sha-256".into());
    let Some(hash) = hash_by_name(&hash_name) else {
        return Response::err("wipe", format!("unknown hash '{hash_name}'"));
    };
    let Some(verify) = parse_verify(req.verify.as_deref().unwrap_or("final")) else {
        return Response::err("wipe", "unknown verify level");
    };
    let cert = req.certificate.clone().unwrap_or_else(|| "json".into());
    if !matches!(cert.as_str(), "none" | "json" | "pdf" | "both") {
        return Response::err("wipe", "certificate must be none, json, pdf or both");
    }
    let dev = match scuttle_devices::describe(&path) {
        Ok(d) => d,
        Err(e) => return Response::err("wipe", e.to_string()),
    };
    let media = match scuttle_media::classify(&dev) {
        Ok(m) => m,
        Err(e) => return Response::err("wipe", e.to_string()),
    };

    let cancel = Arc::new(AtomicBool::new(false));
    {
        let mut st = job().lock().unwrap();
        if st.running {
            return Response::err("wipe", format!("a wipe of {} is already running", st.device));
        }
        *st = JobState {
            running: true,
            device: device.clone(),
            method: method.label.to_string(),
            phase: "write",
            bytes_total: dev.size_bytes,
            cancel: Some(cancel.clone()),
            ..Default::default()
        };
    }

    let opts = scuttle_core::JobOptions {
        verify,
        rounds: req.rounds.unwrap_or(1).max(1),
        noblank: req.noblank.unwrap_or(false),
        cancel: Some(cancel),
        on_progress: Some(Arc::new(|p: &scuttle_core::Progress| {
            let mut st = job().lock().unwrap();
            st.pass_index = p.pass_index;
            st.pass_total = p.pass_total;
            st.phase = p.phase.as_str();
            st.bytes_done = p.bytes_done;
            st.bytes_total = p.bytes_total;
        })),
        ..Default::default()
    };
    let out_dir = PathBuf::from(req.out_dir.clone().unwrap_or_else(|| ".".into()));
    std::thread::spawn(move || {
        let reg = scuttle_prng::PrngRegistry::default();
        let outcome = scuttle_core::run(&path, &dev, &media, &method, hash.as_ref(), &reg, &opts);
        let mut certs = Vec::new();
        let mut error = None;
        let mut result = None;
        match outcome {
            Ok(o) => {
                result = serde_json::to_value(&o.audit).ok();
                let base = path.file_name().map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| "device".into());
                let slug = o.audit.method_label.to_lowercase().replace([' ', '/'], "-");
                let stem = out_dir.join(format!("{base}.{slug}"));
                if let Err(e) = write_certs(&o.audit, &stem, &cert, &mut certs) {
                    error = Some(format!("writing certificate: {e}"));
                }
            }
            Err(e) => error = Some(e.to_string()),
        }
        let mut st = job().lock().unwrap();
        st.running = false;
        st.result = result;
        st.certificates = certs;
        st.error = error;
        st.cancel = None;
    });
    Response::ok("wipe", serde_json::json!({"started": device}))
}

fn write_certs(
    audit: &scuttle_audit::AuditRecord,
    stem: &Path,
    cert: &str,
    out: &mut Vec<String>,
) -> Result<(), String> {
    if matches!(cert, "json" | "both") {
        let p = format!("{}.json", stem.display());
        let json = audit.to_sorted_json().map_err(|e| e.to_string())?;
        std::fs::write(&p, json).map_err(|e| e.to_string())?;
        out.push(p);
    }
    if matches!(cert, "pdf" | "both") {
        let p = format!("{}.pdf", stem.display());
        scuttle_pdf::render_to_file(audit, Path::new(&p)).map_err(|e| e.to_string())?;
        out.push(p);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handle_list_returns_devices() {
        let req = Request { cmd: "list".into(), ..Default::default() };
        let resp = handle_request(&req);
        assert!(resp.ok);
        assert!(resp.data.is_some());
    }

    #[test]
    fn handle_providers_returns_prngs_and_hashes() {
        let req = Request { cmd: "providers".into(), ..Default::default() };
        let resp = handle_request(&req);
        assert!(resp.ok);
        let data = resp.data.unwrap();
        assert!(data["prngs"].is_array());
        assert!(data["hashes"].is_array());
    }

    #[test]
    fn handle_profiles_returns_three_lists() {
        let req = Request { cmd: "profiles".into(), ..Default::default() };
        let resp = handle_request(&req);
        assert!(resp.ok);
        let data = resp.data.unwrap();
        assert!(data["all"].is_array());
        assert!(data["legacy"].is_array());
        assert!(data["modern"].is_array());
    }

    #[test]
    fn handle_selftest_passes() {
        let req = Request { cmd: "selftest".into(), ..Default::default() };
        let resp = handle_request(&req);
        assert!(resp.ok);
        assert!(resp.data.unwrap()["all_passed"].as_bool().unwrap_or(false));
    }

    #[test]
    fn handle_version_returns_version() {
        let req = Request { cmd: "version".into(), ..Default::default() };
        let resp = handle_request(&req);
        assert!(resp.ok);
        assert_eq!(resp.data.unwrap()["version"], env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn handle_unknown_returns_error() {
        let req = Request { cmd: "nonexistent".into(), ..Default::default() };
        let resp = handle_request(&req);
        assert!(!resp.ok);
        assert!(resp.error.is_some());
    }

    #[test]
    fn handle_smart_without_device_returns_error() {
        let req = Request { cmd: "smart".into(), ..Default::default() };
        let resp = handle_request(&req);
        assert!(!resp.ok);
    }

    #[test]
    fn handle_quit_returns_ok() {
        let req = Request { cmd: "quit".into(), ..Default::default() };
        let resp = handle_request(&req);
        assert!(resp.ok);
    }

    #[test]
    fn wipe_status_and_cancel_round_trip() {
        let dir = std::env::temp_dir().join(format!("scuttle-api-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let img = dir.join("img.bin");
        std::fs::write(&img, vec![0xAAu8; 256 * 1024]).unwrap();
        let req = Request {
            cmd: "wipe".into(),
            device: Some(img.display().to_string()),
            method: Some("zero".into()),
            out_dir: Some(dir.display().to_string()),
            ..Default::default()
        };
        let resp = handle_request(&req);
        assert!(resp.ok, "{:?}", resp.error);
        let mut finished = None;
        for _ in 0..200 {
            let s = handle_request(&Request { cmd: "status".into(), ..Default::default() });
            let d = s.data.unwrap();
            if !d["running"].as_bool().unwrap() {
                finished = Some(d);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let d = finished.expect("wipe did not finish");
        assert_eq!(d["result"]["result"], "success");
        assert_eq!(d["certificates"].as_array().unwrap().len(), 1);
        assert!(std::fs::read(&img).unwrap().iter().all(|&b| b == 0));
        let c = handle_request(&Request { cmd: "cancel".into(), ..Default::default() });
        assert!(!c.ok, "cancel with no running wipe is an error");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn wipe_rejects_missing_device_and_bad_method() {
        let r = handle_request(&Request { cmd: "wipe".into(), ..Default::default() });
        assert!(!r.ok);
        let r = handle_request(&Request {
            cmd: "wipe".into(), device: Some("/".into()), method: Some("nope".into()),
            ..Default::default()
        });
        assert!(!r.ok);
    }
}
