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
//!   * `{"cmd": "quit"}` — close the connection.
//!
//! v0.7 scope: read-only commands (list, providers, profiles, smart, selftest,
//! version). The `wipe` command is scheduled for a future release (it requires the scheduler
//! to be wired in, which is a larger integration task).

use std::os::unix::net::{UnixListener, UnixStream};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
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
#[derive(Debug, Clone, Deserialize)]
pub struct Request {
    pub cmd: String,
    #[serde(default)]
    pub device: Option<String>,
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
    // Remove any stale socket file.
    let _ = std::fs::remove_file(socket_path);
    let listener = UnixListener::bind(socket_path)
        .map_err(|e| ApiError::Bind(format!("bind {}: {}", socket_path.display(), e)))?;
    log::info!("JSON API listening on {}", socket_path.display());
    eprintln!("scuttle: JSON API listening on {}", socket_path.display());

    for stream in listener.incoming() {
        let stream = stream?;
        handle_client(stream);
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
        "quit" => Response::ok("quit", serde_json::json!({"bye": true})),
        other => Response::err("unknown", format!("unknown command: {}", other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handle_list_returns_devices() {
        let req = Request { cmd: "list".into(), device: None };
        let resp = handle_request(&req);
        assert!(resp.ok);
        assert!(resp.data.is_some());
    }

    #[test]
    fn handle_providers_returns_prngs_and_hashes() {
        let req = Request { cmd: "providers".into(), device: None };
        let resp = handle_request(&req);
        assert!(resp.ok);
        let data = resp.data.unwrap();
        assert!(data["prngs"].is_array());
        assert!(data["hashes"].is_array());
    }

    #[test]
    fn handle_profiles_returns_three_lists() {
        let req = Request { cmd: "profiles".into(), device: None };
        let resp = handle_request(&req);
        assert!(resp.ok);
        let data = resp.data.unwrap();
        assert!(data["all"].is_array());
        assert!(data["legacy"].is_array());
        assert!(data["modern"].is_array());
    }

    #[test]
    fn handle_selftest_passes() {
        let req = Request { cmd: "selftest".into(), device: None };
        let resp = handle_request(&req);
        assert!(resp.ok);
        assert!(resp.data.unwrap()["all_passed"].as_bool().unwrap_or(false));
    }

    #[test]
    fn handle_version_returns_version() {
        let req = Request { cmd: "version".into(), device: None };
        let resp = handle_request(&req);
        assert!(resp.ok);
        assert_eq!(resp.data.unwrap()["version"], env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn handle_unknown_returns_error() {
        let req = Request { cmd: "nonexistent".into(), device: None };
        let resp = handle_request(&req);
        assert!(!resp.ok);
        assert!(resp.error.is_some());
    }

    #[test]
    fn handle_smart_without_device_returns_error() {
        let req = Request { cmd: "smart".into(), device: None };
        let resp = handle_request(&req);
        assert!(!resp.ok);
    }

    #[test]
    fn handle_quit_returns_ok() {
        let req = Request { cmd: "quit".into(), device: None };
        let resp = handle_request(&req);
        assert!(resp.ok);
    }
}
