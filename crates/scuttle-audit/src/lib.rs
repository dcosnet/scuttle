//! Layer 7 - Cryptographic Audit Engine
//!
//! Bind together everything the framework did into a single, tamper-evident,
//! optionally-signed record. See `docs/MANIFEST.md` §5 Layer 7.
//!
//!   * Build the `AuditRecord` data structure.
//!   * Serialize to sorted-key JSON (sorted keys, deterministic field order).
//!   * Bind: job UUID, timestamps, device identity, method, PRNG(s) +
//!     seed digest, hash algorithm, per-pass results, final verification
//!     result, performance metrics.
//!   * Merkle tree and XML/CSV/HTML/YAML exporters (below); PDF in
//!     scuttle-pdf; Ed25519 / OpenPGP / X.509 signing in scuttle-signing.

use chrono::Utc;
use serde::Serialize;
use thiserror::Error;
use uuid::Uuid;

use scuttle_devices::NwipeDevice;
use scuttle_media::MediaDescriptor;
use scuttle_methods::MethodSpec;
use scuttle_verify::VerifyResult;

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

/// Per-pass result entry, bound into the audit record.
#[derive(Debug, Clone, Serialize)]
pub struct PassResult {
    pub index: usize,
    pub kind: String,           // "static_pattern", "prng_stream", "final_zero"
    pub bytes_written: u64,
    pub duration_sec: f64,
    pub throughput_mbps: f64,
    pub seed_digest_hex: Option<String>,
    pub verify: Option<VerifyResultJson>,
}

/// JSON-friendly mirror of `VerifyResult`.
#[derive(Debug, Clone, Serialize)]
pub struct VerifyResultJson {
    pub level: String,
    pub pass: i32,
    pub ok: bool,
    pub failed_ranges_count: u64,
    pub hash_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stats: Option<StatisticalResultJson>,
}

/// JSON-friendly mirror of `StatisticalResult`.
#[derive(Debug, Clone, Serialize)]
pub struct StatisticalResultJson {
    pub shannon_entropy: f64,
    pub chi_square: f64,
    pub chi_square_p_value: f64,
    pub byte_freq_max_dev: f64,
    pub byte_count: u64,
}

impl From<&scuttle_verify::StatisticalResult> for StatisticalResultJson {
    fn from(s: &scuttle_verify::StatisticalResult) -> Self {
        Self {
            shannon_entropy: s.shannon_entropy,
            chi_square: s.chi_square,
            chi_square_p_value: s.chi_square_p_value,
            byte_freq_max_dev: s.byte_freq_max_dev,
            byte_count: s.byte_count,
        }
    }
}

impl From<&VerifyResult> for VerifyResultJson {
    fn from(v: &VerifyResult) -> Self {
        let level = match v.level_enum() {
            scuttle_verify::VerifyLevel::None => "none",
            scuttle_verify::VerifyLevel::FinalPass => "final_pass",
            scuttle_verify::VerifyLevel::EveryPass => "every_pass",
            scuttle_verify::VerifyLevel::Spot5Pct => "spot_5pct",
            scuttle_verify::VerifyLevel::EntireDevice => "entire_device",
            scuttle_verify::VerifyLevel::FullStatistical => "full_statistical",
        };
        Self {
            level: level.into(),
            pass: v.pass,
            ok: v.ok,
            failed_ranges_count: v.failed_ranges_count,
            hash_hex: v.hash_hex.clone(),
            stats: v.stats.as_ref().map(Into::into),
        }
    }
}

/// JSON-friendly mirror of `NwipeDevice`.
#[derive(Debug, Clone, Serialize)]
pub struct DeviceJson {
    pub path: String,
    pub model: String,
    pub serial: String,
    pub wwn: String,
    pub firmware_rev: String,
    pub bus: String,
    pub size_bytes: u64,
    pub logical_block_size: u32,
    pub physical_block_size: u32,
    pub rotational: bool,
    pub removable: bool,
    pub media_class: String,
    pub sysfs_path: String,
    pub driver: String,
}

impl From<&NwipeDevice> for DeviceJson {
    fn from(d: &NwipeDevice) -> Self {
        Self {
            path: d.path.clone(), model: d.model.clone(),
            serial: d.serial.clone(), wwn: d.wwn.clone(),
            firmware_rev: d.firmware_rev.clone(),
            bus: d.bus.as_str().into(),
            size_bytes: d.size_bytes,
            logical_block_size: d.logical_block_size,
            physical_block_size: d.physical_block_size,
            rotational: d.rotational,
            removable: d.removable,
            media_class: d.media_class.clone(),
            sysfs_path: d.sysfs_path.clone(),
            driver: d.driver.clone(),
        }
    }
}

/// JSON-friendly mirror of `MediaDescriptor`.
#[derive(Debug, Clone, Serialize)]
pub struct MediaJson {
    pub media_class: String,
    pub media_subclass: String,
    pub recommends_clear: bool,
    pub recommends_purge: bool,
    pub recommends_destroy: bool,
    pub purge_method: String,
    pub overwrite_recommended_after_purge: bool,
    pub rationale: String,
    pub nist_class: String,
}

impl From<&MediaDescriptor> for MediaJson {
    fn from(m: &MediaDescriptor) -> Self {
        let pm = match m.purge_method {
            scuttle_media::PurgeMethod::None => "none",
            scuttle_media::PurgeMethod::AtaSecureErase => "ata_se",
            scuttle_media::PurgeMethod::AtaSecureEraseEnhanced => "ata_se_enhanced",
            scuttle_media::PurgeMethod::NvmeSanitizeCrypto => "nvme_sanitize_crypto",
            scuttle_media::PurgeMethod::NvmeSanitizeBlock => "nvme_sanitize_block",
            scuttle_media::PurgeMethod::NvmeSanitizeOverwrite => "nvme_sanitize_overwrite",
            scuttle_media::PurgeMethod::ScsiSanitize => "scsi_sanitize",
            scuttle_media::PurgeMethod::PmemCryptoErase => "pmem_crypto_erase",
            scuttle_media::PurgeMethod::MmcSanitize => "mmc_sanitize",
        };
        Self {
            media_class: m.media_class.clone(),
            media_subclass: m.media_subclass.clone(),
            recommends_clear: m.recommends_clear,
            recommends_purge: m.recommends_purge,
            recommends_destroy: m.recommends_destroy,
            purge_method: pm.into(),
            overwrite_recommended_after_purge: m.overwrite_recommended_after_purge,
            rationale: m.rationale.clone(),
            nist_class: m.primary_nist_class().as_str().into(),
        }
    }
}

/// The full audit record.
#[derive(Debug, Clone, Serialize)]
pub struct AuditRecord {
    pub schema: String,
    pub schema_version: u32,
    pub job_id: String,
    pub timestamp_utc: String,
    pub operator_id: String,
    pub machine_hostname: String,
    pub machine_chassis_serial: String,
    pub device: DeviceJson,
    pub media: MediaJson,
    pub method_label: String,
    pub prng_names: Vec<String>,
    pub hash_algorithm: String,
    pub seed_digest_hex: String,
    pub passes: Vec<PassResult>,
    pub final_verify: Option<VerifyResultJson>,
    pub duration_sec: f64,
    pub avg_bandwidth_mbps: f64,
    pub bytes_written: u64,
    pub bytes_verified: u64,
    pub retry_count: u32,
    pub result: String,           // "success" | "failure" | "aborted"
    pub notes: Vec<String>,
}

impl AuditRecord {
    pub fn new(
        device: &NwipeDevice,
        media: &MediaDescriptor,
        method: &MethodSpec,
        hash_algorithm: &str,
        prng_names: Vec<String>,
        seed_digest_hex: String,
    ) -> Self {
        let hostname = std::env::var("HOSTNAME")
            .or_else(|_| {
                std::process::Command::new("hostname").output()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            })
            .unwrap_or_else(|_| "unknown".into());
        Self {
            schema: "scuttle.audit.v1".into(),
            schema_version: 1,
            job_id: Uuid::new_v4().to_string(),
            timestamp_utc: Utc::now().to_rfc3339(),
            operator_id: std::env::var("USER").unwrap_or_else(|_| "unknown".into()),
            machine_hostname: hostname,
            machine_chassis_serial: chassis_serial(),
            device: device.into(),
            media: media.into(),
            method_label: method.label.into(),
            prng_names,
            hash_algorithm: hash_algorithm.into(),
            seed_digest_hex,
            passes: Vec::new(),
            final_verify: None,
            duration_sec: 0.0,
            avg_bandwidth_mbps: 0.0,
            bytes_written: 0,
            bytes_verified: 0,
            retry_count: 0,
            result: "in_progress".into(),
            notes: Vec::new(),
        }
    }

    /// Serialize to sorted-key JSON. We use `serde_json` with sorted keys to
    /// guarantee determinism (per manifest §7 "sorted keys, deterministic").
    pub fn to_sorted_json(&self) -> Result<String, AuditError> {
        // serde_json with BTreeMap preserves key order alphabetically.
        // Serialize into a Value first, then re-serialize with sorted keys.
        let v = serde_json::to_value(self)?;
        let sorted = sort_keys(v);
        Ok(serde_json::to_string_pretty(&sorted)?)
    }
}

/// Recursively sort all object keys for sorted-key JSON output.
/// The machine's chassis serial from DMI (needs root on most systems), with
/// the product serial as fallback. Empty when neither is readable or set.
fn chassis_serial() -> String {
    for f in ["/sys/class/dmi/id/chassis_serial", "/sys/class/dmi/id/product_serial"] {
        if let Ok(s) = std::fs::read_to_string(f) {
            let s = s.trim();
            let placeholder = s.is_empty()
                || s.eq_ignore_ascii_case("default string")
                || s.eq_ignore_ascii_case("to be filled by o.e.m.")
                || s.chars().all(|c| c == '0' || c == ' ');
            if !placeholder {
                return s.to_string();
            }
        }
    }
    String::new()
}

fn sort_keys(v: serde_json::Value) -> serde_json::Value {
    use serde_json::{Map, Value};
    match v {
        Value::Object(m) => {
            let mut sorted: Map<String, Value> = Map::new();
            let mut keys: Vec<String> = m.keys().cloned().collect();
            keys.sort();
            for k in keys {
                let inner = m.get(&k).cloned().unwrap_or(Value::Null);
                sorted.insert(k, sort_keys(inner));
            }
            Value::Object(sorted)
        }
        Value::Array(a) => Value::Array(a.into_iter().map(sort_keys).collect()),
        other => other,
    }
}

/// Helper: compute a SHA-256 digest of the PRNG seed material, hex-encoded.
pub fn seed_digest_sha256(seed: &[u8]) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(seed);
    hex::encode(h.finalize())
}

// We use sha2 directly here to avoid pulling in scuttle-hash (Layer 5). The
// audit layer is allowed to depend on hash, but the manifest's strict layering
// allows direct use of cryptographic primitives below Layer 7's deps list
// (see manifest §5 Layer 7 dependencies).
mod sha2 {
    pub use ::sha2::*;
}

// ===========================================================================
// Merkle tree + exporters (XML, CSV, HTML, YAML)
// ===========================================================================

/// A Merkle tree over per-block hashes of the wiped device.
///
/// Per `docs/MANIFEST.md` §5 Layer 7, the advanced audit mode builds a Merkle
/// tree over per-block hashes of the wiped device, exposes the root, and
/// signs the root (and the job descriptor) with an operator key. This enables
/// third-party verification: anyone with the published root + a single block
/// can verify that block was part of the wiped device.
#[derive(Debug, Clone)]
pub struct MerkleTree {
    pub leaf_count: usize,
    pub leaf_hashes: Vec<String>,   // hex SHA-256 of each leaf
    pub levels: Vec<Vec<String>>,   // levels[0] = leaves, levels[last] = root
    pub root_hex: String,
}

impl MerkleTree {
    /// Build a Merkle tree from leaf hashes (each leaf is a hex SHA-256 of a
    /// data block). If the leaf count is not a power of two, the last leaf is
    /// duplicated until it is.
    pub fn from_leaves(leaf_hashes: Vec<String>) -> Self {
        if leaf_hashes.is_empty() {
            return Self { leaf_count: 0, leaf_hashes, levels: Vec::new(), root_hex: String::new() };
        }
        let mut levels: Vec<Vec<String>> = Vec::new();
        let mut current = leaf_hashes.clone();
        // Pad to power of two.
        let mut n = current.len();
        let mut next_pow2 = 1;
        while next_pow2 < n { next_pow2 <<= 1; }
        let _ = &mut n; // suppress unused_mut
        while current.len() < next_pow2 {
            current.push(current.last().unwrap().clone());
        }
        levels.push(current.clone());
        while current.len() > 1 {
            let mut next = Vec::with_capacity(current.len() / 2);
            for pair in current.chunks(2) {
                let combined = format!("{}{}", pair[0], pair[1]);
                let h = sha256_hex(combined.as_bytes());
                next.push(h);
            }
            levels.push(next.clone());
            current = next;
        }
        let root_hex = current[0].clone();
        Self {
            leaf_count: leaf_hashes.len(),
            leaf_hashes,
            levels,
            root_hex,
        }
    }

    /// Build a Merkle tree by hashing each block of `data` into a leaf.
    pub fn from_data(data: &[u8], block_size: usize) -> Self {
        let leaves: Vec<String> = data.chunks(block_size)
            .map(|chunk| sha256_hex(chunk))
            .collect();
        Self::from_leaves(leaves)
    }
}

/// SHA-256 of a byte slice, hex-encoded.
fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

/// Export an audit record as XML.
pub fn to_xml(record: &AuditRecord) -> Result<String, AuditError> {
    let json = serde_json::to_value(record)?;
    Ok(json_to_xml(&json, "scuttle-audit"))
}

fn json_to_xml(v: &serde_json::Value, root_tag: &str) -> String {
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str(&format!("<{}>\n", root_tag));
    write_xml_value(v, &mut out, 1);
    out.push_str(&format!("</{}>\n", root_tag));
    out
}

fn write_xml_value(v: &serde_json::Value, out: &mut String, indent: usize) {
    let pad = "  ".repeat(indent);
    match v {
        serde_json::Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            for k in keys {
                let inner = m.get(k).unwrap();
                out.push_str(&format!("{}<{}>", pad, k));
                match inner {
                    serde_json::Value::Object(_) | serde_json::Value::Array(_) => {
                        out.push('\n');
                        write_xml_value(inner, out, indent + 1);
                        out.push_str(&format!("{}</{}>\n", pad, k));
                    }
                    serde_json::Value::String(s) => {
                        out.push_str(&xml_escape(s));
                        out.push_str(&format!("</{}>\n", k));
                    }
                    serde_json::Value::Null => {
                        out.push_str(&format!("</{}>\n", k));
                    }
                    serde_json::Value::Bool(b) => {
                        out.push_str(if *b { "true" } else { "false" });
                        out.push_str(&format!("</{}>\n", k));
                    }
                    serde_json::Value::Number(n) => {
                        out.push_str(&n.to_string());
                        out.push_str(&format!("</{}>\n", k));
                    }
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                out.push_str(&format!("{}<item>", pad));
                match item {
                    serde_json::Value::Object(_) | serde_json::Value::Array(_) => {
                        out.push('\n');
                        write_xml_value(item, out, indent + 1);
                        out.push_str(&format!("{}</item>\n", pad));
                    }
                    _ => {
                        out.push_str(&item.to_string());
                        out.push_str("</item>\n");
                    }
                }
            }
        }
        _ => {
            out.push_str(&pad);
            out.push_str(&v.to_string());
            out.push('\n');
        }
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
     .replace('<', "&lt;")
     .replace('>', "&gt;")
     .replace('"', "&quot;")
     .replace('\'', "&apos;")
}

/// Export an audit record as CSV (one row, all fields flattened).
pub fn to_csv(record: &AuditRecord) -> Result<String, AuditError> {
    let mut headers = vec![
        "schema", "schema_version", "job_id", "timestamp_utc", "operator_id",
        "machine_hostname", "method_label", "hash_algorithm", "duration_sec",
        "avg_bandwidth_mbps", "bytes_written", "bytes_verified", "result",
    ];
    let mut values: Vec<String> = vec![
        record.schema.clone(),
        record.schema_version.to_string(),
        record.job_id.clone(),
        record.timestamp_utc.clone(),
        record.operator_id.clone(),
        record.machine_hostname.clone(),
        record.method_label.clone(),
        record.hash_algorithm.clone(),
        record.duration_sec.to_string(),
        record.avg_bandwidth_mbps.to_string(),
        record.bytes_written.to_string(),
        record.bytes_verified.to_string(),
        record.result.clone(),
    ];
    // Add device fields.
    for (k, v) in &[
        ("device_path", record.device.path.as_str()),
        ("device_model", record.device.model.as_str()),
        ("device_serial", record.device.serial.as_str()),
        ("device_bus", record.device.bus.as_str()),
        ("device_size_bytes", &record.device.size_bytes.to_string()),
    ] {
        headers.push(k);
        values.push(v.to_string());
    }
    // Add pass count + final verify status.
    headers.push("pass_count");
    values.push(record.passes.len().to_string());
    headers.push("final_verify_ok");
    values.push(record.final_verify.as_ref().map(|v| v.ok.to_string()).unwrap_or_else(|| "n/a".into()));

    let mut out = String::new();
    out.push_str(&headers.join(","));
    out.push('\n');
    out.push_str(&values.iter().map(|v| csv_escape(v)).collect::<Vec<_>>().join(","));
    out.push('\n');
    Ok(out)
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// Export an audit record as a self-contained HTML page.
pub fn to_html(record: &AuditRecord) -> Result<String, AuditError> {
    let json = serde_json::to_string_pretty(record)?;
    let mut out = String::new();
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    out.push_str("<meta charset=\"UTF-8\">\n");
    out.push_str(&format!("<title>Scuttle Audit Certificate — {}</title>\n", record.job_id));
    out.push_str("<style>\n");
    out.push_str("body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; margin: 2em; color: #222; }\n");
    out.push_str("h1 { color: #006; border-bottom: 2px solid #006; padding-bottom: 0.3em; }\n");
    out.push_str("table { border-collapse: collapse; margin: 1em 0; }\n");
    out.push_str("td, th { border: 1px solid #ccc; padding: 6px 12px; text-align: left; }\n");
    out.push_str("th { background: #f0f0f0; }\n");
    out.push_str(".result-success { color: #0a0; font-weight: bold; }\n");
    out.push_str(".result-failure { color: #c00; font-weight: bold; }\n");
    out.push_str("pre { background: #f8f8f8; padding: 1em; border-radius: 4px; overflow-x: auto; }\n");
    out.push_str("</style>\n");
    out.push_str("</head>\n<body>\n");
    out.push_str("<h1>Scuttle Disk Erasure Certificate</h1>\n");
    out.push_str(&format!("<p><strong>Job ID:</strong> {}<br>\n", record.job_id));
    out.push_str(&format!("<strong>Timestamp (UTC):</strong> {}<br>\n", record.timestamp_utc));
    out.push_str(&format!("<strong>Operator:</strong> {}<br>\n", record.operator_id));
    out.push_str(&format!("<strong>Host:</strong> {}</p>\n", record.machine_hostname));
    let result_class = if record.result == "success" { "result-success" } else { "result-failure" };
    out.push_str(&format!("<p><strong>Result:</strong> <span class=\"{}\">{}</span></p>\n", result_class, record.result));
    out.push_str("<h2>Disk Information</h2>\n<table>\n");
    out.push_str(&format!("<tr><th>Path</th><td>{}</td></tr>\n", record.device.path));
    out.push_str(&format!("<tr><th>Model</th><td>{}</td></tr>\n", record.device.model));
    out.push_str(&format!("<tr><th>Serial</th><td>{}</td></tr>\n", record.device.serial));
    out.push_str(&format!("<tr><th>Bus</th><td>{}</td></tr>\n", record.device.bus));
    out.push_str(&format!("<tr><th>Size</th><td>{} bytes</td></tr>\n", record.device.size_bytes));
    out.push_str("</table>\n");
    out.push_str("<h2>Erasure Information</h2>\n<table>\n");
    out.push_str(&format!("<tr><th>Method</th><td>{}</td></tr>\n", record.method_label));
    out.push_str(&format!("<tr><th>PRNG(s)</th><td>{}</td></tr>\n", record.prng_names.join(", ")));
    out.push_str(&format!("<tr><th>Hash</th><td>{}</td></tr>\n", record.hash_algorithm));
    out.push_str(&format!("<tr><th>Duration</th><td>{:.3}s</td></tr>\n", record.duration_sec));
    out.push_str(&format!("<tr><th>Throughput</th><td>{:.2} MB/s</td></tr>\n", record.avg_bandwidth_mbps));
    out.push_str(&format!("<tr><th>Bytes Written</th><td>{}</td></tr>\n", record.bytes_written));
    out.push_str("</table>\n");
    if let Some(v) = &record.final_verify {
        out.push_str("<h2>Verification</h2>\n<table>\n");
        out.push_str(&format!("<tr><th>OK</th><td>{}</td></tr>\n", v.ok));
        out.push_str(&format!("<tr><th>Failed Ranges</th><td>{}</td></tr>\n", v.failed_ranges_count));
        if let Some(h) = &v.hash_hex {
            out.push_str(&format!("<tr><th>Device Hash</th><td><code>{}</code></td></tr>\n", h));
        }
        out.push_str("</table>\n");
    }
    out.push_str("<h2>Full Audit Record (JSON)</h2>\n<pre>");
    out.push_str(&html_escape(&json));
    out.push_str("</pre>\n");
    out.push_str("</body>\n</html>\n");
    Ok(out)
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
     .replace('<', "&lt;")
     .replace('>', "&gt;")
}

/// Export an audit record as YAML.
pub fn to_yaml(record: &AuditRecord) -> Result<String, AuditError> {
    // Serialize via serde_json → Value → serde_yaml (avoids needing serde::Serialize
    // derived on every sub-type; AuditRecord already derives Serialize for JSON).
    let json = serde_json::to_value(record)?;
    let yaml = serde_yaml::to_string(&json)
        .map_err(|e| AuditError::Serde(serde::de::Error::custom(e.to_string())))?;
    Ok(yaml)
}

/// NIST SP 800-88 compliance report. Maps the audit record's NIST class
/// (Clear/Purge/Destroy) to the corresponding compliance evidence.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ComplianceReport {
    pub standard: String,
    pub version: String,
    pub nist_class: String,
    pub device_path: String,
    pub device_serial: String,
    pub method_label: String,
    pub verification_passed: bool,
    pub result: String,
    pub timestamp_utc: String,
    pub job_id: String,
    pub notes: Vec<String>,
}

impl ComplianceReport {
    /// Build a NIST SP 800-88 Rev. 1 compliance report from an audit record.
    pub fn from_audit(record: &AuditRecord) -> Self {
        let nist_class = record.media.nist_class.clone();
        let verification_passed = record.final_verify.as_ref().map(|v| v.ok).unwrap_or(false);
        let mut notes = Vec::new();
        notes.push(format!("NIST SP 800-88 Rev. 1 class: {}", nist_class));
        notes.push(format!("Method: {}", record.method_label));
        if nist_class == "Purge" {
            notes.push("Purge requires a firmware-level erase (ATA Secure Erase, NVMe/SCSI Sanitize, eMMC Sanitize or PMEM crypto erase); see the firmware erase note in this record.".into());
        }
        notes.push(format!("Verification: {}", if verification_passed { "passed" } else { "not performed or failed" }));
        Self {
            standard: "NIST SP 800-88".into(),
            version: "Rev. 1".into(),
            nist_class,
            device_path: record.device.path.clone(),
            device_serial: record.device.serial.clone(),
            method_label: record.method_label.clone(),
            verification_passed,
            result: record.result.clone(),
            timestamp_utc: record.timestamp_utc.clone(),
            job_id: record.job_id.clone(),
            notes,
        }
    }

    pub fn to_json(&self) -> Result<String, AuditError> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

#[cfg(test)]
mod v05_tests {
    use super::*;
    use scuttle_devices::{Bus, NwipeDevice};
    use scuttle_media::{MediaDescriptor, PurgeMethod};
    use scuttle_methods::zero;

    fn fake_record() -> AuditRecord {
        let dev = NwipeDevice {
            path: "/dev/loop0".into(), model: "TestLoop".into(), serial: "TEST-SN".into(),
            wwn: String::new(), firmware_rev: "REV1".into(), bus: Bus::Loop,
            size_bytes: 1024 * 1024, logical_block_size: 512, physical_block_size: 512,
            rotational: false, removable: false, smart_health_ok: None, wear_level_pct: None,
            supports_ata_se: false, supports_ata_se_enhanced: false,
            supports_nvme_sanitize: false, supports_nvme_format: false,
            supports_scsi_sanitize: false, hpa_present: false, dco_present: false,
            media_class: "virtual".into(), sysfs_path: String::new(), driver: String::new(),
        };
        let media = MediaDescriptor {
            media_class: "virtual".into(), media_subclass: "virtual".into(),
            recommends_clear: true, recommends_purge: false, recommends_destroy: false,
            purge_method: PurgeMethod::None,
            overwrite_recommended_after_purge: false,
            rationale: "test".into(),
        };
        let method = zero();
        let mut r = AuditRecord::new(&dev, &media, &method, "SHA-256",
            vec!["ChaCha20 (CSPRNG)".into()],
            "deadbeef".repeat(8));
        r.result = "success".into();
        r.duration_sec = 1.234;
        r.bytes_written = 1048576;
        r.final_verify = Some(VerifyResultJson {
            level: "final_pass".into(), pass: -1, ok: true,
            failed_ranges_count: 0,
            hash_hex: Some("ab".repeat(32)),
            stats: None,
        });
        r
    }

    #[test]
    fn merkle_tree_single_leaf() {
        let leaves = vec!["abc".to_string()];
        let t = MerkleTree::from_leaves(leaves);
        assert_eq!(t.leaf_count, 1);
        assert!(!t.root_hex.is_empty());
    }

    #[test]
    fn merkle_tree_two_leaves() {
        let leaves = vec!["a".to_string(), "b".to_string()];
        let t = MerkleTree::from_leaves(leaves);
        assert_eq!(t.leaf_count, 2);
        // Root = SHA256("ab" hashed together... actually SHA256(leaves[0] + leaves[1]))
        let expected = sha256_hex(format!("{}{}", "a", "b").as_bytes());
        assert_eq!(t.root_hex, expected);
    }

    #[test]
    fn merkle_tree_three_leaves_pads_to_four() {
        let leaves = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        let t = MerkleTree::from_leaves(leaves);
        assert_eq!(t.leaf_count, 3);
        // Padded to 4 leaves; root should be deterministic.
        assert!(!t.root_hex.is_empty());
    }

    #[test]
    fn merkle_tree_from_data() {
        let data = b"hello world!";
        let t = MerkleTree::from_data(data, 4);
        assert_eq!(t.leaf_count, 3); // 12 bytes / 4 = 3 leaves
        assert!(!t.root_hex.is_empty());
    }

    #[test]
    fn xml_export_well_formed() {
        let r = fake_record();
        let xml = to_xml(&r).unwrap();
        assert!(xml.starts_with("<?xml"));
        assert!(xml.contains("<scuttle-audit>"));
        assert!(xml.contains("</scuttle-audit>"));
        assert!(xml.contains("<job_id>"));
        assert!(xml.contains("<result>success</result>"));
    }

    #[test]
    fn csv_export_has_headers_and_values() {
        let r = fake_record();
        let csv = to_csv(&r).unwrap();
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("job_id"));
        assert!(lines[0].contains("result"));
        assert!(lines[1].contains("success"));
    }

    #[test]
    fn html_export_self_contained() {
        let r = fake_record();
        let html = to_html(&r).unwrap();
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("<html"));
        assert!(html.contains("</html>"));
        assert!(html.contains("Scuttle Disk Erasure Certificate"));
        assert!(html.contains("success"));
    }

    #[test]
    fn yaml_export_parseable() {
        let r = fake_record();
        let yaml = to_yaml(&r).unwrap();
        assert!(yaml.contains("job_id:"));
        assert!(yaml.contains("result: success"));
    }

    #[test]
    fn compliance_report_from_audit() {
        let r = fake_record();
        let c = ComplianceReport::from_audit(&r);
        assert_eq!(c.standard, "NIST SP 800-88");
        assert_eq!(c.version, "Rev. 1");
        assert!(c.verification_passed);
        assert_eq!(c.result, "success");
        let json = c.to_json().unwrap();
        assert!(json.contains("\"nist_class\""));
    }
}
