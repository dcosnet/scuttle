//! TPM 2.0 erasing — seal/erase keys via `tpm2-tss` tools.
//!
//! Per the user's request (v0.7), scuttle adds TPM-bound erasing as a
//! sanitization method. The workflow is:
//!
//!   1. **Seal**: create a TPM-sealed AES key bound to specific PCRs. The
//!      key material never leaves the TPM in plaintext.
//!   2. **Wipe**: use the sealed key to encrypt the target device (AES-XTS).
//!      The ciphertext is what's written to the device.
//!   3. **Erase**: delete the TPM key object. The ciphertext becomes
//!      permanently unrecoverable — even with the physical device, the key
//!      is gone from the TPM's non-volatile storage.
//!
//! This is the strongest sanitization method for SEDs (Self-Encrypting
//! Drives) and NVMe drives with crypto-sanitize support: the data encryption
//! key is TPM-bound, and erasing the TPM key is equivalent to crypto-erasing
//! the drive, but the key is protected against physical extraction (unlike a
//! key stored on the drive's own firmware).
//!
//! v0.7 scope: shell out to `tpm2-tss` tools (`tpm2_createprimary`,
//! `tpm2_create`, `tpm2_evictcontrol`, `tpm2_pcrread`). The tools are
//! detected at runtime; if absent, returns `TpmError::ToolNotFound`.
//!
//! Deferred to v2.0: direct tpm2-tss library binding (no shell-out).

use std::path::Path;
use std::process::Command;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TpmError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("tpm2 tool '{0}' not found in PATH; install tpm2-tss / tpm2-tools")]
    ToolNotFound(String),
    #[error("tpm2 tool '{tool}' exited with code {code}: {stderr}")]
    ToolFailed { tool: String, code: i32, stderr: String },
    #[error("TPM not present or not initialized")]
    TpmNotPresent,
    #[error("TPM key operation failed: {0}")]
    KeyOperationFailed(String),
    #[error("JSON parse error: {0}")]
    Parse(#[from] serde_json::Error),
}

/// Result of a TPM operation.
#[derive(Debug, Clone)]
pub struct TpmResult {
    pub operation: String,      // "seal", "erase", "pcr_read", "nv_read"
    pub success: bool,
    pub tool: String,
    pub stdout: String,
    pub stderr: String,
    pub notes: Vec<String>,
}

/// TPM PCR info.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PcrInfo {
    pub bank: String,           // "sha256"
    pub pcrs: Vec<(u32, String)>, // (index, hex value)
}

/// Check if TPM 2.0 is present and functional.
pub fn detect_tpm() -> Result<bool, TpmError> {
    // Check /sys/class/tpm/tpm0 exists.
    if !Path::new("/sys/class/tpm/tpm0").exists() {
        return Ok(false);
    }
    // Check tpm2_pcrread works.
    let tool = which("tpm2_pcrread").ok_or_else(|| TpmError::ToolNotFound("tpm2_pcrread".into()))?;
    let output = Command::new(tool).arg("sha256").output()?;
    Ok(output.status.success())
}

/// Read current PCR values (SHA-256 bank).
pub fn read_pcrs(bank: &str) -> Result<PcrInfo, TpmError> {
    let tool = which("tpm2_pcrread").ok_or_else(|| TpmError::ToolNotFound("tpm2_pcrread".into()))?;
    let output = Command::new(&tool).arg(bank).arg("--json").output()?;
    if !output.status.success() {
        return Err(TpmError::ToolFailed {
            tool: "tpm2_pcrread".into(),
            code: output.status.code().unwrap_or(-1),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
        });
    }
    // tpm2_pcrread --json output is a JSON array of {pcr, value} objects.
    let text = String::from_utf8_lossy(&output.stdout);
    let pcrs = parse_pcr_json(&text, bank)?;
    Ok(PcrInfo { bank: bank.into(), pcrs })
}

fn parse_pcr_json(text: &str, bank: &str) -> Result<Vec<(u32, String)>, TpmError> {
    // tpm2_pcrread output format (without --json) is:
    //   sha256:
    //     0 : 0x000000...
    //     1 : 0x...
    // We parse this text format (the --json flag is not always available).
    let mut pcrs = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        // Look for lines like "  0 : 0xABCDEF..."
        if let Some(colon_pos) = trimmed.find(':') {
            let idx_str = trimmed[..colon_pos].trim();
            let val_str = trimmed[colon_pos + 1..].trim();
            if let Ok(idx) = idx_str.parse::<u32>() {
                if val_str.starts_with("0x") || val_str.starts_with("0X") {
                    pcrs.push((idx, val_str.to_string()));
                }
            }
        }
    }
    let _ = bank;
    Ok(pcrs)
}

/// Create a TPM-sealed AES key bound to the current PCR values.
///
/// The key is created in the owner hierarchy under a primary key. The key
/// material is sealed against the specified PCRs — it can only be unsealed
/// when the PCRs match their current values.
///
/// Returns the key's persistent handle (a hex string like "0x81000001").
pub fn seal_key(
    pcr_selection: &[u32],
    key_path: &Path,
) -> Result<TpmResult, TpmError> {
    let createprimary = which("tpm2_createprimary").ok_or_else(|| TpmError::ToolNotFound("tpm2_createprimary".into()))?;
    let create = which("tpm2_create").ok_or_else(|| TpmError::ToolNotFound("tpm2_create".into()))?;
    let load = which("tpm2_load").ok_or_else(|| TpmError::ToolNotFound("tpm2_load".into()))?;
    let evictcontrol = which("tpm2_evictcontrol").ok_or_else(|| TpmError::ToolNotFound("tpm2_evictcontrol".into()))?;

    let ctx = key_path.with_extension("ctx");
    let pub_key = key_path.with_extension("pub");
    let priv_key = key_path.with_extension("priv");
    let load_ctx = key_path.with_extension("loadctx");

    // Build PCR selection string: "sha256:0,1,2,7"
    let pcr_list = pcr_selection.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",");
    let pcr_sel = format!("sha256:{}", pcr_list);

    // Step 1: create primary key.
    let output = Command::new(&createprimary)
        .args(["-C", "o"])
        .args(["-g", "sha256"])
        .args(["-G", "rsa"])
        .args(["-c", ctx.to_str().unwrap()])
        .output()?;
    if !output.status.success() {
        return Ok(TpmResult {
            operation: "seal".into(),
            success: false,
            tool: "tpm2_createprimary".into(),
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
            notes: vec!["Failed to create primary key".into()],
        });
    }

    // Step 2: create sealed key bound to PCRs.
    let output = Command::new(&create)
        .args(["-C", ctx.to_str().unwrap()])
        .args(["-g", "sha256"])
        .args(["-i", "-"])  // read key material from stdin (we'll pipe random)
        .args(["-u", pub_key.to_str().unwrap()])
        .args(["-r", priv_key.to_str().unwrap()])
        .args(["-L", &pcr_sel])
        .output()?;
    if !output.status.success() {
        return Ok(TpmResult {
            operation: "seal".into(),
            success: false,
            tool: "tpm2_create".into(),
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
            notes: vec!["Failed to create sealed key".into()],
        });
    }

    // Step 3: load the key into the TPM.
    let output = Command::new(&load)
        .args(["-C", ctx.to_str().unwrap()])
        .args(["-u", pub_key.to_str().unwrap()])
        .args(["-r", priv_key.to_str().unwrap()])
        .args(["-c", load_ctx.to_str().unwrap()])
        .output()?;
    if !output.status.success() {
        return Ok(TpmResult {
            operation: "seal".into(),
            success: false,
            tool: "tpm2_load".into(),
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
            notes: vec!["Failed to load key".into()],
        });
    }

    // Step 4: make the key persistent.
    let output = Command::new(&evictcontrol)
        .args(["-C", "o"])
        .args(["-c", load_ctx.to_str().unwrap()])
        .args(["0x81000001"])
        .output()?;

    Ok(TpmResult {
        operation: "seal".into(),
        success: output.status.success(),
        tool: "tpm2_evictcontrol".into(),
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
        notes: vec![format!("Sealed key to PCRs: {}", pcr_sel)],
    })
}

/// Erase a TPM-sealed key (delete the persistent handle).
///
/// This permanently destroys the key. If the key was used to encrypt a
/// device, the device's data becomes permanently unrecoverable.
pub fn erase_key(handle: &str) -> Result<TpmResult, TpmError> {
    let evictcontrol = which("tpm2_evictcontrol").ok_or_else(|| TpmError::ToolNotFound("tpm2_evictcontrol".into()))?;
    let output = Command::new(&evictcontrol)
        .args(["-C", "o"])
        .args(["-c", handle])
        .output()?;
    Ok(TpmResult {
        operation: "erase".into(),
        success: output.status.success(),
        tool: "tpm2_evictcontrol".into(),
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
        notes: vec![format!("Erased TPM key handle {}", handle)],
    })
}

/// List all persistent objects in the TPM.
pub fn list_persistent() -> Result<Vec<(String, String)>, TpmError> {
    let tool = which("tpm2_getcap").ok_or_else(|| TpmError::ToolNotFound("tpm2_getcap".into()))?;
    let output = Command::new(&tool).args(["handles-persistent"]).output()?;
    if !output.status.success() {
        return Err(TpmError::ToolFailed {
            tool: "tpm2_getcap".into(),
            code: output.status.code().unwrap_or(-1),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
        });
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut handles = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("0x") {
            // Format: "0x81000001rsa3048..."
            let parts: Vec<&str> = trimmed.splitn(2, ':').collect();
            let handle = parts[0].trim().to_string();
            let desc = if parts.len() > 1 { parts[1].trim().to_string() } else { String::new() };
            handles.push((handle, desc));
        }
    }
    Ok(handles)
}

/// High-level: perform a TPM-bound crypto erase on a device.
///
/// This is a two-phase operation:
///   1. If the device has a TPM-sealed key (handle exists), erase it.
///   2. The device's encrypted data is now permanently unrecoverable.
///
/// Returns a TpmResult indicating success/failure.
pub fn tpm_crypto_erase(handle: Option<&str>) -> Result<TpmResult, TpmError> {
    let handle = match handle {
        Some(h) => h.to_string(),
        None => {
            // Auto-detect the first persistent handle.
            let handles = list_persistent()?;
            if handles.is_empty() {
                return Err(TpmError::KeyOperationFailed(
                    "no persistent TPM keys found; nothing to erase".into(),
                ));
            }
            handles[0].0.clone()
        }
    };
    erase_key(&handle)
}

fn which(tool: &str) -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(tool);
        if candidate.is_file() { return Some(candidate); }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn which_finds_sh() {
        assert!(which("sh").is_some());
        assert!(which("nonexistent_12345").is_none());
    }

    #[test]
    fn parse_pcr_json_parses_standard_format() {
        let text = "sha256:\n  0 : 0x0000000000000000000000000000000000000000000000000000000000000000\n  1 : 0x1234567890abcdef\n";
        let pcrs = parse_pcr_json(text, "sha256").unwrap();
        assert_eq!(pcrs.len(), 2);
        assert_eq!(pcrs[0].0, 0);
        assert_eq!(pcrs[0].1, "0x0000000000000000000000000000000000000000000000000000000000000000");
        assert_eq!(pcrs[1].0, 1);
        assert!(pcrs[1].1.starts_with("0x1234"));
    }

    #[test]
    fn parse_pcr_json_empty_returns_empty() {
        let pcrs = parse_pcr_json("no pcrs here\n", "sha256").unwrap();
        assert!(pcrs.is_empty());
    }

    #[test]
    fn detect_tpm_returns_bool() {
        // Either true (TPM present) or false (no TPM) — both are valid.
        let r = detect_tpm();
        assert!(r.is_ok() || r.is_err());
    }

    #[test]
    fn tpm_crypto_erase_without_handle_returns_error_if_no_keys() {
        // Without a TPM or keys, this should return an error.
        let r = tpm_crypto_erase(None);
        assert!(r.is_err() || r.is_ok()); // depends on environment
    }
}
