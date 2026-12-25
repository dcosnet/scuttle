//! TPM 2.0 key erasing via the `tpm2-tools` programs.
//!
//! The workflow is a crypto erase for volumes that are encrypted with a key
//! held in the TPM:
//!
//!   1. **Seal**: generate a random 64-byte volume key and seal it in the
//!      TPM under a persistent handle, optionally bound to PCR values
//!      (`seal_key`). The key is never written to disk.
//!   2. **Use**: unseal the key (`unseal_key`) and use it as the volume key,
//!      for example `scuttle tpm unseal --handle H | cryptsetup luksFormat
//!      --key-file=- /dev/sdX`.
//!   3. **Erase**: evict the persistent handle (`erase_key`). The TPM no
//!      longer holds the key, so the volume is unrecoverable unless another
//!      keyslot or a key backup exists.
//!
//! The programs (`tpm2_createprimary`, `tpm2_createpolicy`, `tpm2_create`,
//! `tpm2_load`, `tpm2_evictcontrol`, `tpm2_unseal`, `tpm2_getcap`,
//! `tpm2_pcrread`) are looked up in PATH at run time; a missing one gives
//! `TpmError::ToolNotFound`. The TPM is reached through the tools' default
//! TCTI, or the one named in `TPM2TOOLS_TCTI`.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TpmError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("tpm2 tool '{0}' not found in PATH; install tpm2-tools")]
    ToolNotFound(String),
    #[error("tpm2 tool '{tool}' exited with code {code}: {stderr}")]
    ToolFailed { tool: String, code: i32, stderr: String },
    #[error("TPM not present or not initialized")]
    TpmNotPresent,
    #[error("TPM key operation failed: {0}")]
    KeyOperationFailed(String),
    #[error("invalid argument: {0}")]
    Invalid(String),
}

/// Result of a TPM operation.
#[derive(Debug, Clone)]
pub struct TpmResult {
    pub operation: String,      // "erase"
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

/// A key sealed by `seal_key`.
#[derive(Debug, Clone)]
pub struct SealedKey {
    /// Persistent handle, e.g. "0x81010001".
    pub handle: String,
    /// PCR selection the key is bound to ("sha256:0,7"), empty if none.
    pub pcr_selection: String,
}

/// Length of the volume key `seal_key` generates.
pub const KEY_BYTES: usize = 64;

/// First persistent handle `seal_key` picks from when none is given (the
/// owner-hierarchy range of the TCG handle registry).
pub const HANDLE_BASE: u32 = 0x8101_0001;

/// Check if TPM 2.0 is present and functional.
pub fn detect_tpm() -> Result<bool, TpmError> {
    if std::env::var_os("TPM2TOOLS_TCTI").is_none() && !Path::new("/sys/class/tpm/tpm0").exists() {
        return Ok(false);
    }
    let output = Command::new(tool("tpm2_getcap")?).arg("properties-fixed").output()?;
    Ok(output.status.success())
}

/// Read current PCR values of `bank` (e.g. "sha256").
pub fn read_pcrs(bank: &str) -> Result<PcrInfo, TpmError> {
    if bank.is_empty() || !bank.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(TpmError::Invalid(format!("bad PCR bank '{bank}'")));
    }
    let output = run("tpm2_pcrread", Command::new(tool("tpm2_pcrread")?).arg(bank))?;
    let text = String::from_utf8_lossy(&output);
    Ok(PcrInfo { bank: bank.into(), pcrs: parse_pcrread(&text) })
}

/// Parse `tpm2_pcrread` output:
///
/// ```text
/// sha256:
///   0 : 0x0000...
///   7 : 0xABCD...
/// ```
fn parse_pcrread(text: &str) -> Vec<(u32, String)> {
    let mut pcrs = Vec::new();
    for line in text.lines() {
        let Some((idx, val)) = line.trim().split_once(':') else { continue };
        let (idx, val) = (idx.trim(), val.trim());
        if let Ok(idx) = idx.parse::<u32>() {
            if val.starts_with("0x") || val.starts_with("0X") {
                pcrs.push((idx, val.to_string()));
            }
        }
    }
    pcrs
}

/// Build a PCR selection string ("sha256:0,7"); empty input gives "".
pub fn pcr_selection(pcrs: &[u32]) -> Result<String, TpmError> {
    if pcrs.is_empty() {
        return Ok(String::new());
    }
    if let Some(bad) = pcrs.iter().find(|&&p| p > 23) {
        return Err(TpmError::Invalid(format!("PCR index {bad} is out of range 0-23")));
    }
    let list = pcrs.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",");
    Ok(format!("sha256:{list}"))
}

/// Parse a persistent handle ("0x81010001"); it must be in the persistent
/// range 0x81000000-0x81FFFFFF.
pub fn parse_handle(h: &str) -> Result<u32, TpmError> {
    let t = h.trim();
    let hex = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"))
        .ok_or_else(|| TpmError::Invalid(format!("handle '{h}' must be hex, like 0x81010001")))?;
    let v = u32::from_str_radix(hex, 16)
        .map_err(|_| TpmError::Invalid(format!("handle '{h}' is not hex")))?;
    if v >> 24 != 0x81 {
        return Err(TpmError::Invalid(format!("handle '{h}' is not a persistent handle (0x81xxxxxx)")));
    }
    Ok(v)
}

/// First handle at or above `HANDLE_BASE` that is not in `used`.
fn free_handle(used: &[String]) -> Result<u32, TpmError> {
    let used: Vec<u32> = used.iter().filter_map(|h| parse_handle(h).ok()).collect();
    (HANDLE_BASE..=0x81FF_FFFF).find(|h| !used.contains(h))
        .ok_or_else(|| TpmError::KeyOperationFailed("no free persistent handle".into()))
}

fn handle_present(handle: u32) -> Result<bool, TpmError> {
    Ok(list_persistent()?.iter().any(|(u, _)| parse_handle(u).ok() == Some(handle)))
}

/// A private scratch directory for TPM object files, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self, TpmError> {
        let mut nonce = [0u8; 8];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut nonce)?;
        let name: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("scuttle-tpm-{name}"));
        std::fs::create_dir(&dir)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        Ok(Scratch(dir))
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().into_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Seal a new random volume key in the TPM.
///
/// The key is created under an owner-hierarchy primary key, bound to
/// `pcrs` (SHA-256 bank) when that list is non-empty, and made persistent
/// at `handle`, or at the first free handle from `HANDLE_BASE` when `None`.
/// A handle already in use is refused.
pub fn seal_key(pcrs: &[u32], handle: Option<&str>) -> Result<SealedKey, TpmError> {
    let sel = pcr_selection(pcrs)?;
    let handle = match handle {
        Some(h) => {
            let v = parse_handle(h)?;
            if handle_present(v)? {
                return Err(TpmError::KeyOperationFailed(format!("handle 0x{v:08x} is already in use")));
            }
            v
        }
        None => {
            let used: Vec<String> = list_persistent()?.into_iter().map(|(h, _)| h).collect();
            free_handle(&used)?
        }
    };
    let handle = format!("0x{handle:08x}");

    let dir = Scratch::new()?;
    let primary = dir.path("primary.ctx");
    let policy = dir.path("policy.digest");
    let pubf = dir.path("seal.pub");
    let privf = dir.path("seal.priv");
    let ctx = dir.path("seal.ctx");

    run("tpm2_createprimary", Command::new(tool("tpm2_createprimary")?)
        .args(["-C", "o", "-g", "sha256", "-G", "ecc", "-c", &primary]))?;

    let mut create = Command::new(tool("tpm2_create")?);
    create.args(["-C", &primary, "-g", "sha256", "-u", &pubf, "-r", &privf, "-i", "-"]);
    if !sel.is_empty() {
        run("tpm2_createpolicy", Command::new(tool("tpm2_createpolicy")?)
            .args(["--policy-pcr", "-l", &sel, "-L", &policy]))?;
        // Policy-only access: no userwithauth, so the PCR policy is required.
        create.args(["-L", &policy, "-a", "fixedtpm|fixedparent|noda"]);
    }
    let mut key = [0u8; KEY_BYTES];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut key)?;
    let created = run_with_stdin("tpm2_create", &mut create, &key);
    key.iter_mut().for_each(|b| *b = 0);
    created?;

    run("tpm2_load", Command::new(tool("tpm2_load")?)
        .args(["-C", &primary, "-u", &pubf, "-r", &privf, "-c", &ctx]))?;
    run("tpm2_evictcontrol", Command::new(tool("tpm2_evictcontrol")?)
        .args(["-C", "o", "-c", &ctx, &handle]))?;
    Ok(SealedKey { handle, pcr_selection: sel })
}

/// Unseal the key at `handle`. `pcrs` must match the selection the key was
/// sealed with (empty for a key sealed without PCRs). The caller should
/// zero the returned buffer after use.
pub fn unseal_key(handle: &str, pcrs: &[u32]) -> Result<Vec<u8>, TpmError> {
    let h = format!("0x{:08x}", parse_handle(handle)?);
    let sel = pcr_selection(pcrs)?;
    let mut cmd = Command::new(tool("tpm2_unseal")?);
    cmd.args(["-c", &h]);
    let auth = format!("pcr:{sel}");
    if !sel.is_empty() {
        cmd.args(["-p", &auth]);
    }
    run("tpm2_unseal", &mut cmd)
}

/// Evict the persistent object at `handle`, destroying the key it holds.
/// The handle must exist; success means it is gone afterwards.
pub fn erase_key(handle: &str) -> Result<TpmResult, TpmError> {
    let v = parse_handle(handle)?;
    let h = format!("0x{v:08x}");
    if !handle_present(v)? {
        return Err(TpmError::KeyOperationFailed(format!("no persistent object at {h}")));
    }
    let output = Command::new(tool("tpm2_evictcontrol")?)
        .args(["-C", "o", "-c", &h])
        .stdin(Stdio::null())
        .output()?;
    let success = output.status.success() && !handle_present(v)?;
    let mut notes = vec![format!("Evicted TPM persistent handle {h}")];
    if !success {
        notes.push("handle is still present after tpm2_evictcontrol".into());
    }
    Ok(TpmResult {
        operation: "erase".into(),
        success,
        tool: "tpm2_evictcontrol".into(),
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
        notes,
    })
}

/// List the TPM's persistent handles as (handle, description) pairs. The
/// description is empty: `tpm2_getcap handles-persistent` reports handles.
pub fn list_persistent() -> Result<Vec<(String, String)>, TpmError> {
    let out = run("tpm2_getcap", Command::new(tool("tpm2_getcap")?).arg("handles-persistent"))?;
    Ok(parse_handles(&String::from_utf8_lossy(&out)))
}

/// Parse `tpm2_getcap handles-persistent` output, a YAML list:
///
/// ```text
/// - 0x81000001
/// - 0x81010001
/// ```
fn parse_handles(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(|l| l.trim().trim_start_matches('-').trim())
        .filter(|l| l.starts_with("0x") || l.starts_with("0X"))
        .map(|l| {
            let (h, d) = l.split_once(char::is_whitespace).unwrap_or((l, ""));
            (h.to_string(), d.trim().to_string())
        })
        .collect()
}

/// Crypto erase through the TPM: evict the key at `handle`.
pub fn tpm_crypto_erase(handle: &str) -> Result<TpmResult, TpmError> {
    erase_key(handle)
}

fn tool(name: &str) -> Result<PathBuf, TpmError> {
    which(name).ok_or_else(|| TpmError::ToolNotFound(name.into()))
}

fn failed(name: &str, out: &std::process::Output) -> TpmError {
    TpmError::ToolFailed {
        tool: name.into(),
        code: out.status.code().unwrap_or(-1),
        stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
    }
}

/// Run a tool; its stdout on success, ToolFailed otherwise.
fn run(name: &str, cmd: &mut Command) -> Result<Vec<u8>, TpmError> {
    let out = cmd.stdin(Stdio::null()).output()?;
    if out.status.success() { Ok(out.stdout) } else { Err(failed(name, &out)) }
}

/// Run a tool with `input` on its stdin.
fn run_with_stdin(name: &str, cmd: &mut Command, input: &[u8]) -> Result<Vec<u8>, TpmError> {
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    {
        let mut stdin = child.stdin.take().expect("piped stdin");
        stdin.write_all(input)?;
    }
    let out = child.wait_with_output()?;
    if out.status.success() { Ok(out.stdout) } else { Err(failed(name, &out)) }
}

fn which(tool: &str) -> Option<PathBuf> {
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
    fn parse_pcrread_parses_standard_format() {
        let text = "sha256:\n  0 : 0x0000000000000000000000000000000000000000000000000000000000000000\n  1 : 0x1234567890abcdef\n";
        let pcrs = parse_pcrread(text);
        assert_eq!(pcrs.len(), 2);
        assert_eq!(pcrs[0].0, 0);
        assert_eq!(pcrs[0].1, "0x0000000000000000000000000000000000000000000000000000000000000000");
        assert_eq!(pcrs[1].0, 1);
        assert!(pcrs[1].1.starts_with("0x1234"));
        assert!(parse_pcrread("no pcrs here\n").is_empty());
    }

    #[test]
    fn parse_handles_reads_yaml_list() {
        let h = parse_handles("- 0x81000001\n- 0x81010002\n");
        assert_eq!(h, vec![("0x81000001".to_string(), String::new()), ("0x81010002".to_string(), String::new())]);
        assert!(parse_handles("").is_empty());
    }

    #[test]
    fn handles_are_validated() {
        assert_eq!(parse_handle("0x81010001").unwrap(), 0x8101_0001);
        assert!(parse_handle("0x01000001").is_err(), "not persistent");
        assert!(parse_handle("81010001").is_err(), "needs 0x");
        assert!(parse_handle("0xZZ").is_err());
    }

    #[test]
    fn free_handle_skips_used_ones() {
        let used = vec!["0x81010001".to_string(), "0x81010002".to_string(), "0x81000001".to_string()];
        assert_eq!(free_handle(&used).unwrap(), 0x8101_0003);
        assert_eq!(free_handle(&[]).unwrap(), HANDLE_BASE);
    }

    #[test]
    fn pcr_selection_is_built_and_checked() {
        assert_eq!(pcr_selection(&[0, 7]).unwrap(), "sha256:0,7");
        assert_eq!(pcr_selection(&[]).unwrap(), "");
        assert!(pcr_selection(&[24]).is_err());
    }

    #[test]
    fn bad_bank_is_refused_before_running_a_tool() {
        assert!(matches!(read_pcrs("sha256;x"), Err(TpmError::Invalid(_))));
    }

    #[test]
    fn stdin_reaches_the_tool() {
        let out = run_with_stdin("cat", &mut Command::new("cat"), b"key-bytes").unwrap();
        assert_eq!(out, b"key-bytes");
        assert!(matches!(run("false", &mut Command::new("false")), Err(TpmError::ToolFailed { .. })));
    }

    #[test]
    fn scratch_dir_is_private_and_removed() {
        use std::os::unix::fs::PermissionsExt;
        let s = Scratch::new().unwrap();
        let p = s.0.clone();
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o700);
        drop(s);
        assert!(!p.exists());
    }
}
