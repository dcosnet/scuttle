//! SMART data + drive health status reader.
//!
//! Reads SMART attributes, temperature, wear-level, and error logs from
//! block devices via `smartctl --json --all <device>`. The JSON output is
//! parsed into a strongly-typed `SmartData` struct.
//!
//! The parsed health and wear level fill `NwipeDevice.smart_health_ok` and
//! `NwipeDevice.wear_level_pct` during the capability probe, and are shown
//! by `scuttle smart` and the JSON API `smart` command.

use std::path::Path;
use std::process::Command;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SmartError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("smartctl not found in PATH; install smartmontools")]
    ToolNotFound,
    #[error("smartctl exited with code {code}: {stderr}")]
    ToolFailed { code: i32, stderr: String },
    #[error("JSON parse error: {0}")]
    Parse(#[from] serde_json::Error),
}

/// Parsed SMART data from `smartctl --json --all`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SmartData {
    /// Overall SMART health status: true = passed, false = failing.
    #[serde(default)]
    pub smart_status: SmartStatus,
    /// Drive temperature in Celsius (if available).
    #[serde(default)]
    pub temperature: Temperature,
    /// NVMe-specific health info (if NVMe).
    #[serde(default)]
    pub nvme_smart_health_information_log: Option<NvmeHealth>,
    /// ATA SMART attributes (if ATA/SATA).
    #[serde(default)]
    pub ata_smart_attributes: Option<AtaSmartAttributes>,
    /// Drive model.
    #[serde(default)]
    pub model_name: Option<String>,
    /// Drive serial number.
    #[serde(default)]
    pub serial_number: Option<String>,
    /// Drive firmware version.
    #[serde(default)]
    pub firmware_version: Option<String>,
    /// Total logical block size.
    #[serde(default)]
    pub logical_block_size: Option<u64>,
    /// User capacity in bytes.
    #[serde(default)]
    pub user_capacity: Option<UserCapacity>,
    /// Rotation rate (RPM). 0 = SSD, -1 = unknown.
    #[serde(default)]
    pub rotation_rate: Option<i64>,
    /// SMART error log (truncated summary).
    #[serde(default)]
    pub ata_smart_error_log: Option<ErrorLog>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct SmartStatus {
    /// 0 = passed, non-zero = failing.
    #[serde(default)]
    pub passed: u8,
    /// Bitmask of failing attributes.
    #[serde(default)]
    pub failing_lba: Option<u64>,
}

impl SmartStatus {
    pub fn ok(&self) -> bool { self.passed == 0 }
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct Temperature {
    #[serde(default)]
    pub current: Option<i64>,
    #[serde(default)]
    pub highest: Option<i64>,
    #[serde(default)]
    pub lowest: Option<i64>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct NvmeHealth {
    /// Remaining SSD life percentage (0–100).
    #[serde(default, rename = "percentage_used")]
    pub percentage_used: Option<f64>,
    /// Total data units written (in 512-byte units).
    #[serde(default, rename = "data_units_written")]
    pub data_units_written: Option<u64>,
    /// Total data units read (in 512-byte units).
    #[serde(default, rename = "data_units_read")]
    pub data_units_read: Option<u64>,
    /// Power-on hours.
    #[serde(default, rename = "power_on_hours")]
    pub power_on_hours: Option<u64>,
    /// Power cycle count.
    #[serde(default, rename = "power_cycles")]
    pub power_cycles: Option<u64>,
    /// Critical warning bitmap.
    #[serde(default, rename = "critical_warning")]
    pub critical_warning: Option<u8>,
    /// Available spare percentage.
    #[serde(default, rename = "available_spare")]
    pub available_spare: Option<u8>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct AtaSmartAttributes {
    #[serde(default)]
    pub table: Vec<AtaSmartAttribute>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct AtaSmartAttribute {
    pub id: u8,
    pub name: String,
    #[serde(default)]
    pub value: u64,
    #[serde(default)]
    pub worst: u64,
    #[serde(default)]
    pub threshold: u64,
    #[serde(default)]
    pub raw: RawValue,
    #[serde(default)]
    pub when_failed: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct RawValue {
    #[serde(default)]
    pub value: u64,
    #[serde(default)]
    pub string: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct UserCapacity {
    pub bytes: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct ErrorLog {
    #[serde(default)]
    pub summary: ErrorLogSummary,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct ErrorLogSummary {
    #[serde(default)]
    pub count: u64,
}

impl SmartData {
    /// Read SMART data from a block device via `smartctl --json --all`.
    pub fn read(device: &Path) -> Result<Self, SmartError> {
        let smartctl = which("smartctl").ok_or(SmartError::ToolNotFound)?;
        let output = Command::new(smartctl)
            .args(["--json", "--all"])
            .arg(device)
            .output()?;
        // smartctl exits with a bitmask: bit 0 = command failed, bit 1 = device
        // open failed, bit 2 = checksum error, etc. We still parse the JSON
        // even on non-zero exit because the SMART data is still there.
        if output.stdout.is_empty() && !output.stderr.is_empty() {
            return Err(SmartError::ToolFailed {
                code: output.status.code().unwrap_or(-1),
                stderr: String::from_utf8_lossy(&output.stderr).to_string(),
            });
        }
        // Bits 0 (command line did not parse) and 1 (device open failed)
        // mean there is no SMART data at all; the higher bits report drive
        // conditions and come with valid data.
        let code = output.status.code().unwrap_or(-1);
        if code < 0 || code & 0x3 != 0 {
            let v: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_default();
            let msgs: Vec<String> = v["smartctl"]["messages"].as_array().map(|a| {
                a.iter().filter_map(|m| m["string"].as_str().map(str::to_string)).collect()
            }).unwrap_or_default();
            let detail = if msgs.is_empty() {
                String::from_utf8_lossy(&output.stderr).trim().to_string()
            } else {
                msgs.join("; ")
            };
            return Err(SmartError::ToolFailed { code, stderr: detail });
        }
        let data: SmartData = serde_json::from_slice(&output.stdout)?;
        Ok(data)
    }

    /// SSD wear-level percentage (0–100, where 100 = new). Returns None if
    /// not available (e.g. HDD or unsupported).
    pub fn wear_level_pct(&self) -> Option<i32> {
        if let Some(nvme) = &self.nvme_smart_health_information_log {
            if let Some(used) = nvme.percentage_used {
                return Some((100.0 - used).max(0.0) as i32);
            }
        }
        // For ATA SSDs, wear is in attribute 231 (SSD Life Left) or 173 (Wear
        // Leveling Count).
        if let Some(ata) = &self.ata_smart_attributes {
            for attr in &ata.table {
                if attr.id == 231 || attr.name.contains("Life Left") || attr.name.contains("Wear") {
                    return Some(attr.value as i32);
                }
            }
        }
        None
    }

    /// Drive temperature in Celsius, or None.
    pub fn temperature_celsius(&self) -> Option<i64> {
        self.temperature.current
    }

    /// Overall health: true = OK, false = failing.
    pub fn health_ok(&self) -> bool {
        if !self.smart_status.ok() { return false; }
        if let Some(nvme) = &self.nvme_smart_health_information_log {
            if let Some(cw) = nvme.critical_warning {
                if cw != 0 { return false; }
            }
        }
        true
    }

    /// Number of SMART errors logged.
    pub fn error_count(&self) -> u64 {
        self.ata_smart_error_log.as_ref()
            .map(|e| e.summary.count)
            .unwrap_or(0)
    }
}

/// Check if a binary exists in PATH.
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
    fn smart_status_ok_when_passed_zero() {
        let s = SmartStatus { passed: 0, failing_lba: None };
        assert!(s.ok());
    }

    #[test]
    fn smart_status_fails_when_nonzero() {
        let s = SmartStatus { passed: 1, failing_lba: Some(12345) };
        assert!(!s.ok());
    }

    #[test]
    fn nvme_wear_level_inverts_percentage_used() {
        let mut data = SmartData {
            smart_status: SmartStatus::default(),
            temperature: Temperature::default(),
            nvme_smart_health_information_log: Some(NvmeHealth {
                percentage_used: Some(25.0),
                data_units_written: None,
                data_units_read: None,
                power_on_hours: None,
                power_cycles: None,
                critical_warning: Some(0),
                available_spare: None,
            }),
            ata_smart_attributes: None,
            model_name: None,
            serial_number: None,
            firmware_version: None,
            logical_block_size: None,
            user_capacity: None,
            rotation_rate: None,
            ata_smart_error_log: None,
        };
        // 25% used → 75% remaining.
        assert_eq!(data.wear_level_pct(), Some(75));
        // 100% used → 0% remaining.
        data.nvme_smart_health_information_log.as_mut().unwrap().percentage_used = Some(100.0);
        assert_eq!(data.wear_level_pct(), Some(0));
    }

    #[test]
    fn health_ok_with_no_critical_warning() {
        let data = SmartData {
            smart_status: SmartStatus { passed: 0, failing_lba: None },
            temperature: Temperature::default(),
            nvme_smart_health_information_log: Some(NvmeHealth {
                percentage_used: None,
                data_units_written: None,
                data_units_read: None,
                power_on_hours: None,
                power_cycles: None,
                critical_warning: Some(0),
                available_spare: None,
            }),
            ata_smart_attributes: None,
            model_name: None,
            serial_number: None,
            firmware_version: None,
            logical_block_size: None,
            user_capacity: None,
            rotation_rate: None,
            ata_smart_error_log: None,
        };
        assert!(data.health_ok());
    }

    #[test]
    fn health_fails_with_critical_warning() {
        let data = SmartData {
            smart_status: SmartStatus { passed: 0, failing_lba: None },
            temperature: Temperature::default(),
            nvme_smart_health_information_log: Some(NvmeHealth {
                percentage_used: None,
                data_units_written: None,
                data_units_read: None,
                power_on_hours: None,
                power_cycles: None,
                critical_warning: Some(0x02),  // available spare < threshold
                available_spare: None,
            }),
            ata_smart_attributes: None,
            model_name: None,
            serial_number: None,
            firmware_version: None,
            logical_block_size: None,
            user_capacity: None,
            rotation_rate: None,
            ata_smart_error_log: None,
        };
        assert!(!data.health_ok());
    }

    #[test]
    fn read_returns_error_without_smartctl() {
        // Without smartctl: ToolNotFound. With it: /dev/null cannot be
        // opened as a drive, so smartctl sets exit bit 1 and read() fails.
        let r = SmartData::read(Path::new("/dev/null"));
        assert!(r.is_err());
    }
}
