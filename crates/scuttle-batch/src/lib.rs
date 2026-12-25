//! Batch mode spec parser.
//!
//! Parses a YAML or JSON batch specification file that describes multiple
//! wipe jobs. The file format is:
//!
//! ```yaml
//! mode: parallel          # sequential | parallel | priority | groups
//! max_concurrency: 4      # for parallel/groups mode
//! jobs:
//!   - device: /dev/sda
//!     method: dod
//!     prng: chacha20
//!     hash: sha-256
//!     verify: final
//!     rounds: 1
//!     priority: 10        # for priority mode
//!     group: fleet-a      # for groups mode
//!     noblank: false
//!   - device: /dev/sdb
//!     method: gutmann
//!     hash: blake3
//!     verify: every
//! certificate: json       # none|json|pdf|xml|csv|html|yaml|both|all (default json)
//! out_dir: ./certs        # where certificates go (default: current directory)
//! ```
//!
//! `scuttle batch` refuses to touch a real block device unless it is given
//! `--i-know-this-destroys-data`, and refuses mounted devices.

use std::path::Path;
use serde::Deserialize;
use thiserror::Error;

use scuttle_devices::{Bus, NwipeDevice};
use scuttle_methods::{by_name as method_by_name, MethodSpec};
use scuttle_scheduler::{JobSpec, ScheduleMode, Scheduler};
use scuttle_core::JobOptions;
use std::sync::Arc;

#[derive(Debug, Error)]
pub enum BatchError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("YAML parse error: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unknown method '{0}'")]
    UnknownMethod(String),
    #[error("unknown schedule mode '{0}'")]
    UnknownMode(String),
    #[error("unknown verify level '{0}'")]
    UnknownVerify(String),
    #[error("unknown PRNG '{0}'")]
    UnknownPrng(String),
}

/// Parsed batch spec.
#[derive(Debug, Clone, Deserialize)]
pub struct BatchSpec {
    pub mode: String,
    #[serde(default)]
    pub max_concurrency: Option<usize>,
    pub jobs: Vec<BatchJob>,
    /// Certificate format(s) written per job (default "json").
    #[serde(default)]
    pub certificate: Option<String>,
    /// Directory for the certificates (default: current directory).
    #[serde(default)]
    pub out_dir: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BatchJob {
    pub device: String,
    pub method: String,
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
    pub priority: Option<u32>,
    #[serde(default)]
    pub group: Option<String>,
}

impl BatchSpec {
    /// Parse a YAML batch spec.
    pub fn from_yaml(yaml: &str) -> Result<Self, BatchError> {
        Ok(serde_yaml::from_str(yaml)?)
    }

    /// Parse a JSON batch spec.
    pub fn from_json(json: &str) -> Result<Self, BatchError> {
        Ok(serde_json::from_str(json)?)
    }

    /// Load from a file (auto-detects YAML vs JSON by extension).
    pub fn from_file(path: &Path) -> Result<Self, BatchError> {
        let text = std::fs::read_to_string(path)?;
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        match ext {
            "json" => Self::from_json(&text),
            _ => Self::from_yaml(&text),
        }
    }

    /// Resolve the schedule mode.
    pub fn schedule_mode(&self) -> Result<ScheduleMode, BatchError> {
        Ok(match self.mode.to_ascii_lowercase().as_str() {
            "sequential" => ScheduleMode::Sequential,
            "parallel" => ScheduleMode::Parallel,
            "priority" => ScheduleMode::Priority,
            "groups" => ScheduleMode::Groups,
            other => return Err(BatchError::UnknownMode(other.into())),
        })
    }

    /// Build a `Scheduler` from this spec. Each job's device is looked up in
    /// `/sys/block` enumeration; if not found, a synthetic descriptor is
    /// created from the file metadata.
    pub fn build_scheduler(&self) -> Result<Scheduler, BatchError> {
        self.build_scheduler_with_cancel(None)
    }

    /// Like `build_scheduler`, with a cancel flag shared by every job.
    pub fn build_scheduler_with_cancel(
        &self,
        cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    ) -> Result<Scheduler, BatchError> {
        let mode = self.schedule_mode()?;
        let mut scheduler = Scheduler::new(mode);
        if let Some(mc) = self.max_concurrency {
            scheduler.set_max_concurrency(mc);
        }
        let devs = scuttle_devices::enumerate().unwrap_or_default();
        for bj in &self.jobs {
            let dev_path = std::path::PathBuf::from(&bj.device);
            let dev = devs.iter()
                .find(|d| std::path::Path::new(&d.path) == dev_path)
                .cloned()
                .unwrap_or_else(|| {
                    // Fallback: create a synthetic descriptor.
                    let meta = std::fs::metadata(&dev_path).ok();
                    NwipeDevice {
                        path: bj.device.clone(),
                        model: "BatchDevice".into(), serial: String::new(),
                        wwn: String::new(), firmware_rev: String::new(),
                        bus: Bus::Loop,
                        size_bytes: meta.map(|m| m.len()).unwrap_or(0),
                        logical_block_size: 512, physical_block_size: 512,
                        rotational: false, removable: false,
                        smart_health_ok: None, wear_level_pct: None,
                        supports_ata_se: false, supports_ata_se_enhanced: false,
                        supports_nvme_sanitize: false, supports_nvme_format: false,
                        supports_scsi_sanitize: false,
                        hpa_present: false, dco_present: false,
                        media_class: String::new(), sysfs_path: String::new(),
                        driver: String::new(),
                    }
                });
            let media = scuttle_media::classify(&dev)
                .unwrap_or_else(|_| scuttle_media::MediaDescriptor {
                    media_class: "virtual".into(), media_subclass: "virtual".into(),
                    recommends_clear: true, recommends_purge: false,
                    recommends_destroy: false, purge_method: scuttle_media::PurgeMethod::None,
                    overwrite_recommended_after_purge: false,
                    rationale: "batch job".into(),
                });
            let prng: Arc<dyn scuttle_prng::PrngProvider> = match &bj.prng {
                Some(name) => scuttle_prng::arc_by_name(name)
                    .ok_or_else(|| BatchError::UnknownPrng(name.clone()))?,
                None => scuttle_prng::default_provider(),
            };
            let method: MethodSpec = method_by_name(&bj.method, prng)
                .ok_or_else(|| BatchError::UnknownMethod(bj.method.clone()))?;
            let hash_name = bj.hash.clone().unwrap_or_else(|| "SHA-256".into());
            let verify_str = bj.verify.as_deref().unwrap_or("final");
            let verify = match verify_str.to_ascii_lowercase().as_str() {
                "none" | "off" => scuttle_verify::VerifyLevel::None,
                "final" | "last" => scuttle_verify::VerifyLevel::FinalPass,
                "every" | "all" => scuttle_verify::VerifyLevel::EveryPass,
                "spot" => scuttle_verify::VerifyLevel::Spot5Pct,
                "entire" => scuttle_verify::VerifyLevel::EntireDevice,
                "statistical" | "full" => scuttle_verify::VerifyLevel::FullStatistical,
                other => return Err(BatchError::UnknownVerify(other.into())),
            };
            let opts = JobOptions {
                io_block: 4 * 1024 * 1024,
                verify,
                noblank: bj.noblank.unwrap_or(false),
                rounds: bj.rounds.unwrap_or(1),
                on_progress: None,
                firmware_erase: None,
                cancel: cancel.clone(),
                ..Default::default()
            };
            scheduler.add_job(JobSpec {
                device_path: dev_path,
                device: dev, media,
                method, hash_name: hash_name, options: opts,
                priority: bj.priority.unwrap_or(0),
                group: bj.group.clone(),
            });
        }
        Ok(scheduler)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_yaml_batch() {
        let yaml = r#"
mode: sequential
jobs:
  - device: /dev/null
    method: zero
    hash: sha-256
"#;
        let spec = BatchSpec::from_yaml(yaml).unwrap();
        assert_eq!(spec.mode, "sequential");
        assert_eq!(spec.jobs.len(), 1);
        assert_eq!(spec.jobs[0].device, "/dev/null");
        assert_eq!(spec.jobs[0].method, "zero");
    }

    #[test]
    fn parse_json_batch() {
        let json = r#"{"mode":"parallel","max_concurrency":4,"jobs":[{"device":"/dev/null","method":"dod","hash":"sha-256","priority":5}]}"#;
        let spec = BatchSpec::from_json(json).unwrap();
        assert_eq!(spec.mode, "parallel");
        assert_eq!(spec.max_concurrency, Some(4));
        assert_eq!(spec.jobs.len(), 1);
        assert_eq!(spec.jobs[0].priority, Some(5));
    }

    #[test]
    fn schedule_mode_resolves() {
        let spec = BatchSpec { mode: "parallel".into(), max_concurrency: None, jobs: vec![], certificate: None, out_dir: None };
        assert_eq!(spec.schedule_mode().unwrap(), ScheduleMode::Parallel);
    }

    #[test]
    fn unknown_mode_returns_error() {
        let spec = BatchSpec { mode: "nonexistent".into(), max_concurrency: None, jobs: vec![], certificate: None, out_dir: None };
        assert!(spec.schedule_mode().is_err());
    }

    #[test]
    fn build_scheduler_from_yaml() {
        let dir = std::env::temp_dir().join(format!("scuttle-batch-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a.bin");
        std::fs::write(&path, &vec![0xAAu8; 32 * 1024]).unwrap();
        let yaml = format!(r#"
mode: sequential
jobs:
  - device: {}
    method: zero
    hash: sha-256
"#, path.display());
        let spec = BatchSpec::from_yaml(&yaml).unwrap();
        let scheduler = spec.build_scheduler().unwrap();
        let result = scheduler.run().unwrap();
        assert_eq!(result.total_jobs, 1);
        assert_eq!(result.successful, 1);
        // Verify the file is zeroed.
        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes.iter().all(|&b| b == 0));
        std::fs::remove_dir_all(&dir).ok();
    }
}
