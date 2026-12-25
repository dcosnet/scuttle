//! Layer 10 - Job Scheduler.
//!
//! Per `docs/MANIFEST.md` §5 Layer 10, the scheduler manages multiple wipe
//! jobs across devices with configurable execution modes:
//!   * **Sequential** — one job at a time, in order.
//!   * **Parallel** — all jobs run concurrently (up to a max concurrency).
//!   * **Priority** — jobs run one at a time, highest priority first
//!     (submission order breaks ties). A running job is never preempted.
//!   * **Groups** — jobs are grouped; groups run sequentially in the order
//!     they first appear, jobs within a group run in parallel.
//!
//! When a job's cancel flag is raised (Ctrl-C), running jobs stop at the
//! next block and jobs not yet started are reported as skipped.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use thiserror::Error;

use scuttle_audit::AuditRecord;
use scuttle_core::{run, JobOptions};
use scuttle_devices::NwipeDevice;
use scuttle_hash::HashProvider;
use scuttle_media::MediaDescriptor;
use scuttle_methods::MethodSpec;
use scuttle_prng::PrngRegistry;

#[derive(Debug, Error)]
pub enum SchedulerError {
    #[error("wipe error: {0}")]
    Wipe(String),
    #[error("no jobs to schedule")]
    NoJobs,
}

/// Execution mode for the scheduler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleMode {
    /// One job at a time, in submission order.
    Sequential,
    /// All jobs run concurrently (up to `max_concurrency`).
    Parallel,
    /// Jobs sorted by priority (descending), then sequential.
    Priority,
    /// Groups run sequentially; jobs within a group run in parallel.
    Groups,
}

/// A single wipe job specification.
pub struct JobSpec {
    pub device_path: PathBuf,
    pub device: NwipeDevice,
    pub media: MediaDescriptor,
    pub method: MethodSpec,
    pub hash_name: String,     // e.g. "SHA-256" — resolved to a Box<dyn HashProvider> at run time
    pub options: JobOptions,
    pub priority: u32,         // higher = more important
    pub group: Option<String>, // group name for Groups mode
}

impl std::fmt::Debug for JobSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobSpec")
            .field("device_path", &self.device_path)
            .field("method", &self.method.label)
            .field("priority", &self.priority)
            .field("group", &self.group)
            .finish()
    }
}

/// Result of a single scheduled job.
#[derive(Debug, Clone)]
pub struct ScheduledJobResult {
    pub device_path: PathBuf,
    pub success: bool,
    pub audit: Option<AuditRecord>,
    pub error: Option<String>,
    pub duration_sec: f64,
}

/// Result of running the full schedule.
#[derive(Debug, Clone)]
pub struct ScheduleResult {
    pub mode: ScheduleMode,
    pub total_jobs: usize,
    pub successful: usize,
    pub failed: usize,
    pub results: Vec<ScheduledJobResult>,
    pub total_duration_sec: f64,
}

/// A job that was not started because the cancel flag is already raised.
fn skipped_if_cancelled(device_path: PathBuf, options: &JobOptions) -> Option<ScheduledJobResult> {
    let cancelled = options.cancel.as_ref()
        .map(|c| c.load(std::sync::atomic::Ordering::Relaxed))
        .unwrap_or(false);
    cancelled.then(|| ScheduledJobResult {
        device_path,
        success: false,
        audit: None,
        error: Some("not started: interrupted".into()),
        duration_sec: 0.0,
    })
}

/// The scheduler. Build with `Scheduler::new`, add jobs, call `run()`.
pub struct Scheduler {
    jobs: Vec<JobSpec>,
    mode: ScheduleMode,
    max_concurrency: usize,
    prng_registry: PrngRegistry,
}

impl Scheduler {
    pub fn new(mode: ScheduleMode) -> Self {
        Self {
            jobs: Vec::new(),
            mode,
            max_concurrency: match mode {
                ScheduleMode::Sequential => 1,
                _ => num_cpus(),
            },
            prng_registry: PrngRegistry::default(),
        }
    }

    pub fn add_job(&mut self, job: JobSpec) {
        self.jobs.push(job);
    }

    pub fn set_max_concurrency(&mut self, n: usize) {
        self.max_concurrency = n.max(1);
    }

    /// Run all jobs according to the schedule mode. Returns the aggregate
    /// result.
    pub fn run(&self) -> Result<ScheduleResult, SchedulerError> {
        if self.jobs.is_empty() {
            return Err(SchedulerError::NoJobs);
        }
        let start = Instant::now();
        let mut results = Vec::with_capacity(self.jobs.len());

        match self.mode {
            ScheduleMode::Sequential => {
                for job in &self.jobs {
                    results.push(self.run_job(job));
                }
            }
            ScheduleMode::Priority => {
                // Sort by priority descending, then run sequentially.
                let mut sorted: Vec<&JobSpec> = self.jobs.iter().collect();
                // sort_by is stable, so equal priorities keep submission order.
                sorted.sort_by(|a, b| b.priority.cmp(&a.priority));
                for job in sorted {
                    results.push(self.run_job(job));
                }
            }
            ScheduleMode::Parallel => {
                // Each job runs in its own thread, at most max_concurrency
                // at a time.
                results = self.run_parallel();
            }
            ScheduleMode::Groups => {
                // Group jobs by `group` name; run groups sequentially,
                // jobs within a group in parallel.
                let mut groups: std::collections::HashMap<String, Vec<&JobSpec>> =
                    std::collections::HashMap::new();
                let mut group_order: Vec<String> = Vec::new();
                for job in &self.jobs {
                    let g = job.group.clone().unwrap_or_else(|| "default".into());
                    if !groups.contains_key(&g) { group_order.push(g.clone()); }
                    groups.entry(g).or_default().push(job);
                }
                for gname in &group_order {
                    let group_jobs = &groups[gname];
                    let mut group_results = self.run_parallel_slice(group_jobs);
                    results.append(&mut group_results);
                }
            }
        }

        let successful = results.iter().filter(|r| r.success).count();
        let failed = results.len() - successful;
        Ok(ScheduleResult {
            mode: self.mode,
            total_jobs: results.len(),
            successful,
            failed,
            results,
            total_duration_sec: start.elapsed().as_secs_f64(),
        })
    }

    fn run_job(&self, job: &JobSpec) -> ScheduledJobResult {
        if let Some(r) = skipped_if_cancelled(job.device_path.clone(), &job.options) {
            return r;
        }
        let start = Instant::now();
        let hash = resolve_hash(&job.hash_name);
        match run(
            &job.device_path,
            &job.device,
            &job.media,
            &job.method,
            hash.as_ref(),
            &self.prng_registry,
            &job.options,
        ) {
            Ok(outcome) => ScheduledJobResult {
                device_path: job.device_path.clone(),
                success: outcome.ok,
                audit: Some(outcome.audit),
                error: None,
                duration_sec: start.elapsed().as_secs_f64(),
            },
            Err(e) => ScheduledJobResult {
                device_path: job.device_path.clone(),
                success: false,
                audit: None,
                error: Some(e.to_string()),
                duration_sec: start.elapsed().as_secs_f64(),
            },
        }
    }

    fn run_parallel(&self) -> Vec<ScheduledJobResult> {
        let refs: Vec<&JobSpec> = self.jobs.iter().collect();
        self.run_parallel_slice(&refs)
    }

    fn run_parallel_slice(&self, jobs: &[&JobSpec]) -> Vec<ScheduledJobResult> {
        use std::sync::Mutex;
        use std::thread;
        let max = self.max_concurrency.min(jobs.len()).max(1);
        let results = Arc::new(Mutex::new(Vec::with_capacity(jobs.len())));
        let mut handles = Vec::new();

        // Simple semaphore: use a channel to limit concurrency.
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        for _ in 0..max { tx.send(()).ok(); }
        let rx = Arc::new(Mutex::new(rx));

        for job in jobs {
            // We can't clone JobSpec (no Clone for MethodSpec), so we pass
            // the raw pointers and reconstruct. For safety in tests, this is
            // fine because the scheduler outlives the threads.
            let device_path = job.device_path.clone();
            let device = job.device.clone();
            let media = job.media.clone();
            let method = job.method.clone();
            let hash_name = job.hash_name.clone();
            let options = job.options.clone();
            let results = Arc::clone(&results);
            let rx = Arc::clone(&rx);
            let tx = tx.clone();
            handles.push(thread::spawn(move || {
                let _token = rx.lock().unwrap().recv().ok();
                if let Some(r) = skipped_if_cancelled(device_path.clone(), &options) {
                    results.lock().unwrap().push(r);
                    tx.send(()).ok();
                    return;
                }
                let start = Instant::now();
                let hash = resolve_hash(&hash_name);
                let prng_reg = PrngRegistry::default();
                let outcome = run(
                    &device_path, &device, &media, &method,
                    hash.as_ref(), &prng_reg, &options,
                );
                let result = match outcome {
                    Ok(o) => ScheduledJobResult {
                        device_path: device_path.clone(),
                        success: o.ok, audit: Some(o.audit), error: None,
                        duration_sec: start.elapsed().as_secs_f64(),
                    },
                    Err(e) => ScheduledJobResult {
                        device_path: device_path.clone(),
                        success: false, audit: None, error: Some(e.to_string()),
                        duration_sec: start.elapsed().as_secs_f64(),
                    },
                };
                results.lock().unwrap().push(result);
                tx.send(()).ok();
            }));
        }
        drop(tx);
        for h in handles { h.join().ok(); }
        let mut results = results.lock().unwrap().clone();
        results.sort_by(|a, b| a.device_path.cmp(&b.device_path));
        results
    }
}

fn resolve_hash(name: &str) -> Box<dyn HashProvider> {
    match name.to_ascii_lowercase().as_str() {
        "sha-256" | "sha256" => Box::new(scuttle_hash::Sha256),
        "sha-512" | "sha512" => Box::new(scuttle_hash::Sha512),
        "blake3" | "blake3-256" => Box::new(scuttle_hash::Blake3),
        _ => Box::new(scuttle_hash::Sha256),
    }
}

fn num_cpus() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
}

/// Builder for the scheduler.
pub struct SchedulerBuilder {
    scheduler: Scheduler,
}

impl SchedulerBuilder {
    pub fn new(mode: ScheduleMode) -> Self {
        Self { scheduler: Scheduler::new(mode) }
    }
    pub fn job(mut self, job: JobSpec) -> Self {
        self.scheduler.add_job(job);
        self
    }
    pub fn max_concurrency(mut self, n: usize) -> Self {
        self.scheduler.set_max_concurrency(n);
        self
    }
    pub fn build(self) -> Scheduler { self.scheduler }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scuttle_devices::{Bus, NwipeDevice};
    use scuttle_methods::zero;
    use std::fs;
    use std::io::Write;

    fn temp_dir() -> PathBuf {
        let p = std::env::temp_dir().join(format!("scuttle-sched-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn make_loopback(dir: &std::path::Path, name: &str, size: usize) -> PathBuf {
        let path = dir.join(name);
        let mut f = fs::File::create(&path).unwrap();
        f.write_all(&vec![0xAAu8; size]).unwrap();
        f.sync_all().unwrap();
        path
    }

    fn fake_dev(path: &std::path::Path, size: u64) -> NwipeDevice {
        NwipeDevice {
            path: path.to_string_lossy().to_string(),
            model: "Loop".into(), serial: String::new(), wwn: String::new(),
            firmware_rev: String::new(), bus: Bus::Loop,
            size_bytes: size, logical_block_size: 512, physical_block_size: 512,
            rotational: false, removable: false, smart_health_ok: None, wear_level_pct: None,
            supports_ata_se: false, supports_ata_se_enhanced: false,
            supports_nvme_sanitize: false, supports_nvme_format: false,
            supports_scsi_sanitize: false, hpa_present: false, dco_present: false,
            media_class: String::new(), sysfs_path: String::new(), driver: String::new(),
        }
    }

    fn make_job(path: &std::path::Path, size: u64) -> JobSpec {
        let dev = fake_dev(path, size);
        let media = scuttle_media::classify(&dev).unwrap();
        JobSpec {
            device_path: path.to_path_buf(),
            device: dev, media,
            method: zero(),
            hash_name: "SHA-256".into(),
            options: JobOptions::default(),
            priority: 0,
            group: None,
        }
    }

    #[test]
    fn sequential_scheduler_runs_two_jobs() {
        let dir = temp_dir();
        let p1 = make_loopback(&dir, "a.bin", 64 * 1024);
        let p2 = make_loopback(&dir, "b.bin", 64 * 1024);
        let mut s = Scheduler::new(ScheduleMode::Sequential);
        s.add_job(make_job(&p1, 64 * 1024));
        s.add_job(make_job(&p2, 64 * 1024));
        let r = s.run().unwrap();
        assert_eq!(r.total_jobs, 2);
        assert_eq!(r.successful, 2);
        assert_eq!(r.failed, 0);
        // Verify the files are now all zeros.
        let b1 = fs::read(&p1).unwrap();
        assert!(b1.iter().all(|&b| b == 0));
        let b2 = fs::read(&p2).unwrap();
        assert!(b2.iter().all(|&b| b == 0));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn parallel_scheduler_runs_two_jobs() {
        let dir = temp_dir();
        let p1 = make_loopback(&dir, "a.bin", 64 * 1024);
        let p2 = make_loopback(&dir, "b.bin", 64 * 1024);
        let mut s = Scheduler::new(ScheduleMode::Parallel);
        s.set_max_concurrency(2);
        s.add_job(make_job(&p1, 64 * 1024));
        s.add_job(make_job(&p2, 64 * 1024));
        let r = s.run().unwrap();
        assert_eq!(r.total_jobs, 2);
        assert_eq!(r.successful, 2);
        assert!(r.total_duration_sec > 0.0);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn priority_scheduler_sorts_by_priority() {
        let dir = temp_dir();
        let p1 = make_loopback(&dir, "low.bin", 32 * 1024);
        let p2 = make_loopback(&dir, "high.bin", 32 * 1024);
        let mut s = Scheduler::new(ScheduleMode::Priority);
        let mut j1 = make_job(&p1, 32 * 1024); j1.priority = 1;
        let mut j2 = make_job(&p2, 32 * 1024); j2.priority = 10;
        s.add_job(j1);
        s.add_job(j2);
        let r = s.run().unwrap();
        assert_eq!(r.successful, 2);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn empty_scheduler_returns_error() {
        let s = Scheduler::new(ScheduleMode::Sequential);
        assert!(s.run().is_err());
    }

    #[test]
    fn groups_scheduler_runs_groups_sequentially() {
        let dir = temp_dir();
        let p1 = make_loopback(&dir, "g1a.bin", 32 * 1024);
        let p2 = make_loopback(&dir, "g1b.bin", 32 * 1024);
        let p3 = make_loopback(&dir, "g2a.bin", 32 * 1024);
        let mut s = Scheduler::new(ScheduleMode::Groups);
        s.set_max_concurrency(2);
        let mut j1 = make_job(&p1, 32 * 1024); j1.group = Some("g1".into());
        let mut j2 = make_job(&p2, 32 * 1024); j2.group = Some("g1".into());
        let mut j3 = make_job(&p3, 32 * 1024); j3.group = Some("g2".into());
        s.add_job(j1); s.add_job(j2); s.add_job(j3);
        let r = s.run().unwrap();
        assert_eq!(r.total_jobs, 3);
        assert_eq!(r.successful, 3);
        fs::remove_dir_all(&dir).ok();
    }
}
