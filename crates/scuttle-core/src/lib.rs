//! Layer 3 - Wipe Engine
//!
//! Execute a sanitization job against a device, given a `MethodSpec` (which
//! the policy engine produces for modern profiles). See `docs/MANIFEST.md`
//! §5 Layer 3.
//!
//!   * Run the method's passes (static pattern, PRNG stream) for N rounds,
//!     then a final zero blank unless `noblank` is set.
//!   * Visit blocks forward, reverse or in a seeded scatter order.
//!   * Buffered or O_DIRECT I/O, a configurable fdatasync interval, retries
//!     and a choice between aborting on, or recording, bad blocks.
//!   * Verify none / the last pass / every pass / a 5% spot check / the
//!     entire device / entire device plus byte statistics.
//!   * Report progress after every block and stop at the next block
//!     boundary when the cancel flag is raised (see [`signals`]).
//!   * Host-managed zoned drives (SMR, ZNS): zones are reset before every
//!     pass and written forward with direct I/O, as the drive requires.
//!   * Bind everything into an `AuditRecord` (Layer 7); an interrupted job
//!     still yields a record, with result "aborted".

pub mod signals;

use std::fs::{File, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Instant;

use thiserror::Error;

use scuttle_audit::{seed_digest_sha256, AuditRecord, PassResult};
use scuttle_devices::NwipeDevice;
use scuttle_hash::HashProvider;
use scuttle_media::MediaDescriptor;
use scuttle_methods::{MethodSpec, PassSpec};
use scuttle_prng::{PrngProvider, PrngRegistry};
use scuttle_verify::pass::{self, Fill, IoCtl, IoOrder};
use scuttle_verify::{VerifyError, VerifyLevel, VerifyResult};

#[derive(Debug, Error)]
pub enum WipeError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("verify error: {0}")]
    Verify(#[from] scuttle_verify::VerifyError),
    #[error("PRNG error: {0}")]
    Prng(String),
    #[error("audit error: {0}")]
    Audit(#[from] scuttle_audit::AuditError),
    #[error("method has no PRNG provider but a PrngStream pass was requested")]
    MissingPrng,
    #[error("aborted by user")]
    Aborted,
    #[error("invalid job options: {0}")]
    Options(String),
}

/// What a pass is doing when progress is reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Write,
    Verify,
}

impl Phase {
    pub fn as_str(&self) -> &'static str {
        match self {
            Phase::Write => "write",
            Phase::Verify => "verify",
        }
    }
}

/// One progress report, sent after every block.
#[derive(Debug, Clone, Copy)]
pub struct Progress {
    /// 1-based index of the current pass (the blank pass included).
    pub pass_index: usize,
    pub pass_total: usize,
    pub phase: Phase,
    /// Bytes done and total of the current pass and phase.
    pub bytes_done: u64,
    pub bytes_total: u64,
}

/// Progress callback.
pub type ProgressCb = Arc<dyn Fn(&Progress) + Send + Sync>;

/// Job options.
#[derive(Clone)]
pub struct JobOptions {
    /// I/O block size in bytes. Default 4 MiB.
    pub io_block: usize,
    /// Verification level.
    pub verify: VerifyLevel,
    /// If true, omit the final zero-blank pass.
    pub noblank: bool,
    /// Rounds (1 = single pass through the method).
    pub rounds: u32,
    /// Optional progress callback.
    pub on_progress: Option<ProgressCb>,
    /// Optional firmware erase step to run BEFORE the overwrite passes.
    /// Failures are logged but do NOT abort the wipe (the overwrite passes
    /// still run).
    pub firmware_erase: Option<scuttle_media::PurgeMethod>,
    /// Raised by a signal handler or a UI; the job stops at the next block.
    pub cancel: Option<Arc<AtomicBool>>,
    /// Block visiting order.
    pub order: IoOrder,
    /// Open the device with O_DIRECT (bypasses the page cache).
    pub direct_io: bool,
    /// fdatasync every N blocks (0 = once at the end of each pass).
    pub sync_every: u64,
    /// Retries for a failing block read or write.
    pub retries: u32,
    /// Stop at the first block that still fails after the retries. When
    /// false, the block is recorded and the job fails at the end.
    pub abort_on_block_error: bool,
    /// Stop the job after a pass whose verification fails (profile
    /// constraint `abort_on_verify_failure`).
    pub abort_on_verify_failure: bool,
}

impl std::fmt::Debug for JobOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobOptions")
            .field("io_block", &self.io_block)
            .field("verify", &self.verify)
            .field("noblank", &self.noblank)
            .field("rounds", &self.rounds)
            .field("on_progress", &self.on_progress.is_some())
            .field("firmware_erase", &self.firmware_erase)
            .field("cancel", &self.cancel.is_some())
            .field("order", &self.order)
            .field("direct_io", &self.direct_io)
            .field("sync_every", &self.sync_every)
            .field("retries", &self.retries)
            .field("abort_on_block_error", &self.abort_on_block_error)
            .field("abort_on_verify_failure", &self.abort_on_verify_failure)
            .finish()
    }
}

impl Default for JobOptions {
    fn default() -> Self {
        Self {
            io_block: 4 * 1024 * 1024,
            verify: VerifyLevel::FinalPass,
            noblank: false,
            rounds: 1,
            on_progress: None,
            firmware_erase: None,
            cancel: None,
            order: IoOrder::Forward,
            direct_io: false,
            sync_every: 0,
            retries: 2,
            abort_on_block_error: true,
            abort_on_verify_failure: false,
        }
    }
}

/// The outcome of a wipe job.
#[derive(Debug, Clone)]
pub struct WipeOutcome {
    pub audit: AuditRecord,
    /// True when every pass completed and every verification matched.
    pub ok: bool,
    /// True when the job stopped on the cancel flag.
    pub aborted: bool,
}

/// One pass of the job plan.
#[derive(Clone)]
enum Step<'a> {
    Pattern(&'a [u8]),
    Prng,
    Blank,
}

impl Step<'_> {
    fn kind(&self) -> &'static str {
        match self {
            Step::Pattern(_) => "static_pattern",
            Step::Prng => "prng_stream",
            Step::Blank => "final_zero",
        }
    }
}

const ZERO: &[u8] = &[0x00];

/// A method made only of one repeated fill pattern (zero, one) ends in the
/// state the operator chose; blanking it would undo that.
fn method_is_single_fill(method: &MethodSpec) -> bool {
    let mut pats = method.passes.iter().map(|p| match p {
        PassSpec::StaticPattern(pat) => Some(pat.as_slice()),
        PassSpec::FinalZero => Some(ZERO),
        PassSpec::PrngStream => None,
    });
    match pats.next() {
        Some(Some(first)) => pats.all(|p| p == Some(first)),
        _ => false,
    }
}

/// Expand the method into the ordered list of passes to run.
fn plan_steps<'a>(method: &'a MethodSpec, opts: &JobOptions) -> Vec<Step<'a>> {
    let mut steps = Vec::new();
    for _ in 0..opts.rounds.max(1) {
        for p in &method.passes {
            steps.push(match p {
                PassSpec::StaticPattern(pat) => Step::Pattern(pat.as_slice()),
                PassSpec::PrngStream => Step::Prng,
                PassSpec::FinalZero => Step::Blank,
            });
        }
    }
    let ends_blank = matches!(steps.last(), Some(Step::Blank) | Some(Step::Pattern(ZERO)));
    if !opts.noblank && !ends_blank && !method_is_single_fill(method) {
        steps.push(Step::Blank);
    }
    steps
}

/// Reset every write pointer of a host-managed zoned device (BLKRESETZONE
/// over the whole device), so the next pass can write each zone from its start.
fn reset_zones(f: &File, size_bytes: u64) -> Result<(), WipeError> {
    #[repr(C)]
    struct BlkZoneRange {
        sector: u64,
        nr_sectors: u64,
    }
    // _IOW(0x12, 131, struct blk_zone_range)
    const BLKRESETZONE: libc::c_ulong = 0x4010_1283;
    let range = BlkZoneRange { sector: 0, nr_sectors: size_bytes / 512 };
    // SAFETY: the ioctl reads one blk_zone_range from the pointer.
    let rc = unsafe { libc::ioctl(f.as_raw_fd(), BLKRESETZONE as _, &range as *const BlkZoneRange) };
    if rc != 0 {
        return Err(WipeError::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

fn open_device(path: &Path, direct: bool) -> Result<File, WipeError> {
    let mut oo = OpenOptions::new();
    oo.read(true).write(true);
    if direct {
        oo.custom_flags(libc::O_DIRECT);
    }
    oo.open(path).map_err(|e| {
        if direct && e.raw_os_error() == Some(libc::EINVAL) {
            WipeError::Options(format!("{} does not support O_DIRECT", path.display()))
        } else {
            e.into()
        }
    })
}

/// Run a wipe job. `path` is the device path (e.g. `/dev/sda` or a loopback
/// file). The caller is responsible for ensuring the path is a block device
/// (or a regular file used for testing).
pub fn run(
    path: &Path,
    device: &NwipeDevice,
    media: &MediaDescriptor,
    method: &MethodSpec,
    hash: &dyn HashProvider,
    _prng_registry: &PrngRegistry,
    opts: &JobOptions,
) -> Result<WipeOutcome, WipeError> {
    if opts.io_block == 0 {
        return Err(WipeError::Options("io_block must be greater than zero".into()));
    }
    let size_bytes = device.size_bytes;
    let align = (device.logical_block_size as usize).max(512);
    // Host-managed zoned drives only accept sequential writes at each zone's
    // write pointer: reset the zones before each pass, write forward, and
    // bypass the page cache so writes reach the drive in order.
    let host_managed = scuttle_media::zoned_model(device) == "host-managed";
    let mut opts_zoned;
    let opts = if host_managed {
        opts_zoned = opts.clone();
        opts_zoned.order = IoOrder::Forward;
        opts_zoned.direct_io = true;
        opts_zoned.retries = 0;
        &opts_zoned
    } else {
        opts
    };
    if opts.direct_io {
        if opts.io_block % align != 0 {
            return Err(WipeError::Options(format!(
                "O_DIRECT needs io_block ({}) to be a multiple of the logical block size ({align})",
                opts.io_block)));
        }
        if size_bytes % align as u64 != 0 {
            return Err(WipeError::Options(format!(
                "O_DIRECT needs the size ({size_bytes}) to be a multiple of the logical block size ({align})")));
        }
    }

    // Resolve a PRNG provider if any pass needs one.
    let prng: Option<Arc<dyn PrngProvider>> = if method.passes.iter().any(|p| matches!(p, PassSpec::PrngStream)) {
        Some(method.default_prng.clone().unwrap_or_else(|| scuttle_prng::default_provider()))
    } else {
        None
    };

    // Seed material for the PRNG stream; its digest is bound into the audit.
    let seed_len = prng.as_ref().map(|p| p.min_seed_bytes().max(32)).unwrap_or(32);
    let mut seed = vec![0u8; seed_len];
    scuttle_prng::read_entropy(&mut seed).map_err(|e| WipeError::Prng(e.to_string()))?;
    let seed_digest = seed_digest_sha256(&seed);
    // The scatter order is derived from the seed, so it differs per job.
    let order_seed = u64::from_le_bytes(seed[..8].try_into().expect("seed has >= 32 bytes"));

    let prng_names: Vec<String> = prng.as_ref().map(|p| vec![p.name().into()]).unwrap_or_default();
    let mut audit = AuditRecord::new(device, media, method, hash.name(), prng_names, seed_digest.clone());
    audit.notes.push(format!(
        "io: block={} order={} direct_io={} sync_every={} retries={} abort_on_block_error={}",
        opts.io_block, opts.order.as_str(), opts.direct_io, opts.sync_every,
        opts.retries, opts.abort_on_block_error,
    ));

    let f = open_device(path, opts.direct_io)?;
    if host_managed {
        audit.notes.push("host-managed zoned device: zones reset before each pass, forward direct I/O".into());
    }

    if let Some(purge_method) = opts.firmware_erase {
        run_firmware_step(path, device, purge_method, &mut audit);
    }

    let steps = plan_steps(method, opts);
    let pass_total = steps.len();
    let retry_counter = AtomicU32::new(0);
    let cancel = opts.cancel.as_deref();

    let mut passes_results: Vec<PassResult> = Vec::new();
    let mut final_verify: Option<VerifyResult> = None;
    let job_start = Instant::now();
    let mut total_bytes_written: u64 = 0;
    let mut total_bytes_verified: u64 = 0;
    let mut overall_ok = true;
    let mut aborted = false;

    'passes: for (idx, step) in steps.iter().enumerate() {
        let pass_index = idx + 1;
        let is_last = pass_index == pass_total;
        let fill = match step {
            Step::Pattern(pat) => Fill::Pattern(pat),
            Step::Blank => Fill::Pattern(ZERO),
            Step::Prng => {
                let p = prng.as_ref().ok_or(WipeError::MissingPrng)?;
                Fill::Prng { prng: p.as_ref(), seed: &seed }
            }
        };
        log::info!("pass {pass_index}/{pass_total}: {} ({}) size={size_bytes}", step.kind(), method.label);

        let report = |phase: Phase| {
            let cb = opts.on_progress.clone();
            move |done: u64, total: u64| {
                if let Some(cb) = &cb {
                    cb(&Progress { pass_index, pass_total, phase, bytes_done: done, bytes_total: total });
                }
            }
        };
        let write_report = report(Phase::Write);
        let ctl = IoCtl {
            io_block: opts.io_block,
            order: opts.order,
            order_seed,
            sync_every: opts.sync_every,
            retries: opts.retries,
            abort_on_block_error: opts.abort_on_block_error,
            cancel,
            progress: Some(&write_report),
            align,
            retry_counter: Some(&retry_counter),
        };

        let pass_start = Instant::now();
        if host_managed {
            reset_zones(&f, size_bytes)?;
        }
        let written = match pass::write_pass(&f, size_bytes, &fill, &ctl) {
            Ok(s) => s,
            Err(VerifyError::Cancelled { bytes_done }) => {
                total_bytes_written += bytes_done;
                audit.notes.push(format!("interrupted during pass {pass_index}/{pass_total} after {bytes_done} bytes"));
                aborted = true;
                break 'passes;
            }
            Err(e) => return Err(e.into()),
        };
        total_bytes_written += written.bytes;
        if written.bad_blocks > 0 {
            overall_ok = false;
            audit.notes.push(format!(
                "pass {pass_index}: {} block(s) could not be written; first at LBA {}",
                written.bad_blocks, written.failed_ranges[0].start_lba,
            ));
        }
        let dur = pass_start.elapsed().as_secs_f64();
        let throughput_mbps = if dur > 0.0 { written.bytes as f64 / (1024.0 * 1024.0) / dur } else { 0.0 };

        // Which verification runs after this pass.
        let level = match opts.verify {
            VerifyLevel::None => None,
            VerifyLevel::EveryPass => Some(opts.verify),
            other if is_last => Some(other),
            _ => None,
        };
        let verify_report = report(Phase::Verify);
        let vctl = IoCtl { progress: Some(&verify_report), ..ctl };
        let verify_result = match level {
            None => None,
            Some(level) => match verify_step(&f, size_bytes, &fill, level, is_last, hash, &vctl) {
                Ok((mut v, bytes)) => {
                    v.pass = if is_last { -1 } else { pass_index as i32 };
                    total_bytes_verified += bytes;
                    if !v.ok {
                        overall_ok = false;
                        audit.notes.push(format!(
                            "pass {pass_index}: verification found {} mismatching block(s)",
                            v.failed_ranges_count,
                        ));
                    }
                    Some(v)
                }
                Err(VerifyError::Cancelled { bytes_done }) => {
                    total_bytes_verified += bytes_done;
                    audit.notes.push(format!("interrupted while verifying pass {pass_index}/{pass_total}"));
                    aborted = true;
                    None
                }
                Err(e) => return Err(e.into()),
            },
        };

        passes_results.push(PassResult {
            index: pass_index,
            kind: step.kind().into(),
            bytes_written: written.bytes,
            duration_sec: dur,
            throughput_mbps,
            seed_digest_hex: matches!(step, Step::Prng).then(|| seed_digest.clone()),
            verify: verify_result.as_ref().map(Into::into),
        });
        let verify_failed = verify_result.as_ref().map(|v| !v.ok).unwrap_or(false);
        if is_last {
            final_verify = verify_result;
        }
        if aborted {
            break;
        }
        if verify_failed && opts.abort_on_verify_failure && !is_last {
            audit.notes.push(format!(
                "stopped after pass {pass_index}/{pass_total}: verification failed (abort_on_verify_failure)"));
            break;
        }
    }

    let duration_sec = job_start.elapsed().as_secs_f64();
    let avg_bw = if duration_sec > 0.0 {
        (total_bytes_written as f64) / (1024.0 * 1024.0) / duration_sec
    } else { 0.0 };

    audit.passes = passes_results;
    audit.final_verify = final_verify.as_ref().map(Into::into);
    audit.duration_sec = duration_sec;
    audit.avg_bandwidth_mbps = avg_bw;
    audit.bytes_written = total_bytes_written;
    audit.bytes_verified = total_bytes_verified;
    audit.retry_count = retry_counter.load(Ordering::Relaxed);
    let ok = overall_ok && !aborted;
    audit.result = if aborted { "aborted" } else if ok { "success" } else { "failure" }.into();

    Ok(WipeOutcome { audit, ok, aborted })
}

/// Verify one pass. Returns the result and the number of bytes read.
fn verify_step(
    f: &File,
    size: u64,
    fill: &Fill<'_>,
    level: VerifyLevel,
    is_last: bool,
    hash: &dyn HashProvider,
    ctl: &IoCtl<'_>,
) -> Result<(VerifyResult, u64), VerifyError> {
    // The last pass also binds a whole-device hash into the audit record.
    let h = is_last.then_some(hash);
    let (mut v, bytes) = match (level, fill) {
        (VerifyLevel::Spot5Pct, Fill::Pattern(pat)) => {
            // A spot check reads 5% of the blocks and skips the device hash.
            let v = pass::spot_verify_pass(f, size, pat, 0.05, ctl)?;
            (v, (size as f64 * 0.05).ceil() as u64)
        }
        (VerifyLevel::FullStatistical, _) => (pass::verify_pass(f, size, fill, ctl, h, true)?, size),
        _ => (pass::verify_pass(f, size, fill, ctl, h, false)?, size),
    };
    v.level = match level {
        VerifyLevel::None => 0,
        VerifyLevel::FinalPass => 1,
        VerifyLevel::EveryPass => 2,
        VerifyLevel::Spot5Pct => 3,
        VerifyLevel::EntireDevice => 4,
        VerifyLevel::FullStatistical => 5,
    };
    if let (VerifyLevel::FullStatistical, Fill::Prng { .. }, Some(s)) = (level, fill, v.stats.as_ref()) {
        // A PRNG pass must also look random.
        if s.shannon_entropy < 7.99 || s.chi_square_p_value < scuttle_verify::MIN_P_VALUE {
            v.ok = false;
        }
    }
    Ok((v, bytes))
}

fn run_firmware_step(
    path: &Path,
    device: &NwipeDevice,
    purge_method: scuttle_media::PurgeMethod,
    audit: &mut AuditRecord,
) {
    log::info!("firmware erase: invoking {:?} on {}", purge_method, device.path);
    eprintln!("scuttle: firmware erase ({:?}) in progress on {}...", purge_method, device.path);
    match scuttle_firmware::run_firmware_erase(path, purge_method) {
        Ok(r) if r.success => {
            eprintln!("scuttle: firmware erase succeeded ({:.2}s)", r.duration_sec);
            audit.notes.push(format!(
                "firmware erase ({}) succeeded in {:.2}s via {}",
                r.feature, r.duration_sec, r.tool,
            ));
        }
        Ok(r) => {
            eprintln!("scuttle: firmware erase FAILED; continuing with the overwrite passes");
            log::warn!("firmware erase failed: {}", r.stderr);
            audit.notes.push(format!(
                "firmware erase ({}) FAILED via {}: {}",
                r.feature, r.tool, r.stderr.chars().take(200).collect::<String>(),
            ));
        }
        Err(e) => {
            eprintln!("scuttle: firmware erase error; continuing with the overwrite passes: {e}");
            log::warn!("firmware erase error: {}", e);
            audit.notes.push(format!("firmware erase ({:?}) error: {}", purge_method, e));
        }
    }
}



#[cfg(test)]
mod tests {
    use super::*;
    use scuttle_hash::Sha256;
    use scuttle_methods::zero;
    use std::io::Write;

    #[test]
    fn wipe_zero_on_loopback() {
        // Create a small loopback file and wipe it with zero.
        let dir = tempdir();
        let path = dir.join("loop.bin");
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(&vec![0xAAu8; 64 * 1024]).unwrap();
        drop(f);

        let dev = fake_dev(&path, 64 * 1024);
        let media = scuttle_media::classify(&dev).unwrap();
        let method = zero();
        let prng_reg = PrngRegistry::default();
        let opts = JobOptions { io_block: 4096, ..Default::default() };
        let outcome = run(&path, &dev, &media, &method, &Sha256, &prng_reg, &opts).unwrap();
        assert!(outcome.ok);
        assert_eq!(outcome.audit.result, "success");
        // The file should now be all zeros.
        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes.iter().all(|&b| b == 0));
    }

    fn loop_file(size: usize, fill: u8) -> (TempDir, std::path::PathBuf, NwipeDevice) {
        let dir = tempdir();
        let path = dir.join("loop.bin");
        std::fs::write(&path, vec![fill; size]).unwrap();
        let dev = fake_dev(&path, size as u64);
        (dir, path, dev)
    }

    #[test]
    fn random_method_is_blanked_unless_noblank() {
        let prng_reg = PrngRegistry::default();
        let method = scuttle_methods::by_name("random", Arc::new(scuttle_prng::ChaCha20Prng)).unwrap();
        for noblank in [false, true] {
            let (_dir, path, dev) = loop_file(64 * 1024, 0xAA);
            let media = scuttle_media::classify(&dev).unwrap();
            let opts = JobOptions { io_block: 4096, noblank, ..Default::default() };
            let out = run(&path, &dev, &media, &method, &Sha256, &prng_reg, &opts).unwrap();
            assert!(out.ok);
            let last = out.audit.passes.last().unwrap();
            let bytes = std::fs::read(&path).unwrap();
            if noblank {
                assert_eq!(last.kind, "prng_stream");
                assert!(bytes.iter().any(|&b| b != 0));
            } else {
                assert_eq!(last.kind, "final_zero");
                assert!(bytes.iter().all(|&b| b == 0));
            }
        }
    }

    #[test]
    fn cancel_flag_yields_an_aborted_record() {
        let (_dir, path, dev) = loop_file(256 * 1024, 0xAA);
        let media = scuttle_media::classify(&dev).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let c2 = cancel.clone();
        let opts = JobOptions {
            io_block: 4096,
            cancel: Some(cancel),
            on_progress: Some(Arc::new(move |p: &Progress| {
                if p.bytes_done >= 16 * 4096 { c2.store(true, Ordering::Relaxed); }
            })),
            ..Default::default()
        };
        let out = run(&path, &dev, &media, &zero(), &Sha256, &PrngRegistry::default(), &opts).unwrap();
        assert!(out.aborted);
        assert!(!out.ok);
        assert_eq!(out.audit.result, "aborted");
        assert_eq!(out.audit.bytes_written, 16 * 4096);
    }

    #[test]
    fn every_order_wipes_and_verifies() {
        let method = scuttle_methods::by_name("dodshort", Arc::new(scuttle_prng::ChaCha20Prng)).unwrap();
        for order in [IoOrder::Forward, IoOrder::Reverse, IoOrder::Scatter] {
            let (_dir, path, dev) = loop_file(40 * 1024 + 512, 0xAA);
            let media = scuttle_media::classify(&dev).unwrap();
            let opts = JobOptions { io_block: 4096, order, verify: VerifyLevel::EveryPass, ..Default::default() };
            let out = run(&path, &dev, &media, &method, &Sha256, &PrngRegistry::default(), &opts).unwrap();
            assert!(out.ok, "{order:?}: {:?}", out.audit.notes);
            assert!(out.audit.passes.iter().all(|p| p.verify.as_ref().map(|v| v.ok).unwrap_or(false)));
        }
    }

    #[test]
    fn progress_is_reported_per_block() {
        let (_dir, path, dev) = loop_file(64 * 1024, 0xAA);
        let media = scuttle_media::classify(&dev).unwrap();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c2 = calls.clone();
        let opts = JobOptions {
            io_block: 4096,
            verify: VerifyLevel::None,
            on_progress: Some(Arc::new(move |p: &Progress| {
                assert_eq!(p.phase, Phase::Write);
                c2.fetch_add(1, Ordering::Relaxed);
            })),
            ..Default::default()
        };
        run(&path, &dev, &media, &zero(), &Sha256, &PrngRegistry::default(), &opts).unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 16);
    }

    /// A scratch directory removed when the test ends (pass or panic).
    struct TempDir(std::path::PathBuf);

    impl std::ops::Deref for TempDir {
        type Target = Path;
        fn deref(&self) -> &Path { &self.0 }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn tempdir() -> TempDir {
        let p = std::env::temp_dir().join(format!("scuttle-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    fn fake_dev(path: &Path, size: u64) -> NwipeDevice {
        NwipeDevice {
            path: path.to_string_lossy().to_string(),
            model: "TestLoop".into(), serial: "TEST".into(), wwn: String::new(),
            firmware_rev: String::new(), bus: scuttle_devices::Bus::Loop,
            size_bytes: size, logical_block_size: 512, physical_block_size: 512,
            rotational: false, removable: false,
            smart_health_ok: None, wear_level_pct: None,
            supports_ata_se: false, supports_ata_se_enhanced: false,
            supports_nvme_sanitize: false, supports_nvme_format: false,
            supports_scsi_sanitize: false,
            hpa_present: false, dco_present: false,
            media_class: String::new(), sysfs_path: String::new(),
            driver: String::new(),
        }
    }
}
