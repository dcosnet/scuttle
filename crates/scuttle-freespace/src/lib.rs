//! Free-space-only wipe mode.
//!
//! When the operator specifies `--freespace-only`, scuttle switches from
//! block-device-level access to file-write-fill mode:
//!
//!   1. Detect the filesystem that the target path resides on (via `statvfs`).
//!   2. Compute the current free space.
//!   3. Create one or more temporary files in the target directory and write
//!      the wipe pattern (zeros, ones, or PRNG stream) into them until the
//!      filesystem reports no space (ENOSPC), the quota is reached (EDQUOT)
//!      or `max_total_bytes` is written.
//!   4. Verify the files by re-reading and comparing (every pass, or the
//!      last pass, as the verify level says).
//!   5. Delete the temporary files.
//!   6. Emit an audit certificate noting "freespace-only" mode, the
//!      filesystem type, the bytes written, and the bytes verified.
//!
//! User data on the filesystem is **never touched**. Only the free space
//! is overwritten.
//!
//! This mode is useful for:
//!   * Sanitizing free space on a mounted, live filesystem (where block
//!     device access would corrupt the FS).
//!   * Pre-decommissioning "tidy" passes that erase deleted-file slack
//!     without reformatting.
//!   * Satisfying "Clear" compliance regimes on active filesystems.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use thiserror::Error;

use scuttle_audit::{seed_digest_sha256, AuditRecord, PassResult};
use scuttle_hash::HashProvider;
use scuttle_methods::{MethodSpec, PassSpec};
use scuttle_prng::{read_entropy, PrngProvider, PrngState};
use scuttle_verify::{VerifyLevel, VerifyResult};

#[derive(Debug, Error)]
pub enum FreespaceError {
    #[error("I/O error on {path}: {source}")]
    Io { path: String, #[source] source: std::io::Error },
    #[error("statvfs failed on {0}: {1}")]
    Statvfs(String, String),
    #[error("PRNG error: {0}")]
    Prng(String),
    #[error("verify error: {0}")]
    Verify(#[from] scuttle_verify::VerifyError),
    #[error("audit error: {0}")]
    Audit(#[from] scuttle_audit::AuditError),
    #[error("no passes produced by method; nothing to do")]
    NoPasses,
    #[error("free space at {0} is zero; nothing to wipe")]
    NoFreeSpace(String),
}

/// Filesystem snapshot at the start of the wipe.
#[derive(Debug, Clone)]
pub struct FilesystemInfo {
    pub path: String,
    pub fs_type: String,             // "ext4", "xfs", "tmpfs", "btrfs", ...
    pub block_size: u64,
    pub total_bytes: u64,
    pub free_bytes_before: u64,
    pub free_bytes_after: Option<u64>,
}

/// Job options for a free-space wipe. Mirrors `scuttle_core::JobOptions` but
/// with file-fill semantics.
#[derive(Clone)]
pub struct FreespaceOptions {
    /// I/O block size for file writes (default 4 MiB).
    pub io_block: usize,
    /// Verification level.
    pub verify: VerifyLevel,
    /// Number of rounds (cycles through the method).
    pub rounds: u32,
    /// Maximum size of any single temp file (default 1 GiB). Larger free
    /// spaces are filled with multiple files to keep individual file size
    /// manageable and to work around file-size limits (e.g. FAT32's 4 GiB).
    pub max_file_size: u64,
    /// Progress callback, called after every block:
    /// `(pass_index, pass_total, bytes_done, bytes_total)` of the current pass.
    pub on_progress: Option<FsProgressCb>,
    /// Directory to create temp files in (defaults to the target path itself).
    pub temp_dir: Option<PathBuf>,
    /// Upper bound on the bytes written per pass. `None` fills the
    /// filesystem until it reports no space (ENOSPC) or the quota is hit
    /// (EDQUOT).
    pub max_total_bytes: Option<u64>,
    /// Raised by a signal handler or a UI: the job stops at the next block,
    /// deletes its temp files and reports "aborted".
    pub cancel: Option<Arc<AtomicBool>>,
}

/// Progress callback type, see [`FreespaceOptions::on_progress`].
pub type FsProgressCb = Arc<dyn Fn(usize, usize, u64, u64) + Send + Sync>;

impl Default for FreespaceOptions {
    fn default() -> Self {
        Self {
            io_block: 4 * 1024 * 1024,
            verify: VerifyLevel::FinalPass,
            rounds: 1,
            max_file_size: 1024 * 1024 * 1024,  // 1 GiB per file
            on_progress: None,
            temp_dir: None,
            max_total_bytes: None,
            cancel: None,
        }
    }
}

/// The result of a free-space wipe job.
#[derive(Debug, Clone)]
pub struct FreespaceOutcome {
    pub audit: AuditRecord,
    pub ok: bool,
    pub fs: FilesystemInfo,
    pub files_created: u32,
    pub files_deleted: u32,
    /// Temp files that could not be deleted (empty after a clean run).
    pub temp_paths: Vec<PathBuf>,
    /// True when the job stopped on the cancel flag.
    pub aborted: bool,
}

/// Run a free-space-only wipe against the filesystem containing `target_path`.
///
/// `target_path` may be any file or directory on the filesystem to be
/// cleaned. The temp files are created in `opts.temp_dir` (or `target_path`
/// itself if it's a directory, or the parent of `target_path` if it's a file).
pub fn run(
    target_path: &Path,
    method: &MethodSpec,
    hash: &dyn HashProvider,
    opts: &FreespaceOptions,
) -> Result<FreespaceOutcome, FreespaceError> {
    // ----- 1. Detect filesystem + free space -----
    let (fs_info, temp_dir) = probe_filesystem(target_path, opts)?;
    log::info!(
        "freespace-only: filesystem {} ({}), {} bytes free of {} total",
        fs_info.path, fs_info.fs_type, fs_info.free_bytes_before, fs_info.total_bytes,
    );
    if fs_info.free_bytes_before == 0 {
        return Err(FreespaceError::NoFreeSpace(fs_info.path.clone()));
    }

    // ----- 2. Resolve a PRNG if the method needs one -----
    let needs_prng = method.passes.iter().any(|p| matches!(p, PassSpec::PrngStream));
    let prng: Option<Arc<dyn PrngProvider>> = if needs_prng {
        Some(method.default_prng.clone()
            .unwrap_or_else(|| scuttle_prng::default_provider()))
    } else { None };

    // Sample seed material for the PRNG; bound into the audit record.
    let seed_len = prng.as_ref().map(|p| p.min_seed_bytes().max(32)).unwrap_or(32);
    let mut seed = vec![0u8; seed_len];
    read_entropy(&mut seed).map_err(|e| FreespaceError::Prng(e.to_string()))?;
    let seed_digest = seed_digest_sha256(&seed);
    let prng_names: Vec<String> = prng.as_ref().map(|p| vec![p.name().into()]).unwrap_or_default();

    // ----- 3. Synthesize a minimal NwipeDevice for the audit record -----
    // The audit layer still wants a device descriptor; for freespace-only
    // we use the filesystem path as the "device" and tag the bus as Loop
    // (it's not a real block device — that's the whole point).
    let dev = scuttle_devices::NwipeDevice {
        path: fs_info.path.clone(),
        model: format!("FreeSpace on {}", fs_info.fs_type),
        serial: String::new(), wwn: String::new(), firmware_rev: String::new(),
        bus: scuttle_devices::Bus::Loop,
        size_bytes: fs_info.free_bytes_before,
        logical_block_size: fs_info.block_size as u32,
        physical_block_size: fs_info.block_size as u32,
        rotational: false, removable: false,
        smart_health_ok: None, wear_level_pct: None,
        supports_ata_se: false, supports_ata_se_enhanced: false,
        supports_nvme_sanitize: false, supports_nvme_format: false,
        supports_scsi_sanitize: false,
        hpa_present: false, dco_present: false,
        media_class: format!("freespace_{}", fs_info.fs_type),
        sysfs_path: String::new(),
        driver: "freespace-fill".into(),
    };
    let media = scuttle_media::MediaDescriptor {
        media_class: format!("freespace_{}", fs_info.fs_type),
        media_subclass: "freespace".into(),
        recommends_clear: true,
        recommends_purge: false,
        recommends_destroy: false,
        purge_method: scuttle_media::PurgeMethod::None,
        overwrite_recommended_after_purge: false,
        rationale: format!(
            "Free-space-only wipe on {} filesystem at {}. User data is not touched; \
             only the unallocated regions are overwritten via file-fill. The temp \
             files are deleted after the wipe completes.",
            fs_info.fs_type, fs_info.path,
        ),
    };

    let mut audit = AuditRecord::new(&dev, &media, method, hash.name(),
        prng_names, seed_digest.clone());
    audit.notes.push(format!(
        "freespace-only mode: filesystem={}, free_bytes_before={}, block_size={}",
        fs_info.fs_type, fs_info.free_bytes_before, fs_info.block_size,
    ));

    // ----- 4. Run the method passes against free space -----
    let pass_total = method.passes.len() * opts.rounds.max(1) as usize;
    let mut passes_results: Vec<PassResult> = Vec::new();
    let mut final_verify: Option<VerifyResult> = None;
    let mut total_bytes_written: u64 = 0;
    let mut total_bytes_verified: u64 = 0;
    let mut overall_ok = true;
    let mut aborted = false;
    let mut files_created: u32 = 0;
    let mut files_deleted: u32 = 0;
    let mut undeleted: Vec<PathBuf> = Vec::new();
    let job_start = Instant::now();
    let mut pass_index = 0usize;

    'rounds: for round in 0..opts.rounds.max(1) {
        for p in method.passes.iter() {
            pass_index += 1;
            let is_last = pass_index == pass_total;
            let pass_start = Instant::now();
            let kind_str = match p {
                PassSpec::StaticPattern(_) => "static_pattern",
                PassSpec::PrngStream => "prng_stream",
                PassSpec::FinalZero => "final_zero",
            };
            log::info!(
                "freespace-only: pass {pass_index}/{pass_total} (round {}/{}): {}",
                round + 1, opts.rounds, method.label,
            );

            // Free space is re-read before each pass: the previous pass's
            // temp files have been deleted again.
            let (_, _, current_free) = free_space(target_path)?;
            let target = opts.max_total_bytes.map_or(current_free, |m| m.min(current_free));
            if target == 0 {
                log::warn!("freespace-only: no free space before pass {pass_index}; skipping");
                continue;
            }

            let ctx = PassCtx { pass_index, pass_total, opts };
            let fill = FillKind::of(p);
            let filled = fill_free_space(&temp_dir, target, &fill, prng.as_deref(), &seed, &ctx);
            let filled = match filled {
                Ok(f) => f,
                Err(e) => {
                    // Do not leave temp files behind on an I/O error.
                    remove_all(&e.files, &mut files_deleted, &mut undeleted);
                    return Err(e.error);
                }
            };
            files_created += filled.files.len() as u32;
            total_bytes_written += filled.bytes;
            if filled.stop_reason == StopReason::Cancelled {
                audit.notes.push(format!(
                    "interrupted during pass {pass_index}/{pass_total} after {} bytes", filled.bytes,
                ));
                remove_all(&filled.files, &mut files_deleted, &mut undeleted);
                aborted = true;
                break 'rounds;
            }
            log::info!("freespace-only: pass {pass_index} wrote {} bytes in {} file(s), stopped on {:?}",
                filled.bytes, filled.files.len(), filled.stop_reason);

            let dur = pass_start.elapsed().as_secs_f64();
            let throughput_mbps = if dur > 0.0 { filled.bytes as f64 / (1024.0 * 1024.0) / dur } else { 0.0 };

            let wants_verify = match opts.verify {
                VerifyLevel::None => false,
                VerifyLevel::EveryPass => true,
                _ => is_last,
            };
            let verify_result = if wants_verify {
                match verify_files(&filled.files, &fill, prng.as_deref(), &seed, &ctx) {
                    Ok((v, bytes)) => {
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
                    Err(VerifyOutcome::Cancelled) => {
                        audit.notes.push(format!("interrupted while verifying pass {pass_index}/{pass_total}"));
                        aborted = true;
                        None
                    }
                    Err(VerifyOutcome::Error(e)) => {
                        remove_all(&filled.files, &mut files_deleted, &mut undeleted);
                        return Err(e);
                    }
                }
            } else { None };

            passes_results.push(PassResult {
                index: pass_index,
                kind: kind_str.into(),
                bytes_written: filled.bytes,
                duration_sec: dur,
                throughput_mbps,
                seed_digest_hex: matches!(p, PassSpec::PrngStream).then(|| seed_digest.clone()),
                verify: verify_result.as_ref().map(Into::into),
            });
            if is_last {
                final_verify = verify_result;
            }

            // Delete this pass's temp files before the next pass starts.
            remove_all(&filled.files, &mut files_deleted, &mut undeleted);
            if aborted {
                break 'rounds;
            }
        }
    }

    if !undeleted.is_empty() {
        overall_ok = false;
        audit.notes.push(format!("{} temp file(s) could not be deleted", undeleted.len()));
    }

    // ----- 5. Re-probe free space (should be ~back to original) -----
    let (_, _, free_after) = free_space(target_path)?;
    let mut fs_info = fs_info;
    fs_info.free_bytes_after = Some(free_after);

    // ----- 6. Finalize audit record -----
    let duration_sec = job_start.elapsed().as_secs_f64();
    let avg_bw = if duration_sec > 0.0 {
        (total_bytes_written as f64) / (1024.0 * 1024.0) / duration_sec
    } else { 0.0 };
    let ok = overall_ok && !aborted;
    audit.passes = passes_results;
    audit.final_verify = final_verify.as_ref().map(Into::into);
    audit.duration_sec = duration_sec;
    audit.avg_bandwidth_mbps = avg_bw;
    audit.bytes_written = total_bytes_written;
    audit.bytes_verified = total_bytes_verified;
    audit.result = if aborted { "aborted" } else if ok { "success" } else { "failure" }.into();
    audit.notes.push(format!(
        "freespace-only mode: free_bytes_after={free_after}, temp_files_created={files_created}, temp_files_deleted={files_deleted}",
    ));

    Ok(FreespaceOutcome {
        audit,
        ok,
        fs: fs_info,
        files_created,
        files_deleted,
        temp_paths: undeleted,
        aborted,
    })
}

// ---------------------------------------------------------------------------
// Filesystem probing
// ---------------------------------------------------------------------------

/// Probe the filesystem containing `path`. Returns (FilesystemInfo, temp_dir).
fn probe_filesystem(
    path: &Path,
    opts: &FreespaceOptions,
) -> Result<(FilesystemInfo, PathBuf), FreespaceError> {
    // Resolve temp_dir: explicit > path-if-dir > parent-of-path.
    let temp_dir = if let Some(d) = &opts.temp_dir {
        d.clone()
    } else if path.is_dir() {
        path.to_path_buf()
    } else if let Some(parent) = path.parent() {
        parent.to_path_buf()
    } else {
        PathBuf::from(".")
    };

    let (block_size, total, free) = free_space(path)?;
    let fs_type = detect_fs_type(path)?;

    Ok((
        FilesystemInfo {
            path: path.display().to_string(),
            fs_type,
            block_size,
            total_bytes: total,
            free_bytes_before: free,
            free_bytes_after: None,
        },
        temp_dir,
    ))
}

/// Get free space + block size via statvfs(2).
pub fn free_space(path: &Path) -> Result<(u64, u64, u64), FreespaceError> {
    let c_path = std::ffi::CString::new(path.to_string_lossy().as_bytes())
        .map_err(|e| FreespaceError::Statvfs(path.display().to_string(), e.to_string()))?;
    let mut sv: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut sv) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(FreespaceError::Statvfs(path.display().to_string(), err.to_string()));
    }
    let block_size = sv.f_frsize as u64;
    let total = sv.f_blocks as u64 * block_size;
    let free = sv.f_bavail as u64 * block_size;
    Ok((block_size, total, free))
}

/// Detect the filesystem type of the path. On Linux we read /proc/mounts
/// and find the mount point that contains the path (longest prefix match).
fn detect_fs_type(path: &Path) -> Result<String, FreespaceError> {
    let canon = path.canonicalize().map_err(|e| FreespaceError::Io {
        path: path.display().to_string(), source: e,
    })?;
    let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
    let mut best: Option<(&str, &str)> = None;
    for line in mounts.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 { continue; }
        let _dev = parts[0];
        let mount = parts[1];
        let fstype = parts[2];
        // Decode octal escapes in mount path (e.g. \040 for space).
        let mount_decoded = decode_mount_escape(mount);
        if canon.starts_with(&mount_decoded) {
            match best {
                Some((m, _)) if m.len() >= mount_decoded.len() => {}
                _ => best = Some((mount, fstype)),
            }
        }
    }
    Ok(best.map(|(_, f)| f.to_string()).unwrap_or_else(|| "unknown".into()))
}

fn decode_mount_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            if let Ok(s) = std::str::from_utf8(&bytes[i+1..i+4]) {
                if let Ok(n) = u8::from_str_radix(s, 8) {
                    out.push(n as char);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

// ---------------------------------------------------------------------------
// File-fill logic
// ---------------------------------------------------------------------------

/// Shared per-pass context.
struct PassCtx<'a> {
    pass_index: usize,
    pass_total: usize,
    opts: &'a FreespaceOptions,
}

impl PassCtx<'_> {
    fn cancelled(&self) -> bool {
        self.opts.cancel.as_ref().map(|c| c.load(Ordering::Relaxed)).unwrap_or(false)
    }
    fn report(&self, done: u64, total: u64) {
        if let Some(cb) = &self.opts.on_progress {
            cb(self.pass_index, self.pass_total, done, total);
        }
    }
}

/// The data a pass writes.
enum FillKind<'a> {
    Pattern(&'a [u8]),
    Prng,
}

impl<'a> FillKind<'a> {
    fn of(p: &'a PassSpec) -> Self {
        match p {
            PassSpec::StaticPattern(pat) => FillKind::Pattern(pat),
            PassSpec::FinalZero => FillKind::Pattern(&[0x00]),
            PassSpec::PrngStream => FillKind::Prng,
        }
    }
}

/// Produces the fill stream. A pattern restarts at every block; a PRNG
/// stream runs on across all files of the pass.
enum Generator {
    Pattern(Vec<u8>),
    Prng(Box<dyn PrngState>),
}

impl Generator {
    fn new(fill: &FillKind<'_>, prng: Option<&dyn PrngProvider>, seed: &[u8], io_block: usize)
        -> Result<Self, FreespaceError>
    {
        match fill {
            FillKind::Pattern(pat) => {
                if pat.is_empty() {
                    return Err(FreespaceError::Prng("empty fill pattern".into()));
                }
                Ok(Generator::Pattern((0..io_block).map(|i| pat[i % pat.len()]).collect()))
            }
            FillKind::Prng => {
                let prng = prng.ok_or_else(|| FreespaceError::Prng(
                    "PrngStream pass requested but no PRNG provider".into()))?;
                prng.init(seed).map(Generator::Prng).map_err(|e| FreespaceError::Prng(e.to_string()))
            }
        }
    }

    fn next(&mut self, out: &mut [u8]) -> Result<(), FreespaceError> {
        match self {
            Generator::Pattern(block) => {
                out.copy_from_slice(&block[..out.len()]);
                Ok(())
            }
            Generator::Prng(state) => state.generate(out).map_err(|e| FreespaceError::Prng(e.to_string())),
        }
    }
}

/// Why a fill pass stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StopReason {
    /// The byte budget (free space at the start or `max_total_bytes`) is used up.
    Budget,
    /// The filesystem reported ENOSPC.
    NoSpace,
    /// The user's quota is exhausted (EDQUOT).
    Quota,
    Cancelled,
}

struct Filled {
    bytes: u64,
    files: Vec<PathBuf>,
    stop_reason: StopReason,
}

/// A failed fill: the error plus the temp files already created.
struct FillError {
    error: FreespaceError,
    files: Vec<PathBuf>,
}

fn is_full(e: &std::io::Error) -> Option<StopReason> {
    match e.raw_os_error() {
        Some(libc::ENOSPC) => Some(StopReason::NoSpace),
        Some(libc::EDQUOT) => Some(StopReason::Quota),
        _ => None,
    }
}

/// Fill free space with the pass's data, in files of at most
/// `max_file_size` bytes, until the budget is used or the filesystem is full.
fn fill_free_space(
    temp_dir: &Path,
    budget: u64,
    fill: &FillKind<'_>,
    prng: Option<&dyn PrngProvider>,
    seed: &[u8],
    ctx: &PassCtx<'_>,
) -> Result<Filled, FillError> {
    let mut files: Vec<PathBuf> = Vec::new();
    let res = fill_inner(temp_dir, budget, fill, prng, seed, ctx, &mut files);
    match res {
        Ok((bytes, stop_reason)) => Ok(Filled { bytes, files, stop_reason }),
        Err(error) => Err(FillError { error, files }),
    }
}

fn fill_inner(
    temp_dir: &Path,
    budget: u64,
    fill: &FillKind<'_>,
    prng: Option<&dyn PrngProvider>,
    seed: &[u8],
    ctx: &PassCtx<'_>,
    files: &mut Vec<PathBuf>,
) -> Result<(u64, StopReason), FreespaceError> {
    let io_block = ctx.opts.io_block.max(1);
    let max_file = ctx.opts.max_file_size.max(io_block as u64);
    let mut gen = Generator::new(fill, prng, seed, io_block)?;
    let mut buf = vec![0u8; io_block];
    let mut total: u64 = 0;

    while total < budget {
        let path = temp_dir.join(format!(
            "scuttle-freespace-{}-{}.bin", uuid::Uuid::new_v4().simple(), files.len(),
        ));
        let mut f = match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(f) => f,
            Err(e) => match is_full(&e) {
                Some(r) => return Ok((total, r)),
                None => return Err(FreespaceError::Io { path: path.display().to_string(), source: e }),
            },
        };
        files.push(path.clone());
        let io_err = |e| FreespaceError::Io { path: path.display().to_string(), source: e };

        let file_budget = max_file.min(budget - total);
        let mut in_file: u64 = 0;
        let mut stop: Option<StopReason> = None;
        while in_file < file_budget {
            if ctx.cancelled() {
                stop = Some(StopReason::Cancelled);
                break;
            }
            let n = (io_block as u64).min(file_budget - in_file) as usize;
            gen.next(&mut buf[..n])?;
            // write() instead of write_all() so a short write at ENOSPC is
            // counted exactly.
            let mut off = 0;
            while off < n {
                match f.write(&buf[off..n]) {
                    Ok(0) => { stop = Some(StopReason::NoSpace); break; }
                    Ok(w) => off += w,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(e) => match is_full(&e) {
                        Some(r) => { stop = Some(r); break; }
                        None => return Err(io_err(e)),
                    },
                }
            }
            in_file += off as u64;
            total += off as u64;
            ctx.report(total, budget);
            if stop.is_some() { break; }
        }
        // ENOSPC can also surface at sync time on delayed-allocation
        // filesystems; that still means the filesystem is full.
        if let Err(e) = f.sync_data() {
            match is_full(&e) {
                Some(r) => stop = stop.or(Some(r)),
                None => return Err(io_err(e)),
            }
        }
        drop(f);
        if in_file == 0 {
            // An empty file adds nothing; remove it right away.
            if std::fs::remove_file(&path).is_ok() {
                files.pop();
            }
        }
        if let Some(r) = stop {
            return Ok((total, r));
        }
    }
    Ok((total, StopReason::Budget))
}

enum VerifyOutcome {
    Cancelled,
    Error(FreespaceError),
}

impl From<FreespaceError> for VerifyOutcome {
    fn from(e: FreespaceError) -> Self { VerifyOutcome::Error(e) }
}

/// Re-read the pass's files in creation order and compare them with the
/// regenerated fill. Returns the result and the bytes read.
fn verify_files(
    files: &[PathBuf],
    fill: &FillKind<'_>,
    prng: Option<&dyn PrngProvider>,
    seed: &[u8],
    ctx: &PassCtx<'_>,
) -> Result<(VerifyResult, u64), VerifyOutcome> {
    let io_block = ctx.opts.io_block.max(1);
    let mut gen = Generator::new(fill, prng, seed, io_block)?;
    let mut buf = vec![0u8; io_block];
    let mut expected = vec![0u8; io_block];
    let mut sizes = Vec::with_capacity(files.len());
    for tf in files {
        let len = std::fs::metadata(tf)
            .map_err(|e| FreespaceError::Io { path: tf.display().to_string(), source: e })?
            .len();
        sizes.push(len);
    }
    let total: u64 = sizes.iter().sum();
    let mut done: u64 = 0;
    let mut mismatches: u64 = 0;
    let mut failed_ranges = Vec::new();

    for (tf, &len) in files.iter().zip(&sizes) {
        let io_err = |e| FreespaceError::Io { path: tf.display().to_string(), source: e };
        let mut f = File::open(tf).map_err(io_err)?;
        let mut pos: u64 = 0;
        while pos < len {
            if ctx.cancelled() {
                return Err(VerifyOutcome::Cancelled);
            }
            let n = (io_block as u64).min(len - pos) as usize;
            f.read_exact(&mut buf[..n]).map_err(io_err)?;
            // The writer's last block in a file can be short; the generator
            // was advanced by exactly the bytes that reached the file.
            gen.next(&mut expected[..n])?;
            if buf[..n] != expected[..n] {
                mismatches += 1;
                if failed_ranges.len() < 1024 {
                    failed_ranges.push(scuttle_verify::FailedRange {
                        start_lba: pos / 512,
                        end_lba: (pos + n as u64).div_ceil(512),
                        expected_hex: hex::encode(&expected[..n.min(16)]),
                        actual_hex: hex::encode(&buf[..n.min(16)]),
                    });
                }
            }
            pos += n as u64;
            done += n as u64;
            ctx.report(done, total);
        }
    }
    let level = match ctx.opts.verify {
        VerifyLevel::EveryPass => 2,
        _ => 1,
    };
    Ok((VerifyResult {
        level,
        pass: if ctx.pass_index == ctx.pass_total { -1 } else { ctx.pass_index as i32 },
        ok: mismatches == 0,
        failed_ranges_count: mismatches,
        hash_hex: None,
        failed_ranges,
        stats: None,
    }, done))
}

/// Delete temp files, counting successes and keeping failures.
fn remove_all(files: &[PathBuf], deleted: &mut u32, undeleted: &mut Vec<PathBuf>) {
    for tf in files {
        match std::fs::remove_file(tf) {
            Ok(()) => *deleted += 1,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => *deleted += 1,
            Err(e) => {
                log::warn!("freespace-only: failed to delete temp file {}: {}", tf.display(), e);
                undeleted.push(tf.clone());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scuttle_hash::Sha256;
    use scuttle_methods::zero;
    use scuttle_prng::ChaCha20Prng;
    use std::fs;

    /// Tests write at most this much per pass, so they never fill the
    /// shared temp filesystem.
    const TEST_BUDGET: u64 = 24 * 1024 * 1024;

    fn temp_dir() -> PathBuf {
        let p = std::env::temp_dir().join(format!("scuttle-fs-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn free_space_returns_nonzero_for_temp_dir() {
        let dir = temp_dir();
        let (bs, total, free) = free_space(&dir).unwrap();
        assert!(bs > 0);
        assert!(total > 0);
        assert!(free > 0, "temp dir should have some free space");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn detect_fs_type_returns_known_fs() {
        let dir = temp_dir();
        let fstype = detect_fs_type(&dir).unwrap();
        // On Linux CI this is usually tmpfs, ext4, or xfs.
        assert!(!fstype.is_empty());
        assert!(fstype != "unknown", "should detect a known filesystem, got '{fstype}'");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn freespace_zero_wipe_fills_and_deletes() {
        let dir = temp_dir();
        let (_, _, free_before) = free_space(&dir).unwrap();
        let opts = FreespaceOptions {
            io_block: 64 * 1024,
            max_file_size: 8 * 1024 * 1024,  // 8 MiB per file
            verify: VerifyLevel::None,
            max_total_bytes: Some(TEST_BUDGET),
            ..Default::default()
        };
        let method = zero();
        let outcome = run(&dir, &method, &Sha256, &opts).unwrap();
        assert!(outcome.ok, "wipe should succeed");
        assert!(outcome.audit.bytes_written > 0);
        assert!(outcome.audit.bytes_written <= free_before + 1024, // allow slack
            "bytes_written={} should be <= free_before={}+1024",
            outcome.audit.bytes_written, free_before);

        // Note: we do NOT assert that free space is returned to its pre-wipe
        // value — on a shared filesystem (like the CI's /tmp) other processes
        // may be writing or deleting concurrently. Instead, we assert that no
        // scuttle temp files remain.
        let leftovers = fs::read_dir(&dir).unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("scuttle-freespace-"))
            .count();
        assert_eq!(leftovers, 0, "no temp files should remain after wipe");

        // The audit certificate should mention freespace-only mode.
        assert!(outcome.audit.notes.iter().any(|n| n.contains("freespace-only mode")));

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn freespace_random_wipe_with_chacha20() {
        let dir = temp_dir();
        let prng: Arc<dyn PrngProvider> = Arc::new(ChaCha20Prng);
        let method = scuttle_methods::random(prng);
        let opts = FreespaceOptions {
            io_block: 64 * 1024,
            max_file_size: 4 * 1024 * 1024,
            verify: VerifyLevel::None,
            max_total_bytes: Some(TEST_BUDGET),
            ..Default::default()
        };
        let outcome = run(&dir, &method, &Sha256, &opts).unwrap();
        assert!(outcome.ok);
        assert!(outcome.audit.bytes_written > 0);
        assert_eq!(outcome.audit.method_label, "PRNG Stream");
        assert!(outcome.audit.prng_names.contains(&"ChaCha20 (CSPRNG)".to_string()));

        // Cleanup.
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn freespace_wipe_creates_audit_with_freespace_media_class() {
        let dir = temp_dir();
        let opts = FreespaceOptions {
            io_block: 64 * 1024,
            max_file_size: 4 * 1024 * 1024,
            verify: VerifyLevel::None,
            max_total_bytes: Some(TEST_BUDGET),
            ..Default::default()
        };
        let outcome = run(&dir, &zero(), &Sha256, &opts).unwrap();
        assert!(outcome.audit.media.media_class.starts_with("freespace_"));
        assert!(outcome.audit.media.rationale.contains("User data is not touched"));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn freespace_budget_is_respected_and_counted() {
        let dir = temp_dir();
        let opts = FreespaceOptions {
            io_block: 64 * 1024,
            max_file_size: 1024 * 1024,
            verify: VerifyLevel::None,
            max_total_bytes: Some(5 * 1024 * 1024 + 4096),
            ..Default::default()
        };
        let outcome = run(&dir, &zero(), &Sha256, &opts).unwrap();
        assert!(outcome.ok);
        assert_eq!(outcome.audit.bytes_written, 5 * 1024 * 1024 + 4096);
        assert_eq!(outcome.files_created, 6);
        assert_eq!(outcome.files_deleted, 6);
        assert!(outcome.temp_paths.is_empty());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn freespace_verify_reads_back_prng_files() {
        let dir = temp_dir();
        let prng: Arc<dyn PrngProvider> = Arc::new(ChaCha20Prng);
        let opts = FreespaceOptions {
            io_block: 64 * 1024,
            max_file_size: 1024 * 1024 + 100,
            verify: VerifyLevel::EveryPass,
            max_total_bytes: Some(3 * 1024 * 1024),
            ..Default::default()
        };
        let outcome = run(&dir, &scuttle_methods::random(prng), &Sha256, &opts).unwrap();
        assert!(outcome.ok, "{:?}", outcome.audit.notes);
        assert_eq!(outcome.audit.bytes_verified, 3 * 1024 * 1024);
        assert!(outcome.audit.final_verify.as_ref().unwrap().ok);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn freespace_cancel_removes_temp_files() {
        let dir = temp_dir();
        let cancel = Arc::new(AtomicBool::new(false));
        let c2 = cancel.clone();
        let opts = FreespaceOptions {
            io_block: 64 * 1024,
            max_file_size: 1024 * 1024,
            verify: VerifyLevel::None,
            max_total_bytes: Some(TEST_BUDGET),
            cancel: Some(cancel),
            on_progress: Some(Arc::new(move |_, _, done, _| {
                if done >= 2 * 1024 * 1024 { c2.store(true, Ordering::Relaxed); }
            })),
            ..Default::default()
        };
        let outcome = run(&dir, &zero(), &Sha256, &opts).unwrap();
        assert!(outcome.aborted);
        assert_eq!(outcome.audit.result, "aborted");
        assert_eq!(outcome.audit.bytes_written, 2 * 1024 * 1024);
        let leftovers = fs::read_dir(&dir).unwrap().count();
        assert_eq!(leftovers, 0);
        fs::remove_dir_all(&dir).ok();
    }
}
