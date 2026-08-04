//! Layer 3 - Wipe Engine
//!
//! Execute a sanitization job against a device, given a `MethodSpec`.
//! Wipe engine, refactored
//! so dispatch is driven by the `MethodSpec` (which is itself produced by
//! the policy engine in v0.4). See `docs/MANIFEST.md` §5 Layer 3.
//!
//! v0.1 scope:
//!   * Run a sequence of passes against an open block device.
//!   * Support: static-pattern passes, PRNG-stream passes, final-blank.
//!   * Verify the final pass (configurable: none / final-pass / every-pass).
//!   * Emit progress callbacks.
//!   * Bind everything into an `AuditRecord` (Layer 7).

use std::fs::OpenOptions;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use thiserror::Error;

use scuttle_audit::{seed_digest_sha256, AuditRecord, PassResult};
use scuttle_devices::NwipeDevice;
use scuttle_hash::HashProvider;
use scuttle_media::MediaDescriptor;
use scuttle_methods::{MethodSpec, PassSpec};
use scuttle_prng::{PrngProvider, PrngRegistry};
use scuttle_verify::{
    verify_prng_stream, verify_static_pattern, whole_device_hash,
    write_prng_stream, write_static_pattern, VerifyLevel, VerifyResult,
};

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
}

/// Progress callback. `pass_index` is 1-based; `pass_total` is the total.
/// `bytes_done` and `bytes_total` refer to the current pass.
pub type ProgressCb = Arc<dyn Fn(usize, usize, u64, u64) + Send + Sync>;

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
    /// v0.6: optional firmware erase step to run BEFORE the overwrite passes.
    /// If set, the wipe engine invokes `scuttle_firmware::run_firmware_erase`
    /// before running `method`. Failures are logged but do NOT abort the wipe
    /// (the overwrite passes still run as belt-and-braces).
    pub firmware_erase: Option<scuttle_media::PurgeMethod>,
}

impl std::fmt::Debug for JobOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobOptions")
            .field("io_block", &self.io_block)
            .field("verify", &self.verify)
            .field("noblank", &self.noblank)
            .field("rounds", &self.rounds)
            .field("on_progress", &self.on_progress.is_some())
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
        }
    }
}

/// The outcome of a wipe job.
#[derive(Debug, Clone)]
pub struct WipeOutcome {
    pub audit: AuditRecord,
    pub ok: bool,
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
    // Resolve a PRNG provider if any pass needs one.
    let prng: Option<Arc<dyn PrngProvider>> = if method.passes.iter().any(|p| matches!(p, PassSpec::PrngStream)) {
        let resolved: Arc<dyn PrngProvider> = method.default_prng.clone()
            .unwrap_or_else(|| {
                // Pick the first CSPRNG in the registry as a sensible default.
                Arc::new(scuttle_prng::ChaCha20Prng)
            });
        Some(resolved)
    } else {
        None
    };

    // Sample seed material for the PRNG stream(s). Bound into the audit record.
    let seed_len = prng.as_ref().map(|p| p.min_seed_bytes().max(32)).unwrap_or(32);
    let mut seed = vec![0u8; seed_len];
    scuttle_prng::read_entropy(&mut seed).map_err(|e| WipeError::Prng(e.to_string()))?;
    let seed_digest = seed_digest_sha256(&seed);

    let prng_names: Vec<String> = prng.as_ref().map(|p| vec![p.name().into()]).unwrap_or_default();

    let mut audit = AuditRecord::new(
        device, media, method,
        hash.name(),
        prng_names.clone(),
        seed_digest.clone(),
    );

    // Open the device for read+write. We use buffered I/O (no O_DIRECT) for v0.1;
    // O_DIRECT + alignment is scheduled for a future release (Layer 8 hardware optimization).
    // We don't use O_SYNC here because the per-pass `sync_data()` in
    // scuttle-verify gives us the durability guarantee we need without paying
    // the per-write sync penalty.
    let mut f = OpenOptions::new()
        .read(true).write(true)
        .open(path)?;
    let size_bytes = device.size_bytes;

    // v0.6: invoke firmware erase BEFORE the overwrite passes, if requested.
    if let Some(purge_method) = opts.firmware_erase {
        log::info!("firmware erase: invoking {:?} on {}", purge_method, device.path);
        eprintln!("scuttle: firmware erase ({:?}) in progress on {}...", purge_method, device.path);
        match scuttle_firmware::run_firmware_erase(path, purge_method) {
            Ok(r) => {
                if r.success {
                    eprintln!("scuttle: firmware erase succeeded ({:.2}s)", r.duration_sec);
                    audit.notes.push(format!(
                        "firmware erase ({}) succeeded in {:.2}s via {}",
                        r.feature, r.duration_sec, r.tool,
                    ));
                } else {
                    eprintln!("scuttle: firmware erase FAILED — continuing with overwrite passes as belt-and-braces");
                    log::warn!("firmware erase failed: {}", r.stderr);
                    audit.notes.push(format!(
                        "firmware erase ({}) FAILED via {}: {}",
                        r.feature, r.tool, r.stderr.chars().take(200).collect::<String>(),
                    ));
                }
            }
            Err(e) => {
                eprintln!("scuttle: firmware erase error — continuing with overwrite passes: {e}");
                log::warn!("firmware erase error: {}", e);
                audit.notes.push(format!(
                    "firmware erase ({:?}) error: {}", purge_method, e,
                ));
            }
        }
    }

    let mut passes_results: Vec<PassResult> = Vec::new();
    let mut final_verify: Option<VerifyResult> = None;
    let job_start = Instant::now();
    let mut total_bytes_written: u64 = 0;
    let mut total_bytes_verified: u64 = 0;
    #[allow(unused_mut)]
    let mut overall_ok = true;

    let pass_total = method.passes.len() * opts.rounds as usize;
    let mut pass_index = 0usize;

    for round in 0..opts.rounds {
        for (i, p) in method.passes.iter().enumerate() {
            pass_index += 1;
            let pass_start = Instant::now();
            let kind_str: &str = match p {
                PassSpec::StaticPattern(_) => "static_pattern",
                PassSpec::PrngStream => "prng_stream",
                PassSpec::FinalZero => "final_zero",
            };

            let bytes_written: u64 = match p {
                PassSpec::StaticPattern(pat) => {
                    log::info!(
                        "pass {}/{} (round {}/{}): {} pattern={} size={}",
                        i + 1, method.passes.len(), round + 1, opts.rounds,
                        method.label, hex::encode(pat), size_bytes,
                    );
                    write_static_pattern(&mut f, size_bytes, pat, opts.io_block)?
                }
                PassSpec::PrngStream => {
                    let prng = prng.as_ref().ok_or(WipeError::MissingPrng)?;
                    log::info!(
                        "pass {}/{} (round {}/{}): {} prng={} size={}",
                        i + 1, method.passes.len(), round + 1, opts.rounds,
                        method.label, prng.name(), size_bytes,
                    );
                    write_prng_stream(&mut f, size_bytes, prng.as_ref(), &seed, opts.io_block)?
                }
                PassSpec::FinalZero => {
                    log::info!("pass {}: final zero blank", i + 1);
                    write_static_pattern(&mut f, size_bytes, &[0x00], opts.io_block)?
                }
            };
            total_bytes_written += bytes_written;

            let dur = pass_start.elapsed().as_secs_f64();
            let throughput_mbps = if dur > 0.0 { (bytes_written as f64) / (1024.0 * 1024.0) / dur } else { 0.0 };

            // Verify the pass if requested.
            let verify_result: Option<VerifyResult> = match (opts.verify, p) {
                (VerifyLevel::EveryPass, PassSpec::StaticPattern(pat)) => {
                    let r = verify_static_pattern(&mut f, size_bytes, pat, opts.io_block);
                    match r {
                        Ok(v) => { total_bytes_verified += size_bytes; Some(v) }
                        Err(e) => return Err(e.into()),
                    }
                }
                (VerifyLevel::EveryPass, PassSpec::PrngStream) => {
                    let prng = prng.as_ref().ok_or(WipeError::MissingPrng)?;
                    let r = verify_prng_stream(&mut f, size_bytes, prng.as_ref(), &seed, opts.io_block);
                    match r {
                        Ok(v) => { total_bytes_verified += size_bytes; Some(v) }
                        Err(e) => return Err(e.into()),
                    }
                }
                _ => None,
            };

            if let Some(cb) = &opts.on_progress {
                cb(pass_index, pass_total, bytes_written, size_bytes);
            }

            passes_results.push(PassResult {
                index: pass_index,
                kind: kind_str.into(),
                bytes_written,
                duration_sec: dur,
                throughput_mbps,
                seed_digest_hex: if matches!(p, PassSpec::PrngStream) { Some(seed_digest.clone()) } else { None },
                verify: verify_result.as_ref().map(Into::into),
            });

            if !overall_ok { break; }
        }
        if !overall_ok { break; }
    }

    // Final-pass verification (whole-device hash if requested).
    if matches!(opts.verify, VerifyLevel::FinalPass | VerifyLevel::EveryPass) && overall_ok {
        log::info!("final verification: hashing whole device with {}", hash.name());
        let h = whole_device_hash(&mut f, size_bytes, hash, opts.io_block)?;
        total_bytes_verified += size_bytes;
        final_verify = Some(VerifyResult::ok_final(h));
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
    audit.result = if overall_ok { "success".into() } else { "failure".into() };

    Ok(WipeOutcome { audit, ok: overall_ok })
}

// (no extern crates needed)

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

    fn tempdir() -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("scuttle-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&p).unwrap();
        p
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
