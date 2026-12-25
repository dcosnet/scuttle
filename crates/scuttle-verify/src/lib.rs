//! Layer 6 - Verification Engine
//!
//! After a pass (or after the whole job), prove that the device's content
//! matches what the wipe engine claims it wrote. See `docs/MANIFEST.md`
//! §5 Layer 6.
//!
//! Scope:
//!   * Static-pattern verification — re-read every sector and compare.
//!   * PRNG-stream verification — re-derive the stream and compare.
//!   * Whole-device hash — SHA-256/512, BLAKE3 over the entire device.
//!   * Spot verification — randomly sample N% of sectors (default 5%).
//!   * Block verification — re-read fixed-size blocks for large devices.
//!   * Statistical verification — Shannon entropy, chi-square, byte frequency.
//!   * Failure mapping — LBA range tracking for mismatches.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use thiserror::Error;

pub mod pass;
pub use pass::{Fill, IoCtl, IoOrder, PassStats};

use scuttle_hash::HashProvider;
use scuttle_prng::PrngProvider;

#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("hash error: {0}")]
    Hash(#[from] scuttle_hash::HashError),
    #[error("PRNG error: {0}")]
    Prng(String),
    #[error("verification failed: {count} sector mismatch(es)")]
    SectorMismatches { count: u64 },
    #[error("cancelled after {bytes_done} bytes")]
    Cancelled { bytes_done: u64 },
}

/// Verification level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyLevel {
    None,
    FinalPass,
    EveryPass,
    Spot5Pct,
    EntireDevice,
    FullStatistical,
}

/// An LBA range that failed verification.
#[derive(Debug, Clone)]
pub struct FailedRange {
    pub start_lba: u64,
    pub end_lba: u64,
    pub expected_hex: String,
    pub actual_hex: String,
}

/// Statistical verification metrics.
#[derive(Debug, Clone, Default)]
pub struct StatisticalResult {
    pub shannon_entropy: f64,        // bits per byte (0.0–8.0)
    pub chi_square: f64,             // for uniform distribution (256 buckets)
    pub chi_square_p_value: f64,     // approximate p-value (0.0–1.0)
    pub byte_freq_max_dev: f64,      // max |freq - 1/256|
    pub byte_count: u64,
}

/// Result of one verification invocation.
#[derive(Debug, Clone, Default)]
pub struct VerifyResult {
    pub level: u8,                   // 0=none, 1=final, 2=every, 3=spot5, 4=entire, 5=full
    pub pass: i32,                   // -1 for "final"
    pub ok: bool,
    pub failed_ranges_count: u64,
    pub hash_hex: Option<String>,
    pub failed_ranges: Vec<FailedRange>,
    pub stats: Option<StatisticalResult>,
}

impl VerifyResult {
    pub fn ok_final(hash_hex: String) -> Self {
        Self { level: 1, pass: -1, ok: true, failed_ranges_count: 0,
               hash_hex: Some(hash_hex), failed_ranges: Vec::new(), stats: None }
    }
    pub fn failed_final(count: u64) -> Self {
        Self { level: 1, pass: -1, ok: false, failed_ranges_count: count,
               hash_hex: None, failed_ranges: Vec::new(), stats: None }
    }
    /// Build from the modern VerifyLevel enum (back-compat helper).
    pub fn from_level(level: VerifyLevel, pass: i32, ok: bool, hash_hex: Option<String>) -> Self {
        let l = match level {
            VerifyLevel::None => 0,
            VerifyLevel::FinalPass => 1,
            VerifyLevel::EveryPass => 2,
            VerifyLevel::Spot5Pct => 3,
            VerifyLevel::EntireDevice => 4,
            VerifyLevel::FullStatistical => 5,
        };
        Self { level: l, pass, ok, failed_ranges_count: 0, hash_hex,
               failed_ranges: Vec::new(), stats: None }
    }
    pub fn level_enum(&self) -> VerifyLevel {
        match self.level {
            0 => VerifyLevel::None,
            1 => VerifyLevel::FinalPass,
            2 => VerifyLevel::EveryPass,
            3 => VerifyLevel::Spot5Pct,
            4 => VerifyLevel::EntireDevice,
            _ => VerifyLevel::FullStatistical,
        }
    }
}

// Back-compat: callers that use `VerifyResult { level: VerifyLevel::... }`
// can keep working via these helpers. The struct field is now `u8` for
// clean serde.

/// I/O controls for a plain forward pass with no cancel flag or progress.
fn plain_ctl(io_block: usize) -> pass::IoCtl<'static> {
    pass::IoCtl { io_block, ..Default::default() }
}

/// Verify that a device file contains `pattern` repeated across its entire
/// extent. Returns `SectorMismatches` if any block differs.
pub fn verify_static_pattern(
    f: &mut File,
    size_bytes: u64,
    pattern: &[u8],
    io_block: usize,
) -> Result<VerifyResult, VerifyError> {
    let r = pass::verify_pass(f, size_bytes, &pass::Fill::Pattern(pattern), &plain_ctl(io_block), None, false)?;
    finish_compat(r)
}

/// Compute a hash over the first `size_bytes` of the device.
/// Used as a "final-pass whole-device hash" binding into the audit record.
pub fn whole_device_hash(
    f: &mut File,
    size_bytes: u64,
    hash: &dyn HashProvider,
    io_block: usize,
) -> Result<String, VerifyError> {
    pass::hash_pass(f, size_bytes, hash, &plain_ctl(io_block))
}

/// Verify that a device contains the PRNG stream seeded with `seed`
/// (re-derived and compared block by block).
pub fn verify_prng_stream(
    f: &mut File,
    size_bytes: u64,
    prng: &dyn PrngProvider,
    seed: &[u8],
    io_block: usize,
) -> Result<VerifyResult, VerifyError> {
    let r = pass::verify_pass(f, size_bytes, &pass::Fill::Prng { prng, seed }, &plain_ctl(io_block), None, false)?;
    finish_compat(r)
}

fn finish_compat(mut r: VerifyResult) -> Result<VerifyResult, VerifyError> {
    if r.ok {
        r.level = 1;
        Ok(r)
    } else {
        for fr in &r.failed_ranges {
            log::warn!("verify: mismatch in LBA {}..{}", fr.start_lba, fr.end_lba);
        }
        Err(VerifyError::SectorMismatches { count: r.failed_ranges_count })
    }
}

/// Write `pattern` (repeated) over the first `size_bytes` of `f`.
pub fn write_static_pattern(
    f: &mut File,
    size_bytes: u64,
    pattern: &[u8],
    io_block: usize,
) -> Result<u64, VerifyError> {
    Ok(pass::write_pass(f, size_bytes, &pass::Fill::Pattern(pattern), &plain_ctl(io_block))?.bytes)
}

/// Write `size_bytes` of PRNG output to `f`, starting at offset 0.
pub fn write_prng_stream(
    f: &mut File,
    size_bytes: u64,
    prng: &dyn PrngProvider,
    seed: &[u8],
    io_block: usize,
) -> Result<u64, VerifyError> {
    Ok(pass::write_pass(f, size_bytes, &pass::Fill::Prng { prng, seed }, &plain_ctl(io_block))?.bytes)
}

// ===========================================================================
// Spot verification, block verification, statistical verification
// ===========================================================================

/// Spot verification: read N% of sectors at pseudorandom offsets and compare
/// against the expected pattern.
pub fn verify_static_pattern_spot(
    f: &mut File,
    size_bytes: u64,
    pattern: &[u8],
    spot_fraction: f64,
    io_block: usize,
    seed: &[u8],
) -> Result<VerifyResult, VerifyError> {
    assert!(!pattern.is_empty());
    assert!(spot_fraction > 0.0 && spot_fraction <= 1.0);
    let block_count = (size_bytes as usize).div_ceil(io_block);
    let sample_count = ((block_count as f64) * spot_fraction).ceil() as usize;
    let sample_count = sample_count.max(1);

    let mut visited = vec![false; block_count];
    let mut state: u64 = seed.iter().fold(0xDEADBEEFCAFEBABEu64,
        |acc, &b| acc.wrapping_mul(6364136223846793005).wrapping_add(b as u64));
    let mut sampled: u32 = 0;
    let mut mismatches: u64 = 0;
    let mut failed_ranges = Vec::new();
    let mut expected = vec![0u8; io_block];
    for (i, b) in expected.iter_mut().enumerate() { *b = pattern[i % pattern.len()]; }
    let mut buf = vec![0u8; io_block];

    while (sampled as usize) < sample_count {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let idx = (state as usize) % block_count;
        if visited[idx] { continue; }
        visited[idx] = true;
        sampled += 1;
        let offset = (idx * io_block) as u64;
        let n = io_block.min((size_bytes - offset) as usize);
        f.seek(SeekFrom::Start(offset))?;
        f.read_exact(&mut buf[..n])?;
        if buf[..n] != expected[..n] {
            mismatches += 1;
            failed_ranges.push(FailedRange {
                start_lba: offset / 512,
                end_lba: (offset + n as u64) / 512,
                expected_hex: hex::encode(&expected[..n.min(16)]),
                actual_hex: hex::encode(&buf[..n.min(16)]),
            });
        }
    }

    Ok(VerifyResult {
        level: 3, pass: -1, ok: mismatches == 0,
        failed_ranges_count: mismatches, hash_hex: None,
        failed_ranges, stats: None,
    })
}

/// Block verification: read fixed-size blocks and compare. Useful for very
/// large devices where sector-by-sector is too slow.
pub fn verify_static_pattern_blocks(
    f: &mut File,
    size_bytes: u64,
    pattern: &[u8],
    _block_size: usize,
    io_block: usize,
) -> Result<VerifyResult, VerifyError> {
    assert!(!pattern.is_empty());
    f.seek(SeekFrom::Start(0))?;
    let mut buf = vec![0u8; io_block];
    let mut expected = vec![0u8; io_block];
    for (i, b) in expected.iter_mut().enumerate() { *b = pattern[i % pattern.len()]; }
    let mut remaining = size_bytes as usize;
    let mut offset: u64 = 0;
    let mut mismatches: u64 = 0;
    let mut failed_ranges = Vec::new();
    while remaining > 0 {
        let n = buf.len().min(remaining);
        f.read_exact(&mut buf[..n])?;
        if buf[..n] != expected[..n] {
            mismatches += 1;
            failed_ranges.push(FailedRange {
                start_lba: offset / 512,
                end_lba: (offset + n as u64) / 512,
                expected_hex: hex::encode(&expected[..n.min(16)]),
                actual_hex: hex::encode(&buf[..n.min(16)]),
            });
        }
        offset += n as u64;
        remaining -= n;
    }
    Ok(VerifyResult {
        level: 4, pass: -1, ok: mismatches == 0,
        failed_ranges_count: mismatches, hash_hex: None,
        failed_ranges, stats: None,
    })
}

/// Compute Shannon entropy, chi-square, p-value, and byte frequency max
/// deviation over the device content.
pub fn compute_statistics(
    f: &mut File,
    size_bytes: u64,
    io_block: usize,
) -> Result<StatisticalResult, VerifyError> {
    f.seek(SeekFrom::Start(0))?;
    let mut byte_counts = [0u64; 256];
    let mut buf = vec![0u8; io_block];
    let mut remaining = size_bytes as usize;
    while remaining > 0 {
        let n = buf.len().min(remaining);
        f.read_exact(&mut buf[..n])?;
        for &b in &buf[..n] { byte_counts[b as usize] += 1; }
        remaining -= n;
    }
    Ok(pass::statistics_from_counts(&byte_counts))
}

/// Abramowitz & Stegun 7.1.26 error function approximation (x >= 0,
/// absolute error < 1.5e-7).
pub(crate) fn erf_approx(x: f64) -> f64 {
    let t = 1.0 / (1.0 + 0.3275911 * x);
    1.0 - (((((1.061405429 * t - 1.453152027) * t) + 1.421413741) * t - 0.284496736) * t + 0.254829592) * t * (-x * x).exp()
}

/// Upper-tail p-value of a chi-square statistic with `df` degrees of
/// freedom, via the Wilson–Hilferty normal approximation.
pub(crate) fn chi_square_p_value(chi_square: f64, df: f64) -> f64 {
    let z = ((chi_square / df).cbrt() - (1.0 - 2.0 / (9.0 * df))) / (2.0 / (9.0 * df)).sqrt();
    let tail = 0.5 * (1.0 - erf_approx(z.abs() / std::f64::consts::SQRT_2)); // P(Z > |z|)
    if z >= 0.0 { tail } else { 1.0 - tail }
}

/// Smallest chi-square p-value accepted for random data. Genuine random
/// data falls below it in 0.1% of runs; patterned data scores ~0.
pub const MIN_P_VALUE: f64 = 0.001;

/// Full statistical verification: read the whole device, compute statistics.
/// `ok` is true iff Shannon entropy ≥ 7.99 and chi-square p-value ≥ MIN_P_VALUE.
pub fn verify_statistical(
    f: &mut File,
    size_bytes: u64,
    io_block: usize,
) -> Result<VerifyResult, VerifyError> {
    let stats = compute_statistics(f, size_bytes, io_block)?;
    let ok = stats.shannon_entropy >= 7.99 && stats.chi_square_p_value >= MIN_P_VALUE;
    Ok(VerifyResult {
        level: 5, pass: -1, ok,
        failed_ranges_count: if ok { 0 } else { 1 },
        hash_hex: None, failed_ranges: Vec::new(),
        stats: Some(stats),
    })
}

#[cfg(test)]
mod v05_tests {
    use super::*;
    use std::io::Write;

    fn make_temp_file(size: usize, fill: u8) -> (std::path::PathBuf, File) {
        let path = std::env::temp_dir().join(format!("scuttle-verify-{}.bin", uuid::Uuid::new_v4()));
        let mut f = File::create(&path).unwrap();
        let chunk = vec![fill; 64 * 1024];
        let mut remaining = size;
        while remaining > 0 {
            let n = chunk.len().min(remaining);
            f.write_all(&chunk[..n]).unwrap();
            remaining -= n;
        }
        f.sync_all().unwrap();
        drop(f);
        let f = File::open(&path).unwrap();
        (path, f)
    }

    #[test]
    fn statistics_on_all_zeros() {
        let (path, mut f) = make_temp_file(64 * 1024, 0x00);
        let s = compute_statistics(&mut f, 64 * 1024, 4096).unwrap();
        assert!(s.shannon_entropy < 0.01, "entropy={} expected <0.01", s.shannon_entropy);
        assert!(s.chi_square > 1000.0);
        assert!(s.chi_square_p_value < 0.01);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn statistics_on_random_data() {
        let path = std::env::temp_dir().join(format!("scuttle-verify-rng-{}.bin", uuid::Uuid::new_v4()));
        let mut f = std::fs::File::create(&path).unwrap();
        let mut urandom = std::fs::File::open("/dev/urandom").unwrap();
        let mut buf = vec![0u8; 64 * 1024];
        use std::io::Read;
        urandom.read_exact(&mut buf).unwrap();
        f.write_all(&buf).unwrap();
        f.sync_all().unwrap();
        drop(f);
        let mut f = File::open(&path).unwrap();
        let s = compute_statistics(&mut f, 64 * 1024, 4096).unwrap();
        assert!(s.shannon_entropy > 7.99, "entropy={} expected >7.99", s.shannon_entropy);
        assert!(s.chi_square_p_value > MIN_P_VALUE, "p-value={} expected >{MIN_P_VALUE}", s.chi_square_p_value);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn chi_square_p_value_matches_known_points() {
        // df=255: median ~254.3, 95th percentile ~293.2, 99th ~310.5.
        assert!((chi_square_p_value(254.33, 255.0) - 0.5).abs() < 0.01);
        assert!((chi_square_p_value(293.25, 255.0) - 0.05).abs() < 0.005);
        assert!((chi_square_p_value(310.46, 255.0) - 0.01).abs() < 0.002);
        assert!(chi_square_p_value(200.0, 255.0) > 0.99);
    }

    #[test]
    fn spot_verify_zero_pattern_passes() {
        let (path, mut f) = make_temp_file(64 * 1024, 0x00);
        let r = verify_static_pattern_spot(&mut f, 64 * 1024, &[0x00], 0.1, 4096, &[1,2,3]).unwrap();
        assert!(r.ok);
        assert_eq!(r.failed_ranges_count, 0);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn spot_verify_detects_mismatch() {
        let (path, mut f) = make_temp_file(64 * 1024, 0xFF);
        let r = verify_static_pattern_spot(&mut f, 64 * 1024, &[0x00], 0.5, 4096, &[1,2,3]).unwrap();
        assert!(!r.ok);
        assert!(r.failed_ranges_count > 0);
        assert!(!r.failed_ranges.is_empty());
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn block_verify_zero_pattern_passes() {
        let (path, mut f) = make_temp_file(64 * 1024, 0x00);
        let r = verify_static_pattern_blocks(&mut f, 64 * 1024, &[0x00], 4096, 4096).unwrap();
        assert!(r.ok);
        std::fs::remove_file(&path).ok();
    }
}
