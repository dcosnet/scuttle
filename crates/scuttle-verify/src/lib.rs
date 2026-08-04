//! Layer 6 - Verification Engine
//!
//! After a pass (or after the whole job), prove that the device's content
//! matches what the wipe engine claims it wrote. See `docs/MANIFEST.md`
//! §5 Layer 6.
//!
//! v0.5 scope (this release):
//!   * Static-pattern verification — re-read every sector and compare.
//!   * PRNG-stream verification — re-derive the stream and compare.
//!   * Whole-device hash — SHA-256/512, BLAKE3 over the entire device.
//!   * Spot verification — randomly sample N% of sectors (default 5%).
//!   * Block verification — re-read fixed-size blocks for large devices.
//!   * Statistical verification — Shannon entropy, chi-square, byte frequency.
//!   * Failure mapping — LBA range tracking for mismatches.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use thiserror::Error;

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

/// Verify that a device file contains `pattern` repeated across its entire
/// extent, sector by sector. `pattern` is the byte pattern (1..N bytes); it is
/// repeated to fill the I/O buffer and compared.
pub fn verify_static_pattern(
    f: &mut File,
    size_bytes: u64,
    pattern: &[u8],
    io_block: usize,
) -> Result<VerifyResult, VerifyError> {
    assert!(!pattern.is_empty(), "pattern must be non-empty");
    f.seek(SeekFrom::Start(0))?;
    let mut buf = vec![0u8; io_block];
    let mut expected = vec![0u8; io_block];
    for (i, b) in expected.iter_mut().enumerate() {
        *b = pattern[i % pattern.len()];
    }
    let mut remaining = size_bytes as usize;
    let mut offset: u64 = 0;
    let mut mismatches: u64 = 0;
    while remaining > 0 {
        let n = buf.len().min(remaining);
        f.read_exact(&mut buf[..n])?;
        if buf[..n] != expected[..n] {
            let first = buf[..n].iter().zip(expected[..n].iter())
                .position(|(a, b)| a != b).unwrap_or(0);
            log::warn!(
                "verify_static_pattern: mismatch at offset {} (expected {:#x}, got {:#x})",
                offset + first as u64,
                expected[first], buf[first],
            );
            mismatches += 1;
        }
        offset += n as u64;
        remaining -= n;
    }
    if mismatches == 0 {
        Ok(VerifyResult { level: 1, pass: -1, ok: true,
                          failed_ranges_count: 0, hash_hex: None, failed_ranges: Vec::new(), stats: None })
    } else {
        Err(VerifyError::SectorMismatches { count: mismatches })
    }
}

/// Compute a hash over the entire device (or first `size_bytes` of it).
/// Used as a "final-pass whole-device hash" binding into the audit record.
pub fn whole_device_hash(
    f: &mut File,
    size_bytes: u64,
    hash: &dyn HashProvider,
    io_block: usize,
) -> Result<String, VerifyError> {
    f.seek(SeekFrom::Start(0))?;
    let mut state = hash.new_state();
    let mut buf = vec![0u8; io_block];
    let mut remaining = size_bytes as usize;
    while remaining > 0 {
        let n = buf.len().min(remaining);
        f.read_exact(&mut buf[..n])?;
        state.update(&buf[..n]);
        remaining -= n;
    }
    let mut out = vec![0u8; hash.output_bytes()];
    Box::new(state).finalize_into(&mut out)?;
    Ok(hex::encode(out))
}

/// Verify that a device contains the output of a PRNG stream that was seeded
/// with `seed`. We re-init the PRNG from `seed`, regenerate the same stream,
/// and compare byte-for-byte. This is the random-pass verification path.
pub fn verify_prng_stream(
    f: &mut File,
    size_bytes: u64,
    prng: &dyn PrngProvider,
    seed: &[u8],
    io_block: usize,
) -> Result<VerifyResult, VerifyError> {
    f.seek(SeekFrom::Start(0))?;
    let mut state = prng.init(seed).map_err(|e| VerifyError::Prng(e.to_string()))?;
    let mut buf = vec![0u8; io_block];
    let mut gen = vec![0u8; io_block];
    let mut remaining = size_bytes as usize;
    let mut mismatches: u64 = 0;
    while remaining > 0 {
        let n = buf.len().min(remaining);
        f.read_exact(&mut buf[..n])?;
        state.generate(&mut gen[..n]).map_err(|e| VerifyError::Prng(e.to_string()))?;
        if buf[..n] != gen[..n] {
            mismatches += 1;
            log::warn!("verify_prng_stream: mismatch in block starting at offset {}",
                       size_bytes as u64 - remaining as u64);
        }
        remaining -= n;
    }
    if mismatches == 0 {
        Ok(VerifyResult { level: 1, pass: -1, ok: true,
                          failed_ranges_count: 0, hash_hex: None, failed_ranges: Vec::new(), stats: None })
    } else {
        Err(VerifyError::SectorMismatches { count: mismatches })
    }
}

/// Convenience: write `pattern` (repeated) to `f` for `size_bytes` bytes.
/// Used by the wipe engine to perform a Zero / One / static-pattern pass.
pub fn write_static_pattern(
    f: &mut File,
    size_bytes: u64,
    pattern: &[u8],
    io_block: usize,
) -> Result<u64, VerifyError> {
    assert!(!pattern.is_empty());
    f.seek(SeekFrom::Start(0))?;
    let mut buf = vec![0u8; io_block];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = pattern[i % pattern.len()];
    }
    let mut remaining = size_bytes as usize;
    let mut written: u64 = 0;
    while remaining > 0 {
        let n = buf.len().min(remaining);
        f.write_all(&buf[..n])?;
        remaining -= n;
        written += n as u64;
    }
    f.sync_data()?;
    Ok(written)
}

/// Write `size_bytes` of PRNG output to `f`, starting at offset 0.
pub fn write_prng_stream(
    f: &mut File,
    size_bytes: u64,
    prng: &dyn PrngProvider,
    seed: &[u8],
    io_block: usize,
) -> Result<u64, VerifyError> {
    f.seek(SeekFrom::Start(0))?;
    let mut state = prng.init(seed).map_err(|e| VerifyError::Prng(e.to_string()))?;
    let mut buf = vec![0u8; io_block];
    let mut remaining = size_bytes as usize;
    let mut written: u64 = 0;
    while remaining > 0 {
        let n = buf.len().min(remaining);
        state.generate(&mut buf[..n]).map_err(|e| VerifyError::Prng(e.to_string()))?;
        f.write_all(&buf[..n])?;
        remaining -= n;
        written += n as u64;
    }
    f.sync_data()?;
    Ok(written)
}

// ===========================================================================
// v0.5: Spot verification, block verification, statistical verification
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
    let mut total: u64 = 0;
    while remaining > 0 {
        let n = buf.len().min(remaining);
        f.read_exact(&mut buf[..n])?;
        for &b in &buf[..n] { byte_counts[b as usize] += 1; }
        remaining -= n;
        total += n as u64;
    }
    if total == 0 { return Ok(StatisticalResult::default()); }
    let mut entropy = 0.0f64;
    for &c in &byte_counts {
        if c > 0 {
            let p = c as f64 / total as f64;
            entropy -= p * p.log2();
        }
    }
    let expected = total as f64 / 256.0;
    let mut chi_sq = 0.0f64;
    for &c in &byte_counts {
        let diff = c as f64 - expected;
        chi_sq += diff * diff / expected;
    }
    let df = 255.0f64;
    let z = ((chi_sq / df).cbrt() - (1.0 - 2.0 / (9.0 * df))) / (2.0 / (9.0 * df)).sqrt();
    let p_value = 0.5 * (1.0 - erf_approx(z.abs()));
    let mut max_dev = 0.0f64;
    for &c in &byte_counts {
        let freq = c as f64 / total as f64;
        let dev = (freq - 1.0 / 256.0).abs();
        if dev > max_dev { max_dev = dev; }
    }
    Ok(StatisticalResult {
        shannon_entropy: entropy,
        chi_square: chi_sq,
        chi_square_p_value: p_value,
        byte_freq_max_dev: max_dev,
        byte_count: total,
    })
}

/// Abramowitz & Stegun 7.1.26 error function approximation.
fn erf_approx(x: f64) -> f64 {
    let t = 1.0 / (1.0 + 0.3275911 * x);
    let y = 1.0 - (((((1.061405429 * t - 1.453152027) * t) + 1.421413741) * t - 0.284496736) * t + 0.254829592) * t * (-x * x).exp();
    y
}

/// Full statistical verification: read the whole device, compute statistics.
/// `ok` is true iff Shannon entropy ≥ 7.99 and chi-square p-value ≥ 0.01.
pub fn verify_statistical(
    f: &mut File,
    size_bytes: u64,
    io_block: usize,
) -> Result<VerifyResult, VerifyError> {
    let stats = compute_statistics(f, size_bytes, io_block)?;
    let ok = stats.shannon_entropy >= 7.99 && stats.chi_square_p_value >= 0.01;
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
        assert!(s.chi_square_p_value > 0.01, "p-value={} expected >0.01", s.chi_square_p_value);
        std::fs::remove_file(&path).ok();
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
