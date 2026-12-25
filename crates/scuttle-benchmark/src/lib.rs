//! Layer 16 - Performance Laboratory
//!
//! Benchmark framework for PRNG providers and hash functions. Measures
//! throughput (MB/s) and CPU time, used by:
//!   * `--prng=auto`, which picks the fastest CSPRNG on the current CPU.
//!   * The CLI `scuttle benchmark` subcommand; `--history FILE` appends the
//!     results to a JSONL file for comparing runs over time.
//!
//! Nothing is written to disk unless the caller asks for a history file.

use std::time::Instant;

#[derive(Debug, Clone)]
pub struct BenchResult {
    pub provider_name: String,
    pub throughput_mbps: f64,
    pub duration_sec: f64,
    pub bytes_generated: u64,
}

impl BenchResult {
    pub fn mbps(&self) -> f64 { self.throughput_mbps }
}

/// Benchmark a single PRNG provider.
///
/// Generates `total_bytes` of output in `block_size` chunks, measures the
/// wall-clock time, and reports throughput. The PRNG is seeded with a
/// deterministic seed (so the benchmark is reproducible).
pub fn bench_prng(
    provider: &dyn scuttle_prng::PrngProvider,
    total_bytes: u64,
    block_size: usize,
) -> Result<BenchResult, String> {
    let min_seed = provider.min_seed_bytes();
    let mut seed = vec![0u8; min_seed.max(32)];
    // Deterministic seed for reproducibility.
    for (i, b) in seed.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(0x42);
    }
    let mut state = provider.init(&seed).map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; block_size];
    let start = Instant::now();
    let mut generated: u64 = 0;
    while generated < total_bytes {
        let n = buf.len().min((total_bytes - generated) as usize);
        state.generate(&mut buf[..n]).map_err(|e| e.to_string())?;
        generated += n as u64;
    }
    let dur = start.elapsed();
    let mbps = (generated as f64) / (1024.0 * 1024.0) / dur.as_secs_f64().max(1e-9);
    Ok(BenchResult {
        provider_name: provider.name().into(),
        throughput_mbps: mbps,
        duration_sec: dur.as_secs_f64(),
        bytes_generated: generated,
    })
}

/// Benchmark a PRNG for about `seconds` of wall-clock time.
pub fn bench_prng_for(
    provider: &dyn scuttle_prng::PrngProvider,
    seconds: f64,
    block_size: usize,
) -> Result<BenchResult, String> {
    let mut seed = vec![0u8; provider.min_seed_bytes().max(32)];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(0x42);
    }
    let mut state = provider.init(&seed).map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; block_size.max(1)];
    let limit = std::time::Duration::from_secs_f64(seconds.max(0.01));
    let start = Instant::now();
    let mut generated: u64 = 0;
    while start.elapsed() < limit {
        state.generate(&mut buf).map_err(|e| e.to_string())?;
        generated += buf.len() as u64;
    }
    let dur = start.elapsed().as_secs_f64();
    Ok(BenchResult {
        provider_name: provider.name().into(),
        throughput_mbps: generated as f64 / (1024.0 * 1024.0) / dur.max(1e-9),
        duration_sec: dur,
        bytes_generated: generated,
    })
}

/// Benchmark every PRNG for about `seconds` each, fastest first.
/// With `csprng_only`, providers without the CSPRNG capability are skipped.
pub fn bench_prngs_for(
    registry: &scuttle_prng::PrngRegistry,
    seconds: f64,
    block_size: usize,
    csprng_only: bool,
) -> Vec<BenchResult> {
    let mut results = Vec::new();
    for name in registry.list() {
        let Some(p) = registry.by_name(name) else { continue };
        if csprng_only && !p.capabilities().contains(&scuttle_prng::caps::CSPRNG) {
            continue;
        }
        match bench_prng_for(p, seconds, block_size) {
            Ok(r) => results.push(r),
            Err(e) => log::warn!("bench_prng_for({}) failed: {}", name, e),
        }
    }
    results.sort_by(|a, b| b.throughput_mbps.partial_cmp(&a.throughput_mbps).unwrap_or(std::cmp::Ordering::Equal));
    results
}

/// Benchmark all PRNGs in a registry. Returns results sorted by throughput
/// (fastest first).
pub fn bench_all_prngs(
    registry: &scuttle_prng::PrngRegistry,
    per_provider_bytes: u64,
    block_size: usize,
) -> Vec<BenchResult> {
    let mut results = Vec::new();
    for name in registry.list() {
        if let Some(p) = registry.by_name(name) {
            match bench_prng(p, per_provider_bytes, block_size) {
                Ok(r) => results.push(r),
                Err(e) => log::warn!("bench_prng({}) failed: {}", name, e),
            }
        }
    }
    results.sort_by(|a, b| b.throughput_mbps.partial_cmp(&a.throughput_mbps).unwrap_or(std::cmp::Ordering::Equal));
    results
}

/// Benchmark a single hash provider.
pub fn bench_hash(
    provider: &dyn scuttle_hash::HashProvider,
    total_bytes: u64,
    block_size: usize,
) -> Result<BenchResult, String> {
    let mut state = provider.new_state();
    let buf = vec![0x42u8; block_size];
    let start = Instant::now();
    let mut hashed: u64 = 0;
    while hashed < total_bytes {
        let n = buf.len().min((total_bytes - hashed) as usize);
        state.update(&buf[..n]);
        hashed += n as u64;
    }
    let mut out = vec![0u8; provider.output_bytes()];
    Box::new(state).finalize_into(&mut out).map_err(|e| e.to_string())?;
    let dur = start.elapsed();
    let mbps = (hashed as f64) / (1024.0 * 1024.0) / dur.as_secs_f64().max(1e-9);
    Ok(BenchResult {
        provider_name: provider.name().into(),
        throughput_mbps: mbps,
        duration_sec: dur.as_secs_f64(),
        bytes_generated: hashed,
    })
}

/// Benchmark all hashes in a registry. Returns results sorted by throughput.
pub fn bench_all_hashes(
    registry: &scuttle_hash::HashRegistry,
    per_provider_bytes: u64,
    block_size: usize,
) -> Vec<BenchResult> {
    let mut results = Vec::new();
    for name in registry.list() {
        if let Some(p) = registry.by_name(name) {
            match bench_hash(p, per_provider_bytes, block_size) {
                Ok(r) => results.push(r),
                Err(e) => log::warn!("bench_hash({}) failed: {}", name, e),
            }
        }
    }
    results.sort_by(|a, b| b.throughput_mbps.partial_cmp(&a.throughput_mbps).unwrap_or(std::cmp::Ordering::Equal));
    results
}

/// Format a benchmark leaderboard for display.
pub fn format_leaderboard(results: &[BenchResult]) -> String {
    if results.is_empty() {
        return "(no results)".into();
    }
    let mut out = String::new();
    out.push_str(&format!(
        "{:<30} {:>12} {:>10} {:>14}\n",
        "PROVIDER", "THROUGHPUT", "DURATION", "BYTES",
    ));
    out.push_str(&format!(
        "{:<30} {:>12} {:>10} {:>14}\n",
        "--------", "----------", "--------", "-----",
    ));
    for r in results {
        out.push_str(&format!(
            "{:<30} {:>9.2} MB/s {:>8.3}s {:>14}\n",
            r.provider_name, r.throughput_mbps, r.duration_sec, r.bytes_generated,
        ));
    }
    out
}

/// Pick the fastest provider from a benchmark result list.
pub fn fastest(results: &[BenchResult]) -> Option<&BenchResult> {
    results.iter().max_by(|a, b| {
        a.throughput_mbps.partial_cmp(&b.throughput_mbps).unwrap_or(std::cmp::Ordering::Equal)
    })
}

/// Append a benchmark result to a JSONL history file. Each line is a JSON
/// object with provider_name, throughput_mbps, duration_sec, bytes, timestamp.
pub fn append_history(
    path: &std::path::Path,
    results: &[BenchResult],
) -> std::io::Result<()> {
    use std::io::Write;
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut f = std::fs::OpenOptions::new()
        .create(true).append(true)
        .open(path)?;
    for r in results {
        let line = serde_json::json!({
            "provider": r.provider_name,
            "throughput_mbps": r.throughput_mbps,
            "duration_sec": r.duration_sec,
            "bytes": r.bytes_generated,
            "timestamp": timestamp,
        });
        writeln!(f, "{}", line)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bench_chacha20_returns_result() {
        let r = bench_prng(&scuttle_prng::ChaCha20Prng, 1024 * 1024, 64 * 1024).unwrap();
        assert_eq!(r.provider_name, "ChaCha20 (CSPRNG)");
        assert!(r.throughput_mbps > 0.0);
        assert_eq!(r.bytes_generated, 1024 * 1024);
    }

    #[test]
    fn bench_all_prngs_returns_sorted_results() {
        let reg = scuttle_prng::PrngRegistry::default();
        let results = bench_all_prngs(&reg, 256 * 1024, 64 * 1024);
        assert!(results.len() >= 7, "should benchmark at least 7 PRNGs");
        // Verify sorted descending.
        for i in 1..results.len() {
            assert!(results[i-1].throughput_mbps >= results[i].throughput_mbps,
                "results should be sorted descending by throughput");
        }
    }

    #[test]
    fn bench_all_hashes_returns_results() {
        let reg = scuttle_hash::HashRegistry::default();
        let results = bench_all_hashes(&reg, 256 * 1024, 64 * 1024);
        assert!(results.len() >= 4, "should benchmark at least 4 hashes");
    }

    #[test]
    fn format_leaderboard_non_empty() {
        let reg = scuttle_prng::PrngRegistry::default();
        let results = bench_all_prngs(&reg, 64 * 1024, 64 * 1024);
        let board = format_leaderboard(&results);
        assert!(board.contains("PROVIDER"));
        assert!(board.contains("MB/s"));
    }

    #[test]
    fn fastest_picks_max() {
        let results = vec![
            BenchResult { provider_name: "a".into(), throughput_mbps: 100.0,
                          duration_sec: 0.1, bytes_generated: 1000 },
            BenchResult { provider_name: "b".into(), throughput_mbps: 500.0,
                          duration_sec: 0.1, bytes_generated: 1000 },
            BenchResult { provider_name: "c".into(), throughput_mbps: 200.0,
                          duration_sec: 0.1, bytes_generated: 1000 },
        ];
        let f = fastest(&results).unwrap();
        assert_eq!(f.provider_name, "b");
    }
}
