//! Block-level pass I/O.
//!
//! Every write, verify and hash loop of the wipe engine runs through this
//! module, so cancellation, progress, I/O order, sync interval, error policy
//! and O_DIRECT buffers behave the same for every pass.
//!
//! A pass covers `size` bytes split into `io_block`-sized blocks (the last
//! one may be shorter). The *sequence index* `i` (0, 1, 2, ...) says which
//! chunk of the fill stream is produced next; the *order* maps it to the
//! block number on the device:
//!
//! | order   | block for sequence index `i`                     |
//! |---------|--------------------------------------------------|
//! | forward | `i`                                              |
//! | reverse | `n - 1 - i`                                      |
//! | scatter | `perm[i]`, a Fisher-Yates shuffle of `0..n`       |
//!
//! A PRNG fill is one continuous stream in sequence order, so verifying with
//! the same `IoCtl` (same order and seed) regenerates exactly what was
//! written.

use std::alloc::{alloc_zeroed, dealloc, Layout};
use std::fs::File;
use std::ops::{Deref, DerefMut};
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use scuttle_hash::HashProvider;
use scuttle_prng::{PrngProvider, PrngState};

use crate::{FailedRange, StatisticalResult, VerifyError, VerifyResult};

/// Sector size used for the LBA numbers in failure reports.
pub const LBA_BYTES: u64 = 512;

/// Most failed ranges kept in a result; every mismatch is still counted.
pub const MAX_FAILED_RANGES: usize = 1024;

/// What a pass writes, or what a verify pass expects to read back.
#[derive(Clone, Copy)]
pub enum Fill<'a> {
    /// A byte pattern repeated across the device.
    Pattern(&'a [u8]),
    /// One continuous PRNG stream seeded with `seed`.
    Prng { prng: &'a dyn PrngProvider, seed: &'a [u8] },
}

/// Order in which the blocks of a pass are visited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IoOrder {
    #[default]
    Forward,
    Reverse,
    Scatter,
}

impl IoOrder {
    pub fn as_str(&self) -> &'static str {
        match self {
            IoOrder::Forward => "forward",
            IoOrder::Reverse => "reverse",
            IoOrder::Scatter => "scatter",
        }
    }
}

/// Progress callback: `(bytes_done, bytes_total)` of the current pass.
pub type PassProgress<'a> = &'a (dyn Fn(u64, u64) + Sync);

/// Controls shared by every pass.
#[derive(Clone, Copy)]
pub struct IoCtl<'a> {
    /// Block size in bytes.
    pub io_block: usize,
    /// Visiting order of the blocks.
    pub order: IoOrder,
    /// Seed of the scatter permutation (ignored for forward/reverse).
    pub order_seed: u64,
    /// `fdatasync` after this many written blocks; 0 syncs once at the end.
    pub sync_every: u64,
    /// Extra attempts for a block whose read or write fails.
    pub retries: u32,
    /// Stop the pass at the first block that still fails after the retries.
    /// When false the block is recorded as a failed range and the pass goes on.
    pub abort_on_block_error: bool,
    /// Set by a signal handler or a UI to stop at the next block boundary.
    pub cancel: Option<&'a AtomicBool>,
    /// Called after every block.
    pub progress: Option<PassProgress<'a>>,
    /// Buffer alignment: O_DIRECT needs the device's logical block size.
    pub align: usize,
    /// Counts every retried read or write.
    pub retry_counter: Option<&'a AtomicU32>,
}

impl Default for IoCtl<'_> {
    fn default() -> Self {
        Self {
            io_block: 4 * 1024 * 1024,
            order: IoOrder::Forward,
            order_seed: 0,
            sync_every: 0,
            retries: 2,
            abort_on_block_error: true,
            cancel: None,
            progress: None,
            align: 4096,
            retry_counter: None,
        }
    }
}

impl IoCtl<'_> {
    fn cancelled(&self) -> bool {
        self.cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false)
    }
    fn report(&self, done: u64, total: u64) {
        if let Some(cb) = self.progress {
            cb(done, total);
        }
    }
}

/// Result of a write pass.
#[derive(Debug, Clone, Default)]
pub struct PassStats {
    /// Bytes successfully written.
    pub bytes: u64,
    /// Blocks that failed after all retries (only when not aborting).
    pub bad_blocks: u64,
    /// LBA ranges of those blocks (merged, at most `MAX_FAILED_RANGES`).
    pub failed_ranges: Vec<FailedRange>,
}

// ---------------------------------------------------------------------------
// Aligned buffer
// ---------------------------------------------------------------------------

/// A zeroed heap buffer whose start is aligned to `align` bytes, as O_DIRECT
/// requires. Buffered I/O accepts it as well.
pub struct AlignedBuf {
    ptr: *mut u8,
    len: usize,
    layout: Layout,
}

impl AlignedBuf {
    pub fn new(len: usize, align: usize) -> Self {
        let align = align.max(1).next_power_of_two();
        let layout = Layout::from_size_align(len.max(1), align)
            .expect("buffer layout: size overflow");
        // SAFETY: the layout has a non-zero size.
        let ptr = unsafe { alloc_zeroed(layout) };
        if ptr.is_null() {
            std::alloc::handle_alloc_error(layout);
        }
        Self { ptr, len, layout }
    }
}

impl Deref for AlignedBuf {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        // SAFETY: ptr is valid for len bytes for the life of self.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl DerefMut for AlignedBuf {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: ptr is valid for len bytes and uniquely borrowed.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        // SAFETY: ptr was allocated with this layout.
        unsafe { dealloc(self.ptr, self.layout) }
    }
}

// ---------------------------------------------------------------------------
// Block layout and order
// ---------------------------------------------------------------------------

struct Blocks {
    size: u64,
    io_block: u64,
    blocks: u64,
}

impl Blocks {
    fn new(size: u64, io_block: usize) -> Self {
        let io_block = io_block.max(1) as u64;
        Self { size, io_block, blocks: size.div_ceil(io_block) }
    }
    fn offset(&self, block: u64) -> u64 {
        block * self.io_block
    }
    fn len(&self, block: u64) -> usize {
        (self.io_block.min(self.size - self.offset(block))) as usize
    }
}

/// Maps sequence indices to block numbers.
enum Order {
    Forward,
    Reverse(u64),
    Scatter(Vec<u64>),
}

impl Order {
    fn new(order: IoOrder, blocks: u64, seed: u64) -> Self {
        match order {
            IoOrder::Forward => Order::Forward,
            IoOrder::Reverse => Order::Reverse(blocks),
            IoOrder::Scatter => Order::Scatter(scatter_permutation(blocks, seed)),
        }
    }
    fn block(&self, i: u64) -> u64 {
        match self {
            Order::Forward => i,
            Order::Reverse(n) => n - 1 - i,
            Order::Scatter(perm) => perm[i as usize],
        }
    }
}

/// SplitMix64, used only to shuffle block order (not for wipe data).
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Fisher-Yates shuffle of `0..blocks`, reproducible from `seed`.
pub fn scatter_permutation(blocks: u64, seed: u64) -> Vec<u64> {
    let mut perm: Vec<u64> = (0..blocks).collect();
    let mut state = seed;
    for i in (1..perm.len()).rev() {
        let j = (splitmix64(&mut state) % (i as u64 + 1)) as usize;
        perm.swap(i, j);
    }
    perm
}

// ---------------------------------------------------------------------------
// Fill generation
// ---------------------------------------------------------------------------

enum Source {
    Pattern { block: Vec<u8> },
    Prng(Box<dyn PrngState>),
}

impl Source {
    fn new(fill: &Fill<'_>, io_block: usize) -> Result<Self, VerifyError> {
        match fill {
            Fill::Pattern(pat) => {
                if pat.is_empty() {
                    return Err(VerifyError::Prng("empty fill pattern".into()));
                }
                let block = (0..io_block).map(|i| pat[i % pat.len()]).collect();
                Ok(Source::Pattern { block })
            }
            Fill::Prng { prng, seed } => prng
                .init(seed)
                .map(Source::Prng)
                .map_err(|e| VerifyError::Prng(e.to_string())),
        }
    }

    /// Put the next `out.len()` bytes of the fill into `out`. A pattern fill
    /// restarts at the block start, so each block holds the same bytes.
    fn next(&mut self, out: &mut [u8]) -> Result<(), VerifyError> {
        match self {
            Source::Pattern { block } => {
                out.copy_from_slice(&block[..out.len()]);
                Ok(())
            }
            Source::Prng(state) => state.generate(out).map_err(|e| VerifyError::Prng(e.to_string())),
        }
    }

    fn is_pattern(&self) -> bool {
        matches!(self, Source::Pattern { .. })
    }
}

// ---------------------------------------------------------------------------
// Failed-range bookkeeping
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Failures {
    count: u64,
    ranges: Vec<FailedRange>,
}

impl Failures {
    fn add(&mut self, offset: u64, len: usize, expected: &[u8], actual: &[u8]) {
        self.count += 1;
        let start = offset / LBA_BYTES;
        let end = (offset + len as u64).div_ceil(LBA_BYTES);
        if let Some(last) = self.ranges.last_mut() {
            if last.end_lba == start {
                last.end_lba = end;
                return;
            }
        }
        if self.ranges.len() < MAX_FAILED_RANGES {
            self.ranges.push(FailedRange {
                start_lba: start,
                end_lba: end,
                expected_hex: hex::encode(&expected[..expected.len().min(16)]),
                actual_hex: hex::encode(&actual[..actual.len().min(16)]),
            });
        }
    }
}

/// Run `op` up to `1 + ctl.retries` times.
fn with_retries<T>(
    ctl: &IoCtl<'_>,
    mut op: impl FnMut() -> std::io::Result<T>,
) -> std::io::Result<T> {
    let mut attempt = 0;
    loop {
        match op() {
            Ok(v) => return Ok(v),
            Err(e) if attempt < ctl.retries => {
                attempt += 1;
                if let Some(c) = ctl.retry_counter {
                    c.fetch_add(1, Ordering::Relaxed);
                }
                log::warn!("I/O error ({e}); retry {attempt}/{}", ctl.retries);
            }
            Err(e) => return Err(e),
        }
    }
}

// ---------------------------------------------------------------------------
// Passes
// ---------------------------------------------------------------------------

/// Write `fill` over the first `size` bytes of `f`.
pub fn write_pass(f: &File, size: u64, fill: &Fill<'_>, ctl: &IoCtl<'_>) -> Result<PassStats, VerifyError> {
    let lay = Blocks::new(size, ctl.io_block);
    let order = Order::new(ctl.order, lay.blocks, ctl.order_seed);
    let mut src = Source::new(fill, ctl.io_block)?;
    let mut buf = AlignedBuf::new(ctl.io_block, ctl.align);
    let mut stats = PassStats::default();
    let mut fails = Failures::default();
    let mut done: u64 = 0;

    for i in 0..lay.blocks {
        if ctl.cancelled() {
            f.sync_data()?;
            return Err(VerifyError::Cancelled { bytes_done: done });
        }
        let block = order.block(i);
        let (off, len) = (lay.offset(block), lay.len(block));
        src.next(&mut buf[..len])?;
        match with_retries(ctl, || f.write_all_at(&buf[..len], off)) {
            Ok(()) => stats.bytes += len as u64,
            Err(e) if ctl.abort_on_block_error => return Err(e.into()),
            Err(e) => {
                log::error!("write failed at offset {off} ({len} bytes): {e}; continuing");
                fails.add(off, len, &buf[..len.min(16)], &[]);
            }
        }
        done += len as u64;
        if ctl.sync_every > 0 && (i + 1) % ctl.sync_every == 0 {
            f.sync_data()?;
        }
        ctl.report(done, size);
    }
    f.sync_data()?;
    stats.bad_blocks = fails.count;
    stats.failed_ranges = fails.ranges;
    Ok(stats)
}

/// Read back the first `size` bytes of `f` and compare them with `fill`,
/// visiting blocks in the same order the write pass used.
///
/// With `hash` set, the result also carries a hash of the device content in
/// offset order; with `stats` set, it carries byte statistics (entropy,
/// chi-square). A mismatch is not an error: the result has `ok = false` and
/// the failed LBA ranges.
pub fn verify_pass(
    f: &File,
    size: u64,
    fill: &Fill<'_>,
    ctl: &IoCtl<'_>,
    hash: Option<&dyn HashProvider>,
    stats: bool,
) -> Result<VerifyResult, VerifyError> {
    let lay = Blocks::new(size, ctl.io_block);
    let mut src = Source::new(fill, ctl.io_block)?;
    // A hash must follow offset order. A pattern compares the same in any
    // order, so read forward and hash in the same pass; a reordered PRNG
    // stream is compared in its own order and hashed by a second, forward read.
    let compare_order = if src.is_pattern() { IoOrder::Forward } else { ctl.order };
    let hash_inline = compare_order == IoOrder::Forward;
    let order = Order::new(compare_order, lay.blocks, ctl.order_seed);

    let mut buf = AlignedBuf::new(ctl.io_block, ctl.align);
    let mut expected = vec![0u8; ctl.io_block];
    let mut hstate = if hash_inline { hash.map(|h| h.new_state()) } else { None };
    let mut counts = stats.then(|| [0u64; 256]);
    let mut fails = Failures::default();
    let mut done: u64 = 0;

    for i in 0..lay.blocks {
        if ctl.cancelled() {
            return Err(VerifyError::Cancelled { bytes_done: done });
        }
        let block = order.block(i);
        let (off, len) = (lay.offset(block), lay.len(block));
        src.next(&mut expected[..len])?;
        match with_retries(ctl, || f.read_exact_at(&mut buf[..len], off)) {
            Ok(()) => {
                if buf[..len] != expected[..len] {
                    let first = buf[..len].iter().zip(&expected[..len]).position(|(a, b)| a != b).unwrap_or(0);
                    let tail = (first..len).take(16);
                    let (e, a): (Vec<u8>, Vec<u8>) = tail.map(|k| (expected[k], buf[k])).unzip();
                    fails.add(off + first as u64, len - first, &e, &a);
                }
                if let Some(h) = hstate.as_mut() {
                    h.update(&buf[..len]);
                }
                if let Some(c) = counts.as_mut() {
                    buf[..len].iter().for_each(|&b| c[b as usize] += 1);
                }
            }
            Err(e) if ctl.abort_on_block_error => return Err(e.into()),
            Err(e) => {
                log::error!("read failed at offset {off} ({len} bytes): {e}; continuing");
                fails.add(off, len, &expected[..len.min(16)], &[]);
            }
        }
        done += len as u64;
        ctl.report(done, size);
    }

    let hash_hex = match (hash, hstate) {
        (Some(h), Some(state)) => Some(finish_hash(h, state)?),
        (Some(h), None) => Some(hash_pass(f, size, h, ctl)?),
        _ => None,
    };
    let stats = counts.map(|c| statistics_from_counts(&c));
    Ok(VerifyResult {
        level: 0,
        pass: -1,
        ok: fails.count == 0,
        failed_ranges_count: fails.count,
        hash_hex,
        failed_ranges: fails.ranges,
        stats,
    })
}

/// Spot-check `fraction` of the blocks of a pattern fill (0.0 < fraction <= 1.0).
/// The blocks are a reproducible sample chosen from `ctl.order_seed`.
pub fn spot_verify_pass(
    f: &File,
    size: u64,
    pattern: &[u8],
    fraction: f64,
    ctl: &IoCtl<'_>,
) -> Result<VerifyResult, VerifyError> {
    let lay = Blocks::new(size, ctl.io_block);
    let fraction = fraction.clamp(f64::MIN_POSITIVE, 1.0);
    let sample = ((lay.blocks as f64 * fraction).ceil() as u64).clamp(1.min(lay.blocks), lay.blocks);
    let mut picks = scatter_permutation(lay.blocks, ctl.order_seed ^ 0x5307_5A3F);
    picks.truncate(sample as usize);
    picks.sort_unstable();

    let mut src = Source::new(&Fill::Pattern(pattern), ctl.io_block)?;
    let mut expected = vec![0u8; ctl.io_block];
    src.next(&mut expected)?;
    let mut buf = AlignedBuf::new(ctl.io_block, ctl.align);
    let mut fails = Failures::default();
    let total: u64 = picks.iter().map(|&b| lay.len(b) as u64).sum();
    let mut done = 0u64;

    for &block in &picks {
        if ctl.cancelled() {
            return Err(VerifyError::Cancelled { bytes_done: done });
        }
        let (off, len) = (lay.offset(block), lay.len(block));
        match with_retries(ctl, || f.read_exact_at(&mut buf[..len], off)) {
            Ok(()) if buf[..len] != expected[..len] => {
                fails.add(off, len, &expected[..len.min(16)], &buf[..len.min(16)]);
            }
            Ok(()) => {}
            Err(e) if ctl.abort_on_block_error => return Err(e.into()),
            Err(e) => {
                log::error!("read failed at offset {off}: {e}; continuing");
                fails.add(off, len, &expected[..len.min(16)], &[]);
            }
        }
        done += len as u64;
        ctl.report(done, total);
    }
    Ok(VerifyResult {
        level: 3,
        pass: -1,
        ok: fails.count == 0,
        failed_ranges_count: fails.count,
        hash_hex: None,
        failed_ranges: fails.ranges,
        stats: None,
    })
}

/// Hash the first `size` bytes of `f` in offset order.
pub fn hash_pass(f: &File, size: u64, hash: &dyn HashProvider, ctl: &IoCtl<'_>) -> Result<String, VerifyError> {
    let lay = Blocks::new(size, ctl.io_block);
    let mut state = hash.new_state();
    let mut buf = AlignedBuf::new(ctl.io_block, ctl.align);
    let mut done = 0u64;
    for block in 0..lay.blocks {
        if ctl.cancelled() {
            return Err(VerifyError::Cancelled { bytes_done: done });
        }
        let (off, len) = (lay.offset(block), lay.len(block));
        with_retries(ctl, || f.read_exact_at(&mut buf[..len], off))?;
        state.update(&buf[..len]);
        done += len as u64;
        ctl.report(done, size);
    }
    finish_hash(hash, state)
}

fn finish_hash(hash: &dyn HashProvider, state: Box<dyn scuttle_hash::HashState>) -> Result<String, VerifyError> {
    let mut out = vec![0u8; hash.output_bytes()];
    state.finalize_into(&mut out)?;
    Ok(hex::encode(out))
}

/// Byte statistics from a 256-bucket histogram.
pub fn statistics_from_counts(counts: &[u64; 256]) -> StatisticalResult {
    let total: u64 = counts.iter().sum();
    if total == 0 {
        return StatisticalResult::default();
    }
    let t = total as f64;
    let entropy = counts.iter().filter(|&&c| c > 0).map(|&c| {
        let p = c as f64 / t;
        -p * p.log2()
    }).sum();
    let expected = t / 256.0;
    let chi_square: f64 = counts.iter().map(|&c| (c as f64 - expected).powi(2) / expected).sum();
    let p_value = crate::chi_square_p_value(chi_square, 255.0);
    let max_dev = counts.iter().map(|&c| (c as f64 / t - 1.0 / 256.0).abs()).fold(0.0, f64::max);
    StatisticalResult {
        shannon_entropy: entropy,
        chi_square,
        chi_square_p_value: p_value,
        byte_freq_max_dev: max_dev,
        byte_count: total,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scuttle_hash::Sha256;
    use scuttle_prng::ChaCha20Prng;
    use std::sync::Mutex;

    fn temp_file(size: u64) -> (std::path::PathBuf, File) {
        let path = std::env::temp_dir().join(format!("scuttle-pass-{}.bin", uuid::Uuid::new_v4()));
        let f = std::fs::OpenOptions::new().read(true).write(true).create_new(true).open(&path).unwrap();
        f.set_len(size).unwrap();
        (path, f)
    }

    fn ctl(order: IoOrder) -> IoCtl<'static> {
        IoCtl { io_block: 4096, order, order_seed: 42, ..Default::default() }
    }

    #[test]
    fn prng_round_trip_in_every_order() {
        let size = 4096 * 7 + 100;
        for order in [IoOrder::Forward, IoOrder::Reverse, IoOrder::Scatter] {
            let (path, f) = temp_file(size);
            let fill = Fill::Prng { prng: &ChaCha20Prng, seed: &[7u8; 64] };
            let w = write_pass(&f, size, &fill, &ctl(order)).unwrap();
            assert_eq!(w.bytes, size);
            let v = verify_pass(&f, size, &fill, &ctl(order), Some(&Sha256), true).unwrap();
            assert!(v.ok, "{order:?}");
            assert!(v.hash_hex.is_some());
            assert!(v.stats.unwrap().shannon_entropy > 7.0);
            std::fs::remove_file(path).ok();
        }
    }

    #[test]
    fn hash_is_independent_of_order() {
        let size = 4096 * 5 + 17;
        let fill = Fill::Prng { prng: &ChaCha20Prng, seed: &[3u8; 64] };
        let (p1, f1) = temp_file(size);
        write_pass(&f1, size, &fill, &ctl(IoOrder::Scatter)).unwrap();
        let h1 = verify_pass(&f1, size, &fill, &ctl(IoOrder::Scatter), Some(&Sha256), false).unwrap().hash_hex;
        let h2 = Some(hash_pass(&f1, size, &Sha256, &ctl(IoOrder::Forward)).unwrap());
        assert_eq!(h1, h2);
        std::fs::remove_file(p1).ok();
    }

    #[test]
    fn mismatch_is_mapped_to_lba_ranges() {
        let size = 4096 * 4;
        let (path, f) = temp_file(size);
        write_pass(&f, size, &Fill::Pattern(&[0x00]), &ctl(IoOrder::Forward)).unwrap();
        f.write_all_at(&[0xAA; 1024], 4096 + 512).unwrap();
        let v = verify_pass(&f, size, &Fill::Pattern(&[0x00]), &ctl(IoOrder::Forward), None, false).unwrap();
        assert!(!v.ok);
        assert_eq!(v.failed_ranges_count, 1);
        assert_eq!(v.failed_ranges[0].start_lba, (4096 + 512) / 512);
        assert_eq!(v.failed_ranges[0].actual_hex, "aa".repeat(16));
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn cancel_stops_at_a_block_boundary() {
        let size = 4096 * 50;
        let (path, f) = temp_file(size);
        let flag = AtomicBool::new(false);
        let calls = Mutex::new(0u32);
        let progress = |_: u64, _: u64| {
            let mut c = calls.lock().unwrap();
            *c += 1;
            if *c == 3 { flag.store(true, Ordering::Relaxed); }
        };
        let c = IoCtl { cancel: Some(&flag), progress: Some(&progress), ..ctl(IoOrder::Forward) };
        match write_pass(&f, size, &Fill::Pattern(&[0xFF]), &c) {
            Err(VerifyError::Cancelled { bytes_done }) => assert_eq!(bytes_done, 3 * 4096),
            other => panic!("expected Cancelled, got {other:?}"),
        }
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn spot_check_finds_a_bad_block() {
        let size = 4096 * 8;
        let (path, f) = temp_file(size);
        write_pass(&f, size, &Fill::Pattern(&[0xFF]), &ctl(IoOrder::Forward)).unwrap();
        assert!(spot_verify_pass(&f, size, &[0xFF], 1.0, &ctl(IoOrder::Forward)).unwrap().ok);
        f.write_all_at(&[0u8; 8], 4096 * 6).unwrap();
        let v = spot_verify_pass(&f, size, &[0xFF], 1.0, &ctl(IoOrder::Forward)).unwrap();
        assert!(!v.ok);
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn scatter_permutation_is_a_permutation() {
        let mut p = scatter_permutation(1000, 9);
        p.sort_unstable();
        assert_eq!(p, (0..1000).collect::<Vec<_>>());
    }
}
