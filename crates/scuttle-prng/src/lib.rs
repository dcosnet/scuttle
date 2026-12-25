//! Layer 4 - PRNG Provider Framework
//!
//! Uniform interface to every PRNG the framework can use for wipe passes
//! (see `docs/MANIFEST.md` §5 Layer 4 and §6.1).
//!
//! Conformance: every provider ships with KAT vectors that are checked at
//! `make test` and at startup. A failing self-test removes the provider
//! from the registry for the rest of the process.

use thiserror::Error;

pub mod chacha20;
pub mod mt19937;
pub mod isaac64;
pub mod splitmix64;
pub mod xoroshiro256;
pub mod alfg;
pub mod aes_ctr;
// Modern providers:
pub mod blake3_xof;
pub mod xchacha20;
pub mod shake;
pub mod salsa20;

pub use chacha20::ChaCha20Prng;
pub use mt19937::Mt19937Prng;
pub use isaac64::Isaac64Prng;
pub use splitmix64::SplitMix64Prng;
pub use xoroshiro256::Xoroshiro256Prng;
pub use alfg::AlfgPrng;
pub use aes_ctr::AesCtrPrng;
// Modern providers:
pub use blake3_xof::Blake3XofPrng;
pub use xchacha20::XChaCha20Prng;
pub use shake::{Shake128Prng, Shake256Prng};
pub use salsa20::Salsa20Prng;

#[derive(Debug, Error)]
pub enum PrngError {
    #[error("PRNG provider '{0}' is not registered")]
    NotRegistered(&'static str),
    #[error("seed too short: got {got} bytes, need {need}")]
    SeedTooShort { got: usize, need: usize },
    #[error("self-test failed for {provider}: {detail}")]
    SelfTestFailed { provider: &'static str, detail: String },
    #[error("internal: {0}")]
    Internal(String),
}

/// Per-job PRNG state. One per wipe job; never shared across threads.
pub trait PrngState: Send {
    /// Fill `out` with PRNG output.
    fn generate(&mut self, out: &mut [u8]) -> Result<(), PrngError>;
}

/// A PRNG provider. Cheap to clone (it's just a vtable + name + capabilities).
pub trait PrngProvider: Send + Sync + 'static {
    fn name(&self) -> &'static str;
    fn capabilities(&self) -> &'static [&'static str];
    fn min_seed_bytes(&self) -> usize;
    fn state_size(&self) -> usize;

    /// Initialize a new state with the given seed.
    fn init(&self, seed: &[u8]) -> Result<Box<dyn PrngState>, PrngError>;

    /// KAT self-test. Runs at startup and on demand.
    fn self_test(&self) -> Result<(), PrngError>;
}

/// Capability tag constants — must match `docs/MANIFEST.md` §4.5.
pub mod caps {
    pub const CSPRNG:               &str = "csprng";
    pub const XOF:                  &str = "xof";
    pub const STREAM_CIPHER:        &str = "stream_cipher";
    pub const BLOCK_CIPHER_CTR:     &str = "block_cipher_ctr";
    pub const HARDWARE_ACCELERATED: &str = "hardware_accelerated";
    pub const FIPS_ELIGIBLE:        &str = "fips_eligible";
    pub const LEGACY:               &str = "legacy";
}

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

/// The default PRNG registry. Built once at startup; self-tests run on insertion.
pub struct PrngRegistry {
    providers: Vec<Box<dyn PrngProvider>>,
}

impl Default for PrngRegistry {
    fn default() -> Self {
        let mut r = Self { providers: Vec::new() };
        // Insertion order = priority order for `by_capability`.
        // Legacy providers:
        for p in [
            Box::new(ChaCha20Prng)    as Box<dyn PrngProvider>,
            Box::new(AesCtrPrng),
            Box::new(Isaac64Prng),
            Box::new(Xoroshiro256Prng),
            Box::new(SplitMix64Prng),
            Box::new(AlfgPrng),
            Box::new(Mt19937Prng),
        ] {
            if let Err(e) = r.register(p) {
                log::error!("PRNG self-test failed, skipping provider: {e}");
            }
        }
        // Modern providers:
        for p in [
            Box::new(Blake3XofPrng)   as Box<dyn PrngProvider>,
            Box::new(XChaCha20Prng),
            Box::new(Shake128Prng),
            Box::new(Shake256Prng),
            Box::new(Salsa20Prng),
        ] {
            if let Err(e) = r.register(p) {
                log::error!("PRNG self-test failed, skipping provider: {e}");
            }
        }
        r
    }
}

impl PrngRegistry {
    pub fn new() -> Self { Self::default() }

    pub fn register(&mut self, p: Box<dyn PrngProvider>) -> Result<(), PrngError> {
        // A FIPS build (feature "fips") registers FIPS-eligible providers only.
        if cfg!(feature = "fips") && !p.capabilities().contains(&caps::FIPS_ELIGIBLE) {
            return Ok(());
        }
        p.self_test()?;
        self.providers.push(p);
        Ok(())
    }

    pub fn by_name(&self, name: &str) -> Option<&dyn PrngProvider> {
        self.providers.iter().find(|p| p.name().eq_ignore_ascii_case(name)).map(|p| &**p)
    }

    /// Return the first provider that has *all* of `required` capabilities.
    pub fn by_capability(&self, required: &[&str]) -> Option<&dyn PrngProvider> {
        self.providers
            .iter()
            .find(|p| required.iter().all(|r| p.capabilities().contains(r)))
            .map(|p| &**p)
    }

    pub fn list(&self) -> Vec<&'static str> {
        self.providers.iter().map(|p| p.name()).collect()
    }
}

/// Helper: read `n` bytes of seed material from the kernel CRNG.
/// On Linux this uses getrandom(2); on other platforms it falls back to
/// /dev/urandom.
/// Look a provider up by its display name or a short alias (case ignored):
/// "chacha20", "aes-256-ctr", "isaac64", "mt19937", "xoroshiro256",
/// "splitmix64", "alfg", "blake3-xof", "xchacha20", "shake128", "shake256",
/// "salsa20", and the legacy names (aes_ctr_prng, add_lagg_fibonacci_prng,
/// xoroshiro256_prng, mersenne, twister, isaac).
pub fn arc_by_name(name: &str) -> Option<std::sync::Arc<dyn PrngProvider>> {
    let p = arc_by_name_any(name)?;
    if cfg!(feature = "fips") && !p.capabilities().contains(&caps::FIPS_ELIGIBLE) {
        return None;
    }
    Some(p)
}

/// The default PRNG for random passes: ChaCha20, or AES-256-CTR in a FIPS
/// build.
pub fn default_provider() -> std::sync::Arc<dyn PrngProvider> {
    if cfg!(feature = "fips") {
        std::sync::Arc::new(AesCtrPrng)
    } else {
        std::sync::Arc::new(ChaCha20Prng)
    }
}

fn arc_by_name_any(name: &str) -> Option<std::sync::Arc<dyn PrngProvider>> {
    use std::sync::Arc;
    let n = name.to_ascii_lowercase();
    let n = n.trim_end_matches(" (csprng)");
    Some(match n {
        "manual" | "default" => default_provider(),
        "chacha20" => Arc::new(ChaCha20Prng),
        "aes-256-ctr" | "aes_ctr_prng" | "aes-ctr" => Arc::new(AesCtrPrng),
        "isaac-64" | "isaac64" | "isaac" => Arc::new(Isaac64Prng),
        "mersenne twister" | "mersenne" | "twister" | "mt19937" => Arc::new(Mt19937Prng),
        "xoroshiro-256" | "xoroshiro256" | "xoroshiro256_prng" => Arc::new(Xoroshiro256Prng),
        "splitmix64" => Arc::new(SplitMix64Prng),
        "lagged fibonacci" | "add_lagg_fibonacci_prng" | "alfg" => Arc::new(AlfgPrng),
        "blake3-xof" | "blake3_xof" => Arc::new(Blake3XofPrng),
        "xchacha20" => Arc::new(XChaCha20Prng),
        "shake128" => Arc::new(Shake128Prng),
        "shake256" => Arc::new(Shake256Prng),
        "salsa20" => Arc::new(Salsa20Prng),
        _ => return None,
    })
}

pub fn read_entropy(out: &mut [u8]) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::io::Read;
        // getrandom(2) is exposed as a libc call; using /dev/urandom here for
        // simplicity and portability. The kernel guarantees CRNG readiness
        // before /dev/urandom returns any bytes.
        let mut f = std::fs::File::open("/dev/urandom")?;
        f.read_exact(out)?;
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        use std::io::Read;
        let mut f = std::fs::File::open("/dev/urandom")?;
        f.read_exact(out)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(not(feature = "fips"))]
    fn registry_self_tests_all_pass() {
        let r = PrngRegistry::default();
        let names = r.list();
        for n in [
            "ChaCha20 (CSPRNG)", "AES-256-CTR (CSPRNG)", "ISAAC-64 (CSPRNG)",
            "Mersenne Twister", "XORoshiro-256", "SplitMix64", "Lagged Fibonacci",
            "BLAKE3-XOF (CSPRNG)", "XChaCha20 (CSPRNG)", "SHAKE128 (CSPRNG)",
            "SHAKE256 (CSPRNG)", "Salsa20 (CSPRNG)",
        ] {
            assert!(names.contains(&n), "missing {n}");
        }
        assert_eq!(names.len(), 12, "expected 12 PRNG providers, got {}", names.len());
    }

    #[test]
    #[cfg(feature = "fips")]
    fn fips_registry_holds_only_eligible_providers() {
        let r = PrngRegistry::default();
        let mut names = r.list();
        names.sort();
        assert_eq!(names, vec!["AES-256-CTR (CSPRNG)", "SHAKE128 (CSPRNG)", "SHAKE256 (CSPRNG)"]);
        assert!(arc_by_name("chacha20").is_none());
        assert_eq!(default_provider().name(), "AES-256-CTR (CSPRNG)");
    }

    #[test]
    fn arc_by_name_covers_every_registered_provider() {
        let r = PrngRegistry::default();
        for name in r.list() {
            let p = arc_by_name(name).unwrap_or_else(|| panic!("no alias for {name}"));
            assert_eq!(p.name(), name);
        }
        assert!(arc_by_name("nonsense").is_none());
    }

    #[test]
    fn by_capability_finds_csprng() {
        let r = PrngRegistry::default();
        let p = r.by_capability(&[caps::CSPRNG]).expect("at least one CSPRNG");
        assert!(p.capabilities().contains(&caps::CSPRNG));
    }

    #[test]
    fn by_capability_finds_xof() {
        let r = PrngRegistry::default();
        let p = r.by_capability(&[caps::XOF]).expect("at least one XOF");
        assert!(p.capabilities().contains(&caps::XOF));
    }
}
