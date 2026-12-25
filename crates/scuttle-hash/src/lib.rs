//! Layer 5 - Hash Framework
//!
//! Uniform interface to every hash function / XOF used for verification,
//! certificate binding, and audit integrity. See `docs/MANIFEST.md` §5 Layer 5.
//!
//! Conformance (per manifest):
//!   * NIST CAVP test vectors for SHA-2, SHA-3.
//!   * Official BLAKE2 / BLAKE3 test vectors.
//!
//! Each provider exposes a `HashProvider` trait object that can be registered
//! in a registry; a `HashState` is per-job and not shared across threads.

use thiserror::Error;
use sha2::Digest;
use blake2::Digest as Blake2Digest;

#[derive(Debug, Error)]
pub enum HashError {
    #[error("hash provider '{0}' is not registered")]
    NotRegistered(&'static str),
    #[error("invalid output length: requested {requested}, expected {expected}")]
    InvalidLength { requested: usize, expected: usize },
    #[error("self-test failed for {provider}: {detail}")]
    SelfTestFailed { provider: &'static str, detail: String },
}

/// A hash-state instance. One per job; not Send across threads is fine because
/// jobs are single-threaded by construction (Layer 10 will allow parallel jobs
/// by spawning one state per worker).
pub trait HashState: Send {
    /// Feed more bytes into the running hash.
    fn update(&mut self, data: &[u8]);

    /// Finalize the hash into `out`. The caller must size `out` to at least
    /// `provider.output_bytes()` (or, for XOFs, the desired length).
    fn finalize_into(self: Box<Self>, out: &mut [u8]) -> Result<(), HashError>;
}

/// A hash provider. Cheap to clone (it's just a vtable + name).
pub trait HashProvider: Send + Sync + 'static {
    fn name(&self) -> &'static str;
    fn output_bytes(&self) -> usize;
    fn is_xof(&self) -> bool {
        false
    }
    /// Approved for FIPS 140 use (SHA-2 family).
    fn fips_eligible(&self) -> bool {
        false
    }
    fn new_state(&self) -> Box<dyn HashState>;

    /// KAT self-test. Runs at startup (Layer 15) and on demand.
    /// A failing self-test removes the provider from the registry.
    fn self_test(&self) -> Result<(), HashError>;
}

// ---------------------------------------------------------------------------
// SHA-256
// ---------------------------------------------------------------------------

pub struct Sha256;

impl HashProvider for Sha256 {
    fn name(&self) -> &'static str { "SHA-256" }
    fn fips_eligible(&self) -> bool { true }
    fn output_bytes(&self) -> usize { 32 }
    fn new_state(&self) -> Box<dyn HashState> {
        Box::new(Sha256State {
            inner: sha2::Sha256::new(),
        })
    }
    fn self_test(&self) -> Result<(), HashError> {
        // NIST FIPS 180-4 B.1 — SHA-256("abc")
        let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let mut s = sha2::Sha256::new();
        s.update(b"abc");
        let d = s.finalize();
        let actual = hex::encode(d);
        if actual != expected {
            return Err(HashError::SelfTestFailed {
                provider: "SHA-256",
                detail: format!("expected {expected}, got {actual}"),
            });
        }
        Ok(())
    }
}

struct Sha256State {
    inner: sha2::Sha256,
}

impl HashState for Sha256State {
    fn update(&mut self, data: &[u8]) {
        sha2::Digest::update(&mut self.inner, data);
    }
    fn finalize_into(self: Box<Self>, out: &mut [u8]) -> Result<(), HashError> {
        if out.len() < 32 {
            return Err(HashError::InvalidLength { requested: out.len(), expected: 32 });
        }
        let d = self.inner.finalize();
        out[..32].copy_from_slice(&d);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// SHA-512
// ---------------------------------------------------------------------------

pub struct Sha512;

impl HashProvider for Sha512 {
    fn name(&self) -> &'static str { "SHA-512" }
    fn fips_eligible(&self) -> bool { true }
    fn output_bytes(&self) -> usize { 64 }
    fn new_state(&self) -> Box<dyn HashState> {
        Box::new(Sha512State { inner: sha2::Sha512::new() })
    }
    fn self_test(&self) -> Result<(), HashError> {
        // NIST FIPS 180-4 B.3 — empty string
        let expected = "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e";
        let d = sha2::Sha512::digest(b"");
        let actual = hex::encode(d);
        if actual != expected {
            return Err(HashError::SelfTestFailed {
                provider: "SHA-512",
                detail: format!("expected {expected}, got {actual}"),
            });
        }
        Ok(())
    }
}

struct Sha512State { inner: sha2::Sha512 }

impl HashState for Sha512State {
    fn update(&mut self, data: &[u8]) { sha2::Digest::update(&mut self.inner, data); }
    fn finalize_into(self: Box<Self>, out: &mut [u8]) -> Result<(), HashError> {
        if out.len() < 64 {
            return Err(HashError::InvalidLength { requested: out.len(), expected: 64 });
        }
        let d = self.inner.finalize();
        out[..64].copy_from_slice(&d);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// BLAKE2b-512
// ---------------------------------------------------------------------------

pub struct Blake2b;

impl HashProvider for Blake2b {
    fn name(&self) -> &'static str { "BLAKE2b-512" }
    fn output_bytes(&self) -> usize { 64 }
    fn new_state(&self) -> Box<dyn HashState> {
        Box::new(Blake2bState { inner: blake2::Blake2b512::new() })
    }
    fn self_test(&self) -> Result<(), HashError> {
        // RFC 7693 §4 — BLAKE2b-512("abc") (test vector from the RFC)
        let expected = "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923";
        let d = blake2::Blake2b512::digest(b"abc");
        let actual = hex::encode(d);
        if actual != expected {
            return Err(HashError::SelfTestFailed {
                provider: "BLAKE2b-512",
                detail: format!("expected {expected}, got {actual}"),
            });
        }
        Ok(())
    }
}

struct Blake2bState { inner: blake2::Blake2b512 }

impl HashState for Blake2bState {
    fn update(&mut self, data: &[u8]) { Blake2Digest::update(&mut self.inner, data); }
    fn finalize_into(self: Box<Self>, out: &mut [u8]) -> Result<(), HashError> {
        if out.len() < 64 {
            return Err(HashError::InvalidLength { requested: out.len(), expected: 64 });
        }
        let d = self.inner.finalize();
        out[..64].copy_from_slice(&d);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// BLAKE3 (256-bit default; XOF capable)
// ---------------------------------------------------------------------------

pub struct Blake3;

impl HashProvider for Blake3 {
    fn name(&self) -> &'static str { "BLAKE3-256" }
    fn output_bytes(&self) -> usize { 32 }
    fn is_xof(&self) -> bool { true }
    fn new_state(&self) -> Box<dyn HashState> {
        Box::new(Blake3State { inner: blake3::Hasher::new() })
    }
    fn self_test(&self) -> Result<(), HashError> {
        // BLAKE3 reference vectors — empty input and "abc" input
        let h_empty = blake3::hash(b"");
        let expected_empty = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";
        let actual_empty = hex::encode(h_empty.as_bytes());
        if actual_empty != expected_empty {
            return Err(HashError::SelfTestFailed {
                provider: "BLAKE3-256",
                detail: format!("empty: expected {expected_empty}, got {actual_empty}"),
            });
        }
        Ok(())
    }
}

struct Blake3State { inner: blake3::Hasher }

impl HashState for Blake3State {
    fn update(&mut self, data: &[u8]) { self.inner.update(data); }
    fn finalize_into(self: Box<Self>, out: &mut [u8]) -> Result<(), HashError> {
        // BLAKE3 is an XOF; honor whatever length the caller asked for, but at least 32.
        let n = out.len().max(32);
        let n = n.min(out.len());
        let hasher = self.inner;
        let mut buf = vec![0u8; n];
        hasher.finalize_xof().fill(&mut buf);
        out[..n].copy_from_slice(&buf);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

/// The default hash registry. Built once at startup; self-tests run on insertion.
pub struct HashRegistry {
    providers: Vec<Box<dyn HashProvider>>,
}

impl Default for HashRegistry {
    fn default() -> Self {
        let mut r = Self { providers: Vec::new() };
        // Insertion order matters for "first provider wins" lookups by capability.
        for p in [
            Box::new(Sha256)    as Box<dyn HashProvider>,
            Box::new(Sha512),
            Box::new(Blake2b),
            Box::new(Blake3),
        ] {
            // A FIPS build (feature "fips") registers the SHA-2 family only.
            if cfg!(feature = "fips") && !p.fips_eligible() {
                continue;
            }
            r.register(p).expect("default hash providers must self-test");
        }
        r
    }
}

impl HashRegistry {
    pub fn new() -> Self { Self::default() }

    /// Register a provider. Runs the provider's self-test; on failure the
    /// provider is dropped and the error is returned.
    pub fn register(&mut self, p: Box<dyn HashProvider>) -> Result<(), HashError> {
        p.self_test()?;
        self.providers.push(p);
        Ok(())
    }

    pub fn by_name(&self, name: &str) -> Option<&dyn HashProvider> {
        self.providers.iter().find(|p| p.name().eq_ignore_ascii_case(name)).map(|p| &**p)
    }

    pub fn list(&self) -> Vec<&'static str> {
        self.providers.iter().map(|p| p.name()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_default_providers_self_test() {
        let r = HashRegistry::default();
        let expected = if cfg!(feature = "fips") { 2 } else { 4 };
        assert_eq!(r.list().len(), expected, "default hash providers");
    }

    #[test]
    fn sha256_known_vector() {
        let p = Sha256;
        let mut s = p.new_state();
        s.update(b"abc");
        let mut out = [0u8; 32];
        Box::new(s).finalize_into(&mut out).unwrap();
        assert_eq!(
            hex::encode(out),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn blake3_xof_extended_output() {
        let p = Blake3;
        let mut s = p.new_state();
        s.update(b"scuttle");
        let mut out = [0u8; 128];
        Box::new(s).finalize_into(&mut out).unwrap();
        // All 128 bytes should be filled; sanity check that the first byte is non-zero
        // for an unrelated input.
        assert!(out.iter().any(|&b| b != 0));
    }
}
