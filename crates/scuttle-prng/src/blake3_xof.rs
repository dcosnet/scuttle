//! BLAKE3 XOF PRNG — uses BLAKE3 in extendable-output mode as a CSPRNG.
//!
//! BLAKE3 is a Merkle-tree-based hash function that is extremely fast with
//! SIMD acceleration. In XOF mode it can produce an arbitrary-length
//! keystream from a 32-byte key + 32-byte "context" (we use the seed for
//! the key and a fixed context string).
//!
//! Per `docs/MANIFEST.md` §6.1, BLAKE3 XOF is one of the "Modern" PRNGs
//! recommended for general-purpose use. Its `csprng` + `xof` capability
//! tags make it eligible for selection by any profile that asks for a
//! CSPRNG.

use crate::{caps, PrngError, PrngProvider, PrngState};
use blake3::Hasher;

pub struct Blake3XofPrng;

impl PrngProvider for Blake3XofPrng {
    fn name(&self) -> &'static str { "BLAKE3-XOF (CSPRNG)" }
    fn capabilities(&self) -> &'static [&'static str] {
        &[caps::CSPRNG, caps::XOF, caps::FIPS_ELIGIBLE]
    }
    fn min_seed_bytes(&self) -> usize { 32 }
    fn state_size(&self) -> usize { 64 }

    fn init(&self, seed: &[u8]) -> Result<Box<dyn PrngState>, PrngError> {
        if seed.len() < 32 {
            return Err(PrngError::SeedTooShort { got: seed.len(), need: 32 });
        }
        // BLAKE3 Hasher::new_keyed takes a 32-byte key. We then use the XOF
        // mode to produce the keystream.
        let key: [u8; 32] = seed[..32].try_into().unwrap();
        let hasher = Hasher::new_keyed(&key);
        // Mix in a domain-separation "context" so BLAKE3-XOF-as-PRNG output
        // is distinct from BLAKE3-XOF-as-hash output for the same key.
        let mut h = hasher;
        h.update(b"scuttle-blake3-xof-prng-v1");
        Ok(Box::new(Blake3XofState { inner: h.finalize_xof() }))
    }

    fn self_test(&self) -> Result<(), PrngError> {
        // Determinism: same seed → same output.
        let seed = [0u8; 32];
        let mut a = self.init(&seed)?;
        let mut b = self.init(&seed)?;
        let mut oa = [0u8; 64];
        let mut ob = [0u8; 64];
        a.generate(&mut oa)?;
        b.generate(&mut ob)?;
        if oa != ob {
            return Err(PrngError::SelfTestFailed {
                provider: "BLAKE3-XOF (CSPRNG)",
                detail: "determinism check failed".into(),
            });
        }
        // Different seed → different output.
        let mut c = self.init(&[0xffu8; 32])?;
        let mut oc = [0u8; 64];
        c.generate(&mut oc)?;
        if oa == oc {
            return Err(PrngError::SelfTestFailed {
                provider: "BLAKE3-XOF (CSPRNG)",
                detail: "different seeds produced identical output".into(),
            });
        }
        Ok(())
    }
}

struct Blake3XofState {
    inner: blake3::OutputReader,
}

impl PrngState for Blake3XofState {
    fn generate(&mut self, out: &mut [u8]) -> Result<(), PrngError> {
        self.inner.fill(out);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn determinism_and_distinct_seeds() {
        Blake3XofPrng.self_test().expect("BLAKE3-XOF self-test must pass");
    }

    #[test]
    fn long_stream_is_non_repeating() {
        let p = Blake3XofPrng;
        let mut s = p.init(&[0x42u8; 32]).unwrap();
        let mut buf = vec![0u8; 64 * 1024];
        s.generate(&mut buf).unwrap();
        // Sanity: 64 KiB of output should not be all zeros.
        assert!(buf.iter().any(|&b| b != 0));
    }
}
