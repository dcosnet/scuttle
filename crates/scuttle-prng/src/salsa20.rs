//! Salsa20 (CSPRNG) — eSTREAM portfolio stream cipher, predecessor of ChaCha20.
//!
//! Per `docs/MANIFEST.md` §6.1, Salsa20 is one of the "Modern" PRNGs. It uses
//! a 32-byte key + 8-byte nonce, producing a keystream via the Salsa20
//! quarter-round function.

use crate::{caps, PrngError, PrngProvider, PrngState};
use salsa20::Salsa20 as Salsa20Core;
use cipher::{KeyIvInit, StreamCipher};

pub struct Salsa20Prng;

impl PrngProvider for Salsa20Prng {
    fn name(&self) -> &'static str { "Salsa20 (CSPRNG)" }
    fn capabilities(&self) -> &'static [&'static str] {
        &[caps::CSPRNG, caps::STREAM_CIPHER]
    }
    fn min_seed_bytes(&self) -> usize { 40 } // 32 key + 8 nonce
    fn state_size(&self) -> usize { 64 }

    fn init(&self, seed: &[u8]) -> Result<Box<dyn PrngState>, PrngError> {
        if seed.len() < 40 {
            return Err(PrngError::SeedTooShort { got: seed.len(), need: 40 });
        }
        let key: [u8; 32] = seed[..32].try_into().unwrap();
        let nonce: [u8; 8] = seed[32..40].try_into().unwrap();
        let cipher = Salsa20Core::new(&key.into(), &nonce.into());
        Ok(Box::new(Salsa20State { inner: cipher }))
    }

    fn self_test(&self) -> Result<(), PrngError> {
        // Determinism: same seed → same output.
        let seed = [0u8; 40];
        let mut a = self.init(&seed)?;
        let mut b = self.init(&seed)?;
        let mut oa = [0u8; 64];
        let mut ob = [0u8; 64];
        a.generate(&mut oa)?;
        b.generate(&mut ob)?;
        if oa != ob {
            return Err(PrngError::SelfTestFailed {
                provider: "Salsa20 (CSPRNG)", detail: "determinism check failed".into(),
            });
        }
        // Different seed → different output.
        let mut c = self.init(&[0xffu8; 40])?;
        let mut oc = [0u8; 64];
        c.generate(&mut oc)?;
        if oa == oc {
            return Err(PrngError::SelfTestFailed {
                provider: "Salsa20 (CSPRNG)",
                detail: "different seeds produced identical output".into(),
            });
        }
        Ok(())
    }
}

struct Salsa20State {
    inner: Salsa20Core,
}

impl PrngState for Salsa20State {
    fn generate(&mut self, out: &mut [u8]) -> Result<(), PrngError> {
        for b in out.iter_mut() { *b = 0; }
        self.inner.apply_keystream(out);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn determinism_and_distinct_seeds() {
        Salsa20Prng.self_test().expect("Salsa20 self-test must pass");
    }
}
