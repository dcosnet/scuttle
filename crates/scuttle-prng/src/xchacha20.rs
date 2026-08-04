//! XChaCha20 (CSPRNG) — extended-nonce variant of ChaCha20.
//!
//! XChaCha20 uses a 24-byte nonce (vs ChaCha20's 12-byte nonce), which makes
//! it safe to use random nonces without worrying about birthday-collision
//! reuse. The keystream is identical to ChaCha20's once the nonce is
//! subkey-derived via HChaCha20.
//!
//! KAT: determinism + distinct-seed check. (RFC 7539 / draft-irtf-cfrg-xchacha
//! test vectors cover the AEAD construction; for PRNG use we only need
//! keystream determinism.)

use crate::{caps, PrngError, PrngProvider, PrngState};
use chacha20::XChaCha20 as XChaCha20Core;
use cipher::{KeyIvInit, StreamCipher};

pub struct XChaCha20Prng;

impl PrngProvider for XChaCha20Prng {
    fn name(&self) -> &'static str { "XChaCha20 (CSPRNG)" }
    fn capabilities(&self) -> &'static [&'static str] {
        &[caps::CSPRNG, caps::STREAM_CIPHER]
    }
    fn min_seed_bytes(&self) -> usize { 56 } // 32 key + 24 nonce
    fn state_size(&self) -> usize { 64 }

    fn init(&self, seed: &[u8]) -> Result<Box<dyn PrngState>, PrngError> {
        if seed.len() < 56 {
            return Err(PrngError::SeedTooShort { got: seed.len(), need: 56 });
        }
        let key: [u8; 32] = seed[..32].try_into().unwrap();
        let nonce: [u8; 24] = seed[32..56].try_into().unwrap();
        let cipher = XChaCha20Core::new(&key.into(), &nonce.into());
        Ok(Box::new(XChaCha20State { inner: cipher }))
    }

    fn self_test(&self) -> Result<(), PrngError> {
        let seed = [0u8; 56];
        let mut a = self.init(&seed)?;
        let mut b = self.init(&seed)?;
        let mut oa = [0u8; 64];
        let mut ob = [0u8; 64];
        a.generate(&mut oa)?;
        b.generate(&mut ob)?;
        if oa != ob {
            return Err(PrngError::SelfTestFailed {
                provider: "XChaCha20 (CSPRNG)",
                detail: "determinism check failed".into(),
            });
        }
        let mut c = self.init(&[0xffu8; 56])?;
        let mut oc = [0u8; 64];
        c.generate(&mut oc)?;
        if oa == oc {
            return Err(PrngError::SelfTestFailed {
                provider: "XChaCha20 (CSPRNG)",
                detail: "different seeds produced identical output".into(),
            });
        }
        Ok(())
    }
}

struct XChaCha20State {
    inner: XChaCha20Core,
}

impl PrngState for XChaCha20State {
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
        XChaCha20Prng.self_test().expect("XChaCha20 self-test must pass");
    }
}
