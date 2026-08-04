//! ChaCha20 (CSPRNG) — RFC 8439 stream cipher used as a keystream PRNG.
//!
//! ChaCha20 PRNG implementation. The PRNG
//! semantics are: seed = 32-byte key + 8-byte nonce + 4-byte counter (we use
//! 12 bytes of the seed for nonce+counter. Output is the ChaCha20
//! keystream.
//!
//! KAT: RFC 8439 §2.4.2 test vector.

use crate::{caps, PrngError, PrngProvider, PrngState};
use chacha20::ChaCha20 as ChaCha20Core;
use cipher::{KeyIvInit, StreamCipher};

/// ChaCha20 PRNG. Stateful; one instance per wipe job.
pub struct ChaCha20Prng;

impl PrngProvider for ChaCha20Prng {
    fn name(&self) -> &'static str { "ChaCha20 (CSPRNG)" }
    fn capabilities(&self) -> &'static [&'static str] {
        &[caps::CSPRNG, caps::STREAM_CIPHER, caps::FIPS_ELIGIBLE]
    }
    fn min_seed_bytes(&self) -> usize { 44 } // 32-byte key + 12-byte nonce (RFC 8439 IETF)
    fn state_size(&self) -> usize { 64 }

    fn init(&self, seed: &[u8]) -> Result<Box<dyn PrngState>, PrngError> {
        if seed.len() < self.min_seed_bytes() {
            return Err(PrngError::SeedTooShort {
                got: seed.len(),
                need: self.min_seed_bytes(),
            });
        }
        let key: [u8; 32] = seed[0..32].try_into().unwrap();
        // 12 bytes of seed are used for nonce+counter; the chacha20 crate takes a 12-byte nonce.
        let nonce: [u8; 12] = seed[32..44].try_into().unwrap();
        let cipher = ChaCha20Core::new(&key.into(), &nonce.into());
        Ok(Box::new(ChaCha20State { inner: cipher }))
    }

    fn self_test(&self) -> Result<(), PrngError> {
        // RFC 8439 §2.4.2 — encrypt the all-zero plaintext with the test
        // key/nonce, with initial block counter = 1.
        // The chacha20 crate's `new(key, nonce)` starts at counter 0; to match
        // the RFC vector we first generate (and discard) one 64-byte block to
        // advance the counter to 1, then generate 64 bytes and compare.
        let key = hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f").unwrap();
        let nonce = hex::decode("000000090000004a00000000").unwrap();
        let mut seed = vec![0u8; 44];
        seed[..32].copy_from_slice(&key);
        seed[32..44].copy_from_slice(&nonce);

        let mut state = self.init(&seed)?;
        let mut discard = [0u8; 64];
        state.generate(&mut discard)?; // advance counter 0 → 1
        let mut buf = [0u8; 64];
        state.generate(&mut buf)?;

        let expected = "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
            .to_string()
            + "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e";
        let actual = hex::encode(buf);
        if actual != expected {
            return Err(PrngError::SelfTestFailed {
                provider: "ChaCha20 (CSPRNG)",
                detail: format!("RFC 8439 §2.4.2 mismatch: expected {expected}, got {actual}"),
            });
        }
        Ok(())
    }
}

struct ChaCha20State {
    inner: ChaCha20Core,
}

impl PrngState for ChaCha20State {
    fn generate(&mut self, out: &mut [u8]) -> Result<(), PrngError> {
        // Apply the keystream to a zero buffer. The cipher advances the
        // internal counter, so successive calls produce successive blocks.
        for b in out.iter_mut() { *b = 0; }
        self.inner.apply_keystream(out);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8439_keystream_matches() {
        let p = ChaCha20Prng;
        p.self_test().expect("ChaCha20 self-test must pass");
    }

    #[test]
    fn successive_blocks_differ() {
        let p = ChaCha20Prng;
        let seed = [0x42u8; 44];
        let mut state = p.init(&seed).unwrap();
        let mut a = [0u8; 64];
        let mut b = [0u8; 64];
        state.generate(&mut a).unwrap();
        state.generate(&mut b).unwrap();
        assert_ne!(a, b, "successive ChaCha20 blocks must differ");
    }
}
