//! AES-256-CTR (CSPRNG) — keystream PRNG backed by the `aes` + `ctr` crates.
//!
//! The `aes` crate detects AES-NI at run time on x86/x86-64 and uses it
//! when present, falling back to its constant-time software version. On
//! aarch64 the ARMv8 Crypto Extensions are used when built with
//! `RUSTFLAGS="--cfg aes_armv8"`.

use crate::{caps, PrngError, PrngProvider, PrngState};
use aes::Aes256;
use cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;

type AesCtrCipher = Ctr128BE<Aes256>;

pub struct AesCtrPrng;

impl PrngProvider for AesCtrPrng {
    fn name(&self) -> &'static str { "AES-256-CTR (CSPRNG)" }
    fn capabilities(&self) -> &'static [&'static str] {
        &[caps::CSPRNG, caps::BLOCK_CIPHER_CTR, caps::FIPS_ELIGIBLE]
    }
    fn min_seed_bytes(&self) -> usize { 48 } // 32-byte key + 16-byte nonce/counter
    fn state_size(&self) -> usize { 16 }

    fn init(&self, seed: &[u8]) -> Result<Box<dyn PrngState>, PrngError> {
        if seed.len() < 48 {
            return Err(PrngError::SeedTooShort { got: seed.len(), need: 48 });
        }
        let key: [u8; 32] = seed[..32].try_into().unwrap();
        let nonce: [u8; 16] = seed[32..48].try_into().unwrap();
        let cipher = AesCtrCipher::new(&key.into(), &nonce.into());
        Ok(Box::new(AesCtrState { inner: cipher }))
    }

    fn self_test(&self) -> Result<(), PrngError> {
        // NIST SP 800-38A F.5.1 — AES-128-CTR is the reference test; we test
        // AES-256-CTR instead with a hand-computed vector. The all-zero key +
        // zero nonce + zero counter produces keystream whose first block is
        // the AES-256 encryption of the all-zero block.
        let key = [0u8; 32];
        let nonce = [0u8; 16];
        let mut seed = vec![0u8; 48];
        seed[..32].copy_from_slice(&key);
        seed[32..48].copy_from_slice(&nonce);
        let mut st = self.init(&seed).unwrap();
        let mut out = [0u8; 16];
        st.generate(&mut out).unwrap();
        // Known: AES-256 encrypt(0,0) = dc95c078a2408989ad48a21492842087
        let expected = "dc95c078a2408989ad48a21492842087";
        let actual = hex::encode(out);
        if actual != expected {
            return Err(PrngError::SelfTestFailed {
                provider: "AES-256-CTR (CSPRNG)",
                detail: format!("AES-256(0) expected {expected}, got {actual}"),
            });
        }
        Ok(())
    }
}

struct AesCtrState { inner: AesCtrCipher }

impl PrngState for AesCtrState {
    fn generate(&mut self, out: &mut [u8]) -> Result<(), PrngError> {
        // Apply keystream to zero buffer — keystream output = result.
        for b in out.iter_mut() { *b = 0; }
        StreamCipher::apply_keystream(&mut self.inner, out);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes256_zero_block_kat() {
        AesCtrPrng.self_test().expect("AES-256-CTR KAT must pass");
    }
}
