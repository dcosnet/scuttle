//! XOROSHIRO-256 PRNG implementation.
//!
//! Note: the implementation writes the entire 256-bit state to the output buffer
//! per call (`memcpy(bufpos, state->s, 32)`), which is unusual (the output
//! *is* the state). We preserve that behavior for byte-exact compatibility
//! with legacy profiles.

use crate::{caps, PrngError, PrngProvider, PrngState};

pub struct Xoroshiro256Prng;

impl PrngProvider for Xoroshiro256Prng {
    fn name(&self) -> &'static str { "XORoshiro-256" }
    fn capabilities(&self) -> &'static [&'static str] { &[caps::LEGACY] }
    fn min_seed_bytes(&self) -> usize { 32 }
    fn state_size(&self) -> usize { 32 }

    fn init(&self, seed: &[u8]) -> Result<Box<dyn PrngState>, PrngError> {
        if seed.len() < 32 {
            return Err(PrngError::SeedTooShort { got: seed.len(), need: 32 });
        }
        let mut s = [0u64; 4];
        for (i, w) in s.iter_mut().enumerate() {
            *w = u64::from_le_bytes(seed[i * 8..(i + 1) * 8].try_into().unwrap());
        }
        // Pad with splitmix64 expansion if seed < 32 bytes — but we require 32 above.
        Ok(Box::new(Xoroshiro256State { s }))
    }

    fn self_test(&self) -> Result<(), PrngError> {
        // Determinism: same seed → same output.
        let seed = [0x42u8; 32];
        let mut a = self.init(&seed).unwrap();
        let mut b = self.init(&seed).unwrap();
        let mut oa = [0u8; 64];
        let mut ob = [0u8; 64];
        a.generate(&mut oa).unwrap();
        b.generate(&mut ob).unwrap();
        if oa != ob {
            return Err(PrngError::SelfTestFailed {
                provider: "XORoshiro-256",
                detail: "determinism check failed".into(),
            });
        }
        Ok(())
    }
}

struct Xoroshiro256State { s: [u64; 4] }

#[inline]
fn rotl(x: u64, k: u32) -> u64 { (x << k) | (x >> (64 - k)) }

impl PrngState for Xoroshiro256State {
    fn generate(&mut self, out: &mut [u8]) -> Result<(), PrngError> {
        let mut i = 0;
        while i + 32 <= out.len() {
            // Per upstream: write current state to output, then advance.
            for w in self.s.iter() {
                out[i..i + 8].copy_from_slice(&w.to_le_bytes());
                i += 8;
            }
            // Advance state (xoroshiro256** update).
            let _result_starstar = rotl(self.s[1].wrapping_mul(5), 7).wrapping_mul(9);
            let t = self.s[1] << 17;
            self.s[2] ^= self.s[0];
            self.s[3] ^= self.s[1];
            self.s[1] ^= self.s[2];
            self.s[0] ^= self.s[3];
            self.s[2] ^= t;
            self.s[3] = rotl(self.s[3], 45);
        }
        if i < out.len() {
            // Generate a 32-byte block into a temp, copy the remainder.
            let mut tmp = [0u8; 32];
            for (j, w) in self.s.iter().enumerate() {
                tmp[j * 8..(j + 1) * 8].copy_from_slice(&w.to_le_bytes());
            }
            let n = out.len() - i;
            out[i..].copy_from_slice(&tmp[..n]);
            // Advance state for the consumed block.
            let t = self.s[1] << 17;
            self.s[2] ^= self.s[0];
            self.s[3] ^= self.s[1];
            self.s[1] ^= self.s[2];
            self.s[0] ^= self.s[3];
            self.s[2] ^= t;
            self.s[3] = rotl(self.s[3], 45);
        }
        Ok(())
    }
}
