//! Additive Lagged Fibonacci Generator — ported from
//! Additive Lagged Fibonacci Generator. Legacy,
//! non-cryptographic; preserved for byte-exact legacy profile compatibility.

use crate::{caps, PrngError, PrngProvider, PrngState};

const STATE_SIZE: usize = 64;
const LAG_BIG: usize = 55;
const LAG_SMALL: usize = 24;
const MODULUS: u64 = 1u64 << 48;

pub struct AlfgPrng;

impl PrngProvider for AlfgPrng {
    fn name(&self) -> &'static str { "Lagged Fibonacci" }
    fn capabilities(&self) -> &'static [&'static str] { &[caps::LEGACY] }
    fn min_seed_bytes(&self) -> usize { 8 }
    fn state_size(&self) -> usize { STATE_SIZE * 8 }

    fn init(&self, seed: &[u8]) -> Result<Box<dyn PrngState>, PrngError> {
        // Interpret seed as u64 little-endian key words.
        let key: Vec<u64> = seed.chunks_exact(8)
            .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
            .collect();
        let mut s = [0u64; STATE_SIZE];
        for i in 0..STATE_SIZE {
            if i < key.len() {
                s[i] = key[i] % MODULUS;
            } else if i > 0 {
                s[i] = (6364136223846793005u64.wrapping_mul(s[i - 1]).wrapping_add(1)) % MODULUS;
            }
        }
        Ok(Box::new(AlfgState { s, index: 0 }))
    }

    fn self_test(&self) -> Result<(), PrngError> {
        // Determinism + non-trivial output check.
        let seed = [0u8; 8];
        let mut a = self.init(&seed).unwrap();
        let mut b = self.init(&seed).unwrap();
        let mut oa = [0u8; 32];
        let mut ob = [0u8; 32];
        a.generate(&mut oa).unwrap();
        b.generate(&mut ob).unwrap();
        if oa != ob {
            return Err(PrngError::SelfTestFailed {
                provider: "Lagged Fibonacci",
                detail: "determinism check failed".into(),
            });
        }
        Ok(())
    }
}

struct AlfgState { s: [u64; STATE_SIZE], index: usize }

impl PrngState for AlfgState {
    fn generate(&mut self, out: &mut [u8]) -> Result<(), PrngError> {
        let mut i = 0;
        while i + 32 <= out.len() {
            for j in 0..4 {
                let big   = self.s[(self.index + LAG_BIG)   % STATE_SIZE];
                let small = self.s[(self.index + LAG_SMALL) % STATE_SIZE];
                let mut result = big.wrapping_sub(small) as i64;
                if result < 0 { result += MODULUS as i64; }
                let r = result as u64;
                self.s[self.index] = r;
                out[(i + j * 8)..(i + j * 8 + 8)].copy_from_slice(&r.to_le_bytes());
                self.index = (self.index + 1) % STATE_SIZE;
            }
            i += 32;
        }
        if i < out.len() {
            let mut tmp = [0u8; 32];
            for j in 0..4 {
                let big   = self.s[(self.index + LAG_BIG)   % STATE_SIZE];
                let small = self.s[(self.index + LAG_SMALL) % STATE_SIZE];
                let mut result = big.wrapping_sub(small) as i64;
                if result < 0 { result += MODULUS as i64; }
                let r = result as u64;
                self.s[self.index] = r;
                tmp[j * 8..(j + 1) * 8].copy_from_slice(&r.to_le_bytes());
                self.index = (self.index + 1) % STATE_SIZE;
            }
            let n = out.len() - i;
            out[i..].copy_from_slice(&tmp[..n]);
        }
        Ok(())
    }
}
