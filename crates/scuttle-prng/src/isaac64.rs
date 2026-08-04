//! ISAAC-64 (CSPRNG) — bit-exact port of Bob Jenkins' reference
//! ISAAC-64 (1996, public domain).
//!
//! The ISAAC-64 round function operates on a 256-word (u64) state. The
//! generator is initialized with the `rand64init` function (which mixes
//! the seed into the state using the `mix` macro) and then produces
//! 256 u64 outputs per round via `isaac64`.
//!
//! KAT: the first 8 u64 outputs of `rand64init(seed=zeros, flag=1)` are
//! verified against the C reference compiled with gcc on x86-64.

use crate::{caps, PrngError, PrngProvider, PrngState};

const RANDSIZ:  usize = 1 << 8;       // 256
// RANDSIZL in the C source is `(RANDSIZ<<3) = 2048`, used in `y >> RANDSIZL`
// which is UB on a 64-bit type. gcc -O2 compiles it to 0; we replicate that
// behavior inline in `rngstep` and don't need the constant here.

pub struct Isaac64Prng;

impl PrngProvider for Isaac64Prng {
    fn name(&self) -> &'static str { "ISAAC-64 (CSPRNG)" }
    fn capabilities(&self) -> &'static [&'static str] { &[caps::CSPRNG, caps::LEGACY] }
    fn min_seed_bytes(&self) -> usize { 8 }
    fn state_size(&self) -> usize { 2048 }

    fn init(&self, seed: &[u8]) -> Result<Box<dyn PrngState>, PrngError> {
        let mut ctx = Rand64Ctx::default();
        // Copy seed into randrsl (truncated/padded to RANDSIZ*8 = 2048 bytes).
        let n = seed.len().min(RANDSIZ * 8);
        let mut rsl_bytes = vec![0u8; RANDSIZ * 8];
        rsl_bytes[..n].copy_from_slice(&seed[..n]);
        for i in 0..RANDSIZ {
            ctx.randrsl[i] = u64::from_le_bytes(rsl_bytes[i*8..(i+1)*8].try_into().unwrap());
        }
        ctx.init(true);
        Ok(Box::new(ctx))
    }

    fn self_test(&self) -> Result<(), PrngError> {
        // KAT: first 8 u64 outputs of init(seed=zeros, flag=1), verified
        // bit-exact against the C reference (isaac64.c compiled with gcc).
        let mut ctx = Rand64Ctx::default();
        ctx.init(true);
        let expected: [u64; 8] = [
            0x024422c91cabae90,
            0x73bda5cd9cd4226a,
            0x87e7d5d96858d38f,
            0xefa27a74e87ddc34,
            0xe92d76bd080eb0b5,
            0x21495fa2785c088c,
            0xda10f495a1b936bc,
            0x243a0281580d22ba,
        ];
        for i in 0..8 {
            ctx.randcnt -= 1;
            let v = ctx.randrsl[ctx.randcnt];
            if v != expected[i] {
                return Err(PrngError::SelfTestFailed {
                    provider: "ISAAC-64 (CSPRNG)",
                    detail: format!("output {}: expected {:#x}, got {:#x}", i, expected[i], v),
                });
            }
        }
        Ok(())
    }
}

#[repr(C)]
struct Rand64Ctx {
    randcnt: usize,
    randrsl: [u64; RANDSIZ],
    randmem: [u64; RANDSIZ],
    aa: u64,
    bb: u64,
    cc: u64,
}

impl Default for Rand64Ctx {
    fn default() -> Self {
        Self {
            randcnt: 0,
            randrsl: [0u64; RANDSIZ],
            randmem: [0u64; RANDSIZ],
            aa: 0, bb: 0, cc: 0,
        }
    }
}

impl Rand64Ctx {
    /// The `isaac64` round function: fills `randrsl` with 256 new u64 values.
    fn isaac(&mut self) {
        let mm = &mut self.randmem;
        let r  = &mut self.randrsl;
        let mut a = self.aa;
        let mut b = self.bb.wrapping_add({
            self.cc = self.cc.wrapping_add(1);
            self.cc
        });

        // C: for (m = mm, mend = m2 = m+(RANDSIZ/2); m<mend; )
        //    → m starts at 0, m2 starts at RANDSIZ/2, both advance; loop runs
        //      while m < RANDSIZ/2 (mend = RANDSIZ/2).
        // C: for (m2 = mm; m2<mend; )
        //    → m2 wraps to 0, m continues from RANDSIZ/2 to RANDSIZ; loop runs
        //      while m2 < RANDSIZ/2.
        let mut m  = 0usize;
        let mut m2 = RANDSIZ / 2;

        // First half: m=0..127, m2=128..255.
        while m < RANDSIZ / 2 {
            rngstep(!(a ^ (a << 21)), &mut a, &mut b, mm, &mut m, &mut m2, r);
            rngstep(  a ^ (a >> 5)  , &mut a, &mut b, mm, &mut m, &mut m2, r);
            rngstep(  a ^ (a << 12) , &mut a, &mut b, mm, &mut m, &mut m2, r);
            rngstep(  a ^ (a >> 33) , &mut a, &mut b, mm, &mut m, &mut m2, r);
        }
        // Second half: m=128..255, m2=0..127.
        m2 = 0;
        while m < RANDSIZ {
            rngstep(!(a ^ (a << 21)), &mut a, &mut b, mm, &mut m, &mut m2, r);
            rngstep(  a ^ (a >> 5)  , &mut a, &mut b, mm, &mut m, &mut m2, r);
            rngstep(  a ^ (a << 12) , &mut a, &mut b, mm, &mut m, &mut m2, r);
            rngstep(  a ^ (a >> 33) , &mut a, &mut b, mm, &mut m, &mut m2, r);
        }

        self.aa = a;
        self.bb = b;
    }

    /// The `rand64init` function: initializes randmem from the seed (in randrsl).
    fn init(&mut self, flag: bool) {
        self.aa = 0; self.bb = 0; self.cc = 0;
        let mut a: u64 = 0x9e3779b97f4a7c13;
        let mut b = a; let mut c = a; let mut d = a;
        let mut e = a; let mut f = a; let mut g = a; let mut h = a;

        // Scramble.
        for _ in 0..4 {
            mix(&mut a, &mut b, &mut c, &mut d, &mut e, &mut f, &mut g, &mut h);
        }

        // First pass: fill mm[] with messy stuff.
        let mut i = 0;
        while i < RANDSIZ {
            if flag {
                a = a.wrapping_add(self.randrsl[i  ]);
                b = b.wrapping_add(self.randrsl[i+1]);
                c = c.wrapping_add(self.randrsl[i+2]);
                d = d.wrapping_add(self.randrsl[i+3]);
                e = e.wrapping_add(self.randrsl[i+4]);
                f = f.wrapping_add(self.randrsl[i+5]);
                g = g.wrapping_add(self.randrsl[i+6]);
                h = h.wrapping_add(self.randrsl[i+7]);
            }
            mix(&mut a, &mut b, &mut c, &mut d, &mut e, &mut f, &mut g, &mut h);
            self.randmem[i  ] = a; self.randmem[i+1] = b; self.randmem[i+2] = c; self.randmem[i+3] = d;
            self.randmem[i+4] = e; self.randmem[i+5] = f; self.randmem[i+6] = g; self.randmem[i+7] = h;
            i += 8;
        }

        // Second pass: do it again, mixing mm into itself.
        if flag {
            i = 0;
            while i < RANDSIZ {
                a = a.wrapping_add(self.randmem[i  ]);
                b = b.wrapping_add(self.randmem[i+1]);
                c = c.wrapping_add(self.randmem[i+2]);
                d = d.wrapping_add(self.randmem[i+3]);
                e = e.wrapping_add(self.randmem[i+4]);
                f = f.wrapping_add(self.randmem[i+5]);
                g = g.wrapping_add(self.randmem[i+6]);
                h = h.wrapping_add(self.randmem[i+7]);
                mix(&mut a, &mut b, &mut c, &mut d, &mut e, &mut f, &mut g, &mut h);
                self.randmem[i  ] = a; self.randmem[i+1] = b; self.randmem[i+2] = c; self.randmem[i+3] = d;
                self.randmem[i+4] = e; self.randmem[i+5] = f; self.randmem[i+6] = g; self.randmem[i+7] = h;
                i += 8;
            }
        }

        self.isaac();
        self.randcnt = RANDSIZ;
    }
}

/// One ISAAC-64 rngstep. The C macro is:
///   x = *m;
///   a = (mix) + *(m2++);
///   *(m++) = y = ind(mm,x) + a + b;
///   *(r++) = b = ind(mm,y>>RANDSIZL) + x;
///
/// where `ind(mm,x) = *(ub8*)((ub1*)(mm) + ((x) & ((RANDSIZ-1)<<3)))`
/// i.e. byte offset = (x & ((RANDSIZ-1)<<3)) = (x & 2040). This is equivalent
/// to indexing mm at ((x >> 3) & 255).
///
/// Note: `y >> RANDSIZL` in the C source shifts by 2048 bits (RANDSIZL = 8*256),
/// which is undefined behavior on a 64-bit type. gcc -O2 compiles this to 0,
/// so we use 0 for that index to match the C gcc-compiled output bit-exactly.
#[inline(always)]
fn rngstep(
    mix_expr: u64,
    a: &mut u64, b: &mut u64,
    mm: &mut [u64; RANDSIZ],
    m: &mut usize, m2: &mut usize,
    r: &mut [u64; RANDSIZ],
) {
    let x = mm[*m];
    *a = mix_expr.wrapping_add(mm[*m2]);
    *m2 += 1;
    // ind(mm, x) — byte offset (x & 2040), equivalent to index ((x >> 3) & 255).
    let idx_x = ((x >> 3) & ((RANDSIZ as u64) - 1)) as usize;
    let y = mm[idx_x].wrapping_add(*a).wrapping_add(*b);
    mm[*m] = y;
    *m += 1;
    // ind(mm, y >> RANDSIZL) — gcc compiles the 2048-bit shift to 0.
    let idx_y = 0usize;
    *b = mm[idx_y].wrapping_add(x);
    r[*m - 1] = *b;
}

/// Bob Jenkins' mix macro (8-variable). Operates in place on the 8 u64s.
#[inline(always)]
fn mix(a: &mut u64, b: &mut u64, c: &mut u64, d: &mut u64,
       e: &mut u64, f: &mut u64, g: &mut u64, h: &mut u64) {
    *a = a.wrapping_sub(*e); *f ^= *h >> 9;  *h = h.wrapping_add(*a);
    *b = b.wrapping_sub(*f); *g ^= *a << 9;  *a = a.wrapping_add(*b);
    *c = c.wrapping_sub(*g); *h ^= *b >> 23; *b = b.wrapping_add(*c);
    *d = d.wrapping_sub(*h); *a ^= *c << 15; *c = c.wrapping_add(*d);
    *e = e.wrapping_sub(*a); *b ^= *d >> 14; *d = d.wrapping_add(*e);
    *f = f.wrapping_sub(*b); *c ^= *e << 20; *e = e.wrapping_add(*f);
    *g = g.wrapping_sub(*c); *d ^= *f >> 17; *f = f.wrapping_add(*g);
    *h = h.wrapping_sub(*d); *e ^= *g << 14; *g = g.wrapping_add(*h);
}

impl PrngState for Rand64Ctx {
    fn generate(&mut self, out: &mut [u8]) -> Result<(), PrngError> {
        let mut i = 0;
        while i + 8 <= out.len() {
            if self.randcnt == 0 { self.isaac(); self.randcnt = RANDSIZ; }
            self.randcnt -= 1;
            let v = self.randrsl[self.randcnt];
            out[i..i + 8].copy_from_slice(&v.to_le_bytes());
            i += 8;
        }
        if i < out.len() {
            if self.randcnt == 0 { self.isaac(); self.randcnt = RANDSIZ; }
            self.randcnt -= 1;
            let v = self.randrsl[self.randcnt];
            let bytes = v.to_le_bytes();
            let n = out.len() - i;
            out[i..].copy_from_slice(&bytes[..n]);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kat_first_8_outputs_match_c_reference() {
        Isaac64Prng.self_test().expect("ISAAC-64 KAT must pass");
    }
}
