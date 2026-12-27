//! ARMv8.3 pointer authentication for the software VP. Guest keys and the
//! authentication code are local to the VP. Use the architected QARMA5
//! algorithm, including pointer extension, TBI and failure encodings.
use super::{Target, Vp};
use anyhow::{Result, bail, ensure};

const S: [u8; 16] = [11, 6, 8, 15, 12, 0, 9, 14, 3, 7, 4, 5, 13, 2, 1, 10];
const P: [u8; 16] = [13, 6, 11, 0, 7, 12, 1, 10, 8, 3, 14, 5, 2, 9, 4, 15];
const T: [u8; 16] = [4, 5, 6, 7, 11, 2, 3, 8, 12, 13, 14, 15, 0, 1, 10, 9];

const fn inverse(p: [u8; 16]) -> [u8; 16] {
    let mut inv = [0; 16];
    let mut i = 0;
    while i < 16 {
        inv[p[i] as usize] = i as u8;
        i += 1;
    }
    inv
}

fn cells(x: u64, p: [u8; 16]) -> u64 {
    p.into_iter()
        .enumerate()
        .fold(0, |y, (i, n)| y | ((x >> (4 * n)) & 15) << (4 * i))
}

fn sub(x: u64, s: [u8; 16]) -> u64 {
    (0..16).fold(0, |y, i| {
        y | u64::from(s[(x >> (i * 4) & 15u64) as usize]) << (4 * i)
    })
}

fn mix(x: u64) -> u64 {
    // All sixteen 4-bit lanes rotate independently.
    let rot = |n: u32| {
        ((x << n) & (0x1111111111111111u64 * (16 - (1 << n))))
            | ((x >> (4 - n)) & (0x1111111111111111u64 * ((1 << n) - 1)))
    };
    rot(1).rotate_left(16) ^ rot(2).rotate_left(32) ^ rot(1).rotate_left(48)
}

fn qarma5(value: u64, modifier: u64, lo: u64, hi: u64) -> u64 {
    let rc = [
        0,
        0x13198a2e03707344,
        0xa4093822299f31d0,
        0x082efa98ec4e6c89,
        0x452821e638d01377,
    ];
    let whitening = hi.rotate_right(1) ^ (hi >> 63);
    let mut tweak = [modifier; 6];
    for i in 1..6 {
        let v = cells(tweak[i - 1], T);
        let mut next = v;
        for pos in [2, 4, 7, 11, 12, 14, 15] {
            let n = (v >> (pos * 4)) & 15u64;
            let r = (n >> 1) | (((n ^ (n >> 1)) & 1) << 3);
            next ^= (n ^ r) << (pos * 4);
        }
        tweak[i] = next;
    }
    let mut x = value ^ hi;
    for i in 0..5 {
        x ^= lo ^ tweak[i] ^ rc[i];
        if i != 0 {
            x = mix(cells(x, P));
        }
        x = sub(x, S);
    }
    x = sub(mix(cells(x ^ whitening ^ tweak[5], P)), S);
    x = cells(mix(cells(x, P)) ^ lo, inverse(P));
    x = cells(mix(sub(x, inverse(S))), inverse(P)) ^ hi ^ tweak[5];
    for i in (0..5).rev() {
        x = sub(x, inverse(S));
        if i != 0 {
            x = cells(mix(x), inverse(P));
        }
        x ^= lo ^ tweak[i] ^ rc[i] ^ 0xc0ac29b7c97c50dd;
    }
    x ^ whitening
}

#[derive(Clone, Copy)]
enum Action {
    Sign,
    Authenticate,
    Strip,
}

pub(super) fn matches(w: u32) -> bool {
    w & 0xffff0000 == 0xdac10000
        || w & 0xfedff800 == 0xd61f0800
        || w & 0xfffffbff == 0xd65f0bff
        || w & 0xffe0fc00 == 0x9ac03000
        || w & 0xffffff1f == 0xd503231f
        || matches!(
            w,
            0xd50320ff | 0xd503211f | 0xd503215f | 0xd503219f | 0xd50321df
        )
}

// Tight kernel loops repeatedly sign and verify the same return addresses.
// Tag by all inputs, including both halves of the active guest key.
const INDEX_BITS: u32 = 15;
type Entry = ([u64; 4], u64);
pub(super) struct Memo(Box<[Option<Entry>]>);

impl Default for Memo {
    fn default() -> Self {
        Self(vec![None; 1 << INDEX_BITS].into_boxed_slice())
    }
}

impl Memo {
    fn code(&mut self, value: u64, modifier: u64, lo: u64, hi: u64) -> u64 {
        let inputs = [value, modifier, lo, hi];
        let hash = (value ^ modifier.rotate_right(3)).wrapping_mul(0x9e3779b97f4a7c15);
        let index = hash >> (u64::BITS - INDEX_BITS);
        let slot = &mut self.0[index as usize];
        if let Some((tag, code)) = *slot
            && tag == inputs
        {
            return code;
        }
        let code = qarma5(value, modifier, lo, hi);
        *slot = Some((inputs, code));
        code
    }
}

pub(super) fn extension(tcr: u64, upper: u64, data: bool) -> (u64, u64) {
    let tbi = tcr >> (37 + upper) & 1 != 0 && (data || tcr >> (51 + upper) & 1 == 0);
    let width = (tcr >> (16 * upper) & 63).clamp(16, 39);
    let high = if tbi { 56 } else { 64 };
    let mask = (u64::MAX << (64 - width)) & (u64::MAX >> (64 - high));
    (mask, high)
}

impl Vp {
    pub(super) fn authenticated_base(&mut self, address: u64, key_b: bool) -> u64 {
        self.pointer(address, 0, 2 + usize::from(key_b), Action::Authenticate)
    }

    fn pointer(&mut self, p: u64, modifier: u64, key: usize, action: Action) -> u64 {
        let enabled = self.mmu.sctlr & (1 << [31, 30, 27, 13][key]) != 0;
        if !enabled && !matches!(action, Action::Strip) {
            return p;
        }
        let upper = (p >> 55) & 1;
        let (extension, high) = extension(self.mmu.tcr, upper, key >= 2);
        let mask = extension & !(1 << 55);
        let sign = if matches!(action, Action::Sign) && high == 64 {
            p >> 63
        } else {
            upper
        };
        let raw = (p & !extension) | (sign.wrapping_neg() & extension);
        if matches!(action, Action::Strip) {
            return raw;
        }
        let (lo, hi) = self.pointer_key(key);
        let pac = self.pac.code(raw, modifier, lo, hi);
        if matches!(action, Action::Sign) {
            let noncanonical = (p & extension) != 0 && (p & extension) != extension;
            let code = pac ^ (u64::from(noncanonical) << (high - 2));
            (raw & !mask) | (code & mask)
        } else if (p ^ pac) & mask == 0 {
            raw
        } else {
            (raw & !(3 << (high - 3))) | ((1 + (key as u64 & 1)) << (high - 3))
        }
    }

    fn pointer_key(&self, key: usize) -> (u64, u64) {
        if key & 1 == 0
            && let Target::Xnu(dev) | Target::Apple(dev) = &self.boot.target
            && let Some(keys) = dev.diversifier(self.user())
        {
            return (keys[key], keys[key + 1]);
        }

        let id = [0xc108, 0xc10a, 0xc110, 0xc112][key];
        let read = |reg| self.regs.get(&reg).copied().unwrap_or(0);
        (read(id), read(id + 1))
    }

    pub(super) fn pauth(&mut self, w: u32) -> Result<bool> {
        use Action::*;
        let sp = self.frame.x[31];
        let rn = w >> 5 & 31;
        let rd = w & 31;
        let action = |auth| if auth { Authenticate } else { Sign };
        let (reg, key, modifier, op) = match w {
            0xd50320ff => (30, 0, 0, Strip),
            0xd503211f | 0xd503215f | 0xd503219f | 0xd50321df => {
                (17, w >> 6 & 1, self.read(16), action(w & 128 != 0))
            }
            _ if w & 0xffffff1f == 0xd503231f => (
                30,
                w >> 6 & 1,
                if w & 32 != 0 { sp } else { 0 },
                action(w & 128 != 0),
            ),
            _ if w & 0xfffffbe0 == 0xdac143e0 => (rd, w >> 9 & 2, 0, Strip),
            _ if w & 0xffffc000 == 0xdac10000 => {
                let zero = w & 8192 != 0;
                ensure!(!zero || rn == 31, "reserved PAC modifier");
                (
                    rd,
                    w >> 10 & 3,
                    if zero { 0 } else { self.frame.x[rn as usize] },
                    action(w & 4096 != 0),
                )
            }
            _ if w & 0xfffffbff == 0xd65f0bff => {
                self.frame.pc =
                    self.pointer(self.read(30), sp, (w >> 10 & 1) as usize, Authenticate);
                self.cache.remember_pointer(w, &self.frame, self.frame.pc);
                return Ok(true);
            }
            _ if w & 0xfedff800 == 0xd61f0800 => {
                let zero = w & (1 << 24) == 0;
                ensure!(!zero || rd == 31, "reserved authenticated branch");
                let modifier = if zero { 0 } else { self.frame.x[rd as usize] };
                let target = self.pointer(
                    self.read(rn),
                    modifier,
                    (w >> 10 & 1) as usize,
                    Authenticate,
                );
                self.cache.remember_pointer(w, &self.frame, target);
                if w & (1 << 21) != 0 {
                    self.write(30, self.frame.pc.wrapping_add(4));
                }
                self.frame.pc = target;
                return Ok(true);
            }
            _ if w & 0xffe0fc00 == 0x9ac03000 => {
                let m = self.frame.x[(w >> 16 & 31) as usize];
                let lo = self.regs.get(&0xc118).copied().unwrap_or(0);
                let hi = self.regs.get(&0xc119).copied().unwrap_or(0);
                self.write(rd, qarma5(self.read(rn), m, lo, hi) & 0xffffffff00000000);
                return Ok(false);
            }
            _ => bail!("unsupported pointer authentication instruction {w:#010x}"),
        };
        let value = self.pointer(self.read(reg), modifier, key as usize, op);
        self.cache.remember_pointer(w, &self.frame, value);
        self.write(reg, value);
        if matches!(w, 0xd503233f | 0xd503237f) {
            // PACIASP/PACIBSP and the matching return usually share a
            // modifier. Evaluate AUT with the actual signed bytes while
            // the memo is hot. Never assume signing round-trips: a malformed
            // input can produce a failure encoding. RET still compares the
            // entire LR, SP and key/control generation before using it.
            let target = self.pointer(value, sp, key as usize, Authenticate);
            let ret = 0xd65f0bff | (key << 10);
            self.cache.remember_pointer(ret, &self.frame, target);
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::BASE;

    #[test]
    fn round_trip_and_authentication_failure() {
        use Action::*;

        let mut cpu = Vp::for_test(BASE, 0);
        cpu.mmu.sctlr = (1 << 31) | (1 << 30) | (1 << 27) | (1 << 13);
        cpu.mmu.tcr = 16 | (16 << 16);
        for key in 0..4 {
            for ptr in [0x100028, 0xffff800000001234] {
                let code = cpu.pointer(ptr, 0x5000, key, Sign);
                assert_eq!(cpu.pointer(code, 0x5000, key, Authenticate), ptr);
                assert_eq!(cpu.pointer(code, 0, key, Strip), ptr);
                let bad = cpu.pointer(code ^ (1 << 50), 0x5000, key, Authenticate);
                assert_eq!((bad >> 61) & 3, 1 + (key as u64 & 1));
            }
        }
        cpu.mmu.tcr |= 1 << 37;
        let ptr = 0xab00000000100028;
        let code = cpu.pointer(ptr, 0x5000, 0, Sign);
        assert_eq!(code >> 56, 0xab);
        assert_eq!(cpu.pointer(code, 0x5000, 0, Authenticate), ptr);
    }

    #[test]
    fn known_answer() {
        assert_eq!(
            qarma5(
                0xfb623599da6e8127,
                0x477d469dec0b8762,
                0xec2802d4e0a488e9,
                0x84be85ce9804e94b
            ),
            0xc003b93999b33765
        );
    }
}
