//! Exact results of completed pointer instructions, private to this VP.
//! Misses, including changes to just the authentication bits, go through
//! the original instruction handler. Nothing here derives a new signature.

use super::{Cache, Tables};
use crate::decode::ZERO;
use crate::emit::Allocation;
use crate::jit::Frame;
use crate::system::pauth;
use anyhow::Result;
use iced_x86::code_asm::*;
use std::collections::HashMap;
use std::mem::offset_of;

const SLOTS: usize = 65536;
const MIX: u32 = 0x9e3779b9;
const HASH_SHIFT: u32 = u32::BITS - SLOTS.ilog2();
// The low three bits identify the operation, bit 3 selects EL0 or EL1.
const GENERATION: u64 = 16;
const USER: u64 = 8;
const ENTRIES: i32 = offset_of!(Tables, pointers.entries) as i32;
const STAMP: i32 = offset_of!(Tables, pointers.stamp) as i32;
const _: () = assert!(size_of::<Entry>().is_power_of_two() && SLOTS.is_power_of_two());

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
struct Entry {
    input: u64,
    modifier: u64,
    stamp: u64,
    result: u64,
}

#[repr(C)]
pub(super) struct Results {
    // VMApple switches A and B keys independently. A change to either
    // bank cannot affect the other bank's results.
    stamp: [u64; 2],
    // VMApple group 3 IDs are immutable for one boot. Re-select a
    // previous generation only on that exact HVC, never on a raw MSR.
    b_contexts: HashMap<u64, u64>,
    next_b: u64,
    // A sized Box has one pointer, loaded by the generated code.
    entries: Box<[Entry; SLOTS]>,
}

impl Default for Results {
    fn default() -> Self {
        Self {
            stamp: [GENERATION; 2],
            b_contexts: HashMap::new(),
            next_b: GENERATION,
            entries: vec![Entry::default(); SLOTS]
                .try_into()
                .expect("one pointer entry per slot"),
        }
    }
}

impl Results {
    fn fresh_b(&mut self) -> u64 {
        self.next_b = self.next_b.wrapping_add(GENERATION);
        if self.next_b == 0 {
            self.entries.fill(Entry::default());
            self.b_contexts.clear();
            self.next_b = GENERATION;
        }
        self.next_b
    }
}

#[derive(Clone, Copy)]
pub(super) enum Branch {
    Call,
    Jump,
    Return,
}

#[derive(Clone, Copy)]
pub(super) struct Op {
    kind: u32,
    rd: usize,
    rn: usize,
    pub(super) branch: Option<Branch>,
}

// Branches authenticate into the PC. Read both inputs before updating LR.
pub(super) fn decode(w: u32) -> Option<Op> {
    let (kind, rd, rn, branch) = match w {
        0xd503211f | 0xd503215f | 0xd503219f | 0xd50321df => {
            ((w >> 6 & 1) | (w >> 5 & 4), 17, 16, None)
        }
        _ if w & 0xffffff1f == 0xd503231f => {
            let modifier = if w & 32 != 0 { 31 } else { ZERO };
            ((w >> 6 & 1) | (w >> 5 & 4), 30, modifier, None)
        }
        0xd65f0bff | 0xd65f0fff => (4 | (w >> 10 & 1), 30, 31, Some(Branch::Return)),
        _ if w & 0xfedff800 == 0xd61f0800 => {
            let target = (w >> 5 & 31) as usize;
            let link = w & (1 << 21) != 0;
            let zero = w & (1 << 24) == 0;
            if target == 31 || (zero && w & 31 != 31) {
                return None;
            }
            let modifier = if zero { ZERO } else { (w & 31) as usize };
            let branch = if link { Branch::Call } else { Branch::Jump };
            (4 | (w >> 10 & 1), target, modifier, Some(branch))
        }
        _ if w & 0xffffc000 == 0xdac10000 && w & 31 != 31 => {
            let rn = (w >> 5 & 31) as usize;
            let zero = w & 8192 != 0;
            if zero && rn != 31 {
                return None;
            }
            (
                w >> 10 & 7,
                (w & 31) as usize,
                if zero { ZERO } else { rn },
                None,
            )
        }
        _ => return None,
    };

    Some(Op {
        kind,
        rd,
        rn,
        branch,
    })
}

pub(super) fn extensions(tcr: u64) -> [[u64; 2]; 2] {
    std::array::from_fn(|data| {
        std::array::from_fn(|upper| pauth::extension(tcr, upper as u64, data != 0).0)
    })
}

// XPACI, XPACD and XPACLRI restore the sign extension selected by VA[55].
pub(super) fn strip(a: &mut CodeAssembler, regs: &Allocation, w: u32) -> Result<()> {
    let (rd, data) = if w == 0xd50320ff {
        (30, 0)
    } else {
        ((w & 31) as usize, (w >> 10 & 1) as i32)
    };
    if rd == 31 {
        return Ok(());
    }

    let base = offset_of!(Tables, extensions) as i32 + data * 16;
    regs.read(a, rax, rd)?;
    a.mov(r10, rax)?;
    a.shr(r10, 55u32)?;
    a.and(r10d, 1u32)?;
    a.mov(r11, qword_ptr(r9 + r10 * 8 + base))?;
    a.neg(r10)?;
    a.xor(r10, rax)?;
    a.and(r10, r11)?;
    a.xor(rax, r10)?;
    regs.write(a, rd, rax)
}

impl Cache {
    pub fn set_extensions(&mut self, tcr: u64) {
        self.tables.extensions = extensions(tcr);
    }

    // Key, diversifier, TCR and SCTLR writes end the block. On wrap,
    // clear all entries before reusing a generation, preserving USER.
    pub fn invalidate_pointers(&mut self) {
        self.invalidate_bank(false);
        self.invalidate_bank(true);
    }

    pub fn invalidate_bank(&mut self, key_b: bool) {
        let table = &mut self.tables.pointers;
        if key_b {
            table.b_contexts.clear();
            table.stamp[1] = table.fresh_b() | (table.stamp[1] & USER);
            return;
        }

        let stamp = &mut table.stamp[0];
        *stamp = stamp.wrapping_add(GENERATION);
        if *stamp < GENERATION {
            table.entries.fill(Entry::default());
            *stamp += GENERATION;
        }
    }

    // A generation names an entire IB/DB pair and its control state.
    // Key initialization, SCTLR, TCR and either B-key MSR forget every ID.
    pub fn select_b_context(&mut self, id: u64) {
        let table = &mut self.tables.pointers;
        let generation = if let Some(&known) = table.b_contexts.get(&id) {
            known
        } else {
            let fresh = table.fresh_b();
            table.b_contexts.insert(id, fresh);
            fresh
        };
        table.stamp[1] = generation | (table.stamp[1] & USER);
    }

    pub fn set_pointer_mode(&mut self, user: bool) {
        for stamp in &mut self.tables.pointers.stamp {
            *stamp = (*stamp & !USER) | if user { USER } else { 0 };
        }
    }

    // Inspect only sampled guard exits, before the assist updates the slot.
    // Report the first failing check without logging any input values.
    pub fn pointer_miss(&self, word: u32, frame: &Frame) -> Option<&'static str> {
        let op = decode(word)?;
        let input = frame.x[op.rd];
        let modifier = op.modifier(frame);
        let table = &self.tables.pointers;
        let entry = table.entries[op.index(input, modifier)];
        let stamp = table.stamp[op.bank()] + u64::from(op.kind);
        Some(if entry.stamp == 0 {
            "PAC empty"
        } else if entry.input != input {
            "PAC input collision"
        } else if entry.modifier != modifier {
            "PAC modifier collision"
        } else if (entry.stamp ^ stamp) & 7 != 0 {
            "PAC operation"
        } else if (entry.stamp ^ stamp) & USER != 0 {
            "PAC privilege"
        } else if entry.stamp != stamp {
            "PAC generation"
        } else if op.branch.is_some() {
            "PAC landing"
        } else {
            return None;
        })
    }

    pub fn remember_pointer(&mut self, word: u32, frame: &Frame, result: u64) {
        let Some(op) = decode(word) else { return };

        let input = frame.x[op.rd];
        let modifier = op.modifier(frame);
        let table = &mut self.tables.pointers;

        table.entries[op.index(input, modifier)] = Entry {
            input,
            modifier,
            stamp: table.stamp[op.bank()] + u64::from(op.kind),
            result,
        };
    }
}

impl Op {
    fn modifier(self, frame: &Frame) -> u64 {
        if self.rn == ZERO { 0 } else { frame.x[self.rn] }
    }

    fn index(self, input: u64, modifier: u64) -> usize {
        // Include upper stack-offset bits: identical frames in different
        // 16 KiB stacks otherwise evict each other on every call.
        let folded = (input as u32 >> 2) ^ modifier as u32;
        let hash = (folded.wrapping_mul(MIX) >> HASH_SHIFT) ^ self.salt();
        hash as usize % SLOTS
    }

    // The low bit selects key A or B for both signing and authentication.
    fn bank(self) -> usize {
        self.kind as usize & 1
    }

    fn salt(self) -> u32 {
        (self.kind * 0x9e37) & (SLOTS - 1) as u32
    }

    pub(super) fn emit(
        self,
        a: &mut CodeAssembler,
        regs: &Allocation,
        slow: CodeLabel,
    ) -> Result<()> {
        regs.read(a, rax, self.rd)?;
        regs.read(a, r11, self.rn)?;

        // Mirror remember_pointer's slot selection, then check the full inputs.
        a.mov(r10d, eax)?;
        a.shr(r10d, 2u32)?;
        a.xor(r10d, r11d)?;
        a.imul_3(r10d, r10d, MIX as i32)?;
        a.shr(r10d, HASH_SHIFT)?;
        a.xor(r10d, self.salt())?;
        a.shl(r10d, size_of::<Entry>().ilog2())?;
        a.add(r10, qword_ptr(r9 + ENTRIES))?;

        a.cmp(qword_ptr(r10 + offset_of!(Entry, input) as i32), rax)?;
        a.jne(slow)?;
        a.cmp(qword_ptr(r10 + offset_of!(Entry, modifier) as i32), r11)?;
        a.jne(slow)?;

        let stamp = STAMP + (self.bank() * size_of::<u64>()) as i32;
        a.mov(rax, qword_ptr(r9 + stamp))?;
        a.add(rax, self.kind as i32)?;
        a.cmp(qword_ptr(r10 + offset_of!(Entry, stamp) as i32), rax)?;
        a.jne(slow)?;

        a.mov(rax, qword_ptr(r10 + offset_of!(Entry, result) as i32))?;
        if self.branch.is_none() {
            regs.write(a, self.rd, rax)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::system::{BASE, SIZE, Vp, cache::Stop};
    use guestmem::GuestMemory;

    const BRK: u32 = 0xd4200000;
    const SIGN: u32 = 0xd503237f;
    const RET: u32 = 0xd65f0fff;

    #[test]
    fn sampled_pointer_misses_follow_the_guard_order() {
        let mut vp = Vp::for_test(BASE, 0);
        assert_eq!(vp.cache.pointer_miss(SIGN, &vp.frame), Some("PAC empty"));
        vp.cache.remember_pointer(SIGN, &vp.frame, 1);
        assert_eq!(vp.cache.pointer_miss(SIGN, &vp.frame), None);
        vp.frame.x[30] ^= 1 << 40;
        assert_eq!(
            vp.cache.pointer_miss(SIGN, &vp.frame),
            Some("PAC input collision")
        );
        vp.frame.x[30] ^= 1 << 40;
        vp.frame.x[31] ^= 1 << 40;
        assert_eq!(
            vp.cache.pointer_miss(SIGN, &vp.frame),
            Some("PAC modifier collision")
        );
        vp.frame.x[31] ^= 1 << 40;
        vp.cache.invalidate_bank(true);
        assert_eq!(
            vp.cache.pointer_miss(SIGN, &vp.frame),
            Some("PAC generation")
        );
    }

    fn run(cpu: &mut Vp, ram: &GuestMemory, offset: u64) -> u32 {
        cpu.frame.pc = BASE + offset;
        let user = cpu.user();
        let stop = cpu.cache.run(&mut cpu.frame, &cpu.mmu, ram, user, 32);
        match stop.unwrap() {
            Stop::Assist(word) => word,
            _ => panic!("missing assist"),
        }
    }

    #[test]
    fn zero_modifier_and_register_hints_match_interpreter() {
        let ram = GuestMemory::allocate(SIZE);
        let mut cpu = Vp::for_test(BASE, 0);
        cpu.mmu.sctlr = 3 << 30;
        cpu.mmu.tcr = 16 | (16 << 16);
        cpu.frame.x[31] = 1234;
        for (i, (word, rd)) in [
            (0xd503211fu32, 17),
            (0xd503215f, 17),
            (0xd503219f, 17),
            (0xd50321df, 17),
            (0xd503231f, 30),
            (0xd50323df, 30),
            (0xdac123f0, 16),
            (0xdac137f0, 16),
        ]
        .into_iter()
        .enumerate()
        {
            let pc = i as u64 * 8;
            ram.write_plain(pc, &word).unwrap();
            ram.write_plain(pc + 4, &BRK).unwrap();
            cpu.frame.x[rd] = BASE + 128 + pc;
            let before = cpu.frame.x;
            assert_eq!(run(&mut cpu, &ram, pc), word);
            cpu.pauth(word).unwrap();
            let expected = cpu.frame.x;
            cpu.frame.x = before;
            assert_eq!(run(&mut cpu, &ram, pc), BRK);
            assert_eq!(cpu.frame.x, expected);
        }
        for word in [0xd63f0910, 0xd61f0800, 0xdac12000] {
            assert!(super::decode(word).is_none());
        }
    }

    #[test]
    fn authenticated_branch_requires_exact_inputs_and_compatible_landing() {
        let mut vp = Vp::for_test(BASE, 0);
        vp.mmu.board.apple = true;
        vp.mmu.sctlr = 1 << 31;
        vp.mmu.tcr = 16 | (16 << 16);
        let ram = GuestMemory::allocate(vp.mmu.board.allocation());
        let target = BASE + 64;
        ram.write_plain(64, &BRK).unwrap();
        vp.frame.x[31] = 0x1234;
        for (i, (word, sign, call)) in [
            (0xd63f091fu32, 0xdac123e8, true), // BLRAAZ X8
            (0xd71f0850, 0xdac10202, false),   // BRAA X2, X16
        ]
        .into_iter()
        .enumerate()
        {
            let pc = 8 * i as u64;
            let rd = (word >> 5 & 31) as usize;
            vp.frame.x[rd] = target;
            vp.frame.x[16] = 0x77;
            vp.pauth(sign).unwrap();
            let signed = vp.frame.x[rd];
            ram.write_plain(pc, &word).unwrap();
            vp.frame.pc = BASE + pc;
            assert!(vp.pauth(word).unwrap());
            assert_eq!(vp.frame.pc, target);
            vp.frame.x[30] = 42;
            vp.cache.remember_landing(target, 1);
            assert_eq!(run(&mut vp, &ram, pc), word);
            assert_eq!(vp.frame.x[30], 42);
            vp.cache.remember_landing(target, if call { 2 } else { 3 });
            assert_eq!(run(&mut vp, &ram, 64), BRK);
            vp.frame.x[31] += 8;
            assert_eq!(run(&mut vp, &ram, pc), BRK);
            assert_eq!(vp.frame.x[30], if call { BASE + pc + 4 } else { 42 });
            vp.frame.x[rd] = signed ^ (1 << 50);
            assert_eq!(run(&mut vp, &ram, pc), word);
            vp.frame.x[rd] = signed;
            vp.cache.invalidate_va(target);
            assert_eq!(run(&mut vp, &ram, pc), word);
        }
    }

    #[test]
    fn signed_returns_check_the_entire_input_and_preserve_lr() {
        let ram = GuestMemory::allocate(SIZE);
        for (index, word) in [SIGN, RET, BRK].iter().enumerate() {
            ram.write_plain(index as u64 * 4, word).unwrap();
        }

        let mut cpu = Vp::for_test(BASE, 0);
        cpu.mmu.sctlr = 1 << 30;
        cpu.frame.x[30] = BASE + 8;
        cpu.frame.x[31] = 0x1234;

        assert_eq!(run(&mut cpu, &ram, 0), SIGN);
        assert_eq!(cpu.frame.remaining, 31);
        cpu.pauth(SIGN).unwrap();
        let signed = cpu.frame.x[30];

        // The signing miss also evaluated authentication of this exact LR.
        // On the first return, the target block has not been linked yet.
        cpu.frame.pc = BASE + 4;
        let stop = cpu.cache.run(&mut cpu.frame, &cpu.mmu, &ram, false, 32);
        assert!(matches!(stop.unwrap(), Stop::Dispatch));
        assert_eq!((cpu.frame.pc, cpu.frame.x[30]), (BASE + 8, signed));
        assert_eq!(run(&mut cpu, &ram, 8), BRK);

        cpu.frame.x[30] = BASE + 8;
        assert_eq!(run(&mut cpu, &ram, 0), BRK);
        assert_eq!((cpu.frame.x[30], cpu.frame.remaining), (signed, 29));

        cpu.frame.x[30] ^= 1 << 50;
        assert_eq!(run(&mut cpu, &ram, 4), RET);
        cpu.pauth(RET).unwrap();
        let failure = cpu.frame.pc;
        assert_ne!(failure, BASE + 8);

        cpu.frame.pc = BASE + 4;
        let stop = cpu.cache.run(&mut cpu.frame, &cpu.mmu, &ram, false, 32);
        assert!(matches!(stop.unwrap(), Stop::Dispatch));
        assert_eq!(cpu.frame.pc, failure);

        cpu.frame.x[30] = BASE + 8;
        cpu.frame.x[31] ^= 1 << 32;
        assert_eq!(run(&mut cpu, &ram, 0), SIGN);
    }

    #[test]
    fn b_contexts_reuse_only_identical_banks_and_controls() {
        let ram = GuestMemory::allocate(SIZE);
        ram.write_plain(0, &SIGN).unwrap();
        ram.write_plain(4, &BRK).unwrap();
        let mut cpu = Vp::for_test(BASE, 0);
        cpu.mmu.sctlr = 1 << 30;
        cpu.frame.x[31] = 0x1234;
        cpu.cache.select_b_context(17);
        cpu.frame.x[30] = BASE;
        assert_eq!(run(&mut cpu, &ram, 0), SIGN);
        cpu.pauth(SIGN).unwrap();
        let signed = cpu.frame.x[30];
        cpu.frame.x[30] = BASE;
        cpu.cache.select_b_context(18);
        assert_eq!(run(&mut cpu, &ram, 0), SIGN);
        cpu.cache.select_b_context(17);
        assert_eq!(run(&mut cpu, &ram, 0), BRK);
        assert_eq!(cpu.frame.x[30], signed);
        cpu.frame.x[30] = BASE;
        cpu.cache.invalidate_bank(true);
        cpu.cache.select_b_context(17);
        assert_eq!(run(&mut cpu, &ram, 0), SIGN);
        cpu.pauth(SIGN).unwrap();
        cpu.cache.invalidate_pointers();
        cpu.cache.select_b_context(17);
        cpu.frame.x[30] = BASE;
        assert_eq!(run(&mut cpu, &ram, 0), SIGN);
    }

    #[test]
    fn key_control_and_privilege_changes_cannot_reuse_stale_results() {
        let mut cpu = Vp::for_test(BASE, 0);
        let ram = GuestMemory::allocate(SIZE);
        let auth = 0xdac11a30u32; // AUTDA x16,x17
        ram.write_plain(0, &auth).unwrap();
        ram.write_plain(4, &BRK).unwrap();
        cpu.mmu.sctlr = 1 << 27;

        for reg in [0xc110, 0xc111, 0xc102, 0xc080] {
            cpu.frame.x[16] = BASE;
            assert_eq!(run(&mut cpu, &ram, 0), auth);
            cpu.pauth(auth).unwrap();
            let result = cpu.frame.x[16];

            cpu.frame.x[16] = BASE;
            assert_eq!(run(&mut cpu, &ram, 0), BRK);
            assert_eq!(cpu.frame.x[16], result);

            cpu.frame.x[0] = 0;
            cpu.register(0xd5000000 | (reg << 5)).unwrap();
        }

        cpu.frame.x[16] = BASE;
        assert_eq!(run(&mut cpu, &ram, 0), auth);
        cpu.pauth(auth).unwrap();
        cpu.frame.x[16] = BASE;
        cpu.state(0);
        assert_eq!(run(&mut cpu, &ram, 0), auth);
    }

    #[test]
    fn strip_tracks_tbi_and_both_address_ranges() {
        let mut cpu = Vp::for_test(BASE, 0);
        let ram = GuestMemory::allocate(SIZE);
        let cases = [(0xdac143e8, 8), (0xdac147e8, 8), (0xd50320ff, 30)];

        for (index, (word, reg)) in cases.into_iter().enumerate() {
            let offset = index as u64 * 8;
            ram.write_plain(offset, &word).unwrap();
            ram.write_plain(offset + 4, &BRK).unwrap();

            for bits in [0, 1 << 37, 1 << 38, 3 << 37, (3 << 37) | (3 << 51)] {
                cpu.frame.x[0] = bits | 17 | (22 << 16);
                cpu.register(0xd5182040).unwrap();

                for pointer in [0x9a8b001122334455, 0xbc11001122334455] {
                    cpu.frame.x[reg] = pointer;
                    cpu.pauth(word).unwrap();
                    let expected = cpu.frame.x[reg];

                    cpu.frame.x[reg] = pointer;
                    assert_eq!(run(&mut cpu, &ram, offset), BRK);
                    assert_eq!(cpu.frame.x[reg], expected);
                }
            }
        }
    }
}
