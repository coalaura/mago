//! Integer Advanced SIMD lowering for the system JIT. Only volatile Win64
//! XMM registers are scratch. Store the result after consuming all sources,
//! including the old destination when it is also an input.

use super::{Lowered, lookup};
use crate::decode::{Instruction, Memory, Op, Operand, zero};
use crate::emit::Allocation;
use crate::jit::Frame;
use crate::system::memory::simd_memory;
use anyhow::Result;
use iced_x86::code_asm::*;
use std::mem::offset_of;

// MOVDQA requires all full register slots to be 16-byte aligned, including on Windows.
const _: () = assert!(align_of::<Frame>() >= 16 && offset_of!(Frame, vectors).is_multiple_of(16));

#[derive(Clone, Copy)]
pub(super) enum Vector {
    Memory(Memory, usize),
    Xor,
    Or,
    And,
    Bic,
    Add,
    Sub,
    ShiftLeft(u32),
    ShiftRight(u32),
    Table,
    Extract(u32),
    Reverse(u32),
    Aes(u32),
    AesRound(bool),
    Insert {
        size: u32,
        offset: u32,
    },
    MoveLane {
        size: u32,
        offset: u32,
        signed: bool,
    },
    Duplicate(u32),
    Fmov,
    Zero,
    ByteReduction(bool),
    Polynomial(u32),
    Schedule0,
    Schedule1,
    Rounds(bool),
}

// Narrowing, saturation, rounding, FP exceptions and unrecognized
// encodings stay with the existing assists.
pub(super) fn decode(w: u32) -> Option<Vector> {
    use Vector::*;

    match w & 0xfffffc00 {
        0x9e670000 | 0x1e270000 | 0x9e660000 | 0x1e260000 => return Some(Fmov),
        0x6e31a800 => return Some(ByteReduction(true)),
        0x6e30a800 => return Some(ByteReduction(false)),
        _ => {}
    }

    // In a copy immediate the lowest set bit gives the element width.
    // The remaining upper bits select the lane, including the upper D.
    let imm5 = w >> 16 & 31;
    if imm5 & 15 != 0 {
        let q = w & (1 << 30) != 0;
        let size = 1 << imm5.trailing_zeros();
        let offset = (imm5 >> 1) & !(size - 1);
        match w & 0xbfe0fc00 {
            0x0e001c00 if q => return Some(Insert { size, offset }),
            0x0e003c00 if q == (size == 8) => {
                return Some(MoveLane {
                    size,
                    offset,
                    signed: false,
                });
            }
            0x0e002c00 if size < (if q { 8 } else { 4 }) => {
                return Some(MoveLane {
                    size,
                    offset,
                    signed: true,
                });
            }
            0x0e000c00 if imm5 == size && (q || size < 8) => return Some(Duplicate(size)),
            _ => {}
        }
    }

    let imm = w >> 16 & 127;
    Some(match w & 0xffe0fc00 {
        0x4e000000 if is_x86_feature_detected!("ssse3") => Table,
        _ if matches!(w & !31, 0x6f00e400 | 0x4f00e400) => Zero,
        0x6e201c00 => Xor,
        0x4ea01c00 => Or,
        0x4e201c00 => And,
        0x4e601c00 => Bic,
        _ if w & 0xff20fc00 == 0x4e208400 => Add,
        _ if w & 0xff20fc00 == 0x6e208400 => Sub,
        _ if w & 0xff80fc00 == 0x4f005400 && imm >= 16 => ShiftLeft(imm),
        _ if w & 0xff80fc00 == 0x6f000400 && imm >= 16 => ShiftRight(imm),
        _ if w & 0xffe08400 == 0x6e000000 => Extract(w >> 11 & 15),
        _ if w & 0xfffffc00 == 0x4e200800 => Reverse(64),
        _ if w & 0xfffffc00 == 0x6e200800 => Reverse(32),
        _ if w & 0xffffcc00 == 0x4e284800 && is_x86_feature_detected!("aes") => Aes(w >> 12 & 3),
        0x0ee0e000 | 0x4ee0e000 if is_x86_feature_detected!("pclmulqdq") => {
            Polynomial(if w >> 30 == 0 { 0 } else { 0x11 })
        }
        _ if w & 0xfffffc00 == 0x5e282800 && is_x86_feature_detected!("sha") => Schedule0,
        0x5e006000 if is_x86_feature_detected!("sha") => Schedule1,
        0x5e004000 | 0x5e005000 if is_x86_feature_detected!("sha") => Rounds(w & 0x1000 != 0),
        _ if matches!(w & 0x3e000000, 0x2c000000 | 0x3c000000) => {
            let mem = simd_memory(w).ok()?;
            let overlapping_load = mem.load && mem.pair == Some((w & 31) as usize);
            if !matches!(mem.size, 4 | 8 | 16) || overlapping_load {
                return None;
            }
            Memory(mem, 1 + usize::from(mem.pair.is_some()))
        }
        _ if matches!(w & 0xffbf0000, 0x4c000000 | 0x4c9f0000) => return contiguous(w),
        _ => return None,
    })
}

// Contiguous LD1/ST1, with no increment or implicit post-increment.
fn contiguous(word: u32) -> Option<Vector> {
    let count = match word >> 12 & 15 {
        7 => 1,
        10 => 2,
        6 => 3,
        2 => 4,
        _ => return None,
    };
    let writeback = if word & (1 << 23) == 0 { 0 } else { count * 16 };
    let memory = Memory {
        load: word & (1 << 22) != 0,
        size: 16,
        offset: Operand::Immediate(0),
        writeback,
        signed: false,
        pair: None,
    };
    Some(Vector::Memory(memory, count as usize))
}

fn slot(reg: usize) -> AsmMemoryOperand {
    xmmword_ptr(rcx + (offset_of!(Frame, vectors) + 16 * reg) as i32)
}

// RAX contains the already validated RAM offset.
pub(super) fn transfer(a: &mut CodeAssembler, rd: usize, mem: Memory, count: usize) -> Result<()> {
    for index in 0..count {
        let register = if index == 0 {
            rd
        } else {
            mem.pair.unwrap_or((rd + index) & 31)
        };
        let address = rdx + rax + (index as i32 * mem.size as i32);
        // MOVD and MOVQ loads clear the rest of the destination Q register.
        if mem.load {
            match mem.size {
                4 => a.movd(xmm0, dword_ptr(address))?,
                8 => a.movq(xmm0, qword_ptr(address))?,
                _ => a.movdqu(xmm0, xmmword_ptr(address))?,
            }
            a.movdqa(slot(register), xmm0)?;
        } else {
            a.movdqa(xmm0, slot(register))?;
            match mem.size {
                4 => a.movd(dword_ptr(address), xmm0)?,
                8 => a.movq(qword_ptr(address), xmm0)?,
                _ => a.movdqu(xmmword_ptr(address), xmm0)?,
            }
        }
    }
    Ok(())
}

// Keep Q results in volatile Win64 registers until the next potential exit.
// XMM0 is available as a sixth pin unless it holds the AES zero key. Scalar
// arithmetic here cannot fault or use XMM scratch. Memory and all unhandled
// instructions see a fully committed frame.
pub(super) fn accumulate(
    a: &mut CodeAssembler,
    regs: &Allocation,
    code: &[(Lowered, u32)],
) -> Result<usize> {
    use Vector::*;
    let host = [xmm1, xmm2, xmm3, xmm4, xmm5, xmm0];
    let mut dirty = [None; 32];
    let mut count = 0;
    let mut consumed = 0;
    let mut zero_key = false;
    while let Some(&(op, word)) = code.get(consumed) {
        let mut op = match op {
            Lowered::Vector(vector) => vector,
            Lowered::Scalar(inst)
                if matches!(inst.op, Op::Binary(_, _, false) | Op::Extract { .. }) =>
            {
                regs.scalar(a, inst)?;
                consumed += 1;
                continue;
            }
            _ => break,
        };
        let rd = (word & 31) as usize;
        let rn = (word >> 5 & 31) as usize;
        let rm = (word >> 16 & 31) as usize;
        let mut length = 1;
        if let Some(&(Lowered::Vector(next), raw)) = code.get(consumed + 1)
            && let Some(fused) = op.fused(word, &next, raw)
        {
            op = fused;
            length = 2;
        }
        // A scalar read of an available vector need not end the run.
        if let Fmov = op
            && word & 0x0001_0000 == 0
            && let Some(src) = dirty[rn]
        {
            if word >> 31 != 0 {
                a.movq(rax, src)?;
            } else {
                a.movd(eax, src)?;
            }
            regs.write(a, zero(rd), rax)?;
            consumed += 1;
            continue;
        }

        // Pick the left input before allocating the output. A full overwrite
        // does not need a reload. Do not destroy a live right input on aliases.
        let aes = matches!(op, AesRound(_) | Aes(0 | 1));
        let (left, source) = match op {
            AesRound(_) | Aes(0 | 1) if count < host.len() => (Some(rd), rn),
            Duplicate(4) if word >> 30 != 0 => (None, rn),
            ShiftLeft(64..) | ShiftRight(64..) => (Some(rn), rn),
            Extract(_) if is_x86_feature_detected!("ssse3") && rd != rn => (Some(rm), rn),
            Xor | And | Or | Add if rd == rm => (Some(rm), rn),
            Xor | And | Or | Add | Sub if rd != rm || rd == rn => (Some(rn), rm),
            _ => break,
        };
        let dst = if let Some(reg) = dirty[rd] {
            reg
        } else if count < host.len() - usize::from(zero_key || aes) {
            let reg = host[count];
            count += 1;
            reg
        } else {
            break;
        };
        if let Some(left) = left {
            match dirty[left] {
                Some(src) if src == dst => {}
                Some(src) => a.movdqa(dst, src)?,
                None => a.movdqa(dst, slot(left))?,
            }
        }
        dirty[rd] = Some(dst);
        // Read the latest value even when an accumulator becomes another
        // lane's source or the key aliases the destination.
        macro_rules! apply {
            ($ins:ident $(, $imm:expr)?) => {
                if let Some(src) = dirty[source] {
                    a.$ins(dst, src $(, $imm)?)?;
                } else {
                    a.$ins(dst, slot(source) $(, $imm)?)?;
                }
            };
        }
        match op {
            AesRound(_) | Aes(0 | 1) => {
                apply!(pxor);
                if !zero_key {
                    a.pxor(xmm0, xmm0)?;
                    zero_key = true;
                }
                match op {
                    AesRound(false) => a.aesenc(dst, xmm0)?,
                    AesRound(true) => a.aesdec(dst, xmm0)?,
                    Aes(0) => a.aesenclast(dst, xmm0)?,
                    Aes(1) => a.aesdeclast(dst, xmm0)?,
                    _ => unreachable!(),
                }
            }
            Duplicate(4) => {
                regs.read(a, rax, zero(rn))?;
                a.movd(dst, eax)?;
                a.pshufd(dst, dst, 0u32)?;
            }
            Extract(bytes) => apply!(palignr, bytes),
            ShiftLeft(imm) => a.psllq(dst, imm - 64)?,
            ShiftRight(imm) => a.psrlq(dst, 128 - imm)?,
            Xor => apply!(pxor),
            And => apply!(pand),
            Or => apply!(por),
            Add => match word >> 22 & 3 {
                0 => apply!(paddb),
                1 => apply!(paddw),
                2 => apply!(paddd),
                _ => apply!(paddq),
            },
            Sub => match word >> 22 & 3 {
                0 => apply!(psubb),
                1 => apply!(psubw),
                2 => apply!(psubd),
                _ => apply!(psubq),
            },
            _ => unreachable!(),
        }
        consumed += length;
    }
    for (rd, reg) in dirty.into_iter().enumerate() {
        if let Some(reg) = reg {
            a.movdqa(slot(rd), reg)?;
        }
    }
    Ok(consumed)
}

impl Vector {
    pub(super) fn is_memory(&self) -> bool {
        matches!(self, Self::Memory(..))
    }

    // Fuse AESE/AESD only with the matching in-place MixColumns instruction.
    pub(super) fn fused(&self, word: u32, next: &Self, next_word: u32) -> Option<Self> {
        let (&Self::Aes(first @ 0..=1), &Self::Aes(second)) = (self, next) else {
            return None;
        };

        let dest = word & 31;
        if second != first + 2 || next_word & 31 != dest || next_word >> 5 & 31 != dest {
            return None;
        }

        Some(Self::AesRound(first == 1))
    }

    pub(super) fn emit(
        self,
        a: &mut CodeAssembler,
        regs: &Allocation,
        w: u32,
        fault: CodeLabel,
    ) -> Result<()> {
        use Vector::*;
        let rd = (w & 31) as usize;
        let rn = (w >> 5 & 31) as usize;
        let d = slot(rd);
        let n = slot(rn);
        let m = slot((w >> 16 & 31) as usize);
        match self {
            Memory(mem, count) => {
                let inst = Instruction {
                    op: Op::Memory(mem),
                    wide: true,
                    rd,
                    rn,
                };
                regs.address(a, inst, mem)?;
                // Validate the entire access before updating registers or RAM.
                // Misses take the usual fault/MMIO path.
                lookup(a, mem.size * count as u32, mem.load, fault)?;
                transfer(a, rd, mem, count)?;
                if mem.writeback != 0 {
                    regs.read(a, rax, rn)?;
                    a.add(rax, mem.writeback)?;
                    regs.write(a, rn, rax)?;
                }
                return Ok(());
            }
            Xor | And | Or | Add | Sub => {
                a.movdqa(xmm0, n)?;
                match (self, w >> 22 & 3) {
                    (Xor, _) => a.pxor(xmm0, m)?,
                    (And, _) => a.pand(xmm0, m)?,
                    (Or, _) => a.por(xmm0, m)?,
                    (Add, 0) => a.paddb(xmm0, m)?,
                    (Add, 1) => a.paddw(xmm0, m)?,
                    (Add, 2) => a.paddd(xmm0, m)?,
                    (Add, 3) => a.paddq(xmm0, m)?,
                    (Sub, 0) => a.psubb(xmm0, m)?,
                    (Sub, 1) => a.psubw(xmm0, m)?,
                    (Sub, 2) => a.psubd(xmm0, m)?,
                    (Sub, 3) => a.psubq(xmm0, m)?,
                    _ => unreachable!(),
                }
            }
            Bic => {
                a.movdqa(xmm0, m)?;
                a.pandn(xmm0, n)?;
            }
            ShiftLeft(imm) | ShiftRight(imm) => {
                a.movdqa(xmm0, n)?;
                let width = 1 << imm.ilog2();
                match (self, width) {
                    (ShiftLeft(_), 16) => a.psllw(xmm0, imm - 16)?,
                    (ShiftLeft(_), 32) => a.pslld(xmm0, imm - 32)?,
                    (ShiftLeft(_), 64) => a.psllq(xmm0, imm - 64)?,
                    (ShiftRight(_), 16) => a.psrlw(xmm0, 32 - imm)?,
                    (ShiftRight(_), 32) => a.psrld(xmm0, 64 - imm)?,
                    (ShiftRight(_), 64) => a.psrlq(xmm0, 128 - imm)?,
                    _ => unreachable!(),
                }
            }
            Table => {
                // One-register TBL. Saturating addition keeps the low nibble
                // for indices 0..15 and sets PSHUFB's zero bit for all others.
                a.mov(eax, 0x70707070u32)?;
                a.movd(xmm1, eax)?;
                a.pshufd(xmm1, xmm1, 0u32)?;
                a.paddusb(xmm1, m)?;
                a.movdqa(xmm0, n)?;
                a.pshufb(xmm0, xmm1)?;
            }
            Extract(bytes) => {
                a.movdqa(xmm0, m)?;
                if is_x86_feature_detected!("ssse3") {
                    a.palignr(xmm0, n, bytes)?;
                } else {
                    a.movdqa(xmm1, n)?;
                    a.pslldq(xmm0, 16 - bytes)?;
                    a.psrldq(xmm1, bytes)?;
                    a.por(xmm0, xmm1)?;
                }
            }
            Reverse(bits) => {
                let order = if bits == 64 { 0x1bu32 } else { 0xb1 };
                a.pshuflw(xmm0, n, order)?;
                a.pshufhw(xmm0, xmm0, order)?;
                a.movdqa(xmm1, xmm0)?;
                a.psrlw(xmm0, 8u32)?;
                a.psllw(xmm1, 8u32)?;
                a.por(xmm0, xmm1)?;
            }
            Zero => a.pxor(xmm0, xmm0)?,
            Insert { size, offset } => {
                // A scalar store preserves the other lanes, even for INS from ZR.
                regs.read(a, rax, zero(rn))?;
                let lane = rcx + (offset_of!(Frame, vectors) + 16 * rd + offset as usize) as i32;
                match size {
                    1 => a.mov(byte_ptr(lane), al)?,
                    2 => a.mov(word_ptr(lane), ax)?,
                    4 => a.mov(dword_ptr(lane), eax)?,
                    8 => a.mov(qword_ptr(lane), rax)?,
                    _ => unreachable!(),
                }
                return Ok(());
            }
            MoveLane {
                size,
                offset,
                signed,
            } => {
                let lane = rcx + (offset_of!(Frame, vectors) + 16 * rn + offset as usize) as i32;
                match (size, signed, w >> 30 != 0) {
                    (1, false, _) => a.movzx(eax, byte_ptr(lane))?,
                    (2, false, _) => a.movzx(eax, word_ptr(lane))?,
                    (4, false, _) => a.mov(eax, dword_ptr(lane))?,
                    (8, false, _) => a.mov(rax, qword_ptr(lane))?,
                    (1, true, false) => a.movsx(eax, byte_ptr(lane))?,
                    (2, true, false) => a.movsx(eax, word_ptr(lane))?,
                    (1, true, true) => a.movsx(rax, byte_ptr(lane))?,
                    (2, true, true) => a.movsx(rax, word_ptr(lane))?,
                    (4, true, true) => a.movsxd(rax, dword_ptr(lane))?,
                    _ => unreachable!(),
                }
                regs.write(a, zero(rd), rax)?;
                return Ok(());
            }
            Duplicate(size) => {
                regs.read(a, rax, zero(rn))?;
                if size == 8 {
                    a.movq(xmm0, rax)?;
                    a.punpcklqdq(xmm0, xmm0)?;
                } else {
                    a.movd(xmm0, eax)?;
                    if size == 1 {
                        a.punpcklbw(xmm0, xmm0)?;
                    }
                    if size <= 2 {
                        a.punpcklwd(xmm0, xmm0)?;
                    }
                    a.pshufd(xmm0, xmm0, 0u32)?;
                    if w >> 30 == 0 {
                        a.movq(xmm0, xmm0)?;
                    }
                }
            }
            Fmov => {
                let wide = w >> 31 != 0;
                if w & (1 << 16) == 0 {
                    let offset = (offset_of!(Frame, vectors) + 16 * rn) as i32;
                    if wide {
                        a.mov(rax, qword_ptr(rcx + offset))?;
                    } else {
                        a.mov(eax, dword_ptr(rcx + offset))?;
                    }
                    return regs.write(a, zero(rd), rax);
                }

                regs.read(a, rax, zero(rn))?;
                if wide {
                    a.movq(xmm0, rax)?;
                } else {
                    a.movd(xmm0, eax)?;
                }
            }
            ByteReduction(min) => {
                a.movdqa(xmm0, n)?;
                for shift in [8u32, 4, 2, 1] {
                    a.movdqa(xmm1, xmm0)?;
                    a.psrldq(xmm1, shift)?;
                    if min {
                        a.pminub(xmm0, xmm1)?;
                    } else {
                        a.pmaxub(xmm0, xmm1)?;
                    }
                }
                a.movd(eax, xmm0)?;
                a.movzx(eax, al)?;
                a.movd(xmm0, eax)?;
            }
            AesRound(decrypt) => {
                // Both Arm operations overwrite the same vector and cannot
                // fault between them. The Arm key XOR precedes the round.
                a.movdqa(xmm0, n)?;
                a.pxor(xmm0, d)?;
                a.pxor(xmm1, xmm1)?;
                if decrypt {
                    a.aesdec(xmm0, xmm1)?;
                } else {
                    a.aesenc(xmm0, xmm1)?;
                }
            }
            Aes(op) => {
                // Arm adds the key first. Match aes_round in the interpreter.
                a.movdqa(xmm0, n)?;
                a.pxor(xmm1, xmm1)?;
                match op {
                    0 => {
                        a.pxor(xmm0, d)?;
                        a.aesenclast(xmm0, xmm1)?;
                    }
                    1 => {
                        a.pxor(xmm0, d)?;
                        a.aesdeclast(xmm0, xmm1)?;
                    }
                    2 => {
                        a.aesdeclast(xmm0, xmm1)?;
                        a.aesenc(xmm0, xmm1)?;
                    }
                    _ => a.aesimc(xmm0, xmm0)?,
                }
            }
            Polynomial(half) => {
                a.movdqa(xmm0, n)?;
                a.pclmulqdq(xmm0, m, half)?;
            }
            Schedule0 => {
                a.movdqa(xmm0, d)?;
                a.sha256msg1(xmm0, n)?;
            }
            Schedule1 => {
                a.movdqa(xmm0, n)?;
                a.movdqa(xmm1, m)?;
                a.psrldq(xmm0, 4u32)?;
                a.pslldq(xmm1, 12u32)?;
                a.por(xmm0, xmm1)?;
                a.paddd(xmm0, d)?;
                a.sha256msg2(xmm0, m)?;
            }
            Rounds(second) => {
                // Pack ABCD/EFGH into Intel's ABEF/CDGH order. XMM0
                // supplies two schedule words per pair of rounds.
                let (low, high) = if second { (n, d) } else { (d, n) };
                a.pshufd(xmm1, high, 0xb1u32)?;
                a.pshufd(xmm2, low, 0xb1u32)?;
                a.movdqa(xmm3, xmm1)?;
                a.punpcklqdq(xmm1, xmm2)?;
                a.punpckhqdq(xmm3, xmm2)?;
                a.movdqa(xmm0, m)?;
                a.sha256rnds2(xmm3, xmm1)?;
                a.psrldq(xmm0, 8u32)?;
                a.sha256rnds2(xmm1, xmm3)?;
                if second {
                    a.punpcklqdq(xmm1, xmm3)?;
                } else {
                    a.punpckhqdq(xmm1, xmm3)?;
                }
                a.pshufd(xmm0, xmm1, 0xb1u32)?;
            }
        }
        a.movdqa(d, xmm0)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::system::{Access, BASE, Board, PAGE, SIZE, Vp, cache::Stop};
    use guestmem::GuestMemory;

    const BRK: u32 = 0xd4200000;

    fn run(vp: &mut Vp, ram: &GuestMemory) -> u32 {
        let user = vp.user();
        match vp.cache.run(&mut vp.frame, &vp.mmu, ram, user, 48).unwrap() {
            Stop::Assist(word) => word,
            _ => panic!("missing exit"),
        }
    }

    #[test]
    fn vector_blocks_match_interpreter_with_aliases() {
        let ram = GuestMemory::allocate(SIZE);
        let mut vp = Vp::for_test(BASE, 0);
        let mut reference = Vp::for_test(BASE, 0);
        vp.frame.fp_enabled = true;
        let mut words: Vec<u32> = vec![
            0x6e221c20, 0x4ea21c20, 0x4e221c20, 0x4e621c20, 0x4e200820, 0x6e200820, 0x6e020020,
            0x6e024020, 0x6e027820, 0x6e31a820, 0x6e30a820, 0x6f00e400, 0x4f00e400, 0x9e670020,
            0x1e270020, 0x9e660020, 0x1e260020,
        ];
        for i in 0..4 {
            words.extend([0x4e228420 | (i << 22), 0x6e228420 | (i << 22)]);
        }
        for size in [1u32, 2, 4, 8] {
            words.push(0x4e000c20 | size << 16);
            if size < 8 {
                words.push(0x0e000c20 | size << 16);
            }
            for lane in 0..16 / size {
                let imm = ((lane * 2 + 1) * size) << 16;
                words.push(0x4e001c20 | imm);
                words.push(if size == 8 { 0x4e003c20 } else { 0x0e003c20 } | imm);
                if size < 8 {
                    words.push(0x4e002c20 | imm);
                }
                if size < 4 {
                    words.push(0x0e002c20 | imm);
                }
            }
        }
        words.extend([0x4e1f1fe0, 0x4e080fe0, 0x0e043c3f, 0x4e042c3f]);
        for imm in [16, 31, 32, 63, 64, 87, 127] {
            words.extend([0x4f005420 | (imm << 16), 0x6f000420 | (imm << 16)]);
        }
        if is_x86_feature_detected!("ssse3") {
            words.push(0x4e020020);
        }
        if is_x86_feature_detected!("aes") {
            words.extend([0x4e284820, 0x4e285820, 0x4e286820, 0x4e287820]);
        }
        if is_x86_feature_detected!("pclmulqdq") {
            words.extend([0x0ee2e020, 0x4ee2e020]);
        }
        if is_x86_feature_detected!("sha") {
            words.extend([0x5e282820, 0x5e026020, 0x5e024020, 0x5e025020]);
        }
        let mut seed = 99u128;
        let mut pc = 0;
        for op in words {
            for rd in 0..3 {
                let w = op | rd;
                ram.write_plain(pc, &w).unwrap();
                ram.write_plain(pc + 4, &BRK).unwrap();
                for _ in 0..16 {
                    let values = std::array::from_fn(|_| {
                        seed ^= seed << 29;
                        seed ^= seed >> 17;
                        seed ^= seed << 47;
                        seed
                    });
                    reference.frame.x = std::array::from_fn(|i| values[i] as u64);
                    vp.frame.x = reference.frame.x;
                    reference.frame.vectors = values;
                    reference.simd(w).unwrap();
                    vp.frame.vectors = values;
                    vp.frame.pc = BASE + pc;
                    assert_eq!(run(&mut vp, &ram), BRK, "{w:#010x}");
                    assert_eq!(vp.frame.vectors, reference.frame.vectors, "{w:#010x}");
                    assert_eq!(vp.frame.x, reference.frame.x, "{w:#010x}");
                }
                pc += 8;
            }
        }
        for op in [
            0x0e228420, 0x4f0f5420, 0x6f000420, 0x4cdf0840, 0x7d400020, 0x4e001c20, 0x4e101c20,
            0x4e043c20, 0x0e083c20, 0x0e042c20, 0x4e082c20, 0x0e080c20, 0x4e030c20,
        ] {
            assert!(super::decode(op).is_none());
        }
    }

    #[test]
    fn narrow_pair_loads_clear_high_bits_and_stores_preserve_neighbors() {
        let ram = GuestMemory::allocate(SIZE);
        let mut vp = Vp::for_test(BASE, 0);
        vp.frame.fp_enabled = true;
        let page = BASE + PAGE;
        // LDP D0,D1,[X2] / STP S0,S1,[X3] / LDR S2,[X3] / STR D1,[X4].
        let ops = [0x6d400440u32, 0x2d000460, 0xbd400062, 0xfd000081, BRK];
        for (i, w) in ops.into_iter().enumerate() {
            ram.write_plain(i as u64 * 4, &w).unwrap();
        }
        vp.frame.vectors.fill(u128::MAX);
        vp.frame.x[2..5].copy_from_slice(&[page + 1, page + 21, page + 33]);
        ram.write_at(PAGE, &[0xff; 48]).unwrap();
        ram.write_plain(PAGE + 1, &0x1111222233334444u64).unwrap();
        ram.write_plain(PAGE + 9, &0x5555666677778888u64).unwrap();
        assert_eq!(run(&mut vp, &ram), ops[0]);
        vp.cache.fill(Board::default(), page, page, Access::Read);
        vp.cache.fill(Board::default(), page, page, Access::Write);
        assert_eq!(run(&mut vp, &ram), BRK);
        assert_eq!(
            vp.frame.vectors[..3],
            [0x1111222233334444, 0x5555666677778888, 0x33334444]
        );
        assert_eq!(
            ram.read_plain::<u64>(PAGE + 21).unwrap(),
            0x7777888833334444
        );
        assert_eq!(ram.read_plain::<u32>(PAGE + 29).unwrap(), u32::MAX);
        assert_eq!(
            ram.read_plain::<u64>(PAGE + 33).unwrap(),
            0x5555666677778888
        );
        assert_eq!(ram.read_plain::<u32>(PAGE + 41).unwrap(), u32::MAX);
    }

    #[test]
    fn fp_guard_respects_privilege_and_refunds_the_suffix() {
        let ram = GuestMemory::allocate(SIZE);
        let mut vp = Vp::for_test(BASE, 0);
        let xor = 0x6e221c20u32;
        for (i, w) in [0xd2800020, xor, 0x4ee28420, BRK].into_iter().enumerate() {
            ram.write_plain(i as u64 * 4, &w).unwrap();
        }
        assert_eq!(run(&mut vp, &ram), xor);
        assert_eq!(
            (vp.frame.x[0], vp.frame.pc, vp.frame.remaining),
            (1, BASE + 4, 46)
        );
        vp.frame.x[0] = 1 << 20;
        vp.register(0xd5181040).unwrap(); // MSR CPACR_EL1,x0
        vp.frame.pc = BASE;
        assert_eq!(run(&mut vp, &ram), BRK);
        vp.state(0);
        vp.frame.pc = BASE;
        assert_eq!(run(&mut vp, &ram), xor);
        vp.state(5);
        vp.frame.pc = BASE;
        assert_eq!(run(&mut vp, &ram), BRK);
    }

    #[test]
    fn vector_memory_checks_every_byte_before_writeback() {
        let ram = GuestMemory::allocate(SIZE);
        let mut vp = Vp::for_test(BASE, 0);
        vp.frame.fp_enabled = true;
        let load = 0x4cdf205fu32; // ld1 {v31.16b-v2.16b},[x2],#64
        let store = 0xad008460u32; // stp q0,q1,[x3,#16]
        for (i, w) in [load, store, BRK].into_iter().enumerate() {
            ram.write_plain(i as u64 * 4, &w).unwrap();
        }
        let page = BASE + PAGE;
        vp.frame.x[2] = page + 7;
        vp.frame.x[3] = page + PAGE - 32;
        let data: [u8; 64] = std::array::from_fn(|i| i as u8);
        ram.write_at(PAGE + 7, &data).unwrap();
        assert_eq!(run(&mut vp, &ram), load);
        assert_eq!(vp.frame.x[2], page + 7);
        vp.cache.fill(Board::default(), page, page, Access::Read);
        vp.cache.fill(Board::default(), page, page, Access::Write);
        assert_eq!(run(&mut vp, &ram), store);
        assert_eq!(vp.frame.x[2], page + 71);
        assert_eq!(vp.frame.vectors[31].to_le_bytes(), data[..16]);
        assert_eq!(ram.read_plain::<u128>(2 * PAGE - 16).unwrap(), 0);
        vp.frame.x[3] = page + 128;
        assert_eq!(run(&mut vp, &ram), BRK);
        let mut result = [0; 32];
        ram.read_at(PAGE + 144, &mut result).unwrap();
        assert_eq!(result, data[16..48]);
    }

    #[test]
    fn in_place_aes_pairs_observe_both_entry_points_and_fuel() {
        if !is_x86_feature_detected!("aes") {
            return;
        }

        let ram = GuestMemory::allocate(SIZE);
        let mut vp = Vp::for_test(BASE, 0);
        let mut reference = Vp::for_test(BASE, 0);
        let pairs = [[0x4e284820u32, 0x4e286800], [0x4e285820, 0x4e287800]];

        for (index, pair) in pairs.into_iter().enumerate() {
            let offset = index as u64 * 16;
            for (slot, word) in pair.into_iter().chain([BRK]).enumerate() {
                ram.write_plain(offset + slot as u64 * 4, &word).unwrap();
            }

            vp.frame.fp_enabled = false;
            vp.frame.pc = BASE + offset;
            assert_eq!(run(&mut vp, &ram), pair[0]);
            assert_eq!(vp.frame.remaining, 47);

            vp.frame.fp_enabled = true;
            for start in 0..pair.len() {
                vp.frame.pc = BASE + offset + 4 * start as u64;
                vp.frame.vectors[0] = 0x1234567887654321fedcba9801234567;
                vp.frame.vectors[1] = 0xfedcba98087654321234567889012345;
                reference.frame.vectors = vp.frame.vectors;
                for &word in &pair[start..] {
                    reference.simd(word).unwrap();
                }

                assert_eq!(run(&mut vp, &ram), BRK);
                assert_eq!(vp.frame.remaining, 45 + start as u64);
                assert_eq!(vp.frame.vectors, reference.frame.vectors);
            }
        }
    }
}
