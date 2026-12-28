//! Integer Advanced SIMD lowering for the system JIT. The trampoline saves
//! the nonvolatile XMM pins. Store the result after consuming all sources,
//! including the old destination when it is also an input.

use super::{Lowered, StackReads, lookup};
use crate::decode::{Instruction, Memory, Op, Operand, zero};
use crate::emit::Allocation;
use crate::jit::Frame;
use crate::system::memory::{replicate, simd_memory};
use anyhow::Result;
use iced_x86::code_asm::*;
use std::mem::offset_of;

// MOVDQA requires all full register slots to be 16-byte aligned, including on Windows.
const _: () = assert!(align_of::<Frame>() >= 16 && offset_of!(Frame, vectors).is_multiple_of(16));

#[derive(Clone, Copy)]
pub(super) enum Vector {
    Memory(Memory, usize),
    Literal(u64),
    Replicate(u32),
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
    PairStart,
    PairEnd,
    Widen,
    WidenShift(u32),
    Compare,
    ZipLow,
    SumBytes,
    SumHalfwords,
    ScalarShift(u32),
    MultiplyLane,
    CopyLane {
        size: u32,
        offset: u32,
        src: u32,
    },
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
        let src = w >> 11 & 15;
        if w & 0xffe08400 == 0x6e000400 && src.is_multiple_of(size) {
            return Some(CopyLane { size, offset, src });
        }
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

    let size = w >> 22 & 3;
    if (size < 3 && w & 0x9f20cc00 == 0x0e200000)
        || matches!(w & 0x9fe0fc00, 0x0e20c000 | 0x0e208000)
    {
        return Some(Widen);
    }
    if size < 3 || (w >> 30 == 1 && is_x86_feature_detected!("sse4.1")) {
        match w & 0xbf20fc00 {
            0x2e208c00 => return Some(Compare),
            0x2e203400 | 0x2e203c00 if size <= 1 => return Some(Compare),
            _ => {}
        }
    }

    if w & 0xbf20fc00 == 0x0e003800 && (size < 3 || w >> 30 == 1) {
        return Some(ZipLow);
    }
    match w & 0xbfc0f400 {
        0x2f80a000 => return Some(MultiplyLane),
        0x0f808000 | 0x2f800000 | 0x2f804000 if is_x86_feature_detected!("sse4.1") => {
            return Some(MultiplyLane);
        }
        _ => {}
    }
    let imm = w >> 16 & 127;
    Some(match w & 0xffe0fc00 {
        _ if w & 0xbfe08c00 == 0x0e000000 && is_x86_feature_detected!("ssse3") => Table,
        _ if w & 0x9f80fc00 == 0x0f00a400 && (8..64).contains(&imm) => WidenShift(imm),
        _ if matches!(w & !31, 0x6f00e400 | 0x4f00e400) => Zero,
        0x6e201c00 => Xor,
        0x4ea01c00 => Or,
        0x4e201c00 => And,
        0x4e601c00 => Bic,
        _ if w & 0xdfe0fc00 == 0x5ee08400
            || (w & 0x9f20fc00 == 0x0e208400 && (size < 3 || w >> 30 == 1)) =>
        {
            if w & (1 << 29) == 0 { Add } else { Sub }
        }
        _ if w & 0xfffffc00 == 0x6e303800 => SumBytes,
        _ if w & 0xfffffc00 == 0x6e703800 => SumHalfwords,
        _ if w & 0xffc0fc00 == 0x5f405400 => ScalarShift(imm - 64),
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
        _ if replicate(w) => Replicate(1 << (w >> 10 & 3)),
        _ if matches!(w & 0xffbf0000, 0x4c000000 | 0x4c9f0000) => return contiguous(w),
        _ => return None,
    })
}

// SHA256H and SHA256H2 usually consume the same original state. Only
// reuse the second result after proving a copy of ABCD and unchanged
// inputs. Between the two instructions XMM4 must remain untouched. Each
// guest destination is still committed at its own PC, including on faults.
pub(super) fn pair_rounds(code: &mut [(Lowered, u32)]) {
    use Vector::*;
    let end = code.len() - 1;
    let last = code[end].1;
    let saved = last >> 5 & 31;
    let high = last & 31;
    let key = last >> 16 & 31;
    let mut low = None;
    let mut first = 0;
    for i in (end.saturating_sub(8)..end).rev() {
        let (op, w) = code[i];
        let rd = w & 31;
        let rn = w >> 5 & 31;
        let rm = w >> 16 & 31;
        match op {
            Lowered::Vector(Or) if rd == saved && rn == rm && Some(rn) == low => {
                code[first].0 = Lowered::Vector(PairStart);
                code[end].0 = Lowered::Vector(PairEnd);
                return;
            }
            Lowered::Vector(Rounds(false))
                if low.is_none()
                    && rn == high
                    && rm == key
                    && ![high, saved, key].contains(&rd) =>
            {
                first = i;
                low = Some(rd);
            }
            Lowered::Scalar(Instruction {
                op: Op::Binary(..), ..
            }) => {}
            Lowered::Vector(Schedule0 | Schedule1 | Reverse(_) | Memory(_, 1))
                if ![high, saved, key].contains(&rd) && Some(rd) != low => {}
            _ => return,
        }
    }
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

// Scalar D and 64-bit vector writes must clear the upper half.
fn short_result(word: u32) -> bool {
    word & (1 << 30) == 0 || word & (1 << 28) != 0
}

fn slot(reg: usize) -> AsmMemoryOperand {
    xmmword_ptr(rcx + (offset_of!(Frame, vectors) + 16 * reg) as i32)
}

// Interleave the selected half with zero or the lane sign mask.
fn widen(a: &mut CodeAssembler, dst: AsmRegisterXmm, w: u32, size: u32) -> Result<()> {
    a.pxor(xmm2, xmm2)?;
    if w & (1 << 29) == 0 {
        match size {
            0 => a.pcmpgtb(xmm2, dst)?,
            1 => a.pcmpgtw(xmm2, dst)?,
            _ => a.pcmpgtd(xmm2, dst)?,
        }
    }
    match (w >> 30, size) {
        (0, 0) => a.punpcklbw(dst, xmm2)?,
        (0, 1) => a.punpcklwd(dst, xmm2)?,
        (0, _) => a.punpckldq(dst, xmm2)?,
        (_, 0) => a.punpckhbw(dst, xmm2)?,
        (_, 1) => a.punpckhwd(dst, xmm2)?,
        _ => a.punpckhdq(dst, xmm2)?,
    }
    Ok(())
}

fn splat_byte(a: &mut CodeAssembler, dst: AsmRegisterXmm, byte: u32) -> Result<()> {
    a.mov(eax, byte * 0x01010101)?;
    a.movd(dst, eax)?;
    a.pshufd(dst, dst, 0u32)?;
    Ok(())
}

fn table_lookup(
    a: &mut CodeAssembler,
    rn: usize,
    indices: AsmMemoryOperand,
    count: u32,
) -> Result<()> {
    // Adding 0x70 with saturation sets PSHUFB's zero bit for indices >= 16
    // while preserving the low nibble of every valid index.
    splat_byte(a, xmm1, 0x70)?;
    a.movdqa(xmm0, slot(rn))?;
    if count == 1 {
        a.paddusb(xmm1, indices)?;
        a.pshufb(xmm0, xmm1)?;
        return Ok(());
    }

    a.movdqa(xmm2, indices)?;
    splat_byte(a, xmm3, 16)?;
    a.movdqa(xmm4, xmm2)?;
    a.paddusb(xmm4, xmm1)?;
    a.pshufb(xmm0, xmm4)?;

    // Wrapping subtraction moves earlier indices above 0x7f. Each
    // additional register contributes only its own 16-byte window.
    for i in 1..count {
        a.psubb(xmm2, xmm3)?;
        a.movdqa(xmm4, xmm2)?;
        a.paddusb(xmm4, xmm1)?;
        a.movdqa(xmm5, slot((rn + i as usize) & 31))?;
        a.pshufb(xmm5, xmm4)?;
        a.por(xmm0, xmm5)?;
    }
    Ok(())
}

// DUP and LD1R both broadcast the low element of RAX.
fn duplicate(a: &mut CodeAssembler, size: u32, short: bool) -> Result<()> {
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
    }
    if short {
        a.movq(xmm0, xmm0)?;
    }
    Ok(())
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

// Snapshot the register map before each guarded memory operation. Keeping
// it inline avoids a separate allocation for every guard in the run.
pub(super) struct Spills([Option<AsmRegisterXmm>; 32]);

impl Spills {
    pub(super) fn emit(self, a: &mut CodeAssembler) -> Result<()> {
        for (rd, reg) in self.0.into_iter().enumerate() {
            if let Some(reg) = reg {
                a.movdqa(slot(rd), reg)?;
            }
        }
        Ok(())
    }
}

fn continues_run(next: Option<&(Lowered, u32)>) -> bool {
    match next {
        Some((Lowered::Vector(_), _)) => true,
        Some((Lowered::Scalar(inst), _)) => matches!(inst.op, Op::Binary(..)),
        _ => false,
    }
}

// XMM0 is available as the last pin unless it holds the AES zero key.
// Scalar ALU operations and TLB checks use only GPRs.
pub(super) fn accumulate(
    a: &mut CodeAssembler,
    regs: &Allocation,
    stack: &mut Option<StackReads>,
    code: &[(Lowered, u32)],
    mut guard: impl FnMut(CodeLabel, usize, Spills),
) -> Result<usize> {
    use Vector::*;
    let host = [
        xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7, xmm8, xmm9, xmm10, xmm11, xmm12, xmm13, xmm14,
        xmm0,
    ];
    let mut dirty = [None; 32];
    let mut count = 0;
    let mut consumed = 0;
    let mut zero_key = false;
    while let Some(&(op, word)) = code.get(consumed) {
        let next = code.get(consumed + 1);
        let mut op = match op {
            Lowered::Scalar(
                inst @ Instruction {
                    op: Op::Memory(mem),
                    ..
                },
            ) if count != 0 && continues_run(next) => {
                let fault = a.create_label();
                guard(fault, consumed, Spills(dirty));
                StackReads::address(stack, a, regs, inst, mem, fault)?;
                regs.transfer(a, inst, mem)?;
                consumed += 1;
                continue;
            }
            Lowered::Vector(Memory(mem, 1))
                if count != 0
                    && mem.size == 16
                    && mem.writeback == 0
                    && !matches!(next, Some((Lowered::Vector(Memory(..)), _))) =>
            {
                let rd = (word & 31) as usize;
                let dst = match dirty[rd] {
                    Some(reg) => reg,
                    None if mem.load && count < host.len() - usize::from(zero_key) => host[count],
                    _ => break,
                };
                let fault = a.create_label();
                guard(fault, consumed, Spills(dirty));
                let inst = Instruction {
                    op: Op::Memory(mem),
                    wide: true,
                    rd,
                    rn: (word >> 5 & 31) as usize,
                };
                regs.address(a, inst, mem)?;
                lookup(a, 16, mem.load, fault)?;
                if mem.load {
                    a.movdqu(dst, xmmword_ptr(rdx + rax))?;
                    count += usize::from(dirty[rd].is_none());
                    dirty[rd] = Some(dst);
                } else {
                    a.movdqu(xmmword_ptr(rdx + rax), dst)?;
                }
                consumed += 1;
                continue;
            }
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
        if let Some(&(Lowered::Vector(next), raw)) = next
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
            Add | Sub if short_result(word) => break,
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
            Or if rn == rm => {}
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
    Spills(dirty).emit(a)?;
    Ok(consumed)
}

impl Vector {
    // Pure XMM operations can bridge two transfers in a single guarded
    // span. They must preserve RAX and all guest general registers.
    pub(super) fn preserves_address(self) -> bool {
        use Vector::*;
        matches!(
            self,
            Xor | And
                | Or
                | Add
                | Sub
                | Reverse(_)
                | Schedule0
                | Schedule1
                | Rounds(_)
                | PairStart
                | PairEnd
        )
    }

    pub(super) fn is_memory(&self) -> bool {
        matches!(
            self,
            Self::Memory(..) | Self::Literal(_) | Self::Replicate(_)
        )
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
            Literal(va) => {
                a.mov(rax, va)?;
                lookup(a, 4 << (w >> 30), true, fault)?;
                match w >> 30 {
                    0 => a.movd(xmm0, dword_ptr(rdx + rax))?,
                    1 => a.movq(xmm0, qword_ptr(rdx + rax))?,
                    _ => a.movdqu(xmm0, xmmword_ptr(rdx + rax))?,
                }
            }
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
                if short_result(w) {
                    a.movq(xmm0, xmm0)?;
                }
            }
            ScalarShift(amount) => {
                a.movq(
                    xmm0,
                    qword_ptr(rcx + (offset_of!(Frame, vectors) + 16 * rn) as i32),
                )?;
                a.psllq(xmm0, amount)?;
            }
            ZipLow => {
                a.movdqa(xmm0, n)?;
                match w >> 22 & 3 {
                    0 => a.punpcklbw(xmm0, m)?,
                    1 => a.punpcklwd(xmm0, m)?,
                    2 => a.punpckldq(xmm0, m)?,
                    _ => a.punpcklqdq(xmm0, m)?,
                }
                if short_result(w) {
                    a.movq(xmm0, xmm0)?;
                }
            }
            SumBytes => {
                // PSADBW against zero gives one unsigned sum per half.
                a.pxor(xmm0, xmm0)?;
                a.psadbw(xmm0, n)?;
                a.movdqa(xmm1, xmm0)?;
                a.psrldq(xmm1, 8u32)?;
                a.paddq(xmm0, xmm1)?;
                a.movq(xmm0, xmm0)?;
            }
            SumHalfwords => {
                a.pxor(xmm2, xmm2)?;
                a.movdqa(xmm0, n)?;
                a.movdqa(xmm1, xmm0)?;
                a.punpcklwd(xmm0, xmm2)?;
                a.punpckhwd(xmm1, xmm2)?;
                a.paddd(xmm0, xmm1)?;
                for shift in [8u32, 4] {
                    a.movdqa(xmm1, xmm0)?;
                    a.psrldq(xmm1, shift)?;
                    a.paddd(xmm0, xmm1)?;
                }
                a.movd(eax, xmm0)?;
                a.movd(xmm0, eax)?;
            }
            MultiplyLane => {
                // In the S forms, H:L selects the multiplier from all four
                // lanes, independently of the result width and source half.
                let lane = (w >> 10 & 2) | (w >> 21 & 1);
                a.pshufd(xmm1, m, lane * 0x55)?;
                if w & 0xf000 == 0xa000 {
                    // PMULUDQ multiplies lanes zero and two.
                    a.pshufd(xmm0, n, if w >> 30 == 0 { 0x50u32 } else { 0xfa })?;
                    a.pmuludq(xmm0, xmm1)?;
                } else {
                    a.pmulld(xmm1, n)?;
                    match w & 0xf000 {
                        0x8000 => a.movdqa(xmm0, xmm1)?,
                        0 => {
                            a.movdqa(xmm0, d)?;
                            a.paddd(xmm0, xmm1)?;
                        }
                        _ => {
                            a.movdqa(xmm0, d)?;
                            a.psubd(xmm0, xmm1)?;
                        }
                    }
                    if short_result(w) {
                        a.movq(xmm0, xmm0)?;
                    }
                }
            }
            WidenShift(imm) => {
                let size = imm.ilog2() - 3;
                let shift = imm - (8 << size);
                a.movdqa(xmm0, n)?;
                widen(a, xmm0, w, size)?;
                if shift != 0 {
                    match size {
                        0 => a.psllw(xmm0, shift)?,
                        1 => a.pslld(xmm0, shift)?,
                        _ => a.psllq(xmm0, shift)?,
                    }
                }
            }
            Widen => {
                // ADDL/SUBL widen both inputs. ADDW/SUBW use the entire
                // first register even when Q selects the upper source half.
                let size = w >> 22 & 3;
                a.movdqa(xmm0, n)?;
                a.movdqa(xmm1, m)?;
                widen(a, xmm1, w, size)?;
                if w & 0x1000 == 0 {
                    widen(a, xmm0, w, size)?;
                }
                if w & 0x8000 != 0 {
                    // Byte MULL/MLAL. Products fit exactly in 16 bits.
                    a.pmullw(xmm0, xmm1)?;
                    if w & 0x4000 == 0 {
                        a.paddw(xmm0, d)?;
                    }
                } else {
                    match (w & 0x2000, size) {
                        (0, 0) => a.paddw(xmm0, xmm1)?,
                        (0, 1) => a.paddd(xmm0, xmm1)?,
                        (0, _) => a.paddq(xmm0, xmm1)?,
                        (_, 0) => a.psubw(xmm0, xmm1)?,
                        (_, 1) => a.psubd(xmm0, xmm1)?,
                        _ => a.psubq(xmm0, xmm1)?,
                    }
                }
            }
            Compare => {
                a.movdqa(xmm0, n)?;
                match (w >> 10 & 63, w >> 22 & 3) {
                    (35, 0) => a.pcmpeqb(xmm0, m)?,
                    (35, 1) => a.pcmpeqw(xmm0, m)?,
                    (35, 2) => a.pcmpeqd(xmm0, m)?,
                    (35, _) => a.pcmpeqq(xmm0, m)?,
                    (op, size) => {
                        // Unsigned saturating subtraction gives zero for <=.
                        // Reverse the operands for >=, invert the mask for >.
                        let rhs = if op == 15 {
                            a.movdqa(xmm0, m)?;
                            n
                        } else {
                            m
                        };
                        a.pxor(xmm1, xmm1)?;
                        if size == 0 {
                            a.psubusb(xmm0, rhs)?;
                            a.pcmpeqb(xmm0, xmm1)?;
                        } else {
                            a.psubusw(xmm0, rhs)?;
                            a.pcmpeqw(xmm0, xmm1)?;
                        }
                        if op == 13 {
                            a.pcmpeqb(xmm1, xmm1)?;
                            a.pxor(xmm0, xmm1)?;
                        }
                    }
                }
                if w >> 30 == 0 {
                    a.movq(xmm0, xmm0)?;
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
                let count = 1 + (w >> 13 & 3);
                table_lookup(a, rn, m, count)?;
                if w & 0x1000 != 0 {
                    // TBX keeps the old destination for out-of-range bytes.
                    splat_byte(a, xmm1, count * 16 - 1)?;
                    a.movdqa(xmm2, m)?;
                    a.psubusb(xmm2, xmm1)?;
                    a.pxor(xmm1, xmm1)?;
                    a.pcmpeqb(xmm2, xmm1)?;
                    a.pandn(xmm2, d)?;
                    a.por(xmm0, xmm2)?;
                }
                if short_result(w) {
                    a.movq(xmm0, xmm0)?;
                }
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
            Insert { size, offset } | CopyLane { size, offset, .. } => {
                if let CopyLane { src, .. } = self {
                    let lane = rcx + (offset_of!(Frame, vectors) + 16 * rn + src as usize) as i32;
                    match size {
                        1 => a.mov(al, byte_ptr(lane))?,
                        2 => a.mov(ax, word_ptr(lane))?,
                        4 => a.mov(eax, dword_ptr(lane))?,
                        _ => a.mov(rax, qword_ptr(lane))?,
                    }
                } else {
                    regs.read(a, rax, zero(rn))?;
                }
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
                duplicate(a, size, short_result(w))?;
            }
            Replicate(size) => {
                // LD1R reads just one element, including at a page edge.
                regs.read(a, rax, rn)?;
                lookup(a, size, true, fault)?;
                match size {
                    1 => a.movzx(eax, byte_ptr(rdx + rax))?,
                    2 => a.movzx(eax, word_ptr(rdx + rax))?,
                    4 => a.mov(eax, dword_ptr(rdx + rax))?,
                    _ => a.mov(rax, qword_ptr(rdx + rax))?,
                }
                duplicate(a, size, short_result(w))?;

                if w & (1 << 23) != 0 {
                    let offset_reg = (w >> 16 & 31) as usize;
                    regs.read(a, rax, rn)?;

                    if offset_reg == 31 {
                        a.add(rax, size as i32)?;
                    } else {
                        regs.read(a, r10, offset_reg)?;
                        a.add(rax, r10)?;
                    }

                    regs.write(a, rn, rax)?;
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
            Schedule1 if is_x86_feature_detected!("ssse3") => {
                a.movdqa(xmm0, m)?;
                a.palignr(xmm0, n, 4u32)?;
                a.paddd(xmm0, d)?;
                a.sha256msg2(xmm0, m)?;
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
            PairEnd => a.pshufd(xmm0, xmm4, 0xb1u32)?,
            Rounds(_) | PairStart => {
                let second = matches!(self, Rounds(true));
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
                if matches!(self, PairStart) {
                    a.movdqa(xmm4, xmm1)?;
                    a.punpcklqdq(xmm4, xmm3)?;
                }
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
        words.extend([
            0x5ee28420, 0x7ee28420, 0x5f655420, 0x6e303820, 0x6e703820, 0x4ec23820,
        ]);
        for q in [0, 1 << 30] {
            for lane in [0, 1 << 21, 1 << 11, 1 << 21 | 1 << 11] {
                let bits = q | lane;
                words.push(0x2f82a020 | bits);
                if is_x86_feature_detected!("sse4.1") {
                    words.extend([0x0f828020 | bits, 0x2f820020 | bits, 0x2f824020 | bits]);
                }
            }
        }
        for size in 0..3 {
            words.extend([0x0e228420 | size << 22, 0x2e228420 | size << 22]);
            for q in [0, 1 << 30] {
                let bits = q | size << 22;
                words.push(0x0e023820 | bits);
                for u in [0, 1 << 29] {
                    if size == 0 {
                        words.extend([0x0e22c020 | q | u, 0x0e228020 | q | u]);
                    }
                    for op in 0..4 {
                        words.push(0x0e220020 | bits | u | op << 12);
                    }
                }
                words.push(0x2e228c20 | bits);
                if size < 2 {
                    words.extend([0x2e223420 | bits, 0x2e223c20 | bits]);
                }
            }
        }
        if is_x86_feature_detected!("sse4.1") {
            words.push(0x6ee28c20);
        }
        for size in [1u32, 2, 4, 8] {
            for dst in [size, 32 - size] {
                words.push(0x6e000420 | dst << 16 | (16 - size) << 11);
                words.push(0x6e000420 | dst << 16);
            }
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
        for q in [0, 1 << 30] {
            for imm in [8, 15, 16, 31, 32, 63] {
                words.extend([0x0f00a420 | q | imm << 16, 0x2f00a420 | q | imm << 16]);
            }
            if is_x86_feature_detected!("ssse3") {
                for len in 0..4 {
                    for tbx in [0, 1 << 12] {
                        let bits = q | len << 13 | tbx;
                        words.extend([0x0e020020 | bits, 0x0e0203e0 | bits]);
                    }
                }
            }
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
            0x0ee21020, 0x2ee28c20, 0x6e180c20, 0x0ee28420, 0x4f0f5420, 0x6f000420, 0x4cdf0840,
            0x7d400020, 0x4e001c20, 0x4e101c20, 0x4e043c20, 0x0e083c20, 0x0e042c20, 0x4e082c20,
            0x0e080c20, 0x4e030c20, 0x0f07a420, 0x6f40a420,
        ] {
            assert!(super::decode(op).is_none());
        }
    }

    #[test]
    fn post_index_ld1r_commits_only_on_hit() {
        let ram = GuestMemory::allocate(SIZE);
        let mut vp = Vp::for_test(BASE, 0);
        vp.frame.fp_enabled = true;
        ram.write_at(2 * PAGE - 2, &[1, 2]).unwrap();
        vp.cache
            .fill(Board::default(), BASE + PAGE, BASE + PAGE, Access::Read);

        for (pc, word, len, increment, expected) in [
            (0, 0x4ddfc022u32, 1, 1, u128::from_le_bytes([2; 16])),
            (8, 0x0dc3c422, 2, 1 << 35, 0x0201_0201_0201_0201),
        ] {
            ram.write_plain(pc, &word).unwrap();
            ram.write_plain(pc + 4, &BRK).unwrap();

            let start = BASE + 2 * PAGE - len;
            vp.frame.x[1] = start;
            vp.frame.x[3] = 1 << 35;
            vp.frame.pc = BASE + pc;
            vp.frame.vectors[2] = u128::MAX;
            assert_eq!(run(&mut vp, &ram), BRK);
            assert_eq!(vp.frame.x[1], start + increment);
            assert_eq!(vp.frame.vectors[2], expected);

            vp.frame.pc = BASE + pc;
            vp.frame.x[1] = start + 1;
            vp.frame.vectors[2] = 42;
            assert_eq!(run(&mut vp, &ram), word);
            assert_eq!(vp.frame.x[1], start + 1);
            assert_eq!(vp.frame.vectors[2], 42);
        }
    }

    #[test]
    fn replicate_load_checks_one_element_and_clears_unused_bytes() {
        let ram = GuestMemory::allocate(SIZE);
        let mut vp = Vp::for_test(BASE, 0);
        vp.frame.fp_enabled = true;
        let bytes = [1u8, 2, 3, 4, 5, 6, 7, 8];
        ram.write_at(2 * PAGE - 8, &bytes).unwrap();
        vp.cache
            .fill(Board::default(), BASE + PAGE, BASE + PAGE, Access::Read);
        for i in 0..8u32 {
            let word = 0x0d40c040 | ((i & 3) << 10) | ((i >> 2) << 30);
            let len = 1usize << (i & 3);
            let pc = u64::from(i) * 8;
            ram.write_plain(pc, &word).unwrap();
            ram.write_plain(pc + 4, &BRK).unwrap();
            vp.frame.x[2] = BASE + 2 * PAGE - len as u64;
            vp.frame.pc = BASE + pc;
            vp.frame.vectors[0] = u128::MAX;
            assert_eq!(run(&mut vp, &ram), BRK);
            let mut expected = [0u8; 16];
            let width = if i < 4 { 8 } else { 16 };
            for lane in expected[..width].chunks_exact_mut(len) {
                lane.copy_from_slice(&bytes[8 - len..]);
            }
            assert_eq!(vp.frame.vectors[0].to_le_bytes(), expected);
            vp.frame.x[2] += 1;
            vp.frame.pc = BASE + pc;
            assert_eq!(run(&mut vp, &ram), word);
            assert_eq!(vp.frame.vectors[0].to_le_bytes(), expected);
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
    fn literal_loads_use_guest_pc_and_guard_the_entire_read() {
        let ram = GuestMemory::allocate(SIZE);
        let mut vp = Vp::for_test(BASE, 0);
        vp.frame.fp_enabled = true;
        ram.write_plain(PAGE - 8, &u128::MAX).unwrap();
        let base = BASE + PAGE;
        for (i, size) in [4, 8, 16].into_iter().enumerate() {
            let pc = PAGE + 16 + i as u64 * 8;
            let imm = ((PAGE - 8).wrapping_sub(pc) >> 2) as u32 & 0x7ffff;
            let w = 0x1c000000 | (i as u32) << 30 | imm << 5;
            ram.write_plain(pc, &w).unwrap();
            ram.write_plain(pc + 4, &BRK).unwrap();
            vp.frame.pc = BASE + pc;
            vp.frame.vectors[0] = 123;
            assert_eq!(run(&mut vp, &ram), w);
            assert_eq!(vp.frame.vectors[0], 123);
            vp.cache.fill(Board::default(), BASE, BASE, Access::Read);
            assert_eq!(run(&mut vp, &ram), if size == 16 { w } else { BRK });
            if size == 16 {
                assert_eq!(vp.frame.vectors[0], 123);
            } else {
                assert_eq!(vp.frame.vectors[0], (1u128 << (8 * size)) - 1);
            }
            vp.cache.flush();
        }
        vp.frame.pc = base + 64;
        ram.write_plain(PAGE + 64, &0x9c000080u32).unwrap();
        ram.write_plain(PAGE + 68, &BRK).unwrap();
        ram.write_plain(PAGE + 80, &u128::MAX).unwrap();
        vp.cache.fill(Board::default(), base, base, Access::Read);
        assert_eq!(run(&mut vp, &ram), BRK);
        assert_eq!(vp.frame.vectors[0], u128::MAX);
    }

    #[test]
    fn vector_runs_commit_only_the_prefix_before_a_guard() {
        let ram = GuestMemory::allocate(SIZE);
        let mut vp = Vp::for_test(BASE, 0);
        vp.frame.fp_enabled = true;
        let scalar = 0xf9400064; // LDR X4,[X3]
        let vector = 0x3dc000a0; // LDR Q0,[X5]
        for (i, w) in [0x6e221c20u32, scalar, 0x4ee28400, vector, 0x6e211c00, BRK]
            .into_iter()
            .enumerate()
        {
            ram.write_plain(i as u64 * 4, &w).unwrap();
        }
        let p = BASE + PAGE;
        let q = p + PAGE;
        vp.frame.x[3] = p;
        vp.frame.x[5] = q;
        vp.frame.vectors[1] = 3;
        vp.frame.vectors[2] = 6;
        ram.write_plain(PAGE, &42u64).unwrap();
        ram.write_plain(PAGE * 2, &0x80000000000000009u128).unwrap();
        assert_eq!(run(&mut vp, &ram), scalar);
        assert_eq!(
            (vp.frame.pc, vp.frame.remaining, vp.frame.vectors[0]),
            (BASE + 4, 46, 5)
        );
        vp.cache.fill(Board::default(), p, p, Access::Read);
        vp.frame.pc = BASE;
        assert_eq!(run(&mut vp, &ram), vector);
        assert_eq!(
            (vp.frame.pc, vp.frame.remaining, vp.frame.vectors[0]),
            (BASE + 12, 44, 11)
        );
        assert_eq!(vp.frame.x[4], 42);
        vp.cache.fill(Board::default(), q, q, Access::Read);
        vp.frame.pc = BASE;
        assert_eq!(run(&mut vp, &ram), BRK);
        assert_eq!(vp.frame.vectors[0], 0x8000000000000000a);
    }

    #[test]
    fn paired_rounds_keep_independent_entry_points_and_fault_state() {
        if !is_x86_feature_detected!("sha") {
            return;
        }
        let ram = GuestMemory::allocate(SIZE);
        let mut vp = Vp::for_test(BASE, 0);
        let mut reference = Vp::for_test(BASE, 0);
        vp.frame.fp_enabled = true;
        let copy = 0x4eb21e54u32;
        let first = 0x5e044272;
        let second = 0x5e045293;
        let load = 0x3dc00075;
        for (i, w) in [copy, first, load, second, BRK].into_iter().enumerate() {
            ram.write_plain(i as u64 * 4, &w).unwrap();
        }
        let initial = std::array::from_fn(|i| (i as u128 + 1) * 0x101003297afe3);
        vp.frame.vectors = initial;
        reference.frame.vectors = initial;
        vp.frame.x[3] = BASE + PAGE;
        reference.simd(copy).unwrap();
        reference.simd(first).unwrap();
        assert_eq!(run(&mut vp, &ram), load);
        assert_eq!(vp.frame.vectors, reference.frame.vectors);
        vp.cache
            .fill(Board::default(), BASE + PAGE, BASE + PAGE, Access::Read);
        vp.frame.pc = BASE;
        vp.frame.vectors = initial;
        reference.frame.vectors[21] = 0;
        reference.simd(second).unwrap();
        assert_eq!(run(&mut vp, &ram), BRK);
        assert_eq!(vp.frame.vectors, reference.frame.vectors);
        vp.frame.pc = BASE + 12;
        reference.simd(second).unwrap();
        assert_eq!(run(&mut vp, &ram), BRK);
        assert_eq!(vp.frame.vectors, reference.frame.vectors);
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
