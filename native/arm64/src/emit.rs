//! Register allocation and scalar x86-64 lowering. Linked blocks share a
//! register layout at entry and exit, even when they use local pins.

use crate::decode::{Alu, Instruction, Memory, Op, Operand, ZERO, zero};
use crate::jit::Frame;
use anyhow::Result;
use iced_x86::code_asm::{AsmRegister64 as Reg, *};
use std::mem::offset_of;

// Win64 nonvolatile registers, saved once on entry. RAX and R10 are scratch.
const HOST: [Reg; 8] = [rbx, rbp, rsi, rdi, r12, r13, r14, r15];

const N: i32 = offset_of!(Frame, nzcv) as i32;
const Z: i32 = N + 1;
const C: i32 = N + 2;
const V: i32 = N + 3;

#[derive(Clone, Copy)]
pub struct Allocation {
    slots: [Option<Reg>; 32],
}

fn slot(index: usize) -> AsmMemoryOperand {
    qword_ptr(rcx + (offset_of!(Frame, x) + 8 * index) as i32)
}

impl Allocation {
    // Every system block uses the same assignment across direct links.
    // The trampoline aligns its private call after saving all eight pins.
    pub fn system() -> Self {
        let mut slots = [None; 32];
        for (index, host) in [0, 1, 2, 8, 9, 10, 30, 31].into_iter().zip(HOST) {
            slots[index] = Some(host);
        }
        Self { slots }
    }

    fn register_uses(code: impl Iterator<Item = Instruction>) -> [usize; ZERO + 1] {
        let mut uses = [0; ZERO + 1];
        for inst in code {
            for index in inst.registers() {
                uses[index] += 1;
            }
        }
        uses
    }

    // Replacing a pin costs four moves (save/load on entry and exit).
    // Leave a margin for uses that don't eliminate a move.
    pub fn specialize(mut self, code: impl Iterator<Item = Instruction>) -> Self {
        let uses = Self::register_uses(code);
        loop {
            let cold = (0..self.slots.len())
                .filter(|&i| self.slots[i].is_some())
                .min_by_key(|&i| uses[i]);
            let hot = (0..self.slots.len())
                .filter(|&i| self.slots[i].is_none())
                .max_by_key(|&i| uses[i]);
            let (Some(cold), Some(hot)) = (cold, hot) else {
                break;
            };
            if uses[hot] <= uses[cold] + 6 {
                break;
            }
            self.slots.swap(cold, hot);
        }
        self
    }

    // Only the changed pins move. Store the old owners before loading
    // replacements so memory and registers agree even on an early exit.
    pub fn switch(&self, a: &mut CodeAssembler, to: &Self) -> Result<()> {
        if self.slots == to.slots {
            return Ok(());
        }
        for (i, &pin) in self.slots.iter().enumerate() {
            if let Some(reg) = pin
                && pin != to.slots[i]
            {
                a.mov(slot(i), reg)?;
            }
        }
        for (i, &pin) in to.slots.iter().enumerate() {
            if let Some(reg) = pin
                && pin != self.slots[i]
            {
                a.mov(reg, slot(i))?;
            }
        }
        Ok(())
    }

    pub fn new(code: &[Instruction]) -> Self {
        let uses = Self::register_uses(code.iter().copied());
        let mut priority: [usize; 32] = std::array::from_fn(|index| index);
        priority.sort_by_key(|&index| std::cmp::Reverse(uses[index]));
        let mut slots = [None; 32];

        for (index, host) in priority.into_iter().zip(HOST) {
            if uses[index] != 0 {
                slots[index] = Some(host);
            }
        }

        Self { slots }
    }

    pub fn enter(&self, a: &mut CodeAssembler) -> Result<()> {
        for (index, &host) in self.slots.iter().enumerate() {
            if let Some(reg) = host {
                a.push(reg)?;
                a.mov(reg, slot(index))?;
            }
        }
        Ok(())
    }

    pub fn leave(&self, a: &mut CodeAssembler) -> Result<()> {
        for (index, &host) in self.slots.iter().enumerate().rev() {
            if let Some(reg) = host {
                a.mov(slot(index), reg)?;
                a.pop(reg)?;
            }
        }
        Ok(())
    }

    pub fn read(&self, a: &mut CodeAssembler, dst: Reg, index: usize) -> Result<()> {
        if index == ZERO {
            a.mov(dst, 0u64)?;
        } else if let Some(host) = self.slots[index] {
            a.mov(dst, host)?;
        } else {
            a.mov(dst, slot(index))?;
        }
        Ok(())
    }

    pub fn write(&self, a: &mut CodeAssembler, index: usize, src: Reg) -> Result<()> {
        if index == ZERO {
            return Ok(());
        }

        if let Some(host) = self.slots[index] {
            a.mov(host, src)?;
        } else {
            a.mov(slot(index), src)?;
        }

        Ok(())
    }

    // Materialize the second operand in R10 without modifying the first.
    fn operand(&self, a: &mut CodeAssembler, rhs: Operand, wide: bool) -> Result<()> {
        match rhs {
            Operand::Immediate(value) => a.mov(r10, value)?,
            Operand::Extend {
                reg,
                bits,
                signed,
                amount,
            } => {
                self.read(a, r10, reg)?;
                match (bits, signed) {
                    (8, false) => a.movzx(r10d, r10b)?,
                    (8, true) => a.movsx(r10, r10b)?,
                    (16, false) => a.movzx(r10d, r10w)?,
                    (16, true) => a.movsx(r10, r10w)?,
                    (32, false) => a.mov(r10d, r10d)?,
                    (32, true) => a.movsxd(r10, r10d)?,
                    (64, _) => {}
                    _ => unreachable!(),
                }
                if amount != 0 {
                    a.shl(r10, amount)?;
                }
            }
            Operand::Shift {
                reg,
                kind,
                amount,
                invert,
            } => {
                self.read(a, r10, reg)?;
                if amount != 0 {
                    match (kind, wide) {
                        (0, _) => a.shl(r10, amount)?,
                        (1, true) => a.shr(r10, amount)?,
                        (1, false) => a.shr(r10d, amount)?,
                        (2, true) => a.sar(r10, amount)?,
                        (2, false) => a.sar(r10d, amount)?,
                        (_, true) => a.ror(r10, amount)?,
                        (_, false) => a.ror(r10d, amount)?,
                    }
                }
                if invert {
                    a.not(r10)?;
                }
            }
        }
        Ok(())
    }

    // CCMP / CCMN either produce arithmetic flags or load the NZCV literal.
    pub fn conditional_compare(&self, a: &mut CodeAssembler, word: u32) -> Result<()> {
        let mut literal = a.create_label();
        let mut done = a.create_label();
        condition(a, word >> 12 & 15)?;
        a.jz(literal)?;

        self.read(a, rax, zero((word >> 5 & 31) as usize))?;
        let rhs = word >> 16 & 31;
        if word & (1 << 11) != 0 {
            a.mov(r10d, rhs)?;
        } else {
            self.read(a, r10, zero(rhs as usize))?;
        }

        let subtract = word & (1 << 30) != 0;
        let wide = word >> 31 != 0;
        match (subtract, wide) {
            (true, true) => a.cmp(rax, r10)?,
            (true, false) => a.cmp(eax, r10d)?,
            (false, true) => a.add(rax, r10)?,
            (false, false) => a.add(eax, r10d)?,
        }
        save_flags(a, if subtract { Alu::Sub } else { Alu::Add })?;
        a.jmp(done)?;

        a.set_label(&mut literal)?;
        let flags = u32::from_le_bytes(std::array::from_fn(|i| (word >> (3 - i) & 1) as u8));
        a.mov(dword_ptr(rcx + N), flags)?;
        a.set_label(&mut done)?;
        Ok(())
    }

    fn binary_operands(
        &self,
        a: &mut CodeAssembler,
        inst: Instruction,
        rhs: Operand,
    ) -> Result<(Reg, Reg)> {
        let Instruction { rd, rn, wide, .. } = inst;
        let Some(dst) = self.slots.get(rd).copied().flatten().filter(|_| wide) else {
            self.read(a, rax, rn)?;
            self.operand(a, rhs, wide)?;
            return Ok((rax, r10));
        };

        // Save an aliased RHS before loading the left operand into the pinned destination.
        let pinned = match rhs {
            Operand::Shift {
                reg,
                amount: 0,
                invert: false,
                ..
            } if reg != rd || rd == rn => self.slots.get(reg).copied().flatten(),
            _ => None,
        };
        let src = if let Some(reg) = pinned {
            reg
        } else {
            self.operand(a, rhs, true)?;
            r10
        };
        if rd != rn {
            self.read(a, dst, rn)?;
        }
        Ok((dst, src))
    }

    pub fn scalar(&self, a: &mut CodeAssembler, inst: Instruction) -> Result<()> {
        let Instruction { rd, rn, wide, op } = inst;
        match op {
            Op::Constant(value) => a.mov(rax, value)?,
            Op::Keep { shift, value } => {
                self.read(a, rax, rd)?;
                a.mov(r10, !(0xffffu64 << shift))?;
                a.and(rax, r10)?;
                a.mov(r10, value)?;
                a.or(rax, r10)?;
            }
            Op::Binary(op, rhs, flags) => {
                let (dst, src) = self.binary_operands(a, inst, rhs)?;
                match (op, wide) {
                    (Alu::Add, true) => a.add(dst, src)?,
                    (Alu::Sub, true) => a.sub(dst, src)?,
                    (Alu::And, true) => a.and(dst, src)?,
                    (Alu::Or, true) => a.or(dst, src)?,
                    (Alu::Xor, true) => a.xor(dst, src)?,
                    (Alu::Add, false) => a.add(eax, r10d)?,
                    (Alu::Sub, false) => a.sub(eax, r10d)?,
                    (Alu::And, false) => a.and(eax, r10d)?,
                    (Alu::Or, false) => a.or(eax, r10d)?,
                    (Alu::Xor, false) => a.xor(eax, r10d)?,
                }

                if flags {
                    save_flags(a, op)?;
                }

                if dst == rax {
                    self.write(a, rd, rax)?;
                }
                return Ok(());
            }
            Op::Carry { rm, sub, flags } => {
                self.read(a, rax, rn)?;
                self.read(a, r10, rm)?;

                // ARM C is the inverse of x86 CF on subtraction.
                a.bt(dword_ptr(rcx + N), (C - N) as u32 * 8)?;
                if sub {
                    a.cmc()?;
                }

                match (sub, wide) {
                    (false, true) => a.adc(rax, r10)?,
                    (false, false) => a.adc(eax, r10d)?,
                    (true, true) => a.sbb(rax, r10)?,
                    (true, false) => a.sbb(eax, r10d)?,
                }

                if flags {
                    save_flags(a, if sub { Alu::Sub } else { Alu::Add })?;
                }

                return self.write(a, rd, rax);
            }
            Op::VariableShift { rm, kind } => {
                // x86 masks CL to the same 5 or 6 bits as AArch64. Save
                // the frame pointer until both operands have been consumed.
                self.read(a, rax, rn)?;
                self.read(a, r10, rm)?;
                // BMI2 variable shifts mask the count like A64 and keep
                // RCX available as the frame base throughout a decode loop.
                if kind != 3 && is_x86_feature_detected!("bmi2") {
                    // OpenVMM builds iced-x86 with no_vex. These fixed-register
                    // encodings use (E/R)AX for input and output and R10(D)
                    // for the count. VEX.W selects the operand width.
                    let prefix = match kind {
                        0 => 0x29, // SHLX
                        1 => 0x2b, // SHRX
                        2 => 0x2a, // SARX
                        _ => unreachable!(),
                    };
                    a.db(&[0xc4, 0xe2, prefix | (u8::from(wide) << 7), 0xf7, 0xc0])?;
                    return self.write(a, rd, rax);
                }
                a.xchg(rcx, r10)?;
                match (kind, wide) {
                    (0, true) => a.shl(rax, cl)?,
                    (0, false) => a.shl(eax, cl)?,
                    (1, true) => a.shr(rax, cl)?,
                    (1, false) => a.shr(eax, cl)?,
                    (2, true) => a.sar(rax, cl)?,
                    (2, false) => a.sar(eax, cl)?,
                    (3, true) => a.ror(rax, cl)?,
                    (3, false) => a.ror(eax, cl)?,
                    _ => unreachable!(),
                }
                a.mov(rcx, r10)?;
            }
            Op::MultiplyHigh { rm, signed } => {
                self.read(a, rax, rn)?;
                self.read(a, r10, rm)?;
                a.xchg(r10, rdx)?;
                if signed {
                    a.imul(rdx)?;
                } else {
                    a.mul(rdx)?;
                }
                a.mov(rax, rdx)?;
                a.mov(rdx, r10)?;
            }
            Op::Extract { rm, amount } => {
                if wide
                    && rn == rm
                    && let Some(dst) = self.slots.get(rd).copied().flatten()
                {
                    if rd != rn {
                        self.read(a, dst, rn)?;
                    }
                    if amount != 0 {
                        a.ror(dst, amount)?;
                    }
                    return Ok(());
                }
                self.read(a, rax, rm)?;
                if amount != 0 {
                    let rotate = rn == rm;
                    if !rotate {
                        self.read(a, r10, rn)?;
                    }

                    match (rotate, wide) {
                        (true, true) => a.ror(rax, amount)?,
                        (true, false) => a.ror(eax, amount)?,
                        (false, true) => a.shrd(rax, r10, amount)?,
                        (false, false) => a.shrd(eax, r10d, amount)?,
                    }
                }
            }
            Op::BitField {
                right,
                left,
                bits,
                signed,
                insert,
            } => {
                self.read(a, rax, rn)?;
                let shift = 64 - right - bits;
                if shift != 0 {
                    a.shl(rax, shift)?;
                }
                if bits < 64 {
                    if signed {
                        a.sar(rax, 64 - bits)?;
                    } else {
                        a.shr(rax, 64 - bits)?;
                    }
                }
                if left != 0 {
                    a.shl(rax, left)?;
                }

                if insert {
                    // BFM preserves bits outside the destination field.
                    let field = (u64::MAX >> (64 - bits)) << left;
                    a.movq(xmm0, rax)?;
                    self.read(a, rax, rd)?;
                    a.mov(r10, !field)?;
                    a.and(rax, r10)?;
                    a.movq(r10, xmm0)?;
                    a.or(rax, r10)?;
                }
            }
            Op::Multiply { rm, ra, sub } => {
                self.read(a, rax, rn)?;
                self.read(a, r10, rm)?;
                a.imul_2(rax, r10)?;
                if sub {
                    a.neg(rax)?;
                }
                if ra != ZERO {
                    self.read(a, r10, ra)?;
                    a.add(rax, r10)?;
                }
            }
            Op::Select {
                rm,
                cond,
                invert,
                increment,
            } => {
                self.read(a, r10, rm)?;
                if invert {
                    a.not(r10)?;
                }
                if increment {
                    a.inc(r10)?;
                }
                condition(a, cond)?;
                self.read(a, rax, rn)?; // MOV preserves the condition
                a.cmovz(rax, r10)?;
            }
            Op::Nop => return Ok(()),
            _ => unreachable!(),
        }
        if !wide {
            a.mov(eax, eax)?;
        }
        self.write(a, rd, rax)
    }

    // Flat, contiguous OpenVMM RAM. Validate the entire transfer before any
    // side effect, including both halves of a pair and base writeback.
    pub fn memory(
        &self,
        a: &mut CodeAssembler,
        inst: Instruction,
        mem: Memory,
        slow: CodeLabel,
    ) -> Result<()> {
        self.address(a, inst, mem)?;
        a.cmp(rax, (crate::RAM_SIZE - mem.bytes() as usize) as i32)?;
        a.ja(slow)?;

        if !mem.load {
            a.cmp(rax, crate::DATA as i32)?;
            a.jb(slow)?;
        }

        self.transfer(a, inst, mem)?;
        a.inc(r11)?;
        Ok(())
    }

    pub fn address(&self, a: &mut CodeAssembler, inst: Instruction, mem: Memory) -> Result<()> {
        self.read(a, rax, inst.rn)?;
        match mem.offset {
            Operand::Immediate(0) => {}
            Operand::Immediate(delta) => a.add(rax, delta as i32)?,
            Operand::Extend {
                reg,
                bits: 64,
                amount: amount @ 1..=3,
                ..
            } => {
                self.read(a, r10, reg)?;
                a.lea(rax, ptr(rax + r10 * (1i32 << amount)))?;
            }
            index => {
                self.operand(a, index, true)?;
                a.add(rax, r10)?;
            }
        }

        Ok(())
    }

    pub fn transfer(&self, a: &mut CodeAssembler, inst: Instruction, mem: Memory) -> Result<()> {
        for (index, reg) in [Some(inst.rd), mem.pair].into_iter().flatten().enumerate() {
            let ptr = rdx + rax + (index as i32 * mem.size as i32);

            if mem.load {
                match (mem.size, mem.signed) {
                    (1, true) if inst.wide => a.movsx(r10, byte_ptr(ptr))?,
                    (2, true) if inst.wide => a.movsx(r10, word_ptr(ptr))?,
                    (1, true) => a.movsx(r10d, byte_ptr(ptr))?,
                    (2, true) => a.movsx(r10d, word_ptr(ptr))?,
                    (4, true) => a.movsxd(r10, dword_ptr(ptr))?,
                    (1, false) => a.movzx(r10d, byte_ptr(ptr))?,
                    (2, false) => a.movzx(r10d, word_ptr(ptr))?,
                    (4, false) => a.mov(r10d, dword_ptr(ptr))?,
                    (8, false) => a.mov(r10, qword_ptr(ptr))?,
                    _ => unreachable!(),
                }
                self.write(a, reg, r10)?;
            } else {
                self.read(a, r10, reg)?;
                match mem.size {
                    1 => a.mov(byte_ptr(ptr), r10b)?,
                    2 => a.mov(word_ptr(ptr), r10w)?,
                    4 => a.mov(dword_ptr(ptr), r10d)?,
                    8 => a.mov(qword_ptr(ptr), r10)?,
                    _ => unreachable!(),
                }
            }
        }

        if mem.writeback != 0 {
            self.read(a, rax, inst.rn)?;
            a.add(rax, mem.writeback)?;
            self.write(a, inst.rn, rax)?;
        }

        Ok(())
    }
}

fn save_flags(a: &mut CodeAssembler, op: Alu) -> Result<()> {
    a.sets(byte_ptr(rcx + N))?;
    a.setz(byte_ptr(rcx + Z))?;

    // A64 C means no borrow after subtraction.
    if matches!(op, Alu::Sub) {
        a.setnc(byte_ptr(rcx + C))?;
    } else {
        a.setc(byte_ptr(rcx + C))?;
    }

    a.seto(byte_ptr(rcx + V))?;
    Ok(())
}

// Leave ZF clear exactly when the A64 condition holds. Keep guest NZCV
// separate from host flags clobbered by fuel and address checks.
pub fn condition(a: &mut CodeAssembler, cond: u32) -> Result<()> {
    match cond >> 1 {
        0 => a.mov(al, byte_ptr(rcx + Z))?,
        1 => a.mov(al, byte_ptr(rcx + C))?,
        2 => a.mov(al, byte_ptr(rcx + N))?,
        3 => a.mov(al, byte_ptr(rcx + V))?,
        4 => {
            a.mov(al, byte_ptr(rcx + Z))?;
            a.xor(al, 1u32)?;
            a.and(al, byte_ptr(rcx + C))?;
        }
        5 | 6 => {
            a.mov(al, byte_ptr(rcx + N))?;
            a.xor(al, byte_ptr(rcx + V))?;
            if cond >> 1 == 6 {
                a.or(al, byte_ptr(rcx + Z))?;
            }
            a.xor(al, 1u32)?;
        }
        _ => a.mov(al, 1u32)?,
    }
    if cond & 1 != 0 && cond != 15 {
        a.xor(al, 1u32)?;
    }
    a.test(al, al)?;
    Ok(())
}
