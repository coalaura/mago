//! Translate each immutable image once. Direct edges stay inside a single RX
//! allocation. Indirect edges can only reach validated block entries.

use crate::decode::{Alu, Instruction, Op, Test, decode};
use crate::emit::{Allocation, condition};
use anyhow::{Result, bail, ensure};
use guestmem::GuestMemory;
use iced_x86::{BlockEncoderOptions, code_asm::*};
use memmap2::{Mmap, MmapMut};
use std::mem::offset_of;

#[repr(C)]
#[derive(Default)]
pub struct Frame {
    pub x: [u64; 32], // slot 31 holds SP
    pub nzcv: [u8; 4],
    pub instruction: u32, // original word on a system-mode assist
    pub pc: u64,
    pub remaining: u64,
    pub fast_memory: u64,
    pub vectors: [u128; 32],
    pub fp_enabled: bool,
    pub zva_enabled: bool,
    pub user: bool,
    pub tpidr_el1: u64,
    pub tpidr_el0: u64,
    pub tpidrro_el0: u64,
    // Single-VP local monitor, in physical addresses. Size zero is clear.
    pub exclusive_pa: u64,
    pub exclusive_size: usize,
    pub ram_base: u64,
    // Maximum remaining budget on a taken internal branch during a probe.
    pub side_exit_remaining: u64,
    // Executed EL0 SB instructions, including those in linked blocks.
    pub user_sb_count: u64,
}

pub const QUANTUM: u64 = 32_768;

// Exit tags returned in EAX. Never transmute a generated value to an enum.
const YIELD: u32 = 0;
const MEMORY: u32 = 1;
const HYPERCALL: u32 = 2;
const BREAKPOINT: u32 = 3;
const INVALID: u32 = 4;

pub enum Exit {
    Yield,
    Memory,
    Hypercall,
}

pub struct Program {
    code: Mmap,
    entries: Vec<usize>,
    pub blocks: usize,
}

const PC: i32 = offset_of!(Frame, pc) as i32;
const FUEL: i32 = offset_of!(Frame, remaining) as i32;
const FAST: i32 = offset_of!(Frame, fast_memory) as i32;

fn instruction_index(target: u64, count: usize) -> Result<usize> {
    ensure!(
        target.is_multiple_of(4) && target / 4 < count as u64,
        "invalid instruction fetch at {target:#x}"
    );
    Ok((target / 4) as usize)
}

fn decode_image(image: &[u8]) -> Result<Vec<Instruction>> {
    let (words, trailing) = image.as_chunks::<4>();
    ensure!(
        !words.is_empty() && trailing.is_empty() && image.len() <= crate::RODATA as usize,
        "invalid guest text length"
    );

    let mut code = Vec::with_capacity(words.len());

    for (index, &bytes) in words.iter().enumerate() {
        let pc = (index * 4) as u64;
        code.push(decode(u32::from_le_bytes(bytes), pc)?);
    }

    Ok(code)
}

// A block ends at a control transfer or a potential device access. This
// makes resumption after OpenVMM emulates an instruction exact, without
// replaying any preceding guest side effects.
fn leaders(code: &[Instruction]) -> Result<Vec<usize>> {
    let mut starts = Vec::with_capacity(code.len() + 1);
    starts.extend([0, code.len()]);

    for (index, inst) in code.iter().enumerate() {
        if let Op::Branch { target, .. } = inst.op {
            starts.push(instruction_index(target, code.len())?);
        }

        if matches!(
            inst.op,
            Op::Branch { .. } | Op::Indirect { .. } | Op::Memory(_) | Op::Hypercall | Op::Break
        ) {
            starts.push(index + 1);
        }
    }

    starts.sort_unstable();
    starts.dedup();
    Ok(starts)
}

fn link(a: &mut CodeAssembler, regs: &Allocation, pc: u64) -> Result<()> {
    a.mov(r10, pc + 4)?;
    regs.write(a, 30, r10)
}

pub(crate) fn branch(
    a: &mut CodeAssembler,
    regs: &Allocation,
    inst: Instruction,
    test: Test,
    flags: Option<Alu>,
    to: CodeLabel,
) -> Result<()> {
    match test {
        Test::Always => a.jmp(to)?,
        // An adjacent flag-setting ALU op leaves host flags intact. Reuse
        // them for common loop and comparison branches in the same block.
        Test::Condition(cond) => match (flags, cond) {
            (Some(_), 0) => a.je(to)?,
            (Some(_), 1) => a.jne(to)?,
            (Some(Alu::Sub), 2) => a.jae(to)?,
            (Some(Alu::Sub), 3) => a.jb(to)?,
            (Some(Alu::Add | Alu::And), 2) => a.jb(to)?,
            (Some(Alu::Add | Alu::And), 3) => a.jae(to)?,
            (Some(_), 4) => a.js(to)?,
            (Some(_), 5) => a.jns(to)?,
            (Some(_), 6) => a.jo(to)?,
            (Some(_), 7) => a.jno(to)?,
            (Some(Alu::Sub), 8) => a.ja(to)?,
            (Some(Alu::Sub), 9) => a.jbe(to)?,
            (Some(_), 10) => a.jge(to)?,
            (Some(_), 11) => a.jl(to)?,
            (Some(_), 12) => a.jg(to)?,
            (Some(_), 13) => a.jle(to)?,
            _ => {
                condition(a, cond)?;
                a.jnz(to)?;
            }
        },
        Test::Compare(nonzero) => {
            regs.read(a, rax, inst.rn)?;
            if inst.wide {
                a.test(rax, rax)?;
            } else {
                a.test(eax, eax)?;
            }
            if nonzero {
                a.jnz(to)?;
            } else {
                a.jz(to)?;
            }
        }
        Test::Bit(bit, nonzero) => {
            regs.read(a, rax, inst.rn)?;
            a.bt(rax, bit)?;
            if nonzero {
                a.jc(to)?;
            } else {
                a.jnc(to)?;
            }
        }
    }
    Ok(())
}

impl Program {
    pub fn translate(image: &[u8]) -> Result<Self> {
        let code = decode_image(image)?;
        let regs = Allocation::new(&code);
        let starts = leaders(&code)?;
        let blocks = starts.len() - 1;
        let mut a = CodeAssembler::new(64)?;
        let mut labels: Vec<_> = (0..code.len()).map(|_| a.create_label()).collect();
        let mut leave = a.create_label();
        let mut invalid = a.create_label();
        // Each block has a yield exit and at most one memory exit.
        let mut exits = Vec::with_capacity(2 * blocks);

        // Win64 ABI on both hosts. RCX = frame, RDX = RAM, R8 = fuel,
        // R9 = read-only dispatch table, R11 = inline access count.
        regs.enter(&mut a)?;
        a.mov(r11, qword_ptr(rcx + FAST))?;
        a.mov(rax, qword_ptr(rcx + PC))?;
        a.jmp(qword_ptr(r9 + rax * 2))?;

        for pair in starts.windows(2) {
            let (start, end) = (pair[0], pair[1]);
            let cost = (end - start) as i32;
            a.set_label(&mut labels[start])?;
            let suspend = a.create_label();

            // Charge before entering a block. Refund on the cold path if
            // this block would exceed the quantum or instruction budget.
            a.sub(r8, cost)?;
            a.js(suspend)?;
            exits.push((suspend, start, YIELD, cost));

            for index in start..end {
                let inst = code[index];
                let pc = (4 * index) as u64;

                match inst.op {
                    Op::Branch {
                        target,
                        test,
                        link: call,
                    } => {
                        if call {
                            link(&mut a, &regs, pc)?;
                        }

                        let flags = match code[start..index].last().map(|prev| prev.op) {
                            Some(Op::Binary(op, _, true)) => Some(op),
                            _ => None,
                        };
                        let destination = labels[target as usize / 4];
                        branch(&mut a, &regs, inst, test, flags, destination)?;
                    }
                    Op::Indirect { link: call } => {
                        regs.read(&mut a, rax, inst.rn)?;
                        if call {
                            link(&mut a, &regs, pc)?;
                        }
                        a.test(eax, 3u32)?;
                        a.jnz(invalid)?;
                        a.cmp(rax, image.len() as i32)?;
                        a.jae(invalid)?;
                        // Four bytes per guest instruction, eight per table entry.
                        a.jmp(qword_ptr(r9 + rax * 2))?;
                    }
                    Op::Memory(mem) => {
                        let slow = a.create_label();
                        regs.memory(&mut a, inst, mem, slow)?;
                        exits.push((slow, index, MEMORY, 0));
                    }
                    Op::Hypercall | Op::Break => {
                        a.mov(qword_ptr(rcx + PC), pc as i32)?;
                        let reason = if matches!(inst.op, Op::Hypercall) {
                            HYPERCALL
                        } else {
                            BREAKPOINT
                        };
                        a.mov(eax, reason)?;
                        a.jmp(leave)?;
                    }
                    _ => regs.scalar(&mut a, inst)?,
                }
            }
        }

        a.mov(eax, image.len() as u32)?;
        a.set_label(&mut invalid)?;
        a.mov(qword_ptr(rcx + PC), rax)?;
        a.mov(eax, INVALID)?;
        a.jmp(leave)?;

        for (mut label, index, reason, refund) in exits {
            a.set_label(&mut label)?;

            if refund != 0 {
                a.add(r8, refund)?;
            }

            a.mov(qword_ptr(rcx + PC), (4 * index) as i32)?;
            a.mov(eax, reason)?;
            a.jmp(leave)?;
        }

        a.set_label(&mut leave)?;
        a.mov(qword_ptr(rcx + FUEL), r8)?;
        a.mov(qword_ptr(rcx + FAST), r11)?;
        regs.leave(&mut a)?;
        a.ret()?;

        let result = a.assemble_options(0, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS)?;
        let page = executable(&result.inner.code_buffer)?;
        let entry = |label: &CodeLabel| -> Result<usize> {
            let offset = result.label_ip(label)? as usize;
            ensure!(offset < page.len(), "invalid JIT entry");
            Ok(page.as_ptr() as usize + offset)
        };
        let mut entries = vec![entry(&invalid)?; code.len()];

        for &start in &starts[..blocks] {
            entries[start] = entry(&labels[start])?;
        }

        Ok(Self {
            code: page,
            entries,
            blocks,
        })
    }

    pub fn run(&self, frame: &mut Frame, ram: &GuestMemory, fuel: u64) -> Result<Exit> {
        instruction_index(frame.pc, self.entries.len())?;
        ensure!(fuel <= QUANTUM, "excessive JIT quantum");
        let Some((base, crate::RAM_SIZE)) = ram.full_mapping() else {
            bail!("expected contiguous probe RAM");
        };

        // SAFETY: the generated function preserves Win64 nonvolatile registers.
        // Each transfer is checked against the fixed mapping above. The only
        // indirect jumps index our private table with an aligned, bounded PC.
        // No guest code can modify the frame, RX allocation or table directly.
        let reason = unsafe {
            let execute: extern "win64" fn(*mut Frame, *mut u8, u64, *const usize) -> u32 =
                std::mem::transmute(self.code.as_ptr());
            execute(frame, base, fuel, self.entries.as_ptr())
        };
        Ok(match reason {
            YIELD => Exit::Yield,
            MEMORY => Exit::Memory,
            HYPERCALL => Exit::Hypercall,
            BREAKPOINT => bail!("guest breakpoint at {:#x}", frame.pc),
            _ => bail!("invalid instruction fetch at {:#x}", frame.pc),
        })
    }
}

pub(crate) fn executable(bytes: &[u8]) -> Result<Mmap> {
    let mut page = MmapMut::map_anon(bytes.len())?;
    page.copy_from_slice(bytes);
    let page = page.make_exec()?;

    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
        use windows_sys::Win32::System::Threading::GetCurrentProcess;

        // SAFETY: the live RX mapping belongs to the calling process.
        let flushed =
            unsafe { FlushInstructionCache(GetCurrentProcess(), page.as_ptr().cast(), page.len()) };
        if flushed == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }

    Ok(page)
}
