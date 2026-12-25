//! Translate short A64 integer blocks. Only the built-in, read-only probe
//! is executable. Guest addresses and control transfers stay in the dispatcher.

use anyhow::{Result, bail, ensure};
use guestmem::GuestMemory;
use iced_x86::code_asm::{AsmRegister64 as Reg, *};
use memmap2::{Mmap, MmapMut};

pub enum Exit {
    Memory(u32),
    Jump(u64),
    Compare {
        reg: usize,
        nonzero: bool,
        target: u64,
    },
    Hypercall,
}

pub struct Block {
    code: Option<Mmap>,
    pub end: u64,
    pub exit: Exit,
}

const QUANTUM: i32 = 4096;

// The Win64 calling convention is explicit on both hosts. RCX points to the
// register file, EAX counts passes and RDX is scratch. Keep up to four guest
// registers in volatile host registers across a backwards branch.
const HOST: [Reg; 4] = [r8, r9, r10, r11];

fn signed(value: u32, bits: u32) -> i64 {
    ((value << (32 - bits)) as i32 >> (32 - bits)) as i64
}

impl Block {
    pub fn translate(ram: &GuestMemory, start: u64, limit: u64) -> Result<Self> {
        let mut pc = start;
        let mut regs = Vec::new();
        let mut reg = |index: u32| -> Result<Reg> {
            let index = index & 31;
            ensure!(index < 31, "SP/XZR arithmetic is unsupported");

            if let Some(slot) = regs.iter().position(|&guest| guest == index) {
                return Ok(HOST[slot]);
            }

            ensure!(regs.len() < HOST.len(), "too many live integer registers");
            regs.push(index);

            Ok(HOST[regs.len() - 1])
        };

        // Decode the entire block before creating executable memory.
        let mut body = Vec::new();

        let exit = loop {
            ensure!(
                pc.is_multiple_of(4) && pc.checked_add(4).is_some_and(|end| end <= limit),
                "invalid instruction fetch at {pc:#x}"
            );

            let op: u32 = ram.read_plain(pc)?;
            let rd = op & 31;
            let rn = op >> 5;
            let rm = op >> 16;

            let step = match op {
                0xd4000002 => break Exit::Hypercall,
                _ if op & 0xfc000000 == 0x14000000 => {
                    break Exit::Jump(pc.wrapping_add_signed(signed(op, 26) * 4));
                }
                _ if op & 0xfe000000 == 0xb4000000 && rd != 31 => {
                    break Exit::Compare {
                        reg: rd as usize,
                        nonzero: op & (1 << 24) != 0,
                        target: pc.wrapping_add_signed(signed(op >> 5, 19) * 4),
                    };
                }
                // Integer load/store with unsigned immediate or post-index.
                _ if op & 0x3f800000 == 0x39000000 || op & 0x3fa00c00 == 0x38000400 => {
                    break Exit::Memory(op);
                }
                _ if op & 0xff800000 == 0xd2800000 => {
                    let value = u64::from((op >> 5) & 0xffff) << (((op >> 21) & 3) * 16);
                    Alu::Move(reg(rd)?, value)
                }
                _ if op & 0x9f000000 == 0x10000000 => {
                    let offset = signed((op >> 5) << 2 | ((op >> 29) & 3), 21);
                    Alu::Move(reg(rd)?, pc.wrapping_add_signed(offset))
                }
                _ if op & 0xbf800000 == 0x91000000 => {
                    let shift = if op & (1 << 22) == 0 { 0 } else { 12 };
                    let imm = (((op >> 10) & 0xfff) << shift) as i32;
                    Alu::AddImm(
                        reg(rd)?,
                        reg(rn)?,
                        if op & (1 << 30) == 0 { imm } else { -imm },
                    )
                }
                _ if op & 0xffe0fc00 == 0x8b000000 => Alu::Add(reg(rd)?, reg(rn)?, reg(rm)?),
                _ if op & 0xffa00000 == 0xca000000 => {
                    let amount = (op >> 10) & 63;
                    Alu::Xor(reg(rd)?, reg(rn)?, reg(rm)?, amount, op & (1 << 22) != 0)
                }
                _ => bail!("unsupported A64 instruction {op:#010x} at {pc:#x}"),
            };

            body.push(step);
            pc += 4;
        };

        let code = if body.is_empty() {
            None
        } else {
            Some(emit(&regs, &body, &exit, start)?)
        };

        Ok(Self {
            code,
            end: pc,
            exit,
        })
    }

    pub fn run(&self, x: &mut [u64; 31]) -> u32 {
        let Some(code) = &self.code else {
            return 1;
        };

        // SAFETY: emit produces a leaf function using only volatile registers
        // and fixed, validated offsets into this exclusive register array.
        // No guest-supplied pointer or branch target is used as a host address.
        // The RX mapping outlives the call. Its writable alias was consumed.
        unsafe {
            let execute: extern "win64" fn(*mut u64) -> u32 = std::mem::transmute(code.as_ptr());
            execute(x.as_mut_ptr())
        }
    }
}

enum Alu {
    Move(Reg, u64),
    AddImm(Reg, Reg, i32),
    Add(Reg, Reg, Reg),
    Xor(Reg, Reg, Reg, u32, bool),
}

fn emit(regs: &[u32], body: &[Alu], exit: &Exit, start: u64) -> Result<Mmap> {
    let mut assembler = CodeAssembler::new(64)?;

    for (&index, host) in regs.iter().zip(HOST) {
        assembler.mov(host, qword_ptr(rcx + (index * 8) as i32))?;
    }

    assembler.xor(eax, eax)?;
    let mut entry = assembler.create_label();
    assembler.set_label(&mut entry)?;
    assembler.inc(eax)?;

    for instruction in body {
        match *instruction {
            Alu::Move(dst, value) => assembler.mov(dst, value)?,
            Alu::AddImm(dst, src, value) => assembler.lea(dst, ptr(src + value))?,
            Alu::Add(dst, left, right) => assembler.lea(dst, ptr(left + right))?,
            Alu::Xor(dst, left, right, amount, right_shift) => {
                assembler.mov(rdx, right)?;

                if right_shift {
                    assembler.shr(rdx, amount)?;
                } else {
                    assembler.shl(rdx, amount)?;
                }

                if dst != left {
                    assembler.mov(dst, left)?;
                }

                assembler.xor(dst, rdx)?;
            }
        }
    }

    // Link a local loop, but always return to the dispatcher within a quantum.
    if let Exit::Compare {
        reg,
        nonzero,
        target,
    } = *exit
        && target == start
        && let Some(slot) = regs.iter().position(|&guest| guest as usize == reg)
    {
        let mut done = assembler.create_label();
        assembler.cmp(eax, QUANTUM)?;
        assembler.jae(done)?;
        assembler.test(HOST[slot], HOST[slot])?;

        if nonzero {
            assembler.jne(entry)?;
        } else {
            assembler.je(entry)?;
        }

        assembler.set_label(&mut done)?;
    }

    for (&index, host) in regs.iter().zip(HOST) {
        assembler.mov(qword_ptr(rcx + (index * 8) as i32), host)?;
    }

    assembler.ret()?;
    let bytes = assembler.assemble(0)?;
    let mut page = MmapMut::map_anon(bytes.len())?;
    page.copy_from_slice(&bytes);
    let page = page.make_exec()?;

    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
        use windows_sys::Win32::System::Threading::GetCurrentProcess;

        // SAFETY: the live RX mapping belongs to the calling process.
        let flushed = unsafe { FlushInstructionCache(GetCurrentProcess(), page.as_ptr().cast(), page.len()) };
        if flushed == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }

    Ok(page)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shifted_immediates_and_register_aliases() {
        let ram = GuestMemory::allocate(4096);
        let instructions = [
            0x91400401u32, // add x1, x0, #1, lsl #12
            0xd1400822,    // sub x2, x1, #2, lsl #12
            0xca020422,    // eor x2, x1, x2, lsl #1
            0xd4000002,    // hvc #0
        ];

        for (index, instruction) in instructions.into_iter().enumerate() {
            ram.write_plain((index * 4) as u64, &instruction).unwrap();
        }

        let block = Block::translate(&ram, 0, 16).unwrap();
        let mut x = [0; 31];
        x[0] = 42;

        assert_eq!(block.run(&mut x), 1);
        assert_eq!(x[0], 42);
        assert_eq!(x[1], 42 + 4096);
        assert_eq!(x[2], x[1] ^ (42u64.wrapping_sub(4096) << 1));
    }
}
