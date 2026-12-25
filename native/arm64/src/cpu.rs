//! Single-VP, MMU-off execution. OpenVMM's AArch64 instruction emulator
//! implements load/store addressing, widths and register writeback. Its
//! physical accesses go to the same GuestMemory and CpuIo as the devices.

use crate::jit::{Block, Exit};
use aarch64defs::smccc::SmcCall;
use aarch64emu::{AccessCpuState, Cpu, Emulator, InterceptState};
use anyhow::{Context, Result, bail, ensure};
use guestmem::GuestMemory;
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use virt::io::CpuIo;
use virt::{VpHaltReason, VpIndex};

pub struct Processor<'a, T> {
    ram: &'a GuestMemory,
    io: &'a T,
    x: [u64; 31],
    q: [u128; 32],
    pc: u64,
    sp: u64,
    pub instructions: u64,
    pub blocks: usize,
}

impl<'a, T: CpuIo> Processor<'a, T> {
    pub fn new(ram: &'a GuestMemory, io: &'a T) -> Self {
        Self {
            ram,
            io,
            x: [0; 31],
            q: [0; 32],
            pc: 0,
            sp: 0,
            instructions: 0,
            blocks: 0,
        }
    }

    pub async fn run(&mut self, length: u64, budget: u64) -> Result<VpHaltReason> {
        let mut cache = BTreeMap::new();

        loop {
            let start = self.pc;
            let block = match cache.entry(start) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => {
                    let block = Block::translate(self.ram, start, length)?;
                    self.blocks += 1;
                    entry.insert(block)
                }
            };

            let passes = block.run(&mut self.x);
            self.instructions += u64::from(passes) * ((block.end - start) / 4 + 1);

            ensure!(
                self.instructions <= budget,
                "instruction budget exhausted at {start:#x}"
            );

            self.pc = block.end;
            match block.exit {
                Exit::Memory(opcode) => {
                    let state = InterceptState {
                        instruction_bytes: opcode.to_le_bytes(),
                        instruction_byte_count: 4,
                        ..Default::default()
                    };

                    Emulator::new(&mut *self, &state)
                        .run()
                        .await
                        .map_err(|err| anyhow::anyhow!("{err:?}"))
                        .with_context(|| {
                            format!("memory instruction {opcode:#010x} at {:#x}", block.end)
                        })?;
                }
                Exit::Jump(target) => self.pc = target,
                Exit::Compare {
                    reg,
                    nonzero,
                    target,
                } => {
                    self.pc = if (self.x[reg] != 0) == nonzero {
                        target
                    } else {
                        self.pc + 4
                    };
                }
                Exit::Hypercall => {
                    let call = SmcCall((self.x[0] as u32).into());
                    ensure!(call == SmcCall::SYSTEM_OFF, "unexpected PSCI call {call:?}");

                    return Ok(VpHaltReason::PowerOff);
                }
            }
        }
    }
}

impl<T: CpuIo> Cpu for Processor<'_, T> {
    type Error = anyhow::Error;

    async fn read_instruction(&mut self, address: u64, data: &mut [u8]) -> Result<()> {
        self.ram.read_at(address, data)?;
        Ok(())
    }

    async fn read_memory(&mut self, address: u64, data: &mut [u8]) -> Result<()> {
        if self.io.is_mmio(address) {
            self.io.read_mmio(VpIndex::BSP, address, data).await;
        } else {
            self.ram.read_at(address, data)?;
        }

        Ok(())
    }

    async fn write_memory(&mut self, address: u64, data: &[u8]) -> Result<()> {
        if self.io.is_mmio(address) {
            self.io.write_mmio(VpIndex::BSP, address, data).await;
        } else {
            ensure!(
                address >= crate::DATA,
                "write to immutable guest code at {address:#x}"
            );
            self.ram.write_at(address, data)?;
        }

        Ok(())
    }

    async fn read_physical_memory(
        &mut self,
        address: u64,
        data: &mut [u8],
        exec: bool,
    ) -> Result<()> {
        if exec {
            self.read_instruction(address, data).await
        } else {
            self.read_memory(address, data).await
        }
    }

    async fn write_physical_memory(&mut self, address: u64, data: &[u8]) -> Result<()> {
        self.write_memory(address, data).await
    }

    async fn compare_and_write_memory(
        &mut self,
        _: u64,
        _: &[u8],
        _: &[u8],
        _: &mut bool,
    ) -> Result<()> {
        bail!("atomic operations are unsupported")
    }
}

macro_rules! vector {
    ($get:ident, $set:ident, $width:ty) => {
        fn $get(&self, index: u8) -> $width {
            self.q[index as usize] as $width
        }

        fn $set(&mut self, index: u8, value: $width) {
            self.q[index as usize] = value as u128;
        }
    };
}

impl<T> AccessCpuState for Processor<'_, T> {
    fn commit(&mut self) {}

    fn x(&mut self, index: u8) -> u64 {
        self.x[index as usize]
    }

    fn update_x(&mut self, index: u8, value: u64) {
        self.x[index as usize] = value;
    }

    vector!(q, update_q, u128);
    vector!(d, update_d, u64);
    vector!(h, update_h, u32);
    vector!(s, update_s, u16);
    vector!(b, update_b, u8);

    fn sp(&mut self) -> u64 {
        self.sp
    }

    fn update_sp(&mut self, value: u64) {
        self.sp = value;
    }

    fn fp(&mut self) -> u64 {
        self.x[29]
    }

    fn update_fp(&mut self, value: u64) {
        self.x[29] = value;
    }

    fn lr(&mut self) -> u64 {
        self.x[30]
    }

    fn update_lr(&mut self, value: u64) {
        self.x[30] = value;
    }

    fn pc(&mut self) -> u64 {
        self.pc
    }

    fn update_pc(&mut self, value: u64) {
        self.pc = value;
    }

    fn cpsr(&mut self) -> aarch64defs::Cpsr64 {
        aarch64defs::Cpsr64::new().with_el(1)
    }
}
