//! Single software VP. The translator operates on the same contiguous
//! GuestMemory as OpenVMM. Device accesses exit to its AArch64 emulator.

use crate::decode::SP;
use crate::jit::{Exit, Frame, Program, QUANTUM};
use aarch64defs::smccc::SmcCall;
use aarch64emu::{AccessCpuState, Cpu, Emulator, InterceptState};
use anyhow::{Context, Result, bail, ensure};
use guestmem::GuestMemory;
use virt::io::CpuIo;
use virt::{VpHaltReason, VpIndex};

pub struct Processor<'a, T> {
    ram: &'a GuestMemory,
    io: &'a T,
    pub frame: Frame,
    q: [u128; 32],
    pub instructions: u64,
    pub slow_memory: u64,
    pub dispatches: u64,
}

impl<'a, T: CpuIo> Processor<'a, T> {
    pub fn new(ram: &'a GuestMemory, io: &'a T) -> Self {
        Self {
            ram,
            io,
            frame: Frame::default(),
            q: [0; 32],
            instructions: 0,
            slow_memory: 0,
            dispatches: 0,
        }
    }

    pub async fn run(&mut self, program: &Program, budget: u64) -> Result<VpHaltReason> {
        loop {
            let fuel = (budget - self.instructions).min(QUANTUM);
            self.dispatches += 1;
            let exit = program.run(&mut self.frame, self.ram, fuel)?;
            self.instructions += fuel - self.frame.remaining;

            match exit {
                Exit::Yield => {
                    ensure!(
                        fuel == QUANTUM && self.frame.remaining < fuel,
                        "instruction budget exhausted at {:#x}",
                        self.frame.pc
                    );
                }
                Exit::Memory => {
                    self.slow_memory += 1;
                    self.emulate_memory().await?;
                }
                Exit::Hypercall => {
                    let call = SmcCall((self.frame.x[0] as u32).into());
                    ensure!(call == SmcCall::SYSTEM_OFF, "unexpected PSCI call {call:?}");
                    return Ok(VpHaltReason::PowerOff);
                }
            }
        }
    }

    async fn emulate_memory(&mut self) -> Result<()> {
        let pc = self.frame.pc;
        let opcode: u32 = self.ram.read_plain(pc)?;
        let state = InterceptState {
            instruction_bytes: opcode.to_le_bytes(),
            instruction_byte_count: 4,
            ..Default::default()
        };

        Emulator::new(self, &state)
            .run()
            .await
            .map_err(|err| anyhow::anyhow!("{err:?}"))
            .with_context(|| format!("memory instruction {opcode:#010x} at {pc:#x}"))?;

        Ok(())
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
        if index == 31 {
            0
        } else {
            self.frame.x[index as usize]
        }
    }

    fn update_x(&mut self, index: u8, value: u64) {
        if index != 31 {
            self.frame.x[index as usize] = value;
        }
    }

    vector!(q, update_q, u128);
    vector!(d, update_d, u64);
    vector!(h, update_h, u32);
    vector!(s, update_s, u16);
    vector!(b, update_b, u8);

    fn sp(&mut self) -> u64 {
        self.frame.x[SP]
    }

    fn update_sp(&mut self, value: u64) {
        self.frame.x[SP] = value;
    }

    fn fp(&mut self) -> u64 {
        self.frame.x[29]
    }

    fn update_fp(&mut self, value: u64) {
        self.frame.x[29] = value;
    }

    fn lr(&mut self) -> u64 {
        self.frame.x[30]
    }

    fn update_lr(&mut self, value: u64) {
        self.frame.x[30] = value;
    }

    fn pc(&mut self) -> u64 {
        self.frame.pc
    }

    fn update_pc(&mut self, value: u64) {
        self.frame.pc = value;
    }

    fn cpsr(&mut self) -> aarch64defs::Cpsr64 {
        aarch64defs::Cpsr64::new().with_el(1)
    }
}
