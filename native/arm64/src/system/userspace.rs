//! Bounded userspace diagnostics for verbose disk boots.

use super::{Access, DIT, EL_MASK, Frame, Mmu, PAGE, SSBS};
use guestmem::GuestMemory;
use std::collections::VecDeque;

const MAX_ROOTS: usize = 64;
const MAX_RECENT_CALLS: usize = 12;
const MAX_STACK_ENTRIES: u64 = 256;
const MAX_STARTUP_ENTRY_BYTES: usize = 256;
const KNOWN_IMAGES: &[&str] = &[
    "launchd",
    "dyld",
    "xpcproxy",
    "logd",
    "diskarbitrationd",
    "configd",
    "WindowServer",
    "loginwindow",
    "Setup Assistant",
    "Recovery Assistant",
    "macOS Utilities",
    "OSInstaller",
    "restored_external",
    "recoveryosd",
];

#[derive(Default)]
pub(super) struct UserspaceTrace {
    roots: Vec<u64>,
    current_space: usize,
    recent_calls: VecDeque<(usize, u64, i32)>,
    svc_calls: u64,
    dit_writes: u64,
    reported_root_limit: bool,
}

impl UserspaceTrace {
    // TTBR0 table pages can be recycled. These labels correlate observations
    // within this run only. Zero denotes an untracked root after the limit.
    pub fn enter(&mut self, ram: &GuestMemory, mmu: &Mmu, frame: &Frame, instructions: u64) {
        let root = mmu.ttbr[0] & 0x0000_ffff_ffff_fffe;
        if self.current_space != 0 && self.roots[self.current_space - 1] == root {
            return;
        }

        if let Some(index) = self.roots.iter().position(|&address| address == root) {
            self.current_space = index + 1;
            return;
        }

        if self.roots.len() == MAX_ROOTS {
            if !self.reported_root_limit {
                self.reported_root_limit = true;
                eprintln!("VMApple | EL0 root tracking full, space=0 for untracked roots");
            }

            self.current_space = 0;
            return;
        }

        self.roots.push(root);
        self.current_space = self.roots.len();
        let image = startup_image_hint(ram, mmu, frame.x[31]).unwrap_or("unknown");
        eprintln!(
            "VMApple | EL0 entry space={} PC={:#x} startup_hint={image} instructions={instructions}",
            self.current_space, frame.pc
        );
    }

    pub fn record_dit_write(&mut self, pc: u64, value: u64) {
        if self.dit_writes == 0 {
            eprintln!(
                "VMApple | first EL0 MSR DIT, #{value} space={} PC={pc:#x}",
                self.current_space
            );
        }

        self.dit_writes += 1;
    }

    pub fn record_svc(&mut self, frame: &Frame) {
        self.svc_calls += 1;
        if self.recent_calls.len() == MAX_RECENT_CALLS {
            self.recent_calls.pop_front();
        }

        let selector = frame.x[16] as i32; // Darwin uses a signed trap selector.
        self.recent_calls
            .push_back((self.current_space, frame.pc, selector));
    }

    pub fn progress(&self) {
        if !self.roots.is_empty() {
            eprintln!(
                "VMApple | EL0 tracked_spaces={} last_space={} SVC80={} DIT_imm_writes={}",
                self.roots.len(),
                self.current_space,
                self.svc_calls,
                self.dit_writes
            );
        }
    }

    pub fn finish(&self, frame: &Frame, pstate: u64) {
        self.progress();
        if pstate & EL_MASK == 0 {
            eprintln!(
                "VMApple | EL0 stop space={} PC={:#x} LR={:#x} SP={:#x} DIT={} SSBS={}",
                self.current_space,
                frame.pc,
                frame.x[30],
                frame.x[31],
                pstate & DIT != 0,
                pstate & SSBS != 0
            );
        }

        for &(space, pc, selector) in &self.recent_calls {
            eprintln!("VMApple | recent EL0 SVC80 space={space} PC={pc:#x} x16={selector}");
        }
    }
}

// XNU's dynamic executable stack starts with the Mach header pointer, argc,
// argv[], envp[], then apple[]. Look for executable_path in apple[0].
fn startup_image_hint(ram: &GuestMemory, live: &Mmu, sp: u64) -> Option<&'static str> {
    // Use independent translation bookkeeping so a diagnostic walk cannot
    // populate the running VP's wide mapping filter. Never invoke MMIO.
    let mmu = Mmu {
        board: live.board,
        ttbr: live.ttbr,
        tcr: live.tcr,
        sctlr: live.sctlr,
        ..Default::default()
    };

    let slot = |index: u64| {
        let mut bytes = [0; 8];
        read_ram(ram, &mmu, sp.checked_add(index * 8)?, &mut bytes)?;
        Some(u64::from_le_bytes(bytes))
    };

    let argc = slot(1)?;
    if argc > MAX_STACK_ENTRIES || slot(2 + argc)? != 0 {
        return None;
    }

    let first_env = 3 + argc;
    for index in first_env..=first_env + MAX_STACK_ENTRIES {
        if slot(index)? != 0 {
            continue;
        }

        let mut bytes = [0; MAX_STARTUP_ENTRY_BYTES];
        let address = slot(index + 1)?;
        let first_chunk = bytes.len().min((PAGE - address % PAGE) as usize);
        read_ram(ram, &mmu, address, &mut bytes[..first_chunk])?;
        if !bytes[..first_chunk].contains(&0) && first_chunk < bytes.len() {
            let next_address = address + first_chunk as u64;
            read_ram(ram, &mmu, next_address, &mut bytes[first_chunk..])?;
        }

        let end = bytes.iter().position(|&byte| byte == 0)?;
        let path = bytes[..end].strip_prefix(b"executable_path=/")?;
        let name = path.rsplit(|&byte| byte == b'/').next()?;
        // Only allowlisted names can reach the log.
        let image = KNOWN_IMAGES.iter().find(|known| known.as_bytes() == name);
        return image.copied();
    }

    None
}

fn read_ram(ram: &GuestMemory, mmu: &Mmu, mut address: u64, mut output: &mut [u8]) -> Option<()> {
    while !output.is_empty() {
        if address >> 48 != 0 {
            return None;
        }

        let len = output.len().min((PAGE - address % PAGE) as usize);
        let physical = mmu.walk(ram, address, true, Access::Read).ok()?;
        let offset = mmu.board.ram(physical, len)?;
        ram.read_at(offset, &mut output[..len]).ok()?;
        address += len as u64;
        output = &mut output[len..];
    }

    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::BASE;

    #[test]
    fn bounded_stack_hint_crosses_pages_and_redacts_unknown_names() {
        let ram = GuestMemory::allocate(4 * PAGE as usize);
        let mmu = Mmu::default();
        let start = 2 * PAGE - 12;
        for (index, value) in [BASE, 1, BASE + 128, 0, BASE + 256, 0, BASE + start]
            .into_iter()
            .enumerate()
        {
            ram.write_plain(index as u64 * 8, &value).unwrap();
        }

        ram.write_at(start, b"executable_path=/sbin/launchd\0")
            .unwrap();
        assert_eq!(startup_image_hint(&ram, &mmu, BASE), Some("launchd"));

        ram.write_at(start, b"executable_path=/home/private\0")
            .unwrap();
        assert_eq!(startup_image_hint(&ram, &mmu, BASE), None);

        ram.write_plain(8, &u64::MAX).unwrap();
        assert_eq!(startup_image_hint(&ram, &mmu, BASE), None);
        assert_eq!(startup_image_hint(&ram, &mmu, u64::MAX), None);
    }

    #[test]
    fn tracks_roots_without_asids_and_retains_last_traps_in_order() {
        let mut trace = UserspaceTrace::default();
        let mut mmu = Mmu::default();
        let mut frame = Frame::default();
        let ram = GuestMemory::allocate(PAGE as usize);
        for root in [BASE, BASE + PAGE, BASE | (3 << 48)] {
            mmu.ttbr[0] = root;
            trace.enter(&ram, &mmu, &frame, 0);
        }
        assert_eq!(trace.roots.len(), 2);

        frame.x[16] = (-31i64) as u64;
        for pc in 0..MAX_RECENT_CALLS as u64 + 2 {
            frame.pc = pc;
            trace.record_svc(&frame);
        }
        assert_eq!(trace.recent_calls.len(), MAX_RECENT_CALLS);
        assert_eq!(trace.recent_calls[0], (1, 2, -31));
        let last_pc = trace.recent_calls.back().unwrap().1;
        assert_eq!(last_pc, MAX_RECENT_CALLS as u64 + 1);

        for index in 2..=MAX_ROOTS {
            mmu.ttbr[0] = BASE + index as u64 * PAGE;
            trace.enter(&ram, &mmu, &frame, 0);
        }
        assert_eq!(trace.roots.len(), MAX_ROOTS);
        assert!(trace.reported_root_limit);
        assert_eq!(trace.current_space, 0);

        mmu.ttbr[0] = BASE;
        trace.enter(&ram, &mmu, &frame, 0);
        assert_eq!(trace.current_space, 1);
    }
}
