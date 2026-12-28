//! Bounded userspace diagnostics for verbose disk boots.

use super::{Access, DIT, EL_MASK, Frame, Mmu, PAGE, SSBS};
use guestmem::GuestMemory;
use std::collections::{BTreeMap, VecDeque};

const MAX_ROOTS: usize = 512;
const MAX_ENTRY_LINES: u64 = 512;
const MAX_DETAIL_LINES: usize = 128;
const MAX_PENDING: usize = 16;
const MAX_RECENT_CALLS: usize = 24;
const MAX_STACK_ENTRIES: u64 = 256;
const MAX_STARTUP_ENTRY_BYTES: usize = 256;
const SYS_EXIT: i32 = 1;
const SYS_EXECVE: i32 = 59;
const SYS_SOCKET: i32 = 97;
const SYS_CONNECT: i32 = 98;
const SYS_POSIX_SPAWN: i32 = 244;
const SYS_MAC_EXECVE: i32 = 380;
const SYS_CONNECT_NOCANCEL: i32 = 409;
const SYS_CONNECTX: i32 = 447;
const SYS_TERMINATE_WITH_PAYLOAD: i32 = 520;
const SYS_ABORT_WITH_PAYLOAD: i32 = 521;
const AF_INET: u32 = 2;
const AF_INET6: u32 = 30;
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
    "mobileactivationd",
    "activationd",
    "PurpleReverseProxy",
    "RecoveryOS",
    "RecoveryOSInstaller",
    "RecoveryOSUpdateBrain",
    "Disk Utility",
    "InstallAssistant",
    "osinstallersetupd",
    "installd",
    "softwareupdated",
    "bootpolicyd",
    "securityd",
    "trustd",
    "networkd",
    "mDNSResponder",
    "nsurlsessiond",
    "opendirectoryd",
    "runningboardd",
    "notifyd",
    "watchdogd",
    "kernelmanagerd",
    "diskmanagementd",
    "apfsd",
    "launchservicesd",
    "ReportCrash",
    "diagnosticd",
    "Finder",
];

#[derive(Clone, Copy, Default)]
struct AddressSpace {
    id: u64,
    startup_image: Option<&'static str>,
}

impl AddressSpace {
    fn startup_hint(self) -> &'static str {
        self.startup_image.unwrap_or("unknown")
    }
}

#[derive(Clone, Copy)]
struct Trap {
    space: AddressSpace,
    pc: u64,
    selector: i32,
}

impl Trap {
    fn log(self, kind: &str) {
        eprintln!(
            "VMApple | {kind} EL0 SVC80 space={} startup_hint={} PC={:#x} x16={} call={}",
            self.space.id,
            self.space.startup_hint(),
            self.pc,
            self.selector,
            trap_name(self.selector)
        );
    }
}

struct PendingReturn {
    trap: Trap,
    stack_pointer: u64,
    thread_pointer: u64,
}

#[derive(Default)]
pub(super) struct UserspaceTrace {
    roots: BTreeMap<u64, AddressSpace>,
    root_order: VecDeque<u64>,
    spaces_seen: u64,
    current_root: Option<u64>,
    current_space: AddressSpace,
    recent_calls: VecDeque<Trap>,
    pending: VecDeque<PendingReturn>,
    svc_calls: u64,
    dit_writes: u64,
    exits: u64,
    aborts: u64,
    inet_sockets: u64,
    connects: u64,
    lifecycle_lines: usize,
    network_lines: usize,
}

impl UserspaceTrace {
    // TTBR0 pages can be recycled. A space label is a correlation hint, not
    // a PID. Keep old IDs in history even after evicting their table pages.
    pub fn enter(&mut self, ram: &GuestMemory, mmu: &Mmu, frame: &Frame, instructions: u64) {
        let root = mmu.ttbr[0] & 0x0000_ffff_ffff_fffe;
        if self.current_root != Some(root) {
            self.current_root = Some(root);
            self.current_space = match self.roots.get(&root) {
                Some(&space) => space,
                None => self.new_space(root, ram, mmu, frame, instructions),
            };
        }

        if !self.pending.is_empty() {
            self.observe_return(frame);
        }
    }

    pub fn record_dit_write(&mut self, pc: u64, value: u64) {
        if self.dit_writes == 0 {
            eprintln!(
                "VMApple | first EL0 MSR DIT, #{value} space={} startup_hint={} PC={pc:#x}",
                self.current_space.id,
                self.current_space.startup_hint()
            );
        }

        self.dit_writes += 1;
    }

    pub fn record_svc(&mut self, frame: &Frame) {
        self.svc_calls += 1;
        if self.recent_calls.len() == MAX_RECENT_CALLS {
            self.recent_calls.pop_front();
        }

        let trap = Trap {
            space: self.current_space,
            pc: frame.pc,
            selector: frame.x[16] as i32,
        };
        self.recent_calls.push_back(trap);

        // These are requests. A connect may target a local socket. Do not
        // read socket addresses, paths, arguments or termination payloads.
        match trap.selector {
            SYS_EXIT => self.exits += 1,
            SYS_ABORT_WITH_PAYLOAD => self.aborts += 1,
            SYS_SOCKET if matches!(frame.x[0] as u32, AF_INET | AF_INET6) => self.inet_sockets += 1,
            SYS_CONNECT | SYS_CONNECT_NOCANCEL | SYS_CONNECTX => self.connects += 1,
            SYS_EXECVE | SYS_POSIX_SPAWN | SYS_MAC_EXECVE | SYS_TERMINATE_WITH_PAYLOAD => {}
            _ => return,
        }

        // Startup activity must not exhaust the network event budget.
        let network_call = matches!(trap.selector, SYS_SOCKET | SYS_CONNECT | SYS_CONNECT_NOCANCEL | SYS_CONNECTX);
        let lines = if network_call {
            &mut self.network_lines
        } else {
            &mut self.lifecycle_lines
        };
        if *lines >= MAX_DETAIL_LINES {
            return;
        }

        trap.log("request");
        *lines += 1;

        if network_call || trap.selector == SYS_POSIX_SPAWN {
            if self.pending.len() == MAX_PENDING {
                self.pending.pop_front();
            }

            self.pending.push_back(PendingReturn {
                trap,
                stack_pointer: frame.x[31],
                thread_pointer: frame.tpidrro_el0,
            });
        }
    }

    pub fn progress(&self, frame: &Frame) {
        if !self.roots.is_empty() {
            eprintln!(
                "VMApple | EL0 tracked_spaces={} seen={} last_space={} startup_hint={} SVC80={} DIT_imm_writes={} SB={} exit_requests={} abort_requests={} inet_socket_requests={} connect_requests={}",
                self.roots.len(),
                self.spaces_seen,
                self.current_space.id,
                self.current_space.startup_hint(),
                self.svc_calls,
                self.dit_writes,
                frame.user_sb_count,
                self.exits,
                self.aborts,
                self.inet_sockets,
                self.connects
            );
        }
    }

    pub fn finish(&self, frame: &Frame, pstate: u64) {
        self.progress(frame);
        if pstate & EL_MASK == 0 {
            eprintln!(
                "VMApple | EL0 stop space={} startup_hint={} PC={:#x} LR={:#x} SP={:#x} DIT={} SSBS={}",
                self.current_space.id,
                self.current_space.startup_hint(),
                frame.pc,
                frame.x[30],
                frame.x[31],
                pstate & DIT != 0,
                pstate & SSBS != 0
            );
        }

        for trap in &self.recent_calls {
            trap.log("recent");
        }
    }

    fn new_space(
        &mut self,
        root: u64,
        ram: &GuestMemory,
        mmu: &Mmu,
        frame: &Frame,
        instructions: u64,
    ) -> AddressSpace {
        if self.roots.len() == MAX_ROOTS
            && let Some(evicted_root) = self.root_order.pop_front()
        {
            self.roots.remove(&evicted_root);
        }

        self.spaces_seen += 1;
        let space = AddressSpace {
            id: self.spaces_seen,
            startup_image: startup_image_hint(ram, mmu, frame.x[31]),
        };
        self.roots.insert(root, space);
        self.root_order.push_back(root);

        if space.id <= MAX_ENTRY_LINES {
            eprintln!(
                "VMApple | EL0 entry space={} PC={:#x} startup_hint={} instructions={instructions}",
                space.id,
                frame.pc,
                space.startup_hint()
            );
        } else if space.id == MAX_ENTRY_LINES + 1 {
            eprintln!("VMApple | EL0 entry log limit reached, tracking continues");
        }

        space
    }

    // Pair only direct returns to the instruction after the SVC. XNU arm64
    // reports BSD errors with carry set and errno in x0.
    fn observe_return(&mut self, frame: &Frame) -> Option<i32> {
        let pending_index = self.pending.iter().rposition(|pending| {
            pending.trap.space.id == self.current_space.id
                && pending.trap.pc.wrapping_add(4) == frame.pc
                && pending.stack_pointer == frame.x[31]
                && pending.thread_pointer == frame.tpidrro_el0
        })?;
        let trap = self.pending.remove(pending_index)?.trap;
        let errno = if frame.nzcv[2] == 0 {
            0
        } else {
            let value = i32::try_from(frame.x[0]).ok()?;
            if !(1..=255).contains(&value) {
                return None;
            }

            value
        };

        eprintln!(
            "VMApple | EL0 return hint space={} startup_hint={} call={} errno={errno}",
            self.current_space.id,
            self.current_space.startup_hint(),
            trap_name(trap.selector)
        );
        Some(errno)
    }
}

// Direct Darwin arm64 selectors from XNU syscalls.master and syscall_sw.c.
fn trap_name(selector: i32) -> &'static str {
    match selector {
        -47 => "mach_msg2_trap",
        -31 => "mach_msg_trap",
        -18 => "mach_port_deallocate",
        -10 => "mach_vm_allocate",
        0 => "indirect",
        SYS_EXIT => "exit",
        3 => "read",
        4 => "write",
        5 => "open",
        6 => "close",
        20 => "getpid",
        24 => "getuid",
        47 => "getgid",
        SYS_EXECVE => "execve",
        75 => "madvise",
        SYS_SOCKET => "socket",
        SYS_CONNECT => "connect",
        197 => "mmap",
        SYS_POSIX_SPAWN => "posix_spawn",
        339 => "fstat64",
        368 => "workq_kernreturn",
        SYS_MAC_EXECVE => "__mac_execve",
        SYS_CONNECT_NOCANCEL => "connect_nocancel",
        SYS_CONNECTX => "connectx",
        463 => "openat",
        SYS_TERMINATE_WITH_PAYLOAD => "terminate_with_payload",
        SYS_ABORT_WITH_PAYLOAD => "abort_with_payload",
        _ => "unknown",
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
        let first = trace.recent_calls[0];
        assert_eq!((first.space.id, first.pc, first.selector), (1, 2, -31));
        let last_pc = trace.recent_calls.back().unwrap().pc;
        assert_eq!(last_pc, MAX_RECENT_CALLS as u64 + 1);

        for index in 2..=MAX_ROOTS {
            mmu.ttbr[0] = BASE + index as u64 * PAGE;
            trace.enter(&ram, &mmu, &frame, 0);
        }
        assert_eq!(trace.roots.len(), MAX_ROOTS);
        assert_eq!(trace.root_order.len(), MAX_ROOTS);
        assert_eq!(trace.current_space.id, MAX_ROOTS as u64 + 1);
        assert_eq!(trace.recent_calls[0].space.id, 1);

        mmu.ttbr[0] = BASE;
        trace.enter(&ram, &mmu, &frame, 0);
        assert_eq!(trace.current_space.id, MAX_ROOTS as u64 + 2);
    }

    #[test]
    fn pairs_bsd_returns_only_in_matching_context() {
        let mut trace = UserspaceTrace::default();
        let mut frame = Frame::default();
        trace.current_space.id = 7;
        frame.x[16] = SYS_CONNECT as u64;
        frame.pc = BASE;
        trace.record_svc(&frame);
        assert_eq!(trace.connects, 1);
        assert_eq!(trace.observe_return(&frame), None);

        frame.pc += 4;
        trace.current_space.id = 8;
        assert_eq!(trace.observe_return(&frame), None);

        trace.current_space.id = 7;
        frame.tpidrro_el0 = 8;
        assert_eq!(trace.observe_return(&frame), None);

        frame.tpidrro_el0 = 0;
        frame.x[31] = 16;
        assert_eq!(trace.observe_return(&frame), None);

        frame.x[31] = 0;
        frame.nzcv[2] = 1;
        frame.x[0] = 51;
        assert_eq!(trace.observe_return(&frame), Some(51));
        assert_eq!(trace.observe_return(&frame), None);

        frame.x[16] = SYS_SOCKET as u64;
        for domain in [1, AF_INET, AF_INET6] {
            frame.x[0] = u64::from(domain);
            trace.record_svc(&frame);
        }

        assert_eq!(trace.inet_sockets, 2);
        frame.pc += 4;
        frame.nzcv[2] = 0;
        assert_eq!(trace.observe_return(&frame), Some(0));

        frame.x[16] = SYS_CONNECT as u64;
        trace.record_svc(&frame);
        frame.pc += 4;
        frame.nzcv[2] = 1;
        frame.x[0] = u64::MAX;
        assert_eq!(trace.observe_return(&frame), None);
    }

    #[test]
    fn bounds_pending_and_continues_counting_after_detail_limit() {
        let mut trace = UserspaceTrace::default();
        let mut frame = Frame::default();
        frame.x[16] = SYS_CONNECT_NOCANCEL as u64;
        for _ in 0..MAX_DETAIL_LINES + 10 {
            trace.record_svc(&frame);
        }

        assert_eq!(trace.pending.len(), MAX_PENDING);
        assert_eq!(trace.connects, MAX_DETAIL_LINES as u64 + 10);
        assert_eq!(trace.network_lines, MAX_DETAIL_LINES);

        for selector in [SYS_EXIT, SYS_TERMINATE_WITH_PAYLOAD, SYS_ABORT_WITH_PAYLOAD] {
            frame.x[16] = selector as u64;
            trace.record_svc(&frame);
        }

        assert_eq!(trace.lifecycle_lines, 3);
        assert_eq!((trace.exits, trace.aborts), (1, 1));
    }
}
