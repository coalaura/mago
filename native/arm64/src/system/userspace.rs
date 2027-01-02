//! Bounded userspace diagnostics for verbose disk boots.

mod images;
mod schedule;
mod session;
mod startup;

use super::{Access, DIT, EL_MASK, Frame, Mmu, PAGE, SSBS};
use guestmem::GuestMemory;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_ROOTS: usize = 512;
const MAX_ENTRY_LINES: u64 = 512;
const MAX_DETAIL_LINES: usize = 128;
const MAX_PENDING: usize = 16;
const MAX_RECENT_CALLS: usize = 24;
const MAX_STACK_ENTRIES: u64 = 256;
const MAX_STARTUP_ENTRY_BYTES: usize = 256;
const SYS_KILL: i32 = 37;
const SYS_PTHREAD_KILL: i32 = 328;
const SYS_OS_FAULT_WITH_PAYLOAD: i32 = 529;
const SYS_EXIT: i32 = 1;
const SYS_WAIT4: i32 = 7;
const SYS_WAIT4_NOCANCEL: i32 = 400;
const SYS_GETSOCKOPT: i32 = 118;
const SYS_REBOOT: i32 = 55;
const SOL_SOCKET: u32 = 0xffff;
const SO_ERROR: u32 = 0x1007;
const SYS_GETPID: i32 = 20;
const SYS_EXECVE: i32 = 59;
const SYS_SOCKET: i32 = 97;
const SYS_CONNECT: i32 = 98;
const SYS_POSIX_SPAWN: i32 = 244;
const SYS_MAC_EXECVE: i32 = 380;
const SYS_CONNECT_NOCANCEL: i32 = 409;
const SYS_CONNECTX: i32 = 447;
const SYS_TERMINATE_WITH_PAYLOAD: i32 = 520;
const SYS_ABORT_WITH_PAYLOAD: i32 = 521;
const AF_UNIX: u32 = 1;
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
    "RecoveryOSLauncher",
    "Recovery Assistant Service",
    "OSInstallerSetup",
    "OSInstallersetupd",
    "Install macOS",
    "Installer",
    "startosinstall",
    "bputil",
    "bless",
    "Dock",
    "loginwindow_helper",
    "timed",
    "macOS Utilities",
    "OSInstaller",
    "restored_external",
    "recoveryosd",
    "recoveryos_lockout_service",
    "recoveryos_agent",
    "mobileactivationd",
    "activationfired",
    "MobileActivation",
    "Activate Mac",
    "Mac Activation",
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
    "secd",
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
    "Recovery",
    "RecoveryUIService",
    "macOS Recovery",
    "ActivationUI",
    "bootpolicyhelper",
    "networkserviceproxy",
    "nesessionmanager",
    "symptomsd",
    "airportd",
    "diskmanagementstartup",
    "cfprefsd",
    "powerd",
    "usbd",
    "containermanagerd",
    "syslogd",
    "securityagent",
    "SystemUIServer",
    "coreservicesd",
    "CoreServicesUIAgent",
    "lsd",
    "distnoted",
    "RecoveryOSAssistant",
    "RecoveryAssistant",
    "RecoveryOSUI",
    "MacOSXInstaller",
    "macOS Installer",
    "OSInstallerLoginSession",
    "OSInstallerProgress",
    "RecoveryOSAssistantService",
    "RecoveryOSInstallerService",
    "Recovery Assistant.app",
    "OSInstallerAssistant",
    "InstallAssistant_plain",
    "Installer Progress",
    "Recovery Utilities",
    "Utilities",
    "Language Chooser",
    "LanguageChooser",
    "Mac OS X Utilities",
    "RecoveryOSLoginSession",
    "RecoveryOSUIAgent",
    "MacBuddy",
    "loginwindowUI",
    "SecurityAgent",
    "WindowManager",
    "displaypolicyd",
    "coreauthd",
    "launchctl",
    "rapportd",
    "launchservicesd_xpc",
    "security_agent",
    "LaunchServices",
    "launchservicesd_helper",
    "logd_helper",
    "osanalyticshelper",
    "powerexperienced",
    "diskmanagementd_helper",
    "syspolicyd",
    "personalizationd",
    "mobileassetd",
    "systemstats",
    "networksetup",
    "ipconfig",
    "netbiosd",
    "neagent",
    "socketfilterfw",
    "networkquality",
    "diskutil",
    "mount",
    "mount_apfs",
    "apfs.util",
    "fsck_apfs",
    "fsck_hfs",
    "automountd",
    "diskarbitrationd_helper",
    "storagekitd",
    "installd_helper",
    "tccd",
    "sandboxd",
    "CoreServicesShell",
    "launchd_sim",
    "lsregister",
    "fileproviderd",
    "usermanagerd",
    "authd",
    "accountsd",
    "system_installd",
    "lsd_helper",
    "osinstallerd",
    "OSInstallHelper",
    "asr",
    "cryptexd",
    "UserEventAgent",
    "locationd",
    "notifyutil",
    "sysctl",
    "ioreg",
    "sh",
    "bash",
    "zsh",
    "plutil",
    "defaults",
    "scutil",
    "ifconfig",
    "nvram",
    "csrutil",
    "recoverytool",
    "BootPolicy",
    "bootability",
    "OSPersonalization",
    "XProtectService",
    "CFNetworkAgent",
    "containermanagerd_system",
    "CoreLocationAgent",
    "launchd_helper",
    "apfs_boot_util",
    "kextd",
    "fseventsd",
    "analyticsd",
    "security",
    "systemkeychain",
    "security-checksystem",
    "logger",
    "smd",
    "taskgated",
    "amfid",
    "coreduetd",
    "revisiond",
    "sysdiagnosed",
    "log",
    "thermalmonitord",
    "systemsoundserverd",
    "coreaudiod",
    "WindowServerHelper",
    "diskimagesiod",
    "diskimages-helper",
    "backupd",
    "hdiutil",
    "fontd",
    "fontworker",
];

#[derive(Clone, Copy, Default)]
struct AddressSpace {
    id: u64,
    pid: Option<u32>,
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
    detail: Detail,
}

impl Trap {
    fn log(self, kind: &str) {
        eprintln!(
            "VMApple | {kind} EL0 SVC80 space={} startup_hint={} PC={:#x} x16={} call={} pid_hint={}{}",
            self.space.id,
            self.space.startup_hint(),
            self.pc,
            self.selector,
            trap_name(self.selector),
            self.space.pid.unwrap_or(0),
            self.detail
        );
    }
}

// Output pointers are ephemeral, retained only until a paired return.
// Never include guest addresses or buffers in the diagnostic details.
enum ReturnValue {
    None,
    Wait(u64),
    SocketError(u64, u64),
}
struct PendingReturn {
    output: ReturnValue,
    trap: Trap,
    stack_pointer: u64,
    thread_pointer: u64,
    logged: bool,
}

#[derive(Clone, Copy)]
enum Detail {
    None,
    Exit(u8),
    Image(&'static str),
    Socket(u8, u8),
    Connect(u8, u16),
}

impl std::fmt::Display for Detail {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let family_name = |family| match u32::from(family) {
            AF_UNIX => "unix",
            AF_INET => "ipv4",
            AF_INET6 => "ipv6",
            _ => "unknown",
        };

        match *self {
            Self::None => Ok(()),
            Self::Exit(status) => write!(formatter, " status={status}"),
            Self::Image(name) => write!(formatter, " target_hint={name}"),
            Self::Socket(family, kind) => {
                write!(formatter, " family={} type={kind}", family_name(family))
            }
            Self::Connect(family, port) => {
                write!(formatter, " family={} port={port}", family_name(family))
            }
        }
    }
}

#[derive(Default)]
pub(super) struct UserspaceTrace {
    startup: startup::Startup,
    session: session::Session,
    pub(super) schedule: schedule::Scheduler,
    roots: BTreeMap<u64, AddressSpace>,
    root_order: VecDeque<u64>,
    spaces_seen: u64,
    milestones: BTreeSet<&'static str>,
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
    window_pids: BTreeSet<u32>,
    window_reaped: u64,
    window_requests: [u64; 4],
    window_sigabrt: u64,
    window_stderr: u64,
    window_frames: u64,
    window_images: u64,
    window_reasons: u64,
    cache_resolved: u64,
    window_repeat: u64,
    last_crash: Vec<u64>,
    provision_calls: [u64; 4],
    window_signaled: u64,
    socket_errors: [u64; 5],
    reboots: u64,
    window_exec: u64,
    window_exec_error: u64,
    window_exec_errno: u32,
    window_proxies: u64,
    window_starts: u64,
    window_exits: u64,
    window_aborts: u64,
    priority_lines: usize,
    lifecycle_lines: usize,
    socket_lines: usize,
    connect_lines: usize,
    exit_lines: usize,
    pid_lines: usize,
    inet_connects: u64,
    local_connects: u64,
    connect_ok: u64,
    connect_errors: u64,
    spawns: u64,
    nonzero_exits: u64,
}

impl UserspaceTrace {
    // TTBR0 pages can be recycled. A space label is a correlation hint, not
    // a PID. Keep old IDs in history even after evicting their table pages.
    pub fn enter(&mut self, ram: &GuestMemory, mmu: &Mmu, frame: &Frame, instructions: u64) {
        self.startup.clock(instructions);
        self.session.clock(instructions);
        let root = mmu.ttbr[0] & 0x0000_ffff_ffff_fffe;
        let switched = self.current_root != Some(root);
        let cached = switched && self.roots.contains_key(&root);
        if switched {
            self.current_root = Some(root);
            self.current_space = match self.roots.get(&root) {
                Some(&space) => space,
                None => self.new_space(root, ram, mmu, frame, instructions),
            };
        }

        // A successful SETEXEC can reuse the proxy's page-table root.
        // Require an exact executable_path match on a new stack before
        // retiring its old label, pending calls and thread correlation.
        if self.startup.replacing(self.current_space, frame, ram, mmu)
            || cached
                && self
                    .session
                    .different_image(self.current_space, frame, ram, mmu)
        {
            self.session.retire(self.current_space, "image_changed");
            self.startup.retire(self.current_space);
            let id = self.current_space.id;
            self.pending.retain(|p| p.trap.space.id != id);
            self.root_order.retain(|&r| r != root);
            self.roots.remove(&root);
            self.current_space = self.new_space(root, ram, mmu, frame, instructions);
        }
        self.session.returned(self.current_space, frame, ram, mmu);
        if let Some((child, seq)) = self.startup.returned(self.current_space, frame, ram, mmu) {
            self.session.parent(self.current_space, child, seq);
        }
        if !self.pending.is_empty() {
            self.observe_return(frame, ram, mmu);
        }
        self.session.resume_irq(self.current_space, frame);
        self.schedule.resume(self.current_space, instructions);
    }

    pub(super) fn kernel_switch(&mut self, token: u64) {
        self.schedule.switched_kernel();
        self.session.switched_kernel(token);
    }

    pub(super) fn user_irq(&mut self, frame: &Frame) {
        self.session.record_irq(self.current_space, frame);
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

    fn window_event(&mut self, f: &Frame, ram: &GuestMemory, live: &Mmu, selector: i32) {
        let own = self.current_space.startup_hint() == "WindowServer";
        let targeted = matches!(selector, SYS_KILL | SYS_TERMINATE_WITH_PAYLOAD);
        let target = if targeted {
            f.x[0] as u32
        } else {
            self.current_space.pid.unwrap_or(0)
        };
        if (targeted && !self.window_pids.contains(&target)) || (!targeted && !own) {
            return;
        }
        let mmu = diagnostic_mmu(live);
        let (kind, signal, namespace, code, reason) = match selector {
            121 | 412 if f.x[0] == 2 && self.window_stderr < 32 => {
                for i in 0..f.x[2].min(8) {
                    let mut vec = [0; 16];
                    let Some(addr) = f.x[1].checked_add(i * 16) else {
                        break;
                    };
                    if read_ram(ram, &mmu, addr, &mut vec).is_none() {
                        break;
                    }
                    let ptr = u64::from_le_bytes(vec[..8].try_into().unwrap());
                    let len = u64::from_le_bytes(vec[8..].try_into().unwrap());
                    if let Some(tag) = window_category(ram, &mmu, ptr, len) {
                        self.window_stderr += 1;
                        eprintln!("VMApple | WindowServer writev pid_hint={target} category={tag}");
                        break;
                    }
                }
                return;
            }
            4 | 397 => {
                // Only classify a small stderr prefix. Never copy guest text into logs.
                if f.x[0] == 2 && self.window_stderr < 32 {
                    if let Some(tag) = window_category(ram, &mmu, f.x[1], f.x[2]) {
                        self.window_stderr += 1;
                        eprintln!("VMApple | WindowServer stderr pid_hint={target} category={tag}");
                    }
                }
                return;
            }
            SYS_KILL | SYS_PTHREAD_KILL if (1..=31).contains(&f.x[1]) => {
                (if selector == SYS_KILL { 1 } else { 0 }, f.x[1], 0, 0, 0)
            }
            SYS_TERMINATE_WITH_PAYLOAD => (2, 0, f.x[1] as u32, f.x[2], f.x[5]),
            SYS_ABORT_WITH_PAYLOAD | SYS_OS_FAULT_WITH_PAYLOAD => {
                (3, 0, f.x[0] as u32, f.x[1], f.x[4])
            }
            _ => return,
        };
        self.window_requests[kind] += 1;
        if self.window_requests.iter().sum::<u64>() > 64 {
            return;
        }
        let tag = window_category(ram, &mmu, reason, 160).unwrap_or("unknown");
        let sender = self.current_space.startup_hint();
        let pcs = window_stack(f, ram, &mmu);
        if own && signal == 6 && !pcs.is_empty() {
            // The main binary slides independently. Keep the first shared
            // library callers in the signature, excluding executable PCs.
            let shared: Vec<_> = pcs
                .iter()
                .copied()
                .filter(|pc| (0x180000000..0x300000000).contains(pc))
                .take(10)
                .collect();
            self.window_repeat += u64::from(shared.len() >= 3 && shared == self.last_crash);
            self.last_crash = shared;
        }
        if own && signal == 6 && self.window_requests.iter().sum::<u64>() <= 3 {
            let mut index_cache = None;
            for (index, &pc) in pcs.iter().enumerate() {
                self.window_frames += 1;
                // An LR names the instruction *after* the call.
                let direct = images::resolve(ram, &mmu, pc - 4);
                let from_cache = direct.is_none();
                if let Some(image) = direct.or_else(|| {
                    index_cache
                        .get_or_insert_with(|| images::CacheIndex::read(ram, &mmu))
                        .find(ram, &mmu, pc - 4)
                }) {
                    self.cache_resolved += u64::from(from_cache);
                    self.window_images += 1;
                    self.window_reasons += u64::from(image.reason.is_some());
                    eprintln!(
                        "VMApple | WindowServer frame pid_hint={target} index={index} image={} uuid={:032x} base={:#x} call_offset={:#x} via_cache={from_cache} function_offset={:?} reason={}",
                        image.name,
                        image.uuid,
                        image.base,
                        pc - 4 - image.base,
                        image.function,
                        image.reason.unwrap_or("unknown")
                    );
                }
            }
        }
        eprintln!(
            "VMApple | WindowServer request pid_hint={target} sender={sender} syscall={selector} signal={signal} namespace={namespace} code={code:#x} category={tag} pc={:#x} return_pc_hints={pcs:x?}",
            f.pc
        );
    }

    fn retire_window(&mut self, pid: u32) {
        self.window_pids.remove(&pid);
        self.roots.retain(|_, s| s.pid != Some(pid));
        self.root_order.retain(|r| self.roots.contains_key(r));
        self.pending.retain(|p| p.trap.space.pid != Some(pid));
        if self.current_space.pid == Some(pid) {
            self.current_root = None;
        }
    }

    pub fn record_svc(&mut self, frame: &Frame, ram: &GuestMemory, live: &Mmu) {
        self.svc_calls += 1;
        self.schedule.svc(self.current_space, frame.x[16] as i32);
        if self.recent_calls.len() == MAX_RECENT_CALLS {
            self.recent_calls.pop_front();
        }

        let selector = frame.x[16] as i32;
        self.session
            .call(self.current_space, frame, ram, live, selector);
        self.startup.svc(self.current_space, selector, frame);
        if matches!(
            selector,
            SYS_KILL
                | SYS_PTHREAD_KILL
                | SYS_TERMINATE_WITH_PAYLOAD
                | SYS_ABORT_WITH_PAYLOAD
                | SYS_OS_FAULT_WITH_PAYLOAD
                | 4
                | 397
                | 121
                | 412
        ) {
            self.window_event(frame, ram, live, selector);
        }
        let mut trap = Trap {
            space: self.current_space,
            pc: frame.pc,
            selector,
            detail: Detail::None,
        };
        // Avoid page walks for ordinary system calls. Use independent MMU
        // bookkeeping and only print approved basenames, families and ports.
        let output = match selector {
            SYS_WAIT4 | SYS_WAIT4_NOCANCEL if !self.window_pids.is_empty() => {
                ReturnValue::Wait(frame.x[1])
            }
            SYS_GETSOCKOPT if frame.x[1] as u32 == SOL_SOCKET && frame.x[2] as u32 == SO_ERROR => {
                ReturnValue::SocketError(frame.x[3], frame.x[4])
            }
            _ => ReturnValue::None,
        };
        let silent = !matches!(output, ReturnValue::None);
        let lines = match selector {
            SYS_REBOOT => {
                self.reboots += 1;
                &mut self.priority_lines
            }
            _ if silent => &mut self.lifecycle_lines,
            SYS_GETPID => &mut self.pid_lines,
            SYS_EXIT => {
                self.exits += 1;
                let status = frame.x[0] as u8;
                self.nonzero_exits += u64::from(status != 0);
                trap.detail = Detail::Exit(status);
                // XNU may reuse a translation root for a completely different task.
                if let Some(root) = self.current_root.take() {
                    self.roots.remove(&root);
                    self.root_order.retain(|&entry| entry != root);
                }

                self.pending
                    .retain(|pending| pending.trap.space.id != trap.space.id);
                &mut self.exit_lines
            }
            SYS_ABORT_WITH_PAYLOAD => {
                self.aborts += 1;
                &mut self.lifecycle_lines
            }
            SYS_TERMINATE_WITH_PAYLOAD => &mut self.lifecycle_lines,
            SYS_SOCKET if matches!(frame.x[0] as u32, AF_INET | AF_INET6) => {
                self.inet_sockets += 1;
                trap.detail = Detail::Socket(frame.x[0] as u8, frame.x[1] as u8);
                &mut self.socket_lines
            }
            SYS_CONNECT | SYS_CONNECT_NOCANCEL | SYS_CONNECTX => {
                self.connects += 1;
                let (family, port) =
                    destination(ram, &diagnostic_mmu(live), frame, selector).unwrap_or_default();
                if matches!(u32::from(family), AF_INET | AF_INET6) {
                    self.inet_connects += 1;
                }
                if u32::from(family) == AF_UNIX {
                    self.local_connects += 1;
                }

                trap.detail = Detail::Connect(family, port);
                &mut self.connect_lines
            }
            SYS_EXECVE | SYS_MAC_EXECVE | SYS_POSIX_SPAWN => {
                let spawn = selector == SYS_POSIX_SPAWN;
                self.spawns += u64::from(spawn);
                let path = frame.x[usize::from(spawn)];
                let hint = target_hint(ram, &diagnostic_mmu(live), path).unwrap_or("unknown");
                self.startup
                    .launch(self.current_space, selector, hint, frame, ram, live);
                self.session.request(
                    self.current_space,
                    frame,
                    ram,
                    live,
                    hint,
                    path,
                    self.startup.sequence(),
                );
                if hint == "WindowServer" {
                    self.window_exec += 1;
                }
                trap.detail = Detail::Image(hint);
                &mut self.lifecycle_lines
            }
            _ => {
                self.recent_calls.push_back(trap);
                return;
            }
        };

        self.recent_calls.push_back(trap);
        let image = trap.space.startup_hint();
        if image == "WindowServer" {
            self.window_exits += u64::from(selector == SYS_EXIT);
            self.window_aborts += u64::from(selector == SYS_ABORT_WITH_PAYLOAD);
        }
        // Keep a separate bounded budget for late launches when the
        // general getpid/exit budgets have already been spent.
        let window_exec = matches!(trap.detail, Detail::Image("WindowServer"));
        let priority = window_exec
            || matches!(
                selector,
                SYS_GETPID | SYS_EXIT | SYS_ABORT_WITH_PAYLOAD | SYS_TERMINATE_WITH_PAYLOAD
            ) && matches!(
                image,
                "WindowServer"
                    | "bootpolicyd"
                    | "bootpolicyhelper"
                    | "mobileactivationd"
                    | "activationd"
                    | "activationfired"
                    | "ActivationUI"
                    | "Activate Mac"
                    | "Mac Activation"
                    | "MobileActivation"
            );
        let lines = if priority {
            &mut self.priority_lines
        } else {
            lines
        };
        let logged = !silent && *lines < MAX_DETAIL_LINES;
        if logged {
            *lines += 1;
            if selector != SYS_GETPID {
                trap.log("request");
            }
        }

        // Keep matching connection outcomes beyond the detail limit.
        if silent
            || window_exec
            || matches!(
                selector,
                SYS_CONNECT | SYS_CONNECT_NOCANCEL | SYS_CONNECTX | SYS_GETPID
            )
            || logged && matches!(selector, SYS_SOCKET | SYS_POSIX_SPAWN)
        {
            if self.pending.len() == MAX_PENDING {
                self.pending.pop_front();
            }
            self.pending.push_back(PendingReturn {
                output,
                trap,
                stack_pointer: frame.x[31],
                thread_pointer: frame.tpidrro_el0,
                logged,
            });
        }
    }

    pub fn progress(&self, frame: &Frame) {
        if !self.roots.is_empty() {
            self.startup.milestones();
            self.session.report(false);
            eprintln!(
                "VMApple | EL0 tracked_spaces={} seen={} last_space={} startup_hint={} SVC80={} DIT_imm_writes={} SB={} exit_requests={} abort_requests={} inet_socket_requests={} connect_requests={} inet_connects={} unix_connects={} connect_ok={} connect_errors={} spawn_requests={} nonzero_exit_requests={}",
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
                self.connects,
                self.inet_connects,
                self.local_connects,
                self.connect_ok,
                self.connect_errors,
                self.spawns,
                self.nonzero_exits
            );
        }
    }

    pub fn finish(&self, frame: &Frame, pstate: u64) {
        self.progress(frame);
        self.startup.finish();
        self.startup.milestones();
        self.session.report(true);
        eprintln!(
            "VMApple | provisioning calls activation443={} errors={} policy443={} errors={}",
            self.provision_calls[0],
            self.provision_calls[1],
            self.provision_calls[2],
            self.provision_calls[3]
        );
        eprintln!(
            "VMApple | WindowServer startup proxy={} exec={} exec_errors={} last_errno={} entries={} reaped={} abrt={}",
            self.window_proxies,
            self.window_exec,
            self.window_exec_error,
            self.window_exec_errno,
            self.window_starts,
            self.window_reaped,
            self.window_sigabrt
        );
        eprintln!(
            "VMApple | WindowServer diagnosis cache_frames={} repeated_stacks={} unresolved={}",
            self.cache_resolved,
            self.window_repeat,
            self.window_frames.saturating_sub(self.window_images)
        );
        eprintln!(
            "VMApple | WindowServer trace frames={} resolved={} reasons={} stderr={}",
            self.window_frames, self.window_images, self.window_reasons, self.window_stderr
        );
        eprintln!(
            "VMApple | WindowServer events pthread_kill={} kill={} terminate={} payload={} reaped_abrt={}",
            self.window_requests[0],
            self.window_requests[1],
            self.window_requests[2],
            self.window_requests[3],
            self.window_sigabrt
        );
        eprintln!(
            "VMApple | WindowServer spaces={} exit_requests={} abort_requests={}",
            self.window_starts, self.window_exits, self.window_aborts
        );
        let [ok, timeout, refused, reset, other] = self.socket_errors;
        eprintln!(
            "VMApple | guest SO_ERROR clear={ok} timeout={timeout} refused={refused} reset={reset} other={other} (all sockets)"
        );
        eprintln!(
            "VMApple | guest lifecycle window_reaped={} window_signaled={} reboot_requests={}",
            self.window_reaped, self.window_signaled, self.reboots
        );
        eprintln!("VMApple | boot process hints {:?}", self.milestones);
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
            if let Some(old) = self.roots.remove(&evicted_root) {
                self.session.retire(old, "evicted");
                self.startup.retire(old);
                self.pending.retain(|p| p.trap.space.id != old.id);
            }
        }

        self.spaces_seen += 1;
        let space = AddressSpace {
            id: self.spaces_seen,
            pid: None,
            startup_image: startup_image_hint(ram, mmu, frame.x[31])
                .or_else(|| self.session.agent_hint(ram, mmu, frame.x[31])),
        };
        self.session.entry(space, frame, ram, mmu);
        self.startup.entry(space);
        if space.startup_hint() == "xpcproxy" && window_proxy(ram, mmu, frame.x[31]) {
            self.window_proxies += 1;
            if self.window_proxies.is_power_of_two() {
                eprintln!(
                    "VMApple | WindowServer proxy space={} instructions={instructions}",
                    space.id
                );
            }
        }
        if space.startup_hint() == "WindowServer" {
            self.window_starts += 1;
            if self.window_starts <= 16 || self.window_starts.is_power_of_two() {
                eprintln!(
                    "VMApple | WindowServer launch_hint={} space={} instructions={instructions}",
                    self.window_starts, space.id
                );
            }
        }
        if let Some(name) = space.startup_image
            && matches!(
                name,
                "launchd"
                    | "recoveryosd"
                    | "recoveryos_agent"
                    | "configd"
                    | "mDNSResponder"
                    | "networkd"
                    | "trustd"
                    | "nsurlsessiond"
                    | "timed"
                    | "softwareupdated"
                    | "Recovery"
                    | "RecoveryOS"
                    | "Recovery Assistant"
                    | "RecoveryUIService"
                    | "macOS Recovery"
                    | "macOS Utilities"
                    | "OSInstaller"
                    | "InstallAssistant"
                    | "WindowServer"
                    | "loginwindow"
                    | "Setup Assistant"
                    | "Finder"
                    | "Dock"
                    | "bootpolicyd"
                    | "ActivationUI"
                    | "bootpolicyhelper"
                    | "RecoveryOSLauncher"
                    | "Recovery Assistant Service"
                    | "RecoveryOSInstaller"
                    | "OSInstallerSetup"
                    | "Install macOS"
                    | "activationd"
                    | "activationfired"
                    | "MobileActivation"
                    | "mobileactivationd"
                    | "Activate Mac"
                    | "Mac Activation"
                    | "bless"
                    | "bputil"
            )
            && self.milestones.insert(name)
        {
            eprintln!("VMApple | boot process hint={name} instructions={instructions}");
        }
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
    fn observe_return(&mut self, frame: &Frame, ram: &GuestMemory, mmu: &Mmu) -> Option<i32> {
        let pending_index = self.pending.iter().rposition(|pending| {
            pending.trap.space.id == self.current_space.id
                && pending.trap.pc.wrapping_add(4) == frame.pc
                && pending.stack_pointer == frame.x[31]
                && pending.thread_pointer == frame.tpidrro_el0
        })?;
        let pending = self.pending.remove(pending_index)?;
        let trap = pending.trap;
        let errno = if frame.nzcv[2] == 0 {
            0
        } else {
            let value = i32::try_from(frame.x[0]).ok()?;
            if !(1..=255).contains(&value) {
                return None;
            }

            value
        };

        if matches!(trap.detail, Detail::Image("WindowServer")) && errno != 0 {
            self.window_exec_error += 1;
            self.window_exec_errno = errno as u32;
        }

        if trap.selector == SYS_GETPID && errno == 0 && (1..=99999).contains(&frame.x[0]) {
            let pid = frame.x[0] as u32;
            let previous = self.current_space.pid;
            if let Some(old) = previous
                && old != pid
            {
                // A fresh getpid contradicts the cached identity. The old
                // image and its descriptor table cannot belong to this PID.
                self.session.retire(self.current_space, "pid_changed");
                self.startup.retire(self.current_space);
                self.pending.retain(|p| p.trap.space.id != trap.space.id);
                self.spaces_seen += 1;
                self.current_space = AddressSpace {
                    id: self.spaces_seen,
                    ..Default::default()
                };
                eprintln!(
                    "VMApple | tss55_pid_change old_space={} old_pid={old} space={} pid={pid}",
                    trap.space.id, self.spaces_seen
                );
            }
            self.window_pids.remove(&pid);
            if self.current_space.startup_hint() == "WindowServer"
                && self.window_pids.len() < MAX_ROOTS
            {
                self.window_pids.insert(pid);
            }
            self.current_space.pid = Some(pid);
            if previous != Some(pid) {
                self.startup.pid(self.current_space, pid);
                self.session.identified(self.current_space);
            }
            if let Some(space) = self.current_root.and_then(|root| self.roots.get_mut(&root)) {
                *space = self.current_space;
            }
        }

        if matches!(trap.detail, Detail::Connect(..)) {
            if errno == 0 {
                self.connect_ok += 1;
            } else {
                self.connect_errors += 1;
            }
        }

        if errno == 0 {
            let word = |addr| {
                if addr == 0 {
                    return None;
                }
                let mut out = [0; 4];
                read_ram(ram, &diagnostic_mmu(mmu), addr, &mut out)?;
                Some(u32::from_le_bytes(out))
            };
            match pending.output {
                ReturnValue::SocketError(addr, len) if word(len) == Some(4) => {
                    if let Some(value) = word(addr) {
                        // BSD errno values. SO_ERROR covers local sockets too.
                        let bucket = match value {
                            0 => 0,
                            60 => 1,
                            61 => 2,
                            54 => 3,
                            _ => 4,
                        };
                        self.socket_errors[bucket] += 1;
                    }
                }
                ReturnValue::Wait(addr) if (1..=99999).contains(&frame.x[0]) => {
                    let pid = frame.x[0] as u32;
                    if self.window_pids.contains(&pid) {
                        if let Some(status) = word(addr) {
                            let signal = status & 127;
                            // Stop and continue notifications do not reap the child.
                            if signal != 127 {
                                self.retire_window(pid);
                                self.window_sigabrt += u64::from(signal == 6);
                                self.window_reaped += 1;
                                self.window_signaled += u64::from(signal != 0);
                                if self.window_reaped <= MAX_DETAIL_LINES as u64 {
                                    let exit = if signal == 0 { (status >> 8) & 255 } else { 0 };
                                    eprintln!(
                                        "VMApple | WindowServer wait4 pid_hint={pid} exit={exit} signal={signal}"
                                    );
                                }
                            }
                        } else if addr == 0 {
                            self.retire_window(pid);
                        }
                    }
                }
                _ => {}
            }
        }
        if let Detail::Connect(family, port) = trap.detail
            && matches!(u32::from(family), AF_INET | AF_INET6)
            && port == 443
        {
            let bucket = match trap.space.startup_hint() {
                "mobileactivationd" | "activationd" | "activationfired" | "ActivationUI"
                | "Activate Mac" | "Mac Activation" | "MobileActivation" => Some(0),
                "bootpolicyd" | "bootpolicyhelper" | "bputil" | "bless" => Some(2),
                _ => None,
            };
            if let Some(i) = bucket {
                self.provision_calls[i] += 1;
                // EINPROGRESS is normal on a nonblocking socket.
                self.provision_calls[i + 1] += u64::from(!matches!(errno, 0 | 36 | 37));
            }
        }
        if pending.logged {
            eprintln!(
                "VMApple | EL0 return hint space={} startup_hint={} call={} errno={errno} pid_hint={}{}",
                self.current_space.id,
                self.current_space.startup_hint(),
                trap_name(trap.selector),
                self.current_space.pid.unwrap_or(0),
                trap.detail
            );
        }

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
        SYS_WAIT4 | SYS_WAIT4_NOCANCEL => "wait4",
        SYS_GETSOCKOPT => "getsockopt",
        SYS_REBOOT => "reboot",
        SYS_GETPID => "getpid",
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

fn window_category(ram: &GuestMemory, mmu: &Mmu, addr: u64, n: u64) -> Option<&'static str> {
    if addr == 0 || n == 0 {
        return None;
    }
    let mut buf = [0u8; 512];
    let end = n.min(512) as usize;
    let mut used = 0;
    while used < end {
        let at = addr.checked_add(used as u64)?;
        let count = (4096 - (at as usize & 4095)).min(end - used);
        if read_ram(ram, mmu, at, &mut buf[used..used + count]).is_none() {
            break;
        }
        used += count;
        if buf[..used].contains(&0) {
            break;
        }
    }
    let b = &mut buf[..used];
    b.make_ascii_lowercase();
    let b = b.split(|&v| v == 0).next()?;
    [
        "appleparavirtgpu",
        "ioservice",
        "iographics",
        "display not found",
        "no accelerator",
        "failed to initialize",
        "failed to create",
        "device removed",
        "mach port",
        "invalid argument",
        "ioerror",
        "ioaccelerator",
        "ioframebuffer",
        "cgsinitialize",
        "skylight",
        "coregraphics",
        "invalid mode",
        "no displays",
        "uncaught exception",
        "out of memory",
        "iosurface",
        "iomobileframebuffer",
        "framebuffer",
        "metal",
        "gpu",
        "display",
        "watchdog",
        "timeout",
        "assert",
        "sandbox",
        "dyld",
    ]
    .into_iter()
    .find(|tag| b.windows(tag.len()).any(|s| s == tag.as_bytes()))
}

// Frame-pointer hints only. Mask high address tags. Stop on non-forward,
// misaligned, unreadable or distant frames and never dump the stack itself.
fn window_stack(f: &Frame, ram: &GuestMemory, mmu: &Mmu) -> Vec<u64> {
    let mut out = Vec::with_capacity(16);
    let mut fp = f.x[29];
    let mut lr = f.x[30];
    for _ in 0..16 {
        let pc = lr & 0x0000_7fff_ffff_ffff;
        if pc >= 0x4000 && pc % 4 == 0 {
            out.push(pc)
        }
        if fp == 0 || fp % 16 != 0 {
            break;
        }
        let mut pair = [0; 16];
        if read_ram(ram, mmu, fp, &mut pair).is_none() {
            break;
        }
        let next = u64::from_le_bytes(pair[..8].try_into().unwrap());
        lr = u64::from_le_bytes(pair[8..].try_into().unwrap());
        fp = if next > fp && next - fp <= 1024 * 1024 {
            next
        } else {
            0
        };
    }
    out
}

fn diagnostic_mmu(live: &Mmu) -> Mmu {
    // Keep diagnostic page walks out of the running VP's wide mapping filter.
    Mmu {
        board: live.board,
        ttbr: live.ttbr,
        tcr: live.tcr,
        sctlr: live.sctlr,
        ..Default::default()
    }
}

// Darwin sockaddr starts with u8 length, u8 family, then network-order
// port for IP sockets. Never retain addresses or Unix socket paths.
fn destination(ram: &GuestMemory, mmu: &Mmu, frame: &Frame, selector: i32) -> Option<(u8, u16)> {
    let (address, length) = if selector == SYS_CONNECTX {
        // sa_endpoints_t on Darwin LP64.
        let mut endpoint = [0; 12];
        read_ram(ram, mmu, frame.x[1].checked_add(24)?, &mut endpoint)?;
        (
            u64::from_le_bytes(endpoint[..8].try_into().ok()?),
            u32::from_le_bytes(endpoint[8..].try_into().ok()?),
        )
    } else {
        (frame.x[1], frame.x[2] as u32)
    };

    if length < 2 {
        return None;
    }

    let mut header = [0; 2];
    read_ram(ram, mmu, address, &mut header)?;
    let family = header[1];
    if !matches!(u32::from(family), AF_INET | AF_INET6) {
        return Some((family, 0));
    }
    if length < 4 {
        return None;
    }

    let mut port = [0; 2];
    read_ram(ram, mmu, address.checked_add(2)?, &mut port)?;
    Some((family, u16::from_be_bytes(port)))
}

// Only recognize exact launchd job labels at argv[1]. A proxy may exit
// before exec. Do not count this as an entry or log raw argument strings.
fn window_proxy(ram: &GuestMemory, live: &Mmu, sp: u64) -> bool {
    let mmu = diagnostic_mmu(live);
    let mut args = [0; 32];
    if read_ram(ram, &mmu, sp, &mut args).is_none() {
        return false;
    }
    let argc = u64::from_le_bytes(args[8..16].try_into().unwrap());
    if !(2..=MAX_STACK_ENTRIES).contains(&argc) {
        return false;
    }
    let address = u64::from_le_bytes(args[24..32].try_into().unwrap());
    let mut name = [0; 23];
    read_ram(ram, &mmu, address, &mut name).is_some() && &name == b"com.apple.WindowServer\0"
}

fn target_hint(ram: &GuestMemory, mmu: &Mmu, address: u64) -> Option<&'static str> {
    let mut path = [0; MAX_STARTUP_ENTRY_BYTES];
    let mut used = 0;

    while used < path.len() {
        let chunk_address = address.checked_add(used as u64)?;
        let chunk_size = (path.len() - used).min((PAGE - chunk_address % PAGE) as usize);
        let chunk_end = used + chunk_size;
        read_ram(ram, mmu, chunk_address, &mut path[used..chunk_end])?;

        if let Some(end) = path[..chunk_end].iter().position(|&byte| byte == 0) {
            let name = path[..end].rsplit(|&byte| byte == b'/').next()?;
            return KNOWN_IMAGES
                .iter()
                .copied()
                .find(|image| image.as_bytes() == name);
        }

        used = chunk_end;
    }

    None
}

// XNU's dynamic executable stack starts with the Mach header pointer, argc,
// argv[], envp[], then apple[]. Look for executable_path in apple[].
fn startup_image_hint(ram: &GuestMemory, live: &Mmu, sp: u64) -> Option<&'static str> {
    let path = startup_path(ram, live, sp)?;
    let name = path.rsplit(|&byte| byte == b'/').next()?;
    KNOWN_IMAGES
        .iter()
        .copied()
        .find(|image| image.as_bytes() == name)
}

fn startup_path(ram: &GuestMemory, live: &Mmu, sp: u64) -> Option<Vec<u8>> {
    let mmu = diagnostic_mmu(live);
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

        // Scan only the first few Apple-vector keys. Never fall back to
        // argv[0], which can be a launch label rather than the image.
        for key in 1..=8 {
            let address = slot(index + key)?;
            if address == 0 {
                return None;
            }
            let mut bytes = [0; MAX_STARTUP_ENTRY_BYTES];
            let first_chunk = bytes.len().min((PAGE - address % PAGE) as usize);
            read_ram(ram, &mmu, address, &mut bytes[..first_chunk])?;
            if !bytes[..first_chunk].contains(&0) && first_chunk < bytes.len() {
                let next_address = address + first_chunk as u64;
                read_ram(ram, &mmu, next_address, &mut bytes[first_chunk..])?;
            }

            let end = bytes.iter().position(|&byte| byte == 0)?;
            let Some(path) = bytes[..end].strip_prefix(b"executable_path=/") else {
                continue;
            };
            return (!path.is_empty()).then(|| path.to_vec());
        }
        return None;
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
    fn window_proxy_requires_exact_job_label() {
        let ram = GuestMemory::allocate(PAGE as usize);
        let mmu = Mmu::default();
        ram.write_plain(8, &2u64).unwrap();
        ram.write_plain(24, &(BASE + 128)).unwrap();
        ram.write_at(128, b"com.apple.WindowServer\0").unwrap();
        assert!(window_proxy(&ram, &mmu, BASE));
        ram.write_at(128, b"com.apple.WindowServer.extra\0")
            .unwrap();
        assert!(!window_proxy(&ram, &mmu, BASE));
    }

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
            trace.record_svc(&frame, &ram, &mmu);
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
        let ram = GuestMemory::allocate(PAGE as usize);
        let mmu = Mmu::default();
        trace.current_space.id = 7;
        frame.x[16] = SYS_CONNECT as u64;
        frame.pc = BASE;
        trace.record_svc(&frame, &ram, &mmu);
        assert_eq!(trace.connects, 1);
        assert_eq!(trace.observe_return(&frame, &ram, &mmu), None);

        frame.pc += 4;
        trace.current_space.id = 8;
        assert_eq!(trace.observe_return(&frame, &ram, &mmu), None);

        trace.current_space.id = 7;
        frame.tpidrro_el0 = 8;
        assert_eq!(trace.observe_return(&frame, &ram, &mmu), None);

        frame.tpidrro_el0 = 0;
        frame.x[31] = 16;
        assert_eq!(trace.observe_return(&frame, &ram, &mmu), None);

        frame.x[31] = 0;
        frame.nzcv[2] = 1;
        frame.x[0] = 51;
        assert_eq!(trace.observe_return(&frame, &ram, &mmu), Some(51));
        assert_eq!(trace.observe_return(&frame, &ram, &mmu), None);

        frame.x[16] = SYS_SOCKET as u64;
        for domain in [1, AF_INET, AF_INET6] {
            frame.x[0] = u64::from(domain);
            trace.record_svc(&frame, &ram, &mmu);
        }

        assert_eq!(trace.inet_sockets, 2);
        frame.pc += 4;
        frame.nzcv[2] = 0;
        assert_eq!(trace.observe_return(&frame, &ram, &mmu), Some(0));

        frame.x[16] = SYS_CONNECT as u64;
        trace.record_svc(&frame, &ram, &mmu);
        frame.pc += 4;
        frame.nzcv[2] = 1;
        frame.x[0] = u64::MAX;
        assert_eq!(trace.observe_return(&frame, &ram, &mmu), None);
    }

    #[test]
    fn bounds_pending_and_continues_counting_after_detail_limit() {
        let mut trace = UserspaceTrace::default();
        let mut frame = Frame::default();
        let ram = GuestMemory::allocate(PAGE as usize);
        let mmu = Mmu::default();
        frame.x[16] = SYS_CONNECT_NOCANCEL as u64;
        for _ in 0..MAX_DETAIL_LINES + 10 {
            trace.record_svc(&frame, &ram, &mmu);
        }

        assert_eq!(trace.pending.len(), MAX_PENDING);
        assert_eq!(trace.connects, MAX_DETAIL_LINES as u64 + 10);
        assert_eq!(trace.connect_lines, MAX_DETAIL_LINES);

        for selector in [SYS_EXIT, SYS_TERMINATE_WITH_PAYLOAD, SYS_ABORT_WITH_PAYLOAD] {
            frame.x[16] = selector as u64;
            trace.record_svc(&frame, &ram, &mmu);
        }

        assert_eq!(trace.lifecycle_lines, 2);
        assert_eq!(trace.exit_lines, 1);
        assert_eq!((trace.exits, trace.aborts), (1, 1));
    }

    #[test]
    fn socket_noise_does_not_hide_connect_or_its_result() {
        let mut trace = UserspaceTrace::default();
        let mut frame = Frame::default();
        let ram = GuestMemory::allocate(PAGE as usize);
        let mmu = Mmu::default();
        frame.x[16] = SYS_SOCKET as u64;
        frame.x[0] = 2;
        for _ in 0..188 {
            trace.record_svc(&frame, &ram, &mmu);
        }
        frame.x[16] = SYS_CONNECTX as u64;
        frame.x[1] = BASE;
        ram.write_plain(24, &(BASE + 128)).unwrap();
        ram.write_plain(32, &16u32).unwrap();
        ram.write_at(128, &[16, 2, 1, 187]).unwrap();
        assert_eq!(
            destination(&ram, &mmu, &frame, SYS_CONNECTX),
            Some((2, 443))
        );
        trace.record_svc(&frame, &ram, &mmu);
        assert_eq!((trace.inet_connects, trace.connect_lines), (1, 1));
        frame.pc += 4;
        frame.nzcv[2] = 1;
        frame.x[0] = 51;
        assert_eq!(trace.observe_return(&frame, &ram, &mmu), Some(51));
        assert_eq!(trace.connect_errors, 1);
        frame.x[1] = BASE + 128;
        frame.x[2] = 6;
        ram.write_at(128, &[6, 1, 1, 2]).unwrap();
        assert_eq!(destination(&ram, &mmu, &frame, SYS_CONNECT), Some((1, 0)));
        frame.x[1] = u64::MAX;
        assert!(destination(&ram, &mmu, &frame, SYS_CONNECTX).is_none());
    }

    #[test]
    fn paired_socket_and_wait_outputs_are_bounded() {
        let ram = GuestMemory::allocate(PAGE as usize);
        let mmu = Mmu::default();
        let mut f = Frame::default();
        let mut t = UserspaceTrace::default();
        t.enter(&ram, &mmu, &f, 0);
        f.x[16] = SYS_GETSOCKOPT as u64;
        f.x[1] = SOL_SOCKET as u64;
        f.x[2] = SO_ERROR as u64;
        f.x[3] = BASE;
        f.x[4] = BASE + 8;
        ram.write_plain(0, &60u32).unwrap();
        for len in [2u32, 4] {
            ram.write_plain(8, &len).unwrap();
            t.record_svc(&f, &ram, &mmu);
            f.pc += 4;
            t.enter(&ram, &mmu, &f, 0);
        }
        assert_eq!(t.socket_errors, [0, 1, 0, 0, 0]);
        t.window_pids.insert(63);
        f.x[16] = SYS_WAIT4_NOCANCEL as u64;
        f.x[1] = BASE;
        for status in [127u32, 9] {
            t.record_svc(&f, &ram, &mmu);
            ram.write_plain(0, &status).unwrap();
            f.pc += 4;
            f.x[0] = 63;
            t.enter(&ram, &mmu, &f, 0);
        }
        assert_eq!((t.window_reaped, t.window_signaled), (1, 1));
        assert!(t.window_pids.is_empty());
    }

    #[test]
    fn window_faults_are_targeted_and_bounded() {
        let ram = GuestMemory::allocate(PAGE as usize);
        let mmu = Mmu::default();
        let mut f = Frame::default();
        let mut t = UserspaceTrace::default();
        t.enter(&ram, &mmu, &f, 0);
        f.x[16] = SYS_PTHREAD_KILL as u64;
        f.x[1] = 6;
        t.record_svc(&f, &ram, &mmu);
        assert_eq!(t.window_requests, [0; 4]);
        t.current_space.startup_image = Some("WindowServer");
        f.x[29] = BASE;
        f.x[30] = 0xffff000100010000;
        ram.write_plain(0, &BASE).unwrap();
        ram.write_plain(8, &0x100020000u64).unwrap();
        assert_eq!(window_stack(&f, &ram, &mmu), [0x100010000, 0x100020000]);
        t.record_svc(&f, &ram, &mmu);
        t.window_pids.insert(5);
        f.x[16] = SYS_KILL as u64;
        f.x[0] = 5;
        t.record_svc(&f, &ram, &mmu);
        t.retire_window(5);
        t.record_svc(&f, &ram, &mmu);
        assert_eq!(t.window_requests, [1, 1, 0, 0]);
        ram.write_at(0, b"IOSurface failure\0GPU").unwrap();
        assert_eq!(window_category(&ram, &mmu, BASE, 200), Some("iosurface"));
        assert_eq!(window_category(&ram, &mmu, u64::MAX, 200), None);
    }

    #[test]
    fn window_exit_survives_general_log_limit() {
        let ram = GuestMemory::allocate(PAGE as usize);
        let mut frame = Frame::default();
        let mmu = Mmu::default();
        let mut trace = UserspaceTrace::default();
        trace.enter(&ram, &mmu, &frame, 0);
        trace.current_space.startup_image = Some("WindowServer");
        trace.exit_lines = MAX_DETAIL_LINES;
        frame.x[16] = SYS_EXIT as u64;
        trace.record_svc(&frame, &ram, &mmu);
        assert_eq!(
            (trace.window_exits, trace.priority_lines, trace.exit_lines),
            (1, 1, MAX_DETAIL_LINES)
        );
    }

    #[test]
    fn pid_and_exit_retire_recycled_roots() {
        let ram = GuestMemory::allocate(PAGE as usize);
        let mut frame = Frame::default();
        let mmu = Mmu::default();
        let mut t = UserspaceTrace::default();
        t.enter(&ram, &mmu, &frame, 0);
        frame.x[16] = SYS_GETPID as u64;
        t.record_svc(&frame, &ram, &mmu);
        frame.pc += 4;
        frame.x[0] = 42;
        t.enter(&ram, &mmu, &frame, 1);
        assert_eq!(t.current_space.pid, Some(42));
        frame.x[16] = SYS_EXIT as u64;
        t.record_svc(&frame, &ram, &mmu);
        t.enter(&ram, &mmu, &frame, 2);
        assert_eq!(
            (t.current_space.id, t.current_space.pid, t.nonzero_exits),
            (2, None, 1)
        );
        ram.write_at(0, b"/system/Recovery Assistant\0").unwrap();
        assert_eq!(target_hint(&ram, &mmu, BASE), Some("Recovery Assistant"));
        ram.write_at(0, b"/private/secret\0").unwrap();
        assert!(target_hint(&ram, &mmu, BASE).is_none());
    }
}
