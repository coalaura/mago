//! Recovery IPC and process lifetime observations. Nothing here changes
//! guest memory or examines I/O payloads, strings in messages or file data.
use super::*;
mod boot;
mod check;
mod pressure;
mod progress;

const LIMIT: usize = 512;
type Key = (u64, u64);

#[derive(Clone, Copy, Default)]
struct Descriptor {
    object: u64,
    // Trace-local origin, never an address or kernel object ID. Dup keeps both.
    origin: u64,
    backing: &'static str,
    kind: &'static str,
    endpoint: usize,
}

#[derive(Clone, Copy)]
struct Call {
    probe: pressure::Probe,
    observation: progress::Observation,
    seq: u64,
    start: u64,
    space: AddressSpace,
    thread: usize,
    pc: u64,
    sp: u64,
    op: &'static str,
    selector: i32,
    fd: i32,
    desc: Descriptor,
    arg: u64,
    length: u64,
    endpoint: usize,
    mach: (u32, u32, u32),
    logged: bool,
    file_class: Option<&'static str>,
    // Register arguments for matching metadata on return. Never log buffers.
    meta: [u64; 3],
    when: Option<std::time::Instant>,
}

impl Call {
    fn log(&self, phase: &str, now: u64) {
        eprintln!(
            "VMApple | tss55_ipc phase={phase} seq={} space={} image={} pid_hint={} thread={} op={} fd={} object={} kind={} endpoint={} length={} send_port={} receive_port={} msg_id={} at={} age={}",
            self.seq,
            self.space.id,
            self.space.startup_hint(),
            self.space.pid.unwrap_or(0),
            self.thread,
            self.op,
            self.fd,
            self.desc.object,
            if self.desc.object == 0 {
                "unknown"
            } else {
                self.desc.kind
            },
            self.endpoint,
            self.length,
            self.mach.0,
            self.mach.1,
            self.mach.2,
            self.start,
            now.saturating_sub(self.start)
        );
    }
}

// Intern names for this run only. Equal socket paths get the same number
// across processes. Restricted system labels are handled separately in boot.
#[derive(Default)]
pub(super) struct Session {
    pressure: pressure::Pressure,
    progress: progress::Progress,
    agent_image: Option<usize>,
    boot: boot::Boot,
    check: check::Check,
    names: BTreeMap<Vec<u8>, usize>,
    jobs: BTreeMap<u64, usize>,
    images: BTreeMap<u64, usize>,
    threads: BTreeMap<Key, usize>,
    // A focused kernel thread can change its userspace TLS during a call.
    // Index only live calls and never reuse a prior thread's observation.
    live_calls: BTreeMap<u64, Key>,
    pending: BTreeMap<Key, Call>,
    fds: BTreeMap<(u64, i32), Descriptor>,
    now: u64,
    seq: u64,
    objects: u64,
    lost: u64,
    reads: u64,
    writes: u64,
    unix: u64,
    errors: u64,
    returned: u64,
    mach: u64,
    reaped: u64,
    exits: u64,
    unidentified: u64,
    rotated: u64,
    gui: u64,
    daemon: u64,
    activation: u64,
    policy: u64,
    net: u64,
    display: u64,
    entry_offsets: BTreeSet<u64>,
    ipc_lines: u64,
    service_lines: u64,
    net_calls: u64,
    net_errors: u64,
    net_ioctl: u64,
    net_sockets: u64,
}

pub(super) fn class(name: &str) -> &'static str {
    match name {
        "recoveryosd" => "daemon",
        "WindowServer" => "display",
        "mobileactivationd" | "MobileActivation" | "activationfired" | "activationd"
        | "Mac Activation" | "Activate Mac" | "ActivationUI" => "activation",
        "bootpolicyd" | "bootpolicyhelper" | "bputil" | "bless" | "personalizationd"
        | "mobileassetd" => "policy",
        "configd"
        | "networkd"
        | "mDNSResponder"
        | "ipconfig"
        | "networkserviceproxy"
        | "nesessionmanager"
        | "symptomsd"
        | "networksetup" => "network",
        "launchd" | "xpcproxy" | "runningboardd" | "lsd" | "launchservicesd" | "coreservicesd" => {
            "service"
        }
        "osinstallersetupd"
        | "OSInstallersetupd"
        | "RecoveryOSUpdateBrain"
        | "Recovery Assistant Service" => "helper",
        _ if startup::recovery(name) => "ui",
        _ => "other",
    }
}

fn watched(name: &str) -> bool {
    matches!(
        class(name),
        "daemon" | "activation" | "ui" | "policy" | "helper"
    )
}

fn operation(n: i32) -> Option<&'static str> {
    Some(match n {
        2 | 66 => "fork",
        31 => "getpeername",
        32 => "getsockname",
        106 => "listen",
        430 => "makeport",
        431 => "makefd",
        3 | 396 => "read",
        4 | 397 => "write",
        5 | 398 | 463 | 464 => "open",
        6 | 399 => "close",
        27 | 401 => "recvmsg",
        28 | 402 => "sendmsg",
        29 | 403 => "recvfrom",
        30 | 404 => "accept",
        54 => "ioctl",
        41 => "dup",
        42 => "pipe",
        90 => "dup2",
        97 => "socket",
        98 | 409 | 447 => "connect",
        104 => "bind",
        120 | 411 => "readv",
        121 | 412 => "writev",
        133 | 413 => "sendto",
        135 => "socketpair",
        362 => "kqueue",
        363 | 369 | 374 => "kevent",
        375 => "kevent_id",
        93 | 407 => "select",
        230 => "poll",
        SYS_WAIT4 | SYS_WAIT4_NOCANCEL => "wait4",
        -47 => "mach_msg2",
        _ => return None,
    })
}

fn cstring(ram: &GuestMemory, m: &Mmu, mut ptr: u64) -> Option<Vec<u8>> {
    let mut name = Vec::new();
    while name.len() < MAX_STARTUP_ENTRY_BYTES {
        let mut b = [0; 32];
        let n = b
            .len()
            .min((PAGE - ptr % PAGE) as usize)
            .min(MAX_STARTUP_ENTRY_BYTES - name.len());
        read_ram(ram, m, ptr, &mut b[..n])?;
        if let Some(end) = b[..n].iter().position(|&x| x == 0) {
            name.extend_from_slice(&b[..end]);
            return Some(name);
        }
        name.extend_from_slice(&b[..n]);
        ptr = ptr.checked_add(n as u64)?;
    }
    None
}

fn pointer(ram: &GuestMemory, m: &Mmu, addr: u64) -> Option<u64> {
    let mut b = [0; 8];
    read_ram(ram, m, addr, &mut b)?;
    Some(u64::from_le_bytes(b))
}

impl Session {
    fn token(&mut self, name: &[u8]) -> usize {
        if name.is_empty() {
            return 0;
        }
        if let Some(id) = self.names.get(name) {
            return *id;
        }
        let id = self.names.len() + 1;
        if id > LIMIT * 2 {
            self.lost += 1;
            return 0;
        }
        self.names.insert(name.to_vec(), id);
        id
    }

    fn job(&mut self, ram: &GuestMemory, m: &Mmu, argv: u64) -> (usize, &'static str) {
        let Some(label) = argv
            .checked_add(8)
            .and_then(|a| pointer(ram, m, a))
            .and_then(|a| cstring(ram, m, a))
        else {
            return (0, "unknown");
        };
        let Some(suffix) = label.strip_prefix(b"com.apple.") else {
            return (0, "unknown");
        };
        let name = KNOWN_IMAGES
            .iter()
            .copied()
            .find(|x| suffix.eq_ignore_ascii_case(x.as_bytes()))
            .unwrap_or("other");
        (self.token(&label), name)
    }

    pub(super) fn entry(&mut self, s: AddressSpace, f: &Frame, ram: &GuestMemory, live: &Mmu) {
        let image = s.startup_hint();
        self.progress.entry(s, f, self.now);
        if image == "recoveryos_agent" {
            self.agent_started(s.id);
        }
        let kind = class(image);
        match kind {
            "daemon" => self.daemon += 1,
            "ui" => self.gui += 1,
            "activation" => self.activation += 1,
            "policy" => self.policy += 1,
            "network" => self.net += 1,
            "display" => self.display += 1,
            _ => {}
        }
        self.unidentified += u64::from(s.startup_image.is_none());
        let path = startup_path(ram, live, f.x[31]);
        if path.is_some() && self.entry_offsets.len() < 32 {
            self.entry_offsets.insert(f.pc % PAGE);
        }
        let id = path.as_deref().map_or(0, |p| self.token(p));
        if id != 0 && self.images.len() < MAX_ROOTS {
            self.images.insert(s.id, id);
        }
        let (job, label) = if image == "xpcproxy" && f.x[31] != 0 {
            let m = diagnostic_mmu(live);
            let sp = f.x[31];
            if sp
                .checked_add(8)
                .and_then(|a| pointer(ram, &m, a))
                .is_some_and(|argc| (2..=MAX_STACK_ENTRIES).contains(&argc))
            {
                self.job(ram, &m, sp.saturating_add(16))
            } else {
                (0, "unknown")
            }
        } else {
            (0, "none")
        };
        if job != 0 && self.jobs.len() < MAX_ROOTS {
            self.jobs.insert(s.id, job);
        }
        self.image_event(s, path.as_deref(), id, job);
        if s.id <= 1024 || s.id.is_power_of_two() {
            eprintln!(
                "VMApple | tss55_image space={} image={image} executable={id} role={kind} job={job} label={label} at={}",
                s.id, self.now
            );
        }
    }

    // A launchd job may have an executable basename that differs from
    // its service name. Match only a previously seen, exact path token.
    pub(super) fn agent_hint(
        &self,
        ram: &GuestMemory,
        live: &Mmu,
        sp: u64,
    ) -> Option<&'static str> {
        let id = self.agent_image?;
        let path = startup_path(ram, live, sp)?;
        (self.names.get(&path) == Some(&id)).then_some("recoveryos_agent")
    }

    pub(super) fn request(
        &mut self,
        s: AddressSpace,
        f: &Frame,
        ram: &GuestMemory,
        live: &Mmu,
        target: &str,
        path: u64,
        seq: u64,
    ) {
        if seq > 1024
            && !seq.is_power_of_two()
            && !check::helper(target)
            && !matches!(target, "securityd" | "recoveryosd")
            && s.startup_hint() != "recoveryos_agent"
            && !progress::chooser(target)
        {
            return;
        }
        let m = diagnostic_mmu(live);
        let path = cstring(ram, &m, path);
        let id = path
            .as_deref()
            .map_or(0, |p| self.token(p.strip_prefix(b"/").unwrap_or(p)));
        let (job, label) = if target == "xpcproxy" && f.x[16] as i32 == SYS_POSIX_SPAWN {
            self.job(ram, &m, f.x[3])
        } else {
            (self.jobs.get(&s.id).copied().unwrap_or(0), "inherited")
        };
        if s.startup_hint() == "xpcproxy" && id != 0 && self.job_label(job) == "recoveryos_agent" {
            self.agent_image = Some(id);
            eprintln!(
                "VMApple | tss59_agent_launch seq={seq} job={job} executable={id} at={}",
                self.now
            );
        }
        self.launch_event(s, f, ram, &m, target, path.as_deref(), job, seq);
        eprintln!(
            "VMApple | tss55_job seq={seq} space={} caller={} target={target} executable={id} job={job} label={label} at={}",
            s.id,
            s.startup_hint(),
            self.now
        );
    }

    pub(super) fn retire(&mut self, s: AddressSpace, reason: &str) {
        self.progress.retire(s.id);
        self.drop_probes(s.id);
        self.check.active.remove(&s.id);
        if reason != "exit" {
            self.leaving(s, None);
            self.rotated += 1;
            if self.rotated <= 512 {
                eprintln!(
                    "VMApple | tss55_retire space={} image={} reason={reason} at={}",
                    s.id,
                    s.startup_hint(),
                    self.now
                );
            }
        }
        self.jobs.remove(&s.id);
        self.images.remove(&s.id);
        self.fds.retain(|(id, _), _| *id != s.id);
        self.live_calls.retain(|_, key| key.0 != s.id);
        self.pending.retain(|(id, _), _| *id != s.id);
    }

    // A cached root can reappear with a fresh executable stack even when
    // the outgoing process never issued exit. Restrict probes to plausible
    // dynamic-loader entry points. Never identify an image by PC alone.
    pub(super) fn different_image(
        &self,
        s: AddressSpace,
        f: &Frame,
        ram: &GuestMemory,
        m: &Mmu,
    ) -> bool {
        if f.x[31] == 0 || (f.tpidrro_el0 != 0 && !self.entry_offsets.contains(&(f.pc % PAGE))) {
            return false;
        }
        let Some(path) = startup_path(ram, m, f.x[31]) else {
            return false;
        };
        if self.names.len() >= LIMIT * 2 {
            return false;
        }
        let old = self.images.get(&s.id);
        old.is_none() || self.names.get(&path) != old
    }

    pub(super) fn clock(&mut self, now: u64) {
        self.now = now;
    }

    fn endpoint(&mut self, ram: &GuestMemory, live: &Mmu, f: &Frame, n: i32) -> usize {
        let m = diagnostic_mmu(live);
        let (addr, len) = if n == SYS_CONNECTX {
            let Some(p) = f.x[1].checked_add(24) else {
                return 0;
            };
            let mut b = [0; 12];
            if read_ram(ram, &m, p, &mut b).is_none() {
                return 0;
            }
            (
                u64::from_le_bytes(b[..8].try_into().unwrap()),
                u32::from_le_bytes(b[8..].try_into().unwrap()),
            )
        } else {
            (f.x[1], f.x[2] as u32)
        };
        if !(3..=106).contains(&len) {
            return 0;
        }
        let mut buf = [0; 106];
        let b = &mut buf[..len as usize];
        if read_ram(ram, &m, addr, b).is_none() || b[1] != 1 {
            return 0;
        }
        let path = b[2..].split(|&x| x == 0).next().unwrap_or_default();
        self.token(path)
    }

    fn supersede(&mut self, key: Key) {
        if let Some(missed) = self.pending.remove(&key) {
            self.live_calls.remove(&missed.observation.token());
            self.progress.missed(&missed);
            self.pressure.forget(missed.seq);
            self.lost += 1;
        }
    }

    pub(super) fn call(
        &mut self,
        s: AddressSpace,
        f: &Frame,
        ram: &GuestMemory,
        live: &Mmu,
        n: i32,
    ) {
        let name = s.startup_hint();
        if n == SYS_EXIT {
            let code = f.x[0] as u8;
            if name == "recoveryos_agent" {
                self.agent_exit(code);
            }
            self.check_exit(s, f.x[0] as i32);
            self.leaving(s, Some(code));
            self.exits += u64::from(code != 0);
            if self.exits <= 512 && code != 0 {
                eprintln!(
                    "VMApple | tss55_exit space={} pid_hint={} image={name} executable={} job={} status={code} at={}",
                    s.id,
                    s.pid.unwrap_or(0),
                    self.images.get(&s.id).unwrap_or(&0),
                    self.jobs.get(&s.id).unwrap_or(&0),
                    self.now
                );
            }
            self.retire(s, "exit");
            return;
        }
        let key = (s.id, f.tpidrro_el0);
        // Another SVC on this thread invalidates a missed return, including
        // signal delivery and restarted syscalls. Do not invent a wait.
        if !self.pending.is_empty() {
            if progress::focused(name)
                && f.tpidr_el1 != 0
                && let Some(old) = self.live_calls.remove(&f.tpidr_el1)
                && old != key
            {
                self.progress.stale_tls();
                self.supersede(old);
            }
            self.supersede(key);
        }
        // bsdthread_terminate normally never returns. Count the request,
        // retire its ordinal and let any later execution get a new identity.
        if n == 361 {
            if progress::focused(name) {
                self.progress.terminate(s, f.tpidr_el1);
                self.pressure.retire_thread(key);
            }
            return;
        }
        // Platform fast traps do not participate in this IPC chain.
        if n == i32::MIN {
            return;
        }
        let descendant = self.chain_root(s).is_some();
        let op = if matches!(n, 92 | 406) && matches!(f.x[1] as i32, 0 | 67) {
            "dup"
        } else if let Some(op) = operation(n) {
            op
        } else if descendant
            || check::monitor(name)
            || progress::chooser(name)
            || name == "recoveryos_agent"
        {
            // Preserve a blocked selector without its argument registers.
            "other"
        } else {
            return;
        };
        let security = matches!(name, "security" | "securityd");
        // Observe send-only 118 across all tasks, even without an image
        // label. Never resolve a service from a cross-task port number.
        let candidate = n == -47 && f.x[1] & 3 == 1 && f.x[3] as u32 != 0 && (f.x[4] >> 32) == 118;
        let target = descendant
            || candidate
            || boot::focus_image(name)
            || check::monitor(name)
            || progress::chooser(name);
        let tracked = matches!(
            op,
            "read"
                | "write"
                | "readv"
                | "writev"
                | "sendto"
                | "recvfrom"
                | "dup"
                | "dup2"
                | "close"
                | "open"
        ) && (self
            .fds
            .get(&(s.id, f.x[0] as i32))
            .copied()
            .is_some_and(boot::tracked)
            || op == "dup2" && self.fds.contains_key(&(s.id, f.x[1] as i32)));
        let primary = watched(name);
        let network = class(name) == "network"
            && matches!(
                op,
                "socket" | "close" | "ioctl" | "bind" | "connect" | "sendto" | "recvfrom"
            );
        let service = matches!(
            name,
            "launchd" | "xpcproxy" | "runningboardd" | "configd" | "WindowServer"
        );
        if !primary
            && !network
            && !target
            && !tracked
            && !boot::socket_op(op)
            && !matches!(op, "wait4" | "fork")
            && !(service && op == "mach_msg2")
        {
            return;
        }
        if self.pending.len() >= LIMIT {
            self.lost += 1;
            return;
        }
        let endpoint = if matches!(op, "connect" | "bind") {
            self.endpoint(ram, live, f, n)
        } else {
            0
        };
        let fd = match op {
            "pipe" | "socket" | "socketpair" | "kqueue" | "open" | "mach_msg2" | "wait4"
            | "poll" | "select" | "kevent_id" | "fork" | "makefd" => -1,
            "other" if !matches!(n, 95 | 408) => -1,
            _ => f.x[0] as i32,
        };
        let desc = self.fds.get(&(s.id, fd)).copied().unwrap_or_default();
        let length = if matches!(op, "read" | "write" | "recvfrom" | "sendto") {
            f.x[2]
        } else {
            0
        };
        let mut mach = (0, 0, 0);
        if n == -47 {
            // Mach port names are local to the task. Do not compare port
            // numbers across processes. Only pressure reads receive headers.
            if f.x[1] & 1 != 0 {
                mach.0 = f.x[3] as u32;
                mach.2 = (f.x[4] >> 32) as u32;
            }
            if f.x[1] & 2 != 0 {
                mach.1 = (f.x[5] >> 32) as u32;
            }
            self.mach += 1;
        }
        self.reads += u64::from(primary && matches!(op, "read" | "readv" | "recvfrom" | "recvmsg"));
        self.writes +=
            u64::from(primary && matches!(op, "write" | "writev" | "sendto" | "sendmsg"));
        self.unix += u64::from(op == "connect" && endpoint != 0);
        self.seq += 1;
        let slot = self.threads.len() + 1;
        let thread = if slot <= LIMIT {
            *self.threads.entry(key).or_insert(slot)
        } else {
            self.threads.get(&key).copied().unwrap_or(0)
        };
        let logged = if op == "other" {
            false
        } else if security {
            let count = if name == "security" {
                &mut self.boot.sec_calls
            } else {
                &mut self.boot.securityd_calls
            };
            *count += 1;
            *count <= 256 || count.is_power_of_two()
        } else if network {
            self.net_calls += 1;
            self.net_ioctl += u64::from(op == "ioctl");
            self.net_sockets += u64::from(op == "socket");
            self.net_calls <= 128 || self.net_calls.is_power_of_two()
        } else if primary && n != -47 {
            self.ipc_lines += 1;
            self.ipc_lines <= 2048 || self.ipc_lines.is_power_of_two()
        } else if n != -47 || primary {
            self.service_lines += 1;
            self.service_lines <= 384 || self.service_lines.is_power_of_two()
        } else {
            self.mach <= 8 || self.mach.is_power_of_two()
        };
        let arg = match op {
            "other" if n == 368 => f.x[0] as u32 as u64,
            "wait4" => f.x[1],
            "socketpair" => f.x[3],
            "socket" => f.x[0] as u32 as u64,
            "ioctl" => f.x[1] as u32 as u64,
            _ => 0,
        };
        let mut c = Call {
            probe: Default::default(),
            observation: Default::default(),
            file_class: None,
            seq: self.seq,
            start: self.now,
            space: s,
            thread,
            pc: f.pc.wrapping_add(4),
            sp: f.x[31],
            op,
            selector: n,
            fd,
            desc,
            arg,
            length,
            endpoint: if matches!(op, "connect" | "bind") {
                endpoint
            } else {
                desc.endpoint
            },
            mach,
            logged,
            meta: match op {
                "wait4" | "ioctl" | "getsockname" | "getpeername" | "sendmsg" | "recvmsg" => {
                    [f.x[0], f.x[1], f.x[2]]
                }
                _ => [0; 3],
            },
            when: (target || tracked || boot::socket_op(op) || op == "wait4")
                .then(std::time::Instant::now),
        };
        c.file_class = self.check_path(&c, ram, live, f);
        self.progress.begin(&mut c, f, self.now);
        self.start_probe(&mut c, ram, live, f);
        self.begin(&c);
        if logged {
            if network {
                eprintln!(
                    "VMApple | tss55_net_call seq={} image={name} op={op} domain_or_request={arg:#x}",
                    self.seq
                );
            }
            c.log("begin", self.now);
        }
        if c.observation.token() != 0 {
            self.live_calls.insert(c.observation.token(), key);
        }
        self.pending.insert(key, c);
    }

    fn install(&mut self, id: u64, fd: i32, mut desc: Descriptor) -> Descriptor {
        if fd < 0 {
            return Descriptor::default();
        }
        if desc.object == 0 {
            self.objects += 1;
            desc.object = self.objects;
            if desc.origin == 0 {
                desc.origin = self.seq;
            }
        }
        if self.fds.len() < LIMIT || self.fds.contains_key(&(id, fd)) {
            self.fds.insert((id, fd), desc);
        } else {
            self.lost += 1;
        }
        desc
    }

    pub(super) fn returned(&mut self, s: AddressSpace, f: &Frame, ram: &GuestMemory, live: &Mmu) {
        if self.pending.is_empty() {
            return;
        }
        let tls_key = (s.id, f.tpidrro_el0);
        let key = if progress::focused(s.startup_hint()) && f.tpidr_el1 != 0 {
            self.live_calls
                .get(&f.tpidr_el1)
                .copied()
                .filter(|k| k.0 == s.id)
                .unwrap_or(tls_key)
        } else {
            tls_key
        };
        let Some(c) = self.pending.get(&key) else {
            return;
        };
        if c.pc != f.pc || c.sp != f.x[31] || !c.observation.matches(f) {
            return;
        }
        let c = self.pending.remove(&key).unwrap();
        self.live_calls.remove(&c.observation.token());
        if key != tls_key {
            self.progress.stale_tls();
        }
        let rc = f.x[0] as i32;
        let error = if c.op == "mach_msg2" {
            rc as u32
        } else if c.op == "other" && c.selector < 0 {
            0
        } else if f.nzcv[2] != 0 {
            f.x[0] as u32
        } else {
            0
        };
        self.returned += 1;
        self.net_errors += u64::from(error != 0 && class(s.startup_hint()) == "network");
        self.errors += u64::from(error != 0 && watched(s.startup_hint()));
        let mut object = c.desc.object;
        let mut out_fd = -1;
        let mut second = -1;
        if error == 0 {
            let d = Descriptor::default();
            let kind = match c.op {
                "open" => "file",
                "kqueue" => "kqueue",
                "pipe" => "pipe",
                "socket" => match c.arg as u32 {
                    1 => "unix",
                    2 => "ipv4",
                    30 => "ipv6",
                    _ => "socket",
                },
                "accept" => "accepted",
                "socketpair" => "socketpair",
                _ => "unknown",
            };
            let mut fresh = Descriptor {
                kind,
                origin: c.seq,
                backing: if c.op == "open" {
                    c.file_class.unwrap_or("unclassified")
                } else {
                    kind
                },
                ..d
            };
            match c.op {
                "connect" | "bind" => {
                    // A close and reuse in another thread invalidates the association.
                    if self.fds.get(&(s.id, c.fd)).map_or(0, |x| x.object) == c.desc.object {
                        fresh = c.desc;
                        if c.endpoint != 0 {
                            fresh.kind = "unix";
                        } else if fresh.object == 0 {
                            fresh.kind = "socket";
                        }
                        fresh.endpoint = c.endpoint;
                        out_fd = c.fd;
                    }
                }
                "close" => {
                    if self
                        .fds
                        .get(&(s.id, c.fd))
                        .is_some_and(|x| x.object == c.desc.object)
                    {
                        self.fds.remove(&(s.id, c.fd));
                    }
                }
                "dup" | "dup2" => {
                    out_fd = rc;
                    fresh = c.desc;
                    if fresh.object == 0 {
                        fresh.kind = "unknown";
                    }
                }
                "makefd" => {
                    out_fd = rc;
                    fresh.kind = "import";
                    fresh.backing = "import";
                }
                "accept" => {
                    out_fd = rc;
                    fresh.endpoint = c.desc.endpoint;
                }
                "socket" | "open" | "kqueue" => {
                    out_fd = rc;
                }
                "pipe" => {
                    out_fd = rc;
                    second = f.x[1] as i32;
                }
                "socketpair" => {
                    let mut b = [0; 8];
                    if read_ram(ram, &diagnostic_mmu(live), c.arg, &mut b).is_some() {
                        out_fd = i32::from_le_bytes(b[..4].try_into().unwrap());
                        second = i32::from_le_bytes(b[4..].try_into().unwrap());
                    }
                }
                "wait4" if rc > 0 => {
                    self.reaped += 1;
                    let mut b = [0; 4];
                    let status = if c.arg != 0
                        && read_ram(ram, &diagnostic_mmu(live), c.arg, &mut b).is_some()
                    {
                        i32::from_le_bytes(b) & 65535
                    } else {
                        -1
                    };
                    if self.reaped <= 512 {
                        eprintln!(
                            "VMApple | tss55_wait parent_space={} child_pid_hint={rc} wait_status={status} at={}",
                            s.id, self.now
                        );
                    }
                }
                _ => {}
            }
            if out_fd >= 0 {
                let fresh = self.install(s.id, out_fd, fresh);
                if second >= 0 {
                    self.install(s.id, second, fresh);
                }
                object = fresh.object;
                if s.startup_hint() == "syslogd" {
                    self.progress.descriptor(&c, out_fd, second, fresh);
                }
            }
        }
        if c.op == "close" && error == 0 && s.startup_hint() == "syslogd" {
            self.progress.descriptor(&c, c.fd, -1, c.desc);
        }
        self.progress.returned(&c, self.now, rc, error);
        self.end_probe(&c, ram, live, rc, error);
        self.check_return(&c, rc, error);
        self.dependency(&c, ram, live, rc, error, out_fd);
        if c.logged {
            eprintln!(
                "VMApple | tss55_return seq={} space={} thread={} op={} fd={} out_fd={out_fd} second={second} object={object} rc={rc} error={error} at={} elapsed={}",
                c.seq,
                s.id,
                c.thread,
                c.op,
                c.fd,
                self.now,
                self.now.saturating_sub(c.start)
            );
        }
    }

    pub(super) fn report(&self, finish: bool) {
        eprintln!(
            "VMApple | TSS55 net_services calls={} sockets={} ioctls={} errors={}",
            self.net_calls, self.net_sockets, self.net_ioctl, self.net_errors
        );
        self.report_boot(finish);
        self.report_pressure(finish);
        self.progress.report(&self.pending, self.now, finish);
        let mut pending = 0;
        let mut reads = 0;
        let mut sockets = 0;
        let mut oldest = 0;
        for c in self.pending.values() {
            if watched(c.space.startup_hint()) {
                pending += 1;
                if c.op == "read" || c.op == "readv" {
                    reads += 1;
                    sockets += u64::from(c.desc.kind == "unix");
                }
                oldest = oldest.max(self.now.saturating_sub(c.start));
                if finish || pending <= 8 && self.now.saturating_sub(c.start) > 10_000_000 {
                    c.log("unpaired", self.now);
                }
            } else if finish {
                c.log("unpaired", self.now);
            }
        }
        eprintln!(
            "VMApple | TSS55 IPC reads={} writes={} unix_connects={} errors={} pending={pending} pending_reads={reads} unix_reads={sockets} oldest={oldest}",
            self.reads, self.writes, self.unix, self.errors
        );
        eprintln!(
            "VMApple | TSS55 sessions daemon={} ui={} activation={} policy={} network={} display={} unknown={} rotated={}",
            self.daemon,
            self.gui,
            self.activation,
            self.policy,
            self.net,
            self.display,
            self.unidentified,
            self.rotated
        );
        eprintln!(
            "VMApple | TSS55 lifecycle calls={} returns={} mach={} wait_results={} nonzero={} missed={} at={}",
            self.seq, self.returned, self.mach, self.reaped, self.exits, self.lost, self.now
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::BASE;

    fn daemon() -> AddressSpace {
        AddressSpace {
            id: 81,
            pid: Some(88),
            startup_image: Some("recoveryosd"),
        }
    }
    fn complete(t: &mut Session, f: &mut Frame, r: &GuestMemory, value: u64) {
        f.pc += 4;
        f.x[0] = value;
        t.returned(daemon(), f, r, &Mmu::default());
    }

    #[test]
    fn read_follows_connect_and_dup_but_not_close_or_fd_reuse() {
        let r = GuestMemory::allocate(PAGE as usize);
        let m = Mmu::default();
        let mut f = Frame::default();
        let mut t = Session::default();
        f.x[0] = 1;
        t.call(daemon(), &f, &r, &m, SYS_SOCKET);
        complete(&mut t, &mut f, &r, 7);
        let object = t.fds[&(81, 7)].object;
        r.write_at(0, b"\x09\x01/socka\0").unwrap();
        f.x[1] = BASE;
        f.x[2] = 9;
        t.call(daemon(), &f, &r, &m, SYS_CONNECT);
        complete(&mut t, &mut f, &r, 0);
        f.x[0] = 7;
        t.call(daemon(), &f, &r, &m, 41);
        complete(&mut t, &mut f, &r, 8);
        t.clock(200);
        t.call(daemon(), &f, &r, &m, 396);
        let c = t.pending[&(81, 0)];
        assert_eq!(
            (c.op, c.desc.kind, c.desc.object, c.endpoint),
            ("read", "unix", object, 1)
        );
        f.pc += 4;
        f.tpidrro_el0 = 1;
        t.returned(daemon(), &f, &r, &m);
        assert_eq!(t.pending.len(), 1);
        f.tpidrro_el0 = 0;
        f.x[31] = 32;
        t.returned(daemon(), &f, &r, &m);
        assert_eq!(t.pending.len(), 1);
        f.x[31] = 0;
        t.clock(80_000_000);
        t.report(true);
        t.returned(daemon(), &f, &r, &m);
        assert!(t.pending.is_empty());
        t.call(daemon(), &f, &r, &m, 6);
        complete(&mut t, &mut f, &r, 0);
        assert!(!t.fds.contains_key(&(81, 8)));
        t.call(daemon(), &f, &r, &m, 5);
        complete(&mut t, &mut f, &r, 8);
        assert_ne!(t.fds[&(81, 8)].object, object);
        assert_eq!(t.fds[&(81, 8)].endpoint, 0);
        assert_eq!(t.fds[&(81, 7)].object, object);
    }

    #[test]
    fn failed_connect_does_not_label_unknown_fd_and_restarts_do_not_fake_waits() {
        let r = GuestMemory::allocate(PAGE as usize);
        let mut f = Frame::default();
        let mut t = Session::default();
        f.x[0] = 7;
        f.x[1] = u64::MAX;
        f.x[2] = 9;
        t.call(daemon(), &f, &r, &Mmu::default(), 98);
        f.nzcv[2] = 1;
        complete(&mut t, &mut f, &r, 2);
        assert!(t.fds.is_empty());
        assert_eq!(t.errors, 1);
        t.call(daemon(), &f, &r, &Mmu::default(), 3);
        t.call(daemon(), &f, &r, &Mmu::default(), 20);
        assert!(t.pending.is_empty());
        assert_eq!(t.lost, 1);
    }

    #[test]
    fn conflicting_pid_invalidates_the_cached_image() {
        let r = GuestMemory::allocate(PAGE as usize);
        let mut f = Frame::default();
        let m = Mmu::default();
        let mut t = UserspaceTrace::default();
        t.enter(&r, &m, &f, 0);
        t.current_space.startup_image = Some("xpcproxy");
        t.current_space.pid = Some(72);
        t.roots.insert(0, t.current_space);
        f.x[16] = SYS_GETPID as u64;
        t.record_svc(&f, &r, &m);
        f.x[0] = 98;
        f.pc += 4;
        t.enter(&r, &m, &f, 10);
        assert_eq!(t.current_space.pid, Some(98));
        assert_eq!(t.current_space.startup_image, None);
        assert_eq!(t.current_space.id, 2);
        assert_eq!(t.session.rotated, 1);
    }

    #[test]
    fn new_loader_stack_on_a_recycled_root_replaces_proxy() {
        let r = GuestMemory::allocate(PAGE as usize);
        let mut f = Frame::default();
        let mut m = Mmu::default();
        let mut t = UserspaceTrace::default();
        f.x[31] = BASE;
        r.write_at(128, b"executable_path=/usr/libexec/xpcproxy\0")
            .unwrap();
        // Empty argv and env each have their own NULL terminator.
        r.write_plain(24, &0u64).unwrap();
        r.write_plain(32, &(BASE + 128)).unwrap();
        t.enter(&r, &m, &f, 1);
        assert_eq!(t.current_space.startup_hint(), "xpcproxy");
        m.ttbr[0] = BASE + PAGE;
        f.x[31] = 0;
        t.enter(&r, &m, &f, 2);
        m.ttbr[0] = 0;
        f.x[31] = BASE;
        r.write_at(128, b"executable_path=/usr/libexec/recoveryosd\0")
            .unwrap();
        t.enter(&r, &m, &f, 3);
        assert_eq!(t.current_space.startup_hint(), "recoveryosd");
        assert_eq!(t.session.rotated, 1);
        assert_eq!(t.session.daemon, 1);
    }

    #[test]
    fn proxy_job_matches_spawn_and_only_recognizes_known_labels() {
        let r = GuestMemory::allocate(PAGE as usize);
        let m = Mmu::default();
        let mut t = Session::default();
        r.write_plain(8, &(BASE + 64)).unwrap();
        r.write_at(64, b"com.apple.WindowServer\0").unwrap();
        assert_eq!(t.job(&r, &m, BASE), (1, "WindowServer"));
        assert_eq!(t.job(&r, &m, BASE), (1, "WindowServer"));
        r.write_at(64, b"com.apple.WindowServer.private\0").unwrap();
        assert_eq!(t.job(&r, &m, BASE), (2, "other"));
        assert_eq!(t.job(&r, &m, u64::MAX), (0, "unknown"));
    }

    #[test]
    fn mach_header_is_decoded_without_payload_access() {
        let r = GuestMemory::allocate(PAGE as usize);
        let mut f = Frame::default();
        let mut t = Session::default();
        f.x[0] = u64::MAX;
        f.x[1] = 3;
        f.x[3] = 11;
        f.x[4] = 12 << 32;
        f.x[5] = 13 << 32;
        t.call(daemon(), &f, &r, &Mmu::default(), -47);
        assert_eq!(t.pending[&(81, 0)].mach, (11, 13, 12));
        t.retire(daemon(), "exit");
        assert!(t.pending.is_empty());
    }
}
