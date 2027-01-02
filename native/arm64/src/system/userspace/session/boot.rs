//! TSS56 boot dependencies. Process and endpoint numbers belong to a
//! single trace. Only successful calls establish descriptor relationships.
use super::*;
use std::time::Instant;

#[derive(Default)]
pub(super) struct Boot {
    listeners: BTreeMap<usize, (u64, i32)>,
    parents: BTreeMap<u32, (u64, u32, u64)>,
    // PID -> systemkeychain address-space ID. Carry membership through
    // fork, shell intermediaries and exec, even without an image label.
    family: BTreeMap<u32, u64>,
    descendants: u64,
    spawns: BTreeSet<u64>,
    list_requests: u64,
    list_pids: BTreeMap<u32, u64>,
    list_ok: u64,
    list_failed: u64,
    focus: usize,
    connects: u64,
    accepts: u64,
    reads: u64,
    replies: u64,
    eof: u64,
    writes: u64,
    sec_entries: u64,
    sec_exits: u64,
    sec_failures: u64,
    pub(super) sec_calls: u64,
    sec_errors: u64,
    pub(super) securityd_calls: u64,
    boot_jobs: u64,
    waits: u64,
    forks: u64,
    imports: u64,
    media: u64,
    media_errors: u64,
    en_media: u64,
    en_errors: u64,
    en_flags: u64,
    active: u64,
    en_set: u64,
    en_set_up: u64,
    en_addr: u64,
    en_failed: u64,
    config_en: u64,
    en_slow: u64,
    en_up: u64,
    net_events: u64,
    socket_events: u64,
    focus_events: u64,
    rights_events: u64,
    ancestry: u64,
    milestones: u64,
    security_start: BTreeMap<u64, Instant>,
}

fn sampled(n: u64, cap: u64) -> bool {
    n <= cap || n.is_power_of_two()
}

// Accept bounded ASCII system identifiers only. No path components,
// argument strings, shell snippets or user directories in the trace.
fn identifier(bytes: &[u8]) -> Option<&str> {
    if bytes.is_empty()
        || bytes.len() > 80
        || !bytes[0].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return None;
    }
    std::str::from_utf8(bytes).ok()
}

fn executable(path: &[u8]) -> Option<&str> {
    let path = path.strip_prefix(b"/").unwrap_or(path);
    if ![
        b"System/Library/".as_slice(),
        b"usr/libexec/",
        b"usr/sbin/",
        b"usr/bin/",
        b"sbin/",
        b"bin/",
        b"System/Applications/",
        b"usr/local/libexec/",
    ]
    .iter()
    .any(|prefix| path.starts_with(prefix))
        || path.split(|&v| v == b'/').any(|p| p == b"..")
    {
        return None;
    }
    identifier(path.rsplit(|&v| v == b'/').next()?)
}

fn socket_label(path: &[u8]) -> &str {
    let path = path
        .strip_prefix(b"/private/")
        .or_else(|| path.strip_prefix(b"/"))
        .unwrap_or_default();
    path.strip_prefix(b"var/run/")
        .and_then(identifier)
        .unwrap_or("other")
}

fn script(path: &[u8]) -> Option<&str> {
    let path = path.strip_prefix(b"/")?;
    if !(path.starts_with(b"etc/")
        || path.starts_with(b"private/etc/")
        || path.starts_with(b"usr/libexec/")
        || path.starts_with(b"System/Library/"))
    {
        return None;
    }
    if path.split(|&v| v == b'/').any(|p| p == b"..") {
        return None;
    }
    let leaf = identifier(path.rsplit(|&v| v == b'/').next()?)?;
    (leaf == "rc" || leaf.starts_with("rc.") || leaf.ends_with(".sh")).then_some(leaf)
}

fn security_command(arg: &[u8]) -> &'static str {
    // Match a verb, never record its operands or an unrecognized argument.
    const VERBS: &[&str] = &[
        "list-keychains",
        "default-keychain",
        "login-keychain",
        "create-keychain",
        "unlock-keychain",
        "lock-keychain",
        "set-keychain-settings",
        "set-keychain-password",
        "find-certificate",
        "find-identity",
        "find-key",
        "find-generic-password",
        "find-internet-password",
        "add-trusted-cert",
        "add-certificates",
        "verify-cert",
        "trust-settings-import",
        "trust-settings-export",
        "trust-settings-reset",
        "trust-settings-dump",
        "import",
        "export",
        "authorize",
        "authorizationdb",
        "execute-with-privileges",
        "show-keychain-info",
        "dump-keychain",
        "error",
        "cms",
        "create-keypair",
        "delete-keychain",
        "set-key-partition-list",
        "smartcards",
        "system-keychain",
        "system-keychain-check",
    ];
    VERBS
        .iter()
        .copied()
        .find(|verb| verb.as_bytes() == arg)
        .unwrap_or("other")
}

fn first_operand(ram: &GuestMemory, m: &Mmu, argv: u64, security: bool) -> Option<Vec<u8>> {
    if argv == 0 {
        return None;
    }
    for slot in 1..=4 {
        let p = pointer(ram, m, argv.checked_add(slot * 8)?)?;
        if p == 0 {
            return None;
        }
        let value = cstring(ram, m, p)?;
        if security && matches!(value.as_slice(), b"-v" | b"-q" | b"-l" | b"-R") {
            continue;
        }
        return Some(value);
    }
    None
}

pub(super) fn focus_image(name: &str) -> bool {
    matches!(
        name,
        "recoveryosd"
            | "recoveryos_agent"
            | "security"
            | "securityd"
            | "trustd"
            | "secd"
            | "SecurityAgent"
            | "authd"
            | "bootpolicyd"
            | "bootpolicyhelper"
            | "mobileactivationd"
    )
}

pub(super) fn socket_op(op: &str) -> bool {
    matches!(
        op,
        "bind"
            | "connect"
            | "listen"
            | "accept"
            | "getsockname"
            | "getpeername"
            | "makefd"
            | "makeport"
            | "recvmsg"
            | "sendmsg"
    )
}

impl Session {
    pub(super) fn image_event(
        &mut self,
        s: AddressSpace,
        path: Option<&[u8]>,
        id: usize,
        job: usize,
    ) {
        self.check_entry(s);
        let name = s.startup_hint();
        if name == "security" {
            self.boot.sec_entries += 1;
            if self.boot.security_start.len() < LIMIT {
                self.boot.security_start.insert(s.id, Instant::now());
            }
        }
        let role = match name {
            "mobileassetd" => "asset",
            "security" | "securityd" | "trustd" | "secd" => "security",
            _ => class(name),
        };
        if role != "other" || focus_image(name) || matches!(name, "security" | "sh" | "bash") {
            self.boot.milestones += 1;
        }
        if sampled(s.id, 1024)
            || (matches!(
                role,
                "security" | "activation" | "daemon" | "display" | "policy" | "helper" | "ui"
            ) && sampled(self.boot.milestones, 2048))
        {
            let binary = path.and_then(executable).unwrap_or("other");
            let label = self.job_label(job);
            eprintln!(
                "VMApple | tss56_image space={} executable={id} system_image={binary} role={role} job={job} service={label} at={}",
                s.id, self.now
            );
        }
    }

    pub(super) fn job_label(&self, job: usize) -> &str {
        if job == 0 {
            return "none";
        }
        self.names
            .iter()
            .find(|(_, id)| **id == job)
            .and_then(|(name, _)| name.strip_prefix(b"com.apple."))
            .and_then(identifier)
            .unwrap_or("other")
    }

    pub(super) fn launch_event(
        &mut self,
        s: AddressSpace,
        f: &Frame,
        ram: &GuestMemory,
        m: &Mmu,
        target: &str,
        path: Option<&[u8]>,
        job: usize,
        seq: u64,
    ) {
        let argv = if f.x[16] as i32 == SYS_POSIX_SPAWN {
            f.x[3]
        } else {
            f.x[1]
        };
        let binary = path.and_then(executable).unwrap_or("other");
        let mut action = "none";
        let operand;
        if target == "security" {
            operand = first_operand(ram, m, argv, true);
            action = operand.as_deref().map_or("unavailable", security_command);
        } else if target == "systemkeychain" {
            action = match first_operand(ram, m, argv, false).as_deref() {
                Some(b"-C") => "create",
                _ => "service_or_other",
            };
        } else if target == "security-checksystem" {
            action = "check_script";
        } else if matches!(target, "sh" | "bash" | "zsh") {
            operand = first_operand(ram, m, argv, false);
            action = match operand.as_deref() {
                Some(b"-c") => "inline",
                Some(p) => script(p).unwrap_or("other"),
                None => "unavailable",
            };
        } else if let Some(script) = path.and_then(script) {
            action = script;
        }
        self.check_launch(seq, target, action);
        if target == "security" && action == "list-keychains" {
            self.boot.list_requests += 1;
            // Exec preserves the PID. For spawn, associate only after a
            // successful parent return names the child and matching sequence.
            if f.x[16] as i32 == SYS_POSIX_SPAWN {
                if self.boot.spawns.len() < LIMIT {
                    self.boot.spawns.insert(seq);
                }
            } else if let Some(pid) = s.pid
                && self.boot.list_pids.len() < LIMIT
            {
                self.boot.list_pids.insert(pid, seq);
            }
        }
        let label = self.job_label(job);
        eprintln!(
            "VMApple | tss56_launch seq={seq} space={} caller_pid={} job={job} service={label} system_image={binary} action={action} at={}",
            s.id,
            s.pid.unwrap_or(0),
            self.now
        );
        self.boot.boot_jobs += 1;
    }

    pub(in super::super) fn parent(&mut self, s: AddressSpace, pid: u32, seq: u64) {
        if !(1..=99999).contains(&pid) {
            return;
        }
        let root = self.chain_root(s);
        // A new child must never inherit an old occupant's ancestry.
        self.boot.family.remove(&pid);
        self.boot.list_pids.remove(&pid);
        if self.boot.spawns.remove(&seq) && self.boot.list_pids.len() < LIMIT {
            self.boot.list_pids.insert(pid, seq);
        }
        if let Some(root) = root
            && self.boot.family.len() < LIMIT
        {
            self.boot.family.insert(pid, root);
            self.boot.descendants += 1;
            if sampled(self.boot.descendants, 128) {
                eprintln!(
                    "VMApple | tss61_child root={root} parent={} parent_space={} child={pid} spawn={seq} at={}",
                    s.pid.unwrap_or(0),
                    s.id,
                    self.now
                );
            }
        }
        if self.boot.parents.len() < LIMIT || self.boot.parents.contains_key(&pid) {
            self.boot
                .parents
                .insert(pid, (s.id, s.pid.unwrap_or(0), seq));
        } else {
            self.lost += 1;
        }
        self.boot.ancestry += 1;
        if sampled(self.boot.ancestry, 1024) {
            eprintln!(
                "VMApple | tss56_parent space={} pid={} child={pid} spawn_seq={seq} at={}",
                s.id,
                s.pid.unwrap_or(0),
                self.now
            );
        }
    }

    pub(in super::super) fn identified(&self, s: AddressSpace) {
        let Some(pid) = s.pid else {
            return;
        };
        if let Some((parent, ppid, seq)) = self.boot.parents.get(&pid)
            && sampled(s.id, 1024)
        {
            eprintln!(
                "VMApple | tss56_child space={} image={} pid={pid} parent_space={parent} parent_pid={ppid} spawn_seq={seq} at={}",
                s.id,
                s.startup_hint(),
                self.now
            );
        }
    }

    pub(super) fn leaving(&mut self, s: AddressSpace, status: Option<u8>) {
        let started = self.boot.security_start.remove(&s.id);
        if let Some(code) = status {
            if let Some(pid) = s.pid {
                let root = self.chain_root(s);
                self.boot.family.remove(&pid);
                self.boot.parents.remove(&pid);
                let list = self
                    .boot
                    .list_pids
                    .remove(&pid)
                    .filter(|_| s.startup_hint() == "security");
                if list.is_some() {
                    self.boot.list_ok += u64::from(code == 0);
                    self.boot.list_failed += u64::from(code != 0);
                }
                if root.is_some() || list.is_some() {
                    eprintln!(
                        "VMApple | tss61_child_exit root={} pid={pid} space={} image={} list_seq={} code={code} at={}",
                        root.unwrap_or(0),
                        s.id,
                        s.startup_hint(),
                        list.unwrap_or(0),
                        self.now
                    );
                }
            }
            if s.startup_hint() == "security" {
                self.boot.sec_exits += 1;
                self.boot.sec_failures += u64::from(code != 0);
                if sampled(self.boot.sec_exits, 128) {
                    eprintln!(
                        "VMApple | tss56_security_exit space={} pid={} status={code} elapsed_ms={} at={}",
                        s.id,
                        s.pid.unwrap_or(0),
                        started.map_or(0, |t| t.elapsed().as_millis()),
                        self.now
                    );
                }
            }
        }
    }
}

// Darwin LP64 msghdr has its control pointer at byte 32. Inspect only
// bounded SCM_RIGHTS descriptor metadata, never iovecs or other messages.
fn rights(ram: &GuestMemory, m: &Mmu, header: u64) -> Option<Vec<i32>> {
    let mut h = [0; 16];
    read_ram(ram, m, header.checked_add(32)?, &mut h)?;
    let base = u64::from_le_bytes(h[..8].try_into().ok()?);
    let len = u32::from_le_bytes(h[8..12].try_into().ok()?) as usize;
    if !(16..=4096).contains(&len) || base == 0 {
        return None;
    }
    let mut fds = Vec::new();
    let mut offset = 0;
    for _ in 0..8 {
        if offset + 12 > len {
            break;
        }
        let mut b = [0; 12];
        let ptr = base.checked_add(offset as u64)?;
        read_ram(ram, m, ptr, &mut b)?;
        let size = u32::from_le_bytes(b[..4].try_into().ok()?) as usize;
        if size < 12 || size > len - offset {
            return None;
        }
        if u32::from_le_bytes(b[4..8].try_into().ok()?) == SOL_SOCKET
            && u32::from_le_bytes(b[8..].try_into().ok()?) == 1
        {
            if size % 4 != 0 {
                return None;
            }
            for pos in (12..size).step_by(4).take(16 - fds.len()) {
                let mut n = [0; 4];
                read_ram(ram, m, ptr.checked_add(pos as u64)?, &mut n)?;
                let fd = i32::from_le_bytes(n);
                if fd >= 0 {
                    fds.push(fd);
                }
            }
        }
        offset += (size + 3) & !3;
    }
    Some(fds)
}

impl Session {
    pub(super) fn endpoint_name(&self, id: usize) -> &str {
        if id == 0 {
            return "unknown";
        }
        self.names
            .iter()
            .find(|(_, v)| **v == id)
            .map_or("other", |(s, _)| socket_label(s))
    }

    pub(super) fn socket_name(&mut self, c: &Call, ram: &GuestMemory, live: &Mmu) -> usize {
        let mut len = [0; 4];
        if read_ram(ram, &diagnostic_mmu(live), c.meta[2], &mut len).is_none() {
            return 0;
        }
        let n = u32::from_le_bytes(len);
        if !(3..=106).contains(&n) {
            return 0;
        }
        let mut b = [0; 106];
        let b = &mut b[..n as usize];
        if read_ram(ram, &diagnostic_mmu(live), c.meta[1], b).is_none() || b[1] != 1 {
            return 0;
        }
        self.token(b[2..].split(|&x| x == 0).next().unwrap_or_default())
    }

    pub(super) fn dependency(
        &mut self,
        c: &Call,
        ram: &GuestMemory,
        live: &Mmu,
        rc: i32,
        error: u32,
        out_fd: i32,
    ) {
        let s = c.space;
        let name = s.startup_hint();
        if c.op == "ioctl" && class(name) == "network" {
            self.interface(c, ram, live, error);
        }
        if matches!(name, "security" | "securityd") && error != 0 {
            self.boot.sec_errors += 1;
        }
        if c.op == "fork" && error == 0 && rc > 0 {
            self.boot.forks += 1;
            self.parent(s, rc as u32, 0);
        }
        if c.op == "wait4" {
            self.boot.waits += 1;
            if sampled(self.boot.waits, 512) {
                eprintln!(
                    "VMApple | tss56_wait seq={} space={} parent={} target={} options={:#x} returned={rc} error={error} elapsed_ms={}",
                    c.seq,
                    s.id,
                    s.pid.unwrap_or(0),
                    c.meta[0] as i32,
                    c.meta[2] as u32,
                    c.age_ms()
                );
            }
        }
        if c.op == "makefd" && error == 0 && rc >= 0 {
            self.boot.imports += 1;
        }
        if matches!(c.op, "sendmsg" | "recvmsg")
            && error == 0
            && let Some(fds) = rights(ram, &diagnostic_mmu(live), c.meta[1])
        {
            for fd in fds {
                let info = if c.op == "recvmsg" {
                    self.boot.imports += 1;
                    self.install(
                        s.id,
                        fd,
                        Descriptor {
                            kind: "import",
                            backing: "import",
                            origin: c.seq,
                            ..Default::default()
                        },
                    )
                } else {
                    self.fds.get(&(s.id, fd)).copied().unwrap_or_default()
                };
                self.boot.rights_events += 1;
                if sampled(self.boot.rights_events, 512) {
                    eprintln!(
                        "VMApple | tss56_rights seq={} space={} op={} fd={fd} object={} endpoint={}",
                        c.seq, s.id, c.op, info.object, info.endpoint
                    );
                }
            }
        }
        if !tracked(c.desc) && (!socket_op(c.op) || matches!(c.op, "sendmsg" | "recvmsg")) {
            return;
        }
        let mut endpoint = c.endpoint;
        if error == 0 && matches!(c.op, "getsockname" | "getpeername") {
            endpoint = self.socket_name(c, ram, live);
            let current = self.fds.get(&(s.id, c.fd)).copied().unwrap_or_default();
            if endpoint != 0
                && current.object == c.desc.object
                && (current.endpoint == 0 || c.op == "getsockname")
            {
                self.install(
                    s.id,
                    c.fd,
                    Descriptor {
                        endpoint,
                        kind: "unix",
                        ..current
                    },
                );
            }
        }
        if error == 0 && endpoint != 0 {
            if c.op == "bind" && self.boot.listeners.len() < LIMIT {
                self.boot.listeners.insert(endpoint, (s.id, c.fd));
            }
            if c.op == "connect" && name == "recoveryosd" {
                self.boot.connects += 1;
                self.boot.focus = endpoint;
            }
            if c.op == "read" && c.length == 1 && name == "recoveryosd" {
                self.boot.replies += u64::from(rc == 1);
                self.boot.eof += u64::from(rc == 0);
            }
            if endpoint == self.boot.focus {
                self.boot.accepts += u64::from(c.op == "accept");
                self.boot.writes +=
                    u64::from(matches!(c.op, "write" | "writev" | "sendto" | "sendmsg") && rc > 0);
            }
        }
        let events = if endpoint != 0 && endpoint == self.boot.focus {
            &mut self.boot.focus_events
        } else {
            &mut self.boot.socket_events
        };
        *events += 1;
        if !sampled(*events, 768) {
            return;
        }
        let (owner, listener) = self
            .boot
            .listeners
            .get(&endpoint)
            .copied()
            .unwrap_or((0, -1));
        let path = self.endpoint_name(endpoint);
        let object = self
            .fds
            .get(&(s.id, out_fd))
            .map_or(c.desc.object, |d| d.object);
        eprintln!(
            "VMApple | tss56_socket seq={} space={} image={name} pid={} op={} fd={} out_fd={out_fd} object={object} endpoint={endpoint} socket={path} bind_space={owner} bind_fd={listener} request={} rc={rc} error={error} elapsed_ms={} at={}",
            c.seq,
            s.id,
            s.pid.unwrap_or(0),
            c.op,
            c.fd,
            c.length,
            c.age_ms(),
            self.now
        );
    }

    pub(super) fn begin(&mut self, c: &Call) {
        if c.space.startup_hint() == "recoveryosd"
            && c.op == "read"
            && c.length == 1
            && c.endpoint != 0
        {
            self.boot.focus = c.endpoint;
            self.boot.reads += 1;
            let (binder, fd) = self
                .boot
                .listeners
                .get(&c.endpoint)
                .copied()
                .unwrap_or((0, -1));
            if sampled(self.boot.reads, 128) {
                eprintln!(
                    "VMApple | tss56_focus seq={} space={} fd={} object={} endpoint={} socket={} bind_space={binder} bind_fd={fd} at={}",
                    c.seq,
                    c.space.id,
                    c.fd,
                    c.desc.object,
                    c.endpoint,
                    self.endpoint_name(c.endpoint),
                    self.now
                );
            }
        }
    }

    pub(super) fn report_boot(&self, finish: bool) {
        self.report_check();
        self.report_chain(finish);
        let t = &self.boot;
        let mut pending = 0;
        let mut cli = 0;
        let mut oldest = 0;
        let mut n = 0;
        for c in self.pending.values() {
            let image = c.space.startup_hint();
            let focus =
                image == "recoveryosd" && c.op == "read" && c.length == 1 && c.endpoint != 0;
            let monitored = check::monitor(image);
            if focus {
                pending += 1;
                oldest = oldest.max(c.age_ms());
            }
            if image == "security" {
                cli += 1;
            }
            // Preserve all final waits. Between snapshots prioritize sends,
            // the check script and its parent over idle receive loops.
            if focus
                || check::helper(image)
                || (monitored || c.op == "wait4" || c.op == "accept")
                    && (finish
                        || n < 8
                            && c.age_ms() >= 1000
                            && (c.mach.0 != 0
                                || matches!(c.op, "write" | "writev")
                                || matches!(c.selector, 95 | 408)))
            {
                n += 1;
                let target = if c.op == "wait4" { c.meta[0] as i32 } else { 0 };
                eprintln!(
                    "VMApple | tss56_outstanding seq={} image={image} space={} pid={} thread={} op={} selector={} target={target} fd={} endpoint={} length={} send={} recv={} msg={} elapsed_ms={} at={}",
                    c.seq,
                    c.space.id,
                    c.space.pid.unwrap_or(0),
                    c.thread,
                    c.op,
                    c.selector,
                    c.fd,
                    c.endpoint,
                    c.length,
                    c.mach.0,
                    c.mach.1,
                    c.mach.2,
                    c.age_ms(),
                    self.now
                );
            }
        }
        eprintln!(
            "VMApple | TSS56 socket connects={} byte_reads={} pending={pending} received={} eof={} accepts={} writes={} oldest_ms={oldest}",
            t.connects, t.reads, t.replies, t.eof, t.accepts, t.writes
        );
        eprintln!(
            "VMApple | TSS56 security entries={} exits={} nonzero={} calls={} daemon_calls={} errors={} pending={cli}",
            t.sec_entries,
            t.sec_exits,
            t.sec_failures,
            t.sec_calls,
            t.securityd_calls,
            t.sec_errors
        );
        eprintln!(
            "VMApple | TSS62 interface config_en={} set_flags={} set_up={} set_addr={} errors={} slow={}",
            t.config_en, t.en_set, t.en_set_up, t.en_addr, t.en_failed, t.en_slow
        );
        eprintln!(
            "VMApple | TSS56 interface media={} unsupported={} en_media={} en_unsupported={} en_flags={} en_up={} en_active={}",
            t.media, t.media_errors, t.en_media, t.en_errors, t.en_flags, t.en_up, t.active
        );
        eprintln!(
            "VMApple | TSS56 dependencies jobs={} forks={} parents={} waits={} imports={} milestones={}",
            t.boot_jobs, t.forks, t.ancestry, t.waits, t.imports, t.milestones
        );
    }
}

pub(super) fn tracked(d: Descriptor) -> bool {
    d.endpoint != 0 || matches!(d.kind, "accepted" | "import")
}

impl Call {
    pub(super) fn age_ms(&self) -> u128 {
        self.when.map_or(0, |t| t.elapsed().as_millis())
    }
}

fn interface_name(bytes: &[u8]) -> &str {
    let Some(end) = bytes.iter().position(|&b| b == 0) else {
        return "other";
    };
    let Ok(s) = std::str::from_utf8(&bytes[..end]) else {
        return "other";
    };
    if [
        "en", "lo", "utun", "bridge", "ap", "awdl", "llw", "gif", "stf", "p2p", "anpi", "vmenet",
        "vlan", "ipsec", "feth",
    ]
    .iter()
    .any(|prefix| {
        s.strip_prefix(prefix)
            .is_some_and(|x| (1..=4).contains(&x.len()) && x.bytes().all(|v| v.is_ascii_digit()))
    }) {
        s
    } else {
        "other"
    }
}

impl Session {
    fn interface(&mut self, c: &Call, ram: &GuestMemory, live: &Mmu, error: u32) {
        let command = c.arg as u32;
        let label = match command {
            0xc02c6948 => "SIOCGIFXMEDIA",
            0xc02c6938 => "SIOCGIFMEDIA",
            0xc0206911 => "SIOCGIFFLAGS",
            0x80206910 => "SIOCSIFFLAGS",
            0x8040691a => "SIOCAIFADDR",
            0x8020690c => "SIOCSIFADDR",
            0xc0206933 => "SIOCGIFMTU",
            _ => return,
        };
        let media = matches!(command, 0xc02c6948 | 0xc02c6938);
        let mut b = [0; 28];
        let len = if error != 0 {
            16
        } else if media {
            28
        } else {
            18
        };
        let ok = read_ram(ram, &diagnostic_mmu(live), c.meta[2], &mut b[..len]).is_some();
        let name = if ok {
            interface_name(&b[..16])
        } else {
            "unreadable"
        };
        let en = name.starts_with("en");
        let flags = if ok && error == 0 && matches!(command, 0xc0206911 | 0x80206910) {
            i32::from(u16::from_le_bytes([b[16], b[17]]))
        } else {
            -1
        };
        let status = if ok && media && error == 0 {
            i32::from_le_bytes(b[24..28].try_into().unwrap())
        } else {
            -1
        };
        let t = &mut self.boot;
        t.media += u64::from(media);
        t.media_errors += u64::from(media && error == 102);
        if en {
            t.config_en += u64::from(c.space.startup_hint() == "configd");
            t.en_set += u64::from(command == 0x80206910);
            t.en_set_up += u64::from(command == 0x80206910 && flags >= 0 && flags & 1 != 0);
            t.en_addr += u64::from(matches!(command, 0x8040691a | 0x8020690c) && error == 0);
            t.en_failed += u64::from(error != 0);
            t.en_slow += u64::from(c.age_ms() >= 1000);
        }
        t.en_media += u64::from(en && media);
        t.en_errors += u64::from(en && media && error == 102);
        t.en_flags += u64::from(en && command == 0xc0206911 && flags >= 0);
        t.en_up += u64::from(en && command == 0xc0206911 && flags >= 0 && flags & 1 != 0);
        t.active += u64::from(en && status >= 0 && status & 3 == 3);
        t.net_events += 1;
        if sampled(t.net_events, 384) {
            eprintln!(
                "VMApple | tss56_interface seq={} image={} interface={name} query={label} error={error} flags={flags} up={} running={} media_status={status} valid={} active={} at={}",
                c.seq,
                c.space.startup_hint(),
                flags >= 0 && flags & 1 != 0,
                flags >= 0 && flags & 0x40 != 0,
                status >= 0 && status & 1 != 0,
                status >= 0 && status & 3 == 3,
                self.now
            );
        }
    }
}

impl Session {
    pub(super) fn chain_root(&self, s: AddressSpace) -> Option<u64> {
        s.pid
            .and_then(|pid| self.boot.family.get(&pid).copied())
            .or_else(|| (s.startup_hint() == "systemkeychain").then_some(s.id))
    }

    fn report_chain(&self, finish: bool) {
        let mut waits = 0;
        let mut sends = 0;
        let mut oldest = 0;
        let mut read_ms = 0;
        for c in self.pending.values() {
            let age = c.age_ms();
            let root = self.chain_root(c.space);
            let image = c.space.startup_hint();
            let socket = image == "recoveryosd"
                && c.op == "read"
                && c.length == 1
                && self.endpoint_name(c.endpoint) == "systemkeychaincheck.socket";
            if !socket && root.is_none() && image != "security" {
                continue;
            }
            if socket {
                read_ms = read_ms.max(age);
            }
            waits += u64::from(root.is_some() && c.op == "wait4");
            if image == "security" && pressure::log_send(c) {
                sends += 1;
                oldest = oldest.max(age);
            }
            if finish || age >= 1000 {
                let pid = c.space.pid.unwrap_or(0);
                let parent = self.boot.parents.get(&pid).map_or(0, |p| p.1);
                let target = if c.op == "wait4" { c.meta[0] as i32 } else { 0 };
                let list = self.boot.list_pids.get(&pid).copied().unwrap_or(0);
                eprintln!(
                    "VMApple | tss61_chain root={} parent={parent} pid={pid} space={} image={image} list_seq={list} seq={} op={} selector={} target={target} object={} msg={} ms={age} at={}",
                    root.unwrap_or(0),
                    c.space.id,
                    c.seq,
                    c.op,
                    c.selector,
                    c.desc.object,
                    c.mach.2,
                    self.now
                );
            }
        }
        let b = &self.boot;
        eprintln!(
            "VMApple | TSS61 chain children={} lists={} list_ok={} list_failed={} waits={waits} security118={sends} oldest_ms={oldest} socket_ms={read_ms}",
            b.descendants, b.list_requests, b.list_ok, b.list_failed
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::BASE;

    fn space(id: u64, name: &'static str) -> AddressSpace {
        AddressSpace {
            id,
            pid: Some(id as u32),
            startup_image: Some(name),
        }
    }

    fn call(
        t: &mut Session,
        r: &GuestMemory,
        s: AddressSpace,
        n: i32,
        args: [u64; 3],
        result: i32,
    ) {
        let mut f = Frame::default();
        f.x[..3].copy_from_slice(&args);
        t.call(s, &f, r, &Mmu::default(), n);
        f.pc += 4;
        f.x[0] = result.unsigned_abs() as u64;
        if result < 0 {
            f.nzcv[2] = 1;
        }
        t.returned(s, &f, r, &Mmu::default());
    }

    #[test]
    fn follows_listener_accept_and_distinguishes_reply_from_eof() {
        let r = GuestMemory::allocate(PAGE as usize);
        let mut t = Session::default();
        let server = space(1, "launchd");
        let client = space(88, "recoveryosd");
        let address = b"\x13\x01/var/run/example\0";
        r.write_at(0, address).unwrap();
        t.token(b"unrelated");
        let len = address.len() as u64;
        call(&mut t, &r, server, 104, [5, BASE, len], 0);
        call(&mut t, &r, client, 98, [3, BASE, len], 0);
        let endpoint = t.boot.focus;
        assert_eq!(endpoint, 2);
        assert_eq!(t.boot.listeners[&endpoint], (1, 5));
        assert_eq!(t.endpoint_name(endpoint), "example");
        call(&mut t, &r, server, 30, [5, 0, 0], 7);
        assert_eq!(t.fds[&(1, 7)].endpoint, endpoint);
        let mut f = Frame::default();
        f.x[0] = 3;
        f.x[2] = 1;
        t.call(client, &f, &r, &Mmu::default(), 3);
        t.report_boot(true);
        assert_eq!((t.boot.reads, t.boot.replies), (1, 0));
        call(&mut t, &r, server, 4, [7, 0, 1], 1);
        f.pc += 4;
        f.x[0] = 1;
        t.returned(client, &f, &r, &Mmu::default());
        call(&mut t, &r, client, 3, [3, 0, 1], 0);
        call(&mut t, &r, client, 3, [3, 0, 1], -4);
        assert_eq!(
            (t.boot.accepts, t.boot.writes, t.boot.replies, t.boot.eof),
            (1, 1, 1, 1)
        );
        assert!(t.pending.is_empty());
    }

    #[test]
    fn imported_descriptor_has_no_invented_endpoint() {
        let r = GuestMemory::allocate(PAGE as usize);
        let mut t = Session::default();
        let m = Mmu::default();
        r.write_plain(32, &(BASE + 128)).unwrap();
        r.write_plain(40, &16u32).unwrap();
        r.write_plain(128, &16u32).unwrap();
        r.write_plain(132, &65535u32).unwrap();
        r.write_plain(136, &1u32).unwrap();
        r.write_plain(140, &9i32).unwrap();
        assert_eq!(rights(&r, &m, BASE), Some(vec![9]));
        call(&mut t, &r, space(122, "other"), 27, [3, BASE, 0], 1);
        let desc = t.fds[&(122, 9)];
        assert_eq!((desc.kind, desc.endpoint), ("import", 0));
        r.write_plain(128, &20u32).unwrap();
        assert!(rights(&r, &m, BASE).is_none());
        assert!(rights(&r, &m, u64::MAX).is_none());
    }

    #[test]
    fn recovery_flag_is_not_the_command() {
        let r = GuestMemory::allocate(PAGE as usize);
        r.write_plain(8, &(BASE + 128)).unwrap();
        r.write_plain(16, &(BASE + 144)).unwrap();
        r.write_at(128, b"-R\0").unwrap();
        r.write_at(144, b"show-keychain-info\0").unwrap();
        let m = Mmu::default();
        let mut t = Session::default();
        let mut f = Frame::default();
        f.x[1] = BASE;
        t.launch_event(
            space(142, "bash"),
            &f,
            &r,
            &m,
            "security",
            Some(b"/usr/bin/security"),
            0,
            1,
        );
        assert_eq!(
            first_operand(&r, &m, BASE, true).unwrap(),
            b"show-keychain-info"
        );
        assert_eq!(first_operand(&r, &m, BASE, false).unwrap(), b"-R");
    }

    #[test]
    fn security_classification_is_bounded_and_correlates_wait_target() {
        assert_eq!(security_command(b"unlock-keychain"), "unlock-keychain");
        assert_eq!(security_command(b"unknown-value"), "other");
        assert_eq!(script(b"/etc/rc.boot"), Some("rc.boot"));
        assert!(script(b"/etc/../private.sh").is_none());
        assert!(executable(b"/Users/example/tool").is_none());
        assert_eq!(socket_label(b"/tmp/private"), "other");
        let r = GuestMemory::allocate(PAGE as usize);
        let mut t = Session::default();
        let shell = space(124, "sh");
        let cli = space(161, "security");
        t.parent(shell, 161, 9);
        t.identified(cli);
        t.image_event(cli, Some(b"/usr/bin/security"), 1, 0);
        let mut f = Frame::default();
        f.x[0] = 161;
        t.call(shell, &f, &r, &Mmu::default(), 7);
        assert_eq!(t.pending[&(124, 0)].meta[0], 161);
        t.call(cli, &f, &r, &Mmu::default(), 999);
        assert_eq!(t.pending[&(161, 0)].meta, [0; 3]);
        t.report_boot(true);
        t.call(cli, &f, &r, &Mmu::default(), -47);
        t.report_boot(true);
        f.x[0] = 50;
        t.call(cli, &f, &r, &Mmu::default(), 1);
        assert_eq!(
            (t.boot.sec_entries, t.boot.sec_exits, t.boot.sec_failures),
            (1, 1, 1)
        );
        assert!(!t.boot.parents.contains_key(&161));
        assert!(!t.boot.security_start.contains_key(&161));
    }

    #[test]
    fn log_backing_follows_successful_dup_and_is_cleared_on_reuse() {
        let r = GuestMemory::allocate(PAGE as usize);
        let mut t = Session::default();
        let s = space(141, "syslogd");
        r.write_at(128, b"/private/var/log/asl/StoreData\0")
            .unwrap();
        call(&mut t, &r, s, 398, [BASE + 128, 0, 0], 5);
        let store = t.fds[&(141, 5)];
        assert_eq!(store.backing, "asl_store_data");
        assert_ne!(store.origin, 0);
        call(&mut t, &r, s, 41, [5, 0, 0], 9);
        call(&mut t, &r, s, 6, [5, 0, 0], -9);
        assert_eq!(t.fds[&(141, 5)].object, store.object);
        call(&mut t, &r, s, 6, [5, 0, 0], 0);
        assert!(!t.fds.contains_key(&(141, 5)));
        r.write_at(128, b"/Users/test/private-file\0").unwrap();
        call(&mut t, &r, s, 464, [3, BASE + 128, 0], 5);
        assert_eq!(t.fds[&(141, 5)].backing, "other");
        assert_ne!(t.fds[&(141, 5)].object, store.object);
        assert_eq!(t.fds[&(141, 9)].origin, store.origin);
        assert_eq!(t.fds[&(141, 9)].backing, "asl_store_data");
    }

    #[test]
    fn helper_chain_survives_exec_but_not_pid_reuse() {
        let r = GuestMemory::allocate(PAGE as usize);
        let mut t = Session::default();
        t.parent(space(121, "systemkeychain"), 122, 170);
        t.parent(space(122, "bash"), 160, 0);
        t.parent(space(160, "unknown"), 161, 0);
        let mut child = space(161, "unknown");
        assert_eq!(t.chain_root(child), Some(121));
        let mut f = Frame::default();
        f.x[1] = BASE;
        r.write_at(8, &(BASE + 128).to_le_bytes()).unwrap();
        r.write_at(128, b"list-keychains\0").unwrap();
        t.launch_event(child, &f, &r, &Mmu::default(), "security", None, 0, 219);
        t.retire(child, "image_changed");
        child.id = 282;
        child.startup_image = Some("security");
        assert_eq!(t.chain_root(child), Some(121));
        assert_eq!(t.boot.list_pids[&161], 219);
        t.call(child, &f, &r, &Mmu::default(), SYS_EXIT);
        assert_eq!((t.boot.list_ok, t.boot.list_failed), (1, 0));
        t.parent(space(1, "launchd"), 161, 0);
        assert!(t.chain_root(child).is_none());
        t.leaving(child, Some(9));
        assert_eq!(t.boot.list_failed, 0);
        t.parent(space(1, "launchd"), 160, 0);
        assert!(t.chain_root(space(160, "unknown")).is_none());
    }

    #[test]
    fn media_errors_are_attributed_to_the_queried_interface() {
        let r = GuestMemory::allocate(PAGE as usize);
        let mut t = Session::default();
        let s = space(24, "configd");
        r.write_at(0, b"lo0\0").unwrap();
        call(&mut t, &r, s, 54, [4, 0xc02c6948, BASE], -102);
        assert_eq!((t.boot.media_errors, t.boot.en_errors), (1, 0));
        r.write_at(0, b"en0\0").unwrap();
        call(&mut t, &r, s, 54, [4, 0xc02c6948, BASE], -102);
        r.write_plain(24, &3u32).unwrap();
        call(&mut t, &r, s, 54, [4, 0xc02c6938, BASE], 0);
        r.write_plain(16, &0x41u16).unwrap();
        call(&mut t, &r, s, 54, [4, 0xc0206911, BASE], 0);
        assert_eq!(
            (
                t.boot.en_media,
                t.boot.en_errors,
                t.boot.active,
                t.boot.en_up
            ),
            (2, 1, 1, 1)
        );
    }
}
