//! Bounded launch evidence. A spawn target, a PID match and a verified
//! executable stack are different observations. Never promote the first two
//! into a confirmed WindowServer entry.
use super::*;

const LIMIT: usize = 96;
const SETEXEC: u16 = 0x0040;

pub(super) fn recovery(name: &str) -> bool {
    matches!(
        name,
        "RecoveryOSAssistant"
            | "RecoveryAssistant"
            | "RecoveryOSUI"
            | "MacOSXInstaller"
            | "macOS Installer"
            | "OSInstallerLoginSession"
            | "OSInstallerProgress"
            | "recoveryosd"
            | "recoveryos_agent"
            | "Recovery"
            | "RecoveryOS"
            | "Recovery Assistant"
            | "RecoveryUIService"
            | "Recovery Assistant Service"
            | "RecoveryOSLauncher"
            | "macOS Recovery"
            | "RecoveryOSInstaller"
            | "RecoveryOSUpdateBrain"
            | "macOS Utilities"
            | "Installer"
            | "OSInstaller"
            | "OSInstallerSetup"
            | "OSInstallersetupd"
            | "osinstallersetupd"
            | "Install macOS"
            | "InstallAssistant"
            | "Setup Assistant"
            | "loginwindow"
            | "Disk Utility"
            | "ActivationUI"
            | "Activate Mac"
            | "Mac Activation"
            | "Language Chooser"
            | "LanguageChooser"
            | "RecoveryOSUIAgent"
            | "RecoveryOSLoginSession"
            | "Recovery Utilities"
            | "Mac OS X Utilities"
            | "OSInstallerAssistant"
            | "InstallAssistant_plain"
            | "Installer Progress"
    )
}
pub(super) fn watched(name: &str) -> bool {
    name == "WindowServer" || recovery(name)
}

fn service(name: &str) -> bool {
    watched(name)
        || matches!(
            name,
            "launchd"
                | "runningboardd"
                | "launchservicesd"
                | "coreservicesd"
                | "lsd"
                | "ReportCrash"
                | "watchdogd"
                | "logd"
                | "securityd"
                | "diskarbitrationd"
                | "configd"
                | "opendirectoryd"
                | "installd"
                | "notifyd"
                | "SystemUIServer"
                | "distnoted"
                | "cfprefsd"
                | "CoreServicesUIAgent"
        )
}

// XNU user__posix_spawn_args_desc begins with size_t attr_size and
// user_addr_t attrp. Only read the leading short from _posix_spawnattr.
fn mode(ram: &GuestMemory, live: &Mmu, desc: u64) -> Option<bool> {
    if desc == 0 {
        return Some(false);
    }
    let mmu = diagnostic_mmu(live);
    let mut args = [0; 16];
    read_ram(ram, &mmu, desc, &mut args)?;
    let len = u64::from_le_bytes(args[..8].try_into().ok()?);
    if len == 0 {
        return Some(false);
    }
    let attr = u64::from_le_bytes(args[8..].try_into().ok()?);
    if len < 2 || attr == 0 {
        return None;
    }
    let mut flags = [0; 2];
    read_ram(ram, &mmu, attr, &mut flags)?;
    Some(u16::from_le_bytes(flags) & SETEXEC != 0)
}

#[derive(Clone, Copy)]
struct Attempt {
    target: &'static str,
    space: u64,
    pid: Option<u32>,
    replace: Option<bool>,
    seq: u64,
    pid_out: u64,
    pc: u64,
    sp: u64,
    checks: u8,
}

#[derive(Default)]
struct Thread {
    slot: usize,
    calls: u64,
    mach: u64,
    events: u64,
    waits: u64,
    last: i32,
    last_at: u64,
    entered_at: u64,
    returns: u64,
    failures: u64,
    pc: u64,
    sp: u64,
}

#[derive(Default)]
pub(super) struct Startup {
    launches: BTreeMap<(u64, u64), Attempt>,
    window_requests: BTreeSet<u64>,
    hints: BTreeMap<u32, (&'static str, u64)>,
    threads: BTreeMap<(u64, u64), Thread>,
    now: u64,
    seq: u64,
    lines: u64,
    agent_launches: u64,
    agent_results: u64,
    agent_failures: u64,
    agent_children: u64,
    chooser_requests: u64,
    lockout_entries: u64,
    apfs_entries: u64,
    ws_requested: u64,
    ws_setexec: u64,
    ws_errors: u64,
    ws_matches: u64,
    ws_proxy_exits: u64,
    ws_calls: u64,
    recovery_requests: u64,
    recovery_entries: u64,
    recovery_errors: u64,
    recovery_exits: u64,
    recovery_calls: u64,
    service_errors: u64,
    dropped: u64,
}

impl Startup {
    pub(super) fn sequence(&self) -> u64 {
        self.seq
    }

    pub(super) fn retire(&mut self, space: AddressSpace) {
        self.launches.retain(|_, a| a.space != space.id);
        self.window_requests.remove(&space.id);
        if let Some(pid) = space.pid {
            self.hints.remove(&pid);
        }
    }

    pub(super) fn launch(
        &mut self,
        space: AddressSpace,
        selector: i32,
        name: &'static str,
        f: &Frame,
        ram: &GuestMemory,
        mmu: &Mmu,
    ) {
        // Number every direct exec/spawn so opaque job IDs and returns
        // stay paired even for images outside the known-name table.
        self.seq += 1;
        let spawn = selector == SYS_POSIX_SPAWN;
        let replace = if spawn {
            mode(ram, mmu, f.x[2])
        } else {
            Some(true)
        };
        if space.startup_hint() == "recoveryos_agent" {
            self.agent_launches += 1;
            self.chooser_requests +=
                u64::from(matches!(name, "Language Chooser" | "LanguageChooser"));
            eprintln!(
                "VMApple | tss62_agent_launch seq={} space={} target={name} spawn={spawn} at={}",
                self.seq, space.id, self.now
            );
        }
        if name == "WindowServer" {
            self.ws_requested += 1;
            if self.window_requests.len() < LIMIT {
                self.window_requests.insert(space.id);
            }
            self.ws_setexec += u64::from(replace == Some(true));
        } else if recovery(name) {
            self.recovery_requests += 1;
        }
        if self.seq <= 256 || (watched(name) && self.seq <= 1024) || self.seq.is_power_of_two() {
            eprintln!(
                "VMApple | tss54_launch seq={} space={} caller={} pid_hint={} target={} mode={} instructions={}",
                self.seq,
                space.id,
                space.startup_hint(),
                space.pid.unwrap_or(0),
                name,
                match replace {
                    Some(true) if spawn => "setexec",
                    Some(true) => "exec",
                    Some(false) => "spawn",
                    None => "unreadable",
                },
                self.now
            );
        }
        // A later call at this site supersedes a stale match. Evict ordinary
        // launches first if many concurrent jobs enter before any returns.
        let key = (space.id, f.tpidrro_el0);
        self.launches.remove(&key);
        if self.launches.len() == LIMIT {
            if let Some((&victim, _)) = self
                .launches
                .iter()
                .min_by_key(|(_, a)| (watched(a.target), a.seq))
            {
                self.launches.remove(&victim);
            }
            self.dropped += 1;
        }
        self.launches.insert(
            key,
            Attempt {
                target: name,
                space: space.id,
                pid: space.pid,
                replace,
                seq: self.seq,
                pid_out: if spawn { f.x[0] } else { 0 },
                pc: f.pc.wrapping_add(4),
                sp: f.x[31],
                checks: 0,
            },
        );
    }

    // Only re-read a changed stack after a possible in-place exec, and only
    // for a few returns. Normal syscall returns keep the original SP.
    pub(super) fn replacing(
        &mut self,
        space: AddressSpace,
        f: &Frame,
        ram: &GuestMemory,
        mmu: &Mmu,
    ) -> bool {
        if self.launches.is_empty() || f.x[31] == 0 {
            return false;
        }
        let Some(a) = self
            .launches
            .range_mut((space.id, 0)..=(space.id, u64::MAX))
            .map(|(_, a)| a)
            .find(|a| {
                a.replace != Some(false) && a.sp != f.x[31] && a.checks < 8 && watched(a.target)
            })
        else {
            return false;
        };
        a.checks += 1;
        if startup_image_hint(ram, mmu, f.x[31]) != Some(a.target) {
            return false;
        }
        eprintln!(
            "VMApple | tss54_replace seq={} prior_space={} target={} evidence=executable_stack",
            a.seq, a.space, a.target
        );
        self.launches.retain(|_, a| a.space != space.id);
        self.window_requests.remove(&space.id);
        true
    }

    pub(super) fn entry(&mut self, s: AddressSpace) {
        let name = s.startup_hint();
        if matches!(
            name,
            "apfs.util" | "mount_apfs" | "fsck_apfs" | "recoveryos_lockout_service"
        ) {
            if name == "recoveryos_lockout_service" {
                self.lockout_entries += 1;
            } else {
                self.apfs_entries += 1;
            }
            eprintln!(
                "VMApple | tss62_dependency space={} image={name} at={}",
                s.id, self.now
            );
        }
        if recovery(name) {
            self.recovery_entries += 1;
        }
        if service(name) && (s.id <= 512 || s.id.is_power_of_two()) {
            eprintln!(
                "VMApple | tss54_entry space={} image={name} instructions={}",
                s.id, self.now
            );
        }
    }

    pub(super) fn pid(&mut self, s: AddressSpace, pid: u32) {
        let i = self
            .launches
            .iter()
            .filter(|(_, a)| a.pid == Some(pid) && a.space != s.id && a.replace == Some(true))
            .max_by_key(|(_, a)| a.seq)
            .map(|(&key, _)| key);
        let hint = if let Some(i) = i {
            self.launches.remove(&i).map(|a| {
                self.window_requests.remove(&a.space);
                (a.target, a.seq)
            })
        } else {
            self.hints.remove(&pid)
        };
        if let Some((name, seq)) = hint {
            let stack = s.startup_hint();
            let agreement = if stack == name {
                "matched"
            } else if matches!(stack, "unknown" | "xpcproxy") {
                "pid_only"
            } else {
                "conflict"
            };
            if agreement != "conflict" && watched(name) {
                self.ws_matches += u64::from(name == "WindowServer");
                if self.hints.len() < LIMIT {
                    self.hints.insert(pid, (name, seq));
                }
            }
            if seq <= 1024 || seq.is_power_of_two() {
                eprintln!(
                    "VMApple | tss54_pid seq={seq} space={} pid_hint={pid} requested={name} stack={stack} evidence={agreement}",
                    s.id
                );
            }
        }
    }

    pub(super) fn returned(
        &mut self,
        s: AddressSpace,
        f: &Frame,
        ram: &GuestMemory,
        live: &Mmu,
    ) -> Option<(u32, u64)> {
        let mut spawned = None;
        let key = (s.id, f.tpidrro_el0);
        if self
            .launches
            .get(&key)
            .is_some_and(|a| a.pc == f.pc && a.sp == f.x[31])
            && let Some(a) = self.launches.remove(&key)
        {
            let err = if f.nzcv[2] == 0 {
                0
            } else if (1..=255).contains(&f.x[0]) {
                f.x[0]
            } else {
                256
            };
            let mut child = 0;
            if err == 0 && a.replace == Some(false) && a.pid_out != 0 {
                let mut out = [0; 4];
                if read_ram(ram, &diagnostic_mmu(live), a.pid_out, &mut out).is_some() {
                    let pid = u32::from_le_bytes(out);
                    if (1..=99999).contains(&pid) {
                        child = pid;
                        spawned = Some((pid, a.seq));
                        if watched(a.target) && self.hints.len() < LIMIT {
                            self.hints.insert(pid, (a.target, a.seq));
                        }
                    }
                }
            }
            if s.startup_hint() == "recoveryos_agent" {
                self.agent_results += 1;
                self.agent_failures += u64::from(err != 0);
                self.agent_children += u64::from(child != 0);
                eprintln!(
                    "VMApple | tss62_agent_result seq={} space={} target={} child={child} error={err} at={}",
                    a.seq, s.id, a.target, self.now
                );
            }
            if err != 0 {
                self.ws_errors += u64::from(a.target == "WindowServer");
                self.recovery_errors += u64::from(recovery(a.target));
                self.service_errors += u64::from(service(a.target) || a.target == "xpcproxy");
            }
            if a.seq <= 512 || a.seq.is_power_of_two() {
                eprintln!(
                    "VMApple | tss54_return seq={} target={} space={} child_pid_hint={child} errno={err} instructions={}",
                    a.seq, a.target, s.id, self.now
                );
            }
        }
        if !self.threads.is_empty()
            && let Some(t) = self.threads.get_mut(&(s.id, f.tpidrro_el0))
        {
            t.entered_at = self.now;
            if t.pc == f.pc && t.sp == f.x[31] && t.pc != 0 {
                t.pc = 0;
                t.returns += 1;
                if t.last > 0 && f.nzcv[2] != 0 && (1..=255).contains(&f.x[0]) {
                    t.failures += 1;
                    if t.failures <= 4 || t.failures.is_power_of_two() {
                        eprintln!(
                            "VMApple | tss54_errno space={} thread={} selector={} errno={} count={} instructions={}",
                            s.id, t.slot, t.last, f.x[0], t.failures, self.now
                        );
                    }
                }
            }
        }
        spawned
    }

    pub(super) fn clock(&mut self, now: u64) {
        self.now = now;
    }

    pub(super) fn svc(&mut self, s: AddressSpace, selector: i32, f: &Frame) {
        let active = s.startup_hint();
        let pending = if active == "xpcproxy" || active == "unknown" {
            self.launches
                .get(&(s.id, f.tpidrro_el0))
                .filter(|a| watched(a.target) && a.replace != Some(false))
                .map(|a| a.target)
        } else {
            None
        };
        let inferred = s
            .pid
            .and_then(|pid| self.hints.get(&pid))
            .map(|p| p.0)
            .or(pending);
        let name = if watched(active) || !matches!(active, "unknown" | "xpcproxy") {
            active
        } else {
            inferred.unwrap_or(active)
        };
        if selector == SYS_EXIT {
            let status = f.x[0] as u8;
            let requested_window = self.window_requests.remove(&s.id);
            self.ws_proxy_exits += u64::from(active == "xpcproxy" && requested_window);
            self.recovery_exits += u64::from(recovery(name));
            if (service(name) || active == "xpcproxy") && self.lines < 512 {
                self.lines += 1;
                eprintln!(
                    "VMApple | tss54_exit space={} pid_hint={} stack={active} candidate={name} requested_window={requested_window} status={status} instructions={}",
                    s.id,
                    s.pid.unwrap_or(0),
                    self.now
                );
            }
            self.launches.retain(|_, a| a.space != s.id);
            if let Some(pid) = s.pid {
                self.hints.remove(&pid);
            }
        }
        if !watched(name) && name != "launchd" {
            return;
        }
        self.ws_calls += u64::from(name == "WindowServer");
        self.recovery_calls += u64::from(recovery(name));
        let slot = self.threads.len() + 1;
        let key = (s.id, f.tpidrro_el0);
        if slot > LIMIT && !self.threads.contains_key(&key) {
            return;
        }
        let t = self.threads.entry(key).or_insert_with(|| Thread {
            slot,
            ..Default::default()
        });
        t.calls += 1;
        t.last = selector;
        t.last_at = self.now;
        t.pc = f.pc.wrapping_add(4);
        t.sp = f.x[31];
        t.mach += u64::from(selector < 0);
        t.events += u64::from(matches!(selector, 363 | 369 | 374 | 375));
        t.waits += u64::from(matches!(
            selector,
            SYS_WAIT4 | SYS_WAIT4_NOCANCEL | 173 | 515 | 544
        ));
        if t.calls <= 4 || t.calls.is_power_of_two() || selector == SYS_EXIT {
            eprintln!(
                "VMApple | tss54_activity space={} pid_hint={} thread={} stack={active} candidate={name} calls={} selector={selector} returns={} errors={} mach={} events={} waits={} instructions={}",
                s.id,
                s.pid.unwrap_or(0),
                t.slot,
                t.calls,
                t.returns,
                t.failures,
                t.mach,
                t.events,
                t.waits,
                self.now
            );
        }
    }

    pub(super) fn milestones(&self) {
        eprintln!(
            "VMApple | TSS62 launch attempts={} returns={} failures={} children={} chooser_requests={} apfs_entries={} lockout_entries={}",
            self.agent_launches,
            self.agent_results,
            self.agent_failures,
            self.agent_children,
            self.chooser_requests,
            self.apfs_entries,
            self.lockout_entries
        );
    }

    pub(super) fn finish(&self) {
        for a in self.launches.values() {
            eprintln!(
                "VMApple | tss54_unpaired seq={} target={} space={} pid_hint={} stack_checks={}",
                a.seq,
                a.target,
                a.space,
                a.pid.unwrap_or(0),
                a.checks
            );
        }
        for (&(space, _), t) in &self.threads {
            eprintln!(
                "VMApple | tss54_thread space={space} thread={} calls={} returns={} errors={} mach={} events={} waits={} last={} paired={} last_svc_at={} last_entry_at={}",
                t.slot,
                t.calls,
                t.returns,
                t.failures,
                t.mach,
                t.events,
                t.waits,
                t.last,
                t.pc == 0,
                t.last_at,
                t.entered_at
            );
        }
        eprintln!(
            "VMApple | TSS54 WindowServer requests={} setexec={} errors={} pid_matches={} proxy_exits={} candidate_calls={}",
            self.ws_requested,
            self.ws_setexec,
            self.ws_errors,
            self.ws_matches,
            self.ws_proxy_exits,
            self.ws_calls
        );
        eprintln!(
            "VMApple | TSS54 Recovery requests={} entries={} errors={} exits={} candidate_calls={} service_errors={} pending={} evicted={}",
            self.recovery_requests,
            self.recovery_entries,
            self.recovery_errors,
            self.recovery_exits,
            self.recovery_calls,
            self.service_errors,
            self.launches.len(),
            self.dropped
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::BASE;

    fn proxy() -> AddressSpace {
        AddressSpace {
            id: 94,
            pid: Some(86),
            startup_image: Some("xpcproxy"),
        }
    }

    #[test]
    fn exact_spawn_flags_and_pid_match_do_not_forge_an_entry() {
        let ram = GuestMemory::allocate(PAGE as usize);
        let mmu = Mmu::default();
        let mut f = Frame::default();
        let mut state = Startup::default();
        assert_eq!(mode(&ram, &mmu, 0), Some(false));
        assert_eq!(mode(&ram, &mmu, u64::MAX), None);
        ram.write_plain(0, &128u64).unwrap();
        ram.write_plain(8, &(BASE + 128)).unwrap();
        ram.write_plain(128, &SETEXEC).unwrap();
        assert_eq!(mode(&ram, &mmu, BASE), Some(true));
        f.x[2] = BASE;
        state.launch(proxy(), SYS_POSIX_SPAWN, "WindowServer", &f, &ram, &mmu);
        let next = AddressSpace {
            id: 95,
            pid: Some(86),
            startup_image: None,
        };
        state.pid(next, 86);
        state.svc(next, -31, &f);
        assert_eq!(
            (state.ws_matches, state.ws_setexec, state.ws_calls),
            (1, 1, 1)
        );
        assert_eq!(next.startup_hint(), "unknown");
        assert!(state.launches.is_empty());
        state.svc(next, SYS_EXIT, &f);
        assert!(state.hints.is_empty());
    }

    #[test]
    fn same_root_replacement_requires_exact_image_and_a_changed_stack() {
        let ram = GuestMemory::allocate(PAGE as usize);
        let mmu = Mmu::default();
        let mut trace = UserspaceTrace::default();
        let mut f = Frame::default();
        f.x[31] = BASE + 512;
        trace.enter(&ram, &mmu, &f, 0);
        trace.startup.launch(
            trace.current_space,
            SYS_EXECVE,
            "WindowServer",
            &f,
            &ram,
            &mmu,
        );
        for (i, v) in [BASE, 1, BASE + 192, 0, 0, BASE + 128, BASE + 256, 0]
            .into_iter()
            .enumerate()
        {
            ram.write_plain(i as u64 * 8, &v).unwrap();
        }
        ram.write_at(128, b"other=key\0").unwrap();
        ram.write_at(256, b"executable_path=/System/WindowServer.extra\0")
            .unwrap();
        f.x[31] = BASE;
        trace.enter(&ram, &mmu, &f, 1);
        assert_eq!(trace.window_starts, 0);
        ram.write_at(256, b"executable_path=/System/WindowServer\0")
            .unwrap();
        trace.enter(&ram, &mmu, &f, 2);
        trace.enter(&ram, &mmu, &f, 3);
        assert_eq!(
            (
                trace.window_starts,
                trace.roots.len(),
                trace.root_order.len()
            ),
            (1, 1, 1)
        );
        assert_eq!(trace.current_space.startup_hint(), "WindowServer");
    }

    #[test]
    fn recovery_spawn_checks_thread_stack_and_output_then_retires() {
        let ram = GuestMemory::allocate(PAGE as usize);
        let mmu = Mmu::default();
        let mut s = Startup::default();
        let mut f = Frame::default();
        f.x[0] = BASE + 32;
        ram.write_plain(32, &88u32).unwrap();
        s.launch(proxy(), SYS_POSIX_SPAWN, "recoveryosd", &f, &ram, &mmu);
        f.pc += 4;
        f.tpidrro_el0 = 1;
        s.returned(proxy(), &f, &ram, &mmu);
        assert!(s.hints.is_empty());
        f.tpidrro_el0 = 0;
        f.x[31] = 8;
        s.returned(proxy(), &f, &ram, &mmu);
        assert!(s.hints.is_empty());
        f.x[31] = 0;
        s.returned(proxy(), &f, &ram, &mmu);
        assert_eq!(s.hints.get(&88), Some(&("recoveryosd", 1)));
        let child = AddressSpace {
            id: 95,
            pid: Some(88),
            startup_image: Some("recoveryosd"),
        };
        s.entry(child);
        s.svc(child, 363, &f);
        s.svc(child, SYS_EXIT, &f);
        assert_eq!(
            (
                s.recovery_requests,
                s.recovery_entries,
                s.recovery_exits,
                s.recovery_calls
            ),
            (1, 1, 1, 2)
        );
        assert_eq!(s.threads[&(95, 0)].events, 1);
        assert!(s.hints.is_empty());
    }

    #[test]
    fn launch_errors_and_proxy_exits_are_separate_and_bounded() {
        let ram = GuestMemory::allocate(PAGE as usize);
        let mmu = Mmu::default();
        let mut s = Startup::default();
        let mut f = Frame::default();
        s.launch(proxy(), SYS_EXECVE, "WindowServer", &f, &ram, &mmu);
        f.pc += 4;
        f.nzcv[2] = 1;
        f.x[0] = 2;
        s.returned(proxy(), &f, &ram, &mmu);
        f.x[0] = 253;
        s.svc(proxy(), SYS_EXIT, &f);
        assert_eq!((s.ws_errors, s.ws_proxy_exits, s.ws_calls), (1, 1, 0));
        for id in 0..(LIMIT as u64 + 1) {
            s.launch(
                AddressSpace { id, ..proxy() },
                SYS_EXECVE,
                "logd",
                &f,
                &ram,
                &mmu,
            );
        }
        assert_eq!((s.launches.len(), s.dropped), (LIMIT, 1));
    }
}
