//! Observe system keychain startup without dumping arguments, file contents,
//! key material, IPC payloads, or log messages. Do not equate an 8-bit exit
//! code with a particular OSStatus. Only the guest can complete the check.
use super::*;

#[derive(Default)]
pub(super) struct Check {
    validations: u64,
    lists: u64,
    creates: u64,
    missing: u64,
    loggers: u64,
    exits: u64,
    accepts: u64,
    closes: u64,
    events: [u64; 5],
    launches: u64,
    pub(super) file_events: u64,
    pub(super) active: BTreeMap<u64, std::time::Instant>,
}

pub(super) fn helper(name: &str) -> bool {
    matches!(
        name,
        "logger" | "systemkeychain" | "security-checksystem" | "security" | "sh" | "bash"
    )
}
pub(super) fn monitor(name: &str) -> bool {
    helper(name)
        || matches!(
            name,
            "securityd" | "logd" | "syslogd" | "configd" | "networkd" | "mDNSResponder"
        )
}

fn agent_file(path: &[u8]) -> &'static str {
    if let Some(label) = file_class(path) {
        return label;
    }
    match path.rsplit(|&x| x == b'/').next().unwrap_or_default() {
        b"Language Chooser" | b"LanguageChooser" => "chooser",
        b"recoveryos_lockout_service" => "lockout",
        b"fsck_apfs" | b"mount_apfs" | b"apfs.util" => "apfs",
        _ if path.starts_with(b"/Volumes/") => "volume",
        _ if path.starts_with(b"/dev/disk") || path.starts_with(b"/dev/rdisk") => "disk",
        _ if path.ends_with(b".plist") => "plist",
        _ => "other",
    }
}

fn file_class(path: &[u8]) -> Option<&'static str> {
    Some(match path {
        b"/Library/Keychains/System.keychain" => "system_keychain",
        b"/var/db/SystemKey" | b"/private/var/db/SystemKey" => "system_key",
        b"/var/run/systemkeychaincheck.done" | b"/private/var/run/systemkeychaincheck.done" => {
            "done"
        }
        b"/dev/null" => "dev_null",
        _ => return None,
    })
}

// Record a fixed path category at open, never the path or its contents.
// These are names supplied to open, not resolved vnodes.
fn log_backing(path: &[u8]) -> &'static str {
    let path = if path.starts_with(b"/private/") {
        &path[b"/private".len()..]
    } else {
        path
    };
    match path {
        b"/var/log/asl/StoreData" => "asl_store_data",
        b"/var/log/system.log" => "system_log",
        b"/dev/console" => "console",
        b"/dev/null" => "null",
        _ if path.starts_with(b"/var/log/asl/") => "asl",
        _ if path.starts_with(b"/var/log/") => "log",
        _ if path.starts_with(b"/var/run/") => "run",
        _ if path.starts_with(b"/dev/") => "device",
        _ if path.starts_with(b"/") => "other",
        _ => "relative",
    }
}

fn severity(raw: i32) -> &'static str {
    match raw {
        -25294 => "no_such_keychain",
        -25295 => "invalid_keychain",
        -25293 => "auth_failed",
        -25308 => "interaction_disallowed",
        50 => "ambiguous_low_byte_50",
        0 => "success",
        _ => "other",
    }
}

impl Session {
    pub(super) fn check_launch(&mut self, seq: u64, name: &str, action: &str) {
        if !helper(name) {
            return;
        }
        let c = &mut self.check;
        c.launches += 1;
        match (name, action) {
            ("security", "show-keychain-info") => c.validations += 1,
            ("security", "list-keychains") => c.lists += 1,
            ("systemkeychain", "create") => c.creates += 1,
            _ => {}
        }
        if c.launches <= 256 || c.launches.is_power_of_two() {
            eprintln!(
                "VMApple | tss57_helper seq={seq} image={name} action={action} at={}",
                self.now
            );
        }
    }

    pub(super) fn check_entry(&mut self, s: AddressSpace) {
        if !helper(s.startup_hint()) {
            return;
        }
        if self.check.active.len() < LIMIT {
            self.check.active.insert(s.id, std::time::Instant::now());
        }
        self.check.loggers += u64::from(s.startup_hint() == "logger");
    }

    pub(super) fn check_exit(&mut self, s: AddressSpace, raw: i32) {
        let name = s.startup_hint();
        if !helper(name) {
            return;
        }
        let elapsed = self
            .check
            .active
            .remove(&s.id)
            .map(|t| t.elapsed().as_millis());
        self.check.exits += u64::from(name == "logger");
        self.check.missing += u64::from(name == "security" && raw == -25294);
        let reason = if name == "security" {
            severity(raw)
        } else {
            "n_a"
        };
        eprintln!(
            "VMApple | tss57_helper_exit space={} pid={} image={name} status={} classification={reason} timed={} ms={} at={}",
            s.id,
            s.pid.unwrap_or(0),
            raw as u8,
            elapsed.is_some(),
            elapsed.unwrap_or_default(),
            self.now
        );
    }

    pub(super) fn check_path(
        &mut self,
        c: &Call,
        ram: &GuestMemory,
        live: &Mmu,
        f: &Frame,
    ) -> Option<&'static str> {
        if c.op == "open" && c.space.startup_hint() == "recoveryos_agent" {
            let at = usize::from(matches!(c.selector, 463 | 464));
            return Some(
                cstring(ram, &diagnostic_mmu(live), f.x[at])
                    .as_deref()
                    .map_or("unreadable", agent_file),
            );
        }
        if c.op == "open" && c.space.startup_hint() == "syslogd" {
            let at = matches!(c.selector, 463 | 464);
            let addr = f.x[usize::from(at)];
            return Some(
                cstring(ram, &diagnostic_mmu(live), addr)
                    .as_deref()
                    .map_or("unreadable", log_backing),
            );
        }
        if !matches!(
            c.space.startup_hint(),
            "security"
                | "securityd"
                | "systemkeychain"
                | "logger"
                | "security-checksystem"
                | "sh"
                | "bash"
        ) {
            return None;
        }
        let addr = match c.selector {
            5 | 33 | 188 | 190 | 338 | 340 | 398 => f.x[0],
            463 | 464 | 466 | 469 | 470 => f.x[1],
            _ => return None,
        };
        let Some(class) = cstring(ram, &diagnostic_mmu(live), addr)
            .as_deref()
            .and_then(file_class)
        else {
            return None;
        };
        self.check.file_events += 1;
        if self.check.file_events <= 128 || self.check.file_events.is_power_of_two() {
            eprintln!(
                "VMApple | tss57_file seq={} space={} image={} selector={} class={class}",
                c.seq,
                c.space.id,
                c.space.startup_hint(),
                c.selector
            );
        }
        Some(class)
    }

    pub(super) fn check_return(&mut self, c: &Call, rc: i32, error: u32) {
        let name = c.space.startup_hint();
        if name == "systemkeychain" && error == 0 {
            self.check.accepts += u64::from(c.op == "accept");
            self.check.closes += u64::from(c.op == "close" && c.desc.kind == "accepted");
        }
        if !monitor(name) {
            return;
        }
        let ms = c.age_ms();
        if let Some(class) = c.file_class
            && (self.check.file_events <= 128 || ms >= 1000)
        {
            eprintln!(
                "VMApple | tss57_file_result seq={} class={class} error={error} ms={ms}",
                c.seq
            );
        }
        if !helper(name) && ms < 1000 {
            return;
        }
        let group = match name {
            "logger" => 0,
            "systemkeychain" => 1,
            "security" => 2,
            "sh" | "bash" | "security-checksystem" => 3,
            _ => 4,
        };
        let n = &mut self.check.events[group];
        *n += 1;
        if *n <= 256 || n.is_power_of_two() || ms >= 1000 && *n <= 1024 {
            eprintln!(
                "VMApple | tss57_call seq={} space={} pid={} image={name} thread={} selector={} op={} fd={} errno_or_mach={error} eof={} ms={ms} at={}",
                c.seq,
                c.space.id,
                c.space.pid.unwrap_or(0),
                c.thread,
                c.selector,
                c.op,
                c.fd,
                c.op == "read" && c.length > 0 && error == 0 && rc == 0,
                self.now
            );
        }
    }

    pub(super) fn report_check(&self) {
        let t = &self.check;
        let mut logger = 0;
        let mut parent = 0;
        let mut shell = 0;
        for c in self.pending.values() {
            match c.space.startup_hint() {
                "logger" => logger += 1,
                "systemkeychain" if c.op == "wait4" => parent += 1,
                "sh" | "bash" if c.op == "wait4" => shell += 1,
                _ => {}
            }
        }
        eprintln!(
            "VMApple | TSS57 keychain checks={} lists={} create_requests={} missing_status={} accepts={} closes={} waits={parent} shell_waits={shell}",
            t.validations, t.lists, t.creates, t.missing, t.accepts, t.closes
        );
        eprintln!(
            "VMApple | TSS57 logger entries={} exits={} pending={logger}",
            t.loggers, t.exits
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::BASE;
    #[test]
    fn only_full_status_identifies_the_error() {
        assert_eq!(severity(-25294), "no_such_keychain");
        assert_ne!(severity(50), severity(-25294));
        assert_eq!(
            file_class(b"/Library/Keychains/System.keychain"),
            Some("system_keychain")
        );
        assert!(file_class(b"/Users/example/Library/Keychains/private").is_none());
    }
    #[test]
    fn logger_is_monitored_until_exit() {
        let mut session = Session::default();
        let s = AddressSpace {
            id: 282,
            pid: Some(157),
            startup_image: Some("logger"),
        };
        let m = Mmu::default();
        let r = GuestMemory::allocate(PAGE as usize);
        let mut f = Frame::default();
        session.image_event(s, Some(b"/usr/bin/logger"), 1, 0);
        f.x[0] = BASE;
        session.call(s, &f, &r, &m, 368);
        assert_eq!(session.pending[&(282, 0)].meta, [0; 3]);
        session.report_boot(true);
        f.x[0] = 0;
        session.call(s, &f, &r, &m, SYS_EXIT);
        assert_eq!((session.check.loggers, session.check.exits), (1, 1));
        assert!(session.pending.is_empty());
    }
}
