//! Focused Recovery observations. A kernel redispatch proves execution at
//! that instant. Time between dispatches includes waits and host pauses.
//! Neither a queue insertion nor the instruction that woke a thread is
//! visible at ERET. Keep those unknown rather than guessing XNU offsets.
use super::*;
use std::time::Instant;

const MAX_FOCUS: usize = 128;

pub(super) fn chooser(image: &str) -> bool {
    matches!(image, "Language Chooser" | "LanguageChooser")
}

pub(super) fn focused(image: &str) -> bool {
    chooser(image)
        || matches!(
            image,
            "syslogd"
                | "security"
                | "configd"
                | "systemkeychain"
                | "recoveryosd"
                | "recoveryos_agent"
        )
}

fn sample(n: u64) -> bool {
    n <= 16 || n.is_power_of_two() || n % 512 == 0
}

#[derive(Default)]
struct Thread {
    space: u64,
    ordinal: usize,
    dispatches: u64,
    preempted: Option<Instant>,
    last_dispatch: Option<Instant>,
    last_resume: Option<Instant>,
    resumes: u64,
    last_call: u64,
    last_selector: i32,
    last_return: u64,
    last_receive: u64,
    receive_port: u32,
    last_switch_out: Option<Instant>,
    last_write: u64,
    next_selector: Option<i32>,
    next_seq: u64,
    after_receive: Option<Instant>,
}

#[derive(Clone, Copy, Default)]
pub(super) struct Observation {
    token: u64,
    dispatches: u64,
    main: bool,
    kind: &'static str,
    sample: bool,
}

#[derive(Default)]
pub(super) struct Progress {
    // Separate capacity from the general TLS dictionary, which filled before
    // Language Chooser started in TSS59. Never emit TPIDR or TLS values.
    threads: BTreeMap<u64, Thread>,
    next: usize,
    main: BTreeMap<u64, u64>,
    pub(super) entries: u64,
    pub(super) main_calls: u64,
    log_calls: u64,
    log_returns: u64,
    loop_calls: u64,
    loop_returns: u64,
    pub(super) candidates: u64,
    rx: u64,
    rx_returns: u64,
    writes: u64,
    write_returns: u64,
    pub(super) dispatches: u64,
    resumed: u64,
    max_irq_ms: u128,
    dropped: u64,
    selected: u64,
    fd_changes: u64,
    missed_calls: u64,
    reacquired: u64,
    peak_rearm_ms: u128,
    agent_events: u64,
    agent_main: u64,
    agent_returns: u64,
    agent_slow: u64,
    terminations: u64,
    parks: u64,
    tls_changes: u64,
    first_window: Option<(u64, u64, u64)>,
    unknown_writes: u64,
}

fn graphics() -> [u64; 8] {
    pvg::runtime::capture_trace::progress()
}

impl Progress {
    pub(super) fn entry(&mut self, s: AddressSpace, f: &Frame, now: u64) {
        if s.startup_hint() == "recoveryos_agent" && self.main.len() < MAX_FOCUS {
            self.main.insert(s.id, f.tpidr_el1);
            eprintln!(
                "VMApple | tss62_agent_entry space={} token_known={} at={now}",
                s.id,
                f.tpidr_el1 != 0
            );
        }
        if chooser(s.startup_hint()) {
            self.entries += 1;
            if self.main.len() < MAX_FOCUS {
                self.main.insert(s.id, f.tpidr_el1);
            }
            let [maps, draws, presents, mid, ..] = graphics();
            eprintln!(
                "VMApple | tss60_chooser_entry space={} token_known={} maps={maps} draws={draws} presents={presents} mid={mid} at={now}",
                s.id,
                f.tpidr_el1 != 0
            );
        }
    }

    pub(super) fn watching(&self) -> bool {
        !self.main.is_empty()
    }

    pub(super) fn terminate(&mut self, s: AddressSpace, token: u64) {
        self.terminations += 1;
        if token == 0 {
            return;
        }
        if self.threads.get(&token).is_some_and(|t| t.space == s.id) {
            self.threads.remove(&token);
        }
        if self.main.get(&s.id) == Some(&token) {
            self.main.remove(&s.id);
        }
    }

    pub(super) fn stale_tls(&mut self) {
        self.tls_changes += 1;
    }

    pub(super) fn retire(&mut self, space: u64) {
        self.main.remove(&space);
        self.threads.retain(|_, t| t.space != space);
    }

    pub(super) fn dispatch(&mut self, token: u64) {
        if let Some(previous) = self.threads.get_mut(&self.selected) {
            previous.last_switch_out = Some(Instant::now());
        }
        self.selected = token;
        if let Some(t) = self.threads.get_mut(&token) {
            self.dispatches += 1;
            t.dispatches += 1;
            t.last_dispatch = Some(Instant::now());
        }
    }

    pub(super) fn irq(&mut self, s: AddressSpace, f: &Frame) {
        if let Some(t) = self.threads.get_mut(&f.tpidr_el1)
            && t.space == s.id
        {
            t.preempted = Some(Instant::now());
        }
    }

    pub(super) fn resume(&mut self, s: AddressSpace, f: &Frame) {
        if !focused(s.startup_hint()) || f.tpidr_el1 == 0 {
            return;
        }
        let token = f.tpidr_el1;
        self.selected = token;
        if self.threads.get(&token).is_none_or(|t| t.space != s.id) {
            if self.threads.len() >= MAX_FOCUS {
                self.dropped += 1;
                return;
            }
            self.next += 1;
            self.threads.insert(
                token,
                Thread {
                    space: s.id,
                    ordinal: LIMIT + self.next,
                    ..Default::default()
                },
            );
        }
        let t = self.threads.get_mut(&token).unwrap();
        t.last_resume = Some(Instant::now());
        t.resumes += 1;
        if let Some(start) = t.preempted.take() {
            self.resumed += 1;
            let ms = start.elapsed().as_millis();
            self.max_irq_ms = self.max_irq_ms.max(ms);
            if ms >= 1000 {
                eprintln!(
                    "VMApple | tss60_preempted space={} thread={} return_ms={ms} dispatches={}",
                    s.id, t.ordinal, t.dispatches
                );
            }
        }
    }

    pub(super) fn begin(&mut self, c: &mut Call, f: &Frame, now: u64) {
        let image = c.space.startup_hint();
        if !focused(image) {
            return;
        }
        let token = f.tpidr_el1;
        c.observation.token = token;
        let main = token != 0 && self.main.get(&c.space.id) == Some(&token);
        let receive = c.op == "mach_msg2" && f.x[1] & 2 != 0;
        if let Some(t) = self
            .threads
            .get_mut(&token)
            .filter(|t| t.space == c.space.id)
        {
            c.thread = t.ordinal;
            c.observation.dispatches = t.dispatches;
            t.last_call = c.seq;
            t.last_selector = c.selector;
            if let Some(start) = t.after_receive {
                if t.next_selector.is_none() {
                    t.next_selector = Some(c.selector);
                    t.next_seq = c.seq;
                }
                // A receive on a different port in the same process does
                // not show another poll of the log service's receive set.
                if receive && c.mach.1 == t.receive_port {
                    self.reacquired += 1;
                    let elapsed = start.elapsed().as_millis();
                    self.peak_rearm_ms = self.peak_rearm_ms.max(elapsed);
                    if sample(self.reacquired) || elapsed >= 1000 {
                        eprintln!(
                            "VMApple | tss61_rearm thread={} received={} next={} selector={} receive={} ms={elapsed}",
                            t.ordinal,
                            t.last_receive,
                            t.next_seq,
                            t.next_selector.unwrap(),
                            c.seq
                        );
                    }
                    t.after_receive = None;
                }
            }
            if image == "syslogd" && matches!(c.op, "write" | "writev") {
                t.last_write = c.seq;
            }
        }
        let log = c.mach.0 != 0 && c.mach.2 == 118 && f.x[1] & 3 == 1;
        let (kind, counter) = if image == "syslogd" {
            if receive {
                ("receive", &mut self.rx)
            } else if matches!(c.op, "write" | "writev") {
                self.unknown_writes += u64::from(c.desc.object == 0);
                ("write", &mut self.writes)
            } else {
                return;
            }
        } else if image == "recoveryos_agent" {
            self.agent_main += u64::from(main);
            (
                if main {
                    "agent_main"
                } else if token != 0 {
                    "agent_worker"
                } else {
                    "agent_unknown"
                },
                &mut self.agent_events,
            )
        } else if chooser(image) {
            self.main_calls += u64::from(main);
            if main && log {
                ("main_log", &mut self.log_calls)
            } else if main
                && (receive || matches!(c.op, "kevent" | "kevent_id" | "select" | "poll"))
            {
                ("main_wait", &mut self.loop_calls)
            } else {
                c.observation.main = main;
                return;
            }
        } else {
            return;
        };
        *counter += 1;
        c.observation = Observation {
            token,
            dispatches: c.observation.dispatches,
            main,
            kind,
            sample: sample(*counter),
        };
        if c.observation.sample {
            self.detail(c, "enter", now, 0, 0);
        }
    }

    pub(super) fn returned(&mut self, c: &Call, now: u64, rc: i32, error: u32) {
        if c.observation.token != 0
            && let Some(t) = self
                .threads
                .get_mut(&c.observation.token)
                .filter(|t| t.ordinal == c.thread)
        {
            t.last_return = c.seq;
        }
        match c.observation.kind {
            "agent_main" | "agent_worker" | "agent_unknown" => {
                self.agent_returns += 1;
                self.agent_slow += u64::from(c.age_ms() >= 1000);
            }
            "receive" => self.rx_returns += 1,
            "write" => self.write_returns += 1,
            "main_log" => self.log_returns += 1,
            "main_wait" => self.loop_returns += 1,
            _ => return,
        }
        if c.observation.sample || c.age_ms() >= 1000 {
            self.detail(c, "return", now, rc, error);
        }
    }

    fn detail(&self, c: &Call, phase: &str, now: u64, rc: i32, error: u32) {
        let o = c.observation;
        let tracked = self
            .threads
            .get(&o.token)
            .filter(|t| t.space == c.space.id && t.ordinal == c.thread);
        let switches = tracked.map_or(0, |t| t.dispatches.saturating_sub(o.dispatches));
        let since = tracked
            .and_then(|t| t.last_dispatch)
            .filter(|_| switches > 0)
            .map_or(0, |t| t.elapsed().as_millis());
        let [maps, draws, presents, mid, ..] = graphics();
        eprintln!(
            "VMApple | tss60_thread phase={phase} seq={} space={} thread={} main={} kind={} selector={} fd={} object={} length={} msg={} recv={} ms={} rc={rc} error={error} tracked={} selected={} redispatches={switches} last_dispatch_ms={since} maps={maps} draws={draws} presents={presents} mid={mid} at={now}",
            c.seq,
            c.space.id,
            c.thread,
            o.main,
            o.kind,
            c.selector,
            c.fd,
            c.desc.object,
            c.length,
            c.mach.2,
            c.mach.1,
            c.age_ms(),
            tracked.is_some(),
            tracked.is_some() && self.selected == o.token,
        );
    }

    pub(super) fn window(&mut self, id: u32, server: u64, pending: &BTreeMap<Key, Call>, now: u64) {
        if id == 0 || id == 118 || !self.watching() {
            return;
        }
        // Message IDs aren't unique globally. Keep just unambiguous overlap
        // hints among tracked sends. Never equate port names across tasks.
        let mut matches = pending.values().filter(|q| q.mach.0 != 0 && q.mach.2 == id);
        let Some(q) = matches.next() else { return };
        if !chooser(q.space.startup_hint()) || matches.next().is_some() {
            return;
        }
        if self.first_window.is_none() {
            let [_, draws, presents, ..] = graphics();
            self.first_window = Some((q.seq, draws, presents));
        }
        self.candidates += 1;
        if sample(self.candidates) || self.candidates <= 128 {
            let [maps, draws, presents, mid, ..] = graphics();
            eprintln!(
                "VMApple | tss60_ws_candidate id={id} client_seq={} server_seq={server} space={} thread={} main={} maps={maps} draws={draws} presents={presents} mid={mid} at={now}",
                q.seq, q.space.id, q.thread, q.observation.main
            );
        }
    }

    pub(super) fn report(&self, pending: &BTreeMap<Key, Call>, now: u64, finish: bool) {
        let [_, draws, presents, ..] = graphics();
        let (seq, more_draws, more_presents) =
            self.first_window.map_or((0, 0, 0), |(seq, d, p)| {
                (seq, draws.saturating_sub(d), presents.saturating_sub(p))
            });
        eprintln!(
            "VMApple | TSS62 chooser first_candidate={seq} later_draws={more_draws} later_presents={more_presents}"
        );
        self.report_workers(pending, finish, now);
        let mut logs = 0;
        let mut writes = 0;
        let mut receives = 0;
        for c in pending.values() {
            match c.observation.kind {
                "main_log" => logs += 1,
                "receive" => receives += 1,
                "write" => writes += 1,
                "main_wait" => {}
                _ => continue,
            }
            if finish || c.age_ms() >= 1000 {
                self.detail(c, "pending", now, 0, 0);
            }
        }
        let [
            maps,
            draws,
            presents,
            _,
            pipe_ok,
            pipe_fail,
            fetch_ok,
            fetch_fail,
        ] = graphics();
        eprintln!(
            "VMApple | TSS60 renderer maps={maps} draws={draws} presents={presents} pipe20_ok={pipe_ok} pipe20_failed={pipe_fail} mrt_fetch_ok={fetch_ok} mrt_fetch_failed={fetch_fail}"
        );
        eprintln!(
            "VMApple | TSS60 chooser entries={} main_calls={} log118={} log_returns={} log_pending={logs} waits={} wait_returns={} ws_candidates={}",
            self.entries,
            self.main_calls,
            self.log_calls,
            self.log_returns,
            self.loop_calls,
            self.loop_returns,
            self.candidates
        );
        eprintln!(
            "VMApple | TSS60 syslog rx={} rx_returns={} rx_pending={receives} writes={} write_returns={} write_pending={writes}",
            self.rx, self.rx_returns, self.writes, self.write_returns
        );
        let waiting = self
            .threads
            .values()
            .filter_map(|t| t.preempted)
            .map(|start| start.elapsed().as_millis())
            .max()
            .unwrap_or(0);
        eprintln!(
            "VMApple | TSS60 dispatch threads={} switches={} irq_resumes={} peak_irq_ms={} outstanding_irq_ms={waiting} dropped={}",
            self.threads.len(),
            self.dispatches,
            self.resumed,
            self.max_irq_ms,
            self.dropped
        );
    }
}

impl Observation {
    pub(super) fn token(&self) -> u64 {
        self.token
    }
    pub(super) fn matches(&self, frame: &Frame) -> bool {
        self.token == 0 || self.token == frame.tpidr_el1
    }
}

// These are observed syscall boundaries. Even a very long interval with
// zero redispatches cannot establish the kernel's run-queue state.
// XNU workqueue_syscalls.h. Only the return operations park a worker.
fn parked(c: &Call) -> bool {
    c.selector == 368 && matches!(c.arg, 0x004 | 0x040 | 0x100)
}

fn event_wait(c: &Call) -> bool {
    parked(c)
        || c.selector == 410
        || (c.selector == -47 && c.mach.0 == 0 && c.mach.1 != 0)
        || matches!(c.op, "kevent" | "kevent_id" | "select" | "poll")
}

fn wait_kind(c: &Call) -> &'static str {
    match c.selector {
        -47 if c.mach.2 == 118 && c.probe.send_only => "send118",
        -47 if c.mach.1 != 0 => "mach_receive",
        75 => "madvise",
        202 => "sysctl",
        410 => "signal",
        301 => "mutex",
        305 => "condition",
        306 | 307 => "rwlock",
        334 => "semaphore",
        368 if parked(c) => "worker_return",
        368 => "workqueue",
        515 | 544 => "ulock",
        _ => c.op,
    }
}

fn descriptor_label(label: &'static str) -> &'static str {
    if label.is_empty() { "unknown" } else { label }
}

impl Progress {
    pub(super) fn missed(&mut self, c: &Call) {
        if focused(c.space.startup_hint()) {
            if parked(c) {
                self.parks += 1;
                return;
            }
            self.missed_calls += 1;
            if sample(self.missed_calls) || c.age_ms() >= 1000 {
                eprintln!(
                    "VMApple | tss61_unmatched seq={} thread={} selector={} ms={}",
                    c.seq,
                    c.thread,
                    c.selector,
                    c.age_ms()
                );
            }
        }
    }

    pub(super) fn descriptor(&mut self, c: &Call, fd: i32, second: i32, d: Descriptor) {
        self.fd_changes += 1;
        if self.fd_changes <= 256 || sample(self.fd_changes) {
            eprintln!(
                "VMApple | tss61_fd space={} seq={} op={} from={} fd={fd} second={second} object={} origin={} kind={} backing={}",
                c.space.id,
                c.seq,
                c.op,
                c.fd,
                d.object,
                d.origin,
                descriptor_label(d.kind),
                descriptor_label(d.backing)
            );
        }
    }

    // Called only for a checked ID-118 header after a successful receive.
    pub(super) fn received(&mut self, c: &Call) {
        let Some(t) = self
            .threads
            .get_mut(&c.observation.token)
            .filter(|t| t.ordinal == c.thread && t.space == c.space.id)
        else {
            return;
        };
        t.last_receive = c.seq;
        t.receive_port = c.mach.1;
        t.after_receive = Some(Instant::now());
        t.next_selector = None;
        t.next_seq = 0;
    }

    fn report_workers(&self, pending: &BTreeMap<Key, Call>, finish: bool, now: u64) {
        let (mut events, mut other, mut agent_pending, mut agent_max) = (0u64, 0u64, 0u64, 0u128);
        let mut receivers = 0;
        let mut writers = 0;
        let mut not_rearmed = 0;
        let mut gap = 0;
        let mut longest_write = 0;
        let mut undispatched = 0;
        let mut calls = 0;
        let mut oldest = 0;
        let mut since_switch = 0;
        for (&token, t) in &self.threads {
            if t.last_receive == 0 && t.last_write == 0 {
                continue;
            }
            receivers += u64::from(t.last_receive != 0);
            writers += u64::from(t.last_write != 0);
            let age = t.after_receive.map_or(0, |time| time.elapsed().as_millis());
            if t.after_receive.is_some() {
                not_rearmed += 1;
                gap = age.max(gap);
            }
            let idle = t.last_resume.map_or(0, |v| v.elapsed().as_millis());
            if finish || age >= 1000 || idle >= 1000 {
                eprintln!(
                    "VMApple | tss61_worker space={} thread={} rx118={} next={} next_selector={} rearm_pending={} gap_ms={age} write={} last_call={} selector={} last_return={} resumes={} idle_ms={idle} dispatches={} selected={}",
                    t.space,
                    t.ordinal,
                    t.last_receive,
                    t.next_seq,
                    t.next_selector.unwrap_or_default(),
                    t.after_receive.is_some(),
                    t.last_write,
                    t.last_call,
                    t.last_selector,
                    t.last_return,
                    t.resumes,
                    t.dispatches,
                    token == self.selected
                );
            }
        }
        for c in pending.values().filter(|c| focused(c.space.startup_hint())) {
            let age = c.age_ms();
            let agent = c.space.startup_hint() == "recoveryos_agent";
            if agent {
                agent_pending += 1;
                agent_max = agent_max.max(age);
                if finish || age >= 1000 {
                    self.detail(c, "pending", now, 0, 0);
                }
            }
            if c.observation.kind == "write" {
                longest_write = longest_write.max(age);
            }
            if age < 1000 && !finish {
                continue;
            }
            let t = self
                .threads
                .get(&c.observation.token)
                .filter(|t| t.ordinal == c.thread && t.space == c.space.id);
            let switches = t.map_or(0, |t| t.dispatches.saturating_sub(c.observation.dispatches));
            let selected = t.is_some() && self.selected == c.observation.token;
            let off_ms = t
                .and_then(|t| t.last_switch_out)
                .filter(|_| !selected)
                .map_or(0, |v| v.elapsed().as_millis().min(age));
            let dispatch_ms = t
                .and_then(|t| t.last_dispatch)
                .filter(|_| switches > 0)
                .map_or(0, |v| v.elapsed().as_millis());
            if age >= 1000 {
                if event_wait(c) {
                    events += 1;
                } else {
                    other += 1;
                }
                calls += 1;
                oldest = oldest.max(age);
                undispatched += u64::from(t.is_some() && switches == 0);
                since_switch = since_switch.max(dispatch_ms);
            }
            if finish
                || c.observation.kind == "write"
                || pressure::log_send(c)
                || t.is_some_and(|t| t.last_receive != 0)
                || calls <= 8
            {
                eprintln!(
                    "VMApple | tss61_wait seq={} space={} image={} thread={} op={} selector={} fd={} object={} origin={} kind={} backing={} bytes={} ms={age} tracked={} selected={selected} off_ms={off_ms} redispatches={switches} since_dispatch_ms={dispatch_ms}",
                    c.seq,
                    c.space.id,
                    c.space.startup_hint(),
                    c.thread,
                    wait_kind(c),
                    c.selector,
                    c.fd,
                    c.desc.object,
                    c.desc.origin,
                    descriptor_label(c.desc.kind),
                    descriptor_label(c.desc.backing),
                    c.length,
                    t.is_some()
                );
            }
        }
        eprintln!(
            "VMApple | TSS62 waits terminated={} parked={} tls_changes={} event_slow={events} other_slow={other} unmatched={}",
            self.terminations, self.parks, self.tls_changes, self.missed_calls
        );
        eprintln!(
            "VMApple | TSS62 agent calls={} main={} returns={} slow={} pending={agent_pending} max_pending_ms={agent_max}",
            self.agent_events, self.agent_main, self.agent_returns, self.agent_slow
        );
        eprintln!(
            "VMApple | TSS61 receiver threads={receivers} rearmed={} pending={not_rearmed} gap_ms={gap} max_rearm_ms={}",
            self.reacquired, self.peak_rearm_ms
        );
        eprintln!(
            "VMApple | TSS61 writer threads={writers} fd_events={} unknown_writes={} pending_ms={longest_write}",
            self.fd_changes, self.unknown_writes
        );
        eprintln!(
            "VMApple | TSS61 waits slow={calls} undispatched={undispatched} oldest_ms={oldest} since_dispatch_ms={since_switch} unmatched={}",
            self.missed_calls
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::BASE;

    #[test]
    fn receiver_and_writer_are_independent_across_dispatch_and_rearm() {
        let r = GuestMemory::allocate(PAGE as usize);
        let m = Mmu::default();
        let s = AddressSpace {
            id: 141,
            pid: Some(75),
            startup_image: Some("syslogd"),
        };
        let mut t = Session::default();
        let mut rx = Frame::default();
        rx.tpidr_el1 = 91;
        rx.tpidrro_el0 = 1;
        rx.x[0] = BASE + 128;
        rx.x[1] = 2;
        rx.x[5] = 500 << 32;
        rx.x[6] = 24;
        r.write_at(132, &24u32.to_le_bytes()).unwrap();
        r.write_at(148, &118u32.to_le_bytes()).unwrap();
        t.resume_irq(s, &rx);
        t.call(s, &rx, &r, &m, -47);
        rx.pc += 4;
        rx.x[0] = 0;
        t.returned(s, &rx, &r, &m);
        assert!(t.progress.threads[&91].after_receive.is_some());
        let mut wr = Frame::default();
        wr.tpidr_el1 = 92;
        wr.tpidrro_el0 = 2;
        wr.x[0] = 5;
        wr.x[2] = 8;
        t.resume_irq(s, &wr);
        t.call(s, &wr, &r, &m, 397);
        t.switched_kernel(91);
        assert!(t.progress.threads[&92].last_switch_out.is_some());
        t.call(s, &rx, &r, &m, 515);
        assert_eq!(t.progress.threads[&91].next_selector, Some(515));
        assert_eq!(t.progress.threads[&91].dispatches, 1);
        assert_eq!(t.progress.threads[&92].dispatches, 0);
        assert_eq!(t.progress.unknown_writes, 1);
        assert_eq!(t.progress.reacquired, 0);
        t.progress.report(&t.pending, 0, true);
        rx.pc += 4;
        t.returned(s, &rx, &r, &m);
        rx.x[0] = BASE + 128;
        rx.x[5] = 900 << 32;
        t.call(s, &rx, &r, &m, -47);
        assert_eq!(t.progress.reacquired, 0);
        rx.pc += 4;
        rx.x[0] = 0x10004003;
        t.returned(s, &rx, &r, &m);
        rx.x[0] = BASE + 128;
        rx.x[5] = 500 << 32;
        t.call(s, &rx, &r, &m, -47);
        assert_eq!(t.progress.reacquired, 1);
        assert!(t.progress.threads[&91].after_receive.is_none());
        assert_eq!(t.pending[&(141, 2)].observation.kind, "write");
        t.retire(s, "exit");
        assert!(t.progress.threads.is_empty());
    }
}
