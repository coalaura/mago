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
    chooser(image) || image == "syslogd"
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
}

fn graphics() -> [u64; 8] {
    pvg::runtime::capture_trace::progress()
}

impl Progress {
    pub(super) fn entry(&mut self, s: AddressSpace, f: &Frame, now: u64) {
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

    pub(super) fn retire(&mut self, space: u64) {
        self.main.remove(&space);
        self.threads.retain(|_, t| t.space != space);
    }

    pub(super) fn dispatch(&mut self, token: u64) {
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
        let t = self.threads.get(&token).filter(|t| t.space == c.space.id);
        if let Some(t) = t {
            c.thread = t.ordinal;
        }
        let receive = c.op == "mach_msg2" && f.x[1] & 2 != 0;
        let log = c.mach.0 != 0 && c.mach.2 == 118 && f.x[1] & 3 == 1;
        let (kind, counter) = if image == "syslogd" {
            if receive {
                ("receive", &mut self.rx)
            } else if matches!(c.op, "write" | "writev") {
                ("write", &mut self.writes)
            } else {
                return;
            }
        } else {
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
        };
        *counter += 1;
        c.observation = Observation {
            token,
            dispatches: t.map_or(0, |t| t.dispatches),
            main,
            kind,
            sample: sample(*counter),
        };
        if c.observation.sample {
            self.detail(c, "enter", now, 0, 0);
        }
    }

    pub(super) fn returned(&mut self, c: &Call, now: u64, rc: i32, error: u32) {
        match c.observation.kind {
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
    pub(super) fn matches(&self, frame: &Frame) -> bool {
        self.token == 0 || self.token == frame.tpidr_el1
    }
}
