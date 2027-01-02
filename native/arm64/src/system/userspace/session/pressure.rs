//! Observe latency on the keychain and logging paths. All times are host
//! elapsed time. Outstanding calls are not kernel queue lengths. Message IDs
//! identify candidate protocols, not globally unique service names.
use super::*;
use std::{cell::Cell, time::Instant};

#[derive(Default, Clone, Copy)]
pub(super) struct Probe {
    buffer: Option<(u64, u32)>,
    pub(super) send_only: bool,
    kernel: u64,
    watch_window: bool,
    send_timeout: Option<u32>,
    client_hint: Option<u64>,
    create: bool,
    during_request: Option<(u32, u64)>,
}

struct ServerRequest {
    id: u32,
    start: Instant,
    client: Option<u64>,
    thread: usize,
    seq: u64,
    log_calls: u64,
    log_ms: u128,
}

#[derive(Default)]
pub(super) struct Pressure {
    // TPIDR_EL1 tokens never leave the observer. Count re-entry only
    // between a matching SVC and return, without inferring run queue state.
    in_kernel: BTreeMap<u64, (u64, u64, u64)>,
    redispatches: u64,
    receive_at: Option<Instant>,
    write_at: Option<Instant>,
    lost_sends: u64,
    agent_entries: u64,
    agent_headers: u64,
    agent_local: u64,
    agent_unreadable: u64,
    agent_eof: u64,
    agent_opens: u64,
    agent_open_errors: u64,
    chooser_roundtrips: u64,
    window_requests: BTreeMap<u64, u64>,
    agent_calls: u64,
    agent_returns: u64,
    agent_mach: u64,
    agent_errors: u64,
    agent_ws: u64,
    agent_logs: u64,
    agent_exits: u64,
    send: u64,
    sent: u64,
    timeouts: u64,
    send_slow: u64,
    max_send_ms: u128,
    received: u64,
    bad_headers: u64,
    requests: u64,
    attempts: u64,
    replies: u64,
    writes: u64,
    bytes: u64,
    errors: u64,
    slow: u64,
    max_write_ms: u128,
    syncs: u64,
    reads: u64,
    gaps: BTreeMap<Key, (&'static str, Instant)>,
    resumed: u64,
    max_gap_ms: u128,
    // Keyed by securityd's own task and the send-once right it received.
    servers: BTreeMap<(u64, u32), ServerRequest>,
    stages: BTreeMap<u64, (&'static str, Instant)>,
    last: Cell<Option<(Instant, u64, u64, u64, u64)>>,
    done: u64,
    done_create: u64,
    key_open: u64,
    key_create: u64,
    missing: u64,
    eof: u64,
}

fn request(id: u32) -> bool {
    matches!(id, 1089 | 1099 | 1102)
}

fn sampled(n: u64) -> bool {
    n <= 24 || n.is_power_of_two()
}

fn word(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

// Read the first vector only. The optional second vector is auxiliary data.
// Do not guess the returned header position for stack/linear receives.
fn receive_buffer(f: &Frame, ram: &GuestMemory, live: &Mmu) -> Option<(u64, u32)> {
    let flags = f.x[1];
    if flags & 2 == 0 || flags & (3 << 60) != 0 {
        return None;
    }
    let mut addr = f.x[0];
    let mut size = f.x[6] as u32;
    if flags & (1 << 32) != 0 {
        if !(1..=2).contains(&size) {
            return None;
        }
        let mut v = [0; 24];
        read_ram(ram, &diagnostic_mmu(live), addr, &mut v)?;
        addr = u64::from_le_bytes(v[8..16].try_into().unwrap());
        if addr == 0 {
            addr = u64::from_le_bytes(v[..8].try_into().unwrap());
        }
        size = word(&v, 20);
    }
    (addr != 0 && size >= 24 && addr.checked_add(size as u64)? <= 1 << 48).then_some((addr, size))
}

fn header(buf: Option<(u64, u32)>, ram: &GuestMemory, live: &Mmu) -> Option<(u32, u32, u32)> {
    let (ptr, cap) = buf?;
    let mut b = [0; 24];
    read_ram(ram, &diagnostic_mmu(live), ptr, &mut b)?;
    (24..=cap)
        .contains(&word(&b, 4))
        .then(|| (word(&b, 20), word(&b, 8), word(&b, 12)))
}

pub(super) fn log_send(c: &Call) -> bool {
    c.probe.send_only && c.mach.2 == 118 && c.mach.0 != 0
}

impl Pressure {
    pub(super) fn retire_thread(&mut self, key: Key) {
        self.gaps.remove(&key);
    }

    pub(super) fn forget(&mut self, seq: u64) {
        self.window_requests.remove(&seq);
        self.stages.remove(&seq);
        let before = self.in_kernel.len();
        self.in_kernel.retain(|_, (_, s, _)| *s != seq);
        self.lost_sends += (before - self.in_kernel.len()) as u64;
    }
}

impl Session {
    pub(in super::super) fn switched_kernel(&mut self, token: u64) {
        self.progress.dispatch(token);
        let p = &mut self.pressure;
        if let Some((_, _, n)) = p.in_kernel.get_mut(&token) {
            *n += 1;
            p.redispatches += 1;
        }
    }

    pub(super) fn agent_started(&mut self, space: u64) {
        self.pressure.agent_entries += 1;
        eprintln!("VMApple | tss59_agent_entry space={space} at={}", self.now);
    }

    pub(super) fn agent_exit(&mut self, code: u8) {
        self.pressure.agent_exits += 1;
        eprintln!("VMApple | tss59_agent_exit status={code} at={}", self.now);
    }

    pub(super) fn drop_probes(&mut self, space: u64) {
        let p = &mut self.pressure;
        p.in_kernel.retain(|_, (id, _, _)| *id != space);
        p.gaps.retain(|(id, _), _| *id != space);
        p.servers.retain(|(id, _), _| *id != space);
        p.window_requests.retain(|seq, _| {
            self.pending
                .values()
                .any(|c| c.seq == *seq && c.space.id != space)
        });
        p.stages.retain(|seq, _| {
            self.pending
                .values()
                .any(|c| c.seq == *seq && c.space.id != space)
        });
    }

    // EL0 IRQ entry and the next ERET to the same TLS identity bracket
    // observed gaps. An IRQ alone cannot establish XNU runnable state.
    pub(in super::super) fn record_irq(&mut self, s: AddressSpace, f: &Frame) {
        self.progress.irq(s, f);
        let p = &mut self.pressure;
        if f.tpidrro_el0 != 0 && check::monitor(s.startup_hint()) && p.gaps.len() < LIMIT {
            p.gaps
                .insert((s.id, f.tpidrro_el0), (s.startup_hint(), Instant::now()));
        }
    }

    pub(in super::super) fn resume_irq(&mut self, s: AddressSpace, f: &Frame) {
        self.progress.resume(s, f);
        let p = &mut self.pressure;
        if !p.gaps.is_empty()
            && let Some((image, t)) = p.gaps.remove(&(s.id, f.tpidrro_el0))
        {
            let ms = t.elapsed().as_millis();
            p.resumed += 1;
            if ms >= 1000 && ms > p.max_gap_ms {
                eprintln!(
                    "VMApple | tss58_irq_return image={image} space={} ms={ms} at={}",
                    s.id, self.now
                );
            }
            p.max_gap_ms = p.max_gap_ms.max(ms);
        }
    }

    pub(super) fn start_probe(&mut self, c: &mut Call, ram: &GuestMemory, m: &Mmu, f: &Frame) {
        let image = c.space.startup_hint();
        if c.file_class.is_some() && c.op == "open" {
            let flags = if matches!(c.selector, 463 | 464) {
                f.x[2]
            } else {
                f.x[1]
            };
            c.probe.create = flags & 0x200 != 0;
        }
        let (port, recv, id) = c.mach;
        let p = &mut self.pressure;
        if image == "recoveryos_agent" {
            p.agent_calls += 1;
            p.agent_mach += u64::from(c.op == "mach_msg2");
            if sampled(p.agent_calls) || port != 0 && p.agent_mach <= 192 {
                eprintln!(
                    "VMApple | tss59_agent seq={} space={} thread={} selector={} send={port} recv={recv} id={id} at={}",
                    c.seq, c.space.id, c.thread, c.selector, self.now
                );
            }
        }
        if c.op != "mach_msg2" {
            return;
        }
        c.probe.send_only = f.x[1] & 3 == 1;
        if image == "WindowServer"
            && recv != 0
            && (self.progress.watching()
                || p.agent_calls > p.agent_returns
                    && self
                        .pending
                        .values()
                        .any(|q| q.space.startup_hint() == "recoveryos_agent" && q.mach.0 != 0))
        {
            c.probe.buffer = receive_buffer(f, ram, m);
            // The receive can already be waiting when the chooser sends.
            c.probe.watch_window = true;
        }
        if recv != 0
            && (matches!(
                image,
                "securityd" | "security" | "syslogd" | "recoveryos_agent"
            ) || progress::chooser(image))
        {
            c.probe.buffer = receive_buffer(f, ram, m);
        }
        if log_send(c) {
            p.send += 1;
            p.agent_logs += u64::from(image == "recoveryos_agent");
            if f.tpidr_el1 != 0 && p.in_kernel.len() < LIMIT {
                c.probe.kernel = f.tpidr_el1;
                if p.in_kernel
                    .insert(c.probe.kernel, (c.space.id, c.seq, 0))
                    .is_some()
                {
                    p.lost_sends += 1;
                }
            }
            c.probe.send_timeout = (f.x[1] & 16 != 0).then_some(f.x[7] as u32);
            // Identify overlap on the same thread, without guessing if a
            // different worker thread logged on behalf of this request.
            if image == "securityd" && c.thread != 0 {
                let mut active = p
                    .servers
                    .iter()
                    .filter(|((space, _), r)| *space == c.space.id && r.thread == c.thread);
                if let Some(((_, right), r)) = active.next()
                    && active.next().is_none()
                {
                    c.probe.during_request = Some((*right, r.seq));
                }
            }
            if sampled(p.send)
                || image == "securityd" && p.send <= 256
                || c.probe.during_request.is_some()
            {
                eprintln!(
                    "VMApple | tss58_send seq={} image={image} space={} thread={} port={port} id={id} timeout_ms={:?} request_seq={:?} at={}",
                    c.seq,
                    c.space.id,
                    c.thread,
                    c.probe.send_timeout,
                    c.probe.during_request.map(|v| v.1),
                    self.now
                );
            }
        }
        if image == "securityd"
            && request(id.wrapping_sub(100))
            && p.servers
                .get(&(c.space.id, port))
                .is_some_and(|r| r.id + 100 == id)
            && let Some(r) = p.servers.remove(&(c.space.id, port))
        {
            let hint = r.client;
            p.attempts += 1;
            c.probe.client_hint = hint;
            if let Some(seq) = hint
                && let Some(stage) = p.stages.get_mut(&seq)
            {
                *stage = ("reply_attempt", Instant::now());
            }
            if hint.is_some() || sampled(p.attempts) {
                eprintln!(
                    "VMApple | tss58_reply seq={} space={} thread={} id={id} port={port} client_hint={hint:?} request_seq={} server_ms={} log_calls={} log_ms={} at={}",
                    c.seq,
                    c.space.id,
                    c.thread,
                    r.seq,
                    r.start.elapsed().as_millis(),
                    r.log_calls,
                    r.log_ms,
                    self.now
                );
            }
        }
    }

    fn observe_header(&mut self, c: &Call, ram: &GuestMemory, m: &Mmu) {
        let image = c.space.startup_hint();
        let p = &mut self.pressure;
        let Some((id, remote, local)) = header(c.probe.buffer, ram, m) else {
            p.bad_headers += 1;
            return;
        };
        let mut hint = None;
        match image {
            "syslogd" if id == 118 => {
                self.progress.received(c);
                p.received += 1;
                p.receive_at = Some(Instant::now());
                if !sampled(p.received) {
                    return;
                }
            }
            "securityd" if request(id) => {
                p.requests += 1;
                // Correlation with a client is a hint, even for one matching call.
                // Never compare the numeric names in different tasks.
                let mut candidates = self.pending.values().filter(|x| {
                    x.space.startup_hint() == "security" && x.mach.2 == id && x.mach.1 != 0
                });
                if let Some(client) = candidates.next()
                    && candidates.next().is_none()
                    && p.stages.len() < LIMIT
                {
                    hint = Some(client.seq);
                    p.stages
                        .insert(client.seq, ("request_seen", Instant::now()));
                }
                if remote != 0 && p.servers.len() < LIMIT {
                    p.servers.insert(
                        (c.space.id, remote),
                        ServerRequest {
                            id,
                            start: Instant::now(),
                            client: hint,
                            thread: c.thread,
                            seq: c.seq,
                            log_calls: 0,
                            log_ms: 0,
                        },
                    );
                }
                if hint.is_none() && !sampled(p.requests) {
                    return;
                }
            }
            "security" if request(c.mach.2) && id == c.mach.2 + 100 && c.mach.1 == local => {
                p.replies += 1;
            }
            _ => return,
        }
        eprintln!(
            "VMApple | tss58_receive seq={} image={image} space={} thread={} id={id} local={local} reply_port={remote} client_hint={hint:?} call_ms={} at={}",
            c.seq,
            c.space.id,
            c.thread,
            c.age_ms(),
            self.now
        );
    }

    pub(super) fn end_probe(&mut self, c: &Call, ram: &GuestMemory, m: &Mmu, rc: i32, error: u32) {
        let image = c.space.startup_hint();
        if image == "recoveryosd"
            && c.op == "read"
            && c.length == 1
            && error == 0
            && rc == 0
            && self.endpoint_name(c.endpoint) == "systemkeychaincheck.socket"
        {
            self.pressure.eof += 1;
            eprintln!(
                "VMApple | tss58_check_eof seq={} endpoint={} ms={} at={}",
                c.seq,
                c.endpoint,
                c.age_ms(),
                self.now
            );
        }
        if image == "recoveryos_agent"
            && c.op == "read"
            && c.length == 1
            && error == 0
            && rc == 0
            && self.endpoint_name(c.endpoint) == "systemkeychaincheck.socket"
        {
            self.pressure.agent_eof += 1;
            eprintln!(
                "VMApple | tss62_agent_eof seq={} thread={} ms={} at={}",
                c.seq,
                c.thread,
                c.age_ms(),
                self.now
            );
        }
        if image == "recoveryos_agent" && c.op == "open" {
            let p = &mut self.pressure;
            p.agent_opens += 1;
            p.agent_open_errors += u64::from(error != 0);
            if p.agent_opens <= 128
                || c.file_class != Some("other")
                || c.age_ms() >= 1000
                || sampled(p.agent_opens)
            {
                eprintln!(
                    "VMApple | tss62_open seq={} thread={} class={} error={error} ms={} at={}",
                    c.seq,
                    c.thread,
                    c.file_class.unwrap_or("unknown"),
                    c.age_ms(),
                    self.now
                );
            }
        }
        if image == "recoveryos_agent" || progress::chooser(image) {
            let p = &mut self.pressure;
            let server = p.window_requests.remove(&c.seq);
            if c.mach.1 != 0 && error == 0 {
                if let Some((id, _, local)) = header(c.probe.buffer, ram, m) {
                    let matched = local == c.mach.1 && c.mach.0 != 0;
                    if image == "recoveryos_agent" {
                        p.agent_headers += 1;
                        p.agent_local += u64::from(matched);
                    } else if server.is_some() && matched {
                        p.chooser_roundtrips += 1;
                    }
                    // Mach names are task-local. A checked receive can be a
                    // notification rather than an RPC reply, even for XPC.
                    if server.is_some() || c.mach.0 != 0 || c.age_ms() >= 1000 {
                        eprintln!(
                            "VMApple | tss62_receive seq={} thread={} image={image} request={} received={id} local_match={matched} ws_candidate={} ms={} at={}",
                            c.seq,
                            c.thread,
                            c.mach.2,
                            server.unwrap_or(0),
                            c.age_ms(),
                            self.now
                        );
                    }
                } else if image == "recoveryos_agent" {
                    p.agent_unreadable += 1;
                }
            }
        }
        if image == "recoveryos_agent" {
            let p = &mut self.pressure;
            p.agent_returns += 1;
            p.agent_errors += u64::from(error != 0);
            if sampled(p.agent_returns)
                || c.age_ms() >= 1000
                || c.mach.0 != 0 && p.agent_mach <= 192
            {
                eprintln!(
                    "VMApple | tss59_agent_return seq={} selector={} id={} error={error} ms={} at={}",
                    c.seq,
                    c.selector,
                    c.mach.2,
                    c.age_ms(),
                    self.now
                );
            }
        }
        if c.probe.watch_window
            && error == 0
            && let Some((id, _, _)) = header(c.probe.buffer, ram, m)
            && id != 0
        {
            if id != 118 && self.pressure.window_requests.len() < LIMIT {
                let mut overlaps = self
                    .pending
                    .values()
                    .filter(|q| q.mach.0 != 0 && q.mach.2 == id);
                if let Some(q) = overlaps.next()
                    && overlaps.next().is_none()
                    && (progress::chooser(q.space.startup_hint())
                        || q.space.startup_hint() == "recoveryos_agent")
                {
                    self.pressure.window_requests.insert(q.seq, c.seq);
                }
            }
            self.progress.window(id, c.seq, &self.pending, self.now);
            let mut candidates = self.pending.values().filter(|q| {
                q.space.startup_hint() == "recoveryos_agent" && q.mach.0 != 0 && q.mach.2 == id
            });
            if let Some(q) = candidates.next()
                && candidates.next().is_none()
            {
                self.pressure.agent_ws += 1;
                if sampled(self.pressure.agent_ws) {
                    eprintln!(
                        "VMApple | tss59_ws_candidate id={id} client_seq={} server_seq={} at={}",
                        q.seq, c.seq, self.now
                    );
                }
            }
        }
        if !check::monitor(image) && !log_send(c) {
            return;
        }
        if c.mach.1 != 0 && error == 0 && matches!(image, "securityd" | "security" | "syslogd") {
            self.observe_header(c, ram, m);
        }
        let p = &mut self.pressure;
        let ms = c.age_ms();
        if let Some(class) = c.file_class {
            if class == "system_keychain" && error == 2 {
                p.missing += 1;
            }
            if error == 0 {
                if class == "done" {
                    p.done += 1;
                    p.done_create += u64::from(c.probe.create);
                }
                if class == "system_keychain" && c.op == "open" {
                    p.key_open += 1;
                    p.key_create += u64::from(c.probe.create);
                }
            }
            if matches!(class, "done" | "system_keychain") && self.check.file_events <= 128 {
                eprintln!(
                    "VMApple | tss58_file seq={} image={image} class={class} op={} create_flag={} error={error} at={}",
                    c.seq, c.op, c.probe.create, self.now
                );
            }
        }
        if image == "security" && request(c.mach.2) {
            let stage = p.stages.remove(&c.seq);
            eprintln!(
                "VMApple | tss58_client seq={} id={} port={} error={error} call_ms={ms} last_hint={} since_ms={} at={}",
                c.seq,
                c.mach.2,
                c.mach.0,
                stage.map_or("none", |s| s.0),
                stage.map_or(0, |s| s.1.elapsed().as_millis()),
                self.now
            );
        }
        if let Some(seq) = c.probe.client_hint
            && let Some(stage) = p.stages.get_mut(&seq)
        {
            *stage = (
                if error == 0 || error & 0xffffc000 == 0x10004000 {
                    "send_completed"
                } else {
                    "send_error"
                },
                Instant::now(),
            );
        }
        if log_send(c) {
            if let Some((port, seq)) = c.probe.during_request
                && let Some(r) = p.servers.get_mut(&(c.space.id, port))
                && r.seq == seq
            {
                r.log_calls += 1;
                r.log_ms += ms;
            }
            if let Some(&(_, seq, dispatches)) = p.in_kernel.get(&c.probe.kernel)
                && seq == c.seq
            {
                p.in_kernel.remove(&c.probe.kernel);
                if ms >= 1000 || sampled(p.send) {
                    eprintln!(
                        "VMApple | tss59_send_return seq={seq} image={image} redispatches={dispatches} ms={ms} error={error} at={}",
                        self.now
                    );
                }
            }
            p.sent += u64::from(error == 0);
            p.timeouts += u64::from(error == 0x10000004);
            p.send_slow += u64::from(ms >= 1000);
            p.max_send_ms = p.max_send_ms.max(ms);
            if sampled(p.send)
                || (ms >= 1000 || error != 0) && p.send <= 512
                || c.probe.during_request.is_some()
            {
                eprintln!(
                    "VMApple | tss58_send_result seq={} image={image} space={} thread={} port={} id=118 ms={ms} error={error} timeout_ms={:?} at={}",
                    c.seq, c.space.id, c.thread, c.mach.0, c.probe.send_timeout, self.now
                );
            }
        }
        if image == "syslogd" {
            p.reads += u64::from(matches!(c.op, "read" | "readv") && error == 0);
            let sync = matches!(c.selector, 95 | 408);
            if sync || matches!(c.op, "write" | "writev") {
                if sync {
                    p.syncs += 1;
                } else {
                    p.writes += 1;
                    if error == 0 {
                        p.write_at = Some(Instant::now());
                        p.bytes += rc.max(0) as u64;
                    }
                }
                p.errors += u64::from(error != 0);
                p.max_write_ms = p.max_write_ms.max(ms);
                p.slow += u64::from(ms >= 1000);
                if sampled(p.writes + p.syncs)
                    || (ms >= 1000 || error != 0) && p.writes + p.syncs <= 512
                {
                    eprintln!(
                        "VMApple | tss58_syslog_io seq={} thread={} selector={} fd={} rc={rc} error={error} ms={ms} at={}",
                        c.seq, c.thread, c.selector, c.fd, self.now
                    );
                }
            }
        }
    }

    pub(super) fn report_pressure(&self, finish: bool) {
        let p = &self.pressure;
        let age = |t: Option<Instant>| t.map_or(0, |t| t.elapsed().as_millis());
        eprintln!(
            "VMApple | TSS59 logging tracked={} switches={} lost={} rx_seen={} rx_idle_ms={} write_seen={} write_idle_ms={}",
            p.in_kernel.len(),
            p.redispatches,
            p.lost_sends,
            u8::from(p.receive_at.is_some()),
            age(p.receive_at),
            u8::from(p.write_at.is_some()),
            age(p.write_at)
        );
        eprintln!(
            "VMApple | TSS62 ipc headers={} local_matches={} unreadable={} agent_eof={} opens={} open_errors={} chooser_roundtrips={}",
            p.agent_headers,
            p.agent_local,
            p.agent_unreadable,
            p.agent_eof,
            p.agent_opens,
            p.agent_open_errors,
            p.chooser_roundtrips
        );
        eprintln!(
            "VMApple | TSS59 agent entries={} calls={} returns={} errors={} mach={} ws_candidates={} logs={} exits={}",
            p.agent_entries,
            p.agent_calls,
            p.agent_returns,
            p.agent_errors,
            p.agent_mach,
            p.agent_ws,
            p.agent_logs,
            p.agent_exits
        );
        let mut oldest = 0;
        let mut count = 0;
        for c in self.pending.values() {
            if matches!(c.space.startup_hint(), "recoveryos_agent" | "recoveryosd")
                && (finish || c.age_ms() > 1000)
            {
                eprintln!(
                    "VMApple | tss59_recovery_wait image={} seq={} thread={} selector={} id={} port={} receive={} ms={}",
                    c.space.startup_hint(),
                    c.seq,
                    c.thread,
                    c.selector,
                    c.mach.2,
                    c.mach.0,
                    c.mach.1,
                    c.age_ms()
                );
            }
            if log_send(c) {
                count += 1;
                if let Some(&(_, seq, dispatches)) = p.in_kernel.get(&c.probe.kernel)
                    && seq == c.seq
                    && (finish || count <= 12)
                {
                    eprintln!(
                        "VMApple | tss59_inflight seq={seq} image={} redispatches={dispatches} ms={}",
                        c.space.startup_hint(),
                        c.age_ms()
                    );
                }
                oldest = oldest.max(c.age_ms());
                if count <= 8 || finish {
                    eprintln!(
                        "VMApple | tss58_blocked_send seq={} image={} thread={} port={} request_seq={:?} timeout_ms={:?} elapsed_ms={}",
                        c.seq,
                        c.space.startup_hint(),
                        c.thread,
                        c.mach.0,
                        c.probe.during_request.map(|v| v.1),
                        c.probe.send_timeout,
                        c.age_ms()
                    );
                }
            }
            if c.space.startup_hint() == "security" && request(c.mach.2) {
                let stage = p.stages.get(&c.seq);
                eprintln!(
                    "VMApple | tss58_wait seq={} id={} call_ms={} last_hint={} since_ms={}",
                    c.seq,
                    c.mach.2,
                    c.age_ms(),
                    stage.map_or("none", |s| s.0),
                    stage.map_or(0, |s| s.1.elapsed().as_millis())
                );
            }
        }
        let now = Instant::now();
        if let Some((t, s, r, w, b)) = p
            .last
            .replace(Some((now, p.sent, p.received, p.writes, p.bytes)))
        {
            eprintln!(
                "VMApple | tss58_interval ms={} sent118={} received118={} writes={} bytes={} at={}",
                now.duration_since(t).as_millis(),
                p.sent - s,
                p.received - r,
                p.writes - w,
                p.bytes - b,
                self.now
            );
        }
        if finish || !p.gaps.is_empty() {
            for ((space, _), (image, t)) in &p.gaps {
                if finish || t.elapsed().as_secs() > 1 {
                    eprintln!(
                        "VMApple | tss58_irq_pending image={image} space={space} ms={}",
                        t.elapsed().as_millis()
                    );
                }
            }
        }
        eprintln!(
            "VMApple | TSS58 pressure send118={} sent={} pending={count} oldest_ms={oldest} slow={} timeouts={} max_ms={} syslog_recv118={}",
            p.send, p.sent, p.send_slow, p.timeouts, p.max_send_ms, p.received
        );
        eprintln!(
            "VMApple | TSS58 syslog reads={} writes={} bytes={} syncs={} errors={} slow={} peak_ms={}",
            p.reads, p.writes, p.bytes, p.syncs, p.errors, p.slow, p.max_write_ms
        );
        eprintln!(
            "VMApple | TSS58 dispatch irq_pending={} irq_returns={} longest_ms={} requests={} attempts={} replies={} unreadable={}",
            p.gaps.len(),
            p.resumed,
            p.max_gap_ms,
            p.requests,
            p.attempts,
            p.replies,
            p.bad_headers
        );
        eprintln!(
            "VMApple | TSS58 lifecycle key_enoent={} key_open={} key_creat={} done_ok={} done_creat={} socket_eof={}",
            p.missing, p.key_open, p.key_create, p.done, p.done_create, p.eof
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::BASE;
    fn task(id: u64, name: &'static str) -> AddressSpace {
        AddressSpace {
            id,
            pid: Some(id as u32),
            startup_image: Some(name),
        }
    }
    fn msg(data: &GuestMemory, id: u32, local: u32, remote: u32) {
        let mut bytes = [0u8; 24];
        bytes[4..8].copy_from_slice(&24u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&remote.to_le_bytes());
        bytes[12..16].copy_from_slice(&local.to_le_bytes());
        bytes[20..24].copy_from_slice(&id.to_le_bytes());
        data.write_at(128, &bytes).unwrap();
    }
    fn mach(id: u32, send: u32, recv: u32) -> Frame {
        let mut f = Frame::default();
        f.x[0] = BASE + 128;
        f.x[1] = u64::from(send != 0) + 2 * u64::from(recv != 0);
        f.x[3] = send as u64;
        f.x[4] = (id as u64) << 32;
        f.x[5] = (recv as u64) << 32;
        f.x[6] = 24;
        f
    }
    fn end(t: &mut Session, s: AddressSpace, mut f: Frame, r: &GuestMemory, rc: u64) {
        f.pc += 4;
        f.x[0] = rc;
        t.returned(s, &f, r, &Mmu::default());
    }

    #[test]
    fn all_senders_include_unknown_tasks_and_track_kernel_reentry() {
        let r = GuestMemory::allocate(PAGE as usize);
        let m = Mmu::default();
        let mut t = Session::default();
        for (i, image) in [
            "recoveryosd",
            "WindowServer",
            "configd",
            "trustd",
            "mobileassetd",
            "runningboardd",
            "systemkeychain",
            "secd",
            "unknown",
        ]
        .into_iter()
        .enumerate()
        {
            let s = task(i as u64 + 1, image);
            let mut f = mach(118, 42, 0);
            f.tpidr_el1 = 100 + i as u64;
            t.call(s, &f, &r, &m, -47);
            t.switched_kernel(17);
            t.switched_kernel(f.tpidr_el1);
            assert_eq!(t.pressure.in_kernel.len(), 1);
            end(&mut t, s, f, &r, 0);
            assert!(t.pressure.in_kernel.is_empty());
        }
        let s = task(11, "securityd");
        let f = mach(118, 42, 42);
        t.call(s, &f, &r, &m, -47);
        end(&mut t, s, f, &r, 0x10004003);
        assert_eq!(
            (t.pressure.send, t.pressure.sent, t.pressure.redispatches),
            (9, 9, 9)
        );
    }

    #[test]
    fn exact_proxy_path_and_window_candidate() {
        let r = GuestMemory::allocate(PAGE as usize);
        let m = Mmu::default();
        let mut t = Session::default();
        let proxy = task(3, "xpcproxy");
        let job = t.token(b"com.apple.recoveryos_agent");
        t.jobs.insert(3, job);
        let f = Frame::default();
        r.write_at(128, b"/System/Library/Agent.app/Contents/MacOS/Other\0")
            .unwrap();
        t.request(proxy, &f, &r, &m, "unknown", BASE + 128, 1);
        r.write_plain(32, &(BASE + 512)).unwrap();
        r.write_at(
            512,
            b"executable_path=/System/Library/Agent.app/Contents/MacOS/Other\0",
        )
        .unwrap();
        assert_eq!(t.agent_hint(&r, &m, BASE), Some("recoveryos_agent"));
        r.write_at(512, b"executable_path=/usr/bin/Other\0")
            .unwrap();
        assert_eq!(t.agent_hint(&r, &m, BASE), None);
        let client = task(4, "recoveryos_agent");
        let server = task(5, "WindowServer");
        let a = mach(42, 123, 456);
        let b = mach(0, 0, 234);
        t.call(client, &a, &r, &m, -47);
        t.call(server, &b, &r, &m, -47);
        msg(&r, 42, 234, 345);
        end(&mut t, server, b, &r, 0);
        end(&mut t, client, a, &r, 0);
        assert_eq!(
            (
                t.pressure.agent_calls,
                t.pressure.agent_returns,
                t.pressure.agent_ws
            ),
            (1, 1, 1)
        );
    }

    #[test]
    fn only_successful_checked_receives_and_distinct_send_timeouts() {
        let r = GuestMemory::allocate(PAGE as usize);
        let m = Mmu::default();
        let mut t = Session::default();
        let server = task(1, "syslogd");
        msg(&r, 118, 500, 0);
        for (size, rc) in [(23, 0), (24, 0x10004003), (24, 0)] {
            let mut f = mach(0, 0, 500);
            f.x[6] = size;
            t.call(server, &f, &r, &m, -47);
            end(&mut t, server, f, &r, rc);
        }
        let mut f = mach(0, 0, 500);
        f.x[0] = BASE + 256;
        f.x[1] |= 1 << 32;
        f.x[6] = 1;
        r.write_at(264, &(BASE + 128).to_le_bytes()).unwrap();
        r.write_at(276, &24u32.to_le_bytes()).unwrap();
        t.call(server, &f, &r, &m, -47);
        end(&mut t, server, f, &r, 0);
        assert_eq!((t.pressure.received, t.pressure.bad_headers), (2, 1));
        let client = task(2, "securityd");
        let f = mach(118, 42, 0);
        t.call(client, &f, &r, &m, -47);
        t.report_pressure(false);
        end(&mut t, client, f, &r, 0x10000004);
        assert_eq!((t.pressure.timeouts, t.pressure.sent), (1, 0));
        t.report_pressure(true);
    }

    #[test]
    fn task_local_reply_right_and_matching_client_header() {
        let r = GuestMemory::allocate(PAGE as usize);
        let m = Mmu::default();
        let mut t = Session::default();
        let server = task(1, "securityd");
        let client = task(2, "security");
        let a = mach(1102, 4867, 1811);
        t.call(client, &a, &r, &m, -47);
        let b = mach(0, 0, 666);
        t.call(server, &b, &r, &m, -47);
        msg(&r, 1102, 666, 5379);
        end(&mut t, server, b, &r, 0);
        let mut unrelated = mach(118, 6663, 0);
        unrelated.tpidrro_el0 = 1;
        t.call(server, &unrelated, &r, &m, -47);
        end(&mut t, server, unrelated, &r, 0);
        assert_eq!(t.pressure.servers[&(1, 5379)].log_calls, 0);
        let nested = mach(118, 6663, 0);
        t.call(server, &nested, &r, &m, -47);
        t.report_pressure(false);
        end(&mut t, server, nested, &r, 0);
        assert_eq!(t.pressure.servers[&(1, 5379)].log_calls, 1);
        for id in [3, 1] {
            let sender = task(id, "securityd");
            let reply = mach(1202, 5379, 0);
            t.call(sender, &reply, &r, &m, -47);
            end(&mut t, sender, reply, &r, 0);
            assert_eq!(t.pressure.attempts, u64::from(id == 1));
        }
        assert_eq!(t.pressure.stages[&1].0, "send_completed");
        msg(&r, 1202, 1811, 0);
        end(&mut t, client, a, &r, 0);
        assert_eq!(t.pressure.replies, 1);
        assert!(t.pressure.stages.is_empty());
    }
    #[test]
    fn syslog_counts_only_successful_bytes() {
        let r = GuestMemory::allocate(PAGE as usize);
        let m = Mmu::default();
        let server = task(5, "syslogd");
        let mut t = Session::default();
        for (n, result, error) in [(397, 13, 0), (121, 5, 1), (408, 0, 0)] {
            let mut f = Frame::default();
            f.x[0] = 4;
            t.call(server, &f, &r, &m, n);
            f.nzcv[2] = error;
            end(&mut t, server, f, &r, result);
        }
        let p = &t.pressure;
        assert_eq!((p.writes, p.bytes, p.errors, p.syncs), (2, 13, 1, 1));
    }

    #[test]
    fn irq_requires_same_thread_and_space() {
        let mut t = Session::default();
        let mut f = Frame::default();
        f.tpidrro_el0 = 1;
        let s = task(1, "securityd");
        t.record_irq(s, &f);
        t.resume_irq(task(2, "security"), &f);
        f.tpidrro_el0 = 2;
        t.resume_irq(s, &f);
        assert_eq!(t.pressure.resumed, 0);
        f.tpidrro_el0 = 1;
        t.resume_irq(s, &f);
        assert_eq!(t.pressure.resumed, 1);
    }
    #[test]
    fn marker_and_socket_eof_are_separate() {
        let r = GuestMemory::allocate(PAGE as usize);
        let m = Mmu::default();
        let mut t = Session::default();
        let s = task(1, "systemkeychain");
        let mut f = Frame::default();
        r.write_at(0, b"/var/run/systemkeychaincheck.done\0")
            .unwrap();
        f.x[0] = BASE;
        f.x[1] = 0x201;
        t.call(s, &f, &r, &m, 5);
        end(&mut t, s, f, &r, 4);
        assert_eq!((t.pressure.done_create, t.pressure.eof), (1, 0));
        let d = task(2, "recoveryosd");
        t.names
            .insert(b"/var/run/systemkeychaincheck.socket".to_vec(), 7);
        t.fds.insert(
            (2, 3),
            Descriptor {
                object: 42,
                kind: "unix",
                endpoint: 7,
                ..Default::default()
            },
        );
        for count in [0, 1] {
            let mut f = Frame::default();
            f.x[0] = 3;
            f.x[2] = count;
            t.call(d, &f, &r, &m, 3);
            end(&mut t, d, f, &r, 0);
            assert_eq!(t.pressure.eof, count);
        }
    }

    #[test]
    fn agent_uses_kernel_identity_for_tls_change_and_retires_terminations() {
        let r = GuestMemory::allocate(PAGE as usize);
        let m = Mmu::default();
        let mut t = Session::default();
        let s = task(5, "recoveryos_agent");
        let mut f = mach(500, 12, 56);
        f.tpidr_el1 = 888;
        f.tpidrro_el0 = 32;
        t.progress.entry(s, &f, 0);
        t.resume_irq(s, &f);
        t.call(s, &f, &r, &m, -47);
        let prior = t.pending[&(5, 32)].thread;
        assert!(prior > LIMIT);
        msg(&r, 600, 56, 0);
        f.tpidrro_el0 = 64;
        f.pc += 4;
        f.x[0] = 0;
        t.returned(s, &f, &r, &m);
        assert!(t.pending.is_empty() && t.live_calls.is_empty());
        assert_eq!((t.pressure.agent_headers, t.pressure.agent_local), (1, 1));
        f.x[0] = 4;
        t.call(s, &f, &r, &m, 368);
        f.tpidrro_el0 = 65;
        t.call(s, &f, &r, &m, 361);
        assert!(t.pending.is_empty() && t.live_calls.is_empty());
        t.resume_irq(s, &f);
        t.call(s, &f, &r, &m, 75);
        assert_ne!(t.pending[&(5, 65)].thread, prior);
        t.report(true);
    }

    #[test]
    fn agent_mismatched_header_is_not_a_local_reply() {
        let r = GuestMemory::allocate(PAGE as usize);
        let s = task(7, "recoveryos_agent");
        let mut t = Session::default();
        let f = mach(80, 81, 82);
        t.call(s, &f, &r, &Mmu::default(), -47);
        msg(&r, 180, 83, 0);
        end(&mut t, s, f, &r, 0);
        assert_eq!((t.pressure.agent_headers, t.pressure.agent_local), (1, 0));
    }

    #[test]
    fn chooser_survives_label_exhaustion_and_tracks_main_across_tls_changes() {
        let r = GuestMemory::allocate(PAGE as usize);
        let m = Mmu::default();
        let mut t = Session::default();
        t.threads.extend((0..LIMIT).map(|i| ((1, i as u64), i + 1)));
        let s = task(5, "Language Chooser");
        let mut f = mach(118, 4355, 0);
        f.tpidr_el1 = 99;
        t.progress.entry(s, &f, 0);
        f.tpidrro_el0 = 123;
        t.resume_irq(s, &f);
        t.call(s, &f, &r, &m, -47);
        assert!(t.pending[&(5, 123)].thread > LIMIT);
        t.switched_kernel(99);
        assert_eq!(t.progress.dispatches, 1);
        let mut worker = mach(118, 4355, 0);
        worker.tpidr_el1 = 100;
        worker.tpidrro_el0 = 123;
        end(&mut t, s, worker, &r, 0);
        assert_eq!(t.pending.len(), 1);
        end(&mut t, s, f, &r, 0);
        assert!(t.pending.is_empty());
        let mut worker = mach(118, 4355, 0);
        worker.tpidr_el1 = 100;
        worker.tpidrro_el0 = 456;
        t.resume_irq(s, &worker);
        t.call(s, &worker, &r, &m, -47);
        assert_eq!(t.progress.main_calls, 1);
        t.retire(s, "exit");
        assert!(!t.progress.watching());
    }

    #[test]
    fn chooser_window_hint_requires_a_unique_overlapping_send() {
        let r = GuestMemory::allocate(PAGE as usize);
        let m = Mmu::default();
        let mut t = Session::default();
        let client = task(5, "Language Chooser");
        let server = task(6, "WindowServer");
        let mut send = mach(810, 77, 12);
        send.tpidr_el1 = 99;
        t.progress.entry(client, &send, 0);
        let recv = mach(0, 0, 10);
        t.call(server, &recv, &r, &m, -47);
        t.call(client, &send, &r, &m, -47);
        msg(&r, 810, 10, 4);
        end(&mut t, server, recv, &r, 0);
        assert_eq!(t.progress.candidates, 1);
        let mut other = mach(810, 12, 0);
        other.tpidrro_el0 = 2;
        other.tpidr_el1 = 100;
        t.call(client, &other, &r, &m, -47);
        let recv = mach(0, 0, 10);
        t.call(server, &recv, &r, &m, -47);
        end(&mut t, server, recv, &r, 0);
        assert_eq!(t.progress.candidates, 1);
    }
}
