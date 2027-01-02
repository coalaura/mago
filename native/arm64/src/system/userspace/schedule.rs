//! Single VP execution accounting for verbose boots. ERET starts a userspace
//! interval, exception entry ends it. No kernel instructions are billed to a
//! process. An inactive process may be sleeping or blocked, not necessarily
//! runnable. Host elapsed times include pauses in the emulator.
use super::*;
use std::time::Instant;

#[derive(Default, Clone, Copy)]
struct Usage {
    instructions: u64,
    resumes: u64,
    svc: u64,
    preemptions: u64,
}

#[derive(Default)]
struct Process {
    space: AddressSpace,
    phase: [Usage; 2],
    last: Option<Instant>,
    max_gap_ms: u64,
    selector: i32,
    exited: bool,
}

#[derive(Default, Clone, Copy)]
struct Lines {
    physical: u64,
    virtual_timer: u64,
    gfx: u64,
    surface: u64,
    other: u64,
}
impl Lines {
    fn count(&mut self, id: u32) {
        match id {
            30 => self.physical += 1,
            27 => self.virtual_timer += 1,
            49 => self.gfx += 1,
            48 => self.surface += 1,
            1020..=1023 => {}
            _ => self.other += 1,
        }
    }
}

#[derive(Default, Clone, Copy)]
struct Phase {
    entry: u64,
    user: u64,
    switches: u64,
    services: u64,
    new_exec: u64,
    previous: u64,
    high: Lines,
    ack: Lines,
    eoi: Lines,
}

// First observed EL0 destination following one or more acknowledgments.
// Coalesced acknowledgments and time in the kernel are counted separately.
// A return to a task cannot tell us which thread was runnable at the IRQ.
#[derive(Default)]
struct Delivery {
    pending: Option<Instant>,
    coalesced: u64,
    window: u64,
    recovery: u64,
    other: u64,
    peak_us: u128,
    previous_user: Option<u64>,
    between: u64,
    samples: u64,
}
impl Delivery {
    fn ack(&mut self, user: u64) {
        if self.pending.is_some() {
            self.coalesced += 1;
        } else {
            self.pending = Some(Instant::now());
        }
        if let Some(last) = self.previous_user.replace(user) {
            self.between += user.saturating_sub(last);
            self.samples += 1;
        }
    }
    fn resume(&mut self, name: &str) {
        if let Some(t) = self.pending.take() {
            self.peak_us = self.peak_us.max(t.elapsed().as_micros());
            match name {
                "WindowServer" => self.window += 1,
                "syslogd" | "configd" | "recoveryos_agent" | "recoveryosd" | "Language Chooser"
                | "LanguageChooser" => self.recovery += 1,
                _ => self.other += 1,
            }
        }
    }
}

#[derive(Default)]
pub(in crate::system) struct Scheduler {
    gfx: Delivery,
    timer_delivery: Delivery,
    prior_clock: Option<[u64; 5]>,
    kernel_switches: u64,
    timer_events: u64,
    late_1ms: u64,
    peak_late_us: u64,
    raised: Option<Instant>,
    ack_peak_us: u64,
    processes: BTreeMap<u64, Process>,
    running: Option<(u64, u64)>,
    phase: [Phase; 2],
    scanout: bool,
    switched: Option<Instant>,
    missing: u64,
    focus: [u64; 2],
    last_display: Option<(Instant, [u64; 7])>,
    last_summary: Option<(Instant, u64, u64, u64, u64)>,
}

fn tracked(image: &str) -> bool {
    matches!(
        image,
        "systemkeychain"
            | "logger"
            | "security"
            | "securityd"
            | "security-checksystem"
            | "recoveryosd"
            | "WindowServer"
            | "Installer Progress"
            | "syslogd"
            | "logd"
            | "notifyd"
            | "launchd"
            | "trustd"
    ) || matches!(session::class(image), "network" | "ui" | "activation")
}

impl Scheduler {
    pub(super) fn resume(&mut self, s: AddressSpace, at: u64) {
        if s.id == 0 {
            return;
        }
        let i = self.scanout as usize;
        if self.gfx.pending.is_some() || self.timer_delivery.pending.is_some() {
            self.gfx.resume(s.startup_hint());
            self.timer_delivery.resume(s.startup_hint());
        }
        let phase = &mut self.phase[i];
        if phase.previous != 0 && phase.previous != s.id {
            phase.switches += 1;
        }
        phase.previous = s.id;
        self.running = Some((s.id, at));
        if self.processes.len() >= 1024 && !self.processes.contains_key(&s.id) {
            self.missing += 1;
            return;
        }
        let p = self.processes.entry(s.id).or_default();
        p.space = s;
        p.phase[i].resumes += 1;
        let now = Instant::now();
        if let Some(last) = p.last.replace(now) {
            p.max_gap_ms = p
                .max_gap_ms
                .max(now.duration_since(last).as_millis() as u64);
        }
    }

    pub(super) fn svc(&mut self, s: AddressSpace, selector: i32) {
        let i = self.scanout as usize;
        if let Some(p) = self.processes.get_mut(&s.id) {
            p.phase[i].svc += 1;
            p.selector = selector;
            p.exited |= selector == SYS_EXIT;
        }
        self.phase[i].services += 1;
        self.phase[i].new_exec += u64::from(matches!(
            selector,
            SYS_EXECVE | SYS_MAC_EXECVE | SYS_POSIX_SPAWN
        ));
    }

    fn account(&mut self, at: u64, irq: bool, finish: bool) {
        let Some((id, start)) = self.running.take() else {
            return;
        };
        let count = at.saturating_sub(start);
        let i = self.scanout as usize;
        self.phase[i].user += count;
        if let Some(p) = self.processes.get_mut(&id) {
            p.phase[i].instructions += count;
            p.phase[i].preemptions += u64::from(irq);
            p.last = Some(Instant::now());
        }
        if !finish {
            self.running = Some((id, at));
        }
    }

    pub(in crate::system) fn trap(&mut self, at: u64, irq: bool) {
        self.account(at, irq, true);
        self.phase[self.scanout as usize].entry += u64::from(irq);
    }

    pub(super) fn switched_kernel(&mut self) {
        self.kernel_switches += 1;
    }

    pub(in crate::system) fn deadline(&mut self, id: u32, ticks: u64) {
        if id == 27 {
            let us = ticks / (crate::system::HZ / 1_000_000);
            self.timer_events += 1;
            self.late_1ms += u64::from(us >= 1000);
            self.peak_late_us = self.peak_late_us.max(us);
            self.raised = Some(Instant::now());
        }
    }

    pub(in crate::system) fn timer(&mut self, id: u32) {
        self.phase[self.scanout as usize].high.count(id);
    }
    pub(in crate::system) fn ack(&mut self, id: u32) {
        if id == 27
            && let Some(t) = self.raised.take()
        {
            self.ack_peak_us = self.ack_peak_us.max(t.elapsed().as_micros() as u64);
        }
        if self.scanout {
            match id {
                49 => self.gfx.ack(self.phase[1].user),
                27 => self.timer_delivery.ack(self.phase[1].user),
                _ => {}
            }
        }
        self.phase[self.scanout as usize].ack.count(id);
    }
    pub(in crate::system) fn eoi(&mut self, id: u32) {
        self.phase[self.scanout as usize].eoi.count(id);
    }

    pub(in crate::system) fn scanout(&mut self, at: u64) {
        if self.scanout {
            return;
        }
        self.account(at, false, false);
        self.kernel_switches = 0;
        self.timer_events = 0;
        self.late_1ms = 0;
        self.peak_late_us = 0;
        self.raised = None;
        self.ack_peak_us = 0;
        self.scanout = true;
        self.switched = Some(Instant::now());
        self.last_summary = None;
        self.focus = [0; 2];
        eprintln!(
            "VMApple | tss57_handoff instructions={at} pre_el0={} pre_svc={} pre_exec={}",
            self.phase[0].user, self.phase[0].services, self.phase[0].new_exec
        );
    }

    // Align the deltas with the five-second EL0 samples. Count equality
    // only where the preview already compared every byte. Never infer
    // duplication from the number of draws, or suppress guest interrupts.
    pub(in crate::system) fn display(&mut self, totals: [u64; 4], guest_ticks: u64) {
        if !self.scanout {
            return;
        }
        let [painted, compared, identical, service_us] = totals;
        let ack = self.phase[1].ack;
        let draws = pvg::runtime::capture_trace::progress()[1];
        let now = Instant::now();
        let clock = [
            guest_ticks,
            self.phase[1].user,
            self.timer_events,
            self.late_1ms,
            self.kernel_switches,
        ];
        let prior = self.prior_clock.replace(clock);
        let current = [
            painted,
            compared,
            identical,
            service_us,
            ack.gfx,
            ack.surface,
            draws,
        ];
        if let Some((then, previous)) = self.last_display.replace((now, current)) {
            let [
                painted,
                compared,
                identical,
                service_us,
                gfx_irq,
                surface_irq,
                draws,
            ] = std::array::from_fn(|i| current[i].saturating_sub(previous[i]));
            let ms = now.duration_since(then).as_millis();
            if let Some(last) = prior
                && ms != 0
            {
                let [ticks, user, deadlines, late, switches] =
                    std::array::from_fn(|i| clock[i].saturating_sub(last[i]));
                let guest_us = ticks / (crate::system::HZ / 1_000_000);
                eprintln!(
                    "VMApple | TSS62 clock host_ms={ms} guest_us={guest_us} service_us={service_us} user={user} gfx_irq={gfx_irq} deadlines={deadlines} late={late} switches={switches}"
                );
            }
            if ms != 0 {
                eprintln!(
                    "VMApple | TSS61 display ms={ms} painted={painted} compared={compared} identical={identical} service_us={service_us} gfx_irq={gfx_irq} surface_irq={surface_irq} draws={draws}"
                );
            }
        }
    }

    pub(in crate::system) fn report(&mut self, at: u64, finish: bool) {
        self.account(at, false, false);
        let now = Instant::now();
        let phase = self.scanout as usize;
        let p = self.phase[phase];
        eprintln!(
            "VMApple | TSS59 scheduler post={phase} context_changes={} deadlines={} late_1ms={} max_guest_late_us={} max_host_ack_us={}",
            self.kernel_switches,
            self.timer_events,
            self.late_1ms,
            self.peak_late_us,
            self.ack_peak_us
        );
        if self.scanout {
            let graphics = &self.gfx;
            let timer = &self.timer_delivery;
            let mean = graphics.between.checked_div(graphics.samples).unwrap_or(0);
            eprintln!(
                "VMApple | TSS62 delivery gfx_ws={} gfx_focus={} gfx_other={} gfx_batch={} gfx_peak_us={} user_per_gfx={mean}",
                graphics.window, graphics.recovery, graphics.other, graphics.coalesced, graphics.peak_us
            );
            eprintln!(
                "VMApple | TSS62 timer timer_ws={} timer_focus={} timer_other={} timer_batch={} timer_peak_us={}",
                timer.window, timer.recovery, timer.other, timer.coalesced, timer.peak_us
            );
        }
        let (mut window, mut network, mut chain) = (0u64, 0u64, 0u64);
        let mut focus = [0u64; 2];
        for (&id, task) in &self.processes {
            let name = task.space.startup_hint();
            let usage = task.phase[phase];
            let instructions = usage.instructions;
            if name == "syslogd" {
                focus[0] += instructions;
            } else if matches!(name, "Language Chooser" | "LanguageChooser") {
                focus[1] += instructions;
            }
            if name == "WindowServer" {
                window += instructions;
            }
            if session::class(name) == "network" {
                network += instructions;
            }
            if matches!(
                name,
                "logger" | "security" | "systemkeychain" | "security-checksystem"
            ) {
                chain += instructions;
            }
            if !finish && !tracked(name) && !matches!(name, "sh" | "bash") {
                continue;
            }
            if task.exited && !finish {
                continue;
            }
            let age = task
                .last
                .map_or(0, |t| now.saturating_duration_since(t).as_millis());
            eprintln!(
                "VMApple | tss57_run space={id} pid={} image={name} post={phase} before={} after={} resumes={} svc={} irq={} last_selector={} idle_ms={age} max_gap_ms={} exited={} at={at}",
                task.space.pid.unwrap_or(0),
                task.phase[0].instructions,
                task.phase[1].instructions,
                usage.resumes,
                usage.svc,
                usage.preemptions,
                task.selector,
                task.max_gap_ms,
                task.exited
            );
        }
        if let Some((t, total, ws, net, key)) = self
            .last_summary
            .replace((now, p.user, window, network, chain))
        {
            let elapsed = now.duration_since(t).as_millis();
            let user = p.user.saturating_sub(total);
            let ws_delta = window.saturating_sub(ws);
            let share = (u128::from(ws_delta) * 10000)
                .checked_div(u128::from(user))
                .unwrap_or(0);
            eprintln!(
                "VMApple | TSS60 interval post={phase} ms={elapsed} user={user} window={ws_delta} window_bp={share} syslog={} chooser={}",
                focus[0].saturating_sub(self.focus[0]),
                focus[1].saturating_sub(self.focus[1])
            );
            eprintln!(
                "VMApple | tss57_interval post={phase} ms={} el0={} window={} network={} helpers={} at={at}",
                now.duration_since(t).as_millis(),
                p.user - total,
                window - ws,
                network - net,
                chain - key
            );
        }
        self.focus = focus;
        let elapsed = self
            .switched
            .map_or(0, |t| now.duration_since(t).as_millis());
        eprintln!(
            "VMApple | TSS57 schedule post={phase} ms={elapsed} user={} window={window} network={network} helpers={chain} switches={} exec={}",
            p.user, p.switches, p.new_exec
        );
        eprintln!(
            "VMApple | TSS57 timers post={phase} physical={} virtual={} phys_ack={} virt_ack={} phys_eoi={} virt_eoi={} irqs={}",
            p.high.physical,
            p.high.virtual_timer,
            p.ack.physical,
            p.ack.virtual_timer,
            p.eoi.physical,
            p.eoi.virtual_timer,
            p.entry
        );
        eprintln!(
            "VMApple | TSS57 interrupt post={phase} gfx_ack={} gfx_eoi={} surface_ack={} surface_eoi={} other_ack={} other_eoi={} untracked={}",
            p.ack.gfx,
            p.eoi.gfx,
            p.ack.surface,
            p.eoi.surface,
            p.ack.other,
            p.eoi.other,
            self.missing
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn deadlines_reset_at_handoff() {
        let mut t = Scheduler::default();
        t.deadline(30, 48000);
        t.deadline(27, 24000);
        assert_eq!((t.timer_events, t.peak_late_us, t.late_1ms), (1, 1000, 1));
        t.ack(27);
        assert!(t.raised.is_none());
        t.scanout(1);
        t.deadline(27, 24);
        assert_eq!((t.timer_events, t.peak_late_us, t.late_1ms), (1, 1, 0));
    }

    #[test]
    fn irq_batches_have_one_next_user_destination() {
        let mut d = Delivery::default();
        d.ack(100);
        d.ack(100);
        d.resume("WindowServer");
        d.resume("configd");
        d.ack(140);
        d.resume("recoveryos_agent");
        assert_eq!(
            (
                d.coalesced,
                d.window,
                d.recovery,
                d.other,
                d.between,
                d.samples
            ),
            (1, 1, 1, 0, 40, 2)
        );
    }

    #[test]
    fn splits_at_first_paint_and_excludes_kernel_time() {
        let mut t = Scheduler::default();
        let a = AddressSpace {
            id: 1,
            pid: Some(157),
            startup_image: Some("logger"),
        };
        let b = AddressSpace {
            id: 2,
            pid: Some(97),
            startup_image: Some("WindowServer"),
        };
        t.resume(a, 100);
        t.scanout(130);
        t.scanout(135);
        t.svc(a, 3);
        t.trap(140, false);
        t.resume(b, 290);
        t.trap(320, true);
        t.trap(350, true);
        t.resume(a, 410);
        t.report(420, false);
        t.trap(430, false);
        assert_eq!((t.phase[0].user, t.phase[1].user), (30, 60));
        assert_eq!(t.processes[&1].phase[1].instructions, 30);
        assert_eq!(t.processes[&2].phase[1].preemptions, 1);
        assert_eq!(t.phase[1].switches, 1);
        t.timer(27);
        t.ack(27);
        t.eoi(27);
        t.ack(49);
        t.ack(1023);
        let p = t.phase[1];
        assert_eq!(
            (
                p.high.virtual_timer,
                p.ack.virtual_timer,
                p.eoi.virtual_timer,
                p.ack.gfx,
                p.ack.other
            ),
            (1, 1, 1, 1, 0)
        );
    }
}
