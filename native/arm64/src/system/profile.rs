//! Sample warm host intervals and guest instructions independently. Entry
//! counts and per-chain timings alone cannot locate work behind direct links.

use super::cache::{Events, Probe};
use super::{AssistCounts, Stop, Target, Vp, apple::IoProfile};
use std::cmp::Reverse;
use std::collections::HashMap;
use std::fmt::Write;
use std::time::{Duration, Instant};

const CAPACITY: usize = 8192;
const TOP_COUNT: usize = 5;
const TOP_PATHS: usize = 8;
const RECOVERY_ENTRIES: u64 = 32;
const RANKED_WIDTH: usize = "0xffffffffffffffff x8192, ".len();
const PATH_WIDTH: usize = "0xffffffff untranslated/memory with reservation x8192 1000000ns, ".len();

type AssistPath = (u32, &'static str, &'static str);

#[derive(Clone, Copy)]
struct Sample {
    entry: u64,
    assist: Option<(u64, u32)>,
    instructions: u64,
    // Total and pre-JIT wall time, on the same warm dispatch.
    timing: Option<(Duration, Duration)>,
    assist_time: Duration,
    path: &'static str,
    outcome: &'static str,
    mmio_address: Option<u64>,
    evicted: bool,
    revisited: bool,
}

// Snapshot counters only for sampled assists. A memory opcode alone cannot
// distinguish device access from a translation refill or a guest fault.
pub(super) struct AssistTiming {
    start: Instant,
    index: usize,
    refills: [u64; 2],
    evictions: u64,
    revisits: u64,
    faults: u64,
    mmio: u64,
    invalidations: u64,
}

#[derive(Default)]
struct RecoveryCounts {
    entries: u64,
    misses: u64,
    walks: u64,
    refills: u64,
}

// A new flush ends the previous window early so bursts never count work twice.
#[derive(Default)]
struct Recovery {
    flushes: u64,
    start: Option<RecoveryCounts>,
    totals: RecoveryCounts,
}

impl Recovery {
    fn observe(&mut self, vp: &Vp) {
        let cache = &vp.cache;
        let changed = self.flushes != cache.flushes;
        if let Some(start) = &self.start {
            let entries = vp.entries - start.entries;
            if !changed && entries < RECOVERY_ENTRIES {
                return;
            }
            self.totals.entries += entries;
            self.totals.misses += cache.link_misses - start.misses;
            self.totals.walks += cache.events.fetch_walks - start.walks;
            self.totals.refills += cache.refills.iter().sum::<u64>() - start.refills;
            self.start = None;
        }
        if changed {
            self.flushes = cache.flushes;
            self.start = Some(RecoveryCounts {
                entries: vp.entries,
                misses: cache.link_misses,
                walks: cache.events.fetch_walks,
                refills: cache.refills.iter().sum(),
            });
        }
    }
}

pub(super) struct Profile {
    recovery: Recovery,
    since: Instant,
    cpu: Option<Duration>,
    translation: Duration,
    link_misses: u64,
    relinks: u64,
    collisions: u64,
    flushes: u64,
    events: Events,
    generated_bytes: u64,
    refills: [u64; 2],
    io: IoProfile,
    instructions: u64,
    entries: u64,
    assists: u64,
    counts: AssistCounts,
    next: u64,
    seed: u64,
    seen: u64,
    samples: Vec<Sample>,
    hits: Vec<(u64, Option<u32>)>,
    probes: u64,
}

impl Profile {
    pub(super) fn new() -> Self {
        Self {
            recovery: Recovery::default(),
            since: Instant::now(),
            cpu: cpu_time(),
            translation: Duration::ZERO,
            link_misses: 0,
            relinks: 0,
            collisions: 0,
            flushes: 0,
            events: Events::default(),
            generated_bytes: 0,
            refills: [0; 2],
            io: IoProfile::default(),
            instructions: 0,
            entries: 0,
            assists: 0,
            counts: AssistCounts::default(),
            next: 1,
            seed: 1,
            seen: 0,
            samples: Vec::with_capacity(CAPACITY),
            hits: Vec::new(),
            probes: 0,
        }
    }

    // Time sampled entries only. Omit cold compilations from the warm
    // dispatch percentiles, but keep them in the instruction counts.
    pub(super) fn begin(&mut self, vp: &mut Vp) -> Option<(Instant, u64)> {
        self.recovery.observe(vp);
        if vp.entries < self.next {
            return None;
        }
        let draw = self.random();
        let now = Instant::now();
        vp.cache.probe = Some(if draw & 3 == 0 {
            Probe::Instruction((draw >> 2) % super::QUANTUM)
        } else {
            Probe::Clock(now)
        });
        Some((now, vp.cache.compiled))
    }

    pub(super) fn observe(
        &mut self,
        entry: u64,
        vp: &mut Vp,
        stop: &Stop,
        start: Option<(Instant, u64)>,
    ) -> Option<AssistTiming> {
        let interval = start.map(|(start, compiled)| (start, compiled, Instant::now()));
        if vp.entries.is_multiple_of(4096) && self.since.elapsed().as_secs() >= 15 {
            self.report(vp);
        }

        let (start, compiled, end) = interval?;
        let probe = vp.cache.probe.take();

        // Jitter avoids repeatedly hitting the same phase of a loop.
        self.next = vp.entries + 1 + self.random() % 2048;
        let assist = match *stop {
            Stop::Assist(word) => Some((vp.frame.pc, word)),
            _ => None,
        };
        let fault = matches!(stop, Stop::Fault(_));
        let instructions = if fault {
            0
        } else {
            super::QUANTUM - vp.frame.remaining
        };
        let timing = match probe {
            Some(Probe::Clock(entered)) if compiled == vp.cache.compiled && !fault => {
                Some((end - start, entered - start))
            }
            Some(Probe::Hit { block, word }) => {
                self.probes += 1;
                self.hits.push((block, word));
                None
            }
            Some(Probe::Instruction(_)) => {
                self.probes += 1;
                None
            }
            _ => None,
        };
        let index = self.record(Sample {
            entry,
            assist,
            instructions,
            timing,
            assist_time: Duration::ZERO,
            path: if vp.cache.guarded {
                "guard"
            } else {
                "untranslated"
            },
            outcome: "other",
            mmio_address: None,
            evicted: false,
            revisited: false,
        })?;

        assist.map(|(_, word)| {
            self.samples[index].outcome = assist_kind(word, vp);
            AssistTiming {
                index,
                refills: vp.cache.refills,
                evictions: vp.cache.events.data_evictions,
                revisits: vp.cache.events.data_revisits,
                faults: vp.faults,
                mmio: vp.mmio,
                invalidations: vp.invalidations,
                start: Instant::now(),
            }
        })
    }

    pub(super) fn finish_assist(&mut self, timing: AssistTiming, vp: &Vp) {
        let elapsed = timing.start.elapsed();
        let sample = &mut self.samples[timing.index];
        sample.assist_time = elapsed;
        sample.evicted = vp.cache.events.data_evictions != timing.evictions;
        sample.revisited = vp.cache.events.data_revisits != timing.revisits;
        sample.outcome = if vp.faults != timing.faults {
            "fault"
        } else if vp.mmio != timing.mmio {
            sample.mmio_address = Some(vp.last_mmio);
            match &vp.boot.target {
                Target::Xnu(dev) => dev.mmio_name(vp.last_mmio),
                _ => "MMIO",
            }
        } else if vp.invalidations != timing.invalidations {
            "code invalidated"
        } else if vp.cache.refills != timing.refills {
            "TLB refill"
        } else {
            sample.outcome
        };
    }

    fn random(&mut self) -> u64 {
        self.seed ^= self.seed << 13;
        self.seed ^= self.seed >> 7;
        self.seed ^= self.seed << 17;
        self.seed
    }

    fn record(&mut self, sample: Sample) -> Option<usize> {
        self.seen += 1;
        if self.samples.len() < CAPACITY {
            self.samples.push(sample);
            return Some(self.samples.len() - 1);
        }

        // Reservoir sampling keeps long intervals representative.
        let index = (self.random() % self.seen) as usize;
        if index < CAPACITY {
            self.samples[index] = sample;
            return Some(index);
        }
        None
    }

    fn report(&mut self, vp: &Vp) {
        let elapsed = self.since.elapsed().as_secs_f64();
        let instructions = vp.instructions - self.instructions;
        let entries = vp.entries - self.entries;
        let current = &vp.breakdown;
        let previous = &self.counts;

        eprintln!(
            "ARM64 | {:.1}s, {:.1} MIPS, {} dispatches ({:.1} insns/dispatch), {} assists: memory {}, atomics {}, SIMD {}, PAC {}, system {}, scalar {}",
            elapsed,
            instructions as f64 / elapsed / 1e6,
            entries,
            instructions as f64 / entries as f64,
            vp.assists - self.assists,
            current.memory - previous.memory,
            current.atomics - previous.atomics,
            current.simd - previous.simd,
            current.auth - previous.auth,
            current.system - previous.system,
            current.scalar - previous.scalar
        );

        if let Target::Xnu(dev) = &vp.boot.target {
            let now = cpu_time();
            let cpu = std::fmt::from_fn(|out| match (self.cpu, now) {
                (Some(start), Some(end)) => {
                    let percent = end.saturating_sub(start).as_secs_f64() * 100.0 / elapsed;
                    write!(out, "{percent:.1}%")
                }
                _ => out.write_str("n/a"),
            });
            let io = dev.io_profile();
            let (blocks, mappings) = vp.cache.occupancy();

            eprintln!(
                "ARM64 | VP CPU {cpu}, wall ms: JIT {}, USB queue {}, disk queue {}, root writes {:.2} MiB, {blocks} blocks in {mappings} RX mappings",
                (vp.cache.translation - self.translation).as_millis(),
                io.usb_time.saturating_sub(self.io.usb_time).as_millis(),
                io.disk_time.saturating_sub(self.io.disk_time).as_millis(),
                io.root_bytes.saturating_sub(self.io.root_bytes) as f64 / 1_048_576.0,
            );

            let [aux, root, request, response] = std::array::from_fn(|i| {
                io.queue_time[i]
                    .saturating_sub(self.io.queue_time[i])
                    .as_micros()
            });
            eprintln!(
                "ARM64 | queue service us AUX q0 {aux}, root q0 {root}, USB q0 {request}, USB q1 {response}"
            );
            let cache = &vp.cache;
            eprintln!(
                "ARM64 | block limit {} (vector {}), {} dispatch link misses, {} generated bytes, 4 KiB TLB fills read/write {}/{}",
                cache.block_limit(),
                cache.vector_limit(),
                cache.link_misses - self.link_misses,
                cache.generated_bytes - self.generated_bytes,
                cache.refills[0] - self.refills[0],
                cache.refills[1] - self.refills[1]
            );
            eprintln!(
                "ARM64 | {} execution cache flushes, {} occupied primary slots on miss, {} verified physical relinks",
                cache.flushes - self.flushes,
                cache.collisions - self.collisions,
                cache.relinks - self.relinks,
            );
            let events = cache.events;
            eprintln!(
                "ARM64 | EL switches {}, PAN switches {}, TTBR changed/unchanged {}/{}, control writes {}, TLBI VA/full {}/{}, reclaims {}",
                events.switches - self.events.switches,
                events.pan - self.events.pan,
                events.ttbr - self.events.ttbr,
                events.unchanged_ttbr - self.events.unchanged_ttbr,
                events.controls - self.events.controls,
                events.tlbi_va - self.events.tlbi_va,
                events.tlbi_full - self.events.tlbi_full,
                events.reclaim - self.events.reclaim,
            );
            eprintln!(
                "ARM64 | successful fetch walks {}, additional page relinks {}, ASID-only TTBR changes {}, wide VA fallbacks {}, branch source faults {}",
                events.fetch_walks - self.events.fetch_walks,
                events.page_relinks - self.events.page_relinks,
                events.asid_only - self.events.asid_only,
                events.tlbi_wide - self.events.tlbi_wide,
                events.branch_faults - self.events.branch_faults,
            );
            eprintln!(
                "ARM64 | data TLB contexts resumed {}, cold selections {}",
                events.context_hits - self.events.context_hits,
                events.context_misses - self.events.context_misses
            );
            // Count 4 KiB slots here. A single 16 KiB guest walk can
            // fill four slices and a store may also populate the load TLB.
            eprintln!(
                "ARM64 | data TLB slot evictions {}, refills of last evicted tag {}",
                events.data_evictions - self.events.data_evictions,
                events.data_revisits - self.events.data_revisits,
            );
            let recovery = std::mem::take(&mut self.recovery.totals);
            eprintln!(
                "ARM64 | translation flush wall us {}, first {RECOVERY_ENTRIES} dispatches after flush: {} entries, {} link misses, {} fetch walks, {} data refills",
                (events.flush_time - self.events.flush_time).as_micros(),
                recovery.entries,
                recovery.misses,
                recovery.walks,
                recovery.refills
            );
            self.events = events;
            self.relinks = cache.relinks;
            self.collisions = cache.collisions;
            self.flushes = cache.flushes;
            self.link_misses = cache.link_misses;
            self.generated_bytes = cache.generated_bytes;
            self.refills = cache.refills;
            self.cpu = now;
            self.io = io;
            self.translation = vp.cache.translation;
        }

        let assists = self.samples.iter().filter_map(|sample| sample.assist);
        let pcs = top(self.samples.iter().map(|sample| sample.entry));
        let words = top(assists.clone().map(|(_, word)| u64::from(word)));
        let exits = top(assists.map(|(pc, _)| pc));

        eprintln!(
            "ARM64 | {} samples, dispatch PCs [{pcs}], assist PCs [{exits}], opcodes [{words}]",
            self.samples.len()
        );

        let rank_pcs = |select: fn(&Sample) -> bool| {
            top(self
                .samples
                .iter()
                .filter(|s| select(s))
                .filter_map(|s| s.assist.map(|(pc, _)| pc)))
        };
        eprintln!(
            "ARM64 | sampled data TLB refill PCs [{}], eviction PCs [{}], last-evicted refill PCs [{}]",
            rank_pcs(|s| s.outcome == "TLB refill"),
            rank_pcs(|s| s.evicted),
            rank_pcs(|s| s.revisited),
        );

        // Long chains are underrepresented in exit counts. Rank their
        // entry PCs by guest work and report sampled times separately.
        let mut work = HashMap::with_capacity(self.samples.len());
        let mut cost = HashMap::with_capacity(self.samples.len());
        let mut dispatch_times = Vec::with_capacity(self.samples.len());
        let mut assist_times = Vec::with_capacity(self.samples.len());
        let mut mmio_cost = HashMap::new();
        let mut simd_cost = HashMap::new();
        let mut paths = HashMap::new();
        let mut host = HashMap::new();
        let mut lookup = Duration::ZERO;
        let mut execution = Duration::ZERO;
        let mut assist_total = Duration::ZERO;

        for sample in &self.samples {
            *work.entry(sample.entry).or_insert(0u64) += sample.instructions;
            if let Some((total, before)) = sample.timing {
                lookup += before;
                assist_total += sample.assist_time;
                let run = total.saturating_sub(before);
                execution += run;
                *host.entry(sample.entry).or_default() += run.as_nanos() as u64;
                dispatch_times.push(total);
            }
            if sample.assist_time.is_zero() {
                continue;
            }

            assist_times.push(sample.assist_time);
            if let Some((_, word)) = sample.assist {
                let elapsed = sample.assist_time.as_nanos() as u64;
                *cost.entry(u64::from(word)).or_default() += elapsed;
                if let Some(pa) = sample.mmio_address {
                    *mmio_cost.entry(pa).or_default() += elapsed;
                }
                let key = (word, sample.path, sample.outcome);
                let (ns, count) = paths.entry(key).or_insert((0u64, 0u64));
                *ns += elapsed;
                *count += 1;
                if super::uses_fp(word) {
                    *simd_cost.entry(u64::from(word)).or_default() += elapsed;
                }
            }
        }

        eprintln!(
            "ARM64 | {} warm samples, lookup/JIT chain/assist {}/{}/{} ns, chain entry PCs by host ns [{}]",
            dispatch_times.len(),
            lookup.as_nanos(),
            execution.as_nanos(),
            assist_total.as_nanos(),
            ranked(host)
        );

        if !mmio_cost.is_empty() {
            eprintln!(
                "ARM64 | sampled MMIO physical addresses by total host ns [{}]",
                ranked(mmio_cost)
            );
        }

        let blocks = self.hits.iter().map(|&(pc, _)| pc);
        let words = self
            .hits
            .iter()
            .filter_map(|&(_, word)| word.map(u64::from));
        eprintln!(
            "ARM64 | {}/{} guest instruction probes hit, linked block PCs [{}], executed opcodes [{}]",
            self.hits.len(),
            self.probes,
            top(blocks),
            top(words)
        );
        self.hits.clear();
        self.probes = 0;

        eprintln!(
            "ARM64 | sampled ns p50/p95: warm dispatch {}, assist {} | entry PCs by guest instructions [{}]",
            percentiles(&mut dispatch_times),
            percentiles(&mut assist_times),
            ranked(work)
        );

        eprintln!(
            "ARM64 | sampled assist opcodes by total host ns [{}]",
            ranked(cost)
        );
        if !paths.is_empty() {
            let mut rows: Vec<_> = paths.into_iter().collect();
            rows.sort_unstable_by_key(|&(key, (ns, _))| (Reverse(ns), key));
            let pac = rows
                .iter()
                .filter(|((_, _, outcome), _)| outcome.starts_with("PAC "));
            let pac = ranked_paths(pac.copied());
            if !pac.is_empty() {
                eprintln!("ARM64 | sampled PAC guard exits by host ns [{pac}]");
            }
            eprintln!(
                "ARM64 | sampled assist paths by host ns [{}]",
                ranked_paths(rows.into_iter())
            );
        }
        if !simd_cost.is_empty() {
            eprintln!(
                "ARM64 | sampled SIMD assists by total host ns [{}]",
                ranked(simd_cost)
            );
        }
        self.since = Instant::now();
        self.instructions = vp.instructions;
        self.entries = vp.entries;
        self.assists = vp.assists;
        self.counts = vp.breakdown;
        self.samples.clear();
        self.seen = 0;
    }
}

fn assist_kind(word: u32, vp: &Vp) -> &'static str {
    if super::uses_fp(word) && !vp.frame.fp_enabled {
        "FP disabled"
    } else if super::pauth::matches(word) {
        if vp.cache.guarded {
            vp.cache
                .pointer_miss(word, &vp.frame)
                .unwrap_or("pointer auth")
        } else {
            "pointer auth"
        }
    } else if super::atomic::is_atomic(word) {
        "atomic"
    } else if word & 0x0a000000 != 0x08000000 {
        "other"
    } else if vp.frame.exclusive_size != 0 {
        "memory with reservation"
    } else {
        "memory"
    }
}

// VP thread time excludes scheduling delays, supervisor waits and guest WFI.
#[cfg(windows)]
fn cpu_time() -> Option<Duration> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::{GetCurrentThread, GetThreadTimes};

    let [mut created, mut exit, mut kernel, mut user] = [FILETIME::default(); 4];
    // SAFETY: pseudo-handle for this thread and four separate writable FILETIMEs.
    let success = unsafe {
        GetThreadTimes(
            GetCurrentThread(),
            &mut created,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    };
    if success == 0 {
        return None;
    }

    let ticks = |time: FILETIME| (u64::from(time.dwHighDateTime) << 32) | time.dwLowDateTime as u64;
    Some(Duration::from_nanos((ticks(kernel) + ticks(user)) * 100))
}

#[cfg(target_os = "linux")]
fn cpu_time() -> Option<Duration> {
    let stats = std::fs::read_to_string("/proc/thread-self/schedstat").ok()?;
    let nanos = stats.split_whitespace().next()?.parse().ok()?;
    Some(Duration::from_nanos(nanos))
}

#[cfg(not(any(windows, target_os = "linux")))]
fn cpu_time() -> Option<Duration> {
    None
}

fn percentiles(times: &mut [Duration]) -> String {
    if times.is_empty() {
        return "n/a".into();
    }
    times.sort_unstable();
    format!(
        "{}/{}",
        times[times.len() / 2].as_nanos(),
        times[times.len() * 95 / 100].as_nanos()
    )
}

fn top(values: impl Iterator<Item = u64>) -> String {
    let mut counts = HashMap::new();
    for value in values {
        *counts.entry(value).or_insert(0u64) += 1;
    }
    ranked(counts)
}

fn ranked(counts: HashMap<u64, u64>) -> String {
    let mut ranked: Vec<_> = counts.into_iter().collect();
    ranked.sort_unstable_by_key(|&(value, count)| (Reverse(count), value));

    let mut result = String::with_capacity(ranked.len().min(TOP_COUNT) * RANKED_WIDTH);
    for (value, count) in ranked.into_iter().take(TOP_COUNT) {
        if !result.is_empty() {
            result.push_str(", ");
        }
        write!(result, "{value:#010x} x{count}").unwrap();
    }
    result
}

fn ranked_paths(rows: impl Iterator<Item = (AssistPath, (u64, u64))>) -> String {
    let mut result = String::with_capacity(rows.size_hint().0.min(TOP_PATHS) * PATH_WIDTH);
    for ((word, path, outcome), (ns, count)) in rows.take(TOP_PATHS) {
        if !result.is_empty() {
            result.push_str(", ");
        }
        write!(result, "{word:#010x} {path}/{outcome} x{count} {ns}ns").unwrap();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sampled_assists_separate_guards_from_device_and_refill_outcomes() {
        use crate::system::BASE;
        let mut vp = Vp::for_test(BASE, 0);
        let mut profile = Profile::new();
        vp.cache.guarded = true;
        vp.frame.remaining = 1;
        for outcome in ["MMIO", "TLB refill", "fault"] {
            vp.entries = profile.next;
            let start = profile.begin(&mut vp);
            let stop = Stop::Assist(0x790002d3);
            let timing = profile.observe(BASE, &mut vp, &stop, start).unwrap();
            match outcome {
                "MMIO" => vp.mmio += 1,
                "TLB refill" => {
                    vp.cache.refills[1] += 1;
                    vp.cache.events.data_evictions += 4;
                    vp.cache.events.data_revisits += 1;
                }
                _ => vp.faults += 1,
            }
            profile.finish_assist(timing, &vp);
            let sample = profile.samples.last().unwrap();
            assert_eq!((sample.path, sample.outcome), ("guard", outcome));
            assert_eq!(sample.evicted, outcome == "TLB refill");
            assert_eq!(sample.revisited, outcome == "TLB refill");
        }
    }

    #[test]
    fn consecutive_flushes_close_recovery_windows_once() {
        use crate::system::BASE;
        let mut vp = Vp::for_test(BASE, 0);
        let mut recovery = Recovery::default();
        vp.cache.flush();
        recovery.observe(&vp);
        vp.entries += 3;
        vp.cache.flush();
        vp.cache.link_misses += 2;
        recovery.observe(&vp);
        vp.entries += 32;
        vp.cache.refills[1] += 5;
        vp.cache.events.fetch_walks += 1;
        recovery.observe(&vp);
        vp.entries += 1;
        recovery.observe(&vp);
        let totals = recovery.totals;
        assert_eq!(totals.entries, 35);
        assert_eq!(totals.misses, 2);
        assert_eq!(totals.walks, 1);
        assert_eq!(totals.refills, 5);
    }

    #[test]
    fn ranking_is_bounded_and_stable() {
        assert_eq!(
            top([9, 2, 7, 9, 3, 4, 8].into_iter()),
            "0x00000009 x2, 0x00000002 x1, 0x00000003 x1, 0x00000004 x1, 0x00000007 x1"
        );
        assert!(top(std::iter::empty()).is_empty());
    }
}
