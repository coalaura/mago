//! Sample dispatcher entries and interpreter exits. Direct JIT links bypass
//! the dispatcher, so sample frequency measures events rather than CPU time.

use super::{AssistCounts, Stop, Target, Vp, apple::IoProfile};
use std::cmp::Reverse;
use std::collections::HashMap;
use std::fmt::Write;
use std::time::{Duration, Instant};

const CAPACITY: usize = 8192;
const TOP_COUNT: usize = 5;
const RANKED_WIDTH: usize = "0xffffffffffffffff x8192, ".len();

#[derive(Clone, Copy)]
struct Sample {
    entry: u64,
    assist: Option<(u64, u32)>,
}

pub(super) struct Profile {
    since: Instant,
    cpu: Option<Duration>,
    translation: Duration,
    io: IoProfile,
    instructions: u64,
    entries: u64,
    assists: u64,
    counts: AssistCounts,
    next: u64,
    seed: u64,
    seen: u64,
    samples: Vec<Sample>,
}

impl Profile {
    pub(super) fn new() -> Self {
        Self {
            since: Instant::now(),
            cpu: cpu_time(),
            translation: Duration::ZERO,
            io: IoProfile::default(),
            instructions: 0,
            entries: 0,
            assists: 0,
            counts: AssistCounts::default(),
            next: 1,
            seed: 1,
            seen: 0,
            samples: Vec::with_capacity(CAPACITY),
        }
    }

    pub(super) fn observe(&mut self, entry: u64, vp: &Vp, stop: &Stop) {
        if vp.entries >= self.next {
            // Jitter avoids repeatedly hitting the same phase of a loop.
            self.next = vp.entries + 1 + self.random() % 2048;
            let assist = match *stop {
                Stop::Assist(word) => Some((vp.frame.pc, word)),
                _ => None,
            };
            self.record(Sample { entry, assist });
        }

        if vp.entries.is_multiple_of(4096) && self.since.elapsed().as_secs() >= 15 {
            self.report(vp);
        }
    }

    fn random(&mut self) -> u64 {
        self.seed ^= self.seed << 13;
        self.seed ^= self.seed >> 7;
        self.seed ^= self.seed << 17;
        self.seed
    }

    fn record(&mut self, sample: Sample) {
        self.seen += 1;
        if self.samples.len() < CAPACITY {
            self.samples.push(sample);
            return;
        }

        // Reservoir sampling keeps long intervals representative.
        let index = (self.random() % self.seen) as usize;
        if index < CAPACITY {
            self.samples[index] = sample;
        }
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

        self.since = Instant::now();
        self.instructions = vp.instructions;
        self.entries = vp.entries;
        self.assists = vp.assists;
        self.counts = vp.breakdown;
        self.samples.clear();
        self.seen = 0;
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

fn top(values: impl Iterator<Item = u64>) -> String {
    let mut counts = HashMap::new();
    for value in values {
        *counts.entry(value).or_insert(0u32) += 1;
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranking_is_bounded_and_stable() {
        assert_eq!(
            top([9, 2, 7, 9, 3, 4, 8].into_iter()),
            "0x00000009 x2, 0x00000002 x1, 0x00000003 x1, 0x00000004 x1, 0x00000007 x1"
        );
        assert!(top(std::iter::empty()).is_empty());
    }
}
