//! Native scalar reference algorithms. Each workload is checked separately
//! from the JIT. These timings exclude machine construction and translation.

use crate::SEED;

pub struct Workload {
    pub name: &'static str,
    pub image: &'static [u8],
    pub reference: fn(u64) -> u64,
}

macro_rules! workload {
    ($name:literal, $file:literal, $reference:ident) => {
        Workload {
            name: $name,
            image: include_bytes!(concat!(env!("OUT_DIR"), "/", $file, ".bin")),
            reference: $reference,
        }
    };
}

pub const WORKLOADS: [Workload; 6] = [
    workload!("registers", "probe", registers),
    workload!("split", "split", registers),
    workload!("memory", "memory", memory),
    workload!("branches", "branches", branches),
    workload!("calls", "calls", calls),
    workload!("mixed", "mixed", mixed),
];

fn step(mut value: u64, counter: u64) -> u64 {
    value = value.wrapping_add(counter);
    value ^= value << 13;
    value ^= value >> 7;
    value ^ (value << 17)
}

fn registers(iterations: u64) -> u64 {
    (1..=iterations).rev().fold(SEED, step)
}

fn memory(iterations: u64) -> u64 {
    let mut slot = SEED;
    let mut value = SEED;

    for counter in (1..=iterations).rev() {
        // SAFETY: private, aligned slot. Force the same store/reload as the guest.
        unsafe {
            std::ptr::write_volatile(&mut slot, step(value, counter));
            value = std::ptr::read_volatile(&slot);
        }
    }

    value
}

fn branches(iterations: u64) -> u64 {
    let mut value = SEED;

    for counter in (1..=iterations).rev() {
        if (value as u32) < (value >> 32) as u32 {
            value = std::hint::black_box(value.wrapping_add(counter ^ (value << 7)));
        } else {
            value ^= counter.wrapping_add(value >> 5);
            value = value.wrapping_add(value << 13);
        }
    }

    value
}

#[inline(never)]
fn mix(value: u64, counter: u32) -> u64 {
    let word = (value as u32).wrapping_mul(33).wrapping_add(counter);
    (value >> 3) ^ (u64::from(word) << 32) ^ value.wrapping_add(u64::from(counter))
}

fn calls(iterations: u64) -> u64 {
    (1..=iterations as u32).rev().fold(SEED, mix)
}

fn mixed(iterations: u64) -> u64 {
    let mut table = [0u32; 1024];
    let mut value = SEED;

    for counter in (1..=iterations as u32).rev() {
        let slot = &mut table[value as usize & 1023];
        let previous = *slot;
        *slot = ((value >> 32) as u32).wrapping_add(counter);
        value = mix(value, counter ^ previous);

        if previous & 1 != 0 {
            value ^= u64::from(previous);
        }
    }

    value
}
