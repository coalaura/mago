//! Single-VP block cache. Generated code is immutable after publication.
//! Only private, tagged slots can link blocks. The dispatcher owns every
//! executable mapping and unlinks it before eviction.
mod atomic;
mod neon;
mod pointer;

use super::{Access, Barrier, Board, Fault, Mmu, PAGE};
use crate::decode::{Instruction, Memory, Op, Operand, SP, Test, decode, zero};
use crate::emit::Allocation;
use crate::jit::{Frame, branch, executable};
use anyhow::{Result, ensure};
use guestmem::GuestMemory;
use iced_x86::code_asm::*;
use memmap2::Mmap;
use std::collections::HashMap;
use std::mem::{offset_of, size_of};
use std::time::{Duration, Instant};

const LINES: usize = 256;
// Keep the last victim of a four-way set live for the next probe.
const WAYS: usize = 5;
// Per EL, including the active context. No guest-controlled growth.
const DATA_CONTEXTS: usize = 4;
const DEFAULT_BLOCK: u64 = 128;
// Unrolled vector loops can keep their pins through the back edge. Still
// stop at a single translation slice, and honor smaller diagnostic limits.
const VECTOR_BLOCK: u64 = 576;
const MIN_VECTOR_INSTRUCTIONS: usize = 16;
const MAX_SIDE_EXITS: usize = 2;
const MIN_SPECIALIZE: usize = 48;
const MIN_STACK_READS: usize = 3;
const MAX_STACK_READ_SPAN: i32 = 256;
const TABLE_LOADS: usize = 4;
const LINKS: usize = 16384;
const HINT_PAGES: usize = 1024;
const SPILL: usize = 4096;
const RETURNS: usize = 512;
const LANDINGS: usize = 512;
const PACK: usize = 8;
const LIMIT: usize = 65536;
const SPARSE_LIMIT: usize = 1024;
const _: () = assert!(LINKS.is_multiple_of(SPILL) && SPILL.is_power_of_two());
const _: () = assert!(LINKS.is_multiple_of(RETURNS));
const _: () = assert!(LANDINGS.is_power_of_two());
const PC: i32 = offset_of!(Frame, pc) as i32;
const INSTRUCTION: i32 = offset_of!(Frame, instruction) as i32;
const LEFT: i32 = offset_of!(Frame, remaining) as i32;
const SIDE_EXIT_REMAINING: i32 = offset_of!(Frame, side_exit_remaining) as i32;
const FP_ENABLED: i32 = offset_of!(Frame, fp_enabled) as i32;
const ZVA_ENABLED: i32 = offset_of!(Frame, zva_enabled) as i32;
const USER: i32 = offset_of!(Frame, user) as i32;
const USER_SB_COUNT: i32 = offset_of!(Frame, user_sb_count) as i32;
const TPIDR_EL1: i32 = offset_of!(Frame, tpidr_el1) as i32;
const TPIDR_EL0: i32 = offset_of!(Frame, tpidr_el0) as i32;
const TPIDRRO_EL0: i32 = offset_of!(Frame, tpidrro_el0) as i32;
const RAM_BASE: i32 = offset_of!(Frame, ram_base) as i32;
const EXCLUSIVE_PA: i32 = offset_of!(Frame, exclusive_pa) as i32;
const EXCLUSIVE_SIZE: i32 = offset_of!(Frame, exclusive_size) as i32;
const SLOW: u32 = 1;
const MISS: u32 = 2;
// Both assist exits charge the instruction. A guard had native code but
// deferred to the interpreter before any architectural side effects.
const GUARD: u32 = 3;

type Trampoline = extern "win64" fn(*mut Frame, *mut u8, u64, *const Tables, *const u8) -> u32;

#[derive(Clone, Copy)]
#[repr(C)]
struct Slot {
    tag: u64,
    value: u64,
}

// VA pages are aligned. Executable PCs must also be aligned before lookup.
const EMPTY: Slot = Slot {
    tag: u64::MAX,
    value: 0,
};

// A flush invalidates virtual links even when the underlying code page
// survives. Re-link only AFTER a fresh, permission-checked fetch confirms
// both the virtual PC and physical page. Never consulted by generated code.
#[derive(Clone, Copy)]
struct CachedBlock {
    slot: Slot,
    page: u64,
    last_used: u64,
}

const UNRESOLVED: CachedBlock = CachedBlock {
    slot: EMPTY,
    page: 0,
    last_used: 0,
};

// Spread branches at the same offset in different 64 KiB regions.
// Keep the indirect path in chain() in sync with this hash.
fn block_index(pc: u64) -> usize {
    ((pc >> 2) ^ (pc >> 16)) as usize % LINKS
}

// One bit per guest instruction on a 4 KiB page. Train only on actual
// re-links, so cold code on a shared page does not flood the link table.
// Hints survive invalidation, but never contain a translation or RX address.
#[derive(Clone, Copy, Default)]
struct PageHints {
    tag: u64,
    words: [u64; PAGE as usize / (4 * 64)],
}

impl PageHints {
    fn record(&mut self, pc: u64) {
        let tag = pc / PAGE;
        if self.tag != tag {
            self.tag = tag;
            self.words.fill(0);
        }
        let bit = (pc % PAGE / 4) as usize;
        self.words[bit / 64] |= 1 << (bit % 64);
    }
}

#[repr(C)]
struct DataTlb {
    // Keep the first probe contiguous. Generated code visits older ways only on a miss.
    load: [[Slot; LINES]; WAYS],
    store: [[Slot; LINES]; WAYS],
    // Diagnostic only. Remember the most recent displaced tag per set.
    displaced: [[u64; LINES]; 2],
    ttbr: [u64; 2],
    pan: bool,
}

#[repr(C)]
struct Tables {
    // The JIT follows this pointer, so switching banks never copies slots
    // or patches published code. Execution state stays separate.
    data: Box<DataTlb>,
    parked: Vec<Box<DataTlb>>,
    fetch: [Slot; LINES],
    spill: [Slot; SPILL],
    pointers: pointer::Results,
    extensions: [[u64; 2]; 2],
    links: [Slot; LINKS],
    returns: [Slot; RETURNS],
    // Successful landings by BTYPE. These hold guest PCs only, never host targets.
    landings: [[u64; LANDINGS]; 3],
    resolved: Box<[CachedBlock]>,
    hints: Box<[PageHints]>,
    touched: Vec<usize>,
    // Conservative membership filter for links and BTI landings. Hash
    // collisions only cause extra scans, never a missed invalidation.
    executable: [u64; 64],
}

// Every block stops at the physical page boundary. Aliases share a
// lifetime but need distinct code because branches and ADR depend on PC.
#[derive(Default)]
struct CodePage {
    blocks: HashMap<u64, (usize, usize)>,
    mappings: Vec<Mmap>,
    pending: [u64; PACK - 1],
    last_used: u64,
}

impl CodePage {
    fn lookup(&self, pc: u64) -> Option<*const u8> {
        let &(index, offset) = self.blocks.get(&pc)?;
        Some(self.mappings[index].as_ptr().wrapping_add(offset))
    }

    // All branches within a block are relative and all inter-block jumps
    // use Tables. Repack only on the dispatcher stack, before retiring any
    // mapping. No executable page is ever made writable again.
    fn publish(
        &mut self,
        pc: u64,
        bytes: &[u8],
        tables: &mut Tables,
        mut suspended: Option<&mut Tables>,
    ) -> Result<*const u8> {
        // Blocks are only evicted as a page. The incomplete group always
        // occupies the tail of mappings, one mapping per pending PC.
        let count = self.blocks.len() % PACK;
        if count < self.pending.len() {
            let map = executable(bytes)?;
            let code = map.as_ptr();
            self.blocks.insert(pc, (self.mappings.len(), 0));
            self.mappings.push(map);
            self.pending[count] = pc;
            return Ok(code);
        }

        let first = self.mappings.len() - count;
        let pending = &self.mappings[first..];
        let offset: usize = pending
            .iter()
            .map(|block| block.len().next_multiple_of(16))
            .sum();
        let mut packed = Vec::with_capacity(offset + bytes.len());
        let mut offsets = [0; PACK - 1];
        for (block, start) in pending.iter().zip(&mut offsets) {
            *start = packed.len();
            packed.extend_from_slice(block);
            packed.resize(packed.len().next_multiple_of(16), 0xcc);
        }
        packed.extend_from_slice(bytes);

        let map = executable(&packed)?;
        let base = map.as_ptr();
        for (index, &tag) in self.pending.iter().enumerate() {
            let old = pending[index].as_ptr();
            let new = base.wrapping_add(offsets[index]);
            tables.relocate(tag, old, new);
            if let Some(bank) = suspended.as_deref_mut() {
                bank.relocate(tag, old, new);
            }
            self.blocks.insert(tag, (first, offsets[index]));
        }

        self.mappings.truncate(first);
        self.mappings.push(map);
        self.blocks.insert(pc, (first, offset));
        Ok(base.wrapping_add(offset))
    }
}

#[derive(Clone, Copy, Default)]
pub struct Events {
    pub context_hits: u64,
    pub context_misses: u64,
    pub data_evictions: u64,
    pub data_revisits: u64,
    pub fetch_walks: u64,
    pub page_relinks: u64,
    pub branch_faults: u64,
    pub switches: u64,
    pub pan: u64,
    pub ttbr: u64,
    pub asid_only: u64,
    pub unchanged_ttbr: u64,
    pub controls: u64,
    pub tlbi_va: u64,
    pub tlbi_full: u64,
    pub tlbi_wide: u64,
    pub flush_time: Duration,
    pub reclaim: u64,
}

impl DataTlb {
    fn clear(&mut self) {
        self.load.fill([EMPTY; LINES]);
        self.displaced[0].fill(EMPTY.tag);
        self.clear_stores();
    }

    fn clear_stores(&mut self) {
        self.store.fill([EMPTY; LINES]);
        self.displaced[1].fill(EMPTY.tag);
    }

    // A store slot holds the wrapping difference between RAM offset
    // and VA. Recover the exact 4 KiB RAM slice, including aliases in
    // other ways, without discarding unrelated writable mappings.
    fn protect_code(&mut self, offset: u64) {
        let slice = offset & !(PAGE - 1);
        for slot in self.store.iter_mut().flatten() {
            if slot.tag.wrapping_add(slot.value) == slice {
                *slot = EMPTY;
            }
        }
    }
}

impl Tables {
    // Exact match on both translation roots (including ASID), PAN and,
    // by construction, EL. TCR/SCTLR changes discard every bank.
    fn select_data(&mut self, ttbr: [u64; 2], pan: bool, events: &mut Events) {
        if self.data.ttbr == ttbr && self.data.pan == pan {
            return;
        }
        let next = if let Some(index) = self
            .parked
            .iter()
            .position(|data| data.ttbr == ttbr && data.pan == pan)
        {
            events.context_hits += 1;
            self.parked.remove(index)
        } else {
            events.context_misses += 1;
            let mut next = if self.parked.len() == DATA_CONTEXTS - 1 {
                let mut oldest = self.parked.remove(0);
                oldest.clear();
                oldest
            } else {
                Box::<DataTlb>::default()
            };
            next.ttbr = ttbr;
            next.pan = pan;
            next
        };
        self.parked.push(std::mem::replace(&mut self.data, next));
    }

    fn translations(&mut self) -> impl Iterator<Item = &mut DataTlb> {
        std::iter::once(self.data.as_mut()).chain(self.parked.iter_mut().map(Box::as_mut))
    }

    fn protect_code(&mut self, offset: u64) {
        for data in self.translations() {
            data.protect_code(offset);
        }
    }

    fn clear_data(&mut self) {
        self.data.clear();
        self.parked.clear();
    }

    fn clear_execution(&mut self) {
        self.fetch.fill(EMPTY);
        self.landings.fill([u64::MAX; LANDINGS]);
        self.executable.fill(0);
        if self.touched.len() == SPARSE_LIMIT {
            self.links.fill(EMPTY);
            self.spill.fill(EMPTY);
            self.returns.fill(EMPTY);
        } else {
            for i in 0..self.touched.len() {
                self.unlink(self.touched[i]);
            }
        }
        self.touched.clear();
    }

    fn code_bit(&mut self, pc: u64) -> (&mut u64, u64) {
        let page = (pc >> 14) as usize;
        let index = page / 64 % self.executable.len();
        (&mut self.executable[index], 1 << (page % 64))
    }

    fn mark_code(&mut self, pc: u64) {
        let (word, bit) = self.code_bit(pc);
        *word |= bit;
    }

    // Over-invalidate to 16 KiB for either supported granule. Ignore
    // ASID, TTL and top-byte tags. Matching VAs in both ELs are revoked.
    fn invalidate_va(&mut self, va: u64) {
        let matches = |tag: u64| (tag ^ va) & 0x00ff_ffff_ffff_c000 == 0;
        let first = (va / PAGE) as usize % LINES & !3;
        for data in self.translations() {
            for index in first..first + 4 {
                for tags in &mut data.displaced {
                    if matches(tags[index]) {
                        tags[index] = EMPTY.tag;
                    }
                }
                for way in data.load.iter_mut().chain(&mut data.store) {
                    if matches(way[index].tag) {
                        way[index] = EMPTY;
                    }
                }
            }
        }
        for slot in &mut self.fetch[first..first + 4] {
            if matches(slot.tag) {
                *slot = EMPTY;
            }
        }
        let (word, bit) = self.code_bit(va);
        if *word & bit == 0 {
            return;
        }
        // Keep the membership bit set: a colliding page may still be live.
        for slot in self
            .links
            .iter_mut()
            .chain(&mut self.spill)
            .chain(&mut self.returns)
        {
            if matches(slot.tag) {
                *slot = EMPTY;
            }
        }
        for pc in self.landings.iter_mut().flatten() {
            if matches(*pc) {
                *pc = u64::MAX;
            }
        }
    }

    fn written(&mut self, code: &CodePage) {
        self.landings.fill([u64::MAX; LANDINGS]);
        for &pc in code.blocks.keys() {
            let index = block_index(pc);
            self.resolved[index].slot = EMPTY;
            self.unlink(index);
        }
    }

    fn linked(&self, pc: u64) -> Option<*const u8> {
        let index = block_index(pc);
        let slot = self.links[index];
        if slot.tag == pc {
            return Some(slot.value as *const u8);
        }
        let slot = self.spill[index % SPILL];
        (slot.tag == pc).then_some(slot.value as *const u8)
    }

    // Sample only when the physical mapping belongs to this exact RX entry.
    fn sample_word(
        &self,
        ram: &GuestMemory,
        board: Board,
        block: u64,
        target: *const u8,
        skip: u64,
    ) -> Option<u32> {
        let cached = self.resolved[block_index(block)];
        if cached.slot.tag != block || cached.slot.value != target as u64 {
            return None;
        }

        let pa = cached.page * PAGE + block % PAGE + skip * 4;
        let offset = board.offset(pa, 4, Access::Fetch)?;
        ram.read_plain(offset).ok()
    }

    fn edges(&mut self, index: usize) -> [&mut Slot; 3] {
        [
            &mut self.links[index],
            &mut self.spill[index % SPILL],
            &mut self.returns[index % RETURNS],
        ]
    }

    fn unlink(&mut self, index: usize) {
        for slot in self.edges(index) {
            *slot = EMPTY;
        }
    }

    fn relocate(&mut self, pc: u64, old: *const u8, new: *const u8) {
        let index = block_index(pc);
        let cached = &mut self.resolved[index].slot;
        if cached.tag == pc && cached.value == old as u64 {
            cached.value = new as u64;
        }
        for slot in self.edges(index) {
            if slot.tag == pc && slot.value == old as u64 {
                slot.value = new as u64;
            }
        }
    }

    // Only a new walk triggers a batch. Repeated misses on the same
    // translation (e.g. colliding links) must not rescan the hints.
    fn fetch(
        &mut self,
        mmu: &Mmu,
        ram: &GuestMemory,
        pc: u64,
        user: bool,
    ) -> Result<(u64, bool), Fault> {
        let slot = &mut self.fetch[(pc / PAGE) as usize % LINES];
        let tag = pc & !(PAGE - 1);
        if slot.tag == tag {
            return Ok((slot.value | (pc & (PAGE - 1)), false));
        }

        let pa = mmu.walk(ram, pc, user, Access::Fetch)?;
        *slot = Slot {
            tag,
            value: pa & !(PAGE - 1),
        };
        Ok((pa, true))
    }
}

// Separate timing and instruction probes: a split chain must not bias
// elapsed-time measurements. No instrumentation in translated blocks.
pub enum Probe {
    Clock(Instant),
    Instruction(u64),
    Hit { block: u64, word: Option<u32> },
}

#[derive(Default)]
pub struct Cache {
    pages: HashMap<u64, CodePage>,
    resident: usize,
    pub compiled: u64,
    pub generated_bytes: u64,
    pub link_misses: u64,
    pub relinks: u64,
    pub flushes: u64,
    pub collisions: u64,
    pub refills: [u64; 2],
    block_limit: Option<u64>,
    pub translation: Duration,
    pub evicted: usize,
    tables: Box<Tables>,
    suspended: Option<Box<Tables>>,
    pub events: Events,
    pub probe: Option<Probe>,
    pub guarded: bool, // valid only for the current Stop::Assist
    trampoline: Option<Mmap>,
}

impl Default for DataTlb {
    fn default() -> Self {
        Self {
            load: [[EMPTY; LINES]; WAYS],
            store: [[EMPTY; LINES]; WAYS],
            displaced: [[EMPTY.tag; LINES]; 2],
            ttbr: [0; 2],
            pan: false,
        }
    }
}

impl Default for Tables {
    fn default() -> Self {
        Self {
            data: Box::default(),
            parked: Vec::new(),
            fetch: [EMPTY; LINES],
            spill: [EMPTY; SPILL],
            pointers: pointer::Results::default(),
            extensions: pointer::extensions(0),
            links: [EMPTY; LINKS],
            returns: [EMPTY; RETURNS],
            landings: [[u64::MAX; LANDINGS]; 3],
            hints: vec![PageHints::default(); HINT_PAGES].into_boxed_slice(),
            resolved: vec![UNRESOLVED; LINKS].into_boxed_slice(),
            touched: Vec::new(),
            executable: [0; 64],
        }
    }
}

pub enum Stop {
    Dispatch,
    Assist(u32),
    Fault(Fault),
}

#[derive(Clone, Copy)]
enum Lowered {
    Scalar(Instruction),
    Vector(neon::Vector),
    Pointer(pointer::Op),
    ThreadId(i32),
    Atomic(atomic::Op),
    ReverseBits,
    ReverseBytes,
    CountZeros,
    LongMultiply,
    ZeroLine,
    ConditionalCompare,
    Fence(Barrier),
    Strip,
}

impl Cache {
    pub fn block_limit(&self) -> u64 {
        self.block_limit.unwrap_or(DEFAULT_BLOCK)
    }

    pub fn vector_limit(&self) -> u64 {
        vector_block_limit(self.block_limit())
    }

    pub fn occupancy(&self) -> (usize, usize) {
        let mappings = self.pages.values().map(|page| page.mappings.len()).sum();
        (self.resident, mappings)
    }

    fn banks(&mut self) -> impl Iterator<Item = &mut Tables> {
        std::iter::once(self.tables.as_mut()).chain(self.suspended.as_deref_mut())
    }

    // EL0 and EL1 never share permission checks or saved data contexts.
    pub fn switch_el(&mut self) {
        self.events.switches += 1;
        // A handler can change the interrupted PC's mapping. Discard every
        // way to execute without a fresh walk, including BTI landings.
        // Data stays banked and physical blocks remain eligible for relink.
        self.tables.clear_execution();
        let suspended = self
            .suspended
            .get_or_insert_with(|| Box::new(Tables::default()));
        std::mem::swap(&mut self.tables, suspended);

        // Select the current roots on resumption. An inactive EL need
        // not churn through address spaces in which it never runs.
        self.tables
            .select_data(suspended.data.ttbr, self.tables.data.pan, &mut self.events);

        // PAC keys, generations and extension masks belong to the VP.
        std::mem::swap(&mut self.tables.pointers, &mut suspended.pointers);
        std::mem::swap(&mut self.tables.extensions, &mut suspended.extensions);
    }

    pub fn set_pan(&mut self, pan: bool) {
        if self.tables.data.pan != pan {
            self.events.pan += 1;
            self.tables
                .select_data(self.tables.data.ttbr, pan, &mut self.events);
        }
    }

    pub fn switch_ttbr(&mut self, ttbr: [u64; 2]) {
        self.flushes += 1;
        self.tables.clear_execution();
        self.tables
            .select_data(ttbr, self.tables.data.pan, &mut self.events);
    }

    pub fn flush(&mut self) {
        self.flushes += 1;
        self.tables.clear_execution();
        for bank in self.banks() {
            bank.clear_data();
        }
    }

    pub fn invalidate_va(&mut self, va: u64) {
        for bank in self.banks() {
            bank.invalidate_va(va);
        }
    }

    // A successful fetch proves execute permission for this virtual
    // slice only. A hint can outlive a remap, write or eviction: require
    // a live resolved block with the exact PC and physical page, and
    // leave occupied slots alone. BTI checks are independent of links.
    fn relink_page(&mut self, pc: u64, page: u64) {
        let tag = pc / PAGE;
        let hints = &self.tables.hints[tag as usize % HINT_PAGES];
        if hints.tag != tag {
            return;
        }

        for (i, mut bits) in hints.words.into_iter().enumerate() {
            while bits != 0 {
                let bit = bits.trailing_zeros() as u64;
                bits &= bits - 1;
                let target = tag * PAGE + (i as u64 * 64 + bit) * 4;
                let index = block_index(target);
                if target == pc || self.tables.links[index].tag != EMPTY.tag {
                    continue;
                }
                let cached = self.tables.resolved[index];
                if cached.slot.tag == target && cached.page == page {
                    self.link(cached.slot);
                    self.events.page_relinks += 1;
                }
            }
        }
    }

    fn link(&mut self, slot: Slot) {
        let index = block_index(slot.tag);
        let old = self.tables.links[index];
        self.tables.mark_code(slot.tag);

        // A collided slot is already tracked. Page invalidation can add
        // duplicates, but the list is bounded and clearing twice is safe.
        if old.tag == EMPTY.tag {
            if self.tables.touched.len() < SPARSE_LIMIT {
                self.tables.touched.push(index);
            }
        } else if old.tag != slot.tag {
            self.tables.spill[index % SPILL] = old;
        }

        self.tables.links[index] = slot;
        self.tables.returns[index % RETURNS] = slot;
    }

    pub fn remember_landing(&mut self, pc: u64, kind: u64) {
        if matches!(kind, 1..=3) && pc & 3 == 0 {
            self.tables.mark_code(pc);
            self.tables.landings[kind as usize - 1][pc as usize / 4 % LANDINGS] = pc;
        }
    }

    #[cfg(test)]
    pub fn clear_data(&mut self) {
        self.tables.clear_data();
    }

    #[cfg(test)]
    pub fn clear_stores(&mut self) {
        self.tables.data.clear_stores();
    }

    pub fn written(&mut self, pa: u64) -> bool {
        let page = pa / PAGE;
        let Some(code) = self.pages.remove(&page) else {
            return false;
        };
        // A physical write also revokes aliases in the suspended EL.
        for bank in self.banks() {
            bank.written(&code);
        }
        self.resident -= code.blocks.len();
        true
    }

    // Sample recency on link misses only. Reclaim cold pages in batches so
    // we don't flush links or recompile the entire kernel at the limit.
    fn reclaim(&mut self, target: usize) {
        let mut pages: Vec<_> = self
            .pages
            .iter()
            .map(|(&page, code)| (code.last_used, page))
            .collect();
        pages.sort_unstable();

        self.events.reclaim += 1;
        self.flush();
        for bank in self.banks() {
            bank.resolved.fill(UNRESOLVED);
        }
        for (_, page) in pages {
            if self.resident <= target {
                break;
            }

            let count = self.pages.remove(&page).unwrap().blocks.len();
            self.resident -= count;
            self.evicted += count;
        }
    }

    // A successful 16 KiB translation proves the mapping and permissions
    // of its four 4 KiB slices. Check RAM and code aliases per slice, and
    // retain the 4 KiB boundary guard in emitted code.
    pub fn fill_data(&mut self, mmu: &Mmu, va: u64, pa: u64, access: Access) {
        // The MMU checks the same EL and PAN restrictions for reads
        // and writes. A successful store walk also permits loads from
        // RAM. Never infer write permission from a load.
        let mut fill = |va, pa| {
            self.fill(mmu.board, va, pa, access);
            if access == Access::Write {
                self.fill(mmu.board, va, pa, Access::Read);
            }
        };
        let upper = va >> 55 & 1;
        let granule = mmu.tcr >> (14 + upper * 16) & 3;
        if mmu.sctlr & 1 != 0 && matches!((upper, granule), (0, 2) | (1, 1)) {
            let mask = !(4 * PAGE - 1);
            for offset in [0, PAGE, 2 * PAGE, 3 * PAGE] {
                fill((va & mask) + offset, (pa & mask) + offset);
            }
        } else {
            fill(va, pa);
        }
    }

    pub fn fill(&mut self, board: Board, va: u64, pa: u64, access: Access) {
        let Some(offset) = board.ram(pa, 1) else {
            return;
        };
        let (bank, table) = match access {
            Access::Read => (0, &mut self.tables.data.load),
            Access::Write if !self.pages.contains_key(&(pa / PAGE)) => {
                (1, &mut self.tables.data.store)
            }
            _ => return,
        };
        self.refills[bank] += 1;

        let index = (va / PAGE) as usize % LINES;
        let tag = va & !(PAGE - 1);
        let mut slot = Slot {
            tag,
            value: offset.wrapping_sub(va),
        };

        // A TLBI can leave a hole before an existing mapping.
        for way in table.iter_mut() {
            if way[index].tag == tag {
                way[index] = slot;
                return;
            }
        }

        let displaced = &mut self.tables.data.displaced[bank][index];
        if *displaced == tag {
            self.events.data_revisits += 1;
            *displaced = EMPTY.tag;
        }

        // Insert at the front and shift older mappings up to the first vacancy.
        for way in table {
            std::mem::swap(&mut way[index], &mut slot);
            if slot.tag == EMPTY.tag {
                return;
            }
        }
        self.events.data_evictions += 1;
        *displaced = slot.tag;
    }

    pub fn run(
        &mut self,
        frame: &mut Frame,
        mmu: &Mmu,
        ram: &GuestMemory,
        user: bool,
        fuel: u64,
    ) -> Result<Stop> {
        frame.ram_base = mmu.board.base;
        frame.user = user;
        frame.zva_enabled = !user || mmu.sctlr & (1 << 14) != 0;
        let pc = frame.pc;
        ensure!(pc & 3 == 0, "unaligned PC {pc:#x}");
        if let Some(code) = self.tables.linked(pc) {
            return self.enter(frame, ram, mmu.board, fuel, code);
        }

        let index = block_index(pc);
        let slot = self.tables.links[index];
        self.link_misses += 1;
        self.collisions += u64::from(slot.tag != EMPTY.tag);
        let (pa, walked) = match self.tables.fetch(mmu, ram, pc, user) {
            Ok(result) => result,
            Err(fault) => return Ok(Stop::Fault(fault)),
        };

        let Some(offset) = mmu.board.offset(pa, 4, Access::Fetch) else {
            return Ok(Stop::Fault(Fault::external(pc, Access::Fetch)));
        };
        let page = pa / PAGE;
        if walked {
            self.events.fetch_walks += 1;
            self.relink_page(pc, page);
        }
        let cached = self.tables.resolved[index];
        if cached.slot.tag == pc && cached.page == page {
            // Preserve page recency without hashing both maps on every
            // relink. Only newly compiled code advances the eviction clock.
            if cached.last_used != self.compiled {
                let code = self.pages.get_mut(&page).expect("live resolved page");
                code.last_used = self.compiled;
                self.tables.resolved[index].last_used = self.compiled;
            }
            self.tables.hints[(pc / PAGE) as usize % HINT_PAGES].record(pc);
            self.relinks += 1;
            self.link(cached.slot);
            return self.enter(frame, ram, mmu.board, fuel, cached.slot.value as *const u8);
        }
        let limit = if mmu.board.apple { 4 * LIMIT } else { LIMIT };
        if self.resident >= limit {
            let cached = self
                .pages
                .get(&page)
                .is_some_and(|code| code.blocks.contains_key(&pc));
            if !cached {
                self.reclaim(limit * 3 / 4);
            }
        }

        let code_page = self.pages.entry(page).or_insert_with(|| {
            // A writable alias might predate the first fetch on this page.
            self.tables.protect_code(offset);
            if let Some(suspended) = &mut self.suspended {
                suspended.protect_code(offset);
            }
            CodePage::default()
        });
        code_page.last_used = self.compiled;

        let code = if let Some(code) = code_page.lookup(pc) {
            code
        } else {
            let start = Instant::now();
            let limit = *self.block_limit.get_or_insert_with(configured_block_limit);
            let bytes = compile(ram, pc, offset, mmu.board.apple, limit)?;
            self.generated_bytes += bytes.len() as u64;
            let code =
                code_page.publish(pc, &bytes, &mut self.tables, self.suspended.as_deref_mut())?;
            self.translation += start.elapsed();
            self.compiled += 1;
            self.resident += 1;
            code
        };
        let slot = Slot {
            tag: pc,
            value: code as u64,
        };
        self.tables.resolved[index] = CachedBlock {
            slot,
            page,
            last_used: code_page.last_used,
        };
        self.link(slot);
        self.enter(frame, ram, mmu.board, fuel, code)
    }

    fn enter(
        &mut self,
        frame: &mut Frame,
        ram: &GuestMemory,
        board: Board,
        fuel: u64,
        code: *const u8,
    ) -> Result<Stop> {
        let (base, size) = ram
            .full_mapping()
            .ok_or_else(|| anyhow::anyhow!("no direct RAM mapping"))?;
        ensure!(size == board.allocation(), "invalid RAM mapping");

        let entry = match &self.trampoline {
            Some(mapping) => mapping,
            None => self.trampoline.insert(trampoline()?),
        };

        // SAFETY: the VP owns this cache, so no slot can be invalidated while
        // generated code runs. Only validated, page-local RAM accesses use
        // base directly. All other transfers exit before architectural effects.
        let enter: Trampoline = unsafe { std::mem::transmute(entry.as_ptr()) };
        let run = |frame: &mut Frame, budget, code| {
            enter(frame, base, budget, self.tables.as_ref(), code)
        };
        let reason = match &mut self.probe {
            Some(Probe::Clock(at)) => {
                *at = Instant::now();
                run(frame, fuel, code)
            }
            Some(Probe::Instruction(index)) if *index < fuel => {
                // Pick a uniform instruction in the original quantum. A
                // short chain contributes only if it reaches that index.
                // Fuel exhaustion refunds the entire unstarted block.
                let reserve = fuel - *index;
                let reason = run(frame, *index, code);
                let block = frame.pc;
                let skip = frame.remaining;
                frame.remaining += reserve;

                // A real link miss cannot match a live, aligned slot.
                // Resume the suspended block with the original budget,
                // without a dispatcher tick, interrupt check or new walk.
                if reason == MISS
                    && block & 3 == 0
                    && let Some(target) = self.tables.linked(block)
                {
                    let budget = frame.remaining;
                    frame.side_exit_remaining = 0;
                    let reason = run(frame, budget, target);
                    let retired =
                        budget - frame.remaining - u64::from(matches!(reason, SLOW | GUARD));
                    // A side exit before the selected instruction means
                    // block + skip*4 is no longer its PC. Drop that sample.
                    if retired > skip && frame.side_exit_remaining < budget - skip {
                        let word = self.tables.sample_word(ram, board, block, target, skip);
                        self.probe = Some(Probe::Hit { block, word });
                    }
                    reason
                } else {
                    reason
                }
            }
            _ => run(frame, fuel, code),
        };
        Ok(if matches!(reason, SLOW | GUARD) {
            self.guarded = reason == GUARD;
            Stop::Assist(frame.instruction)
        } else {
            Stop::Dispatch
        })
    }
}

fn configured_block_limit() -> u64 {
    match std::env::var("MAGO_ARM64_BLOCK").as_deref() {
        Ok("48") => 48,
        Ok("96") => 96,
        _ => DEFAULT_BLOCK,
    }
}

fn vector_block_limit(limit: u64) -> u64 {
    match limit {
        DEFAULT_BLOCK => VECTOR_BLOCK,
        other => other,
    }
}

// Win64 places the fifth argument above the return address and four home
// slots. Only this trampoline has an external ABI. Linked blocks share the
// register allocation and never call out or touch the stack.
fn trampoline() -> Result<Mmap> {
    let mut a = CodeAssembler::new(64)?;
    let regs = Allocation::system();
    a.mov(rax, qword_ptr(rsp + 40))?;
    regs.enter(&mut a)?;
    // XMM6..15 are nonvolatile on Win64. Save them once per chain,
    // keeping RSP 16-byte aligned at the private call site.
    let saved = [
        xmm6, xmm7, xmm8, xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15,
    ];
    let bytes = 8 + 16 * saved.len() as i32;
    a.sub(rsp, bytes)?;
    for (i, reg) in saved.into_iter().enumerate() {
        a.movdqa(xmmword_ptr(rsp + 16 * i as i32), reg)?;
    }
    a.call(rax)?;
    for (i, reg) in saved.into_iter().enumerate() {
        a.movdqa(reg, xmmword_ptr(rsp + 16 * i as i32))?;
    }
    a.add(rsp, bytes)?;
    regs.leave(&mut a)?;
    a.ret()?;
    executable(&a.assemble(0)?)
}

// RAX holds the virtual address. A tag covers one 4 KiB slice, including
// for larger guest granules. Slow accesses validate both sides of a split.
fn lookup(a: &mut CodeAssembler, bytes: u32, load: bool, slow: CodeLabel) -> Result<()> {
    // Ordinary stores (including CAS and DC ZVA) must observe a live
    // exclusive reservation. Let the interpreter decide whether the
    // operation commits and clears it. Store translations stay warm.
    if !load {
        a.cmp(qword_ptr(rcx + EXCLUSIVE_SIZE), 0)?;
        a.jne(slow)?;
    }
    translate(a, bytes, load, slow)
}

fn translate(a: &mut CodeAssembler, bytes: u32, load: bool, slow: CodeLabel) -> Result<()> {
    let base = if load {
        offset_of!(DataTlb, load)
    } else {
        offset_of!(DataTlb, store)
    } as i32;
    if bytes > 1 {
        a.mov(r10d, eax)?;
        a.and(r10d, PAGE as u32 - 1)?;
        a.cmp(r10d, PAGE as u32 - bytes)?;
        a.ja(slow)?;
    }
    a.mov(r11, rax)?;
    a.and(r11, -(PAGE as i32))?;
    a.mov(r10d, eax)?;
    a.shr(r10d, 8u32)?;
    a.and(r10d, ((LINES - 1) * size_of::<Slot>()) as u32)?;
    a.add(r10, qword_ptr(r9 + offset_of!(Tables, data) as i32))?;
    let mut hit = a.create_label();
    for _ in 1..WAYS {
        a.cmp(qword_ptr(r10 + base), r11)?;
        a.je(hit)?;
        a.add(r10, (LINES * size_of::<Slot>()) as i32)?;
    }
    a.cmp(qword_ptr(r10 + base), r11)?;
    a.jne(slow)?;
    a.set_label(&mut hit)?;
    a.add(rax, qword_ptr(r10 + base + offset_of!(Slot, value) as i32))?;
    Ok(())
}

fn exit(a: &mut CodeAssembler, reason: u32) -> Result<()> {
    a.mov(qword_ptr(rcx + PC), rax)?;
    a.mov(qword_ptr(rcx + LEFT), r8)?;
    a.mov(eax, reason)?;
    a.ret()?;
    Ok(())
}

fn jump_if_linked(a: &mut CodeAssembler, slot: AsmMemoryOperand, miss: CodeLabel) -> Result<()> {
    a.cmp(slot, rax)?;
    a.jne(miss)?;
    a.jmp(slot + offset_of!(Slot, value) as i32)?;
    Ok(())
}

// Direct edges select a fixed slot. Indirect jumps and returns check the
// complete guest PC before jumping through a private host pointer.
fn chain(a: &mut CodeAssembler, direct: Option<u64>, ret: bool, miss: CodeLabel) -> Result<()> {
    let links = offset_of!(Tables, links) as i32;
    let spill = offset_of!(Tables, spill) as i32;
    let mut check_spill = a.create_label();

    if let Some(pc) = direct {
        let index = block_index(pc);
        let primary = links + (index * size_of::<Slot>()) as i32;
        let alternate = spill + (index % SPILL * size_of::<Slot>()) as i32;
        a.mov(rax, pc)?;
        jump_if_linked(a, qword_ptr(r9 + primary), check_spill)?;
        a.set_label(&mut check_spill)?;
        return jump_if_linked(a, qword_ptr(r9 + alternate), miss);
    }

    a.test(eax, 3u32)?;
    a.jnz(miss)?;
    // The slot masks discard the two low bits of this byte address.
    a.mov(r10d, eax)?;
    a.shr(r10d, 14u32)?;
    a.xor(r10d, eax)?;
    if ret {
        let returns = offset_of!(Tables, returns) as i32;
        let mut check_links = a.create_label();
        a.mov(r11d, r10d)?;
        a.and(r11d, ((RETURNS - 1) * 4) as u32)?;
        jump_if_linked(a, qword_ptr(r9 + r11 * 4 + returns), check_links)?;
        a.set_label(&mut check_links)?;
    }

    a.and(r10d, ((LINKS - 1) * 4) as u32)?;
    jump_if_linked(a, qword_ptr(r9 + r10 * 4 + links), check_spill)?;
    a.set_label(&mut check_spill)?;
    a.and(r10d, ((SPILL - 1) * 4) as u32)?;
    jump_if_linked(a, qword_ptr(r9 + r10 * 4 + spill), miss)
}

fn zero_line(a: &mut CodeAssembler, regs: &Allocation, raw: u32, fault: CodeLabel) -> Result<()> {
    a.cmp(byte_ptr(rcx + ZVA_ENABLED), 0)?;
    a.je(fault)?;
    regs.read(a, rax, zero((raw & 31) as usize))?;
    a.and(rax, -64i32)?;
    lookup(a, 64, false, fault)?;

    a.pxor(xmm0, xmm0)?;
    for offset in [0i32, 16, 32, 48] {
        a.movdqu(xmmword_ptr(rdx + rax + offset), xmm0)?;
    }
    Ok(())
}

// Only BLR and jumps via IP0/IP1 have a source-independent BTYPE. Other
// jumps still ask branch_type() whether the source page is guarded.
fn check_landing(a: &mut CodeAssembler, kind: usize, slow: CodeLabel) -> Result<()> {
    let bank = offset_of!(Tables, landings) + (kind - 1) * size_of::<[u64; LANDINGS]>();
    a.test(eax, 3u32)?;
    a.jnz(slow)?;
    a.mov(r10d, eax)?;
    a.and(r10d, ((LANDINGS - 1) * 4) as u32)?;
    a.cmp(qword_ptr(r9 + r10 * 2 + bank as i32), rax)?;
    a.jne(slow)?;
    Ok(())
}

fn lower(raw: u32, pc: u64, bti: bool) -> Option<Lowered> {
    match raw & !31 {
        0xd538d080 => return Some(Lowered::ThreadId(TPIDR_EL1)),
        0xd53bd040 => return Some(Lowered::ThreadId(TPIDR_EL0)),
        0xd53bd060 => return Some(Lowered::ThreadId(TPIDRRO_EL0)),
        _ => {}
    }

    if bti && raw & 0xfffffc1f == 0xd61f0000 && !matches!(raw >> 5 & 31, 16 | 17) {
        return None;
    }

    if matches!(raw & 0x7ffffc00, 0x5ac00400 | 0x5ac00800) || raw & 0xfffffc00 == 0xdac00c00 {
        return Some(Lowered::ReverseBytes);
    }
    if raw & 0x7ffffc00 == 0x5ac00000 {
        return Some(Lowered::ReverseBits);
    }
    if raw & 0x7ffffc00 == 0x5ac01000 && is_x86_feature_detected!("lzcnt") {
        return Some(Lowered::CountZeros);
    }
    if raw & 0xff600000 == 0x9b200000 {
        return Some(Lowered::LongMultiply);
    }
    // Same sequentially consistent host fence as the assist. Changes to
    // translation, permissions and code bytes still terminate execution.
    if let Some(barrier) = Barrier::decode(raw) {
        return Some(Lowered::Fence(barrier));
    }
    if let Some(op) = atomic::decode(raw) {
        return Some(Lowered::Atomic(op));
    }
    if raw & 0x3fe00410 == 0x3a400000 {
        return Some(Lowered::ConditionalCompare);
    }
    if raw & 0xfffffbe0 == 0xdac143e0 || raw == 0xd50320ff {
        return Some(Lowered::Strip);
    }
    if raw & !31 == 0xd50b7420 {
        return Some(Lowered::ZeroLine);
    }
    if let Some(op) = pointer::decode(raw) {
        return Some(Lowered::Pointer(op));
    }
    if raw & 0x3f000000 == 0x1c000000 && raw >> 30 < 3 {
        let offset = (((raw & !31) << 8) as i32 >> 11) as i64;
        let address = pc.wrapping_add_signed(offset);
        return Some(Lowered::Vector(neon::Vector::Literal(address)));
    }
    if let Some(vector) = neon::decode(raw) {
        return Some(Lowered::Vector(vector));
    }

    let inst = decode(raw, pc).ok()?;
    match inst.op {
        Op::Hypercall | Op::Break => None,
        _ => Some(Lowered::Scalar(inst)),
    }
}

// Group fixed-offset transfers of the same kind. A single TLB
// hit must cover the entire span. On a miss, replay just the first access
// via its normal assist, preserving partial progress and precise faults.
struct Transfer {
    inst: Instruction,
    mem: Memory,
    vectors: usize, // zero for scalar accesses
    offset: i32,
}

impl Transfer {
    fn decode((op, word): (Lowered, u32)) -> Option<Self> {
        let (inst, mem, vectors) = match op {
            Lowered::Scalar(inst) => {
                let Op::Memory(mem) = inst.op else {
                    return None;
                };
                if mem.load && (inst.rd == inst.rn || mem.pair == Some(inst.rn)) {
                    return None;
                }
                (inst, mem, 0)
            }
            Lowered::Vector(neon::Vector::Memory(mem, count)) => {
                let inst = Instruction {
                    op: Op::Memory(mem),
                    wide: true,
                    rd: (word & 31) as usize,
                    rn: (word >> 5 & 31) as usize,
                };
                (inst, mem, count)
            }
            _ => return None,
        };
        let Operand::Immediate(offset) = mem.offset else {
            return None;
        };
        (mem.writeback == 0).then_some(Self {
            inst,
            mem,
            vectors,
            offset: offset as i32,
        })
    }

    fn width(&self) -> i32 {
        if self.vectors == 0 {
            self.mem.bytes() as i32
        } else {
            self.vectors as i32 * self.mem.size as i32
        }
    }

    // Intervening operations must preserve the base and cannot fault.
    // Only a vector transfer has already checked FP access.
    fn can_bridge(&self, op: Lowered) -> bool {
        match op {
            Lowered::Vector(vector) => self.vectors != 0 && vector.preserves_address(),
            Lowered::Scalar(inst) => {
                inst.rd != self.inst.rn
                    && matches!(inst.op, Op::Binary(_, _, false) | Op::Extract { .. })
            }
            _ => false,
        }
    }
}

// Look up independent word-table entries with one translation when all four
// addresses fit the slice containing the base. The OR bounds every unsigned
// index. If the bound fails, use the normal per-access paths, including their
// original fault PCs. Do not speculatively read any guest data.
fn table_loads(
    a: &mut CodeAssembler,
    regs: &Allocation,
    code: &[(Lowered, u32)],
) -> Result<Option<CodeLabel>> {
    let Some(group) = code.get(..TABLE_LOADS) else {
        return Ok(None);
    };
    let base = ((group[0].1 >> 5) & 31) as usize;
    let mut outputs = 0u32;
    let mut indices = [0; TABLE_LOADS];
    for (index, &(op, w)) in indices.iter_mut().zip(group) {
        // LDR Wt, [Xn, Xt, LSL #2] replaces its own independent index.
        let rd = (w & 31) as usize;
        if !matches!(op, Lowered::Scalar(_))
            || w & 0xffe0fc00 != 0xb8607800
            || (w >> 5 & 31) as usize != base
            || (w >> 16 & 31) as usize != rd
            || rd == 31
            || rd == base
            || outputs & (1 << rd) != 0
        {
            return Ok(None);
        }
        outputs |= 1 << rd;
        *index = rd;
    }

    let mut fallback = a.create_label();
    let done = a.create_label();
    regs.read(a, rax, base)?;
    regs.read(a, r10, indices[0])?;
    for &rd in &indices[1..] {
        regs.read(a, r11, rd)?;
        a.or(r10, r11)?;
    }
    a.cmp(r10, (PAGE / 4 - 1) as i32)?;
    a.ja(fallback)?;
    a.mov(r11d, eax)?;
    a.and(r11d, PAGE as u32 - 1)?;
    a.lea(r11d, ptr(r11 + r10 * 4))?;
    a.cmp(r11d, PAGE as u32 - 4)?;
    a.ja(fallback)?;
    lookup(a, 1, true, fallback)?;
    a.add(rax, rdx)?;
    for rd in indices {
        regs.read(a, r10, rd)?;
        a.mov(r10d, dword_ptr(rax + r10 * 4))?;
        regs.write(a, rd, r10)?;
    }
    a.jmp(done)?;
    a.set_label(&mut fallback)?;
    Ok(Some(done))
}

fn memory_group(
    a: &mut CodeAssembler,
    regs: &Allocation,
    code: &[(Lowered, u32)],
    fault: CodeLabel,
) -> Result<usize> {
    let Some(first) = Transfer::decode(code[0]) else {
        return Ok(0);
    };
    let mut start = first.offset;
    let mut end = start + first.width();
    let mut length = 1;

    for (i, &op) in code.iter().take(12).enumerate().skip(1) {
        if first.can_bridge(op.0) {
            continue;
        }
        let Some(next) = Transfer::decode(op) else {
            break;
        };
        if next.inst.rn != first.inst.rn
            || next.mem.load != first.mem.load
            || (next.vectors == 0) != (first.vectors == 0)
        {
            break;
        }
        // The entire span must fit one translation. Gaps and overlapping
        // stores are safe because each operation still executes in order.
        let low = start.min(next.offset);
        let high = end.max(next.offset + next.width());
        if high - low > 256 {
            break;
        }
        start = low;
        end = high;
        length = i + 1;
    }
    if length < 2 {
        return Ok(0);
    }

    regs.read(a, rax, first.inst.rn)?;
    if start != 0 {
        a.add(rax, start)?;
    }
    lookup(a, (end - start) as u32, first.mem.load, fault)?;

    // The span can grow in either direction. Emit in guest instruction order.
    let mut cursor = start;
    for &op in &code[..length] {
        let Some(item) = Transfer::decode(op) else {
            match op.0 {
                Lowered::Scalar(inst) => {
                    // Scalar ALU uses RAX and R10. Keep the validated offset in R11.
                    a.mov(r11, rax)?;
                    regs.scalar(a, inst)?;
                    a.mov(rax, r11)?;
                }
                Lowered::Vector(v) => v.emit(a, regs, op.1, fault)?,
                _ => unreachable!(),
            }
            continue;
        };
        if item.offset != cursor {
            a.add(rax, item.offset - cursor)?;
        }
        cursor = item.offset;
        if item.vectors == 0 {
            regs.transfer(a, item.inst, item.mem)?;
        } else {
            neon::transfer(a, item.inst.rd, item.mem, item.vectors)?;
        }
    }
    Ok(length)
}

fn reverse_bytes(a: &mut CodeAssembler, raw: u32) -> Result<()> {
    let wide = raw >> 31 != 0;
    match raw >> 10 & 3 {
        1 => {
            // REV16 swaps bytes independently in each halfword.
            if wide {
                a.movq(xmm0, rax)?;
            } else {
                a.movd(xmm0, eax)?;
            }
            a.movdqa(xmm1, xmm0)?;
            a.psllw(xmm0, 8u32)?;
            a.psrlw(xmm1, 8u32)?;
            a.por(xmm0, xmm1)?;
            a.movq(rax, xmm0)?;
        }
        2 if !wide => a.bswap(eax)?,
        2 => {
            // REV32 keeps the two words in their original order.
            a.bswap(rax)?;
            a.rol(rax, 32u32)?;
        }
        _ => a.bswap(rax)?,
    }
    Ok(())
}

fn reverse_bits(a: &mut CodeAssembler, wide: bool) -> Result<()> {
    // Reverse bytes, then swap adjacent bit groups within each byte.
    a.bswap(rax)?;
    for (shift, mask) in [
        (1u32, 0x5555555555555555u64),
        (2, 0x3333333333333333),
        (4, 0x0f0f0f0f0f0f0f0f),
    ] {
        a.mov(r10, rax)?;
        a.mov(r11, mask)?;
        a.shr(rax, shift)?;
        a.and(r10, r11)?;
        a.and(rax, r11)?;
        a.shl(r10, shift)?;
        a.or(rax, r10)?;
    }
    if !wide {
        a.shr(rax, 32u32)?;
    }
    Ok(())
}

// A block has a single entry. If SP is invariant, the first qualifying
// read can prove one RAM slice for the entire range. Keep its translated
// offset (never its contents) in XMM15. Stores still check their own tags
// and reservations. A side exit, assist or loop back edge ends the proof.
struct StackReads {
    low: i32,
    span: u32,
    translated: bool,
}

impl StackReads {
    fn offset(inst: Instruction, mem: Memory) -> Option<i32> {
        if inst.rn == SP
            && mem.load
            && mem.writeback == 0
            && let Operand::Immediate(offset) = mem.offset
        {
            return Some(offset as i32);
        }
        None
    }

    fn plan(code: &[(Lowered, u32)]) -> Option<Self> {
        let (mut low, mut high, mut count) = (i32::MAX, i32::MIN, 0);
        for &(op, word) in code {
            match op {
                Lowered::Scalar(inst) => {
                    if inst.rd == SP {
                        return None;
                    }
                    if let Op::Memory(mem) = inst.op {
                        if (inst.rn == SP && mem.writeback != 0) || mem.pair == Some(SP) {
                            return None;
                        }
                        if let Some(offset) = Self::offset(inst, mem) {
                            low = low.min(offset);
                            high = high.max(offset + mem.bytes() as i32);
                            count += 1;
                        }
                    }
                }
                Lowered::Vector(neon::Vector::Memory(mem, _))
                    if (word >> 5) & 31 == 31 && mem.writeback != 0 =>
                {
                    return None;
                }
                _ => {}
            }
        }
        if count < MIN_STACK_READS || high - low > MAX_STACK_READ_SPAN {
            return None;
        }
        Some(Self {
            low,
            span: (high - low) as u32,
            translated: false,
        })
    }

    fn address(
        plan: &mut Option<Self>,
        a: &mut CodeAssembler,
        regs: &Allocation,
        inst: Instruction,
        mem: Memory,
        fault: CodeLabel,
    ) -> Result<()> {
        if let Some(range) = plan
            && let Some(offset) = Self::offset(inst, mem)
        {
            if range.translated {
                a.movq(rax, xmm15)?;
            } else {
                regs.read(a, rax, SP)?;
                if range.low != 0 {
                    a.add(rax, range.low)?;
                }
                lookup(a, range.span, true, fault)?;
                a.movq(xmm15, rax)?;
                range.translated = true;
            }
            if offset != range.low {
                a.add(rax, offset - range.low)?;
            }
            return Ok(());
        }
        regs.address(a, inst, mem)?;
        lookup(a, mem.bytes(), mem.load, fault)
    }
}

fn compile(ram: &GuestMemory, start: u64, offset: u64, bti: bool, limit: u64) -> Result<Vec<u8>> {
    let page = (PAGE - offset % PAGE) / 4;
    let ceiling = vector_block_limit(limit).min(page);
    let limit = limit.min(page);
    let mut vector_count = 0;
    let mut code = Vec::with_capacity(limit as usize);
    let mut slow_paths = 0;
    let mut first_vector = None;
    let mut assist = None;
    let mut terminated = false;
    let mut repeats = false;
    let mut first_exit = None;
    let mut exit_count = 0;

    for i in 0..ceiling {
        if i == limit && (vector_count < MIN_VECTOR_INSTRUCTIONS || first_exit.is_some()) {
            break;
        }
        let pc = start.wrapping_add(i * 4);
        let raw = ram.read_plain::<u32>(offset + i * 4)?;
        let Some(op) = lower(raw, pc, bti) else {
            assist = Some(raw);
            break;
        };

        match &op {
            Lowered::Scalar(inst) => match inst.op {
                Op::Memory(_) => slow_paths += 1,
                Op::Branch { target, link, test } => {
                    let forward = !link && target > pc && !matches!(test, Test::Always);
                    if forward && exit_count < MAX_SIDE_EXITS {
                        // Keep the fall-through path only if it closes a loop at start.
                        first_exit.get_or_insert((code.len() + 1, slow_paths, first_vector));
                        exit_count += 1;
                    } else {
                        repeats = !link && target == start;
                        terminated = true;
                    }
                }
                Op::Indirect { .. } => terminated = true,
                _ => {}
            },
            Lowered::Pointer(pointer) => {
                slow_paths += 1;
                terminated = pointer.branch.is_some();
            }
            Lowered::Vector(vector) => {
                vector_count += 1;
                if first_vector.is_none() || vector.is_memory() {
                    slow_paths += 1;
                }
                first_vector.get_or_insert(code.len());
            }
            Lowered::Atomic(_) | Lowered::ZeroLine | Lowered::ThreadId(TPIDR_EL1) => slow_paths += 1,
            Lowered::ReverseBits
            | Lowered::ReverseBytes
            | Lowered::CountZeros
            | Lowered::LongMultiply
            | Lowered::ThreadId(_)
            | Lowered::ConditionalCompare
            | Lowered::Fence(_)
            | Lowered::Strip => {}
        }

        code.push((op, raw));
        if matches!(op, Lowered::Vector(neon::Vector::Rounds(true))) {
            neon::pair_rounds(&mut code);
        }
        if terminated {
            break;
        }
    }

    if !repeats && let Some((length, paths, vector)) = first_exit {
        code.truncate(length);
        slow_paths = paths;
        first_vector = vector;
        exit_count = 0;
        terminated = true;
        assist = None;
    }

    // Linked blocks share a register layout, regardless of compilation order.
    let shared = Allocation::system();
    let mut a = CodeAssembler::new(64)?;
    let mut miss = a.create_label();
    let mut suspend = a.create_label();
    let mut slow = Vec::with_capacity(slow_paths);
    let mut side_exits = Vec::with_capacity(exit_count);

    // Charge the block up front. Assists refund the unexecuted suffix.
    let cost = code.len() as i32 + i32::from(assist.is_some());
    a.sub(r8, cost)?;
    a.js(suspend)?;

    // A branch back to the same entry can retain local pins. Every
    // external edge, including fuel exhaustion, restores the link layout.
    let regs = if (!terminated && code.len() >= MIN_SPECIALIZE) || repeats {
        shared.specialize(code.iter().filter_map(|&(op, _)| match op {
            Lowered::Scalar(inst) => Some(inst),
            _ => None,
        }))
    } else {
        shared
    };
    shared.switch(&mut a, &regs)?;

    let mut body = a.create_label();
    if repeats {
        a.set_label(&mut body)?;
    }
    let mut table_end = None;
    let mut flags = None;
    let next = start.wrapping_add(code.len() as u64 * 4);
    let mut stack = if slow_paths >= MIN_STACK_READS {
        StackReads::plan(&code)
    } else {
        None
    };
    let mut ops = code.iter().copied().enumerate();
    while let Some((i, (op, raw))) = ops.next() {
        let pc = start.wrapping_add(4 * i as u64);
        let mut slow_path = |a: &mut CodeAssembler| {
            let fault = a.create_label();
            slow.push((fault, i, None));
            fault
        };

        // SETcc and MOV in the scalar emitter preserve arithmetic flags.
        // Consume them only on the immediately following condition branch.
        let previous = flags.take();
        let inst = match op {
            Lowered::Scalar(inst) => inst,
            Lowered::Pointer(op) => {
                let fault = slow_path(&mut a);
                op.emit(&mut a, &regs, fault)?;
                if let Some(branch) = op.branch {
                    let ret = matches!(branch, pointer::Branch::Return);
                    if !ret {
                        let link = matches!(branch, pointer::Branch::Call);
                        // A miss must re-execute the original branch with LR intact.
                        if bti {
                            // Non-IP jumps from a guarded page require BTYPE 3.
                            // Use the stricter proof even if the source is unguarded.
                            let kind = if link {
                                2
                            } else if matches!(raw >> 5 & 31, 16 | 17) {
                                1
                            } else {
                                3
                            };
                            check_landing(&mut a, kind, fault)?;
                        }
                        if link {
                            a.mov(r10, pc.wrapping_add(4))?;
                            regs.write(&mut a, 30, r10)?;
                        }
                    }
                    chain(&mut a, None, ret, miss)?;
                }
                continue;
            }
            Lowered::ThreadId(offset) => {
                if offset == TPIDR_EL1 {
                    let fault = slow_path(&mut a);
                    a.cmp(byte_ptr(rcx + USER), 0)?;
                    a.jne(fault)?;
                }
                a.mov(rax, qword_ptr(rcx + offset))?;
                regs.write(&mut a, zero((raw & 31) as usize), rax)?;
                continue;
            }
            Lowered::Atomic(op) => {
                let fault = slow_path(&mut a);
                op.emit(&mut a, &regs, raw, fault)?;
                continue;
            }
            Lowered::Fence(barrier) => {
                // Cached blocks can run at either exception level.
                if barrier == Barrier::Sb {
                    a.movzx(eax, byte_ptr(rcx + USER))?;
                    a.add(qword_ptr(rcx + USER_SB_COUNT), rax)?;
                }

                a.mfence()?;
                if barrier != Barrier::Memory {
                    a.lfence()?;
                }
                continue;
            }
            Lowered::ReverseBytes => {
                regs.read(&mut a, rax, zero((raw >> 5 & 31) as usize))?;
                reverse_bytes(&mut a, raw)?;
                regs.write(&mut a, zero((raw & 31) as usize), rax)?;
                continue;
            }
            Lowered::ReverseBits => {
                let rd = raw & 31;
                let wide = raw >> 31 != 0;
                regs.read(&mut a, rax, zero((raw >> 5 & 31) as usize))?;
                // Only fold when CLZ overwrites the reversed value. Both
                // slots were already decoded and charged in this block.
                let clz = (raw & (1 << 31)) | 0x5ac01000 | (rd << 5) | rd;
                if rd != 31
                    && is_x86_feature_detected!("bmi1")
                    && matches!(code.get(i + 1), Some((Lowered::CountZeros, next)) if *next == clz)
                {
                    ops.next();
                    if wide {
                        a.tzcnt(rax, rax)?;
                    } else {
                        a.tzcnt(eax, eax)?;
                    }
                } else {
                    reverse_bits(&mut a, wide)?;
                }
                regs.write(&mut a, zero(rd as usize), rax)?;
                continue;
            }
            Lowered::CountZeros => {
                regs.read(&mut a, rax, zero((raw >> 5 & 31) as usize))?;
                if raw >> 31 == 0 {
                    a.lzcnt(eax, eax)?;
                } else {
                    a.lzcnt(rax, rax)?;
                }
                regs.write(&mut a, zero((raw & 31) as usize), rax)?;
                continue;
            }
            Lowered::LongMultiply => {
                // SMADDL/UMADDL and their subtracting forms, including
                // the SMULL/UMULL aliases with a zero accumulator.
                regs.read(&mut a, rax, zero((raw >> 5 & 31) as usize))?;
                regs.read(&mut a, r10, zero((raw >> 16 & 31) as usize))?;
                if raw & (1 << 23) == 0 {
                    a.movsxd(rax, eax)?;
                    a.movsxd(r10, r10d)?;
                } else {
                    a.mov(eax, eax)?;
                    a.mov(r10d, r10d)?;
                }
                a.imul_2(rax, r10)?;
                if raw & 0x8000 != 0 {
                    a.neg(rax)?;
                }
                let ra = (raw >> 10 & 31) as usize;
                if ra != 31 {
                    regs.read(&mut a, r10, ra)?;
                    a.add(rax, r10)?;
                }
                regs.write(&mut a, zero((raw & 31) as usize), rax)?;
                continue;
            }
            Lowered::ConditionalCompare => {
                regs.conditional_compare(&mut a, raw)?;
                continue;
            }
            Lowered::Strip => {
                pointer::strip(&mut a, &regs, raw)?;
                continue;
            }
            Lowered::ZeroLine => {
                let fault = slow_path(&mut a);
                zero_line(&mut a, &regs, raw, fault)?;
                continue;
            }
            Lowered::Vector(vector) => {
                // CPACR changes and exception returns terminate blocks. Check
                // once, at the first vector PC, even on a linked entry.
                let check_fp = first_vector == Some(i);
                let fault = if check_fp || vector.is_memory() {
                    slow_path(&mut a)
                } else {
                    a.create_label()
                };
                if check_fp {
                    a.cmp(byte_ptr(rcx + FP_ENABLED), 0)?;
                    a.je(fault)?;
                }

                let length = if vector.is_memory() {
                    memory_group(&mut a, &regs, &code[i..], fault)?
                } else {
                    neon::accumulate(
                        &mut a,
                        &regs,
                        &mut stack,
                        &code[i..],
                        |label, delta, spills| {
                            slow.push((label, i + delta, Some(spills)));
                        },
                    )?
                };
                if length != 0 {
                    if length > 1 {
                        ops.nth(length - 2);
                    }
                    continue;
                }
                vector.emit(&mut a, &regs, raw, fault)?;
                continue;
            }
        };
        match inst.op {
            Op::Memory(mem) => {
                let fault = slow_path(&mut a);
                if let length @ 2.. = memory_group(&mut a, &regs, &code[i..], fault)? {
                    ops.nth(length - 2);
                    continue;
                }
                if table_end.is_none()
                    && mem.load
                    && mem.size == 4
                    && matches!(mem.offset, Operand::Extend { .. })
                {
                    let done = table_loads(&mut a, &regs, &code[i..])?;
                    table_end = done.map(|end| (i + TABLE_LOADS - 1, end));
                }
                StackReads::address(&mut stack, &mut a, &regs, inst, mem, fault)?;
                regs.transfer(&mut a, inst, mem)?;
                if let Some((last, mut end)) = table_end
                    && i == last
                {
                    a.set_label(&mut end)?;
                    table_end = None;
                }
            }
            Op::Branch { test, target, link } => {
                if link {
                    a.mov(r10, pc.wrapping_add(4))?;
                    regs.write(&mut a, 30, r10)?;
                }
                if !matches!(test, Test::Always) {
                    let mut taken = a.create_label();
                    branch(&mut a, &regs, inst, test, previous, taken)?;
                    if i + 1 < code.len() {
                        side_exits.push((taken, target, cost - i as i32 - 1));
                        continue;
                    }
                    regs.switch(&mut a, &shared)?;
                    chain(&mut a, Some(pc.wrapping_add(4)), false, miss)?;
                    a.set_label(&mut taken)?;
                }
                if repeats {
                    a.sub(r8, cost)?;
                    a.jns(body)?;
                    regs.switch(&mut a, &shared)?;
                    a.jmp(suspend)?;
                } else {
                    chain(&mut a, Some(target), false, miss)?;
                }
            }
            Op::Indirect { link } => {
                regs.read(&mut a, rax, inst.rn)?;
                if bti && raw & 0xffdffc1f == 0xd61f0000 {
                    let fault = slow_path(&mut a);
                    check_landing(&mut a, if link { 2 } else { 1 }, fault)?;
                }
                if link {
                    a.mov(r10, pc.wrapping_add(4))?;
                    regs.write(&mut a, 30, r10)?;
                }
                chain(&mut a, None, !link && inst.rn == 30, miss)?;
            }
            _ => {
                if let Op::Binary(alu, _, true) = inst.op {
                    flags = Some(alu);
                }
                regs.scalar(&mut a, inst)?;
            }
        }
    }

    if !terminated {
        regs.switch(&mut a, &shared)?;
    }
    if let Some(raw) = assist {
        a.mov(dword_ptr(rcx + INSTRUCTION), raw)?;
        a.mov(rax, next)?;
        exit(&mut a, SLOW)?;
    } else if !terminated {
        chain(&mut a, Some(next), false, miss)?;
    }

    for (mut taken, target, refund) in side_exits {
        a.set_label(&mut taken)?;
        a.add(r8, refund)?;
        regs.switch(&mut a, &shared)?;
        // Only a taken side exit can invalidate the linear probe offset.
        let remaining = qword_ptr(rcx + SIDE_EXIT_REMAINING);
        let mut linked = a.create_label();
        a.cmp(r8, remaining)?;
        a.jbe(linked)?;
        a.mov(remaining, r8)?;
        a.set_label(&mut linked)?;
        chain(&mut a, Some(target), false, miss)?;
    }

    if !slow.is_empty() {
        let mut slow_exit = a.create_label();
        for (mut label, index, spills) in slow {
            let pc = start.wrapping_add(index as u64 * 4);
            let raw = code[index].1;
            let refund = cost - index as i32 - 1;
            a.set_label(&mut label)?;
            if let Some(spills) = spills {
                spills.emit(&mut a)?;
            }
            a.mov(dword_ptr(rcx + INSTRUCTION), raw)?;
            a.add(r8, refund)?;
            a.mov(rax, pc)?;
            a.jmp(slow_exit)?;
        }
        a.set_label(&mut slow_exit)?;
        regs.switch(&mut a, &shared)?;
        exit(&mut a, GUARD)?;
    }

    a.set_label(&mut suspend)?;
    a.add(r8, cost)?;
    a.mov(rax, start)?;
    a.set_label(&mut miss)?;
    exit(&mut a, MISS)?;
    Ok(a.assemble(0)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::{BASE, SIZE, Vp};

    const BRK: u32 = 0xd4200000;

    #[test]
    fn reverse_bits_and_count_preserve_intermediate_results() {
        let ram = GuestMemory::allocate(SIZE);
        let mut vp = Vp::for_test(BASE, 0);
        for wide in [false, true] {
            let sf = u32::from(wide) << 31;
            for dst in [1u32, 2] {
                let pc = u64::from(dst) * 32 + u64::from(wide) * 128;
                ram.write_plain(pc, &(sf | 0x5ac00001)).unwrap(); // RBIT R1, R0
                let clz = sf | 0x5ac01020 | dst;
                ram.write_plain(pc + 4, &clz).unwrap();
                ram.write_plain(pc + 8, &BRK).unwrap();
                for input in [0u64, 1, 0x1234_5678_aabb_ccd0, 1 << 63, u64::MAX] {
                    vp.frame.pc = BASE + pc;
                    vp.frame.x[0] = input;
                    let reversed = if wide {
                        input.reverse_bits()
                    } else {
                        (input as u32).reverse_bits() as u64
                    };
                    let count = if wide {
                        input.trailing_zeros()
                    } else {
                        (input as u32).trailing_zeros()
                    };
                    let stop = vp
                        .cache
                        .run(&mut vp.frame, &vp.mmu, &ram, false, 8)
                        .unwrap();
                    if is_x86_feature_detected!("lzcnt") {
                        assert!(matches!(stop, Stop::Assist(BRK)));
                        assert_eq!(vp.frame.x[dst as usize], u64::from(count));
                        assert_eq!(vp.frame.remaining, 5);
                    } else {
                        assert!(matches!(stop, Stop::Assist(w) if w == clz));
                    }
                    if dst != 1 || !is_x86_feature_detected!("lzcnt") {
                        assert_eq!(vp.frame.x[1], reversed);
                    }
                }
            }
        }
    }

    #[test]
    fn el_banks_isolate_permissions_and_revoke_shared_code() {
        let ram = GuestMemory::allocate(SIZE);
        let mut vp = Vp::for_test(BASE, 0);
        let table = |cache: &Cache| cache.tables.data.load[0][0].tag;
        vp.cache.fill(vp.mmu.board, BASE, BASE, Access::Read);
        vp.cache.fill(vp.mmu.board, BASE, BASE, Access::Write);
        vp.state(0);
        assert_eq!(table(&vp.cache), EMPTY.tag);
        vp.cache.fill(vp.mmu.board, BASE, BASE + PAGE, Access::Read);
        ram.write_plain(0, &BRK).unwrap();
        vp.cache.run(&mut vp.frame, &vp.mmu, &ram, true, 4).unwrap();
        vp.cache.remember_landing(BASE, 1);
        let code = vp.cache.tables.linked(BASE).unwrap();
        vp.state(5);
        assert_eq!(table(&vp.cache), BASE);
        assert_eq!(vp.cache.tables.data.store[0][0].tag, EMPTY.tag);
        assert!(vp.cache.tables.linked(BASE).is_none());
        assert_eq!(vp.cache.tables.landings[0][0], u64::MAX);
        vp.state(5 | super::super::PAN);
        assert_eq!(table(&vp.cache), EMPTY.tag);
        vp.state(0);
        assert_eq!(
            vp.cache.tables.data.load[0][0].value,
            PAGE.wrapping_sub(BASE)
        );
        assert!(vp.cache.tables.linked(BASE).is_none());
        assert_eq!(vp.cache.tables.landings[0][0], u64::MAX);
        vp.frame.pc = BASE;
        vp.cache.run(&mut vp.frame, &vp.mmu, &ram, true, 4).unwrap();
        assert_eq!(vp.cache.tables.linked(BASE), Some(code));
        assert_eq!(vp.cache.flushes, 0);
        vp.state(5);
        assert!(vp.cache.written(BASE));
        vp.state(0);
        assert!(vp.cache.tables.linked(BASE).is_none());
        assert_eq!(vp.cache.tables.landings[0][0], u64::MAX);
        assert_eq!(
            vp.cache.tables.resolved[block_index(BASE)].slot.tag,
            EMPTY.tag
        );
    }

    #[test]
    fn va_tlbi_revokes_all_slices_tags_and_els_but_keeps_other_pages() {
        let ram = GuestMemory::allocate(4096);
        let mut vp = Vp::for_test(BASE, 0);
        vp.mmu.sctlr = 1;
        let tagged = BASE | (0xab << 56);
        let keep = BASE + 4 * PAGE;
        for state in [0, 5] {
            vp.state(state);
            for i in 0..5 {
                let va = BASE + i * PAGE;
                vp.cache.fill(vp.mmu.board, va, va, Access::Read);
                vp.cache
                    .fill(vp.mmu.board, tagged + i * PAGE, va, Access::Read);
                vp.cache.fill(vp.mmu.board, va, va, Access::Write);
                vp.cache.tables.fetch[i as usize] = Slot { tag: va, value: va };
            }
            for pc in [BASE, BASE + LINKS as u64 * 4 + 4, keep + 4] {
                vp.cache.link(Slot { tag: pc, value: 1 });
            }
            vp.cache.remember_landing(BASE, 1);
            vp.cache.remember_landing(keep + 4, 2);
        }
        vp.frame.x[1] = (123 << 48) | ((BASE + 3 * PAGE) >> 12);
        vp.sys(0xd5088321, &ram).unwrap(); // TLBI VAE1IS, X1
        assert_eq!((vp.cache.events.tlbi_va, vp.cache.flushes), (1, 0));
        for bank in vp.cache.banks() {
            for way in bank
                .data
                .load
                .iter()
                .chain(&bank.data.store)
                .chain([&bank.fetch])
            {
                assert!(way[..4].iter().all(|slot| slot.tag == EMPTY.tag));
            }
            assert_eq!(bank.data.store[0][4].tag, keep);
            assert_eq!(bank.spill[0].tag, EMPTY.tag);
            assert_eq!(bank.landings[0][0], u64::MAX);
        }
        let bank = &vp.cache.tables;
        assert_eq!(bank.fetch[4].tag, keep);
        assert!(bank.linked(keep + 4).is_some());
        assert_eq!(bank.landings[1][1], keep + 4);
        vp.frame.x[1] = 0;
        vp.register(0xd5182001).unwrap(); // MSR TTBR0_EL1, X1
        assert_eq!(vp.cache.events.unchanged_ttbr, 1);
        assert!(vp.cache.tables.linked(keep + 4).is_some());
        vp.frame.x[1] = 1 << 48;
        vp.register(0xd5182001).unwrap();
        assert_eq!((vp.cache.events.ttbr, vp.cache.flushes), (1, 1));
        assert_eq!(vp.cache.events.asid_only, 1);
        assert!(vp.cache.tables.linked(keep + 4).is_none());
        vp.state(0);
        assert!(vp.cache.tables.linked(keep + 4).is_none());
    }

    #[test]
    fn data_contexts_preserve_only_matching_permissions_and_physical_aliases() {
        let mut vp = Vp::for_test(BASE, 0);
        let ram = GuestMemory::allocate(SIZE);
        vp.mmu.sctlr = 1;
        let switch = |vp: &mut Vp, root| {
            vp.frame.x[1] = root;
            vp.register(0xd5182001).unwrap();
        };
        let read = |vp: &Vp| vp.cache.tables.data.load[0][0];
        let store = |vp: &Vp| vp.cache.tables.data.store[0][0].tag;
        let first = BASE;
        let second = BASE | (1 << 48);
        switch(&mut vp, first);
        vp.cache.fill(vp.mmu.board, BASE, BASE, Access::Read);
        vp.cache.fill(vp.mmu.board, BASE, BASE, Access::Write);
        vp.cache.set_pan(true);
        assert_eq!(read(&vp).tag, EMPTY.tag);
        vp.cache.fill(vp.mmu.board, BASE, BASE + PAGE, Access::Read);
        switch(&mut vp, second);
        assert_eq!(read(&vp).tag, EMPTY.tag);
        switch(&mut vp, first);
        assert_eq!(read(&vp).value, PAGE.wrapping_sub(BASE));
        vp.cache.set_pan(false);
        assert_eq!(read(&vp).tag, BASE);
        assert_eq!(store(&vp), BASE);
        switch(&mut vp, second);
        // New code in a different context must revoke all writable aliases.
        vp.cache.tables.protect_code(0);
        switch(&mut vp, first);
        assert_eq!(store(&vp), EMPTY.tag);
        assert_eq!(read(&vp).tag, BASE);
        vp.state(0);
        assert_eq!(read(&vp).tag, EMPTY.tag);
        vp.cache
            .fill(vp.mmu.board, BASE, BASE + 2 * PAGE, Access::Read);
        vp.state(5);
        switch(&mut vp, second);
        vp.frame.x[0] = BASE >> 12;
        vp.sys(0xd50887e0, &ram).unwrap();
        switch(&mut vp, first);
        assert_eq!(read(&vp).tag, EMPTY.tag);
        vp.cache.set_pan(true);
        assert_eq!(read(&vp).tag, EMPTY.tag);
        vp.state(0);
        assert_eq!(read(&vp).tag, EMPTY.tag);
        assert!(vp.cache.events.context_hits > 0);
    }

    #[test]
    fn parked_wide_regions_and_full_invalidations() {
        let mut vp = Vp::for_test(BASE, 0);
        let ram = GuestMemory::allocate(0x4000);
        vp.mmu.sctlr = 1;
        vp.mmu.tcr = 16;
        vp.frame.x[0] = BASE;
        vp.register(0xd5182000).unwrap();
        ram.write_plain(0, &(BASE + PAGE + 3)).unwrap();
        ram.write_plain(PAGE, &(BASE | 0x401)).unwrap();
        let pa = vp.mmu.walk(&ram, PAGE, false, Access::Read).unwrap();
        vp.cache.fill(vp.mmu.board, PAGE, pa, Access::Read);
        vp.frame.x[0] = BASE + PAGE * 2;
        vp.register(0xd5182000).unwrap();
        assert!(!vp.mmu.narrow_tlbi(8 * PAGE));
        vp.frame.x[0] = 8;
        vp.sys(0xd50887e0, &ram).unwrap();
        assert_eq!(vp.cache.events.tlbi_wide, 1);
        assert!(vp.cache.tables.parked.is_empty());
        vp.frame.x[0] = BASE;
        vp.register(0xd5182000).unwrap();
        assert_eq!(vp.cache.tables.data.load[0][1].tag, EMPTY.tag);
        for i in 1..16 {
            vp.frame.x[0] = BASE + i * PAGE;
            vp.register(0xd5182020).unwrap();
            assert!(vp.cache.tables.parked.len() < DATA_CONTEXTS);
            assert_eq!(vp.cache.tables.data.load[0][1].tag, EMPTY.tag);
            vp.cache.fill(vp.mmu.board, PAGE, pa, Access::Read);
        }
        vp.frame.x[0] = 16;
        vp.register(0xd5182040).unwrap(); // TCR_EL1
        assert!(vp.cache.tables.parked.is_empty());
        assert_eq!(vp.cache.tables.data.load[0][1].tag, EMPTY.tag);
    }

    #[test]
    fn block_split_and_range_tlbi_require_full_invalidation() {
        let ram = GuestMemory::allocate(0x4000);
        let mut vp = Vp::for_test(BASE, 0);
        vp.mmu.sctlr = 1;
        vp.mmu.tcr = 16;
        vp.mmu.ttbr[0] = BASE;
        ram.write_plain(0, &(BASE + PAGE + 3)).unwrap();
        let pte = BASE | 0x401;
        ram.write_plain(PAGE, &pte).unwrap();
        let pa = vp.mmu.walk(&ram, PAGE, false, Access::Read).unwrap();
        vp.cache.fill(vp.mmu.board, PAGE, pa, Access::Read);
        ram.write_plain(PAGE, &0u64).unwrap();
        vp.frame.x[0] = 8;
        vp.sys(0xd50887e0, &ram).unwrap(); // VAALE1 within the former 1 GiB block
        assert_eq!(vp.cache.tables.data.load[0][1].tag, EMPTY.tag);
        vp.sys(0xd5088220, &ram).unwrap(); // range TLBI
        assert_eq!((vp.cache.events.tlbi_full, vp.cache.flushes), (2, 2));
        assert_eq!(vp.cache.events.tlbi_wide, 1);
    }

    #[test]
    fn local_pins_commit_before_assist_and_restore_the_link_layout() {
        let ram = GuestMemory::allocate(SIZE);
        let mmu = Mmu::default();
        let mut cache = Cache::default();
        let mut frame = Frame {
            pc: BASE,
            ..Default::default()
        };
        // x12 is normally spilled. Alias the RHS, then fault mid-block.
        frame.x[0] = 3;
        frame.x[12] = 7;
        frame.x[31] = 0x1234;
        let load = 0xf940002du32; // ldr x13, [x1]
        let limit = configured_block_limit();
        for i in 0..limit {
            let word = if i == 30 { load } else { 0x8b0c000c }; // add x12, x0, x12
            ram.write_plain(i * 4, &word).unwrap();
        }
        ram.write_plain(4 * limit, &BRK).unwrap();
        let stop = cache.run(&mut frame, &mmu, &ram, false, 128).unwrap();
        assert!(matches!(stop, Stop::Assist(w) if w == load));
        assert_eq!((frame.pc, frame.remaining), (BASE + 120, 97));
        assert_eq!((frame.x[12], frame.x[0], frame.x[31]), (97, 3, 0x1234));
        frame.pc = BASE;
        frame.x[1] = BASE;
        cache.fill(mmu.board, BASE, BASE, Access::Read);
        cache.run(&mut frame, &mmu, &ram, false, 128).unwrap();
        assert_eq!(
            (frame.pc, frame.x[12], frame.x[0], frame.x[31]),
            (BASE + 4 * limit, 97 + 3 * (limit - 1), 3, 0x1234)
        );
    }

    #[test]
    fn probes_sample_inside_links_without_changing_execution_or_fuel() {
        let ram = GuestMemory::allocate(SIZE);
        let mut cache = Cache::default();
        let mmu = Mmu::default();
        let add = 0x91000400u32;
        for (i, word) in [add, 0x14000001, add, add, BRK].iter().enumerate() {
            ram.write_plain(i as u64 * 4, word).unwrap();
        }
        for index in 0..8 {
            let mut frame = Frame {
                pc: BASE,
                ..Default::default()
            };
            cache.probe = Some(Probe::Instruction(index));
            let stop = cache.run(&mut frame, &mmu, &ram, false, 8).unwrap();
            if index == 0 {
                // Initial link miss ends this chain even with a probe armed.
                assert!(matches!(stop, Stop::Dispatch));
                assert_eq!((frame.pc, frame.remaining), (BASE + 8, 6));
                cache.probe = None;
                cache.run(&mut frame, &mmu, &ram, false, 8).unwrap();
                continue;
            }
            assert!(matches!(stop, Stop::Assist(BRK)));
            assert_eq!((frame.pc, frame.remaining, frame.x[0]), (BASE + 16, 3, 3));
            match cache.probe.take() {
                Some(Probe::Hit { block, word }) if index < 4 => {
                    assert_eq!(block, if index < 2 { BASE } else { BASE + 8 });
                    assert_eq!(word, Some(if index == 1 { 0x14000001 } else { add }));
                }
                Some(Probe::Instruction(_)) if index >= 4 => {}
                _ => panic!("unexpected instruction sample at {index}"),
            }
        }
    }

    #[test]
    fn aliases_are_revoked_when_a_page_becomes_code() {
        let ram = GuestMemory::allocate(SIZE);
        let mut cache = Cache::default();
        let mmu = Mmu::default();
        let mut f = Frame {
            pc: BASE,
            ..Default::default()
        };
        let alias = PAGE * LINES as u64;
        cache.fill(mmu.board, alias, BASE, Access::Write);
        cache.fill(mmu.board, alias * 2, BASE + PAGE, Access::Write);
        cache.fill(mmu.board, 0, BASE, Access::Write);
        assert_eq!(cache.tables.data.store[0][0].tag, 0);
        assert_eq!(cache.tables.data.store[2][0].tag, alias);
        ram.write_plain(0, &0xd2800020u32).unwrap(); // mov x0,#1
        ram.write_plain(4, &BRK).unwrap();
        assert!(matches!(
            cache.run(&mut f, &mmu, &ram, false, 8).unwrap(),
            Stop::Assist(BRK)
        ));
        assert_eq!(f.x[0], 1);
        assert_eq!(cache.tables.data.store[0][0].tag, EMPTY.tag);
        assert_eq!(cache.tables.data.store[1][0].tag, alias * 2);
        assert_eq!(cache.tables.data.store[2][0].tag, EMPTY.tag);
        cache.fill(Board::default(), 0, BASE, Access::Write);
        assert_eq!(cache.tables.data.store[0][0].tag, EMPTY.tag);
        assert!(cache.written(BASE));
        ram.write_plain(0, &0xd2800040u32).unwrap(); // mov x0,#2
        f.pc = BASE;
        cache.run(&mut f, &mmu, &ram, false, 8).unwrap();
        assert_eq!((f.x[0], cache.compiled), (2, 2));
    }

    #[test]
    fn store_fast_path_cannot_cross_the_end_of_ram() {
        let ram = GuestMemory::allocate(SIZE);
        let mut cache = Cache::default();
        let mut f = Frame {
            pc: BASE,
            ..Default::default()
        };
        let last = BASE + SIZE as u64 - 4;
        f.x[0] = 1;
        f.x[1] = last;
        let store = 0xf9000020u32; // str x0,[x1]
        ram.write_plain(0, &store).unwrap();
        ram.write_plain(4, &BRK).unwrap();
        for _ in 0..2 {
            match cache.run(&mut f, &Mmu::default(), &ram, false, 8).unwrap() {
                Stop::Assist(w) => assert_eq!(w, store),
                _ => panic!("cross-page access executed"),
            }
            assert_eq!(f.pc, BASE);
            assert_eq!(ram.read_plain::<u32>(last - BASE).unwrap(), 0);
            cache.fill(Board::default(), last, last, Access::Write);
        }
    }

    #[test]
    fn reclaim_unlinks_cold_pages_and_keeps_recent_code() {
        let ram = GuestMemory::allocate(SIZE);
        let mut cache = Cache::default();
        let mut frame = Frame::default();

        for page in [0, 1, 2, 0] {
            frame.pc = BASE + page * PAGE;
            ram.write_plain(page * PAGE, &BRK).unwrap();
            cache.flush();
            cache
                .run(&mut frame, &Mmu::default(), &ram, false, 8)
                .unwrap();
        }

        cache.reclaim(2);
        assert_eq!((cache.resident, cache.evicted, cache.compiled), (2, 1, 3));
        assert!(cache.tables.links.iter().all(|slot| slot.tag == EMPTY.tag));
        assert!(!cache.written(BASE + PAGE));
        assert!(cache.written(BASE));
        assert!(cache.written(BASE + 2 * PAGE));
        assert_eq!(cache.resident, 0);
    }

    #[test]
    fn flush_revokes_sparse_and_dense_links_including_collisions() {
        let mut cache = Cache::default();
        for count in [1, SPARSE_LIMIT - 1, SPARSE_LIMIT + 10, 2] {
            for i in 0..count {
                for index in [i, (i ^ 1) + LINKS] {
                    cache.link(Slot {
                        tag: index as u64 * 4,
                        value: 1,
                    });
                }
            }
            assert_eq!(cache.tables.touched.len(), count.min(SPARSE_LIMIT));
            cache.flush();
            assert!(cache.tables.touched.is_empty());

            let slots = cache
                .tables
                .links
                .iter()
                .chain(&cache.tables.returns)
                .chain(&cache.tables.spill);
            for slot in slots {
                assert_eq!(slot.tag, EMPTY.tag);
                assert_eq!(slot.value, 0);
            }
        }
    }

    #[test]
    fn speculation_barriers_preserve_state_and_count_only_user_sb() {
        let ram = GuestMemory::allocate(SIZE);
        let mut vp = Vp::for_test(BASE, 0);
        let words = [
            0xd50330ffu32,
            0xd503229f,
            0xd503309f,
            0xd503349f,
            0xd503323f,
            0xd503363f,
            0xd5033a3f,
            0xd5033e3f,
            0xd50330df,
            0xd5033f5f,
        ];
        for (index, word) in words.iter().enumerate() {
            ram.write_plain(index as u64 * 4, word).unwrap();
        }

        vp.frame.x[0] = 123;
        vp.frame.nzcv = [1, 0, 1, 0];
        vp.frame.exclusive_size = 8;

        for (user, expected_count) in [(true, 1), (false, 1), (true, 2)] {
            vp.frame.pc = BASE;
            let stop = vp
                .cache
                .run(&mut vp.frame, &vp.mmu, &ram, user, 12)
                .unwrap();
            assert!(matches!(stop, Stop::Assist(0xd5033f5f)));
            assert_eq!((vp.frame.pc, vp.frame.remaining), (BASE + 36, 2));
            assert_eq!(vp.frame.user_sb_count, expected_count);
            assert_eq!(vp.frame.x[0], 123);
            assert_eq!(vp.frame.nzcv, [1, 0, 1, 0]);
            assert_eq!(vp.frame.exclusive_size, 8);
        }
    }

    #[test]
    fn barriers_keep_reservations_and_stop_at_clrex() {
        let ram = GuestMemory::allocate(SIZE);
        let mut vp = Vp::for_test(BASE, 0);
        let clrex = 0xd5033f5fu32;
        // DMB ISH, DSB SY, ISB SY, CLREX
        let words = [0xd5033bbf, 0xd5033f9f, 0xd5033fdf, clrex];
        for (i, word) in words.iter().enumerate() {
            ram.write_plain(i as u64 * 4, word).unwrap();
        }
        vp.frame.exclusive_size = 8;
        let stop = vp
            .cache
            .run(&mut vp.frame, &vp.mmu, &ram, false, 8)
            .unwrap();
        assert!(matches!(stop, Stop::Assist(w) if w == clrex));
        assert_eq!((vp.frame.pc, vp.frame.remaining), (BASE + 12, 4));
        assert_eq!(vp.frame.exclusive_size, 8);
    }

    #[test]
    fn relink_rechecks_physical_mapping_and_rejects_retired_code() {
        let ram = GuestMemory::allocate(SIZE);
        let mut cache = Cache::default();
        let mmu = Mmu::default();
        let mut frame = Frame::default();
        let mut run = |cache: &mut Cache, pa| {
            cache.flush();
            // Model a new fetch translation for the same virtual PC.
            cache.tables.fetch[(BASE / PAGE) as usize % LINES] = Slot {
                tag: BASE,
                value: pa,
            };
            frame.pc = BASE;
            let stop = cache.run(&mut frame, &mmu, &ram, false, 8).unwrap();
            assert!(matches!(stop, Stop::Assist(BRK)));
            frame.x[0]
        };
        for (page, word) in [(0, 0xd2800020u32), (PAGE, 0xd2800040)] {
            ram.write_plain(page, &word).unwrap();
            ram.write_plain(page + 4, &BRK).unwrap();
        }
        assert_eq!(run(&mut cache, BASE), 1);
        assert_eq!(run(&mut cache, BASE), 1);
        assert_eq!(cache.relinks, 1);
        assert_eq!(run(&mut cache, BASE + PAGE), 2);
        assert_eq!(cache.relinks, 1);
        assert!(cache.written(BASE + PAGE));
        ram.write_plain(PAGE, &0xd2800060u32).unwrap();
        assert_eq!(run(&mut cache, BASE + PAGE), 3);
        cache.reclaim(0);
        assert_eq!(run(&mut cache, BASE), 1);
        assert_eq!(cache.relinks, 1);
    }

    #[test]
    fn page_relinks_require_the_same_mapping_and_live_code() {
        let ram = GuestMemory::allocate(SIZE);
        let mut vp = Vp::for_test(0, 0);
        vp.mmu.sctlr = 1;
        vp.mmu.tcr = 28 | (2 << 14);
        vp.mmu.ttbr[0] = BASE;
        ram.write_plain(0, &(BASE + 0x4003)).unwrap();
        ram.write_plain(0x4000, &(BASE + 0x104c3)).unwrap();
        for offset in [0x10000, 0x10ffc, 0x11000, 0x14000] {
            ram.write_plain(offset, &BRK).unwrap();
        }
        vp.state(0);
        let run = |vp: &mut Vp, pc| {
            vp.frame.pc = pc;
            let stop = vp.cache.run(&mut vp.frame, &vp.mmu, &ram, true, 4).unwrap();
            assert!(matches!(stop, Stop::Assist(BRK)));
        };
        // First compile, then train via verified physical hits.
        for _ in 0..2 {
            vp.cache.flush();
            for pc in [0, PAGE - 4, PAGE] {
                run(&mut vp, pc);
            }
        }
        vp.state(5);
        vp.state(0);
        run(&mut vp, 0);
        assert_eq!(vp.cache.events.page_relinks, 1);
        assert!(vp.cache.tables.linked(PAGE - 4).is_some());
        assert!(vp.cache.tables.linked(PAGE).is_none());
        assert!(
            vp.cache
                .tables
                .landings
                .iter()
                .flatten()
                .all(|&pc| pc == u64::MAX)
        );

        vp.state(5);
        ram.write_plain(0x4000, &(BASE + 0x144c3)).unwrap();
        vp.state(0);
        run(&mut vp, 0);
        assert!(vp.cache.tables.linked(PAGE - 4).is_none());

        vp.state(5);
        ram.write_plain(0x4000, &(BASE + 0x104c3)).unwrap();
        assert!(vp.cache.written(BASE + 0x10000));
        vp.state(0);
        run(&mut vp, 0);
        assert!(vp.cache.tables.linked(PAGE - 4).is_none());
        assert_eq!(vp.cache.events.page_relinks, 1);
    }

    #[test]
    fn packed_code_relocates_live_edges_and_unlinks_before_drop() {
        let ram = GuestMemory::allocate(SIZE);
        let mut cache = Cache::default();
        let mmu = Mmu::default();
        let mut frame = Frame::default();
        let collision = LINKS as u64 * 4 + 4;
        ram.write_plain(collision, &BRK).unwrap();

        for index in 0..PACK * 2 {
            let offset = index as u64 * 8;
            let mov = 0xd2800000u32 | ((index as u32 + 1) << 5);
            ram.write_plain(offset, &mov).unwrap();
            ram.write_plain(offset + 4, &BRK).unwrap();
            frame.pc = BASE + offset;
            cache.run(&mut frame, &mmu, &ram, false, 8).unwrap();

            if index == 0 {
                // Repacking in the other EL must relocate the resolved block.
                cache.switch_el();
                frame.pc = BASE + collision;
                cache.run(&mut frame, &mmu, &ram, false, 8).unwrap();
            }
        }

        assert_eq!(cache.occupancy(), (PACK * 2 + 1, 3));
        cache.switch_el();
        frame.pc = BASE;
        cache.run(&mut frame, &mmu, &ram, false, 8).unwrap();
        assert_eq!(frame.x[0], 1);
        cache.switch_el();
        cache.flush(); // exercise relocated resolved entries, too
        for index in 0..PACK as u64 * 2 {
            frame.pc = BASE + index * 8;
            frame.x[0] = 0;
            let stop = cache.run(&mut frame, &mmu, &ram, false, 8).unwrap();
            assert!(matches!(stop, Stop::Assist(BRK)));
            assert_eq!(frame.x[0], index + 1);
        }

        assert!(cache.written(BASE));
        assert_eq!(cache.occupancy(), (1, 1));
        assert_eq!(cache.tables.spill[0].tag, EMPTY.tag);
        let returns = &cache.tables.returns;
        assert!(returns.iter().all(|slot| slot.tag == EMPTY.tag));
    }

    #[test]
    fn data_ways_revoke_only_matching_aliases_and_track_returning_tags() {
        let ram = GuestMemory::allocate(SIZE);
        let mut cache = Cache::default();
        let mmu = Mmu::default();
        ram.write_plain(0, &0xf9400020u32).unwrap(); // LDR X0, [X1]
        ram.write_plain(4, &BRK).unwrap();
        let va = |i: u64| BASE + PAGE + i * LINES as u64 * PAGE;
        let fill = |cache: &mut Cache, i| {
            let pa = BASE + (i + 1) * PAGE;
            ram.write_plain(pa - BASE, &i).unwrap();
            cache.fill(mmu.board, va(i), pa, Access::Read);
        };
        let read = |cache: &mut Cache, i| {
            let mut frame = Frame {
                pc: BASE,
                ..Default::default()
            };
            frame.x[1] = va(i);
            match cache.run(&mut frame, &mmu, &ram, true, 4).unwrap() {
                Stop::Assist(BRK) => Some(frame.x[0]),
                Stop::Assist(0xf9400020) => None,
                _ => panic!("unexpected load exit"),
            }
        };
        for i in 0..WAYS as u64 {
            fill(&mut cache, i);
        }
        for i in 0..WAYS as u64 {
            assert_eq!(read(&mut cache, i), Some(i));
        }
        fill(&mut cache, WAYS as u64);
        assert_eq!(read(&mut cache, 0), None);
        fill(&mut cache, 0);
        assert_eq!(
            (cache.events.data_evictions, cache.events.data_revisits),
            (2, 1)
        );
        cache.invalidate_va(va(3) | 0xab00_0000_0000_0000);
        assert_eq!(read(&mut cache, 3), None);
        fill(&mut cache, 2);
        fill(&mut cache, 1);
        for i in (0..=WAYS as u64).filter(|&i| i != 3) {
            assert_eq!(read(&mut cache, i), Some(i));
        }
        assert_eq!(cache.events.data_evictions, 2);
        fill(&mut cache, 3);
        cache.clear_data();
        fill(&mut cache, 2);
        assert_eq!(cache.events.data_revisits, 2);
    }

    #[test]
    fn zero_line_respects_permissions_alias_revocation_and_fuel() {
        let ram = GuestMemory::allocate(SIZE);
        let mut cache = Cache::default();
        let mut frame = Frame::default();
        let mut mmu = Mmu::default();
        let va = BASE + PAGE;
        let zero = 0xd50b7423u32;
        ram.write_plain(0, &zero).unwrap();
        ram.write_plain(4, &BRK).unwrap();
        ram.write_at(PAGE, &[0xff; 128]).unwrap();
        frame.x[3] = va + 63;
        frame.pc = BASE;
        cache.run(&mut frame, &mmu, &ram, true, 4).unwrap();

        let fill = |cache: &mut Cache| {
            let collision = va + PAGE * LINES as u64;
            cache.fill(Board::default(), va, va, Access::Write);
            cache.fill(Board::default(), collision, collision, Access::Write);
        };
        let mut run = |cache: &mut Cache, mmu: &Mmu| {
            frame.pc = BASE;
            let Stop::Assist(word) = cache.run(&mut frame, mmu, &ram, true, 4).unwrap() else {
                panic!("expected an instruction assist")
            };
            (word, frame.remaining)
        };

        fill(&mut cache);
        assert_eq!(run(&mut cache, &mmu), (zero, 3));
        assert_eq!(ram.read_plain::<u64>(PAGE).unwrap(), u64::MAX);

        mmu.sctlr = 1 << 14;
        assert_eq!(run(&mut cache, &mmu), (BRK, 2));
        let mut data = [0; 128];
        ram.read_at(PAGE, &mut data).unwrap();
        assert_eq!(data[..64], [0; 64]);
        assert_eq!(data[64..], [255; 64]);

        cache.clear_stores();
        assert_eq!(run(&mut cache, &mmu), (zero, 3));
        fill(&mut cache);
        cache.flush();
        assert_eq!(run(&mut cache, &mmu), (zero, 3));

        fill(&mut cache);
        ram.write_plain(PAGE, &BRK).unwrap();
        let mut other = Frame {
            pc: va,
            ..Default::default()
        };
        cache.run(&mut other, &mmu, &ram, true, 4).unwrap();
        assert_eq!(run(&mut cache, &mmu), (zero, 3));
        assert_eq!(ram.read_plain::<u32>(PAGE).unwrap(), BRK);
    }

    #[test]
    fn conditional_compares_match_scalar_for_all_conditions() {
        let ram = GuestMemory::allocate(SIZE);
        let mut reference = Vp::for_test(BASE, 0);
        let mut frame = Frame::default();
        let mut cache = Cache::default();
        let mmu = Mmu::default();
        let mut offset = 0;

        for top in [0x3a400000u32, 0x7a400000, 0xba400000, 0xfa400000] {
            for mode in [0, 0x800] {
                for cond in 0..16 {
                    let word = top | mode | (cond << 12) | (9 << 16) | (8 << 5) | 10;
                    ram.write_plain(offset, &word).unwrap();
                    ram.write_plain(offset + 4, &BRK).unwrap();

                    for mask in 0..16 {
                        frame.nzcv = std::array::from_fn(|i| (mask >> i & 1) as u8);
                        frame.x[8] = [0, u64::MAX, 0x7fff_ffff, 0x8000_0000_0000_0000][mask % 4];
                        frame.x[9] = [1, u64::MAX, 0x8000_0000, i64::MAX as u64][mask / 4];
                        reference.frame.x = frame.x;
                        reference.frame.nzcv = frame.nzcv;
                        reference.scalar(word).unwrap();

                        frame.pc = BASE + offset;
                        let stop = cache.run(&mut frame, &mmu, &ram, false, 4).unwrap();
                        assert!(matches!(stop, Stop::Assist(BRK)));
                        assert_eq!(frame.nzcv, reference.frame.nzcv, "{word:#010x}");
                        assert_eq!(frame.x, reference.frame.x);
                    }

                    offset += 8;
                }
            }
        }
    }

    #[test]
    fn apple_indirect_calls_need_an_exact_pointer_and_validated_landing() {
        const CALL: u32 = 0xd73f0910; // blraa x8, x16

        let mut vp = Vp::for_test(BASE, 0);
        vp.mmu.board.apple = true;
        vp.mmu.tcr = 16 | (16 << 16);
        vp.mmu.sctlr = 1 << 31;
        let ram = GuestMemory::allocate(vp.mmu.board.allocation());
        ram.write_plain(0, &CALL).unwrap();
        ram.write_plain(8, &BRK).unwrap();
        vp.frame.x[8] = BASE + 8;
        vp.frame.x[16] = 0x1234;
        vp.pauth(0xdac10208).unwrap(); // pacia x8, x16
        let signed = vp.frame.x[8];
        let run = |vp: &mut Vp| {
            let Stop::Assist(word) = vp
                .cache
                .run(&mut vp.frame, &vp.mmu, &ram, false, 32)
                .unwrap()
            else {
                panic!("unexpected dispatch")
            };
            word
        };

        assert_eq!(run(&mut vp), CALL);
        assert!(vp.branch_type(CALL, &ram).unwrap());
        assert!(vp.pauth(CALL).unwrap());
        assert_eq!(vp.frame.pc, BASE + 8);
        assert!(vp.landing(&ram).unwrap());
        assert_eq!(run(&mut vp), BRK);

        vp.frame.pc = BASE;
        vp.frame.x[30] = 99;
        vp.cache.invalidate_bank(true);
        assert_eq!(run(&mut vp), BRK);
        assert_eq!(
            (vp.frame.x[8], vp.frame.x[30], vp.frame.remaining),
            (signed, BASE + 4, 30)
        );

        vp.frame.pc = BASE;
        vp.frame.x[30] = 99;
        vp.frame.x[16] ^= 1;
        assert_eq!(run(&mut vp), CALL);
        vp.frame.x[16] ^= 1;
        vp.frame.x[8] ^= 1 << 50;
        assert_eq!(run(&mut vp), CALL);
        vp.frame.x[8] = signed;
        assert!(vp.cache.written(BASE + 8));
        assert_eq!(run(&mut vp), CALL);
        assert_eq!((vp.frame.pc, vp.frame.x[30]), (BASE, 99));
        vp.cache.remember_landing(BASE + 8, 1); // jump, not call
        assert_eq!(run(&mut vp), CALL);
        vp.cache.remember_landing(BASE + 8, 2);
        vp.cache.invalidate_bank(false);
        assert_eq!(run(&mut vp), CALL);
    }

    #[test]
    fn thread_registers_observe_writes_and_el_changes() {
        const KERNEL: u32 = 0xd538d088; // mrs x8, tpidr_el1

        let mut vp = Vp::for_test(BASE, 77);
        let ram = GuestMemory::allocate(SIZE);
        ram.write_plain(0, &0xd53bd041u32).unwrap(); // mrs x1, tpidr_el0
        ram.write_plain(4, &0xd53bd062u32).unwrap(); // mrs x2, tpidrro_el0
        ram.write_plain(8, &KERNEL).unwrap();
        ram.write_plain(12, &BRK).unwrap();
        vp.register(0xd518d080).unwrap();
        vp.register(0xd51bd060).unwrap();
        let run = |vp: &mut Vp, user| {
            vp.frame.pc = BASE;
            let Stop::Assist(word) = vp
                .cache
                .run(&mut vp.frame, &vp.mmu, &ram, user, 32)
                .unwrap()
            else {
                panic!("unexpected dispatch")
            };
            word
        };
        assert_eq!(run(&mut vp, false), BRK);
        assert_eq!(vp.frame.x[8], 77);
        vp.state(0);
        vp.frame.x[0] = 56;
        vp.frame.x[8] = 0;
        vp.register(0xd51bd040).unwrap();
        assert!(vp.register(0xd51bd060).is_err());
        assert_eq!(run(&mut vp, true), KERNEL);
        assert_eq!((vp.frame.x[1], vp.frame.x[2], vp.frame.x[8]), (56, 77, 0));
        assert_eq!((vp.frame.pc, vp.frame.remaining), (BASE + 8, 29));
    }

    #[test]
    fn indexed_loads_keep_precise_faults_and_independent_inputs() {
        let ram = GuestMemory::allocate(SIZE);
        let mut vp = Vp::for_test(BASE, 0);
        let words = [0xb8687828u32, 0xb8697829, 0xb86a782a, 0xb86b782b, BRK];
        for (i, w) in words.iter().enumerate() {
            ram.write_plain(i as u64 * 4, w).unwrap();
        }
        let base = BASE + 2 * PAGE;
        vp.cache.fill(vp.mmu.board, base, base, Access::Read);
        for i in [0u64, 1, 7, 42, 1023, 1024] {
            ram.write_plain(2 * PAGE + 4 * i, &(0x80000000 | i as u32))
                .unwrap();
        }
        let run = |vp: &mut Vp, indices: [u64; 4]| {
            vp.frame.pc = BASE;
            vp.frame.x[1] = base;
            vp.frame.x[8..12].copy_from_slice(&indices);
            vp.cache
                .run(&mut vp.frame, &vp.mmu, &ram, false, 16)
                .unwrap()
        };
        assert!(matches!(run(&mut vp, [7, 1, 42, 0]), Stop::Assist(BRK)));
        assert_eq!(
            &vp.frame.x[8..12],
            &[0x80000007, 0x80000001, 0x8000002a, 0x80000000]
        );
        assert!(!vp.cache.guarded);

        for index in [1024, 1u64 << 36] {
            assert!(matches!(
                run(&mut vp, [1023, 0, index, 1]),
                Stop::Assist(0xb86a782a)
            ));
            assert!(vp.cache.guarded);
            assert_eq!(vp.frame.pc, BASE + 8);
            assert_eq!(vp.frame.remaining, 13);
            assert_eq!(&vp.frame.x[8..12], &[0x800003ff, 0x80000000, index, 1]);
        }
        vp.cache
            .fill(vp.mmu.board, base + PAGE, base + PAGE, Access::Read);
        assert!(matches!(
            run(&mut vp, [1023, 0, 1024, 1]),
            Stop::Assist(BRK)
        ));
        assert_eq!(vp.frame.x[10], 0x80000400);
    }

    #[test]
    fn stack_reads_reload_contents_and_guard_the_whole_slice() {
        let ram = GuestMemory::allocate(SIZE);
        let mut vp = Vp::for_test(BASE, 0);
        let stack_addr = BASE + PAGE;
        let load = 0xf94003e0; // LDR X0, [SP]
        let code = [
            load, 0x91000400, // add x0, x0, #1
            0xf90003e0, // str x0, [sp]
            0xf94003e1, // ldr x1, [sp]
            0x91000402, // add x2, x0, #1
            0xf94007e3, // ldr x3, [sp, #8]
            BRK,
        ];
        for (i, w) in code.iter().enumerate() {
            ram.write_plain(4 * i as u64, w).unwrap();
        }
        ram.write_plain(PAGE, &40u64).unwrap();
        ram.write_plain(PAGE + 8, &87u64).unwrap();
        vp.cache
            .fill(vp.mmu.board, stack_addr, stack_addr, Access::Read);
        vp.frame.x[SP] = stack_addr;
        let run = |vp: &mut Vp| {
            vp.cache
                .run(&mut vp.frame, &vp.mmu, &ram, false, 32)
                .unwrap()
        };
        assert!(matches!(run(&mut vp), Stop::Assist(0xf90003e0)));
        assert_eq!((vp.frame.x[0], vp.frame.pc), (41, BASE + 8));
        vp.cache
            .fill(vp.mmu.board, stack_addr, stack_addr, Access::Write);
        vp.frame.pc = BASE;
        assert!(matches!(run(&mut vp), Stop::Assist(BRK)));
        assert_eq!(&vp.frame.x[..4], &[41, 41, 42, 87]);
        vp.frame.pc = BASE;
        vp.frame.x[SP] = stack_addr + PAGE - 8;
        assert!(matches!(run(&mut vp), Stop::Assist(w) if w == load));
        assert_eq!((vp.frame.pc, vp.frame.remaining), (BASE, 31));
        let mut ops: Vec<_> = code[..6]
            .iter()
            .map(|&w| (lower(w, BASE, false).unwrap(), w))
            .collect();
        assert!(StackReads::plan(&ops).is_some());
        // ADD SP, SP, #16, LDR X0, [SP], #8, and LDR Q0, [SP], #16.
        for change in [0x910043ff, 0xf84087e0, 0x3cc107e0] {
            ops[1] = (lower(change, BASE, false).unwrap(), change);
            assert!(StackReads::plan(&ops).is_none());
        }
    }

    #[test]
    fn vector_blocks_keep_all_pins_precise_on_a_late_guard() {
        let ram = GuestMemory::allocate(SIZE);
        let mut vp = Vp::for_test(BASE, 0);
        vp.frame.fp_enabled = true;
        vp.cache.block_limit = Some(DEFAULT_BLOCK);
        vp.frame.vectors[31] = u128::MAX;
        // EOR Vd.16B, Vd.16B, V31.16B. Eleven writes to each pin.
        for i in 0..165u64 {
            let d = (i % 15) as u32;
            ram.write_plain(4 * i, &(0x6e3f1c00u32 | d << 5 | d))
                .unwrap();
        }
        let load = 0xf9400020u32;
        ram.write_plain(4 * 165, &load).unwrap();
        ram.write_plain(4 * 166, &0x6e3f1c00u32).unwrap();
        ram.write_plain(4 * 167, &BRK).unwrap();
        let run = |vp: &mut Vp, fuel| {
            vp.cache
                .run(&mut vp.frame, &vp.mmu, &ram, false, fuel)
                .unwrap()
        };
        assert!(matches!(run(&mut vp, 167), Stop::Dispatch));
        assert_eq!((vp.frame.pc, vp.frame.remaining), (BASE, 167));
        assert!(matches!(run(&mut vp, 200), Stop::Assist(w) if w == load));
        assert_eq!((vp.frame.pc, vp.frame.remaining), (BASE + 660, 34));
        assert_eq!(&vp.frame.vectors[..15], &[u128::MAX; 15]);
    }

    #[test]
    fn grouped_stores_respect_order_and_fall_back_before_crossing_a_page() {
        const FIRST: u32 = 0xf9000401; // str x1, [x0, #8]

        let ram = GuestMemory::allocate(SIZE);
        let mut cache = Cache::default();
        let mmu = Mmu::default();
        let mut f = Frame {
            pc: BASE,
            ..Default::default()
        };
        ram.write_plain(0, &FIRST).unwrap();
        ram.write_plain(4, &0xf9000002u32).unwrap(); // str x2, [x0]
        ram.write_plain(8, &BRK).unwrap();
        f.x[0] = BASE + PAGE;
        f.x[1] = 10;
        f.x[2] = 20;
        let run = |cache: &mut Cache, f: &mut Frame| {
            f.pc = BASE;
            let Stop::Assist(word) = cache.run(f, &mmu, &ram, false, 4).unwrap() else {
                panic!("unexpected dispatch")
            };
            word
        };
        assert_eq!(run(&mut cache, &mut f), FIRST);
        cache.fill(mmu.board, f.x[0], f.x[0], Access::Write);
        assert_eq!(run(&mut cache, &mut f), BRK);
        assert_eq!(ram.read_plain::<u64>(PAGE).unwrap(), 20);
        assert_eq!(ram.read_plain::<u64>(PAGE + 8).unwrap(), 10);
        f.x[0] += PAGE - 8;
        cache.fill(mmu.board, BASE + 2 * PAGE, BASE + 2 * PAGE, Access::Write);
        assert_eq!(run(&mut cache, &mut f), FIRST);
        assert_eq!((f.pc, f.remaining), (BASE, 3));
        assert_eq!(ram.read_plain::<u64>(2 * PAGE).unwrap(), 0);
        assert_eq!(ram.read_plain::<u64>(2 * PAGE - 8).unwrap(), 0);
    }

    #[test]
    fn interleaved_transfers_observe_dependencies_and_base_changes() {
        let ram = GuestMemory::allocate(SIZE);
        let mut cache = Cache::default();
        let mmu = Mmu::default();
        let mut f = Frame {
            pc: BASE,
            ..Default::default()
        };
        for (i, word) in [
            0xf9000001u32, // STR X1, [X0]
            0x91000421,    // ADD X1, X1, #1
            0xf9000401,    // STR X1, [X0, #8]
            0x91400400,    // ADD X0, X0, #4096
            0xf9000001,    // STR X1, [X0]
            BRK,
        ]
        .iter()
        .enumerate()
        {
            ram.write_plain(i as u64 * 4, word).unwrap();
        }
        f.x[0] = BASE + PAGE;
        f.x[1] = 41;
        cache.fill(mmu.board, f.x[0], f.x[0], Access::Write);
        let stop = cache.run(&mut f, &mmu, &ram, false, 8).unwrap();
        assert!(matches!(stop, Stop::Assist(0xf9000001)));
        assert_eq!((f.pc, f.remaining), (BASE + 16, 3));
        assert_eq!(ram.read_plain::<u64>(PAGE).unwrap(), 41);
        assert_eq!(ram.read_plain::<u64>(PAGE + 8).unwrap(), 42);
        assert_eq!(ram.read_plain::<u64>(2 * PAGE).unwrap(), 0);
    }

    #[test]
    fn loop_pins_restore_on_suspend_and_fallthrough() {
        let ram = GuestMemory::allocate(SIZE);
        let mut vp = Vp::for_test(BASE, 0);
        // Keep X12 hot enough to displace a shared pin. Branch back
        // after decrementing X1, running exactly three iterations.
        for i in 0..8 {
            ram.write_plain(i * 4, &0x9100058cu32).unwrap();
        }
        ram.write_plain(32, &0xf1000421u32).unwrap();
        ram.write_plain(36, &0x54fffee1u32).unwrap();
        ram.write_plain(40, &0xd4200000u32).unwrap();
        vp.frame.x[0] = 42;
        vp.frame.x[1] = 3;
        let stop = vp
            .cache
            .run(&mut vp.frame, &vp.mmu, &ram, false, 25)
            .unwrap();
        assert!(matches!(stop, Stop::Dispatch));
        assert_eq!(
            (vp.frame.pc, vp.frame.remaining, vp.frame.x[12]),
            (BASE, 5, 16)
        );
        let stop = vp
            .cache
            .run(&mut vp.frame, &vp.mmu, &ram, false, 16)
            .unwrap();
        assert!(matches!(stop, Stop::Dispatch | Stop::Assist(0xd4200000)));
        assert_eq!(vp.frame.pc, BASE + 40);
        assert_eq!((vp.frame.x[0], vp.frame.x[1], vp.frame.x[12]), (42, 0, 24));
    }

    #[test]
    fn linked_loop_yields_without_losing_its_pc() {
        let ram = GuestMemory::allocate(SIZE);
        ram.write_plain(0, &0x14000000u32).unwrap(); // b .
        let mut f = Frame {
            pc: BASE,
            ..Default::default()
        };
        let mut cache = Cache::default();
        assert!(matches!(
            cache.run(&mut f, &Mmu::default(), &ram, false, 17).unwrap(),
            Stop::Dispatch
        ));
        assert_eq!((f.pc, f.remaining), (BASE, 0));
    }

    #[test]
    fn extended_scalar_operations_match_the_interpreter() {
        let ram = GuestMemory::allocate(SIZE);
        let mut vp = Vp::for_test(BASE, 0);
        let mut reference = Vp::for_test(BASE, 0);
        let mut pc = 0;
        for word in [
            0x5ac0010fu32,
            0xdac00108,
            0x5ac003ff,
            0xdac003e1,
            0xdac00dce,
            0xdac00d08,
            0xdac00fe8,
            0xdac00d1f,
            0x5ac00508,
            0xdac00508,
            0x5ac00908,
            0xdac00908,
            0x5ac0110fu32,
            0xdac01108,
            0x5ac013ff,
            0x9baf7cf4,
            0x9b218042,
            0x9ba10000,
            0x9b21fc1f,
        ] {
            if word & 0x7ffffc00 == 0x5ac01000 && !is_x86_feature_detected!("lzcnt") {
                assert!(lower(word, BASE, false).is_none());
                continue;
            }
            ram.write_plain(pc, &word).unwrap();
            ram.write_plain(pc + 4, &BRK).unwrap();
            for input in [0, 1, 1u64 << 31, 1u64 << 40, 0x0123456789abcdef, u64::MAX] {
                vp.frame.x = std::array::from_fn(|i| input.wrapping_add(i as u64));
                vp.frame.x[8] = input;
                vp.frame.x[0] = input;
                vp.frame.nzcv = [1, 0, 1, 1];
                vp.frame.pc = BASE + pc;
                reference.frame.x = vp.frame.x;
                reference.scalar(word).unwrap();
                let stop = vp
                    .cache
                    .run(&mut vp.frame, &vp.mmu, &ram, false, 8)
                    .unwrap();
                assert!(matches!(stop, Stop::Assist(BRK)), "{word:x}");
                assert_eq!(vp.frame.x, reference.frame.x, "{word:x}");
                assert_eq!(vp.frame.nzcv, [1, 0, 1, 1]);
            }
            pc += 8;
        }
    }

    #[test]
    fn accumulator_runs_spill_before_fault_and_keep_aliased_inputs() {
        let ram = GuestMemory::allocate(SIZE);
        let mut vp = Vp::for_test(BASE, 0);
        let mut reference = Vp::for_test(BASE, 0);
        let mut code = vec![
            0x4e040ce6u32, // dup v6.4s, w7
            0x6e261c46,    // eor v6.16b, v2.16b, v6.16b
            0x1e2600c8,    // fmov w8, s6
            0x6f6d04d0,    // ushr v16.2d, v6.2d, #19
            0x4f4354d1,    // shl v17.2d, v6.2d, #3
            0x6e311e12,    // eor v18.16b, v16.16b, v17.16b
            0x6e104253,    // ext v19.16b, v18.16b, v16.16b, #8
            0x4ef38654,    // add v20.2d, v18.2d, v19.2d
            0x6ef48654,    // sub v20.2d, v18.2d, v20.2d
            0x6e221c00,
            0x91000400, // add x0, x0, #1 between dependent vector operations
            0x6f560400, // ushr v0.2d, v0.2d, #42
            0x93c03801, // ror x1, x0, #14
            0x4f6a5400, // shl v0.2d, v0.2d, #42
            0x4ea01c21,
            0x4e218400,
            0x6e208421,
            0x4e211c42,
            0x4ea01c63,
            0x6e201c84,
            0x6e201ca5,
            0x6e201ca5,
        ];
        if is_x86_feature_detected!("aes") {
            code.extend([
                0x4e284820, 0x4e286800, 0x4e284801, 0x4e286821, 0x4e285800, 0x4e287800,
            ]);
        }
        let load = 0x3dc00043u32;
        for (i, word) in code.iter().chain([&load, &BRK]).enumerate() {
            ram.write_plain(i as u64 * 4, word).unwrap();
        }
        vp.frame.vectors = std::array::from_fn(|i| u128::MAX / 37 * (i + 1) as u128);
        reference.frame.vectors = vp.frame.vectors;
        vp.frame.x[7] = 0xff00ff00_76543210;
        reference.frame.x[7] = vp.frame.x[7];
        vp.frame.fp_enabled = true;
        for &word in &code {
            if super::super::uses_fp(word) {
                reference.simd(word).unwrap();
            }
        }
        let stop = vp
            .cache
            .run(&mut vp.frame, &vp.mmu, &ram, false, 48)
            .unwrap();
        assert!(matches!(stop, Stop::Assist(word) if word == load));
        assert_eq!(vp.frame.x[8], reference.frame.x[8]);
        assert_eq!(vp.frame.vectors, reference.frame.vectors);
        assert_eq!((vp.frame.x[0], vp.frame.x[1]), (1, 1u64.rotate_right(14)));
        assert_eq!(vp.frame.pc, BASE + code.len() as u64 * 4);
        assert_eq!(vp.frame.remaining, 47 - code.len() as u64);
    }

    #[test]
    fn granule_fills_respect_code_and_permissions() {
        let ram = GuestMemory::allocate(SIZE);
        let mut vp = Vp::for_test(BASE, 0);
        ram.write_plain(0, &BRK).unwrap();
        vp.cache
            .run(&mut vp.frame, &vp.mmu, &ram, false, 4)
            .unwrap();
        vp.mmu.sctlr = 1;
        vp.mmu.tcr = 2 << 14;
        vp.cache
            .fill_data(&vp.mmu, PAGE + 1, BASE + PAGE + 1, Access::Write);
        assert_eq!(vp.cache.tables.data.store[0][0].tag, EMPTY.tag);
        for i in 0..4 {
            assert_eq!(vp.cache.tables.data.load[0][i].tag, i as u64 * PAGE);
            if i > 0 {
                assert_eq!(vp.cache.tables.data.store[0][i].tag, i as u64 * PAGE);
            }
        }
        vp.cache.clear_data();
        vp.mmu.tcr = 0;
        vp.cache.fill_data(&vp.mmu, PAGE, BASE + PAGE, Access::Read);
        assert_eq!(vp.cache.tables.data.load[0][0].tag, EMPTY.tag);
        assert_eq!(vp.cache.tables.data.load[0][2].tag, EMPTY.tag);
        assert_eq!(vp.cache.tables.data.store[0][1].tag, EMPTY.tag);
    }

    #[test]
    fn loop_side_exits_restore_pins_and_refund_the_suffix() {
        let ram = GuestMemory::allocate(SIZE);
        let mut cache = Cache::default();
        let mmu = Mmu::default();
        let mut frame = Frame {
            pc: BASE,
            ..Default::default()
        };
        let add = 0x9100058cu32; // ADD X12, X12, #1
        for (i, word) in [
            add, add, add, add, 0xb4000103, // CBZ X3, +32
            add, add, add, add, 0xf940002d, // LDR X13, [X1]
            0xf1000442, // SUBS X2, X2, #1
            0x54fffea1, // B.NE -44
            BRK,
        ]
        .iter()
        .enumerate()
        {
            ram.write_plain(i as u64 * 4, word).unwrap();
        }
        frame.x[1] = BASE + PAGE;
        frame.x[2] = 2;
        frame.x[31] = 123;
        cache.run(&mut frame, &mmu, &ram, false, 32).unwrap();
        assert_eq!((frame.pc, frame.remaining, frame.x[12]), (BASE + 48, 27, 4));
        frame.pc = BASE;
        frame.x[3] = 1;
        let stop = cache.run(&mut frame, &mmu, &ram, false, 32).unwrap();
        assert!(matches!(stop, Stop::Assist(0xf940002d)));
        assert_eq!(
            (frame.pc, frame.remaining, frame.x[12]),
            (BASE + 36, 22, 12)
        );
        frame.pc = BASE;
        cache.fill(mmu.board, frame.x[1], frame.x[1], Access::Read);
        cache.run(&mut frame, &mmu, &ram, false, 23).unwrap();
        assert_eq!(
            (frame.pc, frame.remaining, frame.x[12], frame.x[2]),
            (BASE, 11, 20, 1)
        );
        cache.run(&mut frame, &mmu, &ram, false, 12).unwrap();
        assert_eq!(
            (frame.pc, frame.remaining, frame.x[12], frame.x[31]),
            (BASE + 48, 0, 28, 123)
        );
    }

    #[test]
    fn long_blocks_honor_fuel_and_page_edges() {
        let ram = GuestMemory::allocate(SIZE);
        for i in 0..PAGE / 4 {
            ram.write_plain(i * 4, &0x91000400u32).unwrap();
        }
        for limit in [48, 96, 128] {
            let mut vp = Vp::for_test(BASE, 0);
            vp.cache.block_limit = Some(limit);
            for (pc, expected) in [(BASE, limit), (BASE + PAGE - 12, 3)] {
                vp.frame.pc = pc;
                vp.frame.x[0] = 0;
                for fuel in [expected - 1, expected] {
                    let stop = vp
                        .cache
                        .run(&mut vp.frame, &vp.mmu, &ram, false, fuel)
                        .unwrap();
                    assert!(matches!(stop, Stop::Dispatch));
                    let done = if fuel == expected { expected } else { 0 };
                    assert_eq!(
                        (vp.frame.x[0], vp.frame.pc, vp.frame.remaining),
                        (done, pc + 4 * done, fuel - done)
                    );
                }
            }
        }
    }

    // Measure cache use with a rotating set of contexts and stack frames.
    // This excludes HVC and key setup time. Each pass checks the guest PC.
    #[test]
    #[ignore = "host timing benchmark"]
    fn restore_cache_benchmark() {
        let ram = GuestMemory::allocate(SIZE);
        let mut vp = Vp::for_test(BASE, 0);
        vp.mmu.sctlr = 1 << 30;
        for (i, word) in [0xd503237f, 0xd65f0fff, BRK].iter().enumerate() {
            ram.write_plain(i as u64 * 4, word).unwrap();
        }
        for page in 1..=64 {
            ram.write_plain(page * PAGE, &BRK).unwrap();
        }
        for pass in ["cold", "warm"] {
            let mut assists = 0;
            let start = Instant::now();
            for i in 0..250_000u64 {
                vp.frame.pc = BASE;
                vp.frame.x[30] = BASE + 8;
                vp.frame.x[31] = 0x10000 + ((i % 1024) << 4);
                if i % 16 == 0 {
                    vp.cache.select_b_context((i / 16) % 4);
                }
                loop {
                    let stop = vp
                        .cache
                        .run(&mut vp.frame, &vp.mmu, &ram, false, 128)
                        .unwrap();
                    match stop {
                        Stop::Assist(BRK) => break,
                        Stop::Assist(word) => {
                            assists += 1;
                            if !vp.pauth(word).unwrap() {
                                vp.frame.pc += 4;
                            }
                        }
                        Stop::Dispatch => {}
                        _ => panic!("benchmark fault"),
                    }
                }
                assert_eq!(vp.frame.pc, BASE + 8);
            }
            eprintln!(
                "{pass} 250k PAC pairs: {:?}, {assists} assists",
                start.elapsed()
            );
        }
        for pass in ["cold", "warm"] {
            let start = Instant::now();
            for _ in 0..10_000 {
                vp.cache.flush();
                for page in 1..=64 {
                    vp.frame.pc = BASE + page * PAGE;
                    let stop = vp
                        .cache
                        .run(&mut vp.frame, &vp.mmu, &ram, false, 128)
                        .unwrap();
                    assert!(matches!(stop, Stop::Assist(BRK)));
                }
            }
            eprintln!("{pass} 10k flushes x 64 blocks: {:?}", start.elapsed());
        }
    }

    // Run explicitly in a release build, under the same load for each
    // MAGO_ARM64_BLOCK setting. This tests the system JIT, not ASR throughput.
    #[test]
    #[ignore = "host timing benchmark"]
    fn restore_loop_benchmark() {
        let ram = GuestMemory::allocate(SIZE);
        let run = |name: &str, pattern: &[u32]| {
            let mut vp = Vp::for_test(BASE, 0);
            vp.frame.fp_enabled = true;
            vp.frame.x[8] = 0x1234;

            let length = 384u64;
            for i in 0..length {
                ram.write_plain(i * 4, &pattern[i as usize % pattern.len()])
                    .unwrap();
            }

            ram.write_plain(
                length * 4,
                &(0x14000000u32 | (0u32.wrapping_sub(length as u32) & 0x03ffffff)),
            )
            .unwrap();

            for (target, report) in [(100_000, false), (30_000_000, true)] {
                let mut count = 0u64;
                let mut calls = 0;
                let start = Instant::now();
                while count < target {
                    let stop = vp
                        .cache
                        .run(&mut vp.frame, &vp.mmu, &ram, false, 4096)
                        .unwrap();
                    count += 4096 - vp.frame.remaining;
                    calls += 1;
                    match stop {
                        Stop::Dispatch => {}
                        Stop::Assist(word) => {
                            vp.scalar(word).unwrap();
                            vp.frame.pc += 4;
                        }
                        _ => panic!("benchmark fault"),
                    }
                }

                if report {
                    eprintln!(
                        "{name}: {:.1} MIPS, {calls} dispatches, {} blocks",
                        count as f64 / start.elapsed().as_secs_f64() / 1e6,
                        vp.cache.compiled
                    );
                }
            }
        };

        run(
            "integer",
            &[
                0x91000421, 0xca010042, 0x91000463, 0xca030084, 0x5ac0110f, 0x9baf7cf4,
            ],
        );
        run("neon", &[0x6e301c00, 0x6e311c21, 0x4ea28442, 0x4e238463]);
        if is_x86_feature_detected!("aes") {
            run(
                "rounds",
                &[
                    0x4e284a00, 0x4e286800, 0x4e284a21, 0x4e286821, 0x4e284a42, 0x4e286842,
                    0x4e284a63, 0x4e286863,
                ],
            );
        }
    }
}
