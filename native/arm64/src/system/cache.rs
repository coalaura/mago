//! Single-VP block cache. Generated code is immutable after publication.
//! Only private, tagged slots can link blocks. The dispatcher owns every
//! executable mapping and unlinks it before eviction.
mod atomic;
mod neon;
mod pointer;

use super::{Access, Board, Fault, Mmu, PAGE};
use crate::decode::{Instruction, Memory, Op, Operand, Test, decode, zero};
use crate::emit::Allocation;
use crate::jit::{Frame, branch, executable};
use anyhow::{Result, ensure};
use guestmem::GuestMemory;
use iced_x86::code_asm::*;
use memmap2::Mmap;
use std::collections::HashMap;
use std::mem::offset_of;
use std::time::{Duration, Instant};

const LINES: usize = 256;
const DEFAULT_BLOCK: u64 = 96;
const LINKS: usize = 16384;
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
const FP_ENABLED: i32 = offset_of!(Frame, fp_enabled) as i32;
const ZVA_ENABLED: i32 = offset_of!(Frame, zva_enabled) as i32;
const USER: i32 = offset_of!(Frame, user) as i32;
const TPIDR_EL1: i32 = offset_of!(Frame, tpidr_el1) as i32;
const TPIDR_EL0: i32 = offset_of!(Frame, tpidr_el0) as i32;
const TPIDRRO_EL0: i32 = offset_of!(Frame, tpidrro_el0) as i32;
const RAM_BASE: i32 = offset_of!(Frame, ram_base) as i32;
const EXCLUSIVE_PA: i32 = offset_of!(Frame, exclusive_pa) as i32;
const EXCLUSIVE_SIZE: i32 = offset_of!(Frame, exclusive_size) as i32;
const SLOW: u32 = 1;
const MISS: u32 = 2;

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

fn block_index(pc: u64) -> usize {
    ((pc >> 2) ^ (pc >> 16)) as usize % LINKS
}

#[repr(C)]
struct Tables {
    // Each primary bank is followed immediately by its second way.
    load: [[Slot; LINES]; 2],
    store: [[Slot; LINES]; 2],
    fetch: [Slot; LINES],
    spill: [Slot; SPILL],
    pointers: pointer::Results,
    extensions: [[u64; 2]; 2],
    links: [Slot; LINKS],
    returns: [Slot; RETURNS],
    // Successful landings by BTYPE. These hold guest PCs only, never host targets.
    landings: [[u64; LANDINGS]; 2],
    resolved: Box<[CachedBlock]>,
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
    fn publish(&mut self, pc: u64, bytes: &[u8], tables: &mut Tables) -> Result<*const u8> {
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
            self.blocks.insert(tag, (first, offsets[index]));
        }

        self.mappings.truncate(first);
        self.mappings.push(map);
        self.blocks.insert(pc, (first, offset));
        Ok(base.wrapping_add(offset))
    }
}

impl Tables {
    fn edges(&mut self, index: usize) -> [&mut Slot; 3] {
        [
            &mut self.links[index % LINKS],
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
        let cached = &mut self.resolved[block_index(pc)].slot;
        if cached.tag == pc && cached.value == old as u64 {
            cached.value = new as u64;
        }
        for slot in self.edges(pc as usize / 4) {
            if slot.tag == pc && slot.value == old as u64 {
                slot.value = new as u64;
            }
        }
    }

    // Cache translations only. Code lifetimes still follow physical pages.
    fn fetch(&mut self, mmu: &Mmu, ram: &GuestMemory, pc: u64, user: bool) -> Result<u64, Fault> {
        let slot = &mut self.fetch[(pc / PAGE) as usize % LINES];
        let tag = pc & !(PAGE - 1);
        if slot.tag == tag {
            return Ok(slot.value | (pc & (PAGE - 1)));
        }

        let pa = mmu.walk(ram, pc, user, Access::Fetch)?;
        *slot = Slot {
            tag,
            value: pa & !(PAGE - 1),
        };
        Ok(pa)
    }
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
    trampoline: Option<Mmap>,
    touched: Vec<usize>,
}

impl Default for Tables {
    fn default() -> Self {
        Self {
            load: [[EMPTY; LINES]; 2],
            store: [[EMPTY; LINES]; 2],
            fetch: [EMPTY; LINES],
            spill: [EMPTY; SPILL],
            pointers: pointer::Results::default(),
            extensions: pointer::extensions(0),
            links: [EMPTY; LINKS],
            returns: [EMPTY; RETURNS],
            landings: [[u64::MAX; LANDINGS]; 2],
            resolved: vec![UNRESOLVED; LINKS].into_boxed_slice(),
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
    CountZeros,
    LongMultiply,
    ZeroLine,
    ConditionalCompare,
    Fence,
    Strip,
}

impl Cache {
    pub fn block_limit(&self) -> u64 {
        self.block_limit.unwrap_or(DEFAULT_BLOCK)
    }

    pub fn occupancy(&self) -> (usize, usize) {
        let mappings = self.pages.values().map(|page| page.mappings.len()).sum();
        (self.resident, mappings)
    }

    // Switching TTBRs, ASIDs, exception levels or invalidating translations
    // drops all virtual shortcuts. Compiled code is keyed by both virtual
    // PC (ADR/branches) and physical page, rechecked before relinking.
    pub fn flush(&mut self) {
        self.flushes += 1;
        self.clear_data();
        self.tables.fetch.fill(EMPTY);
        self.tables.landings.fill([u64::MAX; LANDINGS]);

        // Short kernel entries often touch very few slots. Avoid writing
        // every link on privilege changes. Dense tables clear in bulk.
        if self.touched.len() == SPARSE_LIMIT {
            self.tables.links.fill(EMPTY);
            self.tables.spill.fill(EMPTY);
            self.tables.returns.fill(EMPTY);
        } else {
            for &index in &self.touched {
                self.tables.unlink(index);
            }
        }
        self.touched.clear();
    }

    fn link(&mut self, slot: Slot) {
        let index = slot.tag as usize / 4 % LINKS;
        let old = self.tables.links[index];

        // A collided slot is already tracked. Page invalidation can add
        // duplicates, but the list is bounded and clearing twice is safe.
        if old.tag == EMPTY.tag {
            if self.touched.len() < SPARSE_LIMIT {
                self.touched.push(index);
            }
        } else if old.tag != slot.tag {
            self.tables.spill[index % SPILL] = old;
        }

        self.tables.links[index] = slot;
        self.tables.returns[index % RETURNS] = slot;
    }

    pub fn remember_landing(&mut self, pc: u64, kind: u64) {
        if matches!(kind, 1 | 2) && pc & 3 == 0 {
            self.tables.landings[kind as usize - 1][pc as usize / 4 % LANDINGS] = pc;
        }
    }

    pub fn clear_data(&mut self) {
        self.tables.load.fill([EMPTY; LINES]);
        self.clear_stores();
    }

    pub fn clear_stores(&mut self) {
        self.tables.store.fill([EMPTY; LINES]);
    }

    pub fn written(&mut self, pa: u64) -> bool {
        let page = pa / PAGE;
        let Some(code) = self.pages.remove(&page) else {
            return false;
        };
        self.tables.landings.fill([u64::MAX; LANDINGS]);
        // Every shortcut to an executable mapping is indexed by its VA.
        // Unlink all aliases before the mappings drop. Keep unrelated links
        // and data translations warm across self-modifying code and DMA.
        for &pc in code.blocks.keys() {
            self.tables.resolved[block_index(pc)].slot = EMPTY;
            self.tables.unlink(pc as usize / 4);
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

        self.flush();
        self.tables.resolved.fill(UNRESOLVED);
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
        let upper = va >> 55 & 1;
        let granule = mmu.tcr >> (14 + upper * 16) & 3;
        if mmu.sctlr & 1 != 0 && matches!((upper, granule), (0, 2) | (1, 1)) {
            let mask = !(4 * PAGE - 1);
            for offset in [0, PAGE, 2 * PAGE, 3 * PAGE] {
                self.fill(
                    mmu.board,
                    (va & mask) + offset,
                    (pa & mask) + offset,
                    access,
                );
            }
        } else {
            self.fill(mmu.board, va, pa, access);
        }
    }

    pub fn fill(&mut self, board: Board, va: u64, pa: u64, access: Access) {
        let Some(offset) = board.ram(pa, 1) else {
            return;
        };
        let table = match access {
            Access::Read => &mut self.tables.load,
            Access::Write if !self.pages.contains_key(&(pa / PAGE)) => &mut self.tables.store,
            _ => return,
        };
        self.refills[usize::from(access == Access::Write)] += 1;
        let index = (va / PAGE) as usize % LINES;
        let tag = va & !(PAGE - 1);
        if table[0][index].tag != tag {
            table[1][index] = table[0][index];
        }
        table[0][index] = Slot {
            tag,
            value: offset.wrapping_sub(va),
        };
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
        let index = pc as usize / 4;
        let slot = self.tables.links[index % LINKS];
        if slot.tag == pc {
            return self.enter(frame, ram, mmu.board, fuel, slot.value as *const u8);
        }

        let alternate = self.tables.spill[index % SPILL];
        if alternate.tag == pc {
            return self.enter(frame, ram, mmu.board, fuel, alternate.value as *const u8);
        }

        self.link_misses += 1;
        self.collisions += u64::from(slot.tag != EMPTY.tag);
        let pa = match self.tables.fetch(mmu, ram, pc, user) {
            Ok(pa) => pa,
            Err(fault) => return Ok(Stop::Fault(fault)),
        };

        let Some(offset) = mmu.board.offset(pa, 4, Access::Fetch) else {
            return Ok(Stop::Fault(Fault::external(pc, Access::Fetch)));
        };
        let page = pa / PAGE;
        let index = block_index(pc);
        let cached = self.tables.resolved[index];
        if cached.slot.tag == pc && cached.page == page {
            // Preserve page recency without hashing both maps on every
            // relink. Only newly compiled code advances the eviction clock.
            if cached.last_used != self.compiled {
                let code = self.pages.get_mut(&page).expect("live resolved page");
                code.last_used = self.compiled;
                self.tables.resolved[index].last_used = self.compiled;
            }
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
            self.tables.store.fill([EMPTY; LINES]);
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
            let code = code_page.publish(pc, &bytes, &mut self.tables)?;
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
        let reason = unsafe {
            let enter: Trampoline = std::mem::transmute(entry.as_ptr());
            enter(frame, base, fuel, self.tables.as_ref(), code)
        };
        Ok(if reason == SLOW {
            Stop::Assist(frame.instruction)
        } else {
            Stop::Dispatch
        })
    }
}

fn configured_block_limit() -> u64 {
    match std::env::var("MAGO_ARM64_BLOCK").as_deref() {
        Ok("48") => 48,
        Ok("128") => 128,
        _ => DEFAULT_BLOCK,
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
    a.call(rax)?;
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
        offset_of!(Tables, load)
    } else {
        offset_of!(Tables, store)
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
    a.and(r10d, ((LINES - 1) * 16) as u32)?;
    let mut hit = a.create_label();
    a.cmp(qword_ptr(r9 + r10 + base), r11)?;
    a.je(hit)?;
    a.add(r10d, (LINES * 16) as u32)?;
    a.cmp(qword_ptr(r9 + r10 + base), r11)?;
    a.jne(slow)?;
    a.set_label(&mut hit)?;
    a.add(rax, qword_ptr(r9 + r10 + base + 8))?;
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
        let index = pc as usize / 4;
        let primary = links + (index % LINKS * size_of::<Slot>()) as i32;
        let alternate = spill + (index % SPILL * size_of::<Slot>()) as i32;
        a.mov(rax, pc)?;
        jump_if_linked(a, qword_ptr(r9 + primary), check_spill)?;
        a.set_label(&mut check_spill)?;
        return jump_if_linked(a, qword_ptr(r9 + alternate), miss);
    }

    a.test(eax, 3u32)?;
    a.jnz(miss)?;
    if ret {
        let returns = offset_of!(Tables, returns) as i32;
        let mut check_links = a.create_label();
        a.mov(r10d, eax)?;
        a.and(r10d, ((RETURNS - 1) * 4) as u32)?;
        jump_if_linked(a, qword_ptr(r9 + r10 * 4 + returns), check_links)?;
        a.set_label(&mut check_links)?;
    }

    a.mov(r10d, eax)?;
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
fn check_landing(a: &mut CodeAssembler, link: bool, slow: CodeLabel) -> Result<()> {
    let bank = offset_of!(Tables, landings) + usize::from(link) * size_of::<[u64; LANDINGS]>();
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

    if raw & 0x7ffffc00 == 0x5ac01000 && is_x86_feature_detected!("lzcnt") {
        return Some(Lowered::CountZeros);
    }
    if raw & 0xff600000 == 0x9b200000 {
        return Some(Lowered::LongMultiply);
    }
    // Same sequentially consistent host fence as the assist. Changes to
    // translation, permissions and code bytes still terminate execution.
    if super::is_barrier(raw) {
        return Some(Lowered::Fence);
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
    if let Some(vector) = neon::decode(raw) {
        return Some(Lowered::Vector(vector));
    }

    let inst = decode(raw, pc).ok()?;
    match inst.op {
        Op::Hypercall | Op::Break => None,
        _ => Some(Lowered::Scalar(inst)),
    }
}

// Group adjacent fixed-offset transfers of the same kind. A single TLB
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

    for &op in code.iter().take(8).skip(1) {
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
        length += 1;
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
        let item = Transfer::decode(op).unwrap();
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

fn compile(ram: &GuestMemory, start: u64, offset: u64, bti: bool, limit: u64) -> Result<Vec<u8>> {
    let limit = ((PAGE - offset % PAGE) / 4).min(limit);
    let mut code = Vec::with_capacity(limit as usize);
    let mut slow_paths = 0;
    let mut first_vector = None;
    let mut assist = None;
    let mut terminated = false;

    for i in 0..limit {
        let pc = start.wrapping_add(i * 4);
        let raw = ram.read_plain::<u32>(offset + i * 4)?;
        let Some(op) = lower(raw, pc, bti) else {
            assist = Some(raw);
            break;
        };

        match &op {
            Lowered::Scalar(inst) => match inst.op {
                Op::Memory(_) => slow_paths += 1,
                Op::Branch { .. } | Op::Indirect { .. } => terminated = true,
                _ => {}
            },
            Lowered::Pointer(pointer) => {
                slow_paths += 1;
                terminated = pointer.branch.is_some();
            }
            Lowered::Vector(vector) => {
                if first_vector.is_none() || vector.is_memory() {
                    slow_paths += 1;
                }
                first_vector.get_or_insert(code.len());
            }
            Lowered::Atomic(_) | Lowered::ZeroLine | Lowered::ThreadId(TPIDR_EL1) => {
                slow_paths += 1
            }
            Lowered::CountZeros
            | Lowered::LongMultiply
            | Lowered::ThreadId(_)
            | Lowered::ConditionalCompare
            | Lowered::Fence
            | Lowered::Strip => {}
        }

        code.push((op, raw));
        if terminated {
            break;
        }
    }

    // Linked blocks share a register layout, regardless of compilation order.
    let regs = Allocation::system();
    let mut a = CodeAssembler::new(64)?;
    let mut miss = a.create_label();
    let mut suspend = a.create_label();
    let mut slow = Vec::with_capacity(slow_paths);

    // Charge the block up front. Assists refund the unexecuted suffix.
    let cost = code.len() as i32 + i32::from(assist.is_some());
    a.sub(r8, cost)?;
    a.js(suspend)?;

    let mut flags = None;
    let next = start.wrapping_add(code.len() as u64 * 4);
    let mut ops = code.iter().copied().enumerate();
    while let Some((i, (op, raw))) = ops.next() {
        let pc = start.wrapping_add(4 * i as u64);
        let mut slow_path = |a: &mut CodeAssembler| {
            let fault = a.create_label();
            slow.push((fault, pc, raw, cost - i as i32 - 1));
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
                            check_landing(&mut a, link, fault)?;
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
            Lowered::Fence => {
                a.mfence()?;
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
                    neon::accumulate(&mut a, &code[i..])?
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
                regs.address(&mut a, inst, mem)?;
                lookup(&mut a, mem.bytes(), mem.load, fault)?;
                regs.transfer(&mut a, inst, mem)?;
            }
            Op::Branch { test, target, link } => {
                if link {
                    a.mov(r10, pc.wrapping_add(4))?;
                    regs.write(&mut a, 30, r10)?;
                }
                if !matches!(test, Test::Always) {
                    let mut taken = a.create_label();
                    branch(&mut a, &regs, inst, test, previous, taken)?;
                    chain(&mut a, Some(pc.wrapping_add(4)), false, miss)?;
                    a.set_label(&mut taken)?;
                }
                chain(&mut a, Some(target), false, miss)?;
            }
            Op::Indirect { link } => {
                regs.read(&mut a, rax, inst.rn)?;
                if bti && raw & 0xffdffc1f == 0xd61f0000 {
                    let fault = slow_path(&mut a);
                    check_landing(&mut a, link, fault)?;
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

    if let Some(raw) = assist {
        a.mov(dword_ptr(rcx + INSTRUCTION), raw)?;
        a.mov(rax, next)?;
        exit(&mut a, SLOW)?;
    } else if !terminated {
        chain(&mut a, Some(next), false, miss)?;
    }

    for (mut label, pc, raw, refund) in slow {
        a.set_label(&mut label)?;
        a.mov(dword_ptr(rcx + INSTRUCTION), raw)?;
        a.add(r8, refund)?;
        a.mov(rax, pc)?;
        exit(&mut a, SLOW)?;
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
    fn aliases_are_revoked_when_a_page_becomes_code() {
        let ram = GuestMemory::allocate(SIZE);
        let mut cache = Cache::default();
        let mmu = Mmu::default();
        let mut f = Frame {
            pc: BASE,
            ..Default::default()
        };
        cache.fill(Board::default(), 0, BASE, Access::Write);
        assert_eq!(cache.tables.store[0][0].tag, 0);
        ram.write_plain(0, &0xd2800020u32).unwrap(); // mov x0,#1
        ram.write_plain(4, &BRK).unwrap();
        assert!(matches!(
            cache.run(&mut f, &mmu, &ram, false, 8).unwrap(),
            Stop::Assist(BRK)
        ));
        assert_eq!(f.x[0], 1);
        assert_eq!(cache.tables.store[0][0].tag, EMPTY.tag);
        cache.fill(Board::default(), 0, BASE, Access::Write);
        assert_eq!(cache.tables.store[0][0].tag, EMPTY.tag);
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
                for index in [i, i + LINKS] {
                    cache.link(Slot {
                        tag: index as u64 * 4,
                        value: 1,
                    });
                }
            }
            assert_eq!(cache.touched.len(), count.min(SPARSE_LIMIT));
            cache.flush();
            assert!(cache.touched.is_empty());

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
    fn packed_code_relocates_live_edges_and_unlinks_before_drop() {
        let ram = GuestMemory::allocate(SIZE);
        let mut cache = Cache::default();
        let mmu = Mmu::default();
        let mut frame = Frame::default();
        let collision = LINKS as u64 * 4;
        ram.write_plain(collision, &BRK).unwrap();

        for index in 0..PACK * 2 {
            let offset = index as u64 * 8;
            let mov = 0xd2800000u32 | ((index as u32 + 1) << 5);
            ram.write_plain(offset, &mov).unwrap();
            ram.write_plain(offset + 4, &BRK).unwrap();
            frame.pc = BASE + offset;
            cache.run(&mut frame, &mmu, &ram, false, 8).unwrap();

            if index == 0 {
                frame.pc = BASE + collision;
                cache.run(&mut frame, &mmu, &ram, false, 8).unwrap();
            }
        }

        assert_eq!(cache.occupancy(), (PACK * 2 + 1, 3));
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
        vp.branch_type(CALL, &ram).unwrap();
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
            for input in [0, 1, 1u64 << 31, 1u64 << 40, u64::MAX] {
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
            0x6e221c00u32,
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
        vp.frame.fp_enabled = true;
        for &word in &code {
            reference.simd(word).unwrap();
        }
        let stop = vp
            .cache
            .run(&mut vp.frame, &vp.mmu, &ram, false, 48)
            .unwrap();
        assert!(matches!(stop, Stop::Assist(word) if word == load));
        assert_eq!(vp.frame.vectors, reference.frame.vectors);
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
        for access in [Access::Read, Access::Write] {
            vp.cache
                .fill_data(&vp.mmu, PAGE + 1, BASE + PAGE + 1, access);
        }
        assert_eq!(vp.cache.tables.store[0][0].tag, EMPTY.tag);
        for i in 0..4 {
            assert_eq!(vp.cache.tables.load[0][i].tag, i as u64 * PAGE);
            if i > 0 {
                assert_eq!(vp.cache.tables.store[0][i].tag, i as u64 * PAGE);
            }
        }
        vp.cache.clear_data();
        vp.mmu.tcr = 0;
        vp.cache.fill_data(&vp.mmu, PAGE, BASE + PAGE, Access::Read);
        assert_eq!(vp.cache.tables.load[0][0].tag, EMPTY.tag);
        assert_eq!(vp.cache.tables.load[0][2].tag, EMPTY.tag);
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
            &[0x91000421, 0xca010042, 0x91000463, 0xca030084, 0x5ac0110f, 0x9baf7cf4],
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
