//! Single-VP block cache. Generated code is immutable after publication.
//! Only private, tagged slots can link blocks. The dispatcher owns every
//! executable mapping and unlinks it before eviction.
mod neon;

use super::{Access, Board, Fault, Mmu, PAGE};
use crate::decode::{Instruction, Op, Test, decode};
use crate::emit::Allocation;
use crate::jit::{Frame, branch, executable};
use anyhow::{Result, ensure};
use guestmem::GuestMemory;
use iced_x86::code_asm::*;
use memmap2::Mmap;
use std::collections::{HashMap, hash_map::Entry};
use std::mem::offset_of;
use std::time::{Duration, Instant};

const LINES: usize = 256;
const LINKS: usize = 16384;
const RETURNS: usize = 512;
const LIMIT: usize = 65536;
const SPARSE_LIMIT: usize = 1024;
const _: () = assert!(LINKS.is_multiple_of(RETURNS));
const PC: i32 = offset_of!(Frame, pc) as i32;
const INSTRUCTION: i32 = offset_of!(Frame, instruction) as i32;
const LEFT: i32 = offset_of!(Frame, remaining) as i32;
const FP_ENABLED: i32 = offset_of!(Frame, fp_enabled) as i32;
const SLOW: u32 = 1;
const MISS: u32 = 2;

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

#[repr(C)]
struct Tables {
    load: [Slot; LINES],
    store: [Slot; LINES],
    links: [Slot; LINKS],
    returns: [Slot; RETURNS],
}

// Every block stops at the physical page boundary. Aliases share a
// lifetime but need distinct code because branches and ADR depend on PC.
#[derive(Default)]
struct CodePage {
    blocks: HashMap<u64, Mmap>,
    last_used: u64,
}

#[derive(Default)]
pub struct Cache {
    pages: HashMap<u64, CodePage>,
    resident: usize,
    pub compiled: u64,
    pub translation: Duration,
    pub evicted: usize,
    tables: Box<Tables>,
    touched: Vec<usize>,
}

impl Default for Tables {
    fn default() -> Self {
        Self {
            load: [EMPTY; LINES],
            store: [EMPTY; LINES],
            links: [EMPTY; LINKS],
            returns: [EMPTY; RETURNS],
        }
    }
}

pub enum Stop {
    Dispatch,
    Assist(u32),
    Fault(Fault),
}

enum Lowered {
    Scalar(Instruction),
    Vector(neon::Vector),
}

impl Cache {
    // One active address space. Switching TTBRs, ASIDs, exception levels or
    // invalidating translations drops all shortcuts, but retains compiled
    // code keyed by both the virtual PC (ADR/branches) and physical bytes.
    pub fn flush(&mut self) {
        self.tables.load.fill(EMPTY);
        self.tables.store.fill(EMPTY);

        // Short kernel entries often touch very few slots. Avoid writing
        // 264 KiB on every privilege change. Dense tables clear in bulk.
        if self.touched.len() == SPARSE_LIMIT {
            self.tables.links.fill(EMPTY);
            self.tables.returns.fill(EMPTY);
        } else {
            for &index in &self.touched {
                self.tables.links[index] = EMPTY;
                self.tables.returns[index % RETURNS] = EMPTY;
            }
        }
        self.touched.clear();
    }

    fn link(&mut self, slot: Slot) {
        let index = slot.tag as usize / 4 % LINKS;

        // A collided slot is already tracked. Page invalidation can add
        // duplicates, but the list is bounded and clearing twice is safe.
        if self.touched.len() < SPARSE_LIMIT && self.tables.links[index].tag == EMPTY.tag {
            self.touched.push(index);
        }
        self.tables.links[index] = slot;
        self.tables.returns[index % RETURNS] = slot;
    }

    pub fn clear_stores(&mut self) {
        self.tables.store.fill(EMPTY);
    }

    pub fn written(&mut self, pa: u64) -> bool {
        let page = pa / PAGE;
        let Some(code) = self.pages.remove(&page) else {
            return false;
        };
        // Every shortcut to an executable mapping is indexed by its VA.
        // Unlink all aliases before the mappings drop. Keep unrelated links
        // and data translations warm across self-modifying code and DMA.
        for &pc in code.blocks.keys() {
            let index = pc as usize / 4;
            self.tables.links[index % LINKS] = EMPTY;
            self.tables.returns[index % RETURNS] = EMPTY;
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
        for (_, page) in pages {
            if self.resident <= target {
                break;
            }

            let count = self.pages.remove(&page).unwrap().blocks.len();
            self.resident -= count;
            self.evicted += count;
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
        table[(va / PAGE) as usize % LINES] = Slot {
            tag: va & !(PAGE - 1),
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
        let pc = frame.pc;
        ensure!(pc & 3 == 0, "unaligned PC {pc:#x}");
        let index = pc as usize / 4;
        let slot = self.tables.links[index % LINKS];
        if slot.tag == pc {
            return self.enter(frame, ram, mmu.board, fuel, slot.value as *const u8);
        }

        let pa = match mmu.walk(ram, pc, user, Access::Fetch) {
            Ok(pa) => pa,
            Err(fault) => return Ok(Stop::Fault(fault)),
        };

        let Some(offset) = mmu.board.offset(pa, 4, Access::Fetch) else {
            return Ok(Stop::Fault(Fault::external(pc, Access::Fetch)));
        };
        let page = pa / PAGE;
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
            self.tables.store.fill(EMPTY);
            CodePage::default()
        });
        code_page.last_used = self.compiled;

        let block = match code_page.blocks.entry(pc) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let start = Instant::now();
                let block = compile(ram, pc, offset, mmu.board.apple)?;
                self.translation += start.elapsed();
                self.compiled += 1;
                self.resident += 1;
                entry.insert(block)
            }
        };

        let code = block.as_ptr();
        let slot = Slot {
            tag: pc,
            value: code as u64,
        };
        self.link(slot);
        self.enter(frame, ram, mmu.board, fuel, code)
    }

    fn enter(
        &self,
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
        // SAFETY: the VP owns this cache, so no slot can be invalidated while
        // generated code runs. Only validated, page-local RAM accesses use
        // base directly. All other transfers exit before architectural effects.
        let reason = unsafe {
            let enter: extern "win64" fn(*mut Frame, *mut u8, u64, *const Tables) -> u32 =
                std::mem::transmute(code);
            enter(frame, base, fuel, self.tables.as_ref())
        };
        Ok(if reason == SLOW {
            Stop::Assist(frame.instruction)
        } else {
            Stop::Dispatch
        })
    }
}

// RAX holds the virtual address. A tag covers one 4 KiB slice, including
// for larger guest granules. Slow accesses validate both sides of a split.
fn lookup(a: &mut CodeAssembler, bytes: u32, load: bool, slow: CodeLabel) -> Result<()> {
    let base = if load {
        offset_of!(Tables, load)
    } else {
        offset_of!(Tables, store)
    } as i32;
    a.mov(r10d, eax)?;
    a.and(r10d, PAGE as u32 - 1)?;
    a.cmp(r10d, PAGE as u32 - bytes)?;
    a.ja(slow)?;
    a.mov(r11, rax)?;
    a.and(r11, -(PAGE as i32))?;
    a.mov(r10d, eax)?;
    a.shr(r10d, 8u32)?;
    a.and(r10d, ((LINES - 1) * 16) as u32)?;
    a.cmp(qword_ptr(r9 + r10 + base), r11)?;
    a.jne(slow)?;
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

// Direct edges select a fixed slot. Indirect jumps and returns check the
// complete guest PC before jumping through a private host pointer.
fn chain(a: &mut CodeAssembler, direct: Option<u64>, ret: bool, miss: CodeLabel) -> Result<()> {
    let base = if ret {
        offset_of!(Tables, returns)
    } else {
        offset_of!(Tables, links)
    } as i32;
    if let Some(pc) = direct {
        let offset = base + (pc as usize / 4 % LINKS * 16) as i32;
        a.mov(rax, pc)?;
        a.cmp(qword_ptr(r9 + offset), rax)?;
        a.jne(miss)?;
        a.jmp(qword_ptr(r9 + offset + 8))?;
    } else {
        a.test(eax, 3u32)?;
        a.jnz(miss)?;
        a.mov(r10d, eax)?;
        let slots = if ret { RETURNS } else { LINKS };
        a.and(r10d, ((slots - 1) * 4) as u32)?;
        a.cmp(qword_ptr(r9 + r10 * 4 + base), rax)?;
        a.jne(miss)?;
        a.jmp(qword_ptr(r9 + r10 * 4 + base + 8))?;
    }
    Ok(())
}

fn compile(ram: &GuestMemory, start: u64, offset: u64, bti: bool) -> Result<Mmap> {
    let limit = ((PAGE - offset % PAGE) / 4).min(48);
    let mut code = Vec::with_capacity(limit as usize);
    let mut slow_paths = 0;
    let mut first_vector = None;
    let mut assist = None;

    for i in 0..limit {
        let pc = start.wrapping_add(i * 4);
        let raw = ram.read_plain::<u32>(offset + i * 4)?;
        // BTI needs both the source and destination mappings of BR/BLR.
        // Leave RET and the Linux profile's indirect links in generated code.
        if bti && raw & 0xffdffc1f == 0xd61f0000 {
            assist = Some(raw);
            break;
        }
        if let Some(vector) = neon::decode(raw) {
            if first_vector.is_none() || vector.is_memory() {
                slow_paths += 1;
            }
            first_vector.get_or_insert(code.len());
            code.push((Lowered::Vector(vector), raw));
            continue;
        }
        match decode(raw, pc) {
            Ok(inst) if !matches!(inst.op, Op::Hypercall | Op::Break) => {
                code.push((Lowered::Scalar(inst), raw));
                match inst.op {
                    Op::Memory(_) => slow_paths += 1,
                    Op::Branch { .. } | Op::Indirect { .. } => break,
                    _ => {}
                }
            }
            _ => {
                assist = Some(raw);
                break;
            }
        }
    }

    // Linked blocks share a register layout, regardless of compilation order.
    let regs = Allocation::new(&[]);
    let mut a = CodeAssembler::new(64)?;
    let mut miss = a.create_label();
    let mut suspend = a.create_label();
    let mut slow = Vec::with_capacity(slow_paths);

    // Charge the block up front. Assists refund the unexecuted suffix.
    let cost = code.len() as i32 + i32::from(assist.is_some());
    a.sub(r8, cost)?;
    a.js(suspend)?;

    let mut terminated = false;
    let next = start.wrapping_add(code.len() as u64 * 4);
    for (i, (op, raw)) in code.into_iter().enumerate() {
        let pc = start.wrapping_add(4 * i as u64);
        let inst = match op {
            Lowered::Scalar(inst) => inst,
            Lowered::Vector(vector) => {
                // CPACR changes and exception returns terminate blocks. Check
                // once, at the first vector PC, even on a linked entry.
                let fault = a.create_label();
                let check_fp = first_vector == Some(i);
                if check_fp {
                    a.cmp(byte_ptr(rcx + FP_ENABLED), 0)?;
                    a.je(fault)?;
                }
                if check_fp || vector.is_memory() {
                    slow.push((fault, pc, raw, cost - i as i32 - 1));
                }
                vector.emit(&mut a, &regs, raw, fault)?;
                continue;
            }
        };
        match inst.op {
            Op::Memory(mem) => {
                let fault = a.create_label();
                slow.push((fault, pc, raw, cost - i as i32 - 1));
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
                    branch(&mut a, &regs, inst, test, None, taken)?;
                    chain(&mut a, Some(pc.wrapping_add(4)), false, miss)?;
                    a.set_label(&mut taken)?;
                }
                chain(&mut a, Some(target), false, miss)?;
                terminated = true;
            }
            Op::Indirect { link } => {
                regs.read(&mut a, rax, inst.rn)?;
                if link {
                    a.mov(r10, pc.wrapping_add(4))?;
                    regs.write(&mut a, 30, r10)?;
                }
                chain(&mut a, None, !link && inst.rn == 30, miss)?;
                terminated = true;
            }
            _ => regs.scalar(&mut a, inst)?,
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
    executable(&a.assemble(0)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::{BASE, SIZE};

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
        assert_eq!(cache.tables.store[0].tag, 0);
        ram.write_plain(0, &0xd2800020u32).unwrap(); // mov x0,#1
        ram.write_plain(4, &BRK).unwrap();
        assert!(matches!(
            cache.run(&mut f, &mmu, &ram, false, 8).unwrap(),
            Stop::Assist(BRK)
        ));
        assert_eq!(f.x[0], 1);
        assert_eq!(cache.tables.store[0].tag, EMPTY.tag);
        cache.fill(Board::default(), 0, BASE, Access::Write);
        assert_eq!(cache.tables.store[0].tag, EMPTY.tag);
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
            cache.run(&mut frame, &Mmu::default(), &ram, false, 8).unwrap();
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

            let slots = cache.tables.links.iter().chain(&cache.tables.returns);
            for slot in slots {
                assert_eq!(slot.tag, EMPTY.tag);
                assert_eq!(slot.value, 0);
            }
        }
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
}
