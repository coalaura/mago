//! Best effort for resident Apple arm64 Mach-O images only. No path, raw
//! assertion text, symbol strings or stack bytes are copied into the log.
use super::{GuestMemory, Mmu, read_ram, window_category};

pub(super) struct Image {
    pub name: &'static str,
    pub base: u64,
    pub uuid: u128,
    pub reason: Option<&'static str>,
    pub function: Option<u64>,
}

fn word(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?))
}

fn wide(b: &[u8], i: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(i..i + 8)?.try_into().ok()?))
}

fn label(path: &[u8]) -> &'static str {
    let name = path
        .split(|&v| v == 0)
        .next()
        .unwrap_or_default()
        .rsplit(|&v| v == b'/')
        .next()
        .unwrap_or_default();
    [
        "libsystem_kernel.dylib",
        "libsystem_pthread.dylib",
        "libsystem_c.dylib",
        "libdispatch.dylib",
        "libsystem_trace.dylib",
        "libsystem_asl.dylib",
        "libsystem_blocks.dylib",
        "libsystem_notify.dylib",
        "libsystem_darwin.dylib",
        "libsystem_featureflags.dylib",
        "libsystem_info.dylib",
        "libc++.1.dylib",
        "IOAccelerator",
        "CoreVideo",
        "CoreImage",
        "DisplayServicesCore",
        "QuartzDisplayServices",
        "AppleParavirtGPU",
        "libobjc.A.dylib",
        "libc++abi.dylib",
        "libsystem_platform.dylib",
        "libsystem_malloc.dylib",
        "QuartzCore",
        "SkyLight",
        "CoreGraphics",
        "IOKit",
        "Metal",
        "CoreDisplay",
        "IOSurface",
        "CoreFoundation",
        "Foundation",
        "Accelerate",
        "AppKit",
        "DisplayServices",
        "OpenGL",
        "WindowServer",
        "libxpc.dylib",
        "dyld",
    ]
    .into_iter()
    .find(|s| s.as_bytes() == name)
    .unwrap_or("other")
}

// LC_FUNCTION_STARTS holds ULEB128 deltas from __TEXT. Only return a
// boundary once the next delta or a terminator confirms the range.
fn function_start(data: &[u8], offset: u64) -> Option<u64> {
    let mut previous = None;
    let (mut value, mut shift) = (0u64, 0);
    for &byte in data {
        if shift > 56 {
            return None;
        }
        value |= u64::from(byte & 127) << shift;
        if byte & 128 != 0 {
            shift += 7;
            continue;
        }
        let current = previous.unwrap_or(0u64).checked_add(value)?;
        if value == 0 || current > offset {
            return previous;
        }
        previous = Some(current);
        value = 0;
        shift = 0;
    }
    None
}

// Apple's dyld_cache_header.imagesTextOffset indexes 32-byte
// dyld_cache_image_text_info entries. Unlike walking backwards from LR,
// this works when a dylib's own Mach-O header has been paged out.
// Limit reads to resident pages in the arm64 shared region. Cache no
// addresses across address spaces, and never print a cache path.
pub(super) struct CacheIndex {
    entries: Vec<(u64, u64, u128, u64)>,
}

fn table(header: &[u8], base: u64) -> Option<(u64, u64, u64)> {
    if !header.starts_with(b"dyld_v1")
        || !header[7..16].windows(5).any(|s| s == b"arm64")
        || word(header, 16)? < 240
    {
        return None;
    }
    let offset = wide(header, 136)?;
    let count = wide(header, 144)?;
    let start = wide(header, 224)?;
    let size = wide(header, 232)?;
    if !(1..=32768).contains(&count)
        || offset < 240
        || offset.checked_add(count * 32)? > size
        || size > 16 << 30
        || start != 0x180000000
    {
        return None;
    }
    Some((base.checked_add(offset)?, count, base.checked_sub(start)?))
}

impl CacheIndex {
    pub(super) fn read(ram: &GuestMemory, mmu: &Mmu) -> Self {
        let mut entries = Vec::new();
        let mut header = [0u8; 240];
        for base in (0x180000000..0x200000000u64).step_by(16384) {
            if read_ram(ram, mmu, base, &mut header[..16]).is_none()
                || !header.starts_with(b"dyld_v1")
            {
                continue;
            }
            if read_ram(ram, mmu, base, &mut header).is_none() {
                continue;
            }
            let Some((addr, count, slide)) = table(&header, base) else {
                continue;
            };
            for i in 0..count {
                let mut row = [0; 32];
                if read_ram(ram, mmu, addr + i * 32, &mut row).is_none() {
                    continue;
                }
                let Some(load) = wide(&row, 16).and_then(|v| v.checked_add(slide)) else {
                    continue;
                };
                let size = u64::from(word(&row, 24).unwrap());
                let path = u64::from(word(&row, 28).unwrap());
                let uuid = u128::from_be_bytes(row[..16].try_into().unwrap());
                if load >= base
                    && load < base + wide(&header, 232).unwrap()
                    && (1..=256 << 20).contains(&size)
                    && uuid != 0
                {
                    entries.push((load, size, uuid, base + path));
                }
            }
            if !entries.is_empty() {
                break;
            }
        }
        Self { entries }
    }

    pub(super) fn find(&self, ram: &GuestMemory, mmu: &Mmu, pc: u64) -> Option<Image> {
        let &(base, _, uuid, path) = self
            .entries
            .iter()
            .find(|&&(base, size, _, _)| pc.wrapping_sub(base) < size)?;
        let mut buf = [0; 384];
        let name = if read_ram(ram, mmu, path, &mut buf).is_some() && buf.contains(&0) {
            label(&buf)
        } else {
            "other"
        };
        Some(Image {
            name,
            base,
            uuid,
            function: None,
            reason: None,
        })
    }
}

pub(super) fn resolve(ram: &GuestMemory, mmu: &Mmu, pc: u64) -> Option<Image> {
    // Bound the search and the cost of false Mach-O magics in guest RAM.
    let mut attempts = 0;
    for page in 0..1024 {
        let base = (pc & !0x3fff).checked_sub(page * 16384)?;
        let mut header = [0; 32];
        if read_ram(ram, mmu, base, &mut header).is_none()
            || word(&header, 0)? != 0xfeedfacf
            || word(&header, 4)? != 0x0100000c
        {
            continue;
        }
        let count = word(&header, 16)?;
        let len = word(&header, 20)? as usize;
        if count > 512 || len > 65536 || count < 1 {
            continue;
        }
        attempts += 1;
        if attempts > 8 {
            break;
        }
        let mut bytes = vec![0; len];
        if read_ram(ram, mmu, base + 32, &mut bytes).is_some()
            && let Some(im) = parse(ram, mmu, base, pc, count, &bytes)
        {
            return Some(im);
        }
    }
    None
}

fn parse(
    ram: &GuestMemory,
    mmu: &Mmu,
    base: u64,
    pc: u64,
    count: u32,
    mut commands: &[u8],
) -> Option<Image> {
    let mut name = "other";
    let (mut text, mut link, mut starts, mut crash, mut uuid) = (None, None, None, None, None);
    for _ in 0..count {
        let n = word(commands, 4)? as usize;
        if n < 8 || n % 8 != 0 {
            return None;
        }
        let (cmd, tail) = commands.split_at_checked(n)?;
        commands = tail;
        match word(cmd, 0)? {
            0xd => name = label(cmd.get(word(cmd, 8)? as usize..)?),
            0x1b => uuid = Some(u128::from_be_bytes(cmd.get(8..24)?.try_into().ok()?)),
            0x26 => starts = Some((u64::from(word(cmd, 8)?), word(cmd, 12)? as usize)),
            0x19 => {
                let segment = cmd.get(8..24)?.split(|&v| v == 0).next()?;
                let vm = wide(cmd, 24)?;
                let size = wide(cmd, 32)?;
                if segment == b"__TEXT" && pc.checked_sub(base)? < size && word(cmd, 60)? & 4 != 0 {
                    text = Some(vm)
                }
                if segment == b"__LINKEDIT" {
                    link = Some((vm, wide(cmd, 40)?, wide(cmd, 48)?))
                }
                let sections = cmd.get(72..)?;
                if sections.len() != word(cmd, 64)? as usize * 80 {
                    return None;
                }
                for sec in sections.chunks_exact(80) {
                    if sec.starts_with(b"__crash_info\0") && wide(sec, 40)? >= 16 {
                        let addr = wide(sec, 32)?;
                        if addr >= vm && addr.checked_add(16)? <= vm.checked_add(size)? {
                            crash = Some((addr, wide(sec, 40)?))
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if !commands.is_empty() {
        return None;
    }
    let text = text?;
    let mapped = |vm: u64| base.checked_add(vm)?.checked_sub(text);
    let function = (|| {
        let (vm, file, size) = link?;
        let (offset, n) = starts?;
        let delta = offset.checked_sub(file)?;
        if n == 0 || n > 512 * 1024 || delta.checked_add(n as u64)? > size {
            return None;
        }
        let mut data = vec![0; n];
        // A missing later page need not discard an already bounded function.
        let start = mapped(vm)?.checked_add(delta)?;
        let mut have = 0;
        while have < n {
            let at = start.checked_add(have as u64)?;
            let chunk = (4096 - (at as usize & 4095)).min(n - have);
            if read_ram(ram, mmu, at, &mut data[have..have + chunk]).is_none() {
                break;
            }
            have += chunk;
        }
        function_start(&data[..have], pc - base)
    })();
    let reason = (|| {
        let (addr, len) = crash?;
        let mut info = [0; 40];
        let used = if len >= 40 { 40 } else { 16 };
        read_ram(ram, mmu, mapped(addr)?, &mut info[..used])?;
        if !matches!(wide(&info, 0)?, 4 | 5) {
            return None;
        }
        // Both message and message2 may carry the assertion category.
        [8, 32]
            .into_iter()
            .find_map(|off| window_category(ram, mmu, wide(&info, off)? & 0x7fff_ffff_ffff, 512))
    })();
    Some(Image {
        name,
        base,
        uuid: uuid?,
        reason,
        function,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slid_text_index_is_bounded() {
        let mut h = [0; 240];
        h[..16].copy_from_slice(b"dyld_v1  arm64e\0");
        h[16..20].copy_from_slice(&512u32.to_le_bytes());
        for (off, value) in [(136, 512u64), (144, 1), (224, 0x180000000), (232, 4096)] {
            h[off..off + 8].copy_from_slice(&value.to_le_bytes());
        }
        assert_eq!(table(&h, 0x181000000), Some((0x181000200, 1, 0x1000000)));
        h[136..144].fill(0xff);
        assert!(table(&h, 0x181000000).is_none());
        let index = CacheIndex {
            entries: vec![(0x181000000, 0x4000, 42, 0)],
        };
        let ram = GuestMemory::allocate(16384);
        assert_eq!(
            index.find(&ram, &Mmu::default(), 0x181003ffc).unwrap().uuid,
            42
        );
        assert!(index.find(&ram, &Mmu::default(), 0x181004000).is_none());
    }

    #[test]
    fn bounded_function_and_image_names() {
        assert_eq!(function_start(&[0x80, 1, 16, 0], 143), Some(128));
        assert_eq!(function_start(&[0x80, 1, 16, 0], 144), Some(144));
        assert_eq!(function_start(&[0xff; 64], 1), None);
        assert_eq!(label(b"/private/path/SkyLight\0"), "SkyLight");
        assert_eq!(label(b"private"), "other");
    }

    #[test]
    fn validates_text_range_and_uuid() {
        let mut c = [0u8; 96];
        for (off, val) in [
            (0, 0x19u32),
            (4, 72),
            (32, 4096),
            (60, 5),
            (72, 0x1b),
            (76, 24),
        ] {
            c[off..off + 4].copy_from_slice(&val.to_le_bytes());
        }
        c[8..14].copy_from_slice(b"__TEXT");
        c[95] = 9;
        let ram = GuestMemory::allocate(16384);
        let mmu = Mmu::default();
        assert_eq!(parse(&ram, &mmu, 0, 4095, 2, &c).unwrap().uuid, 9);
        assert!(parse(&ram, &mmu, 0, 4096, 2, &c).is_none());
        c[4] = 0;
        assert!(parse(&ram, &mmu, 0, 0, 2, &c).is_none());
    }
}
