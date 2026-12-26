//! Direct EL1 entry for the VirtualMac2,1 restore kernel. The boot uses
//! a restore ramdisk without AUX, personalized firmware or a host disk.
use super::{Boot, Devices, RAM, Target};
use anyhow::{Context, Result, ensure};
use guestmem::GuestMemory;
use std::fs::File;
use std::io::Read;
use std::path::Path;

const VIRT: u64 = 0xffff_fe00_0000_0000;
const PAGE: u64 = 0x4000;
const NVRAM_BANK_SIZE: u32 = 16 << 10;
const VIDEO_WIDTH: u64 = 1024;
const VIDEO_HEIGHT: u64 = 768;
const VIDEO_STRIDE: u64 = VIDEO_WIDTH * 4;
const IGNITION: &str = "libignition: 1:";
const LAUNCHD: &str = "com.apple.xpc.launchd|";

// Offsets in guest DRAM, relative to the board's physical base or VIRT.
const KERNEL: u64 = 0x0700_4000;
const TRUST: u64 = KERNEL - 2 * PAGE;
const TREE: u64 = TRUST - 4 * PAGE;
const ARGS: u64 = 0x0d00_0000;
const DISK: u64 = ARGS + PAGE;
const DISK_LEN: u64 = 0x16e0_0000;
const PRAM: u64 = RAM as u64 - 0x80000;
const VIDEO: u64 = PRAM - VIDEO_STRIDE * VIDEO_HEIGHT;

fn u32_at(buf: &[u8], off: usize) -> Result<u32> {
    let bytes = buf.get(off..off + 4).context("truncated 32-bit field")?;
    Ok(u32::from_le_bytes(bytes.try_into()?))
}

fn u64_at(buf: &[u8], off: usize) -> Result<u64> {
    let bytes = buf.get(off..off + 8).context("truncated 64-bit field")?;
    Ok(u64::from_le_bytes(bytes.try_into()?))
}

// The pinned MH_FILESET has a contiguous, unslid mapping. Reject any other
// layout, and derive the entry PC from the ARM_THREAD_STATE64 command.
fn entry(image: &[u8]) -> Result<u64> {
    ensure!(
        u32_at(image, 0)? == 0xfeedfacf
            && u32_at(image, 4)? == 0x0100000c
            && u32_at(image, 12)? == 12,
        "expected ARM64 Mach-O fileset"
    );
    let mut commands = image
        .get(32..32 + u32_at(image, 20)? as usize)
        .context("truncated load commands")?;
    let mut pc = None;
    let mut executable = Vec::new();
    let mut mapped = 0;

    for _ in 0..u32_at(image, 16)? {
        let size = u32_at(commands, 4)? as usize;
        ensure!(
            size >= 8 && size.is_multiple_of(8) && size <= commands.len(),
            "invalid load command"
        );
        let (cmd, rest) = commands.split_at(size);
        commands = rest;

        match u32_at(cmd, 0)? {
            5 => { // LC_UNIXTHREAD
                ensure!(
                    pc.is_none() && size == 288 && u32_at(cmd, 8)? == 6 && u32_at(cmd, 12)? == 68,
                    "invalid ARM64 thread state"
                );
                pc = Some(u64_at(cmd, 272)?);
            }
            0x19 => { // LC_SEGMENT_64
                let addr = u64_at(cmd, 24)?;
                let len = u64_at(cmd, 32)?;
                ensure!(
                    size >= 72
                        && u64_at(cmd, 40)? == mapped
                        && u64_at(cmd, 48)? == len
                        && addr == VIRT + KERNEL + mapped
                        && len <= image.len() as u64 - mapped,
                    "unsupported kernel segment mapping"
                );
                if u32_at(cmd, 60)? & 4 != 0 {
                    executable.push(addr..addr + len);
                }
                mapped += len;
            }
            _ => {}
        }
    }

    let pc = pc.context("no kernel thread")?;
    ensure!(
        commands.is_empty()
            && mapped == image.len() as u64
            && pc.is_multiple_of(4)
            && executable.iter().any(|segment| segment.contains(&pc)),
        "invalid kernel entry or incomplete fileset"
    );
    Ok(pc - VIRT)
}

#[derive(Default)]
struct Node {
    props: Vec<(String, Vec<u8>)>,
    children: Vec<Node>,
}

fn take<'a>(input: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    let (value, rest) = input
        .split_at_checked(len)
        .context("truncated Apple device tree")?;
    *input = rest;
    Ok(value)
}

impl Node {
    fn parse(input: &mut &[u8], depth: u8) -> Result<Self> {
        ensure!(depth < 32, "excessive device tree depth");
        let counts = take(input, 8)?;
        let mut node = Self::default();
        for _ in 0..u32_at(counts, 0)? {
            let field = take(input, 36)?;
            let n = field[..32].iter().position(|&b| b == 0).unwrap_or(32);
            let name = std::str::from_utf8(&field[..n])?;
            let size = u32_at(field, 32)?;
            let len = (size & 0xffffff) as usize;
            let data = take(input, len.next_multiple_of(4))?;
            // Syscfg substitutions belong to the machine that provisioned
            // the template. Do not pass directives as hardware properties.
            if size >> 24 == 0 && !name.starts_with("MemoryMapReserved-") {
                node.props.push((name.into(), data[..len].to_vec()));
            }
        }
        for _ in 0..u32_at(counts, 4)? {
            node.children.push(Self::parse(input, depth + 1)?);
        }
        Ok(node)
    }

    fn set(&mut self, key: &str, data: impl Into<Vec<u8>>) {
        self.props.retain(|(name, _)| name != key);
        self.props.push((key.into(), data.into()));
    }

    fn child(&mut self, name: &str) -> Result<&mut Self> {
        self.children
            .iter_mut()
            .find(|child| {
                child
                    .props
                    .iter()
                    .any(|(key, value)| key == "name" && value.strip_suffix(&[0]) == Some(name.as_bytes()))
            })
            .with_context(|| format!("missing device tree node {name}"))
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend((self.props.len() as u32).to_le_bytes());
        out.extend((self.children.len() as u32).to_le_bytes());
        for (key, value) in &self.props {
            out.extend_from_slice(key.as_bytes());
            out.resize(out.len() + 32 - key.len(), 0);
            out.extend((value.len() as u32).to_le_bytes());
            out.extend_from_slice(value);
            out.resize(out.len().next_multiple_of(4), 0);
        }
        for child in &self.children {
            child.encode(out);
        }
    }
}

fn range(start: u64, size: u64) -> Vec<u8> {
    [start.to_le_bytes(), size.to_le_bytes()].concat()
}

// XNU expects a complete volatile NVV3 bank, including the 24-byte v3_store_header.
fn nvram_bank() -> Vec<u8> {
    let mut store = vec![0xff; NVRAM_BANK_SIZE as usize];
    store[..24].fill(0);
    store[..4].copy_from_slice(b"3VVN");
    store[4..8].copy_from_slice(&NVRAM_BANK_SIZE.to_le_bytes());
    store[14] = 1;
    store[16..20].copy_from_slice(&(NVRAM_BANK_SIZE / 2).to_le_bytes());
    store[20..24].copy_from_slice(&(NVRAM_BANK_SIZE / 2).to_le_bytes());
    store
}

fn device_tree(mut data: &[u8], base: u64) -> Result<Vec<u8>> {
    let mut root = Node::parse(&mut data, 0)?;
    ensure!(data.is_empty(), "trailing data after device tree");

    let cpus = root.child("cpus")?;
    let cpu = std::mem::take(cpus.child("cpu0")?);
    cpus.children = vec![cpu];
    root.child("pram")?
        .set("reg", range(base + PRAM, RAM as u64 - PRAM));

    let chosen = root.child("chosen")?;
    let mut seed = [0; 256];
    getrandom::fill(&mut seed).map_err(|e| anyhow::anyhow!("boot entropy: {e}"))?;
    chosen.set("random-seed", seed);
    chosen.set("dram-base", base.to_le_bytes());
    chosen.set("dram-size", (RAM as u64).to_le_bytes());
    chosen.set("chip-id", 0xfe00u32.to_le_bytes());
    chosen.set("board-id", 32u32.to_le_bytes());
    chosen.set(
        "embedded-panic-log-size",
        ((RAM as u64 - PRAM) as u32).to_le_bytes(),
    );
    chosen.set("display-scale", 1u32.to_le_bytes());

    chosen.set("nvram-bank-size", NVRAM_BANK_SIZE.to_le_bytes());
    chosen.set("nvram-bank-count", 1u32.to_le_bytes());
    chosen.set("nvram-current-bank", 0u32.to_le_bytes());
    chosen.set("nvram-raw", 0u32.to_le_bytes());
    chosen.set("nvram-proxy-data", nvram_bank());

    // XNU maps DeviceTree and TrustCache as contiguous, page-aligned
    // extra data immediately below the first kernel segment.
    let map = chosen.child("memory-map")?;
    map.set("DeviceTree", range(base + TREE, TRUST - TREE));
    map.set("TrustCache", range(base + TRUST, KERNEL - TRUST));
    map.set("RAMDisk", range(base + DISK, DISK_LEN));
    map.set("BootArgs", range(base + ARGS, PAGE));
    map.set("Kernel-mach_header", range(base + KERNEL, 2 * PAGE));

    let mut out = Vec::with_capacity((TRUST - TREE) as usize);
    root.encode(&mut out);
    ensure!(
        out.len() as u64 <= TRUST - TREE,
        "device tree exceeds reserved area"
    );
    Ok(out)
}

// pexpert/arm64/boot.h, boot_args revision 2. Reserve a 32-bit linear
// framebuffer and the panic log at the top of physical memory.
fn boot_args(base: u64) -> [u8; 0x480] {
    let mut args = [0; 0x480];
    args[..4].copy_from_slice(&[2, 0, 2, 0]);
    for (offset, value) in [
        (8, VIRT),
        (16, base),
        (24, VIDEO),
        (32, base + DISK + DISK_LEN),
        (40, base + VIDEO),
        (56, VIDEO_STRIDE),
        (64, VIDEO_WIDTH),
        (72, VIDEO_HEIGHT),
        (80, 32),
        (96, VIRT + TREE),
        (0x478, RAM as u64),
    ] {
        args[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    args[104..108].copy_from_slice(&((TRUST - TREE) as u32).to_le_bytes());
    let cmd = b"-v serial=3 rd=md0";
    args[108..108 + cmd.len()].copy_from_slice(cmd);
    args
}

fn component(dir: &Path, name: &str, limit: u64) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(dir.join(name))?
        .take(limit + 1)
        .read_to_end(&mut data)?;
    ensure!(
        !data.is_empty() && data.len() as u64 <= limit,
        "invalid {name} length"
    );
    Ok(data)
}

fn load_disk(dir: &Path, ram: &GuestMemory) -> Result<()> {
    let mut file = File::open(dir.join("ramdisk"))?;
    ensure!(
        file.metadata()?.len() == DISK_LEN,
        "wrong restore disk size"
    );
    let mut chunk = vec![0; 1 << 20];
    for start in (0..DISK_LEN).step_by(chunk.len()) {
        let n = chunk.len().min((DISK_LEN - start) as usize);
        file.read_exact(&mut chunk[..n])?;
        ensure!(
            start != 0 || &chunk[32..36] == b"NXSB",
            "expected APFS restore disk"
        );
        ram.write_at(DISK + start, &chunk[..n])?;
    }
    Ok(())
}

fn message(line: &str, prefix: &str, suffix: &str) -> bool {
    line.starts_with(prefix) && line.trim_end().ends_with(suffix)
}

pub(in crate::system) fn system_created(line: &str) -> bool {
    message(line, LAUNCHD, "(system) <Notice>: created")
}

// These messages are specific to the pinned VMApple build. Require them
// in order, including the successful load of the external trust cache.
pub(in crate::system) fn booted(output: &str) -> bool {
    let mut lines = output.lines();
    lines.any(|line| {
        line.starts_with("Darwin Kernel Version ") && line.ends_with("/RELEASE_ARM64_VMAPPLE")
    }) && lines.any(|line| line.starts_with("VM bootstrap done:"))
        && lines.any(|line| line == "AMFI: Booted in a VM")
        && lines.any(|line| line == "loaded external trust cache module: 0")
        && lines.any(|line| line == "completed loading external trust cache modules")
        && lines.any(|line| line.starts_with("IOServicePH::systemPowerChange"))
        && lines.any(|line| line.starts_with("BSD root: md0,"))
        && lines.any(|line| line.contains("md0s1 mount-complete volume ramdisk,"))
        && lines.any(|line| line.starts_with("load_init_program: attempting to load /sbin/launchd"))
        && lines.any(|line| message(line, IGNITION, "hello: hello from launchd.1"))
        && lines.any(|line| message(line, IGNITION, "goodbye: ignition sequence complete"))
        && lines.any(|line| message(line, LAUNCHD, "<Notice>: Restore environment starting."))
        && lines.any(system_created)
}

pub fn xnu(dir: &Path, verbose: bool) -> Result<()> {
    ensure!(
        is_x86_feature_detected!("aes"),
        "the restore kernel requires host AES-NI"
    );
    let id = getrandom::u64().map_err(|e| anyhow::anyhow!("VMApple identity: {e}"))?;
    let dev = Devices::new(RAM, id, verbose);
    let base = dev.board.base;

    let kernel = component(dir, "kernel", ARGS - KERNEL)?;
    let pc = base + entry(&kernel)?;
    let tree = device_tree(&component(dir, "devicetree", 1 << 20)?, base)?;
    let trust = component(dir, "trustcache", KERNEL - TRUST - 8)?;
    ensure!(
        u32_at(&trust, 0)? == 1 && 24 + u32_at(&trust, 20)? as usize * 22 == trust.len(),
        "invalid restore trust cache"
    );

    let ram = dev.allocate()?;
    ram.write_at(KERNEL, &kernel)?;
    drop(kernel);
    ram.write_at(TREE, &tree)?;
    // Static trust cache collection, one entry at byte offset eight.
    ram.write_at(TRUST, &[1, 0, 0, 0, 8, 0, 0, 0])?;
    ram.write_at(TRUST + 8, &trust)?;
    ram.write_at(ARGS, &boot_args(base))?;
    load_disk(dir, &ram)?;

    if verbose {
        eprintln!(
            "VMApple | XNU entry {pc:#x}, boot_args {:#x}, restore ramdisk {} MiB",
            base + ARGS,
            DISK_LEN >> 20
        );
    }

    super::super::boot(
        ram,
        Boot {
            target: Target::Xnu(Box::new(dev)),
            pc,
            arg: base + ARGS,
            verbose,
        },
    )?;
    println!("macOS restore userspace verified | APFS ramdisk, EL0, launchd system domain");
    println!("Stopped before installation. No persistent disk attached.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fileset_entry_must_be_executable_and_mapped() {
        let mut image = [0u8; 512];
        for (off, value) in [
            (0, 0xfeedfacfu32),
            (4, 0x0100000c),
            (12, 12),
            (16, 2),
            (20, 360),
            (32, 0x19),
            (36, 72),
            (92, 5),
            (104, 5),
            (108, 288),
            (112, 6),
            (116, 68),
        ] {
            image[off..off + 4].copy_from_slice(&value.to_le_bytes());
        }
        for (off, value) in [
            (56, VIRT + KERNEL),
            (64, 512),
            (80, 512),
            (376, VIRT + KERNEL + 400),
        ] {
            image[off..off + 8].copy_from_slice(&value.to_le_bytes());
        }
        assert_eq!(entry(&image).unwrap(), KERNEL + 400);
        for n in 0..image.len() {
            assert!(entry(&image[..n]).is_err());
        }
        for (i, bad) in [(0, 0), (36, 0), (92, 3), (108, 0), (376, 1), (377, 2)] {
            let mut other = image;
            other[i] = bad;
            assert!(entry(&other).is_err(), "accepted malformed field at {i}");
        }
    }

    fn node(name: &str, children: Vec<Node>) -> Node {
        let mut node = Node {
            props: Vec::new(),
            children,
        };
        node.set("name", format!("{name}\0").into_bytes());
        node
    }

    #[test]
    fn restore_map_and_boot_args_agree() {
        let base = super::super::Board::apple(RAM).base;
        let root = node(
            "root",
            vec![
                node("cpus", vec![node("cpu0", vec![]), node("cpu1", vec![])]),
                node("pram", vec![]),
                node("chosen", vec![node("memory-map", vec![])]),
            ],
        );
        let mut bytes = Vec::new();
        root.encode(&mut bytes);
        let rebuilt = device_tree(&bytes, base).unwrap();
        let mut data = rebuilt.as_slice();
        let mut tree = Node::parse(&mut data, 0).unwrap();
        assert!(data.is_empty());
        assert_eq!(tree.child("cpus").unwrap().children.len(), 1);
        let chosen = tree.child("chosen").unwrap();
        let (_, store) = chosen
            .props
            .iter()
            .find(|(k, _)| k == "nvram-proxy-data")
            .unwrap();
        assert_eq!(&store[..4], b"3VVN");
        assert_eq!(u32_at(store, 4).unwrap() as usize, store.len());
        let map = chosen.child("memory-map").unwrap();
        assert!(
            map.props
                .contains(&("RAMDisk".into(), range(base + DISK, DISK_LEN)))
        );
        let args = boot_args(base);
        assert_eq!(u64_at(&args, 32).unwrap(), base + DISK + DISK_LEN);
        assert_eq!(u64_at(&args, 96).unwrap(), VIRT + TREE);
        assert_eq!(u64_at(&args, 0x478).unwrap(), RAM as u64);
        bytes.pop();
        assert!(device_tree(&bytes, base).is_err());
        let deep = [0, 0, 0, 0, 1, 0, 0, 0u8].repeat(33);
        assert!(Node::parse(&mut deep.as_slice(), 0).is_err());
    }

    #[test]
    fn banner_or_partial_boot_alone_is_insufficient() {
        let stages = [
            "Darwin Kernel Version 27.3.0: test/RELEASE_ARM64_VMAPPLE",
            "VM bootstrap done: test",
            "AMFI: Booted in a VM",
            "loaded external trust cache module: 0",
            "completed loading external trust cache modules",
            "IOServicePH::systemPowerChange to 0x30",
            "BSD root: md0, major 3, minor 0",
            "apfs: md0s1 mount-complete volume ramdisk, requested by: kernel_task",
            "load_init_program: attempting to load /sbin/launchd",
            "libignition: 1:      hello: hello from launchd.1\r",
            "libignition: 1:      goodbye: ignition sequence complete\r",
            "com.apple.xpc.launchd|time <Notice>: Restore environment starting.\r",
            "com.apple.xpc.launchd|time (system) <Notice>: created\r",
        ];
        assert!(booted(&stages.join("\r\n")));
        for i in 0..stages.len() {
            let mut partial = stages;
            partial[i] = "other message";
            assert!(!booted(&partial.join("\n")));
        }
        let mut reversed = stages;
        reversed.reverse();
        assert!(!booted(&reversed.join("\n")));
    }
}
