//! Direct EL1 entry for the VirtualMac2,1 restore kernel. The boot uses
//! an APFS ramdisk with private VirtIO storage and a per-install manifest.
use super::{AUX_NVRAM_OFFSET, Boot, BootRange, CHRP_BANK_BYTES, Devices, DiskReset, RAM, Target};
use anyhow::{Context, Result, ensure};
use guestmem::GuestMemory;
use minifb::{ScaleMode, Window, WindowOptions};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::thread;

const VIRT: u64 = 0xffff_fe00_0000_0000;
const PAGE: u64 = 0x4000;
const NVRAM_BANK_SIZE: u32 = 16 << 10;
const BOOT_HASH_SIZE: usize = 48;
const VIDEO_WIDTH: u64 = 1024;
const VIDEO_HEIGHT: u64 = 768;
const VIDEO_STRIDE: u64 = VIDEO_WIDTH * 4;
const IGNITION: &str = "libignition: 1:";
const LAUNCHD: &str = "com.apple.xpc.launchd|";
const RESTORE_LINE_LIMIT: usize = 256;
const MAX_DISK_RESTARTS: usize = 5;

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
            5 => {
                // LC_UNIXTHREAD
                ensure!(
                    pc.is_none() && size == 288 && u32_at(cmd, 8)? == 6 && u32_at(cmd, 12)? == 68,
                    "invalid ARM64 thread state"
                );
                pc = Some(u64_at(cmd, 272)?);
            }
            0x19 => {
                // LC_SEGMENT_64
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
                child.props.iter().any(|(key, value)| {
                    key == "name" && value.strip_suffix(&[0]) == Some(name.as_bytes())
                })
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

// XNU expects a complete NVV3 bank, including the 24-byte v3_store_header.
fn nvram_header() -> [u8; 24] {
    let mut header = [0; 24];
    header[..4].copy_from_slice(b"3VVN");
    header[4..8].copy_from_slice(&NVRAM_BANK_SIZE.to_le_bytes());
    header[14] = 1;
    header[16..20].copy_from_slice(&(NVRAM_BANK_SIZE / 2).to_le_bytes());
    header[20..24].copy_from_slice(&(NVRAM_BANK_SIZE / 2).to_le_bytes());
    header
}

fn restore_bank(mut data: Vec<u8>) -> Result<Vec<u8>> {
    ensure!(
        data.len() == NVRAM_BANK_SIZE as usize,
        "invalid VMApple NVRAM size"
    );
    let header = nvram_header();
    if data.iter().all(|&byte| byte == 0) {
        data[..header.len()].copy_from_slice(&header);
        data[header.len()..].fill(0xff);
        return Ok(data);
    }

    // Only the generation at bytes 8..12 and the record area may vary.
    ensure!(
        data[..8] == header[..8] && data[12..24] == header[12..],
        "unexpected VMApple NVRAM header in AUX"
    );
    Ok(data)
}

// Only install boots have a header before the first USB transfer.
struct BootIdentity {
    hash: [u8; BOOT_HASH_SIZE],
    security_domain: u32,
    chip_epoch: u32,
    cpfm: u32,
}

impl BootIdentity {
    // AVPBooter reports CPFM 03 for this production restore. VMApple
    // doesn't implement demotion, so the effective AP flags match the
    // certificate flags. SEP state has its own identity.
    const AP_FLAGS: [&'static str; 4] = [
        "certificate-production-status",
        "certificate-security-mode",
        "effective-production-status-ap",
        "effective-security-mode-ap",
    ];

    fn read(mut input: impl Read) -> Result<Self> {
        let mut hash = [0; BOOT_HASH_SIZE];
        input
            .read_exact(&mut hash)
            .context("reading boot manifest hash")?;
        ensure!(hash != [0; BOOT_HASH_SIZE], "empty boot manifest hash");

        let mut read_word = || -> std::io::Result<u32> {
            let mut bytes = [0; 4];
            input.read_exact(&mut bytes)?;
            Ok(u32::from_le_bytes(bytes))
        };
        let security_domain = read_word().context("reading boot security domain")?;
        ensure!(security_domain != 0, "empty boot security domain");

        let chip_epoch = read_word().context("reading boot chip epoch")?;
        ensure!((1..=255).contains(&chip_epoch), "invalid boot chip epoch");

        let cpfm = read_word().context("reading boot chip fusing mode")?;
        ensure!(cpfm == 3, "expected production and secure VMApple firmware");

        Ok(Self {
            hash,
            security_domain,
            chip_epoch,
            cpfm,
        })
    }

    // Fill only reserved slots. Never overwrite an existing identity.
    fn apply(&self, chosen: &mut Node) -> Result<()> {
        let mut fill = |name: &str, value: &[u8]| -> Result<()> {
            let mut fields = chosen.props.iter_mut().filter(|(key, _)| key == name);
            let (_, field) = fields.next().with_context(|| format!("missing {name}"))?;
            ensure!(
                fields.next().is_none()
                    && field.len() == value.len()
                    && field.iter().all(|&b| b == 0),
                "unexpected {name} in restore template"
            );
            field.copy_from_slice(value);
            Ok(())
        };
        fill("boot-manifest-hash", &self.hash)?;
        for name in Self::AP_FLAGS {
            fill(name, &1u32.to_le_bytes())?;
        }

        for (name, value) in [
            ("security-domain", self.security_domain),
            ("chip-epoch", self.chip_epoch),
        ] {
            ensure!(
                !chosen.props.iter().any(|(key, _)| key == name),
                "unexpected {name} in restore template"
            );
            chosen.set(name, value.to_le_bytes());
        }
        Ok(())
    }
}

fn device_tree(
    mut data: &[u8],
    base: u64,
    id: u64,
    bank: Vec<u8>,
    identity: Option<&BootIdentity>,
) -> Result<Vec<u8>> {
    let mut root = Node::parse(&mut data, 0)?;
    ensure!(data.is_empty(), "trailing data after device tree");

    // With direct entry there is no firmware to resolve these 32-byte
    // SysCfg properties. restored_external needs the platform serial when
    // constructing its very first response to the host.
    let serial = super::serial_number(id);
    let board_serial = format!("M{id:016X}");
    for (name, value) in [
        ("serial-number", serial.as_str()),
        ("mlb-serial-number", board_serial.as_str()),
        ("region-info", super::REGION),
        ("model-number", super::MODEL_NUMBER),
    ] {
        let mut field = [0; 32];
        field[..value.len()].copy_from_slice(value.as_bytes());
        root.set(name, field);
    }

    let cpus = root.child("cpus")?;
    let cpu = std::mem::take(cpus.child("cpu0")?);
    cpus.children = vec![cpu];
    root.child("pram")?
        .set("reg", range(base + PRAM, RAM as u64 - PRAM));

    let chosen = root.child("chosen")?;
    if let Some(identity) = identity {
        identity.apply(chosen)?;
    }

    let mut seed = [0; 256];
    getrandom::fill(&mut seed).map_err(|e| anyhow::anyhow!("boot entropy: {e}"))?;
    chosen.set("unique-chip-id", id.to_le_bytes());
    chosen.set("die-id", id.to_le_bytes());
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
    chosen.set("nvram-proxy-data", bank);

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
    let cmd = b"-v serial=3 rd=md0 -restore";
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

// launchd truncates process names in domain labels. The PID depends on
// scheduling, so correlate the domain with the full service name at spawn.
fn restore_pid(line: &str) -> Option<u32> {
    let (_, tail) = line.strip_prefix(LAUNCHD)?.split_once(" (pid/")?;
    let pid = tail
        .trim_end()
        .strip_suffix(" [restored_extern]) <Notice>: created")?;
    pid.parse().ok().filter(|&n| n > 1)
}

pub(in crate::system) fn waiting_for_host(line: &str) -> bool {
    line.starts_with("waiting for host to trigger start of restore [timeout of ")
}

// These messages are specific to the pinned VMApple build. Require them
// in order, including the successful load of the external trust cache.
pub(in crate::system) fn booted(output: &str) -> bool {
    let Some(pid) = output.lines().find_map(restore_pid) else {
        return false;
    };
    let mut lines = output.lines();
    let running =
        format!("(system/com.apple.restored_external [{pid}]) <Notice>: service state: running");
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
        && lines.any(|line| message(line, LAUNCHD, "(system) <Notice>: created"))
        && lines.any(|line| {
            message(
                line,
                LAUNCHD,
                "(boot) <Notice>: Early boot complete. Continuing system boot.",
            )
        })
        && lines.any(|line| message(line, LAUNCHD, "(system) <Notice>: entering bootstrap mode"))
        && lines.any(|line| message(line, LAUNCHD, &running))
        && lines.any(|line| restore_pid(line) == Some(pid))
        && lines.any(|line| line.trim_end() == "executing /sbin/mount_tmpfs /mnt5")
        && lines.any(|line| line.trim_end() == "exit status: 0")
        && lines.any(|line| line.starts_with("AppleVirtIODiskStorageDevice RegistryID "))
        && lines.any(|line| {
            line.trim_end()
                .ends_with("} CHECKPOINT MONITOR: [0x1180] create_ramdisk")
        })
        && lines.any(|line| {
            line.trim_end()
                .ends_with("} CHECKPOINT MONITOR: [0x0206] monitoring_child")
        })
        && lines.any(|line| message(line, "sock ", "listening on [::]:62078"))
        && lines.any(|line| {
            line.trim_end()
                .ends_with("} CHECKPOINT END: MAIN:[0x040E] enable_usb")
        })
        && lines.any(waiting_for_host)
}

fn restore_stage(line: &str) -> Option<String> {
    if line.starts_with("BSD root: md0,") {
        return Some("Booting ramdisk".into());
    }

    if message(line, LAUNCHD, "<Notice>: Restore environment starting.") {
        return Some("Starting restore services".into());
    }

    let (_, checkpoint) = line.split_once(" CHECKPOINT BEGIN: ")?;
    let (_, name) = checkpoint.split_once("] ")?;
    if !(1..=64).contains(&name.len()) {
        return None;
    }

    let valid = name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    valid.then(|| name.replace('_', " "))
}

// RestoreOS switches to serial output after early boot. Keep just the
// latest title for the view thread, independent of the USB handshake.
#[derive(Clone, Default)]
pub(in crate::system) struct RestoreWatch {
    line: Vec<u8>,
    stage: String,
    progress: Option<u8>,
    title: Arc<Mutex<Option<String>>>,
}

impl RestoreWatch {
    pub(in crate::system) fn observe(&mut self, data: &[u8]) {
        for &byte in data {
            if byte == b'\n' {
                self.complete_line();
                self.line.clear();
            } else if self.line.len() < RESTORE_LINE_LIMIT {
                self.line.push(byte);
            }
        }
    }

    fn complete_line(&mut self) {
        // A full buffer may contain only a prefix of the serial line.
        if self.line.len() == RESTORE_LINE_LIMIT {
            return;
        }

        let Ok(line) = std::str::from_utf8(&self.line) else {
            return;
        };

        let line = line.trim_end();
        if let Some(value) = line.strip_prefix("restore-step-user-progress = ") {
            let Ok(percent @ 0..=100) = value.parse::<u8>() else {
                return;
            };

            if self.progress == Some(percent) {
                return;
            }

            self.progress = Some(percent);
        } else if let Some(stage) = restore_stage(line) {
            self.stage = stage;
        } else {
            return;
        }

        let stage = &self.stage;
        let update = match self.progress {
            Some(percent) => format!("mago | ARM64 | Restore {percent}% | {stage} (view only)"),
            None => format!("mago | ARM64 | Restore | {stage} (view only)"),
        };

        if let Ok(mut title) = self.title.lock() {
            *title = Some(update);
        }
    }
}

// Only sample the reserved boot framebuffer, never arbitrary addresses
// supplied by a guest driver. The window owns no input or VM lifetime.
fn display(ram: GuestMemory, title: Arc<Mutex<Option<String>>>) -> Result<()> {
    let width = VIDEO_WIDTH as usize;
    let height = VIDEO_HEIGHT as usize;
    let mut bytes = vec![0; width * height * 4];
    let mut pixels = vec![0; width * height];
    let mut window = Window::new(
        "mago | ARM64 | Waiting for boot video",
        width,
        height,
        WindowOptions {
            resize: true,
            scale_mode: ScaleMode::AspectRatioStretch,
            ..Default::default()
        },
    )?;
    window.set_target_fps(20);
    let mut active = false;
    while window.is_open() {
        ram.read_at(VIDEO, &mut bytes)?;
        let (colors, _) = bytes.as_chunks::<4>();
        for (pixel, &color) in pixels.iter_mut().zip(colors) {
            *pixel = u32::from_le_bytes(color) & 0x00ff_ffff;
        }

        let update = title.lock().ok().and_then(|mut value| value.take());
        if let Some(update) = update {
            active = true;
            window.set_title(&update);
        } else if !active && pixels.iter().any(|&pixel| pixel != 0) {
            active = true;
            window.set_title("mago | ARM64 | Boot display (view only)");
        }

        window.update_with_buffer(&pixels, width, height)?;
    }
    Ok(())
}

// A fresh processor starts at the AVPBooter reset vector. Only the disks
// and private VM identity survive. Never supply the restore tree, kernel,
// boot arguments or ramdisk to an installed-system attempt.
pub fn cold_boot(rom: &Path, state: &Path, verbose: bool, trial_boot: bool) -> Result<()> {
    let mut bytes = Vec::new();
    File::open(rom)?
        .take(super::ROM_SIZE as u64 + 1)
        .read_to_end(&mut bytes)?;
    let ecid = super::read_identity(state)?;
    let keys = component(state, "device.keys", 96)?;
    let reference = std::env::var("MAGO_ARM64_BOOT_REFERENCE");

    let trial = if trial_boot {
        ensure!(
            std::env::var("MAGO_ARM64_CONTROL").as_deref() == Ok("1"),
            "trial requires boot supervisor"
        );
        let overlays: [super::block::Overlay; 2] = Default::default();
        let mut banks = vec![0; 2 * CHRP_BANK_BYTES];
        std::io::stdin()
            .read_exact(&mut banks)
            .context("reading trial startup banks")?;
        overlays[1].write(AUX_NVRAM_OFFSET, &banks)?;
        eprintln!(
            "VMApple | disposable startup trial: root.img and aux.img read-only, writes in RAM across resets"
        );
        Some(overlays)
    } else {
        None
    };

    let stop = Arc::new(AtomicBool::new(false));
    if std::env::var("MAGO_ARM64_CONTROL").as_deref() == Ok("1") {
        let request = Arc::clone(&stop);
        thread::Builder::new()
            .name("boot control".into())
            .spawn(move || {
                // The supervisor closes its write end on cancellation or exit.
                let _ = std::io::stdin().read_exact(&mut [0]);
                request.store(true, Ordering::Release);
            })?;
    }

    let watch = std::env::var("MAGO_ARM64_WATCH").as_deref() == Ok("true");
    let network = std::env::var("MAGO_ARM64_NAT").as_deref() == Ok("true");
    let capture = std::env::var_os("MAGO_ARM64_CAPTURE").filter(|p| !p.is_empty());
    let mut attempt = 0;

    let result = restart_disks(|retry_without_writes| {
        ensure!(!stop.load(Ordering::Acquire), "boot cancelled before reset");

        attempt += 1;
        let mut dev = Devices::new(RAM, ecid, verbose);
        dev.disk_boot = true;
        dev.trial = trial.is_some();
        if let Ok(value) = std::env::var("MAGO_ARM64_SHUTDOWN_GRACE_MS") {
            let ms = value.parse::<u64>()?;
            ensure!((1000..=300000).contains(&ms), "invalid shutdown grace");
            dev.shutdown_grace = std::time::Duration::from_millis(ms);
        }
        if let Ok(value) = std::env::var("MAGO_ARM64_POWER_HOLD_MS") {
            let ms = value.parse::<u64>()?;
            ensure!(
                (100..=3000).contains(&ms) && u128::from(ms) < dev.shutdown_grace.as_millis(),
                "invalid power hold"
            );
            dev.power_press = std::time::Duration::from_millis(ms);
        }
        // The supervisor verified the GPT CRCs. Ranges only label reads.
        let ranges = std::env::var("MAGO_ARM64_BOOT_RANGES").unwrap_or_default();
        dev.boot_ranges = ranges.split(',').filter_map(parse_boot_range).collect();
        eprintln!("VMApple | boot attempt={attempt} trial={}", dev.trial);
        dev.stop = Arc::clone(&stop);
        if watch || capture.is_some() {
            let mut video =
                super::capture::Capture::new(capture.clone().unwrap_or_default().into(), attempt);
            video.watch = watch;
            dev.capture = Some(video);
        }
        // Compare a no-write retry against the scalar reference implementation.
        dev.reference_boot = match reference.as_deref() {
            Ok("1") => true,
            Ok("0") => false,
            _ => verbose && retry_without_writes,
        };
        let mut bus = super::pci::Bus::with_disks(state, verbose, false, trial.as_ref())?;
        if watch
            && std::env::var("MAGO_ARM64_INPUT").as_deref() == Ok("true")
            && let Some(video) = &mut dev.capture
        {
            let source = super::input::PreviewInput::new(Arc::clone(&stop));
            bus.enable_input(&source);
            video.input = Some(source);
        }
        if network {
            // Fixed local MAC on a private single-guest segment.
            bus.enable_nat([0x02, 0x4d, 0x41, 0x47, 0x4f, 0x01])?;
        }

        dev.platform.bus = Some(bus);
        dev.platform.aes = super::engine::Engine::from_keys(&keys)?;

        if verbose {
            eprintln!(
                "VMApple | cold boot reset PC={:#x}, ROM={} bytes, starting disk firmware",
                super::RESET,
                bytes.len()
            );
        }
        let ram = dev.memory(&bytes)?;
        if std::env::var("MAGO_ARM64_PVG").as_deref() == Ok("true") {
            match crate::vulkan::probe() {
                Ok((kind, version)) => eprintln!(
                    "VMApple | Vulkan probe readback=true device_type={kind} api={version}"
                ),
                Err(err) => eprintln!("VMApple | Vulkan probe readback=false error={err:#}"),
            }
            dev.platform.pvg = Some(super::pvg::Display::new(dev.board, &ram)?);
        }
        super::super::boot(
            ram,
            Boot {
                target: Target::Xnu(Box::new(dev)),
                pc: super::RESET,
                arg: 0,
                verbose,
            },
        )?;
        Ok(())
    });
    if let Some(disks) = trial
        && std::env::var("MAGO_ARM64_PROBE_ISC").as_deref() == Ok("1")
    {
        use std::io::IsTerminal;
        let ranges = std::env::var("MAGO_ARM64_BOOT_RANGES").unwrap_or_default();
        let mut isc = ranges
            .split(',')
            .filter_map(parse_boot_range)
            .filter(|r| r.name == "iSC");
        if let Some(r) = isc.next()
            && isc.next().is_none()
            && !std::io::stdout().is_terminal()
        {
            if disks[0]
                .send_isc(
                    r.start,
                    r.end,
                    std::io::BufWriter::new(std::io::stdout().lock()),
                )
                .is_err()
            {
                eprintln!("VMApple | trial iSC transfer unavailable");
            }
        }
    }
    result
}

fn parse_boot_range(partition: &str) -> Option<BootRange> {
    let mut fields = partition.split(':');
    let name = match fields.next()? {
        "main" => "main",
        "recovery" => "recovery",
        "iSC" => "iSC",
        _ => return None,
    };
    let start = fields.next()?.parse().ok()?;
    let end = fields.next()?.parse().ok()?;

    Some(BootRange { name, start, end })
}

// The Go supervisor keeps the original machine lock and timeout. A fresh
// board, UART, guest memory and translation cache are created per attempt.
fn restart_disks(mut run: impl FnMut(bool) -> Result<()>) -> Result<()> {
    let mut previous: Option<anyhow::Error> = None;

    for attempt in 0..=MAX_DISK_RESTARTS {
        let Err(error) = run(previous.is_some()) else {
            return Ok(());
        };
        let Some(reset) = error.downcast_ref::<DiskReset>() else {
            return Err(error);
        };

        if attempt == MAX_DISK_RESTARTS {
            return Err(error.context("disk reboot limit reached"));
        }

        if reset.activity.iter().all(|&(_, bytes)| bytes == 0) {
            let last_reset = previous.as_ref().and_then(anyhow::Error::downcast_ref);
            if last_reset == Some(reset) {
                return Err(error.context("repeated identical reset without disk writes"));
            }

            previous = Some(error);
        } else {
            previous = None;
        }

        eprintln!(
            "VMApple | restarting with current disk state after PSCI SYSTEM_RESET ({}/{MAX_DISK_RESTARTS})",
            attempt + 1
        );
    }
    unreachable!()
}

pub fn xnu(dir: &Path, state: &Path, install: bool, verbose: bool, watch: bool) -> Result<()> {
    let identity = if install {
        Some(BootIdentity::read(std::io::stdin().lock())?)
    } else {
        None
    };

    ensure!(
        is_x86_feature_detected!("aes"),
        "the restore kernel requires host AES-NI"
    );
    let id = super::read_identity(state)?;
    let mut dev = Devices::new(RAM, id, verbose);
    dev.install = install;
    let mut bus = super::pci::Bus::open(state, verbose, true)?;
    let mut bank = vec![0; NVRAM_BANK_SIZE as usize];
    bus.nvram(&mut bank)?;
    let bank = restore_bank(bank)?;
    dev.platform.bus = Some(bus);
    dev.platform.aes = super::engine::Engine::from_keys(&component(state, "device.keys", 96)?)?;
    let base = dev.board.base;

    let kernel = component(dir, "kernel", ARGS - KERNEL)?;
    let pc = base + entry(&kernel)?;
    let tree = device_tree(
        &component(dir, "devicetree", 1 << 20)?,
        base,
        id,
        bank,
        identity.as_ref(),
    )?;
    if verbose && let Some(identity) = identity {
        eprintln!(
            "VMApple | system ticket digest supplied to XNU (SHA-384), /chosen/security-domain={:#x}, /chosen/chip-epoch={:#x}, CPFM={:02X} (production, secure)",
            identity.security_domain, identity.chip_epoch, identity.cpfm
        );
    }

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
    if install
        && let Some(path) = std::env::var_os("MAGO_ARM64_RESTORE_CAPTURE").filter(|p| !p.is_empty())
    {
        dev.capture = Some(super::capture::Capture::new(path.into(), 0));
        dev.observe_video(&ram, base + ARGS, None);
    }
    if watch {
        let view = ram.clone();
        let title = dev.watch.get_or_insert_default().title.clone();

        std::thread::Builder::new()
            .name("boot display".into())
            .spawn(move || {
                if let Err(err) = display(view, title) {
                    eprintln!("VMApple | boot display unavailable: {err:#}");
                }
            })?;
    }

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
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reset(written_bytes: u64) -> anyhow::Error {
        anyhow::Error::from(DiskReset {
            pc: 1,
            activity: [(3, written_bytes), (0, 0)],
            summary: "test".into(),
        })
        .context("HVC")
    }

    #[test]
    fn only_retry_explicit_resets() {
        let mut attempts = 0;
        let err = restart_disks(|retry_without_writes| {
            assert_eq!(retry_without_writes, attempts == 1);
            attempts += 1;
            Err(reset(0))
        })
        .unwrap_err();
        assert_eq!(attempts, 2);
        assert!(err.to_string().contains("without disk writes"));

        attempts = 0;
        let err = restart_disks(|_| {
            attempts += 1;
            Err(reset(7))
        })
        .unwrap_err();
        assert_eq!(attempts, 6);
        assert!(err.to_string().contains("limit"));

        attempts = 0;
        restart_disks(|_| {
            attempts += 1;
            if attempts < 3 {
                return Err(reset(1));
            }

            Ok(())
        })
        .unwrap();
        assert_eq!(attempts, 3);

        attempts = 0;
        assert!(
            restart_disks(|_| {
                attempts += 1;
                anyhow::bail!("flush failed")
            })
            .is_err()
        );
        assert_eq!(attempts, 1);
    }

    #[test]
    fn watch_follows_complete_restore_lines() {
        let mut watch = RestoreWatch::default();
        let title = watch.title.clone();

        watch.observe(b"[time]{5>7} CHECKPOINT BEGIN: (null):[0x0635] update_device_");
        assert!(title.lock().unwrap().is_none());

        watch.observe(b"firmware\r\nrestore-step-user-progress = 11\r\n");
        let value = title.lock().unwrap().take().unwrap();
        assert!(value.contains("Restore 11% | update device firmware"));

        watch.observe(b"restore-step-user-progress = -1\nrestore-step-user-progress = 101\n");
        watch.observe(b" CHECKPOINT BEGIN: (null):[0x1234] bad\x1btitle\n");
        watch.observe(&[b'x'; 2000]);
        watch.observe(b" CHECKPOINT BEGIN: (null):[0x1234] truncated\n");
        assert!(title.lock().unwrap().is_none());

        watch.observe(b"[time]{5>7} CHECKPOINT BEGIN: MAIN:[0x0400] umask\n");
        assert!(
            title
                .lock()
                .unwrap()
                .take()
                .unwrap()
                .contains("11% | umask")
        );
    }

    fn nvram_bank() -> Vec<u8> {
        let mut bank = vec![0xff; NVRAM_BANK_SIZE as usize];
        bank[..24].copy_from_slice(&nvram_header());
        bank
    }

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

    fn restore_template() -> Node {
        let mut chosen = node("chosen", vec![node("memory-map", vec![])]);
        for name in BootIdentity::AP_FLAGS {
            chosen.set(name, [0; 4]);
        }
        node(
            "root",
            vec![
                node("cpus", vec![node("cpu0", vec![]), node("cpu1", vec![])]),
                node("pram", vec![]),
                chosen,
            ],
        )
    }

    #[test]
    fn install_reads_exactly_one_boot_identity() {
        let hash: [u8; BOOT_HASH_SIZE] = std::array::from_fn(|index| index as u8);
        let mut pipe = Read::chain(
            hash.as_slice(),
            &[4, 3, 2, 1, 2, 0, 0, 0, 3, 0, 0, 0, 0xfe][..],
        );
        let identity = BootIdentity::read(&mut pipe).unwrap();
        assert_eq!(identity.hash, hash);
        assert_eq!(identity.security_domain, 0x0102_0304);
        assert_eq!(identity.chip_epoch, 2);
        assert_eq!(identity.cpfm, 3);

        for bad in [
            &[1, 0, 0, 0][..],
            &[1, 0, 0, 0, 0, 0, 0, 0],
            &[1, 0, 0, 0, 0, 1, 0, 0],
            &[1, 0, 0, 0, 2, 0, 0, 0],
            &[1, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0],
        ] {
            assert!(BootIdentity::read(Read::chain(hash.as_slice(), bad)).is_err());
        }
        let mut next = [0];
        pipe.read_exact(&mut next).unwrap();
        assert_eq!(next, [0xfe]);

        assert!(BootIdentity::read(&hash[..BOOT_HASH_SIZE - 1]).is_err());
        assert!(BootIdentity::read(&[0; BOOT_HASH_SIZE][..]).is_err());
        assert!(BootIdentity::read(Read::chain(hash.as_slice(), &[1, 0, 0][..])).is_err());
        assert!(BootIdentity::read(Read::chain(hash.as_slice(), &[0; 4][..])).is_err());
    }

    #[test]
    fn install_manifest_requires_one_empty_slot() {
        let hash: [u8; BOOT_HASH_SIZE] = std::array::from_fn(|index| index as u8);
        let identity = BootIdentity {
            hash,
            security_domain: 1,
            chip_epoch: 2,
            cpfm: 3,
        };
        let empty = [0; BOOT_HASH_SIZE];
        let base = super::super::Board::apple(RAM).base;
        let build = |fields: &[&[u8]], boot| {
            let mut root = restore_template();
            let chosen = root.child("chosen").unwrap();
            for field in fields {
                chosen
                    .props
                    .push(("boot-manifest-hash".into(), field.to_vec()));
            }

            let mut bytes = Vec::new();
            root.encode(&mut bytes);
            device_tree(&bytes, base, 42, nvram_bank(), boot)
        };

        assert!(build(&[], Some(&identity)).is_err());
        assert!(build(&[&[0; 32]], Some(&identity)).is_err());
        assert!(build(&[&[1; BOOT_HASH_SIZE]], Some(&identity)).is_err());
        assert!(build(&[&empty, &empty], Some(&identity)).is_err());

        for name in BootIdentity::AP_FLAGS {
            for slots in [
                vec![],
                vec![vec![0; 1]],
                vec![vec![1; 4]],
                vec![vec![0; 4]; 2],
            ] {
                let mut tree = restore_template();
                let chosen = tree.child("chosen").unwrap();
                chosen.set("boot-manifest-hash", empty);
                chosen.props.retain(|(k, _)| k != name);
                chosen
                    .props
                    .extend(slots.into_iter().map(|bytes| (name.into(), bytes)));
                assert!(identity.apply(chosen).is_err());
            }
        }
        for name in ["security-domain", "chip-epoch"] {
            let mut conflict = restore_template();
            let chosen = conflict.child("chosen").unwrap();
            chosen.set("boot-manifest-hash", empty);
            chosen.set(name, 2u32.to_le_bytes());
            let mut bytes = Vec::new();
            conflict.encode(&mut bytes);
            assert!(device_tree(&bytes, base, 42, nvram_bank(), Some(&identity)).is_err());
        }
        for boot in [None, Some(&identity)] {
            let bytes = build(&[&empty], boot).unwrap();
            let mut tree = Node::parse(&mut bytes.as_slice(), 0).unwrap();
            let chosen = tree.child("chosen").unwrap();
            let expected = boot.map_or(&empty, |id| &id.hash);
            let value = u32::from(boot.is_some()).to_le_bytes();
            for name in BootIdentity::AP_FLAGS {
                assert!(
                    chosen
                        .props
                        .iter()
                        .any(|(k, v)| k == name && v.as_slice() == value)
                );
            }
            for (name, value) in [("security-domain", 1u32), ("chip-epoch", 2)] {
                let prop = chosen.props.iter().find(|(key, _)| key == name);
                let expected = value.to_le_bytes();
                assert_eq!(
                    prop.map(|(_, bytes)| bytes.as_slice()),
                    boot.map(|_| expected.as_slice())
                );
            }
            assert!(chosen.props.iter().any(|(key, value)| {
                key == "boot-manifest-hash" && value.as_slice() == expected
            }));
        }
    }

    #[test]
    fn restore_map_and_boot_args_agree() {
        let base = super::super::Board::apple(RAM).base;
        let mut bytes = Vec::new();
        restore_template().encode(&mut bytes);
        let rebuilt = device_tree(&bytes, base, 42, nvram_bank(), None).unwrap();
        let mut data = rebuilt.as_slice();
        let mut tree = Node::parse(&mut data, 0).unwrap();
        assert!(data.is_empty());
        assert_eq!(tree.child("cpus").unwrap().children.len(), 1);
        for (key, value) in [
            ("serial-number", "VM000000002A"),
            ("mlb-serial-number", "M000000000000002A"),
            ("model-number", "VM0001"),
            ("region-info", "D/A"),
        ] {
            let mut entries = tree.props.iter().filter(|(name, _)| name == key);
            let (_, field) = entries.next().unwrap();
            assert!(entries.next().is_none());
            assert_eq!(field.len(), 32);
            assert!(field.starts_with(value.as_bytes()));
            assert!(field[value.len()..].iter().all(|&b| b == 0));
        }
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
        assert_eq!(u64_at(&args, 40).unwrap(), base + VIDEO);
        assert_eq!(u64_at(&args, 56).unwrap(), 4 * VIDEO_WIDTH);
        assert_eq!(u64_at(&args, 64).unwrap(), VIDEO_WIDTH);
        assert_eq!(u64_at(&args, 72).unwrap(), VIDEO_HEIGHT);
        assert_eq!(u64_at(&args, 80).unwrap(), 32);
        assert_eq!(VIDEO + VIDEO_HEIGHT * VIDEO_STRIDE, PRAM);
        assert_eq!(u64_at(&args, 96).unwrap(), VIRT + TREE);
        assert_eq!(u64_at(&args, 0x478).unwrap(), RAM as u64);
        bytes.pop();
        assert!(device_tree(&bytes, base, 42, nvram_bank(), None).is_err());
        let deep = [0, 0, 0, 0, 1, 0, 0, 0u8].repeat(33);
        assert!(Node::parse(&mut deep.as_slice(), 0).is_err());
    }

    #[test]
    fn nvram_preserves_the_guest_generation_and_rejects_bad_headers() {
        let bank = nvram_bank();
        assert_eq!(restore_bank(vec![0; bank.len()]).unwrap(), bank);
        let mut data = bank;
        data[8] = 42;
        data[33] = 13;
        assert_eq!(restore_bank(data.clone()).unwrap(), data);
        data[0] ^= 1;
        assert!(restore_bank(data).is_err());
        assert!(restore_bank(vec![0; 16]).is_err());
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
            "com.apple.xpc.launchd|time (boot) <Notice>: Early boot complete. Continuing system boot.\r",
            "com.apple.xpc.launchd|time (system) <Notice>: entering bootstrap mode\r",
            "com.apple.xpc.launchd|time (system/com.apple.restored_external [12]) <Notice>: service state: running\r",
            "com.apple.xpc.launchd|time (pid/12 [restored_extern]) <Notice>: created\r",
            "executing /sbin/mount_tmpfs /mnt5\r",
            "exit status: 0\r",
            "AppleVirtIODiskStorageDevice RegistryID : 0x1000001df Busy State : 0x0",
            "[time]{1>12} CHECKPOINT MONITOR: [0x1180] create_ramdisk\r",
            "[time]{1>12} CHECKPOINT MONITOR: [0x0206] monitoring_child\r",
            "sock   4: listening on [::]:62078\r",
            "[time]{12>13} CHECKPOINT END: MAIN:[0x040E] enable_usb\r",
            "waiting for host to trigger start of restore [timeout of 120 seconds]\r",
        ];
        assert!(booted(&stages.join("\r\n")));
        for i in 0..stages.len() {
            let mut partial = stages;
            partial[i] = "other message";
            assert!(!booted(&partial.join("\n")));
        }
        assert!(!booted(&stages.join("\n").replace("pid/12", "pid/13")));
        let mut reversed = stages;
        reversed.reverse();
        assert!(!booted(&reversed.join("\n")));
    }
}
