//! iBoot owns the installed-boot memory layout. Find the framebuffer through
//! the boot args at kernel handoff or the first return to userspace.

use super::Board;
use crate::system::mmu::{Access, Mmu};
use anyhow::Result;
use guestmem::GuestMemory;
use std::{
    fs::File,
    io::{BufWriter, Write},
    path::PathBuf,
    time::{Duration, Instant},
};

const MAX_FRAME_BYTES: usize = 32 << 20;
const MAX_SAMPLES: usize = 32;
const SAMPLE_INTERVAL: Duration = Duration::from_secs(5);
const BOOT_ARGS_BYTES: usize = 112;
const BOOT_ARGS_ALIGN: usize = 8;
const SCAN_CHUNK_BYTES: usize = 256 << 10;
const SCAN_HEADER_LIMIT: usize = 1_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Video {
    offset: u64,
    stride: usize,
    width: usize,
    height: usize,
    depth: u8,
}

impl Video {
    // XNU pexpert/arm64/boot.h, boot_args v2. Depth also packs scale and rotation.
    fn parse(board: Board, args: &[u8; BOOT_ARGS_BYTES]) -> Option<Self> {
        let base = word(args, 40);
        let stride = word(args, 56) as usize;
        let width = word(args, 64) as usize;
        let height = word(args, 72) as usize;
        let depth = args[80];
        if !matches!(depth, 30 | 32)
            || !(16..=8192).contains(&width)
            || !(16..=8192).contains(&height)
            || !(width * 4..=65536).contains(&stride)
            || !stride.is_multiple_of(4)
            || !base.is_multiple_of(4)
            || stride * height > MAX_FRAME_BYTES
        {
            return None;
        }

        let offset = board.ram(base, stride * height).or_else(|| {
            // Some handoffs use the linear kernel mapping for video.
            let virt = word(args, 8);
            if virt >> 48 != 0xffff {
                return None;
            }
            let physical = word(args, 16).checked_add(base.checked_sub(virt)?)?;
            board.ram(physical, stride * height)
        })?;
        Some(Self {
            offset,
            stride,
            width,
            height,
            depth,
        })
    }

    fn image(self, ram: &GuestMemory) -> Result<Vec<u8>> {
        let mut row = vec![0; self.width * 4];
        let mut rgb = Vec::with_capacity(self.width * self.height * 3);

        for line in 0..self.height {
            ram.read_at(self.offset + (self.stride * line) as u64, &mut row)?;
            for pixel in row.chunks_exact(4) {
                if self.depth == 32 {
                    rgb.extend_from_slice(&[pixel[2], pixel[1], pixel[0]]);
                } else {
                    let packed = u32::from_le_bytes(pixel.try_into()?);
                    rgb.extend_from_slice(&[
                        (packed >> 22) as u8,
                        (packed >> 12) as u8,
                        (packed >> 2) as u8,
                    ]);
                }
            }
        }

        Ok(rgb)
    }
}

pub(super) struct Capture {
    dir: PathBuf,
    attempt: usize,
    video: Option<Video>,
    finished_probe: bool,
    last_x0: u64,
    kernel_seen: bool,
    candidate: Option<u64>,
    next: Instant,
    last: Vec<u8>,
    count: usize,
    failed: bool,
}

impl Capture {
    pub fn new(dir: PathBuf, attempt: usize) -> Self {
        Self {
            dir,
            attempt,
            video: None,
            finished_probe: false,
            last_x0: 0,
            kernel_seen: false,
            candidate: None,
            next: Instant::now(),
            last: Vec::new(),
            count: 0,
            failed: false,
        }
    }

    // A linked block may have consumed x0 before the first high-VA dispatch.
    // Probe saved argument registers once, using the guest's current mapping.
    pub fn kernel_entry(&mut self, ram: &GuestMemory, mmu: &Mmu, registers: &[u64]) {
        if self.kernel_seen || self.finished_probe {
            return;
        }
        self.kernel_seen = true;
        let mut mapped_registers = 0;
        // The frame stores SP after x0 through x30.
        for &address in registers.iter().take(31) {
            if address == 0 || !address.is_multiple_of(BOOT_ARGS_ALIGN as u64) {
                continue;
            }
            let physical_address = if address >> 48 == 0xffff {
                let Ok(physical_address) = mmu.walk(ram, address, false, Access::Read) else {
                    continue;
                };
                physical_address
            } else {
                address
            };
            let Some(offset) = mmu.board.ram(physical_address, BOOT_ARGS_BYTES) else {
                continue;
            };
            mapped_registers += 1;
            if let Some((args, root)) = descriptor(mmu.board, ram, offset)
                && plausible_tree(ram, root)
            {
                self.candidate = Some(offset);
                if Video::parse(mmu.board, &args).is_some() {
                    self.handoff(mmu.board, ram, offset);
                    break;
                }
            }
        }
        eprintln!(
            "VMApple | boot_args kernel entry mapped_registers={mapped_registers} candidate={}",
            self.candidate.is_some()
        );
    }

    pub fn observe(&mut self, board: Board, ram: &GuestMemory, x0: u64, userspace: bool) {
        if self.finished_probe {
            return;
        }
        if userspace {
            self.finished_probe = true;
            // Re-read in case iBoot filled the Video fields in place.
            let saved = self.candidate.filter(|&offset| {
                descriptor(board, ram, offset).is_some_and(|(_, root)| plausible_tree(ram, root))
            });
            let offset = saved
                .filter(|&offset| {
                    descriptor(board, ram, offset)
                        .is_some_and(|(args, _)| Video::parse(board, &args).is_some())
                })
                .or_else(|| find_descriptor(board, ram))
                .or(saved);
            if let Some(offset) = offset {
                self.handoff(board, ram, offset);
            } else {
                eprintln!(
                    "VMApple | framebuffer unavailable: no unique validated boot_args by XNU userspace"
                );
            }
            return;
        }

        if x0 == self.last_x0 || !x0.is_multiple_of(8) {
            return;
        }
        self.last_x0 = x0;
        if let Some(offset) = board.ram(x0, BOOT_ARGS_BYTES)
            && let Some((args, root)) = descriptor(board, ram, offset)
            && plausible_tree(ram, root)
        {
            self.candidate = Some(offset);
            if Video::parse(board, &args).is_some() {
                self.handoff(board, ram, offset);
            }
        }
    }

    fn handoff(&mut self, board: Board, ram: &GuestMemory, offset: u64) {
        let Some((args, _)) = descriptor(board, ram, offset) else {
            return;
        };

        let mut line = [0; 1024];
        if board.ram(board.base + offset, 108 + line.len()).is_some()
            && ram.read_at(offset + 108, &mut line).is_ok()
        {
            let command = line.split(|&byte| byte == 0).next().unwrap_or_default();
            let flag = |prefix: &[u8]| {
                let mut arguments = command.split(u8::is_ascii_whitespace);
                arguments.any(|arg| arg.starts_with(prefix))
            };
            eprintln!(
                "VMApple | boot_args source={} ramdisk={} root_dmg={} recovery_arg={} restore_arg={}",
                if self.candidate == Some(offset) {
                    "register"
                } else {
                    "RAM scan"
                },
                flag(b"rd=md"),
                flag(b"root-dmg=") || flag(b"rp=file://"),
                flag(b"-recovery") || flag(b"recovery-boot-mode="),
                flag(b"-restore")
            );
        }

        self.video = Video::parse(board, &args);
        self.finished_probe = true;
        eprintln!(
            "VMApple | boot video {}x{} stride={} depth={} base={:#x} capture={}",
            word(&args, 64),
            word(&args, 72),
            word(&args, 56),
            args[80],
            word(&args, 40),
            if self.video.is_some() {
                "enabled"
            } else if word(&args, 40) == 0 {
                "unavailable (no boot display)"
            } else {
                "unavailable (unsupported format or range)"
            }
        );
    }

    pub fn count(&self) -> usize {
        self.count
    }

    pub fn sample(&mut self, ram: &GuestMemory, final_frame: bool) {
        let Some(video) = self.video else {
            return;
        };
        if self.failed
            || (!final_frame && (self.count >= MAX_SAMPLES || Instant::now() < self.next))
        {
            return;
        }

        self.next = Instant::now() + SAMPLE_INTERVAL;
        if let Err(err) = self.save(video, ram, final_frame) {
            self.failed = true;
            eprintln!("VMApple | framebuffer capture disabled: {err:#}");
        }
    }

    fn save(&mut self, video: Video, ram: &GuestMemory, final_frame: bool) -> Result<()> {
        let rgb = video.image(ram)?;
        if self.last == rgb {
            return Ok(());
        }

        let suffix = if final_frame {
            "final".to_owned()
        } else {
            format!("{:03}", self.count)
        };
        let name = format!("boot-{}-{suffix}.png", self.attempt);
        let file = File::create_new(self.dir.join(&name))?;
        let mut output = BufWriter::new(file);
        {
            let mut encoder =
                png::Encoder::new(&mut output, video.width as u32, video.height as u32);
            encoder.set_color(png::ColorType::Rgb);
            encoder.set_depth(png::BitDepth::Eight);
            encoder.set_compression(png::Compression::Fast);
            let mut writer = encoder.write_header()?;
            writer.write_image_data(&rgb)?;
            writer.finish()?;
        }
        output.flush()?;
        eprintln!(
            "VMApple | framebuffer {name} uniform={}",
            rgb.chunks_exact(3).all(|pixel| pixel == &rgb[..3])
        );
        self.last = rgb;
        self.count += 1;
        Ok(())
    }
}

fn descriptor(
    board: Board,
    ram: &GuestMemory,
    offset: u64,
) -> Option<([u8; BOOT_ARGS_BYTES], u64)> {
    let mut args = [0; BOOT_ARGS_BYTES];
    ram.read_at(offset, &mut args).ok()?;
    let physical_base = word(&args, 16);
    let virtual_base = word(&args, 8);
    let size = word(&args, 24);
    let tree_address = word(&args, 96);
    let tree_size = u32::from_le_bytes(args[104..108].try_into().ok()?) as usize;
    if !matches!(args[..4], [1 | 2, 0, 1 | 2, 0])
        || virtual_base >> 48 != 0xffff
        || !virtual_base.is_multiple_of(4096)
        || !physical_base.is_multiple_of(4096)
        || size == 0
        || board.ram(physical_base, size as usize).is_none()
        || board.ram(word(&args, 32), 0).is_none()
        || !(8..=16 << 20).contains(&tree_size)
    {
        return None;
    }

    let tree = if tree_address >> 48 == 0xffff {
        physical_base.checked_add(tree_address.checked_sub(virtual_base)?)?
    } else {
        tree_address
    };
    let tree_offset = board.ram(tree, tree_size)?;
    Some((args, tree_offset))
}

fn plausible_tree(ram: &GuestMemory, root: u64) -> bool {
    matches!(ram.read_plain::<u32>(root), Ok(1..=4096))
        && matches!(ram.read_plain::<u32>(root + 4), Ok(1..=4096))
}

// boot_args is naturally aligned, not necessarily page aligned. Scan chunks
// once, at the first return to userspace. Reject conflicting video descriptors.
// Only look for ABI headers, never pixel patterns.
fn find_descriptor(board: Board, ram: &GuestMemory) -> Option<u64> {
    let mut chunk = vec![0u8; SCAN_CHUNK_BYTES];
    let mut found = None;
    let mut video = None;
    let mut valid = 0;
    let mut candidates = 0;
    let mut tree_rejected = 0;
    let mut conflicting = false;
    let last_offset = board.size.checked_sub(BOOT_ARGS_BYTES)?;
    for base in (0..=last_offset).step_by(chunk.len()) {
        let bytes = chunk.len().min(board.size - base);
        ram.read_at(base as u64, &mut chunk[..bytes]).ok()?;
        for (index, header) in chunk[..bytes].chunks_exact(BOOT_ARGS_ALIGN).enumerate() {
            if !matches!(header[..4], [1 | 2, 0, 1 | 2, 0]) {
                continue;
            }
            let offset = base + index * BOOT_ARGS_ALIGN;
            if offset > last_offset {
                break;
            }
            candidates += 1;
            if candidates > SCAN_HEADER_LIMIT {
                eprintln!("VMApple | boot_args scan header limit exceeded");
                return None;
            }
            let offset = offset as u64;
            let Some((args, root)) = descriptor(board, ram, offset) else {
                continue;
            };
            if !plausible_tree(ram, root) {
                tree_rejected += 1;
                continue;
            }
            valid += 1;
            found = Some(offset);
            if let Some(parsed) = Video::parse(board, &args) {
                if video.is_some_and(|(_, previous)| previous != parsed) {
                    conflicting = true;
                }
                video = Some((offset, parsed));
            }
        }
    }
    eprintln!(
        "VMApple | boot_args scan headers={candidates} tree_rejected={tree_rejected} validated={valid} video={} conflict={conflicting}",
        video.is_some()
    );
    match video {
        Some((offset, _)) if !conflicting => Some(offset),
        None if valid == 1 => found,
        _ => None,
    }
}

fn word(args: &[u8; BOOT_ARGS_BYTES], start: usize) -> u64 {
    u64::from_le_bytes(args[start..start + 8].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padded_boot_video_and_invalid_ranges() {
        let board = Board::apple(65536);
        let ram = GuestMemory::allocate(board.size);
        let mut args = [0u8; BOOT_ARGS_BYTES];
        for (off, n) in [
            (40, board.base + 4096),
            (56, 80),
            (64, 16),
            (72, 16),
            (80, 32),
        ] {
            args[off..off + 8].copy_from_slice(&n.to_le_bytes());
        }
        ram.write_at(4096 + 80, &[1, 2, 3, 255]).unwrap();
        let video = Video::parse(board, &args).unwrap();
        assert_eq!(&video.image(&ram).unwrap()[48..51], &[3, 2, 1]);
        args[40..48].copy_from_slice(&(board.base + 65532).to_le_bytes());
        assert!(Video::parse(board, &args).is_none());
        args[72..80].fill(255);
        assert!(Video::parse(board, &args).is_none());
    }

    #[test]
    fn captures_only_validated_and_changed_frames() {
        let board = Board::apple(65536);
        let ram = GuestMemory::allocate(board.size);
        let mut args = [0u8; BOOT_ARGS_BYTES];
        args[..4].copy_from_slice(&[2, 0, 2, 0]);
        for (off, n) in [
            (8, 0xfffffe0000000000),
            (16, board.base),
            (24, 32768),
            (32, board.base + 8192),
            (40, board.base + 32768),
            (56, 64),
            (64, 16),
            (72, 16),
            (80, 32),
            (96, 0xfffffe0000004000),
            (104, 4096),
        ] {
            args[off..off + 8].copy_from_slice(&n.to_le_bytes());
        }
        ram.write_plain(0x4000, &5u32).unwrap();
        ram.write_plain(0x4004, &3u32).unwrap();
        let mut partial = args;
        partial[40..48].fill(0);
        ram.write_at(4088, &args).unwrap();
        assert_eq!(find_descriptor(board, &ram), Some(4088));
        let mut saved = Capture::new(PathBuf::new(), 1);
        let mmu = Mmu {
            board,
            ..Default::default()
        };
        saved.kernel_entry(&ram, &mmu, &[0, 0, board.base + 4088]);
        assert_eq!(saved.video.unwrap().offset, 32768);
        ram.write_at(4088, &[0; BOOT_ARGS_BYTES]).unwrap();
        ram.write_at(4096, &partial).unwrap();
        let mut probe = Capture::new(PathBuf::new(), 1);
        probe.observe(board, &ram, board.base + 4096, false);
        assert!(probe.video.is_none() && !probe.finished_probe);

        ram.write_at(4096, &args).unwrap();
        probe.observe(board, &ram, 0, true);
        assert_eq!(probe.video.unwrap().offset, 32768);
        assert_eq!(find_descriptor(board, &ram), Some(4096));
        ram.write_at(8192, &args).unwrap();
        assert_eq!(find_descriptor(board, &ram), Some(8192));
        ram.write_plain(8192 + 40, &(board.base + 40960)).unwrap();
        assert_eq!(find_descriptor(board, &ram), None);
        ram.write_at(8192, &partial).unwrap();
        assert_eq!(find_descriptor(board, &ram), Some(4096));
        let mut mapped = args;
        mapped[40..48].copy_from_slice(&0xfffffe0000008000u64.to_le_bytes());
        assert_eq!(Video::parse(board, &mapped).unwrap().offset, 32768);
        let dir = std::env::temp_dir().join(format!("mago-capture-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let mut capture = Capture::new(dir.clone(), 1);
        capture.observe(board, &ram, board.base + 4096, false);
        capture.sample(&ram, false);
        capture.sample(&ram, true);
        assert_eq!(capture.count, 1);

        ram.write_at(32768, &[1, 2, 3, 255]).unwrap();
        capture.sample(&ram, true);
        let mut decoder = png::Decoder::new(File::open(dir.join("boot-1-final.png")).unwrap())
            .read_info()
            .unwrap();
        let mut buf = vec![0; decoder.output_buffer_size()];
        decoder.next_frame(&mut buf).unwrap();
        assert_eq!(&buf[..3], &[3, 2, 1]);
        drop(decoder);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
