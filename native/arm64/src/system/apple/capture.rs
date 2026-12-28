//! iBoot owns the installed-boot memory layout. Observe x0 at the kernel
//! handoff, never guess a framebuffer address from the restore ramdisk layout.

use super::Board;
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

#[derive(Clone, Copy, Debug)]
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

        let offset = board.ram(base, stride * height)?;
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
                    rgb.extend_from_slice(&[(packed >> 22) as u8, (packed >> 12) as u8, (packed >> 2) as u8]);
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
            next: Instant::now(),
            last: Vec::new(),
            count: 0,
            failed: false,
        }
    }

    pub fn observe(&mut self, board: Board, ram: &GuestMemory, x0: u64, userspace: bool) {
        if self.finished_probe {
            return;
        }
        if userspace {
            self.finished_probe = true;
            eprintln!(
                "VMApple | framebuffer unavailable: no validated boot_args at kernel handoff"
            );
            return;
        }

        if x0 == self.last_x0 || !x0.is_multiple_of(8) {
            return;
        }

        self.last_x0 = x0;
        let Some(offset) = board.ram(x0, BOOT_ARGS_BYTES) else {
            return;
        };

        let mut args = [0; BOOT_ARGS_BYTES];
        if ram.read_at(offset, &mut args).is_err()
            || !matches!(args[..4], [1 | 2, 0, 2, 0])
            || word(&args, 16) != board.base
            || word(&args, 8) >> 48 != 0xffff
            || !(1..=board.size as u64).contains(&word(&args, 24))
            || board.ram(word(&args, 32), 1).is_none()
            || word(&args, 96) >> 48 != 0xffff
        {
            return;
        }

        self.video = Video::parse(board, &args);
        self.finished_probe = true;
        eprintln!(
            "VMApple | boot video {}x{} stride={} depth={} capture={}",
            word(&args, 64),
            word(&args, 72),
            word(&args, 56),
            args[80],
            if self.video.is_some() {
                "enabled"
            } else {
                "unavailable (empty, unsupported or outside RAM)"
            }
        );
    }

    pub fn sample(&mut self, ram: &GuestMemory, final_frame: bool) {
        let Some(video) = self.video else {
            return;
        };
        if self.failed || (!final_frame && (self.count >= MAX_SAMPLES || Instant::now() < self.next)) {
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
            let mut encoder = png::Encoder::new(&mut output, video.width as u32, video.height as u32);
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
        ] {
            args[off..off + 8].copy_from_slice(&n.to_le_bytes());
        }
        ram.write_at(4096, &args).unwrap();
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
