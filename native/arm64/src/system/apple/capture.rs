//! iBoot owns the installed-boot memory layout. Find the framebuffer through
//! the boot args at kernel handoff or the first return to userspace.

mod preview;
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
        // XNU initialize_screen uses bit 0 to mark a physical address.
        let raw = word(args, 40);
        let base = if raw & 1 != 0 { raw & !3 } else { raw };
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

    fn image(self, ram: &GuestMemory, pages: &[u64]) -> Result<Vec<u8>> {
        let mut row = vec![0; self.width * 4];
        let mut rgb = Vec::with_capacity(self.width * self.height * 3);

        for line in 0..self.height {
            let start = self.stride * line;
            if pages.is_empty() {
                ram.read_at(self.offset + start as u64, &mut row)?;
            } else {
                let mut pos = (self.offset & 4095) as usize + start;
                let mut rest = &mut row[..];
                while !rest.is_empty() {
                    let page = *pages
                        .get(pos / 4096)
                        .ok_or_else(|| anyhow::anyhow!("incomplete scanout map"))?;
                    let within = pos % 4096;
                    let len = rest.len().min(4096 - within);
                    ram.read_at(page + within as u64, &mut rest[..len])?;
                    rest = &mut rest[len..];
                    pos += len;
                }
            }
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

// The window owns at most one queued RGB snapshot. It never references guest
// RAM. Closing an interactive window requests a supervised shutdown.
type Preview = std::sync::mpsc::SyncSender<(Video, Vec<u8>, u64)>;

fn preview(video: Video, input: Option<super::input::PreviewInput>) -> std::io::Result<Preview> {
    let (sender, receiver) = std::sync::mpsc::sync_channel::<(Video, Vec<u8>, u64)>(1);
    std::thread::Builder::new()
        .name("boot-video".into())
        .spawn(move || {
            use minifb::{ScaleMode, Window, WindowOptions};
            use std::sync::mpsc::RecvTimeoutError;
            let run = || -> Result<()> {
                let (mut width, mut height) = (video.width, video.height);
                let (cw, ch) = preview::fit(width, height);
                // Win32 keeps the last submitted pointer for subsequent WM_PAINT.
                // Keep its allocation alive until another frame is submitted.
                let mut pixels = vec![0u32; width * height];
                let mut audit = preview::Audit::default();
                let mut window = Window::new(
                    if input.is_some() {
                        "mago | ARM64 | Experimental guest input"
                    } else {
                        "mago | ARM64 | Boot framebuffer (view only)"
                    },
                    cw,
                    ch,
                    WindowOptions {
                        resize: true,
                        scale_mode: ScaleMode::AspectRatioStretch,
                        ..Default::default()
                    },
                )?;
                window.set_target_fps(30);
                eprintln!("VMApple | boot framebuffer window opened {width}x{height}");
                while window.is_open() {
                    match receiver.recv_timeout(Duration::from_millis(32)) {
                        Ok((current, rgb, seq)) => {
                            let changed = (width, height) != (current.width, current.height);
                            (width, height) = (current.width, current.height);
                            let _previous = if changed {
                                preview::resize(&window, width, height);
                                Some(std::mem::replace(&mut pixels, vec![0u32; width * height]))
                            } else {
                                None
                            };
                            anyhow::ensure!(
                                rgb.len() == pixels.len() * 3,
                                "boot video dimensions changed"
                            );
                            for (pixel, color) in pixels.iter_mut().zip(rgb.chunks_exact(3)) {
                                *pixel = u32::from_be_bytes([0, color[0], color[1], color[2]]);
                            }
                            window.update_with_buffer(&pixels, width, height)?;
                            audit.delivered(&window, (width, height), seq, changed, &rgb, &pixels);
                        }
                        Err(RecvTimeoutError::Timeout) => window.update(),
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                    if let Some(input) = &input {
                        input.update(&mut window, (width, height));
                    }
                }
                if let Some(input) = &input {
                    input.finish(!window.is_open());
                }
                Ok(())
            };
            if let Err(err) = run() {
                if let Some(input) = &input {
                    input.finish(false);
                }
                eprintln!("VMApple | boot framebuffer window unavailable: {err:#}");
            }
        })?;
    Ok(sender)
}

pub(super) struct Capture {
    pub watch: bool,
    pub input: Option<super::input::PreviewInput>,
    preview: Option<Preview>,
    next_preview: Instant,
    offered: u64,
    dropped: u64,
    dir: PathBuf,
    attempt: usize,
    video: Option<Video>,
    efi: Option<Video>,
    preview_dirty: bool,
    heartbeat: Instant,
    pub(super) compared: u64,
    pub(super) identical: u64,
    skipped: u64,
    conversions: u64,
    compare_us: u64,
    convert_us: u64,
    presented: Option<(Video, Vec<u8>)>,
    pages: Vec<u64>,
    pe_marker: Option<u64>,
    next_refresh: Instant,
    changes: u64,
    finished_probe: bool,
    platform_checked: bool,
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
            efi: None,
            presented: None,
            preview_dirty: true,
            heartbeat: Instant::now(),
            compared: 0,
            identical: 0,
            skipped: 0,
            conversions: 0,
            compare_us: 0,
            convert_us: 0,
            pages: Vec::new(),
            pe_marker: None,
            next_refresh: Instant::now(),
            changes: 0,
            finished_probe: false,
            platform_checked: false,
            last_x0: 0,
            kernel_seen: false,
            candidate: None,
            watch: false,
            input: None,
            preview: None,
            next_preview: Instant::now(),
            offered: 0,
            dropped: 0,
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

    // A guest-provided EFI scanout must be a complete linear RAM range.
    // Keep PE_Video independently tracked so disarming EFI resumes it.
    pub(super) fn efi_display(
        &mut self,
        board: Board,
        width: u32,
        height: u32,
        surface: Option<(u64, u32, u32, u32)>,
    ) {
        let next = surface.and_then(|(base, length, stride, depth)| {
            if !matches!(depth, 30 | 32)
                || !base.is_multiple_of(4)
                || !stride.is_multiple_of(64)
                || stride.checked_mul(height)? > length
            {
                return None;
            }
            board.ram(base, length as usize)?;
            let mut args = [0; BOOT_ARGS_BYTES];
            for (at, value) in [
                (40, base),
                (56, stride.into()),
                (64, width.into()),
                (72, height.into()),
                (80, depth.into()),
            ] {
                args[at..at + 8].copy_from_slice(&value.to_le_bytes());
            }
            Video::parse(board, &args)
        });
        if next != self.efi {
            self.efi = next;
            self.last.clear();
            self.next = Instant::now();
        }
    }

    pub(super) fn present(&mut self, width: usize, height: usize, bgra: Vec<u8>) -> Vec<u8> {
        if width == 0
            || height == 0
            || width > 8192
            || height > 8192
            || width * height * 4 != bgra.len()
            || bgra.len() > MAX_FRAME_BYTES
        {
            return bgra;
        }
        let video = Video {
            width,
            height,
            stride: width * 4,
            depth: 32,
            offset: 0,
        };
        if self.presented.as_ref().map(|(v, _)| *v) != Some(video) {
            self.next = Instant::now();
            eprintln!("VMApple | framebuffer source=PVG {width}x{height}");
        } else if self.watch && !self.preview_dirty {
            // The scanout has already been consumed. Compare the full frame,
            // including cursor motion, only if this can save a conversion.
            let start = Instant::now();
            self.compared += 1;
            let same = self.presented.as_ref().is_some_and(|(_, old)| *old == bgra);
            self.compare_us += start.elapsed().as_micros() as u64;
            if same {
                self.identical += 1;
                return bgra;
            }
        }
        self.preview_dirty = true;
        // The VM thread alone owns both buffers. Recycle the previous front
        // buffer only after a complete paint replaced it.
        self.presented
            .replace((video, bgra))
            .map(|(_, old)| old)
            .unwrap_or_default()
    }

    pub fn backend(&self) -> &'static str {
        if self.presented.is_some() {
            return "PVG";
        }
        if self.efi.is_some() {
            return "EFI";
        }
        match (self.video, self.pe_marker) {
            (None, _) => "unavailable",
            (Some(_), Some(_)) => "PE_Video",
            _ => "boot_args",
        }
    }

    // Follow the validated platform descriptor across display mode changes.
    // Re-walk its pages even when the kernel VA hasn't changed. Never hunt
    // through userspace memory for something resembling a screen.
    fn refresh(&mut self, board: Board, ram: &GuestMemory, mmu: Option<&Mmu>) {
        let Some(marker) = self.pe_marker else { return };
        let now = Instant::now();
        if now < self.next_refresh {
            return;
        }
        self.next_refresh = now + Duration::from_secs(1);
        let (video, pages) = match platform_video(board, ram, mmu, marker) {
            Some((v, p)) => (Some(v), p),
            None => (None, Vec::new()),
        };
        if self.video == video && self.pages == pages {
            return;
        }
        self.pages = pages;
        self.video = video;
        self.last.clear();
        self.next = now;
        self.changes += 1;
        if self.changes <= 16 || self.changes.is_power_of_two() {
            if let Some(v) = video {
                eprintln!(
                    "VMApple | framebuffer remap #{} {}x{} stride={} depth={}",
                    self.changes, v.width, v.height, v.stride, v.depth
                );
            } else {
                eprintln!("VMApple | framebuffer suspended, PE_Video no longer mapped");
            }
        }
    }

    pub fn observe(
        &mut self,
        board: Board,
        ram: &GuestMemory,
        x0: u64,
        userspace: bool,
        mmu: Option<&Mmu>,
    ) {
        if userspace && !self.platform_checked {
            // A valid iBoot framebuffer can remain mapped long after the
            // kernel changes its display. Resolve PE_Video once even if we
            // already captured the initial buffer from a register.
            self.platform_checked = true;
            self.finished_probe = true;
            let mut pe_video = None;
            let mut marker = None;
            let scanned = scan_handoff(board, ram, mmu, &mut pe_video, &mut marker);
            if self.video.is_none() {
                let saved = self.candidate.filter(|&offset| {
                    descriptor(board, ram, offset)
                        .is_some_and(|(_, root)| plausible_tree(ram, root))
                });
                if let Some(offset) = scanned.or(saved) {
                    self.handoff(board, ram, offset);
                }
            }
            if let Some((video, pages)) = pe_video {
                // Refuse conflicting initial sources. Once correlated,
                // follow this descriptor across later remaps.
                if self.video.is_none_or(|v| v.offset == video.offset) {
                    self.pages = pages;
                    self.video = Some(video);
                    self.pe_marker = marker;
                    self.next = Instant::now();
                    self.last.clear();
                    eprintln!(
                        "VMApple | framebuffer source=PE_Video {}x{} stride={} depth={}",
                        video.width, video.height, video.stride, video.depth
                    );
                } else {
                    eprintln!("VMApple | framebuffer sources disagree, retaining boot_args");
                }
            } else if self.video.is_none() {
                eprintln!(
                    "VMApple | framebuffer unavailable: no unique mapped boot video or PE_Video by XNU userspace"
                );
            }
            return;
        }
        if self.finished_probe {
            if userspace {
                self.refresh(board, ram, mmu);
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
        let Some(video) = self
            .presented
            .as_ref()
            .map(|(v, _)| *v)
            .or(self.efi)
            .or(self.video)
        else {
            return;
        };
        let now = Instant::now();
        let save = !self.failed
            && !self.dir.as_os_str().is_empty()
            && (final_frame || (self.count < MAX_SAMPLES * 2 && now >= self.next));
        let due = self.watch && !final_frame && now >= self.next_preview;
        let show = due && (self.presented.is_none() || self.preview_dirty || now >= self.heartbeat);
        if due {
            self.next_preview =
                now + Duration::from_millis(if self.input.is_some() { 80 } else { 200 });
            self.skipped += u64::from(!show);
        }
        if final_frame || (due && (self.skipped + self.offered).is_multiple_of(256)) {
            eprintln!(
                "VMApple | TSS58 preview identical={} skipped={} conversions={} compare_us={} convert_us={} offered={} dropped={}",
                self.identical,
                self.skipped,
                self.conversions,
                self.compare_us,
                self.convert_us,
                self.offered,
                self.dropped
            );
        }
        if !save && !show {
            return;
        }
        if save {
            // Reserve the second half of the budget for late UI activity.
            self.next = now
                + if self.count >= MAX_SAMPLES {
                    Duration::from_secs(30)
                } else {
                    SAMPLE_INTERVAL
                };
        }
        let rgb = if let Some((_, bgra)) = &self.presented {
            let start = Instant::now();
            let mut rgb = Vec::with_capacity(video.width * video.height * 3);
            for p in bgra.chunks_exact(4) {
                rgb.extend_from_slice(&[p[2], p[1], p[0]]);
            }
            self.conversions += 1;
            self.convert_us += start.elapsed().as_micros() as u64;
            rgb
        } else {
            match video.image(ram, if self.efi.is_some() { &[] } else { &self.pages }) {
                Ok(rgb) => rgb,
                Err(err) => {
                    self.failed = true;
                    self.watch = false;
                    self.preview = None;
                    eprintln!("VMApple | boot framebuffer read failed: {err:#}");
                    return;
                }
            }
        };
        if show {
            if self.preview.is_none() {
                match preview(video, self.input.clone()) {
                    Ok(sender) => self.preview = Some(sender),
                    Err(err) => {
                        self.watch = false;
                        eprintln!("VMApple | boot framebuffer thread failed: {err}");
                    }
                }
            }
            if let Some(sender) = self.preview.clone() {
                // Only clone when a numbered PNG is due as well.
                if save {
                    self.record(video, rgb.clone(), final_frame);
                }
                self.offered += 1;
                match sender.try_send((video, rgb, self.offered)) {
                    Ok(()) => {
                        self.preview_dirty = false;
                        self.heartbeat = now + Duration::from_secs(2);
                    }
                    Err(std::sync::mpsc::TrySendError::Full(_)) => self.dropped += 1,
                    Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                        self.watch = false;
                        self.preview = None;
                        eprintln!("VMApple | tss57_preview_disconnected seq={}", self.offered);
                    }
                }
                if self.offered.is_multiple_of(128) || self.offered <= 3 {
                    eprintln!(
                        "VMApple | tss57_queue offered={} full={}",
                        self.offered, self.dropped
                    );
                }
                return;
            }
        }
        if save {
            self.record(video, rgb, final_frame);
        }
    }

    fn record(&mut self, video: Video, rgb: Vec<u8>, final_frame: bool) {
        if let Err(err) = self.save(video, rgb, final_frame) {
            self.failed = true;
            eprintln!("VMApple | framebuffer capture disabled: {err:#}");
        }
    }

    fn save(&mut self, video: Video, rgb: Vec<u8>, final_frame: bool) -> Result<()> {
        if self.last == rgb && !final_frame {
            return Ok(());
        }
        let suffix = if final_frame {
            "final".to_owned()
        } else {
            format!("{:03}", self.count)
        };
        let name = if self.attempt == 0 {
            format!("restore-{suffix}.png")
        } else {
            format!("boot-{}-{suffix}.png", self.attempt)
        };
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

// ARM PE_init_platform copies Boot_Video into PE_state with reordered
// fields and this fixed pixel-format string. This survives the iBoot
// handoff even if XNU has already reclaimed the original boot arguments.
const PE_FORMAT: &[u8] = b"BBBBBBBBGGGGGGGGRRRRRRRR\0";
fn platform_video(
    board: Board,
    ram: &GuestMemory,
    mmu: Option<&Mmu>,
    marker: u64,
) -> Option<(Video, Vec<u64>)> {
    let start = marker.checked_sub(48)?;
    board.ram(board.base.checked_add(start)?, 144)?;
    let mut pe = [0u8; 144];
    ram.read_at(start, &mut pe).ok()?;
    if !pe[48..].starts_with(PE_FORMAT) || pe[128] > 3 || !(1..=4).contains(&pe[129]) {
        return None;
    }
    let field = |at: usize| u64::from_le_bytes(pe[at..at + 8].try_into().unwrap());
    if !matches!(field(32), 30 | 32) || field(112) != 0 {
        return None;
    }
    let len = usize::try_from(field(8).checked_mul(field(24))?).ok()?;
    if len == 0 || len > MAX_FRAME_BYTES || (field(120) != 0 && field(120) < len as u64) {
        return None;
    }
    let mut args = [0; BOOT_ARGS_BYTES];
    let base = field(0);
    args[56..88].copy_from_slice(&pe[8..40]);
    if base >> 48 != 0xffff {
        args[40..48].copy_from_slice(&base.to_le_bytes());
        return Some((Video::parse(board, &args)?, Vec::new()));
    }
    // A virtually contiguous scanout can span disjoint guest RAM pages.
    // Validate geometry first, then each mapping including both partial
    // endpoints. Keep the linear fast path when all offsets are adjacent.
    let mmu = mmu?;
    let va = base & !3;
    let within = va & 4095;
    args[40..48].copy_from_slice(&board.base.to_le_bytes());
    let mut video = Video::parse(board, &args)?;
    let count = (within as usize + len).div_ceil(4096);
    let mut pages = Vec::with_capacity(count);
    for i in 0..count {
        let address = (va & !4095).checked_add((i * 4096) as u64)?;
        let pa = mmu.walk(ram, address, false, Access::Read).ok()?;
        pages.push(board.ram(pa, 4096)?);
    }
    video.offset = pages[0] + within;
    if pages.windows(2).all(|pair| pair[0] + 4096 == pair[1]) {
        pages = Vec::new();
    }
    Some((video, pages))
}

#[cfg(test)]
fn find_descriptor(board: Board, ram: &GuestMemory) -> Option<u64> {
    scan_handoff(board, ram, None, &mut None, &mut None)
}

// boot_args is naturally aligned, not necessarily page aligned. Scan chunks
// once, at the first return to userspace. Reject conflicting video descriptors.
// Only look for ABI headers, never pixel patterns.
fn scan_handoff(
    board: Board,
    ram: &GuestMemory,
    mmu: Option<&Mmu>,
    pe_video: &mut Option<(Video, Vec<u64>)>,
    pe_marker: &mut Option<u64>,
) -> Option<u64> {
    let mut pe_count = 0;
    let mut pe_conflict = false;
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
            if header == &PE_FORMAT[..8] && pe_count < 4096 {
                pe_count += 1;
                if let Some(current) =
                    platform_video(board, ram, mmu, (base + index * BOOT_ARGS_ALIGN) as u64)
                {
                    if pe_video.as_ref().is_some_and(|prior| prior != &current) {
                        pe_conflict = true
                    }
                    *pe_video = Some(current);
                    *pe_marker = Some((base + index * BOOT_ARGS_ALIGN) as u64);
                }
            }
            if !matches!(header[..4], [1 | 2, 0, 1 | 2, 0]) {
                continue;
            }
            let offset = base + index * BOOT_ARGS_ALIGN;
            if offset > last_offset {
                break;
            }
            candidates += 1;
            if candidates > SCAN_HEADER_LIMIT {
                *pe_video = None;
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
    if pe_conflict || pe_count >= 4096 || conflicting {
        *pe_video = None;
    }
    eprintln!(
        "VMApple | PE_Video scan mapped={} conflict={pe_conflict} limit={}",
        pe_video.is_some(),
        pe_count >= 4096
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
    fn efi_scanout_is_bounded_and_reversible() {
        let board = Board::apple(65536);
        let mut c = Capture::new(PathBuf::new(), 1);
        for bad in [
            (board.base, 1023, 64, 32),
            (board.base + 65536, 1024, 64, 32),
            (board.base, 1024, 64, 16),
            (board.base, 1024, 32, 32),
        ] {
            c.efi_display(board, 16, 16, Some(bad));
            assert_eq!(c.backend(), "unavailable");
        }
        c.efi_display(board, 16, 16, Some((board.base, 1024, 64, 32)));
        assert_eq!(c.backend(), "EFI");
        c.efi_display(board, 16, 16, None);
        assert_eq!(c.backend(), "unavailable");
    }
    #[test]
    fn platform_video_fallback_requires_unique_mapped_surface() {
        let board = Board::apple(65536);
        let ram = GuestMemory::allocate(board.size);
        let mut pe = [0u8; 144];
        for (off, n) in [
            (0, board.base + 32769),
            (8, 64),
            (16, 16),
            (24, 16),
            (32, 32),
        ] {
            pe[off..off + 8].copy_from_slice(&n.to_le_bytes());
        }
        pe[48..48 + PE_FORMAT.len()].copy_from_slice(PE_FORMAT);
        pe[129] = 1;
        ram.write_at(4096, &pe).unwrap();
        let mut capture = Capture::new(PathBuf::new(), 1);
        capture.observe(board, &ram, 0, true, None);
        assert_eq!(capture.video.unwrap().offset, 32768);
        let mut early = Capture::new(PathBuf::new(), 1);
        early.video = capture.video;
        early.finished_probe = true;
        early.observe(board, &ram, 0, true, None);
        assert_eq!(early.backend(), "PE_Video");
        pe[..8].copy_from_slice(&(board.base + 40960).to_le_bytes());
        ram.write_at(8192, &pe).unwrap();
        let mut ambiguous = Capture::new(PathBuf::new(), 1);
        ambiguous.observe(board, &ram, 0, true, None);
        assert!(ambiguous.video.is_none());
        ram.write_at(4096, &pe).unwrap();
        capture.observe(board, &ram, 0, true, None);
        assert_eq!(capture.video.unwrap().offset, 40960);
        early.observe(board, &ram, 0, true, None);
        assert_eq!(early.video, capture.video);
        assert_eq!(capture.backend(), "PE_Video");
        ram.write_at(4096 + 24, &[0; 8]).unwrap();
        capture.next_refresh = Instant::now();
        capture.observe(board, &ram, 0, true, None);
        assert!(capture.video.is_none());
        ram.write_at(4096, &pe).unwrap();
        capture.next_refresh = Instant::now();
        capture.observe(board, &ram, 0, true, None);
        assert_eq!(capture.video.unwrap().offset, 40960);
        pe[49] = 0;
        ram.write_at(8192, &pe).unwrap();
        assert!(platform_video(board, &ram, None, 8192 + 48).is_none());
    }

    #[test]
    fn disjoint_scanout_handles_split_rows_and_missing_pages() {
        let ram = GuestMemory::allocate(16384);
        let video = Video {
            offset: 12284,
            stride: 64,
            width: 16,
            height: 16,
            depth: 32,
        };
        ram.write_at(12284, &[1, 2, 3, 0]).unwrap();
        ram.write_at(4096, &[4, 5, 6, 0]).unwrap();
        let image = video.image(&ram, &[8192, 4096]).unwrap();
        assert_eq!(&image[..6], &[3, 2, 1, 6, 5, 4]);
        assert!(video.image(&ram, &[8192]).is_err());
    }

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
        assert_eq!(&video.image(&ram, &[]).unwrap()[48..51], &[3, 2, 1]);
        args[40..48].copy_from_slice(&(board.base + 65532).to_le_bytes());
        assert!(Video::parse(board, &args).is_none());
        args[72..80].fill(255);
        assert!(Video::parse(board, &args).is_none());
    }

    #[test]
    fn preview_preserves_motion_and_retries_full_queue() {
        let ram = GuestMemory::allocate(16384);
        let mut c = Capture::new(PathBuf::new(), 1);
        c.watch = true;
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        c.preview = Some(tx);
        let first = vec![1, 2, 3, 255, 0, 0, 0, 255];
        let moved = vec![0, 0, 0, 255, 1, 2, 3, 255];
        let tick = |c: &mut Capture| {
            c.next_preview = Instant::now();
            c.sample(&ram, false);
        };
        c.present(2, 1, first.clone());
        tick(&mut c);
        assert_eq!(c.present(2, 1, first.clone()), first);
        tick(&mut c);
        assert_eq!(
            (c.compared, c.identical, c.skipped, c.conversions),
            (1, 1, 1, 1)
        );
        c.present(2, 1, moved);
        tick(&mut c);
        assert_eq!(c.dropped, 1);
        assert_eq!(rx.try_recv().unwrap().1, [3, 2, 1, 0, 0, 0]);
        tick(&mut c);
        assert_eq!(rx.try_recv().unwrap().1, [0, 0, 0, 3, 2, 1]);
        c.heartbeat = Instant::now();
        tick(&mut c);
        assert!(rx.try_recv().is_ok());
    }

    #[test]
    fn scanout_requires_a_complete_bgra_image() {
        let mut c = Capture::new(PathBuf::new(), 1);
        c.present(2, 1, vec![0; 7]);
        assert_eq!(c.backend(), "unavailable");
        c.present(2, 1, vec![1, 2, 3, 255, 4, 5, 6, 255]);
        c.present(usize::MAX, 1, vec![]);
        assert_eq!(c.backend(), "PVG");
        assert_eq!(c.presented.unwrap().1, [1, 2, 3, 255, 4, 5, 6, 255]);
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
        probe.observe(board, &ram, board.base + 4096, false, None);
        assert!(probe.video.is_none() && !probe.finished_probe);

        ram.write_at(4096, &args).unwrap();
        probe.observe(board, &ram, 0, true, None);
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
        capture.observe(board, &ram, board.base + 4096, false, None);
        capture.sample(&ram, false);
        capture.next = Instant::now();
        capture.sample(&ram, false);
        assert_eq!(capture.count, 1);
        let mut watcher = Capture::new(PathBuf::new(), 1);
        watcher.video = capture.video;
        watcher.watch = true;
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        watcher.preview = Some(sender);
        watcher.sample(&ram, false);
        assert_eq!(receiver.try_recv().unwrap().1.len(), 16 * 16 * 3);
        assert_eq!(watcher.count, 0);
        drop(receiver);
        watcher.next_preview = Instant::now();
        watcher.sample(&ram, false);
        assert!(!watcher.watch);

        ram.write_at(32768, &[1, 2, 3, 255]).unwrap();
        capture.sample(&ram, true);
        let mut decoder = png::Decoder::new(File::open(dir.join("boot-1-final.png")).unwrap())
            .read_info()
            .unwrap();
        let mut buf = vec![0; decoder.output_buffer_size()];
        decoder.next_frame(&mut buf).unwrap();
        assert_eq!(&buf[..3], &[3, 2, 1]);
        drop(decoder);
        let mut other = Capture::new(dir.clone(), 2);
        other.video = capture.video;
        other.sample(&ram, false);
        other.sample(&ram, true);
        assert!(dir.join("boot-2-final.png").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
