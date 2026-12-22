// Local, read-only scanout. Guest pixel dimensions and client dimensions are independent.
// Both modes use the same sampler. No pixels or keyboard events are logged.
use crate::ovm_login;
use anyhow::{Context, Result};
use framebuffer::{FramebufferAccess, View, FRAMEBUFFER_SIZE, ovm_pixels::Viewport};
use input_core::{InputData, KeyboardData, MouseData};
use minifb::{InputCallback, Key, MouseButton, MouseMode, Window, WindowOptions};
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;
use std::sync::{Arc, atomic::{AtomicBool, Ordering}, mpsc};
use std::thread;
use std::time::{Duration, Instant};

const INITIAL: (usize, usize) = (1024, 768);
const STEP: usize = 127;
const PERIOD: Duration = Duration::from_millis(8);
const LENGTH: Duration = Duration::from_secs(8);
type Dirty = mesh::Receiver<Vec<video_core::DirtyRect>>;
type Sender = mesh::Sender<InputData>;
type Login = Option<mpsc::Receiver<ovm_login::Request>>;

pub(crate) enum Output {
    Monitor,
    Watch,
    Interactive(Sender, Login),
}

pub(crate) struct Display {
    done: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Drop for Display {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

pub(crate) fn start(
    access: FramebufferAccess,
    output: Output,
    dirty: Option<Dirty>,
    relay: impl FnMut() + Send + 'static,
) -> Result<Display> {
    let (ready, wait) = mpsc::sync_channel(1);
    let done = Arc::new(AtomicBool::new(false));
    let stop = done.clone();
    let worker = thread::Builder::new().name("ovm-display".into()).spawn(move || {
        let launched = || -> Result<_> {
            let view = access.view().context("mapping framebuffer")?;
            let window = match output {
                Output::Monitor => None,
                Output::Watch => Some(Desktop::open(None, None)?),
                Output::Interactive(sender, login) => Some(Desktop::open(Some(sender), login)?),
            };
            Ok((view, window))
        };
        match launched() {
            Ok((view, window)) => {
                let _ = ready.send(Ok(()));
                if let Err(e) = animate(view, window, dirty, relay, stop) {
                    eprintln!("OVM-DIRECT error {e:#}");
                }
            }
            Err(e) => { let _ = ready.send(Err(e)); }
        }
    })?;
    let handle = Display { done, worker: Some(worker) };
    wait.recv().context("display worker exited during startup")??;
    Ok(handle)
}

// Keep a single allocation alive even across mode switches. minifb's Windows
// renderer retains its last buffer address for WM_PAINT until the window closes.
struct Surface {
    words: Vec<u32>,
    row: Vec<u8>,
    size: Option<(usize, usize)>,
}

impl Surface {
    fn new() -> Self {
        Self { words: vec![0; FRAMEBUFFER_SIZE / 4], row: Vec::new(), size: None }
    }

    fn set(&mut self, size: Option<(usize, usize)>) {
        self.size = size;
        self.words.fill(0);
        self.row.resize(size.unwrap_or(INITIAL).0 * 4, 0);
    }

    fn pixels(&mut self) -> &mut [u32] {
        let (w,h) = self.size.unwrap_or(INITIAL);
        &mut self.words[..w*h]
    }

    fn copy(&mut self, view: &mut View) {
        let Some((w,h)) = self.size else { return };
        for (y, dest) in self.words[..w*h].chunks_exact_mut(w).enumerate() {
            view.ovm_raw_line(y as u16, &mut self.row);
            for (out, pixel) in dest.iter_mut().zip(self.row.chunks_exact(4)) {
                *out = u32::from_le_bytes([pixel[0], pixel[1], pixel[2], 0]);
            }
        }
    }
}

// The requested window size alone never authorizes a new framebuffer pitch.
fn parse_mode(text: &str) -> Option<(usize, usize)> {
    match text.trim() {
        "1280x720" => Some((1280,720)),
        "1280x800" => Some((1280,800)),
        "1440x900" => Some((1440,900)),
        "1600x900" => Some((1600,900)),
        "1920x1080" => Some((1920,1080)),
        _ => None,
    }
}

fn requested_mode() -> Option<(usize, usize)> {
    parse_mode(&std::fs::read_to_string("ovm-resolution").ok()?)
}

// During a custom GOP switch Mu still advertises 1024x768. Do not copy
// those rows or send pointer input while the guest changes the pitch.
struct BootGate {
    requested: Option<(usize, usize)>,
    deadline: Option<Instant>,
}

impl BootGate {
    fn new(requested: Option<(usize, usize)>, now: Instant) -> Self {
        Self { requested, deadline: Some(now + Duration::from_secs(10)) }
    }

    fn frame(&mut self, view: &mut View, now: Instant, signal: Option<&str>) -> Option<(usize, usize)> {
        let current = view.ovm_dimensions();
        let Some((w,h)) = self.requested else { return current };
        // A live device update owns its format. A blank or a not-yet-mapped
        // framebuffer stays blank, even when a boot decision has arrived.
        if !view.ovm_initial_layout() {
            if current.is_some() { self.requested = None; }
            return current;
        }
        if let Some(text) = signal {
            if text.trim() == "device" {
                self.requested = None;
                eprintln!("OVM-DIRECT retaining firmware layout");
                return current;
            }
            if parse_mode(text) == self.requested {
                self.requested = None;
                if view.ovm_confirm_boot(w,h) {
                    eprintln!("OVM-DIRECT confirmed boot console {w}x{h}");
                } else {
                    eprintln!("OVM-DIRECT ignored boot size, current device layout takes priority");
                }
                return view.ovm_dimensions();
            }
        }
        if let Some(deadline) = self.deadline {
            if now < deadline { return None; }
            // Expose firmware diagnostics, keep listening for late evidence.
            self.deadline = None;
            eprintln!("OVM-DIRECT boot mode unconfirmed after 10s; showing device layout");
        }
        current
    }
}

fn animate(
    mut view: View,
    window: Option<Desktop>,
    mut dirty: Option<Dirty>,
    mut relay: impl FnMut(),
    stop: Arc<AtomicBool>,
) -> Result<()> {
    let mode = match &window {
        Some(ui) if ui.sender.is_none() => "watch",
        Some(_) => "native",
        None => "control",
    };
    eprintln!("OVM-DIRECT ready mode={mode}");
    let mut surface = Surface::new();
    let mut window = window; // drop the window before the backing storage
    let request = if window.is_some() { requested_mode() } else { None };
    let mut boot = BootGate::new(request, Instant::now());
    let mut accelerated = false;
    let mut pending = None;
    let mut last_request = 0u64;
    let mut check = Instant::now();
    while !stop.load(Ordering::Acquire) {
        let tick = Instant::now();
        relay();
        if let Some(rx) = dirty.as_mut() {
            for _ in 0..256 {
                if rx.try_recv().is_err() { break; }
            }
        }
        let signal = if tick >= check && boot.requested.is_some() {
            std::fs::read_to_string("ovm-scanout").ok()
        } else { None };
        let firmware = boot.frame(&mut view, tick, signal.as_deref());
        let visible = window.as_ref().is_some_and(|ui| ui.drawable());
        let gpu = if visible {
            mago_gpu::scanout(&mut surface.words)
        } else if accelerated {
            surface.size
        } else {
            None
        };
        if accelerated != gpu.is_some() {
            accelerated = gpu.is_some();
            eprintln!("MAGO-GPU scanout active={accelerated}");
        }
        let current = gpu.or(firmware);
        if current != surface.size {
            if let Some((width, _)) = gpu {
                // read_display has already populated the stable minifb allocation.
                surface.size = gpu;
                surface.row.resize(width * 4, 0);
            } else {
                surface.set(current);
            }
            if let Some((w, h)) = current {
                eprintln!("OVM-DIRECT mode {w}x{h}");
            } else {
                eprintln!("OVM-DIRECT mode inactive");
            }
            if let Some(ui) = window.as_mut() { ui.mode(current, false); }
            if let Some(Meter { id, .. }) = pending.take() {
                eprintln!("OVM-DIRECT result {id} interrupted by mode change");
            }
        }
        let mut start = None;
        if tick >= check && pending.is_none() {
            check = tick + Duration::from_millis(100);
            let request = std::fs::read_to_string("ovm-sample")
                .ok().and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(0);
            if request != 0 && request != last_request {
                last_request = request;
                if current.is_some() {
                    start = Some(request);
                } else {
                    eprintln!("OVM-DIRECT result {request} no valid scanout");
                }
            }
        }
        let mut host_fallback = false;
        if current.is_some() && (visible || pending.is_some() || start.is_some()) {
            if !accelerated {
                surface.copy(&mut view);
            }

            let now = Instant::now();
            let pixels = surface.pixels();
            if let Some(id) = start {
                pending = Some(Meter::new(id, now, pixels));
            } else if let Some(meter) = pending.as_mut() {
                if now.duration_since(meter.begin) >= LENGTH {
                    meter.report(mode);
                    pending = None;
                } else {
                    meter.record(now, pixels);
                }
            }

            // Keep the raw scanout clean for measurements. Composite before
            // scaling so the pointer and the desktop use the same viewport.
            if let (Some((width, _)), Some(ui)) = (current, window.as_ref()) {
                if visible && !ui.host_override {
                    if accelerated {
                        host_fallback = !mago_gpu::composite_cursor(pixels, width);
                    } else {
                        view.ovm_composite(pixels, width);
                    }
                }
            }
        }
        if let Some(ui) = window.as_mut() {
            if !ui.update(&mut surface, host_fallback)? {
                eprintln!("OVM-DIRECT closed. The VM keeps running.");
                return Ok(());
            }
        }
        thread::sleep(PERIOD.saturating_sub(tick.elapsed()));
    }
    Ok(())
}

struct Meter {
    id: u64,
    begin: Instant,
    last: Instant,
    last_large: Instant,
    quiet: Duration,
    prev: Vec<u32>,
    gaps: Vec<Duration>,
    changes: usize,
    large: usize,
}

impl Meter {
    fn new(id: u64, now: Instant, pixels: &[u32]) -> Self {
        Self {
            id, begin: now, last: now, last_large: now, quiet: Duration::ZERO,
            prev: pixels.iter().step_by(STEP).copied().collect(),
            gaps: Vec::with_capacity(1024), changes: 0, large: 0,
        }
    }

    fn record(&mut self, now: Instant, pixels: &[u32]) {
        self.gaps.push(now - self.last);
        self.last = now;
        let mut count = 0;
        for (old, value) in self.prev.iter_mut().zip(pixels.iter().step_by(STEP)) {
            if *old != *value {
                count += 1;
                *old = *value;
            }
        }
        if count > 0 { self.changes += 1; }
        if count * 200 >= self.prev.len() {
            self.large += 1;
            self.quiet = self.quiet.max(now - self.last_large);
            self.last_large = now;
        }
    }

    fn report(&mut self, mode: &str) {
        let seconds = LENGTH.as_secs_f64();
        self.gaps.sort_unstable();
        let n = self.gaps.len();
        let p95 = self.gaps.get((n * 95).div_ceil(100).saturating_sub(1))
            .copied().unwrap_or(LENGTH);
        let quiet = self.quiet.max((self.begin + LENGTH) - self.last_large);
        eprintln!(
            "OVM-DIRECT result {} mode={} seconds=8 reads/s={:.2} changed/s={:.2} large/s={:.2} read_gap_p95_ms={:.1} longest_quiet_ms={:.1}",
            self.id, mode, n as f64 / seconds, self.changes as f64 / seconds,
            self.large as f64 / seconds, p95.as_secs_f64() * 1000., quiet.as_secs_f64() * 1000.
        );
    }
}

#[derive(Default, Clone)]
struct Keys(Rc<RefCell<Vec<(u16, bool)>>>);

impl Keys {
    fn discard_login_input(&self) -> bool {
        let mut events = self.0.borrow_mut();
        let escape = events.contains(&(1, true));
        events.clear();

        escape
    }
}

impl InputCallback for Keys {
    fn add_char(&mut self, _: u32) {}
    fn set_key_state(&mut self, key: Key, down: bool) {
        if let Some(code) = scan(key) {
            self.0.borrow_mut().push((code, down));
        }
    }
}

struct Desktop {
    window: Window,
    // Win32 keeps a pointer until the next WM_PAINT. Never resize either buffer.
    filtered: Vec<u32>,
    keys: Keys,
    held: BTreeSet<u16>,
    sender: Option<Sender>,
    login: Option<ovm_login::Gate>,
    suppressed_keys: BTreeSet<u16>,
    pointer: (u16, u16, u8),
    host_visible: bool,
    host_override: bool,
    inhibit_buttons: bool,
    title: String,
}

impl Desktop {
    fn open(sender: Option<Sender>, login: Login) -> Result<Self> {
        let options = WindowOptions {
            resize: true,
            scale_mode: minifb::ScaleMode::Center,
            ..WindowOptions::default()
        };
        let title = String::from("mago | Waiting for guest display");
        let (width, height) = requested_mode().unwrap_or(INITIAL);
        let mut window = Window::new(&title, width, height, options)
            .map_err(|e| anyhow::anyhow!("could not open native window: {e}"))?;
        window.set_target_fps(0);
        let keys = Keys::default();
        if sender.is_some() {
            window.set_input_callback(Box::new(keys.clone()));
        }
        let mut desktop = Self {
            window,
            filtered: vec![0; FRAMEBUFFER_SIZE / 4],
            keys,
            held: BTreeSet::new(),
            sender,
            login: login.map(ovm_login::Gate::new),
            suppressed_keys: BTreeSet::new(),
            pointer: (0, 0, 0),
            host_visible: true,
            host_override: false,
            inhibit_buttons: true,
            title,
        };
        desktop.title_update();
        Ok(desktop)
    }

    fn drawable(&self) -> bool {
        let (w,h) = self.window.get_size();
        w >= 2 && h >= 2
    }

    fn mode(&mut self, size: Option<(usize, usize)>, test: bool) {
        self.release();
        let kind = if self.sender.is_none() { "Installing macOS" }
            else if test { "Test | Space changes mode" }
            else if std::env::var_os("MAGO_TEMPORARY").is_some() { "Temporary" }
            else { "Persistent" };
        self.title = match size {
            Some((w,h)) => format!("mago | {kind} | {w}x{h}"),
            None => String::from("mago | Waiting for guest display"),
        };
        self.title_update();
    }

    fn title_update(&mut self) {
        let hint = match &self.login {
            Some(gate) => gate.hint(),
            None if self.sender.is_none() => "View only",
            None if self.host_override => "F10 hide host cursor",
            None => "F10 show host cursor",
        };
        self.window.set_title(&format!("{} | {hint}", self.title));
    }

    fn show_host(&mut self, visible: bool) {
        // Win32 ShowCursor uses a counter. Balance every transition exactly once.
        if self.host_visible != visible {
            self.window.set_cursor_visibility(visible);
            self.host_visible = visible;
        }
    }

    fn leave_image(&mut self) {
        self.show_host(true);
        self.inhibit_buttons = true;
        let (x, y, _) = self.pointer;
        self.mouse(x, y, 0);
    }

    fn release(&mut self) {
        let Some(sender) = &self.sender else { return };
        for code in std::mem::take(&mut self.held) {
            sender.send(InputData::Keyboard(KeyboardData { code, make: false }));
        }
        self.keys.0.borrow_mut().clear();
        self.leave_image();
    }

    fn mouse(&mut self, x: u16, y: u16, button_mask: u8) {
        let Some(sender) = &self.sender else { return };
        if (x, y, button_mask) != self.pointer {
            sender.send(InputData::Mouse(MouseData { x, y, button_mask }));
            self.pointer = (x, y, button_mask);
        }
    }

    fn update(&mut self, surface: &mut Surface, host_fallback: bool) -> Result<bool> {
        let (w,h) = surface.size.unwrap_or(INITIAL);
        // Pump messages through the same minifb API even while minimized.
        let client = self.window.get_size();
        let viewport = Viewport::fit(client, (w,h));
        let (dw,dh) = viewport.map(Viewport::size).unwrap_or((w,h));
        let pixels: &[u32] = match viewport {
            Some(v) if (dw,dh) != (w,h) => {
                v.shrink(surface.pixels(), (w,h), &mut self.filtered);
                &self.filtered[..dw*dh]
            }
            _ => surface.pixels(),
        };
        self.window.update_with_buffer(pixels, dw, dh)
            .map_err(|e| anyhow::anyhow!("window update: {e}"))?;
        if !self.window.is_open() { return Ok(false); }
        // Watch mode still pumps native paint, resize and close events.
        let Some(sender) = self.sender.as_ref() else { return Ok(true) };

        let held = u8::from(self.window.get_mouse_down(MouseButton::Left))
            | (u8::from(self.window.get_mouse_down(MouseButton::Middle)) << 1)
            | (u8::from(self.window.get_mouse_down(MouseButton::Right)) << 2);
        let visible = surface.size.is_some() && self.drawable();

        if let Some(gate) = &mut self.login {
            let pressed = self.window.get_keys();
            let escape = self.keys.discard_login_input();
            let input_held = held != 0 || !pressed.is_empty();
            let previous_hint = gate.hint();

            let send_key = |code, make| sender.send(InputData::Keyboard(KeyboardData { code, make }));
            if gate.poll(Instant::now(), escape, input_held, visible, send_key) {
                // A host key-up may have been delivered to another window.
                // Discard repeats of such keys until their next release.
                self.suppressed_keys.extend(pressed.into_iter().filter_map(scan));
                self.inhibit_buttons = true;
                self.login = None;
                self.title_update();
            } else if gate.hint() != previous_hint {
                self.title_update();
            }

            return Ok(true);
        }

        if client != self.window.get_size() || !visible || !self.window.is_active() {
            self.release();
            return Ok(true);
        }

        for (code, make) in self.keys.0.borrow_mut().drain(..) {
            if self.suppressed_keys.contains(&code) {
                if !make {
                    self.suppressed_keys.remove(&code);
                }

                continue;
            }

            let change = if make { self.held.insert(code) } else { self.held.remove(&code) };
            if change {
                sender.send(InputData::Keyboard(KeyboardData { code, make }));
            }
        }
        if self.window.is_key_pressed(Key::F10, minifb::KeyRepeat::No) {
            self.host_override = !self.host_override;
            self.title_update();
        }
        let pos = viewport
            .and_then(|v| v.mouse(self.window.get_unscaled_mouse_pos(MouseMode::Pass)?));
        let Some((x,y)) = pos else {
            self.leave_image();
            return Ok(true);
        };
        self.show_host(host_fallback || self.host_override);
        // Never start a drag in the VM because a host click began in a bar.
        if held == 0 { self.inhibit_buttons = false; }
        let buttons = if self.inhibit_buttons { 0 } else { held };
        if let Some((_, wheel)) = self.window.get_scroll_wheel() {
            if wheel != 0. {
                self.mouse(x, y, buttons | if wheel > 0. { 8 } else { 16 });
            }
        }
        self.mouse(x, y, buttons);
        Ok(true)
    }
}

impl Drop for Desktop {
    fn drop(&mut self) { self.release(); }
}

// PC set 1. Send physical keys, leaving text layout to the guest.
// F11 and F12 offer Option and Command even when the host reserves modifiers.
fn scan(key: Key) -> Option<u16> {
    use minifb::Key::*;
    Some(match key {
        Escape => 1, Key1 => 2, Key2 => 3, Key3 => 4, Key4 => 5, Key5 => 6,
        Key6 => 7, Key7 => 8, Key8 => 9, Key9 => 10, Key0 => 11,
        Minus => 12, Equal => 13, Backspace => 14, Tab => 15,
        Q => 16, W => 17, E => 18, R => 19, T => 20, Y => 21, U => 22, I => 23,
        O => 24, P => 25, LeftBracket => 26, RightBracket => 27, Enter => 28,
        LeftCtrl => 29, A => 30, S => 31, D => 32, F => 33, G => 34, H => 35,
        J => 36, K => 37, L => 38, Semicolon => 39, Apostrophe => 40, Backquote => 41,
        LeftShift => 42, Backslash => 43, Z => 44, X => 45, C => 46, V => 47,
        B => 48, N => 49, M => 50, Comma => 51, Period => 52, Slash => 53,
        RightShift => 54, NumPadAsterisk => 55, Space => 57, CapsLock => 58,
        F1 => 59, F2 => 60, F3 => 61, F4 => 62, F5 => 63, F6 => 64, F7 => 65,
        F8 => 66, F9 => 67, F10 => return None, NumLock => 69, ScrollLock => 70,
        NumPad7 => 71, NumPad8 => 72, NumPad9 => 73, NumPadMinus => 74,
        NumPad4 => 75, NumPad5 => 76, NumPad6 => 77, NumPadPlus => 78,
        NumPad1 => 79, NumPad2 => 80, NumPad3 => 81, NumPad0 => 82, NumPadDot => 83,
        F11 | LeftAlt => 56, F12 | LeftSuper => 0xe05b, RightSuper => 0xe05c,
        RightCtrl => 0xe01d, RightAlt => 0xe038, NumPadEnter => 0xe01c, NumPadSlash => 0xe035,
        Home => 0xe047, Up => 0xe048, PageUp => 0xe049, Left => 0xe04b, Right => 0xe04d,
        End => 0xe04f, Down => 0xe050, PageDown => 0xe051, Insert => 0xe052, Delete => 0xe053,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ovm_pixels_and_keys() {
        assert_eq!(scan(Key::F10), None);
        assert_eq!(scan(Key::W), Some(17));
        assert_eq!(scan(Key::Right), Some(0xe04d));
        let mut frame = vec![0; INITIAL.0 * INITIAL.1];
        let now = Instant::now();
        let mut m = Meter::new(7, now, &frame);
        frame[0] = 1;
        m.record(now + PERIOD, &frame);
        assert_eq!((m.changes, m.large), (1, 0));
        frame.fill(2);
        m.record(now + PERIOD * 2, &frame);
        assert_eq!((m.changes, m.large), (2, 1));
    }
}

// Only the stand-alone test owns a writer. The actual viewer stays read-only.
fn check_handoff(
    fb: &framebuffer::Framebuffer,
    writer: &sparse_mmap::SparseMapping,
    view: &mut View,
    surface: &mut Surface,
) -> Result<()> {
    use video_core::FramebufferFormat;
    let gop = FramebufferFormat {
        width: 1024, height: 768, bytes_per_line: 4096, offset: 0,
    };
    fb.ovm_test_initial();
    anyhow::ensure!(view.ovm_dimensions() == Some(INITIAL), "missing initial GOP mode");
    surface.set(Some(INITIAL));
    let last = 1024 * 768 - 1;
    writer.write_at(last * 4, &[0x33, 0x22, 0x11, 0])?;
    surface.copy(view);
    anyhow::ensure!(surface.pixels()[last] == 0x112233, "initial scanout read failed");

    // Mu v26.0.62 VideoChannelSendSituationUpdate. Confirm that the viewer
    // still sees *new* pixels after this message, even on a repeated handoff.
    for _ in 0..2 {
        fb.ovm_test_situation(0, 32, gop);
        anyhow::ensure!(view.ovm_dimensions() == Some(INITIAL), "Mu handoff blanked the GOP");
    }
    writer.write_at(last * 4, &[0x66, 0x55, 0x44, 0])?;
    surface.copy(view);
    anyhow::ensure!(surface.pixels()[last] == 0x445566, "stale scanout after Mu handoff");
    writer.write_at(last * 4, &[0;4])?;

    anyhow::ensure!(!view.ovm_confirm_boot(4096,2160), "out-of-range boot was accepted");
    let start = Instant::now();
    let mut normal = BootGate::new(None, start);
    anyhow::ensure!(normal.frame(view, start, None) == Some(INITIAL), "standard firmware gated");
    let mut gate = BootGate::new(Some((1920,1080)), start);
    anyhow::ensure!(gate.frame(view, start, None).is_none(), "old pitch displayed during boot");
    anyhow::ensure!(gate.frame(view, start, Some("1280x800")).is_none(), "wrong mode admitted");
    anyhow::ensure!(gate.frame(view, start, Some("1920x1080")) == Some((1920,1080)), "1080p lost");
    surface.set(Some((1920,1080)));
    let last = (1920 * 1080 - 1) * 4;
    writer.write_at(last, &[3,2,1,0])?;
    surface.copy(view);
    anyhow::ensure!(surface.pixels()[1920*1080-1] == 0x010203, "1080p pitch or extent incorrect");
    writer.write_at(last, &[0;4])?;
    fb.ovm_test_initial();
    let mut fallback = BootGate::new(Some((1280,800)), start);
    anyhow::ensure!(fallback.frame(view, start, Some("device")) == Some(INITIAL), "lost EFI fallback");
    let mut late = BootGate::new(Some((1280,800)), start);
    let after = start + Duration::from_secs(11);
    anyhow::ensure!(late.frame(view, after, None) == Some(INITIAL), "firmware diagnostics hidden");
    anyhow::ensure!(late.frame(view, after, Some("1280x800")) == Some((1280,800)), "late mode lost");
    anyhow::ensure!(view.ovm_dimensions()==Some((1280,800)), "boot mode changed");
    surface.set(Some((1280,800)));
    let last = 1280*800-1;
    writer.write_at(last*4, &[3,2,1,0])?;
    surface.copy(view);
    anyhow::ensure!(surface.pixels()[last] == 0x010203, "boot pitch or extent incorrect");
    writer.write_at(last*4, &[0;4])?;
    fb.ovm_test_mode(1280,720);
    anyhow::ensure!(view.ovm_dimensions() == Some((1280,720)), "mode switch after Mu");
    let mut live = BootGate::new(Some((1920,1080)), start);
    anyhow::ensure!(live.frame(view, start, Some("1920x1080")) == Some((1280,720)), "live mode gated");
    anyhow::ensure!(!view.ovm_confirm_boot(1600,900), "boot mode replaced live mode");
    fb.ovm_test_situation(1, 32, FramebufferFormat { bytes_per_line: 8, ..gop });
    anyhow::ensure!(view.ovm_dimensions() == Some((1280,720)), "invalid pitch replaced good mode");
    fb.ovm_test_situation(0, 32, FramebufferFormat { offset: 4096, ..gop });
    anyhow::ensure!(view.ovm_dimensions().is_none(), "non-Mu inactive output was displayed");
    anyhow::ensure!(!view.ovm_confirm_boot(1280,800), "boot mode replaced blank");
    fb.ovm_test_mode(1024,768);
    anyhow::ensure!(view.ovm_dimensions() == Some(INITIAL), "reactivation failed");
    fb.ovm_test_situation(1, 16, gop);
    anyhow::ensure!(view.ovm_dimensions().is_none(), "unsupported depth was displayed");
    println!("OVM-DIRECT Mu handoff and live pixel checks passed.");
    Ok(())
}

// Standalone exercise of the real format channel, pointer cells, view, presentation
// and input paths. No VM, firmware, network listener, disk or input logging.
pub(crate) fn demo(interactive: bool, watch: bool, login: bool) -> Result<()> {
    const MODES: [(usize,usize); 5] = [
        INITIAL, (1152,864), (1280,720), (1920,1080), (800,600)
    ];
    let mem = sparse_mmap::alloc_shared_memory(FRAMEBUFFER_SIZE, "ovm-display-test")?;
    let writer = sparse_mmap::SparseMapping::new(FRAMEBUFFER_SIZE)?;
    writer.map_file(0, FRAMEBUFFER_SIZE, &mem, 0, true)?;
    let (mut fb, mut access) = framebuffer::framebuffer(mem, FRAMEBUFFER_SIZE, 0)?;
    fb.ovm_cursors(&mut access);
    let mut view = access.view()?;
    let mut surface = Surface::new();
    check_handoff(&fb, &writer, &mut view, &mut surface)?;
    drop(writer);
    let mut shape: Vec<u8> = vec![255,1, 21,0,0,0, 21,0,0,0, 10,0,0,0, 10,0,0,0];
    for y in 0..21 {
        for x in 0..21 {
            let alpha = if (9..=11).contains(&x) || (9..=11).contains(&y) { 255 } else { 0 };
            shape.extend_from_slice(&[0x35,0xdb,0xff,alpha]);
        }
    }
    fb.ovm_publish(true, &shape);
    let mut pos = [0u8;9];
    pos[0] = 1;
    fb.ovm_publish(false, &pos);
    for &(w,h) in &MODES {
        fb.ovm_test_mode(w,h);
        let mode = view.ovm_dimensions();
        anyhow::ensure!(mode == Some((w,h)), "mode channel mismatch at {w}x{h}");
        surface.set(mode);
        surface.copy(&mut view);
        let pixels = surface.pixels();
        view.ovm_composite(pixels, w);
        anyhow::ensure!(pixels[10] == 0xffdb35, "native cursor missing");
        let mut line = [0u8; 84];
        view.read_line(0, &mut line);
        anyhow::ensure!(line[40..43] == [0x35,0xdb,0xff], "cursor missing from scanline");
        view.ovm_raw_line(0, &mut line);
        anyhow::ensure!(line == [0;84], "cursor changed raw scanout");
    }
    pos[0] = 0;
    fb.ovm_publish(false, &pos);
    let _ = view.ovm_dimensions();
    let mut line = [0u8; 84];
    view.read_line(0, &mut line);
    anyhow::ensure!(line == [0;84], "cursor failed to hide");
    println!("OVM-DIRECT 5 synthetic modes and cursor checks passed.");
    if !interactive { return Ok(()); }

    let (tx, mut rx) = mesh::channel::<InputData>();
    // A demo has no guest or credentials. Exercise the real boot lock and
    // Escape path against the same synthetic framebuffer as --ovm-watch.
    let (_login_tx, login_rx) = login.then(mpsc::channel).unzip();
    let mut ui = Desktop::open((!watch).then_some(tx), login_rx)?;
    let mut index = 0;
    fb.ovm_test_mode(INITIAL.0, INITIAL.1);
    if !watch {
        println!("Space cycles modes. Resize, click to change grid color, F10 toggles the host cursor. Esc exits.");
    }
    let mut down = false;
    loop {
        let tick = Instant::now();
        let size = view.ovm_dimensions();
        let Some((w,h)) = size else { anyhow::bail!("missing test mode") };
        if surface.size != size {
            surface.set(size);
            ui.mode(size, true);
            println!("OVM-DIRECT test mode {w}x{h}");
        }
        let pixels = surface.pixels();
        let grid = if down { 0x49d8af } else { 0x42789b };
        for (y, row) in pixels.chunks_exact_mut(w).enumerate() {
            if y < 3 || y >= h-3 || y % 64 == 0 || y == h/2 {
                row.fill(grid);
            } else {
                row.fill(0x102030);
                for pixel in row.iter_mut().step_by(64) { *pixel = grid; }
                row[..3].fill(grid);
                row[w-3..].fill(grid);
                row[w/2] = grid;
            }
        }
        view.ovm_composite(pixels, w);
        if !ui.update(&mut surface, false)? { break; }
        if watch {
            anyhow::ensure!(ui.keys.0.borrow().is_empty() && ui.held.is_empty() && ui.pointer == (0, 0, 0) && !ui.host_override, "watch window processed input");
        }
        while let Ok(event) = rx.try_recv() {
            anyhow::ensure!(!watch && ui.login.is_none(), "view-only window sent input");
            match event {
                InputData::Keyboard(k) if k.make && k.code == 1 => return Ok(()),
                InputData::Keyboard(k) if k.make && k.code == 57 => {
                    index = (index + 1) % MODES.len();
                    let (nw,nh) = MODES[index];
                    fb.ovm_test_mode(nw,nh);
                }
                InputData::Mouse(m) => {
                    down = m.button_mask & 7 != 0;
                }
                _ => {}
            }
        }
        let (mx,my,_) = ui.pointer;
        let origin = |coord: u16, dim: usize| {
            ((usize::from(coord) * (dim - 1) + 16383) / 32767) as i32 - 10
        };
        pos[0] = u8::from(ui.window.is_active() && ui.window.get_unscaled_mouse_pos(MouseMode::Pass)
            .and_then(|p| Viewport::fit(ui.window.get_size(), (w,h))?.mouse(p)).is_some());
        pos[1..5].copy_from_slice(&origin(mx,w).to_le_bytes());
        pos[5..9].copy_from_slice(&origin(my,h).to_le_bytes());
        fb.ovm_publish(false, &pos);
        thread::sleep(PERIOD.saturating_sub(tick.elapsed()));
    }
    Ok(())
}
