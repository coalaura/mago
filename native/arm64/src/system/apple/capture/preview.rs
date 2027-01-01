//! Window-thread-only preview diagnostics. Never hold guest RAM or block
//! the emulation thread on a window update.
use minifb::Window;

pub(super) fn fit(width: usize, height: usize) -> (usize, usize) {
    let scale = (1024.0 / width as f64).min(768.0 / height as f64).min(1.0);
    (
        ((width as f64 * scale) as usize).max(1),
        ((height as f64 * scale) as usize).max(1),
    )
}

// Compare every channel of this exact capture with the submitted minifb
// buffer. A sample on the client is separate and can be affected by scaling.
fn compare(rgb: &[u8], pixels: &[u32]) -> (usize, usize, Option<usize>) {
    let (mut lit, mut diff, mut probe) = (0, 0, None);
    for (i, (c, p)) in rgb.chunks_exact(3).zip(pixels.iter()).enumerate() {
        lit += usize::from(c != [0, 0, 0]);
        diff += usize::from(p.to_be_bytes()[1..] != *c);
        if probe.is_none() && c.iter().any(|&v| v >= 192) {
            probe = Some(i);
        }
    }
    (lit, diff, probe)
}

#[cfg(any(windows, test))]
fn point((w, h): (usize, usize), (cw, ch): (usize, usize), index: usize) -> Option<(i32, i32)> {
    if w == 0 || h == 0 || cw == 0 || ch == 0 || index >= w * h {
        return None;
    }
    let (dw, dh) = if w * ch > cw * h {
        (cw, cw * h / w)
    } else {
        (ch * w / h, ch)
    };
    if dw == 0 || dh == 0 {
        return None;
    }
    let x = (cw - dw) / 2 + (2 * (index % w) + 1) * dw / (2 * w);
    let y = (ch - dh) / 2 + (2 * (index / w) + 1) * dh / (2 * h);
    Some((x as i32, y as i32))
}

#[cfg(windows)]
mod native {
    use super::*;
    use std::ffi::c_void;
    type Handle = *mut c_void;
    #[repr(C)]
    #[derive(Default)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }
    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetWindowRect(hwnd: Handle, r: *mut Rect) -> i32;
        fn GetClientRect(hwnd: Handle, r: *mut Rect) -> i32;
        fn IsZoomed(hwnd: Handle) -> i32;
        fn IsIconic(hwnd: Handle) -> i32;
        fn SetWindowPos(
            hwnd: Handle,
            after: Handle,
            x: i32,
            y: i32,
            w: i32,
            h: i32,
            flags: u32,
        ) -> i32;
        fn GetDC(hwnd: Handle) -> Handle;
        fn ReleaseDC(hwnd: Handle, dc: Handle) -> i32;
    }
    #[link(name = "gdi32")]
    unsafe extern "system" {
        fn GetPixel(dc: Handle, x: i32, y: i32) -> u32;
    }

    pub(super) fn resize(window: &Window, w: usize, h: usize) -> bool {
        let hwnd = window.get_window_handle();
        let (mut outer, mut inner) = (Rect::default(), Rect::default());
        // SAFETY: minifb owns this live HWND on our thread. Both RECT
        // outputs are local and initialized. Do not steal focus or move it.
        unsafe {
            if hwnd.is_null()
                || IsIconic(hwnd) != 0
                || IsZoomed(hwnd) != 0
                || GetWindowRect(hwnd, &mut outer) == 0
                || GetClientRect(hwnd, &mut inner) == 0
            {
                return false;
            }
            let dx = outer.right - outer.left - (inner.right - inner.left);
            let dy = outer.bottom - outer.top - (inner.bottom - inner.top);
            const KEEP_POSITION_Z_ORDER_AND_FOCUS: u32 = 0x2 | 0x4 | 0x10;
            SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                0,
                0,
                w as i32 + dx,
                h as i32 + dy,
                KEEP_POSITION_Z_ORDER_AND_FOCUS,
            ) != 0
        }
    }

    pub(super) fn probe(window: &Window, src: (usize, usize), index: usize) -> Option<bool> {
        let hwnd = window.get_window_handle();
        let client = window.get_size();
        let (x, y) = point(src, client, index)?;
        // SAFETY: the live client DC is acquired and released on the
        // window thread. Only report presence of light near a bright
        // source pixel. Never use a desktop DC or log sampled colors.
        unsafe {
            if hwnd.is_null() || IsIconic(hwnd) != 0 {
                return None;
            }
            let dc = GetDC(hwnd);
            if dc.is_null() {
                return None;
            }
            let mut answer = None;
            for j in (y - 2).max(0)..=(y + 2).min(client.1 as i32 - 1) {
                for i in (x - 2).max(0)..=(x + 2).min(client.0 as i32 - 1) {
                    let color = GetPixel(dc, i, j);
                    if color != u32::MAX {
                        let bright = color.to_le_bytes()[..3].iter().any(|&v| v > 24);
                        answer = Some(answer.unwrap_or(false) || bright);
                    }
                }
            }
            ReleaseDC(hwnd, dc);
            answer
        }
    }
}

#[cfg(not(windows))]
mod native {
    use super::*;
    pub(super) fn resize(_: &Window, _: usize, _: usize) -> bool {
        false
    }
    pub(super) fn probe(_: &Window, _: (usize, usize), _: usize) -> Option<bool> {
        None
    }
}

pub(super) fn resize(window: &Window, w: usize, h: usize) {
    let (cw, ch) = fit(w, h);
    let requested = native::resize(window, cw, ch);
    eprintln!("VMApple | tss57_resize source={w}x{h} target={cw}x{ch} requested={requested}");
}

#[derive(Default)]
pub(super) struct Audit {
    submitted: u64,
    checked: u64,
    different: u64,
    visible: u64,
    dark: u64,
}

impl Audit {
    pub(super) fn delivered(
        &mut self,
        window: &Window,
        source: (usize, usize),
        seq: u64,
        changed: bool,
        rgb: &[u8],
        pixels: &[u32],
    ) {
        self.submitted += 1;
        if !changed && self.submitted > 3 && self.submitted % 128 != 0 {
            return;
        }
        let (lit, diff, probe) = compare(rgb, pixels);
        let sample = probe.and_then(|index| native::probe(window, source, index));
        self.checked += 1;
        self.different += u64::from(diff > 0);
        self.visible += u64::from(sample == Some(true));
        self.dark += u64::from(sample == Some(false));
        let (cw, ch) = window.get_size();
        eprintln!(
            "VMApple | tss57_preview seq={seq} source={}x{} client={cw}x{ch} source_lit={lit} different_pixels={diff} client_lit={sample:?}",
            source.0, source.1
        );
        eprintln!(
            "VMApple | TSS57 preview submitted={} checked={} mismatch={} visible={} dark={} width={cw} height={ch}",
            self.submitted, self.checked, self.different, self.visible, self.dark
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn portrait_to_landscape_uses_new_aspect() {
        assert_eq!(fit(640, 1136), (432, 768));
        assert_eq!(fit(1920, 1080), (1024, 576));
        assert_eq!(
            point((1920, 1080), (1024, 576), 16 * 1920 + 18),
            Some((9, 8))
        );
        assert_eq!(
            point((1920, 1080), (432, 768), 16 * 1920 + 18),
            Some((4, 265))
        );
        assert_eq!(point((1920, 1080), (0, 0), 0), None);
    }
    #[test]
    fn compares_rgb_and_detects_a_missing_cursor() {
        let rgb = [0, 0, 0, 255, 140, 1];
        assert_eq!(compare(&rgb, &[0, 0xff8c01]), (1, 0, Some(1)));
        assert_eq!(compare(&rgb, &[0, 0]), (1, 1, Some(1)));
    }
}
