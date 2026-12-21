//! Shared 32-bit scanout checks and SynthVid color pointer composition.
//! This module can also be compiled standalone with rustc --test.
#![forbid(unsafe_code)]

/// Check all touched bytes, including a nonzero offset and any pitch padding.
pub fn raster(width: usize, height: usize, pitch: usize, offset: usize, len: usize) -> bool {
    if !(2..=8192).contains(&width) || !(2..=8192).contains(&height) || pitch < width * 4 {
        return false;
    }
    pitch.checked_mul(height - 1)
        .and_then(|n| n.checked_add(offset))
        .and_then(|n| n.checked_add(width * 4))
        .is_some_and(|end| end <= len)
}

/// Device pixels within the minifb Windows client area.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Viewport {
    left: usize,
    top: usize,
    width: usize,
    height: usize,
}

impl Viewport {
    /// Never enlarge the guest pixels. Use the same centering and integer
    /// offsets as minifb 0.28's Windows ScaleMode::Center.
    pub fn fit((cw, ch): (usize, usize), (gw, gh): (usize, usize)) -> Option<Self> {
        if cw < 2 || ch < 2 || !(2..=8192).contains(&gw) || !(2..=8192).contains(&gh) {
            return None;
        }
        let (w,h) = (cw.min(gw), ch.min(gh));
        let (width, height) = if w * gh <= h * gw {
            (w, (w * gh / gw).max(2))
        } else {
            ((h * gw / gh).max(2), h)
        };
        Some(Self { left: (cw-width)/2, top: (ch-height)/2, width, height })
    }

    /// The actual image size to submit to minifb, excluding the borders.
    pub fn size(self) -> (usize,usize) { (self.width, self.height) }

    /// Resample only when shrinking. Integer channel weights keep upper and
    /// lower bytes separate. Source and destination are contiguous BGRX.
    pub fn shrink(self, src: &[u32], (sw,sh): (usize,usize), dst: &mut [u32]) {
        let (w,h) = self.size();
        assert!(w <= sw && h <= sh && sw <= 8192 && sh <= 8192);
        assert!(src.len() >= sw*sh && dst.len() >= w*h);
        fn mix(a: u32, b: u32, t: u32) -> u32 {
            let pair = |mask: u32| (((a & mask)*(256-t) + (b & mask)*t) >> 8) & mask;
            pair(0xff00ff) | pair(0x00ff00)
        }
        let step = sw * 65536 / w;
        for (dy, row) in dst[..w*h].chunks_exact_mut(w).enumerate() {
            let fy = ((2*dy+1) * sh * 128 / h) - 128;
            let y = fy >> 8;
            let top = &src[y*sw..][..sw];
            let bottom = &src[(y+1).min(sh-1)*sw..][..sw];
            let mut fx = (step - 65536) / 2;
            for pixel in row {
                let x = fx >> 16;
                let right = (x+1).min(sw-1);
                let tx = ((fx >> 8) & 255) as u32;
                *pixel = mix(mix(top[x],top[right],tx), mix(bottom[x],bottom[right],tx), (fy & 255) as u32);
                fx += step;
            }
        }
    }

    /// Convert a client pixel to a Hyper-V absolute mouse position. Ignore the bars.
    pub fn mouse(self, (x, y): (f32, f32)) -> Option<(u16, u16)> {
        fn axis(p: f32, origin: usize, extent: usize) -> Option<u16> {
            let v = p - origin as f32;
            if !(0.0..extent as f32).contains(&v) {
                return None;
            }
            Some((v.floor() * 32767.0 / (extent - 1) as f32).round() as u16)
        }
        Some((axis(x, self.left, self.width)?, axis(y, self.top, self.height)?))
    }
}

/// Only complete 32-bit color images. The Mac driver emits one packet per shape.
#[derive(Default, Debug)]
pub struct Cursor {
    packet: Vec<u8>,
    width: usize,
    height: usize,
    origin: Option<(i32, i32)>,
}

impl Cursor {
    /// Has a complete, non-placeholder shape arrived?
    pub fn has_image(&self) -> bool { self.width > 0 }

    /// The packed SynthVid image follows the 18-byte header in BGRA byte order.
    /// Ignore invalid inputs and clear stale shapes on unsupported packets.
    pub fn shape(&mut self, data: &[u8]) {
        if data == self.packet.as_slice() { return; }
        self.packet.clear();
        self.width = 0;
        self.height = 0;
        if data.len() < 18 || data[..2] != [0xff, 1] { return; }
        let field = |i: usize| {
            u32::from_le_bytes([data[i], data[i+1], data[i+2], data[i+3]]) as usize
        };
        let (width, height) = (field(2), field(6));
        if !(1..=96).contains(&width) || !(1..=96).contains(&height)
            || field(10) >= width || field(14) >= height { return; }
        let end = 18 + width * height * 4;
        if data.len() < end || data.len() > end + 7 { return; }
        // VMBus may pad the final word. The 1x1 transparent shape hides the pointer.
        self.packet.extend_from_slice(data);
        if width == 1 && height == 1 && data[21] <= 1 { return; }
        self.width = width;
        self.height = height;
    }

    /// SynthVid gives the image origin, already adjusted for its hotspot.
    pub fn position(&mut self, data: &[u8]) {
        self.origin = match data {
            [1, a,b,c,d, e,f,g,h] => Some((
                i32::from_le_bytes([*a,*b,*c,*d]), i32::from_le_bytes([*e,*f,*g,*h])
            )),
            _ => None,
        };
    }

    fn spans(&self, line: u16, width: usize) -> Option<(usize, &[u8])> {
        let (x, y) = self.origin?;
        let row = i64::from(line) - i64::from(y);
        if row < 0 || row >= self.height as i64 { return None; }
        let skip = (-i64::from(x)).max(0) as usize;
        let left = x.max(0) as usize;
        if skip >= self.width || left >= width { return None; }
        let count = (self.width - skip).min(width - left);
        let start = 18 + 4 * (row as usize * self.width + skip);
        Some((left, &self.packet[start..start + count * 4]))
    }

    fn blend(in_px: &[u8], out_px: &mut [u8]) {
        let alpha = u32::from(in_px[3]);
        if alpha == 0 { return; }
        for c in 0..3 {
            let over = u32::from(in_px[c]) * alpha;
            let under = u32::from(out_px[c]) * (255 - alpha);
            out_px[c] = ((over + under + 127) / 255) as u8;
        }
    }

    /// Composite a VNC scanline, preserving the unused X byte.
    pub fn paint(&self, line: u16, dst: &mut [u8]) {
        let Some((left, src)) = self.spans(line, dst.len() / 4) else { return };
        for (in_px, out_px) in src.chunks_exact(4).zip(dst[left * 4..].chunks_exact_mut(4)) {
            Self::blend(in_px, out_px);
        }
    }

    /// Only touch rows under the native pointer. This never writes to the guest mapping.
    pub fn paint_frame(&self, dst: &mut [u32], width: usize) {
        let Some((_, top)) = self.origin else { return };
        if width == 0 || self.height == 0 { return; }
        let stop = (top.saturating_add(self.height as i32).max(0) as usize).min(dst.len() / width);
        for y in top.max(0) as usize..stop {
            let Some((left, src)) = self.spans(y as u16, width) else { continue };
            for (p, value) in src.chunks_exact(4).zip(&mut dst[y * width + left..]) {
                let mut bytes = value.to_le_bytes();
                Self::blend(p, &mut bytes);
                *value = u32::from_le_bytes(bytes);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raster_bounds() {
        let cap = 8 * 1024 * 1024;
        assert!(raster(1920, 1080, 7680, 0, cap));
        assert!(raster(1024, 768, 4096, 0, 3145728));
        assert!(raster(800, 600, 3328, 1024, 1024 + 3328*599 + 3200));
        assert!(!raster(800, 600, 3328, 1025, 1024 + 3328*599 + 3200));
        assert!(!raster(1920, 1080, 8192, 0, cap));
        assert!(!raster(1920, 1080, 7679, 0, cap));
        assert!(!raster(1,1,4,0,cap));
        assert!(!raster(800, 600, usize::MAX, 1, cap));
        assert!(!raster(1024, 768, 4096, usize::MAX, cap));
    }

    #[test]
    fn bars_and_corners() {
        let wide = Viewport::fit((1920, 1080), (1024, 768)).unwrap();
        assert_eq!(wide.size(), (1024, 768));
        assert_eq!(wide.mouse((448., 156.)), Some((0, 0)));
        assert_eq!(wide.mouse((1471., 923.)), Some((32767, 32767)));
        assert_eq!(wide.mouse((447., 156.)), None);
        assert_eq!(wide.mouse((1472., 156.)), None);
        let odd = Viewport::fit((1469, 1101), (1024, 768)).unwrap();
        assert_eq!(odd.mouse((222.,166.)), Some((0,0)));
        assert_eq!(odd.mouse((1245.,933.)), Some((32767,32767)));
        assert_eq!(odd.mouse((1245.,934.)), None);
        let tall = Viewport::fit((1280, 961), (1920, 1080)).unwrap();
        assert_eq!(tall.mouse((0., 120.)), Some((0, 0)));
        assert_eq!(tall.mouse((1279., 839.)), Some((32767, 32767)));
        assert_eq!(tall.mouse((0., 840.)), None);
        assert_eq!(tall.mouse((0., f32::NAN)), None);
        assert_eq!(Viewport::fit((0, 0), (800, 600)), None);
        assert_eq!(Viewport::fit((5, 5), (1, 1)), None);
    }

    #[test]
    fn smaller_client_filters_pixels() {
        let view = Viewport::fit((2,3), (4,4)).unwrap();
        assert_eq!(view.size(), (2,2));
        let src = [0xff0000,0x0000ff,0xffffff,0xffffff,
                    0xff0000,0x0000ff,0xffffff,0xffffff,
                    0x00ff00,0x00ff00,0,0,
                    0,0,0,0];
        let mut out = [0;4];
        view.shrink(&src, (4,4), &mut out);
        assert_eq!(out,[0x7f007f,0xffffff,0x007f00,0]);
        for cw in [2,3,7,335,1279,1280,1281,2048] {
            for ch in [2,3,55,799,800,1025] {
                let v = Viewport::fit((cw,ch),(1280,800)).unwrap();
                let (w,h) = v.size();
                assert!(w <= cw && w <= 1280 && h <= ch && h <= 800);
                let input = vec![0x9070fa;1280*800];
                let mut output = vec![0;w*h];
                v.shrink(&input,(1280,800),&mut output);
                assert!(output.iter().all(|p| *p==0x9070fa));
            }
        }
    }

    fn image() -> Vec<u8> {
        // Two by two, nonzero hotspot.
        vec![255,1, 2,0,0,0, 2,0,0,0, 1,0,0,0, 1,0,0,0,
             8,6,2,255, 200,100,50,128, 99,0,0,0, 7,9,10,255]
    }

    #[test]
    fn cursor_visible_clipped_and_hidden() {
        let mut c = Cursor::default();
        c.shape(&image());
        let mut dst = [0; 8];
        c.paint(0, &mut dst);
        assert_eq!(dst, [0;8]);
        c.position(&[1, 0,0,0,0, 0,0,0,0]);
        c.paint(0, &mut dst);
        assert_eq!(dst, [8,6,2,0,100,50,25,0]);
        let mut frame = [0; 4];
        c.paint_frame(&mut frame, 2);
        assert_eq!(frame, [0x020608, 0x193264, 0, 0x0a0907]);
        c.paint(1, &mut dst);
        assert_eq!(dst, [8,6,2,0,7,9,10,0]);
        c.position(&[1, 255,255,255,255, 255,255,255,255]);
        dst.fill(0);
        c.paint(0, &mut dst);
        assert_eq!(dst, [7,9,10,0,0,0,0,0]);
        c.position(&[1, 1,0,0,0, 0,0,0,0]);
        dst.fill(0);
        c.paint(0, &mut dst);
        assert_eq!(dst, [0,0,0,0,8,6,2,0]);
        c.position(&[0;9]);
        dst.fill(0);
        c.paint(0, &mut dst);
        assert_eq!(dst, [0;8]);
    }

    #[test]
    fn cursor_malformed_and_extreme() {
        let mut c = Cursor::default();
        c.position(&[1,0,0,0,0,0,0,0,0]);
        for len in 0..image().len() {
            c.shape(&image());
            c.shape(&image()[..len]);
            let mut out = [0;4];
            c.paint(0,&mut out);
            assert_eq!(out,[0;4]);
        }
        for (i,v) in [(0,0), (1,0), (2,97), (6,0), (10,2), (14,2)] {
            let mut bad = image();
            bad[i] = v;
            c.shape(&bad);
            assert_eq!(c.width,0);
        }
        c.shape(&[255,1, 1,0,0,0, 1,0,0,0, 0,0,0,0, 0,0,0,0, 0,1,1,1]);
        assert_eq!(c.width,0);
        c.shape(&image());
        c.position(&[1,0,0,0,128,0,0,0,0]);
        let mut out = [0;4];
        c.paint(0,&mut out);
        assert_eq!(out,[0;4]);
    }
}
