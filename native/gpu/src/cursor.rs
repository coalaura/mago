// Reims gives the host a borrowed straight-alpha RGBA image on shape changes.
// Keep one copy, independent of the display surface and the guest's memory.
pub(crate) struct Cursor {
    rgba: Vec<u8>,
    width: usize,
    hot: (u16, u16),
    pub(crate) visible: bool,
}

impl Cursor {
    pub(crate) const fn new() -> Self {
        Self { rgba: Vec::new(), width: 0, hot: (0, 0), visible: false }
    }

    pub(crate) fn image(&mut self, width: u32, height: u32, hot: (u16, u16), rgba: &[u8]) {
        self.rgba.clear();
        // RGFX_CURSOR_MAX_SIZE is 256. Reject malformed or incomplete images
        // before multiplying dimensions or subtracting the hot spot.
        if !(1..=256).contains(&width) || !(1..=256).contains(&height)
            || u32::from(hot.0) >= width || u32::from(hot.1) >= height
            || rgba.len() != (width * height * 4) as usize
        {
            return;
        }
        self.rgba.extend_from_slice(rgba);
        self.width = width as usize;
        self.hot = hot;
    }

    // True means macOS owns the pointer, even when it deliberately hides it.
    // The guest position is the hot spot, in unscaled scanout coordinates.
    pub(crate) fn paint(&self, frame: &mut [u32], stride: usize, pos: (u16, u16)) -> bool {
        if self.rgba.is_empty() || stride == 0 {
            return false;
        }
        if !self.visible {
            return true;
        }

        let x = usize::from(pos.0.saturating_sub(self.hot.0));
        let y = usize::from(pos.1.saturating_sub(self.hot.1));
        let skip_x = usize::from(self.hot.0.saturating_sub(pos.0));
        let skip_y = usize::from(self.hot.1.saturating_sub(pos.1));
        let count = (self.width - skip_x).min(stride.saturating_sub(x));
        if count == 0 || y >= frame.len() / stride {
            return true;
        }

        let rows = self.rgba.chunks_exact(self.width * 4).skip(skip_y);
        for (src, dst) in rows.zip(frame[y * stride..].chunks_exact_mut(stride)) {
            let pixels = src[skip_x * 4..].chunks_exact(4);
            for (rgba, pixel) in pixels.zip(&mut dst[x..x + count]) {
                let alpha = u32::from(rgba[3]);
                if alpha == 0 {
                    continue;
                }
                let mut bgra = pixel.to_le_bytes();
                for i in 0..3 {
                    let over = u32::from(rgba[2 - i]) * alpha;
                    let under = u32::from(bgra[i]) * (255 - alpha);
                    bgra[i] = ((over + under + 127) / 255) as u8;
                }
                *pixel = u32::from_le_bytes(bgra);
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_controls_shape_and_visibility() {
        let mut c = Cursor::new();
        let mut frame = [0; 4];
        assert!(!c.paint(&mut frame, 2, (0, 0)));
        let mut source = [0xff, 0, 0, 0xff];
        c.image(1, 1, (0, 0), &source);
        source.fill(0);
        c.visible = true;
        assert!(c.paint(&mut frame, 2, (0, 0)));
        assert_eq!(frame, [0xff0000, 0, 0, 0]);

        // Switch to a resize glyph without moving the hot spot.
        frame.fill(0);
        c.image(2, 1, (1, 0), &[0, 0, 0, 0, 0, 0, 0xff, 0xff]);
        assert!(c.paint(&mut frame, 2, (0, 0)));
        assert_eq!(frame, [0xff, 0, 0, 0]);

        c.visible = false;
        frame.fill(0);
        assert!(c.paint(&mut frame, 2, (1, 1)));
        assert_eq!(frame, [0; 4]);
    }

    #[test]
    fn hot_spot_clips_at_all_four_edges() {
        let mut c = Cursor::new();
        c.image(3, 3, (1, 1), &[255; 36]);
        c.visible = true;
        for (x, y) in [(0, 0), (3, 0), (0, 3), (3, 3)] {
            let mut frame = [0; 16];
            assert!(c.paint(&mut frame, 4, (x, y)));
            for (i, pixel) in frame.into_iter().enumerate() {
                let inside = (i % 4).abs_diff(x.into()) <= 1 && (i / 4).abs_diff(y.into()) <= 1;
                assert_eq!(pixel, if inside { 0xffffff } else { 0 });
            }
        }
        let mut frame = [0; 16];
        assert!(c.paint(&mut frame, 4, (u16::MAX, u16::MAX)));
        assert_eq!(frame, [0; 16]);
    }

    #[test]
    fn alpha_preserves_scanout_high_byte_and_invalid_images_fall_back() {
        let mut c = Cursor::new();
        let mut frame = [0xaa0000ff; 2];
        c.image(2, 1, (0, 0), &[255, 0, 0, 128, 255, 0, 0, 0]);
        c.visible = true;
        assert!(c.paint(&mut frame, 2, (0, 0)));
        assert_eq!(frame, [0xaa80007f, 0xaa0000ff]);

        for (w, h, hot) in [(1, 1, (1, 0)), (1, 1, (0, 1)), (2, 1, (0, 0)), (u32::MAX, 1, (0, 0))] {
            c.image(w, h, hot, &[255; 4]);
            assert!(!c.paint(&mut frame, 2, (0, 0)));
        }
    }
}
