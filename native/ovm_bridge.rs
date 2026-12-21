//! Local extensions to the framebuffer resource and its read-only view.
use super::{Framebuffer, FramebufferAccess, FramebufferFormat, View, ovm_pixels};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Waker};

/// An explicit display-off event. Invalid dimensions alone never turn off the view.
pub(super) const BLANK: FramebufferFormat = FramebufferFormat {
    width: 0, height: 0, bytes_per_line: 0, offset: 0,
};

/// Used by both the VMBus receiver and the anonymous display test. None keeps
/// reading the current mapping. No saved screenshot is involved.
pub(super) fn situation(
    active: u8, depth: u8, format: FramebufferFormat, capacity: usize,
) -> Option<FramebufferFormat> {
    let FramebufferFormat { width, height, bytes_per_line: pitch, offset } = format;
    let layout_ok = ovm_pixels::raster(width, height, pitch, offset, capacity);
    // Mu v26.0.62 VideoChannelDxe.c sets Active=FALSE for the initial GOP
    // layout. OpenVMM already published that layout at device creation.
    let handoff = active == 0 && depth == 32 && layout_ok
        && format == super::default_framebuffer_format();
    let (action, next) = if handoff {
        ("keep-firmware", None)
    } else if active == 0 {
        ("blank", Some(BLANK))
    } else if depth != 32 {
        ("unsupported-depth", Some(BLANK))
    } else if !layout_ok {
        ("reject-layout", None)
    } else {
        ("apply", Some(format))
    };
    eprintln!(
        "OVM-DIRECT situation active={active} depth={depth} size={width}x{height} pitch={pitch} offset={offset} action={action}"
    );
    next
}

impl Framebuffer {
    /// Enable two independent latest-value channels. Neither depends on a VNC client.
    pub fn ovm_cursors(&mut self, access: &mut FramebufferAccess) {
        let (shape, shape_rx) = mesh::cell(Vec::<u8>::new());
        let (pos, pos_rx) = mesh::cell(Vec::<u8>::new());
        self.ovm_shape = Some(shape);
        self.ovm_position = Some(pos);
        access.ovm_shape = Some(shape_rx);
        access.ovm_position = Some(pos_rx);
    }

    /// Publish synchronously without waiting for a reader in the video device thread.
    pub fn ovm_publish(&mut self, shape: bool, bytes: &[u8]) {
        let slot = if shape { &mut self.ovm_shape } else { &mut self.ovm_position };
        if let Some(tx) = slot {
            if tx.get().as_slice() != bytes {
                // CellUpdater sends in set(). Poll once to consume any preceding acks.
                let mut ack = tx.set(bytes.to_vec());
                let _ = Pin::new(&mut ack).poll(&mut Context::from_waker(Waker::noop()));
            }
        }
    }

    /// Simulate OpenVMM's initial publication, before the first SynthVid message.
    pub fn ovm_test_initial(&self) {
        self.format_send.send(super::default_framebuffer_format());
    }

    /// Pass a synthetic update through the same filter as a real guest.
    pub fn ovm_test_situation(&self, active: u8, depth: u8, format: FramebufferFormat) {
        if let Some(next) = situation(active, depth, format, self.len()) {
            self.format_send.send(next);
        }
    }

    /// Feed the interactive test's anonymous framebuffer, which has no VM attached.
    pub fn ovm_test_mode(&self, width: usize, height: usize) {
        self.ovm_test_situation(1, 32, FramebufferFormat {
            width, height, bytes_per_line: width * 4, offset: 0,
        });
    }
}

impl View {
    pub(super) fn ovm_refresh(&mut self) {
        let cursor = &mut self.ovm_cursor;
        if let Some(rx) = &self.ovm_shape {
            rx.with(|bytes| cursor.shape(bytes));
            if cursor.has_image() && !self.ovm_reported {
                self.ovm_reported = true;
                eprintln!("OVM-DIRECT color cursor received");
            }
        }
        if let Some(rx) = &self.ovm_position {
            rx.with(|bytes| cursor.position(bytes));
        }
    }

    /// Snapshot one format per frame. The initial (1,1) placeholder is never drawable.
    pub fn ovm_dimensions(&mut self) -> Option<(usize, usize)> {
        let _ = self.resolution();
        let f = self.format.as_ref()?;
        ovm_pixels::raster(f.width, f.height, f.bytes_per_line, f.offset, self.len)
            .then_some((f.width, f.height))
    }

    /// Consult the same format snapshot as ovm_dimensions, including pitch and offset.
    pub fn ovm_initial_layout(&self) -> bool {
        self.format == Some(super::default_framebuffer_format())
    }

    /// The boot console may change before a macOS video driver is active.
    /// Only reinterpret the initial packed view, once. Never remap VRAM or
    /// override an explicit device blank, offset, pitch or live mode.
    pub fn ovm_confirm_boot(&mut self, width: usize, height: usize) -> bool {
        let _ = self.resolution();
        let Some(pitch) = width.checked_mul(4) else { return false };
        if !ovm_pixels::raster(width, height, pitch, 0, self.len) { return false; }
        let next = FramebufferFormat { width, height, bytes_per_line: pitch, offset: 0 };
        if self.format == Some(next) { return true; }
        if !self.ovm_initial_layout() { return false; }
        self.format = Some(next);
        true
    }

    /// Add the pointer to a private 32-bit display buffer after sampling raw scanout.
    pub fn ovm_composite(&self, pixels: &mut [u32], width: usize) {
        self.ovm_cursor.paint_frame(pixels, width);
    }
}
