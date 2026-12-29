//! Optional VirtIO input for the disk preview. The UI can only publish
//! focused input state. Guest memory and interrupt delivery stay on the VP.
use super::queue::{Dma, Queue};
use anyhow::{Result, ensure};
use minifb::{Key, MouseButton, MouseMode, Window};
use std::collections::VecDeque;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

const MAX: i32 = 32767;
const POWER: usize = 116;
const KEYS: &[(Key, usize)] = &[
    (Key::Escape, 1),
    (Key::Key1, 2),
    (Key::Key2, 3),
    (Key::Key3, 4),
    (Key::Key4, 5),
    (Key::Key5, 6),
    (Key::Key6, 7),
    (Key::Key7, 8),
    (Key::Key8, 9),
    (Key::Key9, 10),
    (Key::Key0, 11),
    (Key::Minus, 12),
    (Key::Equal, 13),
    (Key::Backspace, 14),
    (Key::Tab, 15),
    (Key::Q, 16),
    (Key::W, 17),
    (Key::E, 18),
    (Key::R, 19),
    (Key::T, 20),
    (Key::Y, 21),
    (Key::U, 22),
    (Key::I, 23),
    (Key::O, 24),
    (Key::P, 25),
    (Key::LeftBracket, 26),
    (Key::RightBracket, 27),
    (Key::Enter, 28),
    (Key::LeftCtrl, 29),
    (Key::A, 30),
    (Key::S, 31),
    (Key::D, 32),
    (Key::F, 33),
    (Key::G, 34),
    (Key::H, 35),
    (Key::J, 36),
    (Key::K, 37),
    (Key::L, 38),
    (Key::Semicolon, 39),
    (Key::Apostrophe, 40),
    (Key::Backquote, 41),
    (Key::LeftShift, 42),
    (Key::Backslash, 43),
    (Key::Z, 44),
    (Key::X, 45),
    (Key::C, 46),
    (Key::V, 47),
    (Key::B, 48),
    (Key::N, 49),
    (Key::M, 50),
    (Key::Comma, 51),
    (Key::Period, 52),
    (Key::Slash, 53),
    (Key::RightShift, 54),
    (Key::NumPadAsterisk, 55),
    (Key::LeftAlt, 56),
    (Key::Space, 57),
    (Key::CapsLock, 58),
    (Key::F1, 59),
    (Key::F2, 60),
    (Key::F3, 61),
    (Key::F4, 62),
    (Key::F5, 63),
    (Key::F6, 64),
    (Key::F7, 65),
    (Key::F8, 66),
    (Key::F9, 67),
    (Key::F10, 68),
    (Key::NumLock, 69),
    (Key::ScrollLock, 70),
    (Key::F11, 87),
    (Key::F12, 88),
    (Key::NumPadEnter, 96),
    (Key::RightCtrl, 97),
    (Key::NumPadSlash, 98),
    (Key::RightAlt, 100),
    (Key::Home, 102),
    (Key::Up, 103),
    (Key::PageUp, 104),
    (Key::Left, 105),
    (Key::Right, 106),
    (Key::End, 107),
    (Key::Down, 108),
    (Key::PageDown, 109),
    (Key::Insert, 110),
    (Key::Delete, 111),
    (Key::LeftSuper, 125),
    (Key::RightSuper, 126),
    (Key::Menu, 127),
];

#[derive(Default, Copy, Clone, PartialEq)]
struct State {
    keys: u128,
    xy: [i32; 2],
    buttons: [bool; 3],
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    generation: AtomicU64,
}

#[derive(Clone)]
pub(super) struct PreviewInput {
    shared: Arc<Shared>,
    stop: Arc<AtomicBool>,
}
fn position(
    (x, y): (f32, f32),
    (w, h): (usize, usize),
    (width, height): (usize, usize),
) -> Option<[i32; 2]> {
    if w == 0 || h == 0 || width == 0 || height == 0 {
        return None;
    }
    let scale = (w as f32 / width as f32).min(h as f32 / height as f32);
    let axis = |v: f32, screen: usize, guest: usize| {
        let length = guest as f32 * scale;
        let relative = (v - (screen as f32 - length) / 2.) / length;
        (0.0..1.0)
            .contains(&relative)
            .then(|| (relative * MAX as f32).round() as i32)
    };
    Some([axis(x, w, width)?, axis(y, h, height)?])
}
impl PreviewInput {
    pub fn new(stop: Arc<AtomicBool>) -> Self {
        Self {
            shared: Arc::default(),
            stop,
        }
    }
    fn publish(&self, state: State) {
        let mut previous = self.shared.state.lock().unwrap();
        if *previous != state {
            *previous = state;
            self.shared.generation.fetch_add(1, Ordering::Release);
        }
    }
    pub fn update(&self, window: &mut Window, size: (usize, usize)) {
        let mut state = State::default();
        if window.is_active() {
            for &(k, code) in KEYS {
                if window.is_key_down(k) {
                    state.keys |= 1u128 << code;
                }
            }
            state.xy = self.shared.state.lock().unwrap().xy;
            if let Some(xy) = window
                .get_mouse_pos(MouseMode::Discard)
                .and_then(|pos| position(pos, window.get_size(), size))
            {
                state.xy = xy;
                state.buttons = [MouseButton::Left, MouseButton::Right, MouseButton::Middle]
                    .map(|button| window.get_mouse_down(button));
            }
        }
        self.publish(state);
    }
    pub fn finish(&self, closed: bool) {
        self.publish(State::default());
        if closed {
            self.stop.store(true, Ordering::Release);
        }
    }
}

pub(super) struct Input {
    shared: Arc<Shared>,
    tablet: bool,
    select: [u8; 2],
    generation: u64,
    previous: State,
    power: bool,
    events: VecDeque<[u8; 8]>,
    pub delivered: u64,
}
impl Input {
    pub fn new(source: &PreviewInput, tablet: bool) -> Self {
        Self {
            shared: source.shared.clone(),
            tablet,
            select: [0; 2],
            generation: 0,
            previous: State::default(),
            power: false,
            events: VecDeque::new(),
            delivered: 0,
        }
    }
    pub fn name(&self) -> &'static str {
        if self.tablet {
            "mago tablet"
        } else {
            "mago keyboard"
        }
    }
    pub fn reset(&mut self) {
        self.select = [0; 2];
        self.generation = 0;
        self.events.clear();
        self.previous = State::default();
    }
    pub fn power(&mut self, down: bool) {
        self.power = down;
    }
    pub fn config(&mut self, offset: usize, data: &mut [u8], read: bool) {
        if !read {
            for (i, &v) in data.iter().enumerate() {
                if let Some(field) = self.select.get_mut(offset + i) {
                    *field = v
                }
            }
            return;
        }
        let mut cfg = [0u8; 136];
        cfg[..2].copy_from_slice(&self.select);
        let buf = &mut cfg[8..];
        let len = match self.select {
            [1, 0] => {
                let name = self.name().as_bytes();
                buf[..name.len()].copy_from_slice(name);
                name.len()
            }
            [3, 0] => {
                buf[..8].copy_from_slice(&[6, 0, 0xf4, 0x1a, 1 + self.tablet as u8, 0, 1, 0]);
                8
            }
            [0x10, 0] if self.tablet => {
                buf[0] = 1;
                1
            }
            [0x11, 1] if self.tablet => {
                buf[34] = 7;
                35
            }
            [0x11, 1] => {
                for &(_, code) in KEYS {
                    buf[code / 8] |= 1 << (code % 8)
                }
                buf[POWER / 8] |= 1 << (POWER % 8);
                16
            }
            [0x11, 3] if self.tablet => {
                buf[0] = 3;
                1
            }
            [0x12, 0 | 1] if self.tablet => {
                buf[4..8].copy_from_slice(&MAX.to_le_bytes());
                20
            }
            _ => 0,
        };
        cfg[2] = len as u8;
        data.fill(0);
        if let Some(bytes) = cfg.get(offset..offset + data.len()) {
            data.copy_from_slice(bytes)
        }
    }
    fn event(&mut self, kind: u16, code: u16, value: i32) {
        let mut event = [0; 8];
        event[..2].copy_from_slice(&kind.to_le_bytes());
        event[2..4].copy_from_slice(&code.to_le_bytes());
        event[4..].copy_from_slice(&value.to_le_bytes());
        self.events.push_back(event)
    }
    fn sample(&mut self) {
        if !self.events.is_empty() {
            return;
        }
        let generation = self.shared.generation.load(Ordering::Acquire);
        if self.generation == generation
            && (self.tablet || self.power == (self.previous.keys & (1 << POWER) != 0))
        {
            return;
        }
        self.generation = generation;
        let mut next = *self.shared.state.lock().unwrap();
        if self.tablet {
            for i in 0..2 {
                if next.xy[i] != self.previous.xy[i] {
                    self.event(3, i as u16, next.xy[i])
                }
            }
            for i in 0..3 {
                if next.buttons[i] != self.previous.buttons[i] {
                    self.event(1, 272 + i as u16, i32::from(next.buttons[i]))
                }
            }
        } else {
            if self.power {
                next.keys |= 1 << POWER
            }
            let mut delta = next.keys ^ self.previous.keys;
            while delta != 0 {
                let key = delta.trailing_zeros();
                delta &= delta - 1;
                self.event(1, key as u16, ((next.keys >> key) & 1) as i32)
            }
        }
        if !self.events.is_empty() {
            self.event(0, 0, 0)
        }
        self.previous = next
    }
    pub fn service(
        &mut self,
        dma: &mut Dma<'_>,
        queues: &mut [Queue],
        notify: bool,
    ) -> Result<bool> {
        let mut irq = false;
        if notify {
            irq = queues[1].drain(dma, |_, _| Ok(Some(0)))?;
        }
        self.sample();
        if !self.events.is_empty() {
            irq |= queues[0].drain(dma, |dma, c| {
                let Some(event) = self.events.front() else {
                    return Ok(None);
                };
                ensure!(c.readable == 0 && c.writable >= 8, "invalid input buffer");
                let len = c.write(dma, event)?;
                self.events.pop_front();
                self.delivered += 1;
                Ok(Some(len))
            })?;
        }
        Ok(irq)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preview_events() {
        let source = PreviewInput::new(Arc::default());
        let mut k = Input::new(&source, false);
        let mut m = Input::new(&source, true);
        source.publish(State {
            keys: 1 << 30,
            xy: [MAX, 2],
            buttons: [true, false, false],
        });
        k.sample();
        m.sample();
        assert_eq!(k.events[0], [1, 0, 30, 0, 1, 0, 0, 0]);
        assert_eq!(k.events[1], [0; 8]);
        assert_eq!(m.events.len(), 4);
        source.finish(true);
        k.sample();
        assert_eq!(k.events.len(), 2);
        k.events.clear();
        k.sample();
        assert_eq!(k.events[0][4], 0);
        assert!(source.stop.load(Ordering::Acquire));
        k.events.clear();
        k.power(true);
        k.sample();
        assert_eq!(k.events[0][2], 116);
        assert_eq!(position((20., 5.), (100, 100), (200, 100)), None);
        assert_eq!(
            position((50., 50.), (100, 100), (200, 100)),
            Some([16384; 2])
        );
        m.config(0, &mut [0x11, 1], false);
        let mut cfg = [0; 136];
        m.config(0, &mut cfg, true);
        assert_eq!(cfg[2], 35);
        assert_eq!(cfg[42], 7);
    }
}
