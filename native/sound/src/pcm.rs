//! VirtIO 1.3 section 5.14. One stereo PCM output, no jacks, mixer or capture.
//! All fields are little-endian. Keep the wire format independent of host APIs.

pub const OK: u32 = 0x8000;
pub const BAD_MSG: u32 = 0x8001;
pub const NOT_SUPP: u32 = 0x8002;
pub const IO_ERR: u32 = 0x8003;

const PCM_INFO: u32 = 0x100;
const SET_PARAMS: u32 = 0x101;
const PREPARE: u32 = 0x102;
pub const RELEASE: u32 = 0x103;
const START: u32 = 0x104;
pub const STOP: u32 = 0x105;
const CHMAP_INFO: u32 = 0x200;

const S16: u8 = 5;
const FLOAT: u8 = 19;
const RATE_48000: u8 = 7;

pub const MAX_PERIOD: usize = 128 * 1024;
const MAX_BUFFER: usize = 2 * 1024 * 1024;
pub const CONFIG: [u8; 16] = [
    0, 0, 0, 0, // jacks
    1, 0, 0, 0, // streams
    1, 0, 0, 0, // channel maps
    0, 0, 0, 0, // controls
];

#[derive(Default, PartialEq, Eq)]
enum State {
    #[default]
    Idle,
    Configured,
    Prepared,
    Running,
    Stopped,
}

#[derive(Default)]
pub struct Stream {
    state: State,
    frame_bytes: usize,
    buffer_bytes: usize,
}

pub fn word(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes[..4].try_into().unwrap())
}

impl Stream {
    pub fn running(&self) -> bool {
        self.state == State::Running
    }

    pub fn frame_bytes(&self) -> usize {
        self.frame_bytes
    }

    // Only the first item exists. An undersized reply must not apply a command.
    pub fn control(&mut self, req: &[u8], reply: &mut [u8]) -> usize {
        if reply.len() < 4 {
            return 0;
        }

        let (status, data) = reply.split_at_mut(4);
        data.fill(0);

        let result = if req.len() < 4 {
            Err(BAD_MSG)
        } else {
            self.command(word(req), req, data)
        };
        let (code, size) = match result {
            Ok(size) => (OK, size),
            Err(code) => (code, 0),
        };

        status.copy_from_slice(&code.to_le_bytes());
        4 + size
    }

    fn command(&mut self, code: u32, req: &[u8], data: &mut [u8]) -> Result<usize, u32> {
        if matches!(code, PCM_INFO | CHMAP_INFO) {
            let size = if code == PCM_INFO { 32 } else { 24 };
            if req.len() < 16 || data.len() < size {
                return Err(BAD_MSG);
            }

            let first = word(&req[4..]);
            let count = word(&req[8..]);
            let item_size = word(&req[12..]);
            if first != 0 || count != 1 || item_size != size as u32 {
                return Err(BAD_MSG);
            }

            if code == PCM_INFO {
                let formats = (1u64 << S16) | (1u64 << FLOAT);
                data[8..16].copy_from_slice(&formats.to_le_bytes());
                data[16..24].copy_from_slice(&(1u64 << RATE_48000).to_le_bytes());
                data[24..27].copy_from_slice(&[0, 2, 2]); // output, min/max channels
            } else {
                data[4..8].copy_from_slice(&[0, 2, 3, 4]); // output, stereo, FL, FR
            }

            return Ok(size);
        }

        if !(SET_PARAMS..=STOP).contains(&code) {
            return Err(NOT_SUPP);
        }

        if req.len() < 8 || word(&req[4..]) != 0 {
            return Err(BAD_MSG);
        }

        use State::*;
        self.state = match code {
            SET_PARAMS if matches!(self.state, Idle | Configured | Prepared) => {
                self.configure(req)?;
                Configured
            }
            PREPARE if matches!(self.state, Configured | Prepared) => Prepared,
            START if matches!(self.state, Prepared | Stopped) => Running,
            STOP if self.state == Running => Stopped,
            RELEASE if matches!(self.state, Prepared | Stopped) => Configured,
            _ => return Err(BAD_MSG),
        };

        Ok(0)
    }

    fn configure(&mut self, req: &[u8]) -> Result<(), u32> {
        if req.len() < 24 {
            return Err(BAD_MSG);
        }

        let features = word(&req[16..]);
        let channels = req[20];
        let rate = req[22];
        if features != 0 || channels != 2 || rate != RATE_48000 {
            return Err(NOT_SUPP);
        }

        let frame = match req[21] {
            S16 => 4,
            FLOAT => 8,
            _ => return Err(NOT_SUPP),
        };

        let buffer = word(&req[8..]) as usize;
        let period = word(&req[12..]) as usize;
        if period == 0 || period > MAX_PERIOD || buffer < period || buffer > MAX_BUFFER {
            return Err(BAD_MSG);
        }

        if !buffer.is_multiple_of(period) || !period.is_multiple_of(frame) {
            return Err(BAD_MSG);
        }

        self.frame_bytes = frame;
        self.buffer_bytes = buffer;

        Ok(())
    }

    // The final buffer can be shorter than a period.
    pub fn frames(&self, bytes: usize) -> Option<usize> {
        if !self.running() || bytes == 0 || bytes > self.buffer_bytes.min(MAX_PERIOD) {
            return None;
        }

        if !bytes.is_multiple_of(self.frame_bytes) {
            return None;
        }

        Some(bytes / self.frame_bytes)
    }

    pub fn samples(&self, pcm: &[u8]) -> Vec<f32> {
        if self.frame_bytes == 4 {
            pcm.chunks_exact(2)
                .map(|pair| i16::from_le_bytes([pair[0], pair[1]]) as f32 / 32768.0)
                .collect()
        } else {
            pcm.chunks_exact(4)
                .map(|chunk| {
                    let sample = f32::from_le_bytes(chunk.try_into().unwrap());
                    if sample.is_finite() {
                        sample.clamp(-1.0, 1.0)
                    } else {
                        0.0
                    }
                })
                .collect()
        }
    }
}
