//! Host playback is best effort. Opening a default endpoint, waiting for space,
//! and recovering from device loss must never stall a vCPU or a virtqueue.

use std::ffi::c_void;
use std::ptr::NonNull;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

unsafe extern "C" {
    fn mago_audio_open() -> *mut c_void;
    fn mago_audio_write(out: *mut c_void, samples: *const f32, frames: u32) -> i32;
    fn mago_audio_close(out: *mut c_void);
}

struct Endpoint(NonNull<c_void>);

impl Endpoint {
    fn open() -> Option<Self> {
        // SAFETY: the playback thread owns the endpoint for its entire life.
        NonNull::new(unsafe { mago_audio_open() }).map(Self)
    }

    fn write(&mut self, mut samples: &[f32]) -> bool {
        let mut last_progress = Instant::now();

        while !samples.is_empty() {
            let frames = (samples.len() / 2) as u32;

            // SAFETY: complete interleaved stereo frames, copied during this call.
            let written = unsafe { mago_audio_write(self.0.as_ptr(), samples.as_ptr(), frames) };
            if written < 0 || written as u32 > frames {
                return false;
            }

            if written == 0 {
                if last_progress.elapsed() >= Duration::from_millis(400) {
                    return false;
                }

                thread::sleep(Duration::from_millis(3));
                continue;
            }

            last_progress = Instant::now();
            samples = &samples[written as usize * 2..];
        }

        true
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        // SAFETY: the thread releases its unique handle exactly once.
        unsafe { mago_audio_close(self.0.as_ptr()) }
    }
}

struct Packet {
    queued: Instant,
    samples: Vec<f32>,
}

pub struct Output(SyncSender<Packet>);

impl Output {
    pub fn new(silent: bool) -> Option<Self> {
        if silent {
            eprintln!("MAGO-AUDIO silent");
            return None;
        }

        let (sender, receiver) = mpsc::sync_channel(16);
        let worker = thread::Builder::new().name("mago-playback".into());

        match worker.spawn(move || playback(receiver)) {
            Ok(_) => {
                eprintln!("MAGO-AUDIO host output requested, waiting for guest audio");
                Some(Self(sender))
            }
            Err(err) => {
                eprintln!("MAGO-AUDIO silent fallback: {err}");
                None
            }
        }
    }

    pub fn submit(&self, samples: Vec<f32>) {
        // A wedged host must not build up minutes of stale sound.
        let _ = self.0.try_send(Packet { queued: Instant::now(), samples });
    }
}

fn playback(receiver: Receiver<Packet>) {
    let mut device = None;
    let mut retry = Instant::now();
    let mut fallback = false;
    let mut logged = false;

    loop {
        let packet = match receiver.recv_timeout(Duration::from_secs(2)) {
            Ok(packet) => packet,
            Err(RecvTimeoutError::Disconnected) => return,
            Err(RecvTimeoutError::Timeout) => {
                device = None;
                continue;
            }
        };

        if packet.queued.elapsed() > Duration::from_millis(250) {
            continue;
        }

        if device.is_none() {
            if Instant::now() < retry {
                continue;
            }

            device = Endpoint::open();
        }

        if device.as_mut().is_some_and(|endpoint| endpoint.write(&packet.samples)) {
            if !logged || fallback {
                let name = if cfg!(windows) { "WASAPI" } else { "PipeWire" };
                eprintln!("MAGO-AUDIO host playback active ({name})");
                logged = true;
                fallback = false;
            }
        } else {
            if !fallback {
                eprintln!("MAGO-AUDIO host output unavailable, using silent fallback");
            }

            device = None;
            fallback = true;
            retry = Instant::now() + Duration::from_secs(2);
        }
    }
}
