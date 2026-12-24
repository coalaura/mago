// The supervisor owns this child's stdin. Never let a credential reach the
// OpenVMM command parser, terminal echo or history.
use std::io::{self, Read};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const TIMESTAMP_SIZE: usize = 8;
const FRAME_SIZE: usize = TIMESTAMP_SIZE + 64;
const SHIFT_FLAG: u8 = 0x80;
const SHIFT_KEY: u16 = 42;
const RETURN_KEY: u16 = 28;
const BOOT_TIMEOUT: Duration = Duration::from_secs(90);
// Allow the supervisor's 20-second SSH probe to finish first.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(25);
const RELEASE_GRACE: Duration = Duration::from_millis(120);

pub(crate) struct Frame([u8; FRAME_SIZE]);

impl Drop for Frame {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

pub(crate) enum Request {
    Check,
    Submit(Frame),
    Release,
}

// C starts the prompt check. P carries one fixed-size keyboard frame.
// R ends the lock, including when no password was submitted.
pub(crate) fn read_pipe(mut input: impl Read, sender: Sender<Request>) {
    let _ = read_login(&mut input, &sender);
    let _ = sender.send(Request::Release);

    // Preserve the usual REPL lifetime until the supervisor closes stdin.
    let _ = io::copy(&mut input, &mut io::sink());
}

fn read_login(input: &mut impl Read, sender: &Sender<Request>) -> io::Result<()> {
    let mut command = [0];
    input.read_exact(&mut command)?;
    if command != [b'C'] || sender.send(Request::Check).is_err() {
        return Ok(());
    }

    input.read_exact(&mut command)?;
    if command != [b'P'] {
        return Ok(());
    }

    let mut frame = Frame([0; FRAME_SIZE]);
    input.read_exact(&mut frame.0)?;
    if sender.send(Request::Submit(frame)).is_ok() {
        // Any final byte (normally R) or EOF releases. Never accept a retry.
        input.read_exact(&mut command)?;
    }

    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Stage {
    Boot,
    Check,
    Confirm,
    Drain,
}

pub(crate) struct Gate {
    requests: Receiver<Request>,
    stage: Stage,
    deadline: Instant,
}

impl Gate {
    pub(crate) fn new(requests: Receiver<Request>) -> Self {
        Self {
            requests,
            stage: Stage::Boot,
            deadline: Instant::now() + BOOT_TIMEOUT,
        }
    }

    pub(crate) fn hint(&self) -> &'static str {
        match self.stage {
            Stage::Boot => "Booting | View only | Esc for manual login",
            Stage::Check => "Signing in | View only | Esc for manual login",
            Stage::Confirm => "Confirming login | View only | Esc for control",
            Stage::Drain => "Release keys and mouse buttons",
        }
    }

    // True means the NEXT display update can forward physical events. Always
    // discard the whole current update, including Escape and wheel movement.
    pub(crate) fn poll(
        &mut self,
        now: Instant,
        escape: bool,
        held: bool,
        visible: bool,
        key: impl FnMut(u16, bool),
    ) -> bool {
        if self.stage != Stage::Drain {
            if escape {
                eprintln!("MAGO-LOGIN cancelled with Escape");
                self.release(now);
            } else if now >= self.deadline {
                eprintln!("MAGO-LOGIN timed out");
                self.release(now);
            } else {
                self.receive(now, visible, key);
            }
        }

        self.stage == Stage::Drain && (!held || now >= self.deadline)
    }

    fn release(&mut self, now: Instant) {
        self.stage = Stage::Drain;
        // A release can be lost when focus changes. After this grace period
        // the desktop filters only the individual inputs still held down.
        self.deadline = now + RELEASE_GRACE;
    }

    fn receive(&mut self, now: Instant, visible: bool, key: impl FnMut(u16, bool)) {
        let mut pending = None;

        loop {
            match self.requests.try_recv() {
                Ok(Request::Check) if self.stage == Stage::Boot => {
                    self.stage = Stage::Check;
                    self.deadline = now + LOGIN_TIMEOUT;
                }
                Ok(Request::Submit(frame)) if self.stage == Stage::Check => {
                    self.stage = Stage::Confirm;
                    pending = Some(frame);
                }
                Err(mpsc::TryRecvError::Empty) => break,
                // Release, disconnect or an out-of-order command wins over
                // any pending password, even if both arrived in one frame.
                _ => {
                    self.release(now);
                    return;
                }
            }
        }

        let Some(frame) = pending else { return };
        if !visible || !frame.send(key) {
            eprintln!("MAGO-LOGIN skipped invalid, hidden or stale request");
            self.release(now);
        }
    }
}

// Only the US printing keys used by mago passwords. Each byte is a PC
// set 1 make code, with the high bit indicating that Shift is needed.
fn printable(code: u8) -> bool {
    matches!(code & !SHIFT_FLAG, 2..=13 | 16..=25 | 30..=38 | 44..=50)
}

impl Frame {
    fn send(&self, mut key: impl FnMut(u16, bool)) -> bool {
        // Never replay a credential that sat in the pipe or display queue.
        let (timestamp, payload) = self.0.split_at(TIMESTAMP_SIZE);
        let issued = u64::from_le_bytes(timestamp.try_into().unwrap());
        let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else { return false };
        let Some(age_ms) = now.as_millis().checked_sub(issued.into()) else { return false };

        let last = payload.iter().rposition(|&code| code != 0);
        let codes = &payload[..last.map_or(0, |index| index + 1)];
        if age_ms > 1000 || codes.len() < 12 || !codes.iter().copied().all(printable) {
            return false;
        }

        // One batch on the display thread, so host input cannot interleave.
        for &code in codes {
            let shift = code & SHIFT_FLAG != 0;
            let scan_code = u16::from(code & !SHIFT_FLAG);

            if shift {
                key(SHIFT_KEY, true);
            }

            key(scan_code, true);
            key(scan_code, false);

            if shift {
                key(SHIFT_KEY, false);
            }
        }

        key(RETURN_KEY, true);
        key(RETURN_KEY, false);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame() -> Frame {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let mut frame = Frame([0; FRAME_SIZE]);
        let (timestamp, codes) = frame.0.split_at_mut(TIMESTAMP_SIZE);
        timestamp.copy_from_slice(&(now.as_millis() as u64).to_le_bytes());
        codes[..12].fill(30);

        frame
    }

    fn unexpected_key(_: u16, _: bool) {
        panic!("unexpected guest key")
    }

    #[test]
    fn pipe_reads_at_most_one_frame_and_always_releases() {
        let mut data = b"CP".to_vec();
        data.extend_from_slice(&frame().0);
        data.push(b'R');

        for (input, expected) in [
            (data.repeat(2), "CPR"),
            (data[..data.len() - 1].to_vec(), "CPR"),
            (data[..data.len() - 2].to_vec(), "CR"),
            (b"CR".to_vec(), "CR"),
            (b"CC".to_vec(), "CR"),
            (b"P".to_vec(), "R"),
            (vec![], "R"),
        ] {
            let (sender, receiver) = mpsc::channel();
            read_pipe(&input[..], sender);

            let mut result = String::with_capacity(expected.len());
            for request in receiver {
                result.push(match request {
                    Request::Check => 'C',
                    Request::Submit(_) => 'P',
                    Request::Release => 'R',
                });
            }

            assert_eq!(result, expected);
        }
    }

    #[test]
    fn one_batch_with_shift_and_return_then_wait_for_confirmation() {
        let (sender, receiver) = mpsc::channel();
        let mut gate = Gate::new(receiver);
        let now = Instant::now();
        assert!(gate.hint().contains("Booting"));
        assert!(!gate.poll(now, false, true, true, unexpected_key));

        sender.send(Request::Check).unwrap();
        assert!(!gate.poll(now, false, true, true, unexpected_key));
        assert_eq!(gate.stage, Stage::Check);

        let mut data = frame();
        data.0[TIMESTAMP_SIZE] = 0x80 | 30;
        sender.send(Request::Submit(data)).unwrap();

        let mut events = Vec::with_capacity(28);
        assert!(!gate.poll(now, false, true, true, |code, make| events.push((code, make))));
        assert_eq!(events.len(), 28);
        assert_eq!(&events[..4], &[(42, true), (30, true), (30, false), (42, false)]);
        assert_eq!(&events[26..], &[(28, true), (28, false)]);
        assert_eq!(gate.stage, Stage::Confirm);
        assert!(!gate.poll(now, false, false, true, unexpected_key));

        sender.send(Request::Release).unwrap();
        assert!(!gate.poll(now, false, true, true, unexpected_key));
        assert_eq!(gate.stage, Stage::Drain);
        assert!(gate.poll(now, false, false, true, unexpected_key));
    }

    #[test]
    fn cancellation_beats_a_queued_password() {
        for reason in ["escape", "release", "disconnect", "duplicate"] {
            let (sender, receiver) = mpsc::channel();
            let mut gate = Gate::new(receiver);
            sender.send(Request::Check).unwrap();
            sender.send(Request::Submit(frame())).unwrap();

            match reason {
                "release" => sender.send(Request::Release).unwrap(),
                "disconnect" => drop(sender),
                "duplicate" => sender.send(Request::Submit(frame())).unwrap(),
                _ => {}
            }

            let now = Instant::now();
            assert!(!gate.poll(now, reason == "escape", true, true, unexpected_key));
            assert_eq!(gate.stage, Stage::Drain);
            let midway = now + RELEASE_GRACE / 2;
            assert!(!gate.poll(midway, false, true, true, unexpected_key));
            assert_eq!(gate.hint(), "Release keys and mouse buttons");
            assert!(gate.poll(midway, false, false, true, unexpected_key));
        }
    }

    #[test]
    fn watchdog_does_not_depend_on_ssh_or_a_key_up_event() {
        let (_boot_sender, receiver) = mpsc::channel();
        let mut gate = Gate::new(receiver);
        let now = Instant::now();
        assert!(gate.poll(now + Duration::from_secs(90), false, false, true, unexpected_key));

        let (sender, receiver) = mpsc::channel();
        let mut gate = Gate::new(receiver);
        sender.send(Request::Check).unwrap();
        assert!(!gate.poll(now, false, false, true, unexpected_key));

        let end = now + Duration::from_secs(25);
        sender.send(Request::Submit(frame())).unwrap();
        assert!(!gate.poll(end, false, true, true, unexpected_key));
        assert!(!gate.poll(end + Duration::from_millis(50), false, true, true, unexpected_key));
        assert!(gate.poll(end + Duration::from_millis(120), false, true, true, unexpected_key));
    }

    #[test]
    fn reject_before_sending_any_key() {
        let mut stale = frame();
        stale.0[..TIMESTAMP_SIZE].fill(0);

        let last_code = TIMESTAMP_SIZE + 11;
        let mut invalid = frame();
        invalid.0[last_code] = 28;

        let mut short = frame();
        short.0[last_code] = 0;

        for (data, visible) in [(frame(), false), (stale, true), (invalid, true), (short, true)] {
            let (sender, receiver) = mpsc::channel();
            let mut gate = Gate::new(receiver);
            sender.send(Request::Check).unwrap();
            sender.send(Request::Submit(data)).unwrap();
            assert!(gate.poll(Instant::now(), false, false, visible, unexpected_key));
        }
    }
}
