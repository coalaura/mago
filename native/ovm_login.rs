// A single message on the supervisor's private stdin pipe. Never let a
// credential reach OpenVMM's command parser, terminal echo or history.
use std::io::{self, Read};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{SystemTime, UNIX_EPOCH};

const TIMESTAMP_SIZE: usize = 8;
const FRAME_SIZE: usize = TIMESTAMP_SIZE + 64;
const SHIFT_FLAG: u8 = 0x80;
const SHIFT_KEY: u16 = 42;
const RETURN_KEY: u16 = 28;

pub(crate) struct Request([u8; FRAME_SIZE]);

impl Drop for Request {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

pub(crate) fn read_pipe(mut input: impl Read, sender: Sender<Request>) {
    let mut request = Request([0; FRAME_SIZE]);

    if input.read_exact(&mut request.0).is_ok() {
        let _ = sender.send(request);
    }

    // Preserve the usual REPL lifetime until the supervisor closes stdin.
    let _ = io::copy(&mut input, &mut io::sink());
}

// Only the US printing keys used by mago passwords. Each byte is a PC
// set 1 make code, with the high bit indicating that Shift is needed.
fn printable(code: u8) -> bool {
    matches!(code & !SHIFT_FLAG, 2..=13 | 16..=25 | 30..=38 | 44..=50)
}

pub(crate) fn poll(
    pending: &mut Option<Receiver<Request>>,
    interacted: bool,
    visible: bool,
    mut key: impl FnMut(u16, bool),
) {
    let Some(receiver) = pending else { return };

    if interacted {
        *pending = None;
        eprintln!("MAGO-LOGIN cancelled by user input");
        return;
    }

    let request = match receiver.try_recv() {
        Ok(request) => request,
        Err(mpsc::TryRecvError::Empty) => return,
        Err(mpsc::TryRecvError::Disconnected) => {
            *pending = None;
            return;
        }
    };
    *pending = None;

    // Reject a request that sat in the pipe or the display queue while
    // the window was stalled. Never replay it when the window reopens.
    let (timestamp, payload) = request.0.split_at(TIMESTAMP_SIZE);
    let issued = u64::from_le_bytes(timestamp.try_into().unwrap());
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else { return };
    let Some(age_ms) = now.as_millis().checked_sub(issued.into()) else { return };

    let last = payload.iter().rposition(|&code| code != 0);
    let codes = &payload[..last.map_or(0, |index| index + 1)];

    if !visible || age_ms > 1000 || codes.len() < 12 || !codes.iter().copied().all(printable) {
        eprintln!("MAGO-LOGIN skipped invalid, hidden or stale request");
        return;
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
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame() -> [u8; 72] {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let mut frame = [0; 72];
        frame[..8].copy_from_slice(&(now.as_millis() as u64).to_le_bytes());
        frame[8..20].fill(30);
        frame
    }

    fn receive(data: &[u8]) -> Option<Receiver<Request>> {
        let (sender, receiver) = mpsc::channel();
        read_pipe(data, sender);
        Some(receiver)
    }

    #[test]
    fn one_batch_with_shift_and_return() {
        let mut data = frame();
        data[8] = 0x80 | 30;
        let mut pending = receive(&data.repeat(2));
        let mut events = Vec::new();
        poll(&mut pending, false, true, |code, make| events.push((code, make)));
        assert_eq!(events.len(), 28);
        assert_eq!(&events[..4], &[(42, true), (30, true), (30, false), (42, false)]);
        assert_eq!(&events[26..], &[(28, true), (28, false)]);
        assert!(pending.is_none());
        poll(&mut pending, false, true, |_, _| panic!("replayed login"));
    }

    #[test]
    fn manual_input_disarms_an_empty_queue() {
        let (sender, receiver) = mpsc::channel();
        let mut pending = Some(receiver);

        poll(&mut pending, true, true, |_, _| panic!("typed after interaction"));
        assert!(sender.send(Request(frame())).is_err());
    }

    #[test]
    fn reject_before_sending_any_key() {
        let valid = frame();

        let mut stale = valid;
        stale[..8].fill(0);

        let mut invalid = valid;
        invalid[19] = 28;

        for (data, input, visible) in [
            (&valid[..], true, true),
            (&valid[..], false, false),
            (&valid[..71], false, true),
            (&stale[..], false, true),
            (&invalid[..], false, true),
        ] {
            let mut pending = receive(data);
            poll(&mut pending, input, visible, |_, _| panic!("unexpected key"));
            assert!(pending.is_none());
        }
    }
}
