//! PL011 console. Only Linux boots read stdin. The isolated engine owns
//! the blocking reader thread and exits when the VM powers off.
use super::{Distributor, Target, Vp, apple};
use std::io::{self, Read, Write};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use vmcore::line_interrupt::{LineInterrupt, LineSetTarget};

// Device-tree SPI numbers start at interrupt ID 32.
pub(super) const UART_SPI: u32 = 1;
const RESTORE_LIMIT: usize = 512 << 10;
const CAPTURE_LIMIT: usize = 4096;

struct SerialIrq(Arc<Distributor>);

impl LineSetTarget for SerialIrq {
    fn set_irq(&self, vector: u32, high: bool) {
        self.0.set_spi_irq(vector, high);
    }
}

impl Vp {
    pub fn live(&self) -> bool {
        matches!(self.boot.target, Target::Linux)
    }

    pub fn console(&self) -> io::Result<Console> {
        if self.live() {
            return Console::interactive();
        }

        Ok(Console::capture(match &self.boot.target {
            Target::Xnu(dev) => Some(dev.restore_waiting.clone()),
            _ => None,
        }))
    }

    pub fn serial_irq(&self) -> LineInterrupt {
        let target = SerialIrq(self.gic.dist.clone());
        LineInterrupt::new_with_target("pl011", Arc::new(target), 32 + UART_SPI)
    }
}

pub struct Console {
    pub bytes: Vec<u8>,
    restore_waiting: Option<Arc<AtomicBool>>,
    input: Option<mpsc::Receiver<u8>>,
}

fn read_stdin(sender: mpsc::SyncSender<u8>) {
    let mut after_cr = false;
    for byte in io::stdin().lock().bytes().map_while(Result::ok) {
        // The guest tty maps CR to LF. Drop the LF in Windows line endings.
        let skip = after_cr && byte == b'\n';
        after_cr = byte == b'\r';

        if !skip && sender.send(byte).is_err() {
            break;
        }
    }
}

impl Console {
    pub fn capture(restore_waiting: Option<Arc<AtomicBool>>) -> Self {
        let capacity = if restore_waiting.is_some() {
            RESTORE_LIMIT
        } else {
            crate::GREETING.len()
        };
        Self {
            bytes: Vec::with_capacity(capacity),
            restore_waiting,
            input: None,
        }
    }

    fn capture_output(&mut self, data: &[u8]) -> io::Result<()> {
        let start = self.bytes.len();
        let Some(done) = &self.restore_waiting else {
            let remaining = CAPTURE_LIMIT.saturating_sub(start);
            self.bytes
                .extend_from_slice(&data[..data.len().min(remaining)]);
            return Ok(());
        };

        if data.len() > RESTORE_LIMIT.saturating_sub(start) {
            return Err(io::Error::other("restore serial capture limit exceeded"));
        }
        self.bytes.extend_from_slice(data);

        // PL011 writes may split a message anywhere. Check only complete
        // lines and leave the ordered boot checks to Vp::report.
        for (index, &byte) in data.iter().enumerate() {
            if byte != b'\n' {
                continue;
            }
            let line = self.bytes[..start + index]
                .rsplit(|&byte| byte == b'\n')
                .next()
                .unwrap_or_default();
            if std::str::from_utf8(line).is_ok_and(apple::waiting_for_host) {
                done.store(true, Ordering::Relaxed);
                break;
            }
        }
        Ok(())
    }

    fn interactive() -> io::Result<Self> {
        let (sender, receiver) = mpsc::sync_channel(4096);
        std::thread::Builder::new()
            .name("arm64-stdin".into())
            .spawn(move || read_stdin(sender))?;

        Ok(Self {
            bytes: Vec::new(),
            restore_waiting: None,
            input: Some(receiver),
        })
    }
}

impl Read for Console {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // serial_core::Connected interprets an empty read as Poll::Pending.
        let Some(input) = &self.input else {
            return Ok(0);
        };

        let mut count = 0;
        for (dst, byte) in buf.iter_mut().zip(input.try_iter()) {
            *dst = byte;
            count += 1;
        }

        Ok(count)
    }
}

impl Write for Console {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.restore_waiting.is_some() || self.input.is_some() {
            let mut out = io::stdout().lock();
            for &byte in data {
                if matches!(byte, b'\n' | b'\r' | b'\t' | 32..=126) {
                    out.write_all(&[byte])?;
                }
            }

            // Shell prompts often lack a trailing newline.
            out.flush()?;
        }

        if self.input.is_none() {
            self.capture_output(data)?;
        }

        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_waits_for_a_complete_host_prompt() {
        let done = Arc::new(AtomicBool::new(false));
        let mut console = Console::capture(Some(done.clone()));
        console.capture_output(b"boot\ncom.apple.xpc.").unwrap();
        console
            .capture_output(b"launchd|time (system) <Notice>: created\ncom.apple.xpc.launchd|time (pid/12 [restored_extern]) <Notice>: created\r")
            .unwrap();
        assert!(!done.load(Ordering::Relaxed));

        console
            .capture_output(
                b"\nwaiting for host to trigger start of restore [timeout of 120 seconds]\r",
            )
            .unwrap();
        assert!(!done.load(Ordering::Relaxed));
        console.capture_output(b"\nnext line\n").unwrap();
        assert!(done.load(Ordering::Relaxed));
        console.bytes.resize(RESTORE_LIMIT, 0);
        assert!(console.capture_output(b"x").is_err());
        assert_eq!(console.bytes.len(), RESTORE_LIMIT);
    }
}
