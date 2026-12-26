//! PL011 console. Only Linux boots read stdin. The isolated engine owns
//! the blocking reader thread and exits when the VM powers off.
use super::{Distributor, Vp};
use std::io::{self, Read, Write};
use std::sync::{Arc, mpsc};
use vmcore::line_interrupt::{LineInterrupt, LineSetTarget};

// Device-tree SPI numbers start at interrupt ID 32.
pub(super) const UART_SPI: u32 = 1;

struct SerialIrq(Arc<Distributor>);

impl LineSetTarget for SerialIrq {
    fn set_irq(&self, vector: u32, high: bool) {
        self.0.set_spi_irq(vector, high);
    }
}

impl Vp {
    pub fn live(&self) -> bool {
        matches!(self.boot.target, super::Target::Linux)
    }

    pub fn serial_irq(&self) -> LineInterrupt {
        let target = SerialIrq(self.gic.dist.clone());
        LineInterrupt::new_with_target("pl011", Arc::new(target), 32 + UART_SPI)
    }
}

pub struct Console {
    pub bytes: Vec<u8>,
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
    pub fn new(live: bool) -> io::Result<Self> {
        if !live {
            return Ok(Self {
                bytes: Vec::with_capacity(crate::GREETING.len()),
                input: None,
            });
        }

        let (sender, receiver) = mpsc::sync_channel(4096);
        std::thread::Builder::new()
            .name("arm64-stdin".into())
            .spawn(move || read_stdin(sender))?;

        Ok(Self {
            bytes: Vec::new(),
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
        if self.input.is_some() {
            let mut out = io::stdout().lock();
            for &byte in data {
                if matches!(byte, b'\n' | b'\r' | b'\t' | 32..=126) {
                    out.write_all(&[byte])?;
                }
            }

            // Shell prompts often lack a trailing newline.
            out.flush()?;
        } else if self.bytes.len() < 4096 {
            self.bytes.extend_from_slice(data);
        }

        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
