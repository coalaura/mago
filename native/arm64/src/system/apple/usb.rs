//! Headless host for Apple's VirtIO USB device controller. Requests travel
//! through the guest's two split rings, never to a physical host USB device.
//! Only use the vendor mux interface. An NCM-only configuration is
//! insufficient for a restore, even when it exposes a pair of bulk pipes.
use anyhow::{Context, Result, bail, ensure};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

// Supervisor pipe framing, shared with arm64/mux.go.
const CONFIRM_WRITES: u8 = 254;
const END_SESSION: u8 = 255;
const POLL_HOST: u8 = 0x80;
const MAX_TRANSFERS: u8 = 12;

#[derive(Default, Debug, Clone, Copy, PartialEq)]
enum Stage {
    #[default]
    Reset,
    Device,
    Config,
    SetConfig,
    Version,
    Connected,
    Session,
}

#[derive(Default, Debug, PartialEq)]
struct Endpoints {
    input: u8,
    output: u8,
}

fn endpoints(mut bytes: &[u8]) -> Result<Endpoints> {
    ensure!(
        bytes.len() >= 9
            && bytes[..2] == [9, 2]
            && bytes[5] != 0
            && u16::from_le_bytes([bytes[2], bytes[3]]) as usize == bytes.len(),
        "invalid USB configuration"
    );
    let mut matched = false;
    let mut candidate = Endpoints::default();
    let mut selected = None;
    while !bytes.is_empty() {
        let size = bytes[0] as usize;
        ensure!(size >= 2 && size <= bytes.len(), "malformed USB descriptor");
        let (desc, rest) = bytes.split_at(size);
        bytes = rest;
        match desc[1] {
            4 => {
                ensure!(size >= 9, "short USB interface");
                matched = desc[3] == 0 && desc[5..8] == [255, 254, 2];
                candidate = Endpoints::default();
            }
            5 if matched => {
                ensure!(size >= 7, "short USB endpoint");
                if desc[3] & 3 != 2 {
                    continue;
                }
                let ep = desc[2];
                ensure!(ep & 15 != 0 && ep & 0x70 == 0, "invalid USB bulk endpoint");
                if ep & 128 == 0 {
                    candidate.output = ep;
                } else {
                    candidate.input = ep;
                }
                if candidate.input != 0 && candidate.output != 0 {
                    selected.get_or_insert(std::mem::take(&mut candidate));
                    matched = false;
                }
            }
            _ => {}
        }
    }
    selected.context("no USB mux interface in the Apple restore configuration")
}

#[derive(Default)]
pub(super) struct Usb {
    poll: Option<Instant>,
    stage: Stage,
    requests: VecDeque<Vec<u8>>,
    endpoints: Endpoints,
    pub done: bool,
    pub confirm_writes: bool,
}

impl Usb {
    pub fn start(&mut self) {
        *self = Self::default();
        self.requests.push_back(vec![0, 0, 0, 0, 0, 2]);
    }

    pub fn next(&mut self) -> Option<Vec<u8>> {
        self.requests.pop_front()
    }

    fn request(endpoint: u8, len: usize) -> Vec<u8> {
        let mut request = Vec::with_capacity(6 + len);
        request.extend((len as u32).to_le_bytes());
        request.extend([endpoint, 1]);
        request
    }

    fn send(&mut self, endpoint: u8, bytes: &[u8]) {
        let mut request = Self::request(endpoint, bytes.len());
        request.extend_from_slice(bytes);
        self.requests.push_back(request);
    }

    fn receive(&mut self) {
        self.requests
            .push_back(vec![0, 64, 0, 0, self.endpoints.input, 1]);
    }

    pub fn waiting_on_host(&self) -> bool {
        self.poll.is_some() && !self.done
    }

    pub fn in_session(&self) -> bool {
        self.stage == Stage::Session
    }

    pub fn connect(&mut self) -> Result<bool> {
        // The outstanding bulk IN can stay pending while the guest waits
        // for TLS data. A poll can submit OUT transfers without adding a
        // second IN descriptor or disturbing the transfer sequence.
        if self.stage == Stage::Session
            && self.requests.is_empty()
            && self
                .poll
                .is_some_and(|t| t.elapsed() >= Duration::from_millis(10))
        {
            self.exchange_batch(&[], io::stdin().lock(), io::stdout().lock(), false)?;
            return Ok(!self.requests.is_empty());
        }
        if self.stage != Stage::Connected {
            return Ok(false);
        }
        self.exchange(&[], io::stdin().lock(), io::stdout().lock())?;
        self.stage = Stage::Session;
        Ok(true)
    }

    // Child stdout is a private pipe, never the guest console. Each bulk IN
    // transfer is followed by a bounded batch of OUT transfers. Blocking here
    // pauses the single VP while the supervisor fetches restore components.
    fn exchange(&mut self, data: &[u8], input: impl Read, output: impl Write) -> Result<()> {
        self.exchange_batch(data, input, output, true)
    }

    fn exchange_batch(
        &mut self,
        data: &[u8],
        mut input: impl Read,
        mut output: impl Write,
        post_read: bool,
    ) -> Result<()> {
        // The guest can complete a larger mux packet than the bulk
        // request size, in particular when returning a failure log.
        ensure!(data.len() <= 1 << 20, "oversize USB IN transfer");
        output.write_all(&(data.len() as u32).to_be_bytes())?;
        output.write_all(data)?;
        output.flush()?;
        let mut header = [0];
        input
            .read_exact(&mut header)
            .context("restore host disconnected")?;
        let [count] = header;
        if matches!(count, CONFIRM_WRITES | END_SESSION) {
            self.confirm_writes = count == CONFIRM_WRITES;
            self.done = true;
            return Ok(());
        }

        self.poll = (count & POLL_HOST != 0).then(Instant::now);
        let count = count & !POLL_HOST;
        ensure!(count <= MAX_TRANSFERS, "invalid restore transfer count");
        for _ in 0..count {
            let mut size = [0; 4];
            input.read_exact(&mut size)?;
            let len = u32::from_be_bytes(size) as usize;
            ensure!((16..=16_384).contains(&len), "invalid USB OUT length");

            let mut request = Self::request(self.endpoints.output, len);
            let start = request.len();
            request.resize(start + len, 0);
            input.read_exact(&mut request[start..])?;
            self.requests.push_back(request);
        }
        if post_read {
            self.receive();
        }
        Ok(())
    }

    pub fn response(&mut self, reply: &[u8], verbose: bool) -> Result<()> {
        let (&[kind, ep], data) = reply
            .split_first_chunk::<2>()
            .context("short USB response")?;
        // A poll's OUT transfers can cross the response to the
        // existing IN. Only the guest response queues another read.
        ensure!(
            self.requests.len() <= 2 * usize::from(MAX_TRANSFERS) + 1,
            "too many queued USB requests"
        );
        if kind == 4 {
            *self = Self::default();
            self.send(0, &[128, 6, 0, 1, 0, 0, 18, 0]);
            self.stage = Stage::Device;
            return Ok(());
        }
        ensure!(
            kind == 1,
            "USB {:?} failed with response {kind}",
            self.stage
        );
        if self.stage == Stage::Connected
            || ep != 0 && ep == self.endpoints.output && data.is_empty()
        {
            return Ok(());
        }
        let expected = match self.stage {
            Stage::Session | Stage::Version => self.endpoints.input,
            _ => 0,
        };
        ensure!(ep == expected, "unexpected VMApple USB endpoint");
        match self.stage {
            Stage::Device => {
                ensure!(
                    data.len() == 18
                        && data[..2] == [18, 1]
                        && data[8..10] == [0xac, 5]
                        && data[17] != 0,
                    "invalid Apple USB device descriptor"
                );
                if verbose {
                    eprintln!(
                        "VMApple | USB device 05ac:{:04x}",
                        u16::from_le_bytes([data[10], data[11]])
                    );
                }
                self.send(0, &[128, 6, 0, 2, 0, 0, 0, 4]);
                self.stage = Stage::Config;
            }
            Stage::Config => {
                self.endpoints = endpoints(data)?;
                self.send(0, &[0, 9, data[5], 0, 0, 0, 0, 0]);
                self.stage = Stage::SetConfig;
            }
            Stage::SetConfig => {
                ensure!(data.is_empty(), "USB SET_CONFIGURATION failed");
                let version = [0u32, 20, 2, 0, 0].map(u32::to_be_bytes);
                self.send(self.endpoints.output, version.as_flattened());
                self.receive();
                self.stage = Stage::Version;
            }
            Stage::Session => {
                self.exchange(data, io::stdin().lock(), io::stdout().lock())?;
            }
            Stage::Version => {
                ensure!(
                    data.len() == 20
                        && data[..4] == [0; 4]
                        && data[4..8] == (data.len() as u32).to_be_bytes()
                        && data[8..12] == 2u32.to_be_bytes(),
                    "unsupported USB mux version"
                );
                self.send(
                    self.endpoints.output,
                    &[
                        0, 0, 0, 2, 0, 0, 0, 17, 0xfe, 0xed, 0xfa, 0xce, 0, 0, 0xff, 0xff, 7,
                    ],
                );
                self.stage = Stage::Connected;
                if verbose {
                    eprintln!("VMApple | USB mux version 2 negotiated");
                }
            }
            _ => bail!("unexpected VMApple USB response"),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const MUX_HEADER: usize = 36;
    const CONFIG: [u8; 32] = [
        9, 2, 32, 0, 1, 1, 5, 192, 250, 9, 4, 0, 0, 2, 255, 254, 2, 10, 7, 5, 3, 2, 0, 2, 0, 7, 5,
        132, 2, 0, 2, 0,
    ];

    #[test]
    fn enumeration_uses_the_declared_endpoints() {
        let mut usb = Usb::default();
        usb.start();
        assert_eq!(usb.next().unwrap(), [0, 0, 0, 0, 0, 2]);
        usb.response(&[4, 16], false).unwrap();
        assert_eq!(&usb.next().unwrap()[6..], &[128, 6, 0, 1, 0, 0, 18, 0]);
        usb.response(
            &[
                1, 0, 18, 1, 16, 2, 0, 0, 0, 64, 0xac, 5, 0xac, 18, 1, 2, 1, 2, 3, 4,
            ],
            false,
        )
        .unwrap();
        assert_eq!(&usb.next().unwrap()[6..], &[128, 6, 0, 2, 0, 0, 0, 4]);
        let config = [&[1, 0][..], &CONFIG].concat();
        usb.response(&config, false).unwrap();
        assert_eq!(&usb.next().unwrap()[6..], &[0, 9, 1, 0, 0, 0, 0, 0]);
        usb.response(&[1, 0], false).unwrap();
        let version = usb.next().unwrap();
        assert_eq!(version[4], 3);
        assert_eq!(usb.next().unwrap(), [0, 64, 0, 0, 132, 1]);
        usb.response(&[1, 3], false).unwrap();
        usb.response(&[&[1, 132][..], &version[6..]].concat(), false)
            .unwrap();
        assert_eq!(usb.stage, Stage::Connected);
        assert!(!usb.in_session());
        assert_eq!(usb.next().unwrap()[22], 7);

        let mut frames = vec![1, 0, 0, 0, 16];
        frames.extend(0..16);
        let mut sent = Vec::new();
        usb.exchange(&[], frames.as_slice(), &mut sent).unwrap();
        assert_eq!(sent, [0; 4]);
        let request = usb.next().unwrap();
        assert_eq!(request[..6], [16, 0, 0, 0, 3, 1]);
        assert_eq!(request[6..], frames[5..]);
        assert_eq!(usb.next().unwrap()[4], 132);
        assert!(!usb.done);

        assert!(usb.exchange(&[], &[1, 0, 1, 0, 0][..], Vec::new()).is_err());
        let error = usb
            .exchange(&[], &[MAX_TRANSFERS + 1][..], Vec::new())
            .unwrap_err();
        assert_eq!(error.to_string(), "invalid restore transfer count");
        assert!(usb.exchange(&[], &[][..], Vec::new()).is_err());
        usb.exchange(&[], &[255][..], Vec::new()).unwrap();
        assert!(usb.done);
        assert!(!usb.confirm_writes);

        let mut installed = Usb::default();
        installed.exchange(&[], &[254][..], Vec::new()).unwrap();
        assert!(installed.done && installed.confirm_writes);
    }

    #[test]
    fn full_window_precedes_the_next_bulk_read() {
        let mut usb = Usb {
            stage: Stage::Session,
            endpoints: endpoints(&CONFIG).unwrap(),
            ..Default::default()
        };

        // A checksum tail, ten full chunks and the remainder of a 128 KiB window.
        let mut sizes = [12 * 1024; 12];
        sizes[0] = 20;
        sizes[11] = 8 * 1024 - sizes[0];

        let mut frames = Vec::with_capacity(1 + sizes.len() * (4 + MUX_HEADER) + 128 * 1024);
        frames.push(sizes.len() as u8);
        for (index, &size) in sizes.iter().enumerate() {
            let len = MUX_HEADER + size;
            frames.extend((len as u32).to_be_bytes());
            frames.resize(frames.len() + len, index as u8);
        }

        usb.exchange(&[], frames.as_slice(), Vec::new()).unwrap();
        for (index, &size) in sizes.iter().enumerate() {
            let request = usb.next().unwrap();
            assert_eq!(request.len(), 6 + MUX_HEADER + size);
            assert_eq!(request[4..7], [3, 1, index as u8]);
            usb.response(&[1, 3], false).unwrap();
        }

        assert_eq!(usb.next().unwrap(), [0, 64, 0, 0, 132, 1]);
        assert!(usb.next().is_none());
    }

    #[test]
    fn descriptors_cannot_mix_interfaces_or_overrun() {
        assert!(endpoints(&CONFIG[..31]).is_err());
        let mut bad = CONFIG;
        bad[9] = 0;
        assert!(endpoints(&bad).is_err());
        let mut bad = CONFIG;
        bad[14] = 2;
        assert!(endpoints(&bad).is_err());
        let mut bad = CONFIG;
        bad[27] = 4;
        assert!(endpoints(&bad).is_err());
        assert!(Usb::default().response(&[1], false).is_err());
    }
    #[test]
    fn idle_proxy_poll_keeps_one_outstanding_read() {
        let mut usb = Usb::default();
        let mut reply = vec![POLL_HOST | 1, 0, 0, 0, 16];
        reply.extend([7; 16]);
        usb.exchange_batch(&[], reply.as_slice(), Vec::new(), false)
            .unwrap();
        assert!(usb.poll.is_some());
        assert_eq!(usb.next().unwrap().len(), 22);
        assert!(usb.next().is_none());
        usb.exchange_batch(&[], &[0][..], Vec::new(), false)
            .unwrap();
        assert!(usb.poll.is_none());
        assert!(usb.next().is_none());
    }
}
