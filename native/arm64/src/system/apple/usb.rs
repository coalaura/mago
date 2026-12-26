//! Headless host for Apple's VirtIO USB device controller. Requests travel
//! through the guest's two split rings, never to a physical host USB device.
//! Only use the vendor mux interface. An NCM-only configuration is
//! insufficient for a restore, even when it exposes a pair of bulk pipes.
use anyhow::{Context, Result, bail, ensure};
use std::collections::VecDeque;

#[derive(Default, Debug, Clone, Copy, PartialEq)]
enum Stage {
    #[default]
    Reset,
    Device,
    Config,
    SetConfig,
    Version,
    Connected,
    Query,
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
    stage: Stage,
    requests: VecDeque<Vec<u8>>,
    endpoints: Endpoints,
    client: super::mux::Client,
}

impl Usb {
    pub fn start(&mut self) {
        *self = Self::default();
        self.requests.push_back(vec![0, 0, 0, 0, 0, 2]);
    }

    pub fn next(&mut self) -> Option<Vec<u8>> {
        self.requests.pop_front()
    }

    fn send(&mut self, endpoint: u8, bytes: &[u8]) {
        let mut request = Vec::with_capacity(6 + bytes.len());
        request.extend((bytes.len() as u32).to_le_bytes());
        request.extend([endpoint, 1]);
        request.extend_from_slice(bytes);
        self.requests.push_back(request);
    }

    fn receive(&mut self) {
        self.requests
            .push_back(vec![0, 64, 0, 0, self.endpoints.input, 1]);
    }

    pub fn query(&mut self) -> bool {
        if self.stage != Stage::Connected {
            return false;
        }

        let syn = self.client.connect();
        self.send(self.endpoints.output, &syn);
        self.receive();
        self.stage = Stage::Query;
        true
    }

    pub fn reply(&self) -> Option<&super::mux::Reply> {
        self.client.reply.as_ref()
    }

    pub fn response(&mut self, reply: &[u8], verbose: bool) -> Result<()> {
        let (&[kind, ep], data) = reply
            .split_first_chunk::<2>()
            .context("short USB response")?;
        ensure!(self.requests.len() < 8, "too many queued USB requests");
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
            Stage::Query | Stage::Version => self.endpoints.input,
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
            Stage::Query => {
                for msg in self.client.accept(data, verbose)? {
                    self.send(self.endpoints.output, &msg);
                }
                if self.reply().is_none() {
                    self.receive();
                }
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
        assert_eq!(usb.next().unwrap()[22], 7);
        assert!(usb.query());
        assert!(!usb.query());
        assert_eq!(usb.next().unwrap()[4], 3);
        assert_eq!(usb.next().unwrap()[4], 132);
        assert!(usb.reply().is_none());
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
}
