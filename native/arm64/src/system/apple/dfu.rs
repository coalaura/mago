//! Firmware-side USB for VMApple. Read the device, serial and nonce descriptors
//! from AVPBooter before starting the restore OS on the same virtual Mac.
use super::{Board, Cache, PAGE};
use anyhow::{Context, Result, bail, ensure};
use guestmem::GuestMemory;
use std::sync::{Arc, OnceLock};

#[derive(Default)]
enum Stage {
    #[default]
    Reset,
    Device,
    Serial,
    Nonces {
        epoch: u8,
        cpfm: u8,
    },
    Complete,
}

#[derive(Default)]
pub(super) struct Dfu {
    pub descriptor: Arc<OnceLock<String>>,
    selected: usize,
    irq: u64,
    idle: [bool; 2],
    pending: Option<u64>,
    request: Vec<u8>,
    stage: Stage,
}

impl Dfu {
    pub fn access(
        &mut self,
        board: Board,
        ram: &GuestMemory,
        cache: &mut Cache,
        reg: u64,
        bytes: &mut [u8],
        load: bool,
    ) -> Result<()> {
        ensure!(
            matches!(bytes.len(), 1 | 2 | 4 | 8),
            "invalid DFU register width"
        );
        if load {
            let word = match reg {
                0 | 0x400 => 1,
                4 => 0x1a01,
                8 => 0x420,
                0x10 => u64::from(self.idle[self.selected]),
                0x404 => self.irq,
                0x410 => self.selected as u64,
                0x420 => u64::MAX,
                0x434 => 0,
                _ => bail!("unknown DFU register {reg:#x}"),
            };
            bytes.copy_from_slice(&word.to_le_bytes()[..bytes.len()]);
            return Ok(());
        }
        let mut raw = [0; 8];
        raw[..bytes.len()].copy_from_slice(bytes);
        let value = u64::from_le_bytes(raw);
        match reg {
            0x400 => {
                self.idle = [true; 2];
                self.pending = None;
                self.stage = Stage::Reset;
                self.request.clear();
                if value != 0 {
                    self.request.extend([0, 0, 0, 0, 0, 2]);
                }
            }
            0x404 => self.irq = value,
            0x410 => {
                ensure!(value < 2, "invalid DFU queue");
                self.selected = value as usize;
            }
            0x408 => {
                if self.selected == 0 {
                    ensure!(self.pending.is_none(), "overlapping DFU request");
                    self.pending = Some(value);
                    self.idle[0] = false;
                } else {
                    let mut reply = Vec::new();
                    transfer(board, ram, cache, value, false, &mut reply)?;
                    self.response(&reply)?;
                    self.idle[1] = true;
                }
                if !self.request.is_empty()
                    && let Some(ptr) = self.pending.take()
                {
                    transfer(board, ram, cache, ptr, true, &mut self.request)?;
                    self.request.clear();
                    self.idle[0] = true;
                }
            }
            _ => bail!("unknown DFU write at {reg:#x}"),
        }
        Ok(())
    }

    fn response(&mut self, reply: &[u8]) -> Result<()> {
        let (&[status, endpoint], data) = reply
            .split_first_chunk::<2>()
            .context("short firmware USB response")?;
        self.stage = match self.stage {
            Stage::Reset => {
                ensure!(status == 4, "expected firmware USB reset, got {status}");
                self.request
                    .extend([8, 0, 0, 0, 0, 1, 128, 6, 0, 1, 0, 0, 18, 0]);
                Stage::Device
            }
            Stage::Device => {
                ensure!(
                    status == 1
                        && endpoint == 0
                        && data.len() >= 18
                        && data[..2] == [18, 1]
                        && data[8..10] == [0xac, 5],
                    "expected an Apple DFU device"
                );
                // iSerialNumber identifies the string with the chip epoch and fusing mode.
                ensure!(data[16] != 0, "missing DFU serial number");
                self.request_string(data[16]);
                Stage::Serial
            }
            Stage::Serial => {
                let serial = string_descriptor(status, endpoint, data)?;
                let epoch = serial_byte(&serial, "SCEP")?;
                ensure!(epoch != 0, "empty DFU chip epoch");
                let cpfm = serial_byte(&serial, "CPFM")?;
                self.request_string(1);
                Stage::Nonces { epoch, cpfm }
            }
            Stage::Nonces { epoch, cpfm } => {
                let text = string_descriptor(status, endpoint, data)?;
                ensure!(text.contains("NONC:"), "missing firmware AP nonce");
                self.descriptor
                    .set(format!("SCEP:{epoch:02X} CPFM:{cpfm:02X} {text}"))
                    .map_err(|_| anyhow::anyhow!("duplicate nonce descriptor"))?;
                Stage::Complete
            }
            Stage::Complete => bail!("unexpected firmware response"),
        };
        Ok(())
    }

    fn request_string(&mut self, index: u8) {
        self.request
            .extend([8, 0, 0, 0, 0, 1, 128, 6, index, 3, 9, 4, 255, 0]);
    }
}

fn serial_byte(serial: &str, name: &str) -> Result<u8> {
    let mut fields = serial
        .split_ascii_whitespace()
        .filter_map(|field| field.split_once(':'))
        .filter_map(|(key, value)| (key == name).then_some(value));
    let field = fields
        .next()
        .with_context(|| format!("missing DFU {name}"))?;
    ensure!(
        fields.next().is_none() && field.len() == 2 && field.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid DFU {name}"
    );
    Ok(u8::from_str_radix(field, 16)?)
}

fn string_descriptor(status: u8, endpoint: u8, data: &[u8]) -> Result<String> {
    ensure!(
        status == 1
            && endpoint == 0
            && data.len() >= 2
            && data[1] == 3
            && usize::from(data[0]) <= data.len()
            && data[0] >= 2
            && data[0].is_multiple_of(2),
        "invalid DFU string descriptor"
    );
    let chars: Vec<_> = data[2..data[0] as usize]
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let text = String::from_utf16(&chars)?;
    ensure!(text.is_ascii(), "non-ASCII DFU string");
    Ok(text)
}

fn transfer(
    board: Board,
    ram: &GuestMemory,
    cache: &mut Cache,
    ptr: u64,
    write: bool,
    buffer: &mut Vec<u8>,
) -> Result<()> {
    let mut pos = 0;
    for index in 0..5 {
        let desc = board
            .ram(
                ptr.checked_add(index * 16).context("DFU descriptor overflow")?,
                16,
            )
            .context("invalid DFU descriptor address")?;
        let pa = ram.read_plain::<u64>(desc)?;
        let len = ram.read_plain::<u32>(desc + 8)? as usize;
        let flags = ram.read_plain::<u16>(desc + 14)?;
        if (flags & 2 != 0) == write && len > 0 {
            let dst = board.ram(pa, len).context("invalid DFU buffer")?;
            if write {
                let n = len.min(buffer.len() - pos);
                if n > 0 {
                    for page in pa / PAGE..=(pa + n as u64 - 1) / PAGE {
                        cache.written(page * PAGE);
                    }
                    ram.write_at(dst, &buffer[pos..pos + n])?;
                    pos += n;
                }
            } else {
                ensure!(len <= 65_536 - buffer.len(), "oversized firmware USB reply");
                buffer.resize(pos + len, 0);
                ram.read_at(dst, &mut buffer[pos..])?;
                pos += len;
            }
        }
        if flags & 1 == 0 {
            ensure!(pos == buffer.len(), "short firmware USB chain");
            return Ok(());
        }
    }
    bail!("unterminated firmware USB chain")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dfu_enumeration() {
        let mut dfu = Dfu::default();
        assert!(dfu.response(&[1, 0]).is_err());
        dfu.response(&[4, 0]).unwrap();
        assert_eq!(&dfu.request[6..], &[128, 6, 0, 1, 0, 0, 18, 0]);
        dfu.request.clear();
        let mut device = [0; 20];
        device[..4].copy_from_slice(&[1, 0, 18, 1]);
        assert!(dfu.response(&device).is_err());
        device[10..12].copy_from_slice(&[0xac, 5]);
        assert!(dfu.response(&device).is_err());
        device[18] = 4;
        dfu.response(&device).unwrap();
        assert_eq!(&dfu.request[6..], &[128, 6, 4, 3, 9, 4, 255, 0]);
        dfu.request.clear();
        let string = |text: &str| {
            let mut bytes = vec![1, 0, 0, 3];
            bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
            bytes[2] = (bytes.len() - 2) as u8;
            bytes
        };
        for bad in [
            "SDOM:01",
            "SCEP:01",
            "SCEP:01 CPFM:+3",
            "SCEP:01 CPFM:03 CPFM:03",
            "SCEP:00 CPFM:03",
            "SCEP:+1 CPFM:03",
            "SCEP:FFF CPFM:03",
            "SCEP:01 SCEP:02 CPFM:03",
        ] {
            assert!(dfu.response(&string(bad)).is_err());
        }
        dfu.response(&string("SDOM:01 CPFM:03 SCEP:0A BDID:20"))
            .unwrap();
        assert_eq!(&dfu.request[6..], &[128, 6, 1, 3, 9, 4, 255, 0]);
        assert!(dfu.response(&[1, 0, 5, 3, 0, 0, 0]).is_err());
        assert!(dfu.response(&[1, 0, 20, 3]).is_err());
        let text = format!(" NONC:{} SNON:{}", "ab".repeat(32), "cd".repeat(20));
        let bytes = string(&text);
        dfu.response(&bytes).unwrap();
        assert_eq!(
            dfu.descriptor.get(),
            Some(&format!("SCEP:0A CPFM:03 {text}"))
        );
        assert!(dfu.response(&bytes).is_err());
    }
}
