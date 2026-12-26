//! AppleS8000AES synchronous command queue. The three virtual device
//! keys belong to the private machine. DMA never leaves guest RAM.
use super::{Board, Cache, store};
use aes::cipher::{BlockDecrypt, BlockEncrypt, BlockSizeUser, KeyInit, consts::U16};
use anyhow::{Context, Result, bail, ensure};
use guestmem::GuestMemory;

#[derive(Default)]
struct Key {
    bytes: [u8; 32],
    len: usize,
    encrypt: bool,
    cbc: bool,
}

#[derive(Default)]
pub(super) struct Engine {
    slots: [Option<[u8; 32]>; 3],
    keys: [Key; 2],
    iv: [[u8; 16]; 4],
    // One command word plus at most eight words of key material.
    fifo: [u32; 9],
    queued: usize,
    buffer: Vec<u8>,
    status: u32,
    enable: u32,
    watermark: u32,
    flag: u32,
}

impl Engine {
    pub fn from_keys(bytes: &[u8]) -> Result<Self> {
        let (slots, remaining) = bytes.as_chunks::<32>();
        ensure!(
            slots.len() == 3 && remaining.is_empty(),
            "invalid VMApple device keys"
        );
        Ok(Self {
            slots: std::array::from_fn(|i| Some(slots[i])),
            ..Self::default()
        })
    }

    pub fn irq(&self) -> bool {
        self.status & self.enable != 0
    }

    pub fn access(
        &mut self,
        board: Board,
        ram: &GuestMemory,
        cache: &mut Cache,
        reg: u64,
        bytes: &mut [u8],
        load: bool,
    ) -> Result<()> {
        let data: &mut [u8; 4] = bytes.try_into().context("invalid AES register access")?;
        if load {
            let value = match reg {
                0xc => 0x3f80,
                0x18 => self.status,
                0x1c => self.enable,
                0x20 => self.watermark,
                0x24 => 2,
                0x30 => self.flag,
                _ => bail!("unsupported AES register read at {reg:#x}"),
            };
            *data = u32::to_le_bytes(value);
        } else {
            let value = u32::from_le_bytes(*data);
            match reg {
                8 => {}
                0x18 => self.status &= !value,
                0x1c => self.enable = value,
                0x20 => self.watermark = value,
                0x200 => self.word(board, ram, cache, value)?,
                _ => bail!("unsupported AES register write at {reg:#x}"),
            }
        }
        Ok(())
    }

    fn word(
        &mut self,
        board: Board,
        ram: &GuestMemory,
        cache: &mut Cache,
        value: u32,
    ) -> Result<()> {
        ensure!(self.queued < self.fifo.len(), "AES FIFO overflow");
        self.fifo[self.queued] = value;
        self.queued += 1;

        let cmd = self.fifo[0];
        let op = cmd >> 28;
        let select = (cmd >> 24 & 7) as usize;
        let words = match op {
            1 if select == 0 => 4 + 2 * (cmd >> 22 & 3) as usize,
            1 | 3 | 8 => 0,
            2 => 4,
            5 => 3,
            6 => 1,
            _ => bail!("unsupported AES command {op}"),
        };
        ensure!(words < self.fifo.len(), "invalid AES key length");
        if self.queued <= words {
            return Ok(());
        }

        let payload = &self.fifo[1..self.queued];
        let context = (cmd >> 27 & 1) as usize;
        let iv = (cmd >> 26 & 3) as usize;
        match op {
            1 => {
                ensure!(cmd >> 16 & 3 <= 1, "unsupported AES block mode");
                let key = &mut self.keys[context];
                if select == 0 {
                    key.len = size_of_val(payload);
                    copy_words(&mut key.bytes[..key.len], payload);
                } else {
                    let slot = self
                        .slots
                        .get_mut(select - 1)
                        .context("unknown virtual key slot")?;
                    key.bytes = device_key(slot)?;
                    key.len = key.bytes.len();
                }
                key.encrypt = cmd & 0x100000 != 0;
                key.cbc = cmd & 0x10000 != 0;
            }
            2 => copy_words(&mut self.iv[iv], payload),
            3 => {} // Fence. Commands retire in FIFO order.
            5 => {
                let len = (cmd & 0xffffff) as usize;
                ensure!(
                    len > 0 && len.is_multiple_of(16),
                    "invalid AES transfer length"
                );
                // The DMA header packs both physical addresses' upper 16 bits.
                let high = u64::from(payload[0]);
                let src = (high >> 16) << 32 | u64::from(payload[1]);
                let dst = (high & 0xffff) << 32 | u64::from(payload[2]);
                let source = board.ram(src, len).context("AES source outside RAM")?;
                let target = board.ram(dst, len).context("AES destination outside RAM")?;

                // Read the full input before writing any overlapping destination.
                self.buffer.resize(len, 0);
                ram.read_at(source, &mut self.buffer)?;
                let iv = &mut self.iv[(cmd >> 25 & 3) as usize];
                self.keys[context].apply(iv, &mut self.buffer)?;
                store(ram, cache, dst, target, &self.buffer)?;
            }
            6 => {
                let dst = (u64::from(cmd & 255) << 32) | u64::from(payload[0]);
                let bytes = &self.iv[iv];
                let target = board
                    .ram(dst, bytes.len())
                    .context("AES destination outside RAM")?;
                store(ram, cache, dst, target, bytes)?;
            }
            8 => {
                self.flag = cmd & 255;
                if cmd & 0x8000000 != 0 {
                    self.status |= 32;
                }
            }
            _ => unreachable!(),
        }
        self.queued = 0;
        Ok(())
    }
}

fn copy_words(bytes: &mut [u8], words: &[u32]) {
    for (chunk, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *chunk = word.to_le_bytes();
    }
}

fn device_key(slot: &mut Option<[u8; 32]>) -> Result<[u8; 32]> {
    if let Some(key) = slot {
        return Ok(*key);
    }
    let mut key = [0; 32];
    getrandom::fill(&mut key).map_err(|err| anyhow::anyhow!("VMApple device key: {err}"))?;
    *slot = Some(key);
    Ok(key)
}

impl Key {
    fn apply(&self, iv: &mut [u8; 16], bytes: &mut [u8]) -> Result<()> {
        match self.len {
            16 => self.cipher::<aes::Aes128>(iv, bytes),
            24 => self.cipher::<aes::Aes192>(iv, bytes),
            32 => self.cipher::<aes::Aes256>(iv, bytes),
            _ => bail!("uninitialized AES key"),
        }
    }

    fn cipher<C>(&self, iv: &mut [u8; 16], bytes: &mut [u8]) -> Result<()>
    where
        C: KeyInit + BlockEncrypt + BlockDecrypt + BlockSizeUser<BlockSize = U16>,
    {
        let cipher = C::new_from_slice(&self.bytes[..self.len])
            .map_err(|_| anyhow::anyhow!("invalid AES key"))?;

        for block in bytes.as_chunks_mut::<16>().0 {
            if self.encrypt {
                if self.cbc {
                    xor_iv(block, iv);
                }
                cipher.encrypt_block((&mut *block).into());
                if self.cbc {
                    *iv = *block;
                }
            } else {
                let ciphertext = *block;
                cipher.decrypt_block((&mut *block).into());
                if self.cbc {
                    xor_iv(block, iv);
                    *iv = ciphertext;
                }
            }
        }
        Ok(())
    }
}

fn xor_iv(block: &mut [u8; 16], iv: &[u8; 16]) {
    for (byte, mask) in block.iter_mut().zip(iv) {
        *byte ^= mask;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fifo_cbc_dma_and_flag_interrupt() {
        let board = Board::apple(4096);
        let base = board.base as u32;
        let ram = GuestMemory::allocate(board.size);
        let mut cache = Cache::default();
        let mut engine = Engine::default();

        // NIST SP 800-38A F.2.1, first AES-128-CBC block.
        let plain = 0x6bc1bee22e409f96e93d7e117393172au128.to_be_bytes();
        let expected = 0x7649abac8119b246cee98e9b12e9197du128.to_be_bytes();
        ram.write_at(0, &plain).unwrap();
        let key = [0x16157e2b, 0xa6d2ae28, 0x8815f7ab, 0x3c4fcf09];
        let iv = [0x20000000, 0x03020100, 0x07060504, 0x0b0a0908, 0x0f0e0d0c];
        let encrypt = [
            0x50000010,
            0,
            base,
            base + 16,
            0x60000000,
            base + 32,
            0x880000fe,
        ];
        for word in [0x10110000].into_iter().chain(key).chain(iv).chain(encrypt) {
            let mut bytes = word.to_le_bytes();
            engine
                .access(board, &ram, &mut cache, 0x200, &mut bytes, false)
                .unwrap();
        }

        let mut block = [0; 16];
        for offset in [16, 32] {
            ram.read_at(offset, &mut block).unwrap();
            assert_eq!(block, expected);
        }
        assert_eq!(engine.flag, 0xfe);
        assert!(!engine.irq());

        for (reg, high) in [(0x1c, true), (0x18, false)] {
            let mut bytes = 32u32.to_le_bytes();
            engine
                .access(board, &ram, &mut cache, reg, &mut bytes, false)
                .unwrap();
            assert_eq!(engine.irq(), high);
        }

        // Decrypt in place with a fresh IV.
        let decrypt = [0x50000010, 0, base + 16, base + 16];
        for word in [0x10010000].into_iter().chain(key).chain(iv).chain(decrypt) {
            engine.word(board, &ram, &mut cache, word).unwrap();
        }
        ram.read_at(16, &mut block).unwrap();
        assert_eq!(block, plain);
    }

    #[test]
    fn invalid_transfers_never_touch_memory_outside_ram() {
        let board = Board::apple(4096);
        let base = board.base as u32;
        let ram = GuestMemory::allocate(board.allocation());
        let mut cache = Cache::default();
        for (length, high, src, dst) in [
            (16, 0, base - 1, base),
            (16, 0, base, base + 4095),
            (16, 1, base, base),
            (16, 0x10000, base, base),
            (0, 0, base, base),
            (15, 0, base, base),
        ] {
            let mut engine = Engine::default();
            for word in [0x10100000, 0, 0, 0, 0, 0x50000000 | length, high, src] {
                engine.word(board, &ram, &mut cache, word).unwrap();
            }
            assert!(engine.word(board, &ram, &mut cache, dst).is_err());
            assert_eq!(ram.read_plain::<u64>(4096).unwrap(), 0);
        }
    }
}
