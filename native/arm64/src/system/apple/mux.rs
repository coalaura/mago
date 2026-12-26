//! A single in-process usbmux v2 connection to the restore service.
//! The sole application message is a length-prefixed QueryType plist.
//! No host listener, pairing record, personalization or installation.
use anyhow::{Context, Result, ensure};

const LOCAL: u16 = 49152;
const RESTORE: u16 = 62078;
const HOST_MAGIC: u32 = 0xfeedface;
const DEVICE_MAGIC: u32 = 0xfaceface;
const MAX_REPLY: usize = 64 << 10;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;
const QUERY: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>mago</string><key>Request</key><string>QueryType</string></dict></plist>"#;

#[derive(Default)]
pub(super) struct Client {
    tx: u16,
    rx: u16,
    sent: u32,
    received: u32,
    response: Vec<u8>,
    packets: u16,
    pub reply: Option<Reply>,
}

impl Client {
    fn packet(&mut self, flags: u8, data: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(36 + data.len());
        bytes.extend(6u32.to_be_bytes());
        bytes.extend(((36 + data.len()) as u32).to_be_bytes());
        bytes.extend(HOST_MAGIC.to_be_bytes());
        bytes.extend(self.tx.to_be_bytes());
        bytes.extend(self.rx.to_be_bytes());
        self.tx = self.tx.wrapping_add(1);
        bytes.extend(LOCAL.to_be_bytes());
        bytes.extend(RESTORE.to_be_bytes());
        bytes.extend(self.sent.to_be_bytes());
        bytes.extend(self.received.to_be_bytes());
        bytes.extend([0x50, flags, 2, 0, 0, 0, 0, 0]);
        bytes.extend(data);
        self.sent += data.len() as u32 + u32::from(flags & SYN != 0);
        bytes
    }

    pub fn connect(&mut self) -> Vec<u8> {
        // The setup message already used mux sequence number zero.
        *self = Self {
            tx: 1,
            rx: u16::MAX,
            ..Default::default()
        };
        self.packet(SYN, &[])
    }

    pub fn accept(&mut self, data: &[u8], verbose: bool) -> Result<Vec<Vec<u8>>> {
        self.packets += 1;
        ensure!(
            self.packets <= 64,
            "no QueryType reply after 64 USB transfers"
        );
        if data.is_empty() {
            return Ok(vec![]);
        }
        ensure!(
            data.len() >= 16
                && data[4..8] == (data.len() as u32).to_be_bytes()
                && data[8..12] == DEVICE_MAGIC.to_be_bytes(),
            "invalid usbmux frame"
        );
        self.rx = u16::from_be_bytes(data[12..14].try_into()?);
        if data[..4] == 1u32.to_be_bytes() {
            return Ok(vec![]);
        }
        ensure!(
            data[..4] == 6u32.to_be_bytes() && data.len() >= 36,
            "expected usbmux TCP reply"
        );
        let tcp = &data[16..];
        ensure!(
            tcp[..2] == RESTORE.to_be_bytes() && tcp[2..4] == LOCAL.to_be_bytes(),
            "unexpected usbmux port"
        );
        let seq = u32::from_be_bytes(tcp[4..8].try_into()?);
        let ack = u32::from_be_bytes(tcp[8..12].try_into()?);
        let flags = tcp[13];
        let offset = usize::from(tcp[12] >> 4) * 4;
        ensure!(
            (20..=tcp.len()).contains(&offset),
            "invalid usbmux header length"
        );
        ensure!(flags & RST == 0, "restore service reset the connection");
        if self.sent == 1 {
            ensure!(
                flags == (SYN | ACK) && ack == 1 && tcp.len() == offset,
                "expected SYN-ACK from restore service"
            );
            self.received = seq.wrapping_add(1);
            let mut query = Vec::with_capacity(4 + QUERY.len());
            query.extend((QUERY.len() as u32).to_be_bytes());
            query.extend_from_slice(QUERY);
            if verbose {
                eprintln!("VMApple | connected to restored on port {RESTORE}, sending QueryType");
            }
            return Ok(vec![self.packet(ACK, &[]), self.packet(ACK, &query)]);
        }
        ensure!(
            flags & !PSH == ACK && ack <= self.sent,
            "unexpected usbmux connection state"
        );
        let payload = &tcp[offset..];
        if payload.is_empty() {
            return Ok(vec![]);
        }
        ensure!(seq == self.received, "out-of-order usbmux data");
        self.received = self.received.wrapping_add(payload.len() as u32);
        self.receive_reply(payload)?;
        Ok(vec![self.packet(ACK, &[])])
    }

    fn receive_reply(&mut self, payload: &[u8]) -> Result<()> {
        ensure!(
            self.response.len() + payload.len() <= MAX_REPLY + 4,
            "oversized QueryType response"
        );
        self.response.extend_from_slice(payload);
        let Some((header, body)) = self.response.split_first_chunk::<4>() else {
            return Ok(());
        };
        let size = u32::from_be_bytes(*header) as usize;
        ensure!(
            (1..=MAX_REPLY).contains(&size) && body.len() <= size,
            "invalid QueryType response size"
        );
        if body.len() == size {
            self.reply = Some(parse_reply(body).context("invalid QueryType reply")?);
        }
        Ok(())
    }
}

pub(super) struct Reply {
    pub version: u64,
    pub serial: String,
}

// The pinned VMApple image answers even XML requests with a binary plist.
// Accept the small, flat dictionary used by QueryType. No recursive objects,
// external references, or allocations driven by guest-supplied lengths.
fn parse_reply(data: &[u8]) -> Option<Reply> {
    let (body, trailer) = data.split_at_checked(data.len().checked_sub(32)?)?;
    if !body.starts_with(b"bplist00") || trailer[6..8] != [1, 1] {
        return None;
    }
    let count = usize::try_from(u64::from_be_bytes(trailer[8..16].try_into().ok()?)).ok()?;
    let root = u8::try_from(u64::from_be_bytes(trailer[16..24].try_into().ok()?)).ok()?;
    let table = usize::try_from(u64::from_be_bytes(trailer[24..].try_into().ok()?)).ok()?;
    let (objects, offsets) = body.split_at_checked(table)?;
    if count != offsets.len()
        || count > 256
        || offsets.first() != Some(&8)
        || offsets.windows(2).any(|w| w[0] >= w[1])
        || *offsets.last()? as usize >= table
    {
        return None;
    }
    let object = |id: u8| {
        let i = usize::from(id);
        let start = usize::from(*offsets.get(i)?);
        let end = offsets
            .get(i + 1)
            .copied()
            .map(usize::from)
            .unwrap_or(table);
        objects.get(start..end)
    };
    let (marker, refs) = object(root)?.split_first()?;
    if !(0xd1..=0xde).contains(marker) || refs.len() != 2 * usize::from(marker & 15) {
        return None;
    }
    let (keys, values) = refs.split_at(refs.len() / 2);
    let mut serial = None;
    let mut version = None;
    let mut success = false;
    let mut restored = false;
    let mut model = false;
    for (&key, &value) in keys.iter().zip(values) {
        let value = object(value)?;
        match ascii(object(key)?)? {
            "Result" if !success => success = ascii(value)? == "Success",
            "Type" if !restored => restored = ascii(value)? == "com.apple.mobile.restored",
            "HardwareModel" if !model => model = ascii(value)? == "VMA2MACOSAP",
            "SerialNumber" if serial.is_none() => serial = Some(ascii(value)?),
            "RestoreProtocolVersion" if version.is_none() => {
                let (&tag, bytes) = value.split_first()?;
                if !(0x10..=0x13).contains(&tag) || bytes.len() != 1 << (tag & 3) {
                    return None;
                }
                version = Some(bytes.iter().fold(0u64, |v, &b| (v << 8) | u64::from(b)));
            }
            "SupportsBootedOSUSB" => (),
            _ => return None,
        }
    }
    let version = version?;
    if !success || !restored || !model || version == 0 {
        return None;
    }
    Some(Reply {
        version,
        serial: serial?.to_owned(),
    })
}

fn ascii(object: &[u8]) -> Option<&str> {
    let (len, bytes) = match object {
        [tag @ 0x50..=0x5e, bytes @ ..] => (tag & 15, bytes),
        [0x5f, 0x10, len, bytes @ ..] => (*len, bytes),
        _ => return None,
    };
    if usize::from(len) != bytes.len() || !bytes.is_ascii() {
        return None;
    }
    std::str::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    // QueryType from 26C91 with a synthetic serial number.
    const REPLY: &[u8] = b"bplist00\xd6\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\
        _\x10\x13SupportsBootedOSUSB\\SerialNumberTTypeVResult]HardwareModel_\x10\x16RestoreProtocolVersion\
        \x09\\VM000000002A_\x10\x19com.apple.mobile.restoredWSuccess[VMA2MACOSAP\x10\x0f\
        \x08\x15+8=DRkly\x95\x9d\xa9\
        \0\0\0\0\0\0\x01\x01\0\0\0\0\0\0\0\x0d\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\xab";

    #[test]
    fn vmapple_query_type_binary_plist() {
        assert_eq!(REPLY.len(), 216);
        let info = parse_reply(REPLY).unwrap();
        assert_eq!(info.version, 15);
        assert_eq!(info.serial, "VM000000002A");
        for end in 0..REPLY.len() {
            assert!(parse_reply(&REPLY[..end]).is_none());
        }
        for pos in 0..REPLY.len() {
            let mut bad = REPLY.to_vec();
            bad[pos] = 255;
            let _ = parse_reply(&bad);
        }
    }

    fn segment(seq: u32, ack: u32, flags: u8, data: &[u8]) -> Vec<u8> {
        let mut frame = vec![0; 36];
        frame[3] = 6;
        frame[4..8].copy_from_slice(&((36 + data.len()) as u32).to_be_bytes());
        frame[8..12].copy_from_slice(&DEVICE_MAGIC.to_be_bytes());
        frame[16..20].copy_from_slice(&[0xf2, 0x7e, 0xc0, 0]);
        frame[20..24].copy_from_slice(&seq.to_be_bytes());
        frame[24..28].copy_from_slice(&ack.to_be_bytes());
        frame[28] = 0x50;
        frame[29] = flags;
        frame.extend(data);
        frame
    }

    #[test]
    fn vmapple_v2_uses_distinct_host_and_device_headers() {
        // SYN-ACK observed from the VMApple 26C91 restore ramdisk. The
        // bottom nibble of the data offset byte is nonzero on this device.
        let mut reply = [
            0, 0, 0, 6, 0, 0, 0, 36, 0xfa, 0xce, 0xfa, 0xce, 0, 0, 0, 1, 0xf2, 0x7e, 0xc0, 0, 0, 0,
            0, 0, 0, 0, 0, 1, 0x5f, 0x12, 2, 0, 127, 0, 0, 1,
        ];
        let mut client = Client::default();
        let syn = client.connect();
        assert_eq!(&syn[8..12], &[0xfe, 0xed, 0xfa, 0xce]);
        let out = client.accept(&reply, false).unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(&out[1][40..], QUERY);
        client.connect();
        reply[8..12].copy_from_slice(&syn[8..12]);
        assert!(client.accept(&reply, false).is_err());
    }

    #[test]
    fn query_waits_for_a_complete_reply_across_transfers() {
        let mut client = Client::default();
        let syn = client.connect();
        assert_eq!(&syn[12..20], &[0, 1, 255, 255, 192, 0, 242, 126]);
        assert_eq!(syn[29], 2);
        let sent = client.accept(&segment(0, 1, 18, &[]), false).unwrap();
        assert_eq!(sent.len(), 2);
        assert_eq!(&sent[0][20..28], &[0, 0, 0, 1, 0, 0, 0, 1]);
        assert_eq!(&sent[1][36..40], &(QUERY.len() as u32).to_be_bytes());
        assert_eq!(&sent[1][40..], QUERY);
        let ack = client.sent;
        let size = (REPLY.len() as u32).to_be_bytes();
        assert!(
            client
                .accept(&segment(1, ack, 16, &[]), false)
                .unwrap()
                .is_empty()
        );
        for part in [&size[..1], &size[1..], &REPLY[..23], &REPLY[23..]] {
            assert!(client.reply.is_none());
            let frame = segment(client.received, ack, 16, part);
            let answers = client.accept(&frame, false).unwrap();
            assert_eq!(answers.len(), 1);
            assert_eq!(answers[0].len(), 36);
        }
        assert_eq!(client.reply.unwrap().version, 15);
    }

    #[test]
    fn refuse_reset_wrong_port_malformed_or_unrelated_reply() {
        let mut client = Client::default();
        client.connect();
        assert!(client.accept(&segment(0, 1, 4, &[]), false).is_err());
        assert!(client.accept(&[0; 6], false).is_err());
        let mut packet = segment(0, 1, 18, &[]);
        packet[16] = 0;
        assert!(client.accept(&packet, false).is_err());
        client.accept(&segment(0, 1, 18, &[]), false).unwrap();
        assert!(
            client
                .accept(&segment(2, client.sent, 16, &[0]), false)
                .is_err()
        );
        assert!(
            client
                .accept(&segment(1, client.sent, 16, &[255; 4]), false)
                .is_err()
        );
        assert!(client.reply.is_none());
        for field in ["restored", "Success", "VMA2MACOSAP"] {
            let mut wrong = REPLY.to_vec();
            let start = wrong
                .windows(field.len())
                .position(|s| s == field.as_bytes())
                .unwrap();
            wrong[start] = b'!';
            assert!(parse_reply(&wrong).is_none());
        }
    }
}
