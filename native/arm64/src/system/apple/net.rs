//! Modern VirtIO network device. The worker owns the userspace NAT and never
//! sees guest pointers. Only the VP touches the two split rings and IRQ state.

mod probe;
mod split;
use super::queue::{Dma, Queue};
use anyhow::{Result, ensure};
use consomme::{ChecksumState, Client, Consomme, ConsommeParams};
use futures::{Stream, channel::mpsc, future::poll_fn};
use pal_async::{
    DefaultDriver, DefaultPool,
    driver::Driver,
    timer::{Instant, PolledTimer},
};
pub use probe::check_network;
use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc as sync_mpsc,
    },
    task::Poll,
    thread,
    time::{Duration, Instant as WallInstant},
};

// VERSION_1 includes num_buffers, even without MRG_RXBUF.
const HEADER: usize = 12;
const MTU: usize = consomme::MIN_MTU;
const BACKLOG: usize = 256;
const TX_BATCH: usize = 64;
const DHCP_SERVER_PORT: u16 = 67;
const DNS_PORT: u16 = 53;
const ETHERNET_HEADER_BYTES: usize = 14;
const IPV4_MIN_HEADER_BYTES: usize = 20;
const TCP_MIN_HEADER_BYTES: usize = 20;
const TCP_FRAME_OVERHEAD: usize =
    ETHERNET_HEADER_BYTES + IPV4_MIN_HEADER_BYTES + TCP_MIN_HEADER_BYTES;
const TCP_MSS_LIMIT: u16 = (MTU - TCP_FRAME_OVERHEAD) as u16;
const TCP_PROTOCOL: u8 = 6;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_ACK: u8 = 0x10;
const TCP_SYN_ACK: u8 = TCP_SYN | TCP_ACK;
const TCP_CONTROL_MASK: u8 = TCP_RST | TCP_SYN_ACK;
const TCP_PACE_WINDOW: Duration = Duration::from_secs(3);
const CHECKSUM: ChecksumState = ChecksumState {
    ipv4: false,
    tcp: false,
    udp: false,
    partial: false,
    tso: None,
    gso: None,
};

// Only affects the emulated guest<->NAT TCP leg. The upstream socket is
// independent. Software mode offers no guest checksum offload at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TcpMode {
    Compat,
    Standard,
    Software,
    Wire,
    Minimal,
    Offload,
    Split,
}

impl TcpMode {
    fn configured() -> Result<Self> {
        match std::env::var("MAGO_ARM64_TCP_MODE").as_deref() {
            Err(std::env::VarError::NotPresent) | Ok("") | Ok("compat") => Ok(Self::Compat),
            Ok("standard") => Ok(Self::Standard),
            Ok("software") => Ok(Self::Software),
            Ok("wire") => Ok(Self::Wire),
            Ok("split") => Ok(Self::Split),
            Ok("offload") => Ok(Self::Offload),
            Ok("minimal") => Ok(Self::Minimal),
            _ => anyhow::bail!("invalid VMApple TCP mode"),
        }
    }
}

// Decline scaling at the NAT endpoint during negotiation, never by
// rewriting its reply after it has already committed to scaled windows.
// Keep the original segment length, MSS, sequence space and all other
// options. Unknown, authenticated or malformed option sets pass through.
fn unscaled_syn(frame: &mut [u8]) -> bool {
    if !matches!(handshake(frame, true), Some((_, _, TCP_SYN))) {
        return false;
    }
    let ip = &mut frame[ETHERNET_HEADER_BYTES..];
    let total = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    let len = 4 * usize::from(ip[0] & 15);
    let (ip, tcp) = ip[..total].split_at_mut(len);
    let mut at = TCP_MIN_HEADER_BYTES;
    let mut scale = None;
    while at < tcp.len() {
        let kind = tcp[at];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            at += 1;
            continue;
        }
        let Some(&size) = tcp.get(at + 1) else {
            return false;
        };
        if at + usize::from(size) > tcp.len() {
            return false;
        }
        match (kind, size) {
            (2, 4) | (4, 2) | (8, 10) => {}
            (3, 3) if scale.is_none() && tcp[at + 2] <= 14 => scale = Some(at),
            _ => return false,
        }
        at += usize::from(size);
    }
    let Some(at) = scale else {
        return false;
    };
    tcp[at..at + 3].fill(1);
    tcp[16..18].fill(0);
    let sum = tcp_checksum(ip, tcp);
    tcp[16..18].copy_from_slice(&sum.to_be_bytes());
    true
}

// Only change the offer presented to the local split TCP endpoint.
// Consomme then generates an unscaled, MSS-only SYN-ACK itself. Leave
// fragments, SYN data, IP options and unfamiliar TCP extensions alone.
fn minimal_syn(frame: &mut Vec<u8>) -> bool {
    let Some(eth) = frame.get(HEADER..) else {
        return false;
    };
    if !matches!(handshake(eth, true), Some((_, _, TCP_SYN))) {
        return false;
    }
    let ip = &eth[14..];
    if ip[0] != 0x45 {
        return false;
    }
    let tcp = &ip[20..u16::from_be_bytes([ip[2], ip[3]]) as usize];
    if tcp[13] & !0xc0 != TCP_SYN || tcp[12] & 0x0e != 0 {
        return false;
    }
    let mut options = &tcp[20..];
    let mut mss = None;
    while !options.is_empty() {
        match options[0] {
            0 => break,
            1 => {
                options = &options[1..];
                continue;
            }
            _ => {}
        }
        let Some(&size) = options.get(1) else {
            return false;
        };
        if usize::from(size) > options.len() {
            return false;
        }
        match (options[0], size) {
            (2, 4) if mss.is_none() => mss = Some(u16::from_be_bytes([options[2], options[3]])),
            (3, 3) if options[2] <= 14 => {}
            (4, 2) | (8, 10) | (34, 2) | (34, 6..=18) => {}
            _ => return false,
        }
        options = &options[usize::from(size)..];
    }
    let Some(mss) = mss.filter(|n| *n > 0) else {
        return false;
    };
    frame.truncate(HEADER + 14 + 44);
    let (ip, tcp) = frame[HEADER + 14..].split_at_mut(20);
    ip[1] &= !3;
    ip[2..4].copy_from_slice(&44u16.to_be_bytes());
    ip[10..12].fill(0);
    let sum = checksum(ip, 0);
    ip[10..12].copy_from_slice(&sum.to_be_bytes());
    tcp[12] = 0x60;
    tcp[13] = TCP_SYN;
    tcp[20..22].copy_from_slice(&[2, 4]);
    tcp[22..24].copy_from_slice(&mss.min(TCP_MSS_LIMIT).to_be_bytes());
    tcp[16..18].fill(0);
    let sum = tcp_checksum(ip, tcp);
    tcp[16..18].copy_from_slice(&sum.to_be_bytes());
    true
}

fn tls_vector<'a>(input: &mut &'a [u8], width: usize) -> Option<&'a [u8]> {
    let (size, rest) = input.split_at_checked(width)?;
    let len = size.iter().fold(0usize, |v, &b| (v << 8) | usize::from(b));
    let (value, rest) = rest.split_at_checked(len)?;
    *input = rest;
    Some(value)
}

// A complete plaintext ClientHello may come from the packet observer or
// the split relay's ordered prefix. Retain only the endpoint match.
fn ucrt_hello(mut input: &[u8]) -> Option<bool> {
    let hello = tls_vector(&mut input, 3)?;
    let mut fields = hello.get(34..)?;
    tls_vector(&mut fields, 1)?; // session id
    tls_vector(&mut fields, 2)?; // suites
    tls_vector(&mut fields, 1)?; // compression
    let mut extensions = tls_vector(&mut fields, 2)?;
    while !extensions.is_empty() {
        let (kind, rest) = extensions.split_at_checked(2)?;
        extensions = rest;
        let mut data = tls_vector(&mut extensions, 2)?;
        if kind == [0, 0] {
            let mut names = tls_vector(&mut data, 2)?;
            while let Some((&ty, rest)) = names.split_first() {
                names = rest;
                let name = tls_vector(&mut names, 2)?;
                if ty == 0 {
                    return Some(name.eq_ignore_ascii_case(b"tbsc.apple.com"));
                }
            }
        }
    }
    None
}

// Count record starts only. Exclude Ethernet padding.
fn tls_hint(counts: &mut [u64; 4], eth: &[u8], tx: bool, packet: &Option<Packet>) {
    let Some(Packet::Tcp(443, _, n)) = *packet else {
        return;
    };
    if n < 6 || handshake(eth, tx).is_none() {
        return;
    }
    let end = 14 + usize::from(u16::from_be_bytes([eth[16], eth[17]]));
    let b = &eth[end - n..end];
    let len = u16::from_be_bytes([b[3], b[4]]);
    if b[1] != 3 || b[2] > 3 || !(2..=18432).contains(&len) {
        return;
    }
    match (tx, b[0], b[5]) {
        (true, 22, 1) if len >= 4 => {
            counts[0] += 1;
            if let Some(record) = b.get(6..5 + usize::from(len))
                && ucrt_hello(record) == Some(true)
            {
                counts[3] += 1;
            }
        }
        (false, 22, 2) if len >= 4 => counts[1] += 1,
        (_, 21, _) => counts[2] += 1,
        _ => {}
    }
}

#[derive(Default)]
struct Drops {
    split_syn: AtomicU64,
    split_open: AtomicU64,
    split_connected: AtomicU64,
    split_errors: AtomicU64,
    split_capacity: AtomicU64,
    split_expired: AtomicU64,
    split_dial_error: AtomicU64,
    split_relay_error: AtomicU64,
    split_restarted: AtomicU64,
    split_dialing: AtomicU64,
    split_hello: AtomicU64,
    split_tbsc: AtomicU64,
    split_tbsc_reply: AtomicU64,
    split_written: AtomicU64,
    split_read: AtomicU64,
    rx: AtomicU64,
    limited_mss: AtomicU64,
    syn_replies: AtomicU64,
    coalesced: AtomicU64,
    outstanding_retries: AtomicU64,
    guest_resets: AtomicU64,
    delayed: AtomicU64,
    wrong_ack: AtomicU64,
    matched: AtomicU64,
    unmatched: AtomicU64,
    completed: AtomicU64,
    rejected: AtomicU64,
}

struct Adapter {
    mode: TcpMode,
    drops: Arc<Drops>,
    driver: DefaultDriver,
    pending_syn: Vec<SynReply>,
    rx: sync_mpsc::SyncSender<Vec<u8>>,
}

fn checksum(data: &[u8], mut sum: u32) -> u16 {
    for pair in data.chunks(2) {
        sum += u32::from(u16::from_be_bytes([
            pair[0],
            pair.get(1).copied().unwrap_or(0),
        ]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn tcp_checksum(ip: &[u8], tcp: &[u8]) -> u16 {
    let address_sum = u32::from(!checksum(&ip[12..20], 0));
    let pseudo_header = address_sum + u32::from(TCP_PROTOCOL) + tcp.len() as u32;
    checksum(tcp, pseudo_header)
}

// VirtIO 1.2 section 5.1.6. A partial checksum includes the pseudo-header
// seed in the checksum field. Never hand a partially checksummed TX to NAT.
fn finish_partial(frame: &mut [u8]) -> bool {
    if frame.len() < HEADER || frame[0] != 1 || frame[1] != 0 {
        return false;
    }
    let start = u16::from_le_bytes([frame[6], frame[7]]) as usize;
    let offset = u16::from_le_bytes([frame[8], frame[9]]) as usize;
    let Some(body) = frame.get_mut(HEADER + start..) else {
        return false;
    };
    if offset + 2 > body.len() || offset % 2 != 0 {
        return false;
    }
    let sum = checksum(body, 0);
    // IPv4 UDP uses all ones for a computed zero.
    let udp = offset == 6 && start >= 34 && frame[HEADER + 23] == 17;
    let sum = if udp && sum == 0 { u16::MAX } else { sum };
    let pos = HEADER + start + offset;
    frame[pos..pos + 2].copy_from_slice(&sum.to_be_bytes());
    frame[0] = 0;
    frame[6..10].fill(0);
    true
}

// No GSO or partial IP checksum. Only convert complete TCP segments whose
// original checksum has already been validated. Omit link padding.
fn partial_rx(frame: &mut Vec<u8>) -> bool {
    let Some(eth) = frame.get(HEADER..) else {
        return false;
    };
    if handshake(eth, false).is_none() {
        return false;
    }
    let ip = &eth[14..];
    let len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    let ihl = 4 * usize::from(ip[0] & 15);
    let start = 14 + ihl;
    let seed = !checksum(&ip[12..20], (len - ihl) as u32 + 6);
    frame.truncate(HEADER + 14 + len);
    frame[0] = 1;
    frame[6..8].copy_from_slice(&(start as u16).to_le_bytes());
    frame[8..10].copy_from_slice(&16u16.to_le_bytes());
    frame[HEADER + start + 16..HEADER + start + 18].copy_from_slice(&seed.to_be_bytes());
    true
}

// Consomme advertises 65535 on SYN-ACK, but this split ring has no TSO.
// Preserve smaller values and leave invalid checksums and options untouched.
fn limit_mss(frame: &mut [u8]) -> Option<()> {
    let Some(Packet::Tcp(_, flags, _)) = Packet::parse(frame, false) else {
        return None;
    };
    if flags & TCP_CONTROL_MASK != TCP_SYN_ACK {
        return None;
    }
    let ip = &mut frame[ETHERNET_HEADER_BYTES..];
    let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    let ip_header_len = usize::from(ip[0] & 15) * 4;
    let (ip, tcp) = ip[..total_len].split_at_mut(ip_header_len);
    if checksum(ip, 0) != 0 || tcp_checksum(ip, tcp) != 0 {
        return None;
    }

    let header_len = usize::from(tcp[12] >> 4) * 4;
    let mut option = TCP_MIN_HEADER_BYTES;
    let mut mss_offset = None;
    while option < header_len {
        let kind = tcp[option];
        match kind {
            0 => break,
            1 => {
                option += 1;
                continue;
            }
            _ => {}
        }
        let size = usize::from(*tcp[..header_len].get(option + 1)?);
        if size < 2 || option + size > header_len {
            return None;
        }
        if kind == 2 {
            if size != 4 || mss_offset.is_some() {
                return None;
            }
            mss_offset = Some(option + 2);
        }
        option += size;
    }
    let offset = mss_offset?;
    if u16::from_be_bytes([tcp[offset], tcp[offset + 1]]) <= TCP_MSS_LIMIT {
        return None;
    }
    tcp[offset..offset + 2].copy_from_slice(&TCP_MSS_LIMIT.to_be_bytes());
    tcp[16..18].fill(0);
    let sum = tcp_checksum(ip, tcp);
    tcp[16..18].copy_from_slice(&sum.to_be_bytes());
    Some(())
}

// Consomme treats a duplicate SYN in SYN-RECEIVED as an out-of-window
// segment and sends an empty ACK. Repeat the actual SYN-ACK instead.
// Only replay an unexpired, checksum-verified reply for the same tuple
// and initial sequence. Do not retain any application payload.
struct SynReply {
    tuple: [u8; 12],
    expected: u32,
    created: WallInstant,
    frame: Option<Vec<u8>>,
}

// Only used after Packet::parse has checked the IPv4 and TCP lengths.
fn tcp_numbers(frame: &[u8]) -> (u32, u32) {
    let start = 14 + usize::from(frame[14] & 15) * 4;
    let tcp = &frame[start..];
    (
        u32::from_be_bytes(tcp[4..8].try_into().unwrap()),
        u32::from_be_bytes(tcp[8..12].try_into().unwrap()),
    )
}

fn handshake(frame: &[u8], tx: bool) -> Option<([u8; 12], u32, u8)> {
    let Some(Packet::Tcp(_, flags, payload)) = Packet::parse(frame, tx) else {
        return None;
    };
    if flags & TCP_SYN != 0 && (payload != 0 || flags & (TCP_RST | 1) != 0) {
        return None;
    }
    let ip = &frame[14..];
    let length = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    let (header, tcp) = ip[..length].split_at(usize::from(ip[0] & 15) * 4);
    if checksum(header, 0) != 0 || tcp_checksum(header, tcp) != 0 {
        return None;
    }
    let mut tuple = [0; 12];
    let seq = if tx {
        tuple[..8].copy_from_slice(&ip[12..20]);
        tuple[8..].copy_from_slice(&tcp[..4]);
        u32::from_be_bytes(tcp[4..8].try_into().ok()?).wrapping_add(1)
    } else {
        tuple[..4].copy_from_slice(&ip[16..20]);
        tuple[4..8].copy_from_slice(&ip[12..16]);
        tuple[8..10].copy_from_slice(&tcp[2..4]);
        tuple[10..].copy_from_slice(&tcp[..2]);
        u32::from_be_bytes(tcp[8..12].try_into().ok()?)
    };
    Some((tuple, seq, flags & TCP_CONTROL_MASK))
}

// VIRTIO_NET_HDR_F_DATA_VALID is an RX hint only. Check both complete
// checksums after any MSS rewrite. No partial checksums or GSO are exposed.
fn mark_tcp_valid(frame: &mut [u8], negotiated: bool) -> bool {
    if negotiated
        && frame
            .get(HEADER..)
            .is_some_and(|eth| handshake(eth, false).is_some())
    {
        frame[0] = 2;
        return true;
    }
    false
}

// VirtIO does not require the physical Ethernet minimum. Strip trailing
// bytes only after both IP and TCP lengths and checksums are verified.
fn trim_tcp_padding(frame: &mut Vec<u8>) {
    if let Some(eth) = frame.get(HEADER..)
        && handshake(eth, false).is_some()
    {
        let n = u16::from_be_bytes([eth[16], eth[17]]) as usize;
        frame.truncate(HEADER + ETHERNET_HEADER_BYTES + n);
    }
}

impl Adapter {
    // Track a SYN before starting the host connect, including the time before
    // the first SYN-ACK exists. Never send a duplicate into SYN-RECEIVED.
    fn repeat_syn_ack(&mut self, frame: &[u8]) -> bool {
        if self.pending_syn.is_empty()
            && !matches!(Packet::parse(frame,true),Some(Packet::Tcp(_,flags,0)) if flags&TCP_CONTROL_MASK==TCP_SYN)
        {
            return false;
        }
        let Some((tuple, expected, flags)) = handshake(frame, true) else {
            return false;
        };
        // Never suppress a retry after the split endpoint expires.
        let ttl = Duration::from_secs(if self.mode == TcpMode::Split { 30 } else { 60 });
        self.pending_syn.retain(|old| old.created.elapsed() < ttl);
        if let Some(i) = self.pending_syn.iter().position(|old| old.tuple == tuple) {
            let old = &self.pending_syn[i];
            if flags == TCP_SYN && expected == old.expected {
                if let Some(reply) = &old.frame {
                    // Consomme already retransmits SYN-ACKs. In wire mode
                    // let its timer drive retries rather than adding a second
                    // burst on each repeated guest SYN. Never feed duplicates
                    // to the host socket in SYN-RECEIVED.
                    self.drops
                        .outstanding_retries
                        .fetch_add(1, Ordering::Relaxed);
                    if matches!(self.mode, TcpMode::Wire | TcpMode::Minimal | TcpMode::Split) {
                        return true;
                    }
                    if self.rx.try_send(reply.clone()).is_ok() {
                        self.drops.syn_replies.fetch_add(1, Ordering::Relaxed);
                    } else {
                        self.drops.rx.fetch_add(1, Ordering::Relaxed);
                    }
                    return true;
                }
                // A failed host connect may never generate a reply. Allow
                // another attempt after a bounded coalescing interval.
                if old.created.elapsed() < Duration::from_secs(2) {
                    self.drops.coalesced.fetch_add(1, Ordering::Relaxed);
                    return true;
                }
            }
            if flags & TCP_RST != 0 && old.frame.is_some() {
                self.drops.guest_resets.fetch_add(1, Ordering::Relaxed);
            }
            if flags == TCP_ACK
                && let Some(reply) = &old.frame
            {
                let server = tcp_numbers(&reply[HEADER..]).0;
                if expected.wrapping_sub(1) == old.expected
                    && tcp_numbers(frame).1 == server.wrapping_add(1)
                {
                    self.drops.completed.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.drops.wrong_ack.fetch_add(1, Ordering::Relaxed);
                }
            }
            self.pending_syn.swap_remove(i);
        }
        if flags == TCP_SYN {
            if self.pending_syn.len() >= 64 {
                self.pending_syn.remove(0);
            }
            self.pending_syn.push(SynReply {
                tuple,
                expected,
                created: WallInstant::now(),
                frame: None,
            });
        }
        false
    }

    fn forget_rejected_syn(&mut self, frame: &[u8]) {
        if let Some((tuple, expected, TCP_SYN)) = handshake(frame, true) {
            self.pending_syn.retain(|old| {
                old.tuple != tuple || old.expected != expected || old.frame.is_some()
            });
        }
    }

    fn remember_syn_ack(&mut self, frame: &[u8]) {
        if !matches!(Packet::parse(&frame[HEADER..],false),Some(Packet::Tcp(_,flags,0)) if flags&(TCP_RST|TCP_SYN)!=0)
        {
            return;
        }
        let Some((tuple, expected, flags)) = handshake(&frame[HEADER..], false) else {
            return;
        };
        if flags & TCP_RST != 0 {
            self.pending_syn.retain(|old| old.tuple != tuple);
        } else if flags == TCP_SYN_ACK {
            if let Some(old) = self.pending_syn.iter_mut().find(|old| {
                old.tuple == tuple
                    && old.expected == expected
                    && old.created.elapsed() < Duration::from_secs(60)
            }) {
                if old.frame.is_none() {
                    self.drops.matched.fetch_add(1, Ordering::Relaxed);
                    if old.created.elapsed() >= Duration::from_secs(1) {
                        self.drops.delayed.fetch_add(1, Ordering::Relaxed);
                    }
                }
                old.frame = Some(frame.to_vec());
            } else {
                self.drops.unmatched.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}
impl Client for Adapter {
    fn driver(&self) -> &dyn Driver {
        &self.driver
    }

    fn rx_mtu(&mut self) -> usize {
        MTU
    }

    fn recv(&mut self, data: &[u8], _: &ChecksumState) {
        if data.len() > MTU {
            self.drops.rx.fetch_add(1, Ordering::Relaxed);
            return;
        }

        let mut frame = Vec::with_capacity(HEADER + data.len());
        frame.resize(HEADER, 0);
        frame[10] = 1;
        frame.extend_from_slice(data);
        if limit_mss(&mut frame[HEADER..]).is_some() {
            self.drops.limited_mss.fetch_add(1, Ordering::Relaxed);
        }

        if self.mode == TcpMode::Wire {
            trim_tcp_padding(&mut frame);
        }
        self.remember_syn_ack(&frame);
        if self.rx.try_send(frame).is_err() {
            self.drops.rx.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn worker(
    mode: TcpMode,
    drops: Arc<Drops>,
    params: ConsommeParams,
    mut tx: mpsc::Receiver<Vec<u8>>,
    rx: sync_mpsc::SyncSender<Vec<u8>>,
) {
    let mut pool = DefaultPool::new();
    let mut adapter = Adapter {
        mode,
        driver: pool.driver(),
        pending_syn: Vec::new(),
        drops: Arc::clone(&drops),
        rx,
    };
    let mut split = (mode == TcpMode::Split).then(|| split::Split::new(&params));
    let mut stack = Consomme::new(params);
    let mut timer = PolledTimer::new(&adapter.driver);
    let mut deadline = Instant::now();

    pool.run_until(poll_fn(|cx| {
        for index in 0..TX_BATCH {
            match Pin::new(&mut tx).poll_next(cx) {
                Poll::Ready(Some(frame)) => {
                    if !adapter.repeat_syn_ack(&frame[HEADER..])
                        && !split
                            .as_mut()
                            .is_some_and(|s| s.submit(&frame[HEADER..], &mut adapter))
                        && let Err(reason) =
                            stack.access(&mut adapter).send(&frame[HEADER..], &CHECKSUM)
                    {
                        adapter.forget_rejected_syn(&frame[HEADER..]);
                        let count = drops.rejected.fetch_add(1, Ordering::Relaxed) + 1;
                        if count <= 16 || count.is_power_of_two() {
                            // Do not log the embedded address tuple.
                            let detail = if let consomme::DropReason::BadTcpState(err) = &reason {
                                let msg = err.to_string();
                                [
                                    "still connecting",
                                    "unacceptable segment number",
                                    "missing ack bit",
                                    "ack newer than sequence",
                                    "invalid window scale",
                                ]
                                .into_iter()
                                .find(|tag| msg.starts_with(tag))
                                .unwrap_or("other")
                            } else {
                                "-"
                            };
                            eprintln!(
                                "VMApple | NAT reject #{count} reason={reason} detail={detail}"
                            );
                        }
                    }
                }
                Poll::Ready(None) => return Poll::Ready(()),
                Poll::Pending => break,
            }

            if index == TX_BATCH - 1 {
                cx.waker().wake_by_ref();
            }
        }

        if let Some(s) = &mut split {
            s.poll(&mut adapter);
        }
        stack.access(&mut adapter).poll(cx);
        // Retry pending DNS and transport work even without fresh TX.
        if timer.poll_until(cx, deadline).is_ready() {
            deadline = Instant::now().saturating_add(Duration::from_millis(10));
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }));
}

// Track descriptor reuse separately from interrupt acknowledgement.
// Neither proves the guest TCP stack accepted a reply.
#[derive(Default)]
struct RxDelivery {
    tx_csum: bool,
    tx_completed: u64,
    tx_rejected: u64,
    rx_partial: u64,
    returned: std::collections::BTreeMap<u16, Returned>,
    unchanged: u64,
    swapped: u64,
    changed: u64,
    remapped: u64,
    readback_bad: u64,
    checksum_hints: u64,
    empty_window: u64,
    malformed_tx: u64,
    unscaled: u64,
    minimal: u64,
    tls: [u64; 4],
    guest_csum: bool,
    synack_heads: [u64; 4],
    synack: u64,
    recycled: u64,
    invalid: u64,
    mac_mismatch: u64,
    interrupts: u64,
    suppressed: u64,
    isr_reads: u64,
    isr_pending: u64,
}
// Retain fixed header fields only until descriptor reuse. Matching in-place
// byte swaps are hints, not proof of TCP acceptance. A driver may copy RX.
const PREFIX: usize = HEADER + 14 + 20 + 20;
struct Returned {
    layout: Vec<(u64, usize)>,
    seq: [u8; 8],
    checksum: [u8; 2],
}
impl Returned {
    fn matches(&self, b: &[u8; PREFIX]) -> (bool, bool) {
        let t = &b[HEADER + 34..];
        let unchanged = t[4..12] == self.seq && t[16..18] == self.checksum;
        let mut host = self.seq;
        host[..4].reverse();
        host[4..].reverse();
        (unchanged, host != self.seq && t[4..12] == host)
    }
}

fn valid_rx(frame: &[u8]) -> bool {
    if frame[0] == 1 {
        let mut full = frame.to_vec();
        finish_partial(&mut full) && handshake(&full[HEADER..], false).is_some()
    } else {
        handshake(&frame[HEADER..], false).is_some()
    }
}
impl RxDelivery {
    fn returned_buffer(&mut self, chain: &super::queue::Chain, dma: &Dma<'_>) {
        let Some(old) = self.returned.remove(&chain.head) else {
            return;
        };
        let mut buf = [0; PREFIX];
        if chain.prefix_layout(PREFIX) != old.layout || chain.read_prefix(dma, &mut buf).is_err() {
            self.remapped += 1;
            return;
        }
        match old.matches(&buf) {
            (true, _) => self.unchanged += 1,
            (_, true) => self.swapped += 1,
            _ => self.changed += 1,
        }
    }

    fn record_synack(&mut self, head: u16, frame: &[u8], mac: &[u8], readback: bool) {
        let eth = &frame[HEADER..];
        let ip_len = 4 * usize::from(eth[ETHERNET_HEADER_BYTES] & 15);
        let tcp = &eth[ETHERNET_HEADER_BYTES + ip_len..];
        let window = u16::from_be_bytes([tcp[14], tcp[15]]);
        self.empty_window += u64::from(window == 0);
        self.checksum_hints += u64::from(frame[0] & 2 != 0);
        self.readback_bad += u64::from(!readback);
        if frame[0] == 1 {
            let mut full = frame.to_vec();
            finish_partial(&mut full);
            self.delivered(head, &full[HEADER..], mac);
        } else {
            self.delivered(head, eth, mac);
        }
        if self.synack <= 3 || self.synack.is_power_of_two() {
            eprintln!(
                "VMApple | SYNACK #{} ipv4_header={ip_len} tcp_header={} flags={:#x} window={window} bytes={} hint={} checksum_ok={}",
                self.synack,
                (tcp[12] >> 4) * 4,
                tcp[13],
                frame.len(),
                frame[0],
                valid_rx(frame)
            );
        }
    }

    fn recycle(&mut self, head: u16) {
        let word = &mut self.synack_heads[usize::from(head / 64)];
        let bit = 1u64 << (head % 64);
        if *word & bit != 0 {
            self.recycled += 1;
            *word &= !bit;
        }
    }
    fn delivered(&mut self, head: u16, frame: &[u8], mac: &[u8]) {
        self.synack += 1;
        self.synack_heads[usize::from(head / 64)] |= 1u64 << (head % 64);
        self.invalid += u64::from(handshake(frame, false).is_none());
        self.mac_mismatch += u64::from(frame.get(..6) != Some(mac));
    }
}
// Do not retain frame contents, addresses or names.
#[derive(Default)]
struct LinkCounters {
    arp: u64,
    ipv4: u64,
    ipv6: u64,
    other: u64,
    discover: u64,
    request: u64,
}

impl LinkCounters {
    fn observe(&mut self, eth: &[u8]) {
        match eth.get(12..14) {
            Some([8, 6]) => self.arp += 1,
            Some([0x86, 0xdd]) => self.ipv6 += 1,
            Some([8, 0]) => {
                self.ipv4 += 1;
                if let Some(Packet::Udp(DHCP_SERVER_PORT)) = Packet::parse(eth, true) {
                    let off = 14 + usize::from(eth[14] & 15) * 4;
                    let end = 14 + usize::from(u16::from_be_bytes([eth[16], eth[17]]));
                    let len = usize::from(u16::from_be_bytes([eth[off + 4], eth[off + 5]]));
                    if off + len > end
                        || len < 248
                        || eth.get(off + 244..off + 248) != Some(&[99, 130, 83, 99])
                    {
                        return;
                    }
                    let mut opts = &eth[off + 248..off + len];
                    while let Some((&code, tail)) = opts.split_first() {
                        opts = tail;
                        if code == 0 {
                            continue;
                        }
                        if code == 255 {
                            break;
                        }
                        let Some((&n, rest)) = opts.split_first() else {
                            break;
                        };
                        if rest.len() < n as usize {
                            break;
                        }
                        if code == 53 && n == 1 {
                            self.discover += u64::from(rest[0] == 1);
                            self.request += u64::from(rest[0] == 3);
                            break;
                        }
                        opts = &rest[n as usize..];
                    }
                }
            }
            _ => self.other += 1,
        }
    }
}

pub(super) struct Net {
    delivery: RxDelivery,
    mode: TcpMode,
    pub config: [u8; 8],
    tx: mpsc::Sender<Vec<u8>>,
    rx: sync_mpsc::Receiver<Vec<u8>>,
    worker: Option<thread::JoinHandle<()>>,
    drops: Arc<Drops>,
    sent: u64,
    delivered: u64,
    dropped: u64,
    traffic: Traffic,
    last_tcp: Option<WallInstant>,
    validated_rx: u64,
    link: LinkCounters,
    dhcp_tx: u64,
    dhcp_rx: u64,
    dns_tx: u64,
    dns_rx: u64,
}

impl Drop for Net {
    fn drop(&mut self) {
        self.tx.close_channel();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Net {
    pub fn new(mac: [u8; 6]) -> Result<Self> {
        let mode = TcpMode::configured()?;
        let mut params = ConsommeParams::new()?;
        params.client_mac.0 = mac;
        params.allow_host_local_access = false;
        params.internal_dns = true;

        let (tx, input) = mpsc::channel(BACKLOG);
        let (output, rx) = sync_mpsc::sync_channel(BACKLOG);
        let drops = Arc::new(Drops::default());
        let stats = Arc::clone(&drops);
        let worker = thread::Builder::new()
            .name("VMApple NAT".into())
            .spawn(move || worker(mode, stats, params, input, output))?;

        let mut config = [0; 8];
        config[..6].copy_from_slice(&mac);
        config[6] = 1;
        Ok(Self {
            config,
            tx,
            rx,
            worker: Some(worker),
            drops,
            sent: 0,
            delivered: 0,
            dropped: 0,
            traffic: Traffic::default(),
            last_tcp: None,
            validated_rx: 0,
            delivery: RxDelivery::default(),
            mode,
            link: LinkCounters::default(),
            dhcp_tx: 0,
            dhcp_rx: 0,
            dns_tx: 0,
            dns_rx: 0,
        })
    }

    pub fn offer_tx_checksum(&self) -> bool {
        self.mode == TcpMode::Offload
    }
    pub fn offer_checksum(&self) -> bool {
        !matches!(
            self.mode,
            TcpMode::Software | TcpMode::Wire | TcpMode::Minimal | TcpMode::Split
        )
    }

    pub fn isr(&mut self, pending: bool) {
        self.delivery.isr_reads += 1;
        self.delivery.isr_pending += u64::from(pending);
    }
    pub fn reset_rx(&mut self) {
        self.delivery.returned.clear();
        self.delivery.synack_heads.fill(0);
    }
    pub fn pace_tcp(&self) -> bool {
        self.last_tcp
            .is_some_and(|last| last.elapsed() < TCP_PACE_WINDOW)
    }

    pub fn report(&self, ready: bool) {
        let c = &self.link;
        eprintln!(
            "VMApple | link tx arp={} ipv4={} ipv6={} other={} discover={} request={} offer={} ack={}",
            c.arp,
            c.ipv4,
            c.ipv6,
            c.other,
            c.discover,
            c.request,
            self.traffic.offers,
            self.traffic.acks
        );
        eprintln!(
            "VMApple | VirtIO net ready={ready} tx={} rx={} queue_drops={} nat_rejected={} rx_drops={} DHCPv4_tx/rx={}/{} DNSv4_tx/rx={}/{}",
            self.sent,
            self.delivered,
            self.dropped,
            self.drops.rejected.load(Ordering::Relaxed),
            self.drops.rx.load(Ordering::Relaxed),
            self.dhcp_tx,
            self.dhcp_rx,
            self.dns_tx,
            self.dns_rx
        );
        if self.sent != 0 || self.delivered != 0 {
            eprintln!(
                "VMApple | TCPv4 SYN_coalesced={} SYNACK_matched={} SYNACK_unmatched={} handshake_ACK={} data_valid_rx={}",
                self.drops.coalesced.load(Ordering::Relaxed),
                self.drops.matched.load(Ordering::Relaxed),
                self.drops.unmatched.load(Ordering::Relaxed),
                self.drops.completed.load(Ordering::Relaxed),
                self.validated_rx
            );
            if self.mode == TcpMode::Split {
                let d = &self.drops;
                eprintln!(
                    "VMApple | TCP flow capacity={} half_open_expired={} restarted={} dial_errors={} relay_errors={}",
                    d.split_capacity.load(Ordering::Relaxed),
                    d.split_expired.load(Ordering::Relaxed),
                    d.split_restarted.load(Ordering::Relaxed),
                    d.split_dial_error.load(Ordering::Relaxed),
                    d.split_relay_error.load(Ordering::Relaxed)
                );
                eprintln!(
                    "VMApple | TCP split syn={} established={} upstream_connected={} errors={}",
                    d.split_syn.load(Ordering::Relaxed),
                    d.split_open.load(Ordering::Relaxed),
                    d.split_connected.load(Ordering::Relaxed),
                    d.split_errors.load(Ordering::Relaxed)
                );
                eprintln!(
                    "VMApple | TCP relay bytes_out={} bytes_in={} client_hello={} tbsc_hello={} tbsc_reply={}",
                    d.split_written.load(Ordering::Relaxed),
                    d.split_read.load(Ordering::Relaxed),
                    d.split_hello.load(Ordering::Relaxed),
                    d.split_tbsc.load(Ordering::Relaxed),
                    d.split_tbsc_reply.load(Ordering::Relaxed)
                );
            }
            let rx = &self.delivery;
            eprintln!(
                "VMApple | TCP assist tx_negotiated={} tx_completed={} tx_rejected={} rx_partial={} unchanged={} swapped={} changed={} remapped={}",
                rx.tx_csum,
                rx.tx_completed,
                rx.tx_rejected,
                rx.rx_partial,
                rx.unchanged,
                rx.swapped,
                rx.changed,
                rx.remapped
            );
            eprintln!(
                "VMApple | VirtIO RX SYNACK_dma={} head_reused={} invalid={} mac_mismatch={} irq_batches={} suppressed_batches={} isr_reads={} pending_reads={}",
                rx.synack,
                rx.recycled,
                rx.invalid,
                rx.mac_mismatch,
                rx.interrupts,
                rx.suppressed,
                rx.isr_reads,
                rx.isr_pending
            );
            eprintln!(
                "VMApple | TCP pending repeat_after_reply={} guest_rst={} wrong_ack={} first_reply_ge_1s={}",
                self.drops.outstanding_retries.load(Ordering::Relaxed),
                self.drops.guest_resets.load(Ordering::Relaxed),
                self.drops.wrong_ack.load(Ordering::Relaxed),
                self.drops.delayed.load(Ordering::Relaxed)
            );
            let traffic = &self.traffic;
            let [answers, empty, errors] = traffic.endpoint_answers;
            eprintln!("VMApple | UCRT DNS answers={answers} empty={empty} errors={errors}");
            eprintln!(
                "VMApple | UCRT endpoint dns_questions={} tls_name_hints={} (network hints only)",
                traffic.ucrt_dns, rx.tls[3]
            );
            eprintln!(
                "VMApple | TCP probes minimal_syn={} client_hello={} server_hello={} alert={}",
                rx.minimal, rx.tls[0], rx.tls[1], rx.tls[2]
            );
            eprintln!(
                "VMApple | TCP path mode={:?} guest_csum={} unscaled_syn={} SYNACK_hints={} readback_bad={} zero_window={} invalid_tx={} tcp443_payload_tx/rx={}/{}",
                self.mode,
                rx.guest_csum,
                rx.unscaled,
                rx.checksum_hints,
                rx.readback_bad,
                rx.empty_window,
                rx.malformed_tx,
                traffic.https_bytes[0],
                traffic.https_bytes[1]
            );
            eprintln!(
                "VMApple | TCPv4 ACK_tx/rx={}/{} payload_bytes_tx/rx={}/{} limited_synack_mss={} repeated_synack={} pacing={}",
                traffic.ack[0],
                traffic.ack[1],
                traffic.payload[0],
                traffic.payload[1],
                self.drops.limited_mss.load(Ordering::Relaxed),
                self.drops.syn_replies.load(Ordering::Relaxed),
                self.pace_tcp()
            );
            eprintln!(
                "VMApple | IPv4 DHCP_offer/ack={}/{} DNS_answer/empty/nxdomain/error={}/{}/{}/{} NTP_tx/rx={}/{} TCP_syn/synack/rst_rx={}/{}/{} TCP443_tx/rx={}/{}",
                traffic.offers,
                traffic.acks,
                traffic.answers,
                traffic.empty,
                traffic.nxdomain,
                traffic.errors,
                traffic.ntp[0],
                traffic.ntp[1],
                traffic.syn,
                traffic.syn_ack,
                traffic.rst,
                traffic.https[0],
                traffic.https[1]
            );
        }
    }

    pub fn service(
        &mut self,
        dma: &mut Dma<'_>,
        queues: &mut [Queue],
        tx: bool,
        guest_csum: bool,
        tx_csum: bool,
    ) -> Result<bool> {
        let mut irq = false;
        self.delivery.guest_csum = guest_csum;
        self.delivery.tx_csum = tx_csum;

        if tx {
            irq |= queues[1].drain(dma, |dma, chain| {
                ensure!(chain.writable == 0, "writable network TX descriptor");
                if !(HEADER + 14..=HEADER + MTU).contains(&chain.readable) {
                    self.dropped += 1;
                    return Ok(Some(0));
                }
                let mut frame = chain.read(dma)?;
                if frame[0] == 1
                    && tx_csum
                    && self.offer_tx_checksum()
                    && finish_partial(&mut frame)
                {
                    self.delivery.tx_completed += 1;
                }
                let packet = Packet::parse(&frame[HEADER..], true);

                if frame[0] != 0 || frame[1] != 0 {
                    self.delivery.tx_rejected += 1;
                    self.dropped += 1;
                    return Ok(Some(0));
                }

                if let Some(Packet::Tcp(_, flags, _)) = packet {
                    tls_hint(&mut self.delivery.tls, &frame[HEADER..], true, &packet);
                    let eth = &mut frame[HEADER..];
                    if handshake(eth, true).is_none() {
                        self.delivery.malformed_tx += 1;
                    } else if flags & TCP_CONTROL_MASK == TCP_SYN
                        && self.mode == TcpMode::Compat
                        && unscaled_syn(eth)
                    {
                        self.delivery.unscaled += 1;
                    } else if flags & TCP_CONTROL_MASK == TCP_SYN
                        && self.mode == TcpMode::Minimal
                        && minimal_syn(&mut frame)
                    {
                        self.delivery.minimal += 1;
                    }
                }

                self.link.observe(&frame[HEADER..]);
                if let Err(err) = self.tx.try_send(frame) {
                    ensure!(!err.is_disconnected(), "VMApple NAT worker stopped");
                    self.dropped += 1;
                } else {
                    self.sent += 1;
                    if matches!(packet, Some(Packet::Tcp(..))) {
                        self.last_tcp = Some(WallInstant::now());
                    }
                    let port = self.traffic.observe(packet, true);
                    self.dhcp_tx += u64::from(port == Some(DHCP_SERVER_PORT));
                    self.dns_tx += u64::from(port == Some(DNS_PORT));
                }

                Ok(Some(0))
            })?;
        }

        let before = self.delivered;
        let rx_irq = queues[0].drain(dma, |dma, chain| {
            self.delivery.recycle(chain.head);
            self.delivery.returned_buffer(chain,dma);
            ensure!(chain.readable == 0, "readable network RX descriptor");
            let mut frame = match self.rx.try_recv() {
                Ok(frame) => frame,
                Err(sync_mpsc::TryRecvError::Empty) => return Ok(None),
                Err(sync_mpsc::TryRecvError::Disconnected) => {
                    anyhow::bail!("VMApple NAT worker stopped")
                }
            };

            if frame.len() > chain.writable {
                self.dropped += 1;
                return Ok(Some(0));
            }

            let packet = Packet::parse(&frame[HEADER..], false);
            // Inspect the complete NAT packet before installing partial metadata.
            tls_hint(&mut self.delivery.tls, &frame[HEADER..], false, &packet);
            if matches!(packet, Some(Packet::Tcp(..))) {
                self.last_tcp = Some(WallInstant::now());
                // Apply the same negotiated, verified RX metadata to SYN-ACKs,
                // retransmissions and established traffic.
                if self.mode == TcpMode::Offload && guest_csum && partial_rx(&mut frame) {
                    self.delivery.rx_partial += 1;
                } else if self.offer_checksum() && mark_tcp_valid(&mut frame, guest_csum) {
                    self.validated_rx += 1;
                }
                // Pad short control segments outside the IP datagram.
                if frame[0] != 1
                    && self.mode != TcpMode::Wire
                    && frame.len() < HEADER + 60
                    && chain.writable >= HEADER + 60
                {
                    frame.resize(HEADER + 60, 0);
                }
            }
            let written = chain.write(dma, &frame)?;
            if matches!(packet, Some(Packet::Tcp(_, flags, _)) if flags & TCP_CONTROL_MASK == TCP_SYN_ACK)
            {
                if frame[HEADER + 14] == 0x45 {
                    let tcp = &frame[HEADER + 34..];
                    self.delivery.returned.insert(
                        chain.head,
                        Returned {
                            layout: chain.prefix_layout(PREFIX),
                            seq: tcp[4..12].try_into().unwrap(),
                            checksum: tcp[16..18].try_into().unwrap(),
                        },
                    );
                }
                self.delivery.record_synack(
                    chain.head,
                    &frame,
                    &self.config[..6],
                    chain.matches_written(dma, &frame)?,
                );
            }
            let port = self.traffic.observe(packet, false);
            self.dhcp_rx += u64::from(port == Some(DHCP_SERVER_PORT));
            self.dns_rx += u64::from(port == Some(DNS_PORT));
            self.delivered += 1;
            Ok(Some(written))
        })?;

        if self.delivered != before {
            if rx_irq {
                self.delivery.interrupts += 1;
            } else {
                self.delivery.suppressed += 1;
            }
        }
        Ok(irq || rx_irq)
    }
}

// Keep only control fields. No addresses, host names or packet payloads.
#[derive(Default)]
struct Traffic {
    ucrt_dns: u64,
    endpoint_answers: [u64; 3],
    offers: u64,
    acks: u64,
    answers: u64,
    empty: u64,
    nxdomain: u64,
    errors: u64,
    ntp: [u64; 2],
    https: [u64; 2],
    ack: [u64; 2],
    payload: [u64; 2],
    https_bytes: [u64; 2],
    syn: u64,
    syn_ack: u64,
    rst: u64,
}

#[derive(Debug, PartialEq)]
enum Packet {
    Tcp(u16, u8, usize),
    Udp(u16),
    Dhcp(u8),
    Dns(u8, u16),
    UcrtDns,
    UcrtAnswer(u8, u16),
}

impl Packet {
    fn parse(frame: &[u8], tx: bool) -> Option<Self> {
        if frame.get(12..14)? != [8, 0] {
            return None;
        }

        let ip = frame.get(ETHERNET_HEADER_BYTES..)?;
        let len = u16::from_be_bytes(ip.get(2..4)?.try_into().ok()?) as usize;
        let ip = ip.get(..len)?;
        if ip.len() < IPV4_MIN_HEADER_BYTES || ip[0] >> 4 != 4 || ip[0] & 15 < 5 {
            return None;
        }
        let fragmented = ip[6] & 0x3f != 0 || ip[7] != 0;
        if fragmented {
            return None;
        }

        let transport = ip.get(4 * usize::from(ip[0] & 15)..)?;
        let port_offset = if tx { 2 } else { 0 };
        let port_bytes = transport.get(port_offset..port_offset + 2)?;
        let port = u16::from_be_bytes(port_bytes.try_into().ok()?);
        match ip[9] {
            TCP_PROTOCOL => {
                let header_len = usize::from(transport.get(12)? >> 4) * 4;
                let valid_len = (TCP_MIN_HEADER_BYTES..=transport.len()).contains(&header_len);
                valid_len.then(|| Self::Tcp(port, transport[13], transport.len() - header_len))
            }
            17 => Self::parse_udp(transport, port, tx),
            _ => None,
        }
    }

    fn parse_udp(transport: &[u8], port: u16, tx: bool) -> Option<Self> {
        let udp_len = u16::from_be_bytes(transport.get(4..6)?.try_into().ok()?) as usize;
        let body = transport.get(8..udp_len)?;
        // A single uncompressed IN question for the known certificate endpoint.
        if port == DNS_PORT
            && body.len() >= 32
            && body[2] & 0xf8 == if tx { 0 } else { 0x80 }
            && body[4..6] == [0, 1]
            && body[12..28].eq_ignore_ascii_case(b"\x04tbsc\x05apple\x03com\0")
            && body[30..32] == [0, 1]
        {
            return Some(if tx {
                Self::UcrtDns
            } else {
                Self::UcrtAnswer(body[3] & 15, u16::from_be_bytes([body[6], body[7]]))
            });
        }
        if !tx && port == DNS_PORT && body.len() >= 12 && body[2] & 0x80 != 0 {
            return Some(Self::Dns(
                body[3] & 15,
                u16::from_be_bytes([body[6], body[7]]),
            ));
        }

        if !tx && port == DHCP_SERVER_PORT && body.get(236..240) == Some(&[99, 130, 83, 99]) {
            let mut options = &body[240..];
            while let Some((&tag, rest)) = options.split_first() {
                if tag == 255 {
                    break;
                }

                if tag == 0 {
                    options = rest;
                    continue;
                }

                let (&len, rest) = rest.split_first()?;
                if tag == 53 && len == 1 {
                    return Some(Self::Dhcp(*rest.first()?));
                }

                options = rest.get(len as usize..)?;
            }
        }

        Some(Self::Udp(port))
    }
}

impl Traffic {
    fn observe(&mut self, packet: Option<Packet>, tx: bool) -> Option<u16> {
        let direction = usize::from(!tx);
        match packet? {
            Packet::Tcp(port, flags, payload_len) => {
                let control = flags & TCP_CONTROL_MASK;
                self.ack[direction] += u64::from(control == TCP_ACK);
                self.payload[direction] += payload_len as u64;
                if port == 443 {
                    self.https[direction] += 1;
                    self.https_bytes[direction] += payload_len as u64;
                }
                if tx && control == TCP_SYN {
                    self.syn += 1;
                }
                if !tx && control == TCP_SYN_ACK {
                    self.syn_ack += 1;
                }
                if !tx && flags & TCP_RST != 0 {
                    self.rst += 1;
                }
                None
            }
            Packet::Dhcp(kind) => {
                self.offers += u64::from(kind == 2);
                self.acks += u64::from(kind == 5);
                Some(DHCP_SERVER_PORT)
            }
            Packet::UcrtDns => {
                self.ucrt_dns += 1;
                Some(DNS_PORT)
            }
            Packet::UcrtAnswer(code, count) => {
                self.endpoint_answers[if code != 0 {
                    2
                } else if count == 0 {
                    1
                } else {
                    0
                }] += 1;
                self.observe(Some(Packet::Dns(code, count)), tx)
            }
            Packet::Dns(code, count) => {
                match (code, count) {
                    (0, 0) => self.empty += 1,
                    (0, _) => self.answers += 1,
                    (3, _) => self.nxdomain += 1,
                    _ => self.errors += 1,
                }
                Some(DNS_PORT)
            }
            Packet::Udp(port) => {
                if port == 123 {
                    self.ntp[direction] += 1;
                }
                Some(port)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Cache, Devices};
    use super::*;

    use super::probe::segment;

    #[test]
    fn checksum_offload_roundtrip() {
        for data in [&[][..], b"odd", b"even"] {
            let mut frame = segment(443, 0x1234, 5678, TCP_ACK, data);
            let original = frame.clone();
            frame.extend_from_slice(&[0; 4]);
            assert!(partial_rx(&mut frame));
            assert_eq!(frame[0], 1);
            assert_eq!(frame[6..10], [34, 0, 16, 0]);
            assert!(valid_rx(&frame));
            assert!(finish_partial(&mut frame));
            assert_eq!(frame, original);
            frame[HEADER + 50] ^= 1;
            assert!(!partial_rx(&mut frame));
            frame[0] = 1;
            frame[6..10].fill(255);
            assert!(!finish_partial(&mut frame));
        }
    }

    #[test]
    fn minimal_accepts_only_intact_plain_offers() {
        let mut syn = segment(443, u32::MAX, 0, 0xc2, &[]);
        syn.extend_from_slice(&[1, 3, 3, 7, 4, 2, 0, 0]);
        let (ip, tcp) = syn[HEADER + 14..].split_at_mut(20);
        ip[3] = 52;
        ip[10..12].fill(0);
        let sum = checksum(ip, 0);
        ip[10..12].copy_from_slice(&sum.to_be_bytes());
        tcp[12] = 0x80;
        tcp[16..18].fill(0);
        let sum = tcp_checksum(ip, tcp);
        tcp[16..18].copy_from_slice(&sum.to_be_bytes());
        let initial = handshake(&syn[HEADER..], true).unwrap();
        let mut bad = syn.clone();
        bad[HEADER + 14 + 20] ^= 1;
        assert!(!minimal_syn(&mut bad));
        assert!(minimal_syn(&mut syn));
        assert_eq!(initial, handshake(&syn[HEADER..], true).unwrap());
        assert_eq!(syn.len(), HEADER + 58);
        assert_eq!(&syn[HEADER + 56..], &TCP_MSS_LIMIT.to_be_bytes());
        assert!(!minimal_syn(&mut segment(443, 1, 0, TCP_SYN, b"fast open")));
        assert!(!minimal_syn(&mut segment(443, 1, 0, TCP_SYN_ACK, &[])));
        let f = segment(443, 1, 1, 0x18, &[22, 3, 1, 0, 4, 1, 0, 0, 0]);
        let eth = &f[HEADER..];
        let mut totals = [0; 4];
        tls_hint(&mut totals, eth, true, &Packet::parse(eth, true));
        assert_eq!(totals, [1, 0, 0, 0]);
    }

    #[test]
    fn only_a_complete_ucrt_endpoint_is_counted() {
        let mut udp = vec![0; 20];
        udp[4..6].copy_from_slice(&40u16.to_be_bytes());
        udp[13] = 1;
        udp.extend_from_slice(b"\x04TbSc\x05apple\x03com\0\x00\x01\x00\x01");
        assert_eq!(Packet::parse_udp(&udp, 53, true), Some(Packet::UcrtDns));
        udp[10] = 0x81;
        udp[15] = 1;
        let mut traffic = Traffic::default();
        traffic.observe(Packet::parse_udp(&udp, 53, false), false);
        assert_eq!(traffic.endpoint_answers, [1, 0, 0]);
        assert_eq!(traffic.answers, 1);
        udp[10] = 0;
        udp[21] = b'a';
        assert_eq!(Packet::parse_udp(&udp, 53, true), Some(Packet::Udp(53)));
        let mut h = vec![0; 37];
        h.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0, 0, 23, 0, 0, 0, 19, 0, 17, 0, 0, 14]);
        h.extend_from_slice(b"tbsc.apple.com");
        h[2] = (h.len() - 3) as u8;
        assert_eq!(ucrt_hello(&h), Some(true));
        let mut record = vec![22, 3, 1, 0, (h.len() + 1) as u8, 1];
        record.extend_from_slice(&h);
        for at in 0..record.len() {
            let stats = Drops::default();
            let mut probe = split::Hello::default();
            probe.observe(&record[..at], &stats);
            assert_eq!(stats.split_tbsc.load(Ordering::Relaxed), 0);
            probe.observe(&record[at..], &stats);
            probe.observe(&record, &stats);
            assert_eq!(stats.split_tbsc.load(Ordering::Relaxed), 1);
        }
        for n in 0..h.len() {
            assert_eq!(ucrt_hello(&h[..n]), None)
        }
        *h.last_mut().unwrap() = b'x';
        assert_eq!(ucrt_hello(&h), Some(false));
    }

    #[test]
    fn scaling_is_declined_only_on_intact_initial_syn() {
        let mut packet = segment(443, 0xffff_ffff, 0, TCP_SYN, &[]);
        let frame = &mut packet[HEADER..];
        let (ip, tcp) = frame[14..].split_at_mut(20);
        tcp[20..].copy_from_slice(&[1, 3, 3, 7]);
        tcp[16..18].fill(0);
        let sum = tcp_checksum(ip, tcp);
        tcp[16..18].copy_from_slice(&sum.to_be_bytes());
        let before = handshake(frame, true).unwrap();
        frame[50] ^= 1;
        assert!(!unscaled_syn(frame));
        frame[50] ^= 1;
        assert!(unscaled_syn(frame));
        assert_eq!(&frame[54..], &[1; 4]);
        assert_eq!(handshake(frame, true), Some(before));
        assert!(!unscaled_syn(frame));
        for flags in [TCP_SYN_ACK, TCP_ACK, TCP_RST] {
            assert!(!unscaled_syn(&mut segment(443, 1, 1, flags, &[])[HEADER..]));
        }
        assert!(!unscaled_syn(
            &mut segment(443, 1, 0, TCP_SYN, b"data")[HEADER..]
        ));
    }

    #[test]
    fn bounded_mss_preserves_checksum_and_ignores_corruption() {
        let mut frame = segment(443, 1, 2, 0x12, &[]);
        let eth = &mut frame[HEADER..];
        eth[51] ^= 1;
        assert!(limit_mss(eth).is_none());
        eth[51] ^= 1;
        assert!(limit_mss(eth).is_some());
        assert_eq!(&eth[56..58], &1460u16.to_be_bytes());
        assert_eq!(tcp_checksum(&eth[14..34], &eth[34..]), 0);
        assert!(limit_mss(eth).is_none());
    }

    #[test]
    fn checksum_hint_requires_negotiation_and_valid_bytes() {
        let mut frame = segment(443, 1, 2, TCP_SYN_ACK, &[]);
        assert!(!mark_tcp_valid(&mut frame, false));
        assert_eq!(frame[0], 0);
        frame[HEADER + 51] ^= 1;
        assert!(!mark_tcp_valid(&mut frame, true));
        frame[HEADER + 51] ^= 1;
        assert!(mark_tcp_valid(&mut frame, true));
        assert_eq!(frame[0], 2);
    }

    #[test]
    fn pending_syn_is_bounded_and_rejection_releases_it() {
        let pool = DefaultPool::new();
        let (rx, _) = sync_mpsc::sync_channel(1);
        let mut a = Adapter {
            mode: TcpMode::Compat,
            driver: pool.driver(),
            rx,
            drops: Arc::default(),
            pending_syn: vec![],
        };
        let frame = segment(443, u32::MAX, 0, TCP_SYN, &[]);
        let eth = &frame[HEADER..];
        assert!(!a.repeat_syn_ack(eth));
        assert!(a.repeat_syn_ack(eth));
        a.forget_rejected_syn(eth);
        assert!(a.pending_syn.is_empty());
        assert!(!a.repeat_syn_ack(eth));
        assert!(!a.repeat_syn_ack(&segment(443, 2, 0, TCP_SYN, &[])[HEADER..]));
        assert_eq!(a.pending_syn[0].expected, 3);
        for port in 1..100 {
            assert!(!a.repeat_syn_ack(&segment(port, 1, 0, TCP_SYN, &[])[HEADER..]));
        }
        assert_eq!(a.pending_syn.len(), 64);
    }

    #[test]
    fn descriptor_recycling_is_counted_once() {
        let frame = segment(443, 101, 32, TCP_SYN_ACK, &[]);
        let eth = &frame[HEADER..];
        let mut d = RxDelivery::default();
        for head in [0, 63, 64, 255] {
            d.delivered(head, eth, &eth[..6]);
        }
        d.recycle(255);
        d.recycle(255);
        d.recycle(0);
        assert_eq!(
            (d.synack, d.recycled, d.invalid, d.mac_mismatch),
            (4, 2, 0, 0)
        );
    }

    #[test]
    fn wire_keeps_payload_and_does_not_trim_bad_checksums() {
        let original = segment(443, 10, 20, TCP_ACK, b"abc");
        let mut frame = original.clone();
        frame.extend([0; 7]);
        trim_tcp_padding(&mut frame);
        assert_eq!(frame, original);
        frame[HEADER + 24] ^= 1;
        frame.extend([0; 7]);
        let bad = frame.clone();
        trim_tcp_padding(&mut frame);
        assert_eq!(frame, bad);
    }

    #[test]
    fn tcp_worker_handshake_and_data() {
        for mode in [
            TcpMode::Split,
            TcpMode::Offload,
            TcpMode::Standard,
            TcpMode::Compat,
            TcpMode::Wire,
            TcpMode::Minimal,
        ] {
            check_worker(mode);
        }
    }

    fn check_worker(mode: TcpMode) {
        use std::{
            io::{Read, Write},
            net::TcpListener,
        };
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut params = ConsommeParams::new().unwrap();
        params.client_mac.0 = [2, 1, 2, 3, 4, 5];
        params.allow_host_local_access = true; // isolated test worker only
        let (mut tx, input) = mpsc::channel(8);
        let (output, rx) = sync_mpsc::sync_channel(8);
        let stats = Arc::new(Drops::default());
        let drops = stats.clone();
        let task = thread::spawn(move || worker(mode, drops, params, input, output));
        let timeout = Duration::from_secs(3);
        let mut syn = segment(port, 100, 0, TCP_SYN, &[]);
        if mode == TcpMode::Compat {
            let eth = &mut syn[HEADER..];
            let (ip, tcp) = eth[14..].split_at_mut(20);
            tcp[20..].copy_from_slice(&[1, 3, 3, 7]);
            tcp[16..18].fill(0);
            let sum = tcp_checksum(ip, tcp);
            tcp[16..18].copy_from_slice(&sum.to_be_bytes());
            assert!(unscaled_syn(eth));
        }
        if mode == TcpMode::Minimal {
            assert!(minimal_syn(&mut syn));
        }
        tx.try_send(syn.clone()).unwrap();
        let reply = rx.recv_timeout(timeout).unwrap();
        let eth = &reply[HEADER..];
        assert_eq!(Packet::parse(eth, false), Some(Packet::Tcp(port, 0x12, 0)));
        assert_eq!(checksum(&eth[14..34], 0), 0);
        assert_eq!(tcp_checksum(&eth[14..34], &eth[34..]), 0);
        assert_eq!(
            stats.limited_mss.load(Ordering::Relaxed),
            u64::from(mode != TcpMode::Split)
        );
        assert_eq!(&eth[42..46], &101u32.to_be_bytes());
        let ack = u32::from_be_bytes(eth[38..42].try_into().unwrap()).wrapping_add(1);
        tx.try_send(syn).unwrap();
        // Simulate loss of the first SYN-ACK. Wire must recover via the
        // stack's timer alone, without a cached reply from the adapter.
        let repeated = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(repeated, reply);
        tx.try_send(segment(port, 101, ack, 0x10, &[])).unwrap();
        tx.try_send(segment(port, 101, ack, 0x18, b"hello"))
            .unwrap();
        listener.set_nonblocking(true).unwrap();
        let deadline = WallInstant::now() + timeout;
        let mut stream = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        && WallInstant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(5))
                }
                Err(e) => panic!("missing host connection in {mode:?}: {e}"),
            }
        };
        stream.set_read_timeout(Some(timeout)).unwrap();
        let mut buf = [0; 5];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"hello");
        stream.write_all(b"reply").unwrap();
        let mut received = false;
        for _ in 0..4 {
            let frame = rx.recv_timeout(timeout).unwrap();
            let eth = &frame[HEADER..];
            assert_eq!(tcp_checksum(&eth[14..34], &eth[34..]), 0);
            if eth.ends_with(b"reply") {
                assert_eq!(&eth[42..46], &106u32.to_be_bytes());
                received = true;
                break;
            }
        }
        assert!(received);
        if mode == TcpMode::Split {
            assert_eq!(stats.split_connected.load(Ordering::Relaxed), 1);
            assert_eq!(stats.split_open.load(Ordering::Relaxed), 1);
        }
        tx.close_channel();
        task.join().unwrap();
        assert_eq!(
            stats.syn_replies.load(Ordering::Relaxed),
            u64::from(!matches!(
                mode,
                TcpMode::Wire | TcpMode::Minimal | TcpMode::Split
            ))
        );
        assert_eq!(stats.outstanding_retries.load(Ordering::Relaxed), 1);
        assert_eq!(stats.matched.load(Ordering::Relaxed), 1);
        assert_eq!(stats.completed.load(Ordering::Relaxed), 1);
        assert_eq!(stats.rejected.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn dhcp_discover_gets_an_offer() {
        let mac = [2, 1, 2, 3, 4, 5];
        let mut net = Net::new(mac).unwrap();
        let packet = probe::discover(mac);
        let eth = &packet[HEADER..];
        let mut link = LinkCounters::default();
        for n in 0..eth.len() {
            link.observe(&eth[..n]);
        }
        link.observe(eth);
        assert_eq!(link.discover, 1);
        assert_eq!(link.request, 0);
        assert_eq!(Packet::parse(eth, true), Some(Packet::Udp(67)));
        net.tx.try_send(packet).unwrap();
        let frame = net.rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let eth = &frame[HEADER..];
        assert_eq!(Packet::parse(eth, false), Some(Packet::Dhcp(2)));
        assert_eq!(&eth[46..50], &[1, 2, 3, 4]);
        assert!(eth[282..].windows(3).any(|w| w == [53, 1, 2]));
    }

    #[test]
    fn classify_replies_without_counting_fragments_or_truncated_headers() {
        let mut frame = [0u8; 54];
        frame[12] = 8;
        frame[14] = 0x45;
        frame[17] = 40;
        frame[23] = 17;
        frame[35] = 53;
        frame[39] = 20;
        frame[44] = 0x81;
        frame[49] = 1;
        let mut traffic = Traffic::default();
        for end in 0..frame.len() {
            assert_eq!(Packet::parse(&frame[..end], false), None);
        }
        for code in [0, 2, 3] {
            frame[45] = code;
            traffic.observe(Packet::parse(&frame, false), false);
        }
        let counts = (traffic.answers, traffic.errors, traffic.nxdomain);
        assert_eq!(counts, (1, 1, 1));
        frame[23] = 6;
        frame[34..36].copy_from_slice(&443u16.to_be_bytes());
        frame[46] = 0x50;
        frame[47] = 0x12;
        traffic.observe(Packet::parse(&frame, false), false);
        assert_eq!((traffic.syn_ack, traffic.https), (1, [0, 1]));
        frame[20] = 0x20;
        assert_eq!(Packet::parse(&frame, false), None);
    }

    #[test]
    fn offload_rx_survives_queue_and_repost() {
        let dev = Devices::new(1 << 20, 7, false);
        let ram = dev.memory(&[0; 4]).unwrap();
        let base = dev.board.base;
        let mut dma = Dma {
            board: dev.board,
            ram: &ram,
            cache: &mut Cache::default(),
        };
        let mut qs = [Queue::new(), Queue::new()];
        let q = &mut qs[0];
        q.size = 8;
        q.enabled = true;
        q.desc = base;
        q.avail = base + 256;
        q.used = base + 512;
        ram.write_plain(0, &(base + 1024)).unwrap();
        ram.write_plain(8, &2048u32).unwrap();
        ram.write_plain(12, &2u16).unwrap();
        ram.write_plain(258, &1u16).unwrap();
        let mut synack = segment(443, 0x1234, 5678, TCP_SYN_ACK, &[]);
        synack[10] = 1;
        let mut net = Net::new(synack[HEADER..HEADER + 6].try_into().unwrap()).unwrap();
        net.mode = TcpMode::Offload;
        let (sender, rx) = sync_mpsc::sync_channel(2);
        net.rx = rx;
        sender.send(synack.clone()).unwrap();
        net.service(&mut dma, &mut qs, false, true, true).unwrap();
        let mut packet = vec![0; synack.len()];
        ram.read_at(1024, &mut packet).unwrap();
        assert_eq!(net.delivery.rx_partial, 1);
        assert!(finish_partial(&mut packet));
        assert_eq!(synack, packet);
        for pos in [HEADER + 38, HEADER + 42] {
            packet[pos..pos + 4].reverse()
        }
        ram.write_at(1024, &packet).unwrap();
        ram.write_plain(258, &2u16).unwrap();
        net.service(&mut dma, &mut qs, false, true, true).unwrap();
        assert_eq!(net.delivery.swapped, 1);
        assert_eq!(net.delivery.invalid, 0);
        sender.send(synack).unwrap();
        net.service(&mut dma, &mut qs, false, false, false).unwrap();
        ram.read_at(1024, &mut packet).unwrap();
        assert_eq!(packet[0], 0);
        assert!(valid_rx(&packet));
    }

    #[test]
    fn virtqueues_exchange_gateway_arp() {
        let dev = Devices::new(1 << 20, 7, false);
        let ram = dev.memory(&[0; 4]).unwrap();
        let base = dev.board.base;
        let mut dma = Dma {
            board: dev.board,
            ram: &ram,
            cache: &mut Cache::default(),
        };
        let mut qs = [Queue::new(), Queue::new()];
        for (i, q) in qs.iter_mut().enumerate() {
            let off = i as u64 * 4096;
            q.size = 8;
            q.enabled = true;
            q.desc = base + off;
            q.avail = q.desc + 256;
            q.used = q.desc + 512;
            ram.write_plain(off, &(q.desc + 1024)).unwrap();
            ram.write_plain(off + 8, &if i == 0 { 2048u32 } else { 54u32 })
                .unwrap();
            ram.write_plain(off + 12, &if i == 0 { 2u16 } else { 0u16 })
                .unwrap();
            ram.write_plain(off + 258, &1u16).unwrap();
        }
        let mac = [2, 1, 2, 3, 4, 5];
        let mut net = Net::new(mac).unwrap();
        let mut frame = vec![0; HEADER];
        frame.extend([255; 6]);
        frame.extend(mac);
        frame.extend([8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
        frame.extend(mac);
        frame.extend([10, 0, 0, 2, 0, 0, 0, 0, 0, 0, 10, 0, 0, 1]);
        ram.write_at(4096 + 1024, &frame).unwrap();
        assert!(net.service(&mut dma, &mut qs, true, false, false).unwrap());
        for _ in 0..200 {
            if net.delivered > 0 {
                break;
            }
            thread::sleep(Duration::from_millis(5));
            net.service(&mut dma, &mut qs, false, false, false).unwrap();
        }
        assert_eq!((net.sent, net.delivered), (1, 1));
        let mut reply = [0; 54];
        ram.read_at(1024, &mut reply).unwrap();
        assert_eq!(&reply[10..12], &[1, 0]);
        assert_eq!(&reply[12..18], &mac);
        assert_eq!(&reply[32..34], &[0, 2]);
        assert_eq!(&reply[40..44], &[10, 0, 0, 1]);
    }
}
