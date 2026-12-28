//! Modern VirtIO network device. The worker owns the userspace NAT and never
//! sees guest pointers. Only the VP touches the two split rings and IRQ state.

use super::queue::{Dma, Queue};
use anyhow::{Result, ensure};
use consomme::{ChecksumState, Client, Consomme, ConsommeParams};
use futures::{Stream, channel::mpsc, future::poll_fn};
use pal_async::{
    DefaultDriver, DefaultPool,
    driver::Driver,
    timer::{Instant, PolledTimer},
};
use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc as sync_mpsc,
    },
    task::Poll,
    thread,
    time::Duration,
};

// VERSION_1 includes num_buffers, even without MRG_RXBUF.
const HEADER: usize = 12;
const MTU: usize = consomme::MIN_MTU;
const BACKLOG: usize = 256;
const TX_BATCH: usize = 64;
const DHCP_SERVER_PORT: u16 = 67;
const DNS_PORT: u16 = 53;
const CHECKSUM: ChecksumState = ChecksumState {
    ipv4: false,
    tcp: false,
    udp: false,
    partial: false,
    tso: None,
    gso: None,
};

#[derive(Default)]
struct Drops {
    rx: AtomicU64,
    rejected: AtomicU64,
}

struct Adapter {
    drops: Arc<Drops>,
    driver: DefaultDriver,
    rx: sync_mpsc::SyncSender<Vec<u8>>,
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

        if self.rx.try_send(frame).is_err() {
            self.drops.rx.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn worker(
    drops: Arc<Drops>,
    params: ConsommeParams,
    mut tx: mpsc::Receiver<Vec<u8>>,
    rx: sync_mpsc::SyncSender<Vec<u8>>,
) {
    let mut pool = DefaultPool::new();
    let mut adapter = Adapter {
        driver: pool.driver(),
        drops: Arc::clone(&drops),
        rx,
    };
    let mut stack = Consomme::new(params);
    let mut timer = PolledTimer::new(&adapter.driver);
    let mut deadline = Instant::now();

    pool.run_until(poll_fn(|cx| {
        let mut access = stack.access(&mut adapter);

        for index in 0..TX_BATCH {
            match Pin::new(&mut tx).poll_next(cx) {
                Poll::Ready(Some(frame)) => {
                    if let Err(reason) = access.send(&frame[HEADER..], &CHECKSUM) {
                        let count = drops.rejected.fetch_add(1, Ordering::Relaxed) + 1;
                        if count <= 16 || count.is_power_of_two() {
                            eprintln!("VMApple | NAT reject #{count} reason={reason}");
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

        access.poll(cx);
        // Retry pending DNS and transport work even without fresh TX.
        if timer.poll_until(cx, deadline).is_ready() {
            deadline = Instant::now().saturating_add(Duration::from_millis(10));
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }));
}

pub(super) struct Net {
    pub config: [u8; 8],
    tx: mpsc::Sender<Vec<u8>>,
    rx: sync_mpsc::Receiver<Vec<u8>>,
    worker: Option<thread::JoinHandle<()>>,
    drops: Arc<Drops>,
    sent: u64,
    delivered: u64,
    dropped: u64,
    traffic: Traffic,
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
            .spawn(move || worker(stats, params, input, output))?;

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
            dhcp_tx: 0,
            dhcp_rx: 0,
            dns_tx: 0,
            dns_rx: 0,
        })
    }

    pub fn report(&self, ready: bool) {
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
            let traffic = &self.traffic;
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

    pub fn service(&mut self, dma: &mut Dma<'_>, queues: &mut [Queue], tx: bool) -> Result<bool> {
        let mut irq = false;

        if tx {
            irq |= queues[1].drain(dma, |dma, chain| {
                ensure!(chain.writable == 0, "writable network TX descriptor");
                if !(HEADER + 14..=HEADER + MTU).contains(&chain.readable) {
                    self.dropped += 1;
                    return Ok(Some(0));
                }
                let frame = chain.read(dma)?;
                let packet = Packet::parse(&frame[HEADER..], true);

                if frame[0] != 0 || frame[1] != 0 {
                    self.dropped += 1;
                } else if let Err(err) = self.tx.try_send(frame) {
                    ensure!(!err.is_disconnected(), "VMApple NAT worker stopped");
                    self.dropped += 1;
                } else {
                    self.sent += 1;
                    let port = self.traffic.observe(packet, true);
                    self.dhcp_tx += u64::from(port == Some(DHCP_SERVER_PORT));
                    self.dns_tx += u64::from(port == Some(DNS_PORT));
                }

                Ok(Some(0))
            })?;
        }

        irq |= queues[0].drain(dma, |dma, chain| {
            ensure!(chain.readable == 0, "readable network RX descriptor");
            let frame = match self.rx.try_recv() {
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

            let written = chain.write(dma, &frame)?;
            let port = self
                .traffic
                .observe(Packet::parse(&frame[HEADER..], false), false);
            self.dhcp_rx += u64::from(port == Some(DHCP_SERVER_PORT));
            self.dns_rx += u64::from(port == Some(DNS_PORT));
            self.delivered += 1;
            Ok(Some(written))
        })?;

        Ok(irq)
    }
}

// Keep only control fields. No addresses, host names or packet payloads.
#[derive(Default)]
struct Traffic {
    offers: u64,
    acks: u64,
    answers: u64,
    empty: u64,
    nxdomain: u64,
    errors: u64,
    ntp: [u64; 2],
    https: [u64; 2],
    syn: u64,
    syn_ack: u64,
    rst: u64,
}

#[derive(Debug, PartialEq)]
enum Packet {
    Tcp(u16, u8),
    Udp(u16),
    Dhcp(u8),
    Dns(u8, u16),
}

impl Packet {
    fn parse(frame: &[u8], tx: bool) -> Option<Self> {
        if frame.get(12..14)? != [8, 0] {
            return None;
        }

        let ip = frame.get(14..)?;
        let len = u16::from_be_bytes(ip.get(2..4)?.try_into().ok()?) as usize;
        let ip = ip.get(..len)?;
        if ip.len() < 20 || ip[0] >> 4 != 4 || ip[0] & 15 < 5 || ip[6] & 0x3f != 0 || ip[7] != 0 {
            return None;
        }

        let transport = ip.get(4 * usize::from(ip[0] & 15)..)?;
        let port_offset = if tx { 2 } else { 0 };
        let port_bytes = transport.get(port_offset..port_offset + 2)?;
        let port = u16::from_be_bytes(port_bytes.try_into().ok()?);
        match ip[9] {
            6 => {
                let header_len = usize::from(transport.get(12)? >> 4) * 4;
                let valid_len = (20..=transport.len()).contains(&header_len);
                valid_len.then(|| Self::Tcp(port, transport[13]))
            }
            17 => Self::parse_udp(transport, port, tx),
            _ => None,
        }
    }

    fn parse_udp(transport: &[u8], port: u16, tx: bool) -> Option<Self> {
        let udp_len = u16::from_be_bytes(transport.get(4..6)?.try_into().ok()?) as usize;
        let body = transport.get(8..udp_len)?;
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
            Packet::Tcp(port, flags) => {
                if port == 443 {
                    self.https[direction] += 1;
                }
                if tx && flags & 0x16 == 2 {
                    self.syn += 1;
                }
                if !tx && flags & 0x16 == 0x12 {
                    self.syn_ack += 1;
                }
                if !tx && flags & 4 != 0 {
                    self.rst += 1;
                }
                None
            }
            Packet::Dhcp(kind) => {
                self.offers += u64::from(kind == 2);
                self.acks += u64::from(kind == 5);
                Some(DHCP_SERVER_PORT)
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

    #[test]
    fn dhcp_discover_gets_an_offer() {
        let mac = [2, 1, 2, 3, 4, 5];
        let mut net = Net::new(mac).unwrap();
        let mut packet = vec![0; HEADER + 14 + 20 + 8 + 300];
        let eth = &mut packet[HEADER..];
        eth[..6].fill(255);
        eth[6..12].copy_from_slice(&mac);
        eth[12..14].copy_from_slice(&[8, 0]);
        // IPv4 broadcast, 328 bytes. UDP checksum omitted, legal for IPv4.
        eth[14..34].copy_from_slice(&[
            0x45, 0, 1, 72, 0, 0, 0, 0, 64, 17, 0x79, 0xa6, 0, 0, 0, 0, 255, 255, 255, 255,
        ]);
        eth[34..42].copy_from_slice(&[0, 68, 0, 67, 1, 52, 0, 0]);
        let bootp = &mut eth[42..];
        bootp[..8].copy_from_slice(&[1, 1, 6, 0, 1, 2, 3, 4]);
        bootp[28..34].copy_from_slice(&mac);
        bootp[236..244].copy_from_slice(&[99, 130, 83, 99, 53, 1, 1, 255]);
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
        assert!(net.service(&mut dma, &mut qs, true).unwrap());
        for _ in 0..200 {
            if net.delivered > 0 {
                break;
            }
            thread::sleep(Duration::from_millis(5));
            net.service(&mut dma, &mut qs, false).unwrap();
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
