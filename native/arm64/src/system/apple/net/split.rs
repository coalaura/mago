//! Optional, independent guest TCP endpoint for public IPv4 HTTPS. The
//! smoltcp handshake completes before dialing upstream. The relay copies
//! opaque bytes and never terminates TLS. Other traffic stays with Consomme.
use super::{
    Adapter, CHECKSUM, Client, ConsommeParams, Duration, Ordering, TCP_SYN, WallInstant, handshake,
};
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp::{Socket, SocketBuffer, State},
    time::{Duration as Timeout, Instant},
    wire::{EthernetAddress, IpCidr},
};
use std::{
    collections::HashMap,
    io::{self, Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpStream},
    sync::mpsc::{self, Receiver, TryRecvError},
};

const MAX_FLOWS: usize = 32;
const BUF: usize = 32768;

#[derive(Default)]
struct Link {
    incoming: Option<Vec<u8>>,
    outgoing: Vec<Vec<u8>>,
}
struct Input(Vec<u8>);
struct Output<'a>(&'a mut Vec<Vec<u8>>);
impl Device for Link {
    type RxToken<'a> = Input;
    type TxToken<'a> = Output<'a>;
    fn receive(&mut self, _: Instant) -> Option<(Input, Output<'_>)> {
        Some((Input(self.incoming.take()?), Output(&mut self.outgoing)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Output<'_>> {
        (self.outgoing.len() < 64).then_some(Output(&mut self.outgoing))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1514;
        caps
    }
}
impl RxToken for Input {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl TxToken for Output<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0; len];
        let result = f(&mut buf);
        self.0.push(buf);
        result
    }
}

enum Upstream {
    Pending,
    Dialing(Receiver<io::Result<TcpStream>>),
    Connected(TcpStream),
    Failed,
}

// Inspect at most the initial TLS record in the already ordered stream.
// Discard the temporary bytes as soon as the record ends. Never log SNI,
// TLS bodies, addresses, identifiers or certificate contents.
#[derive(Default)]
pub(super) struct Hello {
    prefix: Vec<u8>,
    done: bool,
    waiting_tbsc: bool,
}
impl Hello {
    pub(super) fn observe(&mut self, mut b: &[u8], stats: &super::Drops) {
        if self.done {
            return;
        }
        let n = b.len().min(5usize.saturating_sub(self.prefix.len()));
        self.prefix.extend_from_slice(&b[..n]);
        b = &b[n..];
        if self.prefix.len() < 5 {
            return;
        }
        let size = u16::from_be_bytes([self.prefix[3], self.prefix[4]]) as usize;
        if self.prefix[..2] == [22, 3] && (4..=16384).contains(&size) {
            let want = size + 5 - self.prefix.len();
            self.prefix.extend_from_slice(&b[..want.min(b.len())]);
            if self.prefix.len() < size + 5 {
                return;
            }
            if self.prefix[5] == 1 {
                stats.split_hello.fetch_add(1, Ordering::Relaxed);
                if super::ucrt_hello(&self.prefix[6..]) == Some(true) {
                    self.waiting_tbsc = true;
                    stats.split_tbsc.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        self.done = true;
        self.prefix.fill(0);
        self.prefix = Vec::new();
    }
}

// A private endpoint disconnected from the VM. Never relax the real
// network's public-address filter for the standalone check.
pub(super) fn local_probe(
    p: &ConsommeParams,
    port: u16,
) -> anyhow::Result<impl FnMut(Option<&[u8]>, &mut Adapter) -> anyhow::Result<()>> {
    let cfg = Split::new(p);
    let mut flow = Flow::new(
        &cfg,
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
        cfg.now(),
    )
    .ok_or_else(|| anyhow::anyhow!("local TCP endpoint unavailable"))?;
    Ok(move |frame: Option<&[u8]>, adapter: &mut Adapter| {
        flow.link.incoming = frame.map(<[u8]>::to_vec);
        anyhow::ensure!(flow.pump(cfg.now(), adapter), "local TCP endpoint closed");
        Ok(())
    })
}

struct Flow {
    initial: Option<u32>,
    hello: Hello,
    iface: Interface,
    sockets: SocketSet<'static>,
    handle: SocketHandle,
    link: Link,
    upstream: Upstream,
    target: SocketAddrV4,
    last: Instant,
    read_eof: bool,
    write_eof: bool,
}

impl Flow {
    fn new(cfg: &Split, target: SocketAddrV4, now: Instant) -> Option<Self> {
        let mut link = Link::default();
        let mut config = Config::new(EthernetAddress(cfg.gateway_mac).into());
        config.random_seed = getrandom::u64().ok()?;
        let mut iface = Interface::new(config, &mut link, now);
        iface.update_ip_addrs(|ips| {
            ips.push(IpCidr::new(cfg.gateway.into(), 24)).unwrap();
            ips.push(IpCidr::new((*target.ip()).into(), 32)).unwrap();
        });
        // Feed our private Ethernet endpoint the same DHCP binding. No
        // fabricated ARP messages are sent to the guest or host network.
        let mut arp = vec![0; 42];
        arp[..6].copy_from_slice(&cfg.gateway_mac);
        arp[6..12].copy_from_slice(&cfg.client_mac);
        arp[12..22].copy_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 2]);
        arp[22..28].copy_from_slice(&cfg.client_mac);
        arp[28..32].copy_from_slice(&cfg.client.octets());
        arp[32..38].copy_from_slice(&cfg.gateway_mac);
        arp[38..].copy_from_slice(&cfg.gateway.octets());
        let mut sockets = SocketSet::new(Vec::new());
        link.incoming = Some(arp);
        iface.poll(now, &mut link, &mut sockets);
        let mut sock = Socket::new(
            SocketBuffer::new(vec![0; BUF]),
            SocketBuffer::new(vec![0; BUF]),
        );
        sock.set_timeout(Some(Timeout::from_secs(90)));
        sock.set_ack_delay(None);
        sock.listen((*target.ip(), target.port())).ok()?;
        let handle = sockets.add(sock);
        Some(Self {
            initial: None,
            iface,
            sockets,
            handle,
            link,
            upstream: Upstream::Pending,
            target,
            last: now,
            hello: Hello::default(),
            read_eof: false,
            write_eof: false,
        })
    }

    fn relay(&mut self, now: Instant, adapter: &Adapter) -> io::Result<()> {
        let socket = self.sockets.get_mut::<Socket>(self.handle);
        if matches!(self.upstream, Upstream::Pending)
            && matches!(socket.state(), State::Established | State::CloseWait)
        {
            adapter.drops.split_open.fetch_add(1, Ordering::Relaxed);
            let (send, recv) = mpsc::sync_channel(1);
            let dest = self.target;
            // The flow may reset before connect_timeout returns. Count the
            // worker separately so rapid resets cannot spawn unbounded tasks.
            let stats = adapter.drops.clone();
            if stats.split_dialing.load(Ordering::Relaxed) >= MAX_FLOWS as u64 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            stats.split_dialing.fetch_add(1, Ordering::Relaxed);
            if let Err(e) = std::thread::Builder::new()
                .name("VMApple HTTPS connect".into())
                .spawn(move || {
                    let _ = send.send(TcpStream::connect_timeout(
                        &dest.into(),
                        Duration::from_secs(8),
                    ));
                    stats.split_dialing.fetch_sub(1, Ordering::Relaxed);
                })
            {
                adapter.drops.split_dialing.fetch_sub(1, Ordering::Relaxed);
                return Err(e);
            }
            self.upstream = Upstream::Dialing(recv);
        }
        if let Upstream::Dialing(rx) = &self.upstream {
            let stream = match rx.try_recv() {
                Ok(stream) => stream?,
                Err(TryRecvError::Empty) => return Ok(()),
                Err(TryRecvError::Disconnected) => {
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
            };
            stream.set_nonblocking(true)?;
            self.upstream = Upstream::Connected(stream);
            adapter
                .drops
                .split_connected
                .fetch_add(1, Ordering::Relaxed);
        }
        let Upstream::Connected(stream) = &mut self.upstream else {
            return Ok(());
        };
        // Advance the rings only for bytes actually transferred. A slow
        // endpoint applies backpressure instead of growing a pending queue.
        if socket.can_recv() {
            let result = socket.recv(|bytes| match stream.write(bytes) {
                Ok(0) => (0, Err(io::ErrorKind::WriteZero.into())),
                Ok(n) => {
                    self.hello.observe(&bytes[..n], &adapter.drops);
                    adapter
                        .drops
                        .split_written
                        .fetch_add(n as u64, Ordering::Relaxed);
                    (n, Ok(n))
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (0, Ok(0)),
                Err(e) => (0, Err(e)),
            });
            if let Ok(n) = result
                && n? > 0
            {
                self.last = now;
            }
        }
        if !self.write_eof && !socket.may_recv() {
            let _ = stream.shutdown(Shutdown::Write);
            self.write_eof = true;
        }
        if socket.can_send() && !self.read_eof {
            let result = socket.send(|space| match stream.read(space) {
                Ok(n) => (n, Ok(Some(n))),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (0, Ok(None)),
                Err(e) => (0, Err(e)),
            });
            if let Ok(n) = result
                && let Some(n) = n?
            {
                self.last = now;
                adapter
                    .drops
                    .split_read
                    .fetch_add(n as u64, Ordering::Relaxed);
                if n > 0 && self.hello.waiting_tbsc {
                    self.hello.waiting_tbsc = false;
                    adapter
                        .drops
                        .split_tbsc_reply
                        .fetch_add(1, Ordering::Relaxed);
                }
                if n == 0 {
                    self.read_eof = true;
                    socket.close();
                }
            }
        }
        Ok(())
    }

    fn pump(&mut self, now: Instant, adapter: &mut Adapter) -> bool {
        self.iface.poll(now, &mut self.link, &mut self.sockets);
        if self.relay(now, adapter).is_err() {
            let counter = if matches!(self.upstream, Upstream::Connected(_)) {
                &adapter.drops.split_relay_error
            } else {
                &adapter.drops.split_dial_error
            };
            counter.fetch_add(1, Ordering::Relaxed);
            self.upstream = Upstream::Failed;
            adapter.drops.split_errors.fetch_add(1, Ordering::Relaxed);
            self.sockets.get_mut::<Socket>(self.handle).abort();
        }
        self.iface.poll(now, &mut self.link, &mut self.sockets);
        for packet in self.link.outgoing.drain(..) {
            adapter.recv(&packet, &CHECKSUM);
        }
        let state = self.sockets.get::<Socket>(self.handle).state();
        !matches!(state, State::Closed | State::Listen) && now - self.last < Timeout::from_secs(120)
    }
}

pub(super) struct Split {
    client: Ipv4Addr,
    gateway: Ipv4Addr,
    client_mac: [u8; 6],
    gateway_mac: [u8; 6],
    start: WallInstant,
    flows: HashMap<[u8; 12], Flow>,
    #[cfg(test)]
    loopback: bool,
}

fn public_https(addr: SocketAddrV4) -> bool {
    let ip = addr.ip();
    let [a, b, _, _] = ip.octets();
    addr.port() == 443
        && a != 0
        && a < 224
        && !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_documentation()
        && !(a == 100 && (64..128).contains(&b))
        && !(a == 198 && (18..20).contains(&b))
}

impl Split {
    pub(super) fn new(p: &ConsommeParams) -> Self {
        Self {
            client: p.client_ip,
            gateway: p.gateway_ip,
            client_mac: p.client_mac.0,
            gateway_mac: p.gateway_mac.0,
            start: WallInstant::now(),
            flows: HashMap::new(),
            #[cfg(test)]
            loopback: p.allow_host_local_access,
        }
    }
    fn now(&self) -> Instant {
        Instant::from_millis(self.start.elapsed().as_millis() as i64)
    }
    pub(super) fn submit(&mut self, eth: &[u8], adapter: &mut Adapter) -> bool {
        let Some((key, expected, flags)) = handshake(eth, true) else {
            return false;
        };
        let target = SocketAddrV4::new(
            Ipv4Addr::new(key[4], key[5], key[6], key[7]),
            u16::from_be_bytes([key[10], key[11]]),
        );
        let allowed = public_https(target);
        #[cfg(test)]
        let allowed = allowed || (self.loopback && target.ip().is_loopback());
        if !allowed
            || key[..4] != self.client.octets()
            || eth[..6] != self.gateway_mac
            || eth[6..12] != self.client_mac
        {
            return false;
        }
        let now = self.now();
        // The guest may recycle a source port after giving up on a SYN.
        // Never feed the new sequence number to the stale half-open socket.
        // Leave established streams and their original retransmissions alone.
        if flags == TCP_SYN
            && self.flows.get(&key).is_some_and(|f| {
                matches!(f.upstream, Upstream::Pending) && f.initial != Some(expected)
            })
        {
            self.flows.remove(&key);
            adapter
                .drops
                .split_restarted
                .fetch_add(1, Ordering::Relaxed);
        }
        if !self.flows.contains_key(&key) {
            if flags != TCP_SYN {
                return true;
            }
            if self.flows.len() >= MAX_FLOWS {
                adapter.drops.split_capacity.fetch_add(1, Ordering::Relaxed);
                adapter.drops.split_errors.fetch_add(1, Ordering::Relaxed);
                return true;
            }
            let Some(mut flow) = Flow::new(self, target, now) else {
                adapter.drops.split_errors.fetch_add(1, Ordering::Relaxed);
                return true;
            };
            flow.initial = Some(expected);
            self.flows.insert(key, flow);
            adapter.drops.split_syn.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(flow) = self.flows.get_mut(&key) {
            flow.link.incoming = Some(eth.to_vec());
            flow.last = now;
            if !flow.pump(now, adapter) {
                self.flows.remove(&key);
            }
        }
        true
    }
    pub(super) fn poll(&mut self, adapter: &mut Adapter) {
        let now = self.now();
        self.flows.retain(|_, f| {
            // Reserve capacity for later services even when the guest
            // abandons a group of parallel connects without sending RST.
            if matches!(f.upstream, Upstream::Pending) && now - f.last >= Timeout::from_secs(30) {
                adapter.drops.split_expired.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            f.pump(now, adapter)
        });
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn replace_only_stale_initial_sequences() {
        use super::super::{Adapter, DefaultPool, HEADER, TcpMode, probe::segment};
        use super::*;
        let mut p = ConsommeParams::new().unwrap();
        p.client_mac.0 = [2, 1, 2, 3, 4, 5];
        p.allow_host_local_access = true;
        let mut split = Split::new(&p);
        let pool = DefaultPool::new();
        let (rx, _) = mpsc::sync_channel(8);
        let mut adapter = Adapter {
            mode: TcpMode::Split,
            driver: pool.driver(),
            pending_syn: Vec::new(),
            drops: Default::default(),
            rx,
        };
        for seq in [100, 200] {
            assert!(split.submit(&segment(443, seq, 0, TCP_SYN, &[])[HEADER..], &mut adapter));
            assert_eq!(split.flows.len(), 1);
        }
        assert_eq!(adapter.drops.split_restarted.load(Ordering::Relaxed), 1);
        assert_eq!(adapter.drops.split_open.load(Ordering::Relaxed), 0);
        split.start -= Duration::from_secs(31);
        split.poll(&mut adapter);
        assert!(split.flows.is_empty());
    }
    #[test]
    fn restrict_targets() {
        for dest in [
            "127.0.0.1:443",
            "10.0.0.1:443",
            "169.254.169.254:443",
            "1.1.1.1:80",
            "224.0.0.1:443",
        ] {
            assert!(!super::public_https(dest.parse().unwrap()));
        }
        assert!(super::public_https("1.1.1.1:443".parse().unwrap()));
    }
}
