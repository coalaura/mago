//! Standalone hardware-independent check. Own worker for DHCP, then an
//! isolated smoltcp flow. No guest queues or externally routed sockets.
use super::*;
use std::io::{Read, Write};

pub(super) fn segment(port: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0; HEADER + 14 + 20 + 24];
    frame.extend_from_slice(payload);
    let eth = &mut frame[HEADER..];
    eth[..14].copy_from_slice(&[0x52, 0x55, 10, 0, 0, 1, 2, 1, 2, 3, 4, 5, 8, 0]);
    let (ip, tcp) = eth[14..].split_at_mut(20);
    ip.copy_from_slice(&[
        0x45,
        0,
        0,
        44 + payload.len() as u8,
        0,
        0,
        0,
        0,
        64,
        6,
        0,
        0,
        10,
        0,
        0,
        2,
        127,
        0,
        0,
        1,
    ]);
    let sum = checksum(ip, 0);
    ip[10..12].copy_from_slice(&sum.to_be_bytes());
    tcp[..2].copy_from_slice(&40000u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12..16].copy_from_slice(&[0x60, flags, 0xff, 0xff]);
    if flags & 2 != 0 {
        tcp[20..24].copy_from_slice(&[2, 4, 0xff, 0xff]);
    }
    let sum = tcp_checksum(ip, tcp);
    tcp[16..18].copy_from_slice(&sum.to_be_bytes());
    frame
}

pub(super) fn discover(mac: [u8; 6]) -> Vec<u8> {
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

    packet
}

pub fn check_network() -> Result<()> {
    let mac = [2, 1, 2, 3, 4, 5];
    let mut net = Net::new(mac)?;
    let timeout = Duration::from_secs(5);
    net.tx
        .try_send(discover(mac))
        .map_err(|_| anyhow::anyhow!("DHCP worker unavailable"))?;
    let offer = net.rx.recv_timeout(timeout)?;
    ensure!(
        Packet::parse(&offer[HEADER..], false) == Some(Packet::Dhcp(2))
            && offer[46 + HEADER..50 + HEADER] == [1, 2, 3, 4],
        "no matching DHCP offer"
    );
    drop(net);
    eprintln!("VMApple | network probe DHCP_offer=true");
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    let mut params = ConsommeParams::new()?;
    params.client_mac.0 = mac;
    let pool = DefaultPool::new();
    let (output, rx) = sync_mpsc::sync_channel(16);
    let mut adapter = Adapter {
        mode: TcpMode::Split,
        driver: pool.driver(),
        pending_syn: Vec::new(),
        drops: Arc::default(),
        rx: output,
    };
    let mut endpoint = split::local_probe(&params, port)?;
    let mut send = |flags, ack, data: &[u8], adapter: &mut Adapter| -> Result<()> {
        let frame = segment(
            port,
            if flags == TCP_SYN { 100 } else { 101 },
            ack,
            flags,
            data,
        );
        endpoint(Some(&frame[HEADER..]), adapter)
    };
    send(TCP_SYN, 0, b"", &mut adapter)?;
    let reply = rx.recv_timeout(timeout)?;
    let eth = &reply[HEADER..];
    let Some((_, 101, TCP_SYN_ACK)) = handshake(eth, false) else {
        anyhow::bail!("split TCP SYN-ACK invalid")
    };
    let ack = u32::from_be_bytes(eth[38..42].try_into()?).wrapping_add(1);
    send(TCP_ACK, ack, b"", &mut adapter)?;
    send(TCP_ACK | 8, ack, b"hello", &mut adapter)?;
    let deadline = WallInstant::now() + timeout;
    let mut stream = None;
    let mut buf = [0; 5];
    let mut got = 0;
    let mut sent = 0;
    loop {
        ensure!(WallInstant::now() < deadline, "split TCP loopback timeout");
        endpoint(None, &mut adapter)?;
        if stream.is_none() {
            match listener.accept() {
                Ok((s, _)) => {
                    s.set_nonblocking(true)?;
                    stream = Some(s);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
        }
        if let Some(s) = &mut stream {
            let io = if got < 5 {
                s.read(&mut buf[got..])
            } else if sent < 5 {
                s.write(&b"reply"[sent..])
            } else {
                Ok(0)
            };
            match io {
                Ok(n) if got < 5 => got += n,
                Ok(n) => sent += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
        }
        for packet in rx.try_iter() {
            let eth = &packet[HEADER..];
            if eth.ends_with(b"reply") && matches!(handshake(eth, false), Some((_, 106, _))) {
                ensure!(&buf == b"hello", "loopback mismatch");
                eprintln!(
                    "VMApple | network probe split_ack=true loopback=true bidirectional=true"
                );
                return Ok(());
            }
        }
        thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn isolated_network_probe() {
    check_network().unwrap();
}
