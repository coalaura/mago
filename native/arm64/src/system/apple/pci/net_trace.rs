//! Read-only measurements of the two split queues. Inspect producer indices
//! even when the guest has never notified TX. Never drain from the probe.
use super::*;

#[derive(Default)]
pub(super) struct Trace {
    resets: u64,
    writes: u64,
    kicks: [u64; 2],
    ignored: u64,
    mac_total: u64,
    link_total: u64,
    before_ready: u64,
    mac_reads: u64,
    link_reads: u64,
    isr_reads: u64,
    samples: u64,
    rings: [Option<(u16, u16)>; 2],
    pub(super) tx_chains: u64,
    pub(super) faults: u64,
}

impl Function {
    pub(super) fn net_read(&mut self, off: usize, len: usize) {
        let ready = self.ready();
        let t = &mut self.trace;
        let mac = (0x2000..0x2006).contains(&off);
        let link = off < 0x2008 && off.saturating_add(len) > 0x2006;
        if mac || link {
            t.mac_reads += u64::from(mac);
            t.link_reads += u64::from(link);
            t.mac_total += u64::from(mac);
            t.link_total += u64::from(link);
            t.before_ready += u64::from(!ready);
            let n = t.mac_total + t.link_total;
            if n <= 16 || n.is_power_of_two() {
                eprintln!(
                    "VMApple | tss56_config off={off:#x} len={len} ready={ready} status={:#x} mac={mac} link={link}",
                    self.status
                );
            }
        }
        t.isr_reads += u64::from(off == 0x1000);
    }

    pub(super) fn net_write(&mut self, off: usize, value: u64) {
        let ready = self.ready();
        let t = &mut self.trace;
        match off {
            20 if value as u8 == 0 => {
                let resets = t.resets + 1;
                *t = Trace {
                    resets,
                    mac_total: t.mac_total,
                    link_total: t.link_total,
                    before_ready: t.before_ready,
                    ..Default::default()
                };
            }
            0x3000 | 0x3004 => {
                let index = (off - 0x3000) / 4;
                t.kicks[index] += 1;
                t.ignored += u64::from(!ready);
                let n = t.kicks[index];
                if n <= 4 || n.is_power_of_two() {
                    eprintln!(
                        "VMApple | tss55_kick queue={index} value={} ready={ready} enabled={} count={n}",
                        value as u16, self.queues[index].enabled
                    );
                }
                return;
            }
            12 | 20 | 24 | 28 => (),
            _ => return,
        }
        t.writes += 1;
        if t.writes <= 48 && t.resets <= 32 {
            let q = self.queues.get(self.selected as usize);
            eprintln!(
                "VMApple | tss55_negotiation reg={off} value={value:#x} status={:#x} offered={:#x} driver={:#x} ready={ready} master={} selected={} depth={} enabled={} addresses_set={}",
                self.status,
                self.features(),
                self.driver_features,
                self.command & 4 != 0,
                self.selected,
                q.map_or(0, |q| q.size),
                q.is_some_and(|q| q.enabled),
                q.is_some_and(|q| q.desc != 0 && q.avail != 0 && q.used != 0)
            );
        }
    }

    pub(super) fn sample_net(&mut self, dma: &Dma<'_>, force: bool) {
        let t = &mut self.trace;
        t.samples += 1;
        if !force && t.samples > 8 && t.samples % 1024 != 0 {
            return;
        }
        for (i, q) in self.queues.iter().enumerate().take(2) {
            t.rings[i] = q.indices(dma);
        }
    }

    pub(super) fn report_transport(&self, net: &Net) {
        let t = &self.trace;
        let [rx, tx] = t.rings;
        let outstanding = |pair: Option<(u16, u16)>| pair.map_or(0, |(a, b)| a.wrapping_sub(b));
        let mask = u8::from(rx.is_some()) + 2 * u8::from(tx.is_some());
        eprintln!(
            "VMApple | tss55_transport offered={:#x} accepted={:#x} status={:#x} master={} ready={} link_up={} link_feature={} resets={} isr_reads={} early_kicks={} ring_rx={rx:?} ring_tx={tx:?}",
            self.features(),
            self.driver_features,
            self.status,
            self.command & 4 != 0,
            self.ready(),
            net.config[6] & 1 != 0,
            self.driver_features & NET_STATUS != 0,
            t.resets,
            t.isr_reads,
            t.ignored
        );
        eprintln!(
            "VMApple | TSS56 config mac_total={} link_total={} before_ready={} resets={}",
            t.mac_total, t.link_total, t.before_ready, t.resets
        );
        eprintln!(
            "VMApple | TSS55 NIC ready={} rx_enabled={} tx_enabled={} mac_reads={} link_reads={} rx_kicks={} tx_kicks={} tx_chains={}",
            u8::from(self.ready()),
            u8::from(self.queues[0].enabled),
            u8::from(self.queues[1].enabled),
            t.mac_reads,
            t.link_reads,
            t.kicks[0],
            t.kicks[1],
            t.tx_chains
        );
        eprintln!(
            "VMApple | TSS55 rings readable={} rx_pending={} tx_pending={} faults={} resets={} early_kicks={}",
            mask,
            outstanding(rx),
            outstanding(tx),
            t.faults,
            t.resets,
            t.ignored
        );
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::{Cache, Devices};
    use super::*;

    #[test]
    fn unnotified_tx_is_visible_but_never_consumed() {
        let dev = Devices::new(1 << 20, 7, false);
        let ram = dev.memory(&[0; 4]).unwrap();
        let mut dma = Dma {
            board: dev.board,
            ram: &ram,
            cache: &mut Cache::default(),
        };
        let mut f = Function::new(None, false);
        f.net = Some(Net::new([2, 1, 2, 3, 4, 5]).unwrap());
        f.config(4, &mut [6, 0], false);
        f.mmio(&mut dma, 8, &mut [1], false).unwrap();
        f.mmio(&mut dma, 12, &mut [1], false).unwrap();
        f.mmio(&mut dma, 20, &mut [15], false).unwrap();
        assert!(f.ready());
        let mut cfg = [0u8; 8];
        f.mmio(&mut dma, 0x2000, &mut cfg, true).unwrap();
        assert_eq!((cfg[6], f.trace.mac_reads, f.trace.link_reads), (1, 1, 1));
        assert_eq!(f.trace.rings, [None, None]);
        let tx = &mut f.queues[1];
        tx.enabled = true;
        tx.avail = dev.board.base + 256;
        ram.write_plain(258, &1u16).unwrap();
        f.sample_net(&dma, true);
        assert_eq!(f.trace.rings[1], Some((1, 0)));
        assert_eq!((f.trace.kicks[1], f.trace.tx_chains), (0, 0));
        f.queues[1].avail = u64::MAX;
        f.sample_net(&dma, true);
        assert_eq!(f.trace.rings[1], None);
        f.mmio(&mut dma, 20, &mut [0], false).unwrap();
        assert_eq!(f.trace.resets, 1);
        assert_eq!(f.trace.link_reads, 0);
        assert_eq!((f.trace.mac_total, f.trace.link_total), (1, 1));
        f.mmio(&mut dma, 0x2006, &mut cfg[..2], true).unwrap();
        assert_eq!((f.trace.before_ready, f.trace.link_total), (1, 2));
        f.mmio(&mut dma, 0x3004, &mut [1, 0], false).unwrap();
        assert_eq!(f.trace.ignored, 1);
    }
}
