use super::*;
use pal_async::{DefaultDriver, async_test};
use pal_event::Event;
use virtio::{queue::QueueParams, spec::queue::DescriptorFlags, test_helpers as ring};
use vmcore::{interrupt::Interrupt, vm_task::SingleDriverBackend};

fn words(data: &[u32]) -> Vec<u8> {
    data.iter().flat_map(|word| word.to_le_bytes()).collect()
}

fn params(format: u8) -> Vec<u8> {
    words(&[0x101, 0, 393216, 32768, 0, u32::from_le_bytes([2, format, 7, 0])])
}

#[test]
fn validate_control_and_pcm() {
    let mut stream = pcm::Stream::default();
    let mut reply = [0; 36];

    for (request, expected) in [
        (vec![1, 0], pcm::BAD_MSG),
        (words(&[0x100, 1, 1, 32]), pcm::BAD_MSG),
        (words(&[0x100, 0, 2, 32]), pcm::BAD_MSG),
        (words(&[0x104, 0]), pcm::BAD_MSG),
        (words(&[0xffff]), pcm::NOT_SUPP),
        (params(42), pcm::NOT_SUPP),
        (params(5), pcm::OK),
        (words(&[0x102, 0]), pcm::OK),
        (words(&[0x104, 0]), pcm::OK),
        (params(19), pcm::BAD_MSG),
    ] {
        assert_eq!(stream.control(&request, &mut reply), 4);
        assert_eq!(pcm::word(&reply), expected);
    }

    assert_eq!(stream.control(&words(&[0x105, 0]), &mut reply[..3]), 0);
    assert_eq!(stream.frames(4), Some(1));
    assert_eq!(stream.frames(3), None);
    assert_eq!(stream.frames(0), None);
    assert_eq!(stream.frames(pcm::MAX_PERIOD + 4), None);
    assert_eq!(stream.samples(&[0, 128, 0, 64]), [-1., 0.5]);

    let mut stream = pcm::Stream::default();
    stream.control(&params(19), &mut reply);
    assert_eq!(stream.samples(&words(&[f32::NAN.to_bits(), 2f32.to_bits()])), [0., 1.]);
}

// Drive the real split rings with a readable request and a writable response.
struct Ring {
    mem: GuestMemory,
    kick: Event,
    irq: Event,
    avail: u16,
    used: u16,
}

impl Ring {
    fn new() -> Self {
        Self {
            mem: GuestMemory::allocate(0x60000),
            kick: Event::new(),
            irq: Event::new(),
            avail: 0,
            used: 0,
        }
    }

    fn resources(&self) -> QueueResources {
        QueueResources {
            params: QueueParams {
                size: 16,
                enable: true,
                desc_addr: 0,
                avail_addr: 4096,
                used_addr: 8192,
            },
            guest_memory: self.mem.clone(),
            notify: Interrupt::from_event(self.irq.clone()),
            event: self.kick.clone(),
        }
    }

    fn post(&mut self, data: &[u8], capacity: u32) {
        let head = (self.avail % 8) * 2;
        let addr = 0x4000 + u64::from(head) * 0x5000;
        self.mem.write_at(addr, data).unwrap();
        ring::write_descriptor(&self.mem, 0, head, addr, data.len() as u32,
            DescriptorFlags::new().with_next(true), head + 1);
        ring::write_descriptor(&self.mem, 0, head + 1, addr + 0x9000, capacity,
            DescriptorFlags::new().with_write(true), 0);
        ring::make_available(&self.mem, 4096, 16, head, &mut self.avail);
        self.kick.signal();
    }

    async fn read(&mut self, driver: &DefaultDriver) -> Vec<u8> {
        let (head, len) = ring::wait_for_used(driver, &self.irq, &self.mem, 8192, 16, &mut self.used).await;
        let mut reply = vec![0; len as usize];
        self.mem.read_at(0xd000 + u64::from(head) * 0x5000, &mut reply).unwrap();
        reply
    }

    async fn command(&mut self, driver: &DefaultDriver, req: &[u8]) {
        self.post(req, 4);
        assert_eq!(self.read(driver).await, words(&[pcm::OK]));
    }
}

#[async_test]
async fn silent_playback_and_release(driver: DefaultDriver) {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
    let control = virtio::VirtioDeviceControl::new();
    let mut device = vm_resource::ResourceResolver::new()
        .resolve::<VirtioDeviceHandle, ResolvedVirtioDevice>(
            vm_resource::Resource::new(Sound { silent: true }),
            VirtioResolveInput { driver_source: &source, control: &control },
        )
        .await.unwrap().0;
    assert_eq!(device.traits().device_id, VirtioDeviceType::SOUND);
    assert_eq!(device.traits().max_queues, 4);
    let mut config = [0; 16];
    device.read_config(0, &mut config).await;
    assert_eq!(config.as_slice(), words(&[0, 1, 1, 0]));

    let [mut ctl, event, mut tx, mut rx] = std::array::from_fn(|_| Ring::new());

    for (index, queue) in [&ctl, &event, &tx, &rx].iter().enumerate() {
        let features = VirtioDeviceFeatures::new();
        device.start_queue(index as u16, queue.resources(), &features, None).await.unwrap();
    }
    device.start_device();
    ctl.post(&words(&[0x100, 0, 1, 32]), 36);
    assert_eq!(ctl.read(&driver).await, words(&[pcm::OK, 0, 0, 0x80020, 0, 128, 0, 0x020200, 0]));
    ctl.post(&words(&[0x200, 0, 1, 24]), 28);
    assert_eq!(ctl.read(&driver).await, words(&[pcm::OK, 0, 0x04030200, 0, 0, 0, 0]));
    ctl.command(&driver, &params(19)).await;
    ctl.command(&driver, &words(&[0x102, 0])).await;
    rx.post(&words(&[0]), 8);
    assert_eq!(rx.read(&driver).await, words(&[pcm::IO_ERR, 0]));

    // A guest can pre-fill TX before START. At 48 kHz this period takes 85 ms.
    tx.post(&vec![0; 32772], 8);
    let start = std::time::Instant::now();
    ctl.command(&driver, &words(&[0x104, 0])).await;
    assert_eq!(tx.read(&driver).await, words(&[pcm::OK, 0]));
    assert!(start.elapsed() >= Duration::from_millis(75));
    tx.post(&words(&[1, 0, 0]), 8);
    assert_eq!(tx.read(&driver).await, words(&[pcm::IO_ERR, 0]));

    ctl.command(&driver, &words(&[0x105, 0])).await;
    tx.post(&words(&[0, 0, 0]), 8);
    ctl.command(&driver, &words(&[0x103, 0])).await;
    assert_eq!(ring::read_used_idx(&tx.mem, 8192), tx.avail);
    assert_eq!(tx.read(&driver).await, words(&[pcm::OK, 0]));
    device.stop_device().await;
    for index in 0..QUEUES as u16 {
        assert!(device.stop_queue(index).await.is_some());
    }
    device.reset().await;
}
