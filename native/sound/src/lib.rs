//! An output-only VirtIO Sound device for Apple's built-in VirtIO driver.

mod output;
mod pcm;
#[cfg(test)]
mod tests;

use futures::StreamExt;
use guestmem::GuestMemory;
use pal_async::timer::{Instant, PolledTimer};
use pal_async::wait::PolledWait;
use std::future::poll_fn;
use std::task::{Context, Poll};
use std::time::Duration;
use task_control::{AsyncRun, Cancelled, StopTask, TaskControl};
use virtio::queue::QueueState;
use virtio::resolve::{ResolvedVirtioDevice, VirtioResolveInput};
use virtio::spec::{VirtioDeviceFeatures, VirtioDeviceType};
use virtio::{ConfigRevision, DeviceTraits, QueueResources, VirtioDevice, VirtioQueue};
use virtio::VirtioQueueCallbackWork as Work;
use vm_resource::kind::VirtioDeviceHandle;
use vm_resource::{ResolveResource, ResourceId, declare_static_resolver};
use vmcore::vm_task::{VmTaskDriver, VmTaskDriverSource};

#[derive(mesh::MeshPayload)]
pub struct Sound {
    pub silent: bool,
}

impl ResourceId<VirtioDeviceHandle> for Sound {
    const ID: &'static str = "virtio-sound";
}

struct Resolver;

declare_static_resolver! {
    Resolver,
    (VirtioDeviceHandle, Sound),
}

vm_resource::register_static_resolvers!(Resolver);

impl ResolveResource<VirtioDeviceHandle, Sound> for Resolver {
    type Output = ResolvedVirtioDevice;
    type Error = anyhow::Error;

    fn resolve(&self, sound: Sound, input: VirtioResolveInput<'_>) -> anyhow::Result<Self::Output> {
        Ok(Device::new(input.driver_source, sound.silent).into())
    }
}

const CONTROL: usize = 0;
// There are no jack events or optional PCM events. Leave event buffers posted.
const TX: usize = 2;
const RX: usize = 3;
const QUEUES: usize = 4;
const RATE: u64 = 48_000;

#[derive(inspect::InspectMut)]
struct Device {
    driver: VmTaskDriver,
    #[inspect(skip)]
    worker: TaskControl<Worker, Queues>,
}

impl Device {
    fn new(source: &VmTaskDriverSource, silent: bool) -> Self {
        let driver = source.simple();
        let worker = Worker {
            timer: PolledTimer::new(&driver),
            output: output::Output::new(silent),
            stream: pcm::Stream::default(),
            pending: None,
            clock: None,
            logged_playback: false,
            logged_error: false,
        };
        Self { driver, worker: TaskControl::new(worker) }
    }
}

impl VirtioDevice for Device {
    fn traits(&self) -> DeviceTraits {
        DeviceTraits {
            device_id: VirtioDeviceType::SOUND,
            device_features: VirtioDeviceFeatures::new()
                .with_ring_indirect_desc(true)
                .with_ring_event_idx(true),
            max_queues: QUEUES as u16,
            device_register_length: pcm::CONFIG.len() as u32,
            ..Default::default()
        }
    }

    async fn read_config(&mut self, offset: u16, dst: &mut [u8]) -> ConfigRevision {
        virtio::read_config_bytes(&pcm::CONFIG, offset, dst);
        ConfigRevision::FIXED
    }

    async fn write_registers_u32(&mut self, _offset: u16, _value: u32) {}

    async fn start_queue(
        &mut self,
        idx: u16,
        resources: QueueResources,
        features: &VirtioDeviceFeatures,
        initial: Option<QueueState>,
    ) -> anyhow::Result<()> {
        let queue = VirtioQueue::new(
            *features,
            resources.params,
            resources.guest_memory.clone(),
            resources.notify,
            PolledWait::new(&self.driver, resources.event)?,
            initial,
        )?;
        if !self.worker.has_state() {
            self.worker.insert(self.driver.clone(), "virtio-sound", Queues::default());
        }
        let queues = self.worker.state_mut().unwrap();
        queues[idx as usize] = Some(Queue { ring: queue, mem: resources.guest_memory });
        Ok(())
    }

    fn start_device(&mut self) {
        self.worker.start();
    }

    async fn stop_device(&mut self) {
        self.worker.stop().await;
        let (worker, queues) = self.worker.get_mut();
        if let Some(queues) = queues {
            worker.finish(queues);
        }
        worker.clock = None;
    }

    async fn stop_queue(&mut self, idx: u16) -> Option<QueueState> {
        if !self.worker.has_state() {
            return None;
        }
        let queues = self.worker.state_mut().unwrap();
        let state = queues[idx as usize].take().map(|queue| queue.ring.queue_state());
        if queues.iter().all(Option::is_none) {
            self.worker.remove();
        }
        state
    }

    async fn reset(&mut self) {
        let worker = self.worker.task_mut();
        worker.stream = pcm::Stream::default();
        worker.clock = None;
        worker.pending = None;
    }
}

type Queues = [Option<Queue>; QUEUES];

struct Queue {
    ring: VirtioQueue,
    mem: GuestMemory,
}

impl Queue {
    fn reply(&mut self, work: Work, data: &[u8]) {
        let written = match work.write(&self.mem, data) {
            Ok(_) => data.len() as u32,
            Err(_) => 0,
        };
        self.ring.complete(work, written);
    }

    fn status(&mut self, work: Work, code: u32, latency: u32) {
        let mut data = [0; 8];
        data[..4].copy_from_slice(&code.to_le_bytes());
        data[4..].copy_from_slice(&latency.to_le_bytes());
        self.reply(work, &data);
    }
}

struct Pending {
    work: Work,
    due: Instant,
    latency: u32,
}

struct Worker {
    stream: pcm::Stream,
    output: Option<output::Output>,
    timer: PolledTimer,
    clock: Option<Instant>,
    logged_playback: bool,
    logged_error: bool,
    pending: Option<Pending>,
}

// Serialize control and TX on one VM task. In particular, a STOP/RELEASE can
// interrupt a timed period without racing a second owner of the used ring.
impl AsyncRun<Queues> for Worker {
    async fn run(&mut self, stop: &mut StopTask<'_>, queues: &mut Queues) -> Result<(), Cancelled> {
        loop {
            stop.until_stopped(poll_fn(|cx| self.poll(cx, queues))).await?;
        }
    }
}

impl Worker {
    fn poll(&mut self, cx: &mut Context<'_>, queues: &mut Queues) -> Poll<()> {
        if let Some(pending) = &self.pending {
            if self.timer.poll_until(cx, pending.due).is_ready() {
                self.finish(queues);
                return Poll::Ready(());
            }
        }

        for idx in [CONTROL, TX, RX] {
            if idx == TX && (!self.stream.running() || self.pending.is_some()) {
                continue;
            }
            let Some(queue) = &mut queues[idx] else { continue };
            let Poll::Ready(Some(Ok(work))) = queue.ring.poll_next_unpin(cx) else { continue };
            match idx {
                CONTROL => self.control(queues, work),
                TX => self.transmit(queue, work),
                _ => queue.status(work, pcm::IO_ERR, 0), // no capture stream
            }
            return Poll::Ready(());
        }
        Poll::Pending
    }

    fn finish(&mut self, queues: &mut Queues) {
        if let Some(pending) = self.pending.take() {
            queues[TX].as_mut().unwrap().status(pending.work, pcm::OK, pending.latency);
        }
    }

    fn control(&mut self, queues: &mut Queues, work: Work) {
        let queue = queues[CONTROL].as_ref().unwrap();
        let mut request = [0; 24];
        let count = work.read(&queue.mem, &mut request).unwrap_or(0);
        let mut reply = [0; 36];
        let room = work.get_payload_length(true).min(reply.len() as u64) as usize;
        let written = self.stream.control(&request[..count], &mut reply[..room]);

        let code = pcm::word(&request);
        let status = if written < 4 { pcm::BAD_MSG } else { pcm::word(&reply) };
        if status != pcm::OK && !self.logged_error {
            eprintln!("MAGO-AUDIO control {code:#x} rejected: status={status:#x} request={count} reply space={room}");
            self.logged_error = true;
        }

        if status == pcm::OK && matches!(code, pcm::STOP | pcm::RELEASE) {
            self.finish(queues);
            self.clock = None;

            if code == pcm::RELEASE && let Some(tx) = &mut queues[TX] {
                // Return posted buffers before acknowledging RELEASE (VirtIO 5.14.6.6.5).
                // Bound the loop even if a broken driver keeps re-posting them.
                for _ in 0..virtio::MAX_QUEUE_SIZE {
                    let Ok(Some(work)) = tx.ring.try_next() else { break };
                    tx.status(work, pcm::OK, 0);
                }
            }
        }

        queues[CONTROL].as_mut().unwrap().reply(work, &reply[..written]);
    }

    fn transmit(&mut self, tx: &mut Queue, work: Work) {
        let mut header = [0; 4];
        let len = work.get_payload_length(false).saturating_sub(4) as usize;
        let Some(frames) = self.stream.frames(len) else {
            tx.status(work, pcm::IO_ERR, 0);
            return;
        };

        let has_status = work.get_payload_length(true) >= 8;
        if !has_status || work.read(&tx.mem, &mut header).ok() != Some(4) || pcm::word(&header) != 0 {
            tx.status(work, pcm::IO_ERR, 0);
            return;
        }

        let mut data = vec![0; len];
        if work.read_at_offset(4, &tx.mem, &mut data).ok() != Some(len) {
            tx.status(work, pcm::IO_ERR, 0);
            return;
        }

        if !self.logged_playback {
            eprintln!("MAGO-AUDIO guest playback: 48000 Hz stereo, {frames} frames, {len} bytes");
            self.logged_playback = true;
        }

        if let Some(output) = &self.output {
            output.submit(self.stream.samples(&data));
        }

        // Use absolute deadlines so timer jitter does not slow the guest. Keep
        // a small amount of audio ahead of the host cursor across large periods.
        let now = Instant::now();
        let start = self.clock
            .filter(|&next| now.saturating_sub(next) < Duration::from_millis(10))
            .unwrap_or(now);
        let end = start + Duration::from_nanos(frames as u64 * 1_000_000_000 / RATE);
        let lead = if self.output.is_some() {
            end.saturating_sub(now).min(Duration::from_millis(40))
        } else {
            Duration::ZERO
        };

        let latency_frames = (lead.as_nanos() as u64 * RATE / 1_000_000_000) as u32;
        self.clock = Some(end);
        self.pending = Some(Pending {
            work,
            due: end - lead,
            latency: latency_frames * self.stream.frame_bytes() as u32,
        });
    }
}
