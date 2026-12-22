// One OpenVMM child owns one VM. PCI owns the renderer and the display thread
// borrows it for scanout only. The firmware framebuffer stays live during boot.
mod cursor;

use anyhow::Context;
use chipset_device::ChipsetDevice;
use chipset_device::io::{IoError, IoResult};
use chipset_device::mmio::MmioIntercept;
use chipset_device::pci::{ByteEnabledDwordRead, ByteEnabledDwordWrite, PciConfigSpace};
use pci_core::capabilities::msix::MsixEmulator;
use pci_core::cfg_space_emu::{
    BarMemoryKind, ConfigSpaceType0Emulator, DeviceBars, Prefetchability,
};
use pci_core::spec::hwid::{ClassCode, HardwareIds, ProgrammingInterface, Subclass};
use pci_resources::{ResolvePciDeviceHandleParams, ResolvedPciDevice};
use reims_vgpu::{GraphicsCallbacks, GraphicsConfig, GraphicsDevice, MemoryFile, MemoryMap};
use reims_vgpu_graphics::{REGION_SIZE, region::Region, wire};
use sparse_mmap::{Mappable, SparseMapping};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use vm_resource::{ResolveResource, ResourceId, kind::PciDeviceHandleKind};
use vmcore::device_state::ChangeDeviceState;
use vmcore::save_restore::{SaveError, SaveRestore, SavedStateNotSupported};

const REGISTERS: u32 = 4096;
const DOORBELLS: u32 = wire::RGFX_DOORBELLS_SIZE;
const TABLE: u64 = wire::RGFX_MSIX_OFFSET as u64;
const TABLE_END: u64 = TABLE + 23;
const STATUS: u64 = wire::RGFX_REG_STATUS as u64;
const BUNDLE: u64 = wire::RGFX_REG_GUEST_BUNDLE as u64;
static CURSOR: Mutex<cursor::Cursor> = Mutex::new(cursor::Cursor::new());
static DISPLAY: OnceLock<Weak<GraphicsDevice>> = OnceLock::new();
static RAM_VIEW: OnceLock<SparseMapping> = OnceLock::new();

#[derive(mesh::MeshPayload)]
pub struct Gpu {
    pub width: u16,
    pub height: u16,
}

impl ResourceId<PciDeviceHandleKind> for Gpu {
    const ID: &'static str = "mago-gpu";
}

pub struct Resolver {
    pub ram: Option<Arc<Mappable>>,
    pub ranges: Vec<(u64, u64)>,
}

impl Resolver {
    fn memory(&self) -> anyhow::Result<Option<MemoryMap>> {
        // With private memory Reims can stage surfaces in BAR 2 instead.
        let Some(file) = &self.ram else {
            return Ok(None);
        };

        let total: u64 = self.ranges.iter().map(|range| range.1).sum();
        let size = usize::try_from(total)?;
        let view = SparseMapping::new(size)?;
        view.map_file(0, size, file.as_ref(), 0, true)?;
        RAM_VIEW
            .set(view)
            .map_err(|_| anyhow::anyhow!("duplicate GPU RAM view"))?;
        let base = RAM_VIEW.get().unwrap().as_ptr().cast::<u8>();
        let mut map = MemoryMap::new();
        let mut offset = 0;

        for &(gpa, len) in &self.ranges {
            // SAFETY: OpenVMM packs static RAM in layout order without GPA
            // holes. Imported pages must outlive the renderer, so this second
            // mapping stays alive until this single-VM worker process exits.
            unsafe {
                map.push_with_file(
                    gpa,
                    len,
                    base.add(offset as usize),
                    Some(MemoryFile {
                        file: file.clone(),
                        offset,
                    }),
                );
            }
            offset += len;
        }

        Ok(Some(map))
    }
}

impl ResolveResource<PciDeviceHandleKind, Gpu> for Resolver {
    type Output = ResolvedPciDevice;
    type Error = anyhow::Error;

    fn resolve(
        &self,
        mode: Gpu,
        input: ResolvePciDeviceHandleParams<'_>,
    ) -> anyhow::Result<Self::Output> {
        anyhow::ensure!(
            (1..=4096).contains(&mode.width) && (1..=4096).contains(&mode.height),
            "invalid graphics mode"
        );
        let len = REGION_SIZE as usize;
        let section = sparse_mmap::alloc_shared_memory(len, "mago-graphics")?;
        let view = SparseMapping::new(len)?;
        view.map_file(0, len, &section, 0, true)?;
        let (control, mapping) = input
            .shared_mem_mapper
            .context("GPU needs PCI shared memory")?
            .new_region(len, "mago-graphics".into())?;
        mapping.map(0, &section, 0, len, true)?;
        // SAFETY: Region owns the writable, page-aligned mapping of exactly
        // BAR 2. OpenVMM maps the same section at the guest's chosen address.
        let region = unsafe { Region::over(view.as_ptr().cast(), len, Box::new(view)) }
            .context("invalid Reims region")?;
        let (msix, cap) = MsixEmulator::new_at(0, 1, &input.dma_target.msi_target(), TABLE as u32);
        let irq = msix.interrupt(0).context("GPU interrupt")?;
        let config = GraphicsConfig {
            callbacks: GraphicsCallbacks {
                raise_interrupt: Some(Arc::new(move |_| irq.deliver())),
                cursor_glyph: Some(Arc::new(|glyph| {
                    CURSOR.lock().unwrap().image(glyph.width, glyph.height, glyph.hot_spot, glyph.rgba);
                })),
                cursor_show: Some(Arc::new(|show| CURSOR.lock().unwrap().visible = show != 0)),
                ..Default::default()
            },
            memory_map: self.memory()?,
            headless_mode: Some((mode.width, mode.height)),
            doorbell_pages: true,
            ..Default::default()
        };
        let device = Arc::new(
            GraphicsDevice::with_region(config, region)
                .map_err(|err| anyhow::anyhow!("Reims graphics initialization failed: {err:?}"))?,
        );

        // Exercise the same offscreen Vulkan draw and download the UI uses.
        // Firmware probing happens in its own child without the guest disk.
        let mut pixels = vec![0; usize::from(mode.width) * usize::from(mode.height) * 4];
        let (size, result) = device.read_display(&mut pixels);
        result.map_err(|err| anyhow::anyhow!("GPU readback failed: {err:?}"))?;
        anyhow::ensure!(
            size == (mode.width.into(), mode.height.into()),
            "unexpected scanout dimensions"
        );

        let mut intercepted = |name, size: u32| {
            BarMemoryKind::Intercept(input.register_mmio.new_io_region(name, size.into()))
        };
        let bars = DeviceBars::new()
            .bar32(
                0,
                REGISTERS,
                Prefetchability::NonPrefetchable,
                intercepted("rgfx", REGISTERS),
            )
            .bar2(len as u64, BarMemoryKind::SharedMem(control))
            .bar32(
                4,
                DOORBELLS,
                Prefetchability::NonPrefetchable,
                intercepted("rgfx-doorbell", DOORBELLS),
            );
        let ids = HardwareIds {
            vendor_id: wire::RGFX_PCI_VENDOR_ID,
            device_id: wire::RGFX_PCI_DEVICE_ID,
            revision_id: 0,
            prog_if: ProgrammingInterface::NONE,
            sub_class: Subclass::from(0x80),
            base_class: ClassCode::DISPLAY_CONTROLLER,
            type0_sub_vendor_id: 0,
            type0_sub_system_id: 0,
        };
        let cfg_space = ConfigSpaceType0Emulator::new(ids, vec![Box::new(cap)], vec![], bars);
        DISPLAY
            .set(Arc::downgrade(&device))
            .map_err(|_| anyhow::anyhow!("duplicate GPU"))?;
        eprintln!("MAGO-GPU device ready");
        Ok(Adapter {
            cfg_space,
            msix,
            device,
        }
        .into())
    }
}

// read_display excludes the hardware cursor. Sample the latest guest position
// once per displayed frame, outside the lock used by the renderer callbacks.
pub fn composite_cursor(frame: &mut [u32], width: usize) -> bool {
    let Some(device) = DISPLAY.get().and_then(Weak::upgrade) else {
        return false;
    };
    let position = device.cursor_position();
    CURSOR.lock().unwrap().paint(frame, width, position)
}

pub fn scanout(words: &mut [u32]) -> Option<(usize, usize)> {
    let device = DISPLAY.get()?.upgrade()?;
    if device.mmio_read(STATUS) != wire::RGFX_STATUS_DRIVER_READY {
        return None;
    }

    // SAFETY: u32 has no invalid bit patterns. The renderer fills the
    // exclusive buffer with BGRA pixels in the native little-endian layout.
    let bytes = unsafe {
        std::slice::from_raw_parts_mut(words.as_mut_ptr().cast(), std::mem::size_of_val(words))
    };
    let ((width, height), result) = device.read_display(bytes);
    result.ok()?;

    let pixels = u64::from(width) * u64::from(height);
    (width > 0 && height > 0 && pixels <= words.len() as u64).then_some((width as usize, height as usize))
}

#[derive(inspect::InspectMut)]
struct Adapter {
    cfg_space: ConfigSpaceType0Emulator,
    #[inspect(skip)]
    msix: MsixEmulator,
    #[inspect(skip)]
    device: Arc<GraphicsDevice>,
}

impl ChangeDeviceState for Adapter {
    fn start(&mut self) {}

    async fn stop(&mut self) {}

    async fn reset(&mut self) {
        self.device.reset();
        *CURSOR.lock().unwrap() = cursor::Cursor::new();
        self.cfg_space.reset();
    }
}

impl ChipsetDevice for Adapter {
    fn supports_mmio(&mut self) -> Option<&mut dyn MmioIntercept> {
        Some(self)
    }

    fn supports_pci(&mut self) -> Option<&mut dyn PciConfigSpace> {
        Some(self)
    }
}

impl MmioIntercept for Adapter {
    fn mmio_read(&mut self, addr: u64, data: &mut [u8]) -> IoResult {
        let Some((bar, offset)) = self.cfg_space.find_bar(addr) else {
            return IoResult::Err(IoError::InvalidRegister);
        };
        if offset % 4 != 0 || !matches!(data.len(), 4 | 8) {
            return IoResult::Err(IoError::InvalidAccessSize);
        }

        for (index, dst) in data.chunks_exact_mut(4).enumerate() {
            let register = offset + index as u64 * 4;
            let value = match (bar, register) {
                (0, TABLE..=TABLE_END) => self.msix.read_u32(register - TABLE),
                (0, 0..=0x7ff) => self.device.mmio_read(register),
                _ => 0,
            };

            dst.copy_from_slice(&value.to_le_bytes());
        }

        IoResult::Ok
    }

    fn mmio_write(&mut self, addr: u64, data: &[u8]) -> IoResult {
        let Some((bar, offset)) = self.cfg_space.find_bar(addr) else {
            return IoResult::Err(IoError::InvalidRegister);
        };
        if offset % 4 != 0 || !matches!(data.len(), 4 | 8) {
            return IoResult::Err(IoError::InvalidAccessSize);
        }

        for (index, src) in data.chunks_exact(4).enumerate() {
            let register = offset + index as u64 * 4;
            let value = u32::from_le_bytes(src.try_into().unwrap());

            match (bar, register) {
                (0, TABLE..=TABLE_END) => self.msix.write_u32(register - TABLE, value),
                (0, 0..=0x7ff) => {
                    self.device.mmio_write_taking(register, value);

                    if register == BUNDLE {
                        if value & 0xff == wire::RGFX_GUEST_BUNDLE_OURS {
                            eprintln!("MAGO-GPU guest accelerator registered");
                        } else {
                            eprintln!("MAGO-GPU guest bundle status {value:#010x}");
                        }
                    }
                }
                (4, _) if register < DOORBELLS as u64 => self.device.doorbell_write(register, value),
                _ => (),
            }
        }

        IoResult::Ok
    }
}

impl PciConfigSpace for Adapter {
    fn pci_cfg_read(&mut self, offset: u16, value: ByteEnabledDwordRead<'_>) -> IoResult {
        self.cfg_space.read_byte_enabled(offset, value)
    }

    fn pci_cfg_write(&mut self, offset: u16, value: ByteEnabledDwordWrite) -> IoResult {
        self.cfg_space.write_byte_enabled(offset, value)
    }
}

impl SaveRestore for Adapter {
    type SavedState = SavedStateNotSupported;

    fn save(&mut self) -> Result<Self::SavedState, SaveError> {
        Err(SaveError::NotSupported)
    }

    fn restore(
        &mut self,
        state: Self::SavedState,
    ) -> Result<(), vmcore::save_restore::RestoreError> {
        match state {}
    }
}
