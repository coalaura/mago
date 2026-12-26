use super::console::UART_SPI;
use super::{BASE, GICD, GICD_SIZE, GICR, GICR_SIZE, HZ, SIZE};
use crate::UART;
use anyhow::{Context, Result, ensure};
use fdt::builder::{Builder, BuilderConfig};
use guestmem::GuestMemory;
use std::io::Read;
use std::path::Path;

pub const CHECK: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/check.bin"));
const FDT: u64 = SIZE as u64 - 2 * 1024 * 1024;

fn read(path: &Path) -> Result<Vec<u8>> {
    let mut file = std::fs::File::open(path).with_context(|| path.display().to_string())?;
    let len = file.metadata()?.len();
    ensure!(
        len > 0 && len <= FDT,
        "invalid image size for {}",
        path.display()
    );
    let mut data = vec![0; len as usize];
    file.read_exact(&mut data)?;
    Ok(data)
}

fn header(image: &[u8]) -> Result<(u64, u64)> {
    ensure!(
        image.len() >= 64 && &image[56..60] == b"ARM\x64",
        "expected an uncompressed arm64 Linux Image"
    );
    let field = |n: usize| u64::from_le_bytes(image[n..n + 8].try_into().unwrap());
    let (offset, size, flags) = (field(8), field(16), field(24));
    ensure!(
        flags & 1 == 0 && flags & 6 != 6,
        "expected little-endian 4 or 16 KiB Linux"
    );
    ensure!(size != 0 && offset & 3 == 0, "invalid ARM64 image header");
    let size = size.max(image.len() as u64);
    ensure!(
        offset <= FDT && size <= FDT - offset,
        "kernel does not fit in guest RAM"
    );
    Ok((offset, offset + size))
}

pub fn load(ram: &GuestMemory, kernel: &Path, initrd: Option<&Path>) -> Result<(u64, u64)> {
    let image = read(kernel)?;
    let (offset, end) = header(&image)?;
    ram.write_at(offset, &image)?;
    drop(image);

    let initrd = if let Some(path) = initrd {
        let contents = read(path)?;
        let start = (FDT - contents.len() as u64) & !0xffff;
        ensure!(start >= end, "initramfs overlaps the kernel");
        ram.write_at(start, &contents)?;
        Some((BASE + start, BASE + start + contents.len() as u64))
    } else {
        None
    };

    let mut buf = [0u8; 8192];
    let len = tree(&mut buf, initrd)?;
    ram.write_at(FDT, &buf[..len])?;
    Ok((BASE + offset, BASE + FDT))
}

// See Documentation/arch/arm64/booting.rst. Keep devices and the DT in
// agreement, in particular the timer PPIs and the PSCI conduit.
fn tree(buf: &mut [u8], initrd: Option<(u64, u64)>) -> Result<usize> {
    let mut builder: Builder<'_> = Builder::new(BuilderConfig {
        blob_buffer: buf,
        string_table_cap: 1024,
        memory_reservations: &[],
    })?;

    let compatible = builder.add_string("compatible")?;
    let addr = builder.add_string("#address-cells")?;
    let size = builder.add_string("#size-cells")?;
    let reg = builder.add_string("reg")?;
    let device_type = builder.add_string("device_type")?;
    let rng = builder.add_string("rng-seed")?;
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|err| anyhow::anyhow!("could not seed Linux: {err}"))?;

    let bootargs = builder.add_string("bootargs")?;
    let stdout = builder.add_string("stdout-path")?;
    let start = builder.add_string("linux,initrd-start")?;
    let end = builder.add_string("linux,initrd-end")?;
    let method = builder.add_string("method")?;
    let phandle = builder.add_string("phandle")?;
    let interrupts = builder.add_string("interrupts")?;
    let parent = builder.add_string("interrupt-parent")?;
    let controller = builder.add_string("interrupt-controller")?;
    let cells = builder.add_string("#interrupt-cells")?;
    let clock = builder.add_string("clock-frequency")?;
    let clocks = builder.add_string("clocks")?;
    let names = builder.add_string("clock-names")?;
    let clock_cells = builder.add_string("#clock-cells")?;

    let mut chosen = builder
        .start_node("")?
        .add_str(compatible, "mago,arm64")?
        .add_u32(addr, 2)?
        .add_u32(size, 2)?
        .add_u32(parent, 1)?
        .start_node("chosen")?
        .add_str(stdout, "/serial@9000000")?
        .add_prop_array(rng, &[&seed])?
        .add_str(
            bootargs,
            "earlycon=pl011,0x09000000 console=ttyAMA0,115200 panic=-1",
        )?;

    if let Some((first, limit)) = initrd {
        chosen = chosen.add_u64(start, first)?.add_u64(end, limit)?;
    }

    let tree = chosen
        .end_node()?
        .start_node("memory@40000000")?
        .add_str(device_type, "memory")?
        .add_u64_array(reg, &[BASE, SIZE as u64])?
        .end_node()?
        .start_node("cpus")?
        .add_u32(addr, 1)?
        .add_u32(size, 0)?
        .start_node("cpu@0")?
        .add_str(compatible, "arm,arm-v8")?
        .add_str(device_type, "cpu")?
        .add_u32(reg, 0)?
        .end_node()?
        .end_node()?
        .start_node("psci")?
        .add_str_array(compatible, &["arm,psci-1.0", "arm,psci-0.2"])?
        .add_str(method, "hvc")?
        .end_node()?
        .start_node("intc@8000000")?
        .add_str(compatible, "arm,gic-v3")?
        .add_u32(phandle, 1)?
        .add_null(controller)?
        .add_u32(cells, 3)?
        .add_u64_array(reg, &[GICD, GICD_SIZE, GICR, GICR_SIZE])?
        .end_node()?
        .start_node("timer")?
        .add_str(compatible, "arm,armv8-timer")?
        .add_u32(clock, HZ as u32)?
        .add_u32_array(interrupts, &[1, 13, 4, 1, 14, 4, 1, 11, 4, 1, 10, 4])?
        .end_node()?
        .start_node("clock")?
        .add_str(compatible, "fixed-clock")?
        .add_u32(phandle, 2)?
        .add_u32(clock_cells, 0)?
        .add_u32(clock, 24_000_000)?
        .end_node()?
        .start_node("serial@9000000")?
        .add_str_array(compatible, &["arm,pl011", "arm,primecell"])?
        .add_u64_array(reg, &[UART, 4096])?
        .add_u32_array(interrupts, &[0, UART_SPI, 4])?
        .add_u32_array(clocks, &[2, 2])?
        .add_str_array(names, &["uartclk", "apb_pclk"])?
        .end_node()?
        .end_node()?;
    Ok(tree.build(0)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_invalid_images() {
        assert!(header(&[]).is_err());

        let mut image = [0; 64];
        image[56..60].copy_from_slice(b"ARM\x64");
        image[16] = 64;
        assert_eq!(header(&image).unwrap(), (0, 64));

        image[24] = 6;
        assert!(header(&image).is_err());

        image[8..16].fill(255);
        image[24] = 0;
        assert!(header(&image).is_err());
    }
}
