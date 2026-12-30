//! Independent offscreen smoke test. Never import guest memory or open a window.
use anyhow::{Context, Result, ensure};
use ash::{Entry, vk};

pub fn probe() -> Result<(i32, u32)> {
    // SAFETY: all Vulkan handles stay local to the probe. Destroy children before
    // their parents, and keep the loader alive until the instance is gone.
    unsafe {
        let loader = Entry::load().context("load Vulkan")?;
        let instance = loader.create_instance(&vk::InstanceCreateInfo::default(), None)?;
        let result = (|| {
            let mut last = anyhow::anyhow!("no graphics queue");
            for gpu in instance.enumerate_physical_devices()? {
                let properties = instance.get_physical_device_properties(gpu);
                let Some(queue) = instance
                    .get_physical_device_queue_family_properties(gpu)
                    .iter()
                    .position(|q| q.queue_flags.contains(vk::QueueFlags::GRAPHICS))
                else {
                    continue;
                };
                let priorities = [1.0];
                let queues = [vk::DeviceQueueCreateInfo::default()
                    .queue_family_index(queue as u32)
                    .queue_priorities(&priorities)];
                let dev = match instance.create_device(
                    gpu,
                    &vk::DeviceCreateInfo::default().queue_create_infos(&queues),
                    None,
                ) {
                    Ok(dev) => dev,
                    Err(e) => {
                        last = e.into();
                        continue;
                    }
                };
                let result = clear(
                    &dev,
                    queue as u32,
                    instance.get_physical_device_memory_properties(gpu),
                );
                dev.destroy_device(None);
                match result {
                    Ok(()) => return Ok((properties.device_type.as_raw(), properties.api_version)),
                    Err(err) => last = err,
                }
            }
            Err(last)
        })();
        instance.destroy_instance(None);
        result
    }
}

fn clear(dev: &ash::Device, family: u32, memory: vk::PhysicalDeviceMemoryProperties) -> Result<()> {
    let allocate =
        |req: vk::MemoryRequirements, flags: vk::MemoryPropertyFlags| -> Result<vk::DeviceMemory> {
            let index = (0..memory.memory_type_count)
                .find(|&i| {
                    req.memory_type_bits & (1 << i) != 0
                        && memory.memory_types[i as usize]
                            .property_flags
                            .contains(flags)
                })
                .context("Vulkan memory type")?;
            Ok(unsafe {
                dev.allocate_memory(
                    &vk::MemoryAllocateInfo::default()
                        .allocation_size(req.size)
                        .memory_type_index(index),
                    None,
                )?
            })
        };
    let (mut image, mut buffer, mut image_mem, mut host_mem, mut pool) = Default::default();
    // SAFETY: one queue, one submission, no sharing. The image is transitioned
    // before each operation and the host reads only after queue completion.
    unsafe {
        let result = (|| -> Result<()> {
            let size = vk::Extent3D {
                width: 2,
                height: 2,
                depth: 1,
            };
            image = dev.create_image(
                &vk::ImageCreateInfo::default()
                    .image_type(vk::ImageType::TYPE_2D)
                    .format(vk::Format::R8G8B8A8_UNORM)
                    .extent(size)
                    .mip_levels(1)
                    .array_layers(1)
                    .samples(vk::SampleCountFlags::TYPE_1)
                    .usage(vk::ImageUsageFlags::TRANSFER_SRC | vk::ImageUsageFlags::TRANSFER_DST),
                None,
            )?;
            image_mem = allocate(
                dev.get_image_memory_requirements(image),
                vk::MemoryPropertyFlags::empty(),
            )?;
            dev.bind_image_memory(image, image_mem, 0)?;
            buffer = dev.create_buffer(
                &vk::BufferCreateInfo::default()
                    .size(16)
                    .usage(vk::BufferUsageFlags::TRANSFER_DST),
                None,
            )?;
            host_mem = allocate(
                dev.get_buffer_memory_requirements(buffer),
                vk::MemoryPropertyFlags::HOST_VISIBLE | vk::MemoryPropertyFlags::HOST_COHERENT,
            )?;
            dev.bind_buffer_memory(buffer, host_mem, 0)?;
            pool = dev.create_command_pool(
                &vk::CommandPoolCreateInfo::default().queue_family_index(family),
                None,
            )?;
            let commands = dev.allocate_command_buffers(
                &vk::CommandBufferAllocateInfo::default()
                    .command_pool(pool)
                    .command_buffer_count(1),
            )?;
            let cmd = commands[0];
            dev.begin_command_buffer(cmd, &vk::CommandBufferBeginInfo::default())?;
            let range = vk::ImageSubresourceRange::default()
                .aspect_mask(vk::ImageAspectFlags::COLOR)
                .level_count(1)
                .layer_count(1);
            let dst = vk::ImageLayout::TRANSFER_DST_OPTIMAL;
            let src = vk::ImageLayout::TRANSFER_SRC_OPTIMAL;
            let barrier = vk::ImageMemoryBarrier::default()
                .image(image)
                .subresource_range(range)
                .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
                .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED);
            let transfer = vk::PipelineStageFlags::TRANSFER;
            dev.cmd_pipeline_barrier(
                cmd,
                vk::PipelineStageFlags::TOP_OF_PIPE,
                transfer,
                Default::default(),
                &[],
                &[],
                &[barrier
                    .new_layout(dst)
                    .dst_access_mask(vk::AccessFlags::TRANSFER_WRITE)],
            );
            dev.cmd_clear_color_image(
                cmd,
                image,
                dst,
                &vk::ClearColorValue {
                    float32: [1.0, 0.0, 1.0, 1.0],
                },
                &[range],
            );
            dev.cmd_pipeline_barrier(
                cmd,
                transfer,
                transfer,
                Default::default(),
                &[],
                &[],
                &[barrier
                    .old_layout(dst)
                    .new_layout(src)
                    .src_access_mask(vk::AccessFlags::TRANSFER_WRITE)
                    .dst_access_mask(vk::AccessFlags::TRANSFER_READ)],
            );
            let layers = vk::ImageSubresourceLayers::default()
                .aspect_mask(vk::ImageAspectFlags::COLOR)
                .layer_count(1);
            dev.cmd_copy_image_to_buffer(
                cmd,
                image,
                src,
                buffer,
                &[vk::BufferImageCopy::default()
                    .image_extent(size)
                    .image_subresource(layers)],
            );
            dev.cmd_pipeline_barrier(
                cmd,
                transfer,
                vk::PipelineStageFlags::HOST,
                Default::default(),
                &[vk::MemoryBarrier::default()
                    .src_access_mask(vk::AccessFlags::TRANSFER_WRITE)
                    .dst_access_mask(vk::AccessFlags::HOST_READ)],
                &[],
                &[],
            );
            dev.end_command_buffer(cmd)?;
            let queue = dev.get_device_queue(family, 0);
            dev.queue_submit(
                queue,
                &[vk::SubmitInfo::default().command_buffers(&commands)],
                vk::Fence::null(),
            )?;
            dev.queue_wait_idle(queue)?;
            let ptr = dev.map_memory(host_mem, 0, 16, Default::default())?;
            let good = std::slice::from_raw_parts(ptr.cast::<u8>(), 16)
                .chunks_exact(4)
                .all(|p| p == [255, 0, 255, 255]);
            dev.unmap_memory(host_mem);
            ensure!(good, "Vulkan pixel mismatch");
            Ok(())
        })();
        dev.destroy_command_pool(pool, None);
        dev.destroy_image(image, None);
        dev.destroy_buffer(buffer, None);
        dev.free_memory(image_mem, None);
        dev.free_memory(host_mem, None);
        result
    }
}

#[test]
#[ignore = "requires a Vulkan ICD"]
fn offscreen_readback() {
    probe().unwrap();
}
