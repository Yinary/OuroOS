//! VirtIO 块设备与物理 DMA 适配；两个平台的总线枚举集中在此。
//! 使用 virtio-drivers 0.7.5（MIT），来源见 docs/third-party.md。
mod completion;
mod dma;
use alloc::boxed::Box;
pub use completion::{irq_count, total_irq_count};
use virtio_drivers::device::blk::{BlkReq, BlkResp};
pub mod rtc;
use crate::sync::DebugMutex;
use alloc::vec::Vec;
#[cfg(target_arch = "riscv64")]
use core::ptr::NonNull;
pub use dma::dma_pages;
use dma::{Dma, DmaPages};
#[cfg(target_arch = "riscv64")]
use polyhal::consts::VIRT_ADDR_START;
use virtio_drivers::device::blk::VirtIOBlk;

// 平台总线不同，仅驱动边界选择传输类型。
#[cfg(target_arch = "riscv64")]
type Bus = virtio_drivers::transport::mmio::MmioTransport;
#[cfg(target_arch = "loongarch64")]
type Bus = virtio_drivers::transport::pci::PciTransport;
type Disk = VirtIOBlk<Dma, Bus>;
static DISKS: DebugMutex<Vec<BlockDevice>> = DebugMutex::new("DISKS", Vec::new());

/// 块层错误：设备不存在、范围非法、内存不足或设备 I/O 失败。
#[derive(Debug, Clone, Copy)]
pub enum Error {
    NoDevice,
    Range,
    NoMemory,
    Io,
}

struct BlockDevice {
    disk: Disk,
    bounce: DmaPages,
    header: Box<(BlkReq, BlkResp)>,
    offline: bool,
}

/// 平台 MMIO 寄存器的 32 位易变访问指针。调用前提：pa 位于已映射的
/// 设备窗口（RV：kernel_pt 的 0x1000_0000 起 2 MiB 大页；LA：DMW0
/// uncached 窗口），且该寄存器宽度确为 32 位。
pub(crate) fn mmio_volatile(pa: usize) -> *mut u32 {
    mmio_address(pa) as *mut u32
}

fn mmio_address(pa: usize) -> usize {
    #[cfg(target_arch = "riscv64")]
    {
        pa | VIRT_ADDR_START
    }
    // LoongArch DMW0 是非缓存设备窗口，DMW1 用于普通 RAM。
    #[cfg(target_arch = "loongarch64")]
    {
        pa | 0x8000_0000_0000_0000
    }
}

fn attach(bus: Bus, line: u32, ack: usize) -> Result<(), Error> {
    let mut disk = VirtIOBlk::<Dma, _>::new(bus).map_err(|e| match e {
        virtio_drivers::Error::DmaError => Error::NoMemory,
        _ => Error::Io,
    })?;
    log::info!("virtio block: {} sectors", disk.capacity());
    let bounce = DmaPages::try_alloc(16).or_else(|_| DmaPages::try_alloc(1))?;
    let header =
        Box::try_new((BlkReq::default(), BlkResp::default())).map_err(|_| Error::NoMemory)?;
    let mut disks = DISKS.lock();
    disks.try_reserve(1).map_err(|_| Error::NoMemory)?;
    completion::install(disks.len(), line, ack)?;
    disk.enable_interrupts();
    disks.push(BlockDevice {
        disk,
        bounce,
        header,
        offline: false,
    });
    Ok(())
}

/// 在启动主核枚举块设备，无设备时保留内嵌程序运行能力。
pub fn init() -> Result<(), Error> {
    #[cfg(target_arch = "riscv64")]
    {
        use virtio_drivers::transport::{mmio::VirtIOHeader, DeviceType, Transport};
        for pa in (0x1000_1000..=0x1000_8000).step_by(0x1000) {
            let ptr = mmio_address(pa) as *mut VirtIOHeader;
            // SAFETY: QEMU virt 的八个固定 MMIO 插槽已由 kernel_pt 映射。
            let bus = unsafe { Bus::new(NonNull::new_unchecked(ptr)) };
            if let Ok(bus) = bus {
                if bus.device_type() == DeviceType::Block {
                    attach(bus, completion::mmio_line(pa), mmio_address(pa + 0x60))?;
                }
            }
        }
    }
    #[cfg(target_arch = "loongarch64")]
    {
        use virtio_drivers::transport::{
            pci::{
                bus::{Cam, Command, PciRoot},
                virtio_device_type,
            },
            DeviceType,
        };
        // SAFETY: QEMU virt ECAM 通过 DMW0 可访问；仅枚举 bus 0，地址在 128 MiB 窗口内。
        let mut root = unsafe { PciRoot::new(mmio_address(0x2000_0000) as *mut u8, Cam::Ecam) };
        let mut next = 0x4000_0000u64;
        for (bdf, info) in root.enumerate_bus(0) {
            if virtio_device_type(&info) != Some(DeviceType::Block) {
                continue;
            }
            root.set_command(bdf, Command::empty());
            let mut index = 0;
            while index < 6 {
                let bar = root.bar_info(bdf, index).map_err(|_| Error::Io)?;
                if let Some((_, size)) = bar.memory_address_size() {
                    if size != 0 {
                        let size = u64::from(size);
                        next = next.checked_add(size - 1).ok_or(Error::Range)? & !(size - 1);
                        let end = next.checked_add(size).ok_or(Error::Range)?;
                        if end > 0x8000_0000 {
                            return Err(Error::Range);
                        }
                        if bar.takes_two_entries() {
                            root.set_bar_64(bdf, index, next);
                        } else {
                            root.set_bar_32(bdf, index, next as u32);
                        }
                        next = end;
                    }
                }
                index += if bar.takes_two_entries() { 2 } else { 1 };
            }
            let (line, ack) = completion::pci_source(&mut root, bdf)?;
            root.set_command(bdf, Command::MEMORY_SPACE | Command::BUS_MASTER);
            attach(
                Bus::new::<Dma>(&mut root, bdf).map_err(|_| Error::Io)?,
                line,
                ack,
            )?;
        }
    }
    log::info!("virtio: {} resident DMA pages", dma_pages());
    Ok(())
}

/// 调试构建启动期自检：验证 DMA 托管所有权、OOM 回滚、跨页中转缓冲与块设备中断交付。
#[cfg(debug_assertions)]
pub fn self_test(timer_events: fn() -> u64) {
    dma::self_test(timer_events);
}

/// 返回设备扇区数；扇区固定为 512 字节。
pub fn capacity(id: usize) -> Result<u64, Error> {
    DISKS
        .lock()
        .get(id)
        .map(|d| d.disk.capacity())
        .ok_or(Error::NoDevice)
}

enum Transfer<'a> {
    Read(&'a mut [u8]),
    Write(&'a [u8]),
}
impl Transfer<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Read(b) => b.len(),
            Self::Write(b) => b.len(),
        }
    }
}

impl BlockDevice {
    fn transfer(&mut self, sector: usize, mut data: Transfer<'_>) -> Result<(), Error> {
        if self.offline {
            return Err(Error::Io);
        }
        let len = data.len();
        bounds(&self.disk, sector, len)?;
        let bounce = self.bounce.bytes();
        for offset in (0..len).step_by(bounce.len()) {
            let n = bounce.len().min(len - offset);
            let block = sector + offset / 512;
            let buf = &mut bounce[..n];
            let (req, resp) = &mut *self.header;
            if let Transfer::Write(src) = &data {
                buf.copy_from_slice(&src[offset..offset + n]);
            }
            // SAFETY: 请求头、状态和数据均由设备长期独占。超时隔离整盘，直到关机都不释放或重用它们。
            let token = unsafe {
                match data {
                    Transfer::Read(_) => self.disk.read_blocks_nb(block, req, buf, resp),
                    Transfer::Write(_) => self.disk.write_blocks_nb(block, req, buf, resp),
                }
            }
            .map_err(|_| Error::Io)?;
            if completion::wait(&mut self.disk, token).is_err() {
                self.offline = true;
                return Err(Error::Io);
            }
            // SAFETY: used ring 已返回此 token；提交与回收使用同一组地址，回收后设备已结束 DMA。
            unsafe {
                match data {
                    Transfer::Read(_) => self.disk.complete_read_blocks(token, req, buf, resp),
                    Transfer::Write(_) => self.disk.complete_write_blocks(token, req, buf, resp),
                }
            }
            .map_err(|_| Error::Io)?;
            if let Transfer::Read(dst) = &mut data {
                dst[offset..offset + n].copy_from_slice(buf);
            }
        }
        Ok(())
    }
}
/// 同步读取连续扇区，通过设备中断等待请求完成。
pub fn read(id: usize, sector: usize, data: &mut [u8]) -> Result<(), Error> {
    DISKS
        .lock()
        .get_mut(id)
        .ok_or(Error::NoDevice)?
        .transfer(sector, Transfer::Read(data))
}
/// 同步写入连续扇区，通过设备中断等待请求完成。
pub fn write(id: usize, sector: usize, data: &[u8]) -> Result<(), Error> {
    DISKS
        .lock()
        .get_mut(id)
        .ok_or(Error::NoDevice)?
        .transfer(sector, Transfer::Write(data))
}
/// 上游仅提供同步 FLUSH，返回时脏数据已提交给后端。
pub fn flush(id: usize) -> Result<(), Error> {
    let mut disks = DISKS.lock();
    let dev = disks.get_mut(id).ok_or(Error::NoDevice)?;
    if dev.offline {
        return Err(Error::Io);
    }
    dev.disk.flush().map_err(|_| Error::Io)
}
fn bounds(disk: &Disk, sector: usize, len: usize) -> Result<(), Error> {
    if len % 512 != 0 || sector.checked_add(len / 512).ok_or(Error::Range)? as u64 > disk.capacity()
    {
        return Err(Error::Range);
    }
    Ok(())
}
/// 按字节读设备，完整且对齐的扇区范围一次提交。
pub fn read_bytes(id: usize, offset: usize, out: &mut [u8]) -> Result<(), Error> {
    let end = offset.checked_add(out.len()).ok_or(Error::Range)?;
    if end as u64 > capacity(id)?.checked_mul(512).ok_or(Error::Range)? {
        return Err(Error::Range);
    }
    if offset % 512 == 0 && out.len() % 512 == 0 {
        return read(id, offset / 512, out);
    }
    let mut done = 0;
    while done < out.len() {
        let pos = offset + done;
        let mut sector = [0; 512];
        read(id, pos / 512, &mut sector)?;
        let begin = pos % 512;
        let count = (512 - begin).min(out.len() - done);
        out[done..done + count].copy_from_slice(&sector[begin..begin + count]);
        done += count;
    }
    Ok(())
}

/// 按字节写设备，完整且对齐的扇区范围一次提交。
/// 不完整扇区先读后改，调用方须串行化重叠写入。
pub fn write_bytes(id: usize, offset: usize, data: &[u8]) -> Result<(), Error> {
    let end = offset.checked_add(data.len()).ok_or(Error::Range)?;
    if end as u64 > capacity(id)?.checked_mul(512).ok_or(Error::Range)? {
        return Err(Error::Range);
    }
    if offset % 512 == 0 && data.len() % 512 == 0 {
        return write(id, offset / 512, data);
    }
    let mut done = 0;
    while done < data.len() {
        let pos = offset + done;
        let begin = pos % 512;
        let count = (512 - begin).min(data.len() - done);
        let mut sector = [0; 512];
        if count != 512 {
            read(id, pos / 512, &mut sector)?;
        }
        sector[begin..begin + count].copy_from_slice(&data[done..done + count]);
        write(id, pos / 512, &sector)?;
        done += count;
    }
    Ok(())
}
/// 已枚举的块设备数量。
pub fn disk_count() -> usize {
    DISKS.lock().len()
}

/// MBR 主分区的字节范围；编号为 1..=4，整盘用 0。
pub fn partition(id: usize, number: usize) -> Result<(usize, usize), Error> {
    let total = usize::try_from(capacity(id)?)
        .map_err(|_| Error::Range)?
        .checked_mul(512)
        .ok_or(Error::Range)?;
    if number == 0 {
        return Ok((0, total));
    }
    if !(1..=4).contains(&number) {
        return Err(Error::Range);
    }
    let mut mbr = [0; 512];
    read(id, 0, &mut mbr)?;
    if mbr[510..] != [0x55, 0xaa] {
        return Err(Error::Range);
    }
    let i = 446 + (number - 1) * 16;
    let start =
        u32::from_le_bytes([mbr[i + 8], mbr[i + 9], mbr[i + 10], mbr[i + 11]]) as usize * 512;
    let len =
        u32::from_le_bytes([mbr[i + 12], mbr[i + 13], mbr[i + 14], mbr[i + 15]]) as usize * 512;
    if len == 0 || start.checked_add(len).ok_or(Error::Range)? > total {
        return Err(Error::Range);
    }
    Ok((start, len))
}
