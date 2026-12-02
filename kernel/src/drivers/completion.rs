//! 块队列完成中断。回调只确认设备的中断状态；请求持有者在进程上下文收割完成项。
use super::{Disk, Error};
use core::{
    sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};
use polyhal::irq::IRQ;

struct Source {
    line: AtomicU32,
    ack: AtomicUsize,
    events: AtomicU64,
}
static SOURCES: [Source; 32] = [const {
    Source {
        line: AtomicU32::new(u32::MAX),
        ack: AtomicUsize::new(0),
        events: AtomicU64::new(0),
    }
}; 32];

pub(super) fn install(id: usize, line: u32, addr: usize) -> Result<(), Error> {
    let slot = SOURCES.get(id).ok_or(Error::Range)?;
    let shared = SOURCES[..id]
        .iter()
        .any(|s| s.line.load(Ordering::Acquire) == line);
    slot.ack.store(addr, Ordering::Relaxed);
    slot.line.store(line, Ordering::Release);
    if !shared && crate::hal::irq::register(line, handle).is_err() {
        slot.line.store(u32::MAX, Ordering::Release);
        return Err(Error::Io);
    }
    Ok(())
}
fn handle(line: u32) {
    for slot in &SOURCES {
        if slot.line.load(Ordering::Acquire) != line {
            continue;
        }
        let addr = slot.ack.load(Ordering::Relaxed);
        #[cfg(target_arch = "riscv64")]
        // SAFETY: install 登记已映射的 MMIO InterruptStatus；下一寄存器为 InterruptACK。
        let status = unsafe {
            let p = addr as *mut u32;
            let v = p.read_volatile();
            if v != 0 {
                p.add(1).write_volatile(v);
            }
            v
        };
        #[cfg(target_arch = "loongarch64")]
        // SAFETY: install 登记由 PCI 能力确定的 ISR 字节；读取即确认该设备的中断。
        let status = unsafe { (addr as *const u8).read_volatile() };
        if status & 1 != 0 {
            slot.events.fetch_add(1, Ordering::Release);
        }
    }
}
/// 返回设备已确认的队列完成中断数。
pub fn irq_count(id: usize) -> u64 {
    SOURCES
        .get(id)
        .map_or(0, |s| s.events.load(Ordering::Acquire))
}
/// 返回全部设备已确认的队列完成中断数。
pub fn total_irq_count() -> u64 {
    (0..SOURCES.len()).map(super::irq_count).sum()
}

pub(super) fn wait(disk: &mut Disk, token: u16) -> Result<(), Error> {
    let enabled = IRQ::int_enabled();
    IRQ::int_disable();
    let deadline = polyhal::timer::current_time() + Duration::from_secs(5);
    let result = loop {
        if let Some(used) = disk.peek_used() {
            break if used == token {
                Ok(())
            } else {
                Err(Error::Io)
            };
        }
        if polyhal::timer::current_time() >= deadline {
            break Err(Error::Io);
        }
        crate::hal::wait_for_interrupt();
    };
    if enabled {
        IRQ::int_enable();
    }
    result
}

#[cfg(target_arch = "loongarch64")]
pub(super) fn pci_source(
    root: &mut virtio_drivers::transport::pci::bus::PciRoot,
    bdf: virtio_drivers::transport::pci::bus::DeviceFunction,
) -> Result<(u32, usize), Error> {
    let config = super::mmio_address(
        0x2000_0000 + (usize::from(bdf.device) << 15) + (usize::from(bdf.function) << 12),
    );
    let read = |off: usize| {
        // SAFETY: bdf 是总线 0 已枚举的设备功能，仅访问对齐的标准配置空间字段。
        unsafe { ((config + off) as *const u32).read_volatile() }
    };
    let pin = (read(0x3c) >> 8) & 0xff;
    if !(1..=4).contains(&pin) {
        return Err(Error::Io);
    }
    let line = 16 + (u32::from(bdf.device) + pin - 1) % 4;
    let cap = root
        .capabilities(bdf)
        .find(|c| {
            c.id == 9
                && (c.private_header >> 8) == 3
                && (c.private_header as u8) >= 16
                && c.offset <= 0xf0
        })
        .ok_or(Error::Io)?;
    let offset = usize::from(cap.offset);
    let index = (read(offset + 4) & 255) as u8;
    if index >= 6 || read(offset + 12) == 0 {
        return Err(Error::Range);
    }
    let (base, size) = root
        .bar_info(bdf, index)
        .map_err(|_| Error::Io)?
        .memory_address_size()
        .ok_or(Error::Io)?;
    let relative = read(offset + 8);
    if base == 0 || relative >= size {
        return Err(Error::Range);
    }
    Ok((line, super::mmio_address(base as usize + relative as usize)))
}
#[cfg(target_arch = "riscv64")]
pub(super) fn mmio_line(pa: usize) -> u32 {
    if let Ok(tree) = polyhal::mem::get_fdt() {
        for node in tree
            .all_nodes()
            .filter(|n| n.compatibles().any(|c| c == "virtio,mmio"))
        {
            if node
                .reg()
                .and_then(|mut r| r.next())
                .is_some_and(|r| r.address as usize == pa)
            {
                if let Some(line) = node
                    .find_property("interrupts")
                    .and_then(|p| p.u32_list().next())
                {
                    return line;
                }
            }
        }
    }
    ((pa - 0x1000_0000) / 0x1000) as u32
}
