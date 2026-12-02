//! virt 板平台级中断控制器的 S 态上下文。
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use polyhal::consts::VIRT_ADDR_START;
const PA: usize = 0x0c00_0000;
static CONTEXT: AtomicUsize = AtomicUsize::new(0);
static LAST: AtomicU32 = AtomicU32::new(0);
#[cfg(debug_assertions)]
pub(super) const UART: usize = 0x1000_0000 | VIRT_ADDR_START;
#[cfg(debug_assertions)]
pub(super) const UART_IRQ: u32 = 10;
fn reg(offset: usize) -> *mut u32 {
    ((PA | VIRT_ADDR_START) + offset) as *mut u32
}
fn read(offset: usize) -> u32 {
    // SAFETY: 调用点仅使用页表已映射、4 字节对齐的 PLIC 寄存器。
    unsafe { reg(offset).read_volatile() }
}
fn write(offset: usize, value: u32) {
    // SAFETY: 同 read，寄存器按控制器规定的宽度写入。
    unsafe { reg(offset).write_volatile(value) }
}
pub(super) fn valid(line: u32) -> bool {
    line > 0 && line <= LAST.load(Ordering::Relaxed)
}
pub(super) fn init(hart: usize) {
    let ctx = 2 * hart + 1;
    assert!(ctx < 512);
    let mut last = 95;
    if let Ok(fdt) = polyhal::mem::get_fdt() {
        if let Some(node) = fdt.all_nodes().find(|n| {
            n.compatibles()
                .any(|s| s == "riscv,plic0" || s == "sifive,plic-1.0.0")
        }) {
            if let Some(r) = node.reg().and_then(|mut regs| regs.next()) {
                assert_eq!(r.address as usize, PA);
            }
            if let Some(n) = node
                .find_property("riscv,ndev")
                .and_then(|p| p.u32_list().next())
            {
                last = n;
            }
        }
    }
    assert!((last as usize) < super::SLOTS);
    CONTEXT.store(ctx, Ordering::Relaxed);
    LAST.store(last, Ordering::Relaxed);
    for i in 0..=last / 32 {
        write(0x2000 + 0x80 * ctx + 4 * i as usize, 0);
    }
    write(0x20_0000 + 0x1000 * ctx, 0);
    // SAFETY: 仅设置 S 态外部中断源使能位，保留全局及定时器状态。
    unsafe {
        core::arch::asm!("csrs sie, {}",in(reg) 1usize<<9);
    }
}
pub(super) fn mask(line: u32, masked: bool) {
    let offset = 0x2000 + 0x80 * CONTEXT.load(Ordering::Relaxed) + 4 * (line as usize / 32);
    let bit = 1 << (line % 32);
    if !masked {
        write(4 * line as usize, 1);
    }
    let old = read(offset);
    write(offset, if masked { old & !bit } else { old | bit });
}
pub(super) fn dispatch() {
    let claim = 0x20_0004 + 0x1000 * CONTEXT.load(Ordering::Relaxed);
    for _ in 0..super::SLOTS {
        let line = read(claim);
        if line == 0 {
            break;
        }
        super::deliver(line);
        write(claim, line);
    }
}
