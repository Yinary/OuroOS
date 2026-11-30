//! virt 板外设控制器与扩展中断控制器，把电平中断路由到启动核 HWI0。
use core::arch::asm;
const PIC: usize = 0x8000_0000_1000_0000;
const ENABLE: usize = 0x1600;
const CORE_ISR: usize = 0x1800;
#[cfg(debug_assertions)]
pub(super) const UART: usize = 0x8000_0000_1fe0_01e0;
#[cfg(debug_assertions)]
pub(super) const UART_IRQ: u32 = 2;
fn read_io(addr: usize) -> u32 {
    let result: u32;
    // SAFETY: 本模块仅传入 IOCSR 中已实现并对齐的控制器寄存器。
    unsafe {
        asm!("iocsrrd.w {}, {}",out(reg) result,in(reg) addr);
    }
    result
}
fn write_io(addr: usize, value: u32) {
    // SAFETY: 仅写当前启动核的外设中断路由寄存器，调用者保证单核配置。
    unsafe {
        asm!("iocsrwr.w {}, {}",in(reg) value,in(reg) addr);
    }
}
fn pic_write(offset: usize, value: u32) {
    // SAFETY: DMW0 提供非缓存访问，所有调用使用 LS7A 已定义的对齐 32 位寄存器。
    unsafe {
        ((PIC + offset) as *mut u32).write_volatile(value);
    }
}
pub(super) fn init(hart: usize) {
    assert_eq!(hart, 0);
    pic_write(0x20, u32::MAX);
    pic_write(0x60, 0);
    pic_write(0x40, u32::MAX);
    // SAFETY: 读改写 MISC_FUNC 的扩展中断使能位，不改变其它设备配置。
    unsafe {
        let mut misc: u64;
        asm!("iocsrrd.d {}, {}",out(reg) misc,in(reg) 0x420usize);
        asm!("iocsrwr.d {}, {}",in(reg) (misc|(1<<48)),in(reg) 0x420usize);
    }
    write_io(0x14a0, 1);
    write_io(0x14c0, 0x0101_0101);
    for i in 0..8 {
        write_io(ENABLE + 4 * i, 0);
        write_io(0x1680 + 4 * i, 0);
        write_io(CORE_ISR + 4 * i, u32::MAX);
        write_io(0x1c00 + 4 * i, 0x0101_0101);
    }
    for line in 0..32 {
        // SAFETY: 每个外设引脚对应一个 8 位向量选择寄存器，均在控制器窗口内。
        unsafe {
            ((PIC + 0x200 + line) as *mut u8).write_volatile(line as u8);
        }
    }
    // SAFETY: CSR.ECFG 的 HWI0 掩码为 bit 2，csrxchg 仅改该位并保留定时器。
    unsafe {
        asm!("csrxchg {0}, {1}, 0x4",inout(reg) 4usize=>_,in(reg) 4usize);
    }
}
pub(super) fn valid(line: u32) -> bool {
    line < 32
}
pub(super) fn mask(line: u32, masked: bool) {
    let bit = 1 << line;
    // SAFETY: INT_MASK 为有效的 32 位 MMIO 寄存器；配置与分发皆在单启动核关中断时执行。
    let old = unsafe { ((PIC + 0x20) as *const u32).read_volatile() };
    if masked {
        pic_write(0x20, old | bit);
        write_io(ENABLE, read_io(ENABLE) & !bit);
    } else {
        write_io(ENABLE, read_io(ENABLE) | bit);
        pic_write(0x20, old & !bit);
    }
}
pub(super) fn dispatch() {
    let mut pending = read_io(CORE_ISR);
    if pending == 0 {
        super::SPURIOUS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    while pending != 0 {
        let line = pending.trailing_zeros();
        let bit = 1 << line;
        super::deliver(line);
        // 电平源由回调撤销；写一确认本核待处理中断。
        write_io(CORE_ISR, bit);
        pending &= !bit;
    }
}
