use crate::{arch::consts::VIRT_ADDR_START, va};

#[inline]
pub fn ebreak() {
    unsafe {
        core::arch::asm!("break 2");
    }
}

/// LoongArch64 idle wait until an unmasked interrupt arrives, then re-enable IRQ.
/// OuroOS patch: 补齐与 riscv64 对称的 `hlt()` 封装，使用架构标准 `idle 0`
/// 消除空闲自旋等待（docs/ostd-contracts.md §3.8）。
#[inline]
pub fn hlt() {
    unsafe {
        loongArch64::register::crmd::set_ie(false);
        core::arch::asm!("idle 0", options(nomem, nostack));
        loongArch64::register::crmd::set_ie(true);
    }
}

#[inline]
pub fn shutdown() -> ! {
    let ged_addr = va!(0x100E001C | VIRT_ADDR_START);
    log::info!("Shutting down...");
    unsafe { ged_addr.get_mut_ptr::<u8>().write_volatile(0x34) };
    unsafe { loongArch64::asm::idle() };
    log::warn!("It should shutdown!");
    unreachable!()
}
