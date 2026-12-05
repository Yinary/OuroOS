//! 架构相关的任务切换与等待原语；内核态不使用浮点指令，用户浮点由惰性 FPU 按需切换。
//! 参考来源：PolyHAL https://github.com/Byte-OS/polyhal polyhal/src/components/kcontext/riscv64.rs、loongarch64.rs
//! 原协议：MIT
//! 修改说明：单核内核上下文切换直接委托 PolyHAL，免除每次切换的 64 次浮点寄存器搬运。

pub mod irq;

use polyhal::kcontext::KContext;

/// 关中断状态下切换内核续体（仅保存/恢复 callee-saved 整数寄存器；用户浮点由惰性 FPU 管理）。
///
/// # Safety
/// `from` 与 `to` 必须指向调度器管理的稳定 KContext。
pub unsafe fn context_switch(from: *mut KContext, to: *const KContext) {
    assert!(
        !polyhal::irq::IRQ::int_enabled(),
        "context_switch requires IRQ off"
    );
    // SAFETY: 调用方保证两个 KContext 有效；内核代码不生成浮点指令，用户态 FP 归属由
    // polyhal-trap::trap 惰性追踪，故上下文切换仅需保存/恢复整数续体。
    unsafe { polyhal::kcontext::context_switch(from, to) }
}

/// 读取当前任务上下文切换器保存的线程指针。
pub fn read_current_tp() -> usize {
    #[cfg(target_arch = "riscv64")]
    {
        let tp: usize;
        // SAFETY: 只读取本核整数寄存器，不访问内存。
        unsafe { core::arch::asm!("mv {0}, tp", out(reg) tp, options(nomem, nostack)) };
        tp
    }
    #[cfg(target_arch = "loongarch64")]
    {
        let tp: usize;
        // SAFETY: 只读取本核整数寄存器，不访问内存。
        unsafe { core::arch::asm!("move {0}, $tp", out(reg) tp, options(nomem, nostack)) };
        tp
    }
}

/// 在空闲循环等待可处理中断。
pub fn wait_for_interrupt() {
    assert!(!polyhal::irq::IRQ::int_enabled(), "idle requires IRQ off");
    polyhal::instruction::hlt();
    polyhal::irq::IRQ::int_disable();
}

/// 调试构建启动期自检：连续两次验证 `wait_for_interrupt` 确实挂起等待并由
/// 硬件时钟中断唤醒（避免退化为忙等自旋或单次定时器未续设导致挂死）。
#[cfg(debug_assertions)]
pub fn self_test_idle(timer_events: fn() -> u64) {
    let was_enabled = polyhal::irq::IRQ::int_enabled();
    polyhal::irq::IRQ::int_disable();
    for round in 0..2 {
        let before = timer_events();
        wait_for_interrupt();
        assert!(
            !polyhal::irq::IRQ::int_enabled(),
            "wait_for_interrupt returned with IRQ enabled"
        );
        let after = timer_events();
        assert!(
            after > before,
            "wait_for_interrupt returned without servicing a timer interrupt (round {})",
            round
        );
    }
    if was_enabled {
        polyhal::irq::IRQ::int_enable();
    }
    log::info!("hal: idle interrupt wake self-test passed (2/2 ticks)");
}

/// 经内核别名写入用户代码后同步指令缓存。PolyHAL 未提供对应封装。
pub fn fence_icache() {
    // SAFETY: 当前运行在内核特权态；指令不访问 Rust 内存，无寄存器破坏。
    unsafe {
        #[cfg(target_arch = "riscv64")]
        core::arch::asm!("fence.i");
        #[cfg(target_arch = "loongarch64")]
        core::arch::asm!("ibar 0");
    }
}

/// 请求虚拟机关机。GED 请求异步处理，CPU 可在设备完成关机前被唤醒。
#[cfg(target_arch = "loongarch64")]
pub fn shutdown() -> ! {
    // GED 寄存器和关机值来自本项目固定版本 PolyHAL 0.4.0（MIT）的
    // components/instruction/loongarch64.rs。DMW0 为非缓存设备窗口。
    let ged_sleep_control = (0x8000_0000_0000_0000usize | 0x100e_001c) as *mut u8;
    // SAFETY: 仅在内核关机阶段访问 QEMU virt 的 ACPI GED 寄存器。
    unsafe {
        ged_sleep_control.write_volatile(0x34);
        core::arch::asm!("dbar 0");
        loop {
            core::arch::asm!("idle 0");
        }
    }
}

#[cfg(target_arch = "riscv64")]
pub use polyhal::instruction::shutdown;
