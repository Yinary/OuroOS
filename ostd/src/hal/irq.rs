//! 单启动核的外设中断分发。硬件回调只确认设备及更新原子状态。
use core::{
    ptr,
    sync::atomic::{AtomicPtr, AtomicU64, Ordering},
};
use polyhal::irq::IRQ;

#[cfg(target_arch = "loongarch64")]
#[path = "irq/loongarch64.rs"]
mod controller;
#[cfg(target_arch = "riscv64")]
#[path = "irq/riscv64.rs"]
mod controller;

type Handler = fn(u32);
const SLOTS: usize = 128;
static HANDLERS: [AtomicPtr<()>; SLOTS] = [const { AtomicPtr::new(ptr::null_mut()) }; SLOTS];
static COUNTS: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
static TOTAL: AtomicU64 = AtomicU64::new(0);
static SPURIOUS: AtomicU64 = AtomicU64::new(0);

/// 中断线无效、已被占用或尚未注册。
#[derive(Debug, PartialEq, Eq)]
pub enum IrqError {
    Invalid,
    Busy,
    Vacant,
}

/// 在设备枚举前初始化中断控制器。
pub fn init(hart: usize) {
    controller::init(hart);
}

fn slot(irq: u32) -> Result<&'static AtomicPtr<()>, IrqError> {
    HANDLERS
        .get(irq as usize)
        .filter(|_| controller::valid(irq))
        .ok_or(IrqError::Invalid)
}

fn configure<T>(f: impl FnOnce() -> T) -> T {
    let enabled = IRQ::int_enabled();
    IRQ::int_disable();
    let result = f();
    if enabled {
        IRQ::int_enable();
    }
    result
}

/// 安装处理函数并开启该线。单核关中断使槽与控制器的更新不可分割。
pub fn register(irq: u32, handler: Handler) -> Result<(), IrqError> {
    let entry = slot(irq)?;
    configure(|| {
        if !entry.load(Ordering::Acquire).is_null() {
            return Err(IrqError::Busy);
        }
        entry.store(handler as *mut (), Ordering::Release);
        controller::mask(irq, false);
        Ok(())
    })
}

/// 屏蔽中断并移除处理函数。
pub fn unregister(irq: u32) -> Result<(), IrqError> {
    let entry = slot(irq)?;
    configure(|| {
        if entry.load(Ordering::Acquire).is_null() {
            return Err(IrqError::Vacant);
        }
        controller::mask(irq, true);
        entry.store(ptr::null_mut(), Ordering::Release);
        Ok(())
    })
}

/// 启用已有处理函数的中断线。
pub fn enable(irq: u32) -> Result<(), IrqError> {
    change_mask(irq, false)
}
/// 屏蔽中断线并保留处理函数。
pub fn disable(irq: u32) -> Result<(), IrqError> {
    change_mask(irq, true)
}
fn change_mask(irq: u32, masked: bool) -> Result<(), IrqError> {
    let entry = slot(irq)?;
    configure(|| {
        if entry.load(Ordering::Acquire).is_null() {
            return Err(IrqError::Vacant);
        }
        controller::mask(irq, masked);
        Ok(())
    })
}

/// 返回中断线的处理次数。
pub fn stats(irq: u32) -> u64 {
    COUNTS
        .get(irq as usize)
        .map_or(0, |c| c.load(Ordering::Relaxed))
}
/// 返回已经分发给外设处理函数的中断总数。
pub fn total_external_irqs() -> u64 {
    TOTAL.load(Ordering::Relaxed)
}

/// 从平台控制器取出中断，执行设备回调后完成确认。
pub fn dispatch_external() {
    controller::dispatch();
}
fn deliver(irq: u32) {
    if let Ok(entry) = slot(irq) {
        let handler = entry.load(Ordering::Acquire);
        if !handler.is_null() {
            // SAFETY: 唯一的非空写入来自 register 的静态 fn(u32)，两种目标的函数指针均为机器字长。
            let callback: Handler = unsafe { core::mem::transmute(handler) };
            callback(irq);
            COUNTS[irq as usize].fetch_add(1, Ordering::Relaxed);
            TOTAL.fetch_add(1, Ordering::Relaxed);
            return;
        }
        controller::mask(irq, true);
    }
    SPURIOUS.fetch_add(1, Ordering::Relaxed);
}

#[cfg(debug_assertions)]
/// 用串口发送空中断验证设备、控制器、陷阱入口和设备确认。
pub fn self_test(timer_events: fn() -> u64) {
    const UART: usize = controller::UART;
    const LINE: u32 = controller::UART_IRQ;
    let ier = (UART + 1) as *mut u8;
    // SAFETY: virt 板串口已映射，启动期独占 UART，DLAB 为零。IER 是 8 位寄存器。
    let saved = unsafe { ier.read_volatile() };
    fn ack(_: u32) {
        // SAFETY: 自检全程独占串口，清发送空中断使能会撤销设备请求。
        unsafe {
            ((UART + 1) as *mut u8).write_volatile(0);
        }
    }
    assert_eq!(register(SLOTS as u32, ack), Err(IrqError::Invalid));
    register(LINE, ack).unwrap();
    assert_eq!(register(LINE, ack), Err(IrqError::Busy));
    disable(LINE).unwrap();
    enable(LINE).unwrap();
    let before = stats(LINE);
    let start = timer_events();
    // SAFETY: 如上，启用发送空中断，处理函数负责确认。
    unsafe {
        ier.write_volatile(2);
    }
    while stats(LINE) == before && timer_events().wrapping_sub(start) < 10 {
        core::hint::spin_loop();
    }
    unregister(LINE).unwrap();
    // SAFETY: 测试已屏蔽中断线，此时恢复原串口配置。
    unsafe {
        ier.write_volatile(saved);
    }
    assert_eq!(stats(LINE), before + 1, "UART IRQ not delivered once");
    assert_eq!(enable(LINE), Err(IrqError::Vacant));
    log::info!(
        "irq: UART hardware dispatch passed, line={LINE} total={}",
        total_external_irqs()
    );
}
