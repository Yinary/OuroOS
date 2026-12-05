//! OSTD 底层内存机制：物理区域账本、帧所有权、页表硬件抽象、内核直映硬化与保护内核栈。
//! 完整契约见 docs/ostd-contracts.md §1。

pub mod arch;
pub mod frame;
pub mod kernel_pt;
pub mod kstack;
pub mod page_table;
pub mod region;

pub use super::hal::fence_icache;

use core::sync::atomic::{AtomicUsize, Ordering};

pub(crate) static KERNEL_ROOT: AtomicUsize = AtomicUsize::new(0);

/// 初始化底层物理内存、内核硬化直映页表、内核栈保护窗口并记录内核根表。
/// 须在 `allocator::init()` 之后、首个用户地址空间创建之前调用。
pub fn init_low_level() {
    region::init().expect("physical memory initialization failed");
    let snapshot = frame::memory_snapshot();
    let (total, free) = frame::stats();
    debug_assert_eq!(
        snapshot.free_kib,
        free * (polyhal::pagetable::PAGE_SIZE / 1024)
    );
    debug_assert!(snapshot.total_kib >= snapshot.free_kib);
    assert!(total > 0, "no usable physical memory");
    log::info!(
        "frame allocator: {} pages free / {} registered",
        free,
        total
    );
    // 自检：帧账本守恒——超量申请被拒且不改变空闲数（每次启动）
    assert_eq!(
        frame::frame_alloc(free + 1),
        Err(frame::FrameError::OutOfMemory)
    );
    assert_eq!(frame::stats(), (total, free));
    log::info!("frame allocator oversized allocation: rejected without changing free pages");
    // 顺序约束：kernel_pt::init → 窗口建表 → KERNEL_ROOT 读取/用户空间创建
    kernel_pt::init();
    kstack::init_window().expect("kernel stack window initialization failed");
    arch::init_asid();
    KERNEL_ROOT.store(arch::current(), Ordering::Relaxed);
}
