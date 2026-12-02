//! 内存子系统：底层机制由 `ostd::mm` 承载，本模块负责用户地址空间、共享页/文件映射与安全用户访存。
//! 完整契约（不变量、语义规范、接入顺序、欠账）见 docs/ostd-contracts.md §1。

pub use ostd::mm::{fence_icache, frame, kernel_pt, kstack, page_table};

pub mod address_space;
pub(crate) mod file;
mod self_test;
mod shared;
pub(crate) mod shm;
pub mod user_access;

/// 初始化一次，先完成 `ostd::mm` 物理记账与直映硬化，再运行上层地址空间与动态堆自检。
/// 引导数据不可用或元数据分配失败是启动失败，不属于用户系统调用路径。
pub fn init() {
    ostd::mm::init_low_level();
    file::install_hooks();
    self_test::run();
    crate::allocator::enable_dynamic_growth();
    crate::allocator::self_test();
}
