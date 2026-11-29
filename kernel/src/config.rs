//! 内核全局配置常量

#![forbid(unsafe_code)]

/// 内核名（对外标识，改名请同时改 Cargo.toml 与本处）
pub const KERNEL_NAME: &str = "OuroOS";

/// 版本号，取自 Cargo.toml
pub const KERNEL_VERSION: &str = env!("CARGO_PKG_VERSION");

/// uname(2) 的 release 字段。按 Linux 惯例给出 "数字版本-标识" 形式：
/// glibc 等用户空间在启动时解析该字段做最低内核版本检查，纯项目版本号
/// （如 0.1.0）会被判为过旧的内核而拒绝启动。
pub const KERNEL_RELEASE: &str = "6.1.0-OuroOS";

/// 当前架构名（编译期确定）
pub const ARCH_NAME: &str = match () {
    #[cfg(target_arch = "riscv64")]
    () => "riscv64",
    #[cfg(target_arch = "loongarch64")]
    () => "loongarch64",
    #[cfg(not(any(target_arch = "riscv64", target_arch = "loongarch64")))]
    () => "unknown",
};

/// 内核静态引导堆大小：4 MiB（位于内核 `.bss`，仅用于 `mm::init()` 建立物理帧位图前；
/// 帧分配器就绪后堆不足时按需从物理帧分配器动态扩展）。
pub const KERNEL_HEAP_SIZE: usize = 0x40_0000;

/// 内核动态堆单次最小扩容步长：2 MiB（按 2 的幂页对齐，避免高频小步扩容）。
pub const KERNEL_HEAP_GROW_MIN: usize = 0x20_0000;

/// 时钟中断间隔（毫秒）；同时作为各调度策略的时间片长度
pub const TICK_MS: u64 = 10;

/// 启动自检需要收到的 tick 数
pub const BOOT_TICKS: usize = 3;

/// 每个任务的内核栈页数（8 页 = 32 KiB，另有低地址 guard 页；见 docs/ostd-contracts.md §1）。
pub const KSTACK_PAGES: usize = 8;
