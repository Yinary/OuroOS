//! 内核全局堆分配器：4 MiB 静态引导堆 + 按需向物理帧分配器动态扩展。
//!
//! - 启动极早期（`mm::init()` 建立物理帧位图前）由 `.bss` 静态引导堆提供零外部依赖分配；
//! - `mm::region::init()` 登记完物理帧后开启 `DYNAMIC_READY`，堆空间不足时按 2 的幂自然对齐
//!   从 `mm::frame::frame_alloc_aligned` 申请连续物理页（默认至少 2 MiB），经内核直映加入伙伴堆；
//! - 动态堆总增量受“不超过已登记物理内存 50%”上限保护，且受 `mm::frame` OOM 测试预算约束，
//!   扩容失败一律返回空指针（不 panic），由上层 `try_reserve` 等可失败路径转 `ENOMEM`。

use core::{
    alloc::{GlobalAlloc, Layout},
    cell::UnsafeCell,
    ptr::{self, NonNull},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

use buddy_system_allocator::Heap;
use polyhal::{consts::VIRT_ADDR_START, pagetable::PAGE_SIZE};
use spin::Mutex;

/// 内核静态引导堆大小：4 MiB（位于内核 `.bss`，仅用于 `mm::init_low_level()` 建立物理帧位图前；
/// 帧分配器就绪后堆不足时按需从物理帧分配器动态扩展）。
pub const KERNEL_HEAP_SIZE: usize = 0x40_0000;

/// 内核动态堆单次最小扩容步长：2 MiB（按 2 的幂页对齐，避免高频小步扩容）。
pub const KERNEL_HEAP_GROW_MIN: usize = 0x20_0000;

/// 支持按需动态扩展的内核伙伴堆。
struct DynamicHeap {
    inner: Mutex<Heap<32>>,
}

impl DynamicHeap {
    const fn empty() -> Self {
        Self {
            inner: Mutex::new(Heap::<32>::empty()),
        }
    }

    /// 尝试从物理帧分配器按自然对齐申请一块连续物理内存并并入伙伴堆。
    /// 调用方须未持有 `self.inner` 锁；成功返回 `true`，OOM/超限返回 `false`。
    fn try_grow(&self, layout: Layout) -> bool {
        if !DYNAMIC_READY.load(Ordering::Acquire) {
            return false;
        }
        // 计算伙伴分配器实际需要的最小 2 的幂块大小（与 buddy_system_allocator::Heap::alloc 一致）。
        let Some(size_pow2) = layout.size().checked_next_power_of_two() else {
            return false;
        };
        let min_block = size_pow2
            .max(layout.align())
            .max(core::mem::size_of::<usize>())
            .max(PAGE_SIZE);
        let min_pages = min_block / PAGE_SIZE;

        let (total_pages, _) = crate::mm::frame::stats();
        let max_expand_pages = total_pages / 2;
        let already = EXPANDED_FRAMES.load(Ordering::Acquire);
        if already >= max_expand_pages || min_pages > max_expand_pages - already {
            return false;
        }
        let remain_quota = max_expand_pages - already;

        // 优先申请 >= KERNEL_HEAP_GROW_MIN 的整块；若受余量或物理碎片限制则按 2 的幂逐级减半至 min_pages。
        let target_bytes = min_block.max(KERNEL_HEAP_GROW_MIN);
        let mut grow_pages = (target_bytes / PAGE_SIZE).min(remain_quota);
        // 向下取 2 的幂对齐，确保块大小恰好为一个伙伴阶数。
        if !grow_pages.is_power_of_two() {
            grow_pages = 1usize << (usize::BITS - 1 - grow_pages.leading_zeros());
        }
        if grow_pages < min_pages {
            grow_pages = min_pages;
        }

        while grow_pages >= min_pages {
            if let Ok(pa) = crate::mm::frame::frame_alloc_aligned(grow_pages, grow_pages) {
                let start = pa.raw() | VIRT_ADDR_START;
                let end = start + grow_pages * PAGE_SIZE;
                // SAFETY: `frame_alloc_aligned` 返回了由本内核独占、页对齐且连续的物理页区间，
                // 尚未映射给任何用户地址空间，经内核直映区间 `[start, end)` 移交给伙伴堆永久管理。
                unsafe {
                    self.inner.lock().add_to_heap(start, end);
                }
                EXPANDED_FRAMES.fetch_add(grow_pages, Ordering::AcqRel);
                return true;
            }
            if grow_pages == min_pages {
                break;
            }
            grow_pages /= 2;
        }
        false
    }
}

// SAFETY: `DynamicHeap` 内部所有对 `Heap<32>` 的访问均受 `spin::Mutex` 保护，
// `try_grow` 在不持有堆锁时向物理帧分配器申请独占连续物理页，再持锁并入堆中。
unsafe impl GlobalAlloc for DynamicHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if let Ok(ptr) = self.inner.lock().alloc(layout) {
            return ptr.as_ptr();
        }
        if self.try_grow(layout) {
            if let Ok(ptr) = self.inner.lock().alloc(layout) {
                return ptr.as_ptr();
            }
        }
        ptr::null_mut()
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if let Some(nn) = NonNull::new(ptr) {
            self.inner.lock().dealloc(nn, layout);
        }
    }
}

#[global_allocator]
static HEAP_ALLOCATOR: DynamicHeap = DynamicHeap::empty();

#[repr(align(16))]
struct HeapSpace(UnsafeCell<[u8; KERNEL_HEAP_SIZE]>);

// SAFETY: 底层数组仅在启动期 `init` 中执行一次所有权移交给 `HEAP_ALLOCATOR`，
// 之后全部并发访问均受 `DynamicHeap` 互斥锁保护，不再经 `HEAP_SPACE` 访问。
unsafe impl Sync for HeapSpace {}

static HEAP_SPACE: HeapSpace = HeapSpace(UnsafeCell::new([0; KERNEL_HEAP_SIZE]));
static INITIALIZED: AtomicBool = AtomicBool::new(false);
static DYNAMIC_READY: AtomicBool = AtomicBool::new(false);
static EXPANDED_FRAMES: AtomicUsize = AtomicUsize::new(0);

/// 初始化内核全局引导堆；须在首次堆分配之前且仅调用一次。
pub fn init() {
    assert!(
        !INITIALIZED.swap(true, Ordering::AcqRel),
        "kernel heap allocator initialized twice"
    );
    let ptr = HEAP_SPACE.0.get() as usize;
    // SAFETY: `INITIALIZED` 保证只初始化一次；`HEAP_SPACE` 具有 `'static` 生命周期、
    // 16 字节对齐且长度为 `KERNEL_HEAP_SIZE`，此后独占归属 `HEAP_ALLOCATOR`。
    unsafe {
        HEAP_ALLOCATOR.inner.lock().init(ptr, KERNEL_HEAP_SIZE);
    }
}

/// 在物理帧分配器就绪后允许内核堆按需向帧分配器动态扩展。
pub fn enable_dynamic_growth() {
    DYNAMIC_READY.store(true, Ordering::Release);
}

/// 返回动态内核堆已从物理帧分配器吸收的累计页数（供帧守恒断言与内存诊断）。
pub fn expanded_frames() -> usize {
    EXPANDED_FRAMES.load(Ordering::Acquire)
}

/// 启动自检（仅 selftest / debug 档运行）：
/// 1. 申请超出 4 MiB 引导堆的 6 MiB 缓冲，验证按需动态扩容、数据完整性与帧守恒；
/// 2. 释放后再申请同尺寸缓冲，验证伙伴堆正确复用已扩容页不再重复吃帧；
/// 3. 零预算 OOM 注入下申请超大缓冲优雅失败且零副作用。
#[cfg(debug_assertions)]
pub fn self_test() {
    use alloc::vec::Vec;

    let (total0, free0) = crate::mm::frame::stats();
    let exp0 = expanded_frames();

    // 1. 突破 4 MiB 静态引导堆，触发向物理帧分配器动态扩展（6 MiB -> 8 MiB 伙伴块）
    let probe_len = 6 * 1024 * 1024;
    let mut big = Vec::<u8>::new();
    big.try_reserve_exact(probe_len)
        .expect("dynamic heap growth must satisfy 6 MiB allocation");
    big.resize(probe_len, 0xA5);
    assert_eq!(big[0], 0xA5);
    assert_eq!(big[probe_len - 1], 0xA5);

    let (total1, free1) = crate::mm::frame::stats();
    let exp1 = expanded_frames();
    assert_eq!(total1, total0);
    assert!(
        exp1 > exp0,
        "expected dynamic heap to expand beyond boot heap"
    );
    assert_eq!(
        free1 + exp1,
        free0 + exp0,
        "frame conservation must hold across dynamic heap growth"
    );
    drop(big);

    // 2. 复用验证：释放后再申请 6 MiB 应直接复用已扩容伙伴块，不再额外扩张帧数
    let mut reuse = Vec::<u8>::new();
    reuse
        .try_reserve_exact(probe_len)
        .expect("reusing expanded heap must succeed");
    reuse.resize(probe_len, 0x5A);
    assert_eq!(reuse[probe_len / 2], 0x5A);
    assert_eq!(
        expanded_frames(),
        exp1,
        "reusing freed expanded heap should not consume extra frames"
    );
    drop(reuse);

    // 3. OOM 零预算保护：拒绝扩容且无副作用
    let before_stats = crate::mm::frame::stats();
    let before_exp = expanded_frames();
    crate::mm::frame::set_test_budget(Some(0));
    let mut oom = Vec::<u8>::new();
    let res = oom.try_reserve_exact(64 * 1024 * 1024);
    crate::mm::frame::set_test_budget(None);
    assert!(
        res.is_err(),
        "oversized heap allocation under zero frame budget must fail gracefully"
    );
    assert_eq!(crate::mm::frame::stats(), before_stats);
    assert_eq!(expanded_frames(), before_exp);

    log::info!(
        "allocator: dynamic heap growth & OOM self-test passed (expanded {} pages / {} KiB)",
        exp1,
        exp1 * (PAGE_SIZE / 1024)
    );
}

#[cfg(not(debug_assertions))]
pub fn self_test() {}
