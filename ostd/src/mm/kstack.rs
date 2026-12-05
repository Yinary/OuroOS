//! 内核栈：窗口虚拟槽（低地址端 guard 不映射）+ 连续物理页。窗口下级
//! 页表由全部地址空间共享，guard 溢出即页错误。契约见 docs/ostd-contracts.md §1。

use core::sync::atomic::{AtomicUsize, Ordering};

use polyhal::{
    consts::VIRT_ADDR_START,
    pagetable::{PAGE_SIZE, TLB},
    PhysAddr,
};
use spin::Mutex;

use super::{
    arch,
    frame::{self, FrameError},
};

/// 窗口虚拟区间：16 GiB 起 64 MiB，避开用户低半区与两架构内核直映/DMW。
pub const WINDOW_BASE: usize = 0x4_0000_0000;
const WINDOW_SIZE: usize = 0x0400_0000;
/// 窗口在根表中的索引；用户页表创建时复制该项以共享下级表。
pub const WINDOW_ROOT_INDEX: usize = (WINDOW_BASE >> 30) & 511;
/// 共享窗口占用的完整根项区间；用户地址空间不得使用该根项。
pub const WINDOW_ROOT_START: usize = WINDOW_ROOT_INDEX << 30;
pub const WINDOW_ROOT_END: usize = WINDOW_ROOT_START + (1 << 30);

const WINDOW_PAGES: usize = WINDOW_SIZE / PAGE_SIZE;
const L0_COUNT: usize = WINDOW_PAGES / 512;
const L0_ENTRIES: usize = 512;

/// 窗口 L1 表的物理地址，初始化后不变。
static L1_TABLE: AtomicUsize = AtomicUsize::new(0);

struct Window {
    used: [u64; WINDOW_PAGES / 64],
    ready: bool,
}

static WINDOW: Mutex<Window> = Mutex::new(Window {
    used: [0; WINDOW_PAGES / 64],
    ready: false,
});

/// # Safety
/// `table` 必须是指向有效已分配页表页的页对齐物理地址。
unsafe fn read_pte(table: PhysAddr, index: usize) -> usize {
    assert!(index < L0_ENTRIES, "kstack pte index out of bounds");
    assert_ne!(table.raw(), 0, "kstack table physical address is zero");
    // SAFETY: 调用方保证 `table` 为有效表页，断言确保 `index < L0_ENTRIES`。
    unsafe {
        ((table.raw() | VIRT_ADDR_START) as *const usize)
            .add(index)
            .read_volatile()
    }
}

/// # Safety
/// `table` 必须是指向有效且可写页表页的页对齐物理地址，且当前单核独占修改。
unsafe fn write_pte(table: PhysAddr, index: usize, value: usize) {
    assert!(index < L0_ENTRIES, "kstack pte index out of bounds");
    assert_ne!(table.raw(), 0, "kstack table physical address is zero");
    // SAFETY: 调用方保证 `table` 为独占表页，断言确保 `index < L0_ENTRIES`。
    unsafe {
        ((table.raw() | VIRT_ADDR_START) as *mut usize)
            .add(index)
            .write_volatile(value);
    }
}

fn l0_for(page: usize) -> PhysAddr {
    assert!(page < WINDOW_PAGES, "kstack page index out of bounds");
    let l1 = PhysAddr::new(L1_TABLE.load(Ordering::Relaxed));
    assert_ne!(l1.raw(), 0, "kernel stack window not initialized");
    // SAFETY: `L1_TABLE` 由 `init_window` 初始化为有效 L1 页表页。
    arch::address(unsafe { read_pte(l1, page / L0_ENTRIES) })
}
fn set_leaf(page: usize, leaf: usize) {
    let l0 = l0_for(page);
    // SAFETY: `l0_for` 返回已初始化的窗口 L0 表页，单核内核态独占修改。
    unsafe { write_pte(l0, page % L0_ENTRIES, leaf) };
}
fn read_leaf(page: usize) -> usize {
    let l0 = l0_for(page);
    // SAFETY: `l0_for` 返回已初始化的窗口 L0 表页。
    unsafe { read_pte(l0, page % L0_ENTRIES) }
}

/// 将窗口 VA（或普通直映 VA）转换为 DMA 物理地址；调用方保证缓冲存活且物理连续。
pub(crate) fn contiguous_dma(va: usize, len: usize) -> Option<usize> {
    let end = va.checked_add(len.checked_sub(1)?)?;
    let window = WINDOW_BASE..WINDOW_BASE + WINDOW_SIZE;
    if !window.contains(&va) {
        return (va >= VIRT_ADDR_START && !(va < WINDOW_BASE && end >= WINDOW_BASE))
            .then_some(va & !VIRT_ADDR_START);
    }
    if !window.contains(&end) {
        return None;
    }
    let first = (va - WINDOW_BASE) / PAGE_SIZE;
    let last = (end - WINDOW_BASE) / PAGE_SIZE;
    let pte = read_leaf(first);
    if pte == 0 {
        return None;
    }
    let base = arch::address(pte).raw();
    for index in first + 1..=last {
        let pte = read_leaf(index);
        if pte == 0 || arch::address(pte).raw() != base + (index - first) * PAGE_SIZE {
            return None;
        }
    }
    Some(base + va % PAGE_SIZE)
}

#[cfg(debug_assertions)]
/// 在从未运行的独占栈槽中颠倒两个栈页，验证跨物理段的中转路径。
pub(crate) fn with_fragmented_test_buffer(f: impl FnOnce(&mut [u8])) {
    let stack = KernelStack::new(2).unwrap();
    let i = stack.slot + 1;
    let (a, b) = (read_leaf(i), read_leaf(i + 1));
    set_leaf(i, b);
    set_leaf(i + 1, a);
    let boundary = stack.top() - PAGE_SIZE;
    arch::flush_tlb_range(boundary - PAGE_SIZE, 2);
    // SAFETY: 此槽从未交给调度器，512 字节全在上述两个独占页内；Drop 将撤销两个叶项。
    f(unsafe { core::slice::from_raw_parts_mut((boundary - 256) as *mut u8, 512) });
}

/// 建立共享窗口页表与内核根表项；须在第一个地址空间/内核栈之前调用。
pub(super) fn init_window() -> Result<(), FrameError> {
    assert!(
        !WINDOW.lock().ready,
        "kernel stack window initialized twice"
    );
    assert_eq!(WINDOW_BASE % WINDOW_SIZE, 0);
    assert_eq!((WINDOW_BASE >> 21) & 511, 0);
    let root = arch::kernel_root_for_window();
    let l1 = frame::frame_alloc(1)?;
    l1.clear_len(PAGE_SIZE);
    for i in 0..L0_COUNT {
        let l0 = frame::frame_alloc(1)?;
        l0.clear_len(PAGE_SIZE);
        // SAFETY: `l1` 为刚分配的独占清零页表页，`i < L0_COUNT <= L0_ENTRIES`。
        unsafe { write_pte(l1, i, arch::table(l0)) };
    }
    // SAFETY: `root` 为启动期内核根页表页，单核初始化独占写入窗口根槽。
    unsafe { write_pte(root, WINDOW_ROOT_INDEX, arch::table(l1)) };
    TLB::flush_all();
    L1_TABLE.store(l1.raw(), Ordering::Relaxed);
    WINDOW.lock().ready = true;
    Ok(())
}

fn alloc_slot(count: usize) -> Result<usize, FrameError> {
    let mut window = WINDOW.lock();
    if count == 0 || count > WINDOW_PAGES {
        return Err(FrameError::InvalidCount);
    }
    if !window.ready {
        return Err(FrameError::OutOfMemory);
    }
    let mut run = 0;
    for i in 0..WINDOW_PAGES {
        if window.used[i / 64] & (1 << (i % 64)) == 0 {
            run += 1;
            if run == count {
                let first = i + 1 - count;
                for n in first..=i {
                    window.used[n / 64] |= 1 << (n % 64);
                }
                return Ok(first);
            }
        } else {
            run = 0;
        }
    }
    Err(FrameError::OutOfMemory)
}

fn free_slot(first: usize, count: usize) {
    let mut window = WINDOW.lock();
    for n in first..first + count {
        debug_assert_ne!(window.used[n / 64] & (1 << (n % 64)), 0);
        window.used[n / 64] &= !(1 << (n % 64));
    }
}

/// 标准任务内核栈页数复用池（免去高频线程创建/退出时的物理页清零、窗口 PTE 改写与 TLB 刷新）。
const POOL_PAGES: usize = 16;
const POOL_CAP: usize = 16;

#[derive(Clone, Copy)]
struct PooledStack {
    base: PhysAddr,
    slot: usize,
}

struct StackPool {
    items: [Option<PooledStack>; POOL_CAP],
    len: usize,
}

static STACK_POOL: Mutex<StackPool> = Mutex::new(StackPool {
    items: [None; POOL_CAP],
    len: 0,
});

/// 池中当前滞留的内核栈物理页总数（供帧守恒自检计账）。
pub fn pooled_frames() -> usize {
    STACK_POOL.lock().len * POOL_PAGES
}

fn release_mapping_and_frames(base: PhysAddr, pages: usize, slot: usize) {
    for page in slot..slot + pages + 1 {
        set_leaf(page, 0);
    }
    arch::flush_tlb_range(WINDOW_BASE + slot * PAGE_SIZE, pages + 1);
    for i in 0..pages {
        // SAFETY: 构造时独占分配、类型不可复制，拥有者负责先让
        // 任何执行流离开该栈；窗口映射已撤销并刷 TLB。
        unsafe {
            frame::frame_dealloc(PhysAddr::new(base.raw() + i * PAGE_SIZE));
        }
    }
    free_slot(slot, pages + 1);
}

/// 排空内核栈复用池并归还全部物理帧与窗口槽（OOM 回收及关机帧守恒检查前调用）。
pub fn drain_pool() {
    let mut drained = [None; POOL_CAP];
    let count = {
        let mut pool = STACK_POOL.lock();
        let n = pool.len;
        for (dst, src) in drained.iter_mut().zip(pool.items.iter_mut()).take(n) {
            *dst = src.take();
        }
        pool.len = 0;
        n
    };
    for item in drained.into_iter().take(count).flatten() {
        release_mapping_and_frames(item.base, POOL_PAGES, item.slot);
    }
}

/// 窗口虚拟槽内的内核栈：槽首为不映射的 guard，其上为栈页。
pub struct KernelStack {
    base: PhysAddr,
    pages: usize,
    slot: usize,
}

impl KernelStack {
    /// 分配 `pages` 个连续物理页并逐页映射到窗口槽；guard 保持不映射。
    pub fn new(pages: usize) -> Result<Self, FrameError> {
        if pages == 0 || pages >= WINDOW_PAGES {
            return Err(FrameError::InvalidCount);
        }
        if pages == POOL_PAGES {
            let cached = {
                let mut pool = STACK_POOL.lock();
                if pool.len > 0 {
                    pool.len -= 1;
                    let idx = pool.len;
                    pool.items[idx].take()
                } else {
                    None
                }
            };
            if let Some(item) = cached {
                debug_assert_eq!(
                    read_leaf(item.slot),
                    0,
                    "pooled kernel stack guard must stay unmapped"
                );
                return Ok(Self {
                    base: item.base,
                    pages,
                    slot: item.slot,
                });
            }
        }
        let count = pages + 1;
        let slot = match alloc_slot(count) {
            Ok(slot) => slot,
            Err(FrameError::OutOfMemory) => {
                drain_pool();
                alloc_slot(count)?
            }
            Err(e) => return Err(e),
        };
        let base = match frame::frame_alloc(pages) {
            Ok(base) => base,
            Err(FrameError::OutOfMemory) => {
                drain_pool();
                match frame::frame_alloc(pages) {
                    Ok(base) => base,
                    Err(error) => {
                        free_slot(slot, count);
                        return Err(error);
                    }
                }
            }
            Err(error) => {
                free_slot(slot, count);
                return Err(error);
            }
        };
        base.clear_len(pages * PAGE_SIZE);
        // 槽内先全部清空（guard 必须无映射），再逐页映射栈页。
        for page in slot..slot + count {
            set_leaf(page, 0);
        }
        for i in 0..pages {
            let pa = PhysAddr::new(base.raw() + i * PAGE_SIZE);
            set_leaf(slot + 1 + i, arch::kernel_leaf(pa));
        }
        arch::flush_tlb_range(WINDOW_BASE + slot * PAGE_SIZE, count);
        debug_assert_eq!(read_leaf(slot), 0, "kernel stack guard must stay unmapped");
        Ok(Self { base, pages, slot })
    }

    /// 栈顶虚拟地址（窗口地址，16 字节对齐，供 KContext.ksp）。
    pub fn top(&self) -> usize {
        let top = WINDOW_BASE + (self.slot + self.pages + 1) * PAGE_SIZE;
        debug_assert_eq!(top % 16, 0, "kernel stack top must be 16-byte aligned");
        top
    }
}

impl Drop for KernelStack {
    fn drop(&mut self) {
        if self.pages == POOL_PAGES {
            let mut pool = STACK_POOL.lock();
            if pool.len < POOL_CAP {
                let idx = pool.len;
                pool.items[idx] = Some(PooledStack {
                    base: self.base,
                    slot: self.slot,
                });
                pool.len += 1;
                return;
            }
        }
        release_mapping_and_frames(self.base, self.pages, self.slot);
    }
}

/// 自检：窗口槽分配 OOM 回滚无副作用，guard 页保持不映射（仅 selftest 档运行）。
#[cfg(debug_assertions)]
pub fn check() {
    let baseline = frame::stats();
    // 本实现仅一次物理页分配，budget=0 即完整覆盖 OOM 回滚路径。
    frame::set_test_budget(Some(0));
    let attempt = KernelStack::new(2);
    frame::set_test_budget(None);
    assert!(matches!(attempt, Err(FrameError::OutOfMemory)));
    assert_eq!(frame::stats(), baseline);
    let stack = KernelStack::new(2).expect("guarded stack");
    assert_eq!(
        read_leaf(stack.slot),
        0,
        "kernel stack guard must stay unmapped"
    );
    let data_leaf = read_leaf(stack.slot + 1);
    #[cfg(target_arch = "riscv64")]
    assert_eq!(
        data_leaf & (1 << 3),
        0,
        "rv64 kernel stack page must be non-executable"
    );
    #[cfg(target_arch = "loongarch64")]
    assert_ne!(
        data_leaf & (1 << 62),
        0,
        "la64 kernel stack page must set NX bit"
    );
}
