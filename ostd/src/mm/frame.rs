//! 物理页所有权与帧分配：位图、区域内首次适配，运行期零堆依赖。
use alloc::{sync::Arc, vec::Vec};
use polyhal::{consts::VIRT_ADDR_START, pagetable::PAGE_SIZE, PhysAddr};
use spin::Mutex;

/// 物理页或管理元数据不足，以及非法申请。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    OutOfMemory,
    InvalidCount,
    InvalidRange,
}

struct Pool {
    start: usize,
    pages: usize,
    used: Vec<u64>,
    hint: usize,
}
struct Allocator {
    pools: Vec<Pool>,
    total: usize,
    free: usize,
    #[cfg(debug_assertions)]
    budget: Option<usize>,
}
static ALLOCATOR: Mutex<Allocator> = Mutex::new(Allocator {
    pools: Vec::new(),
    total: 0,
    free: 0,
    #[cfg(debug_assertions)]
    budget: None,
});

fn direct_map_addr(pa: PhysAddr) -> usize {
    pa.raw() | VIRT_ADDR_START
}

/// 已登记总页数与当前空闲页数；统计与分配在同一把锁内更新。
pub fn stats() -> (usize, usize) {
    let a = ALLOCATOR.lock();
    (a.total, a.free)
}

/// 供 procfs 读取的帧统计快照，单位 KiB；未包含永久保留区。
pub struct MemorySnapshot {
    pub total_kib: usize,
    pub free_kib: usize,
}

/// 读取已登记与空闲物理内存快照，单位 KiB。
pub fn memory_snapshot() -> MemorySnapshot {
    let (total, free) = stats();
    MemorySnapshot {
        total_kib: total * (PAGE_SIZE / 1024),
        free_kib: free * (PAGE_SIZE / 1024),
    }
}

/// 登记经过 region 层排除保留区的页对齐区间；只允许启动主核调用。
pub(super) fn add_frame_range(start: usize, end: usize) -> Result<(), FrameError> {
    if start >= end || start % PAGE_SIZE != 0 || end % PAGE_SIZE != 0 {
        return Err(FrameError::InvalidRange);
    }
    let mut a = ALLOCATOR.lock();
    if a.pools
        .iter()
        .any(|p| start < p.start + p.pages * PAGE_SIZE && end > p.start)
    {
        return Err(FrameError::InvalidRange);
    }
    let pages = (end - start) / PAGE_SIZE;
    let mut used = Vec::new();
    used.try_reserve_exact(pages.div_ceil(64))
        .map_err(|_| FrameError::OutOfMemory)?;
    used.resize(pages.div_ceil(64), 0);
    a.pools
        .try_reserve(1)
        .map_err(|_| FrameError::OutOfMemory)?;
    a.pools.push(Pool {
        start,
        pages,
        used,
        hint: 0,
    });
    a.total += pages;
    a.free += pages;
    Ok(())
}

/// 分配恰好 count 个连续页。零长度/溢出拒绝；碎片不足与容量不足均返回 OOM。
/// 裸物理页只用于底层适配，普通调用方应使用 OwnedFrame 保证释放。
pub fn frame_alloc(count: usize) -> Result<PhysAddr, FrameError> {
    frame_alloc_aligned(count, 1)
}

/// 分配 `count` 个连续物理页，且首地址按 `align_pages * PAGE_SIZE` 对齐（`align_pages` 须为 2 的幂）。
/// 供动态内核堆按伙伴块阶数自然对齐扩容，避免被 `add_to_heap` 切碎为小块。
pub fn frame_alloc_aligned(count: usize, align_pages: usize) -> Result<PhysAddr, FrameError> {
    if count == 0
        || align_pages == 0
        || !align_pages.is_power_of_two()
        || count.checked_mul(PAGE_SIZE).is_none()
        || align_pages.checked_mul(PAGE_SIZE).is_none()
    {
        return Err(FrameError::InvalidCount);
    }
    let align_bytes = align_pages * PAGE_SIZE;
    let mut a = ALLOCATOR.lock();
    #[cfg(debug_assertions)]
    if a.budget == Some(0) {
        return Err(FrameError::OutOfMemory);
    }
    if count > a.free {
        return Err(FrameError::OutOfMemory);
    }
    for pool in &mut a.pools {
        if pool.pages < count {
            continue;
        }
        if align_pages == 1 {
            let mut run = 0;
            let begin = if count == 1 { pool.hint } else { 0 };
            for i in (begin..pool.pages).chain(0..begin) {
                if i == 0 {
                    run = 0;
                }
                run = if pool.used[i / 64] & (1 << (i % 64)) == 0 {
                    run + 1
                } else {
                    0
                };
                if run == count {
                    let first = i + 1 - count;
                    for n in first..=i {
                        pool.used[n / 64] |= 1 << (n % 64);
                    }
                    let pa = pool.start + first * PAGE_SIZE;
                    pool.hint = (i + 1) % pool.pages;
                    a.free -= count;
                    #[cfg(debug_assertions)]
                    if let Some(n) = &mut a.budget {
                        *n -= 1;
                    }
                    return Ok(PhysAddr::new(pa));
                }
            }
        } else {
            // 按物理地址对齐步进扫描：仅检查每个 `align_bytes` 对齐起点。
            let rem = pool.start % align_bytes;
            let mut first = if rem == 0 {
                0
            } else {
                (align_bytes - rem) / PAGE_SIZE
            };
            while first + count <= pool.pages {
                let mut ok = true;
                for n in first..first + count {
                    if pool.used[n / 64] & (1 << (n % 64)) != 0 {
                        ok = false;
                        break;
                    }
                }
                if ok {
                    for n in first..first + count {
                        pool.used[n / 64] |= 1 << (n % 64);
                    }
                    let pa = pool.start + first * PAGE_SIZE;
                    pool.hint = (first + count) % pool.pages;
                    a.free -= count;
                    #[cfg(debug_assertions)]
                    if let Some(n) = &mut a.budget {
                        *n -= 1;
                    }
                    return Ok(PhysAddr::new(pa));
                }
                first += align_pages;
            }
        }
    }
    Err(FrameError::OutOfMemory)
}

/// 归还单页。
/// # Safety
/// 调用方必须独占该页、确保不再有映射/TLB/设备引用，且不能重复归还。
pub unsafe fn frame_dealloc(pa: PhysAddr) {
    let mut a = ALLOCATOR.lock();
    for pool in &mut a.pools {
        if pa.raw() >= pool.start && pa.raw() < pool.start + pool.pages * PAGE_SIZE {
            let n = (pa.raw() - pool.start) / PAGE_SIZE;
            assert_eq!(pa.raw() % PAGE_SIZE, 0, "unaligned frame release");
            assert_ne!(
                pool.used[n / 64] & (1 << (n % 64)),
                0,
                "double frame release"
            );
            pool.used[n / 64] &= !(1 << (n % 64));
            pool.hint = pool.hint.min(n);
            a.free += 1;
            return;
        }
    }
    panic!("frame outside allocator");
}

/// 单页唯一所有者，不可 Clone；页表必须先撤销映射并刷新 TLB 再释放它。
pub struct OwnedFrame {
    pa: PhysAddr,
}
impl OwnedFrame {
    /// 分配并清零，避免旧数据泄漏给用户；失败不改变页数。
    pub fn new() -> Result<Self, FrameError> {
        let pa = frame_alloc(1)?;
        pa.clear_len(PAGE_SIZE);
        Ok(Self { pa })
    }
    /// 借用物理地址，不转移释放责任。
    pub fn addr(&self) -> PhysAddr {
        self.pa
    }
    /// 独占借用整页只读字节视图；`&mut self` 保证无 `FrameRef` 共享别名与用户映射。
    pub fn as_slice(&mut self) -> &[u8] {
        // SAFETY: self 独占已分配整页，直映虚拟地址有效且在 `&mut self` 借用期内无其他别名。
        unsafe { core::slice::from_raw_parts(direct_map_addr(self.pa) as *const u8, PAGE_SIZE) }
    }
    /// 独占借用整页可写字节视图；`&mut self` 保证无 `FrameRef` 共享别名与用户映射。
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: self 独占已分配整页，直映虚拟地址有效且在 `&mut self` 借用期内无其他别名。
        unsafe { core::slice::from_raw_parts_mut(direct_map_addr(self.pa) as *mut u8, PAGE_SIZE) }
    }
    /// 从所拥有的页复制字节到内核缓冲区；越过页边界返回 InvalidRange。
    pub fn read(&self, offset: usize, out: &mut [u8]) -> Result<(), FrameError> {
        if offset > PAGE_SIZE || out.len() > PAGE_SIZE - offset {
            return Err(FrameError::InvalidRange);
        }
        // SAFETY: self 持有一整页已分配物理内存；边界已检查，单核内核操作期间
        // 用户态停止，且只借用调用方缓冲区，不创建共享页的 Rust 引用。
        unsafe {
            core::ptr::copy_nonoverlapping(
                (direct_map_addr(self.pa) + offset) as *const u8,
                out.as_mut_ptr(),
                out.len(),
            );
        }
        Ok(())
    }
    /// 从内核缓冲区写入所拥有的页；越过页边界返回 InvalidRange。
    /// 单核非抢占路径经裸指针直映写入，不构造共享页 Rust 引用；调用方须避免覆写 COW 只读共享页。
    pub fn write(&self, offset: usize, data: &[u8]) -> Result<(), FrameError> {
        if offset > PAGE_SIZE || data.len() > PAGE_SIZE - offset {
            return Err(FrameError::InvalidRange);
        }
        // SAFETY: self 持有一整页已分配物理内存；边界已检查，单核内核操作期间
        // 用户态停止，且只借用调用方缓冲区，不创建共享页的 Rust 引用。
        unsafe {
            core::ptr::copy_nonoverlapping(
                data.as_ptr(),
                (direct_map_addr(self.pa) + offset) as *mut u8,
                data.len(),
            );
        }
        Ok(())
    }
    /// 将页内指定范围经内核直映可变切片交给回调填充，避免经临时栈缓冲二次拷贝。
    /// 要求 `&mut self` 以禁止经共享 `FrameRef` 产生可变引用别名。
    pub fn fill_range_with<E>(
        &mut self,
        offset: usize,
        len: usize,
        f: impl FnOnce(&mut [u8]) -> Result<usize, E>,
    ) -> Result<usize, E> {
        let end = offset.saturating_add(len).min(PAGE_SIZE);
        let slice_len = end.saturating_sub(offset);
        // SAFETY: `&mut self` 保证独占持有该物理页帧且无 `FrameRef` 共享别名，
        // `offset..end` 位于单页内，单核内核态无并发访问。
        let dst = unsafe {
            core::slice::from_raw_parts_mut(
                (direct_map_addr(self.pa) + offset) as *mut u8,
                slice_len,
            )
        };
        f(dst)
    }
    /// 清零页内半开区间；边界裁剪到本页，空区间无副作用。
    /// 单核非抢占路径经裸指针写入，不构造 Rust 引用；调用方须避免覆写 COW 只读共享页。
    pub fn clear_range(&self, start: usize, end: usize) {
        let end = end.min(PAGE_SIZE);
        if start < end {
            // SAFETY: self 持有整页，start < end <= PAGE_SIZE，用户态已暂停。
            unsafe {
                core::ptr::write_bytes(
                    (direct_map_addr(self.pa) + start) as *mut u8,
                    0,
                    end - start,
                );
            }
        }
    }
    /// 将另一拥有页复制到本页；传入自身也合法。
    pub fn copy_from(&self, source: &OwnedFrame) {
        if self.pa == source.pa {
            return;
        }
        // SAFETY: 两个所有者持有不同的完整物理页，页对齐且范围无重叠。
        unsafe {
            core::ptr::copy_nonoverlapping(
                direct_map_addr(source.pa) as *const usize,
                direct_map_addr(self.pa) as *mut usize,
                PAGE_SIZE / core::mem::size_of::<usize>(),
            );
        }
    }
}
impl Drop for OwnedFrame {
    fn drop(&mut self) {
        // SAFETY: 构造函数独占分配，类型不可复制；拥有者负责先撤销硬件引用。
        unsafe {
            frame_dealloc(self.pa);
        }
    }
}

/// 可共享的物理页引用；COW 阶段由多个地址空间共同持有同一页。
#[derive(Clone)]
pub struct FrameRef(Arc<OwnedFrame>);
impl FrameRef {
    /// 分配并清零一页；Arc 元数据分配失败返回 OOM。
    pub fn new() -> Result<Self, FrameError> {
        Self::share(OwnedFrame::new()?)
    }

    /// 复制一整页。目标页由源页完整初始化后才交给调用方；分配失败时回收。
    pub fn duplicate(&self) -> Result<Self, FrameError> {
        let dest = OwnedFrame {
            pa: frame_alloc(1)?,
        };
        dest.copy_from(&self.0);
        Self::share(dest)
    }

    fn share(frame: OwnedFrame) -> Result<Self, FrameError> {
        Arc::try_new(frame)
            .map(Self)
            .map_err(|_| FrameError::OutOfMemory)
    }

    /// 页表映射使用的物理地址。
    pub fn addr(&self) -> PhysAddr {
        self.0.addr()
    }

    /// 当前共享引用数；1 表示独占。
    #[allow(dead_code)]
    pub fn strong_count(&self) -> usize {
        Arc::strong_count(&self.0)
    }
}
impl core::ops::Deref for FrameRef {
    type Target = OwnedFrame;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// 启动自检：验证非法页数拒绝、连续多页申请与逐页归还后的帧守恒。
pub fn self_test_contiguous() {
    let baseline = stats();
    assert!(matches!(frame_alloc(0), Err(FrameError::InvalidCount)));
    assert!(matches!(
        frame_alloc(usize::MAX),
        Err(FrameError::InvalidCount)
    ));
    let run = frame_alloc(3).expect("contiguous allocation");
    assert_eq!(stats().1, baseline.1 - 3);
    for i in 0..3 {
        // SAFETY: 本测试独占连续申请的三页，未映射，每页只释放一次。
        unsafe {
            frame_dealloc(PhysAddr::new(run.raw() + i * PAGE_SIZE));
        }
    }
    assert_eq!(stats(), baseline);
}

/// 仅 debug 启动自检可用；没有用户可控的故障注入入口。
#[cfg(debug_assertions)]
pub fn set_test_budget(budget: Option<usize>) {
    ALLOCATOR.lock().budget = budget;
}
