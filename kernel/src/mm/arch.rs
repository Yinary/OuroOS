//! 页表硬件适配：Sv39 与 LoongArch 三层 4 KiB 页表的 PTE 编码、切换
//! 与 TLB refill 集中于此。LoongArch NR/NX 位值（61/62）经 Linux
//! pgtable-bits.h 核对。NX 决策与 refill 实现依据见 docs/ostd-contracts.md §1/§2。
use polyhal::{
    pagetable::{MappingFlags as F, PageTable, PAGE_SIZE, TLB},
    PhysAddr,
};

/// 单次选择性按页刷新 TLB 的最大页数阈值；超过此值改为整表刷新以避免过多栅栏指令。
pub(super) const TLB_FLUSH_BATCH: usize = 16;

/// 无堆分配的批量 TLB 刷新收集器：
/// - 0 页：无操作；
/// - 1..=16 页且未请求整表刷新：按 VA 执行选择性刷新（RV64 `sfence.vma va, x0` / LA64 `invtlb 0x05`）；
/// - 超过 16 页或释放了页表页：合并为单次 `TLB::flush_all()`。
pub(super) struct TlbFlushBatch {
    addrs: [usize; TLB_FLUSH_BATCH],
    len: usize,
    full: bool,
}

impl TlbFlushBatch {
    pub(super) const fn new() -> Self {
        Self {
            addrs: [0; TLB_FLUSH_BATCH],
            len: 0,
            full: false,
        }
    }

    #[inline]
    pub(super) fn push(&mut self, va: usize) {
        if self.full {
            return;
        }
        if self.len < TLB_FLUSH_BATCH {
            self.addrs[self.len] = va;
            self.len += 1;
        } else {
            self.full = true;
        }
    }

    #[inline]
    pub(super) fn mark_full(&mut self) {
        self.full = true;
    }

    pub(super) fn flush(self) {
        if self.full {
            TLB::flush_all();
        } else if self.len > 0 {
            flush_tlb_pages(&self.addrs[..self.len]);
        }
    }
}

/// 对少量已修改虚拟页执行选择性按 VA 刷新，保留其余无关 TLB 项。
pub(super) fn flush_tlb_pages(vas: &[usize]) {
    if vas.is_empty() {
        return;
    }
    #[cfg(target_arch = "riscv64")]
    for &va in vas {
        // SAFETY: sfence.vma rs1=va, rs2=x0 按单页 VA 刷本核 TLB（含全局页），不访存。
        unsafe { core::arch::asm!("sfence.vma {}, x0", in(reg) va, options(nostack)) };
    }
    #[cfg(target_arch = "loongarch64")]
    {
        // SAFETY: 单次 dbar 0 保证先前页表写入对页表遍历可见，随后按 ASID=0 + VA 失效目标项。
        unsafe { core::arch::asm!("dbar 0", options(nostack)) };
        for &va in vas {
            unsafe {
                core::arch::asm!(
                    "invtlb 0x05, $r0, {va}",
                    va = in(reg) va,
                    options(nostack),
                );
            }
        }
    }
}

/// 刷新连续 `pages` 个 4 KiB 页对应的 TLB 项；超过阈值合并为整表刷新。
pub(super) fn flush_tlb_range(start: usize, pages: usize) {
    if pages == 0 {
        return;
    }
    if pages > TLB_FLUSH_BATCH {
        TLB::flush_all();
        return;
    }
    let mut batch = TlbFlushBatch::new();
    for i in 0..pages {
        batch.push(start + i * PAGE_SIZE);
    }
    batch.flush();
}

pub(super) fn current() -> usize {
    PageTable::current().root().raw()
}

/// 调用方保证根页有效、内核映射保留，并在本核独占切换上下文。
pub(super) fn switch(root: usize) {
    #[cfg(target_arch = "loongarch64")]
    install_refill();
    // SAFETY: 页表层持有 root 的页所有权；RV 复制了内核半区，LA 保留 DMW。
    unsafe {
        #[cfg(target_arch = "riscv64")]
        core::arch::asm!("csrw satp, {}", in(reg) ((8usize << 60) | (root >> 12)));
        #[cfg(target_arch = "loongarch64")]
        core::arch::asm!("csrwr {}, 0x19", inout(reg) root => _);
    }
    TLB::flush_all();
}
/// 内核栈窗口可写入的内核根表：rv 使用已切换的内核根，la 新建仅含
/// 窗口项的根表并切换（内核代码/数据经 DMW，不依赖根表内容）。
pub(super) fn kernel_root_for_window() -> PhysAddr {
    #[cfg(target_arch = "riscv64")]
    {
        PhysAddr::new(current())
    }
    #[cfg(target_arch = "loongarch64")]
    {
        let root = super::frame::frame_alloc(1).expect("kernel stack window: root OOM");
        root.clear_len(polyhal::pagetable::PAGE_SIZE);
        switch(root.raw());
        root
    }
}
#[cfg(target_arch = "riscv64")]
pub(super) fn table(pa: PhysAddr) -> usize {
    (pa.raw() >> 2) | 1
}
#[cfg(target_arch = "loongarch64")]
pub(super) fn table(pa: PhysAddr) -> usize {
    pa.raw()
}
/// 内核数据页叶表项：可读写、非用户、不可执行（rv 不置 X，la 置位 bit 62 NX）。
pub(super) fn kernel_leaf(pa: PhysAddr) -> usize {
    #[cfg(target_arch = "riscv64")]
    {
        (pa.raw() >> 2) | 1 | 2 | 4 | 32 | 64 | 128
    }
    #[cfg(target_arch = "loongarch64")]
    {
        pa.raw() | 1 | (1 << 4) | 2 | (1 << 8) | (1 << 62)
    }
}
#[cfg(target_arch = "riscv64")]
pub(super) fn address(pte: usize) -> PhysAddr {
    PhysAddr::new((pte >> 10) << 12)
}
#[cfg(target_arch = "loongarch64")]
pub(super) fn address(pte: usize) -> PhysAddr {
    PhysAddr::new(pte & 0x0000_ffff_ffff_f000)
}
#[cfg(target_arch = "riscv64")]
pub(super) fn leaf(pa: PhysAddr, f: F) -> usize {
    if !f.intersects(F::RWX) {
        return 1 << 9;
    }
    (pa.raw() >> 2)
        | 1
        | 16
        | 64
        | if f.contains(F::R) { 2 } else { 0 }
        | if f.contains(F::W) { 4 | 128 } else { 0 }
        | 8
}
#[cfg(target_arch = "loongarch64")]
pub(super) fn leaf(pa: PhysAddr, f: F) -> usize {
    if !f.intersects(F::RWX) {
        return 1 << 9;
    }
    pa.raw()
        | 1
        | (3 << 2)
        | (1 << 4)
        | if f.contains(F::W) { 2 | (1 << 8) } else { 0 }
        | if f.contains(F::R) { 0 } else { 1 << 61 }
}
#[cfg(target_arch = "riscv64")]
pub(super) fn flags(pte: usize) -> F {
    if pte & 1 == 0 || pte & 14 == 0 {
        return F::empty();
    }
    let mut f = F::U;
    if pte & 2 != 0 {
        f |= F::R;
    }
    if pte & 4 != 0 {
        f |= F::W;
    }
    if pte & 8 != 0 {
        f |= F::X;
    }
    f
}
#[cfg(target_arch = "loongarch64")]
pub(super) fn flags(pte: usize) -> F {
    if pte & 1 == 0 {
        return F::empty();
    }
    let mut f = F::U;
    if pte & (1 << 61) == 0 {
        f |= F::R;
    }
    if pte & 2 != 0 {
        f |= F::W;
    }
    if pte & (1 << 62) == 0 {
        f |= F::X;
    }
    f
}

// 4 KiB 软件 TLB refill（LoongArch 手册 Vol.1 §5.4/§7.5，通用路径不支持
// 大页，SAVE3 存 t1、升级 PolyHAL 须复核）。
// SAFETY: 直寻址、关中断，表页由活动空间持有，空表产生无效项，t0/t1 保存恢复，不用用户栈。
#[cfg(target_arch = "loongarch64")]
core::arch::global_asm!(
    r#"
    .section .text
    .balign 4096
    .global __ouro_tlb_refill
__ouro_tlb_refill:
    csrwr $t0, 0x8b
    csrwr $t1, 0x33
    csrrd $t0, 0x1b
    beqz $t0, 2f
    lddir $t0, $t0, 3
    beqz $t0, 2f
    lddir $t0, $t0, 1
    beqz $t0, 2f
    csrrd $t1, 0x89
    bstrpick.d $t1, $t1, 20, 13
    slli.d $t1, $t1, 4
    add.d $t0, $t0, $t1
    ld.d $t1, $t0, 0
    bstrins.d $t1, $zero, 11, 7
    csrwr $t1, 0x8c
    ld.d $t1, $t0, 8
    bstrins.d $t1, $zero, 11, 7
    csrwr $t1, 0x8d
    b 3f
2:
    csrwr $zero, 0x8c
    csrwr $zero, 0x8d
3:
    tlbfill
    csrrd $t0, 0x8b
    csrrd $t1, 0x33
    ertn
"#
);
#[cfg(target_arch = "loongarch64")]
pub(super) fn install_refill() {
    extern "C" {
        fn __ouro_tlb_refill();
    }
    let entry = __ouro_tlb_refill as usize & 0x0000_ffff_ffff_ffff;
    // SAFETY: 入口是镜像内 4 KiB 对齐的持久汇编代码；仅更换本核 refill 向量。
    unsafe {
        core::arch::asm!("csrwr {}, 0x88", inout(reg) entry => _);
    }
}
