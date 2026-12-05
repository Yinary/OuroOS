//! 页表硬件适配：Sv39 与 LoongArch 三层 4 KiB 页表的 PTE 编码、切换
//! 与 TLB refill 集中于此。LoongArch NR/NX 位值（61/62）经 Linux
//! pgtable-bits.h 核对。NX 决策与 refill 实现依据见 docs/ostd-contracts.md §1/§2。
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

#[cfg(target_arch = "riscv64")]
use polyhal::pagetable::PAGE_SIZE;
use polyhal::{
    pagetable::{MappingFlags as F, PageTable, TLB},
    PhysAddr,
};

/// 硬件 ASID 上限（0 表示未启用或不支持 ASID，退回全量刷新）。
static ASID_MAX: AtomicUsize = AtomicUsize::new(0);
/// 下一个待分配的硬件 ASID（1..=ASID_MAX；0 保留给内核根表）。
static ASID_NEXT: AtomicUsize = AtomicUsize::new(1);
/// ASID 代际号：每次 ASID 回卷并整表刷除用户 TLB 后递增。
static ASID_GEN: AtomicU64 = AtomicU64::new(1);

/// 探测并初始化硬件 ASID 支持（以及 LA64 软件 TLB refill 向量）。
/// 须在单核启动期 `kernel_pt::init()` 与 `kstack::init_window()` 之后调用一次。
pub(super) fn init_asid() {
    #[cfg(target_arch = "loongarch64")]
    {
        install_refill();
        // LoongArch64 CSR.ASID (0x18) 提供 10 位 ASID（1..=1023），0 留给内核根表。
        // SAFETY: 启动期单核独占修改 ASID CSR，归零为内核保留值 0。
        unsafe {
            core::arch::asm!("csrwr $r0, 0x18", options(nostack));
        }
        ASID_MAX.store(1023, Ordering::Relaxed);
    }
    #[cfg(target_arch = "riscv64")]
    {
        // 按 RISC-V 特权规范探测 satp.ASID 位宽：写入全 1 ASID 读回有效掩码再恢复原值。
        // 内核映射已置 Global (G=1)，变更 ASID 不影响当前内核取指与访存。
        let orig: usize;
        let readback: usize;
        // SAFETY: 仅修改本核 satp 的 ASID 位段并立即恢复原值，核内页表均为全局映射。
        unsafe {
            core::arch::asm!("csrr {}, satp", out(reg) orig, options(nomem, nostack));
            let probe = orig | (0xffffusize << 44);
            core::arch::asm!("csrw satp, {}", in(reg) probe, options(nostack));
            core::arch::asm!("csrr {}, satp", out(reg) readback, options(nomem, nostack));
            core::arch::asm!("csrw satp, {}", in(reg) orig, options(nostack));
        }
        let max = (readback >> 44) & 0xffff;
        ASID_MAX.store(max, Ordering::Relaxed);
    }
}

/// 硬件 ASID 切换是否已启用。
#[inline]
pub fn asid_enabled() -> bool {
    ASID_MAX.load(Ordering::Relaxed) > 0
}

/// 当前 ASID 代际号。
#[inline]
pub fn current_asid_gen() -> u64 {
    ASID_GEN.load(Ordering::Relaxed)
}

/// 读取当前硬件活动 ASID。
#[inline]
pub(super) fn current_asid() -> u16 {
    #[cfg(target_arch = "riscv64")]
    {
        let satp: usize;
        // SAFETY: 只读 CSR satp，无副作用。
        unsafe { core::arch::asm!("csrr {}, satp", out(reg) satp, options(nomem, nostack)) };
        ((satp >> 44) & 0xffff) as u16
    }
    #[cfg(target_arch = "loongarch64")]
    {
        let asid: usize;
        // SAFETY: 只读 CSR.ASID (0x18)，无副作用。
        unsafe { core::arch::asm!("csrrd {}, 0x18", out(reg) asid, options(nomem, nostack)) };
        (asid & 0x3ff) as u16
    }
}

/// 分配一个新的 `(asid, gen)`；耗尽时批量刷除所有非全局用户 TLB 并递增代际号。
pub(super) fn alloc_asid() -> (u16, u64) {
    let max = ASID_MAX.load(Ordering::Relaxed);
    if max == 0 {
        return (0, 0);
    }
    let next = ASID_NEXT.load(Ordering::Relaxed);
    if next <= max {
        ASID_NEXT.store(next + 1, Ordering::Relaxed);
        return (next as u16, ASID_GEN.load(Ordering::Relaxed));
    }
    // ASID 回卷：清除所有非全局（用户）TLB 项，再从 ASID 1 重新分配。
    #[cfg(target_arch = "riscv64")]
    TLB::flush_all();
    #[cfg(target_arch = "loongarch64")]
    // SAFETY: invtlb 0x03 清除全部 G=0 用户 TLB 项，保留内核映射。
    unsafe {
        core::arch::asm!("dbar 0; invtlb 0x03, $r0, $r0", options(nostack));
    }
    let gen = ASID_GEN.fetch_add(1, Ordering::Relaxed) + 1;
    ASID_NEXT.store(2, Ordering::Relaxed);
    (1, gen)
}

/// 单次选择性按页刷新 TLB 的最大页数阈值；超过此值改为整表/按 ASID 刷新以避免过多栅栏指令。
pub(super) const TLB_FLUSH_BATCH: usize = 16;

/// 无堆分配的批量 TLB 刷新收集器：
/// - 0 页：无操作；
/// - 1..=16 页且未请求整表刷新：按 `(asid, va)` 执行选择性刷新；
/// - 超过 16 页或释放了页表页：合并为单次按 ASID 或整表刷新。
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

    #[allow(dead_code)]
    pub(super) fn flush(self) {
        if self.full {
            TLB::flush_all();
        } else if self.len > 0 {
            flush_tlb_pages(&self.addrs[..self.len]);
        }
    }

    pub(super) fn flush_for_asid(self, asid: u16) {
        if self.full {
            flush_asid(asid);
        } else if self.len > 0 {
            flush_asid_pages(asid, &self.addrs[..self.len]);
        }
    }
}

/// 刷新单个 ASID 的全部用户 TLB 项（`asid == 0` 退回整表刷新）。
pub(super) fn flush_asid(asid: u16) {
    if asid == 0 {
        TLB::flush_all();
        return;
    }
    #[cfg(target_arch = "riscv64")]
    // SAFETY: sfence.vma x0, asid 仅失效指定 ASID 的非全局 TLB 项，不访存。
    unsafe {
        core::arch::asm!(
            "sfence.vma x0, {asid}",
            asid = in(reg) (asid as usize),
            options(nostack),
        );
    }
    #[cfg(target_arch = "loongarch64")]
    // SAFETY: dbar 0 后 invtlb 0x04 仅失效 G=0 且匹配 asid 的 TLB 项。
    unsafe {
        core::arch::asm!(
            "dbar 0; invtlb 0x04, {asid}, $r0",
            asid = in(reg) (asid as usize),
            options(nostack),
        );
    }
}

/// 对指定 ASID 的少量已修改虚拟页执行选择性按 `(asid, va)` 刷新。
pub(super) fn flush_asid_pages(asid: u16, vas: &[usize]) {
    if vas.is_empty() {
        return;
    }
    if asid == 0 {
        flush_tlb_pages(vas);
        return;
    }
    #[cfg(target_arch = "riscv64")]
    for &va in vas {
        // SAFETY: sfence.vma va, asid 仅失效目标 (asid, va) 对应的 TLB 项。
        unsafe {
            core::arch::asm!(
                "sfence.vma {va}, {asid}",
                va = in(reg) va,
                asid = in(reg) (asid as usize),
                options(nostack),
            );
        }
    }
    #[cfg(target_arch = "loongarch64")]
    {
        // SAFETY: 单次 dbar 0 保证先前页表写入对页表遍历可见，随后按 (asid, va) 失效目标项。
        unsafe { core::arch::asm!("dbar 0", options(nostack)) };
        for &va in vas {
            unsafe {
                core::arch::asm!(
                    "invtlb 0x05, {asid}, {va}",
                    asid = in(reg) (asid as usize),
                    va = in(reg) va,
                    options(nostack),
                );
            }
        }
    }
}

/// 对少量已修改虚拟页执行选择性按 VA 刷新（含全局项 / ASID=0）。
pub(super) fn flush_tlb_pages(vas: &[usize]) {
    if vas.is_empty() {
        return;
    }
    #[cfg(target_arch = "riscv64")]
    for &va in vas {
        // SAFETY: sfence.vma rs1=va, rs2=x0 按单页 VA 刷本核 TLB（含全局页与所有 ASID），不访存。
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

/// 刷新内核共享窗口（如内核栈）连续 `pages` 个 4 KiB 页对应的 TLB 项。
pub(super) fn flush_tlb_range(start: usize, pages: usize) {
    if pages == 0 {
        return;
    }
    #[cfg(target_arch = "loongarch64")]
    {
        // 内核栈窗口与不映射 guard 相邻，LoongArch 双页项可能非全局且曾被任意 ASID 填入；
        // 仅在非池化内核栈分配/释放时调用，直接整表刷新保证所有 ASID 均可见变更。
        let _ = (start, pages);
        TLB::flush_all();
    }
    #[cfg(target_arch = "riscv64")]
    {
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
}

pub(super) fn current() -> usize {
    PageTable::current().root().raw()
}

/// 使用已分配的硬件 ASID 切换页表（免全量 TLB 刷新）。
/// 调用方保证 `root` 有效且 `asid` 属于当前代际（或 0 表示内核根表）。
#[inline]
pub(super) fn switch_with_asid(root: usize, asid: u16) {
    // SAFETY: 页表层持有 root 的页所有权；RV 复制了内核高半区，LA 保留 DMW。
    // 不同地址空间以唯一 ASID 隔离 TLB，因此切换无需刷除其余进程的 TLB 项。
    unsafe {
        #[cfg(target_arch = "riscv64")]
        core::arch::asm!(
            "csrw satp, {}",
            in(reg) ((8usize << 60) | ((asid as usize) << 44) | (root >> 12)),
            options(nostack),
        );
        #[cfg(target_arch = "loongarch64")]
        {
            core::arch::asm!("csrwr {}, 0x19", inout(reg) root => _, options(nostack));
            core::arch::asm!("csrwr {}, 0x18", inout(reg) (asid as usize) => _, options(nostack));
        }
    }
}

/// 快路径按缓存的 `(root, asid)` 激活用户页表（要求调用方已校验 `asid_gen == current_asid_gen()`）。
#[inline]
pub fn activate_cached_pt(root: usize, asid: u16) {
    if current() != root || current_asid() != asid {
        if asid != 0 || asid_enabled() {
            switch_with_asid(root, asid);
        } else {
            switch(root);
        }
    }
}

/// 启动阶段或无 ASID 回退路径的页表切换（写入 ASID=0 并全量刷 TLB）。
pub(super) fn switch(root: usize) {
    #[cfg(target_arch = "loongarch64")]
    install_refill();
    // SAFETY: 页表层持有 root 的页所有权；RV 复制了内核半区，LA 保留 DMW。
    unsafe {
        #[cfg(target_arch = "riscv64")]
        core::arch::asm!("csrw satp, {}", in(reg) ((8usize << 60) | (root >> 12)));
        #[cfg(target_arch = "loongarch64")]
        {
            core::arch::asm!("csrwr {}, 0x19", inout(reg) root => _);
            core::arch::asm!("csrwr $r0, 0x18");
        }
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
