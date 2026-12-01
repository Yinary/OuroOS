//! 内核直映页表与直映区硬化：
//! - rv：启动期细化镜像权限（text RX / rodata R / data RW），镜像后直映 RAM
//!   全部去可执行位（RW），低位 MMIO 仅映射 Goldfish RTC 页以撤除物理零页映射；
//! - la：内核直映由 DMW 承担（无硬件页级去 X 位），在 `Reserved::NullPage`
//!   （直映基址 `pa = 0`）布设哨兵字；
//! - 双架构：在位于 `.bss.bstack` 的启动/idle 栈底布设哨兵字，运行期与退出时校验。
// SAFETY（本模块全部 unsafe 函数共享）：仅启动单线程阶段、旧页表
// 活跃时调用；表页由帧分配器返回且已清零，经 pa|VIRT 别名窗口访问。

use core::sync::atomic::{AtomicBool, Ordering};

use polyhal::consts::VIRT_ADDR_START;
#[cfg(target_arch = "riscv64")]
use polyhal::{mem::get_mem_areas, PhysAddr};

#[cfg(target_arch = "riscv64")]
use super::{arch, frame};

/// 直映基址与启动/idle 栈底哨兵字（64 字节）。
const CANARY_WORDS: [u64; 8] = [
    0x4f55_524f_4341_4e30,
    0xa55a_5aa5_dead_beef,
    0x4f55_524f_4341_4e32,
    0x5aa5_a55a_cafe_babe,
    0x4f55_524f_4341_4e34,
    0xf00d_face_0bad_c0de,
    0x4f55_524f_4341_4e36,
    0x1337_4242_9988_7766,
];

static CANARIES_INSTALLED: AtomicBool = AtomicBool::new(false);
#[cfg(target_arch = "loongarch64")]
static NULL_PAGE_CANARY_INSTALLED: AtomicBool = AtomicBool::new(false);

// Sv39 PTE 标志位（仅 rv 填表使用）
#[cfg(target_arch = "riscv64")]
mod pte {
    pub const V: u64 = 1;
    pub const R: u64 = 1 << 1;
    pub const W: u64 = 1 << 2;
    pub const X: u64 = 1 << 3;
    pub const G: u64 = 1 << 5;
    pub const A: u64 = 1 << 6;
    pub const D: u64 = 1 << 7;
}
#[cfg(target_arch = "riscv64")]
use pte::*;

#[cfg(target_arch = "riscv64")]
const ENTRIES: usize = 512;
#[cfg(target_arch = "riscv64")]
const PAGE_SIZE: usize = 0x1000;
#[cfg(target_arch = "riscv64")]
const LARGE_PAGE: usize = 0x20_0000;
#[cfg(target_arch = "riscv64")]
const GIB: usize = 1 << 30;
#[cfg(target_arch = "riscv64")]
const RV_GOLDFISH_RTC_PA: usize = 0x10_1000;

/// 替换启动页表并安装直映区硬化哨兵。须在帧分配器初始化之后、第一个用户地址空间创建之前调用。
pub fn init() {
    #[cfg(target_arch = "riscv64")]
    // SAFETY: 仅在启动单核阶段调用，此时旧启动页表仍活跃，帧分配器已就绪。
    unsafe {
        init_rv();
    }
    // SAFETY: 启动单核阶段调用；bstack 底部远低于当前栈指针，la 零页已由 region 保留。
    unsafe {
        install_canaries();
    }
    #[cfg(target_arch = "riscv64")]
    log::info!(
        "mm: kernel direct-map hardened (W^X, non-exec RAM, null direct-map unmapped, boot-stack canary)"
    );
    #[cfg(target_arch = "loongarch64")]
    log::info!("mm: kernel direct-map hardened (DMW null-page & boot-stack canaries, kstack NX)");
}

/// 校验直映基址（la 零页）与启动/idle 栈底哨兵是否完好，遭破坏立即 panic。
pub fn verify_canaries() {
    if !CANARIES_INSTALLED.load(Ordering::Acquire) {
        return;
    }
    extern "C" {
        fn bstack();
    }
    // SAFETY: `bstack` 为链接器保留的 `.bss.bstack` 起始地址且已按 8 字节对齐，
    // 底部 64 字节专作哨兵字，采用 volatile 读校验。
    unsafe {
        verify_words(bstack as usize as *const u64, "boot/idle stack base");
    }
    #[cfg(target_arch = "loongarch64")]
    if NULL_PAGE_CANARY_INSTALLED.load(Ordering::Acquire) {
        // SAFETY: 经 `region::has_reserved_null_page()` 确认物理零页为 FDT RAM 保留页，
        // 位于 DMW1 直映基址，未分配给任何子系统，底部 64 字节专作哨兵字。
        unsafe {
            verify_words(VIRT_ADDR_START as *const u64, "direct-map base (NullPage)");
        }
    }
}

/// 安装启动/idle 栈底哨兵（双架构）与直映基址零页哨兵（la DMW）。
// SAFETY: 仅在启动单核阶段调用一次，且先校验当前栈指针远高于 `bstack` 底部。
unsafe fn install_canaries() {
    extern "C" {
        fn bstack();
        fn bstack_top();
    }
    let base = bstack as usize;
    let top = bstack_top as usize;
    let sp_probe = 0usize;
    let sp_approx = (&sp_probe as *const usize) as usize;
    assert!(
        top > base + 0x2000 && sp_approx > base + 0x1000 && base % 8 == 0,
        "bstack layout invalid for base canary: base={:#x} top={:#x} sp={:#x}",
        base,
        top,
        sp_approx
    );
    // SAFETY: `base` 位于 `.bss.bstack` 底部且已断言低于当前活动栈帧至少 4 KiB。
    unsafe {
        write_words(base as *mut u64);
    }
    #[cfg(target_arch = "loongarch64")]
    if super::region::has_reserved_null_page() {
        // SAFETY: 物理 0x0..0x1000 为 FDT RAM 中由 region 独占保留的 NullPage，
        // 通过 DMW1 基址 `VIRT_ADDR_START` 写入 64 字节哨兵字。
        unsafe {
            write_words(VIRT_ADDR_START as *mut u64);
        }
        NULL_PAGE_CANARY_INSTALLED.store(true, Ordering::Release);
    }
    CANARIES_INSTALLED.store(true, Ordering::Release);
    verify_canaries();
}

// SAFETY: `ptr` 必须 8 字节对齐且指向至少 64 字节可写保留内存。
unsafe fn write_words(ptr: *mut u64) {
    for (i, &word) in CANARY_WORDS.iter().enumerate() {
        // SAFETY: 调用方保证 `[ptr, ptr + 8)` 有效可写。
        unsafe { ptr.add(i).write_volatile(word) };
    }
}

// SAFETY: `ptr` 必须 8 字节对齐且指向至少 64 字节可读保留内存。
unsafe fn verify_words(ptr: *const u64, label: &str) {
    for (i, &want) in CANARY_WORDS.iter().enumerate() {
        // SAFETY: 调用方保证 `[ptr, ptr + 8)` 有效可读。
        let got = unsafe { ptr.add(i).read_volatile() };
        assert_eq!(
            got, want,
            "{} canary corrupted at word {} (got {:#018x}, expected {:#018x})",
            label, i, got, want
        );
    }
}

/// 启动粗页表（BOOT_PT）物理地址，切换后保留用于诊断与回切。
#[cfg(target_arch = "riscv64")]
static BOOT_PT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

// SAFETY: 启动单线程阶段调用；此刻运行于旧页表，别名窗口与链接符号可达。
#[cfg(target_arch = "riscv64")]
unsafe fn init_rv() {
    extern "C" {
        fn stext();
        fn etext();
        fn _sdata();
        fn _end();
    }
    // 链接符号转物理地址，data 起点向下页对齐
    let va2pa = |v: usize| v & !VIRT_ADDR_START;
    let text = va2pa(stext as usize);
    let ro_end = va2pa(etext as usize);
    let data = va2pa(_sdata as usize) & !(PAGE_SIZE - 1);
    let image_end = va2pa(_end as usize);
    assert!(text <= ro_end && ro_end <= data && data <= image_end);
    let ram_top = get_mem_areas().map(|&(a, s)| a + s).max().unwrap();

    let root = frame::frame_alloc(1).expect("kernel page table: OOM");
    let img_l1 = frame::frame_alloc(1).expect("kernel page table: OOM");
    let img_base = text & !(LARGE_PAGE - 1);
    let img_end = image_end.div_ceil(LARGE_PAGE) * LARGE_PAGE;
    // 断言镜像不跨 GiB 边界
    assert!(img_base >> 30 == (img_end - 1) >> 30);

    // 镜像区每 2 MiB 一张 L0
    let l0_count = (img_end - img_base) / LARGE_PAGE;
    let mut l0s = alloc::vec::Vec::with_capacity(l0_count);
    for _ in 0..l0_count {
        l0s.push(frame::frame_alloc(1).expect("kernel page table: OOM"));
    }

    // 填镜像所在 GiB 的 L1
    for (slot, l0) in l0s.iter().enumerate() {
        let base = img_base + slot * LARGE_PAGE;
        fill_l0(l0, base, text, ro_end, data);
        write_table(&img_l1, (base >> 21) & 0x1ff, l0.raw());
    }
    // 镜像前：OpenSBI/DTB 区，只读
    let gi_base = img_base & !(GIB - 1);
    for pa in (gi_base..img_base).step_by(LARGE_PAGE) {
        write_leaf(&img_l1, (pa >> 21) & 0x1ff, pa, V | R | A | D | G);
    }
    // 镜像后至 RAM 顶：不可执行 RW 大页
    fill_large_leaves(&img_l1, img_end, ram_top.min(gi_base + GIB));

    // 填根表
    write_table(&root, 256 + (gi_base >> 30), img_l1.raw());
    fill_root_tail(&root, gi_base + GIB, ram_top);

    // QEMU virt 的 MMIO 设备区，只有内核可读写（不可执行）：
    // 低位 2 MiB 拆为 4 KiB L0，仅映射 Goldfish RTC（0x101000），保留物理零页
    // （VIRT_ADDR_START + 0）不映射以拦截空物理地址直映解引用；VirtIO 槽
    // 0x1000_0000 起用 2 MiB 大页。
    let io_l1 = frame::frame_alloc(1).expect("kernel MMIO table: OOM");
    let low_io_l0 = frame::frame_alloc(1).expect("kernel low MMIO table: OOM");
    write_leaf(
        &low_io_l0,
        (RV_GOLDFISH_RTC_PA >> 12) & 0x1ff,
        RV_GOLDFISH_RTC_PA,
        V | R | W | A | D | G,
    );
    write_table(&io_l1, 0, low_io_l0.raw());
    write_leaf(
        &io_l1,
        0x1000_0000 >> 21,
        0x1000_0000,
        V | R | W | A | D | G,
    );
    for pa in [0x0c00_0000, 0x0c20_0000] {
        write_leaf(&io_l1, pa >> 21, pa, V | R | W | A | D | G);
    }
    write_table(&root, 256, io_l1.raw());

    // 切换前软件走表自检
    let va = |pa: usize| pa | VIRT_ADDR_START;
    let check = |pa: usize, want_flags: u64| {
        let pte = leaf_at(root, va(pa)).unwrap_or_else(|| panic!("kpt: unmapped {:#x}", pa));
        assert_eq!(pte & 0x3FF, want_flags, "kpt: flags @ {:#x}", pa);
        pte
    };
    // 镜像段：4K 叶子，物理地址应精确回读；镜像后直映 RAM 严格去 X
    for (pa, want) in [
        (text, V | R | X | A | D | G),
        (ro_end, V | R | A | D | G),
        (data, V | R | W | A | D | G),
        (image_end, V | R | W | A | D | G),
    ] {
        let pte = check(pa, want);
        assert_eq!(((pte >> 10) << 12) as usize, pa, "kpt: pa @ {:#x}", pa);
    }
    // 校验镜像后全部直映大页均无 X 权限
    for pa in (img_end..ram_top).step_by(LARGE_PAGE) {
        let pte = leaf_at(root, va(pa)).unwrap_or_else(|| panic!("kpt: unmapped {:#x}", pa));
        assert_eq!(
            pte & X,
            0,
            "kpt: direct-map RAM must not be executable @ {:#x}",
            pa
        );
        assert_eq!(
            pte & (V | R | W),
            V | R | W,
            "kpt: direct-map RAM flags @ {:#x}",
            pa
        );
    }
    // 大页区、MMIO 与无效区
    check(ram_top - PAGE_SIZE, V | R | W | A | D | G);
    for pa in [0x0c00_0000, 0x0c20_0000] {
        check(pa, V | R | W | A | D | G);
    }
    check(0x1000_0000, V | R | W | A | D | G); // MMIO
    check(RV_GOLDFISH_RTC_PA, V | R | W | A | D | G); // Goldfish RTC
    assert_eq!(leaf_at(root, va(0)), None); // 直映物理零页不映射
    assert_eq!(leaf_at(root, text), None); // 无恒等窗口

    BOOT_PT.store(arch::current(), core::sync::atomic::Ordering::Relaxed);
    // SAFETY: root 为有效 Sv39 根表，高半区映射与当前执行地址一致；
    // arch::switch 内部写 satp 并全量刷 TLB，切换后取指立即走新表。
    arch::switch(root.raw());
}

/// 填一张 L0：页粒度按段权限划分，超出镜像的直映数据页严格去可执行位（RW）。
// SAFETY: l0 指向本函数独占的已清零表页。
#[cfg(target_arch = "riscv64")]
unsafe fn fill_l0(l0: &PhysAddr, base: usize, text: usize, ro_end: usize, data: usize) {
    for i in 0..ENTRIES {
        let pa = base + i * PAGE_SIZE;
        let flags = if pa < text || pa >= ro_end && pa < data {
            V | R | A | D | G
        } else if pa < ro_end {
            V | R | X | A | D | G
        } else {
            // .data/.bss 与镜像后的直映 RAM 均严格只读可写、不可执行（W^X）
            V | R | W | A | D | G
        };
        write_leaf(l0, i, pa, flags);
    }
}

/// 用 2 MiB 不可执行叶子填满 [start, end)。
// SAFETY: l1 指向本函数独占的已清零表页。
#[cfg(target_arch = "riscv64")]
unsafe fn fill_large_leaves(l1: &PhysAddr, start: usize, end: usize) {
    for pa in (start..end).step_by(LARGE_PAGE) {
        write_leaf(l1, (pa >> 21) & 0x1ff, pa, V | R | W | A | D | G);
    }
}

/// RAM 超出镜像 GiB 的部分：整 GiB 用 1 GiB 不可执行叶子，尾部 GiB 用 2 MiB 不可执行叶子。
// SAFETY: root 独占；尾部 L1 为新分配的已清零页。
#[cfg(target_arch = "riscv64")]
unsafe fn fill_root_tail(root: &PhysAddr, start: usize, ram_top: usize) {
    let mut pa = start;
    while pa < ram_top {
        let idx = 256 + (pa >> 30);
        if pa + GIB <= ram_top {
            write_leaf(root, idx, pa, V | R | W | A | D | G);
            pa += GIB;
        } else {
            let l1 = frame::frame_alloc(1).expect("kernel page table: OOM");
            fill_large_leaves(&l1, pa, ram_top);
            write_table(root, idx, l1.raw());
            pa = ram_top;
        }
    }
}

/// 软件走表：返回命中的叶子 PTE（大页或 4K 页）。
// SAFETY: root 及下级表页均为已填好的有效表，索引由 9 位页号截断。
#[cfg(target_arch = "riscv64")]
unsafe fn leaf_at(root: PhysAddr, va: usize) -> Option<u64> {
    let mut pte = read_pte(&root, (va >> 30) & 0x1ff);
    for shift in [21, 12] {
        if pte & V == 0 {
            return None;
        }
        if pte & (R | W | X) != 0 {
            return Some(pte);
        }
        pte = read_pte(
            &PhysAddr::new(((pte >> 10) << 12) as usize),
            (va >> shift) & 0x1ff,
        );
    }
    (pte & V != 0).then_some(pte)
}

/// 写叶子表项：pa 右移 2 位即 ppn << 10。
// SAFETY: table 指向独占表页，idx < 512。
#[cfg(target_arch = "riscv64")]
unsafe fn write_leaf(table: &PhysAddr, idx: usize, pa: usize, flags: u64) {
    pte_slot(table, idx).write_volatile(((pa as u64) >> 2) | flags);
}

/// 写下一级表指针项。
// SAFETY: table 指向独占表页，idx < 512。
#[cfg(target_arch = "riscv64")]
unsafe fn write_table(table: &PhysAddr, idx: usize, next: usize) {
    pte_slot(table, idx).write_volatile(((next as u64) >> 2) | V);
}

/// 读取表项。
// SAFETY: table 为有效表页，idx < 512。
#[cfg(target_arch = "riscv64")]
unsafe fn read_pte(table: &PhysAddr, idx: usize) -> u64 {
    pte_slot(table, idx).read_volatile()
}

/// 表项槽地址：经高位别名窗口访问物理页。
#[cfg(target_arch = "riscv64")]
unsafe fn pte_slot(table: &PhysAddr, idx: usize) -> *mut u64 {
    // SAFETY: 页由帧分配器返回且已清零；启动阶段单线程，无并发访问。
    unsafe { ((table.raw() | VIRT_ADDR_START) as *mut u64).add(idx) }
}
