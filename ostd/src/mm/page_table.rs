//! 可失败的用户页表：根与中间表页有唯一所有权；仅管理用户低半区
//! （rv 复制内核高半根项，两架构均共享内核栈窗口根项；la 直映走 DMW）。
use super::{
    arch,
    frame::{FrameError, OwnedFrame},
    kstack::WINDOW_ROOT_INDEX,
};
use alloc::vec::Vec;
use core::cell::Cell;
use polyhal::{
    consts::VIRT_ADDR_START,
    pagetable::{MappingFlags, PAGE_SIZE},
    PhysAddr,
};

/// 经 `UserPageTable::translate_user` 校验后的用户物理页凭证（字段私有，外部不可伪造）。
/// 持有该凭证时保证目标页已映射到用户空间，所有字节拷贝按单页边界与权限位校验。
#[derive(Clone, Copy)]
pub struct UserPhys {
    addr: PhysAddr,
    flags: MappingFlags,
}

impl UserPhys {
    /// 返回已翻译的用户物理地址（含页内偏移）。
    pub fn addr(self) -> PhysAddr {
        self.addr
    }

    /// 返回当前硬件叶表项的权限位。
    pub fn flags(self) -> MappingFlags {
        self.flags
    }

    /// 从用户物理页的 `offset` 处读取 `dst.len()` 字节到内核缓冲区（不跨页）。
    pub fn copy_from(self, offset: usize, dst: &mut [u8]) -> bool {
        if !self.flags.contains(MappingFlags::U)
            || !self.flags.intersects(MappingFlags::R | MappingFlags::X)
        {
            return false;
        }
        let page_off = self.addr.raw() & (PAGE_SIZE - 1);
        let Some(end) = page_off
            .checked_add(offset)
            .and_then(|v| v.checked_add(dst.len()))
        else {
            return false;
        };
        if end > PAGE_SIZE {
            return false;
        }
        // SAFETY: `UserPhys` 仅由 `UserPageTable::translate_user` 为带 U 且可读/可执行的用户页构造，
        // `page_off + offset + dst.len() <= PAGE_SIZE` 保证不跨页边界，直映源地址与内核 `dst` 不重叠。
        unsafe {
            core::ptr::copy_nonoverlapping(
                ((self.addr.raw() + offset) | VIRT_ADDR_START) as *const u8,
                dst.as_mut_ptr(),
                dst.len(),
            );
        }
        true
    }

    /// 将内核缓冲区 `src` 写入用户物理页的 `offset` 处（不跨页）。
    pub fn copy_to(self, offset: usize, src: &[u8]) -> bool {
        if !self.flags.contains(MappingFlags::U | MappingFlags::W) {
            return false;
        }
        let page_off = self.addr.raw() & (PAGE_SIZE - 1);
        let Some(end) = page_off
            .checked_add(offset)
            .and_then(|v| v.checked_add(src.len()))
        else {
            return false;
        };
        if end > PAGE_SIZE {
            return false;
        }
        // SAFETY: `UserPhys` 仅由 `UserPageTable::translate_user` 为带 U|W 的用户页构造，
        // `page_off + offset + src.len() <= PAGE_SIZE` 保证不跨页边界，内核 `src` 与直映目标不重叠。
        unsafe {
            core::ptr::copy_nonoverlapping(
                src.as_ptr(),
                ((self.addr.raw() + offset) | VIRT_ADDR_START) as *mut u8,
                src.len(),
            );
        }
        true
    }

    /// 直接从 `OwnedFrame` 的 `[src_off..src_off + len)` 拷贝至用户物理页 `dst_off` 处（免中间堆缓冲二次拷贝）。
    /// 使用 `core::ptr::copy` 容忍相同物理页重叠（如自映射文件读），且不构造共享页 Rust 引用。
    pub fn copy_from_frame(
        self,
        dst_off: usize,
        src: &OwnedFrame,
        src_off: usize,
        len: usize,
    ) -> bool {
        if !self.flags.contains(MappingFlags::U | MappingFlags::W) {
            return false;
        }
        let page_off = self.addr.raw() & (PAGE_SIZE - 1);
        let Some(dst_end) = page_off
            .checked_add(dst_off)
            .and_then(|v| v.checked_add(len))
        else {
            return false;
        };
        let Some(src_end) = src_off.checked_add(len) else {
            return false;
        };
        if dst_end > PAGE_SIZE || src_end > PAGE_SIZE {
            return false;
        }
        if len == 0 {
            return true;
        }
        // SAFETY: `self` 经 `translate_user` 校验带 U|W 且目标在单页内；`src` 持有整页有效物理内存；
        // 单核内核态用户执行流已暂停，`ptr::copy` 容忍同页重叠且不构造共享页引用。
        unsafe {
            core::ptr::copy(
                ((src.addr().raw() + src_off) | VIRT_ADDR_START) as *const u8,
                ((self.addr.raw() + dst_off) | VIRT_ADDR_START) as *mut u8,
                len,
            );
        }
        true
    }

    /// 将用户物理页 `[dst_off..dst_off + len)` 清零（供稀疏文件空洞直写用户空间使用）。
    pub fn zero_range(self, dst_off: usize, len: usize) -> bool {
        if !self.flags.contains(MappingFlags::U | MappingFlags::W) {
            return false;
        }
        let page_off = self.addr.raw() & (PAGE_SIZE - 1);
        let Some(dst_end) = page_off
            .checked_add(dst_off)
            .and_then(|v| v.checked_add(len))
        else {
            return false;
        };
        if dst_end > PAGE_SIZE {
            return false;
        }
        if len == 0 {
            return true;
        }
        // SAFETY: `self` 经 `translate_user` 校验带 U|W 且区间完全落在单页内。
        unsafe {
            core::ptr::write_bytes(
                ((self.addr.raw() + dst_off) | VIRT_ADDR_START) as *mut u8,
                0,
                len,
            );
        }
        true
    }
}

pub struct UserPageTable {
    root: OwnedFrame,
    tables: Vec<OwnedFrame>,
    kernel: usize,
    asid: Cell<u16>,
    asid_gen: Cell<u64>,
}

/// 仅限本模块构造的页表物理页凭证，保证指向已拥有的表页或启动内核根页。
#[derive(Clone, Copy)]
struct TablePa(PhysAddr);

impl TablePa {
    fn from_frame(frame: &OwnedFrame) -> Self {
        Self(frame.addr())
    }

    fn from_kernel_root(pa: usize) -> Self {
        assert_ne!(pa, 0, "kernel root must precede user spaces");
        Self(PhysAddr::new(pa))
    }

    fn from_child_pte(pte: usize) -> Self {
        Self(arch::address(pte))
    }

    fn read(self, i: usize) -> usize {
        assert!(i < 512, "page table index out of bounds");
        // SAFETY: `TablePa` 仅由 `OwnedFrame`、已初始化内核根或有效下级表项构造，
        // `i < 512` 保证位于单页 512 项范围内，且不构造页表切片引用。
        unsafe {
            ((self.0.raw() | VIRT_ADDR_START) as *const usize)
                .add(i)
                .read_volatile()
        }
    }
}

impl UserPageTable {
    fn write_entry(&mut self, table: TablePa, i: usize, value: usize) {
        assert!(i < 512, "page table index out of bounds");
        // SAFETY: `&mut self` 保证独占修改本页表拥有的表页，借用的内核高半区从不经此写入，
        // `i < 512` 保证位于单页 512 项范围内，且不构造页表切片引用。
        unsafe {
            ((table.0.raw() | VIRT_ADDR_START) as *mut usize)
                .add(i)
                .write_volatile(value);
        }
    }

    pub fn new() -> Result<Self, FrameError> {
        let root = OwnedFrame::new()?;
        let kernel = super::KERNEL_ROOT.load(core::sync::atomic::Ordering::Relaxed);
        let kernel_table = TablePa::from_kernel_root(kernel);
        let mut table = Self {
            root,
            tables: Vec::new(),
            kernel,
            asid: Cell::new(0),
            asid_gen: Cell::new(0),
        };
        let root_pa = TablePa::from_frame(&table.root);
        #[cfg(target_arch = "riscv64")]
        for i in 256..512 {
            table.write_entry(root_pa, i, kernel_table.read(i));
        }
        // 共享窗口 L1 表：后续栈映射只改该表，全部地址空间同时可见。
        let window = kernel_table.read(WINDOW_ROOT_INDEX);
        assert_ne!(window, 0, "kernel stack window root entry missing");
        table.write_entry(root_pa, WINDOW_ROOT_INDEX, window);
        Ok(table)
    }
    fn path(&self, va: usize) -> Option<(TablePa, usize)> {
        let mut pa = TablePa::from_frame(&self.root);
        for level in (1..=2).rev() {
            let pte = pa.read((va >> (12 + 9 * level)) & 511);
            if pte == 0 {
                return None;
            }
            pa = TablePa::from_child_pte(pte);
        }
        Some((pa, (va >> 12) & 511))
    }
    /// 先预备所有缺失页表页，再发布表项；任何分配失败都不会改变原表。
    pub fn map(
        &mut self,
        va: usize,
        data: PhysAddr,
        flags: MappingFlags,
    ) -> Result<(), FrameError> {
        let mut pa = TablePa::from_frame(&self.root);
        let mut missing = 0;
        for level in (1..=2).rev() {
            let pte = pa.read((va >> (12 + 9 * level)) & 511);
            if pte == 0 {
                missing = level;
                break;
            }
            pa = TablePa::from_child_pte(pte);
        }
        if missing != 0 {
            self.tables
                .try_reserve(missing)
                .map_err(|_| FrameError::OutOfMemory)?;
            let mut prepared: [Option<OwnedFrame>; 2] = [None, None];
            for frame in prepared.iter_mut().take(missing) {
                *frame = Some(OwnedFrame::new()?);
            }
            // pa 已指向首个缺项所在的表；下级新表均已清零。
            for (level, frame) in (1..=missing).rev().zip(prepared.into_iter().flatten()) {
                let next = TablePa::from_frame(&frame);
                self.tables.push(frame);
                self.write_entry(pa, (va >> (12 + 9 * level)) & 511, arch::table(next.0));
                pa = next;
            }
        }
        self.write_entry(pa, (va >> 12) & 511, arch::leaf(data, flags));
        if let Some(asid) = self.live_asid() {
            arch::flush_asid_pages(asid, &[va]);
        }
        Ok(())
    }
    pub fn translate(&self, va: usize) -> Option<(PhysAddr, MappingFlags)> {
        let (pa, i) = self.path(va)?;
        let pte = pa.read(i);
        let flags = arch::flags(pte);
        if flags.is_empty() {
            None
        } else {
            Some((PhysAddr::new(arch::address(pte).raw() + (va & 4095)), flags))
        }
    }
    /// 翻译用户态虚地址并返回带权限位的已校验物理页凭证。
    pub fn translate_user(&self, va: usize) -> Option<UserPhys> {
        let (addr, flags) = self.translate(va)?;
        if !flags.contains(MappingFlags::U) {
            return None;
        }
        Some(UserPhys { addr, flags })
    }
    /// 只更新已有表槽；PROT_NONE 保留数据页所有权，但硬件叶项清零。
    pub fn protect(&mut self, va: usize, data: PhysAddr, flags: MappingFlags) {
        if let Some((pa, i)) = self.path(va) {
            self.write_entry(pa, i, arch::leaf(data, flags));
            if let Some(asid) = self.live_asid() {
                arch::flush_asid_pages(asid, &[va]);
            }
        }
    }
    /// 批量更新一批已有驻留页的权限，按页数自适应执行选择性按页或按 ASID 刷新。
    pub fn protect_pages(&mut self, pages: impl Iterator<Item = (usize, PhysAddr, MappingFlags)>) {
        let mut last = None;
        let mut batch = arch::TlbFlushBatch::new();
        for (va, data, flags) in pages {
            let key = va >> 21;
            let table = match last {
                Some((prev, table)) if prev == key => table,
                _ => {
                    let Some((table, _)) = self.path(va) else {
                        continue;
                    };
                    last = Some((key, table));
                    table
                }
            };
            self.write_entry(table, (va >> 12) & 511, arch::leaf(data, flags));
            batch.push(va);
        }
        if let Some(asid) = self.live_asid() {
            batch.flush_for_asid(asid);
        }
    }
    /// 在返回用户态前撤销整批共享页的写权限。地址有序时可复用同一张末级表，
    /// 修改页数较少时仅按 (asid, va) 选择性刷 TLB，超过阈值再退回按 ASID 刷新。
    pub fn write_protect_pages(&mut self, pages: impl Iterator<Item = usize>) {
        let mut last = None;
        let mut batch = arch::TlbFlushBatch::new();
        for va in pages {
            let key = va >> 21;
            let table = match last {
                Some((prev, table)) if prev == key => table,
                _ => {
                    let Some((table, _)) = self.path(va) else {
                        continue;
                    };
                    last = Some((key, table));
                    table
                }
            };
            let slot = (va >> 12) & 511;
            let pte = table.read(slot);
            let flags = arch::flags(pte);
            if flags.contains(MappingFlags::W) {
                self.write_entry(
                    table,
                    slot,
                    arch::leaf(arch::address(pte), flags - MappingFlags::W),
                );
                batch.push(va);
            }
        }
        if let Some(asid) = self.live_asid() {
            batch.flush_for_asid(asid);
        }
    }
    /// 批量解除页映射并延迟合并 TLB 刷新；跨过 L0/L1 表边界或循环结束时才检查空表回收，
    /// 避免每解除一页都扫描 512+512 项。若释放了中间页表页则提升为单次按 ASID 刷新。
    pub fn unmap_pages(&mut self, pages: impl Iterator<Item = usize>) {
        let live_asid = self.live_asid();
        let mut batch = arch::TlbFlushBatch::new();
        let mut prev: Option<(usize, usize)> = None;
        for va in pages {
            if let Some((pa, i)) = self.path(va) {
                self.write_entry(pa, i, 0);
                batch.push(va);
            }
            let ri = (va >> 30) & 511;
            let mi = (va >> 21) & 511;
            if let Some((pri, pmi)) = prev {
                if pri != ri || pmi != mi {
                    self.prune_leaf(pri, pmi, &mut batch);
                    if pri != ri {
                        self.prune_middle(pri, &mut batch);
                    }
                }
            }
            prev = Some((ri, mi));
        }
        if let Some((pri, pmi)) = prev {
            self.prune_leaf(pri, pmi, &mut batch);
            self.prune_middle(pri, &mut batch);
        }
        if let Some(asid) = live_asid {
            batch.flush_for_asid(asid);
        }
    }
    pub fn unmap(&mut self, va: usize) {
        let live_asid = self.live_asid();
        let mut batch = arch::TlbFlushBatch::new();
        self.unmap_no_flush(va, &mut batch);
        if let Some(asid) = live_asid {
            batch.flush_for_asid(asid);
        }
    }
    fn unmap_no_flush(&mut self, va: usize, batch: &mut arch::TlbFlushBatch) {
        if let Some((pa, i)) = self.path(va) {
            self.write_entry(pa, i, 0);
            batch.push(va);
        }
        let ri = (va >> 30) & 511;
        let mi = (va >> 21) & 511;
        self.prune_leaf(ri, mi, batch);
        self.prune_middle(ri, batch);
    }
    fn prune_leaf(&mut self, ri: usize, mi: usize, batch: &mut arch::TlbFlushBatch) {
        let root = TablePa::from_frame(&self.root);
        let r = root.read(ri);
        if r == 0 {
            return;
        }
        let middle = TablePa::from_child_pte(r);
        let m = middle.read(mi);
        if m == 0 {
            return;
        }
        let leaf = TablePa::from_child_pte(m);
        if (0..512).all(|i| leaf.read(i) == 0) {
            self.write_entry(middle, mi, 0);
            batch.mark_full();
            self.release_table(leaf.0);
        }
    }
    fn prune_middle(&mut self, ri: usize, batch: &mut arch::TlbFlushBatch) {
        let root = TablePa::from_frame(&self.root);
        let r = root.read(ri);
        if r == 0 {
            return;
        }
        let middle = TablePa::from_child_pte(r);
        if (0..512).all(|i| middle.read(i) == 0) {
            self.write_entry(root, ri, 0);
            batch.mark_full();
            self.release_table(middle.0);
        }
    }
    fn release_table(&mut self, pa: PhysAddr) {
        if let Some(i) = self.tables.iter().position(|f| f.addr().raw() == pa.raw()) {
            self.tables.swap_remove(i);
        }
    }
    /// 若本页表在硬件 TLB 中可能存在存活项，返回需刷新的 ASID（无 ASID 模式下活跃返回 Some(0)）。
    #[inline]
    fn live_asid(&self) -> Option<u16> {
        if arch::asid_enabled() {
            let a = self.asid.get();
            if a != 0 && self.asid_gen.get() == arch::current_asid_gen() {
                Some(a)
            } else {
                None
            }
        } else {
            self.is_active().then_some(0)
        }
    }

    pub fn activate(&self) {
        let _ = self.activate_cached();
    }

    /// 激活本页表并返回可缓存的 `(root_pa, asid, asid_gen)`，供调度快路径免锁激活。
    pub fn activate_cached(&self) -> (usize, u16, u64) {
        let root = self.root.addr().raw();
        if arch::asid_enabled() {
            let cur_gen = arch::current_asid_gen();
            let asid = if self.asid.get() != 0 && self.asid_gen.get() == cur_gen {
                self.asid.get()
            } else {
                let (a, g) = arch::alloc_asid();
                self.asid.set(a);
                self.asid_gen.set(g);
                a
            };
            arch::activate_cached_pt(root, asid);
            (root, asid, self.asid_gen.get())
        } else {
            if !self.is_active() {
                arch::switch(root);
            }
            (root, 0, 0)
        }
    }

    pub fn deactivate(&self) {
        if arch::asid_enabled() {
            arch::switch_with_asid(self.kernel, 0);
        } else {
            arch::switch(self.kernel);
        }
    }

    pub fn is_active(&self) -> bool {
        if arch::current() != self.root.addr().raw() {
            return false;
        }
        if arch::asid_enabled() {
            let a = self.asid.get();
            a != 0 && self.asid_gen.get() == arch::current_asid_gen() && arch::current_asid() == a
        } else {
            true
        }
    }
}
impl Drop for UserPageTable {
    fn drop(&mut self) {
        // 在支持跨核共享之前，地址空间 !Send/!Sync 且只在创建核使用。
        if self.is_active() {
            self.deactivate();
        }
        if let Some(asid) = self.live_asid() {
            if asid != 0 {
                arch::flush_asid(asid);
            }
        }
    }
}
