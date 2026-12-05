//! 统一文件页缓存（按 `(ino, page_offset)` 经 `BTreeMap` 索引）：
//! 统一承接普通文件读缓存与 `MAP_SHARED` 文件映射共享页，支持整页装载/写回、
//! 有界 Clock 淘汰、常规文件长度缓存，以及最后一个映射释放后的写回失败重试。
#![deny(unsafe_code)]
use crate::{mm::frame::OwnedFrame, sync::DebugMutex, syscall::Errno};
use alloc::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
    vec::Vec,
};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use polyhal::PhysAddr;

/// 单页大小（字节）。
const PAGE_BYTES: usize = 4096;
/// 干净且无外部映射的读缓存页上限（4096 页 = 16 MiB），超出时按 Clock 算法 O(1) 淘汰。
const MAX_CLEAN_IDLE_PAGES: usize = 4096;
/// Ext4 延迟写回脏页上限（2048 页 = 8 MiB），达到上限时先批量刷盘，防止大文件写耗尽物理帧。
const MAX_DIRTY_WRITE_PAGES: usize = 2048;
/// 整页只读零缓冲，用于页内清零，避免分块循环与栈占用。
static ZERO_PAGE: [u8; PAGE_BYTES] = [0u8; PAGE_BYTES];

struct CacheState {
    pages: BTreeMap<(u32, usize), Arc<SharedPage>>,
    /// 干净闲置候选页的 Clock 环；配合 `SharedPage::queued` 保证每页至多入队一次。
    clean_queue: VecDeque<(u32, usize)>,
    /// 已缓存普通文件的长度快照，命中读路径时免去重复 `stat(ino)`。
    inode_sizes: BTreeMap<u32, usize>,
    /// 存在未刷盘 Ext4 延迟写回脏页的 inode 最新长度，供 `stat`/`metadata`/`writeback` 读取真实 EOF。
    dirty_ext4_sizes: BTreeMap<u32, usize>,
    /// 存在未刷盘 Ext4 延迟写回脏页的 inode 最新修改时间戳（确保 `stat` 立即可见写后 `mtime`/`ctime`）。
    dirty_ext4_mtimes: BTreeMap<u32, super::metadata::Timestamp>,
    /// 可复用整页 I/O 缓冲（懒分配一次），将整页装载与写回合并为单次后端调用。
    io_buf: Vec<u8>,
    /// 可复用整页比对缓冲（懒分配一次），供 `MAP_SHARED` 写回前整页差分使用。
    cmp_buf: Vec<u8>,
}

impl CacheState {
    const fn new() -> Self {
        Self {
            pages: BTreeMap::new(),
            clean_queue: VecDeque::new(),
            inode_sizes: BTreeMap::new(),
            dirty_ext4_sizes: BTreeMap::new(),
            dirty_ext4_mtimes: BTreeMap::new(),
            io_buf: Vec::new(),
            cmp_buf: Vec::new(),
        }
    }

    #[inline]
    fn sync_entries_count(&self) {
        PAGE_ENTRIES.store(
            self.pages.len() + self.inode_sizes.len() + self.dirty_ext4_sizes.len(),
            Ordering::Release,
        );
        DIRTY_EXT4_INODES.store(self.dirty_ext4_sizes.len(), Ordering::Release);
    }

    #[inline]
    fn has_any_page_for(&self, ino: u32) -> bool {
        self.pages
            .range((ino, 0)..=(ino, usize::MAX))
            .next()
            .is_some()
    }

    fn enqueue_clean(&mut self, key: (u32, usize), page: &Arc<SharedPage>) {
        if !page.queued.swap(true, Ordering::Relaxed) {
            if self.clean_queue.try_reserve(1).is_ok() {
                self.clean_queue.push_back(key);
            } else {
                page.queued.store(false, Ordering::Relaxed);
            }
        }
    }

    fn remove_page(&mut self, key: (u32, usize)) {
        if let Some(page) = self.pages.remove(&key) {
            page.queued.store(false, Ordering::Relaxed);
        }
        if !self.has_any_page_for(key.0) {
            self.inode_sizes.remove(&key.0);
        }
        self.sync_entries_count();
    }

    fn prune_orphan_sizes(&mut self) {
        let mut stale = Vec::new();
        for &ino in self.inode_sizes.keys() {
            if !self.has_any_page_for(ino) {
                stale.push(ino);
            }
        }
        for ino in stale {
            self.inode_sizes.remove(&ino);
        }
    }

    /// 取出懒分配的 4 KiB 缓冲；内存不足时返回空 `Vec` 供调用方退回栈上小块。
    fn take_page_buf(slot: &mut Vec<u8>) -> Vec<u8> {
        let mut buf = core::mem::take(slot);
        if buf.len() < PAGE_BYTES && buf.try_reserve_exact(PAGE_BYTES - buf.len()).is_ok() {
            buf.resize(PAGE_BYTES, 0);
        }
        buf
    }

    fn restore_page_buf(slot: &mut Vec<u8>, buf: Vec<u8>) {
        if !buf.is_empty() {
            *slot = buf;
        }
    }

    /// 按 Clock（二次机会）算法 O(1) 均摊淘汰一页干净闲置页；队列为空时回退单趟扫描。
    fn evict_one_clean(&mut self) -> bool {
        while let Some(key) = self.clean_queue.pop_front() {
            let Some(page) = self.pages.get(&key) else {
                continue;
            };
            if !page.is_valid() {
                page.queued.store(false, Ordering::Relaxed);
                if Arc::strong_count(page) == 1 {
                    self.remove_page(key);
                    return true;
                }
                continue;
            }
            if Arc::strong_count(page) > 1 || !page.is_evictable_clean() {
                page.queued.store(false, Ordering::Relaxed);
                continue;
            }
            if page.referenced.swap(false, Ordering::Relaxed)
                && self.clean_queue.try_reserve(1).is_ok()
            {
                self.clean_queue.push_back(key);
                continue;
            }
            page.queued.store(false, Ordering::Relaxed);
            self.remove_page(key);
            return true;
        }
        // 回退路径：若曾因内存紧张未能入队，扫描一次寻找可淘汰干净页，防止 OOM 回收停滞。
        let victim = self
            .pages
            .iter()
            .find(|(_, p)| Arc::strong_count(p) == 1 && (!p.is_valid() || p.is_evictable_clean()))
            .map(|(&k, _)| k);
        if let Some(key) = victim {
            self.remove_page(key);
            true
        } else {
            false
        }
    }

    /// 将干净闲置页队列控制在 `limit` 以内。
    fn trim_clean_idle(&mut self, limit: usize) {
        while self.clean_queue.len() > limit {
            if !self.evict_one_clean() {
                break;
            }
        }
    }
}

static PAGES: DebugMutex<CacheState> = DebugMutex::new("PAGES", CacheState::new());
/// `PAGES`、`inode_sizes` 与 `dirty_ext4_sizes` 当前条目总数，用于缓存为空时零锁跳过。
static PAGE_ENTRIES: AtomicUsize = AtomicUsize::new(0);
/// 当前存在未刷盘 Ext4 延迟写回数据的 inode 数量，用于 `stat`/`metadata` 零锁快路径。
static DIRTY_EXT4_INODES: AtomicUsize = AtomicUsize::new(0);
/// 当前未刷盘的 Ext4 延迟写回脏页数估算（用于触发批量刷盘限流）。
static DIRTY_WRITE_PAGES: AtomicUsize = AtomicUsize::new(0);
/// 当前驻留在统一页缓存中的 tmpfs 页数（无 mmap 映射时让 tmpfs 读写/删名零锁跳过 `PAGES`）。
static TMPFS_CACHED_PAGES: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn skip_tmpfs_cache(ino: u32) -> bool {
    super::vfs::is_tmpfs(ino) && TMPFS_CACHED_PAGES.load(Ordering::Acquire) == 0
}

/// 快速判断是否存在未刷盘的 Ext4 延迟写回数据。
#[inline]
pub(super) fn has_dirty_ext4() -> bool {
    DIRTY_EXT4_INODES.load(Ordering::Acquire) != 0
}

/// 查询存在未刷盘 Ext4 延迟写回数据时该 inode 的最新逻辑长度。
pub(super) fn dirty_ext4_size(ino: u32) -> Option<usize> {
    if !has_dirty_ext4() {
        return None;
    }
    PAGES.lock().dirty_ext4_sizes.get(&ino).copied()
}

/// 查询存在未刷盘 Ext4 延迟写回数据时该 inode 的最新长度与修改时间戳。
pub(super) fn dirty_ext4_meta(ino: u32) -> Option<(usize, Option<super::metadata::Timestamp>)> {
    if !has_dirty_ext4() {
        return None;
    }
    let state = PAGES.lock();
    let sz = *state.dirty_ext4_sizes.get(&ino)?;
    let ts = state.dirty_ext4_mtimes.get(&ino).copied();
    Some((sz, ts))
}

/// 是否有存活共享映射页或待写回脏页；调用方保证单核非抢占的检查与截断顺序。
pub(super) fn has_live(ino: u32) -> bool {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 {
        return false;
    }
    let state = PAGES.lock();
    state
        .pages
        .range((ino, 0)..=(ino, usize::MAX))
        .any(|(_, page)| page.is_valid() && (Arc::strong_count(page) > 1 || page.needs_writeback()))
}

/// 查询同一 inode/offset 是否已有驻留缓存页；不触发读取/分配。
pub fn resident(ino: u32, offset: usize) -> bool {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 {
        return false;
    }
    PAGES
        .lock()
        .pages
        .get(&(ino, offset))
        .is_some_and(|page| page.is_valid())
}

/// 当前驻留有效页缓存的 KiB 数（按 4 KiB 页计）。
pub(super) fn cached_kib() -> usize {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 {
        return 0;
    }
    PAGES.lock().pages.values().filter(|p| p.is_valid()).count() * 4
}

/// 统一文件页缓存条目：普通读缓存与 `MAP_SHARED` 映射共用同一物理页帧。
pub struct SharedPage {
    frame: OwnedFrame,
    ino: u32,
    offset: usize,
    retained: bool,
    valid: AtomicBool,
    /// `true` 表示当前内容已与后端同步，Drop 时无需写回。
    clean: AtomicBool,
    /// `true` 表示曾被显式标脏或经可写共享映射/coherent 写入。
    dirty: AtomicBool,
    /// `true` 表示该页由 `MAP_SHARED` 映射持有过，同步时需检查与后端差异。
    writable_mapped: AtomicBool,
    /// Clock 算法访问位：缓存命中时置位。
    referenced: AtomicBool,
    /// 是否已在 `clean_queue` 中登记，避免重复入队。
    queued: AtomicBool,
}

impl SharedPage {
    /// 页表映射使用的物理地址；所有权仍由缓存和映射共同持有。
    pub fn addr(&self) -> PhysAddr {
        self.frame.addr()
    }

    #[inline]
    fn touch(&self) {
        self.referenced.store(true, Ordering::Relaxed);
    }

    /// 显式标记缓存页为脏页，强制下次同步或回收时写回后端。
    pub fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::Release);
        self.clean.store(false, Ordering::Release);
        self.touch();
    }

    /// 标记缓存页曾参与可写共享映射。
    pub fn mark_writable_mapped(&self) {
        self.writable_mapped.store(true, Ordering::Release);
        self.clean.store(false, Ordering::Release);
        self.touch();
    }

    /// 将缓存页内容整页拷贝到目标物理帧（供私有文件映射写时复制拆分）。
    #[cfg(not(test))]
    pub(crate) fn copy_into(&self, dst: &OwnedFrame) {
        dst.copy_from(&self.frame);
    }

    /// 返回该页是否处于显式脏状态。
    pub fn is_dirty(&self) -> bool {
        self.dirty.load(Ordering::Acquire)
    }

    #[inline]
    fn needs_writeback(&self) -> bool {
        self.is_dirty() || self.writable_mapped.load(Ordering::Acquire)
    }

    #[inline]
    fn is_evictable_clean(&self) -> bool {
        !self.needs_writeback() && self.clean.load(Ordering::Acquire)
    }

    fn load(&self, offset: usize, out: &mut [u8]) -> Result<(), Errno> {
        self.frame.read(offset, out).map_err(|_| Errno::Invalid)
    }

    fn store(&self, offset: usize, data: &[u8]) -> Result<(), Errno> {
        self.frame.write(offset, data).map_err(|_| Errno::Invalid)
    }

    /// 仅在需要写回且内容与后端不同时写回，避免只读或干净页产生多余磁盘写。
    /// `len_override` 由持有 `PAGES` 锁的调用方传入（如 Ext4 延迟写回长度），避免锁内重入 `stat`。
    fn write_back_with(
        &self,
        len_override: Option<usize>,
        io_buf: Option<&mut [u8]>,
        cmp_buf: Option<&mut [u8]>,
    ) -> Result<(), Errno> {
        if !self.is_valid() {
            return Ok(());
        }
        if !self.needs_writeback() {
            self.mark_clean();
            return Ok(());
        }
        let len = match len_override {
            Some(l) => l,
            None => super::stat_raw(self.ino)?.1 as usize,
        };
        let count = len.saturating_sub(self.offset).min(PAGE_BYTES);
        if count == 0 {
            self.dirty.store(false, Ordering::Release);
            self.mark_clean();
            return Ok(());
        }
        let mut fallback_page = [0u8; 512];
        let mut fallback_disk = [0u8; 512];
        let page_buf: &mut [u8] = match io_buf {
            Some(b) if b.len() >= count => &mut b[..count],
            _ => &mut fallback_page,
        };
        let mut differs = self.dirty.load(Ordering::Acquire);
        if !differs {
            let disk_buf: &mut [u8] = match cmp_buf {
                Some(b) if b.len() >= page_buf.len() => &mut b[..page_buf.len()],
                _ => &mut fallback_disk,
            };
            let chunk = page_buf.len().min(disk_buf.len());
            let mut done = 0;
            while done < count {
                let k = (count - done).min(chunk);
                self.load(done, &mut page_buf[..k])?;
                disk_buf[..k].fill(0);
                let mut rdone = 0;
                while rdone < k {
                    let n = super::read_raw(
                        self.ino,
                        self.offset + done + rdone,
                        &mut disk_buf[rdone..k],
                    )?;
                    if n > k - rdone {
                        return Err(Errno::Io);
                    }
                    if n == 0 {
                        break;
                    }
                    rdone += n;
                }
                if page_buf[..k] != disk_buf[..k] {
                    differs = true;
                    break;
                }
                done += k;
            }
        }
        if !differs {
            self.mark_clean();
            return Ok(());
        }
        let mut done = 0;
        while done < count {
            let k = (count - done).min(page_buf.len());
            self.load(done, &mut page_buf[..k])?;
            let mut wdone = 0;
            while wdone < k {
                let n =
                    super::write_raw(self.ino, self.offset + done + wdone, &page_buf[wdone..k])?;
                if n == 0 || n > k - wdone {
                    return Err(Errno::Io);
                }
                wdone += n;
            }
            done += k;
        }
        self.dirty.store(false, Ordering::Release);
        self.mark_clean();
        Ok(())
    }

    fn write_back(&self) -> Result<(), Errno> {
        self.write_back_with(None, None, None)
    }

    /// 返回缓存页是否仍有效（未被截断作废）。
    pub fn is_valid(&self) -> bool {
        self.valid.load(Ordering::Acquire)
    }

    fn invalidate(&self) {
        self.valid.store(false, Ordering::Release);
        self.dirty.store(false, Ordering::Release);
        self.writable_mapped.store(false, Ordering::Release);
        self.clean.store(true, Ordering::Release);
    }

    fn mark_clean(&self) {
        self.clean.store(true, Ordering::Release);
    }

    fn zero(&self, offset: usize, count: usize) {
        let len = count.min(PAGE_BYTES.saturating_sub(offset));
        if len == 0 {
            return;
        }
        if let Err(e) = self.store(offset, &ZERO_PAGE[..len]) {
            log::error!("shared page zero failed: {:?}", e);
        }
    }
}

impl Drop for SharedPage {
    fn drop(&mut self) {
        if !self.retained {
            return;
        }
        if self.is_valid() && !self.clean.load(Ordering::Acquire) && self.needs_writeback() {
            if let Err(e) = self.write_back() {
                log::error!("shared page writeback failed: {:?}", e);
            }
        }
        if super::vfs::is_tmpfs(self.ino) {
            TMPFS_CACHED_PAGES.fetch_sub(1, Ordering::Release);
        }
        super::release_from_cache(self.ino);
    }
}

/// 淘汰指定 inode 的全部干净闲置读缓存页，释放 inode 引用以避免阻塞删名或卸载。
pub(super) fn evict_inode(ino: u32) {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 || skip_tmpfs_cache(ino) {
        return;
    }
    let mut state = PAGES.lock();
    let mut keys = Vec::new();
    for (&k, p) in state.pages.range((ino, 0)..=(ino, usize::MAX)) {
        if Arc::strong_count(p) == 1 && (!p.is_valid() || p.is_evictable_clean()) {
            keys.push(k);
        }
    }
    for k in keys {
        state.remove_page(k);
    }
    if !state.has_any_page_for(ino) {
        state.inode_sizes.remove(&ino);
        state.sync_entries_count();
    }
}

/// 淘汰全部干净闲置读缓存页（供卸载辅助卷或内存回收使用）。
pub(super) fn evict_clean() {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 {
        return;
    }
    let mut state = PAGES.lock();
    state.pages.retain(|_, p| {
        let evict = Arc::strong_count(p) == 1 && (!p.is_valid() || p.is_evictable_clean());
        if evict {
            p.queued.store(false, Ordering::Relaxed);
        }
        !evict
    });
    state.clean_queue.clear();
    state.prune_orphan_sizes();
    state.sync_entries_count();
}

/// 文件长度变化后调整缓存页：整页越过新 EOF 的失效，保留页清零新暴露/截掉区间。
pub(crate) fn resize_inode(ino: u32, old: usize, new: usize) {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 || skip_tmpfs_cache(ino) {
        return;
    }
    let mut state = PAGES.lock();
    if let Some(sz) = state.inode_sizes.get_mut(&ino) {
        *sz = new;
    }
    let mut remove_keys = Vec::new();
    for (&(id, off), page) in state.pages.range((ino, 0)..=(ino, usize::MAX)) {
        if new <= off {
            page.invalidate();
            remove_keys.push((id, off));
            continue;
        }
        if new > old {
            let begin = old.max(off);
            let stop = new.min(off + PAGE_BYTES);
            if begin < stop {
                page.zero(begin - off, stop - begin);
            }
        }
        if new < old {
            let begin = new.max(off);
            let stop = old.min(off + PAGE_BYTES);
            if begin < stop {
                page.zero(begin - off, stop - begin);
            }
        }
    }
    for key in remove_keys {
        state.remove_page(key);
    }
    state.sync_entries_count();
}

/// 截断前使某 inode 的旧缓存页失效，后续不再写回；索引立即移除。
#[allow(dead_code)] // 保留全量失效入口
pub(crate) fn invalidate_inode(ino: u32) {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 {
        return;
    }
    let mut dropped = Vec::new();
    {
        let mut state = PAGES.lock();
        let mut keys = Vec::new();
        let mut cleared_dirty = 0usize;
        for (&key, page) in state.pages.range((ino, 0)..=(ino, usize::MAX)) {
            if page.is_dirty() {
                cleared_dirty += 1;
            }
            page.invalidate();
            keys.push(key);
        }
        for key in keys {
            if let Some(p) = state.pages.remove(&key) {
                p.queued.store(false, Ordering::Relaxed);
                dropped.push(p);
            }
        }
        state.inode_sizes.remove(&ino);
        state.dirty_ext4_sizes.remove(&ino);
        state.dirty_ext4_mtimes.remove(&ino);
        if cleared_dirty > 0 {
            let _ = DIRTY_WRITE_PAGES.fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_sub(cleared_dirty))
            });
        }
        state.sync_entries_count();
    }
    drop(dropped);
}

/// 截断存在延迟写回脏页的 Ext4 inode 前，裁剪超出新长度的脏页并清零尾页剩余区间。
pub(super) fn truncate_dirty_ext4(ino: u32, new_len: usize) {
    if !has_dirty_ext4() {
        return;
    }
    let mut state = PAGES.lock();
    let Some(old_len) = state.dirty_ext4_sizes.get_mut(&ino) else {
        return;
    };
    let prev = *old_len;
    if new_len < prev {
        *old_len = new_len;
        if let Some(sz) = state.inode_sizes.get_mut(&ino) {
            *sz = new_len;
        }
        let mut drop_keys = Vec::new();
        let mut cleared_dirty = 0usize;
        for (&(id, off), page) in state.pages.range((ino, 0)..=(ino, usize::MAX)) {
            if new_len <= off {
                if page.is_dirty() {
                    cleared_dirty += 1;
                }
                page.invalidate();
                drop_keys.push((id, off));
            } else if new_len < off + PAGE_BYTES {
                let begin = new_len - off;
                page.zero(begin, PAGE_BYTES - begin);
            }
        }
        for key in drop_keys {
            state.remove_page(key);
        }
        if cleared_dirty > 0 {
            let _ = DIRTY_WRITE_PAGES.fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_sub(cleared_dirty))
            });
        }
        state.sync_entries_count();
    }
}

/// 若已删名的 Ext4 inode 仅剩页缓存自身持有引用（无用户打开描述符与 mmap 映射），
/// 直接作废并丢弃其延迟写回脏页，免去无意义的落盘写回并触发即时 inode 回收。
pub(super) fn drop_unlinked_if_cache_only(ino: u32) -> bool {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 {
        return false;
    }
    let cache_refs = {
        let state = PAGES.lock();
        let mut count = 0usize;
        for (_, page) in state.pages.range((ino, 0)..=(ino, usize::MAX)) {
            if Arc::strong_count(page) > 1 {
                return false;
            }
            if page.retained {
                count += 1;
            }
        }
        count
    };
    if cache_refs == 0 {
        return false;
    }
    if super::ext4::is_unlinked_cache_only(ino, cache_refs) {
        invalidate_inode(ino);
        return true;
    }
    false
}

/// 写回指定文件偏移范围内的驻留共享页；无外部映射时成功后可回收。
#[cfg(not(feature = "rsext4-readonly"))]
pub(crate) fn sync_span(ino: u32, offset: usize, length: usize) -> Result<(), Errno> {
    let end = offset.checked_add(length).ok_or(Errno::Invalid)?;
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 || offset == end {
        return Ok(());
    }
    let mut state = PAGES.lock();
    let len_override = state.dirty_ext4_sizes.get(&ino).copied();
    let mut io_buf = CacheState::take_page_buf(&mut state.io_buf);
    let mut cmp_buf = CacheState::take_page_buf(&mut state.cmp_buf);
    let mut drop_keys = Vec::new();
    let mut res = Ok(());
    for (&key, page) in state.pages.range((ino, offset)..(ino, end)) {
        if page.is_valid() {
            let was_dirty = page.is_dirty();
            if let Err(e) =
                page.write_back_with(len_override, Some(&mut io_buf), Some(&mut cmp_buf))
            {
                res = Err(e);
                break;
            }
            if was_dirty {
                let _ =
                    DIRTY_WRITE_PAGES.fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                        Some(cur.saturating_sub(1))
                    });
            }
            if Arc::strong_count(page) == 1 {
                page.writable_mapped.store(false, Ordering::Release);
                page.mark_clean();
                drop_keys.push(key);
            }
        }
    }
    CacheState::restore_page_buf(&mut state.io_buf, io_buf);
    CacheState::restore_page_buf(&mut state.cmp_buf, cmp_buf);
    for key in drop_keys {
        state.remove_page(key);
    }
    if !state
        .pages
        .range((ino, 0)..=(ino, usize::MAX))
        .any(|(_, p)| p.is_valid() && p.is_dirty())
    {
        state.dirty_ext4_sizes.remove(&ino);
        state.dirty_ext4_mtimes.remove(&ino);
    }
    state.sync_entries_count();
    res
}

/// 将指定 inode 的驻留共享页写回文件后端。
#[cfg(not(feature = "rsext4-readonly"))]
pub(super) fn sync_inode(ino: u32) -> Result<(), Errno> {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 {
        return Ok(());
    }
    let mut state = PAGES.lock();
    let len_override = state.dirty_ext4_sizes.get(&ino).copied();
    let mut io_buf = CacheState::take_page_buf(&mut state.io_buf);
    let mut cmp_buf = CacheState::take_page_buf(&mut state.cmp_buf);
    let mut drop_keys = Vec::new();
    let mut res = Ok(());
    for (&key, page) in state.pages.range((ino, 0)..=(ino, usize::MAX)) {
        if page.is_valid() {
            let was_dirty = page.is_dirty();
            if let Err(e) =
                page.write_back_with(len_override, Some(&mut io_buf), Some(&mut cmp_buf))
            {
                res = Err(e);
                break;
            }
            if was_dirty {
                let _ =
                    DIRTY_WRITE_PAGES.fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                        Some(cur.saturating_sub(1))
                    });
            }
            if Arc::strong_count(page) == 1 {
                page.writable_mapped.store(false, Ordering::Release);
                page.mark_clean();
                drop_keys.push(key);
            }
        }
    }
    CacheState::restore_page_buf(&mut state.io_buf, io_buf);
    CacheState::restore_page_buf(&mut state.cmp_buf, cmp_buf);
    for key in drop_keys {
        state.remove_page(key);
    }
    if res.is_ok() {
        state.dirty_ext4_sizes.remove(&ino);
        state.dirty_ext4_mtimes.remove(&ino);
    }
    state.sync_entries_count();
    res
}

/// 将所有仍被缓存持有的页写回并回收无外部引用的干净页；失败时保留脏页供后续重试。
pub(crate) fn flush(ino: Option<u32>) -> Result<(), Errno> {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 {
        return Ok(());
    }
    let mut state = PAGES.lock();
    let mut io_buf = CacheState::take_page_buf(&mut state.io_buf);
    let mut cmp_buf = CacheState::take_page_buf(&mut state.cmp_buf);
    let mut first_error = None;
    let mut drop_keys = Vec::new();
    let mut failed_inos = Vec::new();
    let range = match ino {
        Some(id) => (id, 0)..=(id, usize::MAX),
        None => (0, 0)..=(u32::MAX, usize::MAX),
    };
    for (&key, page) in state.pages.range(range) {
        if !page.is_valid() {
            if Arc::strong_count(page) == 1 {
                drop_keys.push(key);
            }
            continue;
        }
        if page.needs_writeback() {
            let was_dirty = page.is_dirty();
            let len_override = state.dirty_ext4_sizes.get(&key.0).copied();
            page.clean.store(false, Ordering::Release);
            match page.write_back_with(len_override, Some(&mut io_buf), Some(&mut cmp_buf)) {
                Ok(()) => {
                    if was_dirty {
                        let _ = DIRTY_WRITE_PAGES.fetch_update(
                            Ordering::AcqRel,
                            Ordering::Acquire,
                            |cur| Some(cur.saturating_sub(1)),
                        );
                    }
                    if Arc::strong_count(page) == 1 {
                        page.writable_mapped.store(false, Ordering::Release);
                        page.mark_clean();
                        drop_keys.push(key);
                    }
                }
                Err(e) => {
                    first_error.get_or_insert(e);
                    if !failed_inos.contains(&key.0) {
                        failed_inos.push(key.0);
                    }
                }
            }
        } else if Arc::strong_count(page) == 1 {
            drop_keys.push(key);
        }
    }
    CacheState::restore_page_buf(&mut state.io_buf, io_buf);
    CacheState::restore_page_buf(&mut state.cmp_buf, cmp_buf);
    for key in drop_keys {
        state.remove_page(key);
    }
    match ino {
        Some(id) => {
            if !failed_inos.contains(&id) {
                state.dirty_ext4_sizes.remove(&id);
                state.dirty_ext4_mtimes.remove(&id);
            }
        }
        None => {
            state
                .dirty_ext4_sizes
                .retain(|id, _| failed_inos.contains(id));
            state
                .dirty_ext4_mtimes
                .retain(|id, _| failed_inos.contains(id));
            if failed_inos.is_empty() {
                DIRTY_WRITE_PAGES.store(0, Ordering::Release);
            }
        }
    }
    if state.pages.is_empty() {
        state.clean_queue.clear();
        state.inode_sizes.clear();
    }
    state.sync_entries_count();
    first_error.map_or(Ok(()), Err)
}

/// 脏页达到上限时将延迟写回的 Ext4 脏页刷盘并转为干净读缓存，避免丢失热数据缓存。
fn flush_dirty_ext4_for_pressure() -> Result<(), Errno> {
    let mut state = PAGES.lock();
    let mut io_buf = CacheState::take_page_buf(&mut state.io_buf);
    let mut cmp_buf = CacheState::take_page_buf(&mut state.cmp_buf);
    let mut clean_keys = Vec::new();
    let mut failed_inos = Vec::new();
    let mut first_error = None;
    let dirty_inos: Vec<(u32, usize)> = state
        .dirty_ext4_sizes
        .iter()
        .map(|(&ino, &sz)| (ino, sz))
        .collect();
    for (ino, sz) in dirty_inos {
        for (&key, page) in state.pages.range((ino, 0)..=(ino, usize::MAX)) {
            if !page.is_valid() || !page.is_dirty() {
                continue;
            }
            match page.write_back_with(Some(sz), Some(&mut io_buf), Some(&mut cmp_buf)) {
                Ok(()) => {
                    let _ = DIRTY_WRITE_PAGES.fetch_update(
                        Ordering::AcqRel,
                        Ordering::Acquire,
                        |cur| Some(cur.saturating_sub(1)),
                    );
                    if Arc::strong_count(page) == 1 && !page.writable_mapped.load(Ordering::Acquire)
                    {
                        clean_keys.push(key);
                    }
                }
                Err(e) => {
                    first_error.get_or_insert(e);
                    if !failed_inos.contains(&ino) {
                        failed_inos.push(ino);
                    }
                    break;
                }
            }
        }
        if !failed_inos.contains(&ino) {
            state.dirty_ext4_sizes.remove(&ino);
            state.dirty_ext4_mtimes.remove(&ino);
        }
    }
    CacheState::restore_page_buf(&mut state.io_buf, io_buf);
    CacheState::restore_page_buf(&mut state.cmp_buf, cmp_buf);
    for key in clean_keys {
        if let Some(page) = state.pages.get(&key).cloned() {
            state.enqueue_clean(key, &page);
        }
    }
    state.trim_clean_idle(MAX_CLEAN_IDLE_PAGES);
    state.sync_entries_count();
    first_error.map_or(Ok(()), Err)
}

/// 没有外部映射时：脏页或曾可写映射页尝试写回并在成功后转入/回收；失败则保留页供 flush 重试。
pub(crate) fn release_idle(ino: u32, offset: usize) {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 {
        return;
    }
    let mut state = PAGES.lock();
    let Some(page) = state.pages.get(&(ino, offset)).cloned() else {
        return;
    };
    if !page.is_valid() {
        if Arc::strong_count(&page) == 2 {
            drop(page);
            state.remove_page((ino, offset));
        }
        return;
    }
    // 除缓存与本局部克隆外无其他引用时才处于闲置状态。
    if Arc::strong_count(&page) != 2 {
        return;
    }
    if !page.needs_writeback() {
        // 干净读映射解除后继续保留在有界 Clock 读缓存中，避免重复读盘。
        page.touch();
        state.enqueue_clean((ino, offset), &page);
        drop(page);
        state.trim_clean_idle(MAX_CLEAN_IDLE_PAGES);
        return;
    }
    let len_override = state.dirty_ext4_sizes.get(&ino).copied();
    let was_dirty = page.is_dirty();
    let mut io_buf = CacheState::take_page_buf(&mut state.io_buf);
    let mut cmp_buf = CacheState::take_page_buf(&mut state.cmp_buf);
    let ok = page
        .write_back_with(len_override, Some(&mut io_buf), Some(&mut cmp_buf))
        .is_ok();
    CacheState::restore_page_buf(&mut state.io_buf, io_buf);
    CacheState::restore_page_buf(&mut state.cmp_buf, cmp_buf);
    if ok {
        if was_dirty {
            let _ = DIRTY_WRITE_PAGES.fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_sub(1))
            });
        }
        page.writable_mapped.store(false, Ordering::Release);
        page.mark_clean();
        drop(page);
        state.remove_page((ino, offset));
    }
}

/// 仍被缓存持有的页帧数（任务退出帧守恒自检用）。
pub(crate) fn retained_frames() -> usize {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 {
        return 0;
    }
    PAGES.lock().pages.values().filter(|p| p.is_valid()).count()
}

/// 在持有 `PAGES` 锁的情况下读取一页并插入统一缓存（可选择是否允许为读缓存）。
fn load_page_locked(
    state: &mut CacheState,
    ino: u32,
    offset: usize,
    writable_mapped: bool,
) -> Result<Arc<SharedPage>, Errno> {
    if let Some(page) = state.pages.get(&(ino, offset)) {
        if page.is_valid() {
            if writable_mapped {
                page.mark_writable_mapped();
            } else {
                page.touch();
            }
            return Ok(page.clone());
        }
        state.remove_page((ino, offset));
    }
    if !writable_mapped {
        state.trim_clean_idle(MAX_CLEAN_IDLE_PAGES.saturating_sub(1));
    }
    let frame = match OwnedFrame::new() {
        Ok(f) => f,
        Err(_) => {
            // 物理页紧张时先淘汰干净闲置读缓存页再重试。
            while state.evict_one_clean() {
                if let Ok(f) = OwnedFrame::new() {
                    return insert_fresh_page(state, ino, offset, writable_mapped, f);
                }
            }
            return Err(Errno::NoMem);
        }
    };
    insert_fresh_page(state, ino, offset, writable_mapped, frame)
}

fn insert_fresh_page(
    state: &mut CacheState,
    ino: u32,
    offset: usize,
    writable_mapped: bool,
    frame: OwnedFrame,
) -> Result<Arc<SharedPage>, Errno> {
    let mut page = crate::fs::try_arc(SharedPage {
        frame,
        ino,
        offset,
        retained: false,
        valid: AtomicBool::new(true),
        clean: AtomicBool::new(!writable_mapped),
        dirty: AtomicBool::new(false),
        writable_mapped: AtomicBool::new(writable_mapped),
        referenced: AtomicBool::new(false),
        queued: AtomicBool::new(false),
    })?;
    let mut io_buf = CacheState::take_page_buf(&mut state.io_buf);
    let read_res = if io_buf.len() >= PAGE_BYTES {
        let mut done = 0;
        let mut res = Ok(());
        while done < PAGE_BYTES {
            match super::read_raw(ino, offset + done, &mut io_buf[done..PAGE_BYTES]) {
                Ok(n) if n > PAGE_BYTES - done => {
                    res = Err(Errno::Io);
                    break;
                }
                Ok(0) => break,
                Ok(n) => {
                    done += n;
                    if n < PAGE_BYTES - (done - n) {
                        // 短读代表到达 EOF 或后端单次返回；继续探查直至 0 或满页。
                        continue;
                    }
                }
                Err(e) => {
                    res = Err(e);
                    break;
                }
            }
        }
        if res.is_ok() && done > 0 {
            res = page.store(0, &io_buf[..done]);
        }
        res
    } else {
        // 内存紧张未能预留 4 KiB 复用缓冲时，退回 512 字节栈分块。
        let mut chunk = [0u8; 512];
        let mut done = 0;
        let mut res = Ok(());
        while done < PAGE_BYTES {
            let k = (PAGE_BYTES - done).min(chunk.len());
            match super::read_raw(ino, offset + done, &mut chunk[..k]) {
                Ok(n) if n > k => {
                    res = Err(Errno::Io);
                    break;
                }
                Ok(0) => break,
                Ok(n) => {
                    if let Err(e) = page.store(done, &chunk[..n]) {
                        res = Err(e);
                        break;
                    }
                    done += n;
                    if n < k {
                        break;
                    }
                }
                Err(e) => {
                    res = Err(e);
                    break;
                }
            }
        }
        res
    };
    CacheState::restore_page_buf(&mut state.io_buf, io_buf);
    read_res?;
    super::retain(ino)?;
    let page_ref = Arc::get_mut(&mut page).ok_or(Errno::Io)?;
    page_ref.retained = true;
    if super::vfs::is_tmpfs(ino) {
        TMPFS_CACHED_PAGES.fetch_add(1, Ordering::Release);
    }
    let cached = page.clone();
    state.pages.insert((ino, offset), page);
    if !writable_mapped {
        state.enqueue_clean((ino, offset), &cached);
    }
    state.sync_entries_count();
    Ok(cached)
}

fn alloc_dirty_page_locked(
    state: &mut CacheState,
    ino: u32,
    offset: usize,
) -> Result<Arc<SharedPage>, Errno> {
    let frame = match OwnedFrame::new() {
        Ok(f) => f,
        Err(_) => {
            let mut allocated = None;
            while state.evict_one_clean() {
                if let Ok(f) = OwnedFrame::new() {
                    allocated = Some(f);
                    break;
                }
            }
            allocated.ok_or(Errno::NoMem)?
        }
    };
    let mut page = crate::fs::try_arc(SharedPage {
        frame,
        ino,
        offset,
        retained: false,
        valid: AtomicBool::new(true),
        clean: AtomicBool::new(false),
        dirty: AtomicBool::new(true),
        writable_mapped: AtomicBool::new(false),
        referenced: AtomicBool::new(true),
        queued: AtomicBool::new(false),
    })?;
    super::retain(ino)?;
    let page_ref = Arc::get_mut(&mut page).ok_or(Errno::Io)?;
    page_ref.retained = true;
    if super::vfs::is_tmpfs(ino) {
        TMPFS_CACHED_PAGES.fetch_add(1, Ordering::Release);
    }
    let cached = page.clone();
    state.pages.insert((ino, offset), page);
    DIRTY_WRITE_PAGES.fetch_add(1, Ordering::Relaxed);
    state.sync_entries_count();
    Ok(cached)
}

/// Ext4 普通文件页缓存延迟写回入口：将数据写入页缓存并标脏，
/// 仅在 `fsync`/`sync`/`truncate`/脏页达上限/关机时批量写回后端；返回 `(写入字节数, 写入前文件长度)`。
pub(super) fn write_ext4_cached(
    ino: u32,
    offset: usize,
    data: &[u8],
) -> Result<(usize, usize), Errno> {
    if super::ext4::is_readonly() {
        return Err(Errno::ReadOnly);
    }
    let end = offset.checked_add(data.len()).ok_or(Errno::Invalid)?;
    if data.is_empty() {
        let old = super::stat(ino)?.1 as usize;
        return Ok((0, old));
    }
    if DIRTY_WRITE_PAGES.load(Ordering::Acquire) >= MAX_DIRTY_WRITE_PAGES {
        flush_dirty_ext4_for_pressure()?;
    }
    let mut state = PAGES.lock();
    let old_size = match state.inode_sizes.get(&ino).copied() {
        Some(sz) => sz,
        None => {
            drop(state);
            let stat_old = super::ext4::stat(ino)?.1 as usize;
            state = PAGES.lock();
            state.inode_sizes.get(&ino).copied().unwrap_or(stat_old)
        }
    };
    let mut done = 0usize;
    while done < data.len() {
        let pos = offset + done;
        let page_off = pos & !(PAGE_BYTES - 1);
        let within = pos & (PAGE_BYTES - 1);
        let take = (data.len() - done).min(PAGE_BYTES - within);
        let slice = &data[done..done + take];
        if let Some(page) = state.pages.get(&(ino, page_off)) {
            if page.is_valid() {
                let was_dirty = page.is_dirty();
                page.store(within, slice)?;
                page.mark_dirty();
                if !was_dirty {
                    DIRTY_WRITE_PAGES.fetch_add(1, Ordering::Relaxed);
                }
                done += take;
                continue;
            }
            state.remove_page((ino, page_off));
        }
        // 新页越过旧 EOF 或整页覆盖时直接分配零页写入，避免无意义的后端读盘。
        let page = if page_off >= old_size || (within == 0 && take == PAGE_BYTES) {
            alloc_dirty_page_locked(&mut state, ino, page_off)?
        } else {
            let p = load_page_locked(&mut state, ino, page_off, false)?;
            if !p.is_dirty() {
                DIRTY_WRITE_PAGES.fetch_add(1, Ordering::Relaxed);
            }
            p.mark_dirty();
            p
        };
        page.store(within, slice)?;
        done += take;
    }
    let new_size = old_size.max(end);
    state.inode_sizes.insert(ino, new_size);
    state.dirty_ext4_sizes.insert(ino, new_size);
    let now = crate::time::realtime();
    state.dirty_ext4_mtimes.insert(
        ino,
        super::metadata::Timestamp {
            sec: now.as_secs() as i64,
            nsec: now.subsec_nanos(),
        },
    );
    state.sync_entries_count();
    Ok((done, old_size))
}

/// 取得同一 inode/offset 的唯一共享页（供 `MAP_SHARED` 映射使用）；
/// `writable` 为 false 时按干净页加载，避免只读或未写映射触发多余写回。
pub fn page_for_mapping(ino: u32, offset: usize, writable: bool) -> Result<Arc<SharedPage>, Errno> {
    let mut state = PAGES.lock();
    load_page_locked(&mut state, ino, offset, writable)
}

/// 批量取得连续只读映射页（Linux `fault_around` 机制）：单次持锁按需加载至多 `out.len()` 页，
/// 遇到文件尾或内存紧张即停止，返回实际装入页数。
#[cfg(not(test))]
pub(crate) fn pages_for_fault_around(
    ino: u32,
    start_offset: usize,
    file_len: usize,
    out: &mut [Option<Arc<SharedPage>>],
) -> usize {
    let mut state = PAGES.lock();
    let mut loaded = 0usize;
    for slot in out.iter_mut() {
        let Some(off) = start_offset.checked_add(loaded.saturating_mul(PAGE_BYTES)) else {
            break;
        };
        if off >= file_len {
            break;
        }
        match load_page_locked(&mut state, ino, off, false) {
            Ok(page) => {
                *slot = Some(page);
                loaded += 1;
            }
            Err(_) => break,
        }
    }
    loaded
}

/// 取得同一 inode/offset 的唯一共享页（默认按可写共享语义加载，兼容现有主机测试）。
#[allow(dead_code)]
pub fn page(ino: u32, offset: usize) -> Result<Arc<SharedPage>, Errno> {
    page_for_mapping(ino, offset, true)
}

/// 在持有 `PAGES` 锁的情况下完成从 `[offset, offset + avail)` 的页缓存拷贝与按需装载；
/// 若物理页极度紧张触发 `NoMem`，返回已完成的字节数供调用方锁外回退直读。
fn read_loop_locked(
    state: &mut CacheState,
    ino: u32,
    offset: usize,
    avail: usize,
    out: &mut [u8],
) -> Result<(usize, bool), Errno> {
    let mut done = 0;
    while done < avail {
        let pos = offset + done;
        let page_off = pos & !(PAGE_BYTES - 1);
        let within = pos & (PAGE_BYTES - 1);
        let take = (avail - done).min(PAGE_BYTES - within);
        if let Some(page) = state.pages.get(&(ino, page_off)) {
            if page.is_valid() {
                page.touch();
                page.load(within, &mut out[done..done + take])?;
                done += take;
                continue;
            }
        }
        match load_page_locked(state, ino, page_off, false) {
            Ok(page) => {
                page.load(within, &mut out[done..done + take])?;
                done += take;
            }
            Err(Errno::NoMem) => return Ok((done, true)),
            Err(e) => return Err(e),
        }
    }
    Ok((done, false))
}

fn read_fallback_direct(ino: u32, offset: usize, out: &mut [u8]) -> Result<usize, Errno> {
    let mut done = 0;
    while done < out.len() {
        let pos = offset + done;
        let n = super::read_raw(ino, pos, &mut out[done..])?;
        if n == 0 {
            break;
        }
        coherent_read_checked(ino, pos, &mut out[done..done + n])?;
        done += n;
    }
    Ok(done)
}

/// 检查指定 inode 当前是否存在任何共享页缓存项（无锁快速检查优先）。
pub(super) fn has_inode_pages(ino: u32) -> bool {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 {
        return false;
    }
    PAGES.lock().has_any_page_for(ino)
}

/// 常规文件页缓存零中间缓冲直通读：当目标范围全部命中有效缓存页且用户页均常驻可写时，
/// 直接从页缓存物理页单次拷贝到用户空间，避免 64 KiB 堆暂存池二次拷贝。
pub(super) fn try_read_cached_fast_to_user(
    ino: u32,
    offset: usize,
    len: usize,
    space: &crate::mm::address_space::UserAddressSpace,
    vaddr: usize,
) -> Result<Option<usize>, Errno> {
    if len == 0 {
        return Ok(Some(0));
    }
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 {
        return Ok(None);
    }
    let state = PAGES.lock();
    let Some(&file_len) = state.inode_sizes.get(&ino) else {
        return Ok(None);
    };
    let avail = file_len.saturating_sub(offset).min(len);
    if avail == 0 {
        return Ok(Some(0));
    }
    // 先验证所有目标页均已命中有效缓存，避免拷贝中途遇缺页或 OOM 产生部分写入。
    let mut check = 0usize;
    while check < avail {
        let pos = offset + check;
        let page_off = pos & !(PAGE_BYTES - 1);
        let within = pos & (PAGE_BYTES - 1);
        let take = (avail - check).min(PAGE_BYTES - within);
        if !state
            .pages
            .get(&(ino, page_off))
            .is_some_and(|p| p.is_valid())
        {
            return Ok(None);
        }
        check += take;
    }
    let Some(mut writer) =
        crate::mm::user_access::UserWriter::try_prepare_resident(space, vaddr, avail)
    else {
        return Ok(None);
    };
    let mut done = 0usize;
    while done < avail {
        let pos = offset + done;
        let page_off = pos & !(PAGE_BYTES - 1);
        let within = pos & (PAGE_BYTES - 1);
        let take = (avail - done).min(PAGE_BYTES - within);
        let Some(page) = state.pages.get(&(ino, page_off)) else {
            return Err(Errno::Io);
        };
        page.touch();
        writer
            .write_from_frame(&page.frame, within, take)
            .map_err(|_| Errno::Fault)?;
        done += take;
    }
    Ok(Some(done))
}

/// 常规文件读缓存快路径：若该 inode 已在 `inode_sizes` 中登记，免去后端 `stat(ino)` 直接完成读取。
pub(super) fn read_cached_fast(
    ino: u32,
    offset: usize,
    out: &mut [u8],
) -> Result<Option<usize>, Errno> {
    if out.is_empty() {
        return Ok(Some(0));
    }
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 {
        return Ok(None);
    }
    let (avail, done, nomem) = {
        let mut state = PAGES.lock();
        let Some(&file_len) = state.inode_sizes.get(&ino) else {
            return Ok(None);
        };
        let avail = file_len.saturating_sub(offset).min(out.len());
        if avail == 0 {
            return Ok(Some(0));
        }
        let (done, nomem) = read_loop_locked(&mut state, ino, offset, avail, out)?;
        (avail, done, nomem)
    };
    if nomem && done < avail {
        let extra = read_fallback_direct(ino, offset + done, &mut out[done..avail])?;
        return Ok(Some(done + extra));
    }
    Ok(Some(done))
}

/// 经统一页缓存读取普通文件数据（已知文件长度，避免重复 `stat(ino)`）。
pub(super) fn read_cached_with_len(
    ino: u32,
    file_len: usize,
    offset: usize,
    out: &mut [u8],
) -> Result<usize, Errno> {
    if out.is_empty() {
        return Ok(0);
    }
    let avail = file_len.saturating_sub(offset).min(out.len());
    if avail == 0 {
        return Ok(0);
    }
    let (done, nomem) = {
        let mut state = PAGES.lock();
        let (done, nomem) = read_loop_locked(&mut state, ino, offset, avail, out)?;
        if state.has_any_page_for(ino) {
            state.inode_sizes.insert(ino, file_len);
            state.sync_entries_count();
        }
        (done, nomem)
    };
    if nomem && done < avail {
        let extra = read_fallback_direct(ino, offset + done, &mut out[done..avail])?;
        return Ok(done + extra);
    }
    Ok(done)
}

/// 经统一页缓存读取普通文件数据：命中直接拷贝，未命中加载干净缓存页（内存不足时退回直读）。
#[allow(dead_code)]
pub(super) fn read_cached(ino: u32, offset: usize, out: &mut [u8]) -> Result<usize, Errno> {
    if out.is_empty() {
        return Ok(0);
    }
    if let Some(n) = read_cached_fast(ino, offset, out)? {
        return Ok(n);
    }
    let file_len = super::stat(ino)?.1 as usize;
    read_cached_with_len(ino, file_len, offset, out)
}

/// 文件 read 覆盖页缓存中的最新内容，并将页内拷贝错误向上传播。
pub(crate) fn coherent_read_checked(ino: u32, offset: usize, data: &mut [u8]) -> Result<(), Errno> {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 || data.is_empty() || skip_tmpfs_cache(ino) {
        return Ok(());
    }
    let request_end = offset.checked_add(data.len()).ok_or(Errno::Invalid)?;
    let first_page = offset & !(PAGE_BYTES - 1);
    let state = PAGES.lock();
    for (&(_, start), page) in state.pages.range((ino, first_page)..(ino, request_end)) {
        if !page.is_valid() {
            continue;
        }
        let begin = offset.max(start);
        let end = request_end.min(start + PAGE_BYTES);
        if begin >= end {
            continue;
        }
        page.load(begin - start, &mut data[begin - offset..end - offset])?;
        page.touch();
    }
    Ok(())
}

/// 文件 read 覆盖共享页中的最新内容，write 同步更新已有映射并标脏（兼容主机单测入口）。
#[allow(dead_code)]
pub fn coherent(ino: u32, offset: usize, data: &mut [u8], write: bool) {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 || data.is_empty() {
        return;
    }
    let Some(request_end) = offset.checked_add(data.len()) else {
        return;
    };
    let first_page = offset & !(PAGE_BYTES - 1);
    let state = PAGES.lock();
    for (&(_, start), page) in state.pages.range((ino, first_page)..(ino, request_end)) {
        if !page.is_valid() {
            continue;
        }
        let begin = offset.max(start);
        let end = request_end.min(start + PAGE_BYTES);
        if begin >= end {
            continue;
        }
        let result = if write {
            page.store(begin - start, &data[begin - offset..end - offset])
        } else {
            page.load(begin - start, &mut data[begin - offset..end - offset])
        };
        if let Err(e) = result {
            log::error!("shared page coherence failed: {:?}", e);
        }
        if write {
            page.mark_dirty();
        } else {
            page.touch();
        }
    }
}

/// 文件 write 同步更新已有缓存页并将错误向上传播；后端已写入完毕，不把干净读缓存页误标脏。
pub(crate) fn coherent_write(ino: u32, offset: usize, data: &[u8]) -> Result<(), Errno> {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 || data.is_empty() || skip_tmpfs_cache(ino) {
        return Ok(());
    }
    let request_end = offset.checked_add(data.len()).ok_or(Errno::Invalid)?;
    let first_page = offset & !(PAGE_BYTES - 1);
    let state = PAGES.lock();
    for (&(_, start), page) in state.pages.range((ino, first_page)..(ino, request_end)) {
        if !page.is_valid() {
            continue;
        }
        let begin = offset.max(start);
        let end = request_end.min(start + PAGE_BYTES);
        if begin >= end {
            continue;
        }
        page.store(begin - start, &data[begin - offset..end - offset])?;
        page.touch();
    }
    Ok(())
}
