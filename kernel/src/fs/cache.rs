//! 统一文件页缓存（按 `(ino, page_offset)` 经 `BTreeMap` 索引）：
//! 统一承接普通文件读缓存与 `MAP_SHARED` 文件映射共享页，支持干净闲置页有界 LRU 淘汰，
//! 以及最后一个映射释放后的写回失败重试。
#![deny(unsafe_code)]
use crate::{mm::frame::OwnedFrame, sync::DebugMutex, syscall::Errno};
use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use polyhal::PhysAddr;

/// 干净且无外部映射的读缓存页上限（16384 页 = 64 MiB），超出或物理内存低于水位时批量淘汰。
const MAX_CLEAN_IDLE_PAGES: usize = 16384;
/// 为用户进程与内核运行保留的最小空闲物理内存水位（KiB），低于该值不再扩增干净读缓存。
const CACHE_FREE_RESERVE_KIB: usize = 32 * 1024;
/// 单次批量淘汰的干净闲置页数量，摊薄 `BTreeMap` 扫描开销。
const EVICT_BATCH: usize = 64;

static PAGES: DebugMutex<BTreeMap<(u32, usize), Arc<SharedPage>>> =
    DebugMutex::new("PAGES", BTreeMap::new());
/// `PAGES` 当前条目数，用于缓存为空时零锁跳过读写一致性与长度调整。
static PAGE_ENTRIES: AtomicUsize = AtomicUsize::new(0);
/// 全局单调访问序号，用于干净闲置页 LRU 淘汰。
static ACCESS_CLOCK: AtomicU64 = AtomicU64::new(1);

#[inline]
fn next_tick() -> u64 {
    ACCESS_CLOCK.fetch_add(1, Ordering::Relaxed)
}

#[inline]
fn sync_entries_count(pages: &BTreeMap<(u32, usize), Arc<SharedPage>>) {
    PAGE_ENTRIES.store(pages.len(), Ordering::Release);
}

/// 是否有存活共享映射页或待写回脏页；调用方保证单核非抢占的检查与截断顺序。
pub(super) fn has_live(ino: u32) -> bool {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 {
        return false;
    }
    let pages = PAGES.lock();
    pages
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
        .get(&(ino, offset))
        .is_some_and(|page| page.is_valid())
}

/// 当前驻留有效页缓存的 KiB 数（按 4 KiB 页计）。
pub(super) fn cached_kib() -> usize {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 {
        return 0;
    }
    PAGES.lock().values().filter(|p| p.is_valid()).count() * 4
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
    /// 最近访问时钟戳，供干净闲置页 LRU 淘汰使用。
    last_use: AtomicU64,
}

impl SharedPage {
    /// 页表映射使用的物理地址；所有权仍由缓存和映射共同持有。
    pub fn addr(&self) -> PhysAddr {
        self.frame.addr()
    }

    #[inline]
    fn touch(&self) {
        self.last_use.store(next_tick(), Ordering::Relaxed);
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
    fn write_back(&self) -> Result<(), Errno> {
        if !self.is_valid() {
            return Ok(());
        }
        if !self.needs_writeback() {
            self.mark_clean();
            return Ok(());
        }
        let len = super::stat(self.ino)?.1 as usize;
        let count = len.saturating_sub(self.offset).min(4096);
        if count == 0 {
            self.dirty.store(false, Ordering::Release);
            self.mark_clean();
            return Ok(());
        }
        let mut page = [0u8; 256];
        let mut disk = [0u8; 256];
        let mut differs = self.dirty.load(Ordering::Acquire);
        if !differs {
            let mut done = 0;
            while done < count {
                let k = (count - done).min(page.len());
                self.load(done, &mut page[..k])?;
                disk[..k].fill(0);
                let n = super::read_raw(self.ino, self.offset + done, &mut disk[..k])?;
                if n > k {
                    return Err(Errno::Io);
                }
                if page[..k] != disk[..k] {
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
            let k = (count - done).min(page.len());
            self.load(done, &mut page[..k])?;
            if super::write_raw(self.ino, self.offset + done, &page[..k])? != k {
                return Err(Errno::Io);
            }
            done += k;
        }
        self.dirty.store(false, Ordering::Release);
        self.mark_clean();
        Ok(())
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
        let zeros = [0u8; 256];
        let mut done = 0;
        while done < count {
            let k = (count - done).min(zeros.len());
            if let Err(e) = self.store(offset + done, &zeros[..k]) {
                log::error!("shared page zero failed: {:?}", e);
                return;
            }
            done += k;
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
        super::release(self.ino);
    }
}

/// 淘汰一页最久未使用的干净闲置页；成功淘汰返回 true。
fn evict_one_clean_locked(pages: &mut BTreeMap<(u32, usize), Arc<SharedPage>>) -> bool {
    let victim = pages
        .iter()
        .filter(|(_, p)| Arc::strong_count(p) == 1 && (!p.is_valid() || p.is_evictable_clean()))
        .min_by_key(|(_, p)| p.last_use.load(Ordering::Relaxed))
        .map(|(&k, _)| k);
    if let Some(key) = victim {
        pages.remove(&key);
        sync_entries_count(pages);
        true
    } else {
        false
    }
}

/// 将干净闲置页总量控制在 `limit` 以内；条目数未超限时 O(1) 返回，超限时单遍批量淘汰。
fn trim_clean_idle_locked(pages: &mut BTreeMap<(u32, usize), Arc<SharedPage>>, limit: usize) {
    if pages.len() <= limit {
        return;
    }
    let mut clean_idle = 0usize;
    let mut batch: [((u32, usize), u64); EVICT_BATCH] = [((0, 0), u64::MAX); EVICT_BATCH];
    let mut batch_len = 0usize;
    let mut worst_idx = 0usize;
    let mut worst_tick = 0u64;
    for (&k, p) in pages.iter() {
        if Arc::strong_count(p) == 1 && (!p.is_valid() || p.is_evictable_clean()) {
            clean_idle += 1;
            let tick = p.last_use.load(Ordering::Relaxed);
            if batch_len < EVICT_BATCH {
                batch[batch_len] = (k, tick);
                if tick >= worst_tick {
                    worst_tick = tick;
                    worst_idx = batch_len;
                }
                batch_len += 1;
            } else if tick < worst_tick {
                batch[worst_idx] = (k, tick);
                worst_tick = 0;
                for (i, &(_, t)) in batch.iter().enumerate() {
                    if t >= worst_tick {
                        worst_tick = t;
                        worst_idx = i;
                    }
                }
            }
        }
    }
    if clean_idle <= limit {
        return;
    }
    let need = (clean_idle - limit).min(batch_len);
    batch[..batch_len].sort_unstable_by_key(|&(_, t)| t);
    for &(key, _) in &batch[..need] {
        pages.remove(&key);
    }
    sync_entries_count(pages);
    let mut remaining = clean_idle - need;
    while remaining > limit {
        if !evict_one_clean_locked(pages) {
            break;
        }
        remaining -= 1;
    }
}

/// 淘汰指定 inode 的全部干净闲置读缓存页，释放 inode 引用以避免阻塞删名或卸载。
pub(super) fn evict_inode(ino: u32) {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 {
        return;
    }
    let mut pages = PAGES.lock();
    let mut keys = Vec::new();
    for (&k, p) in pages.range((ino, 0)..=(ino, usize::MAX)) {
        if Arc::strong_count(p) == 1 && (!p.is_valid() || p.is_evictable_clean()) {
            keys.push(k);
        }
    }
    for k in keys {
        pages.remove(&k);
    }
    sync_entries_count(&pages);
}

/// 淘汰全部干净闲置读缓存页（供卸载辅助卷或内存回收使用）。
pub(super) fn evict_clean() {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 {
        return;
    }
    let mut pages = PAGES.lock();
    pages.retain(|_, p| !(Arc::strong_count(p) == 1 && (!p.is_valid() || p.is_evictable_clean())));
    sync_entries_count(&pages);
}

/// 文件长度变化后调整缓存页：整页越过新 EOF 的失效，保留页清零新暴露/截掉区间。
pub(crate) fn resize_inode(ino: u32, old: usize, new: usize) {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 {
        return;
    }
    let mut pages = PAGES.lock();
    let mut remove_keys = Vec::new();
    for (&(id, off), page) in pages.range((ino, 0)..=(ino, usize::MAX)) {
        if new <= off {
            page.invalidate();
            remove_keys.push((id, off));
            continue;
        }
        if new > old {
            let begin = old.max(off);
            let stop = new.min(off + 4096);
            if begin < stop {
                page.zero(begin - off, stop - begin);
            }
        }
        if new < old {
            let begin = new.max(off);
            let stop = old.min(off + 4096);
            if begin < stop {
                page.zero(begin - off, stop - begin);
            }
        }
    }
    for key in remove_keys {
        pages.remove(&key);
    }
    sync_entries_count(&pages);
}

/// 截断前使某 inode 的旧缓存页失效，后续不再写回；索引立即移除。
#[allow(dead_code)] // 保留全量失效入口
pub(crate) fn invalidate_inode(ino: u32) {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 {
        return;
    }
    let mut pages = PAGES.lock();
    let mut keys = Vec::new();
    for (&key, page) in pages.range((ino, 0)..=(ino, usize::MAX)) {
        page.invalidate();
        keys.push(key);
    }
    for key in keys {
        pages.remove(&key);
    }
    sync_entries_count(&pages);
}

/// 写回指定文件偏移范围内的驻留共享页；无外部映射时成功后可回收。
#[cfg(not(feature = "rsext4-readonly"))]
pub(crate) fn sync_span(ino: u32, offset: usize, length: usize) -> Result<(), Errno> {
    let end = offset.checked_add(length).ok_or(Errno::Invalid)?;
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 || offset == end {
        return Ok(());
    }
    let mut pages = PAGES.lock();
    let mut drop_keys = Vec::new();
    for (&key, page) in pages.range((ino, offset)..(ino, end)) {
        if page.is_valid() {
            page.write_back()?;
            if Arc::strong_count(page) == 1 {
                page.writable_mapped.store(false, Ordering::Release);
                page.mark_clean();
                drop_keys.push(key);
            }
        }
    }
    for key in drop_keys {
        pages.remove(&key);
    }
    sync_entries_count(&pages);
    Ok(())
}

/// 将指定 inode 的驻留共享页写回文件后端。
#[cfg(not(feature = "rsext4-readonly"))]
pub(super) fn sync_inode(ino: u32) -> Result<(), Errno> {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 {
        return Ok(());
    }
    let mut pages = PAGES.lock();
    let mut drop_keys = Vec::new();
    for (&key, page) in pages.range((ino, 0)..=(ino, usize::MAX)) {
        if page.is_valid() {
            page.write_back()?;
            if Arc::strong_count(page) == 1 {
                page.writable_mapped.store(false, Ordering::Release);
                page.mark_clean();
                drop_keys.push(key);
            }
        }
    }
    for key in drop_keys {
        pages.remove(&key);
    }
    sync_entries_count(&pages);
    Ok(())
}

/// 将所有仍被缓存持有的页写回并回收无外部引用的干净页；失败时保留脏页供后续重试。
pub(crate) fn flush(ino: Option<u32>) -> Result<(), Errno> {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 {
        return Ok(());
    }
    let mut pages = PAGES.lock();
    let mut first_error = None;
    let mut drop_keys = Vec::new();
    let range = match ino {
        Some(id) => (id, 0)..=(id, usize::MAX),
        None => (0, 0)..=(u32::MAX, usize::MAX),
    };
    for (&key, page) in pages.range(range) {
        if !page.is_valid() {
            if Arc::strong_count(page) == 1 {
                drop_keys.push(key);
            }
            continue;
        }
        if page.needs_writeback() {
            page.clean.store(false, Ordering::Release);
            match page.write_back() {
                Ok(()) if Arc::strong_count(page) == 1 => {
                    page.writable_mapped.store(false, Ordering::Release);
                    page.mark_clean();
                    drop_keys.push(key);
                }
                Ok(()) => {}
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        } else if Arc::strong_count(page) == 1 {
            drop_keys.push(key);
        }
    }
    for key in drop_keys {
        pages.remove(&key);
    }
    sync_entries_count(&pages);
    first_error.map_or(Ok(()), Err)
}

/// 没有外部映射时：脏页或曾可写映射页尝试写回并在成功后转入/回收；失败则保留页供 flush 重试。
pub(crate) fn release_idle(ino: u32, offset: usize) {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 {
        return;
    }
    let mut pages = PAGES.lock();
    let Some(page) = pages.get(&(ino, offset)) else {
        return;
    };
    if !page.is_valid() {
        if Arc::strong_count(page) == 1 {
            pages.remove(&(ino, offset));
            sync_entries_count(&pages);
        }
        return;
    }
    if Arc::strong_count(page) != 1 {
        return;
    }
    if !page.needs_writeback() {
        // 干净读映射解除后继续保留在有界 LRU 读缓存中，避免重复读盘。
        page.touch();
        trim_clean_idle_locked(&mut pages, MAX_CLEAN_IDLE_PAGES);
        return;
    }
    if page.write_back().is_ok() {
        page.writable_mapped.store(false, Ordering::Release);
        page.mark_clean();
        pages.remove(&(ino, offset));
        sync_entries_count(&pages);
    }
}

/// 仍被缓存持有的页帧数（任务退出帧守恒自检用）。
pub(crate) fn retained_frames() -> usize {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 {
        return 0;
    }
    PAGES.lock().values().filter(|p| p.is_valid()).count()
}

/// 在持有 `PAGES` 锁的情况下读取一页并插入统一缓存（可选择是否允许为读缓存）。
fn load_page_locked(
    pages: &mut BTreeMap<(u32, usize), Arc<SharedPage>>,
    ino: u32,
    offset: usize,
    writable_mapped: bool,
) -> Result<Arc<SharedPage>, Errno> {
    if let Some(page) = pages.get(&(ino, offset)) {
        if page.is_valid() {
            if writable_mapped {
                page.mark_writable_mapped();
            } else {
                page.touch();
            }
            return Ok(page.clone());
        }
        pages.remove(&(ino, offset));
        sync_entries_count(pages);
    }
    if !writable_mapped {
        if pages.len() >= MAX_CLEAN_IDLE_PAGES {
            trim_clean_idle_locked(pages, MAX_CLEAN_IDLE_PAGES.saturating_sub(EVICT_BATCH));
        }
        if crate::mm::frame::memory_snapshot().free_kib < CACHE_FREE_RESERVE_KIB
            && !evict_one_clean_locked(pages)
        {
            return Err(Errno::NoMem);
        }
    }
    let frame = match OwnedFrame::new() {
        Ok(f) => f,
        Err(_) => {
            // 物理页紧张时先淘汰干净闲置读缓存页再重试。
            while evict_one_clean_locked(pages) {
                if let Ok(f) = OwnedFrame::new() {
                    return insert_fresh_page(pages, ino, offset, writable_mapped, f);
                }
            }
            return Err(Errno::NoMem);
        }
    };
    insert_fresh_page(pages, ino, offset, writable_mapped, frame)
}

fn insert_fresh_page(
    pages: &mut BTreeMap<(u32, usize), Arc<SharedPage>>,
    ino: u32,
    offset: usize,
    writable_mapped: bool,
    mut frame: OwnedFrame,
) -> Result<Arc<SharedPage>, Errno> {
    // `OwnedFrame::new` 已清零全页，在包装进 `Arc` 前直接整页读入，避免 16 次 256 字节小读。
    {
        let buf = frame.as_mut_slice();
        let mut done = 0;
        while done < 4096 {
            let n = super::read_raw(ino, offset + done, &mut buf[done..])?;
            if n == 0 {
                break;
            }
            if n > 4096 - done {
                return Err(Errno::Io);
            }
            done += n;
        }
    }
    let mut page = crate::fs::try_arc(SharedPage {
        frame,
        ino,
        offset,
        retained: false,
        valid: AtomicBool::new(true),
        clean: AtomicBool::new(!writable_mapped),
        dirty: AtomicBool::new(false),
        writable_mapped: AtomicBool::new(writable_mapped),
        last_use: AtomicU64::new(next_tick()),
    })?;
    super::retain(ino)?;
    let page_ref = Arc::get_mut(&mut page).ok_or(Errno::Io)?;
    page_ref.retained = true;
    let cached = page.clone();
    pages.insert((ino, offset), page);
    sync_entries_count(pages);
    Ok(cached)
}

/// 取得同一 inode/offset 的唯一共享页（供 `MAP_SHARED` 映射使用）；
/// `writable` 为 false 时按干净页加载，避免只读或未写映射触发多余写回。
pub fn page_for_mapping(ino: u32, offset: usize, writable: bool) -> Result<Arc<SharedPage>, Errno> {
    let mut pages = PAGES.lock();
    load_page_locked(&mut pages, ino, offset, writable)
}

/// 取得同一 inode/offset 的唯一共享页（默认按可写共享语义加载，兼容现有主机测试）。
#[allow(dead_code)]
pub fn page(ino: u32, offset: usize) -> Result<Arc<SharedPage>, Errno> {
    page_for_mapping(ino, offset, true)
}

/// 经统一页缓存读取普通文件数据：整段复用一次 `PAGES` 锁，命中直接拷贝，未命中整页加载。
pub(super) fn read_cached(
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
    let mut done = 0;
    let mut pages = PAGES.lock();
    while done < avail {
        let pos = offset + done;
        let page_off = pos & !4095usize;
        let within = pos & 4095usize;
        let take = (avail - done).min(4096 - within);
        match load_page_locked(&mut pages, ino, page_off, false) {
            Ok(page) => {
                page.load(within, &mut out[done..done + take])?;
                done += take;
            }
            Err(Errno::NoMem) => {
                // 物理页极度紧张时释放缓存锁后安全回退直读，同时仍与已有共享页保持一致。
                drop(pages);
                let n = super::read_raw(ino, pos, &mut out[done..done + take])?;
                if n == 0 {
                    return Ok(done);
                }
                coherent_read_checked(ino, pos, &mut out[done..done + n])?;
                done += n;
                if n < take {
                    return Ok(done);
                }
                pages = PAGES.lock();
            }
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

/// 文件 read 覆盖页缓存中的最新内容，并将页内拷贝错误向上传播。
pub(crate) fn coherent_read_checked(ino: u32, offset: usize, data: &mut [u8]) -> Result<(), Errno> {
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 || data.is_empty() {
        return Ok(());
    }
    let request_end = offset.checked_add(data.len()).ok_or(Errno::Invalid)?;
    let first_page = offset & !4095usize;
    let pages = PAGES.lock();
    for (&(_, start), page) in pages.range((ino, first_page)..(ino, request_end)) {
        if !page.is_valid() {
            continue;
        }
        let begin = offset.max(start);
        let end = request_end.min(start + 4096);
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
    let first_page = offset & !4095usize;
    let pages = PAGES.lock();
    for (&(_, start), page) in pages.range((ino, first_page)..(ino, request_end)) {
        if !page.is_valid() {
            continue;
        }
        let begin = offset.max(start);
        let end = request_end.min(start + 4096);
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
    if PAGE_ENTRIES.load(Ordering::Acquire) == 0 || data.is_empty() {
        return Ok(());
    }
    let request_end = offset.checked_add(data.len()).ok_or(Errno::Invalid)?;
    let first_page = offset & !4095usize;
    let pages = PAGES.lock();
    for (&(_, start), page) in pages.range((ino, first_page)..(ino, request_end)) {
        if !page.is_valid() {
            continue;
        }
        let begin = offset.max(start);
        let end = request_end.min(start + 4096);
        if begin >= end {
            continue;
        }
        page.store(begin - start, &data[begin - offset..end - offset])?;
        page.touch();
    }
    Ok(())
}
