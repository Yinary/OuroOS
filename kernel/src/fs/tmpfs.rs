//! 通用内存文件系统（tmpfs）：支持多挂载点、完整 POSIX 文件/目录/软硬链接/FIFO/设备节点、
//! 稀疏页帧存储（小文件内联、大文件按 4 KiB 物理页帧分配，避免压垮内核堆）、
//! 句柄回收复用、可选 `size=`/`mode=`/`nr_inodes=` 挂载参数及 `MS_REMOUNT` 只读切换。
#![forbid(unsafe_code)]

use alloc::{collections::BTreeMap, string::String, vec::Vec};
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::{mm::frame::OwnedFrame, sync::DebugMutex, syscall::Errno};

use super::{vfs, DirEntry, DirEntryKind, FileSystemStats, Metadata, TimeUpdate, Timestamp};

/// Linux `TMPFS_MAGIC`（`uapi/linux/magic.h`）。
pub(crate) const TMPFS_MAGIC: u64 = 0x0102_1994;

/// 单页大小（字节）。
const PAGE_BYTES: usize = 4096;
/// 小文件内联阈值：<= 1 KiB 文件直接驻留堆内，免去 4 KiB 零页清零与帧分配器锁开销；
/// 超过阈值时 <= 16 KiB 走固定 4 页内嵌数组（零 BTreeMap 堆分配），更大文件自动提升为按页帧 BTreeMap。
const INLINE_MAX: usize = 1024;
const SMALL_PAGED_PAGES: usize = 4;
const SMALL_PAGED_MAX: usize = SMALL_PAGED_PAGES * PAGE_BYTES;
/// tmpfs 空闲页帧复用池上限（256 页 = 1 MiB），加速高频小文件创建/写入/删除，卸载清零时自动归还。
const PAGE_POOL_CAP: usize = 256;
/// 为内核运行预留的最低空闲物理页帧数（4 MiB），防止 tmpfs 写满导致系统 OOM。
const MIN_RESERVE_FRAMES: usize = 1024;
/// 单个 tmpfs 默认最大 inode 数。
const DEFAULT_MAX_INODES: usize = 65_536;
/// tmpfs 虚拟设备号起点（避开 Ext4=1、FAT=2..、Ext2=0x1_0000_0000..）。
const TMPFS_DEV_BASE: u64 = 0x2_0000_0000;

static MOUNT_COUNT: AtomicUsize = AtomicUsize::new(0);
static RETAINED_FRAMES: AtomicUsize = AtomicUsize::new(0);

/// 带有物理帧计数守恒的 tmpfs 数据页包装。
struct TmpPage(OwnedFrame);

impl TmpPage {
    fn new() -> Result<Self, Errno> {
        let (_, free) = crate::mm::frame::stats();
        if free <= MIN_RESERVE_FRAMES {
            return Err(Errno::NoSpace);
        }
        let frame = OwnedFrame::new().map_err(|_| Errno::NoSpace)?;
        RETAINED_FRAMES.fetch_add(1, Ordering::Relaxed);
        Ok(Self(frame))
    }

    /// 优先从 tmpfs 页池复用页帧并仅清零未覆盖区域（整页覆写零清零）；池空时回退物理帧分配器。
    fn alloc_for_write(pool: &mut Vec<TmpPage>, within: usize, src: &[u8]) -> Result<Self, Errno> {
        if let Some(page) = pool.pop() {
            if within > 0 {
                page.clear_range(0, within);
            }
            let end = within + src.len();
            if end < PAGE_BYTES {
                page.clear_range(end, PAGE_BYTES);
            }
            page.write(within, src)?;
            return Ok(page);
        }
        let page = Self::new()?;
        page.write(within, src)?;
        Ok(page)
    }

    fn recycle(self, pool: &mut Vec<TmpPage>) {
        if pool.len() < PAGE_POOL_CAP && pool.try_reserve(1).is_ok() {
            pool.push(self);
        }
    }

    fn read(&self, offset: usize, dst: &mut [u8]) -> Result<(), Errno> {
        self.0.read(offset, dst).map_err(|_| Errno::Invalid)
    }

    fn write(&self, offset: usize, src: &[u8]) -> Result<(), Errno> {
        self.0.write(offset, src).map_err(|_| Errno::Invalid)
    }

    fn clear_range(&self, start: usize, end: usize) {
        self.0.clear_range(start, end);
    }
}

impl Drop for TmpPage {
    fn drop(&mut self) {
        RETAINED_FRAMES.fetch_sub(1, Ordering::Relaxed);
    }
}

/// 仍被 tmpfs 普通文件持有的物理页帧数（供任务退出帧守恒自检与内存统计）。
#[inline]
pub(crate) fn retained_frames() -> usize {
    RETAINED_FRAMES.load(Ordering::Relaxed)
}

/// 当前是否存在任何已挂载的 tmpfs 卷（无锁快路径）。
#[inline]
pub(super) fn has_mounts() -> bool {
    MOUNT_COUNT.load(Ordering::Acquire) != 0
}

fn now_timestamp() -> Timestamp {
    let now = crate::time::realtime();
    if now.as_secs() > 0 || now.subsec_nanos() > 0 {
        Timestamp {
            sec: now.as_secs() as i64,
            nsec: now.subsec_nanos(),
        }
    } else {
        Timestamp {
            sec: 1_700_000_000,
            nsec: 0,
        }
    }
}

fn copy_string(s: &str) -> Result<String, Errno> {
    let mut out = String::new();
    out.try_reserve_exact(s.len()).map_err(|_| Errno::NoMem)?;
    out.push_str(s);
    Ok(out)
}

#[inline]
fn path_within(path: &str, target: &str) -> bool {
    target == "/"
        || path == target
        || path
            .strip_prefix(target)
            .is_some_and(|rest| rest.starts_with('/'))
}

enum FileData {
    Inline(Vec<u8>),
    SmallPaged {
        size: usize,
        pages: [Option<TmpPage>; SMALL_PAGED_PAGES],
    },
    Paged {
        size: usize,
        pages: BTreeMap<usize, TmpPage>,
    },
}

impl FileData {
    fn empty() -> Self {
        Self::Inline(Vec::new())
    }

    fn len(&self) -> usize {
        match self {
            Self::Inline(v) => v.len(),
            Self::SmallPaged { size, .. } | Self::Paged { size, .. } => *size,
        }
    }

    fn allocated_bytes(&self) -> usize {
        match self {
            Self::Inline(v) => v.len(),
            Self::SmallPaged { pages, .. } => pages
                .iter()
                .filter(|p| p.is_some())
                .count()
                .saturating_mul(PAGE_BYTES),
            Self::Paged { pages, .. } => pages.len().saturating_mul(PAGE_BYTES),
        }
    }

    fn recycle_all(self, pool: &mut Vec<TmpPage>) {
        match self {
            Self::Inline(_) => {}
            Self::SmallPaged { pages, .. } => {
                for p in pages.into_iter().flatten() {
                    p.recycle(pool);
                }
            }
            Self::Paged { pages, .. } => {
                for (_, p) in pages {
                    p.recycle(pool);
                }
            }
        }
    }

    fn promote_to_small_paged(&mut self, pool: &mut Vec<TmpPage>) -> Result<(), Errno> {
        let old = match self {
            Self::Inline(v) => core::mem::take(v),
            Self::SmallPaged { .. } | Self::Paged { .. } => return Ok(()),
        };
        let size = old.len();
        let mut pages: [Option<TmpPage>; SMALL_PAGED_PAGES] = [None, None, None, None];
        if !old.is_empty() {
            pages[0] = Some(TmpPage::alloc_for_write(pool, 0, &old)?);
        }
        *self = Self::SmallPaged { size, pages };
        Ok(())
    }

    fn promote_to_paged(&mut self, pool: &mut Vec<TmpPage>) -> Result<(), Errno> {
        match self {
            Self::Paged { .. } => Ok(()),
            Self::Inline(v) => {
                let old = core::mem::take(v);
                let size = old.len();
                let mut pages = BTreeMap::new();
                if !old.is_empty() {
                    let page = TmpPage::alloc_for_write(pool, 0, &old)?;
                    pages.insert(0, page);
                }
                *self = Self::Paged { size, pages };
                Ok(())
            }
            Self::SmallPaged { size, pages } => {
                let sz = *size;
                let mut map = BTreeMap::new();
                for (i, slot) in pages.iter_mut().enumerate() {
                    if let Some(p) = slot.take() {
                        map.insert(i, p);
                    }
                }
                *self = Self::Paged {
                    size: sz,
                    pages: map,
                };
                Ok(())
            }
        }
    }

    fn read(&self, offset: usize, dst: &mut [u8]) -> Result<usize, Errno> {
        let len = self.len();
        if offset >= len || dst.is_empty() {
            return Ok(0);
        }
        let avail = (len - offset).min(dst.len());
        match self {
            Self::Inline(v) => {
                dst[..avail].copy_from_slice(&v[offset..offset + avail]);
                Ok(avail)
            }
            Self::SmallPaged { pages, .. } => {
                let mut done = 0;
                while done < avail {
                    let pos = offset + done;
                    let page_idx = pos / PAGE_BYTES;
                    let within = pos % PAGE_BYTES;
                    let take = (avail - done).min(PAGE_BYTES - within);
                    if let Some(page) = pages.get(page_idx).and_then(|p| p.as_ref()) {
                        page.read(within, &mut dst[done..done + take])?;
                    } else {
                        dst[done..done + take].fill(0);
                    }
                    done += take;
                }
                Ok(avail)
            }
            Self::Paged { pages, .. } => {
                let mut done = 0;
                while done < avail {
                    let pos = offset + done;
                    let page_idx = pos / PAGE_BYTES;
                    let within = pos % PAGE_BYTES;
                    let take = (avail - done).min(PAGE_BYTES - within);
                    if let Some(page) = pages.get(&page_idx) {
                        page.read(within, &mut dst[done..done + take])?;
                    } else {
                        dst[done..done + take].fill(0);
                    }
                    done += take;
                }
                Ok(avail)
            }
        }
    }

    /// 零中间缓冲直通读：若目标用户页均常驻可写，直接将页帧/内联数据单次拷贝到用户空间。
    fn try_read_to_user(
        &self,
        offset: usize,
        len: usize,
        space: &crate::mm::address_space::UserAddressSpace,
        vaddr: usize,
    ) -> Result<Option<usize>, Errno> {
        let total_len = self.len();
        if offset >= total_len || len == 0 {
            return Ok(Some(0));
        }
        let avail = (total_len - offset).min(len);
        let Some(mut writer) =
            crate::mm::user_access::UserWriter::try_prepare_resident(space, vaddr, avail)
        else {
            return Ok(None);
        };
        match self {
            Self::Inline(v) => {
                writer
                    .write_slice(&v[offset..offset + avail])
                    .map_err(|_| Errno::Fault)?;
                Ok(Some(avail))
            }
            Self::SmallPaged { pages, .. } => {
                let mut done = 0;
                while done < avail {
                    let pos = offset + done;
                    let page_idx = pos / PAGE_BYTES;
                    let within = pos % PAGE_BYTES;
                    let take = (avail - done).min(PAGE_BYTES - within);
                    if let Some(page) = pages.get(page_idx).and_then(|p| p.as_ref()) {
                        writer
                            .write_from_frame(&page.0, within, take)
                            .map_err(|_| Errno::Fault)?;
                    } else {
                        writer.write_zeros(take).map_err(|_| Errno::Fault)?;
                    }
                    done += take;
                }
                Ok(Some(avail))
            }
            Self::Paged { pages, .. } => {
                let mut done = 0;
                while done < avail {
                    let pos = offset + done;
                    let page_idx = pos / PAGE_BYTES;
                    let within = pos % PAGE_BYTES;
                    let take = (avail - done).min(PAGE_BYTES - within);
                    if let Some(page) = pages.get(&page_idx) {
                        writer
                            .write_from_frame(&page.0, within, take)
                            .map_err(|_| Errno::Fault)?;
                    } else {
                        writer.write_zeros(take).map_err(|_| Errno::Fault)?;
                    }
                    done += take;
                }
                Ok(Some(avail))
            }
        }
    }

    fn write(
        &mut self,
        offset: usize,
        data: &[u8],
        max_bytes: usize,
        mount_used: &mut usize,
        pool: &mut Vec<TmpPage>,
    ) -> Result<usize, Errno> {
        let end = offset.checked_add(data.len()).ok_or(Errno::FileTooBig)?;
        if data.is_empty() {
            return Ok(0);
        }
        if matches!(self, Self::Inline(_)) && end <= INLINE_MAX {
            let old_alloc = self.allocated_bytes();
            let new_alloc = old_alloc.max(end);
            let delta = new_alloc.saturating_sub(old_alloc);
            if mount_used.saturating_add(delta) > max_bytes {
                return Err(Errno::NoSpace);
            }
            if let Self::Inline(v) = self {
                if offset == v.len() {
                    v.try_reserve_exact(data.len()).map_err(|_| Errno::NoMem)?;
                    v.extend_from_slice(data);
                } else {
                    if end > v.len() {
                        v.try_reserve(end - v.len()).map_err(|_| Errno::NoMem)?;
                        v.resize(end, 0);
                    }
                    v[offset..end].copy_from_slice(data);
                }
            }
            *mount_used = mount_used.saturating_add(delta);
            return Ok(data.len());
        }

        if matches!(self, Self::Inline(_)) && end <= SMALL_PAGED_MAX {
            let old_alloc = self.allocated_bytes();
            let promote_delta = if old_alloc > 0 {
                PAGE_BYTES.saturating_sub(old_alloc)
            } else {
                0
            };
            if mount_used.saturating_add(promote_delta) > max_bytes {
                return Err(Errno::NoSpace);
            }
            self.promote_to_small_paged(pool)?;
            *mount_used = mount_used.saturating_add(promote_delta);
        }

        if matches!(self, Self::SmallPaged { .. }) && end <= SMALL_PAGED_MAX {
            let Self::SmallPaged { size, pages } = self else {
                unreachable!()
            };
            let mut done = 0;
            while done < data.len() {
                let pos = offset + done;
                let page_idx = pos / PAGE_BYTES;
                let within = pos % PAGE_BYTES;
                let take = (data.len() - done).min(PAGE_BYTES - within);
                if let Some(page) = &pages[page_idx] {
                    page.write(within, &data[done..done + take])?;
                } else {
                    if mount_used.saturating_add(PAGE_BYTES) > max_bytes {
                        if done > 0 {
                            *size = (*size).max(offset + done);
                            return Ok(done);
                        }
                        return Err(Errno::NoSpace);
                    }
                    let page = TmpPage::alloc_for_write(pool, within, &data[done..done + take])?;
                    pages[page_idx] = Some(page);
                    *mount_used = mount_used.saturating_add(PAGE_BYTES);
                }
                done += take;
            }
            *size = (*size).max(end);
            return Ok(done);
        }

        if !matches!(self, Self::Paged { .. }) {
            let old_alloc = self.allocated_bytes();
            let promote_delta = if matches!(self, Self::Inline(_)) && old_alloc > 0 {
                PAGE_BYTES.saturating_sub(old_alloc)
            } else {
                0
            };
            if mount_used.saturating_add(promote_delta) > max_bytes {
                return Err(Errno::NoSpace);
            }
            self.promote_to_paged(pool)?;
            *mount_used = mount_used.saturating_add(promote_delta);
        }

        let Self::Paged { size, pages } = self else {
            unreachable!()
        };
        let mut done = 0;
        while done < data.len() {
            let pos = offset + done;
            let page_idx = pos / PAGE_BYTES;
            let within = pos % PAGE_BYTES;
            let take = (data.len() - done).min(PAGE_BYTES - within);
            if let Some(page) = pages.get(&page_idx) {
                page.write(within, &data[done..done + take])?;
            } else {
                if mount_used.saturating_add(PAGE_BYTES) > max_bytes {
                    if done > 0 {
                        *size = (*size).max(offset + done);
                        return Ok(done);
                    }
                    return Err(Errno::NoSpace);
                }
                let page = TmpPage::alloc_for_write(pool, within, &data[done..done + take])?;
                pages.insert(page_idx, page);
                *mount_used = mount_used.saturating_add(PAGE_BYTES);
            }
            done += take;
        }
        *size = (*size).max(end);
        Ok(done)
    }

    fn truncate(
        &mut self,
        new_len: usize,
        max_bytes: usize,
        mount_used: &mut usize,
        pool: &mut Vec<TmpPage>,
    ) -> Result<(), Errno> {
        let old_len = self.len();
        if new_len == old_len {
            return Ok(());
        }
        if new_len > old_len {
            if matches!(self, Self::Inline(_)) && new_len <= INLINE_MAX {
                let delta = new_len - old_len;
                if mount_used.saturating_add(delta) > max_bytes {
                    return Err(Errno::NoSpace);
                }
                if let Self::Inline(v) = self {
                    v.try_reserve(delta).map_err(|_| Errno::NoMem)?;
                    v.resize(new_len, 0);
                }
                *mount_used = mount_used.saturating_add(delta);
                return Ok(());
            }
            if matches!(self, Self::Inline(_)) && new_len <= SMALL_PAGED_MAX {
                let old_alloc = self.allocated_bytes();
                let promote_delta = if old_alloc > 0 {
                    PAGE_BYTES.saturating_sub(old_alloc)
                } else {
                    0
                };
                if mount_used.saturating_add(promote_delta) > max_bytes {
                    return Err(Errno::NoSpace);
                }
                self.promote_to_small_paged(pool)?;
                *mount_used = mount_used.saturating_add(promote_delta);
                if let Self::SmallPaged { size, .. } = self {
                    *size = new_len;
                }
                return Ok(());
            }
            if !matches!(self, Self::Paged { .. }) {
                let old_alloc = self.allocated_bytes();
                let promote_delta = if matches!(self, Self::Inline(_)) && old_alloc > 0 {
                    PAGE_BYTES.saturating_sub(old_alloc)
                } else {
                    0
                };
                if mount_used.saturating_add(promote_delta) > max_bytes {
                    return Err(Errno::NoSpace);
                }
                self.promote_to_paged(pool)?;
                *mount_used = mount_used.saturating_add(promote_delta);
            }
            if let Self::Paged { size, .. } = self {
                *size = new_len;
            }
            return Ok(());
        }

        // new_len < old_len
        match self {
            Self::Inline(v) => {
                let freed = v.len() - new_len;
                v.truncate(new_len);
                *mount_used = mount_used.saturating_sub(freed);
            }
            Self::SmallPaged { size, pages } => {
                let last_valid_idx = if new_len == 0 {
                    None
                } else {
                    Some((new_len - 1) / PAGE_BYTES)
                };
                for (idx, slot) in pages.iter_mut().enumerate() {
                    if last_valid_idx.is_none_or(|last| idx > last) {
                        if let Some(p) = slot.take() {
                            p.recycle(pool);
                            *mount_used = mount_used.saturating_sub(PAGE_BYTES);
                        }
                    }
                }
                if new_len % PAGE_BYTES != 0 {
                    let tail_idx = new_len / PAGE_BYTES;
                    if let Some(page) = pages.get(tail_idx).and_then(|p| p.as_ref()) {
                        page.clear_range(new_len % PAGE_BYTES, PAGE_BYTES);
                    }
                }
                *size = new_len;
            }
            Self::Paged { size, pages } => {
                let last_valid_idx = if new_len == 0 {
                    None
                } else {
                    Some((new_len - 1) / PAGE_BYTES)
                };
                let mut drop_keys = Vec::new();
                for &idx in pages.keys() {
                    if last_valid_idx.is_none_or(|last| idx > last) {
                        drop_keys.push(idx);
                    }
                }
                for idx in drop_keys {
                    if let Some(p) = pages.remove(&idx) {
                        p.recycle(pool);
                        *mount_used = mount_used.saturating_sub(PAGE_BYTES);
                    }
                }
                if new_len % PAGE_BYTES != 0 {
                    let tail_idx = new_len / PAGE_BYTES;
                    if let Some(page) = pages.get(&tail_idx) {
                        page.clear_range(new_len % PAGE_BYTES, PAGE_BYTES);
                    }
                }
                *size = new_len;
            }
        }
        Ok(())
    }
}

enum NodeKind {
    File(FileData),
    Dir {
        parent: u32,
        entries: BTreeMap<String, u32>,
    },
    Symlink(String),
    Special,
}

impl NodeKind {
    fn dir_entry_kind(&self, mode: u16) -> DirEntryKind {
        match mode & 0xf000 {
            0x8000 => DirEntryKind::File,
            0x4000 => DirEntryKind::Directory,
            0xa000 => DirEntryKind::Symlink,
            0x1000 => DirEntryKind::Fifo,
            0x2000 => DirEntryKind::Character,
            0x6000 => DirEntryKind::Block,
            0xc000 => DirEntryKind::Socket,
            _ => DirEntryKind::Unknown,
        }
    }

    fn size(&self) -> u64 {
        match self {
            Self::File(data) => data.len() as u64,
            Self::Dir { entries, .. } => (entries.len() as u64 + 2) * 32,
            Self::Symlink(target) => target.len() as u64,
            Self::Special => 0,
        }
    }

    fn allocated_bytes(&self) -> usize {
        match self {
            Self::File(data) => data.allocated_bytes(),
            _ => 0,
        }
    }
}

struct TmpNode {
    ino: u32,
    mode: u16,
    uid: u32,
    gid: u32,
    rdev: u64,
    links: u32,
    open_refs: usize,
    atime: Timestamp,
    mtime: Timestamp,
    ctime: Timestamp,
    btime: Timestamp,
    kind: NodeKind,
}

impl TmpNode {
    fn metadata(&self, dev: u64) -> Metadata {
        let size = self.kind.size();
        let blocks = (self.kind.allocated_bytes() as u64).div_ceil(512);
        Metadata {
            ino: u64::from(self.ino),
            handle: Some(self.ino),
            dev,
            rdev: self.rdev,
            mode: self.mode,
            links: self.links,
            uid: self.uid,
            gid: self.gid,
            size,
            blocks,
            block_size: PAGE_BYTES as u32,
            atime: Some(self.atime),
            mtime: Some(self.mtime),
            ctime: Some(self.ctime),
            btime: Some(self.btime),
        }
    }

    fn stat_tuple(&self) -> (u16, u64, u16, u64) {
        let size = self.kind.size();
        let blocks = (self.kind.allocated_bytes() as u64).div_ceil(512);
        (
            self.mode,
            size,
            self.links.min(u16::MAX as u32) as u16,
            blocks,
        )
    }
}

struct Mount {
    target: String,
    dev: u64,
    readonly: bool,
    root_ino: u32,
    max_bytes: usize,
    max_inodes: usize,
    used_bytes: usize,
    nodes: BTreeMap<u32, TmpNode>,
}

struct TmpfsState {
    mounts: Vec<Mount>,
    next_handle: u32,
    free_handles: Vec<u32>,
    free_pages: Vec<TmpPage>,
    next_dev: u64,
    ino_to_mount: BTreeMap<u32, usize>,
}

impl TmpfsState {
    const fn new() -> Self {
        Self {
            mounts: Vec::new(),
            next_handle: vfs::TMPFS_HANDLE_START,
            free_handles: Vec::new(),
            free_pages: Vec::new(),
            next_dev: TMPFS_DEV_BASE,
            ino_to_mount: BTreeMap::new(),
        }
    }

    fn alloc_handle(&mut self) -> Result<u32, Errno> {
        if let Some(h) = self.free_handles.pop() {
            return Ok(h);
        }
        if self.next_handle >= vfs::TMPFS_HANDLE_END {
            return Err(Errno::NoSpace);
        }
        let h = self.next_handle;
        self.next_handle += 1;
        Ok(h)
    }

    fn free_handle(&mut self, ino: u32) {
        self.ino_to_mount.remove(&ino);
        if self.free_handles.len() < 65_536 && self.free_handles.try_reserve(1).is_ok() {
            self.free_handles.push(ino);
        }
    }

    fn find_mount_idx_by_ino(&self, ino: u32) -> Result<usize, Errno> {
        self.ino_to_mount.get(&ino).copied().ok_or(Errno::NoEntry)
    }

    fn find_longest_mount(&self, path: &str) -> Option<usize> {
        self.mounts
            .iter()
            .enumerate()
            .filter(|(_, m)| path_within(path, &m.target))
            .max_by_key(|(_, m)| m.target.len())
            .map(|(idx, _)| idx)
    }

    fn remove_node_if_dead(&mut self, mount_idx: usize, ino: u32) -> bool {
        let dead = self.mounts[mount_idx]
            .nodes
            .get(&ino)
            .is_some_and(|n| n.links == 0 && n.open_refs == 0);
        if !dead {
            return false;
        }
        if let Some(node) = self.mounts[mount_idx].nodes.remove(&ino) {
            let freed = node.kind.allocated_bytes();
            self.mounts[mount_idx].used_bytes =
                self.mounts[mount_idx].used_bytes.saturating_sub(freed);
            if let NodeKind::File(data) = node.kind {
                data.recycle_all(&mut self.free_pages);
            }
            self.free_handle(ino);
            return true;
        }
        false
    }
}

static STATE: DebugMutex<TmpfsState> = DebugMutex::new("TMPFS_STATE", TmpfsState::new());

/// 解析 tmpfs 挂载选项字符串（逗号分隔的 `size=`、`mode=`、`nr_inodes=` 等）。
pub(crate) struct MountOpts {
    pub max_bytes: usize,
    pub max_inodes: usize,
    pub root_mode: u16,
}

fn default_max_bytes() -> usize {
    let (total_frames, _) = crate::mm::frame::stats();
    // 与 Linux tmpfs 默认策略一致：默认上限为总物理内存的 50%。
    (total_frames / 2).max(16 * 1024) * PAGE_BYTES
}

fn parse_size_value(raw: &str, total_ram: usize) -> Result<usize, Errno> {
    if raw.is_empty() {
        return Err(Errno::Invalid);
    }
    if let Some(pct) = raw.strip_suffix('%') {
        let p = pct.parse::<usize>().map_err(|_| Errno::Invalid)?;
        if p > 100 {
            return Err(Errno::Invalid);
        }
        return Ok(total_ram / 100 * p);
    }
    let (num_str, mult) = match raw.as_bytes().last().copied() {
        Some(b'k' | b'K') => (&raw[..raw.len() - 1], 1024usize),
        Some(b'm' | b'M') => (&raw[..raw.len() - 1], 1024usize * 1024),
        Some(b'g' | b'G') => (&raw[..raw.len() - 1], 1024usize * 1024 * 1024),
        _ => (raw, 1usize),
    };
    let n = num_str.parse::<usize>().map_err(|_| Errno::Invalid)?;
    n.checked_mul(mult).ok_or(Errno::Invalid)
}

fn parse_mount_options(data: Option<&str>) -> Result<MountOpts, Errno> {
    let (total_frames, _) = crate::mm::frame::stats();
    let total_ram = total_frames.saturating_mul(PAGE_BYTES);
    let mut opts = MountOpts {
        max_bytes: default_max_bytes(),
        max_inodes: DEFAULT_MAX_INODES,
        root_mode: 0o1777,
    };
    let Some(raw) = data else {
        return Ok(opts);
    };
    for part in raw.split(',').filter(|s| !s.is_empty()) {
        if let Some(val) = part.strip_prefix("size=") {
            let bytes = parse_size_value(val, total_ram)?;
            opts.max_bytes = if bytes == 0 {
                default_max_bytes()
            } else {
                bytes
            };
        } else if let Some(val) = part.strip_prefix("nr_blocks=") {
            let blocks = val.parse::<usize>().map_err(|_| Errno::Invalid)?;
            opts.max_bytes = blocks.checked_mul(PAGE_BYTES).ok_or(Errno::Invalid)?;
        } else if let Some(val) = part.strip_prefix("nr_inodes=") {
            let n = val.parse::<usize>().map_err(|_| Errno::Invalid)?;
            opts.max_inodes = if n == 0 { DEFAULT_MAX_INODES } else { n };
        } else if let Some(val) = part.strip_prefix("mode=") {
            let m = u16::from_str_radix(val, 8).map_err(|_| Errno::Invalid)?;
            opts.root_mode = m & 0o7777;
        } else if part.starts_with("uid=")
            || part.starts_with("gid=")
            || part.starts_with("huge=")
            || part.starts_with("mpol=")
            || matches!(part, "noswap" | "defaults" | "rw" | "ro")
        {
            // 接受标准 Linux tmpfs 选项，不因未知兼容字段拒绝挂载。
        } else {
            return Err(Errno::Invalid);
        }
    }
    Ok(opts)
}

/// 挂载一个新的 tmpfs 卷。
pub(super) fn mount(
    source: &str,
    target: &str,
    readonly: bool,
    data: Option<&str>,
) -> Result<(), Errno> {
    if target == "/" {
        return Err(Errno::Busy);
    }
    let opts = parse_mount_options(data)?;
    let mut state = STATE.lock();
    if state
        .mounts
        .iter()
        .any(|m| m.target == target || path_within(&m.target, target))
    {
        return Err(Errno::Busy);
    }
    state.mounts.try_reserve(1).map_err(|_| Errno::NoMem)?;
    let target_owned = copy_string(target)?;
    let root_ino = state.alloc_handle()?;
    let dev = state.next_dev;
    let next_dev = dev.checked_add(1).ok_or(Errno::TooManyFiles)?;
    let ts = now_timestamp();
    let mut nodes = BTreeMap::new();
    nodes.insert(
        root_ino,
        TmpNode {
            ino: root_ino,
            mode: 0o040000 | opts.root_mode,
            uid: 0,
            gid: 0,
            rdev: 0,
            links: 2,
            open_refs: 0,
            atime: ts,
            mtime: ts,
            ctime: ts,
            btime: ts,
            kind: NodeKind::Dir {
                parent: root_ino,
                entries: BTreeMap::new(),
            },
        },
    );
    if let Err(e) = vfs::register_mount(
        vfs::MountKind::TmpFs,
        if source.is_empty() { "tmpfs" } else { source },
        target,
        usize::MAX,
        readonly,
    ) {
        state.free_handle(root_ino);
        return Err(e);
    }
    let mount_idx = state.mounts.len();
    state.mounts.push(Mount {
        target: target_owned,
        dev,
        readonly,
        root_ino,
        max_bytes: opts.max_bytes,
        max_inodes: opts.max_inodes,
        used_bytes: 0,
        nodes,
    });
    state.ino_to_mount.insert(root_ino, mount_idx);
    state.next_dev = next_dev;
    MOUNT_COUNT.fetch_add(1, Ordering::Release);
    Ok(())
}

/// 重新挂载已存在的 tmpfs（调整只读状态及容量选项）。
pub(super) fn remount(target: &str, readonly: bool, data: Option<&str>) -> Result<(), Errno> {
    let opts = if data.is_some_and(|s| !s.is_empty()) {
        Some(parse_mount_options(data)?)
    } else {
        None
    };
    let mut state = STATE.lock();
    let mount = state
        .mounts
        .iter_mut()
        .find(|m| m.target == target)
        .ok_or(Errno::Invalid)?;
    if let Some(opts) = opts {
        if opts.max_bytes < mount.used_bytes {
            return Err(Errno::Invalid);
        }
        mount.max_bytes = opts.max_bytes;
        mount.max_inodes = opts.max_inodes;
    }
    mount.readonly = readonly;
    vfs::set_mount_readonly(target, readonly);
    Ok(())
}

/// 判断路径是否恰好是 tmpfs 挂载点。
pub(super) fn is_mountpoint(path: &str) -> bool {
    if !has_mounts() {
        return false;
    }
    STATE.lock().mounts.iter().any(|m| m.target == path)
}

/// 判断路径是否落在任意 tmpfs 挂载点之下（供 Ext4 快速路径判定）。
pub(super) fn covers_path(path: &str) -> bool {
    if !has_mounts() {
        return false;
    }
    STATE
        .lock()
        .mounts
        .iter()
        .any(|m| path_within(path, &m.target))
}

/// 单锁快路径：解析位于 tmpfs 内的干净绝对路径（无 `.`/`..`/`//`）；
/// 遇到中间符号链接或（`follow == true` 时的）末项符号链接返回 `Ok(None)` 回退通用解析。
pub(super) fn fast_resolve(
    path: &str,
    follow: bool,
    allow_create: bool,
) -> Result<Option<super::ResolvedEntry>, Errno> {
    if !has_mounts() {
        return Ok(None);
    }
    let state = STATE.lock();
    let Some(mount_idx) = state.find_longest_mount(path) else {
        return Ok(None);
    };
    let mount = &state.mounts[mount_idx];
    let rel = &path[mount.target.len()..];
    if rel.is_empty() {
        let root = mount.nodes.get(&mount.root_ino).ok_or(Errno::NoEntry)?;
        return Ok(Some(super::ResolvedEntry::Existing(
            root.metadata(mount.dev),
        )));
    }
    let mut cur = mount.root_ino;
    let mut iter = rel.split('/').filter(|s| !s.is_empty()).peekable();
    while let Some(comp) = iter.next() {
        if comp.len() > 255 {
            return Err(Errno::NameTooLong);
        }
        let is_last = iter.peek().is_none();
        let node = mount.nodes.get(&cur).ok_or(Errno::NoEntry)?;
        let NodeKind::Dir { entries, .. } = &node.kind else {
            return Err(Errno::NotDir);
        };
        let Some(&child_ino) = entries.get(comp) else {
            if allow_create && is_last {
                return Ok(Some(super::ResolvedEntry::Missing { parent: cur }));
            }
            return Err(Errno::NoEntry);
        };
        let child = mount.nodes.get(&child_ino).ok_or(Errno::NoEntry)?;
        if child.mode & 0xf000 == 0xa000 && (follow || !is_last) {
            return Ok(None);
        }
        if is_last {
            return Ok(Some(super::ResolvedEntry::Existing(
                child.metadata(mount.dev),
            )));
        }
        if child.mode & 0xf000 != 0x4000 {
            return Err(Errno::NotDir);
        }
        cur = child_ino;
    }
    let node = mount.nodes.get(&cur).ok_or(Errno::NoEntry)?;
    Ok(Some(super::ResolvedEntry::Existing(
        node.metadata(mount.dev),
    )))
}

/// 单锁快路径：查询位于 tmpfs 内的干净绝对路径对应的 `(parent_ino, child_ino, child_mode)`，
/// 供 `unlink` 避免重复从 `/` 两次解析；遇到中间符号链接或非 tmpfs 路径返回 `Ok(None)`。
pub(super) fn lookup_parent_and_child(path: &str) -> Result<Option<(u32, u32, u16)>, Errno> {
    if !has_mounts() {
        return Ok(None);
    }
    let state = STATE.lock();
    let Some(mount_idx) = state.find_longest_mount(path) else {
        return Ok(None);
    };
    let mount = &state.mounts[mount_idx];
    let rel = &path[mount.target.len()..];
    if rel.is_empty() {
        return Ok(None);
    }
    let mut cur = mount.root_ino;
    let mut iter = rel.split('/').filter(|s| !s.is_empty()).peekable();
    while let Some(comp) = iter.next() {
        if comp.len() > 255 {
            return Err(Errno::NameTooLong);
        }
        let is_last = iter.peek().is_none();
        let node = mount.nodes.get(&cur).ok_or(Errno::NoEntry)?;
        let NodeKind::Dir { entries, .. } = &node.kind else {
            return Err(Errno::NotDir);
        };
        let Some(&child_ino) = entries.get(comp) else {
            if is_last && mount.readonly {
                return Err(Errno::ReadOnly);
            }
            return Err(Errno::NoEntry);
        };
        let child = mount.nodes.get(&child_ino).ok_or(Errno::NoEntry)?;
        if is_last {
            return Ok(Some((cur, child_ino, child.mode)));
        }
        if child.mode & 0xf000 == 0xa000 {
            return Ok(None);
        }
        if child.mode & 0xf000 != 0x4000 {
            return Err(Errno::NotDir);
        }
        cur = child_ino;
    }
    Ok(None)
}

/// 卸载指定 tmpfs 挂载点；若有活跃引用或子挂载则返回 EBUSY。
pub(super) fn unmount(target: &str) -> Result<(), Errno> {
    if !has_mounts() {
        return Err(Errno::Invalid);
    }
    if vfs::has_child_mount(target) || super::context::directory_busy(target) {
        return Err(Errno::Busy);
    }
    let removed_inos: Vec<u32> = {
        let mut state = STATE.lock();
        let pos = state
            .mounts
            .iter()
            .position(|m| m.target == target)
            .ok_or(Errno::Invalid)?;
        if state.mounts[pos].nodes.values().any(|n| n.open_refs > 0) {
            return Err(Errno::Busy);
        }
        let mount = state.mounts.remove(pos);
        let inos: Vec<u32> = mount.nodes.keys().copied().collect();
        for &ino in &inos {
            state.free_handle(ino);
        }
        // 修正后续挂载点在 ino_to_mount 中的索引。
        let TmpfsState {
            mounts,
            ino_to_mount,
            ..
        } = &mut *state;
        for (idx, m) in mounts.iter().enumerate().skip(pos) {
            for &ino in m.nodes.keys() {
                ino_to_mount.insert(ino, idx);
            }
        }
        drop(mount);
        if state.mounts.is_empty() {
            state.free_pages.clear();
        }
        MOUNT_COUNT.fetch_sub(1, Ordering::Release);
        vfs::unregister_mount(target);
        inos
    };
    for ino in removed_inos {
        super::xattr::purge_inode(ino);
    }
    Ok(())
}

/// 在 tmpfs 挂载点中按绝对路径查找 inode。
pub(super) fn lookup(path: &str) -> Result<Option<u32>, Errno> {
    if !has_mounts() {
        return Ok(None);
    }
    let state = STATE.lock();
    let Some(mount_idx) = state.find_longest_mount(path) else {
        return Ok(None);
    };
    let mount = &state.mounts[mount_idx];
    let mut cur = mount.root_ino;
    for comp in path[mount.target.len()..]
        .split('/')
        .filter(|s| !s.is_empty())
    {
        let node = mount.nodes.get(&cur).ok_or(Errno::NoEntry)?;
        let NodeKind::Dir { parent, entries } = &node.kind else {
            return Err(Errno::NotDir);
        };
        cur = match comp {
            "." => cur,
            ".." => *parent,
            name => *entries.get(name).ok_or(Errno::NoEntry)?,
        };
    }
    Ok(Some(cur))
}

pub(super) fn stat(ino: u32) -> Result<(u16, u64, u16, u64), Errno> {
    let state = STATE.lock();
    let idx = state.find_mount_idx_by_ino(ino)?;
    let node = state.mounts[idx].nodes.get(&ino).ok_or(Errno::NoEntry)?;
    Ok(node.stat_tuple())
}

pub(super) fn metadata(ino: u32) -> Result<Metadata, Errno> {
    let state = STATE.lock();
    let idx = state.find_mount_idx_by_ino(ino)?;
    let mount = &state.mounts[idx];
    let node = mount.nodes.get(&ino).ok_or(Errno::NoEntry)?;
    Ok(node.metadata(mount.dev))
}

pub(super) fn readonly(ino: u32) -> Result<bool, Errno> {
    let state = STATE.lock();
    let idx = state.find_mount_idx_by_ino(ino)?;
    Ok(state.mounts[idx].readonly)
}

pub(super) fn filesystem_stats(ino: u32) -> Result<FileSystemStats, Errno> {
    let state = STATE.lock();
    let idx = state.find_mount_idx_by_ino(ino)?;
    let mount = &state.mounts[idx];
    let (_, free_frames) = crate::mm::frame::stats();
    let total_blocks = (mount.max_bytes / PAGE_BYTES) as u64;
    let used_blocks = mount.used_bytes.div_ceil(PAGE_BYTES) as u64;
    let quota_free = total_blocks.saturating_sub(used_blocks);
    let ram_free = free_frames.saturating_sub(MIN_RESERVE_FRAMES) as u64;
    let free_blocks = quota_free.min(ram_free);
    let used_inodes = mount.nodes.len() as u64;
    let total_inodes = mount.max_inodes as u64;
    let free_inodes = total_inodes.saturating_sub(used_inodes);
    Ok(FileSystemStats {
        kind: TMPFS_MAGIC,
        block_size: PAGE_BYTES as u64,
        blocks: total_blocks,
        free_blocks,
        available_blocks: free_blocks,
        files: total_inodes,
        free_files: free_inodes,
        id: mount.dev,
        flags: if mount.readonly { 0x21 } else { 0x20 },
    })
}

pub(super) fn read_link(ino: u32) -> Result<String, Errno> {
    let state = STATE.lock();
    let idx = state.find_mount_idx_by_ino(ino)?;
    let node = state.mounts[idx].nodes.get(&ino).ok_or(Errno::NoEntry)?;
    match &node.kind {
        NodeKind::Symlink(target) => copy_string(target),
        _ => Err(Errno::Invalid),
    }
}

fn create_inner(
    parent: u32,
    name: &str,
    mode: u16,
    rdev: u64,
    owner: (u32, u32),
    kind: NodeKind,
) -> Result<u32, Errno> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(Errno::Invalid);
    }
    if name.len() > 255 {
        return Err(Errno::NameTooLong);
    }
    let name_owned = copy_string(name)?;
    let mut state = STATE.lock();
    let idx = state.find_mount_idx_by_ino(parent)?;
    if state.mounts[idx].readonly {
        return Err(Errno::ReadOnly);
    }
    if state.mounts[idx].nodes.len() >= state.mounts[idx].max_inodes {
        return Err(Errno::NoSpace);
    }
    {
        let pnode = state.mounts[idx].nodes.get(&parent).ok_or(Errno::NoEntry)?;
        let NodeKind::Dir { entries, .. } = &pnode.kind else {
            return Err(Errno::NotDir);
        };
        if entries.contains_key(name) {
            return Err(Errno::Exists);
        }
    }
    let ino = state.alloc_handle()?;
    let ts = now_timestamp();
    let is_dir = matches!(kind, NodeKind::Dir { .. });
    let node = TmpNode {
        ino,
        mode,
        uid: owner.0,
        gid: owner.1,
        rdev,
        links: if is_dir { 2 } else { 1 },
        open_refs: 0,
        atime: ts,
        mtime: ts,
        ctime: ts,
        btime: ts,
        kind,
    };
    state.mounts[idx].nodes.insert(ino, node);
    state.ino_to_mount.insert(ino, idx);
    if let Some(pnode) = state.mounts[idx].nodes.get_mut(&parent) {
        if let NodeKind::Dir { entries, .. } = &mut pnode.kind {
            entries.insert(name_owned, ino);
        }
        if is_dir {
            pnode.links = pnode.links.saturating_add(1);
        }
        pnode.mtime = ts;
        pnode.ctime = ts;
    }
    Ok(ino)
}

pub(super) fn create(parent: u32, name: &str, mode: u16, owner: (u32, u32)) -> Result<u32, Errno> {
    let ftype = mode & 0xf000;
    let (norm_mode, kind) = match ftype {
        0 | 0x8000 => (0x8000 | (mode & 0o7777), NodeKind::File(FileData::empty())),
        0x4000 => (
            0x4000 | (mode & 0o7777),
            NodeKind::Dir {
                parent,
                entries: BTreeMap::new(),
            },
        ),
        0x1000 | 0x2000 | 0x6000 | 0xc000 => (mode, NodeKind::Special),
        _ => return Err(Errno::Invalid),
    };
    create_inner(parent, name, norm_mode, 0, owner, kind)
}

pub(super) fn create_node(
    parent: u32,
    name: &str,
    mode: u16,
    rdev: u64,
    owner: (u32, u32),
) -> Result<u32, Errno> {
    let ftype = mode & 0xf000;
    let kind = match ftype {
        0 | 0x8000 => NodeKind::File(FileData::empty()),
        0x1000 | 0x2000 | 0x6000 | 0xc000 => NodeKind::Special,
        _ => return Err(Errno::Invalid),
    };
    let norm_mode = if ftype == 0 {
        0x8000 | (mode & 0o7777)
    } else {
        mode
    };
    create_inner(parent, name, norm_mode, rdev, owner, kind)
}

pub(super) fn create_fifo(
    parent: u32,
    name: &str,
    mode: u16,
    owner: (u32, u32),
) -> Result<u32, Errno> {
    create_inner(
        parent,
        name,
        0x1000 | (mode & 0o7777),
        0,
        owner,
        NodeKind::Special,
    )
}

pub(super) fn symlink(
    parent: u32,
    name: &str,
    target: &str,
    uid: u32,
    gid: u32,
) -> Result<u32, Errno> {
    if target.is_empty() {
        return Err(Errno::NoEntry);
    }
    let target_owned = copy_string(target)?;
    create_inner(
        parent,
        name,
        0o120777,
        0,
        (uid, gid),
        NodeKind::Symlink(target_owned),
    )
}

pub(super) fn link(ino: u32, parent: u32, name: &str) -> Result<(), Errno> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(Errno::Invalid);
    }
    if name.len() > 255 {
        return Err(Errno::NameTooLong);
    }
    let name_owned = copy_string(name)?;
    let mut state = STATE.lock();
    let src_idx = state.find_mount_idx_by_ino(ino)?;
    let dst_idx = state.find_mount_idx_by_ino(parent)?;
    if src_idx != dst_idx {
        return Err(Errno::CrossDevice);
    }
    if state.mounts[dst_idx].readonly {
        return Err(Errno::ReadOnly);
    }
    let src_mode = state.mounts[dst_idx]
        .nodes
        .get(&ino)
        .ok_or(Errno::NoEntry)?
        .mode;
    if src_mode & 0xf000 == 0x4000 {
        return Err(Errno::Perm);
    }
    {
        let pnode = state.mounts[dst_idx]
            .nodes
            .get(&parent)
            .ok_or(Errno::NoEntry)?;
        let NodeKind::Dir { entries, .. } = &pnode.kind else {
            return Err(Errno::NotDir);
        };
        if entries.contains_key(name) {
            return Err(Errno::Exists);
        }
    }
    let ts = now_timestamp();
    if let Some(snode) = state.mounts[dst_idx].nodes.get_mut(&ino) {
        snode.links = snode.links.saturating_add(1);
        snode.ctime = ts;
    }
    if let Some(pnode) = state.mounts[dst_idx].nodes.get_mut(&parent) {
        if let NodeKind::Dir { entries, .. } = &mut pnode.kind {
            entries.insert(name_owned, ino);
        }
        pnode.mtime = ts;
        pnode.ctime = ts;
    }
    Ok(())
}

pub(super) fn unlink(parent: u32, ino: u32, name: &str) -> Result<bool, Errno> {
    let mut state = STATE.lock();
    let idx = state.find_mount_idx_by_ino(parent)?;
    if state.mounts[idx].readonly {
        return Err(Errno::ReadOnly);
    }
    {
        let pnode = state.mounts[idx].nodes.get(&parent).ok_or(Errno::NoEntry)?;
        let NodeKind::Dir { entries, .. } = &pnode.kind else {
            return Err(Errno::NotDir);
        };
        let Some(&entry_ino) = entries.get(name) else {
            return Err(Errno::NoEntry);
        };
        if entry_ino != ino {
            return Err(Errno::NoEntry);
        }
    }
    {
        let target = state.mounts[idx].nodes.get(&ino).ok_or(Errno::NoEntry)?;
        if target.mode & 0xf000 == 0x4000 {
            return Err(Errno::IsDir);
        }
    }
    let ts = now_timestamp();
    if let Some(pnode) = state.mounts[idx].nodes.get_mut(&parent) {
        if let NodeKind::Dir { entries, .. } = &mut pnode.kind {
            entries.remove(name);
        }
        pnode.mtime = ts;
        pnode.ctime = ts;
    }
    if let Some(target) = state.mounts[idx].nodes.get_mut(&ino) {
        target.links = target.links.saturating_sub(1);
        target.ctime = ts;
    }
    let reclaimed = state.remove_node_if_dead(idx, ino);
    drop(state);
    if reclaimed {
        super::xattr::purge_inode(ino);
    }
    Ok(reclaimed)
}

pub(super) fn rmdir(parent: u32, ino: u32, name: &str) -> Result<(), Errno> {
    let mut state = STATE.lock();
    let idx = state.find_mount_idx_by_ino(parent)?;
    if state.mounts[idx].readonly {
        return Err(Errno::ReadOnly);
    }
    if ino == state.mounts[idx].root_ino {
        return Err(Errno::Busy);
    }
    {
        let pnode = state.mounts[idx].nodes.get(&parent).ok_or(Errno::NoEntry)?;
        let NodeKind::Dir { entries, .. } = &pnode.kind else {
            return Err(Errno::NotDir);
        };
        if entries.get(name).copied() != Some(ino) {
            return Err(Errno::NoEntry);
        }
    }
    {
        let target = state.mounts[idx].nodes.get(&ino).ok_or(Errno::NoEntry)?;
        let NodeKind::Dir { entries, .. } = &target.kind else {
            return Err(Errno::NotDir);
        };
        if !entries.is_empty() {
            return Err(Errno::NotEmpty);
        }
    }
    let ts = now_timestamp();
    if let Some(pnode) = state.mounts[idx].nodes.get_mut(&parent) {
        if let NodeKind::Dir { entries, .. } = &mut pnode.kind {
            entries.remove(name);
        }
        pnode.links = pnode.links.saturating_sub(1);
        pnode.mtime = ts;
        pnode.ctime = ts;
    }
    if let Some(target) = state.mounts[idx].nodes.get_mut(&ino) {
        target.links = 0;
        target.ctime = ts;
    }
    let reclaimed = state.remove_node_if_dead(idx, ino);
    drop(state);
    if reclaimed {
        super::xattr::purge_inode(ino);
    }
    Ok(())
}

fn is_descendant(mount: &Mount, candidate_ancestor: u32, mut cur: u32) -> bool {
    for _ in 0..=mount.nodes.len() {
        if cur == candidate_ancestor {
            return true;
        }
        let Some(node) = mount.nodes.get(&cur) else {
            return false;
        };
        let NodeKind::Dir { parent, .. } = node.kind else {
            return false;
        };
        if parent == cur {
            return false;
        }
        cur = parent;
    }
    false
}

pub(super) fn rename(
    old_parent: u32,
    old_name: &str,
    new_parent: u32,
    new_name: &str,
    flags: u32,
    owner: (u32, u32),
) -> Result<Option<u32>, Errno> {
    if old_name.is_empty()
        || new_name.is_empty()
        || matches!(old_name, "." | "..")
        || matches!(new_name, "." | "..")
        || old_name.contains('/')
        || new_name.contains('/')
    {
        return Err(Errno::Invalid);
    }
    if new_name.len() > 255 {
        return Err(Errno::NameTooLong);
    }
    let no_replace = flags & super::RENAME_NOREPLACE != 0;
    let exchange = flags & super::RENAME_EXCHANGE != 0;
    let whiteout = flags & super::RENAME_WHITEOUT != 0;
    let new_name_owned = copy_string(new_name)?;
    let old_name_owned = if exchange || whiteout {
        Some(copy_string(old_name)?)
    } else {
        None
    };

    let mut state = STATE.lock();
    let old_idx = state.find_mount_idx_by_ino(old_parent)?;
    let new_idx = state.find_mount_idx_by_ino(new_parent)?;
    if old_idx != new_idx {
        return Err(Errno::CrossDevice);
    }
    if state.mounts[old_idx].readonly {
        return Err(Errno::ReadOnly);
    }

    let old_ino = {
        let p = state.mounts[old_idx]
            .nodes
            .get(&old_parent)
            .ok_or(Errno::NoEntry)?;
        let NodeKind::Dir { entries, .. } = &p.kind else {
            return Err(Errno::NotDir);
        };
        *entries.get(old_name).ok_or(Errno::NoEntry)?
    };
    let existing_new_ino = {
        let p = state.mounts[old_idx]
            .nodes
            .get(&new_parent)
            .ok_or(Errno::NoEntry)?;
        let NodeKind::Dir { entries, .. } = &p.kind else {
            return Err(Errno::NotDir);
        };
        entries.get(new_name).copied()
    };

    let old_is_dir = state.mounts[old_idx]
        .nodes
        .get(&old_ino)
        .ok_or(Errno::NoEntry)?
        .mode
        & 0xf000
        == 0x4000;

    if exchange {
        let new_ino = existing_new_ino.ok_or(Errno::NoEntry)?;
        if old_parent == new_parent && old_name == new_name {
            return Ok(None);
        }
        let new_is_dir = state.mounts[old_idx]
            .nodes
            .get(&new_ino)
            .ok_or(Errno::NoEntry)?
            .mode
            & 0xf000
            == 0x4000;
        if old_is_dir && is_descendant(&state.mounts[old_idx], old_ino, new_parent) {
            return Err(Errno::Invalid);
        }
        if new_is_dir && is_descendant(&state.mounts[old_idx], new_ino, old_parent) {
            return Err(Errno::Invalid);
        }
        let ts = now_timestamp();
        let Some(old_key) = old_name_owned else {
            return Err(Errno::Invalid);
        };
        if old_parent == new_parent {
            if let Some(p) = state.mounts[old_idx].nodes.get_mut(&old_parent) {
                if let NodeKind::Dir { entries, .. } = &mut p.kind {
                    entries.insert(old_key, new_ino);
                    entries.insert(new_name_owned, old_ino);
                }
                p.mtime = ts;
                p.ctime = ts;
            }
        } else {
            if let Some(p) = state.mounts[old_idx].nodes.get_mut(&old_parent) {
                if let NodeKind::Dir { entries, .. } = &mut p.kind {
                    entries.insert(old_key, new_ino);
                }
                if old_is_dir && !new_is_dir {
                    p.links = p.links.saturating_sub(1);
                } else if !old_is_dir && new_is_dir {
                    p.links = p.links.saturating_add(1);
                }
                p.mtime = ts;
                p.ctime = ts;
            }
            if let Some(p) = state.mounts[old_idx].nodes.get_mut(&new_parent) {
                if let NodeKind::Dir { entries, .. } = &mut p.kind {
                    entries.insert(new_name_owned, old_ino);
                }
                if new_is_dir && !old_is_dir {
                    p.links = p.links.saturating_sub(1);
                } else if !new_is_dir && old_is_dir {
                    p.links = p.links.saturating_add(1);
                }
                p.mtime = ts;
                p.ctime = ts;
            }
            if old_is_dir {
                if let Some(n) = state.mounts[old_idx].nodes.get_mut(&old_ino) {
                    if let NodeKind::Dir { parent, .. } = &mut n.kind {
                        *parent = new_parent;
                    }
                    n.ctime = ts;
                }
            }
            if new_is_dir {
                if let Some(n) = state.mounts[old_idx].nodes.get_mut(&new_ino) {
                    if let NodeKind::Dir { parent, .. } = &mut n.kind {
                        *parent = old_parent;
                    }
                    n.ctime = ts;
                }
            }
        }
        return Ok(None);
    }

    if let Some(new_ino) = existing_new_ino {
        if no_replace {
            return Err(Errno::Exists);
        }
        if new_ino == old_ino {
            return Ok(None);
        }
        let target = state.mounts[old_idx]
            .nodes
            .get(&new_ino)
            .ok_or(Errno::NoEntry)?;
        let new_is_dir = target.mode & 0xf000 == 0x4000;
        if old_is_dir && !new_is_dir {
            return Err(Errno::NotDir);
        }
        if !old_is_dir && new_is_dir {
            return Err(Errno::IsDir);
        }
        if new_is_dir {
            if let NodeKind::Dir { entries, .. } = &target.kind {
                if !entries.is_empty() {
                    return Err(Errno::NotEmpty);
                }
            }
        }
    }

    if old_is_dir && is_descendant(&state.mounts[old_idx], old_ino, new_parent) {
        return Err(Errno::Invalid);
    }

    let whiteout_ino = if whiteout {
        if state.mounts[old_idx].nodes.len() >= state.mounts[old_idx].max_inodes {
            return Err(Errno::NoSpace);
        }
        Some(state.alloc_handle()?)
    } else {
        None
    };

    let ts = now_timestamp();
    // 从旧父目录移除（或放入 whiteout 字符设备 0:0）。
    if let Some(p) = state.mounts[old_idx].nodes.get_mut(&old_parent) {
        if let NodeKind::Dir { entries, .. } = &mut p.kind {
            if let (Some(w_ino), Some(old_key)) = (whiteout_ino, old_name_owned) {
                entries.insert(old_key, w_ino);
            } else {
                entries.remove(old_name);
            }
        }
        if old_is_dir && old_parent != new_parent {
            p.links = p.links.saturating_sub(1);
        }
        p.mtime = ts;
        p.ctime = ts;
    }
    if let Some(w_ino) = whiteout_ino {
        state.mounts[old_idx].nodes.insert(
            w_ino,
            TmpNode {
                ino: w_ino,
                mode: 0o020000,
                uid: owner.0,
                gid: owner.1,
                rdev: 0,
                links: 1,
                open_refs: 0,
                atime: ts,
                mtime: ts,
                ctime: ts,
                btime: ts,
                kind: NodeKind::Special,
            },
        );
        state.ino_to_mount.insert(w_ino, old_idx);
    }

    // 写入新父目录。
    let replaced_dir = existing_new_ino.is_some_and(|n_ino| {
        state.mounts[old_idx]
            .nodes
            .get(&n_ino)
            .is_some_and(|n| n.mode & 0xf000 == 0x4000)
    });
    if let Some(p) = state.mounts[old_idx].nodes.get_mut(&new_parent) {
        if let NodeKind::Dir { entries, .. } = &mut p.kind {
            entries.insert(new_name_owned, old_ino);
        }
        if old_is_dir && old_parent != new_parent && !replaced_dir {
            p.links = p.links.saturating_add(1);
        }
        p.mtime = ts;
        p.ctime = ts;
    }
    if old_is_dir && old_parent != new_parent {
        if let Some(n) = state.mounts[old_idx].nodes.get_mut(&old_ino) {
            if let NodeKind::Dir { parent, .. } = &mut n.kind {
                *parent = new_parent;
            }
            n.ctime = ts;
        }
    } else if let Some(n) = state.mounts[old_idx].nodes.get_mut(&old_ino) {
        n.ctime = ts;
    }

    let mut reclaimed = None;
    if let Some(new_ino) = existing_new_ino {
        if let Some(target) = state.mounts[old_idx].nodes.get_mut(&new_ino) {
            if replaced_dir {
                target.links = 0;
            } else {
                target.links = target.links.saturating_sub(1);
            }
            target.ctime = ts;
        }
        if state.remove_node_if_dead(old_idx, new_ino) {
            reclaimed = Some(new_ino);
        }
    }
    drop(state);
    if let Some(ino) = reclaimed {
        super::xattr::purge_inode(ino);
    }
    Ok(reclaimed)
}

pub(super) fn read_dir(
    ino: u32,
    offset: usize,
    mut visit: impl FnMut(DirEntry<'_>) -> bool,
) -> Result<usize, Errno> {
    // 拷贝一份轻量目录快照后释放锁，避免回调期间持锁。
    let snapshot: Vec<(u32, DirEntryKind, String)> = {
        let state = STATE.lock();
        let idx = state.find_mount_idx_by_ino(ino)?;
        let mount = &state.mounts[idx];
        let node = mount.nodes.get(&ino).ok_or(Errno::NoEntry)?;
        let NodeKind::Dir { parent, entries } = &node.kind else {
            return Err(Errno::NotDir);
        };
        let total = entries.len() + 2;
        if offset >= total {
            return Ok(offset);
        }
        let mut out = Vec::new();
        out.try_reserve(total - offset).map_err(|_| Errno::NoMem)?;
        if offset == 0 {
            out.push((ino, DirEntryKind::Directory, copy_string(".")?));
        }
        if offset <= 1 {
            out.push((*parent, DirEntryKind::Directory, copy_string("..")?));
        }
        let skip = offset.saturating_sub(2);
        for (name, &child_ino) in entries.iter().skip(skip) {
            let kind = mount
                .nodes
                .get(&child_ino)
                .map_or(DirEntryKind::Unknown, |n| n.kind.dir_entry_kind(n.mode));
            out.push((child_ino, kind, copy_string(name)?));
        }
        out
    };
    let mut next = offset;
    for (child_ino, kind, name) in &snapshot {
        next += 1;
        if !visit(DirEntry {
            inode: *child_ino,
            kind: match kind {
                DirEntryKind::Unknown => DirEntryKind::Unknown,
                DirEntryKind::File => DirEntryKind::File,
                DirEntryKind::Directory => DirEntryKind::Directory,
                DirEntryKind::Character => DirEntryKind::Character,
                DirEntryKind::Block => DirEntryKind::Block,
                DirEntryKind::Fifo => DirEntryKind::Fifo,
                DirEntryKind::Socket => DirEntryKind::Socket,
                DirEntryKind::Symlink => DirEntryKind::Symlink,
            },
            name: name.as_bytes(),
            next,
        }) {
            break;
        }
    }
    Ok(next)
}

pub(super) fn read_raw(ino: u32, offset: usize, dst: &mut [u8]) -> Result<usize, Errno> {
    let state = STATE.lock();
    let idx = state.find_mount_idx_by_ino(ino)?;
    let node = state.mounts[idx].nodes.get(&ino).ok_or(Errno::BadF)?;
    match &node.kind {
        NodeKind::File(data) => data.read(offset, dst),
        NodeKind::Dir { .. } => Err(Errno::IsDir),
        _ => Err(Errno::Invalid),
    }
}

/// tmpfs 普通文件零中间缓冲直通读；用户页未常驻可写时返回 `Ok(None)` 回退标准路径。
pub(super) fn try_read_to_user(
    ino: u32,
    offset: usize,
    len: usize,
    space: &crate::mm::address_space::UserAddressSpace,
    vaddr: usize,
) -> Result<Option<usize>, Errno> {
    let state = STATE.lock();
    let idx = state.find_mount_idx_by_ino(ino)?;
    let node = state.mounts[idx].nodes.get(&ino).ok_or(Errno::BadF)?;
    match &node.kind {
        NodeKind::File(data) => data.try_read_to_user(offset, len, space, vaddr),
        NodeKind::Dir { .. } => Err(Errno::IsDir),
        _ => Err(Errno::Invalid),
    }
}

pub(super) fn write_raw_with_old_size(
    ino: u32,
    offset: usize,
    src: &[u8],
) -> Result<(usize, usize), Errno> {
    let mut state = STATE.lock();
    let idx = state.find_mount_idx_by_ino(ino)?;
    let TmpfsState {
        mounts, free_pages, ..
    } = &mut *state;
    let mount = &mut mounts[idx];
    if mount.readonly {
        return Err(Errno::ReadOnly);
    }
    let max_bytes = mount.max_bytes;
    let mut used = mount.used_bytes;
    let node = mount.nodes.get_mut(&ino).ok_or(Errno::BadF)?;
    let NodeKind::File(data) = &mut node.kind else {
        return Err(Errno::Invalid);
    };
    let old = data.len();
    let n = data.write(offset, src, max_bytes, &mut used, free_pages)?;
    let ts = now_timestamp();
    node.mtime = ts;
    node.ctime = ts;
    mount.used_bytes = used;
    Ok((n, old))
}

pub(super) fn truncate(ino: u32, length: u64) -> Result<(), Errno> {
    let new_len = usize::try_from(length).map_err(|_| Errno::FileTooBig)?;
    let mut state = STATE.lock();
    let idx = state.find_mount_idx_by_ino(ino)?;
    let TmpfsState {
        mounts, free_pages, ..
    } = &mut *state;
    let mount = &mut mounts[idx];
    if mount.readonly {
        return Err(Errno::ReadOnly);
    }
    let max_bytes = mount.max_bytes;
    let mut used = mount.used_bytes;
    let node = mount.nodes.get_mut(&ino).ok_or(Errno::BadF)?;
    let NodeKind::File(data) = &mut node.kind else {
        return Err(Errno::Invalid);
    };
    data.truncate(new_len, max_bytes, &mut used, free_pages)?;
    let ts = now_timestamp();
    node.mtime = ts;
    node.ctime = ts;
    mount.used_bytes = used;
    Ok(())
}

pub(super) fn chmod(ino: u32, mode: u16) -> Result<(), Errno> {
    let mut state = STATE.lock();
    let idx = state.find_mount_idx_by_ino(ino)?;
    if state.mounts[idx].readonly {
        return Err(Errno::ReadOnly);
    }
    let node = state.mounts[idx]
        .nodes
        .get_mut(&ino)
        .ok_or(Errno::NoEntry)?;
    node.mode = (node.mode & 0xf000) | (mode & 0o7777);
    node.ctime = now_timestamp();
    Ok(())
}

pub(super) fn set_owner(ino: u32, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
    let mut state = STATE.lock();
    let idx = state.find_mount_idx_by_ino(ino)?;
    if state.mounts[idx].readonly {
        return Err(Errno::ReadOnly);
    }
    let node = state.mounts[idx]
        .nodes
        .get_mut(&ino)
        .ok_or(Errno::NoEntry)?;
    if let Some(u) = uid {
        node.uid = u;
    }
    if let Some(g) = gid {
        node.gid = g;
    }
    node.ctime = now_timestamp();
    Ok(())
}

pub(super) fn update_times(ino: u32, times: [TimeUpdate; 2]) -> Result<(), Errno> {
    let mut state = STATE.lock();
    let idx = state.find_mount_idx_by_ino(ino)?;
    if state.mounts[idx].readonly {
        return Err(Errno::ReadOnly);
    }
    let now = now_timestamp();
    let node = state.mounts[idx]
        .nodes
        .get_mut(&ino)
        .ok_or(Errno::NoEntry)?;
    match times[0] {
        TimeUpdate::Set(ts) => node.atime = ts,
        TimeUpdate::Now => node.atime = now,
        TimeUpdate::Omit => {}
    }
    match times[1] {
        TimeUpdate::Set(ts) => node.mtime = ts,
        TimeUpdate::Now => node.mtime = now,
        TimeUpdate::Omit => {}
    }
    node.ctime = now;
    Ok(())
}

pub(super) fn retain(ino: u32) -> Result<(), Errno> {
    let mut state = STATE.lock();
    let idx = state.find_mount_idx_by_ino(ino)?;
    let node = state.mounts[idx]
        .nodes
        .get_mut(&ino)
        .ok_or(Errno::NoEntry)?;
    node.open_refs = node.open_refs.saturating_add(1);
    Ok(())
}

/// 递减打开引用计数，若已无硬链接且无存活引用则立即回收节点及物理页帧。
pub(super) fn release(ino: u32) -> bool {
    let reclaimed = {
        let mut state = STATE.lock();
        let Ok(idx) = state.find_mount_idx_by_ino(ino) else {
            return false;
        };
        if let Some(node) = state.mounts[idx].nodes.get_mut(&ino) {
            node.open_refs = node.open_refs.saturating_sub(1);
        }
        state.remove_node_if_dead(idx, ino)
    };
    if reclaimed {
        super::xattr::purge_inode(ino);
    }
    reclaimed
}
