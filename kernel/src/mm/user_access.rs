//! 用户内存访问：内核与用户地址空间之间的数据复制——地址范围校验、
//! 逐页翻译与权限校验、经 `ostd::mm::page_table::UserPhys` 安全复制；用户指针不构造为 Rust 引用。
#![forbid(unsafe_code)]

use alloc::{string::String, vec::Vec};
use polyhal::pagetable::{MappingFlags, PAGE_SIZE};

use super::{
    address_space::{UserAddressSpace, USER_TOP},
    page_table::UserPhys,
};

/// 用户缓冲区访问失败原因
#[derive(Debug)]
pub enum AccessError {
    /// 地址溢出、越界、未映射、非用户页或权限不符 → EFAULT
    Fault,
    /// 用户态直接访存需报告 SIGBUS；系统调用复制仍转换为 EFAULT。
    FileFault,
    FileIo,
    OutOfMemory,
}

impl From<super::address_space::MapError> for AccessError {
    fn from(error: super::address_space::MapError) -> Self {
        match error {
            super::address_space::MapError::FileFault => Self::FileFault,
            super::address_space::MapError::FileIo => Self::FileIo,
            super::address_space::MapError::OutOfMemory => Self::OutOfMemory,
            _ => Self::Fault,
        }
    }
}

/// 栈上小页表缓存上限：覆盖 17 页（支持任意对齐的 64 KiB 读写），避免大块文件/管道/网络 I/O 堆分配。
const INLINE_PAGES: usize = 17;

/// 第一遍校验整段并记录已校验的用户物理页凭证与页内长度；短传输直接落栈数组（零堆分配），
/// 长传输退回 `Vec` 或两遍慢路径。缓存内容不跨调用保存。
enum PreparedPages {
    Inline {
        entries: [Option<(UserPhys, usize)>; INLINE_PAGES],
        len: usize,
    },
    Heap(Vec<(UserPhys, usize)>),
}

/// 检查用户缓冲区地址区间是否有效且完全落在用户虚拟地址空间内（等价于 Linux access_ok）。
pub fn check_user_range(vaddr: usize, len: usize) -> Result<(), AccessError> {
    if vaddr == 0 && len > 0 {
        return Err(AccessError::Fault);
    }
    check_span(vaddr, len).map(|_| ())
}

/// 无缺页快速校验 `[vaddr, vaddr + len)` 是否全部常驻且具备 `U | R` 权限（不触发缺页与磁盘 I/O）。
pub fn try_check_readable_resident(space: &UserAddressSpace, vaddr: usize, len: usize) -> bool {
    let Ok(end) = check_span(vaddr, len) else {
        return false;
    };
    if len == 0 {
        return true;
    }
    let req = MappingFlags::U | MappingFlags::R;
    let mut va = vaddr;
    while va < end {
        let Some(uphys) = space.translate_user(va) else {
            return false;
        };
        if !uphys.flags().contains(req) {
            return false;
        }
        let n = ((va / PAGE_SIZE + 1) * PAGE_SIZE).min(end) - va;
        va += n;
    }
    true
}

/// 无缺页快速从常驻用户页拷贝至内核切片；任一页未常驻或无 `U | R` 权限返回 `None`（由调用方回退慢路径）。
pub fn try_copy_from_resident(
    space: &UserAddressSpace,
    vaddr: usize,
    dst: &mut [u8],
) -> Option<()> {
    let len = dst.len();
    let end = check_span(vaddr, len).ok()?;
    if len == 0 {
        return Some(());
    }
    let req = MappingFlags::U | MappingFlags::R;
    let mut va = vaddr;
    let mut off = 0usize;
    while va < end {
        let uphys = space.translate_user(va)?;
        if !uphys.flags().contains(req) {
            return None;
        }
        let n = ((va / PAGE_SIZE + 1) * PAGE_SIZE).min(end) - va;
        if !uphys.copy_from(0, &mut dst[off..off + n]) {
            return None;
        }
        va += n;
        off += n;
    }
    Some(())
}

fn prepare_pages(
    space: &UserAddressSpace,
    vaddr: usize,
    len: usize,
    required: MappingFlags,
) -> Result<Option<PreparedPages>, AccessError> {
    let end = check_span(vaddr, len)?;
    if len == 0 {
        return Ok(Some(PreparedPages::Inline {
            entries: [None; INLINE_PAGES],
            len: 0,
        }));
    }
    let first = vaddr / PAGE_SIZE;
    let last = (end - 1) / PAGE_SIZE;
    let pages = last - first + 1;
    if pages <= INLINE_PAGES {
        let mut entries = [None; INLINE_PAGES];
        let mut va = vaddr;
        let mut count = 0usize;
        while va < end {
            let uphys = space.ensure_and_translate_user(va, required)?;
            let n = ((va / PAGE_SIZE + 1) * PAGE_SIZE).min(end) - va;
            entries[count] = Some((uphys, n));
            count += 1;
            va += n;
        }
        return Ok(Some(PreparedPages::Inline {
            entries,
            len: count,
        }));
    }
    let mut cache = Vec::new();
    if cache.try_reserve(pages).is_err() {
        return Ok(None);
    }
    let mut va = vaddr;
    while va < end {
        let uphys = space.ensure_and_translate_user(va, required)?;
        let n = ((va / PAGE_SIZE + 1) * PAGE_SIZE).min(end) - va;
        cache.push((uphys, n));
        va += n;
    }
    Ok(Some(PreparedPages::Heap(cache)))
}

/// 面向文件页缓存/tmpfs/管道直通读的顺序用户写入器（免 64 KiB 中间缓冲二次拷贝）。
/// 仅在目标用户区间所有页均已常驻且具备 `U | W` 权限时构造成功，避免在持文件系统锁期间触发缺页。
pub struct UserWriter {
    pages: PreparedPages,
    page_idx: usize,
    page_off: usize,
    remaining: usize,
}

impl UserWriter {
    /// 无锁快速准备：仅当 `[vaddr, vaddr + len)` 全部页已映射且具备 `U | W` 时返回 `Some(UserWriter)`；
    /// 任一页未映射或只读（如 COW/按需分配/非法地址）返回 `None`，由调用方回退到标准缓冲路径处理缺页与 EFAULT。
    pub fn try_prepare_resident(
        space: &UserAddressSpace,
        vaddr: usize,
        len: usize,
    ) -> Option<Self> {
        let end = check_span(vaddr, len).ok()?;
        if len == 0 {
            return Some(Self {
                pages: PreparedPages::Inline {
                    entries: [None; INLINE_PAGES],
                    len: 0,
                },
                page_idx: 0,
                page_off: 0,
                remaining: 0,
            });
        }
        let first = vaddr / PAGE_SIZE;
        let last = (end - 1) / PAGE_SIZE;
        let num_pages = last - first + 1;
        let req = MappingFlags::U | MappingFlags::W;
        let pages = if num_pages <= INLINE_PAGES {
            let mut entries = [None; INLINE_PAGES];
            let mut va = vaddr;
            let mut count = 0usize;
            while va < end {
                let uphys = space.translate_user(va)?;
                if !uphys.flags().contains(req) {
                    return None;
                }
                let n = ((va / PAGE_SIZE + 1) * PAGE_SIZE).min(end) - va;
                entries[count] = Some((uphys, n));
                count += 1;
                va += n;
            }
            PreparedPages::Inline {
                entries,
                len: count,
            }
        } else {
            let mut cache = Vec::new();
            cache.try_reserve(num_pages).ok()?;
            let mut va = vaddr;
            while va < end {
                let uphys = space.translate_user(va)?;
                if !uphys.flags().contains(req) {
                    return None;
                }
                let n = ((va / PAGE_SIZE + 1) * PAGE_SIZE).min(end) - va;
                cache.push((uphys, n));
                va += n;
            }
            PreparedPages::Heap(cache)
        };
        Some(Self {
            pages,
            page_idx: 0,
            page_off: 0,
            remaining: len,
        })
    }

    #[inline]
    fn current_entry(&self) -> Option<(UserPhys, usize)> {
        match &self.pages {
            PreparedPages::Inline { entries, len } => {
                if self.page_idx < *len {
                    entries[self.page_idx]
                } else {
                    None
                }
            }
            PreparedPages::Heap(v) => v.get(self.page_idx).copied(),
        }
    }

    /// 将内核切片直接顺序写入用户页。
    pub fn write_slice(&mut self, mut src: &[u8]) -> Result<(), AccessError> {
        if src.len() > self.remaining {
            return Err(AccessError::Fault);
        }
        while !src.is_empty() {
            let (uphys, seg_len) = self.current_entry().ok_or(AccessError::Fault)?;
            let take = src.len().min(seg_len - self.page_off);
            if !uphys.copy_to(self.page_off, &src[..take]) {
                return Err(AccessError::Fault);
            }
            self.page_off += take;
            self.remaining -= take;
            if self.page_off == seg_len {
                self.page_idx += 1;
                self.page_off = 0;
            }
            src = &src[take..];
        }
        Ok(())
    }

    /// 直接从物理页帧 `frame[src_off..src_off + len)` 拷贝到用户页（单次拷贝，无中间缓冲）。
    pub fn write_from_frame(
        &mut self,
        frame: &ostd::mm::frame::OwnedFrame,
        mut src_off: usize,
        mut len: usize,
    ) -> Result<(), AccessError> {
        if len > self.remaining {
            return Err(AccessError::Fault);
        }
        while len > 0 {
            let (uphys, seg_len) = self.current_entry().ok_or(AccessError::Fault)?;
            let take = len.min(seg_len - self.page_off);
            if !uphys.copy_from_frame(self.page_off, frame, src_off, take) {
                return Err(AccessError::Fault);
            }
            self.page_off += take;
            self.remaining -= take;
            src_off += take;
            len -= take;
            if self.page_off == seg_len {
                self.page_idx += 1;
                self.page_off = 0;
            }
        }
        Ok(())
    }

    /// 向用户页顺序写入 `len` 字节零值（稀疏文件空洞直通）。
    pub fn write_zeros(&mut self, mut len: usize) -> Result<(), AccessError> {
        if len > self.remaining {
            return Err(AccessError::Fault);
        }
        while len > 0 {
            let (uphys, seg_len) = self.current_entry().ok_or(AccessError::Fault)?;
            let take = len.min(seg_len - self.page_off);
            if !uphys.zero_range(self.page_off, take) {
                return Err(AccessError::Fault);
            }
            self.page_off += take;
            self.remaining -= take;
            len -= take;
            if self.page_off == seg_len {
                self.page_idx += 1;
                self.page_off = 0;
            }
        }
        Ok(())
    }
}

/// 把 `src` 写入用户地址 `[vaddr, vaddr+src.len())`。
///
/// 先对整段做可写检查，全部通过后才写入；失败时不产生部分写入。
pub fn copy_to_user(space: &UserAddressSpace, vaddr: usize, src: &[u8]) -> Result<(), AccessError> {
    if let Some(cache) = prepare_pages(space, vaddr, src.len(), MappingFlags::U | MappingFlags::W)?
    {
        let mut done = 0usize;
        match cache {
            PreparedPages::Inline { entries, len } => {
                for entry in entries.into_iter().take(len) {
                    let (uphys, n) = entry.ok_or(AccessError::Fault)?;
                    if !uphys.copy_to(0, &src[done..done + n]) {
                        return Err(AccessError::Fault);
                    }
                    done += n;
                }
            }
            PreparedPages::Heap(entries) => {
                for (uphys, n) in entries {
                    if !uphys.copy_to(0, &src[done..done + n]) {
                        return Err(AccessError::Fault);
                    }
                    done += n;
                }
            }
        }
        return Ok(());
    }
    copy_to_user_slow(space, vaddr, src)
}

fn copy_to_user_slow(
    space: &UserAddressSpace,
    vaddr: usize,
    src: &[u8],
) -> Result<(), AccessError> {
    let end = check_span(vaddr, src.len())?;
    let mut va = vaddr;
    while va < end {
        space.ensure_access(va, MappingFlags::U | MappingFlags::W)?;
        va = (va / PAGE_SIZE + 1) * PAGE_SIZE;
    }
    let mut pos = vaddr;
    let mut done = 0usize;
    while pos < end {
        let uphys = space.translate_user(pos).ok_or(AccessError::Fault)?;
        let n = ((pos / PAGE_SIZE + 1) * PAGE_SIZE).min(end) - pos;
        if !uphys.copy_to(0, &src[done..done + n]) {
            return Err(AccessError::Fault);
        }
        done += n;
        pos += n;
    }
    Ok(())
}

/// 从用户地址 `[vaddr, vaddr+dst.len())` 读出到 `dst`。
///
/// 先对整段做可读检查，全部通过后才复制：失败时 `dst` 不被修改。
pub fn copy_from_user(
    space: &UserAddressSpace,
    vaddr: usize,
    dst: &mut [u8],
) -> Result<(), AccessError> {
    copy_from_user_with_flags(space, vaddr, dst, MappingFlags::U | MappingFlags::R)
}

/// 从用户可执行映射读取指令字节；允许仅 X 而不可 R 的代码页。
#[cfg(target_arch = "loongarch64")]
pub fn copy_user_instruction(
    space: &UserAddressSpace,
    vaddr: usize,
    dst: &mut [u8],
) -> Result<(), AccessError> {
    copy_from_user_with_flags(space, vaddr, dst, MappingFlags::U | MappingFlags::X)
}

fn copy_from_user_with_flags(
    space: &UserAddressSpace,
    vaddr: usize,
    dst: &mut [u8],
    required: MappingFlags,
) -> Result<(), AccessError> {
    if let Some(cache) = prepare_pages(space, vaddr, dst.len(), required)? {
        let mut done = 0usize;
        match cache {
            PreparedPages::Inline { entries, len } => {
                for entry in entries.into_iter().take(len) {
                    let (uphys, n) = entry.ok_or(AccessError::Fault)?;
                    if !uphys.copy_from(0, &mut dst[done..done + n]) {
                        return Err(AccessError::Fault);
                    }
                    done += n;
                }
            }
            PreparedPages::Heap(entries) => {
                for (uphys, n) in entries {
                    if !uphys.copy_from(0, &mut dst[done..done + n]) {
                        return Err(AccessError::Fault);
                    }
                    done += n;
                }
            }
        }
        return Ok(());
    }
    copy_from_user_slow(space, vaddr, dst, required)
}

fn copy_from_user_slow(
    space: &UserAddressSpace,
    vaddr: usize,
    dst: &mut [u8],
    required: MappingFlags,
) -> Result<(), AccessError> {
    let end = check_span(vaddr, dst.len())?;
    let mut va = vaddr;
    while va < end {
        space.ensure_access(va, required)?;
        va = (va / PAGE_SIZE + 1) * PAGE_SIZE;
    }
    let mut pos = vaddr;
    let mut done = 0usize;
    while pos < end {
        let uphys = space.translate_user(pos).ok_or(AccessError::Fault)?;
        let n = ((pos / PAGE_SIZE + 1) * PAGE_SIZE).min(end) - pos;
        if !uphys.copy_from(0, &mut dst[done..done + n]) {
            return Err(AccessError::Fault);
        }
        done += n;
        pos += n;
    }
    Ok(())
}

/// 从用户内存按页读取 NUL 结尾 UTF-8 字符串的错误类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CStrError {
    Fault,
    TooLong,
    NoMem,
    InvalidUtf8,
}

/// 按页分块经直映拷贝扫描用户内存中的 NUL 结尾 UTF-8 字符串，不构造用户页引用。
pub fn read_cstr(
    space: &UserAddressSpace,
    vaddr: usize,
    max_len: usize,
) -> Result<String, CStrError> {
    if vaddr == 0 || vaddr >= USER_TOP {
        return Err(CStrError::Fault);
    }
    let mut stack = [0u8; 256];
    let mut chunk_buf = [0u8; 256];
    let mut heap: Option<Vec<u8>> = None;
    let mut done = 0usize;
    let mut va = vaddr;
    while done < max_len {
        if va >= USER_TOP {
            return Err(CStrError::Fault);
        }
        let uphys = space
            .ensure_and_translate_user(va, MappingFlags::U | MappingFlags::R)
            .map_err(|_| CStrError::Fault)?;
        let page_avail = (PAGE_SIZE - (va % PAGE_SIZE))
            .min(max_len - done)
            .min(USER_TOP - va);
        let mut page_off = 0usize;
        while page_off < page_avail {
            let chunk = (page_avail - page_off).min(chunk_buf.len());
            if !uphys.copy_from(page_off, &mut chunk_buf[..chunk]) {
                return Err(CStrError::Fault);
            }
            let slice = &chunk_buf[..chunk];
            let (take, finished) = match slice.iter().position(|&b| b == 0) {
                Some(pos) => (pos, true),
                None => (chunk, false),
            };
            if let Some(buf) = heap.as_mut() {
                buf.try_reserve(take).map_err(|_| CStrError::NoMem)?;
                buf.extend_from_slice(&slice[..take]);
            } else if done + take <= stack.len() {
                stack[done..done + take].copy_from_slice(&slice[..take]);
            } else {
                let mut buf = Vec::new();
                buf.try_reserve(done + take).map_err(|_| CStrError::NoMem)?;
                buf.extend_from_slice(&stack[..done]);
                buf.extend_from_slice(&slice[..take]);
                heap = Some(buf);
            }
            done += take;
            if finished {
                return if let Some(buf) = heap {
                    String::from_utf8(buf).map_err(|_| CStrError::InvalidUtf8)
                } else {
                    let s =
                        core::str::from_utf8(&stack[..done]).map_err(|_| CStrError::InvalidUtf8)?;
                    let mut out = String::new();
                    out.try_reserve_exact(s.len())
                        .map_err(|_| CStrError::NoMem)?;
                    out.push_str(s);
                    Ok(out)
                };
            }
            page_off += chunk;
        }
        va = va.checked_add(page_avail).ok_or(CStrError::Fault)?;
    }
    Err(CStrError::TooLong)
}

/// 检查 `[vaddr, vaddr+len)` 的溢出与用户地址范围，返回结束地址。
fn check_span(vaddr: usize, len: usize) -> Result<usize, AccessError> {
    let end = vaddr.checked_add(len).ok_or(AccessError::Fault)?;
    if end > USER_TOP {
        return Err(AccessError::Fault);
    }
    Ok(end)
}
