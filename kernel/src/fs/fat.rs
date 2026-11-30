//! FAT 挂载卷与按路径访问；使用锁定的 rust-fatfs（MIT）。
#![forbid(unsafe_code)]

use super::{DirEntry, DirEntryKind, Timestamp};
use crate::{drivers, sync::DebugMutex, syscall::Errno};
use alloc::{string::String, vec::Vec};
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use fatfs::{Date, DateTime, FileSystem, FsOptions, IoBase, IoError, Read, Seek, SeekFrom, Write};
static MOUNTS: DebugMutex<Vec<Mount>> = DebugMutex::new("FAT_MOUNTS", Vec::new());
static MOUNT_COUNT: AtomicUsize = AtomicUsize::new(0);
static NEXT_DEVICE: AtomicU32 = AtomicU32::new(2);
static NEXT: AtomicU32 = AtomicU32::new(super::vfs::FAT_HANDLE_START);

/// 当前是否存在已挂载的 FAT 卷，用于无挂载时的无锁快路径。
pub(super) fn has_mounts() -> bool {
    MOUNT_COUNT.load(Ordering::Acquire) != 0
}
struct Node {
    ino: u32,
    path: String,
    opens: usize,
}
struct Mount {
    device: u64,
    disk: usize,
    path: String,
    readonly: bool,
    fs: FileSystem<Disk>,
    nodes: Vec<Node>,
}
struct Disk {
    id: usize,
    base: usize,
    len: usize,
    pos: usize,
}
#[derive(Debug)]
struct Io;
impl IoError for Io {
    fn is_interrupted(&self) -> bool {
        false
    }
    fn new_unexpected_eof_error() -> Self {
        Io
    }
    fn new_write_zero_error() -> Self {
        Io
    }
}
impl IoBase for Disk {
    type Error = Io;
}
impl Read for Disk {
    fn read(&mut self, out: &mut [u8]) -> Result<usize, Io> {
        let n = out.len().min(self.len.saturating_sub(self.pos));
        drivers::read_bytes(self.id, self.base + self.pos, &mut out[..n]).map_err(|_| Io)?;
        self.pos += n;
        Ok(n)
    }
}
impl Write for Disk {
    fn write(&mut self, data: &[u8]) -> Result<usize, Io> {
        let n = data.len().min(self.len.saturating_sub(self.pos));
        drivers::write_bytes(self.id, self.base + self.pos, &data[..n]).map_err(|_| Io)?;
        self.pos += n;
        Ok(n)
    }
    fn flush(&mut self) -> Result<(), Io> {
        Ok(())
    }
}
impl Seek for Disk {
    fn seek(&mut self, to: SeekFrom) -> Result<u64, Io> {
        let pos = match to {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::Current(n) => self.pos as i128 + n as i128,
            SeekFrom::End(n) => self.len as i128 + n as i128,
        };
        if pos < 0 || pos > self.len as i128 {
            return Err(Io);
        }
        self.pos = pos as usize;
        Ok(self.pos as u64)
    }
}
fn error(e: fatfs::Error<Io>) -> Errno {
    match e {
        fatfs::Error::NotFound => Errno::NoEntry,
        fatfs::Error::AlreadyExists => Errno::Exists,
        fatfs::Error::NotEnoughSpace => Errno::NoSpace,
        fatfs::Error::DirectoryIsNotEmpty => Errno::NotEmpty,
        fatfs::Error::InvalidInput => Errno::Invalid,
        _ => Errno::Io,
    }
}

/// 将 DOS 日期转换为 Unix 纪元秒（Howard Hinnant civil-from-days 逆变换）。
fn date_to_unix_secs(d: Date) -> Option<i64> {
    if d.year < 1970 || !(1..=12).contains(&d.month) || !(1..=31).contains(&d.day) {
        return None;
    }
    let y = i64::from(d.year) - i64::from(d.month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(d.month);
    let d_day = i64::from(d.day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d_day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400)
}

fn datetime_to_timestamp(dt: DateTime) -> Option<Timestamp> {
    let base = date_to_unix_secs(dt.date)?;
    let sec = base
        + i64::from(dt.time.hour) * 3600
        + i64::from(dt.time.min) * 60
        + i64::from(dt.time.sec);
    let nsec = u32::from(dt.time.millis.min(999)) * 1_000_000;
    Some(Timestamp { sec, nsec })
}

fn join_rel(parent: &str, name: &str) -> Result<String, Errno> {
    let mut out = string(parent)?;
    out.try_reserve(name.len() + 1).map_err(|_| Errno::NoMem)?;
    if !out.is_empty() {
        out.push('/');
    }
    out.push_str(name);
    Ok(out)
}

fn string(s: &str) -> Result<String, Errno> {
    let mut out = String::new();
    out.try_reserve(s.len()).map_err(|_| Errno::NoMem)?;
    out.push_str(s);
    Ok(out)
}
/// 解析 /dev/vdX 和可选 MBR 主分区号，挂载真实 FAT 卷（支持 `MS_RDONLY`）。
pub fn mount(source: &str, target: &str, readonly: bool) -> Result<(), Errno> {
    let (id, part) = resolve_source(source)?;
    let (base, len) = drivers::partition(id, part).map_err(|_| Errno::NoDevice)?;
    let mut mounts = MOUNTS.lock();
    if target == "/" || mounts.iter().any(|m| m.path == target) {
        return Err(Errno::Busy);
    }
    let fs = FileSystem::new(
        Disk {
            id,
            base,
            len,
            pos: 0,
        },
        FsOptions::new(),
    )
    .map_err(error)?;
    // 遍历根目录以验证目录链可读，错误不会被当成挂载成功。
    for entry in fs.root_dir().iter() {
        entry.map_err(error)?;
    }
    mounts.try_reserve(1).map_err(|_| Errno::NoMem)?;
    super::vfs::register_mount(super::vfs::MountKind::Fat, source, target, id, readonly)?;
    mounts.push(Mount {
        device: NEXT_DEVICE.fetch_add(1, Ordering::Relaxed) as u64,
        disk: id,
        path: string(target)?,
        readonly,
        fs,
        nodes: Vec::new(),
    });
    MOUNT_COUNT.store(mounts.len(), Ordering::Release);
    Ok(())
}

/// 检查是否有 FAT 卷挂载在指定块设备上。
pub(super) fn uses_disk(disk: usize) -> bool {
    MOUNTS.lock().iter().any(|m| m.disk == disk)
}
/// 挂载源解析：严格按设备名（/dev/vd<字母>[分区]）对应总线枚举的块
/// 设备与分区，无任何内容/位置驱动的别名特判。缺失设备返回 NoDevice，
/// 由调用者如实报告。
pub(super) fn resolve_source(source: &str) -> Result<(usize, usize), Errno> {
    // 1) 常规设备名解析（/dev/vd<字母>[分区]，总线枚举顺序）
    let dev = source.strip_prefix("/dev/vd").ok_or(Errno::NoDevice)?;
    let b = dev.as_bytes();
    if !b.is_empty() && b[0].is_ascii_lowercase() {
        let id = (b[0] - b'a') as usize;
        let part = if b.len() == 1 {
            0
        } else {
            dev[1..].parse::<usize>().map_err(|_| Errno::NoDevice)?
        };
        if drivers::partition(id, part).is_ok() {
            return Ok((id, part));
        }
    }
    // 2) mknodat 注册的块设备节点：按节点登记的真实盘/分区身份解析
    //    （节点由授权清单显式创建，绑定总线位置，不随介质内容漂移）
    crate::fs::lookup_blk_node(source).ok_or(Errno::NoDevice)
}

/// 无打开引用时先刷盘再卸载，避免刷盘失败时丢失挂载记录（可重试）。
pub fn unmount(target: &str) -> Result<(), Errno> {
    let mut mounts = MOUNTS.lock();
    let i = mounts
        .iter()
        .position(|m| m.path == target)
        .ok_or(Errno::Invalid)?;
    if mounts[i].nodes.iter().any(|n| n.opens != 0) {
        return Err(Errno::Busy);
    }
    // 在移除挂载记录前先行强制刷新底层块设备；若失败保留记录以允许调用方重试。
    drivers::flush(mounts[i].disk).map_err(|_| Errno::Io)?;
    let m = mounts.remove(i);
    MOUNT_COUNT.store(mounts.len(), Ordering::Release);
    super::vfs::unregister_mount(target);
    let res = m.fs.unmount().map_err(error);
    let _ = drivers::flush(m.disk);
    res
}
fn node(m: &mut Mount, path: &str) -> Result<u32, Errno> {
    if let Some(n) = m.nodes.iter().find(|n| n.path == path) {
        return Ok(n.ino);
    }
    m.nodes.try_reserve(1).map_err(|_| Errno::NoMem)?;
    let ino = NEXT.fetch_add(1, Ordering::Relaxed);
    if ino >= super::vfs::FAT_HANDLE_END {
        return Err(Errno::TooManyFiles);
    }
    m.nodes.push(Node {
        ino,
        path: string(path)?,
        opens: 0,
    });
    Ok(ino)
}
/// 若路径落入 FAT 挂载点，返回其虚拟 inode。
pub fn lookup(path: &str) -> Result<Option<u32>, Errno> {
    if !has_mounts() {
        return Ok(None);
    }
    let mut mounts = MOUNTS.lock();
    let Some(m) = mounts
        .iter_mut()
        .filter(|m| {
            path == m.path
                || path
                    .strip_prefix(m.path.as_str())
                    .is_some_and(|s| s.starts_with('/'))
        })
        .max_by_key(|m| m.path.len())
    else {
        return Ok(None);
    };
    let relative = path[m.path.len()..].trim_start_matches('/');
    if !relative.is_empty() && m.fs.root_dir().open_dir(relative).is_err() {
        m.fs.root_dir().open_file(relative).map_err(error)?;
    }
    node(m, relative).map(Some)
}
fn access<T>(ino: u32, f: impl FnOnce(&mut Mount, usize) -> Result<T, Errno>) -> Result<T, Errno> {
    let mut mounts = MOUNTS.lock();
    for m in mounts.iter_mut() {
        if let Some(i) = m.nodes.iter().position(|n| n.ino == ino) {
            return f(m, i);
        }
    }
    Err(Errno::NoEntry)
}
/// 查询 FAT 虚拟节点模式、字节长度、链接数与块计数。
pub fn stat(ino: u32) -> Result<(u16, u64, u16, u64), Errno> {
    access(ino, |m, i| {
        let path = &m.nodes[i].path;
        if path.is_empty() || m.fs.root_dir().open_dir(path).is_ok() {
            return Ok((0x41ff, 0, 1, 0));
        }
        let mut file = m.fs.root_dir().open_file(path).map_err(error)?;
        let len = file.seek(SeekFrom::End(0)).map_err(error)?;
        Ok((0x81ff, len, 1, len.div_ceil(512)))
    })
}
/// 返回 FAT 的统一 POSIX 属性，包含目录项时间戳与只读权限反映。
pub(super) fn metadata(ino: u32) -> Result<super::Metadata, Errno> {
    access(ino, |m, i| {
        let rel = m.nodes[i].path.clone();
        let perm_mask: u16 = if m.readonly { 0o555 } else { 0o777 };
        if rel.is_empty() {
            return Ok(super::Metadata {
                ino: ino as u64,
                dev: m.device,
                mode: 0x4000 | perm_mask,
                size: 0,
                links: 2,
                blocks: 0,
                block_size: 4096,
                ..Default::default()
            });
        }
        let (parent_rel, leaf) = match rel.rsplit_once('/') {
            Some((p, n)) => (p, n),
            None => ("", rel.as_str()),
        };
        let parent_dir = if parent_rel.is_empty() {
            m.fs.root_dir()
        } else {
            m.fs.root_dir().open_dir(parent_rel).map_err(error)?
        };
        for item in parent_dir.iter() {
            let entry = item.map_err(error)?;
            let name = entry.file_name();
            if name.eq_ignore_ascii_case(leaf) {
                let is_dir = entry.is_dir();
                let size = if is_dir { 0 } else { entry.len() };
                let mode = (if is_dir { 0x4000 } else { 0x8000 }) | perm_mask;
                let atime =
                    date_to_unix_secs(entry.accessed()).map(|sec| Timestamp { sec, nsec: 0 });
                let mtime = datetime_to_timestamp(entry.modified());
                let btime = datetime_to_timestamp(entry.created());
                return Ok(super::Metadata {
                    ino: ino as u64,
                    dev: m.device,
                    mode,
                    size,
                    links: if is_dir { 2 } else { 1 },
                    blocks: size.div_ceil(512),
                    block_size: 4096,
                    atime,
                    mtime,
                    ctime: mtime,
                    btime,
                    ..Default::default()
                });
            }
        }
        Err(Errno::NoEntry)
    })
}

/// 检查 FAT 节点所属卷是否只读挂载。
pub(super) fn readonly(ino: u32) -> Result<bool, Errno> {
    access(ino, |m, _| Ok(m.readonly))
}

/// 从 FAT 目录节点按逻辑索引枚举目录项（含根目录合成的 `.` 与 `..`）。
pub(super) fn read_dir(
    ino: u32,
    offset: usize,
    mut visit: impl FnMut(DirEntry<'_>) -> bool,
) -> Result<usize, Errno> {
    access(ino, |m, i| {
        let rel = m.nodes[i].path.clone();
        let mut entries: Vec<(u32, DirEntryKind, String)> = Vec::new();
        if rel.is_empty() {
            entries.try_reserve(2).map_err(|_| Errno::NoMem)?;
            entries.push((ino, DirEntryKind::Directory, string(".")?));
            entries.push((ino, DirEntryKind::Directory, string("..")?));
        }
        // 先收集 (name, is_dir) 释放 Dir 借用，再为子项登记稳定节点句柄。
        let mut raw_items: Vec<(String, bool)> = Vec::new();
        {
            let dir = if rel.is_empty() {
                m.fs.root_dir()
            } else {
                m.fs.root_dir().open_dir(&rel).map_err(error)?
            };
            for item in dir.iter() {
                let entry = item.map_err(error)?;
                let name = entry.file_name();
                if name.is_empty() {
                    continue;
                }
                raw_items.try_reserve(1).map_err(|_| Errno::NoMem)?;
                raw_items.push((name, entry.is_dir()));
            }
        }
        for (name, is_dir) in raw_items {
            let child_ino = if name == "." {
                ino
            } else if name == ".." {
                let parent_rel = match rel.rsplit_once('/') {
                    Some((p, _)) => p,
                    None => "",
                };
                node(m, parent_rel)?
            } else {
                let child_rel = join_rel(&rel, &name)?;
                node(m, &child_rel)?
            };
            entries.try_reserve(1).map_err(|_| Errno::NoMem)?;
            entries.push((
                child_ino,
                if is_dir {
                    DirEntryKind::Directory
                } else {
                    DirEntryKind::File
                },
                name,
            ));
        }
        let mut next = offset;
        for (child_ino, kind, name) in entries.into_iter().skip(offset) {
            next += 1;
            if !visit(DirEntry {
                inode: child_ino,
                kind,
                name: name.as_bytes(),
                next,
            }) {
                break;
            }
        }
        Ok(next)
    })
}

/// 刷新 FAT 卷（指定句柄或全部已挂载 FAT 卷）的底层块设备。
pub(super) fn sync(ino: Option<u32>) -> Result<(), Errno> {
    if let Some(ino) = ino {
        return access(ino, |m, _| drivers::flush(m.disk).map_err(|_| Errno::Io));
    }
    let mounts = MOUNTS.lock();
    for m in mounts.iter() {
        drivers::flush(m.disk).map_err(|_| Errno::Io)?;
    }
    Ok(())
}
/// 从 FAT 虚拟节点指定偏移读取字节到内核缓冲。
pub fn read(ino: u32, offset: usize, out: &mut [u8]) -> Result<usize, Errno> {
    access(ino, |m, i| {
        let mut file = m.fs.root_dir().open_file(&m.nodes[i].path).map_err(error)?;
        file.seek(SeekFrom::Start(offset as u64)).map_err(error)?;
        file.read(out).map_err(error)
    })
}

/// 查询 FAT 卷的实际簇统计；没有固定 inode 池，文件计数返回零。
pub(super) fn filesystem_stats(ino: u32) -> Result<super::FileSystemStats, Errno> {
    access(ino, |m, _| {
        let stats = m.fs.stats().map_err(error)?;
        Ok(super::FileSystemStats {
            kind: 0x4d44,
            block_size: stats.cluster_size() as u64,
            blocks: stats.total_clusters() as u64,
            free_blocks: stats.free_clusters() as u64,
            available_blocks: stats.free_clusters() as u64,
            files: 0,
            free_files: 0,
            id: m.fs.volume_id() as u64,
            flags: 0x20 | u64::from(m.readonly),
        })
    })
}
/// 向 FAT 虚拟节点指定偏移写入数据。
pub fn write(ino: u32, offset: usize, data: &[u8]) -> Result<usize, Errno> {
    access(ino, |m, i| {
        if m.readonly {
            return Err(Errno::ReadOnly);
        }
        let mut file = m.fs.root_dir().open_file(&m.nodes[i].path).map_err(error)?;
        file.seek(SeekFrom::Start(offset as u64)).map_err(error)?;
        let n = file.write(data).map_err(error)?;
        file.flush().map_err(error)?;
        Ok(n)
    })
}
/// 在 FAT 目录节点下创建普通文件或目录并返回虚拟 inode。
pub fn create(parent: u32, name: &str, mode: u16) -> Result<u32, Errno> {
    access(parent, |m, i| {
        if m.readonly {
            return Err(Errno::ReadOnly);
        }
        let path = join_rel(&m.nodes[i].path, name)?;
        if mode & 0xf000 == 0x4000 {
            m.fs.root_dir().create_dir(&path).map_err(error)?;
        } else {
            m.fs.root_dir().create_file(&path).map_err(error)?;
        }
        node(m, &path)
    })
}
/// 将 FAT 文件截断或零扩展至任意长度 `length`。
pub fn truncate(ino: u32, length: u64) -> Result<(), Errno> {
    access(ino, |m, i| {
        if m.readonly {
            return Err(Errno::ReadOnly);
        }
        let mut file = m.fs.root_dir().open_file(&m.nodes[i].path).map_err(error)?;
        let cur = file.seek(SeekFrom::End(0)).map_err(error)?;
        if length <= cur {
            file.seek(SeekFrom::Start(length)).map_err(error)?;
            file.truncate().map_err(error)?;
        } else {
            let mut rem = length - cur;
            let zeros = [0u8; 512];
            while rem > 0 {
                let chunk = (rem as usize).min(zeros.len());
                let written = file.write(&zeros[..chunk]).map_err(error)?;
                if written == 0 {
                    return Err(Errno::NoSpace);
                }
                rem -= written as u64;
            }
        }
        file.flush().map_err(error)
    })
}
/// 递增 FAT 虚拟节点的打开引用计数。
pub fn retain(ino: u32) -> Result<(), Errno> {
    access(ino, |m, i| {
        m.nodes[i].opens += 1;
        Ok(())
    })
}
/// 递减 FAT 虚拟节点的打开引用计数。
pub fn release(ino: u32) {
    let _ = access(ino, |m, i| {
        m.nodes[i].opens = m.nodes[i].opens.saturating_sub(1);
        Ok(())
    });
}
/// 删除未被引用的 FAT 文件目录项。
pub fn unlink(ino: u32) -> Result<(), Errno> {
    access(ino, |m, i| {
        if m.readonly {
            return Err(Errno::ReadOnly);
        }
        if m.nodes[i].opens != 0 {
            return Err(Errno::Busy);
        }
        m.fs.root_dir().remove(&m.nodes[i].path).map_err(error)?;
        m.nodes.remove(i);
        Ok(())
    })
}

/// 删除未被引用的空 FAT 目录。
pub(super) fn rmdir(ino: u32) -> Result<(), Errno> {
    access(ino, |m, i| {
        if m.readonly {
            return Err(Errno::ReadOnly);
        }
        if m.nodes[i].path.is_empty() || m.nodes[i].opens != 0 {
            return Err(Errno::Busy);
        }
        let rel = m.nodes[i].path.clone();
        {
            let dir = m.fs.root_dir().open_dir(&rel).map_err(error)?;
            for item in dir.iter() {
                let entry = item.map_err(error)?;
                let name = entry.file_name();
                if name != "." && name != ".." {
                    return Err(Errno::NotEmpty);
                }
            }
        }
        m.fs.root_dir().remove(&rel).map_err(error)?;
        m.nodes.remove(i);
        Ok(())
    })
}

/// 在同一 FAT 卷内移动或重命名文件/目录（支持 `no_replace`）。
pub(super) fn rename(
    old_parent: u32,
    old_name: &str,
    new_parent: u32,
    new_name: &str,
    no_replace: bool,
) -> Result<(), Errno> {
    let mut mounts = MOUNTS.lock();
    let Some(m) = mounts
        .iter_mut()
        .find(|m| m.nodes.iter().any(|n| n.ino == old_parent))
    else {
        return Err(Errno::NoEntry);
    };
    if m.readonly {
        return Err(Errno::ReadOnly);
    }
    let old_parent_rel = m
        .nodes
        .iter()
        .find(|n| n.ino == old_parent)
        .ok_or(Errno::NoEntry)?
        .path
        .clone();
    let new_parent_rel = m
        .nodes
        .iter()
        .find(|n| n.ino == new_parent)
        .ok_or(Errno::CrossDevice)?
        .path
        .clone();
    let old_rel = join_rel(&old_parent_rel, old_name)?;
    let new_rel = join_rel(&new_parent_rel, new_name)?;
    if old_rel == new_rel {
        return Ok(());
    }
    let src_is_dir = if m.fs.root_dir().open_dir(&old_rel).is_ok() {
        true
    } else {
        m.fs.root_dir().open_file(&old_rel).map_err(error)?;
        false
    };
    let dst_kind = if m.fs.root_dir().open_dir(&new_rel).is_ok() {
        Some(true)
    } else if m.fs.root_dir().open_file(&new_rel).is_ok() {
        Some(false)
    } else {
        None
    };
    if let Some(dst_is_dir) = dst_kind {
        if no_replace {
            return Err(Errno::Exists);
        }
        if src_is_dir && !dst_is_dir {
            return Err(Errno::NotDir);
        }
        if !src_is_dir && dst_is_dir {
            return Err(Errno::IsDir);
        }
        if dst_is_dir {
            let dir = m.fs.root_dir().open_dir(&new_rel).map_err(error)?;
            for item in dir.iter() {
                let entry = item.map_err(error)?;
                let name = entry.file_name();
                if name != "." && name != ".." {
                    return Err(Errno::NotEmpty);
                }
            }
        }
        m.fs.root_dir().remove(&new_rel).map_err(error)?;
        if let Some(pos) = m.nodes.iter().position(|n| n.path == new_rel) {
            m.nodes.remove(pos);
        }
    }
    let root = m.fs.root_dir();
    root.rename(&old_rel, &root, &new_rel).map_err(error)?;
    // 同步更新已登记节点的相对路径（含子目录后代）。
    for n in m.nodes.iter_mut() {
        if n.path == old_rel {
            n.path = string(&new_rel)?;
        } else if let Some(suffix) = n.path.strip_prefix(old_rel.as_str()) {
            if suffix.starts_with('/') {
                let mut updated = string(&new_rel)?;
                updated
                    .try_reserve(suffix.len())
                    .map_err(|_| Errno::NoMem)?;
                updated.push_str(suffix);
                n.path = updated;
            }
        }
    }
    Ok(())
}
