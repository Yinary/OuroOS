//! 统一 VFS 对象句柄分区、设备-inode 身份（`(dev, ino)`）与集中式挂载表。
//! 彻底消除后端高比特位碰撞（如 ext2/memfd 重叠与 FAT/procfs 高位碰撞），
//! 并为后续统一路径解析、页缓存与多后端操作提供唯一权威分发入口。
#![forbid(unsafe_code)]
#![allow(dead_code)]

use alloc::{string::String, vec::Vec};
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::{sync::DebugMutex, syscall::Errno};

/// 互不相交的全局内核 inode 句柄区间（编译期断言无重叠）。
pub(crate) const EXT4_HANDLE_START: u32 = 0x0000_0001;
pub(crate) const EXT4_HANDLE_END: u32 = 0x2000_0000;

pub(crate) const EXT2_HANDLE_START: u32 = 0x2000_0000;
pub(crate) const EXT2_HANDLE_END: u32 = 0x3000_0000;

pub(crate) const MEMFD_HANDLE_START: u32 = 0x3000_0000;
pub(crate) const MEMFD_HANDLE_END: u32 = 0x4000_0000;

pub(crate) const PROCFS_PID_START: u32 = 0x4000_0000;
pub(crate) const PROCFS_PID_END: u32 = 0x7000_0000;

pub(crate) const TMPFS_HANDLE_START: u32 = 0x7000_0000;
pub(crate) const TMPFS_HANDLE_END: u32 = 0x8000_0000;

pub(crate) const FAT_HANDLE_START: u32 = 0x8000_0000;
pub(crate) const FAT_HANDLE_END: u32 = 0xFFFF_F000;

pub(crate) const PROCFS_STATIC_START: u32 = 0xFFFF_F000;

const _: () = {
    assert!(EXT4_HANDLE_END == EXT2_HANDLE_START);
    assert!(EXT2_HANDLE_END == MEMFD_HANDLE_START);
    assert!(MEMFD_HANDLE_END == PROCFS_PID_START);
    assert!(PROCFS_PID_END == TMPFS_HANDLE_START);
    assert!(TMPFS_HANDLE_END == FAT_HANDLE_START);
    assert!(FAT_HANDLE_END == PROCFS_STATIC_START);
};

/// 内核 inode 句柄归属的后端类型。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BackendKind {
    Ext4,
    Ext2,
    Memfd,
    TmpFs,
    Fat,
    ProcFs,
}

/// 唯一权威的句柄后端分类器（零锁、无位掩码歧义）。
#[inline]
pub(crate) const fn classify(ino: u32) -> BackendKind {
    if ino >= PROCFS_STATIC_START || (ino >= PROCFS_PID_START && ino < PROCFS_PID_END) {
        BackendKind::ProcFs
    } else if ino >= FAT_HANDLE_START {
        BackendKind::Fat
    } else if ino >= TMPFS_HANDLE_START && ino < TMPFS_HANDLE_END {
        BackendKind::TmpFs
    } else if ino >= MEMFD_HANDLE_START && ino < MEMFD_HANDLE_END {
        BackendKind::Memfd
    } else if ino >= EXT2_HANDLE_START && ino < EXT2_HANDLE_END {
        BackendKind::Ext2
    } else {
        BackendKind::Ext4
    }
}

#[inline]
pub(crate) const fn is_ext4(ino: u32) -> bool {
    ino != 0 && matches!(classify(ino), BackendKind::Ext4)
}

#[inline]
pub(crate) const fn is_ext2(ino: u32) -> bool {
    matches!(classify(ino), BackendKind::Ext2)
}

#[inline]
pub(crate) const fn is_memfd(ino: u32) -> bool {
    matches!(classify(ino), BackendKind::Memfd)
}

#[inline]
pub(crate) const fn is_tmpfs(ino: u32) -> bool {
    matches!(classify(ino), BackendKind::TmpFs)
}

#[inline]
pub(crate) const fn is_fat(ino: u32) -> bool {
    matches!(classify(ino), BackendKind::Fat)
}

#[inline]
pub(crate) const fn is_procfs(ino: u32) -> bool {
    matches!(classify(ino), BackendKind::ProcFs)
}

/// 跨挂载点唯一的文件对象身份：`(st_dev, st_ino)`。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct VfsInodeId {
    pub dev: u64,
    pub ino: u64,
}

impl VfsInodeId {
    #[inline]
    pub(crate) const fn new(dev: u64, ino: u64) -> Self {
        Self { dev, ino }
    }
}

/// 查询句柄对应的规范 `(dev, ino)` 身份。
pub(crate) fn inode_id(handle: u32) -> Result<VfsInodeId, Errno> {
    let meta = super::metadata::metadata(handle)?;
    Ok(VfsInodeId::new(meta.dev, meta.ino))
}

/// 集中式挂载表中的文件系统类型。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MountKind {
    Ext4,
    Ext2,
    Fat,
    TmpFs,
}

impl MountKind {
    pub(crate) const fn fs_name(self) -> &'static str {
        match self {
            Self::Ext4 => "ext4",
            Self::Ext2 => "ext2",
            Self::Fat => "vfat",
            Self::TmpFs => "tmpfs",
        }
    }

    pub(crate) const fn uses_disk(self) -> bool {
        !matches!(self, Self::TmpFs)
    }
}

/// 集中式挂载表项。
pub(crate) struct MountRecord {
    pub kind: MountKind,
    pub source: String,
    pub target: String,
    pub disk: usize,
    pub readonly: bool,
}

static MOUNTS: DebugMutex<Vec<MountRecord>> = DebugMutex::new("VFS_MOUNTS", Vec::new());
/// 非根辅助挂载计数，用于无辅助卷时的零锁快路径。
static AUX_MOUNT_COUNT: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn path_within(path: &str, root: &str) -> bool {
    root == "/"
        || path == root
        || path
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn copy_str(s: &str) -> Result<String, Errno> {
    let mut out = String::new();
    out.try_reserve_exact(s.len()).map_err(|_| Errno::NoMem)?;
    out.push_str(s);
    Ok(out)
}

/// 当前是否存在任何非根辅助挂载（FAT/Ext2）。
#[inline]
pub(crate) fn has_aux_mounts() -> bool {
    AUX_MOUNT_COUNT.load(Ordering::Acquire) != 0
}

/// 登记一条挂载记录（根卷 `target == "/"` 覆盖既有根记录；辅助卷拒绝路径或盘冲突）。
pub(crate) fn register_mount(
    kind: MountKind,
    source: &str,
    target: &str,
    disk: usize,
    readonly: bool,
) -> Result<(), Errno> {
    let mut mounts = MOUNTS.lock();
    if target == "/" {
        let src = copy_str(source)?;
        let tgt = copy_str(target)?;
        if let Some(existing) = mounts.iter_mut().find(|m| m.target == "/") {
            existing.kind = kind;
            existing.source = src;
            existing.disk = disk;
            existing.readonly = readonly;
            return Ok(());
        }
        mounts.try_reserve(1).map_err(|_| Errno::NoMem)?;
        mounts.insert(
            0,
            MountRecord {
                kind,
                source: src,
                target: tgt,
                disk,
                readonly,
            },
        );
        return Ok(());
    }
    if mounts.iter().any(|m| {
        m.target != "/"
            && ((kind.uses_disk() && m.kind.uses_disk() && m.disk == disk)
                || m.target == target
                || path_within(&m.target, target))
    }) {
        return Err(Errno::Busy);
    }
    mounts.try_reserve(1).map_err(|_| Errno::NoMem)?;
    mounts.push(MountRecord {
        kind,
        source: copy_str(source)?,
        target: copy_str(target)?,
        disk,
        readonly,
    });
    AUX_MOUNT_COUNT.fetch_add(1, Ordering::Release);
    Ok(())
}

/// 注销指定挂载点记录。
pub(crate) fn unregister_mount(target: &str) {
    let mut mounts = MOUNTS.lock();
    if let Some(pos) = mounts.iter().position(|m| m.target == target) {
        let removed = mounts.remove(pos);
        if removed.target != "/" {
            AUX_MOUNT_COUNT.fetch_sub(1, Ordering::Release);
        }
    }
}

/// 更新挂载点只读状态（用于 remount）。
pub(crate) fn set_mount_readonly(target: &str, readonly: bool) {
    let mut mounts = MOUNTS.lock();
    if let Some(m) = mounts.iter_mut().find(|m| m.target == target) {
        m.readonly = readonly;
    }
}

/// 检查路径本身或其子树中是否存在辅助挂载点。
pub(crate) fn contains_aux_mount(path: &str) -> bool {
    if !has_aux_mounts() {
        return false;
    }
    MOUNTS
        .lock()
        .iter()
        .any(|m| m.target != "/" && path_within(&m.target, path))
}

/// 检查路径是否恰好为辅助挂载点，返回其类型。
pub(crate) fn mountpoint_kind(path: &str) -> Option<MountKind> {
    if !has_aux_mounts() {
        return None;
    }
    MOUNTS
        .lock()
        .iter()
        .find(|m| m.target != "/" && m.target == path)
        .map(|m| m.kind)
}

/// 检查路径严格子树中是否存在其他辅助挂载点（卸载父挂载点前 EBUSY 检查用）。
pub(crate) fn has_child_mount(path: &str) -> bool {
    if !has_aux_mounts() {
        return false;
    }
    MOUNTS
        .lock()
        .iter()
        .any(|m| m.target != "/" && m.target != path && path_within(&m.target, path))
}

/// 返回覆盖 `path` 的最长前缀非根辅助挂载点类型（支持嵌套挂载）。
pub(crate) fn mount_kind_for_path(path: &str) -> Option<MountKind> {
    if !has_aux_mounts() {
        return None;
    }
    MOUNTS
        .lock()
        .iter()
        .filter(|m| m.target != "/" && path_within(path, &m.target))
        .max_by_key(|m| m.target.len())
        .map(|m| m.kind)
}

/// 检查块设备是否正被挂载表中任意卷占用。
pub(crate) fn uses_disk(disk: usize) -> bool {
    MOUNTS
        .lock()
        .iter()
        .any(|m| m.kind.uses_disk() && m.disk == disk)
}

/// 生成 `/proc/mounts` 使用的统一挂载快照：`(source, target, fs_name, readonly)`。
pub(crate) fn mount_snapshots() -> Result<Vec<(String, String, &'static str, bool)>, Errno> {
    let mounts = MOUNTS.lock();
    let mut out = Vec::new();
    out.try_reserve_exact(mounts.len())
        .map_err(|_| Errno::NoMem)?;
    for m in mounts.iter() {
        out.push((
            copy_str(&m.source)?,
            copy_str(&m.target)?,
            m.kind.fs_name(),
            m.readonly,
        ));
    }
    Ok(out)
}
