//! 文件系统入口，按路径和 inode 将操作转交对应的卷。
#![forbid(unsafe_code)]

use crate::syscall::Errno;
use alloc::sync::Arc;

#[path = "ext4_rsext4.rs"]
mod ext4;

pub use ext4::mounted;

pub mod aio;
pub mod block_cache;
pub mod cache;
pub mod context;
pub mod event;
mod ext2;
mod ext2_mount;
pub mod fasync;
pub mod fat;
pub mod inotify;
pub mod locks;
pub mod mapping;
pub mod memfd;
mod metadata;
pub mod procfs;
pub mod pty;
pub mod tmpfs;
pub mod vfs;
pub mod xattr;

/// 仍被文件系统页缓存、块缓存与 tmpfs 持有的物理页帧总数（任务退出帧守恒自检用）。
pub(crate) fn retained_frames() -> usize {
    cache::retained_frames() + block_cache::retained_frames() + tmpfs::retained_frames()
}

pub(crate) use metadata::{query, resolve, Metadata, ResolvedEntry, Timestamp};

/// 文件时间的更新方式；Omit 保留对应字段。
#[derive(Clone, Copy)]
pub(crate) enum TimeUpdate {
    Set(Timestamp),
    Now,
    Omit,
}

/// 按 inode 更新访问、修改时间；FAT 时间字段尚未接通。
/// 校验凭证对指定元数据是否具备写权限（用于 utimensat NULL/NOW 鉴权）。
fn may_write_inode(meta: &Metadata, credentials: &crate::task::Credentials) -> bool {
    if credentials.has_cap(crate::task::CAP_DAC_OVERRIDE) {
        return true;
    }
    let bit = if credentials.fsuid == meta.uid {
        0o200
    } else if credentials.fsgid == meta.gid || credentials.groups.contains(&meta.gid) {
        0o020
    } else {
        0o002
    };
    meta.mode & bit != 0
}

pub(crate) fn update_times(
    ino: u32,
    times: [TimeUpdate; 2],
    times_was_null: bool,
    credentials: &crate::task::Credentials,
) -> Result<(), Errno> {
    let kind = vfs::classify(ino);
    if !matches!(
        kind,
        vfs::BackendKind::Ext4 | vfs::BackendKind::Ext2 | vfs::BackendKind::TmpFs
    ) {
        return Err(Errno::NotSupported);
    }
    let inode_flags = xattr::get_inode_flags(ino);
    if inode_flags & xattr::FS_IMMUTABLE_FL != 0 {
        return Err(Errno::Perm);
    }
    let meta = metadata::metadata(ino)?;
    let is_owner = credentials.fsuid == meta.uid;
    let has_fowner = credentials.has_cap(CAP_FOWNER);
    if inode_flags & xattr::FS_APPEND_FL != 0 && (!times_was_null || (!is_owner && !has_fowner)) {
        return Err(Errno::Perm);
    }
    let both_now = times_was_null
        || (matches!(times[0], TimeUpdate::Now) && matches!(times[1], TimeUpdate::Now));
    if both_now {
        if !is_owner && !has_fowner && !may_write_inode(&meta, credentials) {
            return Err(Errno::Access);
        }
    } else if !is_owner && !has_fowner {
        return Err(Errno::Perm);
    }
    match kind {
        vfs::BackendKind::Ext2 => ext2_mount::update_times(ino, times)?,
        vfs::BackendKind::TmpFs => tmpfs::update_times(ino, times)?,
        vfs::BackendKind::Ext4 => ext4::update_times(ino, times)?,
        _ => return Err(Errno::NotSupported),
    }
    if inotify::has_watches() {
        let is_dir = meta.mode & 0xf000 == 0x4000;
        inotify::notify_inode(ino, inotify::IN_ATTRIB, is_dir);
    }
    Ok(())
}

/// 更新 Ext4 inode 的属主和属组。None 保留对应字段。
/// Linux 能力位编号（linux/capability.h）：属主变更与权限位变更鉴权。
const CAP_CHOWN: u32 = 0;
const CAP_FOWNER: u32 = 3;
const CAP_FSETID: u32 = 4;

pub(crate) fn set_owner(
    ino: u32,
    uid: Option<u32>,
    gid: Option<u32>,
    credentials: &crate::task::Credentials,
) -> Result<(), Errno> {
    let kind = vfs::classify(ino);
    let info = match kind {
        vfs::BackendKind::Ext4 => ext4::metadata(ino)?,
        vfs::BackendKind::Ext2 => ext2_mount::metadata(ino)?,
        vfs::BackendKind::TmpFs => tmpfs::metadata(ino)?,
        vfs::BackendKind::Memfd => memfd::metadata(ino)?,
        _ => return Err(Errno::NotSupported),
    };
    check_write_access(ino)?;
    if xattr::get_inode_flags(ino) & (xattr::FS_IMMUTABLE_FL | xattr::FS_APPEND_FL) != 0 {
        return Err(Errno::Perm);
    }
    if !credentials.has_cap(CAP_CHOWN) && (uid.is_some() || gid.is_some()) {
        let changes_owner = uid.is_some_and(|u| u != info.uid);
        let forbidden_group = gid.is_some_and(|g| {
            g != info.gid && g != credentials.fsgid && !credentials.groups.contains(&g)
        });
        if credentials.fsuid != info.uid || changes_owner || forbidden_group {
            return Err(Errno::Perm);
        }
    }
    match kind {
        vfs::BackendKind::Memfd => memfd::set_owner(ino, uid, gid)?,
        vfs::BackendKind::TmpFs => tmpfs::set_owner(ino, uid, gid)?,
        vfs::BackendKind::Ext2 => ext2_mount::set_owner(ino, uid, gid)?,
        vfs::BackendKind::Ext4 => ext4::set_owner(ino, uid, gid)?,
        _ => return Err(Errno::NotSupported),
    }
    if inotify::has_watches() {
        inotify::notify_inode(ino, inotify::IN_ATTRIB, info.mode & 0xf000 == 0x4000);
    }
    Ok(())
}

/// 已挂载文件系统的容量快照，块数以 block_size 字节为单位。
pub(crate) struct FileSystemStats {
    pub kind: u64,
    pub block_size: u64,
    pub blocks: u64,
    pub free_blocks: u64,
    pub available_blocks: u64,
    pub files: u64,
    pub free_files: u64,
    pub id: u64,
    pub flags: u64,
}

/// 文件系统返回的目录项类型。
pub(crate) enum DirEntryKind {
    Unknown,
    File,
    Directory,
    Character,
    Block,
    Fifo,
    Socket,
    Symlink,
}

/// 目录项及其后端提供的续读位置。
pub(crate) struct DirEntry<'a> {
    pub(crate) inode: u32,
    pub(crate) kind: DirEntryKind,
    pub(crate) name: &'a [u8],
    pub(crate) next: usize,
}

/// 初始化 Ext4 根卷；无磁盘时允许继续启动。
pub fn init() -> Result<(), Errno> {
    #[cfg(debug_assertions)]
    locks::self_test();
    ext4::init()
}

/// 写回 inode 的共享页和对应卷缓存。
#[cfg(not(feature = "rsext4-readonly"))]
pub(crate) fn sync_inode(ino: u32) -> Result<(), Errno> {
    match vfs::classify(ino) {
        vfs::BackendKind::Memfd | vfs::BackendKind::TmpFs => cache::sync_inode(ino),
        vfs::BackendKind::ProcFs => Err(Errno::NotSupported),
        vfs::BackendKind::Fat => {
            cache::sync_inode(ino)?;
            fat::sync(Some(ino))
        }
        vfs::BackendKind::Ext2 => {
            cache::sync_inode(ino)?;
            ext2_mount::sync(Some(ino))
        }
        vfs::BackendKind::Ext4 => {
            cache::sync_inode(ino)?;
            ext4::sync()
        }
    }
}

/// 同步全部已挂载可写文件系统的页缓存与卷缓存。
pub(crate) fn sync() -> Result<(), Errno> {
    #[cfg(not(feature = "rsext4-readonly"))]
    {
        cache::flush(None)?;
        ext4::sync()?;
        ext2_mount::sync(None)?;
        fat::sync(None)?;
    }
    Ok(())
}

/// 在任务退出后同步并卸载可写 Ext4 根卷。
#[cfg(not(feature = "rsext4-readonly"))]
pub fn shutdown() -> Result<(), Errno> {
    let _ = fat::sync(None);
    ext2_mount::shutdown()?;
    ext4::unmount()
}

/// 挂载辅助卷，或把已挂载的 Ext2/tmpfs 卷重新挂载。
pub(crate) fn mount(
    source: &str,
    target: &str,
    kind: &str,
    flags: usize,
    data: Option<&str>,
) -> Result<(), Errno> {
    const MS_RDONLY: usize = 1;
    const MS_NOSUID: usize = 2;
    const MS_NODEV: usize = 4;
    const MS_NOEXEC: usize = 8;
    const MS_SYNCHRONOUS: usize = 16;
    const MS_REMOUNT: usize = 32;
    const MS_NOATIME: usize = 1024;
    const MS_NODIRATIME: usize = 2048;
    const MS_SILENT: usize = 32768;
    const MS_RELATIME: usize = 1 << 21;
    const MS_STRICTATIME: usize = 1 << 24;

    match kind {
        "tmpfs" => {
            let allowed = MS_RDONLY
                | MS_NOSUID
                | MS_NODEV
                | MS_NOEXEC
                | MS_SYNCHRONOUS
                | MS_REMOUNT
                | MS_NOATIME
                | MS_NODIRATIME
                | MS_SILENT
                | MS_RELATIME
                | MS_STRICTATIME;
            if flags & !allowed != 0 {
                return Err(Errno::NotSupported);
            }
            let (target, info) = metadata::resolve(target, true)?;
            if info.mode & 0xf000 != 0x4000 {
                return Err(Errno::NotDir);
            }
            let readonly = flags & MS_RDONLY != 0;
            if flags & MS_REMOUNT != 0 {
                cache::evict_clean();
                return tmpfs::remount(&target, readonly, data);
            }
            if target == "/"
                || target == "/proc"
                || target.starts_with("/proc/")
                || target == "/dev"
                || target == "/dev/misc"
                || target.starts_with("/dev/misc/")
                || contains_mount(&target)
            {
                return Err(Errno::Busy);
            }
            tmpfs::mount(source, &target, readonly, data)
        }
        "ext2" => {
            let (target, info) = metadata::resolve(target, true)?;
            if info.mode & 0xf000 != 0x4000 {
                return Err(Errno::NotDir);
            }
            if flags == (MS_REMOUNT | MS_RDONLY) {
                cache::evict_clean();
                return ext2_mount::remount_readonly(&target);
            }
            if flags & !MS_RDONLY != 0 {
                return Err(Errno::NotSupported);
            }
            if target == "/"
                || target.starts_with("/proc/")
                || target == "/proc"
                || target == "/dev"
                || target.starts_with("/dev/")
                || context::directory_busy(&target)
                || contains_mount(&target)
                || vfs::is_ext2(info.inode_handle())
                || vfs::is_fat(info.inode_handle())
            {
                return Err(Errno::Busy);
            }
            let (disk, part) = fat::resolve_source(source)?;
            if ext4::uses_disk(disk) || fat::uses_disk(disk) || ext2_mount::uses_disk(disk) {
                return Err(Errno::Busy);
            }
            let (start, len) =
                crate::drivers::partition(disk, part).map_err(|_| Errno::NoDevice)?;
            let readonly = flags & MS_RDONLY != 0 || cfg!(feature = "rsext4-readonly");
            ext2_mount::mount(source, &target, disk, start, len, readonly)
        }
        "fat" | "vfat" => {
            if flags & !MS_RDONLY != 0 {
                return Err(Errno::NotSupported);
            }
            let ino = lookup(target)?;
            if stat(ino)?.0 & 0xf000 != 0x4000 {
                return Err(Errno::NotDir);
            }
            let (disk, _) = fat::resolve_source(source)?;
            if vfs::is_ext2(ino) || contains_mount(target) || vfs::uses_disk(disk) {
                return Err(Errno::Busy);
            }
            let readonly = flags & MS_RDONLY != 0 || cfg!(feature = "rsext4-readonly");
            fat::mount(source, target, readonly)
        }
        _ => Err(Errno::NoDevice),
    }
}

/// 卸载指定挂载点。有存活引用或子挂载时返回 EBUSY。
pub(crate) fn unmount(target: &str, privileged: bool) -> Result<(), Errno> {
    let resolved_ext2;
    let ext2_target = if ext2_mount::is_mountpoint(target) {
        Some(target)
    } else if let Ok((path, _)) = metadata::resolve(target, true) {
        resolved_ext2 = path;
        ext2_mount::is_mountpoint(&resolved_ext2).then_some(resolved_ext2.as_str())
    } else {
        None
    };
    if let Some(path) = ext2_target {
        return if privileged {
            cache::evict_clean();
            ext2_mount::unmount(path)
        } else {
            Err(Errno::Perm)
        };
    }
    let resolved_tmp;
    let tmp_target = if tmpfs::is_mountpoint(target) {
        Some(target)
    } else if let Ok((path, _)) = metadata::resolve(target, true) {
        resolved_tmp = path;
        tmpfs::is_mountpoint(&resolved_tmp).then_some(resolved_tmp.as_str())
    } else {
        None
    };
    if let Some(path) = tmp_target {
        return if privileged {
            cache::evict_clean();
            tmpfs::unmount(path)
        } else {
            Err(Errno::Perm)
        };
    }
    cache::evict_clean();
    fat::unmount(target)
}

/// 用户态 mknodat 注册的块设备节点：(节点名, 盘号, 分区号)。
/// 节点由授权清单显式创建（mknodat S_IFBLK），绑定真实总线设备身份；
/// mount 与通用块访问按节点记录的身份解析。同名注册返回 EEXIST。
static DEVICE_NODES: crate::sync::DebugMutex<
    alloc::vec::Vec<(alloc::string::String, usize, usize)>,
> = crate::sync::DebugMutex::new("DEVICE_NODES", alloc::vec::Vec::new());

/// mknodat(2) 的 S_IFBLK 分支：注册块设备节点。
/// `dev` 编码目标身份：minor = (盘号 << 4) | 分区号；major 校验须为本内
/// 核分配的块设备 major（254）。盘号/分区号必须真实存在（总线枚举取
/// 得），否则 ENODEV。
pub fn mknod_blk(name: &str, mode: usize, dev: u64) -> Result<(), Errno> {
    if name == "zero" {
        return Err(Errno::Exists);
    }
    let major = (dev >> 8) & 0xfff;
    let minor = dev & 0xff; // minor ≤ 255 场景（本内核盘数/分区数远小于）
                            // 本内核所有 virtio-blk 固定 major 254（自分配块设备号空间）
    const BLK_MAJOR: u64 = 254;
    if mode & 0xf000 != 0o060000 {
        return Err(Errno::Invalid);
    }
    let disk = (minor >> 4) as usize;
    let part = (minor & 0xf) as usize;
    if major != BLK_MAJOR {
        return Err(Errno::NoDevice);
    }
    if crate::drivers::partition(disk, part).is_err() {
        return Err(Errno::NoDevice);
    }
    let mut nodes = DEVICE_NODES.lock();
    if nodes.iter().any(|(n, ..)| n == name) {
        return Err(Errno::Exists);
    }
    nodes.try_reserve(1).map_err(|_| Errno::NoMem)?;
    nodes.push((alloc::string::String::from(name), disk, part));
    Ok(())
}

/// 按名字查块设备节点身份（mount 与通用块访问用）。
pub fn lookup_blk_node(name: &str) -> Option<(usize, usize)> {
    DEVICE_NODES
        .lock()
        .iter()
        .find(|(n, ..)| n == name)
        .map(|&(_, d, p)| (d, p))
}

/// 解析 `/proc/` 之后的进程子路径，支持 `<pid|self>[/task/<tid>][/<file>]`。
fn parse_proc_pid_path(rest: &str) -> Result<(u32, &str), Errno> {
    let (pid_part, tail) = match rest.split_once('/') {
        Some((p, f)) => (p, f),
        None => (rest, ""),
    };
    let pid = if pid_part == "self" {
        crate::task::sched::current_tgid().ok_or(Errno::NoEntry)?
    } else if !pid_part.is_empty() && pid_part.bytes().all(|b| b.is_ascii_digit()) {
        pid_part.parse::<u32>().map_err(|_| Errno::NoEntry)?
    } else {
        return Err(Errno::NoEntry);
    };
    if let Some(after_task) = tail.strip_prefix("task/") {
        let (tid_part, file) = match after_task.split_once('/') {
            Some((t, f)) => (t, f),
            None => (after_task, ""),
        };
        if tid_part.is_empty() || !tid_part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Errno::NoEntry);
        }
        let _tid = tid_part.parse::<u32>().map_err(|_| Errno::NoEntry)?;
        return Ok((pid, file));
    }
    Ok((pid, tail))
}

/// 按绝对路径查找 inode。
pub fn lookup(path: &str) -> Result<u32, Errno> {
    if path == "/dev/null" {
        return Ok(procfs::DEVNULL);
    }
    if path == "/dev/zero" {
        return Ok(procfs::DEVZERO);
    }
    if path == "/dev/urandom" {
        return Ok(procfs::DEVURANDOM);
    }
    if path == "/dev/random" {
        return Ok(procfs::DEVRANDOM);
    }
    if path == "/dev" {
        return Ok(ext4::lookup("/dev").unwrap_or(procfs::DEVDIR));
    }
    if path == "/dev/misc" {
        return Ok(procfs::MISC_DIR);
    }
    if matches!(path, "/dev/misc/rtc" | "/dev/rtc" | "/dev/rtc0") {
        return Ok(procfs::RTC);
    }
    if path.starts_with("/dev/") {
        // mknodat 注册的块设备节点（如 /dev/vda2）优先；其余路径（如 /dev/shm）交由后端解析。
        if lookup_blk_node(path).is_some() {
            return Ok(procfs::DEVBLK);
        }
    }
    if path == "/proc" {
        return Ok(procfs::DIR);
    }
    if path == "/proc/meminfo" {
        return Ok(procfs::MEMINFO);
    }
    if path == "/proc/cpuinfo" {
        return Ok(procfs::CPUINFO);
    }
    if path == "/proc/mounts" || path == "/proc/self/mounts" {
        return Ok(procfs::MOUNTS);
    }
    if path == "/proc/version" {
        return Ok(procfs::VERSION);
    }
    if path == "/proc/cmdline" {
        return Ok(procfs::PROC_CMDLINE);
    }
    if path == "/proc/keys" {
        return Ok(procfs::PROC_KEYS);
    }
    if path == "/proc/key-users" {
        return Ok(procfs::PROC_KEY_USERS);
    }
    if path == "/proc/sys" {
        return Ok(procfs::SYS_DIR);
    }
    if path == "/proc/sys/kernel" {
        return Ok(procfs::SYS_KERNEL_DIR);
    }
    if path == "/proc/sys/kernel/pid_max" {
        return Ok(procfs::PID_MAX);
    }
    if path == "/proc/sys/kernel/tainted" {
        return Ok(procfs::TAINTED);
    }
    if path == "/proc/sys/kernel/threads-max" {
        return Ok(procfs::SYS_KERNEL_THREADS_MAX);
    }
    if path == "/proc/sys/kernel/msgmni" {
        return Ok(procfs::SYS_MSGMNI);
    }
    if path == "/proc/sys/kernel/msgmax" {
        return Ok(procfs::SYS_MSGMAX);
    }
    if path == "/proc/sys/kernel/msgmnb" {
        return Ok(procfs::SYS_MSGMNB);
    }
    if path == "/proc/sys/kernel/sem" {
        return Ok(procfs::SYS_SEM);
    }
    if path == "/proc/sys/kernel/shmmax" {
        return Ok(procfs::SYS_SHMMAX);
    }
    if path == "/proc/sys/kernel/shmall" {
        return Ok(procfs::SYS_SHMALL);
    }
    if path == "/proc/sys/kernel/shmmni" {
        return Ok(procfs::SYS_SHMMNI);
    }
    if path == "/proc/sys/kernel/keys" {
        return Ok(procfs::SYS_KERNEL_KEYS_DIR);
    }
    if path == "/proc/sys/kernel/keys/maxkeys" {
        return Ok(procfs::KEYS_MAXKEYS);
    }
    if path == "/proc/sys/kernel/keys/maxbytes" {
        return Ok(procfs::KEYS_MAXBYTES);
    }
    if path == "/proc/sys/kernel/keys/root_maxkeys" {
        return Ok(procfs::KEYS_ROOT_MAXKEYS);
    }
    if path == "/proc/sys/kernel/keys/root_maxbytes" {
        return Ok(procfs::KEYS_ROOT_MAXBYTES);
    }
    if path == "/proc/sys/kernel/keys/gc_delay" {
        return Ok(procfs::KEYS_GC_DELAY);
    }
    if path == "/proc/sysvipc" {
        return Ok(procfs::SYSVIPC_DIR);
    }
    if path == "/proc/sysvipc/msg" {
        return Ok(procfs::SYSVIPC_MSG);
    }
    if path == "/proc/sysvipc/sem" {
        return Ok(procfs::SYSVIPC_SEM);
    }
    if path == "/proc/sysvipc/shm" {
        return Ok(procfs::SYSVIPC_SHM);
    }
    if path == "/proc/sys/fs" {
        return Ok(procfs::SYS_FS_DIR);
    }
    if path == "/proc/sys/fs/mqueue" {
        return Ok(procfs::SYS_FS_MQUEUE_DIR);
    }
    if path == "/proc/sys/fs/mqueue/queues_max" {
        return Ok(procfs::SYS_FS_MQUEUE_QUEUES_MAX);
    }
    if path == "/proc/sys/fs/mqueue/msg_max" {
        return Ok(procfs::SYS_FS_MQUEUE_MSG_MAX);
    }
    if path == "/proc/sys/fs/mqueue/msgsize_max" {
        return Ok(procfs::SYS_FS_MQUEUE_MSGSIZE_MAX);
    }
    if path == "/proc/sys/fs/pipe-max-size" {
        return Ok(procfs::PIPE_MAX_SIZE_NODE);
    }
    if path == "/proc/sys/fs/lease-break-time" {
        return Ok(procfs::SYS_FS_LEASE_BREAK_TIME);
    }
    if path == "/proc/sys/vm" {
        return Ok(procfs::SYS_VM_DIR);
    }
    if path == "/proc/sys/vm/overcommit_memory" {
        return Ok(procfs::SYS_VM_OVERCOMMIT_MEMORY);
    }
    if path == "/proc/sys/fs/aio-max-nr" {
        return Ok(procfs::AIO_MAX_NR);
    }
    if path == "/proc/sys/fs/aio-nr" {
        return Ok(procfs::AIO_NR);
    }
    if path == "/boot" {
        return Ok(ext4::lookup("/boot").unwrap_or(procfs::BOOT_DIR));
    }
    if path == "/boot/config-6.1.0-OuroOS" {
        return Ok(procfs::BOOT_CONFIG);
    }
    if path == "/proc/sys/fs/inotify" {
        return Ok(procfs::SYS_INOTIFY_DIR);
    }
    if path == "/proc/sys/fs/inotify/max_queued_events" {
        return Ok(procfs::INOTIFY_MAX_QUEUED);
    }
    if path == "/proc/sys/fs/inotify/max_user_instances" {
        return Ok(procfs::INOTIFY_MAX_INSTANCES);
    }
    if path == "/proc/sys/fs/inotify/max_user_watches" {
        return Ok(procfs::INOTIFY_MAX_WATCHES);
    }
    if path == "/proc/self" {
        return Ok(procfs::SELF_DIR);
    }
    if path == "/proc/self/maps" {
        return Ok(procfs::SELF_MAPS);
    }
    if path == "/proc/self/fd" || path == "/proc/self/fdinfo" {
        return Ok(procfs::SELF_FD_DIR);
    }
    if let Some(rest) = path.strip_prefix("/proc/") {
        let (pid, file) = parse_proc_pid_path(rest)?;
        let base = procfs::pid_dir_ino(pid);
        return match file {
            "" => Ok(base),
            "stat" => Ok(base + 1),
            "cmdline" => Ok(base + 2),
            "status" => Ok(base + 3),
            "comm" => Ok(base + 4),
            "timerslack_ns" => Ok(base + 5),
            "fdinfo" => Ok(base + 6),
            "task" => Ok(base + 7),
            _ => Err(Errno::NoEntry),
        };
    }
    if !ext2_mount::has_mounts() && !fat::has_mounts() {
        if let Some(ino) = tmpfs::lookup(path)? {
            return Ok(ino);
        }
        return ext4::lookup(path);
    }
    match vfs::mount_kind_for_path(path) {
        Some(vfs::MountKind::Ext2) => ext2_mount::lookup(path)?.ok_or(Errno::NoEntry),
        Some(vfs::MountKind::Fat) => fat::lookup(path)?.ok_or(Errno::NoEntry),
        Some(vfs::MountKind::TmpFs) => tmpfs::lookup(path)?.ok_or(Errno::NoEntry),
        _ => ext4::lookup(path),
    }
}

/// 返回 inode 类型、长度、链接数和磁盘占用（含 Ext4 延迟写回长度覆盖）。
pub fn stat(ino: u32) -> Result<(u16, u64, u16, u64), Errno> {
    let (mode, mut size, links, mut blocks) = stat_raw(ino)?;
    if vfs::is_ext4(ino) {
        if let Some(dirty_len) = cache::dirty_ext4_size(ino) {
            if (dirty_len as u64) > size {
                size = dirty_len as u64;
                blocks = size.div_ceil(512);
            }
        }
    }
    Ok((mode, size, links, blocks))
}

/// 后端原始 stat（不读取页缓存锁，供页缓存写回路径安全调用）。
pub(super) fn stat_raw(ino: u32) -> Result<(u16, u64, u16, u64), Errno> {
    if matches!(
        ino,
        procfs::DEVNULL | procfs::DEVZERO | procfs::DEVURANDOM | procfs::DEVRANDOM
    ) {
        return Ok((0o020666, 0, 1, 0));
    }
    if ino == procfs::DEVDIR || ino == procfs::MISC_DIR {
        return Ok((0o040555, 0, 2, 0));
    }
    if ino == procfs::RTC {
        return Ok((0o020600, 0, 1, 0));
    }
    if ino == procfs::MOUNTS {
        return Ok((0o100444, procfs::mounts()?.len() as u64, 1, 0));
    }
    if ino == procfs::CPUINFO {
        return Ok((0o100444, procfs::cpuinfo()?.len() as u64, 1, 0));
    }
    if ino == procfs::SYSVIPC_MSG {
        return Ok((
            0o100444,
            crate::ipc::msg::proc_sysvipc()?.len() as u64,
            1,
            0,
        ));
    }
    if ino == procfs::SYSVIPC_SEM {
        return Ok((
            0o100444,
            crate::ipc::sem::proc_sysvipc()?.len() as u64,
            1,
            0,
        ));
    }
    if ino == procfs::SYSVIPC_SHM {
        return Ok((0o100444, crate::mm::shm::proc_sysvipc()?.len() as u64, 1, 0));
    }
    if ino == procfs::SYS_MSGMNI {
        return Ok((
            0o100444,
            procfs::sys_kernel_ipc("msgmni")?.len() as u64,
            1,
            0,
        ));
    }
    if ino == procfs::SYS_MSGMAX {
        return Ok((
            0o100444,
            procfs::sys_kernel_ipc("msgmax")?.len() as u64,
            1,
            0,
        ));
    }
    if ino == procfs::SYS_MSGMNB {
        return Ok((
            0o100444,
            procfs::sys_kernel_ipc("msgmnb")?.len() as u64,
            1,
            0,
        ));
    }
    if ino == procfs::SYS_SEM {
        return Ok((0o100444, procfs::sys_kernel_ipc("sem")?.len() as u64, 1, 0));
    }
    if ino == procfs::SYS_SHMMAX {
        return Ok((
            0o100644,
            procfs::sys_kernel_ipc("shmmax")?.len() as u64,
            1,
            0,
        ));
    }
    if ino == procfs::SYS_SHMALL {
        return Ok((
            0o100644,
            procfs::sys_kernel_ipc("shmall")?.len() as u64,
            1,
            0,
        ));
    }
    if ino == procfs::SYS_SHMMNI {
        return Ok((
            0o100644,
            procfs::sys_kernel_ipc("shmmni")?.len() as u64,
            1,
            0,
        ));
    }
    if ino == procfs::PID_MAX {
        return Ok((0o100444, procfs::pid_max().len() as u64, 1, 0));
    }
    if ino == procfs::TAINTED {
        return Ok((0o100444, procfs::tainted().len() as u64, 1, 0));
    }
    if ino == procfs::PIPE_MAX_SIZE_NODE {
        let len = alloc::format!("{}\n", procfs::GeneralSysctl::PipeMaxSize.read()).len() as u64;
        return Ok((0o100644, len, 1, 0));
    }
    if ino == procfs::SYS_FS_LEASE_BREAK_TIME {
        let len = alloc::format!("{}\n", procfs::GeneralSysctl::LeaseBreakTime.read()).len() as u64;
        return Ok((0o100644, len, 1, 0));
    }
    if ino == procfs::SYS_VM_OVERCOMMIT_MEMORY {
        let len =
            alloc::format!("{}\n", procfs::GeneralSysctl::OvercommitMemory.read()).len() as u64;
        return Ok((0o100644, len, 1, 0));
    }
    if ino == procfs::SYS_KERNEL_THREADS_MAX {
        let len = alloc::format!("{}\n", procfs::GeneralSysctl::ThreadsMax.read()).len() as u64;
        return Ok((0o100644, len, 1, 0));
    }
    if ino == procfs::PROC_CMDLINE {
        return Ok((0o100444, procfs::cmdline().len() as u64, 1, 0));
    }
    if ino == procfs::AIO_MAX_NR {
        return Ok((
            0o100444,
            procfs::sys_fs_aio("aio-max-nr")?.len() as u64,
            1,
            0,
        ));
    }
    if ino == procfs::AIO_NR {
        return Ok((0o100444, procfs::sys_fs_aio("aio-nr")?.len() as u64, 1, 0));
    }
    if ino == procfs::BOOT_CONFIG {
        return Ok((0o100444, procfs::kernel_config().len() as u64, 1, 0));
    }
    if ino == procfs::INOTIFY_MAX_QUEUED {
        return Ok((
            0o100444,
            procfs::sys_fs_inotify("max_queued_events")?.len() as u64,
            1,
            0,
        ));
    }
    if ino == procfs::INOTIFY_MAX_INSTANCES {
        return Ok((
            0o100444,
            procfs::sys_fs_inotify("max_user_instances")?.len() as u64,
            1,
            0,
        ));
    }
    if ino == procfs::INOTIFY_MAX_WATCHES {
        return Ok((
            0o100444,
            procfs::sys_fs_inotify("max_user_watches")?.len() as u64,
            1,
            0,
        ));
    }
    if ino == procfs::SYS_FS_MQUEUE_QUEUES_MAX {
        let len = alloc::format!(
            "{}\n",
            crate::ipc::mqueue::read_sysctl(crate::ipc::mqueue::MqSysctl::QueuesMax)
        )
        .len() as u64;
        return Ok((0o100644, len, 1, 0));
    }
    if ino == procfs::SYS_FS_MQUEUE_MSG_MAX {
        let len = alloc::format!(
            "{}\n",
            crate::ipc::mqueue::read_sysctl(crate::ipc::mqueue::MqSysctl::MsgMax)
        )
        .len() as u64;
        return Ok((0o100644, len, 1, 0));
    }
    if ino == procfs::SYS_FS_MQUEUE_MSGSIZE_MAX {
        let len = alloc::format!(
            "{}\n",
            crate::ipc::mqueue::read_sysctl(crate::ipc::mqueue::MqSysctl::MsgSizeMax)
        )
        .len() as u64;
        return Ok((0o100644, len, 1, 0));
    }
    if let Some(field) = match ino {
        procfs::KEYS_MAXKEYS => Some(crate::task::keyring::KeySysctl::MaxKeys),
        procfs::KEYS_MAXBYTES => Some(crate::task::keyring::KeySysctl::MaxBytes),
        procfs::KEYS_ROOT_MAXKEYS => Some(crate::task::keyring::KeySysctl::RootMaxKeys),
        procfs::KEYS_ROOT_MAXBYTES => Some(crate::task::keyring::KeySysctl::RootMaxBytes),
        procfs::KEYS_GC_DELAY => Some(crate::task::keyring::KeySysctl::GcDelay),
        _ => None,
    } {
        let len = alloc::format!("{}\n", crate::task::keyring::read_sysctl(field)).len() as u64;
        return Ok((0o100644, len, 1, 0));
    }
    if ino == procfs::VERSION {
        return Ok((0o100444, procfs::version().len() as u64, 1, 0));
    }
    if ino == procfs::PROC_KEYS {
        return Ok((0o100444, 0, 1, 0));
    }
    if ino == procfs::PROC_KEY_USERS {
        return Ok((
            0o100444,
            crate::task::keyring::proc_key_users()?.len() as u64,
            1,
            0,
        ));
    }
    if ino == procfs::SELF_MAPS {
        return Ok((0o100444, 0, 1, 0));
    }
    if matches!(
        ino,
        procfs::DIR
            | procfs::SYS_DIR
            | procfs::SYS_KERNEL_DIR
            | procfs::SYS_KERNEL_KEYS_DIR
            | procfs::SYS_FS_DIR
            | procfs::SYS_VM_DIR
            | procfs::SYS_INOTIFY_DIR
            | procfs::SYS_FS_MQUEUE_DIR
            | procfs::SYSVIPC_DIR
            | procfs::SELF_DIR
            | procfs::SELF_FD_DIR
            | procfs::BOOT_DIR
    ) {
        return Ok((0o040555, 0, 2, 0));
    }
    if let Some((pid, file)) = procfs::pid_ino_parts(ino) {
        return match file {
            0 | 6 | 7 => {
                if crate::task::proc_table_lookup(pid).is_none() {
                    return Err(Errno::NoEntry);
                }
                Ok((0o040555, 0, 2, 0))
            }
            1 => Ok((0o100444, procfs::pid_stat(pid)?.len() as u64, 1, 0)),
            2 => Ok((0o100444, procfs::pid_cmdline(pid)?.len() as u64, 1, 0)),
            3 => Ok((0o100444, procfs::pid_status(pid)?.len() as u64, 1, 0)),
            4 => Ok((0o100444, procfs::pid_comm(pid)?.len() as u64, 1, 0)),
            _ => Ok((0o100444, procfs::pid_timerslack(pid)?.len() as u64, 1, 0)),
        };
    }
    if memfd::is_memfd_ino(ino) {
        return memfd::stat(ino);
    }
    if ino == procfs::DIR {
        return Ok((0o040555, 0, 2, 0));
    }
    match vfs::classify(ino) {
        vfs::BackendKind::Ext2 => ext2_mount::stat(ino),
        vfs::BackendKind::TmpFs => tmpfs::stat(ino),
        vfs::BackendKind::Fat => fat::stat(ino),
        vfs::BackendKind::Ext4 => ext4::stat(ino),
        vfs::BackendKind::Memfd => memfd::stat(ino),
        vfs::BackendKind::ProcFs => Err(Errno::NoEntry),
    }
}

/// 合成虚拟文件系统统计快照（仅填充魔数、页大小与有效标志）。
pub(crate) fn simple_filesystem_stats(magic: u64) -> FileSystemStats {
    FileSystemStats {
        kind: magic,
        block_size: 4096,
        blocks: 0,
        free_blocks: 0,
        available_blocks: 0,
        files: 0,
        free_files: 0,
        id: 0,
        flags: 0x20,
    }
}

/// 查询 inode 所属卷的容量；虚拟节点返回对应虚拟文件系统统计，失败返回后端错误。
pub(crate) fn filesystem_stats(ino: u32) -> Result<FileSystemStats, Errno> {
    if let Some(magic) = procfs::virtual_fs_magic(ino) {
        return Ok(simple_filesystem_stats(magic));
    }
    if memfd::is_memfd_ino(ino) {
        let (total, free) = crate::mm::frame::stats();
        return Ok(FileSystemStats {
            kind: 0x0102_1994,
            block_size: 4096,
            blocks: total as u64,
            free_blocks: free as u64,
            available_blocks: free as u64,
            files: 4096,
            free_files: 4096,
            id: 0x0102_1994,
            flags: 0x20,
        });
    }
    match vfs::classify(ino) {
        vfs::BackendKind::Ext2 => ext2_mount::filesystem_stats(ino),
        vfs::BackendKind::TmpFs => tmpfs::filesystem_stats(ino),
        vfs::BackendKind::Fat => fat::filesystem_stats(ino),
        vfs::BackendKind::Ext4 => ext4::filesystem_stats(),
        vfs::BackendKind::Memfd | vfs::BackendKind::ProcFs => Err(Errno::NotSupported),
    }
}

/// 读取符号链接的目标文本；非链接返回 EINVAL，FAT 不提供链接。
pub(crate) fn read_link(ino: u32) -> Result<alloc::string::String, Errno> {
    match vfs::classify(ino) {
        vfs::BackendKind::Ext2 => ext2_mount::read_link(ino),
        vfs::BackendKind::TmpFs => tmpfs::read_link(ino),
        vfs::BackendKind::Fat | vfs::BackendKind::Memfd | vfs::BackendKind::ProcFs => {
            Err(Errno::Invalid)
        }
        vfs::BackendKind::Ext4 => ext4::link_target(ino),
    }
}

/// 在指定父目录下创建新对象并写入属主/属组。
pub fn create(parent: u32, name: &str, mode: u16, owner: (u32, u32)) -> Result<u32, Errno> {
    let (actual_parent, ino) = if parent == procfs::DEVDIR {
        let dev_ino = match ext4::lookup("/dev") {
            Ok(ino) => ino,
            Err(Errno::NoEntry) => {
                let root = ext4::lookup("/")?;
                ext4::create(root, "dev", 0o040755)?
            }
            Err(e) => return Err(e),
        };
        (
            dev_ino,
            ext4::create_with_owner(dev_ino, name, mode, owner)?,
        )
    } else if vfs::is_tmpfs(parent) {
        (parent, tmpfs::create(parent, name, mode, owner)?)
    } else if vfs::is_ext2(parent) {
        if matches!(mode & 0xf000, 0 | 0x8000 | 0x4000) {
            (parent, ext2_mount::create(parent, name, mode, owner)?)
        } else {
            return Err(Errno::NotSupported);
        }
    } else if vfs::is_fat(parent) {
        (parent, fat::create(parent, name, mode)?)
    } else if vfs::is_ext4(parent) {
        (parent, ext4::create_with_owner(parent, name, mode, owner)?)
    } else {
        return Err(Errno::Perm);
    };
    xattr::purge_inode(ino);
    if inotify::has_dir_watches() {
        inotify::notify_dir_child(
            actual_parent,
            name,
            mode & 0xf000 == 0x4000,
            inotify::IN_CREATE,
        );
    }
    Ok(ino)
}

/// 在对应卷创建节点，辅助卷只支持普通文件。
pub fn create_node(
    parent: u32,
    name: &str,
    mode: u16,
    rdev: u64,
    owner: (u32, u32),
) -> Result<u32, Errno> {
    let (actual_parent, ino) = if parent == procfs::DEVDIR {
        let dev_ino = match ext4::lookup("/dev") {
            Ok(ino) => ino,
            Err(Errno::NoEntry) => {
                let root = ext4::lookup("/")?;
                ext4::create(root, "dev", 0o040755)?
            }
            Err(e) => return Err(e),
        };
        (
            dev_ino,
            ext4::create_node(dev_ino, name, mode, rdev, owner)?,
        )
    } else if vfs::is_tmpfs(parent) {
        (parent, tmpfs::create_node(parent, name, mode, rdev, owner)?)
    } else if vfs::is_ext2(parent) {
        if mode & 0xf000 == 0x8000 {
            (parent, ext2_mount::create(parent, name, mode, owner)?)
        } else {
            return Err(Errno::NotSupported);
        }
    } else if vfs::is_fat(parent) {
        if mode & 0xf000 == 0x8000 {
            (parent, fat::create(parent, name, mode)?)
        } else {
            return Err(Errno::NotSupported);
        }
    } else if vfs::is_ext4(parent) {
        (parent, ext4::create_node(parent, name, mode, rdev, owner)?)
    } else {
        return Err(Errno::Perm);
    };
    xattr::purge_inode(ino);
    if inotify::has_dir_watches() {
        inotify::notify_dir_child(
            actual_parent,
            name,
            mode & 0xf000 == 0x4000,
            inotify::IN_CREATE,
        );
    }
    Ok(ino)
}

/// 创建普通文件，Ext2 使用调用进程的文件系统凭证。
pub(crate) fn create_regular(
    parent: u32,
    name: &str,
    mode: u16,
    owner: (u32, u32),
) -> Result<u32, Errno> {
    if ext2_mount::is_handle(parent) {
        let ino = ext2_mount::create(parent, name, mode, owner)?;
        if inotify::has_dir_watches() {
            inotify::notify_dir_child(parent, name, false, inotify::IN_CREATE);
        }
        Ok(ino)
    } else {
        create(parent, name, mode, owner)
    }
}

/// 拒绝以可写模式打开只读辅助卷上的文件。
pub(crate) fn check_write_open(ino: u32) -> Result<(), Errno> {
    if vfs::is_tmpfs(ino) && tmpfs::readonly(ino)? {
        return Err(Errno::ReadOnly);
    }
    if ext2_mount::is_handle(ino) && ext2_mount::readonly(ino)? {
        return Err(Errno::ReadOnly);
    }
    if vfs::is_fat(ino) && fat::readonly(ino)? {
        return Err(Errno::ReadOnly);
    }
    Ok(())
}

/// 查询普通文件、目录或链接的写访问是否受只读卷限制。
pub(crate) fn check_write_access(ino: u32) -> Result<(), Errno> {
    match vfs::classify(ino) {
        vfs::BackendKind::Ext2 | vfs::BackendKind::Fat | vfs::BackendKind::TmpFs => {
            check_write_open(ino)
        }
        vfs::BackendKind::ProcFs if procfs::is_writable_sysctl_ino(ino) => Ok(()),
        vfs::BackendKind::ProcFs => Err(Errno::ReadOnly),
        vfs::BackendKind::Ext4 if ext4::is_readonly() => Err(Errno::ReadOnly),
        vfs::BackendKind::Ext4 | vfs::BackendKind::Memfd => Ok(()),
    }
}

/// 在 Ext4 或 tmpfs 上创建命名管道节点，权限已由调用方应用 umask。
pub(crate) fn create_fifo(
    parent: u32,
    name: &str,
    mode: u16,
    owner: (u32, u32),
) -> Result<(), Errno> {
    if parent == procfs::DEVDIR {
        return create_node(parent, name, 0x1000 | (mode & 0o7777), 0, owner).map(|_| ());
    }
    if vfs::is_tmpfs(parent) {
        let ino = tmpfs::create_fifo(parent, name, mode, owner)?;
        xattr::purge_inode(ino);
        if inotify::has_dir_watches() {
            inotify::notify_dir_child(parent, name, false, inotify::IN_CREATE);
        }
        return Ok(());
    }
    if !vfs::is_ext4(parent) {
        return Err(Errno::NotSupported);
    }
    ext4::create_fifo(parent, name, mode, owner)?;
    if inotify::has_dir_watches() {
        inotify::notify_dir_child(parent, name, false, inotify::IN_CREATE);
    }
    Ok(())
}

/// 确认块设备当前没有已挂载卷，供原始写入路径检查。
pub(crate) fn check_raw_disk_write(disk: usize) -> Result<(), Errno> {
    if cfg!(feature = "rsext4-readonly") {
        return Err(Errno::ReadOnly);
    }
    if vfs::uses_disk(disk) {
        return Err(Errno::Busy);
    }
    Ok(())
}

/// 在 Ext4 或 tmpfs 父目录中添加符号链接。
pub(crate) fn symlink(
    parent: u32,
    name: &str,
    target: &str,
    uid: u32,
    gid: u32,
) -> Result<(), Errno> {
    if vfs::is_tmpfs(parent) {
        let ino = tmpfs::symlink(parent, name, target, uid, gid)?;
        xattr::purge_inode(ino);
        if inotify::has_dir_watches() {
            inotify::notify_dir_child(parent, name, false, inotify::IN_CREATE);
        }
        return Ok(());
    }
    if !vfs::is_ext4(parent) {
        return Err(Errno::Perm);
    }
    ext4::symlink(parent, name, target, uid, gid)
}

/// 在同卷为非目录 inode 添加名称，跨卷返回 EXDEV。
pub(crate) fn link(source: &Metadata, parent: u32, name: &str) -> Result<(), Errno> {
    if source.dev != metadata::metadata(parent)?.dev {
        return Err(Errno::CrossDevice);
    }
    let ino = source.inode_handle();
    if vfs::is_tmpfs(parent) {
        tmpfs::link(ino, parent, name)?;
        if inotify::has_watches() {
            inotify::notify_inode(ino, inotify::IN_ATTRIB, false);
            inotify::notify_dir_child(parent, name, false, inotify::IN_CREATE);
        }
        return Ok(());
    }
    if vfs::is_ext2(parent) {
        return ext2_mount::link(ino, parent, name);
    }
    if !vfs::is_ext4(ino)
        || !matches!(
            source.mode & 0xf000,
            0x8000 | 0xa000 | 0x1000 | 0x2000 | 0x6000 | 0xc000
        )
    {
        return Err(Errno::Perm);
    }
    ext4::link(ino, parent, name)?;
    if inotify::has_watches() {
        inotify::notify_inode(ino, inotify::IN_ATTRIB, false);
        inotify::notify_dir_child(parent, name, false, inotify::IN_CREATE);
    }
    Ok(())
}

/// Linux `renameat2(2)` 标志位。
pub(crate) const RENAME_NOREPLACE: u32 = 1;
pub(crate) const RENAME_EXCHANGE: u32 = 2;
pub(crate) const RENAME_WHITEOUT: u32 = 4;

/// 在同一挂载内改名（支持普通移动、`RENAME_NOREPLACE`、`RENAME_EXCHANGE` 与 `RENAME_WHITEOUT`）；
/// 跨挂载返回 EXDEV。返回被当场回收的覆盖目标 inode。
pub(crate) fn rename(
    old: u32,
    name: &str,
    new: u32,
    target: &str,
    flags: u32,
    owner: (u32, u32),
) -> Result<Option<u32>, Errno> {
    if metadata::metadata(old)?.dev != metadata::metadata(new)?.dev {
        return Err(Errno::CrossDevice);
    }
    if vfs::is_tmpfs(old) && vfs::is_tmpfs(new) {
        let reclaimed = tmpfs::rename(old, name, new, target, flags, owner)?;
        if let Some(ino) = reclaimed {
            cache::evict_inode(ino);
        }
        return Ok(reclaimed);
    }
    if vfs::is_fat(old) && vfs::is_fat(new) {
        if flags & (RENAME_EXCHANGE | RENAME_WHITEOUT) != 0 {
            return Err(Errno::NotSupported);
        }
        cache::evict_clean();
        fat::rename(old, name, new, target, flags & RENAME_NOREPLACE != 0)?;
        return Ok(None);
    }
    if vfs::is_ext2(old) && vfs::is_ext2(new) {
        if flags & (RENAME_EXCHANGE | RENAME_WHITEOUT) != 0 {
            return Err(Errno::NotSupported);
        }
        cache::evict_clean();
        return ext2_mount::rename(old, name, new, target, flags & RENAME_NOREPLACE != 0);
    }
    if !vfs::is_ext4(old) || !vfs::is_ext4(new) {
        return Err(Errno::NotSupported);
    }
    if flags & RENAME_EXCHANGE != 0 {
        ext4::rename_exchange(old, name, new, target)?;
        return Ok(None);
    }
    let no_replace = flags & RENAME_NOREPLACE != 0;
    let reclaimed = if flags & RENAME_WHITEOUT != 0 {
        ext4::rename_whiteout(old, name, new, target, no_replace, owner)?
    } else {
        ext4::rename(old, name, new, target, no_replace)?
    };
    if let Some(ino) = reclaimed {
        cache::evict_inode(ino);
    }
    Ok(reclaimed)
}

/// 读取文件指定偏移，EOF 返回零。
pub fn read_raw(ino: u32, offset: usize, data: &mut [u8]) -> Result<usize, Errno> {
    match vfs::classify(ino) {
        vfs::BackendKind::Memfd => memfd::read_raw(ino, offset, data),
        vfs::BackendKind::TmpFs => tmpfs::read_raw(ino, offset, data),
        vfs::BackendKind::Ext2 => ext2_mount::read_raw(ino, offset, data),
        vfs::BackendKind::Fat => fat::read(ino, offset, data),
        vfs::BackendKind::Ext4 => ext4::read_raw(ino, offset, data),
        vfs::BackendKind::ProcFs => Err(Errno::Invalid),
    }
}

/// 遍历目录项，回调返回 false 时保留该项供下次读取。
pub(crate) fn read_dir(
    ino: u32,
    offset: usize,
    mut visit: impl FnMut(DirEntry<'_>) -> bool,
) -> Result<usize, Errno> {
    // /proc、/proc/<pid> 与 /proc/<pid>/task：条目来自 Task 的独立快照表（PROC_TABLE 专用
    // 锁，锁序 REGISTRY→PROC_TABLE 单向；FS 读路径在此处已持 REGISTRY，
    // 同向取内层锁无环）。采用栈内定长编码避免 Box::leak 永久堆泄漏。
    if ino == procfs::DIR || procfs::pid_ino_parts(ino).is_some() {
        enum ProcName {
            Static(&'static [u8]),
            Num([u8; 16], u8),
        }
        impl ProcName {
            fn from_u32(mut v: u32) -> Self {
                let mut buf = [0u8; 16];
                let mut rev = [0u8; 16];
                let mut len = 0usize;
                if v == 0 {
                    buf[0] = b'0';
                    return Self::Num(buf, 1);
                }
                while v > 0 {
                    rev[len] = b'0' + (v % 10) as u8;
                    v /= 10;
                    len += 1;
                }
                for i in 0..len {
                    buf[i] = rev[len - 1 - i];
                }
                Self::Num(buf, len as u8)
            }
            fn as_bytes(&self) -> &[u8] {
                match self {
                    Self::Static(s) => s,
                    Self::Num(buf, len) => &buf[..usize::from(*len)],
                }
            }
        }
        let mut out: alloc::vec::Vec<(u32, ProcName, DirEntryKind)> = alloc::vec::Vec::new();
        out.try_reserve_exact(8).map_err(|_| Errno::NoMem)?;
        if ino == procfs::DIR {
            out.push((
                procfs::DIR,
                ProcName::Static(b"self"),
                DirEntryKind::Directory,
            ));
            out.push((
                procfs::MEMINFO,
                ProcName::Static(b"meminfo"),
                DirEntryKind::File,
            ));
            out.push((
                procfs::MOUNTS,
                ProcName::Static(b"mounts"),
                DirEntryKind::File,
            ));
            out.push((
                procfs::CPUINFO,
                ProcName::Static(b"cpuinfo"),
                DirEntryKind::File,
            ));
            for (pid, ..) in crate::task::proc_table_snapshot() {
                let pid_ino = procfs::pid_dir_ino(pid);
                out.try_reserve_exact(1).map_err(|_| Errno::NoMem)?;
                out.push((pid_ino, ProcName::from_u32(pid), DirEntryKind::Directory));
            }
        } else {
            let Some((pid, file)) = procfs::pid_ino_parts(ino) else {
                return Ok(offset);
            };
            if file == 7 {
                let Some(tids) = crate::task::proc_table_tids(pid) else {
                    return Ok(offset);
                };
                for tid in tids {
                    let tid_ino = procfs::pid_dir_ino(tid);
                    out.try_reserve_exact(1).map_err(|_| Errno::NoMem)?;
                    out.push((tid_ino, ProcName::from_u32(tid), DirEntryKind::Directory));
                }
            } else if file == 0 {
                if crate::task::proc_table_lookup(pid).is_none() {
                    return Ok(offset);
                }
                out.push((ino + 1, ProcName::Static(b"stat"), DirEntryKind::File));
                out.push((ino + 2, ProcName::Static(b"cmdline"), DirEntryKind::File));
                out.push((ino + 3, ProcName::Static(b"status"), DirEntryKind::File));
                out.push((ino + 4, ProcName::Static(b"comm"), DirEntryKind::File));
                out.push((
                    ino + 5,
                    ProcName::Static(b"timerslack_ns"),
                    DirEntryKind::File,
                ));
                out.push((ino + 7, ProcName::Static(b"task"), DirEntryKind::Directory));
            } else {
                return Err(Errno::NotDir);
            }
        }
        let mut next = offset;
        for (entry_ino, name, kind) in out.into_iter().skip(offset) {
            next += 1;
            if !visit(DirEntry {
                inode: entry_ino,
                kind,
                name: name.as_bytes(),
                next,
            }) {
                break;
            }
        }
        return Ok(next);
    }
    match vfs::classify(ino) {
        vfs::BackendKind::Ext2 => ext2_mount::read_dir(ino, offset, visit),
        vfs::BackendKind::TmpFs => tmpfs::read_dir(ino, offset, visit),
        vfs::BackendKind::Fat => fat::read_dir(ino, offset, visit),
        vfs::BackendKind::Ext4 => ext4::read_dir(ino, offset, visit),
        vfs::BackendKind::Memfd | vfs::BackendKind::ProcFs => Err(Errno::NotDir),
    }
}

/// 按 inode 查询元数据快照。
pub(crate) fn metadata(ino: u32) -> Result<Metadata, Errno> {
    metadata::metadata(ino)
}

/// 写入文件指定偏移，返回实际字节数。
pub fn write_raw(ino: u32, offset: usize, data: &[u8]) -> Result<usize, Errno> {
    match vfs::classify(ino) {
        vfs::BackendKind::Memfd => {
            memfd::write_raw_with_old_size(ino, offset, data).map(|(n, _)| n)
        }
        vfs::BackendKind::TmpFs => {
            tmpfs::write_raw_with_old_size(ino, offset, data).map(|(n, _)| n)
        }
        vfs::BackendKind::Ext2 => ext2_mount::write_raw(ino, offset, data),
        vfs::BackendKind::Fat => fat::write(ino, offset, data),
        vfs::BackendKind::Ext4 => ext4::write_raw(ino, offset, data),
        vfs::BackendKind::ProcFs => Err(Errno::ReadOnly),
    }
}

/// 调整普通文件长度；有 MM hooks 时通知其撤销映射，否则拒绝存活共享页。
pub fn truncate(ino: u32, length: u64) -> Result<(), Errno> {
    let (mode, current, _, _) = stat(ino)?;
    if mode & 0xf000 == 0x4000 {
        return Err(Errno::IsDir);
    }
    if mode & 0xf000 != 0x8000 {
        return Err(Errno::Invalid);
    }
    if ext2_mount::is_handle(ino) || vfs::is_tmpfs(ino) {
        check_write_open(ino)?;
    }
    if current != length {
        if cache::has_live(ino) && !mapping::registered() {
            return Err(Errno::NotSupported);
        }
        mapping::prepare_resize(ino, current, length)?;
    }
    let result = match vfs::classify(ino) {
        vfs::BackendKind::Memfd => memfd::truncate(ino, length),
        vfs::BackendKind::TmpFs => tmpfs::truncate(ino, length),
        vfs::BackendKind::Fat => fat::truncate(ino, length),
        vfs::BackendKind::Ext2 => ext2_mount::truncate(ino, length),
        vfs::BackendKind::Ext4 => {
            if cache::dirty_ext4_size(ino).is_some() {
                cache::truncate_dirty_ext4(ino, length as usize);
                cache::flush(Some(ino))?;
            }
            ext4::truncate(ino, length)
        }
        vfs::BackendKind::ProcFs => Err(Errno::NotSupported),
    };
    if result.is_ok() && current != length {
        cache::resize_inode(ino, current as usize, length as usize);
        mapping::commit_resize(ino, current, length);
    }
    if result.is_ok() && inotify::has_watches() {
        inotify::notify_inode(ino, inotify::IN_MODIFY, false);
    }
    result
}

/// 同步指定 inode 的共享文件页范围。
#[cfg(not(feature = "rsext4-readonly"))]
pub fn sync_mapping(ino: u32, offset: usize, length: usize) -> Result<(), Errno> {
    match vfs::classify(ino) {
        vfs::BackendKind::Memfd | vfs::BackendKind::TmpFs => cache::sync_span(ino, offset, length),
        vfs::BackendKind::ProcFs => Err(Errno::NotSupported),
        vfs::BackendKind::Fat => {
            cache::sync_span(ino, offset, length)?;
            fat::sync(Some(ino))
        }
        vfs::BackendKind::Ext2 => {
            cache::sync_span(ino, offset, length)?;
            ext2_mount::sync(Some(ino))
        }
        vfs::BackendKind::Ext4 => {
            cache::sync_span(ino, offset, length)?;
            ext4::sync()
        }
    }
}

/// 只读构建没有可写回的后端。
#[cfg(feature = "rsext4-readonly")]
pub fn sync_mapping(ino: u32, offset: usize, length: usize) -> Result<(), Errno> {
    if vfs::is_memfd(ino) || vfs::is_tmpfs(ino) {
        return cache::sync_span(ino, offset, length);
    }
    Err(Errno::ReadOnly)
}

/// 持有 inode 的打开引用。
pub fn retain(ino: u32) -> Result<(), Errno> {
    match vfs::classify(ino) {
        vfs::BackendKind::Memfd => memfd::retain(ino),
        vfs::BackendKind::TmpFs => tmpfs::retain(ino),
        vfs::BackendKind::ProcFs => Ok(()),
        vfs::BackendKind::Ext2 => ext2_mount::retain(ino),
        vfs::BackendKind::Fat => fat::retain(ino),
        vfs::BackendKind::Ext4 => ext4::retain(ino),
    }
}

/// 页缓存内部释放 inode 引用（不回查页缓存，避免持 `PAGES` 锁时重入）。
pub(super) fn release_from_cache(ino: u32) {
    let reclaimed = match vfs::classify(ino) {
        vfs::BackendKind::Memfd => {
            memfd::release(ino);
            return;
        }
        vfs::BackendKind::TmpFs => tmpfs::release(ino),
        vfs::BackendKind::ProcFs => return,
        vfs::BackendKind::Ext2 => {
            ext2_mount::release(ino);
            false
        }
        vfs::BackendKind::Fat => {
            fat::release(ino);
            false
        }
        vfs::BackendKind::Ext4 => ext4::release(ino),
    };
    if reclaimed && inotify::has_watches() {
        inotify::notify_delete_self(ino);
    }
}

/// 释放 inode 的打开引用。
pub fn release(ino: u32) {
    let mut reclaimed = match vfs::classify(ino) {
        vfs::BackendKind::Memfd => {
            memfd::release(ino);
            return;
        }
        vfs::BackendKind::TmpFs => tmpfs::release(ino),
        vfs::BackendKind::ProcFs => return,
        vfs::BackendKind::Ext2 => {
            ext2_mount::release(ino);
            false
        }
        vfs::BackendKind::Fat => {
            fat::release(ino);
            false
        }
        vfs::BackendKind::Ext4 => ext4::release(ino),
    };
    if !reclaimed && vfs::is_ext4(ino) && cache::has_dirty_ext4() {
        reclaimed = cache::drop_unlinked_if_cache_only(ino);
    }
    if reclaimed && inotify::has_watches() {
        inotify::notify_delete_self(ino);
    }
}

/// 删除目录中的文件名，已打开的 inode 仍可访问。
pub fn unlink(parent: u32, ino: u32, name: &str) -> Result<(), Errno> {
    if xattr::get_inode_flags(ino) & (xattr::FS_IMMUTABLE_FL | xattr::FS_APPEND_FL) != 0
        || xattr::get_inode_flags(parent) & (xattr::FS_IMMUTABLE_FL | xattr::FS_APPEND_FL) != 0
    {
        return Err(Errno::Perm);
    }
    cache::evict_inode(ino);
    let mut reclaimed = match (vfs::classify(parent), vfs::classify(ino)) {
        (vfs::BackendKind::TmpFs, vfs::BackendKind::TmpFs) => tmpfs::unlink(parent, ino, name)?,
        (vfs::BackendKind::Ext2, _) | (_, vfs::BackendKind::Ext2) => {
            ext2_mount::unlink(parent, ino, name)?;
            false
        }
        (_, vfs::BackendKind::Fat) => {
            fat::unlink(ino)?;
            true
        }
        (vfs::BackendKind::Ext4, vfs::BackendKind::Ext4) => ext4::unlink(parent, ino, name)?,
        _ => return Err(Errno::Perm),
    };
    if !reclaimed && vfs::is_ext4(ino) && cache::has_dirty_ext4() {
        reclaimed = cache::drop_unlinked_if_cache_only(ino);
    }
    if inotify::has_watches() {
        inotify::notify_dir_child(parent, name, false, inotify::IN_DELETE);
        inotify::notify_inode(ino, inotify::IN_ATTRIB, false);
        if reclaimed {
            inotify::notify_delete_self(ino);
        }
    }
    Ok(())
}

/// 判断路径是否属于按需生成快照的 procfs 只读文本文件。
pub fn is_procfs_text(path: &str) -> bool {
    if matches!(
        path,
        "/proc/mounts"
            | "/proc/self/mounts"
            | "/proc/sys/kernel/pid_max"
            | "/proc/sys/kernel/tainted"
            | "/proc/sys/kernel/msgmni"
            | "/proc/sys/kernel/msgmax"
            | "/proc/sys/kernel/msgmnb"
            | "/proc/sys/kernel/sem"
            | "/proc/sys/kernel/shmmax"
            | "/proc/sys/kernel/shmall"
            | "/proc/sys/kernel/shmmni"
            | "/proc/sysvipc/msg"
            | "/proc/sysvipc/sem"
            | "/proc/sysvipc/shm"
            | "/proc/sys/fs/aio-max-nr"
            | "/proc/sys/fs/aio-nr"
            | "/boot/config-6.1.0-OuroOS"
            | "/proc/sys/fs/inotify/max_queued_events"
            | "/proc/sys/fs/inotify/max_user_instances"
            | "/proc/sys/fs/inotify/max_user_watches"
            | "/proc/key-users"
            | "/proc/version"
            | "/proc/cmdline"
    ) {
        return true;
    }
    let Some(rest) = path.strip_prefix("/proc/") else {
        return false;
    };
    matches!(
        parse_proc_pid_path(rest),
        Ok((_, "stat" | "cmdline" | "status" | "comm" | "timerslack_ns"))
    )
}

/// procfs 只读文本文件的内容快照（open 时捕获一次）。
pub fn procfs_text(path: &str) -> Result<alloc::string::String, Errno> {
    if path == "/proc/cpuinfo" {
        return procfs::cpuinfo();
    }
    if path == "/proc/mounts" || path == "/proc/self/mounts" {
        return procfs::mounts();
    }
    if path == "/proc/key-users" {
        return crate::task::keyring::proc_key_users();
    }
    if path == "/proc/sys/kernel/pid_max" {
        let mut s = alloc::string::String::new();
        let src = procfs::pid_max();
        s.try_reserve_exact(src.len()).map_err(|_| Errno::NoMem)?;
        s.push_str(src);
        return Ok(s);
    }
    if path == "/proc/sys/kernel/tainted" {
        let mut s = alloc::string::String::new();
        let src = procfs::tainted();
        s.try_reserve_exact(src.len()).map_err(|_| Errno::NoMem)?;
        s.push_str(src);
        return Ok(s);
    }
    if let Some(name) = path.strip_prefix("/proc/sys/kernel/") {
        return procfs::sys_kernel_ipc(name);
    }
    if path == "/proc/sysvipc/msg" {
        return crate::ipc::msg::proc_sysvipc();
    }
    if path == "/proc/sysvipc/sem" {
        return crate::ipc::sem::proc_sysvipc();
    }
    if path == "/proc/sysvipc/shm" {
        return crate::mm::shm::proc_sysvipc();
    }
    if path == "/proc/sys/fs/aio-max-nr" {
        return procfs::sys_fs_aio("aio-max-nr");
    }
    if path == "/proc/sys/fs/aio-nr" {
        return procfs::sys_fs_aio("aio-nr");
    }
    if path == "/boot/config-6.1.0-OuroOS" {
        let mut s = alloc::string::String::new();
        let src = procfs::kernel_config();
        s.try_reserve_exact(src.len()).map_err(|_| Errno::NoMem)?;
        s.push_str(src);
        return Ok(s);
    }
    if let Some(name) = path.strip_prefix("/proc/sys/fs/inotify/") {
        return procfs::sys_fs_inotify(name);
    }
    if path == "/proc/version" {
        let mut s = alloc::string::String::new();
        let src = procfs::version();
        s.try_reserve_exact(src.len()).map_err(|_| Errno::NoMem)?;
        s.push_str(src);
        return Ok(s);
    }
    if path == "/proc/cmdline" {
        let mut s = alloc::string::String::new();
        let src = procfs::cmdline();
        s.try_reserve_exact(src.len()).map_err(|_| Errno::NoMem)?;
        s.push_str(src);
        return Ok(s);
    }
    if let Some(rest) = path.strip_prefix("/proc/") {
        let (pid, file) = parse_proc_pid_path(rest)?;
        return match file {
            "stat" => procfs::pid_stat(pid),
            "cmdline" => procfs::pid_cmdline(pid),
            "status" => procfs::pid_status(pid),
            "comm" => procfs::pid_comm(pid),
            "timerslack_ns" => procfs::pid_timerslack(pid),
            _ => Err(Errno::NoEntry),
        };
    }
    Err(Errno::NoEntry)
}

/// 生成当前进程的 /proc/self/maps 只读文本快照。
pub fn procfs_maps(
    space: &crate::mm::address_space::UserAddressSpace,
) -> Result<alloc::string::String, Errno> {
    procfs::format_maps(space)
}

/// 路径是否落在任何辅助挂载点之下（rmdir/rename 的 EBUSY 检查用）。
pub fn contains_mount(path: &str) -> bool {
    vfs::contains_aux_mount(path)
}

/// chmod 公共校验与执行：校验属主/CAP_FOWNER 与不可变标志，按 POSIX 剥离无权
/// 置位的 S_ISGID，保留 07777 权限位并按 inode 更新。
pub fn chmod_apply(
    path: &str,
    ino: u32,
    mode: usize,
    credentials: &crate::task::Credentials,
) -> Result<usize, Errno> {
    match vfs::classify(ino) {
        vfs::BackendKind::Fat => return Err(Errno::NotSupported),
        vfs::BackendKind::ProcFs => return Err(Errno::Perm),
        vfs::BackendKind::Ext4
        | vfs::BackendKind::Ext2
        | vfs::BackendKind::TmpFs
        | vfs::BackendKind::Memfd => {}
    }
    let info = metadata::metadata(ino)?;
    if info.mode & 0xf000 == 0xa000 {
        return Err(Errno::NotSupported);
    }
    if !matches!(
        info.mode & 0xf000,
        0x8000 | 0x4000 | 0x1000 | 0x2000 | 0x6000 | 0xc000
    ) {
        return Err(Errno::Invalid);
    }
    check_write_access(ino)?;
    if xattr::get_inode_flags(ino) & (xattr::FS_IMMUTABLE_FL | xattr::FS_APPEND_FL) != 0 {
        return Err(Errno::Perm);
    }
    if credentials.fsuid != info.uid && !credentials.has_cap(CAP_FOWNER) {
        return Err(Errno::Perm);
    }
    let mut perm = (mode as u16) & 0o7777;
    if perm & 0o2000 != 0
        && !credentials.has_cap(CAP_FSETID)
        && info.gid != credentials.fsgid
        && !credentials.groups.contains(&info.gid)
    {
        perm &= !0o2000;
    }
    chmod_by_ino(ino, path, perm)?;
    Ok(0)
}

/// chmod(2) 底层：按 inode 身份更新权限位（fd 与路径解析殊途同归到
/// inode）；FAT 卷不支持。
pub fn chmod_by_ino(ino: u32, path: &str, mode: u16) -> Result<(), Errno> {
    match vfs::classify(ino) {
        vfs::BackendKind::Memfd => return memfd::chmod(ino, mode),
        vfs::BackendKind::TmpFs => tmpfs::chmod(ino, mode)?,
        vfs::BackendKind::Ext2 => ext2_mount::chmod(ino, mode)?,
        vfs::BackendKind::Ext4 => ext4::chmod_by_ino(ino, mode)?,
        vfs::BackendKind::ProcFs => return Err(Errno::Perm),
        vfs::BackendKind::Fat => return Err(Errno::NotSupported),
    }
    if inotify::has_watches() {
        let is_dir = stat(ino).is_ok_and(|(m, ..)| m & 0xf000 == 0x4000);
        inotify::notify_path_event(ino, path, is_dir, inotify::IN_ATTRIB);
    }
    Ok(())
}

/// 删除空目录（rmdir 语义），支持 Ext4、Ext2、tmpfs 与 FAT 卷。
pub fn rmdir(parent: u32, ino: u32, name: &str) -> Result<(), Errno> {
    if vfs::is_tmpfs(parent) && vfs::is_tmpfs(ino) {
        tmpfs::rmdir(parent, ino, name)?;
        context::detach_directory(ino);
        if inotify::has_watches() {
            inotify::notify_dir_child(parent, name, true, inotify::IN_DELETE);
            inotify::notify_delete_self(ino);
        }
        return Ok(());
    }
    if vfs::is_fat(parent) && vfs::is_fat(ino) {
        fat::rmdir(ino)?;
        context::detach_directory(ino);
        if inotify::has_watches() {
            inotify::notify_dir_child(parent, name, true, inotify::IN_DELETE);
            inotify::notify_delete_self(ino);
        }
        return Ok(());
    }
    if vfs::is_ext2(parent) && vfs::is_ext2(ino) {
        ext2_mount::rmdir(parent, ino, name)?;
        context::detach_directory(ino);
        if inotify::has_watches() {
            inotify::notify_dir_child(parent, name, true, inotify::IN_DELETE);
            inotify::notify_delete_self(ino);
        }
        return Ok(());
    }
    if !vfs::is_ext4(parent) || !vfs::is_ext4(ino) {
        return Err(Errno::NotSupported);
    }
    ext4::rmdir(parent, ino, name)?;
    xattr::purge_inode(ino);
    context::detach_directory(ino);
    if inotify::has_watches() {
        inotify::notify_dir_child(parent, name, true, inotify::IN_DELETE);
        inotify::notify_delete_self(ino);
    }
    Ok(())
}

/// 读取文件并叠加统一页缓存（普通文件经页缓存命中免磁盘读与重复 stat，与共享映射同帧一致）。
/// 常规文件零中间缓冲直通读：命中 Ext4/Ext2/Fat 页缓存或无共享页冲突的 tmpfs 文件且用户页常驻可写时，
/// 单次拷贝直达用户空间；其余情况返回 `Ok(None)` 回退标准路径。
pub fn try_read_to_user(
    ino: u32,
    offset: usize,
    len: usize,
    space: &crate::mm::address_space::UserAddressSpace,
    vaddr: usize,
) -> Result<Option<usize>, Errno> {
    offset.checked_add(len).ok_or(Errno::Invalid)?;
    match vfs::classify(ino) {
        vfs::BackendKind::Ext4 | vfs::BackendKind::Ext2 | vfs::BackendKind::Fat => {
            cache::try_read_cached_fast_to_user(ino, offset, len, space, vaddr)
        }
        vfs::BackendKind::TmpFs => {
            if cache::has_inode_pages(ino) {
                return Ok(None);
            }
            tmpfs::try_read_to_user(ino, offset, len, space, vaddr)
        }
        _ => Ok(None),
    }
}

pub fn read(ino: u32, offset: usize, data: &mut [u8]) -> Result<usize, Errno> {
    offset.checked_add(data.len()).ok_or(Errno::Invalid)?;
    if matches!(
        vfs::classify(ino),
        vfs::BackendKind::Ext4 | vfs::BackendKind::Ext2 | vfs::BackendKind::Fat
    ) {
        if let Some(n) = cache::read_cached_fast(ino, offset, data)? {
            return Ok(n);
        }
        if let Ok((mode, size, ..)) = stat(ino) {
            if mode & 0xf000 == 0x8000 {
                return cache::read_cached_with_len(ino, size as usize, offset, data);
            }
        }
    }
    let n = read_raw(ino, offset, data)?;
    cache::coherent_read_checked(ino, offset, &mut data[..n])?;
    Ok(n)
}
/// 写磁盘后同步共享页，页缓存一致性失败向上传播。
/// 写普通文件数据；Ext4 常规文件走统一页缓存延迟写回，其余后端直写并维护共享页一致。
pub fn write(ino: u32, offset: usize, data: &[u8]) -> Result<usize, Errno> {
    if matches!(vfs::classify(ino), vfs::BackendKind::Ext4) {
        let (n, old) = cache::write_ext4_cached(ino, offset, data)?;
        let end = offset.checked_add(n).ok_or(Errno::Invalid)?;
        if end > old {
            mapping::commit_resize(ino, old as u64, end as u64);
        }
        return Ok(n);
    }
    let (n, old) = match vfs::classify(ino) {
        vfs::BackendKind::Memfd => {
            memfd::check_write_seal(ino, offset, data.len())?;
            memfd::write_raw_with_old_size(ino, offset, data)?
        }
        vfs::BackendKind::TmpFs => tmpfs::write_raw_with_old_size(ino, offset, data)?,
        vfs::BackendKind::Ext2 => {
            let old = ext2_mount::metadata(ino)?.size as usize;
            let n = ext2_mount::write_raw(ino, offset, data)?;
            (n, old)
        }
        vfs::BackendKind::Fat => {
            let old = fat::stat(ino)?.1 as usize;
            let n = fat::write(ino, offset, data)?;
            (n, old)
        }
        vfs::BackendKind::Ext4 => unreachable!(),
        vfs::BackendKind::ProcFs => return Err(Errno::ReadOnly),
    };
    let end = offset.checked_add(n).ok_or(Errno::Invalid)?;
    if end > old {
        cache::resize_inode(ino, old, end);
        mapping::commit_resize(ino, old as u64, end as u64);
    }
    cache::coherent_write(ino, offset, &data[..n])?;
    Ok(n)
}

/// 用户路径使用可失败的引用计数分配。
pub fn try_arc<T>(value: T) -> Result<Arc<T>, Errno> {
    Arc::try_new(value).map_err(|_| Errno::NoMem)
}
