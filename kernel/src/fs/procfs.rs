//! 只读虚拟文件：每次 open 捕获一次快照；dup/fork 共享快照和读偏移。
//! 覆盖 /proc/{cpuinfo,meminfo,mounts}、进程信息与基本 /dev 设备节点。
#![forbid(unsafe_code)]

use crate::syscall::Errno;
use alloc::string::String;
use core::fmt::Write;
use core::sync::atomic::{AtomicUsize, Ordering};

pub(super) const MEMINFO: u32 = u32::MAX - 1;
pub(super) const DIR: u32 = u32::MAX;
/// /dev/null 的虚拟 inode：读返回 EOF，写全部接收并丢弃（null(4)）
pub(super) const DEVNULL: u32 = u32::MAX - 2;
/// /dev/zero 的虚拟 inode。
pub(super) const DEVZERO: u32 = u32::MAX - 8;
/// /dev/urandom 与 /dev/random 的虚拟 inode。
pub(super) const DEVURANDOM: u32 = u32::MAX - 9;
pub(super) const DEVRANDOM: u32 = u32::MAX - 10;
pub(super) const CPUINFO: u32 = u32::MAX - 28;

pub(super) fn null_metadata() -> super::Metadata {
    super::Metadata {
        ino: u64::from(DEVNULL),
        rdev: (1 << 8) | 3,
        mode: 0o020666,
        links: 1,
        block_size: 4096,
        ..Default::default()
    }
}

pub(super) fn zero_metadata() -> super::Metadata {
    super::Metadata {
        ino: u64::from(DEVZERO),
        rdev: (1 << 8) | 5,
        mode: 0o020666,
        links: 1,
        block_size: 4096,
        ..Default::default()
    }
}

pub(super) fn random_metadata(urandom: bool) -> super::Metadata {
    super::Metadata {
        ino: u64::from(if urandom { DEVURANDOM } else { DEVRANDOM }),
        rdev: (1 << 8) | if urandom { 9 } else { 8 },
        mode: 0o020666,
        links: 1,
        block_size: 4096,
        ..Default::default()
    }
}
/// /dev 目录
pub(super) const DEVDIR: u32 = u32::MAX - 3;
/// /dev/misc/rtc（RTC 查询设备，hwclock 使用）
pub(super) const RTC: u32 = u32::MAX - 5;
/// /dev 下的块设备节点（mknodat 注册，如 /dev/vda2）
pub(super) const DEVBLK: u32 = u32::MAX - 7;
/// /dev/misc 目录
pub(super) const MISC_DIR: u32 = u32::MAX - 6;
/// /proc/mounts（df 等读取，格式见 mounts(5)）
pub(super) const MOUNTS: u32 = u32::MAX - 4;
/// /proc/sys 目录
pub(super) const SYS_DIR: u32 = u32::MAX - 11;
/// /proc/sys/kernel 目录
pub(super) const SYS_KERNEL_DIR: u32 = u32::MAX - 12;
/// /proc/sys/kernel/pid_max
pub(super) const PID_MAX: u32 = u32::MAX - 13;
/// /proc/version
pub(super) const VERSION: u32 = u32::MAX - 14;
/// /proc/self 目录
pub(super) const SELF_DIR: u32 = u32::MAX - 15;
/// /proc/self/maps
pub(super) const SELF_MAPS: u32 = u32::MAX - 16;
/// /proc/self/fd 目录
pub(crate) const SELF_FD_DIR: u32 = u32::MAX - 17;
/// /proc/sys/kernel/tainted 文件
pub(super) const TAINTED: u32 = u32::MAX - 18;
/// /proc/sys/fs 目录
pub(super) const SYS_FS_DIR: u32 = u32::MAX - 19;
/// /proc/sys/fs/pipe-max-size 文件
pub(super) const PIPE_MAX_SIZE_NODE: u32 = u32::MAX - 20;
/// /proc/sys/kernel/{msgmni,msgmax,msgmnb,sem} 与 /proc/sysvipc/{msg,sem} 只读节点。
pub(super) const SYS_MSGMNI: u32 = u32::MAX - 21;
pub(super) const SYS_MSGMAX: u32 = u32::MAX - 22;
pub(super) const SYS_MSGMNB: u32 = u32::MAX - 23;
pub(super) const SYS_SEM: u32 = u32::MAX - 24;
pub(super) const SYSVIPC_DIR: u32 = u32::MAX - 25;
pub(super) const SYSVIPC_MSG: u32 = u32::MAX - 26;
pub(super) const SYSVIPC_SEM: u32 = u32::MAX - 27;
/// /proc/sys/fs/mqueue 目录与参数节点（queues_max / msg_max / msgsize_max）。
pub(super) const SYS_FS_MQUEUE_DIR: u32 = u32::MAX - 29;
pub(super) const SYS_FS_MQUEUE_QUEUES_MAX: u32 = u32::MAX - 30;
pub(super) const SYS_FS_MQUEUE_MSG_MAX: u32 = u32::MAX - 31;
pub(super) const SYS_FS_MQUEUE_MSGSIZE_MAX: u32 = u32::MAX - 32;
/// /proc/sys/fs/inotify 目录及其三个限额只读节点。
pub(super) const SYS_INOTIFY_DIR: u32 = u32::MAX - 33;
pub(super) const INOTIFY_MAX_QUEUED: u32 = u32::MAX - 34;
pub(super) const INOTIFY_MAX_INSTANCES: u32 = u32::MAX - 35;
pub(super) const INOTIFY_MAX_WATCHES: u32 = u32::MAX - 36;
/// /proc/sys/fs/aio-max-nr 与 /proc/sys/fs/aio-nr 只读节点。
pub(super) const AIO_MAX_NR: u32 = u32::MAX - 37;
pub(super) const AIO_NR: u32 = u32::MAX - 38;
/// /boot 与 /boot/config-<KERNEL_RELEASE> 内核配置只读节点（供 LTP tst_kconfig 等工具读取）。
pub(super) const BOOT_DIR: u32 = u32::MAX - 39;
pub(super) const BOOT_CONFIG: u32 = u32::MAX - 40;
/// /proc/sys/kernel/keys 目录及密钥环配额参数节点。
pub(super) const SYS_KERNEL_KEYS_DIR: u32 = u32::MAX - 41;
pub(super) const KEYS_MAXKEYS: u32 = u32::MAX - 42;
pub(super) const KEYS_MAXBYTES: u32 = u32::MAX - 43;
pub(super) const KEYS_ROOT_MAXKEYS: u32 = u32::MAX - 44;
pub(super) const KEYS_ROOT_MAXBYTES: u32 = u32::MAX - 45;
pub(super) const KEYS_GC_DELAY: u32 = u32::MAX - 46;
/// /proc/keys 与 /proc/key-users 只读诊断节点。
pub(super) const PROC_KEYS: u32 = u32::MAX - 47;
pub(super) const PROC_KEY_USERS: u32 = u32::MAX - 48;
/// /proc/sysvipc/shm 与 /proc/sys/kernel/{shmmax,shmall,shmmni} 只读节点。
pub(super) const SYSVIPC_SHM: u32 = u32::MAX - 49;
pub(super) const SYS_SHMMAX: u32 = u32::MAX - 50;
pub(super) const SYS_SHMALL: u32 = u32::MAX - 51;
pub(super) const SYS_SHMMNI: u32 = u32::MAX - 52;
/// /proc/cmdline 与 /proc/sys/{vm/overcommit_memory,fs/lease-break-time} 节点。
pub(super) const PROC_CMDLINE: u32 = u32::MAX - 53;
pub(super) const SYS_VM_DIR: u32 = u32::MAX - 54;
pub(super) const SYS_VM_OVERCOMMIT_MEMORY: u32 = u32::MAX - 55;
pub(super) const SYS_FS_LEASE_BREAK_TIME: u32 = u32::MAX - 56;
pub(super) const SYS_KERNEL_THREADS_MAX: u32 = u32::MAX - 57;

/// 判断 inode 是否属于虚拟节点区间（固定虚拟节点或 /proc/<pid> 派生节点）。
pub(crate) fn is_virtual_ino(ino: u32) -> bool {
    ino >= SYS_KERNEL_THREADS_MAX || pid_ino_parts(ino).is_some()
}

/// 判断 procfs 虚拟节点是否支持写入（供 `access(W_OK)` 放行可写 sysctl 节点）。
pub(super) fn is_writable_sysctl_ino(ino: u32) -> bool {
    matches!(
        ino,
        PIPE_MAX_SIZE_NODE
            | SYS_FS_LEASE_BREAK_TIME
            | SYS_VM_OVERCOMMIT_MEMORY
            | SYS_KERNEL_THREADS_MAX
            | SYS_SHMMAX
            | SYS_SHMALL
            | SYS_SHMMNI
            | KEYS_MAXKEYS
            | KEYS_MAXBYTES
            | KEYS_ROOT_MAXKEYS
            | KEYS_ROOT_MAXBYTES
            | KEYS_GC_DELAY
            | SYS_FS_MQUEUE_QUEUES_MAX
            | SYS_FS_MQUEUE_MSG_MAX
            | SYS_FS_MQUEUE_MSGSIZE_MAX
            | INOTIFY_MAX_QUEUED
            | INOTIFY_MAX_INSTANCES
            | INOTIFY_MAX_WATCHES
    )
}

/// 通用可读写 `/proc/sys/*` 整型参数项。
#[derive(Clone, Copy)]
pub(crate) enum GeneralSysctl {
    PipeMaxSize,
    OvercommitMemory,
    LeaseBreakTime,
    ThreadsMax,
}

static PIPE_MAX_SIZE_VAL: AtomicUsize = AtomicUsize::new(1024 * 1024);
static OVERCOMMIT_MEMORY_VAL: AtomicUsize = AtomicUsize::new(0);
static LEASE_BREAK_TIME_VAL: AtomicUsize = AtomicUsize::new(45);
static THREADS_MAX_VAL: AtomicUsize = AtomicUsize::new(4096);

impl GeneralSysctl {
    pub(crate) fn from_path(path: &str) -> Option<Self> {
        match path {
            "/proc/sys/fs/pipe-max-size" => Some(Self::PipeMaxSize),
            "/proc/sys/vm/overcommit_memory" => Some(Self::OvercommitMemory),
            "/proc/sys/fs/lease-break-time" => Some(Self::LeaseBreakTime),
            "/proc/sys/kernel/threads-max" => Some(Self::ThreadsMax),
            _ => None,
        }
    }

    pub(crate) fn read(self) -> usize {
        match self {
            Self::PipeMaxSize => PIPE_MAX_SIZE_VAL.load(Ordering::Relaxed),
            Self::OvercommitMemory => OVERCOMMIT_MEMORY_VAL.load(Ordering::Relaxed),
            Self::LeaseBreakTime => LEASE_BREAK_TIME_VAL.load(Ordering::Relaxed),
            Self::ThreadsMax => THREADS_MAX_VAL.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn write(self, val: usize) -> Result<(), Errno> {
        match self {
            Self::PipeMaxSize => {
                if !(4096..=16 * 1024 * 1024).contains(&val) {
                    return Err(Errno::Invalid);
                }
                let rounded = val.next_power_of_two().min(16 * 1024 * 1024);
                PIPE_MAX_SIZE_VAL.store(rounded, Ordering::Relaxed);
                Ok(())
            }
            Self::OvercommitMemory => {
                if val > 2 {
                    return Err(Errno::Invalid);
                }
                OVERCOMMIT_MEMORY_VAL.store(val, Ordering::Relaxed);
                Ok(())
            }
            Self::LeaseBreakTime => {
                if val > 65535 {
                    return Err(Errno::Invalid);
                }
                LEASE_BREAK_TIME_VAL.store(val, Ordering::Relaxed);
                Ok(())
            }
            Self::ThreadsMax => {
                if !(1..=65535).contains(&val) {
                    return Err(Errno::Invalid);
                }
                THREADS_MAX_VAL.store(val, Ordering::Relaxed);
                Ok(())
            }
        }
    }
}

/// 当前生效的 `/proc/sys/fs/pipe-max-size` 上限。
pub(super) fn pipe_max_size_limit() -> usize {
    PIPE_MAX_SIZE_VAL.load(Ordering::Relaxed)
}

/// `/proc/cmdline` 内核启动命令行内容。
pub(super) fn cmdline() -> &'static str {
    "console=ttyS0 root=/dev/vda rw\n"
}

/// 返回虚拟节点对应的文件系统魔数（`/dev/*` 与 `/boot/*` 为 TMPFS_MAGIC，`/proc/*` 为 PROC_SUPER_MAGIC）。
pub(super) fn virtual_fs_magic(ino: u32) -> Option<u64> {
    if !is_virtual_ino(ino) {
        return None;
    }
    match ino {
        DEVDIR | MISC_DIR | DEVNULL | DEVZERO | DEVURANDOM | DEVRANDOM | RTC | DEVBLK
        | BOOT_DIR | BOOT_CONFIG => Some(0x0102_1994),
        _ => Some(0x9fa0),
    }
}

/// `/boot/config-6.1.0-OuroOS`：如实声明本内核已启用的能力项。
pub(super) fn kernel_config() -> &'static str {
    "CONFIG_64BIT=y\n\
     CONFIG_MMU=y\n\
     CONFIG_AIO=y\n\
     CONFIG_KEYS=y\n\
     CONFIG_ENCRYPTED_KEYS=y\n\
     CONFIG_USER_DECRYPTED_DATA=y\n\
     CONFIG_ASYMMETRIC_KEY_TYPE=y\n\
     CONFIG_X509_CERTIFICATE_PARSER=y\n\
     CONFIG_EPOLL=y\n\
     CONFIG_EVENTFD=y\n\
     CONFIG_TIMERFD=y\n\
     CONFIG_SIGNALFD=y\n\
     CONFIG_POSIX_TIMERS=y\n\
     CONFIG_POSIX_MQUEUE=y\n\
     CONFIG_SYSVIPC=y\n\
     CONFIG_FUTEX=y\n\
     CONFIG_SHMEM=y\n\
     CONFIG_TMPFS=y\n\
     CONFIG_MEMFD_CREATE=y\n\
     CONFIG_INOTIFY_USER=y\n\
     CONFIG_FILE_LOCKING=y\n\
     CONFIG_ADVISE_SYSCALLS=y\n\
     CONFIG_CROSS_MEMORY_ATTACH=y\n\
     CONFIG_KCMP=y\n\
     CONFIG_EXT4_FS=y\n\
     CONFIG_EXT4_FS_XATTR=y\n\
     CONFIG_EXT2_FS=y\n\
     CONFIG_VFAT_FS=y\n\
     CONFIG_PROC_FS=y\n\
     CONFIG_TTY=y\n\
     CONFIG_UNIX98_PTYS=y\n\
     CONFIG_RTC_CLASS=y\n\
     CONFIG_UNIX=y\n\
     CONFIG_INET=y\n\
     CONFIG_IPV6=y\n"
}

/// `/proc/sys/fs/aio-{max-nr,nr}` 只读快照。
pub(super) fn sys_fs_aio(name: &str) -> Result<String, Errno> {
    let val = match name {
        "aio-max-nr" => super::aio::aio_max_nr(),
        "aio-nr" => super::aio::aio_nr(),
        _ => return Err(Errno::NoEntry),
    };
    let mut out = String::new();
    out.try_reserve(24).map_err(|_| Errno::NoMem)?;
    let _ = writeln!(out, "{}", val);
    Ok(out)
}

/// /proc/sys/fs/inotify/{max_queued_events,max_user_instances,max_user_watches} 快照。
pub(super) fn sys_fs_inotify(name: &str) -> Result<String, Errno> {
    let val = match name {
        "max_queued_events" => super::inotify::max_queued_events(),
        "max_user_instances" => super::inotify::max_user_instances(),
        "max_user_watches" => super::inotify::max_user_watches(),
        _ => return Err(Errno::NoEntry),
    };
    let mut out = String::new();
    out.try_reserve(24).map_err(|_| Errno::NoMem)?;
    let _ = writeln!(out, "{}", val);
    Ok(out)
}

/// /proc/sys/kernel/{msgmni,msgmax,msgmnb,sem,shmmax,shmall,shmmni} 只读快照（与 ipc/shm 模块限额常量同源）。
pub(super) fn sys_kernel_ipc(name: &str) -> Result<String, Errno> {
    let mut out = String::new();
    out.try_reserve(64).map_err(|_| Errno::NoMem)?;
    match name {
        "msgmni" => {
            let _ = writeln!(out, "{}", crate::ipc::msg::MSGMNI);
        }
        "msgmax" => {
            let _ = writeln!(out, "{}", crate::ipc::msg::MSGMAX);
        }
        "msgmnb" => {
            let _ = writeln!(out, "{}", crate::ipc::msg::MSGMNB);
        }
        "sem" => {
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}",
                crate::ipc::sem::SEMMSL,
                crate::ipc::sem::SEMMNS,
                crate::ipc::sem::SEMOPM,
                crate::ipc::sem::SEMMNI
            );
        }
        "shmmax" => {
            let _ = writeln!(out, "{}", crate::mm::shm::shmmax());
        }
        "shmall" => {
            let _ = writeln!(out, "{}", crate::mm::shm::shmall());
        }
        "shmmni" => {
            let _ = writeln!(out, "{}", crate::mm::shm::shmmni());
        }
        _ => return Err(Errno::NoEntry),
    }
    Ok(out)
}

/// /proc/sys/kernel/pid_max 内容（与 `task::PID_MAX` 保持一致）。
pub(super) fn pid_max() -> &'static str {
    const _: () = assert!(crate::task::PID_MAX == 32768);
    "32768\n"
}

/// /proc/sys/kernel/tainted 内容（0 表示无内核污染）。
pub(super) fn tainted() -> &'static str {
    "0\n"
}

/// /proc/version 内容。
pub(super) fn version() -> &'static str {
    "Linux version 6.1.0-OuroOS (ouroos@build) (rustc) #1 SMP\n"
}

/// 生成当前进程的 /proc/self/maps 快照（proc(5) 标准行格式，地址按 Linux %08lx 排版）。
pub(crate) fn format_maps(
    space: &crate::mm::address_space::UserAddressSpace,
) -> Result<String, Errno> {
    use polyhal::pagetable::MappingFlags as F;
    let areas = space.areas();
    let mut out = String::new();
    out.try_reserve(areas.len().saturating_mul(64))
        .map_err(|_| Errno::NoMem)?;
    for area in areas {
        let r = if area.flags.contains(F::R) && !area.write_only {
            'r'
        } else {
            '-'
        };
        let w = if area.flags.contains(F::W) { 'w' } else { '-' };
        let x = if area.flags.contains(F::X) { 'x' } else { '-' };
        let s = if matches!(
            area.kind,
            crate::mm::address_space::AreaKind::SharedAnonymous
        ) || area.is_shared_file()
        {
            's'
        } else {
            'p'
        };
        let _ = writeln!(
            out,
            "{:08x}-{:08x} {}{}{}{} 00000000 00:00 0",
            area.start, area.end, r, w, x, s
        );
    }
    Ok(out)
}

/// /proc/<pid> 目录的 inode：pid 目录与其下文件按 16 偏移分段，
/// 避开 FAT 的最高位与 u32::MAX 附近的固定节点。
pub fn pid_dir_ino(pid: u32) -> u32 {
    0x4000_0000u32.wrapping_add(pid.wrapping_mul(16))
}

/// pid 派生 inode 的反解：Some((pid, file))，file 0=目录 1=stat 2=cmdline
/// 3=status 4=comm 5=timerslack_ns 6=fdinfo 7=task
pub fn pid_ino_parts(ino: u32) -> Option<(u32, u8)> {
    if !(super::vfs::PROCFS_PID_START..super::vfs::PROCFS_PID_END).contains(&ino) {
        return None;
    }
    let rel = ino - 0x4000_0000;
    let pid = rel / 16;
    let file = rel % 16;
    if pid == 0 || file > 7 {
        return None;
    }
    Some((pid, file as u8))
}

pub(super) fn meminfo() -> Result<String, Errno> {
    let (total, free) = crate::mm::frame::stats();
    let buffers = super::block_cache::cached_kib();
    let cached = super::cache::cached_kib();
    let available = free * 4 + buffers + cached;
    let mut out = String::new();
    // 9 个短字段及最多五个 20 位十进制数；写入不会另行扩容。
    out.try_reserve(384).map_err(|_| Errno::NoMem)?;
    write!(
        out,
        "MemTotal: {} kB\nMemFree: {} kB\nMemAvailable: {} kB\nBuffers: {} kB\nCached: {} kB\nSReclaimable: 0 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n",
        total * 4, free * 4, available, buffers, cached
    )
    .map_err(|_| Errno::Io)?;
    Ok(out)
}

/// 生成当前内核可用的逻辑处理器记录。
pub(super) fn cpuinfo() -> Result<String, Errno> {
    let mut out = String::new();
    out.try_reserve(64).map_err(|_| Errno::NoMem)?;
    writeln!(
        out,
        "processor\t: 0\narchitecture\t: {}",
        crate::config::ARCH_NAME
    )
    .map_err(|_| Errno::Io)?;
    Ok(out)
}

/// 生成根卷和辅助卷的挂载记录快照（统一由 VFS 挂载表提供）。
pub(super) fn mounts() -> Result<String, Errno> {
    let mut out = String::new();
    out.try_reserve(128).map_err(|_| Errno::NoMem)?;
    let entries = super::vfs::mount_snapshots()?;
    if entries.is_empty() {
        let root_disk = super::ext4::root_disk_name();
        let mode = if super::ext4::is_readonly() {
            "ro"
        } else {
            "rw"
        };
        let _ = writeln!(out, "/dev/{} / ext4 {} 0 0", root_disk, mode);
        return Ok(out);
    }
    for (source, target, fs_name, readonly) in entries {
        let mode = if readonly { "ro" } else { "rw" };
        out.try_reserve(source.len() + target.len() + 24)
            .map_err(|_| Errno::NoMem)?;
        writeln!(out, "{} {} {} {} 0 0", source, target, fs_name, mode).map_err(|_| Errno::Io)?;
    }
    Ok(out)
}

/// 生成 `/proc/<pid>/stat` 快照（`proc(5)` 编号 1..=53 字段）；详见 `docs/ostd-contracts.md` §4.3。
pub(super) fn pid_stat(pid: u32) -> Result<String, Errno> {
    let Some((name, state, ppid, _)) = crate::task::proc_table_lookup(pid) else {
        return Err(Errno::NoEntry);
    };
    let Some((pgid, sid, _)) = crate::task::proc_table_identity(pid) else {
        return Err(Errno::NoEntry);
    };
    let comm_buf = crate::task::proc_table_comm(pid);
    let comm = comm_buf
        .as_ref()
        .and_then(|raw| {
            let len = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            core::str::from_utf8(&raw[..len]).ok()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or(name);
    let stats = crate::task::proc_table_stats(pid).unwrap_or_default();
    let mut out = String::new();
    out.try_reserve(320).map_err(|_| Errno::NoMem)?;
    // 字段 1..=24 按 proc(5) 顺序输出：
    // 1 pid, 2 (comm), 3 state, 4 ppid, 5 pgrp, 6 session, 7..9 tty_nr/tpgid/flags,
    // 10..13 minflt/cminflt/majflt/cmajflt, 14..17 utime/stime/cutime/cstime (100 Hz),
    // 18..19 priority/nice, 20 num_threads, 21..22 itrealvalue/starttime,
    // 23 vsize (bytes), 24 rss (pages)；字段 25..=53 补零（共 53 字段）。
    let _ = write!(
        out,
        "{} ({}) {} {} {} {} 0 0 0 {} {} {} {} {} {} {} {} 0 0 {} 0 0 {} {}",
        pid,
        comm,
        state as char,
        ppid,
        pgid,
        sid,
        stats.minflt,
        stats.cminflt,
        stats.majflt,
        stats.cmajflt,
        stats.utime,
        stats.stime,
        stats.cutime,
        stats.cstime,
        stats.num_threads.max(1),
        stats.vsize,
        stats.rss,
    );
    for _ in 25..=53 {
        out.push_str(" 0");
    }
    out.push('\n');
    Ok(out)
}

/// /proc/<pid>/status 快照（proc(5) 标准字段：身份、内存、线程数、信号位图、能力位与 CPU/内存掩码）。
pub(super) fn pid_status(pid: u32) -> Result<String, Errno> {
    let Some((name, state, ppid, _)) = crate::task::proc_table_lookup(pid) else {
        return Err(Errno::NoEntry);
    };
    let Some((_, _, ids)) = crate::task::proc_table_identity(pid) else {
        return Err(Errno::NoEntry);
    };
    let comm_buf = crate::task::proc_table_comm(pid);
    let comm = comm_buf
        .as_ref()
        .and_then(|raw| {
            let len = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            core::str::from_utf8(&raw[..len]).ok()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or(name);
    let nnp = u8::from(crate::task::proc_table_no_new_privs(pid));
    let stats = crate::task::proc_table_stats(pid).unwrap_or_default();
    let [cap_inh, cap_prm, cap_eff] = crate::task::proc_table_caps(pid);
    let vm_size_kib = stats.vsize / 1024;
    let vm_lck_kib = stats.vmlck / 1024;
    let vm_rss_kib = (stats.rss as u64).saturating_mul(4);
    let threads = stats.num_threads.max(1);
    let mut out = String::new();
    out.try_reserve(640).map_err(|_| Errno::NoMem)?;
    let state_text = match state {
        b'R' => "R (running)",
        b'Z' => "Z (zombie)",
        b'T' => "T (stopped)",
        _ => "S (sleeping)",
    };
    let _ = write!(
        out,
        "Name:\t{}\nState:\t{}\nTgid:\t{}\nNgid:\t0\nPid:\t{}\nPPid:\t{}\nTracerPid:\t0\n\
         Uid:\t{}\t{}\t{}\t{}\nGid:\t{}\t{}\t{}\t{}\nFDSize:\t64\nGroups:\t\n\
         VmPeak:\t{:>8} kB\nVmSize:\t{:>8} kB\nVmLck:\t{:>8} kB\nVmPin:\t       0 kB\n\
         VmHWM:\t{:>8} kB\nVmRSS:\t{:>8} kB\nVmData:\t       0 kB\nVmStk:\t       0 kB\n\
         VmExe:\t       0 kB\nVmLib:\t       0 kB\nVmPTE:\t       0 kB\nVmSwap:\t       0 kB\n\
         Threads:\t{}\nSigQ:\t0/4096\nSigPnd:\t0000000000000000\nShdPnd:\t0000000000000000\n\
         SigBlk:\t0000000000000000\nSigIgn:\t0000000000000000\nSigCgt:\t0000000000000000\n\
         CapInh:\t{:016x}\nCapPrm:\t{:016x}\nCapEff:\t{:016x}\nCapBnd:\t{:016x}\nCapAmb:\t0000000000000000\n\
         NoNewPrivs:\t{}\nSeccomp:\t0\nCpus_allowed:\t1\nCpus_allowed_list:\t0\n\
         Mems_allowed:\t1\nMems_allowed_list:\t0\n",
        comm,
        state_text,
        pid,
        pid,
        ppid,
        ids[0],
        ids[1],
        ids[2],
        ids[3],
        ids[4],
        ids[5],
        ids[6],
        ids[7],
        vm_size_kib,
        vm_size_kib,
        vm_lck_kib,
        vm_rss_kib,
        vm_rss_kib,
        threads,
        cap_inh,
        cap_prm,
        cap_eff,
        crate::task::CAP_FULL_SET,
        nnp
    );
    Ok(out)
}

/// /proc/<pid>/cmdline 快照：execve 提交后的真实 argv（NUL 分隔、末尾
/// NUL）；未 exec 过的内核/内嵌任务以登记名近似（契约偏差表）。
pub(super) fn pid_cmdline(pid: u32) -> Result<String, Errno> {
    let Some((name, .., cmdline)) = crate::task::proc_table_lookup(pid) else {
        return Err(Errno::NoEntry);
    };
    let mut out = String::new();
    match cmdline {
        Some(argv) => {
            out.try_reserve(argv.len()).map_err(|_| Errno::NoMem)?;
            out.push_str(&String::from_utf8_lossy(&argv));
        }
        None => {
            out.try_reserve(name.len() + 1).map_err(|_| Errno::NoMem)?;
            out.push_str(name);
            out.push('\0');
        }
    }
    Ok(out)
}

/// /proc/<pid>/comm 快照（含末尾换行，见 proc(5)）。
pub(super) fn pid_comm(pid: u32) -> Result<String, Errno> {
    let Some((name, ..)) = crate::task::proc_table_lookup(pid) else {
        return Err(Errno::NoEntry);
    };
    let comm_buf = crate::task::proc_table_comm(pid);
    let comm = comm_buf
        .as_ref()
        .and_then(|raw| {
            let len = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            core::str::from_utf8(&raw[..len]).ok()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or(name);
    let mut out = String::new();
    out.try_reserve(comm.len() + 1).map_err(|_| Errno::NoMem)?;
    out.push_str(comm);
    out.push('\n');
    Ok(out)
}

/// /proc/<pid>/timerslack_ns 快照（十进制纳秒加换行）。
pub(super) fn pid_timerslack(pid: u32) -> Result<String, Errno> {
    let Some(slack) = crate::task::proc_table_timer_slack(pid) else {
        return Err(Errno::NoEntry);
    };
    let mut out = String::new();
    out.try_reserve(24).map_err(|_| Errno::NoMem)?;
    let _ = writeln!(out, "{}", slack);
    Ok(out)
}

pub(super) fn metadata() -> Result<super::Metadata, Errno> {
    let size = meminfo()?.len() as u64;
    Ok(super::Metadata {
        ino: MEMINFO as u64,
        mode: 0o100444,
        links: 1,
        size,
        block_size: 4096,
        ..Default::default()
    })
}
