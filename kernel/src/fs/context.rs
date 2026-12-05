//! 进程工作目录、FD 表和打开文件对象；提供内核缓冲区读写与管道操作。
#![deny(unsafe_code)]
use crate::{
    fs,
    mm::{address_space::UserAddressSpace, user_access},
    syscall::Errno,
};
use alloc::{
    collections::VecDeque,
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::sync::atomic::{AtomicBool, Ordering};
use spin::Mutex;

/// pipe 缓冲容量（对齐 Linux 默认 64KiB）；写满/读空时阻塞等待。
const PIPE_CAPACITY: usize = 65536;
const FD_DEFAULT_SOFT: usize = 1024;
const FD_DEFAULT_HARD: usize = 4096;
const FD_HARD_MAX: usize = 65536;
const OPEN_CREATION_FLAGS: usize = 0x40 | 0x80 | 0x100 | 0x200 | 0x80000;

static DIRECTORIES: Mutex<Vec<Weak<DirectoryPath>>> = Mutex::new(Vec::new());
/// 是否有进程调用过 chroot(2)；常态为 false，所有路径热路径单次原子加载即跳过根目录前缀检查。
static HAS_CHROOT: AtomicBool = AtomicBool::new(false);

struct DirectoryPath {
    path: Mutex<String>,
    ino: Option<u32>,
    detached: AtomicBool,
}

impl DirectoryPath {
    fn path(&self) -> Result<String, Errno> {
        if self.detached.load(Ordering::Acquire) {
            return Err(Errno::NoEntry);
        }
        string(&self.path.lock())
    }
}

impl Drop for DirectoryPath {
    fn drop(&mut self) {
        if let Some(ino) = self.ino {
            fs::release(ino);
        }
    }
}

fn directory_path(path: String, ino: Option<u32>) -> Result<Arc<DirectoryPath>, Errno> {
    if let Some(ino) = ino {
        fs::retain(ino)?;
    }
    let path = fs::try_arc(DirectoryPath {
        path: Mutex::new(path),
        ino,
        detached: AtomicBool::new(false),
    })?;
    let mut paths = DIRECTORIES.lock();
    paths.retain(|p| p.strong_count() != 0);
    paths.try_reserve(1).map_err(|_| Errno::NoMem)?;
    paths.push(Arc::downgrade(&path));
    Ok(path)
}

fn contains(parent: &str, path: &str) -> bool {
    parent == "/"
        || path == parent
        || path
            .strip_prefix(parent)
            .is_some_and(|s| s.starts_with('/'))
}

/// 判断目录或其子路径是否正被活跃进程 cwd 或目录描述符引用。
pub(crate) fn directory_busy(path: &str) -> bool {
    DIRECTORIES
        .lock()
        .iter()
        .filter_map(Weak::upgrade)
        .any(|p| p.path().is_ok_and(|candidate| contains(path, &candidate)))
}

/// 目录改名后同步更新仍被引用的工作目录与目录 FD 路径前缀。
fn rename_directories(old_path: &str, new_path: &str) {
    for dir in DIRECTORIES.lock().iter().filter_map(Weak::upgrade) {
        let mut cur = dir.path.lock();
        if cur.as_str() == old_path {
            if let Ok(updated) = string(new_path) {
                *cur = updated;
            }
        } else if let Some(suffix) = cur.strip_prefix(old_path) {
            if suffix.starts_with('/') {
                let mut updated = String::new();
                if updated.try_reserve(new_path.len() + suffix.len()).is_ok() {
                    updated.push_str(new_path);
                    updated.push_str(suffix);
                    *cur = updated;
                }
            }
        }
    }
}

fn exchange_directories(old_path: &str, new_path: &str) {
    for dir in DIRECTORIES.lock().iter().filter_map(Weak::upgrade) {
        let mut cur = dir.path.lock();
        if cur.as_str() == old_path {
            if let Ok(updated) = string(new_path) {
                *cur = updated;
            }
        } else if cur.as_str() == new_path {
            if let Ok(updated) = string(old_path) {
                *cur = updated;
            }
        } else if let Some(suffix) = cur.strip_prefix(old_path) {
            if suffix.starts_with('/') {
                let mut updated = String::new();
                if updated.try_reserve(new_path.len() + suffix.len()).is_ok() {
                    updated.push_str(new_path);
                    updated.push_str(suffix);
                    *cur = updated;
                }
            }
        } else if let Some(suffix) = cur.strip_prefix(new_path) {
            if suffix.starts_with('/') {
                let mut updated = String::new();
                if updated.try_reserve(old_path.len() + suffix.len()).is_ok() {
                    updated.push_str(old_path);
                    updated.push_str(suffix);
                    *cur = updated;
                }
            }
        }
    }
}

/// 标记已从名字空间移除的目录；现有引用继续持有 inode。
pub(super) fn detach_directory(ino: u32) {
    for path in DIRECTORIES.lock().iter().filter_map(Weak::upgrade) {
        if path.ino == Some(ino) {
            path.detached.store(true, Ordering::Release);
        }
    }
}

/// 下一个新建管道的唯一实例号；单调递增，0 保留表示槽位空闲。
static NEXT_PIPE_ID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

/// 分配全局唯一 poll/epoll 唤醒键（供管道、eventfd、timerfd、POSIX 消息队列复用）。
pub(crate) fn alloc_wake_id() -> u64 {
    NEXT_PIPE_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
}
/// 下一个打开文件描述（OFD）的唯一标识号，供 flock 与 OFD 记录锁区分归属。
static NEXT_OFD_ID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

fn next_ofd_id() -> u64 {
    NEXT_OFD_ID.fetch_add(1, Ordering::Relaxed)
}

struct Pipe {
    data: VecDeque<u8>,
    capacity: usize,
    readers: usize,
    writers: usize,
    event_gen: u64,
    fifo_ino: Option<u32>,
    opening_readers: Vec<u32>,
    opening_writers: Vec<u32>,
    read_waiters: bool,
    write_waiters: bool,
    poll_watched: bool,
}

struct FifoEntry {
    ino: u32,
    id: u64,
    pipe: Arc<Mutex<Pipe>>,
}

/// 命名管道（FIFO）运行期注册表，按 Ext4 inode 编号关联共享管道缓冲。
/// 锁序约定：始终先锁 FIFOS 再锁单条 Pipe，严禁反向加锁。
static FIFOS: Mutex<Vec<FifoEntry>> = Mutex::new(Vec::new());

/// 控制台终端（fd 0/1/2）共享状态：复用 `fs::pty::TtyState`。
static CONSOLE_TTY: Mutex<super::pty::TtyState> = Mutex::new(super::pty::TtyState::new());

/// 默认管道容量上限由 `procfs::pipe_max_size_limit()` 动态维护（默认 1 MiB）。
enum Kind {
    Input,
    Output,
    Pipe {
        id: u64,
        pipe: Arc<Mutex<Pipe>>,
        reading: bool,
        writing: bool,
        ino: Option<u32>,
    },
    Inode {
        ino: u32,
        path: String,
        directory: Option<Arc<DirectoryPath>>,
    },
    ProcText {
        ino: u32,
        text: String,
    },
    /// /proc/self/fd 目录快照，记录打开时刻存活的 FD 编号列表。
    ProcFdDir(Vec<usize>),
    /// /dev/null：读 EOF、写全收（见 fs::procfs::DEVNULL）
    DevNull,
    /// /dev/zero：读返回零填充，写入丢弃。
    DevZero,
    /// /dev/urandom 与 /dev/random：读返回内核熵流字节，写入丢弃。
    DevRandom {
        urandom: bool,
    },
    /// /dev/misc/rtc：仅支持 ioctl 的 RTC 查询设备
    Rtc,
    /// /dev 下的块设备节点：按节点登记的 (盘, 分区) 通用块访问
    DevBlk {
        disk: usize,
        start: usize,
        len: u64,
        rdev: u64,
    },
    /// 本地回环套接字句柄
    Socket(crate::net::SocketId),
    /// eventfd2(2) 事件计数器句柄
    EventFd {
        id: u64,
        efd: Arc<Mutex<super::event::EventFd>>,
    },
    /// timerfd_create(2) 定时器句柄
    TimerFd {
        id: u64,
        tfd: Arc<Mutex<super::event::TimerFd>>,
    },
    /// epoll_create1(2) 事件多路复用实例
    Epoll(Arc<Mutex<super::event::EpollInstance>>),
    /// inotify_init1(2) 文件系统事件监控实例
    Inotify {
        id: u64,
        inotify: Arc<Mutex<super::inotify::InotifyInstance>>,
    },
    /// 可读写 `/proc/sys/fs/inotify/*` sysctl 节点
    ProcSysctl {
        kind: super::inotify::SysctlKind,
        text: String,
    },
    /// signalfd4(2) 信号事件描述符（存储监听信号集掩码）
    SignalFd {
        mask: u64,
        event_gen: u64,
    },
    /// pidfd_open(2) 进程文件描述符
    PidFd(Arc<crate::task::PidFdState>),
    /// POSIX 消息队列描述符（mq_open）
    MQueue(Arc<Mutex<crate::ipc::mqueue::PosixMQueue>>),
    /// /proc/sys/fs/mqueue/* 可读写运行期参数文件
    ProcMqSysctl(crate::ipc::mqueue::MqSysctl),
    /// /proc/sys/kernel/keys/* 可读写运行期参数文件
    ProcKeySysctl(crate::task::keyring::KeySysctl),
    /// /proc/sys/kernel/{shmmax,shmall,shmmni} 可读写参数文件。
    ProcShmSysctl(crate::mm::shm::ShmSysctl),
    /// 通用 /proc/sys/{fs,vm}/* 可读写整型参数文件。
    ProcGeneralSysctl(super::procfs::GeneralSysctl),
    /// 伪终端主端（`/dev/ptmx`）。
    PtyMaster {
        pair: Arc<Mutex<super::pty::PtyPair>>,
    },
    /// 伪终端从端（`/dev/pts/<N>` 或经 `/dev/tty` 打开的控制伪终端）。
    PtySlave {
        pair: Arc<Mutex<super::pty::PtyPair>>,
    },
    /// `/dev/pts` 目录快照。
    PtsDir(Vec<u32>),
}
/// 共享偏移、打开标志和文件资源的持有者。
pub(crate) struct OpenFile {
    ofd_id: u64,
    kind: Kind,
    offset: usize,
    flags: usize,
}
impl Drop for OpenFile {
    fn drop(&mut self) {
        fs::locks::release_ofd(self.ofd_id);
        super::fasync::remove_ofd(self.ofd_id);
        match &self.kind {
            Kind::Inode {
                ino,
                path,
                directory,
            } => {
                if self.flags & 0x200000 == 0 && fs::inotify::has_watches() {
                    let mask = if self.flags & 3 != 0 {
                        fs::inotify::IN_CLOSE_WRITE
                    } else {
                        fs::inotify::IN_CLOSE_NOWRITE
                    };
                    fs::inotify::notify_path_event(*ino, path, directory.is_some(), mask);
                }
                if directory.is_none() {
                    fs::release(*ino);
                }
            }
            Kind::Pipe {
                id,
                pipe,
                reading,
                writing,
                ino,
            } => {
                let (maybe_cleanup, peer_hup) = {
                    let mut p = pipe.lock();
                    if *reading {
                        p.readers = p.readers.saturating_sub(1);
                    }
                    if *writing {
                        p.writers = p.writers.saturating_sub(1);
                    }
                    p.event_gen = p.event_gen.wrapping_add(1);
                    let hup = (*writing && p.writers == 0) || (*reading && p.readers == 0);
                    let cleanup = if p.readers == 0 && p.writers == 0 {
                        p.fifo_ino
                    } else {
                        None
                    };
                    (cleanup, hup)
                };
                if let Some(fifo_ino) = maybe_cleanup {
                    let mut fifos = FIFOS.lock();
                    fifos.retain(|e| {
                        if e.ino != fifo_ino {
                            return true;
                        }
                        let p = e.pipe.lock();
                        p.readers > 0
                            || p.writers > 0
                            || !p.opening_readers.is_empty()
                            || !p.opening_writers.is_empty()
                    });
                }
                if let Some(fifo_ino) = *ino {
                    fs::release(fifo_ino);
                    crate::task::sched::request_pipe_wake();
                }
                // 对端计数变化可能使等待者可读（EOF）或写失败（EPIPE），
                // 按管道实例定向唤醒；仅当某端全部关闭时才触发异步 POLL_HUP 通知。
                crate::task::sched::request_pipe_id_wake(*id);
                if peer_hup {
                    super::fasync::enqueue(*id, super::fasync::POLL_HUP, super::fasync::BAND_HUP);
                }
            }
            Kind::Socket(id) => {
                crate::net::close(*id);
            }
            Kind::PtyMaster { pair } => {
                let wake_slave = pair.lock().wake_slave;
                if let Some((pgid, sig)) = super::pty::release_end(pair, true) {
                    crate::task::send_pgrp_signal(pgid, sig);
                }
                if pair.lock().master_refs == 0 {
                    super::fasync::enqueue(
                        wake_slave,
                        super::fasync::POLL_HUP,
                        super::fasync::BAND_HUP,
                    );
                }
            }
            Kind::PtySlave { pair } => {
                let wake_master = pair.lock().wake_master;
                let _ = super::pty::release_end(pair, false);
                if pair.lock().slave_refs == 0 {
                    super::fasync::enqueue(
                        wake_master,
                        super::fasync::POLL_HUP,
                        super::fasync::BAND_HUP,
                    );
                }
            }
            _ => {}
        }
    }
}
/// FD 表与调用期间共同持有的打开文件引用。
pub(crate) type Handle = Arc<Mutex<OpenFile>>;
#[derive(Clone)]
struct Descriptor {
    handle: Handle,
    cloexec: bool,
}

/// 进程文件系统属性（cwd、root 与 umask），经 `Arc<Mutex<_>>` 支持 `CLONE_FS` 跨进程共享。
struct FsAttrs {
    cwd: Arc<DirectoryPath>,
    root: Arc<DirectoryPath>,
    umask: u16,
}

/// 纯内存叶子对象（管道、`/dev/null`、`/dev/zero`）单锁直通 `read`/`write` 快路径的结果。
pub(crate) enum FastInlockRw {
    /// 已在 `REGISTRY` 锁内完成（含正常字节数与 `EPIPE`/`EBADF`/`EAGAIN` 等即时错误）。
    Done(Result<usize, Errno>),
    /// 阻塞空管道需挂起等待指定唤醒键。
    Wait(crate::task::WaitReason),
}

/// 进程文件系统上下文：支持经 `CLONE_FILES` 共享描述符表、经 `CLONE_FS` 共享工作目录与 umask。
pub struct Context {
    fs_attrs: Arc<Mutex<FsAttrs>>,
    fds: Arc<Mutex<Vec<Option<Descriptor>>>>,
    nofile_limit: [usize; 2],
    /// 本进程 RLIMIT_FSIZE 软限额（u64::MAX 表示无限）。
    fsize_limit: u64,
    /// 本进程 RLIMIT_LOCKS 软限额（u64::MAX 表示无限）。
    locks_limit: u64,
    /// 本进程最近一次 execve 的绝对路径（/proc/self/exe 的目标，proc(5)）。
    /// 内核内嵌启动的程序没有盘上路径，保持为空串。
    exe_path: String,
    /// 本进程拥有的 Linux AIO 上下文表（不跨 fork 继承，exec 时清理）。
    aio: super::aio::AioTable,
}
fn string(s: &str) -> Result<String, Errno> {
    let mut result = String::new();
    result.try_reserve(s.len()).map_err(|_| Errno::NoMem)?;
    result.push_str(s);
    Ok(result)
}
impl Context {
    /// 初始根目录和标准输入输出。
    pub fn new() -> Result<Self, Errno> {
        let mut fds = Vec::new();
        fds.try_reserve(3).map_err(|_| Errno::NoMem)?;
        for kind in [Kind::Input, Kind::Output, Kind::Output] {
            fds.push(Some(Descriptor {
                handle: crate::fs::try_arc(Mutex::new(OpenFile {
                    ofd_id: next_ofd_id(),
                    flags: if matches!(kind, Kind::Input) { 0 } else { 1 },
                    kind,
                    offset: 0,
                }))?,
                cloexec: false,
            }));
        }
        Ok(Self {
            fs_attrs: crate::fs::try_arc(Mutex::new(FsAttrs {
                cwd: directory_path(string("/")?, None)?,
                root: directory_path(string("/")?, None)?,
                umask: 0o022,
            }))?,
            fds: crate::fs::try_arc(Mutex::new(fds))?,
            nofile_limit: [FD_DEFAULT_SOFT, FD_DEFAULT_HARD],
            fsize_limit: u64::MAX,
            locks_limit: u64::MAX,
            exe_path: String::new(),
            aio: super::aio::AioTable::new(),
        })
    }
    /// 按 `share_files`（`CLONE_FILES`）与 `share_fs`（`CLONE_FS`）派生子进程文件系统上下文；
    /// AIO 上下文表不跨 fork/clone 继承。
    pub fn clone_with(&self, share_files: bool, share_fs: bool) -> Result<Self, Errno> {
        let fds = if share_files {
            Arc::clone(&self.fds)
        } else {
            let guard = self.fds.lock();
            let mut copy = Vec::new();
            copy.try_reserve(guard.len()).map_err(|_| Errno::NoMem)?;
            copy.extend(guard.iter().cloned());
            drop(guard);
            crate::fs::try_arc(Mutex::new(copy))?
        };
        let fs_attrs = if share_fs {
            Arc::clone(&self.fs_attrs)
        } else {
            let guard = self.fs_attrs.lock();
            let copy = FsAttrs {
                cwd: guard.cwd.clone(),
                root: guard.root.clone(),
                umask: guard.umask,
            };
            drop(guard);
            crate::fs::try_arc(Mutex::new(copy))?
        };
        Ok(Self {
            fs_attrs,
            fds,
            nofile_limit: self.nofile_limit,
            fsize_limit: self.fsize_limit,
            locks_limit: self.locks_limit,
            exe_path: self.exe_path.clone(),
            aio: super::aio::AioTable::new(),
        })
    }
    /// fork 复制描述符表与文件系统属性，保留共享打开文件描述；AIO 上下文表不跨 fork 继承。
    #[allow(dead_code)]
    pub fn fork(&self) -> Result<Self, Errno> {
        self.clone_with(false, false)
    }
    /// 若描述符表与其他进程共享（`CLONE_FILES`），复制为独立私有副本（`CLOSE_RANGE_UNSHARE` / `unshare` 用）。
    pub(crate) fn unshare_files(&mut self) -> Result<(), Errno> {
        if Arc::strong_count(&self.fds) <= 1 {
            return Ok(());
        }
        let guard = self.fds.lock();
        let mut copy = Vec::new();
        copy.try_reserve(guard.len()).map_err(|_| Errno::NoMem)?;
        copy.extend(guard.iter().cloned());
        drop(guard);
        self.fds = crate::fs::try_arc(Mutex::new(copy))?;
        Ok(())
    }
    /// 若文件系统属性（cwd/root/umask）与其他进程共享（`CLONE_FS`），复制为独立私有副本（`unshare(CLONE_FS)` 用）。
    pub(crate) fn unshare_fs(&mut self) -> Result<(), Errno> {
        if Arc::strong_count(&self.fs_attrs) <= 1 {
            return Ok(());
        }
        let (cwd, root, umask) = {
            let guard = self.fs_attrs.lock();
            (guard.cwd.clone(), guard.root.clone(), guard.umask)
        };
        self.fs_attrs = crate::fs::try_arc(Mutex::new(FsAttrs { cwd, root, umask }))?;
        Ok(())
    }
    /// 仅针对纯内存叶子对象（管道、`/dev/null`、`/dev/zero`）的单锁直通 `read`/`write` 快路径：
    /// 仅当目标用户页已全部常驻且无活动 `O_ASYNC` 订阅时生效，严禁触发缺页或磁盘 I/O，
    /// 从而在单次 `REGISTRY` 锁内完成，省去 `ProcessLease` 往返、凭证克隆与中间缓冲清零。
    /// 返回 `None` 表示交由标准锁外 `ProcessLease` 路径处理。
    pub(crate) fn try_fast_inlock_rw(
        &self,
        reading: bool,
        fd: usize,
        ptr: usize,
        len: usize,
        space: &crate::mm::address_space::UserAddressSpace,
        pipe_write_done: usize,
    ) -> Option<FastInlockRw> {
        if (!reading && pipe_write_done != 0) || super::fasync::has_active() {
            return None;
        }
        let handle = match self.get(fd) {
            Ok(h) => h,
            Err(e) => return Some(FastInlockRw::Done(Err(e))),
        };
        let file = handle.lock();
        if let Err(e) = file.check_access(reading) {
            return Some(FastInlockRw::Done(Err(e)));
        }
        let want = len.min(0x7fff_f000);
        match &file.kind {
            Kind::DevNull => {
                if reading {
                    if want == 0 {
                        return Some(FastInlockRw::Done(Ok(0)));
                    }
                    crate::mm::user_access::UserWriter::try_prepare_resident(space, ptr, 1)?;
                    Some(FastInlockRw::Done(Ok(0)))
                } else {
                    if want == 0 {
                        return Some(FastInlockRw::Done(Ok(0)));
                    }
                    if !crate::mm::user_access::try_check_readable_resident(space, ptr, want) {
                        return None;
                    }
                    Some(FastInlockRw::Done(Ok(want)))
                }
            }
            Kind::DevZero => {
                if reading {
                    if want == 0 {
                        return Some(FastInlockRw::Done(Ok(0)));
                    }
                    let mut writer =
                        crate::mm::user_access::UserWriter::try_prepare_resident(space, ptr, want)?;
                    if writer.write_zeros(want).is_err() {
                        return None;
                    }
                    Some(FastInlockRw::Done(Ok(want)))
                } else {
                    if want == 0 {
                        return Some(FastInlockRw::Done(Ok(0)));
                    }
                    if !crate::mm::user_access::try_check_readable_resident(space, ptr, want) {
                        return None;
                    }
                    Some(FastInlockRw::Done(Ok(want)))
                }
            }
            Kind::Pipe { id, pipe, .. } => {
                let pipe_id = *id;
                let flags = file.flags;
                let mut p = pipe.lock();
                if reading {
                    if want == 0 {
                        return Some(FastInlockRw::Done(Ok(0)));
                    }
                    if p.data.is_empty() {
                        return if p.writers == 0 {
                            Some(FastInlockRw::Done(Ok(0)))
                        } else {
                            p.read_waiters = true;
                            if flags & 0x800 != 0 {
                                Some(FastInlockRw::Done(Err(Errno::Again)))
                            } else {
                                Some(FastInlockRw::Wait(crate::task::WaitReason::PipeId(pipe_id)))
                            }
                        };
                    }
                    let prev_avail = p.capacity.saturating_sub(p.data.len());
                    let count = want.min(p.data.len());
                    let mut writer = crate::mm::user_access::UserWriter::try_prepare_resident(
                        space, ptr, count,
                    )?;
                    let (first, second) = p.data.as_slices();
                    let take_first = count.min(first.len());
                    if take_first > 0 && writer.write_slice(&first[..take_first]).is_err() {
                        return None;
                    }
                    if count > take_first
                        && writer.write_slice(&second[..count - take_first]).is_err()
                    {
                        return None;
                    }
                    p.data.drain(..count);
                    p.event_gen = p.event_gen.wrapping_add(1);
                    if p.write_waiters || p.poll_watched || prev_avail < 4096 {
                        p.write_waiters = false;
                        crate::task::sched::request_pipe_id_wake(pipe_id);
                    }
                    Some(FastInlockRw::Done(Ok(count)))
                } else {
                    if want == 0 {
                        return if p.readers == 0 {
                            Some(FastInlockRw::Done(Err(Errno::Pipe)))
                        } else {
                            Some(FastInlockRw::Done(Ok(0)))
                        };
                    }
                    if p.readers == 0 {
                        return Some(FastInlockRw::Done(Err(Errno::Pipe)));
                    }
                    let avail = p.capacity.saturating_sub(p.data.len());
                    // 仅整块一次写完走快路径；部分写或阻塞满管回退标准路径以维护 pipe_write_done。
                    if want > avail {
                        return None;
                    }
                    let was_empty = p.data.is_empty();
                    if want == 1 {
                        let mut b = [0u8; 1];
                        crate::mm::user_access::try_copy_from_resident(space, ptr, &mut b)?;
                        if p.data.try_reserve(1).is_err() {
                            return Some(FastInlockRw::Done(Err(Errno::NoMem)));
                        }
                        p.data.push_back(b[0]);
                    } else if want <= 64 {
                        let mut tmp = [0u8; 64];
                        crate::mm::user_access::try_copy_from_resident(
                            space,
                            ptr,
                            &mut tmp[..want],
                        )?;
                        if p.data.try_reserve(want).is_err() {
                            return Some(FastInlockRw::Done(Err(Errno::NoMem)));
                        }
                        p.data.extend(&tmp[..want]);
                    } else {
                        if p.data.try_reserve(want).is_err() {
                            return Some(FastInlockRw::Done(Err(Errno::NoMem)));
                        }
                        let old_len = p.data.len();
                        p.data.resize(old_len + want, 0);
                        let (s1, s2) = p.data.as_mut_slices();
                        let ok = if old_len < s1.len() {
                            let take1 = want.min(s1.len() - old_len);
                            crate::mm::user_access::try_copy_from_resident(
                                space,
                                ptr,
                                &mut s1[old_len..old_len + take1],
                            )
                            .and_then(|()| {
                                if take1 < want {
                                    crate::mm::user_access::try_copy_from_resident(
                                        space,
                                        ptr + take1,
                                        &mut s2[..want - take1],
                                    )
                                } else {
                                    Some(())
                                }
                            })
                        } else {
                            let off2 = old_len - s1.len();
                            crate::mm::user_access::try_copy_from_resident(
                                space,
                                ptr,
                                &mut s2[off2..off2 + want],
                            )
                        };
                        if ok.is_none() {
                            p.data.truncate(old_len);
                            return None;
                        }
                    }
                    p.event_gen = p.event_gen.wrapping_add(1);
                    if was_empty || p.read_waiters || p.poll_watched {
                        p.read_waiters = false;
                        crate::task::sched::request_pipe_id_wake(pipe_id);
                    }
                    Some(FastInlockRw::Done(Ok(want)))
                }
            }
            _ => None,
        }
    }
    /// 返回描述符表对象的稳定内核标识（供 `kcmp(KCMP_FILES)` 使用）。
    pub(crate) fn files_id(&self) -> usize {
        Arc::as_ptr(&self.fds) as usize
    }
    /// 返回文件系统属性对象（cwd/umask）的稳定内核标识（供 `kcmp(KCMP_FS)` 使用）。
    pub(crate) fn fs_id(&self) -> usize {
        Arc::as_ptr(&self.fs_attrs) as usize
    }
    /// 只读借用当前进程的异步 I/O 上下文表。
    pub(crate) fn aio(&self) -> &super::aio::AioTable {
        &self.aio
    }
    /// 可变借用当前进程的异步 I/O 上下文表。
    pub(crate) fn aio_mut(&mut self) -> &mut super::aio::AioTable {
        &mut self.aio
    }
    /// 校验 `fd` 是否指向有效 eventfd（供 AIO `IOCB_FLAG_RESFD` 使用）。
    pub(crate) fn check_eventfd(&self, fd: usize) -> Result<(), Errno> {
        let handle = self.get(fd).map_err(|_| Errno::Invalid)?;
        let f = handle.lock();
        if matches!(f.kind, Kind::EventFd { .. }) {
            Ok(())
        } else {
            Err(Errno::Invalid)
        }
    }
    /// 向 eventfd 累加 1（供 AIO `IOCB_FLAG_RESFD` 完成通知）。
    pub(crate) fn signal_eventfd(&self, fd: usize) {
        if let Ok(handle) = self.get(fd) {
            let f = handle.lock();
            if let Kind::EventFd { efd, .. } = &f.kind {
                let _ = efd.lock().write(&1u64.to_ne_bytes(), true);
            }
        }
    }
    /// 查询本进程 RLIMIT_NOFILE 的软硬限额。
    pub(crate) fn nofile_limit(&self) -> [usize; 2] {
        self.nofile_limit
    }
    /// 修改本进程 RLIMIT_NOFILE；降低不关闭已打开描述符，非特权进程不得抬高硬限额。
    pub(crate) fn set_nofile_limit(
        &mut self,
        limit: [usize; 2],
        privileged: bool,
    ) -> Result<(), Errno> {
        if limit[0] > limit[1] {
            return Err(Errno::Invalid);
        }
        if !privileged && limit[1] > self.nofile_limit[1] {
            return Err(Errno::Perm);
        }
        if limit[1] > FD_HARD_MAX {
            return Err(Errno::Perm);
        }
        self.nofile_limit = limit;
        Ok(())
    }
    fn fd_limit(&self) -> usize {
        self.nofile_limit[0].min(FD_HARD_MAX)
    }
    /// 查询本进程 RLIMIT_FSIZE 软限额。
    pub(crate) fn fsize_limit(&self) -> u64 {
        self.fsize_limit
    }
    /// 同步更新本进程 RLIMIT_FSIZE 软限额。
    pub(crate) fn set_fsize_limit(&mut self, soft: u64) {
        self.fsize_limit = soft;
    }
    /// 查询本进程 RLIMIT_LOCKS 软限额。
    pub(crate) fn locks_limit(&self) -> u64 {
        self.locks_limit
    }
    /// 同步更新本进程 RLIMIT_LOCKS 软限额。
    pub(crate) fn set_locks_limit(&mut self, soft: u64) {
        self.locks_limit = soft;
    }
    /// 记录最近一次 execve 的绝对路径（供 /proc/self/exe 解析）。
    /// 接收调用方已分配好的 String：本方法处于 exec 提交段，无失败路径。
    pub(crate) fn set_exe_path_owned(&mut self, value: String) {
        self.exe_path = value;
    }
    /// 查询 `/proc/self/exe` 对应的绝对路径。
    pub(crate) fn exe_path(&self) -> Result<&str, Errno> {
        if self.exe_path.is_empty() {
            Err(Errno::NoEntry)
        } else {
            Ok(&self.exe_path)
        }
    }
    /// 查询打开 FD 对应的路径（供 `/proc/self/fd/<N>` 解析）。
    pub(crate) fn fd_path(&self, fd: usize) -> Result<String, Errno> {
        let handle = self.get(fd).map_err(|_| Errno::NoEntry)?;
        let f = handle.lock();
        match &f.kind {
            Kind::Inode { path, .. } => string(path),
            Kind::PtyMaster { .. } => string("/dev/ptmx"),
            Kind::PtySlave { pair } => {
                let id = pair.lock().id;
                Ok(alloc::format!("/dev/pts/{id}"))
            }
            Kind::PtsDir(_) => string("/dev/pts"),
            _ => Err(Errno::NoEntry),
        }
    }
    /// 设置创建权限掩码，仅保存权限位并返回旧值。
    pub(crate) fn set_umask(&mut self, mask: usize) -> usize {
        let mut attrs = self.fs_attrs.lock();
        let previous = attrs.umask;
        attrs.umask = mask as u16 & 0o777;
        previous as usize
    }

    /// 查询当前进程权限掩码。
    pub(crate) fn umask(&self) -> u16 {
        self.fs_attrs.lock().umask
    }

    /// 对新建文件和目录的请求权限应用当前进程掩码（保留特殊权限位 0o7000）。
    pub(crate) fn creation_mode(&self, mode: usize) -> u16 {
        mode as u16 & 0o7777 & !self.fs_attrs.lock().umask
    }

    /// 查询目录 FD 对应的规范路径（AT_FDCWD 返回当前工作目录）；无效 FD 返回 EBADF，非目录返回 ENOTDIR。
    pub(crate) fn directory_fd_path(&self, dirfd: usize) -> Result<String, Errno> {
        if dirfd as isize == -100 {
            self.cwd()
        } else {
            self.get(dirfd)?.lock().directory_path()
        }
    }

    /// 查询 FD 的 FD_CLOEXEC 标志（内部辅助）。
    pub(crate) fn is_cloexec(&self, fd: usize) -> bool {
        self.fds
            .lock()
            .get(fd)
            .and_then(Option::as_ref)
            .is_some_and(|d| d.cloexec)
    }

    /// 取得打开文件引用，无效 FD 返回 EBADF。
    pub(crate) fn get(&self, fd: usize) -> Result<Handle, Errno> {
        self.fds
            .lock()
            .get(fd)
            .and_then(|f| f.as_ref().map(|d| d.handle.clone()))
            .ok_or(Errno::BadF)
    }
    /// 安装打开文件，返回最低可用 FD；超出 RLIMIT_NOFILE 返回 EMFILE。
    pub(crate) fn install(&mut self, file: Handle, cloexec: bool) -> Result<usize, Errno> {
        self.install_at(file, 0, cloexec, false)
    }

    /// 从指定下界安装到最低空闲 FD；下界超出 RLIMIT_NOFILE 返回 EINVAL，表满返回 EMFILE。
    pub(crate) fn install_from(
        &mut self,
        file: Handle,
        minimum: usize,
        cloexec: bool,
    ) -> Result<usize, Errno> {
        self.install_at(file, minimum, cloexec, true)
    }

    fn install_at(
        &mut self,
        file: Handle,
        minimum: usize,
        cloexec: bool,
        reject_min_over_limit: bool,
    ) -> Result<usize, Errno> {
        let limit = self.fd_limit();
        if minimum >= limit {
            return Err(if reject_min_over_limit {
                Errno::Invalid
            } else {
                Errno::TooManyFiles
            });
        }
        let mut fds = self.fds.lock();
        let search_end = fds.len().min(limit);
        if let Some(i) = (minimum..search_end).find(|&i| fds[i].is_none()) {
            fds[i] = Some(Descriptor {
                handle: file,
                cloexec,
            });
            return Ok(i);
        }
        let i = minimum.max(fds.len());
        if i >= limit {
            return Err(Errno::TooManyFiles);
        }
        let need = i + 1 - fds.len();
        fds.try_reserve(need).map_err(|_| Errno::NoMem)?;
        fds.resize_with(i, || None);
        fds.push(Some(Descriptor {
            handle: file,
            cloexec,
        }));
        Ok(i)
    }

    /// 查询 FD_CLOEXEC；无效描述符返回 EBADF。
    pub(crate) fn descriptor_flags(&self, fd: usize) -> Result<usize, Errno> {
        self.fds
            .lock()
            .get(fd)
            .and_then(Option::as_ref)
            .map(|d| usize::from(d.cloexec))
            .ok_or(Errno::BadF)
    }

    /// 设置本描述符的 FD_CLOEXEC，忽略其他位；无效描述符返回 EBADF。
    pub(crate) fn set_descriptor_flags(&mut self, fd: usize, flags: usize) -> Result<usize, Errno> {
        let mut fds = self.fds.lock();
        let descriptor = fds
            .get_mut(fd)
            .and_then(Option::as_mut)
            .ok_or(Errno::BadF)?;
        descriptor.cloexec = flags & 1 != 0;
        Ok(0)
    }
    /// 相对工作目录或目录 FD 解析路径，失败返回路径错误。
    pub(crate) fn path(&self, dir: usize, input: &str) -> Result<String, Errno> {
        if input.is_empty() {
            return Err(Errno::NoEntry);
        }
        let chroot = self.chroot_prefix()?;
        let root_str = chroot.as_deref().unwrap_or("/");
        let mut out = if input.starts_with('/') {
            string(root_str)?
        } else if dir as isize == -100 {
            self.cwd()?
        } else {
            self.get(dir)?.lock().directory_path()?
        };
        out.try_reserve(input.len() + 1).map_err(|_| Errno::NoMem)?;
        let mut parent_end = None;
        for component in input.split('/') {
            match component {
                "" => {}
                "." | ".." => {
                    directory(&out)?;
                    parent_end = None;
                    if component == ".." && out != root_str {
                        if let Some(i) = out.rfind('/') {
                            out.truncate(i.max(1));
                        }
                    }
                }
                name => {
                    if name.len() > 255 {
                        directory(&out)?;
                        return Err(Errno::NameTooLong);
                    }
                    parent_end = Some(out.len());
                    if out != "/" {
                        out.push('/');
                    }
                    out.push_str(name);
                }
            }
        }
        // 后端会检查中间目录；只验证末项的父目录，末项允许尚不存在。
        if let Some(end) = parent_end {
            directory(&out[..end])?;
        }
        if out.len() > 4096 {
            return Err(Errno::NameTooLong);
        }
        Ok(out)
    }
    /// 状态查询保留原始路径分量，由 FS 处理链接、点分量与尾斜杠。
    pub(crate) fn query(
        &self,
        dir: usize,
        input: &str,
        empty: bool,
        follow: bool,
    ) -> Result<fs::Metadata, Errno> {
        let chroot = self.chroot_prefix()?;
        if chroot.is_none() {
            if input == "/proc" {
                return Ok(fs::Metadata {
                    ino: super::procfs::DIR as u64,
                    mode: 0o040555,
                    links: 2,
                    block_size: 4096,
                    ..Default::default()
                });
            }
            if input == "/proc/meminfo" {
                return super::procfs::metadata();
            }
            if input == "/dev/null" {
                return Ok(super::procfs::null_metadata());
            }
            if input == "/dev/zero" {
                return Ok(super::procfs::zero_metadata());
            }
            if input == "/dev/urandom" {
                return Ok(super::procfs::random_metadata(true));
            }
            if input == "/dev/random" {
                return Ok(super::procfs::random_metadata(false));
            }
            if let Some(res) = super::pty::query_dev_pty_metadata(input) {
                return res;
            }
        }
        if input.is_empty() && empty {
            if dir as isize == -100 {
                let cwd_ino = self.fs_attrs.lock().cwd.ino;
                if let Some(ino) = cwd_ino {
                    return fs::metadata::metadata(ino);
                }
                return fs::query(&self.cwd()?, true);
            }
            return self.get(dir)?.lock().metadata();
        }
        if input.is_empty() {
            return Err(Errno::NoEntry);
        }
        if let Some(root) = chroot {
            let base = if input.starts_with('/') {
                root.clone()
            } else if dir as isize == -100 {
                self.cwd()?
            } else {
                self.get(dir)?.lock().directory_path()?
            };
            return match fs::metadata::resolve_entry_with_root(
                &root, &base, input, follow, false, None,
            )? {
                (_, fs::ResolvedEntry::Existing(info)) => Ok(info),
                (_, fs::ResolvedEntry::Missing { .. }) => Err(Errno::NoEntry),
            };
        }
        if input.starts_with('/') {
            return fs::query(input, follow);
        }
        let abs = self.absolute_path(dir, input)?;
        if let Some(res) = super::pty::query_dev_pty_metadata(&abs) {
            return res;
        }
        fs::query(&abs, follow)
    }

    fn absolute_path(&self, dir: usize, input: &str) -> Result<String, Errno> {
        let mut path = if dir as isize == -100 {
            self.cwd()?
        } else {
            self.get(dir)?.lock().directory_path()?
        };
        path.try_reserve(input.len() + 1)
            .map_err(|_| Errno::NoMem)?;
        if path != "/" {
            path.push('/');
        }
        path.push_str(input);
        Ok(path)
    }

    /// 解析供 openat 使用的路径，允许在已解析的父目录中创建末项。
    pub(crate) fn open_path(
        &self,
        dir: usize,
        input: &str,
        follow: bool,
        allow_create: bool,
        credentials: Option<&crate::task::Credentials>,
    ) -> Result<(String, fs::ResolvedEntry), Errno> {
        if input.is_empty() {
            return Err(Errno::NoEntry);
        }
        if let Some(root) = self.chroot_prefix()? {
            let base = if input.starts_with('/') {
                root.clone()
            } else if dir as isize == -100 {
                self.cwd()?
            } else {
                self.get(dir)?.lock().directory_path()?
            };
            return fs::metadata::resolve_entry_with_root(
                &root,
                &base,
                input,
                follow,
                allow_create,
                credentials,
            );
        }
        let target = if input.starts_with('/') {
            None
        } else {
            Some(self.absolute_path(dir, input)?)
        };
        let path = target.as_deref().unwrap_or(input);
        match credentials {
            Some(creds) => {
                fs::metadata::resolve_entry_with_credentials("/", path, follow, allow_create, creds)
            }
            None => fs::metadata::resolve_entry(path, follow, allow_create),
        }
    }

    /// 若当前进程处于 chroot 环境，返回其非 `/` 的根目录路径；常态单次原子加载返回 `Ok(None)`。
    pub(crate) fn chroot_prefix(&self) -> Result<Option<String>, Errno> {
        if !HAS_CHROOT.load(Ordering::Relaxed) {
            return Ok(None);
        }
        let root = self.fs_attrs.lock().root.clone().path()?;
        if root == "/" {
            Ok(None)
        } else {
            Ok(Some(root))
        }
    }

    /// chroot(2)：遵循 Linux `ksys_chroot` 检查顺序：先解析路径并校验目录与搜索权限（EACCES），最后校验 `CAP_SYS_CHROOT`（EPERM）。
    pub(crate) fn chroot(
        &mut self,
        input: &str,
        credentials: &crate::task::Credentials,
    ) -> Result<(), Errno> {
        const CAP_SYS_CHROOT: u32 = 18;
        let (resolved, info) = self.link_path((-100isize) as usize, input, true, credentials)?;
        if info.mode & 0xf000 != 0x4000 {
            return Err(Errno::NotDir);
        }
        if !credentials.has_cap(crate::task::CAP_DAC_OVERRIDE)
            && !credentials.has_cap(crate::task::CAP_DAC_READ_SEARCH)
        {
            let bit = if credentials.fsuid == info.uid {
                0o100
            } else if credentials.fsgid == info.gid || credentials.groups.contains(&info.gid) {
                0o010
            } else {
                0o001
            };
            if info.mode & bit == 0 {
                return Err(Errno::Access);
            }
        }
        if !credentials.has_cap(CAP_SYS_CHROOT) {
            return Err(Errno::Perm);
        }
        let ino = info.inode_handle();
        let retained = (resolved != "/" && !fs::vfs::is_fat(ino)).then_some(ino);
        let is_non_root = resolved != "/";
        let new_root = directory_path(resolved, retained)?;
        if is_non_root {
            HAS_CHROOT.store(true, Ordering::Release);
        }
        let old = core::mem::replace(&mut self.fs_attrs.lock().root, new_root);
        drop(old);
        Ok(())
    }

    /// 返回用户态 `getcwd(2)` 可见的工作目录路径（在 chroot 内自动剥离根目录前缀，位于根外返回 ENOENT）。
    pub(crate) fn cwd_for_user(&self) -> Result<String, Errno> {
        let cwd = self.cwd()?;
        let Some(root) = self.chroot_prefix()? else {
            return Ok(cwd);
        };
        if cwd == root {
            return string("/");
        }
        if let Some(suffix) = cwd.strip_prefix(&root) {
            if suffix.starts_with('/') {
                return string(suffix);
            }
        }
        Err(Errno::NoEntry)
    }

    /// 统计本上下文中指向 `target_ino` 的去重非 `O_PATH` 打开文件数及可写打开数（仅 `F_SETLEASE` 慢路径使用）。
    pub(crate) fn count_inode_opens_into(
        &self,
        target_ino: u32,
        seen_ofds: &mut Vec<u64>,
        total: &mut usize,
        writers: &mut usize,
    ) {
        let fds = self.fds.lock();
        for slot in fds.iter().flatten() {
            let f = slot.handle.lock();
            if f.flags & 0x200000 != 0 {
                continue;
            }
            if let Kind::Inode { ino, .. } = &f.kind {
                if *ino == target_ino && !seen_ofds.contains(&f.ofd_id) {
                    if seen_ofds.try_reserve(1).is_ok() {
                        seen_ofds.push(f.ofd_id);
                    }
                    *total = total.saturating_add(1);
                    if f.flags & 3 != 0 {
                        *writers = writers.saturating_add(1);
                    }
                }
            }
        }
    }

    /// 返回当前工作目录路径。已删名的目录返回 ENOENT。
    pub(crate) fn cwd(&self) -> Result<String, Errno> {
        let cwd = self.fs_attrs.lock().cwd.clone();
        cwd.path()
    }

    /// 持有调用方已验证的工作目录。根目录无需额外保留。
    pub(crate) fn set_cwd(&mut self, path: String, ino: u32) -> Result<(), Errno> {
        let retained = (path != "/" && !fs::vfs::is_fat(ino)).then_some(ino);
        let new_cwd = directory_path(path, retained)?;
        let old = core::mem::replace(&mut self.fs_attrs.lock().cwd, new_cwd);
        drop(old);
        Ok(())
    }

    /// fchdir(2)：将工作目录切换到已打开的目录 FD（允许 O_PATH 目录 FD）；非特权进程校验搜索权限。
    pub(crate) fn fchdir(
        &mut self,
        fd: usize,
        credentials: &crate::task::Credentials,
    ) -> Result<(), Errno> {
        let handle = self.get(fd)?;
        let (path, ino) = {
            let f = handle.lock();
            match &f.kind {
                Kind::Inode {
                    ino,
                    directory: Some(dir),
                    ..
                } => (dir.path()?, *ino),
                _ => return Err(Errno::NotDir),
            }
        };
        if !credentials.has_cap(crate::task::CAP_DAC_OVERRIDE)
            && !credentials.has_cap(crate::task::CAP_DAC_READ_SEARCH)
        {
            let meta = fs::metadata::metadata(ino)?;
            let bit = if credentials.fsuid == meta.uid {
                0o100
            } else if credentials.fsgid == meta.gid || credentials.groups.contains(&meta.gid) {
                0o010
            } else {
                0o001
            };
            if meta.mode & bit == 0 {
                return Err(Errno::Access);
            }
        }
        self.set_cwd(path, ino)
    }

    fn entry_path(
        &self,
        dir: usize,
        input: &str,
        credentials: Option<&crate::task::Credentials>,
    ) -> Result<(String, u32, String), Errno> {
        if input.is_empty() {
            return Err(Errno::NoEntry);
        }
        let trimmed = input.trim_end_matches('/');
        let (parent, name) = match trimmed.rsplit_once('/') {
            Some(("", name)) => ("/", name),
            Some(parts) => parts,
            None => (".", trimmed),
        };
        if name.is_empty() || matches!(name, "." | "..") {
            return Err(Errno::Busy);
        }
        if name.len() > 255 {
            return Err(Errno::NameTooLong);
        }
        let (mut canonical, info) = if let Some(credentials) = credentials {
            self.link_path(dir, parent, true, credentials)?
        } else if let Some(root) = self.chroot_prefix()? {
            let base = if input.starts_with('/') {
                root.clone()
            } else if dir as isize == -100 {
                self.cwd()?
            } else {
                self.get(dir)?.lock().directory_path()?
            };
            match fs::metadata::resolve_entry_with_root(&root, &base, parent, true, false, None)? {
                (p, fs::ResolvedEntry::Existing(m)) => (p, m),
                (_, fs::ResolvedEntry::Missing { .. }) => return Err(Errno::NoEntry),
            }
        } else {
            let mut base = if input.starts_with('/') {
                string("")?
            } else if dir as isize == -100 {
                self.cwd()?
            } else {
                self.get(dir)?.lock().directory_path()?
            };
            base.try_reserve(parent.len() + 1)
                .map_err(|_| Errno::NoMem)?;
            if !base.is_empty() {
                base.push('/');
            }
            base.push_str(parent);
            fs::metadata::resolve(&base, true)?
        };
        if info.mode & 0xf000 != 0x4000 {
            return Err(Errno::NotDir);
        }
        canonical
            .try_reserve(name.len() + 1)
            .map_err(|_| Errno::NoMem)?;
        if canonical != "/" {
            canonical.push('/');
        }
        canonical.push_str(name);
        if canonical.len() >= 4096 {
            return Err(Errno::NameTooLong);
        }
        Ok((canonical, info.inode_handle(), string(name)?))
    }

    fn new_entry_path(
        &self,
        dir: usize,
        path: &str,
        credentials: Option<&crate::task::Credentials>,
    ) -> Result<(u32, String), Errno> {
        if path.ends_with('/') || matches!(path.rsplit('/').next(), Some("." | "..")) {
            let trimmed = path.trim_end_matches('/');
            let target = if trimmed.is_empty() { "/" } else { trimmed };
            if let Some(credentials) = credentials {
                self.link_path(dir, target, false, credentials)?;
            } else {
                self.query(dir, target, false, false)?;
            }
            return Err(Errno::Exists);
        }
        let (_, parent, name) = self.entry_path(dir, path, credentials)?;
        Ok((parent, name))
    }

    /// 在指定目录下创建 FIFO 节点，权限应用进程的 umask。
    pub(crate) fn create_fifo(
        &self,
        dir: usize,
        path: &str,
        mode: usize,
        credentials: &crate::task::Credentials,
    ) -> Result<(), Errno> {
        let (parent, name) = self.new_entry_path(dir, path, None)?;
        fs::create_fifo(
            parent,
            &name,
            self.creation_mode(mode),
            (credentials.fsuid, credentials.fsgid),
        )
    }

    /// 在指定目录下创建符号链接，目标文本由读取或跟随链接时使用。
    pub(crate) fn symlink(
        &self,
        dir: usize,
        path: &str,
        target: &str,
        credentials: &crate::task::Credentials,
    ) -> Result<(), Errno> {
        if target.is_empty() {
            return Err(Errno::NoEntry);
        }
        let (parent, name) = self.new_entry_path(dir, path, None)?;
        fs::symlink(parent, &name, target, credentials.fsuid, credentials.fsgid)
    }

    /// 检查路径搜索与目标父目录写权限后，为源 inode 增加名称。
    pub(crate) fn link(
        &self,
        old_dir: usize,
        old: &str,
        new_dir: usize,
        new: &str,
        flags: u32,
        credentials: &crate::task::Credentials,
    ) -> Result<(), Errno> {
        let source = if old.is_empty() && flags & 0x1000 != 0 {
            self.query(old_dir, old, true, false)?
        } else {
            self.link_path(old_dir, old, flags & 0x400 != 0, credentials)?
                .1
        };
        if source.links == 0 {
            return Err(Errno::NoEntry);
        }
        let (parent, name) = self.new_entry_path(new_dir, new, Some(credentials))?;
        fs::metadata::metadata(parent)?.check_directory_access(credentials, 3)?;
        fs::link(&source, parent, &name)
    }

    /// 按进程文件系统凭证解析路径并返回目标属性，校验沿途目录搜索权限（用于 statfs 等路径查询）。
    pub(crate) fn query_with_credentials(
        &self,
        dir: usize,
        input: &str,
        follow: bool,
        credentials: &crate::task::Credentials,
    ) -> Result<fs::Metadata, Errno> {
        if matches!(
            input,
            "/proc" | "/proc/meminfo" | "/dev/null" | "/dev/zero" | "/dev/urandom" | "/dev/random"
        ) || super::pty::parse_dev_pty_path(input).is_some()
        {
            return self.query(dir, input, false, follow);
        }
        self.link_path(dir, input, follow, credentials)
            .map(|(_, info)| info)
    }

    /// 按文件系统凭证解析路径并校验沿途目录搜索权限；空路径配合 `empty` 时查询 dirfd。
    pub(crate) fn query_path_with_credentials(
        &self,
        dir: usize,
        input: &str,
        empty: bool,
        follow: bool,
        credentials: &crate::task::Credentials,
    ) -> Result<(String, fs::Metadata), Errno> {
        if input.is_empty() {
            if !empty {
                return Err(Errno::NoEntry);
            }
            return Ok((String::new(), self.query(dir, input, true, follow)?));
        }
        if let Some(res) = super::pty::query_dev_pty_metadata(input) {
            return Ok((string(input)?, res?));
        }
        self.link_path(dir, input, follow, credentials)
    }

    fn link_path(
        &self,
        dir: usize,
        path: &str,
        follow: bool,
        credentials: &crate::task::Credentials,
    ) -> Result<(String, fs::Metadata), Errno> {
        if path.is_empty() {
            return Err(Errno::NoEntry);
        }
        if let Some(root) = self.chroot_prefix()? {
            let base = if path.starts_with('/') {
                root.clone()
            } else if dir as isize == -100 {
                self.cwd()?
            } else {
                self.get(dir)?.lock().directory_path()?
            };
            return fs::metadata::resolve_with_root(&root, &base, path, follow, credentials);
        }
        let base = if path.starts_with('/') {
            string("/")?
        } else if dir as isize == -100 {
            self.cwd()?
        } else {
            self.get(dir)?.lock().directory_path()?
        };
        fs::metadata::resolve_with_credentials(&base, path, follow, credentials)
    }

    /// 查询 access 权限；flags 控制身份、末项链接与空路径 FD 查询。
    pub(crate) fn access(
        &self,
        dir: usize,
        path: &str,
        mode: u16,
        flags: u32,
        credentials: &crate::task::Credentials,
    ) -> Result<(), Errno> {
        let identity = fs::metadata::AccessIdentity::for_access(credentials, flags & 0x200 != 0);
        let info = if path.is_empty() {
            self.query(dir, path, flags & 0x1000 != 0, false)?
        } else if let Some(root) = self.chroot_prefix()? {
            let base = if path.starts_with('/') {
                root.clone()
            } else if dir as isize == -100 {
                self.cwd()?
            } else {
                self.get(dir)?.lock().directory_path()?
            };
            fs::metadata::resolve_with_root_identity(
                &root,
                &base,
                path,
                flags & 0x100 == 0,
                identity,
            )?
            .1
        } else {
            let base = if path.starts_with('/') {
                string("/")?
            } else if dir as isize == -100 {
                self.cwd()?
            } else {
                self.get(dir)?.lock().directory_path()?
            };
            fs::metadata::resolve_with_identity(&base, path, flags & 0x100 == 0, identity)?.1
        };
        if mode & 2 != 0 && matches!(info.mode & 0xf000, 0x4000 | 0x8000 | 0xa000) {
            fs::check_write_access(info.inode_handle())?;
        }
        info.check_access(identity, mode)?;
        Ok(())
    }

    /// 删除末项名称（含非特权凭证对父目录写/搜索权限与粘滞位校验），符号链接按其自身的 inode 处理。
    pub(crate) fn unlink(
        &self,
        dir: usize,
        input: &str,
        credentials: &crate::task::Credentials,
    ) -> Result<(), Errno> {
        let is_privileged =
            credentials.fsuid == 0 || credentials.has_cap(crate::task::CAP_DAC_OVERRIDE);
        if is_privileged
            && !HAS_CHROOT.load(Ordering::Relaxed)
            && !input.is_empty()
            && !input.ends_with('/')
            && !super::fat::has_mounts()
            && !super::ext2_mount::has_mounts()
            && super::tmpfs::has_mounts()
        {
            let full = if input.starts_with('/') {
                None
            } else {
                Some(self.absolute_path(dir, input)?)
            };
            let abs = full.as_deref().unwrap_or(input);
            if abs.starts_with('/')
                && abs.len() < 4096
                && !abs.contains("//")
                && !abs.split('/').any(|s| s == "." || s == "..")
            {
                if let Some((parent, ino, mode)) = super::tmpfs::lookup_parent_and_child(abs)? {
                    if mode & 0xf000 == 0x4000 {
                        return Err(Errno::IsDir);
                    }
                    if let Some((_, name)) = abs.rsplit_once('/') {
                        if !name.is_empty() {
                            return fs::unlink(parent, ino, name);
                        }
                    }
                }
            }
        }
        let path = input.trim_end_matches('/');
        let path = if path.is_empty() && !input.is_empty() {
            "/"
        } else {
            path
        };
        let cred_opt = (!is_privileged).then_some(credentials);
        let source = match if is_privileged {
            self.query(dir, path, false, false)
        } else {
            self.link_path(dir, path, false, credentials)
                .map(|(_, info)| info)
        } {
            Ok(info) => info,
            Err(Errno::NoEntry) => {
                if let Ok((_, parent, _)) = self.entry_path(dir, input, cred_opt) {
                    fs::check_write_access(parent)?;
                }
                return Err(Errno::NoEntry);
            }
            Err(e) => return Err(e),
        };
        if source.mode & 0xf000 == 0x4000 {
            return Err(Errno::IsDir);
        }
        if input.ends_with('/') {
            return Err(Errno::NotDir);
        }
        let (_, parent, name) = self.entry_path(dir, input, cred_opt)?;
        if !is_privileged {
            let parent_meta = fs::metadata::metadata(parent)?;
            parent_meta.check_directory_access(credentials, 3)?;
            if parent_meta.mode & 0o1000 != 0
                && !credentials.has_cap(crate::task::CAP_FOWNER)
                && credentials.fsuid != parent_meta.uid
                && credentials.fsuid != source.uid
            {
                return Err(Errno::Perm);
            }
        }
        fs::unlink(parent, source.inode_handle(), &name)
    }

    /// 构造带基准目录的未词法折叠路径，供保留符号链接顺序的逐分量解析使用。
    pub(crate) fn join_raw(&self, dir: usize, input: &str) -> Result<String, Errno> {
        if input.is_empty() {
            return Err(Errno::NoEntry);
        }
        if input.starts_with('/') {
            return string(input);
        }
        let mut base = if dir as isize == -100 {
            self.cwd()?
        } else {
            self.get(dir)?.lock().directory_path()?
        };
        base.try_reserve(input.len() + 1)
            .map_err(|_| Errno::NoMem)?;
        if base != "/" {
            base.push('/');
        }
        base.push_str(input);
        Ok(base)
    }

    /// 解析末项父目录（跟随中间符号链接）并返回规范全路径、父 inode 与末项名称。
    pub(crate) fn resolve_parent_entry(
        &self,
        dir: usize,
        input: &str,
        dot_err: Errno,
    ) -> Result<(String, u32, String), Errno> {
        if input.is_empty() {
            return Err(Errno::NoEntry);
        }
        let trimmed = input.trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(dot_err);
        }
        let (parent, name) = match trimmed.rsplit_once('/') {
            Some(("", name)) => ("/", name),
            Some(parts) => parts,
            None => (".", trimmed),
        };
        if name.is_empty() || matches!(name, "." | "..") {
            return Err(dot_err);
        }
        if name.len() > 255 {
            return Err(Errno::NameTooLong);
        }
        if let Some(root) = self.chroot_prefix()? {
            let base = if input.starts_with('/') {
                root.clone()
            } else if dir as isize == -100 {
                self.cwd()?
            } else {
                self.get(dir)?.lock().directory_path()?
            };
            let (mut canonical, info) = match fs::metadata::resolve_entry_with_root(
                &root, &base, parent, true, false, None,
            )? {
                (p, fs::ResolvedEntry::Existing(m)) => (p, m),
                (_, fs::ResolvedEntry::Missing { .. }) => return Err(Errno::NoEntry),
            };
            if info.mode & 0xf000 != 0x4000 {
                return Err(Errno::NotDir);
            }
            canonical
                .try_reserve(name.len() + 1)
                .map_err(|_| Errno::NoMem)?;
            if canonical != "/" {
                canonical.push('/');
            }
            canonical.push_str(name);
            if canonical.len() >= 4096 {
                return Err(Errno::NameTooLong);
            }
            return Ok((canonical, info.inode_handle(), string(name)?));
        }
        let mut base = if input.starts_with('/') {
            string("")?
        } else if dir as isize == -100 {
            self.cwd()?
        } else {
            self.get(dir)?.lock().directory_path()?
        };
        base.try_reserve(parent.len() + 1)
            .map_err(|_| Errno::NoMem)?;
        if !base.is_empty() {
            base.push('/');
        }
        base.push_str(parent);
        let (mut canonical, info) = fs::metadata::resolve(&base, true)?;
        if info.mode & 0xf000 != 0x4000 {
            return Err(Errno::NotDir);
        }
        canonical
            .try_reserve(name.len() + 1)
            .map_err(|_| Errno::NoMem)?;
        if canonical != "/" {
            canonical.push('/');
        }
        canonical.push_str(name);
        if canonical.len() >= 4096 {
            return Err(Errno::NameTooLong);
        }
        Ok((canonical, info.inode_handle(), string(name)?))
    }

    /// 重命名文件或目录；拒绝移动仍由 cwd、目录 FD 或挂载引用的目录树。
    pub(crate) fn rename(
        &self,
        old_dir: usize,
        old: &str,
        new_dir: usize,
        new: &str,
        flags: u32,
        credentials: &crate::task::Credentials,
    ) -> Result<(), Errno> {
        const CAP_MKNOD: u32 = 27;
        let valid_mask = fs::RENAME_NOREPLACE | fs::RENAME_EXCHANGE | fs::RENAME_WHITEOUT;
        if flags & !valid_mask != 0 {
            return Err(Errno::Invalid);
        }
        let exchange = flags & fs::RENAME_EXCHANGE != 0;
        let no_replace = flags & fs::RENAME_NOREPLACE != 0;
        let whiteout = flags & fs::RENAME_WHITEOUT != 0;
        if exchange && (no_replace || whiteout) {
            return Err(Errno::Invalid);
        }
        if whiteout && !credentials.has_cap(CAP_MKNOD) {
            return Err(Errno::Perm);
        }

        let (old_path, old_parent, old_name) = self.entry_path(old_dir, old, None)?;
        let (new_path, new_parent, new_name) = self.entry_path(new_dir, new, None)?;
        let source = fs::query(&old_path, false)?;
        let target = match fs::query(&new_path, false) {
            Ok(info) => Some(info),
            Err(Errno::NoEntry) => None,
            Err(error) => return Err(error),
        };
        if exchange {
            let Some(ref dst) = target else {
                return Err(Errno::NoEntry);
            };
            if old.ends_with('/') && source.mode & 0xf000 != 0x4000 {
                return Err(Errno::NotDir);
            }
            if new.ends_with('/') && dst.mode & 0xf000 != 0x4000 {
                return Err(Errno::NotDir);
            }
            if source.dev != dst.dev {
                return Err(Errno::CrossDevice);
            }
            if source.mode & 0xf000 == 0x4000
                && contains(&old_path, &new_path)
                && old_path != new_path
            {
                return Err(Errno::Invalid);
            }
            if dst.mode & 0xf000 == 0x4000 && contains(&new_path, &old_path) && old_path != new_path
            {
                return Err(Errno::Invalid);
            }
            if fs::contains_mount(&old_path) || fs::contains_mount(&new_path) {
                return Err(Errno::Busy);
            }
            fs::rename(
                old_parent,
                &old_name,
                new_parent,
                &new_name,
                flags,
                (credentials.fsuid, credentials.fsgid),
            )?;
            if source.mode & 0xf000 == 0x4000 || dst.mode & 0xf000 == 0x4000 {
                exchange_directories(&old_path, &new_path);
            }
            return Ok(());
        }

        if (old.ends_with('/') || new.ends_with('/')) && source.mode & 0xf000 != 0x4000 {
            return Err(Errno::NotDir);
        }
        if new.ends_with('/') && target.as_ref().is_some_and(|t| t.mode & 0xf000 != 0x4000) {
            return Err(Errno::NotDir);
        }
        if no_replace && target.is_some() {
            return Err(Errno::Exists);
        }
        if source.mode & 0xf000 == 0x4000 && contains(&old_path, &new_path) && old_path != new_path
        {
            return Err(Errno::Invalid);
        }
        if fs::contains_mount(&old_path) || fs::contains_mount(&new_path) {
            return Err(Errno::Busy);
        }
        if !no_replace
            && !whiteout
            && target
                .as_ref()
                .is_some_and(|t| t.dev == source.dev && t.ino == source.ino)
        {
            fs::rename(
                old_parent,
                &old_name,
                new_parent,
                &new_name,
                0,
                (credentials.fsuid, credentials.fsgid),
            )?;
            return Ok(());
        }
        let reclaimed = fs::rename(
            old_parent,
            &old_name,
            new_parent,
            &new_name,
            flags,
            (credentials.fsuid, credentials.fsgid),
        )?;
        // 若覆盖了一个正在使用的空目录，解除其活跃目录项映射（已打开 FD 保持 detached）。
        if let Some(ref dst) = target {
            if dst.mode & 0xf000 == 0x4000 {
                detach_directory(dst.ino as u32);
            }
        }
        let is_dir = source.mode & 0xf000 == 0x4000;
        if is_dir {
            rename_directories(&old_path, &new_path);
        }
        if fs::inotify::has_watches() {
            fs::inotify::notify_rename(
                old_parent,
                &old_name,
                new_parent,
                &new_name,
                source.ino as u32,
                is_dir,
            );
            if let Some(ino) = reclaimed {
                fs::inotify::notify_delete_self(ino);
            }
        }
        Ok(())
    }

    /// 将打开文件复制到指定 FD，替换原描述符；若目标槽原有 FD 则按 POSIX 释放该进程对应锁。
    pub(crate) fn dup_to(
        &mut self,
        from: usize,
        to: usize,
        cloexec: bool,
        tgid: u32,
    ) -> Result<usize, Errno> {
        let file = self.get(from)?;
        if to >= self.fd_limit() {
            return Err(Errno::BadF);
        }
        let replaced = {
            let mut fds = self.fds.lock();
            if to >= fds.len() {
                let need = to + 1 - fds.len();
                fds.try_reserve(need).map_err(|_| Errno::NoMem)?;
                fds.resize_with(to + 1, || None);
            }
            fds[to].replace(Descriptor {
                handle: file,
                cloexec,
            })
        };
        if let Some(old) = replaced {
            let (key, maybe_mq) = {
                let guard = old.handle.lock();
                let mq = match &guard.kind {
                    Kind::MQueue(q) => Some(q.clone()),
                    _ => None,
                };
                (guard.lock_key(), mq)
            };
            if tgid != 0 {
                fs::locks::release_posix_for_key(tgid, key);
                if let Some(mq) = maybe_mq {
                    self.clear_mqueue_notify_if_last(&mq, tgid as usize);
                }
            }
        }
        Ok(to)
    }

    /// 关闭 FD 并释放引用，按 POSIX fcntl(2) 释放该进程在该文件上的全部 POSIX 记录锁。
    pub(crate) fn close(&mut self, fd: usize, tgid: u32) -> Result<(), Errno> {
        let desc = self
            .fds
            .lock()
            .get_mut(fd)
            .ok_or(Errno::BadF)?
            .take()
            .ok_or(Errno::BadF)?;
        if tgid != 0 {
            let (key, maybe_mq) = {
                let guard = desc.handle.lock();
                let mq = match &guard.kind {
                    Kind::MQueue(q) => Some(q.clone()),
                    _ => None,
                };
                (guard.lock_key(), mq)
            };
            fs::locks::release_posix_for_key(tgid, key);
            if let Some(mq) = maybe_mq {
                self.clear_mqueue_notify_if_last(&mq, tgid as usize);
            }
        }
        drop(desc);
        Ok(())
    }

    /// close_range(2)：关闭 `[first, last]` 内全部已打开 FD，或为它们批量置位 FD_CLOEXEC。
    pub(crate) fn close_range(
        &mut self,
        first: usize,
        last: usize,
        cloexec_only: bool,
        tgid: u32,
    ) -> Result<usize, Errno> {
        if first > last {
            return Err(Errno::Invalid);
        }
        let len = self.fds.lock().len();
        if first >= len {
            return Ok(0);
        }
        let end = last.min(len - 1);
        if cloexec_only {
            let mut fds = self.fds.lock();
            let stop = end.min(fds.len().saturating_sub(1));
            for slot in &mut fds[first..=stop] {
                if let Some(desc) = slot.as_mut() {
                    desc.cloexec = true;
                }
            }
        } else {
            for fd in first..=end {
                let is_open = self.fds.lock().get(fd).is_some_and(Option::is_some);
                if is_open {
                    let _ = self.close(fd, tgid);
                }
            }
        }
        Ok(0)
    }

    /// 当进程关闭指向同一 POSIX 消息队列的最后一个描述符时，撤销该进程登记的 mq_notify。
    fn clear_mqueue_notify_if_last(
        &self,
        queue: &Arc<Mutex<crate::ipc::mqueue::PosixMQueue>>,
        tgid: usize,
    ) {
        let still_open = self.fds.lock().iter().flatten().any(
            |d| matches!(&d.handle.lock().kind, Kind::MQueue(other) if Arc::ptr_eq(other, queue)),
        );
        if !still_open {
            queue.lock().clear_notify_for(tgid);
        }
    }

    /// 安装 inode 的打开文件对象，失败自动释放已持有的引用。
    pub(crate) fn open_inode(
        &mut self,
        ino: u32,
        path: String,
        flags: usize,
        cloexec: bool,
        is_directory: bool,
    ) -> Result<usize, Errno> {
        let directory = if is_directory {
            Some(directory_path(string(&path)?, Some(ino))?)
        } else {
            fs::retain(ino)?;
            None
        };
        let emit_open = flags & 0x200000 == 0 && fs::inotify::has_watches();
        let open_ev_path = if emit_open {
            Some(string(&path)?)
        } else {
            None
        };
        let fd = self.install(
            fs::try_arc(Mutex::new(OpenFile {
                ofd_id: next_ofd_id(),
                kind: Kind::Inode {
                    ino,
                    path,
                    directory,
                },
                offset: 0,
                flags: flags & !OPEN_CREATION_FLAGS,
            }))?,
            cloexec,
        )?;
        if let Some(ev_path) = open_ev_path {
            fs::inotify::notify_path_event(ino, &ev_path, is_directory, fs::inotify::IN_OPEN);
        }
        Ok(fd)
    }

    /// 安装 memfd_create(2) 匿名内存文件对象（接管调用方已持有的初始引用计数，失败自动释放）。
    pub(crate) fn open_memfd(
        &mut self,
        ino: u32,
        name: String,
        cloexec: bool,
    ) -> Result<usize, Errno> {
        let file = match fs::try_arc(Mutex::new(OpenFile {
            ofd_id: next_ofd_id(),
            kind: Kind::Inode {
                ino,
                path: name,
                directory: None,
            },
            offset: 0,
            flags: 2, // O_RDWR
        })) {
            Ok(f) => f,
            Err(e) => {
                fs::release(ino);
                return Err(e);
            }
        };
        // 若 install 失败，file Drop 会调用 fs::release(ino)。
        self.install(file, cloexec)
    }

    /// 打开只读 /proc/meminfo 快照。
    pub(crate) fn open_meminfo(&mut self, flags: usize, cloexec: bool) -> Result<usize, Errno> {
        self.open_proc_text(
            super::procfs::MEMINFO,
            super::procfs::meminfo()?,
            flags,
            cloexec,
        )
    }

    /// 打开 procfs 只读文本快照并保存对应的 inode。
    pub(crate) fn open_proc_text(
        &mut self,
        ino: u32,
        text: String,
        flags: usize,
        cloexec: bool,
    ) -> Result<usize, Errno> {
        if flags & (3 | 0x200) != 0 {
            return Err(Errno::ReadOnly);
        }
        if flags & 0x10000 != 0 {
            return Err(Errno::NotDir);
        }
        let file = OpenFile {
            ofd_id: next_ofd_id(),
            kind: Kind::ProcText { ino, text },
            offset: 0,
            flags: flags & !OPEN_CREATION_FLAGS,
        };
        self.install(fs::try_arc(Mutex::new(file))?, cloexec)
    }

    /// 打开可读写 `/proc/sys/fs/inotify/*` sysctl 节点。
    pub(crate) fn open_proc_sysctl(
        &mut self,
        kind: super::inotify::SysctlKind,
        flags: usize,
        cloexec: bool,
    ) -> Result<usize, Errno> {
        if flags & 0x10000 != 0 {
            return Err(Errno::NotDir);
        }
        let text = kind.format()?;
        let file = OpenFile {
            ofd_id: next_ofd_id(),
            kind: Kind::ProcSysctl { kind, text },
            offset: 0,
            flags: flags & !OPEN_CREATION_FLAGS,
        };
        self.install(fs::try_arc(Mutex::new(file))?, cloexec)
    }

    /// 打开 /proc/sys/fs/mqueue/* 可读写参数文件。
    pub(crate) fn open_proc_mq_sysctl(
        &mut self,
        field: crate::ipc::mqueue::MqSysctl,
        flags: usize,
        cloexec: bool,
    ) -> Result<usize, Errno> {
        if flags & 0x10000 != 0 {
            return Err(Errno::NotDir);
        }
        let file = OpenFile {
            ofd_id: next_ofd_id(),
            kind: Kind::ProcMqSysctl(field),
            offset: 0,
            flags: flags & !OPEN_CREATION_FLAGS,
        };
        self.install(fs::try_arc(Mutex::new(file))?, cloexec)
    }

    /// 打开 /proc/sys/kernel/keys/* 可读写参数文件。
    pub(crate) fn open_proc_key_sysctl(
        &mut self,
        field: crate::task::keyring::KeySysctl,
        flags: usize,
        cloexec: bool,
    ) -> Result<usize, Errno> {
        if flags & 0x10000 != 0 {
            return Err(Errno::NotDir);
        }
        let file = OpenFile {
            ofd_id: next_ofd_id(),
            kind: Kind::ProcKeySysctl(field),
            offset: 0,
            flags: flags & !OPEN_CREATION_FLAGS,
        };
        self.install(fs::try_arc(Mutex::new(file))?, cloexec)
    }

    /// 打开 /proc/sys/kernel/{shmmax,shmall,shmmni} 可读写参数文件。
    pub(crate) fn open_proc_shm_sysctl(
        &mut self,
        field: crate::mm::shm::ShmSysctl,
        flags: usize,
        cloexec: bool,
    ) -> Result<usize, Errno> {
        if flags & 0x10000 != 0 {
            return Err(Errno::NotDir);
        }
        let file = OpenFile {
            ofd_id: next_ofd_id(),
            kind: Kind::ProcShmSysctl(field),
            offset: 0,
            flags: flags & !OPEN_CREATION_FLAGS,
        };
        self.install(fs::try_arc(Mutex::new(file))?, cloexec)
    }

    /// 打开通用 `/proc/sys/{fs,vm}/*` 可读写整型参数文件。
    pub(crate) fn open_proc_general_sysctl(
        &mut self,
        field: super::procfs::GeneralSysctl,
        flags: usize,
        cloexec: bool,
    ) -> Result<usize, Errno> {
        if flags & 0x10000 != 0 {
            return Err(Errno::NotDir);
        }
        let file = OpenFile {
            ofd_id: next_ofd_id(),
            kind: Kind::ProcGeneralSysctl(field),
            offset: 0,
            flags: flags & !OPEN_CREATION_FLAGS,
        };
        self.install(fs::try_arc(Mutex::new(file))?, cloexec)
    }

    /// 格式化当前进程指定 fd 的 `/proc/<pid>/fdinfo/<fd>` 文本快照。
    pub(crate) fn format_fdinfo(&self, fd: usize) -> Result<String, Errno> {
        use core::fmt::Write;
        let handle = self.get(fd).map_err(|_| Errno::NoEntry)?;
        let f = handle.lock();
        let mut out = String::new();
        out.try_reserve(128).map_err(|_| Errno::NoMem)?;
        let ino = f.metadata().map(|m| m.ino).unwrap_or(0);
        let _ = writeln!(
            out,
            "pos:\t{}\nflags:\t0{:o}\nmnt_id:\t1\nino:\t{}",
            f.offset, f.flags, ino
        );
        if let Kind::Inotify { inotify, .. } = &f.kind {
            inotify.lock().format_fdinfo(&mut out)?;
        }
        Ok(out)
    }

    /// 通过 `/proc/self/fd/<n>` 重新打开已有描述符对应的底层 inode（独立偏移与新打开标志）。
    pub(crate) fn reopen_fd(
        &mut self,
        src_fd: usize,
        flags: usize,
        cloexec: bool,
    ) -> Result<usize, Errno> {
        const O_CREAT: usize = 0x40;
        const O_EXCL: usize = 0x80;
        const O_TRUNC: usize = 0x200;
        const O_DIRECTORY: usize = 0x10000;
        const O_PATH: usize = 0x200000;
        let handle = self.get(src_fd).map_err(|_| Errno::NoEntry)?;
        if flags & (O_CREAT | O_EXCL) == (O_CREAT | O_EXCL) {
            return Err(Errno::Exists);
        }
        let info = {
            let f = handle.lock();
            match &f.kind {
                Kind::Inode {
                    ino,
                    path,
                    directory,
                } => Some((*ino, path.clone(), directory.is_some())),
                _ => None,
            }
        };
        let Some((ino, path, is_dir)) = info else {
            return self.install(handle, cloexec);
        };
        let o_path = flags & O_PATH != 0;
        if flags & O_DIRECTORY != 0 && !is_dir {
            return Err(Errno::NotDir);
        }
        if is_dir && (flags & 3 != 0 || flags & O_CREAT != 0) && !o_path {
            return Err(Errno::IsDir);
        }
        if flags & O_TRUNC != 0 && flags & 3 != 0 && !o_path {
            fs::truncate(ino, 0)?;
        }
        self.open_inode(ino, path, flags, cloexec, is_dir)
    }

    /// 打开 /proc/self/fd 目录快照，供 opendir/getdents64 枚举当前打开的 FD 编号。
    pub(crate) fn open_proc_fd_dir(&mut self, flags: usize, cloexec: bool) -> Result<usize, Errno> {
        if flags & (3 | 0x200) != 0 {
            return Err(Errno::IsDir);
        }
        let mut entries = Vec::new();
        {
            let fds = self.fds.lock();
            for (idx, slot) in fds.iter().enumerate() {
                if slot.is_some() {
                    entries.try_reserve(1).map_err(|_| Errno::NoMem)?;
                    entries.push(idx);
                }
            }
        }
        let file = OpenFile {
            ofd_id: next_ofd_id(),
            kind: Kind::ProcFdDir(entries),
            offset: 0,
            flags: flags & !OPEN_CREATION_FLAGS,
        };
        self.install(fs::try_arc(Mutex::new(file))?, cloexec)
    }

    /// 打开 /dev/null：读恒 EOF、写全部接收并丢弃。
    pub(crate) fn open_devnull(&mut self, flags: usize, cloexec: bool) -> Result<usize, Errno> {
        self.open_special(Kind::DevNull, flags, cloexec)
    }

    /// 打开 /dev/zero；独占创建已存在的节点返回 EEXIST。
    pub(crate) fn open_devzero(&mut self, flags: usize, cloexec: bool) -> Result<usize, Errno> {
        if flags & 0xc0 == 0xc0 {
            return Err(Errno::Exists);
        }
        self.open_special(Kind::DevZero, flags, cloexec)
    }

    /// 打开 /dev/urandom 或 /dev/random；独占创建已存在的节点返回 EEXIST。
    pub(crate) fn open_devrandom(
        &mut self,
        urandom: bool,
        flags: usize,
        cloexec: bool,
    ) -> Result<usize, Errno> {
        if flags & 0xc0 == 0xc0 {
            return Err(Errno::Exists);
        }
        self.open_special(Kind::DevRandom { urandom }, flags, cloexec)
    }

    /// 打开 `/dev/ptmx` 创建新伪终端主端。
    pub(crate) fn open_ptmx(&mut self, flags: usize, cloexec: bool) -> Result<usize, Errno> {
        if flags & 0x10000 != 0 {
            return Err(Errno::NotDir);
        }
        let (_, pair) = super::pty::create_master()?;
        self.open_special(Kind::PtyMaster { pair }, flags, cloexec)
    }

    /// 打开 `/dev/pts/<id>` 从端；未带 `O_NOCTTY` 且会话首进程尚无控制终端时自动绑定。
    pub(crate) fn open_pts_slave(
        &mut self,
        id: u32,
        flags: usize,
        cloexec: bool,
        tgid: u32,
    ) -> Result<usize, Errno> {
        const O_NOCTTY: usize = 0x100;
        if flags & 0x10000 != 0 {
            return Err(Errno::NotDir);
        }
        let pair = super::pty::open_slave(id, false)?;
        let fd = self.open_special(Kind::PtySlave { pair: pair.clone() }, flags, cloexec)?;
        if flags & O_NOCTTY == 0 {
            if let Some((pgid, sid, ctty, _)) = crate::task::process_jobctl_info(tgid) {
                if tgid as usize == sid && ctty == super::pty::Ctty::None {
                    let attach = {
                        let mut p = pair.lock();
                        if p.tty.session == 0 {
                            p.tty.session = sid;
                            p.tty.fg_pgrp = pgid as i32;
                            true
                        } else {
                            false
                        }
                    };
                    if attach {
                        crate::task::set_session_ctty(sid, super::pty::Ctty::Pty(id));
                    }
                }
            }
        }
        Ok(fd)
    }

    /// 打开 `/dev/pts` 目录快照（供 `getdents64` 枚举活跃从端）。
    pub(crate) fn open_pts_dir(&mut self, flags: usize, cloexec: bool) -> Result<usize, Errno> {
        if flags & 3 != 0 {
            return Err(Errno::IsDir);
        }
        let entries = super::pty::active_ids()?;
        let file = OpenFile {
            ofd_id: next_ofd_id(),
            kind: Kind::PtsDir(entries),
            offset: 0,
            flags: flags & !OPEN_CREATION_FLAGS,
        };
        self.install(fs::try_arc(Mutex::new(file))?, cloexec)
    }

    /// 打开 `/dev/tty`（当前进程控制终端）；无控制终端返回 ENXIO。
    pub(crate) fn open_ctty(
        &mut self,
        flags: usize,
        cloexec: bool,
        tgid: u32,
    ) -> Result<usize, Errno> {
        if flags & 0x10000 != 0 {
            return Err(Errno::NotDir);
        }
        let ctty =
            crate::task::process_jobctl_info(tgid).map_or(super::pty::Ctty::None, |(_, _, c, _)| c);
        match ctty {
            super::pty::Ctty::None => Err(Errno::NxIo),
            super::pty::Ctty::Console => {
                let kind = if flags & 3 == 0 {
                    Kind::Input
                } else {
                    Kind::Output
                };
                self.open_special(kind, flags, cloexec)
            }
            super::pty::Ctty::Pty(id) => {
                let pair = super::pty::open_slave(id, true).map_err(|_| Errno::NxIo)?;
                self.open_special(Kind::PtySlave { pair }, flags, cloexec)
            }
        }
    }

    /// fchmod(2)（fd, mode）：按已打开对象的 inode 身份改权限位，
    /// rename/unlink 后仍有效；O_PATH 返回 EBADF，非 inode FD 返回 EINVAL/ENOENT。
    pub(crate) fn fchmod_fd(
        &self,
        fd: usize,
        mode: usize,
        credentials: &crate::task::Credentials,
    ) -> Result<usize, Errno> {
        const O_PATH: usize = 0x200000;
        let handle = self.get(fd)?;
        let (ino, path) = {
            let f = handle.lock();
            if f.status_flags() & O_PATH != 0 {
                return Err(Errno::BadF);
            }
            match &f.kind {
                Kind::Inode { ino, path, .. } => {
                    if f.detached_directory() {
                        return Err(Errno::NoEntry);
                    }
                    (*ino, path.clone())
                }
                Kind::Pipe { ino: Some(ino), .. } => (*ino, String::new()),
                _ => return Err(Errno::NoEntry),
            }
        };
        super::chmod_apply(path.as_str(), ino, mode, credentials)
    }

    /// ioctl(2) 的设备与通用文件描述符分派：
    /// - 通用 VFS 命令：`FIOCLEX`/`FIONCLEX`、`FIONBIO`、`FIONREAD`
    /// - 控制台终端（`Kind::Input | Kind::Output`）：`TCGETS`/`TCSETS*`/`TCGETS2`/`TCSETS*2`、
    ///   `TIOCGWINSZ`/`TIOCSWINSZ`、`TIOCGPGRP`/`TIOCSPGRP`、`TCSBRK`/`TCFLSH`
    /// - 设备/文件系统命令：`RTC_RD_TIME`、`BLKGETSIZE64`、`FS_IOC_GETFLAGS`/`FS_IOC_SETFLAGS`
    ///
    /// 其余命令与设备一律返回 ENOTTY（O_PATH 一律返回 EBADF），不假装成功。
    pub(crate) fn ioctl(
        &mut self,
        fd: usize,
        cmd: usize,
        arg: usize,
        tgid: u32,
        space: &crate::mm::address_space::UserAddressSpace,
        credentials: &crate::task::Credentials,
    ) -> Result<usize, Errno> {
        // asm-generic 通用/终端 ioctl 编码（截断为 32 位 unsigned int 后比较）
        const TCGETS: usize = 0x5401;
        const TCSETS: usize = 0x5402;
        const TCSETSW: usize = 0x5403;
        const TCSETSF: usize = 0x5404;
        const TCSBRK: usize = 0x5409;
        const TCFLSH: usize = 0x540B;
        const TIOCGPGRP: usize = 0x540F;
        const TIOCSPGRP: usize = 0x5410;
        const TIOCGWINSZ: usize = 0x5413;
        const TIOCSWINSZ: usize = 0x5414;
        const FIONREAD: usize = 0x541B;
        const FIONBIO: usize = 0x5421;
        const FIONCLEX: usize = 0x5450;
        const FIOCLEX: usize = 0x5451;
        const TCGETS2: usize = 0x802C_542A;
        const TCSETS2: usize = 0x402C_542B;
        const TCSETSW2: usize = 0x402C_542C;
        const TCSETSF2: usize = 0x402C_542D;
        // RTC ioctl（include/uapi/linux/rtc.h）：时间读写与软件闹钟查询/配置
        const RTC_AIE_ON: usize = 0x0000_7001;
        const RTC_AIE_OFF: usize = 0x0000_7002;
        const RTC_ALM_SET: usize = 0x4024_7007;
        const RTC_ALM_READ: usize = 0x8024_7008;
        const RTC_RD_TIME: usize = 0x8024_7009;
        const RTC_SET_TIME: usize = 0x4024_700a;
        const RTC_WKALM_SET: usize = 0x4028_700f;
        const RTC_WKALM_RD: usize = 0x8028_7010;
        // _IOR(0x12, 114, size_t)：返回块设备视图的字节数。
        const BLKGETSIZE64: usize = 0x8008_1272;
        // FS_IOC_GETFLAGS / FS_IOC_SETFLAGS：Ext4 inode 标志位（u32，如 FS_IMMUTABLE_FL/FS_APPEND_FL）
        const FS_IOC_GETFLAGS: usize = 0x8008_6601;
        const FS_IOC_SETFLAGS: usize = 0x4008_6602;

        let file = self.get(fd)?;
        // ioctl(2) 的 cmd 是 unsigned int：部分 libc（如 musl）把负的 int
        // 常量符号扩展到 64 位寄存器，比较前统一截断为 32 位
        let cmd = (cmd as u32) as usize;
        // 与 ksys_ioctl(fdget) 一致：O_PATH 描述符拒绝一切 ioctl（返回 EBADF）
        {
            let f = file.lock();
            if f.flags & 0x200000 != 0 {
                return Err(Errno::BadF);
            }
        }

        // 1. 通用 VFS 描述符命令（适用于所有非 O_PATH 描述符）
        match cmd {
            FIOCLEX => return self.set_descriptor_flags(fd, 1),
            FIONCLEX => return self.set_descriptor_flags(fd, 0),
            FIONBIO => {
                let mut raw = [0u8; 4];
                crate::mm::user_access::copy_from_user(space, arg, &mut raw)
                    .map_err(|_| Errno::Fault)?;
                let nonblock = i32::from_ne_bytes(raw) != 0;
                let mut f = file.lock();
                if nonblock {
                    f.flags |= 0x800;
                } else {
                    f.flags &= !0x800;
                }
                return Ok(0);
            }
            _ => {}
        }

        // 2. 控制台与伪终端命令（非终端一律落到后面返回 ENOTTY，保证 isatty() 准确）
        let tty_target = {
            let f = file.lock();
            match &f.kind {
                Kind::Input | Kind::Output => Some((None, false)),
                Kind::PtyMaster { pair } => Some((Some(pair.clone()), true)),
                Kind::PtySlave { pair } => Some((Some(pair.clone()), false)),
                _ => None,
            }
        };
        if let Some((pty_pair, is_master)) = tty_target {
            use super::pty::{
                Ctty, TIOCGPTLCK, TIOCGPTN, TIOCGSID, TIOCNOTTY, TIOCSCTTY, TIOCSPTLCK,
            };
            match cmd {
                TIOCGPTN if is_master => {
                    if let Some(pair) = pty_pair.as_ref() {
                        let id = pair.lock().id;
                        crate::mm::user_access::copy_to_user(space, arg, &id.to_ne_bytes())
                            .map_err(|_| Errno::Fault)?;
                        return Ok(0);
                    }
                }
                TIOCSPTLCK if is_master => {
                    if let Some(pair) = pty_pair.as_ref() {
                        let mut raw = [0u8; 4];
                        crate::mm::user_access::copy_from_user(space, arg, &mut raw)
                            .map_err(|_| Errno::Fault)?;
                        pair.lock().locked = i32::from_ne_bytes(raw) != 0;
                        return Ok(0);
                    }
                }
                TIOCGPTLCK if is_master => {
                    if let Some(pair) = pty_pair.as_ref() {
                        let locked = i32::from(pair.lock().locked);
                        crate::mm::user_access::copy_to_user(space, arg, &locked.to_ne_bytes())
                            .map_err(|_| Errno::Fault)?;
                        return Ok(0);
                    }
                }
                TCGETS => {
                    let bytes = match pty_pair.as_ref() {
                        Some(pair) => pair.lock().tty.encode_termios(),
                        None => CONSOLE_TTY.lock().encode_termios(),
                    };
                    crate::mm::user_access::copy_to_user(space, arg, &bytes)
                        .map_err(|_| Errno::Fault)?;
                    return Ok(0);
                }
                TCSETS | TCSETSW | TCSETSF => {
                    let mut raw = [0u8; 36];
                    crate::mm::user_access::copy_from_user(space, arg, &mut raw)
                        .map_err(|_| Errno::Fault)?;
                    match pty_pair.as_ref() {
                        Some(pair) => {
                            let mut p = pair.lock();
                            p.tty.apply_termios(&raw);
                            p.on_termios_updated();
                            if cmd == TCSETSF {
                                p.flush_queues(0);
                            }
                        }
                        None => CONSOLE_TTY.lock().apply_termios(&raw),
                    }
                    return Ok(0);
                }
                TCGETS2 => {
                    let bytes = match pty_pair.as_ref() {
                        Some(pair) => pair.lock().tty.encode_termios2(),
                        None => CONSOLE_TTY.lock().encode_termios2(),
                    };
                    crate::mm::user_access::copy_to_user(space, arg, &bytes)
                        .map_err(|_| Errno::Fault)?;
                    return Ok(0);
                }
                TCSETS2 | TCSETSW2 | TCSETSF2 => {
                    let mut raw = [0u8; 44];
                    crate::mm::user_access::copy_from_user(space, arg, &mut raw)
                        .map_err(|_| Errno::Fault)?;
                    match pty_pair.as_ref() {
                        Some(pair) => {
                            let mut p = pair.lock();
                            p.tty.apply_termios2(&raw);
                            p.on_termios_updated();
                            if cmd == TCSETSF2 {
                                p.flush_queues(0);
                            }
                        }
                        None => CONSOLE_TTY.lock().apply_termios2(&raw),
                    }
                    return Ok(0);
                }
                TIOCGWINSZ => {
                    let bytes = match pty_pair.as_ref() {
                        Some(pair) => pair.lock().tty.encode_winsize(),
                        None => CONSOLE_TTY.lock().encode_winsize(),
                    };
                    crate::mm::user_access::copy_to_user(space, arg, &bytes)
                        .map_err(|_| Errno::Fault)?;
                    return Ok(0);
                }
                TIOCSWINSZ => {
                    let mut raw = [0u8; 8];
                    crate::mm::user_access::copy_from_user(space, arg, &mut raw)
                        .map_err(|_| Errno::Fault)?;
                    let winch_pgrp = match pty_pair.as_ref() {
                        Some(pair) => {
                            let mut p = pair.lock();
                            let changed = p.tty.apply_winsize(&raw);
                            if changed {
                                p.tty.fg_pgrp
                            } else {
                                0
                            }
                        }
                        None => {
                            let mut c = CONSOLE_TTY.lock();
                            let changed = c.apply_winsize(&raw);
                            if changed {
                                c.fg_pgrp
                            } else {
                                0
                            }
                        }
                    };
                    super::pty::notify_winch(winch_pgrp);
                    return Ok(0);
                }
                TIOCGPGRP => {
                    let pgrp = match pty_pair.as_ref() {
                        Some(pair) => {
                            let (id, stored) = {
                                let p = pair.lock();
                                (p.id, p.tty.fg_pgrp)
                            };
                            if !is_master {
                                let ctty = crate::task::process_jobctl_info(tgid)
                                    .map_or(Ctty::None, |(_, _, c, _)| c);
                                if ctty != Ctty::Pty(id) {
                                    return Err(Errno::InappropriateIoctl);
                                }
                            }
                            stored
                        }
                        None => {
                            let stored = CONSOLE_TTY.lock().fg_pgrp;
                            if stored > 0 {
                                stored
                            } else {
                                crate::task::proc_table_identity(tgid)
                                    .map_or(tgid as i32, |(pgid, _, _)| pgid as i32)
                            }
                        }
                    };
                    crate::mm::user_access::copy_to_user(space, arg, &pgrp.to_ne_bytes())
                        .map_err(|_| Errno::Fault)?;
                    return Ok(0);
                }
                TIOCSPGRP => {
                    let mut raw = [0u8; 4];
                    crate::mm::user_access::copy_from_user(space, arg, &mut raw)
                        .map_err(|_| Errno::Fault)?;
                    let pgrp = i32::from_ne_bytes(raw);
                    if pgrp <= 0 {
                        return Err(Errno::Invalid);
                    }
                    match pty_pair.as_ref() {
                        Some(pair) => {
                            let (id, tty_session, cur_fg) = {
                                let p = pair.lock();
                                (p.id, p.tty.session, p.tty.fg_pgrp)
                            };
                            if is_master {
                                if tty_session != 0
                                    && !crate::task::pgrp_in_session(pgrp, tty_session)
                                {
                                    return Err(Errno::Perm);
                                }
                                pair.lock().tty.fg_pgrp = pgrp;
                            } else {
                                let Some((my_pgid, my_sid, my_ctty, orphaned)) =
                                    crate::task::process_jobctl_info(tgid)
                                else {
                                    return Err(Errno::InappropriateIoctl);
                                };
                                if my_ctty != Ctty::Pty(id) || tty_session != my_sid {
                                    return Err(Errno::InappropriateIoctl);
                                }
                                if !crate::task::pgrp_in_session(pgrp, my_sid) {
                                    return Err(Errno::Perm);
                                }
                                if cur_fg > 0 && my_pgid != cur_fg as usize {
                                    let sig = crate::task::signal::SIGTTOU;
                                    if !crate::task::signal_ignored_or_blocked(tgid, sig) {
                                        if orphaned {
                                            return Err(Errno::Io);
                                        }
                                        crate::task::send_pgrp_signal(my_pgid as i32, sig);
                                        return Err(Errno::Interrupted);
                                    }
                                }
                                pair.lock().tty.fg_pgrp = pgrp;
                            }
                        }
                        None => {
                            CONSOLE_TTY.lock().fg_pgrp = pgrp;
                        }
                    }
                    return Ok(0);
                }
                TIOCSCTTY if !is_master => {
                    let Some((my_pgid, my_sid, my_ctty, _)) =
                        crate::task::process_jobctl_info(tgid)
                    else {
                        return Err(Errno::Perm);
                    };
                    let target_ctty = match pty_pair.as_ref() {
                        Some(pair) => Ctty::Pty(pair.lock().id),
                        None => Ctty::Console,
                    };
                    if my_ctty == target_ctty {
                        return Ok(0);
                    }
                    if tgid as usize != my_sid || my_ctty != Ctty::None {
                        return Err(Errno::Perm);
                    }
                    let force = arg == 1 && credentials.has_cap(crate::task::CAP_SYS_ADMIN);
                    let prev_session = match pty_pair.as_ref() {
                        Some(pair) => {
                            let mut p = pair.lock();
                            if p.tty.session != 0 && p.tty.session != my_sid && !force {
                                return Err(Errno::Perm);
                            }
                            let old = p.tty.session;
                            p.tty.session = my_sid;
                            p.tty.fg_pgrp = my_pgid as i32;
                            old
                        }
                        None => {
                            let mut c = CONSOLE_TTY.lock();
                            if c.session != 0 && c.session != my_sid && !force {
                                return Err(Errno::Perm);
                            }
                            let old = c.session;
                            c.session = my_sid;
                            c.fg_pgrp = my_pgid as i32;
                            old
                        }
                    };
                    if prev_session != 0 && prev_session != my_sid {
                        crate::task::set_session_ctty(prev_session, Ctty::None);
                    }
                    crate::task::set_session_ctty(my_sid, target_ctty);
                    return Ok(0);
                }
                TIOCNOTTY if !is_master => {
                    let Some((_, my_sid, my_ctty, _)) = crate::task::process_jobctl_info(tgid)
                    else {
                        return Err(Errno::InappropriateIoctl);
                    };
                    let target_ctty = match pty_pair.as_ref() {
                        Some(pair) => Ctty::Pty(pair.lock().id),
                        None => Ctty::Console,
                    };
                    if my_ctty != target_ctty {
                        return Err(Errno::InappropriateIoctl);
                    }
                    if tgid as usize == my_sid {
                        let old_fg = match pty_pair.as_ref() {
                            Some(pair) => {
                                let mut p = pair.lock();
                                let fg = p.tty.fg_pgrp;
                                p.tty.session = 0;
                                p.tty.fg_pgrp = 0;
                                fg
                            }
                            None => {
                                let mut c = CONSOLE_TTY.lock();
                                let fg = c.fg_pgrp;
                                c.session = 0;
                                c.fg_pgrp = 0;
                                fg
                            }
                        };
                        crate::task::set_session_ctty(my_sid, Ctty::None);
                        if old_fg > 0 {
                            crate::task::send_pgrp_signal(old_fg, crate::task::signal::SIGHUP);
                            crate::task::send_pgrp_signal(old_fg, crate::task::signal::SIGCONT);
                        }
                    } else {
                        crate::task::clear_process_ctty(tgid);
                    }
                    return Ok(0);
                }
                TIOCGSID => {
                    let sid_val: i32 = match pty_pair.as_ref() {
                        Some(pair) => {
                            let (id, sess) = {
                                let p = pair.lock();
                                (p.id, p.tty.session)
                            };
                            if !is_master {
                                let ctty = crate::task::process_jobctl_info(tgid)
                                    .map_or(Ctty::None, |(_, _, c, _)| c);
                                if ctty != Ctty::Pty(id) {
                                    return Err(Errno::InappropriateIoctl);
                                }
                            }
                            if sess == 0 {
                                return Err(Errno::InappropriateIoctl);
                            }
                            sess as i32
                        }
                        None => {
                            let sess = CONSOLE_TTY.lock().session;
                            if sess > 0 {
                                sess as i32
                            } else {
                                crate::task::proc_table_identity(tgid)
                                    .map_or(tgid as i32, |(_, sid, _)| sid as i32)
                            }
                        }
                    };
                    crate::mm::user_access::copy_to_user(space, arg, &sid_val.to_ne_bytes())
                        .map_err(|_| Errno::Fault)?;
                    return Ok(0);
                }
                TCSBRK => return Ok(0),
                TCFLSH => {
                    if arg > 2 {
                        return Err(Errno::Invalid);
                    }
                    if let Some(pair) = pty_pair.as_ref() {
                        pair.lock().flush_queues(arg);
                    }
                    return Ok(0);
                }
                _ => {}
            }
        }

        let f = file.lock();
        if let (BLKGETSIZE64, Kind::DevBlk { len, .. }) = (cmd, &f.kind) {
            crate::mm::user_access::copy_to_user(space, arg, &len.to_ne_bytes())
                .map_err(|_| Errno::Fault)?;
            return Ok(0);
        }
        if cmd == FS_IOC_GETFLAGS || cmd == FS_IOC_SETFLAGS {
            let Kind::Inode { ino, .. } = &f.kind else {
                return Err(Errno::InappropriateIoctl);
            };
            if fs::vfs::is_fat(*ino) || fs::vfs::is_procfs(*ino) {
                return Err(Errno::InappropriateIoctl);
            }
            if cmd == FS_IOC_GETFLAGS {
                let flags = fs::xattr::get_inode_flags(*ino);
                crate::mm::user_access::copy_to_user(space, arg, &flags.to_ne_bytes())
                    .map_err(|_| Errno::Fault)?;
            } else {
                let mut raw = [0u8; 4];
                crate::mm::user_access::copy_from_user(space, arg, &mut raw)
                    .map_err(|_| Errno::Fault)?;
                let flags = u32::from_ne_bytes(raw);
                fs::xattr::set_inode_flags(*ino, flags)?;
            }
            return Ok(0);
        }
        if cmd == FIONREAD {
            let avail: i32 = match &f.kind {
                Kind::Input | Kind::Output => 0,
                Kind::PtyMaster { pair } => {
                    pair.lock().master_readable_bytes().min(i32::MAX as usize) as i32
                }
                Kind::PtySlave { pair } => {
                    pair.lock().slave_readable_bytes().min(i32::MAX as usize) as i32
                }
                Kind::Pipe { pipe, .. } => pipe.lock().data.len().min(i32::MAX as usize) as i32,
                Kind::Inotify { inotify, .. } => {
                    inotify.lock().queued_bytes().min(i32::MAX as usize) as i32
                }
                Kind::Inode {
                    ino,
                    directory: None,
                    ..
                } => {
                    let size = fs::stat(*ino)?.1 as usize;
                    size.saturating_sub(f.offset).min(i32::MAX as usize) as i32
                }
                _ => return Err(Errno::InappropriateIoctl),
            };
            crate::mm::user_access::copy_to_user(space, arg, &avail.to_ne_bytes())
                .map_err(|_| Errno::Fault)?;
            return Ok(0);
        }
        if !matches!(f.kind, Kind::Rtc) {
            return Err(Errno::InappropriateIoctl);
        }
        if cmd == RTC_RD_TIME {
            let Some(secs) = crate::drivers::rtc::read_utc_seconds() else {
                return Err(Errno::Io);
            };
            let tm = crate::drivers::rtc::epoch_to_tm(secs);
            let mut bytes = [0u8; 36];
            for (i, word) in tm.iter().enumerate() {
                bytes[i * 4..i * 4 + 4].copy_from_slice(&word.to_ne_bytes());
            }
            crate::mm::user_access::copy_to_user(space, arg, &bytes).map_err(|_| Errno::Fault)?;
            return Ok(0);
        }
        if cmd == RTC_SET_TIME {
            if !credentials.has_cap(crate::task::CAP_SYS_TIME) {
                return Err(Errno::Access);
            }
            let mut bytes = [0u8; 36];
            crate::mm::user_access::copy_from_user(space, arg, &mut bytes)
                .map_err(|_| Errno::Fault)?;
            let mut tm = [0i32; 9];
            for (i, word) in tm.iter_mut().enumerate() {
                *word = i32::from_ne_bytes([
                    bytes[i * 4],
                    bytes[i * 4 + 1],
                    bytes[i * 4 + 2],
                    bytes[i * 4 + 3],
                ]);
            }
            let secs = crate::drivers::rtc::tm_to_epoch(&tm).ok_or(Errno::Invalid)?;
            if !crate::drivers::rtc::write_utc_seconds(secs) {
                return Err(Errno::Io);
            }
            return Ok(0);
        }
        if cmd == RTC_AIE_ON || cmd == RTC_AIE_OFF {
            if !credentials.has_cap(crate::task::CAP_SYS_TIME) {
                return Err(Errno::Access);
            }
            crate::drivers::rtc::set_alarm_enabled(cmd == RTC_AIE_ON);
            return Ok(0);
        }
        if cmd == RTC_ALM_READ {
            let (_, _, tm) = crate::drivers::rtc::read_alarm();
            let mut bytes = [0u8; 36];
            for (i, word) in tm.iter().enumerate() {
                bytes[i * 4..i * 4 + 4].copy_from_slice(&word.to_ne_bytes());
            }
            crate::mm::user_access::copy_to_user(space, arg, &bytes).map_err(|_| Errno::Fault)?;
            return Ok(0);
        }
        if cmd == RTC_ALM_SET {
            if !credentials.has_cap(crate::task::CAP_SYS_TIME) {
                return Err(Errno::Access);
            }
            let mut bytes = [0u8; 36];
            crate::mm::user_access::copy_from_user(space, arg, &mut bytes)
                .map_err(|_| Errno::Fault)?;
            let mut tm = [0i32; 9];
            for (i, word) in tm.iter_mut().enumerate() {
                *word = i32::from_ne_bytes([
                    bytes[i * 4],
                    bytes[i * 4 + 1],
                    bytes[i * 4 + 2],
                    bytes[i * 4 + 3],
                ]);
            }
            crate::drivers::rtc::write_alarm(&tm, None).ok_or(Errno::Invalid)?;
            return Ok(0);
        }
        if cmd == RTC_WKALM_RD {
            let (enabled, pending, tm) = crate::drivers::rtc::read_alarm();
            let mut bytes = [0u8; 40];
            bytes[0] = u8::from(enabled);
            bytes[1] = u8::from(pending);
            for (i, word) in tm.iter().enumerate() {
                bytes[4 + i * 4..4 + i * 4 + 4].copy_from_slice(&word.to_ne_bytes());
            }
            crate::mm::user_access::copy_to_user(space, arg, &bytes).map_err(|_| Errno::Fault)?;
            return Ok(0);
        }
        if cmd == RTC_WKALM_SET {
            if !credentials.has_cap(crate::task::CAP_SYS_TIME) {
                return Err(Errno::Access);
            }
            let mut bytes = [0u8; 40];
            crate::mm::user_access::copy_from_user(space, arg, &mut bytes)
                .map_err(|_| Errno::Fault)?;
            let enabled = bytes[0] != 0;
            let mut tm = [0i32; 9];
            for (i, word) in tm.iter_mut().enumerate() {
                *word = i32::from_ne_bytes([
                    bytes[4 + i * 4],
                    bytes[4 + i * 4 + 1],
                    bytes[4 + i * 4 + 2],
                    bytes[4 + i * 4 + 3],
                ]);
            }
            crate::drivers::rtc::write_alarm(&tm, Some(enabled)).ok_or(Errno::Invalid)?;
            return Ok(0);
        }
        Err(Errno::InappropriateIoctl)
    }

    /// 打开 /dev/misc/rtc：RTC 查询设备，ioctl(RTC_RD_TIME) 读时间。
    pub(crate) fn open_rtc(&mut self, flags: usize, cloexec: bool) -> Result<usize, Errno> {
        self.open_special(Kind::Rtc, flags, cloexec)
    }

    /// 打开 /dev 下注册的块设备节点：通用块访问（读/写按分区边界）。
    pub(crate) fn open_devblk(
        &mut self,
        disk: usize,
        part: usize,
        start: usize,
        len: u64,
        flags: usize,
        cloexec: bool,
    ) -> Result<usize, Errno> {
        if flags & 0x10000 != 0 {
            return Err(Errno::NotDir);
        }
        if flags & 0xc00 != 0 {
            // O_APPEND|O_DIRECT 未支持（块访问按 offset 语义）
            return Err(Errno::Invalid);
        }
        if flags & 3 != 0 {
            fs::check_raw_disk_write(disk)?;
        }
        let file = OpenFile {
            ofd_id: next_ofd_id(),
            kind: Kind::DevBlk {
                disk,
                start,
                len,
                rdev: (254 << 8) | (((disk << 4) | part) as u64),
            },
            offset: 0,
            flags: flags & !OPEN_CREATION_FLAGS,
        };
        self.install(fs::try_arc(Mutex::new(file))?, cloexec)
    }

    /// 打开无数据的字符设备（flags 只保留打开方式，无创建位）。
    fn open_special(&mut self, kind: Kind, flags: usize, cloexec: bool) -> Result<usize, Errno> {
        if flags & 0x10000 != 0 {
            return Err(Errno::NotDir);
        }
        let file = OpenFile {
            ofd_id: next_ofd_id(),
            kind,
            offset: 0,
            flags: flags & !OPEN_CREATION_FLAGS,
        };
        self.install(fs::try_arc(Mutex::new(file))?, cloexec)
    }

    /// 为阻塞读写的 fd 选择精确等待原因（管道/eventfd/套接字定向唤醒，timerfd 挂接硬件到期）。
    pub(crate) fn wait_reason_for_fd(&self, fd: usize) -> crate::task::WaitReason {
        let Ok(handle) = self.get(fd) else {
            return crate::task::WaitReason::Pipe;
        };
        let file = handle.lock();
        match &file.kind {
            Kind::Pipe { id, .. } | Kind::EventFd { id, .. } | Kind::Inotify { id, .. } => {
                crate::task::WaitReason::PipeId(*id)
            }
            Kind::Socket(id) => crate::task::WaitReason::PipeId(id.wake_id()),
            Kind::PtyMaster { pair } => crate::task::WaitReason::PipeId(pair.lock().wake_master),
            Kind::PtySlave { pair } => crate::task::WaitReason::PipeId(pair.lock().wake_slave),
            Kind::TimerFd { id, tfd } => match tfd.lock().next_deadline() {
                Some(d) => crate::task::WaitReason::Poll {
                    watch: crate::task::PollWatch::single(*id),
                    deadline: Some(d),
                },
                None => crate::task::WaitReason::PipeId(*id),
            },
            _ => crate::task::WaitReason::Pipe,
        }
    }

    /// 创建管道两端，安装失败时回收已安装的 FD。
    /// Linux commit 086e774a57fb：非特权用户（无 CAP_SYS_RESOURCE）新建管道的初始容量不得超过 `/proc/sys/fs/pipe-max-size`。
    pub(crate) fn pipe(&mut self, flags: usize, privileged: bool) -> Result<(usize, usize), Errno> {
        let mut data = VecDeque::new();
        data.try_reserve(4096).map_err(|_| Errno::NoMem)?;
        let id = NEXT_PIPE_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        let capacity = if privileged {
            PIPE_CAPACITY
        } else {
            PIPE_CAPACITY
                .min(super::procfs::pipe_max_size_limit())
                .max(4096)
        };
        let pipe = fs::try_arc(Mutex::new(Pipe {
            data,
            capacity,
            readers: 1,
            writers: 1,
            event_gen: 1,
            fifo_ino: None,
            opening_readers: Vec::new(),
            opening_writers: Vec::new(),
            read_waiters: false,
            write_waiters: false,
            poll_watched: false,
        }))?;
        let r = fs::try_arc(Mutex::new(OpenFile {
            ofd_id: next_ofd_id(),
            kind: Kind::Pipe {
                id,
                pipe: pipe.clone(),
                reading: true,
                writing: false,
                ino: None,
            },
            offset: 0,
            flags: flags & 0x800,
        }))?;
        let w = fs::try_arc(Mutex::new(OpenFile {
            ofd_id: next_ofd_id(),
            kind: Kind::Pipe {
                id,
                pipe,
                reading: false,
                writing: true,
                ino: None,
            },
            offset: 0,
            flags: (flags & 0x800) | 1,
        }))?;
        let rfd = self.install(r, flags & 0x80000 != 0)?;
        let wfd = match self.install(w, flags & 0x80000 != 0) {
            Ok(fd) => fd,
            Err(e) => {
                self.fds.lock()[rfd] = None;
                return Err(e);
            }
        };
        Ok((rfd, wfd))
    }

    /// 打开命名管道（FIFO，fifo(7) 语义）：支持 O_RDONLY、O_WRONLY、O_RDWR 与 O_NONBLOCK。
    pub(crate) fn open_fifo(
        &mut self,
        ino: u32,
        flags: usize,
        cloexec: bool,
        tgid: u32,
    ) -> Result<usize, Errno> {
        let acc = flags & 3;
        let nonblock = flags & 0x800 != 0;
        let (id, pipe) = {
            let mut fifos = FIFOS.lock();
            if let Some(entry) = fifos.iter().find(|e| e.ino == ino) {
                (entry.id, entry.pipe.clone())
            } else {
                let mut data = VecDeque::new();
                data.try_reserve(4096).map_err(|_| Errno::NoMem)?;
                let id = NEXT_PIPE_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                let pipe = fs::try_arc(Mutex::new(Pipe {
                    data,
                    capacity: PIPE_CAPACITY,
                    readers: 0,
                    writers: 0,
                    event_gen: 1,
                    fifo_ino: Some(ino),
                    opening_readers: Vec::new(),
                    opening_writers: Vec::new(),
                    read_waiters: false,
                    write_waiters: false,
                    poll_watched: false,
                }))?;
                fifos.try_reserve(1).map_err(|_| Errno::NoMem)?;
                fifos.push(FifoEntry {
                    ino,
                    id,
                    pipe: pipe.clone(),
                });
                (id, pipe)
            }
        };

        let (reading, writing) = {
            let mut p = pipe.lock();
            match acc {
                2 => {
                    p.opening_readers.retain(|&x| x != tgid);
                    p.opening_writers.retain(|&x| x != tgid);
                    p.readers += 1;
                    p.writers += 1;
                    (true, true)
                }
                0 => {
                    if nonblock || p.writers > 0 || !p.opening_writers.is_empty() {
                        p.opening_readers.retain(|&x| x != tgid);
                        p.readers += 1;
                        (true, false)
                    } else {
                        if !p.opening_readers.contains(&tgid) {
                            p.opening_readers.try_reserve(1).map_err(|_| Errno::NoMem)?;
                            p.opening_readers.push(tgid);
                        }
                        return Err(Errno::WouldBlock);
                    }
                }
                1 => {
                    if p.readers == 0 && p.opening_readers.is_empty() {
                        if nonblock {
                            let empty = p.writers == 0 && p.opening_writers.is_empty();
                            drop(p);
                            if empty {
                                let mut fifos = FIFOS.lock();
                                fifos.retain(|e| {
                                    if e.ino != ino {
                                        return true;
                                    }
                                    let q = e.pipe.lock();
                                    q.readers > 0
                                        || q.writers > 0
                                        || !q.opening_readers.is_empty()
                                        || !q.opening_writers.is_empty()
                                });
                            }
                            return Err(Errno::NxIo);
                        }
                        if !p.opening_writers.contains(&tgid) {
                            p.opening_writers.try_reserve(1).map_err(|_| Errno::NoMem)?;
                            p.opening_writers.push(tgid);
                        }
                        return Err(Errno::WouldBlock);
                    }
                    p.opening_writers.retain(|&x| x != tgid);
                    p.writers += 1;
                    p.event_gen = p.event_gen.wrapping_add(1);
                    (false, true)
                }
                _ => return Err(Errno::Invalid),
            }
        };

        crate::task::sched::request_pipe_wake();
        crate::task::sched::request_pipe_id_wake(id);
        if let Err(e) = fs::retain(ino) {
            let mut p = pipe.lock();
            if reading {
                p.readers = p.readers.saturating_sub(1);
            }
            if writing {
                p.writers = p.writers.saturating_sub(1);
            }
            return Err(e);
        }
        let file = fs::try_arc(Mutex::new(OpenFile {
            ofd_id: next_ofd_id(),
            kind: Kind::Pipe {
                id,
                pipe,
                reading,
                writing,
                ino: Some(ino),
            },
            offset: 0,
            flags: flags & !OPEN_CREATION_FLAGS,
        }))?;
        self.install(file, cloexec)
    }

    /// 若 `fd` 指向管道或套接字，返回当前是否有可读数据（供 splice/tee 选择精确等待目标）。
    pub(crate) fn has_readable_data(&self, fd: usize) -> bool {
        let Ok(handle) = self.get(fd) else {
            return false;
        };
        let f = handle.lock();
        match &f.kind {
            Kind::Pipe { pipe, .. } => {
                let p = pipe.lock();
                !p.data.is_empty() || p.writers == 0
            }
            Kind::Socket(id) => crate::net::poll_events(*id, 0x01) != 0,
            _ => true,
        }
    }

    /// 将新创建的套接字句柄安装到 FD 表（默认 O_RDWR，按需置 O_NONBLOCK/FD_CLOEXEC）。
    /// 安装失败时自动关闭套接字句柄，避免泄漏。
    pub(crate) fn open_socket(
        &mut self,
        id: crate::net::SocketId,
        nonblock: bool,
        cloexec: bool,
    ) -> Result<usize, Errno> {
        let flags = 2 | if nonblock { 0x800 } else { 0 };
        let file = match fs::try_arc(Mutex::new(OpenFile {
            ofd_id: next_ofd_id(),
            kind: Kind::Socket(id),
            offset: 0,
            flags,
        })) {
            Ok(f) => f,
            Err(e) => {
                crate::net::close(id);
                return Err(e);
            }
        };
        // 若 install 失败，file 被 drop，OpenFile::drop 自动调用 net::close(id)。
        self.install(file, cloexec)
    }

    /// 查询 FD 对应的套接字句柄与当前 O_NONBLOCK 状态；非套接字返回 ENOTSOCK。
    pub(crate) fn socket_id(&self, fd: usize) -> Result<(crate::net::SocketId, bool), Errno> {
        let handle = self.get(fd)?;
        let f = handle.lock();
        match f.kind {
            Kind::Socket(id) => Ok((id, f.flags & 0x800 != 0)),
            _ => Err(Errno::NotSock),
        }
    }

    /// eventfd2(2)：创建事件计数器描述符。
    pub(crate) fn open_eventfd(&mut self, initval: u32, flags: usize) -> Result<usize, Errno> {
        use super::event::{EventFd, EFD_CLOEXEC, EFD_NONBLOCK, EFD_SEMAPHORE};
        if flags & !(EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC) != 0 {
            return Err(Errno::Invalid);
        }
        let id = NEXT_PIPE_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        let efd = fs::try_arc(Mutex::new(EventFd::new(
            id,
            initval,
            flags & EFD_SEMAPHORE != 0,
        )))?;
        let file_flags = 2 | if flags & EFD_NONBLOCK != 0 { 0x800 } else { 0 };
        let file = fs::try_arc(Mutex::new(OpenFile {
            ofd_id: next_ofd_id(),
            kind: Kind::EventFd { id, efd },
            offset: 0,
            flags: file_flags,
        }))?;
        self.install(file, flags & EFD_CLOEXEC != 0)
    }

    /// timerfd_create(2)：创建定时器描述符。
    pub(crate) fn open_timerfd(&mut self, clockid: i32, flags: usize) -> Result<usize, Errno> {
        use super::event::{TimerFd, TFD_CLOEXEC, TFD_NONBLOCK};
        if flags & !(TFD_NONBLOCK | TFD_CLOEXEC) != 0 {
            return Err(Errno::Invalid);
        }
        let id = NEXT_PIPE_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        let tfd = fs::try_arc(Mutex::new(TimerFd::new(id, clockid)?))?;
        let file_flags = 2 | if flags & TFD_NONBLOCK != 0 { 0x800 } else { 0 };
        let file = fs::try_arc(Mutex::new(OpenFile {
            ofd_id: next_ofd_id(),
            kind: Kind::TimerFd { id, tfd },
            offset: 0,
            flags: file_flags,
        }))?;
        self.install(file, flags & TFD_CLOEXEC != 0)
    }

    /// timerfd_settime(2)：设置或撤防定时器并返回旧值。
    pub(crate) fn timerfd_settime(
        &self,
        fd: usize,
        flags: usize,
        interval: core::time::Duration,
        value: core::time::Duration,
    ) -> Result<(core::time::Duration, core::time::Duration), Errno> {
        let handle = self.get(fd)?;
        let f = handle.lock();
        let Kind::TimerFd { tfd, .. } = &f.kind else {
            return Err(Errno::Invalid);
        };
        let res = tfd.lock().settime(flags, interval, value);
        res
    }

    /// timerfd_gettime(2)：查询当前周期与剩余时间。
    pub(crate) fn timerfd_gettime(
        &self,
        fd: usize,
    ) -> Result<(core::time::Duration, core::time::Duration), Errno> {
        let handle = self.get(fd)?;
        let f = handle.lock();
        let Kind::TimerFd { tfd, .. } = &f.kind else {
            return Err(Errno::Invalid);
        };
        let res = tfd.lock().gettime();
        Ok(res)
    }

    /// epoll_create1(2)：创建 epoll 实例描述符。
    pub(crate) fn open_epoll(&mut self, flags: usize) -> Result<usize, Errno> {
        use super::event::{EpollInstance, EPOLL_CLOEXEC};
        if flags & !EPOLL_CLOEXEC != 0 {
            return Err(Errno::Invalid);
        }
        let ep = fs::try_arc(Mutex::new(EpollInstance::new()))?;
        let file = fs::try_arc(Mutex::new(OpenFile {
            ofd_id: next_ofd_id(),
            kind: Kind::Epoll(ep),
            offset: 0,
            flags: 2,
        }))?;
        self.install(file, flags & EPOLL_CLOEXEC != 0)
    }

    /// 安装 pidfd_open(2) 进程描述符（按 Linux 强制设置 FD_CLOEXEC）。
    pub(crate) fn open_pidfd(
        &mut self,
        state: Arc<crate::task::PidFdState>,
        nonblock: bool,
    ) -> Result<usize, Errno> {
        let file = fs::try_arc(Mutex::new(OpenFile {
            ofd_id: next_ofd_id(),
            kind: Kind::PidFd(state),
            offset: 0,
            flags: 2 | if nonblock { 0x800 } else { 0 },
        }))?;
        self.install(file, true)
    }

    /// 安装 POSIX 消息队列描述符（按 Linux mq_open(2) 强制设置 FD_CLOEXEC）。
    pub(crate) fn open_mqueue(
        &mut self,
        queue: Arc<Mutex<crate::ipc::mqueue::PosixMQueue>>,
        flags: usize,
    ) -> Result<usize, Errno> {
        let file = fs::try_arc(Mutex::new(OpenFile {
            ofd_id: next_ofd_id(),
            kind: Kind::MQueue(queue),
            offset: 0,
            flags,
        }))?;
        self.install(file, true)
    }

    /// 查询 FD 对应的 pidfd 状态与 O_NONBLOCK 标志；FD 未打开返回 EBADF，非 pidfd 返回 Ok(None)。
    pub(crate) fn pidfd_info(
        &self,
        fd: usize,
    ) -> Result<Option<(Arc<crate::task::PidFdState>, bool)>, Errno> {
        let handle = self.get(fd)?;
        let f = handle.lock();
        match &f.kind {
            Kind::PidFd(state) => Ok(Some((state.clone(), f.flags & 0x800 != 0))),
            _ => Ok(None),
        }
    }

    /// 若 FD 指向 `/proc/<pid>` 或 `/proc/self` 目录，返回对应 pid（供 pidfd_send_signal 兼容 Linux 5.1 语义）。
    pub(crate) fn proc_pid_dir(
        &self,
        fd: usize,
        caller_tgid: usize,
    ) -> Result<Option<usize>, Errno> {
        let handle = self.get(fd)?;
        let f = handle.lock();
        match f.kind {
            Kind::Inode { ino, .. } if ino == super::procfs::SELF_DIR => Ok(Some(caller_tgid)),
            Kind::Inode { ino, .. } => match super::procfs::pid_ino_parts(ino) {
                Some((pid, 0)) => Ok(Some(pid as usize)),
                _ => Ok(None),
            },
            _ => Ok(None),
        }
    }

    /// 取得 POSIX 消息队列句柄与底层队列对象；非队列描述符返回 EBADF。
    pub(crate) fn mqueue_handle(
        &self,
        fd: usize,
    ) -> Result<(Handle, Arc<Mutex<crate::ipc::mqueue::PosixMQueue>>), Errno> {
        let handle = self.get(fd)?;
        let queue = {
            let f = handle.lock();
            match &f.kind {
                Kind::MQueue(q) => q.clone(),
                _ => return Err(Errno::BadF),
            }
        };
        Ok((handle, queue))
    }

    /// epoll_ctl(2)：向 epoll 实例增、改、删目标描述符。
    pub(crate) fn epoll_ctl(
        &self,
        epfd: usize,
        op: i32,
        fd: usize,
        event: Option<(u32, u64)>,
    ) -> Result<(), Errno> {
        use super::event::{EpollInstance, EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD};
        let ep_handle = self.get(epfd)?;
        let target_handle = self.get(fd)?;
        if epfd == fd || Arc::ptr_eq(&ep_handle, &target_handle) {
            return Err(Errno::Invalid);
        }
        let ep = {
            let f = ep_handle.lock();
            f.epoll_instance().ok_or(Errno::Invalid)?
        };
        let (supported, target_ep) = {
            let tf = target_handle.lock();
            (tf.epoll_supported(), tf.epoll_instance())
        };
        if !supported {
            return Err(Errno::Perm);
        }
        match op {
            EPOLL_CTL_ADD => {
                let (events, data) = event.ok_or(Errno::Fault)?;
                if let Some(ref child_ep) = target_ep {
                    EpollInstance::check_nesting(&ep, child_ep)?;
                }
                ep.lock()
                    .add(&ep, fd, &target_handle, events, data, target_ep.as_ref())
            }
            EPOLL_CTL_MOD => {
                let (events, data) = event.ok_or(Errno::Fault)?;
                ep.lock().modify(fd, &target_handle, events, data)
            }
            EPOLL_CTL_DEL => ep.lock().delete(
                Arc::as_ptr(&ep) as usize,
                fd,
                &target_handle,
                target_ep.as_ref(),
            ),
            _ => Err(Errno::Invalid),
        }
    }

    /// signalfd4(2)：创建新 signalfd（fd == -1）或更新已有 signalfd 的掩码与标志。
    pub(crate) fn open_or_update_signalfd(
        &mut self,
        fd: i32,
        mask: u64,
        nonblock: bool,
        cloexec: bool,
    ) -> Result<usize, Errno> {
        if fd == -1 {
            let file_flags = 2 | if nonblock { 0x800 } else { 0 };
            let file = fs::try_arc(Mutex::new(OpenFile {
                ofd_id: next_ofd_id(),
                kind: Kind::SignalFd { mask, event_gen: 1 },
                offset: 0,
                flags: file_flags,
            }))?;
            return self.install(file, cloexec);
        }
        if fd < 0 {
            return Err(Errno::BadF);
        }
        let idx = fd as usize;
        let handle = self.get(idx)?;
        {
            let mut f = handle.lock();
            let Kind::SignalFd {
                mask: cur_mask,
                event_gen,
            } = &mut f.kind
            else {
                return Err(Errno::Invalid);
            };
            *cur_mask = mask;
            *event_gen = event_gen.wrapping_add(1);
            if nonblock {
                f.flags |= 0x800;
            } else {
                f.flags &= !0x800;
            }
        }
        if cloexec {
            let _ = self.set_descriptor_flags(idx, 1);
        }
        Ok(idx)
    }

    /// 若 `fd` 为 signalfd，返回 `(监听掩码, 是否非阻塞)` 并可选递增版本号。
    pub(crate) fn signalfd_info(&self, fd: usize) -> Option<(u64, bool)> {
        let handle = self.get(fd).ok()?;
        let f = handle.lock();
        match f.kind {
            Kind::SignalFd { mask, .. } => Some((mask, f.flags & 0x800 != 0)),
            _ => None,
        }
    }

    /// 消费 signalfd 信号后递增其边沿版本号。
    pub(crate) fn bump_signalfd_gen(&self, fd: usize) {
        if let Ok(handle) = self.get(fd) {
            let mut f = handle.lock();
            if let Kind::SignalFd { event_gen, .. } = &mut f.kind {
                *event_gen = event_gen.wrapping_add(1);
            }
        }
    }

    /// 采集 epoll 实例当前就绪事件、最早武装 timerfd 到期时刻及唤醒订阅集。
    pub(crate) fn epoll_collect(
        &self,
        epfd: usize,
        maxevents: usize,
        pending_signals: u64,
    ) -> Result<
        (
            Vec<u8>,
            usize,
            Option<core::time::Duration>,
            crate::task::PollWatch,
        ),
        Errno,
    > {
        let ep_handle = self.get(epfd)?;
        let ep = {
            let f = ep_handle.lock();
            f.epoll_instance().ok_or(Errno::Invalid)?
        };
        let mut guard = ep.lock();
        guard.collect_ready(maxevents, 0, pending_signals)
    }

    /// inotify_init1(2)：创建文件事件监控实例描述符（O_RDONLY，按需置 O_NONBLOCK/FD_CLOEXEC）。
    pub(crate) fn open_inotify(&mut self, flags: usize) -> Result<usize, Errno> {
        use super::inotify::{InotifyInstance, IN_CLOEXEC, IN_NONBLOCK};
        if flags & !(IN_NONBLOCK | IN_CLOEXEC) != 0 {
            return Err(Errno::Invalid);
        }
        let id = NEXT_PIPE_ID.fetch_add(1, Ordering::Relaxed);
        let inotify = InotifyInstance::create(id)?;
        let file_flags = if flags & IN_NONBLOCK != 0 { 0x800 } else { 0 };
        let file = fs::try_arc(Mutex::new(OpenFile {
            ofd_id: next_ofd_id(),
            kind: Kind::Inotify { id, inotify },
            offset: 0,
            flags: file_flags,
        }))?;
        self.install(file, flags & IN_CLOEXEC != 0)
    }

    /// inotify_add_watch(2)：解析目标路径并向 inotify 实例添加或更新监控项。
    pub(crate) fn inotify_add_watch(
        &self,
        fd: usize,
        pathname: &str,
        mask: u32,
        credentials: &crate::task::Credentials,
    ) -> Result<usize, Errno> {
        use super::inotify::{InotifyInstance, IN_DONT_FOLLOW, IN_ONLYDIR};
        let handle = self.get(fd)?;
        let inotify = {
            let f = handle.lock();
            match &f.kind {
                Kind::Inotify { inotify, .. } => inotify.clone(),
                _ => return Err(Errno::Invalid),
            }
        };
        InotifyInstance::validate_mask(mask)?;
        let follow = (mask & IN_DONT_FOLLOW == 0) || pathname.ends_with('/');
        let info = self.query((-100isize) as usize, pathname, false, follow)?;
        let is_dir = info.mode & 0xf000 == 0x4000;
        if ((mask & IN_ONLYDIR != 0) || pathname.ends_with('/')) && !is_dir {
            return Err(Errno::NotDir);
        }
        if credentials.euid != 0 {
            let bit = if credentials.euid == info.uid {
                0o400
            } else if credentials.egid == info.gid || credentials.groups.contains(&info.gid) {
                0o040
            } else {
                0o004
            };
            if info.mode & bit == 0 {
                return Err(Errno::Access);
            }
        }
        let wd = inotify.lock().add_watch(info.ino as u32, is_dir, mask)?;
        Ok(wd as usize)
    }

    /// inotify_rm_watch(2)：移除指定 watch descriptor 并入队 IN_IGNORED。
    pub(crate) fn inotify_rm_watch(&self, fd: usize, wd: i32) -> Result<usize, Errno> {
        let handle = self.get(fd)?;
        let inotify = {
            let f = handle.lock();
            match &f.kind {
                Kind::Inotify { inotify, .. } => inotify.clone(),
                _ => return Err(Errno::Invalid),
            }
        };
        inotify.lock().rm_watch(wd)?;
        Ok(0)
    }
}

/// 确认路径存在且为目录。
fn directory(path: &str) -> Result<(), Errno> {
    if fs::stat(fs::lookup(path)?)?.0 & 0xf000 != 0x4000 {
        return Err(Errno::NotDir);
    }
    Ok(())
}

impl OpenFile {
    /// 按可写 FD 调整普通文件长度，不改变共享文件偏移；其他对象返回 EINVAL。
    pub(crate) fn truncate(&self, length: u64) -> Result<(), Errno> {
        if self.flags & 0x200000 != 0 {
            return Err(Errno::BadF);
        }
        if self.flags & 3 == 0 {
            return Err(Errno::Invalid);
        }
        match self.kind {
            Kind::Inode { ino, .. } if fs::stat(ino)?.0 & 0xf000 == 0x8000 => {
                fs::truncate(ino, length)
            }
            _ => Err(Errno::Invalid),
        }
    }

    /// 查询共享的访问模式和文件状态标志。
    pub(crate) fn status_flags(&self) -> usize {
        self.flags
    }

    /// 返回本打开文件描述（OFD）的全局唯一标识号。
    pub(crate) fn ofd_id(&self) -> u64 {
        self.ofd_id
    }

    /// 返回本打开文件对应的文件锁对象键。
    pub(crate) fn lock_key(&self) -> u64 {
        match &self.kind {
            Kind::Inode { ino, .. } => u64::from(*ino),
            Kind::Pipe { id, .. } => (1u64 << 62) | *id,
            Kind::Socket(id) => (2u64 << 62) | id.wake_id(),
            Kind::DevNull => (3u64 << 62) | 1,
            Kind::DevZero => (3u64 << 62) | 2,
            Kind::DevRandom { urandom } => (3u64 << 62) | if *urandom { 3 } else { 4 },
            Kind::Rtc => (3u64 << 62) | 5,
            Kind::DevBlk { disk, start, .. } => {
                (4u64 << 62) | ((*disk as u64) << 40) | ((*start as u64) & 0xffff_ffff)
            }
            _ => (3u64 << 62) | self.ofd_id,
        }
    }

    /// 返回用于 fcntl 锁 SEEK_END 计算的文件长度。
    pub(crate) fn lock_file_size(&self) -> Result<u64, Errno> {
        match &self.kind {
            Kind::Inode { ino, .. } => Ok(fs::stat(*ino)?.1),
            Kind::ProcText { text, .. } => Ok(text.len() as u64),
            Kind::DevBlk { len, .. } => Ok(*len),
            _ => Ok(0),
        }
    }

    /// 查询管道当前容量（fcntl F_GETPIPE_SZ）；非管道返回 EINVAL。
    pub(crate) fn pipe_size(&self) -> Result<usize, Errno> {
        match &self.kind {
            Kind::Pipe { pipe, .. } => Ok(pipe.lock().capacity),
            _ => Err(Errno::Invalid),
        }
    }

    /// 调整管道容量（fcntl F_SETPIPE_SZ）；按页向上取整，小于当前积压字节数返回 EBUSY。
    /// 非特权进程不得超过 `/proc/sys/fs/pipe-max-size`（返回 EPERM）。
    pub(crate) fn set_pipe_size(&self, requested: usize, privileged: bool) -> Result<usize, Errno> {
        let Kind::Pipe { id, pipe, .. } = &self.kind else {
            return Err(Errno::Invalid);
        };
        let req_i32 = requested as u32 as i32;
        if req_i32 < 0 {
            return Err(Errno::Invalid);
        }
        let req = (req_i32 as usize).max(4096);
        let rounded = req.next_power_of_two().max(4096);
        if rounded > 16 * 1024 * 1024
            || (!privileged && rounded > super::procfs::pipe_max_size_limit())
        {
            return Err(Errno::Perm);
        }
        let mut p = pipe.lock();
        if rounded < p.data.len() {
            return Err(Errno::Busy);
        }
        p.capacity = rounded;
        crate::task::sched::request_pipe_id_wake(*id);
        Ok(rounded)
    }

    /// 若本打开对象是 `/proc/self/fd` 目录快照，返回其 FD 列表。
    pub(crate) fn proc_fd_entries(&self) -> Option<&[usize]> {
        match &self.kind {
            Kind::ProcFdDir(entries) => Some(entries),
            _ => None,
        }
    }

    /// 若本打开对象是 `/dev/pts` 目录快照，返回活跃从端编号列表。
    pub(crate) fn pts_dir_entries(&self) -> Option<&[u32]> {
        match &self.kind {
            Kind::PtsDir(entries) => Some(entries),
            _ => None,
        }
    }

    /// 若本打开对象为 PTY 从端，返回 `(pty_id, session, fg_pgrp, tostop)` 供锁外作业控制检查。
    pub(crate) fn pty_slave_jobctl_info(&self) -> Option<(u32, usize, i32, bool)> {
        if let Kind::PtySlave { pair } = &self.kind {
            let p = pair.lock();
            Some((
                p.id,
                p.tty.session,
                p.tty.fg_pgrp,
                p.tty.c_lflag & super::pty::TOSTOP != 0,
            ))
        } else {
            None
        }
    }

    /// 取出 PTY 主端写入行规程产生的待投递前台组信号（调用方在释放所有锁后投递）。
    pub(crate) fn take_pending_tty_sig(&self) -> Option<(i32, u8)> {
        if let Kind::PtyMaster { pair } = &self.kind {
            pair.lock().take_pending_sig()
        } else {
            None
        }
    }

    /// 返回打开对象用于异步 I/O (`O_ASYNC`/`SIGIO`) 订阅的唤醒键。
    pub(crate) fn async_wake_id(&self) -> Option<u64> {
        match &self.kind {
            Kind::Pipe { id, .. }
            | Kind::EventFd { id, .. }
            | Kind::TimerFd { id, .. }
            | Kind::Inotify { id, .. } => Some(*id),
            Kind::Socket(id) => Some(id.wake_id()),
            Kind::PtyMaster { pair } => Some(pair.lock().wake_master),
            Kind::PtySlave { pair } => Some(pair.lock().wake_slave),
            _ => None,
        }
    }

    /// 读写完成后返回需要通知对端的异步 I/O 事件 `(wake_id, si_code, band)`（锁外触发）。
    pub(crate) fn async_io_event(&self, reading: bool) -> Option<(u64, i32, i64)> {
        use super::fasync::{BAND_IN, BAND_OUT, POLL_IN, POLL_OUT};
        match &self.kind {
            Kind::Pipe { id, .. } => Some(if reading {
                (*id, POLL_OUT, BAND_OUT)
            } else {
                (*id, POLL_IN, BAND_IN)
            }),
            Kind::EventFd { id, .. } => (!reading).then_some((*id, POLL_IN, BAND_IN)),
            Kind::PtyMaster { pair } => {
                let ws = pair.lock().wake_slave;
                Some(if reading {
                    (ws, POLL_OUT, BAND_OUT)
                } else {
                    (ws, POLL_IN, BAND_IN)
                })
            }
            Kind::PtySlave { pair } => {
                let wm = pair.lock().wake_master;
                Some(if reading {
                    (wm, POLL_OUT, BAND_OUT)
                } else {
                    (wm, POLL_IN, BAND_IN)
                })
            }
            _ => None,
        }
    }

    /// 更新共享的追加、非阻塞与异步通知标志；未实现的可变标志返回 EOPNOTSUPP。
    pub(crate) fn set_status_flags(&mut self, flags: usize) -> Result<usize, Errno> {
        self.set_status_flags_with_fd(flags, -1)
    }

    /// 更新共享文件状态标志并同步 `O_ASYNC` 登记表（记录 fd 提示供 `si_fd` 使用）。
    pub(crate) fn set_status_flags_with_fd(
        &mut self,
        flags: usize,
        fd_hint: i32,
    ) -> Result<usize, Errno> {
        if flags & (0x4000 | 0x40000) != 0 {
            return Err(Errno::NotSupported);
        }
        let mutable = 0x400 | 0x800 | super::fasync::O_ASYNC;
        let next = (self.flags & !mutable) | (flags & mutable);
        let enabled = next & super::fasync::O_ASYNC != 0;
        super::fasync::set_enabled(self.ofd_id, self.async_wake_id(), enabled, fd_hint)?;
        self.flags = next;
        Ok(0)
    }

    /// 同步普通文件/目录对应的底层 inode；O_PATH 返回 EBADF，管道/FIFO/套接字/虚拟节点返回 EINVAL。
    pub(crate) fn sync_inode(&self) -> Result<(), Errno> {
        if self.flags & 0x200000 != 0 {
            return Err(Errno::BadF);
        }
        match self.kind {
            Kind::Inode { ino, .. } if !super::procfs::is_virtual_ino(ino) => {
                #[cfg(not(feature = "rsext4-readonly"))]
                {
                    fs::sync_inode(ino)?;
                }
                Ok(())
            }
            _ => Err(Errno::Invalid),
        }
    }

    /// sync_file_range(2) 校验并按需同步底层 inode；管道/FIFO/套接字/字符设备返回 ESPIPE。
    pub(crate) fn sync_file_range(&self, do_sync: bool) -> Result<(), Errno> {
        if self.flags & 0x200000 != 0 {
            return Err(Errno::BadF);
        }
        match self.kind {
            Kind::Inode { ino, .. } if !super::procfs::is_virtual_ino(ino) => {
                if do_sync {
                    #[cfg(not(feature = "rsext4-readonly"))]
                    {
                        let _ = fs::sync_inode(ino);
                    }
                }
                Ok(())
            }
            Kind::DevBlk { .. } => Ok(()),
            _ => Err(Errno::SeekPipe),
        }
    }

    /// 是否支持 preadv2/pwritev2 的 RWF_NOWAIT（对应 Linux FMODE_NOWAIT：普通文件与块设备支持，管道/套接字不支持）。
    pub(crate) fn supports_nowait(&self) -> bool {
        matches!(
            self.kind,
            Kind::Inode {
                directory: None,
                ..
            } | Kind::DevBlk { .. }
        )
    }

    /// 是否指向普通文件 inode 且需要落盘（供 pwritev2 RWF_DSYNC/RWF_SYNC 使用）。
    pub(crate) fn sync_if_inode(&self) {
        if let Kind::Inode { ino, .. } = self.kind {
            if !super::procfs::is_virtual_ino(ino) {
                #[cfg(not(feature = "rsext4-readonly"))]
                {
                    let _ = fs::sync_inode(ino);
                }
            }
        }
    }

    /// 获取 inode；没有后端 inode 的对象返回 EINVAL。
    pub(crate) fn inode(&self) -> Result<u32, Errno> {
        match self.kind {
            Kind::Inode { ino, .. } | Kind::Pipe { ino: Some(ino), .. } => Ok(ino),
            _ => Err(Errno::Invalid),
        }
    }

    fn directory_path(&self) -> Result<String, Errno> {
        match &self.kind {
            Kind::Inode {
                directory: Some(dir),
                ..
            } => dir.path(),
            Kind::PtsDir(_) => string("/dev/pts"),
            _ => Err(Errno::NotDir),
        }
    }

    /// 目录仍可查询 inode，但已经不再属于名字空间。
    pub(crate) fn detached_directory(&self) -> bool {
        matches!(&self.kind, Kind::Inode { directory: Some(dir), .. }
            if dir.detached.load(Ordering::Acquire))
    }

    /// 获取目录 inode，其他对象返回 ENOTDIR。
    pub(crate) fn directory(&self) -> Result<u32, Errno> {
        match self.kind {
            Kind::Inode { ino, .. } if fs::stat(ino)?.0 & 0xf000 == 0x4000 => Ok(ino),
            _ => Err(Errno::NotDir),
        }
    }

    /// 更新打开 inode 的访问和修改时间；匿名管道与控制台返回 EOPNOTSUPP。
    pub(crate) fn update_times(
        &self,
        times: [fs::TimeUpdate; 2],
        times_was_null: bool,
        credentials: &crate::task::Credentials,
    ) -> Result<(), Errno> {
        match self.kind {
            Kind::Inode { ino, .. } | Kind::Pipe { ino: Some(ino), .. } => {
                fs::update_times(ino, times, times_was_null, credentials)
            }
            _ => Err(Errno::NotSupported),
        }
    }

    /// 查询打开对象所属文件系统的统计信息；匿名管道、控制台与其他虚拟描述符返回对应虚拟文件系统快照。
    pub(crate) fn filesystem_stats(&self) -> Result<fs::FileSystemStats, Errno> {
        const TMPFS_MAGIC: u64 = 0x0102_1994;
        const PROC_SUPER_MAGIC: u64 = 0x9fa0;
        const PIPEFS_MAGIC: u64 = 0x5049_5045;
        const SOCKFS_MAGIC: u64 = 0x534f_434b;
        const ANON_INODE_FS_MAGIC: u64 = 0x0904_1934;
        const MQUEUE_MAGIC: u64 = 0x1980_0202;
        const DEVPTS_SUPER_MAGIC: u64 = 0x1cd1;

        match self.kind {
            Kind::Inode { ino, .. } | Kind::Pipe { ino: Some(ino), .. } => {
                fs::filesystem_stats(ino)
            }
            Kind::Pipe { ino: None, .. } => Ok(fs::simple_filesystem_stats(PIPEFS_MAGIC)),
            Kind::Input
            | Kind::Output
            | Kind::DevNull
            | Kind::DevZero
            | Kind::DevRandom { .. }
            | Kind::Rtc
            | Kind::DevBlk { .. } => Ok(fs::simple_filesystem_stats(TMPFS_MAGIC)),
            Kind::PtyMaster { .. } | Kind::PtySlave { .. } | Kind::PtsDir(_) => {
                Ok(fs::simple_filesystem_stats(DEVPTS_SUPER_MAGIC))
            }
            Kind::ProcText { .. }
            | Kind::ProcFdDir(_)
            | Kind::ProcSysctl { .. }
            | Kind::ProcMqSysctl(_)
            | Kind::ProcKeySysctl(_)
            | Kind::ProcShmSysctl(_)
            | Kind::ProcGeneralSysctl(_) => Ok(fs::simple_filesystem_stats(PROC_SUPER_MAGIC)),
            Kind::Socket(_) => Ok(fs::simple_filesystem_stats(SOCKFS_MAGIC)),
            Kind::EventFd { .. }
            | Kind::TimerFd { .. }
            | Kind::Epoll(_)
            | Kind::Inotify { .. }
            | Kind::SignalFd { .. }
            | Kind::PidFd(_) => Ok(fs::simple_filesystem_stats(ANON_INODE_FS_MAGIC)),
            Kind::MQueue(_) => Ok(fs::simple_filesystem_stats(MQUEUE_MAGIC)),
        }
    }

    /// 返回打开对象的属性快照；管道与控制台提供合成属性。
    pub(crate) fn metadata(&self) -> Result<fs::Metadata, Errno> {
        match &self.kind {
            Kind::DevNull => Ok(super::procfs::null_metadata()),
            Kind::DevZero => Ok(super::procfs::zero_metadata()),
            Kind::DevRandom { urandom } => Ok(super::procfs::random_metadata(*urandom)),
            Kind::DevBlk { rdev, .. } => Ok(fs::Metadata {
                ino: super::procfs::DEVBLK.into(),
                rdev: *rdev,
                mode: 0o060600,
                links: 1,
                block_size: 4096,
                ..Default::default()
            }),
            Kind::Inode { ino, .. } => {
                // procfs 虚拟节点（/proc、/dev/*、pid 派生）无后端 inode
                // 元数据，直接按统一 stat 结果合成
                if super::procfs::is_virtual_ino(*ino) {
                    let (mode, size, links, _) = fs::stat(*ino)?;
                    return Ok(fs::Metadata {
                        ino: *ino as u64,
                        mode,
                        links: u32::from(links),
                        size,
                        block_size: 4096,
                        ..Default::default()
                    });
                }
                fs::metadata::metadata(*ino)
            }
            Kind::Pipe { ino: Some(ino), .. } => fs::metadata::metadata(*ino),
            Kind::ProcFdDir(_) => Ok(fs::Metadata {
                ino: super::procfs::SELF_FD_DIR as u64,
                mode: 0o040555,
                links: 2,
                block_size: 4096,
                ..Default::default()
            }),
            Kind::ProcSysctl { text, .. } => Ok(fs::Metadata {
                ino: super::procfs::MEMINFO as u64,
                mode: 0o100644,
                links: 1,
                size: text.len() as u64,
                block_size: 4096,
                ..Default::default()
            }),
            Kind::ProcText { ino, text } => Ok(fs::Metadata {
                ino: u64::from(*ino),
                mode: 0o100444,
                links: 1,
                size: text.len() as u64,
                block_size: 4096,
                ..Default::default()
            }),
            Kind::Socket(_) => Ok(fs::Metadata {
                mode: 0o140777,
                links: 1,
                block_size: 4096,
                ..Default::default()
            }),
            Kind::EventFd { .. }
            | Kind::TimerFd { .. }
            | Kind::Epoll(_)
            | Kind::Inotify { .. }
            | Kind::SignalFd { .. }
            | Kind::PidFd(_) => Ok(fs::Metadata {
                mode: 0o000600,
                links: 1,
                block_size: 4096,
                ..Default::default()
            }),
            Kind::MQueue(q) => {
                let (mode, size) = q.lock().stat_info();
                Ok(fs::Metadata {
                    mode,
                    links: 1,
                    size,
                    block_size: 4096,
                    ..Default::default()
                })
            }
            Kind::ProcMqSysctl(field) => {
                let len = alloc::format!("{}\n", crate::ipc::mqueue::read_sysctl(*field)).len();
                Ok(fs::Metadata {
                    mode: 0o100644,
                    links: 1,
                    size: len as u64,
                    block_size: 4096,
                    ..Default::default()
                })
            }
            Kind::ProcKeySysctl(field) => {
                let len = alloc::format!("{}\n", crate::task::keyring::read_sysctl(*field)).len();
                Ok(fs::Metadata {
                    mode: 0o100644,
                    links: 1,
                    size: len as u64,
                    block_size: 4096,
                    ..Default::default()
                })
            }
            Kind::ProcShmSysctl(field) => {
                let len = alloc::format!("{}\n", crate::mm::shm::read_sysctl(*field)).len();
                Ok(fs::Metadata {
                    mode: 0o100644,
                    links: 1,
                    size: len as u64,
                    block_size: 4096,
                    ..Default::default()
                })
            }
            Kind::ProcGeneralSysctl(field) => {
                let len = alloc::format!("{}\n", field.read()).len();
                Ok(fs::Metadata {
                    mode: 0o100644,
                    links: 1,
                    size: len as u64,
                    block_size: 4096,
                    ..Default::default()
                })
            }
            Kind::PtyMaster { .. } => Ok(super::pty::char_dev_metadata(0x00ff_f001, 5, 2)),
            Kind::PtySlave { pair } => {
                let id = pair.lock().id;
                Ok(super::pty::char_dev_metadata(
                    0x00ff_f100 + u64::from(id),
                    136,
                    u64::from(id),
                ))
            }
            Kind::PtsDir(_) => Ok(super::pty::pts_dir_metadata()),
            _ => Ok(fs::Metadata {
                mode: (if matches!(&self.kind, Kind::Pipe { .. }) {
                    0x1000
                } else {
                    0x2000
                }) | 0o666,
                links: 1,
                block_size: 4096,
                ..Default::default()
            }),
        }
    }

    /// 返回共享的文件或目录偏移。
    pub(crate) fn offset(&self) -> usize {
        self.offset
    }

    /// 提交调用方已经完成的目录续读位置。
    pub(crate) fn set_offset(&mut self, offset: usize) {
        self.offset = offset;
    }

    /// 依据打开模式检查读写权限，失败返回 EBADF（含 O_PATH）。
    pub(crate) fn check_access(&self, reading: bool) -> Result<(), Errno> {
        if self.flags & 0x200000 != 0
            || (reading && self.flags & 3 == 1)
            || (!reading && self.flags & 3 == 0)
        {
            return Err(Errno::BadF);
        }
        Ok(())
    }

    /// 是否指向目录打开对象。
    pub(crate) fn is_directory(&self) -> bool {
        matches!(
            self.kind,
            Kind::Inode {
                directory: Some(_),
                ..
            } | Kind::ProcFdDir(_)
                | Kind::PtsDir(_)
        )
    }

    fn check_type(&self, first: bool) -> Result<(), Errno> {
        if first
            && matches!(
                self.kind,
                Kind::Inode {
                    directory: Some(_),
                    ..
                } | Kind::ProcFdDir(_)
                    | Kind::PtsDir(_)
            )
        {
            return Err(Errno::IsDir);
        }
        Ok(())
    }

    /// 从起点、当前位置或文件末尾调整偏移；管道返回 ESPIPE。
    pub(crate) fn seek(&mut self, delta: isize, whence: usize) -> Result<usize, Errno> {
        if self.flags & 0x200000 != 0 {
            return Err(Errno::BadF);
        }
        let base = match &self.kind {
            Kind::DevZero | Kind::DevRandom { .. } if whence <= 4 => return Ok(0),
            Kind::DevZero | Kind::DevRandom { .. } => return Err(Errno::Invalid),
            Kind::Inode { ino, .. } => match whence {
                0 => 0,
                1 => self.offset,
                2 => fs::stat(*ino)?.1 as usize,
                _ => return Err(Errno::Invalid),
            },
            Kind::ProcText { text, .. } | Kind::ProcSysctl { text, .. } => match whence {
                0 => 0,
                1 => self.offset,
                2 => text.len(),
                _ => return Err(Errno::Invalid),
            },
            Kind::ProcMqSysctl(field) => match whence {
                0 => 0,
                1 => self.offset,
                2 => alloc::format!("{}\n", crate::ipc::mqueue::read_sysctl(*field)).len(),
                _ => return Err(Errno::Invalid),
            },
            Kind::ProcKeySysctl(field) => match whence {
                0 => 0,
                1 => self.offset,
                2 => alloc::format!("{}\n", crate::task::keyring::read_sysctl(*field)).len(),
                _ => return Err(Errno::Invalid),
            },
            Kind::ProcShmSysctl(field) => match whence {
                0 => 0,
                1 => self.offset,
                2 => alloc::format!("{}\n", crate::mm::shm::read_sysctl(*field)).len(),
                _ => return Err(Errno::Invalid),
            },
            Kind::ProcGeneralSysctl(field) => match whence {
                0 => 0,
                1 => self.offset,
                2 => alloc::format!("{}\n", field.read()).len(),
                _ => return Err(Errno::Invalid),
            },
            Kind::DevNull | Kind::Rtc => match whence {
                0 => 0,
                1 => self.offset,
                2 => 0,
                _ => return Err(Errno::Invalid),
            },
            Kind::DevBlk { len, .. } => match whence {
                0 => 0usize,
                1 => self.offset,
                2 => *len as usize,
                _ => return Err(Errno::Invalid),
            },
            _ => return Err(Errno::SeekPipe),
        };
        let offset = base as i128 + delta as i128;
        if offset < 0 || offset > isize::MAX as i128 {
            return Err(Errno::Invalid);
        }
        self.offset = offset as usize;
        Ok(self.offset)
    }

    /// 零字节读写前置检查：eventfd/timerfd/epoll/signalfd/pidfd/inotify 拒绝不合法零长读写并报 EINVAL。
    pub(crate) fn check_zero_rw(&self, reading: bool) -> Result<usize, Errno> {
        match &self.kind {
            Kind::EventFd { .. }
            | Kind::TimerFd { .. }
            | Kind::Epoll(_)
            | Kind::SignalFd { .. }
            | Kind::PidFd(_) => Err(Errno::Invalid),
            Kind::Inotify { inotify, .. } => {
                if !reading {
                    Err(Errno::Invalid)
                } else if inotify.lock().is_empty() {
                    Err(nonblock_or_wait(self.flags))
                } else {
                    Err(Errno::Invalid)
                }
            }
            _ => Ok(0),
        }
    }

    pub(super) fn epoll_instance(&self) -> Option<Arc<Mutex<super::event::EpollInstance>>> {
        match &self.kind {
            Kind::Epoll(ep) => Some(ep.clone()),
            _ => None,
        }
    }

    fn epoll_supported(&self) -> bool {
        matches!(
            self.kind,
            Kind::Pipe { .. }
                | Kind::Socket(_)
                | Kind::EventFd { .. }
                | Kind::TimerFd { .. }
                | Kind::Epoll(_)
                | Kind::Inotify { .. }
                | Kind::SignalFd { .. }
                | Kind::PidFd(_)
                | Kind::MQueue(_)
                | Kind::Input
                | Kind::Output
                | Kind::PtyMaster { .. }
                | Kind::PtySlave { .. }
        )
    }

    pub(super) fn event_gen(&mut self) -> u64 {
        match &self.kind {
            Kind::Pipe { pipe, .. } => pipe.lock().event_gen,
            Kind::EventFd { efd, .. } => efd.lock().event_gen(),
            Kind::TimerFd { tfd, .. } => tfd.lock().event_gen(),
            Kind::Inotify { inotify, .. } => inotify.lock().event_gen(),
            Kind::SignalFd { event_gen, .. } => *event_gen,
            Kind::PidFd(state) => state.event_gen(),
            Kind::MQueue(q) => q.lock().event_gen(),
            Kind::PtyMaster { pair } | Kind::PtySlave { pair } => pair.lock().event_gen,
            _ => 0,
        }
    }

    pub(super) fn timer_deadline(&mut self, depth: usize) -> Option<core::time::Duration> {
        match &self.kind {
            Kind::TimerFd { tfd, .. } => tfd.lock().next_deadline(),
            Kind::Epoll(ep) => ep.lock().earliest_timer_deadline(depth),
            _ => None,
        }
    }

    /// 若为管道或命名管道，返回其管道实例号。
    pub(crate) fn pipe_id(&self) -> Option<u64> {
        match &self.kind {
            Kind::Pipe { id, .. } => Some(*id),
            _ => None,
        }
    }

    /// 若为管道或命名管道且非 O_PATH，返回 `(可读, 可写)`（供 vmsplice 判定传输方向）。
    pub(crate) fn pipe_rw_mode(&self) -> Option<(bool, bool)> {
        if self.flags & 0x200000 != 0 {
            return None;
        }
        match self.kind {
            Kind::Pipe {
                reading, writing, ..
            } => Some((reading, writing)),
            _ => None,
        }
    }

    /// 是否为套接字打开对象。
    pub(crate) fn is_socket(&self) -> bool {
        matches!(self.kind, Kind::Socket(_))
    }

    /// 是否为已连接的套接字打开对象（供 splice 校验）。
    pub(crate) fn is_connected_socket(&self) -> bool {
        match &self.kind {
            Kind::Socket(id) => crate::net::is_connected(*id),
            _ => false,
        }
    }

    /// 是否为普通文件 inode（非目录、非管道、非套接字、非设备）。
    pub(crate) fn is_regular_file(&self) -> Result<bool, Errno> {
        match &self.kind {
            Kind::Inode {
                ino,
                directory: None,
                ..
            } => Ok(fs::stat(*ino)?.0 & 0xf000 == 0x8000),
            _ => Ok(false),
        }
    }

    /// 返回管道剩余可写空间；无读端返回 EPIPE，无空间返回 EAGAIN/WouldBlock。
    pub(crate) fn pipe_writable_space(&self, nonblock: bool) -> Result<usize, Errno> {
        let Kind::Pipe { pipe, .. } = &self.kind else {
            return Err(Errno::Invalid);
        };
        let p = pipe.lock();
        if p.readers == 0 {
            return Err(Errno::Pipe);
        }
        let avail = p.capacity.saturating_sub(p.data.len());
        if avail == 0 {
            return if nonblock || self.flags & 0x800 != 0 {
                Err(Errno::Again)
            } else {
                Err(Errno::WouldBlock)
            };
        }
        Ok(avail)
    }

    /// 按显式 nonblock 标志从套接字读入内核缓冲区（供 splice 使用）。
    pub(crate) fn read_socket_into(&self, dst: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        let Kind::Socket(id) = &self.kind else {
            return Err(Errno::Invalid);
        };
        let nb = nonblock || self.flags & 0x800 != 0;
        crate::net::recvfrom(*id, dst, 0, nb, |bytes, _| Ok(bytes.len()))
    }

    /// 按显式 nonblock 标志向套接字写入内核缓冲区（供 splice 使用）。
    pub(crate) fn write_socket_from(&self, data: &[u8], nonblock: bool) -> Result<usize, Errno> {
        let Kind::Socket(id) = &self.kind else {
            return Err(Errno::Invalid);
        };
        let nb = nonblock || self.flags & 0x800 != 0;
        crate::net::sendto(*id, data, 0, None, nb)
    }

    /// 按显式 nonblock 标志从指定偏移只看不消费地读取管道内容（供 splice/tee 使用）。
    pub(crate) fn peek_pipe_into(
        &self,
        skip: usize,
        dst: &mut [u8],
        nonblock: bool,
    ) -> Result<usize, Errno> {
        let Kind::Pipe { pipe, .. } = &self.kind else {
            return Err(Errno::Invalid);
        };
        let p = pipe.lock();
        if p.data.len() <= skip {
            return if skip > 0 || p.writers == 0 {
                Ok(0)
            } else if nonblock || self.flags & 0x800 != 0 {
                Err(Errno::Again)
            } else {
                Err(Errno::WouldBlock)
            };
        }
        let avail = p.data.len() - skip;
        let count = dst.len().min(avail);
        let (first, second) = p.data.as_slices();
        if skip < first.len() {
            let take_first = count.min(first.len() - skip);
            dst[..take_first].copy_from_slice(&first[skip..skip + take_first]);
            if take_first < count {
                dst[take_first..count].copy_from_slice(&second[..count - take_first]);
            }
        } else {
            let s = skip - first.len();
            dst[..count].copy_from_slice(&second[s..s + count]);
        }
        Ok(count)
    }

    /// 消费管道前端已成功搬运的字节并唤醒写端（供 pipe->pipe splice 使用）。
    pub(crate) fn consume_pipe(&self, count: usize) {
        if count == 0 {
            return;
        }
        if let Kind::Pipe { id, pipe, .. } = &self.kind {
            let mut p = pipe.lock();
            let take = count.min(p.data.len());
            p.data.drain(..take);
            if take > 0 {
                p.event_gen = p.event_gen.wrapping_add(1);
            }
            crate::task::sched::request_pipe_id_wake(*id);
        }
    }

    /// 按显式 nonblock 标志向管道写入字节（供 splice/tee 使用）。
    pub(crate) fn write_pipe_from(&self, data: &[u8], nonblock: bool) -> Result<usize, Errno> {
        let Kind::Pipe { id, pipe, .. } = &self.kind else {
            return Err(Errno::Invalid);
        };
        let mut p = pipe.lock();
        if p.readers == 0 {
            return Err(Errno::Pipe);
        }
        let avail = p.capacity.saturating_sub(p.data.len());
        let need = if data.len() <= 4096 { data.len() } else { 1 };
        if avail < need {
            p.write_waiters = true;
            return if nonblock || self.flags & 0x800 != 0 {
                Err(Errno::Again)
            } else {
                Err(Errno::WouldBlock)
            };
        }
        let was_empty = p.data.is_empty();
        let n = data.len().min(avail);
        p.data.try_reserve(n).map_err(|_| Errno::NoMem)?;
        p.data.extend(&data[..n]);
        if n > 0 {
            p.event_gen = p.event_gen.wrapping_add(1);
        }
        if was_empty || p.read_waiters || p.poll_watched {
            p.read_waiters = false;
            crate::task::sched::request_pipe_id_wake(*id);
        }
        Ok(n)
    }
    /// 将一段内容直接读入调用方提供的内核缓冲区（供 sendfile 等内核态搬运使用）。
    pub(crate) fn read_into_buf(
        &mut self,
        offset: Option<usize>,
        dst: &mut [u8],
        first: bool,
    ) -> Result<usize, Errno> {
        if let Kind::ProcText { text, .. } = &self.kind {
            let start = offset.unwrap_or(self.offset);
            let bytes = text.as_bytes().get(start..).unwrap_or(&[]);
            let count = dst.len().min(bytes.len());
            dst[..count].copy_from_slice(&bytes[..count]);
            if offset.is_none() {
                self.offset = self.offset.checked_add(count).ok_or(Errno::Invalid)?;
            }
            return Ok(count);
        }
        if let Some(off) = offset {
            self.read_at(off, dst, first, |b| Ok(b.len()))
        } else {
            self.read_chunk(dst, first, |b| Ok(b.len()))
        }
    }

    /// 读取一块内核缓冲区；交付成功后才消费管道数据或推进偏移。
    /// first 指示本次读取的首块；交付函数返回实际写入用户缓冲区的长度。
    pub(crate) fn read_chunk(
        &mut self,
        data: &mut [u8],
        first: bool,
        deliver: impl FnOnce(&[u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno> {
        self.check_type(first)?;
        match &self.kind {
            Kind::Input => Ok(0),
            Kind::Pipe { id, pipe, .. } => {
                let mut p = pipe.lock();
                if p.data.is_empty() {
                    return if p.writers == 0 {
                        Ok(0)
                    } else {
                        p.read_waiters = true;
                        Err(nonblock_or_wait(self.flags))
                    };
                }
                let prev_avail = p.capacity.saturating_sub(p.data.len());
                let count = data.len().min(p.data.len());
                let (first, second) = p.data.as_slices();
                // 首段足以覆盖请求长度时直接零拷贝交付，避免大块管道读的双重搬运。
                let delivered = if first.len() >= count {
                    deliver(&first[..count])?
                } else {
                    let take_first = count.min(first.len());
                    data[..take_first].copy_from_slice(&first[..take_first]);
                    data[take_first..count].copy_from_slice(&second[..count - take_first]);
                    deliver(&data[..count])?
                };
                if delivered > count {
                    return Err(Errno::Invalid);
                }
                p.data.drain(..delivered);
                if delivered > 0 {
                    p.event_gen = p.event_gen.wrapping_add(1);
                    if p.write_waiters || p.poll_watched || prev_avail < 4096 {
                        p.write_waiters = false;
                        crate::task::sched::request_pipe_id_wake(*id);
                    }
                }
                Ok(delivered)
            }
            Kind::EventFd { efd, .. } => {
                if data.len() < 8 {
                    return Err(Errno::Invalid);
                }
                efd.lock().read(self.flags & 0x800 != 0, deliver)
            }
            Kind::TimerFd { tfd, .. } => {
                if data.len() < 8 {
                    return Err(Errno::Invalid);
                }
                tfd.lock().read(self.flags & 0x800 != 0, deliver)
            }
            Kind::Epoll(_) | Kind::SignalFd { .. } | Kind::PidFd(_) => Err(Errno::Invalid),
            Kind::Inotify { inotify, .. } => {
                inotify.lock().read(data, self.flags & 0x800 != 0, deliver)
            }
            Kind::DevNull | Kind::Rtc => Ok(0),
            Kind::DevZero | Kind::DevRandom { .. } => self.read_at(0, data, false, deliver),
            Kind::ProcText { text, .. } | Kind::ProcSysctl { text, .. } => {
                let bytes = text.as_bytes().get(self.offset..).unwrap_or(&[]);
                let count = data.len().min(bytes.len());
                let delivered = deliver(&bytes[..count])?;
                if delivered > count {
                    return Err(Errno::Invalid);
                }
                self.offset = self.offset.checked_add(delivered).ok_or(Errno::Invalid)?;
                Ok(delivered)
            }
            Kind::ProcMqSysctl(field) => {
                let text = alloc::format!("{}\n", crate::ipc::mqueue::read_sysctl(*field));
                let bytes = text.as_bytes().get(self.offset..).unwrap_or(&[]);
                let count = data.len().min(bytes.len());
                let delivered = deliver(&bytes[..count])?;
                if delivered > count {
                    return Err(Errno::Invalid);
                }
                self.offset = self.offset.checked_add(delivered).ok_or(Errno::Invalid)?;
                Ok(delivered)
            }
            Kind::ProcKeySysctl(field) => {
                let text = alloc::format!("{}\n", crate::task::keyring::read_sysctl(*field));
                let bytes = text.as_bytes().get(self.offset..).unwrap_or(&[]);
                let count = data.len().min(bytes.len());
                let delivered = deliver(&bytes[..count])?;
                if delivered > count {
                    return Err(Errno::Invalid);
                }
                self.offset = self.offset.checked_add(delivered).ok_or(Errno::Invalid)?;
                Ok(delivered)
            }
            Kind::ProcShmSysctl(field) => {
                let text = alloc::format!("{}\n", crate::mm::shm::read_sysctl(*field));
                let bytes = text.as_bytes().get(self.offset..).unwrap_or(&[]);
                let count = data.len().min(bytes.len());
                let delivered = deliver(&bytes[..count])?;
                if delivered > count {
                    return Err(Errno::Invalid);
                }
                self.offset = self.offset.checked_add(delivered).ok_or(Errno::Invalid)?;
                Ok(delivered)
            }
            Kind::ProcGeneralSysctl(field) => {
                let text = alloc::format!("{}\n", field.read());
                let bytes = text.as_bytes().get(self.offset..).unwrap_or(&[]);
                let count = data.len().min(bytes.len());
                let delivered = deliver(&bytes[..count])?;
                if delivered > count {
                    return Err(Errno::Invalid);
                }
                self.offset = self.offset.checked_add(delivered).ok_or(Errno::Invalid)?;
                Ok(delivered)
            }
            Kind::Inode { .. } | Kind::DevBlk { .. } => {
                let count = self.read_at(self.offset, data, false, deliver)?;
                self.offset = self.offset.checked_add(count).ok_or(Errno::Invalid)?;
                Ok(count)
            }
            Kind::Socket(id) => {
                let nonblock = self.flags & 0x800 != 0;
                crate::net::recvfrom(*id, data, 0, nonblock, |bytes, _| deliver(bytes))
            }
            Kind::PtyMaster { pair } => {
                let nonblock = self.flags & 0x800 != 0;
                pair.lock().read_master(data, nonblock, deliver)
            }
            Kind::PtySlave { pair } => {
                let nonblock = self.flags & 0x800 != 0;
                pair.lock().read_slave(data, nonblock, deliver)
            }
            _ => Err(Errno::BadF),
        }
    }

    /// 若为套接字描述符，返回 `(SocketId, nonblock)` 供 `read`/`write` 零中间缓冲快路径使用。
    pub(crate) fn socket_info(&self) -> Option<(crate::net::SocketId, bool)> {
        match &self.kind {
            Kind::Socket(id) => Some((*id, self.flags & 0x800 != 0)),
            _ => None,
        }
    }

    /// 单缓冲读零中间缓冲直通快路径（覆盖常规文件页缓存/tmpfs 及管道环形双段）：
    /// 仅当目标用户页均已常驻可写且数据在内存中就绪时生效，避免 64 KiB `IO_SCRATCH` 二次拷贝；
    /// 未命中或用户页需缺页时返回 `Ok(None)` 回退标准缓冲路径。
    pub(crate) fn try_read_direct_to_user(
        &mut self,
        space: &crate::mm::address_space::UserAddressSpace,
        vaddr: usize,
        len: usize,
        position: Option<usize>,
    ) -> Result<Option<usize>, Errno> {
        self.check_type(true)?;
        match &self.kind {
            Kind::Inode { ino, path, .. } => {
                let ino = *ino;
                let off = position.unwrap_or(self.offset);
                let Some(count) = fs::try_read_to_user(ino, off, len, space, vaddr)? else {
                    return Ok(None);
                };
                if position.is_none() {
                    self.offset = self.offset.checked_add(count).ok_or(Errno::Invalid)?;
                }
                if count > 0 && fs::inotify::has_watches() {
                    fs::inotify::notify_path_event(
                        ino,
                        path.as_str(),
                        false,
                        fs::inotify::IN_ACCESS,
                    );
                }
                Ok(Some(count))
            }
            Kind::Pipe { id, pipe, .. } if position.is_none() => {
                let mut p = pipe.lock();
                if p.data.is_empty() {
                    return if p.writers == 0 {
                        Ok(Some(0))
                    } else {
                        p.read_waiters = true;
                        Err(nonblock_or_wait(self.flags))
                    };
                }
                let prev_avail = p.capacity.saturating_sub(p.data.len());
                let count = len.min(p.data.len());
                let Some(mut writer) =
                    crate::mm::user_access::UserWriter::try_prepare_resident(space, vaddr, count)
                else {
                    return Ok(None);
                };
                let (first, second) = p.data.as_slices();
                let take_first = count.min(first.len());
                if take_first > 0 {
                    writer
                        .write_slice(&first[..take_first])
                        .map_err(|_| Errno::Fault)?;
                }
                if count > take_first {
                    writer
                        .write_slice(&second[..count - take_first])
                        .map_err(|_| Errno::Fault)?;
                }
                p.data.drain(..count);
                if count > 0 {
                    p.event_gen = p.event_gen.wrapping_add(1);
                    if p.write_waiters || p.poll_watched || prev_avail < 4096 {
                        p.write_waiters = false;
                        crate::task::sched::request_pipe_id_wake(*id);
                    }
                }
                Ok(Some(count))
            }
            _ => Ok(None),
        }
    }

    /// 是否为阻塞模式的管道/命名管道（大块写满时需挂起等待直至写完请求长度）。
    pub(crate) fn is_blocking_pipe(&self) -> bool {
        matches!(self.kind, Kind::Pipe { .. }) && (self.flags & 0x800 == 0)
    }

    /// 预检管道是否可写（无读端返回 EPIPE，当前空间不足返回 WouldBlock/Again）。
    pub(crate) fn check_pipe_writable(
        &self,
        need_bytes: usize,
        atomic_pipe: bool,
    ) -> Result<(), Errno> {
        let Kind::Pipe { pipe, .. } = &self.kind else {
            return Ok(());
        };
        let p = pipe.lock();
        if p.readers == 0 {
            return Err(Errno::Pipe);
        }
        let avail = p.capacity.saturating_sub(p.data.len());
        let need = if atomic_pipe {
            need_bytes.min(4096).min(p.capacity)
        } else {
            1
        };
        if avail < need {
            return Err(nonblock_or_wait(self.flags));
        }
        Ok(())
    }

    /// 写入一块内核缓冲区；首块检查类型，追加模式逐块取得文件末尾。
    /// 空间不足返回等待或 EAGAIN，无读者的管道返回 EPIPE，超出 RLIMIT_FSIZE 返回 EFBIG。
    pub(crate) fn write_chunk(
        &mut self,
        data: &[u8],
        first: bool,
        fsize_limit: u64,
    ) -> Result<usize, Errno> {
        self.write_chunk_mode(data, first, data.len() <= 4096, fsize_limit)
    }

    /// 按指定管道原子模式写入一块内核缓冲区；`atomic_pipe` 为真时要求单次容下整块（≤ PIPE_BUF）。
    pub(crate) fn write_chunk_mode(
        &mut self,
        data: &[u8],
        first: bool,
        atomic_pipe: bool,
        fsize_limit: u64,
    ) -> Result<usize, Errno> {
        self.check_type(first)?;
        match &self.kind {
            Kind::DevNull | Kind::DevZero | Kind::DevRandom { .. } => Ok(data.len()),
            Kind::Output => {
                use polyhal::debug_console::DebugConsole;
                for &b in data {
                    DebugConsole::putchar(b);
                }
                Ok(data.len())
            }
            Kind::Pipe { id, pipe, .. } => {
                let mut p = pipe.lock();
                if p.readers == 0 {
                    return Err(Errno::Pipe);
                }
                let avail = p.capacity.saturating_sub(p.data.len());
                // 仅当整次 write 请求不超过 PIPE_BUF(4096) 时要求原子写入；更大请求按空闲空间递增写入。
                let need = if atomic_pipe && data.len() <= 4096.min(p.capacity) {
                    data.len()
                } else {
                    1
                };
                if avail < need {
                    p.write_waiters = true;
                    return Err(nonblock_or_wait(self.flags));
                }
                let was_empty = p.data.is_empty();
                let count = data.len().min(avail);
                p.data.try_reserve(count).map_err(|_| Errno::NoMem)?;
                p.data.extend(&data[..count]);
                if count > 0 {
                    p.event_gen = p.event_gen.wrapping_add(1);
                }
                if was_empty || p.read_waiters || p.poll_watched {
                    p.read_waiters = false;
                    crate::task::sched::request_pipe_id_wake(*id);
                }
                Ok(count)
            }
            Kind::EventFd { efd, .. } => efd.lock().write(data, self.flags & 0x800 != 0),
            Kind::TimerFd { .. }
            | Kind::Epoll(_)
            | Kind::Inotify { .. }
            | Kind::SignalFd { .. }
            | Kind::PidFd(_) => Err(Errno::Invalid),
            Kind::Socket(id) => {
                let nonblock = self.flags & 0x800 != 0;
                crate::net::sendto(*id, data, 0, None, nonblock)
            }
            Kind::PtyMaster { pair } => {
                let nonblock = self.flags & 0x800 != 0;
                let (written, _) = pair.lock().write_master(data, nonblock)?;
                Ok(written)
            }
            Kind::PtySlave { pair } => {
                let nonblock = self.flags & 0x800 != 0;
                pair.lock().write_slave(data, nonblock)
            }
            Kind::DevBlk { .. } => {
                let count = self.write_at(self.offset, data, false, u64::MAX)?;
                self.offset = self.offset.checked_add(count).ok_or(Errno::Invalid)?;
                Ok(count)
            }
            Kind::Inode { ino, path, .. } => {
                let offset = if self.flags & 0x400 != 0 {
                    fs::stat(*ino)?.1 as usize
                } else {
                    self.offset
                };
                let allowed = clamp_fsize(offset, data.len(), fsize_limit)?;
                let count = fs::write(*ino, offset, &data[..allowed])?;
                self.offset = offset.checked_add(count).ok_or(Errno::Invalid)?;
                if count > 0 && fs::inotify::has_watches() {
                    fs::inotify::notify_path_event(*ino, path, false, fs::inotify::IN_MODIFY);
                }
                Ok(count)
            }
            Kind::ProcSysctl { kind, .. } => {
                kind.parse_and_set(data)?;
                let updated = kind.format().ok();
                if let Some(new_text) = updated {
                    if let Kind::ProcSysctl { text, .. } = &mut self.kind {
                        *text = new_text;
                    }
                }
                Ok(data.len())
            }
            Kind::ProcMqSysctl(field) => {
                let text = core::str::from_utf8(data).map_err(|_| Errno::Invalid)?;
                let val: usize = text.trim().parse().map_err(|_| Errno::Invalid)?;
                crate::ipc::mqueue::write_sysctl(*field, val)?;
                self.offset = self.offset.saturating_add(data.len());
                Ok(data.len())
            }
            Kind::ProcKeySysctl(field) => {
                let text = core::str::from_utf8(data).map_err(|_| Errno::Invalid)?;
                let val: usize = text.trim().parse().map_err(|_| Errno::Invalid)?;
                crate::task::keyring::write_sysctl(*field, val)?;
                self.offset = self.offset.saturating_add(data.len());
                Ok(data.len())
            }
            Kind::ProcShmSysctl(field) => {
                let text = core::str::from_utf8(data).map_err(|_| Errno::Invalid)?;
                let val: usize = text.trim().parse().map_err(|_| Errno::Invalid)?;
                crate::mm::shm::write_sysctl(*field, val)?;
                self.offset = self.offset.saturating_add(data.len());
                Ok(data.len())
            }
            Kind::ProcGeneralSysctl(field) => {
                let text = core::str::from_utf8(data).map_err(|_| Errno::Invalid)?;
                let val: usize = text.trim().parse().map_err(|_| Errno::Invalid)?;
                field.write(val)?;
                self.offset = self.offset.saturating_add(data.len());
                Ok(data.len())
            }
            _ => Err(Errno::BadF),
        }
    }

    /// 定位 I/O 只接受支持偏移的对象；流式对象返回 ESPIPE。
    pub(crate) fn check_positioned(&self) -> Result<(), Errno> {
        match self.kind {
            Kind::Inode { .. }
            | Kind::ProcText { .. }
            | Kind::DevNull
            | Kind::DevZero
            | Kind::DevRandom { .. }
            | Kind::DevBlk { .. } => Ok(()),
            _ => Err(Errno::SeekPipe),
        }
    }

    /// 从给定位置读取并交付，返回已交付长度；不改变共享偏移。
    pub(crate) fn read_at(
        &self,
        offset: usize,
        data: &mut [u8],
        first: bool,
        deliver: impl FnOnce(&[u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno> {
        self.check_type(first)?;
        if matches!(self.kind, Kind::DevNull) {
            return Ok(0);
        }
        if matches!(self.kind, Kind::DevRandom { .. }) {
            if !crate::entropy::ready() || !crate::entropy::fill_random(data) {
                return Err(Errno::Again);
            }
            let delivered = deliver(data)?;
            return if delivered <= data.len() {
                Ok(delivered)
            } else {
                Err(Errno::Invalid)
            };
        }
        if matches!(self.kind, Kind::DevZero) {
            data.fill(0);
            let delivered = deliver(data)?;
            return if delivered <= data.len() {
                Ok(delivered)
            } else {
                Err(Errno::Invalid)
            };
        }
        if let Kind::DevBlk {
            disk, start, len, ..
        } = &self.kind
        {
            let count = data.len().min((*len as usize).saturating_sub(offset));
            if count == 0 {
                return Ok(0);
            }
            let off = start.checked_add(offset).ok_or(Errno::Range)?;
            crate::drivers::read_bytes(*disk, off, &mut data[..count]).map_err(|_| Errno::Io)?;
            let delivered = deliver(&data[..count])?;
            return Ok(delivered);
        }
        if let Kind::ProcText { text, .. } = &self.kind {
            let bytes = text.as_bytes().get(offset..).unwrap_or(&[]);
            let count = data.len().min(bytes.len());
            let delivered = deliver(&bytes[..count])?;
            if delivered > count {
                return Err(Errno::Invalid);
            }
            return Ok(delivered);
        }
        let (ino, path) = match &self.kind {
            Kind::Inode { ino, path, .. } => (*ino, path.as_str()),
            _ => return Err(Errno::SeekPipe),
        };
        let count = fs::read(ino, offset, data)?;
        let delivered = deliver(&data[..count])?;
        if delivered > count {
            return Err(Errno::Invalid);
        }
        if delivered > 0 && fs::inotify::has_watches() {
            fs::inotify::notify_path_event(ino, path, false, fs::inotify::IN_ACCESS);
        }
        Ok(delivered)
    }

    /// 写给定位置且不改变共享偏移；O_APPEND 沿用 Linux 的追加行为，并受 RLIMIT_FSIZE 约束。
    pub(crate) fn write_at(
        &self,
        offset: usize,
        data: &[u8],
        first: bool,
        fsize_limit: u64,
    ) -> Result<usize, Errno> {
        self.check_type(first)?;
        if let Kind::DevBlk {
            disk, start, len, ..
        } = &self.kind
        {
            fs::check_raw_disk_write(*disk)?;
            let count = data.len().min((*len as usize).saturating_sub(offset));
            if count == 0 {
                return Err(Errno::NoSpace);
            }
            let off = start.checked_add(offset).ok_or(Errno::Range)?;
            crate::drivers::write_bytes(*disk, off, &data[..count]).map_err(|_| Errno::Io)?;
            return Ok(count);
        }
        if matches!(
            self.kind,
            Kind::DevNull | Kind::DevZero | Kind::DevRandom { .. } | Kind::Rtc
        ) {
            return Ok(data.len());
        }
        let (ino, path) = match &self.kind {
            Kind::Inode { ino, path, .. } => (*ino, path.as_str()),
            _ => return Err(Errno::SeekPipe),
        };
        let offset = if self.flags & 0x400 != 0 {
            fs::stat(ino)?.1 as usize
        } else {
            offset
        };
        let allowed = clamp_fsize(offset, data.len(), fsize_limit)?;
        let count = fs::write(ino, offset, &data[..allowed])?;
        if count > 0 && fs::inotify::has_watches() {
            fs::inotify::notify_path_event(ino, path, false, fs::inotify::IN_MODIFY);
        }
        Ok(count)
    }

    /// 若打开对象关联磁盘 inode，返回其记录的打开路径（供 inotify 父目录事件使用）。
    pub(crate) fn inode_path(&self) -> Option<&str> {
        match &self.kind {
            Kind::Inode { path, .. } => Some(path.as_str()),
            _ => None,
        }
    }

    /// 强制以追加模式写入文件末尾，不修改共享偏移（供 pwritev2 带显式偏移的 RWF_APPEND 使用）。
    pub(crate) fn write_append_at(
        &self,
        data: &[u8],
        first: bool,
        fsize_limit: u64,
    ) -> Result<usize, Errno> {
        self.check_type(first)?;
        if matches!(
            self.kind,
            Kind::DevNull | Kind::DevZero | Kind::DevRandom { .. } | Kind::Rtc
        ) {
            return Ok(data.len());
        }
        let ino = match self.kind {
            Kind::Inode { ino, .. } => ino,
            _ => return Err(Errno::SeekPipe),
        };
        let end = fs::stat(ino)?.1 as usize;
        let allowed = clamp_fsize(end, data.len(), fsize_limit)?;
        fs::write(ino, end, &data[..allowed])
    }

    /// 采集该打开对象对应的定向唤醒 ID 到多路复用订阅集（epoll 递归展开，深度超限自动退化通配）。
    pub(crate) fn collect_watch(&self, watch: &mut crate::task::PollWatch, depth: usize) {
        match &self.kind {
            Kind::Pipe { id, .. }
            | Kind::EventFd { id, .. }
            | Kind::TimerFd { id, .. }
            | Kind::Inotify { id, .. } => watch.push(*id),
            Kind::Socket(id) => watch.push(id.wake_id()),
            Kind::PtyMaster { pair } => watch.push(pair.lock().wake_master),
            Kind::PtySlave { pair } => watch.push(pair.lock().wake_slave),
            Kind::MQueue(mq) => watch.push(mq.lock().poll_id()),
            Kind::PidFd(state) => watch.push(state.wake_id()),
            Kind::SignalFd { .. } => watch.push(crate::task::signal::SIGNALFD_WAKE_ID),
            Kind::Epoll(ep) => ep.lock().collect_watch(watch, depth),
            _ => {}
        }
    }

    /// 强制以追加模式写入文件末尾并推进共享偏移（供 pwritev2 offset=-1 的 RWF_APPEND 使用）。
    pub(crate) fn write_append_chunk(
        &mut self,
        data: &[u8],
        first: bool,
        atomic_pipe: bool,
        fsize_limit: u64,
    ) -> Result<usize, Errno> {
        self.check_type(first)?;
        if let Kind::Inode { ino, .. } = self.kind {
            let end = fs::stat(ino)?.1 as usize;
            let allowed = clamp_fsize(end, data.len(), fsize_limit)?;
            let count = fs::write(ino, end, &data[..allowed])?;
            self.offset = end.checked_add(count).ok_or(Errno::Invalid)?;
            return Ok(count);
        }
        self.write_chunk_mode(data, first, atomic_pipe, fsize_limit)
    }
}

/// 按 RLIMIT_FSIZE 裁切普通文件写入长度；起始偏移已达或超过限额时返回 EFBIG。
fn clamp_fsize(offset: usize, len: usize, limit: u64) -> Result<usize, Errno> {
    if len == 0 || limit == u64::MAX {
        return Ok(len);
    }
    let off = offset as u64;
    if off >= limit {
        return Err(Errno::FileTooBig);
    }
    Ok((limit - off).min(len as u64) as usize)
}

fn nonblock_or_wait(flags: usize) -> Errno {
    if flags & 0x800 != 0 {
        Errno::Again
    } else {
        Errno::WouldBlock
    }
}
/// 持有 inode 引用的可执行文件句柄，供流式读取。
pub struct ExecutableFile {
    ino: u32,
    len: usize,
    mode: u16,
    uid: u32,
    gid: u32,
}

impl ExecutableFile {
    /// 文件字节总长度。
    pub fn size(&self) -> usize {
        self.len
    }

    /// 可执行文件模式位（含 `S_ISUID` / `S_ISGID` 与权限位）。
    pub fn mode(&self) -> u16 {
        self.mode
    }

    /// 可执行文件属主 UID。
    pub fn uid(&self) -> u32 {
        self.uid
    }

    /// 可执行文件属组 GID。
    pub fn gid(&self) -> u32 {
        self.gid
    }

    /// 从指定偏移精确读取 `dst.len()` 字节；提前 EOF 或底层错误返回 EIO。
    pub fn read_exact_at(&self, offset: usize, dst: &mut [u8]) -> Result<(), Errno> {
        let end = offset.checked_add(dst.len()).ok_or(Errno::Io)?;
        if end > self.len {
            return Err(Errno::Io);
        }
        let mut done = 0;
        while done < dst.len() {
            let n = fs::read(self.ino, offset + done, &mut dst[done..])?;
            if n == 0 {
                return Err(Errno::Io);
            }
            done += n;
        }
        Ok(())
    }
}

impl Drop for ExecutableFile {
    fn drop(&mut self) {
        fs::release(self.ino);
    }
}

/// 校验普通可执行文件（含按调用方凭证检查执行权限）并保留 inode 引用，返回流式句柄。
fn open_executable_inode(
    ino: u32,
    credentials: Option<&crate::task::Credentials>,
) -> Result<ExecutableFile, Errno> {
    let meta = fs::metadata::metadata(ino)?;
    let mode = meta.mode;
    if mode & 0xf000 != 0x8000 {
        return Err(Errno::Access);
    }
    if mode & 0o111 == 0 {
        return Err(Errno::Access);
    }
    if let Some(creds) = credentials {
        if !creds.has_cap(crate::task::CAP_DAC_OVERRIDE) {
            let bit = if creds.fsuid == meta.uid {
                0o100
            } else if creds.fsgid == meta.gid || creds.groups.contains(&meta.gid) {
                0o010
            } else {
                0o001
            };
            if mode & bit == 0 {
                return Err(Errno::Access);
            }
        }
    }
    let len = usize::try_from(meta.size).map_err(|_| Errno::NoMem)?;
    fs::retain(ino)?;
    Ok(ExecutableFile {
        ino,
        len,
        mode,
        uid: meta.uid,
        gid: meta.gid,
    })
}

/// 校验并打开可执行文件，返回持有 inode 引用的句柄。
pub fn open_executable(
    ctx: &Context,
    path: &str,
    credentials: Option<&crate::task::Credentials>,
) -> Result<ExecutableFile, Errno> {
    open_executable_at(ctx, (-100isize) as usize, path, 0, credentials).map(|(file, _)| file)
}

/// execveat(2) 流式可执行句柄加载：支持 dirfd、AT_EMPTY_PATH 与 AT_SYMLINK_NOFOLLOW。
pub fn open_executable_at(
    ctx: &Context,
    dirfd: usize,
    path: &str,
    flags: u32,
    credentials: Option<&crate::task::Credentials>,
) -> Result<(ExecutableFile, String), Errno> {
    const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
    const AT_EMPTY_PATH: u32 = 0x1000;
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Err(Errno::Invalid);
    }
    if path.is_empty() {
        if flags & AT_EMPTY_PATH == 0 {
            return Err(Errno::NoEntry);
        }
        if dirfd as isize == -100 {
            return Err(Errno::Access);
        }
        let handle = ctx.get(dirfd)?;
        let (ino, resolved_path) = {
            let f = handle.lock();
            match &f.kind {
                Kind::Inode {
                    ino,
                    path: saved,
                    directory: None,
                } => (*ino, string(saved)?),
                Kind::Inode {
                    directory: Some(_), ..
                } => return Err(Errno::Access),
                _ => return Err(Errno::Access),
            }
        };
        let file = open_executable_inode(ino, credentials)?;
        return Ok((file, resolved_path));
    }
    // 统一处理 /proc/self/{exe,cwd,root,fd/<N>} 魔法链接（proc(5)）。
    let mut joined = ctx.join_raw(dirfd, path)?;
    if let Some(rest) = joined.strip_prefix("/proc/self/") {
        if rest == "exe" {
            if ctx.exe_path.is_empty() {
                return Err(Errno::NoEntry);
            }
            joined = string(&ctx.exe_path)?;
        } else if rest == "cwd" || rest.starts_with("cwd/") {
            let cwd = ctx.cwd()?;
            let tail = rest.strip_prefix("cwd").unwrap_or("");
            joined = if tail.is_empty() {
                cwd
            } else {
                let mut combined = string(&cwd)?;
                if combined == "/" {
                    combined.truncate(0);
                }
                combined.try_reserve(tail.len()).map_err(|_| Errno::NoMem)?;
                combined.push_str(tail);
                combined
            };
        } else if rest == "root" || rest.starts_with("root/") {
            let tail = rest.strip_prefix("root").unwrap_or("");
            joined = if tail.is_empty() {
                string("/")?
            } else {
                string(tail)?
            };
        } else if let Some(fd_str) = rest.strip_prefix("fd/") {
            if !fd_str.is_empty() && fd_str.bytes().all(|b| b.is_ascii_digit()) {
                let target_fd: usize = fd_str.parse().map_err(|_| Errno::NoEntry)?;
                let handle = ctx.get(target_fd).map_err(|_| Errno::NoEntry)?;
                let (ino, saved_path) = {
                    let f = handle.lock();
                    match &f.kind {
                        Kind::Inode {
                            ino,
                            path: saved,
                            directory: None,
                        } => (*ino, string(saved)?),
                        _ => return Err(Errno::Access),
                    }
                };
                let file = open_executable_inode(ino, credentials)?;
                return Ok((file, saved_path));
            }
        }
    }
    let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
    let (resolved, info) = match credentials {
        Some(creds) => fs::metadata::resolve_with_credentials("/", &joined, follow, creds)?,
        None => fs::resolve(&joined, follow)?,
    };
    if info.mode & 0xf000 == 0xa000 {
        return Err(Errno::Loop);
    }
    let file = open_executable_inode(info.inode_handle(), credentials)?;
    Ok((file, resolved))
}

/// 获取 mmap 用的普通文件，权限来自打开方式。
/// 单文件描述符在 poll/select/epoll 下的就绪事件计算。
pub(super) fn fd_poll_events(
    file: &mut OpenFile,
    requested: u16,
    depth: usize,
    pending_signals: u64,
) -> u16 {
    match &file.kind {
        Kind::Input => 0x41 & requested,
        Kind::Output => 0x104 & requested,
        Kind::Inode { .. }
        | Kind::ProcText { .. }
        | Kind::ProcFdDir(_)
        | Kind::PtsDir(_)
        | Kind::ProcSysctl { .. }
        | Kind::ProcMqSysctl(_)
        | Kind::ProcKeySysctl(_)
        | Kind::ProcShmSysctl(_)
        | Kind::ProcGeneralSysctl(_) => 0x145 & requested,
        // /dev/null、/dev/zero、/dev/urandom 与 rtc 永远可读可写；块节点同
        Kind::DevNull
        | Kind::DevZero
        | Kind::DevRandom { .. }
        | Kind::Rtc
        | Kind::DevBlk { .. } => 0x145 & requested,
        Kind::Socket(id) => crate::net::poll_events(*id, requested),
        Kind::PtyMaster { pair } => pair.lock().poll_master(requested),
        Kind::PtySlave { pair } => pair.lock().poll_slave(requested),
        Kind::EventFd { efd, .. } => efd.lock().poll_events(requested),
        Kind::TimerFd { tfd, .. } => tfd.lock().poll_events(requested),
        Kind::SignalFd { mask, .. } => {
            if pending_signals & *mask != 0 {
                0x41 & requested
            } else {
                0
            }
        }
        Kind::PidFd(state) => {
            if state.is_exited() {
                0x41 & requested
            } else {
                0
            }
        }
        Kind::MQueue(q) => q.lock().poll_events(requested),
        Kind::Epoll(ep) => {
            if ep.lock().has_ready(depth, pending_signals) {
                0x41 & requested
            } else {
                0
            }
        }
        Kind::Inotify { inotify, .. } => {
            if !inotify.lock().is_empty() {
                0x41 & requested
            } else {
                0
            }
        }
        Kind::Pipe {
            pipe,
            reading,
            writing,
            ..
        } => {
            let mut p = pipe.lock();
            p.poll_watched = true;
            let mut ev = 0u16;
            if *reading {
                if !p.data.is_empty() {
                    ev |= 0x41 & requested;
                }
                if p.writers == 0 {
                    ev |= 16;
                }
            }
            if *writing {
                if p.data.len() < p.capacity {
                    ev |= 0x104 & requested;
                }
                if p.readers == 0 {
                    ev |= 8;
                }
            }
            ev
        }
    }
}

/// poll(2) 子集：按 fd 表状态返回 `(就绪数, 最早 timerfd 截止时刻, 唤醒订阅集)`。
pub(crate) fn poll(
    ctx: &Context,
    space: &UserAddressSpace,
    addr: usize,
    count: usize,
    pending_signals: u64,
) -> Result<(usize, Option<core::time::Duration>, crate::task::PollWatch), Errno> {
    if count > 1024 {
        return Err(Errno::Invalid);
    }
    let mut ready = 0;
    let mut earliest_timer: Option<core::time::Duration> = None;
    let mut watch = crate::task::PollWatch::empty();
    for i in 0..count {
        let at = addr.checked_add(i * 8).ok_or(Errno::Fault)?;
        let mut bytes = [0; 8];
        user_access::copy_from_user(space, at, &mut bytes).map_err(|_| Errno::Fault)?;
        let fd = i32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let requested = u16::from_ne_bytes([bytes[4], bytes[5]]);
        let events: u16 = if fd < 0 {
            0
        } else if let Ok(file) = ctx.get(fd as usize) {
            let mut guard = file.lock();
            guard.collect_watch(&mut watch, 0);
            if let Some(d) = guard.timer_deadline(0) {
                earliest_timer = Some(match earliest_timer {
                    Some(cur) => cur.min(d),
                    None => d,
                });
            }
            fd_poll_events(&mut guard, requested, 0, pending_signals)
        } else {
            32
        };
        user_access::copy_to_user(space, at + 6, &events.to_ne_bytes())
            .map_err(|_| Errno::Fault)?;
        if events != 0 {
            ready += 1;
        }
    }
    Ok((ready, earliest_timer, watch))
}

/// pselect6(2) 的位图快照：仅在调用真正结束时才写回用户空间，
/// 避免阻塞重试时覆盖用户原始输入位图。
pub(crate) struct SelectSets {
    bytes: usize,
    read: [u8; 128],
    write: [u8; 128],
    except: [u8; 128],
    pub(crate) ready: usize,
    pub(crate) earliest_timer: Option<core::time::Duration>,
    pub(crate) watch: crate::task::PollWatch,
}

/// 检查 pselect6(2) 位图集合的就绪情况；遇无效 FD 立即返回 EBADF。
pub(crate) fn select_check(
    ctx: &Context,
    space: &UserAddressSpace,
    nfds: usize,
    rfds_ptr: usize,
    wfds_ptr: usize,
    efds_ptr: usize,
    pending_signals: u64,
) -> Result<SelectSets, Errno> {
    let nfds = nfds as u32 as i32;
    if !(0..=1024).contains(&nfds) {
        return Err(Errno::Invalid);
    }
    let nfds = nfds as usize;
    let bytes = nfds.div_ceil(8);
    let mut in_r = [0u8; 128];
    let mut in_w = [0u8; 128];
    let mut in_e = [0u8; 128];
    if bytes > 0 {
        if rfds_ptr != 0 {
            user_access::copy_from_user(space, rfds_ptr, &mut in_r[..bytes])
                .map_err(|_| Errno::Fault)?;
        }
        if wfds_ptr != 0 {
            user_access::copy_from_user(space, wfds_ptr, &mut in_w[..bytes])
                .map_err(|_| Errno::Fault)?;
        }
        if efds_ptr != 0 {
            user_access::copy_from_user(space, efds_ptr, &mut in_e[..bytes])
                .map_err(|_| Errno::Fault)?;
        }
    }
    let mut out = SelectSets {
        bytes,
        read: [0u8; 128],
        write: [0u8; 128],
        except: [0u8; 128],
        ready: 0,
        earliest_timer: None,
        watch: crate::task::PollWatch::empty(),
    };
    const ALL_SELECT_MASK: u16 = 0x2147;
    // 单次持 FD 表锁完成全部位图扫描，免除每 fd 一次加锁与 Arc 克隆/释放；
    // 已有就绪事件时跳过阻塞用的 watch/timer 收集。
    let fds = ctx.fds.lock();
    for idx in 0..bytes {
        let mut combined = (if rfds_ptr != 0 { in_r[idx] } else { 0 })
            | (if wfds_ptr != 0 { in_w[idx] } else { 0 })
            | (if efds_ptr != 0 { in_e[idx] } else { 0 });
        if combined == 0 {
            continue;
        }
        let base_fd = idx * 8;
        while combined != 0 {
            let bit_idx = combined.trailing_zeros() as usize;
            let bit = 1u8 << bit_idx;
            combined &= !bit;
            let fd = base_fd + bit_idx;
            if fd >= nfds {
                break;
            }
            let want_r = rfds_ptr != 0 && (in_r[idx] & bit != 0);
            let want_w = wfds_ptr != 0 && (in_w[idx] & bit != 0);
            let want_e = efds_ptr != 0 && (in_e[idx] & bit != 0);
            let desc = fds.get(fd).and_then(|d| d.as_ref()).ok_or(Errno::BadF)?;
            let mut guard = desc.handle.lock();
            if out.ready == 0 {
                guard.collect_watch(&mut out.watch, 0);
                if let Some(d) = guard.timer_deadline(0) {
                    out.earliest_timer = Some(match out.earliest_timer {
                        Some(cur) => cur.min(d),
                        None => d,
                    });
                }
            }
            let ev = fd_poll_events(&mut guard, ALL_SELECT_MASK, 0, pending_signals);
            if want_r && (ev & (0x1 | 0x40 | 0x10 | 0x8 | 0x2000) != 0) {
                out.read[idx] |= bit;
                out.ready += 1;
            }
            if want_w && (ev & (0x4 | 0x100 | 0x8 | 0x10) != 0) {
                out.write[idx] |= bit;
                out.ready += 1;
            }
            if want_e && (ev & 0x2 != 0) {
                out.except[idx] |= bit;
                out.ready += 1;
            }
        }
    }
    Ok(out)
}

/// 将 pselect6(2) 结果位图写回用户缓冲区。
pub(crate) fn select_write_back(
    space: &UserAddressSpace,
    rfds_ptr: usize,
    wfds_ptr: usize,
    efds_ptr: usize,
    sets: &SelectSets,
) -> Result<(), Errno> {
    if sets.bytes == 0 {
        return Ok(());
    }
    if rfds_ptr != 0 {
        user_access::copy_to_user(space, rfds_ptr, &sets.read[..sets.bytes])
            .map_err(|_| Errno::Fault)?;
    }
    if wfds_ptr != 0 {
        user_access::copy_to_user(space, wfds_ptr, &sets.write[..sets.bytes])
            .map_err(|_| Errno::Fault)?;
    }
    if efds_ptr != 0 {
        user_access::copy_to_user(space, efds_ptr, &sets.except[..sets.bytes])
            .map_err(|_| Errno::Fault)?;
    }
    Ok(())
}

/// 文件描述符对应的映射来源及共享写权限。
pub(crate) enum MappingSource {
    File { ino: u32, writable: bool },
    Zero { writable: bool },
}

/// 检查描述符的映射权限，返回文件或零设备。
pub(crate) fn mapping(ctx: &Context, fd: usize, write: bool) -> Result<MappingSource, Errno> {
    let handle = ctx.get(fd)?;
    let f = handle.lock();
    if f.flags & 0x200000 != 0 {
        return Err(Errno::BadF);
    }
    let writable = f.flags & 3 == 2;
    if f.flags & 3 == 1 || (write && !writable) {
        return Err(Errno::Access);
    }
    match f.kind {
        Kind::DevZero => Ok(MappingSource::Zero { writable }),
        Kind::Inode { ino, .. } if fs::stat(ino)?.0 & 0xf000 == 0x8000 => {
            if fs::memfd::is_memfd_ino(ino) && fs::memfd::is_write_sealed(ino) {
                if write {
                    return Err(Errno::Perm);
                }
                return Ok(MappingSource::File {
                    ino,
                    writable: false,
                });
            }
            Ok(MappingSource::File { ino, writable })
        }
        _ => Err(Errno::NoDevice),
    }
}

/// exec 提交段暂存的待释放资源：由调用方在释放 `REGISTRY` 锁之后再 Drop，
/// 避免持 `REGISTRY` 锁期间析构 `OpenFile`（触及 `FILE_LOCKS`/`ROOT`/`DISKS`）或 AIO 表。
pub struct ExecGarbage {
    aio: super::aio::AioTable,
    fds: Vec<Option<Descriptor>>,
}

impl Context {
    /// 返回当前 FD 槽位长度（供 `exec` 在可失败段为 `ExecGarbage` 预留容量）。
    pub fn fd_slots(&self) -> usize {
        self.fds.lock().len()
    }
}

/// 可失败段：为 `exec` 提交段需要锁外析构的 CLOEXEC 描述符预留暂存空间。
pub fn prepare_close_exec(slots: usize) -> Result<ExecGarbage, Errno> {
    let mut fds = Vec::new();
    fds.try_reserve_exact(slots).map_err(|_| Errno::NoMem)?;
    Ok(ExecGarbage {
        aio: super::aio::AioTable::new(),
        fds,
    })
}

/// exec 提交段（持 `REGISTRY` 锁、无分配、无锁内 Drop）：把 CLOEXEC 描述符与 AIO 表移入
/// `garbage`，待调用方解锁后再统一 Drop。
pub fn commit_close_exec(ctx: &mut Context, garbage: &mut ExecGarbage) {
    core::mem::swap(&mut ctx.aio, &mut garbage.aio);
    let mut fds = ctx.fds.lock();
    for fd in fds.iter_mut() {
        if fd.as_ref().is_some_and(|d| d.cloexec) {
            if let Some(entry) = fd.take() {
                if garbage.fds.len() < garbage.fds.capacity() {
                    garbage.fds.push(Some(entry));
                } else {
                    drop(entry);
                }
            }
        }
    }
}
