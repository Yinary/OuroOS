//! 文件系统调用的参数检查、用户缓冲区访问与 Linux 返回结构编码。
//! FD、文件偏移和管道状态由 fs::context 管理。
#![deny(unsafe_code)]

use super::{sysnr, Errno};
use crate::{
    fs::{self, context::Context},
    mm::{address_space::UserAddressSpace, user_access},
    task::Credentials,
};
use alloc::{string::String, vec::Vec};

/// 解析 `/proc/<self|current_tgid>/<tail>`，返回 `<tail>`。
fn parse_proc_self_tail(path: &str, tgid: u32) -> Option<&str> {
    let rest = path.strip_prefix("/proc/")?;
    let (pid_part, tail) = rest.split_once('/')?;
    let is_self = pid_part == "self"
        || (!pid_part.is_empty()
            && pid_part.bytes().all(|b| b.is_ascii_digit())
            && pid_part.parse::<u32>().ok() == Some(tgid));
    is_self.then_some(tail)
}

/// 解析 `/proc/<self|current_tgid>/fdinfo/<fd>` 路径，返回 `<fd>` 数字串。
fn parse_proc_fdinfo_path(path: &str, tgid: u32) -> Option<&str> {
    let tail = parse_proc_self_tail(path, tgid)?;
    let fd_str = tail.strip_prefix("fdinfo/")?;
    if fd_str.is_empty() || !fd_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(fd_str)
}

/// 从用户内存读取 NUL 结尾 UTF-8 字符串；不可访问或过长时返回错误。
pub(crate) fn user_string(space: &UserAddressSpace, ptr: usize) -> Result<String, Errno> {
    user_access::read_cstr(space, ptr, 4096).map_err(|e| match e {
        user_access::CStrError::Fault => Errno::Fault,
        user_access::CStrError::TooLong => Errno::NameTooLong,
        user_access::CStrError::NoMem => Errno::NoMem,
        user_access::CStrError::InvalidUtf8 => Errno::Invalid,
    })
}
/// Linux 文件调用，所有用户缓冲区经 user_access 复制。
#[allow(clippy::too_many_arguments)]
pub fn dispatch(
    nr: usize,
    a: [usize; 6],
    space: &UserAddressSpace,
    ctx: &mut Context,
    credentials: &Credentials,
    tid: u32,
    tgid: u32,
    pipe_write_done: &mut usize,
    sigpipe: &mut bool,
) -> Result<usize, Errno> {
    match nr {
        sysnr::SETXATTR | sysnr::LSETXATTR | sysnr::FSETXATTR => {
            setxattr_call(nr, ctx, space, a, credentials)
        }
        sysnr::GETXATTR | sysnr::LGETXATTR | sysnr::FGETXATTR => {
            getxattr_call(nr, ctx, space, a, credentials)
        }
        sysnr::LISTXATTR | sysnr::LLISTXATTR | sysnr::FLISTXATTR => {
            listxattr_call(nr, ctx, space, a, credentials)
        }
        sysnr::REMOVEXATTR | sysnr::LREMOVEXATTR | sysnr::FREMOVEXATTR => {
            removexattr_call(nr, ctx, space, a, credentials)
        }
        sysnr::UMASK => Ok(ctx.set_umask(a[0])),
        sysnr::UTIMENSAT => utimensat(ctx, space, a, credentials),
        sysnr::TRUNCATE | sysnr::FTRUNCATE => truncate(nr, ctx, space, a, credentials),
        sysnr::FALLOCATE => fallocate_call(ctx, a),
        sysnr::RENAMEAT | sysnr::RENAMEAT2 => renameat(nr, ctx, space, a, credentials),
        sysnr::GETCWD => {
            let cwd = ctx.cwd_for_user()?;
            if a[1] < cwd.len() + 1 {
                return Err(Errno::Range);
            }
            user_access::copy_to_user(space, a[0], cwd.as_bytes()).map_err(|_| Errno::Fault)?;
            user_access::copy_to_user(
                space,
                a[0].checked_add(cwd.len()).ok_or(Errno::Fault)?,
                &[0],
            )
            .map_err(|_| Errno::Fault)?;
            Ok(cwd.len() + 1)
        }
        sysnr::DUP => ctx.install(ctx.get(a[0])?, false),
        sysnr::FCNTL => fcntl(
            ctx,
            space,
            a[0] as u32 as usize,
            a[1] as u32,
            a[2],
            tid,
            tgid,
            credentials,
        ),
        sysnr::FLOCK => flock_call(ctx, a[0] as u32 as usize, a[1] as u32, tgid),
        sysnr::STATFS | sysnr::FSTATFS => statfs(nr, ctx, space, a, credentials),
        sysnr::DUP3 => {
            if a[2] & !0x80000 != 0 || a[0] == a[1] {
                return Err(Errno::Invalid);
            }
            ctx.dup_to(a[0], a[1], a[2] & 0x80000 != 0, tgid)
        }
        sysnr::MKDIRAT => {
            let input = user_string(space, a[1])?;
            let dirfd = a[0] as u32 as i32 as isize as usize;
            let (canonical, p, name) = ctx.resolve_parent_entry(dirfd, &input, Errno::Exists)?;
            match fs::query(&canonical, false) {
                Ok(_) => Err(Errno::Exists),
                Err(Errno::NoEntry) => {
                    let parent_meta = fs::metadata(p)?;
                    let (perm, owner) =
                        init_inode_owner(&parent_meta, ctx.creation_mode(a[2]), true, credentials);
                    fs::create(p, &name, 0x4000 | perm, owner)?;
                    Ok(0)
                }
                Err(e) => Err(e),
            }
        }
        sysnr::MOUNT => {
            let target = ctx.path((-100isize) as usize, &user_string(space, a[1])?)?;
            let kind = user_string(space, a[2])?;
            if !matches!(kind.as_str(), "ext2" | "vfat" | "fat" | "tmpfs") {
                return Err(Errno::NoDevice);
            }
            if matches!(kind.as_str(), "ext2" | "tmpfs") && credentials.euid != 0 {
                return Err(Errno::Perm);
            }
            let source = if a[0] == 0 && kind == "tmpfs" {
                alloc::string::String::from("tmpfs")
            } else {
                user_string(space, a[0])?
            };
            let data = if a[4] != 0 && kind == "tmpfs" {
                Some(user_string(space, a[4])?)
            } else {
                None
            };
            fs::mount(&source, &target, &kind, a[3], data.as_deref())?;
            Ok(0)
        }
        sysnr::FACCESSAT => access_check_common(ctx, space, a, 0, credentials),
        sysnr::FCHOWNAT | sysnr::FCHOWN => chown(nr, ctx, space, a, credentials),
        sysnr::FCHMOD => fchmod(ctx, a, credentials),
        sysnr::FCHMODAT => fchmodat(ctx, space, a, credentials),
        sysnr::MKNODAT => mknodat(ctx, space, a, credentials),
        sysnr::FACCESSAT2 => access_check_common(ctx, space, a, a[3] as u32, credentials),
        sysnr::IOCTL => ioctl(ctx, space, a, tgid, credentials),

        sysnr::UMOUNT2 => {
            if a[1] != 0 {
                return Err(Errno::NotSupported);
            }
            let target = ctx.path((-100isize) as usize, &user_string(space, a[0])?)?;
            fs::unmount(&target, credentials.euid == 0)?;
            Ok(0)
        }
        sysnr::LINKAT => linkat(ctx, space, a, credentials),
        sysnr::SYMLINKAT => symlinkat(ctx, space, a, credentials),
        sysnr::SENDFILE => sendfile(ctx, space, a),
        sysnr::VMSPLICE => vmsplice(ctx, space, a),
        sysnr::SPLICE => splice(ctx, space, a),
        sysnr::TEE => tee(ctx, a),
        sysnr::FADVISE64 => fadvise64(ctx, a),
        sysnr::COPY_FILE_RANGE => copy_file_range(ctx, space, a),
        sysnr::UNLINKAT => {
            if a[2] & !0x200 != 0 {
                return Err(Errno::Invalid);
            }
            let input = user_string(space, a[1])?;
            let dir = a[0] as u32 as i32 as isize as usize;
            if a[2] == 0 {
                ctx.unlink(dir, &input, credentials)?;
                return Ok(0);
            }
            let is_privileged =
                credentials.fsuid == 0 || credentials.has_cap(crate::task::CAP_DAC_OVERRIDE);
            let (path, info) = if is_privileged {
                let path = ctx.path(dir, &input)?;
                let info = fs::query(&path, false)?;
                (path, info)
            } else {
                ctx.query_path_with_credentials(dir, &input, false, false, credentials)?
            };
            let ino = info.inode_handle();
            match input.trim_end_matches('/').rsplit('/').next() {
                Some(".") => return Err(Errno::Invalid),
                Some("..") => return Err(Errno::NotEmpty),
                _ => {}
            }
            if info.mode & 0xf000 != 0x4000 {
                if info.mode & 0xf000 == 0xa000 {
                    // 跟随末项符号链接以按 Linux 规则区分循环（ELOOP）与非目录（ENOTDIR）。
                    if let Err(Errno::Loop) = fs::query(&path, true) {
                        return Err(Errno::Loop);
                    }
                }
                return Err(Errno::NotDir);
            }
            if path == "/" || fs::contains_mount(&path) {
                return Err(Errno::Busy);
            }
            let (_, p, name) = ctx.resolve_parent_entry(dir, &input, Errno::Busy)?;
            if !is_privileged {
                let parent_meta = fs::metadata(p)?;
                parent_meta.check_directory_access(credentials, 3)?;
                if parent_meta.mode & 0o1000 != 0
                    && !credentials.has_cap(crate::task::CAP_FOWNER)
                    && credentials.fsuid != parent_meta.uid
                    && credentials.fsuid != info.uid
                {
                    return Err(Errno::Perm);
                }
            }
            fs::rmdir(p, ino, &name)?;
            Ok(0)
        }
        sysnr::PIPE2 => {
            if a[1] & !(0x80000 | 0x800) != 0 {
                return Err(Errno::Invalid);
            }
            const CAP_SYS_RESOURCE: u32 = 24;
            let (rfd, wfd) = ctx.pipe(a[1], credentials.has_cap(CAP_SYS_RESOURCE))?;
            let mut pair = [0; 8];
            pair[..4].copy_from_slice(&(rfd as u32).to_ne_bytes());
            pair[4..].copy_from_slice(&(wfd as u32).to_ne_bytes());
            if user_access::copy_to_user(space, a[0], &pair).is_err() {
                ctx.close(rfd, 0)?;
                ctx.close(wfd, 0)?;
                return Err(Errno::Fault);
            }
            Ok(0)
        }
        sysnr::GETDENTS64 => getdents64(ctx, space, a[0], a[1], a[2]),
        sysnr::CHDIR => {
            let input = user_string(space, a[0])?;
            let (resolved, info) = if ctx.chroot_prefix()?.is_some() {
                ctx.query_path_with_credentials(
                    (-100isize) as usize,
                    &input,
                    false,
                    true,
                    credentials,
                )?
            } else {
                let joined = ctx.join_raw((-100isize) as usize, &input)?;
                fs::resolve(&joined, true)?
            };
            if info.mode & 0xf000 != 0x4000 {
                return Err(Errno::NotDir);
            }
            ctx.set_cwd(resolved, info.inode_handle())?;
            Ok(0)
        }
        sysnr::FCHDIR => {
            ctx.fchdir(a[0], credentials)?;
            Ok(0)
        }
        sysnr::CHROOT => {
            let path = user_string(space, a[0])?;
            ctx.chroot(&path, credentials)?;
            Ok(0)
        }
        sysnr::OPENAT => {
            let raw_input = user_string(space, a[1])?;
            let dirfd = a[0] as u32 as i32 as isize as usize;
            openat_common(ctx, space, dirfd, &raw_input, a[2], a[3], tgid, credentials)
        }
        sysnr::OPENAT2 => openat2(ctx, space, a, tgid, credentials),
        sysnr::NAME_TO_HANDLE_AT => name_to_handle_at(ctx, space, a, credentials),
        sysnr::OPEN_BY_HANDLE_AT => open_by_handle_at(ctx, space, a, credentials),
        sysnr::SYNC => {
            let _ = fs::sync();
            Ok(0)
        }
        sysnr::FSYNC | sysnr::FDATASYNC => {
            let handle = ctx.get(a[0])?;
            let result = handle.lock().sync_inode();
            result?;
            Ok(0)
        }
        sysnr::SYNCFS => {
            let _ = ctx.get(a[0])?;
            let _ = fs::sync();
            Ok(0)
        }
        sysnr::SYNC_FILE_RANGE => sync_file_range(ctx, a),
        sysnr::CLOSE => {
            ctx.close(a[0], tgid)?;
            Ok(0)
        }
        sysnr::CLOSE_RANGE => {
            const CLOSE_RANGE_UNSHARE: u32 = 1 << 1;
            const CLOSE_RANGE_CLOEXEC: u32 = 1 << 2;
            let first = a[0] as u32 as usize;
            let last = a[1] as u32 as usize;
            let flags = a[2] as u32;
            if flags & !(CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC) != 0 {
                return Err(Errno::Invalid);
            }
            if flags & CLOSE_RANGE_UNSHARE != 0 {
                ctx.unshare_files()?;
            }
            ctx.close_range(first, last, flags & CLOSE_RANGE_CLOEXEC != 0, tgid)
        }
        sysnr::LSEEK => {
            let handle = ctx.get(a[0])?;
            let result = handle.lock().seek(a[1] as isize, a[2]);
            result
        }
        sysnr::READ
        | sysnr::WRITE
        | sysnr::READV
        | sysnr::WRITEV
        | sysnr::PREAD64
        | sysnr::PWRITE64
        | sysnr::PREADV
        | sysnr::PWRITEV
        | sysnr::PREADV2
        | sysnr::PWRITEV2 => rw(nr, a, space, ctx, tgid, pipe_write_done, sigpipe),
        sysnr::READLINKAT => readlinkat(ctx, space, a, credentials),
        sysnr::FSTATAT | sysnr::STATX => {
            let extended = nr == sysnr::STATX;
            let flags = if extended { a[2] } else { a[3] };
            let allowed = 0x1000 | 0x100 | 0x800 | if extended { 0x6000 } else { 0 };
            if flags & !allowed != 0
                || (extended && (flags & 0x6000 == 0x6000 || a[3] & 0x8000_0000 != 0))
            {
                return Err(Errno::Invalid);
            }
            let path = if a[1] == 0 && flags & 0x1000 != 0 {
                String::new()
            } else {
                user_string(space, a[1])?
            };
            let is_privileged =
                credentials.fsuid == 0 || credentials.has_cap(crate::task::CAP_DAC_READ_SEARCH);
            let info = if is_privileged || path.is_empty() {
                ctx.query(a[0], &path, flags & 0x1000 != 0, flags & 0x100 == 0)?
            } else {
                ctx.query_path_with_credentials(
                    a[0],
                    &path,
                    flags & 0x1000 != 0,
                    flags & 0x100 == 0,
                    credentials,
                )?
                .1
            };
            if extended {
                user_access::copy_to_user(space, a[4], &encode_statx(&info))
                    .map_err(|_| Errno::Fault)?;
            } else {
                user_access::copy_to_user(space, a[2], &encode_stat(&info))
                    .map_err(|_| Errno::Fault)?;
            }
            Ok(0)
        }
        sysnr::FSTAT => {
            let handle = ctx.get(a[0])?;
            let info = handle.lock().metadata()?;
            user_access::copy_to_user(space, a[1], &encode_stat(&info))
                .map_err(|_| Errno::Fault)?;
            Ok(0)
        }
        sysnr::EVENTFD2 => ctx.open_eventfd(a[0] as u32, a[1] as u32 as usize),
        sysnr::EPOLL_CREATE1 => ctx.open_epoll(a[0] as u32 as usize),
        sysnr::EPOLL_CTL => epoll_ctl(ctx, space, a),
        sysnr::TIMERFD_CREATE => {
            let clockid = a[0] as u32 as i32;
            if matches!(clockid, 8 | 9) && !credentials.has_cap(crate::task::CAP_WAKE_ALARM) {
                return Err(Errno::Perm);
            }
            ctx.open_timerfd(clockid, a[1] as u32 as usize)
        }
        sysnr::TIMERFD_SETTIME => timerfd_settime(ctx, space, a),
        sysnr::TIMERFD_GETTIME => timerfd_gettime(ctx, space, a),
        sysnr::INOTIFY_INIT1 => ctx.open_inotify(a[0] as u32 as usize),
        sysnr::INOTIFY_ADD_WATCH => {
            let fd = a[0] as u32 as i32;
            if fd < 0 {
                return Err(Errno::BadF);
            }
            let pathname = user_string(space, a[1])?;
            ctx.inotify_add_watch(fd as usize, &pathname, a[2] as u32, credentials)
        }
        sysnr::INOTIFY_RM_WATCH => {
            let fd = a[0] as u32 as i32;
            if fd < 0 {
                return Err(Errno::BadF);
            }
            ctx.inotify_rm_watch(fd as usize, a[1] as u32 as i32)
        }
        sysnr::MEMFD_CREATE => memfd_create(ctx, space, a, credentials),
        _ => Err(Errno::NoSys),
    }
}

/// openat(2) 与 openat2(2) 共享的核心打开逻辑。
#[allow(clippy::too_many_arguments)]
fn openat_common(
    ctx: &mut Context,
    space: &UserAddressSpace,
    dirfd: usize,
    raw_input: &str,
    open_flags: usize,
    open_mode: usize,
    tgid: u32,
    credentials: &Credentials,
) -> Result<usize, Errno> {
    const O_NOFOLLOW: usize = 0x20000;
    const O_PATH: usize = 0x200000;
    let path_only = open_flags & O_PATH != 0;
    let flags = if path_only {
        open_flags & (O_PATH | O_NOFOLLOW | 0x10000 | 0x80000)
    } else {
        open_flags
    };
    let create = flags & 64 != 0;
    let exclusive = create && flags & 0x80 != 0;
    let nofollow = flags & O_NOFOLLOW != 0;
    if flags & 3 == 3 || flags & 0x10000 != 0 && create {
        return Err(Errno::Invalid);
    }
    // 优先处理 `/proc/<self|tgid>` 与 `/dev/{ptmx,tty,pts/*}` 虚拟节点，避免提前落入常规路径查找返回 ENOENT。
    if let Ok(lex_path) = ctx.join_raw(dirfd, raw_input) {
        if let Some(pty_path) = fs::pty::parse_dev_pty_path(&lex_path) {
            if exclusive {
                return Err(Errno::Exists);
            }
            let cloexec = flags & 0x80000 != 0;
            return match pty_path {
                fs::pty::DevPtyPath::Ptmx => ctx.open_ptmx(flags, cloexec),
                fs::pty::DevPtyPath::PtsDir => ctx.open_pts_dir(flags, cloexec),
                fs::pty::DevPtyPath::PtsSlave(id) => ctx.open_pts_slave(id, flags, cloexec, tgid),
                fs::pty::DevPtyPath::DevTty => ctx.open_ctty(flags, cloexec, tgid),
            };
        }
        if let Some(tail) = parse_proc_self_tail(&lex_path, tgid) {
            if tail == "fd" {
                return ctx.open_proc_fd_dir(flags, flags & 0x80000 != 0);
            }
            if let Some(fd_str) = tail.strip_prefix("fd/") {
                if !fd_str.is_empty() && fd_str.bytes().all(|b| b.is_ascii_digit()) {
                    if nofollow && !path_only {
                        return Err(Errno::Loop);
                    }
                    let src_fd: usize = fd_str.parse().map_err(|_| Errno::NoEntry)?;
                    return ctx.reopen_fd(src_fd, flags, flags & 0x80000 != 0);
                }
                return Err(Errno::NoEntry);
            }
            if let Some(fd_str) = tail.strip_prefix("fdinfo/") {
                if !fd_str.is_empty() && fd_str.bytes().all(|b| b.is_ascii_digit()) {
                    let target_fd: usize = fd_str.parse().map_err(|_| Errno::NoEntry)?;
                    let text = ctx.format_fdinfo(target_fd)?;
                    return ctx.open_proc_text(
                        fs::procfs::SELF_FD_DIR,
                        text,
                        flags,
                        flags & 0x80000 != 0,
                    );
                }
                return Err(Errno::NoEntry);
            }
            if tail == "exe" {
                if nofollow && !path_only {
                    return Err(Errno::Loop);
                }
                let target = {
                    let s = ctx.exe_path()?;
                    let mut owned = String::new();
                    owned.try_reserve(s.len()).map_err(|_| Errno::NoMem)?;
                    owned.push_str(s);
                    owned
                };
                return openat_common(
                    ctx,
                    space,
                    (-100isize) as usize,
                    &target,
                    open_flags,
                    open_mode,
                    tgid,
                    credentials,
                );
            }
            if tail == "root" || tail.starts_with("root/") {
                let sub = tail.strip_prefix("root").unwrap_or("");
                if sub.is_empty() && nofollow && !path_only {
                    return Err(Errno::Loop);
                }
                let target = if sub.is_empty() { "/" } else { sub };
                return openat_common(
                    ctx,
                    space,
                    (-100isize) as usize,
                    target,
                    open_flags,
                    open_mode,
                    tgid,
                    credentials,
                );
            }
            if tail == "cwd" || tail.starts_with("cwd/") {
                let sub = tail.strip_prefix("cwd").unwrap_or("");
                if sub.is_empty() && nofollow && !path_only {
                    return Err(Errno::Loop);
                }
                let mut target = ctx.cwd()?;
                if !sub.is_empty() {
                    if target == "/" {
                        target.truncate(0);
                    }
                    target.try_reserve(sub.len()).map_err(|_| Errno::NoMem)?;
                    target.push_str(sub);
                }
                return openat_common(
                    ctx,
                    space,
                    (-100isize) as usize,
                    &target,
                    open_flags,
                    open_mode,
                    tgid,
                    credentials,
                );
            }
        }
    }
    let (path, entry) = match ctx.open_path(
        dirfd,
        raw_input,
        !(nofollow || exclusive),
        create,
        Some(credentials),
    ) {
        Ok((path, entry)) => (path, Some(entry)),
        Err(Errno::NoDevice) if !fs::mounted() => (ctx.path(dirfd, raw_input)?, None),
        Err(e) => return Err(e),
    };
    if let Some(fs::ResolvedEntry::Existing(ref info)) = entry {
        if exclusive {
            return Err(Errno::Exists);
        }
        if info.mode & 0xf000 == 0xa000 && nofollow && !path_only {
            return Err(Errno::Loop);
        }
        if flags & 0x10000 != 0 && info.mode & 0xf000 != 0x4000 {
            return Err(Errno::NotDir);
        }
    }
    if path == "/proc/meminfo" {
        return ctx.open_meminfo(flags, flags & 0x80000 != 0);
    }
    if path == "/proc/self/fd" {
        return ctx.open_proc_fd_dir(flags, flags & 0x80000 != 0);
    }
    if path == "/proc/self/exe" {
        let target = {
            let s = ctx.exe_path()?;
            let mut owned = String::new();
            owned.try_reserve(s.len()).map_err(|_| Errno::NoMem)?;
            owned.push_str(s);
            owned
        };
        return openat_common(
            ctx,
            space,
            (-100isize) as usize,
            &target,
            open_flags,
            open_mode,
            tgid,
            credentials,
        );
    }
    if path == "/proc/self/root" {
        return openat_common(
            ctx,
            space,
            (-100isize) as usize,
            "/",
            open_flags,
            open_mode,
            tgid,
            credentials,
        );
    }
    if path == "/proc/self/cwd" {
        let target = ctx.cwd()?;
        return openat_common(
            ctx,
            space,
            (-100isize) as usize,
            &target,
            open_flags,
            open_mode,
            tgid,
            credentials,
        );
    }
    if let Some(kind) = fs::inotify::SysctlKind::from_path(&path) {
        return ctx.open_proc_sysctl(kind, flags, flags & 0x80000 != 0);
    }
    if let Some(fd_str) = parse_proc_fdinfo_path(&path, tgid) {
        let target_fd: usize = fd_str.parse().map_err(|_| Errno::NoEntry)?;
        let text = ctx.format_fdinfo(target_fd)?;
        return ctx.open_proc_text(fs::procfs::SELF_FD_DIR, text, flags, flags & 0x80000 != 0);
    }
    if let Some(fd_str) = path.strip_prefix("/proc/self/fd/") {
        if !fd_str.is_empty() && fd_str.bytes().all(|b| b.is_ascii_digit()) {
            let src_fd: usize = fd_str.parse().map_err(|_| Errno::NoEntry)?;
            return ctx.reopen_fd(src_fd, flags, flags & 0x80000 != 0);
        }
        return Err(Errno::NoEntry);
    }
    if path == "/proc/self/maps" {
        let ino = fs::lookup(&path)?;
        let text = fs::procfs_maps(space)?;
        return ctx.open_proc_text(ino, text, flags, flags & 0x80000 != 0);
    }
    if path == "/proc/keys" {
        let ino = fs::lookup(&path)?;
        let text = crate::task::keyring::proc_keys(credentials)?;
        return ctx.open_proc_text(ino, text, flags, flags & 0x80000 != 0);
    }
    if let Some(field) = crate::task::keyring::KeySysctl::from_path(&path) {
        if flags & 3 != 0 && credentials.euid != 0 {
            return Err(Errno::Access);
        }
        return ctx.open_proc_key_sysctl(field, flags, flags & 0x80000 != 0);
    }
    if let Some(field) = crate::mm::shm::ShmSysctl::from_path(&path) {
        if flags & 3 != 0 && credentials.euid != 0 {
            return Err(Errno::Access);
        }
        return ctx.open_proc_shm_sysctl(field, flags, flags & 0x80000 != 0);
    }
    if let Some(field) = fs::procfs::GeneralSysctl::from_path(&path) {
        if flags & 3 != 0 && credentials.euid != 0 {
            return Err(Errno::Access);
        }
        return ctx.open_proc_general_sysctl(field, flags, flags & 0x80000 != 0);
    }
    if let Some(field) = match path.as_str() {
        "/proc/sys/fs/mqueue/queues_max" => Some(crate::ipc::mqueue::MqSysctl::QueuesMax),
        "/proc/sys/fs/mqueue/msg_max" => Some(crate::ipc::mqueue::MqSysctl::MsgMax),
        "/proc/sys/fs/mqueue/msgsize_max" => Some(crate::ipc::mqueue::MqSysctl::MsgSizeMax),
        _ => None,
    } {
        return ctx.open_proc_mq_sysctl(field, flags, flags & 0x80000 != 0);
    }
    if fs::is_procfs_text(&path) {
        let ino = fs::lookup(&path)?;
        let text = fs::procfs_text(&path)?;
        return ctx.open_proc_text(ino, text, flags, flags & 0x80000 != 0);
    }
    if let Some(rest) = path.strip_prefix("/proc/") {
        if matches!(rest, "cpuinfo" | "mounts")
            || rest
                .split_once('/')
                .is_some_and(|(_, f)| matches!(f, "stat" | "cmdline" | "status"))
        {
            let ino = fs::lookup(&path)?;
            let text = fs::procfs_text(&path)?;
            return ctx.open_proc_text(ino, text, flags, flags & 0x80000 != 0);
        }
    }
    if path == "/dev/null" {
        return ctx.open_devnull(flags, flags & 0x80000 != 0);
    }
    if path == "/dev/zero" {
        return ctx.open_devzero(flags, flags & 0x80000 != 0);
    }
    if path == "/dev/urandom" {
        return ctx.open_devrandom(true, flags, flags & 0x80000 != 0);
    }
    if path == "/dev/random" {
        return ctx.open_devrandom(false, flags, flags & 0x80000 != 0);
    }
    if matches!(path.as_str(), "/dev/misc/rtc" | "/dev/rtc" | "/dev/rtc0") {
        return ctx.open_rtc(flags, flags & 0x80000 != 0);
    }
    if let Some((disk, part)) = fs::lookup_blk_node(&path) {
        if credentials.euid != 0 && !path_only {
            return Err(Errno::Access);
        }
        if let Ok((start, len)) = crate::drivers::partition(disk, part) {
            return ctx.open_devblk(disk, part, start, len as u64, flags, flags & 0x80000 != 0);
        }
        return Err(Errno::NoDevice);
    }
    let (ino, mode, created) = match entry.ok_or(Errno::NoDevice)? {
        fs::ResolvedEntry::Existing(info) => {
            if !path_only {
                const O_NOATIME: usize = 0x40000;
                const CAP_FOWNER: u32 = 3;
                if flags & O_NOATIME != 0
                    && credentials.fsuid != info.uid
                    && !credentials.has_cap(CAP_FOWNER)
                {
                    return Err(Errno::Perm);
                }
                if info.mode & 0xf000 != 0x4000 || (flags & 3 == 0 && !create) {
                    info.check_open_access(credentials, flags)?;
                }
            }
            (info.inode_handle(), info.mode, false)
        }
        fs::ResolvedEntry::Missing { parent } => {
            let parent_meta = fs::metadata(parent)?;
            if !credentials.has_cap(crate::task::CAP_DAC_OVERRIDE) {
                parent_meta.check_open_access(credentials, 1)?;
            }
            let name = path.rsplit('/').next().ok_or(Errno::NoEntry)?;
            let (perm, owner) = init_inode_owner(
                &parent_meta,
                ctx.creation_mode(open_mode),
                false,
                credentials,
            );
            let mode = 0x8000 | perm;
            (fs::create_regular(parent, name, mode, owner)?, mode, true)
        }
    };
    if mode & 0xf000 == 0x4000 && (flags & 3 != 0 || create) {
        return Err(Errno::IsDir);
    }
    if flags & 3 != 0 {
        fs::check_write_open(ino)?;
    }
    if mode & 0xf000 == 0x1000 && !path_only {
        return ctx.open_fifo(ino, flags, flags & 0x80000 != 0, tgid);
    }
    if mode & 0xf000 == 0x2000 && !path_only {
        let rdev = fs::metadata(ino)?.rdev;
        let cloexec = flags & 0x80000 != 0;
        return match rdev {
            0x0103 => ctx.open_devnull(flags, cloexec),
            0x0105 => ctx.open_devzero(flags, cloexec),
            0x0108 => ctx.open_devrandom(false, flags, cloexec),
            0x0109 => ctx.open_devrandom(true, flags, cloexec),
            _ => Err(Errno::NxIo),
        };
    }
    if matches!(mode & 0xf000, 0x6000 | 0xc000) && !path_only {
        return Err(Errno::NxIo);
    }
    if !created && mode & 0xf000 == 0x8000 && !path_only && fs::locks::has_leases() {
        let write_conflict = (flags & 3 != 0) || (flags & 0x200 != 0);
        fs::locks::break_lease(ino, write_conflict, flags & 0x800 != 0)?;
    }
    if !created && flags & 0x200 != 0 && flags & 3 != 0 {
        fs::truncate(ino, 0)?;
    }
    ctx.open_inode(
        ino,
        path,
        flags,
        flags & 0x80000 != 0,
        mode & 0xf000 == 0x4000,
    )
}

/// Linux `openat2(2)`：严格校验 `struct open_how`（含扩展尾零校验）并支持 `RESOLVE_*` 路径约束。
fn openat2(
    ctx: &mut Context,
    space: &UserAddressSpace,
    a: [usize; 6],
    tgid: u32,
    credentials: &Credentials,
) -> Result<usize, Errno> {
    const OPEN_HOW_SIZE_VER0: usize = 24;
    const O_CREAT: u64 = 0x40;
    const O_EXCL: u64 = 0x80;
    const O_NOCTTY: u64 = 0x100;
    const O_TRUNC: u64 = 0x200;
    const O_APPEND: u64 = 0x400;
    const O_NONBLOCK: u64 = 0x800;
    const O_DSYNC: u64 = 0x1000;
    const FASYNC: u64 = 0x2000;
    const O_DIRECT: u64 = 0x4000;
    const O_LARGEFILE: u64 = 0x8000;
    const O_DIRECTORY: u64 = 0x10000;
    const O_NOFOLLOW: u64 = 0x20000;
    const O_NOATIME: u64 = 0x40000;
    const O_CLOEXEC: u64 = 0x80000;
    const O_SYNC: u64 = 0x101000;
    const O_PATH: u64 = 0x200000;
    const O_TMPFILE: u64 = 0x410000;
    const VALID_FLAGS: u64 = 3
        | O_CREAT
        | O_EXCL
        | O_NOCTTY
        | O_TRUNC
        | O_APPEND
        | O_NONBLOCK
        | O_DSYNC
        | FASYNC
        | O_DIRECT
        | O_LARGEFILE
        | O_DIRECTORY
        | O_NOFOLLOW
        | O_NOATIME
        | O_CLOEXEC
        | O_SYNC
        | O_PATH
        | O_TMPFILE;

    const RESOLVE_NO_XDEV: u64 = 0x01;
    const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_BENEATH: u64 = 0x08;
    const RESOLVE_IN_ROOT: u64 = 0x10;
    const RESOLVE_CACHED: u64 = 0x20;

    let size = a[3];
    if size < OPEN_HOW_SIZE_VER0 {
        return Err(Errno::Invalid);
    }
    if size > 4096 {
        return Err(Errno::TooBig);
    }
    let mut raw = [0u8; OPEN_HOW_SIZE_VER0];
    user_access::copy_from_user(space, a[2], &mut raw).map_err(|_| Errno::Fault)?;
    if size > OPEN_HOW_SIZE_VER0 {
        let mut tail = [0u8; 256];
        let mut off = OPEN_HOW_SIZE_VER0;
        while off < size {
            let n = (size - off).min(tail.len());
            let ptr = a[2].checked_add(off).ok_or(Errno::Fault)?;
            user_access::copy_from_user(space, ptr, &mut tail[..n]).map_err(|_| Errno::Fault)?;
            if tail[..n].iter().any(|&b| b != 0) {
                return Err(Errno::TooBig);
            }
            off += n;
        }
    }

    let flags = u64::from_ne_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    let mode = u64::from_ne_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]);
    let resolve = u64::from_ne_bytes([
        raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
    ]);

    if flags & !VALID_FLAGS != 0 || flags & 3 == 3 {
        return Err(Errno::Invalid);
    }
    if (flags & 0x400000 != 0) && (flags & O_DIRECTORY == 0) {
        return Err(Errno::Invalid);
    }
    let has_create = (flags & O_CREAT != 0) || (flags & O_TMPFILE == O_TMPFILE);
    if has_create {
        if mode & !0o7777 != 0 {
            return Err(Errno::Invalid);
        }
    } else if mode != 0 {
        return Err(Errno::Invalid);
    }
    if flags & O_PATH != 0
        && (flags & !(O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC | O_LARGEFILE) != 0)
    {
        return Err(Errno::Invalid);
    }
    if resolve
        & !(RESOLVE_NO_XDEV
            | RESOLVE_NO_MAGICLINKS
            | RESOLVE_NO_SYMLINKS
            | RESOLVE_BENEATH
            | RESOLVE_IN_ROOT
            | RESOLVE_CACHED)
        != 0
    {
        return Err(Errno::Invalid);
    }
    if (resolve & RESOLVE_BENEATH != 0) && (resolve & RESOLVE_IN_ROOT != 0) {
        return Err(Errno::Invalid);
    }
    if flags & O_TMPFILE == O_TMPFILE {
        return Err(Errno::NotSupported);
    }

    let raw_input = user_string(space, a[1])?;
    if raw_input.is_empty() {
        return Err(Errno::NoEntry);
    }
    let dirfd = a[0] as u32 as i32 as isize as usize;
    if resolve == 0 {
        return openat_common(
            ctx,
            space,
            dirfd,
            &raw_input,
            flags as usize,
            mode as usize,
            tgid,
            credentials,
        );
    }

    let base_dir = ctx.directory_fd_path(dirfd)?;
    let base_dev = fs::query(&base_dir, true)?.dev;
    let beneath = resolve & RESOLVE_BENEATH != 0;
    let in_root = resolve & RESOLVE_IN_ROOT != 0;
    let no_symlinks = resolve & RESOLVE_NO_SYMLINKS != 0;
    let no_magiclinks = resolve & RESOLVE_NO_MAGICLINKS != 0;
    let no_xdev = resolve & RESOLVE_NO_XDEV != 0;

    if beneath && raw_input.starts_with('/') {
        return Err(Errno::CrossDevice);
    }

    let trailing_slash = raw_input.ends_with('/');
    let mut cur = if in_root || !raw_input.starts_with('/') {
        base_dir.clone()
    } else {
        let mut root = String::new();
        root.try_reserve(1).map_err(|_| Errno::NoMem)?;
        root.push('/');
        root
    };
    let mut queue: Vec<String> = Vec::new();
    for seg in raw_input.split('/').rev() {
        if !seg.is_empty() {
            let mut s = String::new();
            s.try_reserve(seg.len()).map_err(|_| Errno::NoMem)?;
            s.push_str(seg);
            queue.try_reserve(1).map_err(|_| Errno::NoMem)?;
            queue.push(s);
        }
    }
    let mut depth = 0usize;
    while let Some(comp) = queue.pop() {
        let is_last = queue.is_empty();
        if comp == "." {
            if fs::query(&cur, true)?.mode & 0xf000 != 0x4000 {
                return Err(Errno::NotDir);
            }
            continue;
        }
        if comp == ".." {
            if fs::query(&cur, true)?.mode & 0xf000 != 0x4000 {
                return Err(Errno::NotDir);
            }
            if beneath && cur == base_dir {
                return Err(Errno::CrossDevice);
            }
            if in_root && cur == base_dir {
                continue;
            }
            if let Some(i) = cur.rfind('/') {
                cur.truncate(i.max(1));
            }
            continue;
        }
        if comp.len() > 255 {
            return Err(Errno::NameTooLong);
        }
        if no_magiclinks
            && (cur == "/proc/self" || cur.starts_with("/proc/"))
            && matches!(comp.as_str(), "exe" | "fd" | "root" | "cwd")
        {
            return Err(Errno::Loop);
        }
        let mut next_path = String::new();
        next_path
            .try_reserve(cur.len() + comp.len() + 1)
            .map_err(|_| Errno::NoMem)?;
        next_path.push_str(&cur);
        if cur != "/" {
            next_path.push('/');
        }
        next_path.push_str(&comp);

        let check_final_nofollow = is_last
            && !trailing_slash
            && ((flags & O_NOFOLLOW != 0) || (flags & (O_CREAT | O_EXCL) == (O_CREAT | O_EXCL)));
        match fs::query(&next_path, false) {
            Ok(info) => {
                if no_xdev && info.dev != base_dev {
                    return Err(Errno::CrossDevice);
                }
                if info.mode & 0xf000 == 0xa000 {
                    if no_symlinks {
                        return Err(Errno::Loop);
                    }
                    if check_final_nofollow {
                        cur = next_path;
                        continue;
                    }
                    depth += 1;
                    if depth > 40 {
                        return Err(Errno::Loop);
                    }
                    let target = fs::read_link(info.inode_handle())?;
                    if target.starts_with('/') {
                        if beneath {
                            return Err(Errno::CrossDevice);
                        }
                        if in_root {
                            cur = base_dir.clone();
                        } else {
                            cur.clear();
                            cur.push('/');
                        }
                    }
                    for seg in target.split('/').rev() {
                        if !seg.is_empty() {
                            let mut s = String::new();
                            s.try_reserve(seg.len()).map_err(|_| Errno::NoMem)?;
                            s.push_str(seg);
                            queue.try_reserve(1).map_err(|_| Errno::NoMem)?;
                            queue.push(s);
                        }
                    }
                } else {
                    cur = next_path;
                }
            }
            Err(Errno::NoEntry) if is_last && (flags & O_CREAT != 0) => {
                cur = next_path;
            }
            Err(e) => return Err(e),
        }
    }
    if trailing_slash && cur != "/" {
        cur.try_reserve(1).map_err(|_| Errno::NoMem)?;
        cur.push('/');
    }
    openat_common(
        ctx,
        space,
        (-100isize) as usize,
        &cur,
        flags as usize,
        mode as usize,
        tgid,
        credentials,
    )
}

const MAX_HANDLE_SZ: u32 = 128;
const FILE_HANDLE_PAYLOAD_BYTES: u32 = 12;
const FILE_HANDLE_TYPE: i32 = 1;

/// Linux name_to_handle_at(2)：将路径或 FD 对应的持久文件系统对象编码为 `(dev, ino)` 文件句柄与 `mount_id`。
fn name_to_handle_at(
    ctx: &Context,
    space: &UserAddressSpace,
    a: [usize; 6],
    credentials: &Credentials,
) -> Result<usize, Errno> {
    const AT_FDCWD: isize = -100;
    const AT_SYMLINK_FOLLOW: u32 = 0x400;
    const AT_EMPTY_PATH: u32 = 0x1000;

    let flags = a[4] as u32;
    if flags & !(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH) != 0 {
        return Err(Errno::Invalid);
    }
    let mut raw_bytes = [0u8; 4];
    user_access::copy_from_user(space, a[2], &mut raw_bytes).map_err(|_| Errno::Fault)?;
    let handle_bytes = u32::from_ne_bytes(raw_bytes);
    if handle_bytes > MAX_HANDLE_SZ {
        return Err(Errno::Invalid);
    }

    let dirfd = a[0] as u32 as i32 as isize;
    let pathname = user_string(space, a[1])?;
    let empty = flags & AT_EMPTY_PATH != 0;
    let follow = flags & AT_SYMLINK_FOLLOW != 0;
    if pathname.is_empty() && !empty {
        return Err(Errno::NoEntry);
    }

    let (dev, ino) = if empty && pathname.is_empty() && dirfd != AT_FDCWD {
        let handle = ctx.get(dirfd as usize)?;
        let f = handle.lock();
        let meta = f.metadata()?;
        let ino = f.inode().map_err(|_| Errno::NotSupported)?;
        if fs::procfs::is_virtual_ino(ino) {
            return Err(Errno::NotSupported);
        }
        (meta.dev, ino)
    } else {
        let (_, info) =
            ctx.query_path_with_credentials(dirfd as usize, &pathname, empty, follow, credentials)?;
        let ino = info.inode_handle();
        if fs::procfs::is_virtual_ino(ino) {
            return Err(Errno::NotSupported);
        }
        (info.dev, ino)
    };

    let mount_id = (dev as i32).max(1);
    if handle_bytes < FILE_HANDLE_PAYLOAD_BYTES {
        user_access::copy_to_user(space, a[2], &FILE_HANDLE_PAYLOAD_BYTES.to_ne_bytes())
            .map_err(|_| Errno::Fault)?;
        user_access::copy_to_user(space, a[3], &mount_id.to_ne_bytes())
            .map_err(|_| Errno::Fault)?;
        return Err(Errno::Overflow);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&FILE_HANDLE_PAYLOAD_BYTES.to_ne_bytes());
    out[4..8].copy_from_slice(&FILE_HANDLE_TYPE.to_ne_bytes());
    out[8..16].copy_from_slice(&dev.to_ne_bytes());
    out[16..20].copy_from_slice(&ino.to_ne_bytes());
    user_access::copy_to_user(space, a[2], &out).map_err(|_| Errno::Fault)?;
    user_access::copy_to_user(space, a[3], &mount_id.to_ne_bytes()).map_err(|_| Errno::Fault)?;
    Ok(0)
}

/// Linux open_by_handle_at(2)：校验 CAP_DAC_READ_SEARCH 与挂载描述符后按文件句柄打开底层 inode。
fn open_by_handle_at(
    ctx: &mut Context,
    space: &UserAddressSpace,
    a: [usize; 6],
    credentials: &Credentials,
) -> Result<usize, Errno> {
    const AT_FDCWD: isize = -100;
    const O_CREAT: usize = 0x40;
    const O_TRUNC: usize = 0x200;
    const O_DIRECTORY: usize = 0x10000;
    const O_CLOEXEC: usize = 0x80000;
    const O_PATH: usize = 0x200000;

    if !credentials.has_cap(crate::task::CAP_DAC_READ_SEARCH) {
        return Err(Errno::Perm);
    }

    let mount_fd = a[0] as u32 as i32 as isize;
    let mount_dev = if mount_fd == AT_FDCWD {
        fs::query(&ctx.cwd()?, true)?.dev
    } else if mount_fd < 0 {
        return Err(Errno::BadF);
    } else {
        let h = ctx.get(mount_fd as usize)?;
        let f = h.lock();
        let ino = f.inode().map_err(|_| Errno::Stale)?;
        if fs::procfs::is_virtual_ino(ino) {
            return Err(Errno::Stale);
        }
        f.metadata().map_err(|_| Errno::Stale)?.dev
    };

    let mut hdr = [0u8; 8];
    user_access::copy_from_user(space, a[1], &mut hdr).map_err(|_| Errno::Fault)?;
    let handle_bytes = u32::from_ne_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let handle_type = i32::from_ne_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    if handle_bytes == 0
        || handle_bytes > MAX_HANDLE_SZ
        || handle_bytes != FILE_HANDLE_PAYLOAD_BYTES
        || handle_type != FILE_HANDLE_TYPE
    {
        return Err(Errno::Invalid);
    }
    let payload_ptr = a[1].checked_add(8).ok_or(Errno::Fault)?;
    let mut payload = [0u8; 12];
    user_access::copy_from_user(space, payload_ptr, &mut payload).map_err(|_| Errno::Fault)?;
    let dev = u64::from_ne_bytes([
        payload[0], payload[1], payload[2], payload[3], payload[4], payload[5], payload[6],
        payload[7],
    ]);
    let ino = u32::from_ne_bytes([payload[8], payload[9], payload[10], payload[11]]);
    if fs::procfs::is_virtual_ino(ino) || dev != mount_dev {
        return Err(Errno::Stale);
    }
    let meta = fs::metadata(ino).map_err(|_| Errno::Stale)?;
    if meta.dev != dev || meta.links == 0 {
        return Err(Errno::Stale);
    }

    let open_flags = a[2] & !O_CREAT;
    let o_path = open_flags & O_PATH != 0;
    let file_type = meta.mode & 0xf000;
    let is_dir = file_type == 0x4000;
    if file_type == 0xa000 && !o_path {
        return Err(Errno::Loop);
    }
    if open_flags & O_DIRECTORY != 0 && !is_dir {
        return Err(Errno::NotDir);
    }
    if is_dir && (open_flags & 3 != 0) && !o_path {
        return Err(Errno::IsDir);
    }
    if !o_path && (open_flags & O_TRUNC != 0) && (open_flags & 3 != 0) {
        fs::truncate(ino, 0)?;
    }
    let mut name = String::new();
    name.try_reserve(16).map_err(|_| Errno::NoMem)?;
    let _ = core::fmt::write(&mut name, format_args!("/#{}", ino));
    ctx.open_inode(ino, name, open_flags, open_flags & O_CLOEXEC != 0, is_dir)
}

/// fallocate(2)：支持默认预分配扩展、FALLOC_FL_KEEP_SIZE、FALLOC_FL_PUNCH_HOLE|KEEP_SIZE 与 FALLOC_FL_ZERO_RANGE。
fn fallocate_call(ctx: &Context, a: [usize; 6]) -> Result<usize, Errno> {
    const FALLOC_FL_KEEP_SIZE: u32 = 0x01;
    const FALLOC_FL_PUNCH_HOLE: u32 = 0x02;
    const FALLOC_FL_ZERO_RANGE: u32 = 0x10;
    const SUPPORTED_MODES: u32 = FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE;

    let mode = a[1] as u32;
    let offset = a[2] as i64;
    let len = a[3] as i64;
    if offset < 0 || len <= 0 {
        return Err(Errno::Invalid);
    }
    let end = (offset as u64)
        .checked_add(len as u64)
        .filter(|&e| e <= i64::MAX as u64)
        .ok_or(Errno::FileTooBig)?;
    if mode & !SUPPORTED_MODES != 0 {
        return Err(Errno::NotSupported);
    }
    if mode & FALLOC_FL_PUNCH_HOLE != 0 && mode & FALLOC_FL_KEEP_SIZE == 0 {
        return Err(Errno::NotSupported);
    }
    if mode & FALLOC_FL_PUNCH_HOLE != 0 && mode & FALLOC_FL_ZERO_RANGE != 0 {
        return Err(Errno::NotSupported);
    }

    let handle = ctx.get(a[0])?;
    let ino = {
        let f = handle.lock();
        if f.status_flags() & 0x200000 != 0 || f.status_flags() & 3 == 0 {
            return Err(Errno::BadF);
        }
        if f.is_directory() {
            return Err(Errno::IsDir);
        }
        if f.pipe_id().is_some() {
            return Err(Errno::SeekPipe);
        }
        if !f.is_regular_file()? {
            return Err(Errno::NoDevice);
        }
        f.inode()?
    };
    if mode & FALLOC_FL_KEEP_SIZE == 0 && end > ctx.fsize_limit() {
        return Err(Errno::FileTooBig);
    }

    if fs::memfd::is_memfd_ino(ino) {
        fs::memfd::fallocate(ino, mode, offset as usize, len as usize)?;
        return Ok(0);
    }

    let cur = fs::stat(ino)?.1;
    let keep = mode & FALLOC_FL_KEEP_SIZE != 0;
    if mode & FALLOC_FL_PUNCH_HOLE == 0 && end > cur {
        let stats = fs::filesystem_stats(ino)?;
        let bs = stats.block_size.max(4096);
        let needed_blocks = (end - cur).div_ceil(bs);
        if needed_blocks > stats.available_blocks {
            return Err(Errno::NoSpace);
        }
    }
    if mode & FALLOC_FL_PUNCH_HOLE != 0 {
        let zstart = (offset as u64).min(cur) as usize;
        let zend = end.min(cur) as usize;
        let zeros = [0u8; 4096];
        let mut pos = zstart;
        while pos < zend {
            let n = (zend - pos).min(zeros.len());
            fs::write(ino, pos, &zeros[..n])?;
            pos += n;
        }
    } else if mode & FALLOC_FL_ZERO_RANGE != 0 {
        if !keep && end > cur {
            fs::truncate(ino, end)?;
        }
        let limit = if keep { cur } else { end.max(cur) };
        let zstart = (offset as u64).min(limit) as usize;
        let zend = end.min(limit) as usize;
        let zeros = [0u8; 4096];
        let mut pos = zstart;
        while pos < zend {
            let n = (zend - pos).min(zeros.len());
            fs::write(ino, pos, &zeros[..n])?;
            pos += n;
        }
    } else if !keep && end > cur {
        fs::truncate(ino, end)?;
    }
    Ok(0)
}

/// memfd_create(2)：创建匿名内存文件描述符（支持 MFD_CLOEXEC/MFD_ALLOW_SEALING/MFD_NOEXEC_SEAL/MFD_EXEC）。
fn memfd_create(
    ctx: &mut Context,
    space: &UserAddressSpace,
    a: [usize; 6],
    credentials: &Credentials,
) -> Result<usize, Errno> {
    let name = user_access::read_cstr(space, a[0], 4096).map_err(|e| match e {
        user_access::CStrError::Fault => Errno::Fault,
        user_access::CStrError::NoMem => Errno::NoMem,
        user_access::CStrError::TooLong | user_access::CStrError::InvalidUtf8 => Errno::Invalid,
    })?;
    let flags = a[1] as u32;
    let ino = fs::memfd::create(&name, flags, credentials.euid, credentials.egid)?;
    ctx.open_memfd(ino, name, flags & fs::memfd::MFD_CLOEXEC != 0)
}

/// epoll_ctl(2)：解析 16 字节非紧凑 struct epoll_event（rv64/la64 布局）并操作 epoll 兴趣表。
fn epoll_ctl(ctx: &Context, space: &UserAddressSpace, a: [usize; 6]) -> Result<usize, Errno> {
    let epfd = a[0] as u32 as i32;
    let op = a[1] as u32 as i32;
    let fd = a[2] as u32 as i32;
    if epfd < 0 || fd < 0 {
        return Err(Errno::BadF);
    }
    let event = if op == fs::event::EPOLL_CTL_DEL {
        None
    } else if a[3] == 0 {
        return Err(Errno::Fault);
    } else {
        let mut raw = [0u8; 16];
        user_access::copy_from_user(space, a[3], &mut raw).map_err(|_| Errno::Fault)?;
        let events = u32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let data = u64::from_ne_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]);
        Some((events, data))
    };
    ctx.epoll_ctl(epfd as usize, op, fd as usize, event)?;
    Ok(0)
}

/// 解码 32 字节 struct itimerspec（interval + value）。
fn read_itimerspec(
    space: &UserAddressSpace,
    ptr: usize,
) -> Result<(core::time::Duration, core::time::Duration), Errno> {
    if ptr == 0 {
        return Err(Errno::Fault);
    }
    let mut raw = [0u8; 32];
    user_access::copy_from_user(space, ptr, &mut raw).map_err(|_| Errno::Fault)?;
    let parse_ts = |chunk: &[u8]| -> Result<core::time::Duration, Errno> {
        let sec = i64::from_ne_bytes(chunk[0..8].try_into().unwrap_or([0; 8]));
        let nsec = i64::from_ne_bytes(chunk[8..16].try_into().unwrap_or([0; 8]));
        if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
            return Err(Errno::Invalid);
        }
        Ok(core::time::Duration::new(sec as u64, nsec as u32))
    };
    Ok((parse_ts(&raw[0..16])?, parse_ts(&raw[16..32])?))
}

/// 编码并写回 32 字节 struct itimerspec。
fn write_itimerspec(
    space: &UserAddressSpace,
    ptr: usize,
    interval: core::time::Duration,
    value: core::time::Duration,
) -> Result<(), Errno> {
    let mut raw = [0u8; 32];
    raw[0..8].copy_from_slice(&(interval.as_secs() as i64).to_ne_bytes());
    raw[8..16].copy_from_slice(&(interval.subsec_nanos() as i64).to_ne_bytes());
    raw[16..24].copy_from_slice(&(value.as_secs() as i64).to_ne_bytes());
    raw[24..32].copy_from_slice(&(value.subsec_nanos() as i64).to_ne_bytes());
    user_access::copy_to_user(space, ptr, &raw).map_err(|_| Errno::Fault)
}

/// timerfd_settime(2)：先校验 flags 与 fd 类型，再读取新值与写回旧值，最后更新定时器状态。
fn timerfd_settime(ctx: &Context, space: &UserAddressSpace, a: [usize; 6]) -> Result<usize, Errno> {
    use crate::fs::event::{TFD_TIMER_ABSTIME, TFD_TIMER_CANCEL_ON_SET};
    let fd = a[0] as u32 as i32;
    if fd < 0 {
        return Err(Errno::BadF);
    }
    let flags = a[1] as u32 as usize;
    if flags & !(TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET) != 0 {
        return Err(Errno::Invalid);
    }
    let old = ctx.timerfd_gettime(fd as usize)?;
    let (interval, value) = read_itimerspec(space, a[2])?;
    if a[3] != 0 {
        write_itimerspec(space, a[3], old.0, old.1)?;
    }
    let _ = ctx.timerfd_settime(fd as usize, flags, interval, value)?;
    Ok(0)
}

/// timerfd_gettime(2)：先校验 fd 是否为 timerfd（EBADF/EINVAL），再写回 curr_value（EFAULT）。
fn timerfd_gettime(ctx: &Context, space: &UserAddressSpace, a: [usize; 6]) -> Result<usize, Errno> {
    let fd = a[0] as u32 as i32;
    if fd < 0 {
        return Err(Errno::BadF);
    }
    let (interval, value) = ctx.timerfd_gettime(fd as usize)?;
    if a[1] == 0 {
        return Err(Errno::Fault);
    }
    write_itimerspec(space, a[1], interval, value)?;
    Ok(0)
}

/// Linux truncate/ftruncate：检查有符号长度，按路径或可写 FD 调整普通文件长度。
fn truncate(
    nr: usize,
    ctx: &Context,
    space: &UserAddressSpace,
    a: [usize; 6],
    credentials: &Credentials,
) -> Result<usize, Errno> {
    let length = a[1] as i64;
    if length < 0 {
        return Err(Errno::Invalid);
    }
    if nr == sysnr::TRUNCATE {
        let path = user_string(space, a[0])?;
        let info = ctx.query((-100isize) as usize, &path, false, true)?;
        if info.mode & 0xf000 == 0x4000 {
            return Err(Errno::IsDir);
        }
        if info.mode & 0xf000 != 0x8000 {
            return Err(Errno::Invalid);
        }
        // 按有效身份校验路径遍历与目标写权限（W_OK = 2, AT_EACCESS = 0x200）。
        ctx.access((-100isize) as usize, &path, 2, 0x200, credentials)?;
        if (length as u64) > ctx.fsize_limit() {
            return Err(Errno::FileTooBig);
        }
        let ino = info.inode_handle();
        if fs::locks::has_leases() {
            fs::locks::break_lease(ino, true, false)?;
        }
        fs::truncate(ino, length as u64)?;
        if fs::inotify::has_dir_watches() {
            if let Ok(resolved) = ctx.path((-100isize) as usize, &path) {
                fs::inotify::notify_parent_path(ino, &resolved, false, fs::inotify::IN_MODIFY);
            }
        }
    } else {
        if (length as u64) > ctx.fsize_limit() {
            return Err(Errno::FileTooBig);
        }
        let handle = ctx.get(a[0] as u32 as usize)?;
        let lease_ino = if fs::locks::has_leases() {
            handle.lock().inode().ok()
        } else {
            None
        };
        if let Some(ino) = lease_ino {
            fs::locks::break_lease(ino, true, false)?;
        }
        let f = handle.lock();
        f.truncate(length as u64)?;
        if fs::inotify::has_dir_watches() {
            if let (Ok(ino), Some(p)) = (f.inode(), f.inode_path()) {
                fs::inotify::notify_parent_path(ino, p, false, fs::inotify::IN_MODIFY);
            }
        }
    }
    Ok(0)
}

/// Linux getdents64：按后端续读位置打包目录项，缓冲区不足时返回 EINVAL。
#[inline(never)]
fn getdents64(
    ctx: &Context,
    space: &UserAddressSpace,
    fd: usize,
    output: usize,
    count: usize,
) -> Result<usize, Errno> {
    let handle = ctx.get(fd)?;
    let mut f = handle.lock();
    f.check_access(true)?;
    if let Some(entries) = f.proc_fd_entries() {
        let mut out = [0u8; 4096];
        let cap = count.min(out.len());
        let mut used = 0;
        let mut full = false;
        let mut pos = f.offset();
        let total = 2 + entries.len();
        while pos < total {
            let mut num_buf = [0u8; 20];
            let (ino_val, dtype, name): (u64, u8, &[u8]) = if pos == 0 {
                (u64::from(u32::MAX - 17), 4, b".")
            } else if pos == 1 {
                (u64::from(u32::MAX - 15), 4, b"..")
            } else {
                let mut v = entries[pos - 2];
                let mut i = num_buf.len();
                if v == 0 {
                    i -= 1;
                    num_buf[i] = b'0';
                } else {
                    while v > 0 {
                        i -= 1;
                        num_buf[i] = b'0' + (v % 10) as u8;
                        v /= 10;
                    }
                }
                (u64::from(u32::MAX - 17) + (pos as u64), 10, &num_buf[i..])
            };
            let len = (19 + name.len() + 1 + 7) & !7;
            if used + len > cap {
                full = true;
                break;
            }
            let d = &mut out[used..used + len];
            d[..8].copy_from_slice(&ino_val.to_ne_bytes());
            d[8..16].copy_from_slice(&((pos + 1) as u64).to_ne_bytes());
            d[16..18].copy_from_slice(&(len as u16).to_ne_bytes());
            d[18] = dtype;
            d[19..19 + name.len()].copy_from_slice(name);
            used += len;
            pos += 1;
        }
        if full && used == 0 {
            return Err(Errno::Invalid);
        }
        user_access::copy_to_user(space, output, &out[..used]).map_err(|_| Errno::Fault)?;
        f.set_offset(pos);
        return Ok(used);
    }
    if let Some(entries) = f.pts_dir_entries() {
        let mut out = [0u8; 4096];
        let cap = count.min(out.len());
        let mut used = 0;
        let mut full = false;
        let mut pos = f.offset();
        // 固定条目: ".", "..", "ptmx"，随后是当前活跃的从端编号
        let total = 3 + entries.len();
        while pos < total {
            let mut num_buf = [0u8; 20];
            let (ino_val, dtype, name): (u64, u8, &[u8]) = if pos == 0 {
                (0x00ff_f000, 4, b".")
            } else if pos == 1 {
                (0x00ff_f000, 4, b"..")
            } else if pos == 2 {
                (0x00ff_f001, 2, b"ptmx")
            } else {
                let id = entries[pos - 3];
                let mut v = id as usize;
                let mut i = num_buf.len();
                if v == 0 {
                    i -= 1;
                    num_buf[i] = b'0';
                } else {
                    while v > 0 {
                        i -= 1;
                        num_buf[i] = b'0' + (v % 10) as u8;
                        v /= 10;
                    }
                }
                (0x00ff_f100 + u64::from(id), 2, &num_buf[i..])
            };
            let len = (19 + name.len() + 1 + 7) & !7;
            if used + len > cap {
                full = true;
                break;
            }
            let d = &mut out[used..used + len];
            d[..8].copy_from_slice(&ino_val.to_ne_bytes());
            d[8..16].copy_from_slice(&((pos + 1) as u64).to_ne_bytes());
            d[16..18].copy_from_slice(&(len as u16).to_ne_bytes());
            d[18] = dtype;
            d[19..19 + name.len()].copy_from_slice(name);
            used += len;
            pos += 1;
        }
        if full && used == 0 {
            return Err(Errno::Invalid);
        }
        user_access::copy_to_user(space, output, &out[..used]).map_err(|_| Errno::Fault)?;
        f.set_offset(pos);
        return Ok(used);
    }
    let ino = f.directory()?;
    if f.detached_directory() {
        return Err(Errno::NoEntry);
    }
    let mut out = [0u8; 4096];
    let cap = count.min(out.len());
    let mut used = 0;
    use fs::DirEntryKind;

    let mut full = false;
    let offset = fs::read_dir(ino, f.offset(), |entry| {
        let len = (19 + entry.name.len() + 1 + 7) & !7;
        if used + len > cap {
            full = true;
            return false;
        }
        let d = &mut out[used..used + len];
        d[..8].copy_from_slice(&(entry.inode as u64).to_ne_bytes());
        d[8..16].copy_from_slice(&(entry.next as u64).to_ne_bytes());
        d[16..18].copy_from_slice(&(len as u16).to_ne_bytes());
        d[18] = match entry.kind {
            DirEntryKind::Fifo => 1,
            DirEntryKind::Character => 2,
            DirEntryKind::Directory => 4,
            DirEntryKind::Block => 6,
            DirEntryKind::File => 8,
            DirEntryKind::Symlink => 10,
            DirEntryKind::Socket => 12,
            DirEntryKind::Unknown => 0,
        };
        d[19..19 + entry.name.len()].copy_from_slice(entry.name);
        used += len;
        true
    })?;
    if full && used == 0 {
        return Err(Errno::Invalid);
    }
    user_access::copy_to_user(space, output, &out[..used]).map_err(|_| Errno::Fault)?;
    f.set_offset(offset);
    Ok(used)
}

/// Linux symlinkat：在指定目录下创建保存 UTF-8 目标的符号链接。
fn symlinkat(
    ctx: &Context,
    space: &UserAddressSpace,
    a: [usize; 6],
    credentials: &Credentials,
) -> Result<usize, Errno> {
    let target = user_string(space, a[0])?;
    let path = user_string(space, a[2])?;
    ctx.symlink(
        a[1] as u32 as i32 as isize as usize,
        &path,
        &target,
        credentials,
    )?;
    Ok(0)
}

/// Linux linkat：检查目录访问权限后创建硬链接，可跟随源路径末项的符号链接。
fn linkat(
    ctx: &Context,
    space: &UserAddressSpace,
    a: [usize; 6],
    credentials: &Credentials,
) -> Result<usize, Errno> {
    const AT_SYMLINK_FOLLOW: u32 = 0x400;
    let flags = a[4] as u32;
    if flags & !(AT_SYMLINK_FOLLOW | 0x1000) != 0 {
        return Err(Errno::Invalid);
    }
    let old = user_string(space, a[1])?;
    let new = user_string(space, a[3])?;
    ctx.link(
        a[0] as u32 as i32 as isize as usize,
        &old,
        a[2] as u32 as i32 as isize as usize,
        &new,
        flags,
        credentials,
    )?;
    Ok(0)
}

/// Linux renameat/renameat2：支持普通改名、`RENAME_NOREPLACE`、`RENAME_EXCHANGE` 与 `RENAME_WHITEOUT`。
fn renameat(
    nr: usize,
    ctx: &Context,
    space: &UserAddressSpace,
    a: [usize; 6],
    credentials: &Credentials,
) -> Result<usize, Errno> {
    let flags = if nr == sysnr::RENAMEAT2 {
        a[4] as u32
    } else {
        0
    };
    let old = user_string(space, a[1])?;
    let new = user_string(space, a[3])?;
    ctx.rename(
        a[0] as u32 as i32 as isize as usize,
        &old,
        a[2] as u32 as i32 as isize as usize,
        &new,
        flags,
        credentials,
    )?;
    Ok(0)
}

/// Linux utimensat：支持路径、FD、NOW/OMIT、末项不跟随、沿途目录搜索与属主/写/不可变权限校验。
fn utimensat(
    ctx: &Context,
    space: &UserAddressSpace,
    a: [usize; 6],
    credentials: &Credentials,
) -> Result<usize, Errno> {
    use fs::{TimeUpdate, Timestamp};
    let mut raw = [0; 32];
    if a[2] != 0 {
        user_access::copy_from_user(space, a[2], &mut raw).map_err(|_| Errno::Fault)?;
    }
    let values: [i64; 4] =
        core::array::from_fn(|i| i64::from_ne_bytes(core::array::from_fn(|j| raw[i * 8 + j])));
    let omit = (1 << 30) - 2;
    if a[2] != 0 && values[1] == omit && values[3] == omit {
        return Ok(0);
    }
    let flags = a[3] as u32;
    if flags & !(0x100 | 0x1000) != 0 {
        return Err(Errno::Invalid);
    }
    let parse = |sec, nsec| match nsec {
        n if n == omit => Ok(TimeUpdate::Omit),
        n if n == omit + 1 => Ok(TimeUpdate::Now),
        0..=999_999_999 => Ok(TimeUpdate::Set(Timestamp {
            sec,
            nsec: nsec as u32,
        })),
        _ => Err(Errno::Invalid),
    };
    let times_was_null = a[2] == 0;
    let times = if times_was_null {
        [TimeUpdate::Now; 2]
    } else {
        [parse(values[0], values[1])?, parse(values[2], values[3])?]
    };
    let dir = a[0] as u32 as i32 as isize as usize;
    if a[1] == 0 && dir as isize != -100 {
        if flags != 0 {
            return Err(Errno::Invalid);
        }
        return ctx
            .get(dir)?
            .lock()
            .update_times(times, times_was_null, credentials)
            .map(|_| 0);
    }
    let path = user_string(space, a[1])?;
    if path.is_empty() && flags & 0x1000 != 0 && dir as isize != -100 {
        return ctx
            .get(dir)?
            .lock()
            .update_times(times, times_was_null, credentials)
            .map(|_| 0);
    }
    let (_, info) = ctx.query_path_with_credentials(
        dir,
        &path,
        flags & 0x1000 != 0,
        flags & 0x100 == 0,
        credentials,
    )?;
    fs::update_times(info.inode_handle(), times, times_was_null, credentials)?;
    Ok(0)
}

/// Linux fchown/fchownat：按 FD 或路径修改 Ext4 对象的归属。
fn chown(
    nr: usize,
    ctx: &Context,
    space: &UserAddressSpace,
    a: [usize; 6],
    credentials: &Credentials,
) -> Result<usize, Errno> {
    const AT_FDCWD: isize = -100;
    const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
    const AT_EMPTY_PATH: u32 = 0x1000;
    const O_PATH: usize = 0x200000;

    let id = |raw: usize| {
        let value = raw as u32;
        (value != u32::MAX).then_some(value)
    };
    let fd_inode = |fd, allow_path: bool| {
        let file = ctx.get(fd)?;
        let file = file.lock();
        if !allow_path && file.status_flags() & O_PATH != 0 {
            return Err(Errno::BadF);
        }
        file.inode().map_err(|_| Errno::NotSupported)
    };

    let (ino, uid, gid) = if nr == sysnr::FCHOWN {
        (fd_inode(a[0] as u32 as usize, false)?, id(a[1]), id(a[2]))
    } else {
        let flags = a[4] as u32;
        if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
            return Err(Errno::Invalid);
        }
        let dir = a[0] as u32 as i32 as isize;
        let path = user_string(space, a[1])?;
        let empty = flags & AT_EMPTY_PATH != 0;
        let ino = if empty && path.is_empty() && dir != AT_FDCWD {
            fd_inode(dir as usize, true)?
        } else {
            ctx.query_path_with_credentials(
                dir as usize,
                &path,
                empty,
                flags & AT_SYMLINK_NOFOLLOW == 0,
                credentials,
            )?
            .1
            .inode_handle()
        };
        (ino, id(a[2]), id(a[3]))
    };
    fs::set_owner(ino, uid, gid, credentials)?;
    Ok(0)
}

/// Linux statfs/fstatfs：查询路径或 FD 所属卷，写回 120 字节的统计结构。
fn statfs(
    nr: usize,
    ctx: &Context,
    space: &UserAddressSpace,
    a: [usize; 6],
    credentials: &Credentials,
) -> Result<usize, Errno> {
    let stats = if nr == sysnr::STATFS {
        let path = user_string(space, a[0])?;
        if let Some(pty_path) = fs::pty::parse_dev_pty_path(&path) {
            match pty_path {
                fs::pty::DevPtyPath::PtsDir | fs::pty::DevPtyPath::Ptmx => {
                    fs::simple_filesystem_stats(0x1cd1)
                }
                fs::pty::DevPtyPath::PtsSlave(id) => {
                    if !fs::pty::exists(id) {
                        return Err(Errno::NoEntry);
                    }
                    fs::simple_filesystem_stats(0x1cd1)
                }
                fs::pty::DevPtyPath::DevTty => fs::simple_filesystem_stats(0x0102_1994),
            }
        } else {
            let info =
                ctx.query_with_credentials((-100isize) as usize, &path, true, credentials)?;
            fs::filesystem_stats(info.inode_handle())?
        }
    } else {
        ctx.get(a[0] as u32 as usize)?.lock().filesystem_stats()?
    };
    let mut out = [0; 120];
    for (i, value) in [
        stats.kind,
        stats.block_size,
        stats.blocks,
        stats.free_blocks,
        stats.available_blocks,
        stats.files,
        stats.free_files,
        stats.id,
        255,
        stats.block_size,
        stats.flags,
    ]
    .iter()
    .enumerate()
    {
        out[i * 8..i * 8 + 8].copy_from_slice(&value.to_ne_bytes());
    }
    user_access::copy_to_user(space, a[1], &out).map_err(|_| Errno::Fault)?;
    Ok(0)
}

/// Linux readlinkat：读取末项链接，不补 NUL；缓冲区不足时返回截断长度。
fn readlinkat(
    ctx: &Context,
    space: &UserAddressSpace,
    a: [usize; 6],
    credentials: &Credentials,
) -> Result<usize, Errno> {
    let capacity = a[3] as u32 as i32;
    if capacity <= 0 {
        return Err(Errno::Invalid);
    }
    let path = user_string(space, a[1])?;
    let dir = a[0] as u32 as i32 as isize as usize;
    if let Ok(resolved) = ctx.path(dir, &path) {
        let magic_target: Option<String> = if resolved == "/proc/self/exe" {
            let s = ctx.exe_path()?;
            let mut out = String::new();
            out.try_reserve(s.len()).map_err(|_| Errno::NoMem)?;
            out.push_str(s);
            Some(out)
        } else if resolved == "/proc/self/cwd" {
            Some(ctx.cwd()?)
        } else if resolved == "/proc/self/root" {
            let mut out = String::new();
            out.try_reserve(1).map_err(|_| Errno::NoMem)?;
            out.push('/');
            Some(out)
        } else if let Some(fd_str) = resolved.strip_prefix("/proc/self/fd/") {
            if !fd_str.is_empty() && fd_str.bytes().all(|b| b.is_ascii_digit()) {
                let target_fd: usize = fd_str.parse().map_err(|_| Errno::NoEntry)?;
                Some(ctx.fd_path(target_fd)?)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(target) = magic_target {
            let n = target.len().min(capacity as usize);
            user_access::copy_to_user(space, a[2], &target.as_bytes()[..n])
                .map_err(|_| Errno::Fault)?;
            return Ok(n);
        }
    }
    let is_privileged =
        credentials.fsuid == 0 || credentials.has_cap(crate::task::CAP_DAC_READ_SEARCH);
    let info = if is_privileged || path.is_empty() {
        ctx.query(dir, &path, true, false)?
    } else {
        ctx.query_path_with_credentials(dir, &path, true, false, credentials)?
            .1
    };
    if info.mode & 0xf000 != 0xa000 {
        return Err(if path.is_empty() {
            Errno::NoEntry
        } else {
            Errno::Invalid
        });
    }
    let target = fs::read_link(info.inode_handle())?;
    let n = target.len().min(capacity as usize);
    user_access::copy_to_user(space, a[2], &target.as_bytes()[..n]).map_err(|_| Errno::Fault)?;
    Ok(n)
}

/// Linux flock(2)：按打开文件描述（OFD）施加共享锁、独占锁或解锁。
fn flock_call(ctx: &Context, fd: usize, operation: u32, tgid: u32) -> Result<usize, Errno> {
    let handle = ctx.get(fd)?;
    let (key, ofd_id, flags) = {
        let f = handle.lock();
        (f.lock_key(), f.ofd_id(), f.status_flags())
    };
    if flags & 0x200000 != 0 {
        return Err(Errno::BadF);
    }
    fs::locks::flock(key, ofd_id, tgid, ctx.locks_limit(), operation)?;
    Ok(0)
}

/// Linux `inode_init_owner`：父目录带 `S_ISGID (0o2000)` 时继承属组；
/// 目录继承 `S_ISGID`，非目录在调用者既无 `CAP_FSETID` 又不属于该组时剥离 `S_ISGID`。
fn init_inode_owner(
    parent_meta: &fs::Metadata,
    requested_mode: u16,
    is_dir: bool,
    credentials: &Credentials,
) -> (u16, (u32, u32)) {
    const CAP_FSETID: u32 = 4;
    let mut perm = requested_mode & 0o7777;
    let gid = if parent_meta.mode & 0o2000 != 0 {
        if is_dir {
            perm |= 0o2000;
        } else if !credentials.has_cap(CAP_FSETID)
            && parent_meta.gid != credentials.fsgid
            && !credentials.groups.contains(&parent_meta.gid)
        {
            perm &= !0o2000;
        }
        parent_meta.gid
    } else {
        credentials.fsgid
    };
    (perm, (credentials.fsuid, gid))
}

/// Linux fcntl：基础 FD 控制、管道容量、文件租约与 POSIX/OFD 字节区间记录锁。
#[allow(clippy::too_many_arguments)]
fn fcntl(
    ctx: &mut Context,
    space: &UserAddressSpace,
    fd: usize,
    command: u32,
    argument: usize,
    tid: u32,
    tgid: u32,
    credentials: &Credentials,
) -> Result<usize, Errno> {
    const F_GETLK: u32 = 5;
    const F_SETLK: u32 = 6;
    const F_SETLKW: u32 = 7;
    const F_OFD_GETLK: u32 = 36;
    const F_OFD_SETLK: u32 = 37;
    const F_OFD_SETLKW: u32 = 38;

    let handle = ctx.get(fd)?;
    match command {
        0 | 1030 => ctx.install_from(handle, argument as u32 as usize, command == 1030),
        1 => ctx.descriptor_flags(fd),
        2 => ctx.set_descriptor_flags(fd, argument as u32 as usize),
        3 => Ok(handle.lock().status_flags()),
        4 => handle
            .lock()
            .set_status_flags_with_fd(argument as u32 as usize, fd as i32),
        fs::fasync::F_SETOWN => {
            let f = handle.lock();
            let flags = f.status_flags();
            if flags & 0x200000 != 0 {
                return Err(Errno::BadF);
            }
            let raw = argument as i32;
            if raw == i32::MIN {
                return Err(Errno::Invalid);
            }
            let (owner_type, owner_pid) = if raw < 0 {
                (fs::fasync::F_OWNER_PGRP, -raw)
            } else {
                (fs::fasync::F_OWNER_PID, raw)
            };
            fs::fasync::set_owner(
                f.ofd_id(),
                f.async_wake_id(),
                flags & fs::fasync::O_ASYNC != 0,
                owner_type,
                owner_pid,
                fd as i32,
            )?;
            Ok(0)
        }
        fs::fasync::F_GETOWN => {
            let f = handle.lock();
            if f.status_flags() & 0x200000 != 0 {
                return Err(Errno::BadF);
            }
            let (owner_type, owner_pid) = fs::fasync::get_owner(f.ofd_id());
            if owner_pid == 0 {
                Ok(0)
            } else if owner_type == fs::fasync::F_OWNER_PGRP {
                Ok((-owner_pid) as isize as usize)
            } else {
                Ok(owner_pid as usize)
            }
        }
        fs::fasync::F_SETOWN_EX => {
            let mut raw = [0u8; 8];
            user_access::copy_from_user(space, argument, &mut raw).map_err(|_| Errno::Fault)?;
            let owner_type = i32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let owner_pid = i32::from_ne_bytes([raw[4], raw[5], raw[6], raw[7]]);
            let f = handle.lock();
            let flags = f.status_flags();
            if flags & 0x200000 != 0 {
                return Err(Errno::BadF);
            }
            fs::fasync::set_owner(
                f.ofd_id(),
                f.async_wake_id(),
                flags & fs::fasync::O_ASYNC != 0,
                owner_type,
                owner_pid,
                fd as i32,
            )?;
            Ok(0)
        }
        fs::fasync::F_GETOWN_EX => {
            let f = handle.lock();
            if f.status_flags() & 0x200000 != 0 {
                return Err(Errno::BadF);
            }
            let (owner_type, owner_pid) = fs::fasync::get_owner(f.ofd_id());
            drop(f);
            let mut raw = [0u8; 8];
            raw[0..4].copy_from_slice(&owner_type.to_ne_bytes());
            raw[4..8].copy_from_slice(&owner_pid.to_ne_bytes());
            user_access::copy_to_user(space, argument, &raw).map_err(|_| Errno::Fault)?;
            Ok(0)
        }
        fs::fasync::F_SETSIG => {
            let raw = argument as i32;
            if !(0..=64).contains(&raw) {
                return Err(Errno::Invalid);
            }
            let f = handle.lock();
            let flags = f.status_flags();
            if flags & 0x200000 != 0 {
                return Err(Errno::BadF);
            }
            fs::fasync::set_sig(
                f.ofd_id(),
                f.async_wake_id(),
                flags & fs::fasync::O_ASYNC != 0,
                raw as u8,
                fd as i32,
            )?;
            Ok(0)
        }
        fs::fasync::F_GETSIG => {
            let f = handle.lock();
            if f.status_flags() & 0x200000 != 0 {
                return Err(Errno::BadF);
            }
            Ok(usize::from(fs::fasync::get_sig(f.ofd_id())))
        }
        fs::locks::F_SETLEASE => {
            const CAP_LEASE: u32 = 28;
            let lease_type = argument as i32;
            if !matches!(
                lease_type,
                fs::locks::F_RDLCK | fs::locks::F_WRLCK | fs::locks::F_UNLCK
            ) {
                return Err(Errno::Invalid);
            }
            let (ino, ofd_id, flags, is_reg) = {
                let f = handle.lock();
                let flags = f.status_flags();
                if flags & 0x200000 != 0 {
                    return Err(Errno::BadF);
                }
                let is_reg = f.is_regular_file()?;
                let ino = if is_reg { f.inode()? } else { 0 };
                (ino, f.ofd_id(), flags, is_reg)
            };
            if !is_reg {
                return Err(Errno::Invalid);
            }
            let meta = fs::metadata(ino)?;
            if credentials.fsuid != meta.uid && !credentials.has_cap(CAP_LEASE) {
                return Err(Errno::Access);
            }
            let (total_opens, writer_opens) = if lease_type == fs::locks::F_UNLCK {
                (0, 0)
            } else {
                let (t, mut w) = crate::task::count_inode_opens(ino, ctx);
                if flags & 3 != 0 && w == 0 {
                    w = 1;
                }
                (t.max(1), w)
            };
            fs::locks::set_lease(
                ino,
                ofd_id,
                tgid,
                fd as i32,
                lease_type,
                total_opens,
                writer_opens,
            )?;
            Ok(0)
        }
        fs::locks::F_GETLEASE => {
            let (ino, ofd_id, is_reg) = {
                let f = handle.lock();
                if f.status_flags() & 0x200000 != 0 {
                    return Err(Errno::BadF);
                }
                let is_reg = f.is_regular_file()?;
                let ino = if is_reg { f.inode()? } else { 0 };
                (ino, f.ofd_id(), is_reg)
            };
            if !is_reg {
                return Ok(fs::locks::F_UNLCK as usize);
            }
            Ok(fs::locks::get_lease(ino, ofd_id) as usize)
        }
        1031 => {
            const CAP_SYS_RESOURCE: u32 = 24;
            handle.lock().set_pipe_size(
                argument as u32 as usize,
                credentials.has_cap(CAP_SYS_RESOURCE),
            )
        }
        1032 => handle.lock().pipe_size(),
        1033 => {
            // F_ADD_SEALS：仅 memfd 支持，要求可写 FD 且未施加 F_SEAL_SEAL。
            let (ino, flags) = {
                let f = handle.lock();
                (f.inode().map_err(|_| Errno::Invalid)?, f.status_flags())
            };
            if !fs::memfd::is_memfd_ino(ino) {
                return Err(Errno::Invalid);
            }
            if flags & 3 == 0 {
                return Err(Errno::Perm);
            }
            fs::memfd::add_seals(ino, argument as u32)?;
            Ok(0)
        }
        1034 => {
            // F_GET_SEALS：查询 memfd 当前封存位掩码。
            let ino = handle.lock().inode().map_err(|_| Errno::Invalid)?;
            if !fs::memfd::is_memfd_ino(ino) {
                return Err(Errno::Invalid);
            }
            Ok(fs::memfd::get_seals(ino)? as usize)
        }
        F_GETLK | F_SETLK | F_SETLKW | F_OFD_GETLK | F_OFD_SETLK | F_OFD_SETLKW => {
            let ofd_cmd = matches!(command, F_OFD_GETLK | F_OFD_SETLK | F_OFD_SETLKW);
            let mut raw = [0u8; 32];
            user_access::copy_from_user(space, argument, &mut raw).map_err(|_| Errno::Fault)?;
            let l_type = i16::from_ne_bytes([raw[0], raw[1]]);
            let l_whence = i16::from_ne_bytes([raw[2], raw[3]]);
            let l_start = i64::from_ne_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]);
            let l_len = i64::from_ne_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]);
            let l_pid = i32::from_ne_bytes([raw[24], raw[25], raw[26], raw[27]]);

            if ofd_cmd && l_pid != 0 {
                return Err(Errno::Invalid);
            }
            let (key, ofd_id, flags, base) = {
                let f = handle.lock();
                let flags = f.status_flags();
                if flags & 0x200000 != 0 {
                    return Err(Errno::BadF);
                }
                let base: i64 = match l_whence {
                    0 => 0,
                    1 => i64::try_from(f.offset()).map_err(|_| Errno::Invalid)?,
                    2 => i64::try_from(f.lock_file_size()?).map_err(|_| Errno::Invalid)?,
                    _ => return Err(Errno::Invalid),
                };
                (f.lock_key(), f.ofd_id(), flags, base)
            };

            let origin = base.checked_add(l_start).ok_or(Errno::Invalid)?;
            let (start, end) = match l_len.cmp(&0) {
                core::cmp::Ordering::Equal => {
                    if origin < 0 {
                        return Err(Errno::Invalid);
                    }
                    (origin as u64, u64::MAX)
                }
                core::cmp::Ordering::Greater => {
                    if origin < 0 {
                        return Err(Errno::Invalid);
                    }
                    let hi = origin.checked_add(l_len - 1).ok_or(Errno::Invalid)?;
                    (origin as u64, hi as u64)
                }
                core::cmp::Ordering::Less => {
                    let lo = origin.checked_add(l_len).ok_or(Errno::Invalid)?;
                    if lo < 0 || origin <= 0 {
                        return Err(Errno::Invalid);
                    }
                    (lo as u64, (origin - 1) as u64)
                }
            };

            let owner = if ofd_cmd {
                fs::locks::LockOwner::Ofd(ofd_id)
            } else {
                fs::locks::LockOwner::Process(tgid)
            };

            if matches!(command, F_GETLK | F_OFD_GETLK) {
                let exclusive = match l_type {
                    0 => false,
                    1 => true,
                    _ => return Err(Errno::Invalid),
                };
                if let Some(c) = fs::locks::get_record_lock(key, owner, exclusive, start, end) {
                    let c_type: i16 = if c.exclusive { 1 } else { 0 };
                    let c_len: i64 = if c.end == u64::MAX {
                        0
                    } else {
                        i64::try_from(c.end - c.start + 1).unwrap_or(0)
                    };
                    raw[0..2].copy_from_slice(&c_type.to_ne_bytes());
                    raw[2..4].copy_from_slice(&0i16.to_ne_bytes());
                    raw[8..16].copy_from_slice(&(c.start as i64).to_ne_bytes());
                    raw[16..24].copy_from_slice(&c_len.to_ne_bytes());
                    raw[24..28].copy_from_slice(&c.pid.to_ne_bytes());
                } else {
                    raw[0..2].copy_from_slice(&2i16.to_ne_bytes());
                }
                user_access::copy_to_user(space, argument, &raw).map_err(|_| Errno::Fault)?;
                return Ok(0);
            }

            let exclusive = match l_type {
                0 => {
                    if flags & 3 == 1 {
                        return Err(Errno::BadF);
                    }
                    Some(false)
                }
                1 => {
                    if flags & 3 == 0 {
                        return Err(Errno::BadF);
                    }
                    Some(true)
                }
                2 => None,
                _ => return Err(Errno::Invalid),
            };
            let blocking = matches!(command, F_SETLKW | F_OFD_SETLKW);
            fs::locks::set_record_lock(
                key,
                owner,
                tgid,
                ctx.locks_limit(),
                tid,
                exclusive,
                start,
                end,
                blocking,
            )?;
            Ok(0)
        }
        _ => Err(Errno::Invalid),
    }
}

const MAX_IOV: usize = 1024;
const MAX_RW_COUNT: usize = 0x7fff_f000;

#[derive(Clone, Copy)]
struct UserBuffer {
    address: usize,
    len: usize,
}

/// 在复制数据前校验数值范围，实际映射和权限由 user_access 逐页检查。
fn buffer(address: usize, len: usize) -> Result<UserBuffer, Errno> {
    if len != 0
        && address.checked_add(len).ok_or(Errno::Fault)? > crate::mm::address_space::USER_TOP
    {
        return Err(Errno::Fault);
    }
    Ok(UserBuffer { address, len })
}

/// 先复制全部 iovec 描述符，避免用户缓冲区覆盖尚未导入的描述符。
fn import_iov(
    space: &UserAddressSpace,
    address: usize,
    count: usize,
) -> Result<Vec<UserBuffer>, Errno> {
    if count > MAX_IOV {
        return Err(Errno::Invalid);
    }
    let mut buffers = Vec::new();
    buffers.try_reserve_exact(count).map_err(|_| Errno::NoMem)?;
    let mut total = 0usize;
    for i in 0..count {
        let mut pair = [0u8; 16];
        let pointer = address.checked_add(i * 16).ok_or(Errno::Fault)?;
        user_access::copy_from_user(space, pointer, &mut pair).map_err(|_| Errno::Fault)?;
        let base = usize::from_ne_bytes(pair[..8].try_into().map_err(|_| Errno::Invalid)?);
        let len = usize::from_ne_bytes(pair[8..].try_into().map_err(|_| Errno::Invalid)?);
        total = total
            .checked_add(len)
            .filter(|n| *n <= isize::MAX as usize)
            .ok_or(Errno::Invalid)?;
        buffers.push(buffer(base, len)?);
    }
    Ok(buffers)
}

struct UserIo<'a> {
    buffers: &'a [UserBuffer],
    index: usize,
    offset: usize,
}
impl UserIo<'_> {
    fn skip(&mut self, mut bytes: usize) {
        while bytes > 0 && self.index < self.buffers.len() {
            let rem = self.buffers[self.index].len - self.offset;
            if bytes < rem {
                self.offset += bytes;
                return;
            }
            bytes -= rem;
            self.index += 1;
            self.offset = 0;
        }
    }

    fn copy(
        &mut self,
        len: usize,
        mut copy: impl FnMut(usize, usize, usize) -> Result<(), Errno>,
    ) -> Result<usize, Errno> {
        let mut done = 0;
        while done < len && self.index < self.buffers.len() {
            let b = self.buffers[self.index];
            if self.offset == b.len {
                self.index += 1;
                self.offset = 0;
                continue;
            }
            let address = b.address.checked_add(self.offset).ok_or(Errno::Fault)?;
            let n = (b.len - self.offset)
                .min(len - done)
                .min(4096 - address % 4096);
            if let Err(error) = copy(address, done, n) {
                return if done != 0 { Ok(done) } else { Err(error) };
            }
            self.offset += n;
            done += n;
        }
        Ok(done)
    }
}

/// sync_file_range(2)：校验 flags、负偏移/长度、溢出与文件类型后同步对应范围。
fn sync_file_range(ctx: &Context, a: [usize; 6]) -> Result<usize, Errno> {
    let flags = a[3] as u32;
    if flags & !7 != 0 {
        return Err(Errno::Invalid);
    }
    let offset = a[1] as i64;
    let nbytes = a[2] as i64;
    if offset < 0 || nbytes < 0 {
        return Err(Errno::Invalid);
    }
    if nbytes > 0
        && (offset as u64)
            .checked_add(nbytes as u64)
            .is_none_or(|end| end > i64::MAX as u64)
    {
        return Err(Errno::Invalid);
    }
    let handle = ctx.get(a[0])?;
    handle.lock().sync_file_range(flags != 0)?;
    Ok(0)
}

/// 普通与定位、单缓冲区与向量 I/O 共用搬运流程；定位偏移不写入打开文件对象。
#[allow(clippy::too_many_arguments)]
fn rw(
    nr: usize,
    a: [usize; 6],
    space: &UserAddressSpace,
    ctx: &Context,
    tgid: u32,
    pipe_write_done: &mut usize,
    sigpipe: &mut bool,
) -> Result<usize, Errno> {
    const RWF_HIPRI: u32 = 0x01;
    const RWF_DSYNC: u32 = 0x02;
    const RWF_SYNC: u32 = 0x04;
    const RWF_NOWAIT: u32 = 0x08;
    const RWF_APPEND: u32 = 0x10;
    const RWF_SUPPORTED: u32 = RWF_HIPRI | RWF_DSYNC | RWF_SYNC | RWF_NOWAIT | RWF_APPEND;

    let reading = matches!(
        nr,
        sysnr::READ | sysnr::READV | sysnr::PREAD64 | sysnr::PREADV | sysnr::PREADV2
    );
    let vector = matches!(
        nr,
        sysnr::READV
            | sysnr::WRITEV
            | sysnr::PREADV
            | sysnr::PWRITEV
            | sysnr::PREADV2
            | sysnr::PWRITEV2
    );
    let v2 = matches!(nr, sysnr::PREADV2 | sysnr::PWRITEV2);
    let rwf_flags = if v2 { a[5] as u32 } else { 0 };
    if v2 && rwf_flags & !RWF_SUPPORTED != 0 {
        return Err(Errno::NotSupported);
    }

    // rv64/la64 的 pos_l 已容纳完整 64 位偏移；preadv2/pwritev2 允许 pos == -1 表示使用并更新当前文件偏移。
    let offset = match nr {
        sysnr::PREAD64 | sysnr::PWRITE64 | sysnr::PREADV | sysnr::PWRITEV => {
            if (a[3] as isize) < 0 {
                return Err(Errno::Invalid);
            }
            Some(a[3])
        }
        sysnr::PREADV2 | sysnr::PWRITEV2 => {
            let pos = a[3] as i64;
            match pos.cmp(&-1) {
                core::cmp::Ordering::Equal => None,
                core::cmp::Ordering::Less => return Err(Errno::Invalid),
                core::cmp::Ordering::Greater => Some(pos as usize),
            }
        }
        _ => None,
    };
    let handle = ctx.get(a[0])?;
    let mut file = handle.lock();
    // 仅控制终端从设备在锁外执行后台进程组 SIGTTIN/SIGTTOU 校验，常规文件/管道/套接字单次加锁直通。
    if offset.is_none() {
        if let Some((pty_id, tty_session, tty_fg_pgrp, tostop)) = file.pty_slave_jobctl_info() {
            drop(file);
            fs::pty::check_background_io(tgid, pty_id, tty_session, tty_fg_pgrp, !reading, tostop)?;
            file = handle.lock();
        }
    }
    if offset.is_some() {
        file.check_positioned()?;
    }
    file.check_access(reading)?;
    if v2 && rwf_flags & RWF_NOWAIT != 0 && !file.supports_nowait() {
        return Err(Errno::NotSupported);
    }
    let force_append = !reading && v2 && (rwf_flags & RWF_APPEND != 0);
    let fsize_limit = ctx.fsize_limit();
    let res = if vector {
        let buffers = import_iov(space, a[1], a[2])?;
        transfer(
            space,
            &mut file,
            &buffers,
            reading,
            offset,
            force_append,
            fsize_limit,
            pipe_write_done,
            sigpipe,
        )
    } else {
        let b = buffer(a[1], a[2])?;
        transfer(
            space,
            &mut file,
            &[b],
            reading,
            offset,
            force_append,
            fsize_limit,
            pipe_write_done,
            sigpipe,
        )
    };
    if let Ok(done) = res {
        if !reading && done > 0 && (rwf_flags & (RWF_DSYNC | RWF_SYNC) != 0) {
            file.sync_if_inode();
        }
    }
    let pending_tty_sig = if !reading {
        file.take_pending_tty_sig()
    } else {
        None
    };
    let async_ev = if matches!(res, Ok(done) if done > 0) {
        file.async_io_event(reading)
    } else {
        None
    };
    drop(file);
    if let Some((pgid, sig)) = pending_tty_sig {
        crate::task::send_pgrp_signal(pgid, sig);
    }
    if let Some((wake_id, code, band)) = async_ev {
        fs::fasync::enqueue(wake_id, code, band);
    }
    res
}

/// 小读写直接走栈上 1024 字节缓冲，避免自旋锁与堆池开销（覆盖 iozone 1 KiB 块与多数短读/写）。
const STACK_IO_BUF: usize = 1024;
/// `transfer` 复用的单槽 64 KiB 堆暂存池，大幅降低大块文件/管道读写的加锁与分块次数。
const POOL_IO_BUF: usize = 65536;
static IO_SCRATCH: spin::Mutex<Option<Vec<u8>>> = spin::Mutex::new(None);

struct ScratchBuf(Vec<u8>);

impl ScratchBuf {
    fn acquire(cap: usize) -> Result<Self, Errno> {
        let need = cap.max(4096);
        if let Some(mut buf) = IO_SCRATCH.lock().take() {
            if buf.len() >= need {
                return Ok(Self(buf));
            }
            let target = POOL_IO_BUF.max(need);
            buf.clear();
            buf.try_reserve_exact(target).map_err(|_| Errno::NoMem)?;
            buf.resize(target, 0);
            return Ok(Self(buf));
        }
        let alloc_len = POOL_IO_BUF.max(need);
        let mut buf = Vec::new();
        buf.try_reserve_exact(alloc_len).map_err(|_| Errno::NoMem)?;
        buf.resize(alloc_len, 0);
        Ok(Self(buf))
    }
}

impl Drop for ScratchBuf {
    fn drop(&mut self) {
        if self.0.len() == POOL_IO_BUF {
            let mut pool = IO_SCRATCH.lock();
            if pool.is_none() {
                *pool = Some(core::mem::take(&mut self.0));
            }
        }
    }
}

/// 小读写走 256 字节栈缓冲，大读写复用 64 KiB 堆池；阻塞管道写满时保存进度挂起直至写完请求长度。
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn transfer(
    space: &UserAddressSpace,
    file: &mut fs::context::OpenFile,
    buffers: &[UserBuffer],
    reading: bool,
    position: Option<usize>,
    force_append: bool,
    fsize_limit: u64,
    pipe_write_done: &mut usize,
    sigpipe: &mut bool,
) -> Result<usize, Errno> {
    let total = buffers
        .iter()
        .fold(0usize, |sum, b| sum.saturating_add(b.len))
        .min(MAX_RW_COUNT);
    if total == 0 {
        return file.check_zero_rw(reading);
    }
    // 套接字单缓冲 read/write 零中间缓冲直通（消除 64 KiB IO_SCRATCH 二次拷贝与切片拆分）。
    if position.is_none() && buffers.len() == 1 {
        if let Some((sock_id, nonblock)) = file.socket_info() {
            let b = buffers[0];
            let take = b.len.min(131_072);
            if reading {
                return crate::net::recvfrom_slices(sock_id, take, 0, nonblock, |s1, s2, _| {
                    let count = s1.len() + s2.len();
                    if !s1.is_empty() {
                        user_access::copy_to_user(space, b.address, s1)
                            .map_err(|_| Errno::Fault)?;
                    }
                    if !s2.is_empty() {
                        let ptr2 = b.address.checked_add(s1.len()).ok_or(Errno::Fault)?;
                        user_access::copy_to_user(space, ptr2, s2).map_err(|_| Errno::Fault)?;
                    }
                    Ok(count)
                });
            }
            let res = crate::net::sendto_from(sock_id, take, 0, None, nonblock, |dst| {
                user_access::copy_from_user(space, b.address, dst).map_err(|_| Errno::Fault)
            });
            if res == Err(Errno::Pipe) {
                *sigpipe = true;
            }
            return res;
        }
    }
    // 单缓冲读直通快路径（常规文件页缓存/tmpfs 及管道免 64 KiB IO_SCRATCH 二次拷贝）。
    if reading && buffers.len() == 1 {
        let b = buffers[0];
        let want = b.len.min(MAX_RW_COUNT);
        space.refresh_files();
        if let Some(done) = file.try_read_direct_to_user(space, b.address, want, position)? {
            return Ok(done);
        }
    }
    if total <= STACK_IO_BUF {
        let mut stack_buf = [0u8; STACK_IO_BUF];
        return transfer_with_buf(
            space,
            file,
            buffers,
            total,
            reading,
            position,
            force_append,
            fsize_limit,
            pipe_write_done,
            sigpipe,
            &mut stack_buf[..total],
        );
    }
    let cap = total.min(POOL_IO_BUF);
    let mut scratch = ScratchBuf::acquire(cap)?;
    transfer_with_buf(
        space,
        file,
        buffers,
        total,
        reading,
        position,
        force_append,
        fsize_limit,
        pipe_write_done,
        sigpipe,
        &mut scratch.0[..cap],
    )
}

#[allow(clippy::too_many_arguments)]
fn transfer_with_buf(
    space: &UserAddressSpace,
    file: &mut fs::context::OpenFile,
    buffers: &[UserBuffer],
    total: usize,
    reading: bool,
    mut position: Option<usize>,
    force_append: bool,
    fsize_limit: u64,
    pipe_write_done: &mut usize,
    sigpipe: &mut bool,
    chunk: &mut [u8],
) -> Result<usize, Errno> {
    let blocking_pipe_write = !reading && position.is_none() && file.is_blocking_pipe();
    let atomic_pipe = total <= 4096;
    let mut user = UserIo {
        buffers,
        index: 0,
        offset: 0,
    };
    let mut done = if !reading && position.is_none() {
        let prev = *pipe_write_done;
        if prev > 0 {
            if prev >= total {
                *pipe_write_done = 0;
                return Ok(prev);
            }
            user.skip(prev);
        }
        prev
    } else {
        0
    };
    while done < total {
        let want = (total - done).min(chunk.len());
        let mut copied = want;
        let part: Result<usize, Errno> = (|| {
            if reading {
                let deliver = |data: &[u8]| {
                    user.copy(data.len(), |address, start, len| {
                        user_access::copy_to_user(space, address, &data[start..start + len])
                            .map_err(|_| Errno::Fault)
                    })
                };
                if let Some(pos) = position {
                    file.read_at(pos, &mut chunk[..want], done == 0, deliver)
                } else {
                    file.read_chunk(&mut chunk[..want], done == 0, deliver)
                }
            } else {
                if blocking_pipe_write && done > 0 {
                    // 阻塞管道已有写入进度时先查对端与空间，避免写满时白拷 64 KiB 用户数据。
                    file.check_pipe_writable(want, atomic_pipe)?;
                }
                copied = user.copy(want, |address, start, len| {
                    user_access::copy_from_user(space, address, &mut chunk[start..start + len])
                        .map_err(|_| Errno::Fault)
                })?;
                if force_append {
                    if position.is_some() {
                        file.write_append_at(&chunk[..copied], done == 0, fsize_limit)
                    } else {
                        file.write_append_chunk(
                            &chunk[..copied],
                            done == 0,
                            atomic_pipe,
                            fsize_limit,
                        )
                    }
                } else if let Some(pos) = position {
                    file.write_at(pos, &chunk[..copied], done == 0, fsize_limit)
                } else {
                    file.write_chunk_mode(&chunk[..copied], done == 0, atomic_pipe, fsize_limit)
                }
            }
        })();
        match part {
            Ok(0) => break,
            Ok(n) => {
                done += n;
                if let Some(pos) = &mut position {
                    *pos = pos.checked_add(n).ok_or(Errno::Invalid)?;
                }
                if blocking_pipe_write && done < total && n < copied {
                    *pipe_write_done = done;
                    return Err(Errno::WouldBlock);
                }
                if n < want && !blocking_pipe_write {
                    break;
                }
            }
            Err(Errno::WouldBlock) if blocking_pipe_write => {
                *pipe_write_done = done;
                return Err(Errno::WouldBlock);
            }
            Err(Errno::Pipe) => {
                *sigpipe = true;
                *pipe_write_done = 0;
                return if done != 0 {
                    Ok(done)
                } else {
                    Err(Errno::Pipe)
                };
            }
            Err(error) => {
                *pipe_write_done = 0;
                return if done != 0 { Ok(done) } else { Err(error) };
            }
        }
    }
    *pipe_write_done = 0;
    Ok(done)
}

/// Linux `io_submit(2)`：按序解析 iocb 数组，复用 `transfer` 缓冲池执行 I/O 并入队完成事件。
pub(crate) fn io_submit(
    space: &UserAddressSpace,
    ctx: &mut Context,
    ctx_id: u64,
    nr_raw: usize,
    iocbpp: usize,
) -> Result<usize, Errno> {
    use fs::aio::{
        validate_iocb, IoEvent, Iocb, IOCB_CMD_FDSYNC, IOCB_CMD_FSYNC, IOCB_CMD_PREAD,
        IOCB_CMD_PREADV, IOCB_CMD_PWRITE, IOCB_CMD_PWRITEV, IOCB_FLAG_RESFD, RWF_APPEND,
    };
    if !ctx.aio().contains(ctx_id) {
        return Err(Errno::Invalid);
    }
    let nr = nr_raw as isize;
    if nr < 0 {
        return Err(Errno::Invalid);
    }
    let nr = nr as usize;
    if nr == 0 {
        return Ok(0);
    }

    let mut submitted = 0usize;
    for i in 0..nr {
        let step: Result<(), Errno> = (|| {
            let ptr_addr = iocbpp.checked_add(i * 8).ok_or(Errno::Fault)?;
            let mut ptr_raw = [0u8; 8];
            user_access::copy_from_user(space, ptr_addr, &mut ptr_raw).map_err(|_| Errno::Fault)?;
            let iocb_ptr = usize::from_ne_bytes(ptr_raw);
            let mut cb_raw = [0u8; 64];
            user_access::copy_from_user(space, iocb_ptr, &mut cb_raw).map_err(|_| Errno::Fault)?;
            let cb = Iocb::decode(&cb_raw);
            validate_iocb(&cb)?;
            if cb.aio_flags & IOCB_FLAG_RESFD != 0 {
                ctx.check_eventfd(cb.aio_resfd as usize)?;
            }
            if !ctx.aio().has_space(ctx_id)? {
                return Err(Errno::Again);
            }
            let handle = ctx.get(cb.aio_fildes as usize)?;
            let io_res: Result<usize, Errno> = match cb.aio_lio_opcode {
                IOCB_CMD_PREAD | IOCB_CMD_PWRITE => {
                    let reading = cb.aio_lio_opcode == IOCB_CMD_PREAD;
                    let len = usize::try_from(cb.aio_nbytes).map_err(|_| Errno::Invalid)?;
                    if len > isize::MAX as usize {
                        return Err(Errno::Invalid);
                    }
                    let b = buffer(cb.aio_buf as usize, len)?;
                    let mut file = handle.lock();
                    file.check_access(reading)?;
                    file.check_positioned()?;
                    let offset = if !reading && cb.aio_rw_flags & RWF_APPEND != 0 {
                        file.lock_file_size()? as usize
                    } else {
                        cb.aio_offset as usize
                    };
                    let mut dummy_done = 0;
                    let mut dummy_sigpipe = false;
                    transfer(
                        space,
                        &mut file,
                        &[b],
                        reading,
                        Some(offset),
                        false,
                        ctx.fsize_limit(),
                        &mut dummy_done,
                        &mut dummy_sigpipe,
                    )
                }
                IOCB_CMD_PREADV | IOCB_CMD_PWRITEV => {
                    let reading = cb.aio_lio_opcode == IOCB_CMD_PREADV;
                    let iovcnt = usize::try_from(cb.aio_nbytes).map_err(|_| Errno::Invalid)?;
                    let mut file = handle.lock();
                    file.check_access(reading)?;
                    file.check_positioned()?;
                    let buffers = import_iov(space, cb.aio_buf as usize, iovcnt)?;
                    let offset = if !reading && cb.aio_rw_flags & RWF_APPEND != 0 {
                        file.lock_file_size()? as usize
                    } else {
                        cb.aio_offset as usize
                    };
                    let mut dummy_done = 0;
                    let mut dummy_sigpipe = false;
                    transfer(
                        space,
                        &mut file,
                        &buffers,
                        reading,
                        Some(offset),
                        false,
                        ctx.fsize_limit(),
                        &mut dummy_done,
                        &mut dummy_sigpipe,
                    )
                }
                IOCB_CMD_FSYNC | IOCB_CMD_FDSYNC => {
                    let ino = handle.lock().inode()?;
                    #[cfg(not(feature = "rsext4-readonly"))]
                    {
                        fs::sync_inode(ino)?;
                    }
                    #[cfg(feature = "rsext4-readonly")]
                    let _ = ino;
                    Ok(0)
                }
                _ => Err(Errno::Invalid),
            };
            let res_code: i64 = match io_res {
                Ok(n) => n as i64,
                Err(Errno::Fault) => return Err(Errno::Fault),
                Err(e) => -e.as_errno() as i64,
            };
            ctx.aio_mut().push_event(
                ctx_id,
                IoEvent {
                    data: cb.aio_data,
                    obj: iocb_ptr as u64,
                    res: res_code,
                    res2: 0,
                },
            )?;
            if cb.aio_flags & IOCB_FLAG_RESFD != 0 {
                ctx.signal_eventfd(cb.aio_resfd as usize);
            }
            Ok(())
        })();
        match step {
            Ok(()) => submitted += 1,
            Err(e) => return if submitted > 0 { Ok(submitted) } else { Err(e) },
        }
    }
    Ok(submitted)
}

/// Linux `io_cancel(2)`：按 Linux `fs/aio.c` 顺序先校验 `iocb` 可读，再校验 `ctx_id`，无在途请求返回 EAGAIN。
pub(crate) fn io_cancel(
    space: &UserAddressSpace,
    ctx: &Context,
    ctx_id: u64,
    iocb_ptr: usize,
    _result_ptr: usize,
) -> Result<usize, Errno> {
    let mut key_raw = [0u8; 4];
    let key_addr = iocb_ptr.checked_add(8).ok_or(Errno::Fault)?;
    user_access::copy_from_user(space, key_addr, &mut key_raw).map_err(|_| Errno::Fault)?;
    if !ctx.aio().contains(ctx_id) {
        return Err(Errno::Invalid);
    }
    Err(Errno::Again)
}

/// 编码 rv64/la64 共用的 asm-generic 128 字节 stat 布局。
fn encode_stat(m: &fs::Metadata) -> [u8; 128] {
    let mut out = [0; 128];
    out[0..8].copy_from_slice(&m.dev.to_ne_bytes());
    out[8..16].copy_from_slice(&m.ino.to_ne_bytes());
    out[16..20].copy_from_slice(&(m.mode as u32).to_ne_bytes());
    out[20..24].copy_from_slice(&m.links.to_ne_bytes());
    out[24..28].copy_from_slice(&m.uid.to_ne_bytes());
    out[28..32].copy_from_slice(&m.gid.to_ne_bytes());
    out[32..40].copy_from_slice(&m.rdev.to_ne_bytes());
    out[48..56].copy_from_slice(&m.size.to_ne_bytes());
    out[56..60].copy_from_slice(&m.block_size.to_ne_bytes());
    out[64..72].copy_from_slice(&m.blocks.to_ne_bytes());
    for (offset, time) in [(72, m.atime), (88, m.mtime), (104, m.ctime)] {
        if let Some(t) = time {
            out[offset..offset + 8].copy_from_slice(&t.sec.to_ne_bytes());
            out[offset + 8..offset + 16].copy_from_slice(&(t.nsec as u64).to_ne_bytes());
        }
    }
    out
}

/// 编码 statx；仅为后端实际提供的时间设置有效位。
fn encode_statx(m: &fs::Metadata) -> [u8; 256] {
    let mut out = [0; 256];
    // 类型、权限、链接数、所有者、inode、长度和块数始终可用。
    let mut mask = 0x71fu32;
    out[4..8].copy_from_slice(&m.block_size.to_ne_bytes());
    out[16..20].copy_from_slice(&m.links.to_ne_bytes());
    out[20..24].copy_from_slice(&m.uid.to_ne_bytes());
    out[24..28].copy_from_slice(&m.gid.to_ne_bytes());
    out[28..30].copy_from_slice(&m.mode.to_ne_bytes());
    out[32..40].copy_from_slice(&m.ino.to_ne_bytes());
    out[40..48].copy_from_slice(&m.size.to_ne_bytes());
    out[48..56].copy_from_slice(&m.blocks.to_ne_bytes());
    for (offset, bit, time) in [
        (64, 0x20, m.atime),
        (80, 0x800, m.btime),
        (96, 0x80, m.ctime),
        (112, 0x40, m.mtime),
    ] {
        if let Some(t) = time {
            mask |= bit;
            out[offset..offset + 8].copy_from_slice(&t.sec.to_ne_bytes());
            out[offset + 8..offset + 12].copy_from_slice(&t.nsec.to_ne_bytes());
        }
    }
    out[0..4].copy_from_slice(&mask.to_ne_bytes());
    for (offset, dev) in [(128, m.rdev), (136, m.dev)] {
        // Linux dev_t 的低 8 位和 12 位以上共同编码次设备号。
        let major = ((dev >> 8) & 0xfff) as u32;
        let minor = ((dev & 0xff) | ((dev >> 12) & 0xfffff00)) as u32;
        out[offset..offset + 4].copy_from_slice(&major.to_ne_bytes());
        out[offset + 4..offset + 8].copy_from_slice(&minor.to_ne_bytes());
    }
    out
}
/// Linux faccessat/faccessat2：按身份检查路径权限；原始 faccessat 不读取第 4 参数。
fn access_check_common(
    ctx: &Context,
    space: &UserAddressSpace,
    a: [usize; 6],
    flags: u32,
    credentials: &Credentials,
) -> Result<usize, Errno> {
    let mode = a[2] as u32;
    if mode & !0x7 != 0 || flags & !0x1300 != 0 {
        return Err(Errno::Invalid);
    }
    let path = user_string(space, a[1])?;
    let dir = a[0] as u32 as i32 as isize as usize;
    ctx.access(dir, &path, mode as u16, flags, credentials)?;
    Ok(0)
}

/// fchmod(2)（fd, mode）：按已打开对象改权限位。fd 以 inode 身份生效，
/// rename/unlink 后仍有效；O_PATH 返回 EBADF，目标无后备 inode 时 ENOENT。
fn fchmod(ctx: &Context, a: [usize; 6], credentials: &Credentials) -> Result<usize, Errno> {
    ctx.fchmod_fd(a[0] as u32 as usize, a[1], credentials)
}

/// fchmodat(2)（dirfd, path, mode）：按路径改权限位，跟随符号链接。
/// 第四个参数不读取；FAT/Ext2 卷返回 ENOTSUP。
fn fchmodat(
    ctx: &Context,
    space: &UserAddressSpace,
    a: [usize; 6],
    credentials: &Credentials,
) -> Result<usize, Errno> {
    let dir = a[0] as u32 as i32 as isize as usize;
    let input = user_string(space, a[1])?;
    let (path, info) = ctx.query_path_with_credentials(dir, &input, false, true, credentials)?;
    fs::chmod_apply(path.as_str(), info.inode_handle(), a[2], credentials)
}

/// Linux mknodat：创建普通或特殊节点；设备节点要求特权，/dev 块设备保留注册语义。
fn mknodat(
    ctx: &Context,
    space: &UserAddressSpace,
    a: [usize; 6],
    credentials: &Credentials,
) -> Result<usize, Errno> {
    let dirfd = a[0] as u32 as i32 as isize as usize;
    let input = user_string(space, a[1])?;
    let mode = a[2];
    let dev = a[3] as u64;
    let ftype = mode & 0xf000;
    if ftype == 0o060000 && credentials.euid != 0 {
        return Err(Errno::Perm);
    }
    if ftype == 0o010000 {
        ctx.create_fifo(dirfd, &input, mode, credentials)?;
        return Ok(0);
    }
    let create_type: u16 = match ftype {
        0 | 0o100000 => 0x8000,
        0o010000 => 0x1000,
        0o020000 => 0x2000,
        0o060000 => {
            if let Ok(path) = ctx.path(dirfd, &input) {
                if path.starts_with("/dev/") {
                    fs::mknod_blk(&path, mode, dev)?;
                    return Ok(0);
                }
            }
            0x6000
        }
        0o140000 => 0xc000,
        _ => return Err(Errno::Invalid),
    };
    if matches!(create_type, 0x2000 | 0x6000) && credentials.euid != 0 {
        return Err(Errno::Perm);
    }
    let (canonical, p, name) = ctx.resolve_parent_entry(dirfd, &input, Errno::Exists)?;
    match fs::query(&canonical, false) {
        Ok(_) => Err(Errno::Exists),
        Err(Errno::NoEntry) => {
            if input.ends_with('/') {
                return Err(Errno::NoEntry);
            }
            fs::create_node(
                p,
                &name,
                create_type | ctx.creation_mode(mode),
                dev,
                (credentials.fsuid, credentials.fsgid),
            )?;
            Ok(0)
        }
        Err(e) => Err(e),
    }
}
/// ioctl(2)：转发到 FD 层按通用/终端/设备类型分派（见 Context::ioctl）。
fn ioctl(
    ctx: &mut Context,
    space: &UserAddressSpace,
    a: [usize; 6],
    tgid: u32,
    credentials: &Credentials,
) -> Result<usize, Errno> {
    ctx.ioctl(a[0] as u32 as usize, a[1], a[2], tgid, space, credentials)
}

/// Linux sendfile(2)：在两个文件描述符间直接搬运字节，支持可选 offset 指针与阻塞写端。
fn sendfile(ctx: &Context, space: &UserAddressSpace, a: [usize; 6]) -> Result<usize, Errno> {
    const MAX_RW_COUNT: usize = 0x7fff_f000;
    const O_APPEND: usize = 0x400;
    let out_fd = a[0];
    let in_fd = a[1];
    let offset_ptr = a[2];
    let count = a[3].min(MAX_RW_COUNT);

    let out_handle = ctx.get(out_fd)?;
    let in_handle = ctx.get(in_fd)?;
    let same_file = alloc::sync::Arc::ptr_eq(&out_handle, &in_handle);

    // 校验输入/输出描述符读写模式与类型（避免对同一句柄重复加锁死锁）。
    {
        let in_f = in_handle.lock();
        in_f.check_access(true)?;
        if in_f.is_directory() {
            return Err(Errno::Invalid);
        }
        in_f.check_positioned().map_err(|e| match e {
            Errno::SeekPipe => Errno::Invalid,
            other => other,
        })?;
        if same_file {
            in_f.check_access(false)?;
            if in_f.status_flags() & O_APPEND != 0 {
                return Err(Errno::Invalid);
            }
        }
    }
    if !same_file {
        let out_f = out_handle.lock();
        out_f.check_access(false)?;
        if out_f.is_directory() || out_f.status_flags() & O_APPEND != 0 {
            return Err(Errno::Invalid);
        }
    }

    let mut cur_offset = if offset_ptr != 0 {
        let mut raw = [0u8; 8];
        user_access::copy_from_user(space, offset_ptr, &mut raw).map_err(|_| Errno::Fault)?;
        let off = i64::from_ne_bytes(raw);
        if off < 0 {
            return Err(Errno::Invalid);
        }
        Some(off as usize)
    } else {
        None
    };

    if count == 0 {
        if let Some(off) = cur_offset {
            user_access::copy_to_user(space, offset_ptr, &(off as i64).to_ne_bytes())
                .map_err(|_| Errno::Fault)?;
        }
        return Ok(0);
    }

    let mut scratch = ScratchBuf::acquire(count.min(POOL_IO_BUF))?;
    let mut done = 0usize;
    while done < count {
        let chunk = (count - done).min(scratch.0.len());
        let read_n = {
            let mut in_f = in_handle.lock();
            in_f.read_into_buf(cur_offset, &mut scratch.0[..chunk], done == 0)
        };
        let n = match read_n {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if done > 0 => {
                let _ = e;
                break;
            }
            Err(e) => return Err(e),
        };
        let written = {
            let mut out_f = out_handle.lock();
            out_f.write_chunk(&scratch.0[..n], done == 0, ctx.fsize_limit())
        };
        match written {
            Ok(w) => {
                done += w;
                if let Some(off) = cur_offset.as_mut() {
                    *off = off.saturating_add(w);
                }
                if w < n {
                    // 短写回退输入偏移，避免丢失未写入目标的字节。
                    if cur_offset.is_none() {
                        let mut in_f = in_handle.lock();
                        let pos = in_f.offset().saturating_sub(n - w);
                        in_f.set_offset(pos);
                    }
                    break;
                }
            }
            Err(e) => {
                if cur_offset.is_none() {
                    let mut in_f = in_handle.lock();
                    let pos = in_f.offset().saturating_sub(n);
                    in_f.set_offset(pos);
                }
                if done > 0 {
                    break;
                }
                return Err(e);
            }
        }
    }

    if let Some(off) = cur_offset {
        user_access::copy_to_user(space, offset_ptr, &(off as i64).to_ne_bytes())
            .map_err(|_| Errno::Fault)?;
    }
    Ok(done)
}

/// Linux fadvise64(2)（fd, offset, len, advice）：校验描述符、类型与提示值，有效请求为空操作。
fn fadvise64(ctx: &Context, a: [usize; 6]) -> Result<usize, Errno> {
    let handle = ctx.get(a[0])?;
    {
        let f = handle.lock();
        if f.status_flags() & 0x200000 != 0 {
            return Err(Errno::BadF);
        }
        if f.pipe_id().is_some() || f.is_socket() {
            return Err(Errno::SeekPipe);
        }
    }
    if (a[2] as i64) < 0 {
        return Err(Errno::Invalid);
    }
    let advice = a[3] as u32 as i32;
    if !(0..=5).contains(&advice) {
        return Err(Errno::Invalid);
    }
    Ok(0)
}

/// Linux copy_file_range(2)：在两个普通文件描述符间直接搬运字节，支持显式偏移与同文件重叠检查。
fn copy_file_range(ctx: &Context, space: &UserAddressSpace, a: [usize; 6]) -> Result<usize, Errno> {
    const MAX_RW_COUNT: usize = 0x7fff_f000;
    const O_APPEND: usize = 0x400;
    if a[5] != 0 {
        return Err(Errno::Invalid);
    }
    let in_fd = a[0];
    let off_in_ptr = a[1];
    let out_fd = a[2];
    let off_out_ptr = a[3];
    let raw_len = a[4];

    let in_handle = ctx.get(in_fd)?;
    let out_handle = ctx.get(out_fd)?;
    let same_file = alloc::sync::Arc::ptr_eq(&in_handle, &out_handle);

    let (in_ino, in_cur_off, out_ino, out_cur_off) = {
        let in_f = in_handle.lock();
        in_f.check_access(true)?;
        let in_dir = in_f.is_directory();
        let in_reg = in_f.is_regular_file()?;
        let in_off = in_f.offset();
        if same_file {
            in_f.check_access(false)?;
            if in_f.status_flags() & O_APPEND != 0 {
                return Err(Errno::BadF);
            }
            if in_dir {
                return Err(Errno::IsDir);
            }
            if !in_reg {
                return Err(Errno::Invalid);
            }
            let ino = in_f.inode()?;
            (ino, in_off, ino, in_off)
        } else {
            let in_ino = if in_reg { in_f.inode()? } else { 0 };
            drop(in_f);
            let out_f = out_handle.lock();
            out_f.check_access(false)?;
            if out_f.status_flags() & O_APPEND != 0 {
                return Err(Errno::BadF);
            }
            if in_dir || out_f.is_directory() {
                return Err(Errno::IsDir);
            }
            if !in_reg || !out_f.is_regular_file()? {
                return Err(Errno::Invalid);
            }
            (in_ino, in_off, out_f.inode()?, out_f.offset())
        }
    };

    let pos_in = if off_in_ptr != 0 {
        let mut raw = [0u8; 8];
        user_access::copy_from_user(space, off_in_ptr, &mut raw).map_err(|_| Errno::Fault)?;
        let off = i64::from_ne_bytes(raw);
        if off < 0 {
            return Err(Errno::Invalid);
        }
        off as usize
    } else {
        in_cur_off
    };
    let pos_out = if off_out_ptr != 0 {
        let mut raw = [0u8; 8];
        user_access::copy_from_user(space, off_out_ptr, &mut raw).map_err(|_| Errno::Fault)?;
        let off = i64::from_ne_bytes(raw);
        if off < 0 {
            return Err(Errno::Invalid);
        }
        off as usize
    } else {
        out_cur_off
    };

    let size_in = fs::stat(in_ino)?.1 as usize;
    if raw_len == 0 {
        return Ok(0);
    }
    if (pos_in as u64)
        .checked_add(raw_len as u64)
        .is_none_or(|e| e > i64::MAX as u64)
        || (pos_out as u64)
            .checked_add(raw_len as u64)
            .is_none_or(|e| e > i64::MAX as u64)
    {
        return Err(Errno::FileTooBig);
    }
    let count = raw_len.min(MAX_RW_COUNT);
    if in_ino == out_ino {
        let eff = count.min(size_in.saturating_sub(pos_in));
        if eff > 0 && pos_in < pos_out.saturating_add(eff) && pos_out < pos_in.saturating_add(eff) {
            return Err(Errno::Invalid);
        }
    }
    if pos_in >= size_in {
        return Ok(0);
    }

    let mut scratch = ScratchBuf::acquire(count.min(POOL_IO_BUF))?;
    let mut done = 0usize;
    while done < count {
        let chunk = (count - done).min(scratch.0.len());
        let read_n = {
            let mut in_f = in_handle.lock();
            in_f.read_into_buf(Some(pos_in + done), &mut scratch.0[..chunk], done == 0)
        };
        let n = match read_n {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) if done > 0 => break,
            Err(e) => return Err(e),
        };
        let written = {
            let out_f = out_handle.lock();
            out_f.write_at(
                pos_out + done,
                &scratch.0[..n],
                done == 0,
                ctx.fsize_limit(),
            )
        };
        match written {
            Ok(0) => break,
            Ok(w) => {
                done += w;
                if w < n {
                    break;
                }
            }
            Err(_) if done > 0 => break,
            Err(e) => return Err(e),
        }
    }

    let new_in = pos_in + done;
    let new_out = pos_out + done;
    if off_in_ptr != 0 {
        user_access::copy_to_user(space, off_in_ptr, &(new_in as i64).to_ne_bytes())
            .map_err(|_| Errno::Fault)?;
    } else {
        in_handle.lock().set_offset(new_in);
    }
    if off_out_ptr != 0 {
        user_access::copy_to_user(space, off_out_ptr, &(new_out as i64).to_ne_bytes())
            .map_err(|_| Errno::Fault)?;
    } else {
        out_handle.lock().set_offset(new_out);
    }
    Ok(done)
}

/// Linux splice(2)：在至少一端为管道的两个描述符间搬运数据，支持显式文件偏移与 SPLICE_F_NONBLOCK。
fn splice(ctx: &Context, space: &UserAddressSpace, a: [usize; 6]) -> Result<usize, Errno> {
    const MAX_RW_COUNT: usize = 0x7fff_f000;
    const O_APPEND: usize = 0x400;
    const SPLICE_F_NONBLOCK: usize = 2;
    let in_fd = a[0];
    let off_in_ptr = a[1];
    let out_fd = a[2];
    let off_out_ptr = a[3];
    let count = a[4].min(MAX_RW_COUNT);
    let nonblock = a[5] & SPLICE_F_NONBLOCK != 0;

    let in_handle = ctx.get(in_fd)?;
    let out_handle = ctx.get(out_fd)?;
    let same_file = alloc::sync::Arc::ptr_eq(&in_handle, &out_handle);

    let (in_pipe, out_pipe, in_sock, out_sock) = {
        let in_f = in_handle.lock();
        in_f.check_access(true)?;
        let in_p = in_f.pipe_id();
        let in_s = in_f.is_connected_socket();
        if in_p.is_none() && !in_s {
            if in_f.is_directory() {
                return Err(Errno::Invalid);
            }
            in_f.check_positioned().map_err(|e| match e {
                Errno::SeekPipe => Errno::Invalid,
                other => other,
            })?;
        }
        if same_file {
            in_f.check_access(false)?;
            (in_p, in_p, in_s, in_s)
        } else {
            drop(in_f);
            let out_f = out_handle.lock();
            out_f.check_access(false)?;
            let out_p = out_f.pipe_id();
            let out_s = out_f.is_connected_socket();
            if out_p.is_none() && !out_s {
                if out_f.is_directory() || out_f.status_flags() & O_APPEND != 0 {
                    return Err(Errno::Invalid);
                }
                out_f.check_positioned().map_err(|e| match e {
                    Errno::SeekPipe => Errno::Invalid,
                    other => other,
                })?;
            }
            (in_p, out_p, in_s, out_s)
        }
    };

    if in_pipe.is_none() && out_pipe.is_none() {
        return Err(Errno::Invalid);
    }
    if in_pipe.is_some() && in_pipe == out_pipe {
        return Err(Errno::Invalid);
    }
    if (in_pipe.is_some() || in_sock) && off_in_ptr != 0 {
        return Err(Errno::SeekPipe);
    }
    if (out_pipe.is_some() || out_sock) && off_out_ptr != 0 {
        return Err(Errno::SeekPipe);
    }

    let mut cur_in_off = if off_in_ptr != 0 {
        let mut raw = [0u8; 8];
        user_access::copy_from_user(space, off_in_ptr, &mut raw).map_err(|_| Errno::Fault)?;
        let off = i64::from_ne_bytes(raw);
        if off < 0 {
            return Err(Errno::Invalid);
        }
        Some(off as usize)
    } else {
        None
    };
    let mut cur_out_off = if off_out_ptr != 0 {
        let mut raw = [0u8; 8];
        user_access::copy_from_user(space, off_out_ptr, &mut raw).map_err(|_| Errno::Fault)?;
        let off = i64::from_ne_bytes(raw);
        if off < 0 {
            return Err(Errno::Invalid);
        }
        Some(off as usize)
    } else {
        None
    };

    if count == 0 {
        return Ok(0);
    }

    let mut scratch = ScratchBuf::acquire(count.min(POOL_IO_BUF))?;
    let mut done = 0usize;
    match (in_pipe.is_some(), out_pipe.is_some()) {
        (true, true) => {
            while done < count {
                let chunk = (count - done).min(scratch.0.len());
                let nb = nonblock || done > 0;
                let n = match in_handle
                    .lock()
                    .peek_pipe_into(0, &mut scratch.0[..chunk], nb)
                {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(Errno::Again) if done > 0 => break,
                    Err(e) => return Err(e),
                };
                match out_handle.lock().write_pipe_from(&scratch.0[..n], nb) {
                    Ok(w) => {
                        in_handle.lock().consume_pipe(w);
                        done += w;
                        if w < n {
                            break;
                        }
                    }
                    Err(Errno::Again) if done > 0 => break,
                    Err(_) if done > 0 => break,
                    Err(e) => return Err(e),
                }
            }
        }
        (true, false) => {
            while done < count {
                let chunk = (count - done).min(scratch.0.len());
                let nb = nonblock || done > 0;
                let n = match in_handle
                    .lock()
                    .peek_pipe_into(0, &mut scratch.0[..chunk], nb)
                {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(Errno::Again) if done > 0 => break,
                    Err(e) => return Err(e),
                };
                let written = if out_sock {
                    out_handle.lock().write_socket_from(&scratch.0[..n], nb)
                } else {
                    let mut out_f = out_handle.lock();
                    if let Some(off) = cur_out_off {
                        out_f.write_at(off, &scratch.0[..n], done == 0, ctx.fsize_limit())
                    } else {
                        out_f.write_chunk(&scratch.0[..n], done == 0, ctx.fsize_limit())
                    }
                };
                match written {
                    Ok(0) => break,
                    Ok(w) => {
                        in_handle.lock().consume_pipe(w);
                        done += w;
                        if let Some(off) = cur_out_off.as_mut() {
                            *off = off.saturating_add(w);
                        }
                        if w < n {
                            break;
                        }
                    }
                    Err(Errno::Again) if done > 0 => break,
                    Err(_) if done > 0 => break,
                    Err(e) => return Err(e),
                }
            }
        }
        (false, true) => {
            while done < count {
                let nb = nonblock || done > 0;
                let chunk = if in_sock {
                    let avail = match out_handle.lock().pipe_writable_space(nb) {
                        Ok(avail) => avail,
                        Err(Errno::Again) if done > 0 => break,
                        Err(e) if done > 0 => {
                            let _ = e;
                            break;
                        }
                        Err(e) => return Err(e),
                    };
                    (count - done).min(scratch.0.len()).min(avail)
                } else {
                    (count - done).min(scratch.0.len())
                };
                let read_n = if in_sock {
                    in_handle
                        .lock()
                        .read_socket_into(&mut scratch.0[..chunk], nb)
                } else {
                    let mut in_f = in_handle.lock();
                    in_f.read_into_buf(cur_in_off, &mut scratch.0[..chunk], done == 0)
                };
                let n = match read_n {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(Errno::Again) if done > 0 => break,
                    Err(_) if done > 0 => break,
                    Err(e) => return Err(e),
                };
                match out_handle.lock().write_pipe_from(&scratch.0[..n], nb) {
                    Ok(w) => {
                        done += w;
                        if let Some(off) = cur_in_off.as_mut() {
                            *off = off.saturating_add(w);
                        }
                        if w < n {
                            if !in_sock && cur_in_off.is_none() {
                                let mut in_f = in_handle.lock();
                                let pos = in_f.offset().saturating_sub(n - w);
                                in_f.set_offset(pos);
                            }
                            break;
                        }
                    }
                    Err(e) => {
                        if !in_sock && cur_in_off.is_none() {
                            let mut in_f = in_handle.lock();
                            let pos = in_f.offset().saturating_sub(n);
                            in_f.set_offset(pos);
                        }
                        if done > 0 {
                            break;
                        }
                        return Err(e);
                    }
                }
            }
        }
        (false, false) => unreachable!(),
    }

    if let Some(off) = cur_in_off {
        user_access::copy_to_user(space, off_in_ptr, &(off as i64).to_ne_bytes())
            .map_err(|_| Errno::Fault)?;
    }
    if let Some(off) = cur_out_off {
        user_access::copy_to_user(space, off_out_ptr, &(off as i64).to_ne_bytes())
            .map_err(|_| Errno::Fault)?;
    }
    Ok(done)
}

/// Linux tee(2)：在两个不同管道间复制数据而不消费输入管道。
fn tee(ctx: &Context, a: [usize; 6]) -> Result<usize, Errno> {
    const MAX_RW_COUNT: usize = 0x7fff_f000;
    const SPLICE_F_NONBLOCK: usize = 2;
    let in_fd = a[0];
    let out_fd = a[1];
    let count = a[2].min(MAX_RW_COUNT);
    let nonblock = a[3] & SPLICE_F_NONBLOCK != 0;

    let in_handle = ctx.get(in_fd)?;
    let out_handle = ctx.get(out_fd)?;
    let same_file = alloc::sync::Arc::ptr_eq(&in_handle, &out_handle);

    let (in_pipe, out_pipe) = {
        let in_f = in_handle.lock();
        in_f.check_access(true)?;
        let in_p = in_f.pipe_id();
        if same_file {
            in_f.check_access(false)?;
            (in_p, in_p)
        } else {
            drop(in_f);
            let out_f = out_handle.lock();
            out_f.check_access(false)?;
            (in_p, out_f.pipe_id())
        }
    };

    if in_pipe.is_none() || out_pipe.is_none() || in_pipe == out_pipe {
        return Err(Errno::Invalid);
    }
    if count == 0 {
        return Ok(0);
    }

    let mut scratch = ScratchBuf::acquire(count.min(POOL_IO_BUF))?;
    let mut done = 0usize;
    while done < count {
        let chunk = (count - done).min(scratch.0.len());
        let nb = nonblock || done > 0;
        let n = match in_handle
            .lock()
            .peek_pipe_into(done, &mut scratch.0[..chunk], nb)
        {
            Ok(0) => break,
            Ok(n) => n,
            Err(Errno::Again) if done > 0 => break,
            Err(e) => return Err(e),
        };
        match out_handle.lock().write_pipe_from(&scratch.0[..n], nb) {
            Ok(w) => {
                done += w;
                if w < n {
                    break;
                }
            }
            Err(Errno::Again) if done > 0 => break,
            Err(_) if done > 0 => break,
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

/// 解析扩展属性目标文件（路径跟随、不跟随或已打开 FD），返回 (inode, Metadata)。
fn resolve_xattr_target(
    ctx: &Context,
    space: &UserAddressSpace,
    target_arg: usize,
    by_fd: bool,
    follow: bool,
) -> Result<(u32, fs::Metadata), Errno> {
    const AT_FDCWD: usize = (-100isize) as usize;
    const O_PATH: usize = 0x200000;
    const FAT_INODE: u32 = 0x8000_0000;
    let info = if by_fd {
        let fd = target_arg as u32 as i32;
        if fd < 0 {
            return Err(Errno::BadF);
        }
        let handle = ctx.get(fd as usize)?;
        let f = handle.lock();
        if f.status_flags() & O_PATH != 0 {
            return Err(Errno::BadF);
        }
        let ino = f.inode().map_err(|_| Errno::NotSupported)?;
        if ino & FAT_INODE != 0 || fs::procfs::is_virtual_ino(ino) {
            return Err(Errno::NotSupported);
        }
        fs::metadata(ino)?
    } else {
        let path = user_string(space, target_arg)?;
        let info = ctx.query(AT_FDCWD, &path, false, follow)?;
        let ino = info.ino as u32;
        if ino & FAT_INODE != 0 || fs::procfs::is_virtual_ino(ino) {
            return Err(Errno::NotSupported);
        }
        info
    };
    Ok((info.ino as u32, info))
}

/// 读取用户态扩展属性名（最多 XATTR_NAME_MAX=255 字节；空串或超长返回 ERANGE）。
fn read_xattr_name(space: &UserAddressSpace, ptr: usize) -> Result<String, Errno> {
    if ptr == 0 {
        return Err(Errno::Fault);
    }
    match user_access::read_cstr(space, ptr, fs::xattr::XATTR_NAME_MAX) {
        Ok(s) if s.is_empty() => Err(Errno::Range),
        Ok(s) => Ok(s),
        Err(user_access::CStrError::TooLong) => Err(Errno::Range),
        Err(user_access::CStrError::Fault) => Err(Errno::Fault),
        Err(user_access::CStrError::NoMem) => Err(Errno::NoMem),
        Err(user_access::CStrError::InvalidUtf8) => Err(Errno::Invalid),
    }
}

/// 校验扩展属性命名空间与文件类型/凭证权限（对齐 Linux fs/xattr.c xattr_permission）。
fn check_xattr_perm(
    ns: fs::xattr::Namespace,
    info: &fs::Metadata,
    creds: &Credentials,
    write: bool,
) -> Result<(), Errno> {
    use fs::xattr::Namespace;
    if write
        && (fs::xattr::get_inode_flags(info.ino as u32)
            & (fs::xattr::FS_IMMUTABLE_FL | fs::xattr::FS_APPEND_FL)
            != 0)
    {
        return Err(Errno::Perm);
    }
    let ftype = info.mode & 0xf000;
    let is_admin = creds.euid == 0 || creds.has_cap(crate::task::CAP_SYS_ADMIN);
    match ns {
        Namespace::System => Err(Errno::NotSupported),
        Namespace::Trusted => {
            if !is_admin {
                Err(if write { Errno::Perm } else { Errno::NoData })
            } else {
                Ok(())
            }
        }
        Namespace::Security => {
            if write && !is_admin {
                Err(Errno::Perm)
            } else {
                Ok(())
            }
        }
        Namespace::User => {
            if ftype != 0x8000 && ftype != 0x4000 {
                return Err(if write { Errno::Perm } else { Errno::NoData });
            }
            if !is_admin {
                if ftype == 0x4000 && info.mode & 0o1000 != 0 && write && creds.fsuid != info.uid {
                    return Err(Errno::Perm);
                }
                let need_bit: u16 = if write { 2 } else { 4 };
                let shift = if creds.fsuid == info.uid {
                    6
                } else if creds.fsgid == info.gid || creds.groups.contains(&info.gid) {
                    3
                } else {
                    0
                };
                if ((info.mode >> shift) & need_bit) == 0 {
                    return Err(Errno::Access);
                }
            }
            Ok(())
        }
    }
}

/// 对应 Linux `setxattr(2)`/`lsetxattr(2)`/`fsetxattr(2)`，设置节点扩展属性。
fn setxattr_call(
    nr: usize,
    ctx: &Context,
    space: &UserAddressSpace,
    a: [usize; 6],
    creds: &Credentials,
) -> Result<usize, Errno> {
    let flags = a[4] as u32;
    if flags & !(fs::xattr::XATTR_CREATE | fs::xattr::XATTR_REPLACE) != 0 {
        return Err(Errno::Invalid);
    }
    let (ino, info) = resolve_xattr_target(
        ctx,
        space,
        a[0],
        nr == sysnr::FSETXATTR,
        nr == sysnr::SETXATTR,
    )?;
    let name = read_xattr_name(space, a[1])?;
    let ns = fs::xattr::parse_namespace(&name)?;
    let size = a[3];
    if size > fs::xattr::XATTR_SIZE_MAX {
        return Err(Errno::TooBig);
    }
    let mut stack_val = [0u8; 256];
    let heap_val: Vec<u8>;
    let value_slice: &[u8] = if size == 0 {
        &[]
    } else {
        if a[2] == 0 {
            return Err(Errno::Fault);
        }
        if size <= stack_val.len() {
            user_access::copy_from_user(space, a[2], &mut stack_val[..size])
                .map_err(|_| Errno::Fault)?;
            &stack_val[..size]
        } else {
            let mut v = Vec::new();
            v.try_reserve_exact(size).map_err(|_| Errno::NoMem)?;
            v.resize(size, 0);
            user_access::copy_from_user(space, a[2], &mut v).map_err(|_| Errno::Fault)?;
            heap_val = v;
            &heap_val
        }
    };
    check_xattr_perm(ns, &info, creds, true)?;
    fs::xattr::set(ino, &name, value_slice, flags)?;
    Ok(0)
}

/// 对应 Linux `getxattr(2)`/`lgetxattr(2)`/`fgetxattr(2)`，读取节点扩展属性。
fn getxattr_call(
    nr: usize,
    ctx: &Context,
    space: &UserAddressSpace,
    a: [usize; 6],
    creds: &Credentials,
) -> Result<usize, Errno> {
    let (ino, info) = resolve_xattr_target(
        ctx,
        space,
        a[0],
        nr == sysnr::FGETXATTR,
        nr == sysnr::GETXATTR,
    )?;
    let name = read_xattr_name(space, a[1])?;
    let ns = fs::xattr::parse_namespace(&name)?;
    check_xattr_perm(ns, &info, creds, false)?;
    let dst_ptr = a[2];
    let size = a[3];
    if size > 0 && dst_ptr == 0 {
        return Err(Errno::Fault);
    }
    fs::xattr::get(ino, &name, size, |data| {
        if !data.is_empty() {
            user_access::copy_to_user(space, dst_ptr, data).map_err(|_| Errno::Fault)?;
        }
        Ok(())
    })
}

/// 对应 Linux `listxattr(2)`/`llistxattr(2)`/`flistxattr(2)`，列举节点扩展属性名。
fn listxattr_call(
    nr: usize,
    ctx: &Context,
    space: &UserAddressSpace,
    a: [usize; 6],
    creds: &Credentials,
) -> Result<usize, Errno> {
    let (ino, _info) = resolve_xattr_target(
        ctx,
        space,
        a[0],
        nr == sysnr::FLISTXATTR,
        nr == sysnr::LISTXATTR,
    )?;
    let dst_ptr = a[1];
    let size = a[2];
    if size > 0 && dst_ptr == 0 {
        return Err(Errno::Fault);
    }
    let show_trusted = creds.euid == 0 || creds.has_cap(crate::task::CAP_SYS_ADMIN);
    fs::xattr::list(ino, size, show_trusted, |data| {
        if !data.is_empty() {
            user_access::copy_to_user(space, dst_ptr, data).map_err(|_| Errno::Fault)?;
        }
        Ok(())
    })
}

/// 对应 Linux `removexattr(2)`/`lremovexattr(2)`/`fremovexattr(2)`，移除节点扩展属性。
fn removexattr_call(
    nr: usize,
    ctx: &Context,
    space: &UserAddressSpace,
    a: [usize; 6],
    creds: &Credentials,
) -> Result<usize, Errno> {
    let (ino, info) = resolve_xattr_target(
        ctx,
        space,
        a[0],
        nr == sysnr::FREMOVEXATTR,
        nr == sysnr::REMOVEXATTR,
    )?;
    let name = read_xattr_name(space, a[1])?;
    let ns = fs::xattr::parse_namespace(&name)?;
    check_xattr_perm(ns, &info, creds, true)?;
    fs::xattr::remove(ino, &name)?;
    Ok(0)
}

/// Linux vmsplice(2)：在用户 iovec 数组与管道描述符之间直接搬运数据。
fn vmsplice(ctx: &Context, space: &UserAddressSpace, a: [usize; 6]) -> Result<usize, Errno> {
    const SPLICE_F_NONBLOCK: u32 = 2;
    let fd = a[0];
    let iov_ptr = a[1];
    let nr_segs = a[2];
    let nonblock = (a[3] as u32) & SPLICE_F_NONBLOCK != 0;

    if nr_segs > MAX_IOV {
        return Err(Errno::Invalid);
    }
    let handle = ctx.get(fd)?;
    let (reading, writing) = handle.lock().pipe_rw_mode().ok_or(Errno::BadF)?;
    let buffers = import_iov(space, iov_ptr, nr_segs)?;
    let total = buffers
        .iter()
        .fold(0usize, |sum, b| sum.saturating_add(b.len))
        .min(MAX_RW_COUNT);
    if total == 0 {
        return Ok(0);
    }

    let mut scratch = ScratchBuf::acquire(total.min(POOL_IO_BUF))?;
    let mut user = UserIo {
        buffers: &buffers,
        index: 0,
        offset: 0,
    };
    let mut done = 0usize;

    if writing {
        while done < total {
            let nb = nonblock || done > 0;
            let avail = match handle.lock().pipe_writable_space(nb) {
                Ok(n) => n,
                Err(Errno::Again) if done > 0 => break,
                Err(_) if done > 0 => break,
                Err(e) => return Err(e),
            };
            let want = (total - done).min(scratch.0.len()).min(avail);
            if want == 0 {
                break;
            }
            let copied = match user.copy(want, |address, start, len| {
                user_access::copy_from_user(space, address, &mut scratch.0[start..start + len])
                    .map_err(|_| Errno::Fault)
            }) {
                Ok(n) => n,
                Err(e) => return if done > 0 { Ok(done) } else { Err(e) },
            };
            if copied == 0 {
                break;
            }
            match handle.lock().write_pipe_from(&scratch.0[..copied], nb) {
                Ok(w) => {
                    done += w;
                    if w < copied {
                        break;
                    }
                }
                Err(Errno::Again) if done > 0 => break,
                Err(_) if done > 0 => break,
                Err(e) => return Err(e),
            }
        }
    } else if reading {
        while done < total {
            let nb = nonblock || done > 0;
            let want = (total - done).min(scratch.0.len());
            let n = match handle.lock().peek_pipe_into(0, &mut scratch.0[..want], nb) {
                Ok(0) => break,
                Ok(n) => n,
                Err(Errno::Again) if done > 0 => break,
                Err(e) => return Err(e),
            };
            let delivered = match user.copy(n, |address, start, len| {
                user_access::copy_to_user(space, address, &scratch.0[start..start + len])
                    .map_err(|_| Errno::Fault)
            }) {
                Ok(m) => m,
                Err(e) => return if done > 0 { Ok(done) } else { Err(e) },
            };
            handle.lock().consume_pipe(delivered);
            done += delivered;
            if delivered < n || n < want {
                break;
            }
        }
    } else {
        return Err(Errno::BadF);
    }

    Ok(done)
}
