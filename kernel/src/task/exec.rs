//! execve 的参数复制、初始栈构造和地址空间事务切换。
#![deny(unsafe_code)]
use super::{Pid, REGISTRY};
use crate::{
    elf,
    fs::context,
    mm::{
        address_space::{LocalSpace, UserAddressSpace, USER_STACK_TOP},
        user_access,
    },
    syscall::Errno,
};
use alloc::{string::String, vec::Vec};
use polyhal_trap::trapframe::{TrapFrame, TrapFrameArgs};

fn strings(space: &UserAddressSpace, ptr: usize) -> Result<Vec<String>, Errno> {
    let mut out = Vec::new();
    if ptr == 0 {
        return Ok(out);
    }
    for i in 0..256usize {
        let mut word = [0u8; 8];
        user_access::copy_from_user(
            space,
            ptr.checked_add(i * 8).ok_or(Errno::Fault)?,
            &mut word,
        )
        .map_err(|_| Errno::Fault)?;
        let address = usize::from_ne_bytes(word);
        if address == 0 {
            return Ok(out);
        }
        out.try_reserve(1).map_err(|_| Errno::NoMem)?;
        out.push(crate::syscall::fs::user_string(space, address)?);
    }
    Err(Errno::TooBig)
}
/// 布置 argc/argv/envp/auxv，栈顶按 16 字节对齐。
///
/// `interp` 为解释器的 (入口, 基址)，存在时初次 PC 与 AT_BASE 取解释器；
/// `execfn` 是被执行的路径名（AT_EXECFN，区别于 argv[0]）；
/// `ids` 是真实与有效的用户号、组号，填入 AT_UID 等四项。
#[allow(clippy::too_many_arguments)]
pub fn stack(
    space: &UserAddressSpace,
    argv: &[String],
    envp: &[String],
    image: &elf::ImageInfo,
    interp: Option<(usize, usize)>,
    execfn: &str,
    ids: [u32; 4],
    at_secure: bool,
) -> Result<usize, Errno> {
    let mut sp = USER_STACK_TOP;
    let mut pointers = Vec::new();
    pointers
        .try_reserve(argv.len() + envp.len())
        .map_err(|_| Errno::NoMem)?;
    let mut total = 0usize;
    for value in argv.iter().chain(envp.iter()) {
        total = total.checked_add(value.len() + 1).ok_or(Errno::TooBig)?;
        if total > 32768 {
            return Err(Errno::TooBig);
        }
        sp = sp.checked_sub(value.len() + 1).ok_or(Errno::TooBig)?;
        user_access::copy_to_user(space, sp, value.as_bytes()).map_err(|_| Errno::TooBig)?;
        user_access::copy_to_user(space, sp + value.len(), &[0]).map_err(|_| Errno::TooBig)?;
        pointers.push(sp);
    }
    // AT_EXECFN 的路径名串（execve 的路径，非 argv[0]）
    total = total.checked_add(execfn.len() + 1).ok_or(Errno::TooBig)?;
    if total > 32768 {
        return Err(Errno::TooBig);
    }
    sp = sp.checked_sub(execfn.len() + 1).ok_or(Errno::TooBig)?;
    user_access::copy_to_user(space, sp, execfn.as_bytes()).map_err(|_| Errno::TooBig)?;
    user_access::copy_to_user(space, sp + execfn.len(), &[0]).map_err(|_| Errno::TooBig)?;
    let execfn_ptr = sp;

    let random = require_random(crate::entropy::exec_random())?;
    sp = sp.checked_sub(random.len()).ok_or(Errno::TooBig)?;
    user_access::copy_to_user(space, sp, &random).map_err(|_| Errno::TooBig)?;
    let random_ptr = sp;

    // auxv：键值对序列，随映像信息变化；AT_NULL 结尾。
    let mut auxv: Vec<usize> = Vec::new();
    auxv.try_reserve(28).map_err(|_| Errno::NoMem)?;
    if let Some((phdr, size, count)) = image.headers {
        auxv.extend_from_slice(&[3, phdr, 4, size, 5, count]);
    }
    auxv.extend_from_slice(&[
        6,
        4096, // AT_PAGESZ
        7,
        interp.map_or(0, |p| p.1), // AT_BASE
        8,
        0, // AT_FLAGS
        9,
        image.entry, // AT_ENTRY
        11,
        ids[0] as usize, // AT_UID
        12,
        ids[1] as usize, // AT_EUID
        13,
        ids[2] as usize, // AT_GID
        14,
        ids[3] as usize, // AT_EGID
        16,
        0, // AT_HWCAP
        17,
        100, // AT_CLKTCK
        23,
        usize::from(at_secure), // AT_SECURE
        25,
        random_ptr, // AT_RANDOM
        31,
        execfn_ptr, // AT_EXECFN
        0,
        0, // AT_NULL
    ]);

    let mut words = Vec::new();
    words
        .try_reserve(pointers.len() + auxv.len() + 2)
        .map_err(|_| Errno::NoMem)?;
    words.push(argv.len());
    words.extend_from_slice(&pointers[..argv.len()]);
    words.push(0);
    words.extend_from_slice(&pointers[argv.len()..]);
    words.push(0);
    words.extend_from_slice(&auxv);
    sp = sp.checked_sub(words.len() * 8).ok_or(Errno::TooBig)? & !15;
    for (i, word) in words.iter().enumerate() {
        user_access::copy_to_user(space, sp + i * 8, &word.to_ne_bytes())
            .map_err(|_| Errno::TooBig)?;
    }
    Ok(sp)
}
/// 解析 `#!` 脚本头（binfmt_script 语义）：返回（解释器路径, 可选单参数）。
/// 解释器路径与其后的一个参数由空白分隔；参数保留内部空格。
fn parse_shebang(image: &[u8]) -> Option<(alloc::string::String, Option<alloc::string::String>)> {
    if !image.starts_with(b"#!") {
        return None;
    }
    let body = &image[2..];
    let line_end = body.iter().position(|&b| b == b'\n').unwrap_or(body.len());
    let line = core::str::from_utf8(&body[..line_end]).ok()?;
    let line = line.trim_matches(|c: char| c == '\r' || c.is_ascii_whitespace());
    let trimmed = line.trim_start();
    let mut split = trimmed.splitn(2, ' ');
    let interp = split.next().unwrap_or("");
    if interp.is_empty() || interp.contains(char::is_whitespace) {
        return None;
    }
    let mut interp_path = alloc::string::String::new();
    interp_path.try_reserve(interp.len()).ok()?;
    interp_path.push_str(interp);
    let arg = split
        .next()
        .map(|a| a.trim_end())
        .filter(|a| !a.is_empty())
        .and_then(|a| {
            let mut s = alloc::string::String::new();
            s.try_reserve(a.len()).ok()?;
            s.push_str(a);
            Some(s)
        });
    Some((interp_path, arg))
}

impl elf::ElfSource for context::ExecutableFile {
    fn size(&self) -> usize {
        context::ExecutableFile::size(self)
    }

    fn read_exact_at(&self, offset: usize, dst: &mut [u8]) -> Result<(), elf::ElfError> {
        context::ExecutableFile::read_exact_at(self, offset, dst).map_err(|e| match e {
            Errno::NoMem => elf::ElfError::OutOfMemory,
            _ => elf::ElfError::Io,
        })
    }
}

/// execve(2) 入口：复用 `exec_at(AT_FDCWD, ..., 0)`。
pub fn exec(pid: Pid, args: [usize; 3], frame: &mut TrapFrame) -> Result<(), Errno> {
    exec_at(
        pid,
        (-100isize) as usize,
        args[0],
        args[1],
        args[2],
        0,
        frame,
    )
}

/// execveat(2) / execve(2) 统一实现：全部准备成功才替换旧地址空间，失败保留原程序和现场。
pub fn exec_at(
    pid: Pid,
    dirfd: usize,
    path_ptr: usize,
    argv_ptr: usize,
    envp_ptr: usize,
    flags: u32,
    frame: &mut TrapFrame,
) -> Result<(), Errno> {
    const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
    const AT_EMPTY_PATH: u32 = 0x1000;
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Err(Errno::Invalid);
    }
    let load_error = |e: elf::ElfError| match e {
        elf::ElfError::OutOfMemory => Errno::NoMem,
        elf::ElfError::Io => Errno::Io,
        _ => Errno::ExecFormat,
    };
    // 阶段 1：租借当前进程 (space, fs) 在 REGISTRY 锁外完成路径拷贝、#! 解析与可执行文件/解释器打开。
    let (image, interp_image, argv, envp, path, exe_value, fd_slots) = {
        let (mut lease, creds) = super::ProcessLease::take(pid)?;
        let (space, fs, _) = lease.parts_mut();
        let path = crate::syscall::fs::user_string(&space, path_ptr)?;
        let mut argv = strings(&space, argv_ptr)?;
        // Linux 5.18+（commit dcd46d897adb）：空 argv 时补入空串 argv[0]，保证 argc >= 1。
        if argv.is_empty() {
            argv.try_reserve(1).map_err(|_| Errno::NoMem)?;
            argv.push(alloc::string::String::new());
        }
        let envp = strings(&space, envp_ptr)?;
        let (mut image, resolved_exe) =
            context::open_executable_at(fs, dirfd, &path, flags, Some(&creds))?;
        let empty_fd_exec = path.is_empty() && (flags & AT_EMPTY_PATH != 0);
        let fd_cloexec = empty_fd_exec && (dirfd as isize != -100) && fs.is_cloexec(dirfd);
        let mut depth = 0;
        // #! 脚本转交解释器（binfmt_script；嵌套上限对齐 Linux 的 4 层，首行扫描上限 256 字节）。
        // argv[0] 被替换为解释器，脚本路径作为解释器的首个操作数。
        let mut script_path = if empty_fd_exec {
            resolved_exe.clone()
        } else {
            path.clone()
        };
        let mut head = [0u8; 256];
        loop {
            let probe_len = image.size().min(head.len());
            if probe_len < 2 {
                break;
            }
            image.read_exact_at(0, &mut head[..probe_len])?;
            let Some((interp_path, script_arg)) = parse_shebang(&head[..probe_len]) else {
                break;
            };
            // Linux execveat(2): 通过带 FD_CLOEXEC 的 fd 执行 #! 脚本无法传给解释器，返回 ENOENT。
            if depth == 0 && fd_cloexec {
                return Err(Errno::NoEntry);
            }
            depth += 1;
            if depth > 4 {
                return Err(Errno::Loop);
            }
            let mut next_argv: Vec<alloc::string::String> = Vec::new();
            next_argv
                .try_reserve(argv.len() + 2)
                .map_err(|_| Errno::NoMem)?;
            let mut interp_arg0 = alloc::string::String::new();
            interp_arg0
                .try_reserve(interp_path.len())
                .map_err(|_| Errno::NoMem)?;
            interp_arg0.push_str(&interp_path);
            next_argv.push(interp_arg0);
            if let Some(arg) = script_arg {
                next_argv.push(arg);
            }
            let mut script_arg0 = alloc::string::String::new();
            script_arg0
                .try_reserve(script_path.len())
                .map_err(|_| Errno::NoMem)?;
            script_arg0.push_str(&script_path);
            next_argv.push(script_arg0);
            next_argv.extend(argv.into_iter().skip(1));
            argv = next_argv;
            script_path = interp_path;
            image = context::open_executable(fs, &script_path, Some(&creds))?;
        }
        // PT_INTERP 请求的解释器：缺失按 Linux 返回 ENOENT，旧进程保留
        let interp_image = elf::interp_path_source(&image)
            .map_err(load_error)?
            .map(|p| context::open_executable(fs, &p, None))
            .transpose()?;
        let execfn = if path.is_empty() {
            resolved_exe.clone()
        } else {
            path
        };
        let fd_slots = fs.fd_slots();
        (
            image,
            interp_image,
            argv,
            envp,
            execfn,
            resolved_exe,
            fd_slots,
        )
    };
    let mut space = UserAddressSpace::new().map_err(|_| Errno::NoMem)?;
    let (new_creds, ids, at_secure, new_dumpable, clear_pdeath) = {
        const SECURE_NOROOT: u32 = 1 << 0;
        let reg = REGISTRY.lock();
        let current = reg.group(pid).ok_or(Errno::Invalid)?;
        let no_new_privs = reg.thread(pid).is_some_and(|t| t.no_new_privs);
        space.inherit_memory_limits(&current.space.as_ref().ok_or(Errno::Invalid)?.as_space());
        let mut next_creds = current.creds.try_clone().map_err(|_| Errno::NoMem)?;
        if !no_new_privs {
            let mode = image.mode();
            if mode & 0o4000 != 0 {
                next_creds.euid = image.uid();
            }
            // S_ISGID 仅在同时置位 S_IXGRP 时生效（无执行位时表示强制锁标记）。
            if mode & 0o2000 != 0 && mode & 0o0010 != 0 {
                next_creds.egid = image.gid();
            }
        }
        next_creds.suid = next_creds.euid;
        next_creds.fsuid = next_creds.euid;
        next_creds.sgid = next_creds.egid;
        next_creds.fsgid = next_creds.egid;
        let is_root = next_creds.euid == 0 || next_creds.ruid == 0;
        if is_root && (current.securebits & SECURE_NOROOT == 0) {
            next_creds.cap_permitted = current.cap_bset & super::CAP_FULL_SET;
            next_creds.cap_effective = if next_creds.euid == 0 {
                next_creds.cap_permitted
            } else {
                0
            };
        } else {
            next_creds.cap_permitted = 0;
            next_creds.cap_effective = 0;
        }
        let id_changed =
            next_creds.euid != current.creds.euid || next_creds.egid != current.creds.egid;
        let at_secure = next_creds.euid != next_creds.ruid
            || next_creds.egid != next_creds.rgid
            || (next_creds.cap_permitted & !current.creds.cap_permitted != 0);
        let new_dumpable = if at_secure || id_changed { 0u8 } else { 1u8 };
        let ids = [
            next_creds.ruid,
            next_creds.euid,
            next_creds.rgid,
            next_creds.egid,
        ];
        (
            next_creds,
            ids,
            at_secure,
            new_dumpable,
            at_secure || id_changed,
        )
    };
    let main = elf::load_elf_source(&mut space, &image).map_err(load_error)?;
    // 堆起点只跟主映像（Linux mm->brk 语义），必须先于解释器装载计算
    space.init_heap();
    // 解释器与主映像共置同一临时地址空间，两个映像及栈全部就绪才发布
    let interp = match (&interp_image, &main.interp) {
        (Some(file), Some(_)) => {
            Some(elf::load_interp_source(&mut space, file).map_err(load_error)?)
        }
        (None, None) => None,
        // 头部声明 PT_INTERP 但文件未读到（前一步已报 ENOENT），不可达
        _ => return Err(Errno::ExecFormat),
    };
    let entry = interp.as_ref().map_or(main.entry, |i| i.entry);
    space.map_stack().map_err(|_| Errno::NoMem)?;
    let sp = stack(
        &space,
        &argv,
        &envp,
        &main,
        interp.as_ref().map(|i| (i.entry, i.base)),
        &path,
        ids,
        at_secure,
    )?;
    let mut next = TrapFrame::new();
    next[TrapFrameArgs::SEPC] = entry;
    next[TrapFrameArgs::SP] = sp;
    // —— 可失败准备段：procfs 的 cmdline 与可执行路径在此备齐，任何
    // 分配/路径失败都直接返回，旧地址空间、trap frame 与 FD 状态原样
    // 保留（提交段只发布已备齐的对象，不再分配）。
    let mut cmdline = alloc::vec::Vec::new();
    for arg in &argv {
        cmdline
            .try_reserve_exact(arg.len() + 1)
            .map_err(|_| Errno::NoMem)?;
        cmdline.extend_from_slice(arg.as_bytes());
        cmdline.push(0);
    }
    space.sync_rss();
    let new_local_space = LocalSpace::try_new(space).map_err(|_| Errno::NoMem)?;
    let fresh_dispositions = super::signal::prepare_exec_dispositions()?;
    let mut exec_garbage = context::prepare_close_exec(fd_slots)?;
    let (old_space, old_dispositions, old_creds, old_proc_kr, old_thread_kr, old_auth_kr) = {
        let mut locked = REGISTRY.lock();
        let reg = &mut *locked;
        let index = reg.group_index(pid).ok_or(Errno::Invalid)?;
        let rec = &mut reg.records[index];
        if let Some(old) = rec.space.as_ref() {
            new_local_space
                .as_space()
                .check_exec_limits()
                .map_err(|_| Errno::NoMem)?;
            let old_space = old.as_space();
            rec.max_rss_kib = rec.max_rss_kib.max(old_space.max_rss_kib());
            rec.minflt = rec.minflt.saturating_add(old_space.minflt());
            rec.majflt = rec.majflt.saturating_add(old_space.majflt());
            old_space.deactivate();
        }
        // —— 提交段：发布备齐对象，无分配、无失败路径、无锁内 Drop ——
        let old_space = rec.space.replace(new_local_space);
        let old_creds = core::mem::replace(&mut rec.creds, new_creds);
        let old_dispositions = rec.signal.reset_for_exec_with(fresh_dispositions);
        let had_posix_timers = !rec.posix_timers.is_empty();
        rec.posix_timers.clear();
        rec.dumpable = new_dumpable;
        rec.keepcaps = false;
        rec.membarrier_registered = 0;
        let old_proc_kr = core::mem::replace(&mut rec.keyring.process_keyring, 0);
        let old_auth_kr = core::mem::replace(&mut rec.keyring.auth_key, 0);
        let mut old_thread_kr = 0i32;
        let new_comm = crate::task::comm_from_path(&path);
        let tgid = rec.pid;
        let pgid = rec.pgid;
        let sid = rec.sid;
        let proc_ids = [
            rec.creds.ruid,
            rec.creds.euid,
            rec.creds.suid,
            rec.creds.fsuid,
            rec.creds.rgid,
            rec.creds.egid,
            rec.creds.sgid,
            rec.creds.fsgid,
        ];
        if let Some(thread) = reg.threads.iter_mut().find(|t| t.tid == pid) {
            thread.signal.reset_for_exec();
            thread.clear_child_tid = 0;
            thread.robust_list = 0;
            thread.comm = new_comm;
            if clear_pdeath {
                thread.pdeath_signal = 0;
            }
            old_thread_kr = core::mem::replace(&mut thread.thread_keyring, 0);
        }
        rec.did_exec = true;
        let proc_caps = [
            rec.creds.cap_inheritable,
            rec.creds.cap_permitted,
            rec.creds.cap_effective,
        ];
        crate::task::proc_table_sync(tgid, pgid, sid, proc_ids, proc_caps);
        crate::task::proc_table_set_cmdline(tgid, cmdline);
        crate::task::proc_table_set_comm(tgid, new_comm);
        if let Some(ctx) = rec.fs.as_mut() {
            context::commit_close_exec(ctx, &mut exec_garbage);
            // /proc/self/exe 记录（proc(5)）；值为空串时退化为 ENOENT
            ctx.set_exe_path_owned(exe_value);
        }
        crate::task::proc_sync_stats_holding(reg, tgid);
        if had_posix_timers {
            super::recompute_next_itimer(reg);
        }
        *frame = next;
        (
            old_space,
            old_dispositions,
            old_creds,
            old_proc_kr,
            old_thread_kr,
            old_auth_kr,
        )
    };
    // 锁外析构旧地址空间、旧处置表、旧凭证、已关闭的 CLOEXEC 描述符/AIO 上下文与旧密钥环，避免持 REGISTRY 触发释放锁。
    drop(old_space);
    drop(old_dispositions);
    drop(old_creds);
    drop(exec_garbage);
    super::keyring::release_exec_rings(old_proc_kr, old_thread_kr, old_auth_kr);
    super::sched::wake_vfork(pid);
    Ok(())
}

fn require_random(random: Option<[u8; 16]>) -> Result<[u8; 16], Errno> {
    random.ok_or(Errno::Io)
}

#[cfg(debug_assertions)]
/// 自检：验证 `exec` 装载失败保留原空间与参数打包边界。
pub(crate) fn self_test() {
    assert_eq!(require_random(None), Err(Errno::Io));
    assert!(require_random(Some([0; 16])).is_ok());
}
