//! 用户任务的孵化（ELF → 地址空间 → 初始现场 → 入队）与运行循环
//! （run_user_task + TrapType 消费 + 时间片判定）。契约见 docs/ostd-contracts.md §3。
#![deny(unsafe_code)]

use alloc::boxed::Box;

use polyhal_trap::{
    trap::{run_user_task, TrapType},
    trapframe::{TrapFrame, TrapFrameArgs},
};

use crate::{
    elf::{self, ElfError},
    mm::{address_space::UserAddressSpace, user_access},
    sigframe::fill_siginfo,
    syscall::{signal::SA_RESTART, signal::SIGSETSIZE, sysnr, Errno, Flow},
    trap::{self, UserFault},
};

use super::{
    futex_call, sched,
    signal::{
        default_action, fault_siginfo, force_signal, send_signal, DefaultAction, SigInfoSlot,
        SignalDisposition, SignalSet, SignalSetExt, SIGKILL, SIGSEGV, SIGSTOP, SIG_DFL, SIG_IGN,
        SI_TKILL,
    },
    task::{FutexEnd, Pid, Task, TaskBody, WaitReason},
    ExitInfo, FutexStep, REGISTRY,
};

/// 孵化失败原因。
#[derive(Debug)]
pub enum SpawnError {
    /// 内核栈、数据页、页表页或管理元数据不足。
    OutOfMemory,
    /// ELF 解析/加载失败（程序从未运行）。
    Load(ElfError),
    /// 没有可信启动熵，拒绝构造可预测的 AT_RANDOM。
    NoEntropy,
}

/// 孵化一个用户任务并加入就绪队列，返回 pid。
///
/// 调用前提：内核页表活动（rv 侧新空间复制内核半区需要内核根）；
/// 从内存 ELF 切片孵化用户任务（转发至流式 [`spawn_user_source`]）。
pub fn spawn_user(name: &'static str, elf: &[u8]) -> Result<Pid, SpawnError> {
    spawn_user_source(name, &elf)
}

/// 从任意流式 [`elf::ElfSource`]（如磁盘 `/init` 的 `ExecutableFile` 或内存镜像）孵化用户任务。
pub fn spawn_user_source(name: &'static str, src: &dyn elf::ElfSource) -> Result<Pid, SpawnError> {
    if src.size() == 0 {
        return Err(SpawnError::Load(ElfError::Truncated));
    }
    // pid 先分配（失败路径会产生空洞，仅要求唯一性，见注册表说明）
    let pid = super::registry::alloc_pid().ok_or(SpawnError::OutOfMemory)?;

    // —— 可失败段 ——
    let mut space = UserAddressSpace::new().map_err(|_| SpawnError::OutOfMemory)?;
    let entry = elf::load_elf_source(&mut space, src).map_err(SpawnError::Load)?;
    space.init_heap();
    space.map_stack().map_err(|_| SpawnError::OutOfMemory)?;
    let mut frame = TrapFrame::new();
    frame[TrapFrameArgs::SEPC] = entry.entry;
    let mut arg0 = alloc::string::String::new();
    arg0.try_reserve_exact(name.len())
        .map_err(|_| SpawnError::OutOfMemory)?;
    arg0.push_str(name);
    let ids = [0; 4];
    let sp =
        super::exec::stack(&space, &[arg0], &[], &entry, None, name, ids, false).map_err(|e| {
            if e == Errno::Io {
                SpawnError::NoEntropy
            } else {
                SpawnError::OutOfMemory
            }
        })?;
    frame[TrapFrameArgs::SP] = sp;
    let task = Task::new_user(pid, pid, name, frame).map_err(|_| SpawnError::OutOfMemory)?;

    let local_space = crate::mm::address_space::LocalSpace::try_new(space)
        .map_err(|_| SpawnError::OutOfMemory)?;
    let fs = crate::fs::context::Context::new().map_err(|_| SpawnError::OutOfMemory)?;
    let task = Box::try_new(task).map_err(|_| SpawnError::OutOfMemory)?;
    super::registry::reserve()?;
    sched::reserve_task().map_err(|_| SpawnError::OutOfMemory)?;
    super::proc_table_reserve().map_err(|_| SpawnError::OutOfMemory)?;
    // —— 提交段：此后不再失败 ——
    super::registry::register(pid, name, Some(local_space));
    let (init_pgid, init_sid) = {
        let reg = REGISTRY.lock();
        let init = super::INIT_PID.load(core::sync::atomic::Ordering::Relaxed);
        match reg.records.iter().find(|r| r.pid == init) {
            Some(r) => (r.pgid, r.sid),
            None => (init, init),
        }
    };
    {
        let mut reg = REGISTRY.lock();
        if let Some(r) = reg.records.iter_mut().find(|r| r.pid == pid) {
            r.fs = Some(fs);
            r.parent = super::INIT_PID.load(core::sync::atomic::Ordering::Relaxed);
            r.pgid = init_pgid;
            r.sid = init_sid;
        }
    }
    super::proc_table_push(
        pid,
        name,
        super::INIT_PID.load(core::sync::atomic::Ordering::Relaxed),
        true,
    );
    {
        let reg = REGISTRY.lock();
        proc_sync_holding(&reg.records, pid);
        super::proc_sync_stats_holding(&reg, pid);
    }
    sched::enqueue(task);
    Ok(pid)
}

/// 一轮循环结束后的去向。
enum Action {
    /// 回用户态继续。
    Continue,
    /// 让出 CPU（主动 yield 或时间片用尽）。
    Yield,
    /// 挂起等待，醒来后重执行当前系统调用。
    Wait(WaitReason),
    /// 任务终止（exit 或致命异常）。
    Exit(ExitInfo),
    /// 线程组终止（exit_group）。
    ExitGroup(ExitInfo),
}

/// 线程级 `restart_syscall(128)` 精确重启上下文（零堆分配，驻留内核栈）。
#[derive(Clone, Copy)]
enum RestartBlock {
    /// 被 `SA_RESTART` 信号打断的 `futex(FUTEX_WAIT / FUTEX_WAIT_BITSET)`，保留原绝对截止时间。
    FutexWait {
        uaddr: usize,
        expected: u32,
        key: crate::mm::address_space::FutexKey,
        deadline: Option<core::time::Duration>,
        realtime_target: Option<core::time::Duration>,
        bitset: u32,
    },
}

/// 用户任务入口：在自己（任务）的内核栈上运行，直到 exit/被杀。
pub fn user_task_entry() -> ! {
    sched::reap_switched();
    let (pid, mut frame) = match sched::take_body() {
        TaskBody::User { frame, pid } => (pid, frame),
        TaskBody::Kernel(_) => panic!("kernel task entered user entry"),
    };
    // 硬件浮点常驻模式：首次进入用户任务时把初始（或 fork 继承）FP 状态载入硬件，
    // 此后常规 syscall 免保存/恢复 FP，跨任务切换由 context_switch_fp 接管。
    polyhal_trap::trap::load_user_fp(&frame);
    let mut sleep_deadline = None;
    let mut vfork_child: Option<Pid> = None;
    let mut ipc_wait: Option<crate::ipc::IpcWaitState> = None;
    let mut restart_block: Option<RestartBlock> = None;
    // 循环局部等待状态：sigsuspend 的旧屏蔽集合、sigtimedwait 的等待集与截止。
    let mut sigsuspend_saved: Option<SignalSet> = None;
    let mut timedwait: Option<(SignalSet, core::time::Duration)> = None;
    // 最近一次等待的 syscall 是否尚未完成（PC 停在 ecall），供
    // sigsuspend 期间的投递检查点补 -EINTR 完成。
    let mut wait_uncompleted = false;
    // 阻塞管道唤醒且无待处理信号时，直接在内核态重入原系统调用，省去一次完整用户态重陷往返。
    let mut retry_syscall = false;
    // 连续系统调用快路径缓存：无任务切换、无文件截断且无新信号产生时，跳过每轮 REGISTRY 锁与页表激活。
    let mut last_switch: u64 = 0;
    let mut last_trunc: usize = usize::MAX;
    let mut checked_sig_gen: u64 = 0;
    // 复用上一次系统调用结束或最近一次 promote 的单调时刻，省去每轮 run_user_task 前的重复 rdtime。
    let mut last_mono = crate::time::monotonic();

    loop {
        // 排空系统调用期间入队的异步 I/O 通知（无锁投递 SIGIO/F_SETSIG，赶在本轮信号检查点前生效）。
        crate::fs::fasync::drain_pending();
        // 一轮 = 激活页表 + 投递检查点 → 进用户态 → 消费一次逃逸。
        let kernel_start;
        let (action, sys_accounted, mut need_itimer_refresh) = {
            // 每轮激活本任务页表；REGISTRY 锁不跨 run_user_task。
            // 致命信号在此记下，锁释放后结束整个线程组。
            // 投递检查点：每次回用户态至多处理一个信号；若进入作业控制停止态则挂起直到 SIGCONT/SIGKILL。
            enum SignalCheckpoint {
                Continue,
                Exit(ExitInfo),
                Stop(u8),
            }
            let cur_switch = sched::switch_count();
            let cur_trunc = crate::mm::file::truncations();
            let cur_sig_gen = sched::signal_gen();
            let mut defer_activate = false;
            let switched = cur_switch != last_switch;
            let signal_outcome = if retry_syscall {
                // 刚从阻塞唤醒准备在内核重查 syscall（例如 wait4 优先收割已退子进程）：
                // 仅按需恢复页表，不在此提前消费信号，以免在 syscall 判定 -EINTR 前把未推进的
                // ecall PC 写入信号帧导致非 SA_RESTART 信号被误重启。
                let nr_retry = frame[TrapFrameArgs::SYSCALL];
                if switched || cur_trunc != last_trunc {
                    if matches!(nr_retry, sysnr::READ | sysnr::WRITE) {
                        // 合并进下方单锁管道/特殊设备快路径，省去一次独立 REGISTRY 锁。
                        defer_activate = true;
                    } else {
                        let locked = REGISTRY.lock();
                        let index = locked.group_index(pid).expect("user task unregistered");
                        locked.records[index]
                            .space
                            .as_ref()
                            .expect("running user task lost its space")
                            .as_space()
                            .activate();
                        last_switch = cur_switch;
                        last_trunc = cur_trunc;
                    }
                }
                SignalCheckpoint::Continue
            } else if !switched
                && cur_trunc == last_trunc
                && cur_sig_gen == checked_sig_gen
                && sigsuspend_saved.is_none()
            {
                SignalCheckpoint::Continue
            } else {
                let mut locked = REGISTRY.lock();
                let reg = &mut *locked;
                let index = reg.group_index(pid).expect("user task unregistered");
                let rec = &mut reg.records[index];
                let thread = reg
                    .threads
                    .iter_mut()
                    .find(|t| t.tid == pid)
                    .expect("user task unregistered");
                rec.space
                    .as_ref()
                    .expect("running user task lost its space")
                    .as_space()
                    .activate();
                last_switch = cur_switch;
                last_trunc = cur_trunc;
                let blocked_now = thread.signal.blocked();
                let has_kill =
                    rec.signal.pending().has(SIGKILL) || thread.signal.pending().has(SIGKILL);
                if rec.jobctl.stopped && !has_kill {
                    SignalCheckpoint::Stop(rec.jobctl.stop_sig)
                } else {
                    match super::signal::take_any(&mut rec.signal, &mut thread.signal, blocked_now)
                    {
                        None => {
                            if rec.signal.pending() == 0 && thread.signal.pending() == 0 {
                                checked_sig_gen = cur_sig_gen;
                            }
                            SignalCheckpoint::Continue
                        }
                        Some((sig, mut slot)) => {
                            super::posix_timer::on_signal_dequeued(rec, &mut slot);
                            let d = rec.signal.disposition(sig);
                            if d.handler == SIG_DFL || d.handler == SIG_IGN {
                                if d.handler == SIG_DFL
                                    && default_action(sig) == DefaultAction::Stop
                                {
                                    SignalCheckpoint::Stop(sig)
                                } else if let Some(info) = delivery_verdict(
                                    sig,
                                    slot,
                                    d,
                                    rec.rlimits[4][0] > 0 && rec.dumpable != 0,
                                ) {
                                    SignalCheckpoint::Exit(info)
                                } else {
                                    SignalCheckpoint::Continue
                                }
                            } else {
                                // 真投递：同一锁段内建帧并换入 handler 期间的屏蔽集合；
                                // 失败按 Signaled{SIGSEGV} 锁外退出。
                                if sigsuspend_saved.is_some() && wait_uncompleted {
                                    frame.syscall_ok();
                                    frame[TrapFrameArgs::RET] =
                                        crate::syscall::to_abi(Err(Errno::Interrupted));
                                    wait_uncompleted = false;
                                }
                                // 帧内 uc_sigmask 存 save_mask，sigreturn 恢复；
                                // 建帧时取走 saved。
                                let save_mask = sigsuspend_saved.take().unwrap_or(blocked_now);
                                let space = rec
                                    .space
                                    .as_ref()
                                    .expect("running user task lost its space")
                                    .as_space();
                                polyhal_trap::trap::save_user_fp(&mut frame);
                                match crate::sigframe::build_deliver(
                                    &mut frame,
                                    &space,
                                    sig,
                                    &slot,
                                    &d,
                                    blocked_now,
                                    save_mask,
                                    // SA_ONSTACK 选栈依据：当前登记的备用栈。
                                    thread.signal.alt_stack(),
                                ) {
                                    Ok((new_blocked, disarm_alt)) => {
                                        #[cfg(target_arch = "loongarch64")]
                                        polyhal_trap::trap::load_user_fp(&frame);
                                        thread.signal.setmask(new_blocked);
                                        if disarm_alt {
                                            thread.signal.reset_alt_stack();
                                        }
                                        if d.flags & crate::syscall::signal::SA_RESETHAND != 0 {
                                            let mut reset = d;
                                            reset.handler = SIG_DFL;
                                            rec.signal.set_disposition(sig, reset);
                                        }
                                        retry_syscall = false;
                                        SignalCheckpoint::Continue
                                    }
                                    Err(_) => SignalCheckpoint::Exit(ExitInfo::Signaled {
                                        sig: SIGSEGV,
                                        fault: None,
                                        dumped: rec.rlimits[4][0] > 0 && rec.dumpable != 0,
                                    }),
                                }
                            }
                        }
                    }
                }
            };
            match signal_outcome {
                SignalCheckpoint::Continue => {}
                SignalCheckpoint::Exit(info) => sched::exit_group_current(info),
                SignalCheckpoint::Stop(sig) => {
                    retry_syscall = false;
                    enter_job_control_stop(pid, sig);
                    continue;
                }
            }
            let (trap_type, user_delta) = if retry_syscall {
                retry_syscall = false;
                let promoted = sched::last_promote_mono();
                kernel_start = if switched && !promoted.is_zero() {
                    promoted
                } else {
                    crate::time::monotonic()
                };
                last_mono = kernel_start;
                (TrapType::SysCall, 0u64)
            } else {
                let user_start = if switched {
                    let promoted = sched::last_promote_mono();
                    if !promoted.is_zero() {
                        promoted
                    } else {
                        crate::time::monotonic()
                    }
                } else {
                    last_mono
                };
                let tt = run_user_task(&mut frame);
                kernel_start = crate::time::monotonic();
                last_mono = kernel_start;
                let delta = kernel_start
                    .saturating_sub(user_start)
                    .as_nanos()
                    .min(u64::MAX as u128) as u64;
                (tt, delta)
            };
            let mut sys_accounted = false;
            let mut need_itimer_refresh = false;
            let action = match trap_type {
                TrapType::SysCall if frame.from_user() => {
                    // 文件/磁盘/网络/内存映射类调用经 ProcessLease 在 REGISTRY 锁外执行；
                    // 管道、/dev/null、/dev/zero 常驻页单缓冲 read/write 在单次 REGISTRY 锁内直通完成；
                    // 纯内存系统调用把用户态记账、分发与快速返回时的内核态记账合并到同一把 REGISTRY 锁内。
                    let syscall_nr = frame[TrapFrameArgs::SYSCALL];
                    if syscall_nr != sysnr::RESTART_SYSCALL && syscall_nr != sysnr::RT_SIGRETURN {
                        restart_block = None;
                    }
                    let sync_stats = matches!(
                        syscall_nr,
                        sysnr::BRK
                            | sysnr::MMAP
                            | sysnr::MUNMAP
                            | sysnr::MREMAP
                            | sysnr::MADVISE
                            | sysnr::SHMAT
                            | sysnr::SHMDT
                    );
                    let mut user_accounted = false;
                    let fast_rw = if matches!(syscall_nr, sysnr::READ | sysnr::WRITE) {
                        let reading = syscall_nr == sysnr::READ;
                        let args = frame.args();
                        let mut locked = REGISTRY.lock();
                        let reg = &mut *locked;
                        let (tgid, pipe_write_done, blocked) = match reg.thread(pid) {
                            Some(t) => (t.tgid, t.pipe_write_done, t.signal.blocked()),
                            None => (pid, 0, 0),
                        };
                        let index = reg
                            .records
                            .iter()
                            .position(|r| r.pid == tgid)
                            .expect("user task unregistered");
                        let rec = &mut reg.records[index];
                        if defer_activate {
                            rec.space
                                .as_ref()
                                .expect("running user task lost its space")
                                .as_space()
                                .activate();
                            last_switch = cur_switch;
                            last_trunc = cur_trunc;
                        }
                        let mut stats_dirty = false;
                        let old_uticks = rec.user_ns / 10_000_000;
                        rec.user_ns = rec.user_ns.saturating_add(user_delta);
                        stats_dirty |= rec.user_ns / 10_000_000 != old_uticks;
                        user_accounted = true;
                        let fast_res = match (rec.space.as_ref(), rec.fs.as_ref()) {
                            (Some(local_sp), Some(fs)) => {
                                let space = local_sp.as_space();
                                fs.try_fast_inlock_rw(
                                    reading,
                                    args[0],
                                    args[1],
                                    args[2],
                                    &space,
                                    pipe_write_done,
                                )
                            }
                            _ => None,
                        };
                        match fast_res {
                            Some(crate::fs::context::FastInlockRw::Done(res)) => {
                                if !reading && res == Err(Errno::Pipe) {
                                    rec.signal.generate(
                                        crate::task::signal::SIGPIPE,
                                        SigInfoSlot {
                                            pid: tgid as u32,
                                            ..Default::default()
                                        },
                                        blocked,
                                    );
                                }
                                frame[TrapFrameArgs::RET] = crate::syscall::to_abi(res);
                                let now = crate::time::monotonic();
                                last_mono = now;
                                let spent = now
                                    .saturating_sub(kernel_start)
                                    .as_nanos()
                                    .min(u64::MAX as u128)
                                    as u64;
                                let old_sticks = rec.system_ns / 10_000_000;
                                rec.system_ns = rec.system_ns.saturating_add(spent);
                                stats_dirty |= rec.system_ns / 10_000_000 != old_sticks;
                                need_itimer_refresh |=
                                    super::account_cpu_itimers_at(reg, index, user_delta, spent);
                                if stats_dirty {
                                    super::proc_sync_stats_holding(reg, pid);
                                }
                                sys_accounted = true;
                                Some(Flow::Continue)
                            }
                            Some(crate::fs::context::FastInlockRw::Wait(reason)) => {
                                let now = crate::time::monotonic();
                                last_mono = now;
                                let spent = now
                                    .saturating_sub(kernel_start)
                                    .as_nanos()
                                    .min(u64::MAX as u128)
                                    as u64;
                                let old_sticks = rec.system_ns / 10_000_000;
                                rec.system_ns = rec.system_ns.saturating_add(spent);
                                stats_dirty |= rec.system_ns / 10_000_000 != old_sticks;
                                need_itimer_refresh |=
                                    super::account_cpu_itimers_at(reg, index, user_delta, spent);
                                if stats_dirty {
                                    super::proc_sync_stats_holding(reg, pid);
                                }
                                sys_accounted = true;
                                Some(Flow::Wait(reason))
                            }
                            None => {
                                need_itimer_refresh |=
                                    super::account_cpu_itimers_at(reg, index, user_delta, 0);
                                if stats_dirty {
                                    super::proc_sync_stats_holding(reg, pid);
                                }
                                None
                            }
                        }
                    } else {
                        None
                    };
                    let unlocked = if let Some(flow) = fast_rw {
                        Some(flow)
                    } else if crate::syscall::needs_unlocked_io(syscall_nr) {
                        let (take_res, user_itimer) = if user_accounted {
                            (super::ProcessLease::take(pid), false)
                        } else {
                            user_accounted = true;
                            super::ProcessLease::take_with_user_time(pid, user_delta)
                        };
                        if user_itimer {
                            sched::refresh_timer_deadline();
                        }
                        match take_res {
                            Ok((mut lease, creds)) => {
                                let tgid = lease.tgid();
                                let dispatch_res = {
                                    let (mut space, fs, pipe_write_done) = lease.parts_mut();
                                    crate::syscall::dispatch_unlocked(
                                        &mut frame,
                                        pid,
                                        tgid,
                                        &mut space,
                                        fs,
                                        &creds,
                                        pipe_write_done,
                                    )
                                };
                                match dispatch_res {
                                    crate::syscall::UnlockedFlow::Done { flow, send_signal } => {
                                        let sys_delta = if !matches!(flow, Flow::Process) {
                                            sys_accounted = true;
                                            let now = crate::time::monotonic();
                                            last_mono = now;
                                            Some(
                                                now.saturating_sub(kernel_start)
                                                    .as_nanos()
                                                    .min(u64::MAX as u128)
                                                    as u64,
                                            )
                                        } else {
                                            None
                                        };
                                        need_itimer_refresh |= lease.finish_with_sys_time(
                                            pid,
                                            send_signal,
                                            sync_stats,
                                            sys_delta,
                                        );
                                        Some(flow)
                                    }
                                    crate::syscall::UnlockedFlow::FallbackLocked => {
                                        drop(lease);
                                        None
                                    }
                                }
                            }
                            Err(e) => {
                                frame[TrapFrameArgs::RET] = crate::syscall::to_abi(Err(e));
                                Some(Flow::Continue)
                            }
                        }
                    } else {
                        None
                    };
                    let flow = match unlocked {
                        Some(flow) => flow,
                        None => {
                            let mut locked = REGISTRY.lock();
                            let reg = &mut *locked;
                            let index = reg.group_index(pid).expect("user task unregistered");
                            let mut stats_dirty = sync_stats;
                            if !user_accounted {
                                let rec = &mut reg.records[index];
                                let old_ticks = rec.user_ns / 10_000_000;
                                rec.user_ns = rec.user_ns.saturating_add(user_delta);
                                stats_dirty |= rec.user_ns / 10_000_000 != old_ticks;
                                need_itimer_refresh |=
                                    super::account_cpu_itimers_at(reg, index, user_delta, 0);
                            }
                            let flow = if syscall_nr == sysnr::GETPPID {
                                frame[TrapFrameArgs::RET] = reg.records[index].parent;
                                Flow::Continue
                            } else {
                                let rec = &mut reg.records[index];
                                let mut space = rec
                                    .space
                                    .as_ref()
                                    .expect("running user task lost its space")
                                    .as_space();
                                let flow = match reg.threads.iter_mut().find(|t| t.tid == pid) {
                                    Some(thread) => crate::syscall::dispatch(
                                        &mut frame,
                                        pid,
                                        &mut space,
                                        rec.fs.as_mut().expect("user fs context"),
                                        &mut rec.signal,
                                        &rec.creds,
                                        thread,
                                    ),
                                    None => Flow::Continue,
                                };
                                drop(space);
                                flow
                            };
                            if matches!(flow, Flow::Continue) {
                                let now = crate::time::monotonic();
                                last_mono = now;
                                let spent = now
                                    .saturating_sub(kernel_start)
                                    .as_nanos()
                                    .min(u64::MAX as u128)
                                    as u64;
                                if let Some(rec) = reg.records.get_mut(index) {
                                    let old_ticks = rec.system_ns / 10_000_000;
                                    rec.system_ns = rec.system_ns.saturating_add(spent);
                                    stats_dirty |= rec.system_ns / 10_000_000 != old_ticks;
                                }
                                need_itimer_refresh |=
                                    super::account_cpu_itimers_at(reg, index, 0, spent);
                                sys_accounted = true;
                            }
                            if stats_dirty {
                                super::proc_sync_stats_holding(reg, pid);
                            }
                            flow
                        }
                    };
                    // 恰好推进一次 syscall PC；Wait 不推（醒来重执行重查），
                    // SigReturn 现场已恢复，SEPC 无需推进。
                    let outcome = match flow {
                        Flow::Process => process_call(
                            pid,
                            &mut frame,
                            &mut sleep_deadline,
                            &mut sigsuspend_saved,
                            &mut timedwait,
                            &mut vfork_child,
                            &mut ipc_wait,
                            &mut restart_block,
                            &mut wait_uncompleted,
                        ),
                        Flow::Wait(reason) => ProcessResult::Wait(reason),
                        Flow::SigReturn => ProcessResult::Restored,
                        _ => ProcessResult::Done,
                    };
                    if matches!(outcome, ProcessResult::Replaced) {
                        restart_block = None;
                        last_switch = 0;
                        polyhal_trap::trap::load_user_fp(&frame);
                    }
                    if matches!(outcome, ProcessResult::Done) {
                        frame.syscall_ok();
                    }
                    // 挂起等待：不持任何借用与锁，切走直到被唤醒；
                    // 醒来后从 syscall 指令重新执行（Mesa 风格重查）
                    let wait_reason = match (&flow, &outcome) {
                        (Flow::Wait(reason), _) => Some(*reason),
                        (Flow::Process, ProcessResult::Wait(reason)) => Some(*reason),
                        _ => None,
                    };
                    if let Some(reason) = wait_reason {
                        Action::Wait(reason)
                    } else {
                        match flow {
                            Flow::Continue | Flow::Process | Flow::Wait(_) | Flow::SigReturn => {
                                Action::Continue
                            }
                            Flow::Yield => Action::Yield,
                            Flow::Exited(code) => Action::Exit(ExitInfo::exited(code)),
                            Flow::ExitedGroup(code) => Action::ExitGroup(ExitInfo::exited(code)),
                        }
                    }
                }
                other_trap => {
                    let user_itimer_refresh = {
                        let mut reg = REGISTRY.lock();
                        let sync_ticks = if let Some(rec) = reg.group_mut(pid) {
                            let old_ticks = rec.user_ns / 10_000_000;
                            rec.user_ns = rec.user_ns.saturating_add(user_delta);
                            rec.user_ns / 10_000_000 != old_ticks
                        } else {
                            false
                        };
                        if sync_ticks {
                            super::proc_sync_stats_holding(&reg, pid);
                        }
                        super::account_cpu_itimers(&mut reg, pid, user_delta, 0)
                    };
                    if user_itimer_refresh {
                        sched::refresh_timer_deadline();
                    }
                    match other_trap {
                        TrapType::SysCall => Action::Continue,
                        TrapType::Timer
                        | TrapType::Irq(_)
                        | TrapType::SupervisorExternal
                        | TrapType::Absorbed // la 非对齐模拟成功，恢复执行
                        | TrapType::Unknown => Action::Continue,
                    TrapType::AddressNotAligned(addr) => {
                        if !frame.from_user() {
                            panic!("kernel-origin misaligned trap @ {:#x}", addr);
                        }
                        let result = {
                            let reg = REGISTRY.lock();
                            let space = reg
                                .group(pid)
                                .and_then(|r| r.space.as_ref())
                                .expect("running user task lost its space");
                            let guard = space.as_space();
                            trap::emulate_unaligned(&mut frame, &guard, addr)
                        };
                        match result {
                            Ok(()) => Action::Continue,
                            Err(error) => {
                                let kind = error.fault_kind();
                                // force 投递：不可屏蔽，由下一轮检查点消费。
                                let (sig, code) = fault_siginfo(kind);
                                force_signal(
                                    pid,
                                    sig,
                                    SigInfoSlot {
                                        code,
                                        addr,
                                        fault: Some(UserFault {
                                            kind,
                                            info: addr,
                                            pc: frame[TrapFrameArgs::SEPC],
                                        }),
                                        ..Default::default()
                                    },
                                );
                                Action::Continue
                            }
                        }
                    }
                    fault @ (TrapType::StorePageFault(_) | TrapType::LoadPageFault(_) | TrapType::InstructionPageFault(_)) => {
                        if !frame.from_user() { panic!("kernel-origin page fault: {:?}", fault); }
                        let (kind, addr) = trap::fatal_fault(fault).expect("page fault classification");
                        let access = match fault {
                            TrapType::StorePageFault(_) => polyhal::pagetable::MappingFlags::W,
                            TrapType::LoadPageFault(_) => polyhal::pagetable::MappingFlags::R,
                            _ => polyhal::pagetable::MappingFlags::X,
                        } | polyhal::pagetable::MappingFlags::U;
                        let result = {
                            match super::ProcessLease::take_space(pid) {
                                None => Err(crate::mm::address_space::MapError::NotMapped),
                                Some(lease) => {
                                    let res = {
                                        let space = lease.space();
                                        // 先同步文件截断失效，避免被截断的旧叶项被误判为权限违例（SIGSEGV）而非 SIGBUS。
                                        space.refresh_files();
                                        if let Some((_, flags)) = space.translate(addr) {
                                            if flags.contains(access) {
                                                Err(
                                                    crate::mm::address_space::MapError::PermissionDenied,
                                                )
                                            } else {
                                                space.ensure_access(addr, access).and_then(|()| {
                                                    match space.translate(addr) {
                                                        Some((_, flags))
                                                            if flags.contains(access) =>
                                                        {
                                                            Ok(())
                                                        }
                                                        _ => Err(
                                                            crate::mm::address_space::MapError::PermissionDenied,
                                                        ),
                                                    }
                                                })
                                            }
                                        } else {
                                            space.ensure_access(addr, access).and_then(|()| {
                                                match space.translate(addr) {
                                                    Some((_, flags)) if flags.contains(access) => {
                                                        Ok(())
                                                    }
                                                    _ => Err(
                                                        crate::mm::address_space::MapError::PermissionDenied,
                                                    ),
                                                }
                                            })
                                        }
                                    };
                                    lease.finish_space(pid, res.is_ok());
                                    res
                                }
                            }
                        };
                        if result.is_ok() { Action::Continue } else {
                            use crate::mm::address_space::MapError;
                            let kind = match result {
                                Err(MapError::PermissionDenied) => {
                                    trap::UserFaultKind::PagePermissionFault
                                }
                                Err(MapError::FileFault) => trap::UserFaultKind::FileBusError,
                                Err(MapError::FileIo) => trap::UserFaultKind::FileIoError,
                                Err(MapError::OutOfMemory) => trap::UserFaultKind::UserFaultOom,
                                _ => kind,
                            };
                            // force 投递：不可屏蔽，由下一轮检查点消费。
                            let (sig, code) = fault_siginfo(kind);
                            force_signal(
                                pid,
                                sig,
                                SigInfoSlot {
                                    code,
                                    addr,
                                    fault: Some(UserFault {
                                        kind,
                                        info: addr,
                                        pc: frame[TrapFrameArgs::SEPC],
                                    }),
                                    ..Default::default()
                                },
                            );
                            Action::Continue
                        }
                    }
                    fatal => {
                        // 用户态致命异常（含 vendor 补丁后的 Unhandled）：
                        // 终止任务而不是带走内核
                        if !frame.from_user() {
                            panic!("kernel-origin trap escaped to user loop: {:?}", fatal);
                        }
                        let (kind, info) =
                            trap::fatal_fault(fatal).expect("fatal_fault covers fatal traps");
                        let info = match kind {
                            trap::UserFaultKind::Breakpoint => frame[TrapFrameArgs::SEPC],
                            _ => info,
                        };
                        // force 投递同上：由下一轮循环顶检查点消费。
                        let (sig, code) = fault_siginfo(kind);
                        force_signal(
                            pid,
                            sig,
                            SigInfoSlot {
                                code,
                                addr: info,
                                fault: Some(UserFault {
                                    kind,
                                    info,
                                    pc: frame[TrapFrameArgs::SEPC],
                                }),
                                ..Default::default()
                            },
                        );
                        Action::Continue
                    }
                    }
                }
            };
            (action, sys_accounted, need_itimer_refresh)
        };

        if !sys_accounted {
            let now = crate::time::monotonic();
            last_mono = now;
            let spent = now
                .saturating_sub(kernel_start)
                .as_nanos()
                .min(u64::MAX as u128) as u64;
            let mut reg = REGISTRY.lock();
            let sync_ticks = if let Some(rec) = reg.group_mut(pid) {
                let old_ticks = rec.system_ns / 10_000_000;
                rec.system_ns = rec.system_ns.saturating_add(spent);
                rec.system_ns / 10_000_000 != old_ticks
            } else {
                false
            };
            if sync_ticks {
                super::proc_sync_stats_holding(&reg, pid);
            }
            need_itimer_refresh |= super::account_cpu_itimers(&mut reg, pid, 0, spent);
        }
        if need_itimer_refresh {
            sched::refresh_timer_deadline();
        }
        // 借用已结束，在此做调度决策
        match action {
            Action::Exit(info) => sched::exit_current(info),
            Action::ExitGroup(info) => sched::exit_group_current(info),
            Action::Yield => sched::yield_now(),
            // Wait：先做可落睡的 park 检查，睡醒后补一次不落睡的重查。
            // 管道/套接字无超时等待且全局信号序号未变化时，直接挂起并免除前后两次 REGISTRY 锁扫描。
            Action::Wait(reason) => {
                if matches!(reason, WaitReason::Pipe | WaitReason::PipeId(_))
                    && timedwait.is_none()
                    && ipc_wait.is_none()
                    && sched::signal_gen() == checked_sig_gen
                {
                    let _ = sched::park(reason);
                    if sched::signal_gen() == checked_sig_gen {
                        wait_uncompleted = true;
                        retry_syscall = true;
                    } else {
                        let outcome = park_check_signals(
                            pid,
                            reason,
                            &mut frame,
                            &mut sleep_deadline,
                            &mut timedwait,
                            &mut ipc_wait,
                            &mut restart_block,
                            false,
                        );
                        wait_uncompleted =
                            outcome != ParkOutcome::Completed && outcome != ParkOutcome::Restart;
                        if wait_uncompleted {
                            retry_syscall = true;
                        }
                    }
                    if frame[TrapFrameArgs::SYSCALL] == sysnr::FCNTL {
                        crate::fs::locks::clear_waiter(pid as u32);
                    }
                    continue;
                }
                let mut allow_park = true;
                loop {
                    let outcome = park_check_signals(
                        pid,
                        reason,
                        &mut frame,
                        &mut sleep_deadline,
                        &mut timedwait,
                        &mut ipc_wait,
                        &mut restart_block,
                        allow_park,
                    );
                    match outcome {
                        ParkOutcome::Parked => allow_park = false,
                        ParkOutcome::Restart => {
                            // 已装入 restart_block 并把 SYSCALL 改写为 RESTART_SYSCALL(128)，
                            // 保留 syscall PC，待信号 handler 执行完 rt_sigreturn 后精确重启。
                            wait_uncompleted = false;
                            break;
                        }
                        ParkOutcome::Incomplete if matches!(reason, WaitReason::Futex { .. }) => {
                            if allow_park {
                                // 入队前丢弃了默认忽略的信号，沿用原截止时间。
                                continue;
                            }
                            // 信号导致的虚假唤醒也须返回用户，由调用方重查条件。
                            frame.syscall_ok();
                            frame[TrapFrameArgs::RET] = 0;
                            wait_uncompleted = false;
                            break;
                        }
                        _ => {
                            wait_uncompleted = outcome != ParkOutcome::Completed;
                            break;
                        }
                    }
                }
                if wait_uncompleted
                    && !allow_park
                    && matches!(
                        reason,
                        WaitReason::Pipe | WaitReason::PipeId(_) | WaitReason::Children
                    )
                {
                    retry_syscall = true;
                }
                if frame[TrapFrameArgs::SYSCALL] == sysnr::FCNTL {
                    crate::fs::locks::clear_waiter(pid as u32);
                }
            }
            Action::Continue => sched::resume_check(),
        }
    }
}

/// 进入作业控制停止态并阻塞直到收到 `SIGCONT` 或 `SIGKILL`。
fn enter_job_control_stop(pid: Pid, sig: u8) {
    let entered = {
        let mut reg = REGISTRY.lock();
        super::mark_group_stopped(&mut reg, pid, sig)
    };
    if !entered {
        return;
    }
    loop {
        let still_stopped = {
            let reg = REGISTRY.lock();
            reg.group(pid).is_some_and(|r| {
                r.exit.is_none()
                    && r.jobctl.stopped
                    && !r.signal.pending().has(SIGKILL)
                    && !reg
                        .thread(pid)
                        .is_some_and(|t| t.signal.pending().has(SIGKILL))
            })
        };
        if !still_stopped {
            break;
        }
        sched::park(WaitReason::Stopped);
    }
}

/// DFL/IGN 处置信号的投递判定：Term/Core 返回 Signaled 死因（满足 RLIMIT_CORE > 0 且 dumpable 时置位 dumped），
/// Ign/Cont/Stop 丢弃；用户 handler 不经过本函数。
fn delivery_verdict(
    sig: u8,
    slot: SigInfoSlot,
    d: SignalDisposition,
    can_core: bool,
) -> Option<ExitInfo> {
    if d.handler == SIG_IGN {
        return None;
    }
    match default_action(sig) {
        DefaultAction::Term => Some(ExitInfo::Signaled {
            sig,
            fault: slot.fault,
            dumped: false,
        }),
        DefaultAction::Core => Some(ExitInfo::Signaled {
            sig,
            fault: slot.fault,
            dumped: can_core,
        }),
        DefaultAction::Ign | DefaultAction::Cont | DefaultAction::Stop => None,
    }
}

/// 信号是否具有投递后果：用户 handler，或 DFL 且默认动作 Term/Core；
/// SIG_IGN 与 DFL 的 Ign/Cont/Stop 类无后果。
fn has_consequence(sig: u8, d: SignalDisposition) -> bool {
    if d.handler == SIG_DFL {
        matches!(
            default_action(sig),
            DefaultAction::Term | DefaultAction::Core
        )
    } else {
        d.handler != SIG_IGN
    }
}

/// park 快路径一次调用后被等待 syscall 的完成状态（PC 是否停在 ecall）。
#[derive(Clone, Copy, PartialEq, Eq)]
enum ParkOutcome {
    /// 发生了一次真实挂起，醒来返回（PC 停在 ecall）。
    Parked,
    /// 未挂起，syscall 未完成（快路径丢弃/重启臂，PC 停在 ecall）。
    Incomplete,
    /// 已装入 `RestartBlock` 并将 syscall 号改写为 `RESTART_SYSCALL(128)`，PC 停在 ecall。
    Restart,
    /// syscall 已完成（EINTR/TwHit 等完成臂，PC 已推进）。
    Completed,
}

/// park 快路径对 peek 到的信号的去向。
enum ParkPeek {
    /// 无可投递信号。
    Empty,
    /// sigtimedwait 等待集内的信号：已 take 消费，以信号号完成。
    TwHit { sig: u8, slot: SigInfoSlot },
    /// 用户 handler（≠DFL/IGN）：不消费，留给循环顶检查点。
    Handler(SignalDisposition),
    /// DFL/IGN：已在锁内 take 消费，按默认动作处置（IGN 为防御分支）。
    Default {
        sig: u8,
        slot: SigInfoSlot,
        d: SignalDisposition,
        can_core: bool,
    },
}

/// park 信号决策：等待集内信号直接完成，用户 handler 不消费并留给
/// 循环顶检查点，DFL/IGN 消费后终止或丢弃。
/// `allow_park` 控制是否落睡；返回 [`ParkOutcome`] 供调用方维护完成状态。
#[allow(clippy::too_many_arguments)]
fn park_check_signals(
    pid: Pid,
    reason: WaitReason,
    frame: &mut TrapFrame,
    sleep_deadline: &mut Option<core::time::Duration>,
    timedwait: &mut Option<(SignalSet, core::time::Duration)>,
    ipc_wait: &mut Option<crate::ipc::IpcWaitState>,
    restart_block: &mut Option<RestartBlock>,
    allow_park: bool,
) -> ParkOutcome {
    // sigtimedwait 的等待集；Some 即本次挂起属于 rt_sigtimedwait。
    let tw_set = timedwait.map(|(set, _)| set);
    let (peeked, pending_pipe_write) = {
        let mut locked = REGISTRY.lock();
        let reg = &mut *locked;
        let index = reg.group_index(pid).expect("user task unregistered");
        let rec = &mut reg.records[index];
        let thread = reg
            .threads
            .iter_mut()
            .find(|t| t.tid == pid)
            .expect("user task unregistered");
        let blocked = thread.signal.blocked();
        // 先查等待集内信号（含已屏蔽信号，同 sigtimedwait(2)）：命中即消费，不经处置。
        let tw_hit = tw_set
            .and_then(|set| super::signal::take_any(&mut rec.signal, &mut thread.signal, !set));
        let peek = match tw_hit {
            Some((sig, mut slot)) => {
                super::posix_timer::on_signal_dequeued(rec, &mut slot);
                ParkPeek::TwHit { sig, slot }
            }
            None => match super::signal::peek_any(&rec.signal, &thread.signal, blocked) {
                None => ParkPeek::Empty,
                Some((sig, _)) => {
                    let d = rec.signal.disposition(sig);
                    if d.handler != SIG_DFL && d.handler != SIG_IGN {
                        // handler 分支不消费；DFL/IGN 分支经 take_any 另取槽。
                        ParkPeek::Handler(d)
                    } else {
                        // IGN 为防御分支。
                        let (sig, mut slot) =
                            super::signal::take_any(&mut rec.signal, &mut thread.signal, blocked)
                                .expect("peeked signal still deliverable");
                        super::posix_timer::on_signal_dequeued(rec, &mut slot);
                        let can_core = rec.rlimits[4][0] > 0 && rec.dumpable != 0;
                        ParkPeek::Default {
                            sig,
                            slot,
                            d,
                            can_core,
                        }
                    }
                }
            },
        };
        let done = if matches!(peek, ParkPeek::Handler(_))
            && matches!(reason, WaitReason::Pipe | WaitReason::PipeId(_))
            && thread.pipe_write_done > 0
        {
            core::mem::take(&mut thread.pipe_write_done)
        } else {
            0
        };
        (peek, done)
    };
    match peeked {
        ParkPeek::Empty => {
            if allow_park {
                // 无可投递信号：挂起，醒来后由调用方补一次不落睡的重查。
                match sched::park(reason) {
                    Some(end) => {
                        frame.syscall_ok();
                        frame[TrapFrameArgs::RET] = crate::syscall::to_abi(match end {
                            FutexEnd::Notified => Ok(0),
                            FutexEnd::TimedOut => Err(Errno::TimedOut),
                        });
                        ParkOutcome::Completed
                    }
                    None => ParkOutcome::Parked,
                }
            } else {
                ParkOutcome::Incomplete
            }
        }
        ParkPeek::TwHit { sig, slot } => {
            // uinfo 写失败返回 -EFAULT（信号已消费，不回队）。
            *timedwait = None;
            let ret = match write_uinfo(pid, frame.args()[1], sig, &slot) {
                Ok(()) => sig as usize,
                Err(e) => crate::syscall::to_abi(Err(e)),
            };
            // Wait 路径原欠一次 syscall_ok，完成恰好补上。
            frame.syscall_ok();
            frame[TrapFrameArgs::RET] = ret;
            ParkOutcome::Completed
        }
        ParkPeek::Handler(d) => match reason {
            WaitReason::SigTimedWait { .. } => {
                // sigtimedwait 被集合外 handler 信号打断：以 -EINTR 完成。
                *timedwait = None;
                // Wait 路径原欠一次 syscall_ok，EINTR 完成恰好补上。
                frame.syscall_ok();
                frame[TrapFrameArgs::RET] = crate::syscall::to_abi(Err(Errno::Interrupted));
                ParkOutcome::Completed
            }
            WaitReason::Deadline(until) | WaitReason::RealtimeDeadline(until) => {
                if is_absolute_nanosleep(frame) {
                    // clock_nanosleep 的绝对期限：清截止时间，不回写剩余时间，以 -EINTR 完成。
                    *sleep_deadline = None;
                    // Wait 路径原欠一次 syscall_ok，EINTR 完成恰好补上。
                    frame.syscall_ok();
                    frame[TrapFrameArgs::RET] = crate::syscall::to_abi(Err(Errno::Interrupted));
                    ParkOutcome::Completed
                } else {
                    // nanosleep 与相对期限的 clock_nanosleep：清截止时间、回写剩余时间，
                    // 回写失败返回 -EFAULT，否则返回 -EINTR。
                    *sleep_deadline = None;
                    let mut err = Errno::Interrupted;
                    let rem_ptr = nanosleep_rem_ptr(frame);
                    if rem_ptr != 0 {
                        // 剩余时间 timespec：16 字节 secs/nsecs（小端）。
                        let left = until.saturating_sub(crate::time::monotonic());
                        let mut rem = [0u8; 16];
                        rem[..8].copy_from_slice(&left.as_secs().to_ne_bytes());
                        rem[8..].copy_from_slice(&(left.subsec_nanos() as u64).to_ne_bytes());
                        let reg = REGISTRY.lock();
                        if let Some(rec) = reg.group(pid) {
                            if let Some(space) = rec.space.as_ref() {
                                if crate::mm::user_access::copy_to_user(
                                    &space.as_space(),
                                    rem_ptr,
                                    &rem,
                                )
                                .is_err()
                                {
                                    err = Errno::Fault;
                                }
                            }
                        }
                    }
                    // Wait 路径原欠一次 syscall_ok，完成恰好补上。
                    frame.syscall_ok();
                    frame[TrapFrameArgs::RET] = crate::syscall::to_abi(Err(err));
                    ParkOutcome::Completed
                }
            }
            // wait4/waitid 刚被唤醒时先返回重查僵尸子进程（Linux do_wait 优先收割已退出子进程，
            // 仅在无子进程可收割时才向用户返回 -EINTR）。
            WaitReason::Children if !allow_park => ParkOutcome::Incomplete,
            // 阻塞管道大块写已写入部分字节后被信号打断：无论是否设 SA_RESTART，均直接返回已写字节数。
            WaitReason::Pipe | WaitReason::PipeId(_) if pending_pipe_write > 0 => {
                frame.syscall_ok();
                frame[TrapFrameArgs::RET] = pending_pipe_write;
                ParkOutcome::Completed
            }
            // SA_RESTART：pipe 读写与 wait 的等待不完成不睡，信号留给循环顶检查点。
            // ppoll、pselect6 与 epoll_pwait/epoll_pwait2 被 handler 信号打断一律以 -EINTR 完成。
            WaitReason::Pipe | WaitReason::PipeId(_) | WaitReason::Children
                if d.flags & SA_RESTART != 0
                    && frame[TrapFrameArgs::SYSCALL] != sysnr::PPOLL
                    && frame[TrapFrameArgs::SYSCALL] != sysnr::PSELECT6
                    && frame[TrapFrameArgs::SYSCALL] != sysnr::EPOLL_PWAIT
                    && frame[TrapFrameArgs::SYSCALL] != sysnr::EPOLL_PWAIT2
                    && frame[TrapFrameArgs::SYSCALL] != sysnr::IO_GETEVENTS
                    && frame[TrapFrameArgs::SYSCALL] != sysnr::IO_PGETEVENTS =>
            {
                ParkOutcome::Incomplete
            }
            // SA_RESTART 下的 futex 等待走 ERESTART_RESTARTBLOCK：保存原绝对截止时间并改写为
            // restart_syscall(128)，待 handler 执行 rt_sigreturn 后精确续等。
            WaitReason::Futex {
                key,
                deadline,
                realtime_target,
                bitset,
            } if d.flags & SA_RESTART != 0 => {
                if restart_block.is_none() {
                    let args = frame.args();
                    *restart_block = Some(RestartBlock::FutexWait {
                        uaddr: args[0],
                        expected: args[2] as u32,
                        key,
                        deadline,
                        realtime_target,
                        bitset,
                    });
                }
                frame[TrapFrameArgs::SYSCALL] = sysnr::RESTART_SYSCALL;
                ParkOutcome::Restart
            }
            // 其余：完成 syscall 返回 -EINTR；信号留给循环顶检查点。
            _ => {
                *sleep_deadline = None;
                *restart_block = None;
                if let Some(w) = ipc_wait.take() {
                    if w.is_sem {
                        crate::ipc::sem::clear_waiter(pid);
                    } else {
                        crate::ipc::mqueue::clear_waiter(pid);
                    }
                }
                frame.syscall_ok();
                frame[TrapFrameArgs::RET] = crate::syscall::to_abi(Err(Errno::Interrupted));
                ParkOutcome::Completed
            }
        },
        ParkPeek::Default {
            sig,
            slot,
            d,
            can_core,
        } => {
            if d.handler == SIG_DFL && default_action(sig) == DefaultAction::Stop {
                enter_job_control_stop(pid, sig);
                return ParkOutcome::Incomplete;
            }
            if let Some(info) = delivery_verdict(sig, slot, d, can_core) {
                // Term/Core：已消费，按默认动作结束整个线程组。
                sched::exit_group_current(info);
            }
            // 丢弃即可，由 syscall 重执行重查决定是否继续等。
            ParkOutcome::Incomplete
        }
    }
}

/// 进程级系统调用的处理结果；等待未完成时挂起并保留 syscall PC。
enum ProcessResult {
    Done,
    Wait(WaitReason),
    Replaced,
    /// rt_sigreturn：SEPC 已从信号帧恢复为真实返回点，不再推进。
    Restored,
}
#[allow(clippy::too_many_arguments)]
fn process_call(
    parent: Pid,
    frame: &mut TrapFrame,
    sleep_deadline: &mut Option<core::time::Duration>,
    sigsuspend_saved: &mut Option<SignalSet>,
    timedwait: &mut Option<(SignalSet, core::time::Duration)>,
    vfork_child: &mut Option<Pid>,
    ipc_wait: &mut Option<crate::ipc::IpcWaitState>,
    restart_block: &mut Option<RestartBlock>,
    wait_uncompleted: &mut bool,
) -> ProcessResult {
    let args = frame.args();
    let nr = frame[TrapFrameArgs::SYSCALL];
    let result: Result<usize, Errno> = match nr {
        sysnr::RESTART_SYSCALL => {
            // restart_syscall(128)：消费已装入的 RestartBlock 精确重启；
            // 无活动重启块（用户直接调用）按 Linux do_no_restart_syscall 返回 -EINTR。
            match restart_block.take() {
                None => Err(Errno::Interrupted),
                Some(
                    block @ RestartBlock::FutexWait {
                        uaddr,
                        expected,
                        key,
                        deadline,
                        realtime_target,
                        bitset,
                    },
                ) => {
                    let word = {
                        let reg = REGISTRY.lock();
                        reg.group(parent)
                            .and_then(|r| r.space.as_ref())
                            .ok_or(Errno::NoProcess)
                            .and_then(|s| {
                                let mut bytes = [0u8; 4];
                                user_access::copy_from_user(&s.as_space(), uaddr, &mut bytes)
                                    .map_err(|_| Errno::Fault)?;
                                Ok(u32::from_ne_bytes(bytes))
                            })
                    };
                    let (timed_out, effective_dl) = if let Some(target) = realtime_target {
                        if crate::time::realtime() >= target {
                            (true, None)
                        } else {
                            (false, Some(crate::time::realtime_to_monotonic(target)))
                        }
                    } else {
                        (
                            deadline.is_some_and(|d| crate::time::monotonic() >= d),
                            deadline,
                        )
                    };
                    match word {
                        Err(e) => Err(e),
                        Ok(cur) if cur != expected => Err(Errno::Again),
                        Ok(_) if timed_out => Err(Errno::TimedOut),
                        Ok(_) => {
                            *restart_block = Some(block);
                            return ProcessResult::Wait(WaitReason::Futex {
                                key,
                                deadline: effective_dl,
                                realtime_target,
                                bitset,
                            });
                        }
                    }
                }
            }
        }
        sysnr::RT_SIGSUSPEND => {
            // rt_sigsuspend(2)：换入新屏蔽集合，睡到出现有后果的信号；
            // handler/DFL-Term/Core 以 -EINTR 完成并留给检查点处置。
            if sigsuspend_saved.is_none() {
                // 首次：读 mask（剥 KILL/STOP）→ 存旧集合 → 换入 → 等。
                if args[1] != SIGSETSIZE {
                    Err(Errno::Invalid)
                } else {
                    match read_sigset(parent, args[0]) {
                        Err(e) => Err(e),
                        Ok(mut new) => {
                            new.del(SIGKILL);
                            new.del(SIGSTOP);
                            let mut reg = REGISTRY.lock();
                            match reg.thread_mut(parent) {
                                Some(thread) => {
                                    *sigsuspend_saved = Some(thread.signal.blocked());
                                    thread.signal.setmask(new);
                                    drop(reg);
                                    return ProcessResult::Wait(WaitReason::Signal);
                                }
                                None => Err(Errno::NoProcess),
                            }
                        }
                    }
                }
            } else {
                // 重入决策：Ign/Cont/Stop 类信号锁内消费丢弃后继续查；
                // 有后果的信号保留，以 -EINTR 完成，交检查点投递/终止。
                let consequence = {
                    let mut locked = REGISTRY.lock();
                    let reg = &mut *locked;
                    let index = reg.group_index(parent).expect("user task unregistered");
                    let rec = &mut reg.records[index];
                    let thread = reg
                        .threads
                        .iter_mut()
                        .find(|t| t.tid == parent)
                        .expect("user task unregistered");
                    let blocked = thread.signal.blocked();
                    loop {
                        let Some((sig, _)) =
                            super::signal::peek_any(&rec.signal, &thread.signal, blocked)
                        else {
                            break false;
                        };
                        if has_consequence(sig, rec.signal.disposition(sig)) {
                            break true;
                        }
                        // 无后果：不当投递，消费丢弃（同 Linux get_signal）。
                        super::signal::take_any(&mut rec.signal, &mut thread.signal, blocked)
                            .expect("peeked signal still deliverable");
                    }
                };
                if consequence {
                    // PC 由 Done 路径推进，检查点不再补完成。
                    *wait_uncompleted = false;
                    Err(Errno::Interrupted)
                } else {
                    // 无可投递信号：保留 saved 与临时 mask，重新挂起。
                    return ProcessResult::Wait(WaitReason::Signal);
                }
            }
        }
        sysnr::RT_SIGTIMEDWAIT => {
            // rt_sigtimedwait(2)：等待集合内信号（含已屏蔽信号），命中即取出返回
            // 信号号（不经处置）；超时 EAGAIN，集合外 handler 信号打断 -EINTR。
            if let Some((set, deadline)) = *timedwait {
                // 重入：先查命中（Mesa），再查截止。
                let taken = {
                    let mut locked = REGISTRY.lock();
                    let reg = &mut *locked;
                    match (
                        reg.group_index(parent),
                        reg.threads.iter_mut().find(|t| t.tid == parent),
                    ) {
                        (Some(index), Some(thread)) => {
                            let rec = &mut reg.records[index];
                            super::signal::take_any(&mut rec.signal, &mut thread.signal, !set).map(
                                |(sig, mut slot)| {
                                    super::posix_timer::on_signal_dequeued(rec, &mut slot);
                                    (sig, slot)
                                },
                            )
                        }
                        _ => None,
                    }
                };
                if let Some((sig, slot)) = taken {
                    *timedwait = None;
                    write_uinfo(parent, args[1], sig, &slot).map(|_| sig as usize)
                } else if crate::time::monotonic() >= deadline {
                    *timedwait = None;
                    Err(Errno::Again)
                } else {
                    // 未到截止被假唤醒：带剩余时间重新挂起。
                    return ProcessResult::Wait(WaitReason::SigTimedWait { set, deadline });
                }
            } else {
                // 首次：先校验集合与超时，再尝试消费等待集内挂起信号；未命中且未到期才挂起。
                if args[3] != SIGSETSIZE {
                    Err(Errno::Invalid)
                } else {
                    match read_sigset(parent, args[0]) {
                        Err(e) => Err(e),
                        Ok(mut set) => {
                            set.del(SIGKILL);
                            set.del(SIGSTOP);
                            match timedwait_deadline(parent, args[2]) {
                                Err(e) => Err(e),
                                Ok(deadline) => {
                                    let taken = {
                                        let mut locked = REGISTRY.lock();
                                        let reg = &mut *locked;
                                        match (
                                            reg.group_index(parent),
                                            reg.threads.iter_mut().find(|t| t.tid == parent),
                                        ) {
                                            (Some(index), Some(thread)) => {
                                                let rec = &mut reg.records[index];
                                                super::signal::take_any(
                                                    &mut rec.signal,
                                                    &mut thread.signal,
                                                    !set,
                                                )
                                                .map(|(sig, mut slot)| {
                                                    super::posix_timer::on_signal_dequeued(
                                                        rec, &mut slot,
                                                    );
                                                    (sig, slot)
                                                })
                                            }
                                            _ => None,
                                        }
                                    };
                                    if let Some((sig, slot)) = taken {
                                        write_uinfo(parent, args[1], sig, &slot)
                                            .map(|_| sig as usize)
                                    } else if crate::time::monotonic() >= deadline {
                                        Err(Errno::Again)
                                    } else {
                                        *timedwait = Some((set, deadline));
                                        return ProcessResult::Wait(WaitReason::SigTimedWait {
                                            set,
                                            deadline,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        sysnr::RT_SIGQUEUEINFO => queue_info(parent, args),
        sysnr::SYSINFO => {
            // asm-generic 64 位 struct sysinfo：内存以 KiB（mem_unit = 1024）为单位，
            // loads[0..3] 以 SI_LOAD_SHIFT(16) 定点数保守采样当前活跃非停止线程数，
            // sharedram 统计 System V 共享内存驻留页总量。
            let reg = REGISTRY.lock();
            let mut data = [0u8; 112];
            let mem = crate::mm::frame::memory_snapshot();
            let procs = reg
                .records
                .iter()
                .filter(|r| r.exit.is_none())
                .count()
                .min(u16::MAX as usize);
            let active_threads = reg
                .threads
                .iter()
                .filter(|t| {
                    reg.group(t.tgid)
                        .is_some_and(|r| r.exit.is_none() && !r.jobctl.stopped)
                })
                .count()
                .max(1);
            let load_fixed = (active_threads as u64) << 16;
            let shared_kib = (crate::mm::shm::total_resident_pages() as u64).saturating_mul(4);
            data[..8].copy_from_slice(&crate::time::monotonic().as_secs().to_ne_bytes());
            data[8..16].copy_from_slice(&load_fixed.to_ne_bytes());
            data[16..24].copy_from_slice(&load_fixed.to_ne_bytes());
            data[24..32].copy_from_slice(&load_fixed.to_ne_bytes());
            data[32..40].copy_from_slice(&mem.total_kib.to_ne_bytes());
            data[40..48].copy_from_slice(&mem.free_kib.to_ne_bytes());
            data[48..56].copy_from_slice(&shared_kib.to_ne_bytes());
            data[80..82].copy_from_slice(&(procs as u16).to_ne_bytes());
            data[104..108].copy_from_slice(&1024u32.to_ne_bytes());
            reg.group(parent)
                .and_then(|r| r.space.as_ref())
                .ok_or(Errno::NoProcess)
                .and_then(|s| {
                    crate::mm::user_access::copy_to_user(&s.as_space(), args[0], &data)
                        .map_err(|_| Errno::Fault)
                })
                .map(|()| 0)
        }
        sysnr::PSELECT6 => {
            // pselect6(2)：检查 read/write/except 位图集合，可选相对超时与临时信号掩码。
            enum SelectStep {
                Done(Result<usize, Errno>),
                Wait(WaitReason),
            }
            let step = {
                let mut locked = REGISTRY.lock();
                let reg = &mut *locked;
                let res: Result<SelectStep, Errno> = (|| {
                    let index = reg.group_index(parent).ok_or(Errno::NoProcess)?;
                    let space = reg.records[index]
                        .space
                        .as_ref()
                        .ok_or(Errno::Invalid)?
                        .as_space();
                    if args[5] != 0 && sigsuspend_saved.is_none() {
                        let mut sigarg = [0u8; 16];
                        crate::mm::user_access::copy_from_user(&space, args[5], &mut sigarg)
                            .map_err(|_| Errno::Fault)?;
                        let ss = usize::from_ne_bytes(sigarg[0..8].try_into().unwrap_or([0; 8]));
                        let ss_len =
                            usize::from_ne_bytes(sigarg[8..16].try_into().unwrap_or([0; 8]));
                        if ss != 0 {
                            if ss_len != SIGSETSIZE {
                                return Err(Errno::Invalid);
                            }
                            let mut raw_mask = [0u8; SIGSETSIZE];
                            crate::mm::user_access::copy_from_user(&space, ss, &mut raw_mask)
                                .map_err(|_| Errno::Fault)?;
                            let mut new_mask = SignalSet::from_ne_bytes(raw_mask);
                            new_mask.del(SIGKILL);
                            new_mask.del(SIGSTOP);
                            if let Some(thread) = reg.threads.iter_mut().find(|t| t.tid == parent) {
                                *sigsuspend_saved = Some(thread.signal.blocked());
                                thread.signal.setmask(new_mask);
                            }
                        }
                    }
                    if args[4] != 0 && sleep_deadline.is_none() {
                        let mut ts = [0u8; 16];
                        crate::mm::user_access::copy_from_user(&space, args[4], &mut ts)
                            .map_err(|_| Errno::Fault)?;
                        let sec = i64::from_ne_bytes(ts[0..8].try_into().unwrap_or([0; 8]));
                        let ns = i64::from_ne_bytes(ts[8..16].try_into().unwrap_or([0; 8]));
                        if sec < 0 || !(0..1_000_000_000).contains(&ns) {
                            return Err(Errno::Invalid);
                        }
                        *sleep_deadline = Some(
                            crate::time::monotonic()
                                .checked_add(core::time::Duration::new(sec as u64, ns as u32))
                                .ok_or(Errno::Invalid)?,
                        );
                    }
                    let rec = &reg.records[index];
                    let pending_signals =
                        rec.signal.pending() | reg.thread(parent).map_or(0, |t| t.signal.pending());
                    let fs = rec.fs.as_ref().ok_or(Errno::Invalid)?;
                    let sets = crate::fs::context::select_check(
                        fs,
                        &space,
                        args[0],
                        args[1],
                        args[2],
                        args[3],
                        pending_signals,
                    )?;
                    if sets.ready > 0 {
                        crate::fs::context::select_write_back(
                            &space, args[1], args[2], args[3], &sets,
                        )?;
                        return Ok(SelectStep::Done(Ok(sets.ready)));
                    }
                    match *sleep_deadline {
                        Some(d) if crate::time::monotonic() >= d => {
                            crate::fs::context::select_write_back(
                                &space, args[1], args[2], args[3], &sets,
                            )?;
                            Ok(SelectStep::Done(Ok(0)))
                        }
                        dl => {
                            let wake_at = match (dl, sets.earliest_timer) {
                                (Some(a), Some(b)) => Some(a.min(b)),
                                (a, b) => a.or(b),
                            };
                            Ok(SelectStep::Wait(WaitReason::Poll {
                                watch: sets.watch,
                                deadline: wake_at,
                            }))
                        }
                    }
                })();
                match res {
                    Ok(SelectStep::Wait(reason)) => SelectStep::Wait(reason),
                    other => {
                        if let Some(saved) = sigsuspend_saved.take() {
                            if let Some(thread) = reg.threads.iter_mut().find(|t| t.tid == parent) {
                                thread.signal.setmask(saved);
                            }
                        }
                        SelectStep::Done(match other {
                            Ok(SelectStep::Done(r)) => r,
                            Err(e) => Err(e),
                            Ok(SelectStep::Wait(_)) => unreachable!(),
                        })
                    }
                }
            };
            match step {
                SelectStep::Wait(reason) => return ProcessResult::Wait(reason),
                SelectStep::Done(res) => {
                    *sleep_deadline = None;
                    res
                }
            }
        }
        sysnr::GETITIMER => {
            // getitimer(2)：查询 ITIMER_REAL(0) / ITIMER_VIRTUAL(1) / ITIMER_PROF(2) 剩余时间与周期。
            let which = args[0] as u32 as i32;
            if !(0..=2).contains(&which) {
                Err(Errno::Invalid)
            } else if args[1] == 0 {
                Err(Errno::Fault)
            } else {
                let reg = REGISTRY.lock();
                let rec = reg.group(parent).ok_or(Errno::NoProcess);
                rec.and_then(|r| {
                    let space = r.space.as_ref().ok_or(Errno::Invalid)?.as_space();
                    let now = crate::time::monotonic();
                    let raw = encode_itimer_slot(r, which, now);
                    crate::mm::user_access::copy_to_user(&space, args[1], &raw)
                        .map(|()| 0)
                        .map_err(|_| Errno::Fault)
                })
            }
        }
        sysnr::SETITIMER => {
            // setitimer(2)：设置或关闭 ITIMER_REAL(0) / ITIMER_VIRTUAL(1) / ITIMER_PROF(2)，
            // 到期分别产生 SIGALRM / SIGVTALRM / SIGPROF。
            let which = args[0] as u32 as i32;
            let res = if !(0..=2).contains(&which) {
                Err(Errno::Invalid)
            } else if args[1] == 0 {
                Err(Errno::Fault)
            } else {
                let mut reg = REGISTRY.lock();
                let index = reg.group_index(parent);
                match index {
                    None => Err(Errno::NoProcess),
                    Some(idx) => {
                        let res = (|| {
                            let space = reg.records[idx]
                                .space
                                .as_ref()
                                .ok_or(Errno::Invalid)?
                                .as_space();
                            let mut new_raw = [0u8; 32];
                            crate::mm::user_access::copy_from_user(&space, args[1], &mut new_raw)
                                .map_err(|_| Errno::Fault)?;
                            let int_sec =
                                i64::from_ne_bytes(new_raw[0..8].try_into().unwrap_or([0; 8]));
                            let int_usec =
                                i64::from_ne_bytes(new_raw[8..16].try_into().unwrap_or([0; 8]));
                            let val_sec =
                                i64::from_ne_bytes(new_raw[16..24].try_into().unwrap_or([0; 8]));
                            let val_usec =
                                i64::from_ne_bytes(new_raw[24..32].try_into().unwrap_or([0; 8]));
                            if int_sec < 0
                                || val_sec < 0
                                || !(0..1_000_000).contains(&int_usec)
                                || !(0..1_000_000).contains(&val_usec)
                            {
                                return Err(Errno::Invalid);
                            }
                            let now = crate::time::monotonic();
                            if args[2] != 0 {
                                let old_raw = encode_itimer_slot(&reg.records[idx], which, now);
                                crate::mm::user_access::copy_to_user(&space, args[2], &old_raw)
                                    .map_err(|_| Errno::Fault)?;
                            }
                            drop(space);
                            let val =
                                core::time::Duration::new(val_sec as u64, (val_usec as u32) * 1000);
                            let interval =
                                core::time::Duration::new(int_sec as u64, (int_usec as u32) * 1000);
                            match which {
                                0 => {
                                    reg.records[idx].itimer_real = if val.is_zero() {
                                        None
                                    } else {
                                        Some((now.saturating_add(val), interval))
                                    };
                                }
                                1 => {
                                    reg.records[idx].itimer_virtual = if val.is_zero() {
                                        None
                                    } else {
                                        Some((
                                            val.as_nanos().min(u64::MAX as u128) as u64,
                                            interval.as_nanos().min(u64::MAX as u128) as u64,
                                        ))
                                    };
                                }
                                _ => {
                                    reg.records[idx].itimer_prof = if val.is_zero() {
                                        None
                                    } else {
                                        Some((
                                            val.as_nanos().min(u64::MAX as u128) as u64,
                                            interval.as_nanos().min(u64::MAX as u128) as u64,
                                        ))
                                    };
                                }
                            }
                            super::recompute_next_itimer(&reg);
                            Ok(0)
                        })();
                        res
                    }
                }
            };
            if res.is_ok() {
                sched::refresh_timer_deadline();
            }
            res
        }
        sysnr::PPOLL => {
            enum PollStep {
                Done(Result<usize, Errno>),
                Wait(WaitReason),
            }
            let step = {
                let mut locked = REGISTRY.lock();
                let reg = &mut *locked;
                let res: Result<PollStep, Errno> = (|| {
                    let index = reg.group_index(parent).ok_or(Errno::NoProcess)?;
                    let space = reg.records[index]
                        .space
                        .as_ref()
                        .ok_or(Errno::Invalid)?
                        .as_space();
                    if args[3] != 0 && sigsuspend_saved.is_none() {
                        if args[4] != SIGSETSIZE {
                            return Err(Errno::Invalid);
                        }
                        let mut raw_mask = [0u8; SIGSETSIZE];
                        user_access::copy_from_user(&space, args[3], &mut raw_mask)
                            .map_err(|_| Errno::Fault)?;
                        let mut new_mask = SignalSet::from_ne_bytes(raw_mask);
                        new_mask.del(SIGKILL);
                        new_mask.del(SIGSTOP);
                        if let Some(thread) = reg.threads.iter_mut().find(|t| t.tid == parent) {
                            *sigsuspend_saved = Some(thread.signal.blocked());
                            thread.signal.setmask(new_mask);
                        }
                    }
                    if args[2] != 0 && sleep_deadline.is_none() {
                        let mut ts = [0; 16];
                        crate::mm::user_access::copy_from_user(&space, args[2], &mut ts)
                            .map_err(|_| Errno::Fault)?;
                        let mut bytes = [0; 8];
                        bytes.copy_from_slice(&ts[..8]);
                        let sec = i64::from_ne_bytes(bytes);
                        bytes.copy_from_slice(&ts[8..]);
                        let ns = i64::from_ne_bytes(bytes);
                        if sec < 0 || !(0..1_000_000_000).contains(&ns) {
                            return Err(Errno::Invalid);
                        }
                        *sleep_deadline = Some(
                            crate::time::monotonic()
                                .checked_add(core::time::Duration::new(sec as u64, ns as u32))
                                .ok_or(Errno::Invalid)?,
                        );
                    }
                    let rec = &reg.records[index];
                    let pending_signals =
                        rec.signal.pending() | reg.thread(parent).map_or(0, |t| t.signal.pending());
                    let (ready, tfd_dl, watch) = crate::fs::context::poll(
                        rec.fs.as_ref().ok_or(Errno::Invalid)?,
                        &space,
                        args[0],
                        args[1],
                        pending_signals,
                    )?;
                    if ready > 0 {
                        return Ok(PollStep::Done(Ok(ready)));
                    }
                    match *sleep_deadline {
                        Some(d) if crate::time::monotonic() >= d => Ok(PollStep::Done(Ok(0))),
                        dl => {
                            let wake_at = match (dl, tfd_dl) {
                                (Some(a), Some(b)) => Some(a.min(b)),
                                (a, b) => a.or(b),
                            };
                            Ok(PollStep::Wait(WaitReason::Poll {
                                watch,
                                deadline: wake_at,
                            }))
                        }
                    }
                })();
                match res {
                    Ok(PollStep::Wait(reason)) => PollStep::Wait(reason),
                    other => {
                        if let Some(saved) = sigsuspend_saved.take() {
                            if let Some(thread) = reg.threads.iter_mut().find(|t| t.tid == parent) {
                                thread.signal.setmask(saved);
                            }
                        }
                        PollStep::Done(match other {
                            Ok(PollStep::Done(r)) => r,
                            Err(e) => Err(e),
                            Ok(PollStep::Wait(_)) => unreachable!(),
                        })
                    }
                }
            };
            match step {
                PollStep::Wait(reason) => return ProcessResult::Wait(reason),
                PollStep::Done(res) => {
                    *sleep_deadline = None;
                    res
                }
            }
        }
        sysnr::IO_GETEVENTS | sysnr::IO_PGETEVENTS => {
            enum AioStep {
                Done(Result<usize, Errno>),
                Wait(WaitReason),
            }
            let step = {
                let mut locked = REGISTRY.lock();
                let reg = &mut *locked;
                let res: Result<AioStep, Errno> = (|| {
                    let ctx_id = args[0] as u64;
                    let min_nr = args[1] as isize;
                    let max_nr = args[2] as isize;
                    let events_ptr = args[3];
                    let timeout_ptr = args[4];
                    if min_nr < 0 || max_nr < 0 || min_nr > max_nr {
                        return Err(Errno::Invalid);
                    }
                    let min_nr = min_nr as usize;
                    let max_nr = max_nr as usize;
                    if max_nr > 0 {
                        let byte_len = max_nr.checked_mul(32).ok_or(Errno::Invalid)?;
                        user_access::check_user_range(events_ptr, byte_len)
                            .map_err(|_| Errno::Fault)?;
                    }

                    let index = reg.group_index(parent).ok_or(Errno::NoProcess)?;
                    let space = reg.records[index]
                        .space
                        .as_ref()
                        .ok_or(Errno::Invalid)?
                        .as_space();

                    if !reg.records[index]
                        .fs
                        .as_ref()
                        .ok_or(Errno::Invalid)?
                        .aio()
                        .contains(ctx_id)
                    {
                        return Err(Errno::Invalid);
                    }

                    if nr == sysnr::IO_PGETEVENTS && args[5] != 0 && sigsuspend_saved.is_none() {
                        let mut usig = [0u8; 16];
                        user_access::copy_from_user(&space, args[5], &mut usig)
                            .map_err(|_| Errno::Fault)?;
                        let sigmask_ptr =
                            usize::from_ne_bytes(usig[0..8].try_into().unwrap_or([0; 8]));
                        let sigsetsize =
                            usize::from_ne_bytes(usig[8..16].try_into().unwrap_or([0; 8]));
                        if sigmask_ptr != 0 {
                            if sigsetsize != SIGSETSIZE {
                                return Err(Errno::Invalid);
                            }
                            let mut raw_mask = [0u8; SIGSETSIZE];
                            user_access::copy_from_user(&space, sigmask_ptr, &mut raw_mask)
                                .map_err(|_| Errno::Fault)?;
                            let mut new_mask = SignalSet::from_ne_bytes(raw_mask);
                            new_mask.del(SIGKILL);
                            new_mask.del(SIGSTOP);
                            if let Some(thread) = reg.threads.iter_mut().find(|t| t.tid == parent) {
                                *sigsuspend_saved = Some(thread.signal.blocked());
                                thread.signal.setmask(new_mask);
                            }
                        }
                    }

                    if timeout_ptr != 0 && sleep_deadline.is_none() {
                        let mut ts = [0u8; 16];
                        user_access::copy_from_user(&space, timeout_ptr, &mut ts)
                            .map_err(|_| Errno::Fault)?;
                        let sec = i64::from_ne_bytes(ts[0..8].try_into().unwrap_or([0; 8]));
                        let nsec = i64::from_ne_bytes(ts[8..16].try_into().unwrap_or([0; 8]));
                        if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
                            return Err(Errno::Invalid);
                        }
                        *sleep_deadline = Some(
                            crate::time::monotonic()
                                .checked_add(core::time::Duration::new(sec as u64, nsec as u32))
                                .ok_or(Errno::Invalid)?,
                        );
                    }

                    drop(space);
                    let rec = &mut reg.records[index];
                    let space = rec.space.as_ref().ok_or(Errno::Invalid)?.as_space();
                    let fs = rec.fs.as_mut().ok_or(Errno::Invalid)?;
                    let avail = fs.aio().available_events(ctx_id)?;
                    let expired = sleep_deadline.is_some_and(|d| crate::time::monotonic() >= d);
                    if avail >= min_nr || expired {
                        let got = fs
                            .aio_mut()
                            .pop_events_to_user(&space, ctx_id, max_nr, events_ptr)?;
                        return Ok(AioStep::Done(Ok(got)));
                    }
                    Ok(AioStep::Wait(WaitReason::Poll {
                        watch: super::PollWatch::wildcard(),
                        deadline: *sleep_deadline,
                    }))
                })();
                match res {
                    Ok(AioStep::Wait(reason)) => AioStep::Wait(reason),
                    Ok(AioStep::Done(r)) => AioStep::Done(r),
                    Err(e) => AioStep::Done(Err(e)),
                }
            };
            match step {
                AioStep::Wait(reason) => return ProcessResult::Wait(reason),
                AioStep::Done(r) => {
                    *sleep_deadline = None;
                    *wait_uncompleted = false;
                    r
                }
            }
        }
        sysnr::EPOLL_PWAIT | sysnr::EPOLL_PWAIT2 => {
            enum EpollStep {
                Done(Result<usize, Errno>),
                Wait(WaitReason),
            }
            let step = {
                let mut locked = REGISTRY.lock();
                let reg = &mut *locked;
                let res: Result<EpollStep, Errno> = (|| {
                    let epfd = args[0] as u32 as i32;
                    let events_ptr = args[1];
                    let maxevents = args[2] as u32 as i32;
                    if maxevents <= 0 || maxevents > 4096 {
                        return Err(Errno::Invalid);
                    }
                    if epfd < 0 {
                        return Err(Errno::BadF);
                    }
                    let maxevents = maxevents as usize;
                    user_access::check_user_range(events_ptr, maxevents * 16)
                        .map_err(|_| Errno::Fault)?;

                    let index = reg.group_index(parent).ok_or(Errno::NoProcess)?;
                    let space = reg.records[index]
                        .space
                        .as_ref()
                        .ok_or(Errno::Invalid)?
                        .as_space();

                    // 安装临时信号屏蔽字（首次进入时生效，返回时恢复；被信号打断由检查点带入 uc_sigmask）。
                    let sigmask_ptr = args[4];
                    let sigsetsize = args[5];
                    if sigmask_ptr != 0 && sigsuspend_saved.is_none() {
                        if sigsetsize != SIGSETSIZE {
                            return Err(Errno::Invalid);
                        }
                        let mut raw_mask = [0u8; SIGSETSIZE];
                        user_access::copy_from_user(&space, sigmask_ptr, &mut raw_mask)
                            .map_err(|_| Errno::Fault)?;
                        let mut new_mask = SignalSet::from_ne_bytes(raw_mask);
                        new_mask.del(SIGKILL);
                        new_mask.del(SIGSTOP);
                        if let Some(thread) = reg.threads.iter_mut().find(|t| t.tid == parent) {
                            *sigsuspend_saved = Some(thread.signal.blocked());
                            thread.signal.setmask(new_mask);
                        }
                    }

                    // 首次进入解析超时并固定为绝对单调截止时刻。
                    if sleep_deadline.is_none() {
                        if nr == sysnr::EPOLL_PWAIT {
                            let timeout_ms = args[3] as u32 as i32;
                            if timeout_ms >= 0 {
                                *sleep_deadline = Some(
                                    crate::time::monotonic()
                                        .checked_add(core::time::Duration::from_millis(
                                            timeout_ms as u64,
                                        ))
                                        .ok_or(Errno::Invalid)?,
                                );
                            }
                        } else if args[3] != 0 {
                            let mut ts = [0u8; 16];
                            user_access::copy_from_user(&space, args[3], &mut ts)
                                .map_err(|_| Errno::Fault)?;
                            let sec = i64::from_ne_bytes(ts[0..8].try_into().unwrap_or([0; 8]));
                            let nsec = i64::from_ne_bytes(ts[8..16].try_into().unwrap_or([0; 8]));
                            if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
                                return Err(Errno::Invalid);
                            }
                            *sleep_deadline = Some(
                                crate::time::monotonic()
                                    .checked_add(core::time::Duration::new(sec as u64, nsec as u32))
                                    .ok_or(Errno::Invalid)?,
                            );
                        }
                    }

                    let rec = &reg.records[index];
                    let pending_signals =
                        rec.signal.pending() | reg.thread(parent).map_or(0, |t| t.signal.pending());
                    let fs = rec.fs.as_ref().ok_or(Errno::Invalid)?;
                    let (encoded, ready, tfd_dl, watch) =
                        fs.epoll_collect(epfd as usize, maxevents, pending_signals)?;
                    if ready > 0 {
                        user_access::copy_to_user(&space, events_ptr, &encoded)
                            .map_err(|_| Errno::Fault)?;
                        return Ok(EpollStep::Done(Ok(ready)));
                    }
                    match *sleep_deadline {
                        Some(d) if crate::time::monotonic() >= d => Ok(EpollStep::Done(Ok(0))),
                        dl => {
                            let wake_at = match (dl, tfd_dl) {
                                (Some(a), Some(b)) => Some(a.min(b)),
                                (a, b) => a.or(b),
                            };
                            Ok(EpollStep::Wait(WaitReason::Poll {
                                watch,
                                deadline: wake_at,
                            }))
                        }
                    }
                })();
                match res {
                    Ok(EpollStep::Wait(reason)) => EpollStep::Wait(reason),
                    other => {
                        if let Some(saved) = sigsuspend_saved.take() {
                            if let Some(thread) = reg.threads.iter_mut().find(|t| t.tid == parent) {
                                thread.signal.setmask(saved);
                            }
                        }
                        EpollStep::Done(match other {
                            Ok(EpollStep::Done(r)) => r,
                            Err(e) => Err(e),
                            Ok(EpollStep::Wait(_)) => unreachable!(),
                        })
                    }
                }
            };
            match step {
                EpollStep::Wait(reason) => return ProcessResult::Wait(reason),
                EpollStep::Done(res) => {
                    *sleep_deadline = None;
                    res
                }
            }
        }
        sysnr::NANOSLEEP => {
            // nanosleep(2)：到期返回 0；被打断时回写剩余时间并返回 -EINTR。
            if let Some(until) = *sleep_deadline {
                if crate::time::monotonic() < until {
                    return ProcessResult::Wait(WaitReason::Deadline(until));
                }
                *sleep_deadline = None;
                Ok(0)
            } else {
                let reg = REGISTRY.lock();
                let mut request = [0u8; 16];
                let valid = reg
                    .group(parent)
                    .and_then(|r| r.space.as_ref())
                    .is_some_and(|s| {
                        crate::mm::user_access::copy_from_user(&s.as_space(), args[0], &mut request)
                            .is_ok()
                    });
                if !valid {
                    Err(Errno::Fault)
                } else {
                    let sec = i64::from_ne_bytes(request[..8].try_into().unwrap_or([0; 8]));
                    let ns = i64::from_ne_bytes(request[8..].try_into().unwrap_or([0; 8]));
                    if sec < 0 || !(0..1_000_000_000).contains(&ns) {
                        Err(Errno::Invalid)
                    } else {
                        let until = crate::time::monotonic()
                            .checked_add(core::time::Duration::new(sec as u64, ns as u32));
                        if let Some(until) = until {
                            *sleep_deadline = Some(until);
                            return ProcessResult::Wait(WaitReason::Deadline(until));
                        } else {
                            Err(Errno::Invalid)
                        }
                    }
                }
            }
        }
        sysnr::TIMER_CREATE => super::posix_timer::sys_timer_create(parent, args),
        sysnr::TIMER_GETTIME => super::posix_timer::sys_timer_gettime(parent, args),
        sysnr::TIMER_GETOVERRUN => super::posix_timer::sys_timer_getoverrun(parent, args),
        sysnr::TIMER_SETTIME => super::posix_timer::sys_timer_settime(parent, args),
        sysnr::TIMER_DELETE => super::posix_timer::sys_timer_delete(parent, args),
        sysnr::CLOCK_SETTIME => clock_settime(parent, args),
        sysnr::CLOCK_GETTIME => clock_gettime(parent, args),
        sysnr::CLOCK_GETRES => clock_getres(parent, args),
        sysnr::CLOCK_NANOSLEEP => match clock_nanosleep(parent, sleep_deadline, args) {
            SleepStep::Done(result) => result,
            SleepStep::Wait(until) => return ProcessResult::Wait(WaitReason::Deadline(until)),
            SleepStep::WaitRealtime(until) => {
                return ProcessResult::Wait(WaitReason::RealtimeDeadline(until))
            }
        },
        sysnr::SETTIMEOFDAY => set_time_of_day(parent, args),
        sysnr::GETRLIMIT | sysnr::SETRLIMIT | sysnr::PRLIMIT64 => prlimit_call(parent, nr, args),
        sysnr::PRCTL => prctl_call(parent, args),
        sysnr::TIMES => {
            let reg = REGISTRY.lock();
            if let Some(rec) = reg.group(parent) {
                let mut data = [0; 32];
                for (i, ns) in [
                    rec.user_ns,
                    rec.system_ns,
                    rec.child_user_ns,
                    rec.child_system_ns,
                ]
                .iter()
                .enumerate()
                {
                    data[i * 8..i * 8 + 8].copy_from_slice(&(ns / 10_000_000).to_ne_bytes());
                }
                if args[0] != 0
                    && !rec.space.as_ref().is_some_and(|s| {
                        crate::mm::user_access::copy_to_user(&s.as_space(), args[0], &data).is_ok()
                    })
                {
                    Err(Errno::Fault)
                } else {
                    Ok((crate::time::monotonic().as_millis() / 10) as usize)
                }
            } else {
                Err(Errno::NoProcess)
            }
        }
        sysnr::GETPPID => Ok(REGISTRY.lock().group(parent).map_or(0, |r| r.parent)),
        sysnr::GETUID => credential(parent, |c| c.ruid),
        sysnr::GETEUID => credential(parent, |c| c.euid),
        sysnr::GETGID => credential(parent, |c| c.rgid),
        sysnr::GETEGID => credential(parent, |c| c.egid),
        // gettid(2)：单线程下线程号就是进程号。
        sysnr::GETTID => Ok(parent),
        sysnr::GETRESUID => get_res_id(parent, args, false),
        sysnr::GETRESGID => get_res_id(parent, args, true),
        sysnr::GETGROUPS => get_groups(parent, args),
        sysnr::SETREGID => set_re_id(parent, args, true),
        sysnr::SETGID => set_id(parent, args, true),
        sysnr::SETREUID => set_re_id(parent, args, false),
        sysnr::SETUID => set_id(parent, args, false),
        sysnr::SETRESUID => set_res_id(parent, args, false),
        sysnr::SETRESGID => set_res_id(parent, args, true),
        sysnr::SETFSUID => set_fs_id(parent, args, false),
        sysnr::SETFSGID => set_fs_id(parent, args, true),
        sysnr::SETGROUPS => set_groups(parent, args),
        sysnr::EXECVE => match super::exec::exec(parent, [args[0], args[1], args[2]], frame) {
            Ok(()) => {
                sched::refresh_slice_after_exec();
                return ProcessResult::Replaced;
            }
            Err(e) => Err(e),
        },
        sysnr::EXECVEAT => {
            let dirfd = args[0] as u32 as i32 as isize as usize;
            match super::exec::exec_at(
                parent,
                dirfd,
                args[1],
                args[2],
                args[3],
                args[4] as u32,
                frame,
            ) {
                Ok(()) => {
                    sched::refresh_slice_after_exec();
                    return ProcessResult::Replaced;
                }
                Err(e) => Err(e),
            }
        }
        sysnr::MEMBARRIER => membarrier_call(parent, args[0] as u32 as i32, args[1] as u32),
        sysnr::CLONE3 => {
            if let Some(done) = vfork_child.take() {
                Ok(done)
            } else {
                match clone3_call(parent, frame, args[0], args[1]) {
                    Ok((pid, true)) => {
                        *vfork_child = Some(pid);
                        return ProcessResult::Wait(WaitReason::Vfork(pid));
                    }
                    Ok((pid, false)) => {
                        sched::yield_if_timesliced();
                        Ok(pid)
                    }
                    Err(e) => Err(e),
                }
            }
        }
        // clone(2) 的 child_tid 参数序是架构 ABI 的一部分：RV64 为
        // (flags, stack, ptid, tls, ctid)，LA64 为 (flags, stack, ptid,
        // ctid, tls)（对照两架构 clone.s 与 Linux fork.c 的拷贝语义）。
        // 归一化为具名参数后再按 CLONE_THREAD 分流。
        sysnr::CLONE => {
            #[cfg(target_arch = "riscv64")]
            let (tls, child_tid) = (args[3], args[4]);
            #[cfg(target_arch = "loongarch64")]
            let (child_tid, tls) = (args[3], args[4]);
            if let Some(done) = vfork_child.take() {
                Ok(done)
            } else if args[0] & CLONE_THREAD != 0 {
                fork_thread(parent, frame, args[0], args[1], args[2], tls, child_tid)
            } else {
                match fork_clone(
                    parent, frame, args[0], args[1], args[2], tls, child_tid, None,
                ) {
                    Ok((pid, true)) => {
                        *vfork_child = Some(pid);
                        return ProcessResult::Wait(WaitReason::Vfork(pid));
                    }
                    Ok((pid, false)) => {
                        sched::yield_if_timesliced();
                        Ok(pid)
                    }
                    Err(e) => Err(e),
                }
            }
        }
        sysnr::FUTEX => {
            let step = {
                let reg = REGISTRY.lock();
                match reg
                    .group(parent)
                    .and_then(|r| Some((r.pid, r.space.as_ref()?)))
                {
                    Some((tgid, space)) => futex_call(&space.as_space(), tgid, args),
                    None => Err(Errno::NoProcess),
                }
            };
            match step {
                Err(error) => Err(error),
                Ok(FutexStep::Wait(reason)) => return ProcessResult::Wait(reason),
                Ok(FutexStep::Wake { key, n, bitset }) => {
                    Ok(sched::wake_futex(key, n, bitset, None))
                }
                Ok(FutexStep::Requeue {
                    from,
                    to,
                    nr_wake,
                    nr_requeue,
                }) => Ok(sched::wake_futex(
                    from,
                    nr_wake,
                    u32::MAX,
                    Some((to, nr_requeue)),
                )),
            }
        }
        sysnr::GET_ROBUST_LIST => {
            let raw_pid = args[0] as u32 as i32;
            if raw_pid < 0 {
                Err(Errno::Invalid)
            } else {
                let target = if raw_pid == 0 {
                    parent
                } else {
                    raw_pid as usize
                };
                let reg = REGISTRY.lock();
                match (reg.group(parent), reg.thread(target)) {
                    (Some(caller_group), Some(target_thread)) => {
                        if target_thread.tgid != caller_group.pid && caller_group.creds.euid != 0 {
                            Err(Errno::Perm)
                        } else if let Some(space) = caller_group.space.as_ref() {
                            let space = space.as_space();
                            user_access::copy_to_user(
                                &space,
                                args[1],
                                &target_thread.robust_list.to_ne_bytes(),
                            )
                            .and_then(|()| {
                                user_access::copy_to_user(
                                    &space,
                                    args[2],
                                    &super::futex::ROBUST_LIST_HEAD_SIZE.to_ne_bytes(),
                                )
                            })
                            .map(|()| 0)
                            .map_err(|_| Errno::Fault)
                        } else {
                            Err(Errno::NoProcess)
                        }
                    }
                    _ => Err(Errno::NoProcess),
                }
            }
        }
        sysnr::WAIT4 => {
            // wait4(2)：pid > 0 指定孩子，-1 等任意孩子，0 等本进程组，
            // 其余负值等进程组 -pid 的孩子；支持 __WCLONE/__WALL/__WNOTHREAD。
            const W_ALLOWED: usize = 1 | 2 | 8 | 0x2000_0000 | 0x4000_0000 | 0x8000_0000;
            const W_UNTRACED: usize = 2;
            const W_CONTINUED: usize = 8;
            const W_ALL: usize = 0x4000_0000;
            const W_CLONE: usize = 0x8000_0000;
            enum Wait4Event {
                Exited { pid: Pid, status: u32 },
                Stopped { pid: Pid, status: u32 },
                Continued { pid: Pid },
            }
            let opts = args[2] as u32 as usize;
            if opts & !W_ALLOWED != 0 {
                Err(Errno::Invalid)
            } else {
                let wanted = args[0] as i32;
                if wanted == i32::MIN {
                    Err(Errno::NoProcess)
                } else {
                    let caller_pgid = REGISTRY.lock().group(parent).map_or(0, |r| r.pgid);
                    let wanted_pgid = (-(wanted as i64)) as usize;
                    let matches = |r: &super::ProcessRecord| {
                        let sig_ok = if opts & W_ALL != 0 {
                            true
                        } else if opts & W_CLONE != 0 {
                            r.exit_signal != super::signal::SIGCHLD
                        } else {
                            r.exit_signal == super::signal::SIGCHLD
                        };
                        sig_ok
                            && r.parent == parent
                            && if wanted == -1 {
                                true
                            } else if wanted == 0 {
                                r.pgid == caller_pgid
                            } else if wanted < -1 {
                                r.pgid == wanted_pgid
                            } else {
                                r.pid == wanted as usize
                            }
                    };
                    let (event, has_children) = {
                        let reg = REGISTRY.lock();
                        let has_children = reg.records.iter().any(matches);
                        let event = if let Some(r) =
                            reg.records.iter().find(|r| matches(r) && r.exit.is_some())
                        {
                            let status = r.exit.map_or(0, |e| match e {
                                // WEXITSTATUS：exit 码占高 8 位
                                ExitInfo::Exited(n) => (n as u32 & 255) << 8,
                                // WTERMSIG / WCOREDUMP：死于信号时低 7 位为信号号，bit 7 表示核心转储
                                ExitInfo::Signaled { sig, dumped, .. } => {
                                    (sig as u32) | if dumped { 0x80 } else { 0 }
                                }
                            });
                            Some((Wait4Event::Exited { pid: r.pid, status }, r.total_rusage()))
                        } else if opts & W_UNTRACED != 0 {
                            reg.records
                                .iter()
                                .find(|r| matches(r) && r.exit.is_none() && r.jobctl.stop_pending)
                                .map(|r| {
                                    (
                                        Wait4Event::Stopped {
                                            pid: r.pid,
                                            status: ((r.jobctl.stop_sig as u32) << 8) | 0x7f,
                                        },
                                        r.total_rusage(),
                                    )
                                })
                                .or_else(|| {
                                    if opts & W_CONTINUED != 0 {
                                        reg.records
                                            .iter()
                                            .find(|r| {
                                                matches(r)
                                                    && r.exit.is_none()
                                                    && r.jobctl.cont_pending
                                            })
                                            .map(|r| {
                                                (
                                                    Wait4Event::Continued { pid: r.pid },
                                                    r.total_rusage(),
                                                )
                                            })
                                    } else {
                                        None
                                    }
                                })
                        } else if opts & W_CONTINUED != 0 {
                            reg.records
                                .iter()
                                .find(|r| matches(r) && r.exit.is_none() && r.jobctl.cont_pending)
                                .map(|r| (Wait4Event::Continued { pid: r.pid }, r.total_rusage()))
                        } else {
                            None
                        };
                        (event, has_children)
                    };
                    if let Some((ev, child_rusage)) = event {
                        let (child_pid, status, kind) = match ev {
                            Wait4Event::Exited { pid, status } => (pid, status, 0u8),
                            Wait4Event::Stopped { pid, status } => (pid, status, 1u8),
                            Wait4Event::Continued { pid } => (pid, 0xffffu32, 2u8),
                        };
                        let ru_bytes = encode_rusage(child_rusage);
                        let copied = (args[1] == 0 && args[3] == 0) || {
                            let reg = REGISTRY.lock();
                            reg.group(parent)
                                .and_then(|r| r.space.as_ref())
                                .is_some_and(|s| {
                                    let sp = s.as_space();
                                    let status_ok = args[1] == 0
                                        || crate::mm::user_access::copy_to_user(
                                            &sp,
                                            args[1],
                                            &status.to_ne_bytes(),
                                        )
                                        .is_ok();
                                    let rusage_ok = args[3] == 0
                                        || crate::mm::user_access::copy_to_user(
                                            &sp, args[3], &ru_bytes,
                                        )
                                        .is_ok();
                                    status_ok && rusage_ok
                                })
                        };
                        if !copied {
                            Err(Errno::Fault)
                        } else if kind == 0 {
                            // 收割即删，子进程资源统计累计归父进程（时间与缺页求和，ru_maxrss 取最大）
                            let stats = super::registry::reap_child(parent, child_pid)
                                .expect("child exists");
                            let mut reg = REGISTRY.lock();
                            if let Some(rec) = reg.group_mut(parent) {
                                rec.absorb_child(stats);
                            }
                            super::proc_sync_stats_holding(&reg, parent);
                            Ok(child_pid)
                        } else {
                            // 停止/继续事件不收割子进程，仅清除已消费标志。
                            let mut reg = REGISTRY.lock();
                            if let Some(child) = reg
                                .records
                                .iter_mut()
                                .find(|r| r.pid == child_pid && r.parent == parent)
                            {
                                if kind == 1 {
                                    child.jobctl.stop_pending = false;
                                } else {
                                    child.jobctl.cont_pending = false;
                                }
                            }
                            Ok(child_pid)
                        }
                    } else if has_children {
                        if args[2] & 1 != 0 {
                            Ok(0)
                        } else {
                            return ProcessResult::Wait(WaitReason::Children);
                        }
                    } else {
                        Err(Errno::NoChild)
                    }
                }
            }
        }
        sysnr::WAITID => return waitid(parent, frame, args),
        sysnr::KCMP => kcmp_call(parent, args),
        sysnr::PIDFD_OPEN => pidfd_open(parent, args),
        sysnr::PIDFD_SEND_SIGNAL => pidfd_send_signal(parent, args),
        sysnr::PIDFD_GETFD => pidfd_getfd(parent, args),
        sysnr::ADD_KEY => super::keyring::sys_add_key(parent, args),
        sysnr::REQUEST_KEY => super::keyring::sys_request_key(parent, args),
        sysnr::KEYCTL => super::keyring::sys_keyctl(parent, args),
        sysnr::GETRUSAGE => get_rusage(parent, args),
        sysnr::SCHED_SETSCHEDULER => sched_setscheduler(parent, args),
        sysnr::SCHED_SETPARAM => sched_setparam(parent, args),
        sysnr::SCHED_GETSCHEDULER => sched_getscheduler(parent, args[0]),
        sysnr::SCHED_GETPARAM => sched_getparam(parent, args[0], args[1]),
        sysnr::SCHED_SETATTR => sched_setattr(parent, args),
        sysnr::SCHED_GETATTR => sched_getattr(parent, args),
        sysnr::SETPRIORITY => setpriority(parent, args),
        sysnr::GETPRIORITY => getpriority(parent, args),
        sysnr::IOPRIO_SET => ioprio_set(parent, args),
        sysnr::IOPRIO_GET => ioprio_get(parent, args),
        sysnr::PERSONALITY => personality_call(parent, args),
        sysnr::RT_TGSIGQUEUEINFO => tgsigqueueinfo(parent, args),
        sysnr::PROCESS_VM_READV => process_vm_rw(parent, args, false),
        sysnr::PROCESS_VM_WRITEV => process_vm_rw(parent, args, true),
        sysnr::SCHED_GET_PRIORITY_MAX => sched_priority_limit(args[0], true),
        sysnr::SCHED_GET_PRIORITY_MIN => sched_priority_limit(args[0], false),
        sysnr::SCHED_RR_GET_INTERVAL => sched_rr_get_interval(parent, args[0], args[1]),
        sysnr::SCHED_GETAFFINITY => sched_getaffinity(parent, args[0], args[1], args[2]),
        sysnr::SCHED_SETAFFINITY => sched_setaffinity(parent, args[0], args[1], args[2]),
        sysnr::SETPGID => set_pg_id(parent, args),
        sysnr::GETPGID => get_pg_or_sid(parent, args[0], false),
        sysnr::CAPGET => capget(parent, args),
        sysnr::CAPSET => capset(parent, args),
        sysnr::GETSID => get_pg_or_sid(parent, args[0], true),
        sysnr::SETSID => set_sid(parent),
        sysnr::KILL | sysnr::TKILL | sysnr::TGKILL => kill_or_tgkill(parent, nr, args),
        sysnr::ACCEPT
        | sysnr::ACCEPT4
        | sysnr::CONNECT
        | sysnr::SENDTO
        | sysnr::RECVFROM
        | sysnr::SENDMSG
        | sysnr::RECVMSG
        | sysnr::SENDMMSG
        | sysnr::RECVMMSG => {
            let flow = {
                let mut locked = REGISTRY.lock();
                let reg = &mut *locked;
                match (
                    reg.group_index(parent),
                    reg.threads.iter().find(|t| t.tid == parent),
                ) {
                    (Some(index), Some(thread)) => {
                        let blocked = thread.signal.blocked();
                        let tgid = thread.tgid;
                        let rec = &mut reg.records[index];
                        match (rec.space.as_ref(), rec.fs.as_mut()) {
                            (Some(space), Some(fs)) => crate::syscall::net::dispatch_blocking(
                                nr,
                                args,
                                &space.as_space(),
                                fs,
                                &mut rec.signal,
                                blocked,
                                tgid,
                                sleep_deadline,
                            ),
                            _ => crate::syscall::net::NetFlow::Done(Err(Errno::Invalid)),
                        }
                    }
                    _ => crate::syscall::net::NetFlow::Done(Err(Errno::NoProcess)),
                }
            };
            crate::fs::fasync::drain_pending();
            match flow {
                crate::syscall::net::NetFlow::Done(res) => res,
                crate::syscall::net::NetFlow::Wait(reason) => return ProcessResult::Wait(reason),
            }
        }
        sysnr::MSGGET | sysnr::SEMGET => {
            let reg = REGISTRY.lock();
            match reg.group(parent) {
                Some(rec) => {
                    let key = args[0] as u32 as i32;
                    if nr == sysnr::MSGGET {
                        crate::ipc::msg::get(key, args[1] as u32 as i32, &rec.creds)
                    } else {
                        crate::ipc::sem::get(
                            key,
                            args[1] as u32 as i32,
                            args[2] as u32 as i32,
                            &rec.creds,
                        )
                    }
                }
                None => Err(Errno::NoProcess),
            }
        }
        sysnr::MSGCTL | sysnr::SEMCTL => {
            let reg = REGISTRY.lock();
            let res = match reg
                .group(parent)
                .and_then(|r| Some((r.pid, &r.creds, r.space.as_ref()?.as_space())))
            {
                Some((tgid, creds, space)) => {
                    if nr == sysnr::MSGCTL {
                        crate::ipc::msg::ctl(
                            &space,
                            args[0] as u32 as i32,
                            args[1] as u32 as i32,
                            args[2],
                            creds,
                        )
                    } else {
                        crate::ipc::sem::ctl(
                            &space,
                            args[0] as u32 as i32,
                            args[1] as u32 as i32,
                            args[2] as u32 as i32,
                            args[3],
                            tgid,
                            creds,
                        )
                    }
                }
                None => Err(Errno::NoProcess),
            };
            res
        }
        sysnr::MSGSND | sysnr::MSGRCV | sysnr::SEMOP | sysnr::SEMTIMEDOP => {
            let cur_wait = *ipc_wait;
            let flow = {
                let reg = REGISTRY.lock();
                let f = match reg
                    .group(parent)
                    .and_then(|r| Some((r.pid, &r.creds, r.space.as_ref()?.as_space())))
                {
                    Some((tgid, creds, space)) => match nr {
                        sysnr::MSGSND => crate::ipc::msg::snd(
                            &space,
                            args[0] as u32 as i32,
                            args[1],
                            args[2],
                            args[3] as u32 as i32,
                            tgid,
                            creds,
                            cur_wait,
                        ),
                        sysnr::MSGRCV => crate::ipc::msg::rcv(
                            &space,
                            args[0] as u32 as i32,
                            args[1],
                            args[2],
                            args[3] as i64,
                            args[4] as u32 as i32,
                            tgid,
                            creds,
                            cur_wait,
                        ),
                        sysnr::SEMOP => crate::ipc::sem::timedop(
                            &space,
                            args[0] as u32 as i32,
                            args[1],
                            args[2],
                            0,
                            parent,
                            tgid,
                            creds,
                            cur_wait,
                        ),
                        _ => crate::ipc::sem::timedop(
                            &space,
                            args[0] as u32 as i32,
                            args[1],
                            args[2],
                            args[3],
                            parent,
                            tgid,
                            creds,
                            cur_wait,
                        ),
                    },
                    None => crate::ipc::IpcFlow::Done(Err(Errno::NoProcess)),
                };
                f
            };
            crate::fs::fasync::drain_pending();
            match flow {
                crate::ipc::IpcFlow::Done(res) => {
                    *ipc_wait = None;
                    res
                }
                crate::ipc::IpcFlow::Wait {
                    key,
                    deadline,
                    state,
                } => {
                    *ipc_wait = Some(state);
                    return ProcessResult::Wait(WaitReason::Ipc { key, deadline });
                }
            }
        }
        sysnr::MQ_OPEN => {
            let mut reg = REGISTRY.lock();
            match reg.group_mut(parent) {
                Some(rec) => {
                    let rlim = rec.rlimits[12][0];
                    match (rec.space.as_ref(), rec.fs.as_mut()) {
                        (Some(space), Some(fs)) => crate::ipc::mqueue::open(
                            &space.as_space(),
                            fs,
                            args[0],
                            args[1] as u32 as i32,
                            args[2] as u32,
                            args[3],
                            &rec.creds,
                            rlim,
                        ),
                        _ => Err(Errno::NoProcess),
                    }
                }
                None => Err(Errno::NoProcess),
            }
        }
        sysnr::MQ_UNLINK => {
            let reg = REGISTRY.lock();
            let res = match reg
                .group(parent)
                .and_then(|r| Some((&r.creds, r.space.as_ref()?.as_space())))
            {
                Some((creds, space)) => crate::ipc::mqueue::unlink(&space, args[0], creds),
                None => Err(Errno::NoProcess),
            };
            res
        }
        sysnr::MQ_GETSETATTR => {
            let reg = REGISTRY.lock();
            let res = match reg
                .group(parent)
                .and_then(|r| Some((r.fs.as_ref()?, r.space.as_ref()?.as_space())))
            {
                Some((fs, space)) => crate::ipc::mqueue::getsetattr(
                    &space,
                    fs,
                    args[0] as u32 as i32,
                    args[1],
                    args[2],
                ),
                None => Err(Errno::NoProcess),
            };
            res
        }
        sysnr::MQ_NOTIFY => {
            let reg = REGISTRY.lock();
            let res = match reg
                .group(parent)
                .and_then(|r| Some((r.pid, r.fs.as_ref()?, r.space.as_ref()?.as_space())))
            {
                Some((tgid, fs, space)) => {
                    crate::ipc::mqueue::notify(&space, fs, args[0] as u32 as i32, args[1], tgid)
                }
                None => Err(Errno::NoProcess),
            };
            res
        }
        sysnr::MQ_TIMEDSEND => {
            let cur_wait = *ipc_wait;
            let outcome = {
                let reg = REGISTRY.lock();
                let o = match reg
                    .group(parent)
                    .and_then(|r| Some((r.pid, r.fs.as_ref()?, r.space.as_ref()?.as_space())))
                {
                    Some((tgid, fs, space)) => crate::ipc::mqueue::timedsend(
                        &space,
                        fs,
                        args[0] as u32 as i32,
                        args[1],
                        args[2],
                        args[3] as u32,
                        args[4],
                        tgid,
                        cur_wait,
                    ),
                    None => crate::ipc::mqueue::SendOutcome::Flow(crate::ipc::IpcFlow::Done(Err(
                        Errno::NoProcess,
                    ))),
                };
                o
            };
            match outcome {
                crate::ipc::mqueue::SendOutcome::Sent(pending) => {
                    *ipc_wait = None;
                    if let Some(p) = pending {
                        match p.kind {
                            crate::ipc::mqueue::MqNotifyKind::None => {}
                            crate::ipc::mqueue::MqNotifyKind::Signal { sig, sigval } => {
                                let _ = send_signal(
                                    p.target_tgid,
                                    sig,
                                    crate::ipc::mqueue::make_notify_slot(p.sender_tgid, sigval),
                                );
                            }
                            crate::ipc::mqueue::MqNotifyKind::Thread {
                                sock_id,
                                mut cookie,
                            } => {
                                cookie[31] = crate::ipc::mqueue::NOTIFY_WOKENUP;
                                let _ = crate::net::enqueue_netlink(sock_id, &cookie);
                            }
                        }
                    }
                    Ok(0)
                }
                crate::ipc::mqueue::SendOutcome::Flow(crate::ipc::IpcFlow::Done(res)) => {
                    *ipc_wait = None;
                    res
                }
                crate::ipc::mqueue::SendOutcome::Flow(crate::ipc::IpcFlow::Wait {
                    key,
                    deadline,
                    state,
                }) => {
                    *ipc_wait = Some(state);
                    return ProcessResult::Wait(WaitReason::Ipc { key, deadline });
                }
            }
        }
        sysnr::MQ_TIMEDRECEIVE => {
            let cur_wait = *ipc_wait;
            let flow = {
                let reg = REGISTRY.lock();
                let f = match reg
                    .group(parent)
                    .and_then(|r| Some((r.fs.as_ref()?, r.space.as_ref()?.as_space())))
                {
                    Some((fs, space)) => crate::ipc::mqueue::timedreceive(
                        &space,
                        fs,
                        args[0] as u32 as i32,
                        args[1],
                        args[2],
                        args[3],
                        args[4],
                        parent,
                        cur_wait,
                    ),
                    None => crate::ipc::IpcFlow::Done(Err(Errno::NoProcess)),
                };
                f
            };
            crate::fs::fasync::drain_pending();
            match flow {
                crate::ipc::IpcFlow::Done(res) => {
                    *ipc_wait = None;
                    res
                }
                crate::ipc::IpcFlow::Wait {
                    key,
                    deadline,
                    state,
                } => {
                    *ipc_wait = Some(state);
                    return ProcessResult::Wait(WaitReason::Ipc { key, deadline });
                }
            }
        }
        _ => Err(Errno::NoSys),
    };
    frame[TrapFrameArgs::RET] = crate::syscall::to_abi(result);
    ProcessResult::Done
}

/// 取调用进程凭证中的一个号：getuid(2)、geteuid(2)、getgid(2)、getegid(2) 共用。
fn credential(parent: Pid, pick: impl Fn(&super::Credentials) -> u32) -> Result<usize, Errno> {
    let reg = REGISTRY.lock();
    reg.group(parent)
        .map(|r| pick(&r.creds) as usize)
        .ok_or(Errno::NoProcess)
}

/// 调用方已持 REGISTRY 锁时，把一个进程的身份同步到 procfs 快照。
fn proc_sync_holding(records: &[super::ProcessRecord], pid: Pid) {
    if let Some(r) = records.iter().find(|r| r.pid == pid) {
        let c = &r.creds;
        super::proc_table_sync(
            r.pid,
            r.pgid,
            r.sid,
            [
                c.ruid, c.euid, c.suid, c.fsuid, c.rgid, c.egid, c.sgid, c.fsgid,
            ],
            [c.cap_inheritable, c.cap_permitted, c.cap_effective],
        );
    }
}

/// 读用户空间 8 字节 sigset_t，失败返回 EFAULT。
fn read_sigset(parent: Pid, ptr: usize) -> Result<SignalSet, Errno> {
    let mut raw = [0u8; SIGSETSIZE];
    let ok = REGISTRY
        .lock()
        .group(parent)
        .and_then(|r| r.space.as_ref())
        .is_some_and(|s| user_access::copy_from_user(&s.as_space(), ptr, &mut raw).is_ok());
    if ok {
        Ok(SignalSet::from_ne_bytes(raw))
    } else {
        Err(Errno::Fault)
    }
}

/// rt_sigtimedwait 命中后的 siginfo 回写；uinfo 为 0 不写，
/// 写失败返回 EFAULT（信号已消费，不回队）。
fn write_uinfo(parent: Pid, uinfo: usize, sig: u8, slot: &SigInfoSlot) -> Result<(), Errno> {
    if uinfo == 0 {
        return Ok(());
    }
    let mut buf = [0u8; 128];
    fill_siginfo(&mut buf, sig, slot);
    let ok = REGISTRY
        .lock()
        .group(parent)
        .and_then(|r| r.space.as_ref())
        .is_some_and(|s| user_access::copy_to_user(&s.as_space(), uinfo, &buf).is_ok());
    if ok {
        Ok(())
    } else {
        Err(Errno::Fault)
    }
}

/// 解析 rt_sigtimedwait 的相对超时（timespec 16 字节；NULL 表示永等）。
/// 校验规则同 nanosleep。
/// 按 `struct itimerval` 布局（32 字节小端：`it_interval` + `it_value`）编码三类间隔定时器。
/// 非零不足 1 µs 的剩余时间向上取整为 1 µs，避免已装表定时器被误报为 `{0, 0}`。
fn encode_itimer_slot(
    rec: &super::ProcessRecord,
    which: i32,
    now: core::time::Duration,
) -> [u8; 32] {
    let mut raw = [0u8; 32];
    let pair = match which {
        0 => rec.itimer_real.map(|(deadline, interval)| {
            let rem_ns = deadline
                .saturating_sub(now)
                .as_nanos()
                .min(u64::MAX as u128) as u64;
            let int_ns = interval.as_nanos().min(u64::MAX as u128) as u64;
            (rem_ns, int_ns)
        }),
        1 => rec.itimer_virtual,
        _ => rec.itimer_prof,
    };
    if let Some((rem_ns, int_ns)) = pair {
        let int_us = int_ns / 1000;
        let rem_us = if rem_ns > 0 { rem_ns.div_ceil(1000) } else { 0 };
        raw[0..8].copy_from_slice(&((int_us / 1_000_000) as i64).to_ne_bytes());
        raw[8..16].copy_from_slice(&((int_us % 1_000_000) as i64).to_ne_bytes());
        raw[16..24].copy_from_slice(&((rem_us / 1_000_000) as i64).to_ne_bytes());
        raw[24..32].copy_from_slice(&((rem_us % 1_000_000) as i64).to_ne_bytes());
    }
    raw
}

fn timedwait_deadline(parent: Pid, ts_ptr: usize) -> Result<core::time::Duration, Errno> {
    if ts_ptr == 0 {
        return Ok(core::time::Duration::MAX);
    }
    let mut raw = [0u8; 16];
    let ok = REGISTRY
        .lock()
        .group(parent)
        .and_then(|r| r.space.as_ref())
        .is_some_and(|s| user_access::copy_from_user(&s.as_space(), ts_ptr, &mut raw).is_ok());
    if !ok {
        return Err(Errno::Fault);
    }
    let sec = i64::from_ne_bytes(raw[..8].try_into().unwrap_or([0; 8]));
    let ns = i64::from_ne_bytes(raw[8..].try_into().unwrap_or([0; 8]));
    if sec < 0 || !(0..1_000_000_000).contains(&ns) {
        return Err(Errno::Invalid);
    }
    crate::time::monotonic()
        .checked_add(core::time::Duration::new(sec as u64, ns as u32))
        .ok_or(Errno::Invalid)
}

/// 发送信号权限判定（对应 Linux `check_kill_permission` / `kill_ok_by_cred`）：
/// 同线程组、具备 `CAP_KILL`、调用方 ruid/euid 匹配目标 ruid/suid，
/// 或同会话内发送 `SIGCONT` 时允许。
fn can_send_signal(
    caller_tgid: Pid,
    caller_sid: Pid,
    caller_ruid: u32,
    caller_euid: u32,
    caller_has_cap_kill: bool,
    target: &super::ProcessRecord,
    sig: u32,
) -> bool {
    const SIGCONT: u32 = 18;
    caller_tgid == target.pid
        || caller_has_cap_kill
        || caller_euid == target.creds.ruid
        || caller_euid == target.creds.suid
        || caller_ruid == target.creds.ruid
        || caller_ruid == target.creds.suid
        || (sig == SIGCONT && caller_sid == target.sid)
}

/// rt_sigqueueinfo(2)：向目标进程发送携带 siginfo 的信号。
/// 校验保留 si_code、sig 范围、发送权限与目标存在性；siginfo 按 _rt 布局解析。
/// 标准信号（1..=31）位图合并，实时信号（32..=64）按 FIFO 排队并受 `RLIMIT_SIGPENDING` 约束。
fn queue_info(parent: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    // pid_t 32 位：截断后按符号解释。
    let pid = args[0] as u32 as i32;
    let sig = args[1] as u32;
    let mut raw = [0u8; 128];
    let (sender_tgid, sender_sid, sender_ruid, sender_euid, has_cap_kill, ok) = {
        let reg = REGISTRY.lock();
        let caller = reg.group(parent);
        let (tgid, sid, ruid, euid, cap_kill) = caller.map_or((parent, 0, 0, 0, false), |r| {
            (
                r.pid,
                r.sid,
                r.creds.ruid,
                r.creds.euid,
                r.creds.has_cap(super::CAP_KILL),
            )
        });
        let ok = caller
            .and_then(|r| r.space.as_ref())
            .is_some_and(|s| user_access::copy_from_user(&s.as_space(), args[2], &mut raw).is_ok());
        (tgid, sid, ruid, euid, cap_kill, ok)
    };
    if !ok {
        return Err(Errno::Fault);
    }
    let code = i32::from_ne_bytes(raw[8..12].try_into().unwrap_or([0; 4]));
    // 内核保留 si_code 只能对自身线程组使用。
    if (code >= 0 || code == SI_TKILL) && pid != sender_tgid as i32 {
        return Err(Errno::Perm);
    }
    if sig > 64 {
        return Err(Errno::Invalid);
    }
    if pid <= 0 {
        return Err(Errno::NoProcess);
    }
    let target = pid as usize;
    let mut locked = REGISTRY.lock();
    let reg = &mut *locked;
    let index = reg
        .group_index(target)
        .filter(|i| reg.records[*i].exit.is_none())
        .ok_or(Errno::NoProcess)?;
    let target_tgid = reg.records[index].pid;
    if !can_send_signal(
        sender_tgid,
        sender_sid,
        sender_ruid,
        sender_euid,
        has_cap_kill,
        &reg.records[index],
        sig,
    ) {
        return Err(Errno::Perm);
    }
    if sig == 0 {
        return Ok(0);
    }
    let slot = SigInfoSlot {
        code,
        errno: i32::from_ne_bytes(raw[4..8].try_into().unwrap_or([0; 4])),
        pid: u32::from_ne_bytes(raw[16..20].try_into().unwrap_or([0; 4])),
        uid: u32::from_ne_bytes(raw[20..24].try_into().unwrap_or([0; 4])),
        addr: usize::from_ne_bytes(raw[24..32].try_into().unwrap_or([0; 8])),
        ..Default::default()
    };
    let current_total = reg.group_pending_count(target_tgid);
    let limit = reg.records[index].rlimits[11][0].min(usize::MAX as u64) as usize;
    let blocked = reg
        .threads
        .iter()
        .find(|t| t.tgid == target_tgid)
        .map_or(0, |t| t.signal.blocked());
    super::deliver_jobctl_side_effects(reg, index, sig as u8);
    reg.records[index]
        .signal
        .try_generate(sig as u8, slot, blocked, current_total, limit)?;
    sched::request_signal_wake();
    Ok(0)
}

/// kill(2)/tkill(2)/tgkill(2)：按凭证与 CAP_KILL 鉴权后向目标发送信号。
/// pid>0 为目标进程，pid==0 为调用者所在进程组，pid<0 为进程组或全体进程；sig==0 仅查存在性与权限。
fn kill_or_tgkill(parent: Pid, nr: usize, args: [usize; 6]) -> Result<usize, Errno> {
    let sig_arg = if nr == sysnr::KILL || nr == sysnr::TKILL {
        args[1]
    } else {
        args[2]
    };
    // 负信号按 u32 解释为大值，落入 EINVAL。
    let sig = sig_arg as u32;
    if sig > 64 {
        return Err(Errno::Invalid);
    }
    let mut locked = REGISTRY.lock();
    let reg = &mut *locked;
    let (sender_tgid, sender_sid, caller_pgid, sender_ruid, sender_euid, has_cap_kill) = {
        let caller = reg.group(parent).ok_or(Errno::NoProcess)?;
        (
            caller.pid,
            caller.sid,
            caller.pgid,
            caller.creds.ruid,
            caller.creds.euid,
            caller.creds.has_cap(super::CAP_KILL),
        )
    };
    let slot = SigInfoSlot {
        // kill(2) 恒 SI_USER(=0)；tkill/tgkill 发内核保留码 SI_TKILL，si_pid 为发送者线程组号。
        code: if nr == sysnr::KILL { 0 } else { SI_TKILL },
        pid: sender_tgid as u32,
        uid: sender_ruid,
        ..Default::default()
    };
    if nr == sysnr::TKILL {
        let tid = args[0] as u32 as i32;
        if tid <= 0 {
            return Err(Errno::Invalid);
        }
        let tid = tid as usize;
        let Some(tid_index) = reg.threads.iter().position(|t| t.tid == tid) else {
            return Err(Errno::NoProcess);
        };
        let index = reg.group_index(tid).ok_or(Errno::NoProcess)?;
        if reg.records[index].exit.is_some() {
            return Err(Errno::NoProcess);
        }
        if !can_send_signal(
            sender_tgid,
            sender_sid,
            sender_ruid,
            sender_euid,
            has_cap_kill,
            &reg.records[index],
            sig,
        ) {
            return Err(Errno::Perm);
        }
        if sig == 0 {
            return Ok(0);
        }
        super::deliver_jobctl_side_effects(reg, index, sig as u8);
        let target_tgid = reg.records[index].pid;
        let current_total = reg.group_pending_count(target_tgid);
        let limit = reg.records[index].rlimits[11][0].min(usize::MAX as u64) as usize;
        let group = &reg.records[index];
        let thread = &mut reg.threads[tid_index];
        let _ = super::signal::try_generate_thread(
            &group.signal,
            &mut thread.signal,
            sig as u8,
            slot,
            current_total,
            limit,
        );
        return Ok(0);
    }
    if nr == sysnr::TGKILL {
        let tgid = args[0] as u32 as i32;
        let tid = args[1] as u32 as i32;
        if tgid <= 0 || tid <= 0 {
            return Err(Errno::Invalid);
        }
        let tid = tid as usize;
        let index = reg.group_index(tid).ok_or(Errno::NoProcess)?;
        if reg.records[index].pid != tgid as usize
            || reg.records[index].exit.is_some()
            || reg.thread(tid).is_none()
        {
            return Err(Errno::NoProcess);
        }
        if !can_send_signal(
            sender_tgid,
            sender_sid,
            sender_ruid,
            sender_euid,
            has_cap_kill,
            &reg.records[index],
            sig,
        ) {
            return Err(Errno::Perm);
        }
        if sig == 0 {
            return Ok(0);
        }
        super::deliver_jobctl_side_effects(reg, index, sig as u8);
        let target_tgid = reg.records[index].pid;
        let current_total = reg.group_pending_count(target_tgid);
        let limit = reg.records[index].rlimits[11][0].min(usize::MAX as u64) as usize;
        let group = &reg.records[index];
        let thread = reg
            .threads
            .iter_mut()
            .find(|t| t.tid == tid)
            .ok_or(Errno::NoProcess)?;
        let _ = super::signal::try_generate_thread(
            &group.signal,
            &mut thread.signal,
            sig as u8,
            slot,
            current_total,
            limit,
        );
        return Ok(0);
    }
    // pid_t 为 32 位：截断后再按符号解释，兼容寄存器零扩展/符号扩展。
    let pid = args[0] as u32 as i32;
    if pid == i32::MIN {
        return Err(Errno::NoProcess);
    }
    let init = super::INIT_PID.load(core::sync::atomic::Ordering::Relaxed);
    if pid > 0 {
        let target = pid as usize;
        let index = reg
            .group_index(target)
            .filter(|i| reg.records[*i].exit.is_none())
            .ok_or(Errno::NoProcess)?;
        if !can_send_signal(
            sender_tgid,
            sender_sid,
            sender_ruid,
            sender_euid,
            has_cap_kill,
            &reg.records[index],
            sig,
        ) {
            return Err(Errno::Perm);
        }
        if sig == 0 {
            return Ok(0);
        }
        super::deliver_jobctl_side_effects(reg, index, sig as u8);
        let target_tgid = reg.records[index].pid;
        let current_total = reg.group_pending_count(target_tgid);
        let limit = reg.records[index].rlimits[11][0].min(usize::MAX as u64) as usize;
        // 进程定向：排入线程组的待处理集合，任一未屏蔽它的线程都可取走。
        let blocked = reg
            .threads
            .iter()
            .find(|t| t.tgid == target)
            .map_or(0, |t| t.signal.blocked());
        let _ =
            reg.records[index]
                .signal
                .try_generate(sig as u8, slot, blocked, current_total, limit);
        return Ok(0);
    }
    let mut permitted = false;
    let mut denied = false;
    for idx in 0..reg.records.len() {
        if reg.records[idx].exit.is_some() {
            continue;
        }
        let r_pid = reg.records[idx].pid;
        let r_pgid = reg.records[idx].pgid;
        let matched = if pid == 0 {
            r_pgid == caller_pgid
        } else if pid == -1 {
            r_pid != init && r_pid != sender_tgid
        } else {
            r_pgid == -(pid as i64) as usize
        };
        if matched {
            if !can_send_signal(
                sender_tgid,
                sender_sid,
                sender_ruid,
                sender_euid,
                has_cap_kill,
                &reg.records[idx],
                sig,
            ) {
                denied = true;
                continue;
            }
            permitted = true;
            if sig != 0 {
                super::deliver_jobctl_side_effects(reg, idx, sig as u8);
                let current_total = reg.group_pending_count(r_pid);
                let limit = reg.records[idx].rlimits[11][0].min(usize::MAX as u64) as usize;
                let blocked = reg
                    .threads
                    .iter()
                    .find(|t| t.tgid == r_pid)
                    .map_or(0, |t| t.signal.blocked());
                let _ = reg.records[idx].signal.try_generate(
                    sig as u8,
                    slot,
                    blocked,
                    current_total,
                    limit,
                );
            }
        }
    }
    if permitted {
        Ok(0)
    } else if denied {
        Err(Errno::Perm)
    } else {
        Err(Errno::NoProcess)
    }
}

fn set_pg_id(parent: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    let pgid = args[1] as u32 as i32;
    if pgid < 0 {
        return Err(Errno::Invalid);
    }
    let pid = args[0] as u32 as i32;
    if pid < 0 {
        return Err(Errno::NoProcess);
    }
    let target = if pid == 0 { parent } else { pid as usize };
    let mut reg = REGISTRY.lock();
    let target_index = reg
        .records
        .iter()
        .position(|r| r.pid == target)
        .ok_or(Errno::NoProcess)?;
    let target_sid = reg.records[target_index].sid;
    if target != parent {
        if reg.records[target_index].parent != parent {
            return Err(Errno::NoProcess);
        }
        let caller_sid = reg.group(parent).map(|r| r.sid).ok_or(Errno::NoProcess)?;
        if target_sid != caller_sid {
            return Err(Errno::Perm);
        }
        if reg.records[target_index].did_exec {
            return Err(Errno::Access);
        }
    }
    if target_sid == reg.records[target_index].pid {
        return Err(Errno::Perm);
    }
    let pgid = if pgid == 0 { target } else { pgid as usize };
    if pgid != target
        && !reg
            .records
            .iter()
            .any(|r| r.pgid == pgid && r.sid == target_sid)
    {
        return Err(Errno::Perm);
    }
    let old_pgid = reg.records[target_index].pgid;
    reg.records[target_index].pgid = pgid;
    proc_sync_holding(&reg.records, target);
    if old_pgid != pgid {
        super::check_orphaned_pgrp(&mut reg, old_pgid, target_sid);
    }
    Ok(0)
}

fn get_pg_or_sid(parent: Pid, pid_arg: usize, want_sid: bool) -> Result<usize, Errno> {
    let pid = pid_arg as u32 as i32;
    if pid < 0 {
        return Err(Errno::NoProcess);
    }
    let target = if pid == 0 { parent } else { pid as usize };
    let reg = REGISTRY.lock();
    let rec = reg
        .records
        .iter()
        .find(|r| r.pid == target)
        .ok_or(Errno::NoProcess)?;
    Ok(if want_sid { rec.sid } else { rec.pgid })
}

fn set_sid(parent: Pid) -> Result<usize, Errno> {
    let mut reg = REGISTRY.lock();
    if reg.records.iter().any(|r| r.pgid == parent) {
        return Err(Errno::Perm);
    }
    let rec = reg.group_mut(parent).ok_or(Errno::NoProcess)?;
    rec.pgid = parent;
    rec.sid = parent;
    rec.ctty = crate::fs::pty::Ctty::None;
    proc_sync_holding(&reg.records, parent);
    Ok(parent)
}

fn waitid(parent: Pid, frame: &mut TrapFrame, args: [usize; 6]) -> ProcessResult {
    const WNOHANG: u32 = 0x1;
    const WSTOPPED: u32 = 0x2;
    const WEXITED: u32 = 0x4;
    const WCONTINUED: u32 = 0x8;
    const WNOWAIT: u32 = 0x0100_0000;
    const __WNOTHREAD: u32 = 0x2000_0000;
    const __WALL: u32 = 0x4000_0000;
    const __WCLONE: u32 = 0x8000_0000;
    let allowed =
        WNOHANG | WSTOPPED | WEXITED | WCONTINUED | WNOWAIT | __WNOTHREAD | __WALL | __WCLONE;
    let idtype = args[0] as u32 as i32;
    if !(0..=3).contains(&idtype) {
        frame[TrapFrameArgs::RET] = crate::syscall::to_abi(Err(Errno::Invalid));
        return ProcessResult::Done;
    }
    let options = args[3] as u32;
    if options & !allowed != 0 || options & (WEXITED | WSTOPPED | WCONTINUED) == 0 {
        frame[TrapFrameArgs::RET] = crate::syscall::to_abi(Err(Errno::Invalid));
        return ProcessResult::Done;
    }
    enum WaitIdEvent {
        Exited(ExitInfo),
        Stopped(u8),
        Continued,
    }
    let infop = args[2];
    let id = args[1] as u32 as usize;
    let (ready, any, pidfd_nonblock) = {
        let reg = REGISTRY.lock();
        let caller = match reg.group(parent) {
            Some(r) => r,
            None => {
                frame[TrapFrameArgs::RET] = crate::syscall::to_abi(Err(Errno::NoProcess));
                return ProcessResult::Done;
            }
        };
        let caller_pgid = caller.pgid;
        let pidfd_target = if idtype == 3 {
            let fd = args[1] as u32 as i32;
            if fd < 0 {
                frame[TrapFrameArgs::RET] = crate::syscall::to_abi(Err(Errno::BadF));
                return ProcessResult::Done;
            }
            let Some(fs) = caller.fs.as_ref() else {
                frame[TrapFrameArgs::RET] = crate::syscall::to_abi(Err(Errno::BadF));
                return ProcessResult::Done;
            };
            match fs.pidfd_info(fd as usize) {
                Ok(Some((state, nb))) => Some((state, nb)),
                Ok(None) => {
                    frame[TrapFrameArgs::RET] = crate::syscall::to_abi(Err(Errno::Invalid));
                    return ProcessResult::Done;
                }
                Err(e) => {
                    frame[TrapFrameArgs::RET] = crate::syscall::to_abi(Err(e));
                    return ProcessResult::Done;
                }
            }
        } else {
            None
        };
        let matches = |r: &super::ProcessRecord| {
            r.parent == parent
                && match idtype {
                    0 => true,
                    1 => r.pid == id,
                    2 => r.pgid == if id == 0 { caller_pgid } else { id },
                    _ => pidfd_target.as_ref().is_some_and(|(state, _)| {
                        r.pid == state.pid()
                            && r.pidfd_state
                                .as_ref()
                                .is_some_and(|s| alloc::sync::Arc::ptr_eq(s, state))
                    }),
                }
        };
        let ready = reg.records.iter().find_map(|rec| {
            if !matches(rec) {
                return None;
            }
            let ev = if options & WEXITED != 0 && rec.exit.is_some() {
                WaitIdEvent::Exited(rec.exit?)
            } else if options & WSTOPPED != 0 && rec.exit.is_none() && rec.jobctl.stop_pending {
                WaitIdEvent::Stopped(rec.jobctl.stop_sig)
            } else if options & WCONTINUED != 0 && rec.exit.is_none() && rec.jobctl.cont_pending {
                WaitIdEvent::Continued
            } else {
                return None;
            };
            Some((rec.pid, rec.creds.ruid, ev, rec.total_rusage()))
        });
        let any = reg.records.iter().any(matches);
        let nb = pidfd_target.is_some_and(|(_, nb)| nb);
        (ready, any, nb)
    };
    if let Some((child_pid, child_ruid, ev, child_rusage)) = ready {
        let mut data = [0u8; 128];
        data[0..4].copy_from_slice(&17u32.to_ne_bytes());
        let (code, status, consume_kind) = match ev {
            WaitIdEvent::Exited(ExitInfo::Exited(n)) => {
                (super::signal::CLD_EXITED as u32, n as u32 & 255, 0u8)
            }
            WaitIdEvent::Exited(ExitInfo::Signaled { sig, dumped, .. }) => (
                if dumped {
                    super::signal::CLD_DUMPED
                } else {
                    super::signal::CLD_KILLED
                } as u32,
                sig as u32,
                0u8,
            ),
            WaitIdEvent::Stopped(sig) => (super::signal::CLD_STOPPED as u32, sig as u32, 1u8),
            WaitIdEvent::Continued => (
                super::signal::CLD_CONTINUED as u32,
                super::signal::SIGCONT as u32,
                2u8,
            ),
        };
        data[8..12].copy_from_slice(&code.to_ne_bytes());
        data[16..20].copy_from_slice(&(child_pid as u32).to_ne_bytes());
        data[20..24].copy_from_slice(&child_ruid.to_ne_bytes());
        data[24..28].copy_from_slice(&status.to_ne_bytes());
        data[32..40].copy_from_slice(&(child_rusage.user_ns / 10_000_000).to_ne_bytes());
        data[40..48].copy_from_slice(&(child_rusage.system_ns / 10_000_000).to_ne_bytes());
        let rusage_ptr = args[4];
        let ru_bytes = encode_rusage(child_rusage);
        if infop != 0 || rusage_ptr != 0 {
            let copied = REGISTRY
                .lock()
                .group(parent)
                .and_then(|r| r.space.as_ref())
                .is_some_and(|s| {
                    let sp = s.as_space();
                    let info_ok = infop == 0
                        || crate::mm::user_access::copy_to_user(&sp, infop, &data).is_ok();
                    let ru_ok = rusage_ptr == 0
                        || crate::mm::user_access::copy_to_user(&sp, rusage_ptr, &ru_bytes).is_ok();
                    info_ok && ru_ok
                });
            if !copied {
                frame[TrapFrameArgs::RET] = crate::syscall::to_abi(Err(Errno::Fault));
                return ProcessResult::Done;
            }
        }
        if options & WNOWAIT == 0 {
            if consume_kind == 0 {
                match super::registry::reap_child(parent, child_pid) {
                    Some(stats) => {
                        let mut reg = REGISTRY.lock();
                        if let Some(rec) = reg.group_mut(parent) {
                            rec.absorb_child(stats);
                        }
                        super::proc_sync_stats_holding(&reg, parent);
                    }
                    None => {
                        frame[TrapFrameArgs::RET] = crate::syscall::to_abi(Err(Errno::NoChild));
                        return ProcessResult::Done;
                    }
                }
            } else {
                let mut reg = REGISTRY.lock();
                if let Some(child) = reg
                    .records
                    .iter_mut()
                    .find(|r| r.pid == child_pid && r.parent == parent)
                {
                    if consume_kind == 1 {
                        child.jobctl.stop_pending = false;
                    } else {
                        child.jobctl.cont_pending = false;
                    }
                }
            }
        }
        frame[TrapFrameArgs::RET] = crate::syscall::to_abi(Ok(0));
        return ProcessResult::Done;
    }
    if !any {
        frame[TrapFrameArgs::RET] = crate::syscall::to_abi(Err(Errno::NoChild));
        return ProcessResult::Done;
    }
    if options & WNOHANG != 0 {
        if infop != 0 {
            let copied = REGISTRY
                .lock()
                .group(parent)
                .and_then(|r| r.space.as_ref())
                .is_some_and(|s| {
                    crate::mm::user_access::copy_to_user(&s.as_space(), infop, &[0u8; 128]).is_ok()
                });
            if !copied {
                frame[TrapFrameArgs::RET] = crate::syscall::to_abi(Err(Errno::Fault));
                return ProcessResult::Done;
            }
        }
        frame[TrapFrameArgs::RET] = crate::syscall::to_abi(Ok(0));
        return ProcessResult::Done;
    }
    if pidfd_nonblock {
        frame[TrapFrameArgs::RET] = crate::syscall::to_abi(Err(Errno::Again));
        return ProcessResult::Done;
    }
    ProcessResult::Wait(WaitReason::Children)
}

/// pidfd_open(2)：为指定线程组 leader 进程打开进程描述符（默认 FD_CLOEXEC，支持 PIDFD_NONBLOCK）。
fn pidfd_open(parent: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    const PIDFD_NONBLOCK: u32 = 0x800;
    let raw_pid = args[0] as u32 as i32;
    let flags = args[1] as u32;
    if raw_pid <= 0 || flags & !PIDFD_NONBLOCK != 0 {
        return Err(Errno::Invalid);
    }
    let target_pid = raw_pid as usize;
    let mut reg = REGISTRY.lock();
    let state = if let Some(target) = reg.records.iter_mut().find(|r| r.pid == target_pid) {
        if let Some(ref existing) = target.pidfd_state {
            existing.clone()
        } else {
            let created =
                crate::fs::try_arc(super::PidFdState::new(target.pid, target.exit.is_some()))?;
            target.pidfd_state = Some(created.clone());
            created
        }
    } else if reg.threads.iter().any(|t| t.tid == target_pid) {
        return Err(Errno::Invalid);
    } else {
        return Err(Errno::NoProcess);
    };
    let caller = reg.group_mut(parent).ok_or(Errno::NoProcess)?;
    let fs = caller.fs.as_mut().ok_or(Errno::NoProcess)?;
    fs.open_pidfd(state, flags & PIDFD_NONBLOCK != 0)
}

/// pidfd_send_signal(2)：通过进程描述符（含 /proc/<pid> 目录 FD）向目标进程投递信号。
fn pidfd_send_signal(parent: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    enum SignalTarget {
        PidFd(alloc::sync::Arc<super::PidFdState>),
        ProcDir(Pid),
    }
    let pidfd = args[0] as u32 as i32;
    let sig = args[1] as u32;
    let info_ptr = args[2];
    let flags = args[3] as u32;
    if flags != 0 || sig > 64 {
        return Err(Errno::Invalid);
    }
    if pidfd < 0 {
        return Err(Errno::BadF);
    }
    let mut locked = REGISTRY.lock();
    let reg = &mut *locked;
    let (caller_tgid, caller_sid, caller_ruid, caller_euid, caller_cap_kill, target_ref, user_info) = {
        let caller = reg.group(parent).ok_or(Errno::NoProcess)?;
        let fs = caller.fs.as_ref().ok_or(Errno::NoProcess)?;
        // Linux pidfd_send_signal 接受 pidfd_open 与 /proc/<pid>（含 /proc/self）目录 FD；
        // 未打开或非进程描述符均返回 EBADF。
        let target_ref = match fs.pidfd_info(pidfd as usize)? {
            Some((state, _)) => SignalTarget::PidFd(state),
            None => match fs.proc_pid_dir(pidfd as usize, caller.pid)? {
                Some(proc_pid) => SignalTarget::ProcDir(proc_pid),
                None => return Err(Errno::BadF),
            },
        };
        let user_info = if info_ptr != 0 {
            let space = caller.space.as_ref().ok_or(Errno::NoProcess)?.as_space();
            let mut raw = [0u8; 128];
            user_access::copy_from_user(&space, info_ptr, &mut raw).map_err(|_| Errno::Fault)?;
            Some(raw)
        } else {
            None
        };
        (
            caller.pid,
            caller.sid,
            caller.creds.ruid,
            caller.creds.euid,
            caller.creds.has_cap(super::CAP_KILL),
            target_ref,
            user_info,
        )
    };
    let target_idx = match target_ref {
        SignalTarget::PidFd(state) => reg.records.iter().position(|r| {
            r.pid == state.pid()
                && r.pidfd_state
                    .as_ref()
                    .is_some_and(|s| alloc::sync::Arc::ptr_eq(s, &state))
        }),
        SignalTarget::ProcDir(proc_pid) => reg.records.iter().position(|r| r.pid == proc_pid),
    }
    .ok_or(Errno::NoProcess)?;
    let target_pid = reg.records[target_idx].pid;
    if !can_send_signal(
        caller_tgid,
        caller_sid,
        caller_ruid,
        caller_euid,
        caller_cap_kill,
        &reg.records[target_idx],
        sig,
    ) {
        return Err(Errno::Perm);
    }
    let slot = if let Some(raw) = user_info {
        let si_signo = i32::from_ne_bytes(raw[0..4].try_into().unwrap_or([0; 4]));
        if si_signo != sig as i32 {
            return Err(Errno::Invalid);
        }
        let code = i32::from_ne_bytes(raw[8..12].try_into().unwrap_or([0; 4]));
        if (code >= 0 || code == SI_TKILL) && target_pid != caller_tgid {
            return Err(Errno::Perm);
        }
        SigInfoSlot {
            code,
            errno: i32::from_ne_bytes(raw[4..8].try_into().unwrap_or([0; 4])),
            pid: u32::from_ne_bytes(raw[16..20].try_into().unwrap_or([0; 4])),
            uid: u32::from_ne_bytes(raw[20..24].try_into().unwrap_or([0; 4])),
            addr: usize::from_ne_bytes(raw[24..32].try_into().unwrap_or([0; 8])),
            ..Default::default()
        }
    } else {
        SigInfoSlot {
            code: 0,
            pid: caller_tgid as u32,
            uid: caller_ruid,
            ..Default::default()
        }
    };
    if sig == 0 || reg.records[target_idx].exit.is_some() {
        return Ok(0);
    }
    let current_total = reg.group_pending_count(target_pid);
    let limit = reg.records[target_idx].rlimits[11][0].min(usize::MAX as u64) as usize;
    super::deliver_jobctl_side_effects(reg, target_idx, sig as u8);
    let blocked = reg
        .threads
        .iter()
        .find(|t| t.tgid == target_pid)
        .map_or(0, |t| t.signal.blocked());
    if user_info.is_some() {
        reg.records[target_idx].signal.try_generate(
            sig as u8,
            slot,
            blocked,
            current_total,
            limit,
        )?;
    } else {
        let _ = reg.records[target_idx].signal.try_generate(
            sig as u8,
            slot,
            blocked,
            current_total,
            limit,
        );
    }
    sched::request_signal_wake();
    Ok(0)
}

/// kcmp(2)：比较两个进程是否共享指定内核资源（KCMP_FILE/VM/FILES/FS/SIGHAND/IO/SYSVSEM）。
fn kcmp_call(parent: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    const KCMP_FILE: i32 = 0;
    const KCMP_SYSVSEM: i32 = 6;
    let pid1 = args[0] as u32 as i32;
    let pid2 = args[1] as u32 as i32;
    let kind = args[2] as u32 as i32;
    if pid1 <= 0 || pid2 <= 0 {
        return Err(Errno::NoProcess);
    }
    if !(KCMP_FILE..=KCMP_SYSVSEM).contains(&kind) {
        return Err(Errno::Invalid);
    }
    let reg = REGISTRY.lock();
    let caller = reg.group(parent).ok_or(Errno::NoProcess)?;
    let t1 = reg.group(pid1 as usize).ok_or(Errno::NoProcess)?;
    let t2 = reg.group(pid2 as usize).ok_or(Errno::NoProcess)?;
    if t1.exit.is_some() || t2.exit.is_some() {
        return Err(Errno::NoProcess);
    }
    let can_inspect = |target: &super::ProcessRecord| {
        caller.pid == target.pid
            || caller.creds.euid == 0
            || (caller.creds.euid == target.creds.ruid
                && caller.creds.euid == target.creds.euid
                && caller.creds.euid == target.creds.suid
                && caller.creds.egid == target.creds.rgid
                && caller.creds.egid == target.creds.egid
                && caller.creds.egid == target.creds.sgid)
    };
    if !can_inspect(t1) || !can_inspect(t2) {
        return Err(Errno::Perm);
    }
    let cmp_order = |a: usize, b: usize| -> usize {
        match a.cmp(&b) {
            core::cmp::Ordering::Equal => 0,
            core::cmp::Ordering::Less => 1,
            core::cmp::Ordering::Greater => 2,
        }
    };
    const KCMP_VM: i32 = 1;
    const KCMP_FILES: i32 = 2;
    const KCMP_FS: i32 = 3;
    const KCMP_SIGHAND: i32 = 4;
    match kind {
        KCMP_FILE => {
            let fd1 = args[3] as u32 as i32;
            let fd2 = args[4] as u32 as i32;
            if fd1 < 0 || fd2 < 0 {
                return Err(Errno::BadF);
            }
            let h1 = t1.fs.as_ref().ok_or(Errno::BadF)?.get(fd1 as usize)?;
            let h2 = t2.fs.as_ref().ok_or(Errno::BadF)?.get(fd2 as usize)?;
            Ok(cmp_order(
                alloc::sync::Arc::as_ptr(&h1) as usize,
                alloc::sync::Arc::as_ptr(&h2) as usize,
            ))
        }
        KCMP_VM => {
            let a = t1.space.as_ref().ok_or(Errno::NoProcess)?.id();
            let b = t2.space.as_ref().ok_or(Errno::NoProcess)?.id();
            Ok(cmp_order(a, b))
        }
        KCMP_FILES => {
            let a = t1.fs.as_ref().ok_or(Errno::NoProcess)?.files_id();
            let b = t2.fs.as_ref().ok_or(Errno::NoProcess)?.files_id();
            Ok(cmp_order(a, b))
        }
        KCMP_FS => {
            let a = t1.fs.as_ref().ok_or(Errno::NoProcess)?.fs_id();
            let b = t2.fs.as_ref().ok_or(Errno::NoProcess)?.fs_id();
            Ok(cmp_order(a, b))
        }
        KCMP_SIGHAND => Ok(cmp_order(t1.signal.sighand_id(), t2.signal.sighand_id())),
        _ => Ok(cmp_order(t1.pid, t2.pid)),
    }
}

/// pidfd_getfd(2)：复制目标进程指定 FD 的打开文件描述到调用进程（强制置位 FD_CLOEXEC）。
fn pidfd_getfd(parent: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    let pidfd = args[0] as u32 as i32;
    let targetfd = args[1] as u32 as i32;
    let flags = args[2] as u32;
    if flags != 0 {
        return Err(Errno::Invalid);
    }
    if pidfd < 0 || targetfd < 0 {
        return Err(Errno::BadF);
    }
    let mut locked = REGISTRY.lock();
    let reg = &mut *locked;
    let caller_idx = reg.group_index(parent).ok_or(Errno::NoProcess)?;
    let (state, caller_euid, caller_egid) = {
        let caller = &reg.records[caller_idx];
        let fs = caller.fs.as_ref().ok_or(Errno::NoProcess)?;
        let (state, _) = fs.pidfd_info(pidfd as usize)?.ok_or(Errno::BadF)?;
        (state, caller.creds.euid, caller.creds.egid)
    };
    let target_idx = reg
        .records
        .iter()
        .position(|r| {
            r.pid == state.pid()
                && r.exit.is_none()
                && r.pidfd_state
                    .as_ref()
                    .is_some_and(|s| alloc::sync::Arc::ptr_eq(s, &state))
        })
        .ok_or(Errno::NoProcess)?;
    if caller_idx != target_idx && caller_euid != 0 {
        let tc = &reg.records[target_idx].creds;
        let same = caller_euid == tc.ruid
            && caller_euid == tc.euid
            && caller_euid == tc.suid
            && caller_egid == tc.rgid
            && caller_egid == tc.egid
            && caller_egid == tc.sgid;
        if !same {
            return Err(Errno::Perm);
        }
    }
    let handle = reg.records[target_idx]
        .fs
        .as_ref()
        .ok_or(Errno::NoProcess)?
        .get(targetfd as usize)?;
    let caller_fs = reg.records[caller_idx]
        .fs
        .as_mut()
        .ok_or(Errno::NoProcess)?;
    caller_fs.install(handle, true)
}

/// clock_nanosleep(2) 一次处理的结果。
enum SleepStep {
    /// 系统调用完成，所带的值即返回值。
    Done(Result<usize, Errno>),
    /// 尚未到期，挂起到该单调时刻后重执行。
    Wait(core::time::Duration),
    /// 绝对墙钟尚未到期，挂起到单调提示时刻并在墙钟跳变时唤醒重算。
    WaitRealtime(core::time::Duration),
}

/// clock_nanosleep(2) 的 TIMER_ABSTIME：期限是所在时钟上的绝对时间。
const TIMER_ABSTIME: usize = 1;

/// 读用户态的 16 字节 timespec，返回秒与纳秒；读不到返回 EFAULT。
fn read_timespec(parent: Pid, ptr: usize) -> Result<[i64; 2], Errno> {
    let mut data = [0u8; 16];
    let valid = REGISTRY
        .lock()
        .group(parent)
        .and_then(|r| r.space.as_ref())
        .is_some_and(|s| {
            crate::mm::user_access::copy_from_user(&s.as_space(), ptr, &mut data).is_ok()
        });
    if !valid {
        return Err(Errno::Fault);
    }
    Ok([
        i64::from_ne_bytes(data[..8].try_into().unwrap_or([0; 8])),
        i64::from_ne_bytes(data[8..].try_into().unwrap_or([0; 8])),
    ])
}

/// 把时间写成用户态的 16 字节 timespec。
fn write_timespec(parent: Pid, ptr: usize, value: core::time::Duration) -> Result<usize, Errno> {
    let mut data = [0u8; 16];
    data[..8].copy_from_slice(&(value.as_secs() as i64).to_ne_bytes());
    data[8..].copy_from_slice(&(value.subsec_nanos() as i64).to_ne_bytes());
    REGISTRY
        .lock()
        .group(parent)
        .and_then(|r| r.space.as_ref())
        .ok_or(Errno::NoProcess)
        .and_then(|s| {
            crate::mm::user_access::copy_to_user(&s.as_space(), ptr, &data)
                .map_err(|_| Errno::Fault)
        })
        .map(|()| 0)
}

/// clock_settime(2)：仅支持特权进程设置 CLOCK_REALTIME(0)；其余时钟或非法时间返回 EINVAL。
fn clock_settime(parent: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    let clockid = args[0] as u32 as i32;
    if clockid != 0 {
        return Err(Errno::Invalid);
    }
    let [sec, nsec] = read_timespec(parent, args[1])?;
    if !(0..=crate::time::MAX_SETTOD_SEC).contains(&sec) || !(0..1_000_000_000).contains(&nsec) {
        return Err(Errno::Invalid);
    }
    let privileged = REGISTRY
        .lock()
        .group(parent)
        .ok_or(Errno::NoProcess)?
        .creds
        .has_cap(super::CAP_SYS_TIME);
    if !privileged {
        return Err(Errno::Perm);
    }
    crate::time::set_realtime(core::time::Duration::new(sec as u64, nsec as u32));
    super::posix_timer::on_realtime_changed();
    sched::request_realtime_wake();
    Ok(0)
}

/// settimeofday(2)：设置墙钟（tv 非空时）并校验可选 tz；需要 CAP_SYS_TIME。
/// 不修改单调时钟，墙钟变化后立即唤醒重算绝对墙钟定时器、timerfd 与睡眠任务。
fn set_time_of_day(parent: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    let (tv_ptr, tz_ptr) = (args[0], args[1]);
    let (tv, privileged) = {
        let reg = REGISTRY.lock();
        let rec = reg.group(parent).ok_or(Errno::NoProcess)?;
        let space = rec.space.as_ref().ok_or(Errno::NoProcess)?.as_space();
        let tv = if tv_ptr != 0 {
            let mut raw = [0u8; 16];
            user_access::copy_from_user(&space, tv_ptr, &mut raw).map_err(|_| Errno::Fault)?;
            let sec = i64::from_ne_bytes(raw[0..8].try_into().unwrap_or([0; 8]));
            let usec = i64::from_ne_bytes(raw[8..16].try_into().unwrap_or([0; 8]));
            Some([sec, usec])
        } else {
            None
        };
        if tz_ptr != 0 {
            let mut tz = [0u8; 8];
            user_access::copy_from_user(&space, tz_ptr, &mut tz).map_err(|_| Errno::Fault)?;
        }
        (tv, rec.creds.has_cap(super::CAP_SYS_TIME))
    };
    if tv.is_none() && tz_ptr == 0 {
        return Ok(0);
    }
    if let Some([_, usec]) = tv {
        if !(0..1_000_000).contains(&usec) {
            return Err(Errno::Invalid);
        }
    }
    if !privileged {
        return Err(Errno::Perm);
    }
    if let Some([sec, usec]) = tv {
        if !(0..=crate::time::MAX_SETTOD_SEC).contains(&sec) {
            return Err(Errno::Invalid);
        }
        crate::time::set_realtime(core::time::Duration::new(sec as u64, (usec as u32) * 1000));
        super::posix_timer::on_realtime_changed();
        sched::request_realtime_wake();
    }
    Ok(0)
}

/// 读取进程某项资源限额：DATA/STACK/MEMLOCK/AS 委派地址空间，NOFILE 委派文件上下文，其余取进程记录。
fn read_process_rlimit(rec: &super::ProcessRecord, resource: usize) -> Result<[u64; 2], Errno> {
    match resource {
        7 => {
            let lim = rec.fs.as_ref().ok_or(Errno::NoProcess)?.nofile_limit();
            Ok([lim[0] as u64, lim[1] as u64])
        }
        2 | 3 | 8 | 9 => {
            let lim = rec
                .space
                .as_ref()
                .ok_or(Errno::NoProcess)?
                .as_space()
                .memory_limit(resource)
                .ok_or(Errno::Invalid)?;
            Ok([lim[0] as u64, lim[1] as u64])
        }
        r if r < super::RLIM_NLIMITS => Ok(rec.rlimits[r]),
        _ => Err(Errno::Invalid),
    }
}

/// 写入进程某项资源限额；同时同步内存与文件子系统中的限额副本。
fn write_process_rlimit(
    rec: &mut super::ProcessRecord,
    resource: usize,
    limit: [u64; 2],
    privileged: bool,
) -> Result<(), Errno> {
    match resource {
        7 => {
            rec.fs
                .as_mut()
                .ok_or(Errno::NoProcess)?
                .set_nofile_limit([limit[0] as usize, limit[1] as usize], privileged)?;
            rec.rlimits[7] = limit;
            Ok(())
        }
        2 | 3 | 8 | 9 => {
            rec.space
                .as_ref()
                .ok_or(Errno::NoProcess)?
                .as_space()
                .set_memory_limit(resource, [limit[0] as usize, limit[1] as usize])
                .map_err(|_| Errno::Invalid)?;
            rec.rlimits[resource] = limit;
            Ok(())
        }
        0 => {
            let cpu_secs = rec.user_ns.saturating_add(rec.system_ns) / 1_000_000_000;
            if limit[0] > rec.rlimits[0][0] || cpu_secs < limit[0] {
                rec.rlimit_cpu_last_sig_sec = u64::MAX;
            }
            rec.rlimits[0] = limit;
            Ok(())
        }
        1 => {
            if let Some(fs) = rec.fs.as_mut() {
                fs.set_fsize_limit(limit[0]);
            }
            rec.rlimits[1] = limit;
            Ok(())
        }
        10 => {
            if let Some(fs) = rec.fs.as_mut() {
                fs.set_locks_limit(limit[0]);
            }
            rec.rlimits[10] = limit;
            Ok(())
        }
        r if r < super::RLIM_NLIMITS => {
            rec.rlimits[r] = limit;
            Ok(())
        }
        _ => Err(Errno::Invalid),
    }
}

/// getrlimit(2) / setrlimit(2) / prlimit64(2)：支持全部 16 项 Linux 资源限额与跨进程查询修改。
/// DATA/STACK/MEMLOCK/AS 与 NOFILE 实时生效；其余资源限额保存、回读并跨 fork/exec 继承。
fn prlimit_call(parent: Pid, nr: usize, args: [usize; 6]) -> Result<usize, Errno> {
    let (pid_arg, resource, new_ptr, old_ptr) = match nr {
        sysnr::GETRLIMIT => {
            let res = args[0] as u32 as usize;
            if res >= super::RLIM_NLIMITS {
                return Err(Errno::Invalid);
            }
            if args[1] == 0 {
                return Err(Errno::Fault);
            }
            (0i32, res, 0usize, args[1])
        }
        sysnr::SETRLIMIT => {
            let res = args[0] as u32 as usize;
            if res >= super::RLIM_NLIMITS {
                return Err(Errno::Invalid);
            }
            if args[1] == 0 {
                return Err(Errno::Fault);
            }
            (0i32, res, args[1], 0usize)
        }
        _ => {
            let pid = args[0] as u32 as i32;
            if pid < 0 {
                return Err(Errno::NoProcess);
            }
            let res = args[1] as u32 as usize;
            if res >= super::RLIM_NLIMITS {
                return Err(Errno::Invalid);
            }
            (pid, res, args[2], args[3])
        }
    };
    let mut reg = REGISTRY.lock();
    let caller_idx = reg.group_index(parent).ok_or(Errno::NoProcess)?;
    let new_limit = if new_ptr != 0 {
        let space = reg.records[caller_idx]
            .space
            .as_ref()
            .ok_or(Errno::NoProcess)?
            .as_space();
        let mut raw = [0u8; 16];
        user_access::copy_from_user(&space, new_ptr, &mut raw).map_err(|_| Errno::Fault)?;
        let soft = u64::from_ne_bytes(raw[0..8].try_into().unwrap_or([0; 8]));
        let hard = u64::from_ne_bytes(raw[8..16].try_into().unwrap_or([0; 8]));
        if soft > hard {
            return Err(Errno::Invalid);
        }
        Some([soft, hard])
    } else {
        None
    };
    let target_idx = if pid_arg == 0 {
        caller_idx
    } else {
        reg.group_index(pid_arg as usize)
            .filter(|&i| reg.records[i].exit.is_none())
            .ok_or(Errno::NoProcess)?
    };
    let privileged = reg.records[caller_idx]
        .creds
        .has_cap(super::CAP_SYS_RESOURCE);
    if target_idx != caller_idx && !privileged {
        let c = &reg.records[caller_idx].creds;
        let t = &reg.records[target_idx].creds;
        let same_owner = c.ruid == t.ruid
            && c.ruid == t.euid
            && c.ruid == t.suid
            && c.rgid == t.rgid
            && c.rgid == t.egid
            && c.rgid == t.sgid;
        if !same_owner {
            return Err(Errno::Perm);
        }
    }
    let old = read_process_rlimit(&reg.records[target_idx], resource)?;
    let mut refresh_cpu_timer = false;
    if let Some(next) = new_limit {
        if !privileged && next[1] > old[1] {
            return Err(Errno::Perm);
        }
        write_process_rlimit(&mut reg.records[target_idx], resource, next, privileged)?;
        if resource == 0 {
            super::recompute_next_itimer(&reg);
            refresh_cpu_timer = true;
        }
    }
    if old_ptr != 0 {
        let mut raw = [0u8; 16];
        raw[0..8].copy_from_slice(&old[0].to_ne_bytes());
        raw[8..16].copy_from_slice(&old[1].to_ne_bytes());
        let copy_err = {
            let space = reg.records[caller_idx]
                .space
                .as_ref()
                .ok_or(Errno::NoProcess)?
                .as_space();
            user_access::copy_to_user(&space, old_ptr, &raw).is_err()
        };
        if copy_err {
            if new_limit.is_some() {
                let _ = write_process_rlimit(&mut reg.records[target_idx], resource, old, true);
                if resource == 0 {
                    super::recompute_next_itimer(&reg);
                }
            }
            return Err(Errno::Fault);
        }
    }
    drop(reg);
    if refresh_cpu_timer {
        sched::refresh_timer_deadline();
    }
    Ok(0)
}

/// 逐字节读取用户态线程名（最多 15 字节并在末尾补 NUL），避免页末短串越界触发误报 EFAULT。
fn read_user_comm(space: &UserAddressSpace, mut ptr: usize) -> Result<[u8; 16], Errno> {
    let mut comm = [0u8; 16];
    for slot in comm.iter_mut().take(15) {
        let mut byte = [0u8; 1];
        user_access::copy_from_user(space, ptr, &mut byte).map_err(|_| Errno::Fault)?;
        if byte[0] == 0 {
            break;
        }
        *slot = byte[0];
        ptr = ptr.checked_add(1).ok_or(Errno::Fault)?;
    }
    Ok(comm)
}

/// prctl(2)：支持 PDEATHSIG、DUMPABLE、KEEPCAPS、TIMING、NAME、ENDIAN、SECCOMP(只读)、
/// CAPBSET、SECUREBITS、TIMERSLACK、CHILD_SUBREAPER、NO_NEW_PRIVS、TID_ADDRESS 与 THP_DISABLE。
/// 未实现选项返回 EINVAL。
fn prctl_call(parent: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    const PR_SET_PDEATHSIG: i32 = 1;
    const PR_GET_PDEATHSIG: i32 = 2;
    const PR_GET_DUMPABLE: i32 = 3;
    const PR_SET_DUMPABLE: i32 = 4;
    const PR_GET_KEEPCAPS: i32 = 7;
    const PR_SET_KEEPCAPS: i32 = 8;
    const PR_GET_TIMING: i32 = 13;
    const PR_SET_TIMING: i32 = 14;
    const PR_SET_NAME: i32 = 15;
    const PR_GET_NAME: i32 = 16;
    const PR_GET_ENDIAN: i32 = 19;
    const PR_GET_SECCOMP: i32 = 21;
    const PR_CAPBSET_READ: i32 = 23;
    const PR_CAPBSET_DROP: i32 = 24;
    const PR_GET_SECUREBITS: i32 = 27;
    const PR_SET_SECUREBITS: i32 = 28;
    const PR_SET_TIMERSLACK: i32 = 29;
    const PR_GET_TIMERSLACK: i32 = 30;
    const PR_SET_CHILD_SUBREAPER: i32 = 36;
    const PR_GET_CHILD_SUBREAPER: i32 = 37;
    const PR_SET_NO_NEW_PRIVS: i32 = 38;
    const PR_GET_NO_NEW_PRIVS: i32 = 39;
    const PR_GET_TID_ADDRESS: i32 = 40;
    const PR_SET_THP_DISABLE: i32 = 41;
    const PR_GET_THP_DISABLE: i32 = 42;
    const PR_ENDIAN_LITTLE: i32 = 1;
    const SECUREBITS_MASK: usize = 0xff;

    let option = args[0] as u32 as i32;
    let (arg2, arg3, arg4, arg5) = (args[1], args[2], args[3], args[4]);
    let mut locked = REGISTRY.lock();
    let reg = &mut *locked;
    let idx = reg.group_index(parent).ok_or(Errno::NoProcess)?;
    let t_idx = reg
        .threads
        .iter()
        .position(|t| t.tid == parent)
        .ok_or(Errno::NoProcess)?;
    match option {
        PR_SET_PDEATHSIG => {
            if arg2 > 64 {
                return Err(Errno::Invalid);
            }
            reg.threads[t_idx].pdeath_signal = arg2 as u8;
            Ok(0)
        }
        PR_GET_PDEATHSIG => {
            let sig = reg.threads[t_idx].pdeath_signal as i32;
            let space = reg.records[idx]
                .space
                .as_ref()
                .ok_or(Errno::NoProcess)?
                .as_space();
            user_access::copy_to_user(&space, arg2, &sig.to_ne_bytes())
                .map_err(|_| Errno::Fault)?;
            Ok(0)
        }
        PR_GET_DUMPABLE => Ok(reg.records[idx].dumpable as usize),
        PR_SET_DUMPABLE => {
            if arg2 != 0 && arg2 != 1 {
                return Err(Errno::Invalid);
            }
            reg.records[idx].dumpable = arg2 as u8;
            Ok(0)
        }
        PR_GET_KEEPCAPS => Ok(usize::from(reg.records[idx].keepcaps)),
        PR_SET_KEEPCAPS => {
            if arg2 != 0 && arg2 != 1 {
                return Err(Errno::Invalid);
            }
            reg.records[idx].keepcaps = arg2 != 0;
            Ok(0)
        }
        PR_GET_TIMING => Ok(0),
        PR_SET_TIMING => {
            if arg2 != 0 {
                return Err(Errno::Invalid);
            }
            Ok(0)
        }
        PR_SET_NAME => {
            let space = reg.records[idx]
                .space
                .as_ref()
                .ok_or(Errno::NoProcess)?
                .as_space();
            let comm = read_user_comm(&space, arg2)?;
            reg.threads[t_idx].comm = comm;
            let tgid = reg.records[idx].pid;
            if parent == tgid {
                super::proc_table_set_comm(tgid, comm);
            }
            Ok(0)
        }
        PR_GET_NAME => {
            let comm = reg.threads[t_idx].comm;
            let space = reg.records[idx]
                .space
                .as_ref()
                .ok_or(Errno::NoProcess)?
                .as_space();
            user_access::copy_to_user(&space, arg2, &comm).map_err(|_| Errno::Fault)?;
            Ok(0)
        }
        PR_GET_ENDIAN => {
            let space = reg.records[idx]
                .space
                .as_ref()
                .ok_or(Errno::NoProcess)?
                .as_space();
            user_access::copy_to_user(&space, arg2, &PR_ENDIAN_LITTLE.to_ne_bytes())
                .map_err(|_| Errno::Fault)?;
            Ok(0)
        }
        PR_GET_SECCOMP => Ok(0),
        PR_CAPBSET_READ => {
            if arg2 > super::CAP_LAST_CAP as usize {
                return Err(Errno::Invalid);
            }
            Ok(usize::from((reg.records[idx].cap_bset >> arg2) & 1 != 0))
        }
        PR_CAPBSET_DROP => {
            if arg2 > super::CAP_LAST_CAP as usize {
                return Err(Errno::Invalid);
            }
            if !reg.records[idx].creds.has_cap(super::CAP_SETPCAP) {
                return Err(Errno::Perm);
            }
            reg.records[idx].cap_bset &= !(1u64 << arg2);
            Ok(0)
        }
        PR_GET_SECUREBITS => Ok(reg.records[idx].securebits as usize),
        PR_SET_SECUREBITS => {
            if !reg.records[idx].creds.has_cap(super::CAP_SETPCAP) {
                return Err(Errno::Perm);
            }
            if arg2 & !SECUREBITS_MASK != 0 {
                return Err(Errno::Invalid);
            }
            let old = reg.records[idx].securebits;
            let new = arg2 as u32;
            // 每对 (bit, lock_bit)：已锁定的位不可翻转，锁位本身亦不可撤销。
            for pair in 0..4u32 {
                let bit = 1u32 << (pair * 2);
                let lock = 1u32 << (pair * 2 + 1);
                if old & lock != 0 && ((new & lock == 0) || (new & bit != old & bit)) {
                    return Err(Errno::Perm);
                }
            }
            reg.records[idx].securebits = new;
            Ok(0)
        }
        PR_SET_TIMERSLACK => {
            let slack = if arg2 == 0 {
                reg.threads[t_idx].default_timer_slack_ns
            } else {
                arg2 as u64
            };
            reg.threads[t_idx].timer_slack_ns = slack;
            let tgid = reg.records[idx].pid;
            if parent == tgid {
                super::proc_table_set_timer_slack(tgid, slack);
            }
            Ok(0)
        }
        PR_GET_TIMERSLACK => Ok(reg.threads[t_idx].timer_slack_ns as usize),
        PR_SET_CHILD_SUBREAPER => {
            reg.records[idx].child_subreaper = arg2 != 0;
            Ok(0)
        }
        PR_GET_CHILD_SUBREAPER => {
            let val = i32::from(reg.records[idx].child_subreaper);
            let space = reg.records[idx]
                .space
                .as_ref()
                .ok_or(Errno::NoProcess)?
                .as_space();
            user_access::copy_to_user(&space, arg2, &val.to_ne_bytes())
                .map_err(|_| Errno::Fault)?;
            Ok(0)
        }
        PR_SET_NO_NEW_PRIVS => {
            if arg2 != 1 || arg3 != 0 || arg4 != 0 || arg5 != 0 {
                return Err(Errno::Invalid);
            }
            reg.threads[t_idx].no_new_privs = true;
            let tgid = reg.records[idx].pid;
            super::proc_table_set_no_new_privs(tgid, true);
            Ok(0)
        }
        PR_GET_NO_NEW_PRIVS => {
            if arg2 != 0 || arg3 != 0 || arg4 != 0 || arg5 != 0 {
                return Err(Errno::Invalid);
            }
            Ok(usize::from(reg.threads[t_idx].no_new_privs))
        }
        PR_GET_TID_ADDRESS => {
            let addr = reg.threads[t_idx].clear_child_tid;
            let space = reg.records[idx]
                .space
                .as_ref()
                .ok_or(Errno::NoProcess)?
                .as_space();
            user_access::copy_to_user(&space, arg2, &addr.to_ne_bytes())
                .map_err(|_| Errno::Fault)?;
            Ok(0)
        }
        PR_SET_THP_DISABLE => {
            if arg3 != 0 || arg4 != 0 || arg5 != 0 {
                return Err(Errno::Invalid);
            }
            reg.records[idx].thp_disable = arg2 != 0;
            Ok(0)
        }
        PR_GET_THP_DISABLE => {
            if arg2 != 0 || arg3 != 0 || arg4 != 0 || arg5 != 0 {
                return Err(Errno::Invalid);
            }
            Ok(usize::from(reg.records[idx].thp_disable))
        }
        _ => Err(Errno::Invalid),
    }
}

/// clock_gettime(2)：按 clockid 取时间并写入 timespec。支持 REALTIME、MONOTONIC、
/// BOOTTIME 三类时钟与进程、线程的 CPU 时间，未知 clockid 返回 EINVAL。
fn clock_gettime(parent: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    let cpu = {
        let reg = REGISTRY.lock();
        let rec = reg.group(parent).ok_or(Errno::NoProcess)?;
        core::time::Duration::from_nanos(rec.user_ns.saturating_add(rec.system_ns))
    };
    let now = crate::time::lookup(args[0] as u32 as i32, cpu)?;
    write_timespec(parent, args[1], now)
}

/// clock_getres(2)：写入时钟分辨率；地址为 0 时只检查 clockid。
fn clock_getres(parent: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    crate::time::validate(args[0] as u32 as i32)?;
    if args[1] == 0 {
        Ok(0)
    } else {
        write_timespec(parent, args[1], crate::time::RESOLUTION)
    }
}

/// clock_nanosleep(2)：睡到期限。相对期限与单调绝对期限按单调时刻等待；
/// 墙钟绝对期限（CLOCK_REALTIME/CLOCK_REALTIME_ALARM/CLOCK_TAI + TIMER_ABSTIME）保留原始墙钟目标，
/// 墙钟被修改时立即唤醒并按新墙钟重算是否到期或继续睡眠。
fn clock_nanosleep(
    parent: Pid,
    sleep_deadline: &mut Option<core::time::Duration>,
    args: [usize; 6],
) -> SleepStep {
    let clock = match crate::time::sleepable(args[0] as u32 as i32) {
        Ok(clock) => clock,
        Err(e) => return SleepStep::Done(Err(e)),
    };
    let is_abs_realtime = args[1] & TIMER_ABSTIME != 0 && clock == crate::time::ClockKind::Realtime;
    if let Some(target) = *sleep_deadline {
        if is_abs_realtime {
            let now_real = crate::time::realtime();
            if now_real < target {
                return SleepStep::WaitRealtime(crate::time::realtime_to_monotonic(target));
            }
            *sleep_deadline = None;
            return SleepStep::Done(Ok(0));
        }
        if crate::time::monotonic() < target {
            return SleepStep::Wait(target);
        }
        *sleep_deadline = None;
        return SleepStep::Done(Ok(0));
    }
    let [sec, nsec] = match read_timespec(parent, args[2]) {
        Ok(value) => value,
        Err(e) => return SleepStep::Done(Err(e)),
    };
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return SleepStep::Done(Err(Errno::Invalid));
    }
    let amount = core::time::Duration::new(sec as u64, nsec as u32);
    if is_abs_realtime {
        if crate::time::realtime() >= amount {
            return SleepStep::Done(Ok(0));
        }
        *sleep_deadline = Some(amount);
        return SleepStep::WaitRealtime(crate::time::realtime_to_monotonic(amount));
    }
    let until = if args[1] & TIMER_ABSTIME == 0 {
        crate::time::monotonic().checked_add(amount)
    } else {
        match clock {
            crate::time::ClockKind::Monotonic => Some(amount),
            crate::time::ClockKind::Realtime | crate::time::ClockKind::Process => None,
        }
    };
    match until {
        Some(until) if crate::time::monotonic() < until => {
            *sleep_deadline = Some(until);
            SleepStep::Wait(until)
        }
        Some(_) => SleepStep::Done(Ok(0)),
        None => SleepStep::Done(Err(Errno::Invalid)),
    }
}

/// 当前等待的调用是否为绝对期限的 clock_nanosleep。
fn is_absolute_nanosleep(frame: &TrapFrame) -> bool {
    frame[TrapFrameArgs::SYSCALL] == sysnr::CLOCK_NANOSLEEP && frame.args()[1] & TIMER_ABSTIME != 0
}

/// 被打断的睡眠调用的剩余时间地址：nanosleep 是第二参数，clock_nanosleep 是第四参数。
fn nanosleep_rem_ptr(frame: &TrapFrame) -> usize {
    if frame[TrapFrameArgs::SYSCALL] == sysnr::CLOCK_NANOSLEEP {
        frame.args()[3]
    } else {
        frame.args()[1]
    }
}

/// 将资源使用统计编码为 64 位 ABI 的 `struct rusage`（144 字节）：
/// - `0..16`: `ru_utime` (`tv_sec`, `tv_usec`)
/// - `16..32`: `ru_stime` (`tv_sec`, `tv_usec`)
/// - `32..40`: `ru_maxrss` (KiB)
/// - `64..72`: `ru_minflt`
/// - `72..80`: `ru_majflt`
fn encode_rusage(stats: super::RusageStats) -> [u8; 144] {
    let mut data = [0u8; 144];
    data[0..8].copy_from_slice(&(stats.user_ns / 1_000_000_000).to_ne_bytes());
    data[8..16].copy_from_slice(&((stats.user_ns % 1_000_000_000) / 1000).to_ne_bytes());
    data[16..24].copy_from_slice(&(stats.system_ns / 1_000_000_000).to_ne_bytes());
    data[24..32].copy_from_slice(&((stats.system_ns % 1_000_000_000) / 1000).to_ne_bytes());
    data[32..40].copy_from_slice(&stats.max_rss_kib.to_ne_bytes());
    data[64..72].copy_from_slice(&stats.minflt.to_ne_bytes());
    data[72..80].copy_from_slice(&stats.majflt.to_ne_bytes());
    data
}

fn get_rusage(parent: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    let who = args[0] as u32 as i32;
    let reg = REGISTRY.lock();
    let rec = reg.group(parent).ok_or(Errno::NoProcess)?;
    let stats = match who {
        0 | 1 => rec.self_rusage(),
        -1 => rec.children_rusage(),
        _ => return Err(Errno::Invalid),
    };
    let data = encode_rusage(stats);
    rec.space
        .as_ref()
        .ok_or(Errno::NoProcess)
        .and_then(|s| {
            crate::mm::user_access::copy_to_user(&s.as_space(), args[1], &data)
                .map_err(|_| Errno::Fault)
        })
        .map(|()| 0)
}

/// getresuid(2) 与 getresgid(2)：把真实、有效、保存的号写成三个 32 位整数；
/// 任一处写失败返回 EFAULT。
fn get_res_id(parent: Pid, args: [usize; 6], want_gid: bool) -> Result<usize, Errno> {
    let reg = REGISTRY.lock();
    let rec = reg.group(parent).ok_or(Errno::NoProcess)?;
    let (real, effective, saved) = if want_gid {
        (rec.creds.rgid, rec.creds.egid, rec.creds.sgid)
    } else {
        (rec.creds.ruid, rec.creds.euid, rec.creds.suid)
    };
    let space = rec.space.as_ref().ok_or(Errno::NoProcess)?.as_space();
    for (ptr, value) in [(args[0], real), (args[1], effective), (args[2], saved)] {
        user_access::copy_to_user(&space, ptr, &value.to_ne_bytes()).map_err(|_| Errno::Fault)?;
    }
    Ok(0)
}

/// capget(2)（header, data）：按头部版本号回填目标进程的真实能力集，返回 0。
/// 版本不认识时把 0x20080522 写回头部并返回 EINVAL。数据指针为空返回 0，pid 为负或地址不可访问报错。
fn capget(parent: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    let reg = REGISTRY.lock();
    let caller = reg.group(parent).ok_or(Errno::NoProcess)?;
    let space = caller.space.as_ref().ok_or(Errno::NoProcess)?.as_space();
    let mut header = [0u8; 8];
    user_access::copy_from_user(&space, args[0], &mut header).map_err(|_| Errno::Fault)?;
    let version = u32::from_ne_bytes([header[0], header[1], header[2], header[3]]);
    let pid = i32::from_ne_bytes([header[4], header[5], header[6], header[7]]);
    let words = match version {
        0x1998_0330 => 1usize,
        0x2007_1026 | 0x2008_0522 => 2usize,
        _ => {
            user_access::copy_to_user(&space, args[0], &0x2008_0522u32.to_ne_bytes())
                .map_err(|_| Errno::Fault)?;
            return if args[1] == 0 {
                Ok(0)
            } else {
                Err(Errno::Invalid)
            };
        }
    };
    if args[1] == 0 {
        return Ok(0);
    }
    if pid < 0 {
        return Err(Errno::Invalid);
    }
    let target = if pid == 0 || pid as usize == parent {
        caller
    } else {
        reg.group(pid as usize)
            .or_else(|| reg.thread(pid as usize).and_then(|t| reg.group(t.tgid)))
            .ok_or(Errno::NoProcess)?
    };
    let effective = [
        target.creds.cap_effective as u32,
        (target.creds.cap_effective >> 32) as u32,
    ];
    let permitted = [
        target.creds.cap_permitted as u32,
        (target.creds.cap_permitted >> 32) as u32,
    ];
    let inheritable = [
        target.creds.cap_inheritable as u32,
        (target.creds.cap_inheritable >> 32) as u32,
    ];
    let mut bytes = [0u8; 24];
    let flat = effective
        .iter()
        .zip(permitted.iter())
        .zip(inheritable.iter())
        .flat_map(|((e, p), i)| [*e, *p, *i]);
    for (dst, value) in bytes.chunks_exact_mut(4).zip(flat) {
        dst.copy_from_slice(&value.to_ne_bytes());
    }
    user_access::copy_to_user(&space, args[1], &bytes[..words * 12]).map_err(|_| Errno::Fault)?;
    Ok(0)
}

/// capset(2)（header, data）：按 Linux `kernel/capability.c` 校验并更新当前进程能力集。
/// 仅允许操作调用进程自身（pid 为 0 或等于调用者 tid），禁止超出允许集或非法抬高能力。
fn capset(parent: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    let mut reg = REGISTRY.lock();
    let idx = reg.group_index(parent).ok_or(Errno::NoProcess)?;
    let space = reg.records[idx]
        .space
        .as_ref()
        .ok_or(Errno::NoProcess)?
        .as_space();
    let mut header = [0u8; 8];
    user_access::copy_from_user(&space, args[0], &mut header).map_err(|_| Errno::Fault)?;
    let version = u32::from_ne_bytes([header[0], header[1], header[2], header[3]]);
    let pid = i32::from_ne_bytes([header[4], header[5], header[6], header[7]]);
    let words = match version {
        0x1998_0330 => 1usize,
        0x2007_1026 | 0x2008_0522 => 2usize,
        _ => {
            user_access::copy_to_user(&space, args[0], &0x2008_0522u32.to_ne_bytes())
                .map_err(|_| Errno::Fault)?;
            return Err(Errno::Invalid);
        }
    };
    if pid != 0 && pid as usize != parent {
        return Err(Errno::Perm);
    }
    let mut bytes = [0u8; 24];
    user_access::copy_from_user(&space, args[1], &mut bytes[..words * 12])
        .map_err(|_| Errno::Fault)?;
    drop(space);
    let word = |off: usize| {
        u32::from_ne_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]) as u64
    };
    let (eff, perm, inh) = if words == 1 {
        (word(0), word(4), word(8))
    } else {
        (
            word(0) | (word(12) << 32),
            word(4) | (word(16) << 32),
            word(8) | (word(20) << 32),
        )
    };
    let eff = eff & super::CAP_FULL_SET;
    let perm = perm & super::CAP_FULL_SET;
    let inh = inh & super::CAP_FULL_SET;
    let rec = &mut reg.records[idx];
    let old_eff = rec.creds.cap_effective;
    let old_perm = rec.creds.cap_permitted;
    let old_inh = rec.creds.cap_inheritable;
    // Linux cap_capset 规则：有效集须为新允许集子集，新允许集须为旧允许集子集；
    // 继承集新增位无 CAP_SETPCAP 时只能来自旧允许集，有 CAP_SETPCAP 时可来自能力边界集。
    let allowed_inh = if (old_eff >> super::CAP_SETPCAP) & 1 != 0 {
        old_inh | old_perm | rec.cap_bset
    } else {
        old_inh | old_perm
    };
    if (eff & !perm) != 0 || (perm & !old_perm) != 0 || (inh & !allowed_inh) != 0 {
        return Err(Errno::Perm);
    }
    rec.creds.cap_effective = eff;
    rec.creds.cap_permitted = perm;
    rec.creds.cap_inheritable = inh;
    let tgid = rec.pid;
    proc_sync_holding(&reg.records, tgid);
    Ok(0)
}

/// getgroups(2)：size 为 0 时只返回补充组的个数，否则写入并返回个数；
/// size 为负或装不下返回 EINVAL。
fn get_groups(parent: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    let size = args[0] as u32 as i32;
    if size < 0 {
        return Err(Errno::Invalid);
    }
    let reg = REGISTRY.lock();
    let rec = reg.group(parent).ok_or(Errno::NoProcess)?;
    let groups = &rec.creds.groups;
    let n = groups.len();
    if size == 0 {
        return Ok(n);
    }
    if n > size as usize {
        return Err(Errno::Invalid);
    }
    let space = rec.space.as_ref().ok_or(Errno::NoProcess)?.as_space();
    for (i, g) in groups.iter().enumerate() {
        let ptr = args[1].checked_add(i * 4).ok_or(Errno::Fault)?;
        user_access::copy_to_user(&space, ptr, &g.to_ne_bytes()).map_err(|_| Errno::Fault)?;
    }
    Ok(n)
}

/// 一组身份号：真实、有效、保存与文件系统用的号；用户号与组号共用。
#[derive(Clone, Copy)]
struct IdSet {
    real: u32,
    effective: u32,
    saved: u32,
    fs: u32,
}

impl IdSet {
    fn load(creds: &super::Credentials, gid: bool) -> Self {
        if gid {
            Self {
                real: creds.rgid,
                effective: creds.egid,
                saved: creds.sgid,
                fs: creds.fsgid,
            }
        } else {
            Self {
                real: creds.ruid,
                effective: creds.euid,
                saved: creds.suid,
                fs: creds.fsuid,
            }
        }
    }

    fn store(&self, creds: &mut super::Credentials, gid: bool) {
        if gid {
            creds.rgid = self.real;
            creds.egid = self.effective;
            creds.sgid = self.saved;
            creds.fsgid = self.fs;
        } else {
            creds.ruid = self.real;
            creds.euid = self.effective;
            creds.suid = self.saved;
            creds.fsuid = self.fs;
        }
    }
}

/// setuid(2) 与 setgid(2)：有特权时真实号与保存号一起设为该值，否则只能设为真实号或保存号。
fn set_id(parent: Pid, args: [usize; 6], gid: bool) -> Result<usize, Errno> {
    let value = args[0] as u32;
    let mut reg = REGISTRY.lock();
    let rec = reg.group_mut(parent).ok_or(Errno::NoProcess)?;
    let old = IdSet::load(&rec.creds, gid);
    let mut ids = old;
    let keepcaps = rec.keepcaps;
    let privileged = rec.creds.euid == 0;
    if privileged {
        ids.real = value;
        ids.saved = value;
    } else if value != ids.real && value != ids.saved {
        return Err(Errno::Perm);
    }
    ids.effective = value;
    ids.fs = value;
    ids.store(&mut rec.creds, gid);
    if !gid {
        rec.creds
            .sync_uid_transition(old.real, old.effective, old.saved, keepcaps);
    }
    proc_sync_holding(&reg.records, parent);
    Ok(0)
}

/// setreuid(2) 与 setregid(2)：-1 表示不修改；真实号改变或有效号不等于原真实号时，
/// 保存号跟随新的有效号。
fn set_re_id(parent: Pid, args: [usize; 6], gid: bool) -> Result<usize, Errno> {
    let real_arg = args[0] as u32;
    let effective_arg = args[1] as u32;
    let mut reg = REGISTRY.lock();
    let rec = reg.group_mut(parent).ok_or(Errno::NoProcess)?;
    let old = IdSet::load(&rec.creds, gid);
    let keepcaps = rec.keepcaps;
    let privileged = rec.creds.euid == 0;
    if real_arg != u32::MAX && real_arg != old.real && real_arg != old.effective && !privileged {
        return Err(Errno::Perm);
    }
    if effective_arg != u32::MAX
        && effective_arg != old.real
        && effective_arg != old.effective
        && effective_arg != old.saved
        && !privileged
    {
        return Err(Errno::Perm);
    }
    let real = if real_arg != u32::MAX {
        real_arg
    } else {
        old.real
    };
    let effective = if effective_arg != u32::MAX {
        effective_arg
    } else {
        old.effective
    };
    let saved = if real_arg != u32::MAX || (effective_arg != u32::MAX && effective_arg != old.real)
    {
        effective
    } else {
        old.saved
    };
    IdSet {
        real,
        effective,
        saved,
        fs: effective,
    }
    .store(&mut rec.creds, gid);
    if !gid {
        rec.creds
            .sync_uid_transition(old.real, old.effective, old.saved, keepcaps);
    }
    proc_sync_holding(&reg.records, parent);
    Ok(0)
}

/// setresuid(2) 与 setresgid(2)：-1 表示不修改；无特权时每个新值须是原有三个号之一。
fn set_res_id(parent: Pid, args: [usize; 6], gid: bool) -> Result<usize, Errno> {
    let requested = [args[0] as u32, args[1] as u32, args[2] as u32];
    let mut reg = REGISTRY.lock();
    let rec = reg.group_mut(parent).ok_or(Errno::NoProcess)?;
    let old = IdSet::load(&rec.creds, gid);
    let keepcaps = rec.keepcaps;
    if rec.creds.euid != 0 {
        for value in requested {
            if value != u32::MAX
                && value != old.real
                && value != old.effective
                && value != old.saved
            {
                return Err(Errno::Perm);
            }
        }
    }
    let real = if requested[0] != u32::MAX {
        requested[0]
    } else {
        old.real
    };
    let effective = if requested[1] != u32::MAX {
        requested[1]
    } else {
        old.effective
    };
    let saved = if requested[2] != u32::MAX {
        requested[2]
    } else {
        old.saved
    };
    IdSet {
        real,
        effective,
        saved,
        fs: effective,
    }
    .store(&mut rec.creds, gid);
    if !gid {
        rec.creds
            .sync_uid_transition(old.real, old.effective, old.saved, keepcaps);
    }
    proc_sync_holding(&reg.records, parent);
    Ok(0)
}

/// setfsuid(2) 与 setfsgid(2)：-1 仅查询不修改；不允许的值不生效；返回原来的文件系统用号。
fn set_fs_id(parent: Pid, args: [usize; 6], gid: bool) -> Result<usize, Errno> {
    let value = args[0] as u32;
    let mut reg = REGISTRY.lock();
    let rec = reg.group_mut(parent).ok_or(Errno::NoProcess)?;
    let old = IdSet::load(&rec.creds, gid);
    if value != u32::MAX
        && (rec.creds.euid == 0
            || value == old.real
            || value == old.effective
            || value == old.saved
            || value == old.fs)
    {
        IdSet { fs: value, ..old }.store(&mut rec.creds, gid);
        proc_sync_holding(&reg.records, parent);
    }
    Ok(old.fs as usize)
}

/// setgroups(2)：只有有特权的进程可用；个数不在 0 到 65536 之间返回 EINVAL。
fn set_groups(parent: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    let size = args[0] as u32 as i32;
    let mut reg = REGISTRY.lock();
    let rec = reg.group_mut(parent).ok_or(Errno::NoProcess)?;
    if rec.creds.euid != 0 {
        return Err(Errno::Perm);
    }
    if !(0..=65536).contains(&size) {
        return Err(Errno::Invalid);
    }
    let space = rec.space.as_ref().ok_or(Errno::NoProcess)?.as_space();
    let mut groups = alloc::vec::Vec::new();
    groups
        .try_reserve_exact(size as usize)
        .map_err(|_| Errno::NoMem)?;
    for i in 0..size as usize {
        let ptr = args[1].checked_add(i * 4).ok_or(Errno::Fault)?;
        let mut raw = [0u8; 4];
        user_access::copy_from_user(&space, ptr, &mut raw).map_err(|_| Errno::Fault)?;
        groups.push(u32::from_ne_bytes(raw));
    }
    drop(space);
    rec.creds.groups = groups;
    proc_sync_holding(&reg.records, parent);
    Ok(0)
}

fn sched_target(parent: Pid, pid_arg: usize) -> Result<usize, Errno> {
    let pid = pid_arg as u32 as i32;
    if pid < 0 {
        return Err(Errno::NoProcess);
    }
    Ok(if pid == 0 { parent } else { pid as usize })
}

fn sched_getscheduler(parent: Pid, pid_arg: usize) -> Result<usize, Errno> {
    const SCHED_RESET_ON_FORK: usize = 0x4000_0000;
    if (pid_arg as u32 as i32) < 0 {
        return Err(Errno::Invalid);
    }
    let target = sched_target(parent, pid_arg)?;
    let (policy, _, _, sched_flags, _) =
        super::sched::attrs_ext_of(target).ok_or(Errno::NoProcess)?;
    let reset = if sched_flags & 1 != 0 {
        SCHED_RESET_ON_FORK
    } else {
        0
    };
    Ok((policy as usize) | reset)
}

fn sched_getparam(parent: Pid, pid_arg: usize, param: usize) -> Result<usize, Errno> {
    if (pid_arg as u32 as i32) < 0 {
        return Err(Errno::Invalid);
    }
    if param == 0 {
        return Err(Errno::Invalid);
    }
    let target = sched_target(parent, pid_arg)?;
    let (_, priority) = super::sched::sched_of(target).ok_or(Errno::NoProcess)?;
    let reg = REGISTRY.lock();
    let space = reg
        .group(parent)
        .and_then(|r| r.space.as_ref())
        .ok_or(Errno::NoProcess)?
        .as_space();
    crate::mm::user_access::copy_to_user(&space, param, &priority.to_ne_bytes())
        .map_err(|_| Errno::Fault)?;
    Ok(0)
}

/// 读调度参数结构里的优先级字段。
fn read_sched_priority(parent: Pid, ptr: usize) -> Result<i32, Errno> {
    if ptr == 0 {
        return Err(Errno::Invalid);
    }
    let mut raw = [0u8; 4];
    let reg = REGISTRY.lock();
    let space = reg
        .group(parent)
        .and_then(|r| r.space.as_ref())
        .ok_or(Errno::NoProcess)?
        .as_space();
    crate::mm::user_access::copy_from_user(&space, ptr, &mut raw).map_err(|_| Errno::Fault)?;
    Ok(i32::from_ne_bytes(raw))
}

/// 策略与优先级组合是否合法：实时策略要求 1 到 99，其余策略要求 0。
fn sched_policy_valid(policy: i32, priority: i32) -> bool {
    match policy {
        1 | 2 => (1..=99).contains(&priority),
        0 | 3 | 5 => priority == 0,
        _ => false,
    }
}

/// 校验调度策略/优先级/谦让值修改的权限与 `RLIMIT_NICE` / `RLIMIT_RTPRIO` 约束。
fn check_sched_rlimits(
    parent: Pid,
    target: Pid,
    new_policy: i32,
    new_prio: i32,
    cur_nice: i32,
    new_nice: i32,
    is_setpriority: bool,
) -> Result<(), Errno> {
    let reg = REGISTRY.lock();
    let caller = reg.group(parent).ok_or(Errno::NoProcess)?;
    let target_rec = reg.group(target).ok_or(Errno::NoProcess)?;
    let has_nice_cap = caller.creds.has_cap(super::CAP_SYS_NICE);
    if !has_nice_cap {
        if caller.pid != target_rec.pid
            && caller.creds.euid != target_rec.creds.euid
            && caller.creds.euid != target_rec.creds.ruid
        {
            return Err(Errno::Perm);
        }
        if matches!(new_policy, 1 | 2) {
            let max_rt = target_rec.rlimits[14][0];
            if max_rt == 0 || (new_prio as u64) > max_rt {
                return Err(Errno::Perm);
            }
        } else if new_policy == 6 {
            return Err(Errno::Perm);
        }
        if new_nice < cur_nice {
            let max_nice = target_rec.rlimits[13][0];
            if max_nice == 0 || ((20 - new_nice) as u64) > max_nice {
                return Err(if is_setpriority {
                    Errno::Access
                } else {
                    Errno::Perm
                });
            }
        }
    }
    Ok(())
}

/// sched_setscheduler(2)：设置目标任务的策略、优先级与 `SCHED_RESET_ON_FORK` 标志。
fn sched_setscheduler(parent: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    const SCHED_RESET_ON_FORK: u32 = 0x4000_0000;
    if (args[0] as u32 as i32) < 0 {
        return Err(Errno::Invalid);
    }
    let target = sched_target(parent, args[0])?;
    let raw_policy = args[1] as u32;
    let reset_on_fork = raw_policy & SCHED_RESET_ON_FORK != 0;
    let policy = (raw_policy & !SCHED_RESET_ON_FORK) as i32;
    let priority = read_sched_priority(parent, args[2])?;
    if !sched_policy_valid(policy, priority) {
        return Err(Errno::Invalid);
    }
    let (_, _, cur_nice, old_flags, _) =
        super::sched::attrs_ext_of(target).ok_or(Errno::NoProcess)?;
    check_sched_rlimits(parent, target, policy, priority, cur_nice, cur_nice, false)?;
    let new_flags = if reset_on_fork {
        old_flags | 1
    } else {
        old_flags & !1
    };
    if super::sched::set_sched_with_flags(target, policy as u8, priority, Some(new_flags)) {
        Ok(0)
    } else {
        Err(Errno::NoProcess)
    }
}

/// sched_setparam(2)：只改优先级，策略沿用目标当前的策略。
fn sched_setparam(parent: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    if (args[0] as u32 as i32) < 0 || args[1] == 0 {
        return Err(Errno::Invalid);
    }
    let target = sched_target(parent, args[0])?;
    let priority = read_sched_priority(parent, args[1])?;
    let (policy, _, cur_nice) = super::sched::attrs_of(target).ok_or(Errno::NoProcess)?;
    if !sched_policy_valid(policy as i32, priority) {
        return Err(Errno::Invalid);
    }
    check_sched_rlimits(
        parent,
        target,
        policy as i32,
        priority,
        cur_nice,
        cur_nice,
        false,
    )?;
    if super::sched::set_sched(target, policy, priority) {
        Ok(0)
    } else {
        Err(Errno::NoProcess)
    }
}

/// 按 `which` (`PRIO_PROCESS`/`PRIO_PGRP`/`PRIO_USER`) 与 `who` 收集目标线程列表。
/// 锁内采集后释放 `REGISTRY`，避免与后续 `SCHED` 锁产生逆序死锁。
fn collect_priority_targets(
    parent: Pid,
    which: i32,
    who: i32,
) -> Result<alloc::vec::Vec<Pid>, Errno> {
    if !(0..=2).contains(&which) {
        return Err(Errno::Invalid);
    }
    if who < 0 {
        return Err(Errno::NoProcess);
    }
    let reg = REGISTRY.lock();
    let caller = reg.group(parent).ok_or(Errno::NoProcess)?;
    let mut targets = alloc::vec::Vec::new();
    match which {
        0 => {
            // PRIO_PROCESS：who==0 取调用线程，否则按 tid/pid 匹配单个活任务。
            let tid = if who == 0 { parent } else { who as usize };
            if reg
                .thread(tid)
                .is_some_and(|t| reg.group(t.tgid).is_some_and(|r| r.exit.is_none()))
            {
                targets.try_reserve(1).map_err(|_| Errno::NoMem)?;
                targets.push(tid);
            }
        }
        1 => {
            // PRIO_PGRP：who==0 取调用进程组，否则按 pgid 匹配同组全部活线程。
            let pgid = if who == 0 { caller.pgid } else { who as usize };
            for r in reg
                .records
                .iter()
                .filter(|r| r.exit.is_none() && r.pgid == pgid)
            {
                for t in reg.threads.iter().filter(|t| t.tgid == r.pid) {
                    targets.try_reserve(1).map_err(|_| Errno::NoMem)?;
                    targets.push(t.tid);
                }
            }
        }
        _ => {
            // PRIO_USER：who==0 取调用者真实 UID（Linux sys_setpriority/getpriority 口径），匹配 ruid 相同的全部活线程。
            let uid = if who == 0 {
                caller.creds.ruid
            } else {
                who as u32
            };
            for r in reg
                .records
                .iter()
                .filter(|r| r.exit.is_none() && r.creds.ruid == uid)
            {
                for t in reg.threads.iter().filter(|t| t.tgid == r.pid) {
                    targets.try_reserve(1).map_err(|_| Errno::NoMem)?;
                    targets.push(t.tid);
                }
            }
        }
    }
    if targets.is_empty() {
        return Err(Errno::NoProcess);
    }
    Ok(targets)
}

/// setpriority(2)：支持 PRIO_PROCESS / PRIO_PGRP / PRIO_USER，谦让值按 Linux 语义钳制在 -20..=19。
fn setpriority(parent: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    let which = args[0] as u32 as i32;
    let who = args[1] as u32 as i32;
    let nice = (args[2] as u32 as i32).clamp(-20, 19);
    let targets = collect_priority_targets(parent, which, who)?;
    let mut matched = false;
    let mut last_err: Option<Errno> = None;
    for target in targets {
        let Some((cur_policy, cur_prio, cur_nice)) = super::sched::attrs_of(target) else {
            continue;
        };
        matched = true;
        if let Err(e) = check_sched_rlimits(
            parent,
            target,
            cur_policy as i32,
            cur_prio,
            cur_nice,
            nice,
            true,
        ) {
            last_err = Some(e);
            continue;
        }
        let _ = super::sched::set_nice(target, nice);
    }
    if !matched {
        return Err(Errno::NoProcess);
    }
    if let Some(e) = last_err {
        return Err(e);
    }
    Ok(0)
}

/// getpriority(2)：支持 PRIO_PROCESS / PRIO_PGRP / PRIO_USER，返回匹配集合最高优先级（20 减最小谦让值）。
fn getpriority(parent: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    let which = args[0] as u32 as i32;
    let who = args[1] as u32 as i32;
    let targets = collect_priority_targets(parent, which, who)?;
    let mut best_nice: Option<i32> = None;
    for target in targets {
        if let Some(nice) = super::sched::nice_of(target) {
            best_nice = Some(best_nice.map_or(nice, |b| b.min(nice)));
        }
    }
    let nice = best_nice.ok_or(Errno::NoProcess)?;
    Ok((20 - nice) as usize)
}

fn sched_priority_limit(policy_arg: usize, is_max: bool) -> Result<usize, Errno> {
    let policy = policy_arg as u32 as i32;
    match policy {
        1 | 2 => Ok(if is_max { 99 } else { 1 }),
        0 | 3 | 5 | 6 => Ok(0),
        _ => Err(Errno::Invalid),
    }
}

fn sched_rr_get_interval(parent: Pid, pid_arg: usize, tp: usize) -> Result<usize, Errno> {
    if (pid_arg as u32 as i32) < 0 {
        return Err(Errno::Invalid);
    }
    let target = sched_target(parent, pid_arg)?;
    let (policy, _) = super::sched::sched_of(target).ok_or(Errno::NoProcess)?;
    let reg = REGISTRY.lock();
    let space = reg
        .group(parent)
        .and_then(|r| r.space.as_ref())
        .ok_or(Errno::NoProcess)?
        .as_space();
    let mut data = [0u8; 16];
    if policy != super::sched::SCHED_FIFO {
        data[8..16].copy_from_slice(&(crate::config::TICK_MS * 1_000_000).to_ne_bytes());
    }
    crate::mm::user_access::copy_to_user(&space, tp, &data).map_err(|_| Errno::Fault)?;
    Ok(0)
}

fn sched_getaffinity(parent: Pid, pid_arg: usize, len: usize, mask: usize) -> Result<usize, Errno> {
    if len < core::mem::size_of::<usize>() || len % core::mem::size_of::<usize>() != 0 {
        return Err(Errno::Invalid);
    }
    let target = sched_target(parent, pid_arg)?;
    let reg = REGISTRY.lock();
    if reg.thread(target).is_none() {
        return Err(Errno::NoProcess);
    }
    let space = reg
        .group(parent)
        .and_then(|r| r.space.as_ref())
        .ok_or(Errno::NoProcess)?
        .as_space();
    let bits = 1u64.to_ne_bytes();
    crate::mm::user_access::copy_to_user(&space, mask, &bits).map_err(|_| Errno::Fault)?;
    Ok(bits.len())
}

fn sched_setaffinity(parent: Pid, pid_arg: usize, len: usize, mask: usize) -> Result<usize, Errno> {
    let target = sched_target(parent, pid_arg)?;
    let reg = REGISTRY.lock();
    let caller = reg.group(parent).ok_or(Errno::NoProcess)?;
    if reg.thread(target).is_none() {
        return Err(Errno::NoProcess);
    }
    let target_rec = reg.group(target).ok_or(Errno::NoProcess)?;
    if caller.pid != target_rec.pid
        && !caller.creds.has_cap(super::CAP_SYS_NICE)
        && caller.creds.euid != target_rec.creds.euid
        && caller.creds.euid != target_rec.creds.ruid
    {
        return Err(Errno::Perm);
    }
    if len == 0 {
        return Err(Errno::Invalid);
    }
    let space = caller.space.as_ref().ok_or(Errno::NoProcess)?.as_space();
    let n = len.min(8);
    let mut data = [0u8; 8];
    crate::mm::user_access::copy_from_user(&space, mask, &mut data[..n])
        .map_err(|_| Errno::Fault)?;
    if data[0] & 1 == 0 {
        Err(Errno::Invalid)
    } else {
        Ok(0)
    }
}
const CLONE_CHILD_CLEARTID: usize = 0x0020_0000;
const CLONE_CHILD_SETTID: usize = 0x0100_0000;
const CLONE_VM: usize = 0x0000_0100;
const CLONE_FS: usize = 0x0000_0200;
const CLONE_FILES: usize = 0x0000_0400;
const CLONE_SIGHAND: usize = 0x0000_0800;
const CLONE_THREAD: usize = 0x0001_0000;
const CLONE_SYSVSEM: usize = 0x0004_0000;
const CLONE_SETTLS: usize = 0x0008_0000;
const CLONE_PARENT_SETTID: usize = 0x0010_0000;
const CLONE_VFORK: usize = 0x0000_4000;
const CLONE_PARENT: usize = 0x0000_8000;
const CLONE_DETACHED: usize = 0x0040_0000;

/// membarrier(2)：单核架构下通过全局顺序栅栏满足语义，保留按进程注册检查（未注册返回 EPERM）。
fn membarrier_call(pid: Pid, cmd: i32, flags: u32) -> Result<usize, Errno> {
    const CMD_QUERY: i32 = 0;
    const CMD_GLOBAL: i32 = 1 << 0;
    const CMD_GLOBAL_EXPEDITED: i32 = 1 << 1;
    const CMD_REGISTER_GLOBAL_EXPEDITED: i32 = 1 << 2;
    const CMD_PRIVATE_EXPEDITED: i32 = 1 << 3;
    const CMD_REGISTER_PRIVATE_EXPEDITED: i32 = 1 << 4;
    const CMD_PRIVATE_EXPEDITED_SYNC_CORE: i32 = 1 << 5;
    const CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE: i32 = 1 << 6;
    const SUPPORTED: usize = (CMD_GLOBAL
        | CMD_GLOBAL_EXPEDITED
        | CMD_REGISTER_GLOBAL_EXPEDITED
        | CMD_PRIVATE_EXPEDITED
        | CMD_REGISTER_PRIVATE_EXPEDITED
        | CMD_PRIVATE_EXPEDITED_SYNC_CORE
        | CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE) as usize;

    if flags != 0 {
        return Err(Errno::Invalid);
    }
    match cmd {
        CMD_QUERY => Ok(SUPPORTED),
        CMD_GLOBAL | CMD_GLOBAL_EXPEDITED => {
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            Ok(0)
        }
        CMD_REGISTER_GLOBAL_EXPEDITED => Ok(0),
        CMD_REGISTER_PRIVATE_EXPEDITED => {
            let mut reg = REGISTRY.lock();
            let rec = reg.group_mut(pid).ok_or(Errno::NoProcess)?;
            rec.membarrier_registered |= CMD_PRIVATE_EXPEDITED as u32;
            Ok(0)
        }
        CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE => {
            let mut reg = REGISTRY.lock();
            let rec = reg.group_mut(pid).ok_or(Errno::NoProcess)?;
            rec.membarrier_registered |= CMD_PRIVATE_EXPEDITED_SYNC_CORE as u32;
            Ok(0)
        }
        CMD_PRIVATE_EXPEDITED | CMD_PRIVATE_EXPEDITED_SYNC_CORE => {
            let reg = REGISTRY.lock();
            let rec = reg.group(pid).ok_or(Errno::NoProcess)?;
            if rec.membarrier_registered & (cmd as u32) == 0 {
                return Err(Errno::Perm);
            }
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            Ok(0)
        }
        _ => Err(Errno::Invalid),
    }
}

/// clone3(2)：按 Linux `struct clone_args` 校验扩展尺寸与标志组合，复用 `fork_user`/`fork_vfork`/`fork_thread`。
fn clone3_call(
    parent: Pid,
    frame: &TrapFrame,
    args_ptr: usize,
    size: usize,
) -> Result<(Pid, bool), Errno> {
    const CLONE_ARGS_SIZE_VER0: usize = 64;
    const CLONE_ARGS_SIZE_VER2: usize = 88;
    const CLONE_PIDFD: u64 = 0x0000_1000;
    const CLONE_PARENT: u64 = 0x0000_8000;
    const CLONE_NEWNS: u64 = 0x0002_0000;
    const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;

    if size < CLONE_ARGS_SIZE_VER0 {
        return Err(Errno::Invalid);
    }
    if size > 4096 {
        return Err(Errno::TooBig);
    }
    let mut raw = [0u8; CLONE_ARGS_SIZE_VER2];
    {
        let reg = REGISTRY.lock();
        let space = reg
            .group(parent)
            .and_then(|r| r.space.as_ref())
            .ok_or(Errno::NoProcess)?
            .as_space();
        let copy_len = size.min(CLONE_ARGS_SIZE_VER2);
        user_access::copy_from_user(&space, args_ptr, &mut raw[..copy_len])
            .map_err(|_| Errno::Fault)?;
        if size > CLONE_ARGS_SIZE_VER2 {
            let mut tail = [0u8; 256];
            let mut off = CLONE_ARGS_SIZE_VER2;
            while off < size {
                let n = (size - off).min(tail.len());
                let ptr = args_ptr.checked_add(off).ok_or(Errno::Fault)?;
                user_access::copy_from_user(&space, ptr, &mut tail[..n])
                    .map_err(|_| Errno::Fault)?;
                if tail[..n].iter().any(|&b| b != 0) {
                    return Err(Errno::TooBig);
                }
                off += n;
            }
        }
    }
    let rd = |off: usize| -> u64 {
        u64::from_ne_bytes([
            raw[off],
            raw[off + 1],
            raw[off + 2],
            raw[off + 3],
            raw[off + 4],
            raw[off + 5],
            raw[off + 6],
            raw[off + 7],
        ])
    };
    let flags = rd(0);
    let _pidfd = rd(8);
    let child_tid = rd(16) as usize;
    let parent_tid = rd(24) as usize;
    let exit_signal = rd(32);
    let stack = rd(40) as usize;
    let stack_size = rd(48) as usize;
    let tls = rd(56) as usize;
    let set_tid = rd(64);
    let set_tid_size = rd(72);

    // CSIGNAL 位不得放进 clone3 flags；exit_signal 不得超过 64。
    if flags & 0xff != 0 || exit_signal > 64 {
        return Err(Errno::Invalid);
    }
    if flags & (CLONE_THREAD as u64 | CLONE_PARENT) != 0 && exit_signal != 0 {
        return Err(Errno::Invalid);
    }
    if flags & (CLONE_SIGHAND as u64) != 0 && flags & (CLONE_VM as u64) == 0 {
        return Err(Errno::Invalid);
    }
    if flags & (CLONE_THREAD as u64) != 0 && flags & (CLONE_SIGHAND as u64) == 0 {
        return Err(Errno::Invalid);
    }
    if flags & (CLONE_FS as u64) != 0 && flags & CLONE_NEWNS != 0 {
        return Err(Errno::Invalid);
    }
    if flags & CLONE_PIDFD != 0 && flags & (CLONE_THREAD as u64 | CLONE_DETACHED as u64) != 0 {
        return Err(Errno::Invalid);
    }
    if flags & CLONE_INTO_CGROUP != 0 {
        return Err(Errno::NotSupported);
    }
    if (stack == 0) != (stack_size == 0) {
        return Err(Errno::Invalid);
    }
    let child_sp = if stack != 0 {
        stack.checked_add(stack_size).ok_or(Errno::Invalid)?
    } else {
        0
    };
    if set_tid_size > 0 {
        if set_tid_size > 32 {
            return Err(Errno::Invalid);
        }
        if set_tid == 0 {
            return Err(Errno::Fault);
        }
        return Err(Errno::Invalid);
    }
    let want_pidfd = flags & CLONE_PIDFD != 0;
    let pidfd_ptr = _pidfd as usize;
    if want_pidfd {
        let reg = REGISTRY.lock();
        let space = reg
            .group(parent)
            .and_then(|r| r.space.as_ref())
            .ok_or(Errno::NoProcess)?
            .as_space();
        user_access::check_user_range(pidfd_ptr, 4).map_err(|_| Errno::Fault)?;
        let mut probe = [0u8; 4];
        user_access::copy_from_user(&space, pidfd_ptr, &mut probe).map_err(|_| Errno::Fault)?;
        user_access::copy_to_user(&space, pidfd_ptr, &probe).map_err(|_| Errno::Fault)?;
    }
    let flags_usize = usize::try_from(flags & !CLONE_PIDFD).map_err(|_| Errno::Invalid)?;
    if flags_usize & CLONE_THREAD != 0 {
        let tid = fork_thread(
            parent,
            frame,
            flags_usize,
            child_sp,
            parent_tid,
            tls,
            child_tid,
        )?;
        return Ok((tid, false));
    }
    let (child_pid, is_vfork) = fork_clone(
        parent,
        frame,
        flags_usize,
        child_sp,
        parent_tid,
        tls,
        child_tid,
        Some(exit_signal as u8),
    )?;
    if want_pidfd {
        let mut reg = REGISTRY.lock();
        let state = if let Some(target) = reg.records.iter_mut().find(|r| r.pid == child_pid) {
            if let Some(ref existing) = target.pidfd_state {
                existing.clone()
            } else {
                let created =
                    crate::fs::try_arc(super::PidFdState::new(target.pid, target.exit.is_some()))?;
                target.pidfd_state = Some(created.clone());
                created
            }
        } else {
            return Err(Errno::NoProcess);
        };
        let fd = {
            let caller = reg.group_mut(parent).ok_or(Errno::NoProcess)?;
            let fs = caller.fs.as_mut().ok_or(Errno::NoProcess)?;
            fs.open_pidfd(state, false)?
        };
        if let Some(space) = reg.group(parent).and_then(|r| r.space.as_ref()) {
            let _ =
                user_access::copy_to_user(&space.as_space(), pidfd_ptr, &(fd as i32).to_ne_bytes());
        }
    }
    Ok((child_pid, is_vfork))
}

/// 通用 `clone(2)` / `clone3(2)` 进程派生：独立支持 `CLONE_VM`、`CLONE_FILES`、`CLONE_FS`、
/// `CLONE_SIGHAND` 与 `CLONE_VFORK` 任意合法组合，保留父现场并按需挂起父进程。
#[allow(clippy::too_many_arguments)]
fn fork_clone(
    parent: Pid,
    frame: &TrapFrame,
    flags: usize,
    stack: usize,
    parent_tid: usize,
    tls: usize,
    child_tid: usize,
    override_exit_sig: Option<u8>,
) -> Result<(usize, bool), Errno> {
    let allowed_flags = CLONE_VM
        | CLONE_FS
        | CLONE_FILES
        | CLONE_SIGHAND
        | CLONE_VFORK
        | CLONE_PARENT
        | CLONE_SYSVSEM
        | CLONE_SETTLS
        | CLONE_PARENT_SETTID
        | CLONE_CHILD_CLEARTID
        | CLONE_DETACHED
        | CLONE_CHILD_SETTID;
    let exit_sig = match override_exit_sig {
        Some(sig) => {
            if flags & !allowed_flags != 0 || sig > 64 {
                return Err(Errno::Invalid);
            }
            sig
        }
        None => {
            if flags & !(0xff | allowed_flags) != 0 {
                return Err(Errno::Invalid);
            }
            let sig = (flags & 0xff) as u8;
            if sig > 64 {
                return Err(Errno::Invalid);
            }
            sig
        }
    };
    if flags & CLONE_SIGHAND != 0 && flags & CLONE_VM == 0 {
        return Err(Errno::Invalid);
    }
    let share_vm = flags & CLONE_VM != 0;
    let share_files = flags & CLONE_FILES != 0;
    let share_fs = flags & CLONE_FS != 0;
    let share_sighand = flags & CLONE_SIGHAND != 0;
    let share_parent = flags & CLONE_PARENT != 0;
    let is_vfork = flags & CLONE_VFORK != 0;
    if flags & CLONE_PARENT_SETTID != 0 {
        let reg = REGISTRY.lock();
        let space = reg
            .group(parent)
            .and_then(|r| r.space.as_ref())
            .ok_or(Errno::NoProcess)?
            .as_space();
        user_access::check_user_range(parent_tid, 4).map_err(|_| Errno::Fault)?;
        let mut probe = [0u8; 4];
        user_access::copy_from_user(&space, parent_tid, &mut probe).map_err(|_| Errno::Fault)?;
    }
    let (local_space, creds) = {
        let mut reg = REGISTRY.lock();
        let nproc_exceeded = {
            let source = reg.group(parent).ok_or(Errno::NoProcess)?;
            !source.creds.has_cap(super::CAP_SYS_ADMIN)
                && !source.creds.has_cap(super::CAP_SYS_RESOURCE)
                && (reg.count_tasks_for_ruid(source.creds.ruid) as u64) >= source.rlimits[6][0]
        };
        if nproc_exceeded {
            return Err(Errno::Again);
        }
        let source = reg.group_mut(parent).ok_or(Errno::NoProcess)?;
        let creds = source.creds.try_clone().map_err(|_| Errno::NoMem)?;
        let local_space = if share_vm {
            source.space.as_ref().ok_or(Errno::NoProcess)?.clone()
        } else {
            let copied = source
                .space
                .as_ref()
                .ok_or(Errno::NoProcess)?
                .as_space()
                .deep_copy()
                .map_err(|_| Errno::NoMem)?;
            crate::mm::address_space::LocalSpace::try_new(copied).map_err(|_| Errno::NoMem)?
        };
        (local_space, creds)
    };
    let fs = {
        let reg = REGISTRY.lock();
        reg.group(parent)
            .and_then(|r| r.fs.as_ref())
            .ok_or(Errno::NoProcess)?
            .clone_with(share_files, share_fs)?
    };
    // 两架构 TrapFrame 的 Copy 派生不同，Clone 是共同接口。
    #[allow(clippy::clone_on_copy)]
    let mut child_frame = frame.clone();
    polyhal_trap::trap::save_user_fp(&mut child_frame);
    child_frame.syscall_ok();
    child_frame[TrapFrameArgs::RET] = 0;
    if stack != 0 {
        child_frame[TrapFrameArgs::SP] = stack;
    }
    if flags & CLONE_SETTLS != 0 {
        child_frame[TrapFrameArgs::TLS] = tls;
    }
    let pid = super::registry::alloc_pid().ok_or(Errno::Again)?;
    let (policy, priority, nice, sched_flags, sched_dl) =
        super::sched::attrs_ext_of(parent).ok_or(Errno::NoProcess)?;
    // CLONE_CHILD_SETTID：在子进程地址空间写入其 tid。
    if flags & CLONE_CHILD_SETTID != 0 && child_tid != 0 {
        // 写入经 user_access 完成，目标是子进程自身的用户内存；地址来自
        // 父进程参数，子进程尚未运行，无并发访问。
        let _ = crate::mm::user_access::copy_to_user(
            &local_space.as_space(),
            child_tid,
            &(pid as u32).to_ne_bytes(),
        );
    }
    let mut task = Task::new_user(pid, pid, "child", child_frame).map_err(|_| Errno::NoMem)?;
    if sched_flags & 1 != 0 {
        // SCHED_FLAG_RESET_ON_FORK：子进程重置为 SCHED_OTHER 并清零标志。
        task.policy = 0;
        task.priority = 0;
        task.nice = nice.max(0);
        task.sched_flags = 0;
        task.sched_dl = [0; 3];
    } else {
        task.policy = policy;
        task.priority = priority;
        task.nice = nice;
        task.sched_flags = sched_flags;
        task.sched_dl = sched_dl;
    }
    let task = Box::try_new(task).map_err(|_| Errno::NoMem)?;
    super::registry::reserve().map_err(|_| Errno::NoMem)?;
    sched::reserve_task().map_err(|_| Errno::NoMem)?;
    super::proc_table_reserve().map_err(|_| Errno::NoMem)?;
    super::registry::register(pid, "child", Some(local_space));
    {
        let mut locked = REGISTRY.lock();
        let reg = &mut *locked;
        // 先取父子记录下标，再以 split_at_mut 就地 fork_from。
        let parent_index = reg.group_index(parent);
        let child_index = reg.records.iter().position(|r| r.pid == pid);
        if let (Some(pi), Some(ci)) = (parent_index, child_index) {
            debug_assert_ne!(pi, ci, "fork parent and child share a record");
            match pi.cmp(&ci) {
                core::cmp::Ordering::Less => {
                    let (head, tail) = reg.records.split_at_mut(ci);
                    if share_sighand {
                        tail[0].signal.share_from(&head[pi].signal);
                    } else {
                        tail[0].signal.fork_from(&head[pi].signal);
                    }
                }
                core::cmp::Ordering::Greater => {
                    let (head, tail) = reg.records.split_at_mut(pi);
                    if share_sighand {
                        head[ci].signal.share_from(&tail[0].signal);
                    } else {
                        head[ci].signal.fork_from(&tail[0].signal);
                    }
                }
                core::cmp::Ordering::Equal => {}
            }
            let (
                grandparent,
                pgid,
                sid,
                ctty,
                rlimits,
                dumpable,
                keepcaps,
                thp_disable,
                cap_bset,
                securebits,
                membarrier_registered,
                ioprio,
                personality,
                parent_keyring,
            ) = {
                let p = &reg.records[pi];
                (
                    p.parent,
                    p.pgid,
                    p.sid,
                    p.ctty,
                    p.rlimits,
                    p.dumpable,
                    p.keepcaps,
                    p.thp_disable,
                    p.cap_bset,
                    p.securebits,
                    p.membarrier_registered,
                    p.ioprio,
                    p.personality,
                    p.keyring,
                )
            };
            // 子进程继承备用栈，pending/info 清零；child_subreaper 按 prctl(2) 在 fork 时清零。
            let child_parent = if share_parent && grandparent != 0 {
                grandparent
            } else {
                parent
            };
            let child = &mut reg.records[ci];
            child.parent = child_parent;
            child.fs = Some(fs);
            child.pgid = pgid;
            child.sid = sid;
            child.ctty = ctty;
            child.creds = creds;
            child.rlimits = rlimits;
            child.dumpable = dumpable;
            child.keepcaps = keepcaps;
            child.child_subreaper = false;
            child.thp_disable = thp_disable;
            child.cap_bset = cap_bset;
            child.securebits = securebits;
            child.exit_signal = exit_sig;
            child.membarrier_registered = membarrier_registered;
            child.ioprio = ioprio;
            child.personality = personality;
            child.keyring = super::keyring::ProcessKeyrings {
                process_keyring: 0,
                session_keyring: parent_keyring.session_keyring,
                auth_key: 0,
                reqkey_defl: parent_keyring.reqkey_defl,
            };
        }
        let parent_thread = reg.threads.iter().position(|t| t.tid == parent);
        let child_thread = reg.threads.iter().position(|t| t.tid == pid);
        let mut child_comm = super::comm_from_bytes(b"child");
        let mut child_nnp = false;
        let mut child_slack = super::DEFAULT_TIMER_SLACK_NS;
        if let (Some(pi), Some(ci)) = (parent_thread, child_thread) {
            match pi.cmp(&ci) {
                core::cmp::Ordering::Less => {
                    let (head, tail) = reg.threads.split_at_mut(ci);
                    if share_vm {
                        tail[0].signal.clone_thread_from(&head[pi].signal);
                    } else {
                        tail[0].signal.fork_from(&head[pi].signal);
                    }
                }
                core::cmp::Ordering::Greater => {
                    let (head, tail) = reg.threads.split_at_mut(pi);
                    if share_vm {
                        head[ci].signal.clone_thread_from(&tail[0].signal);
                    } else {
                        head[ci].signal.fork_from(&tail[0].signal);
                    }
                }
                core::cmp::Ordering::Equal => {}
            }
            let (comm, timer_slack_ns, no_new_privs) = {
                let pt = &reg.threads[pi];
                (pt.comm, pt.timer_slack_ns, pt.no_new_privs)
            };
            // pdeath_signal 按 prctl(2) 在 fork 时清零；comm/no_new_privs 继承；
            // timer_slack_ns 与 default_timer_slack_ns 按 Linux fork 规则均取父当前值。
            let ct = &mut reg.threads[ci];
            ct.comm = comm;
            ct.pdeath_signal = 0;
            ct.timer_slack_ns = timer_slack_ns;
            ct.default_timer_slack_ns = timer_slack_ns;
            ct.no_new_privs = no_new_privs;
            child_comm = comm;
            child_nnp = no_new_privs;
            child_slack = timer_slack_ns;
        }
        let child_ppid = reg.group(pid).map_or(parent, |r| r.parent);
        super::proc_table_push(pid, "child", child_ppid, true);
        super::proc_table_set_comm(pid, child_comm);
        super::proc_table_set_no_new_privs(pid, child_nnp);
        super::proc_table_set_timer_slack(pid, child_slack);
    }
    let inherited_session_kr = {
        let mut locked = REGISTRY.lock();
        let reg = &mut *locked;
        proc_sync_holding(&reg.records, pid);
        super::proc_sync_stats_holding(reg, pid);
        if flags & CLONE_CHILD_CLEARTID != 0 && child_tid != 0 {
            if let Some(thread) = reg.thread_mut(pid) {
                thread.clear_child_tid = child_tid;
            }
        }
        if flags & CLONE_PARENT_SETTID != 0 && parent_tid != 0 {
            if let Some(space) = reg.group(parent).and_then(|r| r.space.as_ref()) {
                let _ = crate::mm::user_access::copy_to_user(
                    &space.as_space(),
                    parent_tid,
                    &(pid as u32).to_ne_bytes(),
                );
            }
        }
        reg.group(pid).map_or(0, |r| r.keyring.session_keyring)
    };
    super::keyring::inc_session_ref(inherited_session_kr);
    sched::enqueue_front(task);
    Ok((pid, is_vfork))
}

/// 创建共享地址空间与文件表的新线程：退出信号必须为 0，必须同时带 CLONE_THREAD、
/// CLONE_SIGHAND 与 CLONE_VM；另接受 CLONE_FS、CLONE_FILES、CLONE_SYSVSEM、
/// CLONE_SETTLS 与三个 tid 标志，CLONE_DETACHED 按 Linux 忽略。
fn fork_thread(
    parent: Pid,
    frame: &TrapFrame,
    flags: usize,
    stack: usize,
    ptid: usize,
    tls: usize,
    child_tid: usize,
) -> Result<usize, Errno> {
    let allowed = CLONE_VM
        | CLONE_FS
        | CLONE_FILES
        | CLONE_SIGHAND
        | CLONE_PARENT
        | CLONE_THREAD
        | CLONE_SYSVSEM
        | CLONE_SETTLS
        | CLONE_PARENT_SETTID
        | CLONE_CHILD_CLEARTID
        | CLONE_DETACHED
        | CLONE_CHILD_SETTID;
    // Linux clone(2) 在 CLONE_THREAD 下忽略低 8 位 CSIGNAL（clone3 已在入口校验 exit_signal == 0）。
    if flags & (CLONE_SIGHAND | CLONE_VM) != (CLONE_SIGHAND | CLONE_VM)
        || (flags & !0xff) & !allowed != 0
    {
        return Err(Errno::Invalid);
    }
    let tgid = {
        let reg = REGISTRY.lock();
        let source = reg.group(parent).ok_or(Errno::NoProcess)?;
        if !source.creds.has_cap(super::CAP_SYS_ADMIN)
            && !source.creds.has_cap(super::CAP_SYS_RESOURCE)
            && (reg.count_tasks_for_ruid(source.creds.ruid) as u64) >= source.rlimits[6][0]
        {
            return Err(Errno::Again);
        }
        reg.thread(parent).map_or(parent, |t| t.tgid)
    };
    let mut child_frame = TrapFrame::new();
    child_frame.clone_from(frame);
    polyhal_trap::trap::save_user_fp(&mut child_frame);
    child_frame.syscall_ok();
    child_frame[TrapFrameArgs::RET] = 0;
    if stack != 0 {
        child_frame[TrapFrameArgs::SP] = stack;
    }
    if flags & CLONE_SETTLS != 0 {
        child_frame[TrapFrameArgs::TLS] = tls;
    }
    let tid = super::registry::alloc_pid().ok_or(Errno::Again)?;
    let (policy, priority, nice, sched_flags, sched_dl) =
        super::sched::attrs_ext_of(parent).ok_or(Errno::NoProcess)?;
    let mut task = Task::new_user(tid, tgid, "thread", child_frame).map_err(|_| Errno::NoMem)?;
    if sched_flags & 1 != 0 {
        task.policy = 0;
        task.priority = 0;
        task.nice = nice.max(0);
        task.sched_flags = 0;
        task.sched_dl = [0; 3];
    } else {
        task.policy = policy;
        task.priority = priority;
        task.nice = nice;
        task.sched_flags = sched_flags;
        task.sched_dl = sched_dl;
    }
    let task = Box::try_new(task).map_err(|_| Errno::NoMem)?;
    super::registry::reserve().map_err(|_| Errno::NoMem)?;
    sched::reserve_task().map_err(|_| Errno::NoMem)?;
    {
        let mut locked = REGISTRY.lock();
        super::registry::register_thread(&mut locked, tid, tgid, parent);
    }
    if flags & CLONE_PARENT_SETTID != 0 {
        let copied = {
            let reg = REGISTRY.lock();
            reg.group(parent)
                .and_then(|r| r.space.as_ref())
                .is_some_and(|s| {
                    crate::mm::user_access::copy_to_user(
                        &s.as_space(),
                        ptid,
                        &(tid as u32).to_ne_bytes(),
                    )
                    .is_ok()
                })
        };
        if !copied {
            REGISTRY.lock().remove_thread(tid);
            return Err(Errno::Fault);
        }
    }
    if flags & (CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID) != 0 && child_tid != 0 {
        let mut locked = REGISTRY.lock();
        if flags & CLONE_CHILD_SETTID != 0 {
            if let Some(space) = locked.group(parent).and_then(|r| r.space.as_ref()) {
                let _ = crate::mm::user_access::copy_to_user(
                    &space.as_space(),
                    child_tid,
                    &(tid as u32).to_ne_bytes(),
                );
            }
        }
        if flags & CLONE_CHILD_CLEARTID != 0 {
            if let Some(thread) = locked.thread_mut(tid) {
                thread.clear_child_tid = child_tid;
            }
        }
    }
    sched::enqueue(task);
    Ok(tid)
}

/// process_vm_readv(2) / process_vm_writev(2)：在调用者与目标进程地址空间间逐页搬运 iovec 数据。
fn process_vm_rw(parent: Pid, args: [usize; 6], is_write: bool) -> Result<usize, Errno> {
    const MAX_IOV: usize = 1024;
    let raw_pid = args[0] as u32 as i32;
    let local_iov_ptr = args[1];
    let liovcnt = args[2];
    let remote_iov_ptr = args[3];
    let riovcnt = args[4];
    let flags = args[5];

    if flags != 0 || liovcnt > MAX_IOV || riovcnt > MAX_IOV {
        return Err(Errno::Invalid);
    }

    let reg = REGISTRY.lock();
    let caller_idx = reg.group_index(parent).ok_or(Errno::NoProcess)?;
    let caller_local = reg.records[caller_idx]
        .space
        .as_ref()
        .ok_or(Errno::NoProcess)?;
    let caller_space = caller_local.as_space();

    let import_iov = |ptr: usize,
                      count: usize|
     -> Result<(alloc::vec::Vec<(usize, usize)>, usize), Errno> {
        if count == 0 {
            return Ok((alloc::vec::Vec::new(), 0));
        }
        if ptr == 0 {
            return Err(Errno::Fault);
        }
        let mut out = alloc::vec::Vec::new();
        out.try_reserve_exact(count).map_err(|_| Errno::NoMem)?;
        let mut total = 0usize;
        for i in 0..count {
            let mut raw = [0u8; 16];
            let p = ptr.checked_add(i * 16).ok_or(Errno::Fault)?;
            user_access::copy_from_user(&caller_space, p, &mut raw).map_err(|_| Errno::Fault)?;
            let base = usize::from_ne_bytes(raw[0..8].try_into().unwrap_or([0; 8]));
            let len = usize::from_ne_bytes(raw[8..16].try_into().unwrap_or([0; 8]));
            total = total
                .checked_add(len)
                .filter(|n| *n <= isize::MAX as usize)
                .ok_or(Errno::Invalid)?;
            out.push((base, len));
        }
        Ok((out, total))
    };

    let (local_iovs, local_total) = import_iov(local_iov_ptr, liovcnt)?;
    let (remote_iovs, remote_total) = import_iov(remote_iov_ptr, riovcnt)?;

    if raw_pid <= 0 {
        return Err(Errno::NoProcess);
    }
    let target_idx = reg
        .group_index(raw_pid as usize)
        .filter(|&i| reg.records[i].exit.is_none() && reg.records[i].space.is_some())
        .ok_or(Errno::NoProcess)?;

    if target_idx != caller_idx {
        let c = &reg.records[caller_idx].creds;
        let t = &reg.records[target_idx].creds;
        let allowed = c.euid == 0
            || (reg.records[target_idx].dumpable != 0
                && c.ruid == t.ruid
                && c.ruid == t.euid
                && c.ruid == t.suid
                && c.rgid == t.rgid
                && c.rgid == t.egid
                && c.rgid == t.sgid);
        if !allowed {
            return Err(Errno::Perm);
        }
    }

    if local_total == 0 || remote_total == 0 {
        return Ok(0);
    }

    let target_local = reg.records[target_idx]
        .space
        .as_ref()
        .ok_or(Errno::NoProcess)?;
    let target_guard = if caller_local.ptr_eq(target_local) {
        None
    } else {
        Some(target_local.as_space())
    };
    let target_space: &crate::mm::address_space::UserAddressSpace =
        target_guard.as_deref().unwrap_or(&caller_space);

    let mut scratch = [0u8; 4096];
    let mut li = 0usize;
    let mut loff = 0usize;
    let mut ri = 0usize;
    let mut roff = 0usize;
    let mut done = 0usize;

    while li < local_iovs.len() && ri < remote_iovs.len() {
        let (lbase, llen) = local_iovs[li];
        if loff >= llen {
            li += 1;
            loff = 0;
            continue;
        }
        let (rbase, rlen) = remote_iovs[ri];
        if roff >= rlen {
            ri += 1;
            roff = 0;
            continue;
        }
        let Some(laddr) = lbase.checked_add(loff) else {
            return if done > 0 {
                Ok(done)
            } else {
                Err(Errno::Fault)
            };
        };
        let Some(raddr) = rbase.checked_add(roff) else {
            return if done > 0 {
                Ok(done)
            } else {
                Err(Errno::Fault)
            };
        };
        if laddr == 0 || raddr == 0 {
            return if done > 0 {
                Ok(done)
            } else {
                Err(Errno::Fault)
            };
        }
        let lpage = 4096 - (laddr % 4096);
        let rpage = 4096 - (raddr % 4096);
        let chunk = (llen - loff)
            .min(rlen - roff)
            .min(lpage)
            .min(rpage)
            .min(scratch.len());
        let step_ok = if is_write {
            user_access::copy_from_user(&caller_space, laddr, &mut scratch[..chunk]).is_ok()
                && user_access::copy_to_user(target_space, raddr, &scratch[..chunk]).is_ok()
        } else {
            user_access::copy_from_user(target_space, raddr, &mut scratch[..chunk]).is_ok()
                && user_access::copy_to_user(&caller_space, laddr, &scratch[..chunk]).is_ok()
        };
        if !step_ok {
            return if done > 0 {
                Ok(done)
            } else {
                Err(Errno::Fault)
            };
        }
        loff += chunk;
        roff += chunk;
        done += chunk;
    }
    Ok(done)
}

/// sched_getattr(2)：读取目标任务的扩展调度属性（支持 VER0 48 字节与 VER1 56 字节布局）。
fn sched_getattr(parent: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    const SCHED_ATTR_SIZE_VER0: u32 = 48;
    const SCHED_ATTR_SIZE_VER1: usize = 56;
    let pid = args[0] as u32 as i32;
    let attr_ptr = args[1];
    let size = args[2] as u32;
    let flags = args[3] as u32;
    if attr_ptr == 0 || pid < 0 || !(SCHED_ATTR_SIZE_VER0..=4096).contains(&size) || flags != 0 {
        return Err(Errno::Invalid);
    }
    let target = if pid == 0 { parent } else { pid as usize };
    let (policy, priority, nice, sched_flags, dl) =
        super::sched::attrs_ext_of(target).ok_or(Errno::NoProcess)?;
    let copy_len = (size as usize).min(SCHED_ATTR_SIZE_VER1);
    let mut out = [0u8; SCHED_ATTR_SIZE_VER1];
    out[0..4].copy_from_slice(&(copy_len as u32).to_ne_bytes());
    out[4..8].copy_from_slice(&(policy as u32).to_ne_bytes());
    out[8..16].copy_from_slice(&sched_flags.to_ne_bytes());
    out[16..20].copy_from_slice(&nice.to_ne_bytes());
    out[20..24].copy_from_slice(&(priority as u32).to_ne_bytes());
    out[24..32].copy_from_slice(&dl[0].to_ne_bytes());
    out[32..40].copy_from_slice(&dl[1].to_ne_bytes());
    out[40..48].copy_from_slice(&dl[2].to_ne_bytes());
    let reg = REGISTRY.lock();
    let space = reg
        .group(parent)
        .and_then(|r| r.space.as_ref())
        .ok_or(Errno::NoProcess)?
        .as_space();
    user_access::copy_to_user(&space, attr_ptr, &out[..copy_len]).map_err(|_| Errno::Fault)?;
    Ok(0)
}

/// sched_setattr(2)：设置目标任务的调度策略、优先级、谦让值与标志位（含 SCHED_DEADLINE 参数校验）。
fn sched_setattr(parent: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    const SCHED_ATTR_SIZE_VER0: usize = 48;
    const SCHED_ATTR_SIZE_VER1: usize = 56;
    const SCHED_FLAG_KEEP_POLICY: u64 = 0x08;
    const SCHED_FLAG_KEEP_PARAMS: u64 = 0x10;
    const SCHED_FLAG_ALL: u64 = 0x7f;

    let pid = args[0] as u32 as i32;
    let attr_ptr = args[1];
    let flags = args[2] as u32;
    if attr_ptr == 0 || pid < 0 || flags != 0 {
        return Err(Errno::Invalid);
    }

    let mut raw = [0u8; SCHED_ATTR_SIZE_VER1];
    {
        let reg = REGISTRY.lock();
        let space = reg
            .group(parent)
            .and_then(|r| r.space.as_ref())
            .ok_or(Errno::NoProcess)?
            .as_space();
        let mut size_raw = [0u8; 4];
        user_access::copy_from_user(&space, attr_ptr, &mut size_raw).map_err(|_| Errno::Fault)?;
        let declared = u32::from_ne_bytes(size_raw) as usize;
        let eff_size = if declared == 0 {
            SCHED_ATTR_SIZE_VER0
        } else {
            declared
        };
        if !(SCHED_ATTR_SIZE_VER0..=4096).contains(&eff_size) {
            return Err(Errno::Invalid);
        }
        let read_len = eff_size.min(SCHED_ATTR_SIZE_VER1);
        user_access::copy_from_user(&space, attr_ptr, &mut raw[..read_len])
            .map_err(|_| Errno::Fault)?;
        if eff_size > SCHED_ATTR_SIZE_VER1 {
            let mut tail = [0u8; 64];
            let mut off = SCHED_ATTR_SIZE_VER1;
            while off < eff_size {
                let n = (eff_size - off).min(tail.len());
                user_access::copy_from_user(&space, attr_ptr + off, &mut tail[..n])
                    .map_err(|_| Errno::Fault)?;
                if tail[..n].iter().any(|&b| b != 0) {
                    let _ = user_access::copy_to_user(
                        &space,
                        attr_ptr,
                        &(SCHED_ATTR_SIZE_VER1 as u32).to_ne_bytes(),
                    );
                    return Err(Errno::TooBig);
                }
                off += n;
            }
        }
    }

    let target = if pid == 0 { parent } else { pid as usize };
    let (cur_policy, cur_prio, cur_nice, _, cur_dl) =
        super::sched::attrs_ext_of(target).ok_or(Errno::NoProcess)?;

    let mut policy = u32::from_ne_bytes(raw[4..8].try_into().unwrap_or([0; 4])) as i32;
    let sched_flags = u64::from_ne_bytes(raw[8..16].try_into().unwrap_or([0; 8]));
    let mut nice = i32::from_ne_bytes(raw[16..20].try_into().unwrap_or([0; 4]));
    let mut priority = u32::from_ne_bytes(raw[20..24].try_into().unwrap_or([0; 4])) as i32;
    let mut runtime = u64::from_ne_bytes(raw[24..32].try_into().unwrap_or([0; 8]));
    let mut deadline = u64::from_ne_bytes(raw[32..40].try_into().unwrap_or([0; 8]));
    let mut period = u64::from_ne_bytes(raw[40..48].try_into().unwrap_or([0; 8]));

    if sched_flags & !SCHED_FLAG_ALL != 0 {
        return Err(Errno::Invalid);
    }
    if sched_flags & SCHED_FLAG_KEEP_POLICY != 0 {
        policy = cur_policy as i32;
    }
    if sched_flags & SCHED_FLAG_KEEP_PARAMS != 0 {
        nice = cur_nice;
        priority = cur_prio;
        runtime = cur_dl[0];
        deadline = cur_dl[1];
        period = cur_dl[2];
    }

    match policy {
        0 | 3 => {
            if priority != 0 || !(-20..=19).contains(&nice) {
                return Err(Errno::Invalid);
            }
            runtime = 0;
            deadline = 0;
            period = 0;
        }
        5 => {
            if priority != 0 {
                return Err(Errno::Invalid);
            }
            nice = cur_nice;
            runtime = 0;
            deadline = 0;
            period = 0;
        }
        1 | 2 => {
            if !(1..=99).contains(&priority) {
                return Err(Errno::Invalid);
            }
            nice = cur_nice;
            runtime = 0;
            deadline = 0;
            period = 0;
        }
        6 => {
            if priority != 0 {
                return Err(Errno::Invalid);
            }
            if period == 0 {
                period = deadline;
            }
            if runtime == 0 || deadline == 0 || runtime > deadline || deadline > period {
                return Err(Errno::Invalid);
            }
            nice = cur_nice;
        }
        _ => return Err(Errno::Invalid),
    }

    check_sched_rlimits(parent, target, policy, priority, cur_nice, nice, false)?;
    let stored_flags = sched_flags & !(SCHED_FLAG_KEEP_POLICY | SCHED_FLAG_KEEP_PARAMS);
    if super::sched::set_sched_attr(
        target,
        policy as u8,
        priority,
        nice,
        stored_flags,
        [runtime, deadline, period],
    ) {
        Ok(0)
    } else {
        Err(Errno::NoProcess)
    }
}

/// rt_tgsigqueueinfo(2)：向指定线程组内的指定线程投递携带 siginfo 的信号。
fn tgsigqueueinfo(parent: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    let tgid = args[0] as u32 as i32;
    let tid = args[1] as u32 as i32;
    let sig = args[2] as u32;
    let uinfo_ptr = args[3];
    if tgid <= 0 || tid <= 0 {
        return Err(Errno::Invalid);
    }
    let mut raw = [0u8; 128];
    let (sender_tgid, copied) = {
        let reg = REGISTRY.lock();
        let stgid = reg.group(parent).map_or(parent, |r| r.pid);
        let ok = reg
            .group(parent)
            .and_then(|r| r.space.as_ref())
            .is_some_and(|s| {
                user_access::copy_from_user(&s.as_space(), uinfo_ptr, &mut raw).is_ok()
            });
        (stgid, ok)
    };
    if !copied {
        return Err(Errno::Fault);
    }
    if sig > 64 {
        return Err(Errno::Invalid);
    }
    let code = i32::from_ne_bytes(raw[8..12].try_into().unwrap_or([0; 4]));
    if (code >= 0 || code == SI_TKILL) && tgid != sender_tgid as i32 {
        return Err(Errno::Perm);
    }
    let mut locked = REGISTRY.lock();
    let reg = &mut *locked;
    let (caller_tgid, caller_sid, caller_ruid, caller_euid, caller_cap_kill) = {
        let caller = reg.group(parent).ok_or(Errno::NoProcess)?;
        (
            caller.pid,
            caller.sid,
            caller.creds.ruid,
            caller.creds.euid,
            caller.creds.has_cap(super::CAP_KILL),
        )
    };
    let Some(t_idx) = reg
        .threads
        .iter()
        .position(|t| t.tid == tid as usize && t.tgid == tgid as usize)
    else {
        return Err(Errno::NoProcess);
    };
    let Some(g_idx) = reg
        .records
        .iter()
        .position(|r| r.pid == tgid as usize && r.exit.is_none())
    else {
        return Err(Errno::NoProcess);
    };
    if !can_send_signal(
        caller_tgid,
        caller_sid,
        caller_ruid,
        caller_euid,
        caller_cap_kill,
        &reg.records[g_idx],
        sig,
    ) {
        return Err(Errno::Perm);
    }
    if sig == 0 {
        return Ok(0);
    }
    let slot = SigInfoSlot {
        code,
        errno: i32::from_ne_bytes(raw[4..8].try_into().unwrap_or([0; 4])),
        pid: u32::from_ne_bytes(raw[16..20].try_into().unwrap_or([0; 4])),
        uid: u32::from_ne_bytes(raw[20..24].try_into().unwrap_or([0; 4])),
        addr: usize::from_ne_bytes(raw[24..32].try_into().unwrap_or([0; 8])),
        ..Default::default()
    };
    let current_total = reg.group_pending_count(tgid as usize);
    let limit = reg.records[g_idx].rlimits[11][0].min(usize::MAX as u64) as usize;
    super::deliver_jobctl_side_effects(reg, g_idx, sig as u8);
    let group = &reg.records[g_idx];
    let thread = &mut reg.threads[t_idx];
    super::signal::try_generate_thread(
        &group.signal,
        &mut thread.signal,
        sig as u8,
        slot,
        current_total,
        limit,
    )?;
    Ok(0)
}

/// ioprio_set(2)：按 PROCESS / PGRP / USER 设置进程 I/O 优先级。
fn ioprio_set(parent: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    const IOPRIO_WHO_PROCESS: i32 = 1;
    const IOPRIO_WHO_PGRP: i32 = 2;
    const IOPRIO_WHO_USER: i32 = 3;
    let which = args[0] as u32 as i32;
    let who = args[1] as u32 as i32;
    let raw_prio = args[2] as u32 as i32;
    if !(0..=0xffff).contains(&raw_prio) {
        return Err(Errno::Invalid);
    }
    let prio = raw_prio as u16;
    let class = prio >> 13;
    let data = prio & 0x1fff;
    let mut reg = REGISTRY.lock();
    let caller_idx = reg.group_index(parent).ok_or(Errno::NoProcess)?;
    let caller_tgid = reg.records[caller_idx].pid;
    let caller_pgid = reg.records[caller_idx].pgid;
    let caller_ruid = reg.records[caller_idx].creds.ruid;
    let has_admin = reg.records[caller_idx].creds.has_cap(super::CAP_SYS_ADMIN)
        || reg.records[caller_idx].creds.euid == 0;
    match class {
        0 => {
            if data != 0 {
                return Err(Errno::Invalid);
            }
        }
        1 => {
            if data >= 8 {
                return Err(Errno::Invalid);
            }
            if !has_admin {
                return Err(Errno::Perm);
            }
        }
        2 | 3 => {
            if data >= 8 {
                return Err(Errno::Invalid);
            }
        }
        _ => return Err(Errno::Invalid),
    }

    let mut hits = 0usize;
    match which {
        IOPRIO_WHO_PROCESS => {
            if who < 0 {
                return Err(Errno::NoProcess);
            }
            let target = if who == 0 { caller_tgid } else { who as usize };
            let Some(t_idx) = reg
                .group_index(target)
                .filter(|&i| reg.records[i].exit.is_none())
            else {
                return Err(Errno::NoProcess);
            };
            if t_idx != caller_idx && !has_admin && reg.records[t_idx].creds.ruid != caller_ruid {
                return Err(Errno::Perm);
            }
            reg.records[t_idx].ioprio = prio;
            hits = 1;
        }
        IOPRIO_WHO_PGRP => {
            if who < 0 {
                return Err(Errno::NoProcess);
            }
            let target_pgid = if who == 0 { caller_pgid } else { who as usize };
            for rec in reg.records.iter_mut().filter(|r| r.exit.is_none()) {
                if rec.pgid == target_pgid {
                    if rec.pid != caller_tgid && !has_admin && rec.creds.ruid != caller_ruid {
                        return Err(Errno::Perm);
                    }
                    rec.ioprio = prio;
                    hits += 1;
                }
            }
        }
        IOPRIO_WHO_USER => {
            let target_uid = if who == 0 { caller_ruid } else { who as u32 };
            for rec in reg.records.iter_mut().filter(|r| r.exit.is_none()) {
                if rec.creds.ruid == target_uid {
                    if rec.pid != caller_tgid && !has_admin && rec.creds.ruid != caller_ruid {
                        return Err(Errno::Perm);
                    }
                    rec.ioprio = prio;
                    hits += 1;
                }
            }
        }
        _ => return Err(Errno::Invalid),
    }
    if hits == 0 {
        Err(Errno::NoProcess)
    } else {
        Ok(0)
    }
}

/// ioprio_get(2)：按 PROCESS / PGRP / USER 查询匹配进程的最高 I/O 优先级。
fn ioprio_get(parent: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    const IOPRIO_WHO_PROCESS: i32 = 1;
    const IOPRIO_WHO_PGRP: i32 = 2;
    const IOPRIO_WHO_USER: i32 = 3;
    let which = args[0] as u32 as i32;
    let who = args[1] as u32 as i32;
    let reg = REGISTRY.lock();
    let caller_idx = reg.group_index(parent).ok_or(Errno::NoProcess)?;
    let caller_tgid = reg.records[caller_idx].pid;
    let caller_pgid = reg.records[caller_idx].pgid;
    let caller_ruid = reg.records[caller_idx].creds.ruid;

    let best_of = |cur: Option<u16>, next: u16| -> Option<u16> {
        match cur {
            None => Some(next),
            Some(0) => Some(next),
            Some(c) if next == 0 => Some(c),
            Some(c) => Some(c.min(next)),
        }
    };

    let mut best: Option<u16> = None;
    match which {
        IOPRIO_WHO_PROCESS => {
            if who < 0 {
                return Err(Errno::NoProcess);
            }
            let target = if who == 0 { caller_tgid } else { who as usize };
            let idx = reg
                .group_index(target)
                .filter(|&i| reg.records[i].exit.is_none())
                .ok_or(Errno::NoProcess)?;
            best = Some(reg.records[idx].ioprio);
        }
        IOPRIO_WHO_PGRP => {
            if who < 0 {
                return Err(Errno::NoProcess);
            }
            let target_pgid = if who == 0 { caller_pgid } else { who as usize };
            for rec in reg.records.iter().filter(|r| r.exit.is_none()) {
                if rec.pgid == target_pgid {
                    best = best_of(best, rec.ioprio);
                }
            }
        }
        IOPRIO_WHO_USER => {
            let target_uid = if who == 0 { caller_ruid } else { who as u32 };
            for rec in reg.records.iter().filter(|r| r.exit.is_none()) {
                if rec.creds.ruid == target_uid {
                    best = best_of(best, rec.ioprio);
                }
            }
        }
        _ => return Err(Errno::Invalid),
    }
    best.map(|p| p as usize).ok_or(Errno::NoProcess)
}

/// personality(2)：查询（0xffffffff）或设置当前进程执行域并返回旧值。
fn personality_call(parent: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    let persona = args[0] as u32;
    let mut reg = REGISTRY.lock();
    let rec = reg.group_mut(parent).ok_or(Errno::NoProcess)?;
    let old = rec.personality;
    if persona != u32::MAX {
        rec.personality = persona;
    }
    Ok(old as usize)
}
