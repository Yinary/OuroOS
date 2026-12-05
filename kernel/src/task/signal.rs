//! 信号状态模型：每信号处置表、pending/blocked 集合与信息槽。
//! 契约见 docs/ostd-contracts.md §4.5。
#![deny(unsafe_code)]

use alloc::collections::VecDeque;

use super::task::Pid;
use super::REGISTRY;
use crate::syscall::Errno;
use crate::trap::{UserFault, UserFaultKind};

/// 信号位图：位 (sig-1) 对应信号 sig，合法域 1..=64。
pub type SignalSet = u64;

/// 默认处置。
pub const SIG_DFL: usize = 0;
/// 忽略处置。
pub const SIG_IGN: usize = 1;
/// SIGHUP：终端挂断或孤儿进程组通知信号。
pub const SIGHUP: u8 = 1;
/// signalfd 专用定向唤醒键（高位标签 `1 << 60`，避免信号入队广播惊群无关管道/多路复用等待者）。
pub const SIGNALFD_WAKE_ID: u64 = 1u64 << 60;

/// SIGILL：非法指令。
/// SIGINT：终端中断（^C）。
pub const SIGINT: u8 = 2;
/// SIGQUIT：终端退出（^\）。
pub const SIGQUIT: u8 = 3;
pub const SIGILL: u8 = 4;
/// SIGTRAP：断点陷阱。
pub const SIGTRAP: u8 = 5;
/// SIGBUS：非对齐访存等总线错误。
pub const SIGBUS: u8 = 7;
/// SIGFPE：算术异常。
pub const SIGFPE: u8 = 8;
/// SIGSEGV：无效内存访问。
pub const SIGSEGV: u8 = 11;
/// SIGPIPE：向无读者的管道写入。
pub const SIGPIPE: u8 = 13;
/// SIGALRM：实时定时器（ITIMER_REAL）到期信号。
pub const SIGALRM: u8 = 14;
/// SIGKILL：不可捕获、不可屏蔽的终止信号。
pub const SIGKILL: u8 = 9;
/// SIGCHLD：子进程终止或作业控制状态变化。
pub const SIGCHLD: u8 = 17;
/// SIGCONT：恢复已停止的进程继续执行。
pub const SIGCONT: u8 = 18;
/// SIGSTOP：不可捕获、不可屏蔽的停止信号。
pub const SIGSTOP: u8 = 19;
/// SIGTSTP：终端挂起（^Z）。
pub const SIGTSTP: u8 = 20;
/// SIGTTIN：后台进程读控制终端触发的停止信号。
pub const SIGTTIN: u8 = 21;
/// SIGTTOU：后台进程写控制终端或修改终端参数触发的停止信号。
pub const SIGTTOU: u8 = 22;
/// SIGXCPU：进程消耗 CPU 时间超过 RLIMIT_CPU 软限额。
pub const SIGXCPU: u8 = 24;
/// SIGXFSZ：文件大小超过 RLIMIT_FSIZE 软限额。
pub const SIGXFSZ: u8 = 25;
/// SIGVTALRM：虚拟时间定时器（ITIMER_VIRTUAL）到期信号。
pub const SIGVTALRM: u8 = 26;
/// SIGPROF：性能剖析定时器（ITIMER_PROF）到期信号。
pub const SIGPROF: u8 = 27;
/// SIGWINCH：控制终端窗口尺寸变化。
pub const SIGWINCH: u8 = 28;
/// SIGIO：异步 I/O 就绪通知（O_ASYNC/F_SETOWN）。
pub const SIGIO: u8 = 29;
/// SIGSYS：非法系统调用（同步信号）。
pub const SIGSYS: u8 = 31;
/// SIGRTMIN：POSIX 实时信号起始编号（32..=64 按 FIFO 排队）。
pub const SIGRTMIN: u8 = 32;

/// 作业控制停止信号掩码：SIGSTOP(19) | SIGTSTP(20) | SIGTTIN(21) | SIGTTOU(22)。
pub const STOP_SIGNALS_MASK: SignalSet =
    (1u64 << (19 - 1)) | (1u64 << (20 - 1)) | (1u64 << (21 - 1)) | (1u64 << (22 - 1));

/// 同步异常信号掩码（SYNCHRONOUS_MASK）。
const SYNCHRONOUS_MASK: SignalSet = (1u64 << (SIGILL - 1))
    | (1u64 << (SIGTRAP - 1))
    | (1u64 << (SIGBUS - 1))
    | (1u64 << (SIGFPE - 1))
    | (1u64 << (SIGSEGV - 1))
    | (1u64 << (SIGSYS - 1));

/// siginfo si_code：SEGV_MAPERR，地址未映射（SIGSEGV）。
pub const SEGV_MAPERR: i32 = 1;
/// siginfo si_code：SEGV_ACCERR，已映射对象权限不足（SIGSEGV）。
pub const SEGV_ACCERR: i32 = 2;
/// siginfo si_code：ILL_ILLOPC，非法操作码（SIGILL）。
pub const ILL_ILLOPC: i32 = 1;
/// siginfo si_code：BUS_ADRALN，地址未对齐（SIGBUS）。
pub const BUS_ADRALN: i32 = 1;
/// siginfo si_code：BUS_ADRERR，访问不存在的物理/映射对象（SIGBUS）。
pub const BUS_ADRERR: i32 = 2;
/// siginfo si_code：BUS_OBJERR，后端对象硬件/I/O 错误（SIGBUS）。
pub const BUS_OBJERR: i32 = 3;
/// siginfo si_code：TRAP_BRKPT，断点陷阱（SIGTRAP）。
pub const TRAP_BRKPT: i32 = 1;
/// siginfo si_code：FPE_FLTDIV，浮点除零（SIGFPE）。
#[cfg_attr(target_arch = "riscv64", allow(dead_code))]
pub const FPE_FLTDIV: i32 = 3;
/// siginfo si_code：FPE_FLTOVF，浮点上溢（SIGFPE）。
#[cfg_attr(target_arch = "riscv64", allow(dead_code))]
pub const FPE_FLTOVF: i32 = 4;
/// siginfo si_code：FPE_FLTUND，浮点下溢（SIGFPE）。
#[cfg_attr(target_arch = "riscv64", allow(dead_code))]
pub const FPE_FLTUND: i32 = 5;
/// siginfo si_code：FPE_FLTRES，浮点不精确结果（SIGFPE）。
#[cfg_attr(target_arch = "riscv64", allow(dead_code))]
pub const FPE_FLTRES: i32 = 6;
/// siginfo si_code：FPE_FLTINV，浮点非法运算（SIGFPE）。
#[cfg_attr(target_arch = "riscv64", allow(dead_code))]
pub const FPE_FLTINV: i32 = 7;

/// 致命用户异常对应的 (信号号, si_code)。
pub fn fault_siginfo(kind: UserFaultKind) -> (u8, i32) {
    match kind {
        UserFaultKind::PagePermissionFault => (SIGSEGV, SEGV_ACCERR),
        UserFaultKind::StorePageFault
        | UserFaultKind::LoadPageFault
        | UserFaultKind::InstructionPageFault => (SIGSEGV, SEGV_MAPERR),
        UserFaultKind::IllegalInstruction | UserFaultKind::Unhandled => (SIGILL, ILL_ILLOPC),
        UserFaultKind::AddressNotAligned => (SIGBUS, BUS_ADRALN),
        UserFaultKind::Breakpoint => (SIGTRAP, TRAP_BRKPT),
        UserFaultKind::FileBusError => (SIGBUS, BUS_ADRERR),
        UserFaultKind::FileIoError => (SIGBUS, BUS_OBJERR),
        UserFaultKind::UserFaultOom => (SIGKILL, 0),
    }
}

/// 信号的默认动作类别（signal(7) 默认处置表）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultAction {
    /// 终止进程。
    Term,
    /// 终止并核心转储。
    Core,
    /// 忽略。
    Ign,
    /// 停止进程。
    Stop,
    /// 继续执行。
    Cont,
}

/// 返回信号 sig 的默认动作类别（signal(7) 默认处置表）。
pub fn default_action(sig: u8) -> DefaultAction {
    match sig {
        3..=8 | 11 | 24 | 25 | 31 => DefaultAction::Core,
        17 | 23 | 28 => DefaultAction::Ign,
        18 => DefaultAction::Cont,
        19..=22 => DefaultAction::Stop,
        _ => DefaultAction::Term,
    }
}

/// SignalSet 的操作扩展 trait。
pub trait SignalSetExt {
    /// 置入信号 sig；sig 不在 1..=64 时保持不变。
    fn add(&mut self, sig: u8);
    /// 移除信号 sig；sig 不在 1..=64 时保持不变。
    fn del(&mut self, sig: u8);
    /// 信号 sig 是否在集合中；sig 不在 1..=64 时返回 false。
    fn has(self, sig: u8) -> bool;
    /// 取集合中优先出队的信号号；空集合返回 None。
    fn lowest(self) -> Option<u8>;
}

impl SignalSetExt for SignalSet {
    fn add(&mut self, sig: u8) {
        if !(1..=64).contains(&sig) {
            return;
        }
        *self |= 1u64 << (sig - 1);
    }

    fn del(&mut self, sig: u8) {
        if !(1..=64).contains(&sig) {
            return;
        }
        *self &= !(1u64 << (sig - 1));
    }

    fn has(self, sig: u8) -> bool {
        (1..=64).contains(&sig) && self & (1u64 << (sig - 1)) != 0
    }

    fn lowest(self) -> Option<u8> {
        if self == 0 {
            return None;
        }
        // 同步异常信号优先。
        let synchronous = self & SYNCHRONOUS_MASK;
        let chosen = if synchronous != 0 { synchronous } else { self };
        Some(chosen.trailing_zeros() as u8 + 1)
    }
}

/// 单个信号的处置：handler（SIG_DFL/SIG_IGN 或用户函数地址）、
/// sa_flags 与 sa_mask。
#[derive(Debug, Clone, Copy, Default)]
pub struct SignalDisposition {
    /// 处理函数地址或 SIG_DFL/SIG_IGN。
    pub handler: usize,
    /// sa_flags（sigaction 传入）。
    pub flags: u32,
    /// sa_mask：建帧投递时并入 handler 期间的屏蔽集合。
    pub mask: SignalSet,
}

/// siginfo si_code：CLD_EXITED，子进程正常退出。
pub const CLD_EXITED: i32 = 1;
/// siginfo si_code：子进程死于信号。
pub const CLD_KILLED: i32 = 2;
/// siginfo si_code：CLD_DUMPED，子进程死于信号并产生核心转储状态。
pub const CLD_DUMPED: i32 = 3;
/// siginfo si_code：CLD_STOPPED，子进程因作业控制信号停止。
pub const CLD_STOPPED: i32 = 5;
/// siginfo si_code：CLD_CONTINUED，已停止的子进程因 SIGCONT 恢复运行。
pub const CLD_CONTINUED: i32 = 6;
/// siginfo si_code：SI_QUEUE，sigqueue 类发送。
#[allow(dead_code)]
pub const SI_QUEUE: i32 = -1;
/// siginfo si_code：SI_TIMER，POSIX 定时器到期发送。
pub const SI_TIMER: i32 = -2;
/// siginfo si_code：SI_MESGQ，POSIX 消息队列异步通知发送。
pub const SI_MESGQ: i32 = -3;
/// siginfo si_code：SI_TKILL，tkill/tgkill 发送。
pub const SI_TKILL: i32 = -6;

/// stack_t ss_flags：SS_ONSTACK，当前在备用栈上执行。
pub(crate) const SS_ONSTACK: i32 = 1;
/// stack_t ss_flags：SS_DISABLE，备用栈未启用。
pub(crate) const SS_DISABLE: i32 = 2;
/// stack_t ss_flags：SS_AUTODISARM，投递到备用栈后自动解除登记并在 sigreturn 时恢复。
pub(crate) const SS_AUTODISARM: i32 = i32::MIN;
/// stack_t ss_flags 高位修饰标志掩码。
pub(crate) const SS_FLAG_BITS: i32 = SS_AUTODISARM;

/// 启用备用栈要求的最小字节数（Linux UAPI MINSIGSTKSZ）。
#[cfg(target_arch = "riscv64")]
pub(crate) const MINSIGSTKSZ: usize = 2048;
/// 启用备用栈要求的最小字节数（Linux UAPI MINSIGSTKSZ）。
#[cfg(target_arch = "loongarch64")]
pub(crate) const MINSIGSTKSZ: usize = 4096;

/// 每信号一个信息槽（信号号由槽位下标隐含）：siginfo 字段子集。
#[derive(Debug, Clone, Copy, Default)]
pub struct SigInfoSlot {
    /// si_code。
    pub code: i32,
    /// si_errno。
    pub errno: i32,
    /// 出错地址（SIGSEGV/SIGBUS 等填充）或 sigev_value（SI_TIMER/SI_QUEUE）。
    pub addr: usize,
    /// 发送方 pid。
    pub pid: u32,
    /// 发送方 uid。
    pub uid: u32,
    /// 子进程退出状态（SIGCHLD 用）。
    pub status: i32,
    /// POSIX 定时器 ID（SI_TIMER 用）。
    pub timer_id: i32,
    /// POSIX 定时器溢出次数（SI_TIMER 用）。
    pub overrun: i32,
    /// 异步 I/O 事件掩码（`_sigpoll.si_band`，F_SETSIG 用）。
    pub band: i64,
    /// 异步 I/O 描述符提示（`_sigpoll.si_fd`，F_SETSIG 用）。
    pub fd: Option<i32>,
    /// 硬件异常细节（force 投递填写）。
    pub fault: Option<UserFault>,
}

/// 信号备用栈登记（sigaltstack(2)）；enabled=false 时 sp/size/flags 不解释。
#[derive(Debug, Clone, Copy, Default)]
pub struct AltStack {
    /// 栈基址（低地址端；用户栈向下增长）。
    pub sp: usize,
    /// 字节数；启用时至少为 MINSIGSTKSZ。
    pub size: usize,
    /// 高位修饰标志（当前仅支持 SS_AUTODISARM）。
    pub flags: i32,
    /// 是否启用（对应 sas_ss_size != 0）。
    pub enabled: bool,
}

impl AltStack {
    /// 用户栈指针 sp 是否落在备用栈区间内。
    pub(crate) fn on_stack(&self, sp: usize) -> bool {
        self.enabled && sp > self.sp && sp - self.sp <= self.size
    }

    /// 返回写入 `old_ss` / `uc_stack` 的 `(ss_sp, ss_flags, ss_size)`（对齐 Linux `__save_altstack`）。
    pub(crate) fn snapshot(&self, sp: usize) -> (usize, i32, usize) {
        if !self.enabled {
            (0, SS_DISABLE, 0)
        } else {
            let mode = if self.on_stack(sp) { SS_ONSTACK } else { 0 };
            (self.sp, mode | self.flags, self.size)
        }
    }

    /// 是否启用了 SS_AUTODISARM。
    pub(crate) fn autodisarm(&self) -> bool {
        self.enabled && (self.flags & SS_AUTODISARM != 0)
    }
}

/// 共享的每信号处置表类型（供 `CLONE_SIGHAND` 跨进程共享与 `execve` 锁外预分配解绑）。
pub type SharedDispositions = alloc::sync::Arc<spin::Mutex<[SignalDisposition; 65]>>;

/// 预分配一份独立的默认信号处置表（供 `execve` 提交前在 `REGISTRY` 锁外调用）。
pub fn prepare_exec_dispositions() -> Result<SharedDispositions, Errno> {
    alloc::sync::Arc::try_new(spin::Mutex::new([SignalDisposition::default(); 65]))
        .map_err(|_| Errno::NoMem)
}

/// 信号组的信号状态。
#[derive(Debug)]
pub struct SignalGroup {
    /// 每信号处置表，下标即信号号；[0] 恒为默认值；经 `Arc` 支持 `CLONE_SIGHAND` 共享。
    disposition: SharedDispositions,
    /// 已到达未投递的信号位图（1..=31 标准信号位合并，32..=64 与 `rt_queue` 同步）。
    pending: SignalSet,
    /// 标准信号（1..=31）信息槽，仅在对应 pending 位有效时解释。
    info: [SigInfoSlot; 32],
    /// 实时信号（32..=64）FIFO 队列，按到达顺序保留多个独立实例。
    rt_queue: VecDeque<(u8, SigInfoSlot)>,
}

impl Clone for SignalGroup {
    fn clone(&self) -> Self {
        let copy = *self.disposition.lock();
        Self {
            disposition: alloc::sync::Arc::new(spin::Mutex::new(copy)),
            pending: self.pending,
            info: self.info,
            rt_queue: self.rt_queue.clone(),
        }
    }

    /// 就地拷贝各字段（独立副本，不共享处置表）。
    fn clone_from(&mut self, source: &Self) {
        let copy = *source.disposition.lock();
        self.disposition = alloc::sync::Arc::new(spin::Mutex::new(copy));
        self.pending = source.pending;
        self.info.copy_from_slice(&source.info);
        self.rt_queue.clone_from(&source.rt_queue);
    }
}

impl SignalGroup {
    /// 全部处置为 DFL、pending 为空的新状态。
    pub fn new() -> Self {
        Self {
            disposition: alloc::sync::Arc::new(spin::Mutex::new(
                [SignalDisposition::default(); 65],
            )),
            pending: 0,
            info: [SigInfoSlot::default(); 32],
            rt_queue: VecDeque::new(),
        }
    }

    /// execve 后的状态重置：若处置表与他人共享（`CLONE_SIGHAND`），切换至预分配的独立副本后再重置；
    /// 处置恢复 DFL（SIG_IGN 保持）、flags/mask 清除；pending/info/rt_queue 保持不变。
    /// 返回需要锁外 Drop 的旧处置表句柄（如有）。
    pub fn reset_for_exec_with(&mut self, fresh: SharedDispositions) -> Option<SharedDispositions> {
        let mut next = *self.disposition.lock();
        for d in &mut next[1..] {
            let keep_ign = d.handler == SIG_IGN;
            *d = SignalDisposition {
                handler: if keep_ign { SIG_IGN } else { SIG_DFL },
                flags: 0,
                mask: 0,
            };
        }
        *fresh.lock() = next;
        Some(core::mem::replace(&mut self.disposition, fresh))
    }

    /// 返回当前处置表内核对象标识（供 `kcmp(KCMP_SIGHAND)` 使用）。
    pub fn sighand_id(&self) -> usize {
        alloc::sync::Arc::as_ptr(&self.disposition) as usize
    }
}

impl SignalGroup {
    /// 当前组级已排队信号实例总数（标准信号按位计 1，实时信号按队列项计）。
    pub fn pending_count(&self) -> usize {
        let std_mask = (1u64 << (SIGRTMIN - 1)) - 1;
        (self.pending & std_mask).count_ones() as usize + self.rt_queue.len()
    }

    /// 检查信号 `sig` 上是否已有同一 POSIX 定时器 `timer_id` 的未消费信号。
    pub fn has_pending_timer(&self, sig: u8, timer_id: i32) -> bool {
        if !self.pending.has(sig) {
            return false;
        }
        if sig < SIGRTMIN {
            true
        } else {
            self.rt_queue
                .iter()
                .any(|(s, sl)| *s == sig && sl.code == SI_TIMER && sl.timer_id == timer_id)
        }
    }

    /// 将信号 sig 入队；标准信号已在 pending 时不重复入队，实时信号按 FIFO 追加并可失败分配。
    pub fn try_queue(&mut self, sig: u8, slot: SigInfoSlot) -> Result<(), Errno> {
        if !(1..=64).contains(&sig) {
            return Ok(());
        }
        if sig < SIGRTMIN {
            if !self.pending.has(sig) {
                self.info[sig as usize] = slot;
                self.pending.add(sig);
            }
            return Ok(());
        }
        self.rt_queue.try_reserve(1).map_err(|_| Errno::Again)?;
        self.rt_queue.push_back((sig, slot));
        self.pending.add(sig);
        Ok(())
    }

    /// 不可失败入队便捷封装（供内核同步异常等路径使用）。
    #[allow(dead_code)]
    pub fn queue(&mut self, sig: u8, slot: SigInfoSlot) {
        let _ = self.try_queue(sig, slot);
    }

    /// 受 `RLIMIT_SIGPENDING` 约束的同锁信号产生入口；超限或内存不足返回 `EAGAIN`。
    pub fn try_generate(
        &mut self,
        sig: u8,
        slot: SigInfoSlot,
        blocked: SignalSet,
        current_total: usize,
        limit: usize,
    ) -> Result<(), Errno> {
        if !blocked.has(sig) {
            let d = self.disposition(sig);
            let ignored = d.handler == SIG_IGN
                || (d.handler == SIG_DFL
                    && matches!(
                        default_action(sig),
                        DefaultAction::Ign | DefaultAction::Cont
                    ));
            if ignored {
                return Ok(());
            }
        }
        if sig >= SIGRTMIN && current_total >= limit {
            return Err(Errno::Again);
        }
        self.try_queue(sig, slot)?;
        super::sched::bump_signal_gen();
        super::sched::request_signal_wake();
        super::sched::request_pipe_id_wake(SIGNALFD_WAKE_ID);
        Ok(())
    }

    /// 同锁信号产生入口：按屏蔽字与处置过滤后将 sig 入队并请求信号唤醒。
    /// 调用方须已持 REGISTRY 锁；sig 须在 1..=64。
    pub fn generate(&mut self, sig: u8, slot: SigInfoSlot, blocked: SignalSet) {
        let _ = self.try_generate(sig, slot, blocked, 0, usize::MAX);
    }

    /// 清除挂起位图中掩码覆盖的信号位与对应实时队列项（供 SIGCONT/SIGSTOP 互斥冲刷使用）。
    pub fn clear_mask(&mut self, mask: SignalSet) {
        self.pending &= !mask;
        if mask >> (SIGRTMIN - 1) != 0 {
            self.rt_queue.retain(|(s, _)| !mask.has(*s));
        }
    }

    /// 设置信号 sig 的处置；sig 不在 1..=64 时不修改任何状态。
    pub fn set_disposition(&mut self, sig: u8, d: SignalDisposition) {
        if (1..=64).contains(&sig) {
            self.disposition.lock()[sig as usize] = d;
        }
    }

    /// 返回信号 sig 的处置；sig 不在 1..=64 时返回 DFL。
    pub fn disposition(&self, sig: u8) -> SignalDisposition {
        if (1..=64).contains(&sig) {
            self.disposition.lock()[sig as usize]
        } else {
            SignalDisposition::default()
        }
    }

    /// 当前 pending 位图（rt_sigpending 回写用）。
    pub fn pending(&self) -> SignalSet {
        self.pending
    }

    /// fork(2) 后子进程的信号组状态：独立复制父进程处置表，pending/info/rt_queue 清零。
    pub fn fork_from(&mut self, parent: &SignalGroup) {
        let copy = *parent.disposition.lock();
        *self.disposition.lock() = copy;
        self.pending = 0;
        for slot in &mut self.info {
            *slot = SigInfoSlot::default();
        }
        self.rt_queue.clear();
    }

    /// clone(CLONE_SIGHAND) 后子进程的信号组状态：与父进程共享同一处置表，pending/info/rt_queue 清零。
    pub fn share_from(&mut self, parent: &SignalGroup) {
        self.disposition = alloc::sync::Arc::clone(&parent.disposition);
        self.pending = 0;
        for slot in &mut self.info {
            *slot = SigInfoSlot::default();
        }
        self.rt_queue.clear();
    }

    /// 清除信号 sig 的 pending 位与所有已排队实例；域外信号不修改状态。
    pub fn flush(&mut self, sig: u8) {
        if !(1..=64).contains(&sig) {
            return;
        }
        self.pending.del(sig);
        if sig < SIGRTMIN {
            self.info[sig as usize] = SigInfoSlot::default();
        } else {
            self.rt_queue.retain(|(s, _)| *s != sig);
        }
    }

    /// 查看信号 `sig` 的队首信息槽（不移除）。
    fn peek_slot(&self, sig: u8) -> SigInfoSlot {
        if sig < SIGRTMIN {
            self.info[sig as usize]
        } else {
            self.rt_queue
                .iter()
                .find(|(s, _)| *s == sig)
                .map(|(_, slot)| *slot)
                .unwrap_or_default()
        }
    }

    /// 弹出信号 `sig` 的队首实例；仅当该实时信号队列再无剩余实例时清除 pending 位。
    fn pop_sig(&mut self, sig: u8) -> SigInfoSlot {
        if sig < SIGRTMIN {
            self.pending.del(sig);
            let slot = self.info[sig as usize];
            self.info[sig as usize] = SigInfoSlot::default();
            slot
        } else {
            let slot = self
                .rt_queue
                .iter()
                .position(|(s, _)| *s == sig)
                .and_then(|pos| self.rt_queue.remove(pos))
                .map(|(_, slot)| slot)
                .unwrap_or_default();
            if !self.rt_queue.iter().any(|(s, _)| *s == sig) {
                self.pending.del(sig);
            }
            slot
        }
    }

    /// 返回最低的可投递信号与信息槽拷贝，不清除 pending 位；
    /// 无信号返回 None。
    #[allow(dead_code)]
    pub fn peek_deliverable(&self, blocked: SignalSet) -> Option<(u8, SigInfoSlot)> {
        let sig = (self.pending & !blocked).lowest()?;
        Some((sig, self.peek_slot(sig)))
    }

    /// 取出最低的可投递信号：弹出队首实例并返回信号号与信息槽；
    /// 无信号返回 None。
    #[allow(dead_code)]
    pub fn take_deliverable(&mut self, blocked: SignalSet) -> Option<(u8, SigInfoSlot)> {
        let sig = (self.pending & !blocked).lowest()?;
        let slot = self.pop_sig(sig);
        Some((sig, slot))
    }
}

/// 单线程的信号状态。
#[derive(Debug)]
pub struct ThreadSig {
    /// 线程定向的已到达未投递信号位图。
    pending: SignalSet,
    /// 标准信号（1..=31）信息槽。
    info: [SigInfoSlot; 32],
    /// 线程定向实时信号（32..=64）FIFO 队列。
    rt_queue: VecDeque<(u8, SigInfoSlot)>,
    /// 屏蔽位图。
    blocked: SignalSet,
    /// 信号备用栈（sigaltstack），默认禁用。
    alt_stack: AltStack,
}

impl Clone for ThreadSig {
    fn clone(&self) -> Self {
        Self {
            pending: self.pending,
            info: self.info,
            rt_queue: self.rt_queue.clone(),
            blocked: self.blocked,
            alt_stack: self.alt_stack,
        }
    }

    fn clone_from(&mut self, source: &Self) {
        self.pending = source.pending;
        self.info.copy_from_slice(&source.info);
        self.rt_queue.clone_from(&source.rt_queue);
        self.blocked = source.blocked;
        self.alt_stack = source.alt_stack;
    }
}

impl ThreadSig {
    /// 无挂起信号、屏蔽集合为空、备用栈禁用的新状态。
    pub fn new() -> Self {
        Self {
            pending: 0,
            info: [SigInfoSlot::default(); 32],
            rt_queue: VecDeque::new(),
            blocked: 0,
            alt_stack: AltStack::default(),
        }
    }

    /// execve 后的状态重置：挂起与备用栈登记恢复默认。
    pub fn reset_for_exec(&mut self) {
        self.pending = 0;
        self.info = [SigInfoSlot::default(); 32];
        self.rt_queue.clear();
        self.alt_stack = AltStack::default();
    }

    /// 当前线程级已排队信号实例总数。
    pub fn pending_count(&self) -> usize {
        let std_mask = (1u64 << (SIGRTMIN - 1)) - 1;
        (self.pending & std_mask).count_ones() as usize + self.rt_queue.len()
    }

    /// 检查线程挂起集中信号 `sig` 上是否已有同一 POSIX 定时器 `timer_id` 的未消费信号。
    pub fn has_pending_timer(&self, sig: u8, timer_id: i32) -> bool {
        if !self.pending.has(sig) {
            return false;
        }
        if sig < SIGRTMIN {
            true
        } else {
            self.rt_queue
                .iter()
                .any(|(s, sl)| *s == sig && sl.code == SI_TIMER && sl.timer_id == timer_id)
        }
    }

    /// 把信号 sig 入队；标准信号已在挂起时不更新信息槽，实时信号按 FIFO 追加并可失败分配。
    pub fn try_queue(&mut self, sig: u8, slot: SigInfoSlot) -> Result<(), Errno> {
        if !(1..=64).contains(&sig) {
            return Ok(());
        }
        if sig < SIGRTMIN {
            if !self.pending.has(sig) {
                self.info[sig as usize] = slot;
                self.pending.add(sig);
            }
            return Ok(());
        }
        self.rt_queue.try_reserve(1).map_err(|_| Errno::Again)?;
        self.rt_queue.push_back((sig, slot));
        self.pending.add(sig);
        Ok(())
    }

    /// 不可失败入队便捷封装。
    #[allow(dead_code)]
    pub fn queue(&mut self, sig: u8, slot: SigInfoSlot) {
        let _ = self.try_queue(sig, slot);
    }

    /// 清除信号 sig 的挂起位与所有已排队实例。
    pub fn flush(&mut self, sig: u8) {
        if !(1..=64).contains(&sig) {
            return;
        }
        self.pending.del(sig);
        if sig < SIGRTMIN {
            self.info[sig as usize] = SigInfoSlot::default();
        } else {
            self.rt_queue.retain(|(s, _)| *s != sig);
        }
    }

    /// 查看信号 `sig` 的队首信息槽（不移除）。
    fn peek_slot(&self, sig: u8) -> SigInfoSlot {
        if sig < SIGRTMIN {
            self.info[sig as usize]
        } else {
            self.rt_queue
                .iter()
                .find(|(s, _)| *s == sig)
                .map(|(_, slot)| *slot)
                .unwrap_or_default()
        }
    }

    /// 弹出信号 `sig` 的队首实例。
    fn pop_sig(&mut self, sig: u8) -> SigInfoSlot {
        if sig < SIGRTMIN {
            self.pending.del(sig);
            let slot = self.info[sig as usize];
            self.info[sig as usize] = SigInfoSlot::default();
            slot
        } else {
            let slot = self
                .rt_queue
                .iter()
                .position(|(s, _)| *s == sig)
                .and_then(|pos| self.rt_queue.remove(pos))
                .map(|(_, slot)| slot)
                .unwrap_or_default();
            if !self.rt_queue.iter().any(|(s, _)| *s == sig) {
                self.pending.del(sig);
            }
            slot
        }
    }

    /// 当前线程挂起位图。
    pub fn pending(&self) -> SignalSet {
        self.pending
    }

    /// 返回最低的可投递信号与信息槽拷贝；mask 为不予投递的集合。
    #[allow(dead_code)]
    pub fn peek_deliverable(&self, mask: SignalSet) -> Option<(u8, SigInfoSlot)> {
        let sig = (self.pending & !mask).lowest()?;
        Some((sig, self.peek_slot(sig)))
    }

    /// 取出最低的可投递信号并弹出队首实例。
    #[allow(dead_code)]
    pub fn take_deliverable(&mut self, mask: SignalSet) -> Option<(u8, SigInfoSlot)> {
        let sig = (self.pending & !mask).lowest()?;
        let slot = self.pop_sig(sig);
        Some((sig, slot))
    }

    /// 把 add 中的信号加入屏蔽集合。
    pub fn block(&mut self, add: SignalSet) {
        self.blocked |= add;
    }

    /// 把 remove 中的信号移出屏蔽集合。
    pub fn unblock(&mut self, remove: SignalSet) {
        if self.blocked & remove != 0 {
            super::sched::bump_signal_gen();
        }
        self.blocked &= !remove;
    }

    /// 整体替换屏蔽集合。
    pub fn setmask(&mut self, mask: SignalSet) {
        if self.blocked & !mask != 0 {
            super::sched::bump_signal_gen();
        }
        self.blocked = mask;
    }

    /// 当前屏蔽集合（rt_sigprocmask 回写 oldset 用）。
    pub fn blocked(&self) -> SignalSet {
        self.blocked
    }

    /// 清除线程定向挂起位图中掩码覆盖的信号位与对应实时队列项。
    pub fn clear_mask(&mut self, mask: SignalSet) {
        self.pending &= !mask;
        if mask >> (SIGRTMIN - 1) != 0 {
            self.rt_queue.retain(|(s, _)| !mask.has(*s));
        }
    }

    /// 当前线程的备用栈登记。
    pub fn alt_stack(&self) -> AltStack {
        self.alt_stack
    }

    /// 设置备用栈登记（用于回滚或直接写入已校验状态）。
    pub fn set_alt_stack(&mut self, stack: AltStack) {
        self.alt_stack = stack;
    }

    /// 解除当前线程的备用栈登记（SS_AUTODISARM 投递后调用）。
    pub fn reset_alt_stack(&mut self) {
        self.alt_stack = AltStack::default();
    }

    /// 校验并应用 `stack_t`（供 `sigaltstack(2)` 与 `rt_sigreturn` 共用）。
    /// `sp` 为判定是否在备用栈上的用户栈指针（`rt_sigreturn` 须传入恢复后的用户 `sp`）。
    pub fn apply_alt_stack(
        &mut self,
        sp: usize,
        ss_sp: usize,
        ss_flags: i32,
        ss_size: usize,
    ) -> Result<(), crate::syscall::Errno> {
        use crate::syscall::Errno;
        if self.alt_stack.on_stack(sp) {
            return Err(Errno::Perm);
        }
        let mode = ss_flags & !SS_FLAG_BITS;
        if mode == SS_DISABLE {
            if ss_flags != SS_DISABLE {
                return Err(Errno::Invalid);
            }
            self.alt_stack = AltStack::default();
            return Ok(());
        }
        if mode != 0 {
            return Err(Errno::Invalid);
        }
        if ss_size < MINSIGSTKSZ {
            return Err(Errno::NoMem);
        }
        if ss_sp.checked_add(ss_size).is_none() {
            return Err(Errno::Fault);
        }
        self.alt_stack = AltStack {
            sp: ss_sp,
            size: ss_size,
            flags: ss_flags & SS_FLAG_BITS,
            enabled: true,
        };
        Ok(())
    }

    /// fork(2) 后子进程主线程的信号状态：屏蔽与备用栈继承自父线程，挂起清零。
    pub fn fork_from(&mut self, parent: &ThreadSig) {
        self.blocked = parent.blocked;
        self.alt_stack = parent.alt_stack;
        self.pending = 0;
        self.info = [SigInfoSlot::default(); 32];
        self.rt_queue.clear();
    }

    /// clone(CLONE_THREAD|CLONE_VM) 新线程的信号状态：继承屏蔽字，挂起清零，备用栈重置为禁用
    /// （对齐 Linux copy_process 中 CLONE_VM 触发 sas_ss_reset，避免共享地址空间的线程踩踏同一备用栈）。
    pub fn clone_thread_from(&mut self, parent: &ThreadSig) {
        self.blocked = parent.blocked;
        self.alt_stack = AltStack::default();
        self.pending = 0;
        self.info = [SigInfoSlot::default(); 32];
        self.rt_queue.clear();
    }
}

/// 组定向与线程定向挂起里最低的可投递信号；mask 为不予投递的集合。
pub fn peek_any(
    group: &SignalGroup,
    thread: &ThreadSig,
    mask: SignalSet,
) -> Option<(u8, SigInfoSlot)> {
    let sig = ((group.pending() | thread.pending()) & !mask).lowest()?;
    Some((sig, slot_of(group, thread, sig)))
}

fn slot_of(group: &SignalGroup, thread: &ThreadSig, sig: u8) -> SigInfoSlot {
    if thread.pending().has(sig) {
        thread.peek_slot(sig)
    } else {
        group.peek_slot(sig)
    }
}

/// 取出组定向与线程定向挂起里最低的可投递信号。
pub fn take_any(
    group: &mut SignalGroup,
    thread: &mut ThreadSig,
    mask: SignalSet,
) -> Option<(u8, SigInfoSlot)> {
    let sig = ((group.pending() | thread.pending()) & !mask).lowest()?;
    let slot = if thread.pending().has(sig) {
        thread.pop_sig(sig)
    } else {
        group.pop_sig(sig)
    };
    Some((sig, slot))
}

/// 受 `RLIMIT_SIGPENDING` 约束的线程定向信号产生入口；超限或内存不足返回 `EAGAIN`。
pub fn try_generate_thread(
    group: &SignalGroup,
    thread: &mut ThreadSig,
    sig: u8,
    slot: SigInfoSlot,
    current_total: usize,
    limit: usize,
) -> Result<(), Errno> {
    if !thread.blocked().has(sig) {
        let d = group.disposition(sig);
        let ignored = d.handler == SIG_IGN
            || (d.handler == SIG_DFL
                && matches!(
                    default_action(sig),
                    DefaultAction::Ign | DefaultAction::Cont
                ));
        if ignored {
            return Ok(());
        }
    }
    if sig >= SIGRTMIN && current_total >= limit {
        return Err(Errno::Again);
    }
    thread.try_queue(sig, slot)?;
    super::sched::bump_signal_gen();
    super::sched::request_signal_wake();
    super::sched::request_pipe_id_wake(SIGNALFD_WAKE_ID);
    Ok(())
}

/// 线程定向入队：按线程屏蔽字与组处置过滤后写入线程挂起集合。
pub fn generate_thread(group: &SignalGroup, thread: &mut ThreadSig, sig: u8, slot: SigInfoSlot) {
    let _ = try_generate_thread(group, thread, sig, slot, 0, usize::MAX);
}

/// 锁外信号产生入口（kill/tgkill）：取 REGISTRY 锁并调用 generate。
/// 目标不存在或已退出返回 ESRCH；已持锁调用方须改用 generate。
pub fn send_signal(target: Pid, sig: u8, slot: SigInfoSlot) -> Result<(), Errno> {
    let mut reg = REGISTRY.lock();
    let index = reg
        .group_index(target)
        .filter(|i| reg.records[*i].exit.is_none())
        .ok_or(Errno::NoProcess)?;
    super::deliver_jobctl_side_effects(&mut reg, index, sig);
    let blocked = reg.thread(target).map_or(0, |t| t.signal.blocked());
    reg.records[index].signal.generate(sig, slot, blocked);
    Ok(())
}

/// force 语义的同步故障信号产生入口：若目标线程已屏蔽该信号或进程处置为 `SIG_IGN`，
/// 按 POSIX/Linux `force_sig_fault` 将处置重置为 `SIG_DFL` 并解除屏蔽，防止同步硬件异常陷入死循环；
/// 同时直接投递至触发故障的目标线程自身挂起队列（多线程下不被其他线程抢走）。
/// 调用方不得持 REGISTRY 锁。
pub fn force_signal(target: Pid, sig: u8, slot: SigInfoSlot) {
    let mut locked = REGISTRY.lock();
    let reg = &mut *locked;
    let Some(index) = reg
        .group_index(target)
        .filter(|i| reg.records[*i].exit.is_none())
    else {
        return;
    };
    super::deliver_jobctl_side_effects(reg, index, sig);
    let mut one: SignalSet = 0;
    one.add(sig);
    let mut was_blocked = false;
    let mut queued_to_thread = false;
    if let Some(thread) = reg.threads.iter_mut().find(|t| t.tid == target) {
        was_blocked = thread.signal.blocked().has(sig);
        thread.signal.unblock(one);
        if thread.signal.try_queue(sig, slot).is_ok() {
            queued_to_thread = true;
        }
    }
    let rec = &mut reg.records[index];
    if was_blocked || rec.signal.disposition(sig).handler == SIG_IGN {
        rec.signal
            .set_disposition(sig, SignalDisposition::default());
    }
    if !queued_to_thread {
        rec.signal.generate(sig, slot, 0);
    } else {
        super::sched::request_signal_wake();
    }
}

impl Default for SignalGroup {
    /// 见 [`SignalGroup::new`]。
    fn default() -> Self {
        Self::new()
    }
}

impl Default for ThreadSig {
    fn default() -> Self {
        Self::new()
    }
}
