//! 任务与调度子系统：统一任务抽象（内核/用户任务）、进程注册表
//!（收割即删，见 §3 生命周期）、协作 + 时间片调度与等待/唤醒。
//! 完整契约见 docs/ostd-contracts.md §3。

pub(crate) mod futex;
pub(crate) mod keyring;
pub mod sched;
pub mod signal;
// Issue 指定的 `task/mod.rs` + `task/task.rs` 布局会自然形成同名子模块。
#[allow(clippy::module_inception)]
mod task;
pub mod user_task;

use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use polyhal::{irq::IRQ, println};

use crate::{
    mm,
    mm::address_space::LocalSpace,
    sync::DebugMutex,
    syscall::signal::{SA_NOCLDSTOP, SA_NOCLDWAIT},
    trap::UserFault,
};

use signal::{
    SigInfoSlot, SignalGroup, SignalSetExt, ThreadSig, CLD_CONTINUED, CLD_DUMPED, CLD_EXITED,
    CLD_KILLED, CLD_STOPPED, SIGCHLD, SIGCONT, SIGKILL, SIG_IGN, STOP_SIGNALS_MASK,
};

pub use futex::{futex_call, FutexStep};
pub use sched::yield_now;
pub use task::{Pid, PollWatch, WaitReason};
pub use user_task::{spawn_user, spawn_user_source, SpawnError};

/// Linux 默认 `/proc/sys/kernel/pid_max` 上限（可分配 PID 范围为 `1..PID_MAX`）。
pub const PID_MAX: Pid = 32768;
/// PID 触达 `PID_MAX` 后的回绕起点（对齐 Linux `RESERVED_PIDS`，避开 init 与系统早期进程号）。
const PID_WRAP_START: Pid = 300;

/// 一次任务终止的完整记录。
#[derive(Debug, Clone, Copy)]
pub enum ExitInfo {
    /// exit(n) 或等效正常退出。
    Exited(i32),
    /// 死于信号 sig；fault 为硬件异常细节；dumped 表示是否置位 WCOREDUMP/CLD_DUMPED。
    Signaled {
        sig: u8,
        fault: Option<UserFault>,
        dumped: bool,
    },
}

impl ExitInfo {
    /// 正常退出。
    pub fn exited(code: i32) -> Self {
        Self::Exited(code)
    }
}

/// Linux 能力位编号（include/uapi/linux/capability.h）。
pub const CAP_DAC_OVERRIDE: u32 = 1;
pub const CAP_DAC_READ_SEARCH: u32 = 2;
pub const CAP_FOWNER: u32 = 3;
pub const CAP_KILL: u32 = 5;
pub const CAP_SETPCAP: u32 = 8;
pub const CAP_NET_BIND_SERVICE: u32 = 10;
pub const CAP_IPC_LOCK: u32 = 14;
pub const CAP_IPC_OWNER: u32 = 15;
pub const CAP_SYS_ADMIN: u32 = 21;
pub const CAP_SYS_BOOT: u32 = 22;
pub const CAP_SYS_NICE: u32 = 23;
pub const CAP_SYS_RESOURCE: u32 = 24;
pub const CAP_SYS_TIME: u32 = 25;
pub const CAP_SYSLOG: u32 = 34;
pub const CAP_WAKE_ALARM: u32 = 35;

/// 进程凭证：真实、有效、保存的用户号与组号，文件系统访问用的号，补充组与能力集。
/// init 从全 0 与全能力集开始，fork 继承，exec 保留。
pub struct Credentials {
    pub ruid: u32,
    pub euid: u32,
    pub suid: u32,
    pub rgid: u32,
    pub egid: u32,
    pub sgid: u32,
    pub fsuid: u32,
    pub fsgid: u32,
    pub groups: Vec<u32>,
    pub cap_effective: u64,
    pub cap_permitted: u64,
    pub cap_inheritable: u64,
}

impl Credentials {
    /// 全 0 的凭证，即 root（携带完整能力集）。
    pub fn root() -> Self {
        Self {
            ruid: 0,
            euid: 0,
            suid: 0,
            rgid: 0,
            egid: 0,
            sgid: 0,
            fsuid: 0,
            fsgid: 0,
            groups: Vec::new(),
            cap_effective: CAP_FULL_SET,
            cap_permitted: CAP_FULL_SET,
            cap_inheritable: 0,
        }
    }

    /// 检查当前有效能力集中是否具备指定能力位。
    pub fn has_cap(&self, cap: u32) -> bool {
        cap <= CAP_LAST_CAP && ((self.cap_effective >> cap) & 1 != 0)
    }

    /// UID 切换时按 Linux `cap_emulate_setxuid` 同步有效/允许能力集。
    pub fn sync_uid_transition(
        &mut self,
        old_ruid: u32,
        old_euid: u32,
        old_suid: u32,
        keepcaps: bool,
    ) {
        if (old_ruid == 0 || old_euid == 0 || old_suid == 0)
            && self.ruid != 0
            && self.euid != 0
            && self.suid != 0
            && !keepcaps
        {
            self.cap_permitted = 0;
            self.cap_effective = 0;
        }
        if old_euid == 0 && self.euid != 0 {
            self.cap_effective = 0;
        } else if old_euid != 0 && self.euid == 0 {
            self.cap_effective = self.cap_permitted;
        }
    }

    /// 复制凭证；补充组的内存预留失败时返回 Err。
    pub fn try_clone(&self) -> Result<Self, ()> {
        let mut groups = Vec::new();
        groups
            .try_reserve_exact(self.groups.len())
            .map_err(|_| ())?;
        groups.extend_from_slice(&self.groups);
        Ok(Self {
            ruid: self.ruid,
            euid: self.euid,
            suid: self.suid,
            rgid: self.rgid,
            egid: self.egid,
            sgid: self.sgid,
            fsuid: self.fsuid,
            fsgid: self.fsgid,
            groups,
            cap_effective: self.cap_effective,
            cap_permitted: self.cap_permitted,
            cap_inheritable: self.cap_inheritable,
        })
    }
}

/// Linux 6.12 资源限额种类总数（RLIMIT_CPU=0 .. RLIMIT_RTTIME=15）。
pub const RLIM_NLIMITS: usize = 16;

/// Linux 默认线程定时器松弛值（50 微秒，见 kernel/fork.c TIMER_SLACK_NS_DEFAULT）。
pub const DEFAULT_TIMER_SLACK_NS: u64 = 50_000;

/// Linux 6.12 最大能力位编号（CAP_CHECKPOINT_RESTORE = 40）。
pub const CAP_LAST_CAP: u32 = 40;

/// 全能力边界集掩码（位 0..=40）。
pub const CAP_FULL_SET: u64 = (1u64 << (CAP_LAST_CAP + 1)) - 1;

/// 构造默认 16 项资源限额表（其中 DATA/STACK/MEMLOCK/AS 实际以地址空间为准，
/// NOFILE 以文件系统上下文为准）。
pub fn default_rlimits() -> [[u64; 2]; RLIM_NLIMITS] {
    let mut lim = [[u64::MAX; 2]; RLIM_NLIMITS];
    // RLIMIT_CORE(4)：Linux 默认软限额 0、硬限额无限
    lim[4] = [0, u64::MAX];
    // RLIMIT_NPROC(6)
    lim[6] = [4096, 4096];
    // RLIMIT_NOFILE(7)：与 fs/context 默认一致
    lim[7] = [1024, 4096];
    // RLIMIT_SIGPENDING(11)
    lim[11] = [4096, 4096];
    // RLIMIT_MSGQUEUE(12)：Linux MQ_BYTES_MAX = 819200
    lim[12] = [819_200, 819_200];
    // RLIMIT_NICE(13) / RLIMIT_RTPRIO(14)
    lim[13] = [0, 0];
    lim[14] = [0, 0];
    lim
}

/// 把字节串截断并补 NUL 编码为 16 字节线程名（PR_SET_NAME / TASK_COMM_LEN=16）。
pub fn comm_from_bytes(src: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let n = src
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(src.len())
        .min(15);
    out[..n].copy_from_slice(&src[..n]);
    out
}

/// 取路径末段文件名并编码为 16 字节线程名（execve 更新 comm 语义）。
pub fn comm_from_path(path: &str) -> [u8; 16] {
    let base = path.rsplit('/').next().unwrap_or(path);
    comm_from_bytes(base.as_bytes())
}

/// pidfd(2) 共享进程实例状态：锁外供 poll/epoll 查询退出状态与边沿版本，防止 PID 复用误判。
pub struct PidFdState {
    pid: Pid,
    exited: AtomicBool,
    event_gen: AtomicU64,
}

impl PidFdState {
    /// 创建指定进程的 `PidFdState` 状态。
    pub fn new(pid: Pid, exited: bool) -> Self {
        Self {
            pid,
            exited: AtomicBool::new(exited),
            event_gen: AtomicU64::new(1),
        }
    }

    /// 返回该进程句柄绑定的进程号。
    pub fn pid(&self) -> Pid {
        self.pid
    }

    /// 返回该 pidfd 对应的定向唤醒键（高位标签 `1 << 61`，避免广播惊群）。
    pub fn wake_id(&self) -> u64 {
        (1u64 << 61) | (self.pid as u64)
    }

    /// 返回绑定进程是否已退出。
    pub fn is_exited(&self) -> bool {
        self.exited.load(Ordering::Acquire)
    }

    /// 返回退出事件边沿版本号，供 `epoll` 边沿触发判定。
    pub fn event_gen(&self) -> u64 {
        self.event_gen.load(Ordering::Acquire)
    }

    /// 标记进程已退出并递增事件版本号。
    pub fn mark_exited(&self) {
        self.exited.store(true, Ordering::Release);
        self.event_gen.fetch_add(1, Ordering::AcqRel);
    }
}

/// 进程资源使用统计（供 `getrusage`、`wait4`、`waitid` 与 `/proc/<pid>/stat` 共用）。
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RusageStats {
    pub user_ns: u64,
    pub system_ns: u64,
    /// 历史最大常驻集大小（KiB，对应 `ru_maxrss`；子进程聚合取最大值）。
    pub max_rss_kib: u64,
    /// 次缺页数（对应 `ru_minflt`；子进程聚合求和）。
    pub minflt: u64,
    /// 主缺页数（对应 `ru_majflt`；子进程聚合求和）。
    pub majflt: u64,
}

/// `/proc/<pid>/stat` 所需的只读快照统计（由 `REGISTRY` 持锁点单向同步至 `PROC_TABLE`）。
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcStatSnapshot {
    pub minflt: u64,
    pub cminflt: u64,
    pub majflt: u64,
    pub cmajflt: u64,
    /// 用户态 CPU 时间（100 Hz tick = ns / 10_000_000）。
    pub utime: u64,
    /// 内核态 CPU 时间（100 Hz tick）。
    pub stime: u64,
    /// 已收割子进程用户态 CPU 时间（100 Hz tick）。
    pub cutime: u64,
    /// 已收割子进程内核态 CPU 时间（100 Hz tick）。
    pub cstime: u64,
    /// 线程组当前线程数（僵尸或已无活跃线程时按 1 兜底）。
    pub num_threads: usize,
    /// 虚拟地址空间映射总字节数（`/proc/<pid>/stat` 字段 23）。
    pub vsize: u64,
    /// 当前锁定映射总字节数（`/proc/<pid>/status` 的 `VmLck` 字段）。
    pub vmlck: u64,
    /// 当前驻留物理页数（`/proc/<pid>/stat` 字段 24）。
    pub rss: usize,
}

/// 作业控制停止/继续状态与待向父进程上报的 wait 事件（一进程组一份）。
#[derive(Debug, Clone, Copy, Default)]
pub struct JobControlState {
    /// 当前是否处于作业控制停止态（Stopped，`/proc/<pid>/stat` 显示为 `T`）。
    pub stopped: bool,
    /// 最近一次进入停止态的信号号（SIGSTOP/SIGTSTP/SIGTTIN/SIGTTOU）。
    pub stop_sig: u8,
    /// 是否有尚未被父进程 `wait4(WUNTRACED)` / `waitid(WSTOPPED)` 消费的停止事件。
    pub stop_pending: bool,
    /// 是否有尚未被父进程 `wait4(WCONTINUED)` / `waitid(WCONTINUED)` 消费的继续事件。
    pub cont_pending: bool,
}

/// 进程注册表条目：Task 之外的全部资源与终态。
/// 生命周期：wait 成功收割即删除；孤儿过继 init，运行时间累归丢弃。
/// 表内只存活跃进程与未被收割的僵尸。
pub struct ProcessRecord {
    user_ns: u64,
    system_ns: u64,
    max_rss_kib: u64,
    minflt: u64,
    majflt: u64,
    child_user_ns: u64,
    child_system_ns: u64,
    child_max_rss_kib: u64,
    child_minflt: u64,
    child_majflt: u64,
    fs: Option<crate::fs::context::Context>,
    /// 信号状态（模型见 signal 模块）。
    pub signal: SignalGroup,
    pub pid: Pid,
    pub name: &'static str,
    /// 用户任务的地址空间（单核凭证包装，见 mm::address_space::
    /// LocalSpace）；内核任务与已退出任务为 None。
    /// 放注册表不放 Task 的原因见模块契约“数据模型”。
    pub space: Option<LocalSpace>,
    pub exit: Option<ExitInfo>,
    pub parent: Pid,
    /// 进程组标识与会话标识；fork 继承，exec 保留。
    pub pgid: Pid,
    pub sid: Pid,
    /// 控制终端标识；fork 继承，setsid 清除，TIOCSCTTY/TIOCNOTTY 更新。
    pub ctty: crate::fs::pty::Ctty,
    /// 是否执行过 execve；setpgid 据此拒绝修改子进程的进程组。
    pub did_exec: bool,
    /// 凭证；fork 继承，exec 保留。
    pub creds: Credentials,
    /// ITIMER_REAL 定时器：(下次单调触发时刻, 重复周期)；fork 清零，exec 保留。
    pub itimer_real: Option<(core::time::Duration, core::time::Duration)>,
    /// ITIMER_VIRTUAL 定时器：(剩余用户态纳秒, 重复周期纳秒)；fork 清零，exec 保留。
    pub itimer_virtual: Option<(u64, u64)>,
    /// ITIMER_PROF 定时器：(剩余用户+内核态纳秒, 重复周期纳秒)；fork 清零，exec 保留。
    pub itimer_prof: Option<(u64, u64)>,
    /// POSIX 进程定时器（timer_create）；不跨 fork 继承，exec/exit 时清空。
    pub posix_timers: Vec<posix_timer::PosixTimer>,
    /// 下一个待分配的 POSIX 定时器 ID（timer_t，非负递增）。
    pub next_timer_id: i32,
    /// 16 项 POSIX 资源限额（DATA/STACK/MEMLOCK/AS 与 space 同步，NOFILE/FSIZE/LOCKS 与 fs 同步）。
    pub rlimits: [[u64; 2]; RLIM_NLIMITS],
    /// 上一次因超 `RLIMIT_CPU` 软限额发送 `SIGXCPU` 时的累计整秒（u64::MAX 表示尚未发送）。
    pub rlimit_cpu_last_sig_sec: u64,
    /// PR_SET_DUMPABLE / PR_GET_DUMPABLE（0=不可转储，1=可转储；fork 继承，exec 重置为 1）。
    pub dumpable: u8,
    /// PR_SET_KEEPCAPS / PR_GET_KEEPCAPS（fork 继承，exec 清零）。
    pub keepcaps: bool,
    /// PR_SET_CHILD_SUBREAPER / PR_GET_CHILD_SUBREAPER（fork 清零，exec 保留）。
    pub child_subreaper: bool,
    /// PR_SET_THP_DISABLE / PR_GET_THP_DISABLE（fork 继承，exec 保留）。
    pub thp_disable: bool,
    /// PR_CAPBSET_READ / PR_CAPBSET_DROP 能力边界集（fork 继承，exec 保留）。
    pub cap_bset: u64,
    /// PR_SET_SECUREBITS / PR_GET_SECUREBITS（fork 继承，exec 保留）。
    pub securebits: u32,
    /// 子进程退出时发送给父进程的信号号（默认 SIGCHLD=17，clone3 可设为 0 或其他合法信号）。
    pub exit_signal: u8,
    /// membarrier(2) 已注册的私有加速屏障命令位掩码（fork 继承，exec 清零）。
    pub membarrier_registered: u32,
    /// ioprio_set(2) / ioprio_get(2) I/O 调度优先级（默认 0 即 IOPRIO_CLASS_NONE；fork 继承）。
    pub ioprio: u16,
    /// personality(2) 执行域标志（默认 0 即 PER_LINUX；fork 继承，exec 保留）。
    pub personality: u32,
    /// pidfd_open(2) 按需创建的进程实例句柄，退出时置位并唤醒 poll/epoll。
    pub pidfd_state: Option<Arc<PidFdState>>,
    /// 进程级密钥环槽（进程密钥环、会话密钥环与默认 reqkey 策略，零堆分配）。
    pub keyring: keyring::ProcessKeyrings,
    /// 作业控制停止/继续状态机（fork 清零，退出清零）。
    pub jobctl: JobControlState,
}

impl ProcessRecord {
    /// 当前进程自身的资源使用统计（`RUSAGE_SELF` / `RUSAGE_THREAD`）。
    pub(crate) fn self_rusage(&self) -> RusageStats {
        let (sp_max_rss, sp_minflt, sp_majflt) = self
            .space
            .as_ref()
            .map(|s| {
                let sp = s.as_space();
                (sp.max_rss_kib(), sp.minflt(), sp.majflt())
            })
            .unwrap_or((0, 0, 0));
        RusageStats {
            user_ns: self.user_ns,
            system_ns: self.system_ns,
            max_rss_kib: self.max_rss_kib.max(sp_max_rss),
            minflt: self.minflt.saturating_add(sp_minflt),
            majflt: self.majflt.saturating_add(sp_majflt),
        }
    }

    /// 已收割子进程累计的资源使用统计（`RUSAGE_CHILDREN`）。
    pub(crate) fn children_rusage(&self) -> RusageStats {
        RusageStats {
            user_ns: self.child_user_ns,
            system_ns: self.child_system_ns,
            max_rss_kib: self.child_max_rss_kib,
            minflt: self.child_minflt,
            majflt: self.child_majflt,
        }
    }

    /// 进程自身及其全部已收割子进程的总资源使用统计（用于 `wait4`/`waitid` 回写及向上归属父进程）。
    pub(crate) fn total_rusage(&self) -> RusageStats {
        let own = self.self_rusage();
        RusageStats {
            user_ns: own.user_ns.saturating_add(self.child_user_ns),
            system_ns: own.system_ns.saturating_add(self.child_system_ns),
            max_rss_kib: own.max_rss_kib.max(self.child_max_rss_kib),
            minflt: own.minflt.saturating_add(self.child_minflt),
            majflt: own.majflt.saturating_add(self.child_majflt),
        }
    }

    /// 收割子进程后把子进程总资源归并到当前进程的 `RUSAGE_CHILDREN` 统计：
    /// CPU 时间与缺页计数求和，`ru_maxrss` 取最大值。
    pub(crate) fn absorb_child(&mut self, child: RusageStats) {
        self.child_user_ns = self.child_user_ns.saturating_add(child.user_ns);
        self.child_system_ns = self.child_system_ns.saturating_add(child.system_ns);
        self.child_max_rss_kib = self.child_max_rss_kib.max(child.max_rss_kib);
        self.child_minflt = self.child_minflt.saturating_add(child.minflt);
        self.child_majflt = self.child_majflt.saturating_add(child.majflt);
    }
}

/// 线程记录：线程私有的信号状态与 prctl 属性。地址空间等组级资源在 ProcessRecord。
pub struct ThreadRecord {
    pub tid: Pid,
    /// 所属线程组；单线程进程里与 tid 相同。
    pub tgid: Pid,
    /// 屏蔽字与备用栈；处置表与进程定向挂起在组记录里。
    pub signal: ThreadSig,
    pub clear_child_tid: usize,
    /// set_robust_list(2) 登记的用户态健壮互斥锁链表头地址，0 表示未登记。
    pub robust_list: usize,
    /// PR_SET_NAME / PR_GET_NAME 线程名（最长 15 字节加末尾 NUL）。
    pub comm: [u8; 16],
    /// PR_SET_PDEATHSIG：父进程退出时发送的信号号（0 表示未设置；fork/clone 清零）。
    pub pdeath_signal: u8,
    /// PR_SET_TIMERSLACK / PR_GET_TIMERSLACK（纳秒；fork/exec 继承）。
    pub timer_slack_ns: u64,
    /// 默认定时器松弛值（PR_SET_TIMERSLACK(0) 的恢复目标；fork/clone 继承父当前值）。
    pub default_timer_slack_ns: u64,
    /// PR_SET_NO_NEW_PRIVS：置位后不可撤销，跨 fork/clone/exec 继承。
    pub no_new_privs: bool,
    /// 阻塞管道大块写入跨挂起重启时的已写字节数（仅在返回 WouldBlock 保留 syscall PC 时非零）。
    pub pipe_write_done: usize,
    /// 线程私有密钥环 serial（0 表示尚未创建，零堆分配）。
    pub thread_keyring: i32,
}

/// 子进程进入停止或恢复运行时向父进程投递 `SIGCHLD`（`CLD_STOPPED` / `CLD_CONTINUED`）；
/// 若父进程设置了 `SA_NOCLDSTOP` 或 `SIG_IGN` 则抑制 `SIGCHLD`（但不影响 `wait4`/`waitid` 事件消费）。
/// 调用方须已持 `REGISTRY` 锁。
pub(super) fn notify_parent_jobctl(
    reg: &mut Registry,
    child_tgid: Pid,
    parent_pid: Pid,
    code: i32,
    sig: u8,
) {
    let init = INIT_PID.load(core::sync::atomic::Ordering::Relaxed);
    if parent_pid == 0 || parent_pid == init {
        return;
    }
    let parent_tgid = reg.thread(parent_pid).map_or(parent_pid, |t| t.tgid);
    let parent_blocked = reg.thread(parent_pid).map_or(0, |t| t.signal.blocked());
    let Some(parent) = reg
        .records
        .iter_mut()
        .find(|r| r.pid == parent_tgid && r.exit.is_none())
    else {
        return;
    };
    let d = parent.signal.disposition(SIGCHLD);
    if d.handler == SIG_IGN || d.flags & SA_NOCLDSTOP != 0 {
        return;
    }
    let slot = SigInfoSlot {
        code,
        pid: child_tgid as u32,
        status: sig as i32,
        ..Default::default()
    };
    parent.signal.generate(SIGCHLD, slot, parent_blocked);
}

/// 信号产生时的作业控制副作用（须已持 `REGISTRY` 锁，在 `generate`/`generate_thread` 之前调用）：
/// - `SIGKILL`：清除全部待处理停止信号，若目标已停止则立即解除停止并唤醒；
/// - `SIGCONT`：无论屏蔽/处置，均清除待处理停止信号；若目标正处于停止态则恢复运行、
///   登记 `cont_pending`、按父进程 `SA_NOCLDSTOP` 通知 `CLD_CONTINUED` 并唤醒停止线程与等待父进程；
/// - 停止信号（`SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU`）：清除待处理 `SIGCONT`。
pub(super) fn deliver_jobctl_side_effects(reg: &mut Registry, group_index: usize, sig: u8) {
    let tgid = reg.records[group_index].pid;
    if sig == SIGKILL {
        reg.records[group_index]
            .signal
            .clear_mask(STOP_SIGNALS_MASK);
        for t in reg.threads.iter_mut().filter(|t| t.tgid == tgid) {
            t.signal.clear_mask(STOP_SIGNALS_MASK);
        }
        if reg.records[group_index].jobctl.stopped {
            reg.records[group_index].jobctl.stopped = false;
            reg.records[group_index].jobctl.stop_pending = false;
            proc_table_set_state(tgid, b'R');
            sched::request_stopped_wake();
        }
    } else if sig == SIGCONT {
        reg.records[group_index]
            .signal
            .clear_mask(STOP_SIGNALS_MASK);
        for t in reg.threads.iter_mut().filter(|t| t.tgid == tgid) {
            t.signal.clear_mask(STOP_SIGNALS_MASK);
        }
        if reg.records[group_index].jobctl.stopped {
            reg.records[group_index].jobctl.stopped = false;
            reg.records[group_index].jobctl.stop_pending = false;
            reg.records[group_index].jobctl.cont_pending = true;
            let parent_pid = reg.records[group_index].parent;
            let parent_tgid = reg.thread(parent_pid).map_or(parent_pid, |t| t.tgid);
            proc_table_set_state(tgid, b'R');
            notify_parent_jobctl(reg, tgid, parent_pid, CLD_CONTINUED, SIGCONT);
            sched::request_stopped_wake();
            sched::request_child_wake_for(parent_tgid);
        }
    } else if STOP_SIGNALS_MASK.has(sig) {
        let cont_mask = 1u64 << (SIGCONT - 1);
        reg.records[group_index].signal.clear_mask(cont_mask);
        for t in reg.threads.iter_mut().filter(|t| t.tgid == tgid) {
            t.signal.clear_mask(cont_mask);
        }
    }
}

/// 将 `pid` 所在线程组切入作业控制停止态并按需通知父进程；若已退出或有 `SIGKILL` 返回 false。
/// 调用方须已持 `REGISTRY` 锁。
pub(super) fn mark_group_stopped(reg: &mut Registry, pid: Pid, sig: u8) -> bool {
    let Some(idx) = reg.group_index(pid) else {
        return false;
    };
    if reg.records[idx].exit.is_some()
        || reg.records[idx].signal.pending().has(SIGKILL)
        || reg
            .thread(pid)
            .is_some_and(|t| t.signal.pending().has(SIGKILL))
    {
        return false;
    }
    let tgid = reg.records[idx].pid;
    let parent_pid = reg.records[idx].parent;
    if !reg.records[idx].jobctl.stopped {
        reg.records[idx].jobctl.stopped = true;
        sched::bump_signal_gen();
        reg.records[idx].jobctl.stop_sig = sig;
        reg.records[idx].jobctl.stop_pending = true;
        reg.records[idx].jobctl.cont_pending = false;
        let parent_tgid = reg.thread(parent_pid).map_or(parent_pid, |t| t.tgid);
        proc_table_set_state(tgid, b'T');
        notify_parent_jobctl(reg, tgid, parent_pid, CLD_STOPPED, sig);
        sched::request_child_wake_for(parent_tgid);
    }
    true
}

/// 向目标进程组内全部存活进程投递控制终端/作业控制信号（调用方不得持 REGISTRY 锁）。
pub(crate) fn send_pgrp_signal(pgid: i32, sig: u8) {
    if pgid <= 0 || !(1..=64).contains(&sig) {
        return;
    }
    let target = pgid as usize;
    let mut reg = REGISTRY.lock();
    let mut indices = [0usize; 64];
    let mut count = 0usize;
    for (idx, rec) in reg.records.iter().enumerate() {
        if rec.exit.is_none() && rec.pgid == target && count < indices.len() {
            indices[count] = idx;
            count += 1;
        }
    }
    for &idx in &indices[..count] {
        let pid = reg.records[idx].pid;
        deliver_jobctl_side_effects(&mut reg, idx, sig);
        let blocked = reg.thread(pid).map_or(0, |t| t.signal.blocked());
        reg.records[idx].signal.generate(
            sig,
            signal::SigInfoSlot {
                code: 0x80, // SI_KERNEL
                ..Default::default()
            },
            blocked,
        );
    }
}

/// 向 `O_ASYNC` 属主（线程、线程组或进程组）投递 `SIGIO` 或 `F_SETSIG` 信号。
/// 调用方不得持有 `REGISTRY` 或文件/网络锁。
pub(crate) fn send_async_io_signal(
    owner_type: i32,
    owner_pid: i32,
    configured_sig: u8,
    si_code: i32,
    band: i64,
    fd_hint: i32,
) {
    if owner_pid <= 0 || configured_sig > 64 {
        return;
    }
    let sig = if configured_sig == 0 {
        signal::SIGIO
    } else {
        configured_sig
    };
    let slot = if configured_sig == 0 {
        signal::SigInfoSlot {
            code: 0x80, // SI_KERNEL
            ..Default::default()
        }
    } else {
        signal::SigInfoSlot {
            code: si_code,
            band,
            fd: Some(fd_hint),
            ..Default::default()
        }
    };
    let target = owner_pid as usize;
    let delivered = {
        let mut locked = REGISTRY.lock();
        let reg = &mut *locked;
        let mut sent = false;
        match owner_type {
            crate::fs::fasync::F_OWNER_TID => {
                if let Some(tgid) = reg.thread(target).map(|t| t.tgid) {
                    if let Some(idx) = reg.group_index(tgid) {
                        if reg.records[idx].exit.is_none() {
                            if let Some(t) = reg.threads.iter_mut().find(|t| t.tid == target) {
                                signal::generate_thread(
                                    &reg.records[idx].signal,
                                    &mut t.signal,
                                    sig,
                                    slot,
                                );
                                sent = true;
                            }
                        }
                    }
                }
            }
            crate::fs::fasync::F_OWNER_PID => {
                if let Some(idx) = reg.group_index(target) {
                    if reg.records[idx].exit.is_none() {
                        let sig_bit: signal::SignalSet = 1u64 << (sig - 1);
                        let all_blocked = reg
                            .threads
                            .iter()
                            .filter(|t| t.tgid == target)
                            .all(|t| t.signal.blocked() & sig_bit != 0);
                        let blocked = if all_blocked { sig_bit } else { 0 };
                        reg.records[idx].signal.generate(sig, slot, blocked);
                        sent = true;
                    }
                }
            }
            crate::fs::fasync::F_OWNER_PGRP => {
                let mut indices = [0usize; 64];
                let mut count = 0usize;
                for (idx, rec) in reg.records.iter().enumerate() {
                    if rec.exit.is_none() && rec.pgid == target && count < indices.len() {
                        indices[count] = idx;
                        count += 1;
                    }
                }
                let sig_bit: signal::SignalSet = 1u64 << (sig - 1);
                for &idx in &indices[..count] {
                    let tgid = reg.records[idx].pid;
                    let all_blocked = reg
                        .threads
                        .iter()
                        .filter(|t| t.tgid == tgid)
                        .all(|t| t.signal.blocked() & sig_bit != 0);
                    let blocked = if all_blocked { sig_bit } else { 0 };
                    reg.records[idx].signal.generate(sig, slot, blocked);
                    sent = true;
                }
            }
            _ => {}
        }
        sent
    };
    if delivered {
        sched::request_pipe_id_wake(signal::SIGNALFD_WAKE_ID);
    }
}

/// 查询进程的 `(pgid, sid, ctty, is_orphaned_pgrp)`（调用方不得持 REGISTRY 锁）。
pub(crate) fn process_jobctl_info(tgid: u32) -> Option<(usize, usize, crate::fs::pty::Ctty, bool)> {
    let reg = REGISTRY.lock();
    let rec = reg.group(tgid as usize)?;
    if rec.exit.is_some() {
        return None;
    }
    let orphaned = is_orphaned_pgrp(&reg, rec.pgid, rec.sid);
    Some((rec.pgid, rec.sid, rec.ctty, orphaned))
}

/// 为同一会话内全部存活进程设置控制终端（TIOCSCTTY / TIOCNOTTY 使用）。
pub(crate) fn set_session_ctty(sid: usize, ctty: crate::fs::pty::Ctty) {
    if sid == 0 {
        return;
    }
    let mut reg = REGISTRY.lock();
    for rec in reg.records.iter_mut() {
        if rec.exit.is_none() && rec.sid == sid {
            rec.ctty = ctty;
        }
    }
}

/// 清除单个进程的控制终端绑定（非会话首进程调用 `TIOCNOTTY`）。
pub(crate) fn clear_process_ctty(tgid: u32) {
    let mut reg = REGISTRY.lock();
    if let Some(rec) = reg.group_mut(tgid as usize) {
        rec.ctty = crate::fs::pty::Ctty::None;
    }
}

/// 判断目标进程对信号 `sig` 是否处于忽略（SIG_IGN）或屏蔽状态。
pub(crate) fn signal_ignored_or_blocked(tgid: u32, sig: u8) -> bool {
    let reg = REGISTRY.lock();
    let Some(rec) = reg.group(tgid as usize) else {
        return false;
    };
    if rec.signal.disposition(sig).handler == signal::SIG_IGN {
        return true;
    }
    reg.thread(tgid as usize)
        .is_some_and(|t| t.signal.blocked().has(sig))
}

/// 检查 `pgid` 是否属于会话 `sid` 中的活跃进程组（TIOCSPGRP 校验）。
pub(crate) fn pgrp_in_session(pgid: i32, sid: usize) -> bool {
    if pgid <= 0 || sid == 0 {
        return false;
    }
    let target = pgid as usize;
    let reg = REGISTRY.lock();
    reg.records
        .iter()
        .any(|r| r.exit.is_none() && r.pgid == target && r.sid == sid)
}

/// 判断进程组 `(pgid, sid)` 是否已成为孤儿进程组（POSIX.1-2008）：
/// 当且仅当组内存在至少一个存活成员，且没有任何存活成员的存活父进程位于同会话的不同进程组。
fn is_orphaned_pgrp(reg: &Registry, pgid: Pid, sid: Pid) -> bool {
    let mut has_live_member = false;
    for r in &reg.records {
        if r.exit.is_some() || r.pgid != pgid || r.sid != sid {
            continue;
        }
        has_live_member = true;
        let parent_tgid = reg.thread(r.parent).map_or(r.parent, |t| t.tgid);
        if let Some(p) = reg
            .records
            .iter()
            .find(|p| p.pid == parent_tgid && p.exit.is_none())
        {
            if p.sid == sid && p.pgid != pgid {
                return false;
            }
        }
    }
    has_live_member
}

/// 若进程组 `(pgid, sid)` 为孤儿进程组且组内存在处于作业控制停止态的成员，
/// 按 POSIX 语义向组内全部存活成员依次发送 `SIGHUP` 与 `SIGCONT` 并唤醒。
pub(super) fn check_orphaned_pgrp(reg: &mut Registry, pgid: Pid, sid: Pid) {
    if pgid == 0 || sid == 0 || !is_orphaned_pgrp(reg, pgid, sid) {
        return;
    }
    let has_stopped = reg
        .records
        .iter()
        .any(|r| r.exit.is_none() && r.pgid == pgid && r.sid == sid && r.jobctl.stopped);
    if !has_stopped {
        return;
    }
    let mut woke_any = false;
    let len = reg.records.len();
    for idx in 0..len {
        if reg.records[idx].exit.is_some()
            || reg.records[idx].pgid != pgid
            || reg.records[idx].sid != sid
        {
            continue;
        }
        let tgid = reg.records[idx].pid;
        let blocked = reg
            .threads
            .iter()
            .find(|t| t.tgid == tgid)
            .map_or(0, |t| t.signal.blocked());
        reg.records[idx]
            .signal
            .generate(signal::SIGHUP, SigInfoSlot::default(), blocked);
        deliver_jobctl_side_effects(reg, idx, signal::SIGCONT);
        reg.records[idx]
            .signal
            .generate(signal::SIGCONT, SigInfoSlot::default(), blocked);
        woke_any = true;
    }
    if woke_any {
        sched::request_signal_wake();
        sched::request_stopped_wake();
    }
}

/// 统计全系统存活进程中打开指定普通文件 inode 的去重 OFD 总数与可写 OFD 数（仅 `F_SETLEASE` 慢路径调用）。
pub fn count_inode_opens(
    target_ino: u32,
    current_ctx: &crate::fs::context::Context,
) -> (usize, usize) {
    let mut seen = Vec::new();
    let mut total = 0usize;
    let mut writers = 0usize;
    current_ctx.count_inode_opens_into(target_ino, &mut seen, &mut total, &mut writers);
    let reg = REGISTRY.lock();
    for rec in &reg.records {
        if rec.exit.is_none() {
            if let Some(fs) = rec.fs.as_ref() {
                fs.count_inode_opens_into(target_ino, &mut seen, &mut total, &mut writers);
            }
        }
    }
    (total, writers)
}

/// 注册表本体。pid 0 保留（"无任务"标识）。
pub(super) struct Registry {
    next_pid: Pid,
    records: Vec<ProcessRecord>,
    threads: Vec<ThreadRecord>,
}

static REGISTRY: DebugMutex<Registry> = DebugMutex::new(
    "REGISTRY",
    Registry {
        next_pid: 1,
        records: Vec::new(),
        threads: Vec::new(),
    },
);

impl Registry {
    /// 按 tid 取线程记录。
    pub(crate) fn thread(&self, tid: Pid) -> Option<&ThreadRecord> {
        self.threads.iter().find(|t| t.tid == tid)
    }

    /// 按 tid 取可变的线程记录。
    pub(crate) fn thread_mut(&mut self, tid: Pid) -> Option<&mut ThreadRecord> {
        self.threads.iter_mut().find(|t| t.tid == tid)
    }

    /// 按 tid 删除线程记录。
    pub(crate) fn remove_thread(&mut self, tid: Pid) {
        self.threads.retain(|t| t.tid != tid);
    }

    /// 删除某线程组下全部线程记录。
    pub(crate) fn remove_group_threads(&mut self, tgid: Pid) {
        self.threads.retain(|t| t.tgid != tgid);
    }

    /// 判断候选号是否已被存活/僵尸进程、进程组、会话或子线程占用。
    fn is_pid_in_use(&self, pid: Pid) -> bool {
        self.records
            .iter()
            .any(|r| r.pid == pid || r.pgid == pid || r.sid == pid)
            || self.threads.iter().any(|t| t.tid == pid)
    }

    /// 统计当前归属 `ruid` 的存活任务（进程与线程）总数，供 `RLIMIT_NPROC` 校验。
    pub(super) fn count_tasks_for_ruid(&self, ruid: u32) -> usize {
        let mut count = 0usize;
        for r in &self.records {
            if r.exit.is_none() && r.creds.ruid == ruid {
                let threads = self.threads.iter().filter(|t| t.tgid == r.pid).count();
                count = count.saturating_add(threads.max(1));
            }
        }
        count
    }

    /// 统计目标线程组（组级 + 组内全部线程）当前已排队的信号实例总数（供 `RLIMIT_SIGPENDING` 限额校验）。
    pub(crate) fn group_pending_count(&self, tgid: Pid) -> usize {
        let group_n = self
            .records
            .iter()
            .find(|r| r.pid == tgid)
            .map_or(0, |r| r.signal.pending_count());
        let threads_n: usize = self
            .threads
            .iter()
            .filter(|t| t.tgid == tgid)
            .map(|t| t.signal.pending_count())
            .sum();
        group_n.saturating_add(threads_n)
    }

    /// 把线程号或进程号解析为线程组下标：先按 tid 查线程记录取其 tgid，找不到时按组记录自身的 pid 匹配。
    pub(crate) fn group_index(&self, pid: Pid) -> Option<usize> {
        let tgid = match self.thread(pid) {
            Some(thread) => thread.tgid,
            None => pid,
        };
        self.records.iter().position(|r| r.pid == tgid)
    }

    /// 按线程号或进程号取所属线程组记录。
    pub(crate) fn group(&self, pid: Pid) -> Option<&ProcessRecord> {
        self.records.get(self.group_index(pid)?)
    }

    /// 按线程号或进程号取所属线程组记录的可变引用。
    pub(crate) fn group_mut(&mut self, pid: Pid) -> Option<&mut ProcessRecord> {
        let index = self.group_index(pid)?;
        self.records.get_mut(index)
    }
}

/// 从 `REGISTRY` 短锁租借当前进程的地址空间与文件系统上下文，在 `REGISTRY` 锁外执行
/// 文件/网络/内存/磁盘 I/O 及缺页调页，离开作用域（含提前返回）自动短锁归还。
/// 前提：单核关中断协作调度下，持租借期间不发生上下文切换，无其他执行流访问本进程记录。
pub(crate) struct ProcessLease {
    tgid: Pid,
    space: Option<LocalSpace>,
    fs: Option<crate::fs::context::Context>,
    pipe_write_done: usize,
}

impl ProcessLease {
    fn take_holding(
        reg: &mut Registry,
        pid: Pid,
    ) -> Result<(Self, Credentials), crate::syscall::Errno> {
        use crate::syscall::Errno;
        let pipe_write_done = reg.thread(pid).map_or(0, |t| t.pipe_write_done);
        let rec = reg.group_mut(pid).ok_or(Errno::NoProcess)?;
        if rec.space.is_none() || rec.fs.is_none() {
            return Err(Errno::Invalid);
        }
        let creds = rec.creds.try_clone().map_err(|_| Errno::NoMem)?;
        let tgid = rec.pid;
        // 克隆地址空间共享句柄（不置空 rec.space，兼容 vfork / CLONE_VM 共享地址空间）。
        let space = rec.space.clone();
        let fs = rec.fs.take();
        Ok((
            Self {
                tgid,
                space,
                fs,
                pipe_write_done,
            },
            creds,
        ))
    }

    /// 短锁租借指定任务所属线程组的 `(space, fs)`、管道写进度与凭证副本。
    /// 任一资源缺失或凭证预留失败时保持注册表不变并返回错误。
    pub(crate) fn take(pid: Pid) -> Result<(Self, Credentials), crate::syscall::Errno> {
        let mut reg = REGISTRY.lock();
        Self::take_holding(&mut reg, pid)
    }

    /// 短锁合并记账用户态耗时并租借指定任务所属线程组的 `(space, fs)`、管道写进度与凭证副本。
    /// 返回 `(租借结果, 是否需要刷新硬件定时器)`；任一资源缺失或凭证预留失败时保持注册表不变。
    pub(crate) fn take_with_user_time(
        pid: Pid,
        user_delta: u64,
    ) -> (Result<(Self, Credentials), crate::syscall::Errno>, bool) {
        use crate::syscall::Errno;
        let mut reg = REGISTRY.lock();
        let (tgid, pipe_write_done) = match reg.thread(pid) {
            Some(t) => (t.tgid, t.pipe_write_done),
            None => (pid, 0),
        };
        let Some(idx) = reg.records.iter().position(|r| r.pid == tgid) else {
            return (Err(Errno::NoProcess), false);
        };
        let sync_ticks = {
            let rec = &mut reg.records[idx];
            let old_ticks = rec.user_ns / 10_000_000;
            rec.user_ns = rec.user_ns.saturating_add(user_delta);
            rec.user_ns / 10_000_000 != old_ticks
        };
        if sync_ticks {
            proc_sync_stats_holding(&reg, pid);
        }
        let itimer_refresh = account_cpu_itimers_at(&mut reg, idx, user_delta, 0);
        let rec = &mut reg.records[idx];
        if rec.space.is_none() || rec.fs.is_none() {
            return (Err(Errno::Invalid), itimer_refresh);
        }
        let creds = match rec.creds.try_clone() {
            Ok(c) => c,
            Err(_) => return (Err(Errno::NoMem), itimer_refresh),
        };
        let space = rec.space.clone();
        let fs = rec.fs.take();
        (
            Ok((
                Self {
                    tgid,
                    space,
                    fs,
                    pipe_write_done,
                },
                creds,
            )),
            itimer_refresh,
        )
    }

    /// 仅短锁租借地址空间共享句柄（供用户缺页锁外调页使用，零凭证克隆与 `fs` 移动）。
    pub(crate) fn take_space(pid: Pid) -> Option<Self> {
        let reg = REGISTRY.lock();
        let rec = reg.group(pid)?;
        let tgid = rec.pid;
        let space = rec.space.clone()?;
        Some(Self {
            tgid,
            space: Some(space),
            fs: None,
            pipe_write_done: 0,
        })
    }

    pub(crate) fn tgid(&self) -> Pid {
        self.tgid
    }

    pub(crate) fn space(&self) -> crate::mm::address_space::SpaceGuard<'_> {
        self.space
            .as_ref()
            .expect("ProcessLease missing space")
            .as_space()
    }

    pub(crate) fn parts_mut(
        &mut self,
    ) -> (
        crate::mm::address_space::SpaceGuard<'_>,
        &mut crate::fs::context::Context,
        &mut usize,
    ) {
        let space = self
            .space
            .as_ref()
            .expect("ProcessLease missing space")
            .as_space();
        let fs = self.fs.as_mut().expect("ProcessLease missing fs");
        (space, fs, &mut self.pipe_write_done)
    }

    /// 归还租借资源并在同一把短 `REGISTRY` 锁内同步管道写进度、统计快照、可选内核态耗时记账与信号投递。
    /// 返回是否需要刷新硬件定时器。
    pub(crate) fn finish_with_sys_time(
        mut self,
        pid: Pid,
        send_signal: Option<u8>,
        sync_stats: bool,
        sys_delta: Option<u64>,
    ) -> bool {
        let space = self.space.take();
        let fs = self.fs.take();
        let pipe_write_done = self.pipe_write_done;
        drop(space);
        let mut reg = REGISTRY.lock();
        let blocked = if let Some(t) = reg.threads.iter_mut().find(|t| t.tid == pid) {
            t.pipe_write_done = pipe_write_done;
            t.signal.blocked()
        } else {
            0
        };
        let mut sys_ticked = false;
        let rec_idx = reg.records.iter().position(|r| r.pid == self.tgid);
        if let Some(idx) = rec_idx {
            let rec = &mut reg.records[idx];
            if let Some(f) = fs {
                rec.fs = Some(f);
            }
            if let Some(sig) = send_signal {
                rec.signal.generate(
                    sig,
                    SigInfoSlot {
                        pid: self.tgid as u32,
                        ..Default::default()
                    },
                    blocked,
                );
            }
            if let Some(spent) = sys_delta {
                let old_ticks = rec.system_ns / 10_000_000;
                rec.system_ns = rec.system_ns.saturating_add(spent);
                sys_ticked = rec.system_ns / 10_000_000 != old_ticks;
            }
        }
        if sync_stats || sys_ticked {
            proc_sync_stats_holding(&reg, pid);
        }
        if let (Some(spent), Some(idx)) = (sys_delta, rec_idx) {
            account_cpu_itimers_at(&mut reg, idx, 0, spent)
        } else {
            false
        }
    }

    /// 归还缺页租借的地址空间句柄并按需同步 `/proc` 内存统计快照。
    pub(crate) fn finish_space(mut self, pid: Pid, sync_stats: bool) {
        drop(self.space.take());
        if sync_stats {
            let reg = REGISTRY.lock();
            proc_sync_stats_holding(&reg, pid);
        }
    }
}

impl Drop for ProcessLease {
    fn drop(&mut self) {
        drop(self.space.take());
        let Some(fs) = self.fs.take() else {
            return;
        };
        let mut reg = REGISTRY.lock();
        if let Some(rec) = reg.records.iter_mut().find(|r| r.pid == self.tgid) {
            rec.fs = Some(fs);
        }
    }
}

/// `EXIT_REPORTS` 环形缓冲容量上限。
const MAX_EXIT_REPORTS: usize = 512;

/// 终态行积攒日志：保存最近 `MAX_EXIT_REPORTS` 条终态，并维护总计、异常退出、
/// 满容淘汰与 OOM 丢弃计数及最近一条丢弃项（优先保留异常退出），避免静默掩盖异常。
struct ExitReportLog {
    entries: VecDeque<(Pid, &'static str, ExitInfo)>,
    total: usize,
    abnormal_total: usize,
    evicted: usize,
    evicted_abnormal: usize,
    dropped_oom: usize,
    dropped_oom_abnormal: usize,
    last_dropped: Option<(Pid, &'static str, ExitInfo)>,
}

impl ExitReportLog {
    const fn new() -> Self {
        Self {
            entries: VecDeque::new(),
            total: 0,
            abnormal_total: 0,
            evicted: 0,
            evicted_abnormal: 0,
            dropped_oom: 0,
            dropped_oom_abnormal: 0,
            last_dropped: None,
        }
    }

    #[inline]
    fn is_abnormal(exit: ExitInfo) -> bool {
        !matches!(exit, ExitInfo::Exited(0))
    }

    /// 登记一条任务终态：满容时淘汰最旧条目并计入淘汰统计；预留失败时不丢统计，
    /// 累加 OOM 丢弃计数并以零堆分配保底保存最近一条丢弃项（异常退出优先）。
    fn record(&mut self, pid: Pid, name: &'static str, exit: ExitInfo) {
        self.record_inner(pid, name, exit, true);
    }

    fn record_inner(&mut self, pid: Pid, name: &'static str, exit: ExitInfo, allow_alloc: bool) {
        self.total = self.total.saturating_add(1);
        let abnormal = Self::is_abnormal(exit);
        if abnormal {
            self.abnormal_total = self.abnormal_total.saturating_add(1);
        }
        if self.entries.len() >= MAX_EXIT_REPORTS {
            if let Some((_, _, old)) = self.entries.pop_front() {
                self.evicted = self.evicted.saturating_add(1);
                if Self::is_abnormal(old) {
                    self.evicted_abnormal = self.evicted_abnormal.saturating_add(1);
                }
            }
        }
        let has_slot = self.entries.len() < self.entries.capacity();
        let can_push = self.entries.len() < MAX_EXIT_REPORTS
            && (has_slot || (allow_alloc && self.entries.try_reserve(1).is_ok()));
        if can_push {
            self.entries.push_back((pid, name, exit));
        } else {
            self.dropped_oom = self.dropped_oom.saturating_add(1);
            if abnormal {
                self.dropped_oom_abnormal = self.dropped_oom_abnormal.saturating_add(1);
            }
            let keep_existing_abnormal = self
                .last_dropped
                .is_some_and(|(_, _, prev)| Self::is_abnormal(prev))
                && !abnormal;
            if !keep_existing_abnormal {
                self.last_dropped = Some((pid, name, exit));
            }
        }
    }
}

/// 格式化单条终态报告文本。
fn format_exit_line(pid: Pid, name: &'static str, exit: ExitInfo) -> alloc::string::String {
    match exit {
        ExitInfo::Exited(code) => {
            alloc::format!("[task] pid {} ({}): exited with status {}", pid, name, code)
        }
        ExitInfo::Signaled { sig, fault, .. } => match fault {
            Some(f) => alloc::format!(
                "[task] pid {} ({}): killed by {:?} @ {:#x}, pc {:#x}",
                pid,
                name,
                f.kind,
                f.info,
                f.pc
            ),
            None => alloc::format!("[task] pid {} ({}): killed by signal {}", pid, name, sig),
        },
    }
}

/// 终态行积攒表：收割即删后注册表不留历史，输出推迟到时代结束，
/// 避免混入用户程序的测试输出块（官方 oracle 按 START/END 判定）。
static EXIT_REPORTS: DebugMutex<ExitReportLog> =
    DebugMutex::new("EXIT_REPORTS", ExitReportLog::new());

/// 元素数远小于容量时缩容，分配失败则保留原缓冲。
fn maybe_shrink_vec<T>(v: &mut Vec<T>, min_cap: usize) {
    if v.capacity() > min_cap * 2 && v.len() * 4 <= v.capacity() {
        let target = v.len().max(min_cap);
        let mut compact = Vec::new();
        if compact.try_reserve_exact(target).is_ok() {
            compact.append(v);
            *v = compact;
        }
    }
}

/// procfs 的独立进程快照表：Task 在注册/退出/收割的提交点同步维护，
/// FS 读路径只取本表（不回调 REGISTRY——syscall 分发已持有该锁，
/// 重入会自旋死锁）。锁序 REGISTRY → PROC_TABLE 单向（见契约 §5）。
pub(crate) struct ProcEntry {
    pub pid: u32,
    pub name: &'static str,
    /// PR_SET_NAME / execve 维护的 16 字节进程名（NUL 结尾）。
    pub comm: [u8; 16],
    /// execve 提交后的真实 argv（NUL 分隔、末尾 NUL）；未 exec 过为 None
    pub cmdline: Option<alloc::vec::Vec<u8>>,
    /// b'R' 用户任务运行中 / b'S' 内核任务 / b'Z' 已退出未收割
    pub state: u8,
    pub ppid: u32,
    /// 进程组与会话。
    pub pgid: u32,
    pub sid: u32,
    /// 真实、有效、保存、文件系统用的用户号在前，组号在后。
    pub ids: [u32; 8],
    /// 进程能力位快照：`[inheritable, permitted, effective]`（供 `/proc/<pid>/status`）。
    pub caps: [u64; 3],
    /// PR_SET_NO_NEW_PRIVS 状态（/proc/<pid>/status 的 NoNewPrivs 字段）。
    pub no_new_privs: bool,
    /// PR_SET_TIMERSLACK 当前值（/proc/<pid>/timerslack_ns）。
    pub timer_slack_ns: u64,
    /// `/proc/<pid>/stat` 统计快照（缺页、CPU tick、线程数、虚存与常驻页）。
    pub stats: ProcStatSnapshot,
    /// 所属线程组的活动线程 TID 快照（供 `/proc/<pid>/task` 目录枚举）。
    pub tids: alloc::vec::Vec<u32>,
}
static PROC_TABLE: DebugMutex<alloc::vec::Vec<ProcEntry>> =
    DebugMutex::new("PROC_TABLE", alloc::vec::Vec::new());

/// 注册段预留一个快照条目（可失败段调用；提交段的 push 不会再分配）。
pub(crate) fn proc_table_reserve() -> Result<(), crate::syscall::Errno> {
    PROC_TABLE
        .lock()
        .try_reserve(1)
        .map_err(|_| crate::syscall::Errno::NoMem)
}

/// 提交段写入快照条目（预留已成功，push 不再分配）。
pub(crate) fn proc_table_push(pid: Pid, name: &'static str, ppid: Pid, user: bool) {
    let state = if user { b'R' } else { b'S' };
    PROC_TABLE.lock().push(ProcEntry {
        pid: pid as u32,
        name,
        comm: comm_from_bytes(name.as_bytes()),
        cmdline: None,
        state,
        ppid: ppid as u32,
        pgid: pid as u32,
        sid: pid as u32,
        ids: [0; 8],
        caps: [0, CAP_FULL_SET, CAP_FULL_SET],
        no_new_privs: false,
        timer_slack_ns: DEFAULT_TIMER_SLACK_NS,
        stats: ProcStatSnapshot {
            num_threads: 1,
            ..ProcStatSnapshot::default()
        },
        tids: alloc::vec::Vec::new(),
    });
}

/// 更新快照中的 `/proc/<pid>/stat` 统计字段与活动线程 TID 列表。
pub(crate) fn proc_table_set_stats(pid: Pid, stats: ProcStatSnapshot, tids: &[u32]) {
    if let Some(e) = PROC_TABLE.lock().iter_mut().find(|e| e.pid as Pid == pid) {
        e.stats = stats;
        e.tids.clear();
        if e.tids.try_reserve(tids.len()).is_ok() {
            e.tids.extend_from_slice(tids);
        }
    }
}

/// FS 读接口：按 pid 取 `/proc/<pid>/task` 下的活动 TID 列表（至少包含主线程 pid）。
pub fn proc_table_tids(pid: u32) -> Option<alloc::vec::Vec<u32>> {
    let table = PROC_TABLE.lock();
    let e = table.iter().find(|e| e.pid == pid)?;
    let mut out = alloc::vec::Vec::new();
    if e.tids.is_empty() {
        if out.try_reserve_exact(1).is_ok() {
            out.push(pid);
        }
    } else if out.try_reserve_exact(e.tids.len()).is_ok() {
        out.extend_from_slice(&e.tids);
    }
    Some(out)
}

/// FS 读接口：按 pid 取 `/proc/<pid>/stat` 统计快照。
pub fn proc_table_stats(pid: u32) -> Option<ProcStatSnapshot> {
    PROC_TABLE
        .lock()
        .iter()
        .find(|e| e.pid == pid)
        .map(|e| e.stats)
}

/// 调用方已持 `REGISTRY` 锁时，将指定进程/线程所属线程组的最新统计同步到 `PROC_TABLE`。
/// 遵循单向锁序 `REGISTRY -> PROC_TABLE`。
fn proc_sync_stats_holding(reg: &Registry, pid: Pid) {
    let Some(rec) = reg.group(pid) else {
        return;
    };
    let own = rec.self_rusage();
    let (vsize, vmlck, rss) = rec
        .space
        .as_ref()
        .map(|s| {
            let sp = s.as_space();
            (sp.vsize_bytes(), sp.locked_bytes(), sp.rss_pages())
        })
        .unwrap_or((0, 0, 0));
    let mut tids = alloc::vec::Vec::new();
    for t in reg.threads.iter().filter(|t| t.tgid == rec.pid) {
        if tids.try_reserve(1).is_err() {
            break;
        }
        tids.push(t.tid as u32);
    }
    let num_threads = tids.len().max(1);
    proc_table_set_stats(
        rec.pid,
        ProcStatSnapshot {
            minflt: own.minflt,
            cminflt: rec.child_minflt,
            majflt: own.majflt,
            cmajflt: rec.child_majflt,
            utime: own.user_ns / 10_000_000,
            stime: own.system_ns / 10_000_000,
            cutime: rec.child_user_ns / 10_000_000,
            cstime: rec.child_system_ns / 10_000_000,
            num_threads,
            vsize,
            vmlck,
            rss,
        },
        &tids,
    );
}

/// 更新快照中的进程名（PR_SET_NAME / execve / fork 继承时同步）。
pub(crate) fn proc_table_set_comm(pid: Pid, comm: [u8; 16]) {
    if let Some(e) = PROC_TABLE.lock().iter_mut().find(|e| e.pid as Pid == pid) {
        e.comm = comm;
    }
}

/// 更新快照中的 NoNewPrivs 标志。
pub(crate) fn proc_table_set_no_new_privs(pid: Pid, value: bool) {
    if let Some(e) = PROC_TABLE.lock().iter_mut().find(|e| e.pid as Pid == pid) {
        e.no_new_privs = value;
    }
}

/// 更新快照中的 timer_slack_ns。
pub(crate) fn proc_table_set_timer_slack(pid: Pid, value: u64) {
    if let Some(e) = PROC_TABLE.lock().iter_mut().find(|e| e.pid as Pid == pid) {
        e.timer_slack_ns = value;
    }
}

/// 同步快照中的锁定映射字节数（供 `/proc/<pid>/status` 立即反映 `mlock*` / `munmap` 变更）。
pub(crate) fn proc_table_set_vmlck(pid: Pid, vmlck: u64) {
    if let Some(e) = PROC_TABLE.lock().iter_mut().find(|e| e.pid as Pid == pid) {
        e.stats.vmlck = vmlck;
    }
}

/// 孤儿或 subreaper 过继时同步子进程快照的父 pid。
pub(crate) fn proc_table_reparent(old_parent: Pid, new_parent: Pid) {
    let mut table = PROC_TABLE.lock();
    for e in table.iter_mut() {
        if e.ppid as Pid == old_parent {
            e.ppid = new_parent as u32;
        }
    }
}

/// FS 读接口：按 pid 取 16 字节 comm。
pub fn proc_table_comm(pid: u32) -> Option<[u8; 16]> {
    PROC_TABLE
        .lock()
        .iter()
        .find(|e| e.pid == pid)
        .map(|e| e.comm)
}

/// FS 读接口：按 pid 取 NoNewPrivs 状态。
pub fn proc_table_no_new_privs(pid: u32) -> bool {
    PROC_TABLE
        .lock()
        .iter()
        .find(|e| e.pid == pid)
        .is_some_and(|e| e.no_new_privs)
}

/// FS 读接口：按 pid 取 timer_slack_ns。
pub fn proc_table_timer_slack(pid: u32) -> Option<u64> {
    PROC_TABLE
        .lock()
        .iter()
        .find(|e| e.pid == pid)
        .map(|e| e.timer_slack_ns)
}

/// 把进程组、会话与凭证写入 procfs 快照；调用方须已持 REGISTRY 锁。
pub(crate) fn proc_table_sync(pid: Pid, pgid: Pid, sid: Pid, ids: [u32; 8], caps: [u64; 3]) {
    if let Some(e) = PROC_TABLE.lock().iter_mut().find(|e| e.pid as Pid == pid) {
        e.pgid = pgid as u32;
        e.sid = sid as u32;
        e.ids = ids;
        e.caps = caps;
    }
}

/// FS 读接口：按 pid 取能力位快照 `[inheritable, permitted, effective]`。
pub fn proc_table_caps(pid: u32) -> [u64; 3] {
    PROC_TABLE
        .lock()
        .iter()
        .find(|e| e.pid == pid)
        .map_or([0, CAP_FULL_SET, CAP_FULL_SET], |e| e.caps)
}

/// FS 读接口：按 pid 取进程组、会话与八个身份号，不存在返回 None。
pub fn proc_table_identity(pid: u32) -> Option<(u32, u32, [u32; 8])> {
    PROC_TABLE
        .lock()
        .iter()
        .find(|e| e.pid == pid)
        .map(|e| (e.pgid, e.sid, e.ids))
}

/// execve 发布段更新真实 argv（cmdline）。
pub(crate) fn proc_table_set_cmdline(pid: Pid, cmdline: alloc::vec::Vec<u8>) {
    if let Some(e) = PROC_TABLE.lock().iter_mut().find(|e| e.pid as Pid == pid) {
        e.cmdline = Some(cmdline);
    }
}

/// 退出时置僵尸态（EXIT_REPORTS 积攒点调用）。
pub(crate) fn proc_table_mark_zombie(pid: Pid) {
    if let Some(e) = PROC_TABLE.lock().iter_mut().find(|e| e.pid as Pid == pid) {
        e.state = b'Z';
    }
}

/// 调度器挂起/唤醒主线程时同步 procfs 进程状态（b'S' / b'R'；不覆盖已置位的 b'Z'）。
/// 锁序：SCHED → PROC_TABLE（叶子锁，无环）。
pub(crate) fn proc_table_set_state(pid: Pid, state: u8) {
    if let Some(e) = PROC_TABLE.lock().iter_mut().find(|e| e.pid as Pid == pid) {
        if e.state != b'Z' {
            e.state = state;
        }
    }
}

/// 收割时移除快照（wait 收割 / 孤儿即收 / 父退出清理，均在 REGISTRY 段）。
pub(crate) fn proc_table_remove_all<F: Fn(u32) -> bool>(pred: F) {
    let mut table = PROC_TABLE.lock();
    table.retain(|e| !pred(e.pid));
    maybe_shrink_vec(&mut table, 32);
}

/// procfs 快照条目：(pid, 登记名, 状态字符, 父 pid, exec 后 argv)
pub type ProcRow = (u32, &'static str, u8, u32, Option<alloc::vec::Vec<u8>>);

/// FS 读接口：有界快照（克隆必要字段，非僵尸态延迟查询调度器实时状态）。
pub fn proc_table_snapshot() -> alloc::vec::Vec<ProcRow> {
    let mut out = {
        let table = PROC_TABLE.lock();
        let mut v = alloc::vec::Vec::new();
        for e in table.iter() {
            if v.try_reserve_exact(1).is_err() {
                break; // 分配失败：返回已有部分并丢弃余量（上限 = 表长）
            }
            v.push((e.pid, e.name, e.state, e.ppid, e.cmdline.clone()));
        }
        v
    };
    for row in &mut out {
        if row.2 != b'Z' {
            if let Some(st) = sched::live_proc_state(row.0 as Pid) {
                row.2 = st;
            }
        }
    }
    out
}

/// procfs 属性读取：按 pid 查快照（不存在 → None，新打开报 ENOENT）；非僵尸态延迟查实时调度态。
pub fn proc_table_lookup(pid: u32) -> Option<(&'static str, u8, u32, Option<alloc::vec::Vec<u8>>)> {
    let mut entry = PROC_TABLE
        .lock()
        .iter()
        .find(|e| e.pid == pid)
        .map(|e| (e.name, e.state, e.ppid, e.cmdline.clone()))?;
    if entry.1 != b'Z' {
        if let Some(st) = sched::live_proc_state(pid as Pid) {
            entry.1 = st;
        }
    }
    Some(entry)
}

/// 最早到期的 ITIMER_REAL 单调时刻（纳秒；u64::MAX 表示当前无活动定时器）。
static NEXT_ITIMER_NS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(u64::MAX);

/// 在持 REGISTRY 锁下重算全局最早 ITIMER_REAL / 活动 CPU itimer / POSIX 定时器触发时刻。
fn recompute_next_itimer(reg: &Registry) {
    let now_mono = crate::time::monotonic();
    let now_real = crate::time::realtime();
    let cur_tgid = sched::current_tgid();
    let mut min_ns = u64::MAX;
    for r in reg.records.iter().filter(|r| r.exit.is_none()) {
        if let Some((d, _)) = r.itimer_real {
            min_ns = min_ns.min(d.as_nanos().min(u64::MAX as u128) as u64);
        }
        if cur_tgid == Some(r.pid as u32) {
            if let Some((rem_ns, _)) = r.itimer_virtual {
                let wake = now_mono.saturating_add(core::time::Duration::from_nanos(rem_ns));
                min_ns = min_ns.min(wake.as_nanos().min(u64::MAX as u128) as u64);
            }
            if let Some((rem_ns, _)) = r.itimer_prof {
                let wake = now_mono.saturating_add(core::time::Duration::from_nanos(rem_ns));
                min_ns = min_ns.min(wake.as_nanos().min(u64::MAX as u128) as u64);
            }
            let [cpu_soft, cpu_hard] = r.rlimits[0];
            if cpu_soft != u64::MAX || cpu_hard != u64::MAX {
                let cpu_ns = r.user_ns.saturating_add(r.system_ns);
                let next_sec = if r.rlimit_cpu_last_sig_sec == u64::MAX {
                    cpu_soft.min(cpu_hard)
                } else {
                    r.rlimit_cpu_last_sig_sec.saturating_add(1).min(cpu_hard)
                };
                let target_ns = next_sec.saturating_mul(1_000_000_000);
                let rem_ns = target_ns.saturating_sub(cpu_ns);
                let wake = now_mono.saturating_add(core::time::Duration::from_nanos(rem_ns));
                min_ns = min_ns.min(wake.as_nanos().min(u64::MAX as u128) as u64);
            }
        }
        if !r.posix_timers.is_empty() {
            let cpu_ns = r.user_ns.saturating_add(r.system_ns);
            for t in &r.posix_timers {
                if let Some(d) = t.monotonic_wakeup(now_mono, now_real, cpu_ns) {
                    min_ns = min_ns.min(d.as_nanos().min(u64::MAX as u128) as u64);
                }
            }
        }
    }
    NEXT_ITIMER_NS.store(min_ns, core::sync::atomic::Ordering::Release);
}

/// 推进 CPU 时间间隔定时器（`ITIMER_VIRTUAL` / `ITIMER_PROF`）：
/// 扣减剩余纳秒，归零时按周期重载或停表并返回 true。
fn advance_cpu_itimer(slot: &mut Option<(u64, u64)>, delta_ns: u64) -> bool {
    let Some((rem_ns, interval_ns)) = *slot else {
        return false;
    };
    if delta_ns == 0 {
        return false;
    }
    if delta_ns < rem_ns {
        *slot = Some((rem_ns - delta_ns, interval_ns));
        return false;
    }
    *slot = if interval_ns > 0 {
        let over = (delta_ns - rem_ns) % interval_ns;
        Some((interval_ns - over, interval_ns))
    } else {
        None
    };
    true
}

/// 在持 `REGISTRY` 锁下将本次用户态/内核态 CPU 增量记入 `ITIMER_VIRTUAL` 与 `ITIMER_PROF`；
/// 到期时向线程组投递 `SIGVTALRM` / `SIGPROF` 并刷新全局最近唤醒时刻，返回是否需要重装硬件定时器。
pub(super) fn account_cpu_itimers(
    reg: &mut Registry,
    pid: Pid,
    user_delta_ns: u64,
    sys_delta_ns: u64,
) -> bool {
    let Some(idx) = reg.group_index(pid) else {
        return false;
    };
    account_cpu_itimers_at(reg, idx, user_delta_ns, sys_delta_ns)
}

pub(super) fn account_cpu_itimers_at(
    reg: &mut Registry,
    idx: usize,
    user_delta_ns: u64,
    sys_delta_ns: u64,
) -> bool {
    if reg.records[idx].exit.is_some() {
        return false;
    }
    let has_cpu_itimer =
        reg.records[idx].itimer_virtual.is_some() || reg.records[idx].itimer_prof.is_some();
    let [cpu_soft, cpu_hard] = reg.records[idx].rlimits[0];
    let has_rlimit_cpu = cpu_soft != u64::MAX || cpu_hard != u64::MAX;
    if !has_cpu_itimer && !has_rlimit_cpu {
        return false;
    }
    let tgid = reg.records[idx].pid;
    let virt_fired = advance_cpu_itimer(&mut reg.records[idx].itimer_virtual, user_delta_ns);
    let total_delta = user_delta_ns.saturating_add(sys_delta_ns);
    let prof_fired = advance_cpu_itimer(&mut reg.records[idx].itimer_prof, total_delta);
    let mut cpu_sig: Option<u8> = None;
    if has_rlimit_cpu {
        let cpu_secs = reg.records[idx]
            .user_ns
            .saturating_add(reg.records[idx].system_ns)
            / 1_000_000_000;
        if cpu_hard != u64::MAX && cpu_secs >= cpu_hard {
            cpu_sig = Some(signal::SIGKILL);
        } else if cpu_soft != u64::MAX && cpu_secs >= cpu_soft {
            let last = reg.records[idx].rlimit_cpu_last_sig_sec;
            if last == u64::MAX || cpu_secs > last {
                reg.records[idx].rlimit_cpu_last_sig_sec = cpu_secs;
                cpu_sig = Some(signal::SIGXCPU);
            }
        }
    }
    let mut need_refresh = false;
    for (fired, sig) in [
        (virt_fired, signal::SIGVTALRM),
        (prof_fired, signal::SIGPROF),
        (cpu_sig == Some(signal::SIGXCPU), signal::SIGXCPU),
        (cpu_sig == Some(signal::SIGKILL), signal::SIGKILL),
    ] {
        if !fired {
            continue;
        }
        let sig_bit: signal::SignalSet = 1u64 << (sig - 1);
        let all_blocked = reg
            .threads
            .iter()
            .filter(|t| t.tgid == tgid)
            .all(|t| t.signal.blocked() & sig_bit != 0);
        let blocked = if all_blocked { sig_bit } else { 0 };
        reg.records[idx].signal.generate(
            sig,
            SigInfoSlot {
                code: 0x80, // SI_KERNEL
                ..Default::default()
            },
            blocked,
        );
        need_refresh = true;
    }
    if need_refresh {
        recompute_next_itimer(reg);
    }
    need_refresh
}

/// 返回全局最早的 ITIMER_REAL / POSIX 定时器触发时刻（无活动定时器时返回 None）。
pub(super) fn next_itimer_deadline() -> Option<core::time::Duration> {
    let ns = NEXT_ITIMER_NS.load(core::sync::atomic::Ordering::Acquire);
    (ns != u64::MAX).then(|| core::time::Duration::from_nanos(ns))
}

/// 检查并触发所有已到期的 ITIMER_REAL 与 POSIX 定时器。
/// 仅在已到最早触发时刻时才加 REGISTRY 锁（调用方持有 SCHED 锁，满足 SCHED→REGISTRY 锁序）。
pub(super) fn fire_expired_itimers(now: core::time::Duration) -> bool {
    let now_ns = now.as_nanos().min(u64::MAX as u128) as u64;
    if now_ns < NEXT_ITIMER_NS.load(core::sync::atomic::Ordering::Acquire) {
        return false;
    }
    let now_real = crate::time::realtime();
    let mut reg = REGISTRY.lock();
    let mut fired = false;
    let sig_bit: signal::SignalSet = 1u64 << (signal::SIGALRM - 1);
    for idx in 0..reg.records.len() {
        if reg.records[idx].exit.is_some() {
            reg.records[idx].itimer_real = None;
            reg.records[idx].itimer_virtual = None;
            reg.records[idx].itimer_prof = None;
            reg.records[idx].posix_timers.clear();
            continue;
        }
        if let Some((deadline, interval)) = reg.records[idx].itimer_real {
            if now >= deadline {
                let tgid = reg.records[idx].pid;
                let all_blocked = reg
                    .threads
                    .iter()
                    .filter(|t| t.tgid == tgid)
                    .all(|t| t.signal.blocked() & sig_bit != 0);
                let blocked = if all_blocked { sig_bit } else { 0 };
                let next = if !interval.is_zero() {
                    let mut d = deadline.saturating_add(interval);
                    if d <= now {
                        d = now.saturating_add(interval);
                    }
                    Some((d, interval))
                } else {
                    None
                };
                reg.records[idx].itimer_real = next;
                reg.records[idx].signal.generate(
                    signal::SIGALRM,
                    SigInfoSlot {
                        code: 0x80, // SI_KERNEL
                        ..Default::default()
                    },
                    blocked,
                );
                fired = true;
            }
        }
        if posix_timer::fire_process_timers(&mut reg, idx, now, now_real) {
            fired = true;
        }
    }
    recompute_next_itimer(&reg);
    fired
}

/// 注册表访问（调度器登记退出、用户循环取空间共用）。
mod registry {
    use super::*;

    /// 在 `1..PID_MAX` 内分配未占用的 pid；触达上限后回绕至 `PID_WRAP_START` 并跳过占用号。
    /// 失败路径会产生空洞（只要求唯一性）；若全部槽位均被占用返回 `None`。
    pub fn alloc_pid() -> Option<Pid> {
        let mut reg = REGISTRY.lock();
        let start = if reg.next_pid >= 1 && reg.next_pid < PID_MAX {
            reg.next_pid
        } else {
            PID_WRAP_START
        };
        let mut cand = start;
        let max_steps = PID_MAX - 1;
        for _ in 0..max_steps {
            if !reg.is_pid_in_use(cand) {
                let next = cand + 1;
                reg.next_pid = if next < PID_MAX { next } else { PID_WRAP_START };
                return Some(cand);
            }
            cand += 1;
            if cand >= PID_MAX {
                cand = PID_WRAP_START;
            }
            if cand == start {
                break;
            }
        }
        None
    }

    /// 登记前预留容量，错误不会留下半注册的任务。
    pub fn reserve() -> Result<(), SpawnError> {
        let mut reg = REGISTRY.lock();
        reg.records
            .try_reserve(1)
            .map_err(|_| SpawnError::OutOfMemory)?;
        reg.threads
            .try_reserve(1)
            .map_err(|_| SpawnError::OutOfMemory)
    }
    /// 登记一个进程记录（孵化提交段）。
    pub fn register(pid: Pid, name: &'static str, space: Option<LocalSpace>) {
        let mut reg = REGISTRY.lock();
        let comm = comm_from_bytes(name.as_bytes());
        reg.records.push(ProcessRecord {
            pid,
            name,
            space,
            exit: None,
            parent: 0,
            pgid: pid,
            sid: pid,
            ctty: crate::fs::pty::Ctty::Console,
            did_exec: false,
            creds: Credentials::root(),
            itimer_real: None,
            itimer_virtual: None,
            itimer_prof: None,
            posix_timers: Vec::new(),
            next_timer_id: 0,
            rlimits: default_rlimits(),
            rlimit_cpu_last_sig_sec: u64::MAX,
            dumpable: 1,
            keepcaps: false,
            child_subreaper: false,
            thp_disable: false,
            cap_bset: CAP_FULL_SET,
            securebits: 0,
            exit_signal: SIGCHLD,
            membarrier_registered: 0,
            ioprio: 0,
            personality: 0,
            pidfd_state: None,
            keyring: keyring::ProcessKeyrings::default(),
            jobctl: JobControlState::default(),
            user_ns: 0,
            system_ns: 0,
            max_rss_kib: 0,
            minflt: 0,
            majflt: 0,
            child_user_ns: 0,
            child_system_ns: 0,
            child_max_rss_kib: 0,
            child_minflt: 0,
            child_majflt: 0,
            fs: None,
            signal: SignalGroup::new(),
        });
        reg.threads.push(ThreadRecord {
            tid: pid,
            tgid: pid,
            signal: ThreadSig::new(),
            clear_child_tid: 0,
            robust_list: 0,
            comm,
            pdeath_signal: 0,
            timer_slack_ns: DEFAULT_TIMER_SLACK_NS,
            default_timer_slack_ns: DEFAULT_TIMER_SLACK_NS,
            no_new_privs: false,
            pipe_write_done: 0,
            thread_keyring: 0,
        });
    }

    /// 登记一个新线程：信号状态与线程级 prctl 属性从父线程继承，pdeath_signal 清零。
    /// 调用方须持 REGISTRY 锁。
    pub fn register_thread(reg: &mut Registry, tid: Pid, tgid: Pid, parent_tid: Pid) {
        let mut signal = ThreadSig::new();
        let mut comm = comm_from_bytes(b"thread");
        let mut timer_slack_ns = DEFAULT_TIMER_SLACK_NS;
        let mut no_new_privs = false;
        if let Some(parent) = reg.thread(parent_tid) {
            signal.clone_thread_from(&parent.signal);
            comm = parent.comm;
            timer_slack_ns = parent.timer_slack_ns;
            no_new_privs = parent.no_new_privs;
        }
        reg.threads.push(ThreadRecord {
            tid,
            tgid,
            signal,
            clear_child_tid: 0,
            robust_list: 0,
            comm,
            pdeath_signal: 0,
            timer_slack_ns,
            default_timer_slack_ns: timer_slack_ns,
            no_new_privs,
            pipe_write_done: 0,
            thread_keyring: 0,
        });
        proc_sync_stats_holding(reg, tgid);
    }

    /// 删除线程记录并判断线程组是否已全部退出。
    /// 返回 Some 表示这是组内最后一个线程，调用方接着按组退出处理。
    pub fn record_thread_exit(tid: Pid, exit: ExitInfo) -> Option<ExitInfo> {
        let (thread_kr, group_done) = {
            let mut reg = REGISTRY.lock();
            let thread = reg.thread(tid)?;
            let tgid = thread.tgid;
            let thread_kr = thread.thread_keyring;
            reg.remove_thread(tid);
            let remaining = reg.threads.iter().filter(|t| t.tgid == tgid).count();
            if remaining != 0 {
                proc_sync_stats_holding(&reg, tgid);
            }
            (thread_kr, remaining == 0)
        };
        keyring::on_thread_exit(thread_kr);
        if group_done {
            return Some(exit);
        }
        None
    }

    /// 任务退出的唯一登记点：记录终态、释放地址空间并通知父进程。
    /// 终态行积攒到时代末统一输出；父 IGN/SA_NOCLDWAIT 时自动收割（通知不受影响）。
    /// space/fs 的 Drop 在锁外完成。
    pub fn record_exit(pid: Pid, exit: ExitInfo) {
        let taken = {
            let mut reg = REGISTRY.lock();
            let rec = reg.group_mut(pid).expect("exiting task is not registered");
            rec.exit = Some(exit);
            rec.jobctl = JobControlState::default();
            if let Some(ref state) = rec.pidfd_state {
                state.mark_exited();
                sched::request_pipe_id_wake(state.wake_id());
            }
            let had_itimer = rec.itimer_real.take().is_some()
                || rec.itimer_virtual.take().is_some()
                || rec.itimer_prof.take().is_some()
                || !rec.posix_timers.is_empty();
            rec.posix_timers.clear();
            // 快照置僵尸（procfs 可见的存活规则与注册表一致）
            proc_table_mark_zombie(pid);
            // 积攒终态行；满容淘汰与预留失败均计入统计，避免静默掩盖异常退出。
            EXIT_REPORTS.lock().record(pid, rec.name, exit);
            if let Some(local) = rec.space.as_ref() {
                let space = local.as_space();
                rec.max_rss_kib = rec.max_rss_kib.max(space.max_rss_kib());
                rec.minflt = rec.minflt.saturating_add(space.minflt());
                rec.majflt = rec.majflt.saturating_add(space.majflt());
                space.deactivate();
            }
            let init = INIT_PID.load(core::sync::atomic::Ordering::Relaxed);
            let orphan = rec.parent == init;
            // 先复制出后续要用的字段，避免与 rec 借用重叠。
            let parent_pid = rec.parent;
            let exiting_pgid = rec.pgid;
            let exiting_sid = rec.sid;
            let exiting_total = rec.total_rusage();
            let chld_slot = SigInfoSlot {
                code: match exit {
                    ExitInfo::Exited(_) => CLD_EXITED,
                    ExitInfo::Signaled { dumped: true, .. } => CLD_DUMPED,
                    ExitInfo::Signaled { dumped: false, .. } => CLD_KILLED,
                },
                pid: pid as u32,
                status: match exit {
                    // wait4 口径：si_status 只保留低 8 位。
                    ExitInfo::Exited(n) => n & 255,
                    ExitInfo::Signaled { sig, .. } => sig as i32,
                },
                ..Default::default()
            };
            let exit_sig = rec.exit_signal;
            let proc_kr = core::mem::take(&mut rec.keyring);
            let taken = (rec.space.take(), rec.fs.take(), proc_kr);
            proc_sync_stats_holding(&reg, pid);
            if had_itimer {
                recompute_next_itimer(&reg);
            }
            // 自动收割（IGN/SA_NOCLDWAIT）与退出信号通知解耦：前者决定
            // 是否留僵尸并入父时间，通知统一经 generate 按处置过滤。
            // 全程持 REGISTRY 锁内联完成。
            let (auto_reap, sync_parent) = if orphan {
                (false, None)
            } else {
                let parent_tgid = reg.thread(parent_pid).map_or(parent_pid, |t| t.tgid);
                let parent_blocked = reg.thread(parent_pid).map_or(0, |t| t.signal.blocked());
                match reg
                    .records
                    .iter_mut()
                    .find(|r| r.pid == parent_tgid && r.exit.is_none())
                {
                    Some(parent) => {
                        let d = parent.signal.disposition(SIGCHLD);
                        let auto_reap = exit_sig == SIGCHLD
                            && (d.handler == SIG_IGN || d.flags & SA_NOCLDWAIT != 0);
                        if auto_reap {
                            parent.absorb_child(exiting_total);
                        }
                        if exit_sig != 0 {
                            let sig_d = parent.signal.disposition(exit_sig);
                            if sig_d.handler != SIG_IGN {
                                parent.signal.generate(exit_sig, chld_slot, parent_blocked);
                            }
                        }
                        (auto_reap, auto_reap.then_some(parent_tgid))
                    }
                    // 父记录不在表（如内核任务父为 0）：维持现状，不通知。
                    None => (false, None),
                }
            };
            if let Some(parent_tgid) = sync_parent {
                proc_sync_stats_holding(&reg, parent_tgid);
            }
            let notify_parent_tgid = if orphan {
                init
            } else {
                reg.thread(parent_pid).map_or(parent_pid, |t| t.tgid)
            };
            sched::request_child_wake_for(notify_parent_tgid);
            // 向上寻找最近的存活 child_subreaper 祖先；找不到则过继 init。
            let mut reparent_to = init;
            let mut cursor = reg.thread(parent_pid).map_or(parent_pid, |t| t.tgid);
            for _ in 0..reg.records.len() {
                if cursor == 0 || cursor == init || cursor == pid {
                    break;
                }
                let Some(ancestor) = reg
                    .records
                    .iter()
                    .find(|r| r.pid == cursor && r.exit.is_none())
                else {
                    break;
                };
                if ancestor.child_subreaper {
                    reparent_to = ancestor.pid;
                    break;
                }
                cursor = ancestor.parent;
            }
            // PR_SET_PDEATHSIG：向每个设置了父亡信号的存活子进程投递信号。
            let mut sent_pdeath = false;
            let reg_ref = &mut *reg;
            for child in reg_ref
                .records
                .iter_mut()
                .filter(|r| r.parent == pid && r.exit.is_none())
            {
                let child_tgid = child.pid;
                for thread in reg_ref
                    .threads
                    .iter()
                    .filter(|t| t.tgid == child_tgid && t.pdeath_signal != 0)
                {
                    child.signal.generate(
                        thread.pdeath_signal,
                        SigInfoSlot {
                            code: 0x80, // SI_KERNEL
                            pid: pid as u32,
                            ..Default::default()
                        },
                        thread.signal.blocked(),
                    );
                    sent_pdeath = true;
                }
            }
            if sent_pdeath {
                sched::request_signal_wake();
            }
            // 孤儿即收：无 subreaper 时清理已退出孩子及过继 init 的任务；
            // 有 subreaper 时将所有孩子（含僵尸）过继给 subreaper 并补发 SIGCHLD。
            let reap_zombies = reparent_to == init;
            let removed: alloc::vec::Vec<u32> = reg
                .records
                .iter()
                .filter(|r| {
                    (reap_zombies && r.parent == pid && r.exit.is_some())
                        || (r.pid == pid && (orphan || auto_reap))
                })
                .map(|r| r.pid as u32)
                .collect();
            reg.records.retain(|r| {
                !((reap_zombies && r.parent == pid && r.exit.is_some())
                    || (r.pid == pid && (orphan || auto_reap)))
            });
            for pid in &removed {
                reg.remove_thread(*pid as Pid);
            }
            maybe_shrink_vec(&mut reg.records, 32);
            maybe_shrink_vec(&mut reg.threads, 32);
            proc_table_remove_all(|p| removed.contains(&p));
            let mut adopted_zombie: Option<(Pid, ExitInfo)> = None;
            let mut child_pgrps = [(0usize, 0usize); 16];
            let mut child_pgrp_len = 0usize;
            for child in reg.records.iter_mut().filter(|r| r.parent == pid) {
                if child.exit.is_none()
                    && child_pgrp_len < child_pgrps.len()
                    && !child_pgrps[..child_pgrp_len].contains(&(child.pgid, child.sid))
                {
                    child_pgrps[child_pgrp_len] = (child.pgid, child.sid);
                    child_pgrp_len += 1;
                }
                child.parent = reparent_to;
                if let Some(info) = child.exit {
                    adopted_zombie = Some((child.pid, info));
                }
            }
            proc_table_reparent(pid, reparent_to);
            check_orphaned_pgrp(&mut reg, exiting_pgid, exiting_sid);
            for &(cpgid, csid) in &child_pgrps[..child_pgrp_len] {
                if (cpgid, csid) != (exiting_pgid, exiting_sid) {
                    check_orphaned_pgrp(&mut reg, cpgid, csid);
                }
            }
            if reparent_to != init {
                if let Some((zpid, zexit)) = adopted_zombie {
                    let sub_blocked = reg
                        .threads
                        .iter()
                        .find(|t| t.tgid == reparent_to)
                        .map_or(0, |t| t.signal.blocked());
                    if let Some(sub) = reg
                        .records
                        .iter_mut()
                        .find(|r| r.pid == reparent_to && r.exit.is_none())
                    {
                        let d = sub.signal.disposition(SIGCHLD);
                        if d.handler != SIG_IGN {
                            sub.signal.generate(
                                SIGCHLD,
                                SigInfoSlot {
                                    code: match zexit {
                                        ExitInfo::Exited(_) => CLD_EXITED,
                                        ExitInfo::Signaled { dumped: true, .. } => CLD_DUMPED,
                                        ExitInfo::Signaled { dumped: false, .. } => CLD_KILLED,
                                    },
                                    pid: zpid as u32,
                                    status: match zexit {
                                        ExitInfo::Exited(n) => n & 255,
                                        ExitInfo::Signaled { sig, .. } => sig as i32,
                                    },
                                    ..Default::default()
                                },
                                sub_blocked,
                            );
                        }
                    }
                    sched::request_child_wake_for(reparent_to);
                }
            }
            // 自检：父进程退出清理或过继全部孩子，孤儿退出清理自身。
            debug_assert!(reg.records.iter().all(|r| r.parent != pid));
            debug_assert!(!orphan || reg.records.iter().all(|r| r.pid != pid));
            taken
        };
        // 锁外释放该进程持有的全部 POSIX 记录锁、POSIX 消息队列通知与密钥环引用，再 Drop 地址空间与 FD 表。
        crate::fs::locks::release_process_locks(pid as u32);
        crate::ipc::mqueue::on_process_exit(pid);
        keyring::on_process_exit(taken.2);
        drop((taken.0, taken.1));
    }

    /// wait 成功后收割：从表中删除记录并返回子进程（含其已收割后代）的总资源使用统计。
    pub fn reap_child(parent: Pid, target: Pid) -> Option<RusageStats> {
        let mut reg = REGISTRY.lock();
        let i = reg
            .records
            .iter()
            .position(|r| r.pid == target && r.parent == parent && r.exit.is_some())?;
        let rec = reg.records.remove(i);
        let total = rec.total_rusage();
        reg.remove_thread(target);
        maybe_shrink_vec(&mut reg.records, 32);
        maybe_shrink_vec(&mut reg.threads, 32);
        proc_table_remove_all(|p| p == target as u32);
        Some(total)
    }

    /// 注册表是否还有活跃（未退出）进程（init 自身除外）。
    pub fn any_alive() -> bool {
        let reg = REGISTRY.lock();
        reg.records.iter().any(|r| {
            r.pid != INIT_PID.load(core::sync::atomic::Ordering::Relaxed) && r.exit.is_none()
        })
    }

    /// 注册表条目数（自检用，仅 debug 构建调用）。
    #[cfg(debug_assertions)]
    pub fn records_len() -> usize {
        REGISTRY.lock().records.len()
    }

    /// 启动自检：注册表内不应再有未退出的任务（每次启动）。
    /// 终态报告在退出时积攒，这里统一输出；若存在满容淘汰或 OOM 丢弃则追加汇总上报。
    pub fn report_all() {
        let still_alive = REGISTRY
            .lock()
            .records
            .iter()
            .filter(|r| r.exit.is_none())
            .count();
        assert_eq!(
            still_alive, 0,
            "registry still contains {} non-exited tasks at report_all",
            still_alive
        );
        let reports = EXIT_REPORTS.lock();
        for &(pid, name, exit) in reports.entries.iter() {
            let line = format_exit_line(pid, name, exit);
            println!("{}", line);
            crate::dmesg::append(&line);
        }
        log::info!(
            "task: exit report summary: total={}, retained={}, abnormal={}, evicted={} (abnormal={}), dropped_oom={} (abnormal={})",
            reports.total,
            reports.entries.len(),
            reports.abnormal_total,
            reports.evicted,
            reports.evicted_abnormal,
            reports.dropped_oom,
            reports.dropped_oom_abnormal
        );
        if reports.dropped_oom > 0 || reports.evicted > 0 {
            let summary = alloc::format!(
                "[task] exit report summary: total={}, retained={}, evicted={} (abnormal={}), dropped_oom={} (abnormal={}), abnormal_total={}",
                reports.total,
                reports.entries.len(),
                reports.evicted,
                reports.evicted_abnormal,
                reports.dropped_oom,
                reports.dropped_oom_abnormal,
                reports.abnormal_total
            );
            if reports.dropped_oom > 0 || reports.evicted_abnormal > 0 {
                log::warn!("{}", summary);
            }
            println!("{}", summary);
            crate::dmesg::append(&summary);
            if let Some((pid, name, exit)) = reports.last_dropped {
                let dropped_line = alloc::format!(
                    "[task] last dropped exit report: {}",
                    format_exit_line(pid, name, exit)
                );
                log::warn!("{}", dropped_line);
                println!("{}", dropped_line);
                crate::dmesg::append(&dropped_line);
            }
        }
    }
}

/// 孵化一个内核任务：入口函数在自己的内核栈上运行，返回即退出(0)。
pub fn spawn_kernel(name: &'static str, entry: fn()) -> Result<Pid, SpawnError> {
    let pid = registry::alloc_pid().ok_or(SpawnError::OutOfMemory)?;
    let task =
        task::Task::new_kernel(pid, pid, name, entry).map_err(|_| SpawnError::OutOfMemory)?;
    let task = alloc::boxed::Box::try_new(task).map_err(|_| SpawnError::OutOfMemory)?;
    registry::reserve()?;
    sched::reserve_task().map_err(|_| SpawnError::OutOfMemory)?;
    registry::register(pid, name, None);
    proc_table_push(pid, name, 0, false);
    sched::enqueue(task);
    Ok(pid)
}

/// 初始化调度器；必须在任何 spawn 之前调用（spawn 会入队）。
pub fn init() {
    sched::init();
    #[cfg(debug_assertions)]
    self_test_exit_reports();
    let pid = spawn_kernel("init", init_task).expect("init allocation failed");
    INIT_PID.store(pid, core::sync::atomic::Ordering::Relaxed);
}

/// 调试构建自检：验证 `ExitReportLog` 的正常/异常计数、满容淘汰统计与 OOM 丢弃保底策略。
#[cfg(debug_assertions)]
fn self_test_exit_reports() {
    let mut log = ExitReportLog::new();
    // 1. OOM 丢弃（无容量且禁止扩容）：异常退出优先保留在 last_dropped 中。
    log.record_inner(
        10,
        "oom-sig",
        ExitInfo::Signaled {
            sig: 11,
            fault: None,
            dumped: false,
        },
        false,
    );
    log.record_inner(11, "oom-ok", ExitInfo::Exited(0), false);
    assert_eq!(log.total, 2);
    assert_eq!(log.abnormal_total, 1);
    assert_eq!(log.dropped_oom, 2);
    assert_eq!(log.dropped_oom_abnormal, 1);
    assert!(matches!(
        log.last_dropped,
        Some((10, "oom-sig", ExitInfo::Signaled { sig: 11, .. }))
    ));
    // 后续异常丢弃可刷新 last_dropped。
    log.record_inner(12, "oom-err", ExitInfo::Exited(42), false);
    assert_eq!(log.dropped_oom, 3);
    assert_eq!(log.dropped_oom_abnormal, 2);
    assert!(matches!(
        log.last_dropped,
        Some((12, "oom-err", ExitInfo::Exited(42)))
    ));

    // 2. 满容淘汰统计：头部放入 2 条异常 + 3 条正常，填满并超额 5 条触发淘汰。
    let mut ring = ExitReportLog::new();
    ring.record(1, "abn-1", ExitInfo::Exited(1));
    ring.record(2, "ok-1", ExitInfo::Exited(0));
    ring.record(
        3,
        "abn-2",
        ExitInfo::Signaled {
            sig: 9,
            fault: None,
            dumped: false,
        },
    );
    ring.record(4, "ok-2", ExitInfo::Exited(0));
    ring.record(5, "ok-3", ExitInfo::Exited(0));
    for pid in 6..=(MAX_EXIT_REPORTS + 5) {
        ring.record(pid, "fill", ExitInfo::Exited(0));
    }
    assert_eq!(ring.entries.len(), MAX_EXIT_REPORTS);
    assert_eq!(ring.total, MAX_EXIT_REPORTS + 5);
    assert_eq!(ring.abnormal_total, 2);
    assert_eq!(ring.evicted, 5);
    assert_eq!(ring.evicted_abnormal, 2);
    assert_eq!(ring.dropped_oom, 0);
    log::info!(
        "task: exit report accounting self-test passed (ring eviction, OOM drop & abnormal preservation)"
    );
}
static INIT_PID: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
fn init_task() {
    // 孤儿退出时请求唤醒；每次醒来重查是否还有活跃进程。
    while registry::any_alive() {
        sched::park(WaitReason::Children);
    }
}

/// 孵化两个协作内核任务（独立内核栈、主动让出、正常退出）。
pub fn spawn_demo_kthreads() {
    for (name, body) in [("kthread-a", thread_a as fn()), ("kthread-b", thread_b)] {
        match spawn_kernel(name, body) {
            Ok(pid) => println!("[task] spawned {} as pid {}", name, pid),
            Err(e) => println!("[task] spawn {} failed: {:?}", name, e),
        }
    }
}

fn thread_a() {
    for i in 0..5 {
        println!("[kthread] A {}", i);
        if i != 4 {
            yield_now();
        }
    }
}

fn thread_b() {
    for i in 0..5 {
        println!("[kthread] B {}", i);
        if i != 4 {
            yield_now();
        }
    }
}

/// 自检：孵化 OOM 无副作用——零预算下孵化必须失败，且不改帧数、
/// 不登记注册表（仅 selftest 档运行）。
#[cfg(debug_assertions)]
fn spawn_oom_probe() {
    let before = mm::frame::stats();
    let before_len = registry::records_len();
    mm::frame::set_test_budget(Some(0));
    let result = spawn_kernel("oom-probe", || {});
    mm::frame::set_test_budget(None);
    assert!(
        matches!(result, Err(SpawnError::OutOfMemory)),
        "spawn under zero budget must fail"
    );
    assert_eq!(
        mm::frame::stats(),
        before,
        "failed spawn must not change frame stats"
    );
    assert_eq!(
        registry::records_len(),
        before_len,
        "failed spawn must not register"
    );
    log::info!("task: spawn OOM rejected without side effects");
}

#[cfg(not(debug_assertions))]
fn spawn_oom_probe() {}

/// 进入任务时代并运行到全部任务退出，返回前完成回收与帧守恒断言；
/// 返回后由调用方关机。
/// `baseline` 为任务时代前的帧统计，全部退出后必须回到同一数值。
pub fn run(baseline: (usize, usize)) {
    // 任务时代开始：内核关中断（用户态与 idle 等待两处例外，见契约）
    IRQ::int_disable();
    spawn_oom_probe();
    sched::run_loop();
    // 走到这里 = idle 判定全部退出，dead 已回收
    // 自检：帧守恒——全部任务退出后帧统计必须回到任务时代前的基线，
    // 覆盖内核栈与用户地址空间的回收（每次启动）
    if let Err(e) = crate::fs::cache::flush(None) {
        log::error!("shared page writeback pending at task exit: {:?}", e);
    }
    // 回收关机时仍驻留的 System V 共享内存段与内核栈复用池。
    mm::shm::clear_all();
    mm::kstack::drain_pool();
    let (total, free) = mm::frame::stats();
    let heap_frames = crate::allocator::expanded_frames();
    assert_eq!(
        (total, free + crate::fs::retained_frames() + heap_frames),
        baseline,
        "frame conservation violated after all tasks exited"
    );
    log::info!(
        "task: all tasks exited, frame conservation holds (dynamic heap: {} pages)",
        heap_frames
    );
    mm::kernel_pt::verify_canaries();
    log::info!("mm: direct-map & boot-stack base canaries intact");
    #[cfg(feature = "lock_debug")]
    {
        let (classes, edges) = crate::sync::lockdep_stats();
        log::info!(
            "sync: lockdep observed {} classes, {} directed edges, 0 cycles",
            classes,
            edges
        );
        assert!(
            !crate::sync::lockdep_has_path("REGISTRY", "ROOT"),
            "REGISTRY lock must not nest into Ext4 ROOT disk I/O"
        );
        assert!(
            !crate::sync::lockdep_has_path("REGISTRY", "DISKS"),
            "REGISTRY lock must not nest into block device DISKS I/O"
        );
    }
    registry::report_all();
    println!("[task] all tasks done");
}

mod exec;
mod posix_timer;

#[cfg(debug_assertions)]
/// 自检：转调 `exec::self_test`。
pub(crate) fn exec_self_test() {
    exec::self_test();
}
