//! 任务描述符：内核栈、KContext、身体（内核入口 / 用户现场+pid）与调度状态。
//! 内核/用户任务差异收敛在 [`TaskBody`]。契约见 docs/ostd-contracts.md §3。
#![deny(unsafe_code)]

use polyhal::kcontext::{KContext, KContextArgs};
use polyhal_trap::trapframe::TrapFrame;

use crate::{
    config,
    mm::{address_space::FutexKey, frame::FrameError, kstack::KernelStack},
};

use super::{sched, user_task};

/// 进程标识；由注册表分配，递增不复用。
pub type Pid = usize;

/// 任务的执行身体。用户身体携带初始 TrapFrame，首次入口时移到本任务内核栈。
#[allow(clippy::large_enum_variant)]
pub enum TaskBody {
    /// 内核任务：入口函数运行在自己的内核栈上，返回即退出（码 0）。
    Kernel(fn()),
    /// 用户任务：TrapFrame 是全部用户现场；pid 经注册表解析地址空间。
    User { frame: TrapFrame, pid: Pid },
}

/// 调度状态。Waiting 任务驻留等待表，由事件唤醒或到期扫描搬回就绪表；
/// Exited 任务进入调度器的待回收表，切到其他栈后回收内核栈。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskState {
    Ready,
    Running,
    Waiting,
    Exited,
}

/// 调度器从等待队列中移除任务时记录结果，之后到达的事件不能覆盖它。
#[derive(Clone, Copy)]
pub(super) enum FutexEnd {
    Notified,
    TimedOut,
}

/// 精确多路复用唤醒订阅集（零堆分配，内联保存至多 8 个对象 wake_id；溢出时自动退化为通配订阅）。
#[derive(Clone, Copy, Debug)]
pub struct PollWatch {
    ids: [u64; 8],
    len: u8,
    wildcard: bool,
}

impl PollWatch {
    /// 创建空的订阅集（不包含任何监听对象）。
    pub const fn empty() -> Self {
        Self {
            ids: [0; 8],
            len: 0,
            wildcard: false,
        }
    }

    /// 创建通配订阅集（任意 I/O 唤醒均命中，作为溢出/未编号对象的安全回退）。
    pub const fn wildcard() -> Self {
        Self {
            ids: [0; 8],
            len: 0,
            wildcard: true,
        }
    }

    /// 创建单对象订阅集；`id == 0` 时退化为通配订阅。
    pub const fn single(id: u64) -> Self {
        if id == 0 {
            Self::wildcard()
        } else {
            let mut ids = [0; 8];
            ids[0] = id;
            Self {
                ids,
                len: 1,
                wildcard: false,
            }
        }
    }

    /// 标记为通配订阅。
    pub fn set_wildcard(&mut self) {
        self.wildcard = true;
    }

    /// 注册一个唤醒对象 ID；去重并自动在超过内联容量时退化为通配。
    pub fn push(&mut self, id: u64) {
        if self.wildcard {
            return;
        }
        if id == 0 {
            self.wildcard = true;
            return;
        }
        let n = self.len as usize;
        if self.ids[..n].contains(&id) {
            return;
        }
        if n < self.ids.len() {
            self.ids[n] = id;
            self.len = (n + 1) as u8;
        } else {
            self.wildcard = true;
        }
    }

    /// 判断本订阅集是否命中本次定向唤醒 ID 批次。
    pub fn matches(&self, active: &[u64]) -> bool {
        self.wildcard
            || self.ids[..self.len as usize]
                .iter()
                .any(|id| active.contains(id))
    }
}

/// 任务挂起的原因；支持多路复用与子退出定向订阅，溢出时自动回退为安全广播。
#[derive(Clone, Copy, Debug)]
pub enum WaitReason {
    /// 单调截止时间（nanosleep / 相对与单调 clock_nanosleep）。
    Deadline(core::time::Duration),
    /// 绝对墙钟截止时间（CLOCK_REALTIME/CLOCK_REALTIME_ALARM/CLOCK_TAI 的 TIMER_ABSTIME）；
    /// 携带当前换算出的单调提示时刻，墙钟被修改时立即唤醒重算。
    RealtimeDeadline(core::time::Duration),
    /// rt_sigtimedwait 等待集合内信号（含已屏蔽信号）或截止时间。
    SigTimedWait {
        set: super::signal::SignalSet,
        deadline: core::time::Duration,
    },
    /// 等待子进程退出或作业控制状态变化（waitpid / waitid），按父线程组定向唤醒。
    Children,
    /// 等待任意 pipe/套接字可读或可写（通配回退）。
    Pipe,
    /// 等待指定管道/对象实例可读或可写，避免多管道场景下的惊群唤醒。
    PipeId(u64),
    /// 等待任意可投递信号（rt_sigsuspend），仅经 WAKE_SIGNALS 通道唤醒。
    Signal,
    /// 多路复用或带超时的定向对象等待（ppoll / pselect6 / epoll_pwait / timerfd / 带超时套接字）。
    Poll {
        watch: PollWatch,
        deadline: Option<core::time::Duration>,
    },
    Futex {
        key: FutexKey,
        deadline: Option<core::time::Duration>,
        /// 若来自 FUTEX_CLOCK_REALTIME 绝对超时，则保留原始墙钟目标以在墙钟跳变时重算。
        realtime_target: Option<core::time::Duration>,
        bitset: u32,
    },
    /// vfork 的父进程等待子进程 exec 或退出。
    Vfork(Pid),
    /// 等待指定 System V IPC 对象（消息队列或信号量集）状态变化，可选单调截止时刻。
    Ipc {
        key: u64,
        deadline: Option<core::time::Duration>,
    },
    /// 作业控制停止态（SIGSTOP/SIGTSTP/SIGTTIN/SIGTTOU），仅由 SIGCONT 或 SIGKILL 唤醒。
    Stopped,
}

impl WaitReason {
    /// 带期限的等待原因返回其到期时刻。
    pub fn deadline(&self) -> Option<core::time::Duration> {
        match self {
            WaitReason::Deadline(d)
            | WaitReason::RealtimeDeadline(d)
            | WaitReason::SigTimedWait { deadline: d, .. } => Some(*d),
            WaitReason::Poll { deadline, .. }
            | WaitReason::Futex { deadline, .. }
            | WaitReason::Ipc { deadline, .. } => *deadline,
            _ => None,
        }
    }
}

/// 单个任务。
pub struct Task {
    /// 内核上下文：切换的唯一载体。地址稳定性由 Box<Task> 保证。
    context: KContext,
    pub(super) body: Option<TaskBody>,
    pub(super) state: TaskState,
    pub(super) futex_end: Option<FutexEnd>,
    pub(super) pid: Pid,
    pub(super) tgid: Pid,
    /// 调试与日志用名。
    pub(super) name: &'static str,
    /// 本时间片的终点；由调度器在切入（promote）时刷新，
    /// 有时间片策略的用户任务回用户态前比较当前时间与它决定让出。
    pub(super) slice_end: core::time::Duration,
    /// 是否为用户任务（内核任务协作让出，不设用户时间片定时器）。
    pub(super) is_user: bool,
    /// 调度策略：0 其他、1 先进先出、2 轮转、3 批处理、5 空闲。
    pub(super) policy: u8,
    /// 实时策略的优先级 1 到 99；普通策略为 0。
    pub(super) priority: i32,
    /// 普通策略的谦让值，-20 到 19，越小越优先。
    pub(super) nice: i32,
    /// sched_setattr(2) 标志位（如 SCHED_FLAG_RESET_ON_FORK 等）。
    pub(super) sched_flags: u64,
    /// SCHED_DEADLINE 参数（runtime / deadline / period，纳秒）。
    pub(super) sched_dl: [u64; 3],
    /// 内核栈（纯所有权字段，仅 Drop 生效，无读取方；下划线豁免
    /// dead_code 检查）。任务回收时最终释放。
    _kstack: KernelStack,
}

impl Task {
    /// 返回稳定内核上下文地址，供调度器切换时使用。
    pub(super) fn context_ptr(&mut self) -> *mut KContext {
        &mut self.context
    }

    /// 创建内核任务。trampoline 从调度器读取 current 任务后调用入口。
    pub fn new_kernel(
        pid: Pid,
        tgid: Pid,
        name: &'static str,
        entry: fn(),
    ) -> Result<Self, FrameError> {
        let kstack = KernelStack::new(config::KSTACK_PAGES)?;
        let mut context = KContext::blank();
        context[KContextArgs::KSP] = kstack.top();
        context[KContextArgs::KTP] = crate::hal::read_current_tp();
        context[KContextArgs::KPC] = sched::kernel_trampoline as usize;
        Ok(Self {
            context,
            body: Some(TaskBody::Kernel(entry)),
            state: TaskState::Ready,
            futex_end: None,
            pid,
            tgid,
            name,
            slice_end: core::time::Duration::ZERO,
            is_user: false,
            policy: 0,
            priority: 0,
            nice: 0,
            sched_flags: 0,
            sched_dl: [0; 3],
            _kstack: kstack,
        })
    }

    /// 创建用户任务。`frame` 必须已设置好入口 PC 与用户栈顶。
    pub fn new_user(
        pid: Pid,
        tgid: Pid,
        name: &'static str,
        frame: TrapFrame,
    ) -> Result<Self, FrameError> {
        let kstack = KernelStack::new(config::KSTACK_PAGES)?;
        let mut context = KContext::blank();
        context[KContextArgs::KSP] = kstack.top();
        context[KContextArgs::KTP] = crate::hal::read_current_tp();
        context[KContextArgs::KPC] = user_task::user_task_entry as usize;
        Ok(Self {
            context,
            body: Some(TaskBody::User { frame, pid }),
            state: TaskState::Ready,
            futex_end: None,
            pid,
            tgid,
            name,
            slice_end: core::time::Duration::ZERO,
            is_user: true,
            policy: 0,
            priority: 0,
            nice: 0,
            sched_flags: 0,
            sched_dl: [0; 3],
            _kstack: kstack,
        })
    }
}
