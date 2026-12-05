//! 调度器核心：就绪/等待/退出三表、当前任务（percpu）、上下文切换、
//! 事件唤醒标志与到期扫描、idle。模型见 docs/ostd-contracts.md §3。

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::{
    cell::Cell,
    ptr::{addr_of, addr_of_mut},
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

use polyhal::kcontext::KContext;

use crate::{
    mm::address_space::FutexKey,
    sync::{self, DebugMutex},
    time::monotonic,
    timer,
};

use super::{
    registry,
    task::{FutexEnd, Pid, Task, TaskBody, TaskState, WaitReason},
    ExitInfo, REGISTRY,
};

/// 当前任务地址（0 = idle）。以整数存址以满足 percpu 槽的 Send 要求。
/// 单核 + 内核关中断下仅被调度器与当前任务自身访问。
#[polyhal::percpu]
static CURRENT: Cell<usize> = Cell::new(0);
/// 当前任务的线程组号（0 = idle）；供 procfs 解析 `/proc/self` 无锁读取。
static CURRENT_TGID: AtomicUsize = AtomicUsize::new(0);
/// 就绪队列是否非空（在持有 SCHED 锁修改 `ready` 后同步），供 `resume_check` 无锁快路径判断。
static READY_NONEMPTY: AtomicBool = AtomicBool::new(false);
/// 就绪队列是否含实时策略任务（`SCHED_FIFO` / `SCHED_RR`），供 `resume_check` 判定是否可能被抢占。
static READY_HAS_RT: AtomicBool = AtomicBool::new(false);
/// 当前运行任务是否处于最低优先级的 `SCHED_IDLE` 策略。
static CURRENT_IS_IDLE_POLICY: AtomicBool = AtomicBool::new(false);
/// 最近一次 `promote` 读取到的单调时刻（纳秒），供用户任务循环复用以省去切换后的重复 `rdtime`。
static LAST_PROMOTE_MONO_NS: AtomicU64 = AtomicU64::new(0);
/// 上一次已消费的时钟中断序号，供 `resume_check` 无锁快路径比对。
static LAST_TIMER_EVENTS: AtomicU64 = AtomicU64::new(0);

/// 读取最近一次任务切换（promote）时的单调时刻。
#[inline]
pub(super) fn last_promote_mono() -> core::time::Duration {
    core::time::Duration::from_nanos(LAST_PROMOTE_MONO_NS.load(Ordering::Relaxed))
}

/// 读取当前运行任务的线程组号；idle 或尚未启动任务时返回 None。
pub fn current_tgid() -> Option<u32> {
    let tgid = CURRENT_TGID.load(Ordering::Relaxed);
    (tgid != 0).then_some(tgid as u32)
}

/// 事件方（fs 层、退出路径）请求唤醒的合并标志；无锁置位，
/// 在下一次调度边界统一消费。避免 fs 层在 REGISTRY 锁内反向取 SCHED。
static HAS_ANY_WAKE: AtomicBool = AtomicBool::new(false);
static HAS_CHILD_WAKE: AtomicBool = AtomicBool::new(false);
static HAS_PIPE_WAKE: AtomicBool = AtomicBool::new(false);
static HAS_IPC_WAKE: AtomicBool = AtomicBool::new(false);
static WAKE_CHILDREN: AtomicBool = AtomicBool::new(false);
/// 定向父进程子退出/作业控制唤醒槽位；槽满时退回全局 WAKE_CHILDREN 广播，保证不丢唤醒。
const CHILD_WAKE_SLOTS: usize = 32;
static WAKE_CHILD_PARENTS: [AtomicUsize; CHILD_WAKE_SLOTS] =
    [const { AtomicUsize::new(0) }; CHILD_WAKE_SLOTS];
static WAKE_PIPES: AtomicBool = AtomicBool::new(false);
/// 单槽快路径管道/套接字定向唤醒（覆盖绝大多数管道/套接字单对象写唤醒，免扫 64 槽位数组）。
static WAKE_PIPE_FAST: AtomicU64 = AtomicU64::new(0);
static WAKE_PIPE_SLOTS_USED: AtomicBool = AtomicBool::new(false);
static WAKE_SIGNALS: AtomicBool = AtomicBool::new(false);
static WAKE_STOPPED: AtomicBool = AtomicBool::new(false);
static WAKE_REALTIME: AtomicBool = AtomicBool::new(false);

/// 定向管道/套接字唤醒槽位容量；槽满时退回全局 WAKE_PIPES 广播，保证不丢唤醒。
const PIPE_WAKE_SLOTS: usize = 64;
static WAKE_PIPE_IDS: [AtomicU64; PIPE_WAKE_SLOTS] = [const { AtomicU64::new(0) }; PIPE_WAKE_SLOTS];

/// 定向 System V IPC 唤醒槽位；槽满或键无效时退回全局 WAKE_IPC_ALL 广播。
static WAKE_IPC_ALL: AtomicBool = AtomicBool::new(false);
const IPC_WAKE_SLOTS: usize = 32;
static WAKE_IPC_KEYS: [AtomicU64; IPC_WAKE_SLOTS] = [const { AtomicU64::new(0) }; IPC_WAKE_SLOTS];

/// 请求唤醒等待指定 System V IPC 对象（消息队列或信号量集）的任务。
pub fn request_ipc_wake(key: u64) {
    if key == 0 {
        WAKE_IPC_ALL.store(true, Ordering::Release);
        HAS_IPC_WAKE.store(true, Ordering::Release);
        HAS_ANY_WAKE.store(true, Ordering::Release);
        return;
    }
    for slot in &WAKE_IPC_KEYS {
        let cur = slot.load(Ordering::Acquire);
        if cur == key {
            HAS_IPC_WAKE.store(true, Ordering::Release);
            HAS_ANY_WAKE.store(true, Ordering::Release);
            return;
        }
        if cur == 0
            && slot
                .compare_exchange(0, key, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            HAS_IPC_WAKE.store(true, Ordering::Release);
            HAS_ANY_WAKE.store(true, Ordering::Release);
            return;
        }
    }
    WAKE_IPC_ALL.store(true, Ordering::Release);
    HAS_IPC_WAKE.store(true, Ordering::Release);
    HAS_ANY_WAKE.store(true, Ordering::Release);
}

/// 请求广播唤醒全部等待子进程的任务（回退路径调用）。
pub fn request_children_wake() {
    WAKE_CHILDREN.store(true, Ordering::Release);
    HAS_CHILD_WAKE.store(true, Ordering::Release);
    HAS_ANY_WAKE.store(true, Ordering::Release);
}

/// 定向请求唤醒等待子进程的指定父线程组；槽满或 `parent_tgid == 0` 时退回全局广播。
pub fn request_child_wake_for(parent_tgid: usize) {
    if parent_tgid == 0 {
        request_children_wake();
        return;
    }
    for slot in &WAKE_CHILD_PARENTS {
        let cur = slot.load(Ordering::Acquire);
        if cur == parent_tgid {
            HAS_CHILD_WAKE.store(true, Ordering::Release);
            HAS_ANY_WAKE.store(true, Ordering::Release);
            return;
        }
        if cur == 0
            && slot
                .compare_exchange(0, parent_tgid, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            HAS_CHILD_WAKE.store(true, Ordering::Release);
            HAS_ANY_WAKE.store(true, Ordering::Release);
            return;
        }
    }
    request_children_wake();
}

/// 请求广播唤醒全部管道/套接字等待者（套接字或回退路径调用）。
pub fn request_pipe_wake() {
    WAKE_PIPES.store(true, Ordering::Release);
    HAS_PIPE_WAKE.store(true, Ordering::Release);
    HAS_ANY_WAKE.store(true, Ordering::Release);
}

/// 请求唤醒等待指定管道实例的任务；先走单槽快路径，槽满或编号无效时退回数组或广播。
pub fn request_pipe_id_wake(id: u64) {
    if id == 0 {
        request_pipe_wake();
        return;
    }
    let fast = WAKE_PIPE_FAST.load(Ordering::Acquire);
    if fast == id {
        HAS_PIPE_WAKE.store(true, Ordering::Release);
        HAS_ANY_WAKE.store(true, Ordering::Release);
        return;
    }
    if fast == 0
        && WAKE_PIPE_FAST
            .compare_exchange(0, id, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    {
        HAS_PIPE_WAKE.store(true, Ordering::Release);
        HAS_ANY_WAKE.store(true, Ordering::Release);
        return;
    }
    for slot in &WAKE_PIPE_IDS {
        let cur = slot.load(Ordering::Acquire);
        if cur == id {
            WAKE_PIPE_SLOTS_USED.store(true, Ordering::Release);
            HAS_PIPE_WAKE.store(true, Ordering::Release);
            HAS_ANY_WAKE.store(true, Ordering::Release);
            return;
        }
        if cur == 0
            && slot
                .compare_exchange(0, id, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            WAKE_PIPE_SLOTS_USED.store(true, Ordering::Release);
            HAS_PIPE_WAKE.store(true, Ordering::Release);
            HAS_ANY_WAKE.store(true, Ordering::Release);
            return;
        }
    }
    request_pipe_wake();
}

/// 是否有待消费的异步唤醒请求（O(1) 单原子检查）。
#[inline]
fn has_pending_wake() -> bool {
    HAS_ANY_WAKE.load(Ordering::Acquire)
}

/// 全局上下文切换递增序号（每次 promote 递增，供用户任务快路径判定地址空间是否保持激活）。
static SWITCH_COUNT: AtomicU64 = AtomicU64::new(1);
/// 全局信号/停止状态变更递增序号（任一信号产生、屏蔽修改或作业控制停止时递增）。
static SIGNAL_GEN: AtomicU64 = AtomicU64::new(1);

#[inline]
pub(super) fn switch_count() -> u64 {
    SWITCH_COUNT.load(Ordering::Acquire)
}

#[inline]
pub(super) fn signal_gen() -> u64 {
    SIGNAL_GEN.load(Ordering::Acquire)
}

#[inline]
pub(super) fn bump_signal_gen() {
    SIGNAL_GEN.fetch_add(1, Ordering::Release);
}

/// 请求唤醒有可投递信号的等待任务（信号实际入队后调用）。
pub fn request_signal_wake() {
    SIGNAL_GEN.fetch_add(1, Ordering::Release);
    WAKE_SIGNALS.store(true, Ordering::Release);
    HAS_ANY_WAKE.store(true, Ordering::Release);
}

/// 请求唤醒处于作业控制停止态（`WaitReason::Stopped`）的任务（SIGCONT / SIGKILL 时调用）。
pub fn request_stopped_wake() {
    SIGNAL_GEN.fetch_add(1, Ordering::Release);
    WAKE_STOPPED.store(true, Ordering::Release);
    HAS_ANY_WAKE.store(true, Ordering::Release);
}

/// 墙钟被 `clock_settime` / `settimeofday` 修改后，唤醒所有依赖绝对墙钟的等待者（clock_nanosleep/futex/timerfd）。
pub fn request_realtime_wake() {
    WAKE_REALTIME.store(true, Ordering::Release);
    HAS_ANY_WAKE.store(true, Ordering::Release);
}

/// 读取当前任务指针（调用方保证处于任务上下文）。
fn current_ptr() -> *mut Task {
    let addr = CURRENT.get();
    assert!(addr != 0, "no current task on this cpu");
    addr as *mut Task
}

/// 首次入口取出任务身体；之后现场由任务自己的内核栈持有。
pub(super) fn take_body() -> TaskBody {
    let mut slot = SCHED.lock();
    slot.as_mut()
        .expect("scheduler not initialized")
        .current
        .as_mut()
        .expect("task entry without current")
        .body
        .take()
        .expect("task body already taken")
}

/// 调度策略常量（与 UAPI 一致）。
pub(super) const SCHED_FIFO: u8 = 1;
const SCHED_RR: u8 = 2;
const SCHED_IDLE: u8 = 5;

/// SCHED_RR 时间片长度（与 `sched_rr_get_interval` 保持一致）。
const SLICE: core::time::Duration = core::time::Duration::from_millis(crate::config::TICK_MS);
/// 普通策略（SCHED_OTHER 等）低并发时间片长度：对标 Linux CFS 调度周期，
/// 避免单核 2–8 路 I/O 并发任务在短时间片下频繁轮转放大单进程耗时，同时控制屏障自旋延迟。
const NORMAL_SLICE: core::time::Duration = core::time::Duration::from_millis(60);

/// 策略是否受时间片轮转约束：SCHED_FIFO 无时间片，运行至阻塞、主动让出或被更高等级任务抢占。
#[inline]
fn has_timeslice(policy: u8) -> bool {
    policy != SCHED_FIFO
}

/// 动态计算时间片：低并发使用 `NORMAL_SLICE`（60 ms）降低流式 I/O 与计算切换开销，
/// 高并发时回落至基础拍 `SLICE`（10 ms），既保证多任务公平轮转又避免亚毫秒时间片在每次切换时重装硬件定时器。
#[inline]
fn dynamic_slice(policy: u8, ready_len: usize) -> core::time::Duration {
    if policy == SCHED_RR {
        return SLICE;
    }
    let nr = ready_len + 1;
    if nr <= 8 {
        NORMAL_SLICE
    } else {
        SLICE
    }
}

/// 刷新当前运行任务的时间片终点与定时器登记（复用调用方已读单调时刻，避免重复读硬件时钟）。
fn refresh_current_slice(task: &mut Task, now: core::time::Duration, ready_len: usize) {
    if task.is_user && has_timeslice(task.policy) {
        let slice = dynamic_slice(task.policy, ready_len);
        let slice_end = now + slice;
        task.slice_end = slice_end;
        timer::set_slice_end_at(now, Some(slice_end));
    } else {
        task.slice_end = core::time::Duration::MAX;
        timer::set_slice_end_at(now, None);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ResumeAction {
    Continue,
    /// 时间片到期或普通策略唤醒让出：当前任务入就绪队列队尾。
    Rotate,
    /// 被严格更高等级任务抢占：当前任务留在同级队首。
    Preempt,
}

/// 回用户态前的调度检查：消费异步唤醒并把到期的等待者搬回就绪表；
/// 就绪表出现更高等级任务时抢占（当前任务留在队首），
/// 有时间片策略在时间片用尽或普通策略有新就绪任务时轮转到队尾。
/// SCHED_FIFO 任务不因时间片或同/低等级唤醒让出。
pub fn resume_check() {
    sync::assert_no_held("resume_check");
    let idle_can_yield =
        CURRENT_IS_IDLE_POLICY.load(Ordering::Relaxed) && READY_NONEMPTY.load(Ordering::Acquire);
    if !has_pending_wake()
        && !READY_HAS_RT.load(Ordering::Acquire)
        && !idle_can_yield
        && timer::has_no_deadline()
        && timer::events() == LAST_TIMER_EVENTS.load(Ordering::Relaxed)
    {
        return;
    }
    let action = {
        let mut slot = SCHED.lock();
        let s = slot.as_mut().expect("scheduler not initialized");
        if has_pending_wake() {
            s.drain_wake_requests();
        }
        let events = timer::events();
        let need_time = s.last_timer_event != events || !timer::has_no_deadline();
        let now = if need_time {
            let now = monotonic();
            if s.last_timer_event != events || timer::deadline_reached(now) {
                s.last_timer_event = events;
                LAST_TIMER_EVENTS.store(events, Ordering::Relaxed);
                s.wake_expired_at(now);
            }
            Some(now)
        } else {
            None
        };
        let outranked = match s.current.as_ref() {
            Some(cur) => {
                let cur_rank = rank(cur);
                if cur_rank.0 == 1 && !READY_HAS_RT.load(Ordering::Relaxed) {
                    false
                } else {
                    s.ready.iter().any(|task| rank(task) > cur_rank)
                }
            }
            None => false,
        };
        let ready_len = s.ready.len();
        let (fifo, expired) = if let Some(task) = s.current.as_mut() {
            let is_fifo = !has_timeslice(task.policy);
            let exp = if is_fifo {
                false
            } else if let Some(now) = now {
                if now >= task.slice_end {
                    if ready_len == 0 && !has_pending_wake() {
                        // 无其他就绪任务与待消费唤醒时直接续期时间片，避免空转切回自身。
                        refresh_current_slice(task, now, 0);
                        false
                    } else {
                        true
                    }
                } else {
                    false
                }
            } else {
                false
            };
            (is_fifo, exp)
        } else {
            (false, false)
        };
        if outranked {
            if expired {
                ResumeAction::Rotate
            } else {
                ResumeAction::Preempt
            }
        } else if fifo {
            ResumeAction::Continue
        } else if expired {
            ResumeAction::Rotate
        } else {
            ResumeAction::Continue
        }
    };
    match action {
        ResumeAction::Continue => {}
        ResumeAction::Rotate => yield_now(),
        ResumeAction::Preempt => preempt_now(),
    }
}

/// 写入当前任务地址（0 表示 idle）。仅调度器调用。
fn set_current(ptr: *mut Task) {
    CURRENT.set(ptr as usize);
}

struct Scheduler {
    ready: VecDeque<Box<Task>>,
    current: Option<Box<Task>>,
    /// 等待表：任务与挂起原因同存；唤醒采用宽松匹配，醒来重查条件。
    waiting: Vec<(Box<Task>, WaitReason)>,
    /// 等待表中带定时截止时间的任务数；为 0 时免扫 waiting 表。
    deadline_waiters: usize,
    /// 已退出任务；切到其他栈后回收。
    #[allow(clippy::vec_box)] // 已退出任务的上下文仍须地址稳定直到切走。
    dead: Vec<Box<Task>>,
    /// idle（boot 栈）的内核上下文；最后一个任务退出时切回这里。
    idle_ctx: KContext,
    /// 上次处理过的时钟中断序号。
    last_timer_event: u64,
}

/// 是否有待回收的已退出任务；为 false 时切回后免锁 SCHED。
static HAS_DEAD: AtomicBool = AtomicBool::new(false);

static SCHED: DebugMutex<Option<Scheduler>> = DebugMutex::new("SCHED", None);

/// 就绪等级：实时策略（先进先出、轮转）高于普通策略（其他、批处理），
/// 空闲策略最低；实时策略之间比较优先级数值，其余策略数值为 0。
fn rank(task: &Task) -> (i8, i32) {
    match task.policy {
        SCHED_FIFO | SCHED_RR => (2, task.priority),
        SCHED_IDLE => (0, 0),
        _ => (1, 0),
    }
}

impl Scheduler {
    #[inline]
    fn sync_ready_flag(&self) {
        let nonempty = !self.ready.is_empty();
        READY_NONEMPTY.store(nonempty, Ordering::Release);
        let has_rt = nonempty
            && self
                .ready
                .iter()
                .any(|t| matches!(t.policy, SCHED_FIFO | SCHED_RR));
        READY_HAS_RT.store(has_rt, Ordering::Release);
    }

    /// 取出就绪等级最高的任务；同等级按就绪先后。
    fn pick_next(&mut self) -> Option<Box<Task>> {
        let mut best: Option<(usize, (i8, i32))> = None;
        for (i, task) in self.ready.iter().enumerate() {
            let r = rank(task);
            if best.is_none_or(|(_, b)| r > b) {
                best = Some((i, r));
            }
        }
        let Some((i, _)) = best else {
            self.sync_ready_flag();
            return None;
        };
        let task = self.ready.remove(i);
        self.sync_ready_flag();
        task
    }

    /// 把任务立为当前任务：置 Running、刷新时间片终点、更新 CURRENT。
    /// 返回其 KContext 地址（Box 保证稳定）。
    fn promote_at(&mut self, mut task: Box<Task>, now: core::time::Duration) -> *const KContext {
        task.state = TaskState::Running;
        LAST_PROMOTE_MONO_NS.store(
            now.as_nanos().min(u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
        CURRENT_IS_IDLE_POLICY.store(task.policy == SCHED_IDLE, Ordering::Relaxed);
        let ready_len = self.ready.len();
        refresh_current_slice(&mut task, now, ready_len);
        let pid = task.pid;
        let tgid = task.tgid;
        let ptr: *mut Task = &mut *task;
        let context = task.context_ptr() as *const KContext;
        self.current = Some(task);
        SWITCH_COUNT.fetch_add(1, Ordering::Release);
        set_current(ptr);
        CURRENT_TGID.store(tgid, Ordering::Relaxed);
        sync::set_holder(pid);
        context
    }

    /// 回收已退出的任务：drop Box → 释放内核栈帧（或回收到内核栈复用池）。
    /// 只能在切换到其他任务或 idle 栈后调用。
    fn reap_dead(&mut self) {
        // 自检：每次回收时，dead 不含当前栈，归还帧数（空闲帧 + 复用池增量）等于退出任务栈页数。
        #[cfg(debug_assertions)]
        let (dead_count, accounted_before) = {
            let current = self.current.as_deref().map(|task| task as *const Task);
            assert!(self
                .dead
                .iter()
                .all(|task| Some(&**task as *const Task) != current));
            (
                self.dead.len(),
                crate::mm::frame::stats().1 + crate::mm::kstack::pooled_frames(),
            )
        };
        self.dead.clear();
        HAS_DEAD.store(false, Ordering::Release);
        #[cfg(debug_assertions)]
        assert_eq!(
            crate::mm::frame::stats().1 + crate::mm::kstack::pooled_frames(),
            accounted_before + dead_count * crate::config::KSTACK_PAGES,
            "exited task stacks were not fully reclaimed"
        );
    }

    /// 消费事件唤醒标志，把匹配的等待者搬回就绪表。
    fn drain_wake_requests(&mut self) {
        HAS_ANY_WAKE.store(false, Ordering::Release);
        if HAS_CHILD_WAKE.swap(false, Ordering::AcqRel) {
            if WAKE_CHILDREN.swap(false, Ordering::AcqRel) {
                for slot in &WAKE_CHILD_PARENTS {
                    slot.store(0, Ordering::Release);
                }
                self.move_waiting(|_, r| matches!(r, WaitReason::Children));
            } else {
                let mut parents = [0usize; CHILD_WAKE_SLOTS];
                let mut count = 0usize;
                for slot in &WAKE_CHILD_PARENTS {
                    let p = slot.swap(0, Ordering::AcqRel);
                    if p != 0 {
                        parents[count] = p;
                        count += 1;
                    }
                }
                if count > 0 {
                    let active = &parents[..count];
                    self.move_waiting(|task, r| {
                        matches!(r, WaitReason::Children) && active.contains(&task.tgid)
                    });
                }
            }
        }
        if HAS_PIPE_WAKE.swap(false, Ordering::AcqRel) {
            if WAKE_PIPES.swap(false, Ordering::AcqRel) {
                WAKE_PIPE_FAST.store(0, Ordering::Release);
                if WAKE_PIPE_SLOTS_USED.swap(false, Ordering::AcqRel) {
                    for slot in &WAKE_PIPE_IDS {
                        slot.store(0, Ordering::Release);
                    }
                }
                self.move_waiting(|_, r| {
                    matches!(
                        r,
                        WaitReason::Pipe | WaitReason::PipeId(_) | WaitReason::Poll { .. }
                    )
                });
            } else {
                let fast = WAKE_PIPE_FAST.swap(0, Ordering::AcqRel);
                let extra = WAKE_PIPE_SLOTS_USED.swap(false, Ordering::AcqRel);
                if !extra {
                    if fast != 0 {
                        let active = [fast];
                        self.move_waiting(|_, r| match r {
                            WaitReason::PipeId(id) => *id == fast,
                            WaitReason::Poll { watch, .. } => watch.matches(&active),
                            WaitReason::Pipe => true,
                            _ => false,
                        });
                    }
                } else {
                    let mut ids = [0u64; PIPE_WAKE_SLOTS + 1];
                    let mut count = 0usize;
                    if fast != 0 {
                        ids[0] = fast;
                        count = 1;
                    }
                    for slot in &WAKE_PIPE_IDS {
                        let id = slot.swap(0, Ordering::AcqRel);
                        if id != 0 {
                            ids[count] = id;
                            count += 1;
                        }
                    }
                    if count > 0 {
                        let active = &ids[..count];
                        self.move_waiting(|_, r| match r {
                            WaitReason::PipeId(id) => active.contains(id),
                            WaitReason::Poll { watch, .. } => watch.matches(active),
                            WaitReason::Pipe => true,
                            _ => false,
                        });
                    }
                }
            }
        }
        if HAS_IPC_WAKE.swap(false, Ordering::AcqRel) {
            if WAKE_IPC_ALL.swap(false, Ordering::AcqRel) {
                for slot in &WAKE_IPC_KEYS {
                    slot.store(0, Ordering::Release);
                }
                self.move_waiting(|_, r| matches!(r, WaitReason::Ipc { .. }));
            } else {
                let mut keys = [0u64; IPC_WAKE_SLOTS];
                let mut count = 0usize;
                for slot in &WAKE_IPC_KEYS {
                    let key = slot.swap(0, Ordering::AcqRel);
                    if key != 0 {
                        keys[count] = key;
                        count += 1;
                    }
                }
                if count > 0 {
                    let active = &keys[..count];
                    self.move_waiting(
                        |_, r| matches!(r, WaitReason::Ipc { key, .. } if active.contains(key)),
                    );
                }
            }
        }
        if WAKE_SIGNALS.swap(false, Ordering::AcqRel) {
            // 信号唤醒：持 REGISTRY 锁按可投递性搬回等待者（锁序
            // SCHED→REGISTRY，见 docs/ostd-contracts.md §5）。
            // rt_sigtimedwait 允许消费等待集内的已屏蔽信号，唤醒条件同步放宽到等待集。
            // 作业控制停止态（WaitReason::Stopped）不受普通信号唤醒，仅由 WAKE_STOPPED 通道处理。
            let reg = super::REGISTRY.lock();
            self.move_waiting(|task, reason| {
                if matches!(reason, WaitReason::Stopped) {
                    return false;
                }
                let extra = match reason {
                    WaitReason::SigTimedWait { set, .. } => *set,
                    _ => 0,
                };
                reg.group(task.pid).is_some_and(|r| {
                    r.exit.is_none()
                        && reg.thread(task.pid).is_some_and(|t| {
                            (r.signal.pending() | t.signal.pending())
                                & (!t.signal.blocked() | extra)
                                != 0
                        })
                })
            });
        }
        if WAKE_STOPPED.swap(false, Ordering::AcqRel) {
            use super::signal::{SignalSetExt, SIGKILL};
            let reg = super::REGISTRY.lock();
            self.move_waiting(|task, reason| {
                if !matches!(reason, WaitReason::Stopped) {
                    return false;
                }
                reg.group(task.pid).is_none_or(|r| {
                    r.exit.is_some()
                        || !r.jobctl.stopped
                        || r.signal.pending().has(SIGKILL)
                        || reg
                            .thread(task.pid)
                            .is_some_and(|t| t.signal.pending().has(SIGKILL))
                })
            });
        }
        if WAKE_REALTIME.swap(false, Ordering::AcqRel) {
            self.move_waiting(|_, r| {
                matches!(
                    r,
                    WaitReason::RealtimeDeadline(_)
                        | WaitReason::Pipe
                        | WaitReason::PipeId(_)
                        | WaitReason::Poll { .. }
                )
            });
            let now_mono = crate::time::monotonic();
            let now_real = crate::time::realtime();
            let mut i = 0;
            let mut moved = false;
            let mut changed = false;
            while i < self.waiting.len() {
                let should_wake = match &mut self.waiting[i].1 {
                    WaitReason::Futex {
                        deadline,
                        realtime_target: Some(target),
                        ..
                    } => {
                        if now_real >= *target {
                            self.waiting[i].0.futex_end = Some(FutexEnd::TimedOut);
                            true
                        } else {
                            *deadline = Some(now_mono.saturating_add(*target - now_real));
                            changed = true;
                            false
                        }
                    }
                    _ => false,
                };
                if should_wake {
                    let (mut task, reason) = self.waiting.swap_remove(i);
                    if reason.deadline().is_some() {
                        self.deadline_waiters = self.deadline_waiters.saturating_sub(1);
                    }
                    task.state = TaskState::Ready;
                    self.ready.push_back(task);
                    moved = true;
                } else {
                    i += 1;
                }
            }
            if moved || changed {
                if moved {
                    self.sync_ready_flag();
                }
                self.refresh_deadline();
            }
        }
    }

    /// 到期扫描：Deadline 已到的等待者搬回就绪表，并触发已到期的 ITIMER_REAL（复用调用方单调时刻）。
    fn wake_expired_at(&mut self, now: core::time::Duration) {
        let itimer_fired = super::fire_expired_itimers(now);
        let mut adjusted = false;
        let mut moved = false;
        if self.deadline_waiters > 0 {
            let now_real = crate::time::realtime();
            let mut i = 0;
            while i < self.waiting.len() {
                let wake = match &mut self.waiting[i].1 {
                    WaitReason::Deadline(d)
                    | WaitReason::RealtimeDeadline(d)
                    | WaitReason::SigTimedWait { deadline: d, .. } => now >= *d,
                    WaitReason::Poll {
                        deadline: Some(d), ..
                    }
                    | WaitReason::Ipc {
                        deadline: Some(d), ..
                    } => now >= *d,
                    WaitReason::Futex {
                        deadline: Some(d),
                        realtime_target,
                        ..
                    } if now >= *d => {
                        if let Some(target) = realtime_target {
                            if now_real < *target {
                                *d = now.saturating_add(*target - now_real);
                                adjusted = true;
                                false
                            } else {
                                self.waiting[i].0.futex_end = Some(FutexEnd::TimedOut);
                                true
                            }
                        } else {
                            self.waiting[i].0.futex_end = Some(FutexEnd::TimedOut);
                            true
                        }
                    }
                    _ => false,
                };
                if wake {
                    let (mut task, reason) = self.waiting.swap_remove(i);
                    if reason.deadline().is_some() {
                        self.deadline_waiters = self.deadline_waiters.saturating_sub(1);
                    }
                    task.state = TaskState::Ready;
                    self.ready.push_back(task);
                    moved = true;
                } else {
                    i += 1;
                }
            }
        }
        if moved || adjusted {
            if moved {
                self.sync_ready_flag();
            }
            self.refresh_deadline();
        }
        if itimer_fired {
            self.drain_wake_requests();
            self.refresh_deadline();
        }
    }

    /// 把谓词匹配的等待任务搬回就绪表；谓词可按任务与其等待原因联合判定。
    fn move_waiting(&mut self, f: impl Fn(&mut Task, &WaitReason) -> bool) {
        // 自检：每次集中唤醒前，就绪表足以容纳全部等待任务。
        debug_assert!(self.ready.capacity() >= self.ready.len() + self.waiting.len());
        let mut i = 0;
        let mut moved = false;
        let mut removed_deadline = false;
        while i < self.waiting.len() {
            let (task, reason) = &mut self.waiting[i];
            if f(task, reason) {
                let (mut task, reason) = self.waiting.swap_remove(i);
                if reason.deadline().is_some() {
                    self.deadline_waiters = self.deadline_waiters.saturating_sub(1);
                    removed_deadline = true;
                }
                task.state = TaskState::Ready;
                self.ready.push_back(task);
                moved = true;
            } else {
                i += 1;
            }
        }
        if moved {
            self.sync_ready_flag();
            if removed_deadline {
                self.refresh_deadline();
            }
        }
    }

    /// 计算等待表与活动 ITIMER_REAL 中最早的到期时刻。
    fn earliest_deadline(&self) -> Option<core::time::Duration> {
        let wait_min = if self.deadline_waiters > 0 {
            self.waiting.iter().filter_map(|(_, r)| r.deadline()).min()
        } else {
            None
        };
        let itimer_min = super::next_itimer_deadline();
        match (wait_min, itimer_min) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// 把等待表与活动 ITIMER_REAL 中最早的到期时刻登记给定时器并触发重装。
    fn refresh_deadline(&self) {
        timer::set_deadline(self.earliest_deadline());
    }
}

/// 刷新硬件定时器的最早到期时刻（setitimer 更新 ITIMER_REAL 后在锁外调用）。
pub(super) fn refresh_timer_deadline() {
    let slot = SCHED.lock();
    if let Some(s) = slot.as_ref() {
        s.refresh_deadline();
    }
}

/// 初始化调度器（一次）。任务需在此之后入队。
pub(super) fn init() {
    let mut slot = SCHED.lock();
    assert!(slot.is_none(), "scheduler initialized twice");
    READY_NONEMPTY.store(false, Ordering::Release);
    READY_HAS_RT.store(false, Ordering::Release);
    CURRENT_IS_IDLE_POLICY.store(false, Ordering::Relaxed);
    LAST_PROMOTE_MONO_NS.store(0, Ordering::Relaxed);
    LAST_TIMER_EVENTS.store(0, Ordering::Relaxed);
    *slot = Some(Scheduler {
        ready: VecDeque::new(),
        current: None,
        waiting: Vec::new(),
        deadline_waiters: 0,
        dead: Vec::new(),
        idle_ctx: KContext::blank(),
        last_timer_event: 0,
    });
    HAS_DEAD.store(false, Ordering::Release);
}

/// 按需查询存活线程组主线程的实时调度状态（`'R'`/`'S'`/`'T'`），供 `/proc` 延迟读取，
/// 避免每次 `park`/`wake` 上下文切换争用 `PROC_TABLE` 锁。
pub(super) fn live_proc_state(tgid: Pid) -> Option<u8> {
    let slot = SCHED.lock();
    let s = slot.as_ref()?;
    if s.current.as_ref().is_some_and(|t| t.pid == tgid) {
        return Some(b'R');
    }
    if s.ready.iter().any(|t| t.pid == tgid) {
        return Some(b'R');
    }
    for (t, r) in &s.waiting {
        if t.pid == tgid {
            return Some(if matches!(r, WaitReason::Stopped) {
                b'T'
            } else {
                b'S'
            });
        }
    }
    None
}

/// 孵化提交前为全部存活任务预留就绪/等待/退出队列容量。
pub(super) fn reserve_task() -> Result<(), crate::mm::frame::FrameError> {
    let mut slot = SCHED.lock();
    let s = slot.as_mut().expect("scheduler not initialized");
    let live = s.ready.len() + usize::from(s.current.is_some()) + s.waiting.len() + 1;
    s.ready
        .try_reserve(live - s.ready.len())
        .map_err(|_| crate::mm::frame::FrameError::OutOfMemory)?;
    s.waiting
        .try_reserve(live - s.waiting.len())
        .map_err(|_| crate::mm::frame::FrameError::OutOfMemory)?;
    s.dead
        .try_reserve(live)
        .map_err(|_| crate::mm::frame::FrameError::OutOfMemory)?;
    // 自检：每次成功孵化前，两个队列均能容纳全部存活任务。
    debug_assert!(s.ready.capacity() >= live && s.waiting.capacity() >= live);
    Ok(())
}
/// 按 pid 取调度属性三元组（策略、优先级、谦让值）；任务不在调度器的三张表里时返回 None。
pub fn attrs_of(pid: Pid) -> Option<(u8, i32, i32)> {
    attrs_ext_of(pid).map(|(policy, priority, nice, _, _)| (policy, priority, nice))
}

/// 按 pid 取完整调度属性（策略、优先级、谦让值、标志位、deadline 三元组）。
pub fn attrs_ext_of(pid: Pid) -> Option<(u8, i32, i32, u64, [u64; 3])> {
    let slot = SCHED.lock();
    let s = slot.as_ref()?;
    if let Some(task) = s.current.as_ref().filter(|t| t.pid == pid) {
        return Some((
            task.policy,
            task.priority,
            task.nice,
            task.sched_flags,
            task.sched_dl,
        ));
    }
    if let Some(task) = s.ready.iter().find(|t| t.pid == pid) {
        return Some((
            task.policy,
            task.priority,
            task.nice,
            task.sched_flags,
            task.sched_dl,
        ));
    }
    s.waiting
        .iter()
        .find(|(t, _)| t.pid == pid)
        .map(|(t, _)| (t.policy, t.priority, t.nice, t.sched_flags, t.sched_dl))
}

/// 设置完整调度属性（sched_setattr 用）；pid 不在调度器表里返回 false。
pub fn set_sched_attr(
    pid: Pid,
    policy: u8,
    priority: i32,
    nice: i32,
    sched_flags: u64,
    sched_dl: [u64; 3],
) -> bool {
    let mut slot = SCHED.lock();
    let Some(s) = slot.as_mut() else {
        return false;
    };
    let apply = |t: &mut Task| {
        t.policy = policy;
        t.priority = priority;
        t.nice = nice;
        t.sched_flags = sched_flags;
        t.sched_dl = sched_dl;
    };
    let ready_len = s.ready.len();
    if let Some(task) = s.current.as_mut().filter(|t| t.pid == pid) {
        let old_policy = task.policy;
        apply(task);
        CURRENT_IS_IDLE_POLICY.store(policy == SCHED_IDLE, Ordering::Relaxed);
        if old_policy != policy {
            refresh_current_slice(task, monotonic(), ready_len);
        }
        return true;
    }
    if let Some(task) = s.ready.iter_mut().find(|t| t.pid == pid) {
        apply(task);
        s.sync_ready_flag();
        return true;
    }
    s.waiting
        .iter_mut()
        .find(|(t, _)| t.pid == pid)
        .is_some_and(|(t, _)| {
            apply(t);
            true
        })
}

/// 按 pid 取调度策略与优先级；任务不在调度器的三张表里时返回 None。
pub fn sched_of(pid: Pid) -> Option<(u8, i32)> {
    attrs_of(pid).map(|(policy, priority, _)| (policy, priority))
}

/// 设置某个任务的策略、优先级与标志位（`SCHED_RESET_ON_FORK` 等）；pid 不在调度器表里返回 false。
pub fn set_sched_with_flags(pid: Pid, policy: u8, priority: i32, sched_flags: Option<u64>) -> bool {
    let mut slot = SCHED.lock();
    let Some(s) = slot.as_mut() else {
        return false;
    };
    let ready_len = s.ready.len();
    if let Some(task) = s.current.as_mut().filter(|t| t.pid == pid) {
        let old_policy = task.policy;
        task.policy = policy;
        task.priority = priority;
        if let Some(f) = sched_flags {
            task.sched_flags = f;
        }
        CURRENT_IS_IDLE_POLICY.store(policy == SCHED_IDLE, Ordering::Relaxed);
        if old_policy != policy {
            refresh_current_slice(task, monotonic(), ready_len);
        }
        return true;
    }
    if let Some(task) = s.ready.iter_mut().find(|t| t.pid == pid) {
        task.policy = policy;
        task.priority = priority;
        if let Some(f) = sched_flags {
            task.sched_flags = f;
        }
        s.sync_ready_flag();
        return true;
    }
    s.waiting
        .iter_mut()
        .find(|(t, _)| t.pid == pid)
        .is_some_and(|(t, _)| {
            t.policy = policy;
            t.priority = priority;
            if let Some(f) = sched_flags {
                t.sched_flags = f;
            }
            true
        })
}

/// 设置某个任务的策略与优先级；pid 不在调度器表里返回 false。
pub fn set_sched(pid: Pid, policy: u8, priority: i32) -> bool {
    set_sched_with_flags(pid, policy, priority, None)
}

/// 按 pid 取谦让值；任务不在调度器的三张表里时返回 None。
pub fn nice_of(pid: Pid) -> Option<i32> {
    attrs_of(pid).map(|(_, _, nice)| nice)
}

/// 设置某个任务的谦让值；pid 不在调度器表里返回 false。
pub fn set_nice(pid: Pid, nice: i32) -> bool {
    let mut slot = SCHED.lock();
    let Some(s) = slot.as_mut() else {
        return false;
    };
    if let Some(task) = s.current.as_mut().filter(|t| t.pid == pid) {
        task.nice = nice;
        return true;
    }
    if let Some(task) = s.ready.iter_mut().find(|t| t.pid == pid) {
        task.nice = nice;
        return true;
    }
    s.waiting
        .iter_mut()
        .find(|(t, _)| t.pid == pid)
        .is_some_and(|(t, _)| {
            t.nice = nice;
            true
        })
}

/// 任务入就绪队列队尾。
pub(super) fn enqueue(task: Box<Task>) {
    let mut slot = SCHED.lock();
    let s = slot.as_mut().expect("scheduler not initialized");
    s.ready.push_back(task);
    s.sync_ready_flag();
}

/// 新 fork 子进程入就绪队列：队列为空时放队首（child_runs_first），已有其他就绪任务
/// （如刚启动的后台服务）时排在队尾，避免新 fork 的客户端插队抢先于尚未就绪的服务端运行。
pub(super) fn enqueue_front(task: Box<Task>) {
    let mut slot = SCHED.lock();
    let s = slot.as_mut().expect("scheduler not initialized");
    if s.ready.is_empty() {
        s.ready.push_front(task);
    } else {
        s.ready.push_back(task);
    }
    s.sync_ready_flag();
}

/// 仅对非 `SCHED_FIFO` 的普通时间片任务执行让出（供 `fork` 子先运行，不破坏实时 FIFO 优先级语义）。
pub(super) fn yield_if_timesliced() {
    let should = {
        let slot = SCHED.lock();
        slot.as_ref()
            .and_then(|s| s.current.as_ref())
            .is_some_and(|cur| has_timeslice(cur.policy))
    };
    if should {
        reschedule(false);
    }
}

/// `execve` 装入新镜像后刷新当前任务时间片，避免冷盘读入 ELF 耗尽原时间片导致新程序入口尚未执行即被轮转。
pub(super) fn refresh_slice_after_exec() {
    let mut slot = SCHED.lock();
    let Some(s) = slot.as_mut() else {
        return;
    };
    let ready_len = s.ready.len();
    if let Some(cur) = s.current.as_mut() {
        refresh_current_slice(cur, monotonic(), ready_len);
    }
}

/// 当前任务主动让出：回就绪队列队尾，切到最高等级就绪任务（只有自己时切回自己）。
/// 切换前统一消费事件唤醒与到期扫描。
pub fn yield_now() {
    reschedule(false);
}

/// 当前任务被更高等级任务抢占：留在就绪队列队首以保持同级先后次序，切到更高等级任务。
fn preempt_now() {
    reschedule(true);
}

/// 让出当前任务并选择下一个运行任务；`to_front` 决定当前任务回到队首（抢占）或队尾（轮转/主动让出）。
fn reschedule(to_front: bool) {
    sync::assert_no_held("reschedule");
    let cur_ptr = current_ptr();
    let (from, to) = {
        let mut slot = SCHED.lock();
        let s = slot.as_mut().expect("scheduler not initialized");
        let mut cur = s.current.take().expect("reschedule without current task");
        let from = cur.context_ptr();
        debug_assert_eq!(cur_ptr, &mut *cur as *mut Task);
        cur.state = TaskState::Ready;
        if to_front {
            s.ready.push_front(cur);
        } else {
            s.ready.push_back(cur);
        }
        if has_pending_wake() {
            s.drain_wake_requests();
        }
        let now = monotonic();
        if !timer::has_no_deadline() {
            s.wake_expired_at(now);
        }
        let next = s
            .pick_next()
            .expect("ready queue must contain the yielding task");
        let to = s.promote_at(next, now);
        (from, to)
    };
    switch_context(from, to);
    reap_switched();
}

/// 当前任务挂起等待：移入等待表并切到下一个就绪任务（或 idle）。
/// 切回点即 park 调用点，syscall PC 由调用方保留以便重执行重查条件；
/// 等待表容量耗尽时退化为就绪让出（不分配、不失败，条件重查仍正确）。
pub(super) fn park(reason: WaitReason) -> Option<FutexEnd> {
    sync::assert_no_held("park");
    let cur_ptr = current_ptr();
    let (from, to) = {
        let mut slot = SCHED.lock();
        let s = slot.as_mut().expect("scheduler not initialized");
        let mut cur = s.current.take().expect("park without current task");
        let from = cur.context_ptr();
        debug_assert_eq!(cur_ptr, &mut *cur as *mut Task);
        if has_pending_wake() {
            s.drain_wake_requests();
        }
        let now = monotonic();
        if !timer::has_no_deadline() {
            s.wake_expired_at(now);
        }
        if s.waiting.len() < s.waiting.capacity() {
            cur.state = TaskState::Waiting;
            if reason.deadline().is_some() {
                s.deadline_waiters += 1;
            }
            s.waiting.push((cur, reason));
        } else {
            cur.state = TaskState::Ready;
            s.ready.push_back(cur);
        }
        // 先仅更新 DEADLINE_NS，由紧接着的 promote_at/set_slice_end_at 合并为单次硬件重装。
        timer::set_deadline_only(s.earliest_deadline());
        let to = match s.pick_next() {
            Some(next) => s.promote_at(next, now),
            None => {
                set_current(core::ptr::null_mut());
                CURRENT_TGID.store(0, Ordering::Relaxed);
                CURRENT_IS_IDLE_POLICY.store(false, Ordering::Relaxed);
                sync::set_holder(0);
                timer::set_slice_end_at(now, None);
                addr_of!(s.idle_ctx)
            }
        };
        (from, to)
    };
    switch_context(from, to);
    if !matches!(reason, WaitReason::Futex { .. }) && !HAS_DEAD.load(Ordering::Acquire) {
        return None;
    }
    let mut slot = SCHED.lock();
    let s = slot.as_mut().expect("scheduler not initialized");
    s.reap_dead();
    s.current.as_mut().and_then(|task| task.futex_end.take())
}

/// 按键和位掩码匹配一次等待表。先唤醒，再把至多指定数量的后续等待者迁往目标键。
pub(super) fn wake_futex(
    from: FutexKey,
    nr_wake: usize,
    bits: u32,
    requeue: Option<(FutexKey, usize)>,
) -> usize {
    let mut slot = SCHED.lock();
    let Some(s) = slot.as_mut() else { return 0 };
    let (to, nr_requeue) = requeue.unwrap_or((from, 0));
    let (mut woken, mut moved, mut i) = (0, 0, 0);
    let mut removed_deadline = false;
    while i < s.waiting.len() && (woken < nr_wake || moved < nr_requeue) {
        if let WaitReason::Futex {
            key,
            bitset,
            deadline,
            ..
        } = &mut s.waiting[i].1
        {
            if *key == from && *bitset & bits != 0 {
                if woken < nr_wake {
                    let had_dl = deadline.is_some();
                    removed_deadline |= had_dl;
                    let (mut task, _) = s.waiting.swap_remove(i);
                    if had_dl {
                        s.deadline_waiters = s.deadline_waiters.saturating_sub(1);
                    }
                    task.state = TaskState::Ready;
                    task.futex_end = Some(FutexEnd::Notified);
                    s.ready.push_back(task);
                    woken += 1;
                    continue;
                }
                *key = to;
                moved += 1;
            }
        }
        i += 1;
    }
    if woken > 0 {
        s.sync_ready_flag();
    }
    if removed_deadline {
        s.refresh_deadline();
    }
    woken + moved
}

/// 切到当前任务的栈后，回收此前退出任务的内核栈。
pub(super) fn reap_switched() {
    if !HAS_DEAD.load(Ordering::Acquire) {
        return;
    }
    let mut slot = SCHED.lock();
    slot.as_mut()
        .expect("scheduler not initialized")
        .reap_dead();
}

/// 当前任务所在线程组整体退出：登记组终态、终止组内其他线程，当前任务进 dead 表并永久切走。
pub(super) fn exit_group_current(exit: ExitInfo) -> ! {
    sync::assert_no_held("exit_group_current");
    let cur_ptr = current_ptr();
    let (pid, tgid, name) = {
        let slot = SCHED.lock();
        let task = slot
            .as_ref()
            .expect("scheduler not initialized")
            .current
            .as_ref()
            .expect("exit without current task");
        (task.pid, task.tgid, task.name)
    };
    log::debug!("thread group of '{}' (pid {}) exiting", name, pid);
    let robust_wakes = {
        let reg = REGISTRY.lock();
        let mut wakes = alloc::vec::Vec::new();
        if let Some(space) = reg.group(tgid).and_then(|r| r.space.as_ref()) {
            let space = space.as_space();
            for thread in reg
                .threads
                .iter()
                .filter(|t| t.tgid == tgid && t.robust_list != 0)
            {
                let list = super::futex::collect_robust_list_wakes(
                    &space,
                    tgid,
                    thread.tid,
                    thread.robust_list,
                );
                if wakes.try_reserve(list.len()).is_ok() {
                    wakes.extend(list);
                }
            }
        }
        wakes
    };
    for key in robust_wakes {
        wake_futex(key, 1, u32::MAX, None);
    }
    crate::ipc::sem::on_process_exit(tgid);
    registry::record_exit(tgid, exit);
    wake_vfork(pid);
    {
        let mut reg = REGISTRY.lock();
        reg.remove_group_threads(tgid);
    }
    let (from, to) = {
        let mut slot = SCHED.lock();
        let s = slot.as_mut().expect("scheduler not initialized");
        let mut cur = s.current.take().expect("exit without current task");
        let from = cur.context_ptr();
        debug_assert_eq!(cur_ptr, &mut *cur as *mut Task);
        cur.state = TaskState::Exited;
        s.dead.push(cur);
        HAS_DEAD.store(true, Ordering::Release);
        s.ready.retain(|task| task.tgid != tgid);
        s.waiting.retain(|(task, _)| task.tgid != tgid);
        s.deadline_waiters = s
            .waiting
            .iter()
            .filter(|(_, r)| r.deadline().is_some())
            .count();
        s.drain_wake_requests();
        let now = monotonic();
        s.wake_expired_at(now);
        timer::set_deadline_only(s.earliest_deadline());
        match s.pick_next() {
            Some(next) => {
                let to = s.promote_at(next, now);
                (from, to)
            }
            None => {
                set_current(core::ptr::null_mut());
                CURRENT_TGID.store(0, Ordering::Relaxed);
                CURRENT_IS_IDLE_POLICY.store(false, Ordering::Relaxed);
                sync::set_holder(0);
                timer::set_slice_end_at(now, None);
                (from, addr_of!(s.idle_ctx))
            }
        }
    };
    switch_context(from, to);
    unreachable!("exited task was resumed")
}

/// 唤醒等待子进程 exec 或退出的 vfork 父进程。
pub fn wake_vfork(child: super::task::Pid) {
    let mut slot = SCHED.lock();
    let s = slot.as_mut().expect("scheduler not initialized");
    s.move_waiting(|_, reason| matches!(reason, WaitReason::Vfork(pid) if *pid == child));
}

/// 当前任务退出：登记退出信息、释放地址空间、移入 dead 表并永久切走。
/// 永不返回。退出信息的登记与空间释放集中在这里，调用方无需善后。
/// 唤醒等待子进程退出的父任务（事件点直接唤醒，此时不持任何锁）。
pub(super) fn exit_current(exit: ExitInfo) -> ! {
    sync::assert_no_held("exit_current");
    let cur_ptr = current_ptr();
    let (pid, tgid, name) = {
        let slot = SCHED.lock();
        let task = slot
            .as_ref()
            .expect("scheduler not initialized")
            .current
            .as_ref()
            .expect("exit without current task");
        (task.pid, task.tgid, task.name)
    };
    log::debug!("task '{}' (pid {}) exiting", name, pid);
    let (robust_wakes, clear_key) = {
        let reg = REGISTRY.lock();
        let (clear, robust) = reg
            .thread(pid)
            .map_or((0, 0), |t| (t.clear_child_tid, t.robust_list));
        let robust_wakes = if robust == 0 {
            alloc::vec::Vec::new()
        } else {
            reg.group(pid)
                .and_then(|r| r.space.as_ref())
                .map_or_else(alloc::vec::Vec::new, |s| {
                    super::futex::collect_robust_list_wakes(&s.as_space(), tgid, pid, robust)
                })
        };
        let clear_key = if clear == 0 {
            None
        } else {
            reg.group(pid).and_then(|r| r.space.as_ref()).and_then(|s| {
                let space = s.as_space();
                if clear % core::mem::align_of::<u32>() != 0 {
                    return None;
                }
                crate::mm::user_access::copy_to_user(&space, clear, &[0; 4]).ok()?;
                space.futex_key(tgid, clear, false)
            })
        };
        (robust_wakes, clear_key)
    };
    for key in robust_wakes {
        wake_futex(key, 1, u32::MAX, None);
    }
    if let Some(key) = clear_key {
        wake_futex(key, 1, u32::MAX, None);
    }
    crate::ipc::sem::clear_waiter(pid);
    if let Some(info) = registry::record_thread_exit(pid, exit) {
        // 登记退出信息并释放地址空间：UserAddressSpace 的 Drop 会先切回
        // 内核根（若仍活动）再释放数据页/页表页。此刻仍在自己的内核栈上；
        // 窗口映射在内核根与全部用户根中共享，切页表不影响栈访问。锁序 REGISTRY → FRAME。
        crate::ipc::sem::on_process_exit(tgid);
        registry::record_exit(tgid, info);
    }
    wake_vfork(pid);
    let (from, to) = {
        let mut slot = SCHED.lock();
        let s = slot.as_mut().expect("scheduler not initialized");
        let mut cur = s.current.take().expect("exit without current task");
        let from = cur.context_ptr();
        debug_assert_eq!(cur_ptr, &mut *cur as *mut Task);
        cur.state = TaskState::Exited;
        s.dead.push(cur);
        HAS_DEAD.store(true, Ordering::Release);
        s.drain_wake_requests();
        let now = monotonic();
        s.wake_expired_at(now);
        match s.pick_next() {
            Some(next) => {
                let to = s.promote_at(next, now);
                (from, to)
            }
            None => {
                set_current(core::ptr::null_mut());
                CURRENT_TGID.store(0, Ordering::Relaxed);
                CURRENT_IS_IDLE_POLICY.store(false, Ordering::Relaxed);
                sync::set_holder(0);
                timer::set_slice_end_at(now, None);
                (from, addr_of!(s.idle_ctx))
            }
        }
    };
    switch_context(from, to);
    unreachable!("exited task was resumed")
}

/// 内核任务 trampoline：从 current 读取入口，执行完即退出（码 0）。
pub(super) extern "C" fn kernel_trampoline() -> ! {
    reap_switched();
    let entry = match take_body() {
        TaskBody::Kernel(f) => f,
        TaskBody::User { .. } => panic!("user task entered kernel trampoline"),
    };
    entry();
    exit_current(ExitInfo::exited(0))
}

/// 调度器主循环，运行在 boot 栈（idle）；返回 = 全部任务已退出。
/// 每轮先回收退出任务、消费唤醒请求与到期扫描；就绪表空而等待表
/// 非空时等时钟推进（等待者中可能有待到期者），两表皆空才算全部结束。
pub(super) fn run_loop() {
    loop {
        let next = {
            let mut slot = SCHED.lock();
            let s = slot.as_mut().expect("scheduler not initialized");
            s.reap_dead();
            s.drain_wake_requests();
            let now = monotonic();
            s.wake_expired_at(now);
            s.pick_next().map(|task| s.promote_at(task, now))
        };
        match next {
            Some(to) => {
                let from = {
                    let mut slot = SCHED.lock();
                    addr_of_mut!(slot.as_mut().expect("scheduler not initialized").idle_ctx)
                };
                switch_context(from, to);
                // 被最后一个任务切回：继续循环（回收、找下一个）
            }
            None => {
                let all_done = {
                    let slot = SCHED.lock();
                    let s = slot.as_ref().expect("scheduler not initialized");
                    s.current.is_none() && s.ready.is_empty() && s.waiting.is_empty()
                };
                if all_done {
                    return;
                }
                // 就绪空、等待非空：等时钟（Deadline 到期者依赖时间推进）
                crate::mm::kernel_pt::verify_canaries();
                crate::hal::wait_for_interrupt();
            }
        }
    }
}

/// 上下文切换的唯一出口。from/to 指向稳定的堆或静态 KContext。
#[allow(unsafe_code)]
fn switch_context(from: *mut KContext, to: *const KContext) {
    // SAFETY: from/to 指向 Box<Task> 内或 static 的 KContext，调度期间不移动；
    // - 两指针可指向同一实例（只有自己可让时），保存后恢复同组寄存器；
    // - 单核、关中断执行，无并发进入；调度器锁在调用前已释放。
    unsafe { crate::hal::context_switch(from, to) }
}
