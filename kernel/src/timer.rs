//! 定时器：维护周期性的拍，并在当前任务的时间片终点与等待表最早的到期时刻触发时钟中断。

#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;

use crate::time::monotonic;

/// 调度路径主动装载临近截止时刻时的最小提前量（1 µs），避免人为放大短睡眠延迟。
const MIN_ARM_LEAD_NS: u64 = 1_000;
/// 中断现场遇到尚未被调度器消费的过期期限时的重试保底间隔（50 µs），防止中断风暴。
const OVERDUE_RETRY_NS: u64 = 50_000;

/// 下一拍的时刻，单位纳秒。
static NEXT_TICK_NS: AtomicU64 = AtomicU64::new(0);
/// 当前任务时间片的终点；没有运行中的用户任务时取 u64::MAX。
static SLICE_END_NS: AtomicU64 = AtomicU64::new(u64::MAX);
/// 等待表里最早的到期时刻；没有带期限的等待者时取 u64::MAX。
static DEADLINE_NS: AtomicU64 = AtomicU64::new(u64::MAX);
/// 上一次装进硬件的触发时刻；相同则不重复装。
static ARMED_NS: AtomicU64 = AtomicU64::new(0);
/// 时钟中断的累计次数。
static EVENTS: AtomicU64 = AtomicU64::new(0);

/// 启动周期性的拍并装上第一次中断。
pub fn init() {
    NEXT_TICK_NS.store(now_ns() + tick_ns(), Ordering::Relaxed);
    arm();
}

/// 以调用方已读取的单调时刻登记时间片终点，避免重复读取硬件时钟。
pub fn set_slice_end_at(now: Duration, end: Option<Duration>) {
    SLICE_END_NS.store(end.map_or(u64::MAX, nanos), Ordering::Relaxed);
    arm_at(nanos(now), MIN_ARM_LEAD_NS, false);
}

/// 登记等待表里最早的到期时刻；None 表示没有带期限的等待者。
pub fn set_deadline(deadline: Option<Duration>) {
    set_deadline_only(deadline);
    arm();
}

/// 仅更新等待表最早到期时刻而不立即写硬件定时器；供紧接着调用 `set_slice_end` 的路径合并一次装载。
pub fn set_deadline_only(deadline: Option<Duration>) {
    DEADLINE_NS.store(deadline.map_or(u64::MAX, nanos), Ordering::Relaxed);
}

/// 当前时刻是否已达到或越过已登记的最早等待截止时刻（无锁快速检查）。
#[inline]
pub fn deadline_reached(now: Duration) -> bool {
    nanos(now) >= DEADLINE_NS.load(Ordering::Relaxed)
}

/// 当前是否没有任何已登记的等待/定时截止时刻（无锁快速检查）。
#[inline]
pub fn has_no_deadline() -> bool {
    DEADLINE_NS.load(Ordering::Relaxed) == u64::MAX
}

/// 时钟中断的累计次数。
#[inline]
pub fn events() -> u64 {
    EVENTS.load(Ordering::Relaxed)
}

/// 时钟中断的处理：记一次事件，推进已经过去的拍，重新装定时器。
/// 返回这次中断是否跨过了一拍。
pub fn on_interrupt() -> bool {
    EVENTS.fetch_add(1, Ordering::Relaxed);
    // 单次硬件定时器已触发并停止，清空缓存以保证下面 arm() 必定重新装入硬件。
    ARMED_NS.store(0, Ordering::Relaxed);
    let now = now_ns();
    let mut next = NEXT_TICK_NS.load(Ordering::Relaxed);
    let mut ticked = false;
    while next <= now {
        next += tick_ns();
        ticked = true;
    }
    if ticked {
        NEXT_TICK_NS.store(next, Ordering::Relaxed);
    }
    // 硬件一次性定时器已触发，必须无条件重装；若旧的期限/时间片尚未在调度边界消费，
    // 按 OVERDUE_RETRY_NS 暂退以清除中断源且避免风暴，调度边界会立即覆写为真实下一次期限。
    arm_at(now, OVERDUE_RETRY_NS, true);
    ticked
}

/// 把定时器装到拍、时间片终点与最早到期时刻三者中最早的一个。
fn arm() {
    arm_at(now_ns(), MIN_ARM_LEAD_NS, false);
}

fn arm_at(now: u64, min_lead_ns: u64, force: bool) {
    let earliest = NEXT_TICK_NS
        .load(Ordering::Relaxed)
        .min(SLICE_END_NS.load(Ordering::Relaxed))
        .min(DEADLINE_NS.load(Ordering::Relaxed));
    let target = earliest.max(now.saturating_add(min_lead_ns));
    if force {
        ARMED_NS.store(target, Ordering::Relaxed);
        polyhal::timer::set_next_timer(Duration::from_nanos(target));
    } else if ARMED_NS.swap(target, Ordering::Relaxed) != target {
        polyhal::timer::set_next_timer(Duration::from_nanos(target));
    }
}

fn now_ns() -> u64 {
    monotonic().as_nanos() as u64
}

fn nanos(value: Duration) -> u64 {
    value.as_nanos() as u64
}

fn tick_ns() -> u64 {
    nanos(Duration::from_millis(crate::config::TICK_MS))
}
