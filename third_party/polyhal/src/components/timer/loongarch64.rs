use core::time::Duration;

use loongArch64::register::ecfg::{self, LineBasedInterrupt};
use loongArch64::register::tcfg;
/// Returns the current clock time in hardware ticks.
use loongArch64::time::{get_timer_freq, Time};
use spin::Lazy;

use crate::timer::current_time;

// static mut FREQ: usize = 0;
static FREQ: Lazy<u64> = Lazy::new(|| get_timer_freq() as _);

/// Get ticks from system clock
///
/// # Return
///
/// - [u64] clock ticks
#[inline]
pub fn get_ticks() -> u64 {
    Time::read() as _
}

/// Get frequency of the system clock
///
/// # Return
///
/// - [u64] n ticks per second
#[inline]
pub fn get_freq() -> u64 {
    *FREQ
}

/// Set the next timer
///
/// # parameters
///
/// - next [Duration] next time from system boot#[inline]
pub fn set_next_timer(next: Duration) {
    let curr = current_time();
    // OuroOS patch: 过期时刻不得静默跳过，否则单次触发定时器在清除中断后
    // 不会再次触发，配合 `idle 0` 会永久挂起；同时向上取整到硬件 tick 并按
    // TCFG.InitVal 的 4-tick 粒度向上对齐，防止截断早触发导致二次沉睡。
    let ticks = if let Some(interval) = next.checked_sub(curr) {
        let freq = get_freq();
        let raw = interval
            .as_secs()
            .saturating_mul(freq)
            .saturating_add((interval.subsec_nanos() as u64 * freq).div_ceil(1_000_000_000));
        raw.saturating_add(3) & !3
    } else {
        4
    };
    let init_val = ticks.clamp(4, (1u64 << 48) - 4) as usize;
    tcfg::set_init_val(init_val);
    tcfg::set_en(true);
}

pub fn init() {
    tcfg::set_periodic(false); // set timer to one-shot mode
    tcfg::set_init_val(0); // set timer initial value
    tcfg::set_en(true); // enable timer

    let inter = LineBasedInterrupt::TIMER
        | LineBasedInterrupt::SWI0
        | LineBasedInterrupt::SWI1
        | LineBasedInterrupt::HWI0;
    ecfg::set_lie(inter);
}
