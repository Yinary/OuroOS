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
    // 不会再次触发，配合 `idle 0` 会永久挂起；按最小合法初值（4 ticks）立即续设。
    let ticks = if let Some(interval) = next.checked_sub(curr) {
        let freq = get_freq();
        interval
            .as_secs()
            .saturating_mul(freq)
            .saturating_add(interval.subsec_nanos() as u64 * freq / 1_000_000_000)
    } else {
        0
    };
    // LoongArch64 TCFG.InitVal 低两位固定补 0，至少装入 4 ticks 确保单次定时必然触发。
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
