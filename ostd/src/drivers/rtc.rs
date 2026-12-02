//! 平台 RTC 墙上时钟读写（hwclock 与 RTC_RD_TIME / RTC_SET_TIME）。
//! RV：Goldfish RTC @0x101000（LOW 锁存 HIGH，64 位纳秒，UTC 纪元）。
//! LA：LS7A TOY @0x100d_0100（年@0x30、月日时分秒@0x2c，双读一致防跨秒）。

use core::sync::atomic::{AtomicI64, Ordering};
use spin::Mutex;

/// 软件维护的 RTC 偏移量（秒）：`RTC_SET_TIME` 写入 `target - hw_now`，
/// 避免直接修改只读/易竞争硬件计数器同时保持与硬件秒脉冲同步推进。
static RTC_DELTA_SECS: AtomicI64 = AtomicI64::new(0);

struct RtcAlarmState {
    enabled: bool,
    target_secs: i64,
}

static RTC_ALARM: Mutex<RtcAlarmState> = Mutex::new(RtcAlarmState {
    enabled: false,
    target_secs: 0,
});

/// 读硬件 RTC 原始 UTC 纪元秒；无设备或读数无效时返回 None。
fn read_hw_utc_seconds() -> Option<i64> {
    #[cfg(target_arch = "riscv64")]
    {
        let regs = crate::drivers::mmio_volatile(0x101_000);
        // SAFETY: 0x101000 位于 kernel_pt 映射的 MMIO 大页（见
        // mmio_volatile 前提）；Goldfish RTC 寄存器为 32 位，先读 LOW
        // 后 HIGH 已被硬件锁存，两次读构成一次一致的 64 位采样。
        let low = unsafe { core::ptr::read_volatile(regs) } as u64;
        let high = unsafe { core::ptr::read_volatile(regs.add(1)) } as u64;
        let ns = (high << 32) | low;
        Some((ns / 1_000_000_000) as i64)
    }
    #[cfg(target_arch = "loongarch64")]
    {
        read_loongarch_toy()
    }
}

/// 读当前有效 RTC UTC 纪元秒（叠加 `RTC_SET_TIME` 偏移量）；无设备时返回 None。
pub fn read_utc_seconds() -> Option<i64> {
    read_hw_utc_seconds().map(|hw| hw.saturating_add(RTC_DELTA_SECS.load(Ordering::Relaxed)))
}

/// 设置当前 RTC UTC 纪元秒（对应 `RTC_SET_TIME`），不影响系统墙钟；无硬件 RTC 时返回 false。
pub fn write_utc_seconds(target_secs: i64) -> bool {
    let Some(hw) = read_hw_utc_seconds() else {
        return false;
    };
    RTC_DELTA_SECS.store(target_secs.saturating_sub(hw), Ordering::Relaxed);
    true
}

/// 读取当前软件 RTC 闹钟状态：返回 `(enabled, pending, rtc_time)`。
pub fn read_alarm() -> (bool, bool, [i32; 9]) {
    let now = read_utc_seconds().unwrap_or(0);
    let alarm = RTC_ALARM.lock();
    let target = if alarm.target_secs > 0 {
        alarm.target_secs
    } else {
        now
    };
    let pending = alarm.enabled && alarm.target_secs > 0 && now >= alarm.target_secs;
    (alarm.enabled, pending, epoch_to_tm(target))
}

/// 设置软件 RTC 闹钟时间（支持完整日期 `RTC_WKALM_SET` 或仅时分秒 `RTC_ALM_SET`）。
pub fn write_alarm(tm: &[i32; 9], enabled: Option<bool>) -> Option<()> {
    let target = if tm[5] <= 0 && tm[3] <= 0 {
        // RTC_ALM_SET 允许仅指定当日时/分/秒（year/mday 为 0 或 -1）
        let sec = tm[0];
        let min = tm[1];
        let hour = tm[2];
        if !(0..=59).contains(&sec) || !(0..=59).contains(&min) || !(0..=23).contains(&hour) {
            return None;
        }
        let now = read_utc_seconds().unwrap_or(0);
        let day_base = now - now.rem_euclid(86400);
        day_base + i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec)
    } else {
        tm_to_epoch(tm)?
    };
    let mut alarm = RTC_ALARM.lock();
    alarm.target_secs = target;
    if let Some(en) = enabled {
        alarm.enabled = en;
    }
    Some(())
}

/// 启停软件 RTC 闹钟中断使能标志（对应 `RTC_AIE_ON` / `RTC_AIE_OFF`）。
pub fn set_alarm_enabled(enabled: bool) {
    RTC_ALARM.lock().enabled = enabled;
}

/// 校验并转换 `struct rtc_time` 九字段为 UTC 纪元秒（`tm_year >= 70` 即 1970..=3000）。
pub fn tm_to_epoch(tm: &[i32; 9]) -> Option<i64> {
    let sec = tm[0];
    let min = tm[1];
    let hour = tm[2];
    let mday = tm[3];
    let mon = tm[4];
    let year = i64::from(tm[5]).checked_add(1900)?;
    if !(0..=59).contains(&sec)
        || !(0..=59).contains(&min)
        || !(0..=23).contains(&hour)
        || !(0..=11).contains(&mon)
        || !(1970..=3000).contains(&year)
    {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let lengths = [
        31,
        28 + i32::from(leap),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if mday < 1 || mday > lengths[mon as usize] {
        return None;
    }
    // days_from_civil（Howard Hinnant 算法，与 epoch_to_tm 互逆）：
    let m = i64::from(mon) + 1;
    let y = year - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + i64::from(mday) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec))
}

#[cfg(target_arch = "loongarch64")]
fn read_loongarch_toy() -> Option<i64> {
    let base = crate::drivers::mmio_volatile(0x100d_0100);
    // SAFETY: 0x100d_0100 经 LA DMW0 uncached 窗口直映（见 mmio_volatile
    // 前提）；写 0x20 关闭闹钟、置 0x40 的 0x900 启用 TOY 计数器，寄存器
    // 均为 32 位且无其他访问者（启动期单核）。
    unsafe {
        core::ptr::write_volatile(base.add(8), 0);
        let enable = core::ptr::read_volatile(base.add(0x40 / 4));
        core::ptr::write_volatile(base.add(0x40 / 4), enable | 0x900);
    }
    for _ in 0..8 {
        // SAFETY: 同上；TOY 无读锁存，四个 32 位读在单核上连续执行，
        // 双读一致才接受样本。
        let (high, low, high2, low2) = unsafe {
            (
                core::ptr::read_volatile(base.add(0x30 / 4)),
                core::ptr::read_volatile(base.add(0x2c / 4)),
                core::ptr::read_volatile(base.add(0x30 / 4)),
                core::ptr::read_volatile(base.add(0x2c / 4)),
            )
        };
        if high == high2 && low == low2 {
            return toy_to_epoch(high, low);
        }
    }
    None
}

/// TOY 字段（tm_year 编码的年 + 打包的月/日/时/分/秒）换算 UTC 纪元秒。
#[cfg(target_arch = "loongarch64")]
fn toy_to_epoch(high: u32, low: u32) -> Option<i64> {
    let year = i64::from(high) + 1900;
    if !(1970..=3000).contains(&year) {
        return None;
    }
    let month = low >> 26;
    let day = (low >> 21) & 0x1f;
    let hour = (low >> 16) & 0x1f;
    let minute = (low >> 10) & 0x3f;
    let second = (low >> 4) & 0x3f;
    if !(1..=12).contains(&month) || day == 0 || day > 31 {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let lengths = [
        31,
        28 + u32::from(leap),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if day > lengths[(month - 1) as usize] || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let mut days = 0i64;
    for y in 1970..year {
        days += 365 + i64::from(y % 4 == 0 && (y % 100 != 0 || y % 400 == 0));
    }
    days += i64::from(lengths[..(month - 1) as usize].iter().sum::<u32>());
    days += i64::from(day) - 1;
    Some(days * 86400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))
}

/// UTC 纪元秒拆成 struct rtc_time 的九个 int 字段（linux/rtc.h 顺序）：
/// 秒、分、时、日、月（0 起）、年-1900、星期（0=周日）、年内天、isdst=0。
pub fn epoch_to_tm(secs: i64) -> [i32; 9] {
    let days = secs.div_euclid(86400);
    let sod = secs.rem_euclid(86400);
    // civil_from_days（Howard Hinnant 算法）：
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let lengths = [
        31,
        28 + i64::from(leap),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut yday = d;
    for len in &lengths[..(m - 1) as usize] {
        yday += len;
    }
    let wday = (days + 4).rem_euclid(7); // 1970-01-01 是周四
    [
        (sod % 60) as i32,
        ((sod / 60) % 60) as i32,
        (sod / 3600) as i32,
        d as i32,
        (m - 1) as i32,
        (year - 1900) as i32,
        wday as i32,
        (yday - 1) as i32,
        0,
    ]
}
