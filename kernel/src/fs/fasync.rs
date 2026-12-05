//! 异步 I/O 通知（O_ASYNC/FASYNC、F_SETOWN/F_GETOWN/F_SETOWN_EX/F_GETOWN_EX、F_SETSIG/F_GETSIG 与 SIGIO）。
//! 锁序约定：严禁持 FASYNC_TABLE 锁进入 REGISTRY 或任何文件/网络锁；notify 先拷贝目标至栈数组并释放表锁再发信号。
#![forbid(unsafe_code)]

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use spin::Mutex;

use crate::syscall::Errno;

pub const O_ASYNC: usize = 0x2000;

pub const F_SETOWN: u32 = 8;
pub const F_GETOWN: u32 = 9;
pub const F_SETSIG: u32 = 10;
pub const F_GETSIG: u32 = 11;
pub const F_SETOWN_EX: u32 = 15;
pub const F_GETOWN_EX: u32 = 16;

pub const F_OWNER_TID: i32 = 0;
pub const F_OWNER_PID: i32 = 1;
pub const F_OWNER_PGRP: i32 = 2;

pub const POLL_IN: i32 = 1;
pub const POLL_OUT: i32 = 2;
pub const POLL_MSG: i32 = 3;
pub const POLL_HUP: i32 = 6;

pub const BAND_IN: i64 = 0x41; // POLLIN | POLLRDNORM
pub const BAND_OUT: i64 = 0x104; // POLLOUT | POLLWRNORM
pub const BAND_MSG: i64 = 0x400; // POLLMSG
pub const BAND_HUP: i64 = 0x10; // POLLHUP

#[derive(Clone, Copy, Debug)]
struct Entry {
    ofd_id: u64,
    wake_id: u64,
    enabled: bool,
    owner_type: i32,
    owner_pid: i32,
    sig: u8,
    fd_hint: i32,
}

static HAS_ACTIVE: AtomicBool = AtomicBool::new(false);
static HAS_PENDING: AtomicBool = AtomicBool::new(false);

/// 当前是否存在任意启用的异步 I/O (`O_ASYNC`/`SIGIO`) 订阅（无锁快路径检查）。
#[inline]
pub(crate) fn has_active() -> bool {
    HAS_ACTIVE.load(Ordering::Acquire)
}
static TABLE: Mutex<Vec<Entry>> = Mutex::new(Vec::new());
static PENDING: Mutex<[(u64, i32, i64); 32]> = Mutex::new([(0, 0, 0); 32]);
static PENDING_LEN: Mutex<usize> = Mutex::new(0);

fn refresh_active(table: &[Entry]) {
    let any = table
        .iter()
        .any(|e| e.enabled && e.owner_pid > 0 && e.wake_id != 0);
    HAS_ACTIVE.store(any, Ordering::Release);
}

fn find_or_insert(
    table: &mut Vec<Entry>,
    ofd_id: u64,
    wake_id: Option<u64>,
    fd_hint: i32,
) -> Result<usize, Errno> {
    if let Some(pos) = table.iter().position(|e| e.ofd_id == ofd_id) {
        if let Some(w) = wake_id {
            table[pos].wake_id = w;
        }
        if fd_hint >= 0 {
            table[pos].fd_hint = fd_hint;
        }
        return Ok(pos);
    }
    table.try_reserve(1).map_err(|_| Errno::NoMem)?;
    table.push(Entry {
        ofd_id,
        wake_id: wake_id.unwrap_or(0),
        enabled: false,
        owner_type: F_OWNER_PID,
        owner_pid: 0,
        sig: 0,
        fd_hint,
    });
    Ok(table.len() - 1)
}

/// 同步指定打开文件描述的 `O_ASYNC` 开关状态。
pub(crate) fn set_enabled(
    ofd_id: u64,
    wake_id: Option<u64>,
    enabled: bool,
    fd_hint: i32,
) -> Result<(), Errno> {
    let mut table = TABLE.lock();
    if !enabled {
        if let Some(pos) = table.iter().position(|e| e.ofd_id == ofd_id) {
            table[pos].enabled = false;
            if table[pos].owner_pid == 0 && table[pos].sig == 0 {
                table.swap_remove(pos);
            }
            refresh_active(&table);
        }
        return Ok(());
    }
    let pos = find_or_insert(&mut table, ofd_id, wake_id, fd_hint)?;
    table[pos].enabled = true;
    refresh_active(&table);
    Ok(())
}

/// 设置打开文件描述的异步通知属主（`F_SETOWN` / `F_SETOWN_EX`）。
pub(crate) fn set_owner(
    ofd_id: u64,
    wake_id: Option<u64>,
    enabled: bool,
    owner_type: i32,
    owner_pid: i32,
    fd_hint: i32,
) -> Result<(), Errno> {
    if !matches!(owner_type, F_OWNER_TID | F_OWNER_PID | F_OWNER_PGRP) || owner_pid < 0 {
        return Err(Errno::Invalid);
    }
    let mut table = TABLE.lock();
    if owner_pid == 0 {
        if let Some(pos) = table.iter().position(|e| e.ofd_id == ofd_id) {
            table[pos].owner_pid = 0;
            table[pos].owner_type = owner_type;
            if !table[pos].enabled && table[pos].sig == 0 {
                table.swap_remove(pos);
            }
            refresh_active(&table);
        }
        return Ok(());
    }
    let pos = find_or_insert(&mut table, ofd_id, wake_id, fd_hint)?;
    table[pos].owner_type = owner_type;
    table[pos].owner_pid = owner_pid;
    table[pos].enabled = enabled;
    refresh_active(&table);
    Ok(())
}

/// 查询打开文件描述的异步通知属主 `(owner_type, owner_pid)`。
pub(crate) fn get_owner(ofd_id: u64) -> (i32, i32) {
    let table = TABLE.lock();
    table
        .iter()
        .find(|e| e.ofd_id == ofd_id)
        .map_or((F_OWNER_PID, 0), |e| (e.owner_type, e.owner_pid))
}

/// 设置打开文件描述的自定义异步通知信号（`F_SETSIG`；0 表示恢复默认 `SIGIO`）。
pub(crate) fn set_sig(
    ofd_id: u64,
    wake_id: Option<u64>,
    enabled: bool,
    sig: u8,
    fd_hint: i32,
) -> Result<(), Errno> {
    if sig > 64 {
        return Err(Errno::Invalid);
    }
    let mut table = TABLE.lock();
    if sig == 0 {
        if let Some(pos) = table.iter().position(|e| e.ofd_id == ofd_id) {
            table[pos].sig = 0;
            if !table[pos].enabled && table[pos].owner_pid == 0 {
                table.swap_remove(pos);
            }
            refresh_active(&table);
        }
        return Ok(());
    }
    let pos = find_or_insert(&mut table, ofd_id, wake_id, fd_hint)?;
    table[pos].sig = sig;
    table[pos].enabled = enabled;
    refresh_active(&table);
    Ok(())
}

/// 查询打开文件描述的自定义异步通知信号（`F_GETSIG`）。
pub(crate) fn get_sig(ofd_id: u64) -> u8 {
    let table = TABLE.lock();
    table
        .iter()
        .find(|e| e.ofd_id == ofd_id)
        .map_or(0, |e| e.sig)
}

/// 打开文件描述销毁时清理其异步通知登记项。
pub(crate) fn remove_ofd(ofd_id: u64) {
    let mut table = TABLE.lock();
    if let Some(pos) = table.iter().position(|e| e.ofd_id == ofd_id) {
        table.swap_remove(pos);
        refresh_active(&table);
    }
}

/// 任意上下文安全入队异步 I/O 通知事件（仅触碰叶子锁，绝不锁 REGISTRY）。
pub(crate) fn enqueue(wake_id: u64, si_code: i32, band: i64) {
    if wake_id == 0 || !HAS_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let mut len = PENDING_LEN.lock();
    if *len < 32 {
        let mut buf = PENDING.lock();
        buf[*len] = (wake_id, si_code, band);
        *len += 1;
        HAS_PENDING.store(true, Ordering::Release);
    }
}

/// 在完全无锁上下文（如回用户态信号检查点前）排空待投递的异步 I/O 通知。
pub(crate) fn drain_pending() {
    if !HAS_PENDING.load(Ordering::Acquire) {
        return;
    }
    let mut local = [(0u64, 0i32, 0i64); 32];
    let count = {
        let mut len = PENDING_LEN.lock();
        let n = *len;
        if n > 0 {
            let buf = PENDING.lock();
            local[..n].copy_from_slice(&buf[..n]);
            *len = 0;
        }
        HAS_PENDING.store(false, Ordering::Release);
        n
    };
    for &(wake_id, si_code, band) in &local[..count] {
        notify(wake_id, si_code, band);
    }
}

/// 锁外通知：向订阅了 `wake_id` 且启用 `O_ASYNC` 的属主投递 `SIGIO` 或 `F_SETSIG` 信号。
/// 调用方不得持有任何文件、管道、PTY、网络或 REGISTRY 锁。
pub(crate) fn notify(wake_id: u64, si_code: i32, band: i64) {
    if wake_id == 0 || !HAS_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let mut targets = [(0i32, 0i32, 0u8, -1i32); 16];
    let mut count = 0usize;
    {
        let table = TABLE.lock();
        for e in table.iter() {
            if e.enabled && e.wake_id == wake_id && e.owner_pid > 0 && count < targets.len() {
                targets[count] = (e.owner_type, e.owner_pid, e.sig, e.fd_hint);
                count += 1;
            }
        }
    }
    for &(owner_type, owner_pid, sig, fd_hint) in &targets[..count] {
        crate::task::send_async_io_signal(owner_type, owner_pid, sig, si_code, band, fd_hint);
    }
}
