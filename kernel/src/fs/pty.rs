//! 伪终端（PTY）、TTY 基础行规程与控制终端作业控制状态。
//! 契约见 docs/ostd-contracts.md §4.4 / §4.5。
#![forbid(unsafe_code)]

use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use spin::Mutex;

use crate::{
    fs::context::alloc_wake_id,
    syscall::Errno,
    task::signal::{SIGHUP, SIGINT, SIGQUIT, SIGTSTP, SIGTTIN, SIGTTOU, SIGWINCH},
};

/// 进程关联的控制终端标识；fork 继承，setsid 清除，TIOCSCTTY/TIOCNOTTY 更新。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ctty {
    None,
    Console,
    Pty(u32),
}

// asm-generic termios 标志位常量
pub const ICRNL: u32 = 0x0100;
pub const OPOST: u32 = 0x0001;
pub const ONLCR: u32 = 0x0004;
pub const ISIG: u32 = 0x0001;
pub const ICANON: u32 = 0x0002;
pub const ECHO: u32 = 0x0008;
pub const TOSTOP: u32 = 0x0100;

const VINTR: usize = 0;
const VQUIT: usize = 1;
const VERASE: usize = 2;
const VKILL: usize = 3;
const VEOF: usize = 4;
const VTIME: usize = 5;
const VMIN: usize = 6;
const VSTART: usize = 8;
const VSTOP: usize = 9;
const VSUSP: usize = 10;
const VREPRINT: usize = 12;
const VDISCARD: usize = 13;
const VWERASE: usize = 14;
const VLNEXT: usize = 15;

// asm-generic PTY / 控制终端扩展 ioctl 编码（基础 TC*/TIOC* 常量定义于 context.rs::ioctl）
pub const TIOCSCTTY: usize = 0x540E;
pub const TIOCNOTTY: usize = 0x5422;
pub const TIOCGSID: usize = 0x5429;
pub const TIOCGPTN: usize = 0x8004_5430;
pub const TIOCSPTLCK: usize = 0x4004_5431;
pub const TIOCGPTLCK: usize = 0x8004_5439;

const MAX_PTYS: usize = 64;
const PTY_BUF_CAP: usize = 16384;

/// 终端行规程参数、窗口尺寸、会话归属与前台进程组。
pub(crate) struct TtyState {
    pub c_iflag: u32,
    pub c_oflag: u32,
    pub c_cflag: u32,
    pub c_lflag: u32,
    pub c_line: u8,
    pub c_cc: [u8; 19],
    pub c_ispeed: u32,
    pub c_ospeed: u32,
    pub ws_row: u16,
    pub ws_col: u16,
    pub ws_xpixel: u16,
    pub ws_ypixel: u16,
    pub session: usize,
    pub fg_pgrp: i32,
}

impl TtyState {
    pub const fn new() -> Self {
        let mut c_cc = [0u8; 19];
        c_cc[VINTR] = 3; // ^C
        c_cc[VQUIT] = 28; // ^\
        c_cc[VERASE] = 127; // DEL
        c_cc[VKILL] = 21; // ^U
        c_cc[VEOF] = 4; // ^D
        c_cc[VTIME] = 0;
        c_cc[VMIN] = 1;
        c_cc[VSTART] = 17; // ^Q
        c_cc[VSTOP] = 19; // ^S
        c_cc[VSUSP] = 26; // ^Z
        c_cc[VREPRINT] = 18;
        c_cc[VDISCARD] = 15;
        c_cc[VWERASE] = 23;
        c_cc[VLNEXT] = 22;
        Self {
            // ICRNL | IXON
            c_iflag: ICRNL | 0x0400,
            // OPOST | ONLCR
            c_oflag: OPOST | ONLCR,
            // B38400 | CS8 | CREAD
            c_cflag: 0x000F | 0x0030 | 0x0080,
            // ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHOCTL | ECHOKE | IEXTEN
            c_lflag: ISIG | ICANON | ECHO | 0x0010 | 0x0020 | 0x0200 | 0x0800 | 0x8000,
            c_line: 0,
            c_cc,
            c_ispeed: 38400,
            c_ospeed: 38400,
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
            session: 0,
            fg_pgrp: 0,
        }
    }

    pub fn encode_termios(&self) -> [u8; 36] {
        let mut out = [0u8; 36];
        out[0..4].copy_from_slice(&self.c_iflag.to_ne_bytes());
        out[4..8].copy_from_slice(&self.c_oflag.to_ne_bytes());
        out[8..12].copy_from_slice(&self.c_cflag.to_ne_bytes());
        out[12..16].copy_from_slice(&self.c_lflag.to_ne_bytes());
        out[16] = self.c_line;
        out[17..36].copy_from_slice(&self.c_cc);
        out
    }

    pub fn apply_termios(&mut self, raw: &[u8; 36]) {
        self.c_iflag = u32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]);
        self.c_oflag = u32::from_ne_bytes([raw[4], raw[5], raw[6], raw[7]]);
        self.c_cflag = u32::from_ne_bytes([raw[8], raw[9], raw[10], raw[11]]);
        self.c_lflag = u32::from_ne_bytes([raw[12], raw[13], raw[14], raw[15]]);
        self.c_line = raw[16];
        self.c_cc.copy_from_slice(&raw[17..36]);
    }

    pub fn encode_termios2(&self) -> [u8; 44] {
        let mut out = [0u8; 44];
        out[0..36].copy_from_slice(&self.encode_termios());
        out[36..40].copy_from_slice(&self.c_ispeed.to_ne_bytes());
        out[40..44].copy_from_slice(&self.c_ospeed.to_ne_bytes());
        out
    }

    pub fn apply_termios2(&mut self, raw: &[u8; 44]) {
        let mut base = [0u8; 36];
        base.copy_from_slice(&raw[0..36]);
        self.apply_termios(&base);
        self.c_ispeed = u32::from_ne_bytes([raw[36], raw[37], raw[38], raw[39]]);
        self.c_ospeed = u32::from_ne_bytes([raw[40], raw[41], raw[42], raw[43]]);
    }

    pub fn encode_winsize(&self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..2].copy_from_slice(&self.ws_row.to_ne_bytes());
        out[2..4].copy_from_slice(&self.ws_col.to_ne_bytes());
        out[4..6].copy_from_slice(&self.ws_xpixel.to_ne_bytes());
        out[6..8].copy_from_slice(&self.ws_ypixel.to_ne_bytes());
        out
    }

    /// 更新窗口尺寸，返回是否发生实际变化（用于触发前台组 SIGWINCH）。
    pub fn apply_winsize(&mut self, raw: &[u8; 8]) -> bool {
        let row = u16::from_ne_bytes([raw[0], raw[1]]);
        let col = u16::from_ne_bytes([raw[2], raw[3]]);
        let xp = u16::from_ne_bytes([raw[4], raw[5]]);
        let yp = u16::from_ne_bytes([raw[6], raw[7]]);
        let changed = self.ws_row != row
            || self.ws_col != col
            || self.ws_xpixel != xp
            || self.ws_ypixel != yp;
        self.ws_row = row;
        self.ws_col = col;
        self.ws_xpixel = xp;
        self.ws_ypixel = yp;
        changed
    }
}

/// 单个伪终端主从对的共享内部状态。
pub(crate) struct PtyPair {
    pub id: u32,
    pub locked: bool,
    pub master_refs: usize,
    pub slave_refs: usize,
    pub slave_ever_opened: bool,
    pub wake_master: u64,
    pub wake_slave: u64,
    pub event_gen: u64,
    pub tty: TtyState,
    /// 规范模式行编辑缓冲（收到换行或 VEOF 后提交至 m2s_ready）。
    m2s_line: Vec<u8>,
    /// 从端可直接读取的数据队列。
    m2s_ready: VecDeque<u8>,
    /// VEOF 产生的待递交零字节读计数。
    eof_pending: usize,
    /// 主端可直接读取的数据队列（含从端写入及规范/回显输出）。
    s2m: VecDeque<u8>,
    /// 行规程产生的待在锁外投递的前台组信号（如 ^C/^\ /^Z）。
    pending_sig: Option<(i32, u8)>,
}

/// 识别伪终端与控制终端相关的规范路径。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DevPtyPath {
    Ptmx,
    PtsDir,
    PtsSlave(u32),
    DevTty,
}

pub(crate) fn parse_dev_pty_path(path: &str) -> Option<DevPtyPath> {
    let trimmed = path.trim_end_matches('/');
    match trimmed {
        "/dev/ptmx" | "/dev/pts/ptmx" => Some(DevPtyPath::Ptmx),
        "/dev/pts" => Some(DevPtyPath::PtsDir),
        "/dev/tty" => Some(DevPtyPath::DevTty),
        _ => {
            let rest = trimmed.strip_prefix("/dev/pts/")?;
            if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let id: u32 = rest.parse().ok()?;
            Some(DevPtyPath::PtsSlave(id))
        }
    }
}

static PTYS: Mutex<[Option<Arc<Mutex<PtyPair>>>; MAX_PTYS]> =
    Mutex::new([const { None }; MAX_PTYS]);

/// 创建新的伪终端主端（`/dev/ptmx`），返回 `(pts_id, pair)`。
pub(crate) fn create_master() -> Result<(u32, Arc<Mutex<PtyPair>>), Errno> {
    let mut table = PTYS.lock();
    let idx = table
        .iter()
        .position(|slot| slot.is_none())
        .ok_or(Errno::NoSpace)?;
    let pair = crate::fs::try_arc(Mutex::new(PtyPair {
        id: idx as u32,
        locked: true,
        master_refs: 1,
        slave_refs: 0,
        slave_ever_opened: false,
        wake_master: alloc_wake_id(),
        wake_slave: alloc_wake_id(),
        event_gen: 1,
        tty: TtyState::new(),
        m2s_line: Vec::new(),
        m2s_ready: VecDeque::new(),
        eof_pending: 0,
        s2m: VecDeque::new(),
        pending_sig: None,
    }))?;
    table[idx] = Some(Arc::clone(&pair));
    Ok((idx as u32, pair))
}

/// 按 pts 编号打开从端（`/dev/pts/<id>`）；锁定态返回 EIO，不存在返回 ENOENT。
pub(crate) fn open_slave(id: u32, bypass_lock: bool) -> Result<Arc<Mutex<PtyPair>>, Errno> {
    let pair = {
        let table = PTYS.lock();
        table
            .get(id as usize)
            .and_then(|s| s.as_ref().map(Arc::clone))
            .ok_or(Errno::NoEntry)?
    };
    let mut p = pair.lock();
    if p.master_refs == 0 {
        return Err(Errno::NoEntry);
    }
    if p.locked && !bypass_lock {
        return Err(Errno::Io);
    }
    p.slave_refs += 1;
    p.slave_ever_opened = true;
    p.event_gen = p.event_gen.wrapping_add(1);
    let wm = p.wake_master;
    drop(p);
    crate::task::sched::request_pipe_id_wake(wm);
    Ok(pair)
}

/// 枚举当前活跃的 `/dev/pts` 编号列表（用于 `getdents64`）。
pub(crate) fn active_ids() -> Result<Vec<u32>, Errno> {
    let table = PTYS.lock();
    let mut out = Vec::new();
    for (idx, slot) in table.iter().enumerate() {
        if slot.is_some() {
            out.try_reserve(1).map_err(|_| Errno::NoMem)?;
            out.push(idx as u32);
        }
    }
    Ok(out)
}

/// 判断 `/dev/pts/<id>` 是否存在。
pub(crate) fn exists(id: u32) -> bool {
    PTYS.lock()
        .get(id as usize)
        .is_some_and(|slot| slot.is_some())
}

/// 释放一个主端或从端引用；全部关闭后回收全局槽位。
/// 若最后一个主端关闭且存在前台进程组，返回需在锁外投递的 `(fg_pgrp, SIGHUP)`。
pub(crate) fn release_end(pair: &Arc<Mutex<PtyPair>>, is_master: bool) -> Option<(i32, u8)> {
    let (id, wake_peer, cleanup, hup_target) = {
        let mut p = pair.lock();
        if is_master {
            p.master_refs = p.master_refs.saturating_sub(1);
        } else {
            p.slave_refs = p.slave_refs.saturating_sub(1);
        }
        p.event_gen = p.event_gen.wrapping_add(1);
        let wake_peer = if is_master {
            p.wake_slave
        } else {
            p.wake_master
        };
        let hup = if is_master && p.master_refs == 0 && p.tty.fg_pgrp > 0 {
            Some((p.tty.fg_pgrp, SIGHUP))
        } else {
            None
        };
        let cleanup = p.master_refs == 0 && p.slave_refs == 0;
        (p.id as usize, wake_peer, cleanup, hup)
    };
    crate::task::sched::request_pipe_id_wake(wake_peer);
    if cleanup {
        let mut table = PTYS.lock();
        if let Some(slot) = table.get_mut(id) {
            let remove = slot.as_ref().is_some_and(|cur| {
                let p = cur.lock();
                p.master_refs == 0 && p.slave_refs == 0
            });
            if remove {
                *slot = None;
            }
        }
    }
    hup_target
}

impl PtyPair {
    fn push_s2m(&mut self, b: u8) -> Result<(), Errno> {
        if self.s2m.len() < PTY_BUF_CAP {
            self.s2m.try_reserve(1).map_err(|_| Errno::NoMem)?;
            self.s2m.push_back(b);
        }
        Ok(())
    }

    fn flush_line_to_ready(&mut self) -> Result<(), Errno> {
        if self.m2s_line.is_empty() {
            return Ok(());
        }
        let take = self
            .m2s_line
            .len()
            .min(PTY_BUF_CAP.saturating_sub(self.m2s_ready.len()));
        if take > 0 {
            self.m2s_ready.try_reserve(take).map_err(|_| Errno::NoMem)?;
            self.m2s_ready.extend(&self.m2s_line[..take]);
        }
        self.m2s_line.clear();
        Ok(())
    }

    /// 冲刷输入/输出队列（TCFLSH：0=TCIFLUSH, 1=TCOFLUSH, 2=TCIOFLUSH）。
    pub(crate) fn flush_queues(&mut self, queue: usize) {
        if queue == 0 || queue == 2 {
            self.m2s_line.clear();
            self.m2s_ready.clear();
            self.eof_pending = 0;
        }
        if queue == 1 || queue == 2 {
            self.s2m.clear();
        }
        self.event_gen = self.event_gen.wrapping_add(1);
    }

    /// 切换规范/非规范模式时，将未提交行缓冲刷入就绪队列避免数据滞留。
    pub(crate) fn on_termios_updated(&mut self) {
        if self.tty.c_lflag & ICANON == 0 && !self.m2s_line.is_empty() {
            let _ = self.flush_line_to_ready();
            self.event_gen = self.event_gen.wrapping_add(1);
            crate::task::sched::request_pipe_id_wake(self.wake_slave);
        }
    }

    /// 主端写入数据经行规程进入从端；返回 `(已写字节数, 可选待发前台组信号)`。
    pub(crate) fn write_master(
        &mut self,
        data: &[u8],
        nonblock: bool,
    ) -> Result<(usize, Option<(i32, u8)>), Errno> {
        if data.is_empty() {
            return Ok((0, None));
        }
        if self.m2s_ready.len() + self.m2s_line.len() >= PTY_BUF_CAP {
            return Err(if nonblock {
                Errno::Again
            } else {
                Errno::WouldBlock
            });
        }
        let mut written = 0usize;
        let mut pending_sig: Option<(i32, u8)> = None;
        let isig = self.tty.c_lflag & ISIG != 0;
        let icanon = self.tty.c_lflag & ICANON != 0;
        let echo = self.tty.c_lflag & ECHO != 0;
        let icrnl = self.tty.c_iflag & ICRNL != 0;
        let onlcr = self.tty.c_oflag & (OPOST | ONLCR) == (OPOST | ONLCR);

        for &raw_b in data {
            if self.m2s_ready.len() + self.m2s_line.len() >= PTY_BUF_CAP {
                break;
            }
            let b = if icrnl && raw_b == b'\r' {
                b'\n'
            } else {
                raw_b
            };
            written += 1;

            if isig {
                let sig = if b != 0 && b == self.tty.c_cc[VINTR] {
                    Some(SIGINT)
                } else if b != 0 && b == self.tty.c_cc[VQUIT] {
                    Some(SIGQUIT)
                } else if b != 0 && b == self.tty.c_cc[VSUSP] {
                    Some(SIGTSTP)
                } else {
                    None
                };
                if let Some(sig) = sig {
                    self.m2s_line.clear();
                    self.m2s_ready.clear();
                    self.eof_pending = 0;
                    if echo {
                        let _ = self.push_s2m(b'^');
                        let _ = self.push_s2m(b.wrapping_add(0x40));
                        if onlcr {
                            let _ = self.push_s2m(b'\r');
                        }
                        let _ = self.push_s2m(b'\n');
                    }
                    if self.tty.fg_pgrp > 0 {
                        pending_sig = Some((self.tty.fg_pgrp, sig));
                    }
                    break;
                }
            }

            if icanon {
                if b != 0 && (b == self.tty.c_cc[VERASE] || b == 0x08) {
                    if self.m2s_line.pop().is_some() && echo {
                        let _ = self.push_s2m(0x08);
                        let _ = self.push_s2m(b' ');
                        let _ = self.push_s2m(0x08);
                    }
                    continue;
                }
                if b != 0 && b == self.tty.c_cc[VKILL] {
                    self.m2s_line.clear();
                    continue;
                }
                if b != 0 && b == self.tty.c_cc[VEOF] {
                    if self.m2s_line.is_empty() {
                        self.eof_pending = self.eof_pending.saturating_add(1);
                    } else {
                        self.flush_line_to_ready()?;
                    }
                    continue;
                }
                self.m2s_line.try_reserve(1).map_err(|_| Errno::NoMem)?;
                self.m2s_line.push(b);
                if echo {
                    if b == b'\n' && onlcr {
                        let _ = self.push_s2m(b'\r');
                    }
                    let _ = self.push_s2m(b);
                }
                if b == b'\n' {
                    self.flush_line_to_ready()?;
                }
            } else {
                self.m2s_ready.try_reserve(1).map_err(|_| Errno::NoMem)?;
                self.m2s_ready.push_back(b);
                if echo {
                    if b == b'\n' && onlcr {
                        let _ = self.push_s2m(b'\r');
                    }
                    let _ = self.push_s2m(b);
                }
            }
        }

        if written > 0 {
            self.event_gen = self.event_gen.wrapping_add(1);
            crate::task::sched::request_pipe_id_wake(self.wake_slave);
            if !self.s2m.is_empty() {
                crate::task::sched::request_pipe_id_wake(self.wake_master);
            }
        }
        if pending_sig.is_some() {
            self.pending_sig = pending_sig;
        }
        Ok((written, pending_sig))
    }

    /// 取出待在锁外投递的前台组信号（如 ^C/^\ /^Z）。
    pub(crate) fn take_pending_sig(&mut self) -> Option<(i32, u8)> {
        self.pending_sig.take()
    }

    /// 从端写入数据到主端读队列（执行 OPOST|ONLCR 换行转换）。
    pub(crate) fn write_slave(&mut self, data: &[u8], nonblock: bool) -> Result<usize, Errno> {
        if self.master_refs == 0 {
            return Err(Errno::Io);
        }
        if data.is_empty() {
            return Ok(0);
        }
        if self.s2m.len() >= PTY_BUF_CAP {
            return Err(if nonblock {
                Errno::Again
            } else {
                Errno::WouldBlock
            });
        }
        let onlcr = self.tty.c_oflag & (OPOST | ONLCR) == (OPOST | ONLCR);
        let mut written = 0usize;
        for &b in data {
            let need = if b == b'\n' && onlcr { 2 } else { 1 };
            if self.s2m.len() + need > PTY_BUF_CAP {
                if written == 0 {
                    return Err(if nonblock {
                        Errno::Again
                    } else {
                        Errno::WouldBlock
                    });
                }
                break;
            }
            if b == b'\n' && onlcr {
                self.s2m.try_reserve(2).map_err(|_| Errno::NoMem)?;
                self.s2m.push_back(b'\r');
                self.s2m.push_back(b'\n');
            } else {
                self.s2m.try_reserve(1).map_err(|_| Errno::NoMem)?;
                self.s2m.push_back(b);
            }
            written += 1;
        }
        if written > 0 {
            self.event_gen = self.event_gen.wrapping_add(1);
            crate::task::sched::request_pipe_id_wake(self.wake_master);
        }
        Ok(written)
    }

    /// 主端读取从端输出与回显字节。
    pub(crate) fn read_master(
        &mut self,
        buf: &mut [u8],
        nonblock: bool,
        deliver: impl FnOnce(&[u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno> {
        if self.s2m.is_empty() {
            return if self.slave_ever_opened && self.slave_refs == 0 {
                Err(Errno::Io)
            } else if nonblock {
                Err(Errno::Again)
            } else {
                Err(Errno::WouldBlock)
            };
        }
        let count = buf.len().min(self.s2m.len());
        let (first, second) = self.s2m.as_slices();
        let take_first = count.min(first.len());
        buf[..take_first].copy_from_slice(&first[..take_first]);
        if take_first < count {
            buf[take_first..count].copy_from_slice(&second[..count - take_first]);
        }
        let delivered = deliver(&buf[..count])?;
        if delivered > count {
            return Err(Errno::Invalid);
        }
        self.s2m.drain(..delivered);
        if delivered > 0 {
            self.event_gen = self.event_gen.wrapping_add(1);
            crate::task::sched::request_pipe_id_wake(self.wake_slave);
        }
        Ok(delivered)
    }

    /// 从端读取规范/非规范就绪字节。
    pub(crate) fn read_slave(
        &mut self,
        buf: &mut [u8],
        nonblock: bool,
        deliver: impl FnOnce(&[u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno> {
        if self.m2s_ready.is_empty() {
            if self.eof_pending > 0 {
                self.eof_pending -= 1;
                self.event_gen = self.event_gen.wrapping_add(1);
                return Ok(0);
            }
            return if self.master_refs == 0 {
                Ok(0)
            } else if nonblock {
                Err(Errno::Again)
            } else {
                Err(Errno::WouldBlock)
            };
        }
        let mut limit = buf.len().min(self.m2s_ready.len());
        // 规范模式下单次 read 至多返回一行（截至首个 '\n'）
        if self.tty.c_lflag & ICANON != 0 {
            if let Some(nl) = self.m2s_ready.iter().take(limit).position(|&b| b == b'\n') {
                limit = nl + 1;
            }
        }
        let (first, second) = self.m2s_ready.as_slices();
        let take_first = limit.min(first.len());
        buf[..take_first].copy_from_slice(&first[..take_first]);
        if take_first < limit {
            buf[take_first..limit].copy_from_slice(&second[..limit - take_first]);
        }
        let delivered = deliver(&buf[..limit])?;
        if delivered > limit {
            return Err(Errno::Invalid);
        }
        self.m2s_ready.drain(..delivered);
        if delivered > 0 {
            self.event_gen = self.event_gen.wrapping_add(1);
            crate::task::sched::request_pipe_id_wake(self.wake_master);
        }
        Ok(delivered)
    }

    pub(crate) fn poll_master(&self, requested: u16) -> u16 {
        let mut ev = 0u16;
        if !self.s2m.is_empty() {
            ev |= 0x41 & requested;
        }
        if self.m2s_ready.len() + self.m2s_line.len() < PTY_BUF_CAP {
            ev |= 0x104 & requested;
        }
        if self.slave_ever_opened && self.slave_refs == 0 {
            ev |= 16; // POLLHUP
        }
        ev
    }

    pub(crate) fn poll_slave(&self, requested: u16) -> u16 {
        let mut ev = 0u16;
        if !self.m2s_ready.is_empty() || self.eof_pending > 0 {
            ev |= 0x41 & requested;
        }
        if self.s2m.len() < PTY_BUF_CAP && self.master_refs > 0 {
            ev |= 0x104 & requested;
        }
        if self.master_refs == 0 {
            ev |= 16; // POLLHUP
        }
        ev
    }

    pub(crate) fn master_readable_bytes(&self) -> usize {
        self.s2m.len()
    }

    pub(crate) fn slave_readable_bytes(&self) -> usize {
        self.m2s_ready.len()
    }
}

/// 校验后台进程组在控制终端上的读/写权限（POSIX SIGTTIN / SIGTTOU 规则）。
/// 调用方不得持有 PTY 或 REGISTRY 锁。
pub(crate) fn check_background_io(
    tgid: u32,
    pty_id: u32,
    tty_session: usize,
    tty_fg_pgrp: i32,
    is_write: bool,
    tostop: bool,
) -> Result<(), Errno> {
    if is_write && !tostop {
        return Ok(());
    }
    let Some((pgid, sid, ctty, orphaned)) = crate::task::process_jobctl_info(tgid) else {
        return Ok(());
    };
    if ctty != Ctty::Pty(pty_id) || tty_session == 0 || tty_session != sid {
        return Ok(());
    }
    if tty_fg_pgrp <= 0 || pgid == tty_fg_pgrp as usize {
        return Ok(());
    }
    let sig = if is_write { SIGTTOU } else { SIGTTIN };
    if crate::task::signal_ignored_or_blocked(tgid, sig) {
        return if is_write { Ok(()) } else { Err(Errno::Io) };
    }
    if orphaned {
        return Err(Errno::Io);
    }
    crate::task::send_pgrp_signal(pgid as i32, sig);
    Err(Errno::Interrupted)
}

/// 生成 `/dev/pts` 目录下的标准 `stat` 元数据。
pub(crate) fn pts_dir_metadata() -> crate::fs::metadata::Metadata {
    crate::fs::metadata::Metadata {
        dev: 1,
        ino: 0x00ff_f000,
        mode: 0o040755,
        links: 2,
        block_size: 4096,
        ..Default::default()
    }
}

/// 生成 `/dev/ptmx`、`/dev/tty` 或 `/dev/pts/<id>` 的字符设备 `stat` 元数据。
pub(crate) fn char_dev_metadata(ino: u64, major: u64, minor: u64) -> crate::fs::metadata::Metadata {
    let rdev = ((major & 0xfff) << 8) | (minor & 0xff) | ((minor & !0xff) << 12);
    crate::fs::metadata::Metadata {
        dev: 1,
        ino,
        mode: 0o020666,
        links: 1,
        rdev,
        block_size: 4096,
        ..Default::default()
    }
}

/// `TIOCSWINSZ` 尺寸变更后向目标前台组发送 `SIGWINCH`（锁外调用）。
pub(crate) fn notify_winch(fg_pgrp: i32) {
    if fg_pgrp > 0 {
        crate::task::send_pgrp_signal(fg_pgrp, SIGWINCH);
    }
}

/// 按规范路径返回 `/dev/ptmx`、`/dev/pts`、`/dev/pts/<N>` 或 `/dev/tty` 的元数据。
pub(crate) fn query_dev_pty_metadata(
    path: &str,
) -> Option<Result<crate::fs::metadata::Metadata, Errno>> {
    match parse_dev_pty_path(path)? {
        DevPtyPath::Ptmx => Some(Ok(char_dev_metadata(0x00ff_f001, 5, 2))),
        DevPtyPath::DevTty => Some(Ok(char_dev_metadata(0x00ff_f002, 5, 0))),
        DevPtyPath::PtsDir => Some(Ok(pts_dir_metadata())),
        DevPtyPath::PtsSlave(id) => {
            if exists(id) {
                Some(Ok(char_dev_metadata(
                    0x00ff_f100 + u64::from(id),
                    136,
                    u64::from(id),
                )))
            } else {
                Some(Err(Errno::NoEntry))
            }
        }
    }
}
