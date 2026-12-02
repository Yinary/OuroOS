//! 建议性文件锁表：实现 BSD flock(2) 以及 fcntl(2) 的 POSIX 与 OFD 字节区间记录锁。
//! 契约见 docs/ostd-contracts.md §4.3。
#![deny(unsafe_code)]

use alloc::vec::Vec;

use crate::{sync::DebugMutex, syscall::Errno};

/// 字节区间锁的归属者：POSIX 锁归属线程组（tgid），OFD 锁归属打开文件描述（ofd_id）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LockOwner {
    Process(u32),
    Ofd(u64),
}

/// 锁查询结果（供 F_GETLK / F_OFD_GETLK 写回 struct flock）。
#[derive(Clone, Copy)]
pub(crate) struct LockConflict {
    pub(crate) exclusive: bool,
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) pid: i32,
}

struct FlockEntry {
    key: u64,
    ofd_id: u64,
    owner_tgid: u32,
    exclusive: bool,
}

#[derive(Clone, Copy)]
struct RecordLock {
    key: u64,
    owner: LockOwner,
    exclusive: bool,
    start: u64,
    end: u64,
}

#[derive(Clone, Copy)]
struct RecordWaiter {
    tid: u32,
    tgid: u32,
    key: u64,
    exclusive: bool,
    start: u64,
    end: u64,
}

#[derive(Clone, Copy)]
struct FileLease {
    ino: u32,
    ofd_id: u64,
    lease_type: i32,
}

#[derive(Clone, Copy)]
struct InodeOpenCount {
    ino: u32,
    total: u32,
    writers: u32,
}

struct LockTable {
    flocks: Vec<FlockEntry>,
    records: Vec<RecordLock>,
    waiters: Vec<RecordWaiter>,
    leases: Vec<FileLease>,
    open_inodes: Vec<InodeOpenCount>,
}

impl LockTable {
    const fn new() -> Self {
        Self {
            flocks: Vec::new(),
            records: Vec::new(),
            waiters: Vec::new(),
            leases: Vec::new(),
            open_inodes: Vec::new(),
        }
    }

    fn count_process_locks(&self, tgid: u32) -> usize {
        let f = self.flocks.iter().filter(|e| e.owner_tgid == tgid).count();
        let r = self
            .records
            .iter()
            .filter(|l| l.owner == LockOwner::Process(tgid))
            .count();
        f.saturating_add(r)
    }

    /// 检查 `requester_tgid` 阻塞等待 `(key, [start, end], exclusive)` 时是否会在
    /// POSIX 记录锁等待图中形成环（BFS，栈上固定容量，零堆分配）。
    fn would_deadlock(
        &self,
        requester_tgid: u32,
        key: u64,
        start: u64,
        end: u64,
        exclusive: bool,
    ) -> bool {
        const MAX_QUEUE: usize = 64;
        let mut queue = [0u32; MAX_QUEUE];
        let mut q_head = 0usize;
        let mut q_tail = 0usize;
        let mut visited = [0u32; MAX_QUEUE];
        let mut v_len = 0usize;

        for l in &self.records {
            if l.key == key && overlaps(l.start, l.end, start, end) && (exclusive || l.exclusive) {
                if let LockOwner::Process(holder) = l.owner {
                    if holder != requester_tgid
                        && !visited[..v_len].contains(&holder)
                        && v_len < MAX_QUEUE
                        && q_tail < MAX_QUEUE
                    {
                        visited[v_len] = holder;
                        v_len += 1;
                        queue[q_tail] = holder;
                        q_tail += 1;
                    }
                }
            }
        }

        while q_head < q_tail {
            let cur = queue[q_head];
            q_head += 1;
            for w in &self.waiters {
                if w.tgid != cur {
                    continue;
                }
                for l in &self.records {
                    if l.key == w.key
                        && overlaps(l.start, l.end, w.start, w.end)
                        && (w.exclusive || l.exclusive)
                    {
                        if let LockOwner::Process(next_holder) = l.owner {
                            if next_holder == requester_tgid {
                                return true;
                            }
                            if next_holder != cur
                                && !visited[..v_len].contains(&next_holder)
                                && v_len < MAX_QUEUE
                                && q_tail < MAX_QUEUE
                            {
                                visited[v_len] = next_holder;
                                v_len += 1;
                                queue[q_tail] = next_holder;
                                q_tail += 1;
                            }
                        }
                    }
                }
            }
        }
        false
    }
}

static LOCKS: DebugMutex<LockTable> = DebugMutex::new("FILE_LOCKS", LockTable::new());

fn wake_waiters() {
    crate::task::sched::request_pipe_wake();
}

fn overlaps(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start <= b_end && b_start <= a_end
}

/// flock(2)：按打开文件描述（ofd_id）施加共享锁、独占锁或解锁；新建锁受 `RLIMIT_LOCKS` 约束。
pub(crate) fn flock(
    key: u64,
    ofd_id: u64,
    owner_tgid: u32,
    locks_limit: u64,
    op: u32,
) -> Result<(), Errno> {
    const LOCK_SH: u32 = 1;
    const LOCK_EX: u32 = 2;
    const LOCK_NB: u32 = 4;
    const LOCK_UN: u32 = 8;

    let nonblock = op & LOCK_NB != 0;
    let base = op & !LOCK_NB;
    let exclusive = match base {
        LOCK_UN => {
            let mut tbl = LOCKS.lock();
            let before = tbl.flocks.len();
            tbl.flocks.retain(|e| !(e.key == key && e.ofd_id == ofd_id));
            let removed = tbl.flocks.len() != before;
            drop(tbl);
            if removed {
                wake_waiters();
            }
            return Ok(());
        }
        LOCK_SH => false,
        LOCK_EX => true,
        _ => return Err(Errno::Invalid),
    };

    let mut tbl = LOCKS.lock();
    let conflict = tbl
        .flocks
        .iter()
        .any(|e| e.key == key && e.ofd_id != ofd_id && (exclusive || e.exclusive));
    if conflict {
        return Err(if nonblock {
            Errno::Again
        } else {
            Errno::WouldBlock
        });
    }

    let mut downgraded = false;
    if let Some(existing) = tbl
        .flocks
        .iter_mut()
        .find(|e| e.key == key && e.ofd_id == ofd_id)
    {
        if existing.exclusive && !exclusive {
            downgraded = true;
        }
        existing.exclusive = exclusive;
    } else {
        if locks_limit != u64::MAX && (tbl.count_process_locks(owner_tgid) as u64) >= locks_limit {
            return Err(Errno::NoLock);
        }
        tbl.flocks.try_reserve(1).map_err(|_| Errno::NoMem)?;
        tbl.flocks.push(FlockEntry {
            key,
            ofd_id,
            owner_tgid,
            exclusive,
        });
    }
    drop(tbl);
    if downgraded {
        wake_waiters();
    }
    Ok(())
}

/// 查询是否存在与 `[start, end]` 冲突的他方记录锁（F_GETLK / F_OFD_GETLK）。
/// 与 Linux `posix_test_lock` 一致，多条冲突锁并存时返回起始偏移最小的一条。
pub(crate) fn get_record_lock(
    key: u64,
    owner: LockOwner,
    exclusive: bool,
    start: u64,
    end: u64,
) -> Option<LockConflict> {
    let tbl = LOCKS.lock();
    let best = tbl
        .records
        .iter()
        .filter(|l| {
            l.key == key
                && l.owner != owner
                && overlaps(l.start, l.end, start, end)
                && (exclusive || l.exclusive)
        })
        .min_by_key(|l| l.start)?;
    let pid = match best.owner {
        LockOwner::Process(p) => p as i32,
        LockOwner::Ofd(_) => -1,
    };
    Some(LockConflict {
        exclusive: best.exclusive,
        start: best.start,
        end: best.end,
        pid,
    })
}

/// 从 `owner` 在 `key` 上持有的锁集合中扣除 `[start, end]` 区间（必要时拆分）。
fn subtract_range(
    records: &mut Vec<RecordLock>,
    key: u64,
    owner: LockOwner,
    start: u64,
    end: u64,
) -> Result<bool, Errno> {
    let mut changed = false;
    let mut extra: Option<RecordLock> = None;
    let mut i = 0;
    while i < records.len() {
        let l = records[i];
        if l.key != key || l.owner != owner || !overlaps(l.start, l.end, start, end) {
            i += 1;
            continue;
        }
        changed = true;
        if start <= l.start && l.end <= end {
            records.swap_remove(i);
            continue;
        }
        if l.start < start && end < l.end {
            // 解锁落在一个锁区间正中：前段原地缩短，后段延后插入。
            records.try_reserve(1).map_err(|_| Errno::NoMem)?;
            records[i].end = start - 1;
            extra = Some(RecordLock {
                key: l.key,
                owner: l.owner,
                exclusive: l.exclusive,
                start: end + 1,
                end: l.end,
            });
            break;
        }
        if l.start < start {
            records[i].end = start - 1;
        } else {
            records[i].start = end + 1;
        }
        i += 1;
    }
    if let Some(tail) = extra {
        records.push(tail);
    }
    Ok(changed)
}

/// 合并同一 `(key, owner, exclusive)` 下相邻或重叠的锁区间。
fn coalesce(records: &mut Vec<RecordLock>, key: u64, owner: LockOwner, exclusive: bool) {
    let mut merged = true;
    while merged {
        merged = false;
        let mut i = 0;
        while i < records.len() {
            if records[i].key != key
                || records[i].owner != owner
                || records[i].exclusive != exclusive
            {
                i += 1;
                continue;
            }
            let mut j = i + 1;
            while j < records.len() {
                if records[j].key == key
                    && records[j].owner == owner
                    && records[j].exclusive == exclusive
                {
                    let (a, b) = if records[i].start <= records[j].start {
                        (records[i], records[j])
                    } else {
                        (records[j], records[i])
                    };
                    if a.end == u64::MAX || a.end.saturating_add(1) >= b.start {
                        records[i].start = a.start;
                        records[i].end = a.end.max(b.end);
                        records.swap_remove(j);
                        merged = true;
                        continue;
                    }
                }
                j += 1;
            }
            i += 1;
        }
    }
}

/// 施加或解除字节区间记录锁（F_SETLK / F_SETLKW / F_OFD_SETLK / F_OFD_SETLKW）。
/// `exclusive = None` 表示 `F_UNLCK`；POSIX 阻塞锁（`F_SETLKW`）在落睡前执行等待图死锁环检测，
/// 成环立即返回 `Errno::Deadlock`（`EDEADLK`）。
#[allow(clippy::too_many_arguments)]
pub(crate) fn set_record_lock(
    key: u64,
    owner: LockOwner,
    owner_tgid: u32,
    locks_limit: u64,
    waiter_tid: u32,
    exclusive: Option<bool>,
    start: u64,
    end: u64,
    blocking: bool,
) -> Result<(), Errno> {
    let mut tbl = LOCKS.lock();
    tbl.waiters.retain(|w| w.tid != waiter_tid);
    let Some(excl) = exclusive else {
        let changed = subtract_range(&mut tbl.records, key, owner, start, end)?;
        drop(tbl);
        if changed {
            wake_waiters();
        }
        return Ok(());
    };

    let conflict = tbl.records.iter().any(|l| {
        l.key == key
            && l.owner != owner
            && overlaps(l.start, l.end, start, end)
            && (excl || l.exclusive)
    });
    if conflict {
        if blocking {
            if let LockOwner::Process(tgid) = owner {
                if tbl.would_deadlock(tgid, key, start, end, excl) {
                    return Err(Errno::Deadlock);
                }
                tbl.waiters.try_reserve(1).map_err(|_| Errno::NoMem)?;
                tbl.waiters.push(RecordWaiter {
                    tid: waiter_tid,
                    tgid,
                    key,
                    exclusive: excl,
                    start,
                    end,
                });
            }
            return Err(Errno::WouldBlock);
        }
        return Err(Errno::Again);
    }

    if locks_limit != u64::MAX && (tbl.count_process_locks(owner_tgid) as u64) >= locks_limit {
        return Err(Errno::NoLock);
    }
    // 预留插入槽位（最多 1 个拆分尾段 + 1 个新锁），保证修改阶段不因 OOM 半途失败。
    tbl.records.try_reserve(2).map_err(|_| Errno::NoMem)?;
    let had_old = subtract_range(&mut tbl.records, key, owner, start, end)?;
    tbl.records.push(RecordLock {
        key,
        owner,
        exclusive: excl,
        start,
        end,
    });
    coalesce(&mut tbl.records, key, owner, excl);
    drop(tbl);
    if had_old && !excl {
        wake_waiters();
    }
    Ok(())
}

/// 唤醒、信号打断或重试结束后撤销线程的 POSIX 记录锁等待登记，防止残留假环。
pub(crate) fn clear_waiter(tid: u32) {
    let mut tbl = LOCKS.lock();
    tbl.waiters.retain(|w| w.tid != tid);
}

/// 关闭打开文件描述的最后引用时，释放该 OFD 持有的全部 flock 与 OFD 记录锁。
pub(crate) fn release_ofd(ofd_id: u64) {
    let mut tbl = LOCKS.lock();
    let f_before = tbl.flocks.len();
    let r_before = tbl.records.len();
    tbl.flocks.retain(|e| e.ofd_id != ofd_id);
    tbl.records.retain(|l| l.owner != LockOwner::Ofd(ofd_id));
    tbl.leases.retain(|l| l.ofd_id != ofd_id);
    let removed = tbl.flocks.len() != f_before || tbl.records.len() != r_before;
    drop(tbl);
    if removed {
        wake_waiters();
    }
}

/// 记录非目录且非 `O_PATH` 打开文件描述对 inode 的打开计数（供 `F_SETLEASE` 冲突判定）。
pub(crate) fn note_inode_open(ino: u32, writable: bool) {
    let mut tbl = LOCKS.lock();
    if let Some(entry) = tbl.open_inodes.iter_mut().find(|e| e.ino == ino) {
        entry.total = entry.total.saturating_add(1);
        if writable {
            entry.writers = entry.writers.saturating_add(1);
        }
    } else if tbl.open_inodes.try_reserve(1).is_ok() {
        tbl.open_inodes.push(InodeOpenCount {
            ino,
            total: 1,
            writers: u32::from(writable),
        });
    }
}

/// 扣减 inode 的活跃打开计数。
pub(crate) fn note_inode_close(ino: u32, writable: bool) {
    let mut tbl = LOCKS.lock();
    if let Some(pos) = tbl.open_inodes.iter().position(|e| e.ino == ino) {
        let entry = &mut tbl.open_inodes[pos];
        entry.total = entry.total.saturating_sub(1);
        if writable {
            entry.writers = entry.writers.saturating_sub(1);
        }
        if entry.total == 0 {
            tbl.open_inodes.swap_remove(pos);
        }
    }
}

/// 查询指定 inode 当前是否存在活跃的可写打开文件描述（供 `execve` 的 `ETXTBSY` 检查）。
pub(crate) fn has_open_writers(ino: u32) -> bool {
    LOCKS
        .lock()
        .open_inodes
        .iter()
        .any(|e| e.ino == ino && e.writers > 0)
}

/// `fcntl(F_SETLEASE)`：按打开计数与已有租约检查冲突并登记/解除文件租约。
pub(crate) fn set_lease(ino: u32, ofd_id: u64, lease_type: i32) -> Result<(), Errno> {
    const F_RDLCK: i32 = 0;
    const F_WRLCK: i32 = 1;
    const F_UNLCK: i32 = 2;

    if !matches!(lease_type, F_RDLCK | F_WRLCK | F_UNLCK) {
        return Err(Errno::Invalid);
    }
    let mut tbl = LOCKS.lock();
    if lease_type == F_UNLCK {
        tbl.leases.retain(|l| l.ofd_id != ofd_id);
        return Ok(());
    }
    let (total, writers) = tbl
        .open_inodes
        .iter()
        .find(|e| e.ino == ino)
        .map(|e| (e.total, e.writers))
        .unwrap_or((1, 0));
    if lease_type == F_RDLCK {
        if writers > 0
            || tbl
                .leases
                .iter()
                .any(|l| l.ino == ino && l.ofd_id != ofd_id && l.lease_type == F_WRLCK)
        {
            return Err(Errno::Again);
        }
    } else if total > 1
        || tbl
            .leases
            .iter()
            .any(|l| l.ino == ino && l.ofd_id != ofd_id)
    {
        return Err(Errno::Again);
    }
    if let Some(existing) = tbl.leases.iter_mut().find(|l| l.ofd_id == ofd_id) {
        existing.lease_type = lease_type;
    } else {
        tbl.leases.try_reserve(1).map_err(|_| Errno::NoMem)?;
        tbl.leases.push(FileLease {
            ino,
            ofd_id,
            lease_type,
        });
    }
    Ok(())
}

/// `fcntl(F_GETLEASE)`：查询当前打开文件描述持有的租约类型（无租约返回 `F_UNLCK = 2`）。
pub(crate) fn get_lease(ofd_id: u64) -> i32 {
    const F_UNLCK: i32 = 2;
    let tbl = LOCKS.lock();
    tbl.leases
        .iter()
        .find(|l| l.ofd_id == ofd_id)
        .map(|l| l.lease_type)
        .unwrap_or(F_UNLCK)
}

/// POSIX fcntl(2) 语义：进程关闭指向某文件的任意 FD 时，释放该进程在该文件上的全部 POSIX 记录锁。
pub(crate) fn release_posix_for_key(tgid: u32, key: u64) {
    let mut tbl = LOCKS.lock();
    let before = tbl.records.len();
    tbl.records
        .retain(|l| !(l.key == key && l.owner == LockOwner::Process(tgid)));
    let removed = tbl.records.len() != before;
    drop(tbl);
    if removed {
        wake_waiters();
    }
}

/// 进程退出时释放该线程组持有的全部 POSIX 记录锁并清除等待登记。
pub(crate) fn release_process_locks(tgid: u32) {
    let mut tbl = LOCKS.lock();
    let before = tbl.records.len();
    tbl.records.retain(|l| l.owner != LockOwner::Process(tgid));
    tbl.waiters.retain(|w| w.tgid != tgid);
    let removed = tbl.records.len() != before;
    drop(tbl);
    if removed {
        wake_waiters();
    }
}

/// 调试构建自检：覆盖二元环、三元传递环、共享读锁多持有者死锁与撤销等待清理。
#[cfg(debug_assertions)]
pub(crate) fn self_test() {
    let mut tbl = LockTable::new();
    // A(10) 持 file 1 写锁，B(20) 持 file 2 写锁
    tbl.records.push(RecordLock {
        key: 1,
        owner: LockOwner::Process(10),
        exclusive: true,
        start: 0,
        end: 10,
    });
    tbl.records.push(RecordLock {
        key: 2,
        owner: LockOwner::Process(20),
        exclusive: true,
        start: 0,
        end: 10,
    });
    // A 等 file 2 不成环
    assert!(!tbl.would_deadlock(10, 2, 0, 10, true));
    tbl.waiters.push(RecordWaiter {
        tid: 10,
        tgid: 10,
        key: 2,
        exclusive: true,
        start: 0,
        end: 10,
    });
    // B 再等 file 1：形成 20 -> 10 -> 20 二元环
    assert!(tbl.would_deadlock(20, 1, 0, 10, true));

    // 三元环：C(30) 持 file 3 写锁，B(20) 等 file 3，C(30) 再等 file 1 -> 30 -> 10 -> 20 -> 30
    tbl.records.push(RecordLock {
        key: 3,
        owner: LockOwner::Process(30),
        exclusive: true,
        start: 0,
        end: 10,
    });
    tbl.waiters.push(RecordWaiter {
        tid: 20,
        tgid: 20,
        key: 3,
        exclusive: true,
        start: 0,
        end: 10,
    });
    assert!(tbl.would_deadlock(30, 1, 0, 10, true));

    // 共享读锁多持有者：D(40) 与 E(50) 共持 file 4 读锁，E(50) 等 file 1；A(10) 申请 file 4 写锁必成环
    tbl.records.push(RecordLock {
        key: 4,
        owner: LockOwner::Process(40),
        exclusive: false,
        start: 0,
        end: 10,
    });
    tbl.records.push(RecordLock {
        key: 4,
        owner: LockOwner::Process(50),
        exclusive: false,
        start: 0,
        end: 10,
    });
    tbl.waiters.push(RecordWaiter {
        tid: 50,
        tgid: 50,
        key: 1,
        exclusive: true,
        start: 0,
        end: 10,
    });
    assert!(tbl.would_deadlock(10, 4, 0, 10, true));
    // A(10) 若申请 file 4 读锁不与 D/E 冲突，不成环
    assert!(!tbl.would_deadlock(10, 4, 0, 10, false));
    // 清除 E 的等待登记后，A 申请 file 4 写锁不再成环
    tbl.waiters.retain(|w| w.tid != 50);
    assert!(!tbl.would_deadlock(10, 4, 0, 10, true));
    log::info!(
        "fs: POSIX record lock deadlock self-test passed (2/3-node cycles & shared-lock graph)"
    );
}
