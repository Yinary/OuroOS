//! System V 共享内存段表：管理 shmget/shmctl/shmat/shmdt 的全局段元数据与生命周期。
//! 物理页后备直接复用 [`super::shared::SharedPage`]，契约见 docs/ostd-contracts.md §4.3。
#![deny(unsafe_code)]

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use polyhal::pagetable::PAGE_SIZE;

use crate::{
    ipc::{
        normalize_cmd, now_secs, IpcPerm, IPCMNI, IPC_CREAT, IPC_EXCL, IPC_INFO, IPC_PRIVATE,
        IPC_R, IPC_RMID, IPC_SEQ_MASK, IPC_SET, IPC_STAT, IPC_W, IPC_X,
    },
    mm::{address_space::UserAddressSpace, user_access},
    sync::DebugMutex,
    syscall::Errno,
    task::{Credentials, CAP_IPC_LOCK},
};

use super::shared::SharedPage;

/// shmat(2) 标志位。
pub(crate) const SHM_RDONLY: usize = 0o10000;
pub(crate) const SHM_RND: usize = 0o20000;
pub(crate) const SHM_REMAP: usize = 0o40000;
pub(crate) const SHM_EXEC: usize = 0o100000;

/// shmctl(2) 扩展命令常量（剥离 IPC_64 后，asm-generic 64 位 UAPI）。
const SHM_LOCK: i32 = 11;
const SHM_UNLOCK: i32 = 12;
const SHM_STAT: i32 = 13;
const SHM_INFO: i32 = 14;
const SHM_STAT_ANY: i32 = 15;

/// shmget(2) 巨页标志位（当前未启用 HUGETLBFS，显式拒绝返回 EINVAL）。
const SHM_HUGETLB: i32 = 0o4000;

/// shm_perm.mode 高位状态标志。
const SHM_DEST: u32 = 0o1000;
const SHM_LOCKED: u32 = 0o2000;

/// 单个共享段最小字节数。
const SHMMIN: usize = 1;
/// 单个共享段页数硬上限（256 MiB / 4 KiB），防止恶意请求耗尽内核地址空间或堆。
const SHM_MAX_PAGES: usize = 65536;
/// 默认单段最大字节数（256 MiB）。
const SHMMAX_DEFAULT: usize = SHM_MAX_PAGES * PAGE_SIZE;
/// 默认系统同时存在的共享段数量上限。
const SHMMNI_DEFAULT: usize = 1024;
/// 默认系统共享内存总页数上限（1 GiB / 4 KiB）。
const SHMALL_DEFAULT: usize = SHM_MAX_PAGES * 4;

static SYSCTL_SHMMAX: AtomicUsize = AtomicUsize::new(SHMMAX_DEFAULT);
static SYSCTL_SHMALL: AtomicUsize = AtomicUsize::new(SHMALL_DEFAULT);
static SYSCTL_SHMMNI: AtomicUsize = AtomicUsize::new(SHMMNI_DEFAULT);

/// `/proc/sys/kernel/{shmmax,shmall,shmmni}` 可读写参数标识。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ShmSysctl {
    ShmMax,
    ShmAll,
    ShmMni,
}

impl ShmSysctl {
    /// 由路径解析对应共享内存 sysctl 项。
    pub(crate) fn from_path(path: &str) -> Option<Self> {
        match path {
            "/proc/sys/kernel/shmmax" => Some(Self::ShmMax),
            "/proc/sys/kernel/shmall" => Some(Self::ShmAll),
            "/proc/sys/kernel/shmmni" => Some(Self::ShmMni),
            _ => None,
        }
    }
}

/// 读取当前 `/proc/sys/kernel/shm*` 参数值。
pub(crate) fn read_sysctl(field: ShmSysctl) -> usize {
    match field {
        ShmSysctl::ShmMax => SYSCTL_SHMMAX.load(Ordering::Relaxed),
        ShmSysctl::ShmAll => SYSCTL_SHMALL.load(Ordering::Relaxed),
        ShmSysctl::ShmMni => SYSCTL_SHMMNI.load(Ordering::Relaxed),
    }
}

/// 更新 `/proc/sys/kernel/shm*` 参数值（`shmmni` 限制不超过 `IPCMNI`）。
pub(crate) fn write_sysctl(field: ShmSysctl, val: usize) -> Result<(), Errno> {
    match field {
        ShmSysctl::ShmMax => SYSCTL_SHMMAX.store(val, Ordering::Relaxed),
        ShmSysctl::ShmAll => SYSCTL_SHMALL.store(val, Ordering::Relaxed),
        ShmSysctl::ShmMni => {
            if val > IPCMNI {
                return Err(Errno::Invalid);
            }
            SYSCTL_SHMMNI.store(val, Ordering::Relaxed);
        }
    }
    Ok(())
}

/// 当前生效的单段最大字节数。
pub(crate) fn shmmax() -> usize {
    SYSCTL_SHMMAX.load(Ordering::Relaxed)
}

/// 当前生效的系统共享内存总页数上限。
pub(crate) fn shmall() -> usize {
    SYSCTL_SHMALL.load(Ordering::Relaxed)
}

/// 当前生效的系统共享内存段数上限。
pub(crate) fn shmmni() -> usize {
    SYSCTL_SHMMNI.load(Ordering::Relaxed)
}

/// asm-generic 64 位 `struct shmid64_ds` 字节长度。
const SHMID_DS_SIZE: usize = 112;
/// asm-generic 64 位 `struct shminfo64` 字节长度。
const SHMINFO_SIZE: usize = 72;
/// 64 位 `struct shm_info` 字节长度（含 `used_ids` 后 4 字节对齐填充）。
const SHM_INFO_SIZE: usize = 48;

/// 共享段静态元数据与页后备。
struct ShmSegment {
    id: usize,
    perm: IpcPerm,
    size: usize,
    pages: usize,
    first: SharedPage,
    atime: i64,
    dtime: i64,
    ctime: i64,
    cpid: i32,
    lpid: i32,
    nattch: usize,
    removed: bool,
    locked: bool,
}

impl ShmSegment {
    fn mode_with_flags(&self) -> u32 {
        let mut m = self.perm.mode;
        if self.removed {
            m |= SHM_DEST;
        }
        if self.locked {
            m |= SHM_LOCKED;
        }
        m
    }

    /// 按 asm-generic 64 位 `struct shmid64_ds` 编码为 112 字节。
    fn encode_ds(&self) -> [u8; SHMID_DS_SIZE] {
        let mut out = [0u8; SHMID_DS_SIZE];
        self.perm.encode(&mut out[0..48]);
        out[20..24].copy_from_slice(&self.mode_with_flags().to_ne_bytes());
        out[48..56].copy_from_slice(&(self.size as u64).to_ne_bytes());
        out[56..64].copy_from_slice(&self.atime.to_ne_bytes());
        out[64..72].copy_from_slice(&self.dtime.to_ne_bytes());
        out[72..80].copy_from_slice(&self.ctime.to_ne_bytes());
        out[80..84].copy_from_slice(&self.cpid.to_ne_bytes());
        out[84..88].copy_from_slice(&self.lpid.to_ne_bytes());
        out[88..96].copy_from_slice(&(self.nattch as u64).to_ne_bytes());
        out
    }
}

struct ShmTable {
    next_idx: usize,
    next_seq: u16,
    total_pages: usize,
    slots: Vec<Option<ShmSegment>>,
}

impl ShmTable {
    const fn new() -> Self {
        Self {
            next_idx: 0,
            next_seq: 0,
            total_pages: 0,
            slots: Vec::new(),
        }
    }

    fn find_by_key(&self, key: i32) -> Option<&ShmSegment> {
        self.slots
            .iter()
            .filter_map(|s| s.as_ref())
            .find(|s| !s.removed && s.perm.key == key)
    }

    fn find_by_id(&self, id: usize) -> Option<&ShmSegment> {
        let idx = id % IPCMNI;
        self.slots
            .get(idx)
            .and_then(|s| s.as_ref())
            .filter(|s| s.id == id)
    }

    fn find_by_id_mut(&mut self, id: usize) -> Option<&mut ShmSegment> {
        let idx = id % IPCMNI;
        self.slots
            .get_mut(idx)
            .and_then(|s| s.as_mut())
            .filter(|s| s.id == id)
    }

    fn max_used_index(&self) -> usize {
        self.slots.iter().rposition(|s| s.is_some()).unwrap_or(0)
    }

    fn info_stats(&self) -> (usize, usize, usize) {
        let mut used_ids = 0usize;
        let mut rss_pages = 0usize;
        for seg in self.slots.iter().filter_map(|s| s.as_ref()) {
            used_ids += 1;
            rss_pages = rss_pages.saturating_add(seg.first.resident_pages());
        }
        (used_ids, self.total_pages, rss_pages)
    }
}

/// 全局共享内存段表；叶子锁，锁序 REGISTRY → SHM_TABLE。
static SHM_TABLE: DebugMutex<ShmTable> = DebugMutex::new("SHM_TABLE", ShmTable::new());

/// 查询全部活跃 System V 共享内存段的已驻留物理页总数（供 `sysinfo.sharedram` 统计）。
pub(crate) fn total_resident_pages() -> usize {
    SHM_TABLE.lock().info_stats().2
}

/// /proc/sysvipc/shm 只读快照：按标准 16 列格式输出所有活动共享内存段。
pub fn proc_sysvipc() -> Result<String, Errno> {
    use core::fmt::Write;
    let table = SHM_TABLE.lock();
    let mut out = String::new();
    let header = "       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime                   rss                  swap\n";
    let count = table.slots.iter().filter(|s| s.is_some()).count();
    out.try_reserve(header.len() + count * 192)
        .map_err(|_| Errno::NoMem)?;
    out.push_str(header);
    for seg in table.slots.iter().filter_map(|s| s.as_ref()) {
        let rss_bytes = seg.first.resident_pages().saturating_mul(PAGE_SIZE);
        let _ = writeln!(
            out,
            "{:10} {:10}  {:4o} {:21} {:5} {:5}  {:5} {:5} {:5} {:5} {:5} {:10} {:10} {:10} {:21} {:21}",
            seg.perm.key,
            seg.id,
            seg.mode_with_flags(),
            seg.size,
            seg.cpid,
            seg.lpid,
            seg.nattch,
            seg.perm.uid,
            seg.perm.gid,
            seg.perm.cuid,
            seg.perm.cgid,
            seg.atime,
            seg.dtime,
            seg.ctime,
            rss_bytes,
            0usize
        );
    }
    Ok(out)
}

/// shmget(2)：按 key 查找或创建共享内存段，返回非负段标识 shmid。
pub fn get(
    key: i32,
    size: usize,
    shmflg: usize,
    pid: usize,
    creds: &Credentials,
) -> Result<usize, Errno> {
    let flg = shmflg as i32;
    let mut table = SHM_TABLE.lock();
    if key != IPC_PRIVATE {
        if let Some(seg) = table.find_by_key(key) {
            if flg & (IPC_CREAT | IPC_EXCL) == (IPC_CREAT | IPC_EXCL) {
                return Err(Errno::Exists);
            }
            if size > seg.size {
                return Err(Errno::Invalid);
            }
            seg.perm.check_access(flg & 0o777, creds)?;
            return Ok(seg.id);
        }
        if flg & IPC_CREAT == 0 {
            return Err(Errno::NoEntry);
        }
    }

    if flg & SHM_HUGETLB != 0 {
        return Err(Errno::Invalid);
    }
    let cur_shmmax = shmmax();
    if size < SHMMIN || size > cur_shmmax {
        return Err(Errno::Invalid);
    }
    let pages = size
        .checked_add(PAGE_SIZE - 1)
        .map(|n| n / PAGE_SIZE)
        .ok_or(Errno::Invalid)?;
    if pages == 0 || pages > SHM_MAX_PAGES {
        return Err(Errno::Invalid);
    }
    if table
        .total_pages
        .checked_add(pages)
        .is_none_or(|t| t > shmall())
    {
        return Err(Errno::NoSpace);
    }

    let limit_mni = shmmni().min(IPCMNI);
    let mut wrapped = false;
    let mut found = None;
    let start_idx = if table.next_idx < limit_mni {
        table.next_idx
    } else {
        0
    };
    for i in start_idx..limit_mni {
        if i >= table.slots.len() || table.slots[i].is_none() {
            found = Some(i);
            break;
        }
    }
    if found.is_none() {
        wrapped = true;
        for i in 0..start_idx {
            if i >= table.slots.len() || table.slots[i].is_none() {
                found = Some(i);
                break;
            }
        }
    }
    let slot_idx = found.ok_or(Errno::NoSpace)?;
    if slot_idx >= table.slots.len() {
        let need = slot_idx + 1 - table.slots.len();
        table.slots.try_reserve(need).map_err(|_| Errno::NoMem)?;
        table.slots.resize_with(slot_idx + 1, || None);
    }
    let first = SharedPage::first(true).map_err(|_| Errno::NoMem)?;

    if wrapped {
        table.next_seq = table.next_seq.wrapping_add(1) & IPC_SEQ_MASK;
    }
    let seq = table.next_seq;
    table.next_idx = slot_idx + 1;
    let id = (seq as usize) * IPCMNI + slot_idx;
    let perm = IpcPerm::new(key, flg, seq, creds);

    table.total_pages = table.total_pages.saturating_add(pages);
    table.slots[slot_idx] = Some(ShmSegment {
        id,
        perm,
        size,
        pages,
        first,
        atime: 0,
        dtime: 0,
        ctime: now_secs(),
        cpid: pid as i32,
        lpid: 0,
        nattch: 0,
        removed: false,
        locked: false,
    });
    Ok(id)
}

/// 准备挂接：校验凭证权限并查出共享段的首页对象与页数；段不存在返回 EINVAL，无权限返回 EACCES。
pub(crate) fn lookup_for_attach(
    shmid: i32,
    shmflg: usize,
    creds: &Credentials,
) -> Result<(SharedPage, usize), Errno> {
    if shmid < 0 {
        return Err(Errno::Invalid);
    }
    let mut acc = if shmflg & SHM_RDONLY != 0 {
        IPC_R
    } else {
        IPC_R | IPC_W
    };
    if shmflg & SHM_EXEC != 0 {
        acc |= IPC_X;
    }
    let table = SHM_TABLE.lock();
    let seg = table.find_by_id(shmid as usize).ok_or(Errno::Invalid)?;
    seg.perm.check_access(acc, creds)?;
    Ok((seg.first.clone(), seg.pages))
}

/// 挂接成功后递增挂接计数并刷新 atime/lpid。
pub(crate) fn commit_attach(shmid: usize, pid: usize) {
    let mut table = SHM_TABLE.lock();
    if let Some(seg) = table.find_by_id_mut(shmid) {
        seg.nattch = seg.nattch.saturating_add(1);
        seg.atime = now_secs();
        seg.lpid = pid as i32;
    }
}

/// fork 继承共享段映射时递增挂接计数。
pub(crate) fn on_fork_attach(shmid: usize) {
    let mut table = SHM_TABLE.lock();
    if let Some(seg) = table.find_by_id_mut(shmid) {
        seg.nattch = seg.nattch.saturating_add(1);
    }
}

/// 解除一次挂接并刷新 dtime/lpid；若已标记 IPC_RMID 且挂接归零则从段表回收。
pub(crate) fn detach(shmid: usize, pid: usize) {
    let mut table = SHM_TABLE.lock();
    let idx = shmid % IPCMNI;
    let Some(seg) = table
        .slots
        .get_mut(idx)
        .and_then(|s| s.as_mut())
        .filter(|s| s.id == shmid)
    else {
        return;
    };
    seg.nattch = seg.nattch.saturating_sub(1);
    if pid != 0 {
        seg.dtime = now_secs();
        seg.lpid = pid as i32;
    }
    if seg.removed && seg.nattch == 0 {
        let pages = seg.pages;
        table.total_pages = table.total_pages.saturating_sub(pages);
        table.slots[idx] = None;
    }
}

/// shmctl(2)：支持 IPC_RMID/IPC_SET/IPC_STAT/IPC_INFO/SHM_INFO/SHM_STAT/SHM_STAT_ANY/SHM_LOCK/SHM_UNLOCK。
pub fn ctl(
    space: &UserAddressSpace,
    shmid: i32,
    raw_cmd: i32,
    buf: usize,
    creds: &Credentials,
    rlim_memlock: usize,
) -> Result<usize, Errno> {
    let cmd = normalize_cmd(raw_cmd);
    match cmd {
        IPC_INFO => {
            if buf == 0 {
                return Err(Errno::Fault);
            }
            let max_idx = SHM_TABLE.lock().max_used_index();
            let cur_mni = shmmni() as u64;
            let mut info = [0u8; SHMINFO_SIZE];
            info[0..8].copy_from_slice(&(shmmax() as u64).to_ne_bytes());
            info[8..16].copy_from_slice(&(SHMMIN as u64).to_ne_bytes());
            info[16..24].copy_from_slice(&cur_mni.to_ne_bytes());
            info[24..32].copy_from_slice(&cur_mni.to_ne_bytes());
            info[32..40].copy_from_slice(&(shmall() as u64).to_ne_bytes());
            user_access::copy_to_user(space, buf, &info).map_err(|_| Errno::Fault)?;
            Ok(max_idx)
        }
        SHM_INFO => {
            if buf == 0 {
                return Err(Errno::Fault);
            }
            let (raw, max_idx) = {
                let table = SHM_TABLE.lock();
                let (used_ids, tot_pages, rss_pages) = table.info_stats();
                let mut info = [0u8; SHM_INFO_SIZE];
                info[0..4].copy_from_slice(&(used_ids.min(i32::MAX as usize) as i32).to_ne_bytes());
                info[8..16].copy_from_slice(&(tot_pages as u64).to_ne_bytes());
                info[16..24].copy_from_slice(&(rss_pages as u64).to_ne_bytes());
                (info, table.max_used_index())
            };
            user_access::copy_to_user(space, buf, &raw).map_err(|_| Errno::Fault)?;
            Ok(max_idx)
        }
        IPC_STAT | SHM_STAT | SHM_STAT_ANY => {
            if shmid < 0 {
                return Err(Errno::Invalid);
            }
            let (raw, ret_val) = {
                let table = SHM_TABLE.lock();
                let seg = if cmd == IPC_STAT {
                    table.find_by_id(shmid as usize).ok_or(Errno::Invalid)?
                } else {
                    table
                        .slots
                        .get(shmid as usize)
                        .and_then(|s| s.as_ref())
                        .ok_or(Errno::Invalid)?
                };
                if cmd != SHM_STAT_ANY {
                    seg.perm.check_access(IPC_R, creds)?;
                }
                (seg.encode_ds(), if cmd == IPC_STAT { 0 } else { seg.id })
            };
            if buf == 0 {
                return Err(Errno::Fault);
            }
            user_access::copy_to_user(space, buf, &raw).map_err(|_| Errno::Fault)?;
            Ok(ret_val)
        }
        IPC_SET => {
            if shmid < 0 {
                return Err(Errno::Invalid);
            }
            if buf == 0 {
                return Err(Errno::Fault);
            }
            let mut raw = [0u8; SHMID_DS_SIZE];
            user_access::copy_from_user(space, buf, &mut raw).map_err(|_| Errno::Fault)?;
            let (uid, gid, mode) = IpcPerm::decode_set(&raw[0..48]);
            let mut table = SHM_TABLE.lock();
            let seg = table.find_by_id_mut(shmid as usize).ok_or(Errno::Invalid)?;
            seg.perm.check_owner(creds)?;
            seg.perm.uid = uid;
            seg.perm.gid = gid;
            seg.perm.mode = mode;
            seg.ctime = now_secs();
            Ok(0)
        }
        IPC_RMID => {
            if shmid < 0 {
                return Err(Errno::Invalid);
            }
            let id = shmid as usize;
            let idx = id % IPCMNI;
            let mut table = SHM_TABLE.lock();
            let seg = table
                .slots
                .get_mut(idx)
                .and_then(|s| s.as_mut())
                .filter(|s| s.id == id)
                .ok_or(Errno::Invalid)?;
            seg.perm.check_owner(creds)?;
            seg.removed = true;
            seg.perm.key = IPC_PRIVATE;
            if seg.nattch == 0 {
                let pages = seg.pages;
                table.total_pages = table.total_pages.saturating_sub(pages);
                table.slots[idx] = None;
            }
            Ok(0)
        }
        SHM_LOCK | SHM_UNLOCK => {
            if shmid < 0 {
                return Err(Errno::Invalid);
            }
            let mut table = SHM_TABLE.lock();
            let seg = table.find_by_id_mut(shmid as usize).ok_or(Errno::Invalid)?;
            if !creds.has_cap(CAP_IPC_LOCK) {
                if creds.euid != seg.perm.uid && creds.euid != seg.perm.cuid {
                    return Err(Errno::Perm);
                }
                if cmd == SHM_LOCK {
                    if rlim_memlock == 0 {
                        return Err(Errno::Perm);
                    }
                    if seg.pages.saturating_mul(PAGE_SIZE) > rlim_memlock {
                        return Err(Errno::NoMem);
                    }
                }
            }
            seg.locked = cmd == SHM_LOCK;
            Ok(0)
        }
        _ => Err(Errno::Invalid),
    }
}

/// 清空全部 System V 共享内存段并释放物理页帧，同时恢复默认 sysctl 上限。
pub fn clear_all() {
    let mut table = SHM_TABLE.lock();
    table.slots.clear();
    table.total_pages = 0;
    table.next_idx = 0;
    table.next_seq = 0;
    SYSCTL_SHMMAX.store(SHMMAX_DEFAULT, Ordering::Relaxed);
    SYSCTL_SHMALL.store(SHMALL_DEFAULT, Ordering::Relaxed);
    SYSCTL_SHMMNI.store(SHMMNI_DEFAULT, Ordering::Relaxed);
}
