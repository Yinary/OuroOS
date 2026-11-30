//! 内核密钥环子系统：`add_key(217)`、`request_key(218)`、`keyctl(219)` 与 `/proc/sys/kernel/keys/*`。
//!
//! 性能与锁设计：
//! - 进程侧仅保存 12 字节标量 `ProcessKeyrings`，线程侧仅保存 4 字节 `thread_keyring: i32`；
//!   未使用密钥环的任务在 fork/clone/exec/exit 热路径零堆分配、零全局锁访问。
//! - 全局状态 `KEYRING_STORE` 为单向叶锁，绝不在持锁期间获取 `REGISTRY`、VFS 或调度锁。
//! - `BTreeMap<i32, KeyEntry>` 按 serial O(log N) 索引，引用归零即即时回收并归还 UID 配额。
#![deny(unsafe_code)]

#[path = "keyring_types.rs"]
mod types;

use alloc::{boxed::Box, collections::BTreeMap, string::String, vec::Vec};
use core::{
    fmt::Write,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use crate::{
    mm::{address_space::UserAddressSpace, user_access},
    sync::DebugMutex,
    syscall::Errno,
    task::{Credentials, Pid, CAP_SYS_ADMIN, REGISTRY},
};

// ---------- 特殊密钥环标识 ----------
const KEY_SPEC_THREAD_KEYRING: i32 = -1;
const KEY_SPEC_PROCESS_KEYRING: i32 = -2;
const KEY_SPEC_SESSION_KEYRING: i32 = -3;
const KEY_SPEC_USER_KEYRING: i32 = -4;
const KEY_SPEC_USER_SESSION_KEYRING: i32 = -5;
const KEY_SPEC_GROUP_KEYRING: i32 = -6;
const KEY_SPEC_REQKEY_AUTH_KEY: i32 = -7;
const KEY_SPEC_REQUESTOR_KEYRING: i32 = -8;

// ---------- 权限位 ----------
const KEY_PERM_VIEW: u32 = 0x01;
const KEY_PERM_READ: u32 = 0x02;
const KEY_PERM_WRITE: u32 = 0x04;
const KEY_PERM_SEARCH: u32 = 0x08;
const KEY_PERM_LINK: u32 = 0x10;
const KEY_PERM_SETATTR: u32 = 0x20;
const KEY_PERM_ALL: u32 = 0x3f;

const KEY_POS_SHIFT: u32 = 24;
const KEY_USR_SHIFT: u32 = 16;
const KEY_GRP_SHIFT: u32 = 8;

const KEY_POS_ALL: u32 = KEY_PERM_ALL << KEY_POS_SHIFT;
const KEY_USR_VIEW: u32 = KEY_PERM_VIEW << KEY_USR_SHIFT;
const KEY_USR_READ: u32 = KEY_PERM_READ << KEY_USR_SHIFT;
const KEY_USR_WRITE: u32 = KEY_PERM_WRITE << KEY_USR_SHIFT;
const KEY_USR_SEARCH: u32 = KEY_PERM_SEARCH << KEY_USR_SHIFT;
const KEY_USR_LINK: u32 = KEY_PERM_LINK << KEY_USR_SHIFT;
const KEY_USR_ALL: u32 = KEY_PERM_ALL << KEY_USR_SHIFT;
const KEY_VALID_PERM_MASK: u32 = 0x3f3f_3f3f;

/// 默认普通密钥权限：Possessor 全权（按类型裁剪 read/write），Owner 可 VIEW。
const DEFAULT_USER_KEY_PERM: u32 = KEY_POS_ALL | KEY_USR_VIEW;
/// 默认 logon 密钥权限：不可 READ。
const DEFAULT_LOGON_KEY_PERM: u32 =
    ((KEY_PERM_ALL & !KEY_PERM_READ) << KEY_POS_SHIFT) | KEY_USR_VIEW;
/// 默认新建密钥环权限：Possessor 全权 + Owner 全权。
const DEFAULT_KEYRING_PERM: u32 = KEY_POS_ALL | KEY_USR_ALL;
/// 默认用户/用户会话密钥环权限：Possessor 全权 + Owner 除 SETATTR 外权限。
const DEFAULT_USER_KEYRING_PERM: u32 =
    KEY_POS_ALL | KEY_USR_VIEW | KEY_USR_READ | KEY_USR_WRITE | KEY_USR_SEARCH | KEY_USR_LINK;

// ---------- KEYCTL 命令编号 ----------
const KEYCTL_GET_KEYRING_ID: usize = 0;
const KEYCTL_JOIN_SESSION_KEYRING: usize = 1;
const KEYCTL_UPDATE: usize = 2;
const KEYCTL_REVOKE: usize = 3;
const KEYCTL_CHOWN: usize = 4;
const KEYCTL_SETPERM: usize = 5;
const KEYCTL_DESCRIBE: usize = 6;
const KEYCTL_CLEAR: usize = 7;
const KEYCTL_LINK: usize = 8;
const KEYCTL_UNLINK: usize = 9;
const KEYCTL_SEARCH: usize = 10;
const KEYCTL_READ: usize = 11;
const KEYCTL_INSTANTIATE: usize = 12;
const KEYCTL_NEGATE: usize = 13;
const KEYCTL_SET_REQKEY_KEYRING: usize = 14;
const KEYCTL_SET_TIMEOUT: usize = 15;
const KEYCTL_ASSUME_AUTHORITY: usize = 16;
const KEYCTL_GET_SECURITY: usize = 17;
const KEYCTL_SESSION_TO_PARENT: usize = 18;
const KEYCTL_REJECT: usize = 19;
const KEYCTL_INSTANTIATE_IOV: usize = 20;
const KEYCTL_INVALIDATE: usize = 21;
const KEYCTL_GET_PERSISTENT: usize = 22;
const KEYCTL_RESTRICT_KEYRING: usize = 29;
const KEYCTL_MOVE: usize = 30;
const KEYCTL_CAPABILITIES: usize = 31;

const KEYCTL_MOVE_EXCL: usize = 0x0000_0001;
const KEYRING_MAX_DEPTH: usize = 6;
const MAX_TYPE_LEN: usize = 31;
const MAX_DESC_LEN: usize = 4095;
const USER_PAYLOAD_MAX: usize = 32_767;
const BIG_KEY_PAYLOAD_MAX: usize = (1 << 20) - 1;

// ---------- /proc/sys/kernel/keys/* 配额参数 ----------
static SYSCTL_MAXKEYS: AtomicUsize = AtomicUsize::new(200);
static SYSCTL_MAXBYTES: AtomicUsize = AtomicUsize::new(20_000);
static SYSCTL_ROOT_MAXKEYS: AtomicUsize = AtomicUsize::new(1_000_000);
static SYSCTL_ROOT_MAXBYTES: AtomicUsize = AtomicUsize::new(25_000_000);
static SYSCTL_GC_DELAY: AtomicUsize = AtomicUsize::new(300);

/// `/proc/sys/kernel/keys/*` 可读写运行期参数枚举。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeySysctl {
    MaxKeys,
    MaxBytes,
    RootMaxKeys,
    RootMaxBytes,
    GcDelay,
}

impl KeySysctl {
    pub(crate) fn from_path(path: &str) -> Option<Self> {
        match path {
            "/proc/sys/kernel/keys/maxkeys" => Some(Self::MaxKeys),
            "/proc/sys/kernel/keys/maxbytes" => Some(Self::MaxBytes),
            "/proc/sys/kernel/keys/root_maxkeys" => Some(Self::RootMaxKeys),
            "/proc/sys/kernel/keys/root_maxbytes" => Some(Self::RootMaxBytes),
            "/proc/sys/kernel/keys/gc_delay" => Some(Self::GcDelay),
            _ => None,
        }
    }
}

pub(crate) fn read_sysctl(field: KeySysctl) -> usize {
    match field {
        KeySysctl::MaxKeys => SYSCTL_MAXKEYS.load(Ordering::Relaxed),
        KeySysctl::MaxBytes => SYSCTL_MAXBYTES.load(Ordering::Relaxed),
        KeySysctl::RootMaxKeys => SYSCTL_ROOT_MAXKEYS.load(Ordering::Relaxed),
        KeySysctl::RootMaxBytes => SYSCTL_ROOT_MAXBYTES.load(Ordering::Relaxed),
        KeySysctl::GcDelay => SYSCTL_GC_DELAY.load(Ordering::Relaxed),
    }
}

pub(crate) fn write_sysctl(field: KeySysctl, val: usize) -> Result<(), Errno> {
    if val > i32::MAX as usize {
        return Err(Errno::Invalid);
    }
    match field {
        KeySysctl::MaxKeys => SYSCTL_MAXKEYS.store(val, Ordering::Relaxed),
        KeySysctl::MaxBytes => SYSCTL_MAXBYTES.store(val, Ordering::Relaxed),
        KeySysctl::RootMaxKeys => SYSCTL_ROOT_MAXKEYS.store(val, Ordering::Relaxed),
        KeySysctl::RootMaxBytes => SYSCTL_ROOT_MAXBYTES.store(val, Ordering::Relaxed),
        KeySysctl::GcDelay => SYSCTL_GC_DELAY.store(val, Ordering::Relaxed),
    }
    Ok(())
}

/// 进程级密钥环槽（16 字节标量，零堆分配）。
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcessKeyrings {
    pub process_keyring: i32,
    pub session_keyring: i32,
    pub auth_key: i32,
    pub reqkey_defl: u8,
}

/// 进程/线程在一次系统调用期间持有的密钥环上下文快照。
#[derive(Clone, Copy)]
struct CallerRings {
    thread: i32,
    process: i32,
    session: i32,
    auth: i32,
    reqkey_defl: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyKind {
    Keyring,
    User,
    Logon,
    BigKey,
    DnsResolver,
    Encrypted,
    Asymmetric,
    RequestKeyAuth,
}

impl KeyKind {
    fn from_name(name: &str) -> Result<Self, Errno> {
        if name.is_empty() || name.len() > MAX_TYPE_LEN {
            return Err(Errno::Invalid);
        }
        if name.starts_with('.') {
            return Err(Errno::Perm);
        }
        match name {
            "keyring" => Ok(Self::Keyring),
            "user" => Ok(Self::User),
            "logon" => Ok(Self::Logon),
            "big_key" => Ok(Self::BigKey),
            "dns_resolver" => Ok(Self::DnsResolver),
            "encrypted" => Ok(Self::Encrypted),
            "asymmetric" => Ok(Self::Asymmetric),
            _ => Err(Errno::NoDevice),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Keyring => "keyring",
            Self::User => "user",
            Self::Logon => "logon",
            Self::BigKey => "big_key",
            Self::DnsResolver => "dns_resolver",
            Self::Encrypted => "encrypted",
            Self::Asymmetric => "asymmetric",
            Self::RequestKeyAuth => ".request_key_auth",
        }
    }

    fn default_perm(self) -> u32 {
        match self {
            Self::Keyring => DEFAULT_KEYRING_PERM,
            Self::User | Self::BigKey | Self::DnsResolver | Self::Encrypted => {
                DEFAULT_USER_KEY_PERM
            }
            Self::Logon | Self::Asymmetric => DEFAULT_LOGON_KEY_PERM,
            Self::RequestKeyAuth => DEFAULT_USER_KEY_PERM,
        }
    }
}

enum KeyPayload {
    Keyring {
        links: Vec<i32>,
        restrict_all: bool,
    },
    Data(Vec<u8>),
    Encrypted(Box<types::EncryptedKeyData>),
    /// X.509 DER 证书指纹摘要（asymmetric 密钥类型）。
    Asymmetric([u8; 32]),
    /// 请求密钥授权令牌（`.request_key_auth` 内部类型）。
    AuthKey {
        target_key: i32,
        callout_info: Vec<u8>,
    },
    /// 负向实例化密钥（request_key 带 callout_info 找不到且无用户态助手时按规范写入）。
    Negative(Errno),
}

struct KeyEntry {
    serial: i32,
    kind: KeyKind,
    description: String,
    uid: u32,
    gid: u32,
    perm: u32,
    expiry: Option<Duration>,
    revoked: bool,
    invalidated: bool,
    quota_bytes: usize,
    refcount: usize,
    payload: KeyPayload,
}

impl KeyEntry {
    fn is_expired(&self, now: Duration) -> bool {
        self.expiry.is_some_and(|t| now >= t)
    }

    fn validate(&self, now: Duration) -> Result<(), Errno> {
        if self.invalidated {
            return Err(Errno::NoKey);
        }
        if self.revoked {
            return Err(Errno::KeyRevoked);
        }
        if self.is_expired(now) {
            return Err(Errno::KeyExpired);
        }
        Ok(())
    }
}

#[derive(Default)]
struct UserQuota {
    keys: usize,
    bytes: usize,
}

struct KeyringStore {
    next_serial: i32,
    keys: BTreeMap<i32, KeyEntry>,
    /// 仅索引存活的密钥环 serial，避免祖先深度、失效清理与同名会话查找扫全表。
    keyring_ids: Vec<i32>,
    /// 仅索引存活的 `.request_key_auth` 授权密钥 serial（常规路径为空，O(1) 跳过）。
    auth_key_ids: Vec<i32>,
    user_keyrings: BTreeMap<u32, i32>,
    user_session_keyrings: BTreeMap<u32, i32>,
    persistent_keyrings: BTreeMap<u32, i32>,
    quotas: BTreeMap<u32, UserQuota>,
}

impl KeyringStore {
    const fn new() -> Self {
        Self {
            next_serial: 1,
            keys: BTreeMap::new(),
            keyring_ids: Vec::new(),
            auth_key_ids: Vec::new(),
            user_keyrings: BTreeMap::new(),
            user_session_keyrings: BTreeMap::new(),
            persistent_keyrings: BTreeMap::new(),
            quotas: BTreeMap::new(),
        }
    }

    fn quota_limits(uid: u32) -> (usize, usize) {
        if uid == 0 {
            (
                SYSCTL_ROOT_MAXKEYS.load(Ordering::Relaxed),
                SYSCTL_ROOT_MAXBYTES.load(Ordering::Relaxed),
            )
        } else {
            (
                SYSCTL_MAXKEYS.load(Ordering::Relaxed),
                SYSCTL_MAXBYTES.load(Ordering::Relaxed),
            )
        }
    }

    /// 回收已过期且失去外部引用的键及过期的持久化密钥环，避免配额虚高。
    fn gc_expired(&mut self, now: Duration) {
        // 清理已过期/已失效的持久化密钥环槽位
        let dead_persist: Vec<(u32, i32)> = self
            .persistent_keyrings
            .iter()
            .filter_map(|(&uid, &ser)| {
                let expired = self
                    .keys
                    .get(&ser)
                    .is_none_or(|k| k.invalidated || k.revoked || k.is_expired(now));
                expired.then_some((uid, ser))
            })
            .collect();
        for (uid, ser) in dead_persist {
            self.persistent_keyrings.remove(&uid);
            self.dec_ref(ser);
        }
    }

    fn check_and_charge_quota(
        &mut self,
        uid: u32,
        add_keys: usize,
        add_bytes: usize,
        now: Duration,
    ) -> Result<(), Errno> {
        let (max_keys, max_bytes) = Self::quota_limits(uid);
        let current = self.quotas.get(&uid);
        let cur_keys = current.map_or(0, |q| q.keys);
        let cur_bytes = current.map_or(0, |q| q.bytes);
        if cur_keys.saturating_add(add_keys) > max_keys
            || cur_bytes.saturating_add(add_bytes) > max_bytes
        {
            self.gc_expired(now);
            let current = self.quotas.get(&uid);
            let cur_keys = current.map_or(0, |q| q.keys);
            let cur_bytes = current.map_or(0, |q| q.bytes);
            if cur_keys.saturating_add(add_keys) > max_keys
                || cur_bytes.saturating_add(add_bytes) > max_bytes
            {
                return Err(Errno::DQuot);
            }
        }
        let q = self.quotas.entry(uid).or_default();
        q.keys = q.keys.saturating_add(add_keys);
        q.bytes = q.bytes.saturating_add(add_bytes);
        Ok(())
    }

    fn refund_quota(&mut self, uid: u32, sub_keys: usize, sub_bytes: usize) {
        if let Some(q) = self.quotas.get_mut(&uid) {
            q.keys = q.keys.saturating_sub(sub_keys);
            q.bytes = q.bytes.saturating_sub(sub_bytes);
            if q.keys == 0 && q.bytes == 0 {
                self.quotas.remove(&uid);
            }
        }
    }

    fn alloc_serial(&mut self) -> Result<i32, Errno> {
        for _ in 0..65536 {
            let s = self.next_serial;
            self.next_serial = if s == i32::MAX { 1 } else { s + 1 };
            if s > 0 && !self.keys.contains_key(&s) {
                return Ok(s);
            }
        }
        Err(Errno::NoMem)
    }

    #[allow(clippy::too_many_arguments)]
    fn create_key(
        &mut self,
        kind: KeyKind,
        description: String,
        uid: u32,
        gid: u32,
        perm: u32,
        payload: KeyPayload,
        charge_quota: bool,
        now: Duration,
    ) -> Result<i32, Errno> {
        let payload_len = match &payload {
            KeyPayload::Keyring { .. } | KeyPayload::Negative(_) => 0,
            KeyPayload::Data(v) => v.len(),
            KeyPayload::Encrypted(enc) => enc.exported.len(),
            KeyPayload::Asymmetric(fp) => fp.len(),
            KeyPayload::AuthKey { callout_info, .. } => callout_info.len(),
        };
        let quota_bytes = description
            .len()
            .saturating_add(1)
            .saturating_add(payload_len);
        if charge_quota {
            self.check_and_charge_quota(uid, 1, quota_bytes, now)?;
        }
        let serial = match self.alloc_serial() {
            Ok(s) => s,
            Err(e) => {
                if charge_quota {
                    self.refund_quota(uid, 1, quota_bytes);
                }
                return Err(e);
            }
        };
        if kind == KeyKind::Keyring && self.keyring_ids.try_reserve(1).is_err() {
            if charge_quota {
                self.refund_quota(uid, 1, quota_bytes);
            }
            return Err(Errno::NoMem);
        }
        if kind == KeyKind::RequestKeyAuth && self.auth_key_ids.try_reserve(1).is_err() {
            if charge_quota {
                self.refund_quota(uid, 1, quota_bytes);
            }
            return Err(Errno::NoMem);
        }
        self.keys.insert(
            serial,
            KeyEntry {
                serial,
                kind,
                description,
                uid,
                gid,
                perm,
                expiry: None,
                revoked: false,
                invalidated: false,
                quota_bytes: if charge_quota { quota_bytes } else { 0 },
                refcount: 1,
                payload,
            },
        );
        if kind == KeyKind::Keyring {
            self.keyring_ids.push(serial);
        } else if kind == KeyKind::RequestKeyAuth {
            self.auth_key_ids.push(serial);
        }
        Ok(serial)
    }

    fn inc_ref(&mut self, serial: i32) {
        if let Some(k) = self.keys.get_mut(&serial) {
            k.refcount = k.refcount.saturating_add(1);
        }
    }

    fn dec_ref(&mut self, serial: i32) {
        let mut stack = Vec::new();
        if stack.try_reserve(1).is_err() {
            return;
        }
        stack.push(serial);
        while let Some(cur) = stack.pop() {
            let remove = if let Some(k) = self.keys.get_mut(&cur) {
                k.refcount = k.refcount.saturating_sub(1);
                k.refcount == 0
            } else {
                false
            };
            if remove {
                if let Some(entry) = self.keys.remove(&cur) {
                    if entry.kind == KeyKind::Keyring {
                        if let Some(pos) = self.keyring_ids.iter().position(|&id| id == cur) {
                            self.keyring_ids.swap_remove(pos);
                        }
                    } else if entry.kind == KeyKind::RequestKeyAuth {
                        if let Some(pos) = self.auth_key_ids.iter().position(|&id| id == cur) {
                            self.auth_key_ids.swap_remove(pos);
                        }
                    }
                    if entry.quota_bytes > 0 {
                        self.refund_quota(entry.uid, 1, entry.quota_bytes);
                    }
                    if let KeyPayload::Keyring { links, .. } = entry.payload {
                        for child in links {
                            if stack.try_reserve(1).is_ok() {
                                stack.push(child);
                            }
                        }
                    }
                }
            }
        }
    }

    /// 确保 uid 对应的 `_uid.<uid>` 与 `_uid_ses.<uid>` 存在（并将前者链接到后者）。
    fn ensure_user_keyrings(
        &mut self,
        uid: u32,
        gid: u32,
        now: Duration,
    ) -> Result<(i32, i32), Errno> {
        let existing_u = self
            .user_keyrings
            .get(&uid)
            .copied()
            .filter(|id| self.keys.get(id).is_some_and(|k| !k.invalidated));
        let existing_s = self
            .user_session_keyrings
            .get(&uid)
            .copied()
            .filter(|id| self.keys.get(id).is_some_and(|k| !k.invalidated));
        if let (Some(u), Some(s)) = (existing_u, existing_s) {
            return Ok((u, s));
        }

        let u_id = match existing_u {
            Some(id) => id,
            None => {
                let mut desc = String::new();
                desc.try_reserve(24).map_err(|_| Errno::NoMem)?;
                let _ = write!(desc, "_uid.{}", uid);
                let id = self.create_key(
                    KeyKind::Keyring,
                    desc,
                    uid,
                    gid,
                    DEFAULT_USER_KEYRING_PERM,
                    KeyPayload::Keyring {
                        links: Vec::new(),
                        restrict_all: false,
                    },
                    true,
                    now,
                )?;
                self.user_keyrings.insert(uid, id);
                id
            }
        };

        let s_id = match existing_s {
            Some(id) => id,
            None => {
                let mut desc = String::new();
                desc.try_reserve(28).map_err(|_| Errno::NoMem)?;
                let _ = write!(desc, "_uid_ses.{}", uid);
                let mut links = Vec::new();
                links.try_reserve(1).map_err(|_| Errno::NoMem)?;
                links.push(u_id);
                let id = self.create_key(
                    KeyKind::Keyring,
                    desc,
                    uid,
                    gid,
                    DEFAULT_USER_KEYRING_PERM,
                    KeyPayload::Keyring {
                        links,
                        restrict_all: false,
                    },
                    true,
                    now,
                )?;
                self.inc_ref(u_id);
                self.user_session_keyrings.insert(uid, id);
                id
            }
        };

        Ok((u_id, s_id))
    }

    /// 检查 `target` 是否可从进程/线程的密钥环经有 SEARCH 权限的链路到达（Possessor 判定）。
    fn is_possessed(
        &self,
        target: i32,
        rings: CallerRings,
        creds: &Credentials,
        now: Duration,
    ) -> bool {
        let mut roots = [0i32; 3];
        let mut root_cnt = 0usize;
        if rings.thread > 0 {
            roots[root_cnt] = rings.thread;
            root_cnt += 1;
        }
        if rings.process > 0 {
            roots[root_cnt] = rings.process;
            root_cnt += 1;
        }
        let ses = if rings.session > 0 {
            rings.session
        } else {
            self.user_session_keyrings
                .get(&creds.fsuid)
                .copied()
                .unwrap_or(0)
        };
        if ses > 0 {
            roots[root_cnt] = ses;
            root_cnt += 1;
        }
        for &root in &roots[..root_cnt] {
            if root == target {
                return true;
            }
            if self.dfs_contains(root, target, creds, now, 0) {
                return true;
            }
        }
        false
    }

    fn dfs_contains(
        &self,
        ring_id: i32,
        target: i32,
        creds: &Credentials,
        now: Duration,
        depth: usize,
    ) -> bool {
        if depth > KEYRING_MAX_DEPTH {
            return false;
        }
        let Some(ring) = self.keys.get(&ring_id) else {
            return false;
        };
        if ring.validate(now).is_err() {
            return false;
        }
        // 在搜索链路内部，root 本身被当前进程持有，拥有 possessor SEARCH 权限
        let kperm = self.base_perm(ring, creds, true);
        if kperm & KEY_PERM_SEARCH == 0 {
            return false;
        }
        let KeyPayload::Keyring { links, .. } = &ring.payload else {
            return false;
        };
        for &child in links {
            if child == target {
                return true;
            }
            if self
                .keys
                .get(&child)
                .is_some_and(|k| k.kind == KeyKind::Keyring)
                && self.dfs_contains(child, target, creds, now, depth + 1)
            {
                return true;
            }
        }
        false
    }

    fn base_perm(&self, key: &KeyEntry, creds: &Credentials, possessed: bool) -> u32 {
        let mut mask = 0u32;
        if possessed {
            mask |= (key.perm >> KEY_POS_SHIFT) & KEY_PERM_ALL;
        }
        if creds.fsuid == key.uid {
            mask |= (key.perm >> KEY_USR_SHIFT) & KEY_PERM_ALL;
        } else if creds.fsgid == key.gid || creds.groups.contains(&key.gid) {
            mask |= (key.perm >> KEY_GRP_SHIFT) & KEY_PERM_ALL;
        } else {
            mask |= key.perm & KEY_PERM_ALL;
        }
        mask
    }

    fn check_permission(
        &self,
        serial: i32,
        need: u32,
        rings: CallerRings,
        creds: &Credentials,
        now: Duration,
        allow_partial: bool,
    ) -> Result<(), Errno> {
        let key = self.keys.get(&serial).ok_or(Errno::NoKey)?;
        if key.invalidated {
            return Err(Errno::NoKey);
        }
        if !allow_partial {
            key.validate(now)?;
        }
        if need == 0 {
            return Ok(());
        }
        let possessed = self.is_possessed(serial, rings, creds, now);
        let kperm = self.base_perm(key, creds, possessed);
        if (kperm & need) == need {
            Ok(())
        } else {
            Err(Errno::Access)
        }
    }

    /// 检查把 `child` 链接到 `parent` 是否成环或超出最大嵌套深度。
    fn check_link_cycle_and_depth(&self, parent: i32, child: i32) -> Result<(), Errno> {
        if parent == child {
            return Err(Errno::DeadLk);
        }
        let Some(child_entry) = self.keys.get(&child) else {
            return Err(Errno::NoKey);
        };
        if child_entry.kind != KeyKind::Keyring {
            return Ok(());
        }
        // 检查 child 子树中是否已包含 parent（成环 -> EDEADLK）及子树高度
        let child_height = self.subtree_height_and_cycle(child, parent, 0)?;
        // 检查 parent 上游深度（最多 KEYRING_MAX_DEPTH 层）
        let parent_depth = self.max_ancestor_depth(parent, 0);
        if parent_depth + 1 + child_height > KEYRING_MAX_DEPTH {
            return Err(Errno::Loop);
        }
        Ok(())
    }

    fn subtree_height_and_cycle(
        &self,
        node: i32,
        forbidden: i32,
        depth: usize,
    ) -> Result<usize, Errno> {
        if depth > KEYRING_MAX_DEPTH {
            return Err(Errno::Loop);
        }
        let Some(entry) = self.keys.get(&node) else {
            return Ok(0);
        };
        let KeyPayload::Keyring { links, .. } = &entry.payload else {
            return Ok(0);
        };
        let mut max_h = 0usize;
        for &c in links {
            if c == forbidden {
                return Err(Errno::DeadLk);
            }
            if self
                .keys
                .get(&c)
                .is_some_and(|k| k.kind == KeyKind::Keyring)
            {
                let h = self.subtree_height_and_cycle(c, forbidden, depth + 1)?;
                max_h = max_h.max(h + 1);
            }
        }
        Ok(max_h)
    }

    fn max_ancestor_depth(&self, target: i32, depth: usize) -> usize {
        if depth >= KEYRING_MAX_DEPTH {
            return depth;
        }
        let mut best = 0usize;
        for &ring_id in &self.keyring_ids {
            if let Some(entry) = self.keys.get(&ring_id) {
                if let KeyPayload::Keyring { links, .. } = &entry.payload {
                    if links.contains(&target) {
                        let d = 1 + self.max_ancestor_depth(entry.serial, depth + 1);
                        best = best.max(d);
                        if best >= KEYRING_MAX_DEPTH {
                            return best;
                        }
                    }
                }
            }
        }
        best
    }

    /// 把 `key_id` 链接到 `ring_id`；同 `(kind, description)` 的旧键会被替换。
    fn link_into_keyring(&mut self, ring_id: i32, key_id: i32, excl: bool) -> Result<(), Errno> {
        self.check_link_cycle_and_depth(ring_id, key_id)?;
        let (key_kind, key_desc) = {
            let k = self.keys.get(&key_id).ok_or(Errno::NoKey)?;
            (k.kind, k.description.clone())
        };
        // 检查目标是否为受限密钥环以及是否已存在同 serial 或同 (kind, desc) 键
        let (already_same_id, replace_id) = {
            let ring = self.keys.get(&ring_id).ok_or(Errno::NoKey)?;
            let KeyPayload::Keyring {
                links,
                restrict_all,
            } = &ring.payload
            else {
                return Err(Errno::NotDir);
            };
            if *restrict_all {
                return Err(Errno::KeyRejected);
            }
            let same = links.contains(&key_id);
            let mut replace = None;
            if !same && !key_desc.is_empty() {
                for &existing in links {
                    if let Some(ek) = self.keys.get(&existing) {
                        if ek.kind == key_kind && ek.description == key_desc {
                            replace = Some(existing);
                            break;
                        }
                    }
                }
            }
            (same, replace)
        };

        if already_same_id {
            return if excl { Err(Errno::Exists) } else { Ok(()) };
        }
        if excl && replace_id.is_some() {
            return Err(Errno::Exists);
        }

        if let Some(ring) = self.keys.get_mut(&ring_id) {
            if let KeyPayload::Keyring { links, .. } = &mut ring.payload {
                if let Some(old_id) = replace_id {
                    if let Some(pos) = links.iter().position(|&x| x == old_id) {
                        links[pos] = key_id;
                    }
                } else {
                    links.try_reserve(1).map_err(|_| Errno::NoMem)?;
                    links.push(key_id);
                }
            }
        }
        self.inc_ref(key_id);
        if let Some(old_id) = replace_id {
            self.dec_ref(old_id);
        }
        Ok(())
    }

    fn unlink_from_keyring(&mut self, ring_id: i32, key_id: i32) -> Result<(), Errno> {
        let removed = {
            let ring = self.keys.get_mut(&ring_id).ok_or(Errno::NoKey)?;
            let KeyPayload::Keyring { links, .. } = &mut ring.payload else {
                return Err(Errno::NotDir);
            };
            if let Some(pos) = links.iter().position(|&x| x == key_id) {
                links.swap_remove(pos);
                true
            } else {
                false
            }
        };
        if !removed {
            return Err(Errno::NoEntry);
        }
        self.dec_ref(key_id);
        Ok(())
    }

    /// 递归搜索密钥环树，查找首个匹配 `(kind, desc)` 且具备 SEARCH 权限的有效键。
    #[allow(clippy::too_many_arguments)]
    fn search_keyring(
        &self,
        ring_id: i32,
        kind: KeyKind,
        desc: &str,
        rings: CallerRings,
        creds: &Credentials,
        now: Duration,
        depth: usize,
        best_err: &mut Option<Errno>,
    ) -> Option<i32> {
        if depth > KEYRING_MAX_DEPTH {
            return None;
        }
        let ring = self.keys.get(&ring_id)?;
        if let Err(e) = ring.validate(now) {
            *best_err = Some(e);
            return None;
        }
        let possessed = self.is_possessed(ring_id, rings, creds, now);
        if self.base_perm(ring, creds, possessed) & KEY_PERM_SEARCH == 0 {
            if best_err.is_none() {
                *best_err = Some(Errno::Access);
            }
            return None;
        }
        let KeyPayload::Keyring { links, .. } = &ring.payload else {
            return None;
        };
        // 先检查本层直接链接
        for &child_id in links {
            let Some(child) = self.keys.get(&child_id) else {
                continue;
            };
            if child.kind == kind && child.description == desc {
                if let Err(e) = child.validate(now) {
                    *best_err = Some(e);
                    continue;
                }
                let c_poss = possessed || self.is_possessed(child_id, rings, creds, now);
                if self.base_perm(child, creds, c_poss) & KEY_PERM_SEARCH == 0 {
                    *best_err = Some(Errno::Access);
                    continue;
                }
                if let KeyPayload::Negative(err) = child.payload {
                    *best_err = Some(err);
                    continue;
                }
                return Some(child_id);
            }
        }
        // 再递归子密钥环
        for &child_id in links {
            if self
                .keys
                .get(&child_id)
                .is_some_and(|k| k.kind == KeyKind::Keyring)
            {
                if let Some(found) = self.search_keyring(
                    child_id,
                    kind,
                    desc,
                    rings,
                    creds,
                    now,
                    depth + 1,
                    best_err,
                ) {
                    return Some(found);
                }
            }
        }
        None
    }

    /// 解析特殊或正整数密钥环 ID；如需懒创建则同时更新 `rings`。
    fn resolve_id(
        &mut self,
        id: i32,
        create: bool,
        rings: &mut CallerRings,
        creds: &Credentials,
        now: Duration,
    ) -> Result<i32, Errno> {
        match id {
            KEY_SPEC_THREAD_KEYRING => {
                if rings.thread > 0 {
                    if self.keys.get(&rings.thread).is_some_and(|k| !k.invalidated) {
                        return Ok(rings.thread);
                    }
                    self.dec_ref(rings.thread);
                    rings.thread = 0;
                }
                if !create {
                    return Err(Errno::NoKey);
                }
                let mut desc = String::new();
                desc.try_reserve(4).map_err(|_| Errno::NoMem)?;
                desc.push_str("_tid");
                let ser = self.create_key(
                    KeyKind::Keyring,
                    desc,
                    creds.fsuid,
                    creds.fsgid,
                    DEFAULT_KEYRING_PERM,
                    KeyPayload::Keyring {
                        links: Vec::new(),
                        restrict_all: false,
                    },
                    true,
                    now,
                )?;
                rings.thread = ser;
                Ok(ser)
            }
            KEY_SPEC_PROCESS_KEYRING => {
                if rings.process > 0 {
                    if self
                        .keys
                        .get(&rings.process)
                        .is_some_and(|k| !k.invalidated)
                    {
                        return Ok(rings.process);
                    }
                    self.dec_ref(rings.process);
                    rings.process = 0;
                }
                if !create {
                    return Err(Errno::NoKey);
                }
                let mut desc = String::new();
                desc.try_reserve(4).map_err(|_| Errno::NoMem)?;
                desc.push_str("_pid");
                let ser = self.create_key(
                    KeyKind::Keyring,
                    desc,
                    creds.fsuid,
                    creds.fsgid,
                    DEFAULT_KEYRING_PERM,
                    KeyPayload::Keyring {
                        links: Vec::new(),
                        restrict_all: false,
                    },
                    true,
                    now,
                )?;
                rings.process = ser;
                Ok(ser)
            }
            KEY_SPEC_SESSION_KEYRING => {
                if rings.session > 0 {
                    if self
                        .keys
                        .get(&rings.session)
                        .is_some_and(|k| !k.invalidated)
                    {
                        return Ok(rings.session);
                    }
                    self.dec_ref(rings.session);
                    rings.session = 0;
                }
                let (_, u_ses) =
                    self.ensure_user_keyrings(creds.uid_for_user_ring(), creds.fsgid, now)?;
                Ok(u_ses)
            }
            KEY_SPEC_USER_KEYRING => {
                let (u_ring, _) =
                    self.ensure_user_keyrings(creds.uid_for_user_ring(), creds.fsgid, now)?;
                Ok(u_ring)
            }
            KEY_SPEC_USER_SESSION_KEYRING => {
                let (_, u_ses) =
                    self.ensure_user_keyrings(creds.uid_for_user_ring(), creds.fsgid, now)?;
                Ok(u_ses)
            }
            KEY_SPEC_GROUP_KEYRING => Err(Errno::Invalid),
            KEY_SPEC_REQKEY_AUTH_KEY => {
                if rings.auth > 0 && self.keys.get(&rings.auth).is_some_and(|k| !k.invalidated) {
                    Ok(rings.auth)
                } else {
                    Err(Errno::NoKey)
                }
            }
            KEY_SPEC_REQUESTOR_KEYRING => Err(Errno::NoKey),
            n if n <= 0 => Err(Errno::Invalid),
            pos => {
                if self.keys.get(&pos).is_some_and(|k| !k.invalidated) {
                    Ok(pos)
                } else {
                    Err(Errno::NoKey)
                }
            }
        }
    }
}

trait CredUidExt {
    fn uid_for_user_ring(&self) -> u32;
}

impl CredUidExt for Credentials {
    fn uid_for_user_ring(&self) -> u32 {
        self.fsuid
    }
}

static KEYRING_STORE: DebugMutex<KeyringStore> =
    DebugMutex::new("KEYRING_STORE", KeyringStore::new());

// ---------- 进程/线程生命周期零开销钩子 ----------

/// `fork` 时在锁外递增继承的会话密钥环引用（仅当非零时才加锁）。
pub(crate) fn inc_session_ref(session: i32) {
    if session > 0 {
        KEYRING_STORE.lock().inc_ref(session);
    }
}

/// `exec` 时在锁外释放旧线程密钥环、进程密钥环与授权密钥（全零时零锁开销）。
pub(crate) fn release_exec_rings(process_kr: i32, thread_kr: i32, auth_key: i32) {
    if process_kr > 0 || thread_kr > 0 || auth_key > 0 {
        let mut store = KEYRING_STORE.lock();
        if process_kr > 0 {
            store.dec_ref(process_kr);
        }
        if thread_kr > 0 {
            store.dec_ref(thread_kr);
        }
        if auth_key > 0 {
            store.dec_ref(auth_key);
        }
    }
}

/// 线程退出时释放线程密钥环（零值时零锁开销）。
pub(crate) fn on_thread_exit(thread_kr: i32) {
    if thread_kr > 0 {
        KEYRING_STORE.lock().dec_ref(thread_kr);
    }
}

/// 进程退出时释放进程、会话密钥环与授权密钥（全零时零锁开销）。
pub(crate) fn on_process_exit(proc_kr: ProcessKeyrings) {
    if proc_kr.process_keyring > 0 || proc_kr.session_keyring > 0 || proc_kr.auth_key > 0 {
        let mut store = KEYRING_STORE.lock();
        if proc_kr.process_keyring > 0 {
            store.dec_ref(proc_kr.process_keyring);
        }
        if proc_kr.session_keyring > 0 {
            store.dec_ref(proc_kr.session_keyring);
        }
        if proc_kr.auth_key > 0 {
            store.dec_ref(proc_kr.auth_key);
        }
    }
}

// ---------- 用户态数据读取辅助 ----------

fn read_user_cstr(space: &UserAddressSpace, ptr: usize, max_len: usize) -> Result<String, Errno> {
    if ptr == 0 {
        return Err(Errno::Fault);
    }
    user_access::read_cstr(space, ptr, max_len + 1).map_err(|e| match e {
        user_access::CStrError::Fault => Errno::Fault,
        user_access::CStrError::TooLong => Errno::Invalid,
        user_access::CStrError::NoMem => Errno::NoMem,
        user_access::CStrError::InvalidUtf8 => Errno::Invalid,
    })
}

fn read_user_payload(
    space: &UserAddressSpace,
    ptr: usize,
    plen: usize,
) -> Result<Option<Vec<u8>>, Errno> {
    if plen > BIG_KEY_PAYLOAD_MAX {
        return Err(Errno::Invalid);
    }
    if plen > 0 {
        if ptr == 0 {
            return Err(Errno::Fault);
        }
        let mut buf = Vec::new();
        buf.try_reserve_exact(plen).map_err(|_| Errno::NoMem)?;
        buf.resize(plen, 0);
        user_access::copy_from_user(space, ptr, &mut buf).map_err(|_| Errno::Fault)?;
        return Ok(Some(buf));
    }
    if ptr == 0 {
        return Ok(None);
    }
    Ok(Some(Vec::new()))
}

fn validate_key_args(
    kind: KeyKind,
    desc: &str,
    payload: Option<Vec<u8>>,
    plen: usize,
) -> Result<KeyPayload, Errno> {
    match kind {
        KeyKind::Keyring => {
            if desc.starts_with('.') {
                return Err(Errno::Perm);
            }
            if plen != 0 || payload.as_deref().is_some_and(|p| !p.is_empty()) {
                return Err(Errno::Invalid);
            }
            Ok(KeyPayload::Keyring {
                links: Vec::new(),
                restrict_all: false,
            })
        }
        KeyKind::User => {
            if desc.is_empty() {
                return Err(Errno::Invalid);
            }
            let Some(data) = payload else {
                return Err(Errno::Invalid);
            };
            if plen == 0 || plen > USER_PAYLOAD_MAX {
                return Err(Errno::Invalid);
            }
            Ok(KeyPayload::Data(data))
        }
        KeyKind::Logon => {
            if desc.is_empty() {
                return Err(Errno::Invalid);
            }
            // logon 描述符必须包含非空前缀 + ':'
            let Some(colon) = desc.find(':') else {
                return Err(Errno::Invalid);
            };
            if colon == 0 {
                return Err(Errno::Invalid);
            }
            let Some(data) = payload else {
                return Err(Errno::Invalid);
            };
            if plen == 0 || plen > USER_PAYLOAD_MAX {
                return Err(Errno::Invalid);
            }
            Ok(KeyPayload::Data(data))
        }
        KeyKind::BigKey => {
            if desc.is_empty() {
                return Err(Errno::Invalid);
            }
            if plen > BIG_KEY_PAYLOAD_MAX {
                return Err(Errno::Invalid);
            }
            if plen > 0 && payload.is_none() {
                return Err(Errno::Invalid);
            }
            Ok(KeyPayload::Data(payload.unwrap_or_default()))
        }
        KeyKind::DnsResolver => {
            if desc.is_empty() {
                return Err(Errno::Invalid);
            }
            let Some(data) = payload else {
                return Err(Errno::Invalid);
            };
            match types::parse_dns_resolver(data)? {
                types::DnsParsed::Positive(v) => Ok(KeyPayload::Data(v)),
                types::DnsParsed::Negative(err) => Ok(KeyPayload::Negative(err)),
            }
        }
        KeyKind::Asymmetric => {
            let Some(data) = payload else {
                return Err(Errno::Invalid);
            };
            if plen == 0 {
                return Err(Errno::Invalid);
            }
            let fp = types::parse_x509_der(&data)?;
            Ok(KeyPayload::Asymmetric(fp))
        }
        KeyKind::Encrypted | KeyKind::RequestKeyAuth => Err(Errno::Invalid),
    }
}

/// 从 `REGISTRY` 读取调用线程的凭证与密钥环槽（短锁快照，不嵌套 `KEYRING_STORE`）。
fn snapshot_caller(pid: Pid) -> Result<(Credentials, CallerRings), Errno> {
    let reg = REGISTRY.lock();
    let rec = reg.group(pid).ok_or(Errno::NoProcess)?;
    let creds = rec.creds.try_clone().map_err(|_| Errno::NoMem)?;
    let thread_kr = reg.thread(pid).map_or(0, |t| t.thread_keyring);
    let rings = CallerRings {
        thread: thread_kr,
        process: rec.keyring.process_keyring,
        session: rec.keyring.session_keyring,
        auth: rec.keyring.auth_key,
        reqkey_defl: rec.keyring.reqkey_defl,
    };
    Ok((creds, rings))
}

/// 仅当密钥环槽发生变化时回写 `REGISTRY`（无变化时零锁开销）。
fn commit_caller_rings(pid: Pid, old: CallerRings, new: CallerRings) {
    if old.thread == new.thread
        && old.process == new.process
        && old.session == new.session
        && old.auth == new.auth
        && old.reqkey_defl == new.reqkey_defl
    {
        return;
    }
    let mut reg = REGISTRY.lock();
    if let Some(rec) = reg.group_mut(pid) {
        rec.keyring.process_keyring = new.process;
        rec.keyring.session_keyring = new.session;
        rec.keyring.auth_key = new.auth;
        rec.keyring.reqkey_defl = new.reqkey_defl;
    }
    if let Some(th) = reg.thread_mut(pid) {
        th.thread_keyring = new.thread;
    }
}

fn with_caller_space<T, F>(pid: Pid, f: F) -> Result<T, Errno>
where
    F: FnOnce(&UserAddressSpace) -> Result<T, Errno>,
{
    let reg = REGISTRY.lock();
    let rec = reg.group(pid).ok_or(Errno::NoProcess)?;
    let space = rec.space.as_ref().ok_or(Errno::Fault)?.as_space();
    f(&space)
}

// ---------- 系统调用入口 ----------

/// `add_key(217)`: `(type, description, payload, plen, keyring)`
pub(crate) fn sys_add_key(pid: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    let type_ptr = args[0];
    let desc_ptr = args[1];
    let payload_ptr = args[2];
    let plen = args[3];
    let ringid = args[4] as u32 as i32;

    let (type_name, desc, payload_opt) = with_caller_space(pid, |space| {
        let t = read_user_cstr(space, type_ptr, MAX_TYPE_LEN)?;
        let d = if desc_ptr == 0 {
            None
        } else {
            Some(read_user_cstr(space, desc_ptr, MAX_DESC_LEN)?)
        };
        let p = read_user_payload(space, payload_ptr, plen)?;
        Ok((t, d, p))
    })?;

    let kind = KeyKind::from_name(&type_name)?;
    let desc = match desc {
        Some(s) => s,
        None if matches!(kind, KeyKind::Keyring | KeyKind::Asymmetric) => String::new(),
        None => return Err(Errno::Invalid),
    };
    let encrypted_cmd = if kind == KeyKind::Encrypted {
        if desc.is_empty() {
            return Err(Errno::Invalid);
        }
        let Some(raw) = payload_opt.as_deref() else {
            return Err(Errno::Invalid);
        };
        if raw.is_empty() {
            return Err(Errno::Invalid);
        }
        Some(types::parse_encrypted_add(raw)?)
    } else {
        None
    };
    let mut prebuilt_payload = if kind == KeyKind::Encrypted {
        None
    } else {
        Some(validate_key_args(kind, &desc, payload_opt, plen)?)
    };

    let (creds, old_rings) = snapshot_caller(pid)?;
    let mut rings = old_rings;
    let now = crate::time::monotonic();

    let res = {
        let mut store = KEYRING_STORE.lock();
        let target_ring = store.resolve_id(ringid, true, &mut rings, &creds, now)?;
        store.check_permission(target_ring, KEY_PERM_WRITE, rings, &creds, now, false)?;
        let is_ring = store
            .keys
            .get(&target_ring)
            .is_some_and(|k| k.kind == KeyKind::Keyring);
        if !is_ring {
            return Err(Errno::NotDir);
        }

        let payload = if let Some(cmd) = encrypted_cmd {
            build_encrypted_payload(&mut store, cmd, rings, &creds, now)?
        } else {
            prebuilt_payload.take().ok_or(Errno::Invalid)?
        };

        // 仅 user / logon / big_key 在目标环已有同 (kind, desc) 时原地更新
        let supports_inplace = matches!(kind, KeyKind::User | KeyKind::Logon | KeyKind::BigKey);
        let existing_updatable = if supports_inplace && !desc.is_empty() {
            store.keys.get(&target_ring).and_then(|r| {
                let KeyPayload::Keyring { links, .. } = &r.payload else {
                    return None;
                };
                links.iter().copied().find(|&cid| {
                    store.keys.get(&cid).is_some_and(|ck| {
                        ck.kind == kind && ck.description == desc && ck.validate(now).is_ok()
                    })
                })
            })
        } else {
            None
        };

        if let Some(exist_id) = existing_updatable {
            store.check_permission(exist_id, KEY_PERM_WRITE, rings, &creds, now, false)?;
            let new_data = match payload {
                KeyPayload::Data(v) => v,
                _ => return Err(Errno::Invalid),
            };
            let (owner_uid, old_qbytes, desc_len) = {
                let k = store.keys.get(&exist_id).ok_or(Errno::NoKey)?;
                (k.uid, k.quota_bytes, k.description.len())
            };
            let new_qbytes = desc_len.saturating_add(1).saturating_add(new_data.len());
            match new_qbytes.cmp(&old_qbytes) {
                core::cmp::Ordering::Greater => {
                    store.check_and_charge_quota(owner_uid, 0, new_qbytes - old_qbytes, now)?;
                }
                core::cmp::Ordering::Less => {
                    store.refund_quota(owner_uid, 0, old_qbytes - new_qbytes);
                }
                core::cmp::Ordering::Equal => {}
            }
            if let Some(k) = store.keys.get_mut(&exist_id) {
                k.payload = KeyPayload::Data(new_data);
                k.quota_bytes = new_qbytes;
            }
            Ok(exist_id as u32 as usize)
        } else {
            let new_id = store.create_key(
                kind,
                desc,
                creds.fsuid,
                creds.fsgid,
                kind.default_perm(),
                payload,
                true,
                now,
            )?;
            if let Err(e) = store.link_into_keyring(target_ring, new_id, false) {
                store.dec_ref(new_id);
                return Err(e);
            }
            // 释放创建时的临时引用，交由目标密钥环持有
            store.dec_ref(new_id);
            Ok(new_id as u32 as usize)
        }
    };

    commit_caller_rings(pid, old_rings, rings);
    res
}

/// `request_key(218)`: `(type, description, callout_info, dest_keyring)`
pub(crate) fn sys_request_key(pid: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    let type_ptr = args[0];
    let desc_ptr = args[1];
    let callout_ptr = args[2];
    let dest_ringid = args[3] as u32 as i32;

    let (type_name, desc, callout) = with_caller_space(pid, |space| {
        let t = read_user_cstr(space, type_ptr, MAX_TYPE_LEN)?;
        let d = read_user_cstr(space, desc_ptr, MAX_DESC_LEN)?;
        let c = if callout_ptr == 0 {
            None
        } else {
            Some(read_user_cstr(space, callout_ptr, MAX_DESC_LEN)?)
        };
        Ok((t, d, c))
    })?;

    if type_name.is_empty() || type_name.len() > MAX_TYPE_LEN || desc.is_empty() {
        return Err(Errno::Invalid);
    }
    if type_name.starts_with('.') {
        return Err(Errno::Perm);
    }
    let kind = match KeyKind::from_name(&type_name) {
        Ok(k) => k,
        Err(Errno::NoDevice) => return Err(Errno::NoKey),
        Err(e) => return Err(e),
    };

    let (creds, old_rings) = snapshot_caller(pid)?;
    let mut rings = old_rings;
    let now = crate::time::monotonic();

    let res = {
        let mut store = KEYRING_STORE.lock();
        // 先校验显式 dest_keyring（若非零）
        let dest_resolved = if dest_ringid != 0 {
            let d = store.resolve_id(dest_ringid, true, &mut rings, &creds, now)?;
            store.check_permission(d, KEY_PERM_WRITE, rings, &creds, now, false)?;
            if !store
                .keys
                .get(&d)
                .is_some_and(|k| k.kind == KeyKind::Keyring)
            {
                return Err(Errno::NotDir);
            }
            Some(d)
        } else {
            None
        };

        // 按 thread -> process -> session(or user_session) 顺序搜索
        let ses = if rings.session > 0 {
            rings.session
        } else {
            store
                .ensure_user_keyrings(creds.fsuid, creds.fsgid, now)
                .map(|(_, s)| s)
                .unwrap_or(0)
        };
        let search_roots = [rings.thread, rings.process, ses];
        let mut best_err: Option<Errno> = None;
        let mut found = None;
        for &root in &search_roots {
            if root > 0 {
                if let Some(id) =
                    store.search_keyring(root, kind, &desc, rings, &creds, now, 0, &mut best_err)
                {
                    found = Some(id);
                    break;
                }
            }
        }
        match found {
            Some(key_id) => {
                if let Some(dest) = dest_resolved {
                    store.check_permission(key_id, KEY_PERM_LINK, rings, &creds, now, false)?;
                    store.link_into_keyring(dest, key_id, false)?;
                }
                Ok(key_id as u32 as usize)
            }
            None => {
                if callout.is_some() && best_err.is_none() {
                    // 未命中且带有 callout_info：按规范定位默认/指定目标密钥环并校验 WRITE 权限，
                    // 无用户态 upcall 助手时写入带超时的负向密钥并返回 ENOKEY。
                    let target_ring = match dest_resolved {
                        Some(d) => d,
                        None => {
                            let spec = match rings.reqkey_defl {
                                1 => KEY_SPEC_THREAD_KEYRING,
                                2 => KEY_SPEC_PROCESS_KEYRING,
                                3 => KEY_SPEC_SESSION_KEYRING,
                                4 => KEY_SPEC_USER_KEYRING,
                                5 => KEY_SPEC_USER_SESSION_KEYRING,
                                _ => {
                                    if rings.thread > 0 {
                                        KEY_SPEC_THREAD_KEYRING
                                    } else if rings.process > 0 {
                                        KEY_SPEC_PROCESS_KEYRING
                                    } else {
                                        KEY_SPEC_SESSION_KEYRING
                                    }
                                }
                            };
                            let d = store.resolve_id(spec, true, &mut rings, &creds, now)?;
                            store.check_permission(d, KEY_PERM_WRITE, rings, &creds, now, false)?;
                            d
                        }
                    };
                    if let Ok(neg_id) = store.create_key(
                        kind,
                        desc,
                        creds.fsuid,
                        creds.fsgid,
                        kind.default_perm(),
                        KeyPayload::Negative(Errno::NoKey),
                        true,
                        now,
                    ) {
                        if let Some(k) = store.keys.get_mut(&neg_id) {
                            k.expiry = Some(now.saturating_add(Duration::from_secs(60)));
                        }
                        // 无用户态 /sbin/request-key 回调进程：构造临时授权令牌并即刻撤销回收
                        if let Some(co) = callout {
                            if let Ok(auth_id) = store.create_key(
                                KeyKind::RequestKeyAuth,
                                String::new(),
                                creds.fsuid,
                                creds.fsgid,
                                KeyKind::RequestKeyAuth.default_perm(),
                                KeyPayload::AuthKey {
                                    target_key: neg_id,
                                    callout_info: co.into_bytes(),
                                },
                                false,
                                now,
                            ) {
                                store.dec_ref(auth_id);
                            }
                        }
                        let _ = store.link_into_keyring(target_ring, neg_id, false);
                        store.dec_ref(neg_id);
                    }
                    Err(Errno::NoKey)
                } else {
                    Err(best_err.unwrap_or(Errno::NoKey))
                }
            }
        }
    };

    commit_caller_rings(pid, old_rings, rings);
    res
}

/// `keyctl(219)`: `(cmd, arg2, arg3, arg4, arg5)`
pub(crate) fn sys_keyctl(pid: Pid, args: [usize; 6]) -> Result<usize, Errno> {
    let cmd = args[0] as u32 as usize;
    match cmd {
        KEYCTL_GET_KEYRING_ID => keyctl_get_keyring_id(pid, args[1] as u32 as i32, args[2] != 0),
        KEYCTL_JOIN_SESSION_KEYRING => keyctl_join_session_keyring(pid, args[1]),
        KEYCTL_UPDATE => keyctl_update(pid, args[1] as u32 as i32, args[2], args[3]),
        KEYCTL_REVOKE => keyctl_revoke(pid, args[1] as u32 as i32),
        KEYCTL_CHOWN => keyctl_chown(pid, args[1] as u32 as i32, args[2] as u32, args[3] as u32),
        KEYCTL_SETPERM => keyctl_setperm(pid, args[1] as u32 as i32, args[2] as u32),
        KEYCTL_DESCRIBE => keyctl_describe(pid, args[1] as u32 as i32, args[2], args[3]),
        KEYCTL_CLEAR => keyctl_clear(pid, args[1] as u32 as i32),
        KEYCTL_LINK => keyctl_link(pid, args[1] as u32 as i32, args[2] as u32 as i32),
        KEYCTL_UNLINK => keyctl_unlink(pid, args[1] as u32 as i32, args[2] as u32 as i32),
        KEYCTL_SEARCH => keyctl_search(
            pid,
            args[1] as u32 as i32,
            args[2],
            args[3],
            args[4] as u32 as i32,
        ),
        KEYCTL_READ => keyctl_read(pid, args[1] as u32 as i32, args[2], args[3]),
        KEYCTL_INSTANTIATE => keyctl_instantiate(
            pid,
            args[1] as u32 as i32,
            args[2],
            args[3],
            args[4] as u32 as i32,
        ),
        KEYCTL_NEGATE => keyctl_negate_or_reject(
            pid,
            args[1] as u32 as i32,
            args[2] as u32,
            Errno::NoKey,
            args[3] as u32 as i32,
        ),
        KEYCTL_REJECT => keyctl_reject(
            pid,
            args[1] as u32 as i32,
            args[2] as u32,
            args[3] as u32,
            args[4] as u32 as i32,
        ),
        KEYCTL_INSTANTIATE_IOV => keyctl_instantiate_iov(
            pid,
            args[1] as u32 as i32,
            args[2],
            args[3],
            args[4] as u32 as i32,
        ),
        KEYCTL_SET_REQKEY_KEYRING => keyctl_set_reqkey_keyring(pid, args[1] as u32 as i32),
        KEYCTL_SET_TIMEOUT => keyctl_set_timeout(pid, args[1] as u32 as i32, args[2] as u32),
        KEYCTL_ASSUME_AUTHORITY => keyctl_assume_authority(pid, args[1] as u32 as i32),
        KEYCTL_GET_SECURITY => keyctl_get_security(pid, args[1] as u32 as i32, args[2], args[3]),
        KEYCTL_SESSION_TO_PARENT => keyctl_session_to_parent(pid),
        KEYCTL_INVALIDATE => keyctl_invalidate(pid, args[1] as u32 as i32),
        KEYCTL_GET_PERSISTENT => keyctl_get_persistent(pid, args[1] as u32, args[2] as u32 as i32),
        KEYCTL_RESTRICT_KEYRING => {
            keyctl_restrict_keyring(pid, args[1] as u32 as i32, args[2], args[3])
        }
        KEYCTL_MOVE => keyctl_move(
            pid,
            args[1] as u32 as i32,
            args[2] as u32 as i32,
            args[3] as u32 as i32,
            args[4],
        ),
        KEYCTL_CAPABILITIES => keyctl_capabilities(pid, args[1], args[2]),
        _ => Err(Errno::NotSupported),
    }
}

fn keyctl_get_keyring_id(pid: Pid, id: i32, create: bool) -> Result<usize, Errno> {
    let (creds, old_rings) = snapshot_caller(pid)?;
    let mut rings = old_rings;
    let now = crate::time::monotonic();
    let res = {
        let mut store = KEYRING_STORE.lock();
        let resolved = store.resolve_id(id, create, &mut rings, &creds, now)?;
        store.check_permission(resolved, KEY_PERM_VIEW, rings, &creds, now, true)?;
        Ok(resolved as u32 as usize)
    };
    commit_caller_rings(pid, old_rings, rings);
    res
}

fn keyctl_join_session_keyring(pid: Pid, name_ptr: usize) -> Result<usize, Errno> {
    let name = if name_ptr == 0 {
        None
    } else {
        let s = with_caller_space(pid, |space| read_user_cstr(space, name_ptr, MAX_DESC_LEN))?;
        if s.is_empty() {
            return Err(Errno::Invalid);
        }
        if s.starts_with('.') {
            return Err(Errno::Perm);
        }
        Some(s)
    };

    let (creds, old_rings) = snapshot_caller(pid)?;
    let mut rings = old_rings;
    let now = crate::time::monotonic();

    let new_ses = {
        let mut store = KEYRING_STORE.lock();
        let target = if let Some(ref target_name) = name {
            // 仅扫描密钥环索引查找全局同名有效密钥环（需具备 SEARCH 权限）
            let mut found = None;
            for &ring_id in &store.keyring_ids {
                let Some(entry) = store.keys.get(&ring_id) else {
                    continue;
                };
                if entry.description == *target_name && entry.validate(now).is_ok() {
                    let poss = store.is_possessed(entry.serial, rings, &creds, now);
                    if store.base_perm(entry, &creds, poss) & KEY_PERM_SEARCH != 0 {
                        found = Some(entry.serial);
                        break;
                    }
                }
            }
            if let Some(id) = found {
                store.inc_ref(id);
                id
            } else {
                store.create_key(
                    KeyKind::Keyring,
                    target_name.clone(),
                    creds.fsuid,
                    creds.fsgid,
                    DEFAULT_KEYRING_PERM,
                    KeyPayload::Keyring {
                        links: Vec::new(),
                        restrict_all: false,
                    },
                    true,
                    now,
                )?
            }
        } else {
            let mut desc = String::new();
            desc.try_reserve(4).map_err(|_| Errno::NoMem)?;
            desc.push_str("_ses");
            store.create_key(
                KeyKind::Keyring,
                desc,
                creds.fsuid,
                creds.fsgid,
                DEFAULT_KEYRING_PERM,
                KeyPayload::Keyring {
                    links: Vec::new(),
                    restrict_all: false,
                },
                true,
                now,
            )?
        };

        if rings.session > 0 {
            store.dec_ref(rings.session);
        }
        rings.session = target;
        target
    };

    commit_caller_rings(pid, old_rings, rings);
    Ok(new_ses as u32 as usize)
}

fn keyctl_update(pid: Pid, id: i32, payload_ptr: usize, plen: usize) -> Result<usize, Errno> {
    let payload_opt = with_caller_space(pid, |space| read_user_payload(space, payload_ptr, plen))?;
    let (creds, old_rings) = snapshot_caller(pid)?;
    let mut rings = old_rings;
    let now = crate::time::monotonic();

    let res = {
        let mut store = KEYRING_STORE.lock();
        let resolved = store.resolve_id(id, false, &mut rings, &creds, now)?;
        store.check_permission(resolved, KEY_PERM_WRITE, rings, &creds, now, false)?;
        let (kind, owner_uid, old_qbytes, desc) = {
            let k = store.keys.get(&resolved).ok_or(Errno::NoKey)?;
            (k.kind, k.uid, k.quota_bytes, k.description.clone())
        };
        if matches!(
            kind,
            KeyKind::Keyring | KeyKind::DnsResolver | KeyKind::Asymmetric | KeyKind::RequestKeyAuth
        ) {
            return Err(Errno::NotSupported);
        }
        if kind == KeyKind::Encrypted {
            let Some(raw) = payload_opt.as_deref() else {
                return Err(Errno::Invalid);
            };
            let (mtype, mname, mfull) = types::parse_encrypted_update(raw)?;
            let master_secret =
                find_master_secret(&mut store, &mtype, &mname, &mfull, rings, &creds, now)?;
            let (fmt, dec, iv) = {
                let k = store.keys.get(&resolved).ok_or(Errno::NoKey)?;
                let KeyPayload::Encrypted(enc) = &k.payload else {
                    return Err(Errno::Invalid);
                };
                let mut dec_copy = Vec::new();
                dec_copy
                    .try_reserve_exact(enc.decrypted.len())
                    .map_err(|_| Errno::NoMem)?;
                dec_copy.extend_from_slice(&enc.decrypted);
                (enc.format, dec_copy, enc.iv)
            };
            let new_enc = types::seal_encrypted_key(fmt, mfull, &master_secret, dec, iv)?;
            let new_qbytes = desc
                .len()
                .saturating_add(1)
                .saturating_add(new_enc.exported.len());
            match new_qbytes.cmp(&old_qbytes) {
                core::cmp::Ordering::Greater => {
                    store.check_and_charge_quota(owner_uid, 0, new_qbytes - old_qbytes, now)?;
                }
                core::cmp::Ordering::Less => {
                    store.refund_quota(owner_uid, 0, old_qbytes - new_qbytes);
                }
                core::cmp::Ordering::Equal => {}
            }
            let boxed = Box::try_new(new_enc).map_err(|_| Errno::NoMem)?;
            if let Some(k) = store.keys.get_mut(&resolved) {
                k.payload = KeyPayload::Encrypted(boxed);
                k.quota_bytes = new_qbytes;
            }
            return Ok(0);
        }
        let validated = validate_key_args(kind, &desc, payload_opt, plen)?;
        let new_data = match validated {
            KeyPayload::Data(v) => v,
            _ => return Err(Errno::Invalid),
        };
        let new_qbytes = desc.len().saturating_add(1).saturating_add(new_data.len());
        match new_qbytes.cmp(&old_qbytes) {
            core::cmp::Ordering::Greater => {
                store.check_and_charge_quota(owner_uid, 0, new_qbytes - old_qbytes, now)?;
            }
            core::cmp::Ordering::Less => {
                store.refund_quota(owner_uid, 0, old_qbytes - new_qbytes);
            }
            core::cmp::Ordering::Equal => {}
        }
        if let Some(k) = store.keys.get_mut(&resolved) {
            k.payload = KeyPayload::Data(new_data);
            k.quota_bytes = new_qbytes;
        }
        Ok(0)
    };
    commit_caller_rings(pid, old_rings, rings);
    res
}

fn keyctl_revoke(pid: Pid, id: i32) -> Result<usize, Errno> {
    let (creds, old_rings) = snapshot_caller(pid)?;
    let mut rings = old_rings;
    let now = crate::time::monotonic();

    let res = {
        let mut store = KEYRING_STORE.lock();
        let resolved = store.resolve_id(id, false, &mut rings, &creds, now)?;
        let has_write = store
            .check_permission(resolved, KEY_PERM_WRITE, rings, &creds, now, false)
            .is_ok();
        let has_setattr = store
            .check_permission(resolved, KEY_PERM_SETATTR, rings, &creds, now, false)
            .is_ok();
        if !has_write && !has_setattr {
            // 返回具体错误（如已撤销/过期/无权限）
            store.check_permission(resolved, KEY_PERM_WRITE, rings, &creds, now, false)?;
        }
        let dropped_children = if let Some(k) = store.keys.get_mut(&resolved) {
            k.revoked = true;
            match &mut k.payload {
                KeyPayload::Keyring { links, .. } => core::mem::take(links),
                _ => Vec::new(),
            }
        } else {
            return Err(Errno::NoKey);
        };
        for child in dropped_children {
            store.dec_ref(child);
        }
        Ok(0)
    };
    commit_caller_rings(pid, old_rings, rings);
    res
}

fn keyctl_chown(pid: Pid, id: i32, new_uid: u32, new_gid: u32) -> Result<usize, Errno> {
    let (creds, old_rings) = snapshot_caller(pid)?;
    let mut rings = old_rings;
    let now = crate::time::monotonic();

    let res = {
        let mut store = KEYRING_STORE.lock();
        let resolved = store.resolve_id(id, false, &mut rings, &creds, now)?;
        store.check_permission(resolved, KEY_PERM_SETATTR, rings, &creds, now, false)?;
        let (cur_uid, cur_gid, qbytes) = {
            let k = store.keys.get(&resolved).ok_or(Errno::NoKey)?;
            (k.uid, k.gid, k.quota_bytes)
        };
        let target_uid = if new_uid == u32::MAX {
            cur_uid
        } else {
            new_uid
        };
        let target_gid = if new_gid == u32::MAX {
            cur_gid
        } else {
            new_gid
        };

        if !creds.has_cap(CAP_SYS_ADMIN) {
            if target_uid != cur_uid {
                return Err(Errno::Access);
            }
            if target_gid != cur_gid
                && target_gid != creds.fsgid
                && !creds.groups.contains(&target_gid)
            {
                return Err(Errno::Access);
            }
        }
        if target_uid != cur_uid && qbytes > 0 {
            // 仅非特权目标或所有情况均过配额记账
            store.check_and_charge_quota(target_uid, 1, qbytes, now)?;
            store.refund_quota(cur_uid, 1, qbytes);
        }
        if let Some(k) = store.keys.get_mut(&resolved) {
            k.uid = target_uid;
            k.gid = target_gid;
        }
        Ok(0)
    };
    commit_caller_rings(pid, old_rings, rings);
    res
}

fn keyctl_setperm(pid: Pid, id: i32, perm: u32) -> Result<usize, Errno> {
    if perm & !KEY_VALID_PERM_MASK != 0 {
        return Err(Errno::Invalid);
    }
    let (creds, old_rings) = snapshot_caller(pid)?;
    let mut rings = old_rings;
    let now = crate::time::monotonic();

    let res = {
        let mut store = KEYRING_STORE.lock();
        let resolved = store.resolve_id(id, false, &mut rings, &creds, now)?;
        store.check_permission(resolved, KEY_PERM_SETATTR, rings, &creds, now, false)?;
        let key = store.keys.get_mut(&resolved).ok_or(Errno::NoKey)?;
        if key.uid != creds.fsuid && !creds.has_cap(CAP_SYS_ADMIN) {
            return Err(Errno::Access);
        }
        key.perm = perm;
        Ok(0)
    };
    commit_caller_rings(pid, old_rings, rings);
    res
}

fn keyctl_describe(pid: Pid, id: i32, buf_ptr: usize, buflen: usize) -> Result<usize, Errno> {
    let (creds, old_rings) = snapshot_caller(pid)?;
    let mut rings = old_rings;
    let now = crate::time::monotonic();

    let desc_bytes = {
        let mut store = KEYRING_STORE.lock();
        let resolved = store.resolve_id(id, false, &mut rings, &creds, now)?;
        store.check_permission(resolved, KEY_PERM_VIEW, rings, &creds, now, true)?;
        let key = store.keys.get(&resolved).ok_or(Errno::NoKey)?;
        let mut s = String::new();
        s.try_reserve(key.description.len() + 48)
            .map_err(|_| Errno::NoMem)?;
        let _ = write!(
            s,
            "{};{};{};{:08x};{}",
            key.kind.as_str(),
            key.uid,
            key.gid,
            key.perm,
            key.description
        );
        let mut bytes = s.into_bytes();
        bytes.try_reserve(1).map_err(|_| Errno::NoMem)?;
        bytes.push(0);
        bytes
    };
    commit_caller_rings(pid, old_rings, rings);

    let full_len = desc_bytes.len();
    if buf_ptr != 0 && buflen >= full_len {
        with_caller_space(pid, |space| {
            user_access::copy_to_user(space, buf_ptr, &desc_bytes).map_err(|_| Errno::Fault)
        })?;
    }
    Ok(full_len)
}

fn keyctl_clear(pid: Pid, ringid: i32) -> Result<usize, Errno> {
    let (creds, old_rings) = snapshot_caller(pid)?;
    let mut rings = old_rings;
    let now = crate::time::monotonic();

    let res = {
        let mut store = KEYRING_STORE.lock();
        let resolved = store.resolve_id(ringid, false, &mut rings, &creds, now)?;
        store.check_permission(resolved, KEY_PERM_WRITE, rings, &creds, now, false)?;
        let removed = {
            let ring = store.keys.get_mut(&resolved).ok_or(Errno::NoKey)?;
            let KeyPayload::Keyring { links, .. } = &mut ring.payload else {
                return Err(Errno::NotDir);
            };
            core::mem::take(links)
        };
        for child in removed {
            store.dec_ref(child);
        }
        Ok(0)
    };
    commit_caller_rings(pid, old_rings, rings);
    res
}

fn keyctl_link(pid: Pid, key_id: i32, ring_id: i32) -> Result<usize, Errno> {
    let (creds, old_rings) = snapshot_caller(pid)?;
    let mut rings = old_rings;
    let now = crate::time::monotonic();

    let res = {
        let mut store = KEYRING_STORE.lock();
        let resolved_ring = store.resolve_id(ring_id, true, &mut rings, &creds, now)?;
        store.check_permission(resolved_ring, KEY_PERM_WRITE, rings, &creds, now, false)?;
        if !store
            .keys
            .get(&resolved_ring)
            .is_some_and(|k| k.kind == KeyKind::Keyring)
        {
            return Err(Errno::NotDir);
        }
        let resolved_key = store.resolve_id(key_id, true, &mut rings, &creds, now)?;
        store.check_permission(resolved_key, KEY_PERM_LINK, rings, &creds, now, false)?;
        store.link_into_keyring(resolved_ring, resolved_key, false)?;
        Ok(0)
    };
    commit_caller_rings(pid, old_rings, rings);
    res
}

fn keyctl_unlink(pid: Pid, key_id: i32, ring_id: i32) -> Result<usize, Errno> {
    let (creds, old_rings) = snapshot_caller(pid)?;
    let mut rings = old_rings;
    let now = crate::time::monotonic();

    let res = {
        let mut store = KEYRING_STORE.lock();
        let resolved_ring = store.resolve_id(ring_id, false, &mut rings, &creds, now)?;
        store.check_permission(resolved_ring, KEY_PERM_WRITE, rings, &creds, now, false)?;
        if !store
            .keys
            .get(&resolved_ring)
            .is_some_and(|k| k.kind == KeyKind::Keyring)
        {
            return Err(Errno::NotDir);
        }
        // 允许 unlink 已撤销或过期的键
        let resolved_key = store.resolve_id(key_id, false, &mut rings, &creds, now)?;
        store.unlink_from_keyring(resolved_ring, resolved_key)?;
        Ok(0)
    };
    commit_caller_rings(pid, old_rings, rings);
    res
}

fn keyctl_search(
    pid: Pid,
    ring_id: i32,
    type_ptr: usize,
    desc_ptr: usize,
    dest_ring_id: i32,
) -> Result<usize, Errno> {
    let (type_name, desc) = with_caller_space(pid, |space| {
        let t = read_user_cstr(space, type_ptr, MAX_TYPE_LEN)?;
        let d = read_user_cstr(space, desc_ptr, MAX_DESC_LEN)?;
        Ok((t, d))
    })?;

    if type_name.is_empty() || type_name.len() > MAX_TYPE_LEN || desc.is_empty() {
        return Err(Errno::Invalid);
    }
    if type_name.starts_with('.') {
        return Err(Errno::Perm);
    }
    let kind = match KeyKind::from_name(&type_name) {
        Ok(k) => k,
        Err(Errno::NoDevice) => return Err(Errno::NoKey),
        Err(e) => return Err(e),
    };

    let (creds, old_rings) = snapshot_caller(pid)?;
    let mut rings = old_rings;
    let now = crate::time::monotonic();

    let res = {
        let mut store = KEYRING_STORE.lock();
        let src_ring = store.resolve_id(ring_id, false, &mut rings, &creds, now)?;
        store.check_permission(src_ring, KEY_PERM_SEARCH, rings, &creds, now, false)?;
        if !store
            .keys
            .get(&src_ring)
            .is_some_and(|k| k.kind == KeyKind::Keyring)
        {
            return Err(Errno::NotDir);
        }
        let dest_resolved = if dest_ring_id != 0 {
            let d = store.resolve_id(dest_ring_id, true, &mut rings, &creds, now)?;
            store.check_permission(d, KEY_PERM_WRITE, rings, &creds, now, false)?;
            if !store
                .keys
                .get(&d)
                .is_some_and(|k| k.kind == KeyKind::Keyring)
            {
                return Err(Errno::NotDir);
            }
            Some(d)
        } else {
            None
        };

        let mut best_err: Option<Errno> = None;
        let Some(found) =
            store.search_keyring(src_ring, kind, &desc, rings, &creds, now, 0, &mut best_err)
        else {
            return Err(best_err.unwrap_or(Errno::NoKey));
        };
        if let Some(dest) = dest_resolved {
            store.check_permission(found, KEY_PERM_LINK, rings, &creds, now, false)?;
            store.link_into_keyring(dest, found, false)?;
        }
        Ok(found as u32 as usize)
    };
    commit_caller_rings(pid, old_rings, rings);
    res
}

fn keyctl_read(pid: Pid, id: i32, buf_ptr: usize, buflen: usize) -> Result<usize, Errno> {
    let (creds, old_rings) = snapshot_caller(pid)?;
    let mut rings = old_rings;
    let now = crate::time::monotonic();

    let (full_len, copy_bytes) = {
        let mut store = KEYRING_STORE.lock();
        let resolved = store.resolve_id(id, false, &mut rings, &creds, now)?;
        // 允许具有 READ 权限或作为 possessor 具有 SEARCH 权限读取
        let read_ok = store
            .check_permission(resolved, KEY_PERM_READ, rings, &creds, now, false)
            .is_ok();
        if !read_ok {
            let poss = store.is_possessed(resolved, rings, &creds, now);
            let search_ok = poss
                && store
                    .check_permission(resolved, KEY_PERM_SEARCH, rings, &creds, now, false)
                    .is_ok();
            if !search_ok {
                store.check_permission(resolved, KEY_PERM_READ, rings, &creds, now, false)?;
            }
        }

        let key = store.keys.get(&resolved).ok_or(Errno::NoKey)?;
        match (&key.kind, &key.payload) {
            (_, KeyPayload::Negative(err)) => return Err(*err),
            (KeyKind::Logon | KeyKind::Asymmetric, _) => return Err(Errno::NotSupported),
            (KeyKind::Keyring, KeyPayload::Keyring { links, .. }) => {
                // 仅输出存活（未 invalidated）的子键 serial；截断到 4 字节对齐
                let total = links.len() * 4;
                let max_copy = if buf_ptr != 0 {
                    (buflen.min(total)) & !3
                } else {
                    0
                };
                let mut out = Vec::new();
                if max_copy > 0 {
                    out.try_reserve_exact(max_copy).map_err(|_| Errno::NoMem)?;
                    for &child in links.iter().take(max_copy / 4) {
                        out.extend_from_slice(&child.to_ne_bytes());
                    }
                }
                (total, out)
            }
            (_, KeyPayload::Data(data)) => {
                let total = data.len();
                let copy_n = if buf_ptr != 0 { buflen.min(total) } else { 0 };
                let mut out = Vec::new();
                if copy_n > 0 {
                    out.try_reserve_exact(copy_n).map_err(|_| Errno::NoMem)?;
                    out.extend_from_slice(&data[..copy_n]);
                }
                (total, out)
            }
            (_, KeyPayload::Encrypted(enc)) => {
                let total = enc.exported.len();
                let copy_n = if buf_ptr != 0 { buflen.min(total) } else { 0 };
                let mut out = Vec::new();
                if copy_n > 0 {
                    out.try_reserve_exact(copy_n).map_err(|_| Errno::NoMem)?;
                    out.extend_from_slice(&enc.exported[..copy_n]);
                }
                (total, out)
            }
            (_, KeyPayload::AuthKey { callout_info, .. }) => {
                let total = callout_info.len();
                let copy_n = if buf_ptr != 0 { buflen.min(total) } else { 0 };
                let mut out = Vec::new();
                if copy_n > 0 {
                    out.try_reserve_exact(copy_n).map_err(|_| Errno::NoMem)?;
                    out.extend_from_slice(&callout_info[..copy_n]);
                }
                (total, out)
            }
            _ => return Err(Errno::NotSupported),
        }
    };
    commit_caller_rings(pid, old_rings, rings);

    if buf_ptr != 0 && !copy_bytes.is_empty() {
        with_caller_space(pid, |space| {
            user_access::copy_to_user(space, buf_ptr, &copy_bytes).map_err(|_| Errno::Fault)
        })?;
    }
    Ok(full_len)
}

fn keyctl_set_reqkey_keyring(pid: Pid, reqkey_defl: i32) -> Result<usize, Errno> {
    let mut reg = REGISTRY.lock();
    let rec = reg.group_mut(pid).ok_or(Errno::NoProcess)?;
    let old = rec.keyring.reqkey_defl as usize;
    match reqkey_defl {
        -1 => Ok(old),
        0..=7 => {
            rec.keyring.reqkey_defl = reqkey_defl as u8;
            Ok(old)
        }
        _ => Err(Errno::Invalid),
    }
}

fn keyctl_set_timeout(pid: Pid, id: i32, timeout_secs: u32) -> Result<usize, Errno> {
    let (creds, old_rings) = snapshot_caller(pid)?;
    let mut rings = old_rings;
    let now = crate::time::monotonic();

    let res = {
        let mut store = KEYRING_STORE.lock();
        let resolved = store.resolve_id(id, false, &mut rings, &creds, now)?;
        store.check_permission(resolved, KEY_PERM_SETATTR, rings, &creds, now, false)?;
        let key = store.keys.get_mut(&resolved).ok_or(Errno::NoKey)?;
        key.expiry = if timeout_secs == 0 {
            None
        } else {
            Some(now.saturating_add(Duration::from_secs(u64::from(timeout_secs))))
        };
        Ok(0)
    };
    commit_caller_rings(pid, old_rings, rings);
    res
}

fn keyctl_get_security(pid: Pid, id: i32, buf_ptr: usize, buflen: usize) -> Result<usize, Errno> {
    let (creds, old_rings) = snapshot_caller(pid)?;
    let mut rings = old_rings;
    let now = crate::time::monotonic();

    {
        let mut store = KEYRING_STORE.lock();
        let resolved = store.resolve_id(id, false, &mut rings, &creds, now)?;
        store.check_permission(resolved, KEY_PERM_VIEW, rings, &creds, now, true)?;
    }
    commit_caller_rings(pid, old_rings, rings);

    // 无安全标签模块时返回空串 NUL（1 字节）
    if buf_ptr != 0 && buflen >= 1 {
        with_caller_space(pid, |space| {
            user_access::copy_to_user(space, buf_ptr, &[0u8]).map_err(|_| Errno::Fault)
        })?;
    }
    Ok(1)
}

fn keyctl_session_to_parent(pid: Pid) -> Result<usize, Errno> {
    // 第一阶段：在 REGISTRY 锁内校验父进程存在、单线程且凭证一致，读取双方会话密钥环
    let (parent_tgid, my_ses, old_parent_ses) = {
        let reg = REGISTRY.lock();
        let me = reg.group(pid).ok_or(Errno::NoProcess)?;
        let my_ses = me.keyring.session_keyring;
        if my_ses <= 0 {
            return Err(Errno::Perm);
        }
        let parent_pid = me.parent;
        if parent_pid == 0 {
            return Err(Errno::Perm);
        }
        let parent_tgid = reg.thread(parent_pid).map_or(parent_pid, |t| t.tgid);
        let parent_rec = reg
            .records
            .iter()
            .find(|r| r.pid == parent_tgid && r.exit.is_none())
            .ok_or(Errno::Perm)?;
        // 父进程必须单线程
        let parent_threads = reg.threads.iter().filter(|t| t.tgid == parent_tgid).count();
        if parent_threads != 1 {
            return Err(Errno::Perm);
        }
        // 父子 UID/EUID/SUID 与 GID/EGID/SGID 须一致
        let mc = &me.creds;
        let pc = &parent_rec.creds;
        if mc.ruid != pc.ruid
            || mc.euid != pc.euid
            || mc.suid != pc.suid
            || mc.rgid != pc.rgid
            || mc.egid != pc.egid
            || mc.sgid != pc.sgid
        {
            return Err(Errno::Perm);
        }
        if parent_rec.keyring.session_keyring == my_ses {
            return Ok(0);
        }
        (parent_tgid, my_ses, parent_rec.keyring.session_keyring)
    };

    // 第二阶段：在 KEYRING_STORE 锁内校验新会话密钥环有效并递增引用计数
    let now = crate::time::monotonic();
    {
        let mut store = KEYRING_STORE.lock();
        let entry = store.keys.get(&my_ses).ok_or(Errno::Perm)?;
        if entry.validate(now).is_err() {
            return Err(Errno::Perm);
        }
        store.inc_ref(my_ses);
    }

    // 第三阶段：更新父进程会话密钥环槽，并释放父进程旧会话密钥环引用
    let replaced = {
        let mut reg = REGISTRY.lock();
        if let Some(parent_rec) = reg
            .records
            .iter_mut()
            .find(|r| r.pid == parent_tgid && r.exit.is_none())
        {
            let prev = parent_rec.keyring.session_keyring;
            parent_rec.keyring.session_keyring = my_ses;
            Some(prev)
        } else {
            None
        }
    };

    match replaced {
        Some(prev) => {
            if prev > 0 {
                KEYRING_STORE.lock().dec_ref(prev);
            }
            let _ = old_parent_ses;
            Ok(0)
        }
        None => {
            KEYRING_STORE.lock().dec_ref(my_ses);
            Err(Errno::Perm)
        }
    }
}

fn keyctl_invalidate(pid: Pid, id: i32) -> Result<usize, Errno> {
    let (creds, old_rings) = snapshot_caller(pid)?;
    let mut rings = old_rings;
    let now = crate::time::monotonic();

    let res = {
        let mut store = KEYRING_STORE.lock();
        let resolved = store.resolve_id(id, false, &mut rings, &creds, now)?;
        store.check_permission(resolved, KEY_PERM_SEARCH, rings, &creds, now, false)?;
        if let Some(k) = store.keys.get_mut(&resolved) {
            k.invalidated = true;
        } else {
            return Err(Errno::NoKey);
        }
        // 仅扫描密钥环索引摘除所有父引用（O(密钥环数) 而非 O(总密钥数)）
        let parent_rings: Vec<i32> = store
            .keyring_ids
            .iter()
            .copied()
            .filter(|&rid| {
                store.keys.get(&rid).is_some_and(|e| match &e.payload {
                    KeyPayload::Keyring { links, .. } => links.contains(&resolved),
                    _ => false,
                })
            })
            .collect();
        for pr in parent_rings {
            let _ = store.unlink_from_keyring(pr, resolved);
        }
        // 若被失效的本身是密钥环，清空其子链接
        let children = store
            .keys
            .get_mut(&resolved)
            .map(|k| match &mut k.payload {
                KeyPayload::Keyring { links, .. } => core::mem::take(links),
                _ => Vec::new(),
            })
            .unwrap_or_default();
        for c in children {
            store.dec_ref(c);
        }
        // 若为当前调用者的线程/进程/会话密钥环，解除槽位引用
        if rings.thread == resolved {
            rings.thread = 0;
            store.dec_ref(resolved);
        }
        if rings.process == resolved {
            rings.process = 0;
            store.dec_ref(resolved);
        }
        if rings.session == resolved {
            rings.session = 0;
            store.dec_ref(resolved);
        }
        Ok(0)
    };
    commit_caller_rings(pid, old_rings, rings);
    res
}

fn keyctl_get_persistent(pid: Pid, uid_arg: u32, dest_ring_id: i32) -> Result<usize, Errno> {
    let (creds, old_rings) = snapshot_caller(pid)?;
    let mut rings = old_rings;
    let now = crate::time::monotonic();

    let target_uid = if uid_arg == u32::MAX {
        creds.fsuid
    } else {
        uid_arg
    };
    if target_uid != creds.ruid
        && target_uid != creds.euid
        && target_uid != creds.suid
        && target_uid != creds.fsuid
        && !creds.has_cap(CAP_SYS_ADMIN)
    {
        return Err(Errno::Perm);
    }

    let res = {
        let mut store = KEYRING_STORE.lock();
        let dest = store.resolve_id(dest_ring_id, true, &mut rings, &creds, now)?;
        store.check_permission(dest, KEY_PERM_WRITE, rings, &creds, now, false)?;
        if !store
            .keys
            .get(&dest)
            .is_some_and(|k| k.kind == KeyKind::Keyring)
        {
            return Err(Errno::NotDir);
        }

        store.gc_expired(now);
        let p_id = if let Some(&existing) = store.persistent_keyrings.get(&target_uid) {
            if store
                .keys
                .get(&existing)
                .is_some_and(|k| k.validate(now).is_ok())
            {
                existing
            } else {
                store.persistent_keyrings.remove(&target_uid);
                store.dec_ref(existing);
                create_persistent_ring(&mut store, target_uid, creds.fsgid, now)?
            }
        } else {
            create_persistent_ring(&mut store, target_uid, creds.fsgid, now)?
        };
        // 每次访问延长过期时间（默认 3 天）
        if let Some(k) = store.keys.get_mut(&p_id) {
            k.expiry = Some(now.saturating_add(Duration::from_secs(3 * 24 * 3600)));
        }
        store.link_into_keyring(dest, p_id, false)?;
        Ok(p_id as u32 as usize)
    };
    commit_caller_rings(pid, old_rings, rings);
    res
}

fn create_persistent_ring(
    store: &mut KeyringStore,
    uid: u32,
    gid: u32,
    now: Duration,
) -> Result<i32, Errno> {
    let mut desc = String::new();
    desc.try_reserve(32).map_err(|_| Errno::NoMem)?;
    let _ = write!(desc, "_persistent.{}", uid);
    let id = store.create_key(
        KeyKind::Keyring,
        desc,
        uid,
        gid,
        DEFAULT_USER_KEYRING_PERM,
        KeyPayload::Keyring {
            links: Vec::new(),
            restrict_all: false,
        },
        true,
        now,
    )?;
    store.persistent_keyrings.insert(uid, id);
    Ok(id)
}

fn keyctl_restrict_keyring(
    pid: Pid,
    ring_id: i32,
    type_ptr: usize,
    restriction_ptr: usize,
) -> Result<usize, Errno> {
    let (type_opt, restr_opt) = with_caller_space(pid, |space| {
        let t = if type_ptr == 0 {
            None
        } else {
            Some(read_user_cstr(space, type_ptr, MAX_TYPE_LEN)?)
        };
        let r = if restriction_ptr == 0 {
            None
        } else {
            Some(read_user_cstr(space, restriction_ptr, MAX_DESC_LEN)?)
        };
        Ok((t, r))
    })?;

    if type_opt.is_none() && restr_opt.is_some() {
        return Err(Errno::Invalid);
    }

    let (creds, old_rings) = snapshot_caller(pid)?;
    let mut rings = old_rings;
    let now = crate::time::monotonic();

    let res = {
        let mut store = KEYRING_STORE.lock();
        let resolved = store.resolve_id(ring_id, false, &mut rings, &creds, now)?;
        store.check_permission(resolved, KEY_PERM_SETATTR, rings, &creds, now, false)?;
        let ring = store.keys.get_mut(&resolved).ok_or(Errno::NoKey)?;
        let KeyPayload::Keyring { restrict_all, .. } = &mut ring.payload else {
            return Err(Errno::NotDir);
        };
        if *restrict_all {
            return Err(Errno::Exists);
        }
        match type_opt {
            None => {
                *restrict_all = true;
                Ok(0)
            }
            Some(ref t) => {
                let _ = KeyKind::from_name(t)?;
                Err(Errno::NotSupported)
            }
        }
    };
    commit_caller_rings(pid, old_rings, rings);
    res
}

fn keyctl_move(
    pid: Pid,
    key_id: i32,
    from_ring_id: i32,
    to_ring_id: i32,
    flags: usize,
) -> Result<usize, Errno> {
    if flags & !KEYCTL_MOVE_EXCL != 0 {
        return Err(Errno::Invalid);
    }
    let excl = flags & KEYCTL_MOVE_EXCL != 0;
    let (creds, old_rings) = snapshot_caller(pid)?;
    let mut rings = old_rings;
    let now = crate::time::monotonic();

    let res = {
        let mut store = KEYRING_STORE.lock();
        let from_ring = store.resolve_id(from_ring_id, false, &mut rings, &creds, now)?;
        store.check_permission(from_ring, KEY_PERM_WRITE, rings, &creds, now, false)?;
        if !store
            .keys
            .get(&from_ring)
            .is_some_and(|k| k.kind == KeyKind::Keyring)
        {
            return Err(Errno::NotDir);
        }
        let to_ring = store.resolve_id(to_ring_id, true, &mut rings, &creds, now)?;
        store.check_permission(to_ring, KEY_PERM_WRITE, rings, &creds, now, false)?;
        if !store
            .keys
            .get(&to_ring)
            .is_some_and(|k| k.kind == KeyKind::Keyring)
        {
            return Err(Errno::NotDir);
        }
        let resolved_key = store.resolve_id(key_id, false, &mut rings, &creds, now)?;
        store.check_permission(resolved_key, KEY_PERM_LINK, rings, &creds, now, false)?;
        if from_ring == to_ring {
            return Ok(0);
        }
        // 确认 key 当前确实在 from_ring 中
        let in_from = store
            .keys
            .get(&from_ring)
            .is_some_and(|r| match &r.payload {
                KeyPayload::Keyring { links, .. } => links.contains(&resolved_key),
                _ => false,
            });
        if !in_from {
            return Err(Errno::NoEntry);
        }
        store.link_into_keyring(to_ring, resolved_key, excl)?;
        let _ = store.unlink_from_keyring(from_ring, resolved_key);
        Ok(0)
    };
    commit_caller_rings(pid, old_rings, rings);
    res
}

fn keyctl_capabilities(pid: Pid, buf_ptr: usize, buflen: usize) -> Result<usize, Errno> {
    // CAPS0: CAPABILITIES(0x01) | PERSISTENT_KEYRINGS(0x02) | MOVE(0x80)
    const CAPS: [u8; 2] = [0x83, 0x00];
    let copy_n = buflen.min(CAPS.len());
    if copy_n > 0 {
        if buf_ptr == 0 {
            return Err(Errno::Fault);
        }
        with_caller_space(pid, |space| {
            user_access::copy_to_user(space, buf_ptr, &CAPS[..copy_n]).map_err(|_| Errno::Fault)
        })?;
    }
    Ok(CAPS.len())
}

// ---------- encrypted 主密钥检索与授权实例化辅助 ----------

fn find_master_secret(
    store: &mut KeyringStore,
    master_type: &str,
    master_name: &str,
    master_full: &str,
    rings: CallerRings,
    creds: &Credentials,
    now: Duration,
) -> Result<Vec<u8>, Errno> {
    let mkind = match master_type {
        "user" => KeyKind::User,
        _ => return Err(Errno::NoKey),
    };
    let ses = if rings.session > 0 {
        rings.session
    } else {
        store
            .ensure_user_keyrings(creds.fsuid, creds.fsgid, now)
            .map(|(_, s)| s)
            .unwrap_or(0)
    };
    let roots = [rings.thread, rings.process, ses];
    let mut best_err: Option<Errno> = None;
    let mut found = None;
    for candidate_desc in [master_name, master_full] {
        for &root in &roots {
            if root > 0 {
                if let Some(id) = store.search_keyring(
                    root,
                    mkind,
                    candidate_desc,
                    rings,
                    creds,
                    now,
                    0,
                    &mut best_err,
                ) {
                    found = Some(id);
                    break;
                }
            }
        }
        if found.is_some() {
            break;
        }
    }
    let master_id = found.ok_or_else(|| best_err.unwrap_or(Errno::NoKey))?;
    let read_ok = store
        .check_permission(master_id, KEY_PERM_READ, rings, creds, now, false)
        .is_ok();
    if !read_ok {
        let poss = store.is_possessed(master_id, rings, creds, now);
        if !poss
            || store
                .check_permission(master_id, KEY_PERM_SEARCH, rings, creds, now, false)
                .is_err()
        {
            return Err(Errno::Access);
        }
    }
    let k = store.keys.get(&master_id).ok_or(Errno::NoKey)?;
    let KeyPayload::Data(secret) = &k.payload else {
        return Err(Errno::Invalid);
    };
    let mut out = Vec::new();
    out.try_reserve_exact(secret.len())
        .map_err(|_| Errno::NoMem)?;
    out.extend_from_slice(secret);
    Ok(out)
}

fn build_encrypted_payload(
    store: &mut KeyringStore,
    cmd: types::EncryptedCmd,
    rings: CallerRings,
    creds: &Credentials,
    now: Duration,
) -> Result<KeyPayload, Errno> {
    let enc = match cmd {
        types::EncryptedCmd::New {
            format,
            master_type,
            master_name,
            master_full,
            keylen,
            decrypted,
        } => {
            let secret = find_master_secret(
                store,
                &master_type,
                &master_name,
                &master_full,
                rings,
                creds,
                now,
            )?;
            let plain = match decrypted {
                Some(v) => v,
                None => {
                    let mut v = Vec::new();
                    v.try_reserve_exact(keylen).map_err(|_| Errno::NoMem)?;
                    v.resize(keylen, 0);
                    types::fill_key_random(&mut v);
                    v
                }
            };
            let mut iv = [0u8; 16];
            types::fill_key_random(&mut iv);
            types::seal_encrypted_key(format, master_full, &secret, plain, iv)?
        }
        types::EncryptedCmd::Load {
            format,
            master_type,
            master_name,
            master_full,
            keylen,
            iv,
            enc_blob,
            hmac,
        } => {
            let secret = find_master_secret(
                store,
                &master_type,
                &master_name,
                &master_full,
                rings,
                creds,
                now,
            )?;
            types::unseal_encrypted_key(format, master_full, &secret, keylen, iv, &enc_blob, &hmac)?
        }
    };
    Ok(KeyPayload::Encrypted(
        Box::try_new(enc).map_err(|_| Errno::NoMem)?,
    ))
}

fn keyctl_assume_authority(pid: Pid, id: i32) -> Result<usize, Errno> {
    if id < 0 {
        return Err(Errno::Invalid);
    }
    let (creds, old_rings) = snapshot_caller(pid)?;
    let mut rings = old_rings;
    let now = crate::time::monotonic();

    let res = {
        let mut store = KEYRING_STORE.lock();
        if id == 0 {
            let prev = rings.auth;
            if prev > 0 {
                rings.auth = 0;
                store.dec_ref(prev);
            }
            Ok(prev as u32 as usize)
        } else {
            // 仅扫描授权密钥索引（常规路径为空，O(1) 返回 EPERM）
            let mut matched_auth = None;
            for &aid in &store.auth_key_ids {
                let Some(entry) = store.keys.get(&aid) else {
                    continue;
                };
                if entry.validate(now).is_ok() {
                    if let KeyPayload::AuthKey { target_key, .. } = entry.payload {
                        if (target_key == id || entry.serial == id)
                            && store
                                .check_permission(
                                    entry.serial,
                                    KEY_PERM_SEARCH,
                                    rings,
                                    &creds,
                                    now,
                                    false,
                                )
                                .is_ok()
                        {
                            matched_auth = Some(entry.serial);
                            break;
                        }
                    }
                }
            }
            let Some(auth_id) = matched_auth else {
                return Err(Errno::Perm);
            };
            let prev = rings.auth;
            store.inc_ref(auth_id);
            rings.auth = auth_id;
            if prev > 0 {
                store.dec_ref(prev);
            }
            Ok(auth_id as u32 as usize)
        }
    };
    commit_caller_rings(pid, old_rings, rings);
    res
}

fn check_auth_for_target(
    store: &KeyringStore,
    rings: CallerRings,
    target_id: i32,
    now: Duration,
) -> Result<i32, Errno> {
    if rings.auth <= 0 {
        return Err(Errno::Perm);
    }
    let auth = store.keys.get(&rings.auth).ok_or(Errno::Perm)?;
    if auth.validate(now).is_err() {
        return Err(Errno::Perm);
    }
    match auth.payload {
        KeyPayload::AuthKey { target_key, .. } if target_key == target_id => Ok(rings.auth),
        _ => Err(Errno::Perm),
    }
}

fn keyctl_instantiate_bytes(
    pid: Pid,
    id: i32,
    payload_opt: Option<Vec<u8>>,
    plen: usize,
    ringid: i32,
) -> Result<usize, Errno> {
    let (creds, old_rings) = snapshot_caller(pid)?;
    let mut rings = old_rings;
    let now = crate::time::monotonic();

    let res = {
        let mut store = KEYRING_STORE.lock();
        let auth_id = check_auth_for_target(&store, rings, id, now)?;
        let (kind, desc, owner_uid, old_qbytes) = {
            let k = store.keys.get(&id).ok_or(Errno::NoKey)?;
            (k.kind, k.description.clone(), k.uid, k.quota_bytes)
        };
        let new_payload = validate_key_args(kind, &desc, payload_opt, plen)?;
        let new_len = match &new_payload {
            KeyPayload::Data(v) => v.len(),
            KeyPayload::Asymmetric(fp) => fp.len(),
            _ => 0,
        };
        let new_qbytes = desc.len().saturating_add(1).saturating_add(new_len);
        match new_qbytes.cmp(&old_qbytes) {
            core::cmp::Ordering::Greater => {
                store.check_and_charge_quota(owner_uid, 0, new_qbytes - old_qbytes, now)?;
            }
            core::cmp::Ordering::Less => {
                store.refund_quota(owner_uid, 0, old_qbytes - new_qbytes);
            }
            core::cmp::Ordering::Equal => {}
        }
        if let Some(k) = store.keys.get_mut(&id) {
            k.payload = new_payload;
            k.expiry = None;
            k.quota_bytes = new_qbytes;
        }
        if ringid != 0 {
            let dest = store.resolve_id(ringid, true, &mut rings, &creds, now)?;
            store.check_permission(dest, KEY_PERM_WRITE, rings, &creds, now, false)?;
            store.link_into_keyring(dest, id, false)?;
        }
        if let Some(a) = store.keys.get_mut(&auth_id) {
            a.revoked = true;
        }
        rings.auth = 0;
        store.dec_ref(auth_id);
        Ok(0)
    };
    commit_caller_rings(pid, old_rings, rings);
    res
}

fn keyctl_instantiate(
    pid: Pid,
    id: i32,
    payload_ptr: usize,
    plen: usize,
    ringid: i32,
) -> Result<usize, Errno> {
    let payload_opt = with_caller_space(pid, |space| read_user_payload(space, payload_ptr, plen))?;
    keyctl_instantiate_bytes(pid, id, payload_opt, plen, ringid)
}

fn keyctl_instantiate_iov(
    pid: Pid,
    id: i32,
    iov_ptr: usize,
    ioc: usize,
    ringid: i32,
) -> Result<usize, Errno> {
    if ioc > 1024 {
        return Err(Errno::Invalid);
    }
    let payload_opt = if iov_ptr == 0 || ioc == 0 {
        None
    } else {
        let mut combined = Vec::new();
        with_caller_space(pid, |space| {
            let mut total = 0usize;
            for i in 0..ioc {
                let mut raw = [0u8; 16];
                let entry_ptr = iov_ptr.checked_add(i * 16).ok_or(Errno::Fault)?;
                user_access::copy_from_user(space, entry_ptr, &mut raw)
                    .map_err(|_| Errno::Fault)?;
                let base = usize::from_ne_bytes([
                    raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
                ]);
                let len = usize::from_ne_bytes([
                    raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
                ]);
                total = total.checked_add(len).ok_or(Errno::Invalid)?;
                if total > BIG_KEY_PAYLOAD_MAX {
                    return Err(Errno::Invalid);
                }
                if len > 0 {
                    if base == 0 {
                        return Err(Errno::Fault);
                    }
                    let old_len = combined.len();
                    combined.try_reserve(len).map_err(|_| Errno::NoMem)?;
                    combined.resize(old_len + len, 0);
                    user_access::copy_from_user(space, base, &mut combined[old_len..])
                        .map_err(|_| Errno::Fault)?;
                }
            }
            Ok(())
        })?;
        Some(combined)
    };
    let plen = payload_opt.as_ref().map_or(0, Vec::len);
    keyctl_instantiate_bytes(pid, id, payload_opt, plen, ringid)
}

fn keyctl_reject(
    pid: Pid,
    id: i32,
    timeout: u32,
    error_code: u32,
    ringid: i32,
) -> Result<usize, Errno> {
    if error_code == 0 || error_code >= 4096 {
        return Err(Errno::Invalid);
    }
    let err = match error_code {
        1 => Errno::Perm,
        2 => Errno::NoEntry,
        13 => Errno::Access,
        22 => Errno::Invalid,
        126 => Errno::NoKey,
        127 => Errno::KeyExpired,
        128 => Errno::KeyRevoked,
        129 => Errno::KeyRejected,
        _ => Errno::KeyRejected,
    };
    keyctl_negate_or_reject(pid, id, timeout, err, ringid)
}

fn keyctl_negate_or_reject(
    pid: Pid,
    id: i32,
    timeout: u32,
    err: Errno,
    ringid: i32,
) -> Result<usize, Errno> {
    let (creds, old_rings) = snapshot_caller(pid)?;
    let mut rings = old_rings;
    let now = crate::time::monotonic();

    let res = {
        let mut store = KEYRING_STORE.lock();
        let auth_id = check_auth_for_target(&store, rings, id, now)?;
        if let Some(k) = store.keys.get_mut(&id) {
            k.payload = KeyPayload::Negative(err);
            k.expiry = Some(now.saturating_add(Duration::from_secs(u64::from(timeout))));
        } else {
            return Err(Errno::NoKey);
        }
        if ringid != 0 {
            let dest = store.resolve_id(ringid, true, &mut rings, &creds, now)?;
            store.check_permission(dest, KEY_PERM_WRITE, rings, &creds, now, false)?;
            store.link_into_keyring(dest, id, false)?;
        }
        if let Some(a) = store.keys.get_mut(&auth_id) {
            a.revoked = true;
        }
        rings.auth = 0;
        store.dec_ref(auth_id);
        Ok(0)
    };
    commit_caller_rings(pid, old_rings, rings);
    res
}

// ---------- /proc/keys 与 /proc/key-users 只读快照（纯叶锁，绝不获取 REGISTRY） ----------

/// 生成 `/proc/keys` 文本快照（列出调用者具备 VIEW 权限的存活密钥）。
pub(crate) fn proc_keys(creds: &Credentials) -> Result<String, Errno> {
    let now = crate::time::monotonic();
    let store = KEYRING_STORE.lock();
    let mut out = String::new();
    out.try_reserve(store.keys.len().saturating_mul(64).min(65_536))
        .map_err(|_| Errno::NoMem)?;
    for entry in store.keys.values() {
        if entry.invalidated {
            continue;
        }
        let perm_mask = store.base_perm(entry, creds, false);
        if perm_mask & KEY_PERM_VIEW == 0 && creds.euid != 0 {
            continue;
        }
        let f_inst = match entry.payload {
            KeyPayload::Negative(_) => 'N',
            _ => 'I',
        };
        let f_rev = if entry.revoked { 'R' } else { '-' };
        let f_quota = if entry.quota_bytes > 0 { 'Q' } else { '-' };
        let exp_str_buf;
        let exp_str: &str = match entry.expiry {
            None => "perm",
            Some(t) if now >= t => "expd",
            Some(t) => {
                let rem = t.saturating_sub(now).as_secs();
                exp_str_buf = alloc::format!("{}s", rem);
                &exp_str_buf
            }
        };
        out.try_reserve(entry.description.len() + 80)
            .map_err(|_| Errno::NoMem)?;
        let _ = write!(
            out,
            "{:08x} {}-{}--{}--- {:4} {:>4} {:08x} {:5} {:5} {:<9} {}",
            entry.serial as u32,
            f_inst,
            f_rev,
            f_quota,
            entry.refcount,
            exp_str,
            entry.perm,
            entry.uid,
            entry.gid,
            entry.kind.as_str(),
            entry.description
        );
        match &entry.payload {
            KeyPayload::Keyring { links, .. } => {
                let _ = writeln!(out, ": {}", links.len());
            }
            KeyPayload::Data(d) => {
                let _ = writeln!(out, ": {}", d.len());
            }
            KeyPayload::Encrypted(enc) => {
                let _ = writeln!(out, ": {}", enc.decrypted.len());
            }
            KeyPayload::Asymmetric(_) => {
                let _ = writeln!(out, ": x509");
            }
            KeyPayload::AuthKey { target_key, .. } => {
                let _ = writeln!(out, ": {:x}", target_key);
            }
            KeyPayload::Negative(_) => {
                let _ = writeln!(out, ": negative");
            }
        }
    }
    Ok(out)
}

/// 生成 `/proc/key-users` 文本快照（按 UID 汇总密钥数与配额使用情况）。
pub(crate) fn proc_key_users() -> Result<String, Errno> {
    let store = KEYRING_STORE.lock();
    let mut out = String::new();
    out.try_reserve(store.quotas.len().saturating_mul(64).min(16_384))
        .map_err(|_| Errno::NoMem)?;
    for (&uid, quota) in &store.quotas {
        let (max_keys, max_bytes) = KeyringStore::quota_limits(uid);
        out.try_reserve(64).map_err(|_| Errno::NoMem)?;
        let _ = writeln!(
            out,
            "{:5}: {:5} {}/{} {}/{} {}/{}",
            uid, quota.keys, quota.keys, quota.keys, quota.keys, max_keys, quota.bytes, max_bytes
        );
    }
    Ok(out)
}
