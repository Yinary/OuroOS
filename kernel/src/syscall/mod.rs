//! 系统调用分发：通用 UAPI 调用号分发表与进程/文件/内存三类实现入口。
//! 调用号与寄存器约定按 riscv64/loongarch64 通用 UAPI（a7=调用号、
//! a0..=a5=参数、a0=返回值），支持范围与偏差见 docs/ostd-contracts.md §4。

#![forbid(unsafe_code)]

pub(crate) mod fs;
mod memory;
pub(crate) mod net;
// UAPI 常量集中在本模块定义。
pub(crate) mod signal;

#[cfg(debug_assertions)]
/// 自检：转调内存系统调用自检。
pub(crate) fn memory_self_test() {
    memory::self_test();
}

use polyhal_trap::trapframe::{TrapFrame, TrapFrameArgs};

use crate::mm::{address_space::UserAddressSpace, user_access};
use crate::task::signal::{SigInfoSlot, SignalSet, SignalSetExt, SEGV_MAPERR, SIGSEGV};
use crate::task::WaitReason;

/// 已实现的通用 UAPI 调用号（asm-generic/unistd.h，rv64/la64 共用）。
/// 少数未实现项一并列入（目录性质，接入时直接引用）。
#[allow(dead_code)]
pub mod sysnr {
    // Linux AIO
    pub const IO_SETUP: usize = 0;
    pub const IO_DESTROY: usize = 1;
    pub const IO_SUBMIT: usize = 2;
    pub const IO_CANCEL: usize = 3;
    pub const IO_GETEVENTS: usize = 4;
    pub const IO_PGETEVENTS: usize = 292;
    // 文件
    pub const SETXATTR: usize = 5;
    pub const LSETXATTR: usize = 6;
    pub const FSETXATTR: usize = 7;
    pub const GETXATTR: usize = 8;
    pub const LGETXATTR: usize = 9;
    pub const FGETXATTR: usize = 10;
    pub const LISTXATTR: usize = 11;
    pub const LLISTXATTR: usize = 12;
    pub const FLISTXATTR: usize = 13;
    pub const REMOVEXATTR: usize = 14;
    pub const LREMOVEXATTR: usize = 15;
    pub const FREMOVEXATTR: usize = 16;
    pub const GETCWD: usize = 17;
    pub const EVENTFD2: usize = 19;
    pub const EPOLL_CREATE1: usize = 20;
    pub const EPOLL_CTL: usize = 21;
    pub const EPOLL_PWAIT: usize = 22;
    pub const DUP: usize = 23;
    pub const DUP3: usize = 24;
    pub const FCNTL: usize = 25;
    pub const INOTIFY_INIT1: usize = 26;
    pub const INOTIFY_ADD_WATCH: usize = 27;
    pub const INOTIFY_RM_WATCH: usize = 28;
    pub const IOCTL: usize = 29;
    pub const FLOCK: usize = 32;
    pub const MKDIRAT: usize = 34;
    pub const UNLINKAT: usize = 35;
    pub const SYMLINKAT: usize = 36;
    pub const LINKAT: usize = 37;
    pub const RENAMEAT: usize = 38;
    pub const UMOUNT2: usize = 39;
    pub const MOUNT: usize = 40;
    pub const STATFS: usize = 43;
    pub const FSTATFS: usize = 44;
    pub const TRUNCATE: usize = 45;
    pub const FTRUNCATE: usize = 46;
    pub const FALLOCATE: usize = 47;
    pub const CHDIR: usize = 49;
    pub const FCHDIR: usize = 50;
    pub const OPENAT: usize = 56;
    pub const CLOSE: usize = 57;
    pub const PIPE2: usize = 59;
    pub const GETDENTS64: usize = 61;
    pub const LSEEK: usize = 62;
    pub const READ: usize = 63;
    pub const WRITE: usize = 64;
    pub const READV: usize = 65;
    pub const WRITEV: usize = 66;
    pub const PREAD64: usize = 67;
    pub const PWRITE64: usize = 68;
    pub const PREADV: usize = 69;
    pub const PWRITEV: usize = 70;
    pub const SENDFILE: usize = 71;
    pub const SIGNALFD4: usize = 74;
    pub const VMSPLICE: usize = 75;
    pub const SPLICE: usize = 76;
    pub const TEE: usize = 77;
    pub const READLINKAT: usize = 78;
    pub const FSTATAT: usize = 79;
    pub const FSTAT: usize = 80;
    pub const SYNC: usize = 81;
    pub const FSYNC: usize = 82;
    pub const FDATASYNC: usize = 83;
    pub const SYNC_FILE_RANGE: usize = 84;
    pub const TIMERFD_CREATE: usize = 85;
    pub const TIMERFD_SETTIME: usize = 86;
    pub const TIMERFD_GETTIME: usize = 87;
    pub const UTIMENSAT: usize = 88;
    pub const UMASK: usize = 166;
    pub const SYNCFS: usize = 267;
    pub const RENAMEAT2: usize = 276;
    pub const MEMFD_CREATE: usize = 279;
    pub const FADVISE64: usize = 223;
    pub const COPY_FILE_RANGE: usize = 285;
    pub const PREADV2: usize = 286;
    pub const PWRITEV2: usize = 287;
    pub const STATX: usize = 291;
    pub const CLOSE_RANGE: usize = 436;
    pub const OPENAT2: usize = 437;
    pub const EPOLL_PWAIT2: usize = 441;
    // 进程
    pub const EXIT: usize = 93;
    pub const EXIT_GROUP: usize = 94;
    pub const SYSINFO: usize = 179;
    pub const PSELECT6: usize = 72;
    pub const PPOLL: usize = 73;
    pub const FUTEX: usize = 98;
    pub const SET_ROBUST_LIST: usize = 99;
    pub const GET_ROBUST_LIST: usize = 100;
    pub const NANOSLEEP: usize = 101;
    pub const GETITIMER: usize = 102;
    pub const SETITIMER: usize = 103;
    pub const TIMER_CREATE: usize = 107;
    pub const TIMER_GETTIME: usize = 108;
    pub const TIMER_GETOVERRUN: usize = 109;
    pub const TIMER_SETTIME: usize = 110;
    pub const TIMER_DELETE: usize = 111;
    pub const CLOCK_SETTIME: usize = 112;
    pub const CLOCK_GETTIME: usize = 113;
    pub const CLOCK_GETRES: usize = 114;
    pub const CLOCK_NANOSLEEP: usize = 115;
    pub const SCHED_YIELD: usize = 124;
    pub const RESTART_SYSCALL: usize = 128;
    pub const KILL: usize = 129;
    pub const TKILL: usize = 130;
    pub const TGKILL: usize = 131;
    // 信号
    pub const SIGALTSTACK: usize = 132;
    pub const RT_SIGSUSPEND: usize = 133;
    pub const RT_SIGACTION: usize = 134;
    pub const RT_SIGPROCMASK: usize = 135;
    pub const RT_SIGPENDING: usize = 136;
    pub const RT_SIGTIMEDWAIT: usize = 137;
    pub const RT_SIGQUEUEINFO: usize = 138;
    pub const RT_SIGRETURN: usize = 139;
    pub const TIMES: usize = 153;
    pub const SET_TID_ADDRESS: usize = 96;
    pub const UNSHARE: usize = 97;
    pub const WAITID: usize = 95;
    pub const REBOOT: usize = 142;
    pub const GETRUSAGE: usize = 165;
    pub const SCHED_SETPARAM: usize = 118;
    pub const SCHED_SETSCHEDULER: usize = 119;
    pub const SCHED_GETSCHEDULER: usize = 120;
    pub const SCHED_GETPARAM: usize = 121;
    pub const SETPRIORITY: usize = 140;
    pub const GETPRIORITY: usize = 141;
    pub const SCHED_SETAFFINITY: usize = 122;
    pub const SCHED_GETAFFINITY: usize = 123;
    pub const SCHED_GET_PRIORITY_MAX: usize = 125;
    pub const SCHED_GET_PRIORITY_MIN: usize = 126;
    pub const SCHED_RR_GET_INTERVAL: usize = 127;
    pub const SETPGID: usize = 154;
    pub const GETPGID: usize = 155;
    pub const GETSID: usize = 156;
    pub const SETSID: usize = 157;
    pub const UNAME: usize = 160;
    pub const SETHOSTNAME: usize = 161;
    pub const SETDOMAINNAME: usize = 162;
    pub const GETRLIMIT: usize = 163;
    pub const SETRLIMIT: usize = 164;
    pub const PRCTL: usize = 167;
    pub const GETCPU: usize = 168;
    pub const GETPID: usize = 172;
    pub const GETPPID: usize = 173;
    pub const GETRESUID: usize = 148;
    pub const GETRESGID: usize = 150;
    pub const GETGROUPS: usize = 158;
    pub const SETREGID: usize = 143;
    pub const SETGID: usize = 144;
    pub const SETREUID: usize = 145;
    pub const SETUID: usize = 146;
    pub const SETRESUID: usize = 147;
    pub const SETRESGID: usize = 149;
    pub const SETFSUID: usize = 151;
    pub const SETFSGID: usize = 152;
    pub const SETGROUPS: usize = 159;
    pub const GETUID: usize = 174;
    pub const GETEUID: usize = 175;
    pub const GETGID: usize = 176;
    pub const GETEGID: usize = 177;
    pub const GETTID: usize = 178;
    pub const GETTIMEOFDAY: usize = 169;
    pub const SETTIMEOFDAY: usize = 170;
    pub const PRLIMIT64: usize = 261;
    pub const NAME_TO_HANDLE_AT: usize = 264;
    pub const OPEN_BY_HANDLE_AT: usize = 265;
    pub const FACCESSAT: usize = 48;
    pub const CHROOT: usize = 51;
    pub const FCHMODAT: usize = 53;
    pub const FCHOWNAT: usize = 54;
    pub const FCHOWN: usize = 55;
    pub const CAPGET: usize = 90;
    pub const CAPSET: usize = 91;
    pub const PERSONALITY: usize = 92;
    pub const IOPRIO_SET: usize = 30;
    pub const IOPRIO_GET: usize = 31;
    pub const RT_TGSIGQUEUEINFO: usize = 240;
    pub const PROCESS_VM_READV: usize = 270;
    pub const PROCESS_VM_WRITEV: usize = 271;
    pub const SCHED_SETATTR: usize = 274;
    pub const SCHED_GETATTR: usize = 275;
    pub const MKNODAT: usize = 33;
    pub const FCHMOD: usize = 52;
    pub const SYSLOG: usize = 116;
    pub const GETRANDOM: usize = 278;
    pub const FACCESSAT2: usize = 439;
    pub const CLONE: usize = 220;
    pub const EXECVE: usize = 221;
    pub const WAIT4: usize = 260;
    pub const KCMP: usize = 272;
    pub const EXECVEAT: usize = 281;
    pub const MEMBARRIER: usize = 283;
    pub const CLONE3: usize = 435;
    pub const PIDFD_SEND_SIGNAL: usize = 424;
    pub const PIDFD_OPEN: usize = 434;
    pub const PIDFD_GETFD: usize = 438;
    // 内核密钥环
    pub const ADD_KEY: usize = 217;
    pub const REQUEST_KEY: usize = 218;
    pub const KEYCTL: usize = 219;
    // POSIX 消息队列
    pub const MQ_OPEN: usize = 180;
    pub const MQ_UNLINK: usize = 181;
    pub const MQ_TIMEDSEND: usize = 182;
    pub const MQ_TIMEDRECEIVE: usize = 183;
    pub const MQ_NOTIFY: usize = 184;
    pub const MQ_GETSETATTR: usize = 185;
    // System V IPC（消息队列 / 信号量 / 共享内存）
    pub const MSGGET: usize = 186;
    pub const MSGCTL: usize = 187;
    pub const MSGRCV: usize = 188;
    pub const MSGSND: usize = 189;
    pub const SEMGET: usize = 190;
    pub const SEMCTL: usize = 191;
    pub const SEMTIMEDOP: usize = 192;
    pub const SEMOP: usize = 193;
    pub const SHMGET: usize = 194;
    pub const SHMCTL: usize = 195;
    pub const SHMAT: usize = 196;
    pub const SHMDT: usize = 197;
    // 网络（AF_INET 本地回环与 AF_UNIX 匿名套接字）
    pub const SOCKET: usize = 198;
    pub const SOCKETPAIR: usize = 199;
    pub const BIND: usize = 200;
    pub const LISTEN: usize = 201;
    pub const ACCEPT: usize = 202;
    pub const CONNECT: usize = 203;
    pub const GETSOCKNAME: usize = 204;
    pub const GETPEERNAME: usize = 205;
    pub const SENDTO: usize = 206;
    pub const RECVFROM: usize = 207;
    pub const SETSOCKOPT: usize = 208;
    pub const GETSOCKOPT: usize = 209;
    pub const SHUTDOWN: usize = 210;
    pub const SENDMSG: usize = 211;
    pub const RECVMSG: usize = 212;
    pub const ACCEPT4: usize = 242;
    pub const RECVMMSG: usize = 243;
    pub const SENDMMSG: usize = 269;
    // 内存
    pub const READAHEAD: usize = 213;
    pub const BRK: usize = 214;
    pub const MUNMAP: usize = 215;
    pub const MREMAP: usize = 216;
    pub const MMAP: usize = 222;
    pub const MPROTECT: usize = 226;
    pub const MSYNC: usize = 227;
    pub const MLOCK: usize = 228;
    pub const MUNLOCK: usize = 229;
    pub const MLOCKALL: usize = 230;
    pub const MUNLOCKALL: usize = 231;
    pub const MINCORE: usize = 232;
    pub const MADVISE: usize = 233;
    pub const MLOCK2: usize = 284;
}

/// Linux errno（仅当前用到的子集）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Errno {
    /// EPERM: 操作不被允许。
    Perm,
    Access,
    /// ENOTTY：fd 不支持该 ioctl 命令
    InappropriateIoctl,
    NoChild,
    NoProcess,
    SeekPipe,
    Busy,
    TooBig,
    FileTooBig,
    ExecFormat,
    Again,
    WouldBlock,
    /// EINTR: 阻塞中的系统调用被信号打断时返回。
    Interrupted,
    Pipe,
    Io,
    NoEntry,
    NoSpace,
    Exists,
    NotDir,
    IsDir,
    /// ENXIO: 无对应设备或无读端非阻塞打开 FIFO。
    NxIo,
    NoDevice,
    TooManyFiles,
    Range,
    /// EDEADLK: 检测到 POSIX 记录锁死锁环。
    Deadlock,
    /// ENOLCK: 无可用文件锁（超出 RLIMIT_LOCKS）。
    NoLock,
    NameTooLong,
    Loop,
    CrossDevice,
    NotEmpty,
    TooManyLinks,
    /// 内存不足。
    NoMem,
    /// 参数无效。
    Invalid,
    /// 不支持的能力。
    NotSupported,
    /// 只读文件系统。
    ReadOnly,
    /// EBADF: fd 不在支持范围
    BadF,
    /// EFAULT: 用户缓冲区地址非法
    Fault,
    /// ENOMSG: 消息队列无匹配消息。
    NoMsg,
    /// EIDRM: IPC 标识符已被移除。
    IdRm,
    /// ENODATA: 扩展属性不存在或无可用数据。
    NoData,
    /// ENOSYS: 未实现的系统调用
    NoSys,
    /// ETIMEDOUT: 等待超过期限。
    TimedOut,
    /// ENOTSOCK: 对非套接字描述符执行套接字操作。
    NotSock,
    /// EDESTADDRREQ: 未指定目标地址。
    DestAddrReq,
    /// EMSGSIZE: 消息过长。
    MsgSize,
    /// EPROTOTYPE: 套接字类型与协议不匹配。
    #[allow(dead_code)]
    ProtoType,
    /// ENOPROTOOPT: 不支持的套接字选项。
    NoProtoOpt,
    /// EPROTONOSUPPORT: 不支持的传输协议。
    ProtoNoSupport,
    /// EAFNOSUPPORT: 不支持的地址族。
    AfNoSupport,
    /// EADDRINUSE: 地址或端口已被占用。
    AddrInUse,
    /// EADDRNOTAVAIL: 无法绑定请求的地址。
    AddrNotAvail,
    /// ENETUNREACH: 网络不可达。
    NetUnreach,
    /// ECONNRESET: 对端重置连接。
    ConnReset,
    /// EISCONN: 套接字已连接。
    IsConn,
    /// ENOTCONN: 套接字未连接。
    NotConn,
    /// ECONNREFUSED: 连接被拒绝。
    ConnRefused,
    /// EINPROGRESS: 非阻塞连接正在进行中。
    InProgress,
    /// EDEADLK: 资源死锁（如密钥环循环链接）。
    DeadLk,
    /// EBADMSG: 畸形载荷（如非法 X.509 DER 证书）。
    BadMsg,
    /// EDQUOT: 超出用户配额。
    DQuot,
    /// ECANCELED: 操作已被取消（如 timerfd TFD_TIMER_CANCEL_ON_SET）。
    Canceled,
    /// ENOKEY: 请求的密钥不存在。
    NoKey,
    /// EKEYEXPIRED: 密钥已过期。
    KeyExpired,
    /// EKEYREVOKED: 密钥已被撤销。
    KeyRevoked,
    /// EKEYREJECTED: 密钥被拒绝。
    KeyRejected,
    /// EOVERFLOW: 数值或输出缓冲区容量不足（如 name_to_handle_at 句柄长度探测）。
    Overflow,
    /// ESTALE: 过期或已失效的文件句柄。
    Stale,
}

impl Errno {
    /// Linux errno 数值（asm-generic/errno-base.h）
    pub fn as_errno(self) -> isize {
        match self {
            Self::Perm => 1,
            Self::Access => 13,
            Self::InappropriateIoctl => 25,
            Self::NoChild => 10,
            Self::NoProcess => 3,
            Self::SeekPipe => 29,
            Self::Busy => 16,
            Self::TooBig => 7,
            Self::FileTooBig => 27,
            Self::ExecFormat => 8,
            Self::Again | Self::WouldBlock => 11,
            Self::Interrupted => 4,
            Self::Pipe => 32,
            Self::Io => 5,
            Self::NoEntry => 2,
            Self::NoSpace => 28,
            Self::Exists => 17,
            Self::NotDir => 20,
            Self::IsDir => 21,
            Self::NxIo => 6,
            Self::NoDevice => 19,
            Self::TooManyFiles => 24,
            Self::Range => 34,
            Self::Deadlock => 35,
            Self::NoLock => 37,
            Self::NameTooLong => 36,
            Self::Loop => 40,
            Self::CrossDevice => 18,
            Self::NotEmpty => 39,
            Self::TooManyLinks => 31,
            Self::NoMem => 12,
            Self::Invalid => 22,
            Self::NotSupported => 95,
            Self::ReadOnly => 30,
            Errno::BadF => 9,
            Errno::Fault => 14,
            Errno::NoMsg => 42,
            Errno::IdRm => 43,
            Errno::NoData => 61,
            Errno::NoSys => 38,
            Errno::TimedOut => 110,
            Self::NotSock => 88,
            Self::DestAddrReq => 89,
            Self::MsgSize => 90,
            Self::ProtoType => 91,
            Self::NoProtoOpt => 92,
            Self::ProtoNoSupport => 93,
            Self::AfNoSupport => 97,
            Self::AddrInUse => 98,
            Self::AddrNotAvail => 99,
            Self::NetUnreach => 101,
            Self::ConnReset => 104,
            Self::IsConn => 106,
            Self::NotConn => 107,
            Self::ConnRefused => 111,
            Self::InProgress => 115,
            Self::DeadLk => 35,
            Self::BadMsg => 74,
            Self::DQuot => 122,
            Self::Canceled => 125,
            Self::NoKey => 126,
            Self::KeyExpired => 127,
            Self::KeyRevoked => 128,
            Self::KeyRejected => 129,
            Self::Overflow => 75,
            Self::Stale => 116,
        }
    }
}

/// 一次系统调用之后的执行流去向。
pub enum Flow {
    /// 阻塞等待：保留 syscall PC 挂起，被唤醒后重执行重查条件
    /// （“阻塞即让出”协议，等待/唤醒机制见 task 契约）。
    Wait(WaitReason),
    /// 系统调用完成，返回用户态继续。
    Continue,
    /// 系统调用完成，返回用户态前让出 CPU（sched_yield 等）。
    Yield,
    /// 在解除注册表借用后处理进程操作。
    Process,
    /// rt_sigreturn：现场已从信号帧恢复，SEPC 即真实返回点，
    /// 运行循环不再推进。
    SigReturn,
    /// 任务已退出，携带退出状态。
    Exited(i32),
    /// 线程组退出：终止组内全部线程后登记组终态。
    ExitedGroup(i32),
}

/// 判断系统调用是否应通过 `ProcessLease` 在 `REGISTRY` 锁外执行（涵盖全部文件/磁盘 I/O、
/// AIO、网络同步接口与可能触发文件页写回或共享内存锁的内存映射系统调用）。
pub fn needs_unlocked_io(nr: usize) -> bool {
    matches!(
        nr,
        sysnr::IO_SETUP
            | sysnr::IO_DESTROY
            | sysnr::IO_SUBMIT
            | sysnr::IO_CANCEL
            | sysnr::GETCWD
            | sysnr::EVENTFD2
            | sysnr::EPOLL_CREATE1
            | sysnr::EPOLL_CTL
            | sysnr::TIMERFD_CREATE
            | sysnr::TIMERFD_SETTIME
            | sysnr::TIMERFD_GETTIME
            | sysnr::DUP
            | sysnr::DUP3
            | sysnr::FCNTL
            | sysnr::INOTIFY_INIT1
            | sysnr::INOTIFY_ADD_WATCH
            | sysnr::INOTIFY_RM_WATCH
            | sysnr::FLOCK
            | sysnr::MKDIRAT
            | sysnr::UNLINKAT
            | sysnr::SYMLINKAT
            | sysnr::LINKAT
            | sysnr::RENAMEAT
            | sysnr::RENAMEAT2
            | sysnr::UMOUNT2
            | sysnr::MOUNT
            | sysnr::STATFS
            | sysnr::FSTATFS
            | sysnr::TRUNCATE
            | sysnr::FTRUNCATE
            | sysnr::FALLOCATE
            | sysnr::CHDIR
            | sysnr::FCHDIR
            | sysnr::CHROOT
            | sysnr::OPENAT
            | sysnr::OPENAT2
            | sysnr::MEMFD_CREATE
            | sysnr::CLOSE
            | sysnr::CLOSE_RANGE
            | sysnr::PIPE2
            | sysnr::GETDENTS64
            | sysnr::LSEEK
            | sysnr::READ
            | sysnr::WRITE
            | sysnr::READV
            | sysnr::WRITEV
            | sysnr::PREAD64
            | sysnr::PWRITE64
            | sysnr::PREADV
            | sysnr::PWRITEV
            | sysnr::PREADV2
            | sysnr::PWRITEV2
            | sysnr::SENDFILE
            | sysnr::VMSPLICE
            | sysnr::SPLICE
            | sysnr::TEE
            | sysnr::FADVISE64
            | sysnr::COPY_FILE_RANGE
            | sysnr::READLINKAT
            | sysnr::FSTAT
            | sysnr::FSTATAT
            | sysnr::SYNC
            | sysnr::FSYNC
            | sysnr::FDATASYNC
            | sysnr::SYNC_FILE_RANGE
            | sysnr::SYNCFS
            | sysnr::UTIMENSAT
            | sysnr::UMASK
            | sysnr::FACCESSAT
            | sysnr::FACCESSAT2
            | sysnr::FCHMODAT
            | sysnr::FCHOWNAT
            | sysnr::FCHOWN
            | sysnr::FCHMOD
            | sysnr::MKNODAT
            | sysnr::IOCTL
            | sysnr::SETXATTR
            | sysnr::LSETXATTR
            | sysnr::FSETXATTR
            | sysnr::GETXATTR
            | sysnr::LGETXATTR
            | sysnr::FGETXATTR
            | sysnr::LISTXATTR
            | sysnr::LLISTXATTR
            | sysnr::FLISTXATTR
            | sysnr::REMOVEXATTR
            | sysnr::LREMOVEXATTR
            | sysnr::FREMOVEXATTR
            | sysnr::STATX
            | sysnr::NAME_TO_HANDLE_AT
            | sysnr::OPEN_BY_HANDLE_AT
            | sysnr::SIGNALFD4
            | sysnr::SOCKET
            | sysnr::SOCKETPAIR
            | sysnr::BIND
            | sysnr::LISTEN
            | sysnr::GETSOCKNAME
            | sysnr::GETPEERNAME
            | sysnr::SETSOCKOPT
            | sysnr::GETSOCKOPT
            | sysnr::SHUTDOWN
            | sysnr::MLOCK
            | sysnr::MUNLOCK
            | sysnr::MLOCK2
            | sysnr::MSYNC
            | sysnr::MLOCKALL
            | sysnr::MUNLOCKALL
            | sysnr::READAHEAD
            | sysnr::BRK
            | sysnr::SHMGET
            | sysnr::SHMCTL
            | sysnr::SHMAT
            | sysnr::SHMDT
            | sysnr::MUNMAP
            | sysnr::MMAP
            | sysnr::MPROTECT
            | sysnr::MREMAP
            | sysnr::MINCORE
            | sysnr::MADVISE
    )
}

/// 锁外 I/O 分发结果。
pub enum UnlockedFlow {
    /// 已在 `REGISTRY` 锁外完成，`send_signal` 非空时由调用方归还租借后顺手投递对应信号（`SIGPIPE` / `SIGXFSZ`）。
    Done { flow: Flow, send_signal: Option<u8> },
    /// 需要访问信号状态（如 `read(signalfd)`），归还租借后回退至短锁 `dispatch`。
    FallbackLocked,
}

/// 在 `REGISTRY` 锁外分发文件、磁盘、网络与内存映射类系统调用。
#[allow(clippy::too_many_arguments)]
pub fn dispatch_unlocked(
    cx: &mut TrapFrame,
    tid: usize,
    tgid: usize,
    space: &mut UserAddressSpace,
    fs: &mut crate::fs::context::Context,
    credentials: &crate::task::Credentials,
    pipe_write_done: &mut usize,
) -> UnlockedFlow {
    let nr = cx[TrapFrameArgs::SYSCALL];
    let args = cx.args();
    let (a0, a1, a2) = (args[0], args[1], args[2]);
    let mut send_signal: Option<u8> = None;
    let flow = match nr {
        sysnr::IO_SETUP | sysnr::IO_DESTROY | sysnr::IO_SUBMIT | sysnr::IO_CANCEL => {
            let ret = match nr {
                sysnr::IO_SETUP => fs.aio_mut().setup(space, a0 as u32, a1),
                sysnr::IO_DESTROY => fs.aio_mut().destroy(space, a0 as u64),
                sysnr::IO_SUBMIT => self::fs::io_submit(space, fs, a0 as u64, a1, a2),
                _ => self::fs::io_cancel(space, fs, a0 as u64, a1, a2),
            };
            cx[TrapFrameArgs::RET] = to_abi(ret);
            Flow::Continue
        }
        sysnr::SIGNALFD4 => {
            let ret = signalfd4(space, fs, args);
            cx[TrapFrameArgs::RET] = to_abi(ret);
            Flow::Continue
        }
        sysnr::SOCKET
        | sysnr::SOCKETPAIR
        | sysnr::BIND
        | sysnr::LISTEN
        | sysnr::GETSOCKNAME
        | sysnr::GETPEERNAME
        | sysnr::SETSOCKOPT
        | sysnr::GETSOCKOPT
        | sysnr::SHUTDOWN => {
            let ret = self::net::dispatch_sync(
                nr,
                [args[0], args[1], args[2], args[3], args[4], args[5]],
                space,
                fs,
                credentials,
            );
            cx[TrapFrameArgs::RET] = to_abi(ret);
            Flow::Continue
        }
        sysnr::MLOCK | sysnr::MUNLOCK | sysnr::MLOCK2 => {
            let ret = memory::mlock(
                space,
                a0,
                a1,
                nr != sysnr::MUNLOCK,
                if nr == sysnr::MLOCK2 { a2 } else { 0 },
                credentials.has_cap(crate::task::CAP_IPC_LOCK),
            );
            if ret.is_ok() {
                crate::task::proc_table_set_vmlck(tgid, space.locked_bytes());
            }
            cx[TrapFrameArgs::RET] = to_abi(ret);
            Flow::Continue
        }
        sysnr::MSYNC => {
            cx[TrapFrameArgs::RET] = to_abi(memory::msync(space, a0, a1, a2));
            Flow::Continue
        }
        sysnr::MLOCKALL | sysnr::MUNLOCKALL => {
            let flags = if nr == sysnr::MUNLOCKALL { 0 } else { a0 };
            let ret = if nr == sysnr::MLOCKALL && (flags & !7 != 0 || flags & 3 == 0) {
                Err(Errno::Invalid)
            } else {
                space.lock_all(flags).map(|_| 0).map_err(|_| Errno::NoMem)
            };
            if ret.is_ok() {
                crate::task::proc_table_set_vmlck(tgid, space.locked_bytes());
            }
            cx[TrapFrameArgs::RET] = to_abi(ret);
            Flow::Continue
        }
        sysnr::READAHEAD => {
            cx[TrapFrameArgs::RET] = to_abi(memory::readahead(fs, a0, a1, a2));
            Flow::Continue
        }
        sysnr::BRK => {
            cx[TrapFrameArgs::RET] = space.brk(a0);
            Flow::Continue
        }
        sysnr::SHMGET | sysnr::SHMCTL | sysnr::SHMAT | sysnr::SHMDT => {
            let ret = match nr {
                sysnr::SHMGET => memory::shmget(a0, a1, a2, tgid, credentials),
                sysnr::SHMCTL => memory::shmctl(space, a0, a1, a2, credentials),
                sysnr::SHMAT => memory::shmat(space, a0, a1, a2, tgid, credentials),
                _ => memory::shmdt(space, a0, tgid),
            };
            cx[TrapFrameArgs::RET] = to_abi(ret);
            Flow::Continue
        }
        sysnr::MUNMAP
        | sysnr::MMAP
        | sysnr::MPROTECT
        | sysnr::MREMAP
        | sysnr::MINCORE
        | sysnr::MADVISE => {
            let prev_lck = space.locked_bytes();
            let ret = match nr {
                sysnr::MADVISE => memory::madvise(space, a0, a1, a2),
                sysnr::MINCORE => memory::mincore(space, a0, a1, a2),
                sysnr::MREMAP => memory::mremap(space, [a0, a1, a2, args[3], args[4]]),
                sysnr::MUNMAP => memory::munmap(space, a0, a1),
                sysnr::MPROTECT => memory::mprotect(space, a0, a1, a2),
                _ => memory::mmap(
                    space,
                    [args[0], args[1], args[2], args[3], args[4], args[5]],
                    fs,
                ),
            };
            let after_lck = space.locked_bytes();
            if after_lck != prev_lck {
                crate::task::proc_table_set_vmlck(tgid, after_lck);
            }
            cx[TrapFrameArgs::RET] = to_abi(ret);
            Flow::Continue
        }
        _ => {
            if nr == sysnr::READ && fs.signalfd_info(args[0]).is_some() {
                return UnlockedFlow::FallbackLocked;
            }
            let mut sigpipe = false;
            let ret = self::fs::dispatch(
                nr,
                [args[0], args[1], args[2], args[3], args[4], args[5]],
                space,
                fs,
                credentials,
                tid as u32,
                tgid as u32,
                pipe_write_done,
                &mut sigpipe,
            );
            // pipe/FIFO/eventfd/timerfd/套接字/文件锁/租约无数据或冲突且阻塞：等待唤醒。
            if ret == Err(Errno::WouldBlock) {
                let reason = if matches!(
                    nr,
                    sysnr::OPENAT | sysnr::OPENAT2 | sysnr::TRUNCATE | sysnr::FTRUNCATE
                ) && crate::fs::locks::has_leases()
                {
                    WaitReason::Poll {
                        watch: crate::task::PollWatch::single(crate::fs::locks::LEASE_WAKE_ID),
                        deadline: crate::fs::locks::next_lease_deadline(),
                    }
                } else if matches!(nr, sysnr::FCNTL | sysnr::FLOCK | sysnr::OPENAT) {
                    WaitReason::Pipe
                } else if nr == sysnr::SPLICE || nr == sysnr::TEE {
                    let out_fd = if nr == sysnr::SPLICE {
                        args[2]
                    } else {
                        args[1]
                    };
                    let in_reason = fs.wait_reason_for_fd(args[0]);
                    if !matches!(in_reason, WaitReason::Pipe) && !fs.has_readable_data(args[0]) {
                        in_reason
                    } else {
                        let out_reason = fs.wait_reason_for_fd(out_fd);
                        if !matches!(out_reason, WaitReason::Pipe) {
                            out_reason
                        } else {
                            in_reason
                        }
                    }
                } else {
                    fs.wait_reason_for_fd(args[0])
                };
                return UnlockedFlow::Done {
                    flow: Flow::Wait(reason),
                    send_signal: None,
                };
            }
            *pipe_write_done = 0;
            // 向无读者的管道写入：标记 SIGPIPE；超出 RLIMIT_FSIZE：标记 SIGXFSZ，由归还租借的短锁一并入队。
            if (sigpipe || ret == Err(Errno::Pipe))
                && matches!(
                    nr,
                    sysnr::WRITE
                        | sysnr::WRITEV
                        | sysnr::PWRITEV2
                        | sysnr::SENDFILE
                        | sysnr::VMSPLICE
                        | sysnr::SPLICE
                        | sysnr::TEE
                )
            {
                send_signal = Some(crate::task::signal::SIGPIPE);
            } else if ret == Err(Errno::FileTooBig)
                && matches!(
                    nr,
                    sysnr::WRITE
                        | sysnr::WRITEV
                        | sysnr::PWRITE64
                        | sysnr::PWRITEV
                        | sysnr::PWRITEV2
                        | sysnr::TRUNCATE
                        | sysnr::FTRUNCATE
                        | sysnr::FALLOCATE
                        | sysnr::SENDFILE
                        | sysnr::COPY_FILE_RANGE
                        | sysnr::SPLICE
                )
            {
                send_signal = Some(crate::task::signal::SIGXFSZ);
            }
            cx[TrapFrameArgs::RET] = to_abi(ret);
            Flow::Continue
        }
    };
    UnlockedFlow::Done { flow, send_signal }
}

/// 系统调用短锁分发，返回 Flow。返回值写回 a0，PC 推进与执行流决策由调用方处理。
/// 仅处理纯内存信号/元信息调用与 `read(signalfd)`，以及转交 `Flow::Process` 的进程级调用；
/// 文件/磁盘/网络/内存映射类调用统一由 [`dispatch_unlocked`] 在 `REGISTRY` 锁外执行。
pub fn dispatch(
    cx: &mut TrapFrame,
    pid: usize,
    space: &mut UserAddressSpace,
    fs: &mut crate::fs::context::Context,
    signal: &mut crate::task::signal::SignalGroup,
    credentials: &crate::task::Credentials,
    thread: &mut crate::task::ThreadRecord,
) -> Flow {
    // 调用号在 a7（TrapFrameArgs::SYSCALL），参数在 a0..；返回值写回 a0
    let nr = cx[TrapFrameArgs::SYSCALL];
    let args = cx.args();
    let (a0, a1, a2) = (args[0], args[1], args[2]);
    match nr {
        sysnr::READ => {
            if let Some((sfd_mask, nonblock)) = fs.signalfd_info(args[0]) {
                let ret = read_signalfd(
                    space, fs, signal, thread, args[0], args[1], args[2], sfd_mask, nonblock,
                );
                if ret == Err(Errno::WouldBlock) {
                    return Flow::Wait(WaitReason::Pipe);
                }
                cx[TrapFrameArgs::RET] = to_abi(ret);
                return Flow::Continue;
            }
            cx[TrapFrameArgs::RET] = to_abi(Err(Errno::NoSys));
            Flow::Continue
        }
        sysnr::SET_TID_ADDRESS => {
            thread.clear_child_tid = a0;
            cx[TrapFrameArgs::RET] = pid;
            Flow::Continue
        }
        sysnr::SET_ROBUST_LIST => {
            let ret = if a1 != crate::task::futex::ROBUST_LIST_HEAD_SIZE {
                Err(Errno::Invalid)
            } else {
                thread.robust_list = a0;
                Ok(0)
            };
            cx[TrapFrameArgs::RET] = to_abi(ret);
            Flow::Continue
        }
        sysnr::EXIT => Flow::Exited(a0 as i32),
        sysnr::EXIT_GROUP => Flow::ExitedGroup(a0 as i32),
        sysnr::RT_SIGACTION => {
            // rt_sigaction(2)：单信号处置读改写
            let ret = signal::rt_sigaction(space, a0, a1, a2, args[3], signal, &mut thread.signal);
            cx[TrapFrameArgs::RET] = to_abi(ret);
            Flow::Continue
        }
        sysnr::RT_SIGPROCMASK => {
            // rt_sigprocmask(2)：屏蔽集合改读
            let ret = signal::rt_sigprocmask(space, a0, a1, a2, args[3], &mut thread.signal);
            cx[TrapFrameArgs::RET] = to_abi(ret);
            Flow::Continue
        }
        sysnr::RT_SIGPENDING => {
            // rt_sigpending(2)：pending 位图回写
            let ret = signal::rt_sigpending(space, a0, a1, signal, &thread.signal);
            cx[TrapFrameArgs::RET] = to_abi(ret);
            Flow::Continue
        }
        sysnr::SIGALTSTACK => {
            // sigaltstack(2)：备用栈登记的换读；只改调用者自身记录，
            // on_alt/SS_ONSTACK 判定用陷入前的用户 sp。
            let ret =
                signal::rt_sigaltstack(space, cx[TrapFrameArgs::SP], a0, a1, &mut thread.signal);
            cx[TrapFrameArgs::RET] = to_abi(ret);
            Flow::Continue
        }
        sysnr::RT_SIGRETURN => {
            // rt_sigreturn(2)：按 sp 指向的信号帧恢复现场、屏蔽集合与备用栈登记。
            // 失败按 force SIGSEGV 处置，偏差登记 docs/ostd-contracts.md §4.5。
            match crate::sigframe::restore(cx, space) {
                // 成功：换回帧内保存的屏蔽集合（KILL/STOP 已剥除），
                // 并以恢复后的用户 SP 尝试 restore_altstack（对齐 Linux 忽略非内存错误）。
                // LoongArch 上若恢复后的 fcsr 含已使能挂起浮点异常，按 force 语义补投 SIGFPE。
                Ok((old, uc_stack, fpe_code)) => {
                    polyhal_trap::trap::load_user_fp(cx);
                    thread.signal.setmask(old);
                    let _ = thread.signal.apply_alt_stack(
                        cx[TrapFrameArgs::SP],
                        uc_stack.sp,
                        uc_stack.flags,
                        uc_stack.size,
                    );
                    if let Some(code) = fpe_code {
                        use crate::task::signal::SIGFPE;
                        if signal.disposition(SIGFPE).handler == crate::task::signal::SIG_IGN {
                            signal.set_disposition(SIGFPE, Default::default());
                        }
                        let mut one: SignalSet = 0;
                        one.add(SIGFPE);
                        thread.signal.unblock(one);
                        signal.generate(
                            SIGFPE,
                            SigInfoSlot {
                                code,
                                addr: cx[TrapFrameArgs::SEPC],
                                ..Default::default()
                            },
                            thread.signal.blocked(),
                        );
                    }
                }
                Err(_) => {
                    signal.set_disposition(SIGSEGV, Default::default());
                    let mut one: SignalSet = 0;
                    one.add(SIGSEGV);
                    thread.signal.unblock(one);
                    signal.generate(
                        SIGSEGV,
                        SigInfoSlot {
                            code: SEGV_MAPERR,
                            addr: cx[TrapFrameArgs::SP],
                            ..Default::default()
                        },
                        thread.signal.blocked(),
                    );
                }
            }
            Flow::SigReturn
        }
        sysnr::SCHED_YIELD => {
            // sched_yield(2)：成功返回 0；让出意图交给运行循环
            cx[TrapFrameArgs::RET] = 0;
            Flow::Yield
        }
        // KILL/TGKILL/RT_SIGSUSPEND/RT_SIGTIMEDWAIT/RT_SIGQUEUEINFO/SYSINFO/
        // PPOLL 改目标记录或依赖循环局部等待状态，在锁外（process_call）处理。
        sysnr::RESTART_SYSCALL
        | sysnr::KILL
        | sysnr::TKILL
        | sysnr::TGKILL
        | sysnr::RT_SIGSUSPEND
        | sysnr::RT_SIGTIMEDWAIT
        | sysnr::RT_SIGQUEUEINFO
        | sysnr::SYSINFO
        | sysnr::PSELECT6
        | sysnr::PPOLL
        | sysnr::EPOLL_PWAIT
        | sysnr::EPOLL_PWAIT2
        | sysnr::IO_GETEVENTS
        | sysnr::IO_PGETEVENTS
        | sysnr::NANOSLEEP
        | sysnr::GETITIMER
        | sysnr::SETITIMER
        | sysnr::TIMER_CREATE
        | sysnr::TIMER_GETTIME
        | sysnr::TIMER_GETOVERRUN
        | sysnr::TIMER_SETTIME
        | sysnr::TIMER_DELETE
        | sysnr::CLOCK_SETTIME
        | sysnr::CLOCK_GETTIME
        | sysnr::CLOCK_GETRES
        | sysnr::CLOCK_NANOSLEEP
        | sysnr::GETRLIMIT
        | sysnr::SETRLIMIT
        | sysnr::PRLIMIT64
        | sysnr::PRCTL
        | sysnr::SETTIMEOFDAY
        | sysnr::TIMES
        | sysnr::GETPPID
        | sysnr::GETRESUID
        | sysnr::GETRESGID
        | sysnr::GETGROUPS
        | sysnr::CAPGET
        | sysnr::CAPSET
        | sysnr::SETREGID
        | sysnr::SETGID
        | sysnr::SETREUID
        | sysnr::SETUID
        | sysnr::SETRESUID
        | sysnr::SETRESGID
        | sysnr::SETFSUID
        | sysnr::SETFSGID
        | sysnr::SETGROUPS
        | sysnr::GETUID
        | sysnr::GETEUID
        | sysnr::GETGID
        | sysnr::GETEGID
        | sysnr::GETTID
        | sysnr::CLONE
        | sysnr::CLONE3
        | sysnr::FUTEX
        | sysnr::GET_ROBUST_LIST
        | sysnr::EXECVE
        | sysnr::EXECVEAT
        | sysnr::MEMBARRIER
        | sysnr::WAIT4
        | sysnr::WAITID
        | sysnr::KCMP
        | sysnr::PIDFD_OPEN
        | sysnr::PIDFD_SEND_SIGNAL
        | sysnr::PIDFD_GETFD
        | sysnr::ADD_KEY
        | sysnr::REQUEST_KEY
        | sysnr::KEYCTL
        | sysnr::GETRUSAGE
        | sysnr::SCHED_SETPARAM
        | sysnr::SCHED_SETSCHEDULER
        | sysnr::SCHED_GETSCHEDULER
        | sysnr::SCHED_GETPARAM
        | sysnr::SCHED_SETATTR
        | sysnr::SCHED_GETATTR
        | sysnr::SETPRIORITY
        | sysnr::GETPRIORITY
        | sysnr::IOPRIO_SET
        | sysnr::IOPRIO_GET
        | sysnr::PERSONALITY
        | sysnr::RT_TGSIGQUEUEINFO
        | sysnr::PROCESS_VM_READV
        | sysnr::PROCESS_VM_WRITEV
        | sysnr::SCHED_SETAFFINITY
        | sysnr::SCHED_GETAFFINITY
        | sysnr::SCHED_GET_PRIORITY_MAX
        | sysnr::SCHED_GET_PRIORITY_MIN
        | sysnr::SCHED_RR_GET_INTERVAL
        | sysnr::SETPGID
        | sysnr::GETPGID
        | sysnr::GETSID
        | sysnr::SETSID
        | sysnr::ACCEPT
        | sysnr::ACCEPT4
        | sysnr::CONNECT
        | sysnr::SENDTO
        | sysnr::RECVFROM
        | sysnr::SENDMSG
        | sysnr::RECVMSG
        | sysnr::SENDMMSG
        | sysnr::RECVMMSG
        | sysnr::MQ_OPEN
        | sysnr::MQ_UNLINK
        | sysnr::MQ_TIMEDSEND
        | sysnr::MQ_TIMEDRECEIVE
        | sysnr::MQ_NOTIFY
        | sysnr::MQ_GETSETATTR
        | sysnr::MSGGET
        | sysnr::MSGCTL
        | sysnr::MSGRCV
        | sysnr::MSGSND
        | sysnr::SEMGET
        | sysnr::SEMCTL
        | sysnr::SEMTIMEDOP
        | sysnr::SEMOP => Flow::Process,
        sysnr::GETRANDOM => {
            // getrandom(2)：flags 只认 NONBLOCK(1)/RANDOM(2)（后者与默认
            // 等价）；无种子或熵流耗尽一律 EAGAIN（无合法阻塞唤醒来源），
            // 未知 flags EINVAL
            let ret = if a1 > 0x1_0000 || a1 > isize::MAX as usize {
                // 单次 64 KiB 上限：避免用户以超大 len 逼出大额内核分配
                Err(Errno::Invalid)
            } else if a2 & !0x3 != 0 {
                Err(Errno::Invalid)
            } else if !crate::entropy::ready() {
                Err(Errno::Again)
            } else {
                let mut buf = alloc::vec::Vec::new();
                if buf.try_reserve_exact(a1).is_err() {
                    Err(Errno::NoMem)
                } else {
                    buf.resize(a1, 0);
                    if crate::entropy::fill_random(&mut buf) {
                        user_access::copy_to_user(space, a0, &buf)
                            .map(|_| a1)
                            .map_err(|_| Errno::Fault)
                    } else {
                        // 熵流耗尽：与无种子同为 EAGAIN（不重放、不伪造）
                        Err(Errno::Again)
                    }
                }
            };
            cx[TrapFrameArgs::RET] = to_abi(ret);
            Flow::Continue
        }
        sysnr::SYSLOG => {
            // syslog(2)/klogctl 按 man 2 的 action 编码分发到 dmesg 环；
            // 0/1、6/7 无实际设备句柄，返回 0（串口直通）；
            // 校验非特权权限（CAP_SYSLOG / CAP_SYS_ADMIN）、负长度与空缓冲区。
            let action = a0 as u32 as i32;
            let len_i32 = a2 as u32 as i32;
            let privileged = credentials.has_cap(crate::task::CAP_SYSLOG)
                || credentials.has_cap(crate::task::CAP_SYS_ADMIN);
            let deliver = |t: Option<alloc::string::String>, n_limit: usize| {
                let t = t.ok_or(Errno::NoMem)?;
                let n = n_limit.min(t.len());
                user_access::copy_to_user(space, a1, t.as_bytes()[..n].as_ref())
                    .map(|_| n)
                    .map_err(|_| Errno::Fault)
            };
            let ret = if !matches!(action, 0..=10) {
                Err(Errno::Invalid)
            } else if action != 10 && !privileged {
                Err(Errno::Perm)
            } else if matches!(action, 2..=4) && (a1 == 0 || len_i32 < 0) {
                Err(Errno::Invalid)
            } else {
                match action {
                    0 | 1 => Ok(0),
                    2 => {
                        let req = len_i32 as usize;
                        if req == 0 {
                            Ok(0)
                        } else {
                            // READ：先交付成功再推进游标（交付失败游标不动，
                            // 下次 READ 重取同一段）
                            let Some((text, new_cursor)) = crate::dmesg::read_consume_peek(req)
                            else {
                                return {
                                    cx[TrapFrameArgs::RET] = to_abi(Err(Errno::NoMem));
                                    Flow::Continue
                                };
                            };
                            let n = text.len().min(req);
                            let delivered =
                                user_access::copy_to_user(space, a1, text.as_bytes()[..n].as_ref())
                                    .map(|_| n)
                                    .map_err(|_| Errno::Fault);
                            if delivered.is_ok() {
                                crate::dmesg::read_consume_commit(new_cursor);
                            }
                            delivered
                        }
                    }
                    3 => {
                        let req = len_i32 as usize;
                        if req == 0 {
                            Ok(0)
                        } else {
                            deliver(crate::dmesg::read_all(), req)
                        }
                    }
                    4 => {
                        // READ_CLEAR：先交付，成功后才清空（失败不清）
                        let req = len_i32 as usize;
                        let r = if req == 0 {
                            Ok(0)
                        } else {
                            deliver(crate::dmesg::read_all(), req)
                        };
                        if r.is_ok() {
                            crate::dmesg::clear();
                        }
                        r
                    }
                    5 => {
                        crate::dmesg::clear();
                        Ok(0)
                    }
                    6 | 7 => Ok(0),
                    8 if (1..=8).contains(&(a1 as u32 as i32)) => {
                        crate::dmesg::set_console_level(a1 as u8);
                        Ok(0)
                    }
                    9 => Ok(crate::dmesg::unread()),
                    10 => Ok(crate::dmesg::capacity()),
                    _ => Err(Errno::Invalid),
                }
            };
            cx[TrapFrameArgs::RET] = to_abi(ret);
            Flow::Continue
        }
        sysnr::UNSHARE => {
            // unshare(2)：解除当前任务与其他进程的描述符表/文件系统属性/命名空间共享。
            const CLONE_FS: usize = 0x0000_0200;
            const CLONE_FILES: usize = 0x0000_0400;
            const CLONE_NEWNS: usize = 0x0002_0000;
            const CLONE_SYSVSEM: usize = 0x0004_0000;
            const CLONE_NEWCGROUP: usize = 0x0200_0000;
            const CLONE_NEWUTS: usize = 0x0400_0000;
            const CLONE_NEWIPC: usize = 0x0800_0000;
            const CLONE_NEWUSER: usize = 0x1000_0000;
            const CLONE_NEWPID: usize = 0x2000_0000;
            const CLONE_NEWNET: usize = 0x4000_0000;
            const CLONE_NEWTIME: usize = 0x0000_0080;
            const PRIV_NS: usize = CLONE_NEWNS
                | CLONE_NEWUTS
                | CLONE_NEWIPC
                | CLONE_NEWPID
                | CLONE_NEWNET
                | CLONE_NEWCGROUP
                | CLONE_NEWTIME;
            const VALID_UNSHARE: usize =
                CLONE_FS | CLONE_FILES | CLONE_SYSVSEM | CLONE_NEWUSER | PRIV_NS;
            let flags = a0;
            let ret = if flags & !VALID_UNSHARE != 0 {
                Err(Errno::Invalid)
            } else if flags & PRIV_NS != 0 && !credentials.has_cap(crate::task::CAP_SYS_ADMIN) {
                Err(Errno::Perm)
            } else {
                let mut res = Ok(0);
                if flags & CLONE_FILES != 0 {
                    res = fs.unshare_files().map(|()| 0);
                }
                if res.is_ok() && (flags & (CLONE_FS | CLONE_NEWNS) != 0) {
                    res = fs.unshare_fs().map(|()| 0);
                }
                res
            };
            cx[TrapFrameArgs::RET] = to_abi(ret);
            Flow::Continue
        }
        sysnr::REBOOT => {
            // reboot(2)：校验 CAP_SYS_BOOT、魔数与命令（支持 CAD_ON / CAD_OFF 配置）。
            const MAGIC1: u32 = 0xfee1_dead;
            const MAGIC2_A: u32 = 0x2812_1969;
            const MAGIC2_B: u32 = 0x0512_1996;
            const MAGIC2_C: u32 = 0x1604_1998;
            const MAGIC2_D: u32 = 0x2011_2000;
            const CMD_CAD_OFF: u32 = 0x0000_0000;
            const CMD_CAD_ON: u32 = 0x89ab_cdef;
            let magic1 = a0 as u32;
            let magic2 = a1 as u32;
            let cmd = a2 as u32;
            let ret = if !credentials.has_cap(crate::task::CAP_SYS_BOOT) {
                Err(Errno::Perm)
            } else if magic1 != MAGIC1
                || !matches!(magic2, MAGIC2_A | MAGIC2_B | MAGIC2_C | MAGIC2_D)
            {
                Err(Errno::Invalid)
            } else if matches!(cmd, CMD_CAD_OFF | CMD_CAD_ON) {
                Ok(0)
            } else {
                Err(Errno::Invalid)
            };
            cx[TrapFrameArgs::RET] = to_abi(ret);
            Flow::Continue
        }
        sysnr::SETHOSTNAME | sysnr::SETDOMAINNAME => {
            // sethostname(2) / setdomainname(2)：需要 CAP_SYS_ADMIN，长度限 0..=64 字节。
            let ret = if !credentials.has_cap(crate::task::CAP_SYS_ADMIN) {
                Err(Errno::Perm)
            } else if a1 > UTS_MAX_LEN {
                Err(Errno::Invalid)
            } else {
                let mut buf = [0u8; UTS_MAX_LEN];
                let copied = if a1 == 0 {
                    Ok(())
                } else {
                    user_access::copy_from_user(space, a0, &mut buf[..a1]).map_err(|_| Errno::Fault)
                };
                copied.map(|()| {
                    let mut uts = UTS_NAMES.lock();
                    let target = if nr == sysnr::SETHOSTNAME {
                        &mut uts.nodename
                    } else {
                        &mut uts.domainname
                    };
                    target.fill(0);
                    target[..a1].copy_from_slice(&buf[..a1]);
                    0
                })
            };
            cx[TrapFrameArgs::RET] = to_abi(ret);
            Flow::Continue
        }
        sysnr::GETCPU => {
            // getcpu(2)：单核内核恒返回 CPU 0、NUMA 节点 0；第三参数 tcache 忽略。
            let ret = (|| {
                if a0 != 0 {
                    user_access::copy_to_user(space, a0, &0u32.to_ne_bytes())
                        .map_err(|_| Errno::Fault)?;
                }
                if a1 != 0 {
                    user_access::copy_to_user(space, a1, &0u32.to_ne_bytes())
                        .map_err(|_| Errno::Fault)?;
                }
                Ok(0)
            })();
            cx[TrapFrameArgs::RET] = to_abi(ret);
            Flow::Continue
        }
        sysnr::UNAME | sysnr::GETTIMEOFDAY => {
            let ret = if nr == sysnr::UNAME {
                let mut data = [0u8; 390];
                let (nodename, domainname) = {
                    let uts = UTS_NAMES.lock();
                    (uts.nodename, uts.domainname)
                };
                data[0..crate::config::KERNEL_NAME.len()]
                    .copy_from_slice(crate::config::KERNEL_NAME.as_bytes());
                data[65..130].copy_from_slice(&nodename);
                data[130..130 + crate::config::KERNEL_RELEASE.len()]
                    .copy_from_slice(crate::config::KERNEL_RELEASE.as_bytes());
                data[195..195 + crate::config::KERNEL_NAME.len()]
                    .copy_from_slice(crate::config::KERNEL_NAME.as_bytes());
                data[260..260 + crate::config::ARCH_NAME.len()]
                    .copy_from_slice(crate::config::ARCH_NAME.as_bytes());
                data[325..390].copy_from_slice(&domainname);
                user_access::copy_to_user(space, a0, &data)
                    .map(|_| 0)
                    .map_err(|_| Errno::Fault)
            } else {
                // gettimeofday(2)：tv 写墙钟，tz 非空时写零，两者可分别为空。
                let now = crate::time::realtime();
                let ret = if a0 == 0 {
                    Ok(())
                } else {
                    let mut data = [0u8; 16];
                    data[..8].copy_from_slice(&(now.as_secs() as i64).to_ne_bytes());
                    data[8..].copy_from_slice(&(now.subsec_micros() as i64).to_ne_bytes());
                    user_access::copy_to_user(space, a0, &data).map_err(|_| Errno::Fault)
                };
                ret.and_then(|()| {
                    if a1 == 0 {
                        Ok(0)
                    } else {
                        user_access::copy_to_user(space, a1, &[0u8; 8])
                            .map(|()| 0)
                            .map_err(|_| Errno::Fault)
                    }
                })
            };
            cx[TrapFrameArgs::RET] = to_abi(ret);
            Flow::Continue
        }
        sysnr::GETPID => {
            // getpid(2)：返回调用线程所属的线程组号（tgid），同线程组内各线程一致。
            cx[TrapFrameArgs::RET] = thread.tgid;
            Flow::Continue
        }
        _ => {
            cx[TrapFrameArgs::RET] = to_abi(Err(Errno::NoSys));
            Flow::Continue
        }
    }
}

/// UTS 主机名与域名最大字节数（Linux __NEW_UTS_LEN = 64，utsname 每字段 65 字节含 NUL）。
const UTS_MAX_LEN: usize = 64;

/// 全局 UTS 主机名与域名状态；叶锁，锁序 REGISTRY → UTS_NAMES。
struct UtsNames {
    nodename: [u8; 65],
    domainname: [u8; 65],
}

impl UtsNames {
    const fn new() -> Self {
        let mut nodename = [0u8; 65];
        nodename[0] = b'o';
        nodename[1] = b'u';
        nodename[2] = b'r';
        nodename[3] = b'o';
        let mut domainname = [0u8; 65];
        domainname[0] = b'l';
        domainname[1] = b'o';
        domainname[2] = b'c';
        domainname[3] = b'a';
        domainname[4] = b'l';
        Self {
            nodename,
            domainname,
        }
    }
}

static UTS_NAMES: crate::sync::DebugMutex<UtsNames> =
    crate::sync::DebugMutex::new("UTS_NAMES", UtsNames::new());

/// signalfd4(2)：创建或更新信号文件描述符的监听信号集，屏蔽不可捕获的 SIGKILL/SIGSTOP。
fn signalfd4(
    space: &UserAddressSpace,
    fs: &mut crate::fs::context::Context,
    args: [usize; 6],
) -> Result<usize, Errno> {
    const SFD_NONBLOCK: u32 = 0x800;
    const SFD_CLOEXEC: u32 = 0x80000;
    let ufd = args[0] as u32 as i32;
    let mask_ptr = args[1];
    let sizemask = args[2];
    let flags = args[3] as u32;
    if flags & !(SFD_NONBLOCK | SFD_CLOEXEC) != 0 {
        return Err(Errno::Invalid);
    }
    if sizemask != 8 {
        return Err(Errno::Invalid);
    }
    let mut raw = [0u8; 8];
    user_access::copy_from_user(space, mask_ptr, &mut raw).map_err(|_| Errno::Fault)?;
    let mut mask = u64::from_ne_bytes(raw);
    mask &= !((1u64 << (crate::task::signal::SIGKILL - 1))
        | (1u64 << (crate::task::signal::SIGSTOP - 1)));
    fs.open_or_update_signalfd(
        ufd,
        mask,
        flags & SFD_NONBLOCK != 0,
        flags & SFD_CLOEXEC != 0,
    )
}

/// read(2) 读取 signalfd：按 128 字节 struct signalfd_siginfo 逐条出队匹配的待决信号。
#[allow(clippy::too_many_arguments)]
fn read_signalfd(
    space: &UserAddressSpace,
    fs: &crate::fs::context::Context,
    signal: &mut crate::task::signal::SignalGroup,
    thread: &mut crate::task::ThreadRecord,
    fd: usize,
    buf: usize,
    count: usize,
    mask: u64,
    nonblock: bool,
) -> Result<usize, Errno> {
    const SIGINFO_SIZE: usize = 128;
    if count < SIGINFO_SIZE {
        return Err(Errno::Invalid);
    }
    let mut done = 0usize;
    while done + SIGINFO_SIZE <= count {
        let Some((sig, slot)) = crate::task::signal::peek_any(signal, &thread.signal, !mask) else {
            if done == 0 {
                return Err(if nonblock {
                    Errno::Again
                } else {
                    Errno::WouldBlock
                });
            }
            break;
        };
        let mut raw = [0u8; SIGINFO_SIZE];
        raw[0..4].copy_from_slice(&(sig as u32).to_ne_bytes());
        raw[4..8].copy_from_slice(&slot.errno.to_ne_bytes());
        raw[8..12].copy_from_slice(&slot.code.to_ne_bytes());
        raw[12..16].copy_from_slice(&slot.pid.to_ne_bytes());
        raw[40..44].copy_from_slice(&slot.status.to_ne_bytes());
        raw[72..80].copy_from_slice(&(slot.addr as u64).to_ne_bytes());
        let dst = buf.checked_add(done).ok_or(Errno::Fault)?;
        if user_access::copy_to_user(space, dst, &raw).is_err() {
            return if done > 0 {
                fs.bump_signalfd_gen(fd);
                Ok(done)
            } else {
                Err(Errno::Fault)
            };
        }
        let _ = crate::task::signal::take_any(signal, &mut thread.signal, !mask);
        done += SIGINFO_SIZE;
    }
    if done > 0 {
        fs.bump_signalfd_gen(fd);
    }
    Ok(done)
}

/// Result → Linux ABI 返回值：Ok(n) → n；Err(e) → -errno
pub(crate) fn to_abi(ret: Result<usize, Errno>) -> usize {
    match ret {
        Ok(n) => n,
        Err(e) => (-e.as_errno()) as usize,
    }
}
