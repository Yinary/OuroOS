//! 本地回环 IPv4 / IPv6与匿名 UNIX 域（AF_UNIX）套接字子系统：
//! 支持 UDP 数据报、TCP 字节流与 socketpair 匿名连接对。
//! 契约与支持范围见 docs/ostd-contracts.md。
#![deny(unsafe_code)]

use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};
use core::time::Duration;

use crate::{sync::DebugMutex, syscall::Errno};

pub(crate) mod inet;
use inet::{Endpoint, InetOptions};

pub const AF_UNSPEC: u16 = 0;
pub const AF_UNIX: u16 = 1;
pub const AF_INET6: u16 = 10;
pub const AF_INET: u16 = 2;
pub const AF_NETLINK: u16 = 16;

pub const SOCK_STREAM: i32 = 1;
pub const SOCK_DGRAM: i32 = 2;
pub const SOCK_RAW: i32 = 3;
pub const SOCK_NONBLOCK: usize = 0x800;
pub const SOCK_CLOEXEC: usize = 0x80000;

pub const IPPROTO_IP: i32 = 0;
pub const IPPROTO_TCP: i32 = 6;
pub const IPPROTO_UDP: i32 = 17;

pub const SOL_SOCKET: i32 = 1;
pub const SO_REUSEADDR: i32 = 2;
pub const SO_TYPE: i32 = 3;
pub const SO_ERROR: i32 = 4;
pub const SO_DONTROUTE: i32 = 5;
pub const SO_SNDBUF: i32 = 7;
pub const SO_RCVBUF: i32 = 8;
pub const SO_KEEPALIVE: i32 = 9;
pub const SO_LINGER: i32 = 13;
pub const SO_REUSEPORT: i32 = 15;
pub const SO_RCVLOWAT: i32 = 18;
pub const SO_SNDLOWAT: i32 = 19;
pub const SO_RCVTIMEO_OLD: i32 = 20;
pub const SO_SNDTIMEO_OLD: i32 = 21;
pub const SO_RCVTIMEO_NEW: i32 = 66;
pub const SO_SNDTIMEO_NEW: i32 = 67;

pub const IP_TOS: i32 = 1;
pub const IP_TTL: i32 = 2;
pub const IP_MTU_DISCOVER: i32 = 10;
pub const IP_RECVERR: i32 = 11;

pub const TCP_NODELAY: i32 = 1;
pub const TCP_MAXSEG: i32 = 2;
pub const TCP_CORK: i32 = 3;
pub const TCP_KEEPIDLE: i32 = 4;
pub const TCP_KEEPINTVL: i32 = 5;
pub const TCP_KEEPCNT: i32 = 6;
pub const TCP_INFO: i32 = 11;
pub const TCP_CONGESTION: i32 = 13;

pub const SCM_RIGHTS: i32 = 1;

pub const MSG_OOB: u32 = 0x1;
pub const MSG_PEEK: u32 = 0x2;
pub const MSG_CTRUNC: u32 = 0x8;
pub const MSG_TRUNC: u32 = 0x20;
pub const MSG_DONTWAIT: u32 = 0x40;
pub const MSG_ERRQUEUE: u32 = 0x2000;
pub const MSG_NOSIGNAL: u32 = 0x4000;
pub const MSG_WAITFORONE: u32 = 0x10000;
pub const MSG_CMSG_CLOEXEC: u32 = 0x4000_0000;

pub const SHUT_RD: i32 = 0;
pub const SHUT_WR: i32 = 1;
pub const SHUT_RDWR: i32 = 2;

const EPHEMERAL_START: u16 = 49152;
const EPHEMERAL_END: u16 = 65535;
const STREAM_BUF_DEFAULT: usize = 1_048_576;
const UNIX_BUF_DEFAULT: usize = 131_072;
const MAX_FREE_BUFS: usize = 16;
const MAX_RECYCLE_BUF_CAP: usize = 262_144;
/// 回环接口默认 MSS：对齐回环 MTU 65536（65535 - IPv4/TCP 头），避免按以太网 1460 退化包长。
const TCP_DEFAULT_MSS: i32 = 65483;
const MAX_UDP_PAYLOAD: usize = 65507;
const MAX_UDP_QUEUE_BYTES: usize = 16 * 1024 * 1024;
const MAX_UDP_QUEUE_PACKETS: usize = 2048;

/// 套接字句柄标识，由全局表分配，关闭时回收。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SocketId(u64);

impl SocketId {
    /// 供调度器定向唤醒的唯一键（最高位置 1，避免与管道实例号碰撞）。
    pub fn wake_id(self) -> u64 {
        (1u64 << 63) | self.0
    }
}

/// 套接字地址：IPv4、匿名 UNIX 域或已绑定路径/抽象名 UNIX 域。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SocketAddr {
    Inet(core::net::SocketAddr),
    Unix,
    UnixPath(Vec<u8>),
}

/// 支持的传输层套接字类型。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SockType {
    Stream,
    Dgram,
}

struct UdpDatagram {
    src: Endpoint,
    data: Vec<u8>,
}

struct UdpSocket {
    local: Option<Endpoint>,
    peer: Option<Endpoint>,
    rx: VecDeque<UdpDatagram>,
    rx_bytes: usize,
}

struct StreamChunk {
    data: Vec<u8>,
    off: usize,
}

/// 分块流式接收队列：发送端直拷入复用缓冲并 O(1) 入队，接收端按切片直拷用户态并归还池。
struct StreamQueue {
    chunks: VecDeque<StreamChunk>,
    bytes: usize,
}

impl StreamQueue {
    fn new() -> Self {
        Self {
            chunks: VecDeque::new(),
            bytes: 0,
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.bytes == 0
    }

    #[inline]
    fn len(&self) -> usize {
        self.bytes
    }

    fn push_chunk(&mut self, data: Vec<u8>) -> Result<(), Errno> {
        let len = data.len();
        if len == 0 {
            return Ok(());
        }
        self.chunks.try_reserve(1).map_err(|_| Errno::NoMem)?;
        self.chunks.push_back(StreamChunk { data, off: 0 });
        self.bytes = self.bytes.saturating_add(len);
        Ok(())
    }

    /// 最多返回前两块的可读切片视图，供 `recvmsg_slices` 零中间缓冲交付。
    fn peek_two(&self, max_len: usize) -> (&[u8], &[u8]) {
        let Some(c0) = self.chunks.front() else {
            return (&[], &[]);
        };
        let s0_full = &c0.data[c0.off..];
        let take0 = max_len.min(s0_full.len());
        let s0 = &s0_full[..take0];
        let rem = max_len - take0;
        if rem == 0 {
            return (s0, &[]);
        }
        let Some(c1) = self.chunks.get(1) else {
            return (s0, &[]);
        };
        let s1_full = &c1.data[c1.off..];
        let take1 = rem.min(s1_full.len());
        (s0, &s1_full[..take1])
    }

    fn consume(&mut self, mut n: usize, free_bufs: &mut Vec<Vec<u8>>) {
        while n > 0 {
            let Some(front) = self.chunks.front_mut() else {
                break;
            };
            let avail = front.data.len() - front.off;
            if n < avail {
                front.off += n;
                self.bytes = self.bytes.saturating_sub(n);
                break;
            }
            n -= avail;
            self.bytes = self.bytes.saturating_sub(avail);
            if let Some(done) = self.chunks.pop_front() {
                recycle_buf(free_bufs, done.data);
            }
        }
    }
}

fn take_buf(free_bufs: &mut Vec<Vec<u8>>, len: usize) -> Result<Vec<u8>, Errno> {
    let small = len <= 4096;
    if let Some(pos) = free_bufs.iter().position(|b| {
        b.capacity() >= len
            && (!small || b.capacity() <= 8192)
            && (small || b.capacity() <= len.saturating_mul(2).max(16384))
    }) {
        let mut buf = free_bufs.swap_remove(pos);
        buf.resize(len, 0);
        return Ok(buf);
    }
    let mut buf = Vec::new();
    buf.try_reserve_exact(len).map_err(|_| Errno::NoMem)?;
    buf.resize(len, 0);
    Ok(buf)
}

fn recycle_buf(free_bufs: &mut Vec<Vec<u8>>, mut buf: Vec<u8>) {
    if buf.capacity() == 0
        || buf.capacity() > MAX_RECYCLE_BUF_CAP
        || free_bufs.len() >= MAX_FREE_BUFS
    {
        return;
    }
    buf.clear();
    if free_bufs.try_reserve(1).is_ok() {
        free_bufs.push(buf);
    }
}

enum TcpState {
    Unbound,
    Bound {
        local: Endpoint,
    },
    Listening {
        local: Endpoint,
        backlog: usize,
        accept_queue: VecDeque<SocketId>,
    },
    Connected {
        local: Endpoint,
        peer: Endpoint,
        peer_id: Option<SocketId>,
        rx: StreamQueue,
        peer_closed: bool,
    },
}

struct UnixDatagram {
    src: Option<Vec<u8>>,
    data: Vec<u8>,
    rights: Vec<crate::fs::context::Handle>,
}

enum SockKind {
    Udp(UdpSocket),
    Tcp(TcpState),
    UnixStream {
        local_path: Option<Vec<u8>>,
        accept_queue: Option<(usize, VecDeque<SocketId>)>,
        peer_id: Option<SocketId>,
        rx: VecDeque<u8>,
        rights: VecDeque<Vec<crate::fs::context::Handle>>,
        peer_closed: bool,
    },
    UnixDgram {
        local_path: Option<Vec<u8>>,
        peer_path: Option<Vec<u8>>,
        peer_id: Option<SocketId>,
        rx: VecDeque<UnixDatagram>,
        rx_bytes: usize,
        peer_closed: bool,
    },
    /// AF_NETLINK 极简接收队列套接字（服务 POSIX mq_notify(SIGEV_THREAD) 内核通知）。
    Netlink {
        rx: VecDeque<Vec<u8>>,
    },
}

struct SocketOptions {
    inet: InetOptions,
    reuse_addr: bool,
    reuse_port: bool,
    keep_alive: bool,
    dont_route: bool,
    linger: [i32; 2],
    rcv_lowat: i32,
    snd_lowat: i32,
    ip_tos: i32,
    ip_ttl: i32,
    ip_mtu_discover: i32,
    ip_recverr: bool,
    tcp_nodelay: bool,
    tcp_maxseg: i32,
    tcp_cork: bool,
    tcp_keepidle: i32,
    tcp_keepintvl: i32,
    tcp_keepcnt: i32,
    snd_buf: usize,
    rcv_buf: usize,
    rcv_timeout: Option<Duration>,
    snd_timeout: Option<Duration>,
    pending_error: i32,
}

impl Default for SocketOptions {
    fn default() -> Self {
        Self {
            inet: InetOptions::default(),
            reuse_addr: false,
            reuse_port: false,
            keep_alive: false,
            dont_route: false,
            linger: [0, 0],
            rcv_lowat: 1,
            snd_lowat: 1,
            ip_tos: 0,
            ip_ttl: 64,
            ip_mtu_discover: 1,
            ip_recverr: false,
            tcp_nodelay: false,
            tcp_maxseg: TCP_DEFAULT_MSS,
            tcp_cork: false,
            tcp_keepidle: 7200,
            tcp_keepintvl: 75,
            tcp_keepcnt: 9,
            snd_buf: STREAM_BUF_DEFAULT,
            rcv_buf: STREAM_BUF_DEFAULT,
            rcv_timeout: None,
            snd_timeout: None,
            pending_error: 0,
        }
    }
}

struct SocketEntry {
    kind: SockKind,
    opts: SocketOptions,
    shut_rd: bool,
    shut_wr: bool,
    read_waiters: bool,
    write_waiters: bool,
    poll_watched: bool,
}

impl SocketEntry {
    fn sock_type(&self) -> SockType {
        match self.kind {
            SockKind::Udp(_) | SockKind::UnixDgram { .. } | SockKind::Netlink { .. } => {
                SockType::Dgram
            }
            SockKind::Tcp(_) | SockKind::UnixStream { .. } => SockType::Stream,
        }
    }

    fn is_inet(&self) -> bool {
        matches!(self.kind, SockKind::Udp(_) | SockKind::Tcp(_))
    }

    fn local_addr(&self) -> Option<Endpoint> {
        match &self.kind {
            SockKind::Udp(u) => u.local,
            SockKind::Tcp(TcpState::Unbound) => None,
            SockKind::Tcp(TcpState::Bound { local })
            | SockKind::Tcp(TcpState::Listening { local, .. })
            | SockKind::Tcp(TcpState::Connected { local, .. }) => Some(*local),
            SockKind::UnixStream { .. } | SockKind::UnixDgram { .. } | SockKind::Netlink { .. } => {
                None
            }
        }
    }
}

struct NetState {
    next_id: u64,
    next_port: u16,
    sockets: BTreeMap<SocketId, SocketEntry>,
    free_bufs: Vec<Vec<u8>>,
}

impl NetState {
    const fn new() -> Self {
        Self {
            next_id: 1,
            next_port: EPHEMERAL_START,
            sockets: BTreeMap::new(),
            free_bufs: Vec::new(),
        }
    }

    fn alloc_id(&mut self) -> SocketId {
        let id = SocketId(self.next_id);
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    fn port_in_use(
        &self,
        sock_type: SockType,
        addr: Endpoint,
        ignore: SocketId,
        allow_reuse_addr: bool,
        allow_reuse_port: bool,
    ) -> bool {
        let dual = self
            .sockets
            .get(&ignore)
            .is_some_and(|e| e.opts.inet.dual());
        self.sockets.iter().any(|(&id, entry)| {
            if id == ignore || entry.sock_type() != sock_type {
                return false;
            }
            let Some(bound) = entry.local_addr() else {
                return false;
            };
            if bound.port != addr.port {
                return false;
            }
            let ip_overlap =
                bound.matches(addr.ip, entry.opts.inet.dual()) || addr.matches(bound.ip, dual);
            if !ip_overlap {
                return false;
            }
            if allow_reuse_port && entry.opts.reuse_port {
                return false;
            }
            // UDP 允许带 SO_REUSEADDR 共享端口（支持并行 UDP 流复用同一服务端口）
            if sock_type == SockType::Dgram
                && allow_reuse_addr
                && (entry.opts.reuse_addr
                    || matches!(&entry.kind, SockKind::Udp(u) if u.peer.is_some()))
            {
                return false;
            }
            // 已连接 TCP 套接字允许与同端口监听套接字共存（accept 派生端共享本地端口）
            if matches!(entry.kind, SockKind::Tcp(TcpState::Connected { .. })) {
                return false;
            }
            true
        })
    }

    fn alloc_ephemeral_port(
        &mut self,
        sock_type: SockType,
        ignore: SocketId,
    ) -> Result<u16, Errno> {
        let span = (EPHEMERAL_END - EPHEMERAL_START) as usize + 1;
        for _ in 0..span {
            let port = self.next_port;
            self.next_port = if port == EPHEMERAL_END {
                EPHEMERAL_START
            } else {
                port + 1
            };
            let candidate = Endpoint::any(
                self.sockets.get(&ignore).is_some_and(|e| e.opts.inet.v6),
                port,
            );
            if !self.port_in_use(sock_type, candidate, ignore, false, false) {
                return Ok(port);
            }
        }
        Err(Errno::AddrNotAvail)
    }

    fn find_udp_receiver(&self, dst: Endpoint, src: Endpoint) -> Option<SocketId> {
        // 标准 UDP 解复用顺序：先匹配已 connect 到精确对端 src 的套接字，
        // 再回退到未 connect（peer == None）的套接字；已 connect 到其他对端的跳过。
        let mut connected_wild = None;
        let mut unconnected_exact = None;
        let mut unconnected_wild = None;
        for (&id, entry) in &self.sockets {
            let SockKind::Udp(u) = &entry.kind else {
                continue;
            };
            let Some(local) = u.local else {
                continue;
            };
            if local.port != dst.port {
                continue;
            }
            let exact_ip = local.ip == dst.ip;
            let wild_ip = local.matches(dst.ip, entry.opts.inet.dual());
            if !exact_ip && !wild_ip {
                continue;
            }
            match u.peer {
                Some(peer) if peer == src => {
                    if exact_ip {
                        return Some(id);
                    }
                    connected_wild = Some(id);
                }
                Some(_) => continue,
                None => {
                    if exact_ip {
                        unconnected_exact = Some(id);
                    } else {
                        unconnected_wild = Some(id);
                    }
                }
            }
        }
        connected_wild.or(unconnected_exact).or(unconnected_wild)
    }

    fn find_tcp_listener(&self, dst: Endpoint) -> Option<SocketId> {
        let mut wildcard = None;
        for (&id, entry) in &self.sockets {
            let SockKind::Tcp(TcpState::Listening { local, .. }) = &entry.kind else {
                continue;
            };
            if local.port != dst.port {
                continue;
            }
            if local.ip == dst.ip {
                return Some(id);
            }
            if local.matches(dst.ip, entry.opts.inet.dual()) {
                wildcard = Some(id);
            }
        }
        wildcard
    }

    fn detach_peer(&mut self, peer_id: Option<SocketId>, reset: bool) {
        if let Some(pid) = peer_id {
            if let Some(peer) = self.sockets.get_mut(&pid) {
                match &mut peer.kind {
                    SockKind::Tcp(TcpState::Connected {
                        peer_id,
                        peer_closed,
                        ..
                    })
                    | SockKind::UnixStream {
                        peer_id,
                        peer_closed,
                        ..
                    }
                    | SockKind::UnixDgram {
                        peer_id,
                        peer_closed,
                        ..
                    } => {
                        *peer_id = None;
                        *peer_closed = true;
                    }
                    _ => {}
                }
                if reset {
                    peer.opts.pending_error = 104; // ECONNRESET
                }
            }
        }
    }
}

static NET: DebugMutex<NetState> = DebugMutex::new("NET", NetState::new());

/// 检查描述符是否引用 TCP 端点，用于发送目的地址的处理。
pub fn is_tcp(id: SocketId) -> bool {
    NET.lock()
        .sockets
        .get(&id)
        .is_some_and(|e| matches!(e.kind, SockKind::Tcp(_)))
}

/// 创建新的 AF_INET 套接字。
pub fn create(sock_type: SockType, v6: bool) -> Result<SocketId, Errno> {
    let mut net = NET.lock();
    let id = net.alloc_id();
    let kind = match sock_type {
        SockType::Dgram => SockKind::Udp(UdpSocket {
            local: None,
            peer: None,
            rx: VecDeque::new(),
            rx_bytes: 0,
        }),
        SockType::Stream => SockKind::Tcp(TcpState::Unbound),
    };
    net.sockets.insert(
        id,
        SocketEntry {
            kind,
            opts: SocketOptions {
                inet: InetOptions::for_family(v6),
                ..Default::default()
            },
            shut_rd: false,
            shut_wr: false,
            read_waiters: false,
            write_waiters: false,
            poll_watched: false,
        },
    );
    Ok(id)
}

/// 创建未连接的 AF_UNIX 套接字（支持 SOCK_STREAM 与 SOCK_DGRAM）。
pub fn create_unix(sock_type: SockType) -> Result<SocketId, Errno> {
    let mut net = NET.lock();
    let id = net.alloc_id();
    let kind = match sock_type {
        SockType::Stream => SockKind::UnixStream {
            local_path: None,
            accept_queue: None,
            peer_id: None,
            rx: VecDeque::new(),
            rights: VecDeque::new(),
            peer_closed: false,
        },
        SockType::Dgram => SockKind::UnixDgram {
            local_path: None,
            peer_path: None,
            peer_id: None,
            rx: VecDeque::new(),
            rx_bytes: 0,
            peer_closed: false,
        },
    };
    net.sockets.insert(
        id,
        SocketEntry {
            kind,
            opts: SocketOptions {
                snd_buf: UNIX_BUF_DEFAULT,
                rcv_buf: UNIX_BUF_DEFAULT,
                ..SocketOptions::default()
            },
            shut_rd: false,
            shut_wr: false,
            read_waiters: false,
            write_waiters: false,
            poll_watched: false,
        },
    );
    Ok(id)
}

/// 创建一对已互连的匿名 AF_UNIX 套接字（支持 SOCK_STREAM 与 SOCK_DGRAM）。
pub fn create_unix_pair(sock_type: SockType) -> Result<(SocketId, SocketId), Errno> {
    let mut net = NET.lock();
    let id0 = net.alloc_id();
    let id1 = net.alloc_id();
    let make_entry = |peer: SocketId| SocketEntry {
        kind: match sock_type {
            SockType::Stream => SockKind::UnixStream {
                local_path: None,
                accept_queue: None,
                peer_id: Some(peer),
                rx: VecDeque::new(),
                rights: VecDeque::new(),
                peer_closed: false,
            },
            SockType::Dgram => SockKind::UnixDgram {
                local_path: None,
                peer_path: None,
                peer_id: Some(peer),
                rx: VecDeque::new(),
                rx_bytes: 0,
                peer_closed: false,
            },
        },
        opts: SocketOptions {
            snd_buf: UNIX_BUF_DEFAULT,
            rcv_buf: UNIX_BUF_DEFAULT,
            ..SocketOptions::default()
        },
        shut_rd: false,
        shut_wr: false,
        read_waiters: false,
        write_waiters: false,
        poll_watched: false,
    };
    net.sockets.insert(id0, make_entry(id1));
    net.sockets.insert(id1, make_entry(id0));
    Ok((id0, id1))
}

/// 创建极简 AF_NETLINK 套接字，用于接收内核异步通知报文（如 mq_notify(SIGEV_THREAD)）。
pub fn create_netlink() -> Result<SocketId, Errno> {
    let mut net = NET.lock();
    let id = net.alloc_id();
    net.sockets.insert(
        id,
        SocketEntry {
            kind: SockKind::Netlink {
                rx: VecDeque::new(),
            },
            opts: SocketOptions::default(),
            shut_rd: false,
            shut_wr: false,
            read_waiters: false,
            write_waiters: false,
            poll_watched: false,
        },
    );
    Ok(id)
}

/// 判断给定套接字是否为 AF_NETLINK 套接字。
pub fn is_netlink(id: SocketId) -> bool {
    NET.lock()
        .sockets
        .get(&id)
        .is_some_and(|e| matches!(e.kind, SockKind::Netlink { .. }))
}

/// 由内核直接向 AF_NETLINK 套接字投递一条报文并唤醒等待读取者。
pub fn enqueue_netlink(id: SocketId, data: &[u8]) -> Result<(), Errno> {
    let mut net = NET.lock();
    let entry = net.sockets.get_mut(&id).ok_or(Errno::BadF)?;
    let SockKind::Netlink { rx } = &mut entry.kind else {
        return Err(Errno::BadF);
    };
    if entry.shut_rd || rx.len() >= MAX_UDP_QUEUE_PACKETS {
        return Ok(());
    }
    let mut payload = Vec::new();
    payload
        .try_reserve_exact(data.len())
        .map_err(|_| Errno::NoMem)?;
    payload.extend_from_slice(data);
    rx.push_back(payload);
    crate::task::sched::request_pipe_id_wake(id.wake_id());
    Ok(())
}

/// 返回套接字是否处于已连接状态（供 splice 校验流式/已连接套接字）。
pub fn is_connected(id: SocketId) -> bool {
    let net = NET.lock();
    let Some(entry) = net.sockets.get(&id) else {
        return false;
    };
    matches!(
        entry.kind,
        SockKind::Tcp(TcpState::Connected { .. })
            | SockKind::UnixStream {
                peer_id: Some(_),
                ..
            }
            | SockKind::UnixDgram {
                peer_id: Some(_),
                ..
            }
    )
}

/// 返回套接字是否为 AF_UNIX 域。
pub fn is_unix(id: SocketId) -> Result<bool, Errno> {
    let net = NET.lock();
    let entry = net.sockets.get(&id).ok_or(Errno::BadF)?;
    Ok(matches!(
        entry.kind,
        SockKind::UnixStream { .. } | SockKind::UnixDgram { .. }
    ))
}

/// 关闭套接字并通知对端或清理待接收队列；将待释放的条目移出 NET 锁外析构，避免 SCM_RIGHTS 嵌套加锁死锁。
pub fn close(id: SocketId) {
    let mut dropped_servers = Vec::new();
    let mut notify_hup: Option<u64> = None;
    let dropped_entry = {
        let mut net = NET.lock();
        let Some(entry) = net.sockets.remove(&id) else {
            return;
        };
        let reset = entry.opts.linger[0] != 0 && entry.opts.linger[1] == 0;
        match &entry.kind {
            SockKind::Udp(_) | SockKind::Netlink { .. } => {
                crate::task::sched::request_pipe_id_wake(id.wake_id());
            }
            SockKind::Tcp(TcpState::Connected { peer_id, .. })
            | SockKind::UnixStream { peer_id, .. }
            | SockKind::UnixDgram { peer_id, .. } => {
                let peer_id = *peer_id;
                net.detach_peer(peer_id, reset);
                if let Some(pid) = peer_id {
                    crate::task::sched::request_pipe_id_wake(pid.wake_id());
                    notify_hup = Some(pid.wake_id());
                }
                crate::task::sched::request_pipe_id_wake(id.wake_id());
            }
            SockKind::Tcp(TcpState::Listening { accept_queue, .. }) => {
                for &queued in accept_queue {
                    if let Some(server) = net.sockets.remove(&queued) {
                        if let SockKind::Tcp(TcpState::Connected { peer_id, .. }) = server.kind {
                            net.detach_peer(peer_id, true);
                            if let Some(pid) = peer_id {
                                crate::task::sched::request_pipe_id_wake(pid.wake_id());
                            }
                        }
                        dropped_servers.push(server);
                    }
                }
                crate::task::sched::request_pipe_id_wake(id.wake_id());
            }
            SockKind::Tcp(TcpState::Unbound | TcpState::Bound { .. }) => {}
        }
        entry
    };
    drop(dropped_servers);
    drop(dropped_entry);
    if let Some(wid) = notify_hup {
        crate::fs::fasync::enqueue(
            wid,
            crate::fs::fasync::POLL_HUP,
            crate::fs::fasync::BAND_HUP,
        );
    }
}

/// 绑定本地 IPv4 地址；端口为 0 时自动分配临时端口。
pub fn bind(id: SocketId, addr: core::net::SocketAddr, privileged: bool) -> Result<(), Errno> {
    let mut net = NET.lock();
    let e = net.sockets.get(&id).ok_or(Errno::BadF)?;
    if !e.is_inet() {
        return Err(Errno::AfNoSupport);
    }
    let addr = e.opts.inet.endpoint(addr)?;
    if addr.port != 0 && addr.port < 1024 && !privileged {
        return Err(Errno::Access);
    }
    if !addr.is_loopback_or_any() {
        return Err(Errno::AddrNotAvail);
    }

    let (sock_type, reuse_addr, reuse_port) = {
        let entry = net.sockets.get(&id).ok_or(Errno::BadF)?;
        if !entry.is_inet() || entry.local_addr().is_some() {
            return Err(Errno::Invalid);
        }
        (
            entry.sock_type(),
            entry.opts.reuse_addr,
            entry.opts.reuse_port,
        )
    };
    let port = if addr.port == 0 {
        net.alloc_ephemeral_port(sock_type, id)?
    } else {
        if net.port_in_use(sock_type, addr, id, reuse_addr, reuse_port) {
            return Err(Errno::AddrInUse);
        }
        addr.port
    };
    let bound = Endpoint { ip: addr.ip, port };
    let entry = net.sockets.get_mut(&id).ok_or(Errno::BadF)?;
    match &mut entry.kind {
        SockKind::Udp(u) => u.local = Some(bound),
        SockKind::Tcp(state @ TcpState::Unbound) => *state = TcpState::Bound { local: bound },
        SockKind::Tcp(_)
        | SockKind::UnixStream { .. }
        | SockKind::UnixDgram { .. }
        | SockKind::Netlink { .. } => return Err(Errno::Invalid),
    }
    Ok(())
}

/// 绑定 AF_UNIX 套接字到本地规范路径或抽象名。
pub fn bind_unix(id: SocketId, path: Vec<u8>) -> Result<(), Errno> {
    if path.is_empty() {
        return Err(Errno::Invalid);
    }
    let mut net = NET.lock();
    let in_use = net.sockets.iter().any(|(&sid, e)| {
        sid != id
            && match &e.kind {
                SockKind::UnixStream {
                    local_path: Some(p),
                    ..
                }
                | SockKind::UnixDgram {
                    local_path: Some(p),
                    ..
                } => p == &path,
                _ => false,
            }
    });
    if in_use {
        return Err(Errno::AddrInUse);
    }
    let entry = net.sockets.get_mut(&id).ok_or(Errno::BadF)?;
    match &mut entry.kind {
        SockKind::UnixStream { local_path, .. } | SockKind::UnixDgram { local_path, .. } => {
            if local_path.is_some() {
                return Err(Errno::Invalid);
            }
            *local_path = Some(path);
            Ok(())
        }
        _ => Err(Errno::Invalid),
    }
}

/// 将 TCP 或已绑定 AF_UNIX 流式套接字置为监听状态；TCP 未绑定时自动绑定临时端口。
pub fn listen(id: SocketId, backlog: i32) -> Result<(), Errno> {
    let mut net = NET.lock();
    let backlog = backlog.clamp(1, 128) as usize;
    let needs_bind = match &net.sockets.get(&id).ok_or(Errno::BadF)?.kind {
        SockKind::Udp(_) | SockKind::UnixDgram { .. } | SockKind::Netlink { .. } => {
            return Err(Errno::NotSupported)
        }
        SockKind::Tcp(TcpState::Unbound) => true,
        SockKind::Tcp(TcpState::Bound { .. } | TcpState::Listening { .. }) => false,
        SockKind::UnixStream {
            local_path,
            peer_id,
            ..
        } => {
            if local_path.is_none() || peer_id.is_some() {
                return Err(Errno::Invalid);
            }
            false
        }
        SockKind::Tcp(TcpState::Connected { .. }) => return Err(Errno::Invalid),
    };
    let auto_port = if needs_bind {
        Some(net.alloc_ephemeral_port(SockType::Stream, id)?)
    } else {
        None
    };
    let entry = net.sockets.get_mut(&id).ok_or(Errno::BadF)?;
    match &mut entry.kind {
        SockKind::Tcp(state) => match state {
            TcpState::Unbound => {
                let port = auto_port.ok_or(Errno::AddrNotAvail)?;
                *state = TcpState::Listening {
                    local: Endpoint::any(entry.opts.inet.v6, port),
                    backlog,
                    accept_queue: VecDeque::new(),
                };
            }
            TcpState::Bound { local } => {
                let local = *local;
                *state = TcpState::Listening {
                    local,
                    backlog,
                    accept_queue: VecDeque::new(),
                };
            }
            TcpState::Listening {
                backlog: current, ..
            } => {
                *current = backlog;
            }
            TcpState::Connected { .. } => return Err(Errno::Invalid),
        },
        SockKind::UnixStream { accept_queue, .. } => match accept_queue {
            Some((current, _)) => *current = backlog,
            None => *accept_queue = Some((backlog, VecDeque::new())),
        },
        SockKind::Udp(_) | SockKind::UnixDgram { .. } | SockKind::Netlink { .. } => {
            return Err(Errno::NotSupported)
        }
    }
    Ok(())
}

/// 发起连接；支持 AF_INET UDP/TCP 与 AF_UNIX 路径/抽象名连接。
pub fn connect(id: SocketId, dst: Option<SocketAddr>, nonblock: bool) -> Result<(), Errno> {
    let mut net = NET.lock();
    if matches!(
        net.sockets.get(&id).ok_or(Errno::BadF)?.kind,
        SockKind::Netlink { .. }
    ) {
        return Err(Errno::NotSupported);
    }
    let is_unix_stream = matches!(
        net.sockets.get(&id).ok_or(Errno::BadF)?.kind,
        SockKind::UnixStream { .. }
    );
    let is_unix_dgram = matches!(
        net.sockets.get(&id).ok_or(Errno::BadF)?.kind,
        SockKind::UnixDgram { .. }
    );
    if is_unix_stream {
        let Some(SocketAddr::UnixPath(target)) = dst else {
            return Err(Errno::Invalid);
        };
        if let SockKind::UnixStream {
            peer_id,
            accept_queue,
            ..
        } = &net.sockets.get(&id).ok_or(Errno::BadF)?.kind
        {
            if peer_id.is_some() {
                return Err(Errno::IsConn);
            }
            if accept_queue.is_some() {
                return Err(Errno::Invalid);
            }
        }
        let listener_id = net
            .sockets
            .iter()
            .find_map(|(&sid, e)| match &e.kind {
                SockKind::UnixStream {
                    local_path: Some(p),
                    accept_queue: Some(_),
                    ..
                } if p == &target => Some(sid),
                _ => None,
            })
            .ok_or(Errno::ConnRefused)?;
        if let Some(SocketEntry {
            kind:
                SockKind::UnixStream {
                    accept_queue: Some((backlog, q)),
                    ..
                },
            ..
        }) = net.sockets.get(&listener_id)
        {
            if q.len() >= *backlog {
                return Err(if nonblock {
                    Errno::Again
                } else {
                    Errno::WouldBlock
                });
            }
        }
        let server_id = net.alloc_id();
        let server_entry = SocketEntry {
            kind: SockKind::UnixStream {
                local_path: Some(target),
                accept_queue: None,
                peer_id: Some(id),
                rx: VecDeque::new(),
                rights: VecDeque::new(),
                peer_closed: false,
            },
            opts: SocketOptions {
                snd_buf: UNIX_BUF_DEFAULT,
                rcv_buf: UNIX_BUF_DEFAULT,
                ..SocketOptions::default()
            },
            shut_rd: false,
            shut_wr: false,
            read_waiters: false,
            write_waiters: false,
            poll_watched: false,
        };
        net.sockets.insert(server_id, server_entry);
        if let Some(SocketEntry {
            kind: SockKind::UnixStream { peer_id, .. },
            ..
        }) = net.sockets.get_mut(&id)
        {
            *peer_id = Some(server_id);
        }
        if let Some(SocketEntry {
            kind:
                SockKind::UnixStream {
                    accept_queue: Some((_, q)),
                    ..
                },
            ..
        }) = net.sockets.get_mut(&listener_id)
        {
            q.push_back(server_id);
        }
        let wake_listener = listener_id.wake_id();
        crate::task::sched::request_pipe_id_wake(wake_listener);
        drop(net);
        crate::fs::fasync::enqueue(
            wake_listener,
            crate::fs::fasync::POLL_IN,
            crate::fs::fasync::BAND_IN,
        );
        return Ok(());
    }
    if is_unix_dgram {
        let Some(addr) = dst else {
            if let Some(SocketEntry {
                kind:
                    SockKind::UnixDgram {
                        peer_path, peer_id, ..
                    },
                ..
            }) = net.sockets.get_mut(&id)
            {
                *peer_path = None;
                *peer_id = None;
            }
            return Ok(());
        };
        let SocketAddr::UnixPath(target) = addr else {
            return Err(Errno::AfNoSupport);
        };
        let exists = net.sockets.values().any(|e| {
            matches!(
                &e.kind,
                SockKind::UnixDgram {
                    local_path: Some(p),
                    ..
                } if p == &target
            )
        });
        if !exists {
            return Err(Errno::ConnRefused);
        }
        if let Some(SocketEntry {
            kind: SockKind::UnixDgram { peer_path, .. },
            ..
        }) = net.sockets.get_mut(&id)
        {
            *peer_path = Some(target);
        }
        return Ok(());
    }
    let entry = net.sockets.get(&id).ok_or(Errno::BadF)?;
    let family = entry.opts.inet;
    let target = match dst {
        None => None,
        Some(SocketAddr::Inet(a)) => Some(family.endpoint(a)?),
        Some(_) => return Err(Errno::AfNoSupport),
    };
    if let (Some(local), Some(dst)) = (entry.local_addr(), target) {
        if !local.ip.is_unspecified() && local.ip.is_ipv6() != dst.ip.is_ipv6() {
            return Err(Errno::NetUnreach);
        }
    }
    let sock_type = entry.sock_type();
    if sock_type == SockType::Dgram {
        let Some(dst) = target else {
            // AF_UNSPEC 解除 UDP 默认对端绑定
            if let Some(SocketEntry {
                kind: SockKind::Udp(u),
                ..
            }) = net.sockets.get_mut(&id)
            {
                u.peer = None;
            }
            return Ok(());
        };
        if !dst.is_loopback_or_any() {
            return Err(Errno::NetUnreach);
        }
        let needs_bind = matches!(
            net.sockets.get(&id),
            Some(SocketEntry {
                kind: SockKind::Udp(u),
                ..
            }) if u.local.is_none()
        );
        let port = if needs_bind {
            Some(net.alloc_ephemeral_port(SockType::Dgram, id)?)
        } else {
            None
        };
        if let Some(SocketEntry {
            kind: SockKind::Udp(u),
            ..
        }) = net.sockets.get_mut(&id)
        {
            if let Some(p) = port {
                u.local = Some(Endpoint::any(dst.ip.is_ipv6(), p).resolve(dst.ip.is_ipv6()));
            }
            u.peer = Some(dst.resolve(dst.ip.is_ipv6()));
        }
        return Ok(());
    }

    // TCP 连接
    let dst = target.ok_or(Errno::AfNoSupport)?;
    let dst = dst.resolve(dst.ip.is_ipv6());
    if !dst.is_loopback_or_any() {
        return Err(Errno::NetUnreach);
    }
    if dst.port == 0 {
        return Err(Errno::ConnRefused);
    }
    let client_local = match &net.sockets.get(&id).ok_or(Errno::BadF)?.kind {
        SockKind::Tcp(TcpState::Unbound) => None,
        SockKind::Tcp(TcpState::Bound { local }) => Some(*local),
        SockKind::Tcp(TcpState::Connected { .. }) => return Err(Errno::IsConn),
        SockKind::Tcp(TcpState::Listening { .. }) => return Err(Errno::Invalid),
        SockKind::Udp(_)
        | SockKind::UnixStream { .. }
        | SockKind::UnixDgram { .. }
        | SockKind::Netlink { .. } => return Err(Errno::Invalid),
    };
    let listener_id = net.find_tcp_listener(dst).ok_or(Errno::ConnRefused)?;
    let listener = net.sockets.get(&listener_id).ok_or(Errno::ConnRefused)?;
    let listener_options = listener.opts.inet;
    let listener_local = match &listener.kind {
        SockKind::Tcp(TcpState::Listening {
            local,
            backlog,
            accept_queue,
        }) => {
            if accept_queue.len() >= *backlog {
                return Err(if nonblock {
                    Errno::Again
                } else {
                    Errno::WouldBlock
                });
            }
            Endpoint {
                ip: dst.ip,
                port: local.port,
            }
        }
        _ => return Err(Errno::ConnRefused),
    };
    let client_local = match client_local {
        Some(local) => local.resolve(dst.ip.is_ipv6()),
        None => Endpoint::any(
            dst.ip.is_ipv6(),
            net.alloc_ephemeral_port(SockType::Stream, id)?,
        )
        .resolve(dst.ip.is_ipv6()),
    };
    let server_id = net.alloc_id();
    let server_entry = SocketEntry {
        kind: SockKind::Tcp(TcpState::Connected {
            local: listener_local,
            peer: client_local,
            peer_id: Some(id),
            rx: StreamQueue::new(),
            peer_closed: false,
        }),
        opts: SocketOptions {
            inet: listener_options,
            ..Default::default()
        },
        shut_rd: false,
        shut_wr: false,
        read_waiters: false,
        write_waiters: false,
        poll_watched: false,
    };
    net.sockets.insert(server_id, server_entry);
    if let Some(client) = net.sockets.get_mut(&id) {
        client.kind = SockKind::Tcp(TcpState::Connected {
            local: client_local,
            peer: listener_local,
            peer_id: Some(server_id),
            rx: StreamQueue::new(),
            peer_closed: false,
        });
    }
    if let Some(SocketEntry {
        kind: SockKind::Tcp(TcpState::Listening { accept_queue, .. }),
        ..
    }) = net.sockets.get_mut(&listener_id)
    {
        accept_queue.push_back(server_id);
    }
    let wake_listener = listener_id.wake_id();
    crate::task::sched::request_pipe_id_wake(wake_listener);
    drop(net);
    crate::fs::fasync::enqueue(
        wake_listener,
        crate::fs::fasync::POLL_IN,
        crate::fs::fasync::BAND_IN,
    );
    if nonblock {
        Err(Errno::InProgress)
    } else {
        Ok(())
    }
}

/// 从监听队列取出一条已建立的 TCP 或 AF_UNIX 连接并返回新建服务端套接字与对端地址。
pub fn accept(id: SocketId, nonblock: bool) -> Result<(SocketId, SocketAddr), Errno> {
    let mut net = NET.lock();
    let (server_id, is_unix) = match &mut net.sockets.get_mut(&id).ok_or(Errno::BadF)?.kind {
        SockKind::Udp(_) | SockKind::UnixDgram { .. } | SockKind::Netlink { .. } => {
            return Err(Errno::NotSupported)
        }
        SockKind::Tcp(TcpState::Listening { accept_queue, .. }) => match accept_queue.pop_front() {
            Some(sid) => (sid, false),
            None => {
                return Err(if nonblock {
                    Errno::Again
                } else {
                    Errno::WouldBlock
                });
            }
        },
        SockKind::UnixStream {
            accept_queue: Some((_, q)),
            ..
        } => match q.pop_front() {
            Some(sid) => (sid, true),
            None => {
                return Err(if nonblock {
                    Errno::Again
                } else {
                    Errno::WouldBlock
                });
            }
        },
        SockKind::Tcp(_) | SockKind::UnixStream { .. } => return Err(Errno::Invalid),
    };
    let peer = if is_unix {
        SocketAddr::Unix
    } else {
        let server = net.sockets.get(&server_id).ok_or(Errno::ConnReset)?;
        match &server.kind {
            SockKind::Tcp(TcpState::Connected { peer, .. }) => peer.wire(server.opts.inet.v6),
            _ => return Err(Errno::ConnReset),
        }
    };
    crate::task::sched::request_pipe_wake();
    Ok((server_id, peer))
}

/// 查询本地绑定地址；AF_INET 未绑定时返回 0.0.0.0:0，AF_UNIX 返回路径或匿名地址。
pub fn getsockname(id: SocketId) -> Result<SocketAddr, Errno> {
    let net = NET.lock();
    let entry = net.sockets.get(&id).ok_or(Errno::BadF)?;
    match &entry.kind {
        SockKind::UnixStream { local_path, .. } | SockKind::UnixDgram { local_path, .. } => {
            Ok(match local_path {
                Some(p) => SocketAddr::UnixPath(p.clone()),
                None => SocketAddr::Unix,
            })
        }
        _ => Ok(entry
            .local_addr()
            .unwrap_or(Endpoint::any(entry.opts.inet.v6, 0))
            .wire(entry.opts.inet.v6)),
    }
}

/// 查询已连接套接字的对端地址；未连接返回 ENOTCONN。
pub fn getpeername(id: SocketId) -> Result<SocketAddr, Errno> {
    let net = NET.lock();
    let entry = net.sockets.get(&id).ok_or(Errno::BadF)?;
    match &entry.kind {
        SockKind::Udp(u) => u
            .peer
            .map(|p| p.wire(entry.opts.inet.v6))
            .ok_or(Errno::NotConn),
        SockKind::Tcp(TcpState::Connected { peer, .. }) => Ok(peer.wire(entry.opts.inet.v6)),
        SockKind::Tcp(_) => Err(Errno::NotConn),
        SockKind::UnixStream { peer_id, .. } => {
            if let Some(pid) = peer_id {
                let p = net.sockets.get(pid).and_then(|e| match &e.kind {
                    SockKind::UnixStream { local_path, .. } => local_path.clone(),
                    _ => None,
                });
                Ok(match p {
                    Some(path) => SocketAddr::UnixPath(path),
                    None => SocketAddr::Unix,
                })
            } else {
                Err(Errno::NotConn)
            }
        }
        SockKind::UnixDgram {
            peer_id, peer_path, ..
        } => {
            if let Some(path) = peer_path {
                Ok(SocketAddr::UnixPath(path.clone()))
            } else if peer_id.is_some() {
                Ok(SocketAddr::Unix)
            } else {
                Err(Errno::NotConn)
            }
        }
        SockKind::Netlink { .. } => Err(Errno::NotConn),
    }
}

/// 向套接字发送数据；支持 UDP/AF_UNIX 指定目的地址与 TCP/AF_UNIX 流写入。
pub fn sendto(
    id: SocketId,
    data: &[u8],
    flags: u32,
    dst: Option<SocketAddr>,
    nonblock: bool,
) -> Result<usize, Errno> {
    sendmsg_with_rights(id, data, flags, dst, nonblock, Vec::new())
}

/// 零中间缓冲发送：由调用方通过 `fill` 直接把用户态字节拷入复用的套接字块缓冲。
pub fn sendto_from(
    id: SocketId,
    data_len: usize,
    flags: u32,
    dst: Option<SocketAddr>,
    nonblock: bool,
    fill: impl FnOnce(&mut [u8]) -> Result<(), Errno>,
) -> Result<usize, Errno> {
    sendto_from_with_rights(id, data_len, flags, dst, nonblock, Vec::new(), fill)
}

/// 向套接字发送数据并可选附带 AF_UNIX SCM_RIGHTS 文件句柄。
pub fn sendmsg_with_rights(
    id: SocketId,
    data: &[u8],
    flags: u32,
    dst: Option<SocketAddr>,
    nonblock: bool,
    rights: Vec<crate::fs::context::Handle>,
) -> Result<usize, Errno> {
    sendto_from_with_rights(id, data.len(), flags, dst, nonblock, rights, |dst_buf| {
        dst_buf.copy_from_slice(&data[..dst_buf.len()]);
        Ok(())
    })
}

fn sendto_from_with_rights(
    id: SocketId,
    data_len: usize,
    flags: u32,
    dst: Option<SocketAddr>,
    nonblock: bool,
    rights: Vec<crate::fs::context::Handle>,
    fill: impl FnOnce(&mut [u8]) -> Result<(), Errno>,
) -> Result<usize, Errno> {
    let mut unused_rights = rights;
    let mut notify_peer: Option<u64> = None;
    let res = (|| {
        let dontwait = nonblock || (flags & MSG_DONTWAIT != 0);
        let mut net = NET.lock();
        let entry = net.sockets.get(&id).ok_or(Errno::BadF)?;
        if entry.shut_wr {
            return Err(Errno::Pipe);
        }
        let is_unix_sock = matches!(
            entry.kind,
            SockKind::UnixStream { .. } | SockKind::UnixDgram { .. }
        );
        if !unused_rights.is_empty() && !is_unix_sock {
            return Err(Errno::Invalid);
        }
        if flags & MSG_OOB != 0 {
            return Err(if matches!(entry.kind, SockKind::Tcp(_)) {
                Errno::Invalid
            } else {
                Errno::NotSupported
            });
        }
        if flags & MSG_ERRQUEUE != 0 {
            return Err(
                if matches!(entry.kind, SockKind::Udp(_) | SockKind::Tcp(_)) {
                    Errno::Again
                } else {
                    Errno::NotSupported
                },
            );
        }
        match &entry.kind {
            SockKind::Udp(u) => {
                if data_len > MAX_UDP_PAYLOAD {
                    return Err(Errno::MsgSize);
                }
                let target = match dst {
                    Some(SocketAddr::Inet(d)) => entry.opts.inet.endpoint(d)?,
                    Some(_) => return Err(Errno::AfNoSupport),
                    None => u.peer.ok_or(Errno::DestAddrReq)?,
                };
                if !target.is_loopback_or_any() {
                    return Err(Errno::NetUnreach);
                }
                let target = target.resolve(target.ip.is_ipv6());
                let sender_local = match u.local {
                    Some(local) => local,
                    None => {
                        let port = net.alloc_ephemeral_port(SockType::Dgram, id)?;
                        let local = Endpoint::any(target.ip.is_ipv6(), port);
                        if let Some(SocketEntry {
                            kind: SockKind::Udp(u_mut),
                            ..
                        }) = net.sockets.get_mut(&id)
                        {
                            u_mut.local = Some(local);
                        }
                        local
                    }
                };
                if !sender_local.ip.is_unspecified()
                    && sender_local.ip.is_ipv6() != target.ip.is_ipv6()
                {
                    return Err(Errno::NetUnreach);
                }
                let src = sender_local.resolve(target.ip.is_ipv6());
                let recv_id = net.find_udp_receiver(target, src);
                let mut payload = take_buf(&mut net.free_bufs, data_len)?;
                if data_len > 0 {
                    if let Err(e) = fill(&mut payload) {
                        recycle_buf(&mut net.free_bufs, payload);
                        return Err(e);
                    }
                }
                if let Some(recv_id) = recv_id {
                    let NetState {
                        sockets, free_bufs, ..
                    } = &mut *net;
                    if let Some(recv_entry) = sockets.get_mut(&recv_id) {
                        if !recv_entry.shut_rd {
                            if let SockKind::Udp(recv_u) = &mut recv_entry.kind {
                                if recv_u.rx.len() < MAX_UDP_QUEUE_PACKETS
                                    && recv_u.rx_bytes.saturating_add(payload.len())
                                        <= MAX_UDP_QUEUE_BYTES
                                {
                                    let was_empty = recv_u.rx.is_empty();
                                    recv_u.rx_bytes += payload.len();
                                    recv_u.rx.push_back(UdpDatagram { src, data: payload });
                                    let wid = recv_id.wake_id();
                                    if was_empty
                                        || recv_entry.read_waiters
                                        || recv_entry.poll_watched
                                    {
                                        recv_entry.read_waiters = false;
                                        crate::task::sched::request_pipe_id_wake(wid);
                                    }
                                    notify_peer = Some(wid);
                                    return Ok(data_len);
                                }
                            }
                        }
                    }
                    recycle_buf(free_bufs, payload);
                } else {
                    recycle_buf(&mut net.free_bufs, payload);
                }
                Ok(data_len)
            }
            SockKind::Tcp(TcpState::Connected {
                peer_id,
                peer_closed,
                ..
            })
            | SockKind::UnixStream {
                peer_id,
                peer_closed,
                ..
            } => {
                let is_unix = matches!(entry.kind, SockKind::UnixStream { .. });
                if is_unix && dst.is_some() {
                    return Err(if peer_id.is_some() {
                        Errno::IsConn
                    } else {
                        Errno::NotConn
                    });
                }
                if *peer_closed && peer_id.is_none() {
                    return Err(Errno::Pipe);
                }
                let Some(pid) = *peer_id else {
                    return Err(if is_unix { Errno::NotConn } else { Errno::Pipe });
                };
                if data_len == 0 && unused_rights.is_empty() {
                    return Ok(0);
                }
                let NetState {
                    sockets, free_bufs, ..
                } = &mut *net;
                let (avail, cap, peer_is_tcp) = {
                    let peer = sockets.get(&pid).ok_or(Errno::Pipe)?;
                    if peer.shut_rd {
                        return Err(Errno::Pipe);
                    }
                    let cap = peer.opts.rcv_buf.max(4096);
                    match &peer.kind {
                        SockKind::Tcp(TcpState::Connected { rx, .. }) => {
                            (cap.saturating_sub(rx.len()), cap, true)
                        }
                        SockKind::UnixStream { rx, .. } => {
                            (cap.saturating_sub(rx.len()), cap, false)
                        }
                        _ => return Err(Errno::Pipe),
                    }
                };
                if peer_is_tcp {
                    let min_need = if !dontwait && data_len <= cap / 2 {
                        data_len
                    } else {
                        1
                    };
                    if avail < min_need {
                        if !dontwait {
                            if let Some(sender) = sockets.get_mut(&id) {
                                sender.write_waiters = true;
                            }
                            return Err(Errno::WouldBlock);
                        }
                        return Err(Errno::Again);
                    }
                    let count = data_len.min(avail);
                    let mut chunk = take_buf(free_bufs, count)?;
                    if let Err(e) = fill(&mut chunk) {
                        recycle_buf(free_bufs, chunk);
                        return Err(e);
                    }
                    let peer = sockets.get_mut(&pid).ok_or(Errno::Pipe)?;
                    let SockKind::Tcp(TcpState::Connected { rx, .. }) = &mut peer.kind else {
                        recycle_buf(free_bufs, chunk);
                        return Err(Errno::Pipe);
                    };
                    let was_empty = rx.is_empty();
                    rx.push_chunk(chunk)?;
                    let wid = pid.wake_id();
                    if was_empty || peer.read_waiters || peer.poll_watched {
                        peer.read_waiters = false;
                        crate::task::sched::request_pipe_id_wake(wid);
                    }
                    notify_peer = Some(wid);
                    Ok(count)
                } else {
                    let count = if data_len == 0 {
                        0
                    } else {
                        let min_need = if !dontwait && data_len <= cap / 2 {
                            data_len
                        } else {
                            1
                        };
                        if avail < min_need {
                            if !dontwait {
                                if let Some(sender) = sockets.get_mut(&id) {
                                    sender.write_waiters = true;
                                }
                                return Err(Errno::WouldBlock);
                            }
                            return Err(Errno::Again);
                        }
                        data_len.min(avail)
                    };
                    let mut tmp = if count > 0 {
                        let mut b = take_buf(free_bufs, count)?;
                        if let Err(e) = fill(&mut b) {
                            recycle_buf(free_bufs, b);
                            return Err(e);
                        }
                        Some(b)
                    } else {
                        None
                    };
                    let peer = sockets.get_mut(&pid).ok_or(Errno::Pipe)?;
                    let SockKind::UnixStream {
                        rx,
                        rights: peer_rights,
                        ..
                    } = &mut peer.kind
                    else {
                        if let Some(b) = tmp {
                            recycle_buf(free_bufs, b);
                        }
                        return Err(Errno::Pipe);
                    };
                    let was_empty = rx.is_empty() && peer_rights.is_empty();
                    if let Some(b) = tmp.take() {
                        if rx.try_reserve(b.len()).is_err() {
                            recycle_buf(free_bufs, b);
                            return Err(Errno::NoMem);
                        }
                        rx.extend(&b);
                        recycle_buf(free_bufs, b);
                    }
                    if !unused_rights.is_empty() {
                        peer_rights.try_reserve(1).map_err(|_| Errno::NoMem)?;
                        peer_rights.push_back(core::mem::take(&mut unused_rights));
                    }
                    let wid = pid.wake_id();
                    if was_empty || peer.read_waiters || peer.poll_watched {
                        peer.read_waiters = false;
                        crate::task::sched::request_pipe_id_wake(wid);
                    }
                    notify_peer = Some(wid);
                    Ok(count)
                }
            }
            SockKind::UnixDgram {
                local_path,
                peer_path,
                peer_id,
                peer_closed,
                ..
            } => {
                let sender_path = local_path.clone();
                let pid = match dst {
                    Some(SocketAddr::UnixPath(target)) => {
                        if peer_id.is_some() {
                            return Err(Errno::IsConn);
                        }
                        net.sockets
                            .iter()
                            .find_map(|(&sid, e)| match &e.kind {
                                SockKind::UnixDgram {
                                    local_path: Some(p),
                                    ..
                                } if p == &target => Some(sid),
                                _ => None,
                            })
                            .ok_or(Errno::ConnRefused)?
                    }
                    Some(_) => return Err(Errno::AfNoSupport),
                    None => {
                        if *peer_closed {
                            return Err(Errno::Pipe);
                        }
                        if let Some(pid) = *peer_id {
                            pid
                        } else if let Some(target) = peer_path.clone() {
                            net.sockets
                                .iter()
                                .find_map(|(&sid, e)| match &e.kind {
                                    SockKind::UnixDgram {
                                        local_path: Some(p),
                                        ..
                                    } if p == &target => Some(sid),
                                    _ => None,
                                })
                                .ok_or(Errno::ConnRefused)?
                        } else {
                            return Err(Errno::DestAddrReq);
                        }
                    }
                };
                let NetState {
                    sockets, free_bufs, ..
                } = &mut *net;
                {
                    let peer = sockets.get(&pid).ok_or(Errno::Pipe)?;
                    let cap = peer.opts.rcv_buf.max(4096);
                    if data_len > cap {
                        return Err(Errno::MsgSize);
                    }
                    if peer.shut_rd {
                        return Err(Errno::Pipe);
                    }
                    let SockKind::UnixDgram { rx, rx_bytes, .. } = &peer.kind else {
                        return Err(Errno::Pipe);
                    };
                    if rx.len() >= MAX_UDP_QUEUE_PACKETS || rx_bytes.saturating_add(data_len) > cap
                    {
                        if !dontwait {
                            if let Some(sender) = sockets.get_mut(&id) {
                                sender.write_waiters = true;
                            }
                            return Err(Errno::WouldBlock);
                        }
                        return Err(Errno::Again);
                    }
                }
                let mut payload = take_buf(free_bufs, data_len)?;
                if data_len > 0 {
                    if let Err(e) = fill(&mut payload) {
                        recycle_buf(free_bufs, payload);
                        return Err(e);
                    }
                }
                let peer = sockets.get_mut(&pid).ok_or(Errno::Pipe)?;
                let SockKind::UnixDgram { rx, rx_bytes, .. } = &mut peer.kind else {
                    recycle_buf(free_bufs, payload);
                    return Err(Errno::Pipe);
                };
                rx.try_reserve(1).map_err(|_| Errno::NoMem)?;
                let was_empty = rx.is_empty();
                *rx_bytes += payload.len();
                rx.push_back(UnixDatagram {
                    src: sender_path,
                    data: payload,
                    rights: core::mem::take(&mut unused_rights),
                });
                let wid = pid.wake_id();
                if was_empty || peer.read_waiters || peer.poll_watched {
                    peer.read_waiters = false;
                    crate::task::sched::request_pipe_id_wake(wid);
                }
                notify_peer = Some(wid);
                Ok(data_len)
            }
            SockKind::Tcp(_) => Err(Errno::Pipe),
            SockKind::Netlink { .. } => Err(Errno::NotSupported),
        }
    })();
    drop(unused_rights);
    if let Some(wid) = notify_peer {
        crate::fs::fasync::enqueue(wid, crate::fs::fasync::POLL_IN, crate::fs::fasync::BAND_IN);
    }
    res
}

/// 零中间缓冲接收：直接把接收队列中的 1~2 段切片交给交付回调（消除中间堆缓冲分配与二次拷贝）。
pub fn recvfrom_slices(
    id: SocketId,
    max_len: usize,
    flags: u32,
    nonblock: bool,
    deliver: impl FnOnce(&[u8], &[u8], Option<SocketAddr>) -> Result<usize, Errno>,
) -> Result<usize, Errno> {
    recvmsg_slices(
        id,
        max_len,
        flags,
        nonblock,
        |s1, s2, _orig, src, _trunc, _rights| deliver(s1, s2, src),
    )
}

/// 从套接字接收数据并在交付回调成功后消费缓冲；UDP/AF_UNIX 返回来源地址。
pub fn recvfrom(
    id: SocketId,
    buf: &mut [u8],
    flags: u32,
    nonblock: bool,
    deliver: impl FnOnce(&[u8], Option<SocketAddr>) -> Result<usize, Errno>,
) -> Result<usize, Errno> {
    recvmsg_ext(
        id,
        buf,
        flags,
        nonblock,
        |data, _orig, src, _trunc, _rights| deliver(data, src),
    )
}

/// 从套接字接收数据与附属句柄，支持 MSG_PEEK、MSG_TRUNC 与 AF_UNIX SCM_RIGHTS。
pub fn recvmsg_ext(
    id: SocketId,
    buf: &mut [u8],
    flags: u32,
    nonblock: bool,
    deliver: impl FnOnce(
        &[u8],
        usize,
        Option<SocketAddr>,
        bool,
        &[crate::fs::context::Handle],
    ) -> Result<usize, Errno>,
) -> Result<usize, Errno> {
    recvmsg_slices(
        id,
        buf.len(),
        flags,
        nonblock,
        |s1, s2, orig, src, trunc, rights| {
            let n1 = s1.len();
            let n2 = s2.len();
            if n1 > 0 {
                buf[..n1].copy_from_slice(s1);
            }
            if n2 > 0 {
                buf[n1..n1 + n2].copy_from_slice(s2);
            }
            deliver(&buf[..n1 + n2], orig, src, trunc, rights)
        },
    )
}

/// 从套接字直接按切片视图交付接收数据与附属句柄，避免中间整块拷贝。
pub fn recvmsg_slices(
    id: SocketId,
    max_len: usize,
    flags: u32,
    nonblock: bool,
    deliver: impl FnOnce(
        &[u8],
        &[u8],
        usize,
        Option<SocketAddr>,
        bool,
        &[crate::fs::context::Handle],
    ) -> Result<usize, Errno>,
) -> Result<usize, Errno> {
    let mut dropped_rights: Vec<crate::fs::context::Handle> = Vec::new();
    let res = (|| {
        let dontwait = nonblock || (flags & MSG_DONTWAIT != 0);
        let peek = flags & MSG_PEEK != 0;
        let report_trunc = flags & MSG_TRUNC != 0;
        let mut net = NET.lock();
        let NetState {
            sockets, free_bufs, ..
        } = &mut *net;
        let entry = sockets.get_mut(&id).ok_or(Errno::BadF)?;
        let shut_rd = entry.shut_rd;
        if flags & MSG_OOB != 0 {
            return Err(if matches!(entry.kind, SockKind::Tcp(_)) {
                Errno::Invalid
            } else {
                Errno::NotSupported
            });
        }
        if flags & MSG_ERRQUEUE != 0 {
            return Err(
                if matches!(entry.kind, SockKind::Udp(_) | SockKind::Tcp(_)) {
                    Errno::Again
                } else {
                    Errno::NotSupported
                },
            );
        }
        let mut maybe_wake_peer: Option<SocketId> = None;
        let out = match &mut entry.kind {
            SockKind::Udp(u) => {
                let Some(front) = u.rx.front() else {
                    if shut_rd {
                        return deliver(&[], &[], 0, None, false, &[]);
                    }
                    if !dontwait {
                        entry.read_waiters = true;
                        return Err(Errno::WouldBlock);
                    }
                    return Err(Errno::Again);
                };
                let src = front.src;
                let orig_len = front.data.len();
                let truncated = max_len < orig_len;
                let count = max_len.min(orig_len);
                let delivered = deliver(
                    &front.data[..count],
                    &[],
                    orig_len,
                    Some(src.wire(entry.opts.inet.v6)),
                    truncated,
                    &[],
                )?;
                if !peek {
                    if let Some(dgram) = u.rx.pop_front() {
                        u.rx_bytes = u.rx_bytes.saturating_sub(dgram.data.len());
                        recycle_buf(free_bufs, dgram.data);
                    }
                }
                Ok(if report_trunc { orig_len } else { delivered })
            }
            SockKind::Tcp(TcpState::Connected {
                peer_id,
                rx,
                peer_closed,
                ..
            }) => {
                if rx.is_empty() {
                    if *peer_closed || shut_rd {
                        return deliver(&[], &[], 0, None, false, &[]);
                    }
                    if !dontwait {
                        entry.read_waiters = true;
                        return Err(Errno::WouldBlock);
                    }
                    return Err(Errno::Again);
                }
                let (s1, s2) = rx.peek_two(max_len);
                let count = s1.len() + s2.len();
                let delivered = deliver(s1, s2, count, None, false, &[])?;
                if delivered > count {
                    return Err(Errno::Invalid);
                }
                if !peek {
                    rx.consume(delivered, free_bufs);
                    maybe_wake_peer = *peer_id;
                }
                Ok(delivered)
            }
            SockKind::UnixStream {
                peer_id,
                rx,
                rights,
                peer_closed,
                ..
            } => {
                if rx.is_empty() && rights.is_empty() {
                    if *peer_closed || shut_rd {
                        return deliver(&[], &[], 0, None, false, &[]);
                    }
                    if peer_id.is_none() {
                        return Err(Errno::NotConn);
                    }
                    if !dontwait {
                        entry.read_waiters = true;
                        return Err(Errno::WouldBlock);
                    }
                    return Err(Errno::Again);
                }
                let count = max_len.min(rx.len());
                let (first, second) = rx.as_slices();
                let take_first = count.min(first.len());
                let take_second = count - take_first;
                let front_rights = rights.front().map_or(&[][..], Vec::as_slice);
                let delivered = deliver(
                    &first[..take_first],
                    &second[..take_second],
                    count,
                    None,
                    false,
                    front_rights,
                )?;
                if delivered > count {
                    return Err(Errno::Invalid);
                }
                if !peek {
                    rx.drain(..delivered);
                    if let Some(popped) = rights.pop_front() {
                        dropped_rights = popped;
                    }
                    maybe_wake_peer = *peer_id;
                }
                Ok(delivered)
            }
            SockKind::UnixDgram {
                peer_id,
                rx,
                rx_bytes,
                ..
            } => {
                let Some(front) = rx.front() else {
                    if shut_rd {
                        return deliver(&[], &[], 0, None, false, &[]);
                    }
                    if !dontwait {
                        entry.read_waiters = true;
                        return Err(Errno::WouldBlock);
                    }
                    return Err(Errno::Again);
                };
                let orig_len = front.data.len();
                let truncated = max_len < orig_len;
                let count = max_len.min(orig_len);
                let src = front.src.clone().map(SocketAddr::UnixPath);
                let delivered = deliver(
                    &front.data[..count],
                    &[],
                    orig_len,
                    src,
                    truncated,
                    &front.rights,
                )?;
                if !peek {
                    if let Some(dgram) = rx.pop_front() {
                        *rx_bytes = rx_bytes.saturating_sub(dgram.data.len());
                        recycle_buf(free_bufs, dgram.data);
                        dropped_rights = dgram.rights;
                    }
                    maybe_wake_peer = *peer_id;
                }
                Ok(if report_trunc { orig_len } else { delivered })
            }
            SockKind::Netlink { rx } => {
                let Some(front) = rx.front() else {
                    if shut_rd {
                        return deliver(&[], &[], 0, None, false, &[]);
                    }
                    if !dontwait {
                        entry.read_waiters = true;
                        return Err(Errno::WouldBlock);
                    }
                    return Err(Errno::Again);
                };
                let orig_len = front.len();
                let truncated = max_len < orig_len;
                let count = max_len.min(orig_len);
                let delivered = deliver(&front[..count], &[], orig_len, None, truncated, &[])?;
                if !peek {
                    rx.pop_front();
                }
                Ok(if report_trunc { orig_len } else { delivered })
            }
            SockKind::Tcp(_) => Err(Errno::NotConn),
        };
        if let Some(pid) = maybe_wake_peer {
            if let Some(peer) = sockets.get_mut(&pid) {
                if peer.write_waiters || peer.poll_watched {
                    peer.write_waiters = false;
                    crate::task::sched::request_pipe_id_wake(pid.wake_id());
                }
            }
        }
        out
    })();
    drop(dropped_rights);
    res
}

/// 关闭套接字的读/写半双工方向。
pub fn shutdown(id: SocketId, how: i32) -> Result<(), Errno> {
    if !matches!(how, SHUT_RD | SHUT_WR | SHUT_RDWR) {
        return Err(Errno::Invalid);
    }
    let mut net = NET.lock();
    let (peer_to_wake, close_peer_wr) = {
        let entry = net.sockets.get_mut(&id).ok_or(Errno::BadF)?;
        if matches!(
            entry.kind,
            SockKind::Tcp(TcpState::Unbound | TcpState::Bound { .. })
        ) {
            return Err(Errno::NotConn);
        }
        if how == SHUT_RD || how == SHUT_RDWR {
            entry.shut_rd = true;
        }
        let close_wr = how == SHUT_WR || how == SHUT_RDWR;
        if close_wr {
            entry.shut_wr = true;
        }
        let peer_id = match entry.kind {
            SockKind::Tcp(TcpState::Connected { peer_id, .. })
            | SockKind::UnixStream { peer_id, .. }
            | SockKind::UnixDgram { peer_id, .. } => peer_id,
            _ => None,
        };
        (peer_id, close_wr)
    };
    if let Some(pid) = peer_to_wake {
        if close_peer_wr {
            if let Some(peer) = net.sockets.get_mut(&pid) {
                match &mut peer.kind {
                    SockKind::Tcp(TcpState::Connected { peer_closed, .. })
                    | SockKind::UnixStream { peer_closed, .. }
                    | SockKind::UnixDgram { peer_closed, .. } => {
                        *peer_closed = true;
                    }
                    _ => {}
                }
            }
        }
        crate::task::sched::request_pipe_id_wake(pid.wake_id());
    }
    crate::task::sched::request_pipe_id_wake(id.wake_id());
    let notify_wid = peer_to_wake.map(|p| p.wake_id());
    drop(net);
    if let Some(wid) = notify_wid {
        crate::fs::fasync::enqueue(
            wid,
            crate::fs::fasync::POLL_HUP,
            crate::fs::fasync::BAND_HUP,
        );
    }
    Ok(())
}

/// 解析 16 字节 struct timeval，零值表示无限等待。
fn parse_timeval(raw: &[u8]) -> Result<Option<Duration>, Errno> {
    if raw.len() < 16 {
        return Err(Errno::Invalid);
    }
    let sec = i64::from_ne_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    let usec = i64::from_ne_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]);
    if sec < 0 || !(0..1_000_000).contains(&usec) {
        return Err(Errno::Invalid);
    }
    if sec == 0 && usec == 0 {
        Ok(None)
    } else {
        Ok(Some(Duration::new(sec as u64, (usec as u32) * 1000)))
    }
}

fn encode_timeval(dur: Option<Duration>) -> [u8; 16] {
    let mut out = [0u8; 16];
    if let Some(d) = dur {
        out[0..8].copy_from_slice(&(d.as_secs() as i64).to_ne_bytes());
        out[8..16].copy_from_slice(&(d.subsec_micros() as i64).to_ne_bytes());
    }
    out
}

fn parse_i32(raw: &[u8]) -> Result<i32, Errno> {
    if raw.len() < 4 {
        return Err(Errno::Invalid);
    }
    Ok(i32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

/// 设置套接字选项（SOL_SOCKET / IPPROTO_IP / IPPROTO_TCP 常用子集）。
pub fn setsockopt(id: SocketId, level: i32, optname: i32, optval: &[u8]) -> Result<(), Errno> {
    let mut net = NET.lock();
    let entry = net.sockets.get_mut(&id).ok_or(Errno::BadF)?;
    if (level == IPPROTO_IP || level == IPPROTO_TCP) && !entry.is_inet() {
        return Err(Errno::NotSupported);
    }
    if level == IPPROTO_TCP && entry.sock_type() != SockType::Stream {
        return Err(Errno::NotSupported);
    }
    if level == inet::LEVEL {
        let bound = entry.local_addr().is_some();
        return entry.opts.inet.set(optname, parse_i32(optval)?, bound);
    }
    match (level, optname) {
        (SOL_SOCKET, SO_REUSEADDR) => entry.opts.reuse_addr = parse_i32(optval)? != 0,
        (SOL_SOCKET, SO_REUSEPORT) => entry.opts.reuse_port = parse_i32(optval)? != 0,
        (SOL_SOCKET, SO_KEEPALIVE) => entry.opts.keep_alive = parse_i32(optval)? != 0,
        (SOL_SOCKET, SO_DONTROUTE) => entry.opts.dont_route = parse_i32(optval)? != 0,
        (SOL_SOCKET, 1 | 6 | 10) => {
            // SO_DEBUG(1) / SO_BROADCAST(6) / SO_OOBINLINE(10)：校验整型选项长度。
            let _ = parse_i32(optval)?;
        }
        (SOL_SOCKET, SO_LINGER) => {
            if optval.len() < 8 {
                return Err(Errno::Invalid);
            }
            entry.opts.linger = [parse_i32(&optval[0..4])?, parse_i32(&optval[4..8])?];
        }
        (SOL_SOCKET, SO_RCVLOWAT) => {
            let v = parse_i32(optval)?;
            entry.opts.rcv_lowat = v.max(1);
        }
        (SOL_SOCKET, SO_SNDLOWAT) => {
            let v = parse_i32(optval)?;
            entry.opts.snd_lowat = v.max(1);
        }
        (SOL_SOCKET, SO_SNDBUF) => {
            // Linux 对请求缓冲大小翻倍以包含内核元数据开销。
            let v = parse_i32(optval)?.max(2048) as usize;
            entry.opts.snd_buf = v.saturating_mul(2).clamp(4096, 1024 * 1024);
        }
        (SOL_SOCKET, SO_RCVBUF) => {
            let v = parse_i32(optval)?.max(2048) as usize;
            entry.opts.rcv_buf = v.saturating_mul(2).clamp(4096, 1024 * 1024);
        }
        (SOL_SOCKET, SO_RCVTIMEO_OLD | SO_RCVTIMEO_NEW) => {
            entry.opts.rcv_timeout = parse_timeval(optval)?;
        }
        (SOL_SOCKET, SO_SNDTIMEO_OLD | SO_SNDTIMEO_NEW) => {
            entry.opts.snd_timeout = parse_timeval(optval)?;
        }
        (IPPROTO_IP, IP_TOS) => entry.opts.ip_tos = parse_i32(optval)?,
        (IPPROTO_IP, IP_TTL) => {
            let v = parse_i32(optval)?;
            if !(-1..=255).contains(&v) {
                return Err(Errno::Invalid);
            }
            entry.opts.ip_ttl = if v == -1 { 64 } else { v };
        }
        (IPPROTO_IP, IP_MTU_DISCOVER) => entry.opts.ip_mtu_discover = parse_i32(optval)?,
        (IPPROTO_IP, IP_RECVERR) => entry.opts.ip_recverr = parse_i32(optval)? != 0,
        (IPPROTO_TCP, TCP_NODELAY) => {
            if entry.sock_type() != SockType::Stream {
                return Err(Errno::NoProtoOpt);
            }
            entry.opts.tcp_nodelay = parse_i32(optval)? != 0;
        }
        (IPPROTO_TCP, TCP_MAXSEG) => {
            if entry.sock_type() != SockType::Stream {
                return Err(Errno::NoProtoOpt);
            }
            let v = parse_i32(optval)?;
            if !(88..=65535).contains(&v) {
                return Err(Errno::Invalid);
            }
            entry.opts.tcp_maxseg = v;
        }
        (IPPROTO_TCP, TCP_CORK) => {
            if entry.sock_type() != SockType::Stream {
                return Err(Errno::NoProtoOpt);
            }
            entry.opts.tcp_cork = parse_i32(optval)? != 0;
        }
        (IPPROTO_TCP, TCP_KEEPIDLE) => {
            if entry.sock_type() != SockType::Stream {
                return Err(Errno::NoProtoOpt);
            }
            entry.opts.tcp_keepidle = parse_i32(optval)?.max(1);
        }
        (IPPROTO_TCP, TCP_KEEPINTVL) => {
            if entry.sock_type() != SockType::Stream {
                return Err(Errno::NoProtoOpt);
            }
            entry.opts.tcp_keepintvl = parse_i32(optval)?.max(1);
        }
        (IPPROTO_TCP, TCP_KEEPCNT) => {
            if entry.sock_type() != SockType::Stream {
                return Err(Errno::NoProtoOpt);
            }
            entry.opts.tcp_keepcnt = parse_i32(optval)?.max(1);
        }
        (IPPROTO_TCP, TCP_CONGESTION) => {
            if entry.sock_type() != SockType::Stream {
                return Err(Errno::NoProtoOpt);
            }
        }
        _ => return Err(Errno::NoProtoOpt),
    }
    Ok(())
}

/// 读取套接字选项，返回写入 buf 的字节数。
pub fn getsockopt(id: SocketId, level: i32, optname: i32, buf: &mut [u8]) -> Result<usize, Errno> {
    let mut net = NET.lock();
    let entry = net.sockets.get_mut(&id).ok_or(Errno::BadF)?;
    let write_i32 = |buf: &mut [u8], val: i32| -> Result<usize, Errno> {
        let bytes = val.to_ne_bytes();
        let n = buf.len().min(4);
        buf[..n].copy_from_slice(&bytes[..n]);
        Ok(n)
    };
    if (level == IPPROTO_IP || level == IPPROTO_TCP) && !entry.is_inet() {
        return Err(Errno::NotSupported);
    }
    if level == IPPROTO_TCP && entry.sock_type() != SockType::Stream {
        return Err(Errno::NotSupported);
    }
    if level == inet::LEVEL {
        return write_i32(buf, entry.opts.inet.get(optname)?);
    }
    match (level, optname) {
        (SOL_SOCKET, SO_REUSEADDR) => write_i32(buf, i32::from(entry.opts.reuse_addr)),
        (SOL_SOCKET, SO_REUSEPORT) => write_i32(buf, i32::from(entry.opts.reuse_port)),
        (SOL_SOCKET, SO_KEEPALIVE) => write_i32(buf, i32::from(entry.opts.keep_alive)),
        (SOL_SOCKET, SO_DONTROUTE) => write_i32(buf, i32::from(entry.opts.dont_route)),
        (SOL_SOCKET, SO_LINGER) => {
            let mut bytes = [0u8; 8];
            bytes[0..4].copy_from_slice(&entry.opts.linger[0].to_ne_bytes());
            bytes[4..8].copy_from_slice(&entry.opts.linger[1].to_ne_bytes());
            let n = buf.len().min(8);
            buf[..n].copy_from_slice(&bytes[..n]);
            Ok(n)
        }
        (SOL_SOCKET, SO_RCVLOWAT) => write_i32(buf, entry.opts.rcv_lowat),
        (SOL_SOCKET, SO_SNDLOWAT) => write_i32(buf, entry.opts.snd_lowat),
        (SOL_SOCKET, SO_TYPE) => write_i32(
            buf,
            match entry.sock_type() {
                SockType::Stream => SOCK_STREAM,
                SockType::Dgram => SOCK_DGRAM,
            },
        ),
        (SOL_SOCKET, SO_ERROR) => {
            let err = entry.opts.pending_error;
            entry.opts.pending_error = 0;
            write_i32(buf, err)
        }
        (SOL_SOCKET, SO_SNDBUF) => write_i32(buf, entry.opts.snd_buf as i32),
        (SOL_SOCKET, SO_RCVBUF) => write_i32(buf, entry.opts.rcv_buf as i32),
        (SOL_SOCKET, SO_RCVTIMEO_OLD | SO_RCVTIMEO_NEW) => {
            let bytes = encode_timeval(entry.opts.rcv_timeout);
            let n = buf.len().min(bytes.len());
            buf[..n].copy_from_slice(&bytes[..n]);
            Ok(n)
        }
        (SOL_SOCKET, SO_SNDTIMEO_OLD | SO_SNDTIMEO_NEW) => {
            let bytes = encode_timeval(entry.opts.snd_timeout);
            let n = buf.len().min(bytes.len());
            buf[..n].copy_from_slice(&bytes[..n]);
            Ok(n)
        }
        (IPPROTO_IP, IP_TOS) => write_i32(buf, entry.opts.ip_tos),
        (IPPROTO_IP, IP_TTL) => write_i32(buf, entry.opts.ip_ttl),
        (IPPROTO_IP, IP_MTU_DISCOVER) => write_i32(buf, entry.opts.ip_mtu_discover),
        (IPPROTO_IP, IP_RECVERR) => write_i32(buf, i32::from(entry.opts.ip_recverr)),
        (IPPROTO_TCP, TCP_NODELAY) => {
            if entry.sock_type() != SockType::Stream {
                return Err(Errno::NoProtoOpt);
            }
            write_i32(buf, i32::from(entry.opts.tcp_nodelay))
        }
        (IPPROTO_TCP, TCP_MAXSEG) => {
            if entry.sock_type() != SockType::Stream {
                return Err(Errno::NoProtoOpt);
            }
            write_i32(buf, entry.opts.tcp_maxseg)
        }
        (IPPROTO_TCP, TCP_CORK) => {
            if entry.sock_type() != SockType::Stream {
                return Err(Errno::NoProtoOpt);
            }
            write_i32(buf, i32::from(entry.opts.tcp_cork))
        }
        (IPPROTO_TCP, TCP_KEEPIDLE) => {
            if entry.sock_type() != SockType::Stream {
                return Err(Errno::NoProtoOpt);
            }
            write_i32(buf, entry.opts.tcp_keepidle)
        }
        (IPPROTO_TCP, TCP_KEEPINTVL) => {
            if entry.sock_type() != SockType::Stream {
                return Err(Errno::NoProtoOpt);
            }
            write_i32(buf, entry.opts.tcp_keepintvl)
        }
        (IPPROTO_TCP, TCP_KEEPCNT) => {
            if entry.sock_type() != SockType::Stream {
                return Err(Errno::NoProtoOpt);
            }
            write_i32(buf, entry.opts.tcp_keepcnt)
        }
        (IPPROTO_TCP, TCP_CONGESTION) => {
            if entry.sock_type() != SockType::Stream {
                return Err(Errno::NoProtoOpt);
            }
            let name = b"cubic\0";
            let n = buf.len().min(name.len());
            buf[..n].copy_from_slice(&name[..n]);
            Ok(n)
        }
        (IPPROTO_TCP, TCP_INFO) => {
            if entry.sock_type() != SockType::Stream {
                return Err(Errno::NoProtoOpt);
            }
            // Linux struct tcp_info（linux/tcp.h）：填入状态、MSS 与发送窗口等基础字段。
            let mut info = [0u8; 240];
            info[0] = match entry.kind {
                SockKind::Tcp(TcpState::Connected { .. }) => 1, // TCP_ESTABLISHED
                SockKind::Tcp(TcpState::Listening { .. }) => 10, // TCP_LISTEN
                _ => 7,                                         // TCP_CLOSE
            };
            let mss = entry.opts.tcp_maxseg as u32;
            info[48..52].copy_from_slice(&mss.to_ne_bytes());
            info[52..56].copy_from_slice(&mss.to_ne_bytes());
            info[80..84].copy_from_slice(&10u32.to_ne_bytes());
            let n = buf.len().min(info.len());
            buf[..n].copy_from_slice(&info[..n]);
            Ok(n)
        }
        (SOL_SOCKET, _) | (IPPROTO_IP, _) | (IPPROTO_TCP, _) => Err(Errno::NoProtoOpt),
        _ => Err(Errno::NotSupported),
    }
}

/// 读取套接字接收超时配置。
pub fn rcv_timeout(id: SocketId) -> Option<Duration> {
    NET.lock().sockets.get(&id).and_then(|e| e.opts.rcv_timeout)
}

/// 读取套接字发送超时配置。
pub fn snd_timeout(id: SocketId) -> Option<Duration> {
    NET.lock().sockets.get(&id).and_then(|e| e.opts.snd_timeout)
}

/// 计算套接字在 poll(2) 中当前就绪的事件掩码。
pub fn poll_events(id: SocketId, requested: u16) -> u16 {
    let mut net = NET.lock();
    if let Some(entry) = net.sockets.get_mut(&id) {
        entry.poll_watched = true;
    } else {
        return 32; // POLLNVAL
    }
    let Some(entry) = net.sockets.get(&id) else {
        return 32;
    };
    let mut revents: u16 = 0;
    match &entry.kind {
        SockKind::Udp(u) => {
            if !u.rx.is_empty() || entry.shut_rd {
                revents |= 0x41 & requested;
            }
            if !entry.shut_wr {
                revents |= 0x104 & requested;
            }
        }
        SockKind::Tcp(TcpState::Listening { accept_queue, .. }) => {
            if !accept_queue.is_empty() {
                revents |= 0x41 & requested;
            }
        }
        SockKind::UnixStream {
            accept_queue: Some((_, q)),
            ..
        } => {
            if !q.is_empty() {
                revents |= 0x41 & requested;
            }
        }
        SockKind::Tcp(TcpState::Connected {
            peer_id,
            rx,
            peer_closed,
            ..
        }) => {
            if !rx.is_empty() || *peer_closed || entry.shut_rd {
                revents |= 0x41 & requested;
            }
            if !entry.shut_wr && peer_id.is_some() {
                let peer_space = peer_id
                    .and_then(|pid| net.sockets.get(&pid))
                    .is_some_and(|p| match &p.kind {
                        SockKind::Tcp(TcpState::Connected { rx, .. }) => {
                            !p.shut_rd && rx.len() < p.opts.rcv_buf.max(4096)
                        }
                        _ => false,
                    });
                if peer_space {
                    revents |= 0x104 & requested;
                }
            }
            if entry.opts.pending_error != 0 {
                revents |= 0x08 | 0x10; // POLLERR | POLLHUP
            }
            if entry.shut_rd && entry.shut_wr {
                revents |= 0x10; // POLLHUP
            }
            if *peer_closed {
                revents |= 0x2000 & requested; // POLLRDHUP
                if peer_id.is_none() {
                    revents |= 0x104 & requested;
                }
                if entry.shut_wr {
                    revents |= 0x10; // POLLHUP
                }
            }
        }
        SockKind::UnixStream {
            peer_id,
            rx,
            peer_closed,
            ..
        } => {
            if !rx.is_empty() || *peer_closed || entry.shut_rd {
                revents |= 0x41 & requested;
            }
            if !entry.shut_wr && peer_id.is_some() {
                let peer_space = peer_id
                    .and_then(|pid| net.sockets.get(&pid))
                    .is_some_and(|p| match &p.kind {
                        SockKind::UnixStream { rx, .. } => {
                            !p.shut_rd && rx.len() < p.opts.rcv_buf.max(4096)
                        }
                        _ => false,
                    });
                if peer_space {
                    revents |= 0x104 & requested;
                }
            }
            if entry.opts.pending_error != 0 {
                revents |= 0x08 | 0x10; // POLLERR | POLLHUP
            }
            if entry.shut_rd && entry.shut_wr {
                revents |= 0x10; // POLLHUP
            }
            if *peer_closed {
                revents |= 0x2000 & requested; // POLLRDHUP
                if peer_id.is_none() {
                    revents |= 0x104 & requested;
                } // 对端完全关闭时写操作立即报错。
                if entry.shut_wr {
                    revents |= 0x10; // POLLHUP
                }
            }
        }
        SockKind::UnixDgram {
            peer_id,
            rx,
            peer_closed,
            ..
        } => {
            if !rx.is_empty() || entry.shut_rd {
                revents |= 0x41 & requested;
            }
            if !entry.shut_wr && !*peer_closed {
                let peer_space = peer_id
                    .and_then(|pid| net.sockets.get(&pid))
                    .is_some_and(|p| match &p.kind {
                        SockKind::UnixDgram { rx, rx_bytes, .. } => {
                            !p.shut_rd
                                && rx.len() < MAX_UDP_QUEUE_PACKETS
                                && *rx_bytes < p.opts.rcv_buf.max(4096)
                        }
                        _ => false,
                    });
                if peer_space {
                    revents |= 0x104 & requested;
                }
            }
            if *peer_closed {
                revents |= 0x104 & requested;
                if entry.shut_wr {
                    revents |= 0x10;
                }
            }
        }
        SockKind::Netlink { rx } => {
            if !rx.is_empty() || entry.shut_rd {
                revents |= 0x41 & requested;
            }
        }
        SockKind::Tcp(TcpState::Unbound | TcpState::Bound { .. }) => {
            revents |= 0x10; // POLLHUP
        }
    }
    revents
}
