//! 回环端点的地址族、线格式与双栈匹配。映射地址在路由时归一为 IPv4。
use super::{Errno, SocketAddr, AF_INET, AF_INET6};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr as Inet, SocketAddrV6};

pub(super) const LEVEL: i32 = 41;
const UNICAST_HOPS: i32 = 16;
const MULTICAST_HOPS: i32 = 18;
const MULTICAST_LOOP: i32 = 19;
const RECVERR: i32 = 25;
const V6ONLY: i32 = 26;
const RECVPKTINFO: i32 = 49;
const TCLASS: i32 = 67;

pub(crate) fn decode(family: u16, raw: &[u8]) -> Result<SocketAddr, Errno> {
    let len = match family {
        AF_INET => 16,
        AF_INET6 => 28,
        _ => return Err(Errno::AfNoSupport),
    };
    if raw.len() < len {
        return Err(Errno::Invalid);
    }
    let port = u16::from_be_bytes([raw[2], raw[3]]);
    let addr = if family == AF_INET {
        Inet::new(
            IpAddr::V4(Ipv4Addr::new(raw[4], raw[5], raw[6], raw[7])),
            port,
        )
    } else {
        let mut octets = [0; 16];
        octets.copy_from_slice(&raw[8..24]);
        let flow = u32::from_be_bytes(raw[4..8].try_into().map_err(|_| Errno::Invalid)?);
        let scope = u32::from_ne_bytes(raw[24..28].try_into().map_err(|_| Errno::Invalid)?);
        Inet::V6(SocketAddrV6::new(octets.into(), port, flow, scope))
    };
    Ok(SocketAddr::Inet(addr))
}
pub(crate) fn encode(addr: &Inet, out: &mut [u8; 110]) -> usize {
    out[2..4].copy_from_slice(&addr.port().to_be_bytes());
    match addr {
        Inet::V4(v) => {
            out[..2].copy_from_slice(&AF_INET.to_ne_bytes());
            out[4..8].copy_from_slice(&v.ip().octets());
            16
        }
        Inet::V6(v) => {
            out[..2].copy_from_slice(&AF_INET6.to_ne_bytes());
            out[4..8].copy_from_slice(&v.flowinfo().to_be_bytes());
            out[8..24].copy_from_slice(&v.ip().octets());
            out[24..28].copy_from_slice(&v.scope_id().to_ne_bytes());
            28
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Endpoint {
    pub ip: IpAddr,
    pub port: u16,
}
impl Endpoint {
    pub fn any(v6: bool, port: u16) -> Self {
        Self {
            ip: if v6 {
                Ipv6Addr::UNSPECIFIED.into()
            } else {
                Ipv4Addr::UNSPECIFIED.into()
            },
            port,
        }
    }
    pub fn is_loopback_or_any(self) -> bool {
        self.ip.is_loopback() || self.ip.is_unspecified()
    }
    pub fn matches(self, ip: IpAddr, dual: bool) -> bool {
        self.ip == ip
            || (self.ip.is_unspecified()
                && (self.ip.is_ipv6() == ip.is_ipv6() || (dual && self.ip.is_ipv6())))
    }
    pub fn resolve(self, v6: bool) -> Self {
        let ip = if self.ip.is_unspecified() {
            if v6 {
                Ipv6Addr::LOCALHOST.into()
            } else {
                Ipv4Addr::LOCALHOST.into()
            }
        } else {
            self.ip
        };
        Self { ip, ..self }
    }
    pub fn wire(self, v6: bool) -> SocketAddr {
        let ip = match self.ip {
            IpAddr::V4(v) if v6 => v.to_ipv6_mapped().into(),
            ip => ip,
        };
        SocketAddr::Inet(Inet::new(ip, self.port))
    }
}

#[derive(Clone, Copy)]
pub(super) struct InetOptions {
    pub v6: bool,
    pub only: bool,
    hops: i32,
    multi_hops: i32,
    multi_loop: bool,
    recv_err: bool,
    pktinfo: bool,
    tclass: i32,
}
impl Default for InetOptions {
    fn default() -> Self {
        Self {
            v6: false,
            only: false,
            hops: 64,
            multi_hops: 1,
            multi_loop: true,
            recv_err: false,
            pktinfo: false,
            tclass: 0,
        }
    }
}
impl InetOptions {
    pub fn dual(self) -> bool {
        self.v6 && !self.only
    }
    pub fn for_family(v6: bool) -> Self {
        Self {
            v6,
            ..Default::default()
        }
    }
    pub fn endpoint(self, addr: Inet) -> Result<Endpoint, Errno> {
        if self.v6 != addr.is_ipv6() {
            return Err(Errno::AfNoSupport);
        }
        let ip = match addr.ip() {
            IpAddr::V6(v) => match v.to_ipv4_mapped() {
                Some(_) if self.only => return Err(Errno::NetUnreach),
                Some(v) => v.into(),
                None => v.into(),
            },
            ip => ip,
        };
        Ok(Endpoint {
            ip,
            port: addr.port(),
        })
    }
    pub fn set(&mut self, name: i32, value: i32, bound: bool) -> Result<(), Errno> {
        if !self.v6 {
            return Err(Errno::NoProtoOpt);
        }
        match name {
            V6ONLY if !bound => self.only = value != 0,
            V6ONLY => return Err(Errno::Invalid),
            UNICAST_HOPS | MULTICAST_HOPS | TCLASS if !(-1..=255).contains(&value) => {
                return Err(Errno::Invalid)
            }
            UNICAST_HOPS => self.hops = if value < 0 { 64 } else { value },
            MULTICAST_HOPS => self.multi_hops = if value < 0 { 1 } else { value },
            TCLASS => self.tclass = value.max(0),
            MULTICAST_LOOP if (0..=1).contains(&value) => self.multi_loop = value != 0,
            MULTICAST_LOOP => return Err(Errno::Invalid),
            RECVERR => self.recv_err = value != 0,
            RECVPKTINFO => self.pktinfo = value != 0,
            _ => return Err(Errno::NoProtoOpt),
        }
        Ok(())
    }
    pub fn get(self, name: i32) -> Result<i32, Errno> {
        if !self.v6 {
            return Err(Errno::NoProtoOpt);
        }
        Ok(match name {
            V6ONLY => self.only.into(),
            UNICAST_HOPS => self.hops,
            MULTICAST_HOPS => self.multi_hops,
            MULTICAST_LOOP => self.multi_loop.into(),
            TCLASS => self.tclass,
            RECVERR => self.recv_err.into(),
            RECVPKTINFO => self.pktinfo.into(),
            _ => return Err(Errno::NoProtoOpt),
        })
    }
}
