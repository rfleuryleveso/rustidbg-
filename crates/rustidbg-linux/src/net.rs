//! Sockets.
//!
//! # What works
//!
//! - `AF_UNIX` stream, datagram and seqpacket sockets, with path names (a
//!   socket inode in the VFS, as `bind` creates on a device) and the abstract
//!   namespace; `socketpair`; descriptor passing with `SCM_RIGHTS`.
//! - `AF_INET` and `AF_INET6` TCP and UDP on loopback (`127.0.0.0/8`, `::1`):
//!   a per-process port table, ephemeral ports, `listen`/`accept`,
//!   non-blocking `connect` returning `EINPROGRESS` as on a device.
//! - Every other destination goes to the [`Network`] set with
//!   [`Linux::set_network`](crate::Linux::set_network). The default,
//!   [`Offline`], answers `ENETUNREACH` like a device with no connectivity,
//!   so nothing reaches the real network unless the host asks for it.
//! - The device's own sockets: `/dev/socket/property_service` (Bionic's
//!   `__system_property_set`) and `/dev/socket/logdw` (the log daemon).
//! - A minimal `NETLINK_ROUTE`: link and address dumps list `lo`.
//!
//! Connected sockets point at each other with weak references; dropping
//! the last descriptor of one end is what the other end sees as a close.

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::rc::{Rc, Weak};

use rustidbg_core::{Arch, Emulator};

use crate::fd::{FileKind, OpenFile, OpenFileRef, O_RDWR};
use crate::handlers::fs::{int, O_CLOEXEC, O_NONBLOCK};
use crate::io::{self, POLLERR, POLLHUP, POLLIN, POLLOUT, POLLRDHUP, POLLRDNORM, POLLWRNORM};
use crate::vfs::Vfs;
use crate::{signal, Ctx, Errno, Kernel, SysResult};

pub const AF_UNSPEC: u16 = 0;
pub const AF_UNIX: u16 = 1;
pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;
pub const AF_NETLINK: u16 = 16;

pub const SOCK_STREAM: u32 = 1;
pub const SOCK_DGRAM: u32 = 2;
pub const SOCK_RAW: u32 = 3;
pub const SOCK_SEQPACKET: u32 = 5;

const MSG_OOB: u64 = 1;
const MSG_PEEK: u64 = 2;
const MSG_CTRUNC: u32 = 8;
const MSG_TRUNC: u64 = 0x20;
const MSG_DONTWAIT: u64 = 0x40;
const MSG_WAITALL: u64 = 0x100;
const MSG_NOSIGNAL: u64 = 0x4000;
const MSG_CMSG_CLOEXEC: u64 = 0x4000_0000;

const SOL_SOCKET: u32 = 1;
const SO_TYPE: u32 = 3;
const SO_ERROR: u32 = 4;
const SO_SNDBUF: u32 = 7;
const SO_RCVBUF: u32 = 8;
const SO_PEERCRED: u32 = 17;
const SO_ACCEPTCONN: u32 = 30;
const SO_PROTOCOL: u32 = 38;
const SO_DOMAIN: u32 = 39;
const SCM_RIGHTS: u32 = 1;

/// Receive buffer size (`net.core.rmem_default`).
const RCVBUF: usize = 212_992;
/// Maximum descriptors in one `SCM_RIGHTS` message (`SCM_MAX_FD`).
const SCM_MAX_FD: usize = 253;

/// Path of the property service socket.
pub const PROPERTY_SERVICE: &str = "/dev/socket/property_service";
/// Path of the log daemon's write socket.
pub const LOGDW: &str = "/dev/socket/logdw";

/// Address the device has on the network that [`Network`] simulates.
const DEVICE_IP: [u8; 4] = [10, 0, 2, 15];
const DEVICE_IP6: [u8; 16] = [0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x15];

// ------------------------------------------------------------------ addresses

/// The name of a unix socket.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum UnixAddr {
    /// Not bound (`sizeof(sa_family_t)` bytes).
    Unnamed,
    Path(String),
    /// Abstract namespace: the name after the leading NUL byte.
    Abstract(Vec<u8>),
}

/// A socket address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SockAddr {
    Unix(UnixAddr),
    Inet { ip: [u8; 4], port: u16 },
    Inet6 { ip: [u8; 16], port: u16, scope: u32 },
    Netlink { pid: u32, groups: u32 },
}

impl SockAddr {
    /// Decode a `struct sockaddr_*` of `b.len()` bytes.
    pub fn parse(b: &[u8]) -> Result<Self, Errno> {
        if b.len() < 2 {
            return Err(Errno::EINVAL);
        }
        let family = u16::from_le_bytes([b[0], b[1]]);
        match family {
            AF_UNIX => {
                let p = &b[2..b.len().min(110)];
                Ok(SockAddr::Unix(if p.is_empty() {
                    UnixAddr::Unnamed
                } else if p[0] == 0 {
                    UnixAddr::Abstract(p[1..].to_vec())
                } else {
                    let end = p.iter().position(|&c| c == 0).unwrap_or(p.len());
                    UnixAddr::Path(String::from_utf8_lossy(&p[..end]).into_owned())
                }))
            }
            AF_INET => {
                if b.len() < 16 {
                    return Err(Errno::EINVAL);
                }
                Ok(SockAddr::Inet {
                    port: u16::from_be_bytes([b[2], b[3]]),
                    ip: b[4..8].try_into().unwrap(),
                })
            }
            AF_INET6 => {
                if b.len() < 24 {
                    return Err(Errno::EINVAL);
                }
                let scope = if b.len() >= 28 {
                    u32::from_le_bytes(b[24..28].try_into().unwrap())
                } else {
                    0
                };
                Ok(SockAddr::Inet6 {
                    port: u16::from_be_bytes([b[2], b[3]]),
                    ip: b[8..24].try_into().unwrap(),
                    scope,
                })
            }
            AF_NETLINK => {
                if b.len() < 12 {
                    return Err(Errno::EINVAL);
                }
                Ok(SockAddr::Netlink {
                    pid: u32::from_le_bytes(b[4..8].try_into().unwrap()),
                    groups: u32::from_le_bytes(b[8..12].try_into().unwrap()),
                })
            }
            _ => Err(Errno::EAFNOSUPPORT),
        }
    }

    /// Encode as the matching `struct sockaddr_*`.
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            SockAddr::Unix(u) => {
                let mut b = AF_UNIX.to_le_bytes().to_vec();
                match u {
                    UnixAddr::Unnamed => {}
                    UnixAddr::Path(p) => {
                        b.extend_from_slice(p.as_bytes());
                        b.push(0);
                    }
                    UnixAddr::Abstract(n) => {
                        b.push(0);
                        b.extend_from_slice(n);
                    }
                }
                b
            }
            SockAddr::Inet { ip, port } => {
                let mut b = vec![0u8; 16];
                b[0..2].copy_from_slice(&AF_INET.to_le_bytes());
                b[2..4].copy_from_slice(&port.to_be_bytes());
                b[4..8].copy_from_slice(ip);
                b
            }
            SockAddr::Inet6 { ip, port, scope } => {
                let mut b = vec![0u8; 28];
                b[0..2].copy_from_slice(&AF_INET6.to_le_bytes());
                b[2..4].copy_from_slice(&port.to_be_bytes());
                b[8..24].copy_from_slice(ip);
                b[24..28].copy_from_slice(&scope.to_le_bytes());
                b
            }
            SockAddr::Netlink { pid, groups } => {
                let mut b = vec![0u8; 12];
                b[0..2].copy_from_slice(&AF_NETLINK.to_le_bytes());
                b[4..8].copy_from_slice(&pid.to_le_bytes());
                b[8..12].copy_from_slice(&groups.to_le_bytes());
                b
            }
        }
    }

    pub fn family(&self) -> u16 {
        match self {
            SockAddr::Unix(_) => AF_UNIX,
            SockAddr::Inet { .. } => AF_INET,
            SockAddr::Inet6 { .. } => AF_INET6,
            SockAddr::Netlink { .. } => AF_NETLINK,
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            SockAddr::Inet { port, .. } | SockAddr::Inet6 { port, .. } => *port,
            _ => 0,
        }
    }

    fn with_port(&self, port: u16) -> Self {
        match self.clone() {
            SockAddr::Inet { ip, .. } => SockAddr::Inet { ip, port },
            SockAddr::Inet6 { ip, scope, .. } => SockAddr::Inet6 { ip, port, scope },
            a => a,
        }
    }

    /// Does this address stay on the device (loopback or unspecified)?
    pub fn is_local(&self) -> bool {
        match self {
            SockAddr::Inet { ip, .. } => ip[0] == 127 || *ip == [0; 4],
            SockAddr::Inet6 { ip, .. } => {
                let mapped_v4 = ip[..10] == [0; 10] && ip[10] == 0xff && ip[11] == 0xff;
                *ip == [0; 16] || *ip == ipv6_loopback() || (mapped_v4 && ip[12] == 127)
            }
            _ => true,
        }
    }

    /// Is this an address of the device itself (what `bind` accepts)?
    fn is_own(&self) -> bool {
        self.is_local()
            || matches!(self, SockAddr::Inet { ip, .. } if *ip == DEVICE_IP)
            || matches!(self, SockAddr::Inet6 { ip, .. } if *ip == DEVICE_IP6)
    }
}

fn ipv6_loopback() -> [u8; 16] {
    let mut ip = [0u8; 16];
    ip[15] = 1;
    ip
}

impl std::fmt::Display for SockAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SockAddr::Unix(UnixAddr::Unnamed) => write!(f, "unix:(unnamed)"),
            SockAddr::Unix(UnixAddr::Path(p)) => write!(f, "unix:{p}"),
            SockAddr::Unix(UnixAddr::Abstract(n)) => {
                write!(f, "unix:@{}", String::from_utf8_lossy(n))
            }
            SockAddr::Inet { ip, port } => {
                write!(f, "{}.{}.{}.{}:{port}", ip[0], ip[1], ip[2], ip[3])
            }
            SockAddr::Inet6 { ip, port, .. } => {
                write!(f, "[{}]:{port}", std::net::Ipv6Addr::from(*ip))
            }
            SockAddr::Netlink { pid, .. } => write!(f, "netlink:{pid}"),
        }
    }
}

// ------------------------------------------------------------------ network

/// A connection to a host outside the device, made by a [`Network`].
pub trait RemoteStream {
    /// Send bytes to the remote host; returns how many were taken.
    fn send(&mut self, data: &[u8]) -> Result<usize, Errno>;
    /// Bytes the remote host sent, at most `max`. `Ok` with no bytes means
    /// the remote host closed the connection; `Err(EAGAIN)` that nothing
    /// arrived yet. The kernel calls it without blocking whenever the guest
    /// reads or polls the socket, so a scripted server should answer from
    /// [`send`](Self::send) and return its reply here.
    fn recv(&mut self, max: usize) -> Result<Vec<u8>, Errno>;
}

/// Everything beyond loopback. Calls happen inside the guest's syscall.
pub trait Network {
    /// Open a TCP connection to `to`.
    fn connect(&mut self, to: &SockAddr) -> Result<Box<dyn RemoteStream>, Errno> {
        let _ = to;
        Err(Errno::ENETUNREACH)
    }

    /// Send a UDP datagram from `from` to `to`; returns the datagrams the
    /// remote host answers with, which the socket receives from `to`.
    fn datagram(
        &mut self,
        from: &SockAddr,
        to: &SockAddr,
        data: &[u8],
    ) -> Result<Vec<Vec<u8>>, Errno> {
        let _ = (from, to, data);
        Err(Errno::ENETUNREACH)
    }
}

/// The default [`Network`]: no connectivity, every remote address is
/// unreachable (`ENETUNREACH`).
#[derive(Debug, Default)]
pub struct Offline;

impl Network for Offline {}

/// Called when the guest sets a property through the property service:
/// `(emulator, vfs, name, value)`; returns false to refuse it.
pub type PropertyHook = Box<dyn FnMut(&mut Emulator, &mut Vfs, &str, &str) -> bool>;

/// Receives log messages written to `/dev/socket/logdw`: `(priority, tag, message)`.
pub type LogHook = Box<dyn FnMut(u32, &str, &str)>;

// ------------------------------------------------------------------- socket

/// A queued datagram or seqpacket message.
struct Msg {
    data: Vec<u8>,
    from: Option<SockAddr>,
    fds: Vec<OpenFileRef>,
}

/// A device-side endpoint that is not a guest socket.
enum Service {
    /// `/dev/socket/property_service`: the bytes of the request so far.
    Property(Vec<u8>),
    /// `/dev/socket/logdw`.
    Logd,
    /// `NETLINK_ROUTE`.
    Netlink,
}

/// A socket.
pub struct Socket {
    /// Inode number (`socket:[ino]`, `/proc/net/*`).
    pub ino: u64,
    pub domain: u16,
    pub ty: u32,
    pub protocol: u32,
    pub local: Option<SockAddr>,
    pub peer_addr: Option<SockAddr>,
    pub listening: bool,
    backlog: VecDeque<Rc<RefCell<Socket>>>,
    backlog_max: usize,
    /// The other end of a local connection.
    peer: Weak<RefCell<Socket>>,
    remote: Option<Box<dyn RemoteStream>>,
    service: Option<Service>,
    pub connected: bool,
    /// Stream bytes received.
    rx: VecDeque<u8>,
    /// Descriptors sent along a stream, at absolute stream positions.
    rx_fds: VecDeque<(u64, Vec<OpenFileRef>)>,
    /// Bytes ever taken from `rx`.
    rx_head: u64,
    msgs: VecDeque<Msg>,
    msg_bytes: usize,
    /// No more data will arrive: the peer shut down writing or closed.
    rx_eof: bool,
    /// The peer is gone: writes fail with `EPIPE`.
    peer_closed: bool,
    /// This end shut down writing.
    tx_shut: bool,
    /// Pending `SO_ERROR`.
    error: Option<Errno>,
    opts: BTreeMap<(u32, u32), Vec<u8>>,
    /// Bumped when data or a connection arrives, for edge-triggered epoll.
    pub seq: u64,
}

impl std::fmt::Debug for Socket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Socket")
            .field("ino", &self.ino)
            .field("domain", &self.domain)
            .field("ty", &self.ty)
            .field("local", &self.local)
            .field("peer", &self.peer_addr)
            .finish()
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        if let Some(p) = self.peer.upgrade() {
            if let Ok(mut p) = p.try_borrow_mut() {
                p.rx_eof = true;
                p.peer_closed = true;
                p.seq += 1;
            }
        }
    }
}

impl Socket {
    fn new(ino: u64, domain: u16, ty: u32, protocol: u32) -> Self {
        Self {
            ino,
            domain,
            ty,
            protocol,
            local: None,
            peer_addr: None,
            listening: false,
            backlog: VecDeque::new(),
            backlog_max: 0,
            peer: Weak::new(),
            remote: None,
            service: None,
            connected: false,
            rx: VecDeque::new(),
            rx_fds: VecDeque::new(),
            rx_head: 0,
            msgs: VecDeque::new(),
            msg_bytes: 0,
            rx_eof: false,
            peer_closed: false,
            tx_shut: false,
            error: None,
            opts: BTreeMap::new(),
            seq: 0,
        }
    }

    fn is_stream(&self) -> bool {
        self.ty == SOCK_STREAM
    }

    /// Message boundaries are kept (datagram and seqpacket).
    fn is_msg(&self) -> bool {
        !self.is_stream()
    }

    fn is_unix(&self) -> bool {
        self.domain == AF_UNIX
    }

    /// Move what a remote host sent into the receive buffer.
    fn pump(&mut self) {
        let Some(r) = self.remote.as_mut() else {
            return;
        };
        while self.rx.len() < RCVBUF && !self.rx_eof {
            match r.recv(RCVBUF - self.rx.len()) {
                Ok(v) if v.is_empty() => {
                    self.rx_eof = true;
                    self.seq += 1;
                }
                Ok(v) => {
                    self.rx.extend(v);
                    self.seq += 1;
                }
                Err(Errno::EAGAIN) => break,
                Err(e) => {
                    self.error = Some(e);
                    self.rx_eof = true;
                    self.seq += 1;
                }
            }
        }
    }

    /// `POLL*` readiness.
    pub(crate) fn mask(&mut self) -> u32 {
        self.pump();
        let mut m = 0;
        if self.error.is_some() {
            m |= POLLERR;
        }
        if self.listening {
            if !self.backlog.is_empty() {
                m |= POLLIN | POLLRDNORM;
            }
            return m;
        }
        if self.is_msg() && !self.msgs.is_empty() || !self.rx.is_empty() {
            m |= POLLIN | POLLRDNORM;
        }
        if self.rx_eof {
            m |= POLLIN | POLLRDNORM | POLLRDHUP;
        }
        if self.ty == SOCK_DGRAM {
            return m | POLLOUT | POLLWRNORM;
        }
        if !self.connected {
            // An unconnected stream socket: writable, and hung up.
            return m | POLLOUT | POLLWRNORM | POLLHUP;
        }
        if self.rx_eof && (self.tx_shut || self.peer_closed) {
            m |= POLLHUP;
        }
        let room = match self.peer.upgrade() {
            Some(p) => p.try_borrow().map_or(true, |p| p.queued() < RCVBUF),
            None => true,
        };
        if room && !self.tx_shut {
            m |= POLLOUT | POLLWRNORM;
        }
        m
    }

    /// Bytes the next read returns (`FIONREAD`).
    pub(crate) fn readable_bytes(&self) -> usize {
        if self.is_msg() {
            self.msgs.front().map_or(0, |m| m.data.len())
        } else {
            self.rx.len()
        }
    }

    fn queued(&self) -> usize {
        self.rx.len() + self.msg_bytes
    }

    fn push_msg(&mut self, m: Msg) {
        self.msg_bytes += m.data.len();
        self.msgs.push_back(m);
        self.seq += 1;
    }
}

// --------------------------------------------------------------- the table

/// The sockets of the process, by bound address, and the outside world.
pub struct Net {
    bound: BTreeMap<Key, Weak<RefCell<Socket>>>,
    /// Every socket, for `/proc/net`.
    all: Vec<Weak<RefCell<Socket>>>,
    next_port: u16,
    next_ino: u64,
    pub(crate) network: Box<dyn Network>,
    pub(crate) property_hook: Option<PropertyHook>,
    pub(crate) log_hook: Option<LogHook>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Unix(UnixAddr),
    Inet { v6: bool, port: u16, dgram: bool },
}

impl Default for Net {
    fn default() -> Self {
        Self {
            bound: BTreeMap::new(),
            all: Vec::new(),
            next_port: 40_000,
            next_ino: 30_000,
            network: Box::new(Offline),
            property_hook: None,
            log_hook: None,
        }
    }
}

impl Net {
    fn lookup(&mut self, key: &Key) -> Option<Rc<RefCell<Socket>>> {
        match self.bound.get(key).and_then(Weak::upgrade) {
            Some(s) => Some(s),
            None => {
                self.bound.remove(key);
                None
            }
        }
    }

    fn new_socket(&mut self, domain: u16, ty: u32, protocol: u32) -> Rc<RefCell<Socket>> {
        self.next_ino += 1;
        let s = Rc::new(RefCell::new(Socket::new(
            self.next_ino,
            domain,
            ty,
            protocol,
        )));
        self.all.retain(|w| w.strong_count() > 0);
        self.all.push(Rc::downgrade(&s));
        s
    }

    fn ephemeral_port(&mut self, v6: bool, dgram: bool) -> Result<u16, Errno> {
        for _ in 0..28_232 {
            let p = self.next_port;
            self.next_port = if p >= 60_999 { 32_768 } else { p + 1 };
            if self.lookup(&Key::Inet { v6, port: p, dgram }).is_none() {
                return Ok(p);
            }
        }
        Err(Errno::EADDRINUSE)
    }

    /// Live sockets, for `/proc/net`.
    pub fn sockets(&self) -> Vec<Rc<RefCell<Socket>>> {
        self.all.iter().filter_map(Weak::upgrade).collect()
    }
}

fn inet_key(a: &SockAddr, ty: u32) -> Option<Key> {
    let dgram = ty == SOCK_DGRAM;
    match a {
        SockAddr::Inet { port, .. } => Some(Key::Inet {
            v6: false,
            port: *port,
            dgram,
        }),
        SockAddr::Inet6 { port, .. } => Some(Key::Inet {
            v6: true,
            port: *port,
            dgram,
        }),
        SockAddr::Unix(u) => Some(Key::Unix(u.clone())),
        SockAddr::Netlink { .. } => None,
    }
}

/// Find the local socket an address names. An IPv6 socket also receives
/// IPv4 traffic for its port (dual stack), as on Linux.
fn find_local(net: &mut Net, to: &SockAddr, ty: u32) -> Option<Rc<RefCell<Socket>>> {
    let key = inet_key(to, ty)?;
    if let Some(s) = net.lookup(&key) {
        return Some(s);
    }
    if let Key::Inet {
        v6: false,
        port,
        dgram,
    } = key
    {
        return net.lookup(&Key::Inet {
            v6: true,
            port,
            dgram,
        });
    }
    None
}

// -------------------------------------------------------------- utilities

type SockRef = Rc<RefCell<Socket>>;

fn sock_of(c: &Ctx, fd: u64) -> Result<(OpenFileRef, SockRef), Errno> {
    let f = c.k.fds.get(int(fd))?;
    let s = match &f.borrow().kind {
        FileKind::Socket(s) => s.clone(),
        _ => return Err(Errno::ENOTSOCK),
    };
    Ok((f, s))
}

fn nonblocking(f: &OpenFileRef, flags: u64) -> bool {
    flags & MSG_DONTWAIT != 0 || f.borrow().flags & O_NONBLOCK != 0
}

/// `EAGAIN` from a socket operation: block (restartable) unless non-blocking.
fn or_wait(c: &mut Ctx, r: SysResult, nonblock: bool) -> SysResult {
    match r {
        Err(Errno::EAGAIN) => io::wait_io(c, nonblock),
        r => r,
    }
}

fn read_addr(c: &Ctx, addr: u64, len: u64) -> Result<SockAddr, Errno> {
    let len = int(len);
    if !(0..=128).contains(&len) {
        return Err(Errno::EINVAL);
    }
    let b = c
        .emu
        .read_bytes(addr, len as usize)
        .map_err(|_| Errno::EFAULT)?;
    SockAddr::parse(&b)
}

/// Write an address to `addr` with the value-result length at `lenp`.
fn write_addr(c: &mut Ctx, addr: u64, lenp: u64, a: &SockAddr) -> Result<(), Errno> {
    if addr == 0 || lenp == 0 {
        return Ok(());
    }
    let room = c.emu.read_u32(lenp).map_err(|_| Errno::EFAULT)? as i32;
    if room < 0 {
        return Err(Errno::EINVAL);
    }
    let b = a.to_bytes();
    let n = b.len().min(room as usize);
    c.emu
        .write_bytes(addr, &b[..n])
        .map_err(|_| Errno::EFAULT)?;
    c.emu
        .write_u32(lenp, b.len() as u32)
        .map_err(|_| Errno::EFAULT)
}

fn install(c: &mut Ctx, s: SockRef, flags: u32) -> Result<i32, Errno> {
    let ino = s.borrow().ino;
    let f = OpenFile::new(
        format!("socket:[{ino}]"),
        FileKind::Socket(s),
        O_RDWR | (flags & O_NONBLOCK),
    );
    c.k.fds
        .alloc(Rc::new(RefCell::new(f)), flags & O_CLOEXEC != 0, 0)
}

/// Send `SIGPIPE` for a write to a broken connection.
fn sigpipe(c: &mut Ctx, flags: u64) -> SysResult {
    if flags & MSG_NOSIGNAL == 0 {
        let info = signal::SigInfo {
            signo: signal::SIGPIPE,
            pid: c.k.config.pid,
            uid: c.k.config.uid,
            ..signal::SigInfo::default()
        };
        let tid = c.k.sched.current;
        signal::post_thread(c.emu, c.k, tid, info).map_err(|_| Errno::EPIPE)?;
    }
    Err(Errno::EPIPE)
}

// ---------------------------------------------------------------- syscalls

/// `socket(domain, type, protocol)`.
pub(crate) fn sys_socket(c: &mut Ctx, domain: u64, ty: u64, protocol: u64) -> SysResult {
    let s = new_socket(c, domain, ty, protocol)?;
    Ok(install(c, s, ty as u32)? as u64)
}

fn new_socket(c: &mut Ctx, domain: u64, ty: u64, protocol: u64) -> Result<SockRef, Errno> {
    let domain = domain as u16;
    let flags = ty as u32 & !0xf;
    let ty = ty as u32 & 0xf;
    if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
        return Err(Errno::EINVAL);
    }
    let protocol = protocol as u32;
    match (domain, ty) {
        (AF_UNIX, SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET) => {
            if protocol != 0 {
                return Err(Errno::EPROTONOSUPPORT);
            }
        }
        (AF_INET | AF_INET6, SOCK_STREAM) => {
            if !matches!(protocol, 0 | 6) {
                return Err(Errno::EPROTONOSUPPORT);
            }
        }
        (AF_INET | AF_INET6, SOCK_DGRAM) => {
            // UDP, and ICMP "ping" sockets.
            if !matches!(protocol, 0 | 17 | 1 | 58) {
                return Err(Errno::EPROTONOSUPPORT);
            }
        }
        // Raw sockets need CAP_NET_RAW, which an app does not have.
        (AF_INET | AF_INET6, SOCK_RAW) => return Err(Errno::EPERM),
        (AF_INET | AF_INET6, _) => return Err(Errno::ESOCKTNOSUPPORT),
        (AF_NETLINK, SOCK_RAW | SOCK_DGRAM) => {
            if protocol != 0 {
                // Only NETLINK_ROUTE.
                return Err(Errno::EPROTONOSUPPORT);
            }
        }
        (AF_UNIX | AF_NETLINK, _) => return Err(Errno::ESOCKTNOSUPPORT),
        _ => return Err(Errno::EAFNOSUPPORT),
    }
    let s = c.k.net.new_socket(domain, ty, protocol);
    if domain == AF_NETLINK {
        s.borrow_mut().service = Some(Service::Netlink);
    }
    Ok(s)
}

/// `socketpair(domain, type, protocol, sv)`.
pub(crate) fn sys_socketpair(
    c: &mut Ctx,
    domain: u64,
    ty: u64,
    protocol: u64,
    sv: u64,
) -> SysResult {
    if domain as u16 != AF_UNIX {
        return Err(if matches!(domain as u16, AF_INET | AF_INET6) {
            Errno::EOPNOTSUPP
        } else {
            Errno::EAFNOSUPPORT
        });
    }
    let a = new_socket(c, domain, ty, protocol)?;
    let b = new_socket(c, domain, ty, protocol)?;
    link(&a, &b);
    let fa = install(c, a, ty as u32)?;
    let fb = match install(c, b, ty as u32) {
        Ok(f) => f,
        Err(e) => {
            let _ = c.k.fds.close(fa as i64);
            return Err(e);
        }
    };
    let r = c
        .emu
        .write_u32(sv, fa as u32)
        .and_then(|_| c.emu.write_u32(sv + 4, fb as u32));
    if r.is_err() {
        let _ = c.k.fds.close(fa as i64);
        let _ = c.k.fds.close(fb as i64);
        return Err(Errno::EFAULT);
    }
    Ok(0)
}

/// Connect two sockets to each other.
fn link(a: &SockRef, b: &SockRef) {
    let (mut x, mut y) = (a.borrow_mut(), b.borrow_mut());
    x.peer = Rc::downgrade(b);
    y.peer = Rc::downgrade(a);
    x.connected = true;
    y.connected = true;
    let unnamed = SockAddr::Unix(UnixAddr::Unnamed);
    if x.is_unix() {
        x.peer_addr = Some(y.local.clone().unwrap_or(unnamed.clone()));
        y.peer_addr = Some(x.local.clone().unwrap_or(unnamed));
    }
}

/// `bind(fd, addr, len)`.
pub(crate) fn sys_bind(c: &mut Ctx, fd: u64, addr: u64, len: u64) -> SysResult {
    let (_, s) = sock_of(c, fd)?;
    let a = read_addr(c, addr, len)?;
    bind(c, &s, a)?;
    Ok(0)
}

fn bind(c: &mut Ctx, s: &SockRef, a: SockAddr) -> Result<(), Errno> {
    let (domain, ty) = {
        let s = s.borrow();
        (s.domain, s.ty)
    };
    if a.family() != domain && !(domain == AF_INET6 && a.family() == AF_INET) {
        return Err(Errno::EINVAL);
    }
    if s.borrow().local.is_some() {
        return Err(Errno::EINVAL);
    }
    let a = match a {
        SockAddr::Unix(UnixAddr::Unnamed) => {
            // Autobind: five hex digits in the abstract namespace.
            let n = c.k.net.next_ino;
            SockAddr::Unix(UnixAddr::Abstract(
                format!("{:05x}", n & 0xf_ffff).into_bytes(),
            ))
        }
        SockAddr::Unix(UnixAddr::Path(ref p)) => {
            let path = crate::vfs::normalize(&c.k.cwd, p);
            if c.k.vfs.lookup(&path).is_ok() {
                return Err(Errno::EADDRINUSE);
            }
            c.k.vfs.create_socket(&path, 0o777 & !c.k.umask)?;
            SockAddr::Unix(UnixAddr::Path(path))
        }
        SockAddr::Netlink { groups, .. } => {
            s.borrow_mut().local = Some(SockAddr::Netlink {
                pid: c.k.config.pid,
                groups,
            });
            return Ok(());
        }
        a => {
            if !a.is_own() {
                return Err(Errno::EADDRNOTAVAIL);
            }
            let v6 = a.family() == AF_INET6;
            let port = match a.port() {
                0 => c.k.net.ephemeral_port(v6, ty == SOCK_DGRAM)?,
                p if p < 1024 && c.k.config.uid != 0 => return Err(Errno::EACCES),
                p => p,
            };
            a.with_port(port)
        }
    };
    let key = inet_key(&a, ty).ok_or(Errno::EINVAL)?;
    if c.k.net.lookup(&key).is_some() {
        return Err(Errno::EADDRINUSE);
    }
    c.k.net.bound.insert(key, Rc::downgrade(s));
    s.borrow_mut().local = Some(a);
    Ok(())
}

/// Bind an unbound inet socket to an ephemeral port, on loopback or on the
/// device address depending on where it talks to.
fn autobind(c: &mut Ctx, s: &SockRef, to: &SockAddr) -> Result<(), Errno> {
    let (domain, bound) = {
        let s = s.borrow();
        (s.domain, s.local.is_some())
    };
    if bound || !matches!(domain, AF_INET | AF_INET6) {
        return Ok(());
    }
    let local = to.is_local();
    let a = match (domain, to) {
        (AF_INET, _) => SockAddr::Inet {
            ip: if local { [127, 0, 0, 1] } else { DEVICE_IP },
            port: 0,
        },
        (_, SockAddr::Inet { .. }) => {
            let mut ip = [0u8; 16];
            ip[10] = 0xff;
            ip[11] = 0xff;
            ip[12..].copy_from_slice(&if local { [127, 0, 0, 1] } else { DEVICE_IP });
            SockAddr::Inet6 {
                ip,
                port: 0,
                scope: 0,
            }
        }
        _ => SockAddr::Inet6 {
            ip: if local { ipv6_loopback() } else { DEVICE_IP6 },
            port: 0,
            scope: 0,
        },
    };
    bind(c, s, a)
}

/// `listen(fd, backlog)`.
pub(crate) fn sys_listen(c: &mut Ctx, fd: u64, backlog: u64) -> SysResult {
    let (_, s) = sock_of(c, fd)?;
    {
        let s = s.borrow();
        if s.ty == SOCK_DGRAM || s.domain == AF_NETLINK {
            return Err(Errno::EOPNOTSUPP);
        }
        if s.connected {
            return Err(Errno::EINVAL);
        }
        if s.local.is_none() && s.is_unix() {
            return Err(Errno::EINVAL);
        }
    }
    if s.borrow().local.is_none() {
        let any = SockAddr::Inet {
            ip: [0; 4],
            port: 0,
        };
        autobind(c, &s, &any)?;
    }
    let mut s = s.borrow_mut();
    s.listening = true;
    s.backlog_max = (int(backlog).clamp(0, 4096) as usize).max(1);
    Ok(0)
}

/// `accept4(fd, addr, addrlen, flags)`.
pub(crate) fn sys_accept(c: &mut Ctx, fd: u64, addr: u64, lenp: u64, flags: u64) -> SysResult {
    let (f, s) = sock_of(c, fd)?;
    let flags = flags as u32;
    if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
        return Err(Errno::EINVAL);
    }
    if !s.borrow().listening {
        return Err(Errno::EINVAL);
    }
    let Some(conn) = s.borrow_mut().backlog.pop_front() else {
        let nb = nonblocking(&f, 0);
        return or_wait(c, Err(Errno::EAGAIN), nb);
    };
    let peer = conn.borrow().peer_addr.clone();
    let nfd = install(c, conn, flags)?;
    if let Some(p) = peer {
        if let Err(e) = write_addr(c, addr, lenp, &p) {
            let _ = c.k.fds.close(nfd as i64);
            return Err(e);
        }
    }
    Ok(nfd as u64)
}

/// `connect(fd, addr, len)`.
pub(crate) fn sys_connect(c: &mut Ctx, fd: u64, addr: u64, len: u64) -> SysResult {
    let (f, s) = sock_of(c, fd)?;
    let b = c
        .emu
        .read_bytes(addr, int(len).clamp(0, 128) as usize)
        .map_err(|_| Errno::EFAULT)?;
    if b.len() >= 2 && u16::from_le_bytes([b[0], b[1]]) == AF_UNSPEC {
        // Dissolve a datagram association.
        let mut s = s.borrow_mut();
        if s.ty == SOCK_DGRAM {
            s.peer_addr = None;
            s.connected = false;
            s.peer = Weak::new();
        }
        return Ok(0);
    }
    let to = SockAddr::parse(&b)?;
    let (domain, ty) = {
        let s = s.borrow();
        (s.domain, s.ty)
    };
    if to.family() != domain && !(domain == AF_INET6 && to.family() == AF_INET) {
        return Err(if domain == AF_UNIX {
            Errno::EINVAL
        } else {
            Errno::EAFNOSUPPORT
        });
    }
    if ty == SOCK_DGRAM {
        return connect_dgram(c, &s, to);
    }
    {
        let s = s.borrow();
        if s.connected {
            return Err(Errno::EISCONN);
        }
        if s.listening {
            return Err(Errno::EINVAL);
        }
    }
    let nb = nonblocking(&f, 0);
    let r = connect_stream(c, &s, to);
    let r = or_wait(c, r, nb);
    if r.is_ok() && nb && matches!(domain, AF_INET | AF_INET6) && !c.k.sched.no_result {
        // TCP completes asynchronously, even on loopback.
        return Err(Errno::EINPROGRESS);
    }
    r
}

fn connect_dgram(c: &mut Ctx, s: &SockRef, to: SockAddr) -> SysResult {
    if let SockAddr::Unix(u) = &to {
        if *u == UnixAddr::Path(LOGDW.into()) {
            let mut s = s.borrow_mut();
            s.service = Some(Service::Logd);
            s.peer_addr = Some(to);
            s.connected = true;
            return Ok(0);
        }
        let target = resolve_unix(c, u, SOCK_DGRAM)?;
        let mut sm = s.borrow_mut();
        sm.peer = Rc::downgrade(&target);
        sm.peer_addr = Some(to);
        sm.connected = true;
        return Ok(0);
    }
    autobind(c, s, &to)?;
    let mut s = s.borrow_mut();
    s.peer_addr = Some(to);
    s.connected = true;
    Ok(0)
}

/// The socket bound to a unix address: `ENOENT` if a path does not exist,
/// `ECONNREFUSED` if nothing listens there.
fn resolve_unix(c: &mut Ctx, u: &UnixAddr, ty: u32) -> Result<SockRef, Errno> {
    let u = match u {
        UnixAddr::Path(p) => {
            let p = crate::vfs::normalize(&c.k.cwd, p);
            c.k.vfs.lookup(&p)?;
            UnixAddr::Path(p)
        }
        u => u.clone(),
    };
    let t = c.k.net.lookup(&Key::Unix(u)).ok_or(Errno::ECONNREFUSED)?;
    if t.borrow().ty != ty {
        return Err(Errno::EPROTOTYPE);
    }
    Ok(t)
}

fn connect_stream(c: &mut Ctx, s: &SockRef, to: SockAddr) -> SysResult {
    let ty = s.borrow().ty;
    if let SockAddr::Unix(UnixAddr::Path(p)) = &to {
        if p == PROPERTY_SERVICE && c.k.vfs.lookup(p).is_ok() {
            let mut s = s.borrow_mut();
            s.service = Some(Service::Property(Vec::new()));
            s.peer_addr = Some(to);
            s.connected = true;
            return Ok(0);
        }
    }
    let listener = match &to {
        SockAddr::Unix(u) => Some(resolve_unix(c, u, ty)?),
        _ if to.is_local() => {
            let l = find_local(&mut c.k.net, &to, ty);
            if l.is_none() {
                return Err(Errno::ECONNREFUSED);
            }
            l
        }
        _ => None,
    };
    let Some(listener) = listener else {
        // Leaves the device.
        let remote = c.k.net.network.connect(&to)?;
        autobind(c, s, &to)?;
        let mut s = s.borrow_mut();
        s.remote = Some(remote);
        s.peer_addr = Some(to);
        s.connected = true;
        return Ok(0);
    };
    {
        let l = listener.borrow();
        if !l.listening {
            return Err(Errno::ECONNREFUSED);
        }
        if l.backlog.len() >= l.backlog_max {
            return Err(Errno::EAGAIN);
        }
    }
    autobind(c, s, &to)?;
    let (domain, protocol, client_local) = {
        let s = s.borrow();
        (s.domain, s.protocol, s.local.clone())
    };
    let server = c.k.net.new_socket(domain, ty, protocol);
    {
        let l = listener.borrow();
        let mut sv = server.borrow_mut();
        sv.local = match (&l.local, &to) {
            // The server end has the address the client connected to.
            (Some(la), SockAddr::Inet { .. } | SockAddr::Inet6 { .. }) => {
                Some(to.with_port(la.port()))
            }
            (la, _) => la.clone(),
        };
    }
    server.borrow_mut().local.get_or_insert(to.clone());
    link(s, &server);
    {
        let mut sv = server.borrow_mut();
        let mut cl = s.borrow_mut();
        if !cl.is_unix() {
            sv.peer_addr = client_local;
            cl.peer_addr = Some(to.clone());
        } else {
            cl.peer_addr = listener.borrow().local.clone();
        }
    }
    let mut l = listener.borrow_mut();
    l.backlog.push_back(server);
    l.seq += 1;
    Ok(0)
}

/// `getsockname` (`peer` false) and `getpeername` (`peer` true).
pub(crate) fn sys_getname(c: &mut Ctx, fd: u64, addr: u64, lenp: u64, peer: bool) -> SysResult {
    let (_, s) = sock_of(c, fd)?;
    let a = {
        let s = s.borrow();
        if peer {
            if !s.connected {
                return Err(Errno::ENOTCONN);
            }
            s.peer_addr.clone().ok_or(Errno::ENOTCONN)?
        } else {
            match &s.local {
                Some(a) => a.clone(),
                None => match s.domain {
                    AF_UNIX => SockAddr::Unix(UnixAddr::Unnamed),
                    AF_INET => SockAddr::Inet {
                        ip: [0; 4],
                        port: 0,
                    },
                    AF_NETLINK => SockAddr::Netlink { pid: 0, groups: 0 },
                    _ => SockAddr::Inet6 {
                        ip: [0; 16],
                        port: 0,
                        scope: 0,
                    },
                },
            }
        }
    };
    if lenp == 0 {
        return Err(Errno::EFAULT);
    }
    write_addr(c, addr, lenp, &a)?;
    Ok(0)
}

/// `shutdown(fd, how)`.
pub(crate) fn sys_shutdown(c: &mut Ctx, fd: u64, how: u64) -> SysResult {
    let (_, s) = sock_of(c, fd)?;
    if how > 2 {
        return Err(Errno::EINVAL);
    }
    let mut sm = s.borrow_mut();
    if !sm.connected {
        return Err(Errno::ENOTCONN);
    }
    if how != 1 {
        sm.rx_eof = true;
        sm.seq += 1;
    }
    if how != 0 {
        sm.tx_shut = true;
        if let Some(p) = sm.peer.upgrade() {
            if let Ok(mut p) = p.try_borrow_mut() {
                p.rx_eof = true;
                p.seq += 1;
            }
        }
    }
    Ok(0)
}

// --------------------------------------------------------------- send/recv

/// Send `data` on `s`. Returns the bytes taken; `EAGAIN` if nothing fits.
fn send_core(
    c: &mut Ctx,
    s: &SockRef,
    data: &[u8],
    to: Option<SockAddr>,
    fds: Vec<OpenFileRef>,
    flags: u64,
) -> SysResult {
    if flags & MSG_OOB != 0 && s.borrow().is_unix() {
        return Err(Errno::EOPNOTSUPP);
    }
    // Device services.
    let service = s.borrow_mut().service.take();
    if let Some(svc) = service {
        let r = send_service(c, s, svc, data, to);
        return r;
    }
    let ty = s.borrow().ty;
    if ty == SOCK_DGRAM {
        return send_dgram(c, s, data, to, fds);
    }
    let (peer, remote, tx_shut, peer_closed, connected, from) = {
        let s = s.borrow();
        (
            s.peer.upgrade(),
            s.remote.is_some(),
            s.tx_shut,
            s.peer_closed,
            s.connected,
            s.local.clone(),
        )
    };
    if !connected {
        return Err(if s.borrow().is_unix() {
            Errno::ENOTCONN
        } else {
            Errno::EPIPE
        });
    }
    if tx_shut || peer_closed {
        return sigpipe(c, flags);
    }
    if remote {
        let mut sm = s.borrow_mut();
        let r = sm.remote.as_mut().unwrap().send(data);
        return r.map(|n| n as u64);
    }
    let Some(peer) = peer else {
        return sigpipe(c, flags);
    };
    let mut p = peer.borrow_mut();
    let room = RCVBUF.saturating_sub(p.queued());
    if ty == SOCK_SEQPACKET {
        if data.len() > RCVBUF {
            return Err(Errno::EMSGSIZE);
        }
        if room < data.len() && p.queued() > 0 {
            return Err(Errno::EAGAIN);
        }
        p.push_msg(Msg {
            data: data.to_vec(),
            from,
            fds,
        });
        return Ok(data.len() as u64);
    }
    if room == 0 {
        return Err(Errno::EAGAIN);
    }
    let n = data.len().min(room);
    if !fds.is_empty() {
        let at = p.rx_head + p.rx.len() as u64;
        p.rx_fds.push_back((at, fds));
    }
    p.rx.extend(&data[..n]);
    p.seq += 1;
    Ok(n as u64)
}

fn send_dgram(
    c: &mut Ctx,
    s: &SockRef,
    data: &[u8],
    to: Option<SockAddr>,
    fds: Vec<OpenFileRef>,
) -> SysResult {
    let (peer_addr, peer, unix) = {
        let s = s.borrow();
        (s.peer_addr.clone(), s.peer.upgrade(), s.is_unix())
    };
    let to = match to.or(peer_addr) {
        Some(a) => a,
        None => {
            return Err(if unix {
                Errno::ENOTCONN
            } else {
                Errno::EDESTADDRREQ
            })
        }
    };
    if data.len() > 65_507 && !unix {
        return Err(Errno::EMSGSIZE);
    }
    autobind(c, s, &to)?;
    let from = s.borrow().local.clone();
    let target = if unix {
        if let SockAddr::Unix(UnixAddr::Path(p)) = &to {
            if p == LOGDW {
                log_message(c, data);
                return Ok(data.len() as u64);
            }
        }
        match (&to, peer) {
            (a, Some(p)) if s.borrow().peer_addr.as_ref() == Some(a) => p,
            (SockAddr::Unix(u), _) => resolve_unix(c, u, SOCK_DGRAM)?,
            _ => return Err(Errno::EINVAL),
        }
    } else if to.is_local() {
        match find_local(&mut c.k.net, &to, SOCK_DGRAM) {
            Some(t) => t,
            // Nothing listens: the datagram is lost.
            None => return Ok(data.len() as u64),
        }
    } else {
        let src = from.clone().unwrap_or(SockAddr::Inet {
            ip: DEVICE_IP,
            port: 0,
        });
        let replies = c.k.net.network.datagram(&src, &to, data)?;
        let mut sm = s.borrow_mut();
        for r in replies {
            sm.push_msg(Msg {
                data: r,
                from: Some(to.clone()),
                fds: Vec::new(),
            });
        }
        return Ok(data.len() as u64);
    };
    let msg = Msg {
        data: data.to_vec(),
        from: Some(from.unwrap_or(SockAddr::Unix(UnixAddr::Unnamed))),
        fds,
    };
    let same = Rc::ptr_eq(&target, s);
    let mut t = if same {
        s.borrow_mut()
    } else {
        target.borrow_mut()
    };
    if t.queued() + data.len() > RCVBUF {
        if unix {
            return Err(Errno::EAGAIN);
        }
        return Ok(data.len() as u64); // UDP drops
    }
    t.push_msg(msg);
    Ok(data.len() as u64)
}

/// A write to a device service socket.
fn send_service(
    c: &mut Ctx,
    s: &SockRef,
    svc: Service,
    data: &[u8],
    to: Option<SockAddr>,
) -> SysResult {
    let _ = to;
    let svc = match svc {
        Service::Logd => {
            log_message(c, data);
            Service::Logd
        }
        Service::Property(mut buf) => {
            buf.extend_from_slice(data);
            if let Some((name, value, v2)) = parse_prop_msg(&buf) {
                let ok = set_property(c, &name, &value);
                let mut sm = s.borrow_mut();
                if v2 {
                    // PROP_SUCCESS or PROP_ERROR_SET_FAILED.
                    let code: u32 = if ok { 0 } else { 0x18 };
                    sm.rx.extend(code.to_le_bytes());
                }
                // The service closes the connection when it is done.
                sm.rx_eof = true;
                sm.peer_closed = true;
                sm.seq += 1;
                buf.clear();
            }
            Service::Property(buf)
        }
        Service::Netlink => {
            netlink_request(&mut s.borrow_mut(), data);
            Service::Netlink
        }
    };
    s.borrow_mut().service = Some(svc);
    Ok(data.len() as u64)
}

/// A complete property service request: `prop_msg {u32 cmd; char
/// name[32]; char value[92]}` (protocol 1), or `SETPROP2`: `u32 cmd`, then
/// length-prefixed name and value (protocol 2).
fn parse_prop_msg(b: &[u8]) -> Option<(String, String, bool)> {
    let cstr = |b: &[u8]| {
        let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
        String::from_utf8_lossy(&b[..end]).into_owned()
    };
    let cmd = u32::from_le_bytes(b.get(0..4)?.try_into().ok()?);
    if cmd == 0x0002_0001 {
        let nl = u32::from_le_bytes(b.get(4..8)?.try_into().ok()?) as usize;
        let name = b.get(8..8 + nl)?;
        let vl = u32::from_le_bytes(b.get(8 + nl..12 + nl)?.try_into().ok()?) as usize;
        let value = b.get(12 + nl..12 + nl + vl)?;
        return Some((cstr(name), cstr(value), true));
    }
    if b.len() < 128 {
        return None;
    }
    Some((cstr(&b[4..36]), cstr(&b[36..128]), false))
}

/// What `init` does with a property request.
fn set_property(c: &mut Ctx, name: &str, value: &str) -> bool {
    let Some(hook) = c.k.net.property_hook.as_mut() else {
        log::debug!("property service: no handler for {name}={value}");
        return false;
    };
    let ok = hook(c.emu, &mut c.k.vfs, name, value);
    log::debug!("property service: {name}={value} -> {ok}");
    ok
}

/// A record written to `logdw`: `{u8 log_id; u16 tid; u32 sec; u32 nsec}`,
/// then `u8 priority`, the tag and the message, both NUL-terminated.
fn log_message(c: &mut Ctx, b: &[u8]) {
    const HEADER: usize = 11;
    let Some(hook) = c.k.net.log_hook.as_mut() else {
        return;
    };
    if b.len() <= HEADER + 1 || b[0] == 2 {
        // Binary event logs are not text.
        return;
    }
    let prio = b[HEADER] as u32;
    let rest = &b[HEADER + 1..];
    let mut parts = rest.split(|&c| c == 0);
    let tag = String::from_utf8_lossy(parts.next().unwrap_or_default()).into_owned();
    let msg = String::from_utf8_lossy(parts.next().unwrap_or_default()).into_owned();
    hook(prio, &tag, msg.trim_end_matches('\n'));
}

/// Data received by [`recv_core`].
struct Received {
    data: Vec<u8>,
    /// Length of the whole message, for `MSG_TRUNC`.
    full: usize,
    from: Option<SockAddr>,
    fds: Vec<OpenFileRef>,
}

/// Receive up to `max` bytes; `EAGAIN` when nothing is there yet.
fn recv_core(s: &SockRef, max: usize, flags: u64) -> Result<Received, Errno> {
    let mut sm = s.borrow_mut();
    sm.pump();
    if sm.listening {
        return Err(Errno::ENOTCONN);
    }
    if let Some(e) = sm.error.take() {
        return Err(e);
    }
    let peek = flags & MSG_PEEK != 0;
    if sm.is_msg() {
        let Some(m) = sm.msgs.front() else {
            if sm.rx_eof || (sm.ty == SOCK_SEQPACKET && sm.peer_closed) {
                return Ok(Received {
                    data: Vec::new(),
                    full: 0,
                    from: None,
                    fds: Vec::new(),
                });
            }
            if sm.ty == SOCK_SEQPACKET && !sm.connected {
                return Err(Errno::ENOTCONN);
            }
            return Err(Errno::EAGAIN);
        };
        let full = m.data.len();
        let n = full.min(max);
        let data = m.data[..n].to_vec();
        let from = m.from.clone();
        if peek {
            return Ok(Received {
                data,
                full,
                from,
                fds: Vec::new(),
            });
        }
        let m = sm.msgs.pop_front().unwrap();
        sm.msg_bytes -= m.data.len();
        return Ok(Received {
            data,
            full,
            from,
            fds: m.fds,
        });
    }
    if sm.rx.is_empty() {
        if sm.rx_eof {
            return Ok(Received {
                data: Vec::new(),
                full: 0,
                from: None,
                fds: Vec::new(),
            });
        }
        if !sm.connected {
            return Err(if sm.is_unix() {
                Errno::EINVAL
            } else {
                Errno::ENOTCONN
            });
        }
        return Err(Errno::EAGAIN);
    }
    if flags & MSG_WAITALL != 0 && !peek && sm.rx.len() < max && max <= RCVBUF && !sm.rx_eof {
        // Wait for the whole amount, unless it could never fit.
        return Err(Errno::EAGAIN);
    }
    let n = max.min(sm.rx.len());
    let data: Vec<u8> = if peek {
        sm.rx.iter().take(n).copied().collect()
    } else {
        sm.rx.drain(..n).collect()
    };
    let mut fds = Vec::new();
    if !peek {
        let end = sm.rx_head + n as u64;
        while sm.rx_fds.front().is_some_and(|(at, _)| *at < end) {
            fds.extend(sm.rx_fds.pop_front().unwrap().1);
        }
        sm.rx_head = end;
    }
    let from = sm.peer_addr.clone();
    Ok(Received {
        full: data.len(),
        data,
        from,
        fds,
    })
}

/// `read` on a socket.
pub(crate) fn read_socket(s: &SockRef, len: usize) -> Result<Vec<u8>, Errno> {
    recv_core(s, len, 0).map(|r| r.data)
}

/// `write` on a socket.
pub(crate) fn write_socket(c: &mut Ctx, s: &SockRef, data: &[u8]) -> SysResult {
    if s.borrow().ty == SOCK_DGRAM && s.borrow().peer_addr.is_none() && s.borrow().service.is_none()
    {
        return Err(Errno::EDESTADDRREQ);
    }
    send_core(c, s, data, None, Vec::new(), 0)
}

/// `sendto(fd, buf, len, flags, addr, addrlen)`.
pub(crate) fn sys_sendto(
    c: &mut Ctx,
    fd: u64,
    buf: u64,
    len: u64,
    flags: u64,
    addr: u64,
    alen: u64,
) -> SysResult {
    let (f, s) = sock_of(c, fd)?;
    let data = c
        .emu
        .read_bytes(buf, len.min(0x7fff_f000) as usize)
        .map_err(|_| Errno::EFAULT)?;
    let to = if addr != 0 {
        Some(read_addr(c, addr, alen)?)
    } else {
        None
    };
    let nb = nonblocking(&f, flags);
    let r = send_core(c, &s, &data, to, Vec::new(), flags);
    or_wait(c, r, nb)
}

/// `recvfrom(fd, buf, len, flags, addr, addrlen)`.
pub(crate) fn sys_recvfrom(
    c: &mut Ctx,
    fd: u64,
    buf: u64,
    len: u64,
    flags: u64,
    addr: u64,
    lenp: u64,
) -> SysResult {
    let (f, s) = sock_of(c, fd)?;
    let nb = nonblocking(&f, flags);
    let r = match recv_core(&s, len.min(0x7fff_f000) as usize, flags) {
        Ok(r) => r,
        Err(e) => return or_wait(c, Err(e), nb),
    };
    c.emu.write_bytes(buf, &r.data).map_err(|_| Errno::EFAULT)?;
    if let Some(a) = &r.from {
        if s.borrow().ty != SOCK_STREAM || !s.borrow().is_unix() {
            write_addr(c, addr, lenp, a)?;
        }
    }
    Ok(if flags & MSG_TRUNC != 0 {
        r.full
    } else {
        r.data.len()
    } as u64)
}

/// `struct msghdr` field offsets and sizes: name, namelen, iov, iovlen,
/// control, controllen, flags.
fn msghdr_layout(arch: Arch) -> ([u64; 7], u64) {
    match arch {
        Arch::Arm64 => ([0, 8, 16, 24, 32, 40, 48], 56),
        Arch::Arm32 => ([0, 4, 8, 12, 16, 20, 24], 28),
    }
}

/// `CMSG_ALIGN` and the `struct cmsghdr` size.
fn cmsg_sizes(arch: Arch) -> (u64, u64) {
    match arch {
        Arch::Arm64 => (8, 16),
        Arch::Arm32 => (4, 12),
    }
}

struct MsgHdr {
    name: u64,
    namelen: u64,
    iov: Vec<(u64, u64)>,
    control: u64,
    controllen: u64,
}

fn read_msghdr(c: &Ctx, at: u64) -> Result<MsgHdr, Errno> {
    let (off, _) = msghdr_layout(c.arch());
    let ptr = |i: usize| c.emu.read_ptr(at + off[i]).map_err(|_| Errno::EFAULT);
    let namelen = c.emu.read_u32(at + off[1]).map_err(|_| Errno::EFAULT)? as u64;
    let iovlen = ptr(3)?;
    if iovlen > 1024 {
        return Err(Errno::EMSGSIZE);
    }
    let iov_base = ptr(2)?;
    let w = c.emu.ptr_size();
    let mut iov = Vec::new();
    for i in 0..iovlen {
        let b = c
            .emu
            .read_ptr(iov_base + i * 2 * w)
            .map_err(|_| Errno::EFAULT)?;
        let l = c
            .emu
            .read_ptr(iov_base + i * 2 * w + w)
            .map_err(|_| Errno::EFAULT)?;
        iov.push((b, l));
    }
    Ok(MsgHdr {
        name: ptr(0)?,
        namelen,
        iov,
        control: ptr(4)?,
        controllen: ptr(5)?,
    })
}

/// Parse `SCM_RIGHTS` messages of a `sendmsg` control buffer.
fn read_rights(c: &Ctx, m: &MsgHdr) -> Result<Vec<OpenFileRef>, Errno> {
    let (align, hdr) = cmsg_sizes(c.arch());
    let mut fds = Vec::new();
    let mut at = 0u64;
    while at + hdr <= m.controllen {
        let base = m.control + at;
        let len = c.emu.read_ptr(base).map_err(|_| Errno::EFAULT)?;
        let w = c.emu.ptr_size();
        let level = c.emu.read_u32(base + w).map_err(|_| Errno::EFAULT)?;
        let ty = c.emu.read_u32(base + w + 4).map_err(|_| Errno::EFAULT)?;
        if len < hdr || at + len > m.controllen {
            return Err(Errno::EINVAL);
        }
        if level == SOL_SOCKET && ty == SCM_RIGHTS {
            let n = (len - hdr) / 4;
            for i in 0..n {
                let fd = c
                    .emu
                    .read_u32(base + hdr + i * 4)
                    .map_err(|_| Errno::EFAULT)?;
                fds.push(c.k.fds.get(fd as i32 as i64)?);
            }
        } else if level == SOL_SOCKET {
            // SCM_CREDENTIALS: the kernel checks them; accept.
        } else {
            return Err(Errno::EINVAL);
        }
        at += len.div_ceil(align) * align;
    }
    if fds.len() > SCM_MAX_FD {
        return Err(Errno::EINVAL);
    }
    Ok(fds)
}

fn sendmsg_one(c: &mut Ctx, f: &OpenFileRef, s: &SockRef, msg: u64, flags: u64) -> SysResult {
    let m = read_msghdr(c, msg)?;
    let mut data = Vec::new();
    for &(b, l) in &m.iov {
        data.extend(c.emu.read_bytes(b, l as usize).map_err(|_| Errno::EFAULT)?);
    }
    let to = if m.name != 0 && m.namelen > 0 {
        Some(read_addr(c, m.name, m.namelen)?)
    } else {
        None
    };
    let fds = read_rights(c, &m)?;
    if !fds.is_empty() && !s.borrow().is_unix() {
        return Err(Errno::EINVAL);
    }
    let nb = nonblocking(f, flags);
    let r = send_core(c, s, &data, to, fds, flags);
    or_wait(c, r, nb)
}

/// `sendmsg(fd, msg, flags)`.
pub(crate) fn sys_sendmsg(c: &mut Ctx, fd: u64, msg: u64, flags: u64) -> SysResult {
    let (f, s) = sock_of(c, fd)?;
    sendmsg_one(c, &f, &s, msg, flags)
}

/// Deliver received descriptors into the control buffer. Returns the
/// control length used and whether it was truncated.
fn write_rights(
    c: &mut Ctx,
    m: &MsgHdr,
    fds: Vec<OpenFileRef>,
    flags: u64,
) -> Result<(u64, bool), Errno> {
    if fds.is_empty() {
        return Ok((0, false));
    }
    let (align, hdr) = cmsg_sizes(c.arch());
    let room = m.controllen.saturating_sub(hdr) / 4;
    let n = (fds.len() as u64).min(room);
    let truncated = n < fds.len() as u64;
    if n == 0 {
        return Ok((0, truncated));
    }
    let cloexec = flags & MSG_CMSG_CLOEXEC != 0;
    let mut nums = Vec::new();
    for f in fds.into_iter().take(n as usize) {
        nums.push(c.k.fds.alloc(f, cloexec, 0)?);
    }
    let len = hdr + 4 * n;
    let w = c.emu.ptr_size();
    let base = m.control;
    let wr = |c: &mut Ctx| -> rustidbg_core::Result<()> {
        if w == 8 {
            c.emu.write_u64(base, len)?;
        } else {
            c.emu.write_u32(base, len as u32)?;
        }
        c.emu.write_u32(base + w, SOL_SOCKET)?;
        c.emu.write_u32(base + w + 4, SCM_RIGHTS)?;
        for (i, fd) in nums.iter().enumerate() {
            c.emu.write_u32(base + hdr + i as u64 * 4, *fd as u32)?;
        }
        Ok(())
    };
    wr(c).map_err(|_| Errno::EFAULT)?;
    Ok((len.div_ceil(align) * align, truncated))
}

fn recvmsg_one(c: &mut Ctx, f: &OpenFileRef, s: &SockRef, msg: u64, flags: u64) -> SysResult {
    let m = read_msghdr(c, msg)?;
    let total: u64 = m.iov.iter().map(|v| v.1).sum();
    let nb = nonblocking(f, flags);
    let r = match recv_core(s, total.min(0x7fff_f000) as usize, flags) {
        Ok(r) => r,
        Err(e) => return or_wait(c, Err(e), nb),
    };
    let mut done = 0usize;
    for &(b, l) in &m.iov {
        if done >= r.data.len() {
            break;
        }
        let n = (l as usize).min(r.data.len() - done);
        c.emu
            .write_bytes(b, &r.data[done..done + n])
            .map_err(|_| Errno::EFAULT)?;
        done += n;
    }
    let (off, _) = msghdr_layout(c.arch());
    let mut out_flags = 0u32;
    if r.full > r.data.len() {
        out_flags |= MSG_TRUNC as u32;
    }
    let namelen = if m.name != 0 {
        match &r.from {
            Some(a) => {
                let b = a.to_bytes();
                let n = b.len().min(m.namelen as usize);
                c.emu
                    .write_bytes(m.name, &b[..n])
                    .map_err(|_| Errno::EFAULT)?;
                b.len() as u32
            }
            None => 0,
        }
    } else {
        0
    };
    let (clen, ctrunc) = write_rights(c, &m, r.fds, flags)?;
    if ctrunc {
        out_flags |= MSG_CTRUNC;
    }
    let w = c.emu.ptr_size();
    let res = c
        .emu
        .write_u32(msg + off[1], namelen)
        .and_then(|_| {
            if w == 8 {
                c.emu.write_u64(msg + off[5], clen)
            } else {
                c.emu.write_u32(msg + off[5], clen as u32)
            }
        })
        .and_then(|_| c.emu.write_u32(msg + off[6], out_flags));
    res.map_err(|_| Errno::EFAULT)?;
    Ok(if flags & MSG_TRUNC != 0 {
        r.full
    } else {
        r.data.len()
    } as u64)
}

/// `recvmsg(fd, msg, flags)`.
pub(crate) fn sys_recvmsg(c: &mut Ctx, fd: u64, msg: u64, flags: u64) -> SysResult {
    let (f, s) = sock_of(c, fd)?;
    recvmsg_one(c, &f, &s, msg, flags)
}

/// `sendmmsg` and `recvmmsg`: `struct mmsghdr {msghdr; unsigned msg_len}`.
pub(crate) fn sys_mmsg(
    c: &mut Ctx,
    fd: u64,
    vec: u64,
    vlen: u64,
    flags: u64,
    recv: bool,
) -> SysResult {
    let (f, s) = sock_of(c, fd)?;
    let (_, size) = msghdr_layout(c.arch());
    let stride = (size + 4).div_ceil(c.emu.ptr_size()) * c.emu.ptr_size();
    let vlen = vlen.min(1024);
    let mut n = 0;
    for i in 0..vlen {
        let at = vec + i * stride;
        // Only the first message may block.
        let fl = if n > 0 { flags | MSG_DONTWAIT } else { flags };
        let r = if recv {
            recvmsg_one(c, &f, &s, at, fl)
        } else {
            sendmsg_one(c, &f, &s, at, fl)
        };
        match r {
            Ok(len) if !c.k.sched.no_result => {
                c.emu
                    .write_u32(at + size, len as u32)
                    .map_err(|_| Errno::EFAULT)?;
                n += 1;
            }
            Ok(v) => return Ok(v), // blocked: the syscall restarts
            Err(e) if n == 0 => return Err(e),
            Err(_) => break,
        }
    }
    Ok(n)
}

// ------------------------------------------------------------- socket options

/// `setsockopt(fd, level, name, value, len)`.
pub(crate) fn sys_setsockopt(
    c: &mut Ctx,
    fd: u64,
    level: u64,
    name: u64,
    val: u64,
    len: u64,
) -> SysResult {
    let (_, s) = sock_of(c, fd)?;
    let len = int(len);
    if !(0..=4096).contains(&len) {
        return Err(Errno::EINVAL);
    }
    let v = c
        .emu
        .read_bytes(val, len as usize)
        .map_err(|_| Errno::EFAULT)?;
    let (level, name) = (level as u32, name as u32);
    if level == SOL_SOCKET
        && matches!(
            name,
            SO_TYPE | SO_ERROR | SO_PEERCRED | SO_ACCEPTCONN | SO_PROTOCOL | SO_DOMAIN
        )
    {
        return Err(Errno::ENOPROTOOPT);
    }
    let mut v = v;
    if level == SOL_SOCKET && matches!(name, SO_SNDBUF | SO_RCVBUF) && v.len() >= 4 {
        // The kernel doubles the value for bookkeeping overhead.
        let n = u32::from_le_bytes(v[..4].try_into().unwrap()).clamp(1152, 0x7fff_ffff / 2) * 2;
        v = n.to_le_bytes().to_vec();
    }
    s.borrow_mut().opts.insert((level, name), v);
    Ok(0)
}

/// `getsockopt(fd, level, name, value, lenp)`.
pub(crate) fn sys_getsockopt(
    c: &mut Ctx,
    fd: u64,
    level: u64,
    name: u64,
    val: u64,
    lenp: u64,
) -> SysResult {
    let (_, s) = sock_of(c, fd)?;
    let room = c.emu.read_u32(lenp).map_err(|_| Errno::EFAULT)? as i32;
    if room < 0 {
        return Err(Errno::EINVAL);
    }
    let (level, name) = (level as u32, name as u32);
    let v: Vec<u8> = {
        let mut sm = s.borrow_mut();
        let int = |v: u32| v.to_le_bytes().to_vec();
        match (level, name) {
            (SOL_SOCKET, SO_TYPE) => int(sm.ty),
            (SOL_SOCKET, SO_DOMAIN) => int(sm.domain as u32),
            (SOL_SOCKET, SO_PROTOCOL) => int(match (sm.domain, sm.ty, sm.protocol) {
                (AF_INET | AF_INET6, SOCK_STREAM, 0) => 6,
                (AF_INET | AF_INET6, SOCK_DGRAM, 0) => 17,
                (_, _, p) => p,
            }),
            (SOL_SOCKET, SO_ERROR) => int(sm.error.take().map_or(0, |e| e.0 as u32)),
            (SOL_SOCKET, SO_ACCEPTCONN) => int(sm.listening as u32),
            (SOL_SOCKET, SO_PEERCRED) => {
                if !sm.is_unix() {
                    return Err(Errno::ENOPROTOOPT);
                }
                let mut b = Vec::new();
                let connected = sm.connected;
                let (pid, uid, gid) = if connected {
                    (c.k.config.pid, c.k.config.uid, c.k.config.gid)
                } else {
                    (0, u32::MAX, u32::MAX)
                };
                b.extend(pid.to_le_bytes());
                b.extend(uid.to_le_bytes());
                b.extend(gid.to_le_bytes());
                b
            }
            (SOL_SOCKET, SO_SNDBUF | SO_RCVBUF) => sm
                .opts
                .get(&(level, name))
                .cloned()
                .unwrap_or_else(|| int(RCVBUF as u32)),
            _ => sm
                .opts
                .get(&(level, name))
                .cloned()
                .unwrap_or_else(|| int(0)),
        }
    };
    let n = v.len().min(room as usize);
    c.emu.write_bytes(val, &v[..n]).map_err(|_| Errno::EFAULT)?;
    c.emu.write_u32(lenp, n as u32).map_err(|_| Errno::EFAULT)?;
    Ok(0)
}

// ----------------------------------------------------------------- netlink

const NLMSG_DONE: u16 = 3;
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;

/// Answer a `NETLINK_ROUTE` request: link and address dumps list `lo` with
/// `127.0.0.1/8` and `::1/128`, the interfaces of a device with no network.
fn netlink_request(s: &mut Socket, req: &[u8]) {
    if req.len() < 16 {
        return;
    }
    let ty = u16::from_le_bytes([req[4], req[5]]);
    let seq = u32::from_le_bytes(req[8..12].try_into().unwrap());
    let family = req.get(16).copied().unwrap_or(0);
    let pid = s.local.as_ref().map_or(0, |a| match a {
        SockAddr::Netlink { pid, .. } => *pid,
        _ => 0,
    });
    let msg = |ty: u16, flags: u16, body: &[u8]| {
        let mut m = Vec::new();
        m.extend(((16 + body.len()) as u32).to_le_bytes());
        m.extend(ty.to_le_bytes());
        m.extend(flags.to_le_bytes());
        m.extend(seq.to_le_bytes());
        m.extend(pid.to_le_bytes());
        m.extend_from_slice(body);
        while m.len() % 4 != 0 {
            m.push(0);
        }
        m
    };
    let attr = |ty: u16, data: &[u8]| {
        let mut a = Vec::new();
        a.extend(((4 + data.len()) as u16).to_le_bytes());
        a.extend(ty.to_le_bytes());
        a.extend_from_slice(data);
        while a.len() % 4 != 0 {
            a.push(0);
        }
        a
    };
    const NLM_F_MULTI: u16 = 2;
    let mut out = Vec::new();
    match ty {
        RTM_GETLINK => {
            // ifinfomsg {family, pad, type ARPHRD_LOOPBACK, index 1, flags UP|LOOPBACK|RUNNING, change}
            let mut b = vec![0u8; 16];
            b[2..4].copy_from_slice(&772u16.to_le_bytes());
            b[4..8].copy_from_slice(&1i32.to_le_bytes());
            b[8..12].copy_from_slice(&(0x1u32 | 0x8 | 0x40).to_le_bytes());
            b.extend(attr(3, b"lo\0")); // IFLA_IFNAME
            b.extend(attr(1, &[0; 6])); // IFLA_ADDRESS
            b.extend(attr(4, &65536u32.to_le_bytes())); // IFLA_MTU
            out.push(msg(RTM_NEWLINK, NLM_F_MULTI, &b));
        }
        RTM_GETADDR => {
            if family == 0 || family == AF_INET as u8 {
                // ifaddrmsg {family, prefixlen, flags, scope host, index}
                let mut b = vec![AF_INET as u8, 8, 0x80, 254, 1, 0, 0, 0];
                b.extend(attr(1, &[127, 0, 0, 1])); // IFA_ADDRESS
                b.extend(attr(2, &[127, 0, 0, 1])); // IFA_LOCAL
                b.extend(attr(3, b"lo\0")); // IFA_LABEL
                out.push(msg(RTM_NEWADDR, NLM_F_MULTI, &b));
            }
            if family == 0 || family == AF_INET6 as u8 {
                let mut b = vec![AF_INET6 as u8, 128, 0x80, 254, 1, 0, 0, 0];
                b.extend(attr(1, &ipv6_loopback()));
                out.push(msg(RTM_NEWADDR, NLM_F_MULTI, &b));
            }
        }
        _ => {
            // An error message: -EOPNOTSUPP and the request header.
            let mut b = (-(Errno::EOPNOTSUPP.0)).to_le_bytes().to_vec();
            b.extend_from_slice(&req[..16]);
            s.push_msg(Msg {
                data: msg(2, 0, &b),
                from: Some(SockAddr::Netlink { pid: 0, groups: 0 }),
                fds: Vec::new(),
            });
            return;
        }
    }
    out.push(msg(NLMSG_DONE, NLM_F_MULTI, &0i32.to_le_bytes()));
    s.push_msg(Msg {
        data: out.concat(),
        from: Some(SockAddr::Netlink { pid: 0, groups: 0 }),
        fds: Vec::new(),
    });
}

// ---------------------------------------------------------------- /proc/net

fn hex_ip4(ip: &[u8; 4]) -> String {
    format!("{:08X}", u32::from_le_bytes(*ip))
}

fn hex_ip6(ip: &[u8; 16]) -> String {
    ip.chunks_exact(4)
        .map(|w| format!("{:08X}", u32::from_le_bytes(w.try_into().unwrap())))
        .collect()
}

/// `/proc/net/{tcp,tcp6,udp,udp6,unix}` for the process's sockets.
pub(crate) fn proc_net(k: &Kernel, file: &str) -> Option<String> {
    let socks = k.net.sockets();
    let uid = k.config.uid;
    let inet = |v6: bool, ty: u32| -> String {
        let mut out = if v6 {
            "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n".to_string()
        } else {
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n".to_string()
        };
        let fam = if v6 { AF_INET6 } else { AF_INET };
        let mut i = 0;
        for s in &socks {
            let s = s.borrow();
            if s.domain != fam || s.ty != ty {
                continue;
            }
            let fmt = |a: Option<&SockAddr>| match a {
                Some(SockAddr::Inet { ip, port }) => format!("{}:{port:04X}", hex_ip4(ip)),
                Some(SockAddr::Inet6 { ip, port, .. }) => format!("{}:{port:04X}", hex_ip6(ip)),
                _ if v6 => format!("{}:0000", "0".repeat(32)),
                _ => "00000000:0000".into(),
            };
            let st = match (ty, s.listening, s.connected) {
                (SOCK_STREAM, true, _) => 0x0a,
                (SOCK_STREAM, _, true) if s.peer_closed => 0x08, // CLOSE_WAIT
                (SOCK_STREAM, _, true) => 0x01,
                (SOCK_DGRAM, _, true) => 0x01,
                _ => 0x07,
            };
            out += &format!(
                "{i:4}: {} {} {st:02X} {:08X}:{:08X} 00:00000000 00000000 {uid:5}        0 {} 1 0000000000000000 100 0 0 10 0\n",
                fmt(s.local.as_ref()),
                fmt(s.peer_addr.as_ref().filter(|_| s.connected)),
                0,
                s.queued(),
                s.ino
            );
            i += 1;
        }
        out
    };
    Some(match file {
        "tcp" => inet(false, SOCK_STREAM),
        "tcp6" => inet(true, SOCK_STREAM),
        "udp" => inet(false, SOCK_DGRAM),
        "udp6" => inet(true, SOCK_DGRAM),
        "unix" => {
            let mut out = "Num       RefCount Protocol Flags    Type St Inode Path\n".to_string();
            for s in &socks {
                let s = s.borrow();
                if s.domain != AF_UNIX {
                    continue;
                }
                let path = match &s.local {
                    Some(SockAddr::Unix(UnixAddr::Path(p))) => format!(" {p}"),
                    Some(SockAddr::Unix(UnixAddr::Abstract(n))) => {
                        format!(" @{}", String::from_utf8_lossy(n))
                    }
                    _ => String::new(),
                };
                let flags = if s.listening { 0x10000 } else { 0 };
                let st = if s.connected { 3 } else { 1 };
                out += &format!(
                    "{:016x}: 00000002 00000000 {flags:08X} {:04X} {st:02X} {}{path}\n",
                    s.ino * 0x40,
                    s.ty,
                    s.ino
                );
            }
            out
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sockaddr_round_trips() {
        let cases = [
            SockAddr::Inet {
                ip: [127, 0, 0, 1],
                port: 8080,
            },
            SockAddr::Inet6 {
                ip: ipv6_loopback(),
                port: 443,
                scope: 0,
            },
            SockAddr::Unix(UnixAddr::Path("/data/x.sock".into())),
            SockAddr::Unix(UnixAddr::Abstract(b"name".to_vec())),
            SockAddr::Unix(UnixAddr::Unnamed),
            SockAddr::Netlink { pid: 5, groups: 1 },
        ];
        for a in cases {
            assert_eq!(SockAddr::parse(&a.to_bytes()).unwrap(), a, "{a}");
        }
        let v4 = SockAddr::Inet {
            ip: [127, 0, 0, 1],
            port: 0x1234,
        }
        .to_bytes();
        assert_eq!(&v4[..8], &[2, 0, 0x12, 0x34, 127, 0, 0, 1]);
        assert_eq!(v4.len(), 16);
        assert_eq!(SockAddr::parse(&v4[..15]), Err(Errno::EINVAL));
        assert_eq!(SockAddr::parse(&[99, 0, 0, 0]), Err(Errno::EAFNOSUPPORT));
        // sun_path need not be NUL-terminated.
        let mut un = vec![1, 0];
        un.extend_from_slice(b"/tmp/s");
        assert_eq!(
            SockAddr::parse(&un).unwrap(),
            SockAddr::Unix(UnixAddr::Path("/tmp/s".into()))
        );
    }

    #[test]
    fn locality() {
        let v4 = |ip| SockAddr::Inet { ip, port: 1 };
        assert!(v4([127, 1, 2, 3]).is_local());
        assert!(v4([0, 0, 0, 0]).is_local());
        assert!(!v4([8, 8, 8, 8]).is_local());
        let mut mapped = [0u8; 16];
        mapped[10] = 0xff;
        mapped[11] = 0xff;
        mapped[12..].copy_from_slice(&[127, 0, 0, 1]);
        assert!(SockAddr::Inet6 {
            ip: mapped,
            port: 1,
            scope: 0
        }
        .is_local());
        assert!(!SockAddr::Inet6 {
            ip: DEVICE_IP6,
            port: 1,
            scope: 0
        }
        .is_local());
    }

    #[test]
    fn prop_msg_protocols() {
        let mut v1 = vec![0u8; 128];
        v1[0] = 1;
        v1[4..9].copy_from_slice(b"a.b.c");
        v1[36..39].copy_from_slice(b"val");
        assert_eq!(parse_prop_msg(&v1[..127]), None);
        assert_eq!(
            parse_prop_msg(&v1),
            Some(("a.b.c".into(), "val".into(), false))
        );
        let mut v2 = 0x0002_0001u32.to_le_bytes().to_vec();
        v2.extend(3u32.to_le_bytes());
        v2.extend(b"x.y");
        v2.extend(2u32.to_le_bytes());
        assert_eq!(parse_prop_msg(&v2), None);
        v2.extend(b"on");
        assert_eq!(parse_prop_msg(&v2), Some(("x.y".into(), "on".into(), true)));
    }

    #[test]
    fn proc_net_hex_formats() {
        assert_eq!(hex_ip4(&[127, 0, 0, 1]), "0100007F");
        assert_eq!(
            hex_ip6(&ipv6_loopback()),
            "00000000000000000000000001000000"
        );
    }
}
