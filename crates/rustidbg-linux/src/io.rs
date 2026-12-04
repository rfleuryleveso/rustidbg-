//! Readiness and I/O multiplexing: `poll`, `select`, `epoll`, and the
//! descriptor types that exist for them (`eventfd`, `timerfd`, `signalfd`).
//!
//! # Readiness
//!
//! [`poll_mask`] computes the `POLL*` bits of any open file description from
//! its current state, the way each kernel driver's `poll` method does.
//!
//! # Blocking
//!
//! A syscall that has to wait for I/O blocks its thread with
//! [`sched::block_io`]: the program counter goes back to the `svc` and the
//! thread sleeps until any I/O happens ([`Sched::io_epoch`](crate::sched::Sched)
//! moves), then runs the syscall again. The syscall re-checks readiness and
//! either completes or blocks again, so no driver needs wait queues. A
//! timeout is kept across restarts ([`Sched::resume_deadline`](crate::sched::Sched)),
//! and expires in virtual time like any other deadline.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::{Rc, Weak};

use rustidbg_core::Arch;

use crate::fd::{FileKind, OpenFile, OpenFileRef, PIPE_CAPACITY};
use crate::handlers::fs::{int, O_CLOEXEC, O_NONBLOCK};
use crate::sched::{self, mono_ns, real_ns};
use crate::{signal, Ctx, Errno, Kernel, SysResult};

pub const POLLIN: u32 = 0x1;
pub const POLLPRI: u32 = 0x2;
pub const POLLOUT: u32 = 0x4;
pub const POLLERR: u32 = 0x8;
pub const POLLHUP: u32 = 0x10;
pub const POLLNVAL: u32 = 0x20;
pub const POLLRDNORM: u32 = 0x40;
pub const POLLWRNORM: u32 = 0x100;
pub const POLLRDHUP: u32 = 0x2000;

const IN: u32 = POLLIN | POLLRDNORM;
const OUT: u32 = POLLOUT | POLLWRNORM;

pub const EPOLLONESHOT: u32 = 1 << 30;
pub const EPOLLET: u32 = 1 << 31;
const EPOLL_CTL_ADD: u64 = 1;
const EPOLL_CTL_DEL: u64 = 2;
const EPOLL_CTL_MOD: u64 = 3;

/// An `eventfd` counter.
#[derive(Debug, Default)]
pub struct EventFd {
    pub count: u64,
    pub semaphore: bool,
    pub seq: u64,
}

/// A `timerfd`. `next` is the next expiry on the monotonic clock.
#[derive(Debug, Default)]
pub struct TimerFd {
    pub clock: u32,
    pub next: Option<u64>,
    pub interval: u64,
    /// Expirations not read yet.
    pub ticks: u64,
    pub seq: u64,
}

impl TimerFd {
    /// Account for the expirations up to `now`. True if there were any.
    pub fn update(&mut self, now: u64) -> bool {
        let Some(n) = self.next else {
            return false;
        };
        if now < n {
            return false;
        }
        match (now - n).checked_div(self.interval) {
            Some(periods) => {
                let k = periods + 1;
                self.ticks += k;
                self.next = Some(n + k * self.interval);
            }
            None => {
                self.ticks += 1;
                self.next = None;
            }
        }
        self.seq += 1;
        true
    }
}

/// An entry of an epoll interest list.
#[derive(Debug)]
struct Item {
    file: Weak<RefCell<OpenFile>>,
    events: u32,
    data: u64,
    /// Readiness seen at the last check, for edge-triggered mode.
    last_mask: u32,
    last_seq: u64,
    /// Cleared by `EPOLLONESHOT` after an event, set again by `EPOLL_CTL_MOD`.
    armed: bool,
    /// Insertion order: events are reported in it.
    order: u64,
}

/// An epoll instance: the interest list, keyed by descriptor number and
/// open file description as in Linux.
#[derive(Debug, Default)]
pub struct Epoll {
    items: BTreeMap<(i32, usize), Item>,
    next_order: u64,
}

fn key(fd: i32, f: &OpenFileRef) -> (i32, usize) {
    (fd, Rc::as_ptr(f) as usize)
}

impl Epoll {
    /// Ready events, at most `max`, updating edge and one-shot state.
    fn collect(&mut self, k: &Kernel, max: usize, depth: u32) -> Vec<(u32, u64)> {
        self.items.retain(|_, it| it.file.strong_count() > 0);
        let mut items: Vec<&mut Item> = self.items.values_mut().collect();
        items.sort_by_key(|it| it.order);
        let mut out = Vec::new();
        for it in items {
            if out.len() >= max {
                break;
            }
            let Some(f) = it.file.upgrade() else { continue };
            let mask = poll_mask_depth(&f, k, depth + 1);
            let seq = io_seq(&f);
            let rev = mask & (it.events | POLLERR | POLLHUP);
            let edge = rev & !it.last_mask != 0 || seq != it.last_seq;
            it.last_mask = rev;
            if !it.armed || rev == 0 {
                it.last_seq = seq;
                continue;
            }
            if it.events & EPOLLET != 0 && !edge {
                continue;
            }
            it.last_seq = seq;
            if it.events & EPOLLONESHOT != 0 {
                it.armed = false;
            }
            out.push((rev, it.data));
        }
        out
    }

    /// Readiness of the epoll descriptor itself (in another poll set).
    fn ready(&self, k: &Kernel, depth: u32) -> bool {
        self.items.values().any(|it| {
            it.armed
                && it.file.upgrade().is_some_and(|f| {
                    poll_mask_depth(&f, k, depth + 1) & (it.events | POLLERR | POLLHUP) != 0
                })
        })
    }
}

/// The readiness bits of an open file description.
pub(crate) fn poll_mask(f: &OpenFileRef, k: &Kernel) -> u32 {
    poll_mask_depth(f, k, 0)
}

fn poll_mask_depth(f: &OpenFileRef, k: &Kernel, depth: u32) -> u32 {
    let Ok(f) = f.try_borrow() else {
        return 0;
    };
    match &f.kind {
        FileKind::Regular(_) | FileKind::Directory(_) | FileKind::Device(_) => IN | OUT,
        FileKind::PipeRead(p) => {
            let p = p.borrow();
            let mut m = 0;
            if !p.data.is_empty() {
                m |= IN;
            }
            if p.writers == 0 {
                m |= POLLHUP;
            }
            m
        }
        FileKind::PipeWrite(p) => {
            let p = p.borrow();
            let mut m = 0;
            if p.data.len() < PIPE_CAPACITY {
                m |= OUT;
            }
            if p.readers == 0 {
                m |= POLLERR;
            }
            m
        }
        FileKind::EventFd(e) => {
            let e = e.borrow();
            let mut m = 0;
            if e.count > 0 {
                m |= IN;
            }
            if e.count < u64::MAX - 1 {
                m |= OUT;
            }
            m
        }
        FileKind::TimerFd(t) => {
            let mut t = t.borrow_mut();
            t.update(mono_ns(k));
            if t.ticks > 0 {
                IN
            } else {
                0
            }
        }
        FileKind::SignalFd(mask) => {
            if signal::signalfd_ready(k, *mask) {
                IN
            } else {
                0
            }
        }
        FileKind::Epoll(e) => {
            if depth < 4 && e.try_borrow().is_ok_and(|e| e.ready(k, depth)) {
                IN
            } else {
                0
            }
        }
        FileKind::Socket(s) => s.borrow_mut().mask(),
    }
}

/// A counter that moves when new data arrives, for edge-triggered epoll.
fn io_seq(f: &OpenFileRef) -> u64 {
    let Ok(f) = f.try_borrow() else { return 0 };
    match &f.kind {
        FileKind::PipeRead(p) | FileKind::PipeWrite(p) => p.borrow().seq,
        FileKind::EventFd(e) => e.borrow().seq,
        FileKind::TimerFd(t) => t.borrow().seq,
        FileKind::Socket(s) => s.borrow().seq,
        _ => 0,
    }
}

/// Is this a descriptor whose reads and writes can block?
pub(crate) fn can_block(f: &OpenFile) -> bool {
    matches!(
        f.kind,
        FileKind::PipeRead(_)
            | FileKind::PipeWrite(_)
            | FileKind::EventFd(_)
            | FileKind::TimerFd(_)
            | FileKind::SignalFd(_)
            | FileKind::Socket(_)
    )
}

/// A read or write found nothing to do: fail with `EAGAIN` in non-blocking
/// mode, otherwise block until the next I/O event and run the syscall again.
/// With a single thread and no timer nothing could ever wake it, and it
/// fails with `EAGAIN` too instead of hanging.
pub(crate) fn wait_io(c: &mut Ctx, nonblock: bool) -> SysResult {
    let k = &c.k.sched;
    let wakeable = k.live() > 1
        || k.itimer.is_some()
        || k.timerfds
            .iter()
            .any(|t| t.upgrade().is_some_and(|t| t.borrow().next.is_some()));
    if nonblock || !wakeable {
        return Err(Errno::EAGAIN);
    }
    sched::block_io(c, true, None)
}

// ------------------------------------------------------------------ reads

/// `read` from an eventfd, timerfd or signalfd: the 8-byte counter, or
/// `signalfd_siginfo` records. `EAGAIN` when there is nothing to read.
pub(crate) fn read_special(c: &mut Ctx, f: &OpenFile, len: usize) -> Result<Vec<u8>, Errno> {
    match &f.kind {
        FileKind::EventFd(e) => {
            if len < 8 {
                return Err(Errno::EINVAL);
            }
            let mut e = e.borrow_mut();
            if e.count == 0 {
                return Err(Errno::EAGAIN);
            }
            let v = if e.semaphore { 1 } else { e.count };
            e.count -= v;
            e.seq += 1;
            Ok(v.to_le_bytes().to_vec())
        }
        FileKind::TimerFd(t) => {
            if len < 8 {
                return Err(Errno::EINVAL);
            }
            let mut t = t.borrow_mut();
            t.update(mono_ns(c.k));
            if t.ticks == 0 {
                return Err(Errno::EAGAIN);
            }
            Ok(std::mem::take(&mut t.ticks).to_le_bytes().to_vec())
        }
        FileKind::SignalFd(mask) => {
            if len < 128 {
                return Err(Errno::EINVAL);
            }
            let mut out = Vec::new();
            while out.len() + 128 <= len {
                match signal::signalfd_take(c.k, *mask) {
                    Some(b) => out.extend_from_slice(&b),
                    None => break,
                }
            }
            if out.is_empty() {
                return Err(Errno::EAGAIN);
            }
            Ok(out)
        }
        _ => Err(Errno::EINVAL),
    }
}

/// `write` to an eventfd: add the 8-byte value to the counter.
pub(crate) fn write_eventfd(e: &RefCell<EventFd>, data: &[u8]) -> SysResult {
    if data.len() < 8 {
        return Err(Errno::EINVAL);
    }
    let v = u64::from_le_bytes(data[..8].try_into().unwrap());
    if v == u64::MAX {
        return Err(Errno::EINVAL);
    }
    let mut e = e.borrow_mut();
    if e.count > u64::MAX - 1 - v {
        return Err(Errno::EAGAIN);
    }
    e.count += v;
    e.seq += 1;
    Ok(8)
}

// ------------------------------------------------------------- creation

fn install(c: &mut Ctx, name: &str, kind: FileKind, flags: u64) -> SysResult {
    let status = crate::fd::O_RDWR | (flags as u32 & O_NONBLOCK);
    let f = Rc::new(RefCell::new(OpenFile::new(name, kind, status)));
    let fd = c.k.fds.alloc(f, flags as u32 & O_CLOEXEC != 0, 0)?;
    Ok(fd as u64)
}

/// `eventfd2(initval, flags)`.
pub(crate) fn sys_eventfd(c: &mut Ctx, init: u64, flags: u64) -> SysResult {
    const EFD_SEMAPHORE: u64 = 1;
    if flags & !(EFD_SEMAPHORE | O_NONBLOCK as u64 | O_CLOEXEC as u64) != 0 {
        return Err(Errno::EINVAL);
    }
    let e = EventFd {
        count: init & 0xffff_ffff,
        semaphore: flags & EFD_SEMAPHORE != 0,
        seq: 0,
    };
    install(
        c,
        "anon_inode:[eventfd]",
        FileKind::EventFd(Rc::new(RefCell::new(e))),
        flags,
    )
}

/// `timerfd_create(clockid, flags)`.
pub(crate) fn sys_timerfd_create(c: &mut Ctx, clock: u64, flags: u64) -> SysResult {
    // REALTIME, MONOTONIC, BOOTTIME, REALTIME_ALARM, BOOTTIME_ALARM
    if !matches!(clock, 0 | 1 | 7 | 8 | 9) {
        return Err(Errno::EINVAL);
    }
    if flags & !(O_NONBLOCK as u64 | O_CLOEXEC as u64) != 0 {
        return Err(Errno::EINVAL);
    }
    let t = TimerFd {
        clock: clock as u32,
        ..TimerFd::default()
    };
    install(
        c,
        "anon_inode:[timerfd]",
        FileKind::TimerFd(Rc::new(RefCell::new(t))),
        flags,
    )
}

fn timerfd(c: &Ctx, fd: u64) -> Result<Rc<RefCell<TimerFd>>, Errno> {
    let f = c.k.fds.get(int(fd))?;
    let f = f.borrow();
    match &f.kind {
        FileKind::TimerFd(t) => Ok(t.clone()),
        _ => Err(Errno::EINVAL),
    }
}

/// `timespec` size: 16 bytes on ARM64 or for the `_time64` calls, else 8.
fn ts_size(c: &Ctx, wide: bool) -> u64 {
    if wide || c.arch() == Arch::Arm64 {
        16
    } else {
        8
    }
}

fn write_itimerspec(c: &mut Ctx, at: u64, t: &TimerFd, wide: bool) -> Result<(), Errno> {
    let now = mono_ns(c.k);
    let left = t.next.map_or(0, |n| n.saturating_sub(now).max(1));
    let sz = ts_size(c, wide);
    sched::write_timespec(c.emu, at, t.interval, wide).map_err(|_| Errno::EFAULT)?;
    sched::write_timespec(c.emu, at + sz, left, wide).map_err(|_| Errno::EFAULT)
}

/// `timerfd_settime(fd, flags, new, old)`.
pub(crate) fn sys_timerfd_settime(
    c: &mut Ctx,
    fd: u64,
    flags: u64,
    new: u64,
    old: u64,
    wide: bool,
) -> SysResult {
    const TFD_TIMER_ABSTIME: u64 = 1;
    let t = timerfd(c, fd)?;
    let sz = ts_size(c, wide);
    let interval = sched::read_timespec(c, new, wide)?;
    let value = sched::read_timespec(c, new + sz, wide)?;
    if old != 0 {
        let cur = t.borrow();
        write_itimerspec(c, old, &cur, wide)?;
    }
    let now = mono_ns(c.k);
    let mut tm = t.borrow_mut();
    tm.ticks = 0;
    tm.interval = interval;
    tm.next = if value == 0 {
        None
    } else if flags & TFD_TIMER_ABSTIME == 0 {
        Some(now.saturating_add(value))
    } else if matches!(tm.clock, 0 | 8) {
        // Absolute wall-clock time.
        Some(now.saturating_add(value.saturating_sub(real_ns(c.k))))
    } else {
        Some(value)
    };
    drop(tm);
    let sched = &mut c.k.sched;
    if !sched
        .timerfds
        .iter()
        .any(|w| std::ptr::eq(w.as_ptr(), Rc::as_ptr(&t)))
    {
        sched.timerfds.push(Rc::downgrade(&t));
    }
    Ok(0)
}

/// `timerfd_gettime(fd, curr)`.
pub(crate) fn sys_timerfd_gettime(c: &mut Ctx, fd: u64, cur: u64, wide: bool) -> SysResult {
    let t = timerfd(c, fd)?;
    t.borrow_mut().update(mono_ns(c.k));
    let t = t.borrow();
    write_itimerspec(c, cur, &t, wide)?;
    Ok(0)
}

/// `signalfd4(fd, mask, sizemask, flags)`.
pub(crate) fn sys_signalfd(c: &mut Ctx, fd: u64, mask: u64, size: u64, flags: u64) -> SysResult {
    if size != 8 || flags & !(O_NONBLOCK as u64 | O_CLOEXEC as u64) != 0 {
        return Err(Errno::EINVAL);
    }
    let unblockable = signal::bit(signal::SIGKILL) | signal::bit(signal::SIGSTOP);
    let m = c.emu.read_u64(mask).map_err(|_| Errno::EFAULT)? & !unblockable;
    if int(fd) == -1 {
        return install(c, "anon_inode:[signalfd]", FileKind::SignalFd(m), flags);
    }
    let f = c.k.fds.get(int(fd))?;
    let mut f = f.borrow_mut();
    match &mut f.kind {
        FileKind::SignalFd(old) => {
            *old = m;
            Ok(fd & 0xffff_ffff)
        }
        _ => Err(Errno::EINVAL),
    }
}

// ------------------------------------------------------------- poll/select

/// The deadline of a waiting syscall: kept from before a restart, else
/// `timeout` (nanoseconds, `None` = forever) from now.
fn deadline(c: &Ctx, timeout: Option<u64>) -> Option<u64> {
    c.k.sched
        .resume_deadline
        .or_else(|| timeout.map(|t| mono_ns(c.k).saturating_add(t)))
}

fn expired(c: &Ctx, deadline: Option<u64>) -> bool {
    deadline.is_some_and(|d| mono_ns(c.k) >= d)
}

/// Where a syscall reports the time left of its timeout, as Linux does for
/// `select`, `pselect6` and `ppoll` (Bionic's `select` relies on it).
#[derive(Clone, Copy)]
pub(crate) enum TimeLeft {
    None,
    Timeval(u64),
    /// A `timespec`; 64-bit fields if `wide`.
    Timespec(u64, bool),
}

impl TimeLeft {
    fn write(self, c: &mut Ctx, deadline: Option<u64>) -> Result<(), Errno> {
        let Some(d) = deadline else { return Ok(()) };
        let left = d.saturating_sub(mono_ns(c.k));
        match self {
            TimeLeft::None => Ok(()),
            TimeLeft::Timeval(at) => write_timeval(c, at, left),
            TimeLeft::Timespec(at, wide) => {
                sched::write_timespec(c.emu, at, left, wide).map_err(|_| Errno::EFAULT)
            }
        }
    }
}

/// `poll(fds, nfds, timeout)` and `ppoll`; `timeout` in nanoseconds.
pub(crate) fn sys_poll(
    c: &mut Ctx,
    fds: u64,
    nfds: u64,
    timeout: Option<u64>,
    sigmask: u64,
    left: TimeLeft,
) -> SysResult {
    if nfds > c.k.fds.limit as u64 {
        return Err(Errno::EINVAL);
    }
    let deadline = deadline(c, timeout);
    let raw = c
        .emu
        .read_bytes(fds, nfds as usize * 8)
        .map_err(|_| Errno::EFAULT)?;
    signal::set_temp_mask(c, sigmask)?;
    let mut out = raw.clone();
    let mut n = 0;
    for (i, e) in raw.chunks_exact(8).enumerate() {
        let fd = i32::from_le_bytes(e[0..4].try_into().unwrap());
        let events = u16::from_le_bytes(e[4..6].try_into().unwrap()) as u32;
        let rev = if fd < 0 {
            0
        } else {
            match c.k.fds.get(fd as i64) {
                Ok(f) => poll_mask(&f, c.k) & (events | POLLERR | POLLHUP),
                Err(_) => POLLNVAL,
            }
        };
        if rev != 0 {
            n += 1;
        }
        out[i * 8 + 6..i * 8 + 8].copy_from_slice(&(rev as u16).to_le_bytes());
    }
    if n > 0 || expired(c, deadline) {
        c.emu.write_bytes(fds, &out).map_err(|_| Errno::EFAULT)?;
        left.write(c, deadline)?;
        return Ok(n);
    }
    sched::block_io(c, false, deadline)
}

/// `select` and `pselect6`: `timeout` in nanoseconds.
pub(crate) fn sys_select(
    c: &mut Ctx,
    n: u64,
    sets: [u64; 3],
    timeout: Option<u64>,
    sigmask: u64,
    left: TimeLeft,
) -> SysResult {
    let n = int(n);
    if !(0..=c.k.fds.limit as i64).contains(&n) {
        return Err(Errno::EINVAL);
    }
    let n = n as usize;
    let word = c.emu.ptr_size() as usize * 8;
    let bytes = n.div_ceil(word) * word / 8;
    let deadline = deadline(c, timeout);
    let mut inp = [Vec::new(), Vec::new(), Vec::new()];
    for (i, &p) in sets.iter().enumerate() {
        if p != 0 {
            inp[i] = c.emu.read_bytes(p, bytes).map_err(|_| Errno::EFAULT)?;
        }
    }
    signal::set_temp_mask(c, sigmask)?;
    let mut out = [vec![0u8; bytes], vec![0u8; bytes], vec![0u8; bytes]];
    let want = [POLLIN | POLLHUP | POLLERR, POLLOUT | POLLERR, POLLPRI];
    let mut count = 0;
    for fd in 0..n {
        let (b, m) = (fd / 8, 1u8 << (fd % 8));
        let asked: Vec<bool> = (0..3)
            .map(|i| inp[i].get(b).is_some_and(|x| x & m != 0))
            .collect();
        if !asked.iter().any(|&a| a) {
            continue;
        }
        let f = c.k.fds.get(fd as i64)?;
        let mask = poll_mask(&f, c.k);
        for i in 0..3 {
            if asked[i] && mask & want[i] != 0 {
                out[i][b] |= m;
                count += 1;
            }
        }
    }
    if count > 0 || expired(c, deadline) {
        for (i, &p) in sets.iter().enumerate() {
            if p != 0 {
                c.emu.write_bytes(p, &out[i]).map_err(|_| Errno::EFAULT)?;
            }
        }
        left.write(c, deadline)?;
        return Ok(count);
    }
    sched::block_io(c, false, deadline)
}

/// Read a `timeval` as nanoseconds.
pub(crate) fn read_timeval(c: &Ctx, at: u64) -> Result<u64, Errno> {
    let (s, us) = match c.arch() {
        Arch::Arm64 => (
            c.emu.read_u64(at).map_err(|_| Errno::EFAULT)? as i64,
            c.emu.read_u64(at + 8).map_err(|_| Errno::EFAULT)? as i64,
        ),
        Arch::Arm32 => (
            c.emu.read_u32(at).map_err(|_| Errno::EFAULT)? as i32 as i64,
            c.emu.read_u32(at + 4).map_err(|_| Errno::EFAULT)? as i32 as i64,
        ),
    };
    if s < 0 || !(0..1_000_000).contains(&us) {
        return Err(Errno::EINVAL);
    }
    Ok(s as u64 * 1_000_000_000 + us as u64 * 1000)
}

fn write_timeval(c: &mut Ctx, at: u64, ns: u64) -> Result<(), Errno> {
    let (s, us) = (ns / 1_000_000_000, ns % 1_000_000_000 / 1000);
    let r = match c.arch() {
        Arch::Arm64 => c
            .emu
            .write_u64(at, s)
            .and_then(|_| c.emu.write_u64(at + 8, us)),
        Arch::Arm32 => c
            .emu
            .write_u32(at, s as u32)
            .and_then(|_| c.emu.write_u32(at + 4, us as u32)),
    };
    r.map_err(|_| Errno::EFAULT)
}

/// The `{const sigset_t *ss; size_t ss_len}` argument of `pselect6`.
pub(crate) fn pselect_sigmask(c: &Ctx, at: u64) -> Result<u64, Errno> {
    if at == 0 {
        return Ok(0);
    }
    c.emu.read_ptr(at).map_err(|_| Errno::EFAULT)
}

// ------------------------------------------------------------------- epoll

/// `epoll_create1(flags)`; `epoll_create(size)` checks `size > 0` first.
pub(crate) fn sys_epoll_create(c: &mut Ctx, flags: u64) -> SysResult {
    if flags & !(O_CLOEXEC as u64) != 0 {
        return Err(Errno::EINVAL);
    }
    install(
        c,
        "anon_inode:[eventpoll]",
        FileKind::Epoll(Rc::new(RefCell::new(Epoll::default()))),
        flags,
    )
}

fn epoll_of(c: &Ctx, epfd: u64) -> Result<Rc<RefCell<Epoll>>, Errno> {
    let f = c.k.fds.get(int(epfd))?;
    let f = f.borrow();
    match &f.kind {
        FileKind::Epoll(e) => Ok(e.clone()),
        _ => Err(Errno::EINVAL),
    }
}

/// `epoll_ctl(epfd, op, fd, event)`. `struct epoll_event` is 16 bytes on
/// both ARM ABIs: `u32 events`, then the 64-bit `data` at offset 8.
pub(crate) fn sys_epoll_ctl(c: &mut Ctx, epfd: u64, op: u64, fd: u64, ev: u64) -> SysResult {
    let ep = epoll_of(c, epfd)?;
    let fd = int(fd);
    let f = c.k.fds.get(fd)?;
    if int(epfd) == fd {
        return Err(Errno::EINVAL);
    }
    if matches!(
        f.borrow().kind,
        FileKind::Regular(_) | FileKind::Directory(_)
    ) {
        return Err(Errno::EPERM);
    }
    if let FileKind::Epoll(inner) = &f.borrow().kind {
        if Rc::ptr_eq(inner, &ep) {
            return Err(Errno::EINVAL);
        }
    }
    let k = key(fd as i32, &f);
    let mut e = ep.borrow_mut();
    let read_ev = |c: &Ctx| -> Result<(u32, u64), Errno> {
        Ok((
            c.emu.read_u32(ev).map_err(|_| Errno::EFAULT)?,
            c.emu.read_u64(ev + 8).map_err(|_| Errno::EFAULT)?,
        ))
    };
    match op {
        EPOLL_CTL_ADD => {
            if e.items.contains_key(&k) {
                return Err(Errno::EEXIST);
            }
            let (events, data) = read_ev(c)?;
            let order = e.next_order;
            e.next_order += 1;
            e.items.insert(
                k,
                Item {
                    file: Rc::downgrade(&f),
                    events,
                    data,
                    last_mask: 0,
                    last_seq: u64::MAX,
                    armed: true,
                    order,
                },
            );
        }
        EPOLL_CTL_MOD => {
            let (events, data) = read_ev(c)?;
            let it = e.items.get_mut(&k).ok_or(Errno::ENOENT)?;
            it.events = events;
            it.data = data;
            it.armed = true;
            it.last_mask = 0;
            it.last_seq = u64::MAX;
        }
        EPOLL_CTL_DEL => {
            e.items.remove(&k).ok_or(Errno::ENOENT)?;
        }
        _ => return Err(Errno::EINVAL),
    }
    Ok(0)
}

/// `epoll_wait`, `epoll_pwait` and `epoll_pwait2`; `timeout` in nanoseconds.
pub(crate) fn sys_epoll_wait(
    c: &mut Ctx,
    epfd: u64,
    events: u64,
    max: u64,
    timeout: Option<u64>,
    sigmask: u64,
) -> SysResult {
    let max = int(max);
    if max <= 0 || max > (i32::MAX / 16) as i64 {
        return Err(Errno::EINVAL);
    }
    let ep = epoll_of(c, epfd)?;
    let deadline = deadline(c, timeout);
    signal::set_temp_mask(c, sigmask)?;
    let ready = ep.borrow_mut().collect(c.k, max as usize, 0);
    if !ready.is_empty() || expired(c, deadline) {
        for (i, (ev, data)) in ready.iter().enumerate() {
            let at = events + i as u64 * 16;
            c.emu.write_u32(at, *ev).map_err(|_| Errno::EFAULT)?;
            c.emu.write_u32(at + 4, 0).map_err(|_| Errno::EFAULT)?;
            c.emu.write_u64(at + 8, *data).map_err(|_| Errno::EFAULT)?;
        }
        return Ok(ready.len() as u64);
    }
    sched::block_io(c, false, deadline)
}

/// A millisecond timeout argument: negative means forever.
pub(crate) fn ms_timeout(v: u64) -> Option<u64> {
    let ms = int(v);
    (ms >= 0).then(|| ms as u64 * 1_000_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timerfd_counts_periods() {
        let mut t = TimerFd {
            next: Some(100),
            interval: 10,
            ..TimerFd::default()
        };
        assert!(!t.update(99));
        assert!(t.update(100));
        assert_eq!((t.ticks, t.next), (1, Some(110)));
        assert!(t.update(135));
        assert_eq!((t.ticks, t.next), (4, Some(140)));
        let mut once = TimerFd {
            next: Some(5),
            ..TimerFd::default()
        };
        assert!(once.update(50));
        assert_eq!((once.ticks, once.next), (1, None));
        assert!(!once.update(500));
    }

    #[test]
    fn eventfd_counter_limits() {
        let e = RefCell::new(EventFd::default());
        assert_eq!(write_eventfd(&e, &3u64.to_le_bytes()), Ok(8));
        assert_eq!(write_eventfd(&e, &[1, 2]), Err(Errno::EINVAL));
        assert_eq!(
            write_eventfd(&e, &u64::MAX.to_le_bytes()),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            write_eventfd(&e, &(u64::MAX - 3).to_le_bytes()),
            Err(Errno::EAGAIN)
        );
        assert_eq!(
            write_eventfd(&e, &(u64::MAX - 4).to_le_bytes()),
            Ok(8),
            "the counter may reach 0xfffffffffffffffe"
        );
    }
}
