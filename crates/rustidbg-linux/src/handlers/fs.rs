//! File and filesystem syscalls.

use std::cell::RefCell;
use std::rc::Rc;

use rustidbg_core::Arch;

use super::fault;
use crate::fd::{
    FileKind, OpenFile, OpenFileRef, Pipe, O_ACCMODE, O_RDONLY, O_WRONLY, PIPE_CAPACITY,
};
use crate::vfs::{self, normalize, parent, Device, Meta, Node, DT_DIR, S_IFCHR, S_IFDIR, S_IFIFO};
use crate::{procfs, Ctx, Errno, SysResult};

pub const AT_FDCWD: i64 = -100;
pub const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
pub const AT_REMOVEDIR: u64 = 0x200;
pub const AT_EMPTY_PATH: u64 = 0x1000;

pub const O_CREAT: u32 = 0o100;
pub const O_EXCL: u32 = 0o200;
pub const O_TRUNC: u32 = 0o1000;
pub const O_APPEND: u32 = 0o2000;
pub const O_NONBLOCK: u32 = 0o4000;
pub const O_DIRECTORY: u32 = 0o40000;
pub const O_NOFOLLOW: u32 = 0o100000;
pub const O_CLOEXEC: u32 = 0o2000000;
pub const O_PATH: u32 = 0o10000000;
/// Flags kept in the open file description (`F_GETFL`).
const STATUS_FLAGS: u32 =
    O_ACCMODE | O_APPEND | O_NONBLOCK | 0o10000 | 0o200000 | 0o400000 | O_PATH;

const PATH_MAX: usize = 4096;

/// A syscall `int` argument (the upper 32 bits of an ARM64 register are ignored).
pub fn int(v: u64) -> i64 {
    v as u32 as i32 as i64
}

/// A 64-bit value passed in a register pair on ARM32.
fn pair(lo: u64, hi: u64) -> u64 {
    (lo & 0xffff_ffff) | (hi << 32)
}

fn read_path(c: &Ctx, ptr: u64) -> Result<String, Errno> {
    if ptr == 0 {
        return Err(Errno::EFAULT);
    }
    let b = c.emu.read_cstr(ptr, PATH_MAX).map_err(fault)?;
    if b.len() >= PATH_MAX {
        return Err(Errno::ENAMETOOLONG);
    }
    Ok(String::from_utf8_lossy(&b).into_owned())
}

fn is_proc(p: &str) -> bool {
    p == "/proc" || p.starts_with("/proc/")
}

/// Directory that a relative path in an `*at` syscall is relative to.
fn base_dir(c: &Ctx, dirfd: i64, path: &str) -> Result<String, Errno> {
    if path.starts_with('/') {
        return Ok("/".into());
    }
    if dirfd == AT_FDCWD {
        return Ok(c.k.cwd.clone());
    }
    let f = c.k.fds.get(dirfd)?;
    let f = f.borrow();
    match f.kind {
        FileKind::Directory(_) => Ok(f.path.clone()),
        _ => Err(Errno::ENOTDIR),
    }
}

/// Absolute path for `(dirfd, path)`.
fn at_path(c: &Ctx, dirfd: u64, path: &str) -> Result<String, Errno> {
    if path.is_empty() {
        return Err(Errno::ENOENT);
    }
    Ok(normalize(&base_dir(c, int(dirfd), path)?, path))
}

/// Resolve a path across `/proc` and the VFS.
pub(crate) fn resolve(c: &mut Ctx, abs: &str, follow: bool) -> Result<(String, Node), Errno> {
    let mut p = abs.to_string();
    for _ in 0..40 {
        if is_proc(&p) {
            let n = procfs::lookup(c.emu, c.k, &p)?;
            if let (Node::Symlink(t, _), true) = (&n, follow) {
                p = normalize(parent(&p), t);
                continue;
            }
            return Ok((p, n));
        }
        return c.k.vfs.resolve(&p, follow);
    }
    Err(Errno::ELOOP)
}

fn list_dir(c: &mut Ctx, path: &str) -> Result<Vec<(String, u8)>, Errno> {
    if is_proc(path) {
        procfs::list(c.emu, c.k, path)
    } else {
        let mut v = c.k.vfs.list(path)?;
        if path == "/" && !v.iter().any(|(n, _)| n == "proc") {
            v.push(("proc".into(), DT_DIR));
            v.sort();
        }
        Ok(v)
    }
}

fn new_fd(c: &mut Ctx, file: OpenFile, cloexec: bool) -> SysResult {
    let f = Rc::new(RefCell::new(file));
    c.k.fds.alloc(f, cloexec, 0).map(|fd| fd as u64)
}

// ------------------------------------------------------------------- open

pub(crate) fn openat(c: &mut Ctx, dirfd: u64, pathp: u64, flags: u64, mode: u64) -> SysResult {
    let path = read_path(c, pathp)?;
    let abs = at_path(c, dirfd, &path)?;
    open_path(c, &abs, flags as u32, mode as u32)
}

pub(crate) fn open_path(c: &mut Ctx, abs: &str, flags: u32, mode: u32) -> SysResult {
    let follow = flags & O_NOFOLLOW == 0;
    let acc = flags & O_ACCMODE;
    let write = acc != O_RDONLY || flags & O_TRUNC != 0;
    let (path, node) = match resolve(c, abs, follow) {
        Ok((p, n)) => {
            if flags & O_CREAT != 0 && flags & O_EXCL != 0 {
                return Err(Errno::EEXIST);
            }
            (p, n)
        }
        Err(Errno::ENOENT) if flags & O_CREAT != 0 => {
            if is_proc(abs) {
                return Err(Errno::EACCES);
            }
            // Create through a dangling final symlink, like Linux.
            let target = match c.k.vfs.resolve(abs, false) {
                Ok((_, Node::Symlink(t, _))) => normalize(parent(abs), &t),
                _ => abs.to_string(),
            };
            let perm = mode & 0o7777 & !c.k.umask;
            let f = c.k.vfs.create_file(&target, perm)?;
            (target, Node::File(f))
        }
        Err(e) => return Err(e),
    };
    if flags & O_PATH != 0 {
        let kind = match node {
            Node::Dir(_) => FileKind::Directory(Vec::new()),
            _ => FileKind::Device(Device::Null),
        };
        return new_fd(c, OpenFile::new(path, kind, O_PATH), flags & O_CLOEXEC != 0);
    }
    let kind = match node {
        Node::Symlink(..) => return Err(Errno::ELOOP),
        Node::Dir(meta) => {
            if write {
                return Err(Errno::EISDIR);
            }
            let mut entries = vec![
                (".".to_string(), DT_DIR, meta.ino),
                ("..".to_string(), DT_DIR, meta.ino.wrapping_sub(1)),
            ];
            for (n, t) in list_dir(c, &path)? {
                let child = if path == "/" {
                    format!("/{n}")
                } else {
                    format!("{path}/{n}")
                };
                let ino = resolve(c, &child, false)
                    .map(|(_, n)| n.meta().ino)
                    .unwrap_or(1);
                entries.push((n, t, ino));
            }
            FileKind::Directory(entries)
        }
        _ if flags & O_DIRECTORY != 0 => return Err(Errno::ENOTDIR),
        Node::Device(d, _) => FileKind::Device(d),
        n @ (Node::File(_) | Node::HostFile { .. }) => {
            if write && is_proc(&path) {
                return Err(Errno::EACCES);
            }
            let f = c.k.vfs.materialize(&path, &n)?;
            if flags & O_TRUNC != 0 && acc != O_RDONLY {
                let mut f = f.borrow_mut();
                f.data.clear();
                f.dirty = true;
            }
            FileKind::Regular(f)
        }
    };
    let file = OpenFile::new(path, kind, flags & STATUS_FLAGS);
    new_fd(c, file, flags & O_CLOEXEC != 0)
}

pub(crate) fn close(c: &mut Ctx, fd: u64) -> SysResult {
    c.k.fds.close(int(fd)).map(|_| 0)
}

pub(crate) fn close_range(c: &mut Ctx, first: u64, last: u64, flags: u64) -> SysResult {
    const CLOSE_RANGE_UNSHARE: u64 = 2;
    const CLOSE_RANGE_CLOEXEC: u64 = 4;
    let (first, last) = (first as u32, last as u32);
    if first > last || flags & !(CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC) != 0 {
        return Err(Errno::EINVAL);
    }
    for (fd, _) in c.k.fds.list() {
        let fd = fd as u32;
        if fd >= first && fd <= last {
            if flags & CLOSE_RANGE_CLOEXEC != 0 {
                let _ = c.k.fds.set_cloexec(fd as i64, true);
            } else {
                let _ = c.k.fds.close(fd as i64);
            }
        }
    }
    Ok(0)
}

// ------------------------------------------------------------------ read/write

fn read_from(c: &mut Ctx, f: &OpenFileRef, len: usize, at: Option<u64>) -> Result<Vec<u8>, Errno> {
    let mut f = f.borrow_mut();
    if !f.readable() {
        return Err(Errno::EBADF);
    }
    let pos = at.unwrap_or(f.pos);
    let out = match &f.kind {
        FileKind::Regular(d) => {
            let d = d.borrow();
            let start = (pos as usize).min(d.data.len());
            let end = start.saturating_add(len).min(d.data.len());
            d.data[start..end].to_vec()
        }
        FileKind::Directory(_) => return Err(Errno::EISDIR),
        FileKind::Device(Device::Null) => Vec::new(),
        FileKind::Device(Device::Zero) => vec![0; len],
        FileKind::Device(Device::Random) => super::random_bytes(c.k, len),
        FileKind::Device(Device::Stdin) => {
            let n = len.min(c.k.stdin.len());
            c.k.stdin.drain(..n).collect()
        }
        FileKind::Device(Device::Stdout | Device::Stderr) => Vec::new(),
        FileKind::PipeRead(pipe) => {
            let mut p = pipe.borrow_mut();
            if p.data.is_empty() {
                // Would block while a writer exists; end of file otherwise.
                return if p.writers > 0 {
                    Err(Errno::EAGAIN)
                } else {
                    Ok(Vec::new())
                };
            }
            let n = len.min(p.data.len());
            p.seq += 1;
            p.data.drain(..n).collect()
        }
        FileKind::PipeWrite(_) | FileKind::Epoll(_) => return Err(Errno::EBADF),
        FileKind::EventFd(_) | FileKind::TimerFd(_) | FileKind::SignalFd(_) => {
            return crate::io::read_special(c, &f, len)
        }
        FileKind::Socket(s) => {
            let s = s.clone();
            drop(f);
            return crate::net::read_socket(&s, len);
        }
    };
    if at.is_none() && matches!(f.kind, FileKind::Regular(_)) {
        f.pos = pos + out.len() as u64;
    }
    Ok(out)
}

fn write_to(c: &mut Ctx, f: &OpenFileRef, data: &[u8], at: Option<u64>) -> SysResult {
    let mut f = f.borrow_mut();
    if !f.writable() {
        return Err(Errno::EBADF);
    }
    let append = f.flags & O_APPEND != 0;
    let n = data.len() as u64;
    match &f.kind {
        FileKind::Regular(d) => {
            let mut d = d.borrow_mut();
            let pos = match at {
                Some(p) => p,
                None if append => d.data.len() as u64,
                None => f.pos,
            } as usize;
            if pos + data.len() > d.data.len() {
                d.data.resize(pos + data.len(), 0);
            }
            d.data[pos..pos + data.len()].copy_from_slice(data);
            d.dirty = true;
            drop(d);
            if at.is_none() {
                f.pos = (pos + data.len()) as u64;
            }
            Ok(n)
        }
        FileKind::Directory(_) => Err(Errno::EISDIR),
        FileKind::Device(Device::Stdout) => {
            drop(f);
            super::emit(c, 1, data)
        }
        FileKind::Device(Device::Stderr) => {
            drop(f);
            super::emit(c, 2, data)
        }
        FileKind::Device(_) => Ok(n),
        FileKind::PipeWrite(p) => {
            let mut p = p.borrow_mut();
            if p.readers == 0 {
                drop(p);
                drop(f);
                return broken_pipe(c);
            }
            let room = PIPE_CAPACITY.saturating_sub(p.data.len());
            if room == 0 {
                return Err(Errno::EAGAIN);
            }
            let take = data.len().min(room);
            p.data.extend(&data[..take]);
            p.seq += 1;
            Ok(take as u64)
        }
        FileKind::EventFd(e) => crate::io::write_eventfd(e, data),
        FileKind::PipeRead(_) | FileKind::Epoll(_) => Err(Errno::EBADF),
        FileKind::TimerFd(_) | FileKind::SignalFd(_) => Err(Errno::EINVAL),
        FileKind::Socket(s) => {
            let s = s.clone();
            drop(f);
            crate::net::write_socket(c, &s, data)
        }
    }
}

/// A write to a pipe with no reader: `SIGPIPE`, then `EPIPE`.
fn broken_pipe(c: &mut Ctx) -> SysResult {
    let info = crate::signal::SigInfo {
        signo: crate::signal::SIGPIPE,
        pid: c.k.config.pid,
        uid: c.k.config.uid,
        ..Default::default()
    };
    let tid = c.k.sched.current;
    crate::signal::post_thread(c.emu, c.k, tid, info).map_err(|_| Errno::EPIPE)?;
    Err(Errno::EPIPE)
}

/// Retry a read or write that would block: `EAGAIN` for a non-blocking
/// descriptor, otherwise the thread waits and the syscall runs again.
fn blocking(c: &mut Ctx, f: &OpenFileRef, r: SysResult) -> SysResult {
    match r {
        Err(Errno::EAGAIN) if crate::io::can_block(&f.borrow()) => {
            let nb = f.borrow().flags & O_NONBLOCK != 0;
            crate::io::wait_io(c, nb)
        }
        r => r,
    }
}

pub(crate) fn read(c: &mut Ctx, fd: u64, buf: u64, len: u64) -> SysResult {
    let f = c.k.fds.get(int(fd))?;
    let data = match read_from(c, &f, len.min(0x7fff_f000) as usize, None) {
        Ok(d) => d,
        Err(e) => return blocking(c, &f, Err(e)),
    };
    c.emu.write_bytes(buf, &data).map_err(fault)?;
    Ok(data.len() as u64)
}

pub(crate) fn write(c: &mut Ctx, fd: u64, buf: u64, len: u64) -> SysResult {
    let f = c.k.fds.get(int(fd))?;
    let data = c
        .emu
        .read_bytes(buf, len.min(0x7fff_f000) as usize)
        .map_err(fault)?;
    let r = write_to(c, &f, &data, None);
    blocking(c, &f, r)
}

fn check_seekable(f: &OpenFileRef) -> Result<(), Errno> {
    match f.borrow().kind {
        FileKind::Regular(_) | FileKind::Directory(_) | FileKind::Device(_) => Ok(()),
        _ => Err(Errno::ESPIPE),
    }
}

pub(crate) fn pread(c: &mut Ctx, fd: u64, buf: u64, len: u64, off: u64) -> SysResult {
    let f = c.k.fds.get(int(fd))?;
    check_seekable(&f)?;
    if (off as i64) < 0 {
        return Err(Errno::EINVAL);
    }
    let data = read_from(c, &f, len as usize, Some(off))?;
    c.emu.write_bytes(buf, &data).map_err(fault)?;
    Ok(data.len() as u64)
}

pub(crate) fn pwrite(c: &mut Ctx, fd: u64, buf: u64, len: u64, off: u64) -> SysResult {
    let f = c.k.fds.get(int(fd))?;
    check_seekable(&f)?;
    if (off as i64) < 0 {
        return Err(Errno::EINVAL);
    }
    let data = c.emu.read_bytes(buf, len as usize).map_err(fault)?;
    write_to(c, &f, &data, Some(off))
}

fn iovecs(c: &Ctx, iov: u64, cnt: u64) -> Result<Vec<(u64, u64)>, Errno> {
    if cnt > 1024 {
        return Err(Errno::EINVAL);
    }
    let w = c.emu.ptr_size();
    (0..cnt)
        .map(|i| {
            let base = c.emu.read_ptr(iov + i * 2 * w).map_err(fault)?;
            let len = c.emu.read_ptr(iov + i * 2 * w + w).map_err(fault)?;
            Ok((base, len))
        })
        .collect()
}

pub(crate) fn readv(c: &mut Ctx, fd: u64, iov: u64, cnt: u64, off: Option<u64>) -> SysResult {
    let f = c.k.fds.get(int(fd))?;
    if off.is_some() {
        check_seekable(&f)?;
    }
    let vecs = iovecs(c, iov, cnt)?;
    let total: u64 = vecs.iter().map(|v| v.1).sum();
    let data = match read_from(c, &f, total as usize, off) {
        Ok(d) => d,
        Err(e) => return blocking(c, &f, Err(e)),
    };
    let mut done = 0usize;
    for (base, len) in vecs {
        if done >= data.len() {
            break;
        }
        let n = (len as usize).min(data.len() - done);
        c.emu
            .write_bytes(base, &data[done..done + n])
            .map_err(fault)?;
        done += n;
    }
    Ok(done as u64)
}

pub(crate) fn writev(c: &mut Ctx, fd: u64, iov: u64, cnt: u64, off: Option<u64>) -> SysResult {
    let f = c.k.fds.get(int(fd))?;
    if off.is_some() {
        check_seekable(&f)?;
    }
    let mut data = Vec::new();
    for (base, len) in iovecs(c, iov, cnt)? {
        data.extend(c.emu.read_bytes(base, len as usize).map_err(fault)?);
    }
    let r = write_to(c, &f, &data, off);
    blocking(c, &f, r)
}

const SEEK_SET: u64 = 0;
const SEEK_CUR: u64 = 1;
const SEEK_END: u64 = 2;
const SEEK_DATA: u64 = 3;
const SEEK_HOLE: u64 = 4;

fn seek(c: &mut Ctx, fd: u64, off: i64, whence: u64) -> SysResult {
    let f = c.k.fds.get(int(fd))?;
    check_seekable(&f)?;
    let mut f = f.borrow_mut();
    let size = match &f.kind {
        FileKind::Regular(d) => d.borrow().data.len() as i64,
        FileKind::Directory(e) => e.len() as i64,
        _ => 0,
    };
    let new = match whence {
        SEEK_SET => off,
        SEEK_CUR => f.pos as i64 + off,
        SEEK_END => size + off,
        SEEK_DATA if off < size => off,
        SEEK_HOLE if off < size => size,
        SEEK_DATA | SEEK_HOLE => return Err(Errno::ENXIO),
        _ => return Err(Errno::EINVAL),
    };
    if new < 0 {
        return Err(Errno::EINVAL);
    }
    f.pos = new as u64;
    Ok(new as u64)
}

pub(crate) fn lseek(c: &mut Ctx, fd: u64, off: u64, whence: u64) -> SysResult {
    let off = match c.arch() {
        Arch::Arm64 => off as i64,
        Arch::Arm32 => off as u32 as i32 as i64,
    };
    let r = seek(c, fd, off, whence)?;
    if c.arch() == Arch::Arm32 && r > i32::MAX as u64 {
        return Err(Errno::EOVERFLOW);
    }
    Ok(r)
}

/// ARM32 `_llseek(fd, offset_high, offset_low, loff_t *result, whence)`.
pub(crate) fn llseek(
    c: &mut Ctx,
    fd: u64,
    hi: u64,
    lo: u64,
    result: u64,
    whence: u64,
) -> SysResult {
    let r = seek(c, fd, pair(lo, hi) as i64, whence)?;
    c.emu.write_u64(result, r).map_err(fault)?;
    Ok(0)
}

// --------------------------------------------------------------- descriptors

pub(crate) fn dup(c: &mut Ctx, fd: u64) -> SysResult {
    let f = c.k.fds.get(int(fd))?;
    c.k.fds.alloc(f, false, 0).map(|fd| fd as u64)
}

pub(crate) fn dup3(c: &mut Ctx, old: u64, new: u64, flags: u64, allow_same: bool) -> SysResult {
    let (old, new) = (int(old), int(new));
    let f = c.k.fds.get(old)?;
    if old == new {
        return if allow_same {
            Ok(new as u64)
        } else {
            Err(Errno::EINVAL)
        };
    }
    if flags & !(O_CLOEXEC as u64) != 0 {
        return Err(Errno::EINVAL);
    }
    if new < 0 || new as usize >= c.k.fds.limit {
        return Err(Errno::EBADF);
    }
    c.k.fds.set(new as usize, f, flags & O_CLOEXEC as u64 != 0);
    Ok(new as u64)
}

const F_DUPFD: u64 = 0;
const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const F_GETLK: u64 = 5;
const F_SETLK: u64 = 6;
const F_SETLKW: u64 = 7;
const F_SETOWN: u64 = 8;
const F_GETOWN: u64 = 9;
const F_GETLK64: u64 = 12;
const F_SETLK64: u64 = 13;
const F_SETLKW64: u64 = 14;
const F_DUPFD_CLOEXEC: u64 = 1030;
const F_SETPIPE_SZ: u64 = 1031;
const F_GETPIPE_SZ: u64 = 1032;
const FD_CLOEXEC: u64 = 1;

pub(crate) fn fcntl(c: &mut Ctx, fd: u64, cmd: u64, arg: u64) -> SysResult {
    let fd = int(fd);
    let f = c.k.fds.get(fd)?;
    match cmd {
        F_DUPFD | F_DUPFD_CLOEXEC => {
            let min = int(arg);
            if min < 0 {
                return Err(Errno::EINVAL);
            }
            c.k.fds
                .alloc(f, cmd == F_DUPFD_CLOEXEC, min as usize)
                .map(|fd| fd as u64)
        }
        F_GETFD => Ok(c.k.fds.cloexec(fd)? as u64),
        F_SETFD => c.k.fds.set_cloexec(fd, arg & FD_CLOEXEC != 0).map(|_| 0),
        F_GETFL => Ok(f.borrow().flags as u64),
        F_SETFL => {
            // Only O_APPEND and O_NONBLOCK (and the ignored O_ASYNC/O_DIRECT/O_NOATIME) change.
            let mut f = f.borrow_mut();
            let changeable = O_APPEND | O_NONBLOCK;
            f.flags = (f.flags & !changeable) | (arg as u32 & changeable);
            Ok(0)
        }
        F_GETLK | F_GETLK64 => {
            // struct flock: l_type is the first field. Nobody else holds a lock.
            c.emu.write_u16(arg, 2 /* F_UNLCK */).map_err(fault)?;
            Ok(0)
        }
        F_SETLK | F_SETLKW | F_SETLK64 | F_SETLKW64 => Ok(0),
        F_SETOWN => Ok(0),
        F_GETOWN => Ok(0),
        F_GETPIPE_SZ => match f.borrow().kind {
            FileKind::PipeRead(_) | FileKind::PipeWrite(_) => Ok(PIPE_CAPACITY as u64),
            _ => Err(Errno::EBADF),
        },
        F_SETPIPE_SZ => match f.borrow().kind {
            FileKind::PipeRead(_) | FileKind::PipeWrite(_) => Ok(PIPE_CAPACITY as u64),
            _ => Err(Errno::EBADF),
        },
        _ => Err(Errno::EINVAL),
    }
}

pub(crate) fn pipe2(c: &mut Ctx, fds: u64, flags: u64) -> SysResult {
    if flags & !((O_CLOEXEC | O_NONBLOCK) as u64 | 0o40000) != 0 {
        return Err(Errno::EINVAL);
    }
    let p = Rc::new(RefCell::new(Pipe::default()));
    let nb = flags as u32 & O_NONBLOCK;
    let cloexec = flags & O_CLOEXEC as u64 != 0;
    let r = Rc::new(RefCell::new(OpenFile::new(
        "pipe",
        FileKind::PipeRead(p.clone()),
        O_RDONLY | nb,
    )));
    let w = Rc::new(RefCell::new(OpenFile::new(
        "pipe",
        FileKind::PipeWrite(p),
        O_WRONLY | nb,
    )));
    let rfd = c.k.fds.alloc(r, cloexec, 0)?;
    let wfd = match c.k.fds.alloc(w, cloexec, 0) {
        Ok(fd) => fd,
        Err(e) => {
            let _ = c.k.fds.close(rfd as i64);
            return Err(e);
        }
    };
    if c.emu
        .write_u32(fds, rfd as u32)
        .and_then(|_| c.emu.write_u32(fds + 4, wfd as u32))
        .is_err()
    {
        let _ = c.k.fds.close(rfd as i64);
        let _ = c.k.fds.close(wfd as i64);
        return Err(Errno::EFAULT);
    }
    Ok(0)
}

const TCGETS: u64 = 0x5401;
const TIOCGWINSZ: u64 = 0x5413;
const FIONREAD: u64 = 0x541b;
const FIONBIO: u64 = 0x5421;
const FIONCLEX: u64 = 0x5450;
const FIOCLEX: u64 = 0x5451;

pub(crate) fn ioctl(c: &mut Ctx, fd: u64, req: u64, arg: u64) -> SysResult {
    let fd = int(fd);
    let f = c.k.fds.get(fd)?;
    match req & 0xffff_ffff {
        FIOCLEX => c.k.fds.set_cloexec(fd, true).map(|_| 0),
        FIONCLEX => c.k.fds.set_cloexec(fd, false).map(|_| 0),
        FIONBIO => {
            let on = c.emu.read_u32(arg).map_err(fault)? != 0;
            let mut f = f.borrow_mut();
            f.flags = if on {
                f.flags | O_NONBLOCK
            } else {
                f.flags & !O_NONBLOCK
            };
            Ok(0)
        }
        FIONREAD => {
            let f = f.borrow();
            let n = match &f.kind {
                FileKind::Regular(d) => (d.borrow().data.len() as u64).saturating_sub(f.pos),
                FileKind::PipeRead(p) => p.borrow().data.len() as u64,
                FileKind::Socket(s) => s.borrow().readable_bytes() as u64,
                FileKind::Device(Device::Stdin) => c.k.stdin.len() as u64,
                FileKind::Directory(_) => return Err(Errno::ENOTTY),
                _ => 0,
            };
            c.emu.write_u32(arg, n as u32).map_err(fault)?;
            Ok(0)
        }
        // The standard streams are not terminals, as when output is redirected.
        TCGETS | TIOCGWINSZ => Err(Errno::ENOTTY),
        _ => Err(Errno::ENOTTY),
    }
}

// -------------------------------------------------------------------- stat

/// Metadata and size of an open file.
fn fd_stat(c: &mut Ctx, fd: i64) -> Result<(Meta, u64), Errno> {
    enum K {
        Done(Meta, u64),
        Dir(String, u64),
        Dev(String, Device),
    }
    let k = {
        let f = c.k.fds.get(fd)?;
        let f = f.borrow();
        match &f.kind {
            FileKind::Regular(d) => {
                let d = d.borrow();
                K::Done(d.meta.clone(), d.data.len() as u64)
            }
            FileKind::Directory(e) => K::Dir(f.path.clone(), e.len() as u64),
            FileKind::Device(d) => K::Dev(f.path.clone(), *d),
            FileKind::PipeRead(p) | FileKind::PipeWrite(p) => K::Done(
                dummy_meta(S_IFIFO | 0o600, Rc::as_ptr(p) as u64 & 0xff_ffff),
                p.borrow().data.len() as u64,
            ),
            FileKind::Socket(s) => {
                let s = s.borrow();
                let mut m = dummy_meta(vfs::S_IFSOCK | 0o777, s.ino);
                m.uid = c.k.config.uid;
                m.gid = c.k.config.gid;
                K::Done(m, 0)
            }
            // Anonymous inodes: no file type bits, mode 0600.
            FileKind::EventFd(_)
            | FileKind::TimerFd(_)
            | FileKind::SignalFd(_)
            | FileKind::Epoll(_) => K::Done(dummy_meta(0o600, 1), 0),
        }
    };
    Ok(match k {
        K::Done(m, s) => (m, s),
        K::Dir(path, n) => match resolve(c, &path, true) {
            Ok((_, node)) => (node.meta(), 4096),
            Err(_) => (dummy_meta(S_IFDIR | 0o755, n), 4096),
        },
        K::Dev(path, d) => match resolve(c, &path, true) {
            Ok((_, node)) => (node.meta(), 0),
            Err(_) => {
                let mut m = dummy_meta(S_IFCHR | 0o620, 0);
                m.rdev = if d == Device::Null {
                    (1 << 8) | 3
                } else {
                    136 << 8
                };
                (m, 0)
            }
        },
    })
}

fn dummy_meta(mode: u32, ino: u64) -> Meta {
    Meta {
        mode,
        uid: 0,
        gid: 0,
        ino,
        mtime: 0,
        rdev: 0,
    }
}

/// Write `struct stat` (ARM64) or `struct stat64` (ARM32).
fn write_stat(c: &mut Ctx, buf: u64, m: &Meta, size: u64) -> Result<(), Errno> {
    let nlink: u32 = if m.mode & vfs::S_IFMT == S_IFDIR {
        2
    } else {
        1
    };
    let dev: u64 = 0xfd00;
    let blocks = size.div_ceil(512);
    let mut b = Vec::new();
    match c.arch() {
        Arch::Arm64 => {
            b.extend(dev.to_le_bytes()); // st_dev
            b.extend(m.ino.to_le_bytes()); // st_ino
            b.extend(m.mode.to_le_bytes()); // st_mode
            b.extend(nlink.to_le_bytes()); // st_nlink
            b.extend(m.uid.to_le_bytes());
            b.extend(m.gid.to_le_bytes());
            b.extend(m.rdev.to_le_bytes()); // st_rdev
            b.extend(0u64.to_le_bytes()); // __pad1
            b.extend(size.to_le_bytes()); // st_size
            b.extend(4096u32.to_le_bytes()); // st_blksize
            b.extend(0u32.to_le_bytes()); // __pad2
            b.extend(blocks.to_le_bytes()); // st_blocks
            for _ in 0..3 {
                b.extend(m.mtime.to_le_bytes());
                b.extend(0u64.to_le_bytes());
            }
            b.extend([0u8; 8]); // __unused4/5
            debug_assert_eq!(b.len(), 128);
        }
        Arch::Arm32 => {
            b.extend(dev.to_le_bytes()); // st_dev 0
            b.extend([0u8; 4]); // __pad0 8
            b.extend((m.ino as u32).to_le_bytes()); // __st_ino 12
            b.extend(m.mode.to_le_bytes()); // 16
            b.extend(nlink.to_le_bytes()); // 20
            b.extend(m.uid.to_le_bytes()); // 24
            b.extend(m.gid.to_le_bytes()); // 28
            b.extend(m.rdev.to_le_bytes()); // 32
            b.extend([0u8; 4]); // __pad3 40
            b.extend([0u8; 4]); // alignment 44
            b.extend(size.to_le_bytes()); // st_size 48
            b.extend(4096u32.to_le_bytes()); // st_blksize 56
            b.extend([0u8; 4]); // 60
            b.extend(blocks.to_le_bytes()); // st_blocks 64
            for _ in 0..3 {
                b.extend((m.mtime as u32).to_le_bytes());
                b.extend(0u32.to_le_bytes());
            }
            b.extend(m.ino.to_le_bytes()); // st_ino 96
            debug_assert_eq!(b.len(), 104);
        }
    }
    c.emu.write_bytes(buf, &b).map_err(fault)
}

pub(crate) fn fstat(c: &mut Ctx, fd: u64, buf: u64) -> SysResult {
    let (m, size) = fd_stat(c, int(fd))?;
    write_stat(c, buf, &m, size)?;
    Ok(0)
}

fn stat_target(c: &mut Ctx, dirfd: u64, pathp: u64, flags: u64) -> Result<(Meta, u64), Errno> {
    let path = read_path(c, pathp)?;
    if path.is_empty() && flags & AT_EMPTY_PATH != 0 {
        return fd_stat(c, int(dirfd));
    }
    let abs = at_path(c, dirfd, &path)?;
    let (_, n) = resolve(c, &abs, flags & AT_SYMLINK_NOFOLLOW == 0)?;
    Ok((n.meta(), n.size()))
}

pub(crate) fn fstatat(c: &mut Ctx, dirfd: u64, pathp: u64, buf: u64, flags: u64) -> SysResult {
    let (m, size) = stat_target(c, dirfd, pathp, flags)?;
    write_stat(c, buf, &m, size)?;
    Ok(0)
}

pub(crate) fn statx(c: &mut Ctx, dirfd: u64, pathp: u64, flags: u64, buf: u64) -> SysResult {
    let (m, size) = stat_target(c, dirfd, pathp, flags)?;
    let mut b = vec![0u8; 256];
    let put = |b: &mut Vec<u8>, off: usize, v: &[u8]| b[off..off + v.len()].copy_from_slice(v);
    put(&mut b, 0, &0x7ffu32.to_le_bytes()); // STATX_BASIC_STATS
    put(&mut b, 4, &4096u32.to_le_bytes());
    let nlink: u32 = if m.mode & vfs::S_IFMT == S_IFDIR {
        2
    } else {
        1
    };
    put(&mut b, 16, &nlink.to_le_bytes());
    put(&mut b, 20, &m.uid.to_le_bytes());
    put(&mut b, 24, &m.gid.to_le_bytes());
    put(&mut b, 28, &(m.mode as u16).to_le_bytes());
    put(&mut b, 32, &m.ino.to_le_bytes());
    put(&mut b, 40, &size.to_le_bytes());
    put(&mut b, 48, &size.div_ceil(512).to_le_bytes());
    for off in [64, 80, 96, 112] {
        put(&mut b, off, &m.mtime.to_le_bytes());
    }
    put(&mut b, 128, &((m.rdev >> 8) as u32).to_le_bytes());
    put(&mut b, 132, &((m.rdev & 0xff) as u32).to_le_bytes());
    put(&mut b, 136, &0xfdu32.to_le_bytes());
    c.emu.write_bytes(buf, &b).map_err(fault)?;
    Ok(0)
}

fn write_statfs(c: &mut Ctx, buf: u64, wide32: bool) -> SysResult {
    // ext4-like numbers: 4 KiB blocks, 8 GiB total, half free.
    let (ftype, bsize, blocks, free, files, ffree, namelen) = (
        0xef53u64,
        4096u64,
        2_097_152u64,
        1_048_576u64,
        524_288u64,
        400_000u64,
        255u64,
    );
    let mut b = Vec::new();
    match (c.arch(), wide32) {
        (Arch::Arm64, _) => {
            for v in [ftype, bsize, blocks, free, free, files, ffree] {
                b.extend(v.to_le_bytes());
            }
            b.extend([0u8; 8]); // f_fsid
            for v in [
                namelen, bsize, 0x0406, /* ST_NOSUID|ST_NODEV|ST_RELATIME */
            ] {
                b.extend(v.to_le_bytes());
            }
            b.extend([0u8; 32]); // f_spare
        }
        (Arch::Arm32, true) => {
            // struct statfs64, packed with 4-byte alignment (84 bytes).
            b.extend((ftype as u32).to_le_bytes());
            b.extend((bsize as u32).to_le_bytes());
            for v in [blocks, free, free, files, ffree] {
                b.extend(v.to_le_bytes());
            }
            b.extend([0u8; 8]);
            for v in [namelen, bsize, 0x0406] {
                b.extend((v as u32).to_le_bytes());
            }
            b.extend([0u8; 16]);
        }
        (Arch::Arm32, false) => {
            // struct statfs with 32-bit fields (64 bytes).
            for v in [ftype, bsize, blocks, free, free, files, ffree] {
                b.extend((v as u32).to_le_bytes());
            }
            b.extend([0u8; 8]);
            for v in [namelen, bsize, 0x0406] {
                b.extend((v as u32).to_le_bytes());
            }
            b.extend([0u8; 16]);
        }
    }
    c.emu.write_bytes(buf, &b).map_err(fault)?;
    Ok(0)
}

pub(crate) fn statfs(c: &mut Ctx, pathp: u64, buf: u64, wide32: bool) -> SysResult {
    let path = read_path(c, pathp)?;
    let abs = at_path(c, AT_FDCWD as u64, &path)?;
    resolve(c, &abs, true)?;
    write_statfs(c, buf, wide32)
}

pub(crate) fn fstatfs(c: &mut Ctx, fd: u64, buf: u64, wide32: bool) -> SysResult {
    c.k.fds.get(int(fd))?;
    write_statfs(c, buf, wide32)
}

// ------------------------------------------------------------ directories

pub(crate) fn getdents64(c: &mut Ctx, fd: u64, buf: u64, count: u64) -> SysResult {
    let f = c.k.fds.get(int(fd))?;
    let mut f = f.borrow_mut();
    let FileKind::Directory(entries) = &f.kind else {
        return Err(Errno::ENOTDIR);
    };
    let mut out = Vec::new();
    let mut pos = f.pos as usize;
    while let Some((name, dtype, ino)) = entries.get(pos) {
        let reclen = (19 + name.len() + 1).div_ceil(8) * 8;
        if out.len() + reclen > count as usize {
            if out.is_empty() {
                return Err(Errno::EINVAL);
            }
            break;
        }
        let start = out.len();
        out.extend(ino.to_le_bytes());
        out.extend(((pos + 1) as i64).to_le_bytes()); // d_off: cookie of the next entry
        out.extend((reclen as u16).to_le_bytes());
        out.push(*dtype);
        out.extend(name.as_bytes());
        out.resize(start + reclen, 0);
        pos += 1;
    }
    f.pos = pos as u64;
    drop(f);
    c.emu.write_bytes(buf, &out).map_err(fault)?;
    Ok(out.len() as u64)
}

pub(crate) fn getcwd(c: &mut Ctx, buf: u64, size: u64) -> SysResult {
    let cwd = c.k.cwd.clone();
    if (size as usize) < cwd.len() + 1 {
        return Err(Errno::ERANGE);
    }
    c.emu.write_cstr(buf, cwd.as_bytes()).map_err(fault)?;
    Ok(cwd.len() as u64 + 1)
}

pub(crate) fn chdir(c: &mut Ctx, pathp: u64) -> SysResult {
    let path = read_path(c, pathp)?;
    let abs = at_path(c, AT_FDCWD as u64, &path)?;
    let (p, n) = resolve(c, &abs, true)?;
    if !n.is_dir() {
        return Err(Errno::ENOTDIR);
    }
    c.k.cwd = p;
    Ok(0)
}

pub(crate) fn fchdir(c: &mut Ctx, fd: u64) -> SysResult {
    let f = c.k.fds.get(int(fd))?;
    let f = f.borrow();
    match f.kind {
        FileKind::Directory(_) => {
            c.k.cwd = f.path.clone();
            Ok(0)
        }
        _ => Err(Errno::ENOTDIR),
    }
}

pub(crate) fn mkdirat(c: &mut Ctx, dirfd: u64, pathp: u64, mode: u64) -> SysResult {
    let path = read_path(c, pathp)?;
    let abs = at_path(c, dirfd, &path)?;
    if is_proc(&abs) {
        return Err(Errno::EACCES);
    }
    let perm = mode as u32 & 0o7777 & !c.k.umask;
    c.k.vfs.mkdir(&abs, perm).map(|_| 0)
}

pub(crate) fn unlinkat(c: &mut Ctx, dirfd: u64, pathp: u64, flags: u64) -> SysResult {
    let path = read_path(c, pathp)?;
    let abs = at_path(c, dirfd, &path)?;
    if is_proc(&abs) {
        return Err(Errno::EACCES);
    }
    if flags & AT_REMOVEDIR != 0 {
        c.k.vfs.rmdir(&abs).map(|_| 0)
    } else {
        c.k.vfs.unlink(&abs).map(|_| 0)
    }
}

pub(crate) fn renameat(
    c: &mut Ctx,
    olddir: u64,
    oldp: u64,
    newdir: u64,
    newp: u64,
    flags: u64,
) -> SysResult {
    const RENAME_NOREPLACE: u64 = 1;
    if flags & !RENAME_NOREPLACE != 0 {
        return Err(Errno::EINVAL);
    }
    let old = read_path(c, oldp)?;
    let new = read_path(c, newp)?;
    let old = at_path(c, olddir, &old)?;
    let new = at_path(c, newdir, &new)?;
    if is_proc(&old) || is_proc(&new) {
        return Err(Errno::EXDEV);
    }
    c.k.vfs
        .rename(&old, &new, flags & RENAME_NOREPLACE != 0)
        .map(|_| 0)
}

pub(crate) fn symlinkat(c: &mut Ctx, targetp: u64, dirfd: u64, pathp: u64) -> SysResult {
    let target = read_path(c, targetp)?;
    let path = read_path(c, pathp)?;
    let abs = at_path(c, dirfd, &path)?;
    if target.is_empty() {
        return Err(Errno::ENOENT);
    }
    c.k.vfs.symlink(&target, &abs).map(|_| 0)
}

pub(crate) fn linkat(c: &mut Ctx, olddir: u64, oldp: u64, newdir: u64, newp: u64) -> SysResult {
    let old = read_path(c, oldp)?;
    let new = read_path(c, newp)?;
    let old = at_path(c, olddir, &old)?;
    let new = at_path(c, newdir, &new)?;
    c.k.vfs.link(&old, &new).map(|_| 0)
}

pub(crate) fn readlinkat(c: &mut Ctx, dirfd: u64, pathp: u64, buf: u64, size: u64) -> SysResult {
    let path = read_path(c, pathp)?;
    let abs = at_path(c, dirfd, &path)?;
    if int(size) <= 0 {
        return Err(Errno::EINVAL);
    }
    match resolve(c, &abs, false)? {
        (_, Node::Symlink(t, _)) => {
            let b = t.as_bytes();
            let n = b.len().min(size as usize);
            c.emu.write_bytes(buf, &b[..n]).map_err(fault)?;
            Ok(n as u64)
        }
        _ => Err(Errno::EINVAL),
    }
}

pub(crate) fn faccessat(c: &mut Ctx, dirfd: u64, pathp: u64, mode: u64, flags: u64) -> SysResult {
    const W_OK: u64 = 2;
    const X_OK: u64 = 1;
    if mode & !7 != 0 {
        return Err(Errno::EINVAL);
    }
    let path = read_path(c, pathp)?;
    let abs = at_path(c, dirfd, &path)?;
    let (p, n) = resolve(c, &abs, flags & AT_SYMLINK_NOFOLLOW == 0)?;
    let m = n.meta();
    if mode & W_OK != 0 && (is_proc(&p) || m.mode & 0o222 == 0) {
        return Err(Errno::EACCES);
    }
    if mode & X_OK != 0 && m.mode & 0o111 == 0 {
        return Err(Errno::EACCES);
    }
    Ok(0)
}

pub(crate) fn fchmodat(c: &mut Ctx, dirfd: u64, pathp: u64, mode: u64) -> SysResult {
    let path = read_path(c, pathp)?;
    let abs = at_path(c, dirfd, &path)?;
    if is_proc(&abs) {
        return Err(Errno::EPERM);
    }
    c.k.vfs.chmod(&abs, mode as u32).map(|_| 0)
}

pub(crate) fn fchmod(c: &mut Ctx, fd: u64, mode: u64) -> SysResult {
    let f = c.k.fds.get(int(fd))?;
    let f = f.borrow();
    match &f.kind {
        FileKind::Regular(d) => {
            let mut d = d.borrow_mut();
            d.meta.mode = (d.meta.mode & vfs::S_IFMT) | (mode as u32 & 0o7777);
            Ok(0)
        }
        _ => {
            let path = f.path.clone();
            drop(f);
            c.k.vfs.chmod(&path, mode as u32).map(|_| 0)
        }
    }
}

pub(crate) fn ftruncate(c: &mut Ctx, fd: u64, len: u64) -> SysResult {
    let f = c.k.fds.get(int(fd))?;
    let f = f.borrow();
    if !f.writable() {
        return Err(Errno::EINVAL);
    }
    match &f.kind {
        FileKind::Regular(d) => truncate_data(d, len),
        FileKind::Directory(_) => Err(Errno::EISDIR),
        _ => Err(Errno::EINVAL),
    }
}

fn truncate_data(d: &vfs::FileRef, len: u64) -> SysResult {
    if (len as i64) < 0 {
        return Err(Errno::EINVAL);
    }
    let mut d = d.borrow_mut();
    d.data.resize(len as usize, 0);
    d.dirty = true;
    Ok(0)
}

pub(crate) fn truncate(c: &mut Ctx, pathp: u64, len: u64) -> SysResult {
    let path = read_path(c, pathp)?;
    let abs = at_path(c, AT_FDCWD as u64, &path)?;
    let (p, n) = resolve(c, &abs, true)?;
    if n.is_dir() {
        return Err(Errno::EISDIR);
    }
    if is_proc(&p) {
        return Err(Errno::EACCES);
    }
    let f = c.k.vfs.materialize(&p, &n)?;
    truncate_data(&f, len)
}

pub(crate) fn fsync(c: &mut Ctx, fd: u64) -> SysResult {
    let f = c.k.fds.get(int(fd))?;
    if let FileKind::Regular(d) = &f.borrow().kind {
        d.borrow_mut().sync();
    }
    Ok(0)
}

/// `sendfile`; `wide` selects a 64-bit offset (`sendfile64` on ARM32).
pub(crate) fn sendfile(
    c: &mut Ctx,
    out_fd: u64,
    in_fd: u64,
    offp: u64,
    count: u64,
    wide: bool,
) -> SysResult {
    let wide = wide || c.arch() == Arch::Arm64;
    let input = c.k.fds.get(int(in_fd))?;
    let output = c.k.fds.get(int(out_fd))?;
    let at = if offp != 0 {
        Some(if wide {
            c.emu.read_u64(offp).map_err(fault)?
        } else {
            c.emu.read_u32(offp).map_err(fault)? as u64
        })
    } else {
        None
    };
    let data = read_from(c, &input, count as usize, at)?;
    let n = write_to(c, &output, &data, None)?;
    if let Some(at) = at {
        let new = at + n;
        let r = if wide {
            c.emu.write_u64(offp, new)
        } else {
            c.emu.write_u32(offp, new as u32)
        };
        r.map_err(fault)?;
    }
    Ok(n)
}

/// Data of a regular file open on `fd`, for `mmap`.
pub(crate) fn mmap_source(c: &Ctx, fd: u64) -> Result<(String, Option<vfs::FileRef>, bool), Errno> {
    let f = c.k.fds.get(int(fd))?;
    let f = f.borrow();
    match &f.kind {
        FileKind::Regular(d) => Ok((f.path.clone(), Some(d.clone()), f.writable())),
        FileKind::Device(Device::Zero) => Ok((String::new(), None, true)),
        FileKind::Directory(_) => Err(Errno::ENODEV),
        _ => Err(Errno::EACCES),
    }
}

pub(crate) fn pair64(lo: u64, hi: u64) -> u64 {
    pair(lo, hi)
}

/// Succeed if `fd` is open (for calls whose effect is not modelled).
pub(crate) fn check_fd(c: &mut Ctx, fd: u64) -> SysResult {
    c.k.fds.get(int(fd)).map(|_| 0)
}

/// Succeed if the target of an `*at` call exists (for calls whose effect is not modelled).
pub(crate) fn fstatat_exists(c: &mut Ctx, dirfd: u64, pathp: u64, flags: u64) -> SysResult {
    stat_target(c, dirfd, pathp, flags).map(|_| 0)
}
