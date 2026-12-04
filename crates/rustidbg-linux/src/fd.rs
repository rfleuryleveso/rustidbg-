//! File descriptors and open file descriptions.
//!
//! As in Linux, a descriptor points to a shared *open file description* holding
//! the offset and status flags. `dup` shares it and `open` creates a new one.
//! The close-on-exec flag belongs to the descriptor.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use crate::vfs::{Device, FileRef};
use crate::Errno;

/// A pipe buffer shared by both ends.
#[derive(Debug, Default)]
pub struct Pipe {
    pub data: VecDeque<u8>,
    pub readers: usize,
    pub writers: usize,
    /// Bumped by every write, for edge-triggered `epoll`.
    pub seq: u64,
}

/// Default pipe capacity (Linux: 16 pages).
pub const PIPE_CAPACITY: usize = 65_536;

/// What an open file description refers to.
#[derive(Debug)]
pub enum FileKind {
    Regular(FileRef),
    /// A directory. Entries are captured at open time: `(name, d_type, ino)`.
    Directory(Vec<(String, u8, u64)>),
    Device(Device),
    PipeRead(Rc<RefCell<Pipe>>),
    PipeWrite(Rc<RefCell<Pipe>>),
    /// `eventfd`.
    EventFd(Rc<RefCell<crate::io::EventFd>>),
    /// `timerfd_create`.
    TimerFd(Rc<RefCell<crate::io::TimerFd>>),
    /// `signalfd`: the signals it reads.
    SignalFd(u64),
    /// `epoll_create`.
    Epoll(Rc<RefCell<crate::io::Epoll>>),
    /// `socket`, `socketpair`, `accept`.
    Socket(Rc<RefCell<crate::net::Socket>>),
}

/// An open file description.
#[derive(Debug)]
pub struct OpenFile {
    /// Path used to open it (for `/proc/self/fd`).
    pub path: String,
    pub kind: FileKind,
    pub pos: u64,
    /// Access mode and status flags (`O_APPEND`, `O_NONBLOCK`, ...).
    pub flags: u32,
}

pub const O_ACCMODE: u32 = 3;
pub const O_RDONLY: u32 = 0;
pub const O_WRONLY: u32 = 1;
pub const O_RDWR: u32 = 2;

impl OpenFile {
    pub fn new(path: impl Into<String>, kind: FileKind, flags: u32) -> Self {
        match &kind {
            FileKind::PipeRead(p) => p.borrow_mut().readers += 1,
            FileKind::PipeWrite(p) => p.borrow_mut().writers += 1,
            _ => {}
        }
        Self {
            path: path.into(),
            kind,
            pos: 0,
            flags,
        }
    }

    pub fn readable(&self) -> bool {
        self.flags & O_ACCMODE != O_WRONLY
    }

    pub fn writable(&self) -> bool {
        matches!(self.flags & O_ACCMODE, O_WRONLY | O_RDWR)
    }
}

impl Drop for OpenFile {
    fn drop(&mut self) {
        match &self.kind {
            FileKind::PipeRead(p) => p.borrow_mut().readers -= 1,
            FileKind::PipeWrite(p) => p.borrow_mut().writers -= 1,
            FileKind::Regular(f) => f.borrow_mut().sync(),
            _ => {}
        }
    }
}

pub type OpenFileRef = Rc<RefCell<OpenFile>>;

#[derive(Debug, Clone)]
struct Slot {
    file: OpenFileRef,
    cloexec: bool,
}

/// The descriptor table.
#[derive(Debug, Default)]
pub struct FdTable {
    slots: Vec<Option<Slot>>,
    /// `RLIMIT_NOFILE`.
    pub limit: usize,
}

impl FdTable {
    pub fn new() -> Self {
        Self {
            slots: Vec::new(),
            limit: 1024,
        }
    }

    /// Install `file` at the lowest free descriptor `>= min`.
    pub fn alloc(&mut self, file: OpenFileRef, cloexec: bool, min: usize) -> Result<i32, Errno> {
        let mut fd = min;
        while fd < self.slots.len() && self.slots[fd].is_some() {
            fd += 1;
        }
        if fd >= self.limit {
            return Err(Errno::EMFILE);
        }
        self.set(fd, file, cloexec);
        Ok(fd as i32)
    }

    /// Install `file` at `fd`, closing whatever was there.
    pub fn set(&mut self, fd: usize, file: OpenFileRef, cloexec: bool) {
        if self.slots.len() <= fd {
            self.slots.resize(fd + 1, None);
        }
        self.slots[fd] = Some(Slot { file, cloexec });
    }

    pub fn get(&self, fd: i64) -> Result<OpenFileRef, Errno> {
        usize::try_from(fd)
            .ok()
            .and_then(|i| self.slots.get(i))
            .and_then(|s| s.as_ref())
            .map(|s| s.file.clone())
            .ok_or(Errno::EBADF)
    }

    pub fn close(&mut self, fd: i64) -> Result<(), Errno> {
        let slot = usize::try_from(fd)
            .ok()
            .and_then(|i| self.slots.get_mut(i))
            .ok_or(Errno::EBADF)?;
        slot.take().map(|_| ()).ok_or(Errno::EBADF)
    }

    pub fn cloexec(&self, fd: i64) -> Result<bool, Errno> {
        usize::try_from(fd)
            .ok()
            .and_then(|i| self.slots.get(i))
            .and_then(|s| s.as_ref())
            .map(|s| s.cloexec)
            .ok_or(Errno::EBADF)
    }

    pub fn set_cloexec(&mut self, fd: i64, v: bool) -> Result<(), Errno> {
        let s = usize::try_from(fd)
            .ok()
            .and_then(|i| self.slots.get_mut(i))
            .and_then(|s| s.as_mut())
            .ok_or(Errno::EBADF)?;
        s.cloexec = v;
        Ok(())
    }

    /// Open descriptors with their paths, for `/proc/self/fd`.
    pub fn list(&self) -> Vec<(i32, String)> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.as_ref().map(|s| (i as i32, describe(&s.file.borrow()))))
            .collect()
    }

    pub fn count(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }
}

/// The link target shown in `/proc/self/fd/N`.
pub fn describe(f: &OpenFile) -> String {
    match &f.kind {
        FileKind::PipeRead(p) | FileKind::PipeWrite(p) => {
            format!("pipe:[{}]", Rc::as_ptr(p) as usize & 0xff_ffff)
        }
        FileKind::Socket(s) => format!("socket:[{}]", s.borrow().ino),
        FileKind::EventFd(_) => "anon_inode:[eventfd]".into(),
        FileKind::TimerFd(_) => "anon_inode:[timerfd]".into(),
        FileKind::SignalFd(_) => "anon_inode:[signalfd]".into(),
        FileKind::Epoll(_) => "anon_inode:[eventpoll]".into(),
        _ => f.path.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(d: Device) -> OpenFileRef {
        Rc::new(RefCell::new(OpenFile::new(
            "/dev/null",
            FileKind::Device(d),
            O_RDWR,
        )))
    }

    #[test]
    fn lowest_free_descriptor() {
        let mut t = FdTable::new();
        assert_eq!(t.alloc(dev(Device::Null), false, 0).unwrap(), 0);
        assert_eq!(t.alloc(dev(Device::Null), false, 0).unwrap(), 1);
        assert_eq!(t.alloc(dev(Device::Null), true, 10).unwrap(), 10);
        t.close(0).unwrap();
        assert_eq!(t.alloc(dev(Device::Null), false, 0).unwrap(), 0);
        assert_eq!(t.close(5).unwrap_err(), Errno::EBADF);
        assert_eq!(t.close(-1).unwrap_err(), Errno::EBADF);
        assert!(t.cloexec(10).unwrap());
        t.set_cloexec(10, false).unwrap();
        assert!(!t.cloexec(10).unwrap());
        assert_eq!(t.count(), 3);
        t.limit = 11;
        assert_eq!(
            t.alloc(dev(Device::Null), false, 10).unwrap_err(),
            Errno::EMFILE
        );
    }

    #[test]
    fn pipe_end_counts_follow_lifetimes() {
        let p = Rc::new(RefCell::new(Pipe::default()));
        let r = Rc::new(RefCell::new(OpenFile::new(
            "",
            FileKind::PipeRead(p.clone()),
            O_RDONLY,
        )));
        let w = Rc::new(RefCell::new(OpenFile::new(
            "",
            FileKind::PipeWrite(p.clone()),
            O_WRONLY,
        )));
        let mut t = FdTable::new();
        let a = t.alloc(r, false, 0).unwrap();
        let b = t.alloc(w.clone(), false, 0).unwrap();
        let c = t.alloc(w, false, 0).unwrap(); // dup of the write end
        assert_eq!((p.borrow().readers, p.borrow().writers), (1, 1));
        t.close(b as i64).unwrap();
        assert_eq!(
            p.borrow().writers,
            1,
            "description still referenced by the dup"
        );
        t.close(c as i64).unwrap();
        assert_eq!(p.borrow().writers, 0);
        t.close(a as i64).unwrap();
        assert_eq!(p.borrow().readers, 0);
        assert!(
            describe(&OpenFile::new("x", FileKind::PipeRead(p), O_RDONLY)).starts_with("pipe:[")
        );
    }
}
