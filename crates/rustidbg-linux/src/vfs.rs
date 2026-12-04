//! Virtual filesystem.
//!
//! The guest sees one tree built from three layers. Lookups go from top to bottom:
//!
//! 1. **Overlay**: in-memory files, directories, symlinks and devices.
//!    Anything the guest creates lives here. Deletions leave a whiteout that
//!    hides lower layers.
//! 2. **Resolvers**: user callbacks that produce file contents for a path on
//!    demand, like unidbg's `IOResolver`.
//! 3. **Host mounts**: host directories mapped at guest paths. Files are copied
//!    into the overlay when opened for writing, so the host is never modified
//!    unless the mount is writable. A writable mount writes data back on
//!    `fsync` and `close`.
//!
//! `/proc` is synthesized separately (see [`crate::maps`]) and is not part of this tree.
//! All paths given to [`Vfs`] are absolute and normalized (see [`normalize`]).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use crate::Errno;

pub const S_IFMT: u32 = 0o170_000;
pub const S_IFSOCK: u32 = 0o140_000;
pub const S_IFLNK: u32 = 0o120_000;
pub const S_IFREG: u32 = 0o100_000;
pub const S_IFDIR: u32 = 0o040_000;
pub const S_IFCHR: u32 = 0o020_000;
pub const S_IFIFO: u32 = 0o010_000;

// d_type values for getdents64.
pub const DT_UNKNOWN: u8 = 0;
pub const DT_FIFO: u8 = 1;
pub const DT_CHR: u8 = 2;
pub const DT_DIR: u8 = 4;
pub const DT_REG: u8 = 8;
pub const DT_LNK: u8 = 10;
pub const DT_SOCK: u8 = 12;

const MAX_SYMLINKS: usize = 40;

/// File metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    /// Type and permission bits (`S_IF*` | `0o7777`).
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub ino: u64,
    /// Modification time, seconds since the epoch.
    pub mtime: i64,
    /// Device number for character devices.
    pub rdev: u64,
}

impl Meta {
    pub fn file_type(&self) -> u32 {
        self.mode & S_IFMT
    }

    /// The `d_type` for directory listings.
    pub fn dtype(&self) -> u8 {
        dtype_of(self.mode)
    }
}

/// `d_type` from a mode.
pub fn dtype_of(mode: u32) -> u8 {
    match mode & S_IFMT {
        S_IFDIR => DT_DIR,
        S_IFREG => DT_REG,
        S_IFLNK => DT_LNK,
        S_IFCHR => DT_CHR,
        S_IFIFO => DT_FIFO,
        S_IFSOCK => DT_SOCK,
        _ => DT_UNKNOWN,
    }
}

/// Contents of a regular file.
#[derive(Debug)]
pub struct FileData {
    pub data: Vec<u8>,
    pub meta: Meta,
    /// Host file to write back to (writable mounts only).
    pub host: Option<PathBuf>,
    pub dirty: bool,
}

impl FileData {
    pub fn new(data: Vec<u8>, meta: Meta) -> Self {
        Self {
            data,
            meta,
            host: None,
            dirty: false,
        }
    }

    /// Write back to the host file if this file is backed by a writable mount.
    pub fn sync(&mut self) {
        if let (true, Some(h)) = (self.dirty, &self.host) {
            if let Err(e) = std::fs::write(h, &self.data) {
                log::warn!("write-back to {} failed: {e}", h.display());
            }
            self.dirty = false;
        }
    }
}

pub type FileRef = Rc<RefCell<FileData>>;

/// Character devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Device {
    Null,
    Zero,
    /// `/dev/random` and `/dev/urandom`.
    Random,
    Stdin,
    Stdout,
    Stderr,
}

/// A filesystem object as returned by lookups.
#[derive(Debug, Clone)]
pub enum Node {
    /// A regular file whose contents are in memory.
    File(FileRef),
    /// A regular file on the host that has not been loaded yet.
    HostFile {
        host: PathBuf,
        writable: bool,
        meta: Meta,
        size: u64,
    },
    Dir(Meta),
    Symlink(String, Meta),
    Device(Device, Meta),
}

impl Node {
    pub fn meta(&self) -> Meta {
        match self {
            Node::File(f) => f.borrow().meta.clone(),
            Node::HostFile { meta, .. }
            | Node::Dir(meta)
            | Node::Symlink(_, meta)
            | Node::Device(_, meta) => meta.clone(),
        }
    }

    pub fn size(&self) -> u64 {
        match self {
            Node::File(f) => f.borrow().data.len() as u64,
            Node::HostFile { size, .. } => *size,
            Node::Symlink(t, _) => t.len() as u64,
            _ => 0,
        }
    }

    pub fn is_dir(&self) -> bool {
        matches!(self, Node::Dir(_))
    }
}

#[derive(Debug, Clone)]
enum Entry {
    Node(Node),
    Whiteout,
}

#[derive(Debug, Clone)]
struct Mount {
    guest: String,
    host: PathBuf,
    writable: bool,
}

type Resolver = Box<dyn Fn(&str) -> Option<Vec<u8>>>;

/// The virtual filesystem.
pub struct Vfs {
    overlay: BTreeMap<String, Entry>,
    mounts: Vec<Mount>,
    resolvers: Vec<Resolver>,
    next_ino: u64,
    /// Owner of files the guest creates.
    pub uid: u32,
    pub gid: u32,
}

/// Normalize `path` against the directory `cwd`: make it absolute, collapse
/// `//`, and resolve `.` and `..` lexically. The result has no trailing slash,
/// except for `/` itself.
pub fn normalize(cwd: &str, path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let joined;
    let full = if path.starts_with('/') {
        path
    } else {
        joined = format!("{cwd}/{path}");
        &joined
    };
    for c in full.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

/// Parent directory of a normalized path (`/` for `/`).
pub fn parent(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(i) => &path[..i],
    }
}

/// Last component of a normalized path.
pub fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or("")
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn io_errno(e: &std::io::Error) -> Errno {
    match e.kind() {
        std::io::ErrorKind::NotFound => Errno::ENOENT,
        std::io::ErrorKind::PermissionDenied => Errno::EACCES,
        std::io::ErrorKind::AlreadyExists => Errno::EEXIST,
        _ => Errno::EIO,
    }
}

impl Default for Vfs {
    fn default() -> Self {
        Self::new()
    }
}

impl Vfs {
    /// An empty tree containing only `/`.
    pub fn empty() -> Self {
        let mut v = Self {
            overlay: BTreeMap::new(),
            mounts: Vec::new(),
            resolvers: Vec::new(),
            next_ino: 1000,
            uid: 0,
            gid: 0,
        };
        let m = v.meta(S_IFDIR | 0o755, 0, 0);
        v.overlay.insert("/".into(), Entry::Node(Node::Dir(m)));
        v
    }

    /// A tree with the usual Android layout and character devices.
    pub fn new() -> Self {
        let mut v = Self::empty();
        for d in [
            "/system/bin",
            "/system/lib",
            "/system/lib64",
            "/system/etc",
            "/system/framework",
            "/vendor/lib",
            "/vendor/lib64",
            "/data/local/tmp",
            "/data/data",
            "/data/app",
            "/dev/socket",
            "/sdcard",
            "/storage/emulated/0",
            "/sys/devices/system/cpu",
            "/tmp",
            "/acct",
            "/proc",
            "/cache",
        ] {
            v.add_dir(d);
        }
        for (path, dev, rdev) in [
            ("/dev/null", Device::Null, (1 << 8) | 3),
            ("/dev/zero", Device::Zero, (1 << 8) | 5),
            ("/dev/random", Device::Random, (1 << 8) | 8),
            ("/dev/urandom", Device::Random, (1 << 8) | 9),
            ("/dev/tty", Device::Stdout, (5 << 8)),
        ] {
            v.add_device(path, dev, rdev);
        }
        for (i, n) in ["stdin", "stdout", "stderr"].iter().enumerate() {
            v.add_symlink(&format!("/dev/{n}"), &format!("/proc/self/fd/{i}"));
        }
        v.add_file_with_mode("/sys/devices/system/cpu/possible", b"0-3\n".to_vec(), 0o444);
        v.add_file_with_mode("/sys/devices/system/cpu/present", b"0-3\n".to_vec(), 0o444);
        v.add_file_with_mode("/sys/devices/system/cpu/online", b"0-3\n".to_vec(), 0o444);
        v.add_file_with_mode(
            "/system/etc/hosts",
            b"127.0.0.1 localhost\n::1 ip6-localhost\n".to_vec(),
            0o644,
        );
        v
    }

    /// Fresh metadata with a new inode number.
    pub fn meta(&mut self, mode: u32, uid: u32, gid: u32) -> Meta {
        self.next_ino += 1;
        Meta {
            mode,
            uid,
            gid,
            ino: self.next_ino,
            mtime: now(),
            rdev: 0,
        }
    }

    // ------------------------------------------------------- configuration

    /// Create a directory and its missing parents (owned by root).
    pub fn add_dir(&mut self, path: &str) {
        let path = normalize("/", path);
        let mut cur = String::new();
        for c in path.split('/').filter(|c| !c.is_empty()) {
            cur.push('/');
            cur.push_str(c);
            let exists = matches!(self.overlay.get(&cur), Some(Entry::Node(_)));
            if !exists {
                let m = self.meta(S_IFDIR | 0o755, 0, 0);
                self.overlay.insert(cur.clone(), Entry::Node(Node::Dir(m)));
            }
        }
    }

    /// Add a read-only file owned by root (mode 0644), creating parent directories.
    pub fn add_file(&mut self, path: &str, data: Vec<u8>) -> FileRef {
        self.add_file_with_mode(path, data, 0o644)
    }

    /// Add a file owned by root with the given permission bits.
    pub fn add_file_with_mode(&mut self, path: &str, data: Vec<u8>, perm: u32) -> FileRef {
        let path = normalize("/", path);
        self.add_dir(parent(&path));
        let m = self.meta(S_IFREG | (perm & 0o7777), 0, 0);
        let f = Rc::new(RefCell::new(FileData::new(data, m)));
        self.overlay
            .insert(path, Entry::Node(Node::File(f.clone())));
        f
    }

    /// Add a symbolic link.
    pub fn add_symlink(&mut self, path: &str, target: &str) {
        let path = normalize("/", path);
        self.add_dir(parent(&path));
        let m = self.meta(S_IFLNK | 0o777, 0, 0);
        self.overlay
            .insert(path, Entry::Node(Node::Symlink(target.to_string(), m)));
    }

    /// Add a character device.
    pub fn add_device(&mut self, path: &str, dev: Device, rdev: u64) {
        let path = normalize("/", path);
        self.add_dir(parent(&path));
        let mut m = self.meta(S_IFCHR | 0o666, 0, 0);
        m.rdev = rdev;
        self.overlay.insert(path, Entry::Node(Node::Device(dev, m)));
    }

    /// Map host directory `host` at guest path `guest`.
    pub fn mount(&mut self, guest: &str, host: impl Into<PathBuf>, writable: bool) {
        let guest = normalize("/", guest);
        self.mounts.push(Mount {
            guest,
            host: host.into(),
            writable,
        });
        // Longest prefix first.
        self.mounts
            .sort_by_key(|m| std::cmp::Reverse(m.guest.len()));
    }

    /// Add a callback that can provide file contents for a path.
    pub fn add_resolver(&mut self, f: impl Fn(&str) -> Option<Vec<u8>> + 'static) {
        self.resolvers.push(Box::new(f));
    }

    // -------------------------------------------------------------- lookup

    fn host_path(&self, path: &str) -> Option<(&Mount, PathBuf)> {
        self.mounts.iter().find_map(|m| {
            let rest = if path == m.guest {
                ""
            } else if m.guest == "/" {
                &path[1..]
            } else {
                path.strip_prefix(&m.guest)?.strip_prefix('/')?
            };
            let host = m.host.join(rest);
            // Refuse host symlinks that escape the mount root.
            if let (Ok(root), Ok(real)) = (m.host.canonicalize(), host.canonicalize()) {
                if !real.starts_with(&root) {
                    return None;
                }
            }
            Some((m, host))
        })
    }

    fn host_meta(&mut self, md: &std::fs::Metadata, writable: bool) -> Meta {
        #[cfg(unix)]
        let (perm, ino, mtime) = {
            use std::os::unix::fs::MetadataExt;
            (md.mode() & 0o7777, md.ino(), md.mtime())
        };
        #[cfg(not(unix))]
        let (perm, ino, mtime) = (if md.is_dir() { 0o755 } else { 0o644 }, 0, now());
        let ty = if md.is_dir() {
            S_IFDIR
        } else if md.file_type().is_symlink() {
            S_IFLNK
        } else {
            S_IFREG
        };
        let perm = if writable { perm } else { perm & !0o222 };
        Meta {
            mode: ty | perm,
            uid: 0,
            gid: 0,
            ino,
            mtime,
            rdev: 0,
        }
    }

    /// True if some overlay entry or mount lives below `path`. Such a path
    /// exists implicitly as a directory.
    fn has_descendants(&self, path: &str) -> bool {
        let prefix = if path == "/" {
            "/".to_string()
        } else {
            format!("{path}/")
        };
        self.overlay
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .any(|(_, e)| matches!(e, Entry::Node(_)))
            || self
                .mounts
                .iter()
                .any(|m| m.guest.starts_with(&prefix) || m.guest == path)
    }

    /// Look up exactly `path`, without resolving symlinks in it.
    fn lookup_exact(&mut self, path: &str) -> Result<Node, Errno> {
        match self.overlay.get(path) {
            Some(Entry::Node(n)) => return Ok(n.clone()),
            Some(Entry::Whiteout) => return Err(Errno::ENOENT),
            None => {}
        }
        for r in &self.resolvers {
            if let Some(data) = r(path) {
                let m = self.meta(S_IFREG | 0o644, 0, 0);
                let f = Rc::new(RefCell::new(FileData::new(data, m)));
                self.overlay
                    .insert(path.to_string(), Entry::Node(Node::File(f.clone())));
                return Ok(Node::File(f));
            }
        }
        if let Some((mount, host)) = self.host_path(path) {
            let writable = mount.writable;
            if let Ok(md) = std::fs::symlink_metadata(&host) {
                let meta = self.host_meta(&md, writable);
                if md.is_dir() {
                    return Ok(Node::Dir(meta));
                }
                if md.file_type().is_symlink() {
                    let target = std::fs::read_link(&host).map_err(|e| io_errno(&e))?;
                    let t = self.host_target_to_guest(path, &target);
                    return Ok(Node::Symlink(t, meta));
                }
                return Ok(Node::HostFile {
                    host,
                    writable,
                    size: md.len(),
                    meta,
                });
            }
        }
        if self.has_descendants(path) {
            let m = self.meta(S_IFDIR | 0o755, 0, 0);
            return Ok(Node::Dir(m));
        }
        Err(Errno::ENOENT)
    }

    /// Translate a host symlink target to a guest path.
    fn host_target_to_guest(&self, path: &str, target: &Path) -> String {
        let t = target.to_string_lossy().into_owned();
        if target.is_absolute() {
            for m in &self.mounts {
                if let Ok(rest) = target.strip_prefix(&m.host) {
                    return normalize(&m.guest, &rest.to_string_lossy());
                }
            }
            return t;
        }
        let _ = path;
        t
    }

    /// Resolve `path`. Symlinks in directory components are always followed;
    /// the final component is followed only if `follow`. Returns the resolved
    /// path and node.
    pub fn resolve(&mut self, path: &str, follow: bool) -> Result<(String, Node), Errno> {
        let mut path = normalize("/", path);
        let mut hops = 0;
        'restart: loop {
            let comps: Vec<String> = path
                .split('/')
                .filter(|c| !c.is_empty())
                .map(String::from)
                .collect();
            let mut cur = String::from("/");
            for (i, c) in comps.iter().enumerate() {
                let last = i + 1 == comps.len();
                let next = if cur == "/" {
                    format!("/{c}")
                } else {
                    format!("{cur}/{c}")
                };
                let node = self.lookup_exact(&next)?;
                match node {
                    Node::Symlink(target, _) if !last || follow => {
                        hops += 1;
                        if hops > MAX_SYMLINKS {
                            return Err(Errno::ELOOP);
                        }
                        let rest: Vec<&str> = comps[i + 1..].iter().map(String::as_str).collect();
                        let base = normalize(&cur, &target);
                        path = if rest.is_empty() {
                            base
                        } else {
                            normalize(&base, &rest.join("/"))
                        };
                        continue 'restart;
                    }
                    n if last => return Ok((next, n)),
                    Node::Dir(_) => cur = next,
                    _ => return Err(Errno::ENOTDIR),
                }
            }
            let root = self.lookup_exact("/")?;
            return Ok(("/".into(), root));
        }
    }

    /// Look up with symlinks followed.
    pub fn lookup(&mut self, path: &str) -> Result<Node, Errno> {
        self.resolve(path, true).map(|(_, n)| n)
    }

    /// Entries of a directory: `(name, d_type)`, sorted, without `.` and `..`.
    pub fn list(&mut self, path: &str) -> Result<Vec<(String, u8)>, Errno> {
        let (path, node) = self.resolve(path, true)?;
        if !node.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        let prefix = if path == "/" {
            "/".to_string()
        } else {
            format!("{path}/")
        };
        let mut names: BTreeMap<String, u8> = BTreeMap::new();
        let mut hidden: BTreeSet<String> = BTreeSet::new();
        for (k, e) in self.overlay.range(prefix.clone()..) {
            let Some(rest) = k.strip_prefix(&prefix) else {
                break;
            };
            if rest.is_empty() {
                continue;
            }
            let (first, deeper) = match rest.find('/') {
                Some(i) => (&rest[..i], true),
                None => (rest, false),
            };
            match e {
                Entry::Whiteout if !deeper => {
                    hidden.insert(first.to_string());
                }
                Entry::Whiteout => {}
                Entry::Node(n) => {
                    let t = if deeper { DT_DIR } else { n.meta().dtype() };
                    names.entry(first.to_string()).or_insert(t);
                }
            }
        }
        if let Some((_, host)) = self.host_path(&path) {
            if let Ok(rd) = std::fs::read_dir(&host) {
                for e in rd.flatten() {
                    let name = e.file_name().to_string_lossy().into_owned();
                    let t = match e.file_type() {
                        Ok(t) if t.is_dir() => DT_DIR,
                        Ok(t) if t.is_symlink() => DT_LNK,
                        Ok(_) => DT_REG,
                        Err(_) => DT_UNKNOWN,
                    };
                    names.entry(name).or_insert(t);
                }
            }
        }
        for m in &self.mounts {
            if let Some(rest) = m.guest.strip_prefix(&prefix) {
                if let Some(first) = rest.split('/').next().filter(|s| !s.is_empty()) {
                    names.entry(first.to_string()).or_insert(DT_DIR);
                }
            }
        }
        for h in hidden {
            names.remove(&h);
        }
        Ok(names.into_iter().collect())
    }

    // ------------------------------------------------------------ mutation

    fn check_parent_dir(&mut self, path: &str) -> Result<(), Errno> {
        match self.lookup(parent(path))? {
            Node::Dir(_) => Ok(()),
            _ => Err(Errno::ENOTDIR),
        }
    }

    /// Host path for a new file at `path` if it lies in a writable mount.
    fn writable_host(&self, path: &str) -> Option<PathBuf> {
        self.host_path(path)
            .filter(|(m, _)| m.writable)
            .map(|(_, h)| h)
    }

    /// Create an empty regular file. The parent must exist.
    pub fn create_file(&mut self, path: &str, perm: u32) -> Result<FileRef, Errno> {
        self.check_parent_dir(path)?;
        let m = self.meta(S_IFREG | (perm & 0o7777), self.uid, self.gid);
        let mut fd = FileData::new(Vec::new(), m);
        if let Some(h) = self.writable_host(path) {
            std::fs::write(&h, b"").map_err(|e| io_errno(&e))?;
            fd.host = Some(h);
        }
        let f = Rc::new(RefCell::new(fd));
        self.overlay
            .insert(path.to_string(), Entry::Node(Node::File(f.clone())));
        Ok(f)
    }

    /// Create a socket inode (what `bind` on a unix socket path makes). The
    /// parent must exist.
    pub fn create_socket(&mut self, path: &str, perm: u32) -> Result<(), Errno> {
        self.check_parent_dir(path)?;
        let m = self.meta(S_IFSOCK | (perm & 0o7777), self.uid, self.gid);
        let f = Rc::new(RefCell::new(FileData::new(Vec::new(), m)));
        self.overlay
            .insert(path.to_string(), Entry::Node(Node::File(f)));
        Ok(())
    }

    /// Load a file into memory so it can be read or written. Host files are
    /// cached in the overlay, so later opens share the same contents.
    pub fn materialize(&mut self, path: &str, node: &Node) -> Result<FileRef, Errno> {
        match node {
            Node::File(f) => Ok(f.clone()),
            Node::HostFile {
                host,
                writable,
                meta,
                ..
            } => {
                let data = std::fs::read(host).map_err(|e| io_errno(&e))?;
                let mut fd = FileData::new(data, meta.clone());
                if *writable {
                    fd.host = Some(host.clone());
                }
                let f = Rc::new(RefCell::new(fd));
                self.overlay
                    .insert(path.to_string(), Entry::Node(Node::File(f.clone())));
                Ok(f)
            }
            Node::Dir(_) => Err(Errno::EISDIR),
            _ => Err(Errno::EINVAL),
        }
    }

    /// Create a directory.
    pub fn mkdir(&mut self, path: &str, perm: u32) -> Result<(), Errno> {
        if self.resolve(path, false).is_ok() {
            return Err(Errno::EEXIST);
        }
        self.check_parent_dir(path)?;
        if let Some(h) = self.writable_host(path) {
            std::fs::create_dir(&h).map_err(|e| io_errno(&e))?;
        }
        let m = self.meta(S_IFDIR | (perm & 0o7777), self.uid, self.gid);
        self.overlay
            .insert(path.to_string(), Entry::Node(Node::Dir(m)));
        Ok(())
    }

    /// Create a symbolic link at `path`.
    pub fn symlink(&mut self, target: &str, path: &str) -> Result<(), Errno> {
        if self.resolve(path, false).is_ok() {
            return Err(Errno::EEXIST);
        }
        self.check_parent_dir(path)?;
        let m = self.meta(S_IFLNK | 0o777, self.uid, self.gid);
        self.overlay.insert(
            path.to_string(),
            Entry::Node(Node::Symlink(target.to_string(), m)),
        );
        Ok(())
    }

    /// Hard link: the new name shares the file's contents.
    pub fn link(&mut self, old: &str, new: &str) -> Result<(), Errno> {
        let (opath, node) = self.resolve(old, false)?;
        if node.is_dir() {
            return Err(Errno::EPERM);
        }
        if self.resolve(new, false).is_ok() {
            return Err(Errno::EEXIST);
        }
        self.check_parent_dir(new)?;
        let node = match node {
            n @ Node::HostFile { .. } => Node::File(self.materialize(&opath, &n)?),
            n => n,
        };
        self.overlay.insert(new.to_string(), Entry::Node(node));
        Ok(())
    }

    fn remove_entry(&mut self, path: &str) {
        self.overlay.remove(path);
        self.overlay.insert(path.to_string(), Entry::Whiteout);
    }

    /// Remove a non-directory.
    pub fn unlink(&mut self, path: &str) -> Result<(), Errno> {
        let (p, node) = self.resolve(path, false)?;
        if node.is_dir() {
            return Err(Errno::EISDIR);
        }
        if let Some(h) = self.writable_host(&p) {
            if h.exists() {
                std::fs::remove_file(&h).map_err(|e| io_errno(&e))?;
            }
        }
        self.remove_entry(&p);
        Ok(())
    }

    /// Remove an empty directory.
    pub fn rmdir(&mut self, path: &str) -> Result<(), Errno> {
        let (p, node) = self.resolve(path, false)?;
        if !node.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        if p == "/" {
            return Err(Errno::EBUSY);
        }
        if !self.list(&p)?.is_empty() {
            return Err(Errno::ENOTEMPTY);
        }
        if let Some(h) = self.writable_host(&p) {
            if h.exists() {
                std::fs::remove_dir(&h).map_err(|e| io_errno(&e))?;
            }
        }
        self.remove_entry(&p);
        Ok(())
    }

    /// Rename a file, symlink or (empty or overlay-only) directory.
    pub fn rename(&mut self, old: &str, new: &str, noreplace: bool) -> Result<(), Errno> {
        let (op, node) = self.resolve(old, false)?;
        if op == new {
            return Ok(());
        }
        if new.starts_with(&format!("{op}/")) {
            return Err(Errno::EINVAL);
        }
        self.check_parent_dir(new)?;
        if let Ok((_, existing)) = self.resolve(new, false) {
            if noreplace {
                return Err(Errno::EEXIST);
            }
            match (node.is_dir(), existing.is_dir()) {
                (true, false) => return Err(Errno::ENOTDIR),
                (false, true) => return Err(Errno::EISDIR),
                (true, true) if !self.list(new)?.is_empty() => return Err(Errno::ENOTEMPTY),
                _ => {}
            }
        }
        if node.is_dir() {
            // Move the whole overlay subtree. Host-backed children are loaded first.
            let children = self.list(&op)?;
            for (name, _) in &children {
                let child = format!("{op}/{name}");
                if let Ok((cp, cn)) = self.resolve(&child, false) {
                    if matches!(cn, Node::HostFile { .. }) {
                        self.materialize(&cp, &cn)?;
                    } else {
                        self.overlay.entry(cp).or_insert(Entry::Node(cn));
                    }
                }
            }
            let prefix = format!("{op}/");
            let moved: Vec<(String, Entry)> = self
                .overlay
                .range(prefix.clone()..)
                .take_while(|(k, _)| k.starts_with(&prefix))
                .map(|(k, e)| (k.clone(), e.clone()))
                .collect();
            for (k, e) in moved {
                self.overlay.remove(&k);
                let nk = format!("{new}{}", &k[op.len()..]);
                self.overlay.insert(nk, e);
            }
        }
        let node = match node {
            n @ Node::HostFile { .. } => Node::File(self.materialize(&op, &n)?),
            n => n,
        };
        if let (Some(oh), Some(nh)) = (self.writable_host(&op), self.writable_host(new)) {
            if oh.exists() {
                std::fs::rename(&oh, &nh).map_err(|e| io_errno(&e))?;
            }
            if let Node::File(f) = &node {
                f.borrow_mut().host = Some(nh);
            }
        }
        self.remove_entry(&op);
        self.overlay.insert(new.to_string(), Entry::Node(node));
        Ok(())
    }

    /// Change permission bits.
    pub fn chmod(&mut self, path: &str, perm: u32) -> Result<(), Errno> {
        let (p, node) = self.resolve(path, true)?;
        let node = match node {
            n @ Node::HostFile { .. } => Node::File(self.materialize(&p, &n)?),
            n => n,
        };
        let set = |m: &mut Meta| m.mode = (m.mode & S_IFMT) | (perm & 0o7777);
        let node = match node {
            Node::File(f) => {
                set(&mut f.borrow_mut().meta);
                Node::File(f)
            }
            Node::Dir(mut m) => {
                set(&mut m);
                Node::Dir(m)
            }
            Node::Device(d, mut m) => {
                set(&mut m);
                Node::Device(d, m)
            }
            n => n,
        };
        self.overlay.insert(p, Entry::Node(node));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_paths() {
        assert_eq!(normalize("/", "a/b"), "/a/b");
        assert_eq!(normalize("/x/y", "../z/./w//"), "/x/z/w");
        assert_eq!(normalize("/", "/../.."), "/");
        assert_eq!(normalize("/a", "/b"), "/b");
        assert_eq!(parent("/a/b"), "/a");
        assert_eq!(parent("/a"), "/");
        assert_eq!(parent("/"), "/");
        assert_eq!(file_name("/a/b"), "b");
    }

    #[test]
    fn overlay_files_dirs_and_listing() {
        let mut v = Vfs::new();
        v.add_file("/data/x/hello.txt", b"hi".to_vec());
        assert!(matches!(v.lookup("/data/x").unwrap(), Node::Dir(_)));
        assert_eq!(v.lookup("/data/x/hello.txt").unwrap().size(), 2);
        let l = v.list("/data/x").unwrap();
        assert_eq!(l, vec![("hello.txt".to_string(), DT_REG)]);
        assert!(v
            .list("/data")
            .unwrap()
            .iter()
            .any(|(n, t)| n == "x" && *t == DT_DIR));
        assert_eq!(v.lookup("/data/x/hello.txt/z").unwrap_err(), Errno::ENOTDIR);
        assert_eq!(v.lookup("/nope").unwrap_err(), Errno::ENOENT);
        assert!(matches!(
            v.lookup("/dev/null").unwrap(),
            Node::Device(Device::Null, _)
        ));
    }

    #[test]
    fn symlinks() {
        let mut v = Vfs::new();
        v.add_file("/a/real", b"data".to_vec());
        v.add_symlink("/b/link", "../a/real");
        v.add_symlink("/b/dirlink", "/a");
        v.add_symlink("/loop1", "/loop2");
        v.add_symlink("/loop2", "/loop1");
        assert_eq!(v.lookup("/b/link").unwrap().size(), 4);
        let (p, n) = v.resolve("/b/link", false).unwrap();
        assert_eq!(p, "/b/link");
        assert!(matches!(n, Node::Symlink(ref t, _) if t == "../a/real"));
        let (p, _) = v.resolve("/b/dirlink/real", true).unwrap();
        assert_eq!(p, "/a/real");
        assert_eq!(v.lookup("/loop1").unwrap_err(), Errno::ELOOP);
    }

    #[test]
    fn create_unlink_rename_rmdir() {
        let mut v = Vfs::new();
        let f = v.create_file("/tmp/f", 0o600).unwrap();
        f.borrow_mut().data.extend_from_slice(b"abc");
        assert_eq!(v.create_file("/nodir/f", 0o600).unwrap_err(), Errno::ENOENT);
        v.mkdir("/tmp/d", 0o700).unwrap();
        assert_eq!(v.mkdir("/tmp/d", 0o700).unwrap_err(), Errno::EEXIST);
        v.rename("/tmp/f", "/tmp/d/g", false).unwrap();
        assert_eq!(v.lookup("/tmp/f").unwrap_err(), Errno::ENOENT);
        assert_eq!(v.lookup("/tmp/d/g").unwrap().size(), 3);
        assert_eq!(v.rmdir("/tmp/d").unwrap_err(), Errno::ENOTEMPTY);
        v.rename("/tmp/d", "/tmp/e", false).unwrap();
        assert_eq!(v.lookup("/tmp/e/g").unwrap().size(), 3);
        v.unlink("/tmp/e/g").unwrap();
        v.rmdir("/tmp/e").unwrap();
        assert!(v.list("/tmp").unwrap().is_empty());
        v.link("/system/etc/hosts", "/tmp/h").unwrap();
        let a = v.lookup("/system/etc/hosts").unwrap();
        let b = v.lookup("/tmp/h").unwrap();
        match (a, b) {
            (Node::File(a), Node::File(b)) => assert!(Rc::ptr_eq(&a, &b)),
            _ => panic!(),
        }
    }

    #[test]
    fn host_mount_copy_up_and_write_through() {
        let dir = std::env::temp_dir().join(format!("rustidbg-vfs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("ro/sub")).unwrap();
        std::fs::create_dir_all(dir.join("rw")).unwrap();
        std::fs::write(dir.join("ro/sub/a.txt"), b"host").unwrap();
        std::fs::write(dir.join("rw/b.txt"), b"old").unwrap();

        let mut v = Vfs::new();
        v.mount("/mnt/ro", dir.join("ro"), false);
        v.mount("/mnt/rw", dir.join("rw"), true);
        assert!(v.list("/mnt").unwrap().iter().any(|(n, _)| n == "ro"));
        assert_eq!(v.list("/mnt/ro").unwrap(), vec![("sub".into(), DT_DIR)]);
        let n = v.lookup("/mnt/ro/sub/a.txt").unwrap();
        assert_eq!(n.size(), 4);
        assert_eq!(n.meta().mode & 0o222, 0, "read-only mounts drop write bits");
        // Copy-up: guest writes stay in memory.
        let f = v.materialize("/mnt/ro/sub/a.txt", &n).unwrap();
        f.borrow_mut().data = b"guest".to_vec();
        f.borrow_mut().dirty = true;
        f.borrow_mut().sync();
        assert_eq!(std::fs::read(dir.join("ro/sub/a.txt")).unwrap(), b"host");
        assert_eq!(v.lookup("/mnt/ro/sub/a.txt").unwrap().size(), 5);
        // Writable mount: write-back on sync, create and unlink reach the host.
        let n = v.lookup("/mnt/rw/b.txt").unwrap();
        let f = v.materialize("/mnt/rw/b.txt", &n).unwrap();
        f.borrow_mut().data = b"new".to_vec();
        f.borrow_mut().dirty = true;
        f.borrow_mut().sync();
        assert_eq!(std::fs::read(dir.join("rw/b.txt")).unwrap(), b"new");
        v.create_file("/mnt/rw/c.txt", 0o644).unwrap();
        assert!(dir.join("rw/c.txt").exists());
        v.unlink("/mnt/rw/c.txt").unwrap();
        assert!(!dir.join("rw/c.txt").exists());
        // Whiteout hides a host file in a read-only mount.
        v.unlink("/mnt/ro/sub/a.txt").unwrap();
        assert_eq!(v.lookup("/mnt/ro/sub/a.txt").unwrap_err(), Errno::ENOENT);
        assert!(v.list("/mnt/ro/sub").unwrap().is_empty());
        assert!(dir.join("ro/sub/a.txt").exists());
        // Escaping the mount through `..` is impossible after normalization.
        assert_eq!(normalize("/", "/mnt/ro/../../etc"), "/etc");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolvers_provide_files() {
        let mut v = Vfs::new();
        v.add_resolver(|p| (p == "/data/dynamic").then(|| b"generated".to_vec()));
        assert_eq!(v.lookup("/data/dynamic").unwrap().size(), 9);
        assert_eq!(v.lookup("/data/other").unwrap_err(), Errno::ENOENT);
    }
}
