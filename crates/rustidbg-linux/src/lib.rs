//! Linux kernel emulation for rustidbg.
//!
//! [`Linux`] implements [`SyscallHandler`]. It decodes the syscall number for
//! the guest architecture into a [`Sysno`], dispatches to a handler, and
//! writes back the result or `-errno`.
//!
//! Every syscall is counted in [`Linux::stats`], including the ones that are
//! not implemented. Running a real library therefore shows exactly which
//! syscalls it needs.

pub mod errno;
pub mod fd;
mod handlers;
mod procfs;
pub mod sysno;
pub mod vfs;

use std::cell::{RefCell, RefMut};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::Instant;

use rustidbg_core::{Arch, Emulator, Error, Reg, Result, SyscallHandler};

pub use errno::Errno;
pub use fd::FdTable;
pub use procfs::maps;
pub use sysno::Sysno;
pub use vfs::Vfs;

/// Result of a syscall handler: a return value or an errno.
pub type SysResult = std::result::Result<u64, Errno>;

/// Process identity and behaviour settings.
#[derive(Debug, Clone)]
pub struct LinuxConfig {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub hostname: String,
    pub kernel_release: String,
    /// Copy guest writes to fd 1 and 2 to the host's stdout and stderr.
    pub echo_output: bool,
    /// Seed of the deterministic generator behind `getrandom`.
    pub random_seed: u64,
    /// Process name (`/proc/self/cmdline`, `comm`, initial thread name).
    pub process_name: String,
    /// Executable path (`/proc/self/exe`).
    pub exe_path: String,
}

impl Default for LinuxConfig {
    fn default() -> Self {
        Self {
            pid: 4242,
            ppid: 1,
            uid: 10_086,
            gid: 10_086,
            hostname: "localhost".into(),
            kernel_release: "4.14.186-rustidbg".into(),
            echo_output: false,
            random_seed: 0x5eed_5eed_5eed_5eed,
            process_name: "rustidbg".into(),
            exe_path: "/system/bin/app_process64".into(),
        }
    }
}

/// Per-syscall counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyscallStats {
    pub calls: u64,
    pub errors: u64,
    /// Calls that hit an unimplemented syscall (returned `ENOSYS`).
    pub unimplemented: u64,
}

/// Mutable kernel state.
pub struct Kernel {
    pub config: LinuxConfig,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    pub(crate) brk: Option<(u64, u64)>,
    pub(crate) rng: u64,
    pub(crate) started: Instant,
    pub(crate) thread_name: String,
    pub(crate) sigmask: u64,
    pub(crate) sigactions: BTreeMap<u32, Vec<u8>>,
    pub(crate) clear_child_tid: u64,
    pub vfs: Vfs,
    pub fds: FdTable,
    pub cwd: String,
    pub umask: u32,
    /// Bytes the guest reads from fd 0.
    pub stdin: Vec<u8>,
    pub(crate) shared_maps: Vec<SharedMap>,
    stats: BTreeMap<Sysno, SyscallStats>,
    unknown: BTreeMap<u32, u64>,
}

/// A `MAP_SHARED` writable file mapping, written back on `munmap` and `msync`.
pub(crate) struct SharedMap {
    pub start: u64,
    pub len: u64,
    pub offset: u64,
    pub file: vfs::FileRef,
}

/// The syscall handler. Install it with [`Emulator::set_syscall_handler`].
pub struct Linux {
    kernel: RefCell<Kernel>,
}

/// Syscall context passed to handlers.
pub(crate) struct Ctx<'a> {
    pub emu: &'a mut Emulator,
    pub k: &'a mut Kernel,
    pub args: [u64; 7],
}

impl Ctx<'_> {
    pub fn arch(&self) -> Arch {
        self.emu.arch()
    }
}

impl Linux {
    pub fn new(config: LinuxConfig) -> Self {
        let rng = config.random_seed | 1;
        let thread_name: String = config.process_name.chars().take(15).collect();
        let mut fds = FdTable::new();
        for (i, (dev, path)) in [
            (vfs::Device::Stdin, "/dev/null"),
            (vfs::Device::Stdout, "/dev/null"),
            (vfs::Device::Stderr, "/dev/null"),
        ]
        .into_iter()
        .enumerate()
        {
            let flags = if i == 0 { fd::O_RDONLY } else { fd::O_WRONLY };
            let f = fd::OpenFile::new(path, fd::FileKind::Device(dev), flags);
            fds.set(i, Rc::new(RefCell::new(f)), false);
        }
        Self {
            kernel: RefCell::new(Kernel {
                config,
                stdout: Vec::new(),
                stderr: Vec::new(),
                brk: None,
                rng,
                started: Instant::now(),
                thread_name,
                sigmask: 0,
                sigactions: BTreeMap::new(),
                clear_child_tid: 0,
                vfs: Vfs::new(),
                fds,
                cwd: "/".into(),
                umask: 0o077,
                stdin: Vec::new(),
                shared_maps: Vec::new(),
                stats: BTreeMap::new(),
                unknown: BTreeMap::new(),
            }),
        }
    }

    /// Everything the guest wrote to fd 1 so far.
    pub fn stdout(&self) -> Vec<u8> {
        self.kernel.borrow().stdout.clone()
    }

    /// Everything the guest wrote to fd 2 so far.
    pub fn stderr(&self) -> Vec<u8> {
        self.kernel.borrow().stderr.clone()
    }

    /// Call counters per syscall.
    pub fn stats(&self) -> BTreeMap<Sysno, SyscallStats> {
        self.kernel.borrow().stats.clone()
    }

    /// Syscall numbers the guest used that are not in the tables, with counts.
    pub fn unknown_syscalls(&self) -> BTreeMap<u32, u64> {
        self.kernel.borrow().unknown.clone()
    }

    /// The virtual filesystem, to add files and mounts.
    ///
    /// Panics if called from inside a syscall.
    pub fn vfs(&self) -> RefMut<'_, Vfs> {
        RefMut::map(self.kernel.borrow_mut(), |k| &mut k.vfs)
    }

    /// The whole kernel state.
    ///
    /// Panics if called from inside a syscall.
    pub fn kernel(&self) -> RefMut<'_, Kernel> {
        self.kernel.borrow_mut()
    }

    /// Append bytes for the guest to read on fd 0.
    pub fn push_stdin(&self, data: &[u8]) {
        self.kernel.borrow_mut().stdin.extend_from_slice(data);
    }

    /// Access the configuration.
    pub fn config(&self) -> LinuxConfig {
        self.kernel.borrow().config.clone()
    }
}

impl SyscallHandler for Linux {
    fn syscall(&self, emu: &mut Emulator) -> Result<()> {
        let arch = emu.arch();
        let (nr, sysno) = match arch {
            Arch::Arm64 => {
                let nr = emu.reg(Reg::X(8))? as u32;
                (nr, Sysno::from_arm64(nr))
            }
            Arch::Arm32 => {
                let nr = emu.reg(Reg::X(7))? as u32;
                (nr, Sysno::from_arm32(nr))
            }
        };
        let mut args = [0u64; 7];
        for (i, a) in args.iter_mut().enumerate() {
            *a = emu.reg(Reg::X(i as u8))?;
        }
        let mut k = self.kernel.try_borrow_mut().map_err(|_| {
            Error::Other("re-entrant syscall while another syscall is being handled".into())
        })?;
        let Some(sysno) = sysno else {
            *k.unknown.entry(nr).or_default() += 1;
            log::warn!(
                "unknown syscall number {nr} ({arch:?}) at pc={:#x}",
                emu.pc().unwrap_or(0)
            );
            drop(k);
            return set_result(emu, Err(Errno::ENOSYS));
        };
        let mut ctx = Ctx {
            emu,
            k: &mut k,
            args,
        };
        let res = handlers::dispatch(&mut ctx, sysno);
        let k = ctx.k;
        let st = k.stats.entry(sysno).or_default();
        st.calls += 1;
        let res = match res {
            Some(r) => r?,
            None => {
                st.unimplemented += 1;
                log::warn!(
                    "unimplemented syscall {} ({nr}) args={:x?}",
                    sysno.name(),
                    &args[..6]
                );
                Err(Errno::ENOSYS)
            }
        };
        if let Err(e) = res {
            st.errors += 1;
            log::debug!("{}({:x?}) = -{e}", sysno.name(), &args[..4]);
        } else {
            log::trace!("{}({:x?}) = {:#x}", sysno.name(), &args[..4], res.unwrap());
        }
        set_result(emu, res)
    }
}

fn set_result(emu: &mut Emulator, r: SysResult) -> Result<()> {
    let v = match r {
        Ok(v) => v,
        Err(e) => (-(e.0 as i64)) as u64,
    };
    emu.set_reg(Reg::X(0), v)
}
