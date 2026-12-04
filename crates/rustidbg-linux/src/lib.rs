//! Linux kernel emulation for rustidbg.
//!
//! [`Linux`] implements [`SyscallHandler`]. It decodes the syscall number for
//! the guest architecture into a [`Sysno`], dispatches to a handler, and
//! writes back the result or `-errno`.
//!
//! Every syscall is counted in [`Linux::stats`], including the ones that are
//! not implemented. Running a real library therefore shows exactly which
//! syscalls it needs.
//!
//! Threads, futexes, virtual time and signals are described in the
//! [`sched`] and [`signal`] modules, I/O multiplexing in [`io`], sockets
//! and the network in [`net`].

pub mod errno;
pub mod fd;
mod handlers;
pub mod io;
pub mod net;
mod procfs;
pub mod sched;
pub mod signal;
pub mod sysno;
pub mod vfs;

use std::cell::{RefCell, RefMut};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::Instant;

use rustidbg_core::{Arch, Emulator, Error, Fault, Reg, Result, SyscallHandler};

pub use errno::Errno;
pub use fd::FdTable;
pub use net::{LogHook, Network, Offline, PropertyHook, RemoteStream, SockAddr, UnixAddr};
pub use procfs::maps;
pub use sched::Thread;
pub use signal::{SigAction, SigInfo};
pub use sysno::Sysno;
pub use vfs::Vfs;

/// Result of a syscall handler: a return value or an errno.
pub type SysResult = std::result::Result<u64, Errno>;

/// Receives one line per traced call (see `set_tracer`).
pub type Tracer = Box<dyn FnMut(&str)>;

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
    /// Instructions a thread runs before another one gets the CPU, when
    /// several threads exist.
    pub quantum: u64,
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
            quantum: 100_000,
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
    pub(crate) sigactions: BTreeMap<u32, SigAction>,
    /// Threads and the scheduler.
    pub sched: sched::Sched,
    pub(crate) sigpage: bool,
    /// Set when the process received `SIGKILL`.
    pub(crate) killed: Option<u32>,
    pub vfs: Vfs,
    pub fds: FdTable,
    pub cwd: String,
    pub umask: u32,
    /// Bytes the guest reads from fd 0.
    pub stdin: Vec<u8>,
    pub(crate) shared_maps: Vec<SharedMap>,
    /// Sockets and the network.
    pub net: net::Net,
    stats: BTreeMap<Sysno, SyscallStats>,
    unknown: BTreeMap<u32, u64>,
    /// The guest architecture, known from the first syscall.
    arch: Option<Arch>,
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
    /// Receives one line per syscall when set.
    tracer: RefCell<Option<Tracer>>,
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
                config: config.clone(),
                stdout: Vec::new(),
                stderr: Vec::new(),
                brk: None,
                rng,
                started: Instant::now(),
                sigactions: BTreeMap::new(),
                sched: sched::Sched::new(config.pid, thread_name, config.quantum),
                sigpage: false,
                killed: None,
                vfs: Vfs::new(),
                fds,
                cwd: "/".into(),
                umask: 0o077,
                stdin: Vec::new(),
                shared_maps: Vec::new(),
                net: net::Net::default(),
                stats: BTreeMap::new(),
                unknown: BTreeMap::new(),
                arch: None,
            }),
            tracer: RefCell::new(None),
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
        let mut k = self.kernel.borrow_mut();
        k.stdin.extend_from_slice(data);
        k.sched.io_epoch += 1;
    }

    /// Set what lies beyond loopback (default: [`Offline`], every remote
    /// address unreachable).
    pub fn set_network(&self, network: impl Network + 'static) {
        self.kernel.borrow_mut().net.network = Box::new(network);
    }

    /// Trace every syscall: `[tid] name(arg0, arg1, arg2, arg3) = result`.
    pub fn set_tracer(&self, f: Option<Tracer>) {
        *self.tracer.borrow_mut() = f;
    }

    /// Handle requests to `/dev/socket/property_service`.
    pub fn set_property_hook(&self, hook: PropertyHook) {
        self.kernel.borrow_mut().net.property_hook = Some(hook);
    }

    /// Receive messages written to `/dev/socket/logdw`.
    pub fn set_log_hook(&self, hook: LogHook) {
        self.kernel.borrow_mut().net.log_hook = Some(hook);
    }

    /// Set the action of a signal as if the process inherited it (an
    /// Android app starts with `SIGPIPE` ignored, for example).
    pub fn set_initial_sigaction(&self, sig: u32, action: SigAction) {
        self.kernel.borrow_mut().sigactions.insert(sig, action);
    }

    /// Access the configuration.
    pub fn config(&self) -> LinuxConfig {
        self.kernel.borrow().config.clone()
    }

    /// Map the kernel's pages in the guest: the ARM32 `[vectors]` page with
    /// the kernel user helpers, or the ARM64 `[sigpage]`. Call it once after
    /// installing the handler; signal delivery maps them on demand otherwise.
    pub fn install(&self, emu: &mut Emulator) -> Result<()> {
        signal::ensure_sigpage(emu, &mut self.kernel.borrow_mut())
    }

    /// Thread ids and descriptions, in tid order.
    pub fn threads(&self) -> Vec<(u32, String)> {
        let k = self.kernel.borrow();
        k.sched
            .threads
            .values()
            .filter(|t| t.tid != sched::IDLE_TID)
            .map(|t| (t.tid, t.describe()))
            .collect()
    }

    /// The thread running now (or that ran last).
    pub fn current_thread(&self) -> u32 {
        self.kernel.borrow().sched.current
    }

    /// Virtual time added to the clocks so far.
    pub fn virtual_time(&self) -> std::time::Duration {
        std::time::Duration::from_nanos(self.kernel.borrow().sched.skew)
    }

    /// Run the other threads until each has exited or blocks with nothing
    /// to wake it. Call it after a host call that started threads. Threads
    /// that sleep are woken in virtual time, up to `max_time` from now.
    ///
    /// Must not be called from inside the guest.
    pub fn run_threads_for(&self, emu: &mut Emulator, max_time: std::time::Duration) -> Result<()> {
        let host = {
            let mut k = self.kernel.borrow_mut();
            let other = k
                .sched
                .threads
                .values()
                .any(|t| t.tid != k.sched.current && t.alive());
            if !other {
                return Ok(());
            }
            signal::ensure_sigpage(emu, &mut k)?;
            // Park the host thread and let the idle pseudo-thread own the call.
            let host = k.sched.current;
            let ctx = emu.save_cpu()?;
            let t = k.sched.cur_mut();
            t.ctx = Some(ctx);
            t.state = sched::State::Blocked {
                wait: sched::Wait::Host,
                deadline: None,
                on_timeout: None,
            };
            k.sched
                .threads
                .insert(sched::IDLE_TID, Thread::new(sched::IDLE_TID, "idle".into()));
            k.sched.current = sched::IDLE_TID;
            k.sched.idle_limit = Some(sched::mono_ns(&k) + max_time.as_nanos() as u64);
            host
        };
        let r = emu.call(signal::SIGPAGE_IDLE, &[]);
        let mut k = self.kernel.borrow_mut();
        k.sched.idle_limit = None;
        let idle_current = k.sched.current == sched::IDLE_TID;
        k.sched.threads.remove(&sched::IDLE_TID);
        let t = k.sched.threads.get_mut(&host).expect("host thread");
        t.state = sched::State::Runnable;
        let ctx = t.ctx.take();
        k.sched.current = host;
        if let Some(ctx) = ctx {
            emu.restore_cpu(&ctx)?;
        }
        sched::update_quantum(emu, &k);
        r?;
        if !idle_current {
            return Err(Error::Other("run_threads ended on a guest thread".into()));
        }
        Ok(())
    }

    /// [`run_threads_for`](Self::run_threads_for) with up to an hour of virtual time.
    pub fn run_threads(&self, emu: &mut Emulator) -> Result<()> {
        self.run_threads_for(emu, std::time::Duration::from_secs(3600))
    }
}

impl Linux {
    /// The syscalls this kernel handles for the emulator's architecture.
    /// Each handler is called once with zero arguments on a fresh kernel;
    /// `emu` is a scratch emulator whose registers are restored after each
    /// probe (memory at address 0 is never mapped, so pointers fault).
    pub fn implemented(emu: &mut Emulator) -> Result<Vec<Sysno>> {
        let arch = emu.arch();
        let mut out = std::collections::BTreeSet::new();
        for nr in (0..1024u32).chain(0x0f_0000..0x0f_0010) {
            let Some(s) = (match arch {
                Arch::Arm64 => Sysno::from_arm64(nr),
                Arch::Arm32 => Sysno::from_arm32(nr),
            }) else {
                continue;
            };
            let linux = Linux::new(LinuxConfig::default());
            let mut k = linux.kernel.borrow_mut();
            k.arch = Some(arch);
            let saved = emu.save_cpu()?;
            // As if just past an `svc`, so a handler that blocks can rewind.
            emu.set_reg(Reg::Pc, 0x1004)?;
            let mut ctx = Ctx {
                emu: &mut *emu,
                k: &mut k,
                args: [0; 7],
            };
            if handlers::dispatch(&mut ctx, s).is_some() {
                out.insert(s);
            }
            emu.restore_cpu(&saved)?;
        }
        Ok(out.into_iter().collect())
    }
}

/// Counter that makes trace file names unique within the host process.
static TRACE_SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A file in `$RUSTIDBG_TRACE_DIR` for usage statistics, if the variable is set.
#[doc(hidden)]
pub fn trace_file(kind: &str) -> Option<std::path::PathBuf> {
    let dir = std::env::var_os("RUSTIDBG_TRACE_DIR")?;
    let n = TRACE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let _ = std::fs::create_dir_all(&dir);
    Some(std::path::PathBuf::from(dir).join(format!("{kind}-{}-{n}.tsv", std::process::id())))
}

impl Drop for Linux {
    /// With `RUSTIDBG_TRACE_DIR` set, write the syscall counters there
    /// (`cargo xtask coverage` collects them): one line per syscall,
    /// `arch name calls errors unimplemented`.
    fn drop(&mut self) {
        let k = self.kernel.borrow();
        let Some(arch) = k.arch else { return };
        let Some(path) = trace_file("syscalls") else {
            return;
        };
        let arch = match arch {
            Arch::Arm64 => "arm64",
            Arch::Arm32 => "arm32",
        };
        let mut out = String::new();
        for (s, st) in &k.stats {
            out += &format!(
                "{arch}\t{}\t{}\t{}\t{}\n",
                s.name(),
                st.calls,
                st.errors,
                st.unimplemented
            );
        }
        let _ = std::fs::write(path, out);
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
        k.arch = Some(arch);
        let Some(sysno) = sysno else {
            *k.unknown.entry(nr).or_default() += 1;
            log::warn!(
                "unknown syscall number {nr} ({arch:?}) at pc={:#x}",
                emu.pc().unwrap_or(0)
            );
            drop(k);
            return set_result(emu, Err(Errno::ENOSYS));
        };
        let resume = k.sched.cur_mut().restart_deadline.take();
        k.sched.resume_deadline = resume;
        let mut ctx = Ctx {
            emu,
            k: &mut k,
            args,
        };
        let res = handlers::dispatch(&mut ctx, sysno);
        let Ctx { emu, k, .. } = ctx;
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
        if let Some(t) = self.tracer.borrow_mut().as_mut() {
            let r = match res {
                Ok(v) => format!("{v:#x}"),
                Err(e) => format!("-{}", e.name()),
            };
            let blocked = if k.sched.no_result { " (blocked)" } else { "" };
            t(&format!(
                "[{}] {}({:#x}, {:#x}, {:#x}, {:#x}) = {r}{blocked}",
                k.sched.current,
                sysno.name(),
                args[0],
                args[1],
                args[2],
                args[3]
            ));
        }
        if let Err(e) = res {
            st.errors += 1;
            log::debug!("{}({:x?}) = -{e}", sysno.name(), &args[..4]);
        } else {
            log::trace!("{}({:x?}) = {:#x}", sysno.name(), &args[..4], res.unwrap());
        }
        k.sched.resume_deadline = None;
        if matches!(k.sched.cur().state, sched::State::Runnable) && may_change_io(sysno) {
            k.sched.io_epoch += 1;
        }
        if std::mem::take(&mut k.sched.no_result) {
            // The handler loaded the registers itself.
        } else {
            set_result(emu, res)?;
        }
        after_syscall(emu, k)
    }

    fn preempt(&self, emu: &mut Emulator) -> Result<()> {
        let Ok(mut k) = self.kernel.try_borrow_mut() else {
            return Ok(());
        };
        k.sched.need_resched = true;
        after_syscall(emu, &mut k)
    }

    fn call_enter(&self, emu: &mut Emulator) {
        if let Ok(mut k) = self.kernel.try_borrow_mut() {
            let cur = k.sched.current;
            k.sched.owners.truncate(emu.depth() as usize);
            k.sched.owners.push(cur);
        }
    }

    fn call_exit(&self, emu: &mut Emulator) {
        if let Ok(mut k) = self.kernel.try_borrow_mut() {
            k.sched.owners.truncate(emu.depth() as usize);
        }
    }

    fn fault(&self, emu: &mut Emulator, fault: Fault) -> Result<bool> {
        let Ok(mut k) = self.kernel.try_borrow_mut() else {
            return Ok(false);
        };
        signal::fault(emu, &mut k, fault)
    }
}

/// Could the syscall change the readiness of a file descriptor? Threads
/// blocked on I/O are woken (and retry) after any syscall that could. The
/// most frequent calls that cannot are left out.
fn may_change_io(s: Sysno) -> bool {
    use Sysno::*;
    !matches!(
        s,
        clock_gettime
            | clock_gettime64
            | gettimeofday
            | clock_getres
            | getpid
            | gettid
            | getuid
            | geteuid
            | getuid32
            | geteuid32
            | sched_yield
            | futex
            | futex_time64
            | nanosleep
            | clock_nanosleep
            | clock_nanosleep_time64
            | rt_sigprocmask
            | mmap
            | mmap2
            | munmap
            | mprotect
            | madvise
            | getrandom
    )
}

/// Reschedule if needed, then deliver signals to the thread that runs next.
fn after_syscall(emu: &mut Emulator, k: &mut Kernel) -> Result<()> {
    let runnable = matches!(k.sched.cur().state, sched::State::Runnable);
    if let Some((d, _)) = k.sched.itimer {
        if sched::mono_ns(k) >= d {
            k.sched.need_resched = true;
        }
    }
    if k.sched.need_resched || !runnable {
        sched::schedule(emu, k)?;
    }
    signal::deliver(emu, k)
}

pub(crate) fn set_result(emu: &mut Emulator, r: SysResult) -> Result<()> {
    let v = match r {
        Ok(v) => v,
        Err(e) => (-(e.0 as i64)) as u64,
    };
    emu.set_reg(Reg::X(0), v)
}
