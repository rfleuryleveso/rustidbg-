//! Syscall implementations.
//!
//! Each handler returns a [`SysResult`]. Guest memory faults become `EFAULT`,
//! as in the kernel. Only process exit is a fatal [`Error`].

use rustidbg_core::{page_ceil, Arch, Error, Perm, Reg, Result, PAGE_SIZE};

use crate::{io, net, sched, signal, Ctx, Errno, SharedMap, SysResult, Sysno};

pub(crate) mod fs;

const AT_FDCWD: u64 = fs::AT_FDCWD as u64;

/// A 64-bit file offset starting at argument `i` (ARM32: an aligned register pair).
fn off64(c: &Ctx, i: usize) -> u64 {
    match c.arch() {
        Arch::Arm64 => c.args[i],
        Arch::Arm32 => {
            let i = (i + 1) & !1;
            fs::pair64(c.args[i], c.args[i + 1])
        }
    }
}

/// The `pos_l, pos_h` offset of `preadv`/`pwritev`.
fn offv(c: &Ctx) -> u64 {
    match c.arch() {
        Arch::Arm64 => c.args[3],
        Arch::Arm32 => fs::pair64(c.args[3], c.args[4]),
    }
}

/// A signed `off_t` argument.
fn soff(c: &Ctx, v: u64) -> u64 {
    match c.arch() {
        Arch::Arm64 => v,
        Arch::Arm32 => v as u32 as i32 as i64 as u64,
    }
}

/// An optional `timespec` timeout argument, in nanoseconds (0 = none).
fn ts_opt(c: &Ctx, at: u64, wide: bool) -> Result<Option<u64>, Errno> {
    if at == 0 {
        return Ok(None);
    }
    sched::read_timespec(c, at, wide).map(Some)
}

/// `Some(result)` if the syscall is implemented, `None` if not.
pub(crate) fn dispatch(c: &mut Ctx, s: Sysno) -> Option<Result<SysResult>> {
    use Sysno::*;
    let a = c.args;
    let r = match s {
        // process and thread lifecycle
        exit_group => return Some(Err(Error::Exit(a[0] as i32))),
        exit => return Some(sched::sys_exit(c, a[0])),
        clone => sched::sys_clone(c, a[0], a[1], a[2], a[3], a[4]),
        fork | vfork => {
            log::warn!("fork is not supported");
            Err(Errno::EAGAIN)
        }
        clone3 => Err(Errno::ENOSYS),
        wait4 | waitid => Err(Errno::ECHILD),

        // identity
        getpid => Ok(c.k.config.pid as u64),
        gettid => Ok(c.k.sched.current as u64),
        getppid => Ok(c.k.config.ppid as u64),
        getuid | geteuid | getuid32 | geteuid32 => Ok(c.k.config.uid as u64),
        getgid | getegid | getgid32 | getegid32 => Ok(c.k.config.gid as u64),
        set_tid_address => sched::sys_set_tid_address(c, a[0]),
        uname => sys_uname(c, a[0]),
        prctl => sys_prctl(c),

        // scheduling
        sched_yield => sched::sys_sched_yield(c),
        sched_getaffinity => sched::sys_sched_getaffinity(c, a[0], a[1], a[2]),
        sched_setaffinity => sched::check_tid(c, a[0]).map(|_| 0),
        sched_getscheduler => sched::check_tid(c, a[0]).map(|_| 0), // SCHED_OTHER
        sched_setscheduler | sched_setparam => sched::check_tid(c, a[0]).map(|_| 0),
        sched_getparam => sched::check_tid(c, a[0]).and_then(|_| {
            c.emu.write_u32(a[1], 0).map_err(fault)?;
            Ok(0)
        }),
        sched_get_priority_min | sched_get_priority_max => match a[0] {
            0 | 3 | 5 => Ok(0), // OTHER, BATCH, IDLE
            1 | 2 => Ok(if s == sched_get_priority_min { 1 } else { 99 }), // FIFO, RR
            _ => Err(Errno::EINVAL),
        },
        getpriority => Ok(20), // nice 0, as the raw syscall reports it
        setpriority => Ok(0),
        set_robust_list => sched::sys_robust_list(c, true),
        get_robust_list => sched::sys_robust_list(c, false),
        membarrier => Ok(if a[0] == 0 { 1 } else { 0 }), // QUERY: MEMBARRIER_CMD_GLOBAL
        rseq => Err(Errno::ENOSYS),
        nanosleep => sched::sys_nanosleep(c, 1, false, a[0], a[1], false),
        clock_nanosleep => sched::sys_nanosleep(c, a[0], a[1] & 1 != 0, a[2], a[3], false),
        clock_nanosleep_time64 => sched::sys_nanosleep(c, a[0], a[1] & 1 != 0, a[2], a[3], true),

        // memory
        mmap => sys_mmap(c, a[0], a[1], a[2], a[3], a[4], a[5]),
        mmap2 => sys_mmap(c, a[0], a[1], a[2], a[3], a[4], a[5] * PAGE_SIZE),
        munmap => sys_munmap(c, a[0], a[1]),
        mprotect => sys_mprotect(c, a[0], a[1], a[2]),
        madvise => sys_madvise(c, a[0], a[1], a[2]),
        mremap => sys_mremap(c, a[0], a[1], a[2], a[3], a[4]),
        msync => sys_msync(c, a[0], a[1], a[2]),
        brk => Ok(sys_brk(c, a[0])),

        // files
        openat => fs::openat(c, a[0], a[1], a[2], a[3]),
        open => fs::openat(c, AT_FDCWD, a[0], a[1], a[2]),
        creat => fs::openat(
            c,
            AT_FDCWD,
            a[0],
            (fs::O_CREAT | fs::O_TRUNC | 1) as u64,
            a[1],
        ),
        close => fs::close(c, a[0]),
        close_range => fs::close_range(c, a[0], a[1], a[2]),
        read => fs::read(c, a[0], a[1], a[2]),
        write => fs::write(c, a[0], a[1], a[2]),
        readv => fs::readv(c, a[0], a[1], a[2], None),
        writev => fs::writev(c, a[0], a[1], a[2], None),
        pread64 => fs::pread(c, a[0], a[1], a[2], off64(c, 3)),
        pwrite64 => fs::pwrite(c, a[0], a[1], a[2], off64(c, 3)),
        preadv => fs::readv(c, a[0], a[1], a[2], Some(offv(c))),
        pwritev => fs::writev(c, a[0], a[1], a[2], Some(offv(c))),
        preadv2 => fs::readv(
            c,
            a[0],
            a[1],
            a[2],
            Some(offv(c)).filter(|&o| o as i64 != -1),
        ),
        pwritev2 => fs::writev(
            c,
            a[0],
            a[1],
            a[2],
            Some(offv(c)).filter(|&o| o as i64 != -1),
        ),
        lseek => fs::lseek(c, a[0], a[1], a[2]),
        _llseek => fs::llseek(c, a[0], a[1], a[2], a[3], a[4]),
        sendfile => fs::sendfile(c, a[0], a[1], a[2], a[3], false),
        sendfile64 => fs::sendfile(c, a[0], a[1], a[2], a[3], true),
        dup => fs::dup(c, a[0]),
        dup2 => fs::dup3(c, a[0], a[1], 0, true),
        dup3 => fs::dup3(c, a[0], a[1], a[2], false),
        fcntl | fcntl64 => fs::fcntl(c, a[0], a[1], a[2]),
        pipe => fs::pipe2(c, a[0], 0),
        pipe2 => fs::pipe2(c, a[0], a[1]),
        ioctl => fs::ioctl(c, a[0], a[1], a[2]),
        flock | fadvise64 | arm_fadvise64_64 | syncfs => fs::check_fd(c, a[0]),
        fsync | fdatasync => fs::fsync(c, a[0]),
        sync => Ok(0),

        // metadata
        fstat if c.arch() == Arch::Arm64 => fs::fstat(c, a[0], a[1]),
        fstat64 => fs::fstat(c, a[0], a[1]),
        newfstatat | fstatat64 => fs::fstatat(c, a[0], a[1], a[2], a[3]),
        stat64 => fs::fstatat(c, AT_FDCWD, a[0], a[1], 0),
        lstat64 => fs::fstatat(c, AT_FDCWD, a[0], a[1], fs::AT_SYMLINK_NOFOLLOW),
        statx => fs::statx(c, a[0], a[1], a[2], a[4]),
        statfs => fs::statfs(c, a[0], a[1], false),
        fstatfs => fs::fstatfs(c, a[0], a[1], false),
        statfs64 => fs::statfs(c, a[0], a[2], true),
        fstatfs64 => fs::fstatfs(c, a[0], a[2], true),
        faccessat => fs::faccessat(c, a[0], a[1], a[2], 0),
        faccessat2 => fs::faccessat(c, a[0], a[1], a[2], a[3]),
        access => fs::faccessat(c, AT_FDCWD, a[0], a[1], 0),
        readlinkat => fs::readlinkat(c, a[0], a[1], a[2], a[3]),
        readlink => fs::readlinkat(c, AT_FDCWD, a[0], a[1], a[2]),
        fchmod => fs::fchmod(c, a[0], a[1]),
        fchmodat | fchmodat2 => fs::fchmodat(c, a[0], a[1], a[2]),
        chmod => fs::fchmodat(c, AT_FDCWD, a[0], a[1]),
        fchown | fchown32 => fs::check_fd(c, a[0]),
        fchownat => fs::fstatat_exists(c, a[0], a[1], a[4]),
        chown | chown32 => fs::fstatat_exists(c, AT_FDCWD, a[0], 0),
        lchown | lchown32 => fs::fstatat_exists(c, AT_FDCWD, a[0], fs::AT_SYMLINK_NOFOLLOW),
        utimensat | utimensat_time64 => match a[1] {
            0 => fs::check_fd(c, a[0]),
            _ => fs::fstatat_exists(c, a[0], a[1], a[3]),
        },
        umask => {
            let old = c.k.umask;
            c.k.umask = a[0] as u32 & 0o777;
            Ok(old as u64)
        }

        // directories and links
        getdents64 => fs::getdents64(c, a[0], a[1], a[2]),
        getcwd => fs::getcwd(c, a[0], a[1]),
        chdir => fs::chdir(c, a[0]),
        fchdir => fs::fchdir(c, a[0]),
        mkdirat => fs::mkdirat(c, a[0], a[1], a[2]),
        mkdir => fs::mkdirat(c, AT_FDCWD, a[0], a[1]),
        unlinkat => fs::unlinkat(c, a[0], a[1], a[2]),
        unlink => fs::unlinkat(c, AT_FDCWD, a[0], 0),
        rmdir => fs::unlinkat(c, AT_FDCWD, a[0], fs::AT_REMOVEDIR),
        renameat => fs::renameat(c, a[0], a[1], a[2], a[3], 0),
        renameat2 => fs::renameat(c, a[0], a[1], a[2], a[3], a[4]),
        rename => fs::renameat(c, AT_FDCWD, a[0], AT_FDCWD, a[1], 0),
        symlinkat => fs::symlinkat(c, a[0], a[1], a[2]),
        symlink => fs::symlinkat(c, a[0], AT_FDCWD, a[1]),
        linkat => fs::linkat(c, a[0], a[1], a[2], a[3]),
        link => fs::linkat(c, AT_FDCWD, a[0], AT_FDCWD, a[1]),
        truncate => fs::truncate(c, a[0], soff(c, a[1])),
        truncate64 => fs::truncate(c, a[0], fs::pair64(a[2], a[3])),
        ftruncate => fs::ftruncate(c, a[0], soff(c, a[1])),
        ftruncate64 => fs::ftruncate(c, a[0], fs::pair64(a[2], a[3])),

        // readiness and multiplexing
        poll => io::sys_poll(c, a[0], a[1], io::ms_timeout(a[2]), 0, io::TimeLeft::None),
        ppoll | ppoll_time64 => {
            let wide = s == ppoll_time64;
            let left = io::TimeLeft::Timespec(a[2], wide);
            ts_opt(c, a[2], wide).and_then(|t| io::sys_poll(c, a[0], a[1], t, a[3], left))
        }
        _newselect => {
            let t = if a[4] == 0 {
                Ok(None)
            } else {
                io::read_timeval(c, a[4]).map(Some)
            };
            let left = io::TimeLeft::Timeval(a[4]);
            t.and_then(|t| io::sys_select(c, a[0], [a[1], a[2], a[3]], t, 0, left))
        }
        pselect6 | pselect6_time64 => {
            let wide = s == pselect6_time64;
            ts_opt(c, a[4], wide).and_then(|t| {
                let m = io::pselect_sigmask(c, a[5])?;
                let left = io::TimeLeft::Timespec(a[4], wide);
                io::sys_select(c, a[0], [a[1], a[2], a[3]], t, m, left)
            })
        }
        epoll_create => match fs::int(a[0]) {
            n if n <= 0 => Err(Errno::EINVAL),
            _ => io::sys_epoll_create(c, 0),
        },
        epoll_create1 => io::sys_epoll_create(c, a[0]),
        epoll_ctl => io::sys_epoll_ctl(c, a[0], a[1], a[2], a[3]),
        epoll_wait => io::sys_epoll_wait(c, a[0], a[1], a[2], io::ms_timeout(a[3]), 0),
        epoll_pwait => io::sys_epoll_wait(c, a[0], a[1], a[2], io::ms_timeout(a[3]), a[4]),
        epoll_pwait2 => {
            ts_opt(c, a[3], true).and_then(|t| io::sys_epoll_wait(c, a[0], a[1], a[2], t, a[4]))
        }
        eventfd => io::sys_eventfd(c, a[0], 0),
        eventfd2 => io::sys_eventfd(c, a[0], a[1]),
        timerfd_create => io::sys_timerfd_create(c, a[0], a[1]),
        timerfd_settime => io::sys_timerfd_settime(c, a[0], a[1], a[2], a[3], false),
        timerfd_settime64 => io::sys_timerfd_settime(c, a[0], a[1], a[2], a[3], true),
        timerfd_gettime => io::sys_timerfd_gettime(c, a[0], a[1], false),
        timerfd_gettime64 => io::sys_timerfd_gettime(c, a[0], a[1], true),
        signalfd => io::sys_signalfd(c, a[0], a[1], a[2], 0),
        signalfd4 => io::sys_signalfd(c, a[0], a[1], a[2], a[3]),

        // sockets
        socket => net::sys_socket(c, a[0], a[1], a[2]),
        socketpair => net::sys_socketpair(c, a[0], a[1], a[2], a[3]),
        bind => net::sys_bind(c, a[0], a[1], a[2]),
        listen => net::sys_listen(c, a[0], a[1]),
        accept => net::sys_accept(c, a[0], a[1], a[2], 0),
        accept4 => net::sys_accept(c, a[0], a[1], a[2], a[3]),
        connect => net::sys_connect(c, a[0], a[1], a[2]),
        getsockname => net::sys_getname(c, a[0], a[1], a[2], false),
        getpeername => net::sys_getname(c, a[0], a[1], a[2], true),
        sendto => net::sys_sendto(c, a[0], a[1], a[2], a[3], a[4], a[5]),
        send => net::sys_sendto(c, a[0], a[1], a[2], a[3], 0, 0),
        recvfrom => net::sys_recvfrom(c, a[0], a[1], a[2], a[3], a[4], a[5]),
        recv => net::sys_recvfrom(c, a[0], a[1], a[2], a[3], 0, 0),
        sendmsg => net::sys_sendmsg(c, a[0], a[1], a[2]),
        recvmsg => net::sys_recvmsg(c, a[0], a[1], a[2]),
        sendmmsg => net::sys_mmsg(c, a[0], a[1], a[2], a[3], false),
        recvmmsg | recvmmsg_time64 => net::sys_mmsg(c, a[0], a[1], a[2], a[3], true),
        shutdown => net::sys_shutdown(c, a[0], a[1]),
        setsockopt => net::sys_setsockopt(c, a[0], a[1], a[2], a[3], a[4]),
        getsockopt => net::sys_getsockopt(c, a[0], a[1], a[2], a[3], a[4]),

        // time and randomness
        clock_gettime => sys_clock_gettime(c, a[0], a[1], false),
        clock_gettime64 => sys_clock_gettime(c, a[0], a[1], true),
        gettimeofday => sys_gettimeofday(c, a[0]),
        getrandom => sys_getrandom(c, a[0], a[1]),

        // signals
        rt_sigaction => signal::sys_rt_sigaction(c, a[0], a[1], a[2], a[3]),
        sigaction => signal::sys_sigaction(c, a[0], a[1], a[2]),
        rt_sigprocmask => signal::sys_rt_sigprocmask(c, a[0], a[1], a[2]),
        rt_sigpending => signal::sys_rt_sigpending(c, a[0]),
        rt_sigsuspend => signal::sys_rt_sigsuspend(c, a[0]),
        rt_sigtimedwait => signal::sys_rt_sigtimedwait(c, a[0], a[1], a[2], false),
        rt_sigtimedwait_time64 => signal::sys_rt_sigtimedwait(c, a[0], a[1], a[2], true),
        rt_sigreturn => return Some(signal::sys_sigreturn(c, true)),
        sigreturn => return Some(signal::sys_sigreturn(c, false)),
        sigaltstack => signal::sys_sigaltstack(c, a[0], a[1]),
        kill => return Some(signal::sys_kill(c, a[0], a[1])),
        tgkill => return Some(signal::sys_tgkill(c, Some(a[0]), a[1], a[2])),
        tkill => return Some(signal::sys_tgkill(c, None, a[0], a[1])),
        rt_sigqueueinfo => return Some(signal::sys_sigqueueinfo(c, a[0], None, a[1], a[2])),
        rt_tgsigqueueinfo => {
            return Some(signal::sys_sigqueueinfo(c, a[0], Some(a[1]), a[2], a[3]))
        }
        setitimer => signal::sys_setitimer(c, a[0], a[1], a[2]),
        getitimer => signal::sys_getitimer(c, a[0], a[1]),

        // threads
        futex => sched::sys_futex(c, false),
        futex_time64 => sched::sys_futex(c, true),

        // ARM private
        arm_set_tls => c
            .emu
            .set_reg(Reg::Tls, a[0])
            .map(|_| 0)
            .map_err(|_| Errno::EINVAL),
        arm_cacheflush => {
            let (start, end) = (a[0], a[1]);
            if end > start {
                let _ = c.emu.backend_mut().invalidate_code(start, end - start);
            }
            Ok(0)
        }
        _ => return None,
    };
    Some(Ok(r))
}

fn fault<T>(_: T) -> Errno {
    Errno::EFAULT
}

// ----------------------------------------------------------------- identity

fn sys_uname(c: &mut Ctx, buf: u64) -> SysResult {
    let machine = match c.arch() {
        Arch::Arm64 => "aarch64",
        Arch::Arm32 => "armv7l",
    };
    let fields = [
        "Linux",
        c.k.config.hostname.as_str(),
        c.k.config.kernel_release.as_str(),
        "#1 SMP PREEMPT",
        machine,
        "localdomain",
    ];
    let mut out = vec![0u8; 65 * 6];
    for (i, f) in fields.iter().enumerate() {
        let b = f.as_bytes();
        let n = b.len().min(64);
        out[i * 65..i * 65 + n].copy_from_slice(&b[..n]);
    }
    c.emu.write_bytes(buf, &out).map_err(fault)?;
    Ok(0)
}

const PR_SET_NAME: u64 = 15;
const PR_GET_NAME: u64 = 16;
const PR_SET_DUMPABLE: u64 = 4;
const PR_GET_DUMPABLE: u64 = 3;
const PR_SET_VMA: u64 = 0x5356_4d41;
const PR_SET_VMA_ANON_NAME: u64 = 0;

fn sys_prctl(c: &mut Ctx) -> SysResult {
    let a = c.args;
    match a[0] {
        PR_SET_NAME => {
            let name = c.emu.read_cstr(a[1], 15).map_err(fault)?;
            c.k.sched.cur_mut().name = String::from_utf8_lossy(&name).into_owned();
            Ok(0)
        }
        PR_GET_NAME => {
            let mut name = c.k.sched.cur().name.clone().into_bytes();
            name.truncate(15);
            c.emu.write_cstr(a[1], &name).map_err(fault)?;
            Ok(0)
        }
        PR_SET_DUMPABLE => Ok(0),
        PR_GET_DUMPABLE => Ok(1),
        PR_SET_VMA if a[1] == PR_SET_VMA_ANON_NAME => {
            let name = if a[4] == 0 {
                String::new()
            } else {
                let n = c.emu.read_cstr(a[4], 80).map_err(fault)?;
                format!("[anon:{}]", String::from_utf8_lossy(&n))
            };
            c.emu.rename_region(a[2], page_ceil(a[3]), &name);
            Ok(0)
        }
        _ => Err(Errno::EINVAL),
    }
}

// ------------------------------------------------------------------- memory

const PROT_WRITE: u64 = 2;
const MAP_SHARED: u64 = 1;
const MAP_PRIVATE: u64 = 2;
const MAP_SHARED_VALIDATE: u64 = 3;
const MAP_TYPE: u64 = 0xf;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
const MADV_DONTNEED: u64 = 4;

#[allow(clippy::too_many_arguments)]
fn sys_mmap(
    c: &mut Ctx,
    addr: u64,
    len: u64,
    prot: u64,
    flags: u64,
    fd: u64,
    off: u64,
) -> SysResult {
    if len == 0 || page_ceil(len) < len {
        return Err(Errno::EINVAL);
    }
    let map_type = flags & MAP_TYPE;
    if map_type != MAP_SHARED && map_type != MAP_PRIVATE && map_type != MAP_SHARED_VALIDATE {
        return Err(Errno::EINVAL);
    }
    let shared = map_type != MAP_PRIVATE;
    let source = if flags & MAP_ANONYMOUS == 0 {
        if off % PAGE_SIZE != 0 {
            return Err(Errno::EINVAL);
        }
        let (path, data, writable) = fs::mmap_source(c, fd)?;
        if shared && prot & PROT_WRITE != 0 && !writable {
            return Err(Errno::EACCES);
        }
        data.map(|d| (path, d))
    } else {
        None
    };
    let noreplace = flags & MAP_FIXED_NOREPLACE != 0;
    let fixed = flags & MAP_FIXED != 0 || noreplace;
    if fixed && addr % PAGE_SIZE != 0 {
        return Err(Errno::EINVAL);
    }
    if noreplace && !c.emu.memory().is_free(addr, page_ceil(len)) {
        return Err(Errno::EEXIST);
    }
    let perm = Perm::from_prot(prot);
    if fixed {
        // The old mapping goes away: flush shared file pages first.
        writeback(c, addr, page_ceil(len), true);
    }
    let Some((path, data)) = source else {
        return c
            .emu
            .mmap(addr, len, perm, "", fixed)
            .map_err(|_| Errno::ENOMEM);
    };
    let start = c
        .emu
        .mmap(addr, len, perm | Perm::WRITE, &path, fixed)
        .map_err(|_| Errno::ENOMEM)?;
    {
        let d = data.borrow();
        let from = (off as usize).min(d.data.len());
        let to = from.saturating_add(len as usize).min(d.data.len());
        c.emu.write_bytes(start, &d.data[from..to]).map_err(fault)?;
    }
    if !perm.contains(Perm::WRITE) {
        c.emu
            .protect(start, page_ceil(len), perm)
            .map_err(|_| Errno::ENOMEM)?;
    }
    if shared && prot & PROT_WRITE != 0 {
        c.k.shared_maps.push(SharedMap {
            start,
            len: page_ceil(len),
            offset: off,
            file: data,
        });
    }
    Ok(start)
}

/// Copy guest pages of shared writable file mappings in `[addr, addr+len)` back
/// to their files. With `drop`, forget that part of the mappings.
fn writeback(c: &mut Ctx, addr: u64, len: u64, drop: bool) {
    let end = addr.saturating_add(len);
    let mut keep = Vec::new();
    for m in std::mem::take(&mut c.k.shared_maps) {
        let (ms, me) = (m.start, m.start + m.len);
        let (s, e) = (ms.max(addr), me.min(end));
        if s >= e {
            keep.push(m);
            continue;
        }
        if let Ok(bytes) = c.emu.read_bytes(s, (e - s) as usize) {
            let mut f = m.file.borrow_mut();
            let at = (m.offset + (s - ms)) as usize;
            // Shared mappings never grow the file.
            let n = bytes.len().min(f.data.len().saturating_sub(at));
            if n > 0 {
                f.data[at..at + n].copy_from_slice(&bytes[..n]);
                f.dirty = true;
            }
        }
        if !drop {
            keep.push(m);
            continue;
        }
        if ms < s {
            keep.push(SharedMap {
                start: ms,
                len: s - ms,
                offset: m.offset,
                file: m.file.clone(),
            });
        }
        if e < me {
            keep.push(SharedMap {
                start: e,
                len: me - e,
                offset: m.offset + (e - ms),
                file: m.file.clone(),
            });
        }
    }
    c.k.shared_maps = keep;
}

fn sys_munmap(c: &mut Ctx, addr: u64, len: u64) -> SysResult {
    if addr % PAGE_SIZE != 0 || len == 0 {
        return Err(Errno::EINVAL);
    }
    writeback(c, addr, page_ceil(len), true);
    c.emu.unmap(addr, len).map(|_| 0).map_err(|_| Errno::EINVAL)
}

fn sys_msync(c: &mut Ctx, addr: u64, len: u64, flags: u64) -> SysResult {
    const MS_ASYNC: u64 = 1;
    const MS_INVALIDATE: u64 = 2;
    const MS_SYNC: u64 = 4;
    if addr % PAGE_SIZE != 0 || flags & !(MS_ASYNC | MS_INVALIDATE | MS_SYNC) != 0 {
        return Err(Errno::EINVAL);
    }
    if flags & MS_ASYNC != 0 && flags & MS_SYNC != 0 {
        return Err(Errno::EINVAL);
    }
    let len = page_ceil(len);
    if len > 0 && !c.emu.memory().is_mapped(addr, len) {
        return Err(Errno::ENOMEM);
    }
    writeback(c, addr, len, false);
    for m in &c.k.shared_maps {
        if m.start < addr + len && addr < m.start + m.len {
            m.file.borrow_mut().sync();
        }
    }
    Ok(0)
}

fn sys_mremap(
    c: &mut Ctx,
    old: u64,
    old_len: u64,
    new_len: u64,
    flags: u64,
    new_addr: u64,
) -> SysResult {
    const MREMAP_MAYMOVE: u64 = 1;
    const MREMAP_FIXED: u64 = 2;
    if old % PAGE_SIZE != 0 || new_len == 0 || flags & !(MREMAP_MAYMOVE | MREMAP_FIXED | 4) != 0 {
        return Err(Errno::EINVAL);
    }
    if flags & MREMAP_FIXED != 0 && flags & MREMAP_MAYMOVE == 0 {
        return Err(Errno::EINVAL);
    }
    let (old_len, new_len) = (page_ceil(old_len), page_ceil(new_len));
    let Some(region) = c.emu.region(old).cloned() else {
        return Err(Errno::EFAULT);
    };
    if old_len == 0 || !c.emu.memory().is_mapped(old, old_len) {
        return Err(Errno::EFAULT);
    }
    if flags & MREMAP_FIXED == 0 {
        if new_len <= old_len {
            if new_len < old_len {
                writeback(c, old + new_len, old_len - new_len, true);
                c.emu
                    .unmap(old + new_len, old_len - new_len)
                    .map_err(|_| Errno::EINVAL)?;
            }
            return Ok(old);
        }
        let tail = old + old_len;
        if c.emu.memory().is_free(tail, new_len - old_len)
            && c.emu
                .map_fixed(tail, new_len - old_len, region.perm, &region.name)
                .is_ok()
        {
            return Ok(old);
        }
        if flags & MREMAP_MAYMOVE == 0 {
            return Err(Errno::ENOMEM);
        }
    }
    let fixed = flags & MREMAP_FIXED != 0;
    if fixed
        && (new_addr % PAGE_SIZE != 0 || (new_addr < old + old_len && old < new_addr + new_len))
    {
        return Err(Errno::EINVAL);
    }
    let keep = old_len.min(new_len);
    let bytes = c.emu.read_bytes(old, keep as usize).map_err(fault)?;
    if fixed {
        writeback(c, new_addr, new_len, true);
    }
    let dst = c
        .emu
        .mmap(new_addr, new_len, Perm::RW, &region.name, fixed)
        .map_err(|_| Errno::ENOMEM)?;
    c.emu.write_bytes(dst, &bytes).map_err(fault)?;
    if region.perm != Perm::RW {
        c.emu
            .protect(dst, new_len, region.perm)
            .map_err(|_| Errno::ENOMEM)?;
    }
    // Shared file mappings follow the pages.
    for m in c.k.shared_maps.iter_mut() {
        if m.start >= old && m.start < old + keep {
            m.start = dst + (m.start - old);
            m.len = m.len.min(dst + keep - m.start);
        }
    }
    c.emu.unmap(old, old_len).map_err(|_| Errno::EINVAL)?;
    Ok(dst)
}

fn sys_mprotect(c: &mut Ctx, addr: u64, len: u64, prot: u64) -> SysResult {
    if addr % PAGE_SIZE != 0 {
        return Err(Errno::EINVAL);
    }
    if len == 0 {
        return Ok(0);
    }
    c.emu
        .protect(addr, len, Perm::from_prot(prot))
        .map(|_| 0)
        .map_err(|_| Errno::ENOMEM)
}

fn sys_madvise(c: &mut Ctx, addr: u64, len: u64, advice: u64) -> SysResult {
    if addr % PAGE_SIZE != 0 {
        return Err(Errno::EINVAL);
    }
    if advice == MADV_DONTNEED && len > 0 {
        // Private anonymous pages read back as zero after MADV_DONTNEED.
        let len = page_ceil(len);
        if !c.emu.memory().is_mapped(addr, len) {
            return Err(Errno::ENOMEM);
        }
        let zeros = vec![0u8; len as usize];
        c.emu.write_bytes(addr, &zeros).map_err(fault)?;
    }
    Ok(0)
}

/// Base of the `brk` heap.
const BRK_BASE: u64 = 0x1000_0000;
/// Maximum `brk` heap size.
const BRK_MAX: u64 = 0x1000_0000;

fn sys_brk(c: &mut Ctx, want: u64) -> u64 {
    let (base, cur) = *c.k.brk.get_or_insert((BRK_BASE, BRK_BASE));
    if want < base || want > base + BRK_MAX {
        return cur;
    }
    let (old_end, new_end) = (page_ceil(cur), page_ceil(want));
    if new_end > old_end {
        if !c.emu.memory().is_free(old_end, new_end - old_end)
            || c.emu
                .map_fixed(old_end, new_end - old_end, Perm::RW, "[heap]")
                .is_err()
        {
            return cur;
        }
    } else if new_end < old_end && c.emu.unmap(new_end, old_end - new_end).is_err() {
        return cur;
    }
    c.k.brk = Some((base, want));
    want
}

// ---------------------------------------------------------------------- I/O

/// Capture output written to the standard streams.
fn emit(c: &mut Ctx, fd: u64, data: &[u8]) -> SysResult {
    match fd {
        1 => {
            if c.k.config.echo_output {
                use std::io::Write;
                let _ = std::io::stdout().write_all(data);
            }
            c.k.stdout.extend_from_slice(data);
        }
        2 => {
            if c.k.config.echo_output {
                use std::io::Write;
                let _ = std::io::stderr().write_all(data);
            }
            c.k.stderr.extend_from_slice(data);
        }
        _ => return Err(Errno::EBADF),
    }
    Ok(data.len() as u64)
}

// --------------------------------------------------------------------- time

fn now(c: &Ctx, clock: u64) -> std::result::Result<(u64, u64), Errno> {
    let ns = match clock {
        // REALTIME, REALTIME_COARSE, TAI
        0 | 5 | 11 => sched::real_ns(c.k),
        // MONOTONIC, MONOTONIC_RAW, MONOTONIC_COARSE, BOOTTIME (with virtual time)
        1 | 4 | 6 | 7 => sched::mono_ns(c.k),
        // PROCESS/THREAD_CPUTIME: real time only
        2 | 3 => c.k.started.elapsed().as_nanos() as u64,
        _ => return Err(Errno::EINVAL),
    };
    Ok((ns / 1_000_000_000, ns % 1_000_000_000))
}

fn write_pair(
    c: &mut Ctx,
    addr: u64,
    a: u64,
    b: u64,
    wide: bool,
) -> std::result::Result<(), Errno> {
    if wide || c.arch() == Arch::Arm64 {
        c.emu.write_u64(addr, a).map_err(fault)?;
        c.emu.write_u64(addr + 8, b).map_err(fault)
    } else {
        c.emu.write_u32(addr, a as u32).map_err(fault)?;
        c.emu.write_u32(addr + 4, b as u32).map_err(fault)
    }
}

fn sys_clock_gettime(c: &mut Ctx, clock: u64, ts: u64, wide: bool) -> SysResult {
    let (s, ns) = now(c, clock)?;
    write_pair(c, ts, s, ns, wide)?;
    Ok(0)
}

fn sys_gettimeofday(c: &mut Ctx, tv: u64) -> SysResult {
    if tv != 0 {
        let (s, ns) = now(c, 0)?;
        write_pair(c, tv, s, ns / 1000, false)?;
    }
    Ok(0)
}

/// Deterministic random bytes (xorshift64*), so runs are reproducible.
fn random_bytes(k: &mut crate::Kernel, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        let mut x = k.rng;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        k.rng = x;
        out.extend_from_slice(&x.wrapping_mul(0x2545_f491_4f6c_dd1d).to_le_bytes());
    }
    out.truncate(len);
    out
}

fn sys_getrandom(c: &mut Ctx, buf: u64, len: u64) -> SysResult {
    let out = random_bytes(c.k, len.min(0x200_0000) as usize);
    c.emu.write_bytes(buf, &out).map_err(fault)?;
    Ok(out.len() as u64)
}
