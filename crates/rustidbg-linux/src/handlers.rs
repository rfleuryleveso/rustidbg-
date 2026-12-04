//! Syscall implementations.
//!
//! Each handler returns a [`SysResult`]. Guest memory faults become `EFAULT`,
//! as in the kernel. Only process exit is a fatal [`Error`].

use rustidbg_core::{page_ceil, Arch, Error, Perm, Reg, Result, PAGE_SIZE};

use crate::{Ctx, Errno, SysResult, Sysno};

/// `Some(result)` if the syscall is implemented, `None` if not.
pub(crate) fn dispatch(c: &mut Ctx, s: Sysno) -> Option<Result<SysResult>> {
    use Sysno::*;
    let a = c.args;
    let r = match s {
        // process lifecycle
        exit | exit_group => return Some(Err(Error::Exit(a[0] as i32))),

        // identity
        getpid => Ok(c.k.config.pid as u64),
        gettid => Ok(c.k.config.pid as u64),
        getppid => Ok(c.k.config.ppid as u64),
        getuid | geteuid | getuid32 | geteuid32 => Ok(c.k.config.uid as u64),
        getgid | getegid | getgid32 | getegid32 => Ok(c.k.config.gid as u64),
        set_tid_address => {
            c.k.clear_child_tid = a[0];
            Ok(c.k.config.pid as u64)
        }
        uname => sys_uname(c, a[0]),
        prctl => sys_prctl(c),
        sched_yield => Ok(0),

        // memory
        mmap => sys_mmap(c, a[0], a[1], a[2], a[3], a[4], a[5]),
        mmap2 => sys_mmap(c, a[0], a[1], a[2], a[3], a[4], a[5] * PAGE_SIZE),
        munmap => sys_munmap(c, a[0], a[1]),
        mprotect => sys_mprotect(c, a[0], a[1], a[2]),
        madvise => sys_madvise(c, a[0], a[1], a[2]),
        brk => Ok(sys_brk(c, a[0])),

        // I/O on the standard streams (the VFS comes in milestone 3)
        write => sys_write(c, a[0], a[1], a[2]),
        writev => sys_writev(c, a[0], a[1], a[2]),
        read => match a[0] {
            0 => Ok(0),
            _ => Err(Errno::EBADF),
        },
        close => match a[0] {
            0..=2 => Ok(0),
            _ => Err(Errno::EBADF),
        },
        ioctl => Err(Errno::ENOTTY),

        // time and randomness
        clock_gettime => sys_clock_gettime(c, a[0], a[1], false),
        clock_gettime64 => sys_clock_gettime(c, a[0], a[1], true),
        gettimeofday => sys_gettimeofday(c, a[0]),
        getrandom => sys_getrandom(c, a[0], a[1]),

        // signals: recorded only (delivery comes in milestone 5)
        rt_sigaction => sys_rt_sigaction(c, a[0], a[1], a[2], a[3]),
        rt_sigprocmask => sys_rt_sigprocmask(c, a[0], a[1], a[2]),
        sigaltstack => Ok(0),

        // threads: single-threaded futex semantics (milestone 5 adds a scheduler)
        futex => sys_futex(c, a[0], a[1], a[2]),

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
            c.k.thread_name = String::from_utf8_lossy(&name).into_owned();
            Ok(0)
        }
        PR_GET_NAME => {
            let mut name = c.k.thread_name.clone().into_bytes();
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

const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
const MADV_DONTNEED: u64 = 4;

fn sys_mmap(
    c: &mut Ctx,
    addr: u64,
    len: u64,
    prot: u64,
    flags: u64,
    fd: u64,
    off: u64,
) -> SysResult {
    let _ = off;
    if len == 0 || page_ceil(len) < len {
        return Err(Errno::EINVAL);
    }
    if flags & MAP_ANONYMOUS == 0 {
        let fd = fd as i32;
        log::warn!("file-backed mmap of fd {fd} is not supported yet");
        return Err(if fd < 0 { Errno::EBADF } else { Errno::ENODEV });
    }
    let fixed = flags & MAP_FIXED != 0;
    if flags & MAP_FIXED_NOREPLACE != 0 && !c.emu.memory().is_free(addr, page_ceil(len)) {
        return Err(Errno::EEXIST);
    }
    if (fixed || flags & MAP_FIXED_NOREPLACE != 0) && addr % PAGE_SIZE != 0 {
        return Err(Errno::EINVAL);
    }
    let fixed = fixed || flags & MAP_FIXED_NOREPLACE != 0;
    c.emu
        .mmap(addr, len, Perm::from_prot(prot), "", fixed)
        .map_err(|_| Errno::ENOMEM)
}

fn sys_munmap(c: &mut Ctx, addr: u64, len: u64) -> SysResult {
    if addr % PAGE_SIZE != 0 || len == 0 {
        return Err(Errno::EINVAL);
    }
    c.emu.unmap(addr, len).map(|_| 0).map_err(|_| Errno::EINVAL)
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

fn sys_write(c: &mut Ctx, fd: u64, buf: u64, len: u64) -> SysResult {
    let data = c.emu.read_bytes(buf, len as usize).map_err(fault)?;
    emit(c, fd, &data)
}

fn sys_writev(c: &mut Ctx, fd: u64, iov: u64, cnt: u64) -> SysResult {
    if cnt > 1024 {
        return Err(Errno::EINVAL);
    }
    let w = c.emu.ptr_size();
    let mut data = Vec::new();
    for i in 0..cnt {
        let base = c.emu.read_ptr(iov + i * 2 * w).map_err(fault)?;
        let len = c.emu.read_ptr(iov + i * 2 * w + w).map_err(fault)?;
        data.extend(c.emu.read_bytes(base, len as usize).map_err(fault)?);
    }
    emit(c, fd, &data)
}

// --------------------------------------------------------------------- time

fn now(c: &Ctx, clock: u64) -> std::result::Result<(u64, u64), Errno> {
    let d = match clock {
        // REALTIME, REALTIME_COARSE, TAI
        0 | 5 | 11 => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default(),
        // MONOTONIC, PROCESS/THREAD_CPUTIME, MONOTONIC_RAW, MONOTONIC_COARSE, BOOTTIME
        1 | 2 | 3 | 4 | 6 | 7 => c.k.started.elapsed() + std::time::Duration::from_secs(3600),
        _ => return Err(Errno::EINVAL),
    };
    Ok((d.as_secs(), d.subsec_nanos() as u64))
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

fn sys_getrandom(c: &mut Ctx, buf: u64, len: u64) -> SysResult {
    let len = len.min(0x200_0000);
    let mut out = Vec::with_capacity(len as usize);
    while (out.len() as u64) < len {
        // xorshift64*: deterministic, so runs are reproducible.
        let mut x = c.k.rng;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        c.k.rng = x;
        out.extend_from_slice(&x.wrapping_mul(0x2545_f491_4f6c_dd1d).to_le_bytes());
    }
    out.truncate(len as usize);
    c.emu.write_bytes(buf, &out).map_err(fault)?;
    Ok(len)
}

// ------------------------------------------------------------------ signals

fn sys_rt_sigaction(c: &mut Ctx, sig: u64, act: u64, oact: u64, setsize: u64) -> SysResult {
    let sig = sig as u32;
    if sig == 0 || sig > 64 || setsize != 8 || sig == 9 || sig == 19 {
        return Err(Errno::EINVAL);
    }
    // struct sigaction is 4 words on both ABIs (handler, flags, restorer, mask),
    // with a 64-bit mask on ARM32 (kernel layout: handler, flags, restorer, mask[2]).
    let size = match c.arch() {
        Arch::Arm64 => 32,
        Arch::Arm32 => 20,
    };
    if oact != 0 {
        let old =
            c.k.sigactions
                .get(&sig)
                .cloned()
                .unwrap_or_else(|| vec![0; size]);
        c.emu.write_bytes(oact, &old).map_err(fault)?;
    }
    if act != 0 {
        let new = c.emu.read_bytes(act, size).map_err(fault)?;
        c.k.sigactions.insert(sig, new);
    }
    Ok(0)
}

fn sys_rt_sigprocmask(c: &mut Ctx, how: u64, set: u64, oset: u64) -> SysResult {
    let old = c.k.sigmask;
    if set != 0 {
        let v = c.emu.read_u64(set).map_err(fault)?;
        c.k.sigmask = match how {
            0 => old | v,  // SIG_BLOCK
            1 => old & !v, // SIG_UNBLOCK
            2 => v,        // SIG_SETMASK
            _ => return Err(Errno::EINVAL),
        };
        // SIGKILL and SIGSTOP cannot be blocked.
        c.k.sigmask &= !((1 << 8) | (1 << 18));
    }
    if oset != 0 {
        c.emu.write_u64(oset, old).map_err(fault)?;
    }
    Ok(0)
}

// ------------------------------------------------------------------- futex

const FUTEX_WAIT: u64 = 0;
const FUTEX_WAKE: u64 = 1;
const FUTEX_WAIT_BITSET: u64 = 9;
const FUTEX_WAKE_BITSET: u64 = 10;

fn sys_futex(c: &mut Ctx, uaddr: u64, op: u64, val: u64) -> SysResult {
    let cmd = op & 0x7f;
    match cmd {
        FUTEX_WAIT | FUTEX_WAIT_BITSET => {
            let cur = c.emu.read_u32(uaddr).map_err(fault)?;
            if cur != val as u32 {
                return Err(Errno::EAGAIN);
            }
            // With a single thread nobody can wake us: report a timeout
            // instead of hanging forever.
            log::warn!("futex wait on {uaddr:#x} with no other thread: returning ETIMEDOUT");
            Err(Errno::ETIMEDOUT)
        }
        FUTEX_WAKE | FUTEX_WAKE_BITSET => Ok(0),
        _ => Err(Errno::ENOSYS),
    }
}
