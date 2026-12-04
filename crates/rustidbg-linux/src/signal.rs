//! Signals: actions, per-thread masks and pending sets, handler frames.
//!
//! A signal is delivered when a syscall returns, when a thread is switched
//! in, and synchronously when the CPU faults. Delivery to a handler works as
//! in the kernel:
//!
//! - the complete CPU state is saved on the host side;
//! - a `siginfo_t` and a `ucontext_t` with the kernel's `mcontext` layout are
//!   written to the guest stack, or to the alternate stack with `SA_ONSTACK`;
//! - the handler runs with `(sig, &info, &uc)` and returns to `sa_restorer`,
//!   or to a `[sigpage]` stub, which calls `rt_sigreturn`.
//!
//! `rt_sigreturn` restores the saved state, then applies the integer
//! registers, `sp`, `pc` and flags from the guest `mcontext`, so a handler
//! can change where execution resumes. Handlers that leave with `siglongjmp`
//! never return; their saved states are dropped when the stack unwinds past
//! them.

use rustidbg_core::arch::CPSR_T;
use rustidbg_core::{Arch, CpuContext, Emulator, Error, Fault, Perm, Reg, Result};

use crate::sched::{self, State, Wait};
use crate::{Ctx, Errno, Kernel, SysResult};

pub const SIGHUP: u32 = 1;
pub const SIGILL: u32 = 4;
pub const SIGTRAP: u32 = 5;
pub const SIGBUS: u32 = 7;
pub const SIGKILL: u32 = 9;
pub const SIGSEGV: u32 = 11;
pub const SIGPIPE: u32 = 13;
pub const SIGALRM: u32 = 14;
pub const SIGCHLD: u32 = 17;
pub const SIGCONT: u32 = 18;
pub const SIGSTOP: u32 = 19;
pub const SIGURG: u32 = 23;
pub const SIGWINCH: u32 = 28;

pub(crate) const SA_SIGINFO: u64 = 4;
pub(crate) const SA_RESTART: u64 = 0x1000_0000;
pub(crate) const SA_RESTORER: u64 = 0x0400_0000;
pub(crate) const SA_ONSTACK: u64 = 0x0800_0000;
pub(crate) const SA_NODEFER: u64 = 0x4000_0000;
pub(crate) const SA_RESETHAND: u64 = 0x8000_0000;

pub(crate) const SS_ONSTACK: u32 = 1;
pub(crate) const SS_DISABLE: u32 = 2;

const SIG_DFL: u64 = 0;
const SIG_IGN: u64 = 1;

const SI_USER: i32 = 0;
const SI_TIMER: i32 = -2;
const SI_TKILL: i32 = -6;

/// Signals that cannot be blocked or caught.
const UNBLOCKABLE: u64 = bit(SIGKILL) | bit(SIGSTOP);

/// Address of the `[sigpage]` (ARM32: `[vectors]`) with the return and idle stubs.
pub(crate) const SIGPAGE: u64 = 0xffff_0000;
/// `rt_sigreturn` stub.
const SIGPAGE_RT_RETURN: u64 = SIGPAGE;
/// `sigreturn` stub (ARM32 handlers without `SA_SIGINFO`).
const SIGPAGE_RETURN: u64 = SIGPAGE + 8;
/// `sched_yield; ret`: the idle pseudo-thread's code.
pub(crate) const SIGPAGE_IDLE: u64 = SIGPAGE + 0x10;

/// Bit of `sig` in a signal set.
pub const fn bit(sig: u32) -> u64 {
    1 << (sig - 1)
}

/// A signal action (`struct sigaction`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SigAction {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
}

/// What a signal carries (`siginfo_t`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SigInfo {
    pub signo: u32,
    pub code: i32,
    pub pid: u32,
    pub uid: u32,
    /// Fault address (`SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGTRAP`).
    pub addr: u64,
    /// `si_value` (`sigqueue`).
    pub value: u64,
}

impl SigInfo {
    pub(crate) fn timer() -> Self {
        Self {
            signo: SIGALRM,
            code: SI_TIMER,
            ..Self::default()
        }
    }

    fn is_fault(&self) -> bool {
        self.code > 0 && matches!(self.signo, SIGILL | SIGTRAP | SIGBUS | SIGSEGV | 8)
    }

    /// The 128-byte `siginfo_t`.
    fn bytes(&self, arch: Arch) -> Vec<u8> {
        let mut b = vec![0u8; 128];
        b[0..4].copy_from_slice(&self.signo.to_le_bytes());
        b[8..12].copy_from_slice(&self.code.to_le_bytes());
        // The union follows the three ints, aligned to a pointer.
        let u = match arch {
            Arch::Arm64 => 16,
            Arch::Arm32 => 12,
        };
        if self.is_fault() {
            b[u..u + 8].copy_from_slice(&self.addr.to_le_bytes());
            if arch == Arch::Arm32 {
                b[u + 4..u + 8].fill(0);
            }
        } else {
            b[u..u + 4].copy_from_slice(&self.pid.to_le_bytes());
            b[u + 4..u + 8].copy_from_slice(&self.uid.to_le_bytes());
            b[u + 8..u + 16].copy_from_slice(&self.value.to_le_bytes());
        }
        b
    }
}

/// A delivered signal's saved CPU state.
pub(crate) struct SigFrame {
    /// Guest address of the `ucontext_t`.
    pub uc: u64,
    pub ctx: CpuContext,
}

fn default_ignored(sig: u32) -> bool {
    // SIGCHLD, SIGURG, SIGWINCH, SIGCONT; stop signals cannot stop a process
    // nobody can continue, so they are ignored too.
    matches!(
        sig,
        SIGCHLD | SIGURG | SIGWINCH | SIGCONT | SIGSTOP | 20..=22
    )
}

fn action(k: &Kernel, sig: u32) -> SigAction {
    k.sigactions.get(&sig).copied().unwrap_or_default()
}

/// Would `sig` do anything if delivered now (not ignored)?
fn has_effect(k: &Kernel, sig: u32) -> bool {
    match action(k, sig).handler {
        SIG_IGN => false,
        SIG_DFL => !default_ignored(sig),
        _ => true,
    }
}

// ------------------------------------------------------------------ posting

/// Send `sig` to thread `tid`.
pub(crate) fn post_thread(
    emu: &mut Emulator,
    k: &mut Kernel,
    tid: u32,
    info: SigInfo,
) -> Result<()> {
    let sig = info.signo;
    if sig == SIGKILL {
        return Err(Error::Signal(SIGKILL as i32));
    }
    let Some(t) = k.sched.threads.get(&tid) else {
        return Ok(());
    };
    let blocked = t.sigmask & bit(sig) != 0;
    if let State::Blocked {
        wait: Wait::Signals { set, info: at },
        ..
    } = t.state
    {
        if set & bit(sig) != 0 {
            if at != 0 {
                let _ = emu.write_bytes(at, &info.bytes(emu.arch()));
            }
            k.sched.wake(tid, Some(sig as u64));
            return Ok(());
        }
    }
    if !blocked && !has_effect(k, sig) {
        log::debug!("signal {sig} to {tid} ignored");
        return Ok(());
    }
    let t = k.sched.threads.get_mut(&tid).unwrap();
    t.pending.entry(sig).or_insert(info);
    // A new pending signal makes signalfds readable.
    k.sched.io_epoch += 1;
    let t = k.sched.threads.get_mut(&tid).unwrap();
    if blocked {
        return Ok(());
    }
    // Interrupt a blocking syscall.
    if let State::Blocked {
        wait: Wait::Sleep { rem, wide },
        deadline: Some(d),
        ..
    } = t.state
    {
        if rem != 0 {
            let left = d.saturating_sub(sched::mono_ns(k));
            let _ = sched::write_timespec(emu, rem, left, wide);
        }
    }
    let restart = action(k, sig).flags & SA_RESTART != 0;
    let t = k.sched.threads.get_mut(&tid).unwrap();
    let wake = match &t.state {
        State::Blocked { wait, .. } => match wait {
            Wait::Io { restartable, .. } => {
                if *restartable && restart {
                    Some(None)
                } else {
                    Some(Some(Errno::EINTR.as_ret()))
                }
            }
            Wait::Host => None,
            _ => Some(Some(Errno::EINTR.as_ret())),
        },
        _ => None,
    };
    if let Some(r) = wake {
        k.sched.wake(tid, r);
    }
    Ok(())
}

/// Send `sig` to the process: the current thread if it does not block it,
/// otherwise the first thread that does not, otherwise the main thread.
pub(crate) fn post_process(emu: &mut Emulator, k: &mut Kernel, sig: u32, info: SigInfo) {
    let unblocked =
        |t: &sched::Thread| t.alive() && t.tid != sched::IDLE_TID && t.sigmask & bit(sig) == 0;
    let cur = k.sched.cur();
    let target = if unblocked(cur) {
        cur.tid
    } else {
        k.sched
            .threads
            .values()
            .find(|t| unblocked(t))
            .map(|t| t.tid)
            .unwrap_or(k.config.pid)
    };
    if let Err(e) = post_thread(emu, k, target, info) {
        // SIGKILL: remember it, the next delivery point ends emulation.
        log::debug!("{e}");
        k.killed = Some(SIGKILL);
    }
}

// ----------------------------------------------------------------- delivery

/// Deliver the current thread's pending, unblocked signals.
pub(crate) fn deliver(emu: &mut Emulator, k: &mut Kernel) -> Result<()> {
    if let Some(sig) = k.killed {
        return Err(Error::Signal(sig as i32));
    }
    loop {
        let t = k.sched.cur_mut();
        if !matches!(t.state, State::Runnable) {
            break;
        }
        let mask = t.sigmask;
        let Some(sig) = t.pending.keys().copied().find(|&s| mask & bit(s) == 0) else {
            break;
        };
        let info = t.pending.remove(&sig).unwrap();
        let act = action(k, sig);
        match act.handler {
            SIG_IGN => continue,
            SIG_DFL if default_ignored(sig) => continue,
            SIG_DFL => {
                log::info!("signal {sig}: default action terminates the process");
                return Err(Error::Signal(sig as i32));
            }
            _ => setup_frame(emu, k, info, act)?,
        }
    }
    let t = k.sched.cur_mut();
    if matches!(t.state, State::Runnable) {
        if let Some(m) = t.suspend_mask.take() {
            t.sigmask = m;
        }
    }
    Ok(())
}

/// A CPU fault: run the guest's handler for the matching signal, if any.
pub(crate) fn fault(emu: &mut Emulator, k: &mut Kernel, f: Fault) -> Result<bool> {
    let pc = emu.reg(Reg::Pc)?;
    let (signo, code, addr) = match f {
        Fault::Memory { kind, addr } => (SIGSEGV, if kind.unmapped() { 1 } else { 2 }, addr),
        Fault::Undefined => (SIGILL, 1, pc),
        Fault::Breakpoint => (SIGTRAP, 1, pc),
    };
    let act = action(k, signo);
    if act.handler == SIG_DFL || act.handler == SIG_IGN || k.sched.cur().sigmask & bit(signo) != 0 {
        return Ok(false);
    }
    log::debug!("{f:?} at pc={pc:#x}: delivering signal {signo}");
    let info = SigInfo {
        signo,
        code,
        addr,
        ..SigInfo::default()
    };
    setup_frame(emu, k, info, act)?;
    Ok(true)
}

/// ARM kernel user helpers at the top of the ARM32 vectors page
/// (`Documentation/arm/kernel_user_helpers.txt`): offset, instructions.
const KUSER_HELPERS: &[(u64, &[u32])] = &[
    // __kuser_cmpxchg64(const i64 *old, const i64 *new, volatile i64 *ptr)
    (
        0xf60,
        &[
            0xe92d_00f0, // push {r4-r7}
            0xe1c0_40d0, // ldrd r4, r5, [r0]
            0xe1c1_60d0, // ldrd r6, r7, [r1]
            0xf57f_f05b, // dmb ish
            0xe1b2_0f9f, // 1: ldrexd r0, r1, [r2]
            0xe030_3004, // eors r3, r0, r4
            0x0031_3005, // eorseq r3, r1, r5
            0x01a2_3f96, // strexdeq r3, r6, r7, [r2]
            0x0333_0001, // teqeq r3, #1
            0x0aff_fff9, // beq 1b
            0xf57f_f05b, // dmb ish
            0xe273_0000, // rsbs r0, r3, #0
            0xe8bd_00f0, // pop {r4-r7}
            0xe12f_ff1e, // bx lr
        ],
    ),
    // __kuser_memory_barrier()
    (0xfa0, &[0xf57f_f05b, 0xe12f_ff1e]),
    // __kuser_cmpxchg(int old, int new, volatile int *ptr)
    (
        0xfc0,
        &[
            0xf57f_f05b, // dmb ish
            0xe192_3f9f, // 1: ldrex r3, [r2]
            0xe053_3000, // subs r3, r3, r0
            0x0182_3f91, // strexeq r3, r1, [r2]
            0x0333_0001, // teqeq r3, #1
            0x0aff_fffa, // beq 1b
            0xe273_0000, // rsbs r0, r3, #0
            0xeaff_ffef, // b __kuser_memory_barrier
        ],
    ),
    // __kuser_get_tls()
    (0xfe0, &[0xee1d_0f70, 0xe12f_ff1e]),
    // __kuser_helper_version: five 32-byte slots
    (0xffc, &[5]),
];

/// Map the page with the signal return and idle stubs, once: `[sigpage]` on
/// ARM64; on ARM32 the `[vectors]` page, which also holds the kernel user
/// helpers.
pub(crate) fn ensure_sigpage(emu: &mut Emulator, k: &mut Kernel) -> Result<()> {
    if k.sigpage {
        return Ok(());
    }
    let words: &[u32] = match emu.arch() {
        Arch::Arm64 => &[
            0xd280_1168, // mov x8, #139 (rt_sigreturn)
            0xd400_0001, // svc #0
            0xd280_1168, // (ARM64 has no sigreturn)
            0xd400_0001,
            0xd280_0f88, // mov x8, #124 (sched_yield)
            0xd400_0001, // svc #0
            0xd65f_03c0, // ret
        ],
        Arch::Arm32 => &[
            0xe3a0_70ad, // mov r7, #173 (rt_sigreturn)
            0xef00_0000, // svc #0
            0xe3a0_7077, // mov r7, #119 (sigreturn)
            0xef00_0000, // svc #0
            0xe3a0_709e, // mov r7, #158 (sched_yield)
            0xef00_0000, // svc #0
            0xe12f_ff1e, // bx lr
        ],
    };
    let bytes = |w: &[u32]| -> Vec<u8> { w.iter().flat_map(|w| w.to_le_bytes()).collect() };
    let name = match emu.arch() {
        Arch::Arm64 => "[sigpage]",
        Arch::Arm32 => "[vectors]",
    };
    emu.map_fixed(SIGPAGE, rustidbg_core::PAGE_SIZE, Perm::RX, name)?;
    emu.patch_code(SIGPAGE, &bytes(words))?;
    if emu.arch() == Arch::Arm32 {
        for (off, code) in KUSER_HELPERS {
            emu.patch_code(SIGPAGE + off, &bytes(code))?;
        }
    }
    k.sigpage = true;
    Ok(())
}

const A64_UC: u64 = 128;
const A64_MCTX: u64 = 176;
const A64_FRAME: u64 = 128 + 4560;
const A32_UC: u64 = 128;
const A32_MCTX: u64 = 20;
const A32_SIGMASK: u64 = 104;
const A32_FRAME: u64 = 128 + 744 + 16;

fn on_altstack(alt: (u64, u32, u64), sp: u64) -> bool {
    alt.1 & SS_DISABLE == 0 && sp > alt.0 && sp <= alt.0 + alt.2
}

/// Build the handler frame for `info` and point the CPU at the handler.
fn setup_frame(emu: &mut Emulator, k: &mut Kernel, info: SigInfo, act: SigAction) -> Result<()> {
    ensure_sigpage(emu, k)?;
    let arch = emu.arch();
    let sig = info.signo;
    let ctx = emu.save_cpu()?;
    let sp = emu.reg(Reg::Sp)?;
    let t = k.sched.cur_mut();
    // Frames below the stack pointer were abandoned (siglongjmp).
    t.frames
        .retain(|f| f.uc >= sp || on_altstack(t.altstack, f.uc) != on_altstack(t.altstack, sp));
    if t.frames.len() >= 64 {
        t.frames.remove(0);
    }
    let alt = t.altstack;
    let use_alt = act.flags & SA_ONSTACK != 0 && alt.1 & SS_DISABLE == 0 && !on_altstack(alt, sp);
    let top = if use_alt { alt.0 + alt.2 } else { sp };
    let old_mask = t.suspend_mask.take().unwrap_or(t.sigmask);
    let (frame, uc) = match arch {
        Arch::Arm64 => {
            let f = (top - A64_FRAME) & !15;
            (f, f + A64_UC)
        }
        Arch::Arm32 => {
            let f = (top - A32_FRAME) & !7;
            (f, f + A32_UC)
        }
    };
    let stack_flags = if on_altstack(alt, sp) || use_alt {
        SS_ONSTACK
    } else {
        alt.1 & SS_DISABLE
    };

    let w = |e| {
        Error::Memory(format!(
            "signal {sig}: cannot write the frame at {frame:#x}: {e}"
        ))
    };
    let mut buf = info.bytes(arch);
    match arch {
        Arch::Arm64 => {
            let mut u = vec![0u8; 4560];
            put64(&mut u, 16, alt.0);
            put32(&mut u, 24, stack_flags);
            put64(&mut u, 32, alt.2);
            put64(&mut u, 40, old_mask);
            let m = A64_MCTX as usize;
            let fault_addr = if info.is_fault() { info.addr } else { 0 };
            put64(&mut u, m, fault_addr);
            for i in 0..31u8 {
                put64(&mut u, m + 8 + 8 * i as usize, emu.reg(Reg::X(i))?);
            }
            put64(&mut u, m + 256, sp);
            put64(&mut u, m + 264, emu.reg(Reg::Pc)?);
            put64(&mut u, m + 272, emu.reg(Reg::Cpsr)?);
            // fpsimd_context, then the terminating null record.
            let r = m + 288;
            put32(&mut u, r, 0x4650_8001);
            put32(&mut u, r + 4, 528);
            for i in 0..32u8 {
                put64(&mut u, r + 16 + 16 * i as usize, emu.reg(Reg::D(i))?);
            }
            buf.extend_from_slice(&u);
        }
        Arch::Arm32 => {
            let mut u = vec![0u8; 744 + 16];
            put32(&mut u, 8, alt.0 as u32);
            put32(&mut u, 12, stack_flags);
            put32(&mut u, 16, alt.2 as u32);
            let m = A32_MCTX as usize;
            put32(&mut u, m + 8, old_mask as u32); // oldmask
            for i in 0..13u8 {
                put32(&mut u, m + 12 + 4 * i as usize, emu.reg(Reg::X(i))? as u32);
            }
            put32(&mut u, m + 64, sp as u32);
            put32(&mut u, m + 68, emu.reg(Reg::Lr)? as u32);
            put32(&mut u, m + 72, emu.reg(Reg::Pc)? as u32);
            put32(&mut u, m + 76, emu.reg(Reg::Cpsr)? as u32);
            if info.is_fault() {
                put32(&mut u, m + 80, info.addr as u32);
            }
            put64(&mut u, A32_SIGMASK as usize, old_mask);
            buf.extend_from_slice(&u);
        }
    }
    emu.write_bytes(frame, &buf).map_err(w)?;

    // The handler's mask and the action's one-shot flag.
    let t = k.sched.cur_mut();
    t.sigmask |= act.mask;
    if act.flags & SA_NODEFER == 0 {
        t.sigmask |= bit(sig);
    }
    t.sigmask &= !UNBLOCKABLE;
    t.frames.push(SigFrame { uc, ctx });
    if act.flags & SA_RESETHAND != 0 {
        k.sigactions.remove(&sig);
    }

    let restorer = if act.flags & SA_RESTORER != 0 && act.restorer != 0 {
        act.restorer
    } else if arch == Arch::Arm32 && act.flags & SA_SIGINFO == 0 {
        SIGPAGE_RETURN
    } else {
        SIGPAGE_RT_RETURN
    };
    emu.set_reg(Reg::X(0), sig as u64)?;
    emu.set_reg(Reg::X(1), frame)?;
    emu.set_reg(Reg::X(2), uc)?;
    emu.set_reg(Reg::Sp, frame)?;
    emu.set_reg(Reg::Lr, restorer)?;
    if arch == Arch::Arm32 {
        // Enter the handler in ARM or Thumb state, outside any IT block.
        let cpsr = emu.reg(Reg::Cpsr)? & !(CPSR_T | 0x0600_fc00);
        let thumb = act.handler & 1 != 0;
        emu.set_reg(Reg::Cpsr, if thumb { cpsr | CPSR_T } else { cpsr })?;
    }
    // On ARM32, bit 0 of the PC written selects the Thumb state.
    emu.set_reg(Reg::Pc, act.handler)?;
    log::debug!(
        "signal {sig}: handler {:#x} frame {frame:#x}{}",
        act.handler,
        if use_alt { " (alternate stack)" } else { "" }
    );
    Ok(())
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

/// `rt_sigreturn` (and ARM32 `sigreturn`, whose frame has no siginfo).
pub(crate) fn sys_sigreturn(c: &mut Ctx, rt: bool) -> Result<SysResult> {
    let sp = c.emu.reg(Reg::Sp)?;
    let uc = if rt { sp + 128 } else { sp };
    let t = c.k.sched.cur_mut();
    // The newest frame whose ucontext is where the stack says, else the newest.
    let pos = t
        .frames
        .iter()
        .rposition(|f| f.uc == uc)
        .or(t.frames.len().checked_sub(1));
    let Some(pos) = pos else {
        log::warn!("rt_sigreturn without a signal frame at sp={sp:#x}");
        return Err(Error::Signal(SIGSEGV as i32));
    };
    let frame = t.frames.remove(pos);
    t.frames.truncate(pos);
    let uc = frame.uc;
    c.emu.restore_cpu(&frame.ctx)?;
    let emu = &mut *c.emu;
    let mask = match emu.arch() {
        Arch::Arm64 => {
            let regs = emu.read_bytes(uc + A64_MCTX, 288)?;
            for i in 0..31u8 {
                emu.set_reg(Reg::X(i), get64(&regs, 8 + 8 * i as usize))?;
            }
            emu.set_reg(Reg::Sp, get64(&regs, 256))?;
            emu.set_reg(Reg::Pc, get64(&regs, 264))?;
            emu.set_reg(Reg::Cpsr, get64(&regs, 272) & 0xf000_0000)?;
            emu.read_u64(uc + 40)?
        }
        Arch::Arm32 => {
            let regs = emu.read_bytes(uc + A32_MCTX, 84)?;
            let cpsr = get32(&regs, 76) as u64;
            // Only the flags and the execution state come from the guest.
            let cur = emu.reg(Reg::Cpsr)?;
            let cpsr = (cur & 0x1f) | (cpsr & !0x1f);
            emu.set_reg(Reg::Cpsr, cpsr)?;
            for i in 0..13u8 {
                emu.set_reg(Reg::X(i), get32(&regs, 12 + 4 * i as usize) as u64)?;
            }
            emu.set_reg(Reg::Sp, get32(&regs, 64) as u64)?;
            emu.set_reg(Reg::Lr, get32(&regs, 68) as u64)?;
            let thumb = (cpsr & CPSR_T != 0) as u64;
            emu.set_reg(Reg::Pc, (get32(&regs, 72) as u64 & !1) | thumb)?;
            emu.read_u64(uc + A32_SIGMASK)?
        }
    };
    c.k.sched.cur_mut().sigmask = mask & !UNBLOCKABLE;
    c.k.sched.no_result = true;
    Ok(Ok(0))
}

fn get32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn get64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

// ------------------------------------------------------------------ syscalls

fn check_sig(sig: u64) -> std::result::Result<u32, Errno> {
    if sig == 0 || sig > 64 {
        return Err(Errno::EINVAL);
    }
    Ok(sig as u32)
}

/// `rt_sigaction(sig, act, oact, sigsetsize)`.
pub(crate) fn sys_rt_sigaction(
    c: &mut Ctx,
    sig: u64,
    act: u64,
    oact: u64,
    setsize: u64,
) -> SysResult {
    let sig = check_sig(sig)?;
    if setsize != 8 {
        return Err(Errno::EINVAL);
    }
    let w = c.emu.ptr_size();
    let read = |c: &Ctx, a: u64| -> std::result::Result<SigAction, Errno> {
        let f = |e: Error| -> Errno {
            let _ = e;
            Errno::EFAULT
        };
        Ok(SigAction {
            handler: c.emu.read_ptr(a).map_err(f)?,
            flags: c.emu.read_ptr(a + w).map_err(f)?,
            restorer: c.emu.read_ptr(a + 2 * w).map_err(f)?,
            mask: c.emu.read_u64(a + 3 * w).map_err(f)?,
        })
    };
    let new = if act != 0 { Some(read(c, act)?) } else { None };
    if new.is_some() && (sig == SIGKILL || sig == SIGSTOP) {
        return Err(Errno::EINVAL);
    }
    if oact != 0 {
        let o = action(c.k, sig);
        let r = c
            .emu
            .write_ptr(oact, o.handler)
            .and_then(|_| c.emu.write_ptr(oact + w, o.flags))
            .and_then(|_| c.emu.write_ptr(oact + 2 * w, o.restorer))
            .and_then(|_| c.emu.write_u64(oact + 3 * w, o.mask));
        r.map_err(|_| Errno::EFAULT)?;
    }
    if let Some(a) = new {
        set_action(c, sig, a);
    }
    Ok(0)
}

/// ARM32 `sigaction(sig, act, oact)` with `struct old_sigaction`
/// `{handler, mask (32 bits), flags, restorer}`, used by 32-bit Bionic.
pub(crate) fn sys_sigaction(c: &mut Ctx, sig: u64, act: u64, oact: u64) -> SysResult {
    let sig = check_sig(sig)?;
    let new = if act != 0 {
        let b = c.emu.read_bytes(act, 16).map_err(|_| Errno::EFAULT)?;
        Some(SigAction {
            handler: get32(&b, 0) as u64,
            mask: get32(&b, 4) as u64,
            flags: get32(&b, 8) as u64,
            restorer: get32(&b, 12) as u64,
        })
    } else {
        None
    };
    if new.is_some() && (sig == SIGKILL || sig == SIGSTOP) {
        return Err(Errno::EINVAL);
    }
    if oact != 0 {
        let o = action(c.k, sig);
        let mut b = [0u8; 16];
        put32(&mut b, 0, o.handler as u32);
        put32(&mut b, 4, o.mask as u32);
        put32(&mut b, 8, o.flags as u32);
        put32(&mut b, 12, o.restorer as u32);
        c.emu.write_bytes(oact, &b).map_err(|_| Errno::EFAULT)?;
    }
    if let Some(a) = new {
        set_action(c, sig, a);
    }
    Ok(0)
}

fn set_action(c: &mut Ctx, sig: u32, a: SigAction) {
    let a = SigAction {
        mask: a.mask & !UNBLOCKABLE,
        ..a
    };
    c.k.sigactions.insert(sig, a);
    // Pending signals that are now ignored are discarded.
    if !has_effect(c.k, sig) {
        for t in c.k.sched.threads.values_mut() {
            t.pending.remove(&sig);
        }
    }
}

/// `rt_sigprocmask(how, set, oset, sigsetsize)`: the calling thread's mask.
pub(crate) fn sys_rt_sigprocmask(c: &mut Ctx, how: u64, set: u64, oset: u64) -> SysResult {
    let old = c.k.sched.cur().sigmask;
    if set != 0 {
        let v = c.emu.read_u64(set).map_err(|_| Errno::EFAULT)?;
        let new = match how {
            0 => old | v,  // SIG_BLOCK
            1 => old & !v, // SIG_UNBLOCK
            2 => v,        // SIG_SETMASK
            _ => return Err(Errno::EINVAL),
        };
        c.k.sched.cur_mut().sigmask = new & !UNBLOCKABLE;
    }
    if oset != 0 {
        c.emu.write_u64(oset, old).map_err(|_| Errno::EFAULT)?;
    }
    Ok(0)
}

fn pending_set(t: &sched::Thread) -> u64 {
    t.pending.keys().fold(0, |m, &s| m | bit(s))
}

pub(crate) fn sys_rt_sigpending(c: &mut Ctx, set: u64) -> SysResult {
    let p = pending_set(c.k.sched.cur());
    c.emu.write_u64(set, p).map_err(|_| Errno::EFAULT)?;
    Ok(0)
}

/// `rt_sigsuspend(mask, sigsetsize)`.
pub(crate) fn sys_rt_sigsuspend(c: &mut Ctx, mask: u64) -> SysResult {
    let new = c.emu.read_u64(mask).map_err(|_| Errno::EFAULT)? & !UNBLOCKABLE;
    let t = c.k.sched.cur_mut();
    t.suspend_mask = Some(t.sigmask);
    t.sigmask = new;
    if t.pending.keys().any(|&s| new & bit(s) == 0) {
        return Err(Errno::EINTR);
    }
    sched::block(c, Wait::SigSuspend, None, Some(Errno::EINTR.as_ret()));
    Ok(0)
}

/// Install the temporary signal mask of `ppoll`, `pselect6` or
/// `epoll_pwait`, read from `mask` (no change if 0). The old mask comes back
/// when the syscall returns, after any handler it lets run. Fails with
/// `EINTR` if a pending signal is deliverable under the new mask.
pub(crate) fn set_temp_mask(c: &mut Ctx, mask: u64) -> std::result::Result<(), Errno> {
    if mask == 0 {
        return Ok(());
    }
    let new = c.emu.read_u64(mask).map_err(|_| Errno::EFAULT)? & !UNBLOCKABLE;
    let t = c.k.sched.cur_mut();
    if t.suspend_mask.is_none() {
        t.suspend_mask = Some(t.sigmask);
    }
    t.sigmask = new;
    if t.pending.keys().any(|&s| new & bit(s) == 0) {
        return Err(Errno::EINTR);
    }
    Ok(())
}

/// Threads whose pending signals a signalfd of the current thread sees: the
/// thread itself, then the main thread, which holds process-directed signals
/// that every thread blocks.
fn signalfd_threads(k: &Kernel) -> [u32; 2] {
    [k.sched.current, k.config.pid]
}

/// Is a signal in `mask` pending for a signalfd read?
pub(crate) fn signalfd_ready(k: &Kernel, mask: u64) -> bool {
    signalfd_threads(k).iter().any(|tid| {
        k.sched
            .threads
            .get(tid)
            .is_some_and(|t| t.pending.keys().any(|&s| mask & bit(s) != 0))
    })
}

/// Dequeue a signal in `mask` for a signalfd read, as a 128-byte
/// `struct signalfd_siginfo`.
pub(crate) fn signalfd_take(k: &mut Kernel, mask: u64) -> Option<[u8; 128]> {
    for tid in signalfd_threads(k) {
        let Some(t) = k.sched.threads.get_mut(&tid) else {
            continue;
        };
        let Some(sig) = t.pending.keys().copied().find(|&s| mask & bit(s) != 0) else {
            continue;
        };
        let si = t.pending.remove(&sig).unwrap();
        let mut b = [0u8; 128];
        put32(&mut b, 0, si.signo);
        put32(&mut b, 8, si.code as u32);
        put32(&mut b, 12, si.pid);
        put32(&mut b, 16, si.uid);
        put32(&mut b, 44, si.value as u32); // ssi_int
        put64(&mut b, 48, si.value); // ssi_ptr
        put64(&mut b, 72, si.addr);
        return Some(b);
    }
    None
}

/// `rt_sigtimedwait(set, info, timeout, sigsetsize)`.
pub(crate) fn sys_rt_sigtimedwait(
    c: &mut Ctx,
    set: u64,
    info: u64,
    timeout: u64,
    wide: bool,
) -> SysResult {
    let set = c.emu.read_u64(set).map_err(|_| Errno::EFAULT)? & !UNBLOCKABLE;
    let t = c.k.sched.cur_mut();
    if let Some(sig) = t.pending.keys().copied().find(|&s| set & bit(s) != 0) {
        let si = t.pending.remove(&sig).unwrap();
        if info != 0 {
            c.emu
                .write_bytes(info, &si.bytes(c.emu.arch()))
                .map_err(|_| Errno::EFAULT)?;
        }
        return Ok(sig as u64);
    }
    let deadline = if timeout == 0 {
        None
    } else {
        let t = sched::read_timespec(c, timeout, wide)?;
        if t == 0 {
            return Err(Errno::EAGAIN);
        }
        Some(sched::mono_ns(c.k).saturating_add(t))
    };
    sched::block(
        c,
        Wait::Signals { set, info },
        deadline,
        Some(Errno::EAGAIN.as_ret()),
    );
    Ok(0)
}

/// `sigaltstack(ss, old_ss)`.
pub(crate) fn sys_sigaltstack(c: &mut Ctx, ss: u64, old: u64) -> SysResult {
    let arch = c.arch();
    let sp = c.emu.reg(Reg::Sp).map_err(|_| Errno::EFAULT)?;
    let cur = c.k.sched.cur().altstack;
    let on = on_altstack(cur, sp);
    let f = |_| Errno::EFAULT;
    if old != 0 {
        let flags = if on { SS_ONSTACK } else { cur.1 & SS_DISABLE };
        match arch {
            Arch::Arm64 => {
                c.emu.write_u64(old, cur.0).map_err(f)?;
                c.emu.write_u64(old + 8, flags as u64).map_err(f)?;
                c.emu.write_u64(old + 16, cur.2).map_err(f)?;
            }
            Arch::Arm32 => {
                c.emu.write_u32(old, cur.0 as u32).map_err(f)?;
                c.emu.write_u32(old + 4, flags).map_err(f)?;
                c.emu.write_u32(old + 8, cur.2 as u32).map_err(f)?;
            }
        }
    }
    if ss != 0 {
        let (sp, flags, size) = match arch {
            Arch::Arm64 => (
                c.emu.read_u64(ss).map_err(f)?,
                c.emu.read_u32(ss + 8).map_err(f)?,
                c.emu.read_u64(ss + 16).map_err(f)?,
            ),
            Arch::Arm32 => (
                c.emu.read_u32(ss).map_err(f)? as u64,
                c.emu.read_u32(ss + 4).map_err(f)?,
                c.emu.read_u32(ss + 8).map_err(f)? as u64,
            ),
        };
        if on {
            return Err(Errno::EPERM);
        }
        if flags & !(SS_DISABLE | 0x8000_0000) != 0 {
            return Err(Errno::EINVAL);
        }
        let min = match arch {
            Arch::Arm64 => 5120,
            Arch::Arm32 => 2048,
        };
        let new = if flags & SS_DISABLE != 0 {
            (0, SS_DISABLE, 0)
        } else if size < min {
            return Err(Errno::ENOMEM);
        } else {
            (sp, 0, size)
        };
        c.k.sched.cur_mut().altstack = new;
    }
    Ok(0)
}

fn sender(c: &Ctx, code: i32) -> SigInfo {
    SigInfo {
        code,
        pid: c.k.config.pid,
        uid: c.k.config.uid,
        ..SigInfo::default()
    }
}

/// `kill(pid, sig)`: only this process exists.
pub(crate) fn sys_kill(c: &mut Ctx, pid: u64, sig: u64) -> Result<SysResult> {
    let pid = pid as u32 as i32;
    if pid != 0 && pid != -1 && pid as u32 != c.k.config.pid && pid != -(c.k.config.pid as i32) {
        return Ok(Err(Errno::ESRCH));
    }
    if sig == 0 {
        return Ok(Ok(0));
    }
    let sig = match check_sig(sig) {
        Ok(s) => s,
        Err(e) => return Ok(Err(e)),
    };
    if sig == SIGKILL {
        return Err(Error::Signal(SIGKILL as i32));
    }
    let info = SigInfo {
        signo: sig,
        ..sender(c, SI_USER)
    };
    post_process(c.emu, c.k, sig, info);
    Ok(Ok(0))
}

/// `tgkill(tgid, tid, sig)` and `tkill(tid, sig)`.
pub(crate) fn sys_tgkill(c: &mut Ctx, tgid: Option<u64>, tid: u64, sig: u64) -> Result<SysResult> {
    if tgid.is_some_and(|g| g as u32 != c.k.config.pid) || tid as u32 == sched::IDLE_TID {
        return Ok(Err(Errno::ESRCH));
    }
    let tid = tid as u32;
    if !c.k.sched.threads.get(&tid).is_some_and(|t| t.alive()) {
        return Ok(Err(Errno::ESRCH));
    }
    if sig == 0 {
        return Ok(Ok(0));
    }
    let sig = match check_sig(sig) {
        Ok(s) => s,
        Err(e) => return Ok(Err(e)),
    };
    let info = SigInfo {
        signo: sig,
        ..sender(c, SI_TKILL)
    };
    post_thread(c.emu, c.k, tid, info)?;
    Ok(Ok(0))
}

/// `rt_sigqueueinfo(tgid, sig, info)` / `rt_tgsigqueueinfo(tgid, tid, sig, info)`.
pub(crate) fn sys_sigqueueinfo(
    c: &mut Ctx,
    tgid: u64,
    tid: Option<u64>,
    sig: u64,
    uinfo: u64,
) -> Result<SysResult> {
    if tgid as u32 != c.k.config.pid {
        return Ok(Err(Errno::ESRCH));
    }
    let sig = match check_sig(sig) {
        Ok(s) => s,
        Err(e) => return Ok(Err(e)),
    };
    let u = match c.arch() {
        Arch::Arm64 => 16,
        Arch::Arm32 => 12,
    };
    let Ok(raw) = c.emu.read_bytes(uinfo, 128) else {
        return Ok(Err(Errno::EFAULT));
    };
    let code = i32::from_le_bytes(raw[8..12].try_into().unwrap());
    if code >= 0 {
        // Only the kernel may send positive codes.
        return Ok(Err(Errno::EPERM));
    }
    let info = SigInfo {
        signo: sig,
        code,
        pid: get32(&raw, u),
        uid: get32(&raw, u + 4),
        value: get64(&raw, u + 8),
        addr: 0,
    };
    match tid {
        Some(tid) => {
            if !c
                .k
                .sched
                .threads
                .get(&(tid as u32))
                .is_some_and(|t| t.alive())
            {
                return Ok(Err(Errno::ESRCH));
            }
            post_thread(c.emu, c.k, tid as u32, info)?;
        }
        None => post_process(c.emu, c.k, sig, info),
    }
    Ok(Ok(0))
}

/// `setitimer(which, new, old)`; only `ITIMER_REAL` fires.
pub(crate) fn sys_setitimer(c: &mut Ctx, which: u64, new: u64, old: u64) -> SysResult {
    if which > 2 {
        return Err(Errno::EINVAL);
    }
    if old != 0 {
        sys_getitimer(c, which, old)?;
    }
    if which != 0 || new == 0 {
        return Ok(0);
    }
    let (interval, value) = (
        read_timeval(c, new)?,
        read_timeval(c, new + 2 * c.emu.ptr_size())?,
    );
    c.k.sched.itimer = (value > 0).then(|| (sched::mono_ns(c.k) + value, interval));
    Ok(0)
}

pub(crate) fn sys_getitimer(c: &mut Ctx, which: u64, out: u64) -> SysResult {
    if which > 2 {
        return Err(Errno::EINVAL);
    }
    let (left, interval) = match (which, c.k.sched.itimer) {
        (0, Some((d, i))) => (d.saturating_sub(sched::mono_ns(c.k)), i),
        _ => (0, 0),
    };
    let w = c.emu.ptr_size();
    write_timeval(c, out, interval)?;
    write_timeval(c, out + 2 * w, left)?;
    Ok(0)
}

fn read_timeval(c: &Ctx, at: u64) -> std::result::Result<u64, Errno> {
    let w = c.emu.ptr_size();
    let s = c.emu.read_ptr(at).map_err(|_| Errno::EFAULT)?;
    let us = c.emu.read_ptr(at + w).map_err(|_| Errno::EFAULT)?;
    if us >= 1_000_000 {
        return Err(Errno::EINVAL);
    }
    Ok(s * 1_000_000_000 + us * 1000)
}

fn write_timeval(c: &mut Ctx, at: u64, ns: u64) -> std::result::Result<(), Errno> {
    let w = c.emu.ptr_size();
    c.emu
        .write_ptr(at, ns / 1_000_000_000)
        .and_then(|_| c.emu.write_ptr(at + w, ns % 1_000_000_000 / 1000))
        .map_err(|_| Errno::EFAULT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn siginfo_layout() {
        let i = SigInfo {
            signo: 10,
            code: SI_TKILL,
            pid: 4242,
            uid: 10086,
            ..SigInfo::default()
        };
        let b = i.bytes(Arch::Arm64);
        assert_eq!(get32(&b, 0), 10);
        assert_eq!(get32(&b, 8) as i32, -6);
        assert_eq!(get32(&b, 16), 4242);
        assert_eq!(get32(&b, 20), 10086);
        let b = i.bytes(Arch::Arm32);
        assert_eq!(get32(&b, 12), 4242);
        assert_eq!(get32(&b, 16), 10086);
        let f = SigInfo {
            signo: SIGSEGV,
            code: 1,
            addr: 0xdead_beef,
            ..SigInfo::default()
        };
        assert_eq!(get64(&f.bytes(Arch::Arm64), 16), 0xdead_beef);
        assert_eq!(get32(&f.bytes(Arch::Arm32), 12), 0xdead_beef);
        assert_eq!(f.bytes(Arch::Arm32).len(), 128);
    }

    #[test]
    fn frame_layout_constants_match_the_kernel() {
        // arm64: ucontext = flags, link, stack_t (24), sigmask (8),
        // padding to 128 bytes of sigset space, then the 16-aligned sigcontext.
        assert_eq!(A64_MCTX, (8 + 8 + 24 + 128u64).div_ceil(16) * 16);
        // sigcontext: fault_address, regs[31], sp, pc, pstate, then
        // __reserved[4096] aligned to 16.
        assert_eq!(A64_FRAME - 128, A64_MCTX + 288 + 4096);
        // arm: flags, link, stack_t (12), sigcontext (21 words), sigmask,
        // padding to 128 bytes, regspace[128] aligned to 8.
        assert_eq!(A32_SIGMASK, A32_MCTX + 21 * 4);
        assert_eq!(A32_FRAME - 128 - 16, A32_SIGMASK + 128 + 512);
    }

    #[test]
    fn default_actions() {
        assert!(default_ignored(SIGCHLD));
        assert!(default_ignored(SIGWINCH));
        assert!(!default_ignored(SIGSEGV));
        assert!(!default_ignored(SIGHUP));
        assert_eq!(bit(1), 1);
        assert_eq!(bit(64), 1 << 63);
    }
}
