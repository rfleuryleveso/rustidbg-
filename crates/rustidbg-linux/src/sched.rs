//! Threads, the scheduler and virtual time.
//!
//! # Model
//!
//! Guest threads share one emulated CPU. A thread that is not running keeps
//! its complete CPU state in a [`CpuContext`]. Switching threads means saving
//! the running context and loading another one, which a syscall handler can
//! do at any time: the emulator's run loop resumes at whatever program
//! counter is loaded when the handler returns.
//!
//! Threads switch when the running one blocks (`futex`, `nanosleep`, an
//! empty pipe, `sigsuspend`, ...), yields, exits, or uses up its preemption
//! quantum. The next thread is chosen round-robin, so runs are deterministic.
//!
//! # Host calls
//!
//! A call from the host into the guest ([`Emulator::call`]) returns when the
//! program counter reaches the return sentinel, on the thread that made the
//! call. The kernel records the owner of each call depth. A thread that owns a
//! call depth other than the innermost one cannot run: its code would return
//! to an outer call's sentinel while an inner call is still running. Threads
//! created by `clone` own nothing and can always run.
//!
//! # Virtual time
//!
//! When no thread can run but some wait with a timeout, the clock jumps to
//! the earliest deadline instead of sleeping. The skew is added to every clock
//! the guest reads, so `sleep(10)` returns at once and the guest sees ten
//! seconds pass. When no thread can run and none has a timeout, emulation
//! stops with [`Error::Deadlock`] naming what each thread waits for.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Weak;
use std::time::Duration;

use rustidbg_core::{Arch, CpuContext, Emulator, Error, Reg, Result};

use crate::io::TimerFd;
use crate::signal::{SigFrame, SigInfo};
use crate::{Ctx, Errno, Kernel, SysResult};

/// Thread id of the pseudo-thread that owns [`Linux::run_threads`](crate::Linux::run_threads).
pub(crate) const IDLE_TID: u32 = 0;

/// `FUTEX_BITSET_MATCH_ANY`.
const BITSET_ANY: u32 = u32::MAX;

/// What a blocked thread waits for.
#[derive(Debug, Clone)]
pub(crate) enum Wait {
    /// `futex` wait on `addr`, woken by a matching `FUTEX_WAKE`.
    Futex { addr: u64, bitset: u32, seq: u64 },
    /// `nanosleep`: woken by the deadline, or by a signal, which writes the
    /// time left to `rem` (a `timespec`, 64-bit fields if `wide`).
    Sleep { rem: u64, wide: bool },
    /// A file descriptor operation that would block (`read` of an empty pipe
    /// or socket, `poll`, `epoll_wait`, `accept`, ...). The thread is woken
    /// when any I/O happened after `epoch` and the syscall is run again. A
    /// signal makes it fail with `EINTR`, or restart if `restartable` and the
    /// handler has `SA_RESTART`.
    Io { epoch: u64, restartable: bool },
    /// `rt_sigsuspend`: woken by any signal it does not block.
    SigSuspend,
    /// `rt_sigtimedwait` for the signals in `set`; `info` receives the siginfo.
    Signals { set: u64, info: u64 },
    /// The host thread, parked while [`Linux::run_threads`](crate::Linux::run_threads) runs the others.
    Host,
}

/// A thread's scheduling state.
#[derive(Debug, Clone)]
pub(crate) enum State {
    Runnable,
    Blocked {
        wait: Wait,
        /// Monotonic deadline in nanoseconds.
        deadline: Option<u64>,
        /// Value returned when the deadline passes; `None` restarts the
        /// syscall instead.
        on_timeout: Option<u64>,
    },
    Exited,
}

/// An emulated thread.
pub struct Thread {
    pub tid: u32,
    /// `comm`, set with `PR_SET_NAME`.
    pub name: String,
    pub(crate) ctx: Option<CpuContext>,
    pub(crate) state: State,
    /// Written to the return register when the thread next runs.
    pub(crate) wake_result: Option<u64>,
    pub(crate) clear_child_tid: u64,
    pub(crate) robust_list: (u64, u64),
    pub(crate) sigmask: u64,
    /// Pending thread-directed signals.
    pub(crate) pending: BTreeMap<u32, SigInfo>,
    /// `sigaltstack`: (sp, flags, size).
    pub(crate) altstack: (u64, u32, u64),
    /// Contexts saved by signal delivery, newest last.
    pub(crate) frames: Vec<SigFrame>,
    /// The mask `rt_sigsuspend` replaced, restored by the handler's return.
    pub(crate) suspend_mask: Option<u64>,
    /// Length of the `svc` instruction the program counter was moved back
    /// over by [`block_restart`]; 0 if it was not.
    pub(crate) rewound: u8,
    /// Deadline of the syscall being restarted, given back to it when it runs
    /// again so that a restart does not extend its timeout.
    pub(crate) restart_deadline: Option<u64>,
}

impl Thread {
    pub(crate) fn new(tid: u32, name: String) -> Self {
        Self {
            tid,
            name,
            ctx: None,
            state: State::Runnable,
            wake_result: None,
            clear_child_tid: 0,
            robust_list: (0, 0),
            sigmask: 0,
            pending: BTreeMap::new(),
            altstack: (0, crate::signal::SS_DISABLE, 0),
            frames: Vec::new(),
            suspend_mask: None,
            rewound: 0,
            restart_deadline: None,
        }
    }

    pub(crate) fn alive(&self) -> bool {
        !matches!(self.state, State::Exited)
    }

    /// One-line description of what the thread is doing, for deadlock reports.
    pub fn describe(&self) -> String {
        let what = match &self.state {
            State::Runnable => "runnable".to_string(),
            State::Exited => "exited".to_string(),
            State::Blocked { wait, deadline, .. } => {
                let w = match wait {
                    Wait::Futex { addr, .. } => format!("futex wait on {addr:#x}"),
                    Wait::Sleep { .. } => "sleeping".into(),
                    Wait::Io { .. } => "waiting for I/O".into(),
                    Wait::SigSuspend => "in sigsuspend".into(),
                    Wait::Signals { set, .. } => format!("waiting for signals {set:#x}"),
                    Wait::Host => "parked in the host".into(),
                };
                match deadline {
                    Some(_) => format!("{w} (with timeout)"),
                    None => w,
                }
            }
        };
        format!("tid {} \"{}\" {what}", self.tid, self.name)
    }
}

/// Scheduler state inside [`Kernel`].
pub struct Sched {
    pub(crate) threads: BTreeMap<u32, Thread>,
    pub(crate) current: u32,
    /// Owner of each host call depth (index 0 = depth 1).
    pub(crate) owners: Vec<u32>,
    pub(crate) next_tid: u32,
    /// Virtual time added to every clock, in nanoseconds.
    pub(crate) skew: u64,
    pub(crate) futex_seq: u64,
    /// Set by a handler that wants the scheduler to run after the syscall.
    pub(crate) need_resched: bool,
    /// Set by a handler that already loaded the registers (`rt_sigreturn`, a
    /// restarted syscall): the result is not written.
    pub(crate) no_result: bool,
    /// Instructions per time slice when several threads exist.
    pub(crate) quantum: u64,
    /// `ITIMER_REAL`: (monotonic deadline, interval), nanoseconds.
    pub(crate) itimer: Option<(u64, u64)>,
    /// The time [`Linux::run_threads`](crate::Linux::run_threads) may advance to.
    pub(crate) idle_limit: Option<u64>,
    /// Counter bumped whenever I/O state may have changed; threads in
    /// [`Wait::Io`] wake when it moves.
    pub(crate) io_epoch: u64,
    /// Armed `timerfd`s, whose expiries are scheduler deadlines.
    pub(crate) timerfds: Vec<Weak<RefCell<TimerFd>>>,
    /// The restart deadline of the syscall being handled, taken from the
    /// thread at syscall entry.
    pub(crate) resume_deadline: Option<u64>,
}

impl Sched {
    pub(crate) fn new(main: u32, name: String, quantum: u64) -> Self {
        let mut threads = BTreeMap::new();
        threads.insert(main, Thread::new(main, name));
        Self {
            threads,
            current: main,
            owners: Vec::new(),
            next_tid: main + 1,
            skew: 0,
            futex_seq: 0,
            need_resched: false,
            no_result: false,
            quantum,
            itimer: None,
            idle_limit: None,
            io_epoch: 0,
            timerfds: Vec::new(),
            resume_deadline: None,
        }
    }

    pub(crate) fn cur(&self) -> &Thread {
        &self.threads[&self.current]
    }

    pub(crate) fn cur_mut(&mut self) -> &mut Thread {
        self.threads.get_mut(&self.current).expect("current thread")
    }

    /// Live guest threads (the idle pseudo-thread excluded).
    pub fn live(&self) -> usize {
        self.threads
            .values()
            .filter(|t| t.tid != IDLE_TID && t.alive())
            .count()
    }

    /// May `tid` run, given the host call owners?
    fn eligible(&self, tid: u32) -> bool {
        match self.owners.iter().position(|&o| o == tid) {
            None => true,
            Some(_) => self.owners.last() == Some(&tid),
        }
    }

    fn runnable(&self, tid: u32) -> bool {
        matches!(self.threads[&tid].state, State::Runnable) && self.eligible(tid)
    }

    /// Round-robin choice: the first runnable thread after the current one,
    /// the current one last. The idle pseudo-thread is chosen only when
    /// nothing else can run.
    pub(crate) fn pick(&self) -> Option<u32> {
        let after = self
            .threads
            .range(self.current + 1..)
            .chain(self.threads.range(..=self.current))
            .map(|(&t, _)| t)
            .filter(|&t| t != IDLE_TID);
        for t in after {
            if self.runnable(t) {
                return Some(t);
            }
        }
        (self.threads.contains_key(&IDLE_TID) && self.runnable(IDLE_TID)).then_some(IDLE_TID)
    }

    /// The earliest deadline of a blocked thread or the interval timer.
    fn next_deadline(&self) -> Option<u64> {
        let threads = self.threads.values().filter_map(|t| match t.state {
            State::Blocked { deadline, .. } => deadline,
            _ => None,
        });
        let timers = self
            .timerfds
            .iter()
            .filter_map(|t| t.upgrade().and_then(|t| t.borrow().next));
        threads
            .chain(self.itimer.map(|(d, _)| d))
            .chain(timers)
            .min()
    }

    /// Text for [`Error::Deadlock`].
    pub(crate) fn deadlock_report(&self) -> String {
        let threads: Vec<String> = self
            .threads
            .values()
            .filter(|t| t.tid != IDLE_TID && t.alive())
            .map(Thread::describe)
            .collect();
        format!("no thread can run: {}", threads.join("; "))
    }

    /// Wake `tid` with `result` in its return register.
    pub(crate) fn wake(&mut self, tid: u32, result: Option<u64>) {
        if let Some(t) = self.threads.get_mut(&tid) {
            if matches!(t.state, State::Blocked { .. }) {
                t.state = State::Runnable;
                t.wake_result = result;
            }
        }
    }

    /// Wake up to `n` futex waiters on `addr` whose bitset matches, oldest first.
    pub(crate) fn futex_wake(&mut self, addr: u64, n: u64, bitset: u32) -> u64 {
        let mut waiters: Vec<(u64, u32)> = self
            .threads
            .values()
            .filter_map(|t| match &t.state {
                State::Blocked {
                    wait:
                        Wait::Futex {
                            addr: a,
                            bitset: b,
                            seq,
                        },
                    ..
                } if *a == addr && b & bitset != 0 => Some((*seq, t.tid)),
                _ => None,
            })
            .collect();
        waiters.sort_unstable();
        let mut woken = 0;
        for (_, tid) in waiters.into_iter().take(n.min(usize::MAX as u64) as usize) {
            self.wake(tid, Some(0));
            woken += 1;
        }
        woken
    }

    /// Wake `n` waiters on `addr`, then move up to `m` others to `addr2`.
    pub(crate) fn futex_requeue(&mut self, addr: u64, n: u64, addr2: u64, m: u64) -> u64 {
        let woken = self.futex_wake(addr, n, BITSET_ANY);
        let mut waiters: Vec<(u64, u32)> = self
            .threads
            .values()
            .filter_map(|t| match &t.state {
                State::Blocked {
                    wait: Wait::Futex { addr: a, seq, .. },
                    ..
                } if *a == addr => Some((*seq, t.tid)),
                _ => None,
            })
            .collect();
        waiters.sort_unstable();
        let mut moved = 0;
        for (_, tid) in waiters.into_iter().take(m.min(usize::MAX as u64) as usize) {
            if let State::Blocked {
                wait: Wait::Futex { addr: a, .. },
                ..
            } = &mut self.threads.get_mut(&tid).unwrap().state
            {
                *a = addr2;
                moved += 1;
            }
        }
        woken + moved
    }
}

// --------------------------------------------------------------------- time

/// Monotonic clock in nanoseconds: real time since start, plus one hour (a
/// device does not boot at 0), plus the virtual skew.
pub(crate) fn mono_ns(k: &Kernel) -> u64 {
    (k.started.elapsed() + Duration::from_secs(3600)).as_nanos() as u64 + k.sched.skew
}

/// Wall clock in nanoseconds since the epoch, plus the virtual skew.
pub(crate) fn real_ns(k: &Kernel) -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
        + k.sched.skew
}

/// Read a `timespec` (32-bit fields on ARM32 unless `wide`) as nanoseconds.
pub(crate) fn read_timespec(c: &Ctx, addr: u64, wide: bool) -> std::result::Result<u64, Errno> {
    let (s, ns) = if wide || c.arch() == Arch::Arm64 {
        (
            c.emu.read_u64(addr).map_err(|_| Errno::EFAULT)? as i64,
            c.emu.read_u64(addr + 8).map_err(|_| Errno::EFAULT)? as i64,
        )
    } else {
        (
            c.emu.read_u32(addr).map_err(|_| Errno::EFAULT)? as i32 as i64,
            c.emu.read_u32(addr + 4).map_err(|_| Errno::EFAULT)? as i32 as i64,
        )
    };
    if s < 0 || !(0..1_000_000_000).contains(&ns) {
        return Err(Errno::EINVAL);
    }
    Ok((s as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ns as u64))
}

/// Write `ns` as a `timespec` (32-bit fields on ARM32 unless `wide`).
pub(crate) fn write_timespec(emu: &mut Emulator, addr: u64, ns: u64, wide: bool) -> Result<()> {
    let (s, n) = (ns / 1_000_000_000, ns % 1_000_000_000);
    if wide || emu.arch() == Arch::Arm64 {
        emu.write_u64(addr, s)?;
        emu.write_u64(addr + 8, n)
    } else {
        emu.write_u32(addr, s as u32)?;
        emu.write_u32(addr + 4, n as u32)
    }
}

// ---------------------------------------------------------------- switching

/// Block the current thread. The syscall's own result (the placeholder the
/// handler returns) is replaced by the wake-up result when it runs again.
pub(crate) fn block(c: &mut Ctx, wait: Wait, deadline: Option<u64>, on_timeout: Option<u64>) {
    let t = c.k.sched.cur_mut();
    t.state = State::Blocked {
        wait,
        deadline,
        on_timeout,
    };
    c.k.sched.need_resched = true;
}

/// Block the current thread and run the syscall again when it wakes (the
/// program counter is moved back to the `svc`). A thread woken with a result
/// instead (`EINTR`) skips the `svc` again.
pub(crate) fn block_restart(c: &mut Ctx, wait: Wait, deadline: Option<u64>) -> SysResult {
    let insn = if c.emu.is_thumb().unwrap_or(false) {
        2
    } else {
        4
    };
    // `pc()` keeps bit 0 in Thumb state, so the write stays in Thumb.
    let pc = c.emu.pc().map_err(|_| Errno::EFAULT)?;
    let _ = c.emu.set_reg(Reg::Pc, pc.wrapping_sub(insn));
    block(c, wait, deadline, None);
    let t = c.k.sched.cur_mut();
    t.rewound = insn as u8;
    t.restart_deadline = deadline;
    c.k.sched.no_result = true;
    Ok(0)
}

/// Block on I/O: the syscall runs again after the next I/O event or when
/// `deadline` (monotonic) passes. The restarted syscall sees the deadline in
/// [`Sched::resume_deadline`] and reports the timeout itself.
pub(crate) fn block_io(c: &mut Ctx, restartable: bool, deadline: Option<u64>) -> SysResult {
    let epoch = c.k.sched.io_epoch;
    block_restart(c, Wait::Io { epoch, restartable }, deadline)
}

/// Save the running thread and load `to`.
fn switch_to(emu: &mut Emulator, k: &mut Kernel, to: u32) -> Result<()> {
    let from = k.sched.current;
    if from == to {
        return Ok(());
    }
    if let Some(t) = k.sched.threads.get_mut(&from) {
        if t.alive() {
            t.ctx = Some(emu.save_cpu()?);
        }
    }
    let t = k.sched.threads.get_mut(&to).expect("thread");
    let ctx = t
        .ctx
        .take()
        .ok_or_else(|| Error::Other(format!("thread {to} has no saved context")))?;
    emu.restore_cpu(&ctx)?;
    k.sched.current = to;
    log::trace!("switch {from} -> {to}");
    Ok(())
}

/// Wake threads whose wait is over: expired deadlines, pipes with data, the
/// interval timer.
fn wake_ready(emu: &mut Emulator, k: &mut Kernel) -> Result<()> {
    let now = mono_ns(k);
    if let Some((d, interval)) = k.sched.itimer {
        if now >= d {
            k.sched.itimer = (interval > 0).then(|| (d.max(now - interval) + interval, interval));
            crate::signal::post_process(emu, k, crate::signal::SIGALRM, SigInfo::timer());
        }
    }
    // Timerfd expiries are I/O events.
    let mut fired = false;
    k.sched.timerfds.retain(|t| match t.upgrade() {
        Some(t) => {
            fired |= t.borrow_mut().update(now);
            true
        }
        None => false,
    });
    if fired {
        k.sched.io_epoch += 1;
    }
    let tids: Vec<u32> = k.sched.threads.keys().copied().collect();
    for tid in tids {
        let t = &k.sched.threads[&tid];
        let State::Blocked {
            wait,
            deadline,
            on_timeout,
        } = &t.state
        else {
            continue;
        };
        let io_ready = matches!(wait, Wait::Io { epoch, .. } if *epoch != k.sched.io_epoch);
        if io_ready {
            k.sched.wake(tid, None);
        } else if deadline.is_some_and(|d| now >= d) {
            let r = *on_timeout;
            k.sched.wake(tid, r);
        }
    }
    Ok(())
}

/// Run the scheduler: choose the next thread and load it. Advances virtual
/// time when every thread waits with a timeout.
pub(crate) fn schedule(emu: &mut Emulator, k: &mut Kernel) -> Result<()> {
    k.sched.need_resched = false;
    loop {
        wake_ready(emu, k)?;
        let picked = k.sched.pick();
        // The idle pseudo-thread runs only when no timer is due before the
        // run_threads limit.
        let idle_with_timer = picked == Some(IDLE_TID)
            && k.sched
                .next_deadline()
                .is_some_and(|d| k.sched.idle_limit.is_some_and(|l| d <= l));
        if let (Some(t), false) = (picked, idle_with_timer) {
            switch_to(emu, k, t)?;
            let t = k.sched.cur_mut();
            let rewound = std::mem::take(&mut t.rewound);
            if let Some(v) = t.wake_result.take() {
                t.restart_deadline = None;
                if rewound != 0 {
                    // Woken with a result: step over the svc again.
                    // `pc()` keeps the Thumb bit.
                    let pc = emu.pc()?;
                    emu.set_reg(Reg::Pc, pc + rewound as u64)?;
                }
                crate::set_result(emu, Ok(v))?;
            }
            return Ok(());
        }
        match k.sched.next_deadline() {
            Some(d) => {
                let now = mono_ns(k);
                if d > now {
                    log::debug!("all threads wait: virtual time +{} ns", d - now);
                    k.sched.skew += d - now;
                }
            }
            None => return Err(Error::Deadlock(k.sched.deadlock_report())),
        }
    }
}

/// Enable preemption when more than one thread exists.
pub(crate) fn update_quantum(emu: &mut Emulator, k: &Kernel) {
    let q = (k.sched.live() > 1).then_some(k.sched.quantum);
    emu.set_quantum(q);
}

// ------------------------------------------------------------------ syscalls

const CLONE_VM: u64 = 0x100;
const CLONE_SETTLS: u64 = 0x8_0000;
const CLONE_PARENT_SETTID: u64 = 0x10_0000;
const CLONE_CHILD_CLEARTID: u64 = 0x20_0000;
const CLONE_CHILD_SETTID: u64 = 0x100_0000;
const CLONE_VFORK: u64 = 0x4000;

/// `clone(flags, stack, ptid, tls, ctid)`: the argument order of both ARM
/// ABIs (`CONFIG_CLONE_BACKWARDS`).
pub(crate) fn sys_clone(
    c: &mut Ctx,
    flags: u64,
    stack: u64,
    ptid: u64,
    tls: u64,
    ctid: u64,
) -> SysResult {
    if flags & CLONE_VM == 0 || flags & CLONE_VFORK != 0 {
        log::warn!("clone without CLONE_VM (fork) is not supported: flags={flags:#x}");
        return Err(Errno::EAGAIN);
    }
    let tid = c.k.sched.next_tid;
    c.k.sched.next_tid += 1;
    if flags & CLONE_PARENT_SETTID != 0 {
        c.emu.write_u32(ptid, tid).map_err(|_| Errno::EFAULT)?;
    }
    if flags & CLONE_CHILD_SETTID != 0 {
        c.emu.write_u32(ctid, tid).map_err(|_| Errno::EFAULT)?;
    }
    // The child starts as a copy of the parent returning 0 from the syscall.
    let err = |_| Errno::ENOMEM;
    let parent = c.emu.save_cpu().map_err(err)?;
    c.emu.set_reg(Reg::X(0), 0).map_err(err)?;
    if stack != 0 {
        c.emu.set_reg(Reg::Sp, stack).map_err(err)?;
    }
    if flags & CLONE_SETTLS != 0 {
        c.emu.set_reg(Reg::Tls, tls).map_err(err)?;
    }
    let child_ctx = c.emu.save_cpu().map_err(err)?;
    c.emu.restore_cpu(&parent).map_err(err)?;

    let parent_thread = c.k.sched.cur();
    let mut t = Thread::new(tid, parent_thread.name.clone());
    t.sigmask = parent_thread.sigmask;
    t.ctx = Some(child_ctx);
    if flags & CLONE_CHILD_CLEARTID != 0 {
        t.clear_child_tid = ctid;
    }
    c.k.sched.threads.insert(tid, t);
    update_quantum(c.emu, c.k);
    log::debug!("clone: new thread {tid}, flags={flags:#x} stack={stack:#x}");
    Ok(tid as u64)
}

/// `exit`: end the calling thread.
pub(crate) fn sys_exit(c: &mut Ctx, code: u64) -> Result<SysResult> {
    let tid = c.k.sched.current;
    if c.k.sched.owners.contains(&tid) {
        if c.k.sched.live() <= 1 {
            return Err(Error::Exit(code as i32));
        }
        return Err(Error::Other(format!(
            "thread {tid} exited inside a call from the host"
        )));
    }
    let t = c.k.sched.cur_mut();
    t.state = State::Exited;
    t.ctx = None;
    let ctid = t.clear_child_tid;
    if ctid != 0 {
        // pthread_join waits for this.
        let _ = c.emu.write_u32(ctid, 0);
        c.k.sched.futex_wake(ctid, 1, BITSET_ANY);
    }
    log::debug!("thread {tid} exited with {code}");
    if c.k.sched.live() == 0 {
        return Err(Error::Exit(code as i32));
    }
    update_quantum(c.emu, c.k);
    c.k.sched.need_resched = true;
    c.k.sched.no_result = true;
    Ok(Ok(0))
}

pub(crate) fn sys_set_tid_address(c: &mut Ctx, addr: u64) -> SysResult {
    let t = c.k.sched.cur_mut();
    t.clear_child_tid = addr;
    Ok(t.tid as u64)
}

pub(crate) fn sys_sched_yield(c: &mut Ctx) -> SysResult {
    c.k.sched.need_resched = true;
    Ok(0)
}

const FUTEX_WAIT: u64 = 0;
const FUTEX_WAKE: u64 = 1;
const FUTEX_REQUEUE: u64 = 3;
const FUTEX_CMP_REQUEUE: u64 = 4;
const FUTEX_WAKE_OP: u64 = 5;
const FUTEX_LOCK_PI: u64 = 6;
const FUTEX_UNLOCK_PI: u64 = 7;
const FUTEX_TRYLOCK_PI: u64 = 8;
const FUTEX_WAIT_BITSET: u64 = 9;
const FUTEX_WAKE_BITSET: u64 = 10;
const FUTEX_CLOCK_REALTIME: u64 = 256;
const FUTEX_WAITERS: u32 = 0x8000_0000;
const FUTEX_TID_MASK: u32 = 0x3fff_ffff;

/// `futex(uaddr, op, val, timeout | val2, uaddr2, val3)`.
pub(crate) fn sys_futex(c: &mut Ctx, wide: bool) -> SysResult {
    let [uaddr, op, val, timeout, uaddr2, val3, _] = c.args;
    let cmd = op & 0x7f;
    let read = |c: &Ctx, a: u64| c.emu.read_u32(a).map_err(|_| Errno::EFAULT);
    if uaddr % 4 != 0 {
        return Err(Errno::EINVAL);
    }
    match cmd {
        FUTEX_WAIT | FUTEX_WAIT_BITSET => {
            let bitset = if cmd == FUTEX_WAIT {
                BITSET_ANY
            } else {
                val3 as u32
            };
            if bitset == 0 {
                return Err(Errno::EINVAL);
            }
            let deadline = if timeout == 0 {
                None
            } else {
                let t = read_timespec(c, timeout, wide)?;
                Some(if cmd == FUTEX_WAIT {
                    mono_ns(c.k).saturating_add(t)
                } else if op & FUTEX_CLOCK_REALTIME != 0 {
                    // Absolute wall-clock time, converted to the monotonic clock.
                    mono_ns(c.k).saturating_add(t.saturating_sub(real_ns(c.k)))
                } else {
                    t
                })
            };
            if read(c, uaddr)? != val as u32 {
                return Err(Errno::EAGAIN);
            }
            c.k.sched.futex_seq += 1;
            let seq = c.k.sched.futex_seq;
            block(
                c,
                Wait::Futex {
                    addr: uaddr,
                    bitset,
                    seq,
                },
                deadline,
                Some(Errno::ETIMEDOUT.as_ret()),
            );
            Ok(0)
        }
        FUTEX_WAKE => Ok(c.k.sched.futex_wake(uaddr, val, BITSET_ANY)),
        FUTEX_WAKE_BITSET => {
            if val3 as u32 == 0 {
                return Err(Errno::EINVAL);
            }
            Ok(c.k.sched.futex_wake(uaddr, val, val3 as u32))
        }
        FUTEX_REQUEUE | FUTEX_CMP_REQUEUE => {
            if cmd == FUTEX_CMP_REQUEUE && read(c, uaddr)? != val3 as u32 {
                return Err(Errno::EAGAIN);
            }
            if uaddr2 % 4 != 0 {
                return Err(Errno::EINVAL);
            }
            Ok(c.k
                .sched
                .futex_requeue(uaddr, val, uaddr2, timeout & 0xffff_ffff))
        }
        FUTEX_WAKE_OP => {
            let old = read(c, uaddr2)?;
            let new = wake_op(old, val3 as u32).ok_or(Errno::ENOSYS)?;
            c.emu.write_u32(uaddr2, new).map_err(|_| Errno::EFAULT)?;
            let mut n = c.k.sched.futex_wake(uaddr, val, BITSET_ANY);
            if wake_op_cmp(old, val3 as u32).ok_or(Errno::ENOSYS)? {
                n +=
                    c.k.sched
                        .futex_wake(uaddr2, timeout & 0xffff_ffff, BITSET_ANY);
            }
            Ok(n)
        }
        FUTEX_LOCK_PI | FUTEX_TRYLOCK_PI => {
            let tid = c.k.sched.current;
            let v = read(c, uaddr)?;
            if v & FUTEX_TID_MASK == 0 {
                c.emu
                    .write_u32(uaddr, tid | (v & FUTEX_WAITERS))
                    .map_err(|_| Errno::EFAULT)?;
                return Ok(0);
            }
            if v & FUTEX_TID_MASK == tid {
                return Err(Errno::EDEADLK);
            }
            if cmd == FUTEX_TRYLOCK_PI {
                return Err(Errno::EAGAIN);
            }
            c.emu
                .write_u32(uaddr, v | FUTEX_WAITERS)
                .map_err(|_| Errno::EFAULT)?;
            c.k.sched.futex_seq += 1;
            let seq = c.k.sched.futex_seq;
            let deadline = if timeout == 0 {
                None
            } else {
                // Absolute CLOCK_REALTIME.
                let t = read_timespec(c, timeout, wide)?;
                Some(mono_ns(c.k).saturating_add(t.saturating_sub(real_ns(c.k))))
            };
            // Retry the lock when woken.
            block_restart(
                c,
                Wait::Futex {
                    addr: uaddr,
                    bitset: BITSET_ANY,
                    seq,
                },
                deadline,
            )
        }
        FUTEX_UNLOCK_PI => {
            let v = read(c, uaddr)?;
            if v & FUTEX_TID_MASK != c.k.sched.current {
                return Err(Errno::EPERM);
            }
            c.emu.write_u32(uaddr, 0).map_err(|_| Errno::EFAULT)?;
            c.k.sched.futex_wake(uaddr, u64::MAX, BITSET_ANY);
            Ok(0)
        }
        _ => Err(Errno::ENOSYS),
    }
}

/// The operation of `FUTEX_WAKE_OP`: `val3 = op:4 cmp:4 oparg:12 cmparg:12`.
pub(crate) fn wake_op(old: u32, val3: u32) -> Option<u32> {
    let op = (val3 >> 28) & 7;
    let shift = (val3 >> 28) & 8 != 0;
    let mut arg = (val3 << 8) as i32 >> 20; // sign-extended 12 bits
    if shift {
        arg = 1i32.checked_shl(arg as u32 & 31).unwrap_or(0);
    }
    let arg = arg as u32;
    Some(match op {
        0 => arg,                   // SET
        1 => old.wrapping_add(arg), // ADD
        2 => old | arg,             // OR
        3 => old & !arg,            // ANDN
        4 => old ^ arg,             // XOR
        _ => return None,
    })
}

/// The comparison of `FUTEX_WAKE_OP`.
pub(crate) fn wake_op_cmp(old: u32, val3: u32) -> Option<bool> {
    let cmp = (val3 >> 24) & 0xf;
    let arg = (val3 << 20) as i32 >> 20;
    let old = old as i32;
    Some(match cmp {
        0 => old == arg,
        1 => old != arg,
        2 => old < arg,
        3 => old <= arg,
        4 => old > arg,
        5 => old >= arg,
        _ => return None,
    })
}

/// `nanosleep(req, rem)` and `clock_nanosleep(clock, flags, req, rem)`.
pub(crate) fn sys_nanosleep(
    c: &mut Ctx,
    clock: u64,
    abs: bool,
    req: u64,
    rem: u64,
    wide: bool,
) -> SysResult {
    let t = read_timespec(c, req, wide)?;
    let now = mono_ns(c.k);
    let deadline = match (abs, clock) {
        (false, _) => now.saturating_add(t),
        // REALTIME, REALTIME_COARSE, TAI
        (true, 0 | 5 | 11) => now.saturating_add(t.saturating_sub(real_ns(c.k))),
        (true, _) => t,
    };
    if !matches!(clock, 0..=7 | 9 | 11) {
        return Err(Errno::EINVAL);
    }
    if deadline <= now {
        return Ok(0);
    }
    // An absolute sleep reports no time left.
    let rem = if abs { 0 } else { rem };
    block(c, Wait::Sleep { rem, wide }, Some(deadline), Some(0));
    Ok(0)
}

/// `sched_getaffinity(pid, size, mask)`: one CPU... four, like a phone.
pub(crate) fn sys_sched_getaffinity(c: &mut Ctx, pid: u64, size: u64, mask: u64) -> SysResult {
    check_tid(c, pid)?;
    let w = c.emu.ptr_size();
    if size < w || size % w != 0 {
        return Err(Errno::EINVAL);
    }
    let mut buf = vec![0u8; w as usize];
    buf[0] = 0x0f;
    c.emu.write_bytes(mask, &buf).map_err(|_| Errno::EFAULT)?;
    Ok(w)
}

/// A `pid` argument naming this process or one of its threads (0 = caller).
pub(crate) fn check_tid(c: &Ctx, pid: u64) -> std::result::Result<u32, Errno> {
    let pid = pid as u32;
    if pid == 0 {
        return Ok(c.k.sched.current);
    }
    if pid == c.k.config.pid {
        return Ok(pid);
    }
    match c.k.sched.threads.get(&pid) {
        Some(t) if t.alive() && pid != IDLE_TID => Ok(pid),
        _ => Err(Errno::ESRCH),
    }
}

pub(crate) fn sys_robust_list(c: &mut Ctx, set: bool) -> SysResult {
    let a = c.args;
    // sizeof(struct robust_list_head)
    let want = match c.arch() {
        Arch::Arm64 => 24,
        Arch::Arm32 => 12,
    };
    if set {
        if a[1] != want {
            return Err(Errno::EINVAL);
        }
        c.k.sched.cur_mut().robust_list = (a[0], a[1]);
        return Ok(0);
    }
    let tid = check_tid(c, a[0])?;
    // The kernel reports the structure size even when no list was set.
    let head = c.k.sched.threads[&tid].robust_list.0;
    c.emu.write_ptr(a[1], head).map_err(|_| Errno::EFAULT)?;
    c.emu.write_ptr(a[2], want).map_err(|_| Errno::EFAULT)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sched() -> Sched {
        let mut s = Sched::new(100, "main".into(), 1000);
        for tid in [101, 102, 103] {
            let mut t = Thread::new(tid, format!("t{tid}"));
            t.ctx = None;
            s.threads.insert(tid, t);
        }
        s
    }

    fn wait_on(s: &mut Sched, tid: u32, addr: u64, bitset: u32) {
        s.futex_seq += 1;
        s.threads.get_mut(&tid).unwrap().state = State::Blocked {
            wait: Wait::Futex {
                addr,
                bitset,
                seq: s.futex_seq,
            },
            deadline: None,
            on_timeout: None,
        };
    }

    fn runnable(s: &Sched) -> Vec<u32> {
        s.threads
            .values()
            .filter(|t| matches!(t.state, State::Runnable))
            .map(|t| t.tid)
            .collect()
    }

    #[test]
    fn futex_wake_is_fifo_and_counts() {
        let mut s = sched();
        wait_on(&mut s, 102, 0x1000, BITSET_ANY);
        wait_on(&mut s, 101, 0x1000, BITSET_ANY);
        wait_on(&mut s, 103, 0x1000, BITSET_ANY);
        assert_eq!(s.futex_wake(0x2000, 10, BITSET_ANY), 0);
        assert_eq!(s.futex_wake(0x1000, 1, BITSET_ANY), 1);
        // 102 waited first.
        assert_eq!(runnable(&s), vec![100, 102]);
        assert_eq!(s.threads[&102].wake_result, Some(0));
        assert_eq!(s.futex_wake(0x1000, u64::MAX, BITSET_ANY), 2);
        assert_eq!(runnable(&s), vec![100, 101, 102, 103]);
    }

    #[test]
    fn futex_bitsets_select_waiters() {
        let mut s = sched();
        wait_on(&mut s, 101, 0x1000, 0b01);
        wait_on(&mut s, 102, 0x1000, 0b10);
        assert_eq!(s.futex_wake(0x1000, 10, 0b10), 1);
        assert_eq!(runnable(&s), vec![100, 102, 103]);
        assert!(matches!(s.threads[&101].state, State::Blocked { .. }));
    }

    #[test]
    fn futex_requeue_moves_waiters() {
        let mut s = sched();
        wait_on(&mut s, 101, 0x1000, BITSET_ANY);
        wait_on(&mut s, 102, 0x1000, BITSET_ANY);
        wait_on(&mut s, 103, 0x1000, BITSET_ANY);
        assert_eq!(s.futex_requeue(0x1000, 1, 0x2000, 1), 2);
        assert_eq!(runnable(&s), vec![100, 101]);
        // 102 moved, 103 stayed.
        assert_eq!(s.futex_wake(0x2000, 10, BITSET_ANY), 1);
        assert_eq!(runnable(&s), vec![100, 101, 102]);
        assert_eq!(s.futex_wake(0x1000, 10, BITSET_ANY), 1);
    }

    #[test]
    fn wake_op_arithmetic() {
        // FUTEX_OP(op, oparg, cmp, cmparg)
        let enc = |op: u32, oparg: u32, cmp: u32, cmparg: u32| {
            (op << 28) | ((cmp & 0xf) << 24) | ((oparg & 0xfff) << 12) | (cmparg & 0xfff)
        };
        assert_eq!(wake_op(5, enc(0, 7, 0, 0)), Some(7)); // SET
        assert_eq!(wake_op(5, enc(1, 7, 0, 0)), Some(12)); // ADD
        assert_eq!(wake_op(5, enc(1, 0xfff, 0, 0)), Some(4)); // ADD -1
        assert_eq!(wake_op(0b100, enc(2, 1, 0, 0)), Some(0b101)); // OR
        assert_eq!(wake_op(0b111, enc(3, 2, 0, 0)), Some(0b101)); // ANDN
        assert_eq!(wake_op(0b110, enc(4, 3, 0, 0)), Some(0b101)); // XOR
        assert_eq!(wake_op(0, enc(8, 4, 0, 0)), Some(16)); // SET 1 << 4
        assert_eq!(wake_op(0, enc(6, 0, 0, 0)), None);
        assert_eq!(wake_op_cmp(1, enc(0, 0, 0, 1)), Some(true)); // EQ
        assert_eq!(wake_op_cmp(1, enc(0, 0, 1, 1)), Some(false)); // NE
        assert_eq!(wake_op_cmp(0, enc(0, 0, 4, 0xfff)), Some(true)); // 0 > -1
        assert_eq!(wake_op_cmp(1, enc(0, 0, 3, 1)), Some(true)); // LE
        assert_eq!(wake_op_cmp(1, enc(0, 0, 9, 1)), None);
    }

    #[test]
    fn pick_is_round_robin_and_respects_call_owners() {
        let mut s = sched();
        assert_eq!(s.pick(), Some(101));
        s.current = 103;
        assert_eq!(s.pick(), Some(100), "wraps around");
        // 100 owns depth 1 and 102 depth 2: 100 must wait for 102's call.
        s.owners = vec![100, 102];
        assert_eq!(s.pick(), Some(101));
        s.current = 102;
        for t in [101, 103] {
            s.threads.get_mut(&t).unwrap().state = State::Exited;
        }
        assert_eq!(s.pick(), Some(102));
        s.threads.get_mut(&102).unwrap().state = State::Blocked {
            wait: Wait::Sleep {
                rem: 0,
                wide: false,
            },
            deadline: None,
            on_timeout: None,
        };
        assert_eq!(s.pick(), None, "the depth-1 owner cannot run");
        s.owners = vec![100];
        assert_eq!(s.pick(), Some(100));
    }

    #[test]
    fn idle_runs_last() {
        let mut s = sched();
        s.threads
            .insert(IDLE_TID, Thread::new(IDLE_TID, "idle".into()));
        s.owners = vec![IDLE_TID];
        s.current = IDLE_TID;
        assert_eq!(s.pick(), Some(100));
        for t in [100, 101, 102, 103] {
            s.threads.get_mut(&t).unwrap().state = State::Exited;
        }
        assert_eq!(s.pick(), Some(IDLE_TID));
        assert_eq!(s.live(), 0);
    }

    #[test]
    fn deadlock_report_names_waits() {
        let mut s = sched();
        wait_on(&mut s, 100, 0x4000_1230, BITSET_ANY);
        s.threads.get_mut(&101).unwrap().state = State::Exited;
        let r = s.deadlock_report();
        assert!(
            r.contains("tid 100 \"main\" futex wait on 0x40001230"),
            "{r}"
        );
        assert!(!r.contains("tid 101"), "{r}");
        assert!(r.contains("tid 102 \"t102\" runnable"), "{r}");
    }
}
