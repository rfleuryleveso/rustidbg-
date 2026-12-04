//! The CPU backend abstraction.
//!
//! A backend owns the CPU state and guest physical memory. It has no notion of
//! syscalls or callbacks: on every supervisor call it stops and returns
//! [`StopReason::Interrupt`], and the [`Emulator`](crate::Emulator) run loop
//! handles the call in Rust with full mutable access to the emulator state.
//! This avoids callbacks re-entering the backend while it is running.

use crate::arch::{Arch, Reg};
use crate::memory::Perm;
use crate::Result;

/// Why [`Backend::run`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    /// The program counter reached the `until` address.
    Until,
    /// The guest raised a CPU exception. `intno` is the backend's exception
    /// number; [`INTNO_SVC`] is a supervisor call. The program counter already
    /// points after the faulting instruction.
    Interrupt { intno: u32 },
    /// Execution stopped for another reason (instruction budget, explicit stop).
    Stopped,
}

/// Exception number of a supervisor call (`svc`), as reported by Unicorn
/// (QEMU's `EXCP_SWI`). Other backends must translate to this value.
pub const INTNO_SVC: u32 = 2;

/// Exception number of a breakpoint (`bkpt` / `brk`), QEMU's `EXCP_BKPT`.
pub const INTNO_BKPT: u32 = 7;

/// A CPU emulation backend.
pub trait Backend {
    /// The guest architecture.
    fn arch(&self) -> Arch;

    /// Map `size` bytes at `addr` (both page aligned).
    fn mem_map(&mut self, addr: u64, size: u64, perm: Perm) -> Result<()>;
    /// Unmap `size` bytes at `addr` (both page aligned).
    fn mem_unmap(&mut self, addr: u64, size: u64) -> Result<()>;
    /// Change protection of `size` bytes at `addr` (both page aligned).
    fn mem_protect(&mut self, addr: u64, size: u64, perm: Perm) -> Result<()>;
    /// Read guest memory, ignoring page protections.
    fn mem_read(&self, addr: u64, buf: &mut [u8]) -> Result<()>;
    /// Write guest memory, ignoring page protections.
    fn mem_write(&mut self, addr: u64, data: &[u8]) -> Result<()>;

    /// Read a register.
    fn reg_read(&self, reg: Reg) -> Result<u64>;
    /// Write a register.
    fn reg_write(&mut self, reg: Reg, value: u64) -> Result<()>;

    /// Start executing at `begin` until the program counter equals `until`, a
    /// CPU exception occurs, or another stop condition is met.
    ///
    /// On ARM32, bit 0 of `begin` selects Thumb state.
    fn run(&mut self, begin: u64, until: u64) -> Result<StopReason>;

    /// Limit how many instructions each [`run`](Backend::run) may execute.
    /// `0` means no limit. Reaching the limit returns [`StopReason::Stopped`].
    fn set_instruction_limit(&mut self, count: u64);

    /// Install a per-instruction trace callback, or remove it with `None`.
    /// The callback receives the address and size of each instruction.
    fn set_code_trace(&mut self, cb: Option<Box<dyn FnMut(u64, u32)>>) -> Result<()>;

    /// Drop cached translations for `[addr, addr+size)` after guest code was
    /// modified by the host.
    fn invalidate_code(&mut self, addr: u64, size: u64) -> Result<()>;
}
