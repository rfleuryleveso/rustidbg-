//! The CPU backend abstraction.
//!
//! A backend owns the CPU state and guest physical memory. It has no notion of
//! syscalls or callbacks: on every supervisor call it stops and returns
//! [`StopReason::Interrupt`], and the [`Emulator`](crate::Emulator) run loop
//! handles the call in Rust with full mutable access to the emulator state.
//! This avoids callbacks re-entering the backend while it is running.

use std::any::Any;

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
    /// A memory access failed. The program counter points at the faulting
    /// instruction.
    Fault { kind: FaultKind, addr: u64 },
    /// Execution stopped for another reason (instruction budget, explicit stop).
    Stopped,
}

/// The kind of a failed memory access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultKind {
    ReadUnmapped,
    WriteUnmapped,
    FetchUnmapped,
    ReadProtected,
    WriteProtected,
    FetchProtected,
}

impl FaultKind {
    /// True for an access to unmapped memory (`SEGV_MAPERR`), false for a
    /// permission fault (`SEGV_ACCERR`).
    pub fn unmapped(self) -> bool {
        matches!(
            self,
            Self::ReadUnmapped | Self::WriteUnmapped | Self::FetchUnmapped
        )
    }
}

/// A CPU fault the guest may handle with a signal handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// A failed memory access at `addr`.
    Memory { kind: FaultKind, addr: u64 },
    /// An undefined instruction.
    Undefined,
    /// A breakpoint instruction (`brk` / `bkpt`).
    Breakpoint,
}

/// Exception number of a supervisor call (`svc`), as reported by Unicorn
/// (QEMU's `EXCP_SWI`). Other backends must translate to this value.
pub const INTNO_SVC: u32 = 2;

/// Exception number of a breakpoint (`bkpt` / `brk`), QEMU's `EXCP_BKPT`.
pub const INTNO_BKPT: u32 = 7;

/// Exception number of an undefined instruction, QEMU's `EXCP_UDEF`.
pub const INTNO_UDEF: u32 = 1;

/// A guest data access reported by [`Backend::set_mem_trace`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemAccess {
    /// True for a write, false for a read.
    pub write: bool,
    pub addr: u64,
    pub size: u32,
    /// The value written (0 for reads, which are reported before they happen).
    pub value: u64,
}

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

    /// Install a data access trace callback, or remove it with `None`.
    /// Backends without memory hooks keep the default, which refuses.
    fn set_mem_trace(&mut self, cb: Option<Box<dyn FnMut(MemAccess)>>) -> Result<()> {
        match cb {
            None => Ok(()),
            Some(_) => Err(crate::Error::Other(
                "this backend cannot trace memory accesses".into(),
            )),
        }
    }

    /// Save the complete CPU state: integer and SIMD registers, flags, TLS
    /// and the execution state (ARM or Thumb).
    fn save_context(&self) -> Result<Box<dyn Any>>;

    /// Restore a state saved by [`save_context`](Backend::save_context).
    fn restore_context(&mut self, ctx: &dyn Any) -> Result<()>;

    /// Drop cached translations for `[addr, addr+size)` after guest code was
    /// modified by the host.
    fn invalidate_code(&mut self, addr: u64, size: u64) -> Result<()>;
}
