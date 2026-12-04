//! Core abstractions for rustidbg, an emulator for Android native libraries.
//!
//! This crate does not depend on any CPU emulator. A [`Backend`] implementation
//! (for example `rustidbg-unicorn`) provides the CPU. On top of it, [`Emulator`]
//! provides:
//!
//! * address space management ([`MemoryMap`]), kept in sync with the backend;
//! * guest function calls ([`Emulator::call`]), re-entrant from host code;
//! * host callbacks callable from the guest ([`Emulator::register_callback`]);
//! * syscall dispatch to a pluggable [`SyscallHandler`].

pub mod abi;
pub mod arch;
pub mod backend;
pub mod emulator;
pub mod error;
pub mod memory;

pub use abi::{Arg, ArgCursor, Ret, VaList};
pub use arch::{Arch, Reg};
pub use backend::{Backend, Fault, FaultKind, MemAccess, StopReason};
pub use emulator::{CpuContext, CpuSnapshot, Emulator, EmulatorConfig, HostFn, SyscallHandler};
pub use error::{Error, Result};
pub use memory::{page_ceil, page_floor, MemoryMap, Perm, Region, PAGE_SIZE};
