//! Error type shared by all rustidbg crates.

use thiserror::Error;

/// Errors raised by the emulator core and backends.
#[derive(Debug, Error)]
pub enum Error {
    /// The CPU backend reported an error (unmapped access, invalid instruction, ...).
    #[error("backend error at pc={pc:#x}: {msg}")]
    Backend { pc: u64, msg: String },

    /// The guest raised a CPU exception other than a supervisor call.
    #[error("unhandled CPU exception {intno} at pc={pc:#x}")]
    Exception { pc: u64, intno: u32 },

    /// Emulation stopped without reaching the expected return address.
    #[error("emulation stopped unexpectedly at pc={pc:#x}")]
    UnexpectedStop { pc: u64 },

    /// A memory operation was rejected by the memory map.
    #[error("memory error: {0}")]
    Memory(String),

    /// An argument was invalid (bad alignment, out of range, ...).
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// A host callback failed.
    #[error("callback `{name}` failed: {msg}")]
    Callback { name: String, msg: String },

    /// The guest requested process termination.
    #[error("guest exited with status {0}")]
    Exit(i32),

    /// The process was killed by a signal whose action is the default one.
    #[error("guest killed by signal {0}")]
    Signal(i32),

    /// Every guest thread is blocked and nothing can wake them.
    #[error("deadlock: {0}")]
    Deadlock(String),

    /// Any other error.
    #[error("{0}")]
    Other(String),
}

/// Convenience alias.
pub type Result<T, E = Error> = std::result::Result<T, E>;
