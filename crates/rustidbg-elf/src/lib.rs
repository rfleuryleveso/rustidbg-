//! ELF loading and dynamic linking for rustidbg.
//!
//! * [`parse`]: reads ELF files the way a dynamic linker does (program
//!   headers and the dynamic segment only), including Android packed
//!   relocations (APS2) and RELR.
//! * [`linker`]: maps libraries, resolves symbols, applies relocations, and
//!   orders constructors like Bionic's linker.
//! * [`dl`]: host implementations of `dlopen`, `dlsym`, `dladdr`,
//!   `dl_iterate_phdr`, `dl_unwind_find_exidx` and the related functions.

pub mod dl;
pub mod linker;
pub mod parse;
pub mod reloc;

pub use linker::{
    load_library, run_pending, symbol_address, DirResolver, LibraryFile, LibraryResolver, Linker,
    Loaded, Module, ModuleId, Pending, SharedLinker, SymKind, Symbol,
};
pub use parse::{ElfImage, ParseError};
