//! Android process emulation: a ready-to-use emulator with Bionic's `libc.so`
//! initialized, a dynamic linker and Linux syscalls.
//!
//! ```no_run
//! use rustidbg_android::{AndroidConfig, AndroidEmulator};
//! use rustidbg_core::Arch;
//!
//! let mut android = AndroidEmulator::new(AndroidConfig::new(Arch::Arm64)).unwrap();
//! let s = android.new_cstring("hello").unwrap();
//! let libc = android.libc();
//! assert_eq!(android.call_symbol(libc, "strlen", &[s]).unwrap(), 5);
//! ```

mod process;

use std::path::{Path, PathBuf};
use std::rc::Rc;

use rustidbg_core::{Arch, Emulator, EmulatorConfig, Error, Result};
use rustidbg_elf::{
    dl, load_library, symbol_address, DirResolver, LibraryFile, Linker, ModuleId, SharedLinker,
};
use rustidbg_linux::{Linux, LinuxConfig};
use rustidbg_unicorn::UnicornBackend;

pub use process::ProcessInfo;

/// Directory holding the bundled Bionic libraries (AOSP 6.0, SDK 23).
pub fn bundled_libs_dir(arch: Arch) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("libs/sdk23")
        .join(lib_dir_name(arch))
}

fn lib_dir_name(arch: Arch) -> &'static str {
    match arch {
        Arch::Arm32 => "lib",
        Arch::Arm64 => "lib64",
    }
}

/// Configuration of an emulated Android process.
#[derive(Debug, Clone)]
pub struct AndroidConfig {
    pub arch: Arch,
    /// `argv[0]` and `__progname`.
    pub process_name: String,
    /// Environment, as `KEY=VALUE` strings.
    pub env: Vec<String>,
    /// Extra library directories searched before the bundled Bionic libraries:
    /// `(host directory, guest directory)`.
    pub lib_dirs: Vec<(PathBuf, String)>,
    pub stack_size: u64,
    pub linux: LinuxConfig,
}

impl AndroidConfig {
    pub fn new(arch: Arch) -> Self {
        Self {
            arch,
            process_name: "com.example.app".into(),
            env: vec![
                "ANDROID_DATA=/data".into(),
                "ANDROID_ROOT=/system".into(),
                "PATH=/sbin:/vendor/bin:/system/sbin:/system/bin:/system/xbin".into(),
            ],
            lib_dirs: Vec::new(),
            stack_size: 0x10_0000,
            linux: LinuxConfig::default(),
        }
    }
}

/// An Android process with Bionic loaded.
pub struct AndroidEmulator {
    pub emu: Emulator,
    pub linker: SharedLinker,
    pub linux: Rc<Linux>,
    pub process: ProcessInfo,
    libc: ModuleId,
}

impl AndroidEmulator {
    /// Build the process: CPU, kernel, TLS and kernel argument block, linker
    /// with libdl, then load and initialize `libc.so`.
    pub fn new(config: AndroidConfig) -> Result<Self> {
        let arch = config.arch;
        let backend = UnicornBackend::new(arch)?;
        let mut emu = Emulator::new(
            Box::new(backend),
            EmulatorConfig {
                stack_size: config.stack_size,
                ..EmulatorConfig::default()
            },
        )?;
        let linux = Rc::new(Linux::new(config.linux.clone()));
        emu.set_syscall_handler(linux.clone());

        let process = process::setup(&mut emu, &config)?;

        let mut resolver = DirResolver::new();
        for (host, guest) in &config.lib_dirs {
            resolver.add(host, guest);
        }
        resolver.add(
            bundled_libs_dir(arch),
            &format!("/system/{}", lib_dir_name(arch)),
        );
        let mut linker = Linker::new(arch, Box::new(resolver));
        linker.set_init_args(process.argc, process.argv, process.envp);
        let linker = linker.shared();
        dl::install(&mut emu, &linker)?;

        let libc = load_library(&linker, &mut emu, "libc.so", true)?;
        Ok(Self {
            emu,
            linker,
            linux,
            process,
            libc,
        })
    }

    pub fn arch(&self) -> Arch {
        self.emu.arch()
    }

    /// The `libc.so` module.
    pub fn libc(&self) -> ModuleId {
        self.libc
    }

    /// Load a library by name, found through the configured directories.
    pub fn load_library(&mut self, name: &str) -> Result<ModuleId> {
        load_library(&self.linker, &mut self.emu, name, false)
    }

    /// Load a library from a host file. It appears in the guest as
    /// `/data/app/lib/<file name>`. Its dependencies are resolved through the
    /// configured directories and the file's own directory.
    pub fn load_library_file(&mut self, host_path: impl AsRef<Path>) -> Result<ModuleId> {
        let host_path = host_path.as_ref();
        let data = std::fs::read(host_path)
            .map_err(|e| Error::Other(format!("{}: {e}", host_path.display())))?;
        let name = host_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| Error::InvalidArgument(format!("bad path {}", host_path.display())))?
            .to_string();
        if let Some(dir) = host_path.parent() {
            for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                let p = entry.path();
                if p.extension().is_some_and(|e| e == "so") && p != host_path {
                    if let (Some(n), Ok(d)) =
                        (p.file_name().and_then(|n| n.to_str()), std::fs::read(&p))
                    {
                        if self.linker.borrow().find_module(n).is_none() {
                            self.linker.borrow_mut().add_file(LibraryFile {
                                path: format!("/data/app/lib/{n}"),
                                data: d,
                            });
                        }
                    }
                }
            }
        }
        self.linker.borrow_mut().add_file(LibraryFile {
            path: format!("/data/app/lib/{name}"),
            data,
        });
        self.load_library(&name)
    }

    /// Address of an exported symbol of `module`. IFUNCs are resolved.
    pub fn symbol(&mut self, module: ModuleId, name: &str) -> Result<u64> {
        symbol_address(&self.linker, &mut self.emu, module, name)?
            .ok_or_else(|| Error::Other(format!("symbol \"{name}\" not found")))
    }

    /// Call an exported function of `module`.
    pub fn call_symbol(&mut self, module: ModuleId, name: &str, args: &[u64]) -> Result<u64> {
        let addr = self.symbol(module, name)?;
        self.emu.call(addr, args)
    }

    /// Allocate guest memory with libc's `malloc`.
    pub fn malloc(&mut self, size: u64) -> Result<u64> {
        let p = self.call_symbol(self.libc, "malloc", &[size])?;
        if p == 0 {
            return Err(Error::Memory(format!("malloc({size}) failed")));
        }
        Ok(p)
    }

    /// Free memory from [`malloc`](Self::malloc).
    pub fn free(&mut self, ptr: u64) -> Result<()> {
        self.call_symbol(self.libc, "free", &[ptr]).map(|_| ())
    }

    /// Copy a string into a new `malloc` allocation, NUL terminated.
    pub fn new_cstring(&mut self, s: &str) -> Result<u64> {
        let p = self.malloc(s.len() as u64 + 1)?;
        self.emu.write_cstr(p, s.as_bytes())?;
        Ok(p)
    }

    /// Guest `errno` of the main thread.
    pub fn errno(&self) -> Result<i32> {
        Ok(self.emu.read_u32(self.process.errno_addr)? as i32)
    }

    /// Everything the guest wrote to stdout.
    pub fn stdout(&self) -> String {
        String::from_utf8_lossy(&self.linux.stdout()).into_owned()
    }

    /// Everything the guest wrote to stderr.
    pub fn stderr(&self) -> String {
        String::from_utf8_lossy(&self.linux.stderr()).into_owned()
    }
}
