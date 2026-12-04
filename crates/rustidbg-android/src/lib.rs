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

mod logcat;
mod process;
mod properties;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use rustidbg_core::{Arch, Emulator, EmulatorConfig, Error, Result};
use rustidbg_elf::{
    dl, load_library, symbol_address, DirResolver, LibraryFile, Linker, ModuleId, SharedLinker,
};
use rustidbg_jni::{JValue, JniError, JniResult, Vm};
use rustidbg_linux::{Linux, LinuxConfig};
use rustidbg_unicorn::UnicornBackend;

pub use logcat::{LogLine, Logcat};
pub use process::ProcessInfo;
pub use properties::{default_properties, PropertyArea, PropertyError};
pub use rustidbg_jni as jni;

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
    /// System properties, readable with `__system_property_get`.
    pub properties: BTreeMap<String, String>,
    /// Kernel settings. `process_name` and `exe_path` follow this config when
    /// left at their defaults.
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
            properties: default_properties(arch),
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
    /// Messages logged through `liblog`.
    pub logcat: Logcat,
    libc: ModuleId,
    vm: Option<Rc<Vm>>,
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
        let mut linux_config = config.linux.clone();
        let defaults = LinuxConfig::default();
        if linux_config.process_name == defaults.process_name {
            linux_config.process_name = config.process_name.clone();
        }
        if linux_config.exe_path == defaults.exe_path {
            linux_config.exe_path = match arch {
                Arch::Arm32 => "/system/bin/app_process32",
                Arch::Arm64 => "/system/bin/app_process64",
            }
            .into();
        }
        let linux = Rc::new(Linux::new(linux_config));
        emu.set_syscall_handler(linux.clone());
        linux.install(&mut emu)?;
        let area = PropertyArea::build(&config.properties)
            .map_err(|e| Error::InvalidArgument(format!("system properties: {e:?}")))?;
        let area = Rc::new(RefCell::new(area));
        {
            let mut vfs = linux.vfs();
            vfs.add_file_with_mode(PROPERTIES_FILE, area.borrow().bytes().to_vec(), 0o444);
            // The device's own sockets.
            vfs.add_dir("/dev/socket");
            for path in [
                rustidbg_linux::net::PROPERTY_SERVICE,
                rustidbg_linux::net::LOGDW,
            ] {
                let _ = vfs.create_socket(path, 0o666);
            }
            vfs.mount(
                &format!("/system/{}", lib_dir_name(arch)),
                bundled_libs_dir(arch),
                false,
            );
            for (host, guest) in &config.lib_dirs {
                vfs.mount(guest, host, false);
            }
            vfs.add_dir(&format!("/data/data/{}", config.process_name));
        }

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
        let logcat: Logcat = Rc::new(RefCell::new(Vec::new()));
        logcat::install(&mut emu, &linker, &logcat)?;
        install_services(&linux, area, &logcat);

        let libc = load_library(&linker, &mut emu, "libc.so", true)?;
        Ok(Self {
            emu,
            linker,
            linux,
            process,
            logcat,
            libc,
            vm: None,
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
        self.linux
            .vfs()
            .add_file_with_mode(&format!("/data/app/lib/{name}"), data.clone(), 0o755);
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

    /// The Java VM, created on first use. Native method symbols are looked up
    /// in all loaded libraries.
    pub fn vm(&mut self) -> Result<Rc<Vm>> {
        if let Some(vm) = &self.vm {
            return Ok(vm.clone());
        }
        let vm = Vm::new(&mut self.emu)?;
        let linker = self.linker.clone();
        vm.set_symbol_resolver(move |emu, name| {
            let ids: Vec<ModuleId> = linker.borrow().modules().map(|m| m.id).collect();
            ids.into_iter()
                .find_map(|id| symbol_address(&linker, emu, id, name).ok().flatten())
        });
        let linux = self.linux.clone();
        vm.set_thread_resolver(move || linux.current_thread());
        self.vm = Some(vm.clone());
        Ok(vm)
    }

    /// The Java VM if one has been created.
    pub fn vm_if_created(&self) -> Option<Rc<Vm>> {
        self.vm.clone()
    }

    /// Load an app library from a host file and run its `JNI_OnLoad`, if any.
    /// Returns the module and the JNI version `JNI_OnLoad` reported.
    pub fn load_jni_library(
        &mut self,
        host_path: impl AsRef<Path>,
    ) -> Result<(ModuleId, Option<i32>)> {
        let id = self.load_library_file(host_path)?;
        let vm = self.vm()?;
        let onload = symbol_address(&self.linker, &mut self.emu, id, "JNI_OnLoad")?;
        let version = match onload {
            Some(addr) => Some(vm.call_jni_onload(&mut self.emu, addr).map_err(jni_error)?),
            None => None,
        };
        Ok((id, version))
    }

    /// Call a static native method, as Java would.
    pub fn call_static(
        &mut self,
        class: &str,
        name: &str,
        sig: &str,
        args: &[JValue],
    ) -> JniResult<JValue> {
        let vm = self.vm()?;
        vm.call_static(&mut self.emu, class, name, sig, args)
    }

    /// Log messages formatted as `P/tag: message`.
    pub fn logcat_lines(&self) -> Vec<String> {
        self.logcat.borrow().iter().map(|l| l.to_string()).collect()
    }

    /// Read a system property through Bionic's `__system_property_get`.
    pub fn property(&mut self, name: &str) -> Result<Option<String>> {
        let n = self.new_cstring(name)?;
        let buf = self.malloc(properties::PROP_VALUE_MAX as u64)?;
        let len = self.call_symbol(self.libc, "__system_property_get", &[n, buf])?;
        let v = self.emu.read_string(buf)?;
        self.free(n)?;
        self.free(buf)?;
        Ok(((len as u32) > 0).then_some(v))
    }

    /// Run the threads the guest started until each has exited or blocks
    /// with nothing to wake it (see [`Linux::run_threads`]).
    pub fn run_threads(&mut self) -> Result<()> {
        self.linux.run_threads(&mut self.emu)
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

/// Path of the property area file.
const PROPERTIES_FILE: &str = "/dev/__properties__";

/// What `init`, `logd` and `zygote` provide to an app process: the property
/// service, the log daemon, and `SIGPIPE` ignored.
fn install_services(linux: &Linux, area: Rc<RefCell<PropertyArea>>, log: &Logcat) {
    linux.set_property_hook(Box::new(move |emu, vfs, name, value| {
        let mut a = area.borrow_mut();
        // init refuses to change read-only properties once set.
        if name.starts_with("ro.") && a.get(name).is_some() {
            log::info!("property service: refusing to change {name}");
            return false;
        }
        if let Err(e) = a.add(name, value) {
            log::info!("property service: {name}={value}: {e:?}");
            return false;
        }
        // The area is shared memory: update the file and every mapping.
        let bytes = a.bytes();
        if let Ok(rustidbg_linux::vfs::Node::File(f)) = vfs.lookup(PROPERTIES_FILE) {
            f.borrow_mut().data = bytes.to_vec();
        }
        let regions: Vec<(u64, u64)> = emu
            .memory()
            .iter()
            .filter(|r| r.name == PROPERTIES_FILE)
            .map(|r| (r.start, r.size()))
            .collect();
        for (start, size) in regions {
            let n = (size as usize).min(bytes.len());
            if let Err(e) = emu.write_bytes(start, &bytes[..n]) {
                log::warn!("property area update at {start:#x}: {e}");
            }
        }
        true
    }));
    let log = log.clone();
    linux.set_log_hook(Box::new(move |prio, tag, msg| {
        logcat::push(&log, prio, tag.to_string(), msg.to_string());
    }));
    linux.set_initial_sigaction(
        rustidbg_linux::signal::SIGPIPE,
        rustidbg_linux::SigAction {
            handler: 1, // SIG_IGN
            ..Default::default()
        },
    );
}

fn jni_error(e: JniError) -> Error {
    match e {
        JniError::Emu(e) => e,
        e => Error::Other(e.to_string()),
    }
}
