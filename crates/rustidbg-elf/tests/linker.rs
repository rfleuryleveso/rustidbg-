//! Linker tests on freestanding fixtures (see `tools/build-fixtures.sh`).

use std::path::PathBuf;

use rustidbg_core::{Arch, Emulator, EmulatorConfig, Error, Perm};
use rustidbg_elf::{
    dl, load_library, symbol_address, DirResolver, LibraryFile, Linker, ModuleId, SharedLinker,
};
use rustidbg_unicorn::UnicornBackend;

const ARCHES: [Arch; 2] = [Arch::Arm64, Arch::Arm32];
const APP_DIR: &str = "/data/app/com.example/lib";

fn fixtures(arch: Arch) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(arch.abi_name())
}

fn bionic(arch: Arch) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../rustidbg-android/libs/sdk23")
        .join(match arch {
            Arch::Arm32 => "lib",
            Arch::Arm64 => "lib64",
        })
}

fn setup(arch: Arch, with_bionic: bool) -> (Emulator, SharedLinker) {
    let backend = UnicornBackend::new(arch).unwrap();
    let mut emu = Emulator::new(Box::new(backend), EmulatorConfig::default()).unwrap();
    emu.set_instruction_limit(10_000_000);
    let mut r = DirResolver::new();
    r.add(fixtures(arch), APP_DIR);
    if with_bionic {
        r.add(bionic(arch), "/system/lib");
    }
    (emu, Linker::new(arch, Box::new(r)).shared())
}

fn call(
    emu: &mut Emulator,
    linker: &SharedLinker,
    id: ModuleId,
    name: &str,
    args: &[u64],
) -> rustidbg_core::Result<u64> {
    let addr = symbol_address(linker, emu, id, name)?.unwrap_or_else(|| panic!("no symbol {name}"));
    emu.call(addr, args)
}

fn check_main(arch: Arch, file: &str) {
    let (mut emu, linker) = setup(arch, false);
    let id = load_library(&linker, &mut emu, file, false)
        .unwrap_or_else(|e| panic!("{arch:?} {file}: {e}"));
    let mut c = |name: &str, args: &[u64]| call(&mut emu, &linker, id, name, args).unwrap();

    // Constructors ran in priority order.
    assert_eq!(c("get_init", &[]), 12, "{file}");
    // RELATIVE function pointers.
    assert_eq!(c("call_table", &[0, 5]), 6);
    assert_eq!(c("call_table", &[1, 5]), 15);
    // JUMP_SLOT into the dependency.
    assert_eq!(c("mul", &[6, 7]), 42);
    // GLOB_DAT and ABS to imported data.
    assert_eq!(c("read_counter", &[]), 505);
    // Weak undefined resolves to 0.
    assert_eq!(c("has_weak", &[]), 0);
    // BSS is zeroed and writable.
    assert_eq!(c("touch_bss", &[7]), 7);
    assert_eq!(c("touch_bss", &[7]), 7007);
    // IFUNC through a symbol and through IRELATIVE.
    assert_eq!(c("call_picked", &[]), 1111);
    assert_eq!(c("call_picked_local", &[]), 2222);
    let g = c("get_greeting", &[]);
    assert_eq!(emu.read_string(g).unwrap(), "hello");

    // A missing strong import traps with a useful error.
    let err = call(&mut emu, &linker, id, "call_missing", &[]).unwrap_err();
    assert!(err.to_string().contains("missing_strong"), "{err}");

    let l = linker.borrow();
    let main = l.module(id).unwrap();
    assert_eq!(main.name, file);
    assert_eq!(main.path, format!("{APP_DIR}/{file}"));
    let dep = l.find_module("libfix_dep.so").expect("dependency loaded");
    assert_eq!(main.needed, vec![dep]);
    assert_eq!(
        l.module(dep).unwrap().path,
        format!("{APP_DIR}/libfix_dep.so")
    );

    // Segment protections: text is RX, RELRO is read-only, data is RW.
    let text = main.symbol("mul").unwrap().addr & !1;
    assert_eq!(emu.region(text).unwrap().perm, Perm::RX);
    assert_eq!(emu.region(text).unwrap().name, main.path);
    let data = main.symbol("init_value").unwrap().addr;
    assert_eq!(emu.region(data).unwrap().perm, Perm::RW);

    // Interposition: the first loaded definition wins in global lookup.
    let first = l.lookup_global("shared_name").unwrap();
    assert_eq!(first.addr, main.symbol("shared_name").unwrap().addr);
    // Lookups by address.
    assert_eq!(main.symbol_at(text + 2).unwrap().name, "mul");
    assert_eq!(l.module_at(text).unwrap().id, id);
}

#[test]
fn load_and_relocate_plain() {
    for arch in ARCHES {
        check_main(arch, "libfix_main.so");
    }
}

#[test]
fn load_and_relocate_android_packed() {
    for arch in ARCHES {
        check_main(arch, "libfix_main_aps2.so");
    }
}

#[test]
fn load_and_relocate_relr() {
    for arch in ARCHES {
        check_main(arch, "libfix_main_relr.so");
    }
}

#[test]
fn loading_twice_returns_same_module() {
    for arch in ARCHES {
        let (mut emu, linker) = setup(arch, false);
        let a = load_library(&linker, &mut emu, "libfix_main.so", false).unwrap();
        let b = load_library(&linker, &mut emu, "/some/where/libfix_main.so", false).unwrap();
        assert_eq!(a, b);
        assert_eq!(linker.borrow().modules().count(), 2);
        // Constructors ran once.
        assert_eq!(call(&mut emu, &linker, a, "get_init", &[]).unwrap(), 12);
    }
}

#[test]
fn missing_dependency_rolls_back() {
    for arch in ARCHES {
        // libfix_dl.so needs libdl.so, which this resolver cannot find.
        let (mut emu, linker) = setup(arch, false);
        let regions_before = emu.memory().len();
        let err = load_library(&linker, &mut emu, "libfix_dl.so", false).unwrap_err();
        assert!(err.to_string().contains("\"libdl.so\" not found"), "{err}");
        assert_eq!(linker.borrow().modules().count(), 0);
        // Only the linker's string arena remains mapped.
        assert!(emu.memory().len() <= regions_before + 1);
        let err = load_library(&linker, &mut emu, "libnothing.so", false).unwrap_err();
        assert!(err.to_string().contains("libnothing.so"));
    }
}

#[test]
fn rejects_wrong_architecture_and_garbage() {
    let (mut emu, linker) = setup(Arch::Arm64, false);
    let data = std::fs::read(fixtures(Arch::Arm32).join("libfix_dep.so")).unwrap();
    linker.borrow_mut().add_file(LibraryFile {
        path: "/tmp/libwrong.so".into(),
        data,
    });
    let err = load_library(&linker, &mut emu, "libwrong.so", false).unwrap_err();
    assert!(err.to_string().contains("cannot be loaded"), "{err}");
    linker.borrow_mut().add_file(LibraryFile {
        path: "/tmp/libgarbage.so".into(),
        data: b"definitely not an ELF file".to_vec(),
    });
    let err = load_library(&linker, &mut emu, "libgarbage.so", false).unwrap_err();
    assert!(err.to_string().contains("not an ELF"), "{err}");
}

#[test]
fn strict_mode_fails_on_missing_symbols() {
    for arch in ARCHES {
        let (mut emu, linker) = setup(arch, false);
        linker.borrow_mut().strict = true;
        let err = load_library(&linker, &mut emu, "libfix_main.so", false).unwrap_err();
        assert!(
            matches!(&err, Error::Other(m) if m.contains("missing_strong")),
            "{err}"
        );
        assert_eq!(linker.borrow().modules().count(), 0);
    }
}

#[test]
fn symbol_overrides_hook_imports() {
    for arch in ARCHES {
        let (mut emu, linker) = setup(arch, false);
        let hook = emu
            .register_callback("dep_mul_hook", |emu| Ok(emu.arg(0)? + emu.arg(1)?))
            .unwrap();
        linker.borrow_mut().add_override("dep_mul", hook);
        let id = load_library(&linker, &mut emu, "libfix_main.so", false).unwrap();
        assert_eq!(call(&mut emu, &linker, id, "mul", &[6, 7]).unwrap(), 13);
    }
}

#[test]
fn libdl_functions() {
    for arch in ARCHES {
        let (mut emu, linker) = setup(arch, true);
        dl::install(&mut emu, &linker).unwrap();
        let id = load_library(&linker, &mut emu, "libfix_dl.so", false).unwrap();
        let mut c = |name: &str| call(&mut emu, &linker, id, name, &[]).unwrap();

        assert_eq!(c("dl_open_and_call"), 42);
        assert_eq!(c("dl_missing_symbol"), 1);
        assert_eq!(c("dl_noload"), 1);
        let n = c("dl_count_modules");
        let default = c("dl_default_lookup");
        let err = c("dl_open_missing");
        let sname = c("dl_addr_name");
        let fname = c("dl_addr_file");

        assert!(emu
            .read_string(err)
            .unwrap()
            .contains("libdoes_not_exist.so"));
        assert_eq!(emu.read_string(sname).unwrap(), "dl_open_and_call");
        assert_eq!(
            emu.read_string(fname).unwrap(),
            format!("{APP_DIR}/libfix_dl.so")
        );

        let l = linker.borrow();
        assert_eq!(n, l.modules().count() as u64);
        let dep = l.module(l.find_module("libfix_dep.so").unwrap()).unwrap();
        assert_eq!(default, dep.symbol("dep_get_counter").unwrap().addr);
        assert!(l.find_module("libdl.so").is_some());
    }
}
