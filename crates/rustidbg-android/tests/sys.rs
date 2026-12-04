//! Raw syscall sweep (`libfix_sys.so`): handled syscalls that Bionic's
//! wrappers do not reach, called through `syscall()` on both ABIs.

use std::path::PathBuf;

use rustidbg_android::{AndroidConfig, AndroidEmulator};
use rustidbg_core::{Arch, Error};
use rustidbg_elf::ModuleId;

const ARCHES: [Arch; 2] = [Arch::Arm64, Arch::Arm32];

fn load(arch: Arch) -> (AndroidEmulator, ModuleId) {
    let _ = env_logger::builder().is_test(true).try_init();
    let abi = match arch {
        Arch::Arm64 => "arm64-v8a",
        Arch::Arm32 => "armeabi-v7a",
    };
    let lib = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../rustidbg-elf/tests/fixtures")
        .join(abi)
        .join("libfix_sys.so");
    let mut a =
        AndroidEmulator::new(AndroidConfig::new(arch)).unwrap_or_else(|e| panic!("{arch:?}: {e}"));
    a.emu.set_instruction_limit(50_000_000);
    a.linux.vfs().add_dir("/data/local/tmp");
    let m = a
        .load_library_file(lib)
        .unwrap_or_else(|e| panic!("{arch:?}: {e}"));
    (a, m)
}

/// Run `name` on both ABIs; it returns 0 or the negative failing step.
fn check(name: &str) {
    for arch in ARCHES {
        let (mut a, m) = load(arch);
        let r = a
            .call_symbol(m, name, &[])
            .unwrap_or_else(|e| panic!("{arch:?} {name}: {e}"));
        let r = match arch {
            Arch::Arm64 => r as i64,
            Arch::Arm32 => r as u32 as i32 as i64,
        };
        assert_eq!(r, 0, "{arch:?} {name}: failed at step {}", -r);
        let stats = a.linux.stats();
        let missing: Vec<&str> = stats
            .iter()
            .filter(|(_, s)| s.unimplemented > 0)
            .map(|(n, _)| n.name())
            .collect();
        assert!(missing.is_empty(), "{arch:?} {name}: {missing:?}");
    }
}

#[test]
fn ids_and_randomness() {
    check("s_ids");
}

#[test]
fn scheduling_queries() {
    check("s_sched");
}

#[test]
fn no_child_processes() {
    check("s_process");
}

#[test]
fn clocks_and_sleeps() {
    check("s_time");
}

#[test]
fn file_io_and_metadata() {
    check("s_files");
}

#[test]
fn links_renames_and_directories() {
    check("s_links");
}

#[test]
fn descriptor_juggling() {
    check("s_fds");
}

#[test]
fn readiness_variants() {
    check("s_io");
}

#[test]
fn signal_queueing_and_waiting() {
    check("s_signals");
}

#[test]
fn socket_variants() {
    check("s_sockets");
}

#[test]
fn exit_group_ends_the_process() {
    for arch in ARCHES {
        let (mut a, m) = load(arch);
        match a.call_symbol(m, "s_exit_group", &[3]) {
            Err(Error::Exit(3)) => {}
            r => panic!("{arch:?}: {r:?}"),
        }
    }
}
