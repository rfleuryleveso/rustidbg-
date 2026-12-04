//! Bionic libc.so (Android 6.0) running in the emulator on both ABIs.

use rustidbg_android::{AndroidConfig, AndroidEmulator};
use rustidbg_core::Arch;

const ARCHES: [Arch; 2] = [Arch::Arm64, Arch::Arm32];

fn android(arch: Arch) -> AndroidEmulator {
    let _ = env_logger::builder().is_test(true).try_init();
    let mut a =
        AndroidEmulator::new(AndroidConfig::new(arch)).unwrap_or_else(|e| panic!("{arch:?}: {e}"));
    a.emu.set_instruction_limit(50_000_000);
    a
}

fn libc(a: &mut AndroidEmulator, name: &str, args: &[u64]) -> u64 {
    let libc = a.libc();
    a.call_symbol(libc, name, args)
        .unwrap_or_else(|e| panic!("{:?} {name}: {e}", a.arch()))
}

#[test]
fn string_functions() {
    for arch in ARCHES {
        let mut a = android(arch);
        let s = a.new_cstring("hello, world").unwrap();
        assert_eq!(libc(&mut a, "strlen", &[s]), 12);
        let t = a.new_cstring("hello, there").unwrap();
        let r = libc(&mut a, "strncmp", &[s, t, 7]);
        assert_eq!(r, 0);
        let r = libc(&mut a, "strcmp", &[s, t]) as u32 as i32;
        assert!(r > 0, "'w' > 't'");
        let comma = libc(&mut a, "strchr", &[s, b',' as u64]);
        assert_eq!(comma, s + 5);
        let dup = libc(&mut a, "strdup", &[s]);
        assert_ne!(dup, s);
        assert_eq!(a.emu.read_string(dup).unwrap(), "hello, world");
        let buf = a.malloc(64).unwrap();
        libc(&mut a, "memset", &[buf, b'x' as u64, 10]);
        libc(&mut a, "memcpy", &[buf + 10, s, 13]);
        assert_eq!(a.emu.read_string(buf).unwrap(), "xxxxxxxxxxhello, world");
    }
}

#[test]
fn formatted_output() {
    for arch in ARCHES {
        let mut a = android(arch);
        let buf = a.malloc(128).unwrap();
        let fmt = a.new_cstring("%d|%5s|%-4x|%c|%lld|%p").unwrap();
        let abc = a.new_cstring("abc").unwrap();
        let args: Vec<u64> = match arch {
            // long long on ARM32 takes an even/odd register pair or an 8-byte aligned stack slot.
            Arch::Arm32 => vec![
                buf,
                128,
                fmt,
                (-42i32) as u32 as u64,
                abc,
                255,
                b'Z' as u64,
                0,
                0x1_0000_0000 & 0xffff_ffff,
                1,
                0x1234,
            ],
            Arch::Arm64 => vec![
                buf,
                128,
                fmt,
                (-42i64) as u64,
                abc,
                255,
                b'Z' as u64,
                0x1_0000_0000,
                0x1234,
            ],
        };
        let n = libc(&mut a, "snprintf", &args) as u32 as i32;
        let out = a.emu.read_string(buf).unwrap();
        assert_eq!(out, "-42|  abc|ff  |Z|4294967296|0x1234", "{arch:?}");
        assert_eq!(n as usize, out.len());
    }
}

#[test]
fn printf_reaches_stdout() {
    for arch in ARCHES {
        let mut a = android(arch);
        let fmt = a.new_cstring("hello %s %d\n").unwrap();
        let w = a.new_cstring("world").unwrap();
        libc(&mut a, "printf", &[fmt, w, 7]);
        libc(&mut a, "fflush", &[0]);
        let msg = a.new_cstring("raw\n").unwrap();
        libc(&mut a, "write", &[2, msg, 4]);
        assert_eq!(a.stdout(), "hello world 7\n");
        assert_eq!(a.stderr(), "raw\n");
    }
}

#[test]
fn malloc_family() {
    for arch in ARCHES {
        let mut a = android(arch);
        let mut ptrs = Vec::new();
        for i in 1..200u64 {
            let p = a.malloc(i * 37).unwrap();
            a.emu.write_u32(p, i as u32).unwrap();
            ptrs.push(p);
        }
        for (i, &p) in ptrs.iter().enumerate() {
            assert_eq!(a.emu.read_u32(p).unwrap(), i as u32 + 1);
        }
        for p in ptrs {
            a.free(p).unwrap();
        }
        // A large allocation goes through mmap.
        let big = a.malloc(8 << 20).unwrap();
        a.emu.write_u64(big + (8 << 20) - 8, 7).unwrap();
        let c = libc(&mut a, "calloc", &[100, 16]);
        assert!(a.emu.read_bytes(c, 1600).unwrap().iter().all(|&b| b == 0));
        a.emu.write_bytes(c, b"keep").unwrap();
        let r = libc(&mut a, "realloc", &[c, 1 << 16]);
        assert_eq!(a.emu.read_bytes(r, 4).unwrap(), b"keep");
        a.free(r).unwrap();
        a.free(big).unwrap();
    }
}

#[test]
fn qsort_with_host_comparator() {
    for arch in ARCHES {
        let mut a = android(arch);
        let cmp = a
            .emu
            .register_callback("cmp_int", |emu| {
                let x = emu.read_u32(emu.arg(0)?)? as i32;
                let y = emu.read_u32(emu.arg(1)?)? as i32;
                Ok(x.cmp(&y) as i32 as i64 as u64)
            })
            .unwrap();
        let values = [5i32, -3, 99, 0, 42, -100, 7, 7, 1];
        let arr = a.malloc(4 * values.len() as u64).unwrap();
        for (i, v) in values.iter().enumerate() {
            a.emu.write_u32(arr + 4 * i as u64, *v as u32).unwrap();
        }
        libc(&mut a, "qsort", &[arr, values.len() as u64, 4, cmp]);
        let got: Vec<i32> = (0..values.len())
            .map(|i| a.emu.read_u32(arr + 4 * i as u64).unwrap() as i32)
            .collect();
        let mut want = values.to_vec();
        want.sort();
        assert_eq!(got, want, "{arch:?}");
    }
}

#[test]
fn errno_and_strtol() {
    for arch in ARCHES {
        let mut a = android(arch);
        let errno_loc = libc(&mut a, "__errno", &[]);
        assert_eq!(errno_loc, a.process.errno_addr);
        let s = a.new_cstring("  -1234xyz").unwrap();
        let end = a.malloc(8).unwrap();
        let v = libc(&mut a, "strtol", &[s, end, 10]);
        assert_eq!(arch.mask(v), arch.mask((-1234i64) as u64));
        assert_eq!(a.emu.read_ptr(end).unwrap(), s + 7);
        let big = a.new_cstring("99999999999999999999999").unwrap();
        libc(&mut a, "strtol", &[big, 0, 10]);
        assert_eq!(a.errno().unwrap(), 34, "ERANGE");
        let msg = libc(&mut a, "strerror", &[34]);
        assert_eq!(
            a.emu.read_string(msg).unwrap(),
            "Math result not representable"
        );
    }
}

#[test]
fn process_environment() {
    for arch in ARCHES {
        let mut a = android(arch);
        let key = a.new_cstring("ANDROID_ROOT").unwrap();
        let v = libc(&mut a, "getenv", &[key]);
        assert_eq!(a.emu.read_string(v).unwrap(), "/system");
        let missing = a.new_cstring("NOPE").unwrap();
        assert_eq!(libc(&mut a, "getenv", &[missing]), 0);
        assert_eq!(libc(&mut a, "getpid", &[]), 4242);
        assert_eq!(libc(&mut a, "getuid", &[]), 10_086);
        assert_eq!(libc(&mut a, "pthread_self", &[]), a.process.thread);
        let progname = a.symbol(a.libc(), "__progname").unwrap();
        let p = a.emu.read_ptr(progname).unwrap();
        assert_eq!(a.emu.read_string(p).unwrap(), "com.example.app");

        let uts = a.malloc(65 * 6).unwrap();
        assert_eq!(libc(&mut a, "uname", &[uts]), 0);
        assert_eq!(a.emu.read_string(uts).unwrap(), "Linux");
        let machine = a.emu.read_string(uts + 65 * 4).unwrap();
        assert_eq!(
            machine,
            if arch == Arch::Arm64 {
                "aarch64"
            } else {
                "armv7l"
            }
        );

        let now = libc(&mut a, "time", &[0]);
        assert!(arch.mask(now) > 1_600_000_000);
    }
}

#[test]
fn uncontended_mutex() {
    for arch in ARCHES {
        let mut a = android(arch);
        let m = a.malloc(64).unwrap();
        assert_eq!(libc(&mut a, "pthread_mutex_init", &[m, 0]), 0);
        assert_eq!(libc(&mut a, "pthread_mutex_lock", &[m]), 0);
        assert_eq!(libc(&mut a, "pthread_mutex_trylock", &[m]), 16, "EBUSY");
        assert_eq!(libc(&mut a, "pthread_mutex_unlock", &[m]), 0);
        assert_eq!(libc(&mut a, "pthread_mutex_destroy", &[m]), 0);
    }
}

#[test]
fn syscalls_used_by_init_are_implemented() {
    for arch in ARCHES {
        let a = android(arch);
        let stats = a.linux.stats();
        let missing: Vec<_> = stats
            .iter()
            .filter(|(s, st)| st.unimplemented > 0 && s.name() != "openat")
            .map(|(s, _)| s.name())
            .collect();
        assert!(missing.is_empty(), "{arch:?}: {missing:?}");
        assert!(a.linux.unknown_syscalls().is_empty());
    }
}

#[test]
fn fixture_library_with_libc() {
    for arch in ARCHES {
        let mut a = android(arch);
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../rustidbg-elf/tests/fixtures")
            .join(arch.abi_name())
            .join("libfix_dl.so");
        let id = a.load_library_file(&path).unwrap();
        assert_eq!(a.call_symbol(id, "dl_open_and_call", &[]).unwrap(), 42);
        // Global lookup of dlsym finds the host implementation.
        let dlsym = a.linker.borrow().lookup_global("dlsym").unwrap().addr;
        assert_eq!(a.emu.callback_name(dlsym), Some("dlsym"));
        let name = a.new_cstring("dep_mul").unwrap();
        let rtld_default = if arch == Arch::Arm64 { 0 } else { 0xffff_ffff };
        let f = a.emu.call(dlsym, &[rtld_default, name]).unwrap();
        assert_ne!(f, 0);
        assert_eq!(a.emu.call(f, &[3, 5]).unwrap(), 15);
        let m = a.linker.borrow().module(id).unwrap().path.clone();
        assert_eq!(m, "/data/app/lib/libfix_dl.so");
    }
}

#[test]
fn bundled_system_libraries_link_cleanly() {
    for arch in ARCHES {
        let mut a = android(arch);
        for lib in [
            "libm.so",
            "liblog.so",
            "libz.so",
            "libc++.so",
            "libstdc++.so",
        ] {
            a.load_library(lib)
                .unwrap_or_else(|e| panic!("{arch:?} {lib}: {e}"));
        }
        let unresolved = a.linker.borrow().unresolved_symbols();
        assert!(unresolved.is_empty(), "{arch:?}: {unresolved:?}");
        let z = a.linker.borrow().find_module("libz.so").unwrap();
        let v = a.call_symbol(z, "zlibVersion", &[]).unwrap();
        assert_eq!(a.emu.read_string(v).unwrap(), "1.2.8");
    }
}
