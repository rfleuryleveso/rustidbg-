//! File syscalls through Bionic's libc on both ABIs: the VFS, descriptors,
//! `/proc`, pipes, file-backed `mmap` and system properties.

use rustidbg_android::{AndroidConfig, AndroidEmulator};
use rustidbg_core::Arch;
use rustidbg_linux::vfs::Node;

const ARCHES: [Arch; 2] = [Arch::Arm64, Arch::Arm32];

const O_RDONLY: u64 = 0;
const O_WRONLY: u64 = 1;
const O_RDWR: u64 = 2;
const O_CREAT: u64 = 0o100;
const O_TRUNC: u64 = 0o1000;
const O_DIRECTORY: u64 = 0o40000;
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const MAP_SHARED: u64 = 1;
const MAP_PRIVATE: u64 = 2;

fn android_with(config: AndroidConfig) -> AndroidEmulator {
    let _ = env_logger::builder().is_test(true).try_init();
    let arch = config.arch;
    let mut a = AndroidEmulator::new(config).unwrap_or_else(|e| panic!("{arch:?}: {e}"));
    a.emu.set_instruction_limit(50_000_000);
    a
}

fn android(arch: Arch) -> AndroidEmulator {
    android_with(AndroidConfig::new(arch))
}

fn call(a: &mut AndroidEmulator, name: &str, args: &[u64]) -> u64 {
    let libc = a.libc();
    a.call_symbol(libc, name, args)
        .unwrap_or_else(|e| panic!("{:?} {name}: {e}", a.arch()))
}

/// A libc call returning `int`, sign-extended.
fn icall(a: &mut AndroidEmulator, name: &str, args: &[u64]) -> i64 {
    call(a, name, args) as u32 as i32 as i64
}

fn s(a: &mut AndroidEmulator, v: &str) -> u64 {
    a.new_cstring(v).unwrap()
}

fn vfs_bytes(a: &AndroidEmulator, path: &str) -> Vec<u8> {
    match a.linux.vfs().lookup(path).unwrap() {
        Node::File(f) => f.borrow().data.clone(),
        n => panic!("{path} is not a regular file: {n:?}"),
    }
}

/// Read a whole guest file with open/read/close.
fn read_file(a: &mut AndroidEmulator, path: &str) -> String {
    let p = s(a, path);
    let fd = icall(a, "open", &[p, O_RDONLY, 0]);
    assert!(
        fd >= 0,
        "{:?}: open {path}: errno {}",
        a.arch(),
        a.errno().unwrap()
    );
    let buf = a.malloc(0x10000).unwrap();
    let mut out = Vec::new();
    loop {
        let n = icall(a, "read", &[fd as u64, buf, 0x10000]);
        assert!(n >= 0, "read {path}");
        if n == 0 {
            break;
        }
        out.extend(a.emu.read_bytes(buf, n as usize).unwrap());
    }
    assert_eq!(icall(a, "close", &[fd as u64]), 0);
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn system_properties() {
    for arch in ARCHES {
        let mut config = AndroidConfig::new(arch);
        config
            .properties
            .insert("debug.rustidbg.test".into(), "yes".into());
        let mut a = android_with(config);
        assert_eq!(
            a.property("ro.build.version.sdk").unwrap().as_deref(),
            Some("23")
        );
        assert_eq!(
            a.property("ro.product.model").unwrap().as_deref(),
            Some("Nexus 5X")
        );
        assert_eq!(
            a.property("debug.rustidbg.test").unwrap().as_deref(),
            Some("yes")
        );
        assert_eq!(a.property("ro.does.not.exist").unwrap(), None);
        let abi = a.property("ro.product.cpu.abi").unwrap().unwrap();
        assert_eq!(
            abi,
            if arch == Arch::Arm64 {
                "arm64-v8a"
            } else {
                "armeabi-v7a"
            }
        );
    }
}

#[test]
fn stdio_round_trip() {
    for arch in ARCHES {
        let mut a = android(arch);
        let path = s(&mut a, "/data/local/tmp/hello.txt");
        let w = s(&mut a, "w");
        let r = s(&mut a, "r");
        let f = call(&mut a, "fopen", &[path, w]);
        assert_ne!(f, 0, "{arch:?}: fopen for writing");
        let fmt = s(&mut a, "value=%d\n");
        icall(&mut a, "fprintf", &[f, fmt, 42]);
        assert_eq!(icall(&mut a, "fclose", &[f]), 0);
        assert_eq!(vfs_bytes(&a, "/data/local/tmp/hello.txt"), b"value=42\n");

        let f = call(&mut a, "fopen", &[path, r]);
        assert_ne!(f, 0);
        let buf = a.malloc(64).unwrap();
        let n = call(&mut a, "fread", &[buf, 1, 64, f]);
        assert_eq!(n, 9);
        assert_eq!(a.emu.read_bytes(buf, 9).unwrap(), b"value=42\n");
        assert_eq!(icall(&mut a, "fseek", &[f, 6, 0]), 0);
        assert_eq!(icall(&mut a, "fgetc", &[f]), b'4' as i64);
        assert_eq!(icall(&mut a, "ftell", &[f]), 7);
        assert_eq!(icall(&mut a, "fclose", &[f]), 0);
    }
}

#[test]
fn open_errors_set_errno() {
    for arch in ARCHES {
        let mut a = android(arch);
        let p = s(&mut a, "/no/such/file");
        assert_eq!(icall(&mut a, "open", &[p, O_RDONLY, 0]), -1);
        assert_eq!(a.errno().unwrap(), 2, "ENOENT");
        let p = s(&mut a, "/dev/null");
        assert_eq!(icall(&mut a, "open", &[p, O_RDONLY | O_DIRECTORY, 0]), -1);
        assert_eq!(a.errno().unwrap(), 20, "ENOTDIR");
        assert_eq!(icall(&mut a, "close", &[99]), -1);
        assert_eq!(a.errno().unwrap(), 9, "EBADF");
        let p = s(&mut a, "/data/local/tmp");
        assert_eq!(icall(&mut a, "open", &[p, O_WRONLY, 0]), -1);
        assert_eq!(a.errno().unwrap(), 21, "EISDIR");
    }
}

#[test]
fn stat_and_access() {
    for arch in ARCHES {
        let mut a = android(arch);
        a.linux
            .vfs()
            .add_file("/data/local/tmp/five", b"12345".to_vec());
        let buf = a.malloc(256).unwrap();
        let p = s(&mut a, "/data/local/tmp/five");
        assert_eq!(icall(&mut a, "stat", &[p, buf]), 0);
        // st_mode at 16 and st_size at 48 on both ABIs.
        assert_eq!(a.emu.read_u32(buf + 16).unwrap() & 0o170000, 0o100000);
        assert_eq!(a.emu.read_u64(buf + 48).unwrap(), 5);
        let d = s(&mut a, "/system/lib");
        assert_eq!(icall(&mut a, "stat", &[d, buf]), 0);
        assert_eq!(a.emu.read_u32(buf + 16).unwrap() & 0o170000, 0o040000);
        // F_OK on an existing file, W_OK on /proc.
        assert_eq!(icall(&mut a, "access", &[p, 0]), 0);
        let proc_ = s(&mut a, "/proc/self/status");
        assert_eq!(icall(&mut a, "access", &[proc_, 2]), -1);
        // /dev/null is a character device.
        let n = s(&mut a, "/dev/null");
        assert_eq!(icall(&mut a, "stat", &[n, buf]), 0);
        assert_eq!(a.emu.read_u32(buf + 16).unwrap() & 0o170000, 0o020000);
    }
}

#[test]
fn readdir_lists_entries() {
    for arch in ARCHES {
        let mut a = android(arch);
        let p = s(&mut a, "/dev");
        let dir = call(&mut a, "opendir", &[p]);
        assert_ne!(dir, 0, "{arch:?}: opendir");
        let mut names = Vec::new();
        loop {
            let ent = call(&mut a, "readdir", &[dir]);
            if ent == 0 {
                break;
            }
            // struct dirent: d_ino u64, d_off i64, d_reclen u16, d_type u8, d_name.
            names.push(a.emu.read_string(ent + 19).unwrap());
        }
        assert_eq!(icall(&mut a, "closedir", &[dir]), 0);
        for n in [".", "..", "null", "zero", "urandom", "__properties__"] {
            assert!(
                names.iter().any(|x| x == n),
                "{arch:?}: {n} missing from {names:?}"
            );
        }
        let root = s(&mut a, "/");
        let dir = call(&mut a, "opendir", &[root]);
        let mut found_proc = false;
        loop {
            let ent = call(&mut a, "readdir", &[dir]);
            if ent == 0 {
                break;
            }
            found_proc |= a.emu.read_string(ent + 19).unwrap() == "proc";
        }
        assert!(found_proc);
    }
}

#[test]
fn proc_self_files() {
    for arch in ARCHES {
        let mut a = android(arch);
        let maps = read_file(&mut a, "/proc/self/maps");
        assert!(maps.contains("/system/lib"), "{arch:?}: {maps}");
        assert!(maps.contains("libc.so"));
        assert!(maps.contains("[stack]"));
        let status = read_file(&mut a, "/proc/self/status");
        assert!(status.contains("TracerPid:\t0"), "{status}");
        assert!(status.contains("Pid:\t4242"));
        let cmdline = read_file(&mut a, "/proc/self/cmdline");
        assert_eq!(cmdline, "com.example.app\0");
        let buf = a.malloc(256).unwrap();
        let exe = s(&mut a, "/proc/self/exe");
        let n = icall(&mut a, "readlink", &[exe, buf, 256]);
        let want = if arch == Arch::Arm64 {
            "/system/bin/app_process64"
        } else {
            "/system/bin/app_process32"
        };
        assert_eq!(a.emu.read_bytes(buf, n as usize).unwrap(), want.as_bytes());
        assert!(read_file(&mut a, "/proc/cpuinfo").contains("processor"));
    }
}

#[test]
fn pipes_and_dup() {
    for arch in ARCHES {
        let mut a = android(arch);
        let fds = a.malloc(8).unwrap();
        assert_eq!(icall(&mut a, "pipe", &[fds]), 0);
        let r = a.emu.read_u32(fds).unwrap() as u64;
        let w = a.emu.read_u32(fds + 4).unwrap() as u64;
        let msg = s(&mut a, "through the pipe");
        assert_eq!(icall(&mut a, "write", &[w, msg, 16]), 16);
        let w2 = icall(&mut a, "dup", &[w]);
        assert!(w2 > w as i64);
        assert_eq!(icall(&mut a, "write", &[w2 as u64, msg, 4]), 4);
        let buf = a.malloc(64).unwrap();
        assert_eq!(icall(&mut a, "read", &[r, buf, 64]), 20);
        assert_eq!(a.emu.read_bytes(buf, 20).unwrap(), b"through the pipethro");
        // Empty pipe with a writer open: would block, reported as EAGAIN.
        assert_eq!(icall(&mut a, "read", &[r, buf, 64]), -1);
        assert_eq!(a.errno().unwrap(), 11);
        assert_eq!(icall(&mut a, "close", &[w]), 0);
        assert_eq!(icall(&mut a, "close", &[w2 as u64]), 0);
        assert_eq!(
            icall(&mut a, "read", &[r, buf, 64]),
            0,
            "EOF once all writers are closed"
        );
        // lseek on a pipe is ESPIPE.
        assert_eq!(icall(&mut a, "lseek", &[r, 0, 0]), -1);
        assert_eq!(a.errno().unwrap(), 29);
        // dup2 onto stdout redirects printf.
        let p = s(&mut a, "/data/local/tmp/out");
        let fd = icall(&mut a, "open", &[p, O_RDWR | O_CREAT | O_TRUNC, 0o644]);
        assert_eq!(icall(&mut a, "dup2", &[fd as u64, 1]), 1);
        let text = s(&mut a, "redirected");
        icall(&mut a, "write", &[1, text, 10]);
        assert_eq!(vfs_bytes(&a, "/data/local/tmp/out"), b"redirected");
        assert_eq!(a.stdout(), "");
    }
}

#[test]
fn directories_and_renames() {
    for arch in ARCHES {
        let mut a = android(arch);
        let d = s(&mut a, "/data/local/tmp/sub");
        assert_eq!(icall(&mut a, "mkdir", &[d, 0o755]), 0);
        assert_eq!(icall(&mut a, "mkdir", &[d, 0o755]), -1);
        assert_eq!(a.errno().unwrap(), 17, "EEXIST");
        assert_eq!(icall(&mut a, "chdir", &[d]), 0);
        let buf = a.malloc(256).unwrap();
        assert_eq!(call(&mut a, "getcwd", &[buf, 256]), buf);
        assert_eq!(a.emu.read_string(buf).unwrap(), "/data/local/tmp/sub");
        // Relative paths follow the working directory.
        let rel = s(&mut a, "file");
        let fd = icall(&mut a, "open", &[rel, O_WRONLY | O_CREAT, 0o600]);
        assert!(fd >= 0);
        icall(&mut a, "write", &[fd as u64, rel, 4]);
        icall(&mut a, "close", &[fd as u64]);
        let new = s(&mut a, "../moved");
        assert_eq!(icall(&mut a, "rename", &[rel, new]), 0);
        assert_eq!(vfs_bytes(&a, "/data/local/tmp/moved"), b"file");
        let ln = s(&mut a, "/data/local/tmp/link");
        let target = s(&mut a, "moved");
        assert_eq!(icall(&mut a, "symlink", &[target, ln]), 0);
        assert_eq!(read_file(&mut a, "/data/local/tmp/link"), "file");
        assert_eq!(icall(&mut a, "rmdir", &[d]), 0);
        let moved = s(&mut a, "/data/local/tmp/moved");
        assert_eq!(icall(&mut a, "unlink", &[moved]), 0);
        assert_eq!(icall(&mut a, "unlink", &[moved]), -1);
        // umask applies to new files (default 077).
        let p = s(&mut a, "/data/local/tmp/masked");
        let fd = icall(&mut a, "open", &[p, O_WRONLY | O_CREAT, 0o666]);
        let st = a.malloc(256).unwrap();
        assert_eq!(icall(&mut a, "fstat", &[fd as u64, st]), 0);
        assert_eq!(a.emu.read_u32(st + 16).unwrap() & 0o777, 0o600);
    }
}

#[test]
fn file_backed_mmap() {
    for arch in ARCHES {
        let mut a = android(arch);
        let mut content = vec![b'a'; 4096];
        content.extend(b"second page");
        a.linux.vfs().add_file("/data/local/tmp/blob", content);
        let p = s(&mut a, "/data/local/tmp/blob");

        let fd = icall(&mut a, "open", &[p, O_RDONLY, 0]) as u64;
        let m = call(&mut a, "mmap", &[0, 8192, PROT_READ, MAP_PRIVATE, fd, 4096]);
        assert_ne!(
            m as i64 as i32,
            -1,
            "{arch:?}: mmap failed, errno {}",
            a.errno().unwrap()
        );
        assert_eq!(a.emu.read_bytes(m, 11).unwrap(), b"second page");
        assert_eq!(a.emu.read_u8(m + 11).unwrap(), 0, "past EOF reads zero");
        let r = a.emu.region(m).unwrap();
        assert_eq!(r.name, "/data/local/tmp/blob");
        assert_eq!(icall(&mut a, "munmap", &[m, 8192]), 0);
        // Writable shared mappings of a read-only descriptor are refused.
        let bad = call(
            &mut a,
            "mmap",
            &[0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0],
        );
        assert_eq!(bad as u32 as i32, -1);
        assert_eq!(a.errno().unwrap(), 13, "EACCES");
        icall(&mut a, "close", &[fd]);

        // Shared writable mapping: changes reach the file on msync and munmap.
        let fd = icall(&mut a, "open", &[p, O_RDWR, 0]) as u64;
        let m = call(
            &mut a,
            "mmap",
            &[0, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0],
        );
        icall(&mut a, "close", &[fd]);
        a.emu.write_bytes(m, b"XY").unwrap();
        assert_eq!(icall(&mut a, "msync", &[m, 4096, 4]), 0);
        assert_eq!(&vfs_bytes(&a, "/data/local/tmp/blob")[..3], b"XYa");
        a.emu.write_bytes(m + 4096, b"SECOND").unwrap();
        assert_eq!(icall(&mut a, "munmap", &[m, 8192]), 0);
        let data = vfs_bytes(&a, "/data/local/tmp/blob");
        assert_eq!(&data[4096..], b"SECOND page", "file size is unchanged");
    }
}

#[test]
fn host_directory_mount() {
    let dir = std::env::temp_dir().join(format!("rustidbg-mount-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("config.txt"), "from the host\n").unwrap();
    for arch in ARCHES {
        let mut a = android(arch);
        a.linux.vfs().mount("/sdcard/shared", &dir, false);
        assert_eq!(
            read_file(&mut a, "/sdcard/shared/config.txt"),
            "from the host\n"
        );
        // Read-only mount: writes go to the in-memory overlay, not the host.
        let p = s(&mut a, "/sdcard/shared/config.txt");
        let fd = icall(&mut a, "open", &[p, O_WRONLY | O_TRUNC, 0]);
        assert!(fd >= 0, "{arch:?}: errno {}", a.errno().unwrap());
        let t = s(&mut a, "guest");
        icall(&mut a, "write", &[fd as u64, t, 5]);
        icall(&mut a, "close", &[fd as u64]);
        assert_eq!(read_file(&mut a, "/sdcard/shared/config.txt"), "guest");
    }
    assert_eq!(
        std::fs::read_to_string(dir.join("config.txt")).unwrap(),
        "from the host\n"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn bundled_libraries_are_visible_in_the_filesystem() {
    for arch in ARCHES {
        let mut a = android(arch);
        let dir = if arch == Arch::Arm64 {
            "/system/lib64"
        } else {
            "/system/lib"
        };
        let p = s(&mut a, &format!("{dir}/libc.so"));
        let fd = icall(&mut a, "open", &[p, O_RDONLY, 0]);
        assert!(fd >= 0, "{arch:?}: errno {}", a.errno().unwrap());
        let buf = a.malloc(4).unwrap();
        assert_eq!(icall(&mut a, "read", &[fd as u64, buf, 4]), 4);
        assert_eq!(a.emu.read_bytes(buf, 4).unwrap(), b"\x7fELF");
    }
}

#[test]
fn descriptor_operations() {
    const F_GETFD: u64 = 1;
    const F_SETFD: u64 = 2;
    const F_GETFL: u64 = 3;
    const F_DUPFD_CLOEXEC: u64 = 1030;
    for arch in ARCHES {
        let mut a = android(arch);
        let p = s(&mut a, "/data/local/tmp/ops");
        let fd = icall(&mut a, "open", &[p, O_RDWR | O_CREAT, 0o644]) as u64;
        let text = s(&mut a, "0123456789");
        assert_eq!(icall(&mut a, "pwrite", &[fd, text, 10, 5]), 10);
        assert_eq!(
            vfs_bytes(&a, "/data/local/tmp/ops"),
            b"\x00\x00\x00\x00\x000123456789"
        );
        assert_eq!(
            icall(&mut a, "lseek", &[fd, 0, 1]),
            0,
            "pwrite leaves the offset"
        );
        let buf = a.malloc(64).unwrap();
        assert_eq!(icall(&mut a, "pread", &[fd, buf, 3, 7]), 3);
        assert_eq!(a.emu.read_bytes(buf, 3).unwrap(), b"234");
        assert_eq!(icall(&mut a, "lseek", &[fd, (-2i64) as u64, 2]), 13);
        // writev gathers buffers.
        let w = a.emu.ptr_size();
        let iov = a.malloc(4 * w).unwrap();
        let (x, y) = (s(&mut a, "ab"), s(&mut a, "cde"));
        for (i, v) in [x, 2, y, 3].into_iter().enumerate() {
            a.emu.write_ptr(iov + i as u64 * w, v).unwrap();
        }
        assert_eq!(icall(&mut a, "writev", &[fd, iov, 2]), 5);
        assert_eq!(&vfs_bytes(&a, "/data/local/tmp/ops")[13..], b"abcde");
        assert_eq!(icall(&mut a, "ftruncate", &[fd, 3]), 0);
        assert_eq!(vfs_bytes(&a, "/data/local/tmp/ops").len(), 3);
        // fcntl: descriptor flags and status flags.
        assert_eq!(icall(&mut a, "fcntl", &[fd, F_GETFD]), 0);
        assert_eq!(icall(&mut a, "fcntl", &[fd, F_SETFD, 1]), 0);
        assert_eq!(icall(&mut a, "fcntl", &[fd, F_GETFD]), 1);
        assert_eq!(icall(&mut a, "fcntl", &[fd, F_GETFL]) & 3, O_RDWR as i64);
        let d = icall(&mut a, "fcntl", &[fd, F_DUPFD_CLOEXEC, 50]);
        assert_eq!(d, 50);
        assert_eq!(icall(&mut a, "fcntl", &[50, F_GETFD]), 1);
        // statfs reports an ext4-like filesystem.
        let st = a.malloc(256).unwrap();
        assert_eq!(icall(&mut a, "fstatfs", &[fd, st]), 0);
        let ftype = match arch {
            Arch::Arm64 => a.emu.read_u64(st).unwrap(),
            Arch::Arm32 => a.emu.read_u32(st).unwrap() as u64,
        };
        assert_eq!(ftype, 0xef53);
        // sendfile copies between descriptors.
        let q = s(&mut a, "/data/local/tmp/copy");
        let out = icall(&mut a, "open", &[q, O_WRONLY | O_CREAT, 0o644]) as u64;
        icall(&mut a, "lseek", &[fd, 0, 0]);
        assert_eq!(icall(&mut a, "sendfile", &[out, fd, 0, 100]), 3);
        assert_eq!(vfs_bytes(&a, "/data/local/tmp/copy"), b"\0\0\0");
        // /proc/self/fd shows the descriptors.
        let link = s(&mut a, &format!("/proc/self/fd/{out}"));
        let n = icall(&mut a, "readlink", &[link, buf, 64]);
        assert_eq!(
            a.emu.read_bytes(buf, n as usize).unwrap(),
            b"/data/local/tmp/copy"
        );
    }
}

#[test]
fn mremap_grows_and_moves() {
    const MREMAP_MAYMOVE: u64 = 1;
    for arch in ARCHES {
        let mut a = android(arch);
        let m = call(
            &mut a,
            "mmap",
            &[0, 4096, PROT_READ | PROT_WRITE, 0x22, u32::MAX as u64, 0],
        );
        a.emu.write_bytes(m, b"keep me").unwrap();
        // Block the page after it so growing in place is impossible.
        let blocker = call(
            &mut a,
            "mmap",
            &[m + 4096, 4096, PROT_READ, 0x32, u32::MAX as u64, 0],
        );
        assert_eq!(blocker, m + 4096);
        let r = call(&mut a, "mremap", &[m, 4096, 8192, 0]);
        assert_eq!(r as u32 as i32, -1, "cannot grow in place without MAYMOVE");
        let n = call(&mut a, "mremap", &[m, 4096, 8192, MREMAP_MAYMOVE]);
        assert_ne!(n, m);
        assert_eq!(a.emu.read_bytes(n, 7).unwrap(), b"keep me");
        assert!(a.emu.region(m).is_none(), "old mapping is gone");
        assert_eq!(
            call(&mut a, "mremap", &[n, 8192, 4096, 0]),
            n,
            "shrink in place"
        );
    }
}
