# rustidbg

A Rust re-implementation of [unidbg](https://github.com/zhkl0228/unidbg): run
Android ARM32/ARM64 native libraries (`.so`) on a desktop host, without a device,
with an emulated Linux kernel, Bionic linker and a fake JVM for JNI.

The goal is to match unidbg's core use case and do better on three points:

* **Syscall / libc coverage.** Correct semantics for the syscalls Bionic issues,
  including threads (`clone`, `futex`), signals, `epoll`, timers and `/proc`.
* **JNI coverage.** Every `JNINativeInterface` slot implemented, with no
  "unimplemented" stubs.
* **Test coverage.** Per-syscall and per-JNI-function tests on both ABIs,
  line coverage in CI, and a generated coverage matrix.

> Status: **milestone 3 of 6.** Bionic's own `libc.so` (Android 6.0) loads and
> initializes on ARM64 and ARM32, and library code can call `printf`, `malloc`,
> `qsort`, `dlopen`, `fopen`, `opendir`, `mmap`, `__system_property_get` and so on
> against a virtual filesystem with a synthesized `/proc`. JNI and threads come next. See [docs/ROADMAP.md](docs/ROADMAP.md).

## Workspace

| Crate | Purpose |
|---|---|
| `rustidbg-core` | `Backend` trait, `Emulator` (address space, guest calls, host callbacks, syscall dispatch), `MemoryMap` |
| `rustidbg-unicorn` | Unicorn 2 backend (ARMv7-A Cortex-A15 and ARMv8-A, FP/SIMD enabled) |
| `rustidbg-elf` | ELF parser and Bionic-compatible dynamic linker: REL/RELA, Android packed relocations (APS2), RELR, IFUNC/IRELATIVE, GNU and SysV hash, symbol versions, RELRO, constructor ordering, load rollback; host `libdl` (`dlopen`, `dlsym`, `dladdr`, `dl_iterate_phdr`, `dl_unwind_find_exidx`, ...) |
| `rustidbg-linux` | Syscall layer with tables generated from Linux 6.12 for both ABIs and per-syscall statistics that include unimplemented calls; overlay VFS with host mounts, descriptor table, pipes, synthesized `/proc`, file-backed `mmap` |
| `rustidbg-android` | `AndroidEmulator`: process setup (TLS, `KernelArgumentBlock`, auxv), bundled Bionic SDK 23 libraries (also visible at `/system/lib[64]`), system properties, high-level API |

Planned: `rustidbg-jni` (fake JVM) and `rustidbg-cli`.

## Example

```rust
use rustidbg_android::{AndroidConfig, AndroidEmulator};
use rustidbg_core::Arch;

let mut android = AndroidEmulator::new(AndroidConfig::new(Arch::Arm64))?;
let lib = android.load_library_file("libnative.so")?; // deps resolved, constructors run
let s = android.new_cstring("hello")?;
let libc = android.libc();
assert_eq!(android.call_symbol(libc, "strlen", &[s])?, 5);
let r = android.call_symbol(lib, "some_exported_function", &[1, 2])?;
```

The CPU core can also be used on its own:

```rust
use rustidbg_core::{Arch, Emulator, EmulatorConfig, Perm};
use rustidbg_unicorn::UnicornBackend;

let mut emu = Emulator::new(Box::new(UnicornBackend::new(Arch::Arm64)?), EmulatorConfig::default())?;
emu.map_fixed(0x10000, 0x1000, Perm::RX, "code")?;
emu.patch_code(0x10000, &[0x00, 0x00, 0x01, 0x8b, 0xc0, 0x03, 0x5f, 0xd6])?; // add x0,x0,x1; ret

// Host function callable from the guest via `blr`.
let double = emu.register_callback("double", |emu| Ok(emu.arg(0)? * 2))?;

assert_eq!(emu.call(0x10000, &[2, 3])?, 5);
```

### Files

```rust
let mut config = AndroidConfig::new(Arch::Arm64);
config.properties.insert("ro.product.model".into(), "Pixel".into());
let mut android = AndroidEmulator::new(config)?;
android.linux.vfs().add_file("/data/local/tmp/key.bin", key.to_vec());
android.linux.vfs().mount("/sdcard", "/path/on/host", false); // read-only: writes stay in memory
assert_eq!(android.property("ro.build.version.sdk")?.as_deref(), Some("23"));
```

### How it works

* The backend stops on every `svc`, and the run loop dispatches it in Rust.
  Callbacks therefore get `&mut Emulator` with no aliasing tricks.
* A host callback is an `svc; ret` stub in a dedicated page. It is identified
  by its address, not by the `svc` immediate, so guest code cannot invoke a
  callback by accident.
* `Emulator::call` is re-entrant. A callback can call guest code, which can
  call more callbacks. The interrupted frame's registers are saved and restored.

## Building

Requirements: a Rust toolchain (1.80+), CMake and a C compiler (to build Unicorn).

```sh
cargo test --workspace
```

Helper scripts in `tools/`:

* `asm-blob.sh` regenerates the hand-assembled test blobs (clang, llvm-objcopy).
* `build-fixtures.sh` rebuilds the freestanding ELF test libraries (clang, lld; no NDK needed).
* `gen-syscalls.py` regenerates the syscall number tables from the kernel's `syscall.tbl`.

The bundled Bionic libraries are described in
[crates/rustidbg-android/libs/NOTICE.md](crates/rustidbg-android/libs/NOTICE.md).

## License

Apache-2.0, the same licence as unidbg. rustidbg is a clean re-implementation in
Rust. It follows unidbg's architecture but contains none of its source code.
