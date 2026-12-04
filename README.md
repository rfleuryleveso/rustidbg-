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

> Status: **milestone 1 of 6.** The CPU core works: memory management, guest
> calls, host callbacks and syscall dispatch on ARM64, ARM and Thumb. The ELF
> loader, the Linux layer and JNI come next. See [docs/ROADMAP.md](docs/ROADMAP.md).

## Workspace

| Crate | Purpose |
|---|---|
| `rustidbg-core` | `Backend` trait, `Emulator` (address space, guest calls, host callbacks, syscall dispatch), `MemoryMap` |
| `rustidbg-unicorn` | Unicorn 2 backend (ARMv7-A Cortex-A15 and ARMv8-A, FP/SIMD enabled) |

Planned: `rustidbg-elf` (loader + linker), `rustidbg-linux` (syscalls, VFS,
threads, signals), `rustidbg-jni` (fake JVM), `rustidbg-android` (Bionic libraries,
system properties), `rustidbg-cli`.

## Example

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

`tools/asm-blob.sh` regenerates the hand-assembled test blobs. It needs clang
and llvm-objcopy.

## License

Apache-2.0, the same licence as unidbg. rustidbg is a clean re-implementation in
Rust. It follows unidbg's architecture but contains none of its source code.
