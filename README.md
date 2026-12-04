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

> Status: **all six milestones done.** Bionic's own `libc.so` (Android 6.0) loads and
> initializes on ARM64 and ARM32, and library code can call `printf`, `malloc`,
> `qsort`, `dlopen`, `fopen`, `opendir`, `mmap`, `__system_property_get` and so on
> against a virtual filesystem with a synthesized `/proc`. A fake JVM runs
> `JNI_OnLoad` and native methods, with all 229 `JNIEnv` functions implemented.
> Bionic's pthreads run on a deterministic scheduler with real futexes and
> virtual time, signals reach guest handlers, and sockets, `poll`/`select`/`epoll`,
> `eventfd`, `timerfd` and `signalfd` work. Every handled syscall (140 on ARM64,
> 195 on ARM32) and every JNI function is exercised by a test on both ABIs:
> see [docs/COVERAGE.md](docs/COVERAGE.md), generated from the test suite and
> checked in CI. Plan and history: [docs/ROADMAP.md](docs/ROADMAP.md).

## Workspace

| Crate | Purpose |
|---|---|
| `rustidbg-core` | `Backend` trait, `Emulator` (address space, guest calls, host callbacks, syscall dispatch), `MemoryMap` |
| `rustidbg-unicorn` | Unicorn 2 backend (ARMv7-A Cortex-A15 and ARMv8-A, FP/SIMD enabled) |
| `rustidbg-elf` | ELF parser and Bionic-compatible dynamic linker: REL/RELA, Android packed relocations (APS2), RELR, IFUNC/IRELATIVE, GNU and SysV hash, symbol versions, RELRO, constructor ordering, load rollback; host `libdl` (`dlopen`, `dlsym`, `dladdr`, `dl_iterate_phdr`, `dl_unwind_find_exidx`, ...) |
| `rustidbg-linux` | Syscall layer with tables generated from Linux 6.12 for both ABIs and per-syscall statistics that include unimplemented calls; overlay VFS with host mounts, descriptor table, pipes, synthesized `/proc`, file-backed `mmap`; threads with a deterministic scheduler, futexes, virtual time and deadlock detection; signals with kernel-layout frames and fault delivery |
| `rustidbg-jni` | Fake JVM: the complete `JNIEnv` (233 slots) and `JavaVM` tables, ART-style indirect references, a `Jvm` trait for app-specific Java behaviour, built-in `java.lang` basics, per-slot call statistics |
| `rustidbg-android` | `AndroidEmulator`: process setup (TLS, `KernelArgumentBlock`, auxv), bundled Bionic SDK 23 libraries (also visible at `/system/lib[64]`), system properties (readable, and settable through `property_service`), `liblog` and `/dev/socket/logdw` to an in-memory logcat, JNI entry points, high-level API |
| `rustidbg-cli` | The `rustidbg` command: call functions and JNI methods from the shell, with instruction, memory, syscall and JNI tracing |
| `xtask` | `cargo xtask coverage`: builds [docs/COVERAGE.md](docs/COVERAGE.md) from the test suite |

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

### JNI

```rust
use rustidbg_android::jni::{JValue, JniError, JniResult, Jvm, MethodCall, Vm};

/// Java behaviour the native code depends on.
struct App;
impl Jvm for App {
    fn call_method(&self, vm: &Vm, _emu: &mut Emulator, call: &MethodCall) -> JniResult<JValue> {
        match (call.class, call.name, call.sig) {
            ("android/app/Application", "getPackageName", "()Ljava/lang/String;") => {
                Ok(JValue::Object(Some(vm.new_string("com.example.app"))))
            }
            _ => Err(JniError::NoSuchMethod(call.signature())), // next Jvm, then built-ins
        }
    }
}

android.vm()?.add_jvm(Rc::new(App));
let (_, version) = android.load_jni_library("libnative.so")?; // runs JNI_OnLoad
let vm = android.vm()?;
let r = android.call_static("com/example/Native", "sign", "(Ljava/lang/String;)Ljava/lang/String;",
                            &[JValue::Object(Some(vm.new_string("payload")))])?;
println!("{}", r.as_obj().unwrap().as_string().unwrap());
```

A Java method that no `Jvm` handles stops emulation with an error naming it
(`com/example/Foo->bar(I)V`). With `vm.set_strict(false)` the guest gets a
`NoSuchMethodError` instead. Arguments are decoded per the calling convention,
so `float`, `double` and `jlong` work in `...`, `va_list` and `jvalue[]` forms.

### Files

```rust
let mut config = AndroidConfig::new(Arch::Arm64);
config.properties.insert("ro.product.model".into(), "Pixel".into());
let mut android = AndroidEmulator::new(config)?;
android.linux.vfs().add_file("/data/local/tmp/key.bin", key.to_vec());
android.linux.vfs().mount("/sdcard", "/path/on/host", false); // read-only: writes stay in memory
assert_eq!(android.property("ro.build.version.sdk")?.as_deref(), Some("23"));
```

### Threads and signals

```rust
let lib = android.load_library_file("libworker.so")?;
android.call_symbol(lib, "start_workers", &[])?; // pthread_create, mutexes, condvars...
android.run_threads()?;                           // let detached threads finish
println!("{:?}", android.linux.threads());        // tid, name and state of each thread
```

* `clone` creates threads that share the CPU. A thread runs until it blocks
  (`futex`, `nanosleep`, an empty pipe, `sigsuspend`, ...), yields, exits or
  uses up its quantum (100,000 instructions, `LinuxConfig::quantum`), and the
  next one is picked round-robin. Runs are deterministic.
* Time is virtual. When every thread waits with a timeout, the clocks jump to
  the earliest deadline, so `sleep(10)` returns at once and the guest sees ten
  seconds pass.
* When every thread waits with no timeout, emulation stops with
  `Error::Deadlock`, which names what each thread waits for
  (`tid 4243 "worker" futex wait on 0x40123450`).
* Signals have per-thread masks and pending sets. Handlers get a kernel-layout
  `siginfo_t` and `ucontext_t`, on the alternate stack with `SA_ONSTACK`, and
  `rt_sigreturn` applies changes the handler made to the saved registers. An
  unmapped access, an undefined instruction or a breakpoint is delivered as
  `SIGSEGV`, `SIGILL` or `SIGTRAP` when the guest handles it. A default action
  that kills ends emulation with `Error::Signal`.
* Threads must call `AttachCurrentThread` before using JNI; each gets its own
  `JNIEnv` and its own local references. As in ART, a local reference used on
  another thread is an error that names both threads.
* `fork` fails with `EAGAIN`; there is one process.

### Networking and I/O

```rust
struct Server;
impl Network for Server {
    fn connect(&mut self, to: &SockAddr) -> Result<Box<dyn RemoteStream>, Errno> {
        // a scripted peer: RemoteStream::send/recv see the guest's bytes
        Err(Errno::ECONNREFUSED)
    }
}
android.linux.set_network(Server);
```

* `AF_UNIX` (path, abstract, `socketpair`, `SCM_RIGHTS`), and `AF_INET`/`AF_INET6`
  on loopback, work inside the process: TCP, UDP, `SOCK_SEQPACKET`, `accept`,
  `shutdown`, `MSG_PEEK`/`MSG_WAITALL`/`MSG_DONTWAIT`, `SIGPIPE` and
  `MSG_NOSIGNAL`, socket options, and `/proc/net/{tcp,tcp6,udp,udp6,unix}`.
* Any other address goes to the `Network` you install. The default behaves
  like a device without connectivity (`ENETUNREACH`), so nothing leaves the
  host and runs stay deterministic. The device's address is 10.0.2.15.
* `poll`, `ppoll`, `select`, `pselect6`, `epoll` (level- and edge-triggered,
  `EPOLLONESHOT`), `eventfd`, `timerfd` and `signalfd` block threads in
  virtual time. A signal interrupts a blocked call with `EINTR` or restarts
  it with `SA_RESTART`.
* `/dev/socket/property_service` sets properties (`ro.*` only once, as `init`
  enforces), and `/dev/socket/logdw` feeds the logcat, as on a device.

### Command line

```sh
cargo install --path crates/rustidbg-cli
rustidbg run libnative.so --call add 2 3 --call hash str:abc hex:00ff
rustidbg run libnative.so --jni 'com/example/Native.scale(F)F' 2.0 --trace-jni
rustidbg run libnative.so --call init --trace-syscalls --trace-insn --trace-mem --trace-out trace.txt
```

`rustidbg run` loads the library (with `JNI_OnLoad` when a `--jni` call is
given) and makes the calls in order. Return values go to stdout. Guest
output, the logcat, traces and a summary of the syscalls and JNI functions
used (with any that are not implemented) go to stderr. `--prop`, `--mount`,
`--env`, `--lib-dir`, `--threads` and `--lenient-jni` set up the process;
`rustidbg help` lists them. Instruction traces name the module, offset and
exported symbol (`insn 0x400b5c1c [2] libfoo.so+0x1c1c f+0x0`).

### How it works

* The backend stops on every `svc`, and the run loop dispatches it in Rust.
  Callbacks therefore get `&mut Emulator` with no aliasing tricks.
* A host callback is an `svc; ret` stub in a dedicated page. It is identified
  by its address, not by the `svc` immediate, so guest code cannot invoke a
  callback by accident.
* `Emulator::call_args` places `int`/`long`/`float`/`double` arguments per
  AAPCS64 and the ARM32 soft-float ABI; `ArgCursor` and `VaList` read them
  back in host callbacks.
* `Emulator::call` is re-entrant. A callback can call guest code, which can
  call more callbacks. The interrupted frame's registers are saved and restored.
* A thread switch saves the complete CPU state (Unicorn contexts) and loads
  another. A host call returns on the thread that made it: the kernel records
  the owner of each call depth and does not run an outer owner until the inner
  call returns.

## Building

Requirements: a Rust toolchain (1.80+), CMake and a C compiler (to build Unicorn).

```sh
cargo test --workspace
cargo xtask coverage          # regenerate docs/COVERAGE.md
cargo xtask coverage --check  # what CI runs: up to date, nothing handled left untested
```

`Linux::set_tracer` and `Vm::set_tracer` give the same traces as the CLI to
library users. With `RUSTIDBG_TRACE_DIR` set, every kernel and VM writes its
call counters there when dropped.

Helper scripts in `tools/`:

* `asm-blob.sh` regenerates the hand-assembled test blobs (clang, llvm-objcopy).
* `build-fixtures.sh` rebuilds the freestanding ELF test libraries (clang, lld; no NDK needed).
* `gen-syscalls.py` regenerates the syscall number tables from the kernel's `syscall.tbl`.
* `gen-sysnr.py` writes `SYS_*` numbers for the fixtures from those tables (run by `build-fixtures.sh`).

The bundled Bionic libraries are described in
[crates/rustidbg-android/libs/NOTICE.md](crates/rustidbg-android/libs/NOTICE.md).

## License

Apache-2.0, the same licence as unidbg. rustidbg is a clean re-implementation in
Rust. It follows unidbg's architecture but contains none of its source code.
