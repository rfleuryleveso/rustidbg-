# rustidbg roadmap

## Context

unidbg (zhkl0228/unidbg, Apache-2.0, Java) runs Android ARM32/ARM64 native `.so` libraries without a device:
- It runs the CPU on Unicorn, dynarmic, KVM or Hypervisor.framework.
- It loads ELF files with its own linker and ships real Bionic libraries from AOSP SDK 23.
- It emulates syscalls behind `SVC`, with a virtual filesystem.
- It provides a fake JVM (`AbstractJni`, `DvmObject`) so `JNI_OnLoad` and JNI methods can run.

Its gaps are coverage gaps. Many syscalls are missing or stubbed, and its thread, signal and futex support is thin. JNIEnv coverage is partial, and many entries throw "unimplemented". It has few automated tests.

`rustidbg-` is an empty repository on branch `claude/loving-darwin-527jqv`. The goal is a Rust re-implementation that matches unidbg's core use case and improves on three points:
1. Syscall and libc coverage.
2. JNI coverage.
3. Test coverage.

Decisions already made:
- Unicorn 2 is the CPU backend, behind a trait.
- Milestone 1 targets Android ARM32 and ARM64.
- iOS and other backends are out of scope for now.

Toolchain present here: cargo/rustc 1.97, cmake, clang, gcc. These are enough to build the `unicorn-engine` crate.

## Architecture: a Cargo workspace

```
crates/
  rustidbg-core/        Backend trait, Arch enum (Arm32/Arm64), memory map (mmap/brk allocator,
                        perms, regions), register access, Emulator struct, error types, hook registry
  rustidbg-unicorn/     impl Backend for unicorn-engine 2.x (code/mem/intr hooks, context save/restore)
  rustidbg-elf/         ELF32/64 loader + emulated linker (goblin): segments, relocations
                        (ARM_*/AARCH64_* REL/RELA, RELR, Android packed APS2), DT_NEEDED resolution,
                        symbol lookup (GNU+SysV hash), TLS, init/init_array/fini, soinfo for dl_iterate_phdr
  rustidbg-linux/       Syscall layer: per-arch number tables -> common Sysno enum, dispatcher,
                        fd table, VFS (overlay: host dir + in-memory files + /proc,/dev synthesizers),
                        thread scheduler (clone/futex/exit), signals, time, random, sockets (stub/loopback)
  rustidbg-jni/         Fake JVM: full JNINativeInterface (all 229 slots + 4 reserved) and JNIInvokeInterface,
                        reference tables (local frames/global/weak), class/method/field registry,
                        builtin java.lang types, user `Jvm` trait for app-specific callbacks
  rustidbg-android/     AndroidEmulator builder: memory layout, Bionic libs bundle (sdk23 lib/lib64),
                        libdl/liblog/libandroid hooks, system properties (__system_property_*), auxv/stack setup
  rustidbg-cli/         `rustidbg run lib.so --call JNI_OnLoad --trace ...`
xtask/                  `cargo xtask coverage` (syscall/JNI coverage matrix), `cargo xtask fixtures` (NDK build)
tests/fixtures/         C sources + prebuilt .so for arm/arm64 (built with NDK r27 clang)
```

### Key mechanisms (taken from unidbg's design)
- **Host callbacks from the guest:** reserve a "SVC page" with `svc #N; ret` stubs (ARM64), plus ARM/Thumb variants for ARM32. The interrupt hook maps N to a host closure. This one mechanism backs the JNIEnv function table, `dlopen`/`dlsym`/`dladdr`, and user hooks.
- **Syscalls:** `svc #0`. The number is in `x8` on ARM64 and `r7` on ARM32. A per-arch table maps it to `Sysno`, and the handler gets a `SyscallCtx` (args, memory, process state). A handler returns `Result<u64, Errno>`, which is written back as `-errno`.
- **Reentrant calls:** `emu.call(addr, args)` sets up a stack frame and LR = sentinel address. Emulation runs until the PC hits the sentinel, so nested host-to-guest-to-host calls work. JNI methods need this when they call back into Java, which in turn calls native code.
- **Threads:** a cooperative scheduler. `clone` creates a `Thread` with its own saved register context and TLS, and the scheduler switches threads on `futex` wait, `sched_yield`, `nanosleep`, an exit, or an instruction budget. unidbg mostly fakes these.
- **Libraries:** fetch the AOSP Bionic SDK 23 libraries, which unidbg also uses (Apache-2.0/BSD), with `cargo xtask fetch-libs`. Include NOTICE attribution.

## Coverage strategy (the main improvement)

1. **Syscall coverage matrix.** Every handler is registered with a `#[syscall(name)]` attribute. `cargo xtask coverage` lists every Linux syscall for arm/arm64 and labels each one as implemented, partial, stubbed or missing. It writes the result to `docs/COVERAGE.md`. CI fails if an implemented syscall has no test.
   - Target: every syscall Bionic 23 can issue.
   - Process and memory: mmap/munmap/mprotect/madvise/brk/mremap.
   - Files: openat/read/write/pread/pwrite/readv/writev/lseek/fstat(at)/statx/getdents64/readlinkat/faccessat/fcntl/ioctl (tty/binder stubs)/dup3/pipe2.
   - Polling and events: epoll_*, ppoll/pselect, eventfd, timerfd.
   - Threads, futex and signals: clone/futex/set_tid_address/set_robust_list/exit(_group), rt_sigaction/sigprocmask/sigaltstack/tgkill.
   - Time and identity: clock_gettime/gettimeofday/nanosleep/getrandom, uname, prctl, getpid/gettid/getuid family, prlimit64.
   - Sockets: socket family (AF_UNIX/INET, loopback or denied by policy).
2. **JNI coverage.** Implement all 233 table slots, generated from a single declarative table. Generic `Call<Type>Method{,V,A}` and the Static and Nonvirtual variants are built with macros, so none is left unimplemented. Add a coverage test that calls each slot from a C fixture.
3. **Tests.**
   - Unit tests per crate: memory allocator, relocations, VFS, ref tables.
   - Integration tests: fixture C programs compiled for armeabi-v7a and arm64-v8a, one per syscall group and one per JNI group. Each asserts its stdout and return codes.
   - Real-world smoke tests: run the stock Bionic `libc.so` init and a small JNI app library.
   - Measure line coverage with `cargo llvm-cov`.
   - CI on GitHub Actions: build, test, coverage and the matrix diff. The NDK is cached and the fixture `.so` files are committed, so local test runs do not need the NDK.

## Milestones

Progress: milestones 1 to 5 are done (see below).

1. ✅ **Skeleton:** workspace, `Backend` trait, Unicorn backend, memory manager. Test: run a raw ARM64 and ARM32 code blob.
2. ✅ **ELF loader and linker:** load Bionic `libc.so`, run its init, and call `strlen`/`sprintf`. Handle Thumb interworking on ARM32.
   Delivered beyond the plan: APS2 and RELR, IFUNC, load rollback, traps that name unresolved imports, host libdl,
   syscall tables generated from Linux 6.12, per-syscall statistics, and all bundled Bionic libraries linking with
   no unresolved symbols. Bionic's init only reaches `openat`, for `/dev/__properties__`, which milestone 3 implements.
3. ✅ **Syscall core:** dispatcher, fd table, VFS, mmap/brk, time and identity. A fixture `printf("hello")` runs end to end.
   Delivered: an overlay VFS (in-memory files, read-only or writable host mounts with copy-up, symlinks, hard links,
   whiteouts, resolvers), Linux-style descriptors and open file descriptions, pipes, a synthesized `/proc`
   (`maps`, `status`, `fd/`, `exe`, `cpuinfo`, ...), about 90 file syscalls with both ABIs' struct layouts,
   file-backed `mmap` with `MAP_SHARED` write-back, `mremap`, `msync`, and the Bionic 6.0 system property area,
   so `__system_property_get` works. Bionic's init now uses only implemented syscalls.
4. ✅ **JNI:** JavaVM/JNIEnv, `JNI_OnLoad`, `RegisterNatives`, calling a `native` method with strings and arrays, and the `Jvm` trait.
   Delivered: typed guest calls and argument readers for both procedure call standards (`call_args`, `ArgCursor`,
   `VaList`, FP registers), the `rustidbg-jni` crate with all 229 `JNIEnv` functions and 5 `JavaVM` functions,
   ART-style local/global/weak references, natives found by `RegisterNatives` or by mangled symbol (short and
   overloaded forms), strict and lenient handling of unknown Java methods, and `liblog` redirected to a logcat.
   A C fixture calls every slot in `...`, `V` and `A` forms with mixed argument types on both ABIs, and a test
   fails if any slot was never called.
5. ✅ **Threads, futex and signals:** `pthread_create`/`join` and mutex fixtures work.
   Delivered: full CPU context switching, a round-robin scheduler with preemption, `clone` and thread exit
   (`CLONE_CHILD_CLEARTID` wakes `pthread_join`), all common futex operations, virtual time for sleeps and timeouts,
   deadlock reports, pipe reads that block, `/proc/self/task`, and the ARM32 kernel user helpers. Signals have
   per-thread masks, kernel-layout frames on both ABIs, `sigaltstack`, `sigsuspend`, `sigtimedwait`, `setitimer`,
   and faults delivered as `SIGSEGV`/`SIGILL`/`SIGTRAP`. JNI threads attach with their own `JNIEnv`. A C fixture
   covers mutexes under heavy preemption, condition variables, joins, thread keys, spinning without syscalls,
   sleeping, signals between threads, and recovery from `SIGSEGV` with `siglongjmp`, on both ABIs.
6. ✅ **Coverage push:** extend the matrix, close gaps, and wire up CI, llvm-cov and the CLI with instruction and memory tracing.
   Delivered: sockets (`AF_UNIX`, loopback `AF_INET`/`AF_INET6`, a pluggable `Network` for anything else, offline
   by default), `poll`/`select`/`epoll`/`eventfd`/`timerfd`/`signalfd` on a generic I/O wait with `EINTR` and
   `SA_RESTART`, `property_service` and `logdw` sockets, `/proc/net`, per-thread JNI local references, the
   `rustidbg` CLI with instruction, memory, syscall and JNI tracing, and `cargo xtask coverage`. That command
   writes `docs/COVERAGE.md` from the test suite, and CI fails if it is stale or if anything handled is not exercised.
   A raw syscall sweep fixture covers the legacy ARM32 entries and `*_time64` variants that Bionic's wrappers skip.
   It found and fixed two fidelity gaps: `get_robust_list` lengths, and top-level calls having no stack above them.

## Files to create first (milestone 1–2)
- `Cargo.toml` (workspace)
- `crates/rustidbg-core/src/{lib.rs,backend.rs,memory.rs,arch.rs,emulator.rs}`
- `crates/rustidbg-unicorn/src/lib.rs`
- `crates/rustidbg-elf/src/{loader.rs,reloc.rs,linker.rs}`
- `README.md`, `LICENSE` (Apache-2.0, the same licence as unidbg), `.github/workflows/ci.yml`

## Verification
- `cargo build --workspace && cargo test --workspace` pass for each milestone.
- Milestone 2: an integration test loads `libc.so` for both ABIs and checks that `strlen("abc") == 3`.
- Milestone 3: `cargo run -p rustidbg-cli -- run tests/fixtures/arm64/hello.so --call main` prints `hello`.
- Milestone 4: a JNI fixture's `JNI_OnLoad` returns `JNI_VERSION_1_6`, and a registered native returns the expected `jstring`.
- `cargo xtask coverage` produces `docs/COVERAGE.md`. Commit to and push `claude/loving-darwin-527jqv` after each milestone.
