//! Threads, futexes, virtual time and signals through Bionic's pthreads, on
//! both ABIs, with the `libfix_threads.so` fixture.

use std::path::PathBuf;
use std::rc::Rc;
use std::time::Instant;

use rustidbg_android::jni::{JValue, JniError, JniResult, Jvm, MethodCall, ObjData, Vm};
use rustidbg_android::{AndroidConfig, AndroidEmulator};
use rustidbg_core::{Arch, Emulator, Error};
use rustidbg_elf::ModuleId;
use rustidbg_linux::Sysno;

const ARCHES: [Arch; 2] = [Arch::Arm64, Arch::Arm32];

fn fixture(arch: Arch, name: &str) -> PathBuf {
    let abi = match arch {
        Arch::Arm64 => "arm64-v8a",
        Arch::Arm32 => "armeabi-v7a",
    };
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../rustidbg-elf/tests/fixtures")
        .join(abi)
        .join(name)
}

fn load(arch: Arch) -> (AndroidEmulator, ModuleId) {
    load_with(arch, |_| {})
}

fn load_with(arch: Arch, f: impl FnOnce(&mut AndroidConfig)) -> (AndroidEmulator, ModuleId) {
    let _ = env_logger::builder().is_test(true).try_init();
    let mut config = AndroidConfig::new(arch);
    f(&mut config);
    let mut a = AndroidEmulator::new(config).unwrap_or_else(|e| panic!("{arch:?}: {e}"));
    a.emu.set_instruction_limit(50_000_000);
    let m = a
        .load_library_file(fixture(arch, "libfix_threads.so"))
        .unwrap_or_else(|e| panic!("{arch:?}: {e}"));
    (a, m)
}

fn call(a: &mut AndroidEmulator, m: ModuleId, name: &str, args: &[u64]) -> i64 {
    let arch = a.arch();
    let r = a
        .call_symbol(m, name, args)
        .unwrap_or_else(|e| panic!("{arch:?} {name}: {e}"));
    match arch {
        Arch::Arm64 => r as i64,
        Arch::Arm32 => r as u32 as i32 as i64,
    }
}

fn futex_calls(a: &AndroidEmulator) -> u64 {
    let s = a.linux.stats();
    [Sysno::futex]
        .iter()
        .filter_map(|n| s.get(n))
        .map(|st| st.calls)
        .sum()
}

#[test]
fn mutex_protects_a_shared_counter() {
    for arch in ARCHES {
        let (mut a, m) = load(arch);
        assert_eq!(
            call(&mut a, m, "t_mutex_counter", &[4, 1000]),
            4000,
            "{arch:?}"
        );
        let threads = a.linux.threads();
        assert_eq!(threads.len(), 5, "{arch:?}: {threads:?}");
        assert!(
            threads[1..].iter().all(|(_, d)| d.ends_with("exited")),
            "{threads:?}"
        );
        assert!(a.linux.stats()[&Sysno::clone].calls == 4);
    }
}

#[test]
fn mutex_under_heavy_preemption() {
    // A quantum of 300 instructions preempts threads inside the critical
    // section all the time, so the mutex has to sleep on its futex.
    for arch in ARCHES {
        let (mut a, m) = load_with(arch, |c| c.linux.quantum = 300);
        assert_eq!(
            call(&mut a, m, "t_mutex_counter", &[4, 500]),
            2000,
            "{arch:?}"
        );
        assert!(
            futex_calls(&a) > 50,
            "{arch:?}: {} futex calls",
            futex_calls(&a)
        );
    }
}

#[test]
fn condition_variable_producer_consumer() {
    for arch in ARCHES {
        let (mut a, m) = load(arch);
        assert_eq!(call(&mut a, m, "t_cond", &[]), 5050, "{arch:?}");
    }
}

#[test]
fn join_values_and_detached_threads() {
    for arch in ARCHES {
        let (mut a, m) = load(arch);
        assert_eq!(call(&mut a, m, "t_join", &[]), 331, "{arch:?}");
    }
}

#[test]
fn thread_keys_and_distinct_tids() {
    for arch in ARCHES {
        let (mut a, m) = load(arch);
        assert_eq!(call(&mut a, m, "t_keys", &[]), 4, "{arch:?}");
    }
}

#[test]
fn spinning_thread_is_preempted() {
    for arch in ARCHES {
        let (mut a, m) = load(arch);
        assert_eq!(call(&mut a, m, "t_spin", &[]), 1, "{arch:?}");
    }
}

#[test]
fn sleeping_uses_virtual_time() {
    for arch in ARCHES {
        let (mut a, m) = load(arch);
        let start = Instant::now();
        let ms = call(&mut a, m, "t_sleep", &[]);
        assert!((1000..1100).contains(&ms), "{arch:?}: {ms} ms");
        assert!(start.elapsed().as_millis() < 1000, "{arch:?}: really slept");
        assert!(a.linux.virtual_time().as_millis() >= 990, "{arch:?}");
    }
}

#[test]
fn pipe_read_blocks_until_another_thread_writes() {
    for arch in ARCHES {
        let (mut a, m) = load(arch);
        assert_eq!(call(&mut a, m, "t_pipe", &[]), 5, "{arch:?}");
    }
}

#[test]
fn deadlock_is_reported_with_each_wait() {
    for arch in ARCHES {
        let (mut a, m) = load(arch);
        let mutex = call(&mut a, m, "t_deadlock_mutex", &[]) as u64 & arch.mask(u64::MAX);
        let err = a.call_symbol(m, "t_deadlock", &[]).unwrap_err();
        let Error::Deadlock(msg) = err else {
            panic!("{arch:?}: {err}");
        };
        let main = a.linux.config().pid;
        assert!(msg.contains(&format!("tid {main} ")), "{arch:?}: {msg}");
        assert!(
            msg.contains(&format!("futex wait on {mutex:#x}")),
            "{arch:?}: mutex {mutex:#x}: {msg}"
        );
        assert_eq!(msg.matches("futex wait").count(), 2, "{arch:?}: {msg}");
    }
}

#[test]
fn run_threads_finishes_threads_after_the_call() {
    for arch in ARCHES {
        let (mut a, m) = load(arch);
        assert_eq!(call(&mut a, m, "t_start_late", &[]), 0, "{arch:?}");
        assert_eq!(call(&mut a, m, "t_late_done", &[]), 0, "{arch:?}");
        a.run_threads().unwrap_or_else(|e| panic!("{arch:?}: {e}"));
        assert_eq!(call(&mut a, m, "t_late_done", &[]), 42, "{arch:?}");
        // Everything still works on the main thread afterwards.
        assert_eq!(call(&mut a, m, "t_cond", &[]), 5050, "{arch:?}");
    }
}

#[test]
fn proc_lists_threads() {
    for arch in ARCHES {
        let (mut a, m) = load(arch);
        call(&mut a, m, "t_start_late", &[]);
        let pid = a.linux.config().pid;
        let read = |a: &mut AndroidEmulator, path: &str| {
            let libc = a.libc();
            let p = a.new_cstring(path).unwrap();
            let fd = a.call_symbol(libc, "open", &[p, 0]).unwrap();
            assert!((fd as i32) >= 0, "{path}");
            let buf = a.malloc(4096).unwrap();
            let n = a.call_symbol(libc, "read", &[fd, buf, 4096]).unwrap();
            a.call_symbol(libc, "close", &[fd]).unwrap();
            String::from_utf8(a.emu.read_bytes(buf, n as usize).unwrap()).unwrap()
        };
        let status = read(&mut a, "/proc/self/status");
        assert!(status.contains("Threads:\t2\n"), "{arch:?}: {status}");
        let worker = pid + 1;
        let comm = read(&mut a, &format!("/proc/self/task/{worker}/comm"));
        assert!(!comm.is_empty(), "{arch:?}");
        let stat = read(&mut a, &format!("/proc/{pid}/task/{worker}/stat"));
        assert!(stat.starts_with(&format!("{worker} (")), "{arch:?}: {stat}");
        a.run_threads().unwrap();
        let status = read(&mut a, "/proc/self/status");
        assert!(status.contains("Threads:\t1\n"), "{arch:?}: {status}");
    }
}

// ------------------------------------------------------------------ signals

#[test]
fn raise_runs_a_siginfo_handler() {
    for arch in ARCHES {
        let (mut a, m) = load(arch);
        assert_eq!(call(&mut a, m, "t_raise", &[]), 1101, "{arch:?}");
    }
}

#[test]
fn pthread_kill_targets_a_thread() {
    for arch in ARCHES {
        let (mut a, m) = load(arch);
        assert_eq!(call(&mut a, m, "t_pthread_kill", &[]), 1, "{arch:?}");
    }
}

#[test]
fn blocked_signal_stays_pending() {
    for arch in ARCHES {
        let (mut a, m) = load(arch);
        assert_eq!(call(&mut a, m, "t_blocked", &[]), 11, "{arch:?}");
    }
}

#[test]
fn sigsuspend_waits_for_a_signal() {
    for arch in ARCHES {
        let (mut a, m) = load(arch);
        assert_eq!(call(&mut a, m, "t_sigsuspend", &[]), 111, "{arch:?}");
    }
}

#[test]
fn segv_handler_on_alternate_stack_recovers_with_siglongjmp() {
    for arch in ARCHES {
        let (mut a, m) = load(arch);
        assert_eq!(call(&mut a, m, "t_segv", &[]), 1, "{arch:?}");
    }
}

#[test]
fn alarm_interrupts_sleep() {
    for arch in ARCHES {
        let (mut a, m) = load(arch);
        let start = Instant::now();
        // About 4 s are left; Bionic's sleep() rounds a partial second up.
        let r = call(&mut a, m, "t_alarm", &[]);
        assert!(r == 104 || r == 105, "{arch:?}: {r}");
        assert!(start.elapsed().as_millis() < 1000, "{arch:?}");
    }
}

#[test]
fn default_action_kills_the_process() {
    for arch in ARCHES {
        let (mut a, m) = load(arch);
        let err = a.call_symbol(m, "t_kill_self", &[15]).unwrap_err();
        assert!(matches!(err, Error::Signal(15)), "{arch:?}: {err}");
        // SIGCHLD is ignored by default.
        assert_eq!(call(&mut a, m, "t_kill_self", &[17]) as i32, -1, "{arch:?}");
    }
}

#[test]
fn threads_and_signals_need_no_unimplemented_syscall() {
    for arch in ARCHES {
        let (mut a, m) = load(arch);
        for f in [
            "t_cond",
            "t_join",
            "t_keys",
            "t_spin",
            "t_sleep",
            "t_pipe",
            "t_raise",
            "t_pthread_kill",
            "t_blocked",
            "t_sigsuspend",
            "t_segv",
            "t_alarm",
        ] {
            call(&mut a, m, f, &[]);
        }
        let missing: Vec<_> = a
            .linux
            .stats()
            .into_iter()
            .filter(|(_, s)| s.unimplemented > 0)
            .map(|(n, _)| n.name())
            .collect();
        assert!(missing.is_empty(), "{arch:?}: {missing:?}");
        assert!(a.linux.unknown_syscalls().is_empty(), "{arch:?}");
    }
}

// ---------------------------------------------------------------------- JNI

struct Compute;

impl Jvm for Compute {
    fn call_method(&self, _vm: &Vm, _emu: &mut Emulator, call: &MethodCall) -> JniResult<JValue> {
        match (call.class, call.name, call.sig) {
            ("com/example/Callback", "compute", "(I)I") => {
                Ok(JValue::Int(call.args[0].as_int() * 2 + 1))
            }
            _ => Err(JniError::NoSuchMethod(call.signature())),
        }
    }
}

#[test]
fn jni_from_another_thread_needs_attach() {
    for arch in ARCHES {
        let (mut a, _) = load(arch);
        let vm = a.vm().unwrap();
        vm.add_jvm(Rc::new(Compute));
        let cb = ObjData::instance("com/example/Callback");
        let r = a
            .call_static(
                "com/example/Native",
                "fromThread",
                "(Lcom/example/Callback;)I",
                &[JValue::Object(Some(cb))],
            )
            .unwrap_or_else(|e| panic!("{arch:?}: {e}"));
        // The thread was detached at first, got its own JNIEnv, and called compute(20).
        assert_eq!(r, JValue::Int(41), "{arch:?}");
        // DetachCurrentThread removed it again.
        assert_eq!(
            vm.attached_threads(),
            vec![a.linux.config().pid],
            "{arch:?}"
        );
    }
}

#[test]
fn local_reference_used_on_another_thread_is_an_error() {
    for arch in ARCHES {
        let (mut a, _) = load(arch);
        a.vm().unwrap();
        let o = ObjData::string("x");
        let e = a
            .call_static(
                "com/example/Native",
                "leakLocal",
                "(Ljava/lang/Object;)I",
                &[JValue::Object(Some(o))],
            )
            .expect_err("cross-thread local reference");
        let main = a.linux.config().pid;
        let msg = e.to_string();
        assert!(
            msg.contains(&format!("of thread {main} used on thread {}", main + 1)),
            "{arch:?}: {msg}"
        );
    }
}
