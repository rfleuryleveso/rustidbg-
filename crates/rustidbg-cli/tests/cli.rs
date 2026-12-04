//! Runs the built `rustidbg` binary on the fixture libraries.

use std::path::PathBuf;
use std::process::{Command, Output};

const ABIS: [&str; 2] = ["arm64-v8a", "armeabi-v7a"];

fn fixture(abi: &str, name: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../rustidbg-elf/tests/fixtures")
        .join(abi)
        .join(name)
        .to_string_lossy()
        .into_owned()
}

fn rustidbg(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rustidbg"))
        .args(args)
        .env("RUST_LOG", "error")
        .output()
        .expect("run rustidbg")
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn calls_native_functions() {
    for abi in ABIS {
        let lib = fixture(abi, "libfix_main.so");
        let o = rustidbg(&[
            "run",
            &lib,
            "--call",
            "mul",
            "6",
            "7",
            "--call",
            "call_table",
            "1",
            "5",
        ]);
        assert!(o.status.success(), "{abi}: {}", text(&o.stderr));
        assert_eq!(
            text(&o.stdout),
            "mul = 0x2a (42)\ncall_table = 0xf (15)\n",
            "{abi}"
        );
        assert!(text(&o.stderr).contains("syscalls used: "), "{abi}");
    }
}

#[test]
fn calls_a_jni_method_with_trace() {
    for abi in ABIS {
        let lib = fixture(abi, "libfix_jni.so");
        let o = rustidbg(&[
            "run",
            &lib,
            "--jni",
            "com/example/Native.scale(F)F",
            "2.0",
            "--trace-jni",
        ]);
        let err = text(&o.stderr);
        assert!(o.status.success(), "{abi}: {err}");
        assert_eq!(text(&o.stdout), "com/example/Native.scale(F)F = 5.0\n");
        assert!(
            err.contains("jni JNIEnv->RegisterNatives(0x5 <java/lang/Class>"),
            "{abi}: {err}"
        );
        assert!(err.contains("JNI_OnLoad returned 0x10006"), "{abi}: {err}");
        assert!(err.contains("JNI functions used: "), "{abi}: {err}");
    }
}

#[test]
fn traces_instructions_memory_and_syscalls_to_a_file() {
    let dir = std::env::temp_dir().join(format!("rustidbg-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for abi in ABIS {
        let out = dir.join(format!("{abi}.trace"));
        let lib = fixture(abi, "libfix_net.so");
        let o = rustidbg(&[
            "run",
            &lib,
            "--call",
            "n_eventfd",
            "--trace-insn",
            "--trace-mem",
            "--trace-syscalls",
            "--trace-out",
            out.to_str().unwrap(),
            "--quiet",
        ]);
        assert!(o.status.success(), "{abi}: {}", text(&o.stderr));
        assert_eq!(text(&o.stdout), "n_eventfd = 0x0 (0)\n");
        assert!(!text(&o.stderr).contains("syscalls used"), "--quiet");
        let t = std::fs::read_to_string(&out).unwrap();
        assert!(t.contains("libfix_net.so+0x"), "{abi}");
        assert!(t.contains(" n_eventfd+0x0\n"), "{abi}");
        assert!(t.lines().any(|l| l.starts_with("mem W 0x")), "{abi}");
        assert!(t.lines().any(|l| l.starts_with("mem R 0x")), "{abi}");
        assert!(
            t.lines()
                .any(|l| l.starts_with("syscall [") && l.contains("eventfd2(")),
            "{abi}"
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn passes_string_and_bytes_arguments() {
    for abi in ABIS {
        let lib = fixture(abi, "libfix_net.so");
        let o = rustidbg(&[
            "run",
            &lib,
            "--call",
            "n_strsum",
            "str:hello",
            "hex:0102ff",
            "3",
            "--quiet",
        ]);
        assert!(o.status.success(), "{abi}: {}", text(&o.stderr));
        // 5 + 1 + 2 + 255
        assert_eq!(text(&o.stdout), "n_strsum = 0x107 (263)\n", "{abi}");
    }
}

#[test]
fn bad_usage_exits_2() {
    let o = rustidbg(&["run"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(text(&o.stderr).contains("no library given"));
    let o = rustidbg(&["frobnicate"]);
    assert_eq!(o.status.code(), Some(2));
    let o = rustidbg(&["--help"]);
    assert!(o.status.success());
    assert!(text(&o.stdout).starts_with("usage: rustidbg run"));
}

#[test]
fn a_failing_call_exits_1() {
    let lib = fixture("arm64-v8a", "libfix_main.so");
    let o = rustidbg(&["run", &lib, "--call", "no_such_symbol", "--quiet"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o.stderr).contains("no_such_symbol"));
}
