//! JNI through the fake VM on both ABIs: JNI_OnLoad, registered and
//! symbol-named natives, argument passing, calls back into Java, exceptions,
//! and a fixture that calls every JNIEnv and JavaVM slot.

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

use rustidbg_android::jni::{
    JValue, JniError, JniResult, Jvm, MethodCall, ObjData, Vm, JNI_VERSION_1_6,
};
use rustidbg_android::{AndroidConfig, AndroidEmulator};
use rustidbg_core::{Arch, Emulator};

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

fn android(arch: Arch) -> AndroidEmulator {
    let _ = env_logger::builder().is_test(true).try_init();
    let mut a =
        AndroidEmulator::new(AndroidConfig::new(arch)).unwrap_or_else(|e| panic!("{arch:?}: {e}"));
    a.emu.set_instruction_limit(50_000_000);
    a
}

/// Java side of libfix_jni: records calls, implements what the fixture uses.
#[derive(Default)]
struct App {
    calls: RefCell<Vec<String>>,
}

impl Jvm for App {
    fn call_method(&self, vm: &Vm, _emu: &mut Emulator, call: &MethodCall) -> JniResult<JValue> {
        self.calls
            .borrow_mut()
            .push(format!("{call} {:?}", call.args));
        match (call.class, call.name, call.sig) {
            ("com/example/Callback", "compute", "(IJFD)I") => {
                let a = &call.args;
                let r = a[0].as_int() as f64
                    + (a[1].as_i64() >> 33) as f64
                    + a[2].as_f64() * 4.0
                    + a[3].as_f64() * 4.0;
                Ok(JValue::Int(r as i32))
            }
            ("com/example/Host", "half", "(D)D") => Ok(JValue::Double(call.args[0].as_f64() / 2.0)),
            ("com/example/Host", "boom", "()V") => Err(JniError::Exception(
                vm.exception("java/io/IOException", "disk on fire"),
            )),
            ("com/example/Point", "<init>", "(II)V") => {
                let p = call.this.unwrap();
                p.set_field("x", "I", call.args[0].clone());
                p.set_field("y", "I", call.args[1].clone());
                Ok(JValue::Void)
            }
            _ => Err(JniError::NoSuchMethod(call.signature())),
        }
    }
}

fn load_app(arch: Arch) -> (AndroidEmulator, Rc<Vm>, Rc<App>) {
    let mut a = android(arch);
    let vm = a.vm().unwrap();
    let app = Rc::new(App::default());
    vm.add_jvm(app.clone());
    let (_, version) = a.load_jni_library(fixture(arch, "libfix_jni.so")).unwrap();
    assert_eq!(version, Some(JNI_VERSION_1_6), "{arch:?}");
    (a, vm, app)
}

const NATIVE: &str = "com/example/Native";

#[test]
fn jni_onload_registers_natives() {
    for arch in ARCHES {
        let (mut a, vm, _) = load_app(arch);
        let natives: Vec<_> = vm.natives().into_iter().map(|(k, _)| k.1).collect();
        assert_eq!(natives, ["mix", "scale"], "{arch:?}");
        // mix(IJFDI)D: the long and the double go on the stack on ARM32.
        let r = a
            .call_static(
                NATIVE,
                "mix",
                "(IJFDI)D",
                &[
                    JValue::Int(1),
                    JValue::Long(1 << 40),
                    JValue::Float(0.5),
                    JValue::Double(0.25),
                    JValue::Int(-3),
                ],
            )
            .unwrap();
        assert_eq!(
            r,
            JValue::Double(1.0 + (1u64 << 40) as f64 + 0.5 + 0.25 - 3.0),
            "{arch:?}"
        );
        let r = a
            .call_static(NATIVE, "scale", "(F)F", &[JValue::Float(4.0)])
            .unwrap();
        assert_eq!(r, JValue::Float(10.0), "{arch:?}");
    }
}

#[test]
fn strings_and_arrays() {
    for arch in ARCHES {
        let (mut a, vm, _) = load_app(arch);
        let name = vm.new_string("Wörld");
        let r = a
            .call_static(
                NATIVE,
                "greet",
                "(Ljava/lang/String;)Ljava/lang/String;",
                &[JValue::Object(Some(name))],
            )
            .unwrap();
        assert_eq!(
            r.as_obj().unwrap().as_string().unwrap(),
            "Hello, Wörld!",
            "{arch:?}"
        );

        let arr = vm.new_byte_array(&[1, 2, 3, 250]);
        let r = a
            .call_static(
                NATIVE,
                "sumBytes",
                "([B)I",
                &[JValue::Object(Some(arr.clone()))],
            )
            .unwrap();
        assert_eq!(r, JValue::Int(1 + 2 + 3 - 6), "{arch:?}: jbyte is signed");
        assert_eq!(
            arr.array_bytes().unwrap(),
            [42, 2, 3, 250],
            "released with mode 0: copied back"
        );
        assert_eq!(vm.live_buffers(), 0, "every Get*Elements was released");
        assert_eq!(vm.local_ref_count(), 0, "native call frames are popped");
    }
}

#[test]
fn calls_back_into_java() {
    for arch in ARCHES {
        let (mut a, vm, app) = load_app(arch);
        let cb = ObjData::instance("com/example/Callback");
        let r = a
            .call_static(
                NATIVE,
                "callback",
                "(Lcom/example/Callback;)I",
                &[JValue::Object(Some(cb))],
            )
            .unwrap();
        // compute(7, 1<<33, 0.5f, 0.25) = 7 + 1 + 2 + 1, plus half(9.0) * 2 = 9.
        assert_eq!(r, JValue::Int(20), "{arch:?}: {:?}", app.calls.borrow());
        {
            let calls = app.calls.borrow();
            assert_eq!(
                calls[0],
                "com/example/Callback->compute(IJFD)I [7, 8589934592L, 0.5f, 0.25d]"
            );
            assert_eq!(calls[1], "com/example/Host->half(D)D [9.0d]");
        }

        let p = a
            .call_static(NATIVE, "makePoint", "()Lcom/example/Point;", &[])
            .unwrap();
        let p = p.as_obj().unwrap().clone();
        assert_eq!(p.class, "com/example/Point");
        assert_eq!(p.field("x", "I"), Some(JValue::Int(13)));
        assert_eq!(p.field("y", "I"), Some(JValue::Int(4)));
        assert_eq!(vm.local_ref_count(), 0);
    }
}

#[test]
fn instance_and_overloaded_natives() {
    for arch in ARCHES {
        let (mut a, vm, _) = load_app(arch);
        let counter = ObjData::instance("com/example/Counter");
        counter.set_field("value", "J", JValue::Long(-21));
        let r = vm
            .call_instance(
                &mut a.emu,
                &counter,
                "com/example/Counter",
                "times",
                "(J)J",
                &[JValue::Long(1 << 32)],
            )
            .unwrap();
        assert_eq!(r, JValue::Long(-21 << 32), "{arch:?}");
        assert_eq!(
            a.call_static(NATIVE, "over", "(I)I", &[JValue::Int(41)])
                .unwrap(),
            JValue::Int(42)
        );
        let s = JValue::Object(Some(vm.new_string("four")));
        assert_eq!(
            a.call_static(NATIVE, "over", "(Ljava/lang/String;)I", &[s])
                .unwrap(),
            JValue::Int(4)
        );
    }
}

#[test]
fn exceptions() {
    for arch in ARCHES {
        let (mut a, vm, _) = load_app(arch);
        let msg = JValue::Object(Some(vm.new_string("bad state")));
        match a.call_static(NATIVE, "fail", "(Ljava/lang/String;)V", &[msg]) {
            Err(JniError::Exception(e)) => {
                assert_eq!(e.class, "java/lang/IllegalStateException");
                assert_eq!(Vm::exception_message(&e).as_deref(), Some("bad state"));
            }
            r => panic!("{arch:?}: expected an exception, got {r:?}"),
        }
        assert!(vm.pending_exception().is_none(), "the host took it");
        // Thrown by the host Jvm, caught by native code.
        let r = a.call_static(NATIVE, "catchIt", "()I", &[]).unwrap();
        assert_eq!(r, JValue::Int("disk on fire".len() as i32), "{arch:?}");
    }
}

#[test]
fn unknown_java_methods() {
    for arch in ARCHES {
        let (mut a, vm, _) = load_app(arch);
        // Strict mode stops with an error that names the method.
        let err = a.call_static(NATIVE, "unknown", "()I", &[]).unwrap_err();
        let text = err.to_string();
        assert!(
            text.contains("com/example/Native->notThere(I)I"),
            "{arch:?}: {text}"
        );
        // Lenient mode throws NoSuchMethodError in the guest.
        vm.set_strict(false);
        let r = a.call_static(NATIVE, "unknown", "()I", &[]).unwrap();
        assert_eq!(r, JValue::Int(-2), "{arch:?}");
    }
}

/// Java side of libfix_jni_cover (see the fixture's header comment).
struct Cover {
    void_sum: RefCell<i64>,
}

impl Jvm for Cover {
    fn call_method(&self, vm: &Vm, _emu: &mut Emulator, call: &MethodCall) -> JniResult<JValue> {
        if call.class != "com/example/Obj" {
            return Err(JniError::NoSuchMethod(call.signature()));
        }
        let a = call.args;
        if a.len() != 4 {
            return Err(JniError::NoSuchMethod(call.signature()));
        }
        let sum = a[0].as_int() as f64 + a[1].as_i64() as f64 + a[2].as_f64() + a[3].as_f64();
        let ret = call.sig.rsplit(')').next().unwrap();
        Ok(match (call.name, ret) {
            ("<init>", "V") => {
                call.this
                    .unwrap()
                    .set_field("sum", "J", JValue::Long(sum as i64));
                JValue::Void
            }
            ("getVoid", "V") => {
                *self.void_sum.borrow_mut() += sum as i64;
                vm.set_static_field(
                    "com/example/Obj",
                    "voidSum",
                    "J",
                    JValue::Long(*self.void_sum.borrow()),
                );
                JValue::Void
            }
            ("getObject", _) => JValue::Object(Some(vm.new_string(&(sum as i64).to_string()))),
            (_, "Z") => JValue::Boolean(sum != 0.0),
            (_, "B") => JValue::Byte(sum as i8),
            (_, "C") => JValue::Char(sum as u16),
            (_, "S") => JValue::Short(sum as i16),
            (_, "I") => JValue::Int(sum as i32),
            (_, "J") => JValue::Long(sum as i64),
            (_, "F") => JValue::Float(sum as f32),
            (_, "D") => JValue::Double(sum),
            _ => return Err(JniError::NoSuchMethod(call.signature())),
        })
    }
}

#[test]
fn every_jni_slot_is_implemented_and_exercised() {
    for arch in ARCHES {
        let mut a = android(arch);
        let vm = a.vm().unwrap();
        vm.add_jvm(Rc::new(Cover {
            void_sum: RefCell::new(0),
        }));
        a.load_jni_library(fixture(arch, "libfix_jni_cover.so"))
            .unwrap();
        let r = a
            .call_static("com/example/Cover", "run", "()I", &[])
            .unwrap();
        assert_eq!(
            r,
            JValue::Int(0),
            "{arch:?}: first failed check at fix_jni_cover.c line {r:?}"
        );

        let err = a
            .call_static("com/example/Cover", "fatal", "()V", &[])
            .unwrap_err();
        assert!(err.to_string().contains("fatal from native code"), "{err}");

        let missing: Vec<_> = vm
            .slot_stats()
            .into_iter()
            .chain(vm.invoke_stats())
            .filter(|(_, n)| *n == 0)
            .map(|(name, _)| name)
            .collect();
        assert!(
            missing.is_empty(),
            "{arch:?}: slots never called: {missing:?}"
        );
        assert_eq!(vm.slot_stats().len(), 229);
        assert_eq!(vm.invoke_stats().len(), 5);
        assert_eq!(vm.monitor_depth(), 0);
    }
}

#[test]
fn liblog_goes_to_logcat() {
    for arch in ARCHES {
        let mut a = android(arch);
        let liblog = a.load_library("liblog.so").unwrap();
        let tag = a.new_cstring("rustidbg").unwrap();
        let fmt = a.new_cstring("%s=%d %.2f %lld").unwrap();
        let s = a.new_cstring("answer").unwrap();
        let print = a.symbol(liblog, "__android_log_print").unwrap();
        // __android_log_print(4, tag, fmt, "answer", 42, 1.5, 1LL << 40)
        use rustidbg_core::Arg;
        a.emu
            .call_args(
                print,
                &[
                    Arg::Int(4),
                    Arg::Int(tag),
                    Arg::Int(fmt),
                    Arg::Int(s),
                    Arg::Int(42),
                    Arg::Double(1.5),
                    Arg::Long(1 << 40),
                ],
            )
            .unwrap();
        let text = a.new_cstring("plain").unwrap();
        let write = a.symbol(liblog, "__android_log_write").unwrap();
        a.emu.call(write, &[6, tag, text]).unwrap();
        assert_eq!(
            a.logcat_lines(),
            [
                "I/rustidbg: answer=42 1.50 1099511627776",
                "E/rustidbg: plain"
            ],
            "{arch:?}"
        );
    }
}
