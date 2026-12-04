//! `JNIEnv`: the 233-slot `JNINativeInterface` table.
//!
//! Slots follow `jni.h` exactly. Families that differ only by type
//! (`Call<T>Method{,V,A}`, `Get<T>Field`, `New<T>Array`, ...) are decoded from
//! the slot index, so every slot shares one implementation per family.

use std::rc::Rc;
use std::sync::OnceLock;

use rustidbg_core::{ArgCursor, Emulator, Error, Result, VaList};

use crate::refs::{GLOBAL, LOCAL, WEAK};
use crate::sig::{self, from_mutf8, to_mutf8, JType};
use crate::value::{JValue, Obj, ObjData, ObjKind};
use crate::{JniError, JniResult, Member, Vm, JNI_VERSION_1_6};

/// Number of slots, including the 4 reserved ones.
pub const JNI_SLOTS: usize = 233;

/// Return types of the `Call<T>Method` families, in table order.
const CALL_TYPES: [(&str, JType); 10] = [
    ("Object", JType::Object(String::new())),
    ("Boolean", JType::Boolean),
    ("Byte", JType::Byte),
    ("Char", JType::Char),
    ("Short", JType::Short),
    ("Int", JType::Int),
    ("Long", JType::Long),
    ("Float", JType::Float),
    ("Double", JType::Double),
    ("Void", JType::Void),
];

// Family start indices.
const CALL: usize = 34;
const CALL_NONVIRTUAL: usize = 64;
const GET_FIELD: usize = 95;
const SET_FIELD: usize = 104;
const CALL_STATIC: usize = 114;
const GET_STATIC: usize = 145;
const SET_STATIC: usize = 154;
const NEW_ARRAY: usize = 175;
const GET_ELEMENTS: usize = 183;
const RELEASE_ELEMENTS: usize = 191;
const GET_REGION: usize = 199;
const SET_REGION: usize = 207;

/// Slot names in table order (`reserved0..3` first).
pub fn slot_names() -> &'static [String] {
    static NAMES: OnceLock<Vec<String>> = OnceLock::new();
    NAMES.get_or_init(|| {
        let mut n: Vec<String> = (0..4).map(|i| format!("reserved{i}")).collect();
        let s = |n: &mut Vec<String>, names: &[&str]| n.extend(names.iter().map(|s| s.to_string()));
        s(
            &mut n,
            &[
                "GetVersion",
                "DefineClass",
                "FindClass",
                "FromReflectedMethod",
                "FromReflectedField",
                "ToReflectedMethod",
                "GetSuperclass",
                "IsAssignableFrom",
                "ToReflectedField",
                "Throw",
                "ThrowNew",
                "ExceptionOccurred",
                "ExceptionDescribe",
                "ExceptionClear",
                "FatalError",
                "PushLocalFrame",
                "PopLocalFrame",
                "NewGlobalRef",
                "DeleteGlobalRef",
                "DeleteLocalRef",
                "IsSameObject",
                "NewLocalRef",
                "EnsureLocalCapacity",
                "AllocObject",
                "NewObject",
                "NewObjectV",
                "NewObjectA",
                "GetObjectClass",
                "IsInstanceOf",
                "GetMethodID",
            ],
        );
        let calls = |n: &mut Vec<String>, prefix: &str| {
            for (t, _) in &CALL_TYPES {
                for suffix in ["", "V", "A"] {
                    n.push(format!("{prefix}{t}Method{suffix}"));
                }
            }
        };
        let fields = |n: &mut Vec<String>, prefix: &str| {
            for (t, _) in &CALL_TYPES[..9] {
                n.push(format!("{prefix}{t}Field"));
            }
        };
        calls(&mut n, "Call");
        calls(&mut n, "CallNonvirtual");
        n.push("GetFieldID".into());
        fields(&mut n, "Get");
        fields(&mut n, "Set");
        n.push("GetStaticMethodID".into());
        calls(&mut n, "CallStatic");
        n.push("GetStaticFieldID".into());
        fields(&mut n, "GetStatic");
        fields(&mut n, "SetStatic");
        s(
            &mut n,
            &[
                "NewString",
                "GetStringLength",
                "GetStringChars",
                "ReleaseStringChars",
                "NewStringUTF",
                "GetStringUTFLength",
                "GetStringUTFChars",
                "ReleaseStringUTFChars",
                "GetArrayLength",
                "NewObjectArray",
                "GetObjectArrayElement",
                "SetObjectArrayElement",
            ],
        );
        for pattern in [
            "New{}Array",
            "Get{}ArrayElements",
            "Release{}ArrayElements",
            "Get{}ArrayRegion",
            "Set{}ArrayRegion",
        ] {
            for (t, _) in &CALL_TYPES[1..9] {
                n.push(pattern.replace("{}", t));
            }
        }
        s(
            &mut n,
            &[
                "RegisterNatives",
                "UnregisterNatives",
                "MonitorEnter",
                "MonitorExit",
                "GetJavaVM",
                "GetStringRegion",
                "GetStringUTFRegion",
                "GetPrimitiveArrayCritical",
                "ReleasePrimitiveArrayCritical",
                "GetStringCritical",
                "ReleaseStringCritical",
                "NewWeakGlobalRef",
                "DeleteWeakGlobalRef",
                "ExceptionCheck",
                "NewDirectByteBuffer",
                "GetDirectBufferAddress",
                "GetDirectBufferCapacity",
                "GetObjectRefType",
            ],
        );
        assert_eq!(n.len(), JNI_SLOTS);
        n
    })
}

/// Build the function table and the `JNIEnv` in guest memory.
pub(crate) fn install(vm: &Rc<Vm>, emu: &mut Emulator) -> Result<()> {
    let w = emu.ptr_size();
    let table = vm
        .state
        .borrow_mut()
        .heap
        .alloc(emu, JNI_SLOTS as u64 * w)?;
    for (i, name) in slot_names().iter().enumerate() {
        let addr = if i < 4 {
            0
        } else {
            let vm = vm.clone();
            emu.register_callback(&format!("JNIEnv->{name}"), move |emu| {
                call_slot(&vm, emu, i)
            })?
        };
        emu.write_ptr(table + i as u64 * w, addr)?;
    }
    let env = vm.state.borrow_mut().heap.alloc(emu, w)?;
    emu.write_ptr(env, table)?;
    vm.env.set(env);
    Ok(())
}

fn call_slot(vm: &Vm, emu: &mut Emulator, i: usize) -> Result<u64> {
    vm.stats.borrow_mut()[i] += 1;
    let name = &slot_names()[i];
    if vm.tracing() {
        let args: Vec<String> = (1..4)
            .map(|n| emu.arg(n).map(|v| vm.describe_arg(v)).unwrap_or_default())
            .collect();
        let r = call_slot_inner(vm, emu, i, name);
        let res = match &r {
            Ok(v) => vm.describe_arg(*v),
            Err(e) => format!("error: {e}"),
        };
        vm.trace(&format!("JNIEnv->{name}({}) = {res}", args.join(", ")));
        return r;
    }
    call_slot_inner(vm, emu, i, name)
}

fn call_slot_inner(vm: &Vm, emu: &mut Emulator, i: usize, name: &str) -> Result<u64> {
    match slot(vm, emu, i) {
        Ok(v) => Ok(v),
        Err(JniError::Exception(o)) => {
            log::debug!("JNIEnv->{name}: throws {o:?}");
            vm.throw(o);
            Ok(0)
        }
        Err(JniError::NoSuchMethod(m)) | Err(JniError::NoSuchField(m)) if vm.strict() => {
            Err(Error::Callback {
                name: format!("JNIEnv->{name}"),
                msg: format!(
                    "no Java implementation for {m}; handle it in a Jvm, or turn strict mode off"
                ),
            })
        }
        Err(JniError::NoSuchMethod(m)) => {
            log::warn!("JNIEnv->{name}: unhandled method {m}, throwing NoSuchMethodError");
            vm.throw(vm.exception("java/lang/NoSuchMethodError", &m));
            Ok(0)
        }
        Err(JniError::NoSuchField(m)) => {
            log::warn!("JNIEnv->{name}: unhandled field {m}, throwing NoSuchFieldError");
            vm.throw(vm.exception("java/lang/NoSuchFieldError", &m));
            Ok(0)
        }
        Err(JniError::Emu(e)) => Err(e),
        Err(JniError::Other(msg)) => Err(Error::Callback {
            name: format!("JNIEnv->{name}"),
            msg,
        }),
    }
}

/// Argument reader for one slot call.
struct Args<'a> {
    vm: &'a Vm,
    cur: ArgCursor,
}

impl Args<'_> {
    fn ptr(&mut self, emu: &Emulator) -> JniResult<u64> {
        Ok(self.cur.int(emu)?)
    }

    fn int(&mut self, emu: &Emulator) -> JniResult<i32> {
        Ok(self.cur.int(emu)? as u32 as i32)
    }

    fn obj(&mut self, emu: &Emulator) -> JniResult<Option<Obj>> {
        let r = self.ptr(emu)?;
        Ok(self.vm.deref(r)?)
    }

    /// A non-null object, or `NullPointerException`.
    fn nn(&mut self, emu: &Emulator, what: &str) -> JniResult<Obj> {
        self.obj(emu)?.ok_or_else(|| npe(self.vm, what))
    }

    fn class_name(&mut self, emu: &Emulator) -> JniResult<String> {
        let o = self.nn(emu, "class")?;
        class_name_of(self.vm, &o)
    }

    fn method(&mut self, emu: &Emulator) -> JniResult<Member> {
        let id = self.ptr(emu)?;
        self.vm
            .method(id)
            .ok_or_else(|| JniError::Other(format!("invalid jmethodID {id:#x}")))
    }

    fn field(&mut self, emu: &Emulator) -> JniResult<Member> {
        let id = self.ptr(emu)?;
        self.vm
            .field(id)
            .ok_or_else(|| JniError::Other(format!("invalid jfieldID {id:#x}")))
    }

    fn cstr(&mut self, emu: &Emulator) -> JniResult<Option<String>> {
        let p = self.ptr(emu)?;
        if p == 0 {
            return Ok(None);
        }
        let b = emu.read_cstr(p, 0x10000)?;
        Ok(Some(String::from_utf16_lossy(&from_mutf8(&b))))
    }

    /// A named argument of type `t` (`Set<T>Field`).
    fn value(&mut self, emu: &Emulator, t: &JType) -> JniResult<JValue> {
        Ok(match t {
            JType::Object(_) => JValue::Object(self.obj(emu)?),
            JType::Long => JValue::Long(self.cur.long(emu)? as i64),
            JType::Float => JValue::Float(self.cur.float(emu)?),
            JType::Double => JValue::Double(self.cur.double(emu)?),
            t => JValue::Int(self.cur.int(emu)? as u32 as i32).coerce(t),
        })
    }
}

fn npe(vm: &Vm, what: &str) -> JniError {
    JniError::Exception(vm.exception("java/lang/NullPointerException", &format!("{what} == null")))
}

fn class_name_of(vm: &Vm, o: &Obj) -> JniResult<String> {
    match &o.kind {
        ObjKind::Class(n) => Ok(n.clone()),
        _ => Err(JniError::Exception(vm.exception(
            "java/lang/ClassCastException",
            &format!("{o:?} is not a java.lang.Class"),
        ))),
    }
}

/// Where the Java arguments of a `Call*` slot come from.
enum Source {
    Variadic,
    VaList(VaList),
    Array(u64),
}

/// Decode Java arguments described by `sig`.
fn java_args(a: &mut Args, emu: &Emulator, form: usize, sig: &str) -> JniResult<Vec<JValue>> {
    let (params, _) = sig::parse_method(sig)
        .ok_or_else(|| JniError::Other(format!("bad method descriptor {sig}")))?;
    let mut src = match form {
        0 => Source::Variadic,
        1 => {
            let p = a.ptr(emu)?;
            Source::VaList(VaList::new(emu, p)?)
        }
        _ => Source::Array(a.ptr(emu)?),
    };
    let mut out = Vec::with_capacity(params.len());
    for (i, t) in params.iter().enumerate() {
        let v = match &mut src {
            Source::Variadic | Source::VaList(_) => {
                let (int, long, dbl): (u64, u64, f64);
                match &mut src {
                    Source::Variadic => match t {
                        JType::Long => {
                            long = a.cur.long(emu)?;
                            (int, dbl) = (0, 0.0);
                        }
                        JType::Float | JType::Double => {
                            dbl = a.cur.double(emu)?;
                            (int, long) = (0, 0);
                        }
                        _ => {
                            int = a.cur.int(emu)?;
                            (long, dbl) = (0, 0.0);
                        }
                    },
                    Source::VaList(va) => match t {
                        JType::Long => {
                            long = va.long(emu)?;
                            (int, dbl) = (0, 0.0);
                        }
                        JType::Float | JType::Double => {
                            dbl = va.double(emu)?;
                            (int, long) = (0, 0);
                        }
                        _ => {
                            int = va.int(emu)?;
                            (long, dbl) = (0, 0.0);
                        }
                    },
                    Source::Array(_) => unreachable!(),
                }
                match t {
                    JType::Long => JValue::Long(long as i64),
                    JType::Float => JValue::Float(dbl as f32),
                    JType::Double => JValue::Double(dbl),
                    JType::Object(_) => JValue::Object(a.vm.deref(int)?),
                    t => JValue::Int(int as u32 as i32).coerce(t),
                }
            }
            Source::Array(base) => {
                let at = *base + 8 * i as u64;
                let raw = emu.read_u64(at)?;
                match t {
                    JType::Float => JValue::Float(f32::from_bits(raw as u32)),
                    JType::Double => JValue::Double(f64::from_bits(raw)),
                    JType::Long => JValue::Long(raw as i64),
                    JType::Object(_) => JValue::Object(a.vm.deref(emu.read_ptr(at)?)?),
                    t => {
                        let n = t.size();
                        let bits = raw & (u64::MAX >> (64 - 8 * n as u32));
                        // Sign-extend from the element size, then coerce.
                        let shift = 64 - 8 * n as u32;
                        JValue::Long(((bits << shift) as i64) >> shift).coerce(t)
                    }
                }
            }
        };
        out.push(v);
    }
    Ok(out)
}

/// Deliver a Java value as the slot's return value.
fn ret(vm: &Vm, emu: &mut Emulator, t: &JType, v: JValue) -> JniResult<u64> {
    Ok(match t {
        JType::Void => 0,
        JType::Object(_) => vm.new_local(v.as_obj().cloned()),
        JType::Float => emu.float_ret(v.as_f64() as f32)?,
        JType::Double => emu.double_ret(v.as_f64())?,
        JType::Boolean => v.as_bool() as u64,
        t => v.coerce(t).as_i64() as u64,
    })
}

fn throw<T>(vm: &Vm, class: &str, msg: &str) -> JniResult<T> {
    Err(JniError::Exception(vm.exception(class, msg)))
}

fn prim_array(vm: &Vm, o: &Obj, want: Option<&JType>) -> JniResult<()> {
    match &o.kind {
        ObjKind::PrimArray(a) if want.map_or(true, |t| &a.borrow().ty == t) => Ok(()),
        _ => throw(
            vm,
            "java/lang/ClassCastException",
            &format!("{o:?} is not the expected primitive array"),
        ),
    }
}

/// Check `[start, start+len)` against `size`.
fn bounds(vm: &Vm, class: &str, start: i32, len: i32, size: usize) -> JniResult<(usize, usize)> {
    if start < 0 || len < 0 || start as i64 + len as i64 > size as i64 {
        return throw(
            vm,
            class,
            &format!("start={start} length={len} size={size}"),
        );
    }
    Ok((start as usize, len as usize))
}

/// Copy a buffer out to the guest and remember where it came from.
fn pin(vm: &Vm, emu: &mut Emulator, src: &Obj, data: &[u8], is_copy: u64) -> JniResult<u64> {
    let addr = vm.state.borrow_mut().heap.alloc_bytes(emu, data)?;
    vm.state.borrow_mut().pins.insert(addr, src.clone());
    if is_copy != 0 {
        emu.write_u8(is_copy, 1)?;
    }
    Ok(addr)
}

/// Release a pinned buffer: copy back to a primitive array unless `JNI_ABORT`,
/// free unless `JNI_COMMIT`.
fn unpin(vm: &Vm, emu: &mut Emulator, addr: u64, mode: i32) -> JniResult<()> {
    const JNI_COMMIT: i32 = 1;
    const JNI_ABORT: i32 = 2;
    let src = vm.state.borrow().pins.get(&addr).cloned();
    let Some(src) = src else {
        log::warn!("release of unknown JNI buffer {addr:#x}");
        return Ok(());
    };
    if mode != JNI_ABORT {
        if let ObjKind::PrimArray(a) = &src.kind {
            let n = a.borrow().data.len();
            let data = emu.read_bytes(addr, n)?;
            a.borrow_mut().data = data;
        }
    }
    if mode != JNI_COMMIT {
        let mut st = vm.state.borrow_mut();
        st.pins.remove(&addr);
        st.heap.free(addr);
    }
    Ok(())
}

fn string_units(vm: &Vm, o: &Obj) -> JniResult<Vec<u16>> {
    match &o.kind {
        ObjKind::String(u) => Ok(u.clone()),
        _ => throw(
            vm,
            "java/lang/ClassCastException",
            &format!("{o:?} is not a String"),
        ),
    }
}

fn units_bytes(u: &[u16]) -> Vec<u8> {
    u.iter().flat_map(|c| c.to_le_bytes()).collect()
}

fn member_lookup(
    vm: &Vm,
    a: &mut Args,
    emu: &Emulator,
    is_method: bool,
    is_static: bool,
) -> JniResult<u64> {
    let class = a.class_name(emu)?;
    let name = a.cstr(emu)?.ok_or_else(|| npe(vm, "name"))?;
    let desc = a.cstr(emu)?.ok_or_else(|| npe(vm, "signature"))?;
    let valid = if is_method {
        sig::parse_method(&desc).is_some()
    } else {
        sig::parse_field(&desc).is_some()
    };
    let exists = valid
        && vm
            .jvms()
            .iter()
            .find_map(|j| {
                if is_method {
                    j.has_method(&class, &name, &desc, is_static)
                } else {
                    j.has_field(&class, &name, &desc, is_static)
                }
            })
            .unwrap_or(true);
    let what = format!("{class}->{name}{}{desc}", if is_method { "" } else { ":" });
    if !exists {
        let err = if is_method {
            "java/lang/NoSuchMethodError"
        } else {
            "java/lang/NoSuchFieldError"
        };
        return throw(vm, err, &what);
    }
    let m = Member {
        class,
        name,
        sig: desc,
        is_static,
    };
    Ok(if is_method {
        vm.method_id(m)
    } else {
        vm.field_id(m)
    })
}

fn slot(vm: &Vm, emu: &mut Emulator, i: usize) -> JniResult<u64> {
    let mut a = Args {
        vm,
        cur: ArgCursor::new(emu)?,
    };
    a.ptr(emu)?; // JNIEnv*
    match i {
        // ------------------------------------------------------------ calls
        CALL..=93 | CALL_STATIC..=143 => {
            let (base, kind) = match i {
                CALL..=63 => (CALL, 0),
                CALL_NONVIRTUAL..=93 => (CALL_NONVIRTUAL, 1),
                _ => (CALL_STATIC, 2),
            };
            let (t, form) = ((i - base) / 3, (i - base) % 3);
            let this = match kind {
                2 => {
                    a.ptr(emu)?; // jclass
                    None
                }
                1 => {
                    let o = a.nn(emu, "this")?;
                    a.ptr(emu)?; // jclass
                    Some(o)
                }
                _ => Some(a.nn(emu, "this")?),
            };
            let mut m = a.method(emu)?;
            let args = java_args(&mut a, emu, form, &m.sig.clone())?;
            if kind == 1 {
                // Non-virtual: the declaring class is the target.
                m.is_static = false;
            }
            let ty = &CALL_TYPES[t].1;
            let v = if kind == 1 {
                // Do not look the method up on the runtime class.
                let call_this = this.clone();
                invoke_exact(vm, emu, &m, call_this.as_ref(), &args)?
            } else {
                vm.invoke(emu, &m, this.as_ref(), &args)?
            };
            ret(vm, emu, ty, v)
        }

        // ----------------------------------------------------------- fields
        GET_FIELD..=103 | GET_STATIC..=153 => {
            let is_static = i >= GET_STATIC;
            let t = &CALL_TYPES[i - if is_static { GET_STATIC } else { GET_FIELD }].1;
            let this = if is_static {
                a.ptr(emu)?;
                None
            } else {
                Some(a.nn(emu, "object")?)
            };
            let f = a.field(emu)?;
            let v = vm.get_field(emu, &f, this.as_ref())?;
            ret(vm, emu, t, v)
        }
        SET_FIELD..=112 | SET_STATIC..=162 => {
            let is_static = i >= SET_STATIC;
            let t = &CALL_TYPES[i - if is_static { SET_STATIC } else { SET_FIELD }].1;
            let this = if is_static {
                a.ptr(emu)?;
                None
            } else {
                Some(a.nn(emu, "object")?)
            };
            let f = a.field(emu)?;
            let ft = sig::parse_field(&f.sig).unwrap_or_else(|| t.clone());
            let v = a.value(emu, t)?.coerce(&ft);
            vm.set_field(emu, &f, this.as_ref(), v)?;
            Ok(0)
        }

        // ----------------------------------------------- primitive arrays
        NEW_ARRAY..=182 => {
            let t = CALL_TYPES[1 + i - NEW_ARRAY].1.clone();
            let len = a.int(emu)?;
            if len < 0 {
                return throw(vm, "java/lang/NegativeArraySizeException", &len.to_string());
            }
            let size = t.size();
            Ok(vm.new_local(Some(vm.new_prim_array(t, vec![0; len as usize * size]))))
        }
        GET_ELEMENTS..=190 => {
            let t = &CALL_TYPES[1 + i - GET_ELEMENTS].1;
            let arr = a.nn(emu, "array")?;
            prim_array(vm, &arr, Some(t))?;
            let is_copy = a.ptr(emu)?;
            let data = arr.array_bytes().unwrap_or_default();
            pin(vm, emu, &arr, &data, is_copy)
        }
        RELEASE_ELEMENTS..=198 | 223 => {
            a.ptr(emu)?; // array
            let elems = a.ptr(emu)?;
            let mode = a.int(emu)?;
            unpin(vm, emu, elems, mode)?;
            Ok(0)
        }
        GET_REGION..=206 | SET_REGION..=214 => {
            let set = i >= SET_REGION;
            let t = &CALL_TYPES[1 + i - if set { SET_REGION } else { GET_REGION }].1;
            let arr = a.nn(emu, "array")?;
            prim_array(vm, &arr, Some(t))?;
            let (start, len) = (a.int(emu)?, a.int(emu)?);
            let buf = a.ptr(emu)?;
            let ObjKind::PrimArray(cell) = &arr.kind else {
                unreachable!()
            };
            let n = t.size();
            let size = cell.borrow().len();
            let (start, len) = bounds(
                vm,
                "java/lang/ArrayIndexOutOfBoundsException",
                start,
                len,
                size,
            )?;
            let range = start * n..(start + len) * n;
            if set {
                let data = emu.read_bytes(buf, len * n)?;
                cell.borrow_mut().data[range].copy_from_slice(&data);
            } else {
                let data = cell.borrow().data[range].to_vec();
                emu.write_bytes(buf, &data)?;
            }
            Ok(0)
        }

        // ----------------------------------------------------------- misc
        4 => Ok(JNI_VERSION_1_6 as u64),
        5 => {
            // DefineClass(env, name, loader, buf, len): register the name.
            let name = a.cstr(emu)?.ok_or_else(|| npe(vm, "name"))?;
            Ok(vm.new_local(Some(vm.class(&name))))
        }
        6 => {
            let name = a.cstr(emu)?.ok_or_else(|| npe(vm, "name"))?;
            let name = name.replace('.', "/");
            let exists = vm
                .jvms()
                .iter()
                .find_map(|j| j.find_class(&name))
                .unwrap_or(true);
            if !exists {
                return throw(vm, "java/lang/NoClassDefFoundError", &name);
            }
            Ok(vm.new_local(Some(vm.class(&name))))
        }
        7 | 8 => {
            let o = a.nn(emu, "member")?;
            match o.kind {
                ObjKind::Member { id, is_field, .. } if is_field == (i == 8) => Ok(id),
                _ => throw(
                    vm,
                    "java/lang/ClassCastException",
                    &format!("{o:?} is not a reflected member"),
                ),
            }
        }
        9 | 12 => {
            a.ptr(emu)?; // class
            let id = a.ptr(emu)?;
            let is_field = i == 12;
            let m = if is_field {
                vm.field(id)
            } else {
                vm.method(id)
            };
            let m = m.ok_or_else(|| JniError::Other(format!("invalid member ID {id:#x}")))?;
            let class = if is_field {
                "java/lang/reflect/Field"
            } else {
                "java/lang/reflect/Method"
            };
            let o = ObjData::new(
                class,
                ObjKind::Member {
                    id,
                    is_field,
                    is_static: m.is_static,
                },
            );
            Ok(vm.new_local(Some(o)))
        }
        10 => {
            let c = a.class_name(emu)?;
            Ok(match vm.superclass(&c) {
                Some(s) => vm.new_local(Some(vm.class(&s))),
                None => 0,
            })
        }
        11 => {
            let c1 = a.class_name(emu)?;
            let c2 = a.class_name(emu)?;
            Ok(vm.is_subclass(&c1, &c2) as u64)
        }
        13 => {
            let o = a.nn(emu, "throwable")?;
            vm.throw(o);
            Ok(0)
        }
        14 => {
            let c = a.class_name(emu)?;
            let msg = a.cstr(emu)?;
            let o = ObjData::instance(c);
            if let Some(m) = msg {
                o.set_field(
                    "detailMessage",
                    "Ljava/lang/String;",
                    JValue::Object(Some(vm.new_string(&m))),
                );
            }
            vm.throw(o);
            Ok(0)
        }
        15 => Ok(vm.new_local(vm.pending_exception())),
        16 => {
            if let Some(e) = vm.take_exception() {
                let msg = Vm::exception_message(&e)
                    .map(|m| format!(": {m}"))
                    .unwrap_or_default();
                log::warn!("Java exception: {}{msg}", e.class.replace('/', "."));
            }
            Ok(0)
        }
        17 => {
            vm.take_exception();
            Ok(0)
        }
        18 => {
            let msg = a.cstr(emu)?.unwrap_or_default();
            Err(JniError::Other(format!("FatalError: {msg}")))
        }
        19 => {
            vm.push_local_frame();
            Ok(0)
        }
        20 => {
            let o = a.obj(emu)?;
            vm.pop_local_frame();
            Ok(vm.new_local(o))
        }
        21 => {
            let o = a.obj(emu)?;
            Ok(vm.new_global(o))
        }
        22 | 23 | 227 => {
            let r = a.ptr(emu)?;
            let kind = match i {
                22 => GLOBAL,
                23 => LOCAL,
                _ => WEAK,
            };
            if r != 0 && !vm.refs().delete(r, kind) {
                log::warn!(
                    "JNIEnv->{}: {r:#x} is not a live reference of that kind",
                    slot_names()[i]
                );
            }
            Ok(0)
        }
        24 => {
            let x = a.obj(emu)?;
            let y = a.obj(emu)?;
            Ok(match (x, y) {
                (None, None) => true,
                (Some(x), Some(y)) => Rc::ptr_eq(&x, &y),
                _ => false,
            } as u64)
        }
        25 => {
            let o = a.obj(emu)?;
            Ok(vm.new_local(o))
        }
        26 => Ok(0),
        27 => {
            let c = a.class_name(emu)?;
            Ok(vm.new_local(Some(ObjData::instance(c))))
        }
        28..=30 => {
            let c = a.class_name(emu)?;
            let m = a.method(emu)?;
            let args = java_args(&mut a, emu, i - 28, &m.sig.clone())?;
            let m = Member { class: c, ..m };
            let o = vm.construct(emu, &m, &args)?;
            Ok(vm.new_local(Some(o)))
        }
        31 => {
            let o = a.nn(emu, "object")?;
            Ok(vm.new_local(Some(vm.class(&o.class))))
        }
        32 => {
            let o = a.obj(emu)?;
            let c = a.class_name(emu)?;
            Ok(o.map_or(true, |o| vm.is_subclass(&o.class, &c)) as u64)
        }
        33 => member_lookup(vm, &mut a, emu, true, false),
        94 => member_lookup(vm, &mut a, emu, false, false),
        113 => member_lookup(vm, &mut a, emu, true, true),
        144 => member_lookup(vm, &mut a, emu, false, true),

        // ---------------------------------------------------------- strings
        163 => {
            let p = a.ptr(emu)?;
            let len = a.int(emu)?.max(0) as usize;
            let b = emu.read_bytes(p, len * 2)?;
            let units = b
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            Ok(vm.new_local(Some(ObjData::new(
                "java/lang/String",
                ObjKind::String(units),
            ))))
        }
        164 => {
            let s = a.nn(emu, "string")?;
            Ok(string_units(vm, &s)?.len() as u64)
        }
        165 | 224 => {
            let s = a.nn(emu, "string")?;
            let is_copy = a.ptr(emu)?;
            let mut u = string_units(vm, &s)?;
            u.push(0);
            pin(vm, emu, &s, &units_bytes(&u), is_copy)
        }
        166 | 170 | 225 => {
            a.ptr(emu)?; // string
            let p = a.ptr(emu)?;
            unpin(vm, emu, p, 0)?;
            Ok(0)
        }
        167 => {
            let p = a.ptr(emu)?;
            if p == 0 {
                return Ok(0);
            }
            let b = emu.read_cstr(p, 0x100_0000)?;
            let o = ObjData::new("java/lang/String", ObjKind::String(from_mutf8(&b)));
            Ok(vm.new_local(Some(o)))
        }
        168 => {
            let s = a.nn(emu, "string")?;
            Ok(to_mutf8(&string_units(vm, &s)?).len() as u64)
        }
        169 => {
            let s = a.nn(emu, "string")?;
            let is_copy = a.ptr(emu)?;
            let mut b = to_mutf8(&string_units(vm, &s)?);
            b.push(0);
            pin(vm, emu, &s, &b, is_copy)
        }
        220 | 221 => {
            let s = a.nn(emu, "string")?;
            let (start, len) = (a.int(emu)?, a.int(emu)?);
            let buf = a.ptr(emu)?;
            let u = string_units(vm, &s)?;
            let (start, len) = bounds(
                vm,
                "java/lang/StringIndexOutOfBoundsException",
                start,
                len,
                u.len(),
            )?;
            let part = &u[start..start + len];
            if i == 220 {
                emu.write_bytes(buf, &units_bytes(part))?;
            } else {
                let mut b = to_mutf8(part);
                b.push(0);
                emu.write_bytes(buf, &b)?;
            }
            Ok(0)
        }

        // ---------------------------------------------------- object arrays
        171 => {
            let arr = a.nn(emu, "array")?;
            match arr.array_len() {
                Some(n) => Ok(n as u64),
                None => throw(
                    vm,
                    "java/lang/IllegalArgumentException",
                    &format!("{arr:?} is not an array"),
                ),
            }
        }
        172 => {
            let len = a.int(emu)?;
            let c = a.class_name(emu)?;
            let init = a.obj(emu)?;
            if len < 0 {
                return throw(vm, "java/lang/NegativeArraySizeException", &len.to_string());
            }
            Ok(vm.new_local(Some(vm.new_object_array(&c, vec![init; len as usize]))))
        }
        173 | 174 => {
            let arr = a.nn(emu, "array")?;
            let idx = a.int(emu)?;
            let ObjKind::ObjArray(items) = &arr.kind else {
                return throw(
                    vm,
                    "java/lang/ClassCastException",
                    &format!("{arr:?} is not an object array"),
                );
            };
            let size = items.borrow().len();
            let (idx, _) = bounds(vm, "java/lang/ArrayIndexOutOfBoundsException", idx, 1, size)?;
            if i == 173 {
                let o = items.borrow()[idx].clone();
                Ok(vm.new_local(o))
            } else {
                let v = a.obj(emu)?;
                items.borrow_mut()[idx] = v;
                Ok(0)
            }
        }

        // ------------------------------------------------------ natives etc.
        215 => {
            let c = a.class_name(emu)?;
            let methods = a.ptr(emu)?;
            let n = a.int(emu)?;
            let w = emu.ptr_size();
            for k in 0..n.max(0) as u64 {
                let at = methods + k * 3 * w;
                let name = emu.read_cstr(emu.read_ptr(at)?, 0x1000)?;
                let desc = emu.read_cstr(emu.read_ptr(at + w)?, 0x1000)?;
                let fn_ptr = emu.read_ptr(at + 2 * w)?;
                let (name, desc) = (
                    String::from_utf8_lossy(&name).into_owned(),
                    String::from_utf8_lossy(&desc).into_owned(),
                );
                if sig::parse_method(&desc).is_none() || fn_ptr == 0 {
                    vm.throw(
                        vm.exception("java/lang/NoSuchMethodError", &format!("{c}->{name}{desc}")),
                    );
                    return Ok((-1i64) as u64);
                }
                log::debug!("RegisterNatives {c}->{name}{desc} = {fn_ptr:#x}");
                vm.register_native(&c, &name, &desc, fn_ptr);
            }
            Ok(0)
        }
        216 => {
            let c = a.class_name(emu)?;
            vm.state.borrow_mut().natives.retain(|k, _| k.0 != c);
            Ok(0)
        }
        217 | 218 => {
            a.nn(emu, "object")?;
            vm.state.borrow_mut().monitors += if i == 217 { 1 } else { -1 };
            Ok(0)
        }
        219 => {
            let p = a.ptr(emu)?;
            emu.write_ptr(p, vm.java_vm())?;
            Ok(0)
        }
        222 => {
            let arr = a.nn(emu, "array")?;
            prim_array(vm, &arr, None)?;
            let is_copy = a.ptr(emu)?;
            let data = arr.array_bytes().unwrap_or_default();
            pin(vm, emu, &arr, &data, is_copy)
        }
        226 => {
            let o = a.obj(emu)?;
            Ok(vm.refs().new_weak(o))
        }
        228 => Ok(vm.pending_exception().is_some() as u64),
        229 => {
            let addr = a.ptr(emu)?;
            let capacity = a.cur.long(emu)? as i64;
            let o = ObjData::new(
                "java/nio/DirectByteBuffer",
                ObjKind::DirectBuffer { addr, capacity },
            );
            Ok(vm.new_local(Some(o)))
        }
        230 | 231 => {
            let o = a.nn(emu, "buffer")?;
            Ok(match (&o.kind, i) {
                (ObjKind::DirectBuffer { addr, .. }, 230) => *addr,
                (ObjKind::DirectBuffer { capacity, .. }, _) => *capacity as u64,
                (_, 230) => 0,
                _ => (-1i64) as u64,
            })
        }
        232 => {
            let r = a.ptr(emu)?;
            Ok(vm.refs().ref_type(r))
        }
        _ => Err(JniError::Other(format!("slot {i} is reserved"))),
    }
}

/// `CallNonvirtual*`: the method of exactly the declaring class.
fn invoke_exact(
    vm: &Vm,
    emu: &mut Emulator,
    m: &Member,
    this: Option<&Obj>,
    args: &[JValue],
) -> JniResult<JValue> {
    let key = (m.class.clone(), m.name.clone(), m.sig.clone());
    let native = vm.state.borrow().natives.get(&key).copied();
    if let Some(addr) = native {
        return vm.call_native_at(emu, addr, &m.sig, this.cloned(), args);
    }
    let call = crate::MethodCall {
        class: &m.class,
        name: &m.name,
        sig: &m.sig,
        this,
        args,
        is_static: false,
    };
    for j in vm.jvms() {
        match j.call_method(vm, emu, &call) {
            Err(JniError::NoSuchMethod(_)) => continue,
            r => return r,
        }
    }
    Err(JniError::NoSuchMethod(call.signature()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_matches_jni_h() {
        let n = slot_names();
        assert_eq!(n.len(), 233);
        for (i, name) in [
            (4, "GetVersion"),
            (6, "FindClass"),
            (33, "GetMethodID"),
            (34, "CallObjectMethod"),
            (63, "CallVoidMethodA"),
            (64, "CallNonvirtualObjectMethod"),
            (93, "CallNonvirtualVoidMethodA"),
            (94, "GetFieldID"),
            (103, "GetDoubleField"),
            (112, "SetDoubleField"),
            (113, "GetStaticMethodID"),
            (143, "CallStaticVoidMethodA"),
            (144, "GetStaticFieldID"),
            (162, "SetStaticDoubleField"),
            (163, "NewString"),
            (175, "NewBooleanArray"),
            (183, "GetBooleanArrayElements"),
            (191, "ReleaseBooleanArrayElements"),
            (199, "GetBooleanArrayRegion"),
            (214, "SetDoubleArrayRegion"),
            (215, "RegisterNatives"),
            (219, "GetJavaVM"),
            (228, "ExceptionCheck"),
            (232, "GetObjectRefType"),
        ] {
            assert_eq!(n[i], name, "slot {i}");
        }
    }
}
