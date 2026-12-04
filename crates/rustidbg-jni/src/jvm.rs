//! The [`Jvm`] trait: how Java code that native code calls into behaves.
//!
//! Native code reaches Java through `JNIEnv`: method calls, field accesses and
//! object creation. The VM asks each registered [`Jvm`] in turn, newest
//! first, and finally [`BuiltinJvm`], which knows common `java.lang` classes.
//!
//! Methods take `&self` so that an implementation can call back into native
//! code through the [`Vm`] while it runs. Use `Cell`/`RefCell` for state.

use std::fmt;
use std::rc::Rc;

use rustidbg_core::{Emulator, Error};

use crate::sig::JType;
use crate::value::{JValue, Obj, ObjData, ObjKind};
use crate::Vm;

/// Why a Java operation failed.
#[derive(Debug)]
pub enum JniError {
    /// No [`Jvm`] knows the method (`class->name(sig)`).
    NoSuchMethod(String),
    /// No [`Jvm`] knows the field and it was never set.
    NoSuchField(String),
    /// A Java exception is thrown.
    Exception(Obj),
    /// The emulator failed.
    Emu(Error),
    Other(String),
}

impl fmt::Display for JniError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JniError::NoSuchMethod(m) => write!(f, "no Java implementation for method {m}"),
            JniError::NoSuchField(m) => write!(f, "no Java implementation for field {m}"),
            JniError::Exception(o) => write!(f, "Java exception {o:?}"),
            JniError::Emu(e) => write!(f, "{e}"),
            JniError::Other(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for JniError {}

impl From<Error> for JniError {
    fn from(e: Error) -> Self {
        JniError::Emu(e)
    }
}

pub type JniResult<T> = std::result::Result<T, JniError>;

/// A method call from native code.
pub struct MethodCall<'a> {
    /// Class that declares the method (from the `jmethodID`).
    pub class: &'a str,
    pub name: &'a str,
    pub sig: &'a str,
    /// The receiver; `None` for static methods.
    pub this: Option<&'a Obj>,
    pub args: &'a [JValue],
    pub is_static: bool,
}

impl MethodCall<'_> {
    /// `class->name(sig)`, the form used in error messages.
    pub fn signature(&self) -> String {
        format!("{}->{}{}", self.class, self.name, self.sig)
    }

    /// Argument `i` as a string, if it is a `String`.
    pub fn arg_str(&self, i: usize) -> Option<String> {
        self.args.get(i)?.as_obj()?.as_string()
    }
}

impl fmt::Display for MethodCall<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.signature())
    }
}

/// A field access from native code.
pub struct FieldAccess<'a> {
    pub class: &'a str,
    pub name: &'a str,
    pub sig: &'a str,
    /// The object; `None` for static fields.
    pub this: Option<&'a Obj>,
    pub is_static: bool,
}

impl FieldAccess<'_> {
    pub fn signature(&self) -> String {
        format!("{}->{}:{}", self.class, self.name, self.sig)
    }
}

/// App-specific Java behaviour. Every method has a default that declines, so
/// an implementation only handles what it needs.
#[allow(unused_variables)]
pub trait Jvm {
    /// Run a Java method. Return [`JniError::NoSuchMethod`] to let the next
    /// `Jvm` try.
    fn call_method(&self, vm: &Vm, emu: &mut Emulator, call: &MethodCall) -> JniResult<JValue> {
        Err(JniError::NoSuchMethod(call.signature()))
    }

    /// Create an object for `NewObject`. `call.name` is `<init>`. `Ok(None)`
    /// lets the next `Jvm` try; if none does, the VM creates a plain instance
    /// and offers the constructor to [`call_method`](Self::call_method).
    fn new_object(&self, vm: &Vm, emu: &mut Emulator, call: &MethodCall) -> JniResult<Option<Obj>> {
        Ok(None)
    }

    /// Read a field. `Ok(None)` falls back to the value stored by an earlier
    /// `Set*Field`.
    fn get_field(
        &self,
        vm: &Vm,
        emu: &mut Emulator,
        field: &FieldAccess,
    ) -> JniResult<Option<JValue>> {
        Ok(None)
    }

    /// Write a field. `Ok(false)` stores the value in the VM.
    fn set_field(
        &self,
        vm: &Vm,
        emu: &mut Emulator,
        field: &FieldAccess,
        value: &JValue,
    ) -> JniResult<bool> {
        Ok(false)
    }

    /// Whether a class exists (`FindClass`). `None` lets the next `Jvm` decide;
    /// classes exist by default.
    fn find_class(&self, name: &str) -> Option<bool> {
        None
    }

    /// The superclass of a class, for `GetSuperclass` and `IsInstanceOf`.
    fn superclass(&self, name: &str) -> Option<String> {
        None
    }

    /// Whether `GetMethodID` and friends succeed. `None` lets the next `Jvm`
    /// decide; methods exist by default.
    fn has_method(&self, class: &str, name: &str, sig: &str, is_static: bool) -> Option<bool> {
        None
    }

    /// Whether `GetFieldID` and friends succeed.
    fn has_field(&self, class: &str, name: &str, sig: &str, is_static: bool) -> Option<bool> {
        None
    }
}

/// Boxed primitive classes and their primitive type.
const BOXES: [(&str, JType, &str); 8] = [
    ("java/lang/Boolean", JType::Boolean, "booleanValue"),
    ("java/lang/Byte", JType::Byte, "byteValue"),
    ("java/lang/Character", JType::Char, "charValue"),
    ("java/lang/Short", JType::Short, "shortValue"),
    ("java/lang/Integer", JType::Int, "intValue"),
    ("java/lang/Long", JType::Long, "longValue"),
    ("java/lang/Float", JType::Float, "floatValue"),
    ("java/lang/Double", JType::Double, "doubleValue"),
];

fn java_hash(units: &[u16]) -> i32 {
    units
        .iter()
        .fold(0i32, |h, &u| h.wrapping_mul(31).wrapping_add(u as i32))
}

/// Built-in behaviour of common `java.lang` classes.
pub struct BuiltinJvm;

impl BuiltinJvm {
    pub fn superclass_of(name: &str) -> Option<&'static str> {
        Some(match name {
            "java/lang/Object" => return None,
            "java/lang/Throwable" => "java/lang/Object",
            "java/lang/Exception" | "java/lang/Error" => "java/lang/Throwable",
            "java/lang/RuntimeException"
            | "java/lang/ClassNotFoundException"
            | "java/io/IOException" => "java/lang/Exception",
            "java/lang/IllegalArgumentException"
            | "java/lang/IllegalStateException"
            | "java/lang/NullPointerException"
            | "java/lang/ArithmeticException"
            | "java/lang/UnsupportedOperationException"
            | "java/lang/ClassCastException"
            | "java/lang/IndexOutOfBoundsException"
            | "java/lang/NegativeArraySizeException"
            | "java/lang/ArrayStoreException" => "java/lang/RuntimeException",
            "java/lang/ArrayIndexOutOfBoundsException"
            | "java/lang/StringIndexOutOfBoundsException" => "java/lang/IndexOutOfBoundsException",
            "java/lang/LinkageError" | "java/lang/VirtualMachineError" => "java/lang/Error",
            "java/lang/NoClassDefFoundError" | "java/lang/IncompatibleClassChangeError" => {
                "java/lang/LinkageError"
            }
            "java/lang/NoSuchMethodError" | "java/lang/NoSuchFieldError" => {
                "java/lang/IncompatibleClassChangeError"
            }
            "java/lang/OutOfMemoryError" => "java/lang/VirtualMachineError",
            "java/lang/Integer" | "java/lang/Long" | "java/lang/Short" | "java/lang/Byte"
            | "java/lang/Float" | "java/lang/Double" => "java/lang/Number",
            "java/nio/DirectByteBuffer" => "java/nio/ByteBuffer",
            "java/nio/ByteBuffer" => "java/nio/Buffer",
            _ => "java/lang/Object",
        })
    }

    fn string_method(vm: &Vm, call: &MethodCall, s: &Obj) -> Option<JValue> {
        let ObjKind::String(u) = &s.kind else {
            return None;
        };
        let text = || String::from_utf16_lossy(u);
        Some(match (call.name, call.sig) {
            ("length", "()I") => JValue::Int(u.len() as i32),
            ("isEmpty", "()Z") => JValue::Boolean(u.is_empty()),
            ("hashCode", "()I") => JValue::Int(java_hash(u)),
            ("toString", _) | ("intern", _) => JValue::Object(Some(s.clone())),
            ("charAt", "(I)C") => JValue::Char(*u.get(call.args.first()?.as_int() as usize)?),
            ("getBytes", "()[B")
            | ("getBytes", "(Ljava/lang/String;)[B")
            | ("getBytes", "(Ljava/nio/charset/Charset;)[B") => {
                JValue::Object(Some(vm.new_byte_array(text().as_bytes())))
            }
            ("equals", "(Ljava/lang/Object;)Z") => JValue::Boolean(
                call.args
                    .first()?
                    .as_obj()
                    .and_then(|o| o.as_string())
                    .is_some_and(|o| o == text()),
            ),
            ("toUpperCase", "()Ljava/lang/String;") => {
                JValue::Object(Some(vm.new_string(&text().to_uppercase())))
            }
            ("toLowerCase", "()Ljava/lang/String;") => {
                JValue::Object(Some(vm.new_string(&text().to_lowercase())))
            }
            ("trim", "()Ljava/lang/String;") => JValue::Object(Some(vm.new_string(text().trim()))),
            ("concat", "(Ljava/lang/String;)Ljava/lang/String;") => {
                let other = call.arg_str(0)?;
                JValue::Object(Some(vm.new_string(&(text() + &other))))
            }
            _ => return None,
        })
    }
}

impl Jvm for BuiltinJvm {
    fn call_method(&self, vm: &Vm, _emu: &mut Emulator, call: &MethodCall) -> JniResult<JValue> {
        let none = || Err(JniError::NoSuchMethod(call.signature()));
        if let Some(this) = call.this {
            if let Some(v) = Self::string_method(vm, call, this) {
                return Ok(v);
            }
            match (call.name, call.sig) {
                ("getClass", "()Ljava/lang/Class;") => {
                    return Ok(JValue::Object(Some(vm.class(&this.class))))
                }
                ("hashCode", "()I") => return Ok(JValue::Int(Rc::as_ptr(this) as usize as i32)),
                ("equals", "(Ljava/lang/Object;)Z") => {
                    let other = call.args.first().and_then(|a| a.as_obj());
                    return Ok(JValue::Boolean(other.is_some_and(|o| Rc::ptr_eq(o, this))));
                }
                ("getName", "()Ljava/lang/String;") | ("getSimpleName", "()Ljava/lang/String;") => {
                    if let ObjKind::Class(n) = &this.kind {
                        let dotted = n.replace('/', ".");
                        let s = if call.name == "getName" {
                            dotted
                        } else {
                            dotted.rsplit('.').next().unwrap_or_default().to_string()
                        };
                        return Ok(JValue::Object(Some(vm.new_string(&s))));
                    }
                }
                ("getMessage", "()Ljava/lang/String;")
                | ("getLocalizedMessage", "()Ljava/lang/String;") => {
                    return Ok(this
                        .field("detailMessage", "Ljava/lang/String;")
                        .unwrap_or(JValue::Object(None)));
                }
                ("toString", "()Ljava/lang/String;") => {
                    let msg = this.field("detailMessage", "Ljava/lang/String;");
                    let name = this.class.replace('/', ".");
                    let s = match msg
                        .as_ref()
                        .and_then(|m| m.as_obj())
                        .and_then(|m| m.as_string())
                    {
                        Some(m) => format!("{name}: {m}"),
                        None => match &this.kind {
                            ObjKind::Class(n) => format!("class {}", n.replace('/', ".")),
                            _ => format!("{name}@{:x}", Rc::as_ptr(this) as usize as u32),
                        },
                    };
                    return Ok(JValue::Object(Some(vm.new_string(&s))));
                }
                _ => {}
            }
            for (cls, ty, getter) in &BOXES {
                if this.class == *cls && call.args.is_empty() {
                    let v = this
                        .field("value", &ty.code().to_string())
                        .unwrap_or(JValue::zero(ty));
                    let want = match call.name {
                        n if n == *getter => ty.clone(),
                        "intValue" => JType::Int,
                        "longValue" => JType::Long,
                        "doubleValue" => JType::Double,
                        "floatValue" => JType::Float,
                        "shortValue" => JType::Short,
                        "byteValue" => JType::Byte,
                        _ => continue,
                    };
                    return Ok(v.coerce(&want));
                }
            }
            return none();
        }
        // Static methods.
        for (cls, ty, _) in &BOXES {
            if call.class == *cls
                && call.name == "valueOf"
                && call.sig.starts_with(&format!("({})", ty.code()))
            {
                return Ok(JValue::Object(Some(vm.boxed(&call.args[0].coerce(ty)))));
            }
        }
        match (call.class, call.name, call.sig) {
            ("java/lang/String", "valueOf", "(I)Ljava/lang/String;") => Ok(JValue::Object(Some(
                vm.new_string(&call.args[0].as_int().to_string()),
            ))),
            ("java/lang/String", "valueOf", "(J)Ljava/lang/String;") => Ok(JValue::Object(Some(
                vm.new_string(&call.args[0].as_i64().to_string()),
            ))),
            ("java/lang/System", "currentTimeMillis", "()J") => Ok(JValue::Long(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0),
            )),
            ("java/lang/Integer", "parseInt", "(Ljava/lang/String;)I") => {
                match call.arg_str(0).and_then(|s| s.parse().ok()) {
                    Some(v) => Ok(JValue::Int(v)),
                    None => Err(JniError::Exception(vm.exception(
                        "java/lang/NumberFormatException",
                        &format!(
                            "For input string: \"{}\"",
                            call.arg_str(0).unwrap_or_default()
                        ),
                    ))),
                }
            }
            _ => none(),
        }
    }

    fn new_object(
        &self,
        vm: &Vm,
        _emu: &mut Emulator,
        call: &MethodCall,
    ) -> JniResult<Option<Obj>> {
        let bytes = |i: usize| {
            call.args
                .get(i)
                .and_then(|a| a.as_obj())
                .and_then(|o| o.array_bytes())
        };
        Ok(match (call.class, call.sig) {
            ("java/lang/String", "()V") => Some(vm.new_string("")),
            ("java/lang/String", "([B)V") | ("java/lang/String", "([BLjava/lang/String;)V") => {
                bytes(0).map(|b| vm.new_string(&String::from_utf8_lossy(&b)))
            }
            ("java/lang/String", "([C)V") => bytes(0).map(|b| {
                let units: Vec<u16> = b
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                ObjData::new("java/lang/String", ObjKind::String(units))
            }),
            ("java/lang/String", "(Ljava/lang/String;)V") => {
                call.args.first().and_then(|a| a.as_obj()).cloned()
            }
            (c, sig) if BuiltinJvm::is_throwable(c) => {
                let o = ObjData::instance(c);
                if sig.starts_with("(Ljava/lang/String;") {
                    o.set_field("detailMessage", "Ljava/lang/String;", call.args[0].clone());
                }
                Some(o)
            }
            (c, _) => BOXES
                .iter()
                .find(|(cls, ty, _)| {
                    *cls == c && call.args.len() == 1 && call.sig == format!("({})V", ty.code())
                })
                .map(|(_, ty, _)| vm.boxed(&call.args[0].coerce(ty))),
        })
    }

    fn superclass(&self, name: &str) -> Option<String> {
        Self::superclass_of(name).map(str::to_string)
    }
}

impl BuiltinJvm {
    fn is_throwable(name: &str) -> bool {
        let mut cur = Some(name);
        while let Some(c) = cur {
            if c == "java/lang/Throwable" {
                return true;
            }
            cur = Self::superclass_of(c);
        }
        false
    }
}
