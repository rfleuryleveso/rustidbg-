//! Java values and the host-side object model.

use std::any::Any;
use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::rc::Rc;

use crate::sig::JType;

/// A Java value.
#[derive(Clone, Default)]
pub enum JValue {
    #[default]
    Void,
    Boolean(bool),
    Byte(i8),
    Char(u16),
    Short(i16),
    Int(i32),
    Long(i64),
    Float(f32),
    Double(f64),
    /// A reference; `None` is `null`.
    Object(Option<Obj>),
}

impl JValue {
    /// The zero value of a type.
    pub fn zero(t: &JType) -> JValue {
        match t {
            JType::Void => JValue::Void,
            JType::Boolean => JValue::Boolean(false),
            JType::Byte => JValue::Byte(0),
            JType::Char => JValue::Char(0),
            JType::Short => JValue::Short(0),
            JType::Int => JValue::Int(0),
            JType::Long => JValue::Long(0),
            JType::Float => JValue::Float(0.0),
            JType::Double => JValue::Double(0.0),
            JType::Object(_) => JValue::Object(None),
        }
    }

    /// Integer view (booleans are 0 or 1, floats are truncated).
    pub fn as_i64(&self) -> i64 {
        match *self {
            JValue::Void | JValue::Object(_) => 0,
            JValue::Boolean(b) => b as i64,
            JValue::Byte(v) => v as i64,
            JValue::Char(v) => v as i64,
            JValue::Short(v) => v as i64,
            JValue::Int(v) => v as i64,
            JValue::Long(v) => v,
            JValue::Float(v) => v as i64,
            JValue::Double(v) => v as i64,
        }
    }

    pub fn as_int(&self) -> i32 {
        self.as_i64() as i32
    }

    pub fn as_f64(&self) -> f64 {
        match *self {
            JValue::Float(v) => v as f64,
            JValue::Double(v) => v,
            ref v => v.as_i64() as f64,
        }
    }

    pub fn as_bool(&self) -> bool {
        self.as_i64() != 0
    }

    pub fn as_obj(&self) -> Option<&Obj> {
        match self {
            JValue::Object(o) => o.as_ref(),
            _ => None,
        }
    }

    /// Convert to the given type (used when storing fields and decoding arguments).
    pub fn coerce(&self, t: &JType) -> JValue {
        match t {
            JType::Void => JValue::Void,
            JType::Boolean => JValue::Boolean(self.as_i64() & 0xff != 0),
            JType::Byte => JValue::Byte(self.as_i64() as i8),
            JType::Char => JValue::Char(self.as_i64() as u16),
            JType::Short => JValue::Short(self.as_i64() as i16),
            JType::Int => JValue::Int(self.as_i64() as i32),
            JType::Long => JValue::Long(self.as_i64()),
            JType::Float => JValue::Float(self.as_f64() as f32),
            JType::Double => JValue::Double(self.as_f64()),
            JType::Object(_) => JValue::Object(self.as_obj().cloned()),
        }
    }
}

impl fmt::Debug for JValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JValue::Void => write!(f, "void"),
            JValue::Boolean(v) => write!(f, "{v}"),
            JValue::Byte(v) => write!(f, "{v}b"),
            JValue::Char(v) => write!(f, "'{}'", char::from_u32(*v as u32).unwrap_or('?')),
            JValue::Short(v) => write!(f, "{v}s"),
            JValue::Int(v) => write!(f, "{v}"),
            JValue::Long(v) => write!(f, "{v}L"),
            JValue::Float(v) => write!(f, "{v:?}f"),
            JValue::Double(v) => write!(f, "{v:?}d"),
            JValue::Object(None) => write!(f, "null"),
            JValue::Object(Some(o)) => write!(f, "{o:?}"),
        }
    }
}

impl PartialEq for JValue {
    fn eq(&self, other: &Self) -> bool {
        use JValue::*;
        match (self, other) {
            (Void, Void) => true,
            (Boolean(a), Boolean(b)) => a == b,
            (Byte(a), Byte(b)) => a == b,
            (Char(a), Char(b)) => a == b,
            (Short(a), Short(b)) => a == b,
            (Int(a), Int(b)) => a == b,
            (Long(a), Long(b)) => a == b,
            (Float(a), Float(b)) => a.to_bits() == b.to_bits(),
            (Double(a), Double(b)) => a.to_bits() == b.to_bits(),
            (Object(a), Object(b)) => match (a, b) {
                (None, None) => true,
                (Some(a), Some(b)) => Rc::ptr_eq(a, b),
                _ => false,
            },
            _ => false,
        }
    }
}

/// A primitive array: element type and little-endian element bytes.
#[derive(Debug, Clone, PartialEq)]
pub struct PrimArray {
    pub ty: JType,
    pub data: Vec<u8>,
}

impl PrimArray {
    pub fn len(&self) -> usize {
        self.data.len() / self.ty.size()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Element `i` as a value.
    pub fn get(&self, i: usize) -> Option<JValue> {
        let n = self.ty.size();
        let b = self.data.get(i * n..i * n + n)?;
        let mut w = [0u8; 8];
        w[..n].copy_from_slice(b);
        let v = u64::from_le_bytes(w);
        Some(match self.ty {
            JType::Boolean => JValue::Boolean(v != 0),
            JType::Byte => JValue::Byte(v as i8),
            JType::Char => JValue::Char(v as u16),
            JType::Short => JValue::Short(v as i16),
            JType::Int => JValue::Int(v as i32),
            JType::Long => JValue::Long(v as i64),
            JType::Float => JValue::Float(f32::from_bits(v as u32)),
            JType::Double => JValue::Double(f64::from_bits(v)),
            _ => return None,
        })
    }

    /// Set element `i`.
    pub fn set(&mut self, i: usize, v: &JValue) -> bool {
        let n = self.ty.size();
        let bits = match v.coerce(&self.ty) {
            JValue::Float(f) => f.to_bits() as u64,
            JValue::Double(d) => d.to_bits(),
            v => v.as_i64() as u64,
        };
        match self.data.get_mut(i * n..i * n + n) {
            Some(slot) => {
                slot.copy_from_slice(&bits.to_le_bytes()[..n]);
                true
            }
            None => false,
        }
    }
}

/// What an object is.
pub enum ObjKind {
    /// An ordinary instance. Fields set through JNI are stored here; host
    /// code can attach any value to stand for the Java object.
    Instance {
        fields: RefCell<HashMap<(String, String), JValue>>,
        value: RefCell<Option<Rc<dyn Any>>>,
    },
    /// A `java.lang.String`, stored as UTF-16 like Java does.
    String(Vec<u16>),
    /// A `java.lang.Class`.
    Class(String),
    PrimArray(RefCell<PrimArray>),
    ObjArray(RefCell<Vec<Option<Obj>>>),
    /// A direct `java.nio.ByteBuffer`.
    DirectBuffer {
        addr: u64,
        capacity: i64,
    },
    /// A `java.lang.reflect.Method` or `Field`, wrapping its ID.
    Member {
        id: u64,
        is_field: bool,
        is_static: bool,
    },
}

/// A Java object. Identity is the `Rc` pointer.
pub struct ObjData {
    /// Internal name of the object's class (`java/lang/String`, `[I`).
    pub class: String,
    pub kind: ObjKind,
}

pub type Obj = Rc<ObjData>;

impl ObjData {
    pub fn new(class: impl Into<String>, kind: ObjKind) -> Obj {
        Rc::new(ObjData {
            class: class.into(),
            kind,
        })
    }

    /// A plain instance of `class`.
    pub fn instance(class: impl Into<String>) -> Obj {
        Self::new(
            class,
            ObjKind::Instance {
                fields: RefCell::new(HashMap::new()),
                value: RefCell::new(None),
            },
        )
    }

    /// A plain instance carrying a host value.
    pub fn with_value(class: impl Into<String>, value: Rc<dyn Any>) -> Obj {
        Self::new(
            class,
            ObjKind::Instance {
                fields: RefCell::new(HashMap::new()),
                value: RefCell::new(Some(value)),
            },
        )
    }

    pub fn string(s: &str) -> Obj {
        Self::new(
            "java/lang/String",
            ObjKind::String(s.encode_utf16().collect()),
        )
    }

    /// The string contents, if this is a `String`.
    pub fn as_string(&self) -> Option<String> {
        match &self.kind {
            ObjKind::String(u) => Some(String::from_utf16_lossy(u)),
            _ => None,
        }
    }

    /// The host value attached to an instance.
    pub fn value(&self) -> Option<Rc<dyn Any>> {
        match &self.kind {
            ObjKind::Instance { value, .. } => value.borrow().clone(),
            _ => None,
        }
    }

    /// The host value, downcast.
    pub fn value_as<T: 'static>(&self) -> Option<Rc<T>> {
        self.value().and_then(|v| v.downcast::<T>().ok())
    }

    /// Read a field stored on an instance.
    pub fn field(&self, name: &str, sig: &str) -> Option<JValue> {
        match &self.kind {
            ObjKind::Instance { fields, .. } => fields
                .borrow()
                .get(&(name.to_string(), sig.to_string()))
                .cloned(),
            _ => None,
        }
    }

    /// Store a field on an instance. Returns false for other kinds of objects.
    pub fn set_field(&self, name: &str, sig: &str, v: JValue) -> bool {
        match &self.kind {
            ObjKind::Instance { fields, .. } => {
                fields
                    .borrow_mut()
                    .insert((name.to_string(), sig.to_string()), v);
                true
            }
            _ => false,
        }
    }

    /// The elements of a primitive array, as bytes.
    pub fn array_bytes(&self) -> Option<Vec<u8>> {
        match &self.kind {
            ObjKind::PrimArray(a) => Some(a.borrow().data.clone()),
            _ => None,
        }
    }

    /// Length of an array.
    pub fn array_len(&self) -> Option<usize> {
        match &self.kind {
            ObjKind::PrimArray(a) => Some(a.borrow().len()),
            ObjKind::ObjArray(a) => Some(a.borrow().len()),
            _ => None,
        }
    }
}

impl fmt::Debug for ObjData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            ObjKind::String(_) => write!(f, "{:?}", self.as_string().unwrap_or_default()),
            ObjKind::Class(n) => write!(f, "class {n}"),
            ObjKind::PrimArray(a) => write!(f, "{}[{}]", self.class, a.borrow().len()),
            ObjKind::ObjArray(a) => write!(f, "{}[{}]", self.class, a.borrow().len()),
            _ => write!(
                f,
                "{}@{:x}",
                self.class,
                self as *const _ as usize & 0xffffff
            ),
        }
    }
}
