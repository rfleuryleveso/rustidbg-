//! A fake Java VM for native Android code.
//!
//! [`Vm`] builds a complete `JNIEnv` (all 233 slots of `JNINativeInterface`)
//! and `JavaVM` (all 8 slots of `JNIInvokeInterface`) in guest memory. Each
//! slot is a host callback. Java-side behaviour comes from [`Jvm`]
//! implementations, with [`BuiltinJvm`] covering common `java.lang` classes.
//!
//! ```ignore
//! let vm = Vm::new(&mut emu)?;
//! vm.add_jvm(Rc::new(MyApp));
//! let version = vm.call_jni_onload(&mut emu, jni_onload_addr)?;
//! let r = vm.call_static(&mut emu, "com/example/Native", "sign", "(Ljava/lang/String;)Ljava/lang/String;",
//!                        &[JValue::Object(Some(vm.new_string("data")))])?;
//! ```
//!
//! Argument passing follows the procedure call standard on both ABIs,
//! including `float`, `double` and `jlong` in `...`, `va_list` and `jvalue[]`.

mod env;
pub mod heap;
mod invoke;
pub mod jvm;
pub mod refs;
pub mod sig;
pub mod value;

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use rustidbg_core::{Arg, Emulator, Error, Result};

pub use env::{slot_names, JNI_SLOTS};
pub use invoke::INVOKE_SLOTS;
pub use jvm::{BuiltinJvm, FieldAccess, JniError, JniResult, Jvm, MethodCall};
pub use sig::JType;
pub use value::{JValue, Obj, ObjData, ObjKind, PrimArray};

use heap::GuestHeap;
use refs::Refs;

pub const JNI_VERSION_1_1: i32 = 0x0001_0001;
pub const JNI_VERSION_1_2: i32 = 0x0001_0002;
pub const JNI_VERSION_1_4: i32 = 0x0001_0004;
pub const JNI_VERSION_1_6: i32 = 0x0001_0006;

/// Base of `jmethodID` values (opaque, never dereferenced by correct code).
const METHOD_ID_BASE: u64 = 0x5a00_0000;
/// Base of `jfieldID` values.
const FIELD_ID_BASE: u64 = 0x5b00_0000;

/// Receives one line per traced call (see `set_tracer`).
pub type Tracer = Box<dyn FnMut(&str)>;

/// A method or field: what a `jmethodID` or `jfieldID` stands for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Member {
    pub class: String,
    pub name: String,
    pub sig: String,
    pub is_static: bool,
}

#[derive(Default)]
struct State {
    refs: Refs,
    heap: GuestHeap,
    classes: HashMap<String, Obj>,
    statics: HashMap<(String, String, String), JValue>,
    methods: Vec<Member>,
    method_ids: HashMap<Member, u64>,
    fields: Vec<Member>,
    field_ids: HashMap<Member, u64>,
    natives: HashMap<(String, String, String), u64>,
    pending: Option<Obj>,
    /// Guest copies handed out by `Get*Chars`/`Get*ArrayElements`: address -> source.
    pins: HashMap<u64, Obj>,
    monitors: i64,
}

type SymbolResolver = Rc<dyn Fn(&mut Emulator, &str) -> Option<u64>>;
type ThreadResolver = Rc<dyn Fn() -> u32>;

/// The fake Java VM.
pub struct Vm {
    state: RefCell<State>,
    jvms: RefCell<Vec<Rc<dyn Jvm>>>,
    env: Cell<u64>,
    java_vm: Cell<u64>,
    stats: RefCell<Vec<u64>>,
    invoke_stats: RefCell<Vec<u64>>,
    strict: Cell<bool>,
    resolver: RefCell<Option<SymbolResolver>>,
    /// Current guest thread id, when the VM knows about threads.
    thread: RefCell<Option<ThreadResolver>>,
    /// `JNIEnv` of each attached thread.
    envs: RefCell<std::collections::BTreeMap<u32, u64>>,
    /// Receives one line per `JNIEnv` call when set.
    tracer: RefCell<Option<Tracer>>,
}

impl Vm {
    /// Create the VM and build `JNIEnv` and `JavaVM` in guest memory.
    pub fn new(emu: &mut Emulator) -> Result<Rc<Vm>> {
        let vm = Rc::new(Vm {
            state: RefCell::new(State::default()),
            jvms: RefCell::new(vec![Rc::new(BuiltinJvm)]),
            env: Cell::new(0),
            java_vm: Cell::new(0),
            stats: RefCell::new(vec![0; JNI_SLOTS]),
            invoke_stats: RefCell::new(vec![0; INVOKE_SLOTS]),
            strict: Cell::new(true),
            resolver: RefCell::new(None),
            thread: RefCell::new(None),
            envs: RefCell::new(std::collections::BTreeMap::new()),
            tracer: RefCell::new(None),
        });
        env::install(&vm, emu)?;
        invoke::install(&vm, emu)?;
        Ok(vm)
    }

    /// Put a [`Jvm`] in front of the ones already registered.
    pub fn add_jvm(&self, jvm: Rc<dyn Jvm>) {
        self.jvms.borrow_mut().insert(0, jvm);
    }

    /// Strict mode (the default): a Java method or field no [`Jvm`] handles
    /// stops emulation with an error naming it. Otherwise the VM throws
    /// `NoSuchMethodError` or `NoSuchFieldError` in the guest.
    pub fn set_strict(&self, strict: bool) {
        self.strict.set(strict);
    }

    pub fn strict(&self) -> bool {
        self.strict.get()
    }

    /// How native method symbols are looked up (`Java_...`), usually through the linker.
    pub fn set_symbol_resolver(&self, f: impl Fn(&mut Emulator, &str) -> Option<u64> + 'static) {
        *self.resolver.borrow_mut() = Some(Rc::new(f));
    }

    /// Guest address of the `JNIEnv`.
    pub fn env(&self) -> u64 {
        self.env.get()
    }

    /// Tell the VM how to find the current guest thread. The thread current
    /// now is attached with [`env`](Self::env); other threads must call
    /// `AttachCurrentThread`, which gives each its own `JNIEnv`, and `GetEnv`
    /// on a thread that is not attached returns `JNI_EDETACHED`.
    ///
    /// Each thread has its own local references, as in ART.
    pub fn set_thread_resolver(&self, f: impl Fn() -> u32 + 'static) {
        let main = f();
        let old = self.current_tid();
        self.state.borrow_mut().refs.rename_thread(old, main);
        *self.thread.borrow_mut() = Some(Rc::new(f));
        let mut envs = self.envs.borrow_mut();
        envs.clear();
        envs.insert(main, self.env.get());
    }

    /// The current thread's `JNIEnv`, or `None` if it is not attached.
    pub fn current_env(&self) -> Option<u64> {
        let resolver = self.thread.borrow().clone();
        match resolver {
            None => Some(self.env.get()),
            Some(f) => self.envs.borrow().get(&f()).copied(),
        }
    }

    /// Attach the current thread, creating its `JNIEnv` if needed.
    pub(crate) fn attach_current(&self, emu: &mut Emulator) -> Result<u64> {
        if let Some(env) = self.current_env() {
            return Ok(env);
        }
        let tid = (self.thread.borrow().as_ref().unwrap())();
        let w = emu.ptr_size();
        let env = self.state.borrow_mut().heap.alloc(emu, w)?;
        let table = emu.read_ptr(self.env.get())?;
        emu.write_ptr(env, table)?;
        self.envs.borrow_mut().insert(tid, env);
        log::debug!("thread {tid} attached with JNIEnv {env:#x}");
        Ok(env)
    }

    /// Detach the current thread. The thread that created the VM stays attached.
    pub(crate) fn detach_current(&self) -> bool {
        let Some(f) = self.thread.borrow().clone() else {
            return true;
        };
        let tid = f();
        let mut envs = self.envs.borrow_mut();
        match envs.get(&tid) {
            Some(&e) if e == self.env.get() => true,
            Some(_) => {
                envs.remove(&tid);
                drop(envs);
                self.state.borrow_mut().refs.drop_thread(tid);
                true
            }
            None => false,
        }
    }

    /// Thread ids attached to the VM.
    pub fn attached_threads(&self) -> Vec<u32> {
        self.envs.borrow().keys().copied().collect()
    }

    /// Guest address of the `JavaVM`.
    pub fn java_vm(&self) -> u64 {
        self.java_vm.get()
    }

    // ------------------------------------------------------------- objects

    /// The `java.lang.Class` object of `name` (internal form, `a/b/C`).
    pub fn class(&self, name: &str) -> Obj {
        let name = name.replace('.', "/");
        self.state
            .borrow_mut()
            .classes
            .entry(name.clone())
            .or_insert_with(|| ObjData::new("java/lang/Class", ObjKind::Class(name)))
            .clone()
    }

    pub fn new_string(&self, s: &str) -> Obj {
        ObjData::string(s)
    }

    pub fn new_byte_array(&self, b: &[u8]) -> Obj {
        self.new_prim_array(JType::Byte, b.to_vec())
    }

    /// A primitive array from little-endian element bytes.
    pub fn new_prim_array(&self, ty: JType, data: Vec<u8>) -> Obj {
        let class = format!("[{}", ty.code());
        ObjData::new(
            class,
            ObjKind::PrimArray(RefCell::new(PrimArray { ty, data })),
        )
    }

    pub fn new_int_array(&self, v: &[i32]) -> Obj {
        self.new_prim_array(JType::Int, v.iter().flat_map(|x| x.to_le_bytes()).collect())
    }

    /// An object array with element class `elem` (internal name).
    pub fn new_object_array(&self, elem: &str, items: Vec<Option<Obj>>) -> Obj {
        let class = if elem.starts_with('[') {
            format!("[{elem}")
        } else {
            format!("[L{elem};")
        };
        ObjData::new(class, ObjKind::ObjArray(RefCell::new(items)))
    }

    /// A boxed primitive (`java.lang.Integer` for `JValue::Int`, ...).
    pub fn boxed(&self, v: &JValue) -> Obj {
        let (class, code) = match v {
            JValue::Boolean(_) => ("java/lang/Boolean", "Z"),
            JValue::Byte(_) => ("java/lang/Byte", "B"),
            JValue::Char(_) => ("java/lang/Character", "C"),
            JValue::Short(_) => ("java/lang/Short", "S"),
            JValue::Long(_) => ("java/lang/Long", "J"),
            JValue::Float(_) => ("java/lang/Float", "F"),
            JValue::Double(_) => ("java/lang/Double", "D"),
            _ => ("java/lang/Integer", "I"),
        };
        let o = ObjData::instance(class);
        o.set_field("value", code, v.clone());
        o
    }

    /// A throwable of `class` with a message.
    pub fn exception(&self, class: &str, msg: &str) -> Obj {
        let o = ObjData::instance(class.replace('.', "/"));
        o.set_field(
            "detailMessage",
            "Ljava/lang/String;",
            JValue::Object(Some(self.new_string(msg))),
        );
        o
    }

    /// The message of a throwable created by [`exception`](Self::exception) or `ThrowNew`.
    pub fn exception_message(o: &Obj) -> Option<String> {
        o.field("detailMessage", "Ljava/lang/String;")?
            .as_obj()?
            .as_string()
    }

    /// Make `o` the pending exception.
    pub fn throw(&self, o: Obj) {
        self.state.borrow_mut().pending = Some(o);
    }

    pub fn pending_exception(&self) -> Option<Obj> {
        self.state.borrow().pending.clone()
    }

    pub fn take_exception(&self) -> Option<Obj> {
        self.state.borrow_mut().pending.take()
    }

    /// A static field value set by native code or by the host.
    pub fn static_field(&self, class: &str, name: &str, sig: &str) -> Option<JValue> {
        self.state
            .borrow()
            .statics
            .get(&(class.to_string(), name.to_string(), sig.to_string()))
            .cloned()
    }

    pub fn set_static_field(&self, class: &str, name: &str, sig: &str, v: JValue) {
        self.state
            .borrow_mut()
            .statics
            .insert((class.to_string(), name.to_string(), sig.to_string()), v);
    }

    // -------------------------------------------------------- references

    /// The guest thread running now (0 without a thread resolver).
    fn current_tid(&self) -> u32 {
        let f = self.thread.borrow().clone();
        f.map_or(0, |f| f())
    }

    /// The reference tables, with the current thread's locals selected.
    pub(crate) fn refs(&self) -> std::cell::RefMut<'_, Refs> {
        let tid = self.current_tid();
        let mut r = std::cell::RefMut::map(self.state.borrow_mut(), |s| &mut s.refs);
        r.set_thread(tid);
        r
    }

    /// The object behind a guest reference.
    pub fn deref(&self, r: u64) -> Result<Option<Obj>> {
        self.refs().get(r).map_err(|e| Error::Callback {
            name: "jni".into(),
            msg: e.to_string(),
        })
    }

    /// Create a local reference in the current thread's current frame.
    pub fn new_local(&self, o: Option<Obj>) -> u64 {
        self.refs().new_local(o)
    }

    /// Create a global reference (it lives until `DeleteGlobalRef`).
    pub fn new_global(&self, o: Option<Obj>) -> u64 {
        self.refs().new_global(o)
    }

    pub fn push_local_frame(&self) {
        self.refs().push_frame();
    }

    pub fn pop_local_frame(&self) {
        self.refs().pop_frame();
    }

    /// Number of live local references in the current thread's frame.
    pub fn local_ref_count(&self) -> usize {
        self.refs().local_count()
    }

    /// Number of live guest buffers handed out by `Get*Chars`/`Get*Elements`.
    pub fn live_buffers(&self) -> usize {
        self.state.borrow().pins.len()
    }

    // ------------------------------------------------------------- members

    /// The `jmethodID` for a method.
    pub fn method_id(&self, m: Member) -> u64 {
        let mut st = self.state.borrow_mut();
        if let Some(&id) = st.method_ids.get(&m) {
            return id;
        }
        let id = METHOD_ID_BASE + 8 * st.methods.len() as u64;
        st.methods.push(m.clone());
        st.method_ids.insert(m, id);
        id
    }

    /// The `jfieldID` for a field.
    pub fn field_id(&self, m: Member) -> u64 {
        let mut st = self.state.borrow_mut();
        if let Some(&id) = st.field_ids.get(&m) {
            return id;
        }
        let id = FIELD_ID_BASE + 8 * st.fields.len() as u64;
        st.fields.push(m.clone());
        st.field_ids.insert(m, id);
        id
    }

    pub fn method(&self, id: u64) -> Option<Member> {
        let i = id.checked_sub(METHOD_ID_BASE)?;
        (i % 8 == 0).then(|| self.state.borrow().methods.get((i / 8) as usize).cloned())?
    }

    pub fn field(&self, id: u64) -> Option<Member> {
        let i = id.checked_sub(FIELD_ID_BASE)?;
        (i % 8 == 0).then(|| self.state.borrow().fields.get((i / 8) as usize).cloned())?
    }

    fn jvms(&self) -> Vec<Rc<dyn Jvm>> {
        self.jvms.borrow().clone()
    }

    /// Superclass of `name`, asking the [`Jvm`]s.
    pub fn superclass(&self, name: &str) -> Option<String> {
        if name == "java/lang/Object" {
            return None;
        }
        if name.starts_with('[') {
            return Some("java/lang/Object".into());
        }
        self.jvms()
            .iter()
            .find_map(|j| j.superclass(name))
            .or_else(|| Some("java/lang/Object".into()))
    }

    /// Whether `class` is `target` or one of its subclasses (arrays by element type).
    pub fn is_subclass(&self, class: &str, target: &str) -> bool {
        if target == "java/lang/Object" {
            return true;
        }
        if let (Some(a), Some(b)) = (class.strip_prefix('['), target.strip_prefix('[')) {
            let strip = |s: &str| {
                s.strip_prefix('L')
                    .and_then(|s| s.strip_suffix(';'))
                    .map(str::to_string)
            };
            return match (strip(a), strip(b)) {
                (Some(a), Some(b)) => self.is_subclass(&a, &b),
                _ => a == b,
            };
        }
        let mut cur = Some(class.to_string());
        let mut hops = 0;
        while let Some(c) = cur {
            if c == target {
                return true;
            }
            hops += 1;
            if hops > 64 {
                break;
            }
            cur = self.superclass(&c);
        }
        false
    }

    // ------------------------------------------------------------- natives

    /// Register a native method implementation, like `RegisterNatives`.
    pub fn register_native(&self, class: &str, name: &str, sig: &str, addr: u64) {
        self.state
            .borrow_mut()
            .natives
            .insert((class.to_string(), name.to_string(), sig.to_string()), addr);
    }

    /// Registered natives: `((class, name, sig), address)`.
    pub fn natives(&self) -> Vec<((String, String, String), u64)> {
        let mut v: Vec<_> = self
            .state
            .borrow()
            .natives
            .iter()
            .map(|(k, &a)| (k.clone(), a))
            .collect();
        v.sort();
        v
    }

    /// Address of a native method: registered with `RegisterNatives`, or
    /// exported as `Java_<class>_<name>` (or the overloaded long form).
    pub fn find_native(
        &self,
        emu: &mut Emulator,
        class: &str,
        name: &str,
        sig: &str,
    ) -> Option<u64> {
        let key = (class.to_string(), name.to_string(), sig.to_string());
        if let Some(&a) = self.state.borrow().natives.get(&key) {
            return Some(a);
        }
        let resolver = self.resolver.borrow().clone()?;
        let (short, long) = sig::native_symbols(class, name, sig);
        resolver(emu, &long).or_else(|| resolver(emu, &short))
    }

    /// Call a static native method with host values.
    pub fn call_static(
        &self,
        emu: &mut Emulator,
        class: &str,
        name: &str,
        sig: &str,
        args: &[JValue],
    ) -> JniResult<JValue> {
        let addr = self.find_native(emu, class, name, sig).ok_or_else(|| {
            JniError::Other(format!("native method {class}->{name}{sig} not found"))
        })?;
        let class_obj = self.class(class);
        let r = self.call_native_at(emu, addr, sig, Some(class_obj), args);
        self.host_result(r)
    }

    /// Call an instance native method with host values. The method is looked
    /// up on `class` (normally the class of `this`).
    pub fn call_instance(
        &self,
        emu: &mut Emulator,
        this: &Obj,
        class: &str,
        name: &str,
        sig: &str,
        args: &[JValue],
    ) -> JniResult<JValue> {
        let addr = self.find_native(emu, class, name, sig).ok_or_else(|| {
            JniError::Other(format!("native method {class}->{name}{sig} not found"))
        })?;
        let r = self.call_native_at(emu, addr, sig, Some(this.clone()), args);
        self.host_result(r)
    }

    /// Call `JNI_OnLoad(JavaVM*, void*)` at `addr` and return the version it reports.
    pub fn call_jni_onload(&self, emu: &mut Emulator, addr: u64) -> JniResult<i32> {
        self.push_local_frame();
        let r = emu.call_args(addr, &[Arg::Int(self.java_vm()), Arg::Int(0)]);
        self.pop_local_frame();
        let r = r?.int() as u32 as i32;
        self.host_result(Ok(JValue::Int(r))).map(|v| v.as_int())
    }

    /// Turn a pending exception into an error for host callers.
    fn host_result(&self, r: JniResult<JValue>) -> JniResult<JValue> {
        let v = r?;
        match self.take_exception() {
            Some(e) => Err(JniError::Exception(e)),
            None => Ok(v),
        }
    }

    /// Call a native function: `(JNIEnv*, this_or_class, args...)` in a new local frame.
    pub(crate) fn call_native_at(
        &self,
        emu: &mut Emulator,
        addr: u64,
        sig: &str,
        recv: Option<Obj>,
        args: &[JValue],
    ) -> JniResult<JValue> {
        let (params, ret) = sig::parse_method(sig)
            .ok_or_else(|| JniError::Other(format!("bad method descriptor {sig}")))?;
        if params.len() != args.len() {
            return Err(JniError::Other(format!(
                "{sig} takes {} arguments, {} given",
                params.len(),
                args.len()
            )));
        }
        self.push_local_frame();
        let mut a = vec![Arg::Int(self.env()), Arg::Int(self.new_local(recv))];
        for (t, v) in params.iter().zip(args) {
            a.push(match t {
                JType::Long => Arg::Long(v.as_i64() as u64),
                JType::Float => Arg::Float(v.as_f64() as f32),
                JType::Double => Arg::Double(v.as_f64()),
                JType::Object(_) => Arg::Int(self.new_local(v.as_obj().cloned())),
                t => Arg::Int(v.coerce(t).as_i64() as u64),
            });
        }
        let r = emu.call_args(addr, &a);
        let out = r.map_err(JniError::Emu).and_then(|r| {
            Ok(match ret {
                JType::Void => JValue::Void,
                JType::Long => JValue::Long(r.long() as i64),
                JType::Float => JValue::Float(r.float()),
                JType::Double => JValue::Double(r.double()),
                JType::Object(_) => JValue::Object(self.deref(r.int())?),
                ref t => JValue::Long(r.int() as u32 as i32 as i64).coerce(t),
            })
        });
        self.pop_local_frame();
        out
    }

    // ------------------------------------------------ Java-side dispatch

    /// Run a Java method for native code: a registered native, else each [`Jvm`].
    pub fn invoke(
        &self,
        emu: &mut Emulator,
        m: &Member,
        this: Option<&Obj>,
        args: &[JValue],
    ) -> JniResult<JValue> {
        let runtime = this.map(|o| o.class.clone());
        for class in runtime.iter().chain(std::iter::once(&m.class)) {
            let key = (class.clone(), m.name.clone(), m.sig.clone());
            let native = self.state.borrow().natives.get(&key).copied();
            if let Some(addr) = native {
                let recv = this.cloned().or_else(|| Some(self.class(&m.class)));
                return self.call_native_at(emu, addr, &m.sig, recv, args);
            }
        }
        let call = MethodCall {
            class: &m.class,
            name: &m.name,
            sig: &m.sig,
            this,
            args,
            is_static: m.is_static,
        };
        for j in self.jvms() {
            match j.call_method(self, emu, &call) {
                Err(JniError::NoSuchMethod(_)) => continue,
                r => return r,
            }
        }
        Err(JniError::NoSuchMethod(call.signature()))
    }

    /// `NewObject`: ask each [`Jvm`], else create a plain instance and offer it the constructor.
    pub fn construct(&self, emu: &mut Emulator, m: &Member, args: &[JValue]) -> JniResult<Obj> {
        let call = MethodCall {
            class: &m.class,
            name: "<init>",
            sig: &m.sig,
            this: None,
            args,
            is_static: false,
        };
        for j in self.jvms() {
            if let Some(o) = j.new_object(self, emu, &call)? {
                return Ok(o);
            }
        }
        let o = ObjData::instance(m.class.clone());
        let init = Member {
            name: "<init>".into(),
            ..m.clone()
        };
        match self.invoke(emu, &init, Some(&o), args) {
            Ok(_) | Err(JniError::NoSuchMethod(_)) => Ok(o),
            Err(e) => Err(e),
        }
    }

    /// Read a field for native code.
    pub fn get_field(
        &self,
        emu: &mut Emulator,
        f: &Member,
        this: Option<&Obj>,
    ) -> JniResult<JValue> {
        let acc = FieldAccess {
            class: &f.class,
            name: &f.name,
            sig: &f.sig,
            this,
            is_static: f.is_static,
        };
        for j in self.jvms() {
            if let Some(v) = j.get_field(self, emu, &acc)? {
                return Ok(v);
            }
        }
        let stored = match this {
            Some(o) => o.field(&f.name, &f.sig),
            None => self.static_field(&f.class, &f.name, &f.sig),
        };
        if let Some(v) = stored {
            return Ok(v);
        }
        if self.strict() {
            return Err(JniError::NoSuchField(acc.signature()));
        }
        Ok(sig::parse_field(&f.sig)
            .map(|t| JValue::zero(&t))
            .unwrap_or_default())
    }

    /// Write a field for native code.
    pub fn set_field(
        &self,
        emu: &mut Emulator,
        f: &Member,
        this: Option<&Obj>,
        v: JValue,
    ) -> JniResult<()> {
        let acc = FieldAccess {
            class: &f.class,
            name: &f.name,
            sig: &f.sig,
            this,
            is_static: f.is_static,
        };
        for j in self.jvms() {
            if j.set_field(self, emu, &acc, &v)? {
                return Ok(());
            }
        }
        match this {
            Some(o) => {
                if !o.set_field(&f.name, &f.sig, v) {
                    return Err(JniError::Other(format!(
                        "cannot set field {} on {o:?}",
                        acc.signature()
                    )));
                }
            }
            None => self.set_static_field(&f.class, &f.name, &f.sig, v),
        }
        Ok(())
    }

    // ------------------------------------------------------------- stats

    /// Calls per `JNIEnv` slot, by name (reserved slots excluded).
    pub fn slot_stats(&self) -> Vec<(String, u64)> {
        let stats = self.stats.borrow();
        slot_names()
            .iter()
            .enumerate()
            .skip(4)
            .map(|(i, n)| (n.clone(), stats[i]))
            .collect()
    }

    /// Calls per `JavaVM` slot, by name (reserved slots excluded).
    pub fn invoke_stats(&self) -> Vec<(String, u64)> {
        let stats = self.invoke_stats.borrow();
        invoke::NAMES
            .iter()
            .enumerate()
            .skip(3)
            .map(|(i, n)| (n.to_string(), stats[i]))
            .collect()
    }

    /// Trace every `JNIEnv` call: `JNIEnv->Name(args) = result`, with IDs
    /// and references shown as the members and objects they stand for.
    pub fn set_tracer(&self, f: Option<Tracer>) {
        *self.tracer.borrow_mut() = f;
    }

    pub(crate) fn tracing(&self) -> bool {
        self.tracer.borrow().is_some()
    }

    pub(crate) fn trace(&self, line: &str) {
        if let Some(f) = self.tracer.borrow_mut().as_mut() {
            f(line);
        }
    }

    /// A raw argument as the VM sees it: a member ID, an object reference,
    /// or a number.
    pub(crate) fn describe_arg(&self, v: u64) -> String {
        if let Some(m) = self.method(v).or_else(|| self.field(v)) {
            return format!("{}.{}{}", m.class, m.name, m.sig);
        }
        if v != 0 && v & 3 != 0 && v < 1 << 32 {
            let o = self.state.try_borrow_mut().ok().and_then(|mut st| {
                let tid = self
                    .thread
                    .try_borrow()
                    .ok()
                    .and_then(|f| f.as_ref().map(|f| f()));
                st.refs.set_thread(tid.unwrap_or(0));
                st.refs.get(v).ok().flatten()
            });
            if let Some(o) = o {
                return match o.as_string() {
                    Some(s) => format!("{v:#x} {s:?}"),
                    None => format!("{v:#x} <{}>", o.class),
                };
            }
        }
        format!("{v:#x}")
    }

    /// Number of `MonitorEnter` minus `MonitorExit` calls.
    pub fn monitor_depth(&self) -> i64 {
        self.state.borrow().monitors
    }
}

impl Drop for Vm {
    /// With `RUSTIDBG_TRACE_DIR` set, write the slot counters there for
    /// `cargo xtask coverage`: lines `env|vm name calls`.
    fn drop(&mut self) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let Some(dir) = std::env::var_os("RUSTIDBG_TRACE_DIR") else {
            return;
        };
        let mut out = String::new();
        for (n, c) in self.slot_stats() {
            out += &format!("env\t{n}\t{c}\n");
        }
        for (n, c) in self.invoke_stats() {
            out += &format!("vm\t{n}\t{c}\n");
        }
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let _ = std::fs::create_dir_all(&dir);
        let path =
            std::path::PathBuf::from(dir).join(format!("jni-{}-{n}.tsv", std::process::id()));
        let _ = std::fs::write(path, out);
    }
}
