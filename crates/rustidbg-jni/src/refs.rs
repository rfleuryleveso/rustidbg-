//! Indirect reference tables, as in ART.
//!
//! A guest `jobject` is `(index << 2) | kind`: kind 1 for local, 2 for global
//! and 3 for weak global references. Index 0 is never used, so no reference is
//! NULL and stale references are recognised.
//!
//! As in ART, each thread has its own local reference table with its own
//! frames. A local reference's index carries the table it belongs to
//! (`slot << 20 | index`), so using one on another thread is an error that
//! names both threads instead of a silent wrong object.

use std::collections::BTreeMap;

use crate::value::Obj;

pub const LOCAL: u64 = 1;
pub const GLOBAL: u64 = 2;
pub const WEAK: u64 = 3;

/// `jobjectRefType`.
pub const JNI_INVALID_REF_TYPE: u64 = 0;

#[derive(Default)]
struct Table {
    slots: Vec<Option<Obj>>,
    free: Vec<usize>,
}

impl Table {
    fn add(&mut self, o: Obj) -> usize {
        if let Some(i) = self.free.pop() {
            self.slots[i] = Some(o);
            return i;
        }
        self.slots.push(Some(o));
        self.slots.len() - 1
    }

    fn get(&self, i: usize) -> Option<&Obj> {
        self.slots.get(i).and_then(|s| s.as_ref())
    }

    fn remove(&mut self, i: usize) -> bool {
        match self.slots.get_mut(i) {
            Some(s @ Some(_)) => {
                *s = None;
                self.free.push(i);
                true
            }
            _ => false,
        }
    }
}

/// Why a reference could not be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefError {
    /// Not a reference this VM created, or one that was deleted.
    Invalid(u64),
    /// A local reference of thread `owner` used on thread `current`.
    WrongThread { r: u64, owner: u32, current: u32 },
}

impl std::fmt::Display for RefError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RefError::Invalid(r) => write!(
                f,
                "invalid JNI reference {r:#x} (deleted, or from a popped local frame?)"
            ),
            RefError::WrongThread { r, owner, current } => write!(
                f,
                "JNI local reference {r:#x} of thread {owner} used on thread {current} \
                 (local references are valid only on the thread that created them)"
            ),
        }
    }
}

/// Index bits of a local reference; the bits above hold the table slot.
const LOCAL_INDEX_BITS: u32 = 20;
const MAX_LOCALS: usize = 1 << LOCAL_INDEX_BITS;

/// One thread's local references.
struct Locals {
    slot: u64,
    /// Index 0 is a placeholder.
    refs: Vec<Option<Obj>>,
    /// Start index of each local frame.
    frames: Vec<usize>,
}

impl Locals {
    fn new(slot: u64) -> Self {
        Self {
            slot,
            refs: vec![None],
            frames: vec![1],
        }
    }
}

/// Local, global and weak global references.
pub struct Refs {
    /// Local tables by thread id.
    locals: BTreeMap<u32, Locals>,
    next_slot: u64,
    current: u32,
    globals: Table,
    weaks: Table,
    /// Warn when a frame grows past this many references.
    pub local_warn: usize,
}

impl Default for Refs {
    fn default() -> Self {
        Self::new()
    }
}

impl Refs {
    pub fn new() -> Self {
        let mut g = Table::default();
        g.slots.push(None); // index 0 is never used
        let mut w = Table::default();
        w.slots.push(None);
        Self {
            locals: BTreeMap::new(),
            next_slot: 0,
            current: 0,
            globals: g,
            weaks: w,
            local_warn: 512,
        }
    }

    /// Select the thread whose local table later calls use.
    pub fn set_thread(&mut self, tid: u32) {
        self.current = tid;
    }

    pub fn thread(&self) -> u32 {
        self.current
    }

    /// Give the local table of thread `from` to thread `to` (for references
    /// made before the VM knew about threads).
    pub fn rename_thread(&mut self, from: u32, to: u32) {
        if let Some(l) = self.locals.remove(&from) {
            self.locals.insert(to, l);
        }
        if self.current == from {
            self.current = to;
        }
    }

    /// Free a thread's local references (`DetachCurrentThread`).
    pub fn drop_thread(&mut self, tid: u32) {
        self.locals.remove(&tid);
    }

    fn cur(&mut self) -> &mut Locals {
        let next = &mut self.next_slot;
        self.locals.entry(self.current).or_insert_with(|| {
            *next += 1;
            Locals::new(*next - 1)
        })
    }

    pub fn push_frame(&mut self) {
        let l = self.cur();
        l.frames.push(l.refs.len());
    }

    /// Drop the current frame. The outermost frame is never dropped.
    pub fn pop_frame(&mut self) {
        let l = self.cur();
        if l.frames.len() > 1 {
            let start = l.frames.pop().unwrap();
            l.refs.truncate(start);
        }
    }

    pub fn frame_depth(&self) -> usize {
        self.locals.get(&self.current).map_or(1, |l| l.frames.len())
    }

    /// Number of live local references in the current frame.
    pub fn local_count(&self) -> usize {
        self.locals.get(&self.current).map_or(0, |l| {
            let start = *l.frames.last().unwrap();
            l.refs[start..].iter().filter(|o| o.is_some()).count()
        })
    }

    pub fn new_local(&mut self, o: Option<Obj>) -> u64 {
        let Some(o) = o else { return 0 };
        let l = self.cur();
        if l.refs.len() >= MAX_LOCALS {
            // ART aborts here; keep going with a reference that will not resolve.
            log::error!("JNI local reference table overflow ({MAX_LOCALS} entries)");
            return (((l.slot << LOCAL_INDEX_BITS) | (MAX_LOCALS as u64 - 1)) << 2) | LOCAL;
        }
        l.refs.push(Some(o));
        let r = (((l.slot << LOCAL_INDEX_BITS) | (l.refs.len() as u64 - 1)) << 2) | LOCAL;
        let n = self.local_count();
        if n == self.local_warn {
            log::warn!("JNI local reference table holds {n} references: missing DeleteLocalRef?");
        }
        r
    }

    /// The table a local reference points into, checking its thread.
    fn local_slot(&self, r: u64) -> Result<(&Locals, usize), RefError> {
        let i = (r >> 2) as usize & (MAX_LOCALS - 1);
        let slot = r >> (2 + LOCAL_INDEX_BITS);
        let (&tid, l) = self
            .locals
            .iter()
            .find(|(_, l)| l.slot == slot)
            .ok_or(RefError::Invalid(r))?;
        if tid != self.current {
            return Err(RefError::WrongThread {
                r,
                owner: tid,
                current: self.current,
            });
        }
        Ok((l, i))
    }

    pub fn new_global(&mut self, o: Option<Obj>) -> u64 {
        match o {
            Some(o) => ((self.globals.add(o) as u64) << 2) | GLOBAL,
            None => 0,
        }
    }

    pub fn new_weak(&mut self, o: Option<Obj>) -> u64 {
        match o {
            Some(o) => ((self.weaks.add(o) as u64) << 2) | WEAK,
            None => 0,
        }
    }

    /// The object behind a reference. NULL is `Ok(None)`.
    pub fn get(&self, r: u64) -> Result<Option<Obj>, RefError> {
        if r == 0 {
            return Ok(None);
        }
        let i = (r >> 2) as usize;
        let o = match r & 3 {
            LOCAL => {
                let (l, i) = self.local_slot(r)?;
                l.refs.get(i).and_then(|s| s.as_ref())
            }
            GLOBAL => self.globals.get(i),
            WEAK => self.weaks.get(i),
            _ => None,
        };
        o.cloned().map(Some).ok_or(RefError::Invalid(r))
    }

    pub fn delete(&mut self, r: u64, kind: u64) -> bool {
        if r == 0 || r & 3 != kind {
            return false;
        }
        let i = (r >> 2) as usize;
        match kind {
            LOCAL => {
                let Ok((l, i)) = self.local_slot(r) else {
                    return false;
                };
                let slot = l.slot;
                let l = self.locals.values_mut().find(|l| l.slot == slot).unwrap();
                match l.refs.get_mut(i) {
                    Some(s @ Some(_)) => {
                        *s = None;
                        true
                    }
                    _ => false,
                }
            }
            GLOBAL => self.globals.remove(i),
            WEAK => self.weaks.remove(i),
            _ => false,
        }
    }

    /// `GetObjectRefType`.
    pub fn ref_type(&self, r: u64) -> u64 {
        match self.get(r) {
            Ok(Some(_)) => r & 3,
            _ => JNI_INVALID_REF_TYPE,
        }
    }

    /// Live global references.
    pub fn global_count(&self) -> usize {
        self.globals.slots.iter().filter(|s| s.is_some()).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value::ObjData;
    use std::rc::Rc;

    #[test]
    fn locals_follow_frames() {
        let mut r = Refs::new();
        let a = ObjData::string("a");
        let ra = r.new_local(Some(a.clone()));
        assert_eq!(ra & 3, LOCAL);
        r.push_frame();
        let rb = r.new_local(Some(ObjData::string("b")));
        assert_eq!(r.local_count(), 1);
        r.pop_frame();
        assert_eq!(r.get(rb).err(), Some(RefError::Invalid(rb)), "popped frame");
        assert!(Rc::ptr_eq(&r.get(ra).unwrap().unwrap(), &a));
        assert!(r.delete(ra, LOCAL));
        assert!(!r.delete(ra, LOCAL));
        assert!(r.get(ra).is_err());
        assert_eq!(r.new_local(None), 0);
        assert!(matches!(r.get(0), Ok(None)));
        r.pop_frame(); // the outermost frame stays
        assert_eq!(r.frame_depth(), 1);
    }

    #[test]
    fn locals_belong_to_their_thread() {
        let mut r = Refs::new();
        r.set_thread(100);
        let a = r.new_local(Some(ObjData::string("a")));
        r.set_thread(101);
        let b = r.new_local(Some(ObjData::string("b")));
        assert_ne!(a, b);
        assert_eq!(
            r.get(a).err(),
            Some(RefError::WrongThread {
                r: a,
                owner: 100,
                current: 101
            })
        );
        assert!(!r.delete(a, LOCAL), "not from this thread");
        assert!(r.get(b).is_ok());
        assert_eq!(r.local_count(), 1);
        r.set_thread(100);
        assert!(r.get(a).is_ok());
        assert_eq!(r.local_count(), 1);
        r.drop_thread(101);
        assert_eq!(r.get(b).err(), Some(RefError::Invalid(b)));
        // The reference also fits in 32 bits.
        assert!(b <= u32::MAX as u64);
    }

    #[test]
    fn globals_and_weaks() {
        let mut r = Refs::new();
        let g = r.new_global(Some(ObjData::string("g")));
        let w = r.new_weak(Some(ObjData::string("w")));
        assert_eq!((g & 3, w & 3), (GLOBAL, WEAK));
        assert_eq!(r.ref_type(g), GLOBAL);
        assert_eq!(r.ref_type(w), WEAK);
        assert!(!r.delete(g, LOCAL), "wrong kind");
        assert!(r.delete(g, GLOBAL));
        assert_eq!(r.ref_type(g), JNI_INVALID_REF_TYPE);
        let g2 = r.new_global(Some(ObjData::string("g2")));
        assert_eq!(g2, g, "slot reused");
        assert_eq!(r.global_count(), 1);
        assert_eq!(r.ref_type(0x1234_5671), JNI_INVALID_REF_TYPE);
    }
}
