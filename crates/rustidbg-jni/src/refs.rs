//! Indirect reference tables, as in ART.
//!
//! A guest `jobject` is `(index << 2) | kind`: kind 1 for local, 2 for global
//! and 3 for weak global references. Index 0 is never used, so no reference is
//! NULL and stale references are recognised.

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
}

/// Local, global and weak global references.
pub struct Refs {
    /// Local references; index 0 is a placeholder.
    locals: Vec<Option<Obj>>,
    /// Start index of each local frame.
    frames: Vec<usize>,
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
            locals: vec![None],
            frames: vec![1],
            globals: g,
            weaks: w,
            local_warn: 512,
        }
    }

    pub fn push_frame(&mut self) {
        self.frames.push(self.locals.len());
    }

    /// Drop the current frame. The outermost frame is never dropped.
    pub fn pop_frame(&mut self) {
        if self.frames.len() > 1 {
            let start = self.frames.pop().unwrap();
            self.locals.truncate(start);
        }
    }

    pub fn frame_depth(&self) -> usize {
        self.frames.len()
    }

    /// Number of live local references in the current frame.
    pub fn local_count(&self) -> usize {
        let start = *self.frames.last().unwrap();
        self.locals[start..].iter().filter(|o| o.is_some()).count()
    }

    pub fn new_local(&mut self, o: Option<Obj>) -> u64 {
        let Some(o) = o else { return 0 };
        self.locals.push(Some(o));
        let n = self.local_count();
        if n == self.local_warn {
            log::warn!("JNI local reference table holds {n} references: missing DeleteLocalRef?");
        }
        ((self.locals.len() as u64 - 1) << 2) | LOCAL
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
            LOCAL => self.locals.get(i).and_then(|s| s.as_ref()),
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
            LOCAL => match self.locals.get_mut(i) {
                Some(s @ Some(_)) => {
                    *s = None;
                    true
                }
                _ => false,
            },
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
