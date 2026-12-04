//! Guest virtual memory bookkeeping.
//!
//! [`MemoryMap`] tracks mapped regions (address range, protection, name), the
//! way the kernel's VMA list does. It is a pure data structure. The
//! [`Emulator`](crate::Emulator) keeps it in sync with the backend.

use std::collections::BTreeMap;
use std::fmt;
use std::ops::{BitOr, BitOrAssign};

use crate::{Error, Result};

/// Guest page size. Android on ARM uses 4 KiB pages.
pub const PAGE_SIZE: u64 = 0x1000;

/// Round `v` down to a page boundary.
pub const fn page_floor(v: u64) -> u64 {
    v & !(PAGE_SIZE - 1)
}

/// Round `v` up to a page boundary. Saturates at the highest page.
pub const fn page_ceil(v: u64) -> u64 {
    match v.checked_add(PAGE_SIZE - 1) {
        Some(x) => x & !(PAGE_SIZE - 1),
        None => !(PAGE_SIZE - 1),
    }
}

/// Memory protection, bit compatible with Linux `PROT_*`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Perm(u8);

impl Perm {
    pub const NONE: Perm = Perm(0);
    pub const READ: Perm = Perm(1);
    pub const WRITE: Perm = Perm(2);
    pub const EXEC: Perm = Perm(4);
    pub const RW: Perm = Perm(3);
    pub const RX: Perm = Perm(5);
    pub const RWX: Perm = Perm(7);

    /// Build from Linux `PROT_*` bits. Unknown bits are ignored.
    pub const fn from_prot(prot: u64) -> Perm {
        Perm((prot & 7) as u8)
    }

    /// Linux `PROT_*` bits.
    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn contains(self, other: Perm) -> bool {
        self.0 & other.0 == other.0
    }
}

impl BitOr for Perm {
    type Output = Perm;
    fn bitor(self, rhs: Perm) -> Perm {
        Perm(self.0 | rhs.0)
    }
}

impl BitOrAssign for Perm {
    fn bitor_assign(&mut self, rhs: Perm) {
        self.0 |= rhs.0;
    }
}

impl fmt::Debug for Perm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for Perm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let r = if self.contains(Perm::READ) { 'r' } else { '-' };
        let w = if self.contains(Perm::WRITE) { 'w' } else { '-' };
        let x = if self.contains(Perm::EXEC) { 'x' } else { '-' };
        write!(f, "{r}{w}{x}")
    }
}

/// One mapped region, `[start, end)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Region {
    pub start: u64,
    pub end: u64,
    pub perm: Perm,
    /// Name shown in `/proc/self/maps` (a file path, `[stack]`, `[anon:...]`, or empty).
    pub name: String,
}

impl Region {
    pub fn size(&self) -> u64 {
        self.end - self.start
    }

    pub fn contains(&self, addr: u64) -> bool {
        addr >= self.start && addr < self.end
    }
}

/// The set of mapped guest regions, kept sorted and non-overlapping.
///
/// Adjacent regions are never merged, so names and boundaries stay as created.
/// This makes `/proc/self/maps` output deterministic.
#[derive(Debug, Default, Clone)]
pub struct MemoryMap {
    regions: BTreeMap<u64, Region>,
}

fn check_range(start: u64, size: u64) -> Result<u64> {
    if start % PAGE_SIZE != 0 || size % PAGE_SIZE != 0 {
        return Err(Error::InvalidArgument(format!(
            "range {start:#x}+{size:#x} is not page aligned"
        )));
    }
    if size == 0 {
        return Err(Error::InvalidArgument("zero-sized range".into()));
    }
    start
        .checked_add(size)
        .ok_or_else(|| Error::InvalidArgument(format!("range {start:#x}+{size:#x} overflows")))
}

impl MemoryMap {
    pub fn new() -> Self {
        Self::default()
    }

    /// All regions in address order.
    pub fn iter(&self) -> impl Iterator<Item = &Region> {
        self.regions.values()
    }

    /// Number of regions.
    pub fn len(&self) -> usize {
        self.regions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.regions.is_empty()
    }

    /// The region containing `addr`.
    pub fn find(&self, addr: u64) -> Option<&Region> {
        self.regions
            .range(..=addr)
            .next_back()
            .map(|(_, r)| r)
            .filter(|r| r.contains(addr))
    }

    /// Regions intersecting `[start, end)`, in order.
    fn overlapping(&self, start: u64, end: u64) -> impl Iterator<Item = &Region> {
        // The first candidate may start before `start`.
        let first = self
            .regions
            .range(..start)
            .next_back()
            .map(|(k, _)| *k)
            .unwrap_or(start);
        self.regions
            .range(first..end)
            .map(|(_, r)| r)
            .filter(move |r| r.end > start && r.start < end)
    }

    /// True if no byte of `[start, start+size)` is mapped.
    pub fn is_free(&self, start: u64, size: u64) -> bool {
        match start.checked_add(size) {
            Some(end) => self.overlapping(start, end).next().is_none(),
            None => false,
        }
    }

    /// True if every byte of `[start, start+size)` is mapped.
    pub fn is_mapped(&self, start: u64, size: u64) -> bool {
        let Some(end) = start.checked_add(size) else {
            return false;
        };
        let mut cursor = start;
        for r in self.overlapping(start, end) {
            if r.start > cursor {
                return false;
            }
            cursor = r.end;
            if cursor >= end {
                return true;
            }
        }
        cursor >= end
    }

    /// Insert a new region. Fails if any part of it is already mapped.
    pub fn insert(
        &mut self,
        start: u64,
        size: u64,
        perm: Perm,
        name: impl Into<String>,
    ) -> Result<()> {
        let end = check_range(start, size)?;
        if !self.is_free(start, size) {
            return Err(Error::Memory(format!(
                "range {start:#x}..{end:#x} overlaps an existing mapping"
            )));
        }
        self.regions.insert(
            start,
            Region {
                start,
                end,
                perm,
                name: name.into(),
            },
        );
        Ok(())
    }

    /// Split the region containing `addr` so that a region boundary falls on `addr`.
    fn split_at(&mut self, addr: u64) {
        let Some(r) = self.find(addr).cloned() else {
            return;
        };
        if r.start == addr {
            return;
        }
        let tail = Region {
            start: addr,
            end: r.end,
            perm: r.perm,
            name: r.name.clone(),
        };
        self.regions.get_mut(&r.start).unwrap().end = addr;
        self.regions.insert(addr, tail);
    }

    /// Remove `[start, start+size)` from the map, splitting regions at the edges.
    /// Unmapped holes are allowed (like `munmap`). Returns the ranges that were
    /// actually mapped and are now removed, as `(start, size)`.
    pub fn remove(&mut self, start: u64, size: u64) -> Result<Vec<(u64, u64)>> {
        let end = check_range(start, size)?;
        self.split_at(start);
        self.split_at(end);
        let keys: Vec<u64> = self.overlapping(start, end).map(|r| r.start).collect();
        Ok(keys
            .into_iter()
            .map(|k| {
                let r = self.regions.remove(&k).unwrap();
                (r.start, r.size())
            })
            .collect())
    }

    /// Change the protection of `[start, start+size)`. The whole range must be
    /// mapped (`mprotect` returns `ENOMEM` otherwise).
    pub fn protect(&mut self, start: u64, size: u64, perm: Perm) -> Result<()> {
        let end = check_range(start, size)?;
        if !self.is_mapped(start, size) {
            return Err(Error::Memory(format!(
                "mprotect of {start:#x}..{end:#x}: range not fully mapped"
            )));
        }
        self.split_at(start);
        self.split_at(end);
        let keys: Vec<u64> = self.overlapping(start, end).map(|r| r.start).collect();
        for k in keys {
            self.regions.get_mut(&k).unwrap().perm = perm;
        }
        Ok(())
    }

    /// Rename the mapped parts of `[start, start+size)`, splitting regions at
    /// the edges (as `prctl(PR_SET_VMA_ANON_NAME)` does).
    pub fn rename(&mut self, start: u64, size: u64, name: &str) {
        let Ok(end) = check_range(page_floor(start), page_ceil(size)) else {
            return;
        };
        let start = page_floor(start);
        self.split_at(start);
        self.split_at(end);
        let keys: Vec<u64> = self.overlapping(start, end).map(|r| r.start).collect();
        for k in keys {
            self.regions.get_mut(&k).unwrap().name = name.to_string();
        }
    }

    /// Find the lowest free, page-aligned range of `size` bytes in `[low, high)`.
    pub fn find_free(&self, size: u64, low: u64, high: u64) -> Option<u64> {
        let size = page_ceil(size);
        if size == 0 {
            return None;
        }
        let mut cursor = page_ceil(low);
        for r in self.overlapping(cursor, high) {
            if r.start >= cursor && r.start - cursor >= size {
                break;
            }
            cursor = cursor.max(r.end);
        }
        let end = cursor.checked_add(size)?;
        (end <= high).then_some(cursor)
    }

    /// Like [`find_free`](Self::find_free) but returns the highest suitable range.
    pub fn find_free_top_down(&self, size: u64, low: u64, high: u64) -> Option<u64> {
        let size = page_ceil(size);
        if size == 0 || high < low {
            return None;
        }
        let mut cursor = page_floor(high);
        let regions: Vec<&Region> = self.overlapping(low, high).collect();
        for r in regions.into_iter().rev() {
            if r.end <= cursor && cursor - r.end >= size {
                break;
            }
            cursor = cursor.min(r.start);
        }
        let start = cursor.checked_sub(size)?;
        (start >= page_ceil(low)).then_some(start)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: u64 = PAGE_SIZE;

    fn ranges(m: &MemoryMap) -> Vec<(u64, u64, Perm)> {
        m.iter().map(|r| (r.start, r.end, r.perm)).collect()
    }

    #[test]
    fn page_rounding() {
        assert_eq!(page_floor(0x1234), 0x1000);
        assert_eq!(page_ceil(0x1234), 0x2000);
        assert_eq!(page_ceil(0x2000), 0x2000);
        assert_eq!(page_ceil(0), 0);
        assert_eq!(page_ceil(u64::MAX), !(P - 1));
    }

    #[test]
    fn perm_display_and_bits() {
        assert_eq!(Perm::RX.to_string(), "r-x");
        assert_eq!(Perm::NONE.to_string(), "---");
        assert_eq!(Perm::from_prot(0xff), Perm::RWX);
        assert!(Perm::RWX.contains(Perm::RW));
        assert!(!Perm::RX.contains(Perm::WRITE));
        let mut p = Perm::READ;
        p |= Perm::WRITE;
        assert_eq!(p, Perm::RW);
    }

    #[test]
    fn insert_rejects_overlap_and_misalignment() {
        let mut m = MemoryMap::new();
        m.insert(0x10 * P, 4 * P, Perm::RW, "a").unwrap();
        assert!(m.insert(0x12 * P, 4 * P, Perm::RW, "b").is_err());
        assert!(m.insert(0x0e * P, 3 * P, Perm::RW, "b").is_err());
        assert!(m.insert(0x0c * P, 4 * P, Perm::RW, "b").is_ok());
        assert!(m.insert(0x100, P, Perm::RW, "c").is_err());
        assert!(m.insert(0, 0, Perm::RW, "c").is_err());
        assert!(m.insert(u64::MAX - P + 1, 2 * P, Perm::RW, "c").is_err());
    }

    #[test]
    fn find_and_mapped_queries() {
        let mut m = MemoryMap::new();
        m.insert(P, 2 * P, Perm::RX, "x").unwrap();
        m.insert(3 * P, P, Perm::RW, "y").unwrap();
        assert_eq!(m.find(P).unwrap().name, "x");
        assert_eq!(m.find(3 * P - 1).unwrap().name, "x");
        assert_eq!(m.find(3 * P).unwrap().name, "y");
        assert!(m.find(4 * P).is_none());
        assert!(m.find(0).is_none());
        assert!(m.is_mapped(P, 3 * P));
        assert!(!m.is_mapped(P, 4 * P));
        assert!(!m.is_mapped(0, 2 * P));
        assert!(m.is_free(4 * P, 10 * P));
        assert!(!m.is_free(0, 2 * P));
        assert!(!m.is_free(u64::MAX, 2));
    }

    #[test]
    fn remove_splits_and_reports_holes() {
        let mut m = MemoryMap::new();
        m.insert(0, 10 * P, Perm::RW, "a").unwrap();
        m.insert(12 * P, 2 * P, Perm::RX, "b").unwrap();
        let removed = m.remove(4 * P, 9 * P).unwrap();
        assert_eq!(removed, vec![(4 * P, 6 * P), (12 * P, P)]);
        assert_eq!(
            ranges(&m),
            vec![(0, 4 * P, Perm::RW), (13 * P, 14 * P, Perm::RX)]
        );
        assert_eq!(m.find(13 * P).unwrap().name, "b");
        assert!(m.remove(20 * P, P).unwrap().is_empty());
    }

    #[test]
    fn protect_splits_middle() {
        let mut m = MemoryMap::new();
        m.insert(0, 8 * P, Perm::RW, "a").unwrap();
        m.protect(2 * P, 2 * P, Perm::READ).unwrap();
        assert_eq!(
            ranges(&m),
            vec![
                (0, 2 * P, Perm::RW),
                (2 * P, 4 * P, Perm::READ),
                (4 * P, 8 * P, Perm::RW)
            ]
        );
        assert!(m.iter().all(|r| r.name == "a"));
        assert!(m.protect(6 * P, 4 * P, Perm::NONE).is_err());
        // The failed mprotect must not have changed anything.
        assert_eq!(m.len(), 3);
    }

    #[test]
    fn find_free_bottom_up() {
        let mut m = MemoryMap::new();
        assert_eq!(m.find_free(P, 0x1000, 0x10000), Some(0x1000));
        m.insert(0x1000, 2 * P, Perm::RW, "").unwrap();
        m.insert(0x4000, P, Perm::RW, "").unwrap();
        assert_eq!(m.find_free(P, 0x1000, 0x10000), Some(0x3000));
        assert_eq!(m.find_free(2 * P, 0x1000, 0x10000), Some(0x5000));
        assert_eq!(m.find_free(0x100, 0x1000, 0x10000), Some(0x3000));
        assert_eq!(m.find_free(0x20 * P, 0x1000, 0x10000), None);
        // A low bound that falls inside a region skips past that region.
        assert_eq!(m.find_free(P, 0x1800, 0x10000), Some(0x3000));
    }

    #[test]
    fn find_free_top_down_works() {
        let mut m = MemoryMap::new();
        assert_eq!(m.find_free_top_down(P, 0, 0x10000), Some(0xf000));
        m.insert(0xe000, 2 * P, Perm::RW, "").unwrap();
        m.insert(0xb000, P, Perm::RW, "").unwrap();
        assert_eq!(m.find_free_top_down(P, 0, 0x10000), Some(0xd000));
        assert_eq!(m.find_free_top_down(3 * P, 0, 0x10000), Some(0x8000));
        assert_eq!(m.find_free_top_down(0x20 * P, 0, 0x10000), None);
    }

    #[test]
    fn rename_splits_regions() {
        let mut m = MemoryMap::new();
        m.insert(0, 4 * P, Perm::RW, "a").unwrap();
        m.insert(4 * P, P, Perm::RW, "b").unwrap();
        m.rename(P, 2 * P, "renamed");
        let names: Vec<_> = m.iter().map(|r| (r.start, r.name.as_str())).collect();
        assert_eq!(
            names,
            vec![(0, "a"), (P, "renamed"), (3 * P, "a"), (4 * P, "b")]
        );
        // Unmapped ranges and empty sizes are ignored.
        m.rename(10 * P, P, "x");
        m.rename(0, 0, "x");
        assert_eq!(m.len(), 4);
    }
}
