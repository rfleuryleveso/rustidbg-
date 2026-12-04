//! A small first-fit allocator for guest memory owned by the VM: string and
//! array copies handed to native code, and the JNI function tables.

use std::collections::BTreeMap;

use rustidbg_core::{Emulator, Perm, Result};

const CHUNK: u64 = 0x10_0000;
const ALIGN: u64 = 16;

#[derive(Default)]
pub struct GuestHeap {
    /// Free blocks: start -> size.
    free: BTreeMap<u64, u64>,
    /// Allocated blocks: start -> size.
    used: BTreeMap<u64, u64>,
}

impl GuestHeap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn alloc(&mut self, emu: &mut Emulator, size: u64) -> Result<u64> {
        let size = size.max(1).next_multiple_of(ALIGN);
        let found = self
            .free
            .iter()
            .find(|&(_, &s)| s >= size)
            .map(|(&a, &s)| (a, s));
        let (addr, avail) = match found {
            Some(b) => b,
            None => {
                let n = size.next_multiple_of(CHUNK);
                let a = emu.mmap(0, n, Perm::RW, "[anon:rustidbg:jni]", false)?;
                (a, n)
            }
        };
        self.free.remove(&addr);
        if avail > size {
            self.free.insert(addr + size, avail - size);
        }
        self.used.insert(addr, size);
        Ok(addr)
    }

    /// Allocate and fill.
    pub fn alloc_bytes(&mut self, emu: &mut Emulator, data: &[u8]) -> Result<u64> {
        let a = self.alloc(emu, data.len() as u64)?;
        emu.write_bytes(a, data)?;
        Ok(a)
    }

    /// Release a block. Returns false if `addr` is not an allocated block.
    pub fn free(&mut self, addr: u64) -> bool {
        let Some(size) = self.used.remove(&addr) else {
            return false;
        };
        let (mut start, mut size) = (addr, size);
        // Merge with the following and preceding free blocks.
        if let Some(next) = self.free.remove(&(start + size)) {
            size += next;
        }
        if let Some((&p, &ps)) = self.free.range(..start).next_back() {
            if p + ps == start {
                self.free.remove(&p);
                start = p;
                size += ps;
            }
        }
        self.free.insert(start, size);
        true
    }

    /// Size of an allocated block.
    pub fn size_of(&self, addr: u64) -> Option<u64> {
        self.used.get(&addr).copied()
    }

    pub fn live_blocks(&self) -> usize {
        self.used.len()
    }
}
