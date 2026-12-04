//! ELF parsing, the way a dynamic linker sees a file.
//!
//! Only the ELF header, program headers and the `PT_DYNAMIC` segment are
//! used. Section headers are ignored. Packers and obfuscators often strip or
//! corrupt them, and neither the kernel nor Bionic's linker reads them.
//!
//! [`ElfImage::parse`] lays the `PT_LOAD` segments out in a host buffer as
//! they will appear in memory. All dynamic tables are then read from that
//! buffer by virtual address, and relocations are applied to it before it is
//! copied into the guest.

use std::fmt;

/// Errors raised while parsing an ELF file.
#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("not an ELF file")]
    NotElf,
    #[error("unsupported ELF: {0}")]
    Unsupported(String),
    #[error("malformed ELF: {0}")]
    Malformed(String),
}

type Result<T> = std::result::Result<T, ParseError>;

fn malformed<T>(msg: impl Into<String>) -> Result<T> {
    Err(ParseError::Malformed(msg.into()))
}

// e_machine
pub const EM_ARM: u16 = 40;
pub const EM_AARCH64: u16 = 183;
// e_type
pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;

// p_type
pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_INTERP: u32 = 3;
pub const PT_PHDR: u32 = 6;
pub const PT_TLS: u32 = 7;
pub const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
pub const PT_GNU_RELRO: u32 = 0x6474_e552;
pub const PT_ARM_EXIDX: u32 = 0x7000_0001;
// p_flags
pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

// d_tag
pub const DT_NULL: u64 = 0;
pub const DT_NEEDED: u64 = 1;
pub const DT_PLTRELSZ: u64 = 2;
pub const DT_HASH: u64 = 4;
pub const DT_STRTAB: u64 = 5;
pub const DT_SYMTAB: u64 = 6;
pub const DT_RELA: u64 = 7;
pub const DT_RELASZ: u64 = 8;
pub const DT_RELAENT: u64 = 9;
pub const DT_STRSZ: u64 = 10;
pub const DT_SYMENT: u64 = 11;
pub const DT_INIT: u64 = 12;
pub const DT_FINI: u64 = 13;
pub const DT_SONAME: u64 = 14;
pub const DT_SYMBOLIC: u64 = 16;
pub const DT_REL: u64 = 17;
pub const DT_RELSZ: u64 = 18;
pub const DT_RELENT: u64 = 19;
pub const DT_PLTREL: u64 = 20;
pub const DT_TEXTREL: u64 = 22;
pub const DT_JMPREL: u64 = 23;
pub const DT_INIT_ARRAY: u64 = 25;
pub const DT_FINI_ARRAY: u64 = 26;
pub const DT_INIT_ARRAYSZ: u64 = 27;
pub const DT_FINI_ARRAYSZ: u64 = 28;
pub const DT_FLAGS: u64 = 30;
pub const DT_PREINIT_ARRAY: u64 = 32;
pub const DT_PREINIT_ARRAYSZ: u64 = 33;
pub const DT_RELRSZ: u64 = 35;
pub const DT_RELR: u64 = 36;
pub const DT_RELRENT: u64 = 37;
pub const DT_ANDROID_REL: u64 = 0x6000_000f;
pub const DT_ANDROID_RELSZ: u64 = 0x6000_0010;
pub const DT_ANDROID_RELA: u64 = 0x6000_0011;
pub const DT_ANDROID_RELASZ: u64 = 0x6000_0012;
pub const DT_ANDROID_RELR: u64 = 0x6fff_e000;
pub const DT_ANDROID_RELRSZ: u64 = 0x6fff_e001;
pub const DT_GNU_HASH: u64 = 0x6fff_fef5;
pub const DT_VERSYM: u64 = 0x6fff_fff0;
pub const DT_FLAGS_1: u64 = 0x6fff_fffb;

pub const DF_SYMBOLIC: u64 = 0x2;
pub const DF_TEXTREL: u64 = 0x4;

// Symbol binding and type.
pub const STB_LOCAL: u8 = 0;
pub const STB_GLOBAL: u8 = 1;
pub const STB_WEAK: u8 = 2;
pub const STB_GNU_UNIQUE: u8 = 10;
pub const STT_NOTYPE: u8 = 0;
pub const STT_OBJECT: u8 = 1;
pub const STT_FUNC: u8 = 2;
pub const STT_TLS: u8 = 6;
pub const STT_GNU_IFUNC: u8 = 10;
pub const SHN_UNDEF: u16 = 0;

/// ELF class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Elf32,
    Elf64,
}

impl Class {
    pub fn word(self) -> u64 {
        match self {
            Class::Elf32 => 4,
            Class::Elf64 => 8,
        }
    }
}

/// A program header.
#[derive(Debug, Clone, Copy)]
pub struct Phdr {
    pub p_type: u32,
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
}

/// A dynamic symbol table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sym {
    pub name: u32,
    pub value: u64,
    pub size: u64,
    pub info: u8,
    pub other: u8,
    pub shndx: u16,
}

impl Sym {
    pub fn bind(&self) -> u8 {
        self.info >> 4
    }
    pub fn sym_type(&self) -> u8 {
        self.info & 0xf
    }
    pub fn is_undefined(&self) -> bool {
        self.shndx == SHN_UNDEF
    }
}

/// A relocation in a uniform shape. `addend` is `None` for `REL` entries,
/// whose addend is stored at the relocated location.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reloc {
    pub offset: u64,
    pub rtype: u32,
    pub sym: u32,
    pub addend: Option<i64>,
}

/// Values read from the `PT_DYNAMIC` segment. Addresses are unrelocated
/// virtual addresses.
#[derive(Debug, Default, Clone)]
pub struct Dynamic {
    pub needed: Vec<u64>,
    pub soname: Option<u64>,
    pub strtab: u64,
    pub strsz: u64,
    pub symtab: u64,
    pub syment: u64,
    pub hash: Option<u64>,
    pub gnu_hash: Option<u64>,
    pub versym: Option<u64>,
    pub rel: Option<(u64, u64)>,
    pub rela: Option<(u64, u64)>,
    pub jmprel: Option<(u64, u64)>,
    pub pltrel: u64,
    pub android_rel: Option<(u64, u64)>,
    pub android_rela: Option<(u64, u64)>,
    pub relr: Option<(u64, u64)>,
    pub init: Option<u64>,
    pub fini: Option<u64>,
    pub init_array: Option<(u64, u64)>,
    pub fini_array: Option<(u64, u64)>,
    pub preinit_array: Option<(u64, u64)>,
    pub symbolic: bool,
    pub textrel: bool,
}

/// An ELF file laid out as in memory, starting at `page_floor(min_vaddr)`.
pub struct ElfImage {
    pub class: Class,
    pub machine: u16,
    pub e_type: u16,
    pub entry: u64,
    pub phoff: u64,
    pub phdrs: Vec<Phdr>,
    /// Lowest `PT_LOAD` address, rounded down to a page.
    pub min_vaddr: u64,
    /// The memory image of all `PT_LOAD` segments: file data, then zeros for BSS
    /// and gaps.
    pub image: Vec<u8>,
    pub dynamic: Dynamic,
    nsyms: usize,
}

impl fmt::Debug for ElfImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ElfImage")
            .field("class", &self.class)
            .field("machine", &self.machine)
            .field("min_vaddr", &self.min_vaddr)
            .field("size", &self.image.len())
            .field("nsyms", &self.nsyms)
            .finish()
    }
}

const PAGE: u64 = 0x1000;

/// Bounds-checked little-endian reader over a byte slice.
#[derive(Clone, Copy)]
struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn slice(&self, off: u64, len: u64) -> Result<&'a [u8]> {
        let end = off.checked_add(len).filter(|&e| e <= self.0.len() as u64);
        match end {
            Some(end) => Ok(&self.0[off as usize..end as usize]),
            None => malformed(format!("read of {len:#x} bytes at {off:#x} out of bounds")),
        }
    }
    fn u8(&self, off: u64) -> Result<u8> {
        Ok(self.slice(off, 1)?[0])
    }
    fn u16(&self, off: u64) -> Result<u16> {
        Ok(u16::from_le_bytes(self.slice(off, 2)?.try_into().unwrap()))
    }
    fn u32(&self, off: u64) -> Result<u32> {
        Ok(u32::from_le_bytes(self.slice(off, 4)?.try_into().unwrap()))
    }
    fn u64(&self, off: u64) -> Result<u64> {
        Ok(u64::from_le_bytes(self.slice(off, 8)?.try_into().unwrap()))
    }
    fn word(&self, class: Class, off: u64) -> Result<u64> {
        match class {
            Class::Elf32 => self.u32(off).map(u64::from),
            Class::Elf64 => self.u64(off),
        }
    }
}

impl ElfImage {
    /// Parse `data` and build its memory image.
    pub fn parse(data: &[u8]) -> Result<ElfImage> {
        let f = Bytes(data);
        if data.len() < 16 || &data[..4] != b"\x7fELF" {
            return Err(ParseError::NotElf);
        }
        let class = match data[4] {
            1 => Class::Elf32,
            2 => Class::Elf64,
            c => return Err(ParseError::Unsupported(format!("EI_CLASS {c}"))),
        };
        if data[5] != 1 {
            return Err(ParseError::Unsupported("big-endian ELF".into()));
        }
        let e_type = f.u16(16)?;
        let machine = f.u16(18)?;
        let (entry, phoff, phentsize, phnum) = match class {
            Class::Elf32 => (f.u32(24)? as u64, f.u32(28)? as u64, f.u16(42)?, f.u16(44)?),
            Class::Elf64 => (f.u64(24)?, f.u64(32)?, f.u16(54)?, f.u16(56)?),
        };
        match (class, machine) {
            (Class::Elf32, EM_ARM) | (Class::Elf64, EM_AARCH64) => {}
            _ => {
                return Err(ParseError::Unsupported(format!(
                    "machine {machine} with class {class:?}"
                )))
            }
        }
        if e_type != ET_DYN && e_type != ET_EXEC {
            return Err(ParseError::Unsupported(format!("e_type {e_type}")));
        }
        let min_entsize = match class {
            Class::Elf32 => 32,
            Class::Elf64 => 56,
        };
        if (phentsize as u64) < min_entsize {
            return malformed(format!("e_phentsize {phentsize}"));
        }

        let mut phdrs = Vec::with_capacity(phnum as usize);
        for i in 0..phnum as u64 {
            let o = phoff + i * phentsize as u64;
            let ph = match class {
                Class::Elf32 => Phdr {
                    p_type: f.u32(o)?,
                    offset: f.u32(o + 4)? as u64,
                    vaddr: f.u32(o + 8)? as u64,
                    filesz: f.u32(o + 16)? as u64,
                    memsz: f.u32(o + 20)? as u64,
                    flags: f.u32(o + 24)?,
                    align: f.u32(o + 28)? as u64,
                },
                Class::Elf64 => Phdr {
                    p_type: f.u32(o)?,
                    flags: f.u32(o + 4)?,
                    offset: f.u64(o + 8)?,
                    vaddr: f.u64(o + 16)?,
                    filesz: f.u64(o + 32)?,
                    memsz: f.u64(o + 40)?,
                    align: f.u64(o + 48)?,
                },
            };
            phdrs.push(ph);
        }

        let loads: Vec<&Phdr> = phdrs.iter().filter(|p| p.p_type == PT_LOAD).collect();
        if loads.is_empty() {
            return malformed("no PT_LOAD segment");
        }
        let min_vaddr = loads.iter().map(|p| p.vaddr).min().unwrap() & !(PAGE - 1);
        let max_vaddr = loads
            .iter()
            .map(|p| p.vaddr.checked_add(p.memsz))
            .collect::<Option<Vec<_>>>()
            .and_then(|v| v.into_iter().max())
            .ok_or_else(|| ParseError::Malformed("segment end overflows".into()))?;
        let span = (max_vaddr - min_vaddr + PAGE - 1) & !(PAGE - 1);
        if span > 1 << 32 {
            return malformed(format!("load span {span:#x} is too large"));
        }
        let mut image = vec![0u8; span as usize];
        for p in &loads {
            if p.filesz > p.memsz {
                return malformed("p_filesz > p_memsz");
            }
            let src = f.slice(p.offset, p.filesz)?;
            let dst = (p.vaddr - min_vaddr) as usize;
            image[dst..dst + src.len()].copy_from_slice(src);
        }

        let mut elf = ElfImage {
            class,
            machine,
            e_type,
            entry,
            phoff,
            phdrs,
            min_vaddr,
            image,
            dynamic: Dynamic::default(),
            nsyms: 0,
        };
        elf.parse_dynamic()?;
        elf.nsyms = elf.count_symbols()?;
        Ok(elf)
    }

    fn mem(&self) -> Bytes<'_> {
        Bytes(&self.image)
    }

    /// Offset into [`image`](Self::image) of virtual address `vaddr`.
    pub fn offset_of(&self, vaddr: u64) -> Result<u64> {
        match vaddr.checked_sub(self.min_vaddr) {
            Some(o) if o < self.image.len() as u64 => Ok(o),
            _ => malformed(format!("address {vaddr:#x} outside the loaded image")),
        }
    }

    /// Read bytes at a virtual address.
    pub fn read(&self, vaddr: u64, len: u64) -> Result<&[u8]> {
        self.mem().slice(self.offset_of(vaddr)?, len)
    }

    /// Read a word (4 or 8 bytes) at a virtual address.
    pub fn read_word(&self, vaddr: u64) -> Result<u64> {
        self.mem().word(self.class, self.offset_of(vaddr)?)
    }

    /// Write a word (4 or 8 bytes) at a virtual address.
    pub fn write_word(&mut self, vaddr: u64, v: u64) -> Result<()> {
        let o = self.offset_of(vaddr)? as usize;
        let w = self.class.word() as usize;
        if o + w > self.image.len() {
            return malformed(format!("write at {vaddr:#x} out of bounds"));
        }
        match self.class {
            Class::Elf32 => self.image[o..o + 4].copy_from_slice(&(v as u32).to_le_bytes()),
            Class::Elf64 => self.image[o..o + 8].copy_from_slice(&v.to_le_bytes()),
        }
        Ok(())
    }

    /// Write raw bytes at a virtual address.
    pub fn write_bytes(&mut self, vaddr: u64, data: &[u8]) -> Result<()> {
        let o = self.offset_of(vaddr)? as usize;
        if o + data.len() > self.image.len() {
            return malformed(format!("write at {vaddr:#x} out of bounds"));
        }
        self.image[o..o + data.len()].copy_from_slice(data);
        Ok(())
    }

    fn parse_dynamic(&mut self) -> Result<()> {
        let Some(dynph) = self.phdrs.iter().find(|p| p.p_type == PT_DYNAMIC).copied() else {
            return Ok(()); // Static executable: nothing to link.
        };
        let w = self.class.word();
        let mut d = Dynamic::default();
        let (mut relsz, mut relasz, mut pltrelsz, mut relrsz) = (0, 0, 0, 0);
        let (mut arelsz, mut arelasz) = (0, 0);
        let (mut rel, mut rela, mut jmprel, mut relr) = (None, None, None, None);
        let (mut arel, mut arela) = (None, None);
        let (mut init_array, mut fini_array, mut preinit_array) = (None, None, None);
        let (mut init_sz, mut fini_sz, mut preinit_sz) = (0, 0, 0);
        let mut i = 0;
        loop {
            let at = dynph.vaddr + i * 2 * w;
            if at + 2 * w > dynph.vaddr + dynph.memsz.max(2 * w) {
                break;
            }
            let tag = self.read_word(at)?;
            let val = self.read_word(at + w)?;
            i += 1;
            match tag {
                DT_NULL => break,
                DT_NEEDED => d.needed.push(val),
                DT_SONAME => d.soname = Some(val),
                DT_STRTAB => d.strtab = val,
                DT_STRSZ => d.strsz = val,
                DT_SYMTAB => d.symtab = val,
                DT_SYMENT => d.syment = val,
                DT_HASH => d.hash = Some(val),
                DT_GNU_HASH => d.gnu_hash = Some(val),
                DT_VERSYM => d.versym = Some(val),
                DT_REL => rel = Some(val),
                DT_RELSZ => relsz = val,
                DT_RELA => rela = Some(val),
                DT_RELASZ => relasz = val,
                DT_JMPREL => jmprel = Some(val),
                DT_PLTRELSZ => pltrelsz = val,
                DT_PLTREL => d.pltrel = val,
                DT_ANDROID_REL => arel = Some(val),
                DT_ANDROID_RELSZ => arelsz = val,
                DT_ANDROID_RELA => arela = Some(val),
                DT_ANDROID_RELASZ => arelasz = val,
                DT_RELR | DT_ANDROID_RELR => relr = Some(val),
                DT_RELRSZ | DT_ANDROID_RELRSZ => relrsz = val,
                DT_INIT => d.init = Some(val),
                DT_FINI => d.fini = Some(val),
                DT_INIT_ARRAY => init_array = Some(val),
                DT_INIT_ARRAYSZ => init_sz = val,
                DT_FINI_ARRAY => fini_array = Some(val),
                DT_FINI_ARRAYSZ => fini_sz = val,
                DT_PREINIT_ARRAY => preinit_array = Some(val),
                DT_PREINIT_ARRAYSZ => preinit_sz = val,
                DT_SYMBOLIC => d.symbolic = true,
                DT_TEXTREL => d.textrel = true,
                DT_FLAGS => {
                    d.symbolic |= val & DF_SYMBOLIC != 0;
                    d.textrel |= val & DF_TEXTREL != 0;
                }
                _ => {}
            }
        }
        d.rel = rel.map(|a| (a, relsz));
        d.rela = rela.map(|a| (a, relasz));
        d.jmprel = jmprel.map(|a| (a, pltrelsz));
        d.android_rel = arel.map(|a| (a, arelsz));
        d.android_rela = arela.map(|a| (a, arelasz));
        d.relr = relr.map(|a| (a, relrsz));
        d.init_array = init_array.map(|a| (a, init_sz / w));
        d.fini_array = fini_array.map(|a| (a, fini_sz / w));
        d.preinit_array = preinit_array.map(|a| (a, preinit_sz / w));
        if d.syment == 0 {
            d.syment = match self.class {
                Class::Elf32 => 16,
                Class::Elf64 => 24,
            };
        }
        self.dynamic = d;
        Ok(())
    }

    /// Number of dynamic symbols, from `DT_HASH` or `DT_GNU_HASH`.
    fn count_symbols(&self) -> Result<usize> {
        let d = &self.dynamic;
        if d.symtab == 0 {
            return Ok(0);
        }
        if let Some(h) = d.hash {
            // nbucket, nchain: nchain equals the number of symbols.
            return Ok(self.mem().u32(self.offset_of(h)? + 4)? as usize);
        }
        if let Some(h) = d.gnu_hash {
            let m = self.mem();
            let base = self.offset_of(h)?;
            let nbuckets = m.u32(base)? as u64;
            let symoffset = m.u32(base + 4)? as u64;
            let bloom_size = m.u32(base + 8)? as u64;
            let buckets = base + 16 + bloom_size * self.class.word();
            let chains = buckets + nbuckets * 4;
            let mut max = 0;
            for b in 0..nbuckets {
                max = max.max(m.u32(buckets + b * 4)? as u64);
            }
            if max < symoffset {
                return Ok(symoffset as usize);
            }
            let mut idx = max;
            loop {
                let c = m.u32(chains + (idx - symoffset) * 4)?;
                if c & 1 != 0 {
                    return Ok(idx as usize + 1);
                }
                idx += 1;
                if idx > 0x100_0000 {
                    return malformed("unterminated GNU hash chain");
                }
            }
        }
        // No hash table: nothing can be looked up by name. Symbols referenced
        // by relocations are still read by index.
        Ok(0)
    }

    /// Number of symbols known from the hash tables.
    pub fn symbol_count(&self) -> usize {
        self.nsyms
    }

    /// Dynamic symbol by index.
    pub fn symbol(&self, index: u32) -> Result<Sym> {
        let d = &self.dynamic;
        let o = self.offset_of(d.symtab)? + index as u64 * d.syment;
        let m = self.mem();
        Ok(match self.class {
            Class::Elf32 => Sym {
                name: m.u32(o)?,
                value: m.u32(o + 4)? as u64,
                size: m.u32(o + 8)? as u64,
                info: m.u8(o + 12)?,
                other: m.u8(o + 13)?,
                shndx: m.u16(o + 14)?,
            },
            Class::Elf64 => Sym {
                name: m.u32(o)?,
                info: m.u8(o + 4)?,
                other: m.u8(o + 5)?,
                shndx: m.u16(o + 6)?,
                value: m.u64(o + 8)?,
                size: m.u64(o + 16)?,
            },
        })
    }

    /// True if the symbol's version is hidden (`VERSYM_HIDDEN`), meaning it is
    /// not the default version of that name.
    pub fn symbol_hidden(&self, index: u32) -> bool {
        match self.dynamic.versym {
            Some(v) => self
                .offset_of(v + index as u64 * 2)
                .and_then(|o| self.mem().u16(o))
                .map(|x| x & 0x8000 != 0)
                .unwrap_or(false),
            None => false,
        }
    }

    /// A NUL-terminated string from the dynamic string table.
    pub fn string(&self, offset: u64) -> Result<String> {
        let start = self.offset_of(self.dynamic.strtab)? + offset;
        let rest = self
            .image
            .get(start as usize..)
            .ok_or_else(|| ParseError::Malformed(format!("string offset {offset:#x}")))?;
        let end = rest
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| ParseError::Malformed("unterminated string".into()))?;
        Ok(String::from_utf8_lossy(&rest[..end]).into_owned())
    }

    pub fn soname(&self) -> Option<String> {
        self.dynamic.soname.and_then(|o| self.string(o).ok())
    }

    pub fn needed(&self) -> Result<Vec<String>> {
        self.dynamic
            .needed
            .iter()
            .map(|&o| self.string(o))
            .collect()
    }

    /// All relocations except RELR, in the order Bionic applies them:
    /// Android packed, then `DT_REL`/`DT_RELA`, then PLT.
    pub fn relocations(&self) -> Result<Vec<Reloc>> {
        let d = &self.dynamic;
        let mut out = Vec::new();
        if let Some((a, sz)) = d.android_rel {
            self.read_packed(a, sz, false, &mut out)?;
        }
        if let Some((a, sz)) = d.android_rela {
            self.read_packed(a, sz, true, &mut out)?;
        }
        if let Some((a, sz)) = d.rel {
            self.read_table(a, sz, false, &mut out)?;
        }
        if let Some((a, sz)) = d.rela {
            self.read_table(a, sz, true, &mut out)?;
        }
        if let Some((a, sz)) = d.jmprel {
            let is_rela = match d.pltrel {
                DT_RELA => true,
                DT_REL => false,
                _ => self.class == Class::Elf64,
            };
            self.read_table(a, sz, is_rela, &mut out)?;
        }
        Ok(out)
    }

    fn split_info(&self, info: u64) -> (u32, u32) {
        match self.class {
            Class::Elf32 => ((info & 0xff) as u32, (info >> 8) as u32),
            Class::Elf64 => ((info & 0xffff_ffff) as u32, (info >> 32) as u32),
        }
    }

    fn read_table(&self, addr: u64, size: u64, rela: bool, out: &mut Vec<Reloc>) -> Result<()> {
        let w = self.class.word();
        let ent = if rela { 3 * w } else { 2 * w };
        let base = self.offset_of(addr)?;
        let m = self.mem();
        for i in 0..size / ent {
            let o = base + i * ent;
            let offset = m.word(self.class, o)?;
            let info = m.word(self.class, o + w)?;
            let addend = if rela {
                let a = m.word(self.class, o + 2 * w)?;
                Some(match self.class {
                    Class::Elf32 => a as u32 as i32 as i64,
                    Class::Elf64 => a as i64,
                })
            } else {
                None
            };
            let (rtype, sym) = self.split_info(info);
            out.push(Reloc {
                offset,
                rtype,
                sym,
                addend,
            });
        }
        Ok(())
    }

    /// Decode Android's packed relocation format ("APS2").
    fn read_packed(&self, addr: u64, size: u64, rela: bool, out: &mut Vec<Reloc>) -> Result<()> {
        let data = self.read(addr, size)?;
        if data.len() < 4 || &data[..4] != b"APS2" {
            return malformed("packed relocations without APS2 magic");
        }
        decode_aps2(&data[4..], rela, self.class, out)
    }

    /// Addresses of words to relocate with `base + *word` (RELR), as virtual addresses.
    pub fn relr_targets(&self) -> Result<Vec<u64>> {
        let Some((addr, size)) = self.dynamic.relr else {
            return Ok(Vec::new());
        };
        let w = self.class.word();
        let bits = w * 8;
        let mut out = Vec::new();
        let mut base = 0u64;
        for i in 0..size / w {
            let entry = self.read_word(addr + i * w)?;
            if entry & 1 == 0 {
                out.push(entry);
                base = entry + w;
            } else {
                let mut bitmap = entry >> 1;
                let mut at = base;
                while bitmap != 0 {
                    if bitmap & 1 != 0 {
                        out.push(at);
                    }
                    bitmap >>= 1;
                    at += w;
                }
                base += (bits - 1) * w;
            }
        }
        Ok(out)
    }

    /// The `PT_LOAD` segments.
    pub fn loads(&self) -> impl Iterator<Item = &Phdr> {
        self.phdrs.iter().filter(|p| p.p_type == PT_LOAD)
    }

    /// First program header of a given type.
    pub fn phdr(&self, p_type: u32) -> Option<&Phdr> {
        self.phdrs.iter().find(|p| p.p_type == p_type)
    }

    /// Unrelocated virtual address of the program header table in memory, if
    /// it is part of a loaded segment.
    pub fn phdr_vaddr(&self) -> Option<u64> {
        if let Some(p) = self.phdr(PT_PHDR) {
            return Some(p.vaddr);
        }
        let size = self.phdrs.len() as u64
            * match self.class {
                Class::Elf32 => 32,
                Class::Elf64 => 56,
            };
        self.loads()
            .find(|p| p.offset <= self.phoff && self.phoff + size <= p.offset + p.filesz)
            .map(|p| p.vaddr + (self.phoff - p.offset))
    }
}

fn sleb128(data: &[u8], pos: &mut usize) -> Result<i64> {
    let mut result: i64 = 0;
    let mut shift = 0;
    loop {
        let Some(&byte) = data.get(*pos) else {
            return malformed("truncated SLEB128");
        };
        *pos += 1;
        if shift < 64 {
            result |= ((byte & 0x7f) as i64) << shift;
        }
        shift += 7;
        if byte & 0x80 == 0 {
            if shift < 64 && byte & 0x40 != 0 {
                result |= -1i64 << shift;
            }
            return Ok(result);
        }
    }
}

const RELOCATION_GROUPED_BY_INFO_FLAG: i64 = 1;
const RELOCATION_GROUPED_BY_OFFSET_DELTA_FLAG: i64 = 2;
const RELOCATION_GROUPED_BY_ADDEND_FLAG: i64 = 4;
const RELOCATION_GROUP_HAS_ADDEND_FLAG: i64 = 8;

/// Decode the APS2 stream that follows the magic (same algorithm as Bionic's
/// `packed_reloc_iterator`).
pub fn decode_aps2(data: &[u8], rela: bool, class: Class, out: &mut Vec<Reloc>) -> Result<()> {
    let mut pos = 0;
    let count = sleb128(data, &mut pos)?;
    let mut offset = sleb128(data, &mut pos)? as u64;
    let mut info: u64 = 0;
    let mut addend: i64 = 0;
    let mut done = 0i64;
    if !(0..=0x100_0000).contains(&count) {
        return malformed(format!("packed relocation count {count}"));
    }
    while done < count {
        let group_size = sleb128(data, &mut pos)?;
        let flags = sleb128(data, &mut pos)?;
        if group_size <= 0 || done + group_size > count {
            return malformed(format!("packed relocation group size {group_size}"));
        }
        let by_offset = flags & RELOCATION_GROUPED_BY_OFFSET_DELTA_FLAG != 0;
        let by_info = flags & RELOCATION_GROUPED_BY_INFO_FLAG != 0;
        let by_addend = flags & RELOCATION_GROUPED_BY_ADDEND_FLAG != 0;
        let has_addend = flags & RELOCATION_GROUP_HAS_ADDEND_FLAG != 0;
        let group_offset_delta = if by_offset {
            sleb128(data, &mut pos)?
        } else {
            0
        };
        if by_info {
            info = sleb128(data, &mut pos)? as u64;
        }
        if has_addend && by_addend {
            if !rela {
                return malformed("addend in REL packed relocations");
            }
            addend = addend.wrapping_add(sleb128(data, &mut pos)?);
        } else if !has_addend && rela {
            addend = 0;
        }
        for _ in 0..group_size {
            let delta = if by_offset {
                group_offset_delta
            } else {
                sleb128(data, &mut pos)?
            };
            offset = offset.wrapping_add(delta as u64);
            if !by_info {
                info = sleb128(data, &mut pos)? as u64;
            }
            if rela && has_addend && !by_addend {
                addend = addend.wrapping_add(sleb128(data, &mut pos)?);
            }
            let (rtype, sym) = match class {
                Class::Elf32 => ((info & 0xff) as u32, (info >> 8) as u32),
                Class::Elf64 => ((info & 0xffff_ffff) as u32, (info >> 32) as u32),
            };
            let offset = match class {
                Class::Elf32 => offset & 0xffff_ffff,
                Class::Elf64 => offset,
            };
            out.push(Reloc {
                offset,
                rtype,
                sym,
                addend: rela.then_some(addend),
            });
        }
        done += group_size;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sleb(v: i64) -> Vec<u8> {
        let mut out = Vec::new();
        let mut v = v;
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            let done = (v == 0 && byte & 0x40 == 0) || (v == -1 && byte & 0x40 != 0);
            out.push(if done { byte } else { byte | 0x80 });
            if done {
                return out;
            }
        }
    }

    #[test]
    fn sleb128_roundtrip() {
        for v in [
            0,
            1,
            -1,
            63,
            64,
            -64,
            -65,
            127,
            128,
            1 << 40,
            -(1 << 40),
            i64::MAX,
            i64::MIN,
        ] {
            let enc = sleb(v);
            let mut pos = 0;
            assert_eq!(sleb128(&enc, &mut pos).unwrap(), v, "value {v}");
            assert_eq!(pos, enc.len());
        }
        assert!(sleb128(&[0x80], &mut 0).is_err());
    }

    #[test]
    fn aps2_grouped_relative_rela() {
        // 3 R_AARCH64_RELATIVE (1027) relocs at 0x1000, 0x1008, 0x1010 with
        // addends 0x10, 0x20, 0x30, grouped by info and offset delta.
        let mut s = Vec::new();
        for v in [3, 0x1000 - 8, 3, 1 | 2 | 8, 8, 1027, 0x10, 0x10, 0x10] {
            s.extend(sleb(v));
        }
        let mut out = Vec::new();
        decode_aps2(&s, true, Class::Elf64, &mut out).unwrap();
        let got: Vec<_> = out.iter().map(|r| (r.offset, r.rtype, r.addend)).collect();
        assert_eq!(
            got,
            vec![
                (0x1000, 1027, Some(0x10)),
                (0x1008, 1027, Some(0x20)),
                (0x1010, 1027, Some(0x30))
            ]
        );
    }

    #[test]
    fn aps2_ungrouped_rel_and_group_addend() {
        // REL: 2 relocs, each with its own offset delta and info.
        let mut s = Vec::new();
        for v in [2, 0, 2, 0, 0x100, (5 << 8) | 22, 4, (6 << 8) | 21] {
            s.extend(sleb(v));
        }
        let mut out = Vec::new();
        decode_aps2(&s, false, Class::Elf32, &mut out).unwrap();
        assert_eq!(
            out,
            vec![
                Reloc {
                    offset: 0x100,
                    rtype: 22,
                    sym: 5,
                    addend: None
                },
                Reloc {
                    offset: 0x104,
                    rtype: 21,
                    sym: 6,
                    addend: None
                }
            ]
        );
        // RELA with a per-group addend, then a group without addend resets it.
        let mut s = Vec::new();
        for v in [3, 0, 2, 1 | 2 | 4 | 8, 8, 257, 0x40, 1, 1 | 2, 8, 1025] {
            s.extend(sleb(v));
        }
        let mut out = Vec::new();
        decode_aps2(&s, true, Class::Elf64, &mut out).unwrap();
        let got: Vec<_> = out.iter().map(|r| (r.offset, r.addend)).collect();
        assert_eq!(got, vec![(8, Some(0x40)), (16, Some(0x40)), (24, Some(0))]);
        // A REL stream must not carry addends.
        let mut s = Vec::new();
        for v in [1, 0, 1, 4 | 8 | 1 | 2, 4, 2, 7] {
            s.extend(sleb(v));
        }
        assert!(decode_aps2(&s, false, Class::Elf32, &mut Vec::new()).is_err());
    }

    #[test]
    fn rejects_bad_headers() {
        assert!(matches!(ElfImage::parse(b"nope"), Err(ParseError::NotElf)));
        let mut h = vec![0u8; 64];
        h[..4].copy_from_slice(b"\x7fELF");
        h[4] = 3;
        h[5] = 1;
        assert!(matches!(
            ElfImage::parse(&h),
            Err(ParseError::Unsupported(_))
        ));
        h[4] = 2;
        h[16] = 3;
        h[18] = 62; // x86-64
        assert!(matches!(
            ElfImage::parse(&h),
            Err(ParseError::Unsupported(_))
        ));
    }
}
