//! The emulated dynamic linker.
//!
//! Loading follows Bionic's linker:
//!
//! 1. Breadth-first walk of `DT_NEEDED`, mapping every new library.
//! 2. Relocation of each new library. Symbols are looked up in this order:
//!    the library itself if `DT_SYMBOLIC`, then global libraries in load
//!    order, then the breadth-first dependency group of the library being
//!    opened. Relocations are applied to a host copy of the image, which is
//!    then written into the guest in one pass. `PT_GNU_RELRO` is made
//!    read-only afterwards.
//! 3. Constructors (`DT_INIT`, then `DT_INIT_ARRAY`), dependencies first.
//!
//! Steps 1 and 2 take `&mut Linker`. Step 3 and IFUNC resolution run guest
//! code, which may call back into `dlopen`, so [`Linker::load`] returns them
//! as [`Pending`] work. [`load_library`] runs it once the linker is no longer
//! borrowed.
//!
//! Improvements over unidbg:
//! - Android packed relocations (APS2) and RELR.
//! - IFUNC and `R_*_IRELATIVE`.
//! - Rollback when a load fails.
//! - Calling a missing strong import fails with an error naming the symbol,
//!   instead of jumping to address 0.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::rc::Rc;

use rustidbg_core::{page_ceil, page_floor, Arch, Emulator, Error, Perm, Result};

use crate::parse::{
    Class, ElfImage, ParseError, ET_EXEC, PF_R, PF_W, PF_X, PT_ARM_EXIDX, PT_GNU_EH_FRAME,
    PT_GNU_RELRO, PT_TLS, STB_LOCAL, STB_WEAK, STT_FUNC, STT_GNU_IFUNC, STT_OBJECT, STT_TLS,
};
use crate::reloc::{self, Kind};

/// Index of a module in the linker.
pub type ModuleId = usize;

/// A shared linker. Host callbacks such as `dlopen` keep a clone of it.
pub type SharedLinker = Rc<RefCell<Linker>>;

const SHN_ABS: u16 = 0xfff1;

/// A library file to load.
#[derive(Debug, Clone)]
pub struct LibraryFile {
    /// Path of the file as seen by the guest, for example `/system/lib64/libc.so`.
    pub path: String,
    pub data: Vec<u8>,
}

/// Locates libraries by name (`DT_NEEDED` entries, `dlopen` arguments).
pub trait LibraryResolver {
    fn resolve(&self, name: &str, arch: Arch) -> Option<LibraryFile>;
}

/// Resolves libraries from host directories, each mapped to a guest directory.
#[derive(Debug, Default, Clone)]
pub struct DirResolver {
    dirs: Vec<(PathBuf, String)>,
}

impl DirResolver {
    pub fn new() -> Self {
        Self::default()
    }

    /// Search `host_dir`. Files found there appear in the guest as `guest_dir/<name>`.
    pub fn add(&mut self, host_dir: impl Into<PathBuf>, guest_dir: &str) -> &mut Self {
        self.dirs
            .push((host_dir.into(), guest_dir.trim_end_matches('/').to_string()));
        self
    }
}

fn basename(name: &str) -> &str {
    name.rsplit('/').next().unwrap_or(name)
}

impl LibraryResolver for DirResolver {
    fn resolve(&self, name: &str, _arch: Arch) -> Option<LibraryFile> {
        let base = basename(name);
        self.dirs.iter().find_map(|(host, guest)| {
            let data = std::fs::read(host.join(base)).ok()?;
            Some(LibraryFile {
                path: format!("{guest}/{base}"),
                data,
            })
        })
    }
}

/// The kind of an exported symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymKind {
    Func,
    Object,
    /// GNU indirect function: the address is a resolver to call.
    Ifunc,
    Other,
}

/// An exported (defined, non-local) dynamic symbol.
#[derive(Debug, Clone)]
pub struct Symbol {
    pub name: String,
    /// Absolute address. On ARM32, Thumb functions have bit 0 set.
    pub addr: u64,
    pub size: u64,
    pub kind: SymKind,
    /// Guest address of the symbol's name in the module's string table.
    pub name_ptr: u64,
    pub weak: bool,
}

/// A loaded library.
#[derive(Debug)]
pub struct Module {
    pub id: ModuleId,
    /// SONAME, or the file name if there is none.
    pub name: String,
    /// Guest path.
    pub path: String,
    /// Load bias: runtime address minus link-time virtual address.
    pub base: u64,
    /// First mapped address.
    pub start: u64,
    /// Mapped size.
    pub size: u64,
    /// Entry point (absolute), for executables.
    pub entry: u64,
    /// Guest address of the program header table, if mapped.
    pub phdr: u64,
    pub phnum: u16,
    pub needed_names: Vec<String>,
    /// Resolved `DT_NEEDED` dependencies.
    pub needed: Vec<ModuleId>,
    /// `PT_ARM_EXIDX` address and entry count (ARM32 unwinding).
    pub exidx: Option<(u64, u64)>,
    /// `PT_GNU_EH_FRAME` address.
    pub eh_frame_hdr: Option<u64>,
    /// Whether the module is in the global lookup group.
    pub global: bool,
    pub ref_count: u32,
    initialized: bool,
    symbolic: bool,
    path_ptr: u64,
    init: Option<u64>,
    init_array: Option<(u64, u64)>,
    exports: HashMap<String, Symbol>,
    /// Exports sorted by address, for `dladdr`.
    by_addr: Vec<(u64, u64, String)>,
    elf: Option<ElfImage>,
}

impl Module {
    /// An exported symbol by name.
    pub fn symbol(&self, name: &str) -> Option<&Symbol> {
        self.exports.get(name)
    }

    /// All exported symbols.
    pub fn symbols(&self) -> impl Iterator<Item = &Symbol> {
        self.exports.values()
    }

    pub fn contains(&self, addr: u64) -> bool {
        addr >= self.start && addr < self.start + self.size
    }

    /// The exported symbol whose range contains `addr`.
    pub fn symbol_at(&self, addr: u64) -> Option<&Symbol> {
        let idx = self.by_addr.partition_point(|(a, _, _)| *a <= addr);
        self.by_addr[..idx]
            .iter()
            .rev()
            .find(|(a, size, _)| addr < a + (*size).max(1))
            .and_then(|(_, _, name)| self.exports.get(name))
    }

    /// Guest address of the path string.
    pub fn path_ptr(&self) -> u64 {
        self.path_ptr
    }
}

/// Guest work left after [`Linker::load`]: IFUNC resolvers and constructors.
#[derive(Debug, Default)]
#[must_use = "pending constructors must be run with run_pending"]
pub struct Pending {
    /// `(slot address, resolver address)`. The resolver's result is stored in the slot.
    pub irelative: Vec<(u64, u64)>,
    /// Constructors to call, in order.
    pub inits: Vec<u64>,
}

/// Result of [`Linker::load`].
#[derive(Debug)]
pub struct Loaded {
    pub id: ModuleId,
    pub pending: Pending,
}

/// The dynamic linker state.
pub struct Linker {
    arch: Arch,
    modules: Vec<Module>,
    resolver: Box<dyn LibraryResolver>,
    files: HashMap<String, LibraryFile>,
    overrides: HashMap<String, u64>,
    unresolved: HashMap<String, u64>,
    init_args: [u64; 3],
    arena: (u64, u64),
    /// Last `dlerror` message.
    pub(crate) dl_error: Option<String>,
    /// Fail when a strong import cannot be resolved, instead of binding it to a trap.
    pub strict: bool,
    /// Value returned by `android_get_application_target_sdk_version`.
    pub target_sdk_version: u32,
}

fn parse_err(path: &str) -> impl Fn(ParseError) -> Error + '_ {
    move |e| Error::Other(format!("{path}: {e}"))
}

impl Linker {
    pub fn new(arch: Arch, resolver: Box<dyn LibraryResolver>) -> Self {
        Self {
            arch,
            modules: Vec::new(),
            resolver,
            files: HashMap::new(),
            overrides: HashMap::new(),
            unresolved: HashMap::new(),
            init_args: [0; 3],
            arena: (0, 0),
            dl_error: None,
            strict: false,
            target_sdk_version: 23,
        }
    }

    /// Wrap in an `Rc<RefCell<_>>`.
    pub fn shared(self) -> SharedLinker {
        Rc::new(RefCell::new(self))
    }

    pub fn arch(&self) -> Arch {
        self.arch
    }

    /// `(argc, argv, envp)` passed to constructors, as Bionic does.
    pub fn set_init_args(&mut self, argc: u64, argv: u64, envp: u64) {
        self.init_args = [argc, argv, envp];
    }

    /// Make an in-memory file loadable by name. It takes precedence over the resolver.
    pub fn add_file(&mut self, file: LibraryFile) {
        self.files.insert(basename(&file.path).to_string(), file);
    }

    /// Bind every import of `name`, and `dlsym` lookups of it, to `addr`
    /// (like `LD_PRELOAD`). Only affects libraries relocated afterwards.
    pub fn add_override(&mut self, name: &str, addr: u64) {
        self.overrides.insert(name.to_string(), addr);
    }

    pub fn overrides(&self, name: &str) -> Option<u64> {
        self.overrides.get(name).copied()
    }

    pub fn modules(&self) -> impl Iterator<Item = &Module> {
        self.modules.iter()
    }

    pub fn module(&self, id: ModuleId) -> Option<&Module> {
        self.modules.get(id)
    }

    /// A loaded module by name, file name or path.
    pub fn find_module(&self, name: &str) -> Option<ModuleId> {
        let base = basename(name);
        self.modules
            .iter()
            .find(|m| m.path == name || m.name == base || basename(&m.path) == base)
            .map(|m| m.id)
    }

    /// The module whose mapping contains `addr`.
    pub fn module_at(&self, addr: u64) -> Option<&Module> {
        self.modules.iter().find(|m| m.contains(addr))
    }

    /// The module whose handle (start address) is `handle`.
    pub fn module_by_handle(&self, handle: u64) -> Option<&Module> {
        self.modules.iter().find(|m| m.start == handle)
    }

    /// Search exports of `ids` in order.
    fn search(&self, ids: &[ModuleId], name: &str) -> Option<&Symbol> {
        ids.iter().find_map(|&i| self.modules[i].exports.get(name))
    }

    /// The breadth-first dependency group rooted at `root`.
    pub fn bfs_group(&self, root: ModuleId) -> Vec<ModuleId> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let mut q = VecDeque::from([root]);
        while let Some(id) = q.pop_front() {
            if !seen.insert(id) {
                continue;
            }
            out.push(id);
            q.extend(self.modules[id].needed.iter().copied());
        }
        out
    }

    /// Global lookup (`RTLD_DEFAULT`): overrides, then every module in load order.
    pub fn lookup_global(&self, name: &str) -> Option<Symbol> {
        if let Some(addr) = self.overrides(name) {
            return Some(override_symbol(name, addr));
        }
        let ids: Vec<ModuleId> = (0..self.modules.len()).collect();
        self.search(&ids, name).cloned()
    }

    /// Lookup in the dependency group of `id` (`dlsym(handle, name)`).
    pub fn lookup_in(&self, id: ModuleId, name: &str) -> Option<Symbol> {
        let group = self.bfs_group(id);
        self.search(&group, name).cloned()
    }

    /// Lookup in modules loaded after `caller` (`RTLD_NEXT`).
    pub fn lookup_next(&self, caller: ModuleId, name: &str) -> Option<Symbol> {
        let ids: Vec<ModuleId> = (caller + 1..self.modules.len()).collect();
        self.search(&ids, name).cloned()
    }

    /// Copy a string into a linker-owned guest arena. The memory is never freed.
    pub fn alloc_string(&mut self, emu: &mut Emulator, s: &str) -> Result<u64> {
        let need = s.len() as u64 + 1;
        if self.arena.1 - self.arena.0 < need {
            let size = page_ceil(need.max(0x4000));
            let a = emu.mmap(0, size, Perm::RW, "[anon:linker_alloc]", false)?;
            self.arena = (a, a + size);
        }
        let at = self.arena.0;
        emu.write_cstr(at, s.as_bytes())?;
        self.arena.0 += need;
        Ok(at)
    }

    /// Load `name` and its dependencies. Returns immediately if already loaded.
    /// Run the returned [`Pending`] work with [`run_pending`].
    pub fn load(&mut self, emu: &mut Emulator, name: &str, global: bool) -> Result<Loaded> {
        if let Some(id) = self.find_module(name) {
            let m = &mut self.modules[id];
            m.ref_count += 1;
            m.global |= global;
            return Ok(Loaded {
                id,
                pending: Pending::default(),
            });
        }
        let first_new = self.modules.len();
        match self.load_tree(emu, name, global) {
            Ok(l) => Ok(l),
            Err(e) => {
                // Roll back every library mapped by this load.
                for m in self.modules.drain(first_new..) {
                    let _ = emu.unmap(m.start, m.size);
                }
                for ms in &mut self.modules {
                    ms.needed.retain(|&d| d < first_new);
                }
                Err(e)
            }
        }
    }

    fn load_tree(&mut self, emu: &mut Emulator, name: &str, global: bool) -> Result<Loaded> {
        let first_new = self.modules.len();
        let mut root = None;
        let mut queue: VecDeque<(String, Option<ModuleId>)> =
            VecDeque::from([(name.to_string(), None)]);
        while let Some((n, parent)) = queue.pop_front() {
            let id = match self.find_module(&n) {
                Some(id) => id,
                None => {
                    let file = self
                        .files
                        .get(basename(&n))
                        .cloned()
                        .or_else(|| self.resolver.resolve(&n, self.arch))
                        .ok_or_else(|| {
                            let by = parent.map(|p| self.modules[p].name.clone());
                            Error::Other(match by {
                                Some(by) => {
                                    format!("library \"{n}\" not found (needed by \"{by}\")")
                                }
                                None => format!("library \"{n}\" not found"),
                            })
                        })?;
                    let id = self.map_module(emu, file, global)?;
                    for dep in self.modules[id].needed_names.clone() {
                        queue.push_back((dep, Some(id)));
                    }
                    id
                }
            };
            match parent {
                Some(p) => {
                    if p != id && !self.modules[p].needed.contains(&id) {
                        self.modules[p].needed.push(id);
                    }
                }
                None => root = Some(id),
            }
        }
        let root = root.expect("root module");
        self.modules[root].ref_count += 1;

        let scope = self.bfs_group(root);
        let mut pending = Pending::default();
        for id in first_new..self.modules.len() {
            self.relocate(emu, id, &scope, &mut pending)?;
        }
        let mut visited = HashSet::new();
        self.collect_inits(emu, root, &mut visited, &mut pending.inits)?;
        Ok(Loaded { id: root, pending })
    }

    fn map_module(
        &mut self,
        emu: &mut Emulator,
        file: LibraryFile,
        global: bool,
    ) -> Result<ModuleId> {
        let path = file.path.clone();
        let elf = ElfImage::parse(&file.data).map_err(parse_err(&path))?;
        let expected = match self.arch {
            Arch::Arm32 => Class::Elf32,
            Arch::Arm64 => Class::Elf64,
        };
        if elf.class != expected {
            return Err(Error::Other(format!(
                "{path}: {:?} library cannot be loaded into a {:?} process",
                elf.class, self.arch
            )));
        }
        if elf.phdr(PT_TLS).is_some() {
            log::warn!("{path}: PT_TLS present; ELF TLS is not supported yet (Bionic only added it in Android Q)");
        }
        let span = elf.image.len() as u64;
        let start = if elf.e_type == ET_EXEC {
            emu.map_fixed(elf.min_vaddr, span, Perm::NONE, &path)?;
            elf.min_vaddr
        } else {
            emu.mmap(0, span, Perm::NONE, &path, false)?
        };
        let base = start.wrapping_sub(elf.min_vaddr);
        let name = elf.soname().unwrap_or_else(|| basename(&path).to_string());
        let needed_names = elf.needed().map_err(parse_err(&path))?;

        let mut exports: HashMap<String, Symbol> = HashMap::new();
        for i in 1..elf.symbol_count() as u32 {
            let sym = elf.symbol(i).map_err(parse_err(&path))?;
            if sym.is_undefined() || sym.bind() == STB_LOCAL || sym.sym_type() == STT_TLS {
                continue;
            }
            let sname = elf.string(sym.name as u64).map_err(parse_err(&path))?;
            if sname.is_empty() {
                continue;
            }
            let hidden = elf.symbol_hidden(i);
            if hidden && exports.contains_key(&sname) {
                continue;
            }
            let kind = match sym.sym_type() {
                STT_FUNC => SymKind::Func,
                STT_OBJECT => SymKind::Object,
                STT_GNU_IFUNC => SymKind::Ifunc,
                _ => SymKind::Other,
            };
            let addr = if sym.shndx == SHN_ABS {
                sym.value
            } else {
                self.arch.mask(base.wrapping_add(sym.value))
            };
            let s = Symbol {
                name: sname.clone(),
                addr,
                size: sym.size,
                kind,
                name_ptr: self
                    .arch
                    .mask(base.wrapping_add(elf.dynamic.strtab + sym.name as u64)),
                weak: sym.bind() == STB_WEAK,
            };
            if !hidden || !exports.contains_key(&sname) {
                exports.insert(sname, s);
            }
        }
        let mut by_addr: Vec<(u64, u64, String)> = exports
            .values()
            .filter(|s| s.kind != SymKind::Other || s.size > 0)
            .map(|s| (s.addr & !1, s.size, s.name.clone()))
            .collect();
        by_addr.sort();

        let id = self.modules.len();
        let path_ptr = self.alloc_string(emu, &path)?;
        let m = Module {
            id,
            name,
            path,
            base,
            start,
            size: span,
            entry: self.arch.mask(base.wrapping_add(elf.entry)),
            phdr: elf.phdr_vaddr().map(|v| base.wrapping_add(v)).unwrap_or(0),
            phnum: elf.phdrs.len() as u16,
            needed_names,
            needed: Vec::new(),
            exidx: elf
                .phdr(PT_ARM_EXIDX)
                .map(|p| (base.wrapping_add(p.vaddr), p.memsz / 8)),
            eh_frame_hdr: elf
                .phdr(PT_GNU_EH_FRAME)
                .map(|p| base.wrapping_add(p.vaddr)),
            global,
            ref_count: 0,
            initialized: false,
            symbolic: elf.dynamic.symbolic,
            path_ptr,
            init: elf.dynamic.init.map(|a| base.wrapping_add(a)),
            init_array: elf
                .dynamic
                .init_array
                .map(|(a, n)| (base.wrapping_add(a), n)),
            exports,
            by_addr,
            elf: Some(elf),
        };
        log::debug!(
            "mapped {} at {:#x}..{:#x}",
            m.path,
            m.start,
            m.start + m.size
        );
        self.modules.push(m);
        Ok(id)
    }

    /// Resolve symbol `index` of module `id` for relocation.
    /// Returns `(address, is_ifunc)`.
    fn resolve(
        &mut self,
        emu: &mut Emulator,
        id: ModuleId,
        elf: &ElfImage,
        index: u32,
        scope: &[ModuleId],
    ) -> Result<(u64, bool)> {
        let m = &self.modules[id];
        let sym = elf.symbol(index).map_err(parse_err(&m.path))?;
        let local_value = || {
            let v = if sym.shndx == SHN_ABS {
                sym.value
            } else {
                m.base.wrapping_add(sym.value)
            };
            (self.arch.mask(v), sym.sym_type() == STT_GNU_IFUNC)
        };
        if sym.bind() == STB_LOCAL {
            return Ok(local_value());
        }
        let name = elf.string(sym.name as u64).map_err(parse_err(&m.path))?;
        if let Some(a) = self.overrides(&name) {
            return Ok((a, false));
        }
        let mut order: Vec<ModuleId> = Vec::with_capacity(self.modules.len() + 1);
        if m.symbolic {
            order.push(id);
        }
        order.extend(self.modules.iter().filter(|x| x.global).map(|x| x.id));
        order.extend_from_slice(scope);
        if let Some(s) = self.search(&order, &name) {
            return Ok((s.addr, s.kind == SymKind::Ifunc));
        }
        if !sym.is_undefined() {
            return Ok(local_value());
        }
        if sym.bind() == STB_WEAK {
            return Ok((0, false));
        }
        let path = m.path.clone();
        if self.strict {
            return Err(Error::Other(format!(
                "{path}: cannot locate symbol \"{name}\""
            )));
        }
        log::warn!("{path}: symbol \"{name}\" not found; calls to it will fail");
        Ok((self.unresolved_stub(emu, &name)?, false))
    }

    fn unresolved_stub(&mut self, emu: &mut Emulator, name: &str) -> Result<u64> {
        if let Some(&a) = self.unresolved.get(name) {
            return Ok(a);
        }
        let n = name.to_string();
        let a = emu.register_callback(&format!("unresolved:{name}"), move |_| {
            Err(Error::Other(format!("call to unresolved symbol \"{n}\"")))
        })?;
        self.unresolved.insert(name.to_string(), a);
        Ok(a)
    }

    fn relocate(
        &mut self,
        emu: &mut Emulator,
        id: ModuleId,
        scope: &[ModuleId],
        pending: &mut Pending,
    ) -> Result<()> {
        let mut elf = self.modules[id]
            .elf
            .take()
            .expect("module already relocated");
        let (base, start, path) = {
            let m = &self.modules[id];
            (m.base, m.start, m.path.clone())
        };
        let arch = self.arch;
        let pe = parse_err(&path);
        let relocs = elf.relocations().map_err(&pe)?;
        let mut copies = Vec::new();
        for r in relocs {
            let kind = reloc::kind(arch, r.rtype);
            let p = arch.mask(base.wrapping_add(r.offset));
            let a = match r.addend {
                Some(a) => a as u64,
                None if reloc::rel_uses_inplace_addend(kind) => {
                    elf.read_word(r.offset).map_err(&pe)?
                }
                None => 0,
            };
            let (s, ifunc) =
                if r.sym != 0 && !matches!(kind, Kind::Relative | Kind::IRelative | Kind::None) {
                    self.resolve(emu, id, &elf, r.sym, scope)?
                } else {
                    (0, false)
                };
            if ifunc && matches!(kind, Kind::Abs | Kind::Slot) {
                pending.irelative.push((p, s));
                continue;
            }
            let word = |v: u64| arch.mask(v);
            match kind {
                Kind::None => {}
                Kind::Abs | Kind::Slot => elf
                    .write_word(r.offset, word(s.wrapping_add(a)))
                    .map_err(&pe)?,
                Kind::Abs32 => {
                    let v = s.wrapping_add(a);
                    elf.write_bytes(r.offset, &(v as u32).to_le_bytes())
                        .map_err(&pe)?
                }
                Kind::Abs16 => {
                    let v = s.wrapping_add(a);
                    elf.write_bytes(r.offset, &(v as u16).to_le_bytes())
                        .map_err(&pe)?
                }
                Kind::Pc => elf
                    .write_word(r.offset, word(s.wrapping_add(a).wrapping_sub(p)))
                    .map_err(&pe)?,
                Kind::Pc32 => {
                    let v = s.wrapping_add(a).wrapping_sub(p);
                    elf.write_bytes(r.offset, &(v as u32).to_le_bytes())
                        .map_err(&pe)?
                }
                Kind::Pc16 => {
                    let v = s.wrapping_add(a).wrapping_sub(p);
                    elf.write_bytes(r.offset, &(v as u16).to_le_bytes())
                        .map_err(&pe)?
                }
                Kind::Relative => elf
                    .write_word(r.offset, word(base.wrapping_add(a)))
                    .map_err(&pe)?,
                Kind::IRelative => pending.irelative.push((p, word(base.wrapping_add(a)))),
                Kind::Copy => {
                    let sym = elf.symbol(r.sym).map_err(&pe)?;
                    copies.push((r.offset, s, sym.size));
                }
                Kind::Tls => {
                    log::warn!(
                        "{path}: TLS relocation type {} at {:#x} is not supported",
                        r.rtype,
                        r.offset
                    );
                }
                Kind::Unknown => {
                    return Err(Error::Other(format!(
                        "{path}: unknown relocation type {} at {:#x}",
                        r.rtype, r.offset
                    )))
                }
            }
        }
        for t in elf.relr_targets().map_err(&pe)? {
            let v = elf.read_word(t).map_err(&pe)?;
            elf.write_word(t, arch.mask(v.wrapping_add(base)))
                .map_err(&pe)?;
        }
        for (offset, src, size) in copies {
            let bytes = self.read_symbol_bytes(emu, src, size)?;
            elf.write_bytes(offset, &bytes).map_err(&pe)?;
        }

        emu.write_bytes(start, &elf.image)?;

        // Page protections: union of the flags of every segment touching a page.
        let mut pages: BTreeMap<u64, Perm> = BTreeMap::new();
        for p in elf.loads() {
            let mut perm = Perm::NONE;
            if p.flags & PF_R != 0 {
                perm |= Perm::READ;
            }
            if p.flags & PF_W != 0 {
                perm |= Perm::WRITE;
            }
            if p.flags & PF_X != 0 {
                perm |= Perm::EXEC;
            }
            let lo = page_floor(base.wrapping_add(p.vaddr));
            let hi = page_ceil(base.wrapping_add(p.vaddr + p.memsz));
            let mut a = lo;
            while a < hi {
                *pages.entry(a).or_insert(Perm::NONE) |= perm;
                a += 0x1000;
            }
        }
        let mut run: Option<(u64, u64, Perm)> = None;
        for (&page, &perm) in &pages {
            match run {
                Some((s, e, p)) if e == page && p == perm => run = Some((s, e + 0x1000, p)),
                _ => {
                    if let Some((s, e, p)) = run {
                        emu.protect(s, e - s, p)?;
                    }
                    run = Some((page, page + 0x1000, perm));
                }
            }
        }
        if let Some((s, e, p)) = run {
            emu.protect(s, e - s, p)?;
        }
        if let Some(relro) = elf.phdr(PT_GNU_RELRO) {
            let lo = page_floor(base.wrapping_add(relro.vaddr));
            let hi = page_floor(base.wrapping_add(relro.vaddr + relro.memsz));
            if hi > lo {
                emu.protect(lo, hi - lo, Perm::READ)?;
            }
        }
        Ok(())
    }

    /// Bytes of a symbol for `R_*_COPY`, from the defining module's pending
    /// image or from guest memory.
    fn read_symbol_bytes(&self, emu: &Emulator, addr: u64, size: u64) -> Result<Vec<u8>> {
        if let Some(m) = self.module_at(addr) {
            if let Some(elf) = &m.elf {
                let vaddr = addr.wrapping_sub(m.base);
                return elf
                    .read(vaddr, size)
                    .map(<[u8]>::to_vec)
                    .map_err(|e| Error::Other(e.to_string()));
            }
        }
        emu.read_bytes(addr, size as usize)
    }

    fn collect_inits(
        &mut self,
        emu: &Emulator,
        id: ModuleId,
        visited: &mut HashSet<ModuleId>,
        out: &mut Vec<u64>,
    ) -> Result<()> {
        if !visited.insert(id) || self.modules[id].initialized {
            return Ok(());
        }
        for dep in self.modules[id].needed.clone() {
            self.collect_inits(emu, dep, visited, out)?;
        }
        let m = &mut self.modules[id];
        // Marked before running, so a constructor that dlopens its own
        // library does not run it again (Bionic does the same).
        m.initialized = true;
        if let Some(f) = m.init {
            out.push(f);
        }
        if let Some((addr, n)) = m.init_array {
            let w = self.arch.pointer_size();
            for i in 0..n {
                let f = emu.read_ptr(addr + i * w)?;
                if f != 0 && f != self.arch.mask(u64::MAX) {
                    out.push(f);
                }
            }
        }
        Ok(())
    }

    /// Names of strong imports that could not be resolved and were bound to traps.
    pub fn unresolved_symbols(&self) -> Vec<String> {
        let mut v: Vec<String> = self.unresolved.keys().cloned().collect();
        v.sort();
        v
    }

    /// Constructor arguments `(argc, argv, envp)`.
    pub fn init_args(&self) -> [u64; 3] {
        self.init_args
    }
}

fn override_symbol(name: &str, addr: u64) -> Symbol {
    Symbol {
        name: name.to_string(),
        addr,
        size: 0,
        kind: SymKind::Func,
        name_ptr: 0,
        weak: false,
    }
}

/// Run IFUNC resolvers, then constructors.
pub fn run_pending(emu: &mut Emulator, pending: Pending, init_args: [u64; 3]) -> Result<()> {
    for (slot, resolver) in pending.irelative {
        let v = emu.call(resolver, &[0])?;
        emu.write_ptr(slot, v)?;
    }
    for f in pending.inits {
        log::debug!("calling constructor {f:#x}");
        emu.call(f, &init_args)?;
    }
    Ok(())
}

/// Load a library with its dependencies and run their constructors.
pub fn load_library(
    linker: &SharedLinker,
    emu: &mut Emulator,
    name: &str,
    global: bool,
) -> Result<ModuleId> {
    let (loaded, args) = {
        let mut l = linker.borrow_mut();
        let loaded = l.load(emu, name, global)?;
        (loaded, l.init_args())
    };
    run_pending(emu, loaded.pending, args)?;
    Ok(loaded.id)
}

/// Resolve `name` exported by module `id` (not its dependencies) to a callable
/// address, running the IFUNC resolver if needed.
pub fn symbol_address(
    linker: &SharedLinker,
    emu: &mut Emulator,
    id: ModuleId,
    name: &str,
) -> Result<Option<u64>> {
    let sym = linker
        .borrow()
        .module(id)
        .and_then(|m| m.symbol(name).cloned());
    match sym {
        Some(s) if s.kind == SymKind::Ifunc => Ok(Some(emu.call(s.addr, &[0])?)),
        Some(s) => Ok(Some(s.addr)),
        None => Ok(None),
    }
}
