//! Host implementations of `libdl.so`.
//!
//! In Bionic these functions are provided by the linker itself. `libdl.so`
//! on disk only holds stubs. [`install`] registers host callbacks and binds
//! every import of these names to them through linker overrides.
//!
//! Handles returned by `dlopen` are the module's start address.

use rustidbg_core::{Arch, Emulator, Error, HostFn, Reg, Result};

use crate::linker::{load_library, SharedLinker, SymKind};

/// Fake handle returned by `dlopen(NULL)`: global lookup.
const MAIN_HANDLE: u64 = 1;
const RTLD_NOLOAD: u64 = 4;
const DLERROR_BUF: usize = 512;

fn rtld_default(arch: Arch) -> u64 {
    match arch {
        Arch::Arm32 => 0xffff_ffff,
        Arch::Arm64 => 0,
    }
}

fn rtld_next(arch: Arch) -> u64 {
    match arch {
        Arch::Arm32 => 0xffff_fffe,
        Arch::Arm64 => u64::MAX,
    }
}

fn rtld_global(arch: Arch) -> u64 {
    match arch {
        Arch::Arm32 => 2,
        Arch::Arm64 => 0x100,
    }
}

/// Register the libdl functions and bind imports of them to the host versions.
pub fn install(emu: &mut Emulator, linker: &SharedLinker) -> Result<()> {
    let arch = emu.arch();
    let errbuf = emu.mmap(0, 0x1000, rustidbg_core::Perm::RW, "[anon:dlerror]", false)?;

    let add = |emu: &mut Emulator, name: &str, f: Box<HostFn>| -> Result<()> {
        let addr = emu.register_callback(name, f)?;
        linker.borrow_mut().add_override(name, addr);
        Ok(())
    };

    let dlopen = {
        let l = linker.clone();
        move |emu: &mut Emulator, name_ptr: u64, flags: u64| -> Result<u64> {
            if name_ptr == 0 {
                return Ok(MAIN_HANDLE);
            }
            let name = emu.read_string(name_ptr)?;
            if flags & RTLD_NOLOAD != 0 {
                let l = l.borrow();
                return Ok(l
                    .find_module(&name)
                    .and_then(|id| l.module(id))
                    .map_or(0, |m| m.start));
            }
            let global = flags & rtld_global(arch) != 0;
            match load_library(&l, emu, &name, global) {
                Ok(id) => Ok(l.borrow().module(id).map_or(0, |m| m.start)),
                Err(
                    e @ (Error::Exit(_)
                    | Error::Backend { .. }
                    | Error::Exception { .. }
                    | Error::Callback { .. }),
                ) => {
                    // A constructor crashed: that is not a dlopen failure.
                    Err(e)
                }
                Err(e) => {
                    log::info!("dlopen(\"{name}\") failed: {e}");
                    l.borrow_mut().dl_error = Some(format!("dlopen failed: {e}"));
                    Ok(0)
                }
            }
        }
    };
    let dlopen = std::rc::Rc::new(dlopen);
    {
        let d = dlopen.clone();
        add(
            emu,
            "dlopen",
            Box::new(move |emu| d(emu, emu.arg(0)?, emu.arg(1)?)),
        )?;
        let d = dlopen.clone();
        add(
            emu,
            "android_dlopen_ext",
            Box::new(move |emu| d(emu, emu.arg(0)?, emu.arg(1)?)),
        )?;
    }

    let l = linker.clone();
    add(
        emu,
        "dlsym",
        Box::new(move |emu| {
            let handle = emu.arg(0)?;
            let name = emu.read_string(emu.arg(1)?)?;
            let found = {
                let l = l.borrow();
                if handle == rtld_default(arch) || handle == MAIN_HANDLE {
                    Ok(l.lookup_global(&name))
                } else if handle == rtld_next(arch) {
                    let lr = emu.reg(Reg::Lr)?;
                    Ok(l.module_at(lr).and_then(|m| l.lookup_next(m.id, &name)))
                } else if let Some(m) = l.module_by_handle(handle) {
                    Ok(match l.overrides(&name) {
                        Some(_) => l.lookup_global(&name),
                        None => l.lookup_in(m.id, &name),
                    })
                } else {
                    Err(format!("dlsym: invalid handle {handle:#x}"))
                }
            };
            let found = match found {
                Ok(f) => f,
                Err(msg) => {
                    l.borrow_mut().dl_error = Some(msg);
                    return Ok(0);
                }
            };
            match found {
                Some(s) if s.kind == SymKind::Ifunc => emu.call(s.addr, &[0]),
                Some(s) => Ok(s.addr),
                None => {
                    l.borrow_mut().dl_error = Some(format!("undefined symbol: {name}"));
                    Ok(0)
                }
            }
        }),
    )?;

    let l = linker.clone();
    add(
        emu,
        "dlerror",
        Box::new(move |emu| {
            let Some(msg) = l.borrow_mut().dl_error.take() else {
                return Ok(0);
            };
            let mut bytes = msg.into_bytes();
            bytes.truncate(DLERROR_BUF - 1);
            emu.write_cstr(errbuf, &bytes)?;
            Ok(errbuf)
        }),
    )?;

    add(emu, "dlclose", Box::new(|_| Ok(0)))?;

    let l = linker.clone();
    add(
        emu,
        "dladdr",
        Box::new(move |emu| {
            let addr = emu.arg(0)?;
            let info = emu.arg(1)?;
            let w = emu.ptr_size();
            let (fname, fbase, sname, saddr) = {
                let l = l.borrow();
                let Some(m) = l.module_at(addr) else {
                    return Ok(0);
                };
                let s = m.symbol_at(addr);
                (
                    m.path_ptr(),
                    m.start,
                    s.map_or(0, |s| s.name_ptr),
                    s.map_or(0, |s| s.addr),
                )
            };
            emu.write_ptr(info, fname)?;
            emu.write_ptr(info + w, fbase)?;
            emu.write_ptr(info + 2 * w, sname)?;
            emu.write_ptr(info + 3 * w, saddr)?;
            Ok(1)
        }),
    )?;

    let l = linker.clone();
    add(
        emu,
        "dl_iterate_phdr",
        Box::new(move |emu| {
            let cb = emu.arg(0)?;
            let data = emu.arg(1)?;
            let w = emu.ptr_size();
            // struct dl_phdr_info { Addr dlpi_addr; const char* dlpi_name;
            //                       const Phdr* dlpi_phdr; Half dlpi_phnum; };
            let size = 4 * w;
            let infos: Vec<(u64, u64, u64, u16)> = l
                .borrow()
                .modules()
                .map(|m| (m.base, m.path_ptr(), m.phdr, m.phnum))
                .collect();
            // Build the struct on the guest stack, below the caller's frame.
            // Nested guest calls start 0x100 below SP, under this area.
            let info = (emu.reg(Reg::Sp)? - 0x40) & !0xf;
            let mut ret = 0;
            for (base, name, phdr, phnum) in infos {
                emu.write_ptr(info, base)?;
                emu.write_ptr(info + w, name)?;
                emu.write_ptr(info + 2 * w, phdr)?;
                emu.write_ptr(info + 3 * w, phnum as u64)?;
                ret = emu.call(cb, &[info, size, data])?;
                if emu.arch() == Arch::Arm32 {
                    ret &= 0xffff_ffff;
                }
                if ret != 0 {
                    break;
                }
            }
            Ok(ret)
        }),
    )?;

    if arch == Arch::Arm32 {
        let l = linker.clone();
        add(
            emu,
            "dl_unwind_find_exidx",
            Box::new(move |emu| {
                let pc = emu.arg(0)?;
                let pcount = emu.arg(1)?;
                let found = l.borrow().module_at(pc).and_then(|m| m.exidx);
                match found {
                    Some((addr, count)) => {
                        emu.write_u32(pcount, count as u32)?;
                        Ok(addr)
                    }
                    None => {
                        emu.write_u32(pcount, 0)?;
                        Ok(0)
                    }
                }
            }),
        )?;
    }

    let l = linker.clone();
    add(
        emu,
        "android_get_application_target_sdk_version",
        Box::new(move |_| Ok(l.borrow().target_sdk_version as u64)),
    )?;
    let l = linker.clone();
    add(
        emu,
        "android_set_application_target_sdk_version",
        Box::new(move |emu| {
            l.borrow_mut().target_sdk_version = emu.arg(0)? as u32;
            Ok(0)
        }),
    )?;
    add(
        emu,
        "android_get_LD_LIBRARY_PATH",
        Box::new(|emu| {
            let (buf, len) = (emu.arg(0)?, emu.arg(1)?);
            if len > 0 {
                emu.write_u8(buf, 0)?;
            }
            Ok(0)
        }),
    )?;
    add(emu, "android_update_LD_LIBRARY_PATH", Box::new(|_| Ok(0)))?;
    Ok(())
}
