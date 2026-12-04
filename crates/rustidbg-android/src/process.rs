//! Main-thread setup for Bionic (Android 6.0 layout).
//!
//! In Bionic, `__libc_preinit` (a constructor of `libc.so`) reads a
//! `KernelArgumentBlock*` from `TLS_SLOT_BIONIC_PREINIT`. It initializes
//! `environ`, `__progname`, `__libc_auxv` and the stack guard from it, and
//! registers the main thread found in `TLS_SLOT_THREAD_ID`. The real linker
//! prepares all of this, so the emulator does it here:
//!
//! ```text
//! TLS slots:  [0] SELF  [1] THREAD_ID -> pthread_internal_t  [2] ERRNO
//!             [3] BIONIC_PREINIT -> KernelArgumentBlock  [5] STACK_GUARD
//! KernelArgumentBlock { int argc; char** argv; char** envp; auxv_t* auxv; void* abort_message_ptr; }
//! ```

use rustidbg_core::{Arch, Emulator, Perm, Reg, Result};

use crate::AndroidConfig;

const TLS_SLOT_SELF: u64 = 0;
const TLS_SLOT_THREAD_ID: u64 = 1;
const TLS_SLOT_ERRNO: u64 = 2;
const TLS_SLOT_BIONIC_PREINIT: u64 = 3;
const TLS_SLOT_STACK_GUARD: u64 = 5;
const TLS_SLOTS: u64 = 64;

const AT_NULL: u64 = 0;
const AT_PHDR: u64 = 3;
const AT_PAGESZ: u64 = 6;
const AT_BASE: u64 = 7;
const AT_ENTRY: u64 = 9;
const AT_UID: u64 = 11;
const AT_EUID: u64 = 12;
const AT_GID: u64 = 13;
const AT_EGID: u64 = 14;
const AT_PLATFORM: u64 = 15;
const AT_HWCAP: u64 = 16;
const AT_CLKTCK: u64 = 17;
const AT_SECURE: u64 = 23;
const AT_RANDOM: u64 = 25;
const AT_HWCAP2: u64 = 26;
const AT_EXECFN: u64 = 31;

/// Addresses of the process structures set up for the main thread.
#[derive(Debug, Clone, Copy)]
pub struct ProcessInfo {
    pub tls: u64,
    pub thread: u64,
    pub errno_addr: u64,
    pub argc: u64,
    pub argv: u64,
    pub envp: u64,
    pub auxv: u64,
    pub args_block: u64,
}

/// A bump allocator over one mapping.
struct Bump<'a> {
    emu: &'a mut Emulator,
    cur: u64,
    end: u64,
}

impl Bump<'_> {
    fn alloc(&mut self, size: u64, align: u64) -> Result<u64> {
        let at = (self.cur + align - 1) & !(align - 1);
        if at + size > self.end {
            return Err(rustidbg_core::Error::Memory(
                "process setup area exhausted".into(),
            ));
        }
        self.cur = at + size;
        Ok(at)
    }

    fn string(&mut self, s: &str) -> Result<u64> {
        let at = self.alloc(s.len() as u64 + 1, 1)?;
        self.emu.write_cstr(at, s.as_bytes())?;
        Ok(at)
    }

    fn ptrs(&mut self, values: &[u64]) -> Result<u64> {
        let w = self.emu.ptr_size();
        let at = self.alloc(values.len() as u64 * w, w)?;
        for (i, &v) in values.iter().enumerate() {
            self.emu.write_ptr(at + i as u64 * w, v)?;
        }
        Ok(at)
    }
}

pub(crate) fn setup(emu: &mut Emulator, config: &AndroidConfig) -> Result<ProcessInfo> {
    let arch = emu.arch();
    let w = emu.ptr_size();
    let size = 0x4000;
    let base = emu.mmap(0, size, Perm::RW, "[anon:rustidbg:main_thread]", false)?;
    let mut b = Bump {
        emu,
        cur: base,
        end: base + size,
    };

    // pthread_internal_t of the main thread. Only `tid` (after next and prev)
    // needs a value. The rest of the struct is zeroed.
    let thread = b.alloc(0x800, 16)?;
    b.emu.write_u32(thread + 2 * w, config.linux.pid)?;

    let tls = b.alloc(TLS_SLOTS * w, 16)?;

    // Strings and vectors.
    let progname = b.string(&config.process_name)?;
    let execfn = b.string("/system/bin/app_process")?;
    let platform = b.string(match arch {
        Arch::Arm64 => "aarch64",
        Arch::Arm32 => "v7l",
    })?;
    let random = b.alloc(16, 16)?;
    let random_bytes: [u8; 16] = *b"rustidbg-random!";
    b.emu.write_bytes(random, &random_bytes)?;
    let argv = b.ptrs(&[progname, 0])?;
    let mut env_ptrs = Vec::new();
    for e in config.env.iter().filter(|e| e.contains('=')) {
        env_ptrs.push(b.string(e)?);
    }
    env_ptrs.push(0);
    let envp = b.ptrs(&env_ptrs)?;
    let hwcap = match arch {
        // FP | ASIMD | EVTSTRM | CPUID
        Arch::Arm64 => (1 << 0) | (1 << 1) | (1 << 2) | (1 << 11),
        // SWP HALF THUMB FAST_MULT VFP EDSP NEON VFPv3 TLS VFPv4 IDIVA IDIVT VFPD32 LPAE
        Arch::Arm32 => [0, 1, 2, 4, 6, 7, 12, 13, 15, 16, 17, 18, 19, 20]
            .iter()
            .fold(0u64, |acc, bit| acc | (1 << bit)),
    };
    let auxv = b.ptrs(&[
        AT_PHDR,
        0,
        AT_PAGESZ,
        0x1000,
        AT_BASE,
        0,
        AT_ENTRY,
        0,
        AT_UID,
        config.linux.uid as u64,
        AT_EUID,
        config.linux.uid as u64,
        AT_GID,
        config.linux.gid as u64,
        AT_EGID,
        config.linux.gid as u64,
        AT_PLATFORM,
        platform,
        AT_HWCAP,
        hwcap,
        AT_HWCAP2,
        0,
        AT_CLKTCK,
        100,
        AT_SECURE,
        0,
        AT_RANDOM,
        random,
        AT_EXECFN,
        execfn,
        AT_NULL,
        0,
    ])?;

    let args_block = b.alloc(5 * w, w)?;
    b.emu.write_u32(args_block, 1)?; // argc
    b.emu.write_ptr(args_block + w, argv)?;
    b.emu.write_ptr(args_block + 2 * w, envp)?;
    b.emu.write_ptr(args_block + 3 * w, auxv)?;
    b.emu.write_ptr(args_block + 4 * w, 0)?;

    let guard = u64::from_le_bytes(random_bytes[..8].try_into().unwrap());
    b.emu.write_ptr(tls + TLS_SLOT_SELF * w, tls)?;
    b.emu.write_ptr(tls + TLS_SLOT_THREAD_ID * w, thread)?;
    b.emu.write_ptr(tls + TLS_SLOT_ERRNO * w, 0)?;
    b.emu
        .write_ptr(tls + TLS_SLOT_BIONIC_PREINIT * w, args_block)?;
    b.emu
        .write_ptr(tls + TLS_SLOT_STACK_GUARD * w, arch.mask(guard))?;
    b.emu.set_reg(Reg::Tls, tls)?;

    Ok(ProcessInfo {
        tls,
        thread,
        errno_addr: tls + TLS_SLOT_ERRNO * w,
        argc: 1,
        argv,
        envp,
        auxv,
        args_block,
    })
}
