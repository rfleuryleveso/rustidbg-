//! The emulator: memory management, guest calls, host callbacks and syscall dispatch.
//!
//! # Execution model
//!
//! The backend runs until the guest executes `svc`. The run loop then
//! dispatches the call, either to a host callback or to the syscall handler,
//! and resumes. A callback is identified by the address of its `svc` stub in the
//! callback page, not by the `svc` immediate, so guest code cannot forge one by
//! executing `svc #N` elsewhere.
//!
//! [`Emulator::call`] can be used from inside a callback or syscall handler.
//! The nested call runs on the current guest stack, below the caller's frame.
//! The caller's integer registers are saved and restored around it.

use std::any::Any;
use std::rc::Rc;

use crate::abi::{Arg, Ret};
use crate::arch::{Arch, Reg, CPSR_T};
use crate::backend::{Backend, Fault, StopReason, INTNO_BKPT, INTNO_SVC, INTNO_UDEF};
use crate::memory::{page_ceil, MemoryMap, Perm, Region, PAGE_SIZE};
use crate::{Error, Result};

/// Base address of the host-callback stub page. It is below 4 GiB so ARM32 can reach it.
pub const SVC_BASE: u64 = 0xfffe_0000;
/// Size of the callback stub area.
pub const SVC_SIZE: u64 = 0x1_0000;
/// Bytes per callback stub (`svc` + return).
pub const SVC_STUB_SIZE: u64 = 8;
/// Return address used by [`Emulator::call`]. Execution stops when it is reached.
/// It is slot 0 of the callback page and is never executed.
pub const RETURN_SENTINEL: u64 = SVC_BASE;
/// Default top of the main thread stack (exclusive).
pub const STACK_TOP: u64 = 0xc000_0000;
/// Lowest address used by [`Emulator::mmap`] when no hint is given.
pub const MMAP_BASE: u64 = 0x4000_0000;

/// Linux `ENOSYS`.
const ENOSYS: u64 = 38;

/// A host function callable from the guest. Its return value is written to
/// `x0` on ARM64, and to `r0` (low half) and `r1` (high half) on ARM32.
pub type HostFn = dyn Fn(&mut Emulator) -> Result<u64>;

/// Handles `svc #0` instructions executed outside the callback page.
///
/// The handler reads the syscall number and arguments from registers and
/// writes the result itself. Handlers take `&self` so that they can be
/// re-entered when a syscall runs guest code, for example a signal handler.
/// State lives behind interior mutability.
///
/// The other methods let a kernel implement threads and signals. Their
/// default implementations do nothing.
pub trait SyscallHandler {
    fn syscall(&self, emu: &mut Emulator) -> Result<()>;

    /// The preemption quantum (see [`Emulator::set_quantum`]) ran out. The
    /// handler may switch to another thread by loading its context; the run
    /// loop resumes at the program counter loaded afterwards.
    fn preempt(&self, _emu: &mut Emulator) -> Result<()> {
        Ok(())
    }

    /// A host-to-guest call ([`Emulator::call_args`]) is about to run at
    /// depth `emu.depth() + 1`. The call returns on the thread that is
    /// current now.
    fn call_enter(&self, _emu: &mut Emulator) {}

    /// The call started at the matching [`call_enter`](Self::call_enter)
    /// returned or failed. `emu.depth()` is back to its value before the call.
    fn call_exit(&self, _emu: &mut Emulator) {}

    /// The guest faulted. Return `true` after redirecting execution (for
    /// example to a signal handler), `false` to stop with an error.
    fn fault(&self, _emu: &mut Emulator, _fault: Fault) -> Result<bool> {
        Ok(false)
    }
}

/// The complete CPU state of a thread, from [`Emulator::save_cpu`].
pub struct CpuContext(Box<dyn Any>);

impl std::fmt::Debug for CpuContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CpuContext")
    }
}

/// Emulator construction options.
#[derive(Debug, Clone)]
pub struct EmulatorConfig {
    /// Main thread stack size in bytes.
    pub stack_size: u64,
    /// Top (exclusive) of the main thread stack.
    pub stack_top: u64,
}

impl Default for EmulatorConfig {
    fn default() -> Self {
        Self {
            stack_size: 0x10_0000,
            stack_top: STACK_TOP,
        }
    }
}

struct Callback {
    name: String,
    f: Rc<HostFn>,
}

/// Saved integer CPU state used around nested calls.
#[derive(Debug, Clone)]
pub struct CpuSnapshot {
    regs: Vec<(Reg, u64)>,
}

/// An emulated process address space plus CPU.
pub struct Emulator {
    backend: Box<dyn Backend>,
    arch: Arch,
    memory: MemoryMap,
    callbacks: Vec<Option<Callback>>,
    syscalls: Option<Rc<dyn SyscallHandler>>,
    depth: u32,
    stack_top: u64,
    stack_size: u64,
    instruction_limit: u64,
    quantum: Option<u64>,
}

impl Emulator {
    /// Create an emulator on top of `backend`. Maps the stack and the callback page.
    pub fn new(backend: Box<dyn Backend>, config: EmulatorConfig) -> Result<Self> {
        let arch = backend.arch();
        let mut emu = Self {
            backend,
            arch,
            memory: MemoryMap::new(),
            // Slot 0 is the return sentinel.
            callbacks: vec![None],
            syscalls: None,
            depth: 0,
            stack_top: config.stack_top,
            stack_size: page_ceil(config.stack_size),
            instruction_limit: 0,
            quantum: None,
        };
        emu.map_fixed(SVC_BASE, SVC_SIZE, Perm::RX, "[rustidbg:callbacks]")?;
        // The sentinel slot holds an undefined instruction so that executing it
        // traps instead of running into the next stub.
        let udf: u32 = match arch {
            Arch::Arm64 => 0x0000_dead, // UDF #0xdead
            Arch::Arm32 => 0xe7f0_00f0, // UDF #0
        };
        emu.write_u32(RETURN_SENTINEL, udf)?;
        let stack_base = emu.stack_top - emu.stack_size;
        emu.map_fixed(stack_base, emu.stack_size, Perm::RW, "[stack]")?;
        emu.backend.reg_write(Reg::Sp, emu.stack_top)?;
        Ok(emu)
    }

    pub fn arch(&self) -> Arch {
        self.arch
    }

    /// Size of a guest pointer.
    pub fn ptr_size(&self) -> u64 {
        self.arch.pointer_size()
    }

    /// The backend, for backend-specific operations.
    pub fn backend(&self) -> &dyn Backend {
        self.backend.as_ref()
    }

    pub fn backend_mut(&mut self) -> &mut dyn Backend {
        self.backend.as_mut()
    }

    /// Install the handler for guest syscalls (`svc #0`).
    pub fn set_syscall_handler(&mut self, handler: Rc<dyn SyscallHandler>) {
        self.syscalls = Some(handler);
    }

    /// Current guest-call nesting depth (0 when no guest code is running).
    pub fn depth(&self) -> u32 {
        self.depth
    }

    /// Top (exclusive) of the main thread stack.
    pub fn stack_top(&self) -> u64 {
        self.stack_top
    }

    /// Size of the main thread stack.
    pub fn stack_size(&self) -> u64 {
        self.stack_size
    }

    // ----------------------------------------------------------------- memory

    /// The region bookkeeping.
    pub fn memory(&self) -> &MemoryMap {
        &self.memory
    }

    /// Map a range, replacing anything already mapped there (`MAP_FIXED`).
    /// The new memory is zero-filled.
    pub fn map_fixed(&mut self, addr: u64, size: u64, perm: Perm, name: &str) -> Result<()> {
        let size = page_ceil(size);
        for (start, len) in self.memory.remove(addr, size)? {
            self.backend.mem_unmap(start, len)?;
        }
        self.backend.mem_map(addr, size, perm)?;
        self.memory.insert(addr, size, perm, name)
    }

    /// Map `size` bytes anywhere in `[low, high)`, lowest address first.
    pub fn map_anywhere(
        &mut self,
        size: u64,
        perm: Perm,
        name: &str,
        low: u64,
        high: u64,
    ) -> Result<u64> {
        let size = page_ceil(size);
        let addr = self
            .memory
            .find_free(size, low, high)
            .ok_or_else(|| Error::Memory(format!("no free range of {size:#x} bytes")))?;
        self.backend.mem_map(addr, size, perm)?;
        self.memory.insert(addr, size, perm, name)?;
        Ok(addr)
    }

    /// The upper bound for address-less mappings: just below the stack.
    pub fn mmap_limit(&self) -> u64 {
        self.stack_top - self.stack_size
    }

    /// `mmap`-like allocation. When `fixed` is false, `hint` is used if that
    /// range is free. Otherwise the lowest free range above [`MMAP_BASE`] is used.
    pub fn mmap(
        &mut self,
        hint: u64,
        size: u64,
        perm: Perm,
        name: &str,
        fixed: bool,
    ) -> Result<u64> {
        let size = page_ceil(size);
        if size == 0 {
            return Err(Error::InvalidArgument("mmap of zero bytes".into()));
        }
        if fixed {
            if hint % PAGE_SIZE != 0 {
                return Err(Error::InvalidArgument(format!(
                    "MAP_FIXED address {hint:#x} not page aligned"
                )));
            }
            self.map_fixed(hint, size, perm, name)?;
            return Ok(hint);
        }
        if hint != 0 && hint % PAGE_SIZE == 0 && self.memory.is_free(hint, size) {
            let in_range = hint
                .checked_add(size)
                .is_some_and(|e| e <= self.addr_limit());
            if in_range {
                self.map_fixed(hint, size, perm, name)?;
                return Ok(hint);
            }
        }
        let limit = self.mmap_limit();
        self.map_anywhere(size, perm, name, MMAP_BASE, limit)
    }

    /// Highest user address + 1.
    pub fn addr_limit(&self) -> u64 {
        match self.arch {
            Arch::Arm32 => 1 << 32,
            Arch::Arm64 => 1 << 48,
        }
    }

    /// Unmap a range. Holes are ignored, as with `munmap`.
    pub fn unmap(&mut self, addr: u64, size: u64) -> Result<()> {
        let size = page_ceil(size);
        for (start, len) in self.memory.remove(addr, size)? {
            self.backend.mem_unmap(start, len)?;
        }
        Ok(())
    }

    /// Change protection of a fully mapped range.
    pub fn protect(&mut self, addr: u64, size: u64, perm: Perm) -> Result<()> {
        let size = page_ceil(size);
        self.memory.protect(addr, size, perm)?;
        self.backend.mem_protect(addr, size, perm)?;
        // Code may have been written while the page was writable.
        if perm.contains(Perm::EXEC) {
            self.backend.invalidate_code(addr, size)?;
        }
        Ok(())
    }

    /// Rename the mapped parts of a range, as shown in `/proc/self/maps`.
    pub fn rename_region(&mut self, addr: u64, size: u64, name: &str) {
        self.memory.rename(addr, size, name);
    }

    /// The region containing `addr`.
    pub fn region(&self, addr: u64) -> Option<&Region> {
        self.memory.find(addr)
    }

    pub fn read_into(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        self.backend.mem_read(addr, buf)
    }

    pub fn read_bytes(&self, addr: u64, len: usize) -> Result<Vec<u8>> {
        let mut v = vec![0; len];
        self.read_into(addr, &mut v)?;
        Ok(v)
    }

    pub fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.backend.mem_write(addr, data)
    }

    pub fn read_u8(&self, addr: u64) -> Result<u8> {
        let mut b = [0; 1];
        self.read_into(addr, &mut b)?;
        Ok(b[0])
    }

    pub fn read_u16(&self, addr: u64) -> Result<u16> {
        let mut b = [0; 2];
        self.read_into(addr, &mut b)?;
        Ok(u16::from_le_bytes(b))
    }

    pub fn read_u32(&self, addr: u64) -> Result<u32> {
        let mut b = [0; 4];
        self.read_into(addr, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    pub fn read_u64(&self, addr: u64) -> Result<u64> {
        let mut b = [0; 8];
        self.read_into(addr, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    /// Read a guest pointer (4 or 8 bytes depending on the architecture).
    pub fn read_ptr(&self, addr: u64) -> Result<u64> {
        match self.arch {
            Arch::Arm32 => self.read_u32(addr).map(u64::from),
            Arch::Arm64 => self.read_u64(addr),
        }
    }

    pub fn write_u8(&mut self, addr: u64, v: u8) -> Result<()> {
        self.write_bytes(addr, &[v])
    }

    pub fn write_u16(&mut self, addr: u64, v: u16) -> Result<()> {
        self.write_bytes(addr, &v.to_le_bytes())
    }

    pub fn write_u32(&mut self, addr: u64, v: u32) -> Result<()> {
        self.write_bytes(addr, &v.to_le_bytes())
    }

    pub fn write_u64(&mut self, addr: u64, v: u64) -> Result<()> {
        self.write_bytes(addr, &v.to_le_bytes())
    }

    /// Write a guest pointer (4 or 8 bytes depending on the architecture).
    pub fn write_ptr(&mut self, addr: u64, v: u64) -> Result<()> {
        match self.arch {
            Arch::Arm32 => self.write_u32(addr, v as u32),
            Arch::Arm64 => self.write_u64(addr, v),
        }
    }

    /// Read a NUL-terminated byte string of at most `max` bytes (NUL excluded).
    /// The read is chunked by page, so a string at the end of a mapping works.
    pub fn read_cstr(&self, addr: u64, max: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut cur = addr;
        while out.len() < max {
            let page_left = (PAGE_SIZE - (cur % PAGE_SIZE)) as usize;
            let n = page_left.min(max - out.len());
            let chunk = self.read_bytes(cur, n)?;
            if let Some(pos) = chunk.iter().position(|&b| b == 0) {
                out.extend_from_slice(&chunk[..pos]);
                return Ok(out);
            }
            out.extend_from_slice(&chunk);
            cur += n as u64;
        }
        Ok(out)
    }

    /// Read a NUL-terminated string as UTF-8 (lossy), at most 64 KiB long.
    pub fn read_string(&self, addr: u64) -> Result<String> {
        Ok(String::from_utf8_lossy(&self.read_cstr(addr, 0x1_0000)?).into_owned())
    }

    /// Write `s` followed by a NUL byte.
    pub fn write_cstr(&mut self, addr: u64, s: &[u8]) -> Result<()> {
        self.write_bytes(addr, s)?;
        self.write_u8(addr + s.len() as u64, 0)
    }

    // -------------------------------------------------------------- registers

    pub fn reg(&self, reg: Reg) -> Result<u64> {
        self.backend.reg_read(reg)
    }

    pub fn set_reg(&mut self, reg: Reg, value: u64) -> Result<()> {
        let value = if matches!(reg, Reg::D(_)) {
            value
        } else {
            self.arch.mask(value)
        };
        self.backend.reg_write(reg, value)
    }

    /// True when an ARM32 CPU is in Thumb state.
    pub fn is_thumb(&self) -> Result<bool> {
        Ok(self.arch == Arch::Arm32 && self.reg(Reg::Cpsr)? & CPSR_T != 0)
    }

    /// The program counter, with bit 0 set in Thumb state. This is the
    /// address to resume execution at.
    pub fn pc(&self) -> Result<u64> {
        let pc = self.reg(Reg::Pc)?;
        Ok(if self.is_thumb()? { pc | 1 } else { pc })
    }

    /// The `n`-th integer argument of the current function, read from
    /// registers and then from the stack. This assumes every argument is
    /// word-sized: on ARM32 a 64-bit argument takes two slots.
    pub fn arg(&self, n: usize) -> Result<u64> {
        let nreg = self.arch.reg_args();
        if n < nreg {
            return self.reg(Reg::X(n as u8));
        }
        let sp = self.reg(Reg::Sp)?;
        self.read_ptr(sp + (n - nreg) as u64 * self.ptr_size())
    }

    /// Set the integer return value: `x0`, or `r0`:`r1` on ARM32.
    pub fn set_ret(&mut self, value: u64) -> Result<()> {
        match self.arch {
            Arch::Arm64 => self.set_reg(Reg::X(0), value),
            Arch::Arm32 => {
                self.set_reg(Reg::X(0), value & 0xffff_ffff)?;
                self.set_reg(Reg::X(1), value >> 32)
            }
        }
    }

    /// Save the complete CPU state, including SIMD registers and TLS.
    pub fn save_cpu(&self) -> Result<CpuContext> {
        self.backend.save_context().map(CpuContext)
    }

    /// Load a state saved by [`save_cpu`](Self::save_cpu).
    pub fn restore_cpu(&mut self, ctx: &CpuContext) -> Result<()> {
        self.backend.restore_context(ctx.0.as_ref())
    }

    /// Save the integer register file.
    pub fn snapshot(&self) -> Result<CpuSnapshot> {
        let mut regs = Vec::with_capacity(36);
        // CPSR first so that the Thumb bit is in place before PC is restored.
        regs.push((Reg::Cpsr, self.reg(Reg::Cpsr)?));
        for i in 0..self.arch.gpr_count() {
            regs.push((Reg::X(i), self.reg(Reg::X(i))?));
        }
        regs.push((Reg::Sp, self.reg(Reg::Sp)?));
        regs.push((Reg::Lr, self.reg(Reg::Lr)?));
        regs.push((Reg::Pc, self.pc()?));
        Ok(CpuSnapshot { regs })
    }

    /// Restore registers saved by [`snapshot`](Self::snapshot).
    pub fn restore(&mut self, snap: &CpuSnapshot) -> Result<()> {
        for &(r, v) in &snap.regs {
            self.backend.reg_write(r, v)?;
        }
        Ok(())
    }

    // -------------------------------------------------------------- callbacks

    /// Register a host function and return the guest address that calls it.
    ///
    /// The guest calls the address like an ordinary function (`blr` / `blx`).
    /// Arguments are read with [`arg`](Self::arg). On ARM32 the stub uses
    /// the ARM instruction set, so the returned address has bit 0 clear.
    pub fn register_callback<F>(&mut self, name: &str, f: F) -> Result<u64>
    where
        F: Fn(&mut Emulator) -> Result<u64> + 'static,
    {
        let slot = match self.callbacks.iter().skip(1).position(Option::is_none) {
            Some(i) => i + 1,
            None => {
                self.callbacks.push(None);
                self.callbacks.len() - 1
            }
        };
        if slot as u64 >= SVC_SIZE / SVC_STUB_SIZE {
            self.callbacks.truncate(slot);
            return Err(Error::Memory("callback page exhausted".into()));
        }
        let addr = SVC_BASE + slot as u64 * SVC_STUB_SIZE;
        let (svc, ret): (u32, u32) = match self.arch {
            // svc #slot ; ret
            Arch::Arm64 => (0xd400_0001 | ((slot as u32 & 0xffff) << 5), 0xd65f_03c0),
            // svc #slot ; bx lr
            Arch::Arm32 => (0xef00_0000 | (slot as u32 & 0x00ff_ffff), 0xe12f_ff1e),
        };
        let mut code = [0u8; 8];
        code[..4].copy_from_slice(&svc.to_le_bytes());
        code[4..].copy_from_slice(&ret.to_le_bytes());
        self.write_bytes(addr, &code)?;
        self.backend.invalidate_code(addr, SVC_STUB_SIZE)?;
        self.callbacks[slot] = Some(Callback {
            name: name.to_string(),
            f: Rc::new(f),
        });
        Ok(addr)
    }

    /// Remove a callback registered at `addr`. The slot may be reused.
    pub fn unregister_callback(&mut self, addr: u64) -> Result<()> {
        let slot = self
            .callback_slot(addr)
            .ok_or_else(|| Error::InvalidArgument(format!("{addr:#x} is not a callback")))?;
        self.callbacks[slot] = None;
        // Make stale calls trap: overwrite the svc with UDF.
        self.write_bytes(addr, &[0; 8])?;
        self.backend.invalidate_code(addr, SVC_STUB_SIZE)
    }

    fn callback_slot(&self, addr: u64) -> Option<usize> {
        if !(SVC_BASE..SVC_BASE + SVC_SIZE).contains(&addr)
            || (addr - SVC_BASE) % SVC_STUB_SIZE != 0
        {
            return None;
        }
        let slot = ((addr - SVC_BASE) / SVC_STUB_SIZE) as usize;
        (slot > 0 && self.callbacks.get(slot).is_some_and(Option::is_some)).then_some(slot)
    }

    /// Name of the callback registered at `addr`, if any.
    pub fn callback_name(&self, addr: u64) -> Option<&str> {
        self.callback_slot(addr)
            .and_then(|s| self.callbacks[s].as_ref())
            .map(|c| c.name.as_str())
    }

    // -------------------------------------------------------------- execution

    /// Call the guest function at `addr` with integer arguments `args`.
    /// Returns `x0`, or `r0` on ARM32 (use [`call64`](Self::call64) for a
    /// 64-bit result on ARM32).
    ///
    /// On ARM32, set bit 0 of `addr` to call a Thumb function.
    pub fn call(&mut self, addr: u64, args: &[u64]) -> Result<u64> {
        let r = self.call64(addr, args)?;
        Ok(self.arch.mask(r))
    }

    /// Like [`call`](Self::call), but on ARM32 returns `r1:r0` as a 64-bit value.
    pub fn call64(&mut self, addr: u64, args: &[u64]) -> Result<u64> {
        let args: Vec<Arg> = args.iter().map(|&a| Arg::Int(a)).collect();
        Ok(self.call_args(addr, &args)?.long())
    }

    /// Call the guest function at `addr` with typed arguments, placed by the
    /// procedure call standard (see [`crate::abi`]). The result gives access
    /// to integer and floating-point return registers.
    pub fn call_args(&mut self, addr: u64, args: &[Arg]) -> Result<Ret> {
        let saved = if self.depth > 0 {
            Some(self.snapshot()?)
        } else {
            None
        };
        let handler = self.syscalls.clone();
        if let Some(h) = &handler {
            h.call_enter(self);
        }
        let result = self.call_inner(addr, args);
        if let Some(h) = &handler {
            h.call_exit(self);
        }
        if let Some(s) = saved {
            // Restore even if the call failed, so the outer frame stays consistent.
            self.restore(&s)?;
        }
        result
    }

    fn call_inner(&mut self, addr: u64, args: &[Arg]) -> Result<Ret> {
        let top = if self.depth > 0 {
            // Stay below the interrupted frame. ARM64 has no red zone, but a
            // margin costs nothing and protects sloppy code.
            self.reg(Reg::Sp)?.saturating_sub(0x100)
        } else {
            // A real main thread has argv, envp and auxv above its first
            // frame, and some code reads past its own frame (Bionic's ARM32
            // `syscall()` loads four stacked arguments whatever the count).
            self.stack_top - 0x100
        };
        let layout = crate::abi::layout(self.arch, args);
        let mut sp = top - layout.stack.len() as u64;
        sp &= !(self.arch.stack_align() - 1);
        self.write_bytes(sp, &layout.stack)?;
        for &(r, v) in &layout.regs {
            self.set_reg(r, v)?;
        }
        self.set_reg(Reg::Sp, sp)?;
        self.set_reg(Reg::Lr, RETURN_SENTINEL)?;

        self.depth += 1;
        let r = self.run(addr, RETURN_SENTINEL);
        self.depth -= 1;
        r?;
        let ret = crate::abi::read_ret(self);
        if self.depth == 0 {
            // Unwind the margin too.
            self.set_reg(Reg::Sp, self.stack_top)?;
        }
        ret
    }

    /// Run from `begin` until the program counter reaches `until`, dispatching
    /// supervisor calls on the way.
    ///
    /// With a quantum set, the backend stops every `quantum` instructions and
    /// the syscall handler's [`preempt`](SyscallHandler::preempt) runs. The
    /// instruction limit then counts instructions since the last supervisor
    /// call or fault.
    pub fn run(&mut self, begin: u64, until: u64) -> Result<()> {
        let mut pc = begin;
        let mut used = 0u64;
        loop {
            if pc & !1 == until {
                return Ok(());
            }
            let limit = self.instruction_limit;
            let budget = match self.quantum {
                Some(q) if limit == 0 => q,
                Some(q) => q.min(limit.saturating_sub(used).max(1)),
                None => limit,
            };
            let by_quantum = self.quantum.is_some_and(|q| budget == q);
            self.backend.set_instruction_limit(budget);
            match self.backend.run(pc, until)? {
                StopReason::Until => return Ok(()),
                StopReason::Stopped if by_quantum => {
                    used += budget;
                    if limit != 0 && used >= limit {
                        return Err(Error::UnexpectedStop { pc: self.pc()? });
                    }
                    if let Some(h) = self.syscalls.clone() {
                        h.preempt(self)?;
                    }
                    pc = self.pc()?;
                }
                StopReason::Stopped => return Err(Error::UnexpectedStop { pc: self.pc()? }),
                StopReason::Interrupt { intno } if intno == INTNO_SVC => {
                    used = 0;
                    self.dispatch_svc()?;
                    pc = self.pc()?;
                }
                StopReason::Interrupt { intno } => {
                    let fault = match intno {
                        INTNO_UDEF => Some(Fault::Undefined),
                        INTNO_BKPT => Some(Fault::Breakpoint),
                        _ => None,
                    };
                    let pc_now = self.pc()?;
                    if fault.is_some() && self.deliver_fault(fault.unwrap())? {
                        used = 0;
                        pc = self.pc()?;
                        continue;
                    }
                    return Err(Error::Exception { pc: pc_now, intno });
                }
                StopReason::Fault { kind, addr } => {
                    let pc_now = self.pc()?;
                    if self.deliver_fault(Fault::Memory { kind, addr })? {
                        used = 0;
                        pc = self.pc()?;
                        continue;
                    }
                    return Err(Error::Backend {
                        pc: pc_now,
                        msg: format!("{kind:?} memory access at {addr:#x}"),
                    });
                }
            }
        }
    }

    fn deliver_fault(&mut self, fault: Fault) -> Result<bool> {
        match self.syscalls.clone() {
            Some(h) => h.fault(self, fault),
            None => Ok(false),
        }
    }

    fn dispatch_svc(&mut self) -> Result<()> {
        let pc = self.reg(Reg::Pc)?;
        let insn_len = if self.is_thumb()? { 2 } else { 4 };
        let insn = pc.wrapping_sub(insn_len);
        if let Some(slot) = self.callback_slot(insn) {
            let cb = self.callbacks[slot].as_ref().unwrap();
            let (name, f) = (cb.name.clone(), Rc::clone(&cb.f));
            log::trace!(
                "callback {name} from lr={:#x}",
                self.reg(Reg::Lr).unwrap_or(0)
            );
            let ret = f(self).map_err(|e| match e {
                e @ (Error::Exit(_) | Error::Callback { .. }) => e,
                other => Error::Callback {
                    name,
                    msg: other.to_string(),
                },
            })?;
            return self.set_ret(ret);
        }
        if (SVC_BASE..SVC_BASE + SVC_SIZE).contains(&insn) {
            return Err(Error::Other(format!(
                "call to unregistered callback stub {insn:#x}"
            )));
        }
        match self.syscalls.clone() {
            Some(h) => h.syscall(self),
            None => {
                let nr = match self.arch {
                    Arch::Arm64 => self.reg(Reg::X(8))?,
                    Arch::Arm32 => self.reg(Reg::X(7))?,
                };
                log::warn!("syscall {nr} at {insn:#x}: no handler installed, returning ENOSYS");
                self.set_reg(Reg::X(0), ENOSYS.wrapping_neg())
            }
        }
    }

    /// Install a per-instruction trace callback, or remove it with `None`.
    pub fn set_code_trace(&mut self, cb: Option<Box<dyn FnMut(u64, u32)>>) -> Result<()> {
        self.backend.set_code_trace(cb)
    }

    /// Install a data access trace callback, or remove it with `None`.
    pub fn set_mem_trace(&mut self, cb: Option<Box<dyn FnMut(crate::MemAccess)>>) -> Result<()> {
        self.backend.set_mem_trace(cb)
    }

    /// Limit how many instructions one backend run may execute (0 = unlimited).
    /// This guards tests against runaway guest code.
    pub fn set_instruction_limit(&mut self, count: u64) {
        self.instruction_limit = count;
        self.backend.set_instruction_limit(count);
    }

    /// The instruction limit set with [`set_instruction_limit`](Self::set_instruction_limit).
    pub fn instruction_limit(&self) -> u64 {
        self.instruction_limit
    }

    /// Preempt the guest every `quantum` instructions (`None` disables
    /// preemption). See [`run`](Self::run).
    pub fn set_quantum(&mut self, quantum: Option<u64>) {
        self.quantum = quantum.filter(|&q| q > 0);
    }

    /// The preemption quantum.
    pub fn quantum(&self) -> Option<u64> {
        self.quantum
    }

    /// Write code into guest memory and invalidate cached translations for it.
    pub fn patch_code(&mut self, addr: u64, code: &[u8]) -> Result<()> {
        self.write_bytes(addr, code)?;
        self.backend.invalidate_code(addr, code.len() as u64)
    }
}
