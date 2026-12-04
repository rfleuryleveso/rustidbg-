//! [Unicorn 2](https://www.unicorn-engine.org/) CPU backend for rustidbg.
//!
//! ```no_run
//! use rustidbg_core::{Arch, Emulator, EmulatorConfig};
//! use rustidbg_unicorn::UnicornBackend;
//!
//! let backend = UnicornBackend::new(Arch::Arm64).unwrap();
//! let emu = Emulator::new(Box::new(backend), EmulatorConfig::default()).unwrap();
//! ```

use std::any::Any;

use rustidbg_core::{Arch, Backend, Error, FaultKind, MemAccess, Perm, Reg, Result, StopReason};
use unicorn_engine::unicorn_const::{
    uc_error, Arch as UcArch, ArmCpuModel, HookType, MemType, Mode, Prot,
};
use unicorn_engine::{Context, RegisterARM, RegisterARM64, UcHookId, Unicorn};

#[derive(Default)]
struct State {
    /// Exception number captured by the interrupt hook during the current run.
    pending_intr: Option<u32>,
    /// Failed memory access captured by the invalid-memory hook.
    pending_fault: Option<(FaultKind, u64)>,
}

/// A [`Backend`] built on Unicorn 2.
pub struct UnicornBackend {
    uc: Unicorn<'static, State>,
    arch: Arch,
    instruction_limit: u64,
    trace_hook: Option<UcHookId>,
    mem_hook: Option<UcHookId>,
}

fn uc_err(e: uc_error) -> String {
    format!("unicorn: {e:?}")
}

fn prot(p: Perm) -> Prot {
    Prot(p.bits() as u32)
}

impl UnicornBackend {
    /// Create a backend for `arch`, with floating point and SIMD enabled.
    pub fn new(arch: Arch) -> Result<Self> {
        let uc_arch = match arch {
            Arch::Arm32 => UcArch::ARM,
            Arch::Arm64 => UcArch::ARM64,
        };
        let mut uc = Unicorn::new_with_data(uc_arch, Mode::ARM, State::default())
            .map_err(|e| Error::Other(format!("cannot create unicorn engine: {}", uc_err(e))))?;
        if arch == Arch::Arm32 {
            // Cortex-A15: ARMv7-A with Thumb-2, VFPv4, NEON and hardware divide,
            // the baseline of armeabi-v7a devices.
            uc.ctl_set_cpu_model(ArmCpuModel::CORTEX_A15 as i32)
                .map_err(|e| Error::Other(uc_err(e)))?;
        }
        uc.add_intr_hook(|uc, intno| {
            uc.get_data_mut().pending_intr = Some(intno);
            let _ = uc.emu_stop();
        })
        .map_err(|e| Error::Other(uc_err(e)))?;
        uc.add_mem_hook(HookType::MEM_INVALID, 1, 0, |uc, ty, addr, _, _| {
            let kind = match ty {
                MemType::READ_UNMAPPED => FaultKind::ReadUnmapped,
                MemType::WRITE_UNMAPPED => FaultKind::WriteUnmapped,
                MemType::FETCH_UNMAPPED => FaultKind::FetchUnmapped,
                MemType::READ_PROT => FaultKind::ReadProtected,
                MemType::WRITE_PROT => FaultKind::WriteProtected,
                MemType::FETCH_PROT => FaultKind::FetchProtected,
                _ => return false,
            };
            uc.get_data_mut().pending_fault = Some((kind, addr));
            false
        })
        .map_err(|e| Error::Other(uc_err(e)))?;

        let mut b = Self {
            uc,
            arch,
            instruction_limit: 0,
            trace_hook: None,
            mem_hook: None,
        };
        b.enable_fp()?;
        Ok(b)
    }

    fn enable_fp(&mut self) -> Result<()> {
        let map = |e| Error::Other(uc_err(e));
        match self.arch {
            Arch::Arm64 => {
                // CPACR_EL1.FPEN = 0b11: no trapping of FP/SIMD at EL0/EL1.
                let v = self.uc.reg_read(RegisterARM64::CPACR_EL1).map_err(map)?;
                self.uc
                    .reg_write(RegisterARM64::CPACR_EL1, v | (3 << 20))
                    .map_err(map)?;
            }
            Arch::Arm32 => {
                // CPACR: full access to cp10/cp11, then FPEXC.EN.
                let v = self.uc.reg_read(RegisterARM::C1_C0_2).map_err(map)?;
                self.uc
                    .reg_write(RegisterARM::C1_C0_2, v | (0xf << 20))
                    .map_err(map)?;
                self.uc
                    .reg_write(RegisterARM::FPEXC, 1 << 30)
                    .map_err(map)?;
            }
        }
        Ok(())
    }

    fn map_reg(&self, reg: Reg) -> Result<i32> {
        let bad = || {
            Error::InvalidArgument(format!(
                "register {reg:?} does not exist on {:?}",
                self.arch
            ))
        };
        Ok(match self.arch {
            Arch::Arm64 => match reg {
                Reg::X(n @ 0..=28) => RegisterARM64::X0 as i32 + n as i32,
                Reg::X(29) => RegisterARM64::X29 as i32,
                Reg::X(30) | Reg::Lr => RegisterARM64::X30 as i32,
                Reg::X(_) => return Err(bad()),
                Reg::Sp => RegisterARM64::SP as i32,
                Reg::Pc => RegisterARM64::PC as i32,
                Reg::Cpsr => RegisterARM64::NZCV as i32,
                Reg::Tls => RegisterARM64::TPIDR_EL0 as i32,
                Reg::D(n @ 0..=31) => RegisterARM64::D0 as i32 + n as i32,
                Reg::D(_) => return Err(bad()),
            },
            Arch::Arm32 => match reg {
                Reg::X(n @ 0..=12) => RegisterARM::R0 as i32 + n as i32,
                Reg::X(13) | Reg::Sp => RegisterARM::SP as i32,
                Reg::X(14) | Reg::Lr => RegisterARM::LR as i32,
                Reg::X(15) | Reg::Pc => RegisterARM::PC as i32,
                Reg::X(_) => return Err(bad()),
                Reg::Cpsr => RegisterARM::CPSR as i32,
                Reg::Tls => RegisterARM::C13_C0_3 as i32,
                Reg::D(n @ 0..=31) => RegisterARM::D0 as i32 + n as i32,
                Reg::D(_) => return Err(bad()),
            },
        })
    }

    fn current_pc(&self) -> u64 {
        self.uc.pc_read().unwrap_or(0)
    }

    fn err(&self, e: uc_error) -> Error {
        Error::Backend {
            pc: self.current_pc(),
            msg: uc_err(e),
        }
    }

    /// Access the underlying engine for features the [`Backend`] trait does not cover.
    pub fn unicorn(&mut self) -> &mut Unicorn<'static, impl Sized> {
        &mut self.uc
    }
}

impl Backend for UnicornBackend {
    fn arch(&self) -> Arch {
        self.arch
    }

    fn mem_map(&mut self, addr: u64, size: u64, perm: Perm) -> Result<()> {
        self.uc
            .mem_map(addr, size, prot(perm))
            .map_err(|e| Error::Memory(format!("map {addr:#x}+{size:#x} {perm}: {}", uc_err(e))))
    }

    fn mem_unmap(&mut self, addr: u64, size: u64) -> Result<()> {
        self.uc
            .mem_unmap(addr, size)
            .map_err(|e| Error::Memory(format!("unmap {addr:#x}+{size:#x}: {}", uc_err(e))))
    }

    fn mem_protect(&mut self, addr: u64, size: u64, perm: Perm) -> Result<()> {
        self.uc.mem_protect(addr, size, prot(perm)).map_err(|e| {
            Error::Memory(format!("protect {addr:#x}+{size:#x} {perm}: {}", uc_err(e)))
        })
    }

    fn mem_read(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
        self.uc
            .mem_read(addr, buf)
            .map_err(|e| Error::Memory(format!("read {addr:#x}+{:#x}: {}", buf.len(), uc_err(e))))
    }

    fn mem_write(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        self.uc
            .mem_write(addr, data)
            .map_err(|e| Error::Memory(format!("write {addr:#x}+{:#x}: {}", data.len(), uc_err(e))))
    }

    fn reg_read(&self, reg: Reg) -> Result<u64> {
        let id = self.map_reg(reg)?;
        let v = self.uc.reg_read(id).map_err(|e| self.err(e))?;
        // D registers are 64 bits wide on both architectures.
        Ok(if matches!(reg, Reg::D(_)) {
            v
        } else {
            self.arch.mask(v)
        })
    }

    fn reg_write(&mut self, reg: Reg, value: u64) -> Result<()> {
        let id = self.map_reg(reg)?;
        self.uc.reg_write(id, value).map_err(|e| self.err(e))
    }

    fn run(&mut self, begin: u64, until: u64) -> Result<StopReason> {
        self.uc.get_data_mut().pending_intr = None;
        self.uc.get_data_mut().pending_fault = None;
        let r = self
            .uc
            .emu_start(begin, until, 0, self.instruction_limit as usize);
        if let Some(intno) = self.uc.get_data_mut().pending_intr.take() {
            return Ok(StopReason::Interrupt { intno });
        }
        if let Err(e) = r {
            if let Some((kind, addr)) = self.uc.get_data_mut().pending_fault.take() {
                return Ok(StopReason::Fault { kind, addr });
            }
            return Err(self.err(e));
        }
        if self.current_pc() == until & !1 {
            Ok(StopReason::Until)
        } else {
            Ok(StopReason::Stopped)
        }
    }

    fn set_instruction_limit(&mut self, count: u64) {
        self.instruction_limit = count;
    }

    fn set_code_trace(&mut self, cb: Option<Box<dyn FnMut(u64, u32)>>) -> Result<()> {
        if let Some(id) = self.trace_hook.take() {
            self.uc.remove_hook(id).map_err(|e| self.err(e))?;
        }
        if let Some(mut cb) = cb {
            // begin > end means "all addresses".
            let id = self
                .uc
                .add_code_hook(1, 0, move |_, addr, size| cb(addr, size))
                .map_err(|e| self.err(e))?;
            self.trace_hook = Some(id);
        }
        Ok(())
    }

    fn set_mem_trace(&mut self, cb: Option<Box<dyn FnMut(MemAccess)>>) -> Result<()> {
        if let Some(id) = self.mem_hook.take() {
            self.uc.remove_hook(id).map_err(|e| self.err(e))?;
        }
        if let Some(mut cb) = cb {
            let id = self
                .uc
                .add_mem_hook(
                    HookType::MEM_READ | HookType::MEM_WRITE,
                    1,
                    0,
                    move |_, ty, addr, size, value| {
                        cb(MemAccess {
                            write: ty == MemType::WRITE,
                            addr,
                            size: size as u32,
                            value: value as u64,
                        });
                        true
                    },
                )
                .map_err(|e| self.err(e))?;
            self.mem_hook = Some(id);
        }
        Ok(())
    }

    fn save_context(&self) -> Result<Box<dyn Any>> {
        let mut ctx = self.uc.context_alloc().map_err(|e| self.err(e))?;
        self.uc.context_save(&mut ctx).map_err(|e| self.err(e))?;
        Ok(Box::new(ctx))
    }

    fn restore_context(&mut self, ctx: &dyn Any) -> Result<()> {
        let ctx = ctx
            .downcast_ref::<Context>()
            .ok_or_else(|| Error::InvalidArgument("not a Unicorn context".into()))?;
        self.uc.context_restore(ctx).map_err(|e| self.err(e))
    }

    fn invalidate_code(&mut self, addr: u64, size: u64) -> Result<()> {
        self.uc
            .ctl_remove_cache(addr, addr.saturating_add(size))
            .map_err(|e| self.err(e))
    }
}
