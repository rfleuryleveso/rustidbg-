//! Procedure call standard helpers: typed arguments for guest calls, and
//! readers for the arguments a guest passes to a host callback.
//!
//! ARM64 follows AAPCS64 as used on Linux: integers in `x0..x7`, floating
//! point in `v0..v7`, the rest on the stack in 8-byte slots. Variadic
//! arguments follow the same rules, with `float` promoted to `double`.
//!
//! ARM32 follows the base AAPCS with the soft-float calling convention of
//! `armeabi-v7a`: every argument goes in `r0..r3` and then on the stack, and a
//! 64-bit value takes an even register pair or an 8-byte aligned stack slot.

use crate::{Arch, Emulator, Reg, Result};

/// A typed argument for [`Emulator::call_args`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Arg {
    /// A word-sized integer or pointer (32 bits on ARM32).
    Int(u64),
    /// A 64-bit integer (a register pair on ARM32).
    Long(u64),
    Float(f32),
    Double(f64),
}

/// The registers that can carry a return value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Ret {
    arch_is_64: bool,
    pub r0: u64,
    pub r1: u64,
    pub d0: u64,
}

impl Ret {
    /// Word-sized integer result (`x0`, or `r0`).
    pub fn int(&self) -> u64 {
        if self.arch_is_64 {
            self.r0
        } else {
            self.r0 & 0xffff_ffff
        }
    }

    /// 64-bit integer result (`x0`, or `r1:r0`).
    pub fn long(&self) -> u64 {
        if self.arch_is_64 {
            self.r0
        } else {
            (self.r0 & 0xffff_ffff) | (self.r1 << 32)
        }
    }

    /// `float` result (`s0`, or `r0` with soft-float).
    pub fn float(&self) -> f32 {
        if self.arch_is_64 {
            f32::from_bits(self.d0 as u32)
        } else {
            f32::from_bits(self.r0 as u32)
        }
    }

    /// `double` result (`d0`, or `r1:r0` with soft-float).
    pub fn double(&self) -> f64 {
        if self.arch_is_64 {
            f64::from_bits(self.d0)
        } else {
            f64::from_bits(self.long())
        }
    }
}

/// Where each argument of a call goes.
pub(crate) struct Layout {
    pub regs: Vec<(Reg, u64)>,
    /// Bytes to place at the stack pointer.
    pub stack: Vec<u8>,
}

pub(crate) fn layout(arch: Arch, args: &[Arg]) -> Layout {
    let mut regs = Vec::new();
    let mut stack: Vec<u8> = Vec::new();
    match arch {
        Arch::Arm64 => {
            let (mut ngrn, mut nsrn) = (0u8, 0u8);
            for a in args {
                let (fp, bits) = match *a {
                    Arg::Int(v) | Arg::Long(v) => (false, v),
                    Arg::Float(f) => (true, f.to_bits() as u64),
                    Arg::Double(d) => (true, d.to_bits()),
                };
                if fp && nsrn < 8 {
                    regs.push((Reg::D(nsrn), bits));
                    nsrn += 1;
                } else if !fp && ngrn < 8 {
                    regs.push((Reg::X(ngrn), bits));
                    ngrn += 1;
                } else {
                    stack.extend(bits.to_le_bytes());
                }
            }
        }
        Arch::Arm32 => {
            let mut ncrn = 0u8;
            for a in args {
                let (wide, bits) = match *a {
                    Arg::Int(v) => (false, v & 0xffff_ffff),
                    Arg::Float(f) => (false, f.to_bits() as u64),
                    Arg::Long(v) => (true, v),
                    Arg::Double(d) => (true, d.to_bits()),
                };
                if wide {
                    ncrn += ncrn & 1;
                    if ncrn <= 2 {
                        regs.push((Reg::X(ncrn), bits & 0xffff_ffff));
                        regs.push((Reg::X(ncrn + 1), bits >> 32));
                        ncrn += 2;
                    } else {
                        ncrn = 4;
                        stack.resize(stack.len().next_multiple_of(8), 0);
                        stack.extend(bits.to_le_bytes());
                    }
                } else if ncrn < 4 {
                    regs.push((Reg::X(ncrn), bits));
                    ncrn += 1;
                } else {
                    stack.extend((bits as u32).to_le_bytes());
                }
            }
        }
    }
    Layout { regs, stack }
}

pub(crate) fn read_ret(emu: &Emulator) -> Result<Ret> {
    Ok(Ret {
        arch_is_64: emu.arch() == Arch::Arm64,
        r0: emu.reg(Reg::X(0))?,
        r1: emu.reg(Reg::X(1))?,
        d0: match emu.arch() {
            Arch::Arm64 => emu.reg(Reg::D(0))?,
            Arch::Arm32 => 0,
        },
    })
}

/// Reads the arguments of the current function in order, from registers and
/// then from the stack, following the calling convention. Use it in a host
/// callback, including for the `...` part of a variadic function.
pub struct ArgCursor {
    arch: Arch,
    ngrn: u8,
    nsrn: u8,
    /// Offset from the stack pointer at entry.
    stack_off: u64,
    sp: u64,
}

impl ArgCursor {
    pub fn new(emu: &Emulator) -> Result<Self> {
        Ok(Self {
            arch: emu.arch(),
            ngrn: 0,
            nsrn: 0,
            stack_off: 0,
            sp: emu.reg(Reg::Sp)?,
        })
    }

    /// Skip `n` word-sized arguments.
    pub fn skip(&mut self, emu: &Emulator, n: usize) -> Result<()> {
        for _ in 0..n {
            self.int(emu)?;
        }
        Ok(())
    }

    /// A word-sized integer or pointer.
    pub fn int(&mut self, emu: &Emulator) -> Result<u64> {
        let limit = match self.arch {
            Arch::Arm64 => 8,
            Arch::Arm32 => 4,
        };
        if self.ngrn < limit {
            self.ngrn += 1;
            return emu.reg(Reg::X(self.ngrn - 1));
        }
        self.ngrn = limit;
        let addr = self.sp + self.stack_off;
        self.stack_off += emu.ptr_size().max(match self.arch {
            Arch::Arm64 => 8,
            Arch::Arm32 => 4,
        });
        emu.read_ptr(addr)
    }

    /// A 64-bit integer.
    pub fn long(&mut self, emu: &Emulator) -> Result<u64> {
        match self.arch {
            Arch::Arm64 => self.int(emu),
            Arch::Arm32 => self.pair(emu),
        }
    }

    fn pair(&mut self, emu: &Emulator) -> Result<u64> {
        self.ngrn += self.ngrn & 1;
        if self.ngrn <= 2 {
            let lo = emu.reg(Reg::X(self.ngrn))?;
            let hi = emu.reg(Reg::X(self.ngrn + 1))?;
            self.ngrn += 2;
            return Ok((lo & 0xffff_ffff) | (hi << 32));
        }
        self.ngrn = 4;
        self.stack_off = self.stack_off.next_multiple_of(8);
        let v = emu.read_u64(self.sp + self.stack_off)?;
        self.stack_off += 8;
        Ok(v)
    }

    fn fp_bits(&mut self, emu: &Emulator) -> Result<u64> {
        if self.nsrn < 8 {
            self.nsrn += 1;
            return emu.reg(Reg::D(self.nsrn - 1));
        }
        let v = emu.read_u64(self.sp + self.stack_off)?;
        self.stack_off += 8;
        Ok(v)
    }

    /// A named `float` argument.
    pub fn float(&mut self, emu: &Emulator) -> Result<f32> {
        match self.arch {
            Arch::Arm64 => Ok(f32::from_bits(self.fp_bits(emu)? as u32)),
            Arch::Arm32 => Ok(f32::from_bits(self.int(emu)? as u32)),
        }
    }

    /// A `double` argument (also a `float` passed through `...`).
    pub fn double(&mut self, emu: &Emulator) -> Result<f64> {
        match self.arch {
            Arch::Arm64 => Ok(f64::from_bits(self.fp_bits(emu)?)),
            Arch::Arm32 => Ok(f64::from_bits(self.pair(emu)?)),
        }
    }
}

/// Reads arguments from a guest `va_list`.
///
/// On ARM64 the `va_list` argument is a pointer to the AAPCS64 structure
/// `{__stack, __gr_top, __vr_top, __gr_offs, __vr_offs}`. On ARM32 it is the
/// argument pointer itself.
pub struct VaList {
    arch: Arch,
    stack: u64,
    gr_top: u64,
    vr_top: u64,
    gr_offs: i64,
    vr_offs: i64,
}

impl VaList {
    pub fn new(emu: &Emulator, va: u64) -> Result<Self> {
        Ok(match emu.arch() {
            Arch::Arm64 => Self {
                arch: Arch::Arm64,
                stack: emu.read_u64(va)?,
                gr_top: emu.read_u64(va + 8)?,
                vr_top: emu.read_u64(va + 16)?,
                gr_offs: emu.read_u32(va + 24)? as i32 as i64,
                vr_offs: emu.read_u32(va + 28)? as i32 as i64,
            },
            Arch::Arm32 => Self {
                arch: Arch::Arm32,
                stack: va,
                gr_top: 0,
                vr_top: 0,
                gr_offs: 0,
                vr_offs: 0,
            },
        })
    }

    pub fn int(&mut self, emu: &Emulator) -> Result<u64> {
        match self.arch {
            Arch::Arm64 => {
                if self.gr_offs < 0 {
                    let a = self.gr_top.wrapping_add(self.gr_offs as u64);
                    self.gr_offs += 8;
                    return emu.read_u64(a);
                }
                let a = self.stack;
                self.stack += 8;
                emu.read_u64(a)
            }
            Arch::Arm32 => {
                let a = self.stack;
                self.stack += 4;
                Ok(emu.read_u32(a)? as u64)
            }
        }
    }

    pub fn long(&mut self, emu: &Emulator) -> Result<u64> {
        match self.arch {
            Arch::Arm64 => self.int(emu),
            Arch::Arm32 => {
                self.stack = self.stack.next_multiple_of(8);
                let a = self.stack;
                self.stack += 8;
                emu.read_u64(a)
            }
        }
    }

    /// A `double` (a `float` passed through `...` is promoted to `double`).
    pub fn double(&mut self, emu: &Emulator) -> Result<f64> {
        match self.arch {
            Arch::Arm64 => {
                let bits = if self.vr_offs < 0 {
                    let a = self.vr_top.wrapping_add(self.vr_offs as u64);
                    self.vr_offs += 16;
                    emu.read_u64(a)?
                } else {
                    let a = self.stack;
                    self.stack += 8;
                    emu.read_u64(a)?
                };
                Ok(f64::from_bits(bits))
            }
            Arch::Arm32 => Ok(f64::from_bits(self.long(emu)?)),
        }
    }
}

impl Emulator {
    /// The value a host callback returns to deliver a `float` result.
    pub fn float_ret(&mut self, v: f32) -> Result<u64> {
        match self.arch() {
            Arch::Arm64 => {
                self.set_reg(Reg::D(0), v.to_bits() as u64)?;
                Ok(0)
            }
            Arch::Arm32 => Ok(v.to_bits() as u64),
        }
    }

    /// The value a host callback returns to deliver a `double` result.
    pub fn double_ret(&mut self, v: f64) -> Result<u64> {
        match self.arch() {
            Arch::Arm64 => {
                self.set_reg(Reg::D(0), v.to_bits())?;
                Ok(0)
            }
            Arch::Arm32 => Ok(v.to_bits()),
        }
    }
}
