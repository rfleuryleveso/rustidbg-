//! Guest architectures and architecture-neutral register names.

/// Guest CPU architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Arch {
    /// 32-bit ARM (ARMv7-A, ARM and Thumb-2 instruction sets), `armeabi-v7a`.
    Arm32,
    /// 64-bit ARM (ARMv8-A AArch64), `arm64-v8a`.
    Arm64,
}

impl Arch {
    /// Size of a guest pointer in bytes.
    pub const fn pointer_size(self) -> u64 {
        match self {
            Arch::Arm32 => 4,
            Arch::Arm64 => 8,
        }
    }

    /// Number of integer arguments passed in registers by the AAPCS.
    pub const fn reg_args(self) -> usize {
        match self {
            Arch::Arm32 => 4,
            Arch::Arm64 => 8,
        }
    }

    /// Required stack alignment at a public interface (AAPCS / AAPCS64).
    pub const fn stack_align(self) -> u64 {
        match self {
            Arch::Arm32 => 8,
            Arch::Arm64 => 16,
        }
    }

    /// Number of general-purpose registers addressable with [`Reg::X`]
    /// (`r0..r12` on ARM32, `x0..x30` on ARM64).
    pub const fn gpr_count(self) -> u8 {
        match self {
            Arch::Arm32 => 13,
            Arch::Arm64 => 31,
        }
    }

    /// Mask a value to the guest's native word width.
    pub const fn mask(self, v: u64) -> u64 {
        match self {
            Arch::Arm32 => v & 0xffff_ffff,
            Arch::Arm64 => v,
        }
    }

    /// The Android ABI name.
    pub const fn abi_name(self) -> &'static str {
        match self {
            Arch::Arm32 => "armeabi-v7a",
            Arch::Arm64 => "arm64-v8a",
        }
    }
}

/// Architecture-neutral register identifiers.
///
/// Backends map these onto their own register numbering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reg {
    /// General-purpose register by number: `r0..r12` on ARM32, `x0..x30` on ARM64.
    X(u8),
    /// Stack pointer (`r13` / `sp`).
    Sp,
    /// Link register (`r14` / `x30`).
    Lr,
    /// Program counter. On ARM32 the value never carries the Thumb bit; use
    /// [`Reg::Cpsr`] to find out the instruction set state.
    Pc,
    /// `CPSR` on ARM32, `NZCV` on ARM64.
    Cpsr,
    /// User-space thread pointer: `TPIDRURO` (`c13_c0_3`) on ARM32, `TPIDR_EL0` on ARM64.
    Tls,
    /// 64-bit floating-point register: `d0..d31` (VFP on ARM32, low half of
    /// `v0..v31` on ARM64).
    D(u8),
}

/// The Thumb state bit in the ARM32 `CPSR`.
pub const CPSR_T: u64 = 1 << 5;
