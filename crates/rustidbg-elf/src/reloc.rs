//! Relocation type numbers and their classification.

use rustidbg_core::Arch;

// ARM (REL: addend stored in place).
pub const R_ARM_NONE: u32 = 0;
pub const R_ARM_ABS32: u32 = 2;
pub const R_ARM_REL32: u32 = 3;
pub const R_ARM_TLS_DTPMOD32: u32 = 17;
pub const R_ARM_TLS_DTPOFF32: u32 = 18;
pub const R_ARM_TLS_TPOFF32: u32 = 19;
pub const R_ARM_COPY: u32 = 20;
pub const R_ARM_GLOB_DAT: u32 = 21;
pub const R_ARM_JUMP_SLOT: u32 = 22;
pub const R_ARM_RELATIVE: u32 = 23;
pub const R_ARM_IRELATIVE: u32 = 160;

// AArch64 (RELA).
pub const R_AARCH64_NONE: u32 = 0;
pub const R_AARCH64_ABS64: u32 = 257;
pub const R_AARCH64_ABS32: u32 = 258;
pub const R_AARCH64_ABS16: u32 = 259;
pub const R_AARCH64_PREL64: u32 = 260;
pub const R_AARCH64_PREL32: u32 = 261;
pub const R_AARCH64_PREL16: u32 = 262;
pub const R_AARCH64_COPY: u32 = 1024;
pub const R_AARCH64_GLOB_DAT: u32 = 1025;
pub const R_AARCH64_JUMP_SLOT: u32 = 1026;
pub const R_AARCH64_RELATIVE: u32 = 1027;
pub const R_AARCH64_TLS_DTPMOD64: u32 = 1028;
pub const R_AARCH64_TLS_DTPREL64: u32 = 1029;
pub const R_AARCH64_TLS_TPREL64: u32 = 1030;
pub const R_AARCH64_TLSDESC: u32 = 1031;
pub const R_AARCH64_IRELATIVE: u32 = 1032;

/// What a relocation computes, independent of architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    None,
    /// `S + A`, word sized.
    Abs,
    /// `S + A`, 32 bits (AArch64 only).
    Abs32,
    /// `S + A`, 16 bits (AArch64 only).
    Abs16,
    /// `S + A - P`, word sized.
    Pc,
    /// `S + A - P`, 32 bits.
    Pc32,
    /// `S + A - P`, 16 bits (AArch64 only).
    Pc16,
    /// `S (+ A on RELA)`, for GOT and PLT slots.
    Slot,
    /// `B + A`.
    Relative,
    /// Call the resolver at `B + A`, store its result.
    IRelative,
    /// Copy the symbol's bytes from the defining module.
    Copy,
    /// ELF TLS relocations. Bionic only supports them from Android Q.
    Tls,
    Unknown,
}

/// Classify relocation `rtype` for `arch`.
pub fn kind(arch: Arch, rtype: u32) -> Kind {
    match arch {
        Arch::Arm32 => match rtype {
            R_ARM_NONE => Kind::None,
            R_ARM_ABS32 => Kind::Abs,
            R_ARM_REL32 => Kind::Pc,
            R_ARM_GLOB_DAT | R_ARM_JUMP_SLOT => Kind::Slot,
            R_ARM_RELATIVE => Kind::Relative,
            R_ARM_IRELATIVE => Kind::IRelative,
            R_ARM_COPY => Kind::Copy,
            R_ARM_TLS_DTPMOD32 | R_ARM_TLS_DTPOFF32 | R_ARM_TLS_TPOFF32 => Kind::Tls,
            _ => Kind::Unknown,
        },
        Arch::Arm64 => match rtype {
            R_AARCH64_NONE => Kind::None,
            R_AARCH64_ABS64 => Kind::Abs,
            R_AARCH64_ABS32 => Kind::Abs32,
            R_AARCH64_ABS16 => Kind::Abs16,
            R_AARCH64_PREL64 => Kind::Pc,
            R_AARCH64_PREL32 => Kind::Pc32,
            R_AARCH64_PREL16 => Kind::Pc16,
            R_AARCH64_GLOB_DAT | R_AARCH64_JUMP_SLOT => Kind::Slot,
            R_AARCH64_RELATIVE => Kind::Relative,
            R_AARCH64_IRELATIVE => Kind::IRelative,
            R_AARCH64_COPY => Kind::Copy,
            R_AARCH64_TLS_DTPMOD64
            | R_AARCH64_TLS_DTPREL64
            | R_AARCH64_TLS_TPREL64
            | R_AARCH64_TLSDESC => Kind::Tls,
            _ => Kind::Unknown,
        },
    }
}

/// True if a REL (in-place addend) relocation of this kind reads the addend
/// from the relocated word. Bionic ignores the in-place value for GOT/PLT slots.
pub fn rel_uses_inplace_addend(k: Kind) -> bool {
    matches!(k, Kind::Abs | Kind::Pc | Kind::Relative | Kind::IRelative)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification() {
        assert_eq!(kind(Arch::Arm32, R_ARM_JUMP_SLOT), Kind::Slot);
        assert_eq!(kind(Arch::Arm32, R_AARCH64_ABS64), Kind::Unknown);
        assert_eq!(kind(Arch::Arm64, R_AARCH64_RELATIVE), Kind::Relative);
        assert_eq!(kind(Arch::Arm64, R_AARCH64_TLSDESC), Kind::Tls);
        assert_eq!(kind(Arch::Arm64, R_AARCH64_PREL32), Kind::Pc32);
        assert!(rel_uses_inplace_addend(Kind::Abs));
        assert!(!rel_uses_inplace_addend(Kind::Slot));
    }
}
