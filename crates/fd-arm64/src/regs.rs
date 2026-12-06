//! The AArch64 register model: the root registers of the IR.
//!
//! Roots are disjoint pieces of machine state. Sub-registers (`w0`, `s0`, `d0`, `h0`, `b0`) are
//! not roots: the lifter expands them into `trunc` / `zext` / `concat` / `extract` on the root.
//!
//! Callee-saved vector registers `v8..v15` are split into two 64-bit roots each (`d8..d15` for
//! bits 0..64, callee-saved; `v8h..v15h` for bits 64..128, caller-saved) so that `AbiDesc`'s
//! `callee_saved` and `call_clobbers` sets are exact and disjoint, and `stp d8, d9, [sp, #-16]!`
//! matches `fd-analysis`'s saved-register slot promotion without hacks.

use fd_ir::{IsaDesc, RegClass, RegDesc, RegId, RegSet};

use crate::intrinsics::INTRINSICS;

macro_rules! regs {
    ($($index:literal $konst:ident $name:literal $bits:literal $class:ident;)*) => {
        $(pub const $konst: RegId = RegId($index);)*
        pub static REGS: &[RegDesc] = &[$(RegDesc::new($name, $bits, RegClass::$class)),*];
    };
}

regs! {
    // General-purpose registers x0..x30 (x29 = fp, x30 = lr), in hardware encoding order.
    0  X0  "x0"  64 Gpr;  1  X1  "x1"  64 Gpr;  2  X2  "x2"  64 Gpr;  3  X3  "x3"  64 Gpr;
    4  X4  "x4"  64 Gpr;  5  X5  "x5"  64 Gpr;  6  X6  "x6"  64 Gpr;  7  X7  "x7"  64 Gpr;
    8  X8  "x8"  64 Gpr;  9  X9  "x9"  64 Gpr;  10 X10 "x10" 64 Gpr;  11 X11 "x11" 64 Gpr;
    12 X12 "x12" 64 Gpr;  13 X13 "x13" 64 Gpr;  14 X14 "x14" 64 Gpr;  15 X15 "x15" 64 Gpr;
    16 X16 "x16" 64 Gpr;  17 X17 "x17" 64 Gpr;  18 X18 "x18" 64 Gpr;  19 X19 "x19" 64 Gpr;
    20 X20 "x20" 64 Gpr;  21 X21 "x21" 64 Gpr;  22 X22 "x22" 64 Gpr;  23 X23 "x23" 64 Gpr;
    24 X24 "x24" 64 Gpr;  25 X25 "x25" 64 Gpr;  26 X26 "x26" 64 Gpr;  27 X27 "x27" 64 Gpr;
    28 X28 "x28" 64 Gpr;  29 X29 "x29" 64 Gpr;  30 X30 "x30" 64 Gpr;
    // Stack pointer (separate root from xzr, which is always 0).
    31 SP  "sp"  64 Gpr;
    // NZCV condition flags, one bit each.
    32 N   "nf"  1 Flag;  33 Z   "zf"  1 Flag;  34 C   "cf"  1 Flag;  35 V   "vf"  1 Flag;
    // Vector/FP registers v0..v7 (128-bit, caller-saved).
    36 V0  "v0"  128 Vector; 37 V1  "v1"  128 Vector; 38 V2  "v2"  128 Vector; 39 V3  "v3"  128 Vector;
    40 V4  "v4"  128 Vector; 41 V5  "v5"  128 Vector; 42 V6  "v6"  128 Vector; 43 V7  "v7"  128 Vector;
    // Low 64 bits of v8..v15 (callee-saved in AAPCS64 and Darwin).
    44 D8  "d8"  64  Vector; 45 D9  "d9"  64  Vector; 46 D10 "d10" 64  Vector; 47 D11 "d11" 64  Vector;
    48 D12 "d12" 64  Vector; 49 D13 "d13" 64  Vector; 50 D14 "d14" 64  Vector; 51 D15 "d15" 64  Vector;
    // High 64 bits of v8..v15 (caller-saved in AAPCS64 and Darwin).
    52 V8H  "v8h"  64 Vector; 53 V9H  "v9h"  64 Vector; 54 V10H "v10h" 64 Vector; 55 V11H "v11h" 64 Vector;
    56 V12H "v12h" 64 Vector; 57 V13H "v13h" 64 Vector; 58 V14H "v14h" 64 Vector; 59 V15H "v15h" 64 Vector;
    // Vector/FP registers v16..v31 (128-bit, caller-saved).
    60 V16 "v16" 128 Vector; 61 V17 "v17" 128 Vector; 62 V18 "v18" 128 Vector; 63 V19 "v19" 128 Vector;
    64 V20 "v20" 128 Vector; 65 V21 "v21" 128 Vector; 66 V22 "v22" 128 Vector; 67 V23 "v23" 128 Vector;
    68 V24 "v24" 128 Vector; 69 V25 "v25" 128 Vector; 70 V26 "v26" 128 Vector; 71 V27 "v27" 128 Vector;
    72 V28 "v28" 128 Vector; 73 V29 "v29" 128 Vector; 74 V30 "v30" 128 Vector; 75 V31 "v31" 128 Vector;
    // Floating-point control and status registers.
    76 FPCR "fpcr" 32 Control;
    77 FPSR "fpsr" 32 Control;
    // Thread pointer (TPIDR_EL0 / TPIDRRO_EL0).
    78 TPIDR "tpidr" 64 Segment;
    // Coarse bound for SVE/SME state (Z/P/ZA registers) if encountered.
    79 SVE "sve" 64 Other;
}

/// Number of root registers.
pub const NUM_REGS: usize = 80;

/// The AArch64 instruction set as the IR sees it.
pub static ISA: IsaDesc = IsaDesc { name: "aarch64", ptr_bits: 64, regs: REGS, intrinsics: INTRINSICS };

/// General-purpose register `n` (0..31; panics/clamps if >= 31 — callers must check for ZR/SP).
#[inline]
pub const fn gpr(n: u8) -> RegId {
    RegId((n & 31) as u16)
}

/// Low (or full) vector root of register `n` (0..32): `V0..V7` for 0..8, `D8..D15` for 8..16,
/// `V16..V31` for 16..32.
#[inline]
pub const fn vec_lo(n: u8) -> RegId {
    let n = (n & 31) as u16;
    if n < 8 {
        RegId(V0.0 + n)
    } else if n < 16 {
        RegId(D8.0 + (n - 8))
    } else {
        RegId(V16.0 + (n - 16))
    }
}

/// High 64-bit vector root for `n` in `8..16`; `None` for all other vector registers (which are
/// single 128-bit roots).
#[inline]
pub const fn vec_hi(n: u8) -> Option<RegId> {
    let n = n & 31;
    if n >= 8 && n < 16 { Some(RegId(V8H.0 + (n - 8) as u16)) } else { None }
}

/// Adds every root backing vector register `n` (0..32) to `set`.
#[inline]
pub fn add_vec_roots(n: u8, set: &mut RegSet) {
    set.insert(vec_lo(n));
    if let Some(hi) = vec_hi(n) {
        set.insert(hi);
    }
}

pub const STATUS_FLAGS: [RegId; 4] = [N, Z, C, V];
pub const STATUS_FLAG_SET: RegSet = RegSet::from_regs(&STATUS_FLAGS);

pub const ALL_GPRS: [RegId; 31] = [
    X0, X1, X2, X3, X4, X5, X6, X7, X8, X9, X10, X11, X12, X13, X14, X15, X16, X17, X18, X19, X20, X21, X22,
    X23, X24, X25, X26, X27, X28, X29, X30,
];

pub const VEC_CALLER_SAVED: RegSet = RegSet::from_regs(&[
    V0, V1, V2, V3, V4, V5, V6, V7, V8H, V9H, V10H, V11H, V12H, V13H, V14H, V15H, V16, V17, V18, V19, V20,
    V21, V22, V23, V24, V25, V26, V27, V28, V29, V30, V31,
]);

pub const VEC_CALLEE_SAVED: RegSet = RegSet::from_regs(&[D8, D9, D10, D11, D12, D13, D14, D15]);

pub const VEC_ALL: RegSet = VEC_CALLER_SAVED.union(VEC_CALLEE_SAVED);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_matches_constants() {
        assert_eq!(REGS.len(), NUM_REGS);
        assert_eq!(ISA.reg_by_name("x0"), Some(X0));
        assert_eq!(ISA.reg_by_name("x30"), Some(X30));
        assert_eq!(ISA.reg_by_name("sp"), Some(SP));
        assert_eq!(ISA.reg_by_name("d8"), Some(D8));
        assert_eq!(ISA.reg_by_name("v8h"), Some(V8H));
        assert_eq!(ISA.reg_by_name("v31"), Some(V31));
        assert_eq!(ISA.reg_by_name("sve"), Some(SVE));
        let mut names: Vec<_> = REGS.iter().map(|r| r.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), NUM_REGS);
    }

    #[test]
    fn vec_root_mapping() {
        assert_eq!(vec_lo(0), V0);
        assert_eq!(vec_hi(0), None);
        assert_eq!(vec_lo(7), V7);
        assert_eq!(vec_lo(8), D8);
        assert_eq!(vec_hi(8), Some(V8H));
        assert_eq!(vec_lo(15), D15);
        assert_eq!(vec_hi(15), Some(V15H));
        assert_eq!(vec_lo(16), V16);
        assert_eq!(vec_hi(16), None);
        assert_eq!(vec_lo(31), V31);
    }
}
