//! The AArch64 calling conventions (Darwin ARM64 and Linux/ELF AAPCS64) as plain data.

use fd_ir::{AbiDesc, RegId, RegSet};

use crate::regs::*;

const INT_ARGS: [RegId; 8] = [X0, X1, X2, X3, X4, X5, X6, X7];
const VEC_ARGS: [RegId; 8] = [V0, V1, V2, V3, V4, V5, V6, V7];

const CALLEE_SAVED: RegSet =
    RegSet::from_regs(&[X19, X20, X21, X22, X23, X24, X25, X26, X27, X28, X29]).union(VEC_CALLEE_SAVED);

const CALL_CLOBBERS: RegSet = RegSet::from_regs(&[
    X0, X1, X2, X3, X4, X5, X6, X7, X8, X9, X10, X11, X12, X13, X14, X15, X16, X17, X18, X30, FPSR, SVE,
])
.union(STATUS_FLAG_SET)
.union(VEC_CALLER_SAVED);

/// Apple Darwin ARM64 LP64 ABI (macOS, iOS).
///
/// Notable Darwin rules:
/// - `x18` is platform-reserved (never treated as callee-saved);
/// - anonymous variadic arguments are always passed on the stack (`variadic_in_regs: false`);
/// - 128-byte red zone below `sp`;
/// - `d8..d15` (low 64 bits of `v8..v15`) are callee-saved, `v8h..v15h` are clobbered.
pub static DARWIN: AbiDesc = AbiDesc {
    name: "darwin-arm64",
    int_args: &INT_ARGS,
    vec_args: &VEC_ARGS,
    args_share_positions: false,
    int_results: &[X0, X1],
    vec_results: &[V0, V1, V2, V3],
    callee_saved: CALLEE_SAVED,
    sp: SP,
    shadow_space: 0,
    red_zone: 128,
    call_clobbers: CALL_CLOBBERS,
    stack_align: 16,
    return_address_bytes: 0,
    link: Some(X30),
    variadic_vec_count_reg: None,
    variadic_in_regs: false,
    entry_values: &[],
};

/// Standard AAPCS64 ABI (Linux / ELF AArch64).
pub static AAPCS64: AbiDesc = AbiDesc { name: "aapcs64", red_zone: 0, variadic_in_regs: true, ..DARWIN };

/// The write and clobber sets of a call to an unknown callee.
///
/// Writes are the ABI's result registers (`x0`, `x1`, `v0..v3`); everything else volatile is
/// clobbered (premise P1).
pub const fn call_sets(abi: &AbiDesc) -> (RegSet, RegSet) {
    let writes = abi.call_results().intersection(abi.call_clobbers);
    (writes, abi.call_clobbers.difference(writes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clobbers_and_callee_saved_are_disjoint() {
        for abi in [&DARWIN, &AAPCS64] {
            assert!(abi.call_clobbers.intersection(abi.callee_saved).is_empty(), "{}", abi.name);
            assert!(!abi.call_clobbers.contains(abi.sp) && !abi.callee_saved.contains(abi.sp));
            for reg in ALL_GPRS {
                let known = abi.call_clobbers.contains(reg) || abi.callee_saved.contains(reg);
                assert!(known, "{} {reg:?}", abi.name);
            }
            assert!(abi.int_args.iter().chain(abi.vec_args).all(|&r| abi.call_clobbers.contains(r)));
            assert!(abi.int_results.iter().chain(abi.vec_results).all(|&r| abi.call_clobbers.contains(r)));
            assert!(STATUS_FLAG_SET.is_subset(&abi.call_clobbers));
            assert_eq!(abi.return_address_bytes, 0);
            assert_eq!(abi.link, Some(X30));
            let (writes, clobbers) = call_sets(abi);
            assert_eq!(writes.union(clobbers), abi.call_clobbers);
            assert!(writes.intersection(clobbers).is_empty());
        }
    }
}
