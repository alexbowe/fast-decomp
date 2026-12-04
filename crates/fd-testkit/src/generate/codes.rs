//! Which `iced_x86::Code` values can be generated and executed on this host, and why not.

use std::fmt;
use std::sync::OnceLock;

use iced_x86::{Code, CpuidFeature, DecoderOptions, EncodingKind, Mnemonic, OpCodeOperandKind};

use super::Generator;
use crate::cpu::host_has;
use crate::layout::Layout;

/// A class of instructions the generator never produces, either because executing them is not
/// safe or because their result is not a function of the state and memory the harness controls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// Enters the kernel or a hypervisor: `syscall`, `sysenter`, `int n`, `int1`, `into`,
    /// `vmcall` and relatives. (The runner's seccomp filter would stop the system calls anyway.)
    SystemCall,
    /// Faults outside ring 0 (`hlt`, `mov cr`, `wrmsr`, `lgdt`, `cli`, ...), and every
    /// instruction of the virtualisation and enclave extensions.
    Privileged,
    /// Port input / output: `in`, `out`, `ins`, `outs`.
    InputOutput,
    /// Reads or writes a segment register or performs a far control transfer: `mov` to or from a
    /// segment register, `push fs`, `lss`, far `call` / `jmp`, `retf`, `iret`. Selectors and
    /// descriptor tables are not part of [`CpuState`](crate::CpuState).
    Segment,
    /// The result depends on the machine, the kernel or the time, not on the state: `rdtsc`,
    /// `rdrand`, `cpuid`, `xgetbv`, `sgdt`, `lar`, `monitor`, protection keys, shadow stacks, ...
    HostDependent,
    /// Saves or restores a processor state image with fields the harness does not model (the x87
    /// last-instruction pointers, the XSAVE header): `fxsave`, `xsave*`, `xrstor*`, `fnstenv`,
    /// `fldenv`, `fnsave`, `frstor`.
    StateImage,
}

/// Why a `Code` is not in [`host_codes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Exclusion {
    /// Not a machine instruction (`INVALID`, the `db` / `dw` pseudo-instructions).
    NotAnInstruction,
    /// Not encodable in 64-bit mode.
    Not64Bit,
    /// The host CPU (or operating system) lacks this extension.
    MissingFeature(CpuidFeature),
    Refused(Refusal),
    /// The generator cannot build this form; the string says which part.
    Unsupported(&'static str),
}

impl fmt::Display for Exclusion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Exclusion::NotAnInstruction => f.write_str("not an instruction"),
            Exclusion::Not64Bit => f.write_str("not valid in 64-bit mode"),
            Exclusion::MissingFeature(feature) => write!(f, "host lacks {feature:?}"),
            Exclusion::Refused(refusal) => write!(f, "refused ({refusal:?})"),
            Exclusion::Unsupported(what) => write!(f, "not generatable: {what}"),
        }
    }
}

fn is_segment_operand(kind: OpCodeOperandKind) -> bool {
    use OpCodeOperandKind as K;
    matches!(kind, K::seg_reg | K::es | K::cs | K::ss | K::ds | K::fs | K::gs | K::farbr2_2 | K::farbr4_2)
}

/// The refusal class of `code`, if the generator refuses it. Static: independent of the host.
pub fn refusal(code: Code) -> Option<Refusal> {
    use CpuidFeature as F;
    use Mnemonic as M;
    let op_code = code.op_code();
    let mnemonic = code.mnemonic();
    match mnemonic {
        M::Syscall | M::Sysenter | M::Int | M::Int1 | M::Into => return Some(Refusal::SystemCall),
        M::Vmcall
        | M::Vmmcall
        | M::Vmfunc
        | M::Vmgexit
        | M::Tdcall
        | M::Seamcall
        | M::Seamret
        | M::Seamops => {
            return Some(Refusal::SystemCall);
        }
        M::In | M::Out | M::Insb | M::Insw | M::Insd | M::Outsb | M::Outsw | M::Outsd => {
            return Some(Refusal::InputOutput);
        }
        M::Retf | M::Iret | M::Iretd | M::Iretq | M::Lds | M::Les | M::Lfs | M::Lgs | M::Lss => {
            return Some(Refusal::Segment);
        }
        M::Rdtsc
        | M::Rdtscp
        | M::Rdrand
        | M::Rdseed
        | M::Cpuid
        | M::Xgetbv
        | M::Rdpid
        | M::Rdpmc
        | M::Rdpru => {
            return Some(Refusal::HostDependent);
        }
        M::Sgdt | M::Sidt | M::Sldt | M::Str | M::Smsw | M::Lar | M::Lsl | M::Verr | M::Verw => {
            return Some(Refusal::HostDependent);
        }
        M::Monitor | M::Mwait | M::Monitorx | M::Mwaitx | M::Umonitor | M::Umwait | M::Tpause => {
            return Some(Refusal::HostDependent);
        }
        M::Rdpkru | M::Wrpkru | M::Xtest | M::Xbegin | M::Xend | M::Xabort | M::Ptwrite | M::Serialize => {
            return Some(Refusal::HostDependent);
        }
        M::Fxsave | M::Fxsave64 | M::Fxrstor | M::Fxrstor64 => return Some(Refusal::StateImage),
        M::Xsave | M::Xsave64 | M::Xsaveopt | M::Xsaveopt64 | M::Xsavec | M::Xsavec64 => {
            return Some(Refusal::StateImage);
        }
        M::Xsaves | M::Xsaves64 | M::Xrstor | M::Xrstor64 | M::Xrstors | M::Xrstors64 => {
            return Some(Refusal::StateImage);
        }
        M::Fnstenv | M::Fstenv | M::Fldenv | M::Fnsave | M::Fsave | M::Frstor => {
            return Some(Refusal::StateImage);
        }
        _ => {}
    }
    if op_code.is_input_output() {
        return Some(Refusal::InputOutput);
    }
    if code.is_privileged() {
        return Some(Refusal::Privileged);
    }
    for &feature in code.cpuid_features() {
        match feature {
            F::VMX
            | F::SVM
            | F::SMX
            | F::SGX1
            | F::TDX
            | F::SEV_ES
            | F::SEV_SNP
            | F::SKINIT
            | F::SKINIT_or_SVM => {
                return Some(Refusal::Privileged);
            }
            F::INVEPT | F::INVVPID | F::INVPCID | F::INVLPGB | F::MSR | F::MSRLIST | F::WRMSRNS | F::SMM => {
                return Some(Refusal::Privileged);
            }
            F::PCONFIG | F::FRED | F::LKGS | F::UINTR | F::HRESET | F::RMPQUERY | F::WBNOINVD | F::TSE => {
                return Some(Refusal::Privileged);
            }
            F::CET_SS
            | F::PKU
            | F::KL
            | F::AESKLE
            | F::WIDE_KL
            | F::WAITPKG
            | F::RTM
            | F::HLE
            | F::HLE_or_RTM => {
                return Some(Refusal::HostDependent);
            }
            F::TSXLDTRK | F::LWP | F::ENQCMD => return Some(Refusal::HostDependent),
            _ => {}
        }
    }
    if code.is_call_far() || code.is_jmp_far() || code.is_call_far_indirect() || code.is_jmp_far_indirect() {
        return Some(Refusal::Segment);
    }
    if op_code.op_kinds().iter().any(|&k| is_segment_operand(k)) {
        return Some(Refusal::Segment);
    }
    None
}

/// The operand kinds the generator has no builder for.
fn unsupported_operand(kind: OpCodeOperandKind) -> Option<&'static str> {
    use OpCodeOperandKind as K;
    match kind {
        K::br16_1 | K::br16_2 => {
            // With a 66h prefix Intel processors keep the 64-bit operand size and AMD processors
            // truncate RIP to 16 bits; iced decodes the Intel way, as a different Code.
            Some("16-bit near branch in 64-bit mode (Intel and AMD disagree)")
        }
        K::br32_1 | K::br32_4 | K::brdisp_2 | K::brdisp_4 => Some("non-64-bit branch operand"),
        K::xbegin_2 | K::xbegin_4 => Some("xbegin operand"),
        K::mem_mpx | K::mem_mib | K::bnd_reg | K::bnd_or_mem_mpx => Some("MPX operand"),
        K::k_reg | K::kp1_reg | K::k_rm | K::k_vvvv | K::k_or_mem => Some("opmask register operand"),
        K::zmm_reg | K::zmm_rm | K::zmm_vvvv | K::zmmp3_vvvv | K::zmm_or_mem | K::xmmp3_vvvv => {
            Some("AVX-512 register operand")
        }
        K::mem_vsib32z | K::mem_vsib64z => Some("ZMM vector index"),
        K::tmm_reg | K::tmm_rm | K::tmm_vvvv | K::sibmem => Some("AMX operand"),
        K::cr_reg | K::dr_reg | K::tr_reg => Some("control register operand"),
        K::imm4_m2z | K::xmm_is5 | K::ymm_is5 => Some("XOP operand"),
        _ => None,
    }
}

/// Everything that can be decided about `code` without trying to encode it: whether it is a
/// 64-bit instruction, not refused, built from operand kinds the generator knows, and executable
/// on the host. `Ok` means the generator will try.
pub fn classify(code: Code) -> Result<(), Exclusion> {
    let op_code = code.op_code();
    if !op_code.is_instruction() {
        return Err(Exclusion::NotAnInstruction);
    }
    if !op_code.mode64() {
        return Err(Exclusion::Not64Bit);
    }
    if let Some(refusal) = refusal(code) {
        return Err(Exclusion::Refused(refusal));
    }
    // endbr32 / endbr64 are no-operations on processors without CET, and are meant to be: the
    // one instruction of a missing extension that compilers emit unconditionally.
    let always_executable = matches!(code.mnemonic(), Mnemonic::Endbr64 | Mnemonic::Endbr32);
    if !always_executable && let Some(&missing) = code.cpuid_features().iter().find(|&&f| !host_has(f)) {
        return Err(Exclusion::MissingFeature(missing));
    }
    if !matches!(op_code.encoding(), EncodingKind::Legacy | EncodingKind::VEX) {
        return Err(Exclusion::Unsupported("EVEX / XOP / 3DNow! / MVEX encoding"));
    }
    if let Some(what) = op_code.op_kinds().iter().find_map(|&k| unsupported_operand(k)) {
        return Err(Exclusion::Unsupported(what));
    }
    if !op_code.intel_decoder64() || op_code.decoder_option() != DecoderOptions::NONE {
        // AMD-only forms and encodings iced only recognises on request (`ud0` without ModRM,
        // reserved NOPs, 16-bit `ret` / indirect branches): the bytes would decode as some
        // other code.
        return Err(Exclusion::Unsupported(
            "not decoded as this code by default (AMD-only or optional form)",
        ));
    }
    if op_code.is_reserved_nop() {
        return Err(Exclusion::Unsupported("reserved NOP encoding"));
    }
    if op_code.fwait() {
        // `fstcw` and friends are `wait` followed by the no-wait instruction: two instructions.
        return Err(Exclusion::Unsupported("wait-prefixed x87 form (two instructions)"));
    }
    Ok(())
}

struct HostCodes {
    all: Vec<Code>,
    by_mnemonic: Vec<(Mnemonic, Vec<Code>)>,
    excluded: Vec<(Code, Exclusion)>,
}

fn host_table() -> &'static HostCodes {
    static TABLE: OnceLock<HostCodes> = OnceLock::new();
    TABLE.get_or_init(|| {
        // Any valid layout and seed do: encodability does not depend on them.
        let generator = Generator::new(Layout::default(), 0);
        let mut all = Vec::new();
        let mut excluded = Vec::new();
        for code in Code::values() {
            let verdict = classify(code).and_then(|()| match generator.instance(code, 0) {
                Ok(_) => Ok(()),
                Err(_) => Err(Exclusion::Unsupported("no encoding that decodes back to this code")),
            });
            match verdict {
                Ok(()) => all.push(code),
                Err(why) => excluded.push((code, why)),
            }
        }
        let mut by_mnemonic: Vec<(Mnemonic, Vec<Code>)> = Vec::new();
        let mut sorted = all.clone();
        sorted.sort_by_key(|c| (c.mnemonic() as u32, *c as u32));
        for code in sorted {
            match by_mnemonic.last_mut() {
                Some((m, codes)) if *m == code.mnemonic() => codes.push(code),
                _ => by_mnemonic.push((code.mnemonic(), vec![code])),
            }
        }
        HostCodes { all, by_mnemonic, excluded }
    })
}

/// Every `Code` that is legal in 64-bit mode, not [refused](Refusal), executable with the host's
/// CPU features and for which [`Generator`] produces instances; in `Code` order. Computed once.
pub fn host_codes() -> &'static [Code] {
    &host_table().all
}

/// [`host_codes`] grouped by mnemonic (in `Mnemonic` order, codes in `Code` order): the list a
/// lifter test walks to cover every form of every mnemonic it supports.
pub fn host_codes_by_mnemonic() -> &'static [(Mnemonic, Vec<Code>)] {
    &host_table().by_mnemonic
}

/// The [`host_codes`] of one mnemonic (empty if it has none).
pub fn codes_of(mnemonic: Mnemonic) -> &'static [Code] {
    let table = host_codes_by_mnemonic();
    match table.binary_search_by_key(&(mnemonic as u32), |(m, _)| *m as u32) {
        Ok(i) => &table[i].1,
        Err(_) => &[],
    }
}

/// The codes left out of [`host_codes`], each with the reason.
pub fn excluded_codes() -> &'static [(Code, Exclusion)] {
    &host_table().excluded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_cover_the_dangerous_classes() {
        assert_eq!(refusal(Code::Syscall), Some(Refusal::SystemCall));
        assert_eq!(refusal(Code::Sysenter), Some(Refusal::SystemCall));
        assert_eq!(refusal(Code::Int_imm8), Some(Refusal::SystemCall));
        assert_eq!(refusal(Code::Vmcall), Some(Refusal::SystemCall));
        assert_eq!(refusal(Code::Hlt), Some(Refusal::Privileged));
        assert_eq!(refusal(Code::Mov_cr_r64), Some(Refusal::Privileged));
        assert_eq!(refusal(Code::Wrmsr), Some(Refusal::Privileged));
        assert_eq!(refusal(Code::Cli), Some(Refusal::Privileged));
        assert_eq!(refusal(Code::In_AL_imm8), Some(Refusal::InputOutput));
        assert_eq!(refusal(Code::Outsb_DX_m8), Some(Refusal::InputOutput));
        assert_eq!(refusal(Code::Mov_Sreg_rm16), Some(Refusal::Segment));
        assert_eq!(refusal(Code::Pushq_FS), Some(Refusal::Segment));
        assert_eq!(refusal(Code::Iretq), Some(Refusal::Segment));
        assert_eq!(refusal(Code::Jmp_m1664), Some(Refusal::Segment));
        assert_eq!(refusal(Code::Rdtsc), Some(Refusal::HostDependent));
        assert_eq!(refusal(Code::Cpuid), Some(Refusal::HostDependent));
        assert_eq!(refusal(Code::Rdrand_r64), Some(Refusal::HostDependent));
        assert_eq!(refusal(Code::Fxsave_m512byte), Some(Refusal::StateImage));
        assert_eq!(refusal(Code::Xsave_mem), Some(Refusal::StateImage));
        for ok in
            [Code::Add_rm64_r64, Code::Int3, Code::Ud2, Code::Pushfq, Code::Rdfsbase_r64, Code::Movsb_m8_m8]
        {
            assert_eq!(refusal(ok), None, "{ok:?}");
        }
    }

    #[test]
    fn classification_gives_the_first_reason() {
        assert_eq!(classify(Code::INVALID), Err(Exclusion::NotAnInstruction));
        assert_eq!(classify(Code::DeclareByte), Err(Exclusion::NotAnInstruction));
        assert_eq!(classify(Code::Aaa), Err(Exclusion::Not64Bit));
        assert_eq!(classify(Code::Pushad), Err(Exclusion::Not64Bit));
        assert_eq!(classify(Code::Syscall), Err(Exclusion::Refused(Refusal::SystemCall)));
        if cfg!(target_arch = "x86_64") {
            assert!(matches!(classify(Code::Jmp_rel16), Err(Exclusion::Unsupported(_))));
            assert_eq!(classify(Code::Add_rm64_r64), Ok(()));
        }
        assert_eq!(classify(Code::Endbr64), Ok(()));
        if !host_has(CpuidFeature::AVX512F) {
            assert_eq!(
                classify(Code::EVEX_Vaddps_zmm_k1z_zmm_zmmm512b32_er),
                Err(Exclusion::MissingFeature(CpuidFeature::AVX512F))
            );
        }
    }
}
