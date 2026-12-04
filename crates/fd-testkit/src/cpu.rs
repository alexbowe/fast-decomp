//! Which instruction-set extensions the host CPU (and operating system) can execute.

use iced_x86::CpuidFeature;

/// True if the host can execute instructions that need `feature`.
///
/// Conservative: a feature this table does not know (vendor-specific or newer than the table) is
/// reported as absent, as is everything on a host that is not x86-64. Features that only exist
/// on processors older than x86-64 (the `*_ONLY` ones) are absent.
pub fn host_has(feature: CpuidFeature) -> bool {
    imp::host_has(feature)
}

/// True if the host has every feature in the list (iced's `Code::cpuid_features()`).
pub fn host_has_all(features: &[CpuidFeature]) -> bool {
    features.iter().all(|&f| host_has(f))
}

#[cfg(not(target_arch = "x86_64"))]
mod imp {
    use iced_x86::CpuidFeature;

    pub fn host_has(_: CpuidFeature) -> bool {
        false
    }
}

#[cfg(target_arch = "x86_64")]
mod imp {
    use core::arch::x86_64::__cpuid_count;
    use std::sync::OnceLock;

    use iced_x86::CpuidFeature;

    /// The CPUID words the table reads.
    struct Leaves {
        l1_ecx: u32,
        l1_edx: u32,
        l7_ebx: u32,
        l7_ecx: u32,
        l7_edx: u32,
        l7_1_eax: u32,
        l7_1_edx: u32,
        ld_1_eax: u32,
        e1_ecx: u32,
        e1_edx: u32,
        e8_ebx: u32,
        /// The operating system saves YMM state.
        os_avx: bool,
        /// The operating system saves opmask and ZMM state.
        os_avx512: bool,
    }

    fn leaves() -> &'static Leaves {
        static LEAVES: OnceLock<Leaves> = OnceLock::new();
        LEAVES.get_or_init(|| {
            let max = __cpuid_count(0, 0).eax;
            let max_ext = __cpuid_count(0x8000_0000, 0).eax;
            let leaf = |leaf: u32, sub: u32| {
                let supported = if leaf < 0x8000_0000 { leaf <= max } else { leaf <= max_ext };
                if supported { __cpuid_count(leaf, sub) } else { __cpuid_count(0x8000_0000, 0).zeroed() }
            };
            let (l1, l7, l7_1, ld_1) = (leaf(1, 0), leaf(7, 0), leaf(7, 1), leaf(0xD, 1));
            let (e1, e8) = (leaf(0x8000_0001, 0), leaf(0x8000_0008, 0));
            Leaves {
                l1_ecx: l1.ecx,
                l1_edx: l1.edx,
                l7_ebx: l7.ebx,
                l7_ecx: l7.ecx,
                l7_edx: l7.edx,
                l7_1_eax: l7_1.eax,
                l7_1_edx: l7_1.edx,
                ld_1_eax: ld_1.eax,
                e1_ecx: e1.ecx,
                e1_edx: e1.edx,
                e8_ebx: e8.ebx,
                os_avx: std::arch::is_x86_feature_detected!("avx"),
                os_avx512: std::arch::is_x86_feature_detected!("avx512f"),
            }
        })
    }

    trait Zeroed {
        fn zeroed(self) -> Self;
    }

    impl Zeroed for core::arch::x86_64::CpuidResult {
        fn zeroed(mut self) -> Self {
            (self.eax, self.ebx, self.ecx, self.edx) = (0, 0, 0, 0);
            self
        }
    }

    fn bit(word: u32, bit: u32) -> bool {
        word >> bit & 1 != 0
    }

    pub fn host_has(feature: CpuidFeature) -> bool {
        use CpuidFeature as F;
        let l = leaves();
        let avx = |word: u32, b: u32| l.os_avx && bit(word, b);
        let avx512 = |word: u32, b: u32| l.os_avx512 && bit(word, b);
        match feature {
            // Part of every x86-64 processor.
            F::INTEL8086 | F::INTEL186 | F::INTEL286 | F::INTEL386 | F::INTEL486 | F::X64 | F::CPUID => true,
            F::MULTIBYTENOP | F::PAUSE | F::FPU287 | F::FPU387 => true,
            F::FPU => bit(l.l1_edx, 0),
            F::TSC => bit(l.l1_edx, 4),
            F::MSR => bit(l.l1_edx, 5),
            F::CX8 => bit(l.l1_edx, 8),
            F::SEP => bit(l.l1_edx, 11),
            F::CMOV => bit(l.l1_edx, 15),
            F::CLFSH => bit(l.l1_edx, 19),
            F::MMX => bit(l.l1_edx, 23),
            F::FXSR => bit(l.l1_edx, 24),
            F::SSE => bit(l.l1_edx, 25),
            F::SSE2 => bit(l.l1_edx, 26),
            F::SSE3 => bit(l.l1_ecx, 0),
            F::PCLMULQDQ => bit(l.l1_ecx, 1),
            F::MONITOR => bit(l.l1_ecx, 3),
            F::VMX | F::INVEPT | F::INVVPID => bit(l.l1_ecx, 5),
            F::SMX => bit(l.l1_ecx, 6),
            F::SSSE3 => bit(l.l1_ecx, 9),
            F::FMA => avx(l.l1_ecx, 12),
            F::CMPXCHG16B => bit(l.l1_ecx, 13),
            F::SSE4_1 => bit(l.l1_ecx, 19),
            F::SSE4_2 => bit(l.l1_ecx, 20),
            F::MOVBE => bit(l.l1_ecx, 22),
            F::POPCNT => bit(l.l1_ecx, 23),
            F::AES => bit(l.l1_ecx, 25),
            F::XSAVE => bit(l.l1_ecx, 26) && bit(l.l1_ecx, 27),
            F::AVX => avx(l.l1_ecx, 28),
            F::F16C => avx(l.l1_ecx, 29),
            F::RDRAND => bit(l.l1_ecx, 30),
            F::FSGSBASE => bit(l.l7_ebx, 0),
            F::SGX1 => bit(l.l7_ebx, 2),
            F::BMI1 => bit(l.l7_ebx, 3),
            F::HLE => bit(l.l7_ebx, 4),
            F::AVX2 => avx(l.l7_ebx, 5),
            F::BMI2 => bit(l.l7_ebx, 8),
            F::INVPCID => bit(l.l7_ebx, 10),
            F::RTM => bit(l.l7_ebx, 11),
            F::HLE_or_RTM => bit(l.l7_ebx, 4) || bit(l.l7_ebx, 11),
            F::MPX => bit(l.l7_ebx, 14),
            F::AVX512F => avx512(l.l7_ebx, 16),
            F::AVX512DQ => avx512(l.l7_ebx, 17),
            F::RDSEED => bit(l.l7_ebx, 18),
            F::ADX => bit(l.l7_ebx, 19),
            F::SMAP => bit(l.l7_ebx, 20),
            F::AVX512_IFMA => avx512(l.l7_ebx, 21),
            F::CLFLUSHOPT => bit(l.l7_ebx, 23),
            F::CLWB => bit(l.l7_ebx, 24),
            F::AVX512PF => avx512(l.l7_ebx, 26),
            F::AVX512ER => avx512(l.l7_ebx, 27),
            F::AVX512CD => avx512(l.l7_ebx, 28),
            F::SHA => bit(l.l7_ebx, 29),
            F::AVX512BW => avx512(l.l7_ebx, 30),
            F::AVX512VL => avx512(l.l7_ebx, 31),
            F::PREFETCHWT1 => bit(l.l7_ecx, 0),
            F::AVX512_VBMI => avx512(l.l7_ecx, 1),
            F::PKU => bit(l.l7_ecx, 3) && bit(l.l7_ecx, 4),
            F::WAITPKG => bit(l.l7_ecx, 5),
            F::AVX512_VBMI2 => avx512(l.l7_ecx, 6),
            F::CET_SS => bit(l.l7_ecx, 7),
            F::GFNI => bit(l.l7_ecx, 8),
            F::VAES => avx(l.l7_ecx, 9),
            F::VPCLMULQDQ => avx(l.l7_ecx, 10),
            F::AVX512_VNNI => avx512(l.l7_ecx, 11),
            F::AVX512_BITALG => avx512(l.l7_ecx, 12),
            F::AVX512_VPOPCNTDQ => avx512(l.l7_ecx, 14),
            F::RDPID => bit(l.l7_ecx, 22),
            F::KL => bit(l.l7_ecx, 23),
            F::CLDEMOTE => bit(l.l7_ecx, 25),
            F::MOVDIRI => bit(l.l7_ecx, 27),
            F::MOVDIR64B => bit(l.l7_ecx, 28),
            F::ENQCMD => bit(l.l7_ecx, 29),
            F::AVX512_4VNNIW => avx512(l.l7_edx, 2),
            F::AVX512_4FMAPS => avx512(l.l7_edx, 3),
            F::UINTR => bit(l.l7_edx, 5),
            F::AVX512_VP2INTERSECT => avx512(l.l7_edx, 8),
            F::SERIALIZE => bit(l.l7_edx, 14),
            F::TSXLDTRK => bit(l.l7_edx, 16),
            F::PCONFIG => bit(l.l7_edx, 18),
            F::CET_IBT => bit(l.l7_edx, 20),
            F::AVX512_FP16 => avx512(l.l7_edx, 23),
            F::SHA512 => avx(l.l7_1_eax, 0),
            F::SM3 => avx(l.l7_1_eax, 1),
            F::SM4 => avx(l.l7_1_eax, 2),
            F::RAO_INT => bit(l.l7_1_eax, 3),
            F::AVX_VNNI => avx(l.l7_1_eax, 4),
            F::AVX512_BF16 => avx512(l.l7_1_eax, 5),
            F::CMPCCXADD => bit(l.l7_1_eax, 7),
            F::WRMSRNS => bit(l.l7_1_eax, 19),
            F::HRESET => bit(l.l7_1_eax, 22),
            F::AVX_IFMA => avx(l.l7_1_eax, 23),
            F::MSRLIST => bit(l.l7_1_eax, 27),
            F::AVX_VNNI_INT8 => avx(l.l7_1_edx, 4),
            F::AVX_NE_CONVERT => avx(l.l7_1_edx, 5),
            F::AVX_VNNI_INT16 => avx(l.l7_1_edx, 10),
            F::PREFETCHITI => bit(l.l7_1_edx, 14),
            F::XSAVEOPT => bit(l.ld_1_eax, 0),
            F::XSAVEC => bit(l.ld_1_eax, 1),
            F::XSAVES => bit(l.ld_1_eax, 3),
            F::SVM | F::SKINIT_or_SVM => bit(l.e1_ecx, 2),
            F::LZCNT => bit(l.e1_ecx, 5),
            F::SSE4A => bit(l.e1_ecx, 6),
            F::PREFETCHW => bit(l.e1_ecx, 8),
            F::XOP => avx(l.e1_ecx, 11),
            F::SKINIT => bit(l.e1_ecx, 12),
            F::LWP => bit(l.e1_ecx, 15),
            F::FMA4 => avx(l.e1_ecx, 16),
            F::TBM => bit(l.e1_ecx, 21),
            F::MONITORX => bit(l.e1_ecx, 29),
            F::SYSCALL => bit(l.e1_edx, 11),
            F::RDTSCP => bit(l.e1_edx, 27),
            F::D3NOWEXT => bit(l.e1_edx, 30),
            F::D3NOW => bit(l.e1_edx, 31),
            F::RDPMC => true,
            F::CLZERO => bit(l.e8_ebx, 0),
            F::RDPRU => bit(l.e8_ebx, 4),
            F::MCOMMIT => bit(l.e8_ebx, 8),
            F::WBNOINVD => bit(l.e8_ebx, 9),
            _ => false,
        }
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn agrees_with_the_standard_library_detection() {
        use std::arch::is_x86_feature_detected as detected;
        let pairs = [
            (CpuidFeature::SSE2, detected!("sse2")),
            (CpuidFeature::SSE4_2, detected!("sse4.2")),
            (CpuidFeature::AVX, detected!("avx")),
            (CpuidFeature::AVX2, detected!("avx2")),
            (CpuidFeature::FMA, detected!("fma")),
            (CpuidFeature::BMI1, detected!("bmi1")),
            (CpuidFeature::BMI2, detected!("bmi2")),
            (CpuidFeature::LZCNT, detected!("lzcnt")),
            (CpuidFeature::POPCNT, detected!("popcnt")),
            (CpuidFeature::AES, detected!("aes")),
            (CpuidFeature::PCLMULQDQ, detected!("pclmulqdq")),
            (CpuidFeature::F16C, detected!("f16c")),
            (CpuidFeature::MOVBE, detected!("movbe")),
            (CpuidFeature::ADX, detected!("adx")),
            (CpuidFeature::SHA, detected!("sha")),
            (CpuidFeature::RTM, detected!("rtm")),
            (CpuidFeature::AVX512F, detected!("avx512f")),
            (CpuidFeature::AVX512BW, detected!("avx512bw")),
            (CpuidFeature::GFNI, detected!("gfni")),
            (CpuidFeature::CMPXCHG16B, detected!("cmpxchg16b")),
            (CpuidFeature::RDRAND, detected!("rdrand")),
            (CpuidFeature::XSAVE, detected!("xsave")),
        ];
        for (feature, expected) in pairs {
            assert_eq!(host_has(feature), expected, "{feature:?}");
        }
        assert!(host_has(CpuidFeature::X64));
        assert!(!host_has(CpuidFeature::INTEL386_ONLY));
        assert!(host_has_all(&[CpuidFeature::SSE, CpuidFeature::SSE2]));
        assert!(!host_has_all(&[CpuidFeature::SSE, CpuidFeature::PADLOCK_ACE]));
    }
}
