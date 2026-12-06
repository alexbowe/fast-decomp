//! AArch64 (ARM64) decoder, disassembly formatter, ABI descriptors, and IR lifter.

pub mod abi;
mod cx;
pub mod decode;
mod flags;
pub mod fmt;
pub mod intrinsics;
pub mod lift;
pub mod regs;
mod sem_fp;
mod sem_int;
mod sem_mem;
mod sem_vec;

pub use abi::{AAPCS64, DARWIN, call_sets};
pub use decode::{AddrMode, Cond, Extend, FlowKind, Inst, Mnemonic, Op, Shift, UnliftedKind, decode};
pub use fmt::format_inst;
pub use lift::{
    CallResolver, CallSpec, CodeSlice, CodeSource, LiftOptions, LiftScratch, LiftStats, lift, lift_with,
};
pub use regs::ISA;

#[cfg(test)]
mod tests {
    use fd_core::{BlockEnd, EdgeKind, FuncGraph, FuncGraphBuilder, Va};
    use fd_ir::{Function, verify};

    use super::*;

    fn lift_bytes(words: &[u32], end: BlockEnd) -> Function {
        let mut bytes = Vec::with_capacity(words.len() * 4);
        for &w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        let base = Va(0x1000);
        let mut b = FuncGraphBuilder::new();
        b.begin(base);
        b.block(base, Va(base.0 + bytes.len() as u64), end);
        let mut graph = FuncGraph::new();
        b.finish(&mut graph).unwrap();
        let slice = CodeSlice { base, bytes: &bytes };
        let mut func = Function::new(&ISA);
        let mut scratch = LiftScratch::new();
        let stats = lift(&graph, &slice, &DARWIN, &mut func, &mut scratch);
        assert_eq!(stats.unknown, 0, "unexpected unlifted: {:?}", scratch.unlifted());
        verify(&func).unwrap_or_else(|e| panic!("IR verify failed: {e:?}\n{func}"));
        func
    }

    #[test]
    fn lift_add_ret() {
        // add w0, w0, w1 ; ret
        let func = lift_bytes(&[0x0b01_0000, 0xd65f_03c0], BlockEnd::Return);
        let text = format!("{func}");
        assert!(text.contains("add"), "{text}");
        assert!(text.contains("return"), "{text}");
    }

    #[test]
    fn lift_prologue_epilogue_and_call() {
        // stp x29, x30, [sp, #-16]!
        // mov x29, sp
        // bl +16
        // ldp x29, x30, [sp], #16
        // ret
        let func =
            lift_bytes(&[0xa9bf_7bfd, 0x9100_03fd, 0x9400_0004, 0xa8c1_7bfd, 0xd65f_03c0], BlockEnd::Return);
        let text = format!("{func}");
        assert!(text.contains("call"), "{text}");
    }

    #[test]
    fn lift_cmp_bcond_fuses_flags() {
        // cmp w0, #10 ; b.lt +12 ; mov w0, #1 ; ret ; mov w0, #2 ; ret
        let words: [u32; 6] = [
            0x7100_281f, // subs wzr, w0, #10
            0x5400_006b, // b.lt +12 (to 0x1010)
            0x5280_0020, // movz w0, #1
            0xd65f_03c0, // ret
            0x5280_0040, // movz w0, #2
            0xd65f_03c0, // ret
        ];
        let mut bytes = Vec::new();
        for w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        let base = Va(0x1000);
        let mut gb = FuncGraphBuilder::new();
        gb.begin(base);
        let b0 = gb.block(Va(0x1000), Va(0x1008), BlockEnd::CondJump);
        gb.block(Va(0x1008), Va(0x1010), BlockEnd::Return);
        gb.block(Va(0x1010), Va(0x1018), BlockEnd::Return);
        gb.edge(b0, EdgeKind::CondTaken, Va(0x1010));
        gb.edge(b0, EdgeKind::CondNotTaken, Va(0x1008));
        let mut graph = FuncGraph::new();
        gb.finish(&mut graph).unwrap();

        let slice = CodeSlice { base, bytes: &bytes };
        let mut func = Function::new(&ISA);
        let mut scratch = LiftScratch::new();
        let stats = lift(&graph, &slice, &DARWIN, &mut func, &mut scratch);
        assert_eq!(stats.unknown, 0);
        verify(&func).unwrap_or_else(|e| panic!("verify failed: {e:?}\n{func}"));
        let text = format!("{func}");
        assert!(text.contains("slt "), "expected fused slt:\n{text}");
        assert!(!text.contains("setreg n"), "dead flags should be elided:\n{text}");
    }

    #[test]
    fn lift_fp_and_neon() {
        // fadd d0, d0, d1 ; fcmp d0, #0.0 ; fcsel d0, d0, d1, gt ; add v0.4s, v0.4s, v1.4s ; ret
        let func = lift_bytes(
            &[
                0x1e61_2800, // fadd d0, d0, d1
                0x1e60_2008, // fcmp d0, #0.0
                0x1e61_cc00, // fcsel d0, d0, d1, gt
                0x4ea1_8400, // add v0.4s, v0.4s, v1.4s
                0xd65f_03c0, // ret
            ],
            BlockEnd::Return,
        );
        let text = format!("{func}");
        assert!(text.contains("fadd"), "{text}");
        assert!(text.contains("ogt "), "{text}");
        assert!(text.contains("add.x32"), "{text}");
    }
}
