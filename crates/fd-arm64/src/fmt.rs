//! Human-readable AArch64 disassembly formatter (used by `fast-decomp disasm` and diagnostics).

use core::fmt::Write;

use crate::decode::{AddrMode, Extend, Inst, Op, Shift};

fn gpr_name(n: u8, is_64: bool, is_sp: bool) -> &'static str {
    const X: [&str; 32] = [
        "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
        "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29",
        "x30", "xzr",
    ];
    const W: [&str; 32] = [
        "w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7", "w8", "w9", "w10", "w11", "w12", "w13", "w14", "w15",
        "w16", "w17", "w18", "w19", "w20", "w21", "w22", "w23", "w24", "w25", "w26", "w27", "w28", "w29",
        "w30", "wzr",
    ];
    let i = (n & 31) as usize;
    if i == 31 && is_sp {
        return if is_64 { "sp" } else { "wsp" };
    }
    if is_64 { X[i] } else { W[i] }
}

fn fp_reg_prefix(bits: u32) -> &'static str {
    match bits {
        8 => "b",
        16 => "h",
        32 => "s",
        64 => "d",
        _ => "q",
    }
}

fn shift_name(s: Shift) -> &'static str {
    match s {
        Shift::Lsl => "lsl",
        Shift::Lsr => "lsr",
        Shift::Asr => "asr",
        Shift::Ror => "ror",
    }
}

fn extend_name(e: Extend) -> &'static str {
    match e {
        Extend::Uxtb => "uxtb",
        Extend::Uxth => "uxth",
        Extend::Uxtw => "uxtw",
        Extend::Uxtx => "uxtx",
        Extend::Sxtb => "sxtb",
        Extend::Sxth => "sxth",
        Extend::Sxtw => "sxtw",
        Extend::Sxtx => "sxtx",
    }
}

fn fmt_mem(ins: Inst, out: &mut String) {
    let base = gpr_name(ins.rn, true, true);
    match ins.addr_mode() {
        AddrMode::Offset => {
            if ins.imm == 0 {
                let _ = write!(out, "[{base}]");
            } else {
                let _ = write!(out, "[{base}, #{:#x}]", ins.imm);
            }
        }
        AddrMode::PreIndex => {
            let _ = write!(out, "[{base}, #{:#x}]!", ins.imm);
        }
        AddrMode::PostIndex => {
            let _ = write!(out, "[{base}], #{:#x}", ins.imm);
        }
        AddrMode::RegOffset => {
            let (ext, shift) = ins.mem_extend();
            let idx_64 = matches!(ext, Extend::Uxtx | Extend::Sxtx);
            let idx = gpr_name(ins.rm, idx_64, false);
            if shift != 0 {
                let _ = write!(out, "[{base}, {idx}, {} #{shift}]", extend_name(ext));
            } else if ext != Extend::Uxtx {
                let _ = write!(out, "[{base}, {idx}, {}]", extend_name(ext));
            } else {
                let _ = write!(out, "[{base}, {idx}]");
            }
        }
        AddrMode::Literal => {
            let _ = write!(out, "{:#x}", ins.imm as u64);
        }
    }
}

/// Appends the formatted disassembly of `ins` to `out`.
pub fn format_inst(ins: Inst, out: &mut String) {
    let is64 = ins.is_64();
    let rd = gpr_name(ins.rd, is64, ins.rd_is_sp());
    let rn = gpr_name(ins.rn, is64, ins.rn_is_sp());
    let rm = gpr_name(ins.rm, is64, false);

    match ins.op {
        Op::Invalid => {
            let _ = write!(out, ".word {:#010x}", ins.word);
        }
        Op::Unlifted(_) => {
            let _ = write!(out, "{} ; {:#010x}", ins.mnemonic(), ins.word);
        }
        Op::B | Op::Bl => {
            let _ = write!(out, "{} {:#x}", ins.mnemonic(), ins.imm as u64);
        }
        Op::BCond => {
            let _ = write!(out, "b.{} {:#x}", ins.cond().name(), ins.imm as u64);
        }
        Op::Cbz | Op::Cbnz => {
            let _ =
                write!(out, "{} {}, {:#x}", ins.mnemonic(), gpr_name(ins.rn, is64, false), ins.imm as u64);
        }
        Op::Tbz | Op::Tbnz => {
            let _ = write!(
                out,
                "{} {}, #{}, {:#x}",
                ins.mnemonic(),
                gpr_name(ins.rn, is64, false),
                ins.aux,
                ins.imm as u64
            );
        }
        Op::Br | Op::Blr | Op::Bra | Op::Blra => {
            let _ = write!(out, "{} {}", ins.mnemonic(), gpr_name(ins.rn, true, false));
        }
        Op::Ret => {
            if ins.rn == 30 {
                out.push_str("ret");
            } else {
                let _ = write!(out, "ret {}", gpr_name(ins.rn, true, false));
            }
        }
        Op::Reta | Op::Nop | Op::Yield | Op::Dmb | Op::Dsb | Op::Isb | Op::Clrex => {
            out.push_str(ins.mnemonic());
        }
        Op::PacLr => {
            let crm = (ins.word >> 8) & 0xf;
            let op2 = (ins.word >> 5) & 7;
            let mn = match (crm, op2) {
                (0, 7) => "xpaclri",
                (3, 0) => "paciaz",
                (3, 1) => "paciasp",
                (3, 2) => "pacibz",
                (3, 3) => "pacibsp",
                (3, 4) => "autiaz",
                (3, 5) => "autiasp",
                (3, 6) => "autibz",
                (3, 7) => "autibsp",
                _ => "pacibsp",
            };
            out.push_str(mn);
        }
        Op::Pac1716 => {
            let op2 = (ins.word >> 5) & 7;
            let mn = match op2 {
                0 => "pacia1716",
                2 => "pacib1716",
                4 => "autia1716",
                6 => "autib1716",
                _ => "pacib1716",
            };
            out.push_str(mn);
        }
        Op::Brk | Op::Hlt | Op::Udf | Op::Svc => {
            let _ = write!(out, "{} #{:#x}", ins.mnemonic(), ins.imm);
        }
        Op::Adr | Op::Adrp => {
            let _ =
                write!(out, "{} {}, {:#x}", ins.mnemonic(), gpr_name(ins.rd, true, false), ins.imm as u64);
        }
        Op::Movz | Op::Movn | Op::Movk => {
            if ins.aux != 0 {
                let _ = write!(out, "{} {rd}, #{:#x}, lsl #{}", ins.mnemonic(), ins.imm, ins.aux);
            } else {
                let _ = write!(out, "{} {rd}, #{:#x}", ins.mnemonic(), ins.imm);
            }
        }
        Op::AddImm | Op::SubImm => {
            if ins.sets_flags() && ins.rd == 31 {
                let mn = if ins.op == Op::SubImm { "cmp" } else { "cmn" };
                let _ = write!(out, "{mn} {rn}, #{:#x}", ins.imm);
            } else {
                let _ = write!(out, "{} {rd}, {rn}, #{:#x}", ins.mnemonic(), ins.imm);
            }
        }
        Op::AndImm | Op::OrrImm | Op::EorImm => {
            if ins.sets_flags() && ins.rd == 31 {
                let _ = write!(out, "tst {rn}, #{:#x}", ins.imm as u64);
            } else {
                let _ = write!(out, "{} {rd}, {rn}, #{:#x}", ins.mnemonic(), ins.imm as u64);
            }
        }
        Op::AddShift
        | Op::SubShift
        | Op::AndShift
        | Op::BicShift
        | Op::OrrShift
        | Op::OrnShift
        | Op::EorShift
        | Op::EonShift => {
            let (sh, amt) = ins.shift();
            if ins.op == Op::OrrShift && ins.rn == 31 && amt == 0 && sh == Shift::Lsl {
                let _ = write!(out, "mov {rd}, {rm}");
            } else if amt != 0 {
                let _ = write!(out, "{} {rd}, {rn}, {rm}, {} #{amt}", ins.mnemonic(), shift_name(sh));
            } else {
                let _ = write!(out, "{} {rd}, {rn}, {rm}", ins.mnemonic());
            }
        }
        Op::AddExt | Op::SubExt => {
            let (ext, amt) = ins.extend();
            if amt != 0 {
                let _ = write!(out, "{} {rd}, {rn}, {rm}, {} #{amt}", ins.mnemonic(), extend_name(ext));
            } else {
                let _ = write!(out, "{} {rd}, {rn}, {rm}, {}", ins.mnemonic(), extend_name(ext));
            }
        }
        Op::Sbfm | Op::Bfm | Op::Ubfm => {
            let (immr, imms) = ins.bitfield();
            let _ = write!(out, "{} {rd}, {rn}, #{immr}, #{imms}", ins.mnemonic());
        }
        Op::Extr => {
            let _ = write!(out, "extr {rd}, {rn}, {rm}, #{}", ins.imm);
        }
        Op::Madd | Op::Msub => {
            if ins.ra == 31 {
                let mn = if ins.op == Op::Madd { "mul" } else { "mneg" };
                let _ = write!(out, "{mn} {rd}, {rn}, {rm}");
            } else {
                let ra = gpr_name(ins.ra, is64, false);
                let _ = write!(out, "{} {rd}, {rn}, {rm}, {ra}", ins.mnemonic());
            }
        }
        Op::Smaddl | Op::Smsubl | Op::Umaddl | Op::Umsubl => {
            let rn32 = gpr_name(ins.rn, false, false);
            let rm32 = gpr_name(ins.rm, false, false);
            if ins.ra == 31 {
                let mn = match ins.op {
                    Op::Smaddl => "smull",
                    Op::Smsubl => "smnegl",
                    Op::Umaddl => "umull",
                    Op::Umsubl => "umnegl",
                    _ => unreachable!(),
                };
                let _ = write!(out, "{mn} {rd}, {rn32}, {rm32}");
            } else {
                let ra = gpr_name(ins.ra, true, false);
                let _ = write!(out, "{} {rd}, {rn32}, {rm32}, {ra}", ins.mnemonic());
            }
        }
        Op::Csel | Op::Csinc | Op::Csinv | Op::Csneg => {
            let _ = write!(out, "{} {rd}, {rn}, {rm}, {}", ins.mnemonic(), ins.cond().name());
        }
        Op::CcmpReg | Op::CcmnReg => {
            let _ = write!(
                out,
                "{} {rn}, {rm}, #{:#x}, {}",
                ins.mnemonic(),
                (ins.aux >> 8) & 0xf,
                ins.cond().name()
            );
        }
        Op::CcmpImm | Op::CcmnImm => {
            let _ = write!(
                out,
                "{} {rn}, #{}, #{:#x}, {}",
                ins.mnemonic(),
                ins.imm,
                (ins.aux >> 8) & 0xf,
                ins.cond().name()
            );
        }
        Op::Ldr | Op::Ldrs | Op::Str | Op::Ldra | Op::LdrLit | Op::LdrswLit => {
            let mn = match (ins.op, ins.mem_size()) {
                (Op::Ldr, 1) => "ldrb",
                (Op::Ldr, 2) => "ldrh",
                (Op::Ldrs, 1) => "ldrsb",
                (Op::Ldrs, 2) => "ldrsh",
                (Op::Ldrs, 4) => "ldrsw",
                (Op::Str, 1) => "strb",
                (Op::Str, 2) => "strh",
                _ => ins.mnemonic(),
            };
            let _ = write!(out, "{mn} {}, ", gpr_name(ins.rd, is64, false));
            fmt_mem(ins, out);
        }
        Op::Ldp | Op::Ldpsw | Op::Stp => {
            let rt2 = gpr_name(ins.ra, is64, false);
            let _ = write!(out, "{} {}, {rt2}, ", ins.mnemonic(), gpr_name(ins.rd, is64, false));
            fmt_mem(ins, out);
        }
        Op::LdrVec | Op::StrVec | Op::LdrVecLit => {
            let p = fp_reg_prefix(ins.mem_size() * 8);
            let _ = write!(out, "{} {p}{}, ", ins.mnemonic(), ins.rd);
            fmt_mem(ins, out);
        }
        Op::LdpVec | Op::StpVec => {
            let p = fp_reg_prefix(ins.mem_size() * 8);
            let _ = write!(out, "{} {p}{}, {p}{}, ", ins.mnemonic(), ins.rd, ins.ra);
            fmt_mem(ins, out);
        }
        Op::Fadd
        | Op::Fsub
        | Op::Fmul
        | Op::Fdiv
        | Op::Fmax
        | Op::Fmin
        | Op::Fmaxnm
        | Op::Fminnm
        | Op::Fnmul => {
            let p = fp_reg_prefix(ins.fp_bits());
            let _ = write!(out, "{} {p}{}, {p}{}, {p}{}", ins.mnemonic(), ins.rd, ins.rn, ins.rm);
        }
        Op::Fcmp => {
            let p = fp_reg_prefix(ins.fp_bits());
            let _ = write!(out, "fcmp {p}{}, {p}{}", ins.rn, ins.rm);
        }
        Op::FcmpZero => {
            let p = fp_reg_prefix(ins.fp_bits());
            let _ = write!(out, "fcmp {p}{}, #0.0", ins.rn);
        }
        _ => {
            let _ = write!(out, "{} {rd}, {rn}, {rm}", ins.mnemonic());
        }
    }
}
