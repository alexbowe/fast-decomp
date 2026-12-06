//! Scalar floating-point semantics (FP32 / FP64).

use fd_ir::{FToIMode, FloatCC, MinMaxKind, RoundMode, Ty};

use crate::cx::{FlagSrc, Lifter};
use crate::decode::{Inst, Op};
use crate::flags::{F_C, F_N, F_V, F_Z};
use crate::regs::{C, N, V, Z};

fn round_mode(code: u32) -> RoundMode {
    match code {
        0 => RoundMode::NearestEven,
        1 => RoundMode::TowardZero,
        2 => RoundMode::Down,
        3 => RoundMode::Up,
        _ => RoundMode::NearestAway,
    }
}

impl Lifter<'_, '_> {
    pub(crate) fn lift_fp(&mut self, ins: Inst) -> bool {
        let bits = ins.fp_bits();
        // FP16 scalar ops fall through to bounded Unknown (fd-ir floats are f32/f64).
        if matches!(
            ins.op,
            Op::FmovReg
                | Op::FmovImm
                | Op::Fabs
                | Op::Fneg
                | Op::Fsqrt
                | Op::Frint
                | Op::Fadd
                | Op::Fsub
                | Op::Fmul
                | Op::Fnmul
                | Op::Fdiv
                | Op::Fmax
                | Op::Fmin
                | Op::Fmaxnm
                | Op::Fminnm
                | Op::Fmadd
                | Op::Fmsub
                | Op::Fnmadd
                | Op::Fnmsub
                | Op::Fcmp
                | Op::FcmpZero
                | Op::Scvtf
                | Op::Ucvtf
                | Op::Fcvts
                | Op::Fcvtu
        ) && bits != 32
            && bits != 64
        {
            return false;
        }

        match ins.op {
            Op::FmovReg => {
                let v = self.read_vec(ins.rn, bits);
                self.write_vec(ins.rd, bits, v);
            }
            Op::FmovImm => {
                let val = self.b.iconst(Ty::bits_of(bits), ins.imm as u64);
                self.write_vec(ins.rd, bits, val);
            }
            Op::FmovGprToFp => {
                let v = self.read_gpr(ins.rn, bits, false);
                self.write_vec(ins.rd, bits, v);
            }
            Op::FmovFpToGpr => {
                let v = self.read_vec(ins.rn, bits);
                self.write_gpr(ins.rd, bits, false, v);
            }
            Op::FmovGprToVecHi => {
                let lo = self.read_vec(ins.rd, 64);
                let hi = self.read_gpr(ins.rn, 64, false);
                let full = self.b.concat(hi, lo);
                self.write_vec(ins.rd, 128, full);
            }
            Op::FmovVecHiToGpr => {
                let full = self.read_vec(ins.rn, 128);
                let hi = self.b.extract(Ty::I64, full, 64);
                self.write_gpr(ins.rd, 64, false, hi);
            }

            Op::Fabs => {
                let a = self.read_vec(ins.rn, bits);
                let res = self.b.fabs(a);
                self.write_vec(ins.rd, bits, res);
            }
            Op::Fneg => {
                let a = self.read_vec(ins.rn, bits);
                let res = self.b.fneg(a);
                self.write_vec(ins.rd, bits, res);
            }
            Op::Fsqrt => {
                let a = self.read_vec(ins.rn, bits);
                let res = self.b.fsqrt(a);
                self.write_vec(ins.rd, bits, res);
            }
            Op::Fcvt => {
                let src_bits = ins.aux & 0xff;
                let dst_bits = (ins.aux >> 8) & 0xff;
                if !matches!((src_bits, dst_bits), (32, 64) | (64, 32)) {
                    return false;
                }
                let a = self.read_vec(ins.rn, src_bits);
                let res = self.b.fconvert(Ty::bits_of(dst_bits), a);
                self.write_vec(ins.rd, dst_bits, res);
            }
            Op::Frint => {
                let mode = round_mode((ins.aux >> 8) & 0xf);
                let a = self.read_vec(ins.rn, bits);
                let res = self.b.fround(mode, a);
                self.write_vec(ins.rd, bits, res);
            }

            Op::Fadd => {
                let a = self.read_vec(ins.rn, bits);
                let b = self.read_vec(ins.rm, bits);
                let res = self.b.fadd(a, b);
                self.write_vec(ins.rd, bits, res);
            }
            Op::Fsub => {
                let a = self.read_vec(ins.rn, bits);
                let b = self.read_vec(ins.rm, bits);
                let res = self.b.fsub(a, b);
                self.write_vec(ins.rd, bits, res);
            }
            Op::Fmul => {
                let a = self.read_vec(ins.rn, bits);
                let b = self.read_vec(ins.rm, bits);
                let res = self.b.fmul(a, b);
                self.write_vec(ins.rd, bits, res);
            }
            Op::Fnmul => {
                let a = self.read_vec(ins.rn, bits);
                let b = self.read_vec(ins.rm, bits);
                let prod = self.b.fmul(a, b);
                let res = self.b.fneg(prod);
                self.write_vec(ins.rd, bits, res);
            }
            Op::Fdiv => {
                let a = self.read_vec(ins.rn, bits);
                let b = self.read_vec(ins.rm, bits);
                let res = self.b.fdiv(a, b);
                self.write_vec(ins.rd, bits, res);
            }
            Op::Fmax => {
                let a = self.read_vec(ins.rn, bits);
                let b = self.read_vec(ins.rm, bits);
                let res = self.b.fmax(MinMaxKind::Ieee, a, b);
                self.write_vec(ins.rd, bits, res);
            }
            Op::Fmin => {
                let a = self.read_vec(ins.rn, bits);
                let b = self.read_vec(ins.rm, bits);
                let res = self.b.fmin(MinMaxKind::Ieee, a, b);
                self.write_vec(ins.rd, bits, res);
            }
            Op::Fmaxnm => {
                let a = self.read_vec(ins.rn, bits);
                let b = self.read_vec(ins.rm, bits);
                let res = self.b.fmax(MinMaxKind::Num, a, b);
                self.write_vec(ins.rd, bits, res);
            }
            Op::Fminnm => {
                let a = self.read_vec(ins.rn, bits);
                let b = self.read_vec(ins.rm, bits);
                let res = self.b.fmin(MinMaxKind::Num, a, b);
                self.write_vec(ins.rd, bits, res);
            }

            Op::Fmadd => {
                let a = self.read_vec(ins.rn, bits);
                let b = self.read_vec(ins.rm, bits);
                let c = self.read_vec(ins.ra, bits);
                let res = self.b.fmul_add(a, b, c);
                self.write_vec(ins.rd, bits, res);
            }
            Op::Fmsub => {
                let a = self.read_vec(ins.rn, bits);
                let na = self.b.fneg(a);
                let b = self.read_vec(ins.rm, bits);
                let c = self.read_vec(ins.ra, bits);
                let res = self.b.fmul_add(na, b, c);
                self.write_vec(ins.rd, bits, res);
            }
            Op::Fnmadd => {
                let a = self.read_vec(ins.rn, bits);
                let na = self.b.fneg(a);
                let b = self.read_vec(ins.rm, bits);
                let c = self.read_vec(ins.ra, bits);
                let nc = self.b.fneg(c);
                let res = self.b.fmul_add(na, b, nc);
                self.write_vec(ins.rd, bits, res);
            }
            Op::Fnmsub => {
                let a = self.read_vec(ins.rn, bits);
                let b = self.read_vec(ins.rm, bits);
                let c = self.read_vec(ins.ra, bits);
                let nc = self.b.fneg(c);
                let res = self.b.fmul_add(a, b, nc);
                self.write_vec(ins.rd, bits, res);
            }

            Op::Fcmp => {
                let a = self.read_vec(ins.rn, bits);
                let b = self.read_vec(ins.rm, bits);
                self.set_flags_fcmp(a, b);
            }
            Op::FcmpZero => {
                let a = self.read_vec(ins.rn, bits);
                let zero = self.b.iconst(Ty::bits_of(bits), 0);
                self.set_flags_fcmp(a, zero);
            }
            Op::Fccmp => {
                let fp_bits = (ins.aux >> 16) & 0xff;
                if fp_bits != 32 && fp_bits != 64 {
                    return false;
                }
                let cond = self.eval_cond(ins.cond());
                let a = self.read_vec(ins.rn, fp_bits);
                let b = self.read_vec(ins.rm, fp_bits);
                let nzcv = (ins.aux >> 8) & 0xf;
                self.flag_src = FlagSrc::None;
                if self.live_flags & F_N != 0 {
                    let tn = self.b.fcmp(FloatCC::Olt, a, b);
                    let fn_ = self.b.iconst(Ty::I1, u64::from((nzcv >> 3) & 1));
                    let v = self.b.select(cond, tn, fn_);
                    self.set_reg(N, v);
                }
                if self.live_flags & F_Z != 0 {
                    let tz = self.b.fcmp(FloatCC::Oeq, a, b);
                    let fz = self.b.iconst(Ty::I1, u64::from((nzcv >> 2) & 1));
                    let v = self.b.select(cond, tz, fz);
                    self.set_reg(Z, v);
                }
                if self.live_flags & F_C != 0 {
                    let tc = self.b.fcmp(FloatCC::Uge, a, b);
                    let fc = self.b.iconst(Ty::I1, u64::from((nzcv >> 1) & 1));
                    let v = self.b.select(cond, tc, fc);
                    self.set_reg(C, v);
                }
                if self.live_flags & F_V != 0 {
                    let tv = self.b.fcmp(FloatCC::Uno, a, b);
                    let fv = self.b.iconst(Ty::I1, u64::from(nzcv & 1));
                    let v = self.b.select(cond, tv, fv);
                    self.set_reg(V, v);
                }
            }
            Op::Fcsel => {
                let fp_bits = (ins.aux >> 16) & 0xff;
                let fp_bits = if fp_bits != 0 {
                    fp_bits
                } else if ins.is_64() {
                    64
                } else {
                    32
                };
                if fp_bits != 32 && fp_bits != 64 {
                    return false;
                }
                let cond = self.eval_cond(ins.cond());
                let a = self.read_vec(ins.rn, fp_bits);
                let b = self.read_vec(ins.rm, fp_bits);
                let res = self.b.select(cond, a, b);
                self.write_vec(ins.rd, fp_bits, res);
            }

            Op::Scvtf => {
                if ins.imm != 0 {
                    // Fixed-point scaled conversion: fall back to bounded Unknown for now.
                    return false;
                }
                let int_bits = ins.gpr_bits();
                let a = self.read_gpr(ins.rn, int_bits, false);
                let res = self.b.sitof(Ty::bits_of(bits), a);
                self.write_vec(ins.rd, bits, res);
            }
            Op::Ucvtf => {
                if ins.imm != 0 {
                    return false;
                }
                let int_bits = ins.gpr_bits();
                let a = self.read_gpr(ins.rn, int_bits, false);
                let res = self.b.uitof(Ty::bits_of(bits), a);
                self.write_vec(ins.rd, bits, res);
            }
            Op::Fcvts | Op::Fcvtu => {
                if ins.imm != 0 {
                    return false;
                }
                let int_bits = ins.gpr_bits();
                let round = round_mode((ins.aux >> 8) & 0xf);
                let mode = FToIMode::new(round, true);
                let a = self.read_vec(ins.rn, bits);
                let dst_ty = Ty::bits_of(int_bits);
                let res = if ins.op == Op::Fcvts {
                    self.b.ftosi(mode, dst_ty, a)
                } else {
                    self.b.ftoui(mode, dst_ty, a)
                };
                self.write_gpr(ins.rd, int_bits, false, res);
            }

            _ => return false,
        }
        true
    }
}
