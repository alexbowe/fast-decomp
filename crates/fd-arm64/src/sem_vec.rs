//! NEON / Advanced SIMD & Crypto vector semantics.

use fd_ir::{FToIMode, FloatCC, IntCC, Lane, MinMaxKind, Op as IrOp, RoundMode, Ty};

use crate::cx::Lifter;
use crate::decode::{Inst, Op};

fn vec_lane(bits: u32) -> Lane {
    match bits {
        8 => Lane::X8,
        16 => Lane::X16,
        32 => Lane::X32,
        _ => Lane::X64,
    }
}

impl Lifter<'_, '_> {
    pub(crate) fn lift_vec(&mut self, ins: Inst) -> bool {
        let vbits = ins.vec_bits(); // 64 or 128
        let vty = Ty::bits_of(vbits);
        let lane_bits = ins.lane_bits().max(8);
        let lane = vec_lane(lane_bits);
        let num_lanes = vbits / lane_bits;

        match ins.op {
            /* ----------------------------------------- Bitwise */
            Op::VecAnd => {
                let a = self.read_vec(ins.rn, vbits);
                let b = self.read_vec(ins.rm, vbits);
                let res = self.b.and(a, b);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecBic => {
                let a = self.read_vec(ins.rn, vbits);
                let b = self.read_vec(ins.rm, vbits);
                let nb = self.b.not(b);
                let res = self.b.and(a, nb);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecOrr => {
                let a = self.read_vec(ins.rn, vbits);
                let res = if ins.rn == ins.rm {
                    a
                } else {
                    let b = self.read_vec(ins.rm, vbits);
                    self.b.or(a, b)
                };
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecOrn => {
                let a = self.read_vec(ins.rn, vbits);
                let b = self.read_vec(ins.rm, vbits);
                let nb = self.b.not(b);
                let res = self.b.or(a, nb);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecEor => {
                let a = self.read_vec(ins.rn, vbits);
                let b = self.read_vec(ins.rm, vbits);
                let res = self.b.xor(a, b);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecNot => {
                let a = self.read_vec(ins.rn, vbits);
                let res = self.b.not(a);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecBsl => {
                let mask = self.read_vec(ins.rd, vbits);
                let t = self.read_vec(ins.rn, vbits);
                let f = self.read_vec(ins.rm, vbits);
                let a = self.b.and(mask, t);
                let nm = self.b.not(mask);
                let b = self.b.and(nm, f);
                let res = self.b.or(a, b);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecBit => {
                let dst = self.read_vec(ins.rd, vbits);
                let t = self.read_vec(ins.rn, vbits);
                let mask = self.read_vec(ins.rm, vbits);
                let a = self.b.and(mask, t);
                let nm = self.b.not(mask);
                let b = self.b.and(nm, dst);
                let res = self.b.or(a, b);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecBif => {
                let dst = self.read_vec(ins.rd, vbits);
                let t = self.read_vec(ins.rn, vbits);
                let mask = self.read_vec(ins.rm, vbits);
                let nm = self.b.not(mask);
                let a = self.b.and(nm, t);
                let b = self.b.and(mask, dst);
                let res = self.b.or(a, b);
                self.write_vec(ins.rd, vbits, res);
            }

            /* ------------------------------- Modified immediate */
            Op::VecMovi | Op::VecMvni | Op::VecFmovImm => {
                let pat = ins.imm as u64;
                let imm_val = if vbits == 128 {
                    let lo = self.b.iconst(Ty::I64, pat);
                    self.b.concat(lo, lo)
                } else {
                    self.b.iconst(Ty::I64, pat)
                };
                let res = if ins.op == Op::VecMvni { self.b.not(imm_val) } else { imm_val };
                self.write_vec(ins.rd, vbits, res);
            }

            /* ----------------------------------------- Copy/Dup */
            Op::VecDupGpr => {
                let elem = self.read_gpr(ins.rn, lane_bits, false);
                let res = self.splat_lane(elem, num_lanes);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecDupElem => {
                let idx = ins.imm as u32;
                let src = self.read_vec(ins.rn, 128);
                let elem = self.b.extract(Ty::bits_of(lane_bits), src, idx * lane_bits);
                let res = self.splat_lane(elem, num_lanes);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecUmov => {
                let idx = ins.imm as u32;
                let src = self.read_vec(ins.rn, 128);
                let elem = self.b.extract(Ty::bits_of(lane_bits), src, idx * lane_bits);
                let dst_bits = if lane_bits == 64 { 64 } else { 32 };
                let val = if lane_bits < dst_bits { self.b.zext(Ty::bits_of(dst_bits), elem) } else { elem };
                self.write_gpr(ins.rd, dst_bits, false, val);
            }
            Op::VecSmov => {
                let idx = ins.imm as u32;
                let src = self.read_vec(ins.rn, 128);
                let elem = self.b.extract(Ty::bits_of(lane_bits), src, idx * lane_bits);
                let dst_bits = ins.gpr_bits();
                let val = self.b.sext(Ty::bits_of(dst_bits), elem);
                self.write_gpr(ins.rd, dst_bits, false, val);
            }
            Op::VecInsGpr => {
                let idx = ins.imm as u32;
                let dst = self.read_vec(ins.rd, 128);
                let elem = self.read_gpr(ins.rn, lane_bits, false);
                let res = self.b.insert(dst, elem, idx * lane_bits);
                self.write_vec(ins.rd, 128, res);
            }
            Op::VecInsElem => {
                let dst_idx = ins.imm as u32;
                let src_idx = (ins.aux >> 8) & 0xff;
                let dst = self.read_vec(ins.rd, 128);
                let src = self.read_vec(ins.rn, 128);
                let elem = self.b.extract(Ty::bits_of(lane_bits), src, src_idx * lane_bits);
                let res = self.b.insert(dst, elem, dst_idx * lane_bits);
                self.write_vec(ins.rd, 128, res);
            }

            /* ----------------------------------------- Int ALU */
            Op::VecAdd => self.lift_vbin(ins, IrOp::Add, lane, vbits),
            Op::VecSub => self.lift_vbin(ins, IrOp::Sub, lane, vbits),
            Op::VecMul => self.lift_vbin(ins, IrOp::Mul, lane, vbits),
            Op::VecMla => {
                let acc = self.read_vec(ins.rd, vbits);
                let a = self.read_vec(ins.rn, vbits);
                let b = self.read_vec(ins.rm, vbits);
                let prod = self.b.vbinary(IrOp::Mul, lane, a, b);
                let res = self.b.vbinary(IrOp::Add, lane, acc, prod);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecMls => {
                let acc = self.read_vec(ins.rd, vbits);
                let a = self.read_vec(ins.rn, vbits);
                let b = self.read_vec(ins.rm, vbits);
                let prod = self.b.vbinary(IrOp::Mul, lane, a, b);
                let res = self.b.vbinary(IrOp::Sub, lane, acc, prod);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecSqadd => self.lift_vbin(ins, IrOp::AddSatS, lane, vbits),
            Op::VecUqadd => self.lift_vbin(ins, IrOp::AddSatU, lane, vbits),
            Op::VecSqsub => self.lift_vbin(ins, IrOp::SubSatS, lane, vbits),
            Op::VecUqsub => self.lift_vbin(ins, IrOp::SubSatU, lane, vbits),
            Op::VecSmin => self.lift_vbin(ins, IrOp::SMin, lane, vbits),
            Op::VecSmax => self.lift_vbin(ins, IrOp::SMax, lane, vbits),
            Op::VecUmin => self.lift_vbin(ins, IrOp::UMin, lane, vbits),
            Op::VecUmax => self.lift_vbin(ins, IrOp::UMax, lane, vbits),

            Op::VecCmeq => self.lift_vcmp(ins, IntCC::Eq, lane, vbits),
            Op::VecCmgt => self.lift_vcmp(ins, IntCC::Sgt, lane, vbits),
            Op::VecCmge => self.lift_vcmp(ins, IntCC::Sge, lane, vbits),
            Op::VecCmhi => self.lift_vcmp(ins, IntCC::Ugt, lane, vbits),
            Op::VecCmhs => self.lift_vcmp(ins, IntCC::Uge, lane, vbits),
            Op::VecCmtst => {
                let a = self.read_vec(ins.rn, vbits);
                let b = self.read_vec(ins.rm, vbits);
                let both = self.b.and(a, b);
                let zero = self.b.iconst(vty, 0);
                let res = self.b.vbinary_kind(IrOp::ICmp, IntCC::Ne as u8, lane, both, zero);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecCmeqZero => self.lift_vcmp_zero(ins, IntCC::Eq, lane, vbits),
            Op::VecCmgtZero => self.lift_vcmp_zero(ins, IntCC::Sgt, lane, vbits),
            Op::VecCmgeZero => self.lift_vcmp_zero(ins, IntCC::Sge, lane, vbits),
            Op::VecCmltZero => self.lift_vcmp_zero(ins, IntCC::Slt, lane, vbits),
            Op::VecCmleZero => self.lift_vcmp_zero(ins, IntCC::Sle, lane, vbits),

            Op::VecNeg => {
                let a = self.read_vec(ins.rn, vbits);
                let res = self.b.vunary(IrOp::Neg, lane, a);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecAbs => {
                let a = self.read_vec(ins.rn, vbits);
                let neg = self.b.vunary(IrOp::Neg, lane, a);
                let res = self.b.vbinary(IrOp::SMax, lane, a, neg);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecCnt => {
                let a = self.read_vec(ins.rn, vbits);
                let res = self.b.vunary(IrOp::Popcnt, Lane::X8, a);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecClz => {
                let a = self.read_vec(ins.rn, vbits);
                let res = self.b.vunary(IrOp::Clz, lane, a);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecShlImm | Op::VecUshrImm | Op::VecSshrImm => {
                let a = self.read_vec(ins.rn, vbits);
                let amt_lane = self.b.iconst(Ty::bits_of(lane_bits), ins.imm as u64);
                let amt = self.splat_lane(amt_lane, num_lanes);
                let op = match ins.op {
                    Op::VecShlImm => IrOp::Shl,
                    Op::VecUshrImm => IrOp::LShr,
                    Op::VecSshrImm => IrOp::AShr,
                    _ => unreachable!(),
                };
                let res = self.b.vbinary(op, lane, a, amt);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecShrn | Op::VecXtn => {
                let narrow_bits = lane_bits;
                if !matches!(narrow_bits, 8 | 16 | 32) {
                    return false;
                }
                let wide_bits = narrow_bits * 2;
                let count = (64 / narrow_bits) as usize;
                let src = self.read_vec(ins.rn, 128);
                let wide_ty = Ty::bits_of(wide_bits);
                let narrow_ty = Ty::bits_of(narrow_bits);
                let shift = if ins.op == Op::VecShrn { ins.imm as u64 } else { 0 };
                let mut elems = [fd_ir::Inst::from_u32(0); 8];
                for (i, slot) in elems[..count].iter_mut().enumerate() {
                    let el = self.b.extract(wide_ty, src, (i as u32) * wide_bits);
                    let shifted = if shift != 0 {
                        let s = self.b.iconst(wide_ty, shift);
                        self.b.lshr(el, s)
                    } else {
                        el
                    };
                    *slot = self.b.trunc(narrow_ty, shifted);
                }
                let lo64 = self.pack_lanes(&elems[..count]);
                if ins.is_64() {
                    // SHRN2 / XTN2: keep low 64 bits of Vd, place result in upper 64 bits.
                    let prev_lo = self.read_vec(ins.rd, 64);
                    let full = self.b.concat(lo64, prev_lo);
                    self.write_vec(ins.rd, 128, full);
                } else {
                    self.write_vec(ins.rd, 64, lo64);
                }
            }
            Op::VecUshll | Op::VecSshll => {
                let narrow_bits = lane_bits;
                if !matches!(narrow_bits, 8 | 16 | 32) {
                    return false;
                }
                let wide_bits = narrow_bits * 2;
                let count = (64 / narrow_bits) as usize;
                let base_bit = if ins.is_64() { 64 } else { 0 };
                let src = self.read_vec(ins.rn, if ins.is_64() { 128 } else { 64 });
                let narrow_ty = Ty::bits_of(narrow_bits);
                let wide_ty = Ty::bits_of(wide_bits);
                let shift = ins.imm as u64;
                let mut elems = [fd_ir::Inst::from_u32(0); 8];
                for (i, slot) in elems[..count].iter_mut().enumerate() {
                    let el = self.b.extract(narrow_ty, src, base_bit + (i as u32) * narrow_bits);
                    let ext = if ins.op == Op::VecSshll {
                        self.b.sext(wide_ty, el)
                    } else {
                        self.b.zext(wide_ty, el)
                    };
                    *slot = if shift != 0 {
                        let s = self.b.iconst(wide_ty, shift);
                        self.b.shl(ext, s)
                    } else {
                        ext
                    };
                }
                let full = self.pack_lanes(&elems[..count]);
                self.write_vec(ins.rd, 128, full);
            }
            Op::VecUshl | Op::VecSshl => {
                let signed = ins.op == Op::VecSshl;
                let a = self.read_vec(ins.rn, vbits);
                let b = self.read_vec(ins.rm, vbits);
                let lty = Ty::bits_of(lane_bits);
                let zero8 = self.b.iconst(Ty::I8, 0);
                let zero_l = self.b.iconst(lty, 0);
                let width_c = self.b.iconst(lty, u64::from(lane_bits));
                let sign_shift = self.b.iconst(lty, u64::from(lane_bits - 1));
                let mut elems = [fd_ir::Inst::from_u32(0); 16];
                for (i, slot) in elems[..num_lanes as usize].iter_mut().enumerate() {
                    let ai = self.b.extract(lty, a, (i as u32) * lane_bits);
                    let bi = self.b.extract(lty, b, (i as u32) * lane_bits);
                    let sb = if lane_bits == 8 { bi } else { self.b.trunc(Ty::I8, bi) };
                    let is_neg = self.b.icmp(IntCC::Slt, sb, zero8);
                    let pos_amt = if lane_bits == 8 { sb } else { self.b.zext(lty, sb) };
                    let pos_oob = self.b.icmp(IntCC::Uge, pos_amt, width_c);
                    let shl_val = self.b.shl(ai, pos_amt);
                    let left_res = self.b.select(pos_oob, zero_l, shl_val);

                    let neg_sb = self.b.sub(zero8, sb);
                    let neg_amt = if lane_bits == 8 { neg_sb } else { self.b.zext(lty, neg_sb) };
                    let neg_oob = self.b.icmp(IntCC::Uge, neg_amt, width_c);
                    let shr_val = if signed { self.b.ashr(ai, neg_amt) } else { self.b.lshr(ai, neg_amt) };
                    let oob_right = if signed { self.b.ashr(ai, sign_shift) } else { zero_l };
                    let right_res = self.b.select(neg_oob, oob_right, shr_val);

                    *slot = self.b.select(is_neg, right_res, left_res);
                }
                let res = self.pack_lanes(&elems[..num_lanes as usize]);
                self.write_vec(ins.rd, vbits, res);
            }

            /* ----------------------------------------- Permute */
            Op::VecExt => {
                let a = self.read_vec(ins.rn, vbits);
                let b = self.read_vec(ins.rm, vbits);
                let idx = ins.imm as u8;
                let nbytes = (vbits / 8) as u8;
                let mut table = [0u8; 16];
                for i in 0..nbytes {
                    let pos = idx + i;
                    table[i as usize] = if pos < nbytes { pos } else { nbytes + (pos - nbytes) };
                }
                let res = self.b.shuffle(Lane::X8, a, b, &table[..nbytes as usize]);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecZip1 | Op::VecZip2 | Op::VecUzp1 | Op::VecUzp2 | Op::VecTrn1 | Op::VecTrn2 => {
                let a = self.read_vec(ins.rn, vbits);
                let b = self.read_vec(ins.rm, vbits);
                let n = num_lanes as u8;
                let mut table = [0u8; 16];
                match ins.op {
                    Op::VecZip1 => {
                        for i in 0..(n / 2) {
                            table[(2 * i) as usize] = i;
                            table[(2 * i + 1) as usize] = n + i;
                        }
                    }
                    Op::VecZip2 => {
                        let half = n / 2;
                        for i in 0..half {
                            table[(2 * i) as usize] = half + i;
                            table[(2 * i + 1) as usize] = n + half + i;
                        }
                    }
                    Op::VecUzp1 => {
                        for i in 0..(n / 2) {
                            table[i as usize] = 2 * i;
                            table[(n / 2 + i) as usize] = n + 2 * i;
                        }
                    }
                    Op::VecUzp2 => {
                        for i in 0..(n / 2) {
                            table[i as usize] = 2 * i + 1;
                            table[(n / 2 + i) as usize] = n + 2 * i + 1;
                        }
                    }
                    Op::VecTrn1 => {
                        for i in 0..(n / 2) {
                            table[(2 * i) as usize] = 2 * i;
                            table[(2 * i + 1) as usize] = n + 2 * i;
                        }
                    }
                    Op::VecTrn2 => {
                        for i in 0..(n / 2) {
                            table[(2 * i) as usize] = 2 * i + 1;
                            table[(2 * i + 1) as usize] = n + 2 * i + 1;
                        }
                    }
                    _ => unreachable!(),
                }
                let res = self.b.shuffle(lane, a, b, &table[..n as usize]);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecRev64 | Op::VecRev32 | Op::VecRev16 => {
                let a = self.read_vec(ins.rn, vbits);
                let group_bits = match ins.op {
                    Op::VecRev64 => 64,
                    Op::VecRev32 => 32,
                    Op::VecRev16 => 16,
                    _ => unreachable!(),
                };
                let group_lanes = (group_bits / lane_bits) as u8;
                let n = num_lanes as u8;
                let mut table = [0u8; 16];
                for i in 0..n {
                    let g = (i / group_lanes) * group_lanes;
                    let off = i % group_lanes;
                    table[i as usize] = g + (group_lanes - 1 - off);
                }
                let res = self.b.shuffle(lane, a, a, &table[..n as usize]);
                self.write_vec(ins.rd, vbits, res);
            }

            /* ----------------------------------------- Reduction */
            Op::VecAddv | Op::VecSmaxv | Op::VecSminv | Op::VecUmaxv | Op::VecUminv => {
                let a = self.read_vec(ins.rn, vbits);
                let lty = Ty::bits_of(lane_bits);
                let mut acc = self.b.extract(lty, a, 0);
                for i in 1..num_lanes {
                    let el = self.b.extract(lty, a, i * lane_bits);
                    acc = match ins.op {
                        Op::VecAddv => self.b.add(acc, el),
                        Op::VecSmaxv => self.b.smax(acc, el),
                        Op::VecSminv => self.b.smin(acc, el),
                        Op::VecUmaxv => self.b.umax(acc, el),
                        Op::VecUminv => self.b.umin(acc, el),
                        _ => unreachable!(),
                    };
                }
                self.write_vec(ins.rd, lane_bits, acc);
            }

            /* ----------------------------------------- Vector FP */
            Op::VecFadd => self.lift_vbin(ins, IrOp::FAdd, lane, vbits),
            Op::VecFsub => self.lift_vbin(ins, IrOp::FSub, lane, vbits),
            Op::VecFmul => self.lift_vbin(ins, IrOp::FMul, lane, vbits),
            Op::VecFdiv => self.lift_vbin(ins, IrOp::FDiv, lane, vbits),
            Op::VecFmla => {
                let acc = self.read_vec(ins.rd, vbits);
                let a = self.read_vec(ins.rn, vbits);
                let b = self.read_vec(ins.rm, vbits);
                let prod = self.b.vbinary(IrOp::FMul, lane, a, b);
                let res = self.b.vbinary(IrOp::FAdd, lane, acc, prod);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecFmls => {
                let acc = self.read_vec(ins.rd, vbits);
                let a = self.read_vec(ins.rn, vbits);
                let b = self.read_vec(ins.rm, vbits);
                let prod = self.b.vbinary(IrOp::FMul, lane, a, b);
                let res = self.b.vbinary(IrOp::FSub, lane, acc, prod);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecFmax => {
                let a = self.read_vec(ins.rn, vbits);
                let b = self.read_vec(ins.rm, vbits);
                let res = self.b.vbinary_kind(IrOp::FMax, MinMaxKind::Ieee as u8, lane, a, b);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecFmin => {
                let a = self.read_vec(ins.rn, vbits);
                let b = self.read_vec(ins.rm, vbits);
                let res = self.b.vbinary_kind(IrOp::FMin, MinMaxKind::Ieee as u8, lane, a, b);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecFmaxnm => {
                let a = self.read_vec(ins.rn, vbits);
                let b = self.read_vec(ins.rm, vbits);
                let res = self.b.vbinary_kind(IrOp::FMax, MinMaxKind::Num as u8, lane, a, b);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecFminnm => {
                let a = self.read_vec(ins.rn, vbits);
                let b = self.read_vec(ins.rm, vbits);
                let res = self.b.vbinary_kind(IrOp::FMin, MinMaxKind::Num as u8, lane, a, b);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecFneg => {
                let a = self.read_vec(ins.rn, vbits);
                let res = self.b.vunary(IrOp::FNeg, lane, a);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecFabs => {
                let a = self.read_vec(ins.rn, vbits);
                let res = self.b.vunary(IrOp::FAbs, lane, a);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecFsqrt => {
                let a = self.read_vec(ins.rn, vbits);
                let res = self.b.vunary(IrOp::FSqrt, lane, a);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecFcmeq => {
                let a = self.read_vec(ins.rn, vbits);
                let b = self.read_vec(ins.rm, vbits);
                let res = self.b.vbinary_kind(IrOp::FCmp, FloatCC::Oeq as u8, lane, a, b);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecFcmgt => {
                let a = self.read_vec(ins.rn, vbits);
                let b = self.read_vec(ins.rm, vbits);
                let res = self.b.vbinary_kind(IrOp::FCmp, FloatCC::Ogt as u8, lane, a, b);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecFcmge => {
                let a = self.read_vec(ins.rn, vbits);
                let b = self.read_vec(ins.rm, vbits);
                let res = self.b.vbinary_kind(IrOp::FCmp, FloatCC::Oge as u8, lane, a, b);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecFcmeqZero | Op::VecFcmgeZero | Op::VecFcmgtZero | Op::VecFcmleZero | Op::VecFcmltZero => {
                let a = self.read_vec(ins.rn, vbits);
                let zero = self.b.iconst(vty, 0);
                let fcc = match ins.op {
                    Op::VecFcmeqZero => FloatCC::Oeq,
                    Op::VecFcmgeZero => FloatCC::Oge,
                    Op::VecFcmgtZero => FloatCC::Ogt,
                    Op::VecFcmleZero => FloatCC::Ole,
                    Op::VecFcmltZero => FloatCC::Olt,
                    _ => unreachable!(),
                };
                let res = self.b.vbinary_kind(IrOp::FCmp, fcc as u8, lane, a, zero);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecScvtf => {
                let a = self.read_vec(ins.rn, vbits);
                let res = self.b.vcast(IrOp::SIToF, 0, lane, vty, a);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecUcvtf => {
                let a = self.read_vec(ins.rn, vbits);
                let res = self.b.vcast(IrOp::UIToF, 0, lane, vty, a);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecFcvtzs => {
                let a = self.read_vec(ins.rn, vbits);
                let mode = FToIMode::new(RoundMode::TowardZero, true).raw();
                let res = self.b.vcast(IrOp::FToSI, mode, lane, vty, a);
                self.write_vec(ins.rd, vbits, res);
            }
            Op::VecFcvtzu => {
                let a = self.read_vec(ins.rn, vbits);
                let mode = FToIMode::new(RoundMode::TowardZero, true).raw();
                let res = self.b.vcast(IrOp::FToUI, mode, lane, vty, a);
                self.write_vec(ins.rd, vbits, res);
            }

            /* ----------------------------------------- Crypto */
            Op::Aese => {
                let a = self.read_vec(ins.rd, 128);
                let b = self.read_vec(ins.rn, 128);
                let call = self.emit_intrinsic(crate::intrinsics::AESE, &[a, b]);
                let res = self.b.result(call, 0);
                self.write_vec(ins.rd, 128, res);
            }
            Op::Aesd => {
                let a = self.read_vec(ins.rd, 128);
                let b = self.read_vec(ins.rn, 128);
                let call = self.emit_intrinsic(crate::intrinsics::AESD, &[a, b]);
                let res = self.b.result(call, 0);
                self.write_vec(ins.rd, 128, res);
            }
            Op::Aesmc => {
                let a = self.read_vec(ins.rn, 128);
                let call = self.emit_intrinsic(crate::intrinsics::AESMC, &[a]);
                let res = self.b.result(call, 0);
                self.write_vec(ins.rd, 128, res);
            }
            Op::Aesimc => {
                let a = self.read_vec(ins.rn, 128);
                let call = self.emit_intrinsic(crate::intrinsics::AESIMC, &[a]);
                let res = self.b.result(call, 0);
                self.write_vec(ins.rd, 128, res);
            }
            Op::Pmull => {
                let hi = ins.is_64();
                let a_full = self.read_vec(ins.rn, 128);
                let b_full = self.read_vec(ins.rm, 128);
                let a = if hi { self.b.extract(Ty::I64, a_full, 64) } else { self.b.trunc(Ty::I64, a_full) };
                let b = if hi { self.b.extract(Ty::I64, b_full, 64) } else { self.b.trunc(Ty::I64, b_full) };
                let call = self.emit_intrinsic(crate::intrinsics::PMULL, &[a, b]);
                let res = self.b.result(call, 0);
                self.write_vec(ins.rd, 128, res);
            }

            _ => return false,
        }
        true
    }

    fn lift_vbin(&mut self, ins: Inst, op: IrOp, lane: Lane, vbits: u32) {
        let a = self.read_vec(ins.rn, vbits);
        let b = self.read_vec(ins.rm, vbits);
        let res = self.b.vbinary(op, lane, a, b);
        self.write_vec(ins.rd, vbits, res);
    }

    fn lift_vcmp(&mut self, ins: Inst, cc: IntCC, lane: Lane, vbits: u32) {
        let a = self.read_vec(ins.rn, vbits);
        let b = self.read_vec(ins.rm, vbits);
        let res = self.b.vbinary_kind(IrOp::ICmp, cc as u8, lane, a, b);
        self.write_vec(ins.rd, vbits, res);
    }

    fn lift_vcmp_zero(&mut self, ins: Inst, cc: IntCC, lane: Lane, vbits: u32) {
        let a = self.read_vec(ins.rn, vbits);
        let zero = self.b.iconst(Ty::bits_of(vbits), 0);
        let res = self.b.vbinary_kind(IrOp::ICmp, cc as u8, lane, a, zero);
        self.write_vec(ins.rd, vbits, res);
    }

    fn splat_lane(&mut self, elem: fd_ir::Inst, count: u32) -> fd_ir::Inst {
        let mut cur = elem;
        let mut cur_count = 1;
        while cur_count < count {
            cur = self.b.concat(cur, cur);
            cur_count *= 2;
        }
        cur
    }

    fn pack_lanes(&mut self, elems: &[fd_ir::Inst]) -> fd_ir::Inst {
        debug_assert!(elems.len().is_power_of_two() && !elems.is_empty());
        if elems.len() == 1 {
            return elems[0];
        }
        let mid = elems.len() / 2;
        let lo = self.pack_lanes(&elems[..mid]);
        let hi = self.pack_lanes(&elems[mid..]);
        self.b.concat(hi, lo)
    }
}
