//! Integer, bitfield, conditional select/compare, system, PAC, and CRC32 semantics.

use fd_ir::{IntCC, Ty, UnknownReason};

use crate::cx::{FlagSrc, Lifter};
use crate::decode::{F_EXTRA, Inst, Op};
use crate::flags::{F_C, F_N, F_V, F_Z};
use crate::intrinsics;
use crate::regs::{C, FPCR, FPSR, N, TPIDR, V, Z};

impl Lifter<'_, '_> {
    pub(crate) fn lift_int(&mut self, ins: Inst) -> bool {
        let bits = ins.gpr_bits();
        let ty = Ty::bits_of(bits);

        match ins.op {
            /* ----------------------------------- PC-relative address */
            Op::Adr | Op::Adrp => {
                let val = self.b.iconst(Ty::I64, ins.imm as u64);
                self.write_gpr(ins.rd, 64, false, val);
            }

            /* ----------------------------------------- Move wide imm */
            Op::Movz => {
                let shift = ins.aux;
                let v = (ins.imm as u64) << shift;
                let val = self.b.iconst(ty, v);
                self.write_gpr(ins.rd, bits, false, val);
            }
            Op::Movn => {
                let shift = ins.aux;
                let v = !((ins.imm as u64) << shift);
                let masked = if bits == 32 { v & 0xffff_ffff } else { v };
                let val = self.b.iconst(ty, masked);
                self.write_gpr(ins.rd, bits, false, val);
            }
            Op::Movk => {
                let shift = ins.aux;
                let cur = self.read_gpr(ins.rd, bits, false);
                let part = self.b.iconst(Ty::I16, ins.imm as u64);
                let res = self.b.insert(cur, part, shift);
                self.write_gpr(ins.rd, bits, false, res);
            }

            /* --------------------------------------- Add / Sub imm */
            Op::AddImm | Op::SubImm => {
                let a = self.read_gpr(ins.rn, bits, ins.rn_is_sp());
                let b = self.b.iconst(ty, ins.imm as u64);
                let res = if ins.op == Op::AddImm { self.b.add(a, b) } else { self.b.sub(a, b) };
                if ins.sets_flags() {
                    if ins.op == Op::AddImm {
                        self.set_flags_add(a, b, res, bits);
                    } else {
                        self.set_flags_sub(a, b, res, bits);
                    }
                }
                self.write_gpr(ins.rd, bits, ins.rd_is_sp(), res);
            }

            /* ------------------------------------ Add / Sub shifted */
            Op::AddShift | Op::SubShift => {
                let a = self.read_gpr(ins.rn, bits, false);
                let rm = self.read_gpr(ins.rm, bits, false);
                let (sh, amt) = ins.shift();
                let b = self.apply_shift(rm, bits, sh, amt);
                let res = if ins.op == Op::AddShift { self.b.add(a, b) } else { self.b.sub(a, b) };
                if ins.sets_flags() {
                    if ins.op == Op::AddShift {
                        self.set_flags_add(a, b, res, bits);
                    } else {
                        self.set_flags_sub(a, b, res, bits);
                    }
                }
                self.write_gpr(ins.rd, bits, false, res);
            }

            /* ----------------------------------- Add / Sub extended */
            Op::AddExt | Op::SubExt => {
                let a = self.read_gpr(ins.rn, bits, ins.rn_is_sp());
                let (ext, lsl) = ins.extend();
                let b = self.apply_extend(ins.rm, bits, ext, lsl);
                let res = if ins.op == Op::AddExt { self.b.add(a, b) } else { self.b.sub(a, b) };
                if ins.sets_flags() {
                    if ins.op == Op::AddExt {
                        self.set_flags_add(a, b, res, bits);
                    } else {
                        self.set_flags_sub(a, b, res, bits);
                    }
                }
                self.write_gpr(ins.rd, bits, ins.rd_is_sp(), res);
            }

            /* ---------------------------------- Add / Sub with carry */
            Op::Adc => {
                let a = self.read_gpr(ins.rn, bits, false);
                let b = self.read_gpr(ins.rm, bits, false);
                let cin = self.get_reg(C);
                let c_ext = self.b.zext(ty, cin);
                let sum = self.b.add(a, b);
                let res = self.b.add(sum, c_ext);
                if ins.sets_flags() {
                    self.set_flags_adc(a, b, cin, res, bits);
                }
                self.write_gpr(ins.rd, bits, false, res);
            }
            Op::Sbc => {
                let a = self.read_gpr(ins.rn, bits, false);
                let b = self.read_gpr(ins.rm, bits, false);
                let c = self.get_reg(C);
                let borrow = self.b.not(c);
                let brw_ext = self.b.zext(ty, borrow);
                let diff = self.b.sub(a, b);
                let res = self.b.sub(diff, brw_ext);
                if ins.sets_flags() {
                    self.set_flags_sbc(a, b, borrow, res, bits);
                }
                self.write_gpr(ins.rd, bits, false, res);
            }

            /* ---------------------------------------- Logical imm */
            Op::AndImm | Op::OrrImm | Op::EorImm => {
                let a = self.read_gpr(ins.rn, bits, false);
                let b = self.b.iconst(ty, ins.imm as u64);
                let res = match ins.op {
                    Op::AndImm => self.b.and(a, b),
                    Op::OrrImm => self.b.or(a, b),
                    Op::EorImm => self.b.xor(a, b),
                    _ => unreachable!(),
                };
                if ins.sets_flags() {
                    self.set_flags_logic(res, bits);
                }
                self.write_gpr(ins.rd, bits, ins.rd_is_sp(), res);
            }

            /* ------------------------------------ Logical shifted */
            Op::AndShift | Op::BicShift | Op::OrrShift | Op::OrnShift | Op::EorShift | Op::EonShift => {
                let a = self.read_gpr(ins.rn, bits, false);
                let rm = self.read_gpr(ins.rm, bits, false);
                let (sh, amt) = ins.shift();
                let b = self.apply_shift(rm, bits, sh, amt);
                let res = match ins.op {
                    Op::AndShift => self.b.and(a, b),
                    Op::BicShift => {
                        let nb = self.b.not(b);
                        self.b.and(a, nb)
                    }
                    Op::OrrShift => {
                        if ins.rn == 31 && amt == 0 {
                            b
                        } else {
                            self.b.or(a, b)
                        }
                    }
                    Op::OrnShift => {
                        let nb = self.b.not(b);
                        if ins.rn == 31 { nb } else { self.b.or(a, nb) }
                    }
                    Op::EorShift => self.b.xor(a, b),
                    Op::EonShift => {
                        let nb = self.b.not(b);
                        self.b.xor(a, nb)
                    }
                    _ => unreachable!(),
                };
                if ins.sets_flags() {
                    self.set_flags_logic(res, bits);
                }
                self.write_gpr(ins.rd, bits, false, res);
            }

            /* ---------------------------------------- Bitfield ops */
            Op::Sbfm | Op::Bfm | Op::Ubfm => self.lift_bitfield(ins, bits, ty),

            /* -------------------------------------------- Extract */
            Op::Extr => {
                let lsb = ins.imm as u32;
                let rn = self.read_gpr(ins.rn, bits, false);
                let rm = self.read_gpr(ins.rm, bits, false);
                let res = if lsb == 0 {
                    rm
                } else if ins.rn == ins.rm {
                    let c = self.b.iconst(ty, u64::from(lsb));
                    self.b.ror(rn, c)
                } else {
                    let lo_sh = self.b.iconst(ty, u64::from(lsb));
                    let hi_sh = self.b.iconst(ty, u64::from(bits - lsb));
                    let lo = self.b.lshr(rm, lo_sh);
                    let hi = self.b.shl(rn, hi_sh);
                    self.b.or(hi, lo)
                };
                self.write_gpr(ins.rd, bits, false, res);
            }

            /* ------------------------------- Variable shifts & ROR */
            Op::Lslv | Op::Lsrv | Op::Asrv | Op::Rorv => {
                let a = self.read_gpr(ins.rn, bits, false);
                let raw_s = self.read_gpr(ins.rm, bits, false);
                let mask = self.b.iconst(ty, u64::from(bits - 1));
                let s = self.b.and(raw_s, mask);
                let res = match ins.op {
                    Op::Lslv => self.b.shl(a, s),
                    Op::Lsrv => self.b.lshr(a, s),
                    Op::Asrv => self.b.ashr(a, s),
                    Op::Rorv => self.b.ror(a, s),
                    _ => unreachable!(),
                };
                self.write_gpr(ins.rd, bits, false, res);
            }

            /* ----------------------------------------- Multiply/Div */
            Op::Madd | Op::Msub => {
                let a = self.read_gpr(ins.rn, bits, false);
                let b = self.read_gpr(ins.rm, bits, false);
                let prod = self.b.mul(a, b);
                let res = if ins.ra == 31 {
                    if ins.op == Op::Madd { prod } else { self.b.neg(prod) }
                } else {
                    let acc = self.read_gpr(ins.ra, bits, false);
                    if ins.op == Op::Madd { self.b.add(acc, prod) } else { self.b.sub(acc, prod) }
                };
                self.write_gpr(ins.rd, bits, false, res);
            }
            Op::Smaddl | Op::Smsubl | Op::Umaddl | Op::Umsubl => {
                let signed = matches!(ins.op, Op::Smaddl | Op::Smsubl);
                let a32 = self.read_gpr(ins.rn, 32, false);
                let b32 = self.read_gpr(ins.rm, 32, false);
                let a = if signed { self.b.sext(Ty::I64, a32) } else { self.b.zext(Ty::I64, a32) };
                let b = if signed { self.b.sext(Ty::I64, b32) } else { self.b.zext(Ty::I64, b32) };
                let prod = self.b.mul(a, b);
                let is_add = matches!(ins.op, Op::Smaddl | Op::Umaddl);
                let res = if ins.ra == 31 {
                    if is_add { prod } else { self.b.neg(prod) }
                } else {
                    let acc = self.read_gpr(ins.ra, 64, false);
                    if is_add { self.b.add(acc, prod) } else { self.b.sub(acc, prod) }
                };
                self.write_gpr(ins.rd, 64, false, res);
            }
            Op::Smulh => {
                let a = self.read_gpr(ins.rn, 64, false);
                let b = self.read_gpr(ins.rm, 64, false);
                let res = self.b.mulhis(a, b);
                self.write_gpr(ins.rd, 64, false, res);
            }
            Op::Umulh => {
                let a = self.read_gpr(ins.rn, 64, false);
                let b = self.read_gpr(ins.rm, 64, false);
                let res = self.b.mulhiu(a, b);
                self.write_gpr(ins.rd, 64, false, res);
            }
            Op::Udiv => {
                let a = self.read_gpr(ins.rn, bits, false);
                let b = self.read_gpr(ins.rm, bits, false);
                let res = self.b.udiv(a, b);
                self.write_gpr(ins.rd, bits, false, res);
            }
            Op::Sdiv => {
                let a = self.read_gpr(ins.rn, bits, false);
                let b = self.read_gpr(ins.rm, bits, false);
                let res = self.b.sdiv(a, b);
                self.write_gpr(ins.rd, bits, false, res);
            }

            /* ------------------------------------------ Unary DP1 */
            Op::Clz => {
                let a = self.read_gpr(ins.rn, bits, false);
                let res = self.b.clz(a);
                self.write_gpr(ins.rd, bits, false, res);
            }
            Op::Cls => {
                let a = self.read_gpr(ins.rn, bits, false);
                let id = if bits == 64 { intrinsics::CLS64 } else { intrinsics::CLS32 };
                let call = self.emit_intrinsic(id, &[a]);
                let res = self.b.result(call, 0);
                self.write_gpr(ins.rd, bits, false, res);
            }
            Op::Rbit => {
                let a = self.read_gpr(ins.rn, bits, false);
                let id = if bits == 64 { intrinsics::RBIT64 } else { intrinsics::RBIT32 };
                let call = self.emit_intrinsic(id, &[a]);
                let res = self.b.result(call, 0);
                self.write_gpr(ins.rd, bits, false, res);
            }
            Op::Rev => {
                let a = self.read_gpr(ins.rn, bits, false);
                let res = self.b.bswap(a);
                self.write_gpr(ins.rd, bits, false, res);
            }
            Op::Rev16 => {
                let a = self.read_gpr(ins.rn, bits, false);
                let res = if bits == 32 {
                    let lo = self.b.trunc(Ty::I16, a);
                    let hi = self.b.extract(Ty::I16, a, 16);
                    let slo = self.b.bswap(lo);
                    let shi = self.b.bswap(hi);
                    self.b.concat(shi, slo)
                } else {
                    let t0 = self.b.trunc(Ty::I16, a);
                    let t1 = self.b.extract(Ty::I16, a, 16);
                    let t2 = self.b.extract(Ty::I16, a, 32);
                    let t3 = self.b.extract(Ty::I16, a, 48);
                    let h0 = self.b.bswap(t0);
                    let h1 = self.b.bswap(t1);
                    let h2 = self.b.bswap(t2);
                    let h3 = self.b.bswap(t3);
                    let lo = self.b.concat(h1, h0);
                    let hi = self.b.concat(h3, h2);
                    self.b.concat(hi, lo)
                };
                self.write_gpr(ins.rd, bits, false, res);
            }
            Op::Rev32 => {
                let a = self.read_gpr(ins.rn, 64, false);
                let t0 = self.b.trunc(Ty::I32, a);
                let t1 = self.b.extract(Ty::I32, a, 32);
                let lo = self.b.bswap(t0);
                let hi = self.b.bswap(t1);
                let res = self.b.concat(hi, lo);
                self.write_gpr(ins.rd, 64, false, res);
            }

            /* ----------------------------------------- Conditional */
            Op::Csel | Op::Csinc | Op::Csinv | Op::Csneg => {
                let cond = self.eval_cond(ins.cond());
                let t = self.read_gpr(ins.rn, bits, false);
                let f_raw = self.read_gpr(ins.rm, bits, false);
                let f = match ins.op {
                    Op::Csel => f_raw,
                    Op::Csinc => {
                        let one = self.b.iconst(ty, 1);
                        self.b.add(f_raw, one)
                    }
                    Op::Csinv => self.b.not(f_raw),
                    Op::Csneg => self.b.neg(f_raw),
                    _ => unreachable!(),
                };
                let res = self.b.select(cond, t, f);
                self.write_gpr(ins.rd, bits, false, res);
            }

            Op::CcmpReg | Op::CcmpImm | Op::CcmnReg | Op::CcmnImm => {
                let cond = self.eval_cond(ins.cond());
                let a = self.read_gpr(ins.rn, bits, false);
                let b = match ins.op {
                    Op::CcmpImm | Op::CcmnImm => self.b.iconst(ty, ins.imm as u64),
                    _ => self.read_gpr(ins.rm, bits, false),
                };
                let is_add = matches!(ins.op, Op::CcmnReg | Op::CcmnImm);
                let res = if is_add { self.b.add(a, b) } else { self.b.sub(a, b) };
                let nzcv = (ins.aux >> 8) & 0xf;
                let zero = self.b.iconst(ty, 0);
                self.flag_src = FlagSrc::None;
                if self.live_flags & F_N != 0 {
                    let tn = self.b.icmp(IntCC::Slt, res, zero);
                    let fn_ = self.b.iconst(Ty::I1, u64::from((nzcv >> 3) & 1));
                    let v = self.b.select(cond, tn, fn_);
                    self.set_reg(N, v);
                }
                if self.live_flags & F_Z != 0 {
                    let tz = self.b.icmp(IntCC::Eq, res, zero);
                    let fz = self.b.iconst(Ty::I1, u64::from((nzcv >> 2) & 1));
                    let v = self.b.select(cond, tz, fz);
                    self.set_reg(Z, v);
                }
                if self.live_flags & F_C != 0 {
                    let tc = if is_add {
                        let c0 = self.b.iconst(Ty::I1, 0);
                        self.b.add_carry(a, b, c0)
                    } else {
                        self.b.icmp(IntCC::Uge, a, b)
                    };
                    let fc = self.b.iconst(Ty::I1, u64::from((nzcv >> 1) & 1));
                    let v = self.b.select(cond, tc, fc);
                    self.set_reg(C, v);
                }
                if self.live_flags & F_V != 0 {
                    let c0 = self.b.iconst(Ty::I1, 0);
                    let tv =
                        if is_add { self.b.add_overflow(a, b, c0) } else { self.b.sub_overflow(a, b, c0) };
                    let fv = self.b.iconst(Ty::I1, u64::from(nzcv & 1));
                    let v = self.b.select(cond, tv, fv);
                    self.set_reg(V, v);
                }
            }

            /* ----------------------------------------------- CRC32 */
            Op::Crc32 => {
                let a = self.read_gpr(ins.rn, 32, false);
                let byte_sz = ins.aux;
                let b_bits = (byte_sz * 8).clamp(8, 64);
                let b = self.read_gpr(ins.rm, b_bits, false);
                let is_c = (ins.flags & F_EXTRA) != 0;
                let id = match (is_c, byte_sz) {
                    (false, 1) => intrinsics::CRC32B,
                    (false, 2) => intrinsics::CRC32H,
                    (false, 4) => intrinsics::CRC32W,
                    (false, _) => intrinsics::CRC32X,
                    (true, 1) => intrinsics::CRC32CB,
                    (true, 2) => intrinsics::CRC32CH,
                    (true, 4) => intrinsics::CRC32CW,
                    (true, _) => intrinsics::CRC32CX,
                };
                let call = self.emit_intrinsic(id, &[a, b]);
                let res = self.b.result(call, 0);
                self.write_gpr(ins.rd, 32, false, res);
            }

            /* ----------------------------------------- Hints / Sys */
            Op::Nop | Op::Yield | Op::PacLr | Op::Pac1716 | Op::Clrex => {}
            Op::Dmb => {
                self.emit_intrinsic(intrinsics::DMB, &[]);
            }
            Op::Dsb => {
                self.emit_intrinsic(intrinsics::DSB, &[]);
            }
            Op::Isb => {
                self.emit_intrinsic(intrinsics::ISB, &[]);
            }
            Op::PacSign | Op::PacAuth | Op::PacStrip => {
                // Pointer authentication preserves the logical pointer value for decompilation.
                let val = self.read_gpr(ins.rd, 64, false);
                self.write_gpr(ins.rd, 64, false, val);
            }
            Op::Mrs => match ins.aux {
                // TPIDR_EL0 / TPIDRRO_EL0 — macOS TLS base.
                0x5e82 | 0x5e83 => {
                    let v = self.get_reg(TPIDR);
                    self.write_gpr(ins.rd, 64, false, v);
                }
                0x5a20 => {
                    let v = self.get_reg(FPCR);
                    let v64 = self.b.zext(Ty::I64, v);
                    self.write_gpr(ins.rd, 64, false, v64);
                }
                0x5a21 => {
                    let v = self.get_reg(FPSR);
                    let v64 = self.b.zext(Ty::I64, v);
                    self.write_gpr(ins.rd, 64, false, v64);
                }
                0x5a10 => {
                    let rn = self.get_reg(N);
                    let rz = self.get_reg(Z);
                    let rc = self.get_reg(C);
                    let rv = self.get_reg(V);
                    let n = self.b.zext(Ty::I64, rn);
                    let z = self.b.zext(Ty::I64, rz);
                    let c = self.b.zext(Ty::I64, rc);
                    let v = self.b.zext(Ty::I64, rv);
                    let s31 = self.b.iconst(Ty::I64, 31);
                    let s30 = self.b.iconst(Ty::I64, 30);
                    let s29 = self.b.iconst(Ty::I64, 29);
                    let s28 = self.b.iconst(Ty::I64, 28);
                    let p0 = self.b.shl(n, s31);
                    let p1 = self.b.shl(z, s30);
                    let p2 = self.b.shl(c, s29);
                    let p3 = self.b.shl(v, s28);
                    let a0 = self.b.or(p0, p1);
                    let a1 = self.b.or(p2, p3);
                    let res = self.b.or(a0, a1);
                    self.write_gpr(ins.rd, 64, false, res);
                }
                0x5f01 | 0x5f02 => {
                    let call = self.emit_intrinsic(intrinsics::MRS_CNTVCT, &[]);
                    let res = self.b.result(call, 0);
                    self.write_gpr(ins.rd, 64, false, res);
                }
                _ => self.emit_unknown(ins, UnknownReason::Privileged),
            },
            Op::Msr => match ins.aux {
                0x5e82 => {
                    let v = self.read_gpr(ins.rd, 64, false);
                    self.set_reg(TPIDR, v);
                }
                0x5a20 => {
                    let v = self.read_gpr(ins.rd, 32, false);
                    self.set_reg(FPCR, v);
                }
                0x5a21 => {
                    let v = self.read_gpr(ins.rd, 32, false);
                    self.set_reg(FPSR, v);
                }
                0x5a10 => {
                    let v = self.read_gpr(ins.rd, 64, false);
                    self.flag_src = FlagSrc::None;
                    if self.live_flags & F_N != 0 {
                        let b = self.b.extract(Ty::I1, v, 31);
                        self.set_reg(N, b);
                    }
                    if self.live_flags & F_Z != 0 {
                        let b = self.b.extract(Ty::I1, v, 30);
                        self.set_reg(Z, b);
                    }
                    if self.live_flags & F_C != 0 {
                        let b = self.b.extract(Ty::I1, v, 29);
                        self.set_reg(C, b);
                    }
                    if self.live_flags & F_V != 0 {
                        let b = self.b.extract(Ty::I1, v, 28);
                        self.set_reg(V, b);
                    }
                }
                _ => self.emit_unknown(ins, UnknownReason::Privileged),
            },
            Op::Svc => {
                self.emit_unknown(ins, UnknownReason::Syscall);
            }

            _ => return false,
        }
        true
    }

    fn lift_bitfield(&mut self, ins: Inst, bits: u32, ty: Ty) {
        let (immr, imms) = ins.bitfield();
        let src = self.read_gpr(ins.rn, bits, false);

        let res = if imms >= immr {
            let width = imms - immr + 1;
            match ins.op {
                Op::Ubfm => {
                    if imms == bits - 1 {
                        if immr == 0 {
                            src
                        } else {
                            let c = self.b.iconst(ty, u64::from(immr));
                            self.b.lshr(src, c)
                        }
                    } else if immr == 0 && matches!(width, 8 | 16 | 32) {
                        let t = self.b.trunc(Ty::bits_of(width), src);
                        self.b.zext(ty, t)
                    } else {
                        let shifted = if immr == 0 {
                            src
                        } else {
                            let c = self.b.iconst(ty, u64::from(immr));
                            self.b.lshr(src, c)
                        };
                        let mask = if width >= 64 { u64::MAX } else { (1u64 << width) - 1 };
                        let m = self.b.iconst(ty, mask);
                        self.b.and(shifted, m)
                    }
                }
                Op::Sbfm => {
                    if imms == bits - 1 {
                        if immr == 0 {
                            src
                        } else {
                            let c = self.b.iconst(ty, u64::from(immr));
                            self.b.ashr(src, c)
                        }
                    } else if immr == 0 && matches!(width, 8 | 16 | 32) {
                        let t = self.b.trunc(Ty::bits_of(width), src);
                        self.b.sext(ty, t)
                    } else {
                        let lsh = bits - 1 - imms;
                        let rsh = bits - width;
                        let v = if lsh == 0 {
                            src
                        } else {
                            let c = self.b.iconst(ty, u64::from(lsh));
                            self.b.shl(src, c)
                        };
                        let c = self.b.iconst(ty, u64::from(rsh));
                        self.b.ashr(v, c)
                    }
                }
                Op::Bfm => {
                    let dst = self.read_gpr(ins.rd, bits, false);
                    let mask = if width >= 64 { u64::MAX } else { (1u64 << width) - 1 };
                    let shifted = if immr == 0 {
                        src
                    } else {
                        let c = self.b.iconst(ty, u64::from(immr));
                        self.b.lshr(src, c)
                    };
                    let m = self.b.iconst(ty, mask);
                    let nm = self.b.iconst(ty, !mask);
                    let kept = self.b.and(dst, nm);
                    let ins_bits = self.b.and(shifted, m);
                    self.b.or(kept, ins_bits)
                }
                _ => unreachable!(),
            }
        } else {
            let lsb = bits - immr;
            let width = imms + 1;
            match ins.op {
                Op::Ubfm => {
                    if width + lsb == bits {
                        let c = self.b.iconst(ty, u64::from(lsb));
                        self.b.shl(src, c)
                    } else {
                        let mask = if width >= 64 { u64::MAX } else { (1u64 << width) - 1 };
                        let m = self.b.iconst(ty, mask);
                        let masked = self.b.and(src, m);
                        let c = self.b.iconst(ty, u64::from(lsb));
                        self.b.shl(masked, c)
                    }
                }
                Op::Sbfm => {
                    let lsh = bits - width;
                    let rsh = bits - width - lsb;
                    let c1 = self.b.iconst(ty, u64::from(lsh));
                    let v = self.b.shl(src, c1);
                    if rsh == 0 {
                        v
                    } else {
                        let c2 = self.b.iconst(ty, u64::from(rsh));
                        self.b.ashr(v, c2)
                    }
                }
                Op::Bfm => {
                    let dst = self.read_gpr(ins.rd, bits, false);
                    let field_mask = if width >= 64 { u64::MAX } else { (1u64 << width) - 1 };
                    let shifted_mask = field_mask << lsb;
                    let c = self.b.iconst(ty, u64::from(lsb));
                    let ins_bits = self.b.shl(src, c);
                    let m = self.b.iconst(ty, shifted_mask);
                    let nm = self.b.iconst(ty, !shifted_mask);
                    let kept = self.b.and(dst, nm);
                    let part = self.b.and(ins_bits, m);
                    self.b.or(kept, part)
                }
                _ => unreachable!(),
            }
        };

        self.write_gpr(ins.rd, bits, false, res);
    }
}
