//! Lifter context: cached per-block register access, split `d8..d15`/`v8h..v15h` vector access,
//! shift/extend helpers, NZCV flag emission and compare/branch fusion, and bounded `Unknown`.

use fd_core::{DiagCode, Diagnostic, Va};
use fd_ir::{
    Block, Builder, FloatCC, Function, Inst, IntCC, RegId, RegSet, SiteData, Ty, UndefReason, UnknownReason,
};

use crate::decode::{self, Cond, Extend, Shift};
use crate::flags::{F_C, F_N, F_V, F_Z};
use crate::lift::LiftScratch;
use crate::regs::{self, C, N, NUM_REGS, SP, V, Z, gpr, vec_hi, vec_lo};

/// Where the current NZCV flags came from, for intra-block condition fusion.
#[derive(Clone, Copy, Debug)]
pub(crate) enum FlagSrc {
    None,
    /// `SUBS` / `CMP`: `a - b` (width in bits = `a`'s type).
    Sub {
        a: Inst,
        b: Inst,
        res: Inst,
    },
    /// `ADDS` / `CMN`: `a + b`.
    Add {
        a: Inst,
        b: Inst,
        res: Inst,
    },
    /// `ANDS` / `BICS` / `TST`: logical result `res` (C=0, V=0).
    Logic {
        res: Inst,
    },
    /// `FCMP` / `FCMP #0.0`: scalar float compare `a` vs `b`.
    FCmp {
        a: Inst,
        b: Inst,
    },
}

pub(crate) struct Lifter<'a, 'f> {
    pub b: Builder<'f>,
    pub scratch: &'a mut LiftScratch,
    pub va: Va,
    pub live_flags: u8,
    pub all_flags: bool,
    pub flag_src: FlagSrc,
    /// Per-root current value inside the active IR block (reset at block boundaries and calls).
    cache: [Inst; NUM_REGS],
}

impl<'a, 'f> Lifter<'a, 'f> {
    pub(crate) fn new(func: &'f mut Function, scratch: &'a mut LiftScratch, all_flags: bool) -> Self {
        Lifter {
            b: Builder::new(func),
            scratch,
            va: Va(0),
            live_flags: 0,
            all_flags,
            flag_src: FlagSrc::None,
            cache: [Inst::NONE; NUM_REGS],
        }
    }

    pub(crate) fn enter_block(&mut self, block: Block) {
        self.b.switch_to(block);
        self.clear_cache();
        self.flag_src = FlagSrc::None;
    }

    pub(crate) fn clear_cache(&mut self) {
        self.cache.fill(Inst::NONE);
    }

    pub(crate) fn invalidate_regs(&mut self, set: RegSet) {
        for r in set.iter() {
            if let Some(slot) = self.cache.get_mut(r.index()) {
                *slot = Inst::NONE;
            }
        }
    }

    #[inline]
    pub(crate) fn set_va(&mut self, va: Va) {
        self.va = va;
        self.b.set_va(va);
    }

    /* ---------------------------------------------------- raw root regs */

    #[inline]
    pub(crate) fn get_reg(&mut self, reg: RegId) -> Inst {
        let cached = self.cache[reg.index()];
        if cached != Inst::NONE {
            return cached;
        }
        let v = self.b.get_reg(reg);
        self.cache[reg.index()] = v;
        v
    }

    #[inline]
    pub(crate) fn set_reg(&mut self, reg: RegId, val: Inst) {
        self.b.set_reg(reg, val);
        self.cache[reg.index()] = val;
    }

    /* ---------------------------------------------------------- GPRs */

    /// Reads GPR `n` (0..31). If `n == 31`: reads `SP` when `sp` is true, else constant 0 (`ZR`).
    #[inline]
    pub(crate) fn read_gpr(&mut self, n: u8, bits: u32, sp: bool) -> Inst {
        let ty = Ty::bits_of(bits);
        if n == 31 {
            if sp {
                let v = self.get_reg(SP);
                return if bits == 64 { v } else { self.b.trunc(ty, v) };
            }
            return self.b.iconst(ty, 0);
        }
        let v = self.get_reg(gpr(n));
        if bits == 64 { v } else { self.b.trunc(ty, v) }
    }

    /// Writes `val` to GPR `n` (0..31). 32-bit writes zero-extend to 64 bits.
    /// If `n == 31`: writes `SP` when `sp` is true, else discards (`ZR`).
    #[inline]
    pub(crate) fn write_gpr(&mut self, n: u8, bits: u32, sp: bool, val: Inst) {
        if n == 31 && !sp {
            return;
        }
        let val64 = if bits == 64 { val } else { self.b.zext(Ty::I64, val) };
        if n == 31 {
            self.set_reg(SP, val64);
            return;
        }
        self.set_reg(gpr(n), val64);
    }

    /* ------------------------------------------------------- Vector/FP */

    /// Reads bits `0..bits` (`8`, `16`, `32`, `64`, or `128`) of SIMD/FP register `n` (0..32).
    pub(crate) fn read_vec(&mut self, n: u8, bits: u32) -> Inst {
        let lo_reg = vec_lo(n);
        if let Some(hi_reg) = vec_hi(n) {
            // `d8..d15` (64 bits) + `v8h..v15h` (64 bits).
            if bits == 128 {
                let lo = self.get_reg(lo_reg);
                let hi = self.get_reg(hi_reg);
                return self.b.concat(hi, lo);
            }
            let lo = self.get_reg(lo_reg);
            return if bits == 64 { lo } else { self.b.trunc(Ty::bits_of(bits), lo) };
        }
        let full = self.get_reg(lo_reg);
        if bits == 128 { full } else { self.b.trunc(Ty::bits_of(bits), full) }
    }

    /// Writes `val` (width `bits`: `8`, `16`, `32`, `64`, or `128`) to SIMD/FP register `n`,
    /// zero-extending to 128 bits (the architectural AArch64 write rule for every scalar/64-bit
    /// SIMD write).
    pub(crate) fn write_vec(&mut self, n: u8, bits: u32, val: Inst) {
        let lo_reg = vec_lo(n);
        if let Some(hi_reg) = vec_hi(n) {
            if bits == 128 {
                let lo = self.b.trunc(Ty::I64, val);
                let hi = self.b.extract(Ty::I64, val, 64);
                self.set_reg(lo_reg, lo);
                self.set_reg(hi_reg, hi);
            } else {
                let lo = if bits == 64 { val } else { self.b.zext(Ty::I64, val) };
                let zero = self.b.iconst(Ty::I64, 0);
                self.set_reg(lo_reg, lo);
                self.set_reg(hi_reg, zero);
            }
            return;
        }
        let full = if bits == 128 { val } else { self.b.zext(Ty::I128, val) };
        self.set_reg(lo_reg, full);
    }

    /* -------------------------------------------------- Shift & Extend */

    pub(crate) fn apply_shift(&mut self, val: Inst, bits: u32, shift: Shift, amt: u32) -> Inst {
        if amt == 0 {
            return val;
        }
        let ty = Ty::bits_of(bits);
        let c = self.b.iconst(ty, u64::from(amt));
        match shift {
            Shift::Lsl => self.b.shl(val, c),
            Shift::Lsr => self.b.lshr(val, c),
            Shift::Asr => self.b.ashr(val, c),
            Shift::Ror => self.b.ror(val, c),
        }
    }

    pub(crate) fn apply_extend(&mut self, rm: u8, dst_bits: u32, ext: Extend, lsl: u32) -> Inst {
        let src_bits = match ext {
            Extend::Uxtb | Extend::Sxtb => 8,
            Extend::Uxth | Extend::Sxth => 16,
            Extend::Uxtw | Extend::Sxtw => 32,
            Extend::Uxtx | Extend::Sxtx => 64,
        };
        let signed = matches!(ext, Extend::Sxtb | Extend::Sxth | Extend::Sxtw | Extend::Sxtx);
        let raw = self.read_gpr(rm, src_bits.min(dst_bits), false);
        let dst_ty = Ty::bits_of(dst_bits);
        let mut val = if src_bits < dst_bits {
            if signed { self.b.sext(dst_ty, raw) } else { self.b.zext(dst_ty, raw) }
        } else {
            raw
        };
        if lsl != 0 {
            let c = self.b.iconst(dst_ty, u64::from(lsl));
            val = self.b.shl(val, c);
        }
        val
    }

    /* ----------------------------------------------- NZCV & Conditions */

    /// Writes NZCV flags for `ADDS` (`a + b = res`).
    pub(crate) fn set_flags_add(&mut self, a: Inst, b: Inst, res: Inst, bits: u32) {
        self.flag_src = if self.all_flags { FlagSrc::None } else { FlagSrc::Add { a, b, res } };
        if self.live_flags == 0 {
            return;
        }
        let ty = Ty::bits_of(bits);
        let zero = self.b.iconst(ty, 0);
        if self.live_flags & F_N != 0 {
            let n = self.b.icmp(IntCC::Slt, res, zero);
            self.set_reg(N, n);
        }
        if self.live_flags & F_Z != 0 {
            let z = self.b.icmp(IntCC::Eq, res, zero);
            self.set_reg(Z, z);
        }
        if self.live_flags & F_C != 0 {
            let c0 = self.b.iconst(Ty::I1, 0);
            let c = self.b.add_carry(a, b, c0);
            self.set_reg(C, c);
        }
        if self.live_flags & F_V != 0 {
            let c0 = self.b.iconst(Ty::I1, 0);
            let v = self.b.add_overflow(a, b, c0);
            self.set_reg(V, v);
        }
    }

    /// Writes NZCV flags for `SUBS` (`a - b = res`). Note ARM64 `C = !borrow` (`a >=u b`).
    pub(crate) fn set_flags_sub(&mut self, a: Inst, b: Inst, res: Inst, bits: u32) {
        self.flag_src = if self.all_flags { FlagSrc::None } else { FlagSrc::Sub { a, b, res } };
        if self.live_flags == 0 {
            return;
        }
        let ty = Ty::bits_of(bits);
        let zero = self.b.iconst(ty, 0);
        if self.live_flags & F_N != 0 {
            let n = self.b.icmp(IntCC::Slt, res, zero);
            self.set_reg(N, n);
        }
        if self.live_flags & F_Z != 0 {
            let z = self.b.icmp(IntCC::Eq, res, zero);
            self.set_reg(Z, z);
        }
        if self.live_flags & F_C != 0 {
            let c = self.b.icmp(IntCC::Uge, a, b);
            self.set_reg(C, c);
        }
        if self.live_flags & F_V != 0 {
            let c0 = self.b.iconst(Ty::I1, 0);
            let v = self.b.sub_overflow(a, b, c0);
            self.set_reg(V, v);
        }
    }

    /// Writes NZCV flags for `ANDS` / `BICS` / `TST` (`C = 0, V = 0`).
    pub(crate) fn set_flags_logic(&mut self, res: Inst, bits: u32) {
        self.flag_src = if self.all_flags { FlagSrc::None } else { FlagSrc::Logic { res } };
        if self.live_flags == 0 {
            return;
        }
        let ty = Ty::bits_of(bits);
        let zero = self.b.iconst(ty, 0);
        if self.live_flags & F_N != 0 {
            let n = self.b.icmp(IntCC::Slt, res, zero);
            self.set_reg(N, n);
        }
        if self.live_flags & F_Z != 0 {
            let z = self.b.icmp(IntCC::Eq, res, zero);
            self.set_reg(Z, z);
        }
        if self.live_flags & F_C != 0 {
            let z1 = self.b.iconst(Ty::I1, 0);
            self.set_reg(C, z1);
        }
        if self.live_flags & F_V != 0 {
            let z1 = self.b.iconst(Ty::I1, 0);
            self.set_reg(V, z1);
        }
    }

    /// Writes NZCV flags for `ADCS` (`a + b + cin`).
    pub(crate) fn set_flags_adc(&mut self, a: Inst, b: Inst, cin: Inst, res: Inst, bits: u32) {
        self.flag_src = FlagSrc::None;
        if self.live_flags == 0 {
            return;
        }
        let ty = Ty::bits_of(bits);
        let zero = self.b.iconst(ty, 0);
        if self.live_flags & F_N != 0 {
            let n = self.b.icmp(IntCC::Slt, res, zero);
            self.set_reg(N, n);
        }
        if self.live_flags & F_Z != 0 {
            let z = self.b.icmp(IntCC::Eq, res, zero);
            self.set_reg(Z, z);
        }
        if self.live_flags & F_C != 0 {
            let c = self.b.add_carry(a, b, cin);
            self.set_reg(C, c);
        }
        if self.live_flags & F_V != 0 {
            let v = self.b.add_overflow(a, b, cin);
            self.set_reg(V, v);
        }
    }

    /// Writes NZCV flags for `SBCS` (`a - b - borrow`, where `borrow = !C`, and new `C = !new_borrow`).
    pub(crate) fn set_flags_sbc(&mut self, a: Inst, b: Inst, borrow: Inst, res: Inst, bits: u32) {
        self.flag_src = FlagSrc::None;
        if self.live_flags == 0 {
            return;
        }
        let ty = Ty::bits_of(bits);
        let zero = self.b.iconst(ty, 0);
        if self.live_flags & F_N != 0 {
            let n = self.b.icmp(IntCC::Slt, res, zero);
            self.set_reg(N, n);
        }
        if self.live_flags & F_Z != 0 {
            let z = self.b.icmp(IntCC::Eq, res, zero);
            self.set_reg(Z, z);
        }
        if self.live_flags & F_C != 0 {
            let brw = self.b.sub_borrow(a, b, borrow);
            let c = self.b.not(brw);
            self.set_reg(C, c);
        }
        if self.live_flags & F_V != 0 {
            let v = self.b.sub_overflow(a, b, borrow);
            self.set_reg(V, v);
        }
    }

    /// Writes NZCV flags for `FCMP` (`a` vs `b`).
    pub(crate) fn set_flags_fcmp(&mut self, a: Inst, b: Inst) {
        self.flag_src = if self.all_flags { FlagSrc::None } else { FlagSrc::FCmp { a, b } };
        if self.live_flags == 0 {
            return;
        }
        if self.live_flags & F_N != 0 {
            let n = self.b.fcmp(FloatCC::Olt, a, b);
            self.set_reg(N, n);
        }
        if self.live_flags & F_Z != 0 {
            let z = self.b.fcmp(FloatCC::Oeq, a, b);
            self.set_reg(Z, z);
        }
        if self.live_flags & F_C != 0 {
            let c = self.b.fcmp(FloatCC::Uge, a, b);
            self.set_reg(C, c);
        }
        if self.live_flags & F_V != 0 {
            let v = self.b.fcmp(FloatCC::Uno, a, b);
            self.set_reg(V, v);
        }
    }

    /// Evaluates an AArch64 condition code `cond` to an `i1` value, fusing with `self.flag_src` when
    /// available.
    pub(crate) fn eval_cond(&mut self, cond: Cond) -> Inst {
        if matches!(cond, Cond::Al | Cond::Nv) {
            return self.b.iconst(Ty::I1, 1);
        }
        if !self.all_flags {
            match self.flag_src {
                FlagSrc::Sub { a, b, res } => {
                    let zero = self.b.iconst(self.b.func().ty(res), 0);
                    return match cond {
                        Cond::Eq => self.b.icmp(IntCC::Eq, a, b),
                        Cond::Ne => self.b.icmp(IntCC::Ne, a, b),
                        Cond::Cs => self.b.icmp(IntCC::Uge, a, b),
                        Cond::Cc => self.b.icmp(IntCC::Ult, a, b),
                        Cond::Mi => self.b.icmp(IntCC::Slt, res, zero),
                        Cond::Pl => self.b.icmp(IntCC::Sge, res, zero),
                        Cond::Vs => {
                            let c0 = self.b.iconst(Ty::I1, 0);
                            self.b.sub_overflow(a, b, c0)
                        }
                        Cond::Vc => {
                            let c0 = self.b.iconst(Ty::I1, 0);
                            let ov = self.b.sub_overflow(a, b, c0);
                            self.b.not(ov)
                        }
                        Cond::Hi => self.b.icmp(IntCC::Ugt, a, b),
                        Cond::Ls => self.b.icmp(IntCC::Ule, a, b),
                        Cond::Ge => self.b.icmp(IntCC::Sge, a, b),
                        Cond::Lt => self.b.icmp(IntCC::Slt, a, b),
                        Cond::Gt => self.b.icmp(IntCC::Sgt, a, b),
                        Cond::Le => self.b.icmp(IntCC::Sle, a, b),
                        Cond::Al | Cond::Nv => self.b.iconst(Ty::I1, 1),
                    };
                }
                FlagSrc::Add { a, b, res } => {
                    let zero = self.b.iconst(self.b.func().ty(res), 0);
                    return match cond {
                        Cond::Eq => self.b.icmp(IntCC::Eq, res, zero),
                        Cond::Ne => self.b.icmp(IntCC::Ne, res, zero),
                        Cond::Mi => self.b.icmp(IntCC::Slt, res, zero),
                        Cond::Pl => self.b.icmp(IntCC::Sge, res, zero),
                        Cond::Cs => {
                            let c0 = self.b.iconst(Ty::I1, 0);
                            self.b.add_carry(a, b, c0)
                        }
                        Cond::Cc => {
                            let c0 = self.b.iconst(Ty::I1, 0);
                            let c = self.b.add_carry(a, b, c0);
                            self.b.not(c)
                        }
                        Cond::Vs => {
                            let c0 = self.b.iconst(Ty::I1, 0);
                            self.b.add_overflow(a, b, c0)
                        }
                        Cond::Vc => {
                            let c0 = self.b.iconst(Ty::I1, 0);
                            let v = self.b.add_overflow(a, b, c0);
                            self.b.not(v)
                        }
                        Cond::Hi => {
                            let c0 = self.b.iconst(Ty::I1, 0);
                            let c = self.b.add_carry(a, b, c0);
                            let nz = self.b.icmp(IntCC::Ne, res, zero);
                            self.b.and(c, nz)
                        }
                        Cond::Ls => {
                            let c0 = self.b.iconst(Ty::I1, 0);
                            let c = self.b.add_carry(a, b, c0);
                            let nc = self.b.not(c);
                            let z = self.b.icmp(IntCC::Eq, res, zero);
                            self.b.or(nc, z)
                        }
                        Cond::Ge => {
                            let n = self.b.icmp(IntCC::Slt, res, zero);
                            let c0 = self.b.iconst(Ty::I1, 0);
                            let v = self.b.add_overflow(a, b, c0);
                            self.b.icmp(IntCC::Eq, n, v)
                        }
                        Cond::Lt => {
                            let n = self.b.icmp(IntCC::Slt, res, zero);
                            let c0 = self.b.iconst(Ty::I1, 0);
                            let v = self.b.add_overflow(a, b, c0);
                            self.b.icmp(IntCC::Ne, n, v)
                        }
                        Cond::Gt => {
                            let nz = self.b.icmp(IntCC::Ne, res, zero);
                            let n = self.b.icmp(IntCC::Slt, res, zero);
                            let c0 = self.b.iconst(Ty::I1, 0);
                            let v = self.b.add_overflow(a, b, c0);
                            let eq = self.b.icmp(IntCC::Eq, n, v);
                            self.b.and(nz, eq)
                        }
                        Cond::Le => {
                            let z = self.b.icmp(IntCC::Eq, res, zero);
                            let n = self.b.icmp(IntCC::Slt, res, zero);
                            let c0 = self.b.iconst(Ty::I1, 0);
                            let v = self.b.add_overflow(a, b, c0);
                            let ne = self.b.icmp(IntCC::Ne, n, v);
                            self.b.or(z, ne)
                        }
                        Cond::Al | Cond::Nv => self.b.iconst(Ty::I1, 1),
                    };
                }
                FlagSrc::Logic { res } => {
                    let zero = self.b.iconst(self.b.func().ty(res), 0);
                    return match cond {
                        Cond::Eq => self.b.icmp(IntCC::Eq, res, zero),
                        Cond::Ne => self.b.icmp(IntCC::Ne, res, zero),
                        Cond::Mi => self.b.icmp(IntCC::Slt, res, zero),
                        Cond::Pl => self.b.icmp(IntCC::Sge, res, zero),
                        Cond::Cs | Cond::Vs | Cond::Hi => self.b.iconst(Ty::I1, 0),
                        Cond::Cc | Cond::Vc | Cond::Ls => self.b.iconst(Ty::I1, 1),
                        Cond::Ge => self.b.icmp(IntCC::Sge, res, zero),
                        Cond::Lt => self.b.icmp(IntCC::Slt, res, zero),
                        Cond::Gt => self.b.icmp(IntCC::Sgt, res, zero),
                        Cond::Le => self.b.icmp(IntCC::Sle, res, zero),
                        Cond::Al | Cond::Nv => self.b.iconst(Ty::I1, 1),
                    };
                }
                FlagSrc::FCmp { a, b } => {
                    let fcc = match cond {
                        Cond::Eq => FloatCC::Oeq,
                        Cond::Ne => FloatCC::Une,
                        Cond::Cs | Cond::Pl => FloatCC::Uge,
                        Cond::Cc | Cond::Mi => FloatCC::Olt,
                        Cond::Vs => FloatCC::Uno,
                        Cond::Vc => FloatCC::Ord,
                        Cond::Hi => FloatCC::Ugt,
                        Cond::Ls => FloatCC::Ole,
                        Cond::Ge => FloatCC::Oge,
                        Cond::Lt => FloatCC::Ult,
                        Cond::Gt => FloatCC::Ogt,
                        Cond::Le => FloatCC::Ule,
                        Cond::Al | Cond::Nv => return self.b.iconst(Ty::I1, 1),
                    };
                    return self.b.fcmp(fcc, a, b);
                }
                FlagSrc::None => {}
            }
        }

        // Fall back to raw NZCV flags.
        match cond {
            Cond::Eq => self.get_reg(Z),
            Cond::Ne => {
                let z = self.get_reg(Z);
                self.b.not(z)
            }
            Cond::Cs => self.get_reg(C),
            Cond::Cc => {
                let c = self.get_reg(C);
                self.b.not(c)
            }
            Cond::Mi => self.get_reg(N),
            Cond::Pl => {
                let n = self.get_reg(N);
                self.b.not(n)
            }
            Cond::Vs => self.get_reg(V),
            Cond::Vc => {
                let v = self.get_reg(V);
                self.b.not(v)
            }
            Cond::Hi => {
                let c = self.get_reg(C);
                let z = self.get_reg(Z);
                let nz = self.b.not(z);
                self.b.and(c, nz)
            }
            Cond::Ls => {
                let c = self.get_reg(C);
                let nc = self.b.not(c);
                let z = self.get_reg(Z);
                self.b.or(nc, z)
            }
            Cond::Ge => {
                let n = self.get_reg(N);
                let v = self.get_reg(V);
                self.b.icmp(IntCC::Eq, n, v)
            }
            Cond::Lt => {
                let n = self.get_reg(N);
                let v = self.get_reg(V);
                self.b.icmp(IntCC::Ne, n, v)
            }
            Cond::Gt => {
                let z = self.get_reg(Z);
                let nz = self.b.not(z);
                let n = self.get_reg(N);
                let v = self.get_reg(V);
                let eq = self.b.icmp(IntCC::Eq, n, v);
                self.b.and(nz, eq)
            }
            Cond::Le => {
                let z = self.get_reg(Z);
                let n = self.get_reg(N);
                let v = self.get_reg(V);
                let ne = self.b.icmp(IntCC::Ne, n, v);
                self.b.or(z, ne)
            }
            Cond::Al | Cond::Nv => self.b.iconst(Ty::I1, 1),
        }
    }

    /* -------------------------------------------------- Unknown effect */

    pub(crate) fn emit_unknown(&mut self, ins: decode::Inst, reason: UnknownReason) {
        let (reads, writes, mem) = ins.unknown_bounds();
        let mut read_list = Vec::new();
        for r in reads.iter() {
            read_list.push(r);
        }
        let site = SiteData::unknown(reason, mem, writes);
        self.b.unknown(site, &read_list, &[]);
        self.invalidate_regs(writes);
        if !writes.intersection(regs::STATUS_FLAG_SET).is_empty() {
            self.flag_src = FlagSrc::None;
        }
        self.scratch.last_kind = crate::lift::InstKind::Unknown;
        self.scratch.record_unlifted(ins.mnemonic());
        self.scratch.diagnostics.push(
            Diagnostic::warning(DiagCode::UnliftedInstruction, Some(self.va))
                .with_message(format!("unlifted instruction: {}", ins.mnemonic())),
        );
    }

    pub(crate) fn emit_intrinsic(&mut self, id: u32, args: &[Inst]) -> Inst {
        self.scratch.last_kind = crate::lift::InstKind::Intrinsic;
        self.b.intrinsic(id, args)
    }

    pub(crate) fn undef(&mut self, ty: Ty, reason: UndefReason) -> Inst {
        self.b.undef(ty, reason)
    }
}
