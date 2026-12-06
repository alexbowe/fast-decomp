//! Memory load, store, pair, literal, exclusive, and LSE atomic semantics.

use fd_ir::{IntCC, Ty};

use crate::cx::Lifter;
use crate::decode::{AddrMode, Inst, Op};

impl Lifter<'_, '_> {
    pub(crate) fn lift_mem(&mut self, ins: Inst) -> bool {
        match ins.op {
            Op::Ldr | Op::Ldrs | Op::Str | Op::LdrVec | Op::StrVec | Op::Ldra => {
                let (addr, new_base) = self.compute_mem_addr(ins);
                let mem_bits = ins.mem_size() * 8;
                let mem_ty = Ty::bits_of(mem_bits);

                match ins.op {
                    Op::Ldr | Op::Ldra => {
                        let val = self.b.load(mem_ty, addr);
                        let dst_bits = if ins.op == Op::Ldra { 64 } else { ins.gpr_bits() };
                        let res =
                            if mem_bits < dst_bits { self.b.zext(Ty::bits_of(dst_bits), val) } else { val };
                        self.write_gpr(ins.rd, dst_bits, false, res);
                    }
                    Op::Ldrs => {
                        let val = self.b.load(mem_ty, addr);
                        let dst_bits = ins.gpr_bits();
                        let res =
                            if mem_bits < dst_bits { self.b.sext(Ty::bits_of(dst_bits), val) } else { val };
                        self.write_gpr(ins.rd, dst_bits, false, res);
                    }
                    Op::Str => {
                        let val = self.read_gpr(ins.rd, mem_bits, false);
                        self.b.store(addr, val);
                    }
                    Op::LdrVec => {
                        let val = self.b.load(mem_ty, addr);
                        self.write_vec(ins.rd, mem_bits, val);
                    }
                    Op::StrVec => {
                        let val = self.read_vec(ins.rd, mem_bits);
                        self.b.store(addr, val);
                    }
                    _ => unreachable!(),
                }

                if let Some(wb) = new_base {
                    self.write_gpr(ins.rn, 64, true, wb);
                }
            }

            Op::Ldp | Op::Ldpsw | Op::Stp | Op::LdpVec | Op::StpVec => {
                let (addr0, new_base) = self.compute_mem_addr(ins);
                let elem_bytes = u64::from(ins.mem_size());
                let mem_bits = ins.mem_size() * 8;
                let mem_ty = Ty::bits_of(mem_bits);
                let off = self.b.iconst(Ty::I64, elem_bytes);
                let addr1 = self.b.add(addr0, off);

                match ins.op {
                    Op::Ldp => {
                        let v0 = self.b.load(mem_ty, addr0);
                        let v1 = self.b.load(mem_ty, addr1);
                        self.write_gpr(ins.rd, mem_bits, false, v0);
                        self.write_gpr(ins.ra, mem_bits, false, v1);
                    }
                    Op::Ldpsw => {
                        let v0 = self.b.load(Ty::I32, addr0);
                        let v1 = self.b.load(Ty::I32, addr1);
                        let s0 = self.b.sext(Ty::I64, v0);
                        let s1 = self.b.sext(Ty::I64, v1);
                        self.write_gpr(ins.rd, 64, false, s0);
                        self.write_gpr(ins.ra, 64, false, s1);
                    }
                    Op::Stp => {
                        let v0 = self.read_gpr(ins.rd, mem_bits, false);
                        let v1 = self.read_gpr(ins.ra, mem_bits, false);
                        self.b.store(addr0, v0);
                        self.b.store(addr1, v1);
                    }
                    Op::LdpVec => {
                        let v0 = self.b.load(mem_ty, addr0);
                        let v1 = self.b.load(mem_ty, addr1);
                        self.write_vec(ins.rd, mem_bits, v0);
                        self.write_vec(ins.ra, mem_bits, v1);
                    }
                    Op::StpVec => {
                        let v0 = self.read_vec(ins.rd, mem_bits);
                        let v1 = self.read_vec(ins.ra, mem_bits);
                        self.b.store(addr0, v0);
                        self.b.store(addr1, v1);
                    }
                    _ => unreachable!(),
                }

                if let Some(wb) = new_base {
                    self.write_gpr(ins.rn, 64, true, wb);
                }
            }

            Op::LdrLit | Op::LdrswLit | Op::LdrVecLit => {
                let addr = self.b.iconst(Ty::I64, ins.imm as u64);
                let mem_bits = ins.mem_size() * 8;
                let mem_ty = Ty::bits_of(mem_bits);
                let val = self.b.load(mem_ty, addr);
                match ins.op {
                    Op::LdrLit => self.write_gpr(ins.rd, mem_bits, false, val),
                    Op::LdrswLit => {
                        let s = self.b.sext(Ty::I64, val);
                        self.write_gpr(ins.rd, 64, false, s);
                    }
                    Op::LdrVecLit => self.write_vec(ins.rd, mem_bits, val),
                    _ => unreachable!(),
                }
            }

            Op::Prfm => {}

            /* ----------------------------------------- Exclusives */
            Op::Ldxr | Op::Ldar => {
                let addr = self.read_gpr(ins.rn, 64, true);
                let mem_bits = ins.mem_size() * 8;
                let val = self.b.load(Ty::bits_of(mem_bits), addr);
                let dst_bits = mem_bits.max(32);
                let res = if mem_bits < dst_bits { self.b.zext(Ty::bits_of(dst_bits), val) } else { val };
                self.write_gpr(ins.rd, dst_bits, false, res);
            }
            Op::Stxr => {
                let addr = self.read_gpr(ins.rn, 64, true);
                let mem_bits = ins.mem_size() * 8;
                let val = self.read_gpr(ins.rd, mem_bits, false);
                self.b.store(addr, val);
                let zero = self.b.iconst(Ty::I32, 0);
                self.write_gpr(ins.rm, 32, false, zero);
            }
            Op::Stlr => {
                let addr = self.read_gpr(ins.rn, 64, true);
                let mem_bits = ins.mem_size() * 8;
                let val = self.read_gpr(ins.rd, mem_bits, false);
                self.b.store(addr, val);
            }
            Op::Ldxp => {
                let addr0 = self.read_gpr(ins.rn, 64, true);
                let mem_bits = ins.mem_size() * 8;
                let mem_ty = Ty::bits_of(mem_bits);
                let off = self.b.iconst(Ty::I64, u64::from(ins.mem_size()));
                let addr1 = self.b.add(addr0, off);
                let v0 = self.b.load(mem_ty, addr0);
                let v1 = self.b.load(mem_ty, addr1);
                self.write_gpr(ins.rd, mem_bits, false, v0);
                self.write_gpr(ins.ra, mem_bits, false, v1);
            }
            Op::Stxp => {
                let addr0 = self.read_gpr(ins.rn, 64, true);
                let mem_bits = ins.mem_size() * 8;
                let off = self.b.iconst(Ty::I64, u64::from(ins.mem_size()));
                let addr1 = self.b.add(addr0, off);
                let v0 = self.read_gpr(ins.rd, mem_bits, false);
                let v1 = self.read_gpr(ins.ra, mem_bits, false);
                self.b.store(addr0, v0);
                self.b.store(addr1, v1);
                let zero = self.b.iconst(Ty::I32, 0);
                self.write_gpr(ins.rm, 32, false, zero);
            }

            /* ----------------------------------------- LSE atomics */
            Op::Cas => {
                let addr = self.read_gpr(ins.rn, 64, true);
                let mem_bits = ins.mem_size() * 8;
                let mem_ty = Ty::bits_of(mem_bits);
                let old = self.b.load(mem_ty, addr);
                let expected = self.read_gpr(ins.rm, mem_bits, false);
                let desired = self.read_gpr(ins.rd, mem_bits, false);
                let eq = self.b.icmp(IntCC::Eq, old, expected);
                let store_val = self.b.select(eq, desired, old);
                self.b.store(addr, store_val);
                let dst_bits = mem_bits.max(32);
                let ret = if mem_bits < dst_bits { self.b.zext(Ty::bits_of(dst_bits), old) } else { old };
                self.write_gpr(ins.rm, dst_bits, false, ret);
            }
            Op::Swp
            | Op::Ldadd
            | Op::Ldclr
            | Op::Ldeor
            | Op::Ldset
            | Op::Ldsmax
            | Op::Ldsmin
            | Op::Ldumax
            | Op::Ldumin => {
                let addr = self.read_gpr(ins.rn, 64, true);
                let mem_bits = ins.mem_size() * 8;
                let mem_ty = Ty::bits_of(mem_bits);
                let old = self.b.load(mem_ty, addr);
                let rhs = self.read_gpr(ins.rm, mem_bits, false);
                let updated = match ins.op {
                    Op::Swp => rhs,
                    Op::Ldadd => self.b.add(old, rhs),
                    Op::Ldclr => {
                        let nr = self.b.not(rhs);
                        self.b.and(old, nr)
                    }
                    Op::Ldeor => self.b.xor(old, rhs),
                    Op::Ldset => self.b.or(old, rhs),
                    Op::Ldsmax => self.b.smax(old, rhs),
                    Op::Ldsmin => self.b.smin(old, rhs),
                    Op::Ldumax => self.b.umax(old, rhs),
                    Op::Ldumin => self.b.umin(old, rhs),
                    _ => unreachable!(),
                };
                self.b.store(addr, updated);
                let dst_bits = mem_bits.max(32);
                let ret = if mem_bits < dst_bits { self.b.zext(Ty::bits_of(dst_bits), old) } else { old };
                self.write_gpr(ins.rd, dst_bits, false, ret);
            }

            _ => return false,
        }
        true
    }

    fn compute_mem_addr(&mut self, ins: Inst) -> (fd_ir::Inst, Option<fd_ir::Inst>) {
        let base = self.read_gpr(ins.rn, 64, true);
        match ins.addr_mode() {
            AddrMode::Offset => {
                if ins.imm == 0 {
                    (base, None)
                } else {
                    let off = self.b.iconst(Ty::I64, ins.imm as u64);
                    (self.b.add(base, off), None)
                }
            }
            AddrMode::PreIndex => {
                let off = self.b.iconst(Ty::I64, ins.imm as u64);
                let addr = self.b.add(base, off);
                (addr, Some(addr))
            }
            AddrMode::PostIndex => {
                let off = self.b.iconst(Ty::I64, ins.imm as u64);
                let wb = self.b.add(base, off);
                (base, Some(wb))
            }
            AddrMode::RegOffset => {
                let (ext, shift) = ins.mem_extend();
                let idx = self.apply_extend(ins.rm, 64, ext, shift);
                (self.b.add(base, idx), None)
            }
            AddrMode::Literal => (self.b.iconst(Ty::I64, ins.imm as u64), None),
        }
    }
}
