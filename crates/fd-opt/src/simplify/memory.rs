//! Loads from memory that cannot change (premise P5), and the calls they make direct.
//!
//! The simplifier knows nothing about images: the caller passes a [`ConstMemory`] that answers
//! for the bytes it can prove constant (the pipeline's answers from the image's read-only
//! mappings). A `load` of a constant address whose bytes it knows becomes the constant; a `call`
//! or `tailcall` whose target becomes a constant gets that static target.

use fd_core::Va;
use fd_ir::{Inst, InstData, Op, Ty, Value};

use super::{RuleKind, Simplifier};

/// Maximum entries tracked per basic block for intra-block store-to-load forwarding.
const MAX_LOCAL_KNOWN: usize = 32;
/// Offset bound for proving two constant offsets from the same base pointer cannot alias mod 2^64.
const MAX_DISJOINT_OFFSET: i64 = 1 << 20;

/// Decomposes `addr` into `(base, offset)` when it is `base + c` or `base - c` with `c` in
/// `(-MAX_DISJOINT_OFFSET, MAX_DISJOINT_OFFSET)`, else `(addr, 0)`.
fn base_offset(func: &fd_ir::Function, addr: Inst) -> (Inst, i64) {
    let data = func.inst(addr);
    if !data.lane().is_scalar() {
        return (addr, 0);
    }
    match data.op {
        Op::Add => {
            let args = func.args(addr);
            if let Some(c) = func.const_u64(args[1]) {
                let off = c as i64;
                if (-MAX_DISJOINT_OFFSET..MAX_DISJOINT_OFFSET).contains(&off) {
                    return (args[0], off);
                }
            }
            if let Some(c) = func.const_u64(args[0]) {
                let off = c as i64;
                if (-MAX_DISJOINT_OFFSET..MAX_DISJOINT_OFFSET).contains(&off) {
                    return (args[1], off);
                }
            }
        }
        Op::Sub => {
            let args = func.args(addr);
            if let Some(c) = func.const_u64(args[1])
                && let Some(off) = (c as i64).checked_neg()
                && (-MAX_DISJOINT_OFFSET..MAX_DISJOINT_OFFSET).contains(&off)
            {
                return (args[0], off);
            }
        }
        _ => {}
    }
    (addr, 0)
}

/// Memory whose content is known and does not change while the program runs.
///
/// `read` fills `out` with the bytes at `va .. va + out.len()` and returns `true` only when every
/// one of them is provably the value the running program reads there (premise P5: read-only
/// bytes do not change; a byte the loader writes is known only when the image says what it
/// writes). `false` means "not provably constant", never an error. `out` is at most 16 bytes.
pub trait ConstMemory {
    fn read(&self, va: u64, out: &mut [u8]) -> bool;
}

/// Widest load folded: 128 bits (vector constants).
const MAX_BYTES: usize = 16;

impl Simplifier<'_> {
    /// `load c` → the constant the memory holds at `c`, for a scalar or vector load of up to
    /// 128 bits whose bytes [`ConstMemory`] knows.
    pub(super) fn fold_constant_load(&mut self, inst: Inst, data: &InstData) {
        let Some(memory) = self.memory else { return };
        let bits = data.ty.bits();
        let len = (bits / 8) as usize;
        if !bits.is_multiple_of(8) || len == 0 || len > MAX_BYTES {
            return;
        }
        let Some(address) = self.konst(self.func.args(inst)[0]) else { return };
        let mut bytes = [0u8; MAX_BYTES];
        if !memory.read(address, &mut bytes[..len]) {
            return;
        }
        let value = Value::from_le_bytes(data.ty, &bytes[..len]);
        let constant = self.func.const_data(&value);
        self.replace_with_data(inst, constant);
        self.count(RuleKind::ConstFold);
        self.s.stats.loads_folded += 1;
    }

    /// A `call`/`tailcall` whose target operand is a constant and whose site names no static
    /// target gets that target (IR.md section 4: a proven target may be set). Part of the
    /// memory rules: it runs only when a [`ConstMemory`] is given, as folded loads are what
    /// makes such targets constant.
    pub(super) fn direct_target(&mut self, inst: Inst, data: &InstData) {
        if self.memory.is_none() {
            return;
        }
        let site = data.site();
        if self.func.site(site).target.is_some() {
            return;
        }
        let Some(target) = self.konst(self.func.args(inst)[0]) else { return };
        if self.func.ty(self.func.args(inst)[0]).bits() != u32::from(self.func.isa().ptr_bits) {
            return;
        }
        self.func.site_mut(site).target = Some(Va(target));
        self.s.edits += 1;
        self.s.cse_clean = false;
        self.s.stats.calls_made_direct += 1;
    }

    /// Intra-block store-to-load and redundant-load forwarding: a `load addr` of type `T` preceded
    /// in the same block by a `store addr, v` (or `load addr`) of the same address and type with
    /// no intervening aliasing write, call, unknown effect, or intrinsic is replaced by `v`.
    /// Entries sharing a base pointer at provably disjoint byte offsets survive intervening stores.
    pub(super) fn forward_local_loads(&mut self) {
        let mut known = core::mem::take(&mut self.s.mem_known);
        let mut blocks = core::mem::take(&mut self.s.blocks);
        blocks.clear();
        blocks.extend(self.func.blocks());
        for &block in &blocks {
            known.clear();
            let mut cursor = self.func.first_inst(block);
            while let Some(inst) = cursor {
                cursor = self.func.next_inst(inst);
                let data = *self.func.inst(inst);
                match data.op {
                    Op::Load => {
                        let Some(bytes) = data.ty.bytes() else { continue };
                        if bytes == 0 || bytes > 64 {
                            continue;
                        }
                        let addr = self.func.args(inst)[0];
                        let (base, off) = base_offset(self.func, addr);
                        let found = known.iter().find_map(|&(e_addr, e_ty, e_val)| {
                            if e_ty != data.ty {
                                return None;
                            }
                            if e_addr == addr {
                                return Some(e_val);
                            }
                            let (e_base, e_off) = base_offset(self.func, e_addr);
                            (e_base == base && e_off == off).then_some(e_val)
                        });
                        if let Some(value) = found {
                            self.replace_with_value(inst, value);
                            self.count(RuleKind::Cse);
                        } else if known.len() < MAX_LOCAL_KNOWN {
                            known.push((addr, data.ty, inst));
                        }
                    }
                    Op::Store => {
                        let args = self.func.args(inst);
                        let (addr, val) = (args[0], args[1]);
                        let val_ty: Ty = self.func.ty(val);
                        if let Some(sb) = val_ty.bytes().filter(|&b| b > 0 && b <= 64) {
                            let (s_base, s_off) = base_offset(self.func, addr);
                            known.retain(|&(e_addr, e_ty, _)| {
                                let Some(eb) = e_ty.bytes() else { return false };
                                let (e_base, e_off) = base_offset(self.func, e_addr);
                                e_base == s_base
                                    && (e_off + i64::from(eb) <= s_off || s_off + i64::from(sb) <= e_off)
                            });
                            if known.len() < MAX_LOCAL_KNOWN {
                                known.push((addr, val_ty, val));
                            }
                        } else {
                            known.clear();
                        }
                    }
                    Op::Call | Op::TailCall | Op::Unknown | Op::Intrinsic => {
                        known.clear();
                    }
                    _ => {}
                }
            }
        }
        self.s.blocks = blocks;
        self.s.mem_known = known;
    }
}
