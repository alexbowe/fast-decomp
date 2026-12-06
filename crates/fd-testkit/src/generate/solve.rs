//! Derives, from an encoded instruction, the conditions the initial state must satisfy for its
//! memory accesses to land in the data region.

use std::fmt;

use iced_x86::{Code, Instruction, Mnemonic, OpKind, Register};

use super::build::pick_target;
use super::values::gpr_value;
use crate::layout::Layout;
use crate::mem::USER_MAX;
use crate::rng::Rng;
use crate::state::{CpuState, gpr};

/// A condition on the initial state of an instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Constraint {
    /// `gpr[reg] & mask == value`. `mask` is all ones for an address register under 64-bit
    /// addressing, the low 32 bits under 32-bit addressing, and the high bits for a register
    /// that must hold a small number (a `rep` count, a bit offset).
    Gpr {
        reg: usize,
        mask: u64,
        value: u64,
    },
    /// `xmm[reg] == value`: the index vector of a gather.
    Xmm {
        reg: usize,
        value: u128,
    },
    /// `ymm_hi[reg] == value`: the upper half of a 256-bit index vector.
    YmmHi {
        reg: usize,
        value: u128,
    },
    FsBase(u64),
    GsBase(u64),
}

impl Constraint {
    /// Makes `state` satisfy the constraint, changing as little as possible.
    pub fn apply(&self, state: &mut CpuState) {
        match *self {
            Constraint::Gpr { reg, mask, value } => state.gpr[reg] = (state.gpr[reg] & !mask) | value,
            Constraint::Xmm { reg, value } => state.xmm[reg] = value,
            Constraint::YmmHi { reg, value } => state.ymm_hi[reg] = value,
            Constraint::FsBase(base) => state.fs_base = base,
            Constraint::GsBase(base) => state.gs_base = base,
        }
    }

    pub fn holds(&self, state: &CpuState) -> bool {
        match *self {
            Constraint::Gpr { reg, mask, value } => state.gpr[reg] & mask == value,
            Constraint::Xmm { reg, value } => state.xmm[reg] == value,
            Constraint::YmmHi { reg, value } => state.ymm_hi[reg] == value,
            Constraint::FsBase(base) => state.fs_base == base,
            Constraint::GsBase(base) => state.gs_base == base,
        }
    }
}

impl fmt::Display for Constraint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Constraint::Gpr { reg, mask: u64::MAX, value } => {
                write!(f, "{} = {value:#x}", gpr::NAMES[reg & 15])
            }
            Constraint::Gpr { reg, mask, value } => {
                write!(f, "{} & {mask:#x} = {value:#x}", gpr::NAMES[reg & 15])
            }
            Constraint::Xmm { reg, value } => write!(f, "xmm{reg} = {value:#034x}"),
            Constraint::YmmHi { reg, value } => write!(f, "ymm{reg}[255:128] = {value:#034x}"),
            Constraint::FsBase(base) => write!(f, "fs_base = {base:#x}"),
            Constraint::GsBase(base) => write!(f, "gs_base = {base:#x}"),
        }
    }
}

/// Two requirements on one register that cannot both hold (`bt [rax], rax` wants RAX to be an
/// address and a small bit offset): the generator draws another instruction.
pub(super) struct Conflict;

/// What the solver decided for one instruction.
#[derive(Default)]
pub(super) struct Solution {
    pub constraints: Vec<Constraint>,
    /// Addresses of the instruction's memory operands (two for `movs` / `cmps`).
    pub targets: Vec<u64>,
}

impl Solution {
    fn gpr(&mut self, register: Register, mask: u64, value: u64) -> Result<(), Conflict> {
        let reg = register.full_register().number();
        let value = value & mask;
        for c in &mut self.constraints {
            if let Constraint::Gpr { reg: r, mask: m, value: v } = c
                && *r == reg
            {
                if (*v ^ value) & *m & mask != 0 {
                    return Err(Conflict);
                }
                *m |= mask;
                *v |= value;
                return Ok(());
            }
        }
        self.constraints.push(Constraint::Gpr { reg, mask, value });
        Ok(())
    }
}

/// The base of FS or GS for an access that must hit `target` when the effective address may be
/// anything: small and page aligned half the time, otherwise anywhere in the user range.
fn free_segment_base(rng: &mut Rng) -> u64 {
    if rng.bool() { rng.below(256) << 12 } else { rng.below(USER_MAX >> 1) }
}

fn segment_constraint(segment: Register, base: u64) -> Option<Constraint> {
    match segment {
        Register::FS => Some(Constraint::FsBase(base)),
        Register::GS => Some(Constraint::GsBase(base)),
        _ => None,
    }
}

fn is_addr32(ins: &Instruction) -> bool {
    let (base, index) = (ins.memory_base(), ins.memory_index());
    base.is_gpr32()
        || base == Register::EIP
        || index.is_gpr32()
        || (base == Register::None && index == Register::None && ins.memory_displ_size() == 4)
}

fn vsib_lane_bits(code: Code) -> u32 {
    use iced_x86::OpCodeOperandKind as K;
    let wide = code.op_code().op_kinds().iter().any(|k| matches!(k, K::mem_vsib64x | K::mem_vsib64y));
    if wide { 64 } else { 32 }
}

/// Constraints for an explicit `[base + index*scale + disp]` operand.
fn solve_explicit(
    ins: &Instruction,
    layout: &Layout,
    rng: &mut Rng,
    out: &mut Solution,
) -> Result<(), Conflict> {
    let size = ins.memory_size().size();
    let (base, index) = (ins.memory_base(), ins.memory_index());
    let disp = ins.memory_displacement64();
    let scale = u64::from(ins.memory_index_scale());
    let addr32 = is_addr32(ins);
    let width_mask = if addr32 { u64::from(u32::MAX) } else { u64::MAX };
    let segment = ins.segment_prefix();
    let has_base_override = matches!(segment, Register::FS | Register::GS);
    let mut target = pick_target(rng, layout, size);

    if base.is_ip() || (base == Register::None && index == Register::None) {
        // The address is in the instruction (for RIP-relative forms iced reports the absolute
        // target). Only a segment base can move it.
        if has_base_override {
            out.constraints.extend(segment_constraint(segment, target.wrapping_sub(disp & width_mask)));
        } else {
            target = disp & width_mask;
        }
        out.targets.push(target);
        return Ok(());
    }

    if ins.is_stack_instruction() && base.full_register() == Register::RSP {
        // push / pop / call through an RSP-based operand: RSP is also where the instruction
        // pushes or pops, so RSP itself must point into mapped memory and the operand must be
        // near it.
        if has_base_override || addr32 || (disp as i64).unsigned_abs() > 1024 {
            return Err(Conflict);
        }
        let rsp = pick_target(rng, layout, 8);
        let index_value = if index == Register::None { 0 } else { rng.range_i64(-32, 31) as u64 };
        if index != Register::None {
            out.gpr(index, u64::MAX, index_value)?;
        }
        out.gpr(base, u64::MAX, rsp)?;
        out.targets.push(rsp.wrapping_add(disp).wrapping_add(index_value.wrapping_mul(scale)));
        return Ok(());
    }

    // The segment base, then the effective address the registers must produce.
    let segment_base = match (has_base_override, addr32) {
        (false, _) => 0,
        // A 32-bit effective address cannot be negative: the base must not exceed the target.
        (true, true) => rng.below(target + 1),
        (true, false) => free_segment_base(rng),
    };
    out.constraints.extend(segment_constraint(segment, segment_base));
    let ea = target.wrapping_sub(segment_base);
    let rest = ea.wrapping_sub(disp);

    if index.is_vector_register() {
        // Every lane is a small element offset from a centre. With a base register the centre
        // is zero and the base holds the address; without one the lanes hold it themselves,
        // which only works if it fits a lane.
        let lane_bits = vsib_lane_bits(ins.code());
        let centre = if base == Register::None { (rest as i64).div_euclid(scale as i64) } else { 0 };
        let reach = (1024 / scale) as i64;
        if lane_bits == 32
            && (i32::try_from(centre - reach).is_err() || i32::try_from(centre + reach).is_err())
        {
            return Err(Conflict);
        }
        let lane_mask = if lane_bits == 32 { u128::from(u32::MAX) } else { u128::from(u64::MAX) };
        let lanes = |rng: &mut Rng| {
            (0..128 / lane_bits).fold(0u128, |v, i| {
                let lane = centre + rng.range_i64(-reach, reach - 1);
                v | (lane as u128 & lane_mask) << (lane_bits * i)
            })
        };
        let reg = index.number();
        out.constraints.push(Constraint::Xmm { reg, value: lanes(rng) });
        if index.is_ymm() {
            out.constraints.push(Constraint::YmmHi { reg, value: lanes(rng) });
        }
        if base != Register::None {
            out.gpr(base, width_mask, rest)?;
        }
        out.targets.push(target);
        return Ok(());
    }

    if index == Register::AL {
        // xlat: [rbx + zero-extended al]; AL stays free, the table is 256 bytes from the target.
        out.gpr(base, width_mask, rest)?;
    } else if index == Register::None {
        out.gpr(base, width_mask, rest)?;
    } else if base == Register::None || base == index {
        // One register, multiplied by `factor`: the address minus the displacement must be a
        // multiple of it. Look for such a target a few alignment steps up (keeps an aligned
        // operand aligned); failing that, move the target down by the remainder.
        let factor = if base == Register::None { scale } else { scale + 1 };
        let step = 1u64 << target.trailing_zeros().min(6);
        let exact = (0..factor)
            .map(|k| k * step)
            .find(|&up| (rest.wrapping_add(up) & width_mask).is_multiple_of(factor));
        let adjust = exact.unwrap_or_else(|| ((rest & width_mask) % factor).wrapping_neg());
        target = target.wrapping_add(adjust);
        out.gpr(index, width_mask, (rest.wrapping_add(adjust) & width_mask) / factor)?;
    } else {
        // Any index value works: the base compensates (address arithmetic wraps).
        let index_value = gpr_value(rng);
        out.gpr(index, width_mask, index_value)?;
        out.gpr(base, width_mask, rest.wrapping_sub(index_value.wrapping_mul(scale)))?;
    }
    out.targets.push(target);
    Ok(())
}

/// Constraints for the implicit pointer operands of string instructions and `maskmov*`.
fn solve_implicit(kind: OpKind, layout: &Layout, rng: &mut Rng, out: &mut Solution) -> Result<(), Conflict> {
    let (register, mask) = match kind {
        OpKind::MemorySegRSI => (Register::RSI, u64::MAX),
        OpKind::MemorySegESI => (Register::RSI, u64::from(u32::MAX)),
        OpKind::MemoryESRDI | OpKind::MemorySegRDI => (Register::RDI, u64::MAX),
        OpKind::MemoryESEDI | OpKind::MemorySegEDI => (Register::RDI, u64::from(u32::MAX)),
        _ => return Ok(()),
    };
    let target = pick_target(rng, layout, 8);
    out.targets.push(target);
    out.gpr(register, mask, target)
}

/// All constraints of one decoded instruction, or a conflict.
pub(super) fn solve(ins: &Instruction, layout: &Layout, rng: &mut Rng) -> Result<Solution, Conflict> {
    let mut out = Solution::default();
    let mut addr32 = false;
    for op in 0..ins.op_count() {
        match ins.op_kind(op) {
            OpKind::Memory => {
                addr32 = is_addr32(ins);
                solve_explicit(ins, layout, rng, &mut out)?;
            }
            kind => {
                addr32 |= matches!(kind, OpKind::MemorySegESI | OpKind::MemoryESEDI | OpKind::MemorySegEDI);
                solve_implicit(kind, layout, rng, &mut out)?;
            }
        }
    }

    match ins.mnemonic() {
        // With a register bit offset and a memory operand, bt* address the whole bit string:
        // byte `offset >> 3` (signed) from the operand. Keep the offset within ±2^15 bits.
        Mnemonic::Bt | Mnemonic::Bts | Mnemonic::Btr | Mnemonic::Btc
            if ins.op0_kind() == OpKind::Memory && ins.op1_kind() == OpKind::Register =>
        {
            let offset = ins.op1_register();
            let bits = offset.size() as u32 * 8;
            if bits > 16 {
                let width = if bits == 32 { u64::from(u32::MAX) } else { u64::MAX };
                let mask = width & !0x7FFF;
                out.gpr(offset, mask, if rng.bool() { mask } else { 0 })?;
            }
        }
        // The frame pointer is dereferenced: enter (nesting levels) reads below it, leave pops
        // through it.
        Mnemonic::Enter | Mnemonic::Leave => {
            let frame = pick_target(rng, layout, 8) & !7;
            out.gpr(Register::RBP, u64::MAX, frame)?;
        }
        // AMD `clzero` zeroes the 64-byte cache line addressed by rAX (or eAX with 0x67).
        Mnemonic::Clzero => {
            let mask = if ins.op0_register() == Register::EAX { u64::from(u32::MAX) } else { u64::MAX };
            let target = pick_target(rng, layout, 64) & !63;
            out.targets.push(target);
            out.gpr(Register::RAX, mask, target)?;
        }
        // `movdir64b dst_reg, [src]` writes 64 bytes to the 64-byte-aligned address in op0.
        Mnemonic::Movdir64b => {
            let dst = ins.op0_register();
            let mask = if dst.size() == 4 { u64::from(u32::MAX) } else { u64::MAX };
            let target = pick_target(rng, layout, 64) & !63;
            out.targets.push(target);
            out.gpr(dst, mask, target)?;
        }
        _ => {}
    }
    if ins.has_rep_prefix() || ins.has_repne_prefix() {
        // At most 15 iterations: with the widest element that is 120 bytes from the pointers.
        let width = if addr32 { u64::from(u32::MAX) } else { u64::MAX };
        out.gpr(Register::RCX, width & !0xF, 0)?;
    }
    Ok(out)
}
