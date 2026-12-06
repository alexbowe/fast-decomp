//! AArch64 jump-table prover for `fd-discover`.
//!
//! Handles the standard clang/LLVM and GCC AArch64 switch idioms:
//! - Compact relative offset tables (`adrp+add` table, `adr` base, `ldrb`/`ldrh`/`ldrsb`/`ldrsh`/`ldrsw`
//!   + `add base, offset, lsl #2` + `br`),
//! - Signed 32-bit table-relative offsets (`ldrsw tmp, [tbl, idx, lsl #2]; add tmp, tbl, tmp; br tmp`),
//! - Absolute 64-bit pointer tables (`ldr tmp, [tbl, idx, lsl #3]; br tmp`),
//! - Constant indirect jump (`adrp + ldr + br` from read-only memory).

use fd_arm64::decode::{self, AddrMode, Cond, Extend, Op, Shift};
use fd_core::{EntryEncoding, Va};
use fd_image::{Bytes, Image};

use crate::isa::{ChainBlock, ChainExit, JumpProof, RegFact, TableProof, TargetCheck};

const MAX_TABLE_ENTRIES: usize = 4096;

#[derive(Clone, Copy, Debug)]
enum Val {
    Unknown,
    Const(u64),
    /// Original register `reg` (0..31), possibly zero-extended / shifted.
    Reg {
        reg: u8,
        /// Proven strict upper bound on value (`val < bound`), if any.
        bound: Option<u64>,
    },
    /// Value loaded from a constant table `[table_va + idx * elem_bytes]`.
    Load {
        table_va: u64,
        load_va: u64,
        elem_bytes: u8,
        signed: bool,
        idx_reg: u8,
        idx_bound: Option<u64>,
    },
    /// Shifted/extended load (`load << shift`).
    ShiftedLoad {
        table_va: u64,
        load_va: u64,
        elem_bytes: u8,
        signed: bool,
        shift: u8,
        idx_reg: u8,
        idx_bound: Option<u64>,
    },
    /// Computed target `base + (extend(entry) << shift)`.
    Target {
        base: u64,
        table_va: u64,
        load_va: u64,
        elem_bytes: u8,
        signed: bool,
        shift: u8,
        idx_reg: u8,
        idx_bound: Option<u64>,
    },
}

#[derive(Clone, Copy, Debug)]
enum CmpState {
    None,
    /// `CMP reg, #imm` (`SUBS ZR, reg, #imm`).
    RegImm {
        reg: u8,
        imm: u64,
    },
}

pub(crate) fn resolve<'a>(
    image: &Image,
    code: &dyn Fn(u32, u32) -> Option<(&'a [u8], u64)>,
    chain: &[ChainBlock],
    facts: &dyn Fn(u8) -> RegFact,
    check: &mut dyn TargetCheck,
) -> JumpProof {
    let mut regs = [Val::Unknown; 31];
    for r in 0..31u8 {
        regs[r as usize] = match facts(r) {
            RegFact::Unknown => Val::Reg { reg: r, bound: None },
            RegFact::Zext(bits) if bits < 64 => Val::Reg { reg: r, bound: Some(1u64 << bits) },
            RegFact::Zext(_) => Val::Reg { reg: r, bound: None },
            RegFact::Const(c) => Val::Const(c),
        };
    }

    let mut cmp = CmpState::None;
    let mut jump_reg: Option<u8> = None;

    for (bi, blk) in chain.iter().enumerate() {
        let Some((bytes, base_va)) = code(blk.start, blk.end) else {
            return unresolved(false, 0, false, false);
        };
        let mut pos = 0usize;
        while pos + 4 <= bytes.len() {
            let va = base_va.wrapping_add(pos as u64);
            let w = u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
            let ins = decode::decode(w, va);
            pos += 4;
            let is_last = bi + 1 == chain.len() && pos >= bytes.len();

            if is_last && matches!(ins.op, Op::Br | Op::Bra) {
                if (ins.rn as usize) < 31 {
                    jump_reg = Some(ins.rn);
                }
                break;
            }

            // Track conditional branch bound tightening at block ends.
            if ins.op == Op::BCond && pos >= bytes.len() {
                if let CmpState::RegImm { reg, imm } = cmp {
                    let taken = blk.exit == ChainExit::Taken;
                    let bound = match (ins.cond(), taken) {
                        // `cmp r, #N; b.hi default` -> not-taken means `r <= N` => `< N + 1`
                        (Cond::Hi, false) | (Cond::Ls, true) => imm.checked_add(1),
                        // `cmp r, #N; b.hs default` -> not-taken means `r < N`
                        (Cond::Cs, false) | (Cond::Cc, true) => Some(imm),
                        _ => None,
                    };
                    if let Some(b) = bound {
                        tighten_bound(&mut regs, reg, b);
                    }
                }
                continue;
            }

            step_sym(image, &mut regs, &mut cmp, ins, va);
        }
    }

    let Some(jr) = jump_reg else {
        return unresolved(false, 0, false, false);
    };

    match regs[jr as usize] {
        Val::Const(target) => JumpProof::Constant(target),
        Val::Target { base, table_va, load_va, elem_bytes, signed, shift, idx_reg, idx_bound } => {
            let entry = EntryEncoding { size: elem_bytes, signed, shift, base: Va(base) };
            build_table(image, table_va, load_va, entry, idx_reg, idx_bound, check)
        }
        Val::Load { table_va, load_va, elem_bytes: 8, signed: false, idx_reg, idx_bound } => {
            let entry = EntryEncoding::absolute(8);
            build_table(image, table_va, load_va, entry, idx_reg, idx_bound, check)
        }
        Val::Reg { reg, .. } => unresolved(false, reg_mask(reg), false, true),
        _ => unresolved(false, 0, true, true),
    }
}

fn step_sym(image: &Image, regs: &mut [Val; 31], cmp: &mut CmpState, ins: decode::Inst, va: u64) {
    let rd = ins.rd as usize;
    let rn = ins.rn as usize;
    let rm = ins.rm as usize;

    // Record `CMP Rn, #imm` (`SUBS ZR, Rn, #imm`).
    if ins.op == Op::SubImm && ins.sets_flags() && ins.rd == 31 && !ins.rd_is_sp() {
        if rn < 31 {
            *cmp = CmpState::RegImm { reg: ins.rn, imm: ins.imm as u64 };
        } else {
            *cmp = CmpState::None;
        }
        return;
    }
    if ins.sets_flags() {
        *cmp = CmpState::None;
    }

    match ins.op {
        Op::Adrp | Op::Adr => {
            if rd < 31 {
                regs[rd] = Val::Const(ins.imm as u64);
            }
        }
        Op::Movz => {
            if rd < 31 {
                regs[rd] = Val::Const((ins.imm as u64) << ins.aux);
            }
        }
        Op::Movn => {
            if rd < 31 {
                let mut v = !((ins.imm as u64) << ins.aux);
                if !ins.is_64() {
                    v &= 0xffff_ffff;
                }
                regs[rd] = Val::Const(v);
            }
        }
        Op::AddImm if rd < 31 => {
            let val = if rn < 31 {
                match regs[rn] {
                    Val::Const(c) => Val::Const(c.wrapping_add(ins.imm as u64)),
                    _ => Val::Reg { reg: ins.rd, bound: None },
                }
            } else {
                Val::Unknown
            };
            regs[rd] = val;
        }
        Op::SubImm if rd < 31 => {
            let val = if rn < 31 {
                match regs[rn] {
                    Val::Const(c) => Val::Const(c.wrapping_sub(ins.imm as u64)),
                    _ => Val::Reg { reg: ins.rd, bound: None },
                }
            } else {
                Val::Unknown
            };
            regs[rd] = val;
        }
        Op::OrrShift if ins.rn == 31 && ins.shift().1 == 0 => {
            if rd < 31 {
                regs[rd] = if rm < 31 { regs[rm] } else { Val::Const(0) };
            }
        }
        Op::AndImm if rd < 31 => {
            let mask = ins.imm as u64;
            let bound = mask.checked_add(1).filter(|&b| b > 0 && b <= MAX_TABLE_ENTRIES as u64);
            let src_reg = match if rn < 31 { regs[rn] } else { Val::Unknown } {
                Val::Reg { reg, .. } => reg,
                _ => ins.rd,
            };
            regs[rd] = Val::Reg { reg: src_reg, bound };
        }
        Op::Ubfm => {
            let (immr, imms) = ins.bitfield();
            let src = if rn < 31 { regs[rn] } else { Val::Unknown };
            let val = if imms < immr {
                // LSL #lsb
                let lsb = (ins.gpr_bits() - immr) as u8;
                match src {
                    Val::Load { table_va, load_va, elem_bytes, signed, idx_reg, idx_bound } => {
                        Val::ShiftedLoad {
                            table_va,
                            load_va,
                            elem_bytes,
                            signed,
                            shift: lsb,
                            idx_reg,
                            idx_bound,
                        }
                    }
                    _ => Val::Reg { reg: ins.rd, bound: None },
                }
            } else if immr == 0 {
                // UXTB / UXTH / UBFX #0, #width
                let width = imms + 1;
                let mask_bound = if width < 64 { Some(1u64 << width) } else { None };
                match src {
                    Val::Reg { reg, bound } => {
                        let b = min_opt(bound, mask_bound);
                        Val::Reg { reg, bound: b }
                    }
                    _ => Val::Reg { reg: ins.rd, bound: mask_bound },
                }
            } else {
                Val::Reg { reg: ins.rd, bound: None }
            };
            if rd < 31 {
                regs[rd] = val;
            }
        }
        Op::Sbfm => {
            let (immr, imms) = ins.bitfield();
            let src = if rn < 31 { regs[rn] } else { Val::Unknown };
            let val = if imms < immr {
                // SBFIZ / LSL
                let lsb = (ins.gpr_bits() - immr) as u8;
                match src {
                    Val::Load { table_va, load_va, elem_bytes, signed, idx_reg, idx_bound } => {
                        Val::ShiftedLoad {
                            table_va,
                            load_va,
                            elem_bytes,
                            signed,
                            shift: lsb,
                            idx_reg,
                            idx_bound,
                        }
                    }
                    _ => Val::Reg { reg: ins.rd, bound: None },
                }
            } else if immr == 0 {
                // SXTB / SXTH / SXTW of a loaded table entry
                match src {
                    Val::Load { table_va, load_va, elem_bytes, idx_reg, idx_bound, .. } => {
                        Val::Load { table_va, load_va, elem_bytes, signed: true, idx_reg, idx_bound }
                    }
                    _ => Val::Reg { reg: ins.rd, bound: None },
                }
            } else {
                Val::Reg { reg: ins.rd, bound: None }
            };
            if rd < 31 {
                regs[rd] = val;
            }
        }
        Op::Ldr | Op::Ldrs => {
            let elem_bytes = ins.mem_size() as u8;
            let signed = ins.op == Op::Ldrs;
            let load_bound = if !signed && elem_bytes == 1 { Some(256u64) } else { None };
            let val = match ins.addr_mode() {
                AddrMode::Offset => {
                    // Constant load from read-only memory (`ldr xN, [xBase, #off]`).
                    if rn < 31
                        && elem_bytes == 8
                        && let Val::Const(base) = regs[rn]
                    {
                        let addr = base.wrapping_add(ins.imm as u64);
                        read_ro_u64(image, addr).map_or(Val::Reg { reg: ins.rd, bound: None }, Val::Const)
                    } else {
                        Val::Reg { reg: ins.rd, bound: load_bound }
                    }
                }
                AddrMode::RegOffset => {
                    // Table load: `ldr* Rd, [Xbase, Xidx, extend #shift]`
                    let (_, shift) = ins.mem_extend();
                    let expected_shift = elem_bytes.trailing_zeros();
                    if rn < 31
                        && rm < 31
                        && (shift == 0 || shift == expected_shift)
                        && let Val::Const(table_va) = regs[rn]
                    {
                        let (idx_reg, idx_bound) = match regs[rm] {
                            Val::Reg { reg, bound } => (reg, bound),
                            _ => (ins.rm, None),
                        };
                        Val::Load { table_va, load_va: va, elem_bytes, signed, idx_reg, idx_bound }
                    } else {
                        Val::Reg { reg: ins.rd, bound: load_bound }
                    }
                }
                _ => Val::Reg { reg: ins.rd, bound: load_bound },
            };
            if rd < 31 {
                regs[rd] = val;
            }
        }
        Op::Csel => {
            // Spectre-v1 index clamp emitted by Apple clang on arm64e:
            //   cmp x16, #N
            //   csel x16, x16, xzr, ls   (x16 <= N ? x16 : 0)
            //   csel x16, xzr, x16, hi   (x16 >  N ? 0 : x16)
            if rd < 31 {
                let mut bound = None;
                let mut origin = ins.rd;
                if let CmpState::RegImm { reg, imm } = *cmp {
                    let cond = ins.cond();
                    let rn_is_zero = ins.rn == 31 || matches!(regs[rn], Val::Const(c) if c <= imm);
                    let rm_is_zero = ins.rm == 31 || matches!(regs[rm], Val::Const(c) if c <= imm);
                    if (cond == Cond::Ls && ins.rn == reg && rm_is_zero)
                        || (cond == Cond::Hi && ins.rm == reg && rn_is_zero)
                    {
                        bound = imm.checked_add(1);
                        origin = reg;
                    } else if (cond == Cond::Cc && ins.rn == reg && rm_is_zero)
                        || (cond == Cond::Cs && ins.rm == reg && rn_is_zero)
                    {
                        bound = Some(imm);
                        origin = reg;
                    }
                }
                if bound.is_some() {
                    let prev = if (origin as usize) < 31 {
                        match regs[origin as usize] {
                            Val::Reg { bound: b, .. } => b,
                            _ => None,
                        }
                    } else {
                        None
                    };
                    regs[rd] = Val::Reg { reg: origin, bound: min_opt(prev, bound) };
                } else {
                    regs[rd] = Val::Reg { reg: ins.rd, bound: None };
                }
            }
        }
        Op::LdrLit if ins.mem_size() == 8 => {
            if rd < 31 {
                regs[rd] = read_ro_u64(image, ins.imm as u64).map_or(Val::Unknown, Val::Const);
            }
        }
        Op::AddShift | Op::AddExt => {
            let (shift, ext_signed) = if ins.op == Op::AddShift {
                let (sh, amt) = ins.shift();
                if sh == Shift::Lsl { (amt as u8, false) } else { (255, false) }
            } else {
                let (ext, lsl) = ins.extend();
                let s = matches!(ext, Extend::Sxtb | Extend::Sxth | Extend::Sxtw | Extend::Sxtx);
                (lsl as u8, s)
            };
            let a = if rn < 31 { regs[rn] } else { Val::Unknown };
            let b = if rm < 31 { regs[rm] } else { Val::Unknown };
            let val = if shift <= 4 {
                match (a, b) {
                    (
                        Val::Const(base),
                        Val::Load { table_va, load_va, elem_bytes, signed, idx_reg, idx_bound },
                    ) => Val::Target {
                        base,
                        table_va,
                        load_va,
                        elem_bytes,
                        signed: signed || ext_signed,
                        shift,
                        idx_reg,
                        idx_bound,
                    },
                    (
                        Val::Const(base),
                        Val::ShiftedLoad {
                            table_va,
                            load_va,
                            elem_bytes,
                            signed,
                            shift: s0,
                            idx_reg,
                            idx_bound,
                        },
                    ) if shift == 0 => Val::Target {
                        base,
                        table_va,
                        load_va,
                        elem_bytes,
                        signed,
                        shift: s0,
                        idx_reg,
                        idx_bound,
                    },
                    (
                        Val::Load { table_va, load_va, elem_bytes, signed, idx_reg, idx_bound },
                        Val::Const(base),
                    ) if shift == 0 => Val::Target {
                        base,
                        table_va,
                        load_va,
                        elem_bytes,
                        signed,
                        shift: 0,
                        idx_reg,
                        idx_bound,
                    },
                    (
                        Val::ShiftedLoad {
                            table_va,
                            load_va,
                            elem_bytes,
                            signed,
                            shift: s0,
                            idx_reg,
                            idx_bound,
                        },
                        Val::Const(base),
                    ) if shift == 0 => Val::Target {
                        base,
                        table_va,
                        load_va,
                        elem_bytes,
                        signed,
                        shift: s0,
                        idx_reg,
                        idx_bound,
                    },
                    _ => Val::Unknown,
                }
            } else {
                Val::Unknown
            };
            if rd < 31 {
                regs[rd] = val;
            }
        }
        Op::Bl | Op::Blr | Op::Blra => {
            regs[..19].fill(Val::Unknown);
            *cmp = CmpState::None;
        }
        Op::Ldp | Op::Ldpsw | Op::Ldxp => {
            if rd < 31 {
                regs[rd] = Val::Unknown;
            }
            if (ins.ra as usize) < 31 {
                regs[ins.ra as usize] = Val::Unknown;
            }
        }
        Op::Nop
        | Op::Yield
        | Op::Dmb
        | Op::Dsb
        | Op::Isb
        | Op::Prfm
        | Op::PacLr
        | Op::Pac1716
        | Op::Str
        | Op::Stp
        | Op::StrVec
        | Op::StpVec
        | Op::LdrVec
        | Op::LdpVec
        | Op::LdrVecLit
        | Op::Fcmp
        | Op::FcmpZero
        | Op::Cbz
        | Op::Cbnz
        | Op::Tbz
        | Op::Tbnz
        | Op::BCond
        | Op::B => {}
        _ => {
            if rd < 31 {
                regs[rd] = Val::Reg { reg: ins.rd, bound: None };
            }
        }
    }
}

fn build_table(
    image: &Image,
    table_va: u64,
    load_va: u64,
    entry: EntryEncoding,
    idx_reg: u8,
    idx_bound: Option<u64>,
    check: &mut dyn TargetCheck,
) -> JumpProof {
    let stride = u64::from(entry.size);
    if stride == 0 {
        return unresolved(true, reg_mask(idx_reg), false, false);
    }

    let proven = idx_bound.filter(|&b| b >= 2 && b <= MAX_TABLE_ENTRIES as u64);
    let (limit, truncated) = match proven {
        Some(n) => (n as usize, false),
        None => {
            if !check.unproven_tables() {
                return unresolved(true, reg_mask(idx_reg), false, false);
            }
            let cap = check
                .next_table(table_va)
                .and_then(|next| next.checked_sub(table_va))
                .map(|bytes| (bytes / stride) as usize)
                .unwrap_or(MAX_TABLE_ENTRIES)
                .min(MAX_TABLE_ENTRIES);
            (cap, true)
        }
    };

    let mut targets = Vec::new();
    for i in 0..limit {
        let addr = table_va.wrapping_add(i as u64 * stride);
        let Some(raw) = read_entry(image, addr, entry.size) else { break };
        let target = entry.decode(raw).0;
        if !check.plausible_target(target, truncated) {
            if !truncated {
                return unresolved(true, reg_mask(idx_reg), false, false);
            }
            break;
        }
        targets.push(target);
    }

    if targets.len() < 2 {
        return unresolved(true, reg_mask(idx_reg), false, false);
    }

    let byte_len = targets.len() as u64 * stride;
    JumpProof::Table(TableProof {
        table_va,
        entry,
        load_va,
        targets,
        truncated,
        extent: [(table_va, byte_len), (0, 0)],
        needs: if truncated { reg_mask(idx_reg) } else { 0 },
    })
}

fn read_entry(image: &Image, va: u64, size: u8) -> Option<u64> {
    if image.mapping_at(va)?.perm.writable() {
        return None;
    }
    if size == 8 {
        return image.read_pointer(va);
    }
    let Bytes::Mapped(bytes) = image.bytes_at(va, u64::from(size)) else { return None };
    Some(match size {
        1 => u64::from(bytes[0]),
        2 => u64::from(u16::from_le_bytes([bytes[0], bytes[1]])),
        4 => u64::from(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])),
        _ => return None,
    })
}

fn read_ro_u64(image: &Image, va: u64) -> Option<u64> {
    read_entry(image, va, 8)
}

fn tighten_bound(regs: &mut [Val; 31], reg: u8, bound: u64) {
    if (reg as usize) >= 31 {
        return;
    }
    if matches!(regs[reg as usize], Val::Unknown) {
        regs[reg as usize] = Val::Reg { reg, bound: Some(bound) };
        return;
    }
    let target_origin = match regs[reg as usize] {
        Val::Reg { reg: orig, .. } => orig,
        _ => reg,
    };
    for v in regs.iter_mut() {
        if let Val::Reg { reg: orig, bound: cur } = v
            && (*orig == target_origin || *orig == reg)
        {
            *cur = min_opt(*cur, Some(bound));
        }
    }
}

fn min_opt(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

fn reg_mask(reg: u8) -> u32 {
    if reg < 31 { 1u32 << reg } else { 0 }
}

fn unresolved(table_like: bool, needs: u32, settled: bool, pointer: bool) -> JumpProof {
    JumpProof::Unresolved { table_like, needs, settled, pointer }
}
