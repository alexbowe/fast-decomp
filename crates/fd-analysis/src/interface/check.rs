//! A direct structural check of a summary against the function's IR, independent of how the
//! summary was computed (INTERFACE.md section 6): what the IR plainly reads must be in `reads`,
//! and a register an exit plainly changes must not be called preserved.

use fd_ir::{AbiDesc, Function, Inst, Op, RegClass, RegSet, UndefReason};

use super::reads::tail_callee_sets;
use super::{InterfaceContext, Summary};
use crate::stack::FrameInfo;

/// Checks `summary` against `func` as the interface stage sees it before it narrows the `Return`
/// snapshots (see `InterfaceContext::verify`). Returns the first violation.
pub fn check_summary(
    func: &Function,
    abi: &AbiDesc,
    ctx: &InterfaceContext,
    frame: &FrameInfo,
    summary: &Summary,
) -> Result<(), String> {
    if !summary.known {
        return Ok(());
    }
    let flag = |reg| func.isa().reg(reg).is_some_and(|d| d.class == RegClass::Flag);
    let name = |reg| func.isa().reg(reg).map_or("?", |d| d.name);
    let tracked = abi.call_clobbers.union(abi.callee_saved);
    let preserved = summary.preserved(tracked);
    // Result registers: a value at a return is a result, never a clobber. (Other volatile
    // registers are clobbered whatever they hold: premise P1, as for any callee.)
    let results = super::exits::unknown_sets(abi, ctx).0;
    let mut has_ijump = false;
    // Per entry register value not in `reads` that something uses: the first instruction that
    // reads some of its bits (`first_read_of_bits`).
    let mut bit_copies: Vec<(Inst, Option<Inst>)> = Vec::new();
    let mut masks: Vec<u128> = Vec::new();
    for block in func.blocks() {
        for inst in func.block_insts(block) {
            let op = func.op(inst);
            let args = func.args(inst);
            let site_regs = if op.has_site() { func.site_reads(func.inst(inst).site()) } else { &[] };
            let head = args.len() - site_regs.len();
            // What the code an exit leads to may read: a tail callee its reads (a callee
            // without a summary: everything, `opaque_summary`), an unresolved jump's
            // continuation every register its snapshot lists. For a tail call, a snapshot slot
            // the callee neither reads nor passes back to the caller (because the callee
            // clobbers it or does not return) is unobserved.
            let (continuation_reads, tail_live_out) = match op {
                Op::TailCall => {
                    let (r, p, returns) = tail_callee_sets(func, abi, ctx, inst);
                    (r, if returns { p } else { RegSet::EMPTY })
                }
                Op::IndirectJump => (RegSet::from_regs(site_regs), RegSet::EMPTY),
                _ => (RegSet::EMPTY, RegSet::EMPTY),
            };
            for (i, &arg) in args.iter().enumerate() {
                let data = func.inst(arg);
                if data.op != Op::EntryReg || data.reg() == abi.sp || flag(data.reg()) {
                    continue;
                }
                let slot = i.checked_sub(head).and_then(|k| site_regs.get(k)).copied();
                if let Some(reg) = slot
                    && continuation_reads.contains(reg)
                {
                    if !summary.reads.contains(data.reg()) {
                        return Err(format!(
                            "{} hands entry {} to code that may read {} (at {}) but the summary does not read it",
                            op.name(),
                            name(data.reg()),
                            name(reg),
                            func.inst_va(inst)
                        ));
                    }
                    continue;
                }
                if op == Op::TailCall
                    && let Some(reg) = slot
                    && !tail_live_out.contains(reg)
                {
                    continue;
                }
                // A register's own entry value at a position of the callee's list it does not
                // read (lifted for the text): no read (`interface::unread_entry`).
                if slot == Some(data.reg()) && super::unread_entry(ctx.callees, abi, func, inst, data.reg()) {
                    continue;
                }
                // An exit passing a register's own entry value on is the preservation question.
                if matches!(op, Op::Return | Op::TailCall) && slot == Some(data.reg()) {
                    continue;
                }
                // The base of a partial register write: whether its remaining bits are used is a
                // bit-level question the marking answers and this check does not.
                if op == Op::Insert && i == 0 {
                    continue;
                }
                if !summary.reads.contains(data.reg()) {
                    // Copied (a byte of it kept in `rbx`) and then overwritten before any
                    // other use, the entry value is not read.
                    let read = match bit_copies.iter().find(|(entry, _)| *entry == arg) {
                        Some(&(_, read)) => read,
                        None => {
                            let read = first_read_of_bits(func, arg, &mut masks);
                            bit_copies.push((arg, read));
                            read
                        }
                    };
                    let Some(at) = read else { continue };
                    return Err(format!(
                        "{} reads entry {} (at {}) but the summary does not",
                        func.op(at).name(),
                        name(data.reg()),
                        func.inst_va(at)
                    ));
                }
            }
            match op {
                Op::IndirectJump => has_ijump = true,
                Op::Return => {
                    let exit_frame = frame.exits.iter().find(|e| e.inst == inst);
                    let stack_preserved = exit_frame.map_or(RegSet::EMPTY, |e| e.preserved);
                    // Premises P1 and P8(b), not a proof: a reload from the register's own
                    // saved-register slot (the stack stage's `ExitFrame::restored`).
                    let stack_restored = exit_frame.map_or(RegSet::EMPTY, |e| e.restored);
                    for reg in preserved.iter() {
                        if stack_preserved.contains(reg) || stack_restored.contains(reg) {
                            continue;
                        }
                        let Some(i) = site_regs.iter().position(|&r| r == reg) else {
                            let unwritten = ctx.written.is_some_and(|w| !w.contains(reg));
                            if !abi.callee_saved.contains(reg) && !flag(reg) && !unwritten {
                                return Err(format!(
                                    "{} called preserved but not visible at the return at {}",
                                    name(reg),
                                    func.inst_va(inst)
                                ));
                            }
                            continue;
                        };
                        let value = func.inst(args[head + i]);
                        let plainly_other = match value.op {
                            Op::EntryReg => value.reg() != reg,
                            Op::Param => false,
                            _ => true,
                        };
                        if plainly_other {
                            return Err(format!(
                                "{} called preserved but changed at the return at {}",
                                name(reg),
                                func.inst_va(inst)
                            ));
                        }
                    }
                    for (i, &reg) in site_regs.iter().enumerate() {
                        let value = func.inst(args[head + i]);
                        let meaningful = !matches!(value.op, Op::EntryReg | Op::Param | Op::Undef)
                            || (value.op == Op::Undef && value.undef_reason() != UndefReason::Clobber)
                            || (value.op == Op::EntryReg && value.reg() != reg);
                        if reg != abi.sp
                            && meaningful
                            && summary.clobbers.contains(reg)
                            && results.contains(reg)
                        {
                            return Err(format!(
                                "{} called clobbered but returned with a value at {}",
                                name(reg),
                                func.inst_va(inst)
                            ));
                        }
                    }
                }
                Op::TailCall => {
                    // The stack stage removed the callee-saved registers that hold their entry
                    // value here from the snapshot: the tail callee still gets them.
                    let unchanged =
                        frame.exits.iter().find(|e| e.inst == inst).map_or(RegSet::EMPTY, |e| e.preserved);
                    if let Some(reg) =
                        unchanged.intersection(continuation_reads).difference(summary.reads).iter().next()
                    {
                        return Err(format!(
                            "tailcall hands entry {} on unchanged to code that may read it (at {}) but the summary does not read it",
                            name(reg),
                            func.inst_va(inst)
                        ));
                    }
                    let (_, callee_preserves, returns) = tail_callee_sets(func, abi, ctx, inst);
                    if let Some(reg) =
                        preserved.difference(callee_preserves).iter().next().filter(|_| returns)
                    {
                        return Err(format!(
                            "{} called preserved but the tail callee at {} changes it",
                            name(reg),
                            func.inst_va(inst)
                        ));
                    }
                }
                _ => {}
            }
        }
    }
    if has_ijump && let Some(reg) = preserved.intersection(abi.call_clobbers).iter().next() {
        return Err(format!("{} called preserved in a function with an unresolved jump", name(reg)));
    }
    Ok(())
}

/// The first instruction that reads bits of `entry` (an `EntryReg`), following its bits through
/// the operations that only move them: truncations, extensions, extracts, the base and the value
/// of an insert (which overwrites the base's bits it covers), and block parameters. Anything else
/// that gets one of those bits, an exit included, reads it. `None`: every copy of every bit is
/// overwritten before such a use (MSVC keeps a by-value empty lambda's byte, `r9b`, in `bl` and
/// overwrites `bl` with a comparison result before reading it). Values wider than 128 bits are
/// not followed: getting a bit counts as reading it.
fn first_read_of_bits(func: &Function, entry: Inst, masks: &mut Vec<u128>) -> Option<Inst> {
    let low = |bits: u32| if bits >= 128 { u128::MAX } else { (1u128 << bits) - 1 };
    masks.clear();
    masks.resize(func.num_insts(), 0);
    masks[entry.index()] = low(func.ty(entry).bits());
    // The bits each value carries only grow, at most 128 per value: the sweeps end.
    let mut changed = true;
    while changed {
        changed = false;
        for block in func.blocks() {
            for inst in func.block_insts(block) {
                let args = func.args(inst);
                let got = |k: usize| args.get(k).map_or(0, |a| masks[a.index()]);
                if !args.iter().any(|a| masks[a.index()] != 0) {
                    continue;
                }
                let data = func.inst(inst);
                let bits = data.ty.bits();
                let mask = match data.op {
                    _ if bits > 128 => return Some(inst),
                    Op::Trunc | Op::ZExt => got(0) & low(bits),
                    Op::SExt => {
                        let from = args.first().map_or(0, |&a| func.ty(a).bits());
                        let sign = from.checked_sub(1).is_some_and(|b| b < 128 && got(0) >> b & 1 != 0);
                        got(0) | if sign { low(bits) & !low(from) } else { 0 }
                    }
                    Op::Extract => got(0).checked_shr(data.aux()).unwrap_or(0) & low(bits),
                    Op::Insert => {
                        let width = args.get(1).map_or(0, |&a| func.ty(a).bits());
                        let at = data.aux();
                        let covered = low(width).checked_shl(at).unwrap_or(0);
                        (got(0) & !covered) | (got(1) & low(width)).checked_shl(at).unwrap_or(0)
                    }
                    _ => return Some(inst),
                };
                let slot = &mut masks[inst.index()];
                if mask & !*slot != 0 {
                    *slot |= mask;
                    changed = true;
                }
            }
            for edge in func.block_succs(block) {
                let target = func.edge_target(edge);
                for (param, &arg) in func.block_params(target).zip(func.edge_args(edge)) {
                    let mask = masks[arg.index()];
                    let slot = &mut masks[param.index()];
                    if mask & !*slot != 0 {
                        *slot |= mask;
                        changed = true;
                    }
                }
            }
        }
    }
    None
}
