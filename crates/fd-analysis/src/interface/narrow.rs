//! Snapshot narrowing the interface stage proves (IR.md section 4, "Narrowing"): calls of variadic
//! callees that cannot read some candidate registers, and returns whose registers no caller reads.

use fd_ir::{AbiDesc, Cfg, Function, Inst, Op, RegId, RegSet};

use super::exits::Exit;
use super::format::{printf_args, scanf_args};
use super::{Callee, InterfaceContext, Loc, Proto, ValueClass, VarRule};

#[derive(Default)]
pub(crate) struct NarrowScratch {
    regs: Vec<RegId>,
    operands: Vec<Inst>,
    classes: Vec<ValueClass>,
}

/// Replaces the snapshot of site instruction `inst` by its entries whose register `keep` says.
fn retain_snapshot(
    func: &mut Function,
    inst: Inst,
    keep: impl Fn(RegId) -> bool,
    s: &mut NarrowScratch,
) -> u32 {
    let data = *func.inst(inst);
    let site = data.site();
    let reads = func.site_reads(site);
    let args = func.args(inst);
    let head = args.len() - reads.len();
    s.regs.clear();
    s.operands.clear();
    s.operands.extend_from_slice(&args[..head]);
    for (&reg, &value) in reads.iter().zip(&args[head..]) {
        if keep(reg) {
            s.regs.push(reg);
            s.operands.push(value);
        }
    }
    let removed = (reads.len() - s.regs.len()) as u32;
    if removed > 0 {
        func.set_site_reads(site, &s.regs);
        let new = func.variadic(data.op, data.sub, data.ty, &[], &s.operands, site.as_u32());
        func.replace(inst, new);
    }
    removed
}

/// The value of `reg` in the snapshot of `inst`.
fn snapshot(func: &Function, inst: Inst, reg: RegId) -> Option<Inst> {
    let reads = func.site_reads(func.inst(inst).site());
    let args = func.args(inst);
    let head = args.len() - reads.len();
    reads.iter().position(|&r| r == reg).and_then(|i| args.get(head + i).copied())
}

/// Narrows the snapshots of calls and tail calls of variadic callees to the registers they can
/// read:
///
/// - System V: `al` holds an upper bound of the vector registers the arguments use (the ABI's
///   variadic convention). With `al` a constant `n`, a library function reads no vector argument
///   register from the `n`-th on; a function of the image whose `va_start` saves the vector
///   registers only when `al` is not zero (its summary says so) reads none when `n` is 0;
/// - a library function whose format (or `open` flag) argument is a constant the rules read
///   reads its fixed parameters and the arguments the format describes, nothing else.
///
/// Returns the snapshot entries removed.
pub(crate) fn narrow_variadic_calls(
    func: &mut Function,
    cfg: &Cfg,
    abi: &AbiDesc,
    ctx: &InterfaceContext,
    s: &mut NarrowScratch,
) -> u32 {
    let Some(callees) = ctx.callees else { return 0 };
    let al = abi.variadic_vec_count_reg;
    let vec_args = RegSet::from_regs(abi.vec_args);
    let arg_regs = RegSet::from_regs(abi.int_args).union(vec_args);
    let mut removed = 0;
    for &block in cfg.rpo() {
        let mut cursor = func.first_inst(block);
        while let Some(inst) = cursor {
            cursor = func.next_inst(inst);
            if !matches!(func.op(inst), Op::Call | Op::TailCall) {
                continue;
            }
            let target = func.site(func.inst(inst).site()).target;
            let al_value = al
                .and_then(|reg| snapshot(func, inst, reg))
                .and_then(|v| func.const_u64(v))
                .map(|c| c & 0xff);
            let keep = match callees.callee(func.inst_va(inst), target, false) {
                Callee::Proto(proto, _) if proto.variadic && proto.lifted => {
                    let mut used = fixed_regs(&proto);
                    if abi.variadic_in_regs {
                        match counted_regs(func, ctx, inst, &proto, abi, s) {
                            Some(counted) => used = used.union(counted),
                            None => {
                                let mut candidates = arg_regs;
                                if let Some(n) = al_value {
                                    for &reg in abi.vec_args.iter().skip(n as usize) {
                                        candidates.remove(reg);
                                    }
                                }
                                used = used.union(candidates);
                            }
                        }
                    }
                    Some(used)
                }
                Callee::Summary(summary, _)
                    if summary.known && summary.params.al_guarded && al_value == Some(0) =>
                {
                    Some(arg_regs.difference(vec_args))
                }
                _ => None,
            };
            if let Some(keep) = keep {
                removed +=
                    retain_snapshot(func, inst, |reg| !arg_regs.contains(reg) || keep.contains(reg), s);
            }
        }
    }
    removed
}

fn fixed_regs(proto: &Proto) -> RegSet {
    let mut set = RegSet::EMPTY;
    for p in proto.params {
        if let Loc::Reg(reg) = p.loc {
            set.insert(reg);
        }
    }
    set
}

/// The argument registers of the variadic arguments the format describes.
fn counted_regs(
    func: &Function,
    ctx: &InterfaceContext,
    inst: Inst,
    proto: &Proto,
    abi: &AbiDesc,
    s: &mut NarrowScratch,
) -> Option<RegSet> {
    let (index, kind) = match proto.rule? {
        VarRule::Printf(i) => (i, 0u8),
        VarRule::Scanf(i) => (i, 1),
        VarRule::OpenFlags(i, _) => (i, 2),
    };
    let Loc::Reg(reg) = proto.params.get(usize::from(index))?.loc else { return None };
    let constant = func.const_u64(snapshot(func, inst, reg)?)?;
    s.classes.clear();
    match (kind, proto.rule?) {
        (2, VarRule::OpenFlags(_, mask)) => {
            if constant & mask != 0 {
                s.classes.push(ValueClass::Int);
            }
        }
        _ => {
            let bytes = ctx.strings?.string_at(constant)?;
            let ok = if kind == 0 {
                printf_args(bytes, &mut s.classes)
            } else {
                scanf_args(bytes, &mut s.classes)
            };
            if !ok {
                return None;
            }
        }
    }
    let mut used = RegSet::EMPTY;
    super::present::place_variadic(abi, proto, &s.classes, |loc| {
        if let Loc::Reg(reg) = loc {
            used.insert(reg);
        }
    });
    Some(used)
}

/// Removes from every snapshot of a tail call to a function with a summary the registers its
/// callee neither reads nor preserves: the callee overwrites them before anything can see them
/// (the lifter lists the callee-saved registers at every tail call). The values computed only
/// for them become dead, and the IR says what the function does. (A callee assumed by a
/// fixpoint round keeps its snapshot: the round's IR must not depend on the assumption.)
pub(crate) fn narrow_tail_calls(
    func: &mut Function,
    cfg: &Cfg,
    abi: &AbiDesc,
    ctx: &InterfaceContext,
    s: &mut NarrowScratch,
) -> u32 {
    let Some(callees) = ctx.callees else { return 0 };
    let mut removed = 0;
    for &block in cfg.rpo() {
        let Some(term) = func.terminator(block) else { continue };
        if func.op(term) != Op::TailCall {
            continue;
        }
        let target = func.site(func.inst(term).site()).target;
        let Callee::Summary(summary, _) = callees.callee(func.inst_va(term), target, true) else { continue };
        if !summary.known {
            continue;
        }
        // (The positions of its list it does not read, lifted for the calls' text, go too.)
        let gone = summary
            .writes
            .union(summary.clobbers)
            .union(summary.params.registers(abi))
            .difference(summary.reads);
        removed += retain_snapshot(func, term, |reg| reg == abi.sp || !gone.contains(reg), s);
    }
    removed
}

/// Removes from every `Return` snapshot the registers outside `keep` (other than the stack
/// pointer, which the stack stage kept only where the exit is not proven balanced). By the summary
/// a caller sees such a register as preserved (its own value) or clobbered: nothing it reads
/// comes from this snapshot entry.
pub(crate) fn narrow_returns(
    func: &mut Function,
    exits: &[Exit],
    keep: RegSet,
    sp: RegId,
    s: &mut NarrowScratch,
) -> u32 {
    let mut removed = 0;
    for exit in exits.iter().filter(|e| !e.tail && !e.unknown) {
        removed += retain_snapshot(func, exit.inst, |reg| reg == sp || keep.contains(reg), s);
    }
    removed
}
