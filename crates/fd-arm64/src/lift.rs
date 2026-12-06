//! The AArch64 lifter driver: decodes blocks of a `FuncGraph`, runs backward NZCV liveness with
//! compare/branch/csel fusion, lifts every instruction, and turns each block end into an IR
//! terminator.

use core::fmt;

use fd_core::{BlockEnd, CallSite, DiagCode, Diagnostic, EdgeKind, FgBlock, FuncGraph, Va};
use fd_ir::{
    AbiDesc, Block, Function, Inst, IntCC, RegId, RegSet, SiteData, TrapKind, Ty, UndefReason, UnknownReason,
};

use crate::cx::Lifter;
use crate::decode::{self, AddrMode, Op};
use crate::flags::{self, BlockFlags, FlagInfo};
use crate::regs::{self, ALL_GPRS, ISA, SP, STATUS_FLAG_SET};

/// Where the lifter reads code bytes from.
pub trait CodeSource<'c> {
    fn code(&self, va: Va, len: usize) -> Option<&'c [u8]>;
}

impl<'c, F: Fn(Va, usize) -> Option<&'c [u8]>> CodeSource<'c> for F {
    fn code(&self, va: Va, len: usize) -> Option<&'c [u8]> {
        self(va, len)
    }
}

/// A contiguous piece of code at a known address.
#[derive(Clone, Copy, Debug)]
pub struct CodeSlice<'a> {
    pub base: Va,
    pub bytes: &'a [u8],
}

impl<'c> CodeSource<'c> for CodeSlice<'c> {
    fn code(&self, va: Va, len: usize) -> Option<&'c [u8]> {
        let start = usize::try_from(va.checked_offset_from(self.base)?).ok()?;
        self.bytes.get(start..start.checked_add(len)?)
    }
}

/// Per-call-site register/noreturn summary overriding ABI defaults.
#[derive(Clone, Copy, Debug)]
pub struct CallSpec<'a> {
    pub reads: &'a [RegId],
    pub writes: RegSet,
    pub clobbers: RegSet,
    pub noreturn: bool,
}

/// Supplies inter-procedural call site facts during lifting.
pub trait CallResolver {
    fn resolve(&self, site: Va, target: Option<Va>, tail: bool) -> Option<CallSpec<'_>>;
}

/// Lifting options.
#[derive(Clone, Copy, Default)]
pub struct LiftOptions<'r> {
    pub all_flags: bool,
    pub resolver: Option<&'r dyn CallResolver>,
}

impl fmt::Debug for LiftOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiftOptions")
            .field("all_flags", &self.all_flags)
            .field("resolver", &self.resolver.is_some())
            .finish()
    }
}

/// Statistics for one `lift` call.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct LiftStats {
    pub machine_insts: u32,
    pub exact: u32,
    pub intrinsic: u32,
    pub unknown: u32,
    pub ir_insts: u32,
    pub ir_blocks: u32,
}

impl LiftStats {
    pub fn add(&mut self, other: &LiftStats) {
        self.machine_insts += other.machine_insts;
        self.exact += other.exact;
        self.intrinsic += other.intrinsic;
        self.unknown += other.unknown;
        self.ir_insts += other.ir_insts;
        self.ir_blocks += other.ir_blocks;
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum InstKind {
    Exact,
    Intrinsic,
    Unknown,
}

/// Reusable lifter buffers and diagnostics.
pub struct LiftScratch {
    pub diagnostics: Vec<Diagnostic>,
    unlifted: Vec<(&'static str, u32)>,
    insts: Vec<(Va, decode::Inst)>,
    infos: Vec<FlagInfo>,
    live: Vec<u8>,
    blocks: Vec<BlockFlags>,
    stops: Vec<Option<(Va, DiagCode)>>,
    call_reads: Vec<RegId>,
    return_reads: Vec<RegId>,
    tail_reads: Vec<RegId>,
    call_writes: RegSet,
    call_clobbers: RegSet,
    site_reads: Vec<RegId>,
    cases: Vec<(u64, Block)>,
    pub(crate) last_kind: InstKind,
}

impl Default for LiftScratch {
    fn default() -> Self {
        Self::new()
    }
}

impl LiftScratch {
    pub fn new() -> Self {
        LiftScratch {
            diagnostics: Vec::new(),
            unlifted: Vec::new(),
            insts: Vec::new(),
            infos: Vec::new(),
            live: Vec::new(),
            blocks: Vec::new(),
            stops: Vec::new(),
            call_reads: Vec::new(),
            return_reads: Vec::new(),
            tail_reads: Vec::new(),
            call_writes: RegSet::EMPTY,
            call_clobbers: RegSet::EMPTY,
            site_reads: Vec::new(),
            cases: Vec::new(),
            last_kind: InstKind::Exact,
        }
    }

    pub fn unlifted(&self) -> &[(&'static str, u32)] {
        &self.unlifted
    }

    pub fn clear_unlifted(&mut self) {
        self.unlifted.clear();
    }

    pub(crate) fn record_unlifted(&mut self, mnemonic: &'static str) {
        match self.unlifted.binary_search_by_key(&mnemonic, |&(m, _)| m) {
            Ok(at) => self.unlifted[at].1 += 1,
            Err(at) => self.unlifted.insert(at, (mnemonic, 1)),
        }
    }
}

/// All 31 GPRs plus SP last, for unresolved indirect jumps.
const INDIRECT_JUMP_READS: [RegId; 32] = {
    let mut regs = [SP; 32];
    let mut i = 0;
    while i < 31 {
        regs[i] = ALL_GPRS[i];
        i += 1;
    }
    regs[31] = SP;
    regs
};

/// Lifts an AArch64 `FuncGraph` to register-form IR in `out`.
pub fn lift<'c>(
    graph: &FuncGraph,
    code: &impl CodeSource<'c>,
    abi: &AbiDesc,
    out: &mut Function,
    scratch: &mut LiftScratch,
) -> LiftStats {
    lift_with(graph, code, abi, &LiftOptions::default(), out, scratch)
}

/// [`lift`] with explicit options.
pub fn lift_with<'c>(
    graph: &FuncGraph,
    code: &impl CodeSource<'c>,
    abi: &AbiDesc,
    options: &LiftOptions<'_>,
    out: &mut Function,
    scratch: &mut LiftScratch,
) -> LiftStats {
    out.reset(&ISA);
    out.va = graph.entry();
    scratch.diagnostics.clear();

    let t = fd_core::phase!("lift.decode");
    decode_blocks(graph, code, scratch);
    drop(t);

    let t = fd_core::phase!("lift.flags");
    flags::compute_liveness(
        graph,
        &mut scratch.infos,
        &mut scratch.blocks,
        &mut scratch.live,
        options.all_flags,
    );
    abi.call_reads(&mut scratch.call_reads);
    abi.return_reads(&mut scratch.return_reads);
    abi.tail_call_reads(&mut scratch.tail_reads);
    (scratch.call_writes, scratch.call_clobbers) = crate::abi::call_sets(abi);
    drop(t);

    let _t = fd_core::phase!("lift.blocks");
    let mut stats = LiftStats::default();
    {
        let mut lifter = Lifter::new(out, scratch, options.all_flags);
        for _ in graph.blocks().ids() {
            lifter.b.new_block();
        }
        for id in graph.blocks().ids() {
            lift_block(&mut lifter, graph, abi, options.resolver, id, &mut stats);
        }
    }
    if let Some(entry) = graph.entry_block() {
        out.set_entry(ir_block(entry));
    }
    stats.ir_insts = out.num_live_insts() as u32;
    stats.ir_blocks = out.num_live_blocks() as u32;
    stats
}

#[inline]
fn ir_block(block: FgBlock) -> Block {
    Block::from_u32(block.as_u32())
}

fn decode_blocks<'c>(graph: &FuncGraph, code: &impl CodeSource<'c>, scratch: &mut LiftScratch) {
    scratch.insts.clear();
    scratch.infos.clear();
    scratch.blocks.clear();
    scratch.stops.clear();

    for block in graph.blocks().as_slice() {
        let start_idx = scratch.insts.len();
        let mut stop = None;
        let byte_len = usize::try_from(block.end.0.saturating_sub(block.start.0)).unwrap_or(usize::MAX);
        match code.code(block.start, byte_len) {
            None => stop = Some((block.start, DiagCode::Truncated)),
            Some(bytes) => {
                let mut off = 0usize;
                while off + 4 <= bytes.len() {
                    let word =
                        u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
                    let va = Va(block.start.0 + off as u64);
                    let ins = decode::decode(word, va.0);
                    scratch.insts.push((va, ins));
                    scratch.infos.push(flags::flag_info(ins));
                    off += 4;
                }
                if off < bytes.len() {
                    stop = Some((Va(block.start.0 + off as u64), DiagCode::Truncated));
                }
            }
        }
        scratch.stops.push(stop);
        let len = scratch.insts.len() - start_idx;
        scratch.blocks.push(BlockFlags { start: start_idx, len, ..BlockFlags::default() });
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Continues,
    Terminated,
}

fn lift_block(
    lifter: &mut Lifter<'_, '_>,
    graph: &FuncGraph,
    abi: &AbiDesc,
    resolver: Option<&dyn CallResolver>,
    id: FgBlock,
    stats: &mut LiftStats,
) {
    let data = *graph.block(id);
    let bf = lifter.scratch.blocks[id.index()];
    let stop = lifter.scratch.stops[id.index()];
    lifter.enter_block(ir_block(id));

    let load_va = match data.end_kind {
        BlockEnd::Switch { table } => Some(graph.table(table).load_va),
        _ => None,
    };
    let mut selector: Option<Inst> = None;
    let mut calls = graph.calls(id).iter().peekable();
    let mut terminated = false;

    // Detect Apple arm64e PAC authentication failure checks:
    //   eor x16/x17, xR, xR, lsl #1
    //   tbz x16/x17, #62, L_ok       (or tbnz -> L_trap)
    //   L_trap: brk #0xc470..=0xc473
    // Since PAC signing/verification (`pacibsp`/`autibsp`/etc.) is transparent to functional
    // semantics in the lifted IR, fold the PAC failure check straight to `L_ok`.
    let pac_ok = if bf.len >= 2 && stop.is_none() && data.end_kind == BlockEnd::CondJump {
        let prev = lifter.scratch.insts[bf.start + bf.len - 2].1;
        let term = lifter.scratch.insts[bf.start + bf.len - 1].1;
        let is_pac_eor = prev.op == Op::EorShift
            && prev.is_64()
            && matches!(prev.rd, 16 | 17)
            && prev.rn == prev.rm
            && prev.rn < 31
            && prev.shift() == (crate::decode::Shift::Lsl, 1);
        let is_pac_tb = matches!(term.op, Op::Tbz | Op::Tbnz) && term.rd == prev.rd && term.aux == 62;
        if is_pac_eor && is_pac_tb {
            let taken = graph.succs(id).iter().find(|e| e.kind == EdgeKind::CondTaken).map(|e| e.target);
            let fall = graph.succs(id).iter().find(|e| e.kind == EdgeKind::CondNotTaken).map(|e| e.target);
            let pair = if term.op == Op::Tbz { taken.zip(fall) } else { fall.zip(taken) };
            pair.and_then(|(ok_blk, trap_blk)| {
                let tbf = lifter.scratch.blocks[trap_blk.index()];
                if tbf.len == 1 {
                    let tins = lifter.scratch.insts[tbf.start].1;
                    if tins.op == Op::Brk && matches!(tins.imm, 0xc470..=0xc473) {
                        return Some(ok_blk);
                    }
                }
                None
            })
        } else {
            None
        }
    } else {
        None
    };

    let limit = if pac_ok.is_some() { bf.len - 2 } else { bf.len };
    for offset in 0..limit {
        let idx = bf.start + offset;
        let (va, ins) = lifter.scratch.insts[idx];
        let live = lifter.scratch.live[idx];
        lifter.set_va(va);
        lifter.live_flags = live;
        lifter.scratch.last_kind = InstKind::Exact;
        stats.machine_insts += 1;

        if load_va == Some(va) {
            selector = capture_selector(lifter, ins);
        }

        while calls.next_if(|s| s.va.0 < va.0).is_some() {}
        let call_site = if is_call(ins.op) { calls.next_if(|s| s.va == va) } else { None };
        let last = pac_ok.is_none() && offset + 1 == bf.len && stop.is_none();

        let outcome = if last {
            lift_last(lifter, graph, abi, resolver, id, data.end_kind, ins, call_site, selector)
        } else {
            lift_inner(lifter, abi, resolver, ins, call_site)
        };

        match lifter.scratch.last_kind {
            InstKind::Exact => stats.exact += 1,
            InstKind::Intrinsic => stats.intrinsic += 1,
            InstKind::Unknown => stats.unknown += 1,
        }

        if outcome == Outcome::Terminated {
            terminated = true;
            if !last {
                lifter.scratch.diagnostics.push(
                    Diagnostic::error(DiagCode::GraphMismatch, Some(va))
                        .with_message("block continues after an instruction that leaves it"),
                );
            }
            break;
        }
    }

    if let Some(ok_blk) = pac_ok {
        stats.machine_insts += 2;
        stats.exact += 2;
        if !terminated {
            lifter.set_va(lifter.scratch.insts[bf.start + bf.len - 1].0);
            lifter.b.jump(ir_block(ok_blk));
        }
        return;
    }

    if terminated {
        return;
    }

    if let Some((at, code)) = stop {
        if data.end_kind != BlockEnd::Invalid || code != DiagCode::InvalidInstruction {
            lifter.scratch.diagnostics.push(Diagnostic::error(code, Some(at)));
        }
        lifter.set_va(at);
        unresolved_jump_to(lifter, at.0);
        return;
    }

    lifter.set_va(Va(data.end.0.wrapping_sub(4)));
    match (data.end_kind, graph.succs(id).first()) {
        (BlockEnd::Fallthrough, Some(edge)) => {
            lifter.b.jump(ir_block(edge.target));
        }
        (BlockEnd::CondJump | BlockEnd::CondTailCall { .. }, Some(_)) => {
            let next = graph.succs(id).iter().find(|e| e.kind == EdgeKind::CondNotTaken);
            match next {
                Some(edge) => {
                    lifter.b.jump(ir_block(edge.target));
                }
                None => unresolved_jump_to(lifter, data.end.0),
            }
        }
        (BlockEnd::Invalid, _) => {
            lifter
                .scratch
                .diagnostics
                .push(Diagnostic::warning(DiagCode::InvalidInstruction, Some(data.end)));
            unresolved_jump_to(lifter, data.end.0);
        }
        (BlockEnd::Trap, _) => {
            lifter.b.trap(TrapKind::Other);
        }
        (BlockEnd::FallOut { target }, _) => {
            let callee = lifter.b.iconst(Ty::I64, target.0);
            emit_tail_call(lifter, abi, resolver, callee, Some(target));
        }
        _ => unresolved_jump_to(lifter, data.end.0),
    }
}

fn capture_selector(lifter: &mut Lifter<'_, '_>, ins: decode::Inst) -> Option<Inst> {
    if matches!(ins.op, Op::Ldr | Op::Ldrs) && ins.addr_mode() == AddrMode::RegOffset {
        let (ext, _) = ins.mem_extend();
        Some(lifter.apply_extend(ins.rm, 64, ext, 0))
    } else {
        None
    }
}

#[inline]
fn is_call(op: Op) -> bool {
    matches!(op, Op::Bl | Op::Blr | Op::Blra)
}

#[inline]
fn is_jump(op: Op) -> bool {
    matches!(op, Op::B | Op::Br | Op::Bra)
}

#[inline]
fn is_cond_branch(op: Op) -> bool {
    matches!(op, Op::BCond | Op::Cbz | Op::Cbnz | Op::Tbz | Op::Tbnz)
}

#[inline]
fn is_ret(op: Op) -> bool {
    matches!(op, Op::Ret | Op::Reta)
}

fn eval_branch_cond(lifter: &mut Lifter<'_, '_>, ins: decode::Inst) -> Inst {
    match ins.op {
        Op::BCond => lifter.eval_cond(ins.cond()),
        Op::Cbz | Op::Cbnz => {
            let bits = ins.gpr_bits();
            let v = lifter.read_gpr(ins.rd, bits, false);
            let zero = lifter.b.iconst(Ty::bits_of(bits), 0);
            let cc = if ins.op == Op::Cbz { IntCC::Eq } else { IntCC::Ne };
            lifter.b.icmp(cc, v, zero)
        }
        Op::Tbz | Op::Tbnz => {
            let bit = ins.aux;
            let bits = if bit >= 32 { 64 } else { 32 };
            let v = lifter.read_gpr(ins.rd, bits, false);
            let mask = lifter.b.iconst(Ty::bits_of(bits), 1u64 << bit);
            let masked = lifter.b.and(v, mask);
            let zero = lifter.b.iconst(Ty::bits_of(bits), 0);
            let cc = if ins.op == Op::Tbz { IntCC::Eq } else { IntCC::Ne };
            lifter.b.icmp(cc, masked, zero)
        }
        _ => lifter.b.iconst(Ty::I1, 1),
    }
}

fn branch_target(lifter: &mut Lifter<'_, '_>, ins: decode::Inst) -> (Inst, Option<Va>) {
    match ins.op {
        Op::B | Op::Bl => {
            let target = Va(ins.imm as u64);
            (lifter.b.iconst(Ty::I64, target.0), Some(target))
        }
        Op::Br | Op::Bra | Op::Blr | Op::Blra => (lifter.read_gpr(ins.rn, 64, false), None),
        _ => (lifter.undef(Ty::I64, UndefReason::Other), None),
    }
}

fn lift_plain(lifter: &mut Lifter<'_, '_>, ins: decode::Inst) {
    if lifter.lift_int(ins) || lifter.lift_mem(ins) || lifter.lift_fp(ins) || lifter.lift_vec(ins) {
        return;
    }
    lifter.emit_unknown(ins, UnknownReason::Unlifted);
}

fn lift_inner(
    lifter: &mut Lifter<'_, '_>,
    abi: &AbiDesc,
    resolver: Option<&dyn CallResolver>,
    ins: decode::Inst,
    call: Option<&CallSite>,
) -> Outcome {
    if is_call(ins.op) {
        return lift_call(lifter, abi, resolver, ins, call, false);
    }
    if is_cond_branch(ins.op) {
        lifter.scratch.diagnostics.push(
            Diagnostic::error(DiagCode::GraphMismatch, Some(lifter.va))
                .with_message("conditional branch inside a block"),
        );
        let cond = eval_branch_cond(lifter, ins);
        let taken = lifter.b.new_block();
        let next = lifter.b.new_block();
        lifter.b.branch(cond, taken, next);
        lifter.enter_block(taken);
        unresolved_jump_to(lifter, ins.imm as u64);
        lifter.enter_block(next);
        return Outcome::Continues;
    }
    if is_jump(ins.op) {
        lifter
            .scratch
            .diagnostics
            .push(Diagnostic::warning(DiagCode::UnresolvedIndirectJump, Some(lifter.va)));
        let (target, _) = branch_target(lifter, ins);
        lifter.b.indirect_jump(target, &INDIRECT_JUMP_READS, &[]);
        return Outcome::Terminated;
    }
    if is_ret(ins.op) {
        return lift_ret(lifter);
    }
    if matches!(ins.op, Op::Brk | Op::Hlt | Op::Udf) {
        let kind = match ins.op {
            Op::Brk => TrapKind::Abort,
            Op::Hlt => TrapKind::Halt,
            _ => TrapKind::InvalidOpcode,
        };
        lifter.b.trap(kind);
        return Outcome::Terminated;
    }
    lift_plain(lifter, ins);
    Outcome::Continues
}

#[allow(clippy::too_many_arguments)]
fn lift_last(
    lifter: &mut Lifter<'_, '_>,
    graph: &FuncGraph,
    abi: &AbiDesc,
    resolver: Option<&dyn CallResolver>,
    id: FgBlock,
    end: BlockEnd,
    ins: decode::Inst,
    call: Option<&CallSite>,
    selector: Option<Inst>,
) -> Outcome {
    let succs = graph.succs(id);
    match end {
        BlockEnd::Jump if is_jump(ins.op) && succs.len() == 1 => {
            lifter.b.jump(ir_block(succs[0].target));
            Outcome::Terminated
        }
        BlockEnd::CondJump if is_cond_branch(ins.op) && succs.len() == 2 => {
            let cond = eval_branch_cond(lifter, ins);
            lifter.b.branch(cond, ir_block(succs[0].target), ir_block(succs[1].target));
            Outcome::Terminated
        }
        BlockEnd::CondTailCall { target } if is_cond_branch(ins.op) && succs.len() == 1 => {
            let cond = eval_branch_cond(lifter, ins);
            let taken = lifter.b.new_block();
            lifter.b.branch(cond, taken, ir_block(succs[0].target));
            lifter.enter_block(taken);
            let callee = lifter.b.iconst(Ty::I64, target.0);
            emit_tail_call(lifter, abi, resolver, callee, Some(target));
            Outcome::Terminated
        }
        BlockEnd::CondFallOut { target } if is_cond_branch(ins.op) && succs.len() == 1 => {
            let cond = eval_branch_cond(lifter, ins);
            let not_taken = lifter.b.new_block();
            lifter.b.branch(cond, ir_block(succs[0].target), not_taken);
            lifter.enter_block(not_taken);
            let callee = lifter.b.iconst(Ty::I64, target.0);
            emit_tail_call(lifter, abi, resolver, callee, Some(target));
            Outcome::Terminated
        }
        BlockEnd::Switch { .. } if is_jump(ins.op) => lift_switch(lifter, graph, id, ins, selector),
        BlockEnd::Return if is_ret(ins.op) => lift_ret(lifter),
        BlockEnd::TailCall { target } if is_jump(ins.op) => {
            let (val, direct_ins) = branch_target(lifter, ins);
            emit_tail_call(lifter, abi, resolver, val, target.or(direct_ins));
            Outcome::Terminated
        }
        BlockEnd::IndirectJump if is_jump(ins.op) => {
            lifter
                .scratch
                .diagnostics
                .push(Diagnostic::warning(DiagCode::UnresolvedIndirectJump, Some(lifter.va)));
            let (val, _) = branch_target(lifter, ins);
            lifter.b.indirect_jump(val, &INDIRECT_JUMP_READS, &[]);
            Outcome::Terminated
        }
        BlockEnd::Trap => {
            let kind = match ins.op {
                Op::Brk => Some(TrapKind::Abort),
                Op::Hlt => Some(TrapKind::Halt),
                Op::Udf => Some(TrapKind::InvalidOpcode),
                _ => None,
            };
            if let Some(k) = kind {
                lifter.b.trap(k);
                Outcome::Terminated
            } else {
                lift_inner(lifter, abi, resolver, ins, call)
            }
        }
        BlockEnd::NoReturnCall if is_call(ins.op) => lift_call(lifter, abi, resolver, ins, call, true),
        BlockEnd::Fallthrough | BlockEnd::FallOut { .. } | BlockEnd::Invalid | BlockEnd::Unknown => {
            lift_inner(lifter, abi, resolver, ins, call)
        }
        _ => {
            lifter.scratch.diagnostics.push(
                Diagnostic::error(DiagCode::GraphMismatch, Some(lifter.va))
                    .with_message("block's last instruction does not match graph end kind"),
            );
            let out = lift_inner(lifter, abi, resolver, ins, call);
            if out == Outcome::Continues && matches!(end, BlockEnd::Jump) && succs.len() == 1 {
                lifter.b.jump(ir_block(succs[0].target));
                return Outcome::Terminated;
            }
            out
        }
    }
}

fn lift_call(
    lifter: &mut Lifter<'_, '_>,
    abi: &AbiDesc,
    resolver: Option<&dyn CallResolver>,
    ins: decode::Inst,
    site: Option<&CallSite>,
    last_noreturn: bool,
) -> Outcome {
    let (target, direct_ins) = branch_target(lifter, ins);
    let direct = site.and_then(|s| s.target).or(direct_ins);
    let mut noreturn = site.is_some_and(|s| s.noreturn) || last_noreturn;
    let spec = resolver.and_then(|r| r.resolve(lifter.va, direct, false));
    match spec {
        None => {
            let (writes, clobbers) = (lifter.scratch.call_writes, lifter.scratch.call_clobbers);
            let sdata = SiteData::call(direct, noreturn, writes).with_clobbers(clobbers);
            let reads = core::mem::take(&mut lifter.scratch.call_reads);
            lifter.b.call(target, sdata, &reads, &[]);
            lifter.scratch.call_reads = reads;
        }
        Some(spec) => {
            noreturn |= spec.noreturn;
            let mut extra_clob = STATUS_FLAG_SET.difference(spec.writes);
            extra_clob.insert(regs::X30);
            let sdata = SiteData::call(direct, noreturn, spec.writes)
                .with_clobbers(spec.clobbers.difference(spec.writes).union(extra_clob));
            let reads = build_spec_reads(lifter, abi, spec.reads, false);
            lifter.b.call(target, sdata, &reads, &[]);
            lifter.scratch.site_reads = reads;
        }
    }
    lifter.clear_cache();
    lifter.flag_src = crate::cx::FlagSrc::None;
    if noreturn {
        lifter.b.unreachable();
        Outcome::Terminated
    } else {
        Outcome::Continues
    }
}

fn emit_tail_call(
    lifter: &mut Lifter<'_, '_>,
    abi: &AbiDesc,
    resolver: Option<&dyn CallResolver>,
    target: Inst,
    direct: Option<Va>,
) {
    let spec = resolver.and_then(|r| r.resolve(lifter.va, direct, true));
    match spec {
        None => {
            let reads = core::mem::take(&mut lifter.scratch.tail_reads);
            lifter.b.tail_call(target, direct, &reads, &[]);
            lifter.scratch.tail_reads = reads;
        }
        Some(spec) => {
            let reads = build_spec_reads(lifter, abi, spec.reads, true);
            lifter.b.tail_call(target, direct, &reads, &[]);
            lifter.scratch.site_reads = reads;
        }
    }
}

fn build_spec_reads(
    lifter: &mut Lifter<'_, '_>,
    abi: &AbiDesc,
    spec_reads: &[RegId],
    tail: bool,
) -> Vec<RegId> {
    let mut reads = core::mem::take(&mut lifter.scratch.site_reads);
    reads.clear();
    let mut seen = RegSet::EMPTY;
    for &r in spec_reads {
        if !seen.contains(r) {
            seen.insert(r);
            reads.push(r);
        }
    }
    if tail {
        for r in abi.callee_saved.iter() {
            if !seen.contains(r) {
                seen.insert(r);
                reads.push(r);
            }
        }
        if let Some(lr) = abi.link
            && !seen.contains(lr)
        {
            seen.insert(lr);
            reads.push(lr);
        }
    }
    if !seen.contains(abi.sp) {
        reads.push(abi.sp);
    }
    reads
}

fn lift_ret(lifter: &mut Lifter<'_, '_>) -> Outcome {
    let reads = core::mem::take(&mut lifter.scratch.return_reads);
    lifter.b.ret(&reads, &[]);
    lifter.scratch.return_reads = reads;
    Outcome::Terminated
}

fn lift_switch(
    lifter: &mut Lifter<'_, '_>,
    graph: &FuncGraph,
    id: FgBlock,
    ins: decode::Inst,
    selector: Option<Inst>,
) -> Outcome {
    let succs = graph.succs(id);
    let Some(selector) = selector.filter(|_| !succs.is_empty()) else {
        lifter.scratch.diagnostics.push(
            Diagnostic::warning(DiagCode::UnresolvedIndirectJump, Some(lifter.va))
                .with_message("jump table without a selector in the block"),
        );
        let (target, _) = branch_target(lifter, ins);
        lifter.b.indirect_jump(target, &INDIRECT_JUMP_READS, &[]);
        return Outcome::Terminated;
    };
    let mut cases = core::mem::take(&mut lifter.scratch.cases);
    cases.clear();
    cases.extend(succs.iter().enumerate().map(|(i, edge)| (i as u64, ir_block(edge.target))));
    let bound_proven = match graph.block(id).end_kind {
        BlockEnd::Switch { table } => graph.table(table).bound_proven,
        _ => false,
    };
    let default = lifter.b.new_block();
    lifter.b.switch(selector, &cases, default);
    lifter.scratch.cases = cases;
    lifter.enter_block(default);
    if bound_proven {
        lifter.b.unreachable();
    } else {
        unresolved_jump_undef(lifter);
    }
    Outcome::Terminated
}

fn unresolved_jump_to(lifter: &mut Lifter<'_, '_>, target: u64) {
    let t = lifter.b.iconst(Ty::I64, target);
    lifter.b.indirect_jump(t, &INDIRECT_JUMP_READS, &[]);
}

fn unresolved_jump_undef(lifter: &mut Lifter<'_, '_>) {
    let t = lifter.b.undef(Ty::I64, UndefReason::Other);
    lifter.b.indirect_jump(t, &INDIRECT_JUMP_READS, &[]);
}
