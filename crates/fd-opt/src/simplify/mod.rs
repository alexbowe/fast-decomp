//! Simplification of SSA-form functions to a fixpoint.
//!
//! The driver is here; the rules live in one module per family of operations:
//! [`arith`] (integer arithmetic, bitwise operations, shifts), [`width`] (extensions,
//! truncations, `extract`/`insert`/`concat`), [`compare`] (comparisons, flag formulas,
//! `select`), [`sink`] (conditions over flags passed as block parameters), [`divide`] (divisions, their narrowing and their recovery from multiply-high
//! sequences), [`control`] (terminators, traps, the control-flow graph), [`cse`] (common
//! subexpressions). `docs/internals/OPT.md` lists every rule with its side condition.
//!
//! A rule looks at one instruction and its operands' definitions and answers with a [`Rewrite`].
//! Every rewrite preserves the value the instruction computes in every execution that reaches
//! it, and the trace of the function (`docs/internals/IR.md` section 8).

mod arith;
mod calls;
mod compare;
mod control;
mod cse;
mod divide;
mod known;
mod memory;
mod sink;
mod width;

use fd_core::Worklist;
use fd_ir::{Cfg, DomTree, Form, Function, Inst, InstData, Op, Sub, Ty, Uses, Value, eval, eval_small};

use crate::params::{Forward, ParamScratch};
use known::Bits;
pub use memory::ConstMemory;

/// The families rules are counted by.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum RuleKind {
    /// An operation on constants (or with every result bit known) replaced by its value.
    ConstFold,
    /// Algebraic identities and canonical forms of arithmetic, bitwise operations and shifts.
    Algebra,
    /// Extensions, truncations, `extract`/`insert`/`concat` chains.
    Width,
    /// Comparisons and flag formulas.
    Compare,
    /// `select` and boolean logic.
    Select,
    /// Division: narrowing, recovery from multiply-high sequences, remainders.
    Division,
    /// An instruction replaced by an identical dominating one.
    Cse,
    /// A dead instruction removed.
    Dce,
    /// A redundant or unused block parameter removed.
    Param,
    /// A terminator folded, a block merged, skipped or removed.
    ControlFlow,
    /// A `TrapIf` removed or turned into a trap.
    Trap,
    /// A clobbered register dropped from a call's snapshot (premise P1).
    Call,
}

impl RuleKind {
    pub const COUNT: usize = 12;
    pub const ALL: [RuleKind; Self::COUNT] = [
        RuleKind::ConstFold,
        RuleKind::Algebra,
        RuleKind::Width,
        RuleKind::Compare,
        RuleKind::Select,
        RuleKind::Division,
        RuleKind::Cse,
        RuleKind::Dce,
        RuleKind::Param,
        RuleKind::ControlFlow,
        RuleKind::Trap,
        RuleKind::Call,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            RuleKind::ConstFold => "const-fold",
            RuleKind::Algebra => "algebra",
            RuleKind::Width => "width",
            RuleKind::Compare => "compare",
            RuleKind::Select => "select",
            RuleKind::Division => "division",
            RuleKind::Cse => "cse",
            RuleKind::Dce => "dce",
            RuleKind::Param => "param",
            RuleKind::ControlFlow => "control-flow",
            RuleKind::Trap => "trap",
            RuleKind::Call => "call",
        }
    }
}

/// What one [`simplify`] call did.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct SimplifyStats {
    /// Full rounds over the function; the last one changed nothing.
    pub rounds: u32,
    /// Instructions visited.
    pub visits: u64,
    /// Runs of the control-flow phase, of the parameter phase and of common-subexpression
    /// elimination.
    pub control_flow_runs: u32,
    pub parameter_runs: u32,
    pub cse_runs: u32,
    /// Rewrites applied, by [`RuleKind`].
    pub fired: [u32; RuleKind::COUNT],
    /// Loads from constant memory replaced by their value (counted under `const-fold` too).
    pub loads_folded: u32,
    /// Calls and tail calls whose target became a constant and that got it as static target.
    pub calls_made_direct: u32,
}

impl SimplifyStats {
    pub fn fired(&self, kind: RuleKind) -> u32 {
        self.fired[kind as usize]
    }

    pub fn total_fired(&self) -> u64 {
        self.fired.iter().map(|&n| u64::from(n)).sum()
    }
}

/// Reusable buffers of [`simplify`]. One per worker thread serves every function.
#[derive(Default)]
pub struct SimplifyScratch {
    uses: Uses,
    cfg: Cfg,
    dom: DomTree,
    work: Worklist<Inst>,
    cse: cse::Table,
    params: ParamScratch,
    forward: Forward,
    insts: Vec<Inst>,
    more_insts: Vec<Inst>,
    released: Vec<Inst>,
    dead: Vec<Inst>,
    more_dead: Vec<Inst>,
    blocks: Vec<fd_ir::Block>,
    regs: Vec<fd_ir::RegId>,
    operands: Vec<Inst>,
    /// Reused per-block table of `(address, type, value)` for intra-block store-to-load and
    /// redundant-load forwarding (`memory.rs`).
    mem_known: Vec<(Inst, fd_ir::Ty, Inst)>,
    stats: SimplifyStats,
    /// Counts every change made to the function: the clock of `epoch` and `stamp`, and what
    /// phases compare with the value they last finished at.
    edits: u32,
    /// Since the last common-subexpression run, every edit removed an instruction: a run now
    /// would find nothing (`cse.rs`).
    cse_clean: bool,
    /// Per instruction: the clock when it last changed (its contents, an operand, or its use
    /// count dropping to one or zero).
    epoch: Vec<u32>,
    /// Per instruction: the clock when it was last visited.
    stamp: Vec<u32>,
    /// Per instruction, valid during seeding: the latest epoch among it and everything it is
    /// computed from.
    cone: Vec<u32>,
    /// The control-flow phase has something to do (an edge changed, a block emptied).
    cfg_dirty: bool,
    /// An edge argument changed or a parameter lost its last use since the parameter phase.
    params_dirty: bool,
    /// The dominator tree matches the current control-flow graph.
    dom_valid: bool,
    cse_at: u32,
    /// The clock when conditions over parameters were last looked for and none was found.
    sink_at: u32,
}

impl SimplifyScratch {
    pub fn new() -> Self {
        Self::default()
    }
}

/// What a rule wants done with the instruction it looked at.
pub(crate) enum Rewrite {
    /// Nothing applies.
    Keep,
    /// Every use is replaced by this existing value (which dominates the instruction) and the
    /// instruction is removed.
    Value(Inst),
    /// The instruction is overwritten in place: same id, position and provenance.
    Data(InstData),
}

use Rewrite::Keep;

/// Simplifies the SSA-form function `func` until no rule applies: running it again changes
/// nothing. Unreachable blocks are removed. Tombstones are left behind; see
/// [`optimize`](crate::optimize) for compaction.
pub fn simplify(func: &mut Function, scratch: &mut SimplifyScratch) -> SimplifyStats {
    simplify_with(func, scratch, None)
}

/// [`simplify`] with the bytes `memory` proves constant: a load of such bytes becomes their
/// value (premise P5), and a call whose target that makes constant gets it as static target.
pub fn simplify_with(
    func: &mut Function,
    scratch: &mut SimplifyScratch,
    memory: Option<&dyn ConstMemory>,
) -> SimplifyStats {
    assert_eq!(func.form, Form::Ssa, "simplify works on SSA form");
    scratch.stats = SimplifyStats::default();
    if func.entry().is_none() {
        return scratch.stats;
    }
    scratch.edits = 1;
    scratch.cse_clean = false;
    scratch.cse_at = 0;
    scratch.sink_at = 0;
    scratch.cfg_dirty = true;
    scratch.params_dirty = true;
    scratch.dom_valid = false;
    scratch.work.clear();
    scratch.epoch.clear();
    scratch.epoch.resize(func.num_insts(), 0);
    scratch.stamp.clear();
    scratch.stamp.resize(func.num_insts(), 0);
    let t = fd_core::phase!("simplify.uses");
    scratch.uses.compute(func);
    drop(t);
    let mut simplifier = Simplifier { func, s: scratch, memory };
    let t = fd_core::phase!("simplify.control");
    simplifier.control_flow();
    drop(t);
    loop {
        simplifier.s.stats.rounds += 1;
        let before = simplifier.s.edits;
        let t = fd_core::phase!("simplify.seed");
        simplifier.seed(simplifier.s.stats.rounds == 1);
        drop(t);
        loop {
            let t = fd_core::phase!("simplify.visit");
            while let Some(inst) = simplifier.s.work.pop() {
                simplifier.visit(inst);
            }
            drop(t);
            if simplifier.s.cfg_dirty {
                let _t = fd_core::phase!("simplify.control");
                simplifier.control_flow();
            }
            if simplifier.s.params_dirty {
                let _t = fd_core::phase!("simplify.params");
                simplifier.parameters();
            }
            if simplifier.s.sink_at != simplifier.s.edits {
                let _t = fd_core::phase!("simplify.sink");
                simplifier.sink_conditions();
            }
            if simplifier.s.cse_at != simplifier.s.edits {
                // Only removals since the last run, on the same dominator tree: a run would
                // replace nothing (`cse.rs`).
                if simplifier.s.cse_clean && simplifier.s.dom_valid {
                    simplifier.s.cse_at = simplifier.s.edits;
                } else {
                    let _t = fd_core::phase!("simplify.cse");
                    simplifier.common_subexpressions();
                    simplifier.forward_local_loads();
                }
            }
            if simplifier.s.work.is_empty() && !simplifier.s.cfg_dirty && !simplifier.s.params_dirty {
                break;
            }
        }
        if simplifier.s.edits == before {
            break;
        }
    }
    scratch.stats
}

pub(crate) struct Simplifier<'a> {
    pub(crate) func: &'a mut Function,
    pub(crate) s: &'a mut SimplifyScratch,
    /// What loads may read as constants (none: no load is folded).
    pub(crate) memory: Option<&'a dyn ConstMemory>,
}

impl Simplifier<'_> {
    // ---- reading ----

    #[inline]
    pub(crate) fn op(&self, value: Inst) -> Op {
        self.func.op(value)
    }

    #[inline]
    pub(crate) fn bits(&self, value: Inst) -> u32 {
        self.func.ty(value).bits()
    }

    /// Whether `value` is the result of the scalar (not lane-wise) operation `op`.
    #[inline]
    pub(crate) fn is(&self, value: Inst, op: Op) -> bool {
        let data = self.func.inst(value);
        data.op == op && data.lane().is_scalar()
    }

    /// The two operands of a scalar binary operation `op`.
    #[inline]
    pub(crate) fn binary(&self, value: Inst, op: Op) -> Option<(Inst, Inst)> {
        self.is(value, op).then(|| {
            let args = self.func.args(value);
            (args[0], args[1])
        })
    }

    /// The operand of a scalar unary operation `op`.
    #[inline]
    pub(crate) fn unary(&self, value: Inst, op: Op) -> Option<Inst> {
        self.is(value, op).then(|| self.func.args(value)[0])
    }

    /// The value of a constant that fits 64 bits (whatever its type's width).
    #[inline]
    pub(crate) fn konst(&self, value: Inst) -> Option<u64> {
        self.func.const_u64(value)
    }

    /// `op(x, constant)` for a scalar binary operation: `x` and the constant.
    pub(crate) fn binary_const(&self, value: Inst, op: Op) -> Option<(Inst, u64)> {
        let (a, b) = self.binary(value, op)?;
        Some((a, self.konst(b)?))
    }

    pub(crate) fn is_const(&self, value: Inst) -> bool {
        matches!(self.op(value), Op::Const | Op::ConstWide)
    }

    pub(crate) fn is_zero(&self, value: Inst) -> bool {
        self.konst(value) == Some(0)
    }

    /// Whether `value` is the constant with every bit set.
    pub(crate) fn is_ones(&self, value: Inst) -> bool {
        match self.func.const_value(value) {
            Some(constant) => constant == Value::ones(constant.ty()),
            None => false,
        }
    }

    pub(crate) fn single_use(&self, value: Inst) -> bool {
        self.s.uses.count(value) == 1
    }

    /// Known bits of a value of at most 64 bits.
    pub(crate) fn known(&self, value: Inst) -> Bits {
        debug_assert!(self.bits(value) <= 64);
        known::known_bits(self.func, value)
    }

    // ---- building ----

    /// Creates an instruction just before `at`, with `at`'s provenance. Its operands must
    /// dominate `at`.
    pub(crate) fn make(&mut self, at: Inst, data: InstData) -> Inst {
        let inst = self.func.create_inst(data, self.func.inst_va(at));
        self.func.insert_before(inst, at);
        self.s.uses.add_uses_of(self.func, inst);
        self.s.edits += 1;
        self.s.cse_clean = false;
        self.touch(inst);
        inst
    }

    /// A constant of at most 64 bits, created before `at`.
    pub(crate) fn make_const(&mut self, at: Inst, ty: Ty, value: u64) -> Inst {
        self.make(at, InstData::konst(ty, value))
    }

    /// The constant a shift or rotate of a `width`-bit value by `count` uses.
    pub(crate) fn make_count(&mut self, at: Inst, width: u32, count: u32) -> Inst {
        let ty = if width <= 256 { Ty::I8 } else { Ty::I16 };
        self.make_const(at, ty, u64::from(count))
    }

    pub(crate) fn zero_of(&mut self, ty: Ty) -> Rewrite {
        Rewrite::Data(self.func.const_data(&Value::zero(ty)))
    }

    pub(crate) fn ones_of(&mut self, ty: Ty) -> Rewrite {
        Rewrite::Data(self.func.const_data(&Value::ones(ty)))
    }

    // ---- editing ----

    /// Records that `inst` changed (now, on the edit clock) and queues it for a visit.
    pub(crate) fn touch(&mut self, inst: Inst) {
        let s = &mut *self.s;
        if s.epoch.len() <= inst.index() {
            s.epoch.resize(self.func.num_insts(), 0);
            s.stamp.resize(self.func.num_insts(), 0);
        }
        s.epoch[inst.index()] = s.edits;
        s.work.push(inst);
        // An edge argument may have changed (the instruction is touched before it changes).
        if self.func.op(inst).is_terminator()
            && self.func.succ_edges(inst).any(|edge| !self.func.edge_args(edge).is_empty())
        {
            s.params_dirty = true;
        }
    }

    /// Touches every user of `value`: an operand of theirs is about to change.
    pub(crate) fn touch_users(&mut self, value: Inst) {
        // Collect first: touching needs the function, the user list borrows the use table.
        let mut users = core::mem::take(&mut self.s.more_insts);
        users.clear();
        users.extend(self.s.uses.users(value));
        for &user in &users {
            self.touch(user);
        }
        self.s.more_insts = users;
    }

    /// Runs `edit`, which makes `inst` stop using its operands (or some of them), and then
    /// revisits what that affects ([`lost_use`](Self::lost_use)).
    pub(crate) fn releasing_operands(&mut self, inst: Inst, edit: impl FnOnce(&mut Self)) {
        let mut operands = core::mem::take(&mut self.s.released);
        operands.clear();
        self.func.for_each_use(inst, |value| operands.push(value));
        edit(self);
        for &operand in &operands {
            self.lost_use(operand);
        }
        self.s.released = operands;
    }

    /// `value` has just lost a use. Whatever depends on its use count is revisited: the value
    /// itself when it is dead; the remaining user when it is the only one left and `value` is
    /// an operation some rule wants single-use (the complements of De Morgan, the wide operation
    /// under a truncation). A constant with thousands of former users is not worth a walk over
    /// its user list every time it is down to one. (The phases look at the whole function
    /// whenever anything changed, so they need no notice.)
    fn lost_use(&mut self, value: Inst) {
        let count = self.s.uses.count(value);
        let op = self.func.op(value);
        if count == 0 {
            self.touch(value);
            self.s.params_dirty |= op == Op::Param;
        } else if count == 1
            && matches!(op, Op::Not | Op::Add | Op::Sub | Op::Mul | Op::And | Op::Or | Op::Xor | Op::Shl)
        {
            self.touch(value);
            self.touch_users(value);
        }
    }

    /// A block that holds nothing but a jump without arguments can be skipped.
    fn note_shrunk(&mut self, block: fd_ir::Block) {
        if let Some(first) = self.func.first_inst(block)
            && self.func.op(first) == Op::Jump
            && self.func.succ_edges(first).all(|edge| self.func.edge_args(edge).is_empty())
        {
            self.s.cfg_dirty = true;
        }
    }

    /// Removes `inst`, which must have no use left.
    pub(crate) fn remove(&mut self, inst: Inst) {
        debug_assert_eq!(self.s.uses.count(inst), 0);
        self.s.edits += 1;
        let block = self.func.inst_block(inst);
        self.releasing_operands(inst, |this| this.s.uses.remove_inst(this.func, inst));
        if let Some(block) = block {
            self.note_shrunk(block);
        }
    }

    /// Makes every user of `inst` use `value` instead and removes `inst`.
    pub(crate) fn replace_with_value(&mut self, inst: Inst, value: Inst) {
        debug_assert_eq!(self.func.ty(inst), self.func.ty(value));
        if inst == value {
            return;
        }
        self.s.edits += 1;
        self.s.cse_clean = false;
        self.touch_users(inst);
        self.s.uses.replace_all_uses(self.func, inst, value);
        self.remove(inst);
    }

    /// Overwrites `inst` with `data` and revisits it and its users.
    pub(crate) fn replace_with_data(&mut self, inst: Inst, data: InstData) {
        self.s.edits += 1;
        self.s.cse_clean = false;
        self.touch_users(inst);
        self.releasing_operands(inst, |this| this.s.uses.replace_inst(this.func, inst, data));
        self.touch(inst);
    }

    fn apply(&mut self, inst: Inst, rewrite: Rewrite, kind: RuleKind) -> bool {
        match rewrite {
            Keep => return false,
            Rewrite::Value(value) => self.replace_with_value(inst, value),
            Rewrite::Data(data) => self.replace_with_data(inst, data),
        }
        self.s.stats.fired[kind as usize] += 1;
        true
    }

    pub(crate) fn count(&mut self, kind: RuleKind) {
        self.s.stats.fired[kind as usize] += 1;
    }

    // ---- the worklist ----

    /// Queues the instructions to visit in this round, so that the first one of the function is
    /// visited first. The first round visits everything. A later round visits what may behave
    /// differently than at its last visit: an instruction for which something it is computed from
    /// (itself, an operand, an operand of an operand, ...) changed since, and the few
    /// instructions whose rules also look at their neighbours in the block.
    ///
    /// A visit is a function of exactly that: the instruction, the instructions it is computed
    /// from, and their use counts as far as they are one or zero. So an instruction that is
    /// skipped here would be kept as it is by a visit.
    fn seed(&mut self, everything: bool) {
        let s = &mut *self.s;
        s.epoch.resize(self.func.num_insts(), 0);
        s.stamp.resize(self.func.num_insts(), 0);
        if everything {
            for &block in s.cfg.rpo().iter().rev() {
                let mut cursor = self.func.last_inst(block);
                while let Some(inst) = cursor {
                    s.work.push(inst);
                    cursor = self.func.prev_inst(inst);
                }
            }
            return;
        }
        let mut queue = core::mem::take(&mut s.insts);
        queue.clear();
        s.cone.clear();
        s.cone.resize(self.func.num_insts(), 0);
        for &block in s.cfg.rpo() {
            for inst in self.func.block_insts(block) {
                // Operands are defined in dominating positions, which come earlier in this walk.
                let mut latest = s.epoch[inst.index()];
                self.func.for_each_use(inst, |value| latest = latest.max(s.cone[value.index()]));
                s.cone[inst.index()] = latest;
                let neighbours =
                    matches!(self.func.op(inst), Op::UDiv | Op::SDiv | Op::URem | Op::SRem | Op::TrapIf);
                if neighbours || latest > s.stamp[inst.index()] {
                    queue.push(inst);
                }
            }
        }
        for &inst in queue.iter().rev() {
            s.work.push(inst);
        }
        s.insts = queue;
    }

    fn visit(&mut self, inst: Inst) {
        if self.func.inst_block(inst).is_none() {
            return;
        }
        self.s.stats.visits += 1;
        self.s.stamp[inst.index()] = self.s.edits;
        let data = *self.func.inst(inst);
        if self.s.uses.count(inst) == 0 && self.removable_when_unused(inst, &data) {
            self.remove(inst);
            self.count(RuleKind::Dce);
            return;
        }
        if !data.op.is_pure() {
            return self.visit_ordered(inst, &data);
        }
        if matches!(data.op, Op::Const | Op::ConstWide | Op::Undef | Op::EntryReg) {
            return;
        }
        let rewrite = self.fold_constants(inst, &data);
        if self.apply(inst, rewrite, RuleKind::ConstFold) {
            return;
        }
        let (rewrite, kind) = match data.op {
            Op::Add
            | Op::Sub
            | Op::Mul
            | Op::MulHiU
            | Op::MulHiS
            | Op::Neg
            | Op::Not
            | Op::And
            | Op::Or
            | Op::Xor => (self.arithmetic(inst, &data), RuleKind::Algebra),
            Op::Shl | Op::LShr | Op::AShr | Op::Rol | Op::Ror | Op::Bswap => {
                (self.shift(inst, &data), RuleKind::Algebra)
            }
            Op::ZExt | Op::SExt | Op::Trunc | Op::Extract | Op::Insert | Op::Concat => {
                (self.width(inst, &data), RuleKind::Width)
            }
            Op::Shuffle => (self.shuffle(inst, &data), RuleKind::Width),
            Op::ICmp | Op::AddCarry | Op::SubBorrow | Op::AddOverflow | Op::SubOverflow => {
                (self.comparison(inst, &data), RuleKind::Compare)
            }
            Op::Select => (self.select(inst, &data), RuleKind::Select),
            Op::UDiv | Op::SDiv | Op::URem | Op::SRem => (self.division(inst, &data), RuleKind::Division),
            _ => (Keep, RuleKind::Algebra),
        };
        if self.apply(inst, rewrite, kind) {
            return;
        }
        // Rules that look at a whole expression rather than one operation.
        if data.ty == Ty::I1 && data.lane().is_scalar() {
            let rewrite = self.condition(inst, &data);
            if self.apply(inst, rewrite, RuleKind::Compare) {
                return;
            }
        }
        if self.may_end_division_idiom(inst, &data) {
            let rewrite = self.division_idiom(inst, &data);
            self.apply(inst, rewrite, RuleKind::Division);
        }
    }

    /// A cheap filter in front of the division-idiom rules: the last step of a division by a
    /// constant is a shift, a slice, an addition or a subtraction of something that can come
    /// out of the multiplication (or, for the power-of-two forms, of a shift or mask).
    fn may_end_division_idiom(&self, inst: Inst, data: &InstData) -> bool {
        let args = self.func.args(inst);
        let from_product = |value: Inst| {
            matches!(
                self.op(value),
                Op::MulHiU
                    | Op::MulHiS
                    | Op::Mul
                    | Op::LShr
                    | Op::AShr
                    | Op::Trunc
                    | Op::Extract
                    | Op::Add
                    | Op::Select
            )
        };
        match data.op {
            Op::MulHiU => self.is_const(args[1]),
            Op::LShr | Op::AShr => self.is_const(args[1]) && from_product(args[0]),
            Op::Trunc | Op::Extract => from_product(args[0]),
            Op::Add | Op::Sub => args.iter().any(|&arg| {
                matches!(
                    self.op(arg),
                    Op::LShr | Op::AShr | Op::Mul | Op::And | Op::Shl | Op::MulHiU | Op::MulHiS
                )
            }),
            _ => false,
        }
    }

    /// Whether `inst`, which nothing uses, can be deleted.
    fn removable_when_unused(&mut self, inst: Inst, data: &InstData) -> bool {
        match data.op {
            // Premise P7: the fault of a load whose value is unused is not preserved.
            Op::Load => true,
            Op::UDiv | Op::SDiv | Op::URem | Op::SRem => {
                self.division_cannot_trap(inst) || self.trap_is_repeated(inst)
            }
            _ => self.func.is_removable_when_unused(inst),
        }
    }

    /// Folds a pure operation whose operands are all constants, or whose result bits are all
    /// known. `Undef` operands are never constants, so nothing is concluded from them.
    fn fold_constants(&mut self, inst: Inst, data: &InstData) -> Rewrite {
        let args = self.func.args(inst);
        if args.is_empty() {
            return Keep;
        }
        if args.iter().all(|&arg| self.is_const(arg)) {
            let small = data.lane().is_scalar()
                && data.op != Op::Shuffle
                && data.ty.bits() <= 64
                && args.iter().all(|&arg| self.func.op(arg) == Op::Const && self.func.ty(arg).bits() <= 64);
            if small {
                let value = |i: usize| args.get(i).map_or(0, |&arg| self.func.inst(arg).imm());
                let ty = |i: usize| args.get(i).map_or(Ty::I1, |&arg| self.func.ty(arg));
                let result = eval_small(
                    data.op,
                    data.sub,
                    data.ty,
                    data.aux(),
                    value(0),
                    value(1),
                    value(2),
                    ty(0),
                    ty(1),
                );
                return match result {
                    Ok(value) => Rewrite::Data(InstData::konst(data.ty, value)),
                    Err(_) => Keep,
                };
            }
            let mut values = [Value::zero(Ty::I1); 3];
            for (slot, &arg) in values.iter_mut().zip(args) {
                *slot = self.func.const_value(arg).unwrap_or(*slot);
            }
            let count = args.len().min(3);
            let result =
                eval(data.op, data.sub, data.ty, data.aux(), &values[..count], self.func.shuffle_table(inst));
            return match result {
                Ok(value) => Rewrite::Data(self.func.const_data(&value)),
                Err(_) => Keep,
            };
        }
        // Every bit known without every operand being a constant (`x & 0`, `(x << 8) & 0xff`):
        // looked for where a constant operand makes it plausible.
        let masks = matches!(data.op, Op::And | Op::Or | Op::Xor | Op::Shl | Op::LShr | Op::AShr | Op::Mul)
            && args.iter().any(|&arg| self.is_const(arg));
        if masks
            && data.lane().is_scalar()
            && data.ty.bits() <= 64
            && let Some(value) = self.known(inst).as_constant()
        {
            return Rewrite::Data(InstData::konst(data.ty, value));
        }
        Keep
    }

    /// `InstData` of a scalar unary operation.
    pub(crate) fn un(op: Op, ty: Ty, a: Inst) -> Rewrite {
        Rewrite::Data(InstData::unary(op, Sub::NONE, ty, a, 0))
    }

    /// `InstData` of a scalar binary operation.
    pub(crate) fn bin(op: Op, ty: Ty, a: Inst, b: Inst) -> Rewrite {
        Rewrite::Data(InstData::binary(op, Sub::NONE, ty, a, b, 0))
    }

    /// The redundant and the unused block parameters.
    fn parameters(&mut self) {
        debug_assert!(!self.s.cfg_dirty);
        self.s.stats.parameter_runs += 1;
        self.s.params_dirty = false;
        self.s.forward.reset(0);
        self.s.params.find_redundant(self.func, &self.s.cfg, &mut self.s.forward);
        let mut dead = core::mem::take(&mut self.s.dead);
        dead.clear();
        if !self.s.params.replaced().is_empty() {
            self.s.edits += 1;
            self.s.cse_clean = false;
        }
        for i in 0..self.s.params.replaced().len() {
            let (param, _) = self.s.params.replaced()[i];
            // A replacement found early may itself have been replaced since.
            let value = self.s.forward.resolve(self.s.params.replaced()[i].1);
            self.touch_users(param);
            self.s.uses.replace_all_uses(self.func, param, value);
            dead.push(param);
        }
        // Parameters nothing uses, including the ones that only fed parameters removed here.
        for block in self.func.blocks() {
            for param in self.func.block_params(block) {
                if self.s.uses.count(param) == 0 && self.s.forward.resolve(param) == param {
                    dead.push(param);
                }
            }
        }
        let mut next = core::mem::take(&mut self.s.more_dead);
        let mut released = core::mem::take(&mut self.s.insts);
        let mut blocks = core::mem::take(&mut self.s.blocks);
        while !dead.is_empty() {
            next.clear();
            released.clear();
            self.s.edits += 1;
            self.s.cse_clean = false;
            // The terminators whose edges lose an argument change.
            blocks.clear();
            for &param in &dead {
                if let Some(block) = self.func.inst_block(param) {
                    blocks.push(block);
                    for i in 0..self.s.cfg.preds(block).len() {
                        if let Some(terminator) = self.func.terminator(self.s.cfg.preds(block)[i]) {
                            self.touch(terminator);
                        }
                    }
                }
            }
            let s = &mut *self.s;
            s.params.remove_params(self.func, &s.cfg, &dead, |func, arg| {
                s.uses.remove_use(arg);
                if s.uses.count(arg) == 0 && func.op(arg) == Op::Param {
                    next.push(arg);
                } else if s.uses.count(arg) <= 1 {
                    released.push(arg);
                }
            });
            s.stats.fired[RuleKind::Param as usize] += dead.len() as u32;
            // The block, or a predecessor whose jump lost its last argument, may now be
            // nothing but a jump.
            for &block in &blocks {
                self.note_shrunk(block);
                for i in 0..self.s.cfg.preds(block).len() {
                    self.note_shrunk(self.s.cfg.preds(block)[i]);
                }
            }
            for &arg in &released {
                self.lost_use(arg);
            }
            core::mem::swap(&mut dead, &mut next);
        }
        self.s.dead = dead;
        self.s.more_dead = next;
        self.s.insts = released;
        self.s.blocks = blocks;
        // Removing parameters does not make others redundant: the search already saw through
        // the ones it replaced. Arguments it touched raise the flag again only through a
        // terminator, which the removal itself accounts for.
        self.s.params_dirty = false;
    }
}
