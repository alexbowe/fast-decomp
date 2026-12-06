//! Rotated loops: `if (c) { do { body } while (c') }` printed as `while (c) { body }`.
//!
//! Compilers turn `while (c(x)) body` into a guard `if (c(x0))` around a `do { body } while
//! (c(x'))`. The two forms are the same program when the guard tests, on the values the loop
//! starts from, exactly what the latch tests on the values of the next iteration, and nothing
//! but the loop's entry copies runs between the guard and the loop. This module proves that on
//! the lowered expressions themselves, which already stand where they may be evaluated
//! (section 3 of `docs/internals/EMIT.md`):
//!
//! - the latch test `L` reads, at the end of an iteration, what the next one starts with (a
//!   `do-while` is only printed when its back edge has no copies or they run in front of the
//!   test, `hoisted_test`), so evaluated at the top of the loop it gives the same value;
//! - the guard test `G` must be `L` with every header variable the entry copies assign replaced
//!   by the copy's source, and equal elsewhere: then `L` at the top of the first iteration (after
//!   the copies, which touch no memory) is `G`;
//! - when the guard fails, the `while` form still runs the entry copies, so their variables must
//!   be dead where the guard's other arm goes, which is also where the loop exits.

use fd_ir::{Block, Edge, IntCC, Op, Sub};
use fd_structure::{LoopForm, Node, NodeId, Transfer};

use super::{Class, Lower};
use crate::ast::{Body, Expr, ExprId, Stmt, VarId, VarKind};

impl Lower<'_, '_> {
    /// Replaces the `if` whose arms are `lists` (built from `then_body` and `else_body`, with
    /// test `test` and first arm edges `edges`) by `copies; while (c) { .. }` when that is the
    /// same program. Returns whether it did (the statements are then in `out`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn rotated_while(
        &mut self,
        then_body: NodeId,
        else_body: NodeId,
        test: ExprId,
        lists: [Body; 2],
        edges: [Option<Edge>; 2],
        out: &mut Body,
    ) -> bool {
        let regions = self.regions;
        let (arm, body_node) = match (then_body.expand(), else_body.expand()) {
            (Some(body), None) => (0, body),
            (None, Some(body)) => (1, body),
            _ => return false,
        };
        // The arm is the loop between blocks (a pre-header, an exit block); what they print is
        // checked on the statements below.
        let mut loops =
            regions.body(body_node).filter(|&node| !matches!(regions.node(node), Node::Block { .. }));
        let (Some(loop_node), None) = (loops.next(), loops.next()) else { return false };
        let Node::Loop { index, body } = regions.node(loop_node) else { return false };
        if regions.loops().get(index as usize).is_none_or(|info| info.form != LoopForm::DoWhile) {
            return false;
        }
        let Some(last) = lists[arm].last() else { return false };
        let Stmt::DoWhile { body: loop_body, cond: latch } = self.ast.stmt(last) else { return false };
        let Some(latch_node) = regions.body(body).last() else { return false };
        let Node::If { cond: latch_cond, .. } = regions.node(latch_node) else { return false };
        // The loop's statement is the arm's last: after the loop nothing runs (the exit edge and
        // the blocks after the loop print nothing), so both ways out of the `if` reach its
        // follow, the block the other arm enters.
        let (Some(_), Some(skip)) = (self.loop_test(loop_node, latch_cond, true), edges[1 - arm]) else {
            return false;
        };
        let follow = self.func.edge_target(skip);
        if regions.transfer(skip) != Transfer::Next {
            return false;
        }
        // The entry copies: plain assignments of header variables, no temporary.
        let mut copies = core::mem::take(&mut self.t.rotate_copies);
        copies.clear();
        let mut at = lists[arm].first;
        let mut fits = true;
        while at != last {
            match self.ast.stmt(at) {
                Stmt::Assign { var, value }
                    if self.ast.vars[var].kind != VarKind::Temp && speculatable(self.ast, value) =>
                {
                    copies.push((var, value))
                }
                _ => fits = false,
            }
            at = self.ast.stmts[at].next;
        }
        // Every source reads what the guard read: no copy reads a variable another one assigns.
        let mut reads = core::mem::take(&mut self.t.move_reads);
        reads.clear();
        for &(_, source) in &copies {
            super::build::collect_reads(self.ast, source, &mut reads);
        }
        fits = fits && !reads.iter().any(|read| copies.iter().any(|&(dest, _)| dest == *read));
        self.t.move_reads = reads;
        // The other arm may print copies, if they are entry copies too: the `while` form runs
        // them on that path as well. The variables of the other entry copies must be dead there.
        let mut skipped = core::mem::take(&mut self.t.rotate_skipped);
        skipped.clear();
        let mut at = lists[1 - arm].first;
        while let Some(stmt) = at.expand() {
            match self.ast.stmt(stmt) {
                Stmt::Assign { var, value }
                    if copies
                        .iter()
                        .any(|&(dest, source)| dest == var && self.same_test(source, value, &[])) =>
                {
                    skipped.push(var)
                }
                _ => fits = false,
            }
            at = self.ast.stmts[stmt].next;
        }
        fits = fits && copies.iter().all(|&(var, _)| skipped.contains(&var) || self.dead_at(var, follow));
        self.t.rotate_skipped = skipped;
        let enter = if arm == 0 { test } else { self.negate(test) };
        fits = fits && self.same_test(latch, enter, &copies);
        if fits {
            let va = self.ast.stmts[last].va;
            let mut at = lists[arm].first;
            while at != last {
                let next = self.ast.stmts[at].next;
                out.push(self.ast, at);
                at = next;
            }
            self.push(out, Stmt::While { cond: latch, body: loop_body }, va);
            self.stats.rotated += 1;
        }
        self.t.rotate_copies = copies;
        fits
    }

    /// Whether assigning `var` on the way to `block` changes nothing: no value of its class is
    /// live into the block, and no parameter of the block lives in it.
    pub(super) fn dead_at(&self, var: VarId, block: Block) -> bool {
        // Without live ranges nothing is known.
        if self.stats.coalesce_skipped
            || self.opts.no_coalesce
            || self.t.live_start.len() != self.t.cand_value.len() + 1
        {
            return false;
        }
        let func = self.func;
        if func
            .block_params(block)
            .any(|param| self.t.class[param] == Class::Param && self.t.var[param] == var)
        {
            return false;
        }
        (0..self.t.cand_value.len() as u32).all(|cand| {
            self.t.var[self.t.cand_value[cand as usize]] != var
                || !self.live_entry(cand, block).is_some_and(|entry| entry.live_in)
        })
    }

    /// Whether `latch` (read at the end of an iteration) and `guard` (read before the entry
    /// `copies`) test the same: equal expressions, except that a variable the copies assign is
    /// matched by the copy's source.
    fn same_test(&self, latch: ExprId, guard: ExprId, copies: &[(VarId, ExprId)]) -> bool {
        let ast = &*self.ast;
        if let Expr::Var(var) = ast.expr(latch)
            && let Some(&(_, source)) = copies.iter().find(|&&(dest, _)| dest == var)
        {
            return ast.ty(latch) == ast.ty(guard) && self.same_test(source, guard, &[]);
        }
        if ast.ty(latch) != ast.ty(guard) {
            return false;
        }
        match (ast.expr(latch), ast.expr(guard)) {
            (Expr::Var(a), Expr::Var(b)) => a == b,
            (Expr::Const(a), Expr::Const(b)) => a == b,
            (Expr::ConstWide(_), Expr::ConstWide(_)) => ast.const_value(latch) == ast.const_value(guard),
            (Expr::FrameAddr(a), Expr::FrameAddr(b)) => a == b,
            (Expr::Load(a), Expr::Load(b)) | (Expr::Not(a), Expr::Not(b)) => self.same_test(a, b, copies),
            (Expr::And(a, b), Expr::And(c, d)) | (Expr::Or(a, b), Expr::Or(c, d)) => {
                self.same_test(a, c, copies) && self.same_test(b, d, copies)
            }
            (Expr::Op { op, sub, aux, args }, Expr::Op { op: op2, sub: sub2, aux: aux2, args: args2 })
                if op == op2 =>
            {
                let same_args = |x: &[ExprId; 3], y: &[ExprId; 3]| {
                    x.iter().zip(y).all(|(&a, &b)| {
                        a.is_none() == b.is_none() && (a.is_none() || self.same_test(a, b, copies))
                    })
                };
                let tables = op != Op::Shuffle || ast.shuffle_table(latch) == ast.shuffle_table(guard);
                if sub == sub2 && aux == aux2 && tables && same_args(&args, &args2) {
                    return true;
                }
                // A comparison written the other way round: `n > i` is `i < n`.
                let swapped = IntCC::from_raw(sub.kind()).map(|cc| Sub::new(cc.swapped() as u8, sub.lane()));
                op == Op::ICmp && swapped == Some(sub2) && same_args(&[args[1], args[0], args[2]], &args2)
            }
            _ => false,
        }
    }
}

/// Whether `expr` may run speculatively in front of the guard: no calls, no memory loads,
/// no intrinsics, no trapping arithmetic, and no embedded assignments.
fn speculatable(ast: &crate::Ast, expr: ExprId) -> bool {
    let inner = |e: ExprId| e.is_none() || speculatable(ast, e);
    match ast.expr(expr) {
        Expr::Const(_) | Expr::ConstWide(_) | Expr::Var(_) | Expr::FrameAddr(_) | Expr::Undef(_) => true,
        Expr::Op { op, args, .. } => {
            !op.may_trap() && args[..crate::ast::op_arity(op).min(3)].iter().all(|&a| inner(a))
        }
        Expr::Not(a) => inner(a),
        Expr::And(a, b) | Expr::Or(a, b) => inner(a) && inner(b),
        Expr::Load(_) | Expr::Call(_) | Expr::Intrinsic { .. } | Expr::Seq { .. } => false,
    }
}
