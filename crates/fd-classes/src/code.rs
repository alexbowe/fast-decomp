//! What functions do with vtables and `this`, read from their machine code before the
//! function phase (the class model must exist before any function is decompiled: names,
//! headers and the next stages use it).
//!
//! Two steps:
//!
//! 1. [`prescan`]: the bytes of every function are searched for references to an address
//!    point: `lea r64, [rip + d]` (REX.W `8D`, ModRM `00 r 101`), `mov r64, [rip + d]` of a
//!    pointer slot holding it or the start of its group 16 bytes before (mingw's `.refptr`),
//!    and in an image whose absolute addresses are not relocated, any 32-bit immediate equal to
//!    one. A match only makes the function a candidate; step 2 decodes it.
//! 2. [`walk`]: the candidates (and whatever else the caller asks for) are decoded block by
//!    block over their control-flow graph, with a small abstract state per general register:
//!    unknown, `this + k` (the first argument register's entry value), an address point, a
//!    constant, or `new + k` (the result of the function's `n`-th call). The state at a block's
//!    start is the meet over its predecessors (equal or unknown), iterated to a fixpoint (the
//!    lattice has height 2). Recorded, in reverse postorder and instruction order:
//!    - `Store`: an address point written as 8 bytes to `this + k` or `new + k`;
//!    - `Call`: every call and tail call with its target and its first two argument values;
//!    - `Return`: a `ret`, and whether `rax` holds `this` there.
//!
//! What is not followed (values through the stack, vector registers, memory) becomes unknown:
//! an event can be missed, never invented. Calls clobber the ABI's volatile registers.

use fd_core::{BlockEnd, FuncGraph, FuncGraphBuilder, Va};
use fd_data::{View, Word};
use fd_discover::{FuncId, Program};
use iced_x86::{
    Decoder, DecoderOptions, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register,
};
use rayon::prelude::*;

/// Blocks of a function above which it is not walked (constructors are small).
pub const MAX_BLOCKS: usize = 2048;
/// Machine instructions of a function above which it is not walked.
pub const MAX_INSTRUCTIONS: u32 = 40_000;

/// The registers of a call the walker reads: the first two integer arguments, the volatile set.
#[derive(Clone, Copy, Debug)]
pub struct Convention {
    pub arg0: usize,
    pub arg1: usize,
    /// General registers a call may change (by number: rax 0, rcx 1, rdx 2, rbx 3, rsp 4,
    /// rbp 5, rsi 6, rdi 7, r8..r15).
    pub volatile: u16,
}

/// System V: `rdi`, `rsi`; rax rcx rdx rsi rdi r8-r11 volatile.
pub const SYSV: Convention = Convention { arg0: 7, arg1: 6, volatile: 0b0000_1111_1100_0111 };
/// Win64: `rcx`, `rdx`; rax rcx rdx r8-r11 volatile.
pub const WIN64: Convention = Convention { arg0: 1, arg1: 2, volatile: 0b0000_1111_0000_0111 };

/// An abstract register value.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Val {
    #[default]
    Unknown,
    /// The entry value of the first argument register, plus an offset.
    This(i32),
    /// An address point: index into the walk's address points.
    Table(u32),
    Const(i64),
    /// An address of the image that is no address point (a pointer slot's target, a
    /// RIP-relative `lea`): mingw reaches a vtable through `.refptr._ZTV…`, the group's start,
    /// and adds 16.
    Addr(u64),
    /// The result of the function's call number `call` (in address order), plus an offset.
    New {
        call: u16,
        offset: i32,
    },
}

impl Val {
    fn plus(self, delta: i64) -> Val {
        let add = |k: i32| i32::try_from(i64::from(k).checked_add(delta)?).ok();
        match self {
            Val::This(k) => add(k).map_or(Val::Unknown, Val::This),
            Val::New { call, offset } => add(offset).map_or(Val::Unknown, |offset| Val::New { call, offset }),
            Val::Const(c) => c.checked_add(delta).map_or(Val::Unknown, Val::Const),
            Val::Addr(a) => a.checked_add_signed(delta).map_or(Val::Unknown, Val::Addr),
            _ => Val::Unknown,
        }
    }
}

/// What a call goes to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Callee {
    /// A function of the program (its entry).
    Function(u64),
    /// An import (index into `Image::imports`), called through its slot or a thunk.
    Import(u32),
    Indirect,
}

/// Where a stored address point goes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Base {
    This,
    New(u16),
    /// A general register (not the stack pointer) whose value the walk does not know: some
    /// object, at the instruction's displacement. Only evidence that a table is installed
    /// (two such stores need not be into one object).
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Event {
    /// `block`: the basic block, numbered in a preorder of the dominator tree, and `dom_end`
    /// the last number of its subtree: the store's block dominates block `b` when `block <= b
    /// <= dom_end` (so that stores on different paths are not taken for one sequence).
    Store {
        base: Base,
        offset: i32,
        table: u32,
        block: u32,
        dom_end: u32,
    },
    /// `number`: the call's index among the function's calls by address (what `Val::New`
    /// names); `u16::MAX` for a tail call.
    Call {
        site: u64,
        number: u16,
        target: Callee,
        tail: bool,
        arg0: Val,
        arg1: Val,
    },
    Return {
        this: bool,
    },
    /// An address point loaded into a register (`lea`, `mov` of an immediate or of a pointer
    /// slot): the code refers to it.
    Ref {
        table: u32,
    },
}

/// The events of the walked functions.
#[derive(Clone, Debug, Default)]
pub struct CodeFacts {
    /// (function entry, first event, number of events), sorted by entry.
    pub functions: Vec<(u64, u32, u32)>,
    pub events: Vec<Event>,
    /// Functions not walked: too large, or a graph that does not build.
    pub skipped: u32,
}

impl CodeFacts {
    /// The events of the function at `entry` (empty when it was not walked).
    pub fn of(&self, entry: u64) -> &[Event] {
        match self.functions.binary_search_by_key(&entry, |f| f.0) {
            Ok(i) => {
                let (_, first, len) = self.functions[i];
                &self.events[first as usize..(first + len) as usize]
            }
            Err(_) => &[],
        }
    }

    pub fn walked(&self, entry: u64) -> bool {
        self.functions.binary_search_by_key(&entry, |f| f.0).is_ok()
    }
}

/// Whether the absolute 32-bit immediates of `view`'s code can be addresses (no relocations to
/// apply, addresses below 4 GiB).
fn absolute_addresses(view: &View<'_>) -> bool {
    !view.relocatable() && view.span().1 <= u64::from(u32::MAX)
}

/// The functions whose bytes reference one of `aps` (sorted address points): (function,
/// address point index), sorted, without duplicates. See the module documentation.
pub fn prescan(view: &View<'_>, program: &Program, aps: &[u64]) -> Vec<(FuncId, u32)> {
    let (Some(&lo), Some(&hi)) = (aps.first(), aps.last()) else { return Vec::new() };
    let absolute = absolute_addresses(view);
    let find = |target: u64| -> Option<u32> {
        if target < lo || target > hi {
            return None;
        }
        aps.binary_search(&target).ok().map(|i| i as u32)
    };
    let mut out: Vec<(FuncId, u32)> = (0..program.num_functions())
        .into_par_iter()
        .flat_map_iter(|i| {
            let f = program.function(FuncId::from_u32(i as u32));
            let mut hits: Vec<(FuncId, u32)> = Vec::new();
            for (start, end) in f.block_ranges() {
                let bytes = view.bytes_from(start.0);
                let len = bytes.len().min(end.0.saturating_sub(start.0) as usize);
                let bytes = &bytes[..len];
                for at in 0..len {
                    let rest = &bytes[at..];
                    if rest.len() >= 7
                        && (rest[0] == 0x48 || rest[0] == 0x4c)
                        && (rest[1] == 0x8d || rest[1] == 0x8b)
                        && rest[2] & 0xc7 == 0x05
                    {
                        let disp = i32::from_le_bytes([rest[3], rest[4], rest[5], rest[6]]);
                        let next = start.0.wrapping_add(at as u64 + 7);
                        let target = next.wrapping_add_signed(i64::from(disp));
                        let k = if rest[1] == 0x8d {
                            find(target)
                        } else {
                            // `mov r64, [rip + slot]`: a pointer slot holding the address point,
                            // or the start of its Itanium group (mingw's `.refptr._ZTV…`, to
                            // which the code adds 16).
                            match view.word(target) {
                                Some(Word::Slot(t)) => find(t).or_else(|| find(t.wrapping_add(16))),
                                _ => None,
                            }
                        };
                        if let Some(k) = k {
                            hits.push((f.id(), k));
                        }
                    }
                    if absolute && rest.len() >= 4 {
                        let value = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
                        if let Some(k) = find(u64::from(value)) {
                            hits.push((f.id(), k));
                        }
                    }
                }
            }
            hits.sort_unstable();
            hits.dedup();
            hits
        })
        .collect();
    out.sort_unstable();
    out
}

/// The state of the 16 general registers (`0..16`) and the low 64 bits of `xmm0..xmm15` (`16..32`,
/// for compilers that pack a vtable pointer and a zero field into one 16-byte XMM store).
type State = [Val; 32];

fn reg_index(reg: Register) -> Option<usize> {
    let full = reg.full_register();
    let n = full.number();
    (full.is_gpr64() && n < 16).then_some(n)
}

fn xmm_index(reg: Register) -> Option<usize> {
    let full = reg.full_register();
    let n = full.number();
    ((full.is_xmm() || full.is_ymm() || full.is_zmm()) && n < 16).then_some(16 + n)
}

/// Per-thread buffers of the walk.
struct Walker<'a> {
    view: &'a View<'a>,
    program: &'a Program,
    aps: &'a [u64],
    conv: Convention,
    absolute: bool,
    builder: FuncGraphBuilder,
    graph: FuncGraph,
    info: InstructionInfoFactory,
    order: Vec<usize>,
    entry_state: Vec<Option<State>>,
    events: Vec<Event>,
    /// The function's instructions, decoded once; per block its range there.
    insns: Vec<Instruction>,
    block_insns: Vec<(u32, u32)>,
    color: Vec<u8>,
    /// The block being walked.
    block: u32,
    /// Dominators: per block its position in `order`, its immediate dominator, its preorder
    /// interval; the predecessor pairs.
    rpo_index: Vec<u32>,
    idom: Vec<u32>,
    dom: Vec<(u32, u32)>,
    preds: Vec<(u32, u32)>,
}

impl<'a> Walker<'a> {
    fn new(view: &'a View<'a>, program: &'a Program, aps: &'a [u64], conv: Convention) -> Self {
        Walker {
            view,
            program,
            aps,
            conv,
            absolute: absolute_addresses(view),
            builder: FuncGraphBuilder::new(),
            graph: FuncGraph::new(),
            info: InstructionInfoFactory::new(),
            order: Vec::new(),
            entry_state: Vec::new(),
            events: Vec::new(),
            insns: Vec::new(),
            block_insns: Vec::new(),
            color: Vec::new(),
            block: 0,
            rpo_index: Vec::new(),
            idom: Vec::new(),
            dom: Vec::new(),
            preds: Vec::new(),
        }
    }

    fn table(&self, value: u64) -> Option<u32> {
        let (&lo, &hi) = (self.aps.first()?, self.aps.last()?);
        if value < lo || value > hi {
            return None;
        }
        self.aps.binary_search(&value).ok().map(|i| i as u32)
    }

    /// Walks function `id`; `false` when it is not walked.
    fn walk(&mut self, id: FuncId) -> bool {
        self.events.clear();
        let f = self.program.function(id);
        if f.num_blocks() > MAX_BLOCKS || f.num_instructions() > MAX_INSTRUCTIONS {
            return false;
        }
        let t = fd_core::phase!("classes.walk.graph");
        if f.graph(&mut self.builder, &mut self.graph).is_err() {
            return false;
        }
        let loops = self.reverse_postorder();
        drop(t);
        let t = fd_core::phase!("classes.walk.decode");
        self.decode();
        drop(t);
        let _t = fd_core::phase!("classes.walk.passes");
        let n = self.graph.num_blocks();
        self.entry_state.clear();
        self.entry_state.resize(n, None);
        let Some(entry) = self.graph.entry_block() else { return false };
        let mut start = [Val::Unknown; 32];
        start[self.conv.arg0] = Val::This(0);
        self.entry_state[entry.index()] = Some(start);
        // Without a loop, one pass in reverse postorder sees every predecessor of a block
        // before the block.
        if !loops {
            self.pass(true);
            self.number_stores();
            return true;
        }
        // Height-2 lattice: a few rounds settle it. Each round records; the last one's events
        // stand (states only fall, so a round without change is the fixpoint).
        for _ in 0..6 {
            self.events.clear();
            if !self.pass(true) {
                self.number_stores();
                return true;
            }
        }
        // Not settled (cannot happen with a height-2 lattice): nothing is claimed.
        self.events.clear();
        true
    }

    /// Renumbers the blocks of the store events by the dominator tree (see [`Event::Store`]).
    fn number_stores(&mut self) {
        if self.events.iter().filter(|e| matches!(e, Event::Store { .. })).count() < 2 {
            return;
        }
        self.dominator_intervals();
        for e in &mut self.events {
            if let Event::Store { block, dom_end, .. } = e {
                let (pre, last) = self.dom.get(*block as usize).copied().unwrap_or((u32::MAX, 0));
                *block = pre;
                *dom_end = last;
            }
        }
    }

    /// Per block, its preorder number in the dominator tree and the last number of its
    /// subtree (unreachable blocks: `(u32::MAX, 0)`, dominating nothing). Cooper, Harvey and
    /// Kennedy's iteration over the reverse postorder.
    fn dominator_intervals(&mut self) {
        let n = self.graph.num_blocks();
        const NONE: u32 = u32::MAX;
        // Position of each block in the reverse postorder.
        let rpo = &mut self.rpo_index;
        rpo.clear();
        rpo.resize(n, NONE);
        for (i, &b) in self.order.iter().enumerate() {
            rpo[b] = i as u32;
        }
        // Predecessors, as (target, source) pairs sorted by target.
        let preds = &mut self.preds;
        preds.clear();
        for b in 0..n {
            for e in self.graph.succs(fd_core::FgBlock::from_u32(b as u32)) {
                preds.push((e.target.index() as u32, b as u32));
            }
        }
        preds.sort_unstable();
        let idom = &mut self.idom;
        idom.clear();
        idom.resize(n, NONE);
        let Some(&entry) = self.order.first() else { return };
        idom[entry] = entry as u32;
        let intersect = |idom: &[u32], mut a: u32, mut b: u32| {
            while a != b {
                while rpo[a as usize] > rpo[b as usize] {
                    a = idom[a as usize];
                }
                while rpo[b as usize] > rpo[a as usize] {
                    b = idom[b as usize];
                }
            }
            a
        };
        let mut changed = true;
        while changed {
            changed = false;
            for &b in &self.order[1..] {
                let lo = preds.partition_point(|p| (p.0 as usize) < b);
                let mut new = NONE;
                for &(_, p) in preds[lo..].iter().take_while(|p| p.0 as usize == b) {
                    if idom[p as usize] == NONE {
                        continue;
                    }
                    new = if new == NONE { p } else { intersect(idom, p, new) };
                }
                if new != NONE && idom[b] != new {
                    idom[b] = new;
                    changed = true;
                }
            }
        }
        // Preorder of the tree: children after their parent, in reverse postorder.
        let dom = &mut self.dom;
        dom.clear();
        dom.resize(n, (NONE, 0));
        let mut children: Vec<(u32, u32)> = self
            .order
            .iter()
            .filter(|&&b| b != entry && idom[b] != NONE)
            .map(|&b| (idom[b], b as u32))
            .collect();
        children.sort_by_key(|&(parent, b)| (parent, rpo[b as usize]));
        let mut next = 0u32;
        let mut stack: Vec<(u32, bool)> = vec![(entry as u32, false)];
        while let Some((b, done)) = stack.pop() {
            if done {
                dom[b as usize].1 = next - 1;
                continue;
            }
            dom[b as usize].0 = next;
            next += 1;
            stack.push((b, true));
            let lo = children.partition_point(|c| c.0 < b);
            let hi = children.partition_point(|c| c.0 <= b);
            for &(_, c) in children[lo..hi].iter().rev() {
                stack.push((c, false));
            }
        }
    }

    /// The blocks in reverse postorder; whether some edge goes back to a block on the depth
    /// first path (a loop: one pass in this order does not settle the states).
    fn reverse_postorder(&mut self) -> bool {
        self.order.clear();
        let n = self.graph.num_blocks();
        let Some(entry) = self.graph.entry_block() else { return false };
        // 0 new, 1 on the path, 2 done.
        let color = &mut self.color;
        color.clear();
        color.resize(n, 0);
        let mut back = false;
        let mut stack: Vec<(usize, usize)> = vec![(entry.index(), 0)];
        color[entry.index()] = 1;
        while let Some(&mut (block, ref mut next)) = stack.last_mut() {
            let succs = self.graph.succs(fd_core::FgBlock::from_u32(block as u32));
            if let Some(edge) = succs.get(*next) {
                *next += 1;
                let t = edge.target.index();
                match color[t] {
                    0 => {
                        color[t] = 1;
                        stack.push((t, 0));
                    }
                    1 => back = true,
                    _ => {}
                }
            } else {
                color[block] = 2;
                self.order.push(block);
                stack.pop();
            }
        }
        self.order.reverse();
        back
    }

    /// One pass over the blocks in reverse postorder; whether a block's entry state changed.
    /// With `record`, the events are recorded.
    fn pass(&mut self, record: bool) -> bool {
        let mut changed = false;
        for k in 0..self.order.len() {
            let b = self.order[k];
            let Some(mut state) = self.entry_state[b] else { continue };
            let block = fd_core::FgBlock::from_u32(b as u32);
            let data = *self.graph.block(block);
            self.run_block(b, data.end, data.end_kind, &mut state, record);
            for i in 0..self.graph.succs(block).len() {
                let t = self.graph.succs(block)[i].target.index();
                let merged = match self.entry_state[t] {
                    None => state,
                    Some(old) => {
                        let mut m = old;
                        for (r, v) in m.iter_mut().enumerate() {
                            if *v != state[r] {
                                *v = Val::Unknown;
                            }
                        }
                        m
                    }
                };
                if self.entry_state[t] != Some(merged) {
                    self.entry_state[t] = Some(merged);
                    changed = true;
                }
            }
        }
        changed
    }

    /// Decodes every block once.
    fn decode(&mut self) {
        self.insns.clear();
        self.block_insns.clear();
        let mut ins = Instruction::default();
        for b in self.graph.blocks().iter() {
            let first = self.insns.len() as u32;
            let bytes = self.view.bytes_from(b.start.0);
            let len = bytes.len().min(b.end.0.saturating_sub(b.start.0) as usize);
            let mut decoder = Decoder::with_ip(64, &bytes[..len], b.start.0, DecoderOptions::NONE);
            while decoder.can_decode() {
                decoder.decode_out(&mut ins);
                if ins.is_invalid() {
                    break;
                }
                self.insns.push(ins);
            }
            self.block_insns.push((first, self.insns.len() as u32));
        }
    }

    fn run_block(&mut self, b: usize, end: Va, end_kind: BlockEnd, state: &mut State, record: bool) {
        self.block = b as u32;
        let (first, last) = self.block_insns[b];
        for k in first..last {
            let ins = self.insns[k as usize];
            let is_last = ins.next_ip() >= end.0;
            self.step(&ins, is_last, end_kind, state, record);
        }
    }

    fn value(&self, state: &State, ins: &Instruction, op: u32) -> Val {
        match ins.op_kind(op) {
            OpKind::Register => match reg_index(ins.op_register(op)) {
                Some(r) if ins.op_register(op).is_gpr64() => state[r],
                Some(r) if ins.op_register(op).is_gpr32() => match state[r] {
                    Val::Const(c) => Val::Const(c & 0xffff_ffff),
                    _ => Val::Unknown,
                },
                _ => Val::Unknown,
            },
            OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64 => {
                let imm = ins.immediate(op);
                if let Some(t) = self.table(imm)
                    && self.address_ok(ins)
                {
                    return Val::Table(t);
                }
                Val::Const(imm as i64)
            }
            _ => Val::Unknown,
        }
    }

    /// Whether an absolute immediate or displacement of `ins` may be an address.
    fn address_ok(&self, ins: &Instruction) -> bool {
        self.absolute || !self.view.slots_in(ins.ip(), ins.next_ip()).is_empty()
    }

    /// `[base + disp]` with no index and no segment: the base's value plus the displacement.
    fn address(&self, state: &State, ins: &Instruction) -> Val {
        if ins.memory_index() != Register::None || ins.segment_prefix() != Register::None {
            return Val::Unknown;
        }
        match reg_index(ins.memory_base()) {
            Some(r) if ins.memory_base().is_gpr64() => state[r].plus(ins.memory_displacement64() as i64),
            _ => Val::Unknown,
        }
    }

    /// `[r + disp32]` through a general register other than the stack pointer, with no index
    /// and no segment.
    fn unknown_base(&self, ins: &Instruction) -> bool {
        let base = ins.memory_base();
        base.is_gpr64()
            && base != Register::RSP
            && ins.memory_index() == Register::None
            && ins.segment_prefix() == Register::None
            && i32::try_from(ins.memory_displacement64() as i64).is_ok()
    }

    fn call_target(&self, ins: &Instruction) -> Callee {
        if let Some(import) = self.program.import_at(Va(ins.ip())) {
            return Callee::Import(import);
        }
        match ins.op0_kind() {
            OpKind::NearBranch64 => {
                let target = ins.near_branch_target();
                match self
                    .program
                    .function_at(Va(target))
                    .and_then(|f| self.program.function(f).thunk_import())
                {
                    Some(import) => Callee::Import(import),
                    None => Callee::Function(target),
                }
            }
            _ => Callee::Indirect,
        }
    }

    fn call_index(&self, site: u64) -> u16 {
        let calls = self.graph.all_calls();
        let i = calls.partition_point(|c| c.va.0 < site);
        u16::try_from(i).unwrap_or(u16::MAX)
    }

    fn step(&mut self, ins: &Instruction, last: bool, end_kind: BlockEnd, state: &mut State, record: bool) {
        let conv = self.conv;
        match ins.mnemonic() {
            Mnemonic::Call => {
                let target = self.call_target(ins);
                let (arg0, arg1) = (state[conv.arg0], state[conv.arg1]);
                let number = self.call_index(ins.ip());
                if record {
                    self.events.push(Event::Call { site: ins.ip(), number, target, tail: false, arg0, arg1 });
                }
                for (r, v) in state[..16].iter_mut().enumerate() {
                    if conv.volatile & (1 << r) != 0 {
                        *v = Val::Unknown;
                    }
                }
                state[16..].fill(Val::Unknown);
                state[0] = Val::New { call: number, offset: 0 };
                return;
            }
            Mnemonic::Jmp
                if last && matches!(end_kind, BlockEnd::TailCall { .. } | BlockEnd::CondTailCall { .. }) =>
            {
                if record {
                    let target = self.call_target(ins);
                    let (arg0, arg1) = (state[conv.arg0], state[conv.arg1]);
                    self.events.push(Event::Call {
                        site: ins.ip(),
                        number: u16::MAX,
                        target,
                        tail: true,
                        arg0,
                        arg1,
                    });
                }
                return;
            }
            Mnemonic::Ret => {
                if record {
                    self.events.push(Event::Return { this: state[0] == Val::This(0) });
                }
                return;
            }
            _ => {}
        }
        let stored_table = if record && ins.op0_kind() == OpKind::Memory {
            if ins.mnemonic() == Mnemonic::Mov && ins.memory_size().size() == 8 {
                match self.value(state, ins, 1) {
                    Val::Table(table) => Some((table, ins.op1_kind() != OpKind::Register)),
                    _ => None,
                }
            } else if matches!(
                ins.mnemonic(),
                Mnemonic::Movq
                    | Mnemonic::Vmovq
                    | Mnemonic::Movsd
                    | Mnemonic::Vmovsd
                    | Mnemonic::Movlps
                    | Mnemonic::Movlpd
                    | Mnemonic::Vmovlps
                    | Mnemonic::Vmovlpd
                    | Mnemonic::Movups
                    | Mnemonic::Movaps
                    | Mnemonic::Movupd
                    | Mnemonic::Movapd
                    | Mnemonic::Movdqu
                    | Mnemonic::Movdqa
                    | Mnemonic::Vmovups
                    | Mnemonic::Vmovaps
                    | Mnemonic::Vmovupd
                    | Mnemonic::Vmovapd
                    | Mnemonic::Vmovdqu
                    | Mnemonic::Vmovdqa
            ) && matches!(ins.memory_size().size(), 8 | 16 | 32 | 64)
                && ins.op1_kind() == OpKind::Register
                && (ins.op1_register().is_xmm() || ins.op1_register().is_ymm() || ins.op1_register().is_zmm())
            {
                xmm_index(ins.op1_register()).and_then(|x| match state[x] {
                    Val::Table(table) => Some((table, false)),
                    _ => None,
                })
            } else {
                None
            }
        } else {
            None
        };
        if let Some((table, is_imm)) = stored_table {
            let base = self.address(state, ins);
            if is_imm {
                self.events.push(Event::Ref { table });
            }
            match base {
                Val::This(offset) => self.events.push(Event::Store {
                    base: Base::This,
                    offset,
                    table,
                    block: self.block,
                    dom_end: 0,
                }),
                Val::New { call, offset } => self.events.push(Event::Store {
                    base: Base::New(call),
                    offset,
                    table,
                    block: self.block,
                    dom_end: 0,
                }),
                Val::Unknown if self.unknown_base(ins) => self.events.push(Event::Store {
                    base: Base::Other,
                    offset: ins.memory_displacement64() as i64 as i32,
                    table,
                    block: self.block,
                    dom_end: 0,
                }),
                _ => {}
            }
        }
        // Register writes.
        if ins.op_count() == 0 || ins.op0_kind() != OpKind::Register {
            self.clobber_written(ins, state);
            return;
        }
        let dst = ins.op0_register();
        if let Some(x) = xmm_index(dst) {
            let is_vec = |r: Register| r.is_xmm() || r.is_ymm() || r.is_zmm();
            let new = match (ins.mnemonic(), ins.op_count()) {
                (Mnemonic::Movq | Mnemonic::Vmovq, 2)
                    if dst.is_xmm() && ins.op1_kind() == OpKind::Register =>
                {
                    let src = ins.op1_register();
                    if src.is_gpr64() {
                        self.value(state, ins, 1)
                    } else if src.is_xmm() {
                        xmm_index(src).map_or(Val::Unknown, |s| state[s])
                    } else {
                        Val::Unknown
                    }
                }
                (Mnemonic::Movq | Mnemonic::Vmovq, 2)
                    if dst.is_xmm() && ins.op1_kind() == OpKind::Memory && ins.is_ip_rel_memory_operand() =>
                {
                    match self.view.word(ins.ip_rel_memory_address()) {
                        Some(Word::Slot(t)) => self.table(t).map_or(Val::Addr(t), Val::Table),
                        _ => Val::Unknown,
                    }
                }
                (
                    Mnemonic::Movups
                    | Mnemonic::Movaps
                    | Mnemonic::Movupd
                    | Mnemonic::Movapd
                    | Mnemonic::Movdqu
                    | Mnemonic::Movdqa
                    | Mnemonic::Vmovups
                    | Mnemonic::Vmovaps
                    | Mnemonic::Vmovupd
                    | Mnemonic::Vmovapd
                    | Mnemonic::Vmovdqu
                    | Mnemonic::Vmovdqa,
                    2,
                ) if ins.op1_kind() == OpKind::Register && is_vec(ins.op1_register()) => {
                    xmm_index(ins.op1_register()).map_or(Val::Unknown, |s| state[s])
                }
                (Mnemonic::Movsd, 2)
                    if dst.is_xmm() && ins.op1_kind() == OpKind::Register && ins.op1_register().is_xmm() =>
                {
                    xmm_index(ins.op1_register()).map_or(Val::Unknown, |s| state[s])
                }
                (Mnemonic::Vmovsd, 3)
                    if dst.is_xmm() && ins.op2_kind() == OpKind::Register && ins.op2_register().is_xmm() =>
                {
                    xmm_index(ins.op2_register()).map_or(Val::Unknown, |s| state[s])
                }
                // Low 64 bits of the destination are preserved when packing into the high lane.
                (
                    Mnemonic::Punpcklqdq
                    | Mnemonic::Unpcklpd
                    | Mnemonic::Movlhps
                    | Mnemonic::Movhps
                    | Mnemonic::Movhpd,
                    2,
                ) if dst.is_xmm() => state[x],
                (
                    Mnemonic::Vpunpcklqdq
                    | Mnemonic::Vunpcklpd
                    | Mnemonic::Vmovlhps
                    | Mnemonic::Vmovhps
                    | Mnemonic::Vmovhpd,
                    3,
                ) if ins.op1_kind() == OpKind::Register && is_vec(ins.op1_register()) => {
                    xmm_index(ins.op1_register()).map_or(Val::Unknown, |s| state[s])
                }
                (Mnemonic::Shufpd, 3) if dst.is_xmm() && ins.immediate8() & 1 == 0 => state[x],
                (Mnemonic::Vshufpd, 4)
                    if ins.immediate8() & 1 == 0
                        && ins.op1_kind() == OpKind::Register
                        && is_vec(ins.op1_register()) =>
                {
                    xmm_index(ins.op1_register()).map_or(Val::Unknown, |s| state[s])
                }
                (Mnemonic::Pinsrq, 3) if dst.is_xmm() => match ins.immediate8() & 1 {
                    0 => self.value(state, ins, 1),
                    _ => state[x],
                },
                (Mnemonic::Vpinsrq, 4) if dst.is_xmm() => match ins.immediate8() & 1 {
                    0 => self.value(state, ins, 2),
                    _ if ins.op1_kind() == OpKind::Register && ins.op1_register().is_xmm() => {
                        xmm_index(ins.op1_register()).map_or(Val::Unknown, |s| state[s])
                    }
                    _ => Val::Unknown,
                },
                (
                    Mnemonic::Vinserti128
                    | Mnemonic::Vinsertf128
                    | Mnemonic::Vinserti32x4
                    | Mnemonic::Vinsertf32x4
                    | Mnemonic::Vinserti64x2
                    | Mnemonic::Vinsertf64x2
                    | Mnemonic::Vinserti32x8
                    | Mnemonic::Vinsertf32x8
                    | Mnemonic::Vinserti64x4
                    | Mnemonic::Vinsertf64x4,
                    4,
                ) => match ins.immediate8() {
                    0 if ins.op2_kind() == OpKind::Register && is_vec(ins.op2_register()) => {
                        xmm_index(ins.op2_register()).map_or(Val::Unknown, |s| state[s])
                    }
                    imm if imm != 0 && ins.op1_kind() == OpKind::Register && is_vec(ins.op1_register()) => {
                        xmm_index(ins.op1_register()).map_or(Val::Unknown, |s| state[s])
                    }
                    _ => Val::Unknown,
                },
                _ => Val::Unknown,
            };
            state[x] = new;
            return;
        }
        let Some(d) = reg_index(dst) else {
            self.clobber_written(ins, state);
            return;
        };
        let wide = dst.is_gpr64();
        let narrow32 = dst.is_gpr32();
        let new = match (ins.mnemonic(), ins.op_count()) {
            (Mnemonic::Mov, 2) if ins.op1_kind() == OpKind::Memory => {
                // A load of a pointer slot holding an address point (`mov rax, [rip+got]`).
                if wide && ins.is_ip_rel_memory_operand() {
                    match self.view.word(ins.ip_rel_memory_address()) {
                        Some(Word::Slot(t)) => self.table(t).map_or(Val::Addr(t), Val::Table),
                        _ => Val::Unknown,
                    }
                } else {
                    Val::Unknown
                }
            }
            (Mnemonic::Mov, 2) if wide => self.value(state, ins, 1),
            (Mnemonic::Mov, 2) if narrow32 => match self.value(state, ins, 1) {
                Val::Const(c) => Val::Const(c & 0xffff_ffff),
                Val::Table(t) if ins.op1_kind() != OpKind::Register => Val::Table(t),
                _ => Val::Unknown,
            },
            (Mnemonic::Lea, 2) if wide => {
                if ins.is_ip_rel_memory_operand() {
                    let at = ins.ip_rel_memory_address();
                    self.table(at).map_or(Val::Addr(at), Val::Table)
                } else if ins.memory_base() == Register::None
                    && ins.memory_index() == Register::None
                    && self.address_ok(ins)
                {
                    self.table(ins.memory_displacement64()).map_or(Val::Unknown, Val::Table)
                } else {
                    self.address(state, ins)
                }
            }
            (Mnemonic::Add | Mnemonic::Sub, 2) if wide => match self.value(state, ins, 1) {
                Val::Const(c) if ins.op1_kind() != OpKind::Register => {
                    let delta = if ins.mnemonic() == Mnemonic::Sub { c.checked_neg() } else { Some(c) };
                    delta.map_or(Val::Unknown, |delta| state[d].plus(delta))
                }
                _ => Val::Unknown,
            },
            (Mnemonic::Xor | Mnemonic::Sub, 2)
                if ins.op1_kind() == OpKind::Register
                    && reg_index(ins.op1_register()) == Some(d)
                    && (wide || narrow32) =>
            {
                Val::Const(0)
            }
            _ => {
                self.clobber_written(ins, state);
                return;
            }
        };
        // An address moved onto an address point (`add rax, 16`) is that table.
        let new = match new {
            Val::Addr(a) => self.table(a).map_or(new, Val::Table),
            _ => new,
        };
        if record && let Val::Table(table) = new {
            self.events.push(Event::Ref { table });
        }
        // Other registers the instruction writes (none for these forms).
        state[d] = new;
    }

    /// Every general register `ins` writes becomes unknown: its first operand when that is a
    /// register, and for the few instructions that write others implicitly, what iced's
    /// instruction information lists.
    fn clobber_written(&mut self, ins: &Instruction, state: &mut State) {
        if implicit_writer(ins.mnemonic()) {
            let info = self.info.info(ins);
            for used in info.used_registers() {
                if matches!(
                    used.access(),
                    OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
                ) && let Some(r) = reg_index(used.register())
                {
                    state[r] = Val::Unknown;
                }
            }
            return;
        }
        if ins.op_count() > 0
            && ins.op0_kind() == OpKind::Register
            && !reads_only_first(ins.mnemonic())
            && let Some(r) = reg_index(ins.op0_register())
        {
            state[r] = Val::Unknown;
        }
    }
}

/// Instructions whose first operand, a general register, is only read.
fn reads_only_first(m: Mnemonic) -> bool {
    use Mnemonic::*;
    matches!(m, Cmp | Test | Bt | Push | Out | Jmp | Verr | Verw | Lldt | Ltr | Lmsw | Clflush | Prefetchw)
}

/// Instructions that write a general register other than their first operand (or have no
/// explicit operand and write one): the rest write at most their first operand
/// ([`reads_only_first`]: not even that).
fn implicit_writer(m: Mnemonic) -> bool {
    use Mnemonic::*;
    matches!(
        m,
        Mul | Imul
            | Div
            | Idiv
            | Cwd
            | Cdq
            | Cqo
            | Cbw
            | Cwde
            | Cdqe
            | Xchg
            | Xadd
            | Cmpxchg
            | Cmpxchg8b
            | Cmpxchg16b
            | Cpuid
            | Rdtsc
            | Rdtscp
            | Rdrand
            | Rdseed
            | Rdpid
            | Rdpmc
            | Rdmsr
            | Xgetbv
            | Syscall
            | Sysenter
            | Movsb
            | Movsw
            | Movsd
            | Movsq
            | Stosb
            | Stosw
            | Stosd
            | Stosq
            | Lodsb
            | Lodsw
            | Lodsd
            | Lodsq
            | Scasb
            | Scasw
            | Scasd
            | Scasq
            | Cmpsb
            | Cmpsw
            | Cmpsd
            | Cmpsq
            | Insb
            | Insw
            | Insd
            | Outsb
            | Outsw
            | Outsd
            | In
            | Lahf
            | Loop
            | Loope
            | Loopne
            | Jrcxz
            | Jecxz
            | Enter
            | Leave
            | Pushf
            | Popf
            | Pushfq
            | Popfq
            | Xlatb
            | Mulx
            | Rdfsbase
            | Rdgsbase
            | Pcmpistri
            | Pcmpestri
            | Pcmpistrm
            | Pcmpestrm
            | Vpcmpistri
            | Vpcmpestri
            | Crc32
            | Monitor
            | Mwait
            | Xsave
            | Xrstor
            | Xsaveopt
            | Xsavec
            | Xsaves
            | Xrstors
            | Rdsspq
            | Rdsspd
    )
}

/// A this-adjusting thunk at `va`: `add|sub|lea` of the first argument register `this`, then
/// `jmp target` (a non-virtual thunk, MSVC's adjustor), or Itanium's virtual thunk `mov r10,
/// [rdi]; add rdi, [r10 + d]; jmp target` (adjustment unknown: 0). Returns (target, adjust).
pub fn this_thunk(view: &View<'_>, program: &Program, this: Register, va: u64) -> Option<(u64, i64)> {
    if let Some(id) = program.function_at(Va(va))
        && let Some(fd_discover::Thunk::ThisAdjust { target, delta }) = program.function(id).thunk()
    {
        return Some((target.0, i64::from(delta)));
    }
    let bytes = view.bytes_from(va);
    let bytes = &bytes[..bytes.len().min(24)];
    let mut decoder = Decoder::with_ip(64, bytes, va, DecoderOptions::NONE);
    let mut adjust = 0i64;
    for _ in 0..4 {
        if !decoder.can_decode() {
            return None;
        }
        let ins = decoder.decode();
        match ins.mnemonic() {
            Mnemonic::Add | Mnemonic::Sub if ins.op0_register() == this => match ins.op1_kind() {
                OpKind::Immediate8to64 | OpKind::Immediate32to64 => {
                    let v = ins.immediate32() as i32 as i64;
                    adjust += if ins.mnemonic() == Mnemonic::Sub { -v } else { v };
                }
                // `add rdi, [r10 - 24]`: a virtual thunk's dynamic part.
                OpKind::Memory if ins.memory_base() == Register::R10 => {}
                _ => return None,
            },
            Mnemonic::Lea
                if ins.op0_register() == this
                    && ins.memory_base() == this
                    && ins.memory_index() == Register::None =>
            {
                adjust += ins.memory_displacement64() as i64;
            }
            Mnemonic::Mov
                if ins.op0_register() == Register::R10
                    && ins.op1_kind() == OpKind::Memory
                    && ins.memory_base() == this
                    && ins.memory_displacement64() == 0 => {}
            Mnemonic::Jmp if ins.op0_kind() == OpKind::NearBranch64 => {
                let target = ins.near_branch_target();
                return (program.function_at(Va(target)).is_some() && target != va)
                    .then_some((target, adjust));
            }
            _ => return None,
        }
    }
    None
}

/// Walks `functions` (any order, duplicates allowed) on the current rayon pool.
pub fn walk(
    view: &View<'_>,
    program: &Program,
    aps: &[u64],
    conv: Convention,
    functions: &[FuncId],
) -> CodeFacts {
    let mut ids = functions.to_vec();
    ids.sort_unstable();
    ids.dedup();
    let results: Vec<Option<(u64, Vec<Event>)>> = ids
        .par_iter()
        .map_init(
            || Walker::new(view, program, aps, conv),
            |w, &id| {
                if !w.walk(id) {
                    return None;
                }
                Some((program.function(id).entry().0, w.events.clone()))
            },
        )
        .collect();
    let mut facts = CodeFacts::default();
    for r in results {
        match r {
            Some((entry, events)) => {
                let first = facts.events.len() as u32;
                facts.events.extend(events);
                facts.functions.push((entry, first, facts.events.len() as u32 - first));
            }
            None => facts.skipped += 1,
        }
    }
    facts
}
