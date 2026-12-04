//! The whole-program class flow (CLASSES.md part 2, "The class flow"): which C++ class the
//! objects in parameters, results, fields, globals and frame slots hold, from what the
//! functions store, pass and return, solved once after the bottom-up pass on compact
//! per-function records, and given back to the functions whose text changes (the second pass,
//! `TypeContext::flow`).
//!
//! The merge of two classes is their nearest common ancestor through primary bases (`join`):
//! a field holding a `Control` here and a `Node2D` there holds a `CanvasItem`; unrelated classes
//! give no class (the lattice's top, absorbing). Everything is presentation (`likely`).
//!
//! Memory is named by *cells*: a field of a class (`Field`: the class that owns the bytes, as
//! layouts attribute them, and the offset), a global (`Global`: its address), a frame slot of
//! one function (local to its record), and what a parameter points to (`DerefIn`: what the
//! callers' cells hold there, `DerefOut`: what the function stores there). A call passing the
//! address of a cell (`&local`, `&this->member`, `&global`, a pointer it received) connects
//! the callee's parameter cells with it: so `Ref<T>` results returned through a hidden slot and
//! objects filled in through a pointer reach the caller's frame slot or field.

use std::sync::atomic::{AtomicU16, Ordering};

use fd_analysis::types::FLOW_SLOTS;
use std::time::Instant;

use fd_analysis::types::{FlowKind, Types};
use fd_classes::{ClassId, ClassIndex};
use fd_discover::FuncId;
use fd_ir::Inst;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::classtypes::ClassTypes;

/// The lattice: no evidence, conflicting evidence (unrelated classes), or a class (`c + 2`).
const BOTTOM: u32 = 0;
const TOP: u32 = 1;

fn class_of(v: u32) -> Option<ClassId> {
    (v >= 2).then(|| ClassId(v - 2))
}

fn value(c: ClassId) -> u32 {
    c.0.saturating_add(2)
}

/// Evaluations of one function's record beyond which it is no longer re-evaluated (the solve
/// is monotone except where a base's class moves past a field's owner; this bounds it).
const MAX_EVALUATIONS: u32 = 64;

/// Rounds of the local fixpoint inside one record (chains of loads `a->b->c`, frame slots).
const LOCAL_ROUNDS: usize = 8;

/// Offsets a parameter's pointee is read or written at, per slot, beyond which the others are
/// not connected with the callers' cells (a function walking a large structure).
const MAX_DEREFS: usize = 32;

/// No class, no local.
const NONE: u32 = u32::MAX;

/// `FlowRecord::of`'s bit of a function's result in its `unknown` byte.
const UNKNOWN_RESULT: u16 = 1 << 8;

/// One local of a record: its value (the first pass's instruction), the class the function's
/// own evidence gives it, flags, the parameter slots whose entry value it is, how far its
/// accesses reach, and the virtual calls through it.
#[derive(Clone, Copy, Debug)]
struct LocalRec {
    value: u32,
    class: u32,
    /// (Saturated at `u16::MAX`: an access that far fits no class smaller than that.)
    extent: u16,
    slots: u16,
    vcalls: u16,
    flags: u8,
    params: u8,
}

const THIS: u8 = 1;
const PRINTED: u8 = 2;
/// A parameter or the result (its class changes the signature).
const SIGNATURE: u8 = 4;

/// One fact of a record: the local (`NONE` for the facts about a call), what kind, and its
/// operands (slot; callee, class or base local; offset or address).
#[derive(Clone, Copy, Debug)]
struct FactRec {
    /// The local (`LOCAL_NONE` for the facts about a call) in the low 24 bits, the kind in
    /// the next 5, the slot in the top 3.
    head: u32,
    a: u32,
    b: u32,
}

/// No local, in `FactRec::head`.
const LOCAL_NONE: u32 = (1 << 24) - 1;

impl FactRec {
    fn new(local: u32, kind: u8, slot: u8, a: u32, b: u32) -> Option<FactRec> {
        let local = if local == NONE { LOCAL_NONE } else { local };
        (local <= LOCAL_NONE && slot < 8 && kind < 32).then(|| FactRec {
            head: local | u32::from(kind) << 24 | u32::from(slot) << 29,
            a,
            b,
        })
    }

    /// The local (`NONE` for none).
    fn local(&self) -> u32 {
        match self.head & LOCAL_NONE {
            LOCAL_NONE => NONE,
            l => l,
        }
    }

    fn kind(&self) -> u8 {
        (self.head >> 24 & 31) as u8
    }

    fn slot(&self) -> u8 {
        (self.head >> 29) as u8
    }
}

const K_PARAM: u8 = 0;
const K_RESULT: u8 = 1;
const K_LOAD: u8 = 2;
const K_FRAME_LOAD: u8 = 3;
const K_GLOBAL_LOAD: u8 = 4;
const K_BUILT: u8 = 5;
const K_ARG: u8 = 6;
const K_ARG_FIELD: u8 = 7;
const K_ARG_FRAME: u8 = 8;
const K_ARG_GLOBAL: u8 = 9;
const K_STORE: u8 = 10;
const K_FRAME_STORE: u8 = 11;
const K_GLOBAL_STORE: u8 = 12;
const K_RETURN: u8 = 13;
const K_FORWARD: u8 = 14;
const K_VRESULT: u8 = 15;
const K_VARG: u8 = 16;
const K_VARG_OTHER: u8 = 17;
const K_ARG_OTHER: u8 = 18;
const K_STORE_OTHER: u8 = 19;
const K_FRAME_STORE_OTHER: u8 = 20;
const K_GLOBAL_STORE_OTHER: u8 = 21;
const K_RETURN_OTHER: u8 = 22;
const K_UNKNOWN: u8 = 23;
const K_COPY: u8 = 24;
/// A call through a global's code pointer (source; `b` the global), and a code pointer stored
/// into a global (`a` the function, `b` the global).
const K_CODE_RESULT: u8 = 26;
const K_GLOBAL_CODE: u8 = 27;
/// A library or allocation function's result: a source of no class (dropped from records).
const K_FRESH: u8 = 25;

/// A virtual call's slot and vtable pointer offset in a fact's `b`: (slot, offset / 8).
fn vslot(slot: u32, offset: i32) -> Option<u32> {
    let offset = u32::try_from(offset).ok().filter(|o| o % 8 == 0 && o / 8 < 1 << 16)?;
    (slot < 1 << 16).then_some(slot | (offset / 8) << 16)
}

/// What one function contributes, kept from its first pass until the solve.
#[derive(Clone, Debug, Default)]
pub(crate) struct FlowRecord {
    /// The class of the first pass's result structure (`NONE`: none), and whether the function
    /// returns a value the flow sees (a `Return` or `Forward` fact).
    result_class: u32,
    returns: bool,
    /// It has frame facts (its frame slots are computed at each evaluation).
    frame: bool,
    /// A local's sources read another local or the frame (`Load`, `VResult`, `FrameLoad`):
    /// its locals need more than one round of their local fixpoint.
    linked: bool,
    locals: Box<[LocalRec]>,
    /// The facts that give a local its class (`is_source`), sorted by local.
    sources: Box<[FactRec]>,
    /// The others (where the locals' classes go), sorted by local (the facts about calls last).
    sinks: Box<[FactRec]>,
}

/// The kinds of fact a local's class comes from (the others say where it goes).
fn is_source(kind: u8) -> bool {
    matches!(
        kind,
        K_PARAM
            | K_RESULT
            | K_VRESULT
            | K_BUILT
            | K_UNKNOWN
            | K_LOAD
            | K_FRAME_LOAD
            | K_GLOBAL_LOAD
            | K_COPY
            | K_FRESH
            | K_CODE_RESULT
    )
}

impl FlowRecord {
    /// The record of a function's type facts; `None` when it has none. Globals are named by
    /// their offset from the image base.
    /// What reaches a parameter or the result that is no object (`ArgOther`, `ReturnOther`)
    /// is not kept in the record: it sets `unknown`'s bit of the callee's slot (bits 0 to 5) or
    /// of the function's result (bit 6).
    pub(crate) fn of(
        program: &fd_discover::Program,
        image: &fd_image::Image,
        id: FuncId,
        types: &Types,
        unknown: &[AtomicU16],
    ) -> Option<FlowRecord> {
        if types.flow.is_empty() {
            return None;
        }
        let local =
            |v: Inst| types.flow_locals.binary_search_by_key(&v, |l| l.value).map_or(NONE, |i| i as u32);
        let func = |va: fd_core::Va| program.function_at(va).map(FuncId::as_u32);
        // A global cell is in writable data (constants, strings and tables are no cells).
        let rva = |va: fd_core::Va| {
            let writable = image.mapping_at(va.0).is_some_and(|m| m.perm.writable());
            let rva = va.0.checked_sub(image.image_base()).and_then(|r| u32::try_from(r).ok());
            rva.filter(|&r| r != NONE && writable)
        };
        let mut facts = Vec::with_capacity(types.flow.len());
        let mut params = vec![0u8; types.flow_locals.len()];
        for f in &types.flow {
            let (kind, slot, a, b) = match f.kind {
                FlowKind::Param(k) => (K_PARAM, k, 0, 0),
                FlowKind::Result(t) => (K_RESULT, 0, func(t).unwrap_or(NONE), 0),
                FlowKind::Load { base, offset } => (K_LOAD, 0, local(base), offset),
                FlowKind::FrameLoad(o) => (K_FRAME_LOAD, 0, 0, o as u32),
                FlowKind::GlobalLoad(va) => (K_GLOBAL_LOAD, 0, 0, rva(va).unwrap_or(NONE)),
                FlowKind::Built(c) => (K_BUILT, 0, c, 0),
                FlowKind::Arg { callee, slot } => (K_ARG, slot, func(callee).unwrap_or(NONE), 0),
                FlowKind::ArgField { callee, slot, offset } => {
                    (K_ARG_FIELD, slot, func(callee).unwrap_or(NONE), offset)
                }
                FlowKind::ArgFrame { callee, slot, offset, .. } => {
                    (K_ARG_FRAME, slot, func(callee).unwrap_or(NONE), offset as u32)
                }
                FlowKind::ArgGlobal { callee, slot, address } => {
                    (K_ARG_GLOBAL, slot, func(callee).unwrap_or(NONE), rva(address).unwrap_or(NONE))
                }
                FlowKind::Store { base, offset } => (K_STORE, 0, local(base), offset),
                FlowKind::FrameStore(o) => (K_FRAME_STORE, 0, 0, o as u32),
                FlowKind::GlobalStore(va) => (K_GLOBAL_STORE, 0, 0, rva(va).unwrap_or(NONE)),
                FlowKind::Return => (K_RETURN, 0, 0, 0),
                FlowKind::Forward(t) => (K_FORWARD, 0, func(t).unwrap_or(NONE), 0),
                FlowKind::VResult { object, offset, slot } => {
                    (K_VRESULT, 0, local(object), vslot(slot, offset).unwrap_or(NONE))
                }
                FlowKind::VArg { object, offset, slot, arg } => {
                    (K_VARG, arg, local(object), vslot(slot, offset).unwrap_or(NONE))
                }
                FlowKind::VArgOther { object, offset, slot, arg } => {
                    (K_VARG_OTHER, arg, local(object), vslot(slot, offset).unwrap_or(NONE))
                }
                FlowKind::ArgOther { callee, slot } => (K_ARG_OTHER, slot, func(callee).unwrap_or(NONE), 0),
                FlowKind::StoreOther { base, offset } => (K_STORE_OTHER, 0, local(base), offset),
                FlowKind::FrameStoreOther(o) => (K_FRAME_STORE_OTHER, 0, 0, o as u32),
                FlowKind::GlobalStoreOther(va) => (K_GLOBAL_STORE_OTHER, 0, 0, rva(va).unwrap_or(NONE)),
                FlowKind::ReturnOther => (K_RETURN_OTHER, 0, 0, 0),
                FlowKind::Unknown(why) => (K_UNKNOWN, 0, u32::from(why), 0),
                FlowKind::Copy(from) => (K_COPY, 0, local(from), 0),
                FlowKind::Fresh => (K_FRESH, 0, 0, 0),
                FlowKind::CodeResult(global) => (K_CODE_RESULT, 0, 0, rva(global).unwrap_or(NONE)),
                FlowKind::GlobalStoreConst { global, constant } => match func(constant) {
                    Some(f) => (K_GLOBAL_CODE, 0, f, rva(global).unwrap_or(NONE)),
                    None => (K_GLOBAL_STORE_OTHER, 0, 0, rva(global).unwrap_or(NONE)),
                },
            };
            match kind {
                K_ARG_OTHER => {
                    if let Some(u) = unknown.get(a as usize) {
                        u.fetch_or(1 << slot.min(7), Ordering::Relaxed);
                    }
                    continue;
                }
                K_RETURN_OTHER => {
                    if let Some(u) = unknown.get(id.index()) {
                        u.fetch_or(UNKNOWN_RESULT, Ordering::Relaxed);
                    }
                    continue;
                }
                _ => {}
            }
            let local = if f.kind.without_local() { NONE } else { local(f.value) };
            let missing = match kind {
                K_LOAD | K_STORE | K_STORE_OTHER | K_COPY => a == NONE,
                K_RESULT | K_ARG | K_ARG_FIELD | K_ARG_FRAME | K_ARG_OTHER | K_FORWARD => a == NONE,
                K_ARG_GLOBAL | K_VRESULT | K_VARG | K_VARG_OTHER => a == NONE || b == NONE,
                K_GLOBAL_LOAD | K_GLOBAL_STORE | K_GLOBAL_STORE_OTHER | K_CODE_RESULT => b == NONE,
                K_GLOBAL_CODE => a == NONE || b == NONE,
                _ => false,
            };
            if missing || (!f.kind.without_local() && local == NONE) {
                continue;
            }
            if kind == K_PARAM
                && let Some(p) = params.get_mut(local as usize)
            {
                *p |= 1 << slot.min(7);
            }
            facts.extend(FactRec::new(local, kind, slot, a, b));
        }
        facts.sort_by_key(|f| f.local());
        facts.retain(|f| f.kind() != K_FRESH);
        let locals = types
            .flow_locals
            .iter()
            .zip(&params)
            .map(|(l, &params)| LocalRec {
                value: l.value.as_u32(),
                class: l.class.unwrap_or(NONE),
                flags: if l.this { THIS } else { 0 }
                    | if l.printed { PRINTED } else { 0 }
                    | if l.signature { SIGNATURE } else { 0 },
                // What a parameter with a class of its own points to is that class's fields.
                params: if l.class.is_none() { params } else { 0 },
                extent: l.extent.min(u32::from(u16::MAX)) as u16,
                slots: l.slots.min(u32::from(u16::MAX)) as u16,
                vcalls: l.vcalls.min(u32::from(u16::MAX)) as u16,
            })
            .collect();
        let returns = facts.iter().any(|f| matches!(f.kind(), K_RETURN | K_FORWARD));
        let frame =
            facts.iter().any(|f| matches!(f.kind(), K_FRAME_STORE | K_FRAME_STORE_OTHER | K_ARG_FRAME));
        let linked = facts.iter().any(|f| matches!(f.kind(), K_LOAD | K_VRESULT | K_FRAME_LOAD | K_COPY));
        let (sources, sinks): (Vec<FactRec>, Vec<FactRec>) = facts.iter().partition(|f| is_source(f.kind()));
        Some(FlowRecord {
            result_class: types.result_class.unwrap_or(NONE),
            returns,
            frame,
            linked,
            locals,
            sources: sources.into(),
            sinks: sinks.into(),
        })
    }

    fn facts(&self) -> usize {
        self.sources.len() + self.sinks.len()
    }

    fn bytes(&self) -> usize {
        self.locals.len() * size_of::<LocalRec>() + self.facts() * size_of::<FactRec>()
    }
}

/// What the solve found, for the statistics.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct FlowStats {
    /// Functions with a record, their locals and facts, and the records' bytes.
    pub records: u64,
    pub locals: u64,
    pub facts: u64,
    pub bytes: u64,
    /// Record evaluations of the solve, and functions that reached the evaluation bound.
    pub evaluations: u64,
    pub capped: u64,
    /// Parameters (function and slot), results and cells (fields, globals, parameters'
    /// pointees) with a class, and those whose evidence conflicts (unrelated classes).
    pub params: u64,
    pub params_conflict: u64,
    pub results: u64,
    pub results_conflict: u64,
    pub fields: u64,
    pub fields_conflict: u64,
    pub globals: u64,
    pub derefs: u64,
    /// Printed values the flow gives a class their own evidence did not (or a more derived
    /// one), the virtual calls through them, and the functions processed again for them.
    pub typed: u64,
    pub refined: u64,
    /// Results printed with the class of the join of what they return.
    pub results_typed: u64,
    pub receivers: u64,
    pub functions: u64,
    /// Of them, those with a virtual call whose receiver gets a class, and those processed
    /// again for nothing else (no return or kind demand, no virtual call arguments).
    pub functions_receivers: u64,
    pub functions_only: u64,
    /// A value typed by the flow whose accesses or slots lie beyond its class (a downcast in
    /// the code): narrowed to the one class of the subtree they fit, or left without a class.
    /// Functions shown to be non-virtual methods of a class by their callers' objects, and
    /// those whose callers' objects have one class without the function's own use of it
    /// telling the class from its bases (not attributed).
    pub methods: u64,
    pub methods_or_base: u64,
    pub narrowed: u64,
    pub downcasts: u64,
    /// Loads and stores at a field beyond the base's known size (no field of that class).
    pub beyond: u64,
    /// Rounds of the solve (each evaluates the records whose inputs changed in the round
    /// before), those of its first phase, and per round (the first 8) the virtual calls whose
    /// object has a class at its end (before the checks of the final pass).
    pub rounds_total: u64,
    pub rounds_phase1: u64,
    pub rounds: [u64; 8],
    pub seconds: f64,
    /// The virtual calls through a value of the records that has no class at the end (and no
    /// class of the function's own), by why ([`Untyped`]).
    pub untyped: [u64; Untyped::COUNT],
}

/// Why a virtual call's object has no class at the end of the solve: the first of its sources
/// that gives the top (or, when none does, that gives nothing), as the statistics count them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Untyped {
    /// A class flows in, but the object is used beyond it and no single derived class fits.
    Downcast,
    /// Sources of unrelated classes.
    Conflict,
    /// The value comes from where no cell names ([`fd_analysis::types::FlowKind::Unknown`]).
    Element,
    CallerFrame,
    Load,
    UnsourcedField,
    Indirect,
    Call,
    Entry,
    /// A parameter: callers not all known; a caller passing something that is no object; the
    /// callers' classes conflict or one is unknown; no caller passes a class.
    ParamCallers,
    ParamOther,
    ParamTop,
    ParamNone,
    /// A field of an object whose class is not known (and that is no parameter's pointee).
    FieldUntypedBase,
    FieldBeyond,
    FieldTop,
    FieldNone,
    PointeeTop,
    PointeeNone,
    FrameTop,
    FrameNone,
    GlobalTop,
    GlobalNone,
    ResultTop,
    ResultNone,
    VResultObject,
    VResultTop,
    VResultNone,
    NoSource,
}

impl Untyped {
    pub const COUNT: usize = 29;
    pub const ALL: [Untyped; Untyped::COUNT] = [
        Untyped::Downcast,
        Untyped::Conflict,
        Untyped::Element,
        Untyped::CallerFrame,
        Untyped::Load,
        Untyped::UnsourcedField,
        Untyped::Indirect,
        Untyped::Call,
        Untyped::Entry,
        Untyped::ParamCallers,
        Untyped::ParamOther,
        Untyped::ParamTop,
        Untyped::ParamNone,
        Untyped::FieldUntypedBase,
        Untyped::FieldBeyond,
        Untyped::FieldTop,
        Untyped::FieldNone,
        Untyped::PointeeTop,
        Untyped::PointeeNone,
        Untyped::FrameTop,
        Untyped::FrameNone,
        Untyped::GlobalTop,
        Untyped::GlobalNone,
        Untyped::ResultTop,
        Untyped::ResultNone,
        Untyped::VResultObject,
        Untyped::VResultTop,
        Untyped::VResultNone,
        Untyped::NoSource,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Untyped::Downcast => "downcast",
            Untyped::Conflict => "conflict",
            Untyped::Element => "element",
            Untyped::CallerFrame => "caller-frame",
            Untyped::Load => "load",
            Untyped::UnsourcedField => "field-of-unsourced",
            Untyped::Indirect => "indirect-result",
            Untyped::Call => "call-result",
            Untyped::Entry => "entry-register",
            Untyped::ParamCallers => "param-callers-unknown",
            Untyped::ParamOther => "param-non-object",
            Untyped::ParamTop => "param-top",
            Untyped::ParamNone => "param-none",
            Untyped::FieldUntypedBase => "field-untyped-base",
            Untyped::FieldBeyond => "field-beyond-size",
            Untyped::FieldTop => "field-top",
            Untyped::FieldNone => "field-none",
            Untyped::PointeeTop => "pointee-top",
            Untyped::PointeeNone => "pointee-none",
            Untyped::FrameTop => "frame-top",
            Untyped::FrameNone => "frame-none",
            Untyped::GlobalTop => "global-top",
            Untyped::GlobalNone => "global-none",
            Untyped::ResultTop => "result-top",
            Untyped::ResultNone => "result-none",
            Untyped::VResultObject => "vresult-untyped-object",
            Untyped::VResultTop => "vresult-top",
            Untyped::VResultNone => "vresult-none",
            Untyped::NoSource => "no-source",
        }
    }
}

/// The solution: per function, the values of its first pass to give a class in the second.
#[derive(Default)]
pub(crate) struct FlowSolution {
    /// (function, value, class), sorted.
    pub assignments: Vec<(u32, u32, u32)>,
    /// The fields holding objects of a class: ((owner class, offset), class), sorted.
    pub fields: Vec<((u32, u32), ClassId)>,
    /// The non-virtual methods the callers' objects show (CLASSES.md section 14b):
    /// (function, class), sorted.
    pub methods: Vec<(u32, u32)>,
    pub stats: FlowStats,
}

/// The value of the assignment that says a function is a method of the class
/// (`FlowSolution::methods`); the worker takes it out of the values of the type stage.
pub(crate) const METHOD_VALUE: u32 = u32::MAX - 1;

/// The nearest common ancestor of two classes through primary bases.
pub(crate) fn join(types: &ClassTypes, a: ClassId, b: ClassId) -> Option<ClassId> {
    let mut at = Some(a);
    for _ in 0..64 {
        match at {
            Some(c) if types.is_primary_ancestor(c, b) => return Some(c),
            Some(c) => at = types.primary_base(c),
            None => break,
        }
    }
    None
}

impl FlowSolution {
    /// The values of function `f` to type, (value, class), sorted by value (`Inst::NONE`, the
    /// result, last).
    pub(crate) fn of(&self, f: FuncId) -> impl Iterator<Item = (Inst, u32)> + '_ {
        let f = f.as_u32();
        let start = self.assignments.partition_point(|a| a.0 < f);
        self.assignments[start..].iter().take_while(move |a| a.0 == f).map(|a| (Inst::from_u32(a.1), a.2))
    }
}

/// The class hierarchy as the solve asks it.
struct Hierarchy<'a> {
    index: &'a ClassIndex,
    types: &'a ClassTypes,
}

impl Hierarchy<'_> {
    /// The nearest common ancestor through primary bases, or `TOP`.
    fn join(&self, a: u32, b: u32) -> u32 {
        if a == b || b == BOTTOM {
            return a;
        }
        if a == BOTTOM {
            return b;
        }
        let (Some(x), Some(y)) = (class_of(a), class_of(b)) else { return TOP };
        join(self.types, x, y).map_or(TOP, value)
    }

    /// `d` is `b` or derives from it through primary bases.
    fn derives(&self, d: ClassId, b: ClassId) -> bool {
        self.types.is_primary_ancestor(b, d)
    }

    fn size(&self, c: ClassId) -> Option<u32> {
        self.index.get(c)?.size
    }

    /// The class whose layout holds the 8 bytes at `offset` of an object of class `c`: the
    /// most-base class of the primary chain whose known size they start in (layouts attribute
    /// fields to bases the same way), else `c`; `None` when `c`'s own known size does not hold
    /// them.
    fn owner(&self, c: ClassId, offset: u32) -> Option<ClassId> {
        let end = u64::from(offset) + 8;
        if self.size(c).is_some_and(|s| end > u64::from(s)) {
            return None;
        }
        let mut owner = c;
        let mut at = self.types.primary_base(c);
        for _ in 0..64 {
            let Some(b) = at else { break };
            // (A field that starts inside a base's size is the base's, as `classdecl` says.)
            if self.size(b).is_some_and(|s| offset < s) {
                owner = b;
            }
            at = self.types.primary_base(b);
        }
        Some(owner)
    }

    /// An object of class `c` can have the local's accesses and virtual calls: they lie inside
    /// its known size and its primary table (a class whose table the image does not have says
    /// nothing about slots; one without a vtable pointer has none).
    fn fits(&self, c: ClassId, l: &LocalRec) -> bool {
        let slots = match self.types.slot_count(c) {
            0 if self.types.is_polymorphic(c) => u32::MAX,
            n => n,
        };
        self.size(c).is_none_or(|s| u32::from(l.extent) <= s) && u32::from(l.slots) <= slots
    }
}

/// A cell of the whole program (frame slots are local to a record).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Node {
    /// (owner class, offset).
    Field(u32, u32),
    /// Offset from the image base.
    Global(u32),
    /// (function, slot, offset): what its callers' cells hold where its parameter points.
    DerefIn(u32, u8, u32),
    /// (function, slot, offset): what it stores where its parameter points.
    DerefOut(u32, u8, u32),
    /// A function's result (its value is in `State::results`; this names its readers through
    /// virtual calls).
    Result(u32),
}

/// What the solve needs about the program besides the records.
pub(crate) struct ProgramFacts<'a> {
    /// Per function: its parameters (bits 0 to 7, the flow's slots) and its result (`UNKNOWN_RESULT`) that
    /// something other than an object reaches (`FlowRecord::of`).
    pub unknown: &'a [AtomicU16],
    /// Per function: every caller is known (its parameters' classes, and what they point to,
    /// come from them), or it is a virtual method (they come from the calls through its slot
    /// whose receiver's class is known, and from its direct callers: the slot is the contract).
    pub known_callers: &'a [bool],
    /// Per function: the class model gives it no role and every caller is known: what its
    /// callers pass as the first argument may show it a method (section 14b).
    pub method_candidate: &'a [bool],
    /// The function at an address.
    pub function_at: &'a (dyn Fn(u64) -> Option<FuncId> + Sync),
    /// The 8 bytes a global (by its offset from the image base) holds when the image is
    /// loaded (`None`: not in the file).
    pub initial: &'a (dyn Fn(u32) -> Option<u64> + Sync),
}

/// Solves the records (by function id; `None`: no record) with the class model.
pub(crate) fn solve(
    records: &[Option<&FlowRecord>],
    program: &ProgramFacts<'_>,
    index: &ClassIndex,
    types: &ClassTypes,
) -> FlowSolution {
    let clock = Instant::now();
    let h = Hierarchy { index, types };
    let n = records.len();
    let mut stats = FlowStats::default();
    for r in records.iter().flatten() {
        stats.records += 1;
        stats.locals += r.locals.len() as u64;
        stats.facts += r.facts() as u64;
        stats.bytes += r.bytes() as u64;
    }
    let t = fd_core::phase!("flow.prepare");
    // Every function's (slot, offset) list, one after the other: its cells are dense.
    let (deref_keys, deref_start) = derefs(records);
    let mut state = State {
        h: &h,
        records,
        program,
        params: vec![BOTTOM; n * FLOW_SLOTS],
        results: vec![BOTTOM; n],
        cells: FxHashMap::default(),
        deref_in: vec![BOTTOM; deref_keys.len()],
        deref_out: vec![BOTTOM; deref_keys.len()],
        deref_keys,
        deref_start,
        extra_derefs: FxHashMap::default(),
        readers: FxHashMap::default(),
        subscribed: FxHashSet::default(),
        result_readers: Csr::default(),
        global_readers: FxHashMap::default(),
        callers: Csr::default(),
        code: FxHashMap::default(),
        implementations: FxHashMap::default(),
        pool: Vec::new(),
        queue: std::collections::VecDeque::new(),
        queued: vec![false; n],
        unknown_sinks: vec![false; n],
        evaluations: vec![0; n],
        classes: Vec::new(),
        frame: Vec::new(),
        spare_frame: Vec::new(),
        reading: None,
        unknown_is_none: false,
        counting: false,
        round: 0,
        typed_receivers: vec![0; n],
        receivers_typed: 0,
        stats: &mut stats,
    };
    // Phase 1: what flows from the sources (a value without a class says nothing yet). Phase
    // 2: what has no class at the fixpoint is not known, and a cell, parameter or result it
    // reaches has none either (the lattice's top, which then flows on).
    state.static_readers();
    // Seed class-field cells from class metadata (e.g. Delphi `vmtFieldTable` typed fields).
    for c in index.ids() {
        for f in index.fields(c) {
            if let Some(target) = f.class {
                let owner = h.owner(c, f.offset).unwrap_or(c);
                state.cells.insert(Node::Field(owner.0, f.offset), target.0);
            }
        }
    }
    for (f, u) in program.unknown.iter().enumerate() {
        let u = u.load(Ordering::Relaxed);
        for k in 0..FLOW_SLOTS {
            if u & (1 << k) != 0 {
                state.params[f * FLOW_SLOTS + k] = TOP;
            }
        }
        if u & UNKNOWN_RESULT != 0 {
            state.results[f] = TOP;
        }
    }
    drop(t);
    let t = fd_core::phase!("flow.rounds");
    for phase in 0..2 {
        state.unknown_is_none = phase == 1;
        // Phase 2 starts from the records a value without a class flows out of.
        for (f, r) in records.iter().enumerate() {
            if r.is_some() && (phase == 0 || state.unknown_sinks[f]) {
                state.push(f as u32);
            }
        }
        // In rounds: the records queued when a round starts (what changed in the round before
        // reaches its readers in the next).
        while !state.queue.is_empty() {
            for _ in 0..state.queue.len() {
                let Some(f) = state.queue.pop_front() else { break };
                state.queued[f as usize] = false;
                if state.evaluations[f as usize] >= MAX_EVALUATIONS {
                    continue;
                }
                state.evaluations[f as usize] += 1;
                state.evaluate(f, true);
            }
            if let Some(slot) = state.stats.rounds.get_mut(state.round) {
                *slot = state.receivers_typed;
            }
            state.round += 1;
        }
        state.stats.rounds_phase1 =
            state.stats.rounds_phase1.max(if phase == 0 { state.round as u64 } else { 0 });
    }
    state.stats.rounds_total = state.round as u64;
    state.stats.evaluations = state.evaluations.iter().map(|&e| u64::from(e)).sum();
    state.stats.capped = state.evaluations.iter().filter(|&&e| e >= MAX_EVALUATIONS).count() as u64;

    drop(t);
    let t = fd_core::phase!("flow.final");
    // The final classes of every record's printed values.
    state.counting = true;
    let mut assignments = Vec::new();
    let mut methods = Vec::new();
    for f in 0..n {
        let Some(r) = records[f] else { continue };
        state.evaluate(f as u32, false);
        let before = assignments.len();
        let (mut receiver, mut signature) = (false, false);
        let candidate = program.method_candidate.get(f).copied().unwrap_or(false);
        let first_param = |i: usize| {
            r.sources.iter().any(|s| s.kind() == K_PARAM && s.slot() == 0 && s.local() as usize == i)
        };
        // A method by its callers' objects (section 14b): every caller passes an object of
        // class `c` in the first argument (the function is a method of `c` or of one of its
        // bases), and the function's own use of it is `c`'s, not a base's: `c` has no base at
        // offset 0, or the accesses or virtual calls reach beyond the base's. (The function's
        // own lower bound, an object it passes to a method of `c`, was measured as evidence
        // too: on OpenTTD it found 5 methods and 61 functions that are none or another
        // class's; not used.)
        let method =
            |stats: &mut FlowStats, methods: &mut Vec<(u32, u32)>, i: usize, l: &LocalRec, c: ClassId| {
                let own = match types.primary_base(c) {
                    None => true,
                    Some(b) => {
                        let slots = types.slot_count(b);
                        h.size(b).is_some_and(|s| u32::from(l.extent) > s)
                            || (slots > 0 && u32::from(l.slots) > slots)
                    }
                };
                // (On an Itanium image a function returning its first argument returns a class
                // by value through it: no `this`.)
                let returned =
                    types.itanium && r.sinks.iter().any(|s| s.kind() == K_RETURN && s.local() as usize == i);
                if own && !returned {
                    methods.push((f as u32, c.0));
                    stats.methods += 1;
                } else if !returned {
                    stats.methods_or_base += 1;
                }
            };
        for (i, l) in r.locals.iter().enumerate() {
            if l.vcalls > 0 && l.class == NONE && l.flags & THIS == 0 && state.classes[i] < 2 {
                let why = state.untyped(f as u32, r, i);
                state.stats.untyped[why as usize] += u64::from(l.vcalls);
            }
            let Some(c) = class_of(state.classes[i]) else { continue };
            if l.flags & PRINTED == 0 || l.flags & THIS != 0 {
                continue;
            }
            let first = (l.class != NONE).then_some(ClassId(l.class));
            let refines = first.is_some_and(|p| p != c && h.derives(c, p));
            if first.is_some() && !refines {
                continue;
            }
            let class = if h.fits(c, l) {
                c
            } else {
                // The code uses the object beyond its class: a more derived class, provable
                // only when one class of the subtree (and its descendants) fits.
                let fitting: Vec<ClassId> =
                    index.subtree(c).into_iter().filter(|&d| h.derives(d, c) && h.fits(d, l)).collect();
                let minimal: Vec<ClassId> = fitting
                    .iter()
                    .copied()
                    .filter(|&d| !fitting.iter().any(|&e| e != d && h.derives(d, e)))
                    .collect();
                match minimal[..] {
                    [one] if first.is_none_or(|p| h.derives(one, p)) => {
                        state.stats.narrowed += 1;
                        one
                    }
                    _ => {
                        state.stats.downcasts += 1;
                        if first.is_none() {
                            state.stats.untyped[Untyped::Downcast as usize] += u64::from(l.vcalls);
                        }
                        continue;
                    }
                }
            };
            if refines {
                state.stats.refined += 1;
            } else {
                state.stats.typed += 1;
            }
            state.stats.receivers += u64::from(l.vcalls);
            receiver |= l.vcalls > 0;
            signature |= l.flags & SIGNATURE != 0;
            assignments.push((f as u32, l.value, class.0));
            if candidate && class == c && first_param(i) {
                method(state.stats, &mut methods, i, l, c);
            }
        }
        if methods.last().is_some_and(|m| m.0 == f as u32) {
            signature = true;
            assignments.push((f as u32, METHOD_VALUE, methods[methods.len() - 1].1));
        }
        // The result: the join of what every return gives, when the first pass printed another.
        if let Some(c) = class_of(state.results[f]).filter(|c| r.returns && c.0 != r.result_class) {
            signature = true;
            state.stats.results_typed += 1;
            assignments.push((f as u32, NONE, c.0));
        }
        // A function is processed again when a virtual call or its signature shows a class
        // (the other values' classes change only their declared structure's name).
        if receiver || signature {
            state.stats.functions += 1;
            state.stats.functions_receivers += u64::from(receiver);
        } else {
            assignments.truncate(before);
            if methods.last().is_some_and(|m| m.0 == f as u32) {
                methods.pop();
            }
        }
    }
    assignments.sort_unstable();
    for (k, &v) in state.params.iter().enumerate() {
        if program.known_callers.get(k / FLOW_SLOTS).copied().unwrap_or(false) {
            match v {
                TOP => state.stats.params_conflict += 1,
                v if v >= 2 => state.stats.params += 1,
                _ => {}
            }
        }
    }
    for &v in &state.results {
        match v {
            TOP => state.stats.results_conflict += 1,
            v if v >= 2 => state.stats.results += 1,
            _ => {}
        }
    }
    let mut counts = [0u64; 4];
    let mut fields = Vec::new();
    let derefs_typed = state.deref_in.iter().chain(&state.deref_out).filter(|&&v| v >= 2).count();
    counts[3] += derefs_typed as u64;
    let extra = state
        .extra_derefs
        .iter()
        .map(|(&(g, k, o, out), &v)| (if out { Node::DerefOut(g, k, o) } else { Node::DerefIn(g, k, o) }, v));
    for (node, v) in state.cells.iter().map(|(n, v)| (*n, *v)).chain(extra) {
        match (&node, v) {
            (Node::Field(..), TOP) => counts[0] += 1,
            (_, TOP | BOTTOM) => {}
            (&Node::Field(c, o), _) => {
                counts[1] += 1;
                fields.extend(class_of(v).map(|v| ((c, o), v)));
            }
            (Node::Global(_), _) => counts[2] += 1,
            (Node::DerefIn(..) | Node::DerefOut(..), _) => counts[3] += 1,
            (Node::Result(_), _) => {}
        }
    }
    fields.sort_unstable();
    drop(state);
    drop(t);
    stats.fields_conflict = counts[0];
    stats.fields = counts[1];
    stats.globals = counts[2];
    stats.derefs = counts[3];
    stats.seconds = clock.elapsed().as_secs_f64();
    FlowSolution { assignments, fields, methods, stats }
}

/// The class a frame slot holds (`frame` sorted by offset).
fn frame_at(frame: &[(i32, u32)], at: i32) -> u32 {
    frame.binary_search_by_key(&at, |f| f.0).map_or(BOTTOM, |i| frame[i].1)
}

/// Flat compressed-sparse-row adjacency list (`u32 -> &[u32]`), avoiding per-key `Vec` allocations.
#[derive(Default)]
struct Csr {
    starts: Vec<u32>,
    data: Vec<u32>,
}

impl Csr {
    fn build(n: usize, pairs: &[(u32, u32)]) -> Self {
        let mut starts = vec![0u32; n + 1];
        for &(k, _) in pairs {
            if (k as usize) < n {
                starts[k as usize + 1] += 1;
            }
        }
        for i in 0..n {
            starts[i + 1] += starts[i];
        }
        let total = starts[n] as usize;
        let mut data = vec![0u32; total];
        let mut cursor = starts[..n].to_vec();
        for &(k, v) in pairs {
            if (k as usize) < n {
                let pos = &mut cursor[k as usize];
                data[*pos as usize] = v;
                *pos += 1;
            }
        }
        // Sort and deduplicate each bucket in place, compacting into `data`.
        let mut write = 0usize;
        for i in 0..n {
            let lo = starts[i] as usize;
            let hi = starts[i + 1] as usize;
            starts[i] = write as u32;
            if lo == hi {
                continue;
            }
            data[lo..hi].sort_unstable();
            let mut prev = u32::MAX;
            for r in lo..hi {
                let v = data[r];
                if v != prev {
                    data[write] = v;
                    write += 1;
                    prev = v;
                }
            }
        }
        starts[n] = write as u32;
        data.truncate(write);
        Self { starts, data }
    }

    #[inline]
    fn get(&self, k: u32) -> &[u32] {
        let Some(&lo) = self.starts.get(k as usize) else { return &[] };
        let Some(&hi) = self.starts.get(k as usize + 1) else { return &[] };
        &self.data[lo as usize..hi as usize]
    }
}

/// Per function, the (slot, offset) its parameters' pointees are read or written at: the
/// loads and stores through a local that is a parameter's entry value, and, to a fixpoint,
/// those of the callees it passes such a local (or an address into it) to. Sorted, at most
/// `MAX_DEREFS` per slot, returned directly as CSR `(keys, starts)`.
fn derefs(records: &[Option<&FlowRecord>]) -> (Vec<(u8, u32)>, Vec<u32>) {
    let n = records.len();
    let mut sets: Vec<Vec<(u8, u32)>> = vec![Vec::new(); n];
    // (function, its slot, callee, the callee's slot, offset added).
    let mut passes: Vec<(u32, u8, u32, u8, u32)> = Vec::new();
    for (f, r) in records.iter().enumerate() {
        let Some(r) = r else { continue };
        // (`passes` keeps the order of the sinks: the fixpoint below is bounded.)
        for fact in r.sources.iter().chain(r.sinks.iter()) {
            let Some(base) = r.locals.get(fact.local() as usize) else { continue };
            let (into, offset) = match fact.kind() {
                K_LOAD | K_STORE | K_STORE_OTHER => match r.locals.get(fact.a as usize) {
                    Some(b) => {
                        let mut p = b.params;
                        while p != 0 {
                            let k = p.trailing_zeros() as u8;
                            p &= p - 1;
                            sets[f].push((k, fact.b));
                        }
                        continue;
                    }
                    None => continue,
                },
                K_ARG => (fact.a, 0),
                K_ARG_FIELD => (fact.a, fact.b),
                _ => continue,
            };
            let mut p = base.params;
            while p != 0 {
                let k = p.trailing_zeros() as u8;
                p &= p - 1;
                passes.push((f as u32, k, into, fact.slot(), offset));
            }
        }
    }
    for list in &mut sets {
        if list.len() > 1 {
            normalize(list);
        }
    }
    // To a fixpoint (bounded: every set is bounded). Reuse one scratch buffer across all edges.
    let mut add: Vec<(u8, u32)> = Vec::new();
    for _ in 0..8 {
        let mut changed = false;
        for &(f, k, g, slot, offset) in &passes {
            let Some(src) = sets.get(g as usize) else { continue };
            if src.is_empty() {
                continue;
            }
            add.clear();
            for &(s, o) in src {
                if s == slot {
                    add.push((k, o.wrapping_add(offset)));
                }
            }
            if add.is_empty() {
                continue;
            }
            let list = &mut sets[f as usize];
            let before = list.len();
            for &d in &add {
                if list.binary_search(&d).is_err() {
                    list.push(d);
                }
            }
            if list.len() != before {
                normalize(list);
                changed |= list.len() != before;
            }
        }
        if !changed {
            break;
        }
    }
    let total: usize = sets.iter().map(Vec::len).sum();
    let mut deref_start = Vec::with_capacity(n + 1);
    let mut deref_keys = Vec::with_capacity(total);
    for list in &sets {
        deref_start.push(deref_keys.len() as u32);
        deref_keys.extend_from_slice(list);
    }
    deref_start.push(deref_keys.len() as u32);
    (deref_keys, deref_start)
}

/// Sorted, distinct, at most `MAX_DEREFS` offsets per slot.
fn normalize(list: &mut Vec<(u8, u32)>) {
    list.sort_unstable();
    list.dedup();
    let mut kept = 0;
    let mut last = u8::MAX;
    list.retain(|&(k, _)| {
        if k != last {
            last = k;
            kept = 0;
        }
        kept += 1;
        kept <= MAX_DEREFS
    });
}

struct State<'a, 's> {
    h: &'a Hierarchy<'a>,
    records: &'a [Option<&'a FlowRecord>],
    program: &'a ProgramFacts<'a>,
    /// Per function and integer argument slot, per function: the class that flows there.
    params: Vec<u32>,
    results: Vec<u32>,
    /// Fields and globals (the parameters' pointees are in `deref_in` and `deref_out`).
    cells: FxHashMap<Node, u32>,
    /// Per function, its `derefs` (sorted (slot, offset), at most `MAX_DEREFS` per slot): the
    /// entries of `g` are `deref_keys[deref_start[g]..deref_start[g + 1]]`, and the cells of
    /// entry `i` are `deref_in[i]` and `deref_out[i]`.
    deref_keys: Vec<(u8, u32)>,
    deref_start: Vec<u32>,
    deref_in: Vec<u32>,
    deref_out: Vec<u32>,
    /// The pointee cells at offsets beyond a function's `derefs`: (function, slot, offset,
    /// out).
    extra_derefs: FxHashMap<(u32, u8, u32, bool), u32>,
    /// Per cell, the functions that read it (subscribed as their reads resolve).
    readers: FxHashMap<Node, Vec<u32>>,
    subscribed: FxHashSet<(Node, u32)>,
    result_readers: Csr,
    /// The records reading a global (a load, an address passed to a callee reading through
    /// it), and per function the records passing it an address (what it stores there is
    /// theirs).
    global_readers: FxHashMap<u32, Vec<u32>>,
    callers: Csr,
    /// Per global holding a code pointer some call goes through: the functions stored there
    /// (sorted), `None` when something else is (another constant, a value, its address passed).
    code: FxHashMap<u32, Option<Vec<u32>>>,
    /// Per (class, vtable slot and offset): the functions a call through it can reach, a range
    /// of `pool`.
    implementations: FxHashMap<(u32, u32), (u32, u32)>,
    pool: Vec<u32>,
    queue: std::collections::VecDeque<u32>,
    queued: Vec<bool>,
    /// Per record: at its last evaluation a value without a class flowed somewhere.
    unknown_sinks: Vec<bool>,
    evaluations: Vec<u32>,
    /// The classes of the record being evaluated, per local, and its frame slots' contents.
    classes: Vec<u32>,
    frame: Vec<(i32, u32)>,
    spare_frame: Vec<(i32, u32)>,
    /// The function whose evaluation subscribes to what it reads (`None`: the final pass).
    reading: Option<u32>,
    /// Phase 2: a value without a class flows as the top (no class for what it reaches).
    unknown_is_none: bool,
    /// The final evaluation: count what it finds.
    counting: bool,
    /// The round of the solve; per record, the virtual calls through its objects that have a
    /// class at its last evaluation, and their sum.
    round: usize,
    typed_receivers: Vec<u32>,
    receivers_typed: u64,
    stats: &'s mut FlowStats,
}

impl State<'_, '_> {
    /// `result_readers`, `global_readers`, `callers`, and `code`, from a single pass over the records.
    fn static_readers(&mut self) {
        let n = self.records.len();
        let mut result_pairs: Vec<(u32, u32)> = Vec::new();
        let mut caller_pairs: Vec<(u32, u32)> = Vec::new();
        let mut code: FxHashMap<u32, Option<Vec<u32>>> = FxHashMap::default();
        for (f, r) in self.records.iter().enumerate() {
            let Some(r) = r else { continue };
            let f = f as u32;
            for fact in r.sources.iter().chain(r.sinks.iter()) {
                match fact.kind() {
                    K_RESULT | K_FORWARD => result_pairs.push((fact.a, f)),
                    K_CODE_RESULT => {
                        code.entry(fact.b).or_insert_with(|| Some(Vec::new()));
                    }
                    K_GLOBAL_LOAD => self.global_readers.entry(fact.b).or_default().push(f),
                    K_ARG | K_ARG_FIELD | K_ARG_FRAME | K_ARG_GLOBAL => {
                        caller_pairs.push((fact.a, f));
                        if fact.kind() == K_ARG_GLOBAL {
                            for i in self.slot_derefs(fact.a, fact.slot()) {
                                let (_, o) = self.deref(fact.a, i);
                                self.global_readers.entry(fact.b.wrapping_add(o)).or_default().push(f);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        self.result_readers = Csr::build(n, &result_pairs);
        self.callers = Csr::build(n, &caller_pairs);
        for list in self.global_readers.values_mut() {
            list.sort_unstable();
            list.dedup();
        }
        if !code.is_empty() {
            self.finish_code_pointers(code);
        }
    }

    /// Populates `code`: the globals calls go through, and what is stored there (by the records,
    /// and in the image before the program runs).
    fn finish_code_pointers(&mut self, mut code: FxHashMap<u32, Option<Vec<u32>>>) {
        let program = self.program;
        for (&global, set) in code.iter_mut() {
            match (program.initial)(global) {
                None | Some(0) => {}
                Some(v) => match (program.function_at)(v) {
                    Some(f) => set.iter_mut().for_each(|s| s.push(f.as_u32())),
                    None => *set = None,
                },
            }
        }
        for r in self.records.iter().flatten() {
            for fact in r.sinks.iter() {
                let global = match fact.kind() {
                    K_GLOBAL_CODE | K_GLOBAL_STORE | K_GLOBAL_STORE_OTHER | K_ARG_GLOBAL => fact.b,
                    _ => continue,
                };
                let Some(set) = code.get_mut(&global) else { continue };
                match (fact.kind(), set.as_mut()) {
                    (K_GLOBAL_CODE, Some(list)) => list.push(fact.a),
                    _ => *set = None,
                }
            }
        }
        for list in code.values_mut().flatten() {
            list.sort_unstable();
            list.dedup();
        }
        self.code = code;
    }

    fn push(&mut self, f: u32) {
        if let Some(q) = self.queued.get_mut(f as usize)
            && !*q
            && self.records.get(f as usize).is_some_and(Option::is_some)
        {
            *q = true;
            self.queue.push_back(f);
        }
    }

    fn known(&self, f: u32) -> bool {
        self.program.known_callers.get(f as usize).copied().unwrap_or(false)
    }

    /// Subscribes the function being evaluated to `node`. A global or a callee's parameter
    /// cell a fact reads is the same at every evaluation: it is subscribed at the first.
    fn subscribe(&mut self, node: Node) {
        let Some(f) = self.reading else { return };
        // A global's and a parameter cell's readers are known from the records (`wake`).
        if matches!(node, Node::Global(_) | Node::DerefOut(..) | Node::DerefIn(..)) {
            return;
        }
        if self.subscribed.insert((node, f)) {
            self.readers.entry(node).or_default().push(f);
        }
    }

    /// The cell's class, subscribing the function being evaluated to it.
    fn read(&mut self, node: Node) -> u32 {
        match node {
            Node::DerefIn(g, k, o) => self.read_deref(g, k, o, false),
            Node::DerefOut(g, k, o) => self.read_deref(g, k, o, true),
            _ => {
                self.subscribe(node);
                self.cells.get(&node).copied().unwrap_or(BOTTOM)
            }
        }
    }

    /// The index of `g`'s entry (slot, offset) in `deref_keys`.
    fn deref_index(&self, g: u32, k: u8, o: u32) -> Option<usize> {
        let start = *self.deref_start.get(g as usize)? as usize;
        let end = *self.deref_start.get(g as usize + 1)? as usize;
        let at = self.deref_keys[start..end].binary_search(&(k, o)).ok()?;
        Some(start + at)
    }

    fn read_deref(&self, g: u32, k: u8, o: u32, out: bool) -> u32 {
        match self.deref_index(g, k, o) {
            Some(i) if out => self.deref_out[i],
            Some(i) => self.deref_in[i],
            None => self.extra_derefs.get(&(g, k, o, out)).copied().unwrap_or(BOTTOM),
        }
    }

    /// Joins `class` into `g`'s pointee cell (entry `i` of `deref_keys`, else the extra one),
    /// queueing its readers when it changes: `g` for what its callers put there (`DerefIn`),
    /// `g` and its callers for what it stores (`DerefOut`).
    fn write_deref(&mut self, g: u32, at: Result<usize, (u8, u32)>, out: bool, class: u32) {
        if class == BOTTOM {
            return;
        }
        let h = self.h;
        let cell = match at {
            Ok(i) if out => &mut self.deref_out[i],
            Ok(i) => &mut self.deref_in[i],
            Err((k, o)) => self.extra_derefs.entry((g, k, o, out)).or_insert(BOTTOM),
        };
        let joined = h.join(*cell, class);
        if joined == *cell {
            return;
        }
        *cell = joined;
        if out {
            self.wake(Node::DerefOut(g, 0, 0));
        } else {
            self.push(g);
        }
    }

    fn wake(&mut self, node: Node) {
        match node {
            Node::Global(a) => {
                if let Some(readers) = self.global_readers.get(&a) {
                    for &reader in readers {
                        if let Some(q) = self.queued.get_mut(reader as usize)
                            && !*q
                            && self.records.get(reader as usize).is_some_and(Option::is_some)
                        {
                            *q = true;
                            self.queue.push_back(reader);
                        }
                    }
                }
            }
            // The function itself (its loads through the parameter) and its callers.
            Node::DerefOut(g, ..) => {
                self.push(g);
                for &reader in self.callers.get(g) {
                    if let Some(q) = self.queued.get_mut(reader as usize)
                        && !*q
                        && self.records.get(reader as usize).is_some_and(Option::is_some)
                    {
                        *q = true;
                        self.queue.push_back(reader);
                    }
                }
            }
            _ => {
                if let Some(readers) = self.readers.get(&node) {
                    for &reader in readers {
                        if let Some(q) = self.queued.get_mut(reader as usize)
                            && !*q
                            && self.records.get(reader as usize).is_some_and(Option::is_some)
                        {
                            *q = true;
                            self.queue.push_back(reader);
                        }
                    }
                }
            }
        }
    }

    /// Joins `class` into the cell, queueing its readers when it changes.
    fn write(&mut self, node: Node, class: u32) {
        if class == BOTTOM {
            return;
        }
        if let Node::DerefIn(g, k, o) | Node::DerefOut(g, k, o) = node {
            let at = self.deref_index(g, k, o).ok_or((k, o));
            return self.write_deref(g, at, matches!(node, Node::DerefOut(..)), class);
        }
        let h = self.h;
        let cell = self.cells.entry(node).or_insert(BOTTOM);
        let joined = h.join(*cell, class);
        if joined == *cell {
            return;
        }
        *cell = joined;
        self.wake(node);
    }

    fn write_param(&mut self, g: u32, slot: u8, class: u32) {
        let Some(old) = self.params.get(g as usize * FLOW_SLOTS + usize::from(slot.min(7))).copied() else {
            return;
        };
        let joined = self.h.join(old, class);
        if joined != old {
            self.params[g as usize * FLOW_SLOTS + usize::from(slot.min(7))] = joined;
            self.push(g);
        }
    }

    fn write_result(&mut self, f: u32, class: u32) {
        let old = self.results[f as usize];
        let joined = self.h.join(old, class);
        if joined != old {
            self.results[f as usize] = joined;
            for &reader in self.result_readers.get(f) {
                if let Some(q) = self.queued.get_mut(reader as usize)
                    && !*q
                    && self.records.get(reader as usize).is_some_and(Option::is_some)
                {
                    *q = true;
                    self.queue.push_back(reader);
                }
            }
            self.wake(Node::Result(f));
        }
    }

    /// The field cell of an object of class `base` at `offset`.
    fn field(&mut self, base: u32, offset: u32) -> Option<Node> {
        let c = class_of(base)?;
        match self.h.owner(c, offset) {
            Some(owner) => Some(Node::Field(owner.0, offset)),
            None => {
                self.stats.beyond += u64::from(self.counting);
                None
            }
        }
    }

    /// The result of a call through the code pointer in global `global`: the join of the
    /// results of the functions stored there; the top when something else may be there.
    fn code_result(&mut self, global: u32) -> u32 {
        let Some(Some(list)) = self.code.get(&global) else { return TOP };
        if list.is_empty() {
            return TOP;
        }
        let mut joined = BOTTOM;
        for i in 0..list.len() {
            let Some(Some(list)) = self.code.get(&global) else { break };
            let g = list[i];
            self.subscribe(Node::Result(g));
            joined = self.h.join(joined, self.results.get(g as usize).copied().unwrap_or(BOTTOM));
        }
        joined
    }

    /// The functions a virtual call through the vtable at `vslot` (`(slot, offset / 8)`) of an
    /// object of class `object` can reach.
    /// (A range of `pool`, so that the state can change while they are visited.)
    fn implementations(&mut self, object: u32, vslot: u32) -> std::ops::Range<usize> {
        let Some(c) = class_of(object) else { return 0..0 };
        if let Some(&(start, len)) = self.implementations.get(&(c.0, vslot)) {
            return start as usize..(start + len) as usize;
        }
        let (slot, offset) = (vslot & 0xffff, i64::from(vslot >> 16) * 8);
        let start = self.pool.len();
        // A slot past the end of the class's own table: the object is of a more derived class
        // the solve does not know (a downcast in the code), not of every class of the subtree
        // whose table is that long (unrelated classes have unrelated methods there).
        let table = if offset == 0 { self.h.types.slot_count(c) } else { u32::MAX };
        if table != 0 && slot >= table {
            self.implementations.insert((c.0, vslot), (start as u32, 0));
            return start..start;
        }
        let program = self.program;
        self.pool.extend(
            self.h
                .index
                .implementations(c, offset, slot)
                .into_iter()
                .filter_map(|(_, f)| (program.function_at)(f).map(FuncId::as_u32)),
        );
        self.pool[start..].sort_unstable();
        let mut end = start;
        for i in start..self.pool.len() {
            if i == start || self.pool[i] != self.pool[end - 1] {
                self.pool[end] = self.pool[i];
                end += 1;
            }
        }
        self.pool.truncate(end);
        self.implementations.insert((c.0, vslot), (start as u32, (end - start) as u32));
        start..end
    }

    /// What the record `f`'s local `l` (an object or a parameter's pointee) holds at `offset`.
    fn read_object(&mut self, f: u32, r: &FlowRecord, l: u32, offset: u32) -> u32 {
        let mut class = BOTTOM;
        let base = self.classes.get(l as usize).copied().unwrap_or(BOTTOM);
        if let Some(node) = self.field(base, offset) {
            let v = self.read(node);
            class = self.h.join(class, v);
        }
        let params = r.locals.get(l as usize).map_or(0, |x| x.params);
        let known = self.known(f);
        for k in 0..FLOW_SLOTS as u8 {
            if params & (1 << k) != 0 {
                if known {
                    let v = self.read(Node::DerefIn(f, k, offset));
                    class = self.h.join(class, v);
                }
                let v = self.read(Node::DerefOut(f, k, offset));
                class = self.h.join(class, v);
            }
        }
        class
    }

    /// Stores `class` at `offset` of the record `f`'s local `l`.
    fn write_object(&mut self, f: u32, r: &FlowRecord, l: u32, offset: u32, class: u32) {
        if class == BOTTOM {
            return;
        }
        let base = self.classes.get(l as usize).copied().unwrap_or(BOTTOM);
        if let Some(node) = self.field(base, offset) {
            self.write(node, class);
        }
        let params = r.locals.get(l as usize).map_or(0, |x| x.params);
        for k in 0..FLOW_SLOTS as u8 {
            if params & (1 << k) != 0 {
                self.write(Node::DerefOut(f, k, offset), class);
            }
        }
    }

    /// Computes the classes of record `f`'s locals from the current solution, then (with
    /// `propagate`) joins them into what its facts flow to, queueing the readers of what changed.
    fn evaluate(&mut self, f: u32, propagate: bool) {
        let Some(r) = self.records[f as usize] else { return };
        self.reading = propagate.then_some(f);
        let known = self.known(f);
        self.classes.clear();
        self.classes.resize(r.locals.len(), BOTTOM);
        self.frame.clear();
        // Without links between locals one round is the fixpoint (the rounds read nothing else
        // that changes): a second would compute the same classes.
        let rounds = if r.linked || r.frame { LOCAL_ROUNDS } else { 1 };
        for _ in 0..rounds {
            let mut changed = r.frame && self.fill_frame(r);
            let mut k = 0;
            for (i, l) in r.locals.iter().enumerate() {
                while k < r.sources.len() && r.sources[k].local() < i as u32 {
                    k += 1;
                }
                let mut sources = BOTTOM;
                while k < r.sources.len() && r.sources[k].local() == i as u32 {
                    let fact = r.sources[k];
                    k += 1;
                    let from = match fact.kind() {
                        K_PARAM if known => self.params[f as usize * FLOW_SLOTS + usize::from(fact.slot())],
                        K_COPY => self.classes.get(fact.a as usize).copied().unwrap_or(BOTTOM),
                        K_CODE_RESULT => self.code_result(fact.b),
                        K_RESULT => self.results.get(fact.a as usize).copied().unwrap_or(BOTTOM),
                        K_VRESULT => {
                            let object = self.classes.get(fact.a as usize).copied().unwrap_or(BOTTOM);
                            let mut joined = BOTTOM;
                            for i in self.implementations(object, fact.b) {
                                let g = self.pool[i];
                                self.subscribe(Node::Result(g));
                                joined = self.h.join(joined, self.results[g as usize]);
                            }
                            joined
                        }
                        K_BUILT => value(ClassId(fact.a)),
                        K_UNKNOWN => TOP,
                        K_LOAD => self.read_object(f, r, fact.a, fact.b),
                        K_FRAME_LOAD => frame_at(&self.frame, fact.b as i32),
                        K_GLOBAL_LOAD => self.read(Node::Global(fact.b)),
                        _ => BOTTOM,
                    };
                    sources = self.h.join(sources, from);
                }
                let class = if l.flags & THIS != 0 && l.class != NONE {
                    value(ClassId(l.class))
                } else if l.class != NONE {
                    // The function's own evidence is a lower bound: what flows in refines it
                    // when it is a class derived from it.
                    let bound = ClassId(l.class);
                    match class_of(sources) {
                        Some(s) if self.h.derives(s, bound) => sources,
                        _ => value(bound),
                    }
                } else {
                    sources
                };
                if self.classes[i] != class {
                    self.classes[i] = class;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        if propagate {
            self.propagate(f, r);
            let typed: u32 = r
                .locals
                .iter()
                .zip(&self.classes)
                .filter(|(_, c)| **c >= 2)
                .map(|(l, _)| u32::from(l.vcalls))
                .sum();
            let old = std::mem::replace(&mut self.typed_receivers[f as usize], typed);
            self.receivers_typed = self.receivers_typed + u64::from(typed) - u64::from(old);
        }
        self.reading = None;
    }

    /// The frame slots of record `r` from its stores and what its callees store through the
    /// frame addresses it passes; whether anything changed.
    fn fill_frame(&mut self, r: &FlowRecord) -> bool {
        // Recomputed from the locals' current classes (they only grow).
        let mut next = std::mem::take(&mut self.spare_frame);
        next.clear();
        let put = |next: &mut Vec<(i32, u32)>, h: &Hierarchy<'_>, at: i32, class: u32| {
            if class != BOTTOM {
                next.push((at, class));
            }
            let _ = h;
        };
        for fact in r.sinks.iter() {
            match fact.kind() {
                K_FRAME_STORE => {
                    let class = self.classes.get(fact.local() as usize).copied().unwrap_or(BOTTOM);
                    let class = if class == BOTTOM && self.unknown_is_none { TOP } else { class };
                    put(&mut next, self.h, fact.b as i32, class);
                }
                K_FRAME_STORE_OTHER => put(&mut next, self.h, fact.b as i32, TOP),
                K_ARG_FRAME => {
                    let g = fact.a;
                    for i in self.slot_derefs(g, fact.slot()) {
                        let (_, o) = self.deref(g, i);
                        let v = self.deref_out[i];
                        put(&mut next, self.h, (fact.b as i32).wrapping_add(o as i32), v);
                    }
                }
                _ => {}
            }
        }
        // One entry per slot, the join of what reaches it.
        next.sort_unstable();
        let mut end = 0;
        for i in 0..next.len() {
            if end > 0 && next[end - 1].0 == next[i].0 {
                next[end - 1].1 = self.h.join(next[end - 1].1, next[i].1);
            } else {
                next[end] = next[i];
                end += 1;
            }
        }
        next.truncate(end);
        let changed = next != self.frame;
        self.spare_frame = std::mem::replace(&mut self.frame, next);
        changed
    }

    /// The offsets `g` reads or writes through its parameter in `slot`: a range of `derefs[g]`
    /// (indices, so that the state can change while they are visited).
    fn slot_derefs(&self, g: u32, slot: u8) -> std::ops::Range<usize> {
        let (Some(&start), Some(&end)) =
            (self.deref_start.get(g as usize), self.deref_start.get(g as usize + 1))
        else {
            return 0..0;
        };
        let (start, end) = (start as usize, end as usize);
        let list = &self.deref_keys[start..end];
        start + list.partition_point(|d| d.0 < slot)..start + list.partition_point(|d| d.0 <= slot)
    }

    /// Entry `i` of `deref_keys` (one of `g`'s).
    fn deref(&self, g: u32, i: usize) -> (u8, u32) {
        let _ = g;
        self.deref_keys[i]
    }

    /// Joins the classes of record `f`'s locals into what its facts flow to.
    fn propagate(&mut self, f: u32, r: &FlowRecord) {
        let mut unknown = false;
        for k in 0..r.sinks.len() {
            let fact = r.sinks[k];
            let mut class = self.classes.get(fact.local() as usize).copied().unwrap_or(BOTTOM);
            if class == BOTTOM && fact.local() != NONE {
                unknown |= matches!(
                    fact.kind(),
                    K_ARG | K_VARG | K_STORE | K_FRAME_STORE | K_GLOBAL_STORE | K_RETURN
                );
                if self.unknown_is_none {
                    class = TOP;
                }
            }
            match fact.kind() {
                K_ARG => {
                    self.write_param(fact.a, fact.slot(), class);
                    self.connect_object(f, r, fact.a, fact.slot(), fact.local(), 0);
                }
                K_ARG_FIELD => self.connect_object(f, r, fact.a, fact.slot(), fact.local(), fact.b),
                K_ARG_OTHER => self.write_param(fact.a, fact.slot(), TOP),
                K_ARG_FRAME => {
                    let g = fact.a;
                    for i in self.slot_derefs(g, fact.slot()) {
                        let (_, o) = self.deref(g, i);
                        let at = (fact.b as i32).wrapping_add(o as i32);
                        let v = frame_at(&self.frame, at);
                        self.write_deref(g, Ok(i), false, v);
                    }
                }
                K_ARG_GLOBAL => {
                    let g = fact.a;
                    for i in self.slot_derefs(g, fact.slot()) {
                        let (_, o) = self.deref(g, i);
                        let cell = Node::Global(fact.b.wrapping_add(o));
                        let v = self.read(cell);
                        self.write_deref(g, Ok(i), false, v);
                        let back = self.deref_out[i];
                        self.write(cell, back);
                    }
                }
                K_VARG | K_VARG_OTHER => {
                    let object = self.classes.get(fact.a as usize).copied().unwrap_or(BOTTOM);
                    let class = if fact.kind() == K_VARG_OTHER { TOP } else { class };
                    for i in self.implementations(object, fact.b) {
                        let g = self.pool[i];
                        self.write_param(g, fact.slot(), class);
                    }
                }
                K_STORE => self.write_object(f, r, fact.a, fact.b, class),
                K_STORE_OTHER => self.write_object(f, r, fact.a, fact.b, TOP),
                K_GLOBAL_STORE => self.write(Node::Global(fact.b), class),
                K_GLOBAL_STORE_OTHER => self.write(Node::Global(fact.b), TOP),
                K_RETURN => self.write_result(f, class),
                K_RETURN_OTHER => self.write_result(f, TOP),
                K_FORWARD => {
                    let v = self.results.get(fact.a as usize).copied().unwrap_or(BOTTOM);
                    unknown |= v == BOTTOM;
                    let v = if v == BOTTOM && self.unknown_is_none { TOP } else { v };
                    self.write_result(f, v);
                }
                _ => {}
            }
        }
        unknown |= r.frame;
        self.unknown_sinks[f as usize] = unknown;
    }

    /// Why record `f`'s local `i` has no class (after its evaluation): the first source giving
    /// the top, else a conflict of classes, else the first source (none gives anything).
    fn untyped(&mut self, f: u32, r: &FlowRecord, i: usize) -> Untyped {
        self.untyped_at(f, r, i, 0)
    }

    fn untyped_at(&mut self, f: u32, r: &FlowRecord, i: usize, depth: u32) -> Untyped {
        let start = r.sources.partition_point(|x| x.local() < i as u32);
        let mut joined = BOTTOM;
        let mut first = None;
        for k in start..r.sources.len() {
            let fact = r.sources[k];
            if fact.local() != i as u32 {
                break;
            }
            let (v, why) = match fact.kind() {
                // A frame load the store reaching it explains: why the stored local has none.
                K_COPY if depth < 4 => {
                    let v = self.classes.get(fact.a as usize).copied().unwrap_or(BOTTOM);
                    (v, self.untyped_at(f, r, fact.a as usize, depth + 1))
                }
                _ => self.source_cause(f, r, fact),
            };
            if v == TOP {
                return why;
            }
            joined = self.h.join(joined, v);
            first.get_or_insert(why);
        }
        match (joined, first) {
            (TOP, _) => Untyped::Conflict,
            (_, Some(why)) => why,
            (_, None) => Untyped::NoSource,
        }
    }

    /// What one source fact gives (the state after the record's evaluation) and why it gives
    /// no class when it gives none.
    fn source_cause(&mut self, f: u32, r: &FlowRecord, fact: FactRec) -> (u32, Untyped) {
        let top_none = |v: u32, top: Untyped, none: Untyped| (v, if v == TOP { top } else { none });
        match fact.kind() {
            K_PARAM => {
                let slot = usize::from(fact.slot());
                if !self.known(f) {
                    return (BOTTOM, Untyped::ParamCallers);
                }
                let v = self.params[f as usize * FLOW_SLOTS + slot];
                let other = self
                    .program
                    .unknown
                    .get(f as usize)
                    .is_some_and(|u| u.load(Ordering::Relaxed) & (1 << slot) != 0);
                top_none(v, if other { Untyped::ParamOther } else { Untyped::ParamTop }, Untyped::ParamNone)
            }
            K_RESULT => {
                let v = self.results.get(fact.a as usize).copied().unwrap_or(BOTTOM);
                top_none(v, Untyped::ResultTop, Untyped::ResultNone)
            }
            K_VRESULT => {
                let object = self.classes.get(fact.a as usize).copied().unwrap_or(BOTTOM);
                if object < 2 {
                    return (BOTTOM, Untyped::VResultObject);
                }
                let mut joined = BOTTOM;
                for i in self.implementations(object, fact.b) {
                    joined = self.h.join(joined, self.results[self.pool[i] as usize]);
                }
                top_none(joined, Untyped::VResultTop, Untyped::VResultNone)
            }
            K_BUILT => (value(ClassId(fact.a)), Untyped::Conflict),
            K_CODE_RESULT => (self.code_result(fact.b), Untyped::Indirect),
            K_UNKNOWN => {
                let why = match fact.a as u8 {
                    fd_analysis::types::UNKNOWN_ELEMENT => Untyped::Element,
                    fd_analysis::types::UNKNOWN_CALLER_FRAME => Untyped::CallerFrame,
                    fd_analysis::types::UNKNOWN_FIELD => Untyped::UnsourcedField,
                    fd_analysis::types::UNKNOWN_INDIRECT => Untyped::Indirect,
                    fd_analysis::types::UNKNOWN_CALL => Untyped::Call,
                    fd_analysis::types::UNKNOWN_ENTRY => Untyped::Entry,
                    _ => Untyped::Load,
                };
                (TOP, why)
            }
            K_LOAD => {
                let v = self.read_object(f, r, fact.a, fact.b);
                let base = self.classes.get(fact.a as usize).copied().unwrap_or(BOTTOM);
                let params = r.locals.get(fact.a as usize).map_or(0, |x| x.params);
                if base >= 2 {
                    if self.field(base, fact.b).is_none() {
                        return (v, Untyped::FieldBeyond);
                    }
                    top_none(v, Untyped::FieldTop, Untyped::FieldNone)
                } else if params != 0 {
                    top_none(v, Untyped::PointeeTop, Untyped::PointeeNone)
                } else {
                    (v, Untyped::FieldUntypedBase)
                }
            }
            K_FRAME_LOAD => {
                top_none(frame_at(&self.frame, fact.b as i32), Untyped::FrameTop, Untyped::FrameNone)
            }
            K_GLOBAL_LOAD => {
                let v = self.read(Node::Global(fact.b));
                top_none(v, Untyped::GlobalTop, Untyped::GlobalNone)
            }
            _ => (BOTTOM, Untyped::NoSource),
        }
    }

    /// A call of `g` passing, in `slot`, the address `offset` bytes into record `f`'s local
    /// `l`: what `g` reads through its parameter is what that object holds there, and what it
    /// stores there the object gets.
    fn connect_object(&mut self, f: u32, r: &FlowRecord, g: u32, slot: u8, l: u32, offset: u32) {
        for i in self.slot_derefs(g, slot) {
            let (_, o) = self.deref(g, i);
            let at = offset.wrapping_add(o);
            let v = self.read_object(f, r, l, at);
            self.write_deref(g, Ok(i), false, v);
            let back = self.deref_out[i];
            self.write_object(f, r, l, at, back);
        }
    }
}
