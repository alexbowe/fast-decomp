//! Building the [`ClassIndex`]: tables → classes → hierarchy → slots → constructors,
//! destructors and sizes → names. `docs/internals/CLASSES.md` describes each rule.

use std::ops::Range;

use fd_core::Va;
use fd_data::vtables::{ClassName, class_name};
use fd_data::{Evidence, View, Vtables, Word};
use fd_discover::{FuncId, Program};
use fd_image::{Format, Image, SectionKind};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::code::{self, Base as StoreBase, Callee, CodeFacts, Event, Val};
use crate::rtti::{self, Layout, Rtti};
use crate::{
    Base, Class, ClassField, ClassId, ClassIndex, ClassTable, DerivedName, Hierarchy, MethodKind, NameSource,
    Role, Slot, Stats, Status, Structor, StructorEvidence, StructorKind,
};

/// What the model is built from.
#[derive(Clone, Copy)]
pub struct Input<'a> {
    pub view: &'a View<'a>,
    /// The vtable runs of the image (`fd_data::Statics::vtables`).
    pub vtables: &'a Vtables,
    pub program: &'a Program,
    pub image: &'a Image,
    pub options: BuildOptions,
}

#[derive(Clone, Copy, Debug)]
pub struct BuildOptions {
    /// Read the hierarchy from RTTI. Off: the structural inference alone decides every base
    /// edge (classes and their tables are still identified by RTTI where it exists: for
    /// measuring the inference against the RTTI hierarchy).
    pub use_rtti: bool,
}

impl Default for BuildOptions {
    fn default() -> Self {
        BuildOptions { use_rtti: true }
    }
}

/// Which ABI's tables.
pub(crate) use crate::rtti::Abi;

/// A table of the image the model uses (an index into `Vtables::tables`), with what grouping
/// needs.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TableInfo {
    pub vtable: u32,
    pub address: u64,
    /// Subobject offset (≥ 0).
    pub offset: i64,
    /// Itanium `type_info` / MSVC type descriptor; 0 without RTTI.
    pub type_info: u64,
    /// Some function's code refers to the address point.
    pub referenced: bool,
    pub symbol: bool,
    /// The table's only evidence is an RTTI-less Itanium header (two zero words).
    pub layout_only: bool,
    /// A secondary table found from code: its class's primary table (else 0).
    pub primary: u64,
    /// The table's only evidence is the code's (no metadata).
    pub from_code: bool,
    /// `[first, first + len)` in the build's entries (`Ctx::table_entries`).
    pub first: u32,
    pub len: u32,
}

/// A class while the model is built.
#[derive(Clone, Debug, Default)]
pub(crate) struct Proto {
    pub type_info: u64,
    /// (subobject offset, index into `infos`), sorted by offset.
    pub tables: Vec<(i64, u32)>,
}

/// Deallocation and allocation functions by name.
const DEALLOC: &[&str] = &[
    "_ZdlPv",
    "_ZdlPvm",
    "_ZdlPvj",
    "_ZdlPvy",
    "_ZdlPvSt11align_val_t",
    "_ZdlPvmSt11align_val_t",
    "_ZdaPv",
    "_ZdaPvm",
    "free",
    "??3@YAXPEAX@Z",
    "??3@YAXPEAX_K@Z",
    "??_V@YAXPEAX@Z",
    "??_V@YAXPEAX_K@Z",
];
/// The deallocation functions whose second argument is the object's size.
const SIZED_DEALLOC: &[&str] =
    &["_ZdlPvm", "_ZdlPvj", "_ZdlPvy", "_ZdlPvmSt11align_val_t", "??3@YAXPEAX_K@Z"];
const ALLOC: &[&str] = &[
    "_Znwm",
    "_Znwj",
    "_Znwy",
    "_Znam",
    "_Znay",
    "_ZnwmRKSt9nothrow_t",
    "_ZnwmSt11align_val_t",
    "malloc",
    "??2@YAPEAX_K@Z",
    "??_U@YAPEAX_K@Z",
];
const PURE: &[&str] = &["__cxa_pure_virtual", "__cxa_deleted_virtual", "_purecall"];

/// Slot functions up to this many instructions are walked (deleting destructors, thunks);
/// larger ones only when they install a vtable.
const SMALL_SLOT_FUNCTION: u32 = 48;
/// Callers of installers up to this many instructions are walked (allocation sites).
const SMALL_CALLER: u32 = 1024;

/// A symbol's name without an ELF version (`free@GLIBC_2.2.5`); an MSVC name (`?…@…`) keeps its
/// `@`s.
fn unversioned(name: &str) -> &str {
    if name.starts_with('?') { name } else { fd_names::split_version(name).0 }
}

/// Program-level facts about functions the rules use.
pub(crate) struct Funcs<'a> {
    pub program: &'a Program,
    pub image: &'a Image,
    /// Entries of the allocation and deallocation functions known by name (imports and
    /// symbols) or inferred, sorted.
    pub alloc: Vec<u64>,
    pub dealloc: Vec<u64>,
    pub alloc_imports: Vec<u32>,
    pub dealloc_imports: Vec<u32>,
    /// Inferred deallocation functions whose second argument is the size, sorted.
    pub sized_dealloc: Vec<u64>,
}

impl Funcs<'_> {
    fn name_of(&self, va: u64) -> Option<&str> {
        let id = self.program.function_at(Va(va))?;
        self.program.function(id).name()
    }

    pub fn is_dealloc(&self, callee: Callee) -> bool {
        match callee {
            Callee::Function(va) => self.dealloc.binary_search(&va).is_ok(),
            Callee::Import(i) => self.dealloc_imports.contains(&i),
            Callee::Indirect => false,
        }
    }

    /// A deallocation function whose second argument is the size (by name, or inferred).
    pub fn is_sized_dealloc(&self, callee: Callee) -> bool {
        if let Callee::Function(va) = callee
            && self.sized_dealloc.binary_search(&va).is_ok()
        {
            return true;
        }
        let name = match callee {
            Callee::Function(va) => self.name_of(va),
            Callee::Import(i) => self.image.import_by_index(i).map(|imp| imp.name),
            Callee::Indirect => None,
        };
        name.is_some_and(|n| SIZED_DEALLOC.contains(&unversioned(n)))
    }

    pub fn is_alloc(&self, callee: Callee) -> bool {
        match callee {
            Callee::Function(va) => self.alloc.binary_search(&va).is_ok(),
            Callee::Import(i) => self.alloc_imports.contains(&i),
            Callee::Indirect => false,
        }
    }
}

pub(crate) fn build(input: &Input<'_>) -> ClassIndex {
    let view = input.view;
    let vt = input.vtables;
    let mut stats = Stats::default();
    let abi = abi_of(input.image, vt);
    let conv = if input.image.format() == Format::Pe { code::WIN64 } else { code::SYSV };

    // 1. The tables the model uses, and the construction vtables it leaves out.
    let t = fd_core::phase!("classes.tables");
    let strong = Evidence(Evidence::METADATA.0 | Evidence::CODE.0);
    let mut infos: Vec<TableInfo> = Vec::new();
    for (i, t) in vt.tables.iter().enumerate() {
        if !t.evidence.intersects(strong) || (t.len == 0 && !t.evidence.contains(Evidence::DELPHI)) {
            continue;
        }
        let from_code = !t.evidence.intersects(Evidence::METADATA);
        let (offset, type_info) = match abi {
            // A table found from code: its offset is the one its stores give (0, or a
            // secondary's), and it has no type record.
            _ if from_code => (t.offset_to_top.saturating_neg(), 0),
            Abi::Msvc => match rtti::locator(view, t.typeinfo) {
                Some(l) => (i64::from(l.offset), l.td),
                None => continue,
            },
            Abi::Itanium => (t.offset_to_top.saturating_neg(), t.typeinfo),
            Abi::Delphi => (0, t.typeinfo),
        };
        infos.push(TableInfo {
            vtable: i as u32,
            address: t.va,
            offset,
            type_info,
            referenced: false,
            symbol: matches!(t.class, ClassName::Symbol(_)),
            layout_only: t.evidence == Evidence::LAYOUT,
            primary: if from_code { t.primary } else { 0 },
            from_code,
            first: 0,
            len: t.len,
        });
    }
    let construction = if abi == Abi::Itanium { construction_tables(view, &infos) } else { Vec::new() };
    stats.construction_tables = construction.len() as u64;
    infos.retain(|t| construction.binary_search(&t.address).is_err());
    let aps: Vec<u64> = infos.iter().map(|t| t.address).collect();

    drop(t);
    // 2. Which functions refer to the tables.
    let t = fd_core::phase!("classes.prescan");
    let refs = code::prescan(view, input.program, &aps);
    for &(_, k) in &refs {
        infos[k as usize].referenced = true;
    }
    // Tables split by null slots, joined again; the entries the model reads.
    let (infos, table_entries, renumber) = join_null_slots(view, vt, infos, abi);
    let refs: Vec<(FuncId, u32)> =
        refs.into_iter().filter_map(|(f, k)| Some((f, renumber[k as usize]?))).collect();
    let aps: Vec<u64> = infos.iter().map(|t| t.address).collect();

    drop(t);
    // 3. Tables into classes.
    let t = fd_core::phase!("classes.rtti");
    // RTTI is read in both modes: without `use_rtti` it still identifies the classes (and
    // names them), only its base lists are ignored.
    let rtti = {
        let roots: Vec<u64> = infos.iter().map(|t| t.type_info).filter(|&t| t != 0).collect();
        match abi {
            Abi::Itanium => rtti::read_itanium(view, &roots),
            Abi::Msvc => {
                let cols: Vec<u64> = infos.iter().map(|t| vt.tables[t.vtable as usize].typeinfo).collect();
                rtti::read_msvc(view, &cols)
            }
            Abi::Delphi => rtti::read_delphi(view, &roots),
        }
    };
    stats.rtti_rejected = u64::from(rtti.rejected);
    let (mut protos, duplicates) = group(abi, &infos);
    stats.duplicate_tables = duplicates as u64;
    // Classes RTTI knows only as bases.
    if input.options.use_rtti {
        let known: FxHashSet<u64> = protos.iter().map(|p| p.type_info).filter(|&t| t != 0).collect();
        for ty in &rtti.types {
            if !known.contains(&ty.va) {
                protos.push(Proto { type_info: ty.va, tables: Vec::new() });
            }
        }
    }
    // Ids by primary address (classes without a table after, by type record).
    protos.sort_by_key(|p| {
        (p.tables.first().map_or(u64::MAX, |&(_, i)| infos[i as usize].address), p.type_info)
    });
    let n = protos.len();

    drop(t);
    // 4. The code of the functions around the tables.
    let t = fd_core::phase!("classes.walk");
    let slot_functions: Vec<u64> = {
        let mut all: Vec<u64> = protos
            .iter()
            .flat_map(|p| p.tables.iter())
            .flat_map(|&(_, i)| {
                let t = &infos[i as usize];
                table_entries[t.first as usize..(t.first + t.len) as usize].iter().copied()
            })
            .filter(|&f| f != 0)
            .collect();
        all.sort_unstable();
        all.dedup();
        all
    };
    // The installers; the small slot functions (deleting destructors that call the destructor
    // and free `this`, thunks); the small callers of installers (allocation sites).
    let program = input.program;
    let mut walk_set: Vec<FuncId> = refs.iter().map(|r| r.0).collect();
    walk_set.dedup();
    let installers = walk_set.clone();
    walk_set.extend(
        slot_functions
            .iter()
            .filter_map(|&f| program.function_at(Va(f)))
            .filter(|&f| program.function(f).num_instructions() <= SMALL_SLOT_FUNCTION),
    );
    for &f in &installers {
        walk_set.extend(
            program
                .callers(f)
                .iter()
                .map(|e| e.function())
                .filter(|&c| program.function(c).num_instructions() <= SMALL_CALLER),
        );
    }
    let facts = code::walk(view, input.program, &aps, conv, &walk_set);
    stats.walked = facts.functions.len() as u64;
    stats.walk_skipped = u64::from(facts.skipped);

    let mut funcs = Funcs {
        program: input.program,
        image: input.image,
        alloc: Vec::new(),
        dealloc: Vec::new(),
        alloc_imports: Vec::new(),
        dealloc_imports: Vec::new(),
        sized_dealloc: Vec::new(),
    };
    known_allocators(&mut funcs);
    infer_deallocators(&mut funcs, &facts, &slot_functions, abi);
    let installer_entries: Vec<u64> = installers.iter().map(|&f| program.function(f).entry().0).collect();
    infer_allocators(&mut funcs, &facts, &installer_entries);

    // The class of each table, for the rules below.
    let mut table_class: Vec<(ClassId, i64)> = vec![(ClassId(u32::MAX), 0); infos.len()];
    for (c, p) in protos.iter().enumerate() {
        for &(offset, i) in &p.tables {
            table_class[i as usize] = (ClassId(c as u32), offset);
        }
    }
    let flags: Vec<u8> = {
        use rayon::prelude::*;
        facts
            .functions
            .par_iter()
            .map(|&(_, first, len)| flags_of(&funcs, &facts.events[first as usize..(first + len) as usize]))
            .collect()
    };
    let ctx = Ctx {
        input,
        infos: &infos,
        protos: &protos,
        table_class: &table_class,
        facts: &facts,
        entries: &table_entries,
        flags: &flags,
        funcs: &funcs,
        abi,
    };

    drop(t);
    // 5. The hierarchy.
    let t = fd_core::phase!("classes.hierarchy");
    let mut edges: Vec<Vec<Base>> = vec![Vec::new(); n];
    let mut hierarchy = vec![Hierarchy::Unknown; n];
    if input.options.use_rtti {
        let by_ti: FxHashMap<u64, ClassId> = protos
            .iter()
            .enumerate()
            .filter(|(_, p)| p.type_info != 0)
            .map(|(c, p)| (p.type_info, ClassId(c as u32)))
            .collect();
        for (c, p) in protos.iter().enumerate() {
            let Some(ty) = (p.type_info != 0).then(|| rtti.get(p.type_info)).flatten() else { continue };
            if ty.layout == Layout::Unknown {
                continue;
            }
            hierarchy[c] = Hierarchy::Rtti;
            for b in rtti.bases_of(ty) {
                let Some(&base) = by_ti.get(&b.ty) else { continue };
                let offset = match (b.is_virtual, abi) {
                    (false, _) => b.offset,
                    // Itanium: the offset is where the primary vtable holds the base's offset.
                    (true, Abi::Itanium) => vbase_offset(view, &ctx, c, b.offset),
                    (true, Abi::Msvc | Abi::Delphi) => None,
                };
                edges[c].push(Base {
                    class: base,
                    offset,
                    is_virtual: b.is_virtual,
                    public: b.public,
                    status: Status::Rtti,
                    evidence: Default::default(),
                });
            }
        }
    }
    // Classes RTTI says nothing about: inferred.
    let t2 = fd_core::phase!("classes.infer");
    let inferred = crate::infer::infer(&ctx, &hierarchy);
    drop(t2);
    for (c, list) in inferred.into_iter().enumerate() {
        if hierarchy[c] == Hierarchy::Rtti {
            continue;
        }
        if !list.is_empty() {
            hierarchy[c] = Hierarchy::Likely;
        }
        edges[c] = list;
    }
    stats.cycles_broken = break_cycles(&mut edges) as u64;

    drop(t);
    // 6. Slots, destructors, pure virtuals.
    let t = fd_core::phase!("classes.slots");
    let (tables, slots, by_address) = slot_model(&ctx, &edges);

    drop(t);
    // 7. Constructor and destructor candidates, sizes.
    let t = fd_core::phase!("classes.structors");
    let classes_tables: Vec<Range<u32>> = {
        let mut ranges = vec![0..0; n];
        let mut i = 0usize;
        while i < tables.len() {
            let c = tables[i].class.index();
            let start = i;
            while i < tables.len() && tables[i].class.index() == c {
                i += 1;
            }
            ranges[c] = start as u32..i as u32;
        }
        ranges
    };
    let structors = structors(&ctx, &tables, &slots);
    let t2 = fd_core::phase!("classes.sizes");
    let sizes = sizes(&ctx, &structors, &edges);
    drop(t2);

    drop(t);
    // 8. Names, the derived lists, roles.
    let _t = fd_core::phase!("classes.names");
    let t2 = fd_core::phase!("classes.class_names");
    let names = class_names(view, vt, &infos, &protos, &rtti, abi);
    drop(t2);
    let mut classes: Vec<Class> = Vec::with_capacity(n);
    let mut bases_flat = Vec::new();
    let mut derived_lists: Vec<Vec<ClassId>> = vec![Vec::new(); n];
    for (c, list) in edges.iter().enumerate() {
        for b in list {
            derived_lists[b.class.index()].push(ClassId(c as u32));
        }
    }
    let mut derived_flat = Vec::new();
    let mut structors_sorted = structors;
    structors_sorted.sort_by_key(|s| (s.class, s.kind, s.function));
    let mut structor_ranges = vec![0..0u32; n];
    {
        let mut i = 0usize;
        while i < structors_sorted.len() {
            let c = structors_sorted[i].class.index();
            let start = i;
            while i < structors_sorted.len() && structors_sorted[i].class.index() == c {
                i += 1;
            }
            structor_ranges[c] = start as u32..i as u32;
        }
    }
    for (c, (name, ident, raw, source)) in names.into_iter().enumerate() {
        let b0 = bases_flat.len() as u32;
        bases_flat.extend_from_slice(&edges[c]);
        let d0 = derived_flat.len() as u32;
        let mut d = std::mem::take(&mut derived_lists[c]);
        d.sort_unstable();
        d.dedup();
        derived_flat.extend(d);
        let range = classes_tables[c].clone();
        let is_abstract = tables[range.start as usize..range.end as usize].iter().any(|t| {
            slots[t.first_slot as usize..(t.first_slot + t.len) as usize]
                .iter()
                .any(|s| s.kind == MethodKind::Pure)
        });
        classes.push(Class {
            name,
            ident,
            raw,
            name_source: source,
            type_info: protos[c].type_info,
            hierarchy: hierarchy[c],
            size: sizes[c],
            is_abstract,
            bases: b0..bases_flat.len() as u32,
            derived: d0..derived_flat.len() as u32,
            tables: range,
            structors: structor_ranges[c].clone(),
            fields: 0..0,
        });
    }
    let mut roles: Vec<(u64, Role)> = Vec::new();
    for (k, t) in tables.iter().enumerate() {
        let table = k as u32 - classes_tables[t.class.index()].start;
        for (s, slot) in slots[t.first_slot as usize..(t.first_slot + t.len) as usize].iter().enumerate() {
            if slot.function != 0 {
                roles.push((slot.function, Role::Slot { class: t.class, table, slot: s as u32 }));
            }
        }
    }
    for (i, s) in structors_sorted.iter().enumerate() {
        roles.push((s.function, Role::Structor(i as u32)));
    }
    roles.sort_by_key(|r| r.0);

    // The functions referring to each table.
    let mut references: Vec<(u32, u64)> = refs
        .iter()
        .filter_map(|&(f, k)| {
            let address = infos.get(k as usize)?.address;
            let i = by_address.binary_search_by_key(&address, |e| e.0).ok()?;
            Some((by_address[i].1, program.function(f).entry().0))
        })
        .collect();
    references.sort_unstable();
    references.dedup();
    let mut index = ClassIndex {
        allocators: funcs.alloc.clone(),
        references,
        classes,
        bases: bases_flat,
        derived: derived_flat,
        tables,
        slots,
        structors: structors_sorted,
        by_address,
        roles,
        names: Vec::new(),
        method_names: Vec::new(),
        fields: Vec::new(),
        field_names: Vec::new(),
        abi,
        stats,
    };
    let t2 = fd_core::phase!("classes.derived_names");
    index.names = derived_names(&index);
    if abi == Abi::Delphi {
        add_delphi_methods(view, program, &protos, &edges, &mut index);
        add_delphi_fields(view, &protos, &mut index);
    }
    drop(t2);
    index.stats = counts(&index, stats);
    index
}

/// Which ABI's tables the image has: MSVC's when a table has a complete object locator, or,
/// without RTTI, in a PE image whose exception handling is MSVC's (`__CxxFrameHandler3/4`
/// data), that imports or exports MSVC-decorated names or imports the MSVC C++ runtime, or
/// that Microsoft's linker wrote; else Itanium (ELF, and mingw's PE images).
fn abi_of(image: &Image, vt: &Vtables) -> Abi {
    if vt.tables.iter().any(|t| t.evidence.contains(Evidence::DELPHI)) {
        return Abi::Delphi;
    }
    if vt.tables.iter().any(|t| t.evidence.contains(Evidence::MSVC)) {
        return Abi::Msvc;
    }
    if image.format() != Format::Pe {
        return Abi::Itanium;
    }
    let handlers = image
        .exception_handlers()
        .iter()
        .any(|h| matches!(h.kind, fd_image::HandlerKind::CxxFh3 | fd_image::HandlerKind::CxxFh4));
    let imports = image.imports().any(|i| {
        i.name.starts_with("??")
            || matches!(
                i.name,
                "_purecall" | "__CxxFrameHandler3" | "__CxxFrameHandler4" | "_CxxThrowException"
            )
    });
    let exports = image.exports().any(|e| e.name.starts_with("??"));
    if handlers || imports || exports || rich_header(image) { Abi::Msvc } else { Abi::Itanium }
}

/// The PE headers hold Microsoft's linker's "Rich" record (between the DOS stub and the PE
/// header): `link.exe` writes it, GNU ld (mingw) does not.
fn rich_header(image: &Image) -> bool {
    let header = match image.bytes_at(image.image_base(), 0x400) {
        fd_image::Bytes::Mapped(b) | fd_image::Bytes::MappedThenZero(b) => b,
        _ => return false,
    };
    let pe = header.get(0x3c..0x40).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
    header.get(0x40..pe.min(header.len())).is_some_and(|stub| stub.windows(4).any(|w| w == b"Rich"))
}

/// Read-only context of the rules.
pub(crate) struct Ctx<'a> {
    pub input: &'a Input<'a>,
    pub infos: &'a [TableInfo],
    pub protos: &'a [Proto],
    /// Per table of `infos`: its class and subobject offset.
    pub table_class: &'a [(ClassId, i64)],
    pub facts: &'a CodeFacts,
    /// The tables' entries (see [`TableInfo::first`]).
    pub entries: &'a [u64],
    /// Per walked function (aligned with `facts.functions`): [`Flags`].
    pub flags: &'a [u8],
    pub funcs: &'a Funcs<'a>,
    pub abi: Abi,
}

/// What a walked function does, in one byte (see [`Ctx::flags`]).
pub(crate) struct Flags;

impl Flags {
    /// Stores an address point into `this + k`.
    pub const INSTALLS: u8 = 1;
    /// Calls a deallocation function with `this`.
    pub const FREES: u8 = 2;
    pub const RETURNS_THIS: u8 = 4;
    /// Calls a function of the program with `this`.
    pub const CALLS_THIS: u8 = 8;
}

fn flags_of(funcs: &Funcs<'_>, events: &[Event]) -> u8 {
    let mut flags = 0;
    for e in events {
        match *e {
            Event::Store { base: StoreBase::This, .. } => flags |= Flags::INSTALLS,
            Event::Call { target, arg0: Val::This(0), .. } => {
                if funcs.is_dealloc(target) {
                    flags |= Flags::FREES;
                }
                if matches!(target, Callee::Function(_)) {
                    flags |= Flags::CALLS_THIS;
                }
            }
            Event::Return { this: true } => flags |= Flags::RETURNS_THIS,
            _ => {}
        }
    }
    flags
}

impl Ctx<'_> {
    /// The [`Flags`] of the walked function at `entry` (0 when it was not walked).
    pub fn flags(&self, entry: u64) -> u8 {
        match self.facts.functions.binary_search_by_key(&entry, |f| f.0) {
            Ok(i) => self.flags[i],
            Err(_) => 0,
        }
    }

    /// The functions of the table `infos[i]` (0: a pure-virtual import or a null slot).
    pub fn table_entries(&self, i: u32) -> &[u64] {
        let t = &self.infos[i as usize];
        self.entries.get(t.first as usize..(t.first + t.len) as usize).unwrap_or(&[])
    }

    /// The function in slot `s` of table `infos[i]`.
    pub fn entry(&self, i: u32, s: u32) -> Option<u64> {
        self.table_entries(i).get(s as usize).copied()
    }

    /// The functions of the table `infos[i]`.
    pub fn entries(&self, i: u32) -> impl ExactSizeIterator<Item = u64> + '_ {
        self.table_entries(i).iter().copied()
    }

    pub fn len(&self, i: u32) -> u32 {
        self.infos[i as usize].len
    }

    /// The primary table of class `c` (index into `infos`).
    pub fn primary(&self, c: ClassId) -> Option<u32> {
        self.protos[c.index()].tables.first().filter(|t| t.0 == 0).map(|t| t.1)
    }
}

/// The address of an Itanium virtual base inside class `c`: the primary vtable holds it at
/// `position` (a negative offset from the address point).
fn vbase_offset(view: &View<'_>, ctx: &Ctx<'_>, c: usize, position: Option<i64>) -> Option<i64> {
    let primary = ctx.primary(ClassId(c as u32))?;
    let at = ctx.infos[primary as usize].address.checked_add_signed(position?)?;
    match view.word(at)? {
        Word::Raw(v) => {
            let v = v as i64;
            (0..1 << 24).contains(&v).then_some(v)
        }
        _ => None,
    }
}

/// Joins the tables that entries fd-data does not take for function pointers split. A run of
/// function pointers ends at a null entry (gcc leaves an abstract class's destructor slots
/// null), at a pure-virtual entry or an entry into code that is no function discovery found;
/// what follows reads as another table (Itanium: two zero words read as an RTTI-less header) or
/// as nothing. So a table extends over the words after its run that are null or point into
/// code, through the tables found there whose only evidence is an RTTI-less header, that no
/// code refers to and no symbol names, up to the header of the next other table; in an image
/// whose tables have RTTI, or when the table has a `_ZTV` symbol (in an image with neither, a
/// fragment cannot be told from a class nothing constructs). At most [`MAX_EXTENSION`] words.
/// Returns the tables, their entries, and each old index's new one.
fn join_null_slots(
    view: &View<'_>,
    vt: &Vtables,
    infos: Vec<TableInfo>,
    abi: Abi,
) -> (Vec<TableInfo>, Vec<u64>, Vec<Option<u32>>) {
    const MAX_EXTENSION: u64 = 4096;
    let rtti_image = infos.iter().any(|t| t.type_info != 0);
    let absorbable = |t: &TableInfo| t.layout_only && !t.referenced && !t.symbol;
    let mut entries: Vec<u64> = Vec::new();
    let mut out: Vec<TableInfo> = Vec::with_capacity(infos.len());
    let mut renumber = vec![None; infos.len()];
    let mut k = 0;
    while k < infos.len() {
        let mut t = infos[k];
        t.first = entries.len() as u32;
        entries.extend(vt.entries_of(&vt.tables[t.vtable as usize]).iter().map(|e| e.function));
        renumber[k] = Some(out.len() as u32);
        k += 1;
        // The words in front of an address point that belong to its table: the offset-to-top and
        // typeinfo (Itanium), the locator (MSVC). Delphi VMTs have exact user-slot lengths and are
        // never split by null slots.
        let header = if abi == Abi::Itanium { 16 } else { 8 };
        if abi != Abi::Delphi && (rtti_image || t.symbol || t.from_code) {
            // The words after the run, up to the next table that is not a fragment.
            let mut at = t.address + 8 * u64::from(t.len);
            let mut pending: Vec<u64> = Vec::new();
            for _ in 0..MAX_EXTENSION {
                let next = infos.get(k);
                if let Some(n) = next
                    && n.address == at
                {
                    if !absorbable(n) {
                        break;
                    }
                    // A fragment: its entries (the zero words before it are pending).
                    entries.append(&mut pending);
                    entries.extend(vt.entries_of(&vt.tables[n.vtable as usize]).iter().map(|e| e.function));
                    at = n.address + 8 * u64::from(n.len);
                    k += 1;
                    continue;
                }
                // Not past the header of the next table.
                if next.is_some_and(|n| n.address.checked_sub(header) == Some(at))
                    && !next.is_some_and(absorbable)
                {
                    break;
                }
                let code = |f: u64| {
                    view.is_function(f) || view.section_at(f).is_some_and(|s| s.kind == SectionKind::Code)
                };
                // A table found from code, or any MSVC table, ends where the code refers to
                // the next address (a run the code evidence split: an MSVC vftable followed by
                // an array of function pointers, GZDoom's `FMaterial`); a table found from code
                // takes no null slots (MSVC writes none).
                if (t.from_code || abi != Abi::Itanium)
                    && let Some(k) = vt.at(at)
                    && k.checked_sub(1).is_some_and(|p| {
                        let prev = &vt.tables[p];
                        prev.va + 8 * u64::from(prev.len) == at
                    })
                {
                    break;
                }
                let word = match view.word(at) {
                    Some(Word::Raw(0)) if abi == Abi::Itanium && !t.from_code => 0,
                    Some(Word::Slot(f)) if code(f) => f,
                    Some(Word::Raw(f)) if !view.relocatable() && code(f) => f,
                    Some(Word::Runtime(name)) if PURE.contains(&name) => 0,
                    _ => break,
                };
                pending.push(word);
                at += 8;
            }
            // Trailing null words are padding or the next header, not slots: only what a
            // fragment or a function pointer ends counts.
            while pending.last() == Some(&0) {
                pending.pop();
            }
            entries.extend(pending);
            t.len = entries.len() as u32 - t.first;
        }
        t.len = entries.len() as u32 - t.first;
        out.push(t);
    }
    (out, entries, renumber)
}

/// Itanium construction vtables (a class's tables as seen while one of its bases is built):
/// covered by a `_ZTC` symbol, or pointed to by a VTT (an array of at least two pointers to
/// address points, `_ZTT`, whose first entry is the class's primary table) as a group that
/// is not the class's own. Returns their address points, sorted.
fn construction_tables(view: &View<'_>, infos: &[TableInfo]) -> Vec<u64> {
    let mut out: Vec<u64> = Vec::new();
    for t in infos {
        let header = t.address.saturating_sub(16);
        let named = view
            .symbols_at(header)
            .iter()
            .chain(view.symbol_containing(header))
            .any(|s| s.name.starts_with("_ZTC"));
        if named {
            out.push(t.address);
        }
    }
    // VTTs. A table's address point may be preceded by null slots (a construction vtable's
    // destructors), which ends the run fd-data found before them: an entry points at most 4
    // words before a table.
    let aps: Vec<u64> = infos.iter().map(|t| t.address).collect();
    let table_of = |target: u64| -> Option<usize> {
        let i = aps.partition_point(|&a| a < target);
        let &ap = aps.get(i)?;
        if ap == target {
            return Some(i);
        }
        let gap = ap.checked_sub(target)?;
        if gap > 32 || !gap.is_multiple_of(8) {
            return None;
        }
        let zero = (0..gap / 8).all(|k| matches!(view.word(target + 8 * k), Some(Word::Raw(0))));
        zero.then_some(i)
    };
    let mut candidates: Vec<(u64, usize)> = Vec::new();
    if view.relocatable() {
        for s in view.pointer_slots() {
            if s.slot.is_multiple_of(8)
                && let Some(i) = table_of(s.target)
            {
                candidates.push((s.slot, i));
            }
        }
    } else {
        // Without relocations: the words just behind the tables' groups (VTTs follow the
        // vtable group they belong to) are enough to look at.
        for t in infos {
            let mut at = t.address;
            for _ in 0..512 {
                at += 8;
                match view.word(at) {
                    Some(Word::Raw(v)) => {
                        if let Some(i) = table_of(v) {
                            candidates.push((at, i));
                        }
                    }
                    _ => break,
                }
            }
        }
        candidates.sort_unstable();
        candidates.dedup();
    }
    // Runs of consecutive words.
    let mut k = 0;
    while k < candidates.len() {
        let mut end = k + 1;
        while end < candidates.len() && candidates[end].0 == candidates[end - 1].0 + 8 {
            end += 1;
        }
        if end - k >= 2 {
            let owner = candidates[k].1;
            // The owner's own group: its primary table and the secondaries right after it.
            let own_end = {
                let mut j = owner + 1;
                while j < infos.len() && infos[j].offset != 0 && infos[j].type_info == infos[owner].type_info
                {
                    j += 1;
                }
                j
            };
            let own = |i: usize| i > owner && i < own_end;
            // A VTT lists the vptrs of its class's virtual bases: some entry is one of the
            // owner's secondary tables. (An array of vtable pointers that is not a VTT need not.)
            let is_vtt = infos[owner].offset == 0 && candidates[k + 1..end].iter().any(|&(_, i)| own(i));
            if is_vtt {
                for &(_, i) in &candidates[k + 1..end] {
                    if i == owner || own(i) {
                        continue;
                    }
                    // The whole construction group: its primary and the secondaries after it.
                    out.push(infos[i].address);
                    let mut j = i + 1;
                    while j < infos.len() && infos[j].offset != 0 && infos[j].type_info == infos[i].type_info
                    {
                        out.push(infos[j].address);
                        j += 1;
                    }
                }
            }
        }
        k = end;
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Groups the tables into classes. Itanium: a table with offset-to-top 0 starts a group; the
/// tables right after it with a negative offset-to-top and the same `type_info` (or none) are
/// its secondaries; groups of one `type_info` are one class (the group whose primary some code
/// refers to, else the one a `_ZTV` symbol names, else the first; the others are duplicates).
/// MSVC: one class per type descriptor, one table per locator offset. Returns the classes and
/// the number of duplicate tables left out.
fn group(abi: Abi, infos: &[TableInfo]) -> (Vec<Proto>, usize) {
    #[derive(Clone)]
    struct Group {
        key: (u64, u64),
        tables: Vec<(i64, u32)>,
        has_primary: bool,
        rank: (bool, bool, u64),
    }
    let mut groups: Vec<Group> = Vec::new();
    for (i, t) in infos.iter().enumerate() {
        let i = i as u32;
        let key = |t: &TableInfo| match (t.type_info, t.primary) {
            (0, 0) => (0, t.address),
            (0, primary) => (0, primary),
            (ti, _) => (ti, 0),
        };
        let attach = match (abi, groups.last_mut()) {
            (Abi::Itanium, Some(g)) if t.offset != 0 && t.primary == 0 => {
                let last = *g.tables.last().map(|(_, j)| j).unwrap_or(&u32::MAX);
                let contiguous = last.checked_add(1) == Some(i);
                let same = if t.type_info != 0 { g.key.0 == t.type_info } else { g.key.0 == 0 };
                (contiguous && same && !g.tables.iter().any(|x| x.0 == t.offset)).then_some(g)
            }
            _ => None,
        };
        match attach {
            Some(g) => g.tables.push((t.offset, i)),
            None => groups.push(Group {
                key: key(t),
                tables: vec![(t.offset, i)],
                has_primary: t.offset == 0,
                rank: (!t.referenced, !t.symbol, t.address),
            }),
        }
    }
    // Merge the groups of one type.
    let mut duplicates = 0;
    groups.sort_by_key(|g| (g.key, !g.has_primary, g.rank));
    let mut out: Vec<Proto> = Vec::new();
    let mut i = 0;
    while i < groups.len() {
        let key = groups[i].key;
        let mut j = i;
        while j < groups.len() && groups[j].key == key {
            j += 1;
        }
        let mut proto = Proto { type_info: key.0, tables: groups[i].tables.clone() };
        for g in &groups[i + 1..j] {
            if g.has_primary && groups[i].has_primary {
                duplicates += g.tables.len();
                continue;
            }
            for &(offset, t) in &g.tables {
                if proto.tables.iter().any(|x| x.0 == offset) {
                    duplicates += 1;
                } else {
                    proto.tables.push((offset, t));
                }
            }
        }
        proto.tables.sort_unstable();
        out.push(proto);
        i = j;
    }
    (out, duplicates)
}

fn known_allocators(funcs: &mut Funcs<'_>) {
    for (i, import) in funcs.image.imports().enumerate() {
        if DEALLOC.contains(&import.name) {
            funcs.dealloc_imports.push(i as u32);
        }
        if ALLOC.contains(&import.name) {
            funcs.alloc_imports.push(i as u32);
        }
    }
    for f in funcs.program.functions() {
        if let Some(name) = f.name() {
            let base = unversioned(name);
            if DEALLOC.contains(&base) {
                funcs.dealloc.push(f.entry().0);
            }
            if ALLOC.contains(&base) {
                funcs.alloc.push(f.entry().0);
            }
        }
    }
    funcs.dealloc.sort_unstable();
    funcs.alloc.sort_unstable();
}

/// Votes a function needs to be taken for an allocation or deallocation function without a
/// name.
const MIN_VOTES: usize = 8;

/// Deallocation functions without a name (a statically linked `operator delete`): a callee
/// that at least [`MIN_VOTES`] slot functions call last with `this` as the first argument (on
/// Itanium images, slot functions that return their first argument do not vote), and
/// that is itself in no vtable (a base class's method called at the end of an override is in
/// one) and stores no vtable into its argument. It is *sized* (its second argument is the
/// object's size) when every such call passes a constant there, at least 8, and the constants
/// take at least 3 values (Godot's `Memory::free_static(p, false)` passes a flag). `likely`.
fn infer_deallocators(funcs: &mut Funcs<'_>, facts: &CodeFacts, slot_functions: &[u64], abi: Abi) {
    // Per callee: votes, and the second arguments seen (`None`: not a constant).
    let mut votes: FxHashMap<u64, (usize, Vec<Option<i64>>)> = FxHashMap::default();
    for &f in slot_functions {
        let events = facts.of(f);
        // An Itanium deleting destructor returns nothing; a method returning its first
        // argument returns a class by value through a slot that comes first (`toString()`
        // ending in a call on its result is no destructor).
        if abi == Abi::Itanium && events.iter().any(|e| matches!(e, Event::Return { this: true })) {
            continue;
        }
        let last_call = events.iter().rev().find(|e| matches!(e, Event::Call { .. }));
        if let Some(&Event::Call { target: Callee::Function(x), arg0: Val::This(0), arg1, .. }) = last_call
            && slot_functions.binary_search(&x).is_err()
        {
            let v = votes.entry(x).or_default();
            v.0 += 1;
            v.1.push(match arg1 {
                Val::Const(c) => Some(c),
                _ => None,
            });
        }
    }
    let mut found: Vec<(u64, bool)> = votes
        .into_iter()
        .filter(|(_, v)| v.0 >= MIN_VOTES)
        .map(|(x, (_, mut sizes))| {
            let constant = sizes.iter().all(|s| s.is_some_and(|c| c >= 8));
            sizes.sort_unstable();
            sizes.dedup();
            (x, constant && sizes.len() >= 3)
        })
        .collect();
    found.sort_unstable();
    found.retain(|&(x, _)| {
        !facts.of(x).iter().any(|e| matches!(e, Event::Store { base: StoreBase::This, .. }))
    });
    funcs.dealloc.extend(found.iter().map(|f| f.0));
    funcs.sized_dealloc.extend(found.iter().filter(|f| f.1).map(|f| f.0));
    funcs.dealloc.sort_unstable();
    funcs.dealloc.dedup();
}

/// Allocation functions without a name: a callee whose result, called with a constant first
/// argument, gets a vtable stored at offset 0 or is passed as `this` to a function that installs
/// one (`installers`, sorted entries), at [`MIN_VOTES`] call sites or more, with at least 3
/// different sizes. `likely`.
fn infer_allocators(funcs: &mut Funcs<'_>, facts: &CodeFacts, installers: &[u64]) {
    let mut votes: FxHashMap<u64, Vec<i64>> = FxHashMap::default();
    for &(_, first, len) in &facts.functions {
        let events = &facts.events[first as usize..(first + len) as usize];
        let mut calls: Vec<(u16, u64, i64)> = Vec::new();
        for e in events {
            match *e {
                Event::Call { number, target: Callee::Function(x), arg0, .. } => {
                    if let Val::New { call, offset: 0 } = arg0
                        && installers.binary_search(&x).is_ok()
                        && let Some(&(_, alloc, size)) = calls.iter().find(|c| c.0 == call)
                    {
                        votes.entry(alloc).or_default().push(size);
                    }
                    if let Val::Const(size) = arg0
                        && (8..1 << 28).contains(&size)
                    {
                        calls.push((number, x, size));
                    }
                }
                Event::Store { base: StoreBase::New(k), offset: 0, .. } => {
                    if let Some(&(_, alloc, size)) = calls.iter().find(|c| c.0 == k) {
                        votes.entry(alloc).or_default().push(size);
                    }
                }
                _ => {}
            }
        }
    }
    let mut found: Vec<u64> = votes
        .into_iter()
        .filter(|(_, sizes)| sizes.len() >= MIN_VOTES)
        .filter(|(_, sizes)| {
            let mut distinct = sizes.clone();
            distinct.sort_unstable();
            distinct.dedup();
            distinct.len() >= 3
        })
        .map(|(x, _)| x)
        .collect();
    found.sort_unstable();
    // An installer is a constructor, not an allocator.
    found.retain(|x| installers.binary_search(x).is_err());
    funcs.alloc.extend(found);
    funcs.alloc.sort_unstable();
    funcs.alloc.dedup();
}

/// Breaks cycles of the base graph (malformed RTTI, contradictory inference): depth first from
/// every class in id order; an edge to a class on the current path is dropped. Returns the
/// number dropped.
fn break_cycles(edges: &mut [Vec<Base>]) -> usize {
    let n = edges.len();
    // 0 new, 1 on the path, 2 done.
    let mut color = vec![0u8; n];
    let mut dropped = 0;
    for root in 0..n {
        if color[root] != 0 {
            continue;
        }
        let mut stack: Vec<(usize, usize)> = vec![(root, 0)];
        color[root] = 1;
        while let Some(&mut (c, ref mut next)) = stack.last_mut() {
            if *next < edges[c].len() {
                let b = edges[c][*next].class.index();
                if b >= n || color[b] == 1 {
                    edges[c].remove(*next);
                    dropped += 1;
                    continue;
                }
                *next += 1;
                if color[b] == 0 {
                    color[b] = 1;
                    stack.push((b, 0));
                }
            } else {
                color[c] = 2;
                stack.pop();
            }
        }
    }
    dropped
}

/// The primary base of a class: its non-virtual base at offset 0, one with a primary table
/// first (a base without a table of its own may still be the primary one: RTTI names it, its
/// vtable was never emitted).
pub(crate) fn primary_base(ctx: &Ctx<'_>, edges: &[Vec<Base>], c: ClassId) -> Option<ClassId> {
    let at_zero = || edges[c.index()].iter().filter(|b| !b.is_virtual && b.offset == Some(0));
    at_zero().find(|b| ctx.primary(b.class).is_some()).or_else(|| at_zero().next()).map(|b| b.class)
}

/// The base subobject whose vptr holds class `c`'s table at `offset` (> 0): the base nearest
/// to `c` (fewest steps) at that offset, following bases with known offsets; at one distance, a
/// base with a primary table first.
fn subobject(ctx: &Ctx<'_>, edges: &[Vec<Base>], c: ClassId, offset: i64) -> Option<ClassId> {
    let mut level: Vec<(ClassId, i64)> = vec![(c, 0)];
    let mut seen: FxHashSet<ClassId> = FxHashSet::default();
    for _ in 0..64 {
        let mut next = Vec::new();
        let mut found: Option<ClassId> = None;
        for &(k, at) in &level {
            for b in &edges[k.index()] {
                let Some(o) = b.offset else { continue };
                let Some(here) = at.checked_add(o) else { continue };
                if here == offset && found.is_none_or(|f| ctx.primary(f).is_none()) {
                    found = Some(b.class);
                }
                if seen.insert(b.class) {
                    next.push((b.class, here));
                }
            }
        }
        if found.is_some() || next.is_empty() {
            return found;
        }
        level = next;
    }
    None
}

/// What the slots of a base class hold, also for a base without a vtable of its own: there,
/// a function that two classes deriving from it directly (as their primary base) both have at
/// the same slot is taken for the base's (its "phantom" slot).
struct Chains<'a> {
    ctx: &'a Ctx<'a>,
    edges: &'a [Vec<Base>],
    /// Per class without a primary table: (slot, function), sorted.
    phantom: FxHashMap<ClassId, Vec<(u32, u64)>>,
}

impl<'a> Chains<'a> {
    fn new(ctx: &'a Ctx<'a>, edges: &'a [Vec<Base>]) -> Self {
        let mut children: FxHashMap<ClassId, Vec<ClassId>> = FxHashMap::default();
        for c in 0..ctx.protos.len() {
            let c = ClassId(c as u32);
            if let Some(b) = primary_base(ctx, edges, c)
                && ctx.primary(b).is_none()
                && ctx.primary(c).is_some()
            {
                children.entry(b).or_default().push(c);
            }
        }
        let mut phantom = FxHashMap::default();
        for (b, kids) in children {
            if kids.len() < 2 {
                continue;
            }
            let mut all: Vec<(u32, u64)> = kids
                .iter()
                .filter_map(|&k| ctx.primary(k))
                .flat_map(|t| ctx.entries(t).enumerate().map(|(s, f)| (s as u32, f)))
                .filter(|&(_, f)| f != 0)
                .collect();
            all.sort_unstable();
            let shared: Vec<(u32, u64)> =
                all.chunk_by(|a, b| a == b).filter(|run| run.len() >= 2).map(|run| run[0]).collect();
            if !shared.is_empty() {
                phantom.insert(b, shared);
            }
        }
        Chains { ctx, edges, phantom }
    }

    /// The function base `b` has in slot `s` of its primary table.
    fn entry(&self, b: ClassId, s: u32) -> Option<u64> {
        match self.ctx.primary(b) {
            Some(t) => self.ctx.entry(t, s),
            None => {
                let list = self.phantom.get(&b)?;
                let i = list.partition_point(|e| e.0 < s);
                list.get(i).filter(|e| e.0 == s).map(|e| e.1)
            }
        }
    }

    /// Whether base `b`'s primary table has slot `s`.
    fn has(&self, b: ClassId, s: u32) -> bool {
        match self.ctx.primary(b) {
            Some(t) => self.ctx.len(t) > s,
            None => self.entry(b, s).is_some(),
        }
    }

    /// The bases a table of class `c` at `offset` inherits its slots from, nearest first.
    fn chain(&self, c: ClassId, offset: i64) -> Vec<ClassId> {
        let mut chain: Vec<ClassId> = Vec::new();
        let mut at = if offset == 0 {
            primary_base(self.ctx, self.edges, c)
        } else {
            subobject(self.ctx, self.edges, c, offset)
        };
        while let Some(b) = at {
            if chain.contains(&b) || chain.len() >= 64 || b == c {
                break;
            }
            chain.push(b);
            at = primary_base(self.ctx, self.edges, b);
        }
        chain
    }
}

/// A this-adjusting thunk at `va` (see [`code::this_thunk`]).
fn this_thunk(ctx: &Ctx<'_>, va: u64) -> Option<(u64, i64)> {
    let this = if ctx.input.image.format() == Format::Pe {
        iced_x86::Register::RCX
    } else {
        iced_x86::Register::RDI
    };
    code::this_thunk(ctx.input.view, ctx.input.program, this, va)
}

/// A non-virtual thunk its symbol names, `_ZThn<k>_<target>` (the compiler may have merged it
/// with a copy of its target, so that its code is no `jmp`): (target, -k), when the target is
/// a function of the image.
fn symbol_thunk<'a>(
    ctx: &Ctx<'a>,
    by_name: &std::cell::OnceCell<FxHashMap<&'a str, u64>>,
    va: u64,
) -> Option<(u64, i64)> {
    let program = ctx.input.program;
    let name = program.function(program.function_at(Va(va))?).name()?;
    let rest = name.strip_prefix("_ZThn")?;
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    let adjust: i64 = rest.get(..digits)?.parse().ok()?;
    let target = format!("_Z{}", rest.get(digits..)?.strip_prefix('_')?);
    let by_name =
        by_name.get_or_init(|| program.functions().filter_map(|f| Some((f.name()?, f.entry().0))).collect());
    let &entry = by_name.get(target.as_str())?;
    Some((entry, -adjust))
}

/// Slots of every class table: owners, kinds, destructors, pure virtuals, thunks. Returns the
/// tables (grouped by class, by offset), the slots and the address index.
fn slot_model(ctx: &Ctx<'_>, edges: &[Vec<Base>]) -> (Vec<ClassTable>, Vec<Slot>, Vec<(u64, u32)>) {
    let n = ctx.protos.len();
    let program = ctx.input.program;
    // Pure virtual functions: the imports (0 entries), functions named so, and functions that
    // never return and sit in slots of several classes at several slot numbers.
    // Per function: (occurrences, its first slot number, whether its slot numbers differ).
    let mut occurrences: FxHashMap<u64, (u32, u32, u32)> = FxHashMap::default();
    for p in ctx.protos {
        for &(_, i) in &p.tables {
            for (s, f) in ctx.entries(i).enumerate() {
                let e = occurrences.entry(f).or_insert((0, s as u32, 0));
                e.0 += 1;
                if e.1 != s as u32 {
                    e.2 = 1;
                }
            }
        }
    }
    let is_pure = |f: u64| -> Option<Status> {
        if f == 0 {
            return Some(Status::Rtti);
        }
        let id = program.function_at(Va(f))?;
        let func = program.function(id);
        if let Some(name) = func.name()
            && PURE.contains(&unversioned(name))
        {
            return Some(Status::Rtti);
        }
        let &(count, _, differ) = occurrences.get(&f)?;
        (func.is_noreturn() && count >= 3 && differ == 1).then_some(Status::Likely)
    };
    let t = fd_core::phase!("classes.slots.dtors");
    let dtors = destructor_slots(ctx, edges);
    drop(t);
    let t = fd_core::phase!("classes.slots.chains");
    let chains = Chains::new(ctx, edges);
    let functions_by_name = std::cell::OnceCell::new();
    drop(t);
    let _t = fd_core::phase!("classes.slots.model");

    let mut tables = Vec::new();
    let mut slots = Vec::new();
    let mut by_address = Vec::new();
    for c in 0..n {
        let class = ClassId(c as u32);
        for &(offset, i) in &ctx.protos[c].tables {
            let info = ctx.infos[i as usize];
            // The chain whose tables the slots are compared with.
            let chain = chains.chain(class, offset);
            let first_slot = slots.len() as u32;
            for (s, f) in ctx.entries(i).enumerate() {
                let s32 = s as u32;
                let mut slot = Slot {
                    function: f,
                    owner: None,
                    kind: MethodKind::Introduced,
                    status: Status::Rtti,
                    target: 0,
                    adjust: 0,
                    folded: false,
                };
                if let Some(status) = is_pure(f) {
                    slot.kind = MethodKind::Pure;
                    slot.status = status;
                } else if let Some((target, adjust)) = (offset != 0)
                    .then(|| this_thunk(ctx, f).or_else(|| symbol_thunk(ctx, &functions_by_name, f)))
                    .flatten()
                {
                    slot.kind = MethodKind::Thunk;
                    slot.target = target;
                    slot.adjust = adjust;
                } else {
                    // The owner: the most-base class up the chain with the same function here.
                    let mut owner = if offset == 0 { Some(class) } else { None };
                    for &b in &chain {
                        match chains.entry(b, s32) {
                            Some(g) if g == f => owner = Some(b),
                            // A base without a table whose slot is not known: look further up.
                            None if ctx.primary(b).is_none() => {}
                            _ => break,
                        }
                    }
                    // A secondary table's own entry: Itanium reaches a derived class's override
                    // through a thunk, so another entry is the subobject's (inherited); MSVC
                    // enters overrides with `this` at the subobject, without a thunk.
                    let owner = match (owner, ctx.abi) {
                        (Some(o), _) => Some(o),
                        (None, Abi::Itanium) => chain.first().copied().filter(|&b| ctx.primary(b).is_some()),
                        (None, Abi::Msvc | Abi::Delphi) => Some(class),
                    };
                    slot.owner = owner;
                    if owner.is_none() {
                        // Itanium, a secondary table of a base without a table: not known.
                        slot.kind = MethodKind::Unknown;
                        slot.status = Status::Likely;
                        slots.push(slot);
                        continue;
                    }
                    let base_has = offset != 0 || chain.first().is_some_and(|&b| chains.has(b, s32));
                    slot.kind = if owner != Some(class) {
                        MethodKind::Inherited
                    } else if base_has {
                        MethodKind::Override
                    } else {
                        MethodKind::Introduced
                    };
                    // Against a base without a table (or no known base of a secondary table)
                    // the kind is a guess: the base's slots are not known.
                    let unknown_base = chain.first().is_some_and(|&b| ctx.primary(b).is_none());
                    if (offset != 0 && chain.is_empty()) || (unknown_base && owner == Some(class)) {
                        slot.status = Status::Likely;
                    }
                    if let Some((kind, status)) = dtors.get(&(class, offset, s32)) {
                        slot.kind = *kind;
                        slot.status = slot.status.max(*status);
                    }
                    let inferred =
                        chain.iter().any(|&b| edge_status(edges, class, b) == Some(Status::Likely));
                    if inferred && slot.kind != MethodKind::Introduced {
                        slot.status = Status::Likely;
                    }
                }
                slots.push(slot);
            }
            by_address.push((info.address, tables.len() as u32));
            tables.push(ClassTable {
                class,
                address: info.address,
                offset,
                vtable: info.vtable,
                first_slot,
                len: slots.len() as u32 - first_slot,
            });
        }
    }
    by_address.sort_unstable();
    mark_folded(&tables, &mut slots, edges);
    (tables, slots, by_address)
}

/// The status of the chain of edges from `c` up to its ancestor `b` (the weakest).
fn edge_status(edges: &[Vec<Base>], c: ClassId, b: ClassId) -> Option<Status> {
    let mut at = c;
    let mut status = Status::Rtti;
    for _ in 0..64 {
        let e = edges[at.index()].iter().find(|e| e.offset == Some(0) && !e.is_virtual)?;
        status = status.max(e.status);
        if e.class == b {
            return Some(status);
        }
        at = e.class;
    }
    None
}

/// Marks the slots of functions whose owners differ between occurrences (one body in the slots
/// of unrelated classes: identical-code folding).
fn mark_folded(tables: &[ClassTable], slots: &mut [Slot], _edges: &[Vec<Base>]) {
    let mut owners: FxHashMap<u64, Option<ClassId>> = FxHashMap::default();
    let mut folded: FxHashSet<u64> = FxHashSet::default();
    for t in tables {
        for s in &slots[t.first_slot as usize..(t.first_slot + t.len) as usize] {
            let Some(owner) = s.owner else { continue };
            match owners.get(&s.function) {
                None => {
                    owners.insert(s.function, Some(owner));
                }
                Some(Some(o)) if *o != owner => {
                    folded.insert(s.function);
                }
                _ => {}
            }
        }
    }
    for s in slots.iter_mut() {
        if folded.contains(&s.function) {
            s.folded = true;
        }
    }
}

/// The destructor slots: (class, table offset, slot) → kind and status. Evidence: the slot
/// functions' symbols; their code (a deleting destructor frees `this`; a destructor installs
/// the class's vtables into `this`; Itanium's deleting destructor calls the complete one).
/// A slot's meaning is that of the class that introduces it: evidence found in any class of
/// a primary chain holds for every class that inherits the slot.
fn destructor_slots(
    ctx: &Ctx<'_>,
    edges: &[Vec<Base>],
) -> FxHashMap<(ClassId, i64, u32), (MethodKind, Status)> {
    if ctx.abi == Abi::Delphi {
        return FxHashMap::default();
    }
    let program = ctx.input.program;
    let facts = ctx.facts;
    let n = ctx.protos.len();
    let has = |f: u64, flag: u8| ctx.flags(f) & flag != 0;
    let calls_this = |f: u64, g: u64| {
        has(f, Flags::CALLS_THIS)
            && facts.of(f).iter().any(|e| matches!(e, Event::Call { target: Callee::Function(x), arg0: Val::This(0), .. } if *x == g))
    };
    let symbol_kind = |f: u64| -> Option<MethodKind> {
        let name = program.function(program.function_at(Va(f))?).name()?;
        let base = unversioned(name);
        let base = base.split('.').next().unwrap_or(base);
        if base.starts_with("_Z") {
            if base.ends_with("D0Ev") {
                return Some(MethodKind::DeletingDestructor);
            }
            if base.ends_with("D1Ev") || base.ends_with("D2Ev") {
                return Some(MethodKind::Destructor);
            }
        } else if base.starts_with("??_G") || base.starts_with("??_E") {
            return Some(MethodKind::DeletingDestructor);
        } else if base.starts_with("??1") {
            return Some(MethodKind::Destructor);
        }
        None
    };
    // Each class's primary chain with the length of each member's primary table (0 for a
    // base without one), nearest first, itself included.
    let chain_of = |c: ClassId| -> Vec<(ClassId, u32)> {
        let mut chain = vec![(c, ctx.primary(c).map_or(0, |p| ctx.len(p)))];
        let mut at = c;
        while let Some(b) = primary_base(ctx, edges, at) {
            if chain.len() >= 64 || chain.iter().any(|x| x.0 == b) {
                break;
            }
            chain.push((b, ctx.primary(b).map_or(0, |p| ctx.len(p))));
            at = b;
        }
        chain
    };
    // The introducer of slot `s`: the most-base member of the chain whose table has it.
    let introducer =
        |chain: &[(ClassId, u32)], s: u32| chain.iter().rev().find(|x| x.1 > s).map_or(chain[0].0, |x| x.0);
    // Evidence, by the slot's introducer: what symbols say; and per candidate pair (Itanium)
    // or slot (MSVC), a score summed over the classes that show it.
    let mut named: FxHashMap<(ClassId, u32), MethodKind> = FxHashMap::default();
    let mut scores: FxHashMap<(ClassId, u32), u32> = FxHashMap::default();
    let mut chains: Vec<Vec<(ClassId, u32)>> = Vec::with_capacity(n);
    for c in 0..n {
        let class = ClassId(c as u32);
        let chain = chain_of(class);
        if let Some(p) = ctx.primary(class) {
            let len = ctx.len(p);
            for s in 0..len {
                let Some(f) = ctx.entry(p, s).filter(|&f| f != 0) else { continue };
                if let Some(kind) = symbol_kind(f) {
                    named.insert((introducer(&chain, s), s), kind);
                    continue;
                }
                let score = match ctx.abi {
                    Abi::Itanium => {
                        // The pair (s, s + 1): complete, deleting; introduced by one class.
                        let Some(g) = ctx.entry(p, s + 1).filter(|&g| g != 0 && g != f) else { continue };
                        if introducer(&chain, s) != introducer(&chain, s + 1) {
                            continue;
                        }
                        let (fi, gi) = (has(f, Flags::INSTALLS), has(g, Flags::INSTALLS));
                        let (calls, frees) = (calls_this(g, f), has(g, Flags::FREES));
                        if !(calls || (frees && (fi || gi)) || (fi && gi)) {
                            continue;
                        }
                        3 * u32::from(calls) + 2 * u32::from(frees) + u32::from(fi) + u32::from(gi)
                    }
                    Abi::Msvc => {
                        if !has(f, Flags::FREES) {
                            continue;
                        }
                        let body = has(f, Flags::INSTALLS)
                            || facts.of(f).iter().any(|e| match *e {
                                Event::Call { target: Callee::Function(x), arg0: Val::This(0), .. } => {
                                    has(x, Flags::INSTALLS)
                                }
                                _ => false,
                            });
                        if !body {
                            continue;
                        }
                        1
                    }
                    Abi::Delphi => continue,
                };
                *scores.entry((introducer(&chain, s), s)).or_default() += score;
            }
        }
        chains.push(chain);
    }
    // Per introducer: the named slots, else its best candidate (a class has one virtual
    // destructor; ties: the lower slot).
    let mut at_intro: FxHashMap<ClassId, Vec<(u32, MethodKind, Status)>> = FxHashMap::default();
    let mut named_sorted: Vec<((ClassId, u32), MethodKind)> = named.into_iter().collect();
    named_sorted.sort_unstable_by_key(|e| e.0);
    for ((intro, s), kind) in named_sorted {
        at_intro.entry(intro).or_default().push((s, kind, Status::Rtti));
    }
    let mut best: FxHashMap<ClassId, (u32, u32)> = FxHashMap::default();
    for (&(intro, s), &score) in &scores {
        if at_intro.contains_key(&intro) {
            continue;
        }
        let e = best.entry(intro).or_insert((s, score));
        if score > e.1 || (score == e.1 && s < e.0) {
            *e = (s, score);
        }
    }
    let mut best: Vec<(ClassId, (u32, u32))> = best.into_iter().collect();
    best.sort_unstable();
    for (intro, (s, _)) in best {
        let list = at_intro.entry(intro).or_default();
        match ctx.abi {
            Abi::Itanium => {
                list.push((s, MethodKind::Destructor, Status::Likely));
                list.push((s + 1, MethodKind::DeletingDestructor, Status::Likely));
            }
            Abi::Msvc => list.push((s, MethodKind::DeletingDestructor, Status::Likely)),
            Abi::Delphi => {}
        }
    }
    let mut out = FxHashMap::default();
    for c in 0..n {
        let class = ClassId(c as u32);
        let chain = &chains[c];
        if let Some(p) = ctx.primary(class) {
            let len = ctx.len(p);
            for &(member, _) in chain {
                for &(s, kind, status) in at_intro.get(&member).into_iter().flatten() {
                    if s < len && introducer(chain, s) == member {
                        out.insert((class, 0, s), (kind, status));
                    }
                }
            }
        }
        // A secondary table's slots that are destructor slots of its subobject's class.
        for &(offset, i) in ctx.protos[c].tables.iter().filter(|t| t.0 != 0) {
            let Some(base) = subobject(ctx, edges, class, offset) else { continue };
            let base_chain = &chains[base.index()];
            for &(member, _) in base_chain {
                for &(s, kind, status) in at_intro.get(&member).into_iter().flatten() {
                    if s < ctx.len(i) && introducer(base_chain, s) == member {
                        out.insert((class, offset, s), (kind, status));
                    }
                }
            }
        }
    }
    out
}

/// Constructor and destructor candidates: the functions that store one of a class's vtables
/// into `this` (see `docs/internals/CLASSES.md`, "Constructors and destructors").
fn structors(ctx: &Ctx<'_>, tables: &[ClassTable], slots: &[Slot]) -> Vec<Structor> {
    if ctx.abi == Abi::Delphi {
        let view = ctx.input.view;
        let program = ctx.input.program;
        let mut out = Vec::new();
        for (c, p) in ctx.protos.iter().enumerate() {
            if p.type_info == 0 {
                continue;
            }
            let Some(f) = rtti::delphi_destroy(view, p.type_info) else { continue };
            if program.function_at(Va(f)).is_none() {
                continue;
            }
            // Only claim `Destroy` on classes that introduce or override it (not inherited).
            let inherited = rtti::delphi_parent(view, p.type_info)
                .and_then(|parent| rtti::delphi_destroy(view, parent))
                == Some(f);
            if inherited {
                continue;
            }
            out.push(Structor {
                function: f,
                class: ClassId(c as u32),
                kind: StructorKind::Destructor,
                evidence: StructorEvidence::SLOT,
                number: 1,
            });
        }
        out.sort_by_key(|s| (s.class, s.kind, s.function));
        return out;
    }
    let facts = ctx.facts;
    // Destructor slots' functions, and every slot function.
    let mut dtor_slot: FxHashMap<u64, (ClassId, MethodKind)> = FxHashMap::default();
    let mut in_slot: Vec<u64> = Vec::with_capacity(slots.len());
    for t in tables {
        for s in &slots[t.first_slot as usize..(t.first_slot + t.len) as usize] {
            in_slot.push(s.function);
            if t.offset == 0 && matches!(s.kind, MethodKind::Destructor | MethodKind::DeletingDestructor) {
                dtor_slot.entry(s.function).or_insert((t.class, s.kind));
            }
        }
    }
    in_slot.sort_unstable();
    in_slot.dedup();
    // Functions a destructor slot's function calls on `this`.
    let mut called_by_dtor: Vec<u64> = Vec::new();
    for &f in dtor_slot.keys() {
        for e in facts.of(f) {
            if let Event::Call { target: Callee::Function(x), arg0: Val::This(0), .. } = *e {
                called_by_dtor.push(x);
            }
        }
    }
    called_by_dtor.sort_unstable();
    called_by_dtor.dedup();
    // Callees on the result of an allocation.
    let mut after_alloc: Vec<u64> = Vec::new();
    for &(_, first, len) in &facts.functions {
        let events = &facts.events[first as usize..(first + len) as usize];
        for_each_allocation(ctx, events, |_, use_| {
            if let AllocUse::Passed(x) | AllocUse::PassedBefore(x) = use_ {
                after_alloc.push(x);
            }
        });
    }
    after_alloc.sort_unstable();
    after_alloc.dedup();
    let contains = |v: &[u64], x: u64| v.binary_search(&x).is_ok();
    let mut out = Vec::new();
    for (k, &(entry, first, len)) in facts.functions.iter().enumerate() {
        let flags = ctx.flags[k];
        if flags & Flags::INSTALLS == 0 {
            continue;
        }
        let events = &facts.events[first as usize..(first + len) as usize];
        // The tables stored at `this + 0`, first and last.
        let mut stored = events.iter().filter_map(|e| match *e {
            Event::Store { base: StoreBase::This, offset: 0, table, .. } => Some(table),
            _ => None,
        });
        let Some(first_table) = stored.next() else { continue };
        let last_table = stored.next_back().unwrap_or(first_table);
        let mut evidence = StructorEvidence::INSTALLS;
        if flags & Flags::RETURNS_THIS != 0 {
            evidence.0 |= StructorEvidence::RETURNS_THIS.0;
        }
        let frees = flags & Flags::FREES != 0;
        if frees {
            evidence.0 |= StructorEvidence::FREES.0;
        }
        let class_of = |t: u32| ctx.table_class.get(t as usize).map(|c| c.0);
        let (kind, own) = if let Some(&(class, kind)) = dtor_slot.get(&entry) {
            evidence.0 |= StructorEvidence::SLOT.0;
            let kind = if kind == MethodKind::DeletingDestructor {
                StructorKind::DeletingDestructor
            } else {
                StructorKind::Destructor
            };
            (kind, Some(class))
        } else if contains(&in_slot, entry) {
            // A virtual method that re-installs a vtable: not a constructor; nothing claimed.
            continue;
        } else if contains(&called_by_dtor, entry) || frees {
            if contains(&called_by_dtor, entry) {
                evidence.0 |= StructorEvidence::CALLED_BY_DTOR.0;
            }
            let kind = if frees { StructorKind::DeletingDestructor } else { StructorKind::Destructor };
            (kind, class_of(first_table))
        } else {
            if contains(&after_alloc, entry) {
                evidence.0 |= StructorEvidence::AFTER_ALLOC.0;
            }
            (StructorKind::Constructor, class_of(last_table))
        };
        let Some(class) = own.filter(|c| c.index() < ctx.protos.len()) else { continue };
        out.push(Structor { function: entry, class, kind, evidence, number: 0 });
    }
    out.sort_by_key(|s| (s.class, s.kind, s.function));
    let mut i = 0;
    while i < out.len() {
        let (c, k) = (out[i].class, out[i].kind);
        let mut number = 1;
        while i < out.len() && out[i].class == c && out[i].kind == k {
            out[i].number = number;
            number += 1;
            i += 1;
        }
    }
    out
}

/// What happens to the result of an allocation.
#[derive(Clone, Copy)]
enum AllocUse {
    /// Passed as the first argument to this function, and no table is stored into the object
    /// afterwards: the function is the one that makes the object what it is (its
    /// constructor, when it is a candidate).
    Passed(u64),
    /// Passed as the first argument to this function, before a table is stored into it (an
    /// inlined constructor calling its base's).
    PassedBefore(u64),
    /// Gets this table stored at offset 0 (the last such store).
    Installed(u32),
}

/// Calls `f(size, use)` for each use of the result of an allocation call with a constant
/// size in `events` (one function's).
fn for_each_allocation(ctx: &Ctx<'_>, events: &[Event], mut f: impl FnMut(u32, AllocUse)) {
    // (call number, size, the functions it is passed to, the last table stored into it).
    struct Alloc {
        call: u16,
        size: u32,
        passed: Vec<(u64, bool)>,
        table: Option<u32>,
    }
    let mut allocs: Vec<Alloc> = Vec::new();
    for e in events {
        match *e {
            Event::Call { number, target, arg0, .. } => {
                if let Val::New { call, offset: 0 } = arg0
                    && let Callee::Function(x) = target
                    && let Some(a) = allocs.iter_mut().find(|a| a.call == call)
                {
                    a.passed.push((x, false));
                }
                if let Val::Const(size) = arg0
                    && ctx.funcs.is_alloc(target)
                    && (1..1 << 28).contains(&size)
                {
                    allocs.push(Alloc { call: number, size: size as u32, passed: Vec::new(), table: None });
                }
            }
            Event::Store { base: StoreBase::New(k), offset: 0, table, .. } => {
                if let Some(a) = allocs.iter_mut().find(|a| a.call == k) {
                    a.table = Some(table);
                    for p in &mut a.passed {
                        p.1 = true;
                    }
                }
            }
            _ => {}
        }
    }
    for a in allocs {
        for &(x, before) in &a.passed {
            f(a.size, if before { AllocUse::PassedBefore(x) } else { AllocUse::Passed(x) });
        }
        if let Some(t) = a.table {
            f(a.size, AllocUse::Installed(t));
        }
    }
}

/// Object sizes (`likely`): the constant size a deleting destructor passes, with `this`, to a
/// sized deallocation function known by name (`operator delete(void*, size_t)`); else the size
/// of an allocation (a known allocation function with a constant size) whose result the
/// class's constructor candidate receives with no table stored into it afterwards, or that
/// gets the class's primary vtable stored at offset 0 last. When the evidence disagrees, the
/// most frequent size (ties: the smaller); a base's size larger than a derived class's is
/// dropped.
fn sizes(ctx: &Ctx<'_>, structors: &[Structor], edges: &[Vec<Base>]) -> Vec<Option<u32>> {
    let n = ctx.protos.len();
    if ctx.abi == Abi::Delphi {
        let view = ctx.input.view;
        return ctx
            .protos
            .iter()
            .map(|p| {
                (p.type_info != 0)
                    .then(|| {
                        rtti::delphi_instance_size(view, p.type_info).and_then(|s| u32::try_from(s).ok())
                    })
                    .flatten()
            })
            .collect();
    }
    let facts = ctx.facts;
    let mut from_delete: Vec<Vec<u32>> = vec![Vec::new(); n];
    let mut from_new: Vec<Vec<u32>> = vec![Vec::new(); n];
    let mut ctor_class: FxHashMap<u64, ClassId> = FxHashMap::default();
    // The destructors: candidates, and the deleting destructors in slots.
    let mut deleting: Vec<(u64, ClassId)> = Vec::new();
    for s in structors {
        match s.kind {
            StructorKind::Constructor => {
                ctor_class.insert(s.function, s.class);
            }
            _ => deleting.push((s.function, s.class)),
        }
    }
    for c in 0..n {
        let class = ClassId(c as u32);
        let Some(primary) = ctx.primary(class) else { continue };
        deleting
            .extend(ctx.entries(primary).filter(|&f| ctx.flags(f) & Flags::FREES != 0).map(|f| (f, class)));
    }
    deleting.sort_unstable();
    deleting.dedup();
    for &(f, class) in &deleting {
        for e in facts.of(f) {
            if let Event::Call { target, arg0: Val::This(0), arg1: Val::Const(size), .. } = *e
                && ctx.funcs.is_sized_dealloc(target)
                && (1..1 << 28).contains(&size)
            {
                from_delete[class.index()].push(size as u32);
            }
        }
    }
    for &(_, first, len) in &facts.functions {
        let events = &facts.events[first as usize..(first + len) as usize];
        for_each_allocation(ctx, events, |size, use_| match use_ {
            // The object's own constructor; not a base's, called by an inlined constructor
            // that stores the derived class's table afterwards.
            AllocUse::Passed(x) => {
                if let Some(&class) = ctor_class.get(&x) {
                    from_new[class.index()].push(size);
                }
            }
            AllocUse::PassedBefore(_) => {}
            AllocUse::Installed(t) => {
                if let Some(&(class, 0)) = ctx.table_class.get(t as usize)
                    && class.index() < n
                {
                    from_new[class.index()].push(size);
                }
            }
        });
    }
    let pick = |v: &mut Vec<u32>| -> Option<u32> {
        v.sort_unstable();
        let mut best = (0usize, 0u32);
        for run in v.chunk_by(|a, b| a == b) {
            if run.len() > best.0 {
                best = (run.len(), run[0]);
            }
        }
        (best.0 > 0).then_some(best.1)
    };
    let mut sizes: Vec<Option<u32>> =
        (0..n).map(|c| pick(&mut from_delete[c]).or_else(|| pick(&mut from_new[c]))).collect();
    // A base is never larger than a class derived from it at offset 0: the base's evidence is
    // wrong (a derived object's allocation), its size is dropped.
    let mut drop = vec![false; n];
    for (c, list) in edges.iter().enumerate() {
        for b in list.iter().filter(|b| b.offset == Some(0) && !b.is_virtual) {
            if let (Some(bs), Some(ds)) = (sizes.get(b.class.index()).copied().flatten(), sizes[c])
                && bs > ds
            {
                drop[b.class.index()] = true;
            }
        }
    }
    for (size, drop) in sizes.iter_mut().zip(drop) {
        if drop {
            *size = None;
        }
    }
    sizes
}

/// A class's (name, identifier, raw name, source).
type ClassName_ = (Box<str>, Box<str>, Box<str>, NameSource);

/// Names of the classes: the RTTI type name demangled, else a `_ZTV` symbol's class, else
/// `class_<hex of the primary address point>`; identifiers made unique by `_2`, `_3`, … in id
/// order.
fn class_names(
    view: &View<'_>,
    vt: &Vtables,
    infos: &[TableInfo],
    protos: &[Proto],
    rtti: &Rtti,
    abi: Abi,
) -> Vec<ClassName_> {
    use rayon::prelude::*;
    // Demangled in parallel, made unique in id order.
    let spelled: Vec<(String, String, Vec<u8>, NameSource)> = protos
        .par_iter()
        .map_init(fd_names::Demangler::new, |demangler, p| {
            let mut raw: Vec<u8> = Vec::new();
            let mut source = NameSource::Address;
            if let Some(ty) = (p.type_info != 0).then(|| rtti.get(p.type_info)).flatten() {
                raw = rtti.name(view, ty).to_vec();
                source = NameSource::Rtti;
            } else if let Some(&(_, i)) = p.tables.first() {
                let table = &vt.tables[infos[i as usize].vtable as usize];
                if let Some(bytes) = class_name(view, table.class) {
                    raw = bytes.to_vec();
                    source = if matches!(table.class, ClassName::Symbol(_)) {
                        NameSource::Symbol
                    } else {
                        NameSource::Rtti
                    };
                }
            }
            let demangled = (!raw.is_empty())
                .then(|| {
                    let d = if abi == Abi::Delphi {
                        demangler.delphi_class(&raw)
                    } else {
                        demangler.rtti_class(&raw)
                    };
                    d.map(|d| (d.full.to_string(), d.ident.to_string()))
                })
                .flatten();
            let address = p.tables.first().map_or(p.type_info, |&(_, i)| infos[i as usize].address);
            let (name, ident) = match demangled {
                Some(d) => d,
                None => {
                    source = NameSource::Address;
                    let s = format!("class_{address:x}");
                    (s.clone(), s)
                }
            };
            (name, ident, raw, source)
        })
        .collect();
    let mut taken: FxHashMap<String, u32> = FxHashMap::default();
    let mut out = Vec::with_capacity(protos.len());
    for (name, ident, raw, source) in spelled {
        let ident = match taken.get_mut(&ident) {
            Some(count) => {
                *count += 1;
                let mut k = *count;
                loop {
                    let candidate = format!("{ident}_{k}");
                    if !taken.contains_key(&candidate) {
                        taken.insert(candidate.clone(), 1);
                        break candidate;
                    }
                    k += 1;
                }
            }
            None => {
                taken.insert(ident.clone(), 1);
                ident
            }
        };
        let raw = String::from_utf8_lossy(&raw).into_owned();
        out.push((name.into_boxed_str(), ident.into_boxed_str(), raw.into_boxed_str(), source));
    }
    out
}

/// The name the model gives each function it knows (see [`DerivedName`]): a destructor or
/// constructor candidate of one class by its role; else the method of a unique owner and slot;
/// else a thunk. Functions with several owners (folded) get none.
fn derived_names(index: &ClassIndex) -> Vec<(u64, DerivedName)> {
    let mut out: Vec<(u64, DerivedName)> = Vec::new();
    let roles = &index.roles;
    let mut i = 0;
    while i < roles.len() {
        let f = roles[i].0;
        let mut j = i;
        while j < roles.len() && roles[j].0 == f {
            j += 1;
        }
        let mine = &roles[i..j];
        i = j;
        // Destructor slots and structor candidates of one class.
        let mut structor: Option<(ClassId, StructorKind, u32)> = None;
        let mut ambiguous = false;
        for &(_, role) in mine {
            let candidate = match role {
                Role::Structor(k) => {
                    let s = index.structor(k);
                    Some((s.class, s.kind, s.number))
                }
                Role::Slot { class, table, slot } => {
                    index.slot(class, table, slot).and_then(|s| match s.kind {
                        MethodKind::Destructor => {
                            Some((s.owner.unwrap_or(class), StructorKind::Destructor, 1))
                        }
                        MethodKind::DeletingDestructor => {
                            Some((s.owner.unwrap_or(class), StructorKind::DeletingDestructor, 1))
                        }
                        _ => None,
                    })
                }
            };
            if let Some(c) = candidate {
                match structor {
                    None => structor = Some(c),
                    Some(prev) if prev.0 == c.0 && prev.1 == c.1 => {
                        if c.2 > prev.2 {
                            structor = Some(c);
                        }
                    }
                    Some(_) => ambiguous = true,
                }
            }
        }
        if let (Some((class, kind, number)), false) = (structor, ambiguous) {
            out.push((f, DerivedName::Structor { class, kind, number }));
            continue;
        }
        // Methods: one owner, one (offset, slot).
        let mut method: Option<(ClassId, i64, u32)> = None;
        let mut thunk: Option<(u64, i64)> = None;
        let mut several = false;
        for &(_, role) in mine {
            let Role::Slot { class, table, slot } = role else { continue };
            let Some(s) = index.slot(class, table, slot) else { continue };
            let t = &index.tables(class)[table as usize];
            if s.kind == MethodKind::Thunk {
                thunk = Some((s.target, s.adjust));
                continue;
            }
            if s.kind == MethodKind::Pure || s.folded {
                several = true;
                continue;
            }
            let Some(owner) = s.owner else { continue };
            // The owner's own position of the function: its primary table when it is there.
            let at = if owner == class { (t.offset, slot) } else { (0, slot) };
            let candidate = (owner, at.0, at.1);
            match method {
                None => method = Some(candidate),
                Some(m) if m == candidate => {}
                Some(m) => {
                    // A function in the owner's primary table and in a secondary table of a
                    // derived class (an override without a thunk): the primary position.
                    if m.0 == candidate.0 && (m.1 == 0) != (candidate.1 == 0) {
                        method = Some(if m.1 == 0 { m } else { candidate });
                    } else {
                        several = true;
                    }
                }
            }
        }
        if several {
            continue;
        }
        if let Some((class, offset, slot)) = method {
            out.push((f, DerivedName::Virtual { class, offset, slot }));
        } else if let Some((target, adjust)) = thunk {
            out.push((f, DerivedName::Thunk { target, adjust }));
        }
    }
    out
}

/// Returns whether `ancestor` is `class` or a single-inheritance primary ancestor of `class`.
fn is_ancestor(edges: &[Vec<Base>], ancestor: ClassId, mut class: ClassId) -> bool {
    for _ in 0..64 {
        if class == ancestor {
            return true;
        }
        let Some(next) = edges.get(class.index()).and_then(|list| list.first()).map(|b| b.class) else {
            return false;
        };
        class = next;
    }
    false
}

/// Adds Delphi metadata method names (`vmtMethodTable`, built-in `TObject` system slots,
/// `vmtTypeInfo` property getters/setters, and `vmtDynamicTable` message/dynamic handlers) to
/// `index.names` and `index.method_names`, taking precedence over generic `vf<slot>` names while
/// keeping unambiguous `Destroy` structor names. When a derived class re-publishes an inherited
/// property getter/setter with the same function and name, ownership resolves to the most-base
/// ancestor; unrelated collisions (folded bodies) are skipped.
fn add_delphi_methods(
    view: &View<'_>,
    program: &Program,
    protos: &[Proto],
    edges: &[Vec<Base>],
    index: &mut ClassIndex,
) {
    // (code_va, priority, class, name) — lower priority number wins:
    // 0 = published method / built-in TObject slot, 1 = TypeInfo property getter/setter, 2 = dynamic/message.
    let mut entries: Vec<(u64, u8, ClassId, String)> = Vec::new();
    for (c, p) in protos.iter().enumerate() {
        if p.type_info == 0 {
            continue;
        }
        let class = ClassId(c as u32);
        for (va, name) in rtti::delphi_published_methods(view, p.type_info) {
            if program.function_at(Va(va)).is_some() {
                entries.push((va, 0, class, name));
            }
        }
        for (va, name) in rtti::delphi_system_methods(view, p.type_info) {
            if program.function_at(Va(va)).is_some() {
                entries.push((va, 0, class, name.to_string()));
            }
        }
        for prop in rtti::delphi_typeinfo_properties(view, p.type_info) {
            if let Some(va) = prop.getter
                && program.function_at(Va(va)).is_some()
            {
                entries.push((va, 1, class, format!("Get{}", prop.name)));
            }
            if let Some(va) = prop.setter
                && program.function_at(Va(va)).is_some()
            {
                entries.push((va, 1, class, format!("Set{}", prop.name)));
            }
        }
        for (va, name) in rtti::delphi_dynamic_methods(view, p.type_info) {
            if program.function_at(Va(va)).is_some() {
                entries.push((va, 2, class, name));
            }
        }
    }
    if entries.is_empty() {
        return;
    }
    entries.sort_unstable();
    entries.dedup();
    let mut i = 0;
    let mut added = false;
    while i < entries.len() {
        let va = entries[i].0;
        let mut j = i + 1;
        while j < entries.len() && entries[j].0 == va {
            j += 1;
        }
        // Restrict to the highest-priority (lowest numeric) tier for this function.
        let best_prio = entries[i].1;
        let mut tier_end = i + 1;
        while tier_end < j && entries[tier_end].1 == best_prio {
            tier_end += 1;
        }
        let tier = &entries[i..tier_end];
        // Unambiguous if one entry, or all entries share one method name in a single inheritance
        // chain (e.g. a derived class re-publishing a base property getter/setter).
        let owner = if tier.len() == 1 {
            Some((tier[0].2, tier[0].3.as_str()))
        } else {
            let name = tier[0].3.as_str();
            if tier.iter().all(|e| e.3 == name) {
                tier.iter()
                    .find(|cand| tier.iter().all(|other| is_ancestor(edges, cand.2, other.2)))
                    .map(|e| (e.2, name))
            } else {
                None
            }
        };
        if let Some((class, name)) = owner {
            let boxed: Box<str> = name.into();
            match index.names.binary_search_by_key(&va, |e| e.0) {
                Ok(pos) => {
                    if !matches!(index.names[pos].1, DerivedName::Structor { .. }) {
                        let id = index.method_names.len() as u32;
                        index.method_names.push(boxed);
                        index.names[pos].1 = DerivedName::Method { class, name: id };
                    }
                }
                Err(_) => {
                    let id = index.method_names.len() as u32;
                    index.method_names.push(boxed);
                    index.names.push((va, DerivedName::Method { class, name: id }));
                    added = true;
                }
            }
        }
        i = j;
    }
    if added {
        index.names.sort_unstable_by_key(|e| e.0);
    }
}

/// Populates published object-reference fields (`vmtFieldTable`) and direct property backing
/// fields (`vmtTypeInfo`) on each Delphi class.
fn add_delphi_fields(view: &View<'_>, protos: &[Proto], index: &mut ClassIndex) {
    let by_ti: FxHashMap<u64, ClassId> = protos
        .iter()
        .enumerate()
        .filter(|(_, p)| p.type_info != 0)
        .map(|(c, p)| (p.type_info, ClassId(c as u32)))
        .collect();
    for (c, p) in protos.iter().enumerate() {
        if p.type_info == 0 {
            continue;
        }
        // (offset, bits, priority, name, target_vmt): 0 = vmtFieldTable, 1 = vmtTypeInfo backing field.
        let mut raw: Vec<(u32, u16, u8, String, Option<u64>)> = Vec::new();
        for (offset, name, target_vmt) in rtti::delphi_published_fields(view, p.type_info) {
            raw.push((offset, 64, 0, name, target_vmt));
        }
        for prop in rtti::delphi_typeinfo_properties(view, p.type_info) {
            if let Some(offset) = prop.field_offset {
                raw.push((offset, prop.field_bits, 1, prop.name, prop.field_class_vmt));
            }
        }
        if raw.is_empty() {
            continue;
        }
        raw.sort_by_key(|f| (f.0, f.1, f.2));
        raw.dedup_by_key(|f| (f.0, f.1));
        let start = index.fields.len() as u32;
        for (offset, bits, _, name, target_vmt) in raw {
            let name_id = index.field_names.len() as u32;
            index.field_names.push(name.into_boxed_str());
            let class = target_vmt.and_then(|vmt| by_ti.get(&vmt).copied());
            index.fields.push(ClassField { offset, bits, name: name_id, class });
        }
        let end = index.fields.len() as u32;
        index.classes[c].fields = start..end;
    }
}

fn counts(index: &ClassIndex, mut stats: Stats) -> Stats {
    stats.classes = index.classes.len() as u64;
    stats.with_rtti = index.classes.iter().filter(|c| c.type_info != 0).count() as u64;
    stats.rtti_only = index.ids().filter(|&c| index.tables(c).is_empty()).count() as u64;
    stats.tables = index.tables.len() as u64;
    for b in &index.bases {
        match b.status {
            Status::Rtti => stats.edges_rtti += 1,
            Status::Likely => stats.edges_likely += 1,
        }
    }
    for s in &index.slots {
        let k = match s.kind {
            MethodKind::Introduced => 0,
            MethodKind::Override => 1,
            MethodKind::Inherited => 2,
            MethodKind::Pure => 3,
            MethodKind::Destructor => 4,
            MethodKind::DeletingDestructor => 5,
            MethodKind::Thunk => 6,
            MethodKind::Unknown => 7,
        };
        stats.methods[k] += 1;
        if s.folded {
            stats.folded_slots += 1;
        }
    }
    stats.constructors =
        index.structors.iter().filter(|s| s.kind == StructorKind::Constructor).count() as u64;
    stats.destructors = index.structors.len() as u64 - stats.constructors;
    stats.sizes = index.classes.iter().filter(|c| c.size.is_some()).count() as u64;
    stats
}
