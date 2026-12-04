//! What the binary's own type metadata says about classes: Itanium `type_info` objects and MSVC
//! RTTI descriptors, read from the image without trusting a byte of them.
//!
//! **Itanium** (gcc, clang, mingw): a vtable's word before its address point points to the
//! class's `type_info`: `[vptr][name]` for `__class_type_info` (no base), `+ [base type_info]`
//! for `__si_class_type_info` (one public non-virtual base at offset 0), `+ [u32 flags][u32
//! count] + count × {[base type_info][i64 offset_flags]}` for `__vmi_class_type_info`
//! (`offset_flags`: bit 0 virtual, bit 1 public, the offset in the bits from 8 on; a virtual
//! base's "offset" is where its offset lies in the vtable, a negative number). Which of the
//! three an object is follows from its vptr: the `__cxxabiv1` vtable it points into, by the
//! symbol or import there; in a stripped image whose C++ runtime is linked in (mingw), the
//! objects are grouped by vptr value and each group's kind is the layout every member reads
//! as (a vote: see [`classify_clusters`]).
//!
//! **MSVC** (x64, image-relative offsets): a vftable's word before its address point points to
//! a complete object locator `{1, offset, cd_offset, td, chd, self}`; the type descriptor `td`
//! is `[vptr][spare][".?AV…@@"]`, the class hierarchy descriptor `chd` `{0, attributes, n,
//! bca}`, the base class array `bca` `n` offsets of base class descriptors `{td, contained,
//! mdisp, pdisp, vdisp, attributes, chd}`. The array lists the class itself, then its bases
//! depth first; each entry's `contained` counts the entries of its own bases after it, so the
//! direct bases are entries 1, then each next one past the previous one's subtree.
//!
//! Every count, offset and pointer is checked; a record that does not read is `Unknown`, never
//! guessed. Work is bounded by the number of records (each type is read once).

use fd_data::{View, Word};
use rustc_hash::FxHashMap;

/// Bases a type may list; more is taken for garbage.
pub const MAX_BASES: u32 = 4096;
/// Type records read at most (a guard for adversarial images; real programs have < 100,000).
pub const MAX_TYPES: usize = 1 << 20;

/// Which ABI's metadata.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Abi {
    #[default]
    Itanium,
    Msvc,
    Delphi,
}

/// What a type record says about its bases.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Layout {
    /// No base (`__class_type_info`, or an MSVC array with only the class).
    NoBase,
    /// Bases are listed (`__si_…`, `__vmi_…`, an MSVC array).
    Bases,
    /// The record could not be read: nothing is known about its bases.
    Unknown,
}

/// One base of a type record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BaseRec {
    /// The base's own type record (its address).
    pub ty: u64,
    /// Offset of the base subobject in the derived object; for a virtual base: Itanium, where
    /// the vtable holds its offset (negative); MSVC, `None`.
    pub offset: Option<i64>,
    pub is_virtual: bool,
    pub public: bool,
}

/// One type: an Itanium `type_info` or an MSVC type descriptor.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TypeRec {
    pub va: u64,
    /// The mangled name: `N5Godot4NodeE`, `.?AVWindow@@`.
    pub name_va: u64,
    pub name_len: u32,
    pub layout: Layout,
    /// `[first, first + len)` in [`Rtti::bases`].
    pub first_base: u32,
    pub num_bases: u32,
    /// MSVC hierarchy attributes (1 multiple, 2 virtual inheritance), Itanium vmi flags.
    pub flags: u32,
}

/// Every type record reachable from the vtables, and their bases.
#[derive(Clone, Debug, Default)]
pub struct Rtti {
    /// Sorted by address.
    pub types: Vec<TypeRec>,
    pub bases: Vec<BaseRec>,
    /// Records that did not read (a root that is not a type, a broken base list).
    pub rejected: u32,
}

impl Rtti {
    pub fn get(&self, va: u64) -> Option<&TypeRec> {
        self.types.binary_search_by_key(&va, |t| t.va).ok().map(|i| &self.types[i])
    }

    pub fn bases_of(&self, ty: &TypeRec) -> &[BaseRec] {
        let start = ty.first_base as usize;
        self.bases.get(start..start + ty.num_bases as usize).unwrap_or(&[])
    }

    pub fn name<'a>(&self, view: &View<'a>, ty: &TypeRec) -> &'a [u8] {
        view.bytes_from(ty.name_va).get(..ty.name_len as usize).unwrap_or(&[])
    }

    fn finish(&mut self) {
        self.types.sort_unstable_by_key(|t| t.va);
    }
}

// ---- Itanium -----------------------------------------------------------------------------------

/// The kind of an Itanium `type_info` object, by the class of its vtable.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TiKind {
    Class,
    Si,
    Vmi,
    /// Another `type_info` class (pointer, fundamental, …) or unknown.
    Other,
}

fn kind_by_name(name: &str) -> TiKind {
    // `_ZTVN10__cxxabiv117__class_type_infoE`, `…120__si_class_type_infoE`,
    // `…121__vmi_class_type_infoE`.
    if name.contains("__vmi_class_type_info") {
        TiKind::Vmi
    } else if name.contains("__si_class_type_info") {
        TiKind::Si
    } else if name.contains("__class_type_info") {
        TiKind::Class
    } else {
        TiKind::Other
    }
}

/// What the vptr of a `type_info` object says: a kind by name, or only the value (a stripped
/// runtime linked into the image).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Vptr {
    Named(TiKind),
    Value(u64),
}

fn pointer(view: &View<'_>, va: u64) -> Option<u64> {
    match view.word(va)? {
        Word::Slot(target) => Some(target),
        Word::Raw(value) if !view.relocatable() && value != 0 => Some(value),
        _ => None,
    }
}

fn raw(view: &View<'_>, va: u64) -> Option<u64> {
    match view.word(va)? {
        Word::Raw(value) => Some(value),
        _ => None,
    }
}

fn read_only(view: &View<'_>, va: u64) -> bool {
    view.region_at(va).is_some_and(|r| r.perm.readable() && !r.perm.writable())
}

fn vptr_of(view: &View<'_>, ti: u64) -> Option<Vptr> {
    match view.word(ti)? {
        Word::Runtime(name) => Some(Vptr::Named(kind_by_name(name))),
        Word::Slot(target) | Word::Raw(target) => {
            if !view.relocatable() && matches!(view.word(ti)?, Word::Raw(0)) {
                return None;
            }
            let back = target.wrapping_sub(16);
            let symbol = view
                .symbols_at(back)
                .iter()
                .find(|s| s.name.starts_with("_ZTV"))
                .or_else(|| view.symbol_containing(back).filter(|s| s.name.starts_with("_ZTV")));
            match symbol {
                Some(s) => Some(Vptr::Named(kind_by_name(s.name))),
                None => read_only(view, target).then_some(Vptr::Value(target)),
            }
        }
    }
}

/// The mangled name of the `type_info` at `ti`: its second word points at it.
fn ti_name(view: &View<'_>, ti: u64) -> Option<(u64, u32)> {
    let mut name = pointer(view, ti.checked_add(8)?)?;
    // A type with internal linkage: `*` and the name (gcc).
    if view.bytes_from(name).first() == Some(&b'*') {
        name += 1;
    }
    let len = fd_data::vtables::type_name_len(view.bytes_from(name))?;
    Some((name, len))
}

/// A `type_info` object of a class kind at `ti`: its vptr is one of `vptrs` (or named), its name
/// reads.
fn looks_like_ti(view: &View<'_>, ti: u64, vptrs: &[u64]) -> bool {
    let vptr_ok = match vptr_of(view, ti) {
        Some(Vptr::Named(kind)) => kind != TiKind::Other,
        Some(Vptr::Value(v)) => vptrs.binary_search(&v).is_ok(),
        None => false,
    };
    vptr_ok && ti_name(view, ti).is_some()
}

/// Reads the base list of an `__si_class_type_info` at `ti`.
fn si_bases(view: &View<'_>, ti: u64, vptrs: &[u64]) -> Option<BaseRec> {
    let base = pointer(view, ti.checked_add(16)?)?;
    looks_like_ti(view, base, vptrs).then_some(BaseRec {
        ty: base,
        offset: Some(0),
        is_virtual: false,
        public: true,
    })
}

/// Reads the flags and base list of a `__vmi_class_type_info` at `ti` into `out`.
fn vmi_bases(view: &View<'_>, ti: u64, vptrs: &[u64], out: &mut Vec<BaseRec>) -> Option<u32> {
    let word = raw(view, ti.checked_add(16)?)?;
    let (flags, count) = (word as u32, (word >> 32) as u32);
    if flags > 0x13 || count == 0 || count > MAX_BASES {
        return None;
    }
    let start = out.len();
    for i in 0..u64::from(count) {
        let at = ti.checked_add(24 + 16 * i)?;
        let base = pointer(view, at);
        let offset_flags = raw(view, at.checked_add(8)?).map(|v| v as i64);
        match (base, offset_flags) {
            (Some(base), Some(of)) if of & 0xfc == 0 && looks_like_ti(view, base, vptrs) => {
                let is_virtual = of & 1 != 0;
                out.push(BaseRec { ty: base, offset: Some(of >> 8), is_virtual, public: of & 2 != 0 });
            }
            _ => {
                out.truncate(start);
                return None;
            }
        }
    }
    Some(flags)
}

/// The kind of each group of `type_info` objects that share an unnamed vptr: the layout that
/// more than half of its members read as and that more members read as than any other (`Si`
/// before `Vmi` before `Class` when they tie, which cannot happen with real data: a member of
/// one kind does not read as another). `members` are (vptr value, type_info), sorted.
fn classify_clusters(view: &View<'_>, members: &[(u64, u64)], vptrs: &[u64]) -> Vec<(u64, TiKind)> {
    let mut out = Vec::new();
    let mut scratch = Vec::new();
    for group in members.chunk_by(|a, b| a.0 == b.0) {
        let (mut si, mut vmi) = (0usize, 0usize);
        for &(_, ti) in group {
            if si_bases(view, ti, vptrs).is_some() {
                si += 1;
            }
            scratch.clear();
            if vmi_bases(view, ti, vptrs, &mut scratch).is_some() {
                vmi += 1;
            }
        }
        let n = group.len();
        let kind = if 2 * si > n && si >= vmi {
            TiKind::Si
        } else if 2 * vmi > n {
            TiKind::Vmi
        } else if si == 0 && vmi == 0 {
            TiKind::Class
        } else {
            TiKind::Other
        };
        out.push((group[0].0, kind));
    }
    out
}

/// Reads every Itanium `type_info` reachable from `roots` (the vtables' typeinfo words) through
/// base lists.
pub fn read_itanium(view: &View<'_>, roots: &[u64]) -> Rtti {
    let mut rtti = Rtti::default();
    // The vptr values of the roots that have a name and are not named: the class type_info
    // vtables of a stripped runtime.
    let mut seen: FxHashMap<u64, ()> = FxHashMap::default();
    let mut pending: Vec<u64> = roots.to_vec();
    pending.sort_unstable();
    pending.dedup();
    let mut vptrs: Vec<u64> = pending
        .iter()
        .filter(|&&ti| ti_name(view, ti).is_some())
        .filter_map(|&ti| match vptr_of(view, ti) {
            Some(Vptr::Value(v)) => Some(v),
            _ => None,
        })
        .collect();
    vptrs.sort_unstable();
    vptrs.dedup();
    // Every type reachable, first without kinds (a base list is read only once its kind is
    // known, but the clusters need members): read optimistically as `si`/`vmi` to find the
    // bases, then classify, then read for real.
    let mut all: Vec<u64> = Vec::new();
    let mut scratch = Vec::new();
    while let Some(ti) = pending.pop() {
        if seen.insert(ti, ()).is_some() || all.len() >= MAX_TYPES {
            continue;
        }
        all.push(ti);
        if let Some(base) = si_bases(view, ti, &vptrs) {
            pending.push(base.ty);
        }
        scratch.clear();
        if vmi_bases(view, ti, &vptrs, &mut scratch).is_some() {
            pending.extend(scratch.iter().map(|b| b.ty));
        }
    }
    all.sort_unstable();
    let mut members: Vec<(u64, u64)> = all
        .iter()
        .filter_map(|&ti| match vptr_of(view, ti) {
            Some(Vptr::Value(v)) => Some((v, ti)),
            _ => None,
        })
        .collect();
    members.sort_unstable();
    let clusters = classify_clusters(view, &members, &vptrs);
    let kind_of = |ti: u64| -> TiKind {
        match vptr_of(view, ti) {
            Some(Vptr::Named(kind)) => kind,
            Some(Vptr::Value(v)) => {
                clusters.binary_search_by_key(&v, |c| c.0).map_or(TiKind::Other, |i| clusters[i].1)
            }
            None => TiKind::Other,
        }
    };
    for &ti in &all {
        let Some((name_va, name_len)) = ti_name(view, ti) else {
            rtti.rejected += 1;
            continue;
        };
        let first = rtti.bases.len() as u32;
        let (layout, flags) = match kind_of(ti) {
            TiKind::Class => (Layout::NoBase, 0),
            TiKind::Si => match si_bases(view, ti, &vptrs) {
                Some(base) => {
                    rtti.bases.push(base);
                    (Layout::Bases, 0)
                }
                None => (Layout::Unknown, 0),
            },
            TiKind::Vmi => match vmi_bases(view, ti, &vptrs, &mut rtti.bases) {
                Some(flags) => (Layout::Bases, flags),
                None => (Layout::Unknown, 0),
            },
            TiKind::Other => (Layout::Unknown, 0),
        };
        if layout == Layout::Unknown {
            rtti.rejected += 1;
        }
        let num_bases = rtti.bases.len() as u32 - first;
        rtti.types.push(TypeRec { va: ti, name_va, name_len, layout, first_base: first, num_bases, flags });
    }
    rtti.finish();
    rtti
}

// ---- MSVC --------------------------------------------------------------------------------------

/// A complete object locator: the subobject offset of its vftable and its class's type
/// descriptor.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Locator {
    pub va: u64,
    pub offset: u32,
    pub td: u64,
    pub chd: u64,
}

fn rva(view: &View<'_>, at: u64) -> Option<u64> {
    let r = view.read_u32(at)?;
    (r != 0).then(|| view.image_base().checked_add(u64::from(r))).flatten()
}

/// The complete object locator at `col` (signature 1, its own offset matching).
pub fn locator(view: &View<'_>, col: u64) -> Option<Locator> {
    if view.read_u32(col)? != 1 || rva(view, col.checked_add(20)?)? != col {
        return None;
    }
    let offset = view.read_u32(col + 4)?;
    let td = rva(view, col + 12)?;
    let chd = rva(view, col + 16)?;
    td_name(view, td)?;
    Some(Locator { va: col, offset, td, chd })
}

/// The decorated name of the type descriptor at `td`: `.?AV…`/`.?AU…`, NUL-terminated.
fn td_name(view: &View<'_>, td: u64) -> Option<(u64, u32)> {
    let name = td.checked_add(16)?;
    let bytes = view.bytes_from(name);
    let len = bytes.iter().take(4096).position(|&b| b == 0)?;
    let text = &bytes[..len];
    let ok = (text.starts_with(b".?AV") || text.starts_with(b".?AU"))
        && text.iter().all(|&b| b.is_ascii_graphic());
    ok.then_some((name, len as u32))
}

/// One base class descriptor.
#[derive(Clone, Copy)]
struct Bcd {
    td: u64,
    contained: u32,
    mdisp: i32,
    pdisp: i32,
    attributes: u32,
    chd: Option<u64>,
}

fn bcd(view: &View<'_>, at: u64) -> Option<Bcd> {
    let td = rva(view, at)?;
    td_name(view, td)?;
    let attributes = view.read_u32(at + 20)?;
    Some(Bcd {
        td,
        contained: view.read_u32(at + 4)?,
        mdisp: view.read_u32(at + 8)? as i32,
        pdisp: view.read_u32(at + 12)? as i32,
        attributes,
        // `BCD_HASPCHD`: the descriptor names the base's own hierarchy.
        chd: if attributes & 0x40 != 0 { rva(view, at + 24) } else { None },
    })
}

/// The class hierarchy descriptor at `chd` of type `td`: its attributes and its direct bases;
/// the hierarchy descriptors of the bases (to read their own bases) go to `more`.
fn hierarchy(view: &View<'_>, chd: u64, td: u64, more: &mut Vec<(u64, u64)>) -> Option<(u32, Vec<BaseRec>)> {
    if view.read_u32(chd)? != 0 {
        return None;
    }
    let attributes = view.read_u32(chd + 4)?;
    let n = view.read_u32(chd + 8)?;
    if n == 0 || n > MAX_BASES {
        return None;
    }
    let bca = rva(view, chd + 12)?;
    let mut entries = Vec::with_capacity(n as usize);
    for i in 0..u64::from(n) {
        entries.push(bcd(view, rva(view, bca.checked_add(4 * i)?)?)?);
    }
    // The first entry is the class itself, containing every other one.
    let own = entries[0];
    if own.td != td || own.contained != n - 1 {
        return None;
    }
    let mut bases = Vec::new();
    let mut i = 1usize;
    while i < entries.len() {
        let e = entries[i];
        let is_virtual = e.pdisp >= 0;
        bases.push(BaseRec {
            ty: e.td,
            offset: (!is_virtual).then_some(i64::from(e.mdisp)),
            is_virtual,
            // `BCD_PRIVORPROTBASE`.
            public: e.attributes & 4 == 0,
        });
        if let Some(chd) = e.chd {
            more.push((e.td, chd));
        }
        // Past this base's own subtree.
        i = i.checked_add(1 + e.contained as usize)?;
    }
    (i == entries.len()).then_some((attributes, bases))
}

/// Reads the type descriptors and hierarchies of the locators `cols` and of every base they
/// reach. A base whose descriptor names no hierarchy of its own (and that no other descriptor
/// or locator gives one) is a type with an unknown layout.
pub fn read_msvc(view: &View<'_>, cols: &[u64]) -> Rtti {
    let mut rtti = Rtti::default();
    // Type descriptor → its hierarchy descriptor (the first one found).
    let mut chd_of: FxHashMap<u64, u64> = FxHashMap::default();
    let mut found: Vec<(u64, u64)> =
        cols.iter().filter_map(|&c| locator(view, c)).map(|l| (l.td, l.chd)).collect();
    found.sort_unstable();
    let mut work: Vec<u64> = Vec::new();
    let mut done: FxHashMap<u64, ()> = FxHashMap::default();
    let mut deferred: Vec<u64> = Vec::new();
    let mut is_deferred: FxHashMap<u64, ()> = FxHashMap::default();
    loop {
        for (td, chd) in found.drain(..) {
            if chd != 0 {
                chd_of.entry(td).or_insert(chd);
            }
            work.push(td);
        }
        let Some(td) = work.pop() else {
            // Bases first seen without a hierarchy: read them if one turned up since.
            let ready: Vec<u64> = deferred.iter().copied().filter(|td| chd_of.contains_key(td)).collect();
            if ready.is_empty() {
                break;
            }
            deferred.retain(|td| !chd_of.contains_key(td));
            for td in &ready {
                is_deferred.remove(td);
            }
            work.extend(ready);
            continue;
        };
        if done.contains_key(&td) || rtti.types.len() >= MAX_TYPES {
            continue;
        }
        let Some(&chd) = chd_of.get(&td) else {
            if deferred.len() < MAX_TYPES && is_deferred.insert(td, ()).is_none() {
                deferred.push(td);
            }
            continue;
        };
        let Some((name_va, name_len)) = td_name(view, td) else { continue };
        done.insert(td, ());
        let first = rtti.bases.len() as u32;
        let mut more = Vec::new();
        let (layout, flags) = match hierarchy(view, chd, td, &mut more) {
            Some((attributes, bases)) => {
                let layout = if bases.is_empty() { Layout::NoBase } else { Layout::Bases };
                for b in &bases {
                    found.push((b.ty, 0));
                }
                rtti.bases.extend(bases);
                (layout, attributes)
            }
            None => {
                rtti.rejected += 1;
                (Layout::Unknown, 0)
            }
        };
        found.extend(more);
        let num_bases = rtti.bases.len() as u32 - first;
        rtti.types.push(TypeRec { va: td, name_va, name_len, layout, first_base: first, num_bases, flags });
    }
    // Bases no hierarchy describes.
    deferred.sort_unstable();
    deferred.dedup();
    for td in deferred {
        if done.contains_key(&td) || rtti.types.len() >= MAX_TYPES {
            continue;
        }
        if let Some((name_va, name_len)) = td_name(view, td) {
            let first = rtti.bases.len() as u32;
            rtti.types.push(TypeRec {
                va: td,
                name_va,
                name_len,
                layout: Layout::Unknown,
                first_base: first,
                num_bases: 0,
                flags: 0,
            });
        }
    }
    rtti.finish();
    rtti
}

// ---- Delphi (64-bit VMT) -----------------------------------------------------------------------

/// 64-bit Delphi VMT header distances (`vmt - vmtSelfPtr`): 0xc8 (Delphi 10.4+), 0xb0 (XE2–10.3).
/// Every metadata entry and built-in `TObject` virtual slot sits at a fixed offset from `self_va`.
const DELPHI_VMT_SELF_OFFSETS: [u64; 2] = [0xc8, 0xb0];
const DELPHI_OFF_TYPE_INFO: u64 = 0x20;
const DELPHI_OFF_FIELD_TABLE: u64 = 0x28;
const DELPHI_OFF_METHOD_TABLE: u64 = 0x30;
const DELPHI_OFF_DYNAMIC_TABLE: u64 = 0x38;
const DELPHI_OFF_CLASS_NAME: u64 = 0x40;
const DELPHI_OFF_INSTANCE_SIZE: u64 = 0x48;
const DELPHI_OFF_PARENT: u64 = 0x50;
const DELPHI_OFF_DESTROY: u64 = 0xa8;
const DELPHI_MAX_ENTRIES: usize = 4096;

/// Built-in non-destructor `TObject` virtual slots at fixed positive offsets from `vmtSelfPtr`.
const DELPHI_SYSTEM_SLOTS: [(u64, &str); 10] = [
    (0x58, "Equals"),
    (0x60, "GetHashCode"),
    (0x68, "ToString"),
    (0x70, "SafeCallException"),
    (0x78, "AfterConstruction"),
    (0x80, "BeforeDestruction"),
    (0x88, "Dispatch"),
    (0x90, "DefaultHandler"),
    (0x98, "NewInstance"),
    (0xa0, "FreeInstance"),
];

/// Returns the `vmtSelfPtr` slot address (`vmt - 0xc8` or `vmt - 0xb0`) when it points back to `vmt`.
fn delphi_self_va(view: &View<'_>, vmt: u64) -> Option<u64> {
    DELPHI_VMT_SELF_OFFSETS.into_iter().find_map(|off| {
        let s = vmt.checked_sub(off)?;
        (pointer(view, s) == Some(vmt)).then_some(s)
    })
}

/// Reads a Delphi ShortString class name from `vmtClassName`.
pub fn delphi_class_name(view: &View<'_>, vmt: u64) -> Option<(u64, u32)> {
    let self_va = delphi_self_va(view, vmt)?;
    let name_va = pointer(view, self_va.checked_add(DELPHI_OFF_CLASS_NAME)?)?;
    let bytes = view.bytes_from(name_va);
    let len = usize::from(*bytes.first()?);
    if len == 0 {
        return None;
    }
    let text = bytes.get(1..1 + len)?;
    if !(text[0].is_ascii_alphabetic() || text[0] == b'_') {
        return None;
    }
    if !text.iter().all(|&b| matches!(b, b' '..=b'~') && !b.is_ascii_whitespace()) {
        return None;
    }
    Some((name_va.checked_add(1)?, len as u32))
}

/// The parent class's VMT address (`vmtParent` points to the parent's `vmtSelfPtr` slot, which
/// holds the parent VMT address); `None` for root classes (`TObject`) or broken pointers.
pub fn delphi_parent(view: &View<'_>, vmt: u64) -> Option<u64> {
    let self_va = delphi_self_va(view, vmt)?;
    let parent_slot = pointer(view, self_va.checked_add(DELPHI_OFF_PARENT)?)?;
    let parent_vmt = pointer(view, parent_slot)?;
    (parent_vmt != vmt && delphi_class_name(view, parent_vmt).is_some()).then_some(parent_vmt)
}

/// Object instance size in bytes from `vmtInstanceSize`.
pub fn delphi_instance_size(view: &View<'_>, vmt: u64) -> Option<u64> {
    let self_va = delphi_self_va(view, vmt)?;
    let sz = view.read_u64(self_va.checked_add(DELPHI_OFF_INSTANCE_SIZE)?)? as i64;
    (8..=(1 << 24)).contains(&sz).then_some(sz as u64)
}

/// The `Destroy` destructor entry (`vmtSelfPtr + 0xa8`), when it is a valid function pointer.
pub fn delphi_destroy(view: &View<'_>, vmt: u64) -> Option<u64> {
    let self_va = delphi_self_va(view, vmt)?;
    let f = pointer(view, self_va.checked_add(DELPHI_OFF_DESTROY)?)?;
    view.is_function(f).then_some(f)
}

/// Built-in non-destructor `TObject` virtual methods (`Equals`, `ToString`, `BeforeDestruction`,
/// ...) introduced or overridden by `vmt` (excluding slots inherited unchanged from its parent).
pub fn delphi_system_methods(view: &View<'_>, vmt: u64) -> Vec<(u64, &'static str)> {
    let Some(self_va) = delphi_self_va(view, vmt) else { return Vec::new() };
    let parent_self = delphi_parent(view, vmt).and_then(|p| delphi_self_va(view, p));
    let mut out = Vec::new();
    for &(off, name) in &DELPHI_SYSTEM_SLOTS {
        let Some(f) = self_va.checked_add(off).and_then(|va| pointer(view, va)) else { continue };
        if !view.is_function(f) {
            continue;
        }
        let inherited =
            parent_self.and_then(|ps| ps.checked_add(off)).and_then(|va| pointer(view, va)) == Some(f);
        if !inherited {
            out.push((f, name));
        }
    }
    out
}

fn read_u16(view: &View<'_>, va: u64) -> Option<u16> {
    let mut bytes = [0u8; 2];
    view.read(va, &mut bytes)?;
    Some(u16::from_le_bytes(bytes))
}

/// Published methods from `vmtMethodTable` (`vmtSelfPtr + 0x30`): `(code_va, method_name)` pairs.
/// Each table begins with `u16 count`, followed by `count` variable-length records:
/// `[u16 rec_len][u64 code_va][u8 name_len][ascii name...]`.
pub fn delphi_published_methods(view: &View<'_>, vmt: u64) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let Some(mt_va) = delphi_self_va(view, vmt)
        .and_then(|s| s.checked_add(DELPHI_OFF_METHOD_TABLE))
        .and_then(|va| pointer(view, va))
    else {
        return out;
    };
    if mt_va == vmt {
        return out;
    }
    let Some(count) = read_u16(view, mt_va).map(usize::from) else {
        return out;
    };
    if count == 0 || count > DELPHI_MAX_ENTRIES {
        return out;
    }
    let mut cursor = match mt_va.checked_add(2) {
        Some(c) => c,
        None => return out,
    };
    for _ in 0..count {
        let Some(rec_len) = read_u16(view, cursor).map(u64::from) else { break };
        if rec_len < 11 {
            break;
        }
        let Some(code_va) = cursor.checked_add(2).and_then(|va| pointer(view, va)) else { break };
        let Some(name_len_va) = cursor.checked_add(10) else { break };
        let Some(name_len) = view.bytes_from(name_len_va).first().copied().map(usize::from) else {
            break;
        };
        if name_len > 0
            && 11 + name_len as u64 <= rec_len
            && let Some(raw) = name_len_va.checked_add(1).and_then(|va| view.bytes_from(va).get(..name_len))
            && (raw[0].is_ascii_alphabetic() || raw[0] == b'_')
            && raw.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_')
            && let Ok(name) = std::str::from_utf8(raw)
        {
            out.push((code_va, name.to_string()));
        }
        cursor = match cursor.checked_add(rec_len) {
            Some(next) => next,
            None => break,
        };
    }
    out
}

/// Published object-reference fields from `vmtFieldTable` (`vmtSelfPtr + 0x28`):
/// `(field_offset, field_name, target_class_vmt)`.
/// Format: `[u16 count][u64 class_tab_va]`, followed by `count` records
/// `[u32 offset][u16 class_idx][u8 name_len][ascii name...]`.
pub fn delphi_published_fields(view: &View<'_>, vmt: u64) -> Vec<(u32, String, Option<u64>)> {
    let mut out = Vec::new();
    let Some(self_va) = delphi_self_va(view, vmt) else { return out };
    let Some(ft_va) = self_va.checked_add(DELPHI_OFF_FIELD_TABLE).and_then(|va| pointer(view, va)) else {
        return out;
    };
    if ft_va == vmt {
        return out;
    }
    let Some(count) = read_u16(view, ft_va).map(usize::from) else { return out };
    if count == 0 || count > DELPHI_MAX_ENTRIES {
        return out;
    }
    let inst_size = delphi_instance_size(view, vmt);
    let ctab_va = ft_va.checked_add(2).and_then(|va| pointer(view, va));
    let ctab_count = ctab_va.and_then(|va| read_u16(view, va)).unwrap_or(0);
    let mut cursor = match ft_va.checked_add(10) {
        Some(c) => c,
        None => return out,
    };
    for _ in 0..count {
        let Some(offset) = view.read_u32(cursor) else { break };
        let Some(class_idx) = cursor.checked_add(4).and_then(|va| read_u16(view, va)) else { break };
        let Some(name_len_va) = cursor.checked_add(6) else { break };
        let Some(name_len) = view.bytes_from(name_len_va).first().copied().map(usize::from) else { break };
        if name_len > 0
            && offset >= 8
            && inst_size.is_none_or(|sz| u64::from(offset) + 8 <= sz)
            && let Some(raw) = name_len_va.checked_add(1).and_then(|va| view.bytes_from(va).get(..name_len))
            && (raw[0].is_ascii_alphabetic() || raw[0] == b'_')
            && raw.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_')
            && let Ok(name) = std::str::from_utf8(raw)
        {
            let target_vmt = ctab_va
                .filter(|_| class_idx < ctab_count)
                .and_then(|ct| ct.checked_add(2 + 8 * u64::from(class_idx)))
                .and_then(|entry| pointer(view, entry))
                .and_then(|slot| pointer(view, slot))
                .filter(|&tv| delphi_class_name(view, tv).is_some());
            out.push((offset, name.to_string(), target_vmt));
        }
        cursor = match cursor.checked_add(7 + name_len as u64) {
            Some(next) => next,
            None => break,
        };
    }
    out
}

/// One published property decoded from Delphi `vmtTypeInfo` (`PTypeInfo` / `TPropInfo`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelphiProperty {
    pub name: String,
    pub getter: Option<u64>,
    pub setter: Option<u64>,
    pub field_offset: Option<u32>,
    pub field_bits: u16,
    pub field_class_vmt: Option<u64>,
}

/// Decodes a `PPTypeInfo` pointer (`TPropInfo::PropType`) into `(scalar_bits, target_class_vmt)`.
fn delphi_prop_type(view: &View<'_>, ppti: u64) -> (u16, Option<u64>) {
    let Some(pti) = pointer(view, ppti) else { return (0, None) };
    let bytes = view.bytes_from(pti);
    let Some(&kind) = bytes.first() else { return (0, None) };
    let Some(&nlen) = bytes.get(1) else { return (0, None) };
    let td = match pti.checked_add(2 + u64::from(nlen)) {
        Some(va) => va,
        None => return (0, None),
    };
    match kind {
        // tkInteger (1), tkEnumeration (3): OrdType byte (0/1=8b, 2/3=16b, 4/5=32b).
        1 | 3 => match view.bytes_from(td).first().copied() {
            Some(0 | 1) => (8, None),
            Some(2 | 3) => (16, None),
            Some(4 | 5) => (32, None),
            _ => (0, None),
        },
        // tkChar (2)
        2 => (8, None),
        // tkWChar (9)
        9 => (16, None),
        // tkFloat (4): FloatType byte (0=Single 32b, 1=Double 64b).
        4 => match view.bytes_from(td).first().copied() {
            Some(0) => (32, None),
            Some(1) => (64, None),
            _ => (0, None),
        },
        // tkClass (7): first word of TTypeData is the target class VMT.
        7 => {
            let class_vmt = pointer(view, td).filter(|&v| delphi_class_name(view, v).is_some());
            (64, class_vmt)
        }
        // tkLString (10), tkWString (11), tkInt64 (16), tkUString (18), tkClassRef (19).
        10 | 11 | 16 | 18 | 19 => (64, None),
        _ => (0, None),
    }
}

/// Decodes a `TPropInfo` `GetProc`/`SetProc` slot into `(method_va, direct_field_offset)`.
fn delphi_prop_accessor(
    view: &View<'_>,
    vmt: u64,
    raw_va: u64,
    inst_size: Option<u64>,
) -> (Option<u64>, Option<u32>) {
    let Some(raw) = view.read_u64(raw_va) else { return (None, None) };
    if raw == 0 {
        return (None, None);
    }
    match (raw >> 56) as u8 {
        0xff => {
            let off = (raw & 0x00ff_ffff) as u32;
            let ok = off >= 8 && inst_size.is_none_or(|sz| u64::from(off) < sz);
            (None, ok.then_some(off))
        }
        0xfe => {
            let vmt_off = raw & 0x00ff_ffff;
            let fn_va = (vmt_off.is_multiple_of(8))
                .then(|| vmt.checked_add(vmt_off).and_then(|va| pointer(view, va)))
                .flatten()
                .filter(|&f| view.is_function(f));
            (fn_va, None)
        }
        _ => {
            let fn_va = pointer(view, raw_va).filter(|&f| view.is_function(f));
            (fn_va, None)
        }
    }
}

/// Published properties from `vmtTypeInfo` (`vmtSelfPtr + 0x20`), yielding direct/virtual getter
/// and setter functions and direct backing field offsets + scalar widths / target class VMTs.
pub fn delphi_typeinfo_properties(view: &View<'_>, vmt: u64) -> Vec<DelphiProperty> {
    let mut out = Vec::new();
    let Some(self_va) = delphi_self_va(view, vmt) else { return out };
    let Some(ti_va) = self_va.checked_add(DELPHI_OFF_TYPE_INFO).and_then(|va| pointer(view, va)) else {
        return out;
    };
    if ti_va == vmt {
        return out;
    }
    let bytes = view.bytes_from(ti_va);
    // tkClass == 7.
    if bytes.first() != Some(&7) {
        return out;
    }
    let Some(&nlen) = bytes.get(1) else { return out };
    let Some(td) = ti_va.checked_add(2 + u64::from(nlen)) else { return out };
    if pointer(view, td) != Some(vmt) {
        return out;
    }
    let Some(unit_va) = td.checked_add(18) else { return out };
    let Some(&ulen) = view.bytes_from(unit_va).first() else { return out };
    let Some(pd) = unit_va.checked_add(1 + u64::from(ulen)) else { return out };
    let Some(count) = read_u16(view, pd).map(usize::from) else { return out };
    if count == 0 || count > DELPHI_MAX_ENTRIES {
        return out;
    }
    let inst_size = delphi_instance_size(view, vmt);
    let mut cursor = match pd.checked_add(2) {
        Some(c) => c,
        None => return out,
    };
    for _ in 0..count {
        let Some(name_len_va) = cursor.checked_add(42) else { break };
        let Some(name_len) = view.bytes_from(name_len_va).first().copied().map(usize::from) else {
            break;
        };
        if name_len > 0
            && let Some(raw) = name_len_va.checked_add(1).and_then(|va| view.bytes_from(va).get(..name_len))
            && (raw[0].is_ascii_alphabetic() || raw[0] == b'_')
            && raw.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_')
            && let Ok(name) = std::str::from_utf8(raw)
        {
            let (field_bits, field_class_vmt) =
                pointer(view, cursor).map_or((0, None), |ppti| delphi_prop_type(view, ppti));
            let (getter, get_field) = cursor
                .checked_add(8)
                .map_or((None, None), |va| delphi_prop_accessor(view, vmt, va, inst_size));
            let (setter, set_field) = cursor
                .checked_add(16)
                .map_or((None, None), |va| delphi_prop_accessor(view, vmt, va, inst_size));
            let field_offset = get_field.or(set_field).filter(|&off| {
                field_bits != 0 && inst_size.is_none_or(|sz| u64::from(off) + u64::from(field_bits / 8) <= sz)
            });
            out.push(DelphiProperty {
                name: name.to_string(),
                getter,
                setter,
                field_offset,
                field_bits,
                field_class_vmt,
            });
        }
        cursor = match name_len_va.checked_add(1 + name_len as u64) {
            Some(next) => next,
            None => break,
        };
    }
    out
}

/// Human-readable method name for a Delphi `vmtDynamicTable` message / dynamic method ID.
fn delphi_dynamic_name(id: u16) -> String {
    let known = match id {
        0x0001 => Some("WM_Create"),
        0x0002 => Some("WM_Destroy"),
        0x0003 => Some("WM_Move"),
        0x0005 => Some("WM_Size"),
        0x0006 => Some("WM_Activate"),
        0x0007 => Some("WM_SetFocus"),
        0x0008 => Some("WM_KillFocus"),
        0x000a => Some("WM_Enable"),
        0x000b => Some("WM_SetRedraw"),
        0x000c => Some("WM_SetText"),
        0x000d => Some("WM_GetText"),
        0x000e => Some("WM_GetTextLength"),
        0x000f => Some("WM_Paint"),
        0x0010 => Some("WM_Close"),
        0x0014 => Some("WM_EraseBkgnd"),
        0x0018 => Some("WM_ShowWindow"),
        0x0020 => Some("WM_SetCursor"),
        0x0021 => Some("WM_MouseActivate"),
        0x0024 => Some("WM_GetMinMaxInfo"),
        0x0030 => Some("WM_SetFont"),
        0x0031 => Some("WM_GetFont"),
        0x0046 => Some("WM_WindowPosChanging"),
        0x0047 => Some("WM_WindowPosChanged"),
        0x004e => Some("WM_Notify"),
        0x007b => Some("WM_ContextMenu"),
        0x0081 => Some("WM_NCCreate"),
        0x0082 => Some("WM_NCDestroy"),
        0x0083 => Some("WM_NCCalcSize"),
        0x0084 => Some("WM_NCHitTest"),
        0x0085 => Some("WM_NCPaint"),
        0x0086 => Some("WM_NCActivate"),
        0x0087 => Some("WM_GetDlgCode"),
        0x0100 => Some("WM_KeyDown"),
        0x0101 => Some("WM_KeyUp"),
        0x0102 => Some("WM_Char"),
        0x0104 => Some("WM_SysKeyDown"),
        0x0105 => Some("WM_SysKeyUp"),
        0x0106 => Some("WM_SysChar"),
        0x0111 => Some("WM_Command"),
        0x0112 => Some("WM_SysCommand"),
        0x0113 => Some("WM_Timer"),
        0x0114 => Some("WM_HScroll"),
        0x0115 => Some("WM_VScroll"),
        0x0117 => Some("WM_InitMenuPopup"),
        0x0200 => Some("WM_MouseMove"),
        0x0201 => Some("WM_LButtonDown"),
        0x0202 => Some("WM_LButtonUp"),
        0x0203 => Some("WM_LButtonDblClk"),
        0x0204 => Some("WM_RButtonDown"),
        0x0205 => Some("WM_RButtonUp"),
        0x0206 => Some("WM_RButtonDblClk"),
        0x0207 => Some("WM_MButtonDown"),
        0x0208 => Some("WM_MButtonUp"),
        0x020a => Some("WM_MouseWheel"),
        0x0215 => Some("WM_CaptureChanged"),
        0x0233 => Some("WM_DropFiles"),
        0x0300 => Some("WM_Cut"),
        0x0301 => Some("WM_Copy"),
        0x0302 => Some("WM_Paste"),
        0x0303 => Some("WM_Clear"),
        0x0304 => Some("WM_Undo"),
        _ => None,
    };
    if let Some(name) = known {
        return name.to_string();
    }
    if (0xb000..0xbc00).contains(&id) {
        format!("CM_{id:04x}")
    } else if (0xbc00..0xc000).contains(&id) {
        format!("CN_{id:04x}")
    } else if id < 0x8000 {
        format!("WM_{id:04x}")
    } else {
        format!("Dynamic_{id:04x}")
    }
}

/// Dynamic methods and Windows/VCL message handlers from `vmtDynamicTable` (`vmtSelfPtr + 0x38`):
/// `[u16 count][u16 ids[count]][u64 code_vas[count]]`.
pub fn delphi_dynamic_methods(view: &View<'_>, vmt: u64) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let Some(self_va) = delphi_self_va(view, vmt) else { return out };
    let Some(dt_va) = self_va.checked_add(DELPHI_OFF_DYNAMIC_TABLE).and_then(|va| pointer(view, va)) else {
        return out;
    };
    if dt_va == vmt {
        return out;
    }
    let Some(count) = read_u16(view, dt_va).map(usize::from) else { return out };
    if count == 0 || count > DELPHI_MAX_ENTRIES {
        return out;
    }
    let Some(ids_base) = dt_va.checked_add(2) else { return out };
    let Some(fns_base) = ids_base.checked_add(2 * count as u64) else { return out };
    for k in 0..count as u64 {
        let Some(id) = ids_base.checked_add(2 * k).and_then(|va| read_u16(view, va)) else { break };
        let Some(code_va) = fns_base.checked_add(8 * k).and_then(|va| pointer(view, va)) else { break };
        if view.is_function(code_va) {
            out.push((code_va, delphi_dynamic_name(id)));
        }
    }
    out
}

/// Reads the 64-bit Delphi VMT hierarchy for `vmts` and every parent VMT they reach.
pub fn read_delphi(view: &View<'_>, vmts: &[u64]) -> Rtti {
    let mut rtti = Rtti::default();
    let mut work: Vec<u64> = vmts.to_vec();
    work.sort_unstable();
    work.dedup();
    let mut seen: FxHashMap<u64, ()> = FxHashMap::default();
    while let Some(vmt) = work.pop() {
        if seen.contains_key(&vmt) || rtti.types.len() >= MAX_TYPES {
            continue;
        }
        let Some((name_va, name_len)) = delphi_class_name(view, vmt) else {
            rtti.rejected += 1;
            continue;
        };
        seen.insert(vmt, ());
        let first = rtti.bases.len() as u32;
        let layout = match delphi_parent(view, vmt) {
            Some(parent) => {
                rtti.bases.push(BaseRec { ty: parent, offset: Some(0), is_virtual: false, public: true });
                if !seen.contains_key(&parent) {
                    work.push(parent);
                }
                Layout::Bases
            }
            None => Layout::NoBase,
        };
        rtti.types.push(TypeRec {
            va: vmt,
            name_va,
            name_len,
            layout,
            first_base: first,
            num_bases: rtti.bases.len() as u32 - first,
            flags: 0,
        });
    }
    rtti.finish();
    rtti
}

#[cfg(test)]
mod tests {
    use fd_image::{Perm, SectionKind};

    use super::*;

    /// A read-only data section at 0x2000 holding `words`, with the relocated words listed in
    /// `slots` (index, target) and import slots (index, name).
    fn view<'a>(bytes: &'a [u8], slots: &[(usize, u64)], imports: &[(usize, &'a str)]) -> View<'a> {
        let mut v = View::new(0)
            .with_region(0x1000, 0x100, &[], Perm::R.union(Perm::X))
            .with_section(".text", 0x1000, 0x100, SectionKind::Code)
            .with_function(0x1000)
            .with_region(0x2000, bytes.len() as u64, bytes, Perm::R)
            .with_section(".rodata", 0x2000, bytes.len() as u64, SectionKind::ReadOnlyData);
        for &(i, t) in slots {
            v = v.with_slot(0x2000 + 8 * i as u64, t);
        }
        for &(i, name) in imports {
            v = v.with_import_slot(0x2000 + 8 * i as u64, name);
        }
        v
    }

    fn words(w: &[u64], tail: &[u8]) -> Vec<u8> {
        let mut b: Vec<u8> = w.iter().flat_map(|x| x.to_le_bytes()).collect();
        b.extend_from_slice(tail);
        b
    }

    const CLASS: &str = "_ZTVN10__cxxabiv117__class_type_infoE";
    const SI: &str = "_ZTVN10__cxxabiv120__si_class_type_infoE";
    const VMI: &str = "_ZTVN10__cxxabiv121__vmi_class_type_infoE";

    #[test]
    fn itanium_kinds_by_name_and_bases() {
        // 0x2000 A {class, name}; 0x2010 B {si, name, &A}; 0x2028 C {vmi, name, flags 0 count 2,
        // &A off 0 public, &B (16 << 8) | public}; names at 0x2060.
        let w = [0, 0x2060, 0, 0x2063, 0x2000, 0, 0x2066, 2 << 32, 0x2000, 2, 0x2010, (16 << 8) | 2];
        let bytes = words(&w, b"1A\x001B\x001C\x00");
        let slots = [(1, 0x2060), (3, 0x2063), (4, 0x2000), (6, 0x2066), (8, 0x2000), (10, 0x2010)];
        let v = view(&bytes, &slots, &[(0, CLASS), (2, SI), (5, VMI)]);
        let r = read_itanium(&v, &[0x2028]);
        assert_eq!(r.rejected, 0);
        let c = r.get(0x2028).expect("C");
        let bases: Vec<(u64, Option<i64>)> = r.bases_of(c).iter().map(|b| (b.ty, b.offset)).collect();
        assert_eq!(bases, vec![(0x2000, Some(0)), (0x2010, Some(16))]);
        assert_eq!(r.get(0x2010).map(|t| t.layout), Some(Layout::Bases));
        assert_eq!(r.get(0x2000).map(|t| t.layout), Some(Layout::NoBase));
    }

    #[test]
    fn itanium_adversarial_records_terminate() {
        // An si whose base is itself; a vmi claiming 2^31 bases; a base pointing outside.
        let w = [0, 0x2050, 0x2000, 0, 0x2053, (1u64 << 31) << 32, 0, 0x2056, 0x9_0000, 2];
        let bytes = words(&w, b"1A\x001B\x001C\x00");
        let slots = [(1, 0x2050), (2, 0x2000), (4, 0x2053), (7, 0x2056), (8, 0x9_0000)];
        let v = view(&bytes, &slots, &[(0, SI), (3, VMI), (6, VMI)]);
        let r = read_itanium(&v, &[0x2000, 0x2018, 0x2030, 0x2000]);
        // The self-cycle reads as a base list (the class model breaks the cycle); the others
        // do not read.
        assert_eq!(r.get(0x2000).map(|t| t.layout), Some(Layout::Bases));
        assert_eq!(r.get(0x2018).map(|t| t.layout), Some(Layout::Unknown));
        assert_eq!(r.get(0x2030).map(|t| t.layout), Some(Layout::Unknown));
        assert_eq!(r.types.len(), 3);
    }

    /// MSVC records with image base 0: a COL at 0x2000 for a type descriptor at 0x2100, its
    /// hierarchy at 0x2200 (count `n`, array at 0x2300 of BCDs at 0x2400 + 32 k).
    fn msvc(n: u32, bcds: &[(u32, u32, u32)], array: &[u32]) -> Vec<u8> {
        let mut b = vec![0u8; 0x600];
        let put = |b: &mut Vec<u8>, at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
        for (i, v) in [1u32, 0, 0, 0x2100, 0x2200, 0x2000].iter().enumerate() {
            put(&mut b, 4 * i, *v);
        }
        b[0x110..0x11d].copy_from_slice(b".?AVWidget@@\0");
        b[0x150..0x15b].copy_from_slice(b".?AVBase@@\0");
        for (i, v) in [0u32, 0, n, 0x2300].iter().enumerate() {
            put(&mut b, 0x200 + 4 * i, *v);
        }
        for (k, &rva) in array.iter().enumerate() {
            put(&mut b, 0x300 + 4 * k, rva);
        }
        for (k, &(td, contained, chd)) in bcds.iter().enumerate() {
            let at = 0x400 + 32 * k;
            for (i, v) in [td, contained, 0, u32::MAX, 0, 0x40, chd].iter().enumerate() {
                put(&mut b, at + 4 * i, *v);
            }
        }
        b
    }

    #[test]
    fn msvc_hierarchies_read_and_adversarial_ones_terminate() {
        // Widget : Base, Base's own hierarchy at 0x2200 too (a cycle: Base's array is
        // Widget's): read, the cycle is left to the class model.
        let good = msvc(2, &[(0x2100, 1, 0x2200), (0x2140, 0, 0x2200)], &[0x2400, 0x2420]);
        let v = view(&good, &[], &[]);
        let r = read_msvc(&v, &[0x2000]);
        let widget = r.get(0x2100).expect("Widget");
        assert_eq!(r.bases_of(widget).iter().map(|b| b.ty).collect::<Vec<_>>(), vec![0x2140]);
        // Base read with Widget's hierarchy: its first entry is not Base, so not read.
        assert_eq!(r.get(0x2140).map(|t| t.layout), Some(Layout::Unknown));
        for (n, bcds, array) in [
            (4_000_000u32, vec![(0x2100, 1, 0x2200)], vec![0x2400]),
            (2, vec![(0x2100, 7, 0x2200), (0x2140, 0, 0x2200)], vec![0x2400, 0x2420]),
            (2, vec![(0x2100, 1, 0x2200)], vec![0x2400, 0x9_9999]),
            (1, vec![(0x9_0000, 0, 0x2200)], vec![0x2400]),
        ] {
            let bytes = msvc(n, &bcds, &array);
            let v = view(&bytes, &[], &[]);
            let r = read_msvc(&v, &[0x2000]);
            assert!(r.types.len() <= 2, "{r:?}");
            assert_eq!(r.get(0x2100).map(|t| t.layout), Some(Layout::Unknown), "{n} {bcds:?}");
        }
    }

    #[test]
    fn delphi_rtti_reads_hierarchy_sizes_destroy_and_published_methods() {
        let base = 0x2000u64;
        let mut bytes = vec![0u8; 0x600];
        let put_u64 = |buf: &mut [u8], va: u64, val: u64| {
            let off = (va - base) as usize;
            buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
        };
        let put_u32 = |buf: &mut [u8], va: u64, val: u32| {
            let off = (va - base) as usize;
            buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
        };
        let put_u16 = |buf: &mut [u8], va: u64, val: u16| {
            let off = (va - base) as usize;
            buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
        };
        let put_short = |buf: &mut [u8], va: u64, s: &[u8]| {
            let off = (va - base) as usize;
            buf[off] = s.len() as u8;
            buf[off + 1..off + 1 + s.len()].copy_from_slice(s);
        };
        let mut slots = Vec::new();

        let name_obj = base + 0x300;
        let name_form = base + 0x320;
        let name_legacy = base + 0x3a0;
        put_short(&mut bytes, name_obj, b"TObject");
        put_short(&mut bytes, name_form, b"TMainForm");
        put_short(&mut bytes, name_legacy, b"TLegacy");

        // Published method table for TMainForm at 0x2340: 2 entries (`FormCreate`, `ButtonClick`).
        let mt = base + 0x340;
        put_u16(&mut bytes, mt, 2);
        let rec1 = mt + 2;
        let rec1_len = 11 + b"FormCreate".len() as u16;
        put_u16(&mut bytes, rec1, rec1_len);
        put_u64(&mut bytes, rec1 + 2, 0x1040);
        slots.push((rec1 + 2, 0x1040));
        put_short(&mut bytes, rec1 + 10, b"FormCreate");

        let rec2 = rec1 + u64::from(rec1_len);
        let rec2_len = 11 + b"ButtonClick".len() as u16;
        put_u16(&mut bytes, rec2, rec2_len);
        put_u64(&mut bytes, rec2 + 2, 0x1050);
        slots.push((rec2 + 2, 0x1050));
        put_short(&mut bytes, rec2 + 10, b"ButtonClick");

        // TObject VMT at 0x20c8 (Delphi 10.4+ `-0xc8` layout).
        let vmt_obj = base + 0xc8;
        put_u64(&mut bytes, vmt_obj - 0xc8, vmt_obj);
        slots.push((vmt_obj - 0xc8, vmt_obj));
        put_u64(&mut bytes, vmt_obj - 0x98, vmt_obj);
        slots.push((vmt_obj - 0x98, vmt_obj));
        put_u64(&mut bytes, vmt_obj - 0x88, name_obj);
        slots.push((vmt_obj - 0x88, name_obj));
        put_u64(&mut bytes, vmt_obj - 0x80, 8);
        put_u64(&mut bytes, vmt_obj - 0x70, 0x1060);
        slots.push((vmt_obj - 0x70, 0x1060));
        put_u64(&mut bytes, vmt_obj - 0x60, 0x1070);
        slots.push((vmt_obj - 0x60, 0x1070));
        put_u64(&mut bytes, vmt_obj - 0x20, 0x1010);
        slots.push((vmt_obj - 0x20, 0x1010));

        // Published field table for TMainForm at 0x23c0: 1 field (`OwnerObj` at +0x40 -> TObject).
        let ctab = base + 0x3e0;
        put_u16(&mut bytes, ctab, 1);
        put_u64(&mut bytes, ctab + 2, vmt_obj - 0xc8);
        slots.push((ctab + 2, vmt_obj - 0xc8));
        let ft = base + 0x3c0;
        put_u16(&mut bytes, ft, 1);
        put_u64(&mut bytes, ft + 2, ctab);
        slots.push((ft + 2, ctab));
        put_u32(&mut bytes, ft + 10, 0x40);
        put_u16(&mut bytes, ft + 14, 0);
        put_short(&mut bytes, ft + 16, b"OwnerObj");

        // TMainForm VMT at 0x21d0, parent = TObject, inherits Equals, overrides ToString & Destroy.
        let vmt_form = base + 0x1d0;
        put_u64(&mut bytes, vmt_form - 0xc8, vmt_form);
        slots.push((vmt_form - 0xc8, vmt_form));
        put_u64(&mut bytes, vmt_form - 0xa0, ft);
        slots.push((vmt_form - 0xa0, ft));
        put_u64(&mut bytes, vmt_form - 0x98, mt);
        slots.push((vmt_form - 0x98, mt));
        put_u64(&mut bytes, vmt_form - 0x88, name_form);
        slots.push((vmt_form - 0x88, name_form));
        put_u64(&mut bytes, vmt_form - 0x80, 0x180);
        put_u64(&mut bytes, vmt_form - 0x78, vmt_obj - 0xc8);
        slots.push((vmt_form - 0x78, vmt_obj - 0xc8));
        put_u64(&mut bytes, vmt_form - 0x70, 0x1060);
        slots.push((vmt_form - 0x70, 0x1060));
        put_u64(&mut bytes, vmt_form - 0x60, 0x1080);
        slots.push((vmt_form - 0x60, 0x1080));
        put_u64(&mut bytes, vmt_form - 0x20, 0x1020);
        slots.push((vmt_form - 0x20, 0x1020));

        // TLegacy VMT at 0x2500 (Delphi XE2–10.3 `-0xb0` layout: self at 0x2450, Destroy at -0x08).
        let vmt_legacy = base + 0x500;
        let legacy_self = vmt_legacy - 0xb0;
        put_u64(&mut bytes, legacy_self, vmt_legacy);
        slots.push((legacy_self, vmt_legacy));
        put_u64(&mut bytes, legacy_self + 0x40, name_legacy);
        slots.push((legacy_self + 0x40, name_legacy));
        put_u64(&mut bytes, legacy_self + 0x48, 0x20);
        put_u64(&mut bytes, legacy_self + 0xa8, 0x1090);
        slots.push((legacy_self + 0xa8, 0x1090));

        let mut v = View::new(0)
            .with_section(".text", 0x1000, 0x1000, SectionKind::Code)
            .with_section(".text2", base, bytes.len() as u64, SectionKind::Code)
            .with_region(base, bytes.len() as u64, &bytes, Perm::R.union(Perm::X))
            .with_function(0x1010)
            .with_function(0x1020)
            .with_function(0x1040)
            .with_function(0x1050)
            .with_function(0x1060)
            .with_function(0x1070)
            .with_function(0x1080)
            .with_function(0x1090);
        for (s, t) in slots {
            v = v.with_slot(s, t);
        }

        let r = read_delphi(&v, &[vmt_form, vmt_legacy]);
        assert_eq!(r.rejected, 0);
        assert_eq!(r.types.len(), 3);
        let form = r.get(vmt_form).expect("TMainForm");
        assert_eq!(r.name(&v, form), b"TMainForm");
        assert_eq!(form.layout, Layout::Bases);
        assert_eq!(
            r.bases_of(form).iter().map(|b| (b.ty, b.offset)).collect::<Vec<_>>(),
            [(vmt_obj, Some(0))]
        );
        let obj = r.get(vmt_obj).expect("TObject");
        assert_eq!(r.name(&v, obj), b"TObject");
        assert_eq!(obj.layout, Layout::NoBase);
        assert_eq!(delphi_instance_size(&v, vmt_obj), Some(8));
        assert_eq!(delphi_instance_size(&v, vmt_form), Some(0x180));
        assert_eq!(delphi_instance_size(&v, vmt_legacy), Some(0x20));
        assert_eq!(delphi_destroy(&v, vmt_obj), Some(0x1010));
        assert_eq!(delphi_destroy(&v, vmt_form), Some(0x1020));
        assert_eq!(delphi_destroy(&v, vmt_legacy), Some(0x1090));
        assert_eq!(delphi_system_methods(&v, vmt_obj), vec![(0x1060, "Equals"), (0x1070, "ToString")]);
        assert_eq!(delphi_system_methods(&v, vmt_form), vec![(0x1080, "ToString")]);
        assert_eq!(
            delphi_published_methods(&v, vmt_form),
            vec![(0x1040, "FormCreate".to_string()), (0x1050, "ButtonClick".to_string())]
        );
        assert!(delphi_published_methods(&v, vmt_obj).is_empty());
        assert_eq!(
            delphi_published_fields(&v, vmt_form),
            vec![(0x40, "OwnerObj".to_string(), Some(vmt_obj))]
        );
        assert!(delphi_published_fields(&v, vmt_obj).is_empty());
    }

    #[test]
    fn delphi_typeinfo_properties_and_dynamic_methods() {
        let base = 0x2000u64;
        let mut bytes = vec![0u8; 0x800];
        let put_u64 = |buf: &mut [u8], va: u64, val: u64| {
            let off = (va - base) as usize;
            buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
        };
        let put_u16 = |buf: &mut [u8], va: u64, val: u16| {
            let off = (va - base) as usize;
            buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
        };
        let put_short = |buf: &mut [u8], va: u64, s: &[u8]| {
            let off = (va - base) as usize;
            buf[off] = s.len() as u8;
            buf[off + 1..off + 1 + s.len()].copy_from_slice(s);
        };
        let mut slots = Vec::new();

        let name_obj = base + 0x300;
        let name_panel = base + 0x320;
        put_short(&mut bytes, name_obj, b"TObject");
        put_short(&mut bytes, name_panel, b"TPanel");

        // TObject VMT at 0x20c8.
        let vmt_obj = base + 0xc8;
        put_u64(&mut bytes, vmt_obj - 0xc8, vmt_obj);
        slots.push((vmt_obj - 0xc8, vmt_obj));
        put_u64(&mut bytes, vmt_obj - 0x88, name_obj);
        slots.push((vmt_obj - 0x88, name_obj));
        put_u64(&mut bytes, vmt_obj - 0x80, 8);

        // TypeInfo records for property types: tkUString (18), tkInt64 (16), tkClass (7 -> TObject).
        let ti_ustr = base + 0x340;
        bytes[(ti_ustr - base) as usize] = 18;
        put_short(&mut bytes, ti_ustr + 1, b"string");
        let ppti_ustr = base + 0x360;
        put_u64(&mut bytes, ppti_ustr, ti_ustr);
        slots.push((ppti_ustr, ti_ustr));

        let ti_i64 = base + 0x368;
        bytes[(ti_i64 - base) as usize] = 16;
        put_short(&mut bytes, ti_i64 + 1, b"Int64");
        let ppti_i64 = base + 0x378;
        put_u64(&mut bytes, ppti_i64, ti_i64);
        slots.push((ppti_i64, ti_i64));

        let ti_obj = base + 0x380;
        bytes[(ti_obj - base) as usize] = 7;
        put_short(&mut bytes, ti_obj + 1, b"TObject");
        put_u64(&mut bytes, ti_obj + 9, vmt_obj);
        slots.push((ti_obj + 9, vmt_obj));
        let ppti_obj = base + 0x3a0;
        put_u64(&mut bytes, ppti_obj, ti_obj);
        slots.push((ppti_obj, ti_obj));

        // TPanel VMT at 0x21d0 with a virtual method at vmt + 0x10 (slot 2 -> 0x10c0).
        let vmt_panel = base + 0x1d0;
        let ti_panel = base + 0x400;
        let dt_panel = base + 0x600;
        put_u64(&mut bytes, vmt_panel - 0xc8, vmt_panel);
        slots.push((vmt_panel - 0xc8, vmt_panel));
        put_u64(&mut bytes, vmt_panel - 0xa8, ti_panel);
        slots.push((vmt_panel - 0xa8, ti_panel));
        put_u64(&mut bytes, vmt_panel - 0x90, dt_panel);
        slots.push((vmt_panel - 0x90, dt_panel));
        put_u64(&mut bytes, vmt_panel - 0x88, name_panel);
        slots.push((vmt_panel - 0x88, name_panel));
        put_u64(&mut bytes, vmt_panel - 0x80, 0x80);
        put_u64(&mut bytes, vmt_panel - 0x78, vmt_obj - 0xc8);
        slots.push((vmt_panel - 0x78, vmt_obj - 0xc8));
        put_u64(&mut bytes, vmt_panel + 0x10, 0x10c0);
        slots.push((vmt_panel + 0x10, 0x10c0));

        // TPanel TypeInfo at 0x2400 with 3 published properties.
        bytes[(ti_panel - base) as usize] = 7;
        put_short(&mut bytes, ti_panel + 1, b"TPanel");
        let td = ti_panel + 2 + b"TPanel".len() as u64;
        put_u64(&mut bytes, td, vmt_panel);
        slots.push((td, vmt_panel));
        put_u16(&mut bytes, td + 16, 3);
        let unit_va = td + 18;
        put_short(&mut bytes, unit_va, b"Controls");
        let pd = unit_va + 1 + b"Controls".len() as u64;
        put_u16(&mut bytes, pd, 3);

        let mut cur = pd + 2;
        // 1. Caption: direct getter 0x10a0, direct setter 0x10b0.
        put_u64(&mut bytes, cur, ppti_ustr);
        slots.push((cur, ppti_ustr));
        put_u64(&mut bytes, cur + 8, 0x10a0);
        slots.push((cur + 8, 0x10a0));
        put_u64(&mut bytes, cur + 16, 0x10b0);
        slots.push((cur + 16, 0x10b0));
        put_short(&mut bytes, cur + 42, b"Caption");
        cur += 43 + b"Caption".len() as u64;

        // 2. Tag: direct backing field +0x18, virtual setter at vmt + 0x10 (0x10c0).
        put_u64(&mut bytes, cur, ppti_i64);
        slots.push((cur, ppti_i64));
        put_u64(&mut bytes, cur + 8, 0xff00_0000_0000_0018);
        put_u64(&mut bytes, cur + 16, 0xfe00_0000_0000_0010);
        put_short(&mut bytes, cur + 42, b"Tag");
        cur += 43 + b"Tag".len() as u64;

        // 3. Owner: direct backing field +0x20 typed as TObject*.
        put_u64(&mut bytes, cur, ppti_obj);
        slots.push((cur, ppti_obj));
        put_u64(&mut bytes, cur + 8, 0xff00_0000_0000_0020);
        put_u64(&mut bytes, cur + 16, 0xff00_0000_0000_0020);
        put_short(&mut bytes, cur + 42, b"Owner");

        // Dynamic table at 0x2600: WM_Paint (0x000f), CM_b012 (0xb012), Dynamic_ffff (0xffff).
        put_u16(&mut bytes, dt_panel, 3);
        put_u16(&mut bytes, dt_panel + 2, 0x000f);
        put_u16(&mut bytes, dt_panel + 4, 0xb012);
        put_u16(&mut bytes, dt_panel + 6, 0xffff);
        put_u64(&mut bytes, dt_panel + 8, 0x10d0);
        slots.push((dt_panel + 8, 0x10d0));
        put_u64(&mut bytes, dt_panel + 16, 0x10e0);
        slots.push((dt_panel + 16, 0x10e0));
        put_u64(&mut bytes, dt_panel + 24, 0x10f0);
        slots.push((dt_panel + 24, 0x10f0));

        let mut v = View::new(0)
            .with_section(".text", 0x1000, 0x1000, SectionKind::Code)
            .with_section(".text2", base, bytes.len() as u64, SectionKind::Code)
            .with_region(base, bytes.len() as u64, &bytes, Perm::R.union(Perm::X))
            .with_function(0x10a0)
            .with_function(0x10b0)
            .with_function(0x10c0)
            .with_function(0x10d0)
            .with_function(0x10e0)
            .with_function(0x10f0);
        for (s, t) in slots {
            v = v.with_slot(s, t);
        }

        let props = delphi_typeinfo_properties(&v, vmt_panel);
        assert_eq!(props.len(), 3);
        assert_eq!(props[0].name, "Caption");
        assert_eq!(props[0].getter, Some(0x10a0));
        assert_eq!(props[0].setter, Some(0x10b0));
        assert_eq!(props[0].field_offset, None);

        assert_eq!(props[1].name, "Tag");
        assert_eq!(props[1].getter, None);
        assert_eq!(props[1].setter, Some(0x10c0));
        assert_eq!(props[1].field_offset, Some(0x18));
        assert_eq!(props[1].field_bits, 64);
        assert_eq!(props[1].field_class_vmt, None);

        assert_eq!(props[2].name, "Owner");
        assert_eq!(props[2].field_offset, Some(0x20));
        assert_eq!(props[2].field_bits, 64);
        assert_eq!(props[2].field_class_vmt, Some(vmt_obj));

        assert_eq!(
            delphi_dynamic_methods(&v, vmt_panel),
            vec![
                (0x10d0, "WM_Paint".to_string()),
                (0x10e0, "CM_b012".to_string()),
                (0x10f0, "Dynamic_ffff".to_string()),
            ]
        );
    }
}
