//! The C types of the class model (CLASSES.md part 2): which class a function's `this` points
//! to, the C names of the class layouts and of their vtable types, the members their slots
//! have, and where a layout has vtable pointers.
//!
//! Built once per session from the class model (before the function phase), so that every
//! function's text and `types.h` agree on these names. Field layouts are the type stage's and
//! the whole-program merge's (`classdecl.rs`).

use fd_classes::{ClassId, ClassIndex, MethodKind, Role};
use fd_discover::Program;
use fd_emit::VptrFact;

use crate::names::{NameSource, Names};

/// Depth bound of the walks over the base graph (the model breaks cycles; this bounds a
/// malformed chain).
const MAX_DEPTH: usize = 64;

/// A base subobject at a non-zero offset that a class layout contains as a named member
/// (`ContentCallback_base`), overlaid on the class's own members.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Overlay {
    pub offset: u32,
    pub class: ClassId,
    /// The member name's range in the text.
    name: (u32, u32),
}

#[derive(Default)]
pub(crate) struct ClassTypes {
    /// Per class: its non-virtual base at offset 0 (they share the vtable pointer).
    primary: Vec<Option<ClassId>>,
    /// The classes follow the Itanium ABI (no MSVC RTTI): a method's hidden return slot comes
    /// before `this`.
    pub(crate) itanium: bool,
    /// Per class: it has a vtable pointer at offset 0 (a table of its own, or it is some
    /// class's base at offset 0); the other classes the model knows only from RTTI base lists
    /// (MSVC lists non-polymorphic bases too).
    polymorphic: Vec<bool>,
    /// Per class: its C structure tag, and its vtable type's.
    tag: Vec<(u32, u32)>,
    vtbl: Vec<(u32, u32)>,
    /// Per class: its slot names, `slots[first .. first + len]` (its primary table's slots).
    slot_range: Vec<(u32, u32)>,
    slots: Vec<(u32, u32)>,
    /// Per class: the primary base whose slots its first slots are, and how many.
    slot_base: Vec<Option<(ClassId, u32)>>,
    /// Per class: its overlays, `overlays[first .. first + len]`.
    overlay_range: Vec<(u32, u32)>,
    overlays: Vec<Overlay>,
    /// Per class: its vtable pointers (offset, member, vtable type), `vptrs[first .. first + len]`.
    vptr_range: Vec<(u32, u32)>,
    vptrs: Vec<(u32, (u32, u32), ClassId)>,
    /// (RTTI record address, class), sorted.
    type_infos: Vec<(u64, ClassId)>,
    text: String,
    /// The project's names of class fields (`docs/reference/PROJECT.md`, "Anchors": a structure named like
    /// a class): (class, offset, bits, name, float member's name), sorted. A class's own
    /// structure names its fields; a base without one takes the names its derived classes'
    /// structures agree on (the base's members are theirs).
    user_fields: Vec<UserField>,
    /// Named fields from class metadata (e.g., Delphi `vmtFieldTable`), sorted by `(class, offset, bits)`.
    /// Used when no project `user_fields` entry overrides the field.
    rtti_fields: Vec<(u32, u32, u16, Box<str>)>,
}

/// A project's name of a class field: (class, offset, bits, name, float member's name).
type UserField = (u32, u32, u16, Box<str>, Option<Box<str>>);

impl ClassTypes {
    pub(crate) fn build(
        classes: &ClassIndex,
        program: &Program,
        names: &Names<'_>,
        taken: &dyn Fn(&str) -> bool,
    ) -> Self {
        let n = classes.classes().len();
        let mut t = ClassTypes { primary: vec![None; n], ..ClassTypes::default() };
        t.itanium = classes.abi() != fd_classes::rtti::Abi::Delphi
            && !classes.classes().iter().any(|c| c.raw.starts_with(".?A"));
        for c in classes.ids() {
            for f in classes.fields(c) {
                let name = classes.field_name(f.name);
                if crate::cnames::usable(name) {
                    t.rtti_fields.push((c.0, f.offset, f.bits, name.into()));
                }
            }
        }
        t.rtti_fields.sort_unstable();
        t.rtti_fields.dedup_by(|a, b| (a.0, a.1, a.2) == (b.0, b.1, b.2));
        for c in classes.ids() {
            t.primary[c.index()] =
                classes.bases(c).iter().find(|b| !b.is_virtual && b.offset == Some(0)).map(|b| b.class);
            let class = classes.class(c);
            let start = t.text.len();
            t.text.push_str(&class.ident);
            // The structure tag name space holds the library's records and the other tags.
            if taken(&t.text[start..]) || t.text[start..].starts_with("s_") {
                t.text.push_str("_class");
            }
            t.tag.push(span(start, t.text.len()));
            let tag = t.text[start..].to_string();
            let vtbl = t.push(&format!("{tag}_vtbl"));
            t.vtbl.push(vtbl);
        }
        t.polymorphic = classes.ids().map(|c| !classes.tables(c).is_empty()).collect();
        t.type_infos = classes
            .ids()
            .map(|c| (classes.class(c).type_info, c))
            .filter(|&(address, _)| address != 0)
            .collect();
        t.type_infos.sort_unstable();
        t.type_infos.dedup_by_key(|t| t.0);
        for c in classes.ids() {
            if let Some(b) = t.primary[c.index()] {
                t.polymorphic[b.index()] = true;
            }
        }
        t.slot_range = vec![(0, 0); n];
        t.slot_base = vec![None; n];
        let mut done = vec![false; n];
        for c in classes.ids() {
            t.name_slots(classes, program, names, c, &mut done, 0);
        }
        t.overlay_range = vec![(0, 0); n];
        let mut done = vec![false; n];
        for c in classes.ids() {
            t.find_overlays(classes, c, &mut done, 0);
        }
        t.vptr_range = vec![(0, 0); n];
        for c in classes.ids() {
            let first = t.vptrs.len() as u32;
            if t.polymorphic[c.index()] {
                let vt = t.push("vt");
                t.vptrs.push((0, vt, c));
            }
            let mut path = String::new();
            t.nested_vptrs(c, 0, &mut path, 0);
            t.vptr_range[c.index()] = (first, t.vptrs.len() as u32 - first);
        }
        t
    }

    fn push(&mut self, s: &str) -> (u32, u32) {
        let start = self.text.len();
        self.text.push_str(s);
        span(start, self.text.len())
    }

    fn str(&self, range: (u32, u32)) -> &str {
        self.text.get(range.0 as usize..(range.0 + range.1) as usize).unwrap_or("")
    }

    /// The slot names of class `c`'s primary table: those of its primary base's table for the
    /// slots it shares with it, then its own (`vf12`, `vf12_<method>` when the function there
    /// has a name of its own, `vf4_dtor`).
    fn name_slots(
        &mut self,
        classes: &ClassIndex,
        program: &Program,
        names: &Names<'_>,
        c: ClassId,
        done: &mut [bool],
        depth: usize,
    ) {
        if done[c.index()] || depth > MAX_DEPTH {
            return;
        }
        done[c.index()] = true;
        let Some(table) = classes.primary(c) else { return };
        let inherited = match self.primary[c.index()] {
            Some(b) => {
                self.name_slots(classes, program, names, b, done, depth + 1);
                let (first, len) = self.slot_range[b.index()];
                if len > 0 && len <= table.len {
                    self.slot_base[c.index()] = Some((b, len));
                    (first, len)
                } else {
                    (0, 0)
                }
            }
            None => (0, 0),
        };
        let first = self.slots.len() as u32;
        for k in 0..inherited.1 {
            let name = self.slots[(inherited.0 + k) as usize];
            self.slots.push(name);
        }
        let slots = classes.slots(table);
        for (k, slot) in slots.iter().enumerate().skip(inherited.1 as usize) {
            let start = self.text.len();
            self.text.push_str("vf");
            self.text.push_str(&k.to_string());
            match slot.kind {
                MethodKind::Destructor => self.text.push_str("_dtor"),
                MethodKind::DeletingDestructor => self.text.push_str("_deleting_dtor"),
                MethodKind::Pure => {}
                _ => {
                    let f = if slot.kind == MethodKind::Thunk { slot.target } else { slot.function };
                    if let Some(id) = program.function_at(fd_core::Va(f)) {
                        let name = names.function_name(id);
                        if let (Some(forms), Some(source)) = (name.forms, name.source)
                            && source != NameSource::Vtable
                        {
                            let last = last_component(forms.short);
                            if !last.is_empty() {
                                self.text.push('_');
                                identifier(&mut self.text, last);
                            }
                        }
                    }
                }
            }
            self.slots.push(span(start, self.text.len()));
        }
        self.slot_range[c.index()] = (first, self.slots.len() as u32 - first);
    }

    /// The base subobjects at non-zero offsets class `c` contains: those of its primary base,
    /// then its own other non-virtual bases.
    fn find_overlays(&mut self, classes: &ClassIndex, c: ClassId, done: &mut [bool], depth: usize) {
        if done[c.index()] || depth > MAX_DEPTH {
            return;
        }
        done[c.index()] = true;
        let mut list: Vec<(u32, ClassId)> = Vec::new();
        if let Some(b) = self.primary[c.index()] {
            self.find_overlays(classes, b, done, depth + 1);
            let (first, len) = self.overlay_range[b.index()];
            list.extend(
                self.overlays[first as usize..(first + len) as usize].iter().map(|o| (o.offset, o.class)),
            );
        }
        for b in classes.bases(c) {
            if let (false, Some(offset)) = (b.is_virtual, b.offset)
                && let Ok(offset) = u32::try_from(offset)
                && offset > 0
                && !list.iter().any(|&(o, _)| o == offset)
            {
                list.push((offset, b.class));
            }
        }
        list.sort_unstable();
        let first = self.overlays.len() as u32;
        for &(offset, class) in &list {
            let start = self.text.len();
            let tag = self.tag[class.index()];
            let ident = self.str(tag).to_string();
            self.text.push_str(&ident);
            self.text.push_str("_base");
            if list.iter().filter(|&&(_, other)| other == class).count() > 1 {
                self.text.push_str(&format!("_{offset:x}"));
            }
            self.overlays.push(Overlay { offset, class, name: span(start, self.text.len()) });
        }
        self.overlay_range[c.index()] = (first, list.len() as u32);
    }

    /// The vtable pointers of `c`'s overlays (and of theirs), at `base` in the outer layout,
    /// with member paths that start with `path`.
    fn nested_vptrs(&mut self, c: ClassId, base: u32, path: &mut String, depth: usize) {
        if depth > 4 {
            return;
        }
        let (first, len) = self.overlay_range[c.index()];
        for i in first..first + len {
            let o = self.overlays[i as usize];
            let Some(offset) = base.checked_add(o.offset) else { continue };
            let keep = path.len();
            let name = self.str(o.name).to_string();
            path.push_str(&name);
            path.push('.');
            if self.polymorphic[o.class.index()] {
                let member = format!("{path}vt");
                let member = self.push(&member);
                self.vptrs.push((offset, member, o.class));
            }
            self.nested_vptrs(o.class, offset, path, depth + 1);
            path.truncate(keep);
        }
    }

    /// The C structure tag of class `c` (`Control`).
    pub(crate) fn tag(&self, c: ClassId) -> &str {
        self.tag.get(c.index()).map_or("", |&r| self.str(r))
    }

    /// The C structure tag of class `c`'s vtable type (`Control_vtbl`).
    pub(crate) fn vtbl(&self, c: ClassId) -> &str {
        self.vtbl.get(c.index()).map_or("", |&r| self.str(r))
    }

    /// The vtable type a virtual call through the vtable pointer at `offset` of an object of
    /// class `c` reads: `c`'s own for offset 0, else the base subobject's there.
    pub(crate) fn table_class(&self, classes: &ClassIndex, c: ClassId, offset: i64) -> Option<ClassId> {
        if offset == 0 { Some(c) } else { subobject_class(classes, c, offset) }
    }

    /// The member name of slot `slot` of class `c`'s vtable type.
    pub(crate) fn slot_name(&self, c: ClassId, slot: u32) -> Option<&str> {
        let &(first, len) = self.slot_range.get(c.index())?;
        (slot < len).then(|| self.str(self.slots[(first + slot) as usize]))
    }

    /// The number of slots of class `c`'s vtable type.
    pub(crate) fn slot_count(&self, c: ClassId) -> u32 {
        self.slot_range.get(c.index()).map_or(0, |r| r.1)
    }

    /// The primary base whose vtable type the first slots of `c`'s are, and how many.
    pub(crate) fn slot_base(&self, c: ClassId) -> Option<(ClassId, u32)> {
        self.slot_base.get(c.index()).copied().flatten()
    }

    /// Whether class `c`'s layout starts with a vtable pointer.
    pub(crate) fn is_polymorphic(&self, c: ClassId) -> bool {
        self.polymorphic.get(c.index()).copied().unwrap_or(false)
    }

    /// Sets the project's names of class fields from the structures named like classes.
    pub(crate) fn set_user_fields(
        &mut self,
        store: &fd_project::ctype::TypeStore,
        classes: &[(u32, fd_project::ctype::RecordId)],
    ) {
        use fd_project::ctype::layout::{LeafKind, leaves};
        type Entry = UserField;
        let mut own: Vec<Entry> = Vec::new();
        for &(c, r) in classes {
            for leaf in leaves(store, r) {
                let (Ok(offset), true) = (u32::try_from(leaf.offset), leaf.path.len() < 512) else {
                    continue;
                };
                let float = leaf.kind == LeafKind::Float && !leaf.path.ends_with(']');
                let (int, flt) = if float {
                    let (parent, last) =
                        leaf.path.rsplit_once('.').map_or(("", leaf.path.as_str()), |(p, l)| (p, l));
                    let lane = fd_project::ctype::render::lane_name(last, &[]);
                    let lane = if parent.is_empty() { lane } else { format!("{parent}.{lane}") };
                    (lane, Some(leaf.path.clone().into_boxed_str()))
                } else {
                    (leaf.path.clone(), None)
                };
                own.push((c, offset, leaf.bits, int.into_boxed_str(), flt));
            }
        }
        own.sort();
        own.dedup_by(|a, b| (a.0, a.1, a.2) == (b.0, b.1, b.2));
        // Bases without a structure of their own: the names their derived classes agree on.
        let with_own: Vec<u32> = classes.iter().map(|c| c.0).collect();
        let mut derived: Vec<UserField> = Vec::new();
        for e in &own {
            let mut b = self.primary_base(ClassId(e.0));
            for _ in 0..64 {
                let Some(base) = b else { break };
                if with_own.contains(&base.0) {
                    break;
                }
                derived.push((base.0, e.1, e.2, e.3.clone(), e.4.clone()));
                b = self.primary_base(base);
            }
        }
        derived.sort();
        let mut agreed: Vec<Entry> = Vec::new();
        for group in derived.chunk_by(|a, b| (a.0, a.1, a.2) == (b.0, b.1, b.2)) {
            if group.iter().all(|g| g.3 == group[0].3 && g.4 == group[0].4) {
                agreed.push(group[0].clone());
            }
        }
        own.extend(agreed);
        own.sort();
        self.user_fields = own;
    }

    /// A hash of the project's field names a view of class `c` may print: its own, its primary
    /// bases', and those of the bases it overlays at other offsets (0: none).
    pub(crate) fn user_fields_hash(&self, c: ClassId) -> u64 {
        if self.user_fields.is_empty() {
            return 0;
        }
        let mut h = 0u64;
        let mut todo = vec![c];
        let mut seen = Vec::new();
        while let Some(k) = todo.pop() {
            if seen.contains(&k) || seen.len() >= 256 {
                continue;
            }
            seen.push(k);
            let start = self.user_fields.partition_point(|e| e.0 < k.0);
            let end = self.user_fields.partition_point(|e| e.0 <= k.0);
            for e in &self.user_fields[start..end] {
                let text = format!("{}:{}:{}:{}:{:?}", e.0, e.1, e.2, e.3, e.4);
                h = h.rotate_left(5) ^ crate::resident::text_hash(&text);
            }
            todo.extend(self.primary_base(k));
            todo.extend(self.overlays(k).iter().map(|o| o.class));
        }
        h
    }

    /// The project's (or class metadata's) name of the field of `bits` bits at `offset` of class
    /// `c` (or of the base that holds it): (the integer member's name, the float member's name).
    pub(crate) fn user_field(&self, c: ClassId, offset: u32, bits: u16) -> Option<(&str, Option<&str>)> {
        if self.user_fields.is_empty() && self.rtti_fields.is_empty() {
            return None;
        }
        let mut class = Some(c);
        for _ in 0..64 {
            let k = class?;
            if let Ok(i) = self.user_fields.binary_search_by(|e| (e.0, e.1, e.2).cmp(&(k.0, offset, bits))) {
                let e = &self.user_fields[i];
                return Some((&e.3, e.4.as_deref()));
            }
            if let Ok(i) = self.rtti_fields.binary_search_by(|e| (e.0, e.1, e.2).cmp(&(k.0, offset, bits))) {
                return Some((&self.rtti_fields[i].3, None));
            }
            class = self.primary_base(k);
        }
        None
    }

    pub(crate) fn primary_base(&self, c: ClassId) -> Option<ClassId> {
        self.primary.get(c.index()).copied().flatten()
    }

    pub(crate) fn overlays(&self, c: ClassId) -> &[Overlay] {
        let (first, len) = self.overlay_range.get(c.index()).copied().unwrap_or((0, 0));
        &self.overlays[first as usize..(first + len) as usize]
    }

    pub(crate) fn overlay_name(&self, o: &Overlay) -> &str {
        self.str(o.name)
    }

    /// The vtable pointers of class `c`'s layout, for the emitter.
    pub(crate) fn vptr_facts<'a>(&'a self, c: ClassId, out: &mut Vec<VptrFact<'a>>) {
        let (first, len) = self.vptr_range.get(c.index()).copied().unwrap_or((0, 0));
        for &(offset, member, class) in &self.vptrs[first as usize..(first + len) as usize] {
            out.push(VptrFact {
                offset,
                member: self.str(member),
                table: class.0,
                slots: self.slot_count(class),
            });
        }
    }

    /// Whether `bits` bits at `offset` of class `c`'s layout overlap one of its vtable pointers
    /// (no field there: the text reads and writes them through `vt`).
    pub(crate) fn overlaps_vptr(&self, c: ClassId, offset: u32, bits: u16) -> bool {
        let (first, len) = self.vptr_range.get(c.index()).copied().unwrap_or((0, 0));
        let end = u64::from(offset) + u64::from(bits / 8);
        self.vptrs[first as usize..(first + len) as usize]
            .iter()
            .any(|&(o, _, _)| u64::from(o) < end && u64::from(offset) < u64::from(o) + 8)
    }

    /// The number of vtable pointers [`vptr_facts`](Self::vptr_facts) gives for class `c`.
    pub(crate) fn vptr_count(&self, c: ClassId) -> usize {
        self.vptr_range.get(c.index()).map_or(0, |r| r.1 as usize)
    }

    /// `b` is `c` or a base of `c` at offset 0 (along the primary chain).
    pub(crate) fn is_primary_ancestor(&self, b: ClassId, c: ClassId) -> bool {
        let mut at = Some(c);
        for _ in 0..MAX_DEPTH {
            match at {
                Some(x) if x == b => return true,
                Some(x) => at = self.primary_base(x),
                None => return false,
            }
        }
        false
    }

    /// The class the first argument of the function at `entry` points to, by its roles in the
    /// class model (CLASSES.md part 2): a slot of class C's table for subobject `k` receives
    /// the subobject (for `k = 0`, the slot's owner: the class whose implementation it is; a
    /// secondary table's entry, a thunk included, the base subobject's class); a constructor or
    /// destructor candidate receives its class. Several roles: the one class every other role's
    /// class derives from at offset 0; none when they disagree beyond that (folded code shared
    /// by unrelated classes).
    /// The function is a constructor or destructor candidate: the object it builds or tears
    /// down is its first argument (the one it stores a vtable into), even when it returns it;
    /// a method returning a class by value through a hidden first slot is not one.
    pub(crate) fn is_structor(&self, classes: &ClassIndex, entry: u64) -> bool {
        classes.roles(entry).any(|r| matches!(r, Role::Structor(_)))
    }

    pub(crate) fn this_class(&self, classes: &ClassIndex, entry: u64) -> Option<ClassId> {
        // Distinct classes, at most 8 (no allocation: this runs for every function).
        let mut candidates = [ClassId(0); 8];
        let mut n = 0;
        for role in classes.roles(entry) {
            let c = match role {
                Role::Structor(i) => classes.structor(i).class,
                Role::Slot { class, table, slot } => {
                    let s = classes.slot(class, table, slot)?;
                    let t = classes.tables(class).get(table as usize)?;
                    if t.offset == 0 {
                        match (s.kind, s.owner) {
                            (MethodKind::Pure, _) => continue,
                            (_, Some(owner)) => owner,
                            (_, None) => class,
                        }
                    } else {
                        subobject_class(classes, class, t.offset)?
                    }
                }
            };
            if !candidates[..n].contains(&c) {
                *candidates.get_mut(n)? = c;
                n += 1;
            }
        }
        if n == 0
            && let Some(fd_classes::DerivedName::Method { class, .. }) = classes.derived_name(entry)
        {
            return Some(class);
        }
        let candidates = &candidates[..n];
        candidates.iter().copied().find(|&b| candidates.iter().all(|&c| self.is_primary_ancestor(b, c)))
    }
}

/// The class of the subobject at `offset` of class `c` whose table is there: the most derived
/// base at that offset (a base's primary bases share its position).
pub(crate) fn subobject_class(classes: &ClassIndex, c: ClassId, offset: i64) -> Option<ClassId> {
    let mut at = c;
    let mut rest = offset;
    for _ in 0..MAX_DEPTH {
        if rest == 0 {
            return (at != c).then_some(at);
        }
        // The base that contains the offset: the one at the largest offset not above it.
        let next = classes
            .bases(at)
            .iter()
            .filter(|b| !b.is_virtual)
            .filter_map(|b| Some((b.offset?, b.class)))
            .filter(|&(o, _)| o <= rest)
            .max_by_key(|&(o, _)| o)?;
        at = next.1;
        rest -= next.0;
    }
    None
}

fn span(start: usize, end: usize) -> (u32, u32) {
    (start as u32, (end - start) as u32)
}

/// The last component of a qualified name without template arguments (`a::B<int>::f` → `f`,
/// `X::~X` → `~X`).
fn last_component(name: &str) -> &str {
    let mut depth = 0i32;
    let mut start = 0;
    let bytes = name.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'<' | b'(' => depth += 1,
            b'>' | b')' => depth -= 1,
            b':' if depth == 0 && bytes.get(i + 1) == Some(&b':') => start = i + 2,
            _ => {}
        }
    }
    let tail = name.get(start..).unwrap_or("");
    tail.split('<').next().unwrap_or(tail)
}

/// `name` as an identifier part: `~X` → `dtor`, other characters outside `[A-Za-z0-9_]` as `_`.
fn identifier(out: &mut String, name: &str) {
    if name.starts_with('~') {
        return out.push_str("dtor");
    }
    if let Some(op) = name.strip_prefix("operator") {
        out.push_str("operator");
        if !op.is_empty() {
            out.push('_');
        }
        return op.bytes().for_each(|b| out.push(if b.is_ascii_alphanumeric() { b as char } else { '_' }));
    }
    out.extend(name.chars().map(|ch| if ch.is_ascii_alphanumeric() || ch == '_' { ch } else { '_' }));
}

/// The class model as the type stage asks it (`fd_analysis::types::ClassFacts`).
pub(crate) struct ClassModel<'a> {
    pub index: &'a ClassIndex,
    pub types: &'a ClassTypes,
}

impl fd_analysis::types::ClassFacts for ClassModel<'_> {
    fn vtable_class(&self, address: u64) -> Option<u32> {
        let (class, table) = self.index.table_at(address)?;
        (table.offset == 0).then_some(class.0)
    }

    fn derives(&self, derived: u32, base: u32) -> bool {
        self.types.is_primary_ancestor(ClassId(base), ClassId(derived))
    }

    fn size(&self, class: u32) -> Option<u32> {
        self.index.get(ClassId(class))?.size
    }

    fn type_info_class(&self, address: u64) -> Option<u32> {
        let at = self.types.type_infos.binary_search_by_key(&address, |t| t.0).ok()?;
        Some(self.types.type_infos[at].1.0)
    }

    fn allocates(&self, entry: fd_core::Va) -> bool {
        self.index.is_allocator(entry.0)
    }

    fn constructs(&self, entry: fd_core::Va) -> Option<u32> {
        let mut class = None;
        for role in self.index.roles(entry.0) {
            if let Role::Structor(i) = role {
                let s = self.index.structor(i);
                if s.kind != fd_classes::StructorKind::Constructor {
                    return None;
                }
                match class {
                    None => class = Some(s.class.0),
                    Some(c) if c == s.class.0 => {}
                    Some(_) => return None,
                }
            }
        }
        class
    }
}

impl ClassModel<'_> {
    /// What a virtual call reaches by the class model: the one function when its receiver is
    /// proven (`exact`: the address point stored into its vtable pointer; the slot's own
    /// content, a thunk included), and the vtable type of the receiver's static class there.
    pub(crate) fn resolve(&self, v: &fd_analysis::types::VirtualCall) -> (Option<u64>, Option<ClassId>) {
        let resolved = v.exact.and_then(|address| {
            let (_, table) = self.index.table_at(address)?;
            let slot = self.index.slots(table).get(v.slot as usize)?;
            (slot.function != 0).then_some(slot.function)
        });
        let table = v.class.and_then(|c| {
            let t = self.types.table_class(self.index, ClassId(c), v.offset)?;
            (v.slot < self.types.slot_count(t)).then_some(t)
        });
        (resolved, table)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_names_become_member_suffixes() {
        assert_eq!(last_component("node::BaseObject::MemoryInfo"), "MemoryInfo");
        assert_eq!(last_component("Rect::~Rect"), "~Rect");
        assert_eq!(last_component("a::B<x::y>::f<int>"), "f");
        let mut s = String::new();
        identifier(&mut s, "~Rect");
        assert_eq!(s, "dtor");
        s.clear();
        identifier(&mut s, "operator==");
        assert_eq!(s, "operator___");
    }
}
