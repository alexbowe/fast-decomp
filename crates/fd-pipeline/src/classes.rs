//! The class model in the pipeline (`docs/internals/CLASSES.md`): the names it gives functions, the lines
//! of a function's header, the export's `classes.tsv` and `methods.tsv`, and the reports of
//! `fast-decomp classes` and `fast-decomp class`.

use std::fmt::Write as _;
use std::io::{self, Write};

use fd_classes::{ClassId, ClassIndex, DerivedName, Hierarchy, MethodKind, Role, Status, StructorKind};
use fd_core::Va;
use fd_names::Kind;

use crate::session::Session;
use crate::text::comment;

/// Roles a header lists, at most (then a count).
const HEADER_ROLES: usize = 4;
/// Classes listed in one TSV field or header line, at most.
const LIST: usize = 32;

/// The unqualified name of a class without template arguments (`a::Box<int>` → `Box`): the
/// name its constructors and destructors have.
fn last_component(name: &str) -> &str {
    let bytes = name.as_bytes();
    let mut depth = 0i32;
    let mut start = 0;
    let mut end = name.len();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'<' | b'(' => {
                if depth == 0 && b == b'<' && end == name.len() {
                    end = i;
                }
                depth += 1;
            }
            b'>' | b')' => depth -= 1,
            b':' if depth == 0 && i + 1 < bytes.len() && bytes[i + 1] == b':' => {
                start = i + 2;
                end = name.len();
            }
            _ => {}
        }
    }
    name.get(start..end.max(start)).unwrap_or(name)
}

/// Spells a name of the class model: the form headers and indexes show (`display`) and the C
/// identifier before uniqueness (`ident`); returns its kind, or `None` when it cannot be
/// spelled (a thunk whose target has no name). `target_ident` gives the identifier of a
/// function by entry.
pub(crate) fn spell(
    classes: &ClassIndex,
    name: DerivedName,
    display: &mut String,
    ident: &mut String,
    target_ident: impl Fn(u64) -> Option<String>,
) -> Option<Kind> {
    match name {
        DerivedName::Virtual { class, offset, slot } => {
            let c = classes.get(class)?;
            let _ = write!(display, "{}::vf{slot}", c.name);
            let _ = write!(ident, "{}__vf{slot}", c.ident);
            if offset != 0 {
                let _ = write!(display, "_off{offset}");
                let _ = write!(ident, "_off{offset}");
            }
            Some(Kind::FUNCTION)
        }
        DerivedName::Structor { class, kind, number } => {
            let c = classes.get(class)?;
            let short = last_component(&c.name);
            let (form, suffix, k) = match kind {
                StructorKind::Constructor => (short.to_string(), "ctor", Kind::CTOR),
                StructorKind::Destructor => (format!("~{short}"), "dtor", Kind::DTOR),
                StructorKind::DeletingDestructor => (format!("~{short}"), "deleting_dtor", Kind::DTOR),
            };
            let _ = write!(display, "{}::{form}", c.name);
            if kind == StructorKind::DeletingDestructor {
                display.push_str(" (deleting)");
            }
            let _ = write!(ident, "{}__{suffix}", c.ident);
            if number > 1 {
                let _ = write!(display, " ({number})");
                let _ = write!(ident, "_{number}");
            }
            Some(Kind::FUNCTION | k)
        }
        DerivedName::Method { class, name } => {
            let c = classes.get(class)?;
            let method = classes.method_name(name);
            if method.is_empty() {
                return None;
            }
            let _ = write!(display, "{}::{method}", c.name);
            let _ = write!(ident, "{}__{method}", c.ident);
            Some(Kind::FUNCTION)
        }
        DerivedName::Thunk { target, .. } => {
            let t = target_ident(target)?;
            let _ = write!(display, "{t}_thunk");
            let _ = write!(ident, "{t}_thunk");
            Some(Kind::FUNCTION | Kind::THUNK)
        }
    }
}

fn mark(status: Status) -> &'static str {
    match status {
        Status::Rtti => "",
        Status::Likely => " [likely]",
    }
}

/// The name of the function at `va` as headers show it (demangled, derived, else `sub_<hex>`).
fn function_display(out: &mut String, session: &Session, va: u64) {
    match session.program().function_at(Va(va)) {
        Some(id) => crate::text::display_name(out, session.names(), id),
        None => {
            let _ = write!(out, "{}", Va(va));
        }
    }
}

/// The lines a function's header gets from the class model: its slots (by owner, with what it
/// overrides and how many classes inherit it), its thunk role, and its constructor and
/// destructor candidacies.
pub(crate) fn write_header_lines(out: &mut String, session: &Session, entry: Va) {
    let classes = session.class_index();
    let mut roles = classes.roles(entry.0).peekable();
    if roles.peek().is_none() {
        return;
    }
    let mut lines = 0usize;
    let mut more = 0usize;
    // (owner, offset, slot) already described, and how many classes inherit it.
    let mut described: Vec<(ClassId, i64, u32)> = Vec::new();
    let mut folded: Vec<(ClassId, u32)> = Vec::new();
    for role in classes.roles(entry.0) {
        match role {
            Role::Structor(k) => {
                let s = classes.structor(k);
                if lines == HEADER_ROLES {
                    more += 1;
                    continue;
                }
                lines += 1;
                let what = match s.kind {
                    StructorKind::Constructor => "constructor candidate of ",
                    StructorKind::Destructor => "destructor of ",
                    StructorKind::DeletingDestructor => "destructor of ",
                };
                out.push_str(" * ");
                out.push_str(what);
                comment(out, &classes.class(s.class).name);
                if s.kind == StructorKind::DeletingDestructor {
                    out.push_str(" (deleting)");
                }
                out.push_str(" [likely: ");
                for (i, name) in s.evidence.names().enumerate() {
                    out.push_str(if i > 0 { ", " } else { "" });
                    out.push_str(name);
                }
                out.push_str("]\n");
            }
            Role::Slot { class, table, slot } => {
                let Some(s) = classes.slot(class, table, slot) else { continue };
                let t = &classes.tables(class)[table as usize];
                if s.kind == MethodKind::Thunk {
                    if lines == HEADER_ROLES {
                        more += 1;
                        continue;
                    }
                    lines += 1;
                    out.push_str(" * class: thunk in slot ");
                    let _ = write!(out, "{slot} of the table of ");
                    comment(out, &classes.class(class).name);
                    let _ = write!(
                        out,
                        " for its subobject at +{:#x}: adds {:#x} to this, then ",
                        t.offset, s.adjust
                    );
                    function_display(out, session, s.target);
                    out.push('\n');
                    continue;
                }
                if s.folded {
                    folded.push((class, slot));
                    continue;
                }
                let Some(owner) = s.owner else { continue };
                // The owner's own position: its table at this offset when it is the class.
                let key = (owner, if owner == class { t.offset } else { 0 }, slot);
                if described.contains(&key) {
                    continue;
                }
                described.push(key);
                if lines == HEADER_ROLES {
                    more += 1;
                    continue;
                }
                lines += 1;
                out.push_str(" * class: ");
                comment(out, &classes.class(owner).name);
                let _ = write!(out, " (slot {slot}");
                if key.1 != 0 {
                    let _ = write!(out, " of its table at +{:#x}", key.1);
                }
                let owner_slot = classes
                    .table(owner, key.1)
                    .and_then(|ot| classes.slots(ot).get(slot as usize))
                    .copied()
                    .unwrap_or(*s);
                // A destructor slot is said by the destructor line.
                if matches!(owner_slot.kind, MethodKind::Destructor | MethodKind::DeletingDestructor)
                    && classes.roles(entry.0).any(|r| matches!(r, Role::Structor(_)))
                {
                    lines -= 1;
                    continue;
                }
                match owner_slot.kind {
                    MethodKind::Introduced => out.push_str(", introduced"),
                    MethodKind::Override => {
                        out.push_str(", overrides ");
                        overridden(out, session, classes, owner, key.1, slot);
                    }
                    MethodKind::Destructor => out.push_str(", destructor"),
                    MethodKind::DeletingDestructor => out.push_str(", deleting destructor"),
                    _ => {}
                }
                let inheritors = inheritors(classes, entry.0, owner);
                if inheritors > 0 {
                    let _ = write!(
                        out,
                        "; also inherited by {inheritors} class{}",
                        if inheritors == 1 { "" } else { "es" }
                    );
                }
                out.push(')');
                out.push_str(mark(owner_slot.status.max(s.status)));
                out.push('\n');
            }
        }
    }
    if !folded.is_empty() {
        folded.sort_unstable();
        folded.dedup();
        out.push_str(
            " * class: one body in the slots of unrelated classes (identical code; owner ambiguous):",
        );
        for (i, &(c, slot)) in folded.iter().take(8).enumerate() {
            out.push_str(if i > 0 { ", " } else { " " });
            comment(out, &classes.class(c).name);
            let _ = write!(out, " slot {slot}");
        }
        if folded.len() > 8 {
            let _ = write!(out, ", … ({} in all)", folded.len());
        }
        out.push('\n');
    }
    if more > 0 {
        let _ = writeln!(out, " * class: ({more} more roles)");
    }
}

/// The classes that hold function `f` in a slot it inherits from `owner`.
fn inheritors(classes: &ClassIndex, f: u64, owner: ClassId) -> usize {
    let mut n: Vec<ClassId> = classes
        .roles(f)
        .filter_map(|r| match r {
            Role::Slot { class, table, slot } => {
                let s = classes.slot(class, table, slot)?;
                (class != owner && s.owner == Some(owner) && s.kind == MethodKind::Inherited).then_some(class)
            }
            _ => None,
        })
        .collect();
    n.sort_unstable();
    n.dedup();
    n.len()
}

/// What an override replaces: the function in the same slot of the nearest base that has it.
fn overridden(
    out: &mut String,
    session: &Session,
    classes: &ClassIndex,
    owner: ClassId,
    offset: i64,
    slot: u32,
) {
    let mut at = owner;
    for _ in 0..64 {
        let Some(b) = classes
            .bases(at)
            .iter()
            .find(|b| !b.is_virtual && b.offset == Some(if at == owner { offset } else { 0 }))
        else {
            break;
        };
        if let Some(t) = classes.primary(b.class)
            && let Some(s) = classes.slots(t).get(slot as usize)
        {
            if s.kind == MethodKind::Pure {
                out.push_str("pure ");
                comment(out, &classes.class(b.class).name);
                let _ = write!(out, "::vf{slot}");
            } else {
                function_display(out, session, s.function);
            }
            return;
        }
        at = b.class;
    }
    out.push_str("a base's slot");
}

// ---- files -------------------------------------------------------------------------------------

/// `,`-joined, at most [`LIST`] then `(+N)`.
fn joined<T>(out: &mut String, items: &[T], mut each: impl FnMut(&mut String, &T)) {
    if items.is_empty() {
        out.push('-');
        return;
    }
    for (i, item) in items.iter().take(LIST).enumerate() {
        if i > 0 {
            out.push(',');
        }
        each(out, item);
    }
    if items.len() > LIST {
        let _ = write!(out, ",(+{})", items.len() - LIST);
    }
}

fn tsv_text(out: &mut String, text: &str) {
    out.extend(text.chars().map(|c| if matches!(c, '\t' | '\n' | '\r') { ' ' } else { c }));
}

fn c_name(out: &mut String, session: &Session, va: u64) {
    let names = session.names();
    match session.program().function_at(Va(va)) {
        Some(id) => match names.function_name(id).forms {
            Some(f) => out.push_str(f.ident),
            None => {
                let _ = write!(out, "{}", names.function(id));
            }
        },
        None => {
            let _ = write!(out, "{}", Va(va));
        }
    }
}

/// One `classes.tsv` row (see `docs/reference/CLI.md`).
fn class_row(row: &mut String, session: &Session, classes: &ClassIndex, id: ClassId) {
    let c = classes.class(id);
    let _ = write!(row, "{}\t", id.0);
    tsv_text(row, &c.name);
    let _ = write!(row, "\t{}\t{}\t", c.name_source.name(), c.hierarchy.name());
    joined(row, classes.bases(id), |row, b| {
        if b.is_virtual {
            row.push_str("virtual ");
        }
        let _ = write!(row, "{}", b.class.0);
        match b.offset {
            Some(o) => {
                let _ = write!(row, "@{o:#x}");
            }
            None => row.push_str("@?"),
        }
        if b.status == Status::Likely {
            row.push_str("(likely:");
            for (i, e) in b.evidence.names().enumerate() {
                row.push_str(if i > 0 { "+" } else { "" });
                row.push_str(e);
            }
            row.push(')');
        }
    });
    row.push('\t');
    joined(row, classes.tables(id), |row, t| {
        let _ = write!(row, "{}@{:#x}", Va(t.address), t.offset);
    });
    let _ = write!(row, "\t{}\t", classes.primary(id).map_or(0, |t| t.len));
    match c.size {
        Some(size) => {
            let _ = write!(row, "{size}");
        }
        None => row.push('-'),
    }
    row.push('\t');
    let structors = classes.structors(id);
    let ctors: Vec<u64> =
        structors.iter().filter(|s| s.kind == StructorKind::Constructor).map(|s| s.function).collect();
    let dtors: Vec<u64> =
        structors.iter().filter(|s| s.kind != StructorKind::Constructor).map(|s| s.function).collect();
    joined(row, &ctors, |row, &f| c_name(row, session, f));
    row.push('\t');
    joined(row, &dtors, |row, &f| c_name(row, session, f));
    let _ = write!(row, "\t{}\t", if c.is_abstract { "yes" } else { "no" });
    if c.raw.is_empty() {
        row.push('-');
    } else {
        tsv_text(row, &c.raw);
    }
    row.push('\t');
    tsv_text(row, &c.ident);
    row.push('\n');
}

pub(crate) const CLASSES_HEADER: &str = "id\tname\tname_source\thierarchy\tbases\ttables\tslots\tsize\tconstructors\tdestructors\tabstract\traw\tc_name\n";

/// `classes.tsv`: one line per class, by id.
pub fn write_classes(out: &mut dyn Write, session: &Session) -> io::Result<()> {
    let classes = session.class_index();
    out.write_all(CLASSES_HEADER.as_bytes())?;
    let mut row = String::new();
    for id in classes.ids() {
        row.clear();
        class_row(&mut row, session, classes, id);
        out.write_all(row.as_bytes())?;
    }
    Ok(())
}

/// `methods.tsv`: one line per slot of every class table, by class, table, slot.
pub fn write_methods(out: &mut dyn Write, session: &Session) -> io::Result<()> {
    let classes = session.class_index();
    writeln!(
        out,
        "class_id\tclass\ttable\toffset\tslot\tfunction\tname\towner\tkind\tstatus\tfolded\ttarget"
    )?;
    let mut row = String::new();
    for id in classes.ids() {
        for t in classes.tables(id) {
            for (s, slot) in classes.slots(t).iter().enumerate() {
                row.clear();
                let _ = write!(row, "{}\t", id.0);
                tsv_text(&mut row, &classes.class(id).name);
                let _ = write!(row, "\t{}\t{:#x}\t{s}\t", Va(t.address), t.offset);
                if slot.function == 0 {
                    row.push_str("-\t-");
                } else {
                    let _ = write!(row, "{}\t", Va(slot.function));
                    c_name(&mut row, session, slot.function);
                }
                row.push('\t');
                match slot.owner {
                    Some(o) => {
                        let _ = write!(row, "{}", o.0);
                    }
                    None => row.push('-'),
                }
                let _ = write!(row, "\t{}", slot.kind.name());
                if slot.kind == MethodKind::Thunk {
                    let _ = write!(row, "{:+#x}", slot.adjust);
                }
                let _ = write!(row, "\t{}\t{}\t", slot.status.name(), if slot.folded { "yes" } else { "no" });
                if slot.kind == MethodKind::Thunk {
                    c_name(&mut row, session, slot.target);
                } else {
                    row.push('-');
                }
                row.push('\n');
                out.write_all(row.as_bytes())?;
            }
        }
    }
    Ok(())
}

// ---- reports -------------------------------------------------------------------------------

/// The classes whose name (demangled, identifier or raw) contains `filter`, ignoring ASCII
/// case, by id.
pub fn matching(session: &Session, filter: Option<&str>) -> Vec<ClassId> {
    let classes = session.class_index();
    let filter = filter.map(str::to_ascii_lowercase);
    classes
        .ids()
        .filter(|&id| {
            let c = classes.class(id);
            filter.as_deref().is_none_or(|f| {
                c.name.to_ascii_lowercase().contains(f)
                    || c.ident.to_ascii_lowercase().contains(f)
                    || c.raw.to_ascii_lowercase().contains(f)
            })
        })
        .collect()
}

/// `fast-decomp classes`: the rows of `classes.tsv` for `ids`, or with `tree`, the hierarchy as
/// an indented tree (each class under its first base; a class with several bases lists the
/// others), slot counts and sizes. With a filter, the tree shows the matching classes' bases up
/// to the roots and their derived classes.
pub fn write_class_list(
    out: &mut dyn Write,
    session: &Session,
    ids: &[ClassId],
    tree: bool,
) -> io::Result<()> {
    let classes = session.class_index();
    if !tree {
        out.write_all(CLASSES_HEADER.as_bytes())?;
        let mut row = String::new();
        for &id in ids {
            row.clear();
            class_row(&mut row, session, classes, id);
            out.write_all(row.as_bytes())?;
        }
        return Ok(());
    }
    let n = classes.classes().len();
    // The classes shown: the selected ones, their ancestors and their descendants.
    let mut shown = vec![ids.len() == n; n];
    if ids.len() != n {
        for &id in ids {
            for c in classes.subtree(id) {
                shown[c.index()] = true;
            }
            let mut up = vec![id];
            while let Some(c) = up.pop() {
                for b in classes.bases(c) {
                    if !shown[b.class.index()] {
                        shown[b.class.index()] = true;
                        up.push(b.class);
                    }
                }
                shown[c.index()] = true;
            }
        }
    }
    let mut line = String::new();
    let mut printed = vec![false; n];
    for root in classes.ids() {
        if !shown[root.index()] || !classes.bases(root).iter().all(|b| !shown[b.class.index()]) {
            continue;
        }
        // Depth first, children by id; a class is printed under its first shown base.
        let mut stack: Vec<(ClassId, usize)> = vec![(root, 0)];
        while let Some((c, depth)) = stack.pop() {
            if printed[c.index()] {
                continue;
            }
            printed[c.index()] = true;
            line.clear();
            for _ in 0..depth {
                line.push_str("  ");
            }
            let class = classes.class(c);
            line.push_str(&class.name);
            let _ = write!(line, " [{} slots", classes.primary(c).map_or(0, |t| t.len));
            if let Some(size) = class.size {
                let _ = write!(line, ", {size} bytes");
            }
            if class.hierarchy == Hierarchy::Likely {
                line.push_str(", bases likely");
            }
            if class.is_abstract {
                line.push_str(", abstract");
            }
            line.push(']');
            let others: Vec<String> = classes
                .bases(c)
                .iter()
                .skip(1)
                .map(|b| {
                    format!("{}{}", if b.is_virtual { "virtual " } else { "" }, classes.class(b.class).name)
                })
                .collect();
            if !others.is_empty() {
                let _ = write!(line, " (also derives from {})", others.join(", "));
            }
            line.push('\n');
            out.write_all(line.as_bytes())?;
            let mut kids: Vec<ClassId> = classes
                .derived(c)
                .iter()
                .copied()
                .filter(|&d| {
                    shown[d.index()]
                        && classes.bases(d).iter().find(|b| shown[b.class.index()]).map(|b| b.class)
                            == Some(c)
                })
                .collect();
            kids.reverse();
            stack.extend(kids.into_iter().map(|d| (d, depth + 1)));
        }
    }
    Ok(())
}

/// `fast-decomp class`: one class: its identity, bases, derived classes, vtables, every slot
/// with its function and owner, constructor and destructor candidates, and the functions that
/// refer to its vtables.
pub fn write_class_page(out: &mut dyn Write, session: &Session, id: ClassId) -> io::Result<()> {
    let classes = session.class_index();
    let c = classes.class(id);
    let mut s = String::new();
    let _ = write!(s, "class {} (id {}; name from {}", c.name, id.0, c.name_source.name());
    if !c.raw.is_empty() {
        let _ = write!(s, ": {}", c.raw);
    }
    let _ = write!(s, "; C name {}", c.ident);
    if c.type_info != 0 {
        let _ = write!(s, "; RTTI at {}", Va(c.type_info));
    }
    s.push_str(")\n");
    let _ = writeln!(
        s,
        "hierarchy {}; size {}; {}",
        c.hierarchy.name(),
        c.size.map_or("unknown".to_string(), |n| format!("{n} bytes [likely]")),
        if c.is_abstract { "abstract (a slot is pure)" } else { "not abstract" }
    );
    s.push_str("bases:\n");
    if classes.bases(id).is_empty() {
        s.push_str("  (none known)\n");
    }
    for b in classes.bases(id) {
        let _ = write!(s, "  {}{}", if b.is_virtual { "virtual " } else { "" }, classes.class(b.class).name);
        match b.offset {
            Some(o) => {
                let _ = write!(s, " at +{o:#x}");
            }
            None => s.push_str(" at a run-time offset"),
        }
        let _ = write!(s, " [{}", b.status.name());
        for e in b.evidence.names() {
            let _ = write!(s, ", {e}");
        }
        s.push_str("]\n");
    }
    let derived = classes.derived(id);
    let _ = write!(s, "derived classes ({}):", derived.len());
    for (i, &d) in derived.iter().take(64).enumerate() {
        s.push_str(if i > 0 { ", " } else { " " });
        s.push_str(&classes.class(d).name);
    }
    if derived.len() > 64 {
        let _ = write!(s, ", … ({} more)", derived.len() - 64);
    }
    s.push('\n');
    for t in classes.tables(id) {
        let _ =
            writeln!(s, "vtable {} for the subobject at +{:#x}: {} slots", Va(t.address), t.offset, t.len);
        s.push_str("  slot\tfunction\tname\towner\tkind\n");
        for (k, slot) in classes.slots(t).iter().enumerate() {
            let _ = write!(s, "  {k}\t");
            if slot.function == 0 {
                s.push_str("-\t(pure virtual)");
            } else {
                let _ = write!(s, "{}\t", Va(slot.function));
                function_display(&mut s, session, slot.function);
            }
            s.push('\t');
            match slot.owner {
                Some(o) => s.push_str(&classes.class(o).name),
                None => s.push('-'),
            }
            let _ = write!(s, "\t{}", slot.kind.name());
            if slot.kind == MethodKind::Thunk {
                let _ = write!(s, " {:+#x} to ", slot.adjust);
                function_display(&mut s, session, slot.target);
            }
            if slot.folded {
                s.push_str(" (folded: one body in unrelated classes)");
            }
            if slot.status == Status::Likely {
                s.push_str(" [likely]");
            }
            s.push('\n');
        }
        let refs: Vec<u64> = classes.references(t).collect();
        if !refs.is_empty() {
            s.push_str("  referenced by: ");
            for (i, &f) in refs.iter().take(LIST).enumerate() {
                s.push_str(if i > 0 { ", " } else { "" });
                c_name(&mut s, session, f);
            }
            if refs.len() > LIST {
                let _ = write!(s, " (+{})", refs.len() - LIST);
            }
            s.push('\n');
        }
    }
    let structors = classes.structors(id);
    if !structors.is_empty() {
        s.push_str("constructors and destructors (likely):\n");
        for st in structors {
            let _ = write!(s, "  {}\t{}\t", st.kind.name(), Va(st.function));
            c_name(&mut s, session, st.function);
            s.push_str("\t[");
            for (i, e) in st.evidence.names().enumerate() {
                s.push_str(if i > 0 { ", " } else { "" });
                s.push_str(e);
            }
            s.push_str("]\n");
        }
    }
    out.write_all(s.as_bytes())
}

/// The class counters of a session's model, for the statistics.
pub(crate) fn counts(session: &Session) -> crate::stats::ClassCounts {
    let classes = session.class_index();
    let s = classes.stats();
    let names = session.names();
    let derived = session
        .program()
        .functions()
        .filter(|f| names.function_name(f.id()).source == Some(crate::NameSource::Vtable))
        .count();
    crate::stats::ClassCounts {
        classes: s.classes,
        with_rtti: s.with_rtti,
        rtti_only: s.rtti_only,
        tables: s.tables,
        edges_rtti: s.edges_rtti,
        edges_likely: s.edges_likely,
        methods: s.methods,
        folded: s.folded_slots,
        constructors: s.constructors,
        destructors: s.destructors,
        sizes: s.sizes,
        derived_names: derived as u64,
    }
}
