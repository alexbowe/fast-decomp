//! C declarations of the recovered structures (TYPES.md section 4): one function's views before
//! its text, and the whole program's merged structures (`types.h`).
//!
//! A declaration makes every field byte-exact, which is what lets the emitter print
//! `p->f0x8_64` for `*(uint64_t *)((char *)p + 8)`: the structure is packed (no padding the
//! compiler chooses), gaps are explicit byte arrays, fields that overlap go into different
//! members of an anonymous union of packed structures (each padded from offset 0), and a static
//! assertion checks the size. Every field has the unsigned integer type of its width, the type
//! the emitter reads and writes it as; what else is known (a pointer to another structure, a
//! float) is a comment.

use std::fmt::Write;

use fd_analysis::types::unify::TypeTable;
use fd_analysis::types::{Kind, Records, Tag, Types, field_name};

use fd_classes::{ClassId, ClassIndex};

use crate::classdecl::ClassLayoutStats;
use crate::classtypes::ClassTypes;
use crate::facts::struct_name;

/// One field to declare.
#[derive(Clone, Copy, Debug)]
struct DeclField {
    offset: u32,
    bits: u16,
    name: Option<&'static str>,
    kind: Kind,
    /// The structure it points to (printed as a comment).
    pointee: Option<Tag>,
    /// The library record's name for the member at this place, when the field keeps another
    /// name (printed as a comment).
    library: Option<&'static str>,
    /// Some function reads or writes it as a float: a float member over the same bytes.
    float: bool,
}

/// Reused buffers of the declarations (one per worker): no allocation in steady state.
#[derive(Default)]
pub(crate) struct DeclScratch {
    fields: Vec<DeclField>,
    /// Per field: its lane; per lane: where its last field ends.
    lane_of: Vec<u32>,
    ends: Vec<u32>,
}

/// Fields a class's one-line reminder lists, at most.
const REMINDER_FIELDS: usize = 16;

/// The declarations of the structures `types` (one function's views) uses. A C++ class's layout
/// is declared once, in `types.h` (CLASSES.md part 2): here a one-line reminder of the fields
/// this function uses.
pub(crate) fn write_views(
    out: &mut String,
    types: &Types,
    records: &Records,
    classes: Option<&ClassTypes>,
    user: Option<(&crate::project::Bound, &[Option<fd_project::ctype::RecordId>])>,
    s: &mut DeclScratch,
) {
    let mut reminded: Vec<fd_project::ctype::RecordId> = Vec::new();
    for (i, view) in types.views.iter().enumerate() {
        // Several classes may print one tag (adopted from one callee): one declaration, with
        // the fields of all of them.
        if types.views[..i].iter().any(|v| v.tag == view.tag) {
            continue;
        }
        // A project's structure is declared in `types.h`: a reminder of the members used here.
        if let Some((bound, views)) = user
            && let Some(Some(r)) = views.get(i)
            && view.tag.class_id().is_none()
        {
            if reminded.contains(r) {
                continue;
            }
            reminded.push(*r);
            let store = bound.store();
            let leaves = fd_project::ctype::layout::leaves(store, *r);
            let mut used: Vec<String> = Vec::new();
            for (k, same) in types.views.iter().enumerate().filter(|(k, _)| views.get(*k) == Some(&Some(*r)))
            {
                let _ = same;
                for f in types.view_fields(&types.views[k]) {
                    let name = leaves
                        .iter()
                        .find(|l| l.offset == u64::from(f.offset) && l.bits == f.bits)
                        .map(|l| l.path.clone());
                    if let Some(name) = name
                        && !used.contains(&name)
                    {
                        used.push(name);
                    }
                }
            }
            out.push_str("struct ");
            out.push_str(&fd_project::ctype::ident_of(&store.record(*r).name));
            out.push_str("; /* the project's type (declared in types.h)");
            for (k, name) in used.iter().take(REMINDER_FIELDS).enumerate() {
                out.push_str(if k == 0 { "; members used here: " } else { ", " });
                out.push_str(name);
            }
            if used.len() > REMINDER_FIELDS {
                let _ = write!(out, ", … ({} in all)", used.len());
            }
            out.push_str(" */\n\n");
            continue;
        }
        if let (Some(class), Some(names)) = (view.tag.class_id(), classes) {
            s.fields.clear();
            for same in types.views[i..].iter().filter(|v| v.tag == view.tag) {
                let shown =
                    |f: &&fd_analysis::types::Field| !names.overlaps_vptr(ClassId(class), f.offset, f.bits);
                s.fields.extend(types.view_fields(same).iter().filter(shown).map(|f| DeclField {
                    offset: f.offset,
                    bits: f.bits,
                    name: f.name,
                    kind: f.kind,
                    pointee: None,
                    library: None,
                    float: false,
                }));
            }
            s.fields.sort_unstable_by_key(|f| (f.offset, f.bits));
            s.fields.dedup_by_key(|f| (f.offset, f.bits));
            out.push_str("struct ");
            out.push_str(names.tag(ClassId(class)));
            out.push_str("; /* likely: a class, its layout is in types.h");
            for (k, f) in s.fields.iter().take(REMINDER_FIELDS).enumerate() {
                out.push_str(if k == 0 { "; fields used here: " } else { ", " });
                match names.user_field(ClassId(class), f.offset, f.bits) {
                    Some((name, float)) => out.push_str(float.unwrap_or(name)),
                    None => field_name(out, f.offset, f.bits),
                }
            }
            if s.fields.len() > REMINDER_FIELDS {
                let _ = write!(out, ", … ({} in all)", s.fields.len());
            }
            out.push_str(" */\n\n");
            continue;
        }
        s.fields.clear();
        let mut size = 0;
        for same in types.views[i..].iter().filter(|v| v.tag == view.tag) {
            size = size.max(same.size);
            for f in types.view_fields(same) {
                let pointee = f.pointee.and_then(|p| types.views.get(p as usize)).map(|v| v.tag);
                s.fields.push(DeclField {
                    offset: f.offset,
                    bits: f.bits,
                    name: f.name,
                    kind: f.kind,
                    pointee,
                    library: None,
                    float: f.kind == Kind::Float,
                });
            }
        }
        if let Some(rec_id) = view.tag.record()
            && types.frame_records.iter().any(|&(_, r)| r == rec_id)
            && let Some(rec) = records.get(rec_id)
        {
            size = size.max(rec.size);
            add_library_fields(&mut s.fields, records, rec);
        }
        s.fields.sort_unstable_by_key(|f| (f.offset, f.bits));
        s.fields.dedup_by_key(|f| (f.offset, f.bits));
        // A structure the function only passes on (its tag comes from a callee): its fields are
        // where it is accessed, so here it is declared, not defined.
        if s.fields.is_empty() && size == 0 {
            out.push_str("struct ");
            struct_name(out, view.tag, library_name(records, view.tag));
            out.push_str("; /* likely: accessed elsewhere (types.h) */\n\n");
            continue;
        }
        write_struct(out, view.tag, records, s, size, "likely: the fields this function accesses");
    }
    // Emit definitions for library records used only as typed stack frame structures.
    let mut emitted_frame: Vec<u32> = Vec::new();
    for &(_, rec_id) in &types.frame_records {
        if emitted_frame.contains(&rec_id) || types.views.iter().any(|v| v.tag == Tag::library(rec_id)) {
            continue;
        }
        let Some(rec) = records.get(rec_id) else { continue };
        if rec.size == 0 {
            continue;
        }
        s.fields.clear();
        add_library_fields(&mut s.fields, records, rec);
        if s.fields.is_empty() {
            continue;
        }
        s.fields.sort_unstable_by_key(|f| (f.offset, f.bits));
        s.fields.dedup_by_key(|f| (f.offset, f.bits));
        emitted_frame.push(rec_id);
        write_struct(out, Tag::library(rec_id), records, s, rec.size, "likely: library type");
    }
}

/// Appends every valid scalar field of library record `rec` not already present in `fields`.
fn add_library_fields(fields: &mut Vec<DeclField>, records: &Records, rec: &fd_analysis::types::Record) {
    for f in records.fields(rec) {
        if !matches!(f.bits, 8 | 16 | 32 | 64 | 128)
            || f.offset.checked_add(u32::from(f.bits / 8)).is_none_or(|e| e > rec.size)
            || !crate::cnames::usable(f.name)
        {
            continue;
        }
        if fields.iter().any(|e| (e.offset == f.offset && e.bits == f.bits) || e.name == Some(f.name)) {
            continue;
        }
        fields.push(DeclField {
            offset: f.offset,
            bits: f.bits,
            name: Some(f.name),
            kind: Kind::Unknown,
            pointee: None,
            library: None,
            float: false,
        });
    }
}

/// `types.h`: the class layouts (CLASSES.md part 2), then every other merged structure, the
/// other tags of a component as aliases.
pub(crate) fn write_table(
    out: &mut String,
    table: &TypeTable,
    records: &Records,
    classes: Option<(&ClassIndex, &ClassTypes)>,
    flow_fields: &[((u32, u32), ClassId)],
) -> ClassLayoutStats {
    let s = &table.stats;
    let _ = writeln!(
        out,
        "/* Structures recovered from memory accesses (likely): {} structures from {} tags in {} function views. */",
        s.structs, s.tags, s.views
    );
    out.push('\n');
    let class_stats = match classes {
        Some((index, types)) => {
            crate::classdecl::write_classes(out, table, index, types, records, flow_fields)
        }
        None => ClassLayoutStats::default(),
    };
    let name_of = |tag: Tag| -> Option<&str> {
        library_name(records, tag).or_else(|| Some(classes?.1.tag(ClassId(tag.class_id()?))))
    };
    let mut scratch = DeclScratch::default();
    // Structures of identical layout (different components the merge kept apart): the first one
    // is declared, the others name it. By the hash of the body, then its bytes.
    let mut layouts: std::collections::HashMap<u64, Vec<(Tag, usize, usize, u32)>> = Default::default();
    for st in &table.structs {
        if st.tag.class_id().is_some() && classes.is_some() {
            // Declared with the classes; its other tags name it.
            for &alias in table.struct_aliases(st) {
                out.push_str("#define ");
                struct_name(out, alias, name_of(alias));
                out.push(' ');
                struct_name(out, st.tag, name_of(st.tag));
                out.push('\n');
            }
            continue;
        }
        scratch.fields.clear();
        for f in table.struct_fields(st) {
            let pointee = f.pointee.and_then(|p| table.structs.get(p as usize)).map(|p| p.tag);
            // A library record's member at that place, named in a comment (the field keeps the
            // name every function's text uses).
            let record = st.tag.record().and_then(|r| records.get(r));
            let library = record.and_then(|r| {
                records.fields(r).iter().find(|m| m.offset == f.offset && m.bits == f.bits).map(|m| m.name)
            });
            let library = library.filter(|_| f.name.is_none());
            scratch.fields.push(DeclField {
                offset: f.offset,
                bits: f.bits,
                name: f.name,
                kind: f.kind,
                pointee,
                library,
                float: f.float,
            });
        }
        let size = st.tag.record().and_then(|r| records.get(r)).map_or(0, |r| r.size);
        let note = if table.struct_aliases(st).is_empty() {
            "likely".to_string()
        } else {
            format!("likely; also {} other tags", table.struct_aliases(st).len())
        };
        let start = out.len();
        let (body, extent) = write_struct(out, st.tag, records, &mut scratch, size, &note);
        if st.tag.record().is_none() {
            let hash = hash_of(&out[body.clone()]) ^ u64::from(extent);
            let same = layouts.get(&hash).and_then(|seen| {
                seen.iter()
                    .find(|&&(_, at, len, size)| {
                        size == extent && out.get(at..at + len) == out.get(body.clone())
                    })
                    .map(|s| s.0)
            });
            match same {
                Some(first) => {
                    out.truncate(start);
                    out.push_str("#define ");
                    struct_name(out, st.tag, None);
                    out.push(' ');
                    struct_name(out, first, None);
                    out.push_str(" /* same layout */\n");
                }
                None => layouts.entry(hash).or_default().push((st.tag, body.start, body.len(), extent)),
            }
        }
        for &alias in table.struct_aliases(st) {
            out.push_str("#define ");
            struct_name(out, alias, name_of(alias));
            out.push(' ');
            struct_name(out, st.tag, name_of(st.tag));
            out.push('\n');
        }
        if !table.struct_aliases(st).is_empty() {
            out.push('\n');
        }
    }
    class_stats
}

fn library_name(records: &Records, tag: Tag) -> Option<&str> {
    tag.record().and_then(|r| records.get(r)).map(|r| r.name)
}

fn hash_of(text: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    text.hash(&mut hasher);
    hasher.finish()
}

/// One structure: packed, padded, overlapping fields in union lanes, size asserted. Returns the
/// range of `out` that holds the members, and the size: what makes the layout.
fn write_struct(
    out: &mut String,
    tag: Tag,
    records: &Records,
    s: &mut DeclScratch,
    size: u32,
    note: &str,
) -> (std::ops::Range<usize>, u32) {
    // Lanes: first fit of the fields (sorted by offset) into non-overlapping sequences.
    s.lane_of.clear();
    s.ends.clear();
    for f in &s.fields {
        let end = f.offset + u32::from(f.bits / 8);
        match s.ends.iter().position(|&e| e <= f.offset) {
            Some(lane) => {
                s.lane_of.push(lane as u32);
                s.ends[lane] = end;
            }
            None => {
                s.lane_of.push(s.ends.len() as u32);
                s.ends.push(end);
            }
        }
    }
    let extent = s.ends.iter().copied().max().unwrap_or(0).max(size);
    out.push_str("struct ");
    struct_name(out, tag, library_name(records, tag));
    let _ = writeln!(out, " {{ /* {note} */");
    let body = out.len();
    if s.ends.len() <= 1 {
        write_lane(out, s, 0, extent, 1, records);
    } else {
        out.push_str("    union {\n");
        for lane in 0..s.ends.len() {
            out.push_str("        struct __attribute__((packed)) {\n");
            let end = if lane == 0 { extent } else { s.ends[lane] };
            write_lane(out, s, lane as u32, end, 3, records);
            out.push_str("        };\n");
        }
        out.push_str("    };\n");
    }
    let members = body..out.len();
    out.push_str("} __attribute__((packed));\n_Static_assert(sizeof(struct ");
    struct_name(out, tag, library_name(records, tag));
    let _ = writeln!(out, ") == {extent}, \"\");\n");
    (members, extent)
}

/// The fields of one lane at their offsets, gaps as byte arrays, up to `end`.
fn write_lane(out: &mut String, s: &DeclScratch, lane: u32, end: u32, indent: usize, records: &Records) {
    let pad = |out: &mut String, at: u32, len: u32| {
        if len > 0 {
            push_indent(out, indent);
            out.push_str("uint8_t _pad");
            if lane != 0 {
                let _ = write!(out, "{lane}");
            }
            let _ = writeln!(out, "_0x{at:x}[{len}];");
        }
    };
    let mut at = 0u32;
    for (f, _) in s.fields.iter().zip(&s.lane_of).filter(|&(_, &l)| l == lane) {
        pad(out, at, f.offset - at);
        push_indent(out, indent);
        let ty = match f.bits {
            8 => "uint8_t",
            16 => "uint16_t",
            32 => "uint32_t",
            128 => "uint128_t",
            _ => "uint64_t",
        };
        // A float field: the integer member and the float member share the bytes.
        let float = f.float && f.name.is_none() && matches!(f.bits, 32 | 64);
        if float {
            out.push_str("union { ");
        }
        out.push_str(ty);
        out.push(' ');
        match f.name {
            Some(name) => out.push_str(name),
            None => field_name(out, f.offset, f.bits),
        }
        out.push(';');
        if float {
            let _ = write!(
                out,
                " {} f0x{:x}_f{}; }};",
                if f.bits == 32 { "float" } else { "double" },
                f.offset,
                f.bits
            );
        }
        if let Some(p) = f.pointee {
            out.push_str(" /* struct ");
            struct_name(out, p, library_name(records, p));
            out.push_str(" * */");
        } else if f.kind == Kind::Float && !float {
            out.push_str(if f.bits == 32 { " /* float */" } else { " /* double */" });
        } else if f.kind == Kind::Ptr {
            out.push_str(" /* pointer */");
        }
        if let Some(name) = f.library {
            out.push_str(" /* ");
            out.push_str(name);
            out.push_str(" */");
        }
        out.push('\n');
        at = f.offset + u32::from(f.bits / 8);
    }
    pad(out, at, end.saturating_sub(at));
}

fn push_indent(out: &mut String, levels: usize) {
    for _ in 0..levels {
        out.push_str("    ");
    }
}
