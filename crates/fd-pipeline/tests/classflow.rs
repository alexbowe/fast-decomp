//! The whole-program class flow (CLASSES.md part 2, "The class flow") on
//! `classflow_fixture.cpp` built with the host `c++` (`-O2 -g`, with and without RTTI): the
//! classes the text gives parameters, results and pointer fields against the types the DWARF
//! declares, the receivers of virtual calls that print through their class, no class where
//! unrelated classes meet, and the same output for any thread count. Skipped with a notice
//! without `c++`/`gcc`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use fd_pipeline::fd_classes::{ClassId, ClassIndex};
use fd_pipeline::{MemorySink, Options, RunOptions, Selector, Session};

const FLAGS: &[&str] = &["-O2", "-g", "-fno-devirtualize", "-fno-devirtualize-speculatively"];

fn tools() -> bool {
    fd_testkit::cc::cxx_available()
        && Command::new("gcc").arg("--version").output().is_ok_and(|o| o.status.success())
}

fn fixture(rtti: bool) -> PathBuf {
    let mut flags = FLAGS.to_vec();
    if !rtti {
        flags.push("-fno-rtti");
    }
    fd_testkit::cc::compile_cxx(include_str!("classflow_fixture.cpp"), &flags).expect("compile the fixture")
}

fn run(path: &Path, jobs: usize) -> (Session, MemorySink) {
    let session = fd_pipeline::open(path, &Options { jobs, ..Options::default() }).expect("open");
    let mut sink = MemorySink::like_single_file();
    session.run(&RunOptions::default(), &mut sink).expect("run");
    (session, sink)
}

fn text<'s>(session: &Session, sink: &'s MemorySink, name: &str) -> &'s str {
    let id = session.select(Selector::Name(name)).unwrap_or_else(|e| panic!("{name}: {e:?}"));
    sink.text(id).expect("a text")
}

/// The class a C type names when it is a pointer to a structure (`struct Rect*`, `Shape const*
/// const`, `struct Holder *`): its name.
fn pointee(ty: &str) -> Option<String> {
    let t = ty.replace("const", " ").replace("struct ", " ");
    let t = t.trim();
    let name = t.strip_suffix('*')?.trim();
    (!name.contains('*') && !name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_'))
        .then(|| name.to_string())
}

/// The printed signature of a text: its result type and its parameters' types.
fn signature(text: &str) -> Option<(String, Vec<String>)> {
    let lines: Vec<&str> = text.lines().collect();
    let at = lines.iter().position(|l| *l == "{")?;
    let sig = lines.get(at.checked_sub(1)?)?;
    let open = sig.find('(')?;
    let head = &sig[..open];
    let result = head.rsplit_once([' ', '*']).map_or("", |(r, _)| r);
    let result =
        if head.contains('*') { format!("{}*", result.trim_end_matches(' ')) } else { result.to_string() };
    let params = sig[open + 1..sig.rfind(')')?].trim();
    let params = if params.is_empty() || params == "void" {
        Vec::new()
    } else {
        params
            .split(", ")
            .map(|p| {
                p.rsplit_once([' ', '*']).map_or(p, |(t, _)| t).to_string()
                    + if p.contains('*') { "*" } else { "" }
            })
            .collect()
    };
    Some((result, params))
}

/// How the class the text gives a value compares with the declared one.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Verdict {
    /// The declared class.
    Equal,
    /// A class derived from it (what flows there is more derived than the declaration).
    Derived,
    /// One of its bases.
    Base,
    Unrelated,
    /// No class printed for a declared class pointer.
    Missing,
}

fn class_named(index: &ClassIndex, name: &str) -> Option<ClassId> {
    index.ids().find(|&c| &*index.class(c).name == name)
}

/// `d` is `b` or derives from it (by the DWARF's inheritance entries: the source's hierarchy,
/// whatever the class model inferred).
fn derives(dwarf: &Dwarf, d: &str, b: &str, depth: usize) -> bool {
    d == b || depth < 32 && dwarf.bases.get(d).into_iter().flatten().any(|x| derives(dwarf, x, b, depth + 1))
}

/// The verdict on the class the text prints (`ours`: a structure's name, `None` when it prints
/// no pointer to a structure) for a value declared a pointer to `declared`.
fn verdict(index: &ClassIndex, dwarf: &Dwarf, declared: &str, ours: Option<&str>) -> Verdict {
    let Some(ours) = ours.filter(|o| class_named(index, o).is_some()) else { return Verdict::Missing };
    if ours == declared {
        Verdict::Equal
    } else if derives(dwarf, ours, declared, 0) {
        Verdict::Derived
    } else if derives(dwarf, declared, ours, 0) {
        Verdict::Base
    } else {
        Verdict::Unrelated
    }
}

/// Parameters and results: (function, what, declared class, verdict) for every parameter and
/// result the DWARF declares a pointer to a class of the model.
fn signatures(
    session: &Session,
    sink: &MemorySink,
    dwarf: &Dwarf,
) -> Vec<(String, String, String, Verdict, Option<String>)> {
    let index = session.class_index();
    let mut out = Vec::new();
    for f in session.functions() {
        let Some(debug) = session.debug_function(f.id) else { continue };
        let Some(text) = sink.text(f.id) else { continue };
        let Some((result, params)) = signature(text) else { continue };
        let name = f.name.to_string();
        let mut check = |what: String, declared: Option<String>, printed: &str| {
            let Some(declared) = declared.filter(|d| class_named(index, d).is_some()) else { return };
            let ours = pointee(printed);
            let v = verdict(index, dwarf, &declared, ours.as_deref());
            out.push((name.clone(), what, declared, v, ours));
        };
        check("result".into(), pointee(&debug.ret), &result);
        for (i, p) in debug.params.iter().flatten().enumerate() {
            if p.name == "this" {
                continue;
            }
            check(format!("parameter {}", p.name), pointee(&p.ty), params.get(i).map_or("", String::as_str));
        }
    }
    out.sort();
    out
}

/// The pointer fields `types.h` declares: (class, offset) → the class pointed to, for every
/// class of the layouts (a field of a base counts for every class of its chain).
fn pointer_fields(types: &str) -> BTreeMap<(String, u32), String> {
    // Per class: its base's macro and its own lanes.
    let mut base: BTreeMap<String, String> = BTreeMap::new();
    let mut own: BTreeMap<String, Vec<(u32, String)>> = BTreeMap::new();
    let mut current = None;
    for line in types.lines() {
        if let Some(rest) = line.strip_prefix("#define FD_FIELDS_") {
            let mut words = rest.split_whitespace();
            let class = words.next().unwrap_or("").to_string();
            if let Some(b) = words.next().and_then(|w| w.strip_prefix("FD_FIELDS_")) {
                base.insert(class.clone(), b.to_string());
            }
            own.entry(class.clone()).or_default();
            current = Some(class);
        } else if !line.starts_with("    ") {
            current = None;
        }
        if let (Some(class), Some(at)) = (&current, line.find("struct ")) {
            // `union { uint64_t f0x8_64; struct Shape *f0x8_p; };`
            let rest = &line[at + 7..];
            if let Some((target, member)) = rest.split_once(" *f0x")
                && let Some(offset) =
                    member.strip_suffix("_p; }; \\").or_else(|| member.strip_suffix("_p; };"))
                && let Ok(offset) = u32::from_str_radix(offset, 16)
            {
                own.entry(class.clone()).or_default().push((offset, target.to_string()));
            }
        }
    }
    let mut out = BTreeMap::new();
    for class in own.keys() {
        let mut at = Some(class.clone());
        for _ in 0..32 {
            let Some(c) = at else { break };
            for (offset, target) in own.get(&c).into_iter().flatten() {
                out.entry((class.clone(), *offset)).or_insert_with(|| target.clone());
            }
            at = base.get(&c).cloned();
        }
    }
    out
}

/// What the test reads from the DWARF: the members of the classes that are pointers to a
/// structure ((class, offset) → the structure's name), and each class's bases.
#[derive(Default)]
struct Dwarf {
    members: BTreeMap<(String, u32), String>,
    bases: BTreeMap<String, Vec<String>>,
}

fn read_dwarf(path: &Path) -> Dwarf {
    use gimli::{AttributeValue, EndianSlice, LittleEndian};
    let file = std::fs::read(path).expect("read the fixture");
    let sections = elf_sections(&file);
    let find = |name: &str| sections.iter().find(|(n, _)| n == name).map_or(&[][..], |s| s.1);
    let dwarf = gimli::Dwarf::load(|id| -> Result<_, gimli::Error> {
        Ok(EndianSlice::new(find(id.name()), LittleEndian))
    })
    .expect("DWARF");
    let mut out = Dwarf::default();
    let mut units = dwarf.units();
    while let Ok(Some(header)) = units.next() {
        let Ok(unit) = dwarf.unit(header) else { continue };
        let name_of = |e: &gimli::DebuggingInformationEntry<EndianSlice<LittleEndian>>| {
            e.attr_value(gimli::DW_AT_name)
                .and_then(|v| dwarf.attr_string(&unit, v).ok())
                .map(|s| s.to_string_lossy().into_owned())
        };
        // The structure a type offset names through pointers (one level), typedefs and
        // qualifiers.
        let pointer_to = |mut at: gimli::UnitOffset| -> Option<String> {
            let mut pointer = false;
            for _ in 0..8 {
                let e = unit.entry(at).ok()?;
                match e.tag() {
                    gimli::DW_TAG_pointer_type if !pointer => pointer = true,
                    gimli::DW_TAG_typedef | gimli::DW_TAG_const_type | gimli::DW_TAG_volatile_type => {}
                    gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type if pointer => return name_of(&e),
                    _ => return None,
                }
                at = match e.attr_value(gimli::DW_AT_type) {
                    Some(AttributeValue::UnitRef(r)) => r,
                    _ => return None,
                };
            }
            None
        };
        let mut entries = unit.entries();
        // (depth, the structure's name) of the entries enclosing the current one.
        let mut stack: Vec<(isize, Option<String>)> = Vec::new();
        while let Ok(Some(entry)) = entries.next_dfs() {
            let depth = entry.depth();
            while stack.last().is_some_and(|&(d, _)| d >= depth) {
                stack.pop();
            }
            let class = match entry.tag() {
                gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type => name_of(entry),
                _ => None,
            };
            if entry.tag() == gimli::DW_TAG_member
                && let Some((_, Some(owner))) = stack.last()
                && let Some(AttributeValue::Udata(offset)) =
                    entry.attr_value(gimli::DW_AT_data_member_location)
                && let Some(AttributeValue::UnitRef(ty)) = entry.attr_value(gimli::DW_AT_type)
                && let Some(target) = pointer_to(ty)
            {
                out.members.insert((owner.clone(), offset as u32), target);
            }
            if entry.tag() == gimli::DW_TAG_inheritance
                && let Some((_, Some(owner))) = stack.last()
                && let Some(AttributeValue::UnitRef(ty)) = entry.attr_value(gimli::DW_AT_type)
                && let Ok(base) = unit.entry(ty)
                && let Some(name) = name_of(&base)
            {
                out.bases.entry(owner.clone()).or_default().push(name);
            }
            stack.push((depth, class));
        }
    }
    out
}

/// The sections of an ELF64 little-endian file: (name, bytes).
fn elf_sections(file: &[u8]) -> Vec<(String, &[u8])> {
    let u16_at = |o: usize| u16::from_le_bytes([file[o], file[o + 1]]) as usize;
    let u32_at = |o: usize| u32::from_le_bytes(file[o..o + 4].try_into().unwrap()) as usize;
    let u64_at = |o: usize| u64::from_le_bytes(file[o..o + 8].try_into().unwrap()) as usize;
    let (shoff, shentsize, shnum, shstrndx) = (u64_at(0x28), u16_at(0x3a), u16_at(0x3c), u16_at(0x3e));
    let header = |i: usize| shoff + i * shentsize;
    let strtab = u64_at(header(shstrndx) + 0x18);
    (0..shnum)
        .map(|i| {
            let h = header(i);
            let name_at = strtab + u32_at(h);
            let end = file[name_at..].iter().position(|&b| b == 0).map_or(name_at, |p| name_at + p);
            let name = String::from_utf8_lossy(&file[name_at..end]).into_owned();
            let (offset, size) = (u64_at(h + 0x18), u64_at(h + 0x20));
            let bytes = if u32_at(h + 4) == 8 { &[][..] } else { &file[offset..offset + size] };
            (name, bytes)
        })
        .collect()
}

#[test]
fn classes_flow_into_parameters_results_and_fields() {
    if !tools() {
        println!("no c++/gcc: skipping");
        return;
    }
    for rtti in [true, false] {
        let path = fixture(rtti);
        let (session, sink) = run(&path, 2);
        let index = session.class_index();
        let types = sink.declarations();
        // The class layouts with their pointer members compile.
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("classflow_h_{rtti}"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("fd_prelude.h"), fd_emit::PRELUDE).unwrap();
        std::fs::write(dir.join("types.c"), format!("#include \"fd_prelude.h\"\n{types}\n")).unwrap();
        let out = Command::new("gcc")
            .current_dir(&dir)
            .args(["-std=gnu17", "-fsyntax-only", "-Wall", "-Werror", "types.c"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

        // Parameters and results against the DWARF.
        let dwarf = read_dwarf(&path);
        let sigs = signatures(&session, &sink, &dwarf);
        println!("rtti {rtti}: parameters and results declared as class pointers");
        for (f, what, declared, v, ours) in &sigs {
            println!("  {f} {what}: {declared} -> {v:?} ({ours:?})");
        }
        assert!(!sigs.iter().any(|s| s.3 == Verdict::Unrelated), "{sigs:#?}");
        // The callbacks called through a table have no known caller: no class, by design.
        // `seventh`'s caller pushes the stack argument, which the interface does not take for
        // a prepared argument (`__unset(stack_8)`): no class either (Win64 code stores them).
        let unknowable = |f: &str| matches!(f, "cb_area" | "cb_id" | "seventh");
        let typed = sigs.iter().filter(|s| s.3 != Verdict::Missing || unknowable(&s.0)).count();
        // (Without RTTI the class model has neither `Shape`, whose vtable the linker dropped,
        // nor `Square : Rect`: what meets there has no class.)
        if rtti && typed != sigs.len() {
            for name in ["_ZN6HolderC2Ev", "_ZN6HolderC1Ev", "main"] {
                if let Ok(id) = session.select(Selector::Name(name)) {
                    let entry = session.functions().find(|f| f.id == id).map_or(0, |f| f.entry.0);
                    println!(
                        "=== {name} @ {entry:#x} roles={:?} ===",
                        index.roles(entry).collect::<Vec<_>>()
                    );
                    let mut dis = String::new();
                    if session.disassemble(id, &mut dis).is_ok() {
                        println!("{dis}");
                    }
                    if let Some(t) = sink.text(id) {
                        println!("{t}");
                    }
                }
            }
        }
        assert!(!rtti || typed == sigs.len(), "{sigs:#?}");
        assert!(sigs.iter().filter(|s| unknowable(&s.0)).all(|s| s.3 == Verdict::Missing), "{sigs:#?}");

        // Pointer fields against the DWARF members.
        let ours = pointer_fields(types);
        println!("rtti {rtti}: pointer members");
        let mut wrong = Vec::new();
        for ((class, offset), declared) in &dwarf.members {
            if class_named(index, class).is_none() || class_named(index, declared).is_none() {
                continue;
            }
            let v = verdict(index, &dwarf, declared, ours.get(&(class.clone(), *offset)).map(String::as_str));
            println!(
                "  {class}+{offset:#x}: {declared} -> {v:?} ({:?})",
                ours.get(&(class.clone(), *offset))
            );
            if v == Verdict::Unrelated {
                wrong.push((class.clone(), *offset));
            }
        }
        assert!(wrong.is_empty(), "{wrong:?}\n{types}");
        // The member holding a Rect and a Circle is a Shape; the one holding only Squares
        // declared `Rect *` is a Square; the `void *` holding unrelated classes has no class.
        let field = |o: u32| ours.get(&("Holder".to_string(), o)).cloned();
        assert_eq!(field(0x10).as_deref(), Some("Square"), "{types}");
        assert_eq!(field(0x18), None, "{types}");
        assert_eq!(field(0x20).as_deref(), Some("Holder"), "{types}");
        if !rtti {
            assert_eq!(field(8), None, "{types}");
            continue;
        }
        assert_eq!(field(8).as_deref(), Some("Shape"), "{types}");

        // Receivers: through the members, the singleton, a parameter passed down, a smart
        // pointer returned through a hidden slot, an out-parameter, a factory's result.
        let has = |name: &str, what: &str| {
            let t = text(&session, &sink, name);
            assert!(t.contains(what), "{name}: no `{what}` in\n{t}");
        };
        has("Holder::use", "->vt->vf4_perimeter(");
        has("use_global", "struct Holder *v1;");
        has("level3", "level3(struct Rect *s,");
        has("use_ref", "struct Rect *v1;");
        has("use_fill", "struct Circle *v1;");
        has("make_shape", "struct Shape *make_shape(");
        has("Holder::get", "struct Shape *Holder__get(");
        // A non-virtual method by its callers' objects (CLASSES.md section 14b): every caller
        // passes a Holder, which has no base, so the object is `this`. A function called with
        // a Rect is a method of Rect or of its base Shape, whose size and table the image
        // does not show: its parameter has the class and stays a parameter.
        has("Holder::rect_of", "Holder__rect_of(struct Holder *this)");
        has("Holder::rect_of", " * class: Holder (likely: every caller passes an object of the class");
        // An object on the stack made the singleton by its constructor.
        has("use_app", "struct App *v1;");
        // `pass` returns what its callers give it, a Rect and a Circle: a Shape at every call
        // (context-insensitive; Shape has no vtable in the image, its calls stay generic). A
        // non-virtual accessor's result is the field's class.
        has("via_pass", "struct Shape *v3;");
        has("via_accessor", "->vt->vf4_perimeter(");
        // An array of base pointers: its elements are no cell, no class.
        let total = text(&session, &sink, "Scene::total");
        assert!(total.contains("VCALL("), "{total}");
    }
}

#[test]
fn class_flow_is_the_same_for_any_thread_count() {
    if !tools() {
        println!("no c++/gcc: skipping");
        return;
    }
    let path = fixture(true);
    let (_, one) = run(&path, 1);
    let (_, four) = run(&path, 4);
    assert_eq!(one.concatenated(), four.concatenated());
    assert_eq!(one.declarations(), four.declarations());
}
