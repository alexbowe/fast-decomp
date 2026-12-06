//! Names and source files from the program's reporter calls (`docs/internals/NAMES.md`, "Names from
//! strings"): the session's [`StringNames`], how a string-derived name combines with the class
//! model's, the header lines, the `index.tsv` columns and the reporters' report.

use std::fmt::Write as _;

use fd_classes::{ClassIndex, DerivedName};
use fd_discover::{FuncId, Program};
use fd_image::{Abi, Image};
use fd_names::strnames::{Callee, FunctionFacts, Input, Role, SYSV, StringNames, WIN64, function_text};

use crate::session::Session;
use crate::text::comment;

/// Candidates a header lists, at most.
const MAX_CANDIDATES: usize = 8;
/// Files a header lists, at most.
const MAX_FILES: usize = 8;

/// Scans the session's program (on the current pool).
pub(crate) fn build(
    image: &Image,
    program: &Program,
    view: &fd_data::View<'_>,
    runs: &[fd_data::Run],
    compiler: fd_image::Compiler,
) -> StringNames {
    if image.arch() != fd_image::Arch::X86_64 {
        return StringNames::default();
    }
    let convention = if image.abi() == Abi::Win64 { WIN64 } else { SYSV };
    let unique_min_calls = if compiler == fd_image::Compiler::Msvc { 2 } else { 1 };
    StringNames::build(&Input { view, runs, program, convention, unique_min_calls })
}

/// The counters of the session's string names.
pub(crate) fn counts(session: &Session) -> crate::stats::StringCounts {
    let strings = session.string_names();
    let names = session.names();
    let (from_sub, from_vtable, from_tables) = session.strings_named.get().copied().unwrap_or_default();
    let mut tables: Vec<u64> = strings.registrations.iter().map(|r| r.table).collect();
    tables.sort_unstable();
    tables.dedup();
    let unnamed = (0..session.program().num_functions() as u32)
        .filter(|&i| matches!(names.function(FuncId::from_u32(i)), crate::names::FuncName::Sub(_)))
        .count() as u64;
    let s = strings.stats;
    crate::stats::StringCounts {
        reporters: strings.reporters.len() as u64,
        reporter_calls: u64::from(s.reporter_sites),
        functions_with_file: u64::from(s.functions_with_file),
        named: u64::from(s.functions_named),
        named_from_sub: u64::from(from_sub),
        named_from_vtable: u64::from(from_vtable),
        tables: tables.len() as u64,
        registrations: strings.registrations.len() as u64,
        named_from_tables: u64::from(from_tables),
        candidates_only: u64::from(s.functions_with_candidates),
        unnamed,
    }
}

/// The class a string-derived name is placed in: the class of the virtual slot the class model
/// found (`Control::vf91`), when the string's name is not qualified itself and the class has a
/// name of its own (not `class_<hex>`). `Err(())` when the
/// class model's name is a constructor, destructor or thunk: it says what the function is, and a
/// string there is code inlined into it.
fn slot_class<'c>(
    classes: &'c ClassIndex,
    text: &fd_names::strnames::FunctionText<'_>,
    derived: Option<DerivedName>,
) -> Result<Option<&'c str>, ()> {
    match derived {
        None => Ok(None),
        // A synthetic `class_<hex>` adds nothing to a method name (the header keeps the slot).
        Some(DerivedName::Virtual { class, .. }) if text.scope().is_none() => Ok(classes
            .get(class)
            .filter(|c| c.name_source != fd_classes::NameSource::Address)
            .map(|c| &*c.name)),
        Some(DerivedName::Virtual { .. }) => Ok(None),
        Some(DerivedName::Structor { .. } | DerivedName::Method { .. } | DerivedName::Thunk { .. }) => {
            Err(())
        }
    }
}

/// The last components of the class model's class names, sorted (what `__FUNCTION__` writes
/// for a constructor: `NavMeshGenerator3D`).
pub(crate) fn class_names(classes: &ClassIndex) -> Vec<&str> {
    let mut out: Vec<&str> = classes.classes().iter().map(|c| last_component(&c.name)).collect();
    out.sort_unstable();
    out.dedup();
    out
}

fn last_component(name: &str) -> &str {
    function_text(name).map_or(name, |f| f.method())
}

/// The name function `id` gets from its strings, given the class model's name for it
/// (`derived`) and its class names (`class_names`, sorted): the string's qualified name, short
/// (`Foo<…>::bar`); an unqualified one inside the class of the virtual slot (`Control` +
/// `get_minimum_size`); a class's name alone (a constructor's `__FUNCTION__`) as that class's
/// constructor, `X::X`, and nothing in another class's slot (a constructor inlined there).
/// `None` when the strings name nothing, or when the class model's name says what the function
/// is ([`slot_class`]).
pub(crate) fn spell(
    strings: &StringNames,
    classes: &ClassIndex,
    class_names: &[&str],
    id: FuncId,
    derived: Option<DerivedName>,
) -> Option<String> {
    let name = strings.of(id)?.name()?;
    let text = function_text(strings.text(name.text))?;
    let slot = slot_class(classes, &text, derived).ok()?;
    let method = text.method();
    let class = method.strip_prefix('~').unwrap_or(method);
    let structor = text.scope().is_none() && class_names.binary_search(&class).is_ok();
    let mut display = String::new();
    match slot {
        Some(slot) if structor && last_component(slot) != class => return None,
        Some(slot) => {
            display.push_str(slot);
            display.push_str("::");
        }
        None if structor => {
            display.push_str(class);
            display.push_str("::");
        }
        None => {}
    }
    fd_names::abbreviate(text.qualified, &mut display);
    Some(display)
}

/// The class the class model's vtable slot gave function `id`'s string-derived name (one the
/// name table used), if it did.
fn vtable_class(session: &Session, id: FuncId) -> Option<&str> {
    let classes = session.class_index();
    let strings = session.string_names();
    let derived = classes.derived_name(session.program().function(id).entry().0)?;
    let text = function_text(strings.text(strings.of(id)?.name()?.text))?;
    slot_class(classes, &text, Some(derived)).ok()?
}

fn push_lines(out: &mut String, first: u32, last: u32) {
    if first == 0 {
        return;
    }
    let _ = write!(out, ":{first}");
    if last > first {
        let _ = write!(out, "-{last}");
    }
}

/// The header lines of function `id`: its source files and lines, what its name comes from,
/// the other names its calls carry.
pub(crate) fn header(out: &mut String, session: &Session, id: FuncId) {
    let strings = session.string_names();
    registrations(out, strings, session.program().function(id).entry().0);
    class_hint(out, session, id);
    let Some(facts) = strings.of(id) else { return };
    out.push_str(" * source (likely, from ");
    let _ = write!(out, "{} reporter call{}): ", facts.sites, if facts.sites == 1 { "" } else { "s" });
    for (i, f) in facts.files.iter().take(MAX_FILES).enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        comment(out, strings.text(f.file));
        push_lines(out, f.first, f.last);
    }
    if facts.files.len() > MAX_FILES {
        let _ = write!(out, " (+{})", facts.files.len() - MAX_FILES);
    }
    out.push('\n');
    if let Some(name) = facts.name() {
        let names = session.names();
        let source = names.function_name(id).source;
        out.push_str(" * name from strings (likely, ");
        out.push_str(facts.rule().map_or("", |r| r.name()));
        out.push_str("): \"");
        comment(out, strings.text(name.text));
        out.push_str("\" in ");
        comment(out, strings.text(name.file));
        push_lines(out, name.first, name.last);
        if source != Some(crate::names::NameSource::String) {
            let _ = write!(
                out,
                "; not used: the name comes from its {}",
                source.map_or("address", crate::names::NameSource::name)
            );
        } else if let Some(class) = vtable_class(session, id) {
            out.push_str("; class ");
            comment(out, class);
            out.push_str(" from its vtable slot");
        }
        out.push('\n');
        if let Some(f) = function_text(strings.text(name.text))
            && f.params.is_some()
        {
            out.push_str(" * signature (string, likely): ");
            comment(out, strings.text(name.text));
            out.push('\n');
        }
    }
    candidates(out, strings, facts);
}

/// ` * class hint (strings, likely): class_140b59540 is Window (5 of 6 methods' strings)`, for a
/// function in a slot of a synthetic class whose methods' strings agree on a name.
pub(crate) fn class_hint(out: &mut String, session: &Session, id: FuncId) {
    let classes = session.class_index();
    let Some(DerivedName::Virtual { class, .. }) =
        classes.derived_name(session.program().function(id).entry().0)
    else {
        return;
    };
    if classes.get(class).is_none_or(|c| c.name_source != fd_classes::NameSource::Address) {
        return;
    }
    let hints = session.class_hints();
    let Ok(i) = hints.binary_search_by_key(&class, |h| h.0) else { return };
    let (_, scope, n, total) = &hints[i];
    out.push_str(" * class hint (strings, likely): ");
    comment(out, &classes.class(class).name);
    out.push_str(" is ");
    comment(out, scope);
    let _ = writeln!(out, " ({n} of {total} methods' strings)");
}

/// What the qualified string names of the methods of the synthetic classes (`class_<hex>`: no
/// RTTI, no symbol) say the class is called: (class, the scope most of its string-named slot
/// functions carry, how many carry it, how many carry a qualified name), by class; only when
/// more than half agree.
pub(crate) fn synthetic_class_hints(session: &Session) -> Vec<(fd_classes::ClassId, String, u32, u32)> {
    let classes = session.class_index();
    let strings = session.string_names();
    let program = session.program();
    let mut votes: Vec<(fd_classes::ClassId, String)> = Vec::new();
    for f in &strings.functions {
        let Some(name) = f.name() else { continue };
        let Some(text) = function_text(strings.text(name.text)) else { continue };
        let Some(scope) = text.scope() else { continue };
        let Some(DerivedName::Virtual { class, .. }) =
            classes.derived_name(program.function(f.function).entry().0)
        else {
            continue;
        };
        if classes.get(class).is_some_and(|c| c.name_source == fd_classes::NameSource::Address) {
            let mut short = String::new();
            fd_names::abbreviate(scope, &mut short);
            votes.push((class, short));
        }
    }
    votes.sort();
    let mut out = Vec::new();
    let mut i = 0;
    while i < votes.len() {
        let class = votes[i].0;
        let end = i + votes[i..].partition_point(|v| v.0 == class);
        let mut best: Option<(usize, u32)> = None;
        let mut j = i;
        while j < end {
            let k = j + votes[j..end].partition_point(|v| v.1 == votes[j].1);
            let n = (k - j) as u32;
            if best.is_none_or(|b| n > b.1) {
                best = Some((j, n));
            }
            j = k;
        }
        let total = (end - i) as u32;
        if let Some((at, n)) = best
            && 2 * n > total
        {
            out.push((class, votes[at].1.clone(), n, total));
        }
        i = end;
    }
    out
}

/// ` * registered as "print" (likely) in the table at 0x140063530 (23 entries)`.
fn registrations(out: &mut String, strings: &StringNames, entry: u64) {
    let all = strings.registered(entry);
    if all.is_empty() {
        return;
    }
    out.push_str(" * registered (likely) as");
    for (i, r) in all.iter().take(MAX_FILES).enumerate() {
        out.push_str(if i == 0 { " \"" } else { ", \"" });
        comment(out, &r.name);
        let _ = write!(out, "\" in the table at {:#x} ({} entries)", r.table, r.entries);
    }
    if all.len() > MAX_FILES {
        let _ = write!(out, " (+{})", all.len() - MAX_FILES);
    }
    out.push('\n');
}

/// ` * contains code of (likely): push_back (core/templates/vector.h:64), …`: the names the
/// calls carry other than the chosen one.
fn candidates(out: &mut String, strings: &StringNames, facts: &FunctionFacts) {
    let chosen = facts.chosen.map(|c| c.0);
    let others: Vec<usize> = (0..facts.names.len()).filter(|&i| Some(i) != chosen).collect();
    if others.is_empty() {
        return;
    }
    out.push_str(if chosen.is_some() {
        " * also contains code of (likely, inlined):"
    } else {
        " * contains code of (likely; no name: none is this function's alone):"
    });
    for (i, &k) in others.iter().take(MAX_CANDIDATES).enumerate() {
        let n = &facts.names[k];
        out.push_str(if i == 0 { " " } else { ", " });
        match function_text(strings.text(n.text)) {
            Some(f) => fd_names::abbreviate(f.qualified, out),
            None => comment(out, strings.text(n.text)),
        }
        out.push_str(" (");
        comment(out, strings.text(n.file));
        push_lines(out, n.first, n.last);
        if n.users > 1 {
            let _ = write!(out, ", in {} functions", n.users);
        }
        out.push(')');
    }
    if others.len() > MAX_CANDIDATES {
        let _ = write!(out, " (+{})", others.len() - MAX_CANDIDATES);
    }
    out.push('\n');
}

/// The `index.tsv` columns `source_file`, `source_lines`, `other_files` of function `id`.
pub(crate) fn index_columns(session: &Session, id: FuncId, out: &mut String) {
    out.clear();
    let strings = session.string_names();
    let Some(facts) = strings.of(id) else {
        out.push_str("-\t-\t-");
        return;
    };
    let Some(first) = facts.files.first() else {
        out.push_str("-\t-\t-");
        return;
    };
    out.push_str(&tsv(strings.text(first.file)));
    out.push('\t');
    if first.first == 0 {
        out.push('-');
    } else {
        let _ = write!(out, "{}", first.first);
        if first.last > first.first {
            let _ = write!(out, "-{}", first.last);
        }
    }
    out.push('\t');
    if facts.files.len() == 1 {
        out.push('-');
    }
    for (i, f) in facts.files.iter().skip(1).enumerate() {
        if i > 0 {
            out.push(';');
        }
        out.push_str(&tsv(strings.text(f.file)));
        push_lines(out, f.first, f.last);
    }
}

fn tsv(text: &str) -> String {
    text.chars().map(|c| if matches!(c, '\t' | '\n' | '\r' | ';') { ' ' } else { c }).collect()
}

/// The functions whose source files (any of them) contain `pattern` (ASCII case ignored), by
/// address.
pub fn functions_from_source(session: &Session, pattern: &str) -> Vec<FuncId> {
    let strings = session.string_names();
    let pattern = pattern.to_ascii_lowercase();
    strings
        .functions
        .iter()
        .filter(|f| f.files.iter().any(|l| strings.text(l.file).to_ascii_lowercase().contains(&pattern)))
        .map(|f| f.function)
        .collect()
}

/// The primary source file of function `id` with its lines (`scene/gui/control.cpp:1689-1702`),
/// when its reporter calls name one.
pub fn source_of(session: &Session, id: FuncId) -> Option<String> {
    let strings = session.string_names();
    let first = strings.of(id)?.files.first()?;
    let mut out = strings.text(first.file).to_string();
    push_lines(&mut out, first.first, first.last);
    Some(out)
}

/// The reporters of the image and their argument roles, as a table (the `functions
/// --reporters` report).
pub fn write_reporters(session: &Session, out: &mut String) {
    let strings = session.string_names();
    let s = strings.stats;
    let _ = writeln!(
        out,
        "# {} reporters; {} strings read as source paths, {} functions reference one, {} calls pass one, {} reporter calls",
        strings.reporters.len(),
        s.path_strings,
        s.candidates,
        s.path_sites,
        s.reporter_sites
    );
    let _ = writeln!(
        out,
        "# functions: {} with a source file, {} named, {} with candidate names only",
        s.functions_with_file, s.functions_named, s.functions_with_candidates
    );
    out.push_str(
        "# roles: position:role(paths/lines/strings/function names/distinct values over the calls)\n",
    );
    out.push_str("reporter\taddress\tcalls\tfile_calls\tcallers\tfile\tline\tfunction\troles\n");
    let names = session.names();
    let hints = session.class_hints();
    let mut hint_text = String::new();
    for (class, scope, n, total) in hints {
        let _ = writeln!(
            hint_text,
            "#   {} is {} ({n} of {total} string-named methods agree)",
            session.class_index().class(*class).name,
            scope
        );
    }
    if !hints.is_empty() {
        let _ =
            writeln!(out, "# synthetic classes named by their methods' strings (likely): {}", hints.len());
        out.push_str(&hint_text);
    }
    for r in &strings.reporters {
        let (name, va) = match r.callee {
            Callee::Function(f) => {
                let mut n = String::new();
                crate::text::display_name(&mut n, names, f);
                (n, session.program().function(f).entry().to_string())
            }
            Callee::Import(i) => match session.image().import_by_index(i) {
                Some(import) => (crate::names::ImportName::of(import).to_string(), "(import)".to_string()),
                None => ("(import)".to_string(), "-".to_string()),
            },
        };
        let pos = |p: Option<usize>| p.map_or_else(|| "-".to_string(), |k| k.to_string());
        let _ = write!(
            out,
            "{}\t{va}\t{}\t{}\t{}\t{}\t{}\t{}\t",
            tsv(&name),
            r.calls,
            r.sites,
            r.callers,
            r.file,
            pos(r.line),
            pos(r.function)
        );
        let mut first = true;
        for (k, role) in r.roles.iter().enumerate() {
            let st = r.stats[k];
            if *role == Role::Other && st.strings == 0 && st.lines == 0 {
                continue;
            }
            if !first {
                out.push(' ');
            }
            first = false;
            let _ = write!(
                out,
                "{k}:{}({}/{}/{}/{}/{})",
                role.name(),
                st.paths,
                st.lines,
                st.strings,
                st.functions,
                st.distinct
            );
        }
        out.push('\n');
    }
}
