//! The per-ABI library. Building it indexes every name of the tables that apply to the ABI (one
//! pass over the text, no type is decoded); the prototypes of a family are decoded when a lookup
//! first selects that family, the record layouts when a record is first asked for.

use std::fmt;
use std::sync::OnceLock;

use crate::abi::{Abi, Layout};
use crate::ctype::{Type, TypeId, TypeTable};
use crate::data::{Source, sources};
use crate::families::{CName, LibClass, c_name, classify, classify_version};
use crate::format::{
    AbiTypedefs, ArgRule, ConstantKind, Directive, Field, Item, Param, Reader, Rule, Section, TypedefDefs,
    header_list, parse_constant, parse_constant_set, parse_directive,
};
use crate::hash::StrIndex;
use crate::noreturn::rust_symbol_is;

const NONE: u32 = u32::MAX;

/// How a function is called when not by the platform's C convention.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CallConv {
    /// The C calling convention of the library's ABI.
    Default,
    /// A Swift runtime entry: argument and result registers are not the C ones. The declaration
    /// names the function and its noreturn status only.
    Swift,
}

/// The declaration of a library function. Its types live in the table [`Library::types`]
/// returns for it.
#[derive(Clone, Copy, Debug)]
pub struct Prototype {
    /// The C name of the declaration (for an alias such as `fopen64`, the name it resolves to).
    pub name: &'static str,
    pub ret: TypeId,
    params: (u32, u32),
    pub variadic: bool,
    pub noreturn: bool,
    pub convention: CallConv,
    /// The fixed parameter that describes the variadic arguments, when one does.
    pub arg_rule: Option<ArgRule>,
    /// `alloc_size` parameters: the result is null or a fresh object of their product in bytes.
    pub alloc_size: [Option<u8>; 2],
    family: u16,
    file: u16,
    header: u32,
}

/// An imported data symbol (`stdout`, `environ`): its type, never an extent or a value.
#[derive(Clone, Copy, Debug)]
pub struct Variable {
    pub name: &'static str,
    pub ty: TypeId,
    /// The object itself is const-qualified.
    pub is_const: bool,
    family: u16,
    file: u16,
    header: u32,
}

/// The layout of a struct or union on the library's ABI. Field types live in
/// [`Library::record_types`].
#[derive(Clone, Copy, Debug)]
pub struct Record {
    /// `struct stat`, `union sigval`, a typedef name for a tagless record, or `outer.member` for
    /// the unnamed record type of a member.
    pub name: &'static str,
    /// Bytes; `None` for the unnamed record type of a member (its fields give its extent).
    pub size: Option<u32>,
    pub align: Option<u32>,
    pub is_union: bool,
    fields: (u32, u32),
    file: u16,
    header: u32,
}

/// A problem in the embedded data. There are none in a released build; tests assert it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DataError {
    pub file: &'static str,
    pub line: u32,
    pub message: String,
}

struct FileInfo {
    path: &'static str,
    text: &'static str,
    provenance: &'static str,
    headers: Vec<&'static str>,
    /// The file's typedef definitions, collected when one of its sections is first decoded.
    defs: OnceLock<TypedefDefs>,
}

/// The rows of one section: where they start in their file.
#[derive(Clone, Copy)]
struct SectionRef {
    file: u16,
    section: Section,
    start: u32,
}

struct Family {
    name: &'static str,
    rule: Rule,
    sections: Vec<SectionRef>,
    table: OnceLock<Table>,
}

/// The decoded prototypes and data symbols of one family.
struct Table {
    types: TypeTable,
    protos: Vec<Prototype>,
    params: Vec<Param>,
    proto_names: StrIndex<'static>,
    vars: Vec<Variable>,
    var_names: StrIndex<'static>,
    errors: Vec<DataError>,
}

/// The decoded record layouts of the ABI.
struct RecordTable {
    types: TypeTable,
    records: Vec<Record>,
    fields: Vec<Field>,
    names: StrIndex<'static>,
    errors: Vec<DataError>,
}

/// A function name of the index.
struct FunctionEntry {
    name: &'static str,
    family: u16,
    noreturn: bool,
    /// False for a name the data only lists as noreturn, without a prototype.
    declared: bool,
}

/// Entries that share a name, in priority order: `index` gives the first, `next` links the rest.
struct Chains {
    index: StrIndex<'static>,
    next: Vec<u32>,
}

impl Chains {
    fn with_capacity(entries: usize) -> Self {
        Chains { index: StrIndex::with_capacity(entries), next: Vec::with_capacity(entries) }
    }

    /// Links entry number `self.next.len()` (the one being added) under `name`, unless an entry
    /// of that name already has the family; `family_of` gives the family of an existing entry.
    fn push_unique(
        &mut self,
        name: &'static str,
        family: u16,
        family_of: impl Fn(u32) -> Option<u16>,
    ) -> bool {
        let entry = self.next.len() as u32;
        let mut at = self.index.insert(name, entry);
        if at != entry {
            loop {
                if family_of(at) == Some(family) {
                    return false;
                }
                match self.next.get(at as usize) {
                    Some(&next) if next != NONE => at = next,
                    _ => break,
                }
            }
            if let Some(slot) = self.next.get_mut(at as usize) {
                *slot = entry;
            }
        }
        self.next.push(NONE);
        true
    }

    fn iter<'a>(&'a self, name: &str) -> impl Iterator<Item = u32> + 'a {
        let mut at = self.index.get(name).unwrap_or(NONE);
        std::iter::from_fn(move || {
            let current = at;
            at = *self.next.get(current as usize)?;
            Some(current)
        })
    }
}

/// Everything the data says about one ABI. Shared freely between threads: the index is
/// immutable, each table is decoded once behind a `OnceLock`, and lookups do not allocate.
pub struct Library {
    abi: Abi,
    abi_typedefs: AbiTypedefs,
    files: Vec<FileInfo>,
    families: Vec<Family>,
    functions: Vec<FunctionEntry>,
    function_names: Chains,
    /// Data symbols: (name, family).
    variables: Vec<(&'static str, u16)>,
    variable_names: Chains,
    record_sections: Vec<SectionRef>,
    records: OnceLock<RecordTable>,
    constants: Vec<i128>,
    constant_names: StrIndex<'static>,
    constant_sets: Vec<(ConstantKind, &'static str, &'static str)>,
    constant_set_names: StrIndex<'static>,
    constant_args: Vec<&'static str>,
    constant_arg_names: StrIndex<'static>,
    noreturn_symbols: StrIndex<'static>,
    noreturn_rust_paths: Vec<&'static str>,
    fp_env_writers: StrIndex<'static>,
    /// Lower-case base names of the Windows system DLLs.
    system_dlls: StrIndex<'static>,
    errors: Vec<DataError>,
}

static LIBRARIES: [OnceLock<Library>; 3] = [OnceLock::new(), OnceLock::new(), OnceLock::new()];

/// The offset of the next line of `text` at or after the line start `at` that begins with `!`,
/// or the end of the text. `!` is rare in the data, so the search is for that byte.
fn next_directive(text: &str, at: usize) -> usize {
    let bytes = text.as_bytes();
    let mut from = at;
    loop {
        let rest = text.get(from..).unwrap_or("");
        let Some(found) = rest.find('!') else { return text.len() };
        let found = from + found;
        if found == at || bytes.get(found.wrapping_sub(1)) == Some(&b'\n') {
            return found;
        }
        from = found + 1;
    }
}

/// The 1-based number of the line that holds byte `offset` of `text`.
fn line_of(text: &str, offset: usize) -> u32 {
    let before = text.as_bytes().get(..offset).unwrap_or(&[]);
    before.iter().filter(|&&byte| byte == b'\n').count() as u32 + 1
}

/// What the index pass does with the rows of the section it is in.
#[derive(Clone, Copy)]
enum Rows {
    Skip,
    Family(u16),
    NoReturn(u16),
    Constants,
    ConstantSets,
    ConstantArgs,
    Names(&'static str),
}

impl Library {
    /// The library of `abi`, built from the embedded data on first use.
    pub fn for_abi(abi: Abi) -> &'static Library {
        LIBRARIES[abi.index()].get_or_init(|| Library::build(abi, sources()))
    }

    /// Indexes the tables of `sources` that apply to `abi`. Earlier sources have priority when
    /// two families declare the same name.
    pub fn build(abi: Abi, sources: &[Source]) -> Library {
        let mut library = Library {
            abi,
            abi_typedefs: AbiTypedefs::default(),
            files: Vec::with_capacity(sources.len()),
            families: Vec::new(),
            functions: Vec::with_capacity(4096),
            function_names: Chains::with_capacity(4096),
            variables: Vec::new(),
            variable_names: Chains::with_capacity(256),
            record_sections: Vec::new(),
            records: OnceLock::new(),
            constants: Vec::new(),
            constant_names: StrIndex::with_capacity(1024),
            constant_sets: Vec::new(),
            constant_set_names: StrIndex::with_capacity(128),
            constant_args: Vec::new(),
            constant_arg_names: StrIndex::with_capacity(256),
            noreturn_symbols: StrIndex::with_capacity(64),
            noreturn_rust_paths: Vec::new(),
            fp_env_writers: StrIndex::with_capacity(32),
            system_dlls: StrIndex::with_capacity(if abi == Abi::Win64 { 1024 } else { 4 }),
            errors: Vec::new(),
        };
        for source in sources {
            library.index(source);
        }
        library
    }

    fn family_id(&mut self, name: &'static str, rule: Rule) -> u16 {
        match self.families.iter().position(|family| family.name == name) {
            Some(index) => index as u16,
            None => {
                self.families.push(Family { name, rule, sections: Vec::new(), table: OnceLock::new() });
                (self.families.len() - 1) as u16
            }
        }
    }

    /// Records a problem on the line of `source` that starts at `offset`.
    fn error(&mut self, source: &Source, offset: usize, message: impl Into<String>) {
        let line = line_of(source.text, offset);
        self.errors.push(DataError { file: source.path, line, message: message.into() });
    }

    /// One pass over a file: directives, and the name of every row of the sections that apply.
    fn index(&mut self, source: &Source) {
        let text = source.text;
        let file = self.files.len() as u16;
        self.files.push(FileInfo {
            path: source.path,
            text,
            provenance: "",
            headers: Vec::new(),
            defs: OnceLock::new(),
        });
        let mut rows = Rows::Skip;
        let mut at = 0;
        while let Some(rest) = text.get(at..).filter(|rest| !rest.is_empty()) {
            let end = rest.find('\n').unwrap_or(rest.len());
            let line = rest.get(..end).unwrap_or("").trim_end_matches('\r');
            let line_start = at;
            at += (end + 1).min(rest.len());
            if let Some(directive) = line.strip_prefix('!') {
                rows = self.index_directive(source, file, directive, line_start, at);
                continue;
            }
            match rows {
                // Typedef definitions are read when a section of the file is decoded.
                _ if line.starts_with('#') => {}
                Rows::Skip => at = next_directive(text, line_start),
                Rows::Family(family) => self.index_row(line, family),
                Rows::NoReturn(family) => {
                    let name = line.split_once('|').map_or(line, |(name, _)| name);
                    let functions = &mut self.functions;
                    let family_of = |at: u32| functions.get(at as usize).map(|entry| entry.family);
                    let found = self.function_names.iter(name).find(|&at| family_of(at) == Some(family));
                    match found.and_then(|found| functions.get_mut(found as usize)) {
                        Some(entry) => entry.noreturn = true,
                        None => {
                            let family_of = |at: u32| functions.get(at as usize).map(|entry| entry.family);
                            if self.function_names.push_unique(name, family, family_of) {
                                functions.push(FunctionEntry {
                                    name,
                                    family,
                                    noreturn: true,
                                    declared: false,
                                });
                            }
                        }
                    }
                }
                Rows::Constants => match parse_constant(line) {
                    Ok((name, value)) => {
                        let index = self.constants.len() as u32;
                        if self.constant_names.insert(name, index) == index {
                            self.constants.push(value);
                        }
                    }
                    Err(message) => self.error(source, line_start, message),
                },
                Rows::ConstantSets => match parse_constant_set(line) {
                    Ok((name, kind, names, fields)) => {
                        let index = self.constant_sets.len() as u32;
                        if self.constant_set_names.insert(name, index) == index {
                            self.constant_sets.push((kind, names, fields));
                        }
                    }
                    Err(message) => self.error(source, line_start, message),
                },
                Rows::ConstantArgs => match line.split_once('|') {
                    Some((function, args)) => {
                        let index = self.constant_args.len() as u32;
                        if self.constant_arg_names.insert(function, index) == index {
                            self.constant_args.push(args);
                        }
                    }
                    None => self.error(source, line_start, "expected 2 cells"),
                },
                Rows::Names(list) => {
                    let name = line.split_once('|').map_or(line, |(name, _)| name);
                    match list {
                        "fp-env-writers" => {
                            self.fp_env_writers.insert(name, 0);
                        }
                        "noreturn-symbols" => {
                            self.noreturn_symbols.insert(name, 0);
                        }
                        "noreturn-rust-paths" => self.noreturn_rust_paths.push(name),
                        "system-dlls" => {
                            if self.abi == Abi::Win64 {
                                self.system_dlls.insert(name, 0);
                            }
                        }
                        _ => self.error(source, line_start, format!("unknown name list `{list}`")),
                    }
                }
            }
        }
    }

    /// Handles the `!` line of the index pass that starts at `offset`; `after` is the offset
    /// of the following line.
    fn index_directive(
        &mut self,
        source: &Source,
        file: u16,
        directive: &'static str,
        offset: usize,
        after: usize,
    ) -> Rows {
        let section = match parse_directive(directive) {
            Ok(Directive::Meta { key, value }) => {
                if let (Some(info), "provenance") = (self.files.last_mut(), key) {
                    info.provenance = value;
                }
                return Rows::Skip;
            }
            Ok(Directive::Headers(list)) => {
                if let Some(info) = self.files.last_mut() {
                    info.headers = header_list(list).collect();
                }
                return Rows::Skip;
            }
            Ok(Directive::Section(section)) => section,
            Err(message) => {
                self.error(source, offset, message);
                return Rows::Skip;
            }
        };
        let here = SectionRef { file, section, start: after as u32 };
        match section {
            // A family exists for the ABIs its sections list only.
            Section::Family { name, abis, rule } if abis[self.abi.index()] => {
                let family = self.family_id(name, rule);
                if let Some(info) = self.families.get_mut(family as usize) {
                    info.sections.push(here);
                }
                Rows::Family(family)
            }
            Section::NoReturn { family } => {
                // No such family: it has no table on this ABI.
                match self.families.iter().position(|known| known.name == family) {
                    Some(family) => Rows::NoReturn(family as u16),
                    None => Rows::Skip,
                }
            }
            Section::Records(abi) if abi == self.abi => {
                self.record_sections.push(here);
                Rows::Skip
            }
            Section::Constants(abi) if abi == self.abi => Rows::Constants,
            Section::ConstantSets => Rows::ConstantSets,
            Section::ConstantArgs => Rows::ConstantArgs,
            Section::AbiTypedefs(abis) => {
                self.index_abi_typedefs(source, abis, after);
                Rows::Skip
            }
            Section::Names(list) => Rows::Names(list),
            Section::Family { .. } | Section::Records(_) | Section::Constants(_) | Section::Preamble => {
                Rows::Skip
            }
        }
    }

    /// A prototype or data-symbol row: its name, and for a prototype whether its flags (the
    /// cell before the last) say noreturn.
    fn index_row(&mut self, line: &'static str, family: u16) {
        let bytes = line.as_bytes();
        let cell_end = |from: usize| {
            let rest = bytes.get(from..).unwrap_or(&[]);
            from + rest.iter().position(|&byte| byte == b'|').unwrap_or(rest.len())
        };
        if bytes.first() == Some(&b'=') {
            let name = line.get(1..cell_end(1)).unwrap_or("");
            let variables = &self.variables;
            let family_of = |at: u32| variables.get(at as usize).map(|entry| entry.1);
            if self.variable_names.push_unique(name, family, family_of) {
                self.variables.push((name, family));
            }
            return;
        }
        let name = line.get(..cell_end(0)).unwrap_or("");
        // From the end: the header cell, then the flags.
        let mut cells = bytes.rsplit(|&byte| byte == b'|');
        let noreturn = cells.nth(1).is_some_and(|flags| flags.contains(&b'n'));
        let functions = &self.functions;
        let family_of = |at: u32| functions.get(at as usize).map(|entry| entry.family);
        if self.function_names.push_unique(name, family, family_of) {
            self.functions.push(FunctionEntry { name, family, noreturn, declared: true });
        }
    }

    /// ABI typedefs are needed by the type codes of every table, so their (small) section is
    /// decoded while indexing.
    fn index_abi_typedefs(&mut self, source: &Source, abis: [Abi; 3], start: usize) {
        let empty = AbiTypedefs::default();
        let defs = TypedefDefs::default();
        let section = Section::AbiTypedefs(abis);
        let mut reader = Reader::for_section(source.text, section, start, &[], &defs, &empty);
        let mut types = TypeTable::new(self.abi);
        loop {
            match reader.read(&mut types) {
                Ok(false) => break,
                Ok(true) => {
                    if let Some(Item::AbiTypedef { name, kinds }) = reader.item() {
                        self.abi_typedefs.insert(name, abis, kinds);
                    }
                }
                Err(error) => self.error(source, error.offset, error.message),
            }
        }
    }

    pub fn abi(&self) -> Abi {
        self.abi
    }

    fn section_reader(&self, section: &SectionRef) -> Option<(Reader<'_>, &FileInfo)> {
        let file = self.files.get(section.file as usize)?;
        let defs = file.defs.get_or_init(|| TypedefDefs::scan(file.text));
        let reader = Reader::for_section(
            file.text,
            section.section,
            section.start as usize,
            &file.headers,
            defs,
            &self.abi_typedefs,
        );
        Some((reader, file))
    }

    /// The decoded table of a family, decoding it on first use.
    fn table(&self, family: u16) -> Option<&Table> {
        let info = self.families.get(family as usize)?;
        Some(info.table.get_or_init(|| self.decode_family(family, info)))
    }

    fn decode_family(&self, family: u16, info: &Family) -> Table {
        let rows = self.functions.iter().filter(|entry| entry.family == family).count();
        let mut table = Table {
            types: TypeTable::new(self.abi),
            protos: Vec::with_capacity(rows),
            params: Vec::with_capacity(rows * 4),
            proto_names: StrIndex::with_capacity(rows),
            vars: Vec::new(),
            var_names: StrIndex::with_capacity(16),
            errors: Vec::new(),
        };
        for section in &info.sections {
            let Some((mut reader, file)) = self.section_reader(section) else { continue };
            loop {
                match reader.read(&mut table.types) {
                    Ok(false) => break,
                    Ok(true) => {}
                    Err(error) => {
                        let line = line_of(file.text, error.offset);
                        table.errors.push(DataError { file: file.path, line, message: error.message });
                        continue;
                    }
                }
                match reader.item() {
                    Some(Item::Proto { name, ret, params, flags, header }) => {
                        let index = table.protos.len() as u32;
                        if table.proto_names.insert(name, index) != index {
                            continue; // an earlier section of the family declared it
                        }
                        let start = table.params.len() as u32;
                        table.params.extend_from_slice(params);
                        // The index also knows the names listed as noreturn by judgement.
                        let noreturn = self
                            .function_names
                            .iter(name)
                            .filter_map(|at| self.functions.get(at as usize))
                            .any(|entry| entry.family == family && entry.noreturn);
                        table.protos.push(Prototype {
                            name,
                            ret,
                            params: (start, params.len() as u32),
                            variadic: flags.variadic,
                            noreturn: flags.noreturn || noreturn,
                            convention: if flags.swift { CallConv::Swift } else { CallConv::Default },
                            arg_rule: flags.rule,
                            alloc_size: flags.alloc_size,
                            family,
                            file: section.file,
                            header,
                        });
                    }
                    Some(Item::Var { name, ty, is_const, header }) => {
                        let index = table.vars.len() as u32;
                        if table.var_names.insert(name, index) == index {
                            let file = section.file;
                            table.vars.push(Variable { name, ty, is_const, family, file, header });
                        }
                    }
                    _ => {}
                }
            }
        }
        table
    }

    fn record_table(&self) -> &RecordTable {
        self.records.get_or_init(|| {
            let mut table = RecordTable {
                types: TypeTable::new(self.abi),
                records: Vec::new(),
                fields: Vec::new(),
                names: StrIndex::with_capacity(1024),
                errors: Vec::new(),
            };
            let mut aliases = Vec::new();
            for section in &self.record_sections {
                let Some((mut reader, file)) = self.section_reader(section) else { continue };
                loop {
                    match reader.read(&mut table.types) {
                        Ok(false) => break,
                        Ok(true) => {}
                        Err(error) => {
                            let line = line_of(file.text, error.offset);
                            table.errors.push(DataError { file: file.path, line, message: error.message });
                            continue;
                        }
                    }
                    match reader.item() {
                        Some(Item::RecordAlias { name, target }) => aliases.push((name, target)),
                        Some(Item::Record { name, size, align, is_union, header, fields }) => {
                            let index = table.records.len() as u32;
                            if table.names.insert(name, index) != index {
                                continue; // an earlier source has the layout
                            }
                            let start = table.fields.len() as u32;
                            table.fields.extend_from_slice(fields);
                            table.records.push(Record {
                                name,
                                size: (size != 0).then_some(size),
                                align: (align != 0).then_some(align),
                                is_union,
                                fields: (start, fields.len() as u32),
                                file: section.file,
                                header,
                            });
                        }
                        _ => {}
                    }
                }
            }
            // A typedef alias names the record its target (possibly another alias) resolves to.
            for _ in 0..8 {
                aliases.retain(|&(name, target)| match table.names.get(target) {
                    Some(record) => {
                        table.names.insert(name, record);
                        false
                    }
                    None => true,
                });
            }
            table
        })
    }

    /// Decodes every table of the ABI and returns the lines that failed, with those of the
    /// index pass. Empty for the embedded data (a test asserts it).
    pub fn validate(&self) -> Vec<DataError> {
        let mut errors = self.errors.clone();
        for family in 0..self.families.len() {
            if let Some(table) = self.table(family as u16) {
                errors.extend(table.errors.iter().cloned());
            }
        }
        errors.extend(self.record_table().errors.iter().cloned());
        errors
    }

    /* ------------------------------------------------------------ lookup */

    /// Whether `stem` (a DLL base name, any case) is a Windows system DLL: one that has a family
    /// or that the import definitions the data was generated from describe.
    fn is_system_dll(&self, stem: &str) -> bool {
        let mut buffer = [0u8; 64];
        let lower = buffer.get_mut(..stem.len()).and_then(|lower| {
            lower.copy_from_slice(stem.as_bytes());
            lower.make_ascii_lowercase();
            std::str::from_utf8(lower).ok()
        });
        lower.is_some_and(|lower| self.system_dlls.get(lower).is_some())
            || self
                .families
                .iter()
                .any(|family| family.rule == Rule::Dll && family.name.eq_ignore_ascii_case(stem))
    }

    /// The class of the library an import names, and the import's C name.
    fn identify<'a>(&self, import_name: &'a str, library: Option<&'a str>) -> (CName<'a>, LibClass<'a>) {
        let name = c_name(self.abi, import_name);
        let class = match (library, name.version) {
            (Some(library), _) => classify(self.abi, library, |stem| self.is_system_dll(stem)),
            (None, Some(version)) => classify_version(version),
            (None, None) => LibClass::Any,
        };
        (name, class)
    }

    /// The first entry named `name` whose family `class` accepts. `family_of` gives the family
    /// of an entry, or `None` for an entry to pass over; `libc_only` restricts the choice to C
    /// library families (for aliases that only the C library defines).
    fn select(
        &self,
        chains: &Chains,
        family_of: impl Fn(u32) -> Option<u16>,
        name: &str,
        class: LibClass<'_>,
        libc_only: bool,
    ) -> Option<u32> {
        let family = |at: u32| self.families.get(family_of(at)? as usize);
        let rule_ok = |rule: Rule| !libc_only || rule == Rule::Libc;
        match class {
            LibClass::Unknown => None,
            LibClass::Any => {
                chains.iter(name).find(|&at| family(at).is_some_and(|family| rule_ok(family.rule)))
            }
            LibClass::Rule(rule) => {
                // Darwin's libSystem re-exports libunwind: the `_Unwind_*` entries of the C++
                // runtime family are imported from it.
                let unwind =
                    self.abi == Abi::DarwinArm64 && rule == Rule::Libc && name.starts_with("_Unwind_");
                let accepts = |family: &Family| {
                    (family.rule == rule || (unwind && family.rule == Rule::Cxx)) && rule_ok(family.rule)
                };
                chains.iter(name).find(|&at| family(at).is_some_and(accepts))
            }
            LibClass::WinSystem { stem, crt } => {
                let own = |family: &Family| match family.rule {
                    Rule::Libc => crt,
                    Rule::Dll => !crt && family.name.eq_ignore_ascii_case(stem),
                    _ => false,
                };
                let windows =
                    |family: &Family| matches!(family.rule, Rule::Libc | Rule::Dll) && rule_ok(family.rule);
                chains
                    .iter(name)
                    .find(|&at| family(at).is_some_and(|family| own(family) && rule_ok(family.rule)))
                    .or_else(|| chains.iter(name).find(|&at| family(at).is_some_and(windows)))
            }
        }
    }

    /// `select` on the name, then on the names the platform's C library treats as the same
    /// function: the Windows CRT's POSIX names with and without the leading underscore, glibc's
    /// `__isoc99_` / `__isoc23_` redirections and its `*64` large-file names (identical on LP64).
    fn select_with_aliases(
        &self,
        chains: &Chains,
        family_of: impl Fn(u32) -> Option<u16> + Copy,
        name: &str,
        class: LibClass<'_>,
    ) -> Option<u32> {
        if let Some(found) = self.select(chains, family_of, name, class, false) {
            return Some(found);
        }
        let alias = |alias: &str| self.select(chains, family_of, alias, class, true);
        match self.abi {
            Abi::Win64 => match name.strip_prefix('_') {
                Some(plain) if !plain.starts_with('_') => alias(plain),
                Some(_) => None,
                None => {
                    let mut buffer = [0u8; 96];
                    let bytes = name.as_bytes();
                    let underscored = buffer.get_mut(..bytes.len() + 1)?;
                    let (first, rest) = underscored.split_first_mut()?;
                    *first = b'_';
                    rest.copy_from_slice(bytes);
                    alias(std::str::from_utf8(underscored).ok()?)
                }
            },
            Abi::SysV => name
                .strip_prefix("__isoc99_")
                .or_else(|| name.strip_prefix("__isoc23_"))
                .or_else(|| name.strip_suffix("64"))
                .and_then(alias),
            Abi::DarwinArm64 => None,
        }
    }

    fn function(&self, name: &str, class: LibClass<'_>, declared_only: bool) -> Option<&FunctionEntry> {
        let family_of = |at: u32| {
            let entry = self.functions.get(at as usize)?;
            (entry.declared || !declared_only).then_some(entry.family)
        };
        let at = self.select_with_aliases(&self.function_names, family_of, name, class)?;
        self.functions.get(at as usize)
    }

    fn prototype(&self, entry: &FunctionEntry) -> Option<&Prototype> {
        let table = self.table(entry.family)?;
        table.protos.get(table.proto_names.get(entry.name)? as usize)
    }

    /// The prototype of an imported function. `import_name` is the name as the image's import or
    /// symbol table spells it (`__imp_CreateFileW`, `memcpy@GLIBC_2.14`, `_fopen$UNIX2003`);
    /// `library` is the DLL name, soname or install path the import is bound to, when the
    /// container says. An import bound to a library the data does not know has no prototype.
    pub fn lookup(&self, import_name: &str, library: Option<&str>) -> Option<&Prototype> {
        let (name, class) = self.identify(import_name, library);
        self.prototype(self.function(name.name, class, true)?)
    }

    /// The prototype declared under exactly the C name `name`, in family priority order: name
    /// evidence only, for symbols that are not imports.
    pub fn lookup_c_name(&self, name: &str) -> Option<&Prototype> {
        let entry = self
            .function_names
            .iter(name)
            .filter_map(|at| self.functions.get(at as usize))
            .find(|entry| entry.declared)?;
        self.prototype(entry)
    }

    /// The imported data symbol `import_name` (`stdout`, `environ`, `__stdoutp`), under the
    /// identity rules of [`Library::lookup`].
    pub fn variable(&self, import_name: &str, library: Option<&str>) -> Option<&Variable> {
        let (name, class) = self.identify(import_name, library);
        let family_of = |at: u32| self.variables.get(at as usize).map(|entry| entry.1);
        let at = self.select(&self.variable_names, family_of, name.name, class, false)?;
        let &(name, family) = self.variables.get(at as usize)?;
        let table = self.table(family)?;
        table.vars.get(table.var_names.get(name)? as usize)
    }

    /// Every prototype of the ABI, family by family in priority order. Decodes every table.
    pub fn prototypes(&self) -> impl Iterator<Item = &Prototype> {
        (0..self.families.len())
            .filter_map(|family| self.table(family as u16))
            .flat_map(|table| table.protos.iter())
    }

    /// Every data symbol of the ABI. Decodes every table.
    pub fn variables(&self) -> impl Iterator<Item = &Variable> {
        (0..self.families.len())
            .filter_map(|family| self.table(family as u16))
            .flat_map(|table| table.vars.iter())
    }

    /// The number of declared function names in the index (no table is decoded).
    pub fn function_count(&self) -> usize {
        self.functions.iter().filter(|entry| entry.declared).count()
    }

    /// The names of the families of this ABI, in priority order.
    pub fn families(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.families.iter().map(|family| family.name)
    }

    /// The table that holds the types of `prototype`. A `TypeId` is meaningful in its own table
    /// only: families are decoded independently of each other.
    pub fn types(&self, prototype: &Prototype) -> &TypeTable {
        self.family_types(prototype.family)
    }

    pub fn variable_types(&self, variable: &Variable) -> &TypeTable {
        self.family_types(variable.family)
    }

    fn family_types(&self, family: u16) -> &TypeTable {
        static EMPTY: OnceLock<TypeTable> = OnceLock::new();
        match self.table(family) {
            Some(table) => &table.types,
            None => EMPTY.get_or_init(|| TypeTable::new(Abi::SysV)),
        }
    }

    pub fn params(&self, prototype: &Prototype) -> &[Param] {
        let (start, len) = prototype.params;
        self.table(prototype.family)
            .and_then(|table| table.params.get(start as usize..(start + len) as usize))
            .unwrap_or(&[])
    }

    /// The family the declaration belongs to (`kernel32`, `crt`, `glibc`, `posix`...).
    pub fn family(&self, prototype: &Prototype) -> &'static str {
        self.families.get(prototype.family as usize).map_or("", |family| family.name)
    }

    fn file_header(&self, file: u16, header: u32) -> &'static str {
        self.files
            .get(file as usize)
            .and_then(|file| file.headers.get(header as usize))
            .copied()
            .unwrap_or("")
    }

    fn file_provenance(&self, file: u16) -> &'static str {
        self.files.get(file as usize).map_or("", |file| file.provenance)
    }

    /// The header (or cited source) that declares the function.
    pub fn header(&self, prototype: &Prototype) -> &'static str {
        self.file_header(prototype.file, prototype.header)
    }

    /// The provenance line of the table the declaration came from.
    pub fn provenance(&self, prototype: &Prototype) -> &'static str {
        self.file_provenance(prototype.file)
    }

    pub fn variable_family(&self, variable: &Variable) -> &'static str {
        self.families.get(variable.family as usize).map_or("", |family| family.name)
    }

    pub fn variable_header(&self, variable: &Variable) -> &'static str {
        self.file_header(variable.file, variable.header)
    }

    pub fn variable_provenance(&self, variable: &Variable) -> &'static str {
        self.file_provenance(variable.file)
    }

    /// The prototype as a C declaration: `HANDLE CreateFileW(LPCWSTR lpFileName, ...)`.
    pub fn declaration<'a>(&'a self, prototype: &'a Prototype) -> Declaration<'a> {
        Declaration { library: self, prototype }
    }

    /* ----------------------------------------------------------- records */

    /// The layout of the record `name` (`struct stat`) or of the record a typedef names (`FILE`).
    pub fn record(&self, name: &str) -> Option<&Record> {
        let table = self.record_table();
        let index = table.names.get(name).or_else(|| {
            // The macOS SDK spells POSIX types in prototypes as `__darwin_pthread_mutex_t`.
            table.names.get(name.strip_prefix("__darwin_")?)
        })?;
        table.records.get(index as usize)
    }

    /// The record a type of the table `types` denotes, through typedef names.
    pub fn record_of(&self, types: &TypeTable, ty: TypeId) -> Option<&Record> {
        let mut ty = ty;
        for _ in 0..64 {
            match types.get(ty) {
                Type::Record(name) => return self.record(types.name(name)),
                Type::Typedef { name, to } => match self.record(types.name(name)) {
                    Some(record) => return Some(record),
                    None => ty = to,
                },
                _ => return None,
            }
        }
        None
    }

    /// Every record layout of the ABI.
    pub fn records(&self) -> &[Record] {
        &self.record_table().records
    }

    /// The table that holds the field types of every record.
    pub fn record_types(&self) -> &TypeTable {
        &self.record_table().types
    }

    pub fn fields(&self, record: &Record) -> &[Field] {
        let (start, len) = record.fields;
        self.record_table().fields.get(start as usize..(start + len) as usize).unwrap_or(&[])
    }

    pub fn record_header(&self, record: &Record) -> &'static str {
        self.file_header(record.file, record.header)
    }

    pub fn record_provenance(&self, record: &Record) -> &'static str {
        self.file_provenance(record.file)
    }

    /// Size and alignment on this ABI of a type of the table `types`; `None` when it involves a
    /// record without a known layout or an array of unknown extent.
    pub fn layout(&self, types: &TypeTable, ty: TypeId) -> Option<Layout> {
        types.layout(ty, &|name| {
            let record = self.record(name)?;
            Some(Layout { size: u64::from(record.size?), align: record.align? })
        })
    }

    /* ---------------------------------------------------------- noreturn */

    /// Whether the imported function never returns: its declaration says so, or the data lists
    /// it as noreturn for its family. Same identity rules as [`Library::lookup`]; answered from
    /// the index, without decoding a table.
    pub fn is_noreturn(&self, import_name: &str, library: Option<&str>) -> bool {
        let (name, class) = self.identify(import_name, library);
        self.function(name.name, class, false).is_some_and(|entry| entry.noreturn)
    }

    /// Whether a function symbol (not an import: a local or statically linked function that kept
    /// its name) is known never to return. Name evidence only: a C name some table of this ABI
    /// declares noreturn, a listed runtime symbol (Go), or the Rust mangling of a panic path.
    pub fn is_noreturn_symbol(&self, symbol: &str) -> bool {
        let name = c_name(self.abi, symbol).name;
        let listed = |name: &str| {
            self.function_names
                .iter(name)
                .any(|at| self.functions.get(at as usize).is_some_and(|entry| entry.noreturn))
        };
        listed(name)
            || self.noreturn_symbols.get(symbol).is_some()
            || (["_R", "_ZN", "__R", "__ZN"].iter().any(|prefix| symbol.starts_with(prefix))
                && self.noreturn_rust_paths.iter().any(|path| rust_symbol_is(symbol, path)))
    }

    /// Whether the function (by import name) changes the floating-point control state
    /// (`fesetround`, `_controlfp`...): a call to it invalidates the default-environment premise.
    pub fn is_fp_env_writer(&self, import_name: &str) -> bool {
        self.fp_env_writers.get(c_name(self.abi, import_name).name).is_some()
    }

    /* --------------------------------------------------------- constants */

    pub(crate) fn constant_set_data(
        &self,
        function: &str,
        param: usize,
    ) -> Option<(ConstantKind, &'static str, &'static str)> {
        let args = self.constant_args.get(self.constant_arg_names.get(function)? as usize)?;
        let set = args.split(',').find_map(|arg| {
            let (index, set) = arg.split_once(':')?;
            (index.parse::<usize>().ok()? == param).then_some(set)
        })?;
        self.constant_sets.get(self.constant_set_names.get(set)? as usize).copied()
    }

    /// The value of the named constant in this ABI's headers (`O_CREAT`, `MEM_COMMIT`).
    pub fn constant(&self, name: &str) -> Option<i128> {
        self.constants.get(self.constant_names.get(name)? as usize).copied()
    }
}

/// Prints a prototype as a C declaration; see [`Library::declaration`].
pub struct Declaration<'a> {
    library: &'a Library,
    prototype: &'a Prototype,
}

impl fmt::Display for Declaration<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let types = self.library.types(self.prototype);
        let params = self.library.params(self.prototype);
        let mut list = String::new();
        for (index, param) in params.iter().enumerate() {
            if index > 0 {
                list.push_str(", ");
            }
            list.push_str(&types.display_named(param.ty, param.name).to_string());
        }
        if self.prototype.variadic {
            list.push_str(if params.is_empty() { "..." } else { ", ..." });
        } else if params.is_empty() {
            list.push_str("void");
        }
        let declarator = format!("{}({list})", self.prototype.name);
        write!(f, "{}", types.display_named(self.prototype.ret, &declarator))
    }
}
