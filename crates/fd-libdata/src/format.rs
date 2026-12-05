//! The text format of the data files: a line reader that decodes rows into typed items and the
//! writer that prints an item back to the exact line it came from. docs/internals/LIBDATA.md describes the
//! format; the round-trip test in `tests/` holds reader and writer to each other.

use std::fmt::Write as _;

use crate::abi::{Abi, FloatKind, IntKind};
use crate::ctype::{Type, TypeId, TypeTable};
use crate::hash::{FxMap, StrIndex};

/// How a library named in an import identifies a family of declarations (see `families.rs`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Rule {
    /// The platform C library: glibc sonames, Darwin libSystem, the Windows CRT DLLs.
    Libc,
    /// The C++ runtime: libstdc++ / libc++abi / libgcc_s and their Windows and Darwin names.
    Cxx,
    Objc,
    CoreFoundation,
    SwiftCore,
    SwiftConcurrency,
    /// A Windows DLL whose base name is the family name.
    Dll,
}

const RULES: [(&str, Rule); 7] = [
    ("libc", Rule::Libc),
    ("cxx", Rule::Cxx),
    ("objc", Rule::Objc),
    ("corefoundation", Rule::CoreFoundation),
    ("swift-core", Rule::SwiftCore),
    ("swift-concurrency", Rule::SwiftConcurrency),
    ("dll", Rule::Dll),
];

/// The part of a file a row belongs to; it decides how the row is read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Section {
    /// Before the first section directive: only metadata lines and typedef definitions.
    Preamble,
    /// Prototypes and data symbols of one family, for the ABIs flagged (indexed as `Abi::ALL`).
    Family {
        name: &'static str,
        abis: [bool; 3],
        rule: Rule,
    },
    /// Names of one family that never return although their header declaration does not say so.
    NoReturn {
        family: &'static str,
    },
    Records(Abi),
    Constants(Abi),
    ConstantSets,
    ConstantArgs,
    /// Scalars behind ABI-dependent typedef names, one column per listed ABI.
    AbiTypedefs([Abi; 3]),
    /// A plain list of names (`fp-env-writers`, `noreturn-symbols`).
    Names(&'static str),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Param {
    pub name: &'static str,
    pub ty: TypeId,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Field {
    pub name: &'static str,
    pub offset: u32,
    pub ty: TypeId,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ArgRuleKind {
    /// The parameter is a `printf` format string describing the variadic arguments.
    PrintfFormat,
    /// The parameter is a `scanf` format string.
    ScanfFormat,
    /// The parameter is `open`'s flag word: `O_CREAT` / `O_TMPFILE` add one `mode_t` argument.
    OpenFlags,
}

/// The fixed parameter that determines the variadic arguments of a call.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ArgRule {
    pub kind: ArgRuleKind,
    pub param: u8,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct ProtoFlags {
    pub noreturn: bool,
    pub variadic: bool,
    pub rule: Option<ArgRule>,
    /// `alloc_size` parameters: the result is null or a fresh object of their product in bytes.
    pub alloc_size: [Option<u8>; 2],
    /// A Swift runtime entry: its calling convention is not the platform C convention.
    pub swift: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConstantKind {
    /// Exactly one name per value.
    Values,
    /// An OR of names; `fields` are value fields inside the word (`O_ACCMODE`).
    Flags,
    /// No names: a file mode, printed in octal.
    Octal,
}

/// One decoded line. Slices borrow the reader's scratch storage until the next [`Reader::read`].
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Item<'r> {
    /// `!key value`: `fd-libdata`, `provenance`, `origin`, `generator`.
    Meta {
        key: &'static str,
        value: &'static str,
    },
    /// `!headers ...`: the header paths rows refer to by index.
    Headers(&'r [&'static str]),
    Section(Section),
    /// `#name=type`. The type is `None` unless the reader decodes every typedef
    /// ([`Reader::decode_all_typedefs`]): by default one is decoded when a row first uses it.
    Typedef {
        name: &'static str,
        ty: Option<TypeId>,
    },
    /// `name|return|name:type,...|flags|header`.
    Proto {
        name: &'static str,
        ret: TypeId,
        params: &'r [Param],
        flags: ProtoFlags,
        header: u32,
    },
    /// `=name|type|flags|header`: an imported data symbol. `is_const`: the object itself is const.
    Var {
        name: &'static str,
        ty: TypeId,
        is_const: bool,
        header: u32,
    },
    /// `=name|target` in a records section: `name` is a typedef of the record `target`.
    RecordAlias {
        name: &'static str,
        target: &'static str,
    },
    /// `name|size|align|s or u|header|name:offset:type,...`; size and alignment 0 mean unknown.
    Record {
        name: &'static str,
        size: u32,
        align: u32,
        is_union: bool,
        header: u32,
        fields: &'r [Field],
    },
    /// `NAME=hex` or `NAME=-hex`.
    Constant {
        name: &'static str,
        value: i128,
    },
    /// `set|kind|name,...|mask:name,...;...`.
    ConstantSet {
        name: &'static str,
        kind: ConstantKind,
        names: &'static str,
        fields: &'static str,
    },
    /// `function|index:set,...`.
    ConstantArgs {
        function: &'static str,
        args: &'static str,
    },
    /// `name|a|b|c`: the integer behind a typedef on each ABI of the section.
    AbiTypedef {
        name: &'static str,
        kinds: [IntKind; 3],
    },
    /// `name` or `name|note` in a `!names` or `!noreturn` section.
    Name {
        name: &'static str,
        note: Option<&'static str>,
    },
}

/// A line the reader could not decode.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LineError {
    /// 1-based, counted from where the reader started.
    pub line: u32,
    /// Where the line starts in the text.
    pub offset: usize,
    pub message: String,
}

/// Integer kinds behind ABI-dependent typedef names (`$mode_t;`), per ABI in `Abi::ALL` order.
#[derive(Default)]
pub struct AbiTypedefs {
    kinds: FxMap<&'static str, [IntKind; 3]>,
}

impl AbiTypedefs {
    pub fn insert(&mut self, name: &'static str, section: [Abi; 3], kinds: [IntKind; 3]) {
        let mut by_abi = [IntKind::Int; 3];
        for (abi, kind) in section.into_iter().zip(kinds) {
            by_abi[abi.index()] = kind;
        }
        self.kinds.insert(name, by_abi);
    }

    pub fn get(&self, name: &str, abi: Abi) -> Option<IntKind> {
        self.kinds.get(name).map(|kinds| kinds[abi.index()])
    }
}

/// The `#name=type` definitions of one file: typedef name to the code of its target.
#[derive(Default)]
pub struct TypedefDefs {
    codes: FxMap<&'static str, &'static str>,
}

impl TypedefDefs {
    /// Collects the definitions of a file. They precede its first section: the scan stops at
    /// the first row.
    pub fn scan(text: &'static str) -> Self {
        let mut defs = TypedefDefs::default();
        for line in text.lines() {
            match line.as_bytes().first() {
                Some(b'#') => {
                    if let Some((name, code)) = line.get(1..).and_then(|rest| rest.split_once('=')) {
                        defs.codes.insert(name, code);
                    }
                }
                Some(b'!') => {}
                _ => break,
            }
        }
        defs
    }
}

/// Where a reader finds typedef definitions: its own scan of the file (made when a type code
/// first names a typedef, since definitions may follow their uses) or a scan shared by the
/// readers of several sections of one file.
enum Defs<'c> {
    Unscanned,
    Own(TypedefDefs),
    Shared(&'c TypedefDefs),
}

/// Reads one data file line by line: [`Reader::read`] decodes the next line, [`Reader::item`]
/// returns it. Types are interned into the `TypeTable` given to `read`; a type code is decoded
/// once per file and remembered by its text.
pub struct Reader<'c> {
    text: &'static str,
    at: usize,
    line: u32,
    abi_typedefs: &'c AbiTypedefs,
    section: Section,
    headers: Vec<&'static str>,
    defs: Defs<'c>,
    /// Typedefs this reader resolved; `None` while one is being resolved (a cycle guard).
    resolved: FxMap<&'static str, Option<TypeId>>,
    decode_all_typedefs: bool,
    /// Stop at the first directive: the reader was created for the rows of one section.
    one_section: bool,
    decoded: StrIndex<'static>,
    decoded_types: Vec<TypeId>,
    /// The last decoded item, its slices left empty: `item` points them at the vectors below.
    current: Option<Item<'static>>,
    params: Vec<Param>,
    fields: Vec<Field>,
}

/// A decoded value, or why its line does not decode.
pub type Decoded<T> = Result<T, String>;

impl<'c> Reader<'c> {
    pub fn new(text: &'static str, abi_typedefs: &'c AbiTypedefs) -> Self {
        Reader {
            text,
            at: 0,
            line: 0,
            abi_typedefs,
            section: Section::Preamble,
            headers: Vec::new(),
            defs: Defs::Unscanned,
            resolved: FxMap::default(),
            decode_all_typedefs: false,
            one_section: false,
            decoded: StrIndex::with_capacity(64),
            decoded_types: Vec::new(),
            current: None,
            params: Vec::new(),
            fields: Vec::new(),
        }
    }

    /// A reader of the rows of one section: `start` is the offset in `text` of the line after the
    /// section's directive, `headers` and `defs` are the file's header list and typedef
    /// definitions. [`Reader::read`] ends at the next directive.
    pub fn for_section(
        text: &'static str,
        section: Section,
        start: usize,
        headers: &[&'static str],
        defs: &'c TypedefDefs,
        abi_typedefs: &'c AbiTypedefs,
    ) -> Self {
        let mut reader = Reader::new(text, abi_typedefs);
        reader.at = start;
        reader.section = section;
        reader.headers.extend_from_slice(headers);
        reader.defs = Defs::Shared(defs);
        reader.one_section = true;
        reader
    }

    /// Makes the reader decode every typedef definition as its line is read, used or not, so
    /// that the line can be written back from the type.
    pub fn decode_all_typedefs(mut self) -> Self {
        self.decode_all_typedefs = true;
        self
    }

    /// The code a `#name=` line of the file gives `name`.
    fn typedef_code(&mut self, name: &str) -> Option<&'static str> {
        if matches!(self.defs, Defs::Unscanned) {
            self.defs = Defs::Own(TypedefDefs::scan(self.text));
        }
        match &self.defs {
            Defs::Own(defs) => defs.codes.get(name).copied(),
            Defs::Shared(defs) => defs.codes.get(name).copied(),
            Defs::Unscanned => None,
        }
    }

    /// The header list of the file, once its `!headers` line was read.
    pub fn headers(&self) -> &[&'static str] {
        &self.headers
    }

    /// Whether the file defines `name` with a `#name=` line (else a typedef is an ABI typedef).
    pub fn defines_typedef(&self, name: &str) -> bool {
        self.resolved.contains_key(name)
    }

    fn next_line(&mut self) -> Option<&'static str> {
        let rest = self.text.get(self.at..).filter(|rest| !rest.is_empty())?;
        let end = rest.find('\n').unwrap_or(rest.len());
        self.at += (end + 1).min(rest.len());
        self.line += 1;
        rest.get(..end).map(|line| line.trim_end_matches('\r'))
    }

    /// Skips the rows of the current section: the next item is the next directive.
    pub fn skip_section(&mut self) {
        while self.text.as_bytes().get(self.at).is_some_and(|&byte| byte != b'!') {
            self.next_line();
        }
    }

    /// Decodes the next line. `Ok(false)` at the end of the file; after an error the reader is
    /// positioned on the following line and [`Reader::item`] is `None`.
    pub fn read(&mut self, types: &mut TypeTable) -> Result<bool, LineError> {
        self.current = None;
        if self.one_section && self.text.as_bytes().get(self.at) == Some(&b'!') {
            return Ok(false);
        }
        let offset = self.at;
        let Some(line) = self.next_line() else { return Ok(false) };
        match self.decode_line(types, line) {
            Ok(item) => {
                self.current = Some(item);
                Ok(true)
            }
            Err(message) => Err(LineError { line: self.line, offset, message }),
        }
    }

    /// The item of the line the last successful [`Reader::read`] decoded.
    pub fn item(&self) -> Option<Item<'_>> {
        Some(match self.current? {
            Item::Headers(_) => Item::Headers(&self.headers),
            Item::Proto { name, ret, flags, header, .. } => {
                Item::Proto { name, ret, params: &self.params, flags, header }
            }
            Item::Record { name, size, align, is_union, header, .. } => {
                Item::Record { name, size, align, is_union, header, fields: &self.fields }
            }
            other => other,
        })
    }

    fn decode_line(&mut self, types: &mut TypeTable, line: &'static str) -> Decoded<Item<'static>> {
        if let Some(directive) = line.strip_prefix('!') {
            return self.directive(directive);
        }
        if let Some(definition) = line.strip_prefix('#') {
            let (name, _) = definition.split_once('=').ok_or("typedef line without `=`")?;
            if self.section != Section::Preamble {
                return Err("typedef definition after the first section".into());
            }
            let ty = if self.decode_all_typedefs { Some(self.typedef(types, name, 0)?) } else { None };
            return Ok(Item::Typedef { name, ty });
        }
        match self.section {
            Section::Preamble => Err("row before the first section directive".into()),
            Section::Family { .. } => match line.strip_prefix('=') {
                Some(variable) => self.variable(types, variable),
                None => self.prototype(types, line),
            },
            Section::Records(_) => match line.strip_prefix('=') {
                Some(alias) => {
                    let (name, target) = alias.split_once('|').ok_or("alias without `|`")?;
                    Ok(Item::RecordAlias { name, target })
                }
                None => self.record(types, line),
            },
            Section::Constants(_) => {
                let (name, value) = parse_constant(line)?;
                Ok(Item::Constant { name, value })
            }
            Section::ConstantSets => {
                let (name, kind, names, fields) = parse_constant_set(line)?;
                Ok(Item::ConstantSet { name, kind, names, fields })
            }
            Section::ConstantArgs => {
                let [function, args] = split(line)?;
                Ok(Item::ConstantArgs { function, args })
            }
            Section::AbiTypedefs(_) => {
                let [name, a, b, c] = split(line)?;
                Ok(Item::AbiTypedef { name, kinds: [int_code(a)?, int_code(b)?, int_code(c)?] })
            }
            Section::Names(_) | Section::NoReturn { .. } => Ok(match line.split_once('|') {
                Some((name, note)) => Item::Name { name, note: Some(note) },
                None => Item::Name { name: line, note: None },
            }),
        }
    }

    fn directive(&mut self, directive: &'static str) -> Decoded<Item<'static>> {
        Ok(match parse_directive(directive)? {
            Directive::Meta { key, value } => Item::Meta { key, value },
            Directive::Headers(list) => {
                self.headers.clear();
                self.headers.extend(header_list(list));
                Item::Headers(&[])
            }
            Directive::Section(section) => {
                self.section = section;
                Item::Section(section)
            }
        })
    }

    fn header(&self, text: &str) -> Decoded<u32> {
        let index = u32::from_str_radix(text, 36).map_err(|_| "header index is not base 36")?;
        if (index as usize) < self.headers.len() {
            Ok(index)
        } else {
            Err(format!("header index {index} out of range"))
        }
    }

    /// `name|return|name:type,...|flags|header`. This is nearly every line of the data, so the
    /// row is cut in one pass over its bytes instead of with the generic splitters.
    fn prototype(&mut self, types: &mut TypeTable, line: &'static str) -> Decoded<Item<'static>> {
        let bytes = line.as_bytes();
        let cell = |from: usize| -> Decoded<usize> {
            let rest = bytes.get(from..).unwrap_or(&[]);
            rest.iter()
                .position(|&byte| byte == b'|')
                .map(|at| from + at)
                .ok_or_else(|| "expected 5 cells".into())
        };
        let text = |from: usize, to: usize| line.get(from..to).unwrap_or("");
        let name_end = cell(0)?;
        let ret_end = cell(name_end + 1)?;
        let ret = self.decode(types, text(name_end + 1, ret_end))?;
        self.params.clear();
        let mut at = ret_end + 1;
        while bytes.get(at) != Some(&b'|') {
            let rest = bytes.get(at..).unwrap_or(&[]);
            let colon = at + rest.iter().position(|&byte| byte == b':').ok_or("parameter without `:`")?;
            let rest = bytes.get(colon..).unwrap_or(&[]);
            let end = colon
                + rest.iter().position(|&byte| byte == b',' || byte == b'|').ok_or("expected 5 cells")?;
            let ty = self.decode(types, text(colon + 1, end))?;
            self.params.push(Param { name: text(at, colon), ty });
            at = if bytes.get(end) == Some(&b',') { end + 1 } else { end };
            if at > end && matches!(bytes.get(at), Some(b'|') | None) {
                return Err("parameter without `:`".into());
            }
        }
        let flags_end = cell(at + 1)?;
        let flags = proto_flags(text(at + 1, flags_end))?;
        let header = text(flags_end + 1, line.len());
        if header.contains('|') {
            return Err("expected 5 cells".into());
        }
        let header = self.header(header)?;
        Ok(Item::Proto { name: text(0, name_end), ret, params: &[], flags, header })
    }

    fn variable(&mut self, types: &mut TypeTable, line: &'static str) -> Decoded<Item<'static>> {
        let [name, ty, flags, header] = split(line)?;
        let is_const = match flags {
            "" => false,
            "c" => true,
            _ => return Err(format!("unknown variable flags `{flags}`")),
        };
        Ok(Item::Var { name, ty: self.decode(types, ty)?, is_const, header: self.header(header)? })
    }

    fn record(&mut self, types: &mut TypeTable, line: &'static str) -> Decoded<Item<'static>> {
        let [name, size, align, kind, header, fields] = split(line)?;
        let number = |text: &str| text.parse::<u32>().map_err(|_| format!("`{text}` is not a number"));
        let is_union = match kind {
            "s" => false,
            "u" => true,
            _ => return Err(format!("record kind `{kind}`")),
        };
        self.fields.clear();
        if !fields.is_empty() {
            for field in fields.split(',') {
                let mut parts = field.splitn(3, ':');
                let (Some(name), Some(offset), Some(code)) = (parts.next(), parts.next(), parts.next())
                else {
                    return Err("field is not `name:offset:type`".into());
                };
                let ty = self.decode(types, code)?;
                self.fields.push(Field { name, offset: number(offset)?, ty });
            }
        }
        Ok(Item::Record {
            name,
            size: number(size)?,
            align: number(align)?,
            is_union,
            header: self.header(header)?,
            fields: &[],
        })
    }

    /// Decodes one complete type code.
    fn decode(&mut self, types: &mut TypeTable, code: &'static str) -> Decoded<TypeId> {
        if let Some(&ty) = self.decoded.get(code).and_then(|at| self.decoded_types.get(at as usize)) {
            return Ok(ty);
        }
        let mut at = 0;
        let ty = self.parse(types, code, &mut at, 0)?;
        if at != code.len() {
            return Err(format!("trailing text in type code `{code}`"));
        }
        self.decoded.insert(code, self.decoded_types.len() as u32);
        self.decoded_types.push(ty);
        Ok(ty)
    }

    fn typedef(&mut self, types: &mut TypeTable, name: &'static str, depth: u32) -> Decoded<TypeId> {
        match self.resolved.get(name) {
            Some(Some(ty)) => return Ok(*ty),
            Some(None) => return Err(format!("typedef `{name}` refers to itself")),
            None => {}
        }
        let Some(code) = self.typedef_code(name) else {
            return Err(format!("typedef `{name}` is not defined in this file"));
        };
        self.resolved.insert(name, None);
        let mut at = 0;
        let to = self.parse(types, code, &mut at, depth + 1)?;
        if at != code.len() {
            return Err(format!("trailing text in typedef `{name}`"));
        }
        let name_symbol = types.symbol_static(name);
        let ty = types.intern(Type::Typedef { name: name_symbol, to });
        self.resolved.insert(name, Some(ty));
        Ok(ty)
    }

    fn parse(
        &mut self,
        types: &mut TypeTable,
        code: &'static str,
        at: &mut usize,
        depth: u32,
    ) -> Decoded<TypeId> {
        if depth > 48 {
            return Err(format!("type code `{code}` nests too deeply"));
        }
        let bytes = code.as_bytes();
        let byte = *bytes.get(*at).ok_or_else(|| format!("type code `{code}` ends early"))?;
        *at += 1;
        // `Name;` after a sigil.
        let name = |at: &mut usize| -> Decoded<&'static str> {
            let rest = code.get(*at..).unwrap_or("");
            let end = rest.find(';').ok_or_else(|| format!("unterminated name in `{code}`"))?;
            *at += end + 1;
            Ok(rest.get(..end).unwrap_or(""))
        };
        let ty = match byte {
            b'*' | b'^' => {
                let to = self.parse(types, code, at, depth + 1)?;
                Type::Pointer { to, const_pointee: byte == b'^' }
            }
            b'[' => {
                let rest = code.get(*at..).unwrap_or("");
                let end = rest.find(']').ok_or_else(|| format!("unterminated array in `{code}`"))?;
                let digits = rest.get(..end).unwrap_or("");
                let count = if digits.is_empty() {
                    None
                } else {
                    Some(digits.parse::<u32>().map_err(|_| format!("array extent in `{code}`"))?)
                };
                *at += end + 1;
                Type::Array { of: self.parse(types, code, at, depth + 1)?, count }
            }
            b'@' => Type::Record(types.symbol_static(name(at)?)),
            b'%' => {
                let tag = types.symbol_static(name(at)?);
                let letter = bytes.get(*at).copied().unwrap_or(0);
                *at += 1;
                match scalar(letter) {
                    Some(Type::Int(underlying)) => Type::Enum { name: tag, underlying },
                    _ => return Err(format!("enum without an integer type in `{code}`")),
                }
            }
            b'#' => return self.typedef(types, name(at)?, depth),
            b'$' => {
                let name = name(at)?;
                let kind = self
                    .abi_typedefs
                    .get(name, types.abi())
                    .ok_or_else(|| format!("unknown ABI typedef `{name}`"))?;
                let to = types.intern(Type::Int(kind));
                Type::Typedef { name: types.symbol_static(name), to }
            }
            b'(' => {
                let ret = self.parse(types, code, at, depth + 1)?;
                let mut params = Vec::new();
                let (variadic, prototyped) = loop {
                    match bytes.get(*at) {
                        Some(b')') => break (false, true),
                        Some(b'.') => break (true, true),
                        Some(b'?') => break (false, false),
                        Some(_) => params.push(self.parse(types, code, at, depth + 1)?),
                        None => return Err(format!("unterminated function type in `{code}`")),
                    }
                };
                *at += if variadic || !prototyped { 2 } else { 1 };
                if bytes.get(*at - 1) != Some(&b')') {
                    return Err(format!("function type in `{code}` does not close"));
                }
                Type::FnPtr(Some(types.intern_sig(ret, &params, variadic, prototyped)))
            }
            letter => scalar(letter).ok_or_else(|| format!("unknown type code `{}`", letter as char))?,
        };
        Ok(types.intern(ty))
    }
}

/// `NAME=hex` or `NAME=-hex`.
pub fn parse_constant(line: &'static str) -> Decoded<(&'static str, i128)> {
    let (name, value) = line.split_once('=').ok_or("constant without `=`")?;
    let (negative, digits) = match value.strip_prefix('-') {
        Some(digits) => (true, digits),
        None => (false, value),
    };
    let magnitude = i128::from_str_radix(digits, 16).map_err(|_| "constant is not hexadecimal")?;
    Ok((name, if negative { -magnitude } else { magnitude }))
}

/// `set|kind|name,...|mask:name,...;...`.
pub fn parse_constant_set(
    line: &'static str,
) -> Decoded<(&'static str, ConstantKind, &'static str, &'static str)> {
    let [name, kind, names, fields] = split(line)?;
    let kind = match kind {
        "values" => ConstantKind::Values,
        "flags" => ConstantKind::Flags,
        "octal" => ConstantKind::Octal,
        _ => return Err(format!("unknown constant set kind `{kind}`")),
    };
    Ok((name, kind, names, fields))
}

/// A `!` line, without the `!`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Directive {
    Meta {
        key: &'static str,
        value: &'static str,
    },
    /// The space-separated header list; see [`header_list`].
    Headers(&'static str),
    Section(Section),
}

/// The entries of a `!headers` line. An empty entry (a declaration without a known header)
/// keeps its index.
pub fn header_list(list: &'static str) -> impl Iterator<Item = &'static str> {
    list.split(' ').filter(move |_| !list.is_empty())
}

pub fn parse_directive(directive: &'static str) -> Result<Directive, String> {
    let (key, value) = directive.split_once(' ').unwrap_or((directive, ""));
    let abi = |name: &str| Abi::from_name(name).ok_or_else(|| format!("unknown ABI `{name}`"));
    Ok(Directive::Section(match key {
        "headers" => return Ok(Directive::Headers(value)),
        "family" => {
            let mut words = value.split(' ');
            let (Some(name), Some(abi_list), Some(rule), None) =
                (words.next(), words.next(), words.next(), words.next())
            else {
                return Err("expected `!family name abis rule`".into());
            };
            let mut abis = [false; 3];
            for name in abi_list.split(',') {
                abis[abi(name)?.index()] = true;
            }
            let rule = RULES
                .iter()
                .find(|(text, _)| *text == rule)
                .map(|(_, rule)| *rule)
                .ok_or_else(|| format!("unknown library rule `{rule}`"))?;
            Section::Family { name, abis, rule }
        }
        "noreturn" => Section::NoReturn { family: value },
        "records" => Section::Records(abi(value)?),
        "constants" => Section::Constants(abi(value)?),
        "constant-sets" => Section::ConstantSets,
        "constant-args" => Section::ConstantArgs,
        "abi-typedefs" => {
            let mut names = value.split(',');
            let (Some(a), Some(b), Some(c), None) = (names.next(), names.next(), names.next(), names.next())
            else {
                return Err("expected three ABIs".into());
            };
            Section::AbiTypedefs([abi(a)?, abi(b)?, abi(c)?])
        }
        "names" => Section::Names(value),
        _ => return Ok(Directive::Meta { key, value }),
    }))
}

/// Splits a row into exactly `N` `|`-separated cells.
fn split<const N: usize>(line: &'static str) -> Decoded<[&'static str; N]> {
    let mut cells = [""; N];
    let mut parts = line.split('|');
    for cell in &mut cells {
        *cell = parts.next().ok_or_else(|| format!("expected {N} cells"))?;
    }
    if parts.next().is_some() {
        return Err(format!("expected {N} cells"));
    }
    Ok(cells)
}

const SCALARS: [(u8, Type); 23] = [
    (b'v', Type::Void),
    (b'c', Type::Int(IntKind::Char)),
    (b'a', Type::Int(IntKind::SChar)),
    (b'h', Type::Int(IntKind::UChar)),
    (b's', Type::Int(IntKind::Short)),
    (b't', Type::Int(IntKind::UShort)),
    (b'i', Type::Int(IntKind::Int)),
    (b'u', Type::Int(IntKind::UInt)),
    (b'l', Type::Int(IntKind::Long)),
    (b'm', Type::Int(IntKind::ULong)),
    (b'q', Type::Int(IntKind::LongLong)),
    (b'r', Type::Int(IntKind::ULongLong)),
    (b'j', Type::Int(IntKind::Int64)),
    (b'k', Type::Int(IntKind::UInt64)),
    (b'f', Type::Float(FloatKind::Float)),
    (b'd', Type::Float(FloatKind::Double)),
    (b'e', Type::Float(FloatKind::LongDouble)),
    (b'o', Type::Bool),
    (b'w', Type::Int(IntKind::WChar)),
    (b'z', Type::Int(IntKind::SizeT)),
    (b'y', Type::Int(IntKind::SSizeT)),
    (b'p', Type::FnPtr(None)),
    (b'x', Type::VaList),
];

fn scalar(letter: u8) -> Option<Type> {
    SCALARS.iter().find(|(code, _)| *code == letter).map(|(_, ty)| *ty)
}

fn scalar_code(ty: Type) -> Option<char> {
    SCALARS.iter().find(|(_, scalar)| *scalar == ty).map(|(code, _)| *code as char)
}

fn int_code(text: &str) -> Decoded<IntKind> {
    match text.as_bytes() {
        [letter] => match scalar(*letter) {
            Some(Type::Int(kind)) => Ok(kind),
            _ => Err(format!("`{text}` is not an integer code")),
        },
        _ => Err(format!("`{text}` is not an integer code")),
    }
}

fn proto_flags(text: &str) -> Decoded<ProtoFlags> {
    let mut flags = ProtoFlags::default();
    if text.is_empty() {
        return Ok(flags);
    }
    let mut bytes = text.bytes().peekable();
    while let Some(byte) = bytes.next() {
        let mut index = || -> Decoded<u8> {
            let mut value: Option<u8> = None;
            while let Some(digit) = bytes.peek().copied().filter(u8::is_ascii_digit) {
                bytes.next();
                value = Some(
                    value
                        .unwrap_or(0)
                        .checked_mul(10)
                        .and_then(|v| v.checked_add(digit - b'0'))
                        .ok_or("index")?,
                );
            }
            value.ok_or_else(|| format!("flag `{}` needs a parameter index", byte as char))
        };
        let rule = |kind, param| Some(ArgRule { kind, param });
        match byte {
            b'n' => flags.noreturn = true,
            b'v' => flags.variadic = true,
            b'S' => flags.swift = true,
            b'f' => flags.rule = rule(ArgRuleKind::PrintfFormat, index()?),
            b's' => flags.rule = rule(ArgRuleKind::ScanfFormat, index()?),
            b'o' => flags.rule = rule(ArgRuleKind::OpenFlags, index()?),
            b'a' => {
                let slot = flags.alloc_size.iter_mut().find(|slot| slot.is_none());
                *slot.ok_or("more than two alloc_size parameters")? = Some(index()?);
            }
            _ => return Err(format!("unknown prototype flag `{}`", byte as char)),
        }
    }
    Ok(flags)
}

/* ------------------------------------------------------------------ writer */

/// Appends the type code of `ty`. `reader` is the reader of the file the type came from: it tells
/// a typedef the file defines (`#name;`) from an ABI typedef (`$name;`).
pub fn write_type(out: &mut String, types: &TypeTable, ty: TypeId, reader: &Reader<'_>) {
    let ty = types.get(ty);
    if let Some(code) = scalar_code(ty) {
        out.push(code);
        return;
    }
    match ty {
        Type::Pointer { to, const_pointee } => {
            out.push(if const_pointee { '^' } else { '*' });
            write_type(out, types, to, reader);
        }
        Type::Array { of, count } => {
            out.push('[');
            if let Some(count) = count {
                let _ = write!(out, "{count}");
            }
            out.push(']');
            write_type(out, types, of, reader);
        }
        Type::Record(name) => {
            let _ = write!(out, "@{};", types.name(name));
        }
        Type::Enum { name, underlying } => {
            let code = scalar_code(Type::Int(underlying)).unwrap_or('i');
            let _ = write!(out, "%{};{code}", types.name(name));
        }
        Type::Typedef { name, .. } => {
            let name = types.name(name);
            let sigil = if reader.defines_typedef(name) { '#' } else { '$' };
            let _ = write!(out, "{sigil}{name};");
        }
        Type::FnPtr(Some(sig)) => {
            let Some(sig) = types.sig(sig) else { return };
            out.push('(');
            write_type(out, types, sig.ret, reader);
            for &param in types.sig_params(sig) {
                write_type(out, types, param, reader);
            }
            out.push_str(match (sig.variadic, sig.prototyped) {
                (true, _) => ".)",
                (false, false) => "?)",
                (false, true) => ")",
            });
        }
        // Scalars were written above.
        _ => {}
    }
}

fn write_flags(out: &mut String, flags: ProtoFlags) {
    if flags.noreturn {
        out.push('n');
    }
    if flags.variadic {
        out.push('v');
    }
    if let Some(rule) = flags.rule {
        let letter = match rule.kind {
            ArgRuleKind::PrintfFormat => 'f',
            ArgRuleKind::ScanfFormat => 's',
            ArgRuleKind::OpenFlags => 'o',
        };
        let _ = write!(out, "{letter}{}", rule.param);
    }
    for param in flags.alloc_size.into_iter().flatten() {
        let _ = write!(out, "a{param}");
    }
    if flags.swift {
        out.push('S');
    }
}

fn write_base36(out: &mut String, mut value: u32) {
    let mut digits = [0u8; 8];
    let mut count = 0;
    loop {
        digits[count] = char::from_digit(value % 36, 36).map_or(b'0', |digit| digit as u8);
        count += 1;
        value /= 36;
        if value == 0 {
            break;
        }
    }
    out.extend(digits[..count].iter().rev().map(|&digit| digit as char));
}

/// Appends the line `item` was read from (without the newline). `reader` must be the reader that
/// produced the item.
pub fn write_item(out: &mut String, item: &Item<'_>, types: &TypeTable, reader: &Reader<'_>) {
    let abi_list = |out: &mut String, abis: &[Abi]| {
        for (index, abi) in abis.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(abi.name());
        }
    };
    match *item {
        Item::Meta { key, value } => {
            let _ = write!(out, "!{key}");
            if !value.is_empty() {
                let _ = write!(out, " {value}");
            }
        }
        Item::Headers(headers) => {
            out.push_str("!headers");
            if !headers.is_empty() {
                let _ = write!(out, " {}", headers.join(" "));
            }
        }
        Item::Section(section) => match section {
            Section::Preamble => {}
            Section::Family { name, abis, rule } => {
                let _ = write!(out, "!family {name} ");
                let listed: Vec<Abi> = Abi::ALL.into_iter().filter(|abi| abis[abi.index()]).collect();
                // The files list ABIs in name order.
                let mut listed = listed;
                listed.sort_by_key(|abi| abi.name());
                abi_list(out, &listed);
                let rule = RULES.iter().find(|(_, known)| *known == rule).map_or("", |(text, _)| text);
                let _ = write!(out, " {rule}");
            }
            Section::NoReturn { family } => {
                let _ = write!(out, "!noreturn {family}");
            }
            Section::Records(abi) => {
                let _ = write!(out, "!records {}", abi.name());
            }
            Section::Constants(abi) => {
                let _ = write!(out, "!constants {}", abi.name());
            }
            Section::ConstantSets => out.push_str("!constant-sets"),
            Section::ConstantArgs => out.push_str("!constant-args"),
            Section::AbiTypedefs(abis) => {
                out.push_str("!abi-typedefs ");
                abi_list(out, &abis);
            }
            Section::Names(list) => {
                let _ = write!(out, "!names {list}");
            }
        },
        Item::Typedef { name, ty } => {
            let _ = write!(out, "#{name}=");
            if let Some(Type::Typedef { to, .. }) = ty.map(|ty| types.get(ty)) {
                write_type(out, types, to, reader);
            }
        }
        Item::Proto { name, ret, params, flags, header } => {
            let _ = write!(out, "{name}|");
            write_type(out, types, ret, reader);
            out.push('|');
            for (index, param) in params.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                let _ = write!(out, "{}:", param.name);
                write_type(out, types, param.ty, reader);
            }
            out.push('|');
            write_flags(out, flags);
            out.push('|');
            write_base36(out, header);
        }
        Item::Var { name, ty, is_const, header } => {
            let _ = write!(out, "={name}|");
            write_type(out, types, ty, reader);
            out.push_str(if is_const { "|c|" } else { "||" });
            write_base36(out, header);
        }
        Item::RecordAlias { name, target } => {
            let _ = write!(out, "={name}|{target}");
        }
        Item::Record { name, size, align, is_union, header, fields } => {
            let _ = write!(out, "{name}|{size}|{align}|{}|", if is_union { 'u' } else { 's' });
            write_base36(out, header);
            out.push('|');
            for (index, field) in fields.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                let _ = write!(out, "{}:{}:", field.name, field.offset);
                write_type(out, types, field.ty, reader);
            }
        }
        Item::Constant { name, value } => {
            let sign = if value < 0 { "-" } else { "" };
            let _ = write!(out, "{name}={sign}{:x}", value.unsigned_abs());
        }
        Item::ConstantSet { name, kind, names, fields } => {
            let kind = match kind {
                ConstantKind::Values => "values",
                ConstantKind::Flags => "flags",
                ConstantKind::Octal => "octal",
            };
            let _ = write!(out, "{name}|{kind}|{names}|{fields}");
        }
        Item::ConstantArgs { function, args } => {
            let _ = write!(out, "{function}|{args}");
        }
        Item::AbiTypedef { name, kinds } => {
            out.push_str(name);
            for kind in kinds {
                let _ = write!(out, "|{}", scalar_code(Type::Int(kind)).unwrap_or('?'));
            }
        }
        Item::Name { name, note } => {
            out.push_str(name);
            if let Some(note) = note {
                let _ = write!(out, "|{note}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
!fd-libdata 1
!provenance test
!headers a.h sub/b.h
#HWND=*@struct HWND__;
#WNDPROC=(#LRESULT;#HWND;u)
#LRESULT=q
!family user32 win64 dll
CallWindowProcW|#LRESULT;|lpPrevWndFunc:#WNDPROC;,hWnd:#HWND;,Msg:u||0
exit|v|status:i|n|1
open|i|path:^c,flags:i|vo1|1
calloc|*v|count:z,size:z|a0a1|1
wsprintfW|i|a1:*w,a2:^w|vf1|0
cb|(v?)|a:(i^c.),b:[4]*(v),c:%_E;u,d:%;i,e:$mode_t;||0
=stdout|*@FILE;||1
=kConst|^c|c|0
!records win64
=POINT|struct tagPOINT
struct tagPOINT|8|4|s|0|x:0:l,y:4:l
u.v|0|0|u|1|
!constants win64
A=1f
B=-4
!constant-sets
s|flags|X,Y|M:P,Q;0xf:R
t|octal||
!constant-args
open|1:s,2:t
!abi-typedefs darwin-arm64,sysv-amd64,win64
mode_t|t|u|t
!names fp-env-writers
fesetround
!noreturn user32
f|why
";

    fn abi_typedefs() -> AbiTypedefs {
        let mut typedefs = AbiTypedefs::default();
        typedefs.insert(
            "mode_t",
            [Abi::DarwinArm64, Abi::SysV, Abi::Win64],
            [IntKind::UShort, IntKind::UInt, IntKind::UShort],
        );
        typedefs
    }

    #[test]
    fn sample_round_trips_on_every_abi() {
        let typedefs = abi_typedefs();
        for abi in Abi::ALL {
            let mut types = TypeTable::new(abi);
            let mut reader = Reader::new(SAMPLE, &typedefs).decode_all_typedefs();
            let mut out = String::new();
            while reader.read(&mut types).unwrap_or_else(|error| panic!("{error:?}")) {
                let item = reader.item().expect("an item after a successful read");
                write_item(&mut out, &item, &types, &reader);
                out.push('\n');
            }
            assert_eq!(out, SAMPLE);
        }
    }

    #[test]
    fn rows_decode_into_types() {
        let typedefs = abi_typedefs();
        let mut types = TypeTable::new(Abi::Win64);
        let mut reader = Reader::new(SAMPLE, &typedefs);
        let mut seen = Vec::new();
        while reader.read(&mut types).expect("sample decodes") {
            match reader.item() {
                Some(Item::Proto { name: "CallWindowProcW", ret, params, flags, header }) => {
                    assert_eq!(types.display(ret).to_string(), "LRESULT");
                    assert_eq!(reader.headers()[header as usize], "a.h");
                    assert_eq!(flags, ProtoFlags::default());
                    let text: Vec<String> =
                        params.iter().map(|p| types.display_named(p.ty, p.name).to_string()).collect();
                    assert_eq!(text, ["WNDPROC lpPrevWndFunc", "HWND hWnd", "unsigned int Msg"]);
                    let Type::Typedef { to, .. } = types.get(params[0].ty) else { panic!("typedef") };
                    assert_eq!(types.display(to).to_string(), "LRESULT (*)(HWND, unsigned int)");
                    seen.push("proto");
                }
                Some(Item::Proto { name: "calloc", flags, .. }) => {
                    assert_eq!(flags.alloc_size, [Some(0), Some(1)]);
                }
                Some(Item::Proto { name: "open", flags, .. }) => {
                    assert!(flags.variadic && !flags.noreturn);
                    assert_eq!(flags.rule, Some(ArgRule { kind: ArgRuleKind::OpenFlags, param: 1 }));
                }
                Some(Item::Proto { name: "cb", ret, params, .. }) => {
                    assert_eq!(types.display(ret).to_string(), "void (*)()");
                    let text: Vec<String> =
                        params.iter().map(|p| types.display_named(p.ty, p.name).to_string()).collect();
                    assert_eq!(
                        text,
                        [
                            "int (*a)(const char *, ...)",
                            "void (**b[4])(void)",
                            "enum _E c",
                            "enum d",
                            "mode_t e"
                        ]
                    );
                    // `mode_t` is an unsigned short on Win64.
                    assert_eq!(
                        types.scalar(params[4].ty),
                        Some(crate::ctype::Scalar::Int { bits: 16, signed: false })
                    );
                    seen.push("cb");
                }
                Some(Item::Record { name: "struct tagPOINT", size: 8, align: 4, fields, .. }) => {
                    assert_eq!(fields.len(), 2);
                    assert_eq!((fields[1].name, fields[1].offset), ("y", 4));
                    seen.push("record");
                }
                Some(Item::Constant { name: "B", value }) => assert_eq!(value, -4),
                Some(Item::Var { name: "kConst", is_const, .. }) => assert!(is_const),
                _ => {}
            }
        }
        assert_eq!(seen, ["proto", "cb", "record"]);
    }

    #[test]
    fn malformed_lines_are_errors_not_panics() {
        let typedefs = abi_typedefs();
        let cases = [
            ("f|i|x:i||0", "row before the first section"),
            ("!family a win64 dll\nf|i|x:i||0", "out of range"),
            ("!headers h\n!family a win64 dll\nf|i|x:i|", "expected 5 cells"),
            ("!headers h\n!family a win64 dll\nf|i|x|n|0", "parameter without"),
            ("!headers h\n!family a win64 dll\nf|Z|||0", "unknown type code"),
            ("!headers h\n!family a win64 dll\nf|*|||0", "ends early"),
            ("!headers h\n!family a win64 dll\nf|@struct x|||0", "unterminated name"),
            ("!headers h\n!family a win64 dll\nf|ii|||0", "trailing text"),
            ("!headers h\n!family a win64 dll\nf|#T;|||0", "not defined"),
            ("!headers h\n#T=*#T;\n!family a win64 dll\nf|#T;|||0", "refers to itself"),
            ("!headers h\n!family a win64 dll\nf|$nope;|||0", "unknown ABI typedef"),
            ("!headers h\n!family a win64 dll\nf|(i|||0", "unterminated function"),
            ("!headers h\n!family a win64 dll\nf|i||q|0", "unknown prototype flag"),
            ("!headers h\n!family a win64 dll\nf|i||f|0", "needs a parameter index"),
            ("!headers h\n!family a win64 dll\nf|[x]i|||0", "array extent"),
            ("!headers h\n!family a win64 dll\nf|%E;d|||0", "enum without an integer"),
            ("!family a vax dll", "unknown ABI"),
            ("!family a win64 so", "unknown library rule"),
            ("!headers h\n!records win64\nr|8|x|s|0|", "not a number"),
            ("!headers h\n!records win64\nr|8|4|s|0|a:0", "name:offset:type"),
            ("!constants win64\nA=xyz", "not hexadecimal"),
        ];
        for (text, expected) in cases {
            // The reader borrows 'static text; these short cases are leaked once per test run.
            let text: &'static str = Box::leak(text.to_owned().into_boxed_str());
            let mut types = TypeTable::new(Abi::Win64);
            let mut reader = Reader::new(text, &typedefs);
            let mut error = None;
            loop {
                match reader.read(&mut types) {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(found) => {
                        assert!(reader.item().is_none());
                        error = Some(found);
                    }
                }
            }
            let error = error.unwrap_or_else(|| panic!("no error for {text:?}"));
            assert!(error.message.contains(expected), "{text:?}: {}", error.message);
        }
    }

    #[test]
    fn skip_section_stops_at_the_next_directive() {
        let typedefs = abi_typedefs();
        let mut types = TypeTable::new(Abi::SysV);
        let mut reader = Reader::new(SAMPLE, &typedefs);
        let mut sections = 0;
        while reader.read(&mut types).expect("directives decode") {
            match reader.item() {
                Some(Item::Section(_)) => {
                    sections += 1;
                    reader.skip_section();
                }
                Some(Item::Meta { .. } | Item::Headers(_) | Item::Typedef { .. }) => {}
                other => panic!("row not skipped: {other:?}"),
            }
        }
        assert_eq!(sections, 8);
        // Nothing but the typedef lines of the preamble was decoded.
        assert!(types.len() < 12);
    }
}
