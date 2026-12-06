//! Symbol names for fast-decomp: demangling (Itanium C++, MSVC C++, Rust), the C identifier a
//! name is printed as, RTTI class names, and names from debug information (PDB, DWARF).
//! See `docs/internals/NAMES.md`.
//!
//! ```
//! let mut d = fd_names::Demangler::new();
//! let name = d.demangle("_ZNK4Rect4areaEv", fd_names::Format::Elf);
//! assert_eq!(name.full, "Rect::area() const");
//! assert_eq!(name.short, "Rect::area");
//! assert_eq!(name.ident, "Rect__area");
//! ```

pub mod debug;
pub mod dwarf;
mod ident;
mod itanium;
mod msvc;
pub mod pdb;
mod rust;
pub mod strnames;
pub mod swift;

pub use fd_image::Format;
pub use ident::{MAX_SPELLED, abbreviate, fnv1a, from_qualified, sanitize};

/// How a name is mangled.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Scheme {
    /// Not mangled (C, assembler) or not recognised.
    #[default]
    Plain,
    Itanium,
    Msvc,
    Rust,
    Swift,
}

impl Scheme {
    pub fn name(self) -> &'static str {
        match self {
            Scheme::Plain => "plain",
            Scheme::Itanium => "itanium",
            Scheme::Msvc => "msvc",
            Scheme::Rust => "rust",
            Scheme::Swift => "swift",
        }
    }
}

/// What a demangled name names (a set).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Kind(u32);

impl Kind {
    /// A function (the name has a parameter list).
    pub const FUNCTION: Kind = Kind(1);
    pub const CTOR: Kind = Kind(1 << 1);
    pub const DTOR: Kind = Kind(1 << 2);
    pub const OPERATOR: Kind = Kind(1 << 3);
    pub const CONVERSION: Kind = Kind(1 << 4);
    pub const VTABLE: Kind = Kind(1 << 5);
    /// A VTT or a construction vtable.
    pub const VTT: Kind = Kind(1 << 6);
    pub const TYPEINFO: Kind = Kind(1 << 7);
    pub const TYPEINFO_NAME: Kind = Kind(1 << 8);
    pub const THUNK: Kind = Kind(1 << 9);
    /// The guard variable of a function-local static.
    pub const GUARD: Kind = Kind(1 << 10);
    pub const TLS: Kind = Kind(1 << 11);
    pub const LAMBDA: Kind = Kind(1 << 12);
    /// Declared inside a function.
    pub const LOCAL: Kind = Kind(1 << 13);
    /// A part or a specialisation the compiler split off (`.cold`, `.isra.0`).
    pub const CLONE: Kind = Kind(1 << 14);
    pub const TEMPLATE: Kind = Kind(1 << 15);
    /// The full form was cut at its length limit.
    pub const TRUNCATED: Kind = Kind(1 << 16);
    /// A PE `__imp_` symbol: the import slot of the named function.
    pub const IMPORT_SLOT: Kind = Kind(1 << 17);
    /// An MSVC string literal (`??_C@`).
    pub const STRING: Kind = Kind(1 << 18);

    const NAMES: [&'static str; 19] = [
        "function",
        "ctor",
        "dtor",
        "operator",
        "conversion",
        "vtable",
        "vtt",
        "typeinfo",
        "typeinfo-name",
        "thunk",
        "guard",
        "tls",
        "lambda",
        "local",
        "clone",
        "template",
        "truncated",
        "import-slot",
        "string",
    ];

    pub const fn empty() -> Kind {
        Kind(0)
    }

    pub const fn contains(self, other: Kind) -> bool {
        self.0 & other.0 == other.0
    }

    pub const fn intersects(self, other: Kind) -> bool {
        self.0 & other.0 != 0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn from_bits(bits: u32) -> Kind {
        Kind(bits)
    }

    /// The names of the kinds in the set, in a fixed order.
    pub fn names(self) -> impl Iterator<Item = &'static str> {
        Kind::NAMES.iter().enumerate().filter(move |(i, _)| self.0 & (1 << i) != 0).map(|(_, n)| *n)
    }
}

impl std::ops::BitOr for Kind {
    type Output = Kind;
    fn bitor(self, other: Kind) -> Kind {
        Kind(self.0 | other.0)
    }
}

impl std::ops::BitOrAssign for Kind {
    fn bitor_assign(&mut self, other: Kind) {
        self.0 |= other.0;
    }
}

/// The buffers of one demangled name (reused across names).
#[derive(Default)]
pub struct Out {
    /// As `c++filt` / `undname` / `rustfilt` print it.
    pub full: String,
    /// Qualified name without parameters and return type; long template arguments as `<…>`.
    pub short: String,
    /// The C identifier the name is spelled as before uniqueness is enforced.
    pub ident: String,
    /// A function's parameter list as printed (`(int, char const*) const`), the hash of a
    /// Rust legacy name (`h7d…`); empty otherwise. What distinguishes overloads.
    pub params: String,
    pub kind: Kind,
    tmp: String,
    /// Where `full` has each template's arguments (`itanium`).
    spans: Vec<(u32, u32, u32)>,
}

impl Out {
    fn clear(&mut self) {
        self.full.clear();
        self.short.clear();
        self.ident.clear();
        self.params.clear();
        self.kind = Kind::empty();
    }
}

/// Longest full form, in bytes (longer ones are cut and end with `…`).
pub const MAX_FULL: usize = 4096;

/// Cuts `text` at `limit` bytes (at a character boundary) and marks the cut with `…`;
/// whether it was cut.
fn cap(text: &mut String, limit: usize) -> bool {
    if text.len() <= limit + '\u{2026}'.len_utf8() {
        return false;
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text.push('\u{2026}');
    true
}

/// One demangled name, borrowed from the [`Demangler`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Demangled<'a> {
    pub scheme: Scheme,
    pub full: &'a str,
    pub short: &'a str,
    pub ident: &'a str,
    pub params: &'a str,
    pub kind: Kind,
}

/// Demangles names; owns every buffer, so that a loop over a symbol table allocates only while
/// the buffers grow. Not `Sync`: one per thread.
#[derive(Default)]
pub struct Demangler {
    itanium: itanium::Itanium,
    out: Out,
    scheme: Scheme,
}

/// An ELF symbol version (`@GLIBC_2.2.5`, `@@VER`): the name without it, and the suffix.
pub fn split_version(name: &str) -> (&str, &str) {
    match name.find('@') {
        Some(at) if at > 0 => (&name[..at], &name[at..]),
        _ => (name, ""),
    }
}

/// The name a symbol table entry is known by in the C text: without an ELF version, without the
/// leading `_` of Mach-O C names.
pub fn canonical(raw: &str, format: Format) -> &str {
    match format {
        Format::Elf if !raw.starts_with('?') => split_version(raw).0,
        Format::MachO => raw.strip_prefix('_').unwrap_or(raw),
        _ => raw,
    }
}

impl Demangler {
    pub fn new() -> Demangler {
        Demangler::default()
    }

    /// Demangles a name as written in a symbol table of a `format` image. Never fails: a name
    /// that is not mangled, or not understood, is [`Scheme::Plain`] (its full and short forms
    /// are the name; its identifier is the name with every character outside
    /// `[A-Za-z0-9_]` as `_`).
    pub fn demangle(&mut self, raw: &str, format: Format) -> Demangled<'_> {
        let mut name = raw;
        if format == Format::MachO {
            name = name.strip_prefix('_').unwrap_or(name);
        }
        let mut import_slot = false;
        if format == Format::Pe
            && let Some(rest) = name.strip_prefix("__imp_")
        {
            name = rest;
            import_slot = true;
        }
        let (base, version) =
            if format == Format::Elf && !name.starts_with('?') { split_version(name) } else { (name, "") };
        self.scheme = self.demangle_base(base);
        if self.scheme == Scheme::Plain {
            self.plain(base);
        }
        let out = &mut self.out;
        if cap(&mut out.full, MAX_FULL) {
            out.kind |= Kind::TRUNCATED;
        }
        out.full.push_str(version);
        if import_slot {
            out.kind |= Kind::IMPORT_SLOT;
            out.full.insert_str(0, "__imp_");
            out.short.insert_str(0, "__imp_");
            out.ident.insert_str(0, "__imp_");
        }
        if out.ident.is_empty() {
            out.ident.push('x');
        }
        if out.ident.starts_with(|c: char| c.is_ascii_digit()) {
            out.ident.insert(0, '_');
        }
        self.view()
    }

    fn view(&self) -> Demangled<'_> {
        Demangled {
            scheme: self.scheme,
            full: &self.out.full,
            short: &self.out.short,
            ident: &self.out.ident,
            params: &self.out.params,
            kind: self.out.kind,
        }
    }

    /// Tries the schemes the name's prefix says; the scheme that understood it.
    fn demangle_base(&mut self, name: &str) -> Scheme {
        if name.starts_with("_ZN") && rust::is_legacy(name) && rust::demangle(name, &mut self.out) {
            return Scheme::Rust;
        }
        if name.starts_with("_Z") {
            return if self.itanium.demangle(name, &mut self.out) { Scheme::Itanium } else { Scheme::Plain };
        }
        if name.starts_with("_R") {
            return if rust::demangle(name, &mut self.out) { Scheme::Rust } else { Scheme::Plain };
        }
        if name.starts_with('?') {
            return if msvc::demangle(name, &mut self.out) { Scheme::Msvc } else { Scheme::Plain };
        }
        if swift::is_swift(name) {
            return if swift::demangle(name, &mut self.out) { Scheme::Swift } else { Scheme::Plain };
        }
        Scheme::Plain
    }

    fn plain(&mut self, base: &str) {
        let out = &mut self.out;
        out.clear();
        out.full.push_str(base);
        out.short.push_str(base);
        let mut spell = ident::Ident::new(&mut out.ident);
        spell.word(base);
    }

    /// Why an Itanium name is not demangled (where the parser stopped), for reports; `None`
    /// when it is.
    pub fn itanium_failure(&mut self, raw: &str) -> Option<String> {
        self.itanium.failure(raw)
    }

    /// The class name of an RTTI type name: an Itanium `<type>` (`9Separator`,
    /// `N5Godot4NodeE`) or an MSVC type descriptor name (`.?AVWindow@@`). The full form is the
    /// class (`Godot::Node`), the identifier its spelling (`Godot__Node`).
    pub fn rtti_class(&mut self, raw: &[u8]) -> Option<Demangled<'_>> {
        let ok = if raw.starts_with(b".?A") {
            self.scheme = Scheme::Msvc;
            msvc::type_name(raw, &mut self.out)
        } else {
            self.scheme = Scheme::Itanium;
            self.itanium.demangle_type(raw, &mut self.out)
        };
        if !ok {
            return None;
        }
        if self.out.ident.starts_with(|c: char| c.is_ascii_digit()) {
            self.out.ident.insert(0, '_');
        }
        Some(self.view())
    }

    /// The class name of a Delphi RTTI ShortString (`TObject`, `TForm`,
    /// `TList<System.TObject>.TEnumerator`). Keeps the display name as written and builds a valid
    /// C identifier for `ident`.
    pub fn delphi_class(&mut self, raw: &[u8]) -> Option<Demangled<'_>> {
        if raw.is_empty() || raw.len() > 255 {
            return None;
        }
        let first = raw[0];
        if !(first.is_ascii_alphabetic() || first == b'_') {
            return None;
        }
        if !raw.iter().all(|&b| matches!(b, b' '..=b'~') && !b.is_ascii_whitespace()) {
            return None;
        }
        let text = std::str::from_utf8(raw).ok()?;
        self.out.clear();
        self.scheme = Scheme::Plain;
        self.out.full.push_str(text);
        self.out.short.push_str(text.rsplit('.').next().unwrap_or(text));
        let mut prev_sep = false;
        for b in raw.iter().copied() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.out.ident.push(b as char);
                prev_sep = false;
            } else if b == b'.' {
                while self.out.ident.ends_with('_') {
                    self.out.ident.pop();
                }
                self.out.ident.push_str("__");
                prev_sep = true;
            } else if !prev_sep {
                self.out.ident.push('_');
                prev_sep = true;
            }
        }
        while self.out.ident.ends_with('_') {
            self.out.ident.pop();
        }
        if self.out.ident.is_empty() {
            return None;
        }
        if self.out.ident.starts_with(|c: char| c.is_ascii_digit()) {
            self.out.ident.insert(0, '_');
        }
        Some(self.view())
    }
}

#[cfg(test)]
mod tests;
