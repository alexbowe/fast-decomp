//! Pure-Rust Swift 4/5/6 ABI symbol demangler (`$s`, `$S`, `$e`, `_T0`) and Objective-C bridged
//! Swift type-name demangler (`_Tt...`).
//!
//! Swift 5+ mangling is a stack-based postfix bytecode (documented in Swift's `docs/ABI/Mangling.rst`):
//! identifiers, standard-library abbreviations, and back-reference substitutions push nodes onto a
//! stack; single- and multi-character operators pop operands, build AST nodes, and record reusable
//! substitutions. This module implements the core grammar with strict input, node, and recursion
//! bounds so adversarial symbol tables never overflow or over-allocate.

use crate::ident::{Ident, abbreviate, from_qualified};
use crate::{Kind, Out};

const MAX_INPUT: usize = 4096;
const MAX_NODES: usize = 2048;
const MAX_DEPTH: usize = 64;
const MAX_WORDS: usize = 26;

/// Returns `true` if `name` (after optional Mach-O leading `_` stripping) looks like a Swift
/// mangled symbol or an ObjC-bridged Swift type name (`_Tt...`).
pub fn is_swift(name: &str) -> bool {
    name.starts_with("$s")
        || name.starts_with("$S")
        || name.starts_with("$e")
        || name.starts_with("_$s")
        || name.starts_with("_$S")
        || name.starts_with("_$e")
        || name.starts_with("_T0")
        || name.starts_with("T0")
        || is_objc_swift_type(name)
}

/// Returns `true` if `name` is an ObjC-runtime Swift class/struct/protocol name (`_TtC...`,
/// `_TtV...`, `_TtO...`, `_TtP...`, or `TtC...` after Mach-O `_` stripping).
pub fn is_objc_swift_type(name: &str) -> bool {
    let rest = name.strip_prefix("_Tt").or_else(|| name.strip_prefix("Tt"));
    matches!(rest.and_then(|s| s.as_bytes().first()), Some(b'C' | b'V' | b'O' | b'P'))
}

/// Demangles an ObjC-runtime Swift class name (`_TtC10Calculator11AppDelegate` ->
/// `Calculator.AppDelegate`). Used both directly and when formatting ObjC method names.
pub fn demangle_objc_class(raw: &str) -> Option<String> {
    let rest = raw.strip_prefix("_Tt").or_else(|| raw.strip_prefix("Tt"))?;
    let mut b = rest.as_bytes();
    let mut kinds = 0usize;
    while matches!(b.first(), Some(b'C' | b'V' | b'O' | b'P')) {
        b = &b[1..];
        kinds += 1;
    }
    if kinds == 0 || b.is_empty() {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'P' {
            i += 1;
            let Some((len, next)) = read_number(b, i) else { break };
            i = next.checked_add(len)?;
            if i > b.len() {
                return None;
            }
            continue;
        }
        if b[i] == b's' && parts.is_empty() {
            parts.push("Swift".to_string());
            i += 1;
            continue;
        }
        let Some((len, next)) = read_number(b, i) else { break };
        if len == 0 || next + len > b.len() {
            break;
        }
        let seg = std::str::from_utf8(&b[next..next + len]).ok()?;
        parts.push(seg.to_string());
        i = next + len;
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("."))
}

/// Demangles a Swift symbol into `out`. Returns `false` if the symbol is not recognised or could
/// not be decoded cleanly (the caller falls back to `Scheme::Plain`).
pub fn demangle(raw: &str, out: &mut Out) -> bool {
    out.clear();
    out.tmp.clear();
    if raw.len() > MAX_INPUT {
        return false;
    }
    if is_objc_swift_type(raw) {
        let Some(cls) = demangle_objc_class(raw) else { return false };
        out.full.push_str(&cls);
        out.short.push_str(&cls);
        spell_swift_ident(&cls, &mut out.ident);
        out.kind = Kind::empty();
        return true;
    }
    let body = if let Some(s) = raw.strip_prefix("_$s") {
        s
    } else if let Some(s) = raw.strip_prefix("$s") {
        s
    } else if let Some(s) = raw.strip_prefix("_$S") {
        s
    } else if let Some(s) = raw.strip_prefix("$S") {
        s
    } else if let Some(s) = raw.strip_prefix("_$e") {
        s
    } else if let Some(s) = raw.strip_prefix("$e") {
        s
    } else if let Some(s) = raw.strip_prefix("_T0") {
        s
    } else if let Some(s) = raw.strip_prefix("T0") {
        s
    } else {
        return false;
    };
    if body.is_empty() {
        return false;
    }

    let mut p = Parser::new(body.as_bytes());
    p.parse_all();
    let Some(root) = p.finish() else {
        return false;
    };

    let mut full = String::new();
    let mut short = String::new();
    let mut params = String::new();
    let mut kind = Kind::empty();
    p.render_full(root, &mut full, 0);
    if full.is_empty() {
        return false;
    }
    p.render_short(root, &mut short, &mut params, &mut kind, 0);
    if short.is_empty() {
        short.push_str(&full);
    }

    out.full.push_str(&full);
    abbreviate(&short, &mut out.short);
    out.params.push_str(&params);
    out.kind = kind;

    spell_swift_ident(&short, &mut out.ident);
    if out.ident.is_empty() {
        let mut id = Ident::new(&mut out.ident);
        id.word(raw);
    }
    true
}

fn spell_swift_ident(qualified: &str, out: &mut String) {
    let mut cpp_like = String::with_capacity(qualified.len() + 8);
    for ch in qualified.chars() {
        if ch == '.' {
            cpp_like.push_str("::");
        } else {
            cpp_like.push(ch);
        }
    }
    let mut dummy_short = String::new();
    from_qualified(&cpp_like, out, &mut dummy_short);
}

// ---- AST ---------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Node {
    Ident(String),
    PrivateDecl {
        name: String,
    },
    Module(String),
    Nominal {
        ctx: usize,
        name: usize,
    },
    Extension {
        module: usize,
        ctx: usize,
    },
    BoundGeneric {
        base: usize,
        args: Vec<usize>,
    },
    Optional(usize),
    Tuple(Vec<(Option<String>, usize)>),
    FunctionType {
        args: Vec<usize>,
        ret: usize,
        throws: bool,
        async_: bool,
    },
    Metatype(usize),
    InOut(usize),
    Owned(usize),
    Shared(usize),
    Existential(Vec<usize>),
    DependentParam {
        depth: u32,
        index: u32,
    },
    DependentMember {
        base: usize,
        name: String,
    },
    OpaqueReturn,
    Builtin(String),
    EmptyList,
    FirstElementMarker,
    GenericSig,
    Function {
        ctx: usize,
        name: usize,
        labels: Vec<Option<String>>,
        ty: usize,
        is_static: bool,
        flavor: FnFlavor,
    },
    Variable {
        ctx: usize,
        name: usize,
        ty: usize,
        is_static: bool,
        accessor: Accessor,
    },
    Subscript {
        ctx: usize,
        ty: usize,
        is_static: bool,
        accessor: Accessor,
    },
    Closure {
        ctx: usize,
        index: u32,
        implicit: bool,
    },
    DefaultArg {
        ctx: usize,
        index: u32,
    },
    Wrapper {
        prefix: &'static str,
        inner: usize,
        kind: Kind,
    },
    Conformance {
        ty: usize,
        proto: usize,
        prefix: &'static str,
    },
    AssocConformance {
        ty: usize,
        base_proto: usize,
        name: String,
        proto: usize,
    },
    Specialized {
        inner: usize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FnFlavor {
    Func,
    Allocator,
    Constructor,
    Deallocator,
    Destructor,
    IVarInitializer,
    IVarDestroyer,
    EnumElement,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Accessor {
    Stored,
    Getter,
    Setter,
    Modify,
    Read,
    MaterializeForSet,
    Addressor,
    MutableAddressor,
    WillSet,
    DidSet,
    BackingStorage,
    Init,
    InitFn,
    UnsafeAddressor,
    UnsafeMutableAddressor,
}

impl Accessor {
    fn suffix(self) -> &'static str {
        match self {
            Accessor::Stored => "",
            Accessor::Getter => ".getter",
            Accessor::Setter => ".setter",
            Accessor::Modify => ".modify",
            Accessor::Read => ".read",
            Accessor::MaterializeForSet => ".materializeForSet",
            Accessor::Addressor => ".addressor",
            Accessor::MutableAddressor => ".mutableAddressor",
            Accessor::WillSet => ".willset",
            Accessor::DidSet => ".didset",
            Accessor::BackingStorage => ".storage",
            Accessor::Init | Accessor::InitFn => ".init",
            Accessor::UnsafeAddressor => ".unsafeAddressor",
            Accessor::UnsafeMutableAddressor => ".unsafeMutableAddressor",
        }
    }

    fn is_fn(self) -> bool {
        !matches!(self, Accessor::Stored | Accessor::BackingStorage)
    }
}

// ---- Parser ------------------------------------------------------------------------------------

struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
    nodes: Vec<Node>,
    stack: Vec<usize>,
    subs: Vec<usize>,
    words: Vec<String>,
}

impl<'a> Parser<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self {
            src,
            pos: 0,
            nodes: Vec::with_capacity(64),
            stack: Vec::with_capacity(32),
            subs: Vec::with_capacity(32),
            words: Vec::with_capacity(MAX_WORDS),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = *self.src.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn push_node(&mut self, node: Node) -> Option<usize> {
        if self.nodes.len() >= MAX_NODES {
            return None;
        }
        let id = self.nodes.len();
        self.nodes.push(node);
        Some(id)
    }

    fn push(&mut self, node: Node) -> Option<usize> {
        let id = self.push_node(node)?;
        self.stack.push(id);
        Some(id)
    }

    fn push_sub(&mut self, node: Node) -> Option<usize> {
        let id = self.push(node)?;
        self.subs.push(id);
        Some(id)
    }

    fn pop(&mut self) -> Option<usize> {
        self.stack.pop()
    }

    fn parse_all(&mut self) {
        let mut steps = 0usize;
        while self.pos < self.src.len() && steps < MAX_NODES {
            steps += 1;
            let start = self.pos;
            if !self.step() || self.pos == start {
                break;
            }
        }
    }

    fn finish(&self) -> Option<usize> {
        let rem = &self.src[self.pos..];
        let trailing_ok = rem.is_empty() || rem.starts_with(b".");
        if !trailing_ok {
            return None;
        }
        // Prefer the top semantic node (ignoring bare trailing markers).
        self.stack.iter().rev().copied().find(|&id| {
            !matches!(self.nodes[id], Node::EmptyList | Node::FirstElementMarker | Node::GenericSig)
        })
    }

    fn step(&mut self) -> bool {
        let Some(b) = self.peek() else { return false };
        match b {
            b'0'..=b'9' => self.parse_identifier(),
            b'A' => self.parse_substitution(),
            b'S' => self.parse_std_substitution(),
            b's' => {
                self.pos += 1;
                self.push(Node::Module("Swift".to_string())).is_some()
            }
            b'V' | b'C' | b'O' | b'a' => self.parse_nominal(),
            b'P' => self.parse_protocol_or_private(),
            b'E' | b'e' => {
                self.pos += 1;
                if self.stack.last().is_some_and(|&id| matches!(self.nodes[id], Node::GenericSig)) {
                    let _ = self.pop();
                }
                let Some(module) = self.pop_module() else { return false };
                let Some(ctx) = self.pop_context() else { return false };
                self.push_sub(Node::Extension { module, ctx }).is_some()
            }
            b'y' => {
                self.pos += 1;
                self.push(Node::EmptyList).is_some()
            }
            b'_' => {
                self.pos += 1;
                self.push(Node::FirstElementMarker).is_some()
            }
            b'G' => self.parse_bound_generic(),
            b'g' => self.parse_single_generic(),
            b't' => self.parse_tuple(),
            b'c' => self.parse_function_type(false, false),
            b'K' => self.parse_function_type(true, false),
            b'Y' => self.parse_async_or_concurrency(),
            b'I' => self.parse_impl_function_type(),
            b'z' => self.wrap_top(Node::InOut, false),
            b'n' => self.wrap_top(Node::Owned, false),
            b'h' => self.wrap_top(Node::Shared, false),
            b'm' => self.wrap_top(Node::Metatype, true),
            b'p' => self.parse_existential(),
            b'x' => {
                self.pos += 1;
                self.push(Node::DependentParam { depth: 0, index: 0 }).is_some()
            }
            b'q' => self.parse_dependent_param(),
            b'Q' => self.parse_dependent_member_or_opaque(),
            b'X' => self.parse_special_type(),
            b'o' => self.parse_operator_suffix(),
            b'F' => self.parse_function(),
            b'f' => self.parse_f_decl(),
            b'v' => self.parse_variable(),
            b'i' => self.parse_subscript(),
            b'Z' => self.mark_static(),
            b'u' => self.parse_dependent_generic_type(),
            b'l' => self.parse_generic_sig_l(),
            b'R' => self.parse_generic_req(),
            b'r' => self.parse_generic_sig_r(),
            b'M' => self.parse_metadata(),
            b'W' => self.parse_witness(),
            b'T' => self.parse_thunk_or_descriptor(),
            b'L' => {
                self.pos += 1;
                let _ = self.read_index();
                true
            }
            b'B' => self.parse_special_type(),
            b'D' => {
                // DynamicSelfType / standalone modifier
                self.pos += 1;
                true
            }
            b'N' => {
                // Standalone type metadata (`<type>N` -> `type metadata for <type>`)
                self.pos += 1;
                let Some(inner) = self.pop() else { return false };
                self.push(Node::Wrapper { prefix: "type metadata for ", inner, kind: Kind::TYPEINFO })
                    .is_some()
            }
            b'd' => {
                // Variadic parameter marker (`...`)
                self.pos += 1;
                true
            }
            _ => false,
        }
    }

    fn read_natural(&mut self) -> Option<usize> {
        let (n, next) = read_number(self.src, self.pos)?;
        self.pos = next;
        Some(n)
    }

    fn read_index(&mut self) -> Option<u32> {
        if self.peek() == Some(b'_') {
            self.pos += 1;
            return Some(0);
        }
        let n = self.read_natural()?;
        if self.peek() == Some(b'_') {
            self.pos += 1;
        }
        u32::try_from(n + 1).ok()
    }

    fn add_words(&mut self, ident: &str) {
        let bytes = ident.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() && self.words.len() < MAX_WORDS {
            while i < bytes.len() && !bytes[i].is_ascii_alphanumeric() {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            let start = i;
            if bytes[i].is_ascii_digit() {
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            } else {
                // Swift's `ManglingUtils::getWords`: keep leading uppercase runs attached to the
                // following lowercase word (`URLComponents` is 1 word), splitting on `lower -> upper`
                // and non-alpha boundaries (`resolving|Against|Base|URL`).
                while i < bytes.len() && bytes[i].is_ascii_uppercase() {
                    i += 1;
                }
                while i < bytes.len() && bytes[i].is_ascii_lowercase() {
                    i += 1;
                }
            }
            if i - start >= 2 {
                self.words.push(ident[start..i].to_string());
            }
        }
    }

    fn parse_identifier(&mut self) -> bool {
        let Some(text) = self.read_identifier_text() else { return false };
        // Every Swift 5 identifier is recorded in `self.subs`!
        self.push_sub(Node::Ident(text)).is_some()
    }

    fn read_identifier_text(&mut self) -> Option<String> {
        if self.peek() == Some(b'0') {
            self.pos += 1;
            // `00` = punycode identifier (`00<len><chars>`)
            if self.peek() == Some(b'0') {
                self.pos += 1;
                let raw = self.read_raw_ident()?;
                return Some(raw);
            }
            let mut out = String::new();
            let mut has_chunk = false;
            loop {
                let b = self.peek()?;
                if b == b'0' {
                    self.pos += 1;
                    break;
                } else if b.is_ascii_lowercase() {
                    self.pos += 1;
                    let w = self.words.get((b - b'a') as usize)?;
                    out.push_str(w);
                    has_chunk = true;
                } else if b.is_ascii_uppercase() {
                    self.pos += 1;
                    let w = self.words.get((b - b'A') as usize)?;
                    out.push_str(w);
                    has_chunk = true;
                    // Uppercase ends the word-ref sequence; followed by either '0' or one trailing literal chunk.
                    if self.peek() == Some(b'0') {
                        self.pos += 1;
                    } else if self.peek().is_some_and(|c| c.is_ascii_digit()) {
                        let chunk = self.read_raw_ident()?;
                        self.add_words(&chunk);
                        out.push_str(&chunk);
                    }
                    break;
                } else if b.is_ascii_digit() {
                    let chunk = self.read_raw_ident()?;
                    self.add_words(&chunk);
                    out.push_str(&chunk);
                    has_chunk = true;
                } else {
                    break;
                }
            }
            if !has_chunk {
                return None;
            }
            return Some(out);
        }
        let s = self.read_raw_ident()?;
        self.add_words(&s);
        Some(s)
    }

    fn read_raw_ident(&mut self) -> Option<String> {
        let len = self.read_natural()?;
        if len == 0 || self.pos + len > self.src.len() {
            return None;
        }
        let slice = &self.src[self.pos..self.pos + len];
        self.pos += len;
        Some(String::from_utf8_lossy(slice).into_owned())
    }

    fn parse_substitution(&mut self) -> bool {
        self.pos += 1; // skip 'A'
        let mut repeat = 1usize;
        let mut pushed_any = false;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                let Some(n) = self.read_natural() else { return false };
                if self.peek() == Some(b'_') {
                    // Single indexed substitution `A<n>_`
                    self.pos += 1;
                    return self.push_sub_ref(n);
                }
                // Repeat count for the next substitution (`A2a` -> push `a` twice)
                repeat = n.min(16);
                continue;
            }
            if b.is_ascii_lowercase() {
                self.pos += 1;
                let idx = (b - b'a') as usize;
                for _ in 0..repeat {
                    if !self.push_sub_ref(idx) {
                        return false;
                    }
                }
                repeat = 1;
                pushed_any = true;
            } else if b.is_ascii_uppercase() {
                self.pos += 1;
                let idx = (b - b'A') as usize;
                for _ in 0..repeat {
                    if !self.push_sub_ref(idx) {
                        return false;
                    }
                }
                return true;
            } else {
                break;
            }
        }
        pushed_any
    }

    fn push_sub_ref(&mut self, idx: usize) -> bool {
        let Some(&node_id) = self.subs.get(idx) else {
            return false;
        };
        self.stack.push(node_id);
        true
    }

    fn parse_std_substitution(&mut self) -> bool {
        self.pos += 1; // skip 'S'
        let Some(mut c) = self.next() else { return false };
        let mut repeat = 1usize;
        if c.is_ascii_digit() {
            // Repeated standard substitution (`S2i` = two `Swift.Int`s, `S2b` = two `Swift.Bool`s).
            self.pos -= 1;
            let Some(n) = self.read_natural() else { return false };
            repeat = n.min(16);
            let Some(next_c) = self.next() else { return false };
            c = next_c;
        }
        if c == b'c' {
            // Swift Concurrency (`_Concurrency`) standard substitutions (`ScA`, `ScM`, `ScP`, `Sce`, ...).
            let Some(sub) = self.next() else { return false };
            let name = match sub {
                b'A' => "Actor",
                b'C' => "CheckedContinuation",
                b'c' => "Clock",
                b'D' => "Duration",
                b'E' => "CancellationError",
                b'e' => "UnownedSerialExecutor",
                b'F' => "SerialExecutor",
                b'f' => "Executor",
                b'G' => "ThrowingTaskGroup",
                b'g' => "TaskGroup",
                b'I' => "AsyncIteratorProtocol",
                b'i' => "AsyncSequence",
                b'J' => "UnownedJob",
                b'M' => "MainActor",
                b'P' | b'p' => "TaskPriority",
                b'S' => "AsyncStream",
                b's' => "AsyncThrowingStream",
                b'T' => "Task",
                b't' => "UnsafeCurrentTask",
                b'U' => "UnsafeContinuation",
                _ => "Concurrency",
            };
            for _ in 0..repeat {
                if !self.push_std_nominal(name) {
                    return false;
                }
            }
            return true;
        }
        if c == b'g' {
            let Some(inner) = self.pop() else { return false };
            return self.push_sub(Node::Optional(inner)).is_some();
        }
        if matches!(c, b'C' | b'o') {
            for _ in 0..repeat {
                if self.push(Node::Module("__C".to_string())).is_none() {
                    return false;
                }
            }
            return true;
        }
        let name = match c {
            b'b' => "Bool",
            b'd' => "Double",
            b'f' => "Float",
            b'i' => "Int",
            b'u' => "UInt",
            b'j' => "Character",
            b'S' => "String",
            b's' => "Substring",
            b'a' => "Array",
            b'D' => "Dictionary",
            b'h' => "Set",
            b'q' => "Optional",
            b'n' => "Range",
            b'N' | b'l' => "ClosedRange",
            b'p' => "UnsafeMutablePointer",
            b'P' => "UnsafePointer",
            b'v' => "UnsafeMutableRawPointer",
            b'V' => "UnsafeRawPointer",
            b'r' => "UnsafeMutableBufferPointer",
            b'R' => "UnsafeBufferPointer",
            b'w' => "UnsafeMutableRawBufferPointer",
            b'W' => "UnsafeRawBufferPointer",
            b'B' => "BinaryFloatingPoint",
            b'E' => "Encodable",
            b'e' => "Decodable",
            b'F' => "FloatingPoint",
            b'G' => "RandomNumberGenerator",
            b'H' => "Hashable",
            b'I' => "Indexable",
            b'J' => "SignedNumeric",
            b'K' => "BidirectionalCollection",
            b'L' => "Comparable",
            b'M' => "MutableCollection",
            b'm' => "RangeReplaceableCollection",
            b'Q' => "Equatable",
            b'T' => "Sequence",
            b't' => "IteratorProtocol",
            b'U' => "UnsignedInteger",
            b'X' => "RangeExpression",
            b'x' => "Error",
            b'Y' => "RawRepresentable",
            b'y' => "AnyObject",
            b'Z' => "SignedInteger",
            b'z' => "BinaryInteger",
            b'k' => "Collection",
            _ => "Std",
        };
        for _ in 0..repeat {
            if !self.push_std_nominal(name) {
                return false;
            }
        }
        true
    }

    fn push_std_nominal(&mut self, name: &str) -> bool {
        let Some(m) = self.push_node(Node::Module("Swift".to_string())) else { return false };
        let Some(n) = self.push_node(Node::Ident(name.to_string())) else { return false };
        self.push(Node::Nominal { ctx: m, name: n }).is_some()
    }

    fn pop_module(&mut self) -> Option<usize> {
        let id = self.pop()?;
        match &self.nodes[id] {
            Node::Ident(s) => {
                let name = s.clone();
                self.push_node(Node::Module(name))
            }
            _ => Some(id),
        }
    }

    fn pop_context(&mut self) -> Option<usize> {
        let id = self.pop()?;
        match &self.nodes[id] {
            Node::Ident(s) => {
                let name = s.clone();
                self.push_node(Node::Module(name))
            }
            _ => Some(id),
        }
    }

    /// Pops a protocol, automatically constructing `Nominal(ctx, name)` when the protocol was
    /// encoded without a trailing `P` (standard in `Tb`, `Tn`, `Mc`, `R*`).
    fn pop_protocol(&mut self) -> Option<usize> {
        let top = self.pop()?;
        if matches!(self.nodes[top], Node::Ident(_) | Node::PrivateDecl { .. }) {
            let ctx = self.pop_context()?;
            return self.push_sub_node(Node::Nominal { ctx, name: top });
        }
        Some(top)
    }

    fn push_sub_node(&mut self, node: Node) -> Option<usize> {
        let id = self.push_node(node)?;
        self.subs.push(id);
        Some(id)
    }

    fn parse_nominal(&mut self) -> bool {
        self.pos += 1;
        let Some(name) = self.pop() else { return false };
        let Some(ctx) = self.pop_context() else { return false };
        self.push_sub(Node::Nominal { ctx, name }).is_some()
    }

    fn parse_protocol_or_private(&mut self) -> bool {
        self.pos += 1;
        // PrivateDeclName: `<ident>P<disc>` where `<disc>` starts with `_` (e.g. `33_4DA602...`).
        if self.peek().is_some_and(|c| c.is_ascii_digit())
            && self.stack.last().is_some_and(|&id| matches!(self.nodes[id], Node::Ident(_)))
        {
            let save_pos = self.pos;
            let save_words = self.words.len();
            if let Some(disc) = self.read_identifier_text()
                && disc.starts_with('_')
                && disc.len() >= 17
                && disc[1..].bytes().all(|b| b.is_ascii_hexdigit())
            {
                let Some(name_id) = self.pop() else { return false };
                let name = self.ident_str(name_id).unwrap_or_default();
                return self.push(Node::PrivateDecl { name }).is_some();
            }
            self.pos = save_pos;
            self.words.truncate(save_words);
        }
        let Some(name) = self.pop() else { return false };
        let Some(ctx) = self.pop_context() else { return false };
        self.push_sub(Node::Nominal { ctx, name }).is_some()
    }

    fn parse_bound_generic(&mut self) -> bool {
        self.pos += 1;
        let mut args = Vec::new();
        while let Some(id) = self.pop() {
            match self.nodes[id] {
                Node::EmptyList => break,
                Node::FirstElementMarker => continue,
                _ => {
                    args.push(id);
                    if args.len() > 32 {
                        break;
                    }
                }
            }
        }
        args.reverse();
        let Some(base) = self.pop() else { return false };
        self.push_sub(Node::BoundGeneric { base, args }).is_some()
    }

    fn parse_single_generic(&mut self) -> bool {
        self.pos += 1;
        let Some(arg) = self.pop() else { return false };
        let Some(base) = self.pop() else { return false };
        self.push_sub(Node::BoundGeneric { base, args: vec![arg] }).is_some()
    }

    fn parse_tuple(&mut self) -> bool {
        self.pos += 1;
        let mut elems = Vec::new();
        let mut saw_first = false;
        while let Some(id) = self.pop() {
            match self.nodes[id] {
                Node::EmptyList => break,
                Node::FirstElementMarker => {
                    saw_first = true;
                    break;
                }
                _ => {
                    elems.push((None, id));
                    if elems.len() > 32 {
                        break;
                    }
                }
            }
        }
        if saw_first && let Some(first) = self.pop() {
            elems.push((None, first));
        }
        elems.reverse();
        self.push_sub(Node::Tuple(elems)).is_some()
    }

    fn parse_function_type(&mut self, throws: bool, async_: bool) -> bool {
        self.pos += 1;
        self.build_function_type(throws, async_)
    }

    fn build_function_type(&mut self, throws: bool, async_: bool) -> bool {
        let Some(arg) = self.pop() else { return false };
        let Some(ret) = self.pop() else { return false };
        let args = match &self.nodes[arg] {
            Node::EmptyList => Vec::new(),
            Node::Tuple(elems) => elems.iter().map(|&(_, id)| id).collect(),
            _ => vec![arg],
        };
        self.push_sub(Node::FunctionType { args, ret, throws, async_ }).is_some()
    }

    fn parse_async_or_concurrency(&mut self) -> bool {
        self.pos += 1; // skip 'Y'
        let Some(c) = self.next() else { return false };
        match c {
            b'a' => match self.peek() {
                Some(b'c') => self.parse_function_type(false, true),
                Some(b'K') => self.parse_function_type(true, true),
                Some(b'F') => {
                    let Some(arg) = self.pop() else { return false };
                    let Some(ret) = self.pop() else { return false };
                    let args = match &self.nodes[arg] {
                        Node::EmptyList => Vec::new(),
                        Node::Tuple(elems) => elems.iter().map(|&(_, id)| id).collect(),
                        _ => vec![arg],
                    };
                    self.push_sub(Node::FunctionType { args, ret, throws: false, async_: true }).is_some()
                }
                _ => true,
            },
            b't' => {
                // `Yt`: empty tuple `()` in Swift 5 (`Yt` = Void!)
                self.push(Node::EmptyList).is_some()
            }
            b'b'..=b'z' | b'A'..=b'Z' => true,
            _ => false,
        }
    }

    fn parse_impl_function_type(&mut self) -> bool {
        self.pos += 1;
        while let Some(c) = self.next() {
            if c == b'_' {
                break;
            }
        }
        true
    }

    fn wrap_top(&mut self, f: impl FnOnce(usize) -> Node, add_sub: bool) -> bool {
        self.pos += 1;
        let Some(inner) = self.pop() else { return false };
        if add_sub { self.push_sub(f(inner)).is_some() } else { self.push(f(inner)).is_some() }
    }

    fn parse_existential(&mut self) -> bool {
        self.pos += 1;
        let mut protos = Vec::new();
        let mut saw_first = false;
        while let Some(id) = self.pop() {
            match self.nodes[id] {
                Node::EmptyList => break,
                Node::FirstElementMarker => {
                    saw_first = true;
                    break;
                }
                _ => {
                    self.stack.push(id);
                    if let Some(p) = self.pop_protocol() {
                        protos.push(p);
                    }
                    if protos.len() > 16 {
                        break;
                    }
                }
            }
        }
        if saw_first && let Some(first) = self.pop_protocol() {
            protos.push(first);
        }
        protos.reverse();
        self.push_sub(Node::Existential(protos)).is_some()
    }

    fn parse_dependent_param(&mut self) -> bool {
        self.pos += 1;
        let (depth, index) = if self.peek() == Some(b'd') {
            self.pos += 1;
            let d = self.read_index().unwrap_or(0);
            let i = self.read_index().unwrap_or(0);
            (d, i)
        } else {
            let i = self.read_index().unwrap_or(0);
            (0, i)
        };
        self.push(Node::DependentParam { depth, index }).is_some()
    }

    fn parse_dependent_member_or_opaque(&mut self) -> bool {
        self.pos += 1; // skip 'Q'
        let Some(c) = self.next() else { return false };
        match c {
            b'z' => {
                let Some(name_id) = self.pop() else { return false };
                let name = self.ident_str(name_id).unwrap_or_else(|| "Assoc".to_string());
                let Some(base) = self.push_node(Node::DependentParam { depth: 0, index: 0 }) else {
                    return false;
                };
                self.push_sub(Node::DependentMember { base, name }).is_some()
            }
            b'y' => {
                let idx = self.read_index().unwrap_or(0);
                let Some(name_id) = self.pop() else { return false };
                let name = self.ident_str(name_id).unwrap_or_else(|| "Assoc".to_string());
                let Some(base) = self.push_node(Node::DependentParam { depth: 0, index: idx }) else {
                    return false;
                };
                self.push_sub(Node::DependentMember { base, name }).is_some()
            }
            b'a' => {
                let _proto = self.pop_protocol();
                let Some(name_id) = self.pop() else { return false };
                let Some(base) = self.pop() else { return false };
                let name = self.ident_str(name_id).unwrap_or_else(|| "Assoc".to_string());
                self.push_sub(Node::DependentMember { base, name }).is_some()
            }
            b'r' => self.push(Node::OpaqueReturn).is_some(),
            b'O' => {
                let _c1 = self.next();
                let _c2 = self.next();
                let Some(inner) = self.pop() else { return false };
                self.push(Node::Wrapper {
                    prefix: "opaque type descriptor for ",
                    inner,
                    kind: Kind::TYPEINFO,
                })
                .is_some()
            }
            _ => {
                let Some(name_id) = self.pop() else { return false };
                let Some(base) = self.pop() else { return false };
                let name = self.ident_str(name_id).unwrap_or_else(|| "Assoc".to_string());
                self.push_sub(Node::DependentMember { base, name }).is_some()
            }
        }
    }

    fn parse_special_type(&mut self) -> bool {
        self.pos += 1;
        let Some(c) = self.next() else { return false };
        let builtin = match c {
            b'b' => "Builtin.BridgeObject",
            b'B' | b'o' => "Builtin.NativeObject",
            b'O' => "Builtin.UnknownObject",
            b'p' => "Builtin.RawPointer",
            b'P' => "Builtin.UnsafeValueBuffer",
            b'w' => "Builtin.Word",
            b'k' => "Builtin.Executor",
            b'j' => "Builtin.Job",
            b'i' => {
                let bits = self.read_natural().unwrap_or(64);
                if self.peek() == Some(b'_') {
                    self.pos += 1;
                }
                return self.push(Node::Builtin(format!("Builtin.Int{bits}"))).is_some();
            }
            b'f' => {
                let bits = self.read_natural().unwrap_or(64);
                if self.peek() == Some(b'_') {
                    self.pos += 1;
                }
                return self.push(Node::Builtin(format!("Builtin.FPIEEE{bits}"))).is_some();
            }
            b'e' | b'E' | b'c' | b'C' => {
                if self.stack.last().is_some_and(|&id| matches!(self.nodes[id], Node::FunctionType { .. })) {
                    return true;
                }
                return self.build_function_type(false, false);
            }
            b'D' | b'M' | b'T' | b'A' | b'g' | b'h' | b'l' | b'm' | b'n' | b'q' | b'r' | b's' | b't'
            | b'u' | b'v' | b'x' | b'y' | b'z' => return true,
            _ => return false,
        };
        self.push(Node::Builtin(builtin.to_string())).is_some()
    }

    /// Operator suffix (`oi` = infix, `op` = prefix, `oP` = postfix) applied to the top `Ident`.
    fn parse_operator_suffix(&mut self) -> bool {
        self.pos += 1; // skip 'o'
        let Some(fixity) = self.next() else { return false };
        if !matches!(fixity, b'i' | b'p' | b'P') {
            return false;
        }
        let Some(id) = self.pop() else { return false };
        let encoded = self.ident_str(id).unwrap_or_default();
        let mut op = String::with_capacity(encoded.len());
        for b in encoded.bytes() {
            let ch = match b {
                b'a' => '&',
                b'c' => '@',
                b'd' => '/',
                b'e' => '=',
                b'g' => '>',
                b'l' => '<',
                b'm' => '*',
                b'n' => '!',
                b'o' => '|',
                b'p' => '+',
                b'q' => '?',
                b'r' => '%',
                b's' => '-',
                b't' => '~',
                b'x' => '^',
                b'z' => '.',
                _ => b as char,
            };
            op.push(ch);
        }
        self.push(Node::Ident(op)).is_some()
    }

    fn parse_function(&mut self) -> bool {
        self.pos += 1;
        let Some((ty, labels)) = self.pop_fn_type_and_labels(true) else { return false };
        let Some(name) = self.pop() else { return false };
        let Some(ctx) = self.pop_context() else { return false };
        self.push(Node::Function { ctx, name, labels, ty, is_static: false, flavor: FnFlavor::Func })
            .is_some()
    }

    /// Pops `(fn_type, labels)`. If `has_name`, leaves one `Ident` (the function name) on the stack
    /// above `ctx`; otherwise (for `init`) consumes all label `Ident`/`FirstElementMarker`s above `ctx`.
    fn pop_fn_type_and_labels(&mut self, has_name: bool) -> Option<(usize, Vec<Option<String>>)> {
        // Skip trailing `GenericSig` if `l`/`r` pushed one right before `F`/`fC`.
        while self.stack.last().is_some_and(|&id| matches!(self.nodes[id], Node::GenericSig)) {
            let _ = self.pop();
        }
        let top = self.pop()?;
        let ty = if matches!(self.nodes[top], Node::FunctionType { .. }) {
            top
        } else {
            let ret = self.pop()?;
            let args = match &self.nodes[top] {
                Node::EmptyList => Vec::new(),
                Node::Tuple(elems) => elems.iter().map(|&(_, id)| id).collect(),
                _ => vec![top],
            };
            self.push_node(Node::FunctionType { args, ret, throws: false, async_: false })?
        };
        let n_args = match &self.nodes[ty] {
            Node::FunctionType { args, .. } => args.len(),
            _ => 0,
        };
        // Pop label list: either `EmptyList` (`y`, meaning no labels), OR up to `n_args` labels
        // (`Ident` or `FirstElementMarker` representing `_`).
        let mut labels = Vec::new();
        if self.stack.last().is_some_and(|&id| matches!(self.nodes[id], Node::EmptyList)) {
            let _ = self.pop();
        } else if n_args > 0 {
            let min_keep = if has_name { 2 } else { 1 };
            while labels.len() < n_args && self.stack.len() > min_keep {
                let &peek = self.stack.last()?;
                match &self.nodes[peek] {
                    Node::FirstElementMarker => {
                        self.pop();
                        labels.push(None);
                    }
                    Node::Ident(s) => {
                        // Only treat as a label if enough items remain for `[ctx, (name)]`.
                        let s = s.clone();
                        self.pop();
                        labels.push(Some(s));
                    }
                    _ => break,
                }
            }
            labels.reverse();
        }
        Some((ty, labels))
    }

    fn parse_f_decl(&mut self) -> bool {
        self.pos += 1; // skip 'f'
        let Some(c) = self.next() else { return false };
        match c {
            b'C' | b'c' => {
                let flavor = if c == b'C' { FnFlavor::Allocator } else { FnFlavor::Constructor };
                let Some((ty, labels)) = self.pop_fn_type_and_labels(false) else { return false };
                let Some(ctx) = self.pop_context() else { return false };
                let Some(name) = self.push_node(Node::Ident("init".to_string())) else { return false };
                self.push(Node::Function { ctx, name, labels, ty, is_static: false, flavor }).is_some()
            }
            b'D' | b'd' => {
                let flavor = if c == b'D' { FnFlavor::Deallocator } else { FnFlavor::Destructor };
                let Some(ctx) = self.pop_context() else { return false };
                let Some(name) = self.push_node(Node::Ident("deinit".to_string())) else { return false };
                let Some(void_ty) = self.push_node(Node::EmptyList) else { return false };
                let Some(ty) = self.push_node(Node::FunctionType {
                    args: Vec::new(),
                    ret: void_ty,
                    throws: false,
                    async_: false,
                }) else {
                    return false;
                };
                self.push(Node::Function { ctx, name, labels: Vec::new(), ty, is_static: false, flavor })
                    .is_some()
            }
            b'E' | b'e' => {
                let flavor = if c == b'E' { FnFlavor::IVarDestroyer } else { FnFlavor::IVarInitializer };
                let Some(ctx) = self.pop_context() else { return false };
                let label = if c == b'E' { "__ivar_destroyer" } else { "__ivar_initializer" };
                let Some(name) = self.push_node(Node::Ident(label.to_string())) else { return false };
                let Some(void_ty) = self.push_node(Node::EmptyList) else { return false };
                let Some(ty) = self.push_node(Node::FunctionType {
                    args: Vec::new(),
                    ret: void_ty,
                    throws: false,
                    async_: false,
                }) else {
                    return false;
                };
                self.push(Node::Function { ctx, name, labels: Vec::new(), ty, is_static: false, flavor })
                    .is_some()
            }
            b'U' | b'u' => {
                let implicit = c == b'u';
                let index = self.read_index().unwrap_or(0);
                let _ty = self.pop();
                let Some(ctx) = self.pop_context() else { return false };
                self.push(Node::Closure { ctx, index, implicit }).is_some()
            }
            b'A' => {
                let index = self.read_index().unwrap_or(0);
                let Some(ctx) = self.pop_context() else { return false };
                self.push(Node::DefaultArg { ctx, index }).is_some()
            }
            b'o' => {
                let Some(name) = self.pop() else { return false };
                let Some(ctx) = self.pop_context() else { return false };
                let Some(void_ty) = self.push_node(Node::EmptyList) else { return false };
                self.push(Node::Function {
                    ctx,
                    name,
                    labels: Vec::new(),
                    ty: void_ty,
                    is_static: false,
                    flavor: FnFlavor::EnumElement,
                })
                .is_some()
            }
            b'i' => {
                let Some(ctx) = self.pop_context() else { return false };
                self.push(Node::Wrapper {
                    prefix: "variable initialization expression of ",
                    inner: ctx,
                    kind: Kind::FUNCTION,
                })
                .is_some()
            }
            _ => false,
        }
    }

    fn parse_variable(&mut self) -> bool {
        self.pos += 1;
        let Some(c) = self.next() else { return false };
        let accessor = match c {
            b'p' => Accessor::Stored,
            b'g' => Accessor::Getter,
            b's' => Accessor::Setter,
            b'M' => Accessor::Modify,
            b'r' => Accessor::Read,
            b'm' => Accessor::MaterializeForSet,
            b'W' => Accessor::WillSet,
            b'w' => Accessor::DidSet,
            b'P' => Accessor::BackingStorage,
            b'i' => Accessor::Init,
            b'I' => Accessor::InitFn,
            b'l' => Accessor::Addressor,
            b'a' => match self.next() {
                Some(b'u') => Accessor::UnsafeMutableAddressor,
                Some(b'O' | b'o' | b'p') => Accessor::MutableAddressor,
                _ => Accessor::Addressor,
            },
            b'u' => {
                let _ = self.next();
                Accessor::UnsafeAddressor
            }
            _ => return false,
        };
        let Some(ty) = self.pop() else { return false };
        let Some(name) = self.pop() else { return false };
        let Some(ctx) = self.pop_context() else { return false };
        self.push(Node::Variable { ctx, name, ty, is_static: false, accessor }).is_some()
    }

    fn parse_subscript(&mut self) -> bool {
        self.pos += 1;
        let Some(c) = self.next() else { return false };
        let accessor = match c {
            b'p' => Accessor::Stored,
            b'g' => Accessor::Getter,
            b's' => Accessor::Setter,
            b'M' => Accessor::Modify,
            b'r' => Accessor::Read,
            b'm' => Accessor::MaterializeForSet,
            _ => return false,
        };
        let Some((ty, _)) = self.pop_fn_type_and_labels(false) else { return false };
        let Some(ctx) = self.pop_context() else { return false };
        self.push(Node::Subscript { ctx, ty, is_static: false, accessor }).is_some()
    }

    fn mark_static(&mut self) -> bool {
        self.pos += 1;
        let Some(&top) = self.stack.last() else { return false };
        match &mut self.nodes[top] {
            Node::Function { is_static, .. }
            | Node::Variable { is_static, .. }
            | Node::Subscript { is_static, .. } => {
                *is_static = true;
                true
            }
            _ => true,
        }
    }

    fn parse_dependent_generic_type(&mut self) -> bool {
        self.pos += 1;
        // `u` attaches a generic signature to the function type beneath it; discard the sig marker.
        if self.stack.last().is_some_and(|&id| matches!(self.nodes[id], Node::GenericSig)) {
            let _ = self.pop();
        }
        true
    }

    fn parse_generic_sig_l(&mut self) -> bool {
        self.pos += 1; // skip 'l' (ends a generic signature with 1 param)
        self.push(Node::GenericSig).is_some()
    }

    fn parse_generic_sig_r(&mut self) -> bool {
        self.pos += 1; // skip 'r' (generic param counts follow until 'l', e.g. `r0_l`, `r1_l`)
        while let Some(c) = self.peek() {
            if c == b'_' || c.is_ascii_digit() || c == b'z' {
                self.pos += 1;
            } else {
                break;
            }
        }
        true
    }

    fn skip_generic_param_index(&mut self) {
        match self.peek() {
            Some(b'z' | b'_') => self.pos += 1,
            Some(b'd') => {
                self.pos += 1;
                let _ = self.read_index();
                let _ = self.read_index();
            }
            Some(c) if c.is_ascii_digit() => {
                let _ = self.read_index();
            }
            _ => {}
        }
    }

    fn parse_generic_req(&mut self) -> bool {
        self.pos += 1; // skip 'R'
        let Some(c) = self.next() else { return false };
        match c {
            // Protocol conformance on param `z` (A), `_` (B), `<n>_`, `d__`:
            b'z' | b'_' => {
                let _proto = self.pop_protocol();
            }
            b'd' => {
                let _ = self.read_index();
                let _ = self.read_index();
                let _proto = self.pop_protocol();
            }
            b'p' => {
                // `Rpz` / `Rp_` / `Rp0_` / `Rpd...`: protocol conformance of associated type
                self.skip_generic_param_index();
                let _assoc = self.pop();
                let _proto = self.pop_protocol();
            }
            b's' | b't' => {
                // Same-type requirement (`Rsz`, `Rs_`, `Rs0_`, `Rsd__`, `Rtz`, `Rt_`)
                self.skip_generic_param_index();
                let _ = self.pop();
            }
            b'S' | b'T' => {
                // Same-type requirement on two explicit types (`RS`, `RT`)
                let _ = self.pop();
                let _ = self.pop();
            }
            b'l' => {
                // Layout constraint on inline generic param (`RlzC`, `Rl_C`, etc.): no stack pop!
                self.skip_generic_param_index();
                let _layout = self.next();
            }
            b'L' => {
                // Layout constraint on explicit type on stack (`RLC`)
                let _layout = self.next();
                let _ = self.pop();
            }
            _ => {
                if c.is_ascii_digit() {
                    self.pos -= 1;
                    let _ = self.read_index();
                }
                let _ = self.pop_protocol();
            }
        }
        true
    }

    fn parse_metadata(&mut self) -> bool {
        self.pos += 1;
        let Some(c) = self.next() else { return false };
        if c == b'c' {
            // Protocol conformance descriptor: optional GenericSig, optional module, proto, ty
            if self.stack.last().is_some_and(|&id| matches!(self.nodes[id], Node::GenericSig)) {
                let _ = self.pop();
            }
            let Some(proto) = self.pop_protocol() else { return false };
            let Some(ty) = self.pop() else { return false };
            // If `proto` was actually the conformance module (e.g. `AA` at the end of `Mc`), check if ty is the proto!
            let (ty, proto) = if matches!(self.nodes[proto], Node::Module(_) | Node::Ident(_))
                && !self.stack.is_empty()
            {
                let Some(real_ty) = self.pop() else {
                    return self
                        .push(Node::Conformance { ty, proto, prefix: "protocol conformance descriptor for " })
                        .is_some();
                };
                (real_ty, ty)
            } else {
                (ty, proto)
            };
            return self
                .push(Node::Conformance { ty, proto, prefix: "protocol conformance descriptor for " })
                .is_some();
        }
        let (prefix, kind) = match c {
            b'a' => ("type metadata accessor for ", Kind::FUNCTION | Kind::TYPEINFO),
            b'n' => ("nominal type descriptor for ", Kind::TYPEINFO),
            b'p' => ("protocol descriptor for ", Kind::TYPEINFO),
            b'f' => ("full type metadata for ", Kind::VTABLE | Kind::TYPEINFO),
            b'm' => ("metaclass for ", Kind::TYPEINFO),
            b'N' => ("type metadata for ", Kind::TYPEINFO),
            b'L' => ("type metadata lazy cache for ", Kind::TYPEINFO),
            b'l' => ("type metadata instantiation cache for ", Kind::TYPEINFO),
            b'I' => ("type metadata instantiation function for ", Kind::FUNCTION | Kind::TYPEINFO),
            b'i' => ("type metadata completion function for ", Kind::FUNCTION | Kind::TYPEINFO),
            b'o' => ("class metadata base offset for ", Kind::TYPEINFO),
            b'v' => ("field offset for ", Kind::TYPEINFO),
            b'P' => ("generic type metadata pattern for ", Kind::TYPEINFO),
            b'V' => ("value witness table for ", Kind::VTABLE),
            b'F' => ("reflection metadata field descriptor ", Kind::TYPEINFO),
            b'A' => ("reflection metadata associated type descriptor ", Kind::TYPEINFO),
            b'B' => ("reflection metadata builtin descriptor ", Kind::TYPEINFO),
            b'C' => ("reflection metadata super class descriptor ", Kind::TYPEINFO),
            b'D' | b'u' => ("method lookup function for ", Kind::FUNCTION),
            _ => ("metadata for ", Kind::TYPEINFO),
        };
        let Some(inner) = self.pop() else { return false };
        // `Mp` (protocol descriptor) or `Mn` (nominal) may sit directly above `(ctx, ident)` without `P`/`V`!
        let inner = if matches!(c, b'p' | b'n') && matches!(self.nodes[inner], Node::Ident(_)) {
            if let Some(ctx) = self.pop_context() {
                self.push_sub_node(Node::Nominal { ctx, name: inner }).unwrap_or(inner)
            } else {
                inner
            }
        } else {
            inner
        };
        self.push(Node::Wrapper { prefix, inner, kind }).is_some()
    }

    fn parse_witness(&mut self) -> bool {
        self.pos += 1;
        let Some(c) = self.next() else { return false };
        match c {
            b'V' => {
                let Some(inner) = self.pop() else { return false };
                self.push(Node::Wrapper { prefix: "value witness table for ", inner, kind: Kind::VTABLE })
                    .is_some()
            }
            b'P' | b'p' | b'L' | b'l' | b'i' | b'I' => {
                let prefix = match c {
                    b'P' | b'p' => "protocol witness table for ",
                    b'L' => "lazy protocol witness table cache variable for ",
                    b'l' => "lazy protocol witness table accessor for ",
                    _ => "protocol witness table template for ",
                };
                let Some(proto) = self.pop_protocol() else { return false };
                let Some(ty) = self.pop() else { return false };
                self.push(Node::Conformance { ty, proto, prefix }).is_some()
            }
            b'O' => {
                let op = self.next().unwrap_or(b'?');
                let prefix = match op {
                    b'c' => "outlined copy of ",
                    b'y' => "outlined init with copy of ",
                    b'b' => "outlined init with take of ",
                    b'd' => "outlined assign with copy of ",
                    b'f' => "outlined assign with take of ",
                    b'h' => "outlined destroy of ",
                    b'r' => "outlined retain of ",
                    b's' => "outlined release of ",
                    b'e' => "outlined init with take no-value-witness of ",
                    _ => "outlined value op of ",
                };
                let Some(inner) = self.pop() else { return false };
                self.push(Node::Wrapper { prefix, inner, kind: Kind::FUNCTION | Kind::THUNK }).is_some()
            }
            b'T' | b't' => {
                let Some(inner) = self.pop() else { return false };
                self.push(Node::Wrapper {
                    prefix: "associated type metadata accessor for ",
                    inner,
                    kind: Kind::FUNCTION,
                })
                .is_some()
            }
            _ => {
                let Some(inner) = self.pop() else { return false };
                self.push(Node::Wrapper { prefix: "witness for ", inner, kind: Kind::VTABLE }).is_some()
            }
        }
    }

    fn parse_thunk_or_descriptor(&mut self) -> bool {
        self.pos += 1;
        let Some(c) = self.next() else { return false };
        match c {
            b'q' => {
                let Some(inner) = self.pop() else { return false };
                self.push(Node::Wrapper { prefix: "method descriptor for ", inner, kind: Kind::TYPEINFO })
                    .is_some()
            }
            b'j' => {
                let Some(inner) = self.pop() else { return false };
                self.push(Node::Wrapper {
                    prefix: "dispatch thunk of ",
                    inner,
                    kind: Kind::FUNCTION | Kind::THUNK,
                })
                .is_some()
            }
            b'u' => {
                let Some(inner) = self.pop() else { return false };
                self.push(Node::Wrapper { prefix: "async function pointer to ", inner, kind: Kind::FUNCTION })
                    .is_some()
            }
            b'o' => {
                let Some(inner) = self.pop() else { return false };
                self.push(Node::Wrapper { prefix: "@objc ", inner, kind: Kind::FUNCTION | Kind::THUNK })
                    .is_some()
            }
            b'O' => {
                let Some(inner) = self.pop() else { return false };
                self.push(Node::Wrapper { prefix: "@nonobjc ", inner, kind: Kind::FUNCTION | Kind::THUNK })
                    .is_some()
            }
            b'A' => {
                let Some(inner) = self.pop() else { return false };
                self.push(Node::Wrapper {
                    prefix: "partial apply forwarder for ",
                    inner,
                    kind: Kind::FUNCTION | Kind::THUNK,
                })
                .is_some()
            }
            b'W' => {
                let Some(inner) = self.pop() else { return false };
                self.push(Node::Wrapper {
                    prefix: "protocol witness for ",
                    inner,
                    kind: Kind::FUNCTION | Kind::THUNK,
                })
                .is_some()
            }
            b'R' | b'r' => {
                let Some(inner) = self.pop() else { return false };
                self.push(Node::Wrapper {
                    prefix: "reabstraction thunk for ",
                    inner,
                    kind: Kind::FUNCTION | Kind::THUNK,
                })
                .is_some()
            }
            b'm' => {
                let Some(inner) = self.pop() else { return false };
                self.push(Node::Wrapper { prefix: "merged ", inner, kind: Kind::FUNCTION }).is_some()
            }
            b'b' => {
                let Some(proto) = self.pop_protocol() else { return false };
                let Some(ty) = self.pop() else { return false };
                self.push(Node::Conformance { ty, proto, prefix: "base conformance descriptor for " })
                    .is_some()
            }
            b'n' => {
                // Associated conformance descriptor: `[ty, assoc_name, base_proto, _, proto]`
                let Some(proto) = self.pop_protocol() else { return false };
                if self.stack.last().is_some_and(|&id| matches!(self.nodes[id], Node::FirstElementMarker)) {
                    let _ = self.pop();
                }
                let Some(base_proto) = self.pop_protocol() else { return false };
                let Some(name_id) = self.pop() else { return false };
                let Some(ty) = self.pop() else { return false };
                let name = self.ident_str(name_id).unwrap_or_else(|| "Assoc".to_string());
                self.push(Node::AssocConformance { ty, base_proto, name, proto }).is_some()
            }
            b'f' | b's' | b'g' => {
                self.pos = self.src.len();
                let Some(inner) = self.pop() else { return false };
                self.push(Node::Specialized { inner }).is_some()
            }
            b'k' | b'K' => {
                let Some(inner) = self.pop() else { return false };
                self.push(Node::Wrapper { prefix: "key path accessor for ", inner, kind: Kind::FUNCTION })
                    .is_some()
            }
            b'v' => {
                let _ = self.read_index();
                let Some(inner) = self.pop() else { return false };
                self.push(Node::Wrapper { prefix: "outlined variable of ", inner, kind: Kind::empty() })
                    .is_some()
            }
            _ => {
                let Some(inner) = self.pop() else { return false };
                self.push(Node::Wrapper { prefix: "thunk for ", inner, kind: Kind::FUNCTION | Kind::THUNK })
                    .is_some()
            }
        }
    }

    fn ident_str(&self, id: usize) -> Option<String> {
        match &self.nodes[id] {
            Node::Ident(s) | Node::Module(s) => Some(s.clone()),
            Node::PrivateDecl { name } => Some(name.clone()),
            _ => None,
        }
    }

    // ---- Rendering -----------------------------------------------------------------------------

    fn render_full(&self, id: usize, out: &mut String, depth: usize) {
        if depth >= MAX_DEPTH || out.len() > MAX_INPUT {
            return;
        }
        match &self.nodes[id] {
            Node::Ident(s) | Node::Module(s) | Node::Builtin(s) => out.push_str(s),
            Node::PrivateDecl { name } => out.push_str(name),
            Node::Nominal { ctx, name } => {
                let ctx_is_objc_c = matches!(&self.nodes[*ctx], Node::Module(m) if m == "__C");
                if !ctx_is_objc_c {
                    self.render_full(*ctx, out, depth + 1);
                    out.push('.');
                }
                self.render_full(*name, out, depth + 1);
            }
            Node::Extension { module, ctx } => {
                out.push_str("(extension in ");
                self.render_full(*module, out, depth + 1);
                out.push_str("):");
                self.render_full(*ctx, out, depth + 1);
            }
            Node::BoundGeneric { base, args } => {
                self.render_full(*base, out, depth + 1);
                out.push('<');
                for (i, &arg) in args.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    self.render_full(arg, out, depth + 1);
                }
                out.push('>');
            }
            Node::Optional(inner) => {
                self.render_full(*inner, out, depth + 1);
                out.push('?');
            }
            Node::Tuple(elems) => {
                out.push('(');
                for (i, (label, elem)) in elems.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    if let Some(l) = label {
                        out.push_str(l);
                        out.push_str(": ");
                    }
                    self.render_full(*elem, out, depth + 1);
                }
                out.push(')');
            }
            Node::FunctionType { args, ret, throws, async_ } => {
                self.render_fn_sig(args, &[], *ret, *throws, *async_, out, depth + 1);
            }
            Node::Metatype(inner) => {
                self.render_full(*inner, out, depth + 1);
                out.push_str(".Type");
            }
            Node::InOut(inner) => {
                out.push_str("inout ");
                self.render_full(*inner, out, depth + 1);
            }
            Node::Owned(inner) => {
                out.push_str("__owned ");
                self.render_full(*inner, out, depth + 1);
            }
            Node::Shared(inner) => {
                out.push_str("__shared ");
                self.render_full(*inner, out, depth + 1);
            }
            Node::Existential(protos) => {
                if protos.is_empty() {
                    out.push_str("Any");
                } else {
                    for (i, &p) in protos.iter().enumerate() {
                        if i > 0 {
                            out.push_str(" & ");
                        }
                        self.render_full(p, out, depth + 1);
                    }
                }
            }
            Node::DependentParam { depth: d, index } => {
                let letter = (b'A' + (*index as u8 % 26)) as char;
                out.push(letter);
                if *d > 0 {
                    out.push_str(&d.to_string());
                }
            }
            Node::DependentMember { base, name } => {
                self.render_full(*base, out, depth + 1);
                out.push('.');
                out.push_str(name);
            }
            Node::OpaqueReturn => out.push_str("some"),
            Node::EmptyList => out.push_str("()"),
            Node::FirstElementMarker | Node::GenericSig => {}
            Node::Function { ctx, name, labels, ty, is_static, flavor } => {
                if *is_static {
                    out.push_str("static ");
                }
                self.render_full(*ctx, out, depth + 1);
                out.push('.');
                match flavor {
                    FnFlavor::Allocator => out.push_str("__allocating_init"),
                    FnFlavor::Deallocator => out.push_str("__deallocating_deinit"),
                    _ => self.render_full(*name, out, depth + 1),
                }
                if !matches!(flavor, FnFlavor::Deallocator | FnFlavor::Destructor | FnFlavor::EnumElement) {
                    if let Node::FunctionType { args, ret, throws, async_ } = &self.nodes[*ty] {
                        self.render_fn_sig(args, labels, *ret, *throws, *async_, out, depth + 1);
                    } else {
                        self.render_full(*ty, out, depth + 1);
                    }
                }
            }
            Node::Variable { ctx, name, ty, is_static, accessor } => {
                if *is_static {
                    out.push_str("static ");
                }
                self.render_full(*ctx, out, depth + 1);
                out.push('.');
                self.render_full(*name, out, depth + 1);
                out.push_str(accessor.suffix());
                out.push_str(" : ");
                self.render_full(*ty, out, depth + 1);
            }
            Node::Subscript { ctx, ty, is_static, accessor } => {
                if *is_static {
                    out.push_str("static ");
                }
                self.render_full(*ctx, out, depth + 1);
                out.push_str(".subscript");
                out.push_str(accessor.suffix());
                self.render_full(*ty, out, depth + 1);
            }
            Node::Closure { ctx, index, implicit } => {
                if *implicit {
                    out.push_str("implicit ");
                }
                out.push_str("closure #");
                out.push_str(&(index + 1).to_string());
                out.push_str(" in ");
                self.render_full(*ctx, out, depth + 1);
            }
            Node::DefaultArg { ctx, index } => {
                out.push_str("default argument ");
                out.push_str(&index.to_string());
                out.push_str(" of ");
                self.render_full(*ctx, out, depth + 1);
            }
            Node::Wrapper { prefix, inner, .. } => {
                out.push_str(prefix);
                self.render_full(*inner, out, depth + 1);
            }
            Node::Conformance { ty, proto, prefix } => {
                out.push_str(prefix);
                self.render_full(*ty, out, depth + 1);
                out.push_str(": ");
                self.render_full(*proto, out, depth + 1);
            }
            Node::AssocConformance { ty, base_proto, name, proto } => {
                out.push_str("associated conformance descriptor for ");
                self.render_full(*ty, out, depth + 1);
                out.push('.');
                self.render_full(*base_proto, out, depth + 1);
                out.push('.');
                out.push_str(name);
                out.push_str(": ");
                self.render_full(*proto, out, depth + 1);
            }
            Node::Specialized { inner } => {
                out.push_str("specialized ");
                self.render_full(*inner, out, depth + 1);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_fn_sig(
        &self,
        args: &[usize],
        labels: &[Option<String>],
        ret: usize,
        throws: bool,
        async_: bool,
        out: &mut String,
        depth: usize,
    ) {
        out.push('(');
        for (i, &arg) in args.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            if let Some(label) = labels.get(i) {
                match label {
                    Some(l) => {
                        out.push_str(l);
                        out.push_str(": ");
                    }
                    None => out.push_str("_: "),
                }
            }
            self.render_full(arg, out, depth + 1);
        }
        out.push(')');
        if async_ {
            out.push_str(" async");
        }
        if throws {
            out.push_str(" throws");
        }
        out.push_str(" -> ");
        if matches!(self.nodes[ret], Node::EmptyList) {
            out.push_str("()");
        } else {
            self.render_full(ret, out, depth + 1);
        }
    }

    fn render_short(
        &self,
        id: usize,
        short: &mut String,
        params: &mut String,
        kind: &mut Kind,
        depth: usize,
    ) {
        if depth >= MAX_DEPTH {
            return;
        }
        match &self.nodes[id] {
            Node::Function { ctx, name, labels, ty, flavor, .. } => {
                *kind |= Kind::FUNCTION;
                match flavor {
                    FnFlavor::Allocator | FnFlavor::Constructor => *kind |= Kind::CTOR,
                    FnFlavor::Deallocator | FnFlavor::Destructor => *kind |= Kind::DTOR,
                    _ => {}
                }
                self.render_qual(*ctx, short, depth + 1);
                short.push('.');
                match flavor {
                    FnFlavor::Allocator => short.push_str("__allocating_init"),
                    FnFlavor::Deallocator => short.push_str("__deallocating_deinit"),
                    _ => self.render_qual(*name, short, depth + 1),
                }
                if let Node::FunctionType { args, ret, throws, async_ } = &self.nodes[*ty] {
                    self.render_fn_sig(args, labels, *ret, *throws, *async_, params, depth + 1);
                }
            }
            Node::Variable { ctx, name, accessor, .. } => {
                if accessor.is_fn() {
                    *kind |= Kind::FUNCTION;
                }
                self.render_qual(*ctx, short, depth + 1);
                short.push('.');
                self.render_qual(*name, short, depth + 1);
                short.push_str(accessor.suffix());
            }
            Node::Subscript { ctx, ty, accessor, .. } => {
                if accessor.is_fn() {
                    *kind |= Kind::FUNCTION;
                }
                self.render_qual(*ctx, short, depth + 1);
                short.push_str(".subscript");
                short.push_str(accessor.suffix());
                self.render_full(*ty, params, depth + 1);
            }
            Node::Closure { ctx, index, .. } => {
                *kind |= Kind::FUNCTION | Kind::LAMBDA;
                self.render_qual(*ctx, short, depth + 1);
                short.push_str(".closure_");
                short.push_str(&(index + 1).to_string());
            }
            Node::DefaultArg { ctx, index } => {
                *kind |= Kind::FUNCTION;
                self.render_qual(*ctx, short, depth + 1);
                short.push_str(".default_arg_");
                short.push_str(&index.to_string());
            }
            Node::Wrapper { prefix, inner, kind: k } => {
                *kind |= *k;
                let tag = short_tag(prefix);
                self.render_short(*inner, short, params, kind, depth + 1);
                if !tag.is_empty() {
                    short.push('.');
                    short.push_str(tag);
                }
            }
            Node::Conformance { ty, proto, prefix } => {
                *kind |= Kind::TYPEINFO;
                self.render_qual(*ty, short, depth + 1);
                short.push('.');
                self.render_qual(*proto, short, depth + 1);
                let tag = short_tag(prefix);
                if !tag.is_empty() {
                    short.push('.');
                    short.push_str(tag);
                }
            }
            Node::AssocConformance { ty, name, proto, .. } => {
                *kind |= Kind::TYPEINFO;
                self.render_qual(*ty, short, depth + 1);
                short.push('.');
                short.push_str(name);
                short.push('.');
                self.render_qual(*proto, short, depth + 1);
                short.push_str(".assoc_conformance");
            }
            Node::Specialized { inner } => {
                *kind |= Kind::CLONE;
                self.render_short(*inner, short, params, kind, depth + 1);
            }
            _ => self.render_qual(id, short, depth + 1),
        }
    }

    fn render_qual(&self, id: usize, out: &mut String, depth: usize) {
        if depth >= MAX_DEPTH || out.len() > MAX_INPUT {
            return;
        }
        match &self.nodes[id] {
            Node::Ident(s) | Node::Module(s) | Node::Builtin(s) => out.push_str(s),
            Node::PrivateDecl { name } => out.push_str(name),
            Node::Nominal { ctx, name } => {
                let ctx_is_objc_c = matches!(&self.nodes[*ctx], Node::Module(m) if m == "__C");
                if !ctx_is_objc_c {
                    self.render_qual(*ctx, out, depth + 1);
                    out.push('.');
                }
                self.render_qual(*name, out, depth + 1);
            }
            Node::Extension { ctx, .. } => self.render_qual(*ctx, out, depth + 1),
            Node::BoundGeneric { base, .. } => self.render_qual(*base, out, depth + 1),
            Node::Optional(inner) => {
                self.render_qual(*inner, out, depth + 1);
                out.push_str("_opt");
            }
            _ => self.render_full(id, out, depth + 1),
        }
    }
}

fn short_tag(prefix: &str) -> &'static str {
    if prefix.starts_with("type metadata accessor") {
        "metadata_accessor"
    } else if prefix.starts_with("nominal type descriptor") {
        "type_descriptor"
    } else if prefix.starts_with("protocol descriptor") {
        "protocol_descriptor"
    } else if prefix.starts_with("protocol conformance") {
        "conformance"
    } else if prefix.starts_with("base conformance") {
        "base_conformance"
    } else if prefix.starts_with("method descriptor") {
        "method_descriptor"
    } else if prefix.starts_with("dispatch thunk") {
        "dispatch_thunk"
    } else if prefix.starts_with("async function pointer") {
        "async_ptr"
    } else if prefix.starts_with("opaque type descriptor") {
        "opaque_type"
    } else if prefix.starts_with("value witness") {
        "value_witness"
    } else if prefix.starts_with("protocol witness table") || prefix.starts_with("lazy protocol witness") {
        "witness_table"
    } else if prefix.starts_with("protocol witness for") {
        "protocol_witness"
    } else if prefix.starts_with("partial apply") {
        "partial_apply"
    } else if prefix.starts_with("@objc") {
        "objc_thunk"
    } else if prefix.starts_with("outlined copy") {
        "outlined_copy"
    } else if prefix.starts_with("outlined destroy") {
        "outlined_destroy"
    } else if prefix.starts_with("outlined") {
        "outlined"
    } else if prefix.starts_with("full type metadata") || prefix.starts_with("type metadata for") {
        "metadata"
    } else if prefix.starts_with("metaclass") {
        "metaclass"
    } else {
        ""
    }
}

fn read_number(bytes: &[u8], mut pos: usize) -> Option<(usize, usize)> {
    let start = pos;
    let mut n = 0usize;
    while pos < bytes.len() && bytes[pos].is_ascii_digit() {
        n = n.checked_mul(10)?.checked_add((bytes[pos] - b'0') as usize)?;
        pos += 1;
        if n > MAX_INPUT {
            return None;
        }
    }
    if pos == start {
        return None;
    }
    Some((n, pos))
}
