//! Mach-O Objective-C runtime metadata extraction:
//! - selector stubs (`__objc_stubs` -> `_objc_msgSend$<sel>`)
//! - class / metaclass / category methods (`__objc_classlist`, `__objc_catlist`, `__objc_methlist`)
//! - data globals: `__cfstring` (`cfstr_*`), `__objc_selrefs` (`selRef_*`),
//!   `__objc_classrefs` (`classRef_*`), `__objc_superrefs` (`superRef_*`),
//!   `__objc_protorefs` (`protoRef_*`), class/metaclass objects (`OBJC_CLASS_*`),
//!   and `__objc_ivar` offset slots (`OBJC_IVAR_*`).
//!
//! Works even on fully stripped macOS/iOS ARM64 & arm64e binaries because these sections
//! are required by the Objective-C runtime and cannot be stripped.

use fd_arm64::decode::{AddrMode, Op, decode};
use fd_core::Va;
use fd_discover::{FuncId, Program};
use fd_image::{Arch, Bytes, Format, Image};
use rustc_hash::FxHashSet;

/// Objective-C selector stubs, methods, and runtime data globals recovered from Mach-O sections.
#[derive(Default)]
pub(crate) struct ObjcMetadata {
    /// `(func_id, selector)` for every `_objc_msgSend$<selector>` stub (sorted by `FuncId`).
    pub stubs: Vec<(FuncId, String)>,
    /// `(func_id, display_name)` for Objective-C methods (`-[Class sel:]`, `+[Class sel:]`),
    /// sorted by `FuncId`.
    pub methods: Vec<(FuncId, String)>,
    /// `(va, display_name, c_ident_stem)` for Objective-C data globals (`cfstr_*`, `selRef_*`,
    /// `classRef_*`, `superRef_*`, `protoRef_*`, `OBJC_CLASS_*`, `OBJC_IVAR_*`), sorted by `va`.
    pub data: Vec<(u64, String, String)>,
}

impl ObjcMetadata {
    pub(crate) fn parse(image: &Image, program: &Program) -> Self {
        if image.format() != Format::MachO || image.arch() != Arch::Aarch64 {
            return Self::default();
        }
        let mut out = Self::default();
        out.scan_stubs(image, program);
        out.scan_classes(image, program);
        out.scan_categories(image, program);
        out.scan_cfstrings(image);
        out.scan_selrefs(image);
        out.scan_classrefs(image, "__objc_classrefs", "OBJC_CLASS_$_", "classRef_");
        out.scan_classrefs(image, "__objc_superrefs", "OBJC_SUPER_$_", "superRef_");
        out.scan_protorefs(image);
        out.stubs.sort_unstable_by_key(|s| s.0);
        out.stubs.dedup_by_key(|s| s.0);
        out.methods.sort_unstable_by_key(|m| m.0);
        out.methods.dedup_by_key(|m| m.0);
        out.data.sort_unstable_by_key(|d| d.0);
        out.data.dedup_by_key(|d| d.0);
        out
    }

    fn scan_stubs(&mut self, image: &Image, program: &Program) {
        let mut seen = FxHashSet::default();
        if let Some(sec) = image.section_by_name("__objc_stubs") {
            let start = sec.va;
            let end = start.saturating_add(sec.size);
            for func in program.functions() {
                let va = func.entry().0;
                if va < start || va >= end {
                    continue;
                }
                if let Some(sel) = extract_stub_selector(image, va) {
                    seen.insert(func.id());
                    self.stubs.push((func.id(), sel));
                }
            }
        }
        // Fallback: any function with an `_objc_msgSend$` symbol outside `__objc_stubs`.
        for sym in image.symbols() {
            let Some(sel) = sym.name.strip_prefix("_objc_msgSend$") else { continue };
            if sel.is_empty() {
                continue;
            }
            if let Some(id) = program.function_at(Va(sym.va))
                && seen.insert(id)
            {
                self.stubs.push((id, sel.to_string()));
            }
        }
    }

    fn scan_classes(&mut self, image: &Image, program: &Program) {
        let Some(sec) = image.section_by_name("__objc_classlist") else {
            return;
        };
        let count = sec.size / 8;
        for i in 0..count {
            let Some(cls_va) = image.read_pointer(sec.va + i * 8) else { continue };
            if cls_va == 0 {
                continue;
            }
            // Instance methods & ivars from `cls_va`.
            let Some((class_name, inst_methods, ivars_va)) = read_class_ro(image, cls_va) else { continue };
            self.data.push((
                cls_va,
                format!("OBJC_CLASS_$__{class_name}"),
                format!("OBJC_CLASS_{}", sanitize_stem(&class_name, 64)),
            ));
            if inst_methods != 0 {
                self.read_method_list(image, program, inst_methods, '-', &class_name, None);
            }
            if ivars_va != 0 {
                self.read_ivar_list(image, ivars_va, &class_name);
            }
            // Class methods from metaclass (`*(cls_va + 0)`).
            if let Some(meta_va) = image.read_pointer(cls_va)
                && meta_va != 0
                && let Some((_, cls_methods, _)) = read_class_ro(image, meta_va)
            {
                self.data.push((
                    meta_va,
                    format!("OBJC_METACLASS_$__{class_name}"),
                    format!("OBJC_METACLASS_{}", sanitize_stem(&class_name, 64)),
                ));
                if cls_methods != 0 {
                    self.read_method_list(image, program, cls_methods, '+', &class_name, None);
                }
            }
        }
    }

    fn read_ivar_list(&mut self, image: &Image, list_va: u64, class_name: &str) {
        let Some(entsize) = read_u32(image, list_va) else { return };
        let Some(count) = read_u32(image, list_va + 4) else { return };
        if count == 0 || count > 4096 || !(32..=64).contains(&entsize) {
            return;
        }
        let cls_stem = sanitize_stem(class_name, 48);
        let base = list_va + 8;
        for i in 0..u64::from(count) {
            let entry = base + i * u64::from(entsize);
            let Some(offset_va) = image.read_pointer(entry) else { continue };
            let Some(name_va) = image.read_pointer(entry + 8) else { continue };
            if offset_va == 0 {
                continue;
            }
            let Some(ivar_name) = read_cstr(image, name_va, 256) else { continue };
            let display = format!("OBJC_IVAR_$_{class_name}.{ivar_name}");
            let stem = format!("OBJC_IVAR_{cls_stem}_{}", sanitize_stem(&ivar_name, 48));
            self.data.push((offset_va, display, stem));
        }
    }

    fn scan_categories(&mut self, image: &Image, program: &Program) {
        let Some(sec) = image.section_by_name("__objc_catlist") else {
            return;
        };
        let count = sec.size / 8;
        for i in 0..count {
            let Some(cat_va) = image.read_pointer(sec.va + i * 8) else { continue };
            if cat_va == 0 {
                continue;
            }
            let Some(cat_name_va) = image.read_pointer(cat_va) else { continue };
            let Some(cat_name) = read_cstr(image, cat_name_va, 256) else { continue };
            let class_name = category_class_name(image, cat_va + 8).unwrap_or_else(|| "Unknown".to_string());
            if let Some(inst_methods) = image.read_pointer(cat_va + 16)
                && inst_methods != 0
            {
                self.read_method_list(image, program, inst_methods, '-', &class_name, Some(&cat_name));
            }
            if let Some(cls_methods) = image.read_pointer(cat_va + 24)
                && cls_methods != 0
            {
                self.read_method_list(image, program, cls_methods, '+', &class_name, Some(&cat_name));
            }
        }
    }

    fn scan_cfstrings(&mut self, image: &Image) {
        let Some(sec) = image.section_by_name("__cfstring") else {
            return;
        };
        let count = sec.size / 32;
        for i in 0..count {
            let va = sec.va + i * 32;
            let Some(flags) = read_u64(image, va + 8) else { continue };
            let Some(data_va) = image.read_pointer(va + 16) else { continue };
            let Some(len) = read_u64(image, va + 24) else { continue };
            if data_va == 0 {
                continue;
            }
            let is_utf16 = (flags & 0x10) != 0;
            let text = if len == 0 {
                String::new()
            } else if is_utf16 {
                let Some(s) = read_utf16le(image, data_va, len.min(256) as usize) else { continue };
                s
            } else {
                let Some(s) = read_utf8_len(image, data_va, len.min(256) as usize) else { continue };
                s
            };
            let display = format!("@\"{text}\"");
            let stem = if text.is_empty() {
                "cfstr_empty".to_string()
            } else {
                let clean = sanitize_stem(&text, 40);
                if clean.is_empty() { format!("cfstr_{va:x}") } else { format!("cfstr_{clean}") }
            };
            self.data.push((va, display, stem));
        }
    }

    fn scan_selrefs(&mut self, image: &Image) {
        let Some(sec) = image.section_by_name("__objc_selrefs") else {
            return;
        };
        let count = sec.size / 8;
        for i in 0..count {
            let va = sec.va + i * 8;
            let Some(sel_va) = image.read_pointer(va) else { continue };
            let Some(sel) = read_cstr(image, sel_va, 512) else { continue };
            let display = format!("@selector({sel})");
            let stem = format!("selRef_{}", sanitize_stem(&sel, 56));
            self.data.push((va, display, stem));
        }
    }

    fn scan_classrefs(&mut self, image: &Image, section: &str, display_prefix: &str, ident_prefix: &str) {
        let Some(sec) = image.section_by_name(section) else {
            return;
        };
        let count = sec.size / 8;
        for i in 0..count {
            let va = sec.va + i * 8;
            let Some(class_name) = category_class_name(image, va) else { continue };
            let display = format!("{display_prefix}{class_name}");
            let stem = format!("{ident_prefix}{}", sanitize_stem(&class_name, 56));
            self.data.push((va, display, stem));
        }
    }

    fn scan_protorefs(&mut self, image: &Image) {
        let Some(sec) = image.section_by_name("__objc_protorefs") else {
            return;
        };
        let count = sec.size / 8;
        for i in 0..count {
            let va = sec.va + i * 8;
            let Some(proto_va) = image.read_pointer(va) else { continue };
            if proto_va == 0 {
                continue;
            }
            let Some(name_va) = image.read_pointer(proto_va + 8) else { continue };
            let Some(proto_name) = read_cstr(image, name_va, 256) else { continue };
            let display = format!("@protocol({proto_name})");
            let stem = format!("protoRef_{}", sanitize_stem(&proto_name, 56));
            self.data.push((va, display, stem));
        }
    }

    fn read_method_list(
        &mut self,
        image: &Image,
        program: &Program,
        list_va: u64,
        prefix: char,
        class_name: &str,
        category: Option<&str>,
    ) {
        let Some(entsize_flags) = read_u32(image, list_va) else { return };
        let Some(count) = read_u32(image, list_va + 4) else { return };
        if count == 0 || count > 65_536 {
            return;
        }
        let is_small = (entsize_flags & 0x8000_0000) != 0;
        let is_direct_sel = (entsize_flags & 0x4000_0000) != 0;
        let entsize = u64::from(entsize_flags & 0x0000_fffc);
        let min_size = if is_small { 12 } else { 24 };
        if entsize < min_size || entsize > 64 {
            return;
        }
        let base = list_va + 8;
        let methname_sec = image.section_by_name("__objc_methname");
        for i in 0..u64::from(count) {
            let entry = base + i * entsize;
            let (sel, imp_va) = if is_small {
                let Some(name_rel) = read_i32(image, entry) else { continue };
                let Some(imp_rel) = read_i32(image, entry + 8) else { continue };
                let name_target = entry.wrapping_add_signed(i64::from(name_rel));
                let imp_va = (entry + 8).wrapping_add_signed(i64::from(imp_rel));
                let in_methname = methname_sec
                    .as_ref()
                    .is_some_and(|s| name_target >= s.va && name_target < s.va.saturating_add(s.size));
                let sel_va = if is_direct_sel || in_methname {
                    name_target
                } else {
                    match image.read_pointer(name_target) {
                        Some(p) if p != 0 => p,
                        _ => name_target,
                    }
                };
                let Some(sel) = read_cstr(image, sel_va, 512) else { continue };
                (sel, imp_va)
            } else {
                let Some(sel_va) = image.read_pointer(entry) else { continue };
                let Some(imp_va) = image.read_pointer(entry + 16) else { continue };
                let Some(sel) = read_cstr(image, sel_va, 512) else { continue };
                (sel, imp_va)
            };
            let Some(id) = program.function_at(Va(imp_va)) else { continue };
            let name = match category {
                Some(cat) => format!("{prefix}[{class_name}({cat}) {sel}]"),
                None => format!("{prefix}[{class_name} {sel}]"),
            };
            self.methods.push((id, name));
        }
    }
}

/// Sanitizes an arbitrary string into a readable C identifier fragment of at most `max_len` bytes.
fn sanitize_stem(s: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_len));
    let mut prev_us = false;
    for b in s.bytes() {
        if out.len() >= max_len {
            break;
        }
        if b.is_ascii_alphanumeric() {
            out.push(b as char);
            prev_us = false;
        } else if !out.is_empty() && !prev_us {
            out.push('_');
            prev_us = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

/// Decodes the first instructions of an `__TEXT,__objc_stubs` entry (`adrp x1, page; ldr x1, [x1, #off]`)
/// and resolves the selector C-string through `__DATA,__objc_selrefs` -> `__TEXT,__objc_methname`.
fn extract_stub_selector(image: &Image, va: u64) -> Option<String> {
    let Bytes::Mapped(bytes) = image.bytes_at(va, 16) else { return None };
    let mut x1_addr: Option<u64> = None;
    let mut selref_va: Option<u64> = None;
    for i in 0..4 {
        let off = i * 4;
        let w = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        let ins = decode(w, va + off as u64);
        match ins.op {
            Op::Adrp if ins.rd == 1 => x1_addr = Some(ins.imm as u64),
            Op::AddImm if ins.rd == 1 && ins.rn == 1 => {
                x1_addr = x1_addr.map(|base| base.wrapping_add(ins.imm as u64));
            }
            Op::Ldr
                if ins.rd == 1
                    && ins.rn == 1
                    && ins.mem_size() == 8
                    && ins.addr_mode() == AddrMode::Offset =>
            {
                selref_va = x1_addr.map(|base| base.wrapping_add(ins.imm as u64));
                break;
            }
            _ => {}
        }
    }
    let selref = selref_va?;
    let methname_va = image.read_pointer(selref)?;
    read_cstr(image, methname_va, 512)
}

/// Reads `(class_name, base_methods_va, ivars_va)` from an `objc_class`'s `class_ro_t`.
fn read_class_ro(image: &Image, cls_va: u64) -> Option<(String, u64, u64)> {
    let bits = image.read_pointer(cls_va + 32)?;
    let ro_va = bits & !7u64;
    if ro_va == 0 {
        return None;
    }
    let name_va = image.read_pointer(ro_va + 24)?;
    let raw_name = read_cstr(image, name_va, 256)?;
    let name = fd_names::swift::demangle_objc_class(&raw_name).unwrap_or(raw_name);
    let base_methods = image.read_pointer(ro_va + 32).unwrap_or(0);
    let ivars = image.read_pointer(ro_va + 48).unwrap_or(0);
    Some((name, base_methods, ivars))
}

fn category_class_name(image: &Image, cls_slot_va: u64) -> Option<String> {
    if let Some(imp) = image.import_by_slot(cls_slot_va) {
        if let Some(stripped) = imp.name.strip_prefix("_OBJC_CLASS_$_") {
            return Some(stripped.to_string());
        }
        return Some(imp.name.to_string());
    }
    let cls_va = image.read_pointer(cls_slot_va)?;
    if cls_va == 0 {
        return None;
    }
    read_class_ro(image, cls_va).map(|(name, _, _)| name)
}

fn read_u32(image: &Image, va: u64) -> Option<u32> {
    let Bytes::Mapped(b) = image.bytes_at(va, 4) else { return None };
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64(image: &Image, va: u64) -> Option<u64> {
    let Bytes::Mapped(b) = image.bytes_at(va, 8) else { return None };
    Some(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}

fn read_i32(image: &Image, va: u64) -> Option<i32> {
    read_u32(image, va).map(|v| v as i32)
}

fn read_utf8_len(image: &Image, va: u64, len: usize) -> Option<String> {
    let Bytes::Mapped(b) = image.bytes_at(va, len as u64) else { return None };
    let s = std::str::from_utf8(b).ok()?;
    let trimmed = s.trim_end_matches('\0');
    Some(trimmed.to_string())
}

fn read_utf16le(image: &Image, va: u64, units: usize) -> Option<String> {
    let Bytes::Mapped(b) = image.bytes_at(va, (units * 2) as u64) else { return None };
    let u16s: Vec<u16> = b.as_chunks::<2>().0.iter().map(|&c| u16::from_le_bytes(c)).collect();
    String::from_utf16(&u16s).ok()
}

fn read_cstr(image: &Image, va: u64, max_len: usize) -> Option<String> {
    if va == 0 {
        return None;
    }
    let mut buf = Vec::new();
    let mut cur = va;
    while buf.len() < max_len {
        let chunk = (max_len - buf.len()).min(64) as u64;
        let Bytes::Mapped(b) = image.bytes_at(cur, chunk) else {
            // Try byte-by-byte near section end.
            let Bytes::Mapped(one) = image.bytes_at(cur, 1) else { return None };
            if one[0] == 0 {
                break;
            }
            if !one[0].is_ascii_graphic() && one[0] != b' ' {
                return None;
            }
            buf.push(one[0]);
            cur += 1;
            continue;
        };
        if let Some(nul) = b.iter().position(|&c| c == 0) {
            if b[..nul].iter().any(|&c| !c.is_ascii_graphic() && c != b' ') {
                return None;
            }
            buf.extend_from_slice(&b[..nul]);
            break;
        }
        if b.iter().any(|&c| !c.is_ascii_graphic() && c != b' ') {
            return None;
        }
        buf.extend_from_slice(b);
        cur += chunk;
    }
    if buf.is_empty() {
        return None;
    }
    String::from_utf8(buf).ok()
}
