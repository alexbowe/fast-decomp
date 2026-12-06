//! AArch64 (ARM64) ISA implementation for `fd-discover`: instruction classification, padding,
//! Mach-O/ELF stub scanning, stack-depth effects, and thunk recognition.

use fd_arm64::decode::{self, AddrMode, FlowKind, Inst, Op};
use fd_core::Va;
use fd_image::{FuncHint, Image};

use crate::isa::{
    ChainBlock, Cursor, Flow, Isa, JumpProof, RegEffect, RegFact, StackOp, Step, TargetCheck, Trap,
};
use crate::program::Thunk;

pub(crate) struct Aarch64;

pub(crate) struct Aarch64Cursor<'a> {
    bytes: &'a [u8],
    base_va: u64,
    pos: usize,
    ins: Inst,
    ins_va: u64,
    /// `ADRP Xd, page` value held in GPR `d` (`0..31`) since the last `seek`.
    adrp_page: [Option<u64>; 31],
    /// Materialized constant address held in GPR `d` (`ADRP+ADD`, `ADR`, etc.).
    const_addr: [Option<u64>; 31],
    /// Constant memory slot address from which GPR `d` was loaded (`LDR Xd, [page + off]` or literal).
    loaded_slot: [Option<u64>; 31],
    /// Constant integer values in `x0` and `x1`, with the VA of the instruction that set them.
    arg_consts: [Option<(u64, u64)>; 2],
    /// Set on `BL`/`BLR`/`BLRA` so the next step clears caller-saved state.
    after_call: bool,
    /// Slot address resolved for the indirect call/jump just decoded.
    call_slot: Option<u64>,
    /// Address materialized by the instruction just decoded (`ADR`, `ADRP+ADD`).
    just_addr: Option<u64>,
}

impl<'a> Aarch64Cursor<'a> {
    fn new(bytes: &'a [u8], va: u64) -> Self {
        Aarch64Cursor {
            bytes,
            base_va: va,
            pos: 0,
            ins: decode::decode(0, va),
            ins_va: va,
            adrp_page: [None; 31],
            const_addr: [None; 31],
            loaded_slot: [None; 31],
            arg_consts: [None; 2],
            after_call: false,
            call_slot: None,
            just_addr: None,
        }
    }

    fn reset_tracking(&mut self) {
        self.adrp_page = [None; 31];
        self.const_addr = [None; 31];
        self.loaded_slot = [None; 31];
        self.arg_consts = [None; 2];
        self.after_call = false;
        self.call_slot = None;
        self.just_addr = None;
    }

    fn clear_caller_saved(&mut self) {
        for r in 0..19 {
            self.adrp_page[r] = None;
            self.const_addr[r] = None;
            self.loaded_slot[r] = None;
        }
        self.arg_consts = [None; 2];
    }

    #[inline]
    fn clear_reg(&mut self, r: u8) {
        let idx = r as usize;
        if idx < 31 {
            self.adrp_page[idx] = None;
            self.const_addr[idx] = None;
            self.loaded_slot[idx] = None;
        }
        if idx < 2 {
            self.arg_consts[idx] = None;
        }
    }

    fn track(&mut self, ins: Inst, va: u64) {
        self.call_slot = None;
        self.just_addr = None;

        if self.after_call {
            self.clear_caller_saved();
            self.after_call = false;
        }

        match ins.op {
            Op::Adrp => {
                if (ins.rd as usize) < 31 {
                    self.clear_reg(ins.rd);
                    let page = ins.imm as u64;
                    self.adrp_page[ins.rd as usize] = Some(page);
                    self.const_addr[ins.rd as usize] = Some(page);
                }
            }
            Op::Adr => {
                let target = ins.imm as u64;
                if (ins.rd as usize) < 31 {
                    self.clear_reg(ins.rd);
                    self.const_addr[ins.rd as usize] = Some(target);
                }
                self.just_addr = Some(target);
            }
            Op::AddImm if (ins.rd as usize) < 31 && (ins.rn as usize) < 31 => {
                let addr = if (ins.rn as usize) < 31 {
                    self.adrp_page[ins.rn as usize]
                        .or(self.const_addr[ins.rn as usize])
                        .map(|base| base.wrapping_add(ins.imm as u64))
                } else {
                    None
                };
                self.clear_reg(ins.rd);
                if let Some(a) = addr {
                    if (ins.rd as usize) < 31 {
                        self.const_addr[ins.rd as usize] = Some(a);
                    }
                    self.just_addr = Some(a);
                }
            }
            Op::Ldr | Op::Ldra if ins.mem_size() == 8 && ins.addr_mode() == AddrMode::Offset => {
                let slot = if (ins.rn as usize) < 31 {
                    self.const_addr[ins.rn as usize].map(|base| base.wrapping_add(ins.imm as u64))
                } else {
                    None
                };
                self.clear_reg(ins.rd);
                if let Some(s) = slot
                    && (ins.rd as usize) < 31
                {
                    self.loaded_slot[ins.rd as usize] = Some(s);
                }
            }
            Op::LdrLit if ins.mem_size() == 8 => {
                self.clear_reg(ins.rd);
                if (ins.rd as usize) < 31 {
                    self.loaded_slot[ins.rd as usize] = Some(ins.imm as u64);
                }
            }
            Op::Movz => {
                self.clear_reg(ins.rd);
                let val = (ins.imm as u64) << ins.aux;
                if (ins.rd as usize) < 2 {
                    self.arg_consts[ins.rd as usize] = Some((val, va));
                }
            }
            Op::Movn => {
                self.clear_reg(ins.rd);
                let mut val = !((ins.imm as u64) << ins.aux);
                if !ins.is_64() {
                    val &= 0xffff_ffff;
                }
                if (ins.rd as usize) < 2 {
                    self.arg_consts[ins.rd as usize] = Some((val, va));
                }
            }
            Op::OrrShift if ins.rn == 31 && ins.shift().1 == 0 => {
                // MOV Rd, Rm
                let src_page =
                    (ins.rm as usize).checked_sub(0).filter(|&i| i < 31).and_then(|i| self.adrp_page[i]);
                let src_addr =
                    (ins.rm as usize).checked_sub(0).filter(|&i| i < 31).and_then(|i| self.const_addr[i]);
                let src_slot =
                    (ins.rm as usize).checked_sub(0).filter(|&i| i < 31).and_then(|i| self.loaded_slot[i]);
                let src_arg = if ins.rm == 31 {
                    Some((0, va))
                } else if (ins.rm as usize) < 2 {
                    self.arg_consts[ins.rm as usize]
                } else {
                    None
                };
                self.clear_reg(ins.rd);
                if (ins.rd as usize) < 31 {
                    self.adrp_page[ins.rd as usize] = src_page;
                    self.const_addr[ins.rd as usize] = src_addr;
                    self.loaded_slot[ins.rd as usize] = src_slot;
                }
                if (ins.rd as usize) < 2 {
                    self.arg_consts[ins.rd as usize] = src_arg;
                }
            }
            Op::Br | Op::Bra | Op::Blr | Op::Blra => {
                if (ins.rn as usize) < 31 {
                    self.call_slot = self.loaded_slot[ins.rn as usize];
                }
                if matches!(ins.op, Op::Blr | Op::Blra) {
                    self.after_call = true;
                }
            }
            Op::Bl => {
                self.after_call = true;
            }
            Op::Ldp | Op::Ldpsw | Op::Ldxp => {
                self.clear_reg(ins.rd);
                self.clear_reg(ins.ra);
                if matches!(ins.addr_mode(), AddrMode::PreIndex | AddrMode::PostIndex) {
                    self.clear_reg(ins.rn);
                }
            }
            Op::Stp | Op::Str | Op::StrVec | Op::StpVec => {
                if matches!(ins.addr_mode(), AddrMode::PreIndex | AddrMode::PostIndex) {
                    self.clear_reg(ins.rn);
                }
            }
            Op::Nop
            | Op::Yield
            | Op::Dmb
            | Op::Dsb
            | Op::Isb
            | Op::Prfm
            | Op::PacLr
            | Op::Pac1716
            | Op::Fcmp
            | Op::FcmpZero
            | Op::Fccmp
            | Op::CcmpReg
            | Op::CcmpImm
            | Op::CcmnReg
            | Op::CcmnImm
            | Op::BCond
            | Op::Cbz
            | Op::Cbnz
            | Op::Tbz
            | Op::Tbnz
            | Op::B
            | Op::Ret
            | Op::Reta => {}
            _ => {
                // Any other instruction that writes a GPR invalidates its tracked state.
                if writes_gpr(ins) {
                    self.clear_reg(ins.rd);
                }
            }
        }
    }
}

fn writes_gpr(ins: Inst) -> bool {
    !matches!(
        ins.op,
        Op::Invalid
            | Op::B
            | Op::Bl
            | Op::BCond
            | Op::Cbz
            | Op::Cbnz
            | Op::Tbz
            | Op::Tbnz
            | Op::Br
            | Op::Blr
            | Op::Ret
            | Op::Bra
            | Op::Blra
            | Op::Reta
            | Op::Brk
            | Op::Hlt
            | Op::Udf
            | Op::Svc
            | Op::Nop
            | Op::Yield
            | Op::Dmb
            | Op::Dsb
            | Op::Isb
            | Op::Clrex
            | Op::Prfm
            | Op::Msr
            | Op::PacLr
            | Op::Pac1716
            | Op::Str
            | Op::Stp
            | Op::LdrVec
            | Op::StrVec
            | Op::LdpVec
            | Op::StpVec
            | Op::LdrVecLit
            | Op::Stlr
            | Op::FmovReg
            | Op::FmovImm
            | Op::FmovGprToFp
            | Op::FmovGprToVecHi
            | Op::Fabs
            | Op::Fneg
            | Op::Fsqrt
            | Op::Fcvt
            | Op::Frint
            | Op::Fadd
            | Op::Fsub
            | Op::Fmul
            | Op::Fnmul
            | Op::Fdiv
            | Op::Fmax
            | Op::Fmin
            | Op::Fmaxnm
            | Op::Fminnm
            | Op::Fmadd
            | Op::Fmsub
            | Op::Fnmadd
            | Op::Fnmsub
            | Op::Fcmp
            | Op::FcmpZero
            | Op::Fccmp
            | Op::Fcsel
            | Op::Scvtf
            | Op::Ucvtf
            | Op::CcmpReg
            | Op::CcmpImm
            | Op::CcmnReg
            | Op::CcmnImm
    )
}

impl Cursor for Aarch64Cursor<'_> {
    fn seek(&mut self, offset: usize) {
        self.pos = offset;
        self.reset_tracking();
    }

    fn step(&mut self) -> Step {
        if self.pos + 4 > self.bytes.len() || (self.pos & 3) != 0 {
            self.ins = decode::decode(0, self.base_va.wrapping_add(self.pos as u64));
            return Step { len: 0, flow: Flow::Invalid };
        }
        let va = self.base_va.wrapping_add(self.pos as u64);
        let word = u32::from_le_bytes([
            self.bytes[self.pos],
            self.bytes[self.pos + 1],
            self.bytes[self.pos + 2],
            self.bytes[self.pos + 3],
        ]);
        let ins = decode::decode(word, va);
        self.ins = ins;
        self.ins_va = va;
        self.pos += 4;
        self.track(ins, va);

        let flow = match ins.flow() {
            FlowKind::Next => Flow::Next,
            FlowKind::Call(t) => Flow::Call(t),
            FlowKind::CallIndirect => Flow::CallIndirect,
            FlowKind::Jump(t) => Flow::Jump(t),
            FlowKind::JumpIndirect => Flow::JumpIndirect,
            FlowKind::CondJump(t) => Flow::CondJump(t),
            FlowKind::Return => Flow::Return,
            FlowKind::TrapUndefined => Flow::Trap(Trap::Undefined),
            FlowKind::TrapBreak => Flow::Trap(Trap::Break),
            FlowKind::Stop => Flow::Stop,
            FlowKind::Invalid => Flow::Invalid,
        };
        let len = if flow == Flow::Invalid { 0 } else { 4 };
        Step { len, flow }
    }

    fn constant_slot(&self) -> Option<u64> {
        self.call_slot
    }

    fn register_slot(&self) -> Option<u64> {
        self.call_slot
    }

    fn address_operand(&self, _immediates: bool) -> Option<u64> {
        self.just_addr
    }

    fn suspicious(&self, relaxed: bool) -> bool {
        match self.ins.op {
            Op::Invalid | Op::Udf => true,
            Op::Svc | Op::Hlt => !relaxed,
            Op::Mrs | Op::Msr => {
                !matches!(self.ins.aux, 0x5e82 | 0x5e83 | 0x5a20 | 0x5a21 | 0x5a10 | 0x5f01 | 0x5f02)
            }
            Op::Unlifted(decode::UnliftedKind::System) => true,
            _ => false,
        }
    }

    fn stack_op(&mut self) -> Option<StackOp> {
        let ins = self.ins;
        match ins.op {
            // `sub sp, sp, #imm` / `add sp, sp, #imm`
            Op::SubImm if ins.is_64() && ins.rd == 31 && ins.rd_is_sp() && ins.rn == 31 && ins.rn_is_sp() => {
                i32::try_from(ins.imm).ok().map(StackOp::Grow)
            }
            Op::AddImm if ins.is_64() && ins.rd == 31 && ins.rd_is_sp() && ins.rn == 31 && ins.rn_is_sp() => {
                i32::try_from(-ins.imm).ok().map(StackOp::Grow)
            }
            // `add x29, sp, #n` (including `mov x29, sp`)
            Op::AddImm if ins.is_64() && ins.rd == 29 && ins.rn == 31 && ins.rn_is_sp() => {
                i32::try_from(ins.imm).ok().map(StackOp::SetFrame)
            }
            // `add sp, x29, #n` / `sub sp, x29, #n` (including `mov sp, x29`)
            Op::AddImm if ins.is_64() && ins.rd == 31 && ins.rd_is_sp() && ins.rn == 29 => {
                i32::try_from(ins.imm).ok().map(StackOp::FromFrame)
            }
            Op::SubImm if ins.is_64() && ins.rd == 31 && ins.rd_is_sp() && ins.rn == 29 => {
                i32::try_from(-ins.imm).ok().map(StackOp::FromFrame)
            }
            // Pre/post-indexed load/store using `sp`: `stp x29, x30, [sp, #-16]!`, `ldp x29, x30, [sp], #16`
            Op::Ldp
            | Op::Ldpsw
            | Op::Stp
            | Op::Ldr
            | Op::Ldrs
            | Op::Str
            | Op::LdrVec
            | Op::StrVec
            | Op::LdpVec
            | Op::StpVec
                if ins.rn == 31 && matches!(ins.addr_mode(), AddrMode::PreIndex | AddrMode::PostIndex) =>
            {
                let writes_fp = matches!(ins.op, Op::Ldp | Op::Ldpsw) && (ins.rd == 29 || ins.ra == 29)
                    || matches!(ins.op, Op::Ldr | Op::Ldrs) && ins.rd == 29;
                if writes_fp && ins.imm > 0 {
                    i32::try_from(ins.imm).ok().map(StackOp::PopFrame)
                } else {
                    i32::try_from(-ins.imm).ok().map(StackOp::Grow)
                }
            }
            // Any other write to `sp`
            _ if ins.rd == 31 && ins.rd_is_sp() && writes_gpr(ins) => Some(StackOp::Lost),
            // Any other write to `x29` (frame pointer)
            Op::Ldp | Op::Ldpsw | Op::Ldxp if ins.rd == 29 || ins.ra == 29 => Some(StackOp::ClobberFrame),
            _ if ins.rd == 29 && writes_gpr(ins) => Some(StackOp::ClobberFrame),
            _ => None,
        }
    }

    fn argument_constant(&self, index: usize) -> Option<(u64, u64)> {
        self.arg_consts.get(index).copied().flatten()
    }

    fn set_result(&mut self, value: u64) {
        self.arg_consts[0] = Some((value, self.ins_va));
    }
}

#[inline]
fn read_u32(bytes: &[u8], off: usize) -> Option<u32> {
    let b = bytes.get(off..off + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Whether `word` is an AArch64 padding instruction (`NOP`, `UDF #0`, `BRK #0`, `BRK #1`).
#[inline]
fn is_padding_word(word: u32) -> bool {
    matches!(word, 0xd503_201f | 0x0000_0000 | 0xd420_0000 | 0xd420_0020)
}

impl Isa for Aarch64 {
    type Cursor<'a> = Aarch64Cursor<'a>;

    fn cursor<'a>(bytes: &'a [u8], va: u64) -> Aarch64Cursor<'a> {
        Aarch64Cursor::new(bytes, va)
    }

    fn padding_len(bytes: &[u8]) -> usize {
        let mut n = 0;
        while let Some(w) = read_u32(bytes, n) {
            if is_padding_word(w) {
                n += 4;
            } else {
                break;
            }
        }
        n
    }

    fn is_function_fill(_before: u8) -> bool {
        // ARM64 linkers pad with 4-byte `nop` or `brk #1` (not single-byte 0xCC).
        false
    }

    fn is_hotpatch_nop(_bytes: &[u8]) -> bool {
        false
    }

    fn scan_slot_jumps(bytes: &[u8], va: u64, from: usize, to: usize, found: &mut dyn FnMut(usize, u64)) {
        let start = (from + 3) & !3;
        let limit = to.min(bytes.len());
        let mut at = start;
        while at + 12 <= limit {
            let Some(w0) = read_u32(bytes, at) else { break };
            let i0 = decode::decode(w0, va.wrapping_add(at as u64));
            let start =
                if at >= 4 && read_u32(bytes, at - 4).is_some_and(|w| (w & 0xffff_ff3f) == 0xd503_241f) {
                    at - 4
                } else {
                    at
                };
            if i0.op == Op::Adrp {
                let page = i0.imm as u64;
                let r = i0.rd;
                let w1 = read_u32(bytes, at + 4).unwrap_or(0);
                let i1 = decode::decode(w1, va.wrapping_add(at as u64 + 4));
                let w2 = read_u32(bytes, at + 8).unwrap_or(0);
                let i2 = decode::decode(w2, va.wrapping_add(at as u64 + 8));

                // Mach-O arm64 `__stubs` (12 bytes): `adrp x16, page; ldr x16, [x16, #off]; br x16`
                if i1.op == Op::Ldr
                    && i1.mem_size() == 8
                    && i1.addr_mode() == AddrMode::Offset
                    && i1.rn == r
                    && matches!(i2.op, Op::Br | Op::Bra)
                    && i2.rn == i1.rd
                {
                    let slot = page.wrapping_add(i1.imm as u64);
                    found(start, slot);
                } else if at + 16 <= limit {
                    let w3 = read_u32(bytes, at + 12).unwrap_or(0);
                    let i3 = decode::decode(w3, va.wrapping_add(at as u64 + 12));
                    // Mach-O arm64e `__auth_stubs` (16 bytes):
                    // `adrp x17, page; add x17, x17, #off; ldr x16, [x17]; braa x16, x17`
                    let is_auth_stub = i1.op == Op::AddImm
                        && i1.rn == r
                        && i2.op == Op::Ldr
                        && i2.mem_size() == 8
                        && i2.addr_mode() == AddrMode::Offset
                        && i2.rn == i1.rd
                        && i2.imm == 0
                        && matches!(i3.op, Op::Br | Op::Bra)
                        && i3.rn == i2.rd;
                    // ELF AArch64 `.plt` (16 bytes):
                    // `adrp x16, page; ldr x17, [x16, #off]; add x16, x16, #off; br x17`
                    let is_elf_plt = i1.op == Op::Ldr
                        && i1.mem_size() == 8
                        && i1.addr_mode() == AddrMode::Offset
                        && i1.rn == r
                        && i2.op == Op::AddImm
                        && i2.rn == r
                        && matches!(i3.op, Op::Br | Op::Bra)
                        && i3.rn == i1.rd;
                    if is_auth_stub || is_elf_plt {
                        let slot = page.wrapping_add(i1.imm as u64);
                        found(start, slot);
                    }
                }
            }
            at += 4;
        }
    }

    fn resolve_jump<'a>(
        image: &Image,
        code: &dyn Fn(u32, u32) -> Option<(&'a [u8], u64)>,
        chain: &[ChainBlock],
        facts: &dyn Fn(u8) -> RegFact,
        check: &mut dyn TargetCheck,
    ) -> JumpProof {
        crate::aarch64_tables::resolve(image, code, chain, facts, check)
    }

    fn block_effect(bytes: &[u8], va: u64, reg: u8, _win64: bool) -> RegEffect {
        if reg >= 31 {
            return RegEffect::Keep;
        }
        let mut eff = RegEffect::Keep;
        let mut pos = 0usize;
        while pos + 4 <= bytes.len() {
            let word = u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
            let ins = decode::decode(word, va.wrapping_add(pos as u64));
            pos += 4;
            match ins.op {
                Op::Bl | Op::Blr | Op::Blra => {
                    // Callee-saved GPRs are x19..x29.
                    if !(19..=29).contains(&reg) {
                        eff = RegEffect::Set(RegFact::Unknown);
                    }
                }
                Op::Movz if ins.rd == reg => {
                    let val = (ins.imm as u64) << ins.aux;
                    eff = RegEffect::Set(RegFact::Const(val));
                }
                Op::Movn if ins.rd == reg => {
                    let mut val = !((ins.imm as u64) << ins.aux);
                    if !ins.is_64() {
                        val &= 0xffff_ffff;
                    }
                    eff = RegEffect::Set(RegFact::Const(val));
                }
                Op::Ubfm if ins.rd == reg => {
                    let (immr, imms) = ins.bitfield();
                    if imms >= immr {
                        let width = (imms - immr + 1) as u8;
                        if width < 64 {
                            eff = RegEffect::Set(RegFact::Zext(width));
                        } else {
                            eff = RegEffect::Set(RegFact::Unknown);
                        }
                    } else {
                        eff = RegEffect::Set(RegFact::Unknown);
                    }
                }
                Op::Ldr if ins.rd == reg => {
                    let bits = (ins.mem_size() * 8) as u8;
                    if bits < 64 {
                        eff = RegEffect::Set(RegFact::Zext(bits));
                    } else {
                        eff = RegEffect::Set(RegFact::Unknown);
                    }
                }
                Op::Ldp | Op::Ldpsw | Op::Ldxp if ins.rd == reg || ins.ra == reg => {
                    eff = RegEffect::Set(RegFact::Unknown);
                }
                _ if writes_gpr(ins) && ins.rd == reg => {
                    if !ins.is_64() {
                        eff = RegEffect::Set(RegFact::Zext(32));
                    } else {
                        eff = RegEffect::Set(RegFact::Unknown);
                    }
                }
                _ => {}
            }
        }
        eff
    }

    fn unwind_depth(_image: &Image, _hint: &FuncHint) -> Option<(u32, i32)> {
        None
    }

    fn thunk_shape(bytes: &[u8], va: u64) -> Option<Thunk> {
        if (bytes.len() & 3) != 0 || bytes.is_empty() || bytes.len() > 16 {
            return None;
        }
        let mut insns = [decode::decode(0, va); 4];
        let count = bytes.len() / 4;
        for (i, slot) in insns.iter_mut().enumerate().take(count) {
            let w = read_u32(bytes, i * 4)?;
            *slot = decode::decode(w, va.wrapping_add((i * 4) as u64));
        }
        match &insns[..count] {
            [b] if b.op == Op::B => Some(Thunk::Jump { target: Va(b.imm as u64) }),
            [adj, b]
                if b.op == Op::B
                    && matches!(adj.op, Op::AddImm | Op::SubImm)
                    && adj.is_64()
                    && adj.rd == 0
                    && adj.rn == 0 =>
            {
                let signed = if adj.op == Op::AddImm { adj.imm } else { -adj.imm };
                i32::try_from(signed).ok().map(|delta| Thunk::ThisAdjust { target: Va(b.imm as u64), delta })
            }
            // Virtual call thunk: `ldr xN, [x0]; ldr xM, [xN, #off]; br xM`
            [l0, l1, br]
                if l0.op == Op::Ldr
                    && l0.mem_size() == 8
                    && l0.addr_mode() == AddrMode::Offset
                    && l0.rn == 0
                    && l0.imm == 0
                    && l1.op == Op::Ldr
                    && l1.mem_size() == 8
                    && l1.addr_mode() == AddrMode::Offset
                    && l1.rn == l0.rd
                    && matches!(br.op, Op::Br | Op::Bra)
                    && br.rn == l1.rd =>
            {
                u32::try_from(l1.imm).ok().map(|offset| Thunk::VirtualCall { offset })
            }
            _ => None,
        }
    }
}
