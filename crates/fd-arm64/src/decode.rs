//! Fast, zero-allocation AArch64 (A64) 32-bit instruction decoder.
//!
//! Follows the ARMv8-A C4.1 top-level encoding table (bits 28:25) with support for ARMv8.0-8.5,
//! LSE atomics, arm64e Pointer Authentication (PAC), scalar FP32/FP64, and NEON Advanced SIMD.
//! Invalid encodings decode to `Op::Invalid`; valid but unlifted encodings decode to
//! `Op::Unlifted(UnliftedKind)` with ISA-bounded register/memory effects so lifting never clobbers
//! `sp` or unrelated state.

use fd_ir::{MemEffect, RegSet};

use crate::regs::{self, FPCR, FPSR, SP, STATUS_FLAG_SET, SVE, TPIDR, VEC_ALL, gpr};

/// Shift kind for shifted-register operands.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Shift {
    Lsl = 0,
    Lsr = 1,
    Asr = 2,
    Ror = 3,
}

/// Extend kind for extended-register and register-offset memory operands.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Extend {
    Uxtb = 0,
    Uxth = 1,
    Uxtw = 2,
    Uxtx = 3,
    Sxtb = 4,
    Sxth = 5,
    Sxtw = 6,
    Sxtx = 7,
}

impl Extend {
    #[inline]
    pub const fn from_u3(v: u32) -> Extend {
        match v & 7 {
            0 => Extend::Uxtb,
            1 => Extend::Uxth,
            2 => Extend::Uxtw,
            3 => Extend::Uxtx,
            4 => Extend::Sxtb,
            5 => Extend::Sxth,
            6 => Extend::Sxtw,
            _ => Extend::Sxtx,
        }
    }
}

/// AArch64 4-bit condition code (`cond`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Cond {
    Eq = 0,
    Ne = 1,
    Cs = 2, // HS
    Cc = 3, // LO
    Mi = 4,
    Pl = 5,
    Vs = 6,
    Vc = 7,
    Hi = 8,
    Ls = 9,
    Ge = 10,
    Lt = 11,
    Gt = 12,
    Le = 13,
    Al = 14,
    Nv = 15,
}

impl Cond {
    #[inline]
    pub const fn from_u4(v: u32) -> Cond {
        match v & 0xf {
            0 => Cond::Eq,
            1 => Cond::Ne,
            2 => Cond::Cs,
            3 => Cond::Cc,
            4 => Cond::Mi,
            5 => Cond::Pl,
            6 => Cond::Vs,
            7 => Cond::Vc,
            8 => Cond::Hi,
            9 => Cond::Ls,
            10 => Cond::Ge,
            11 => Cond::Lt,
            12 => Cond::Gt,
            13 => Cond::Le,
            14 => Cond::Al,
            _ => Cond::Nv,
        }
    }

    #[inline]
    pub const fn name(self) -> &'static str {
        const NAMES: [&str; 16] =
            ["eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"];
        NAMES[self as usize]
    }
}

/// Addressing mode for memory instructions.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum AddrMode {
    /// `[Rn, #imm]` (unsigned scaled or unscaled signed offset).
    Offset = 0,
    /// `[Rn, #imm]!` (pre-indexed writeback).
    PreIndex = 1,
    /// `[Rn], #imm` (post-indexed writeback).
    PostIndex = 2,
    /// `[Rn, Rm{, extend {#shift}}]` (register offset).
    RegOffset = 3,
    /// PC-relative literal load.
    Literal = 4,
}

/// Coarse class for valid but unlifted instructions, so their `Unknown` effects are tightly bounded.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[repr(u8)]
pub enum UnliftedKind {
    SimdFp,
    Sve,
    System,
    Atomic,
    Memory,
    Int,
}

/// Control-flow classification for discovery and lifting.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FlowKind {
    Next,
    Call(u64),
    CallIndirect,
    Jump(u64),
    JumpIndirect,
    CondJump(u64),
    Return,
    TrapUndefined,
    TrapBreak,
    Stop,
    Invalid,
}

/// Decoded AArch64 operation.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[repr(u16)]
pub enum Op {
    Invalid,
    Unlifted(UnliftedKind),

    // ---- Branches & Control ----
    B,
    Bl,
    BCond,
    Cbz,
    Cbnz,
    Tbz,
    Tbnz,
    Br,
    Blr,
    Ret,
    /// Authenticated branches (`BRAA`, `BRAB`, `BRAAZ`, `BRABZ`).
    Bra,
    /// Authenticated calls (`BLRAA`, `BLRAB`, `BLRAAZ`, `BLRABZ`).
    Blra,
    /// Authenticated returns (`RETAA`, `RETAB`).
    Reta,
    Brk,
    Hlt,
    Udf,
    Svc,

    // ---- Hints, Barriers & System ----
    Nop,
    Yield,
    Dmb,
    Dsb,
    Isb,
    Clrex,
    Prfm,
    Mrs,
    Msr,

    // ---- Pointer Authentication (arm64e) ----
    /// `PACIASP`/`PACIBSP`/`PACIAZ`/`PACIBZ`/`AUTIASP`/`AUTIBSP`/`AUTIAZ`/`AUTIBZ`/`XPACLRI` on x30.
    PacLr,
    /// `PACIA1716`/`PACIB1716`/`AUTIA1716`/`AUTIB1716` on x17 with x16.
    Pac1716,
    /// `PACIA`/`PACIB`/`PACDA`/`PACDB`/`PACIZA`/`PACIZB`/`PACDZA`/`PACDZB` (Rd, Rn).
    PacSign,
    /// `AUTIA`/`AUTIB`/`AUTDA`/`AUTDB`/`AUTIZA`/`AUTIZB`/`AUTDZA`/`AUTDZB` (Rd, Rn).
    PacAuth,
    /// `XPACI`/`XPACD` (Rd).
    PacStrip,

    // ---- PC-Relative & Move Wide ----
    Adr,
    Adrp,
    Movz,
    Movn,
    Movk,

    // ---- Integer Arithmetic & Logic ----
    AddImm,
    SubImm,
    AddShift,
    SubShift,
    AddExt,
    SubExt,
    Adc,
    Sbc,
    AndImm,
    OrrImm,
    EorImm,
    AndShift,
    BicShift,
    OrrShift,
    OrnShift,
    EorShift,
    EonShift,

    // ---- Bitfield & Extract ----
    Sbfm,
    Bfm,
    Ubfm,
    Extr,

    // ---- Conditional ----
    CcmpReg,
    CcmpImm,
    CcmnReg,
    CcmnImm,
    Csel,
    Csinc,
    Csinv,
    Csneg,

    // ---- 1/2/3-Source Integer ----
    Udiv,
    Sdiv,
    Lslv,
    Lsrv,
    Asrv,
    Rorv,
    Rbit,
    Rev16,
    Rev32,
    Rev,
    Clz,
    Cls,
    Crc32,
    Madd,
    Msub,
    Smaddl,
    Smsubl,
    Smulh,
    Umaddl,
    Umsubl,
    Umulh,

    // ---- Loads & Stores ----
    Ldr,
    Ldrs,
    Str,
    Ldp,
    Ldpsw,
    Stp,
    LdrVec,
    StrVec,
    LdpVec,
    StpVec,
    LdrLit,
    LdrswLit,
    LdrVecLit,
    /// Authenticated pointer load (`LDRAA`/`LDRAB`).
    Ldra,
    // Exclusives & Acquire/Release
    Ldar,
    Stlr,
    Ldxr,
    Stxr,
    Ldxp,
    Stxp,
    // LSE Atomics
    Cas,
    Casp,
    Swp,
    Ldadd,
    Ldclr,
    Ldeor,
    Ldset,
    Ldsmax,
    Ldsmin,
    Ldumax,
    Ldumin,

    // ---- Scalar Floating-Point ----
    FmovReg,
    FmovImm,
    FmovGprToFp,
    FmovFpToGpr,
    FmovGprToVecHi,
    FmovVecHiToGpr,
    Fabs,
    Fneg,
    Fsqrt,
    Fcvt,
    Frint,
    Fadd,
    Fsub,
    Fmul,
    Fnmul,
    Fdiv,
    Fmax,
    Fmin,
    Fmaxnm,
    Fminnm,
    Fmadd,
    Fmsub,
    Fnmadd,
    Fnmsub,
    Fcmp,
    FcmpZero,
    Fccmp,
    Fcsel,
    Fcvts,
    Fcvtu,
    Scvtf,
    Ucvtf,

    // ---- Advanced SIMD (NEON) ----
    VecMovi,
    VecMvni,
    VecFmovImm,
    VecDupGpr,
    VecDupElem,
    VecInsGpr,
    VecInsElem,
    VecUmov,
    VecSmov,
    VecAnd,
    VecBic,
    VecOrr,
    VecOrn,
    VecEor,
    VecBsl,
    VecBit,
    VecBif,
    VecNot,
    VecAdd,
    VecSub,
    VecMul,
    VecMla,
    VecMls,
    VecNeg,
    VecAbs,
    VecSqadd,
    VecUqadd,
    VecSqsub,
    VecUqsub,
    VecSmax,
    VecSmin,
    VecUmax,
    VecUmin,
    VecCmeq,
    VecCmge,
    VecCmgt,
    VecCmhi,
    VecCmhs,
    VecCmtst,
    VecCmeqZero,
    VecCmgeZero,
    VecCmgtZero,
    VecCmleZero,
    VecCmltZero,
    VecShlImm,
    VecSshrImm,
    VecUshrImm,
    VecSshl,
    VecUshl,
    VecSshll,
    VecUshll,
    VecXtn,
    VecShrn,
    VecCnt,
    VecClz,
    VecRev64,
    VecRev32,
    VecRev16,
    VecExt,
    VecUzp1,
    VecUzp2,
    VecTrn1,
    VecTrn2,
    VecZip1,
    VecZip2,
    VecTbl,
    VecAddv,
    VecSmaxv,
    VecSminv,
    VecUmaxv,
    VecUminv,
    VecAddp,
    VecFadd,
    VecFsub,
    VecFmul,
    VecFdiv,
    VecFneg,
    VecFabs,
    VecFsqrt,
    VecFmla,
    VecFmls,
    VecFmax,
    VecFmin,
    VecFmaxnm,
    VecFminnm,
    VecFcmeq,
    VecFcmge,
    VecFcmgt,
    VecFcmeqZero,
    VecFcmgeZero,
    VecFcmgtZero,
    VecFcmleZero,
    VecFcmltZero,
    VecFcvtzs,
    VecFcvtzu,
    VecScvtf,
    VecUcvtf,
    VecLd1,
    VecSt1,
    // Crypto
    Aese,
    Aesd,
    Aesmc,
    Aesimc,
    Pmull,
}

/// Mnemonic identifier used for stats counting (`LiftScratch::unlifted`).
pub type Mnemonic = &'static str;

// Bitflags stored in `Inst::flags`.
pub const F_64: u8 = 1 << 0; // 64-bit GPR (`sf = 1`) or 64-bit FP (`ftype = 1`) or 128-bit SIMD (`Q = 1`)
pub const F_SETFLAGS: u8 = 1 << 1; // sets NZCV (`S = 1`)
pub const F_SP_RD: u8 = 1 << 2; // Rd == 31 means SP (else ZR)
pub const F_SP_RN: u8 = 1 << 3; // Rn == 31 means SP (else ZR)
pub const F_EXTRA: u8 = 1 << 4; // op-specific flag (e.g., CRC32C, pair post/pre, atomic acquire/release)

/// One decoded AArch64 instruction (compact `Copy`, 32 bytes).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Inst {
    pub word: u32,
    pub op: Op,
    pub flags: u8,
    pub rd: u8,
    pub rn: u8,
    pub rm: u8,
    pub ra: u8,
    /// Primary immediate, PC-relative target address, bitmask immediate, or memory offset.
    pub imm: i64,
    /// Packed auxiliary field: shift/extend/cond/size/bitfield/rounding/etc.
    pub aux: u32,
}

impl Inst {
    #[inline]
    pub const fn is_64(self) -> bool {
        self.flags & F_64 != 0
    }

    #[inline]
    pub const fn sets_flags(self) -> bool {
        self.flags & F_SETFLAGS != 0
    }

    #[inline]
    pub const fn rd_is_sp(self) -> bool {
        self.flags & F_SP_RD != 0
    }

    #[inline]
    pub const fn rn_is_sp(self) -> bool {
        self.flags & F_SP_RN != 0
    }

    #[inline]
    pub const fn gpr_bits(self) -> u32 {
        if self.is_64() { 64 } else { 32 }
    }

    /// Packed shift kind (`aux & 3`) and amount (`(aux >> 8) & 0x3f`).
    #[inline]
    pub const fn shift(self) -> (Shift, u32) {
        let kind = match self.aux & 3 {
            0 => Shift::Lsl,
            1 => Shift::Lsr,
            2 => Shift::Asr,
            _ => Shift::Ror,
        };
        (kind, (self.aux >> 8) & 0x3f)
    }

    /// Packed extend kind (`aux & 7`) and left shift (`(aux >> 8) & 7`).
    #[inline]
    pub const fn extend(self) -> (Extend, u32) {
        (Extend::from_u3(self.aux), (self.aux >> 8) & 7)
    }

    /// Packed condition code (`aux & 0xf`).
    #[inline]
    pub const fn cond(self) -> Cond {
        Cond::from_u4(self.aux)
    }

    /// Packed memory size in bytes (`aux & 0xff`), addressing mode (`(aux >> 8) & 0xf`),
    /// and register-offset extend/shift (`(aux >> 16) & 7`, `(aux >> 20) & 7`).
    #[inline]
    pub const fn mem_size(self) -> u32 {
        self.aux & 0xff
    }

    #[inline]
    pub const fn addr_mode(self) -> AddrMode {
        match (self.aux >> 8) & 0xf {
            0 => AddrMode::Offset,
            1 => AddrMode::PreIndex,
            2 => AddrMode::PostIndex,
            3 => AddrMode::RegOffset,
            _ => AddrMode::Literal,
        }
    }

    #[inline]
    pub const fn mem_extend(self) -> (Extend, u32) {
        (Extend::from_u3(self.aux >> 16), (self.aux >> 20) & 7)
    }

    /// Bitfield `(immr, imms)` packed in `aux`.
    #[inline]
    pub const fn bitfield(self) -> (u32, u32) {
        (self.aux & 0x3f, (self.aux >> 8) & 0x3f)
    }

    /// Vector lane width in bits (`8`, `16`, `32`, `64`), stored in `aux & 0xff`.
    #[inline]
    pub const fn lane_bits(self) -> u32 {
        self.aux & 0xff
    }

    /// Vector total width in bits (`64` when `Q=0`, `128` when `Q=1`).
    #[inline]
    pub const fn vec_bits(self) -> u32 {
        if self.is_64() { 128 } else { 64 }
    }

    /// Scalar FP operand width in bits (`32` for S, `64` for D, `16` for H).
    #[inline]
    pub const fn fp_bits(self) -> u32 {
        let b = self.aux & 0xff;
        if b != 0 {
            b
        } else if self.is_64() {
            64
        } else {
            32
        }
    }

    #[inline]
    pub const fn is_valid(self) -> bool {
        !matches!(self.op, Op::Invalid)
    }

    /// Control-flow kind for discovery and lifting.
    pub const fn flow(self) -> FlowKind {
        match self.op {
            Op::Invalid => FlowKind::Invalid,
            Op::B => FlowKind::Jump(self.imm as u64),
            Op::Bl => FlowKind::Call(self.imm as u64),
            Op::BCond | Op::Cbz | Op::Cbnz | Op::Tbz | Op::Tbnz => FlowKind::CondJump(self.imm as u64),
            Op::Br | Op::Bra => FlowKind::JumpIndirect,
            Op::Blr | Op::Blra => FlowKind::CallIndirect,
            Op::Ret => {
                if self.rn == 30 {
                    FlowKind::Return
                } else {
                    FlowKind::JumpIndirect
                }
            }
            Op::Reta => FlowKind::Return,
            Op::Udf => FlowKind::TrapUndefined,
            Op::Brk | Op::Hlt => FlowKind::TrapBreak,
            _ => FlowKind::Next,
        }
    }

    /// Lowercase ARM64 mnemonic for formatting, diagnostics, and unlifted-instruction counts.
    pub const fn mnemonic(self) -> &'static str {
        match self.op {
            Op::Invalid => "invalid",
            Op::Unlifted(UnliftedKind::SimdFp) => "simd_fp",
            Op::Unlifted(UnliftedKind::Sve) => "sve",
            Op::Unlifted(UnliftedKind::System) => "sys",
            Op::Unlifted(UnliftedKind::Atomic) => "atomic",
            Op::Unlifted(UnliftedKind::Memory) => "mem",
            Op::Unlifted(UnliftedKind::Int) => "int",
            Op::B => "b",
            Op::Bl => "bl",
            Op::BCond => "b.cond",
            Op::Cbz => "cbz",
            Op::Cbnz => "cbnz",
            Op::Tbz => "tbz",
            Op::Tbnz => "tbnz",
            Op::Br => "br",
            Op::Blr => "blr",
            Op::Ret => "ret",
            Op::Bra => "braa",
            Op::Blra => "blraa",
            Op::Reta => "retaa",
            Op::Brk => "brk",
            Op::Hlt => "hlt",
            Op::Udf => "udf",
            Op::Svc => "svc",
            Op::Nop => "nop",
            Op::Yield => "yield",
            Op::Dmb => "dmb",
            Op::Dsb => "dsb",
            Op::Isb => "isb",
            Op::Clrex => "clrex",
            Op::Prfm => "prfm",
            Op::Mrs => "mrs",
            Op::Msr => "msr",
            Op::PacLr => "pacibsp",
            Op::Pac1716 => "pacib1716",
            Op::PacSign => "pacia",
            Op::PacAuth => "autia",
            Op::PacStrip => "xpaci",
            Op::Adr => "adr",
            Op::Adrp => "adrp",
            Op::Movz => "movz",
            Op::Movn => "movn",
            Op::Movk => "movk",
            Op::AddImm | Op::AddShift | Op::AddExt => {
                if self.sets_flags() {
                    "adds"
                } else {
                    "add"
                }
            }
            Op::SubImm | Op::SubShift | Op::SubExt => {
                if self.sets_flags() {
                    "subs"
                } else {
                    "sub"
                }
            }
            Op::Adc => {
                if self.sets_flags() {
                    "adcs"
                } else {
                    "adc"
                }
            }
            Op::Sbc => {
                if self.sets_flags() {
                    "sbcs"
                } else {
                    "sbc"
                }
            }
            Op::AndImm | Op::AndShift => {
                if self.sets_flags() {
                    "ands"
                } else {
                    "and"
                }
            }
            Op::BicShift => {
                if self.sets_flags() {
                    "bics"
                } else {
                    "bic"
                }
            }
            Op::OrrImm | Op::OrrShift => "orr",
            Op::OrnShift => "orn",
            Op::EorImm | Op::EorShift => "eor",
            Op::EonShift => "eon",
            Op::Sbfm => "sbfm",
            Op::Bfm => "bfm",
            Op::Ubfm => "ubfm",
            Op::Extr => "extr",
            Op::CcmpReg | Op::CcmpImm => "ccmp",
            Op::CcmnReg | Op::CcmnImm => "ccmn",
            Op::Csel => "csel",
            Op::Csinc => "csinc",
            Op::Csinv => "csinv",
            Op::Csneg => "csneg",
            Op::Udiv => "udiv",
            Op::Sdiv => "sdiv",
            Op::Lslv => "lslv",
            Op::Lsrv => "lsrv",
            Op::Asrv => "asrv",
            Op::Rorv => "rorv",
            Op::Rbit => "rbit",
            Op::Rev16 => "rev16",
            Op::Rev32 => "rev32",
            Op::Rev => "rev",
            Op::Clz => "clz",
            Op::Cls => "cls",
            Op::Crc32 => "crc32",
            Op::Madd => "madd",
            Op::Msub => "msub",
            Op::Smaddl => "smaddl",
            Op::Smsubl => "smsubl",
            Op::Smulh => "smulh",
            Op::Umaddl => "umaddl",
            Op::Umsubl => "umsubl",
            Op::Umulh => "umulh",
            Op::Ldr | Op::LdrVec | Op::LdrLit | Op::LdrVecLit => "ldr",
            Op::Ldrs => "ldrs",
            Op::LdrswLit => "ldrsw",
            Op::Str | Op::StrVec => "str",
            Op::Ldp | Op::LdpVec => "ldp",
            Op::Ldpsw => "ldpsw",
            Op::Stp | Op::StpVec => "stp",
            Op::Ldra => "ldraa",
            Op::Ldar => "ldar",
            Op::Stlr => "stlr",
            Op::Ldxr => "ldxr",
            Op::Stxr => "stxr",
            Op::Ldxp => "ldxp",
            Op::Stxp => "stxp",
            Op::Cas => "cas",
            Op::Casp => "casp",
            Op::Swp => "swp",
            Op::Ldadd => "ldadd",
            Op::Ldclr => "ldclr",
            Op::Ldeor => "ldeor",
            Op::Ldset => "ldset",
            Op::Ldsmax => "ldsmax",
            Op::Ldsmin => "ldsmin",
            Op::Ldumax => "ldumax",
            Op::Ldumin => "ldumin",
            Op::FmovReg
            | Op::FmovImm
            | Op::FmovGprToFp
            | Op::FmovFpToGpr
            | Op::FmovGprToVecHi
            | Op::FmovVecHiToGpr => "fmov",
            Op::Fabs | Op::VecFabs => "fabs",
            Op::Fneg | Op::VecFneg => "fneg",
            Op::Fsqrt | Op::VecFsqrt => "fsqrt",
            Op::VecFmla => "fmla",
            Op::VecFmls => "fmls",
            Op::Fcvt => "fcvt",
            Op::Frint => "frint",
            Op::Fadd | Op::VecFadd => "fadd",
            Op::Fsub | Op::VecFsub => "fsub",
            Op::Fmul | Op::VecFmul => "fmul",
            Op::Fnmul => "fnmul",
            Op::Fdiv | Op::VecFdiv => "fdiv",
            Op::Fmax | Op::VecFmax => "fmax",
            Op::Fmin | Op::VecFmin => "fmin",
            Op::Fmaxnm | Op::VecFmaxnm => "fmaxnm",
            Op::Fminnm | Op::VecFminnm => "fminnm",
            Op::Fmadd => "fmadd",
            Op::Fmsub => "fmsub",
            Op::Fnmadd => "fnmadd",
            Op::Fnmsub => "fnmsub",
            Op::Fcmp | Op::FcmpZero => "fcmp",
            Op::Fccmp => "fccmp",
            Op::Fcsel => "fcsel",
            Op::Fcvts | Op::VecFcvtzs => "fcvtzs",
            Op::Fcvtu | Op::VecFcvtzu => "fcvtzu",
            Op::Scvtf | Op::VecScvtf => "scvtf",
            Op::Ucvtf | Op::VecUcvtf => "ucvtf",
            Op::VecMovi => "movi",
            Op::VecMvni => "mvni",
            Op::VecFmovImm => "fmov",
            Op::VecDupGpr | Op::VecDupElem => "dup",
            Op::VecInsGpr | Op::VecInsElem => "ins",
            Op::VecUmov => "umov",
            Op::VecSmov => "smov",
            Op::VecAnd => "and",
            Op::VecBic => "bic",
            Op::VecOrr => "orr",
            Op::VecOrn => "orn",
            Op::VecEor => "eor",
            Op::VecBsl => "bsl",
            Op::VecBit => "bit",
            Op::VecBif => "bif",
            Op::VecNot => "not",
            Op::VecAdd => "add",
            Op::VecSub => "sub",
            Op::VecMul => "mul",
            Op::VecMla => "mla",
            Op::VecMls => "mls",
            Op::VecNeg => "neg",
            Op::VecAbs => "abs",
            Op::VecSqadd => "sqadd",
            Op::VecUqadd => "uqadd",
            Op::VecSqsub => "sqsub",
            Op::VecUqsub => "uqsub",
            Op::VecSmax => "smax",
            Op::VecSmin => "smin",
            Op::VecUmax => "umax",
            Op::VecUmin => "umin",
            Op::VecCmeq | Op::VecCmeqZero => "cmeq",
            Op::VecCmge | Op::VecCmgeZero => "cmge",
            Op::VecCmgt | Op::VecCmgtZero => "cmgt",
            Op::VecCmhi => "cmhi",
            Op::VecCmhs => "cmhs",
            Op::VecCmtst => "cmtst",
            Op::VecCmleZero => "cmle",
            Op::VecCmltZero => "cmlt",
            Op::VecShlImm => "shl",
            Op::VecSshrImm => "sshr",
            Op::VecUshrImm => "ushr",
            Op::VecSshl => "sshl",
            Op::VecUshl => "ushl",
            Op::VecSshll => "sshll",
            Op::VecUshll => "ushll",
            Op::VecXtn => "xtn",
            Op::VecShrn => "shrn",
            Op::VecCnt => "cnt",
            Op::VecClz => "clz",
            Op::VecRev64 => "rev64",
            Op::VecRev32 => "rev32",
            Op::VecRev16 => "rev16",
            Op::VecExt => "ext",
            Op::VecUzp1 => "uzp1",
            Op::VecUzp2 => "uzp2",
            Op::VecTrn1 => "trn1",
            Op::VecTrn2 => "trn2",
            Op::VecZip1 => "zip1",
            Op::VecZip2 => "zip2",
            Op::VecTbl => "tbl",
            Op::VecAddv => "addv",
            Op::VecSmaxv => "smaxv",
            Op::VecSminv => "sminv",
            Op::VecUmaxv => "umaxv",
            Op::VecUminv => "uminv",
            Op::VecAddp => "addp",
            Op::VecFcmeq | Op::VecFcmeqZero => "fcmeq",
            Op::VecFcmge | Op::VecFcmgeZero => "fcmge",
            Op::VecFcmgt | Op::VecFcmgtZero => "fcmgt",
            Op::VecFcmleZero => "fcmle",
            Op::VecFcmltZero => "fcmlt",
            Op::VecLd1 => "ld1",
            Op::VecSt1 => "st1",
            Op::Aese => "aese",
            Op::Aesd => "aesd",
            Op::Aesmc => "aesmc",
            Op::Aesimc => "aesimc",
            Op::Pmull => "pmull",
        }
    }

    /// Bounded register and memory access information for unlifted instructions.
    pub fn unknown_bounds(self) -> (RegSet, RegSet, MemEffect) {
        let mut reads = RegSet::EMPTY;
        let mut writes = RegSet::EMPTY;
        let mut mem = MemEffect::None;
        match self.op {
            Op::Unlifted(UnliftedKind::SimdFp) => {
                // Valid SIMD&FP data-processing encoding: never touches SP or memory.
                reads = VEC_ALL.union(RegSet::from_regs(&[FPCR, FPSR])).union(STATUS_FLAG_SET);
                writes = VEC_ALL.union(RegSet::from_regs(&[FPSR])).union(STATUS_FLAG_SET);
                // Some SIMD/FP instructions read/write a GPR in Rd or Rn.
                let rd = (self.word & 0x1f) as u8;
                let rn = ((self.word >> 5) & 0x1f) as u8;
                if rd < 31 {
                    reads.insert(gpr(rd));
                    writes.insert(gpr(rd));
                }
                if rn < 31 {
                    reads.insert(gpr(rn));
                }
            }
            Op::Unlifted(UnliftedKind::Sve) => {
                reads = VEC_ALL.union(RegSet::from_regs(&[SVE, FPCR, FPSR])).union(STATUS_FLAG_SET);
                writes = VEC_ALL.union(RegSet::from_regs(&[SVE, FPSR])).union(STATUS_FLAG_SET);
                for &r in &regs::ALL_GPRS {
                    reads.insert(r);
                    writes.insert(r);
                }
                mem = MemEffect::ReadWrite;
            }
            Op::Svc => {
                // Darwin/Linux syscall: reads x0..x8 + x16, writes x0..x1 + NZCV, touches memory.
                for r in [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 16] {
                    reads.insert(gpr(r));
                }
                writes.insert(gpr(0));
                writes.insert(gpr(1));
                writes = writes.union(STATUS_FLAG_SET);
                mem = MemEffect::ReadWrite;
            }
            Op::Mrs => {
                let rt = self.rd;
                reads.insert(TPIDR);
                reads.insert(FPCR);
                reads.insert(FPSR);
                if rt < 31 {
                    writes.insert(gpr(rt));
                }
            }
            Op::Msr => {
                let rt = self.rd;
                if rt < 31 {
                    reads.insert(gpr(rt));
                }
                writes.insert(FPCR);
                writes.insert(FPSR);
                writes = writes.union(STATUS_FLAG_SET);
            }
            Op::Unlifted(UnliftedKind::Atomic | UnliftedKind::Memory) => {
                let rd = (self.word & 0x1f) as u8;
                let rn = ((self.word >> 5) & 0x1f) as u8;
                let rm = ((self.word >> 16) & 0x1f) as u8;
                let ra = ((self.word >> 10) & 0x1f) as u8;
                for r in [rd, rn, rm, ra] {
                    if r < 31 {
                        reads.insert(gpr(r));
                        writes.insert(gpr(r));
                    } else {
                        reads.insert(SP);
                    }
                }
                reads = reads.union(VEC_ALL);
                writes = writes.union(VEC_ALL);
                mem = MemEffect::ReadWrite;
            }
            Op::Unlifted(UnliftedKind::Int) => {
                let rd = (self.word & 0x1f) as u8;
                let rn = ((self.word >> 5) & 0x1f) as u8;
                let rm = ((self.word >> 16) & 0x1f) as u8;
                for r in [rd, rn, rm] {
                    if r < 31 {
                        reads.insert(gpr(r));
                    }
                }
                if rd < 31 {
                    writes.insert(gpr(rd));
                }
                reads = reads.union(STATUS_FLAG_SET);
                writes = writes.union(STATUS_FLAG_SET);
            }
            _ => {
                for &r in &regs::ALL_GPRS {
                    reads.insert(r);
                    writes.insert(r);
                }
                reads = reads.union(STATUS_FLAG_SET);
                writes = writes.union(STATUS_FLAG_SET);
                mem = MemEffect::ReadWrite;
            }
        }
        (reads, writes, mem)
    }
}

#[inline]
const fn sext(v: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((v as i64) << shift) >> shift
}

#[inline]
const fn base(word: u32, op: Op) -> Inst {
    Inst { word, op, flags: 0, rd: 0, rn: 0, rm: 0, ra: 0, imm: 0, aux: 0 }
}

/// Decodes a 32-bit little-endian AArch64 instruction word at virtual address `va`.
#[inline]
pub fn decode(word: u32, va: u64) -> Inst {
    let op0 = (word >> 25) & 0xf;
    match op0 {
        0b0000 => decode_reserved(word),
        0b0010 => base(word, Op::Unlifted(UnliftedKind::Sve)),
        0b1000 | 0b1001 => decode_dp_imm(word, va),
        0b1010 | 0b1011 => decode_branch_sys(word, va),
        0b0100 | 0b0110 | 0b1100 | 0b1110 => decode_ldst(word, va),
        0b0101 | 0b1101 => decode_dp_reg(word),
        0b0111 | 0b1111 => decode_simd_fp(word),
        _ => base(word, Op::Invalid),
    }
}

/// Decodes the first 4 bytes of `bytes` at `va`, or `Op::Invalid` if fewer than 4 bytes remain.
#[inline]
pub fn decode_bytes(bytes: &[u8], va: u64) -> Inst {
    if bytes.len() < 4 {
        return base(0, Op::Invalid);
    }
    let word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    decode(word, va)
}

#[inline]
fn decode_reserved(word: u32) -> Inst {
    if (word >> 16) == 0 {
        Inst { imm: (word & 0xffff) as i64, ..base(word, Op::Udf) }
    } else {
        base(word, Op::Invalid)
    }
}

/// ARMv8 `DecodeBitMasks(immN, imms, immr)` returning the 64-bit replicated bitmask immediate.
pub fn decode_bitmask(sf: bool, n: u32, imms: u32, immr: u32) -> Option<u64> {
    if !sf && n != 0 {
        return None;
    }
    let len = if n != 0 {
        6u32
    } else {
        let not_imms = (!imms) & 0x3f;
        if not_imms == 0 {
            return None;
        }
        31 - not_imms.leading_zeros()
    };
    if len < 1 {
        return None;
    }
    let levels = (1u32 << len) - 1;
    let s = imms & levels;
    if s == levels {
        return None;
    }
    let r = immr & levels;
    let esize = 1u32 << len;
    let welem = if s + 1 == 64 { u64::MAX } else { (1u64 << (s + 1)) - 1 };
    // Rotate `welem` right by `r` within `esize` bits.
    let r = r & (esize - 1);
    let mask_e = if esize == 64 { u64::MAX } else { (1u64 << esize) - 1 };
    let rot = if r == 0 { welem } else { ((welem >> r) | (welem << (esize - r))) & mask_e };
    // Replicate `rot` across 64 bits.
    let mut out = rot;
    let mut step = esize;
    while step < 64 {
        out |= out << step;
        step <<= 1;
    }
    if !sf {
        out &= u32::MAX as u64;
    }
    Some(out)
}

fn decode_dp_imm(word: u32, va: u64) -> Inst {
    let op0 = (word >> 23) & 0x7;
    let sf = (word >> 31) != 0;
    let rd = (word & 0x1f) as u8;
    let rn = ((word >> 5) & 0x1f) as u8;
    let f64 = if sf { F_64 } else { 0 };
    match op0 {
        0b000 | 0b001 => {
            // ADR / ADRP
            let is_adrp = sf;
            let immlo = (word >> 29) & 3;
            let immhi = (word >> 5) & 0x7ffff;
            let disp = sext((immhi << 2) | immlo, 21);
            let target = if is_adrp {
                (va & !0xfff).wrapping_add_signed(disp << 12)
            } else {
                va.wrapping_add_signed(disp)
            };
            Inst {
                word,
                op: if is_adrp { Op::Adrp } else { Op::Adr },
                flags: F_64,
                rd,
                rn: 0,
                rm: 0,
                ra: 0,
                imm: target as i64,
                aux: 0,
            }
        }
        0b010 => {
            // ADD / ADDS / SUB / SUBS (immediate)
            let is_sub = (word >> 30) & 1 != 0;
            let sets_flags = (word >> 29) & 1 != 0;
            let sh = (word >> 22) & 3;
            if sh > 1 {
                return base(word, Op::Invalid);
            }
            let imm12 = ((word >> 10) & 0xfff) as i64;
            let imm = if sh == 1 { imm12 << 12 } else { imm12 };
            let flags = f64 | if sets_flags { F_SETFLAGS } else { F_SP_RD } | F_SP_RN;
            Inst {
                word,
                op: if is_sub { Op::SubImm } else { Op::AddImm },
                flags,
                rd,
                rn,
                rm: 0,
                ra: 0,
                imm,
                aux: sh,
            }
        }
        0b011 => base(word, Op::Unlifted(UnliftedKind::Int)), // ADDG / SUBG
        0b100 => {
            // Logical (immediate): AND / ORR / EOR / ANDS
            let opc = (word >> 29) & 3;
            let n = (word >> 22) & 1;
            let immr = (word >> 16) & 0x3f;
            let imms = (word >> 10) & 0x3f;
            let Some(mask) = decode_bitmask(sf, n, imms, immr) else {
                return base(word, Op::Invalid);
            };
            let (op, extra_flags) = match opc {
                0 => (Op::AndImm, F_SP_RD),
                1 => (Op::OrrImm, F_SP_RD),
                2 => (Op::EorImm, F_SP_RD),
                _ => (Op::AndImm, F_SETFLAGS),
            };
            Inst { word, op, flags: f64 | extra_flags, rd, rn, rm: 0, ra: 0, imm: mask as i64, aux: 0 }
        }
        0b101 => {
            // Move wide (immediate): MOVN / MOVZ / MOVK
            let opc = (word >> 29) & 3;
            let hw = (word >> 21) & 3;
            if !sf && hw >= 2 {
                return base(word, Op::Invalid);
            }
            let op = match opc {
                0 => Op::Movn,
                2 => Op::Movz,
                3 => Op::Movk,
                _ => return base(word, Op::Invalid),
            };
            let imm16 = ((word >> 5) & 0xffff) as i64;
            Inst { word, op, flags: f64, rd, rn: 0, rm: 0, ra: 0, imm: imm16, aux: hw * 16 }
        }
        0b110 => {
            // Bitfield: SBFM / BFM / UBFM
            let opc = (word >> 29) & 3;
            let n = (word >> 22) & 1;
            let immr = (word >> 16) & 0x3f;
            let imms = (word >> 10) & 0x3f;
            if n != u32::from(sf) || (!sf && (immr >= 32 || imms >= 32)) {
                return base(word, Op::Invalid);
            }
            let op = match opc {
                0 => Op::Sbfm,
                1 => Op::Bfm,
                2 => Op::Ubfm,
                _ => return base(word, Op::Invalid),
            };
            Inst { word, op, flags: f64, rd, rn, rm: 0, ra: 0, imm: 0, aux: immr | (imms << 8) }
        }
        0b111 => {
            // Extract: EXTR
            let op21 = (word >> 29) & 3;
            let n = (word >> 22) & 1;
            let o0 = (word >> 21) & 1;
            let rm = ((word >> 16) & 0x1f) as u8;
            let imms = (word >> 10) & 0x3f;
            if op21 != 0 || o0 != 0 || n != u32::from(sf) || (!sf && imms >= 32) {
                return base(word, Op::Invalid);
            }
            Inst { word, op: Op::Extr, flags: f64, rd, rn, rm, ra: 0, imm: imms as i64, aux: 0 }
        }
        _ => base(word, Op::Invalid),
    }
}

fn decode_branch_sys(word: u32, va: u64) -> Inst {
    let op0 = (word >> 29) & 0x7;
    let bit25 = (word >> 25) & 1;
    match (op0, bit25) {
        // Unconditional branch immediate: B / BL
        (0b000 | 0b100, _) => {
            let is_bl = op0 == 0b100;
            let disp = sext(word & 0x03ff_ffff, 26) << 2;
            Inst {
                op: if is_bl { Op::Bl } else { Op::B },
                imm: va.wrapping_add_signed(disp) as i64,
                ..base(word, Op::B)
            }
        }
        // Compare and branch immediate: CBZ / CBNZ
        (0b001 | 0b101, 0) => {
            let sf = (word >> 31) != 0;
            let is_nz = (word >> 24) & 1 != 0;
            let disp = sext((word >> 5) & 0x7ffff, 19) << 2;
            let rt = (word & 0x1f) as u8;
            Inst {
                word,
                op: if is_nz { Op::Cbnz } else { Op::Cbz },
                flags: if sf { F_64 } else { 0 },
                rd: rt,
                rn: rt,
                rm: 0,
                ra: 0,
                imm: va.wrapping_add_signed(disp) as i64,
                aux: 0,
            }
        }
        // Test and branch immediate: TBZ / TBNZ
        (0b001 | 0b101, 1) => {
            let b5 = (word >> 31) & 1;
            let is_nz = (word >> 24) & 1 != 0;
            let b40 = (word >> 19) & 0x1f;
            let bit = (b5 << 5) | b40;
            let disp = sext((word >> 5) & 0x3fff, 14) << 2;
            let rt = (word & 0x1f) as u8;
            Inst {
                word,
                op: if is_nz { Op::Tbnz } else { Op::Tbz },
                flags: if b5 != 0 { F_64 } else { 0 },
                rd: rt,
                rn: rt,
                rm: 0,
                ra: 0,
                imm: va.wrapping_add_signed(disp) as i64,
                aux: bit,
            }
        }
        // Conditional branch immediate: B.cond
        (0b010, 0) => {
            if (word >> 24) & 1 != 0 || (word >> 4) & 1 != 0 {
                return base(word, Op::Invalid);
            }
            let disp = sext((word >> 5) & 0x7ffff, 19) << 2;
            let cond = word & 0xf;
            Inst {
                word,
                op: Op::BCond,
                flags: 0,
                rd: 0,
                rn: 0,
                rm: 0,
                ra: 0,
                imm: va.wrapping_add_signed(disp) as i64,
                aux: cond,
            }
        }
        // Exception generation & System
        (0b110, 0) => {
            let bit24 = (word >> 24) & 1;
            if bit24 == 0 {
                // Exception generation
                let opc = (word >> 21) & 7;
                let op2 = (word >> 2) & 7;
                let ll = word & 3;
                let imm16 = ((word >> 5) & 0xffff) as i64;
                if op2 != 0 {
                    return base(word, Op::Invalid);
                }
                match (opc, ll) {
                    (0, 1) => Inst { imm: imm16, ..base(word, Op::Svc) },
                    (1, 0) => Inst { imm: imm16, ..base(word, Op::Brk) },
                    (2, 0) => Inst { imm: imm16, ..base(word, Op::Hlt) },
                    _ => base(word, Op::Unlifted(UnliftedKind::System)),
                }
            } else {
                // System instructions
                if (word & 0xffff_f01f) == 0xd503_201f {
                    // Hints (NOP, YIELD, PAC*SP, AUT*SP, XPACLRI, BTI, ...)
                    let crm = (word >> 8) & 0xf;
                    let op2 = (word >> 5) & 7;
                    match (crm, op2) {
                        (0, 0) => base(word, Op::Nop),
                        (0, 1) => base(word, Op::Yield),
                        (0, 2..=5) => base(word, Op::Nop), // WFE/WFI/SEV/SEVL
                        (0, 7) | (3, 0..=7) => base(word, Op::PacLr), // XPACLRI, PACI*SP/Z, AUTI*SP/Z
                        (1, 0 | 2 | 4 | 6) => base(word, Op::Pac1716),
                        _ => base(word, Op::Nop), // BTI and unallocated hints are architectural NOPs
                    }
                } else if (word & 0xffff_f01f) == 0xd503_301f {
                    // Barriers: CLREX, DSB, DMB, ISB
                    let op2 = (word >> 5) & 7;
                    let crm = (word >> 8) & 0xf;
                    let op = match op2 {
                        2 => Op::Clrex,
                        4 => Op::Dsb,
                        5 => Op::Dmb,
                        6 => Op::Isb,
                        _ => return base(word, Op::Unlifted(UnliftedKind::System)),
                    };
                    Inst { aux: crm, ..base(word, op) }
                } else if (word & 0xfff0_0000) == 0xd530_0000 {
                    // MRS Xt, sysreg
                    let rt = (word & 0x1f) as u8;
                    let sysreg = (word >> 5) & 0x7fff;
                    Inst { word, op: Op::Mrs, flags: F_64, rd: rt, rn: 0, rm: 0, ra: 0, imm: 0, aux: sysreg }
                } else if (word & 0xfff0_0000) == 0xd510_0000 {
                    // MSR sysreg, Xt
                    let rt = (word & 0x1f) as u8;
                    let sysreg = (word >> 5) & 0x7fff;
                    Inst { word, op: Op::Msr, flags: F_64, rd: rt, rn: 0, rm: 0, ra: 0, imm: 0, aux: sysreg }
                } else if (word & 0xfff8_0000) == 0xd500_0000 {
                    // MSR immediate (PSTATE) / SYS / SYSL
                    base(word, Op::Unlifted(UnliftedKind::System))
                } else {
                    base(word, Op::Invalid)
                }
            }
        }
        // Unconditional branch (register): BR, BLR, RET, BRAA/B, BLRAA/B, RETAA/B
        (0b110, 1) => {
            if (word >> 26) & 1 != 1 {
                return base(word, Op::Invalid);
            }
            let opc = (word >> 21) & 0xf;
            let op2 = (word >> 16) & 0x1f;
            let op3 = (word >> 10) & 0x3f;
            let rn = ((word >> 5) & 0x1f) as u8;
            let op4 = (word & 0x1f) as u8;
            if op2 != 0x1f {
                return base(word, Op::Invalid);
            }
            match (opc, op3, op4) {
                (0b0000, 0, 0) => Inst { rn, flags: F_64, ..base(word, Op::Br) },
                (0b0001, 0, 0) => Inst { rn, flags: F_64, ..base(word, Op::Blr) },
                (0b0010, 0, 0) => Inst { rn, flags: F_64, ..base(word, Op::Ret) },
                (0b0000, 0b000010 | 0b000011, 31) => Inst { rn, rm: 31, flags: F_64, ..base(word, Op::Bra) },
                (0b0001, 0b000010 | 0b000011, 31) => Inst { rn, rm: 31, flags: F_64, ..base(word, Op::Blra) },
                (0b0010, 0b000010 | 0b000011, 31) if rn == 31 => {
                    Inst { rn: 30, flags: F_64, ..base(word, Op::Reta) }
                }
                (0b1000, 0b000010 | 0b000011, rm) => Inst { rn, rm, flags: F_64, ..base(word, Op::Bra) },
                (0b1001, 0b000010 | 0b000011, rm) => Inst { rn, rm, flags: F_64, ..base(word, Op::Blra) },
                _ => base(word, Op::Invalid),
            }
        }
        _ => base(word, Op::Invalid),
    }
}

fn decode_ldst(word: u32, va: u64) -> Inst {
    let rt = (word & 0x1f) as u8;
    let rn = ((word >> 5) & 0x1f) as u8;

    // 1. Advanced SIMD load/store structures (LD1/ST1/LD2/ST2/...)
    if (word & 0xbf20_0000) == 0x0c00_0000 || (word & 0xbf00_0000) == 0x0d00_0000 {
        return decode_simd_ldst(word);
    }

    // 2. Load/store exclusive & ordered (LDXR/STXR/LDAR/STLR/CAS/CASP)
    if (word & 0x3f00_0000) == 0x0800_0000 {
        return decode_ldst_excl(word);
    }

    // 3. Load register (literal)
    if (word & 0x3b00_0000) == 0x1800_0000 {
        let opc = (word >> 30) & 3;
        let is_vec = (word >> 26) & 1 != 0;
        let disp = sext((word >> 5) & 0x7ffff, 19) << 2;
        let target = va.wrapping_add_signed(disp) as i64;
        if is_vec {
            let size = match opc {
                0 => 4,
                1 => 8,
                2 => 16,
                _ => return base(word, Op::Invalid),
            };
            return Inst {
                word,
                op: Op::LdrVecLit,
                flags: if size == 16 { F_64 } else { 0 },
                rd: rt,
                rn: 0,
                rm: 0,
                ra: 0,
                imm: target,
                aux: size | ((AddrMode::Literal as u32) << 8),
            };
        } else {
            return match opc {
                0 => Inst {
                    word,
                    op: Op::LdrLit,
                    flags: 0,
                    rd: rt,
                    rn: 0,
                    rm: 0,
                    ra: 0,
                    imm: target,
                    aux: 4 | ((AddrMode::Literal as u32) << 8),
                },
                1 => Inst {
                    word,
                    op: Op::LdrLit,
                    flags: F_64,
                    rd: rt,
                    rn: 0,
                    rm: 0,
                    ra: 0,
                    imm: target,
                    aux: 8 | ((AddrMode::Literal as u32) << 8),
                },
                2 => Inst {
                    word,
                    op: Op::LdrswLit,
                    flags: F_64,
                    rd: rt,
                    rn: 0,
                    rm: 0,
                    ra: 0,
                    imm: target,
                    aux: 4 | ((AddrMode::Literal as u32) << 8),
                },
                _ => Inst {
                    word,
                    op: Op::Prfm,
                    flags: 0,
                    rd: rt,
                    rn: 0,
                    rm: 0,
                    ra: 0,
                    imm: target,
                    aux: (AddrMode::Literal as u32) << 8,
                },
            };
        }
    }

    // 4. Load/store pair (STP/LDP/LDPSW/STNP/LDNP)
    if (word & 0x3a00_0000) == 0x2800_0000 {
        let opc = (word >> 30) & 3;
        let is_vec = (word >> 26) & 1 != 0;
        let mode_bits = (word >> 23) & 3;
        let is_load = (word >> 22) & 1 != 0;
        let rt2 = ((word >> 10) & 0x1f) as u8;
        let imm7 = sext((word >> 15) & 0x7f, 7);
        let addr_mode = match mode_bits {
            0b00 | 0b10 => AddrMode::Offset, // no-allocate or signed offset
            0b01 => AddrMode::PostIndex,
            _ => AddrMode::PreIndex,
        };
        if is_vec {
            let size = match opc {
                0 => 4u32,
                1 => 8,
                2 => 16,
                _ => return base(word, Op::Invalid),
            };
            return Inst {
                word,
                op: if is_load { Op::LdpVec } else { Op::StpVec },
                flags: F_SP_RN | if size == 16 { F_64 } else { 0 },
                rd: rt,
                rn,
                rm: 0,
                ra: rt2,
                imm: imm7 * i64::from(size),
                aux: size | ((addr_mode as u32) << 8),
            };
        } else {
            let (op, size, f64) = match (opc, is_load) {
                (0, false) => (Op::Stp, 4u32, 0),
                (0, true) => (Op::Ldp, 4, 0),
                (1, true) => (Op::Ldpsw, 4, F_64),
                (2, false) => (Op::Stp, 8, F_64),
                (2, true) => (Op::Ldp, 8, F_64),
                _ => return base(word, Op::Invalid),
            };
            return Inst {
                word,
                op,
                flags: f64 | F_SP_RN,
                rd: rt,
                rn,
                rm: 0,
                ra: rt2,
                imm: imm7 * i64::from(size),
                aux: size | ((addr_mode as u32) << 8),
            };
        }
    }

    // 5. Load/store register (unsigned imm, unscaled, pre/post-index, reg-offset, PAC, LSE atomics)
    if (word & 0x3a00_0000) == 0x3800_0000 {
        let size_code = (word >> 30) & 3;
        let is_vec = (word >> 26) & 1 != 0;
        let bit24 = (word >> 24) & 1;
        let opc = (word >> 22) & 3;

        // Check PAC LDRAA / LDRAB: `11 111 0 00 M 1 S imm9 W 1 Rn Rt`
        if !is_vec && bit24 == 0 && (word & 0x3f20_0400) == 0x3820_0400 {
            if size_code != 3 {
                return base(word, Op::Invalid);
            }
            let s_bit = (word >> 22) & 1;
            let imm9 = (word >> 12) & 0x1ff;
            let w_bit = (word >> 11) & 1;
            let simm10 = sext((s_bit << 9) | imm9, 10) * 8;
            let mode = if w_bit != 0 { AddrMode::PreIndex } else { AddrMode::Offset };
            return Inst {
                word,
                op: Op::Ldra,
                flags: F_64 | F_SP_RN,
                rd: rt,
                rn,
                rm: 0,
                ra: 0,
                imm: simm10,
                aux: 8 | ((mode as u32) << 8),
            };
        }

        // Check LSE Atomic memory operations: `size 111 0 00 A R 1 Rs 0 opc 00 Rn Rt`
        if !is_vec && bit24 == 0 && (word >> 21) & 1 == 1 && (word >> 10) & 3 == 0 {
            return decode_lse_atomic(word);
        }

        // Compute transfer size and op (GPR vs Vec)
        let (op, size, f64) = if is_vec {
            let (is_load, size) = match (size_code, opc) {
                (0, 0) => (false, 1u32),
                (0, 1) => (true, 1),
                (0, 2) => (false, 16),
                (0, 3) => (true, 16),
                (1, 0) => (false, 2),
                (1, 1) => (true, 2),
                (2, 0) => (false, 4),
                (2, 1) => (true, 4),
                (3, 0) => (false, 8),
                (3, 1) => (true, 8),
                _ => return base(word, Op::Invalid),
            };
            (if is_load { Op::LdrVec } else { Op::StrVec }, size, if size == 16 { F_64 } else { 0 })
        } else {
            let size = 1u32 << size_code;
            match (size_code, opc) {
                (_, 0) => (Op::Str, size, if size == 8 { F_64 } else { 0 }),
                (_, 1) => (Op::Ldr, size, if size == 8 { F_64 } else { 0 }),
                (0 | 1, 2) => (Op::Ldrs, size, F_64), // LDRSB/LDRSH X
                (0 | 1, 3) => (Op::Ldrs, size, 0),    // LDRSB/LDRSH W
                (2, 2) => (Op::Ldrs, 4, F_64),        // LDRSW X
                (3, 2) => (Op::Prfm, 8, 0),           // PRFM
                _ => return base(word, Op::Invalid),
            }
        };

        if bit24 == 1 {
            // Unsigned immediate offset
            let imm12 = ((word >> 10) & 0xfff) as i64;
            return Inst {
                word,
                op,
                flags: f64 | F_SP_RN,
                rd: rt,
                rn,
                rm: 0,
                ra: 0,
                imm: imm12 * i64::from(size),
                aux: size | ((AddrMode::Offset as u32) << 8),
            };
        }

        let bit21 = (word >> 21) & 1;
        let op2 = (word >> 10) & 3;
        if bit21 == 0 {
            // Unscaled / post-index / unprivileged / pre-index
            let imm9 = sext((word >> 12) & 0x1ff, 9);
            let mode = match op2 {
                0 | 2 => AddrMode::Offset,
                1 => AddrMode::PostIndex,
                _ => AddrMode::PreIndex,
            };
            return Inst {
                word,
                op,
                flags: f64 | F_SP_RN,
                rd: rt,
                rn,
                rm: 0,
                ra: 0,
                imm: imm9,
                aux: size | ((mode as u32) << 8),
            };
        } else if op2 == 0b10 {
            // Register offset: `[Rn, Rm, extend {#shift}]`
            let rm = ((word >> 16) & 0x1f) as u8;
            let option = (word >> 13) & 7;
            if !matches!(option, 0b010 | 0b011 | 0b110 | 0b111) {
                return base(word, Op::Invalid);
            }
            let s = (word >> 12) & 1;
            let scale = if s != 0 { size.trailing_zeros() } else { 0 };
            return Inst {
                word,
                op,
                flags: f64 | F_SP_RN,
                rd: rt,
                rn,
                rm,
                ra: 0,
                imm: 0,
                aux: size | ((AddrMode::RegOffset as u32) << 8) | (option << 16) | (scale << 20),
            };
        }
    }

    base(word, Op::Unlifted(UnliftedKind::Memory))
}

fn decode_ldst_excl(word: u32) -> Inst {
    let size_code = (word >> 30) & 3;
    let size = 1u32 << size_code;
    let o2 = (word >> 23) & 1;
    let l = (word >> 22) & 1;
    let o1 = (word >> 21) & 1;
    let rs = ((word >> 16) & 0x1f) as u8;
    let o0 = (word >> 15) & 1;
    let rt2 = ((word >> 10) & 0x1f) as u8;
    let rn = ((word >> 5) & 0x1f) as u8;
    let rt = (word & 0x1f) as u8;
    let f64 = if size == 8 { F_64 } else { 0 };

    // CAS / CASP: o2=0, o1=1, bit22=L
    if (word & 0x3fa0_0000) == 0x08a0_0000 {
        // CAS
        return Inst {
            word,
            op: Op::Cas,
            flags: f64 | F_SP_RN,
            rd: rt,
            rn,
            rm: rs,
            ra: 0,
            imm: 0,
            aux: size,
        };
    }
    if (word & 0xbfa0_0000) == 0x0820_0000 {
        // CASP
        let sz = if (word >> 30) & 1 != 0 { 8u32 } else { 4 };
        return Inst {
            word,
            op: Op::Casp,
            flags: (if sz == 8 { F_64 } else { 0 }) | F_SP_RN,
            rd: rt,
            rn,
            rm: rs,
            ra: 0,
            imm: 0,
            aux: sz,
        };
    }

    match (o2, o1, l) {
        // LDXR / LDAXR / STXR / STLXR
        (0, 0, 1) => {
            Inst { word, op: Op::Ldxr, flags: f64 | F_SP_RN, rd: rt, rn, rm: 0, ra: 0, imm: 0, aux: size }
        }
        (0, 0, 0) => {
            Inst { word, op: Op::Stxr, flags: f64 | F_SP_RN, rd: rt, rn, rm: rs, ra: 0, imm: 0, aux: size }
        }
        // LDXP / LDAXP / STXP / STLXP
        (0, 1, 1) if size >= 4 => {
            Inst { word, op: Op::Ldxp, flags: f64 | F_SP_RN, rd: rt, rn, rm: 0, ra: rt2, imm: 0, aux: size }
        }
        (0, 1, 0) if size >= 4 => {
            Inst { word, op: Op::Stxp, flags: f64 | F_SP_RN, rd: rt, rn, rm: rs, ra: rt2, imm: 0, aux: size }
        }
        // LDAR / STLR / LDAPR (o2=1, o1=0)
        (1, 0, 1) if o0 == 1 => {
            Inst { word, op: Op::Ldar, flags: f64 | F_SP_RN, rd: rt, rn, rm: 0, ra: 0, imm: 0, aux: size }
        }
        (1, 0, 0) if o0 == 1 => {
            Inst { word, op: Op::Stlr, flags: f64 | F_SP_RN, rd: rt, rn, rm: 0, ra: 0, imm: 0, aux: size }
        }
        _ => base(word, Op::Unlifted(UnliftedKind::Atomic)),
    }
}

fn decode_lse_atomic(word: u32) -> Inst {
    let size_code = (word >> 30) & 3;
    let size = 1u32 << size_code;
    let rs = ((word >> 16) & 0x1f) as u8;
    let o3 = (word >> 15) & 1;
    let opc = (word >> 12) & 7;
    let rn = ((word >> 5) & 0x1f) as u8;
    let rt = (word & 0x1f) as u8;
    let f64 = if size == 8 { F_64 } else { 0 };

    if o3 != 0 {
        if opc == 0 {
            return Inst {
                word,
                op: Op::Swp,
                flags: f64 | F_SP_RN,
                rd: rt,
                rn,
                rm: rs,
                ra: 0,
                imm: 0,
                aux: size,
            };
        }
        if opc == 4 && (word >> 22) & 3 == 0 {
            // LDAPR
            return Inst {
                word,
                op: Op::Ldar,
                flags: f64 | F_SP_RN,
                rd: rt,
                rn,
                rm: 0,
                ra: 0,
                imm: 0,
                aux: size,
            };
        }
        return base(word, Op::Unlifted(UnliftedKind::Atomic));
    }

    let op = match opc {
        0 => Op::Ldadd,
        1 => Op::Ldclr,
        2 => Op::Ldeor,
        3 => Op::Ldset,
        4 => Op::Ldsmax,
        5 => Op::Ldsmin,
        6 => Op::Ldumax,
        _ => Op::Ldumin,
    };
    Inst { word, op, flags: f64 | F_SP_RN, rd: rt, rn, rm: rs, ra: 0, imm: 0, aux: size }
}

fn decode_simd_ldst(word: u32) -> Inst {
    let q = (word >> 30) & 1 != 0;
    let l = (word >> 22) & 1 != 0;
    let rn = ((word >> 5) & 0x1f) as u8;
    let rt = (word & 0x1f) as u8;
    // Multiple structures: `0 Q 001100 0 L 000000 opcode size Rn Rt` (no post-index)
    // or post-index `0 Q 001100 1 L 0 Rm opcode size Rn Rt`
    if (word & 0xbf20_0000) == 0x0c00_0000 {
        let post = (word >> 23) & 1 != 0;
        let rm = ((word >> 16) & 0x1f) as u8;
        let opcode = (word >> 12) & 0xf;
        let size = (word >> 10) & 3;
        // opcode 0b0111 = LD1/ST1 (1 register), 0b1010 = 2 regs, 0b0110 = 3 regs, 0b0010 = 4 regs
        if opcode == 0b0111 {
            let esize = 8u32 << size;
            let bytes = if q { 16 } else { 8 };
            let mode = if post { AddrMode::PostIndex } else { AddrMode::Offset };
            return Inst {
                word,
                op: if l { Op::VecLd1 } else { Op::VecSt1 },
                flags: F_SP_RN | if q { F_64 } else { 0 },
                rd: rt,
                rn,
                rm: if post { rm } else { 31 },
                ra: 0,
                imm: if post && rm == 31 { bytes as i64 } else { 0 },
                aux: esize | ((mode as u32) << 8),
            };
        }
    }
    base(word, Op::Unlifted(UnliftedKind::Memory))
}

fn decode_dp_reg(word: u32) -> Inst {
    let sf = (word >> 31) != 0;
    let f64 = if sf { F_64 } else { 0 };
    let op0 = (word >> 30) & 1;
    let op1 = (word >> 28) & 1;
    let op2 = (word >> 21) & 0xf;
    let rd = (word & 0x1f) as u8;
    let rn = ((word >> 5) & 0x1f) as u8;
    let rm = ((word >> 16) & 0x1f) as u8;

    if op1 == 0 {
        if (op2 & 8) == 0 {
            // Logical (shifted register)
            let opc = (word >> 29) & 3;
            let shift = (word >> 22) & 3;
            let n = (word >> 21) & 1;
            let imm6 = (word >> 10) & 0x3f;
            if !sf && imm6 >= 32 {
                return base(word, Op::Invalid);
            }
            let (op, setflags) = match (opc, n) {
                (0, 0) => (Op::AndShift, 0),
                (0, 1) => (Op::BicShift, 0),
                (1, 0) => (Op::OrrShift, 0),
                (1, 1) => (Op::OrnShift, 0),
                (2, 0) => (Op::EorShift, 0),
                (2, 1) => (Op::EonShift, 0),
                (3, 0) => (Op::AndShift, F_SETFLAGS),
                _ => (Op::BicShift, F_SETFLAGS),
            };
            return Inst {
                word,
                op,
                flags: f64 | setflags,
                rd,
                rn,
                rm,
                ra: 0,
                imm: 0,
                aux: shift | (imm6 << 8),
            };
        }
        let is_sub = (word >> 30) & 1 != 0;
        let sets_flags = (word >> 29) & 1 != 0;
        let set_f = if sets_flags { F_SETFLAGS } else { 0 };
        if (op2 & 1) == 0 {
            // Add/subtract (shifted register)
            let shift = (word >> 22) & 3;
            let imm6 = (word >> 10) & 0x3f;
            if shift == 3 || (!sf && imm6 >= 32) {
                return base(word, Op::Invalid);
            }
            return Inst {
                word,
                op: if is_sub { Op::SubShift } else { Op::AddShift },
                flags: f64 | set_f,
                rd,
                rn,
                rm,
                ra: 0,
                imm: 0,
                aux: shift | (imm6 << 8),
            };
        } else {
            // Add/subtract (extended register)
            let opt = (word >> 22) & 3;
            let option = (word >> 13) & 7;
            let imm3 = (word >> 10) & 7;
            if opt != 0 || imm3 > 4 {
                return base(word, Op::Invalid);
            }
            let sp_flags = F_SP_RN | if sets_flags { 0 } else { F_SP_RD };
            return Inst {
                word,
                op: if is_sub { Op::SubExt } else { Op::AddExt },
                flags: f64 | set_f | sp_flags,
                rd,
                rn,
                rm,
                ra: 0,
                imm: 0,
                aux: option | (imm3 << 8),
            };
        }
    }

    // op1 == 1
    if (op2 & 8) != 0 {
        // Data-processing (3 source)
        let op54 = (word >> 29) & 3;
        let op31 = (word >> 21) & 7;
        let o0 = (word >> 15) & 1;
        let ra = ((word >> 10) & 0x1f) as u8;
        if op54 != 0 {
            return base(word, Op::Invalid);
        }
        let op = match (sf, op31, o0) {
            (_, 0, 0) => Op::Madd,
            (_, 0, 1) => Op::Msub,
            (true, 1, 0) => Op::Smaddl,
            (true, 1, 1) => Op::Smsubl,
            (true, 2, 0) => Op::Smulh,
            (true, 5, 0) => Op::Umaddl,
            (true, 5, 1) => Op::Umsubl,
            (true, 6, 0) => Op::Umulh,
            _ => return base(word, Op::Invalid),
        };
        return Inst { word, op, flags: f64, rd, rn, rm, ra, imm: 0, aux: 0 };
    }

    match op2 {
        0b0000 => {
            // Add/subtract (with carry)
            let is_sub = (word >> 30) & 1 != 0;
            let sets_flags = (word >> 29) & 1 != 0;
            if (word >> 10) & 0x3f != 0 {
                return base(word, Op::Invalid);
            }
            Inst {
                word,
                op: if is_sub { Op::Sbc } else { Op::Adc },
                flags: f64 | if sets_flags { F_SETFLAGS } else { 0 },
                rd,
                rn,
                rm,
                ra: 0,
                imm: 0,
                aux: 0,
            }
        }
        0b0010 => {
            // Conditional compare (register / immediate)
            let is_sub = (word >> 30) & 1 != 0;
            let sets_flags = (word >> 29) & 1 != 0;
            let is_imm = (word >> 11) & 1 != 0;
            let o2 = (word >> 10) & 1;
            let o3 = (word >> 4) & 1;
            if !sets_flags || o2 != 0 || o3 != 0 {
                return base(word, Op::Invalid);
            }
            let cond = (word >> 12) & 0xf;
            let nzcv = word & 0xf;
            let op = match (is_sub, is_imm) {
                (true, false) => Op::CcmpReg,
                (true, true) => Op::CcmpImm,
                (false, false) => Op::CcmnReg,
                (false, true) => Op::CcmnImm,
            };
            Inst {
                word,
                op,
                flags: f64 | F_SETFLAGS,
                rd: 0,
                rn,
                rm: if is_imm { 0 } else { rm },
                ra: 0,
                imm: if is_imm { rm as i64 } else { 0 },
                aux: cond | (nzcv << 8),
            }
        }
        0b0100 => {
            // Conditional select: CSEL / CSINC / CSINV / CSNEG
            let is_inv = (word >> 30) & 1 != 0;
            let s = (word >> 29) & 1;
            let cond = (word >> 12) & 0xf;
            let op2_cs = (word >> 10) & 3;
            if s != 0 {
                return base(word, Op::Invalid);
            }
            let op = match (is_inv, op2_cs) {
                (false, 0) => Op::Csel,
                (false, 1) => Op::Csinc,
                (true, 0) => Op::Csinv,
                (true, 1) => Op::Csneg,
                _ => return base(word, Op::Invalid),
            };
            Inst { word, op, flags: f64, rd, rn, rm, ra: 0, imm: 0, aux: cond }
        }
        0b0110 => {
            let s = (word >> 29) & 1;
            let opcode = (word >> 10) & 0x3f;
            if s != 0 {
                return base(word, Op::Invalid);
            }
            if op0 == 0 {
                // Data-processing (2 source)
                let op = match opcode {
                    0b000010 => Op::Udiv,
                    0b000011 => Op::Sdiv,
                    0b001000 => Op::Lslv,
                    0b001001 => Op::Lsrv,
                    0b001010 => Op::Asrv,
                    0b001011 => Op::Rorv,
                    0b010000..=0b010111 => {
                        // CRC32B/H/W/X and CRC32CB/H/W/X
                        let sz = 1u32 << (opcode & 3);
                        let is_c = (opcode & 4) != 0;
                        return Inst {
                            word,
                            op: Op::Crc32,
                            flags: f64 | if is_c { F_EXTRA } else { 0 },
                            rd,
                            rn,
                            rm,
                            ra: 0,
                            imm: 0,
                            aux: sz,
                        };
                    }
                    0b001100 if sf => {
                        return Inst {
                            word,
                            op: Op::PacSign,
                            flags: F_64,
                            rd,
                            rn,
                            rm,
                            ra: 0,
                            imm: 0,
                            aux: 0,
                        };
                    }
                    _ => return base(word, Op::Unlifted(UnliftedKind::Int)),
                };
                Inst { word, op, flags: f64, rd, rn, rm, ra: 0, imm: 0, aux: 0 }
            } else {
                // Data-processing (1 source)
                let opcode2 = (word >> 16) & 0x1f;
                if opcode2 == 0 {
                    let op = match opcode {
                        0b000000 => Op::Rbit,
                        0b000001 => Op::Rev16,
                        0b000010 if sf => Op::Rev32,
                        0b000010 => Op::Rev, // 32-bit REV
                        0b000011 if sf => Op::Rev,
                        0b000100 => Op::Clz,
                        0b000101 => Op::Cls,
                        _ => return base(word, Op::Unlifted(UnliftedKind::Int)),
                    };
                    Inst { word, op, flags: f64, rd, rn, rm: 0, ra: 0, imm: 0, aux: 0 }
                } else if opcode2 == 1 && sf {
                    // Pointer authentication 1-source: PACIA/B/DA/B, AUTIA/B/DA/B, XPACI/D
                    let op = match opcode {
                        0b000000..=0b000011 | 0b001000..=0b001011 => Op::PacSign,
                        0b000100..=0b000111 | 0b001100..=0b001111 => Op::PacAuth,
                        0b010000 | 0b010001 if rn == 31 => Op::PacStrip,
                        _ => return base(word, Op::Unlifted(UnliftedKind::Int)),
                    };
                    Inst { word, op, flags: F_64 | F_SP_RN, rd, rn, rm: 0, ra: 0, imm: 0, aux: opcode }
                } else {
                    base(word, Op::Unlifted(UnliftedKind::Int))
                }
            }
        }
        _ => base(word, Op::Unlifted(UnliftedKind::Int)),
    }
}

/// Decodes an 8-bit ARM floating-point immediate (`a:b:cdefgh`) into f32 or f64 bits.
pub fn decode_fp_imm(imm8: u32, is_f64: bool) -> u64 {
    let sign = ((imm8 >> 7) & 1) as u64;
    let b = ((imm8 >> 6) & 1) as u64;
    let not_b = b ^ 1;
    let frac = (imm8 & 0x3f) as u64;
    if is_f64 {
        let exp = (not_b << 10) | (if b != 0 { 0xff << 2 } else { 0 }) | ((imm8 >> 4) & 3) as u64;
        (sign << 63) | (exp << 52) | ((frac & 0xf) << 48)
    } else {
        let exp = (not_b << 7) | (if b != 0 { 0x1f << 2 } else { 0 }) | ((imm8 >> 4) & 3) as u64;
        (sign << 31) | (exp << 23) | ((frac & 0xf) << 19)
    }
}

/// Decodes an Advanced SIMD modified immediate (`op:cmode:a:b:c:d:e:f:g:h`) into a 64-bit pattern
/// (replicated into both halves for 128-bit Q=1).
fn decode_simd_mod_imm(op_bit: u32, cmode: u32, imm8: u32) -> Option<(Op, u64)> {
    let b = imm8 as u64;
    let rep32 = |v: u32| -> u64 { (v as u64) | ((v as u64) << 32) };
    let rep16 = |v: u16| -> u64 {
        let w = (v as u64) | ((v as u64) << 16);
        w | (w << 32)
    };
    let rep8 = |v: u8| -> u64 { v as u64 * 0x0101_0101_0101_0101 };
    let expand_bytes = |v: u32| -> u64 {
        let mut out = 0u64;
        for i in 0..8 {
            if (v >> i) & 1 != 0 {
                out |= 0xffu64 << (i * 8);
            }
        }
        out
    };
    match (op_bit, cmode) {
        (0, 0b0000) => Some((Op::VecMovi, rep32(imm8))),
        (0, 0b0010) => Some((Op::VecMovi, rep32(imm8 << 8))),
        (0, 0b0100) => Some((Op::VecMovi, rep32(imm8 << 16))),
        (0, 0b0110) => Some((Op::VecMovi, rep32(imm8 << 24))),
        (0, 0b1000) => Some((Op::VecMovi, rep16(imm8 as u16))),
        (0, 0b1010) => Some((Op::VecMovi, rep16((imm8 as u16) << 8))),
        (0, 0b1100) => Some((Op::VecMovi, rep32((imm8 << 8) | 0xff))),
        (0, 0b1101) => Some((Op::VecMovi, rep32((imm8 << 16) | 0xffff))),
        (0, 0b1110) => Some((Op::VecMovi, rep8(imm8 as u8))),
        (0, 0b1111) => Some((Op::VecFmovImm, rep32(decode_fp_imm(imm8, false) as u32))),
        (1, 0b0000) => Some((Op::VecMvni, rep32(imm8))),
        (1, 0b0010) => Some((Op::VecMvni, rep32(imm8 << 8))),
        (1, 0b0100) => Some((Op::VecMvni, rep32(imm8 << 16))),
        (1, 0b0110) => Some((Op::VecMvni, rep32(imm8 << 24))),
        (1, 0b1000) => Some((Op::VecMvni, rep16(imm8 as u16))),
        (1, 0b1010) => Some((Op::VecMvni, rep16((imm8 as u16) << 8))),
        (1, 0b1100) => Some((Op::VecMvni, rep32((imm8 << 8) | 0xff))),
        (1, 0b1101) => Some((Op::VecMvni, rep32((imm8 << 16) | 0xffff))),
        (1, 0b1110) => Some((Op::VecMovi, expand_bytes(imm8))),
        (1, 0b1111) => Some((Op::VecFmovImm, decode_fp_imm(imm8, true))),
        _ => {
            let _ = b;
            None
        }
    }
}

fn decode_simd_fp(word: u32) -> Inst {
    let rd = (word & 0x1f) as u8;
    let rn = ((word >> 5) & 0x1f) as u8;
    let rm = ((word >> 16) & 0x1f) as u8;

    // XPACI / XPACD check: already handled in dp_reg (op0 = 1101).
    // Scalar FP encodings have bit 28 == 1 and bit 24 == 1 (and bit 29 == 0).
    if (word & 0x3f00_0000) == 0x1e00_0000 || (word & 0x3f00_0000) == 0x1f00_0000 {
        return decode_scalar_fp(word);
    }

    // Crypto AES: `01001110 00 10100 001 opcode 10 Rn Rd`
    if (word & 0xff3f_8c00) == 0x4e28_0800 {
        let opcode = (word >> 12) & 0x1f;
        let op = match opcode {
            0b00100 => Some(Op::Aese),
            0b00101 => Some(Op::Aesd),
            0b00110 => Some(Op::Aesmc),
            0b00111 => Some(Op::Aesimc),
            _ => None,
        };
        if let Some(op) = op {
            return Inst { word, op, flags: F_64, rd, rn, rm: 0, ra: 0, imm: 0, aux: 128 };
        }
    }

    // Advanced SIMD Copy: `0 Q op 01110000 imm5 0 imm4 1 Rn Rd`
    if (word & 0x9fe0_8400) == 0x0e00_0400 {
        let q = (word >> 30) & 1 != 0;
        let op_bit = (word >> 29) & 1;
        let imm5 = (word >> 16) & 0x1f;
        let imm4 = (word >> 11) & 0xf;
        let tz = imm5.trailing_zeros();
        if tz > 3 {
            return base(word, Op::Invalid);
        }
        let esize = 8u32 << tz;
        let idx = imm5 >> (tz + 1);
        let fq = if q { F_64 } else { 0 };
        match (op_bit, imm4) {
            (0, 0b0000) => {
                // DUP Vd.T, Vn.Ts[index]
                return Inst {
                    word,
                    op: Op::VecDupElem,
                    flags: fq,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: idx as i64,
                    aux: esize,
                };
            }
            (0, 0b0001) => {
                // DUP Vd.T, Rn
                return Inst { word, op: Op::VecDupGpr, flags: fq, rd, rn, rm: 0, ra: 0, imm: 0, aux: esize };
            }
            (0, 0b0011) => {
                // INS Vd.Ts[index], Rn
                return Inst {
                    word,
                    op: Op::VecInsGpr,
                    flags: F_64,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: idx as i64,
                    aux: esize,
                };
            }
            (0, 0b0101) => {
                // SMOV Rd, Vn.Ts[index]
                return Inst {
                    word,
                    op: Op::VecSmov,
                    flags: fq,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: idx as i64,
                    aux: esize,
                };
            }
            (0, 0b0111) => {
                // UMOV Rd, Vn.Ts[index]
                return Inst {
                    word,
                    op: Op::VecUmov,
                    flags: fq,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: idx as i64,
                    aux: esize,
                };
            }
            (1, _) if q => {
                // INS Vd.Ts[dst_idx], Vn.Ts[src_idx]
                let src_idx = imm4 >> tz;
                return Inst {
                    word,
                    op: Op::VecInsElem,
                    flags: F_64,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: idx as i64,
                    aux: esize | (src_idx << 8),
                };
            }
            _ => return base(word, Op::Unlifted(UnliftedKind::SimdFp)),
        }
    }

    // Advanced SIMD Modified Immediate: `0 Q op 0111100000 abc cmode 01 defgh Rd`
    if (word & 0x9ff8_0400) == 0x0f00_0400 {
        let q = (word >> 30) & 1 != 0;
        let op_bit = (word >> 29) & 1;
        let abc = (word >> 16) & 7;
        let cmode = (word >> 12) & 0xf;
        let defgh = (word >> 5) & 0x1f;
        let imm8 = (abc << 5) | defgh;
        if let Some((op, val)) = decode_simd_mod_imm(op_bit, cmode, imm8) {
            return Inst {
                word,
                op,
                flags: if q { F_64 } else { 0 },
                rd,
                rn: 0,
                rm: 0,
                ra: 0,
                imm: val as i64,
                aux: cmode,
            };
        }
        return base(word, Op::Unlifted(UnliftedKind::SimdFp));
    }

    // Advanced SIMD Permute (UZP1, TRN1, ZIP1, UZP2, TRN2, ZIP2): `0 Q 001110 size 0 Rm 0 opcode 10 Rn Rd`
    if (word & 0xbf20_8c00) == 0x0e00_0800 {
        let q = (word >> 30) & 1 != 0;
        let size = (word >> 22) & 3;
        let opcode = (word >> 12) & 7;
        let esize = 8u32 << size;
        let op = match opcode {
            1 => Op::VecUzp1,
            2 => Op::VecTrn1,
            3 => Op::VecZip1,
            5 => Op::VecUzp2,
            6 => Op::VecTrn2,
            7 => Op::VecZip2,
            _ => return base(word, Op::Unlifted(UnliftedKind::SimdFp)),
        };
        return Inst { word, op, flags: if q { F_64 } else { 0 }, rd, rn, rm, ra: 0, imm: 0, aux: esize };
    }

    // Advanced SIMD Extract (EXT): `0 Q 101110 000 Rm 0 imm4 0 Rn Rd`
    if (word & 0xbfe0_8400) == 0x2e00_0000 {
        let q = (word >> 30) & 1 != 0;
        let imm4 = (word >> 11) & 0xf;
        if !q && imm4 >= 8 {
            return base(word, Op::Invalid);
        }
        return Inst {
            word,
            op: Op::VecExt,
            flags: if q { F_64 } else { 0 },
            rd,
            rn,
            rm,
            ra: 0,
            imm: imm4 as i64,
            aux: 8,
        };
    }

    // Advanced SIMD TBL (1-reg): `0 Q 001110 000 Rm 0 len 0 00 Rn Rd`
    if (word & 0xbfe0_9c00) == 0x0e00_0000 {
        let q = (word >> 30) & 1 != 0;
        let len = (word >> 13) & 3;
        let is_tbx = (word >> 12) & 1 != 0;
        if len == 0 && !is_tbx {
            return Inst {
                word,
                op: Op::VecTbl,
                flags: if q { F_64 } else { 0 },
                rd,
                rn,
                rm,
                ra: 0,
                imm: 0,
                aux: 8,
            };
        }
        return base(word, Op::Unlifted(UnliftedKind::SimdFp));
    }

    // Advanced SIMD Three Same: `0 Q U 01110 size 1 Rm opcode 1 Rn Rd`
    if (word & 0x9f20_0400) == 0x0e20_0400 {
        let q = (word >> 30) & 1 != 0;
        let u = (word >> 29) & 1;
        let size = (word >> 22) & 3;
        let opcode = (word >> 11) & 0x1f;
        let esize = 8u32 << size;
        let fq = if q { F_64 } else { 0 };

        // Bitwise logical ops encode operation in (U, size) with opcode == 0b00011!
        if opcode == 0b00011 {
            let op = match (u, size) {
                (0, 0) => Op::VecAnd,
                (0, 1) => Op::VecBic,
                (0, 2) => Op::VecOrr,
                (0, 3) => Op::VecOrn,
                (1, 0) => Op::VecEor,
                (1, 1) => Op::VecBsl,
                (1, 2) => Op::VecBit,
                _ => Op::VecBif,
            };
            return Inst { word, op, flags: fq, rd, rn, rm, ra: 0, imm: 0, aux: 8 };
        }

        // Vector FP ops use `size & 1` for f32 (0) / f64 (1) and `size >> 1` as part of opcode!
        let fp_esize = if (size & 1) != 0 { 64 } else { 32 };
        let fp_hi = (size >> 1) & 1;
        let op = match (u, opcode) {
            (0, 0b00001) => Op::VecSqadd,
            (1, 0b00001) => Op::VecUqadd,
            (0, 0b00101) => Op::VecSqsub,
            (1, 0b00101) => Op::VecUqsub,
            (0, 0b00110) => Op::VecCmgt,
            (1, 0b00110) => Op::VecCmhi,
            (0, 0b00111) => Op::VecCmge,
            (1, 0b00111) => Op::VecCmhs,
            (0, 0b01000) => Op::VecSshl,
            (1, 0b01000) => Op::VecUshl,
            (0, 0b01100) => Op::VecSmax,
            (1, 0b01100) => Op::VecUmax,
            (0, 0b01101) => Op::VecSmin,
            (1, 0b01101) => Op::VecUmin,
            (0, 0b10000) => Op::VecAdd,
            (1, 0b10000) => Op::VecSub,
            (0, 0b10001) => Op::VecCmtst,
            (1, 0b10001) => Op::VecCmeq,
            (0, 0b10010) => Op::VecMla,
            (1, 0b10010) => Op::VecMls,
            (0, 0b10011) => Op::VecMul,
            (0, 0b10111) => Op::VecAddp,
            // Vector FP three-same:
            (0, 0b11010) if fp_hi == 0 => {
                return Inst { word, op: Op::VecFadd, flags: fq, rd, rn, rm, ra: 0, imm: 0, aux: fp_esize };
            }
            (0, 0b11010) if fp_hi == 1 => {
                return Inst { word, op: Op::VecFsub, flags: fq, rd, rn, rm, ra: 0, imm: 0, aux: fp_esize };
            }
            (1, 0b11011) if fp_hi == 0 => {
                return Inst { word, op: Op::VecFmul, flags: fq, rd, rn, rm, ra: 0, imm: 0, aux: fp_esize };
            }
            (1, 0b11111) if fp_hi == 0 => {
                return Inst { word, op: Op::VecFdiv, flags: fq, rd, rn, rm, ra: 0, imm: 0, aux: fp_esize };
            }
            (0, 0b11001) if fp_hi == 0 => {
                return Inst { word, op: Op::VecFmla, flags: fq, rd, rn, rm, ra: 0, imm: 0, aux: fp_esize };
            }
            (0, 0b11001) if fp_hi == 1 => {
                return Inst { word, op: Op::VecFmls, flags: fq, rd, rn, rm, ra: 0, imm: 0, aux: fp_esize };
            }
            (0, 0b11110) if fp_hi == 0 => {
                return Inst { word, op: Op::VecFmax, flags: fq, rd, rn, rm, ra: 0, imm: 0, aux: fp_esize };
            }
            (0, 0b11110) if fp_hi == 1 => {
                return Inst { word, op: Op::VecFmin, flags: fq, rd, rn, rm, ra: 0, imm: 0, aux: fp_esize };
            }
            (0, 0b11000) if fp_hi == 0 => {
                return Inst { word, op: Op::VecFmaxnm, flags: fq, rd, rn, rm, ra: 0, imm: 0, aux: fp_esize };
            }
            (0, 0b11000) if fp_hi == 1 => {
                return Inst { word, op: Op::VecFminnm, flags: fq, rd, rn, rm, ra: 0, imm: 0, aux: fp_esize };
            }
            (0, 0b11100) if fp_hi == 0 => {
                return Inst { word, op: Op::VecFcmeq, flags: fq, rd, rn, rm, ra: 0, imm: 0, aux: fp_esize };
            }
            (1, 0b11100) if fp_hi == 0 => {
                return Inst { word, op: Op::VecFcmge, flags: fq, rd, rn, rm, ra: 0, imm: 0, aux: fp_esize };
            }
            (1, 0b11100) if fp_hi == 1 => {
                return Inst { word, op: Op::VecFcmgt, flags: fq, rd, rn, rm, ra: 0, imm: 0, aux: fp_esize };
            }
            _ => return base(word, Op::Unlifted(UnliftedKind::SimdFp)),
        };
        return Inst { word, op, flags: fq, rd, rn, rm, ra: 0, imm: 0, aux: esize };
    }

    // Advanced SIMD Two-Register Miscellaneous: `0 Q U 01110 size 10000 opcode 10 Rn Rd`
    if (word & 0x9f3e_0c00) == 0x0e20_0800 {
        let q = (word >> 30) & 1 != 0;
        let u = (word >> 29) & 1;
        let size = (word >> 22) & 3;
        let opcode = (word >> 12) & 0x1f;
        let esize = 8u32 << size;
        let fq = if q { F_64 } else { 0 };
        let fp_esize = if (size & 1) != 0 { 64 } else { 32 };
        let fp_hi = (size >> 1) & 1;

        let op = match (u, opcode) {
            (0, 0b00000) => Op::VecRev64,
            (1, 0b00000) => Op::VecRev32,
            (0, 0b00001) => Op::VecRev16,
            (0, 0b00100) => Op::VecClz,
            (0, 0b00101) if size == 0 => Op::VecCnt,
            (1, 0b00101) if size == 0 => Op::VecNot,
            (0, 0b01000) => Op::VecCmgtZero,
            (1, 0b01000) => Op::VecCmgeZero,
            (0, 0b01001) => Op::VecCmeqZero,
            (1, 0b01001) => Op::VecCmleZero,
            (0, 0b01010) => Op::VecCmltZero,
            (0, 0b01011) => Op::VecAbs,
            (1, 0b01011) => Op::VecNeg,
            (0, 0b10010) => Op::VecXtn,
            // FP 2-reg misc:
            (0, 0b01111) if fp_hi == 1 => {
                return Inst {
                    word,
                    op: Op::VecFabs,
                    flags: fq,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: 0,
                    aux: fp_esize,
                };
            }
            (1, 0b01111) if fp_hi == 1 => {
                return Inst {
                    word,
                    op: Op::VecFneg,
                    flags: fq,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: 0,
                    aux: fp_esize,
                };
            }
            (1, 0b11111) if fp_hi == 1 => {
                return Inst {
                    word,
                    op: Op::VecFsqrt,
                    flags: fq,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: 0,
                    aux: fp_esize,
                };
            }
            (0, 0b11011) if fp_hi == 1 => {
                return Inst {
                    word,
                    op: Op::VecFcvtzs,
                    flags: fq,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: 0,
                    aux: fp_esize,
                };
            }
            (1, 0b11011) if fp_hi == 1 => {
                return Inst {
                    word,
                    op: Op::VecFcvtzu,
                    flags: fq,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: 0,
                    aux: fp_esize,
                };
            }
            (0, 0b11101) if fp_hi == 0 => {
                return Inst {
                    word,
                    op: Op::VecScvtf,
                    flags: fq,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: 0,
                    aux: fp_esize,
                };
            }
            (1, 0b11101) if fp_hi == 0 => {
                return Inst {
                    word,
                    op: Op::VecUcvtf,
                    flags: fq,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: 0,
                    aux: fp_esize,
                };
            }
            (0, 0b01100) if fp_hi == 1 => {
                return Inst {
                    word,
                    op: Op::VecFcmgtZero,
                    flags: fq,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: 0,
                    aux: fp_esize,
                };
            }
            (1, 0b01100) if fp_hi == 1 => {
                return Inst {
                    word,
                    op: Op::VecFcmgeZero,
                    flags: fq,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: 0,
                    aux: fp_esize,
                };
            }
            (0, 0b01101) if fp_hi == 1 => {
                return Inst {
                    word,
                    op: Op::VecFcmeqZero,
                    flags: fq,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: 0,
                    aux: fp_esize,
                };
            }
            (1, 0b01101) if fp_hi == 1 => {
                return Inst {
                    word,
                    op: Op::VecFcmleZero,
                    flags: fq,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: 0,
                    aux: fp_esize,
                };
            }
            (0, 0b01110) if fp_hi == 1 => {
                return Inst {
                    word,
                    op: Op::VecFcmltZero,
                    flags: fq,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: 0,
                    aux: fp_esize,
                };
            }
            _ => return base(word, Op::Unlifted(UnliftedKind::SimdFp)),
        };
        return Inst { word, op, flags: fq, rd, rn, rm: 0, ra: 0, imm: 0, aux: esize };
    }

    // Advanced SIMD Across Lanes: `0 Q U 01110 size 11000 opcode 10 Rn Rd`
    if (word & 0x9f3e_0c00) == 0x0e30_0800 {
        let q = (word >> 30) & 1 != 0;
        let u = (word >> 29) & 1;
        let size = (word >> 22) & 3;
        let opcode = (word >> 12) & 0x1f;
        let esize = 8u32 << size;
        let fq = if q { F_64 } else { 0 };
        let op = match (u, opcode) {
            (0, 0b01010) => Op::VecSmaxv,
            (1, 0b01010) => Op::VecUmaxv,
            (0, 0b11010) => Op::VecSminv,
            (1, 0b11010) => Op::VecUminv,
            (0, 0b11011) => Op::VecAddv,
            _ => return base(word, Op::Unlifted(UnliftedKind::SimdFp)),
        };
        return Inst { word, op, flags: fq, rd, rn, rm: 0, ra: 0, imm: 0, aux: esize };
    }

    // Advanced SIMD Shift by Immediate: `0 Q U 011110 immh immb opcode 1 Rn Rd`
    if (word & 0x9f80_0400) == 0x0f00_0400 {
        let q = (word >> 30) & 1 != 0;
        let u = (word >> 29) & 1;
        let immh = (word >> 19) & 0xf;
        let immb = (word >> 16) & 7;
        let opcode = (word >> 11) & 0x1f;
        if immh == 0 {
            return base(word, Op::Unlifted(UnliftedKind::SimdFp));
        }
        let highest = 31 - immh.leading_zeros(); // 0..3 -> esize 8..64
        let esize = 8u32 << highest;
        let immhb = (immh << 3) | immb;
        let fq = if q { F_64 } else { 0 };
        match (u, opcode) {
            (0, 0b00000) => {
                // SSHR (right shift = 2*esize - immhb)
                let shift = (2 * esize) - immhb;
                return Inst {
                    word,
                    op: Op::VecSshrImm,
                    flags: fq,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: shift as i64,
                    aux: esize,
                };
            }
            (1, 0b00000) => {
                // USHR
                let shift = (2 * esize) - immhb;
                return Inst {
                    word,
                    op: Op::VecUshrImm,
                    flags: fq,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: shift as i64,
                    aux: esize,
                };
            }
            (0, 0b01010) => {
                // SHL (left shift = immhb - esize)
                let shift = immhb - esize;
                return Inst {
                    word,
                    op: Op::VecShlImm,
                    flags: fq,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: shift as i64,
                    aux: esize,
                };
            }
            (0, 0b10100) => {
                // SSHLL / SXTL (shift = immhb - esize)
                let shift = immhb - esize;
                return Inst {
                    word,
                    op: Op::VecSshll,
                    flags: fq,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: shift as i64,
                    aux: esize,
                };
            }
            (1, 0b10100) => {
                // USHLL / UXTL
                let shift = immhb - esize;
                return Inst {
                    word,
                    op: Op::VecUshll,
                    flags: fq,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: shift as i64,
                    aux: esize,
                };
            }
            (0, 0b10000) => {
                // SHRN
                let shift = (2 * esize) - immhb;
                return Inst {
                    word,
                    op: Op::VecShrn,
                    flags: fq,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: shift as i64,
                    aux: esize,
                };
            }
            _ => return base(word, Op::Unlifted(UnliftedKind::SimdFp)),
        }
    }

    // PMULL / PMULL2: `0 Q 001110 size 1 Rm 111000 Rn Rd`
    if (word & 0xbf20_fc00) == 0x0e20_e000 {
        let q = (word >> 30) & 1 != 0;
        let size = (word >> 22) & 3;
        if size == 3 {
            return Inst {
                word,
                op: Op::Pmull,
                flags: if q { F_64 } else { 0 },
                rd,
                rn,
                rm,
                ra: 0,
                imm: 0,
                aux: 64,
            };
        }
    }

    base(word, Op::Unlifted(UnliftedKind::SimdFp))
}

fn decode_scalar_fp(word: u32) -> Inst {
    let sf = (word >> 31) != 0;
    let s = (word >> 29) & 1;
    let ftype = (word >> 22) & 3;
    let rd = (word & 0x1f) as u8;
    let rn = ((word >> 5) & 0x1f) as u8;
    let rm = ((word >> 16) & 0x1f) as u8;
    let ra = ((word >> 10) & 0x1f) as u8;

    let fp_bits = match ftype {
        0 => 32u32,
        1 => 64,
        3 => 16,
        _ => return base(word, Op::Unlifted(UnliftedKind::SimdFp)),
    };

    // Data-processing (3 source): FMADD / FMSUB / FNMADD / FNMSUB
    // `0 0 0 11111 ftype o1 Rm o0 Ra Rn Rd`
    if (word & 0x7f00_0000) == 0x1f00_0000 {
        if sf || s != 0 {
            return base(word, Op::Invalid);
        }
        let o1 = (word >> 21) & 1;
        let o0 = (word >> 15) & 1;
        let op = match (o1, o0) {
            (0, 0) => Op::Fmadd,
            (0, 1) => Op::Fmsub,
            (1, 0) => Op::Fnmadd,
            _ => Op::Fnmsub,
        };
        return Inst {
            word,
            op,
            flags: if fp_bits == 64 { F_64 } else { 0 },
            rd,
            rn,
            rm,
            ra,
            imm: 0,
            aux: fp_bits,
        };
    }

    if s != 0 {
        return base(word, Op::Invalid);
    }

    // Conversion between FP and integer (including FMOV GPR <-> FP):
    // `sf 0 0 11110 ftype 1 rmode opcode 000000 Rn Rd` (when bit 21 == 1 and bits 15:10 == 0)
    if (word & 0x7f20_fc00) == 0x1e20_0000 {
        let rmode = (word >> 19) & 3;
        let opcode = (word >> 16) & 7;
        let f64 = if sf { F_64 } else { 0 };
        match (rmode, opcode) {
            (0, 0b010) => {
                // SCVTF Fd, Rn
                return Inst { word, op: Op::Scvtf, flags: f64, rd, rn, rm: 0, ra: 0, imm: 0, aux: fp_bits };
            }
            (0, 0b011) => {
                // UCVTF Fd, Rn
                return Inst { word, op: Op::Ucvtf, flags: f64, rd, rn, rm: 0, ra: 0, imm: 0, aux: fp_bits };
            }
            (0..=3, 0b000) | (0, 0b100) => {
                // FCVT{N,P,M,Z,A}S Rd, Fn  (round mode encoded in aux >> 8: 0=rne,1=rtz,2=rdn,3=rup,4=rna)
                let rm_code = match (rmode, opcode) {
                    (0, 0) => 0u32, // rne (FCVTNS)
                    (1, 0) => 3,    // rup (FCVTPS)
                    (2, 0) => 2,    // rdn (FCVTMS)
                    (3, 0) => 1,    // rtz (FCVTZS)
                    _ => 4,         // rna (FCVTAS)
                };
                return Inst {
                    word,
                    op: Op::Fcvts,
                    flags: f64,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: 0,
                    aux: fp_bits | (rm_code << 8),
                };
            }
            (0..=3, 0b001) | (0, 0b101) => {
                // FCVT{N,P,M,Z,A}U Rd, Fn
                let rm_code = match (rmode, opcode) {
                    (0, 1) => 0u32,
                    (1, 1) => 3,
                    (2, 1) => 2,
                    (3, 1) => 1,
                    _ => 4,
                };
                return Inst {
                    word,
                    op: Op::Fcvtu,
                    flags: f64,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: 0,
                    aux: fp_bits | (rm_code << 8),
                };
            }
            (0, 0b110) => {
                // FMOV Rd, Fn
                return Inst {
                    word,
                    op: Op::FmovFpToGpr,
                    flags: f64,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: 0,
                    aux: fp_bits,
                };
            }
            (0, 0b111) => {
                // FMOV Fd, Rn
                return Inst {
                    word,
                    op: Op::FmovGprToFp,
                    flags: f64,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: 0,
                    aux: fp_bits,
                };
            }
            (1, 0b110) if sf && ftype == 2 => {
                // FMOV Xd, Vn.D[1]
                return Inst {
                    word,
                    op: Op::FmovVecHiToGpr,
                    flags: F_64,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: 0,
                    aux: 64,
                };
            }
            (1, 0b111) if sf && ftype == 2 => {
                // FMOV Vd.D[1], Xn
                return Inst {
                    word,
                    op: Op::FmovGprToVecHi,
                    flags: F_64,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: 0,
                    aux: 64,
                };
            }
            _ => return base(word, Op::Unlifted(UnliftedKind::SimdFp)),
        }
    }

    // Conversion between FP and fixed-point (bit 21 == 0): SCVTF / UCVTF / FCVTZS / FCVTZU with scale
    if (word & 0x7f20_0000) == 0x1e00_0000 {
        let rmode = (word >> 19) & 3;
        let opcode = (word >> 16) & 7;
        let scale = 64 - ((word >> 10) & 0x3f);
        let f64 = if sf { F_64 } else { 0 };
        match (rmode, opcode) {
            (0, 0b010) => {
                return Inst {
                    word,
                    op: Op::Scvtf,
                    flags: f64,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: scale as i64,
                    aux: fp_bits,
                };
            }
            (0, 0b011) => {
                return Inst {
                    word,
                    op: Op::Ucvtf,
                    flags: f64,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: scale as i64,
                    aux: fp_bits,
                };
            }
            (3, 0b000) => {
                return Inst {
                    word,
                    op: Op::Fcvts,
                    flags: f64,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: scale as i64,
                    aux: fp_bits | (1 << 8),
                };
            }
            (3, 0b001) => {
                return Inst {
                    word,
                    op: Op::Fcvtu,
                    flags: f64,
                    rd,
                    rn,
                    rm: 0,
                    ra: 0,
                    imm: scale as i64,
                    aux: fp_bits | (1 << 8),
                };
            }
            _ => return base(word, Op::Unlifted(UnliftedKind::SimdFp)),
        }
    }

    if sf {
        return base(word, Op::Unlifted(UnliftedKind::SimdFp));
    }

    let low2 = (word >> 10) & 3;
    let f64 = if fp_bits == 64 { F_64 } else { 0 };

    // Data-processing (1 source): `00011110 ftype 1 opcode 10000 Rn Rd`
    if (word & 0xff20_7c00) == 0x1e20_4000 {
        let opcode = (word >> 15) & 0x3f;
        let (op, aux) = match opcode {
            0b000000 => (Op::FmovReg, fp_bits),
            0b000001 => (Op::Fabs, fp_bits),
            0b000010 => (Op::Fneg, fp_bits),
            0b000011 => (Op::Fsqrt, fp_bits),
            0b000100 => (Op::Fcvt, fp_bits | (32 << 8)), // to single
            0b000101 => (Op::Fcvt, fp_bits | (64 << 8)), // to double
            0b000111 => (Op::Fcvt, fp_bits | (16 << 8)), // to half
            0b001000 => (Op::Frint, fp_bits),            // FRINTN (rne)
            0b001001 => (Op::Frint, fp_bits | (3 << 8)), // FRINTP (rup)
            0b001010 => (Op::Frint, fp_bits | (2 << 8)), // FRINTM (rdn)
            0b001011 => (Op::Frint, fp_bits | (1 << 8)), // FRINTZ (rtz)
            0b001100 => (Op::Frint, fp_bits | (4 << 8)), // FRINTA (rna)
            0b001110 | 0b001111 => (Op::Frint, fp_bits), // FRINTX/FRINTI (P2: rne)
            _ => return base(word, Op::Unlifted(UnliftedKind::SimdFp)),
        };
        return Inst { word, op, flags: f64, rd, rn, rm: 0, ra: 0, imm: 0, aux };
    }

    // FP Compare: `00011110 ftype 1 Rm 00 1000 Rn opc 000`
    if (word & 0xff20_fc07) == 0x1e20_2000 {
        let opc = (word >> 3) & 3;
        let is_zero = (opc & 1) != 0;
        return Inst {
            word,
            op: if is_zero { Op::FcmpZero } else { Op::Fcmp },
            flags: f64 | F_SETFLAGS,
            rd: 0,
            rn,
            rm: if is_zero { 0 } else { rm },
            ra: 0,
            imm: 0,
            aux: fp_bits,
        };
    }

    // FP Immediate: `00011110 ftype 1 imm8 100 00000 Rd`
    if (word & 0xff20_1fe0) == 0x1e20_1000 {
        let imm8 = (word >> 13) & 0xff;
        let bits = decode_fp_imm(imm8, fp_bits == 64);
        return Inst {
            word,
            op: Op::FmovImm,
            flags: f64,
            rd,
            rn: 0,
            rm: 0,
            ra: 0,
            imm: bits as i64,
            aux: fp_bits,
        };
    }

    // FP Conditional Compare: `00011110 ftype 1 Rm cond 01 Rn op nzcv`
    if (word & 0xff20_0c00) == 0x1e20_0400 {
        let cond = (word >> 12) & 0xf;
        let nzcv = word & 0xf;
        return Inst {
            word,
            op: Op::Fccmp,
            flags: f64 | F_SETFLAGS,
            rd: 0,
            rn,
            rm,
            ra: 0,
            imm: 0,
            aux: cond | (nzcv << 8) | (fp_bits << 16),
        };
    }

    // FP Data-processing (2 source): `00011110 ftype 1 Rm opcode 10 Rn Rd`
    if (word & 0xff20_0c00) == 0x1e20_0800 {
        let opcode = (word >> 12) & 0xf;
        let op = match opcode {
            0b0000 => Op::Fmul,
            0b0001 => Op::Fdiv,
            0b0010 => Op::Fadd,
            0b0011 => Op::Fsub,
            0b0100 => Op::Fmax,
            0b0101 => Op::Fmin,
            0b0110 => Op::Fmaxnm,
            0b0111 => Op::Fminnm,
            0b1000 => Op::Fnmul,
            _ => return base(word, Op::Unlifted(UnliftedKind::SimdFp)),
        };
        return Inst { word, op, flags: f64, rd, rn, rm, ra: 0, imm: 0, aux: fp_bits };
    }

    // FP Conditional Select: `00011110 ftype 1 Rm cond 11 Rn Rd`
    if low2 == 3 && (word & 0xff20_0c00) == 0x1e20_0c00 {
        let cond = (word >> 12) & 0xf;
        return Inst {
            word,
            op: Op::Fcsel,
            flags: f64,
            rd,
            rn,
            rm,
            ra: 0,
            imm: 0,
            aux: cond | (fp_bits << 16),
        };
    }

    base(word, Op::Unlifted(UnliftedKind::SimdFp))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_core_instructions() {
        // nop: 0xd503201f
        assert_eq!(decode(0xd503_201f, 0x1000).op, Op::Nop);
        // ret: 0xd65f03c0
        let ret = decode(0xd65f_03c0, 0x1000);
        assert_eq!(ret.op, Op::Ret);
        assert_eq!(ret.rn, 30);
        assert_eq!(ret.flow(), FlowKind::Return);
        // stp x29, x30, [sp, #-16]! -> 0xa9bf7bfd
        let stp = decode(0xa9bf_7bfd, 0x1000);
        assert_eq!(stp.op, Op::Stp);
        assert_eq!((stp.rd, stp.ra, stp.rn, stp.imm), (29, 30, 31, -16));
        assert_eq!(stp.addr_mode(), AddrMode::PreIndex);
        // adrp x0, +0x1000 at 0x1004 -> 0x90000000 (disp=0 -> 0x1000)
        let adrp = decode(0x9000_0000, 0x1004);
        assert_eq!(adrp.op, Op::Adrp);
        assert_eq!(adrp.imm as u64, 0x1000);
        // add sp, sp, #0x20 -> 0x910083ff
        let add = decode(0x9100_83ff, 0x1000);
        assert_eq!(add.op, Op::AddImm);
        assert_eq!((add.rd, add.rn, add.imm), (31, 31, 0x20));
        assert!(add.rd_is_sp() && add.rn_is_sp());
        // pacibsp: 0xd503237f
        assert_eq!(decode(0xd503_237f, 0x1000).op, Op::PacLr);
        // retab: 0xd65f0fff
        let retab = decode(0xd65f_0fff, 0x1000);
        assert_eq!(retab.op, Op::Reta);
        assert_eq!(retab.flow(), FlowKind::Return);
    }

    #[test]
    fn bitmask_immediates() {
        // 64-bit all-ones except MSB? No: N=1, imms=0, immr=0 -> 1
        assert_eq!(decode_bitmask(true, 1, 0, 0), Some(1));
        // 64-bit 0xff: N=1, imms=7, immr=0
        assert_eq!(decode_bitmask(true, 1, 7, 0), Some(0xff));
        // 32-bit 0x55555555: N=0, imms=0b111100 (esize=2, s=0), immr=0 -> 0x55555555
        assert_eq!(decode_bitmask(false, 0, 0b111100, 0), Some(0x5555_5555));
        // 64-bit -16 (0xffff_ffff_ffff_fff0): N=1, imms=59, immr=60
        assert_eq!(decode_bitmask(true, 1, 59, 60), Some(!0xfu64));
    }

    #[test]
    fn fp_immediates() {
        // 0x70 = 1.0f / 1.0d
        assert_eq!(f32::from_bits(decode_fp_imm(0x70, false) as u32), 1.0f32);
        assert_eq!(f64::from_bits(decode_fp_imm(0x70, true)), 1.0f64);
        // 0x00 = 2.0f / 2.0d
        assert_eq!(f32::from_bits(decode_fp_imm(0x00, false) as u32), 2.0f32);
        assert_eq!(f64::from_bits(decode_fp_imm(0x00, true)), 2.0f64);
    }
}
