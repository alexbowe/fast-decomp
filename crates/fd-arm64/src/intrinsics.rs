//! Named opaque intrinsics for AArch64 instructions whose semantics are barriers, crypto,
//! bit-manipulation helpers, or system queries.

use fd_ir::{IntrinsicDesc, Ty};

pub const DMB: u32 = 0;
pub const DSB: u32 = 1;
pub const ISB: u32 = 2;
pub const CLREX: u32 = 3;
pub const YIELD: u32 = 4;
pub const RBIT32: u32 = 5;
pub const RBIT64: u32 = 6;
pub const CLS32: u32 = 7;
pub const CLS64: u32 = 8;
pub const CRC32B: u32 = 9;
pub const CRC32H: u32 = 10;
pub const CRC32W: u32 = 11;
pub const CRC32X: u32 = 12;
pub const CRC32CB: u32 = 13;
pub const CRC32CH: u32 = 14;
pub const CRC32CW: u32 = 15;
pub const CRC32CX: u32 = 16;
pub const AESE: u32 = 17;
pub const AESD: u32 = 18;
pub const AESMC: u32 = 19;
pub const AESIMC: u32 = 20;
pub const PMULL: u32 = 21;
pub const TBL128: u32 = 22;
pub const MRS_CNTVCT: u32 = 23;
pub const PAC_SIGN: u32 = 24;
pub const PAC_AUTH: u32 = 25;
pub const PAC_STRIP: u32 = 26;

pub static INTRINSICS: &[IntrinsicDesc] = &[
    IntrinsicDesc { name: "dmb", params: &[], results: &[], pure: false },
    IntrinsicDesc { name: "dsb", params: &[], results: &[], pure: false },
    IntrinsicDesc { name: "isb", params: &[], results: &[], pure: false },
    IntrinsicDesc { name: "clrex", params: &[], results: &[], pure: false },
    IntrinsicDesc { name: "yield", params: &[], results: &[], pure: false },
    IntrinsicDesc { name: "rbit32", params: &[Ty::I32], results: &[Ty::I32], pure: true },
    IntrinsicDesc { name: "rbit64", params: &[Ty::I64], results: &[Ty::I64], pure: true },
    IntrinsicDesc { name: "cls32", params: &[Ty::I32], results: &[Ty::I32], pure: true },
    IntrinsicDesc { name: "cls64", params: &[Ty::I64], results: &[Ty::I64], pure: true },
    IntrinsicDesc { name: "crc32b", params: &[Ty::I32, Ty::I8], results: &[Ty::I32], pure: true },
    IntrinsicDesc { name: "crc32h", params: &[Ty::I32, Ty::I16], results: &[Ty::I32], pure: true },
    IntrinsicDesc { name: "crc32w", params: &[Ty::I32, Ty::I32], results: &[Ty::I32], pure: true },
    IntrinsicDesc { name: "crc32x", params: &[Ty::I32, Ty::I64], results: &[Ty::I32], pure: true },
    IntrinsicDesc { name: "crc32cb", params: &[Ty::I32, Ty::I8], results: &[Ty::I32], pure: true },
    IntrinsicDesc { name: "crc32ch", params: &[Ty::I32, Ty::I16], results: &[Ty::I32], pure: true },
    IntrinsicDesc { name: "crc32cw", params: &[Ty::I32, Ty::I32], results: &[Ty::I32], pure: true },
    IntrinsicDesc { name: "crc32cx", params: &[Ty::I32, Ty::I64], results: &[Ty::I32], pure: true },
    IntrinsicDesc { name: "aese", params: &[Ty::I128, Ty::I128], results: &[Ty::I128], pure: true },
    IntrinsicDesc { name: "aesd", params: &[Ty::I128, Ty::I128], results: &[Ty::I128], pure: true },
    IntrinsicDesc { name: "aesmc", params: &[Ty::I128], results: &[Ty::I128], pure: true },
    IntrinsicDesc { name: "aesimc", params: &[Ty::I128], results: &[Ty::I128], pure: true },
    IntrinsicDesc { name: "pmull", params: &[Ty::I64, Ty::I64], results: &[Ty::I128], pure: true },
    IntrinsicDesc { name: "tbl128", params: &[Ty::I128, Ty::I128], results: &[Ty::I128], pure: true },
    IntrinsicDesc { name: "cntvct", params: &[], results: &[Ty::I64], pure: false },
    IntrinsicDesc { name: "pac_sign", params: &[Ty::I64, Ty::I64], results: &[Ty::I64], pure: true },
    IntrinsicDesc { name: "pac_auth", params: &[Ty::I64, Ty::I64], results: &[Ty::I64], pure: true },
    IntrinsicDesc { name: "pac_strip", params: &[Ty::I64], results: &[Ty::I64], pure: true },
];
