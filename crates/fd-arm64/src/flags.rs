//! Backward NZCV flag liveness over a `FuncGraph`, and compare/branch/csel fusion marking.

use fd_core::{FgBlock, FuncGraph};

use crate::decode::{Cond, Inst, Op};

pub const F_N: u8 = 1 << 0;
pub const F_Z: u8 = 1 << 1;
pub const F_C: u8 = 1 << 2;
pub const F_V: u8 = 1 << 3;
pub const F_ALL: u8 = F_N | F_Z | F_C | F_V;

/// Per-instruction flag summary.
#[derive(Clone, Copy, Default, Debug)]
pub struct FlagInfo {
    pub read: u8,
    pub write: u8,
    pub fusible_writer: bool,
    pub fusible_reader: bool,
}

/// Per-block summary for the backward dataflow fixpoint.
#[derive(Clone, Copy, Default, Debug)]
pub struct BlockFlags {
    pub start: usize,
    pub len: usize,
    pub live_in: u8,
    pub live_out: u8,
    pub rgen: u8,
    pub kill: u8,
}

#[inline]
pub const fn cond_flags(cond: Cond) -> u8 {
    match cond {
        Cond::Eq | Cond::Ne => F_Z,
        Cond::Cs | Cond::Cc => F_C,
        Cond::Mi | Cond::Pl => F_N,
        Cond::Vs | Cond::Vc => F_V,
        Cond::Hi | Cond::Ls => F_C | F_Z,
        Cond::Ge | Cond::Lt => F_N | F_V,
        Cond::Gt | Cond::Le => F_Z | F_N | F_V,
        Cond::Al | Cond::Nv => 0,
    }
}

/// Returns the NZCV read/write summary for one decoded AArch64 instruction.
pub fn flag_info(ins: Inst) -> FlagInfo {
    match ins.op {
        Op::BCond | Op::Csel | Op::Csinc | Op::Csinv | Op::Csneg | Op::Fcsel => {
            let r = cond_flags(ins.cond());
            FlagInfo { read: r, write: 0, fusible_writer: false, fusible_reader: r != 0 }
        }
        Op::CcmpReg | Op::CcmpImm | Op::CcmnReg | Op::CcmnImm | Op::Fccmp => {
            let r = cond_flags(ins.cond());
            FlagInfo { read: r, write: F_ALL, fusible_writer: false, fusible_reader: r != 0 }
        }
        Op::Adc | Op::Sbc => FlagInfo {
            read: F_C,
            write: if ins.sets_flags() { F_ALL } else { 0 },
            fusible_writer: false,
            fusible_reader: false,
        },
        Op::AddImm
        | Op::SubImm
        | Op::AddShift
        | Op::SubShift
        | Op::AddExt
        | Op::SubExt
        | Op::AndImm
        | Op::AndShift
        | Op::BicShift
            if ins.sets_flags() =>
        {
            FlagInfo { read: 0, write: F_ALL, fusible_writer: true, fusible_reader: false }
        }
        Op::Fcmp | Op::FcmpZero => {
            FlagInfo { read: 0, write: F_ALL, fusible_writer: true, fusible_reader: false }
        }
        Op::Bl | Op::Blr | Op::Blra => {
            FlagInfo { read: 0, write: F_ALL, fusible_writer: false, fusible_reader: false }
        }
        Op::Mrs => {
            let reads_nzcv = ins.aux == 0x5a10;
            FlagInfo {
                read: if reads_nzcv { F_ALL } else { 0 },
                write: 0,
                fusible_writer: false,
                fusible_reader: false,
            }
        }
        Op::Msr => {
            let writes_nzcv = ins.aux == 0x5a10;
            FlagInfo {
                read: 0,
                write: if writes_nzcv { F_ALL } else { 0 },
                fusible_writer: false,
                fusible_reader: false,
            }
        }
        Op::Svc | Op::Unlifted(_) => {
            FlagInfo { read: F_ALL, write: F_ALL, fusible_writer: false, fusible_reader: false }
        }
        _ => FlagInfo::default(),
    }
}

/// Computes `live[i]` (NZCV bits live *after* instruction `i`) for every decoded instruction.
pub fn compute_liveness(
    graph: &FuncGraph,
    infos: &mut [FlagInfo],
    blocks: &mut [BlockFlags],
    live: &mut Vec<u8>,
    all_flags: bool,
) {
    live.clear();
    live.resize(infos.len(), if all_flags { F_ALL } else { 0 });
    if all_flags {
        return;
    }

    for bf in blocks.iter_mut() {
        let mut active_fusible = false;
        let mut rgen = 0u8;
        let mut kill = 0u8;
        for info in &mut infos[bf.start..bf.start + bf.len] {
            if info.fusible_reader && active_fusible {
                info.read = 0;
            }
            rgen |= info.read & !kill;
            kill |= info.write;
            if info.write != 0 {
                active_fusible = info.fusible_writer;
            }
        }
        bf.rgen = rgen;
        bf.kill = kill;
        bf.live_in = rgen;
        bf.live_out = 0;
    }

    let mut changed = true;
    while changed {
        changed = false;
        for b in (0..blocks.len()).rev() {
            let mut out = 0u8;
            for edge in graph.succs(FgBlock::from_u32(b as u32)) {
                let succ = edge.target.index();
                if let Some(sb) = blocks.get(succ) {
                    out |= sb.live_in;
                }
            }
            let new_in = blocks[b].rgen | (out & !blocks[b].kill);
            if out != blocks[b].live_out || new_in != blocks[b].live_in {
                blocks[b].live_out = out;
                blocks[b].live_in = new_in;
                changed = true;
            }
        }
    }

    for bf in blocks.iter() {
        let mut cur = bf.live_out;
        for i in (bf.start..bf.start + bf.len).rev() {
            live[i] = cur;
            let info = infos[i];
            cur = (cur & !info.write) | info.read;
        }
    }
}
