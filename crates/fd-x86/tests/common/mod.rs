//! Validity check V1: one machine instruction, executed by the CPU and by the IR interpreter on
//! the lifted instruction, from the same state. Shared by the test binaries of this crate.

#![allow(dead_code)]

pub mod sweep;

use fd_core::{BlockEnd, CallSite, EdgeKind, FuncGraph, FuncGraphBuilder, Va};
use fd_ir::{
    AbiDesc, Effect, EventKind, Function, HashOracle, Interp, IsaDesc, MemEffect, Op, Oracle, RegId, RegSet,
    RegState, Trace, TrapKind, Ty, UndefReason, Value,
};
use fd_testkit::generate::{Generator, Instance, Scenario};
use fd_testkit::iced_x86::{Code, FlowControl, Instruction, Mnemonic, OpKind};
use fd_testkit::state::{Loc, flag};
use fd_testkit::{CpuState, Fault, Layout, NativeRunner, Outcome, Signal, flags};
use fd_x86::regs::{self, gpr, xmm, ymm_hi};
use fd_x86::{CodeSlice, ISA, LiftOptions, LiftScratch, intrinsics, lift_with};

/// The System V convention with calls that clobber nothing, so that the registers after a lifted
/// `call` are the registers at the call and can be compared with the CPU's, and without premise
/// values (the CPU runs with any direction flag).
pub fn transparent_abi() -> AbiDesc {
    AbiDesc { call_clobbers: RegSet::EMPTY, entry_values: &[], ..fd_x86::SYSV }
}

const FLAG_REGS: [(RegId, u64); 7] = [
    (regs::CF, flag::CF),
    (regs::PF, flag::PF),
    (regs::AF, flag::AF),
    (regs::ZF, flag::ZF),
    (regs::SF, flag::SF),
    (regs::OF, flag::OF),
    (regs::DF, flag::DF),
];

fn fpr_value(st: &[u8; 10]) -> Value {
    let mut bytes = [0u8; 16];
    bytes[..10].copy_from_slice(st);
    Value::from_u128(Ty::bits_of(80), u128::from_le_bytes(bytes))
}

/// The IR register state that corresponds to a CPU state.
pub fn reg_state(state: &CpuState) -> RegState {
    let mut regs = RegState::zeroed(&ISA);
    for i in 0..16 {
        regs.set_u64(gpr(i), state.gpr[i as usize]);
        regs.set(xmm(i), Value::from_u128(Ty::I128, state.xmm[i as usize]));
        regs.set(ymm_hi(i), Value::from_u128(Ty::I128, state.ymm_hi[i as usize]));
    }
    for (reg, bit) in FLAG_REGS {
        regs.set(reg, Value::from_bool(state.flag(bit)));
    }
    regs.set_u64(regs::MXCSR, u64::from(state.mxcsr));
    regs.set_u64(regs::FS_BASE, state.fs_base);
    regs.set_u64(regs::GS_BASE, state.gs_base);
    let top = state.x87.top() as u32;
    for i in 0..8 {
        regs.set(regs::fpr(top + i), fpr_value(&state.x87.st[i as usize]));
    }
    regs.set_u64(regs::FPCW, u64::from(state.x87.fcw));
    regs.set_u64(regs::FPSW, u64::from(state.x87.fsw));
    regs.set_u64(regs::FPTW, u64::from(state.x87.ftw));
    regs
}

/// The CPU state that corresponds to IR register values; what the IR does not model exactly
/// (RIP, the x87 state) is taken from `template`.
pub fn cpu_state(values: &[Value], template: &CpuState) -> CpuState {
    let mut state = template.clone();
    let get = |reg: RegId| values[reg.index()];
    for i in 0..16 {
        state.gpr[i as usize] = get(gpr(i)).low_u64();
        state.xmm[i as usize] = get(xmm(i)).low_u128();
        state.ymm_hi[i as usize] = get(ymm_hi(i)).low_u128();
    }
    for (reg, bit) in FLAG_REGS {
        state.set_flag(bit, !get(reg).is_zero());
    }
    state.mxcsr = get(regs::MXCSR).low_u64() as u32;
    state.fs_base = get(regs::FS_BASE).low_u64();
    state.gs_base = get(regs::GS_BASE).low_u64();
    state
}

/// Answers intrinsics by executing the instruction they stand for on the CPU (with fixed
/// registers), and everything else like the hash oracle. So an intrinsic-lifted instruction is
/// checked for everything but the opaque function itself: which operands go in, where the result
/// goes, what else changes.
pub struct NativeOracle {
    hash: HashOracle,
    runner: NativeRunner,
    layout: Layout,
}

impl NativeOracle {
    fn new(layout: Layout) -> Self {
        let runner = NativeRunner::new().expect("oracle runner");
        NativeOracle { hash: HashOracle::new(0x0FAC1E), runner, layout }
    }

    /// Runs `bytes` with xmm0/xmm1 and rax/rbx/rcx set and returns the state afterwards.
    fn run(&mut self, bytes: &[u8], xmm: [u128; 2], gprs: [u64; 3]) -> CpuState {
        let mut state = CpuState { rip: self.layout.rip(), ..CpuState::default() };
        state.gpr[4] = self.layout.rsp();
        state.xmm[0] = xmm[0];
        state.xmm[1] = xmm[1];
        (state.gpr[0], state.gpr[3], state.gpr[1]) = (gprs[0], gprs[1], gprs[2]);
        let memory = self.layout.memory(bytes);
        match self.runner.run(&state, &memory).expect("oracle run") {
            Outcome::Stepped { state, .. } => state,
            other => panic!("intrinsic oracle: {bytes:02x?} did not complete: {other:?}"),
        }
    }
}

impl Oracle for NativeOracle {
    fn begin_effect(&mut self, effect: &Effect<'_>, memory: &mut fd_ir::Memory) {
        self.hash.begin_effect(effect, memory);
    }

    fn reg_after(&mut self, effect: &Effect<'_>, reg: RegId, ty: Ty) -> Value {
        self.hash.reg_after(effect, reg, ty)
    }

    fn intrinsic(&mut self, isa: &IsaDesc, id: u32, index: u64, args: &[Value], results: &mut [Value]) {
        use intrinsics as i;
        let arg = |k: usize| args[k].low_u128();
        let imm = |k: usize| args[k].low_u64() as u8;
        let vector = |this: &mut Self, bytes: &[u8], a: u128, b: u128| {
            Value::from_u128(Ty::I128, this.run(bytes, [a, b], [0; 3]).xmm[0])
        };
        results[0] = match id {
            // op xmm0, xmm1
            i::PSHUFB => vector(self, &[0x66, 0x0F, 0x38, 0x00, 0xC1], arg(0), arg(1)),
            i::AESENC => vector(self, &[0x66, 0x0F, 0x38, 0xDC, 0xC1], arg(0), arg(1)),
            i::AESENCLAST => vector(self, &[0x66, 0x0F, 0x38, 0xDD, 0xC1], arg(0), arg(1)),
            i::AESDEC => vector(self, &[0x66, 0x0F, 0x38, 0xDE, 0xC1], arg(0), arg(1)),
            i::AESDECLAST => vector(self, &[0x66, 0x0F, 0x38, 0xDF, 0xC1], arg(0), arg(1)),
            i::AESIMC => vector(self, &[0x66, 0x0F, 0x38, 0xDB, 0xC1], 0, arg(0)),
            i::AESKEYGENASSIST => vector(self, &[0x66, 0x0F, 0x3A, 0xDF, 0xC1, imm(1)], 0, arg(0)),
            i::PCLMULQDQ => vector(self, &[0x66, 0x0F, 0x3A, 0x44, 0xC1, imm(2)], arg(0), arg(1)),
            i::RCPPS => vector(self, &[0x0F, 0x53, 0xC1], 0, arg(0)),
            i::RSQRTPS => vector(self, &[0x0F, 0x52, 0xC1], 0, arg(0)),
            i::RCPSS | i::RSQRTSS => {
                let opcode = if id == i::RCPSS { 0x53 } else { 0x52 };
                let state = self.run(&[0xF3, 0x0F, opcode, 0xC1], [0, arg(0)], [0; 3]);
                Value::new(Ty::I32, state.xmm[0] as u64)
            }
            // crc32 eax/rax, cl/cx/ecx/rcx
            i::CRC32_8 | i::CRC32_16 | i::CRC32_32 | i::CRC32_64 => {
                let bytes: &[u8] = match id {
                    i::CRC32_8 => &[0xF2, 0x0F, 0x38, 0xF0, 0xC1],
                    i::CRC32_16 => &[0x66, 0xF2, 0x0F, 0x38, 0xF1, 0xC1],
                    i::CRC32_32 => &[0xF2, 0x0F, 0x38, 0xF1, 0xC1],
                    _ => &[0xF2, 0x48, 0x0F, 0x38, 0xF1, 0xC1],
                };
                let state = self.run(bytes, [0; 2], [args[0].low_u64(), 0, args[1].low_u64()]);
                Value::new(Ty::I32, state.gpr[0])
            }
            // pdep / pext rax, rbx, rcx
            i::PDEP | i::PEXT => {
                let prefix = if id == i::PDEP { 0xE3 } else { 0xE2 };
                let bytes = [0xC4, 0xE2, prefix, 0xF5, 0xC1];
                let state = self.run(&bytes, [0; 2], [0, args[0].low_u64(), args[1].low_u64()]);
                Value::new(Ty::I64, state.gpr[0])
            }
            _ => return self.hash.intrinsic(isa, id, index, args, results),
        };
    }

    fn undef(&mut self, va: Va, reason: UndefReason, ty: Ty) -> Value {
        // Unmodelled state (MXCSR's status flags) reads as what the scenarios install: zero.
        if reason == UndefReason::Other {
            return Value::zero(ty);
        }
        self.hash.undef(va, reason, ty)
    }
}

pub fn print_ir(func: &Function) -> String {
    let mut text = String::new();
    fd_ir::print(func, &mut text);
    text
}

/// How one instance fared.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lifted {
    Exact,
    Intrinsic,
    /// The instruction became an `Unknown` effect; only its bounds were checked.
    Unknown,
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Counts {
    pub instances: u64,
    pub runs: u64,
    /// Runs where the CPU completed the instruction and the model agreed.
    pub completed: u64,
    /// Runs where the CPU faulted and the model agreed.
    pub faults: u64,
    /// Runs not compared: a general-protection fault the IR does not model (alignment,
    /// non-canonical address), or an architecturally undefined result.
    pub skipped: u64,
}

impl Counts {
    pub fn add(&mut self, other: &Counts) {
        self.instances += other.instances;
        self.runs += other.runs;
        self.completed += other.completed;
        self.faults += other.faults;
        self.skipped += other.skipped;
    }
}

pub struct V1 {
    pub runner: NativeRunner,
    oracle: NativeOracle,
    pub generator: Generator,
    pub seed: u64,
    page: Vec<u8>,
    builder: FuncGraphBuilder,
    graph: FuncGraph,
    pub func: Function,
    pub scratch: LiftScratch,
    interp: Interp,
    trace: Trace,
    abi: AbiDesc,
    memory: fd_ir::Memory,
    pub options: LiftOptions<'static>,
}

impl V1 {
    pub fn new(runner: NativeRunner, seed: u64) -> Self {
        let layout = Layout::default();
        V1 {
            runner,
            oracle: NativeOracle::new(layout),
            generator: Generator::new(layout, seed),
            seed,
            page: vec![0xCC; layout.code_len as usize],
            builder: FuncGraphBuilder::new(),
            graph: FuncGraph::new(),
            func: Function::new(&ISA),
            scratch: LiftScratch::new(),
            interp: Interp::new(),
            trace: Trace::new(),
            abi: transparent_abi(),
            memory: fd_ir::Memory::new(seed),
            options: LiftOptions { all_flags: true, ..LiftOptions::default() },
        }
    }

    pub fn layout(&self) -> Layout {
        *self.generator.layout()
    }

    /// Describes the instruction at the layout's RIP as a function graph: one block for the
    /// instruction, and one-byte `int3` blocks wherever control can continue inside the code
    /// page, so that the end of the model's run tells where it went. `alternate` picks the
    /// second way of describing the same instruction where there are two.
    fn build_graph(&mut self, ins: &Instruction, alternate: bool) {
        let layout = self.layout();
        let (start, end) = (Va(ins.ip()), Va(ins.next_ip()));
        let inside = |t: u64| t >= layout.code && t < layout.code + layout.code_len;
        let reachable = |t: u64| inside(t) && !(t >= start.0 && t < end.0);
        let b = &mut self.builder;
        b.begin(start);
        let mut traps: Vec<u64> = Vec::new();
        let near = ins.op0_kind() == OpKind::NearBranch64;
        let target = ins.near_branch_target();
        let is_call =
            ins.mnemonic() == Mnemonic::Call && matches!(ins.code(), Code::Call_rel32_64 | Code::Call_rm64);
        if ins.flow_control() == FlowControl::ConditionalBranch && near {
            if reachable(target) && !alternate {
                let block = b.block(start, end, BlockEnd::CondJump);
                b.edge(block, EdgeKind::CondTaken, Va(target));
                b.edge(block, EdgeKind::CondNotTaken, end);
                traps.extend([target, end.0]);
            } else {
                let block = b.block(start, end, BlockEnd::CondTailCall { target: Va(target) });
                b.edge(block, EdgeKind::CondNotTaken, end);
                traps.push(end.0);
            }
        } else if matches!(ins.code(), Code::Jmp_rel8_64 | Code::Jmp_rel32_64) {
            if reachable(target) && !alternate {
                let block = b.block(start, end, BlockEnd::Jump);
                b.edge(block, EdgeKind::Jump, Va(target));
                traps.push(target);
            } else {
                b.block(start, end, BlockEnd::TailCall { target: Some(Va(target)) });
            }
        } else if ins.code() == Code::Jmp_rm64 {
            let kind = if alternate { BlockEnd::IndirectJump } else { BlockEnd::TailCall { target: None } };
            b.block(start, end, kind);
        } else if matches!(ins.code(), Code::Retnq | Code::Retnq_imm16) {
            b.block(start, end, BlockEnd::Return);
        } else if matches!(
            ins.mnemonic(),
            Mnemonic::Ud0 | Mnemonic::Ud1 | Mnemonic::Ud2 | Mnemonic::Int3 | Mnemonic::Int1 | Mnemonic::Hlt
        ) {
            b.block(start, end, BlockEnd::Trap);
        } else {
            let block = b.block(start, end, BlockEnd::Fallthrough);
            b.edge(block, EdgeKind::Fallthrough, end);
            traps.push(end.0);
            if is_call && !(near && target == end.0) {
                b.call(block, CallSite { va: start, target: near.then_some(Va(target)), noreturn: false });
            }
        }
        traps.sort_unstable();
        traps.dedup();
        for at in traps {
            b.block(Va(at), Va(at + 1), BlockEnd::Trap);
        }
        b.finish(&mut self.graph).expect("valid one-instruction graph");
    }

    /// Lifts `instance` (flags forced live) and verifies the IR.
    pub fn lift(&mut self, instance: &Instance, alternate: bool) -> Lifted {
        let layout = self.layout();
        self.page.fill(0xCC);
        let offset = (layout.rip() - layout.code) as usize;
        self.page[offset..offset + instance.bytes.len()].copy_from_slice(&instance.bytes);
        self.build_graph(&instance.instruction, alternate);
        let code = CodeSlice { base: Va(layout.code), bytes: &self.page };
        lift_with(&self.graph, &code, &self.abi, &self.options, &mut self.func, &mut self.scratch);
        if let Err(violations) = fd_ir::verify(&self.func) {
            let list: Vec<String> = violations.iter().map(|v| v.to_string()).collect();
            panic!(
                "{instance}\nthe lifted IR does not verify:\n{}\n{}",
                list.join("\n"),
                print_ir(&self.func)
            );
        }
        let mut lifted = Lifted::Exact;
        for block in self.func.blocks() {
            for inst in self.func.block_insts(block) {
                match self.func.op(inst) {
                    Op::Unknown => return Lifted::Unknown,
                    Op::Intrinsic => lifted = Lifted::Intrinsic,
                    _ => {}
                }
            }
        }
        lifted
    }

    /// Lifts the instructions `bytes` (placed at the layout's RIP and followed by `int3`) with the
    /// lifter's real flag liveness, through a linear-sweep graph. Returns the number of
    /// instructions.
    pub fn lift_sequence(&mut self, bytes: &[u8]) -> usize {
        let layout = self.layout();
        self.page.fill(0xCC);
        let offset = (layout.rip() - layout.code) as usize;
        self.page[offset..offset + bytes.len()].copy_from_slice(bytes);
        let end = offset + bytes.len() + 1;
        let mut sweep = sweep::Sweep::new();
        let count = sweep.build(layout.rip(), &self.page[offset..end], &mut self.graph).expect("a graph");
        let code = CodeSlice { base: Va(layout.code), bytes: &self.page };
        fd_x86::lift(&self.graph, &code, &self.abi, &mut self.func, &mut self.scratch);
        if let Err(violations) = fd_ir::verify(&self.func) {
            let list: Vec<String> = violations.iter().map(|v| v.to_string()).collect();
            panic!(
                "{bytes:02x?}: the lifted IR does not verify:\n{}\n{}",
                list.join("\n"),
                print_ir(&self.func)
            );
        }
        count
    }

    /// Runs the lifted function on `scenario` and expresses the result as the outcome the CPU
    /// should produce.
    pub fn run_model(&mut self, instance: &Instance, scenario: &Scenario) -> Result<Outcome, String> {
        let ins = &instance.instruction;
        let (start, end) = (ins.ip(), ins.next_ip());
        let regs = reg_state(&scenario.state);
        self.memory.reset(self.seed);
        self.memory.record_accesses(false);
        for region in scenario.mem.regions() {
            self.memory.write(region.addr, &region.data);
        }
        self.memory.record_accesses(true);
        self.interp.run(&self.func, &regs, &mut self.memory, &mut self.oracle, 100_000, &mut self.trace);

        let mut after = scenario.mem.clone();
        let mut state = cpu_state(self.interp.regs(), &scenario.state);
        // The first access outside the mapped regions (or a write to a read-only one) is where
        // the machine would have faulted.
        for access in self.memory.accesses() {
            for addr in access.addr..access.addr.saturating_add(u64::from(access.len)) {
                let ok = scenario.mem.region_at(addr).is_some_and(|r| !access.write || r.perm.writable());
                if !ok {
                    let fault = Fault { signal: Signal::Segv, code: 0, addr: Some(addr) };
                    return Ok(Outcome::Fault { fault, state: scenario.state.clone(), mem: Vec::new() });
                }
            }
        }
        let mut call_target = None;
        let mut end_kind = None;
        for event in &self.trace.events {
            match event.kind {
                EventKind::Store { addr, value } => {
                    let mut bytes = [0u8; 64];
                    let len = (value.bits() / 8) as usize;
                    value.write_le_bytes(&mut bytes[..len]);
                    assert!(after.write(addr, &bytes[..len]));
                }
                EventKind::Call { target, .. } => call_target = Some(target),
                EventKind::Intrinsic { .. } => {}
                ref other => end_kind = Some((event.va, *other)),
            }
        }
        let (va, kind) = end_kind.ok_or("the run did not end")?;
        let signal = match kind {
            // An `int3` block placed where control continues: the instruction completed.
            EventKind::Trap(TrapKind::Breakpoint) if va.0 != start => {
                state.rip = va.0;
                None
            }
            EventKind::TailCall { target, .. } | EventKind::IndirectJump { target, .. } => {
                state.rip = target;
                None
            }
            EventKind::Return { .. } => {
                // The IR does not read the return address (premise P4).
                state.rip = scenario.mem.read_u64(scenario.state.gpr[4]).ok_or("return address unmapped")?;
                None
            }
            EventKind::Trap(TrapKind::Breakpoint) => {
                state.rip = end;
                Some(Signal::Trap)
            }
            EventKind::Trap(TrapKind::InvalidOpcode) => Some(Signal::Ill),
            EventKind::Trap(TrapKind::DivideError) => Some(Signal::Fpe),
            EventKind::Trap(TrapKind::Halt | TrapKind::Other) => Some(Signal::Segv),
            other => return Err(format!("the run ended with {other:?}")),
        };
        if let Some(target) = call_target {
            // The IR models the transfer only: the CPU also pushes the return address.
            state.rip = target;
            state.gpr[4] = state.gpr[4].wrapping_sub(8);
            if !after.write(state.gpr[4], &end.to_le_bytes()) {
                let fault = Fault { signal: Signal::Segv, code: 0, addr: Some(state.gpr[4]) };
                return Ok(Outcome::Fault { fault, state: scenario.state.clone(), mem: Vec::new() });
            }
        }
        let mem = scenario.mem.changes_to(&after);
        Ok(match signal {
            None => Outcome::Stepped { state, mem },
            Some(signal) => Outcome::Fault { fault: Fault { signal, code: 0, addr: None }, state, mem },
        })
    }

    /// Checks `instance` on `variants` random states. `Err` describes the first mismatch.
    pub fn check(
        &mut self,
        instance: &Instance,
        variants: u32,
        counts: &mut Counts,
    ) -> Result<Lifted, String> {
        let alternate = instance.index % 2 == 1;
        let lifted = self.lift(instance, alternate);
        counts.instances += 1;
        let ins = instance.instruction;
        let repeated = ins.is_string_instruction() && (ins.has_rep_prefix() || ins.has_repne_prefix());
        for variant in 0..variants {
            let scenario = self.generator.scenario(instance, variant);
            let mut native = if repeated {
                self.runner
                    .run_until_rip_leaves(&scenario.state, &scenario.mem, 64)
                    .map(|(outcome, _)| outcome)
            } else {
                self.runner.run(&scenario.state, &scenario.mem)
            }
            .map_err(|e| format!("native runner: {e}"))?;
            counts.runs += 1;
            if lifted == Lifted::Unknown {
                let checked = self.check_bounds(&scenario, &native);
                checked.map_err(|what| self.context(instance, variant, what))?;
                continue;
            }
            if skip_undefined_result(&ins, &scenario.state) {
                counts.skipped += 1;
                continue;
            }
            let model = self.run_model(instance, &scenario);
            let mut model = model.map_err(|what| self.context(instance, variant, what))?;
            // MXCSR's sticky exception flags are not modelled.
            native.state_mut().mxcsr &= !0x3F;
            model.state_mut().mxcsr &= !0x3F;
            match (&native, &model) {
                // A general-protection fault: a misaligned vector operand or a non-canonical
                // address. The IR models neither.
                (Outcome::Fault { fault, .. }, _)
                    if fault.signal == Signal::Segv && fault.addr.is_none() && !model_traps(&model) =>
                {
                    if !gp_fault_is_expected(&ins) {
                        return Err(self.context(
                            instance,
                            variant,
                            format!("unexplained general-protection fault: {native:?}"),
                        ));
                    }
                    counts.skipped += 1;
                }
                // `enter` probes the final stack pointer for writability; the IR has no such
                // access.
                (Outcome::Fault { fault, .. }, Outcome::Stepped { .. })
                    if fault.signal == Signal::Segv && ins.mnemonic() == Mnemonic::Enter =>
                {
                    counts.skipped += 1;
                }
                // A page fault: the model found an access outside the mapped memory. It reports
                // the first bad byte in its own access order, the CPU the one it touched first.
                (Outcome::Fault { fault: n, .. }, Outcome::Fault { fault: m, .. })
                    if n.signal == Signal::Segv && n.addr.is_some() && m.addr.is_some() =>
                {
                    let (a, b) = (n.addr.unwrap_or(0), m.addr.unwrap_or(0));
                    if a.abs_diff(b) >= 64 {
                        return Err(self.context(
                            instance,
                            variant,
                            format!("page fault at {a:#x}, the model faults at {b:#x}"),
                        ));
                    }
                    counts.faults += 1;
                }
                _ => {
                    if let Some(bits) = loose_nan_lanes(ins.mnemonic()) {
                        canonical_nans(native.state_mut(), bits);
                        canonical_nans(model.state_mut(), bits);
                    }
                    let undefined = flags::undefined_after(&ins, &scenario.state);
                    if let Some(diff) = native.mismatch(&model, undefined) {
                        return Err(self.context(instance, variant, format!("CPU != model\n{diff}")));
                    }
                    if native.is_stepped() {
                        counts.completed += 1;
                    } else {
                        counts.faults += 1;
                    }
                }
            }
        }
        Ok(lifted)
    }

    fn context(&self, instance: &Instance, variant: u32, what: String) -> String {
        format!(
            "{instance}\n{:?} seed {:#x} index {} variant {variant}\n{what}\n{}",
            instance.code,
            self.seed,
            instance.index,
            print_ir(&self.func)
        )
    }

    /// For an instruction lifted as `Unknown`: whatever the CPU changed must be inside the
    /// effect's write set, and memory may only change when the effect says so.
    fn check_bounds(&mut self, scenario: &Scenario, native: &Outcome) -> Result<(), String> {
        let Outcome::Stepped { state, mem } = native else { return Ok(()) };
        let mut writes = RegSet::EMPTY;
        let mut may_store = false;
        for block in self.func.blocks() {
            for inst in self.func.block_insts(block) {
                let data = self.func.inst(inst);
                match data.op {
                    Op::Unknown => {
                        let site = self.func.site(data.site());
                        writes = writes.union(site.writes);
                        may_store |= site.mem == MemEffect::ReadWrite;
                    }
                    Op::SetReg => {
                        writes.insert(data.reg());
                    }
                    Op::Store => may_store = true,
                    _ => {}
                }
            }
        }
        let mut problems = Vec::new();
        for entry in scenario.state.diff(state).entries {
            let covered = match entry.loc {
                Loc::Gpr(i) => writes.contains(gpr(u32::from(i))),
                Loc::Xmm(i) => writes.contains(xmm(u32::from(i))),
                Loc::YmmHi(i) => writes.contains(ymm_hi(u32::from(i))),
                Loc::Flag(bit) => FLAG_REGS.iter().any(|&(reg, b)| b == bit && writes.contains(reg)),
                // Only the sticky exception flags may change behind the model's back.
                Loc::Mxcsr => (entry.left ^ entry.right) & !0x3F == 0 || writes.contains(regs::MXCSR),
                Loc::FsBase => writes.contains(regs::FS_BASE),
                Loc::GsBase => writes.contains(regs::GS_BASE),
                Loc::Fcw => writes.contains(regs::FPCW),
                Loc::Fsw => writes.contains(regs::FPSW),
                Loc::Ftw => writes.contains(regs::FPTW),
                // Compared below, by physical register.
                Loc::St(_) => true,
                Loc::Rip => true,
            };
            if !covered {
                problems.push(format!("{} changed but is not in the write set", entry.loc));
            }
        }
        // ST(i) is relative to the stack top; the roots are the physical registers.
        let physical = |s: &CpuState, k: usize| s.x87.st[k.wrapping_sub(s.x87.top()) & 7];
        for k in 0..8 {
            let (before, after) = (physical(&scenario.state, k), physical(state, k));
            if before != after && !writes.contains(regs::fpr(k as u32)) {
                problems.push(format!(
                    "fpr{k} changed ({before:02x?} -> {after:02x?}) but is not in the write set"
                ));
            }
        }
        if !mem.is_empty() && !may_store {
            problems.push("memory changed but the effect does not write memory".to_string());
        }
        if problems.is_empty() { Ok(()) } else { Err(problems.join("\n")) }
    }
}

fn model_traps(model: &Outcome) -> bool {
    matches!(model, Outcome::Fault { fault, .. } if fault.addr.is_none())
}

/// Whether a general-protection fault of `ins` is one of the two kinds the IR does not model:
/// a misaligned 16- or 32-byte operand, or a non-canonical address (any memory operand, any
/// branch or return).
fn gp_fault_is_expected(ins: &Instruction) -> bool {
    let has_memory = (0..ins.op_count()).any(|i| ins.op_kind(i) == OpKind::Memory);
    // `wrfsbase` / `wrgsbase` fault on a non-canonical base.
    let segment_base = matches!(ins.mnemonic(), Mnemonic::Wrfsbase | Mnemonic::Wrgsbase);
    has_memory || segment_base || ins.flow_control() != FlowControl::Next
}

/// The FMA forms that negate an operand are lifted with `fneg`, which flips the sign of a NaN
/// the CPU would propagate unchanged. The IR leaves the bits of a NaN result open, so for these
/// mnemonics a NaN lane equals any NaN lane. Returns the lane width.
pub fn loose_nan_lanes(mnemonic: Mnemonic) -> Option<u32> {
    let name = format!("{mnemonic:?}");
    let negating = ["Vfmsub", "Vfnmadd", "Vfnmsub", "Vfmaddsub"].iter().any(|p| name.starts_with(p));
    negating.then(|| if name.ends_with('s') { 32 } else { 64 })
}

/// Replaces every NaN lane of the vector registers by one fixed NaN.
fn canonical_nans(state: &mut CpuState, bits: u32) {
    let fix = |v: &mut u128| {
        for lane in 0..128 / bits {
            let shift = lane * bits;
            let (mask, quiet): (u128, u128) = if bits == 32 {
                (0xffff_ffff, 0x7fc0_0000)
            } else {
                (u128::from(u64::MAX), 0x7ff8_0000_0000_0000)
            };
            let x = *v >> shift & mask;
            let is_nan = if bits == 32 {
                f32::from_bits(x as u32).is_nan()
            } else {
                f64::from_bits(x as u64).is_nan()
            };
            if is_nan {
                *v = *v & !(mask << shift) | quiet << shift;
            }
        }
    };
    state.xmm.iter_mut().chain(state.ymm_hi.iter_mut()).for_each(fix);
}

/// Results the CPU leaves undefined and the flags API does not cover: a 16-bit `shld`/`shrd`
/// by more than 16, `bswap` of a 16-bit register, and 32-bit-addressed `rep*` string
/// instructions with `ecx == 0` (Intel clears the upper half of `rcx`, AMD leaves it unchanged).
pub fn skip_undefined_result(ins: &Instruction, before: &CpuState) -> bool {
    if (ins.has_rep_prefix() || ins.has_repne_prefix())
        && (before.gpr[1] as u32) == 0
        && (0..ins.op_count()).any(|op| matches!(ins.op_kind(op), OpKind::MemorySegESI | OpKind::MemoryESEDI))
    {
        return true;
    }
    match ins.mnemonic() {
        Mnemonic::Shld | Mnemonic::Shrd => {
            let wide = match ins.op0_kind() {
                OpKind::Register => ins.op0_register().size() != 2,
                _ => ins.memory_size().size() != 2,
            };
            let count = match ins.op2_kind() {
                OpKind::Immediate8 => u64::from(ins.immediate8()),
                _ => before.gpr[1],
            } & 31;
            !wide && count > 16
        }
        Mnemonic::Bswap => ins.op0_register().size() == 2,
        _ => false,
    }
}

/// A mnemonic's name as reports print it.
pub fn mnemonic_name(mnemonic: Mnemonic) -> String {
    format!("{mnemonic:?}").to_lowercase()
}
