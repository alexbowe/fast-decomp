//! The generator and the executor checked against each other, without any lifter: every
//! instance decodes back to the code it was generated for, its scenario satisfies its
//! constraints, the CPU executes it without the harness failing, memory operands stay inside the
//! data region, and the flags move only as iced-x86 says they may.

use std::collections::BTreeMap;

use fd_testkit::flags::{effects, undefined_after};
use fd_testkit::generate::{Exclusion, GenError, Generator, Instance, classify, excluded_codes, host_codes};
use fd_testkit::generate::{codes_of, host_codes_by_mnemonic, refusal};
use fd_testkit::iced_x86::{Code, CpuidFeature, Instruction, Mnemonic, OpKind, Register};
use fd_testkit::state::{flag, gpr};
use fd_testkit::{CpuState, Layout, NativeRunner, Outcome, Signal, skip_without_native, x86};

const SEED: u64 = 0xFD_2026;

/// Per-(mnemonic, flag) observations of a flag that was architecturally undefined.
#[derive(Default, Clone, Copy)]
struct Observed {
    runs: u64,
    ones: u64,
    changed: u64,
}

#[derive(Default)]
struct Stats {
    codes: u64,
    instances: u64,
    runs: u64,
    stepped: u64,
    faults: BTreeMap<String, u64>,
    undefined: BTreeMap<(String, &'static str), Observed>,
    /// For multi-bit rotates and shifts (OF undefined): how often OF equals the one-bit formula
    /// applied to the result, per mnemonic: (matches, total).
    of_formula: BTreeMap<String, (u64, u64)>,
    /// `rcl` / `rcr` on 8- and 16-bit operands whose masked count is a non-zero multiple of 9 or
    /// 17 (a full cycle: nothing rotates): (runs in which a flag changed, runs).
    full_cycle_rotates: (u64, u64),
    /// A hash of every outcome, to compare whole sweeps.
    digest: u64,
}

fn mix(digest: &mut u64, value: u64) {
    *digest = (*digest ^ value).wrapping_mul(0x0000_0100_0000_01B3).rotate_left(23);
}

fn digest_outcome(digest: &mut u64, outcome: &Outcome) {
    let state = outcome.state();
    mix(digest, outcome.fault().map_or(0, |f| f.code as u64 ^ f.addr.unwrap_or(1) << 8));
    for v in state.gpr {
        mix(digest, v);
    }
    mix(digest, state.rip ^ state.rflags << 48);
    for v in state.xmm.iter().chain(&state.ymm_hi) {
        mix(digest, *v as u64 ^ (*v >> 64) as u64);
    }
    mix(digest, u64::from(state.mxcsr) ^ u64::from(state.x87.fsw) << 32);
    for st in &state.x87.st {
        mix(
            digest,
            u64::from_le_bytes([st[0], st[1], st[2], st[3], st[4], st[5], st[6], st[7]]) ^ u64::from(st[9]),
        );
    }
    for c in outcome.mem() {
        mix(digest, c.addr ^ u64::from(c.new) << 56);
    }
}

fn is_shift_family(m: Mnemonic) -> bool {
    use Mnemonic as M;
    matches!(m, M::Shl | M::Sal | M::Shr | M::Sar | M::Rol | M::Ror | M::Rcl | M::Rcr | M::Shld | M::Shrd)
}

/// The count of a shift or rotate, masked the way the processor masks it.
fn masked_count(ins: &Instruction, before: &CpuState) -> u64 {
    let last = ins.op_count() - 1;
    let count = match ins.op_kind(last) {
        OpKind::Immediate8 => u64::from(ins.immediate8()),
        _ => before.gpr[gpr::RCX] & 0xFF,
    };
    let wide = match ins.op0_kind() {
        OpKind::Register => ins.op0_register().size() == 8,
        _ => ins.memory_size().size() == 8,
    };
    count & if wide { 0x3F } else { 0x1F }
}

/// OF as the one-bit form of a rotate or shift would set it, from the result in `end`. Only for
/// register destinations.
fn one_bit_of(ins: &Instruction, end: &CpuState) -> Option<bool> {
    let dest = if ins.op0_kind() == OpKind::Register { ins.op0_register() } else { return None };
    let result = x86::gpr_value(end, dest)?;
    let bits = dest.size() as u32 * 8;
    let msb = (result >> (bits - 1)) & 1;
    let next = (result >> (bits - 2)) & 1;
    let cf = u64::from(end.flag(flag::CF));
    Some(match ins.mnemonic() {
        Mnemonic::Rol | Mnemonic::Rcl | Mnemonic::Shl | Mnemonic::Sal => msb ^ cf != 0,
        Mnemonic::Ror | Mnemonic::Rcr => msb ^ next != 0,
        _ => return None,
    })
}

fn allowed_fault(instance: &Instance, signal: Signal, has_addr: bool) -> bool {
    let m = instance.instruction.mnemonic();
    match signal {
        // The only instructions that are invalid on purpose.
        Signal::Ill => matches!(m, Mnemonic::Ud0 | Mnemonic::Ud1 | Mnemonic::Ud2),
        Signal::Trap => m == Mnemonic::Int3,
        // Divide errors and nothing else: scenarios keep floating-point exceptions masked.
        Signal::Fpe => matches!(m, Mnemonic::Div | Mnemonic::Idiv),
        // A page fault means a memory operand left the regions. `enter` is the one accepted
        // case: it probes the new stack pointer, which a large frame puts below the stack.
        Signal::Segv if has_addr => m == Mnemonic::Enter,
        // General protection: misaligned SSE operands, non-canonical branch targets or segment
        // bases, reserved MXCSR bits.
        Signal::Segv => true,
        _ => false,
    }
}

/// Runs `variants` scenarios of instances `0..form_count * rounds` of every host code and checks
/// each one.
fn sweep(
    generator: &Generator,
    runner: &mut NativeRunner,
    rounds: u32,
    variants: u32,
    codes: &[Code],
) -> Stats {
    let mut stats = Stats::default();
    for &code in codes {
        stats.codes += 1;
        for index in 0..generator.form_count(code) * rounds {
            let instance =
                generator.instance(code, index).unwrap_or_else(|e| panic!("{code:?} #{index}: {e}"));
            let ins = &instance.instruction;
            let decoded = x86::decode(&instance.bytes, generator.layout().rip());
            assert_eq!(decoded.code(), code, "{instance}");
            assert_eq!(decoded.len(), instance.bytes.len(), "{instance}");
            assert_eq!(decoded, *ins, "{instance}");
            assert_eq!(refusal(code), None);
            stats.instances += 1;
            let flags = effects(ins);
            let mnemonic = format!("{:?}", ins.mnemonic());
            for variant in 0..variants {
                let scenario = generator.scenario(&instance, variant);
                for c in &instance.constraints {
                    assert!(c.holds(&scenario.state), "{instance}: {c} does not hold");
                }
                let outcome = runner
                    .run(&scenario.state, &scenario.mem)
                    .unwrap_or_else(|e| panic!("harness failure on {instance} (variant {variant}): {e}"));
                stats.runs += 1;
                digest_outcome(&mut stats.digest, &outcome);
                let end = match &outcome {
                    Outcome::Stepped { state, .. } => state,
                    Outcome::Fault { fault, .. } => {
                        assert!(
                            allowed_fault(&instance, fault.signal, fault.addr.is_some()),
                            "unexpected {fault:?} from {instance} (variant {variant})"
                        );
                        *stats.faults.entry(format!("{:?}", fault.signal)).or_default() += 1;
                        continue;
                    }
                    Outcome::StepLimit { .. } => panic!("a single step cannot hit the step limit"),
                };
                stats.stepped += 1;
                let (before, after) = (scenario.state.rflags, end.rflags);
                let what = || format!("{instance} (variant {variant}): flags {before:#x} -> {after:#x}");
                let undefined = undefined_after(ins, &scenario.state);
                assert_eq!(
                    (before ^ after) & flag::ALL & !(flags.modified() | undefined),
                    0,
                    "flag outside the modified set: {}",
                    what()
                );
                assert_eq!(after & flags.cleared, 0, "cleared flag is set: {}", what());
                assert_eq!(!after & flags.set, 0, "set flag is clear: {}", what());
                if is_shift_family(ins.mnemonic()) {
                    let count = masked_count(ins, &scenario.state);
                    let bits = match ins.op0_kind() {
                        OpKind::Register => ins.op0_register().size() as u64 * 8,
                        _ => ins.memory_size().size() as u64 * 8,
                    };
                    let through_carry = matches!(ins.mnemonic(), Mnemonic::Rcl | Mnemonic::Rcr);
                    if through_carry && bits <= 16 && count != 0 && count.is_multiple_of(bits + 1) {
                        stats.full_cycle_rotates.0 += u64::from(before != after);
                        stats.full_cycle_rotates.1 += 1;
                    }
                    if count == 0 {
                        assert_eq!(before, after, "a zero count must leave the flags alone: {}", what());
                        assert_eq!(undefined, 0);
                    } else if (undefined == flag::OF || (count > 1 && undefined == flag::OF | flag::AF))
                        && let Some(expected) = one_bit_of(ins, end)
                    {
                        let entry = stats.of_formula.entry(mnemonic.clone()).or_default();
                        entry.0 += u64::from(expected == end.flag(flag::OF));
                        entry.1 += 1;
                    }
                }
                for (bit, name) in flag::NAMES {
                    if undefined & bit != 0 {
                        let o = stats.undefined.entry((mnemonic.clone(), name)).or_default();
                        o.runs += 1;
                        o.ones += u64::from(after & bit != 0);
                        o.changed += u64::from((before ^ after) & bit != 0);
                    }
                }
            }
        }
    }
    stats
}

#[test]
fn every_host_code_generates_decodes_and_executes() {
    let mut runner = skip_without_native!();
    let generator = Generator::new(Layout::default(), SEED);
    let codes = host_codes();
    let start = std::time::Instant::now();
    let stats = sweep(&generator, &mut runner, 2, 2, codes);
    println!(
        "{} codes, {} instances, {} runs in {:.1?}: {} completed, faults {:?}",
        stats.codes,
        stats.instances,
        stats.runs,
        start.elapsed(),
        stats.stepped,
        stats.faults
    );
    assert_eq!(runner.spawn_count(), 1, "the child must survive the whole sweep");
    // Faults are the exception: scenarios are built so that instructions normally complete.
    assert!(stats.stepped * 100 >= stats.runs * 95, "{} of {} runs completed", stats.stepped, stats.runs);
    if fd_testkit::cpu::host_has(CpuidFeature::AVX2) {
        assert!(stats.codes >= 1800, "only {} codes on an AVX2 host", stats.codes);
    } else {
        assert!(stats.codes >= 900, "only {} codes", stats.codes);
    }
}

#[test]
fn host_code_tables_are_consistent() {
    if !cfg!(target_arch = "x86_64") {
        eprintln!("skipped: host is not x86-64");
        return;
    }
    let codes = host_codes();
    let grouped = host_codes_by_mnemonic();
    assert_eq!(grouped.iter().map(|(_, c)| c.len()).sum::<usize>(), codes.len());
    for (mnemonic, group) in grouped {
        assert!(!group.is_empty());
        assert!(group.iter().all(|c| c.mnemonic() == *mnemonic));
    }
    assert!(grouped.windows(2).all(|w| (w[0].0 as u32) < (w[1].0 as u32)), "mnemonics are sorted and unique");
    for &code in codes {
        assert_eq!(classify(code), Ok(()), "{code:?}");
    }
    assert_eq!(codes.len() + excluded_codes().len(), Code::values().len());
    let adds = codes_of(Mnemonic::Add);
    assert!(adds.contains(&Code::Add_rm8_r8) && adds.contains(&Code::Add_RAX_imm32), "{adds:?}");
    assert!(codes_of(Mnemonic::Syscall).is_empty());
    // Every static exclusion is confirmed by the generator, and nothing is excluded merely
    // because no draw happened to encode.
    let generator = Generator::new(Layout::default(), 1);
    for (code, why) in excluded_codes() {
        assert_eq!(classify(*code), Err(*why), "{code:?} is only excluded dynamically");
        assert_eq!(generator.instance(*code, 0), Err(GenError::Excluded(*why)));
    }
    // The dangerous classes are refused whatever the host supports.
    for code in
        [Code::Syscall, Code::Sysenter, Code::Int_imm8, Code::Hlt, Code::In_AL_DX, Code::Wrmsr, Code::Vmcall]
    {
        assert!(matches!(classify(code), Err(Exclusion::Refused(_))), "{code:?}");
        assert!(!codes.contains(&code));
    }
    // What every x86-64 host has.
    for code in [
        Code::Add_rm64_r64,
        Code::Movzx_r32_rm8,
        Code::Push_r64,
        Code::Call_rel32_64,
        Code::Jne_rel8_64,
        Code::Movsb_m8_m8,
        Code::Cmpxchg_rm32_r32,
        Code::Addsd_xmm_xmmm64,
        Code::Cvttsd2si_r64_xmmm64,
        Code::Pshufd_xmm_xmmm128_imm8,
        Code::Movaps_xmm_xmmm128,
        Code::Endbr64,
    ] {
        assert!(codes.contains(&code), "{code:?}");
    }
}

#[test]
fn generation_is_a_pure_function_of_the_seed() {
    if !cfg!(target_arch = "x86_64") {
        eprintln!("skipped: host is not x86-64");
        return;
    }
    let a = Generator::new(Layout::default(), SEED);
    let b = Generator::new(Layout::default(), SEED);
    let other = Generator::new(Layout::default(), SEED + 1);
    let mut differing = 0;
    for &code in host_codes().iter().step_by(7) {
        for index in [0, 1, 5, 17] {
            let ia = a.instance(code, index).unwrap();
            assert_eq!(ia, b.instance(code, index).unwrap());
            assert_eq!(a.scenario(&ia, 3), b.scenario(&ia, 3));
            assert_ne!(a.scenario(&ia, 3).state, a.scenario(&ia, 4).state);
            differing += u32::from(other.instance(code, index).unwrap().bytes != ia.bytes);
        }
    }
    assert!(differing > 100, "another seed should give other operands ({differing} differ)");
    // Instances do not depend on the order in which they are requested.
    let later = a.instance(Code::Add_rm64_r64, 9).unwrap();
    assert_eq!(a.instances(Code::Add_rm64_r64, 12).unwrap()[9], later);
}

#[test]
fn forms_cover_registers_and_addressing_modes() {
    if !cfg!(target_arch = "x86_64") {
        eprintln!("skipped: host is not x86-64");
        return;
    }
    let generator = Generator::new(Layout::default(), SEED);
    let code = Code::Add_rm32_r32;
    let count = generator.form_count(code);
    assert_eq!(count, 18);
    let instances = generator.instances(code, count * 40).unwrap();
    let ins: Vec<&Instruction> = instances.iter().map(|i| &i.instruction).collect();
    let memory: Vec<&&Instruction> = ins.iter().filter(|i| i.op0_kind() == OpKind::Memory).collect();
    assert_eq!(memory.len() * 2, ins.len(), "register and memory forms alternate");
    let has = |pred: &dyn Fn(&Instruction) -> bool| memory.iter().any(|i| pred(i));
    assert!(has(&|i| i.memory_base() == Register::RIP));
    assert!(has(&|i| i.memory_base() == Register::None && i.memory_index() == Register::None));
    assert!(has(&|i| i.memory_base() == Register::None && i.memory_index() != Register::None));
    assert!(has(&|i| i.memory_index() != Register::None && i.memory_index() == i.memory_base()));
    assert!(has(&|i| i.memory_displ_size() == 1));
    assert!(has(&|i| i.memory_base().is_gpr32()), "32-bit addressing");
    assert!(has(&|i| i.segment_prefix() == Register::FS) && has(&|i| i.segment_prefix() == Register::GS));
    assert!(has(&|i| i.has_lock_prefix()));
    for special in [Register::RSP, Register::RBP, Register::R12, Register::R13] {
        assert!(has(&|i| i.memory_base() == special), "{special:?} as base");
    }
    for scale in [1, 2, 4, 8] {
        assert!(has(&|i| i.memory_index() != Register::None && i.memory_index_scale() == scale));
    }
    for n in 0..16u32 {
        assert!(ins.iter().any(|i| i.op1_register() == Register::EAX + n), "source register {n}");
    }
    // Byte forms reach the high-byte registers and the REX-only low bytes.
    let bytes = generator.instances(Code::Mov_rm8_r8, 400).unwrap();
    for r in [Register::AH, Register::BH, Register::SPL, Register::DIL, Register::R15L] {
        assert!(bytes.iter().any(|i| i.instruction.op1_register() == r), "{r:?}");
    }
    // Immediates hit their edge values.
    let imms: Vec<u32> = generator
        .instances(Code::Add_rm32_imm32, 600)
        .unwrap()
        .iter()
        .map(|i| i.instruction.immediate32())
        .collect();
    for edge in [0, 1, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFF] {
        assert!(imms.contains(&edge), "{edge:#x}");
    }
    // String instructions come bare, with rep and with repne.
    let strings = generator.instances(Code::Cmpsb_m8_m8, 30).unwrap();
    assert!(strings.iter().any(|i| i.instruction.has_rep_prefix()));
    assert!(strings.iter().any(|i| i.instruction.has_repne_prefix()));
    assert!(strings.iter().any(|i| !i.instruction.has_rep_prefix() && !i.instruction.has_repne_prefix()));
}

#[test]
fn native_results_do_not_depend_on_history() {
    let mut runner = skip_without_native!();
    let generator = Generator::new(Layout::default(), SEED);
    let codes: Vec<Code> = host_codes().iter().copied().step_by(5).collect();
    let first = sweep(&generator, &mut runner, 1, 2, &codes).digest;
    let second = sweep(&generator, &mut runner, 1, 2, &codes).digest;
    assert_eq!(first, second, "same child, same inputs");
    runner.respawn();
    assert_eq!(sweep(&generator, &mut runner, 1, 2, &codes).digest, first, "after a re-fork");
    assert_eq!(runner.spawn_count(), 2);
    // In another order (and so with other state left behind by the previous instruction).
    let reversed: Vec<Code> = codes.iter().rev().copied().collect();
    let mut per_code = |list: &[Code]| -> BTreeMap<u32, u64> {
        list.iter().map(|&c| (c as u32, sweep(&generator, &mut runner, 1, 2, &[c]).digest)).collect()
    };
    assert!(per_code(&codes) == per_code(&reversed), "results depend on execution order");
}

/// The long version of the sweep. `FD_SWEEP_VARIANTS` (default 40) scenarios per instance:
/// `cargo test -p fd-testkit --test generator -- --ignored deep_sweep --nocapture`
#[test]
#[ignore = "long: about two million native executions"]
fn deep_sweep() {
    let mut runner = skip_without_native!();
    let variants = std::env::var("FD_SWEEP_VARIANTS").ok().and_then(|v| v.parse().ok()).unwrap_or(40);
    let generator = Generator::new(Layout::default(), SEED ^ 0xDEE9);
    let start = std::time::Instant::now();
    let stats = sweep(&generator, &mut runner, 3, variants, host_codes());
    let elapsed = start.elapsed();
    println!(
        "{} codes, {} instances, {} runs in {:.1?} ({:.0} runs/s including generation): {} completed, faults {:?}",
        stats.codes,
        stats.instances,
        stats.runs,
        elapsed,
        stats.runs as f64 / elapsed.as_secs_f64(),
        stats.stepped,
        stats.faults
    );
    assert_eq!(runner.spawn_count(), 1);
}

/// Prints how the host CPU sets the flags that are architecturally undefined, per mnemonic, and
/// how often OF after a multi-bit rotate or shift equals the one-bit formula. The source of the
/// table in `docs/internals/TESTKIT.md`:
/// `cargo test -p fd-testkit --test generator -- --ignored undefined_flag_report --nocapture`
#[test]
#[ignore = "report, not a check"]
fn undefined_flag_report() {
    let mut runner = skip_without_native!();
    let generator = Generator::new(Layout::default(), SEED ^ 0xF1A6);
    let stats = sweep(&generator, &mut runner, 4, 12, host_codes());
    println!("{} runs, {} completed", stats.runs, stats.stepped);
    let mut by_mnemonic: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for ((mnemonic, name), o) in &stats.undefined {
        let behaviour = if o.ones == 0 {
            "0".to_string()
        } else if o.ones == o.runs {
            "1".to_string()
        } else if o.changed == 0 {
            "unchanged".to_string()
        } else {
            format!("varies ({} of {} set)", o.ones, o.runs)
        };
        by_mnemonic.entry(mnemonic).or_default().push(format!("{name} {behaviour}"));
    }
    for (mnemonic, flags) in by_mnemonic {
        println!("{mnemonic:8} {}", flags.join(", "));
    }
    let (changed, total) = stats.full_cycle_rotates;
    println!(
        "rcl / rcr by a non-zero multiple of 9 (8-bit) or 17 (16-bit): flags changed in {changed} of {total} runs"
    );
    println!("OF equal to the one-bit formula when architecturally undefined (register destinations):");
    for (mnemonic, (matches, total)) in &stats.of_formula {
        println!("{mnemonic:8} {matches} of {total}");
    }
}

/// Executions per second of the runner alone and of the whole generate-and-run loop:
/// `cargo test --release -p fd-testkit --test generator -- --ignored throughput --nocapture`
#[test]
#[ignore = "benchmark"]
fn throughput() {
    let mut runner = skip_without_native!();
    let generator = Generator::new(Layout::default(), SEED);
    let instance = generator.instance(Code::Add_rm64_r64, 1).unwrap();
    let scenario = generator.scenario(&instance, 0);
    let n = 200_000u32;
    let start = std::time::Instant::now();
    for _ in 0..n {
        let _ = runner.run(&scenario.state, &scenario.mem).unwrap();
    }
    let run_only = start.elapsed();
    println!("runner only: {n} runs in {run_only:.2?} = {:.0} runs/s", f64::from(n) / run_only.as_secs_f64());

    let start = std::time::Instant::now();
    let mut runs = 0u32;
    'outer: loop {
        for &code in host_codes() {
            let instance = generator.instance(code, runs % 7).unwrap();
            for variant in 0..8 {
                let scenario = generator.scenario(&instance, variant);
                let _ = runner.run(&scenario.state, &scenario.mem).unwrap();
                runs += 1;
            }
            if runs >= n {
                break 'outer;
            }
        }
    }
    let full = start.elapsed();
    println!(
        "generate + scenario + run: {runs} runs in {full:.2?} = {:.0} runs/s",
        f64::from(runs) / full.as_secs_f64()
    );

    let start = std::time::Instant::now();
    let mut made = 0u32;
    for &code in host_codes() {
        for index in 0..8 {
            let instance = generator.instance(code, index).unwrap();
            std::hint::black_box(generator.scenario(&instance, 0));
            made += 1;
        }
    }
    let generation = start.elapsed();
    println!(
        "generation only: {made} instances + scenarios in {generation:.2?} = {:.0} per second",
        f64::from(made) / generation.as_secs_f64()
    );
}
