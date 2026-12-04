//! The conversions the printer leaves to C (EMIT.md section 2: an extension or truncation that an
//! assignment, a store, a `return`, integer promotion or the usual arithmetic conversions make
//! by themselves prints without its cast; a signed operand next to an unsigned one converts
//! modulo), checked by compiling the text.
//!
//! Random integer expressions, two to four operators deep, over parameters of every declared
//! integer type (8, 16, 32 and 64 bits, signed and unsigned, from parameter facts as the
//! pipeline gives them), literals at the boundaries of each width, values used twice (which
//! become variables, declared signed where every use is signed) and every scalar operator a
//! cast decision touches: wrapping arithmetic, bitwise operators, shifts by constants and by
//! masked counts, the ten comparisons, divisions and remainders, `select`, negation and
//! complement, and every extension and truncation between the four widths. Each function is
//! printed by the real printer (with the AST check of the lowering), compiled with the dialect's
//! flags at `-O2` and run on boundary and random inputs; every result must equal the IR
//! interpreter's.
//!
//! `FD_EMIT_CONVERSIONS=N` runs N batches of 1,000 functions (default 20). Skipped with a notice
//! when `gcc` is not installed.

mod support;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use fd_emit::{EmitOptions, EmitScratch, Facts, NoNames, PRELUDE, ParamFact, ParamLoc, ResultFact, TypeHint};
use fd_ir::test_isa::{ABI, ISA, R0, R1, R2, R3, R4, R5, R6, R7};
use fd_ir::{
    Builder, EventKind, Form, Function, HashOracle, Inst, InstData, IntCC, Interp, Memory, Op, RegId,
    RegState, Sub, Trace, Ty, Va, Value,
};
use support::generate::Rng;
use support::prepare;

const BATCH: usize = 1000;
/// Input sets per function.
const INPUTS: usize = 12;
const WIDTHS: [u32; 4] = [8, 16, 32, 64];
const PARAM_REGS: [RegId; 7] = [R1, R2, R3, R4, R5, R6, R7];
const GCC_FLAGS: &[&str] =
    &["-std=gnu17", "-Wall", "-fwrapv", "-fno-strict-aliasing", "-ffp-contract=off", "-g0", "-O2"];

fn gcc_available() -> bool {
    Command::new("gcc").arg("--version").output().is_ok_and(|out| out.status.success())
}

fn run_with_timeout(dir: &Path, limit: std::time::Duration) -> std::process::Output {
    let exe = dir.join(if cfg!(windows) { "run.exe" } else { "run" });
    let mut child = Command::new(&exe)
        .current_dir(dir)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = std::io::Read::read_to_end(&mut stdout, &mut buf);
        buf
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = std::io::Read::read_to_end(&mut stderr, &mut buf);
        buf
    });
    let deadline = std::time::Instant::now() + limit;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("compiled test program timed out after {}s", limit.as_secs());
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    std::process::Output { status, stdout: out_thread.join().unwrap(), stderr: err_thread.join().unwrap() }
}

fn scratch_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("fd_prelude.h"), PRELUDE).unwrap();
    dir
}

fn mask(bits: u32) -> u64 {
    if bits >= 64 { u64::MAX } else { (1 << bits) - 1 }
}

/// A test function: its IR, its parameters (register, bits, signed) and its declared result
/// (bits, signed; `None`: the register's `uint64_t`).
struct Case {
    func: Function,
    params: Vec<(RegId, u32, bool)>,
    result: Option<(u32, bool)>,
}

/// Values of `bits` bits at the edges of both readings, and a random one.
fn boundary(rng: &mut Rng, bits: u32) -> u64 {
    let m = mask(bits);
    let half = m >> 1;
    match rng.below(10) {
        0 => 0,
        1 => 1,
        2 => half,
        3 => half + 1,
        4 => m,
        5 => m - 1,
        6 => 2,
        7 => half.wrapping_sub(1),
        _ => rng.next() & m,
    }
}

struct Gen<'a, 'f> {
    b: Builder<'f>,
    rng: &'a mut Rng,
    /// The parameters' values at their own width.
    params: Vec<(Inst, u32)>,
    /// Values built so far, by width: reused ones become variables.
    pool: Vec<(Inst, u32)>,
}

impl Gen<'_, '_> {
    fn ty(bits: u32) -> Ty {
        Ty::bits_of(bits)
    }

    fn konst(&mut self, bits: u32) -> Inst {
        let value = boundary(self.rng, bits);
        self.b.const_value(&Value::new(Self::ty(bits), value))
    }

    /// `v` (of its own width) at `bits` bits: an extension of either kind or a truncation.
    fn resize(&mut self, v: Inst, bits: u32) -> Inst {
        let from = self.b.ty(v).bits();
        let op = match from.cmp(&bits) {
            core::cmp::Ordering::Equal => return v,
            core::cmp::Ordering::Less if self.rng.chance(50) => Op::SExt,
            core::cmp::Ordering::Less => Op::ZExt,
            core::cmp::Ordering::Greater => Op::Trunc,
        };
        self.b.emit(InstData::unary(op, Sub::NONE, Self::ty(bits), v, 0))
    }

    fn leaf(&mut self, bits: u32) -> Inst {
        match self.rng.below(10) {
            0..=1 => self.konst(bits),
            2..=3 if !self.pool.is_empty() => {
                let (v, _) = self.pool[self.rng.below(self.pool.len())];
                self.resize(v, bits)
            }
            _ => {
                let (v, _) = self.params[self.rng.below(self.params.len())];
                self.resize(v, bits)
            }
        }
    }

    fn bin(&mut self, op: Op, bits: u32, a: Inst, b: Inst) -> Inst {
        self.b.emit(InstData::binary(op, Sub::NONE, Self::ty(bits), a, b, 0))
    }

    fn expr(&mut self, bits: u32, depth: u32) -> Inst {
        if depth == 0 || self.rng.chance(15) {
            return self.leaf(bits);
        }
        let d = depth - 1;
        let value = match self.rng.below(17) {
            0..=5 => {
                let op = [Op::Add, Op::Sub, Op::Mul, Op::And, Op::Or, Op::Xor][self.rng.below(6)];
                let a = self.expr(bits, d);
                let c = self.expr(bits, d);
                self.bin(op, bits, a, c)
            }
            6 => {
                // A shift by a constant below the width, or by a count masked below it.
                let op = [Op::Shl, Op::LShr, Op::AShr][self.rng.below(3)];
                let a = self.expr(bits, d);
                let count = if self.rng.chance(60) {
                    self.b.iconst(Ty::I8, self.rng.next() % u64::from(bits))
                } else {
                    let c = self.expr(bits, d);
                    let m = self.b.iconst(Self::ty(bits), u64::from(bits - 1));
                    self.bin(Op::And, bits, c, m)
                };
                self.bin(op, bits, a, count)
            }
            7 => {
                // Division and remainder that cannot trap: an odd divisor, and a dividend that is
                // not the most negative value for the signed ones.
                let op = [Op::UDiv, Op::URem, Op::SDiv, Op::SRem][self.rng.below(4)];
                let a = self.expr(bits, d);
                let a = if matches!(op, Op::SDiv | Op::SRem) {
                    let one = self.b.iconst(Ty::I8, 1);
                    self.bin(Op::LShr, bits, a, one)
                } else {
                    a
                };
                let c = self.expr(bits, d);
                let one = self.b.iconst(Self::ty(bits), 1);
                let c = self.bin(Op::Or, bits, c, one);
                self.bin(op, bits, a, c)
            }
            8..=10 => {
                // A comparison at any width, its bit extended to this one.
                let at = WIDTHS[self.rng.below(4)];
                let a = self.expr(at, d);
                let c = self.expr(at, d);
                let cc = IntCC::ALL[self.rng.below(IntCC::ALL.len())];
                let bit = self.b.icmp(cc, a, c);
                let op = if self.rng.chance(70) { Op::ZExt } else { Op::SExt };
                self.b.emit(InstData::unary(op, Sub::NONE, Self::ty(bits), bit, 0))
            }
            11 => {
                let at = WIDTHS[self.rng.below(4)];
                let a = self.expr(at, d);
                let c = self.expr(at, d);
                let cc = IntCC::ALL[self.rng.below(IntCC::ALL.len())];
                let cond = self.b.icmp(cc, a, c);
                let x = self.expr(bits, d);
                let y = self.expr(bits, d);
                self.b.select(cond, x, y)
            }
            12 => {
                let op = if self.rng.chance(50) { Op::Not } else { Op::Neg };
                let a = self.expr(bits, d);
                self.b.emit(InstData::unary(op, Sub::NONE, Self::ty(bits), a, 0))
            }
            _ => {
                // A value of another width changed to this one.
                let at = WIDTHS[self.rng.below(4)];
                let a = self.expr(at, d);
                self.resize(a, bits)
            }
        };
        if self.rng.chance(25) {
            self.pool.push((value, bits));
        }
        value
    }
}

fn gen_case(rng: &mut Rng, va: u64) -> Case {
    let mut func = Function::new(&ISA);
    func.form = Form::Ssa;
    func.va = Va(va);
    let count = 2 + rng.below(4);
    let mut params = Vec::new();
    {
        let mut b = Builder::new(&mut func);
        let block = b.new_block();
        b.switch_to(block);
        let mut values = Vec::new();
        for &reg in &PARAM_REGS[..count] {
            let bits = WIDTHS[rng.below(4)];
            let signed = rng.chance(50);
            let entry = b.entry_reg(reg);
            let value = if bits == 64 {
                entry
            } else {
                b.emit(InstData::unary(Op::Trunc, Sub::NONE, Ty::bits_of(bits), entry, 0))
            };
            params.push((reg, bits, signed));
            values.push((value, bits));
        }
        let mut g = Gen { b, rng, params: values, pool: Vec::new() };
        let bits = WIDTHS[g.rng.below(4)];
        let depth = 2 + g.rng.below(3) as u32;
        let root = if g.rng.chance(35) {
            // Two arms that each assign the value the join returns: the lowering fuses
            // `v = e; return v;` (also through the extension below) into `return e;`, which
            // converts `e` to the declared result's type.
            let at = WIDTHS[g.rng.below(4)];
            let a = g.expr(at, 1);
            let c = g.expr(at, 1);
            let cond = g.b.icmp(IntCC::ALL[g.rng.below(IntCC::ALL.len())], a, c);
            // `if (c) { x = ..; if (c2) return x; } y = ..; return y;`: the return both
            // reach is copied into the arm.
            let blocks: Vec<_> = (0..4).map(|_| g.b.new_block()).collect();
            let (then, other, inner, join) = (blocks[0], blocks[1], blocks[2], blocks[3]);
            let joined = g.b.param(join, Gen::ty(bits));
            g.b.branch(cond, then, other);
            let kept = g.pool.len();
            g.b.switch_to(then);
            let x = g.expr(bits, depth - 1);
            let at = WIDTHS[g.rng.below(4)];
            let a = g.expr(at, 1);
            let c = g.expr(at, 1);
            let cond = g.b.icmp(IntCC::ALL[g.rng.below(IntCC::ALL.len())], a, c);
            g.b.branch_args(cond, join, &[x], inner, &[]);
            // Values of one arm do not dominate the code after it.
            g.pool.truncate(kept);
            g.b.switch_to(other);
            g.b.jump(inner);
            g.b.switch_to(inner);
            let value = g.expr(bits, depth - 1);
            g.b.jump_args(join, &[value]);
            g.b.switch_to(join);
            joined
        } else {
            g.expr(bits, depth)
        };
        let result = if bits == 64 {
            root
        } else {
            let op = if g.rng.chance(50) { Op::ZExt } else { Op::SExt };
            g.b.emit(InstData::unary(op, Sub::NONE, Ty::I64, root, 0))
        };
        g.b.ret(&[R0], &[result]);
    }
    if let Err(violations) = fd_ir::verify(&func) {
        panic!("{violations:?}\n{}", support::ir_text(&func));
    }
    // The declared result: any width and signedness, narrower or wider than the expression; a
    // caller reads its low bits, converted from the declared type.
    let result = if rng.chance(60) { Some((WIDTHS[rng.below(4)], rng.chance(50))) } else { None };
    Case { func, params, result }
}

/// The value a caller converting the declared result to `uint64_t` sees.
fn declared(result: Option<(u32, bool)>, value: u64) -> u64 {
    match result {
        Some((bits, true)) if bits < 64 => (((value << (64 - bits)) as i64) >> (64 - bits)) as u64,
        Some((bits, false)) => value & mask(bits),
        _ => value,
    }
}

fn ir_result(func: &Function, regs: &RegState, interp: &mut Interp, trace: &mut Trace) -> Option<u64> {
    let mut memory = Memory::new(1);
    interp.run(func, regs, &mut memory, &mut HashOracle::new(1), 20_000, trace);
    match trace.events.last()?.kind {
        EventKind::Return { snapshot } => {
            let position = trace.regs(snapshot).iter().position(|&reg| reg == R0)?;
            Some(trace.values(snapshot)[position].low_u64())
        }
        _ => None,
    }
}

/// Prints, compiles and runs one batch; returns the number of compared runs.
fn run_batch(index: usize, cases: &[Case]) -> usize {
    let dir = scratch_dir(&format!("conversions_{}", index % 4));
    let mut source = String::from("#include <stdio.h>\n#include \"fd_prelude.h\"\n\n");
    let mut drivers = String::new();
    let mut main = String::from("int main(void) {\n");
    let mut expected = String::new();
    let (mut interp, mut trace, mut scratch) = (Interp::new(), Trace::new(), EmitScratch::new());
    let mut rng = Rng::new(0xc0 + index as u64);
    let mut texts = Vec::with_capacity(cases.len());
    for (n, case) in cases.iter().enumerate() {
        let params: Vec<ParamFact> = case
            .params
            .iter()
            .map(|&(reg, bits, signed)| ParamFact {
                loc: ParamLoc::Reg(reg),
                ty: Some(TypeHint::Int { bits: bits as u16, signed }),
                name: None,
                likely: false,
            })
            .collect();
        let ty = case.result.map(|(bits, signed)| TypeHint::Int { bits: bits as u16, signed });
        let facts = Facts {
            params: Some(&params),
            result: Some(ResultFact { regs: &[R0], ty, bits: 0, likely: false }),
            ..Facts::default()
        };
        let prepared = prepare(case.func.clone());
        let input = prepared.input(&ABI, &facts, &NoNames, EmitOptions::default());
        if let Err(error) = fd_emit::check_ast(&input, &[1, 2]) {
            panic!("{error}\n{}", support::ir_text(&case.func));
        }
        let mut text = String::new();
        fd_emit::emit(&input, &mut text, &mut scratch);
        source.push_str(&text);
        source.push('\n');
        texts.push(text);
        let callee = format!("sub_{:x}", case.func.va.0);
        let mut table = String::new();
        for k in 0..INPUTS {
            let mut regs = RegState::random(&ISA, rng.next());
            let mut row = Vec::new();
            for &(reg, bits, _) in &case.params {
                // The parameter's bits at the edges, garbage above them (the callee reads the
                // low bits only, and C's conversion to the parameter's type drops the rest).
                let low = boundary(&mut rng, bits);
                let value = (rng.next() & !mask(bits)) | low;
                regs.set(reg, Value::new(Ty::I64, value));
                row.push(format!("0x{value:x}ull"));
            }
            let Some(result) = ir_result(&case.func, &regs, &mut interp, &mut trace) else { continue };
            writeln!(table, "        {{{}}},", row.join(", ")).unwrap();
            writeln!(expected, "{n} {k} {:016x}", declared(case.result, result)).unwrap();
            let _ = k;
        }
        let args: Vec<String> = (0..case.params.len()).map(|p| format!("in[k][{p}]")).collect();
        let rows = table.lines().count();
        writeln!(drivers, "static __attribute__((noinline)) void run_{n}(void) {{").unwrap();
        writeln!(
            drivers,
            "    static volatile const uint64_t in[][{}] = {{\n{table}    }};",
            case.params.len()
        )
        .unwrap();
        writeln!(
            drivers,
            "    for (int k = 0; k < {rows}; k++) printf(\"{n} %d %016llx\\n\", k, (unsigned long long){callee}({}));",
            args.join(", ")
        )
        .unwrap();
        drivers.push_str("}\n");
        writeln!(main, "    run_{n}();").unwrap();
    }
    main.push_str("    return 0;\n}\n");
    source.push_str(&drivers);
    source.push_str(&main);
    std::fs::write(dir.join("run.c"), &source).unwrap();
    let out = Command::new("gcc")
        .current_dir(&dir)
        .args([GCC_FLAGS, &["run.c", "-o", "run"]].concat())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "gcc rejected {}:\n{}",
        dir.join("run.c").display(),
        String::from_utf8_lossy(&out.stderr)
    );
    let run = run_with_timeout(&dir, std::time::Duration::from_secs(60));
    assert!(run.status.success(), "the compiled program failed: {:?}", run.status);
    let actual = String::from_utf8(run.stdout).unwrap();
    // The rows a driver prints are numbered in its own order: compare per function.
    let renumber = |text: &str| -> Vec<String> {
        let mut last = (usize::MAX, 0usize);
        text.lines()
            .map(|line| {
                let mut parts = line.split(' ');
                let n: usize = parts.next().unwrap().parse().unwrap();
                let _k = parts.next();
                let value = parts.next().unwrap_or("").to_string();
                last = if last.0 == n { (n, last.1 + 1) } else { (n, 0) };
                format!("{n} {} {value}", last.1)
            })
            .collect()
    };
    let (got, want) = (renumber(&actual), renumber(&expected));
    for (g, w) in got.iter().zip(&want) {
        if g != w {
            let n: usize = w.split(' ').next().unwrap().parse().unwrap();
            panic!(
                "compiled C differs from the IR: got `{g}`, want `{w}`\n{}\n{}\nparameters {:?}",
                support::ir_text(&cases[n].func),
                texts[n],
                cases[n].params
            );
        }
    }
    assert_eq!(got.len(), want.len());
    want.len()
}

#[test]
fn implicit_conversions_compute_what_the_ir_computes() {
    if !gcc_available() {
        println!("gcc not found: skipping the compiled-C comparison");
        return;
    }
    let batches: usize = std::env::var("FD_EMIT_CONVERSIONS").ok().and_then(|n| n.parse().ok()).unwrap_or(20);
    let mut rng = Rng::new(20_261_125);
    let (mut functions, mut runs) = (0, 0);
    for batch in 0..batches {
        let cases: Vec<Case> =
            (0..BATCH).map(|i| gen_case(&mut rng, 0x40_0000 + ((batch * BATCH + i) as u64) * 0x10)).collect();
        runs += run_batch(batch, &cases);
        functions += cases.len();
    }
    println!("implicit conversions: {functions} expressions, {runs} runs agree with the IR");
}

/// Byte arithmetic on pointers and pointers through `ptr_u`, compiled and run: a pointer loaded
/// from an odd address into a `void *` variable and stored at another odd address (through
/// `ptr_u`, 8 bytes at any alignment), indexed as bytes (`v1 + a4`), and a structure pointer
/// offset by bytes (`(void *)a3 + 24`, which C would scale without the cast). The printed text
/// also counts its uncast byte arithmetic, none of it on a pointer not declared to bytes.
#[test]
fn pointer_arithmetic_and_ptr_u_address_bytes() {
    use fd_emit::{FieldFact, StructFact, ValueFact};
    let ir = r#"func @0x5000 isa=test form=ssa {
b0:
  v0:64 = entryreg r1
  v1:64 = entryreg r2
  v2:64 = entryreg r3
  v3:64 = const 3
  v4:64 = add v0, v3
  v5:64 = load v4
  v6:64 = const 5
  v7:64 = add v1, v6
  store v7, v5
  v8:64 = const 24
  v9:64 = add v2, v8
  v10:32 = load v9
  v11:64 = entryreg r4
  v12:64 = add v5, v11
  v13:8 = load v12
  v14:64 = zext v10
  v15:64 = zext v13
  v16:64 = add v14, v15
  v17:64 = add v16, v5
  return [r0=v17]
}"#;
    let void = Some(TypeHint::Ptr { pointee: None });
    let params = [
        ParamFact { loc: ParamLoc::Reg(R1), ty: void, name: None, likely: false },
        ParamFact { loc: ParamLoc::Reg(R2), ty: void, name: None, likely: false },
        ParamFact {
            loc: ParamLoc::Reg(R3),
            ty: Some(TypeHint::Ptr { pointee: Some(0) }),
            name: None,
            likely: false,
        },
        ParamFact { loc: ParamLoc::Reg(R4), ty: None, name: None, likely: false },
    ];
    let fields = [FieldFact { offset: 0, bits: 32, name: None, float_name: None, float: false }];
    let structs = [StructFact { name: "s", pointer: None, fields: &fields, vptrs: &[] }];
    let values = [ValueFact { value: Inst::from_u32(5), ty: void, name: None, likely: false }];
    let facts = Facts {
        params: Some(&params),
        result: Some(ResultFact { regs: &[R0], ty: None, bits: 0, likely: false }),
        values: &values,
        structs: &structs,
        ..Facts::default()
    };
    let prepared = prepare(support::parse(ir));
    let input = prepared.input(&ABI, &facts, &NoNames, EmitOptions::default());
    fd_emit::check_ast(&input, &[1, 2, 3]).unwrap();
    let mut text = String::new();
    let stats = fd_emit::emit(&input, &mut text, &mut EmitScratch::new());
    assert!(stats.pointer_sums >= 1 && stats.pointer_sums_bad == 0, "{stats:?}\n{text}");
    for expected in ["*(ptr_u *)", "(void *)a3 + 24", "v1 + a4"] {
        assert!(text.contains(expected), "{expected} not in\n{text}");
    }
    if !gcc_available() {
        println!("gcc not found: skipping the compiled-C comparison");
        return;
    }
    let dir = scratch_dir("pointer_arithmetic");
    let source = format!(
        r#"#include <stdio.h>
#include <string.h>
#include "fd_prelude.h"
struct s {{ uint32_t f0x0_32; }} __attribute__((packed));
{text}
static uint8_t A[64], B[64], C[64], S[64];
int main(void) {{
    for (int i = 0; i < 64; i++) C[i] = (uint8_t)(i * 3 + 1);
    uint64_t pc = (uint64_t)C;
    memcpy(A + 3, &pc, 8);
    uint32_t f = 0x11223344;
    memcpy(S + 24, &f, 4);
    uint64_t r = sub_5000(A, B, (struct s *)S, 7);
    uint64_t stored;
    memcpy(&stored, B + 5, 8);
    printf("%llx %d\n", (unsigned long long)(r - pc), stored == pc);
    return 0;
}}
"#
    );
    std::fs::write(dir.join("run.c"), &source).unwrap();
    let out = Command::new("gcc")
        .current_dir(&dir)
        .args([GCC_FLAGS, &["run.c", "-o", "run"]].concat())
        .output()
        .unwrap();
    assert!(out.status.success(), "gcc rejected:\n{}\n{source}", String::from_utf8_lossy(&out.stderr));
    let exe = dir.join(if cfg!(windows) { "run.exe" } else { "run" });
    let run = Command::new(&exe).current_dir(&dir).output().unwrap();
    // 0x11223344 at byte 24 of the structure, C[7] = 22, the pointer stored whole at B + 5.
    assert_eq!(
        String::from_utf8_lossy(&run.stdout).trim(),
        format!("{:x} 1", 0x1122_3344u64 + 22),
        "{source}"
    );
}
