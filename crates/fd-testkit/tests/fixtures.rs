//! Corpus enumeration, C fixtures and the objdump oracle.

use std::process::Command;

use fd_testkit::cc::{CompileError, cc_available, compile_c, host_cc_available, scratch_dir};
use fd_testkit::corpus::{Target, Tier, binaries, binaries_for};
use fd_testkit::generate::{Exclusion, Generator, classify};
use fd_testkit::iced_x86::Code;
use fd_testkit::oracle::{disasm_bytes, disasm_file, objdump_available};
use fd_testkit::state::gpr;
use fd_testkit::{
    CpuState, Layout, Memory, NativeRunner, Outcome, skip_without_corpus, skip_without_native, x86,
};

const FIXTURE: &str = r#"
int square(int x) { return x * x; }
int main(void) { return square(6) + 6; }
"#;

fn host_is_x86_64_linux() -> bool {
    cfg!(all(target_os = "linux", target_arch = "x86_64"))
}

#[test]
fn corpus_binaries_are_enumerated_by_target_and_tier() {
    let corpus = skip_without_corpus!();
    let all = binaries(&corpus);
    assert!(!all.is_empty(), "no binaries under {}", corpus.display());
    assert!(
        all.windows(2).all(|w| (w[0].tier, &w[0].name) < (w[1].tier, &w[1].name)),
        "sorted, no duplicates"
    );
    let find =
        |name: &str| all.iter().find(|b| b.name == name).unwrap_or_else(|| panic!("{name} is missing"));
    assert_eq!((find("sqlite-gcc-O2").tier, find("sqlite-gcc-O2").target), (Tier::Bin, Target::ElfX64));
    assert_eq!((find("sqlite-pe-O2.exe").tier, find("sqlite-pe-O2.exe").target), (Tier::Bin, Target::PeX64));
    assert_eq!(find("sqlite-macho-arm64-O2").target, Target::MachoArm64);
    assert_eq!((find("m-gcc-O2").tier, find("m-gcc-O2").target), (Tier::Small, Target::ElfX64));
    assert_eq!(find("m-pe-O2.exe").target, Target::PeX64);
    assert_eq!(find("m-macho-arm64-O2").target, Target::MachoArm64);
    // Sources, headers and directories are not binaries.
    assert!(all.iter().all(|b| !b.name.ends_with(".c") && !b.name.ends_with(".h") && b.path.is_file()));
    let small_elf = binaries_for(&corpus, Target::ElfX64, &[Tier::Small]);
    assert!(small_elf.iter().all(|b| b.tier == Tier::Small && b.target == Target::ElfX64));
    assert!(small_elf.iter().any(|b| b.name == "m-gcc-O0"));
    for b in &all {
        println!("{:5} {:10?} {}", b.tier.dir_name(), b.target, b.name);
    }
}

#[test]
fn c_fixtures_are_compiled_once_and_run() {
    if !host_cc_available() {
        eprintln!("skipped: no host C compiler (`cc`)");
        return;
    }
    let exe = compile_c(FIXTURE, &["-O1"]).unwrap();
    assert!(exe.starts_with(scratch_dir()), "{} is outside the scratch directory", exe.display());
    assert!(exe.parent().unwrap().join("src.c").is_file());
    let modified = std::fs::metadata(&exe).unwrap().modified().unwrap();
    assert_eq!(compile_c(FIXTURE, &["-O1"]).unwrap(), exe, "same source and flags: same file");
    assert_eq!(
        std::fs::metadata(&exe).unwrap().modified().unwrap(),
        modified,
        "the cache hit must not recompile"
    );
    assert_ne!(compile_c(FIXTURE, &["-O2"]).unwrap(), exe, "the flags are part of the key");
    assert_ne!(compile_c(&format!("{FIXTURE}\n"), &["-O1"]).unwrap(), exe, "the source is the key");
    if host_is_x86_64_linux() {
        assert_eq!(Command::new(&exe).status().unwrap().code(), Some(42));
        assert_eq!(fd_testkit::corpus::detect_target(&std::fs::read(&exe).unwrap()), Some(Target::ElfX64));
    }
    match compile_c("int main(void) { return undeclared; }", &[]) {
        Err(CompileError::Failed(stderr)) => assert!(stderr.contains("undeclared"), "{stderr}"),
        other => panic!("expected a compile error, got {other:?}"),
    }
}

#[test]
fn objdump_and_iced_agree_on_a_compiled_function() {
    if !cc_available() || !objdump_available() || !host_is_x86_64_linux() {
        eprintln!("skipped: needs `cc` and `objdump` on an x86-64 Linux host");
        return;
    }
    let exe = compile_c(FIXTURE, &["-O1", "-static-pie"]).or_else(|_| compile_c(FIXTURE, &["-O1"])).unwrap();
    let image = std::fs::read(&exe).unwrap();
    // e_entry of the ELF header.
    let entry = u64::from_le_bytes(image[24..32].try_into().unwrap());
    let lines = disasm_file(&exe, entry, entry + 48).unwrap();
    assert!(lines.len() >= 5, "{lines:?}");
    assert_eq!(lines[0].addr, entry);
    let mut next = entry;
    for line in &lines {
        assert_eq!(line.addr, next, "lines are contiguous");
        let decoded = x86::decode(&line.bytes, line.addr);
        assert_eq!(decoded.len(), line.bytes.len(), "iced and objdump disagree on the length of {line:?}");
        // objdump may print prefixes first (`addr32 call ...`): look for iced's mnemonic among
        // its words.
        let ours = x86::format(&decoded);
        let mnemonic = ours.split(' ').next().unwrap();
        assert!(line.text.split(' ').any(|word| word == mnemonic), "{ours} vs {}", line.text);
        next += line.bytes.len() as u64;
    }
    assert!(disasm_file(std::path::Path::new("/nonexistent/file"), 0, 16).is_err());
}

#[test]
fn objdump_agrees_with_the_generator_on_instruction_lengths() {
    if !cfg!(target_arch = "x86_64") || !objdump_available() {
        eprintln!("skipped: needs x86-64 host and `objdump`");
        return;
    }
    let generator = Generator::new(Layout::default(), 77);
    let codes = [
        Code::Add_rm64_r64,
        Code::Mov_r32_rm32,
        Code::Lea_r64_m,
        Code::Movzx_r32_rm8,
        Code::Imul_r64_rm64_imm32,
        Code::Cmp_rm8_imm8,
        Code::Push_r64,
        Code::Jne_rel32_64,
        Code::Call_rm64,
        Code::Shl_rm32_imm8,
        Code::Cmovae_r32_rm32,
        Code::Movaps_xmm_xmmm128,
        Code::Addsd_xmm_xmmm64,
        Code::Pshufd_xmm_xmmm128_imm8,
        Code::Cvttsd2si_r64_xmmm64,
        Code::Movsb_m8_m8,
    ];
    let base = generator.layout().rip();
    let mut blob = Vec::new();
    let mut expected = Vec::new();
    for code in codes {
        for instance in generator.instances(code, 18).unwrap() {
            // Re-encode at the position in the blob so RIP-relative operands stay meaningful.
            expected.push((
                base + blob.len() as u64,
                instance.bytes.len(),
                x86::format(&instance.instruction),
            ));
            blob.extend_from_slice(&instance.bytes);
        }
    }
    let lines = disasm_bytes(&blob, base).unwrap();
    assert_eq!(lines.len(), expected.len(), "objdump split the bytes differently");
    for (line, (addr, len, text)) in lines.iter().zip(&expected) {
        assert_eq!((line.addr, line.bytes.len()), (*addr, *len), "iced: {text}; objdump: {}", line.text);
        assert_ne!(line.text, "(bad)", "objdump rejects {text}");
    }
    assert_eq!(lines.iter().map(|l| l.bytes.len()).sum::<usize>(), blob.len());
}

/// Three leaf functions without relocations: an integer loop with a multiplication, a sum over
/// an array (vectorised at -O3) and a floating-point dot product.
const FUNCTIONS: &str = r#"
unsigned long mix(unsigned long x, unsigned long n) {
    unsigned long h = 1469598103934665603UL;
    while (n--) { h = (h ^ (x & 0xff)) * 1099511628211UL; x = (x >> 8) | (x << 56); }
    return h;
}
long sum(const int *a, long n) {
    long s = 0;
    for (long i = 0; i < n; i++) s += a[i];
    return s;
}
double dot(const double *a, const double *b, long n) {
    double s = 0;
    for (long i = 0; i < n; i++) s += a[i] * b[i];
    return s;
}
"#;

/// The code of every function of an object file, in order, with the offset each starts at.
fn object_code(object: &std::path::Path) -> (Vec<u8>, Vec<(String, u64)>) {
    let listing = Command::new("objdump").arg("-t").arg(object).output().unwrap();
    let mut symbols = Vec::new();
    for line in String::from_utf8_lossy(&listing.stdout).lines() {
        // 0000000000000040 g     F .text  0000000000000035 sum
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() == 6 && fields[2] == "F" && fields[3] == ".text" {
            symbols.push((fields[5].to_string(), u64::from_str_radix(fields[0], 16).unwrap()));
        }
    }
    let lines = disasm_file(object, 0, 0x1000).unwrap();
    let mut code = Vec::new();
    for line in &lines {
        assert_eq!(line.addr, code.len() as u64, "the object's .text is not contiguous");
        code.extend_from_slice(&line.bytes);
    }
    (code, symbols)
}

/// Single-steps a function from its entry until it returns; gives the final state.
fn call(runner: &mut NativeRunner, mem: &Memory, entry: u64, args: [u64; 3]) -> (CpuState, u32) {
    const RETURN_TO: u64 = 0x7654_3210_0000;
    let layout = Layout::default();
    let mut mem = mem.clone();
    let mut state = CpuState { rip: entry, ..CpuState::default() };
    state.gpr[gpr::RSP] = layout.rsp() - 8;
    [state.gpr[gpr::RDI], state.gpr[gpr::RSI], state.gpr[gpr::RDX]] = args;
    assert!(mem.write(layout.rsp() - 8, &RETURN_TO.to_le_bytes()));
    for steps in 1..100_000 {
        match runner.run(&state, &mem).unwrap() {
            Outcome::Stepped { state: next, mem: changes } => {
                mem.apply(&changes);
                state = next;
            }
            other => panic!("step {steps} at {:#x}: {other:?}", state.rip),
        }
        if state.rip == RETURN_TO {
            return (state, steps);
        }
    }
    panic!("the function did not return");
}

#[test]
fn compiled_functions_single_step_to_the_right_result() {
    if !cc_available() || !objdump_available() {
        eprintln!("skipped: needs `cc` and `objdump`");
        return;
    }
    let mut runner = skip_without_native!();
    let layout = Layout::default();
    let flags = ["-c", "-fno-stack-protector", "-fcf-protection=none", "-fno-asynchronous-unwind-tables"];
    for opt in ["-O0", "-O2", "-O3"] {
        let object = compile_c(FUNCTIONS, &[&flags[..], &[opt]].concat()).unwrap();
        let (code, symbols) = object_code(&object);
        let entry = |name: &str| layout.code + symbols.iter().find(|(n, _)| n == name).unwrap().1;
        let mut mem = Memory::new();
        mem.map(layout.code, 0x1000, fd_testkit::Perm::Rx).unwrap();
        mem.map(layout.data, layout.data_len, fd_testkit::Perm::Rw).unwrap();
        mem.map(layout.stack, layout.stack_len, fd_testkit::Perm::Rw).unwrap();
        assert!(mem.write(layout.code, &code));

        let ints: Vec<i32> =
            (0..37).map(|i| (i * 7919 - 100_000) * if i % 3 == 0 { -1 } else { 1 }).collect();
        let a: Vec<f64> = (0..19).map(|i| f64::from(i) * 0.37 - 2.5).collect();
        let b: Vec<f64> = (0..19).map(|i| 1.0 / (f64::from(i) + 1.5)).collect();
        let (ints_at, a_at, b_at) = (layout.data, layout.data + 0x1000, layout.data + 0x2000);
        for (i, v) in ints.iter().enumerate() {
            assert!(mem.write(ints_at + 4 * i as u64, &v.to_le_bytes()));
        }
        for (i, (x, y)) in a.iter().zip(&b).enumerate() {
            assert!(mem.write(a_at + 8 * i as u64, &x.to_le_bytes()));
            assert!(mem.write(b_at + 8 * i as u64, &y.to_le_bytes()));
        }

        let (state, mix_steps) = call(&mut runner, &mem, entry("mix"), [0x0123_4567_89AB_CDEF, 11, 0]);
        let mut expected = 1_469_598_103_934_665_603u64;
        let mut x = 0x0123_4567_89AB_CDEFu64;
        for _ in 0..11 {
            expected = (expected ^ (x & 0xFF)).wrapping_mul(1_099_511_628_211);
            x = x.rotate_right(8);
        }
        assert_eq!(state.gpr[gpr::RAX], expected, "mix at {opt}");
        assert_eq!(state.gpr[gpr::RSP], layout.rsp(), "the stack is balanced");

        let (state, sum_steps) = call(&mut runner, &mem, entry("sum"), [ints_at, ints.len() as u64, 0]);
        assert_eq!(
            state.gpr[gpr::RAX] as i64,
            ints.iter().map(|&v| i64::from(v)).sum::<i64>(),
            "sum at {opt}"
        );

        let (state, dot_steps) = call(&mut runner, &mem, entry("dot"), [a_at, b_at, a.len() as u64]);
        // Same order of operations as the C loop (no -ffast-math): bit-identical.
        let expected = a.iter().zip(&b).fold(0.0f64, |s, (x, y)| s + x * y);
        assert_eq!(state.xmm[0] as u64, expected.to_bits(), "dot at {opt}");
        println!("{opt}: {} code bytes; mix {mix_steps}, sum {sum_steps}, dot {dot_steps} steps", code.len());
    }
}

/// How much of real compiler output the generator can produce instances of (and V1 can
/// therefore check), and how well iced and objdump agree on it:
/// `FD_CORPUS=... cargo test -p fd-testkit --test fixtures -- --ignored corpus_instruction_coverage --nocapture`
#[test]
#[ignore = "report over the corpus binaries (a few seconds each)"]
fn corpus_instruction_coverage() {
    let corpus = skip_without_corpus!();
    if !objdump_available() {
        eprintln!("skipped: objdump is not installed");
        return;
    }
    for target in [Target::ElfX64, Target::PeX64] {
        for binary in binaries_for(&corpus, target, &[Tier::Small, Tier::Bin]) {
            let lines = disasm_file(&binary.path, 0, u64::MAX).unwrap();
            let (mut total, mut covered, mut length_mismatch, mut invalid) = (0u64, 0u64, 0u64, 0u64);
            let mut not_covered: std::collections::BTreeMap<String, (u64, String)> = Default::default();
            let mut codes = std::collections::BTreeSet::new();
            for line in &lines {
                let ins = x86::decode(&line.bytes, line.addr);
                if ins.is_invalid() || line.text.contains("(bad)") {
                    invalid += 1;
                    continue;
                }
                total += 1;
                length_mismatch += u64::from(ins.len() != line.bytes.len());
                codes.insert(ins.code() as u32);
                match classify(ins.code()) {
                    Ok(()) => covered += 1,
                    Err(why) => {
                        let reason = match why {
                            Exclusion::MissingFeature(f) => format!("host lacks {f:?}"),
                            other => other.to_string(),
                        };
                        let entry = not_covered.entry(format!("{:?}", ins.code())).or_insert((0, reason));
                        entry.0 += 1;
                    }
                }
            }
            println!(
                "{:26} {total:7} instructions, {:4} distinct codes, {:.3}% generatable, {length_mismatch} length mismatches, {invalid} undecodable",
                binary.name,
                codes.len(),
                covered as f64 * 100.0 / total.max(1) as f64
            );
            for (code, (count, reason)) in &not_covered {
                println!("    {count:6} x {code}: {reason}");
            }
        }
    }
}
