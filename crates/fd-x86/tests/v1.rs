//! Validity check V1 over every instruction code the host can execute: the lifter and the IR
//! interpreter against the CPU. See `docs/internals/X86.md` ("Validity check V1").
//!
//! ```sh
//! cargo test -p fd-x86 --test v1                              # the regular sweep
//! FD_V1_FILTER=shl cargo test -p fd-x86 --test v1 -- --nocapture   # one mnemonic, with the report
//! FD_V1_BLESS=1 cargo test -p fd-x86 --test v1               # rewrite tests/lifted_codes.txt
//! cargo test --release -p fd-x86 --test v1 -- --ignored deep_sweep --nocapture
//! ```

mod common;

use std::collections::BTreeMap;
use std::path::PathBuf;

use common::{Counts, Lifted, V1, mnemonic_name};
use fd_testkit::generate::host_codes_by_mnemonic;
use fd_testkit::iced_x86::{Code, Mnemonic};
use fd_testkit::{NativeRunner, native};

#[derive(Default, Clone)]
struct CodeResult {
    exact: u32,
    intrinsic: u32,
    unknown: u32,
    counts: Counts,
    errors: Vec<String>,
}

fn env_u32(name: &str, default: u32) -> u32 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn check_code(v1: &mut V1, code: Code, forms_factor: u32, variants: u32) -> CodeResult {
    let mut result = CodeResult::default();
    let forms = v1.generator.form_count(code);
    for index in 0..(forms * forms_factor).max(4) {
        let instance = match v1.generator.instance(code, index) {
            Ok(instance) => instance,
            Err(e) => {
                result.errors.push(format!("{code:?}: no instance {index}: {e}"));
                continue;
            }
        };
        // A panic (a debug check of the builder, say) is reported with the instance that caused it.
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            v1.check(&instance, variants, &mut result.counts)
        }))
        .unwrap_or_else(|_| Err(format!("{instance}\n{code:?} index {index}: panic")));
        match checked {
            Ok(Lifted::Exact) => result.exact += 1,
            Ok(Lifted::Intrinsic) => result.intrinsic += 1,
            Ok(Lifted::Unknown) => result.unknown += 1,
            Err(e) => {
                if result.errors.len() < 2 {
                    result.errors.push(e);
                }
            }
        }
    }
    result
}

/// Runs the sweep on `threads` threads (each with its own execution child).
fn sweep(forms_factor: u32, variants: u32, threads: usize) -> Option<BTreeMap<(String, String), CodeResult>> {
    if matches!(NativeRunner::new(), Err(native::Error::Unsupported)) {
        eprintln!("skipped: native execution needs an x86-64 Linux host");
        return None;
    }
    let filter = std::env::var("FD_V1_FILTER").ok();
    let seed =
        std::env::var("FD_V1_SEED").ok().and_then(|v| u64::from_str_radix(&v, 16).ok()).unwrap_or(0x5EED);
    let mut codes: Vec<(Mnemonic, Code)> = Vec::new();
    for (mnemonic, list) in host_codes_by_mnemonic() {
        let name = mnemonic_name(*mnemonic);
        if filter.as_deref().is_some_and(|f| {
            !f.split(',').any(|f| name == f || (f.ends_with('*') && name.starts_with(&f[..f.len() - 1])))
        }) {
            continue;
        }
        codes.extend(list.iter().map(|&code| (*mnemonic, code)));
    }
    let results = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                let codes = &codes;
                scope.spawn(move || {
                    let mut v1 = V1::new(NativeRunner::new().expect("native runner"), seed);
                    let mut out = Vec::new();
                    for (i, &(mnemonic, code)) in codes.iter().enumerate() {
                        if i % threads == t {
                            let result = check_code(&mut v1, code, forms_factor, variants);
                            out.push(((mnemonic_name(mnemonic), format!("{code:?}")), result));
                        }
                    }
                    out
                })
            })
            .collect();
        handles.into_iter().flat_map(|h| h.join().expect("sweep thread")).collect::<BTreeMap<_, _>>()
    });
    Some(results)
}

fn lifted_list_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/lifted_codes.txt")
}

/// Prints the report and returns (the codes lifted in every form, number of failing codes).
fn report(results: &BTreeMap<(String, String), CodeResult>) -> (Vec<String>, usize) {
    let mut total = Counts::default();
    let mut by_mnemonic: BTreeMap<&str, (u32, u32, u32)> = BTreeMap::new();
    let (mut exact_codes, mut intrinsic_codes, mut partial_codes, mut unknown_codes) = (0, 0, 0, 0);
    let mut failures = 0;
    for ((mnemonic, code), result) in results {
        total.add(&result.counts);
        let entry = by_mnemonic.entry(mnemonic).or_default();
        entry.0 += result.exact + result.intrinsic;
        entry.1 += result.unknown;
        entry.2 += u32::from(!result.errors.is_empty());
        match (result.exact + result.intrinsic, result.unknown) {
            (0, _) => {
                unknown_codes += 1;
                if std::env::var("FD_V1_LIST").is_ok_and(|v| v == "codes") {
                    println!("unknown: {code}");
                }
            }
            (_, 0) if result.intrinsic != 0 => intrinsic_codes += 1,
            (_, 0) => exact_codes += 1,
            _ => {
                partial_codes += 1;
                println!(
                    "partially lifted: {code} ({} instances lifted, {} unknown)",
                    result.exact, result.unknown
                );
            }
        }
        if !result.errors.is_empty() {
            failures += 1;
            println!("FAILED {code}: {}", result.errors[0].lines().nth(3).unwrap_or(""));
            if failures <= env_u32("FD_V1_SHOW", 12) as usize {
                for error in &result.errors {
                    println!("---- {code}\n{error}\n");
                }
            }
        }
    }
    let lifted: Vec<String> = results
        .iter()
        .filter(|(_, r)| r.exact + r.intrinsic != 0 && r.unknown == 0)
        .map(|((_, code), _)| code.clone())
        .collect();
    let lifted_mnemonics = by_mnemonic.values().filter(|v| v.0 != 0 && v.1 == 0).count();
    let unlifted: Vec<&str> = by_mnemonic.iter().filter(|(_, v)| v.0 == 0).map(|(m, _)| *m).collect();
    println!(
        "codes: {} exact, {} intrinsic, {} partial, {} unknown; mnemonics: {} fully lifted of {}",
        exact_codes,
        intrinsic_codes,
        partial_codes,
        unknown_codes,
        lifted_mnemonics,
        by_mnemonic.len()
    );
    println!(
        "instances {}, runs {}: {} completed, {} faults agreed, {} skipped",
        total.instances, total.runs, total.completed, total.faults, total.skipped
    );
    if std::env::var("FD_V1_LIST").is_ok() {
        println!("not lifted: {}", unlifted.join(" "));
    }
    (lifted, failures)
}

#[test]
fn every_host_code() {
    let Some(results) = sweep(env_u32("FD_V1_FORMS", 1), env_u32("FD_V1_VARIANTS", 4), 3) else { return };
    let (lifted, failures) = report(&results);
    assert_eq!(failures, 0, "{failures} codes disagree with the CPU");
    if std::env::var("FD_V1_FILTER").is_ok() {
        return;
    }
    // The codes lifted in every operand form are pinned: one that silently falls back to
    // `Unknown` is a regression.
    let path = lifted_list_path();
    if std::env::var("FD_V1_BLESS").is_ok() {
        std::fs::write(&path, lifted.join("\n") + "\n").expect("write the list");
        return;
    }
    let expected = std::fs::read_to_string(&path).unwrap_or_default();
    let missing: Vec<&str> = expected
        .lines()
        .filter(|m| results.keys().any(|(_, c)| c == m) && !lifted.iter().any(|l| l == m))
        .collect();
    assert!(missing.is_empty(), "no longer lifted in every form: {missing:?}");
    let new: Vec<&String> = lifted.iter().filter(|m| !expected.lines().any(|l| l == m.as_str())).collect();
    assert!(new.is_empty(), "newly lifted (run with FD_V1_BLESS=1 to record): {new:?}");
}

/// Millions of runs: release mode, all cores.
#[test]
#[ignore]
fn deep_sweep() {
    let Some(results) = sweep(env_u32("FD_V1_FORMS", 8), env_u32("FD_V1_VARIANTS", 48), 4) else { return };
    let (_, failures) = report(&results);
    assert_eq!(failures, 0, "{failures} codes disagree with the CPU");
}
