//! Shared helpers of the integration tests: fixtures, host tools, and cross-checks of an `Image`
//! against what binutils reports for the same file.
#![allow(dead_code)]

pub mod binutils;
pub mod synth;

use std::path::{Path, PathBuf};
use std::process::Command;

/// Directory of the committed fixtures and their sources.
pub fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

pub fn fixture(name: &str) -> Vec<u8> {
    let path = fixtures().join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("cannot read fixture {}: {e}", path.display()))
}

/// The corpus root from `FD_CORPUS`, or `None` (with a notice) when it is not set.
pub fn corpus() -> Option<PathBuf> {
    match std::env::var_os("FD_CORPUS") {
        Some(dir) => Some(PathBuf::from(dir)),
        None => {
            eprintln!("skipped: FD_CORPUS is not set");
            None
        }
    }
}

/// Stdout of a host tool. Tools that are missing fail the test: binutils is part of the
/// documented environment.
pub fn tool(program: &str, args: &[&str], file: &Path) -> String {
    let output = Command::new(program)
        .args(args)
        .arg(file)
        .env("LC_ALL", "C")
        .output()
        .unwrap_or_else(|e| panic!("cannot run {program}: {e}"));
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Whether ELF fixtures can be built and run through binutils here.
pub fn host_is_linux_x86_64() -> bool {
    let ok = cfg!(all(target_os = "linux", target_arch = "x86_64"));
    if !ok {
        eprintln!("skipped: ELF fixtures are built with the host cc and need an x86-64 Linux host");
    }
    ok
}

/// Builds `tests/fixtures/elf.c` with the host compiler and the given flags.
pub fn build_elf(name: &str, flags: &[&str]) -> PathBuf {
    let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("elf-{name}"));
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let output = Command::new(&cc)
        .args(["-O1", "-g0", "-fexceptions", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=0", "-o"])
        .arg(&out)
        .arg(fixtures().join("elf.c"))
        .args(flags)
        .output()
        .unwrap_or_else(|e| panic!("cannot run {cc}: {e}"));
    assert!(output.status.success(), "{cc} {flags:?} failed:\n{}", String::from_utf8_lossy(&output.stderr));
    out
}

/// Runs `strip` (or `objcopy`) on a copy of `input`.
pub fn derive(input: &Path, name: &str, program: &str, args: &[&str]) -> PathBuf {
    let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("elf-{name}"));
    let output = Command::new(program)
        .args(args)
        .arg("-o")
        .arg(&out)
        .arg(input)
        .output()
        .unwrap_or_else(|e| panic!("cannot run {program}: {e}"));
    assert!(output.status.success(), "{program} failed:\n{}", String::from_utf8_lossy(&output.stderr));
    out
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
