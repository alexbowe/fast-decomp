//! Small C fixtures compiled on demand with the host compiler.

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::rng::fnv1a64;

/// Why a fixture could not be built.
#[derive(Debug)]
pub enum CompileError {
    /// `cc` could not be started (not installed).
    NoCompiler(std::io::Error),
    /// The compiler ran and failed; its diagnostics.
    Failed(String),
    Io(std::io::Error),
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompileError::NoCompiler(e) => write!(f, "cannot run the host C compiler `cc`: {e}"),
            CompileError::Failed(stderr) => write!(f, "cc failed:\n{stderr}"),
            CompileError::Io(e) => write!(f, "fixture cache: {e}"),
        }
    }
}

impl std::error::Error for CompileError {}

/// The directory test helpers may write to: `fd-testkit/` inside cargo's target directory.
///
/// The target directory is found by walking up from the running test executable to the
/// directory cargo marks with `CACHEDIR.TAG`; outside cargo it is the executable's directory.
pub fn scratch_dir() -> PathBuf {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("."));
    let target = exe.ancestors().skip(1).find(|dir| dir.join("CACHEDIR.TAG").is_file());
    let base = target.or_else(|| exe.parent()).unwrap_or(Path::new("."));
    base.join("fd-testkit")
}

/// A file name no other thread or process is using.
pub(crate) fn unique_name(stem: &str) -> String {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    format!("{stem}.{}.{}", std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed))
}

/// Compiles `source` (one C translation unit) with the host `cc` and the given flags and returns
/// the path of the output: an ELF executable on an x86-64 Linux host unless the flags say
/// otherwise (`-c`, `-shared`).
///
/// Outputs are cached under [`scratch_dir`]`/cc/<hash>/out`, keyed by the source text and the
/// flags, so a fixture is compiled once per `target/` directory, whichever test asks first. The
/// source is kept next to it as `src.c`. Concurrent callers are safe: each compiles to a private
/// name and renames into place.
pub fn compile_c(source: &str, flags: &[&str]) -> Result<PathBuf, CompileError> {
    compile("cc", "src.c", source, flags)
}

/// [`compile_c`] for one C++ translation unit, with the host `c++` (cached the same way, the
/// source kept as `src.cpp`).
pub fn compile_cxx(source: &str, flags: &[&str]) -> Result<PathBuf, CompileError> {
    compile("c++", "src.cpp", source, flags)
}

fn compile(compiler: &str, file: &str, source: &str, flags: &[&str]) -> Result<PathBuf, CompileError> {
    // The C fixtures' cache keys stay what they were: the source and the flags.
    let mut parts: Vec<&[u8]> = if compiler == "cc" { vec![] } else { vec![compiler.as_bytes()] };
    parts.push(source.as_bytes());
    parts.extend(flags.iter().map(|f| f.as_bytes()));
    let dir = scratch_dir().join("cc").join(format!("{:016x}", fnv1a64(&parts)));
    let exe_suffix = if cfg!(windows) && !flags.contains(&"-c") { ".exe" } else { "" };
    let out = dir.join(format!("out{exe_suffix}"));
    if out.is_file() {
        return Ok(out);
    }
    std::fs::create_dir_all(&dir).map_err(CompileError::Io)?;
    let src = dir.join(file);
    let tmp_src = dir.join(unique_name(file));
    let tmp_out = dir.join(format!("{}{exe_suffix}", unique_name("out")));
    std::fs::write(&tmp_src, source).map_err(CompileError::Io)?;
    let _ = std::fs::rename(&tmp_src, &src);
    if !src.is_file() {
        std::fs::write(&src, source).map_err(CompileError::Io)?;
    }
    let mut cmd = Command::new(compiler);
    if cfg!(target_os = "linux") {
        // Distros like Ubuntu 24.04 default to `_FORTIFY_SOURCE=3` at `-O1+`, rewriting
        // calls like `printf` into `__printf_chk`.
        cmd.args(["-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=0"]);
    }
    let result = cmd.args(flags).arg("-o").arg(&tmp_out).arg(&src).output();
    let output = result.map_err(CompileError::NoCompiler)?;
    if !output.status.success() {
        let _ = std::fs::remove_file(&tmp_out);
        return Err(CompileError::Failed(String::from_utf8_lossy(&output.stderr).into_owned()));
    }
    if let Err(err) = std::fs::rename(&tmp_out, &out) {
        let _ = std::fs::remove_file(&tmp_out);
        if !out.is_file() {
            return Err(CompileError::Io(err));
        }
    }
    Ok(out)
}

/// Whether the host has a C compiler on the path (regardless of target architecture).
pub fn host_cc_available() -> bool {
    Command::new("cc").arg("--version").output().is_ok_and(|o| o.status.success())
}

/// Whether the host has a C compiler producing x86-64 ELF fixtures (`cc` on x86-64 Linux).
/// Tests that compile C fixtures for the x86-64 decompiler should print a notice and return when
/// this is false.
pub fn cc_available() -> bool {
    cfg!(all(target_os = "linux", target_arch = "x86_64")) && host_cc_available()
}

/// Whether the host has a C++ compiler producing x86-64 ELF fixtures (`c++` on x86-64 Linux).
pub fn cxx_available() -> bool {
    cfg!(all(target_os = "linux", target_arch = "x86_64"))
        && Command::new("c++").arg("--version").output().is_ok_and(|o| o.status.success())
}
