#!/usr/bin/env python3
"""Build a Profile-Guided Optimized (PGO) `fast-decomp` binary.

Cross-platform (Linux, macOS, Windows). Uses `llvm-profdata` from the active
rustup toolchain's `llvm-tools` component (`rustup component add llvm-tools`).

Example:
    python3 scripts/build_pgo.py --install \\
        ../.cache/fd-corpus/msvc/openttd-14.1/openttd.exe \\
        ../.cache/fd-corpus/msvc/sumatrapdf-3.6.1/SumatraPDF-3.6.1-64.exe
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXE_SUFFIX = ".exe" if os.name == "nt" else ""


def rustc_host_and_sysroot() -> tuple[str, Path]:
    sysroot = Path(
        subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
    )
    vv = subprocess.check_output(["rustc", "-vV"], text=True)
    host = None
    for line in vv.splitlines():
        if line.startswith("host:"):
            host = line.split(":", 1)[1].strip()
            break
    if not host:
        raise RuntimeError("could not determine rustc host triple from `rustc -vV`")
    return host, sysroot


def find_llvm_profdata() -> Path:
    host, sysroot = rustc_host_and_sysroot()
    bundled = sysroot / "lib" / "rustlib" / host / "bin" / f"llvm-profdata{EXE_SUFFIX}"
    if bundled.is_file():
        return bundled
    on_path = shutil.which(f"llvm-profdata{EXE_SUFFIX}") or shutil.which("llvm-profdata")
    if on_path:
        return Path(on_path)
    sys.exit(
        "error: `llvm-profdata` not found.\n"
        "Install it for the active toolchain with:\n"
        "  rustup component add llvm-tools"
    )


def default_training_binaries() -> list[Path]:
    """Look for cached x86-64 corpus binaries in the standard sibling cache."""
    cache = ROOT.parent / ".cache" / "fd-corpus"
    candidates = [
        cache / "msvc" / "openttd-14.1" / "openttd.exe",
        cache / "msvc" / "sumatrapdf-3.6.1" / "SumatraPDF-3.6.1-64.exe",
        cache / "msvc" / "godot-4.3" / "Godot_v4.3-stable_win64.exe",
    ]
    found = [p for p in candidates if p.is_file()]
    if found:
        return found
    # Also scan for any .exe or ELF binaries under scripts/corpus or cache.
    if cache.is_dir():
        for ext in ("*.exe", "*.dll"):
            found.extend(sorted(cache.rglob(ext))[:4])
    return found


def run(cmd: list[str], *, env: dict[str, str] | None = None) -> None:
    print(f"+ {' '.join(cmd)}", flush=True)
    subprocess.run(cmd, cwd=ROOT, env=env, check=True)


def build_rustflags(base: str, extra: list[str]) -> str:
    parts = [p for p in [base.strip(), *extra] if p]
    return " ".join(parts)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "binaries",
        nargs="*",
        type=Path,
        help="x86-64 PE/ELF binaries to train on (defaults to cached corpus binaries)",
    )
    parser.add_argument(
        "--profile",
        default="bench-max",
        help="Cargo profile to build (default: bench-max)",
    )
    parser.add_argument(
        "--portable",
        action="store_true",
        help="Omit `-C target-cpu=native` so the output binary is portable",
    )
    parser.add_argument(
        "--no-default-features",
        action="store_true",
        help="Pass --no-default-features to cargo",
    )
    parser.add_argument(
        "--features",
        default="",
        help="Extra --features string to pass to cargo",
    )
    parser.add_argument(
        "--install",
        action="store_true",
        help="Copy the final PGO binary into ~/.cargo/bin/fast-decomp",
    )
    parser.add_argument(
        "--keep-pgo-data",
        action="store_true",
        help="Keep raw .profraw files in target/pgo-data after merging",
    )
    args = parser.parse_args()

    profdata = find_llvm_profdata()
    binaries = [p.resolve() for p in args.binaries] if args.binaries else default_training_binaries()
    if not binaries:
        sys.exit(
            "error: no training binaries provided and none found in ../.cache/fd-corpus.\n"
            "Pass one or more x86-64 PE/ELF paths, or fetch the MSVC corpus with:\n"
            "  python3 scripts/corpus/fetch_msvc.py"
        )
    for b in binaries:
        if not b.is_file():
            sys.exit(f"error: training binary not found: {b}")

    pgo_dir = ROOT / "target" / "pgo-data"
    if pgo_dir.exists():
        shutil.rmtree(pgo_dir)
    pgo_dir.mkdir(parents=True, exist_ok=True)
    merged = pgo_dir / "merged.profdata"

    base_flags = os.environ.get("RUSTFLAGS", "")
    cpu_flags = [] if args.portable else ["-C", "target-cpu=native"]

    cargo_extra: list[str] = []
    if args.no_default_features:
        cargo_extra.append("--no-default-features")
    if args.features:
        cargo_extra.extend(["--features", args.features])

    # 1. Build instrumented binary in a separate target dir so normal builds stay cached.
    gen_target = ROOT / "target" / "pgo-gen"
    gen_env = os.environ.copy()
    gen_env["RUSTFLAGS"] = build_rustflags(
        base_flags,
        [
            *cpu_flags,
            f"-Cprofile-generate={pgo_dir}",
            "-Cllvm-args=-vp-counters-per-site=6",
        ],
    )
    run(
        [
            "cargo",
            "build",
            "--profile",
            args.profile,
            "-p",
            "fd-cli",
            "--target-dir",
            str(gen_target),
            *cargo_extra,
        ],
        env=gen_env,
    )

    instrumented = gen_target / args.profile / f"fast-decomp{EXE_SUFFIX}"
    if not instrumented.is_file():
        sys.exit(f"error: expected instrumented binary at {instrumented}")

    # 2. Train on representative binaries.
    train_env = os.environ.copy()
    train_env["LLVM_PROFILE_FILE"] = str(pgo_dir / "fd-%p-%m.profraw")
    for binary in binaries:
        run([str(instrumented), "bench", str(binary), "--no-debug"], env=train_env)

    raw_files = sorted(pgo_dir.glob("fd-*.profraw"))
    if not raw_files:
        sys.exit(f"error: no fd-*.profraw files produced in {pgo_dir}")

    # 3. Merge profile data.
    run([str(profdata), "merge", "-o", str(merged), *[str(f) for f in raw_files]])
    if not args.keep_pgo_data:
        for f in pgo_dir.glob("*.profraw"):
            f.unlink()

    # 4. Build final PGO-optimized binary.
    use_target = ROOT / "target" / "pgo-use"
    use_env = os.environ.copy()
    use_env["RUSTFLAGS"] = build_rustflags(
        base_flags, [*cpu_flags, f"-Cprofile-use={merged}"]
    )
    run(
        [
            "cargo",
            "build",
            "--profile",
            args.profile,
            "-p",
            "fd-cli",
            "--target-dir",
            str(use_target),
            *cargo_extra,
        ],
        env=use_env,
    )

    final_bin = use_target / args.profile / f"fast-decomp{EXE_SUFFIX}"
    print(f"\nBuilt PGO binary: {final_bin}", flush=True)

    if args.install:
        cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
        dest_dir = cargo_home / "bin"
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / f"fast-decomp{EXE_SUFFIX}"
        shutil.copy2(final_bin, dest)
        print(f"Installed to:     {dest}", flush=True)


if __name__ == "__main__":
    main()
