# Work Laptop Handoff

Quick-start guide to pick up `alexbowe/fast-decomp` development on another machine.

## 1. Clone & Build

```sh
git clone git@github.com:alexbowe/fast-decomp.git -b combined
cd fast-decomp
git remote add upstream git@github.com:DimitriFourny/fast-decomp.git
git fetch --all
```

Install the optimized local binary (`bench-max` = fat LTO, `codegen-units = 1`):

```sh
# Linux / macOS
RUSTFLAGS="-C target-cpu=native" cargo install --path crates/fd-cli --profile bench-max --force

# Windows PowerShell
$env:RUSTFLAGS = "-C target-cpu=native"
cargo install --path crates/fd-cli --profile bench-max --force
```

Verify toolchain & tests:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## 2. Branch & PR Hygiene

- **`main`**: mirrors `upstream/main` (`DimitriFourny/fast-decomp`). Never commit fork-only docs or experiments to `main`.
- **`fd/*` branches**: each upstream PR (#3–#10) lives on its own clean branch off `main`. Keep them strictly generic, `rustfmt`-clean, `clippy -D warnings`-clean, with zero CLI surface changes unless explicitly scoped.
- **`combined`**: integration branch merging all active `fd/*` PRs plus fork-only docs (`docs/ROADMAP.md`, `docs/HANDOFF.md`) and build configs.

Check upstream PR status anytime:

```sh
gh pr list -R DimitriFourny/fast-decomp --author alexbowe --state all
```

If `upstream/main` advances or a PR gets review feedback:

```sh
git fetch upstream
git checkout fd/<branch>
git rebase upstream/main          # or address review feedback
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test -p <affected-crates>
git push origin fd/<branch> --force-with-lease
```

Then re-merge updated `fd/*` branches into `combined` and reinstall locally.

## 3. Immediate Next Tasks (in Priority Order)

See [ROADMAP.md](ROADMAP.md) for full design details and research notes:

1. **Shepherd PRs #3–#10** on `DimitriFourny/fast-decomp` as maintainer feedback arrives *(the recurring check on the previous machine was disabled — check manually or start a new schedule on the work laptop)*.
2. **Low-risk speedups first (P1)**: PGO (`-C profile-generate` / `-C profile-use`) + optional `mimalloc` feature (especially for Windows) + `panic=abort` in `bench-max`; benchmark wall time & peak RSS.
3. **Upgrade `scripts/bench/` into a cross-platform benchmark & eval harness (P2)**:
   - Drop-in binary / dir / `.zip` / URL `suite.toml` inputs (with optional PDB/DWARF ground truth).
   - Adapters for `fast-decomp` (multi-commit comparison), `ghidra`, and `ida` (`--ida /path/to/idat64`).
   - Measure wall time, CPU time, **peak RSS** (Windows Job Objects + Linux cgroups), `--repeat 3` median.
   - Tier 1 ground-truth accuracy + Tier 2 structural quality (`goto`s, `__unknown`, named-call %, semantic identifier %, typed fields, tokens/casts) + opt-in Tier 3 blind LLM A/B judge (default off).
   - Run on SQLite (ELF & PE) + OpenTTD/Godot (plus DecompileBench/DecBench) to get real `fast-decomp` vs Ghidra vs IDA Pro numbers.
4. **Update fork `README.md`** with concise speed headline (`200–540× faster than Ghidra on whole-program x86-64 decompilation.`, plus measured IDA multiple once benchmarked).
5. **Scale & output quality next wave (P3)**:
   - Large-binary scaling (persistent disk cache, demand-first `serve`, peak RSS optimization for 500k+ function binaries).
   - SAILR-style compiler-aware structuring (`fd-structure` / `fd-opt`) + complex/flattened CFG & opaque-predicate simplification.
   - Broader static library signatures (`fd-libid`) and Win32/COM types (`fd-libdata`).
   - Evaluate merging/porting 32-bit x86 (IA-32) support from `philpax/fast-decomp`.
   - Explore `--compilable` C export mode for round-trip recompilation matching (RSR / normalized CFG GED).
   - Keep `fast-decomp` strictly static; integrate dynamic tools (e.g., Frida) externally via `serve` / `mcp` / `annotate` (`.fdproj`).
