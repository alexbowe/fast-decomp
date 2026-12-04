# Fork Roadmap & Research Notes

Prioritized engineering backlog, product positioning, licensing notes, and research for `alexbowe/fast-decomp` (tracking `DimitriFourny/fast-decomp`).

---

## 0. Positioning & Licensing

### Target Market
**Agentic decompilation of large, complex binaries** (hundreds of MB to 1 GB+, 100k–1M+ functions, heavily optimized C++/Delphi/legacy code, and complex/obfuscated control flow). At this scale, cold-start wall time, peak RSS memory, incremental on-demand latency, and resistance to messy CFGs directly determine whether an AI agent can explore a binary effectively.

### License & Commercial Use
- **`fast-decomp` core:** **MIT License** ([LICENSE](../LICENSE)) — permits commercial use, modification, proprietary forks, and selling binaries/services, provided copyright and license notices are preserved.
- **Rust dependencies (`Cargo.lock`):** All permissive (**MIT**, **Apache-2.0**, and **MIT/NCSA** for `msvc-demangler`). Include their notices in binary distributions.
- **Data provenance items to review before commercial redistribution** (see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md); not legal advice):
  1. Five Darwin-only files in `crates/fd-libdata/data/open-decomp/` (`c.txt`, `posix.txt`, `corefoundation.txt`, `types-darwin-arm64.txt`, `darwin.txt`) derived from macOS SDK headers — unused for x86-64 PE/ELF and removable with zero x86-64 output change.
  2. `crates/fd-libid/data/msvc/*.libsig` derived from Microsoft runtime DLLs/PDBs — already isolated behind the `msvc-signatures` Cargo feature so commercial builds can disable or replace them with clean-room signatures.

---

## 1. Upstream PRs (Active)

All 8 PRs are branched cleanly off `DimitriFourny/fast-decomp:main` and merged together on `alexbowe/fast-decomp:main`:

| PR | Branch | Summary |
| --- | --- | --- |
| [#3](https://github.com/DimitriFourny/fast-decomp/pull/3) | `fd/unshift-switch` | Unshift normalised `switch (v - C)` selectors (`fd-emit`) |
| [#4](https://github.com/DimitriFourny/fast-decomp/pull/4) | `fd/code-section-strings` | Recognise headered `StrRec` UTF-16LE/UTF-8 literals in `.text` (`fd-data`, `fd-pipeline`) |
| [#5](https://github.com/DimitriFourny/fast-decomp/pull/5) | `fd/library-constant-args` | Annotate constant POSIX/Win32 API flags from `fd-libdata` (`fd-emit`, `fd-pipeline`) |
| [#6](https://github.com/DimitriFourny/fast-decomp/pull/6) | `fd/delphi-vmt-rtti` | Native 64-bit Delphi VMT + RTTI recovery (hierarchy, sizes, `Destroy`, `TObject` slots, `vmtMethodTable`, `vmtFieldTable`, `vmtTypeInfo` getters/setters/backing fields, `vmtDynamicTable` `WM_*`/`CM_*`/`CN_*` handlers) |
| [#7](https://github.com/DimitriFourny/fast-decomp/pull/7) | `fd/stack-struct-types` | Coalesce typed stack structs from library prototypes (`fd-emit`, `fd-pipeline`) |
| [#8](https://github.com/DimitriFourny/fast-decomp/pull/8) | `fd/opt-store-load-forward` | Intra-block exact store-to-load & redundant-load forwarding (`fd-opt`, `fd-analysis`) |
| [#9](https://github.com/DimitriFourny/fast-decomp/pull/9) | `fd/emit-short-circuit-if` | Fuse materialized boolean diamonds into short-circuit `&&` / `||` (`fd-emit`) |
| [#10](https://github.com/DimitriFourny/fast-decomp/pull/10) | `fd/perf-interface-classflow` | Sparse `Relevance` masks, `block_kills` cache, CSR `classflow`, overlapped teardown (~13–14% wall-time cut, byte-identical output) |

---

## 2. Next Engineering Priorities

### P1 — Build & Runtime Speedups (Low Risk, ~20–35% Faster)
- **PGO (`-C profile-generate` / `llvm-profdata merge` / `-C profile-use`)** on top of `--profile bench-max` (`lto = "fat"`, `codegen-units = 1`, `-C target-cpu=native`). Expected gain: ~10–20% on branch-heavy IR/emit loops.
- **Optional allocator feature (`--features mimalloc`)** for Windows builds, where the default NT heap serializes concurrent `HeapAlloc`/`HeapFree` across threads. Expected gain: ~10–25% on Windows.
- **`panic = "abort"`** in `bench-max` (~2–5% smaller code / better icache).
- *Architectural note on chasing the ~30–60 ms decode/bandwidth floor:* Redesigning serial phases (`discover`, `classflow` rounds, `merge types`, bottom-up call-graph scheduling) to shave 0.5 s → 0.2 s on medium binaries is high risk (threatens thread-count determinism) and low ROI. For **very large binaries (500 MB–1 GB+, 500k+ functions)**, the right architectural multipliers instead are:
  - **Persistent on-disk analysis cache** (reopening a huge binary in milliseconds instead of re-running discovery/classflow every session).
  - **Demand-first / lazy `serve` startup** (answer agent queries on target functions immediately without blocking on every cold leaf function).
  - **Peak RSS reduction** (keep memory flat/bounded on 500k+ function binaries — tracked by the benchmark harness).

### P2 — Cross-Platform Benchmark & Eval Harness (`scripts/bench/`)
Extend `scripts/bench/` (currently Linux-only `systemd-run` + hardcoded corpus + Ghidra only) into a generic, cross-platform (Windows + Linux) benchmark & quality-eval CLI suitable for both public comparisons and an autonomous agent optimization loop:
- **Generic suite inputs:** accept local binaries, directories, `.zip`/`.tar.gz` archives, or URLs (+ SHA-256) in a `suite.toml` manifest; auto-pair `.pdb`/`.dwp` ground truth and produce stripped inputs.
- **Pluggable tool adapters:**
  - `fast-decomp` (any commit/build/flags, e.g. `fd-main` vs `fd-ours`)
  - `ghidra` (`analyzeHeadless` + `ParallelDecompiler`)
  - `ida` (`idat64` + batch IDAPython decompile script, enabled when `--ida` path is configured)
  - `binja` (optional headless adapter)
- **Performance & memory metrics (median of `--repeat 3`):** wall time, process CPU time, **peak RSS** (Windows Job Objects / `GetProcessMemoryInfo`; Linux cgroups / `getrusage`), first-function latency, thread-count determinism.
- **Useful quality metrics (no vanity metrics):**
  - *Tier 1 (Ground truth, when PDB/DWARF/unstripped twin exists):* function discovery precision/recall, parameter-count accuracy, `void` accuracy, class/vcall recovery rate, `selfcheck` behavioral pass rate.
  - *Tier 2 (Any binary, fast/offline for agent inner loop):* `goto`s per 100 functions, `__unknown` count, unresolved indirect jumps, named-call %, semantic (non-placeholder) identifier %, typed field access % vs raw pointer-offset derefs, tokens/casts per machine instruction.
  - *Tier 3 (Opt-in blind A/B LLM judge):* deterministic stratified sample matched by entry VA, stripped of tool banners, scored on correctness (hard penalty for dropped args/wrong branches), completeness, readability, and pairwise win rate with Wilson CI. Default: off (configurable via `--judge-cmd`).
- **Benchmark suites to incorporate:** SQLite, Lua, OpenTTD, Godot (existing corpus), plus **DecompileBench** and **DecBench** tasks (CFG Graph Edit Distance, DWARF type precision, and recompilation matching when applicable).
- *Metrics explicitly skipped:* raw identifier Shannon entropy (redundant with semantic identifier %) and compression-ratio Kolmogorov proxies (hard to act on compared to direct token/cast/`goto` counts).

### P3 — Output Quality Beyond Both IDA Pro & Ghidra (While Staying Fast)
1. **SAILR-style compiler-aware structuring** (USENIX Security): invert common compiler jump-threading / loop-inversion / tail-duplication patterns to cut remaining `goto`s cleanly.
2. **Broader static library signatures (`fd-libid`)**: MSVC CRT/STL across toolsets, MinGW/glibc/musl, and Delphi RTL (`System`, `SysUtils`, `Classes`).
3. **Expanded system/COM/Win32 type libraries (`fd-libdata`)**: richer structs, enums, and COM vtable interfaces.
4. **x87 + AVX-512 + inline EH (`try`/`catch`/`finally`)**: remove remaining `__unknown(...)` effects and reunite Windows SEH/C++ funclets with their parent function.
5. **Deterministic idiomatic naming**: rule-based names for loop counters (`i`/`n`), API-derived buffer/length/status vars, and common helper patterns (zero LLM latency).
6. **Optional compilable-C mode (`--compilable`)**: emit valid C with a minimal prelude so round-trip **Re-compile Success Rate (RSR)** and normalized asm/CFG similarity (`objdiff`-style) can be measured automatically.
7. **Complex / hardened binary resilience** (for large & heavily transformed code):
   - Control-flow unflattening (state-machine dispatcher detection & edge recovery).
   - Opaque predicate folding & dead-branch elimination (`fd-opt`).
   - Stronger indirect-jump / jump-table recovery and virtual-call resolution on huge binaries.
   - Graceful handling of massive functions (avoiding size cut-offs where possible, bounding per-function memory).

---

## 3. Ecosystem & Fork Research

### Active Forks of `DimitriFourny/fast-decomp`
- **`alexbowe/fast-decomp`:** 8 upstream PRs (#3–#10) covering Delphi 64-bit VMT/RTTI, `.text` strings, switch unshifting, Win32/POSIX flag comments, typed stack structs, store-to-load forwarding, short-circuit `if` fusion, and performance speedups.
- **`philpax/fast-decomp`:** 32-bit x86 (IA-32) PE32 & ELF32 support (moving ESP, `cdecl`/`stdcall`/`thiscall`/`fastcall`, x87 state, VC8 EH, signature-0 RTTI, Win32 layout, 19 PE32 fixtures; started from a patch by `trixnz`). High-value candidate to evaluate/merge for 32-bit Windows coverage.
- **`coah80/fast-decomp`:** Xbox 360 (`XEX2` loader + PowerPC/VMX128 lifter). Niche; out of scope unless targeting console binaries.

### Notable Decompilers & Evaluation Research
- **SAILR (`angr`):** compiler-aware structuring that removes spurious `goto`s — top algorithmic idea to borrow.
- **rev.ng:** QEMU TCG frontend (for multi-arch lifting) + LLVM IR passes; strong automatic data-structure recovery and valid re-compilable C output (trade-off: much slower than `fast-decomp`).
- **dewolf:** human-comprehension-first academic decompiler; good reference for readability idioms where breaking strict 1:1 assembly mirroring helps.
- **DecompileBench & DecBench (2025–2026):** large-scale real-world evaluation suites combining CFG GED, DWARF type accuracy, recompilation bytematch (RSR), fuzzing coverage equivalence (CER), and calibrated LLM-as-a-Judge.
- **Dynamic instrumentation (e.g., Frida):** keep out of `fast-decomp`'s static core; integrate via `fast-decomp serve` / `mcp` / `annotate` (`.fdproj`) so runtime-observed types/vtables feed cleanly into static output.
