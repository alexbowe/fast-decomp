# fast-decomp and IDA Pro 9.3, measured

This page compares fast-decomp with **IDA Professional 9.3** and the **Hex-Rays Decompiler
(v9.3.0.260213)** on the same stripped x86-64 Windows PE binaries, using maximum multi-core
configuration for both tools.

## Summary

Measured on an **AMD Ryzen 9 9950X3D** (16 physical cores / 32 logical threads), 64 GB RAM,
Windows 11. Runs were executed strictly sequentially on an idle machine with a warmed page cache.

Because IDA Pro 9.3 has no built-in multithreading flag for headless auto-analysis or
`ida_hexrays.decompile_many`, plain single-process `idat` uses only one core. To give IDA its
fastest possible multi-core throughput without changing its output, the benchmark runs
auto-analysis once with `-P` (uncompressed `.i64`, skipping zlib compression), copies the `.i64`
per shard, and runs **16 parallel `idat` workers** over disjoint `uvalvec_t` function subsets.
Peak memory is measured with a shared Windows Job Object covering all concurrent processes.

| Binary | Size | IDA Pro 9.3 (16 parallel workers): wall, peak RSS, funcs | fast-decomp (`bench-max`, 32t): wall (median of 3), peak RSS, funcs | Speedup (vs 16w IDA) |
| --- | ---: | --- | --- | ---: |
| Ninja 1.12.1 (`ninja.exe`, MSVC) | 0.54 MB | 8.19 s, 2.1 GB, 1,105 | 0.26 s, 117 MB, 2,115 | **31×** |
| SQLite 3.54.1 (`sqlite3.exe`, MSVC) | 4.10 MB | 105.88 s, 3.5 GB, 9,091 | 0.57 s, 337 MB, 12,633 | **186×** |
| SuperMemo 20 (`sm20.exe`, Delphi) | 26.64 MB | 148.14 s, 8.6 GB, 45,929 | 1.24 s, 479 MB, 55,066 | **119×** |
| OpenTTD 14.1 (`openttd.exe`, MSVC) | 14.41 MB | 148.76 s, 9.4 GB, 85,248 | 1.50 s, 569 MB, 112,486 | **99×** |

For reference, standard **single-process** IDA Pro 9.3 (`idat -A -c` + `decompile_many`, excluding
IDB save via `DBFL_KILL`) took **19.37 s** on `ninja.exe` (73× slower than fast-decomp) and
**~445 s** (`76 s` auto-analysis + `359 s` `decompile_many`) on `sm20.exe` (**~358× slower**).

### Phase breakdown (16-worker IDA vs fast-decomp)

| Binary | IDA analyze + `-P` `.i64` | IDA `.i64` copy | IDA 16-shard decompile (min / med / max shard) | fast-decomp export (in-mem `bench`) |
| --- | ---: | ---: | --- | --- |
| `ninja.exe` | 3.93 s | 0.07 s | 4.18 s (0.63 / 0.90 / 2.69 s) | 0.26 s (0.11 s) |
| `sqlite3.exe` | 18.96 s | 0.23 s | 86.68 s (10.60 / 17.16 / 84.63 s) | 0.57 s (0.34 s) |
| `sm20.exe` | 56.51 s | 0.97 s | 90.63 s (25.55 / 29.77 / 83.93 s) | 1.24 s (0.87 s) |
| `openttd.exe` | 85.87 s | 2.04 s | 60.81 s (35.71 / 38.34 / 53.86 s) | 1.50 s (1.01 s) |

Two serial bottlenecks cap multi-process IDA scaling even on 16+ cores:

1. **Single-threaded auto-analysis:** On `openttd.exe`, IDA's initial auto-analysis alone takes
   `85.9 s` (57× longer than fast-decomp's entire end-to-end export); on `sm20.exe`, `56.5 s`
   (45× longer).
2. **Per-function stragglers:** On `sqlite3.exe`, 15 of 16 IDA shards finished in `10.6–17.2 s`,
   while a single shard spent `84.6 s` on SQLite's large monolithic VM/parser functions. Even
   against an idealized straggler-free 16-core IDA (`~36 s`), fast-decomp (`0.57 s`) is still
   ~63× faster.

## Output quality on matched functions

All structural counts below are computed strictly over **common entry VAs** decompiled by both
tools on the exact same binary:

| Binary | Matched VAs | Lines / fn (FD / IDA) | `goto`s / 100 fns (FD / IDA) | Named fns (FD / IDA) | Struct `->` / fn (FD / IDA) | Failed fns (FD / IDA) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ninja.exe` | 1,094 | 61.0 / 55.0 | **61.1** / 91.9 | **77 (7.0%)** / 26 (2.4%) | **6.59** / 0.13 | **0** / 0 |
| `sqlite3.exe` | 8,766 | **79.1** / 80.8 | **140.8** / 175.5 | **460 (5.2%)** / 22 (0.3%) | **9.90** / 0.03 | **0** / 4 |
| `sm20.exe` | 44,956 | 42.9 / 40.7 | **18.5** / 20.8 | **11,066 (24.6%)** / 19 (0.0%) | **2.25** / 0.02 | **0** / 6 |
| `openttd.exe` | 84,846 | 35.4 / **27.4** | **13.6** / 17.8 | **5,918 (7.0%)** / 226 (0.3%) | **3.12** / 0.01 | **0** / 31 |

### Where fast-decomp is ahead

- **Whole-program speed and memory:** 31–186× faster than 16-worker parallel IDA Pro 9.3, using
  10–18× less peak memory, while decompiling 20–91% more functions (IDA's `decompile_many` skips
  FLIRT `FUNC_LIB` functions and default PE analysis misses Delphi RTTI/vtable methods).
- **Control-flow structuring and zero failures:** 11–34% fewer `goto`s per 100 matched functions
  across all four binaries, cleaner ternaries on `cmov` chains, and 0 decompilation failures (vs.
  41 in IDA across the four binaries).
- **Automatic C++/Delphi class, vtable, and struct recovery:** Without plugins or symbols,
  fast-decomp recovers Delphi RTTI/VMT methods (`TToolBar__WM_KeyDown`, `TImportMailDlg__PickArchiveClick`),
  MSVC RTTI/vtable methods (`MAP8ChunkHandler__vf1`), clean `VCALL(...)` syntax, and struct field
  accesses (`this->f0x500_64`), where default IDA emits unnamed `sub_*` functions and raw offset
  casts (`*(_QWORD *)(a1 + 1280)`).
- **Proven call arguments:** On matched functions inspected side-by-side (e.g., `openttd.exe`
  `0x1406bbc00`), fast-decomp preserves all proven arguments (`sub_1406bbb10(a1, a2)`) where IDA's
  guessed prototype occasionally drops an argument (`sub_1406BBB10(a1)`).

### Where IDA Pro / Hex-Rays is ahead

- **Tighter, more idiomatic C expressions:** On C++ (`openttd.exe`), IDA's output averages 23%
  fewer lines per function. Hex-Rays folds `for` loops, array indexing (`byte_140EED8A0[i]` vs.
  `*(uint8_t *)(g_140eed8a0 + v2)`), compound assignments (`&= ~2u`), sign checks (`v6 < 0` vs.
  `(v3 - v6) >> 31`), and strips `__chkstk()` / stack-home copies more cleanly.
- **Type libraries and FLIRT:** IDA ships decades of compiler FLIRT signatures and OS/SDK type
  libraries (e.g., `mssdk64_win7` automatically typed 771 Win32 APIs on `sm20.exe`).
- **Platform breadth and interactivity:** IDA Pro + Hex-Rays is a full interactive GUI reverse
  engineering environment with live debugging, Lumina, x87/AVX-512 support, C++ EH integration,
  and dozens of CPU architectures beyond x86-64.

## Inputs and reproduction

| Binary | Bytes | SHA-256 |
| --- | ---: | --- |
| `ninja.exe` (Ninja 1.12.1 win64) | 569,856 | `68865c3276d449d746cea5065fdec2baf755d7813e161ab04205b0907b2629b8` |
| `sqlite3.exe` (SQLite 3.54.1 win-x64) | 4,296,192 | `3627c4ce2632949ee6d795c92e0a33f68fb30235f0a55a7719f0636414d8e1d3` |
| `openttd.exe` (OpenTTD 14.1 win64) | 15,112,712 | `d8ef27fb59b57a4a0de4829d7a985b44e879679d886ee804acded9b95fd23434` |

Reproduce on the public binaries with `scripts/bench/bench.py`:

```sh
python scripts/bench/bench.py \
    --preset ninja --preset sqlite --preset openttd \
    --ida "C:/Program Files/IDA Professional 9.3" --ida-workers 16
```
