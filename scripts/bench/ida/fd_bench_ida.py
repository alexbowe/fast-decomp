"""Headless IDAPython batch benchmark script for fast-decomp/scripts/bench/bench.py.

Invoked by idat / idat64 via:
  idat -A -c -L<ida.log> -S"fd_bench_ida.py <out_dir> [shard_index shard_total]" <binary>

Modes:
  - Full mode (no shard args):
      1. Waits for auto-analysis (`ida_auto.auto_wait()`), timestamps it.
      2. Runs Hex-Rays native C++ `decompile_many(out_c, None, VDRUN_NEWFILE | VDRUN_SILENT | VDRUN_STATS)`.
      3. Writes `ida_meta.json` (version, phase timings, function counts, output size).
  - Analysis-only mode (`shard_index == "analyze"`):
      1. Waits for auto-analysis, dumps non-lib function EAs to `func_eas.json` and `ida_meta.json`.
      2. Saves `.i64` normally so parallel worker shards can decompile disjoint function subsets.
  - Shard worker mode (`shard_index` and `shard_total` integers):
      1. Opens an already-analyzed `.i64` (no auto-analysis needed).
      2. Reads `func_eas.json`, slices `eas[idx::total]`, builds `ida_pro.uvalvec_t`, calls native C++ `decompile_many`.
      3. Writes `shard_<idx>.json` and exits without saving `.i64`.
"""

import json
import os
import sys
import time

import ida_auto
import ida_funcs
import ida_hexrays
import ida_kernwin
import ida_loader
import ida_pro


def collect_functions():
    total = ida_funcs.get_func_qty()
    lib = 0
    thunk = 0
    nonlib_eas = []
    for i in range(total):
        f = ida_funcs.getn_func(i)
        if not f:
            continue
        is_lib = bool(f.flags & ida_funcs.FUNC_LIB)
        if is_lib:
            lib += 1
        else:
            nonlib_eas.append(int(f.start_ea))
        if f.flags & ida_funcs.FUNC_THUNK:
            thunk += 1
    return total, lib, thunk, nonlib_eas


def main():
    env_cfg = os.environ.get("FD_BENCH_IDA_ARGS")
    if env_cfg:
        cfg = json.loads(env_cfg)
        out_dir = cfg["out_dir"]
        mode = str(cfg.get("mode", "full"))
        shard_total_arg = str(cfg.get("shard_total", ""))
    else:
        argv = list(getattr(sys, "argv", []))
        try:
            import idc
            if hasattr(idc, "ARGV") and len(idc.ARGV) >= 2:
                argv = list(idc.ARGV)
        except Exception:
            pass
        if len(argv) < 2:
            ida_pro.qexit(2)
            return
        out_dir = argv[1]
        mode = argv[2] if len(argv) >= 3 else "full"
        shard_total_arg = argv[3] if len(argv) >= 4 else ""
    os.makedirs(out_dir, exist_ok=True)

    t_script_start = time.perf_counter()
    t_script_wall = time.time()

    if mode in ("full", "analyze"):
        ida_auto.auto_wait()
        t_analysis_done = time.perf_counter()
        t_analysis_wall = time.time()

        total_funcs, lib_funcs, thunk_funcs, nonlib_eas = collect_functions()
        hr_ok = bool(ida_hexrays.init_hexrays_plugin())
        hr_ver = ida_hexrays.get_hexrays_version() if hr_ok else "unavailable"

        meta = {
            "mode": mode,
            "ida_version": ida_kernwin.get_kernel_version(),
            "hexrays_version": hr_ver,
            "hexrays_ok": hr_ok,
            "t_script_wall": t_script_wall,
            "t_analysis_wall": t_analysis_wall,
            "analysis_in_script_s": t_analysis_done - t_script_start,
            "total_funcs": total_funcs,
            "lib_funcs": lib_funcs,
            "thunk_funcs": thunk_funcs,
            "nonlib_funcs": len(nonlib_eas),
        }
        meta_path = os.path.join(out_dir, "ida_meta.json")
        with open(meta_path, "w", encoding="utf-8") as fp:
            json.dump(meta, fp, indent=2)

        if mode == "analyze":
            with open(os.path.join(out_dir, "func_eas.json"), "w", encoding="utf-8") as fp:
                json.dump(nonlib_eas, fp)
            # Let IDA save .i64 cleanly on exit so worker shards can load it
            ida_pro.qexit(0)
            return

        # Full single-process decompile_many
        out_c = os.path.join(out_dir, "ida.c")
        t_decomp_start = time.perf_counter()
        decomp_ok = False
        if hr_ok:
            flags = (
                ida_hexrays.VDRUN_NEWFILE
                | ida_hexrays.VDRUN_SILENT
                | ida_hexrays.VDRUN_STATS
            )
            decomp_ok = bool(ida_hexrays.decompile_many(out_c, None, flags))
        t_decomp_done = time.perf_counter()
        t_decomp_wall = time.time()

        meta.update({
            "decomp_ok": decomp_ok,
            "t_decomp_wall": t_decomp_wall,
            "decompile_many_s": t_decomp_done - t_decomp_start,
            "out_c_bytes": os.path.getsize(out_c) if os.path.exists(out_c) else 0,
        })
        with open(meta_path, "w", encoding="utf-8") as fp:
            json.dump(meta, fp, indent=2)

        # Abandon IDB on exit so IDA isn't penalized for saving .i64 in pure binary->C mode
        try:
            ida_loader.set_database_flag(ida_loader.DBFL_KILL)
        except Exception:
            pass
        ida_pro.qexit(0)
        return

    # Parallel shard worker mode
    shard_idx = int(mode)
    shard_total = int(shard_total_arg)
    eas_path = os.path.join(out_dir, "func_eas.json")
    with open(eas_path, "r", encoding="utf-8") as fp:
        all_eas = json.load(fp)
    my_eas = all_eas[shard_idx::shard_total]

    hr_ok = bool(ida_hexrays.init_hexrays_plugin())
    out_c = os.path.join(out_dir, f"shard_{shard_idx}.c")
    t_decomp_start = time.perf_counter()
    decomp_ok = False
    if hr_ok and my_eas:
        vec = ida_pro.uvalvec_t()
        for ea in my_eas:
            vec.push_back(ea)
        flags = ida_hexrays.VDRUN_NEWFILE | ida_hexrays.VDRUN_SILENT
        decomp_ok = bool(ida_hexrays.decompile_many(out_c, vec, flags))
    t_decomp_done = time.perf_counter()

    shard_meta = {
        "shard_idx": shard_idx,
        "shard_total": shard_total,
        "func_count": len(my_eas),
        "decomp_ok": decomp_ok,
        "decompile_many_s": t_decomp_done - t_decomp_start,
        "out_c_bytes": os.path.getsize(out_c) if os.path.exists(out_c) else 0,
    }
    with open(os.path.join(out_dir, f"shard_{shard_idx}.json"), "w", encoding="utf-8") as fp:
        json.dump(shard_meta, fp, indent=2)

    try:
        ida_loader.set_database_flag(ida_loader.DBFL_KILL)
    except Exception:
        pass
    ida_pro.qexit(0)


if __name__ == "__main__":
    main()
