#!/usr/bin/env python3
"""Cross-platform (Windows + Linux) whole-program decompiler benchmark runner.

Runs fast-decomp and whichever optional reference decompilers you provide
(`--ida <path>` and/or `--ghidra <path>`) on any binary (`--binary <path>`)
or official upstream README benchmark preset (`--preset sqlite`, `openttd`,
`ninja`, `godot`), configuring every decompiler for maximum multi-core speed.

Examples:
  # Benchmark fast-decomp vs multi-core IDA Pro on custom binaries + SQLite:
  python scripts/bench/bench.py \
      --binary path/to/sm20.exe --preset sqlite --preset openttd \
      --ida "C:/Program Files/IDA Professional 9.3"

  # Benchmark fast-decomp vs both IDA Pro and Ghidra on SQLite:
  python scripts/bench/bench.py \
      --preset sqlite \
      --ida "C:/Program Files/IDA Professional 9.3" \
      --ghidra "C:/ghidra_12.2" --java "C:/Program Files/Eclipse Adoptium/jdk-25"

  # Include single-process IDA alongside multi-core sharded IDA:
  python scripts/bench/bench.py \
      --preset sqlite --ida "C:/Program Files/IDA Professional 9.3" --ida-single
"""

import argparse
import concurrent.futures
import ctypes
import ctypes.wintypes as wintypes
import hashlib
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import threading
import time
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
IDA_SCRIPT = os.path.join(HERE, "ida", "fd_bench_ida.py")


# ---------------------------------------------------------------------------
# Official Upstream Benchmark Presets (Windows x64)
# ---------------------------------------------------------------------------

PRESETS = {
    "ninja": {
        "desc": "Ninja 1.12.1 (MSVC x64 PE, ~0.5 MB)",
        "url": "https://github.com/ninja-build/ninja/releases/download/v1.12.1/ninja-win.zip",
        "exe_name": "ninja.exe",
    },
    "sqlite": {
        "desc": "SQLite 3 CLI (official Windows x64 PE, ~2.4 MB)",
        "url": "auto:sqlite",
        "exe_name": "sqlite3.exe",
    },
    "openttd": {
        "desc": "OpenTTD 14.1 (MSVC C++ x64 PE, ~15 MB — upstream README benchmark)",
        "url": "https://cdn.openttd.org/openttd-releases/14.1/openttd-14.1-windows-win64.zip",
        "exe_name": "openttd.exe",
    },
    "godot": {
        "desc": "Godot 4.3 editor (mingw C++ x64 PE, ~133 MB — upstream README benchmark)",
        "url": "https://github.com/godotengine/godot/releases/download/4.3-stable/Godot_v4.3-stable_win64.exe.zip",
        "exe_name": "Godot_v4.3-stable_win64.exe",
    },
}


def resolve_preset(name, corpus_dir):
    info = PRESETS[name]
    dest = os.path.join(corpus_dir, name)
    for root, _, files in os.walk(dest) if os.path.isdir(dest) else []:
        for fn in files:
            if fn.lower() == info["exe_name"].lower():
                return os.path.join(root, fn)

    os.makedirs(dest, exist_ok=True)
    url = info["url"]
    if url == "auto:sqlite":
        with urllib.request.urlopen("https://www.sqlite.org/download.html", timeout=30) as resp:
            html = resp.read().decode("utf-8", errors="replace")
        m = re.search(r"\d{4}/sqlite-tools-win-x64-\d+\.zip", html)
        if not m:
            sys.exit("bench.py: could not locate sqlite-tools-win-x64 zip on sqlite.org/download.html")
        url = "https://www.sqlite.org/" + m.group(0)

    zip_path = os.path.join(dest, f"{name}.zip")
    print(f"[preset:{name}] Downloading {url} ...")
    urllib.request.urlretrieve(url, zip_path)
    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall(dest)
    os.remove(zip_path)

    for root, _, files in os.walk(dest):
        for fn in files:
            if fn.lower() == info["exe_name"].lower():
                return os.path.join(root, fn)
    sys.exit(f"bench.py: downloaded preset '{name}' but did not find {info['exe_name']} in {dest}")


# ---------------------------------------------------------------------------
# Cross-platform Peak RSS & Wall/CPU Measurement
# ---------------------------------------------------------------------------

if sys.platform == "win32":
    _KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [(f, ctypes.c_uint64) for f in (
            "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
            "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
        )]

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    class _JOBOBJECT_BASIC_ACCOUNTING_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("TotalUserTime", ctypes.c_int64),
            ("TotalKernelTime", ctypes.c_int64),
            ("ThisPeriodTotalUserTime", ctypes.c_int64),
            ("ThisPeriodTotalKernelTime", ctypes.c_int64),
            ("TotalPageFaultCount", wintypes.DWORD),
            ("TotalProcesses", wintypes.DWORD),
            ("ActiveProcesses", wintypes.DWORD),
            ("TotalTerminatedProcesses", wintypes.DWORD),
        ]

    _KERNEL32.CreateJobObjectW.restype = wintypes.HANDLE
    _KERNEL32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    _KERNEL32.QueryInformationJobObject.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
    ]
    _KERNEL32.CloseHandle.argtypes = [wintypes.HANDLE]


def _win_query_job(job):
    peak_rss = None
    cpu_s = None
    if not job:
        return peak_rss, cpu_s
    ext = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    if _KERNEL32.QueryInformationJobObject(job, 9, ctypes.byref(ext), ctypes.sizeof(ext), None):
        peak_rss = int(ext.PeakJobMemoryUsed)
    acct = _JOBOBJECT_BASIC_ACCOUNTING_INFORMATION()
    if _KERNEL32.QueryInformationJobObject(job, 1, ctypes.byref(acct), ctypes.sizeof(acct), None):
        cpu_s = (acct.TotalUserTime + acct.TotalKernelTime) / 1e7
    return peak_rss, cpu_s


def process_rss_bytes(pid):
    """Best-effort live RSS (in bytes) of a running process across Windows, Linux, macOS."""
    if sys.platform == "win32":
        class _PMC(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]
        h = _KERNEL32.OpenProcess(0x0400 | 0x0010, False, pid)
        if not h:
            return None
        try:
            psapi = ctypes.WinDLL("psapi", use_last_error=True)
            pmc = _PMC()
            pmc.cb = ctypes.sizeof(pmc)
            if psapi.GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb):
                return int(pmc.WorkingSetSize)
        finally:
            _KERNEL32.CloseHandle(h)
        return None
    if sys.platform.startswith("linux"):
        try:
            with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        return int(line.split()[1]) * 1024
        except OSError:
            return None
        return None
    try:
        out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True, stderr=subprocess.DEVNULL)
        val = out.strip()
        if val:
            return int(val) * 1024
    except Exception:
        pass
    return None


def _waitstatus_to_returncode(status):
    if hasattr(os, "waitstatus_to_exitcode"):
        return os.waitstatus_to_exitcode(status)
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    if os.WIFSIGNALED(status):
        return -os.WTERMSIG(status)
    return 1


def run_measured(cmd, cwd=None, env=None, timeout=None, shared_job=None):
    own_job = None
    job = shared_job
    if sys.platform == "win32" and job is None:
        own_job = _KERNEL32.CreateJobObjectW(None, None)
        job = own_job

    t0_wall = time.time()
    t0 = time.perf_counter()
    proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if sys.platform == "win32" and job:
        _KERNEL32.AssignProcessToJobObject(job, int(proc._handle))

    timed_out = False
    peak_rss = None
    cpu_s = None

    if sys.platform == "win32":
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            proc.kill()
            stdout, stderr = proc.communicate()
        wall_s = time.perf_counter() - t0
        if own_job:
            peak_rss, cpu_s = _win_query_job(own_job)
            _KERNEL32.CloseHandle(own_job)
    else:
        # Drain stdout/stderr concurrently, then reap with os.wait4() to get exact
        # per-child peak RSS (ru_maxrss) and CPU time (ru_utime + ru_stime) on macOS & Linux.
        out_buf = []
        err_buf = []

        def _drain(stream, dst):
            try:
                dst.append(stream.read())
            finally:
                stream.close()

        t_out = threading.Thread(target=_drain, args=(proc.stdout, out_buf), daemon=True)
        t_err = threading.Thread(target=_drain, args=(proc.stderr, err_buf), daemon=True)
        t_out.start()
        t_err.start()

        timer = None
        if timeout is not None:
            def _on_timeout():
                nonlocal timed_out
                timed_out = True
                try:
                    proc.kill()
                except OSError:
                    pass
            timer = threading.Timer(timeout, _on_timeout)
            timer.daemon = True
            timer.start()

        try:
            _, status, rusage = os.wait4(proc.pid, 0)
            proc.returncode = _waitstatus_to_returncode(status)
            cpu_s = float(rusage.ru_utime + rusage.ru_stime)
            # macOS reports ru_maxrss in bytes; Linux/BSD report it in KiB.
            peak_rss = int(rusage.ru_maxrss) if sys.platform == "darwin" else int(rusage.ru_maxrss) * 1024
        finally:
            if timer is not None:
                timer.cancel()
        t_out.join()
        t_err.join()
        wall_s = time.perf_counter() - t0
        stdout = out_buf[0] if out_buf else ""
        stderr = err_buf[0] if err_buf else ""

    return {
        "exit": proc.returncode,
        "timed_out": timed_out,
        "wall_s": wall_s,
        "t0_wall": t0_wall,
        "cpu_s": cpu_s,
        "peak_rss_bytes": peak_rss,
        "stdout": stdout,
        "stderr": stderr,
    }


# ---------------------------------------------------------------------------
# Tool Discovery & Structural Output Metrics
# ---------------------------------------------------------------------------

def resolve_fd(path):
    if path:
        return path
    exe = "fast-decomp.exe" if sys.platform == "win32" else "fast-decomp"
    for prof in ("bench-max", "release"):
        cand = os.path.join(REPO, "target", prof, exe)
        if os.path.isfile(cand):
            return cand
    found = shutil.which("fast-decomp")
    if found:
        return found
    sys.exit("bench.py: could not locate fast-decomp binary; pass --fd PATH")


def resolve_ida(path):
    if os.path.isfile(path):
        return path
    names = ["idat.exe", "idat64.exe"] if sys.platform == "win32" else ["idat", "idat64"]
    for name in names:
        cand = os.path.join(path, name)
        if os.path.isfile(cand):
            return cand
    sys.exit(f"bench.py: could not locate idat/idat64 inside {path}")


def resolve_ghidra(path):
    if os.path.isfile(path):
        return path
    name = "analyzeHeadless.bat" if sys.platform == "win32" else "analyzeHeadless"
    cand = os.path.join(path, "support", name)
    if os.path.isfile(cand):
        return cand
    sys.exit(f"bench.py: could not locate {cand}")


def warm_page_cache(path):
    with open(path, "rb") as f:
        while f.read(1 << 20):
            pass


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def analyze_c_output(c_path, kind):
    """Lightweight Tier-2 structural quality counters on single-file C output."""
    if not os.path.isfile(c_path):
        return {}
    size_bytes = os.path.getsize(c_path)
    lines = 0
    funcs = 0
    gotos = 0
    unknowns = 0
    errors = 0
    with open(c_path, "r", encoding="utf-8", errors="replace") as f:
        for ln in f:
            lines += 1
            if kind == "fd" and ln.startswith("// 0x"):
                funcs += 1
            elif kind == "ida" and ln.startswith("//----- ("):
                funcs += 1
            elif kind == "ghidra" and ln.startswith("//@@FDBENCH "):
                funcs += 1
            if "goto " in ln:
                gotos += 1
            if "__unknown(" in ln or "JUMPOUT(" in ln or "halt_baddata(" in ln:
                unknowns += 1
            if kind == "ida" and ("decompilation failed" in ln.lower() or ln.startswith("#error")):
                errors += 1
            elif kind == "fd" and ("/* decompile failed" in ln or "/* skipped" in ln):
                errors += 1
    return {
        "bytes": size_bytes,
        "lines": lines,
        "funcs_printed": funcs,
        "gotos": gotos,
        "gotos_per_100_funcs": round(100.0 * gotos / funcs, 2) if funcs else 0.0,
        "unknown_or_jumpout": unknowns,
        "errors": errors,
    }


# ---------------------------------------------------------------------------
# Tool Runners
# ---------------------------------------------------------------------------

def bench_fast_decomp(fd_bin, binary, out_dir, jobs, repeat, label="fast-decomp", tag="fd"):
    runs = []
    out_c = os.path.join(out_dir, f"{tag}.c")
    for _ in range(repeat):
        if os.path.exists(out_c):
            os.remove(out_c)
        warm_page_cache(binary)
        cmd = [fd_bin, "export", binary, "--out", out_c, "--single-file", "--no-project"]
        if jobs:
            cmd += ["--jobs", str(jobs)]
        res = run_measured(cmd)
        runs.append(res)
    walls = [r["wall_s"] for r in runs]
    cpus = [r["cpu_s"] for r in runs if r["cpu_s"] is not None]
    peaks = [r["peak_rss_bytes"] for r in runs if r["peak_rss_bytes"] is not None]
    bench_cmd = [fd_bin, "bench", binary, "--json", "--no-project"]
    if jobs:
        bench_cmd += ["--jobs", str(jobs)]
    b = run_measured(bench_cmd)
    bench_json = None
    try:
        bench_json = json.loads(b["stdout"])
    except Exception:
        pass
    stats = analyze_c_output(out_c, "fd")
    out_sha = sha256_file(out_c) if os.path.isfile(out_c) else None
    return {
        "tool": label,
        "binary": fd_bin,
        "jobs": jobs or os.cpu_count(),
        "wall_s": round(statistics.median(walls), 3),
        "wall_s_runs": [round(x, 3) for x in walls],
        "cpu_s": round(statistics.median(cpus), 3) if cpus else None,
        "bench_inmem_s": round(b["wall_s"], 3),
        "peak_rss_mb": round(max(peaks) / (1024 * 1024), 1) if peaks else None,
        "output": stats,
        "out_c": out_c,
        "out_sha256": out_sha,
        "phases": bench_json.get("phases") if isinstance(bench_json, dict) else None,
    }


def check_determinism(fd_bin, binary, out_dir, jobs):
    """Verify byte-for-byte determinism between --jobs 1 and --jobs N."""
    par_jobs = jobs if jobs and jobs > 1 else max(2, os.cpu_count() or 2)
    out_1 = os.path.join(out_dir, "det_j1.c")
    out_n = os.path.join(out_dir, f"det_j{par_jobs}.c")
    for p in (out_1, out_n):
        if os.path.exists(p):
            os.remove(p)
    r1 = run_measured([fd_bin, "export", binary, "--out", out_1, "--single-file", "--no-project", "--jobs", "1"])
    rn = run_measured([fd_bin, "export", binary, "--out", out_n, "--single-file", "--no-project", "--jobs", str(par_jobs)])
    sha1 = sha256_file(out_1) if os.path.isfile(out_1) else None
    shan = sha256_file(out_n) if os.path.isfile(out_n) else None
    identical = (r1["exit"] == 0 and rn["exit"] == 0 and sha1 is not None and sha1 == shan)
    return {
        "jobs_single": 1,
        "jobs_parallel": par_jobs,
        "single_wall_s": round(r1["wall_s"], 3),
        "parallel_wall_s": round(rn["wall_s"], 3),
        "scaling": round(r1["wall_s"] / rn["wall_s"], 2) if rn["wall_s"] else None,
        "sha256_j1": sha1,
        "sha256_jn": shan,
        "byte_identical": identical,
    }


def bench_serve_latency(fd_bin, binary, jobs, warm_count=10, lazy=False):
    """Measure cold-start info latency, first-function decompile latency, warm p50, and RSS."""
    cmd = [fd_bin, "serve", binary, "--no-project"]
    if lazy:
        cmd.append("--lazy")
    if jobs:
        cmd += ["--jobs", str(jobs)]
    t0 = time.perf_counter()
    proc = subprocess.Popen(
        cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
    )
    req_id = 0

    def _call(op, **params):
        nonlocal req_id
        req_id += 1
        t_req = time.perf_counter()
        proc.stdin.write(json.dumps({"id": req_id, "op": op, **params}) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
        dt_ms = (time.perf_counter() - t_req) * 1e3
        if not line:
            raise RuntimeError(f"serve closed stdout on {op}")
        return json.loads(line), dt_ms

    try:
        info_reply, _ = _call("info")
        cold_info_ms = (time.perf_counter() - t0) * 1e3
        page_reply, _ = _call("functions", limit=100)
        funcs = page_reply.get("result", {}).get("functions", []) if page_reply.get("ok") else []
        ordinary = [f for f in funcs if "import-thunk" not in f.get("flags", [])]
        picks = (ordinary or funcs)[: max(1, warm_count + 1)]

        first_func_ms = None
        warm_ms = []
        for idx, fn in enumerate(picks):
            rep, dt_ms = _call("decompile", address=fn["address"], facts=False)
            if not rep.get("ok"):
                continue
            if first_func_ms is None:
                first_func_ms = (time.perf_counter() - t0) * 1e3
            else:
                warm_ms.append(dt_ms)

        rss_b = process_rss_bytes(proc.pid)
        return {
            "cold_info_ms": round(cold_info_ms, 2),
            "first_func_ms": round(first_func_ms, 2) if first_func_ms is not None else None,
            "warm_decompile_median_ms": round(statistics.median(warm_ms), 2) if warm_ms else None,
            "warm_samples": len(warm_ms),
            "serve_rss_mb": round(rss_b / (1024 * 1024), 1) if rss_b else None,
            "functions": info_reply.get("result", {}).get("functions") if info_reply.get("ok") else None,
        }
    finally:
        try:
            proc.stdin.close()
        except Exception:
            pass
        proc.wait(timeout=15)


def compare_ab(base_res, cand_res):
    """Compare baseline vs candidate fast-decomp runs (deltas + byte-identical check)."""
    def _pct(old, new):
        if old is None or new is None or old == 0:
            return None
        return round(((new - old) / old) * 100.0, 2)

    identical = (
        base_res.get("out_sha256") is not None
        and base_res.get("out_sha256") == cand_res.get("out_sha256")
    )
    b_out = base_res.get("output") or {}
    c_out = cand_res.get("output") or {}
    return {
        "baseline_binary": base_res.get("binary"),
        "candidate_binary": cand_res.get("binary"),
        "wall_delta_pct": _pct(base_res.get("wall_s"), cand_res.get("wall_s")),
        "speedup": round(base_res["wall_s"] / cand_res["wall_s"], 3) if cand_res.get("wall_s") else None,
        "inmem_delta_pct": _pct(base_res.get("bench_inmem_s"), cand_res.get("bench_inmem_s")),
        "cpu_delta_pct": _pct(base_res.get("cpu_s"), cand_res.get("cpu_s")),
        "rss_delta_pct": _pct(base_res.get("peak_rss_mb"), cand_res.get("peak_rss_mb")),
        "byte_identical": identical,
        "funcs_delta": (c_out.get("funcs_printed", 0) - b_out.get("funcs_printed", 0)),
        "lines_delta": (c_out.get("lines", 0) - b_out.get("lines", 0)),
        "gotos_delta": (c_out.get("gotos", 0) - b_out.get("gotos", 0)),
    }


def bench_ida_single(idat_bin, binary, out_dir, timeout_s):
    work = os.path.join(out_dir, "ida_single")
    if os.path.exists(work):
        shutil.rmtree(work)
    os.makedirs(work)
    local_bin = os.path.join(work, os.path.basename(binary))
    shutil.copy2(binary, local_bin)
    warm_page_cache(local_bin)

    log_path = os.path.join(work, "ida.log")
    env = dict(os.environ, FD_BENCH_IDA_ARGS=json.dumps({"out_dir": work, "mode": "full"}))
    cmd = [idat_bin, "-A", "-c", f"-L{log_path}", f"-S{IDA_SCRIPT}", local_bin]
    res = run_measured(cmd, cwd=work, env=env, timeout=timeout_s)

    meta_path = os.path.join(work, "ida_meta.json")
    meta = json.load(open(meta_path, encoding="utf-8")) if os.path.isfile(meta_path) else {}
    load_analysis_s = (meta["t_analysis_wall"] - res["t0_wall"]) if "t_analysis_wall" in meta else None
    decomp_s = meta.get("decompile_many_s")
    no_idb_s = (meta["t_decomp_wall"] - res["t0_wall"]) if "t_decomp_wall" in meta else res["wall_s"]
    out_c = os.path.join(work, "ida.c")
    stats = analyze_c_output(out_c, "ida")

    return {
        "tool": f"ida-{meta.get('ida_version', '?')}-single",
        "mode": "single-process",
        "ida_version": meta.get("ida_version"),
        "hexrays_version": meta.get("hexrays_version"),
        "wall_s": round(no_idb_s, 3),
        "process_wall_s": round(res["wall_s"], 3),
        "load_plus_analysis_s": round(load_analysis_s, 3) if load_analysis_s is not None else None,
        "decompile_many_s": round(decomp_s, 3) if decomp_s is not None else None,
        "peak_rss_mb": round(res["peak_rss_bytes"] / (1024 * 1024), 1) if res["peak_rss_bytes"] else None,
        "total_funcs": meta.get("total_funcs"),
        "nonlib_funcs": meta.get("nonlib_funcs"),
        "output": stats,
        "out_c": out_c,
        "timed_out": res["timed_out"],
    }


def bench_ida_parallel(idat_bin, binary, out_dir, workers, timeout_s):
    """Best-case multi-core IDA: 1x auto-analysis (-P unpacked .i64) + N parallel idat shards."""
    work = os.path.join(out_dir, f"ida_parallel_{workers}w")
    if os.path.exists(work):
        shutil.rmtree(work)
    os.makedirs(work)
    local_bin = os.path.join(work, os.path.basename(binary))
    shutil.copy2(binary, local_bin)
    warm_page_cache(local_bin)

    t0_total = time.perf_counter()
    # Phase 1: Auto-analysis + save uncompressed .i64 (-P skips slow zlib compression)
    log_a = os.path.join(work, "analyze.log")
    env_a = dict(os.environ, FD_BENCH_IDA_ARGS=json.dumps({"out_dir": work, "mode": "analyze"}))
    cmd_a = [idat_bin, "-A", "-c", "-P", f"-L{log_a}", f"-S{IDA_SCRIPT}", local_bin]
    res_a = run_measured(cmd_a, cwd=work, env=env_a, timeout=timeout_s)
    meta_path = os.path.join(work, "ida_meta.json")
    if not os.path.isfile(meta_path):
        return {"tool": f"ida-parallel-{workers}w", "error": "analyze phase failed (no ida_meta.json)"}
    meta = json.load(open(meta_path, encoding="utf-8"))

    idb = None
    for base in (local_bin, os.path.splitext(local_bin)[0]):
        for ext in (".i64", ".idb"):
            cand = base + ext
            if os.path.isfile(cand):
                idb = cand
                break
        if idb:
            break
    if not idb:
        return {"tool": f"ida-parallel-{workers}w", "error": "no .i64/.idb saved after analyze phase"}

    # Phase 2: Copy .i64 per shard (IDA locks IDB exclusively) & run N workers concurrently
    t0_copy = time.perf_counter()
    shard_idbs = []
    for i in range(workers):
        sd = os.path.join(work, f"w{i}")
        os.makedirs(sd)
        dst = os.path.join(sd, os.path.basename(idb))
        shutil.copy2(idb, dst)
        shard_idbs.append((i, sd, dst))
    copy_s = time.perf_counter() - t0_copy

    t0_shards = time.perf_counter()
    shared_job = _KERNEL32.CreateJobObjectW(None, None) if sys.platform == "win32" else None

    def run_shard(tup):
        i, sd, dst = tup
        log_s = os.path.join(sd, f"shard_{i}.log")
        env_s = dict(os.environ, FD_BENCH_IDA_ARGS=json.dumps({
            "out_dir": work, "mode": i, "shard_total": workers
        }))
        cmd_s = [idat_bin, "-A", f"-L{log_s}", f"-S{IDA_SCRIPT}", dst]
        return run_measured(cmd_s, cwd=sd, env=env_s, timeout=timeout_s, shared_job=shared_job)

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        shard_results = list(ex.map(run_shard, shard_idbs))
    shards_s = time.perf_counter() - t0_shards

    shards_peak_rss = None
    if sys.platform == "win32" and shared_job:
        shards_peak_rss, _ = _win_query_job(shared_job)
        _KERNEL32.CloseHandle(shared_job)
    else:
        rss_vals = [r["peak_rss_bytes"] for r in shard_results if r.get("peak_rss_bytes")]
        if rss_vals:
            shards_peak_rss = sum(rss_vals)

    # Merge shard .c files into one file for apples-to-apples output
    out_c = os.path.join(work, "ida_parallel.c")
    with open(out_c, "wb") as dst_f:
        for i in range(workers):
            sp = os.path.join(work, f"shard_{i}.c")
            if os.path.isfile(sp):
                with open(sp, "rb") as src_f:
                    shutil.copyfileobj(src_f, dst_f)
    total_s = time.perf_counter() - t0_total
    stats = analyze_c_output(out_c, "ida")

    peak_bytes = max(
        x for x in (res_a.get("peak_rss_bytes") or 0, shards_peak_rss or 0)
    )
    return {
        "tool": f"ida-{meta.get('ida_version', '?')}-{workers}w",
        "mode": f"parallel-{workers}-workers",
        "ida_version": meta.get("ida_version"),
        "hexrays_version": meta.get("hexrays_version"),
        "workers": workers,
        "wall_s": round(total_s, 3),
        "analyze_and_save_idb_s": round(res_a["wall_s"], 3),
        "idb_copy_s": round(copy_s, 3),
        "parallel_decompile_s": round(shards_s, 3),
        "peak_rss_mb": round(peak_bytes / (1024 * 1024), 1) if peak_bytes else None,
        "total_funcs": meta.get("total_funcs"),
        "nonlib_funcs": meta.get("nonlib_funcs"),
        "output": stats,
        "out_c": out_c,
        "any_timeout": any(r["timed_out"] for r in shard_results),
    }


def bench_ghidra(ghidra_bin, java_home, binary, out_dir, threads, heap, timeout_s):
    work = os.path.join(out_dir, "ghidra")
    if os.path.exists(work):
        shutil.rmtree(work)
    proj = os.path.join(work, "project")
    tmp = os.path.join(work, "tmp")
    out = os.path.join(work, "out")
    for p in (proj, tmp, out):
        os.makedirs(p)
    mark = os.path.join(work, "mark.txt")
    warm_page_cache(binary)

    env = dict(os.environ)
    if java_home:
        env["JAVA_HOME"] = java_home
    env["GHIDRA_HEADLESS_MAXMEM"] = heap
    env["GHIDRA_HEADLESS_JAVA_OPTIONS"] = f"-Djava.io.tmpdir={tmp}"
    cmd = [
        ghidra_bin, proj, "fdbench",
        "-import", binary,
        "-scriptPath", os.path.join(HERE, "ghidra"),
        "-preScript", "FdBenchMark.java", mark,
        "-postScript", "FdBenchDecompile.java", out, mark, str(threads), "-", "0", "fdbench", "sample-after",
        "-deleteProject",
    ]
    res = run_measured(cmd, cwd=work, env=env, timeout=timeout_s)
    out_c = os.path.join(out, "ghidra.c")
    meta_path = os.path.join(out, "meta.json")
    meta = json.load(open(meta_path, encoding="utf-8")) if os.path.isfile(meta_path) else {}
    stats = analyze_c_output(out_c, "ghidra")
    return {
        "tool": f"ghidra-{threads}t",
        "threads": threads,
        "wall_s": round(res["wall_s"], 3),
        "peak_rss_mb": round(res["peak_rss_bytes"] / (1024 * 1024), 1) if res["peak_rss_bytes"] else None,
        "meta": meta,
        "output": stats,
        "out_c": out_c,
        "timed_out": res["timed_out"],
    }


# ---------------------------------------------------------------------------
# Main CLI
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--binary", action="append", default=[], help="Target binary path (repeatable)")
    ap.add_argument("--preset", action="append", default=[], choices=sorted(PRESETS.keys()),
                    help="Download & benchmark official upstream README binary preset (repeatable)")
    ap.add_argument("--corpus-dir", default=os.path.join(REPO, "target", "bench-corpus"),
                    help="Cache directory for --preset binaries")
    ap.add_argument("--out", default=os.path.join(REPO, "target", "bench-out"), help="Output directory")
    ap.add_argument("--fd", help="Path to fast-decomp executable (default: target/bench-max or target/release)")
    ap.add_argument("--baseline", help="Baseline fast-decomp executable for A/B speedup & byte-identical diff")
    ap.add_argument("--candidate", help="Candidate fast-decomp executable for A/B comparison (default: --fd)")
    ap.add_argument("--check-determinism", action="store_true",
                    help="Verify byte-identical export output between --jobs 1 and --jobs N")
    ap.add_argument("--check-serve", action="store_true",
                    help="Measure cold-start info, first-function decompile latency, warm median, and serve RSS")
    ap.add_argument("--ida", help="Path to IDA install directory or idat/idat64 executable")
    ap.add_argument("--ida-workers", type=int, default=0,
                    help="Parallel idat workers for multi-core IDA (0 = auto min(16, cores/2); 1 = single-process)")
    ap.add_argument("--ida-single", action="store_true",
                    help="Also run single-process IDA alongside parallel sharded IDA")
    ap.add_argument("--ghidra", help="Path to Ghidra install directory or analyzeHeadless")
    ap.add_argument("--java", help="JAVA_HOME for Ghidra")
    ap.add_argument("--heap", default="8G", help="Ghidra max Java heap (default: 8G)")
    ap.add_argument("--jobs", type=int, default=0, help="Thread count for fast-decomp & Ghidra (0 = all logical CPUs)")
    ap.add_argument("--repeat", type=int, default=3, help="Repeats for fast-decomp (default: 3)")
    ap.add_argument("--timeout", type=int, default=3600, help="Per-tool timeout in seconds (default: 3600)")
    args = ap.parse_args()

    targets = [os.path.abspath(p) for p in args.binary]
    for p in args.preset:
        targets.append(resolve_preset(p, args.corpus_dir))
    if not targets:
        ap.error("Specify at least one --binary PATH or --preset NAME")

    fd_bin = resolve_fd(args.candidate or args.fd)
    base_bin = resolve_fd(args.baseline) if args.baseline else None
    idat_bin = resolve_ida(args.ida) if args.ida else None
    ghidra_bin = resolve_ghidra(args.ghidra) if args.ghidra else None
    threads = args.jobs or os.cpu_count() or 1
    ida_workers = args.ida_workers if args.ida_workers > 0 else min(16, max(1, (os.cpu_count() or 2) // 2))

    os.makedirs(args.out, exist_ok=True)
    summary = {
        "machine": {
            "platform": platform.platform(),
            "processor": platform.processor(),
            "logical_cpus": os.cpu_count(),
        },
        "binaries": [],
    }

    for bin_path in targets:
        name = os.path.basename(bin_path)
        bdir = os.path.join(args.out, re.sub(r"[^A-Za-z0-9._-]+", "_", name))
        os.makedirs(bdir, exist_ok=True)
        entry = {
            "name": name,
            "path": bin_path,
            "bytes": os.path.getsize(bin_path),
            "sha256": sha256_file(bin_path),
            "results": [],
        }

        print(f"\n=== Benchmarking {name} ({entry['bytes']/(1024*1024):.2f} MB) ===", flush=True)
        fd_res = bench_fast_decomp(fd_bin, bin_path, bdir, args.jobs, args.repeat)
        entry["results"].append(fd_res)
        cpu_str = f" | {fd_res['cpu_s']:.2f}s CPU" if fd_res.get("cpu_s") is not None else ""
        print(f"  fast-decomp ({fd_res['jobs']}t): {fd_res['wall_s']:.3f}s median "
              f"(in-mem {fd_res['bench_inmem_s']:.3f}s){cpu_str} | {fd_res['output'].get('funcs_printed',0):,} funcs | "
              f"{fd_res['output'].get('lines',0):,} lines | {fd_res['peak_rss_mb']} MB RSS", flush=True)

        if base_bin:
            base_res = bench_fast_decomp(
                base_bin, bin_path, bdir, args.jobs, args.repeat,
                label="fast-decomp-baseline", tag="fd_baseline",
            )
            entry["results"].append(base_res)
            ab = compare_ab(base_res, fd_res)
            entry["ab"] = ab
            ident_str = "BYTE-IDENTICAL" if ab["byte_identical"] else (
                f"DIFF (funcs {ab['funcs_delta']:+d}, lines {ab['lines_delta']:+d}, gotos {ab['gotos_delta']:+d})"
            )
            def _fmt_pct(v):
                return f"{v:+.2f}%" if v is not None else "n/a"
            sp = f"{ab['speedup']:.3f}x" if ab.get("speedup") is not None else "n/a"
            print(f"  baseline ({base_res['jobs']}t): {base_res['wall_s']:.3f}s median | "
                  f"delta {_fmt_pct(ab['wall_delta_pct'])} (speedup {sp}) | "
                  f"RSS {_fmt_pct(ab['rss_delta_pct'])} | {ident_str}", flush=True)

        if args.check_determinism:
            det = check_determinism(fd_bin, bin_path, bdir, args.jobs)
            entry["determinism"] = det
            status = "PASS (byte-identical)" if det["byte_identical"] else "FAIL (differs!)"
            print(f"  determinism (1t vs {det['jobs_parallel']}t): {status} "
                  f"({det['single_wall_s']:.3f}s vs {det['parallel_wall_s']:.3f}s, {det['scaling']}x scaling)",
                  flush=True)

        if args.check_serve:
            srv = bench_serve_latency(fd_bin, bin_path, args.jobs, lazy=False)
            srv_lazy = bench_serve_latency(fd_bin, bin_path, args.jobs, lazy=True)
            entry["serve"] = srv
            entry["serve_lazy"] = srv_lazy
            print(f"  serve (full): cold info {srv['cold_info_ms']:.1f}ms | first func {srv['first_func_ms']}ms | "
                  f"warm median {srv['warm_decompile_median_ms']}ms | {srv['serve_rss_mb']} MB RSS",
                  flush=True)
            print(f"  serve (lazy): cold info {srv_lazy['cold_info_ms']:.1f}ms | first func {srv_lazy['first_func_ms']}ms | "
                  f"warm median {srv_lazy['warm_decompile_median_ms']}ms | {srv_lazy['serve_rss_mb']} MB RSS",
                  flush=True)

        if idat_bin:
            if ida_workers == 1 or args.ida_single:
                ida_res = bench_ida_single(idat_bin, bin_path, bdir, args.timeout)
                entry["results"].append(ida_res)
                ratio = ida_res["wall_s"] / fd_res["wall_s"] if fd_res["wall_s"] else 0
                print(f"  {ida_res['tool']}: {ida_res['wall_s']:.3f}s "
                      f"(analysis {ida_res['load_plus_analysis_s']}s + decomp {ida_res['decompile_many_s']}s) "
                      f"[{ratio:.1f}x slower] | {ida_res['output'].get('funcs_printed',0):,} funcs | "
                      f"{ida_res['peak_rss_mb']} MB RSS", flush=True)

            if ida_workers > 1:
                idap_res = bench_ida_parallel(idat_bin, bin_path, bdir, ida_workers, args.timeout)
                entry["results"].append(idap_res)
                if "wall_s" in idap_res:
                    ratio_p = idap_res["wall_s"] / fd_res["wall_s"] if fd_res["wall_s"] else 0
                    print(f"  {idap_res['tool']}: {idap_res['wall_s']:.3f}s "
                          f"(analyze+idb {idap_res['analyze_and_save_idb_s']}s + copy {idap_res['idb_copy_s']}s + "
                          f"decomp {idap_res['parallel_decompile_s']}s) [{ratio_p:.1f}x slower] | "
                          f"{idap_res['output'].get('funcs_printed',0):,} funcs | {idap_res['peak_rss_mb']} MB RSS", flush=True)
                else:
                    print(f"  {idap_res['tool']}: ERROR - {idap_res.get('error')}", flush=True)

        if ghidra_bin:
            gh_res = bench_ghidra(ghidra_bin, args.java, bin_path, bdir, threads, args.heap, args.timeout)
            entry["results"].append(gh_res)
            ratio_g = gh_res["wall_s"] / fd_res["wall_s"] if fd_res["wall_s"] else 0
            print(f"  {gh_res['tool']}: {gh_res['wall_s']:.3f}s [{ratio_g:.1f}x slower] | "
                  f"{gh_res['output'].get('funcs_printed',0):,} funcs | {gh_res['peak_rss_mb']} MB RSS", flush=True)

        summary["binaries"].append(entry)

    out_json = os.path.join(args.out, "summary.json")
    with open(out_json, "w", encoding="utf-8") as fp:
        json.dump(summary, fp, indent=2)
    print(f"\nSaved full results to {out_json}")

    # Compact Markdown summary table: Binary | fast-decomp | <each other tool>
    tool_cols = []
    for b in summary["binaries"]:
        for r in b["results"]:
            if r["tool"] != "fast-decomp" and "wall_s" in r and r["tool"] not in tool_cols:
                tool_cols.append(r["tool"])

    header = ["Binary", "fast-decomp"] + tool_cols
    print("\n| " + " | ".join(header) + " |")
    print("| " + " | ".join(["---"] + ["---:"] * (len(header) - 1)) + " |")
    for b in summary["binaries"]:
        by_tool = {r["tool"]: r for r in b["results"] if "wall_s" in r}
        fd_w = by_tool.get("fast-decomp", {}).get("wall_s")
        row = [b["name"], f"{fd_w:.2f} s" if fd_w is not None else "—"]
        for t in tool_cols:
            r = by_tool.get(t)
            if not r:
                row.append("—")
            elif fd_w:
                row.append(f"{r['wall_s']:.2f} s ({r['wall_s']/fd_w:.0f}x)")
            else:
                row.append(f"{r['wall_s']:.2f} s")
        print("| " + " | ".join(row) + " |")


if __name__ == "__main__":
    main()
