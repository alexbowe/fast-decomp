#!/usr/bin/env python3
"""Decompile-Eval (HumanEval-Decompile / MBPP-Decompile) adapter for fast-decomp.

Evaluates Re-compilability Rate (RSR) and Re-executability Rate (RER) across compiler
optimization levels (O0, O1, O2, O3) by:
  1. Compiling each task's reference C function into a native binary (Mach-O arm64 on macOS,
     ELF x86-64 on Linux, PE x86-64 on Windows).
  2. Decompiling the target function with `fast-decomp decompile --function <name>`.
  3. Recompiling the decompiled C with `fd_prelude.h` + the task's unit-test harness (`c_test`).
  4. Executing the recompiled binary and checking exit code 0 (all assertions pass).

Supports:
  - Official Decompile-Eval JSON / JSONL datasets (keys: task_id/name, c_func/func, c_test/test,
    optional func_name, opt/opt_level).
  - `--builtin-smoke`: a built-in 10-task C algorithmic smoke suite (loops, arrays, bit ops,
    recursion, pointers, string ops, sorting) for instant offline evaluation.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
PRELUDE_H = os.path.join(REPO, "crates", "fd-emit", "src", "fd_prelude.h")


BUILTIN_SMOKE_TASKS = [
    {
        "task_id": "smoke/sum_array",
        "func_name": "sum_array",
        "c_func": """
#include <stdint.h>
int32_t sum_array(const int32_t *arr, int32_t n) {
    int32_t s = 0;
    for (int32_t i = 0; i < n; i++) s += arr[i];
    return s;
}
""",
        "c_test": """
#include <assert.h>
int main(void) {
    int32_t a[] = {1, 2, 3, 4, 5};
    assert(sum_array(a, 5) == 15);
    int32_t b[] = {-10, 10, 7};
    assert(sum_array(b, 3) == 7);
    assert(sum_array(a, 0) == 0);
    return 0;
}
""",
    },
    {
        "task_id": "smoke/gcd",
        "func_name": "gcd",
        "c_func": """
#include <stdint.h>
uint32_t gcd(uint32_t a, uint32_t b) {
    while (b != 0) {
        uint32_t t = a % b;
        a = b;
        b = t;
    }
    return a;
}
""",
        "c_test": """
#include <assert.h>
int main(void) {
    assert(gcd(48, 18) == 6);
    assert(gcd(17, 13) == 1);
    assert(gcd(0, 42) == 42);
    assert(gcd(100, 25) == 25);
    return 0;
}
""",
    },
    {
        "task_id": "smoke/is_prime",
        "func_name": "is_prime",
        "c_func": """
#include <stdint.h>
int32_t is_prime(int32_t n) {
    if (n < 2) return 0;
    for (int32_t i = 2; i * i <= n; i++) {
        if (n % i == 0) return 0;
    }
    return 1;
}
""",
        "c_test": """
#include <assert.h>
int main(void) {
    assert(is_prime(-5) == 0);
    assert(is_prime(0) == 0);
    assert(is_prime(1) == 0);
    assert(is_prime(2) == 1);
    assert(is_prime(3) == 1);
    assert(is_prime(4) == 0);
    assert(is_prime(97) == 1);
    assert(is_prime(100) == 0);
    return 0;
}
""",
    },
    {
        "task_id": "smoke/fib_iter",
        "func_name": "fib_iter",
        "c_func": """
#include <stdint.h>
uint64_t fib_iter(uint32_t n) {
    if (n <= 1) return n;
    uint64_t a = 0, b = 1;
    for (uint32_t i = 2; i <= n; i++) {
        uint64_t c = a + b;
        a = b;
        b = c;
    }
    return b;
}
""",
        "c_test": """
#include <assert.h>
int main(void) {
    assert(fib_iter(0) == 0);
    assert(fib_iter(1) == 1);
    assert(fib_iter(10) == 55);
    assert(fib_iter(20) == 6765);
    return 0;
}
""",
    },
    {
        "task_id": "smoke/binary_search",
        "func_name": "binary_search",
        "c_func": """
#include <stdint.h>
int32_t binary_search(const int32_t *a, int32_t n, int32_t target) {
    int32_t lo = 0, hi = n - 1;
    while (lo <= hi) {
        int32_t mid = lo + (hi - lo) / 2;
        if (a[mid] == target) return mid;
        if (a[mid] < target) lo = mid + 1;
        else hi = mid - 1;
    }
    return -1;
}
""",
        "c_test": """
#include <assert.h>
int main(void) {
    int32_t a[] = {-5, 0, 3, 9, 14, 22};
    assert(binary_search(a, 6, -5) == 0);
    assert(binary_search(a, 6, 9) == 3);
    assert(binary_search(a, 6, 22) == 5);
    assert(binary_search(a, 6, 7) == -1);
    return 0;
}
""",
    },
    {
        "task_id": "smoke/popcount32",
        "func_name": "popcount32",
        "c_func": """
#include <stdint.h>
uint32_t popcount32(uint32_t x) {
    uint32_t c = 0;
    while (x) {
        x &= x - 1;
        c++;
    }
    return c;
}
""",
        "c_test": """
#include <assert.h>
int main(void) {
    assert(popcount32(0) == 0);
    assert(popcount32(1) == 1);
    assert(popcount32(0xffffffffu) == 32);
    assert(popcount32(0x10101010u) == 4);
    return 0;
}
""",
    },
    {
        "task_id": "smoke/reverse_bytes",
        "func_name": "reverse_bytes",
        "c_func": """
#include <stdint.h>
void reverse_bytes(uint8_t *buf, int32_t n) {
    int32_t i = 0, j = n - 1;
    while (i < j) {
        uint8_t tmp = buf[i];
        buf[i] = buf[j];
        buf[j] = tmp;
        i++;
        j--;
    }
}
""",
        "c_test": """
#include <assert.h>
int main(void) {
    uint8_t a[] = {1, 2, 3, 4, 5};
    reverse_bytes(a, 5);
    assert(a[0] == 5 && a[1] == 4 && a[2] == 3 && a[3] == 2 && a[4] == 1);
    uint8_t b[] = {9, 8};
    reverse_bytes(b, 2);
    assert(b[0] == 8 && b[1] == 9);
    return 0;
}
""",
    },
    {
        "task_id": "smoke/max_subarray",
        "func_name": "max_subarray",
        "c_func": """
#include <stdint.h>
int32_t max_subarray(const int32_t *a, int32_t n) {
    int32_t best = a[0], cur = a[0];
    for (int32_t i = 1; i < n; i++) {
        cur = (cur + a[i] > a[i]) ? (cur + a[i]) : a[i];
        if (cur > best) best = cur;
    }
    return best;
}
""",
        "c_test": """
#include <assert.h>
int main(void) {
    int32_t a[] = {-2, 1, -3, 4, -1, 2, 1, -5, 4};
    assert(max_subarray(a, 9) == 6);
    int32_t b[] = {-3, -1, -2};
    assert(max_subarray(b, 3) == -1);
    return 0;
}
""",
    },
    {
        "task_id": "smoke/switch_classify",
        "func_name": "switch_classify",
        "c_func": """
#include <stdint.h>
int32_t switch_classify(int32_t x) {
    switch (x) {
        case 10: return 100;
        case 11: return 200;
        case 12: return 300;
        case 13: return 400;
        case 14: return 500;
        case 15: return 600;
        default: return -1;
    }
}
""",
        "c_test": """
#include <assert.h>
int main(void) {
    assert(switch_classify(10) == 100);
    assert(switch_classify(13) == 400);
    assert(switch_classify(15) == 600);
    assert(switch_classify(9) == -1);
    assert(switch_classify(99) == -1);
    return 0;
}
""",
    },
    {
        "task_id": "smoke/crc_step",
        "func_name": "crc_step",
        "c_func": """
#include <stdint.h>
uint32_t crc_step(uint32_t crc, uint8_t byte) {
    crc ^= (uint32_t)byte;
    for (int i = 0; i < 8; i++) {
        if (crc & 1u) crc = (crc >> 1) ^ 0xedb88320u;
        else crc >>= 1;
    }
    return crc;
}
""",
        "c_test": """
#include <assert.h>
int main(void) {
    uint32_t c = 0xffffffffu;
    const char *s = "123456789";
    for (int i = 0; i < 9; i++) c = crc_step(c, (uint8_t)s[i]);
    assert((c ^ 0xffffffffu) == 0xcbf43926u);
    return 0;
}
""",
    },
]


def detect_cc(explicit=None):
    if explicit:
        return explicit
    for cand in ("clang", "gcc", "cc"):
        path = shutil.which(cand)
        if path:
            return path
    raise RuntimeError("No C compiler (clang/gcc/cc) found in PATH")


def infer_func_name(c_func):
    # Match last C function definition header before `{`
    matches = re.findall(
        r"^[ \t]*(?:[A-Za-z_][\w\s\*]+?)\s+\**([A-Za-z_]\w*)\s*\([^;{}]*\)\s*\{",
        c_func,
        flags=re.MULTILINE,
    )
    for name in matches:
        if name not in ("if", "for", "while", "switch", "main"):
            return name
    return None


def load_dataset(path):
    tasks = []
    with open(path, "r", encoding="utf-8") as f:
        text = f.read().strip()
    if not text:
        return tasks
    if text[0] == "[":
        raw = json.loads(text)
    else:
        raw = [json.loads(line) for line in text.splitlines() if line.strip()]
    for idx, row in enumerate(raw):
        c_func = row.get("c_func") or row.get("func") or row.get("code") or ""
        c_test = row.get("c_test") or row.get("test") or ""
        fname = row.get("func_name") or row.get("entry_point") or infer_func_name(c_func)
        tid = str(row.get("task_id") or row.get("name") or f"task_{idx}")
        if not c_func or not c_test or not fname:
            continue
        tasks.append({
            "task_id": tid,
            "func_name": fname,
            "c_func": c_func,
            "c_test": c_test,
            "opt": row.get("opt") or row.get("opt_level"),
        })
    return tasks


def extract_c_body(fd_stdout):
    """Strip the leading /* ... */ metadata comment block printed by `fast-decomp decompile`."""
    lines = fd_stdout.splitlines()
    out = []
    in_header = False
    seen_header = False
    for ln in lines:
        if not seen_header and ln.startswith("/*"):
            in_header = True
            if "*/" in ln[2:]:
                in_header = False
                seen_header = True
            continue
        if in_header:
            if "*/" in ln:
                in_header = False
                seen_header = True
            continue
        out.append(ln)
    return "\n".join(out).strip() + "\n"


def run_task(fd_bin, cc, task, opt_level, workdir, timeout_s=15):
    fname = task["func_name"]
    tdir = os.path.join(workdir, re.sub(r"[^A-Za-z0-9._-]+", "_", f"{task['task_id']}_{opt_level}"))
    os.makedirs(tdir, exist_ok=True)

    # 1. Compile reference binary with an entry stub so the linker keeps `fname` alive.
    src_ref = os.path.join(tdir, "ref.c")
    bin_ref = os.path.join(tdir, "ref_bin")
    with open(src_ref, "w", encoding="utf-8") as f:
        f.write(task["c_func"] + "\n")
        f.write(f"volatile void *__fd_keep = (void *)&{fname};\n")
        f.write("int main(void) { return __fd_keep == 0; }\n")

    cflags = [cc, f"-{opt_level}", "-fno-inline", "-Wno-everything", src_ref, "-o", bin_ref]
    c1 = subprocess.run(cflags, capture_output=True, text=True, timeout=timeout_s)
    if c1.returncode != 0:
        return {
            "task_id": task["task_id"],
            "opt": opt_level,
            "stage": "compile_ref",
            "compiled": False,
            "passed": False,
            "error": c1.stderr.strip()[:300],
        }

    # 2. Decompile the target function with fast-decomp.
    # Mach-O prefixes C symbols with '_'; try exact name first, then '_' + name.
    sym_candidates = [f"_{fname}", fname] if sys.platform == "darwin" else [fname, f"_{fname}"]
    decomp_text = None
    decomp_err = ""
    for sym in sym_candidates:
        d = subprocess.run(
            [fd_bin, "decompile", bin_ref, "--function", sym, "--exact", "--no-project"],
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        if d.returncode == 0 and d.stdout.strip():
            decomp_text = extract_c_body(d.stdout)
            break
        decomp_err = d.stderr.strip()[:300]

    if not decomp_text:
        return {
            "task_id": task["task_id"],
            "opt": opt_level,
            "stage": "decompile",
            "compiled": False,
            "passed": False,
            "error": decomp_err,
        }

    # 3. Recompile decompiled C + unit test harness.
    src_recomp = os.path.join(tdir, "recomp.c")
    bin_recomp = os.path.join(tdir, "recomp_bin")
    with open(src_recomp, "w", encoding="utf-8") as f:
        f.write(f'#include "{PRELUDE_H}"\n')
        f.write("#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <math.h>\n")
        f.write(decomp_text + "\n")
        f.write(task["c_test"] + "\n")

    rc_cmd = [
        cc, "-O0", "-fwrapv", "-fno-strict-aliasing",
        "-Wno-everything", src_recomp, "-lm", "-o", bin_recomp,
    ]
    c2 = subprocess.run(rc_cmd, capture_output=True, text=True, timeout=timeout_s)
    if c2.returncode != 0:
        return {
            "task_id": task["task_id"],
            "opt": opt_level,
            "stage": "recompile",
            "compiled": False,
            "passed": False,
            "error": c2.stderr.strip()[:400],
        }

    # 4. Run unit test binary.
    try:
        r = subprocess.run([bin_recomp], capture_output=True, text=True, timeout=timeout_s)
        passed = (r.returncode == 0)
        err = "" if passed else (r.stderr.strip()[:300] or f"exit {r.returncode}")
    except subprocess.TimeoutExpired:
        passed = False
        err = "execution timeout"

    return {
        "task_id": task["task_id"],
        "opt": opt_level,
        "stage": "done",
        "compiled": True,
        "passed": passed,
        "error": err,
    }


def evaluate(fd_bin, tasks, opt_levels=("O0", "O1", "O2", "O3"), cc=None, limit=0, timeout_s=15):
    cc = detect_cc(cc)
    if limit and limit > 0:
        tasks = tasks[:limit]
    results = []
    by_opt = {}
    with tempfile.TemporaryDirectory(prefix="fd_decompile_eval_") as tmp:
        for opt in opt_levels:
            opt_rows = []
            for task in tasks:
                row = run_task(fd_bin, cc, task, opt, tmp, timeout_s=timeout_s)
                opt_rows.append(row)
                results.append(row)
            n = len(opt_rows)
            n_comp = sum(1 for r in opt_rows if r["compiled"])
            n_pass = sum(1 for r in opt_rows if r["passed"])
            by_opt[opt] = {
                "total": n,
                "compiled": n_comp,
                "passed": n_pass,
                "rsr": round(100.0 * n_comp / n, 2) if n else 0.0,
                "rer": round(100.0 * n_pass / n, 2) if n else 0.0,
            }
    total = len(results)
    total_comp = sum(1 for r in results if r["compiled"])
    total_pass = sum(1 for r in results if r["passed"])
    return {
        "suite": "decompile-eval",
        "compiler": cc,
        "tasks": len(tasks),
        "opt_levels": list(opt_levels),
        "overall": {
            "total": total,
            "compiled": total_comp,
            "passed": total_pass,
            "rsr": round(100.0 * total_comp / total, 2) if total else 0.0,
            "rer": round(100.0 * total_pass / total, 2) if total else 0.0,
        },
        "by_opt": by_opt,
        "failures": [r for r in results if not r["passed"]],
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--fd", required=True, help="Path to fast-decomp executable")
    ap.add_argument("--dataset", help="Path to Decompile-Eval JSON or JSONL dataset")
    ap.add_argument("--builtin-smoke", action="store_true", help="Run built-in 10-task C smoke suite")
    ap.add_argument("--opts", default="O0,O1,O2,O3", help="Comma-separated opt levels (default: O0,O1,O2,O3)")
    ap.add_argument("--cc", help="C compiler override (default: clang/gcc)")
    ap.add_argument("--limit", type=int, default=0, help="Max tasks to run (0 = all)")
    ap.add_argument("--json", action="store_true", help="Print JSON summary")
    args = ap.parse_args()

    if args.dataset:
        tasks = load_dataset(args.dataset)
    elif args.builtin_smoke:
        tasks = BUILTIN_SMOKE_TASKS
    else:
        ap.error("Provide --dataset PATH or --builtin-smoke")

    opts = [o.strip() for o in args.opts.split(",") if o.strip()]
    report = evaluate(args.fd, tasks, opt_levels=opts, cc=args.cc, limit=args.limit)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        ov = report["overall"]
        print(f"Decompile-Eval ({report['tasks']} tasks x {len(opts)} opts): "
              f"RSR={ov['rsr']:.1f}% ({ov['compiled']}/{ov['total']}) | "
              f"RER={ov['rer']:.1f}% ({ov['passed']}/{ov['total']})")
        for opt, st in report["by_opt"].items():
            print(f"  -{opt}: RSR={st['rsr']:.1f}% ({st['compiled']}/{st['total']}) | "
                  f"RER={st['rer']:.1f}% ({st['passed']}/{st['total']})")
        if report["failures"]:
            print("  Sample failures:")
            for fail in report["failures"][:5]:
                print(f"    - {fail['task_id']} (-{fail['opt']}, {fail['stage']}): {fail['error'][:120]}")


if __name__ == "__main__":
    main()
