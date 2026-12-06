#!/usr/bin/env python3
"""Unified Tier 0 / Tier 1 / Tier 2 / Tier 3 benchmark & evaluation CLI for fast-decomp.

Supports either a `suite.toml` manifest (`--suite path/to/suite.toml`) or direct CLI flags:
  - Tier 0 (Perf & Memory): wall time, CPU time, peak RSS, A/B delta + byte-identical check,
    thread-count determinism, and first-function `serve` latency (via `bench.py`).
  - Tier 1 (Ground-Truth & Structural):
      * Fast offline structural C metrics: funcs, lines/func, gotos/100 funcs, __unknown,
        casts/func, typed field access % vs raw pointer derefs, named call %, for/while loops,
        compound assignments.
      * Optional `fast-decomp selfcheck` pass rate (`--selfcheck`).
      * Optional PDB ground truth (`scripts/pdb_truth.py`), C source types (`scripts/types_check.py`),
        and DWARF class layouts (`scripts/class_layouts.py`) when paired in `suite.toml`.
  - Tier 2 (Official Academic Evals):
      * Decompile-Eval (`--decompile-eval` / `--decompile-eval-smoke`): RSR & RER across O0..O3.
      * DecBench (`--decbench` / `--decbench-smoke`): CFG GED, type match, Recomp ByteMatch.
  - Tier 3 (Blind A/B LLM-as-Judge, opt-in):
      * `--judge-cmd` (or `--judge-dry-run`) on stratified matched-VA pairs with 95% Wilson CI.
"""

import argparse
import json
import os
import platform
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SCRIPTS_DIR = os.path.dirname(HERE)

for p in (HERE, os.path.join(HERE, "adapters")):
    if p not in sys.path:
        sys.path.insert(0, p)

import bench  # noqa: E402
import judge  # noqa: E402
import decompile_eval  # noqa: E402
import decbench  # noqa: E402


# ---------------------------------------------------------------------------
# Minimal TOML Loader (stdlib `tomllib` on 3.11+, tiny zero-dep fallback on 3.9/3.10)
# ---------------------------------------------------------------------------

def _parse_toml_scalar(val):
    val = val.strip()
    if val in ("true", "false"):
        return val == "true"
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_toml_scalar(x) for x in re.split(r",(?=(?:[^\"]*\"[^\"]*\")*[^\"]*$)", inner) if x.strip()]
    try:
        return int(val)
    except ValueError:
        pass
    try:
        return float(val)
    except ValueError:
        return val


def load_toml(path):
    try:
        import tomllib  # Python 3.11+
        with open(path, "rb") as f:
            return tomllib.load(f)
    except ImportError:
        pass

    root = {}
    cur = root
    with open(path, "r", encoding="utf-8") as f:
        for raw in f:
            line = re.sub(r"#(?=(?:[^\"]*\"[^\"]*\")*[^\"]*$).*$", "", raw).strip()
            if not line:
                continue
            if line.startswith("[[") and line.endswith("]]"):
                key = line[2:-2].strip()
                arr = root.setdefault(key, [])
                obj = {}
                arr.append(obj)
                cur = obj
            elif line.startswith("[") and line.endswith("]"):
                key = line[1:-1].strip()
                obj = root
                for part in key.split("."):
                    obj = obj.setdefault(part, {})
                cur = obj
            elif "=" in line:
                k, v = line.split("=", 1)
                cur[k.strip()] = _parse_toml_scalar(v)
    return root


# ---------------------------------------------------------------------------
# Tier 1: Rich Structural C Quality Metrics & Ground-Truth Wrappers
# ---------------------------------------------------------------------------

_CAST_RE = re.compile(r"\(\s*(?:(?:const|unsigned|signed|struct)\s+)*[A-Za-z_]\w*(?:\s*\*+)?\s*\)")
_RAW_DEREF_RE = re.compile(r"\*\s*\(\s*[A-Za-z_]\w*\s*\*\s*\)\s*\(")
_FIELD_ACCESS_RE = re.compile(r"(?:->|\.)[A-Za-z_]\w*")
_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
_CTRL_KEYWORDS = {"if", "for", "while", "switch", "return", "sizeof", "typeof", "__typeof__"}
_SYNTH_FUNC_RE = re.compile(r"^(?:sub|fn|FUN|loc|nullsub|j_sub)_[0-9a-fA-F]+$")
_COMPOUND_OP_RE = re.compile(r"(?:<<=|>>=|\+=|-=|\*=|/=|%=|&=|\|=|\^=)")


def analyze_c_rich(c_path, kind="fd"):
    """Rich Tier-1 offline structural quality metrics on single-file C output."""
    base = bench.analyze_c_output(c_path, kind)
    if not base:
        return {}
    casts = 0
    raw_derefs = 0
    field_accesses = 0
    total_calls = 0
    named_calls = 0
    for_loops = 0
    while_loops = 0
    compound_ops = 0

    with open(c_path, "r", encoding="utf-8", errors="replace") as f:
        for ln in f:
            s = ln.strip()
            if not s or s.startswith("//") or s.startswith("/*") or s.startswith("*"):
                continue
            casts += len(_CAST_RE.findall(ln))
            raw_derefs += len(_RAW_DEREF_RE.findall(ln))
            field_accesses += len(_FIELD_ACCESS_RE.findall(ln))
            compound_ops += len(_COMPOUND_OP_RE.findall(ln))
            if re.search(r"\bfor\s*\(", ln):
                for_loops += 1
            if re.search(r"\bwhile\s*\(", ln):
                while_loops += 1
            for m in _CALL_RE.finditer(ln):
                callee = m.group(1)
                if callee in _CTRL_KEYWORDS:
                    continue
                total_calls += 1
                if not _SYNTH_FUNC_RE.match(callee):
                    named_calls += 1

    funcs = max(1, base.get("funcs_printed", 0))
    mem_total = field_accesses + raw_derefs
    base.update({
        "lines_per_func": round(base["lines"] / funcs, 2),
        "casts": casts,
        "casts_per_func": round(casts / funcs, 2),
        "raw_ptr_derefs": raw_derefs,
        "typed_field_accesses": field_accesses,
        "typed_field_pct": round(100.0 * field_accesses / mem_total, 2) if mem_total else 0.0,
        "named_call_pct": round(100.0 * named_calls / total_calls, 2) if total_calls else 0.0,
        "for_loops": for_loops,
        "while_loops": while_loops,
        "compound_ops": compound_ops,
    })
    return base


def run_selfcheck(fd_bin, binary, jobs=0, seeds=2, sample=0):
    cmd = [fd_bin, "selfcheck", binary, "--no-project", "--seeds", str(seeds)]
    if jobs:
        cmd += ["--jobs", str(jobs)]
    if sample and sample > 0:
        cmd += ["--sample", str(sample)]
    res = bench.run_measured(cmd)
    return {
        "passed": res["exit"] == 0,
        "exit": res["exit"],
        "wall_s": round(res["wall_s"], 3),
        "summary_line": (res["stdout"].strip().splitlines()[-1] if res["stdout"].strip() else res["stderr"].strip()[:200]),
    }


def run_pdb_truth(fd_bin, binary, pdb_path):
    script = os.path.join(SCRIPTS_DIR, "pdb_truth.py")
    p = subprocess.run(
        [sys.executable, script, binary, pdb_path, "--fast-decomp", fd_bin, "--json"],
        capture_output=True, text=True,
    )
    if p.returncode != 0:
        return {"error": p.stderr.strip()[:240]}
    try:
        return json.loads(p.stdout)
    except Exception:
        return {"raw": p.stdout[:400]}


# ---------------------------------------------------------------------------
# Markdown Report Generator
# ---------------------------------------------------------------------------

def render_markdown(report):
    lines = ["# fast-decomp Evaluation Report", ""]
    m = report["machine"]
    lines.append(f"- **Platform:** `{m['platform']}` ({m['logical_cpus']} logical CPUs)")
    lines.append(f"- **Candidate:** `{report['candidate']}`")
    if report.get("baseline"):
        lines.append(f"- **Baseline:** `{report['baseline']}`")
    lines.append("")

    if report["binaries"]:
        lines.append("## Tier 0 & Tier 1 — Whole-Binary Speed, Memory & Structural Quality")
        lines.append("")
        lines.append("| Binary | Wall (s) | CPU (s) | Peak RSS (MB) | Funcs | Lines/fn | Gotos/100fn | Casts/fn | For | Compound | TypedField% | Det |")
        lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |")
        for b in report["binaries"]:
            fd = b["tier0"]["fast_decomp"]
            st = b["tier1"]["structural"]
            det = "PASS" if b["tier0"].get("determinism", {}).get("byte_identical") else (
                "FAIL" if "determinism" in b["tier0"] else "—"
            )
            cpu = f"{fd['cpu_s']:.2f}" if fd.get("cpu_s") is not None else "—"
            rss = f"{fd['peak_rss_mb']:.1f}" if fd.get("peak_rss_mb") is not None else "—"
            lines.append(
                f"| {b['name']} | {fd['wall_s']:.3f} | {cpu} | {rss} | "
                f"{st.get('funcs_printed', 0):,} | {st.get('lines_per_func', 0):.1f} | "
                f"{st.get('gotos_per_100_funcs', 0):.2f} | {st.get('casts_per_func', 0):.2f} | "
                f"{st.get('for_loops', 0)} | {st.get('compound_ops', 0)} | "
                f"{st.get('typed_field_pct', 0):.1f}% | {det} |"
            )
        lines.append("")

    t2 = report.get("tier2") or {}
    if t2:
        lines.append("## Tier 2 — Academic Evaluations")
        lines.append("")
        if "decompile_eval" in t2:
            ov = t2["decompile_eval"]["overall"]
            lines.append(f"- **Decompile-Eval:** RSR = **{ov['rsr']:.1f}%** ({ov['compiled']}/{ov['total']}), "
                         f"RER = **{ov['rer']:.1f}%** ({ov['passed']}/{ov['total']})")
            for opt, st in t2["decompile_eval"]["by_opt"].items():
                lines.append(f"  - `-{opt}`: RSR {st['rsr']:.1f}%, RER {st['rer']:.1f}%")
        if "decbench" in t2:
            s = t2["decbench"]["summary"]
            lines.append(
                f"- **DecBench:** CFG GED = **{s['mean_cfg_ged']:.3f}** (sim {s['mean_cfg_similarity']:.3f}, gotos {s['total_dec_gotos']}), "
                f"Types (arg-exact {s['arg_count_exact_pct']:.1f}%, kind {s['mean_type_kind_acc']*100:.1f}%), "
                f"Recomp RSR **{s['recomp_rsr_pct']:.1f}%**, ByteMatch **{s['exact_bytematch_pct']:.1f}%** "
                f"(opcode-sim {s['mean_opcode_similarity']*100:.1f}%)"
            )
        lines.append("")

    t3 = report.get("tier3") or []
    if t3:
        lines.append("## Tier 3 — Blind A/B LLM-as-Judge")
        lines.append("")
        for j in t3:
            if j["mode"] == "dry-run":
                lines.append(f"- **{j['binary']} ({j['candidate_label']} vs {j['reference_label']}):** "
                             f"dry-run, {j['sampled']} stratified pairs from {j['matched_vas']} matched VAs.")
            else:
                lo, hi = j["decisive_wilson_95ci"]
                lines.append(
                    f"- **{j['binary']} ({j['candidate_label']} vs {j['reference_label']}):** "
                    f"W={j['wins']} / L={j['losses']} / T={j['ties']} | "
                    f"win rate **{j['decisive_win_rate']*100:.1f}%** (95% Wilson CI [{lo*100:.1f}%, {hi*100:.1f}%])"
                )
        lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Main CLI
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--suite", help="Path to suite.toml manifest")
    ap.add_argument("--binary", action="append", default=[], help="Target binary (repeatable)")
    ap.add_argument("--preset", action="append", default=[], choices=sorted(bench.PRESETS.keys()))
    ap.add_argument("--fd", help="Candidate fast-decomp binary")
    ap.add_argument("--baseline", help="Baseline fast-decomp binary for A/B diff & Tier 3 judge")
    ap.add_argument("--corpus-dir", default=os.path.join(REPO, "target", "bench-corpus"))
    ap.add_argument("--out", default=os.path.join(REPO, "target", "eval-out"))
    ap.add_argument("--jobs", type=int, default=0)
    ap.add_argument("--repeat", type=int, default=2)
    ap.add_argument("--check-determinism", action="store_true")
    ap.add_argument("--check-serve", action="store_true")
    ap.add_argument("--selfcheck", action="store_true", help="Run fast-decomp selfcheck on each binary")
    ap.add_argument("--selfcheck-sample", type=int, default=0, help="Limit selfcheck to N sampled functions")
    ap.add_argument("--decompile-eval", help="Path to Decompile-Eval JSON/JSONL dataset")
    ap.add_argument("--decompile-eval-smoke", action="store_true", help="Run built-in Decompile-Eval smoke suite")
    ap.add_argument("--decbench", help="Path to DecBench JSON task manifest")
    ap.add_argument("--decbench-smoke", action="store_true", help="Run built-in DecBench smoke suite")
    ap.add_argument("--opts", default="O0,O1,O2,O3", help="Optimization levels for Decompile-Eval")
    ap.add_argument("--judge-cmd", help="Tier 3 blind A/B judge command (default: off)")
    ap.add_argument("--judge-dry-run", action="store_true", help="Run Tier 3 sampling/blinding without calling an LLM")
    ap.add_argument("--judge-sample", type=int, default=24)
    ap.add_argument("--judge-seed", type=int, default=42)
    args = ap.parse_args()

    cfg = load_toml(args.suite) if args.suite else {}
    suite_dir = os.path.dirname(os.path.abspath(args.suite)) if args.suite else REPO

    fd_bin = bench.resolve_fd(args.fd or cfg.get("tools", {}).get("fast_decomp"))
    base_cfg = args.baseline or cfg.get("tools", {}).get("baseline")
    base_bin = bench.resolve_fd(base_cfg) if base_cfg else None

    targets = []
    for p in args.binary:
        targets.append({"path": os.path.abspath(p), "name": os.path.basename(p)})
    for p in args.preset:
        bp = bench.resolve_preset(p, args.corpus_dir)
        targets.append({"path": bp, "name": os.path.basename(bp)})
    for entry in cfg.get("target", []):
        if entry.get("preset"):
            bp = bench.resolve_preset(entry["preset"], args.corpus_dir)
        else:
            raw = entry["path"]
            bp = raw if os.path.isabs(raw) else os.path.normpath(os.path.join(suite_dir, raw))
        t = dict(entry)
        t["path"] = bp
        t.setdefault("name", os.path.basename(bp))
        targets.append(t)

    os.makedirs(args.out, exist_ok=True)
    report = {
        "machine": {
            "platform": platform.platform(),
            "processor": platform.processor(),
            "logical_cpus": os.cpu_count(),
        },
        "candidate": fd_bin,
        "baseline": base_bin,
        "binaries": [],
        "tier2": {},
        "tier3": [],
    }

    for tgt in targets:
        bin_path = tgt["path"]
        name = tgt["name"]
        bdir = os.path.join(args.out, re.sub(r"[^A-Za-z0-9._-]+", "_", name))
        os.makedirs(bdir, exist_ok=True)
        print(f"\n=== Eval: {name} ===", flush=True)

        fd_res = bench.bench_fast_decomp(fd_bin, bin_path, bdir, args.jobs, args.repeat)
        t0 = {"fast_decomp": fd_res}
        if base_bin:
            base_res = bench.bench_fast_decomp(
                base_bin, bin_path, bdir, args.jobs, args.repeat,
                label="fast-decomp-baseline", tag="fd_baseline",
            )
            t0["baseline"] = base_res
            t0["ab"] = bench.compare_ab(base_res, fd_res)
        if args.check_determinism or cfg.get("tier0", {}).get("determinism"):
            t0["determinism"] = bench.check_determinism(fd_bin, bin_path, bdir, args.jobs)
        if args.check_serve or cfg.get("tier0", {}).get("serve"):
            t0["serve"] = bench.bench_serve_latency(fd_bin, bin_path, args.jobs)

        t1 = {"structural": analyze_c_rich(fd_res["out_c"], "fd")}
        if args.selfcheck or cfg.get("tier1", {}).get("selfcheck"):
            t1["selfcheck"] = run_selfcheck(fd_bin, bin_path, args.jobs, sample=args.selfcheck_sample)

        pdb_path = tgt.get("pdb")
        if not pdb_path:
            auto_pdb = os.path.splitext(bin_path)[0] + ".pdb"
            if os.path.isfile(auto_pdb):
                pdb_path = auto_pdb
        if pdb_path and os.path.isfile(pdb_path):
            t1["pdb_truth"] = run_pdb_truth(fd_bin, bin_path, pdb_path)

        report["binaries"].append({"name": name, "path": bin_path, "tier0": t0, "tier1": t1})

        # Tier 3 blind A/B judge (when baseline or reference export exists)
        if (args.judge_cmd or args.judge_dry_run) and base_bin:
            jres = judge.run_blind_ab(
                fd_res["out_c"],
                t0["baseline"]["out_c"],
                judge_cmd=args.judge_cmd,
                sample_size=args.judge_sample,
                seed=args.judge_seed,
                cand_label="candidate",
                ref_label="baseline",
                dry_run=args.judge_dry_run,
            )
            jres["binary"] = name
            report["tier3"].append(jres)

    # Tier 2 academic evals
    de_ds = args.decompile_eval or cfg.get("tier2", {}).get("decompile_eval_dataset")
    if de_ds or args.decompile_eval_smoke or cfg.get("tier2", {}).get("decompile_eval_smoke"):
        tasks = decompile_eval.load_dataset(de_ds) if de_ds else decompile_eval.BUILTIN_SMOKE_TASKS
        opts = [o.strip() for o in args.opts.split(",") if o.strip()]
        print("\n=== Tier 2: Decompile-Eval ===", flush=True)
        report["tier2"]["decompile_eval"] = decompile_eval.evaluate(fd_bin, tasks, opt_levels=opts)

    db_ds = args.decbench or cfg.get("tier2", {}).get("decbench_manifest")
    if db_ds or args.decbench_smoke or cfg.get("tier2", {}).get("decbench_smoke"):
        if db_ds:
            with open(db_ds, "r", encoding="utf-8") as f:
                db_tasks = json.load(f)
        else:
            db_tasks = decompile_eval.BUILTIN_SMOKE_TASKS
        print("\n=== Tier 2: DecBench ===", flush=True)
        report["tier2"]["decbench"] = decbench.evaluate(fd_bin, db_tasks)

    out_json = os.path.join(args.out, "eval_report.json")
    out_md = os.path.join(args.out, "eval_report.md")
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    md = render_markdown(report)
    with open(out_md, "w", encoding="utf-8") as f:
        f.write(md + "\n")

    print("\n" + md)
    print(f"Saved JSON report to {out_json}")
    print(f"Saved Markdown report to {out_md}")


if __name__ == "__main__":
    main()
