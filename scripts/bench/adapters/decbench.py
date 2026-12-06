#!/usr/bin/env python3
"""DecBench adapter for fast-decomp (CFG GED, DWARF type match, Recompilation ByteMatch).

Implements the three core DecBench evaluation pillars without requiring heavy external
dependencies (pure Python 3.9+ stdlib + host C compiler + objdump/dwarfdump/readelf):

  1. CFG Graph Edit Distance (normalized GED & structural similarity):
     Extracts lightweight control-flow graphs (nodes: entry/stmt/if/loop/switch/return/goto;
     edges: sequential, true/false branches, back-edges) from both the original C source
     and fast-decomp's output, computes a Weisfeiler-Lehman node-label histogram + edge-profile
     normalized GED in [0.0, 1.0] (0.0 = structurally identical CFG).
  2. DWARF Type Match:
     Compares ground-truth parameter counts, return/arg type kinds (ptr/int/fp/void), and
     scalar widths against fast-decomp's printed C signatures.
  3. Recompilation & ByteMatch / Normalized-Opcode Similarity:
     Compiles decompiled C with `fd_prelude.h` (`-fwrapv -fno-strict-aliasing`), checks
     Recompilation Success Rate (RSR), exact object-code ByteMatch %, and normalized
     instruction-mnemonic sequence similarity (difflib ratio over disassembled mnemonics).

Supports:
  - `--manifest PATH`: JSON list of tasks `[{"name", "func_name", "source", "binary"?, "opt"?}]`.
  - `--builtin-smoke`: built-in C control-flow & type benchmark tasks for instant offline checks.
"""

import argparse
import collections
import difflib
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

if HERE not in sys.path:
    sys.path.insert(0, HERE)
import decompile_eval  # noqa: E402


# ---------------------------------------------------------------------------
# Pillar 1: Lightweight C CFG Extractor & Normalized Graph Edit Distance
# ---------------------------------------------------------------------------

_CTRL_RE = re.compile(
    r"\b(if|else\s+if|else|for|while|do|switch|case|default|return|goto|break|continue)\b"
)


def extract_c_cfg(code):
    """Build a compact labeled CFG (nodes, edges, counts) from a C function body."""
    # Strip comments and string literals so keywords inside them don't pollute CFG.
    clean = re.sub(r"//[^\n]*", "", code)
    clean = re.sub(r"/\*.*?\*/", "", clean, flags=re.S)
    clean = re.sub(r'"(?:\\.|[^"\\])*"', '""', clean)

    # Isolate function body inside outermost `{ ... }`.
    start = clean.find("{")
    end = clean.rfind("}")
    body = clean[start + 1 : end] if (start != -1 and end > start) else clean

    nodes = ["ENTRY"]
    edges = []
    prev = 0
    counts = collections.Counter()

    for m in _CTRL_RE.finditer(body):
        kw = re.sub(r"\s+", " ", m.group(1))
        counts[kw] += 1
        nid = len(nodes)
        if kw in ("if", "else if"):
            label = "BRANCH"
        elif kw in ("for", "while", "do"):
            label = "LOOP"
        elif kw == "switch":
            label = "SWITCH"
        elif kw in ("case", "default"):
            label = "CASE"
        elif kw == "return":
            label = "RETURN"
        elif kw == "goto":
            label = "GOTO"
        elif kw in ("break", "continue"):
            label = "JUMP"
        else:
            label = "ELSE"
        nodes.append(label)
        edges.append((prev, nid))
        if label == "LOOP":
            edges.append((nid, nid))  # back-edge
        prev = nid

    exit_id = len(nodes)
    nodes.append("EXIT")
    edges.append((prev, exit_id))
    return {
        "nodes": nodes,
        "edges": edges,
        "counts": dict(counts),
        "cyclomatic": 1 + counts["if"] + counts["else if"] + counts["for"] + counts["while"] + counts["case"],
    }


def cfg_ged(cfg_ref, cfg_dec):
    """Normalized Graph Edit Distance in [0.0, 1.0] (0.0 = identical) using multiset + 1-hop WL."""
    def _wl_bag(cfg):
        nodes = cfg["nodes"]
        adj = collections.defaultdict(list)
        for u, v in cfg["edges"]:
            adj[u].append(nodes[v])
        bag = collections.Counter(nodes)
        for u, lbl in enumerate(nodes):
            nbrs = tuple(sorted(adj[u]))
            bag[f"{lbl}->{nbrs}"] += 1
        return bag

    b1 = _wl_bag(cfg_ref)
    b2 = _wl_bag(cfg_dec)
    all_keys = set(b1) | set(b2)
    diff = sum(abs(b1[k] - b2[k]) for k in all_keys)
    total = sum(b1.values()) + sum(b2.values())
    ged = (diff / total) if total else 0.0
    return {
        "normalized_ged": round(ged, 4),
        "similarity": round(1.0 - ged, 4),
        "ref_nodes": len(cfg_ref["nodes"]),
        "dec_nodes": len(cfg_dec["nodes"]),
        "ref_cyclomatic": cfg_ref["cyclomatic"],
        "dec_cyclomatic": cfg_dec["cyclomatic"],
        "dec_gotos": cfg_dec["counts"].get("goto", 0),
    }


# ---------------------------------------------------------------------------
# Pillar 2: Signature & Type Matching (Source / DWARF vs Decompiled)
# ---------------------------------------------------------------------------

def _classify_c_type(t):
    t = re.sub(r"\b(const|volatile|restrict|static|inline|extern|register|struct|union|enum)\b", " ", t)
    t = " ".join(t.split())
    if "*" in t or "[" in t:
        return ("ptr", 64)
    if t == "void" or not t:
        return ("void", 0)
    if "double" in t:
        return ("fp", 64)
    if "float" in t:
        return ("fp", 32)
    if any(k in t for k in ("int64", "uint64", "long long", "size_t", "ptrdiff_t", "intptr")):
        return ("int", 64)
    if any(k in t for k in ("int32", "uint32", "int", "unsigned")):
        return ("int", 32)
    if any(k in t for k in ("int16", "uint16", "short")):
        return ("int", 16)
    if any(k in t for k in ("int8", "uint8", "char", "bool")):
        return ("int", 8)
    return ("int", 32)


def parse_c_signature(code, func_name):
    """Extract (ret_type, [arg_types]) from a C function definition."""
    clean = re.sub(r"//[^\n]*", "", code)
    clean = re.sub(r"/\*.*?\*/", "", clean, flags=re.S)
    pat = re.compile(
        r"([A-Za-z_][\w\s\*]*?)\b" + re.escape(func_name) + r"\s*\(([^)]*)\)\s*\{",
        flags=re.S,
    )
    m = pat.search(clean)
    if not m:
        return None
    ret_raw = m.group(1).strip()
    args_raw = m.group(2).strip()
    args = []
    if args_raw and args_raw != "void":
        for part in args_raw.split(","):
            part = part.strip()
            if not part or part == "...":
                continue
            # Drop trailing parameter identifier if present.
            tokens = re.findall(r"\*|[A-Za-z_]\w*", part)
            if len(tokens) >= 2 and tokens[-1] != "*" and tokens[-1] not in ("int", "long", "short", "char", "void", "unsigned", "signed"):
                part = re.sub(r"\b" + re.escape(tokens[-1]) + r"\s*(\[[^\]]*\])?\s*$", r"\1", part)
            args.append(_classify_c_type(part))
    return (_classify_c_type(ret_raw), args)


def score_type_match(sig_ref, sig_dec):
    if not sig_ref or not sig_dec:
        return {"matched": False, "arg_count_exact": False, "kind_accuracy": 0.0, "width_accuracy": 0.0}
    r_ref, a_ref = sig_ref
    r_dec, a_dec = sig_dec
    arg_count_exact = (len(a_ref) == len(a_dec))
    pairs = [(r_ref, r_dec)] + list(zip(a_ref, a_dec))
    denom = 1 + max(len(a_ref), len(a_dec))
    kind_hits = sum(1 for (k1, _), (k2, _) in pairs if k1 == k2)
    width_hits = sum(1 for (k1, w1), (k2, w2) in pairs if k1 == k2 and w1 == w2)
    return {
        "matched": True,
        "arg_count_exact": arg_count_exact,
        "ref_args": len(a_ref),
        "dec_args": len(a_dec),
        "kind_accuracy": round(kind_hits / denom, 4) if denom else 1.0,
        "width_accuracy": round(width_hits / denom, 4) if denom else 1.0,
    }


# ---------------------------------------------------------------------------
# Pillar 3: Recompilation ByteMatch & Disassembly Opcode Similarity
# ---------------------------------------------------------------------------

def _disasm_mnemonics(obj_path):
    tool = shutil.which("llvm-objdump") or shutil.which("objdump")
    if not tool:
        return [], b""
    p = subprocess.run([tool, "-d", obj_path], capture_output=True, text=True, errors="replace")
    mnems = []
    raw_bytes = bytearray()
    for ln in p.stdout.splitlines():
        # Match objdump lines like: `  10: 0b010000    add w0, w0, w1` or `  0: 89 f8   mov %edi,%eax`
        m = re.match(r"^\s*[0-9a-f]+:\s+((?:[0-9a-f]{2,8}\s+)+)\s*([a-z][a-z0-9.]*)", ln, flags=re.I)
        if m:
            hex_part = re.sub(r"\s+", "", m.group(1))
            if len(hex_part) % 2 == 0:
                try:
                    raw_bytes.extend(bytes.fromhex(hex_part))
                except ValueError:
                    pass
            mnems.append(m.group(2).lower())
    return mnems, bytes(raw_bytes)


def score_recomp_bytematch(cc, ref_src, dec_src, opt_level, tdir, timeout_s=15):
    ref_c = os.path.join(tdir, "bm_ref.c")
    dec_c = os.path.join(tdir, "bm_dec.c")
    ref_o = os.path.join(tdir, "bm_ref.o")
    dec_o = os.path.join(tdir, "bm_dec.o")
    with open(ref_c, "w", encoding="utf-8") as f:
        f.write(ref_src + "\n")
    with open(dec_c, "w", encoding="utf-8") as f:
        f.write(f'#include "{PRELUDE_H}"\n' + dec_src + "\n")

    c_ref = subprocess.run([cc, f"-{opt_level}", "-fno-inline", "-Wno-everything", "-c", ref_c, "-o", ref_o],
                           capture_output=True, text=True, timeout=timeout_s)
    c_dec = subprocess.run([cc, f"-{opt_level}", "-fno-inline", "-fwrapv", "-fno-strict-aliasing",
                            "-Wno-everything", "-c", dec_c, "-o", dec_o],
                           capture_output=True, text=True, timeout=timeout_s)
    if c_ref.returncode != 0 or c_dec.returncode != 0:
        return {
            "recompiled": (c_dec.returncode == 0),
            "exact_bytematch": False,
            "byte_similarity": 0.0,
            "opcode_similarity": 0.0,
            "error": c_dec.stderr.strip()[:300] if c_dec.returncode != 0 else c_ref.stderr.strip()[:300],
        }

    m_ref, b_ref = _disasm_mnemonics(ref_o)
    m_dec, b_dec = _disasm_mnemonics(dec_o)
    exact = bool(b_ref) and (b_ref == b_dec)
    byte_sim = difflib.SequenceMatcher(None, b_ref, b_dec).ratio() if (b_ref and b_dec) else 0.0
    op_sim = difflib.SequenceMatcher(None, m_ref, m_dec).ratio() if (m_ref and m_dec) else 0.0
    return {
        "recompiled": True,
        "exact_bytematch": exact,
        "byte_similarity": round(byte_sim, 4),
        "opcode_similarity": round(op_sim, 4),
        "ref_insns": len(m_ref),
        "dec_insns": len(m_dec),
    }


def evaluate(fd_bin, tasks, opt_levels=("O1", "O2"), cc=None, limit=0, timeout_s=15):
    cc = decompile_eval.detect_cc(cc)
    if limit and limit > 0:
        tasks = tasks[:limit]

    rows = []
    with tempfile.TemporaryDirectory(prefix="fd_decbench_") as tmp:
        for opt in opt_levels:
            for task in tasks:
                fname = task["func_name"]
                tid = task.get("task_id") or task.get("name") or fname
                tdir = os.path.join(tmp, re.sub(r"[^A-Za-z0-9._-]+", "_", f"{tid}_{opt}"))
                os.makedirs(tdir, exist_ok=True)

                bin_path = task.get("binary")
                src_code = task.get("c_func") or task.get("source") or ""
                if not src_code and task.get("source_path") and os.path.isfile(task["source_path"]):
                    with open(task["source_path"], "r", encoding="utf-8", errors="replace") as sf:
                        src_code = sf.read()

                if not bin_path:
                    src_ref = os.path.join(tdir, "ref.c")
                    bin_path = os.path.join(tdir, "ref_bin")
                    with open(src_ref, "w", encoding="utf-8") as f:
                        f.write(src_code + "\n")
                        f.write(f"volatile void *__fd_keep = (void *)&{fname};\n")
                        f.write("int main(void) { return __fd_keep == 0; }\n")
                    c = subprocess.run([cc, f"-{opt}", "-g", "-fno-inline", "-Wno-everything", src_ref, "-o", bin_path],
                                       capture_output=True, text=True, timeout=timeout_s)
                    if c.returncode != 0:
                        rows.append({"task_id": tid, "opt": opt, "error": c.stderr.strip()[:200]})
                        continue

                sym_candidates = [f"_{fname}", fname] if sys.platform == "darwin" else [fname, f"_{fname}"]
                dec_code = None
                for sym in sym_candidates:
                    d = subprocess.run(
                        [fd_bin, "decompile", bin_path, "--function", sym, "--exact", "--no-project"],
                        capture_output=True, text=True, timeout=timeout_s,
                    )
                    if d.returncode == 0 and d.stdout.strip():
                        dec_code = decompile_eval.extract_c_body(d.stdout)
                        break

                if not dec_code:
                    rows.append({"task_id": tid, "opt": opt, "error": "decompile failed"})
                    continue

                cfg_score = cfg_ged(extract_c_cfg(src_code), extract_c_cfg(dec_code))
                type_score = score_type_match(parse_c_signature(src_code, fname), parse_c_signature(dec_code, fname))
                bm_score = score_recomp_bytematch(cc, src_code, dec_code, opt, tdir, timeout_s=timeout_s)
                rows.append({
                    "task_id": tid,
                    "opt": opt,
                    "cfg": cfg_score,
                    "types": type_score,
                    "bytematch": bm_score,
                })

    ok = [r for r in rows if "error" not in r]
    n = len(ok)

    def _avg(vals):
        return round(sum(vals) / len(vals), 4) if vals else 0.0

    return {
        "suite": "decbench",
        "compiler": cc,
        "total": len(rows),
        "scored": n,
        "summary": {
            "mean_cfg_ged": _avg([r["cfg"]["normalized_ged"] for r in ok]),
            "mean_cfg_similarity": _avg([r["cfg"]["similarity"] for r in ok]),
            "total_dec_gotos": sum(r["cfg"]["dec_gotos"] for r in ok),
            "arg_count_exact_pct": round(100.0 * sum(1 for r in ok if r["types"]["arg_count_exact"]) / n, 2) if n else 0.0,
            "mean_type_kind_acc": _avg([r["types"]["kind_accuracy"] for r in ok]),
            "mean_type_width_acc": _avg([r["types"]["width_accuracy"] for r in ok]),
            "recomp_rsr_pct": round(100.0 * sum(1 for r in ok if r["bytematch"]["recompiled"]) / n, 2) if n else 0.0,
            "exact_bytematch_pct": round(100.0 * sum(1 for r in ok if r["bytematch"]["exact_bytematch"]) / n, 2) if n else 0.0,
            "mean_byte_similarity": _avg([r["bytematch"]["byte_similarity"] for r in ok]),
            "mean_opcode_similarity": _avg([r["bytematch"]["opcode_similarity"] for r in ok]),
        },
        "tasks": rows,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--fd", required=True, help="Path to fast-decomp executable")
    ap.add_argument("--manifest", help="Path to DecBench JSON task manifest")
    ap.add_argument("--builtin-smoke", action="store_true", help="Run built-in C smoke tasks")
    ap.add_argument("--opts", default="O1,O2", help="Comma-separated opt levels (default: O1,O2)")
    ap.add_argument("--cc", help="C compiler override")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    if args.manifest:
        with open(args.manifest, "r", encoding="utf-8") as f:
            tasks = json.load(f)
    elif args.builtin_smoke:
        tasks = decompile_eval.BUILTIN_SMOKE_TASKS
    else:
        ap.error("Provide --manifest PATH or --builtin-smoke")

    opts = [o.strip() for o in args.opts.split(",") if o.strip()]
    report = evaluate(args.fd, tasks, opt_levels=opts, cc=args.cc, limit=args.limit)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        s = report["summary"]
        print(f"DecBench ({report['scored']}/{report['total']} scored):")
        print(f"  CFG: GED={s['mean_cfg_ged']:.3f} (sim={s['mean_cfg_similarity']:.3f}, gotos={s['total_dec_gotos']})")
        print(f"  Types: arg-count exact={s['arg_count_exact_pct']:.1f}%, "
              f"kind={s['mean_type_kind_acc']*100:.1f}%, width={s['mean_type_width_acc']*100:.1f}%")
        print(f"  Recomp: RSR={s['recomp_rsr_pct']:.1f}%, exact ByteMatch={s['exact_bytematch_pct']:.1f}%, "
              f"byte-sim={s['mean_byte_similarity']*100:.1f}%, opcode-sim={s['mean_opcode_similarity']*100:.1f}%")


if __name__ == "__main__":
    main()
