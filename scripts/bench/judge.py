#!/usr/bin/env python3
"""Tier 3: Blind A/B LLM-as-Judge for decompiler output quality.

Compares two single-file C exports (e.g. fast-decomp vs baseline, IDA, or Ghidra) by:
  1. Parsing functions keyed by entry virtual address (VA) from both exports.
  2. Taking a deterministic, stratified sample across function-size buckets (small / medium /
     large / complex) with a fixed seed so results are reproducible.
  3. Blinding both candidates: stripping tool banners, VA headers, and tool-specific comment
     prefixes, and deterministically pseudo-randomly flipping A/B order per sample.
  4. Invoking `--judge-cmd` (passing one JSON payload per pair on stdin, expecting JSON on
     stdout: {"winner": "A"|"B"|"tie", "correctness_a": 1..5, "correctness_b": 1..5,
     "completeness_a": 1..5, "completeness_b": 1..5, "readability_a": 1..5,
     "readability_b": 1..5, "reason": "..."}), OR running in `--dry-run` mode to verify
     pairing/blinding and inspect prompts offline without API calls.
  5. Unblinding verdicts and computing candidate win rate + 95% Wilson confidence interval.
"""

import argparse
import hashlib
import json
import math
import os
import random
import re
import shlex
import subprocess
import sys


# ---------------------------------------------------------------------------
# Multi-tool C Function Extractor (Keyed by Entry VA)
# ---------------------------------------------------------------------------

_FD_HDR = re.compile(r"^//\s*0x([0-9a-fA-F]+)\b")
_IDA_HDR = re.compile(r"^//-----\s*\(([0-9a-fA-F]+)\)")
_GHIDRA_HDR = re.compile(r"^//@@FDBENCH\s+(?:0x)?([0-9a-fA-F]+)\b")


def detect_kind(path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for i, ln in enumerate(f):
            if i > 200:
                break
            if _FD_HDR.match(ln):
                return "fd"
            if _IDA_HDR.match(ln):
                return "ida"
            if _GHIDRA_HDR.match(ln):
                return "ghidra"
    return "fd"


def parse_functions_by_va(c_path, kind=None):
    """Return {va_int: raw_function_text} from a single-file export."""
    kind = kind or detect_kind(c_path)
    hdr_re = {"fd": _FD_HDR, "ida": _IDA_HDR, "ghidra": _GHIDRA_HDR}.get(kind, _FD_HDR)
    funcs = {}
    cur_va = None
    buf = []

    def _flush():
        if cur_va is not None and buf:
            text = "".join(buf).strip()
            if text:
                funcs[cur_va] = text

    with open(c_path, "r", encoding="utf-8", errors="replace") as f:
        for ln in f:
            m = hdr_re.match(ln)
            if m:
                _flush()
                cur_va = int(m.group(1), 16)
                buf = [ln]
            elif cur_va is not None:
                buf.append(ln)
    _flush()
    return funcs


# ---------------------------------------------------------------------------
# Blinding & Stratified Sampling
# ---------------------------------------------------------------------------

def blind_function_text(text):
    """Strip tool banners, entry-address comments, and tool-identifying noise."""
    out = []
    in_block = False
    for ln in text.splitlines():
        s = ln.strip()
        # Drop top-level /* ... */ metadata blocks
        if s.startswith("/*") and not out:
            in_block = "*/" not in s[2:]
            continue
        if in_block:
            if "*/" in s:
                in_block = False
            continue
        # Drop tool-specific banner/address header lines
        if (
            _FD_HDR.match(ln)
            or _IDA_HDR.match(ln)
            or _GHIDRA_HDR.match(ln)
            or s.startswith("//-----")
            or s.startswith("// positive sp value")
            or s.startswith("// likely:")
            or s.startswith("// signature:")
            or s.startswith("// decompiled by")
        ):
            continue
        # Normalize common tool-specific synthetic function prefixes so judge focuses on quality
        ln = re.sub(r"\b(sub|fn|FUN)_([0-9a-fA-F]+)\b", r"func_\2", ln)
        out.append(ln)
    return "\n".join(out).strip()


def stratified_sample(va_list, funcs_a, funcs_b, sample_size, seed):
    """Sample across 4 size quartiles (small / medium / large / complex) deterministically."""
    rng = random.Random(seed)
    sized = []
    for va in sorted(va_list):
        a = blind_function_text(funcs_a[va])
        b = blind_function_text(funcs_b[va])
        if not a or not b or a == b:
            continue
        lines = (a.count("\n") + b.count("\n")) // 2 + 1
        if lines < 4:
            continue
        sized.append((lines, va, a, b))

    if not sized:
        return []
    sized.sort(key=lambda x: (x[0], x[1]))
    n = len(sized)
    buckets = [
        sized[: max(1, n // 4)],
        sized[n // 4 : max(n // 4 + 1, n // 2)],
        sized[n // 2 : max(n // 2 + 1, (3 * n) // 4)],
        sized[(3 * n) // 4 :],
    ]
    per_bucket = max(1, sample_size // 4)
    chosen = []
    seen = set()
    bucket_names = ["small", "medium", "large", "complex"]
    for bname, bucket in zip(bucket_names, buckets):
        avail = [x for x in bucket if x[1] not in seen]
        k = min(per_bucket, len(avail))
        for item in rng.sample(avail, k):
            seen.add(item[1])
            chosen.append((bname, item[1], item[2], item[3]))

    # Top up from remaining pool if sample_size not yet reached.
    if len(chosen) < sample_size:
        rem = [x for x in sized if x[1] not in seen]
        need = min(sample_size - len(chosen), len(rem))
        for item in rng.sample(rem, need):
            seen.add(item[1])
            chosen.append(("mixed", item[1], item[2], item[3]))
    return chosen[:sample_size]


# ---------------------------------------------------------------------------
# Wilson 95% Confidence Interval
# ---------------------------------------------------------------------------

def wilson_ci(wins, total, z=1.959963984540054):
    """Return (rate, low, high) in [0.0, 1.0] using the Wilson score interval."""
    if total <= 0:
        return (0.0, 0.0, 0.0)
    p = wins / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return (round(p, 4), round(max(0.0, center - margin), 4), round(min(1.0, center + margin), 4))


# ---------------------------------------------------------------------------
# Judge Execution
# ---------------------------------------------------------------------------

JUDGE_SYSTEM_PROMPT = (
    "You are an expert reverse engineer evaluating two anonymized decompilations "
    "(Candidate A and Candidate B) of the exact same binary function. "
    "Score each candidate 1-5 on: correctness (heavily penalize dropped arguments, "
    "wrong control flow, or invented logic), completeness, and readability. "
    "Return ONLY valid JSON: "
    '{"winner": "A"|"B"|"tie", "correctness_a": 1..5, "correctness_b": 1..5, '
    '"completeness_a": 1..5, "completeness_b": 1..5, '
    '"readability_a": 1..5, "readability_b": 1..5, "reason": "short explanation"}'
)


def _extract_json_object(text):
    text = text.strip()
    if text.startswith("{"):
        return json.loads(text)
    m = re.search(r"\{.*\}", text, flags=re.S)
    if not m:
        raise ValueError(f"Judge command did not output JSON: {text[:200]}")
    return json.loads(m.group(0))


def run_blind_ab(
    cand_c,
    ref_c,
    judge_cmd=None,
    sample_size=24,
    seed=42,
    cand_label="candidate",
    ref_label="reference",
    dry_run=False,
    timeout_s=60,
):
    funcs_cand = parse_functions_by_va(cand_c)
    funcs_ref = parse_functions_by_va(ref_c)
    common_vas = sorted(set(funcs_cand) & set(funcs_ref))
    samples = stratified_sample(common_vas, funcs_cand, funcs_ref, sample_size, seed)

    rng = random.Random(seed ^ 0x5F3759DF)
    pairs = []
    for bucket, va, c_txt, r_txt in samples:
        flip = rng.choice([True, False])
        a_txt, b_txt = (r_txt, c_txt) if flip else (c_txt, r_txt)
        pair_id = hashlib.sha256(f"{seed}:{va}".encode()).hexdigest()[:10]
        payload = {
            "pair_id": pair_id,
            "bucket": bucket,
            "system_prompt": JUDGE_SYSTEM_PROMPT,
            "candidate_a": a_txt,
            "candidate_b": b_txt,
        }
        pairs.append((pair_id, bucket, va, flip, payload))

    if dry_run or not judge_cmd:
        return {
            "mode": "dry-run",
            "candidate_label": cand_label,
            "reference_label": ref_label,
            "matched_vas": len(common_vas),
            "sampled": len(pairs),
            "seed": seed,
            "sample_preview": [
                {
                    "pair_id": pid,
                    "bucket": bkt,
                    "va": hex(va),
                    "candidate_slot": "B" if flip else "A",
                    "lines_a": p["candidate_a"].count("\n") + 1,
                    "lines_b": p["candidate_b"].count("\n") + 1,
                }
                for pid, bkt, va, flip, p in pairs[:5]
            ],
        }

    cmd_argv = shlex.split(judge_cmd)
    verdicts = []
    wins = losses = ties = errors = 0
    scores_cand = {"correctness": [], "completeness": [], "readability": []}
    scores_ref = {"correctness": [], "completeness": [], "readability": []}

    for pid, bucket, va, flip, payload in pairs:
        try:
            proc = subprocess.run(
                cmd_argv,
                input=json.dumps(payload),
                capture_output=True,
                text=True,
                timeout=timeout_s,
            )
            if proc.returncode != 0:
                errors += 1
                verdicts.append({"pair_id": pid, "va": hex(va), "error": proc.stderr.strip()[:200]})
                continue
            v = _extract_json_object(proc.stdout)
            raw_w = str(v.get("winner", "tie")).strip().upper()
            if raw_w == "A":
                winner = ref_label if flip else cand_label
            elif raw_w == "B":
                winner = cand_label if flip else ref_label
            else:
                winner = "tie"

            if winner == cand_label:
                wins += 1
            elif winner == ref_label:
                losses += 1
            else:
                ties += 1

            for dim in ("correctness", "completeness", "readability"):
                va_score = v.get(f"{dim}_a")
                vb_score = v.get(f"{dim}_b")
                if isinstance(va_score, (int, float)) and isinstance(vb_score, (int, float)):
                    c_sc, r_sc = (vb_score, va_score) if flip else (va_score, vb_score)
                    scores_cand[dim].append(float(c_sc))
                    scores_ref[dim].append(float(r_sc))

            verdicts.append({
                "pair_id": pid,
                "bucket": bucket,
                "va": hex(va),
                "winner": winner,
                "reason": str(v.get("reason", ""))[:240],
            })
        except Exception as exc:
            errors += 1
            verdicts.append({"pair_id": pid, "va": hex(va), "error": str(exc)[:200]})

    decisive = wins + losses
    win_rate, ci_lo, ci_hi = wilson_ci(wins, decisive)
    win_plus_half_ties, ci_all_lo, ci_all_hi = wilson_ci(wins + 0.5 * ties, wins + losses + ties)

    def _mean(xs):
        return round(sum(xs) / len(xs), 3) if xs else None

    return {
        "mode": "judged",
        "candidate_label": cand_label,
        "reference_label": ref_label,
        "matched_vas": len(common_vas),
        "sampled": len(pairs),
        "seed": seed,
        "wins": wins,
        "losses": losses,
        "ties": ties,
        "errors": errors,
        "decisive_win_rate": win_rate,
        "decisive_wilson_95ci": [ci_lo, ci_hi],
        "overall_score_rate": win_plus_half_ties,
        "overall_wilson_95ci": [ci_all_lo, ci_all_hi],
        "candidate_means": {k: _mean(v) for k, v in scores_cand.items()},
        "reference_means": {k: _mean(v) for k, v in scores_ref.items()},
        "verdicts": verdicts,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--candidate", required=True, help="Candidate single-file C export")
    ap.add_argument("--reference", required=True, help="Reference single-file C export (baseline/IDA/Ghidra)")
    ap.add_argument("--candidate-label", default="fast-decomp")
    ap.add_argument("--reference-label", default="reference")
    ap.add_argument("--judge-cmd", help="Command accepting blinded JSON on stdin and printing verdict JSON on stdout")
    ap.add_argument("--dry-run", action="store_true", help="Sample & blind pairs without invoking --judge-cmd")
    ap.add_argument("--sample", type=int, default=24, help="Number of stratified matched-VA pairs (default: 24)")
    ap.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed (default: 42)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    res = run_blind_ab(
        args.candidate,
        args.reference,
        judge_cmd=args.judge_cmd,
        sample_size=args.sample,
        seed=args.seed,
        cand_label=args.candidate_label,
        ref_label=args.reference_label,
        dry_run=args.dry_run,
    )
    if args.json:
        print(json.dumps(res, indent=2))
    elif res["mode"] == "dry-run":
        print(f"Tier 3 Judge (dry-run): {res['sampled']} blinded pairs sampled from {res['matched_vas']} matched VAs")
        for p in res["sample_preview"]:
            print(f"  {p['pair_id']} [{p['bucket']}] {p['va']} (A={p['lines_a']}L, B={p['lines_b']}L)")
    else:
        lo, hi = res["decisive_wilson_95ci"]
        print(
            f"Tier 3 Blind A/B ({res['candidate_label']} vs {res['reference_label']}, n={res['sampled']}): "
            f"W={res['wins']} L={res['losses']} T={res['ties']} | "
            f"decisive win rate {res['decisive_win_rate']*100:.1f}% "
            f"(95% Wilson CI [{lo*100:.1f}%, {hi*100:.1f}%])"
        )


if __name__ == "__main__":
    main()
