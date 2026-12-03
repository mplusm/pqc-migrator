"""qscan - post-quantum cryptography inventory & migration helper.

    python -m qscan PATH [--out DIR] [--fail-on P1|P2|P3] [--baseline FILE]
                         [--llm | --llm-dry-run] [--llm-min-priority P1|P2]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import llm
from .report import write_all
from .scan import scan, summarize


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="qscan", description="Inventory quantum-vulnerable crypto and plan the PQC migration.")
    ap.add_argument("path")
    ap.add_argument("--out", default="qscan-out", help="output directory (cbom.json, qscan.sarif, report.md)")
    ap.add_argument("--fail-on", choices=["P1", "P2", "P3"], help="exit 1 if any new finding at/above this priority (CI gate)")
    ap.add_argument("--baseline", help="cbom.json from a previous run; its findings are treated as known and don't fail CI")
    ap.add_argument("--llm", action="store_true", help="triage findings with an OpenAI-compatible endpoint (see QSCAN_LLM_* env vars)")
    ap.add_argument("--llm-dry-run", action="store_true", help="write the would-be LLM requests to OUT/llm-requests.jsonl, send nothing")
    ap.add_argument("--llm-min-priority", choices=["P1", "P2", "P3"], default="P2")
    a = ap.parse_args(argv)

    root = Path(a.path).resolve()
    findings = scan(root)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)

    if a.llm or a.llm_dry_run:
        todo = llm.eligible(findings, a.llm_min_priority)
        if a.llm_dry_run:
            n = llm.dry_run(root, todo, out / "llm-requests.jsonl")
            print(f"Wrote {n} requests to {out / 'llm-requests.jsonl'} (nothing sent)")
        elif not llm.configured():
            print("--llm needs QSCAN_LLM_BASE_URL and QSCAN_LLM_MODEL; continuing without AI triage.", file=sys.stderr)
        else:
            n = llm.triage(root, todo, log=lambda m: print(m, file=sys.stderr))
            print(f"AI triage added to {n}/{len(todo)} findings")
        findings.sort(key=lambda f: (-f.score, f.file, f.line))

    files = write_all(findings, root.name, out)
    s = summarize(findings)
    print(f"{s['total_findings']} quantum-vulnerable usages in {s['files_affected']} files "
          f"({s['hndl_exposed']} harvest-now-decrypt-later exposed); {s['pqc_assets_found']} PQC usages found")
    print("Priorities:", ", ".join(f"{k}={v}" for k, v in s["by_priority"].items()) or "none")
    for f in files:
        print("  ->", f)

    if a.fail_on:
        known = set()
        if a.baseline:
            known = {x["fingerprint"] for x in json.loads(Path(a.baseline).read_text())["qscan"]["findings"]}
        rank = {"P1": 1, "P2": 2, "P3": 3}
        new = [f for f in findings if f.priority in rank and rank[f.priority] <= rank[a.fail_on] and f.fingerprint not in known]
        if new:
            print(f"FAIL: {len(new)} new finding(s) at {a.fail_on} or above", file=sys.stderr)
            for f in new[:20]:
                print(f"  {f.priority} {f.file}:{f.line} {f.algorithm}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
