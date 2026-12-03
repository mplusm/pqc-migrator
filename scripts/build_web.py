"""Assemble the static site into dist/pqc/ (upload that folder to <webroot>/pqc/).

    python3 scripts/build_web.py
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "dist" / "pqc"
MODULES = ["__init__", "rules", "scan", "report", "remediation"]  # llm.py / CLI stay out of the browser build


def main() -> None:
    if OUT.exists():
        shutil.rmtree(OUT)
    shutil.copytree(ROOT / "web", OUT)
    (OUT / "py" / "qscan").mkdir(parents=True, exist_ok=True)
    for m in MODULES:
        shutil.copy2(ROOT / "qscan" / f"{m}.py", OUT / "py" / "qscan" / f"{m}.py")

    sample_root = ROOT / "examples" / "sample-repo"
    sample = {str(p.relative_to(sample_root)): p.read_text()
              for p in sorted(sample_root.rglob("*")) if p.is_file()}
    (OUT / "assets" / "sample.json").write_text(json.dumps(sample))

    files = sorted(str(p.relative_to(OUT)) for p in OUT.rglob("*") if p.is_file())
    print(f"Built {len(files)} files into {OUT}")
    for f in files:
        print("  ", f)


if __name__ == "__main__":
    main()
