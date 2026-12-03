"""Assemble the static site into dist/pqc/ (upload that folder to <webroot>/pqc/).

    python3 scripts/build_web.py [--site-assets DIR]

The pages reuse thinkingdbx.com's own /lambda.css, /light-mode.css, /lambda.js and
/nav-mobile.js from the site root. For a local preview, pass --site-assets with a
folder holding copies of those files; they are copied to dist/ (never deployed).
"""
from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "web"
DIST = ROOT / "dist"
OUT = DIST / "pqc"
MODULES = ["__init__", "rules", "scan", "report", "remediation"]  # llm.py / CLI stay out of the browser build
SITE_FILES = ["lambda.css", "light-mode.css", "lambda.js", "nav-mobile.js", "favicon.svg"]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--site-assets", help="local copies of the main site's shared files, for preview only")
    a = ap.parse_args()

    if DIST.exists():
        shutil.rmtree(DIST)
    OUT.mkdir(parents=True)
    parts = WEB / "partials"
    head, nav, footer = ((parts / f).read_text() for f in ("head.html", "nav.html", "footer.html"))

    shutil.copytree(WEB / "assets", OUT / "assets")
    shutil.copy2(parts / "site-pre.css", OUT / "assets" / "site-pre.css")
    shutil.copy2(parts / "site-post.css", OUT / "assets" / "site-post.css")
    for page in WEB.glob("*.html"):
        html = page.read_text().replace("<!--#HEAD-->", head).replace("<!--#NAV-->", nav).replace("<!--#FOOTER-->", footer)
        assert "<!--#" not in html, f"unresolved partial in {page.name}"
        (OUT / page.name).write_text(html)

    (OUT / "py" / "qscan").mkdir(parents=True)
    for m in MODULES:
        shutil.copy2(ROOT / "qscan" / f"{m}.py", OUT / "py" / "qscan" / f"{m}.py")

    sample_root = ROOT / "examples" / "sample-repo"
    sample = {str(p.relative_to(sample_root)): p.read_text() for p in sorted(sample_root.rglob("*")) if p.is_file()}
    (OUT / "assets" / "sample.json").write_text(json.dumps(sample))

    if a.site_assets:
        for f in SITE_FILES:
            src = Path(a.site_assets) / f
            if src.exists():
                shutil.copy2(src, DIST / f)

    files = sorted(str(p.relative_to(OUT)) for p in OUT.rglob("*") if p.is_file())
    print(f"Built {len(files)} files into {OUT}")


if __name__ == "__main__":
    main()
