/* Runs the qscan Python package inside the browser (Pyodide / WebAssembly).
   Files are written to an in-memory filesystem; nothing is sent over the network. */
const PYODIDE = "https://cdn.jsdelivr.net/pyodide/v0.27.2/full/";
const MODULES = ["__init__", "rules", "scan", "report", "remediation"];

let pyReady = null;

async function boot() {
  importScripts(PYODIDE + "pyodide.js");
  const py = await loadPyodide({ indexURL: PYODIDE });
  py.FS.mkdirTree("/qscan_pkg/qscan");
  for (const m of MODULES) {
    const res = await fetch(new URL(`../py/qscan/${m}.py`, self.location), { cache: "no-cache" });
    if (!res.ok) throw new Error(`Could not load scanner module ${m}.py (${res.status})`);
    py.FS.writeFile(`/qscan_pkg/qscan/${m}.py`, await res.text());
  }
  py.runPython(`
import sys, json
sys.path.insert(0, "/qscan_pkg")
from qscan.scan import scan
from qscan.report import cbom, sarif, markdown
from qscan.rules import RULES

import os, re
_PEM = re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----)(.*?)(-----END [A-Z ]*PRIVATE KEY-----)", re.S)

def _windows(root, findings, radius=25, limit=25):
    # Code windows for the optional AI review: P1/P2 only, never key material.
    out, cache = {}, {}
    for f in findings:
        if len(out) >= limit or f.priority not in ("P1", "P2") or f.rule_id.startswith("pem."):
            continue
        if f.file not in cache:
            text = open(os.path.join(root, f.file), errors="replace").read()
            cache[f.file] = _PEM.sub(r"\\1\\n[REDACTED]\\n\\3", text).splitlines()
        lines = cache[f.file]
        lo, hi = max(0, f.line - 1 - radius), min(len(lines), f.line + radius)
        out[f.fingerprint] = "\\n".join(f"{n + 1:>5} | {lines[n]}" for n in range(lo, hi))[:8000]
    return out

def run(root, name):
    f = scan(root)
    return json.dumps({"cbom": cbom(f, name), "sarif": sarif(f), "markdown": markdown(f, name), "windows": _windows(root, f)})
`);
  return py;
}

function rmTree(FS, path) {
  for (const n of FS.readdir(path)) {
    if (n === "." || n === "..") continue;
    const p = `${path}/${n}`;
    if (FS.isDir(FS.stat(p).mode)) { rmTree(FS, p); FS.rmdir(p); } else FS.unlink(p);
  }
}

self.onmessage = async (e) => {
  const { type, files, name } = e.data;
  try {
    if (!pyReady) pyReady = boot();
    const py = await pyReady;
    if (type === "init") { self.postMessage({ type: "ready", rules: py.runPython("len(RULES)") }); return; }
    if (type !== "scan") return;

    const root = "/scan/project";
    py.FS.mkdirTree(root);
    let i = 0;
    for (const f of files) {
      const full = `${root}/${f.path}`;
      py.FS.mkdirTree(full.slice(0, full.lastIndexOf("/")));
      py.FS.writeFile(full, new Uint8Array(f.data));
      if (++i % 500 === 0) self.postMessage({ type: "progress", stage: "Loading files", done: i, total: files.length });
    }
    self.postMessage({ type: "progress", stage: "Scanning", done: files.length, total: files.length });
    const run = py.globals.get("run");
    const out = JSON.parse(run(root, name || "project"));
    run.destroy();
    rmTree(py.FS, root);
    self.postMessage({ type: "result", ...out });
  } catch (err) {
    self.postMessage({ type: "error", message: String(err && err.message || err) });
  }
};
