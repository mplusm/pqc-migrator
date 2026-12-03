"""Local, deterministic crypto inventory scanner. Stdlib only; never sends code anywhere."""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .rules import BASE_SCORE, CLASSICAL, GROVER, KEYMAT, PEM_RE, PQC, REPLACEMENT, RULES, SHOR, SIG, PKE, Rule

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "vendor", ".tox", ".mypy_cache", "target", ".idea"}
MAX_BYTES = 2_000_000
TEST_HINT = re.compile(r"(^|/)(tests?|spec|__tests__|examples?|fixtures?|mocks?)(/|$)|_test\.|\.test\.|\.spec\.", re.I)


@dataclass
class Finding:
    rule_id: str
    algorithm: str
    role: str
    threat: str
    file: str
    line: int
    match: str
    context: str
    replacement: str
    hndl: bool
    score: int
    priority: str
    fingerprint: str
    notes: list[str] = field(default_factory=list)
    triage: dict | None = None  # filled in by the Claude harness

    def to_dict(self):
        return asdict(self)


def _applies(rule: Rule, path: Path) -> bool:
    if not rule.exts:
        return True
    name = path.name
    return any(name == e or name.endswith(e) for e in rule.exts)


def _is_text(data: bytes) -> bool:
    return b"\x00" not in data[:4096]


def _score(rule: Rule, relpath: str) -> tuple[int, str, list[str]]:
    notes = []
    if rule.threat == PQC:
        return 0, "INFO", notes
    score = BASE_SCORE[rule.role]
    if rule.threat == CLASSICAL:
        score = max(score, 50)
        notes.append("Weak even without a quantum computer - fix first, it's cheap.")
    if rule.threat == GROVER:
        notes.append("Grover only halves effective strength; AES-256 restores margin.")
    if TEST_HINT.search(relpath):
        score = int(score * 0.5)
        notes.append("Looks like test/example code - lower priority.")
    pri = "P1" if score >= 80 else "P2" if score >= 50 else "P3"
    return score, pri, notes


def _context(lines: list[str], idx: int, radius: int = 3) -> str:
    lo, hi = max(0, idx - radius), min(len(lines), idx + radius + 1)
    return "\n".join(f"{n + 1:>5} | {lines[n]}" for n in range(lo, hi))


def _fp(*parts) -> str:
    return hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()[:16]


def _cert_algorithm(pem_path: Path) -> str | None:
    """Resolve a certificate's public-key / signature algorithm with openssl, if installed."""
    if not shutil.which("openssl"):
        return None
    try:
        out = subprocess.run(["openssl", "x509", "-in", str(pem_path), "-noout", "-text"],
                             capture_output=True, text=True, timeout=10).stdout
    except Exception:
        return None
    pk = re.search(r"Public Key Algorithm:\s*(\S+)", out)
    bits = re.search(r"Public-Key:\s*\((\d+) bit", out)
    exp = re.search(r"Not After\s*:\s*(.+)", out)
    if not pk:
        return None
    s = pk.group(1) + (f" {bits.group(1)}-bit" if bits else "")
    return s + (f", expires {exp.group(1).strip()}" if exp else "")


def scan(root: str | os.PathLike) -> list[Finding]:
    root = Path(root).resolve()
    findings: list[Finding] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            path = Path(dirpath, fn)
            try:
                if path.stat().st_size > MAX_BYTES:
                    continue
                data = path.read_bytes()
            except OSError:
                continue
            if not _is_text(data):
                continue
            text = data.decode("utf-8", errors="replace")
            rel = str(path.relative_to(root))
            lines = text.splitlines()
            line_starts = [0]
            for ln in lines:
                line_starts.append(line_starts[-1] + len(ln) + 1)

            def line_of(pos: int) -> int:
                lo, hi = 0, len(line_starts) - 1
                while lo < hi:
                    mid = (lo + hi + 1) // 2
                    if line_starts[mid] <= pos:
                        lo = mid
                    else:
                        hi = mid - 1
                return lo

            seen_lines: set[tuple[str, int]] = set()
            for rule in RULES:
                if not _applies(rule, path):
                    continue
                for m in rule.pattern.finditer(text):
                    li = line_of(m.start())
                    if (rule.id, li) in seen_lines:
                        continue
                    seen_lines.add((rule.id, li))
                    score, pri, notes = _score(rule, rel)
                    findings.append(Finding(
                        rule.id, rule.algorithm, rule.role, rule.threat, rel, li + 1,
                        m.group(0).strip()[:160], _context(lines, li), rule.replacement,
                        rule.hndl, score, pri, _fp(rule.id, rel, lines[li].strip() if li < len(lines) else ""), notes))

            # Key material and certificates
            for m in PEM_RE.finditer(text):
                li = line_of(m.start())
                kind = m.group(1)
                alg, role = "Unknown key", KEYMAT
                notes = ["Private key committed to source - rotate it regardless of PQC."] if "PRIVATE" in kind else []
                if kind.startswith("RSA"):
                    alg = "RSA private key"
                elif kind.startswith("EC"):
                    alg = "EC private key"
                elif kind.startswith("DSA"):
                    alg = "DSA private key"
                elif kind == "CERTIFICATE":
                    alg = "X.509 certificate"
                    info = _cert_algorithm(path)
                    if info:
                        alg += f" ({info})"
                        if re.search(r"ML-?DSA|SLH-?DSA", info, re.I):
                            continue
                elif kind in ("PRIVATE KEY", "PUBLIC KEY", "OPENSSH PRIVATE KEY"):
                    alg = f"{kind.title()} (algorithm not in header)"
                score, pri, extra = _score(Rule("pem", alg, KEYMAT, SHOR, re.compile("")), rel)
                findings.append(Finding(
                    f"pem.{kind.split()[0].lower()}", alg, role, SHOR, rel, li + 1, m.group(0), _context(lines, li, 1),
                    REPLACEMENT[KEYMAT], False, score, pri, _fp("pem", rel, li), notes + extra))
    findings.sort(key=lambda f: (-f.score, f.file, f.line))
    return findings


def summarize(findings: list[Finding]) -> dict:
    vuln = [f for f in findings if f.threat != PQC]
    by = lambda key: dict(sorted(((k, sum(1 for f in vuln if getattr(f, key) == k)) for k in {getattr(f, key) for f in vuln}), key=lambda kv: -kv[1]))
    return {
        "total_findings": len(vuln),
        "pqc_assets_found": sum(1 for f in findings if f.threat == PQC),
        "files_affected": len({f.file for f in vuln}),
        "by_priority": by("priority"),
        "by_role": by("role"),
        "by_algorithm": by("algorithm"),
        "hndl_exposed": sum(1 for f in vuln if f.hndl),
    }
