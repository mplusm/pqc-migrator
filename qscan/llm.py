"""OPTIONAL triage with a self-hosted open-source model.

Works with any OpenAI-compatible chat endpoint (vLLM, Ollama, TGI, llama.cpp server,
LM Studio, ...). No vendor SDK: plain stdlib HTTP. Configure with env vars:

    QSCAN_LLM_BASE_URL   e.g. http://localhost:8000/v1   (required)
    QSCAN_LLM_MODEL      e.g. Qwen/Qwen2.5-Coder-32B-Instruct  (required)
    QSCAN_LLM_API_KEY    bearer token, if the endpoint needs one

The model only *adds* a verdict and plan to each finding. The deterministic
scan and playbooks stand on their own. Private-key material is never sent.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path

from .remediation import playbook_for
from .scan import Finding

WINDOW = 30
SYSTEM = """You review cryptography findings for a migration to NIST post-quantum standards
(FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA). Reply with ONE JSON object and nothing else:
{"verdict": "true_positive" | "false_positive" | "needs_human",
 "data_lifetime": "ephemeral" | "under_5y" | "5_to_15y" | "over_15y" | "unknown",
 "rationale": "<one or two sentences>",
 "migration_plan": "<concrete steps for this code>",
 "patch": "<minimal unified diff, or empty string if unsure>"}
false_positive = comment, docstring, test fixture, dead code, or already hybrid/PQC.
Use only library APIs you are certain exist. If unsure, leave patch empty."""

_PEM_BODY = re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----)(.*?)(-----END [A-Z ]*PRIVATE KEY-----)", re.S)
_VERDICTS = {"true_positive", "false_positive", "needs_human"}


def configured() -> bool:
    return bool(os.environ.get("QSCAN_LLM_BASE_URL") and os.environ.get("QSCAN_LLM_MODEL"))


def _window(root: Path, f: Finding) -> str:
    text = _PEM_BODY.sub(r"\1\n[REDACTED]\n\3", (root / f.file).read_text(errors="replace"))
    lines = text.splitlines()
    lo, hi = max(0, f.line - 1 - WINDOW), min(len(lines), f.line + WINDOW)
    return "\n".join(f"{n + 1:>5} | {lines[n]}" for n in range(lo, hi))


def build_messages(root: Path, f: Finding) -> list[dict]:
    pb = playbook_for(f.rule_id)
    user = (f"File: {f.file}  line {f.line}\nRule: {f.rule_id}\nAlgorithm: {f.algorithm} ({f.role}, threat: {f.threat})\n"
            f"Suggested target: {f.replacement}\nPlaybook: {pb.get('plan', '')}\nLibrary: {pb.get('library', 'n/a')}\n\n"
            f"Code:\n```\n{_window(root, f)}\n```")
    return [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}]


def eligible(findings: list[Finding], min_priority: str = "P2") -> list[Finding]:
    order = {"P1": 1, "P2": 2, "P3": 3}
    return [f for f in findings if f.priority in order and order[f.priority] <= order[min_priority]
            and not f.rule_id.startswith("pem.")]


def _post(payload: dict, timeout: int = 180) -> dict:
    base = os.environ["QSCAN_LLM_BASE_URL"].rstrip("/")
    headers = {"Content-Type": "application/json"}
    if key := os.environ.get("QSCAN_LLM_API_KEY"):
        headers["Authorization"] = f"Bearer {key}"
    req = urllib.request.Request(f"{base}/chat/completions", data=json.dumps(payload).encode(), headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.load(resp)


def _parse(text: str) -> dict | None:
    text = re.sub(r"^```(?:json)?|```$", "", text.strip(), flags=re.M).strip()
    m = re.search(r"\{.*\}", text, re.S)  # tolerate chatter around the JSON
    if not m:
        return None
    try:
        obj = json.loads(m.group(0))
    except json.JSONDecodeError:
        return None
    if obj.get("verdict") not in _VERDICTS:
        return None
    obj.setdefault("patch", "")
    obj.setdefault("rationale", "")
    return obj


def triage(root: Path, findings: list[Finding], log=print) -> int:
    model, done = os.environ["QSCAN_LLM_MODEL"], 0
    json_mode = True
    for i, f in enumerate(findings, 1):
        log(f"[{i}/{len(findings)}] {f.file}:{f.line} {f.algorithm}")
        payload = {"model": model, "messages": build_messages(root, f), "temperature": 0, "max_tokens": 2000}
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        try:
            data = _post(payload)
        except urllib.error.HTTPError as e:
            if json_mode and e.code in (400, 422):  # server doesn't support JSON mode; retry without
                json_mode = False
                payload.pop("response_format")
                try:
                    data = _post(payload)
                except Exception as e2:
                    log(f"  error: {e2}")
                    continue
            else:
                log(f"  HTTP {e.code}: {e.read()[:200]!r}")
                continue
        except (urllib.error.URLError, TimeoutError) as e:
            log(f"  endpoint unreachable: {e}")
            break
        try:
            text = data["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError):
            log("  unexpected response shape")
            continue
        obj = _parse(text)
        if not obj:
            log("  could not parse model output; keeping deterministic result")
            continue
        f.triage = obj
        done += 1
        if obj["verdict"] == "false_positive":
            f.priority, f.score = "P3", min(f.score, 20)
        elif obj.get("data_lifetime") == "over_15y" and f.hndl:
            f.score = 100
    return done


def dry_run(root: Path, findings: list[Finding], outfile: Path) -> int:
    """Write the exact requests to JSONL so they can be reviewed before any code leaves the machine."""
    with outfile.open("w") as fh:
        for f in findings:
            fh.write(json.dumps({"id": f.fingerprint, "messages": build_messages(root, f)}) + "\n")
    return len(findings)
