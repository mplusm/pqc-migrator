"""Output formats: CycloneDX-style CBOM (JSON), SARIF 2.1.0 (GitHub code scanning), Markdown."""
from __future__ import annotations

import datetime as dt
import json
import uuid

from .rules import PQC
from .remediation import playbook_for
from .scan import Finding, summarize

TOOL = {"name": "qscan", "version": "0.1.0"}


def cbom(findings: list[Finding], target: str) -> dict:
    """Cryptographic Bill of Materials, shaped after CycloneDX 1.6 cryptographic-asset components."""
    assets: dict[str, dict] = {}
    for f in findings:
        key = f"{f.algorithm}|{f.role}"
        a = assets.setdefault(key, {
            "type": "cryptographic-asset",
            "bom-ref": f"crypto-{len(assets) + 1}",
            "name": f.algorithm,
            "cryptoProperties": {
                "assetType": "related-crypto-material" if f.role == "key-material" else "algorithm",
                "algorithmProperties": {"primitive": f.role},
                "quantumThreat": f.threat,
                "nistQuantumSecurityLevel": 0 if f.threat == "shor" else None,
            },
            "properties": [{"name": "qscan:replacement", "value": f.replacement}],
            "evidence": {"occurrences": []},
        })
        a["evidence"]["occurrences"].append({"location": f.file, "line": f.line})
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": dt.datetime.now(dt.timezone.utc).isoformat(), "tools": [TOOL],
                     "component": {"type": "application", "name": target}},
        "components": list(assets.values()),
        "qscan": {"summary": summarize(findings),
                  "findings": [{**f.to_dict(), "playbook": playbook_for(f.rule_id)} for f in findings]},
    }


def sarif(findings: list[Finding]) -> dict:
    level = {"P1": "error", "P2": "warning", "P3": "note", "INFO": "none"}
    rules, results = {}, []
    for f in findings:
        rules.setdefault(f.rule_id, {
            "id": f.rule_id, "name": f.rule_id.replace(".", "_"),
            "shortDescription": {"text": f"Quantum-vulnerable crypto: {f.algorithm}" if f.threat != PQC else f"PQC in use: {f.algorithm}"},
            "help": {"text": f"Migrate to: {f.replacement}. {playbook_for(f.rule_id).get('plan', '')}"},
            "properties": {"tags": ["security", "cryptography", "post-quantum", f.threat]},
        })
        msg = f"{f.algorithm} ({f.role}, {f.threat}) -> {f.replacement}"
        if f.triage:
            msg += f" | Triage: {f.triage.get('verdict')} - {f.triage.get('rationale', '')[:200]}"
        results.append({
            "ruleId": f.rule_id, "level": level[f.priority], "message": {"text": msg},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file}, "region": {"startLine": f.line}}}],
            "partialFingerprints": {"qscan/v1": f.fingerprint},
        })
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {**TOOL, "informationUri": "https://csrc.nist.gov/projects/post-quantum-cryptography",
                                          "rules": list(rules.values())}}, "results": results}]}


def markdown(findings: list[Finding], target: str) -> str:
    s = summarize(findings)
    out = [f"# Post-quantum crypto inventory: `{target}`", "",
           f"- **{s['total_findings']}** quantum-vulnerable usages in **{s['files_affected']}** files",
           f"- **{s['hndl_exposed']}** exposed to *harvest-now, decrypt-later* (key exchange / encryption / TLS)",
           f"- **{s['pqc_assets_found']}** post-quantum usages already present",
           f"- By priority: {', '.join(f'{k}: {v}' for k, v in s['by_priority'].items())}", "",
           "Migration targets: **ML-KEM** (FIPS 203) for key establishment, **ML-DSA** (FIPS 204) / **SLH-DSA** (FIPS 205) for signatures, hybrid X25519MLKEM768 for TLS.", "",
           "| Pri | Algorithm | Role | Location | Migrate to | Triage |", "|---|---|---|---|---|---|"]
    for f in findings:
        if f.threat == PQC:
            continue
        t = f"{f.triage['verdict']}: {f.triage['rationale'][:90]}" if f.triage else "-"
        out.append(f"| {f.priority} | {f.algorithm} | {f.role} | `{f.file}:{f.line}` | {f.replacement} | {t.replace('|', '/')} |")
    seen = []
    for f in findings:
        if f.threat != PQC and f.rule_id not in seen:
            seen.append(f.rule_id)
    if seen:
        out += ["", "## Fix playbooks", ""]
        for rid in seen:
            pb = playbook_for(rid)
            locs = [f"`{f.file}:{f.line}`" for f in findings if f.rule_id == rid]
            out += [f"### {rid}{'  (needs a human decision)' if pb.get('human') else ''}", "", pb["plan"]]
            if pb.get("library"):
                out.append(f"\n**Use:** {pb['library']}")
            if pb.get("snippet"):
                out += ["", "```", pb["snippet"], "```"]
            out += ["", "Locations: " + ", ".join(locs[:20]) + (" ..." if len(locs) > 20 else ""), ""]
    pqc = [f for f in findings if f.threat == PQC]
    if pqc:
        out += ["", "## Already post-quantum", ""] + [f"- {f.algorithm} at `{f.file}:{f.line}`" for f in pqc]
    patches = [f for f in findings if f.triage and f.triage.get("patch")]
    if patches:
        out += ["", "## Proposed patches (review before applying)", ""]
        for f in patches:
            out += [f"### `{f.file}:{f.line}` - {f.algorithm}", "", f.triage.get("migration_plan", ""), "", "```diff", f.triage["patch"], "```", ""]
    return "\n".join(out) + "\n"


def write_all(findings: list[Finding], target: str, outdir) -> list[str]:
    from pathlib import Path
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    paths = {"cbom.json": json.dumps(cbom(findings, target), indent=2),
             "qscan.sarif": json.dumps(sarif(findings), indent=2),
             "report.md": markdown(findings, target)}
    for name, body in paths.items():
        (outdir / name).write_text(body)
    return [str(outdir / n) for n in paths]
