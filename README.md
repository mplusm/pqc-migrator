# qscan: post-quantum crypto inventory and migration helper

The U.S. government, backed by a joint statement from Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI
and Oracle (Dec 2026), is telling organizations to move to the NIST PQC standards as soon as possible. The first step
every migration framework asks for is a **cryptographic inventory**. Most companies don't have one. qscan builds it.

**No AI is required.** The core is deterministic, stdlib-only Python, and code never leaves the machine.
An optional step can add triage from a **self-hosted open-source model** through any OpenAI-compatible endpoint.

## What it does

1. **Discover**: 45 rules across Python, JS/TS, Java/Kotlin, Go, C/OpenSSL, .NET, nginx/OpenSSL configs, Terraform,
   AWS KMS, cert-manager, shell scripts, SSH keys, and PEM keys/certificates (certs are resolved with `openssl x509`).
2. **Classify**: role (key exchange / encryption / signature / key material / TLS), quantum threat
   (Shor = broken, Grover = weakened, classical-weak), and harvest-now-decrypt-later exposure.
3. **Prioritise**: P1 = TLS, key exchange and encryption (recorded traffic is at risk *today*), P2 = signatures and keys,
   P3 = test code / symmetric. Already-PQC usage (ML-KEM, ML-DSA, SLH-DSA, X25519MLKEM768) is reported as progress.
4. **Remediate**: per-ecosystem fix playbooks naming the library that ships the algorithm (JDK 24+, Go 1.24 `crypto/mlkem`,
   OpenSSL 3.5+, .NET 10, liboqs, @noble/post-quantum, AWS KMS ML-DSA), with snippets. Items blocked by a protocol
   decision (JWT algs, SSH host keys, WebPKI certs) are flagged *needs a human decision*.
5. **Report and gate**: `cbom.json` (CycloneDX 1.6-style Cryptographic Bill of Materials), `qscan.sarif`
   (GitHub/GitLab code scanning), `report.md`. Use `--fail-on P1 --baseline cbom.json` to block *new* vulnerable crypto in CI.

## Usage

```bash
python3 -m qscan /path/to/repo --out qscan-out
python3 -m qscan /path/to/repo --fail-on P1 --baseline qscan-out/cbom.json   # CI: fail only on new findings
```

### Optional: open-source model triage

```bash
export QSCAN_LLM_BASE_URL=http://localhost:8000/v1      # vLLM / Ollama / TGI / llama.cpp
export QSCAN_LLM_MODEL=Qwen/Qwen2.5-Coder-32B-Instruct
export QSCAN_LLM_API_KEY=...                             # if the endpoint needs one
python3 -m qscan /path/to/repo --llm-dry-run   # review exactly what would be sent first
python3 -m qscan /path/to/repo --llm           # adds verdict, data-lifetime, plan and draft patch per finding
```

The model only adds information. False positives are downgraded to P3, and long-lived data on a
harvest-now-decrypt-later path is bumped to the top. Private-key findings are never sent, and PEM bodies are redacted.

See `examples/sample-repo` and `examples/sample-output`.

## Web version

`web/` is a static site that runs this same Python package in the visitor's browser (Pyodide / WebAssembly),
so code is never uploaded. It includes a results dashboard with CBOM/SARIF/Markdown downloads and a migration guide.
Build it with `python3 scripts/build_web.py`. To host it at thinkingdbx.com/pqc, see [DEPLOY.md](DEPLOY.md).

## Install as a command

```bash
pip install git+https://github.com/mplusm/pqc-migrator
qscan /path/to/repo --out qscan-out
```
