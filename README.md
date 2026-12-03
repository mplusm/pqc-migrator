# qscan: post-quantum crypto inventory and migration helper

The U.S. government, backed by a joint statement from Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI
and Oracle (Dec 2026), is telling organizations to move to the NIST PQC standards as soon as possible. The first step
every migration framework asks for is a **cryptographic inventory**. Most companies don't have one. qscan builds it.

- **Try it in your browser:** [thinkingdbx.com/pqc](https://thinkingdbx.com/pqc/). Drop a folder or zip, or paste a
  public GitHub URL. The scanner runs locally in WebAssembly; code is never uploaded. The same page checks whether a
  live website uses post-quantum key exchange.
- **Run it on your own machines:** the command-line tool below. Pure Python standard library, no dependencies,
  works offline and in air-gapped networks.
- **Read the migration guide:** [thinkingdbx.com/pqc/guide.html](https://thinkingdbx.com/pqc/guide.html).

**No AI is required.** The core is deterministic, and code never leaves the machine. An optional step can add triage
from a **self-hosted open-source model** through any OpenAI-compatible endpoint.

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

## Install

Needs Python 3.9 or newer. `openssl` on the PATH is optional (used to read the algorithm of certificates).

```bash
pip install git+https://github.com/mplusm/pqc-migrator
qscan --help
```

Or run it straight from a clone, with nothing installed:

```bash
git clone https://github.com/mplusm/pqc-migrator
cd pqc-migrator
python3 -m qscan examples/sample-repo --out qscan-out
```

### Air-gapped / on-prem

qscan has no third-party dependencies and makes no network calls (unless you turn on `--llm`). To use it inside a
network with no internet access, copy the repository in (a `git clone`, a zip from the GitHub "Code" button, or a wheel
built with `pip wheel . -w dist/`) and run `python3 -m qscan` or `pip install` the wheel offline.

## Usage

```bash
qscan /path/to/repo --out qscan-out                          # writes cbom.json, qscan.sarif, report.md
qscan /path/to/repo --fail-on P1                             # exit 1 if any P1 finding
qscan /path/to/repo --fail-on P1 --baseline qscan-out/cbom.json   # CI: fail only on findings that are new
```

Start with `report.md`: a summary, every finding ranked with its code context, and a fix playbook per pattern found.
`cbom.json` is the inventory to keep and diff over time. See `examples/sample-repo` and `examples/sample-output`.

| Flag | What it does |
|---|---|
| `--out DIR` | Output folder (default `qscan-out`) |
| `--fail-on P1\|P2\|P3` | Exit 1 if any finding at or above this priority (CI gate) |
| `--baseline cbom.json` | Findings already in this earlier CBOM are known and don't fail the build |
| `--llm` / `--llm-dry-run` | Optional model triage (below) / write what would be sent, send nothing |

### Check live TLS endpoints

`qscan-tls` (or `python3 -m qscan.tls`) connects to servers and reports whether they negotiate the hybrid
post-quantum key exchange **X25519MLKEM768**, which TLS versions they accept, and what their certificate uses.
It sends hand-built ClientHello messages and reads only the server's first reply, so it works even where the local
OpenSSL has no ML-KEM. Point it at internal hosts too: load balancers, API gateways, ingress controllers.

```bash
qscan-tls example.com internal-api.corp:8443
qscan-tls --json --fail-on P1 $(cat hosts.txt)    # exit 1 if any endpoint has a P1 finding
```

```
github.com:443 (20.207.73.82)  0.6s
  key exchange: classical (X25519)
  versions: TLS 1.3 yes, TLS 1.2 yes, TLS 1.1 no, TLS 1.0 no
  certificate: ECDSA prime256v1, signed ecdsa-with-SHA256
  [P1] Key exchange is not post-quantum
  [P2] Certificate key is quantum-vulnerable (ECDSA prime256v1)
```

Key exchange is reported as `pq_default` (picked X25519MLKEM768 when offered), `pq_supported` (accepts it only when
it's the client's only choice), `kyber_draft` (only the pre-standard X25519Kyber768Draft00), `classical` or
`no_tls13`.

### In CI (GitHub Actions)

```yaml
name: pqc-scan
on: [pull_request]
jobs:
  qscan:
    runs-on: ubuntu-latest
    permissions: { contents: read, security-events: write }
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install git+https://github.com/mplusm/pqc-migrator
      - run: qscan . --out qscan-out --fail-on P1 --baseline .qscan/cbom.json
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with: { sarif_file: qscan-out/qscan.sarif }
```

Commit a first `cbom.json` as `.qscan/cbom.json` so existing findings are known and only new ones fail the build.
The same commands work in GitLab CI, Jenkins or any runner with Python.

### Optional: open-source model triage

```bash
export QSCAN_LLM_BASE_URL=http://localhost:8000/v1      # vLLM / Ollama / TGI / llama.cpp
export QSCAN_LLM_MODEL=Qwen/Qwen2.5-Coder-32B-Instruct
export QSCAN_LLM_API_KEY=...                             # if the endpoint needs one
qscan /path/to/repo --llm-dry-run   # review exactly what would be sent first
qscan /path/to/repo --llm           # adds verdict, data-lifetime, plan and draft patch per finding
```

The model only adds information. False positives are downgraded to P3, and long-lived data on a
harvest-now-decrypt-later path is bumped to the top. Private-key findings are never sent, and PEM bodies are redacted.
Point it at a model you host yourself and nothing leaves your network.

## Web version

`web/` is the static site behind [thinkingdbx.com/pqc](https://thinkingdbx.com/pqc/). It runs this same Python package
in the visitor's browser (Pyodide / WebAssembly), so code is never uploaded, and adds a results dashboard with
CBOM/SARIF/Markdown downloads and the migration guide. A public GitHub repository can be scanned by URL: the browser
reads the file list from the GitHub API and downloads each file from `raw.githubusercontent.com` directly. The
website check calls a small service (`server/triage_server.py`, `POST /tls`) that only accepts a domain name on port
443 and refuses names that resolve to private, loopback or link-local addresses. Build it with `python3 scripts/build_web.py`. The pages use
thinkingdbx.com's shared styles and navigation; for your own machines, the command-line tool gives the same results.
Hosting notes are in [DEPLOY.md](DEPLOY.md).

## Limits

qscan finds crypto by pattern, so it reports what the code *says*, not what runs: crypto chosen at runtime, inside
binaries, in vendor products or in network devices needs other tools or a vendor questionnaire. Treat the output as
the starting inventory, not a guarantee that nothing else exists.

## License

Apache License 2.0. See [LICENSE](LICENSE).
