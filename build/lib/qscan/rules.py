"""Detection rules for quantum-vulnerable (and already-PQC) cryptography.

Each rule maps a source pattern to a cryptographic primitive, the quantum
threat against it, and the NIST PQC replacement. Rules are deliberately
simple regexes: the scanner is the cheap, deterministic, local first pass.
The Claude harness (agent.py) does the expensive judgement work afterwards.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# --- Quantum threat classes -------------------------------------------------
SHOR = "shor"      # broken outright by a CRQC (RSA, ECC, DH, DSA)
GROVER = "grover"  # security roughly halved (AES-128, SHA-256 preimage)
CLASSICAL = "classical"  # already weak today, independent of quantum
PQC = "pqc"        # post-quantum algorithm already in use (good)

# --- Primitive roles ---------------------------------------------------------
KEX = "key-exchange"        # confidentiality -> harvest-now-decrypt-later
PKE = "public-key-encryption"
SIG = "signature"
KEYMAT = "key-material"     # stored keys/certs on disk
TLS = "tls-config"
HASH = "hash"
SYM = "symmetric"

REPLACEMENT = {
    KEX: "ML-KEM-768 (FIPS 203); for TLS use hybrid X25519MLKEM768",
    PKE: "ML-KEM-768 KEM + AES-256-GCM (KEM/DEM) instead of RSA encryption",
    SIG: "ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots/firmware; hybrid/composite certs during transition",
    KEYMAT: "Re-issue as ML-DSA / ML-KEM keys (or hybrid) and plan rotation",
    TLS: "Enable hybrid X25519MLKEM768 key exchange; TLS 1.3 only",
    HASH: "SHA-256 or stronger (SHA-384 / SHA3-384 for long-term integrity)",
    SYM: "AES-256",
}

# Base risk score per role (0-100). Key exchange / encryption carry
# harvest-now-decrypt-later (HNDL) risk: traffic recorded today is readable
# once a quantum computer exists, so they come first.
BASE_SCORE = {TLS: 95, KEX: 90, PKE: 90, KEYMAT: 70, SIG: 60, HASH: 40, SYM: 35}


@dataclass(frozen=True)
class Rule:
    id: str
    algorithm: str
    role: str
    threat: str
    pattern: re.Pattern
    exts: tuple[str, ...] = ()  # empty = any text file
    note: str = ""
    hndl: bool = field(default=False)

    @property
    def replacement(self) -> str:
        return "Already post-quantum - verify parameters and hybrid mode" if self.threat == PQC else REPLACEMENT[self.role]


PY = (".py",)
JS = (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx")
JAVA = (".java", ".kt", ".scala")
GO = (".go",)
C = (".c", ".h", ".cc", ".cpp", ".hpp")
CS = (".cs",)
SHELLISH = (".sh", ".bash", ".zsh", "Dockerfile", "Makefile", ".yml", ".yaml", ".tf", ".hcl", ".json", ".toml", ".ini", ".cfg", ".conf", ".md")
CONF = (".conf", ".cfg", ".ini", ".yml", ".yaml", ".toml", ".json", ".tf", ".hcl", "nginx.conf", "httpd.conf", "Caddyfile")


def r(id, alg, role, threat, regex, exts=(), note="", flags=0):
    return Rule(id, alg, role, threat, re.compile(regex, flags), exts, note, hndl=role in (KEX, PKE, TLS) and threat != PQC)


RULES: list[Rule] = [
    # ---------------- Python ----------------
    r("py.rsa.generate", "RSA", PKE, SHOR, r"\brsa\.generate_private_key\s*\(", PY),
    r("py.ec.generate", "ECC", SIG, SHOR, r"\bec\.generate_private_key\s*\(", PY),
    r("py.ec.curve", "ECC", SIG, SHOR, r"\bec\.(SECP\d+R1|SECP256K1|BrainpoolP\d+R1)\b", PY),
    r("py.ecdh", "ECDH", KEX, SHOR, r"\bec\.ECDH\s*\(", PY),
    r("py.dh", "DH", KEX, SHOR, r"\bdh\.generate_parameters\s*\(", PY),
    r("py.x25519", "X25519", KEX, SHOR, r"\bX25519PrivateKey\.generate\s*\(", PY),
    r("py.ed25519", "Ed25519", SIG, SHOR, r"\bEd25519PrivateKey\.generate\s*\(", PY),
    r("py.rsa.padding", "RSA", PKE, SHOR, r"\bpadding\.(OAEP|PKCS1v15)\s*\(", PY),
    r("py.pycryptodome", "RSA/DSA/ECC", PKE, SHOR, r"from\s+Crypto(dome)?\.PublicKey\s+import\s+.*\b(RSA|DSA|ECC)\b", PY),
    r("py.paramiko", "RSA/ECDSA (SSH)", SIG, SHOR, r"\bparamiko\.(RSAKey|ECDSAKey|DSSKey)\b", PY),
    r("py.hash.weak", "MD5/SHA-1", HASH, CLASSICAL, r"\bhashlib\.(md5|sha1)\s*\(", PY),
    # ---------------- JWT / JOSE (any language) ----------------
    r("jose.alg", "RSA/ECDSA JWT", SIG, SHOR, r"""(?:alg(?:orithm)?s?['"]?\s*[:=]\s*\[?\s*['"])(RS|PS|ES)(256|384|512)['"]"""),
    # ---------------- JavaScript / TypeScript ----------------
    r("js.generateKeyPair", "RSA/EC/DH", PKE, SHOR, r"""generateKeyPair(?:Sync)?\s*\(\s*['"](rsa|rsa-pss|ec|dsa|dh|ed25519|x25519)['"]""", JS),
    r("js.ecdh", "ECDH", KEX, SHOR, r"\bcreateECDH\s*\(", JS),
    r("js.dh", "DH", KEX, SHOR, r"\bcreateDiffieHellman(Group)?\s*\(", JS),
    r("js.webcrypto", "RSA/ECDSA/ECDH (WebCrypto)", PKE, SHOR, r"""name\s*:\s*['"](RSA-OAEP|RSA-PSS|RSASSA-PKCS1-v1_5|ECDSA|ECDH)['"]""", JS),
    r("js.forge", "RSA (node-forge)", PKE, SHOR, r"\bpki\.rsa\.generateKeyPair\s*\(", JS),
    r("js.hash.weak", "MD5/SHA-1", HASH, CLASSICAL, r"""createHash\s*\(\s*['"](md5|sha1)['"]""", JS),
    # ---------------- Java / JVM ----------------
    r("java.kpg", "RSA/EC/DSA/DH", PKE, SHOR, r"""KeyPairGenerator\.getInstance\s*\(\s*"(RSA|EC|DSA|DH|DiffieHellman|X25519|Ed25519|XDH)\"""", JAVA),
    r("java.ka", "ECDH/DH", KEX, SHOR, r"""KeyAgreement\.getInstance\s*\(\s*"(ECDH|DH|DiffieHellman|X25519|XDH)\"""", JAVA),
    r("java.sig", "RSA/ECDSA signature", SIG, SHOR, r"""Signature\.getInstance\s*\(\s*"\w*with(RSA|ECDSA|DSA)""", JAVA),
    r("java.cipher.rsa", "RSA encryption", PKE, SHOR, r"""Cipher\.getInstance\s*\(\s*"RSA""", JAVA),
    # ---------------- Go ----------------
    r("go.rsa", "RSA", PKE, SHOR, r"\brsa\.(GenerateKey|EncryptOAEP|EncryptPKCS1v15|SignPKCS1v15|SignPSS)\s*\(", GO),
    r("go.ecdsa", "ECDSA", SIG, SHOR, r"\becdsa\.(GenerateKey|Sign|SignASN1)\s*\(", GO),
    r("go.ecdh", "ECDH", KEX, SHOR, r"\becdh\.(P256|P384|P521|X25519)\s*\(", GO),
    r("go.ed25519", "Ed25519", SIG, SHOR, r"\bed25519\.(GenerateKey|Sign)\s*\(", GO),
    r("go.tls.curves", "TLS curves (classical only)", TLS, SHOR, r"CurvePreferences\s*:\s*\[\]tls\.CurveID\s*\{(?![^}]*X25519MLKEM768)", GO),
    # ---------------- C / C++ / OpenSSL ----------------
    r("c.openssl.rsa", "RSA (OpenSSL)", PKE, SHOR, r"\b(RSA_generate_key(_ex)?|RSA_public_encrypt|EVP_PKEY_RSA)\b", C),
    r("c.openssl.ec", "ECC (OpenSSL)", SIG, SHOR, r"\b(EC_KEY_new_by_curve_name|ECDSA_sign|EVP_PKEY_EC)\b", C),
    r("c.openssl.dh", "DH (OpenSSL)", KEX, SHOR, r"\b(DH_new|DH_generate_key|ECDH_compute_key)\b", C),
    # ---------------- .NET ----------------
    r("cs.rsa", "RSA (.NET)", PKE, SHOR, r"\b(RSA\.Create|RSACryptoServiceProvider|ECDsa\.Create|ECDiffieHellman\.Create)\b", CS),
    # ---------------- TLS / server config ----------------
    r("conf.nginx.curve", "TLS groups (nginx)", TLS, SHOR, r"^\s*ssl_ecdh_curve\s+(?![^;]*X25519MLKEM768)[^;]+;", CONF, flags=re.M),
    r("conf.ssl.protocols.old", "TLS 1.0/1.1", TLS, CLASSICAL, r"^\s*ssl_protocols\s+[^;]*\bTLSv1(\.1)?\b(?!\.[23])[^;]*;", CONF, flags=re.M),
    r("conf.openssl.groups", "TLS groups (OpenSSL conf)", TLS, SHOR, r"^\s*Groups\s*=\s*(?!.*MLKEM).+$", CONF, flags=re.M),
    # ---------------- Infra-as-code / ops ----------------
    r("tf.tls_private_key", "RSA/ECDSA (Terraform tls_private_key)", KEYMAT, SHOR, r"""algorithm\s*=\s*"(RSA|ECDSA|ED25519)\"""", (".tf", ".hcl")),
    r("aws.kms.spec", "RSA/ECC (AWS KMS key spec)", KEYMAT, SHOR, r"""(key_spec|customer_master_key_spec|KeySpec)\s*[=:]\s*["']?(RSA_\d+|ECC_\w+)""", CONF + (".py", ".ts", ".js")),
    r("k8s.certmanager", "RSA/ECDSA (cert-manager)", KEYMAT, SHOR, r"^\s*algorithm\s*:\s*(RSA|ECDSA|Ed25519)\s*$", (".yml", ".yaml"), flags=re.M),
    r("cli.openssl", "RSA/EC (openssl CLI)", KEYMAT, SHOR, r"\bopenssl\s+(genrsa|ecparam|req\b[^\n]*-newkey\s+(rsa|ec))", SHELLISH),
    r("cli.sshkeygen", "SSH keys", SIG, SHOR, r"\bssh-keygen\b[^\n]*-t\s+(rsa|ecdsa|ed25519|dsa)\b", SHELLISH),
    r("ssh.pubkey", "SSH public key", KEYMAT, SHOR, r"\b(ssh-rsa|ecdsa-sha2-nistp\d+|ssh-ed25519|ssh-dss)\s+AAAA"),
    # ---------------- Symmetric (Grover) ----------------
    r("sym.aes128", "AES-128", SYM, GROVER, r"\b(AES[-_]?128|aes-128-(gcm|cbc|ctr)|AES128)\b"),
    # ---------------- Already-PQC assets (inventory progress) ----------------
    r("pqc.mlkem", "ML-KEM / Kyber", KEX, PQC, r"\b(ML[-_]?KEM[-_]?(512|768|1024)?|Kyber(512|768|1024)?|X25519MLKEM768|SecP256r1MLKEM768)\b"),
    r("pqc.mldsa", "ML-DSA / Dilithium", SIG, PQC, r"\b(ML[-_]?DSA[-_]?(44|65|87)?|Dilithium[235]?)\b"),
    r("pqc.go.mlkem", "ML-KEM (Go crypto/mlkem)", KEX, PQC, r"\bmlkem\.(GenerateKey(768|1024)|NewEncapsulationKey(768|1024))\b", GO),
    r("pqc.slhdsa", "SLH-DSA / SPHINCS+", SIG, PQC, r"\b(SLH[-_]?DSA|SPHINCS\+?)\b"),
]

# Key material is detected from PEM headers; cert algorithms are resolved with
# `openssl x509` when available.
PEM_RE = re.compile(r"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY|PUBLIC KEY|CERTIFICATE)-----")
